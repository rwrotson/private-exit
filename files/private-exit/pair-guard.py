#!/usr/bin/env python3
"""Root-owned PF guard for paired Happ profiles; never bypass via direct internet."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request

ANCHOR_NAME = 'dev.rwrotson.private-exit'
ANCHOR = Path('/etc/pf.anchors') / ANCHOR_NAME
STATE = Path('/etc/private-exit-pair-guard.enabled')
CACHE = Path('/etc/private-exit-pair-endpoints.json')
LOCK = Path('/var/run/private-exit-pair-guard.lock')
FEED = HAPP_CONFIG = HAPP_HOME = EXPECTED_EXIT = HAPP_HTTP_PORT = None
CONFIG = Path('/etc/private-exit-pair-guard.json')
LEGACY = None


def load_config():
    global FEED, HAPP_CONFIG, HAPP_HOME, LEGACY, EXPECTED_EXIT, HAPP_HTTP_PORT
    config = json.loads(CONFIG.read_text())
    FEED = Path(config['feed'])
    HAPP_HOME = Path(config['home'])
    HAPP_CONFIG = HAPP_HOME / 'Library/Preferences/Happ/config.json'
    LEGACY = Path('/usr/local/share/private-exit-legacy.pf').read_text()
    EXPECTED_EXIT = str(ipaddress.IPv4Address(config['ipv4']))
    HAPP_HTTP_PORT = int(config['happ_http_port'])


GUARD_BLOCKS = ('block drop out quick all', 'block drop out quick on ! lo0 all')
PROXY_PROTOCOLS = {'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria', 'socks', 'http'}
UDP_TRANSPORTS = {'kcp', 'mkcp', 'hysteria'}
# Xray DNS servers that bypass routing and dial the resolver directly: scheme -> (L4, port).
LOCAL_DNS = {'https+local': ('tcp', 443), 'tcp+local': ('tcp', 53),
             'quic+local': ('udp', 853), 'udp+local': ('udp', 53)}
DOH_BUDGET = 20  # seconds for all DoH lookups of one refresh


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def live_rules():
    return subprocess.check_output(['/sbin/pfctl', '-a', ANCHOR_NAME, '-sr'], text=True)


def guard_in_live_rules():
    return any(rule in live_rules() for rule in GUARD_BLOCKS)


def pf_enabled():
    return 'Status: Enabled' in subprocess.check_output(['/sbin/pfctl', '-s', 'info'], text=True)


def happ_dns():
    servers = json.loads(HAPP_CONFIG.read_text())['dns']['servers']
    addresses = set()
    for server in servers:
        if server.get('detour') != 'direct':
            continue
        address = ipaddress.ip_address(server['address'])
        if not address.is_global:
            raise ValueError('Happ DNS must have a public IP address')
        addresses.add(str(address))
    if not addresses:
        raise ValueError('No direct Happ DNS resolver found')
    return sorted(addresses)


def happ_processes_match_expected_users():
    output = subprocess.check_output(['/bin/ps', '-axo', 'uid=,comm='], text=True)
    processes = {}
    for line in output.splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) == 2:
            processes[parts[1]] = int(parts[0])
    return (processes.get('/Applications/Happ.app/Contents/MacOS/happd') == 0 and
            processes.get('/Applications/Happ.app/Contents/MacOS/core/xray') == HAPP_HOME.stat().st_uid)


def transport_l4(node):
    stream = node.get('streamSettings') or {}
    network = stream.get('network')
    if node.get('protocol') == 'hysteria' or network in UDP_TRANSPORTS:
        return 'udp'
    alpn = (stream.get('tlsSettings') or {}).get('alpn') or []
    if network in ('xhttp', 'splithttp') and alpn and set(alpn) <= {'h3'}:
        return 'udp'
    return 'tcp'


def direct_nodes(profile):
    """Proxy outbounds that dial their server directly (the generator prunes unused ones)."""
    for node in profile['outbounds']:
        sockopt = (node.get('streamSettings') or {}).get('sockopt') or {}
        if (node.get('tag') == 'de-exit' or node.get('protocol') not in PROXY_PROTOCOLS
                or sockopt.get('dialerProxy') or (node.get('proxySettings') or {}).get('tag')):
            continue
        yield node, sockopt.get('domainStrategy', 'AsIs') not in ('AsIs', '')


def direct_targets(profile):
    hosts = (profile.get('dns') or {}).get('hosts', {})
    for node, uses_xray_dns in direct_nodes(profile):
        settings = node.get('settings') or {}
        servers = settings.get('vnext') or settings.get('servers') or [settings]
        proto = transport_l4(node)
        for server in servers:
            address, port = server['address'], server['port']
            if not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError('Invalid endpoint port')
            pinned = hosts.get(address) if uses_xray_dns else None
            targets = ([pinned] if isinstance(pinned, str) else pinned) or [address]
            for target in targets:
                yield proto, target, port


def local_dns(profile):
    """(proto, host, port) of DNS servers Xray dials directly (`+local` schemes)."""
    for server in (profile.get('dns') or {}).get('servers', []):
        address = server if isinstance(server, str) else (server or {}).get('address', '')
        parsed = urllib.parse.urlsplit(address)
        if parsed.scheme in LOCAL_DNS and parsed.hostname:
            proto, port = LOCAL_DNS[parsed.scheme]
            yield proto, parsed.hostname, parsed.port or port


def xray_dns_hosts(profile):
    return {target for node, uses in direct_nodes(profile) if uses
            for target in [s.get('address') for s in ((node.get('settings') or {}).get('vnext')
                                                       or (node.get('settings') or {}).get('servers')
                                                       or [node.get('settings') or {}])]}


def doh_lookup(doh_ip, host, timeout=4):
    """A records via a DoH resolver's JSON API, as Xray would resolve `UseIPv4` first hops."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    query = urllib.parse.urlencode({'name': host, 'type': 'A'})
    for path in ('/resolve', '/dns-query'):
        request = urllib.request.Request(f'https://{doh_ip}{path}?{query}',
                                         headers={'accept': 'application/dns-json'})
        try:
            with opener.open(request, timeout=timeout) as response:
                answer = json.loads(response.read(65536))
        except (OSError, ValueError):
            continue
        return [a['data'] for a in answer.get('Answer', []) if a.get('type') == 1]
    return []


def endpoints(feed, resolver=socket.getaddrinfo, doh=doh_lookup):
    profiles = json.loads(feed.read_text())
    targets = {target for profile in profiles for target in direct_targets(profile)}
    dns_targets = {target for profile in profiles for target in local_dns(profile)}
    doh_ips = sorted({h for p, h, port in dns_targets if port == 443 and _is_ip(h)})
    via_doh = set().union(*(xray_dns_hosts(p) for p in profiles)) if profiles else set()
    result, first_hops = set(), 0
    deadline = time.time() + DOH_BUDGET
    for proto, target, port in sorted(targets | dns_targets):
        addresses = set()
        try:
            infos = resolver(target, port, type=socket.SOCK_DGRAM if proto == 'udp' else socket.SOCK_STREAM)
            addresses |= {sockaddr[0] for family, _, _, _, sockaddr in infos
                          if family in (socket.AF_INET, socket.AF_INET6)}
        except socket.gaierror:
            pass
        if target in via_doh and not _is_ip(target):
            # Xray resolves these through its DoH servers; CDN answers can differ from
            # the system resolver, so allow the union.
            for doh_ip in doh_ips:
                if time.time() < deadline:
                    addresses |= set(doh(doh_ip, target))
        for address in addresses:
            ip = ipaddress.ip_address(address)
            if ip.is_global:
                result.add((proto, str(ip), port))
                first_hops += (proto, target, port) in targets
    if not first_hops:
        raise ValueError('No resolved public first hops')
    return sorted(result)


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def tunnel():
    output = subprocess.check_output(['/usr/sbin/netstat', '-rn', '-f', 'inet'], text=True)
    matches = re.findall(r'^1\s+\S+\s+\S+\s+(utun\d+)\s*$', output, re.M)
    return matches[0] if len(matches) == 1 else None


def rules(entries, interface, dns, happ_uid):
    lines = LEGACY.rstrip().splitlines()
    # Match loopback by destination as well as interface. Happ's local proxy
    # must stay reachable even while macOS changes tunnel routes.
    lines += ['pass out quick inet to 127.0.0.0/8',
              'pass out quick inet6 to ::1']
    if interface:
        lines += [f'pass out quick on {interface} inet all',
                  f'pass out quick on {interface} inet6 all']
    for address in dns:
        af = 'inet6' if ':' in address else 'inet'
        for proto in ('udp', 'tcp'):
            for uid in sorted({0, happ_uid}):
                lines.append(f'pass out quick {af} proto {proto} to {address} port 53 user {uid}')
    for proto, address, port in entries:
        af = 'inet6' if ':' in address else 'inet'
        for uid in sorted({0, happ_uid}):
            lines.append(f'pass out quick {af} proto {proto} to {address} port {port} user {uid}')
    lines += ['pass out quick on lo0 all',
              'pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67',
              'block drop out quick on ! lo0 all']
    return '\n'.join(lines) + '\n'


def write_rules(data):
    temp = ANCHOR.with_suffix('.tmp')
    temp.write_text(data)
    os.chmod(temp, 0o600)
    try:
        run('/sbin/pfctl', '-nf', str(temp), stdout=subprocess.DEVNULL)
        run('/sbin/pfctl', '-a', ANCHOR_NAME, '-f', str(temp), stdout=subprocess.DEVNULL)
        os.replace(temp, ANCHOR)
    finally:
        temp.unlink(missing_ok=True)


def flush_states():
    run('/sbin/pfctl', '-F', 'states', stdout=subprocess.DEVNULL)


def check_pair(stage):
    try:
        response = subprocess.check_output(
            ['/usr/bin/curl', '-q', '--noproxy', '', '--fail', '--silent', '--show-error', '--max-time', '12',
             '--proxy', f'http://127.0.0.1:{HAPP_HTTP_PORT}', 'https://api.ipify.org'], text=True).strip()
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f'Paired Happ route unavailable {stage}') from exc
    if response != EXPECTED_EXIT:
        raise ValueError(f'Paired Happ profile has an unexpected exit {stage}')


def check_local_proxy(stage):
    try:
        with socket.create_connection(('127.0.0.1', HAPP_HTTP_PORT), timeout=2):
            return
    except OSError as exc:
        raise RuntimeError(f'Happ local proxy unavailable {stage}: {exc}') from exc


def off():
    STATE.unlink(missing_ok=True)
    try:
        write_rules(LEGACY)
        flush_states()
        if guard_in_live_rules():
            raise RuntimeError('PF guard still active after off')
    except Exception:
        # A separate shell rescue remains usable even if this Python path fails.
        try:
            run('/usr/local/sbin/private-exit-pf-rescue')
        except Exception:
            run('/sbin/pfctl', '-d', stdout=subprocess.DEVNULL)
        raise


def refresh():
    if not STATE.exists():
        # Recover from a stale anchor after a crash or power loss.
        if guard_in_live_rules() or ANCHOR.read_text() != LEGACY:
            off()
        return
    try:
        current = endpoints(FEED)
        CACHE.write_text(json.dumps(current))
        os.chmod(CACHE, 0o600)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        current = json.loads(CACHE.read_text()) if CACHE.exists() else []
    data = rules(current, tunnel(), happ_dns(), HAPP_HOME.stat().st_uid)
    if ANCHOR.read_text() != data or not guard_in_live_rules():
        write_rules(data)
    if not pf_enabled():
        run('/sbin/pfctl', '-E', stdout=subprocess.DEVNULL)


def anchor_attached():
    output = subprocess.check_output(['/sbin/pfctl', '-sr'], text=True)
    return any(line.split()[:2] == ['anchor', f'"{ANCHOR_NAME}"']
               for line in output.splitlines())


def require_active_anchor():
    if not pf_enabled() or not anchor_attached():
        raise ValueError('PF must be enabled and the private-exit anchor attached')


def on():
    require_active_anchor()
    if not happ_processes_match_expected_users():
        raise ValueError('Happ daemon or Xray process has an unexpected owner')
    check_pair('before PF')
    if STATE.exists() and guard_in_live_rules():
        return
    current = endpoints(FEED)
    dns = happ_dns()
    interface = tunnel()
    if not interface:
        raise ValueError('Happ tunnel not found')
    CACHE.write_text(json.dumps(current))
    os.chmod(CACHE, 0o600)
    try:
        write_rules(rules(current, interface, dns, HAPP_HOME.stat().st_uid))
        flush_states()
        require_active_anchor()
        if not guard_in_live_rules():
            raise ValueError('Private-exit blocking rules absent from live PF')
        check_local_proxy('after PF state flush')
        check_pair('after PF state flush')
        STATE.touch(mode=0o600)
    except Exception:
        off()
        raise


def main():
    if os.geteuid() != 0:
        raise SystemExit('Run as root')
    load_config()
    action = sys.argv[1] if len(sys.argv) == 2 else 'refresh'
    with LOCK.open('a+') as lock:
        os.chmod(LOCK, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == 'on':
            on()
        elif action == 'off':
            off()
        elif action == 'refresh':
            refresh()
        elif action == 'status':
            enabled, in_rules = pf_enabled(), guard_in_live_rules()
            active = STATE.exists() and enabled and in_rules and anchor_attached()
            # `inactive` describes the filter state only, not the installed version.
            print('Pair guard:', 'active' if active else 'inactive')
            print('Marker:', 'present' if STATE.exists() else 'absent')
            print('PF:', 'enabled' if enabled else 'disabled')
            print('Anchor rules:', 'guard' if in_rules else 'legacy')
            print('Installed copy sha256:', hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:12])
            if CACHE.exists():
                age = int(time.time() - CACHE.stat().st_mtime)
                print(f'Endpoint cache: {len(json.loads(CACHE.read_text()))} entries, {age}s old')
            else:
                print('Endpoint cache: none')
            print('Tunnel:', tunnel() or 'none')
            if STATE.exists() != in_rules:
                print('PF state is inconsistent; run private-exit-pf-rescue')
            raise SystemExit(0 if active else 1)
        else:
            raise SystemExit('Usage: private-exit-pair-guard on|off|refresh|status')


if __name__ == '__main__':
    main()
