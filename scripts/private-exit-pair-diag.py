#!/usr/bin/env python3
"""Diagnose paired Happ -> DE profiles.

Network probes run a *separate* process of Happ's bundled Xray core on a
temporary config with random loopback ports; Happ itself is not touched.
Output never contains subscription URLs, UUIDs, keys or provider hosts.

  snapshot            structural invariants + `xray run -test` for every profile
  probe TITLE...      measure first hop (A), DE ingress through it (B), pair (C)
  reach TITLE         raw TCP/TLS reachability of every first-hop endpoint
  failover TITLE      break the primary first hop, then all first hops
  pf                  installed guard copy, guard state, allowlist coverage
  delivery            did Happ fetch the currently published snapshot?
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from private_exit_config import CONFIG, load_config

ROOT = Path(__file__).resolve().parent.parent
PRIVATE = ROOT / 'secrets/private-exit'
FEED = PRIVATE / 'paired-subscription.json'
CLIENT = PRIVATE / 'https-client.json'
CORE = Path('/Applications/Happ.app/Contents/MacOS/core/xray')
CORE_ENV = dict(os.environ, XRAY_LOCATION_ASSET='/Applications/Happ.app/Contents/Resources')
GUARD_REPO = ROOT / 'files/private-exit/pair-guard.py'
GUARD_INSTALLED = Path('/usr/local/sbin/private-exit-pair-guard')
GUARD_MARKER = Path('/etc/private-exit-pair-guard.enabled')
FEED_LOG = PRIVATE / 'pairs-feed.err.log'
HAPP_SUBS = Path.home() / 'Library/Preferences/Happ/subs.db'
EXPECTED_EXIT = CONFIG['ipv4']
IP_ECHO = 'https://api.ipify.org'
UNREACHABLE = '192.0.2.1'  # TEST-NET-1: never routed


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOPO = load('private_exit_topology', ROOT / 'scripts/private_exit_topology.py')


def profiles(path=FEED):
    return json.loads(Path(path).read_text())


def find(items, query):
    exact = [p for p in items if p['remarks'] in (query, query + ' → DE')]
    if exact:
        return exact[0]
    matches = [p for p in items if query.casefold() in p['remarks'].casefold()]
    if len(matches) != 1:
        raise SystemExit(f'{query!r}: {len(matches)} matching profiles; use the exact name')
    return matches[0]


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def first_target(profile):
    """Routing target the internal chain uses for the first hop."""
    for rule in profile['routing']['rules']:
        if rule.get('inboundTag') == [TOPO.INTERNAL]:
            return {k: rule[k] for k in ('outboundTag', 'balancerTag') if k in rule}
    de = next(o for o in profile['outbounds'] if o['tag'] == TOPO.DE_TAG)
    return {'outboundTag': de['streamSettings']['sockopt']['dialerProxy']}


def probe_config(profile, pair_port, first_port, logdir):
    config = copy.deepcopy(profile)
    config['inbounds'] = [
        {'tag': 'socks', 'listen': '127.0.0.1', 'port': pair_port, 'protocol': 'socks',
         'settings': {'udp': False}},
        {'tag': 'probe-first', 'listen': '127.0.0.1', 'port': first_port, 'protocol': 'socks',
         'settings': {'udp': False}},
    ]
    config['routing']['rules'].insert(
        0, {'type': 'field', 'inboundTag': ['probe-first'], **first_target(profile)})
    config['log'] = {'loglevel': 'warning', 'access': str(logdir / 'access.log'),
                     'error': str(logdir / 'error.log')}
    return config


class Core:
    """A temporary Happ core process; config and logs are 0600 and removed on exit."""

    def __init__(self, profile, mutate=None, build=None):
        self.dir = Path(tempfile.mkdtemp(prefix='pair-diag.'))
        self.pair, self.first = free_port(), free_port()
        if build:
            config, ports = build(self.dir)
        else:
            config, ports = probe_config(profile, self.pair, self.first, self.dir), (self.pair, self.first)
        if mutate:
            mutate(config)
        path = self.dir / 'config.json'
        path.touch(mode=0o600)
        path.write_text(json.dumps(config))
        self.config = config
        self.proc = subprocess.Popen([str(CORE), 'run', '-c', str(path)], env=CORE_ENV,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 6
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError('core exited at start (invalid config?)')
            try:
                for port in ports:
                    socket.create_connection(('127.0.0.1', port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        for item in self.dir.iterdir():
            item.unlink()
        self.dir.rmdir()

    def chosen(self, inbound):
        """Outbound tags Xray chose for an inbound, from the temporary access log."""
        try:
            text = (self.dir / 'access.log').read_text()
        except FileNotFoundError:
            return []
        return re.findall(r'\[' + re.escape(inbound) + r' (?:->|>>) ([^\]\s]+)\]', text)

    def chosen_any(self):
        """Every outbound tag chosen for any inbound (includes loopback hops)."""
        try:
            text = (self.dir / 'access.log').read_text()
        except FileNotFoundError:
            return []
        return re.findall(r'\[\S+ (?:->|>>) ([^\]\s]+)\]', text)

    def error_lines(self):
        try:
            text = (self.dir / 'error.log').read_text()
        except FileNotFoundError:
            return []
        return [TOPO.redact(re.sub(r'^\S+ \S+ ', '', line)) for line in text.splitlines()]

    def errors(self):
        try:
            text = (self.dir / 'error.log').read_text()
        except FileNotFoundError:
            return {}
        kinds = {}
        for pattern, name in ((r'i/o timeout|deadline exceeded|timed? ?out', 'timeout'),
                              (r'connection refused', 'refused'),
                              (r'connection reset|broken pipe|EOF', 'reset'),
                              (r'REALITY|reality', 'reality'),
                              (r'tls:|x509|certificate', 'tls'),
                              (r'no such host|lookup .* failed|dns', 'dns'),
                              (r'blackhole|blocked', 'blackhole')):
            count = len(re.findall(pattern, text))
            if count:
                kinds[name] = count
        return kinds

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


CURL_CODES = {5: 'proxy_dns', 6: 'dns', 7: 'connect', 28: 'timeout', 35: 'tls_error', 52: 'empty_reply',
              56: 'recv', 60: 'tls_verify', 97: 'proxy_handshake'}


def curl(port, url, timeout):
    fmt = '\n%{http_code} %{time_appconnect} %{time_total}'
    run = subprocess.run(
        ['/usr/bin/curl', '-sS', '-o', '-', '--max-time', str(timeout),
         '-x', f'socks5h://127.0.0.1:{port}', '-w', fmt, url],
        capture_output=True, text=True)
    body, _, tail = run.stdout.rpartition('\n')
    parts = tail.split()
    code, tls, total = (parts + ['0', '0', '0'])[:3]
    return {'rc': run.returncode, 'error': CURL_CODES.get(run.returncode, f'curl_{run.returncode}')
            if run.returncode else None, 'http': int(code or 0), 'body': body.strip()[:64],
            'tls': float(tls), 'total': float(total)}


def is_public_ip(text):
    import ipaddress
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def warmup_seconds(profile):
    if not profile.get('observatory') and not profile.get('burstObservatory'):
        return 0
    return 8


def stages(core, client, timeout):
    a = curl(core.first, IP_ECHO, timeout)
    a['ok'] = a['rc'] == 0 and is_public_ip(a['body'])
    a['exit_is_de'] = a['body'] == EXPECTED_EXIT
    b = curl(core.first, f"https://{client['sni']}/{secrets.token_hex(8)}", timeout)
    b['ok'] = b['rc'] == 0 and b['http'] > 0
    c = curl(core.pair, IP_ECHO, timeout)
    c['ok'] = c['rc'] == 0 and c['body'] == EXPECTED_EXIT
    if not a['ok']:
        verdict = 'first_hop_' + (a['error'] or 'bad_answer')
    elif not b['ok']:
        verdict = 'de_ingress_' + (b['error'] or 'bad_answer')
    elif c['rc']:
        verdict = 'de_exit_' + c['error']
    elif not c['ok']:
        verdict = 'unexpected_exit'
    else:
        verdict = 'ok'
    return verdict, a, b, c


def fmt_stage(name, s, show_ip=False):
    state = 'ok' if s['ok'] else (s['error'] or f"answer={'DE' if s['body'] == EXPECTED_EXIT else 'other'}")
    extra = ''
    if show_ip and s['ok']:
        extra = ' exit=DE' if s['body'] == EXPECTED_EXIT else ' exit=non-DE public'
    if 'http' in s and name.startswith('B') and s['http']:
        extra += f" http={s['http']}"
    return f"{name}: {state:16} tls={s['tls']:.2f}s total={s['total']:.2f}s{extra}"


def cmd_probe(args):
    items = profiles(args.feed)
    client = json.loads(CLIENT.read_text())
    targets = [find(items, q) for q in args.titles] if args.titles else sample(items, args.sample)
    failures = 0
    for profile in targets:
        with Core(profile) as core:
            time.sleep(warmup_seconds(profile))
            verdict, a, b, c = stages(core, client, args.timeout)
            if verdict != 'ok' and warmup_seconds(profile):
                time.sleep(args.retry_wait)
                verdict, a, b, c = stages(core, client, args.timeout)
            print(f"[{profile['remarks']}] {verdict}")
            print('   ', fmt_stage('A first hop ', a, True))
            print('   ', fmt_stage('B DE ingress', b))
            print('   ', fmt_stage('C pair      ', c, True))
            used = sorted(set(core.chosen('probe-first')))
            if used:
                print('    first hop outbounds used:', ', '.join(TOPO.redact(t) for t in used))
            if verdict != 'ok' and core.errors():
                print('    core log:', core.errors())
            failures += verdict != 'ok'
    return 1 if failures else 0


def sample(items, n):
    """Representative profiles: one per distinct topology signature."""
    seen, chosen = set(), []
    for profile in items:
        r = profile['routing']
        key = (bool(r.get('balancers')), 'burstObservatory' in profile,
               any(o['protocol'] == 'loopback' and o['tag'] != TOPO.PROVIDER_TAG
                   for o in profile['outbounds']),
               any(o.get('streamSettings', {}).get('sockopt', {}).get('dialerProxy')
                   for o in profile['outbounds'] if o['tag'] != TOPO.DE_TAG))
        if key not in seen:
            seen.add(key)
            chosen.append(profile)
    return chosen[:n]


def set_address(outbound, address):
    settings = outbound.get('settings', {})
    for server in settings.get('vnext') or settings.get('servers') or [settings]:
        if 'address' in server:
            server['address'] = address
    hosts = outbound.get('streamSettings', {}).get('sockopt', {})
    hosts.pop('domainStrategy', None)


def direct_outbounds(config):
    return [o for o in config['outbounds']
            if o['tag'] != TOPO.DE_TAG and o['protocol'] in TOPO.PROXY_PROTOCOLS
            and not TOPO.dependencies(o)]


def tls_name(outbound):
    stream = outbound.get('streamSettings') or {}
    for key in ('realitySettings', 'tlsSettings'):
        name = (stream.get(key) or {}).get('serverName')
        if name:
            return name
    return None


def reach(outbound, timeout):
    """Raw reachability of each server of a direct outbound, via dokodemo-door -> freedom
    in a separate Happ core (same binary, so the same TUN exclusion as Happ's core)."""
    results = []
    proto = TOPO.l4(outbound)
    for address, port in TOPO.servers(outbound):
        local = free_port()

        def build(logdir, address=address, port=port, local=local):
            return ({'log': {'loglevel': 'warning', 'error': str(logdir / 'error.log')},
                     'inbounds': [{'tag': 'reach', 'listen': '127.0.0.1', 'port': local,
                                   'protocol': 'dokodemo-door',
                                   'settings': {'address': address, 'port': port, 'network': 'tcp'}}],
                     'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}]}, (local,))

        if proto == 'udp':
            results.append('udp endpoint: not measurable with TCP')
            continue
        with Core(None, build=build) as core:
            name = tls_name(outbound)
            start = time.time()
            if name:
                run = subprocess.run(
                    ['/usr/bin/curl', '--noproxy', '*', '-sk', '-o', '/dev/null', '--max-time', str(timeout),
                     '--connect-to', f'{name}:443:127.0.0.1:{local}', '-w', '%{time_connect} %{time_appconnect}',
                     f'https://{name}/'], capture_output=True, text=True)
                times = (run.stdout.split() + ['0', '0'])[:2]
                if run.returncode == 0 or float(times[1]) > 0:
                    state = 'tcp ok, tls ok'
                elif float(times[0]) > 0:
                    state = 'tcp ok, tls ' + CURL_CODES.get(run.returncode, f'curl_{run.returncode}')
                else:
                    state = 'tcp ' + CURL_CODES.get(run.returncode, f'curl_{run.returncode}')
            else:
                try:
                    with socket.create_connection(('127.0.0.1', local), timeout) as sock:
                        sock.settimeout(timeout)
                        sock.sendall(b'\x16\x03\x01\x00\x00')
                        state = 'tcp ok' if sock.recv(1) is not None else 'closed'
                except socket.timeout:
                    state = 'tcp ok (no reply)'
                except OSError as exc:
                    state = type(exc).__name__
            results.append(f'{state} in {time.time() - start:.2f}s')
    return results


def cmd_reach(args):
    profile = find(profiles(args.feed), args.title)
    print(f"[{profile['remarks']}]")
    try:
        chain = TOPO.verify_paired(profile)
    except TOPO.Rejected as exc:
        print('  rejected:', exc)
        return 1
    used = {(p, h, port) for p, h, port in chain['endpoints']}
    failures = 0
    for outbound in direct_outbounds(profile):
        if not any(h == s[0] for _, h, _ in used for s in TOPO.servers(outbound)):
            continue
        for line in reach(outbound, args.timeout):
            failures += 'tls ok' not in line and 'tcp ok (' not in line and 'udp' not in line
            print(f"  {TOPO.redact(outbound['tag'])} ({outbound['protocol']}/"
                  f"{(outbound.get('streamSettings') or {}).get('network', 'raw')}): {line}")
    return 1 if failures else 0


def cmd_failover(args):
    items = profiles(args.feed)
    client = json.loads(CLIENT.read_text())
    profile = find(items, args.title)
    print(f"[{profile['remarks']}]")
    with Core(profile) as core:
        time.sleep(warmup_seconds(profile))
        for _attempt in range(3):  # tolerate a transient node error
            verdict, a, b, c = stages(core, client, args.timeout)
            if verdict == 'ok':
                break
            time.sleep(2)
        used = core.chosen_any()
    by_tag = {o['tag']: o for o in profile['outbounds']}
    print('  baseline:', verdict, fmt_stage('A', a, True), '|', fmt_stage('C', c, True))
    proxies = [t for t in used if by_tag.get(t, {}).get('protocol') in TOPO.PROXY_PROTOCOLS
               and t != TOPO.DE_TAG]
    if verdict != 'ok' or not proxies:
        print('  baseline must pass before failover can be measured')
        return 1
    primary = proxies[-1]
    # Break the endpoint the primary path actually dials (follow dialerProxy chain).
    victims, tag = [], primary
    while tag in by_tag:
        victims.append(tag)
        deps = TOPO.dependencies(by_tag[tag])
        if not deps:
            break
        tag = deps[0]
    broken = [t for t in victims if by_tag[t]['protocol'] in TOPO.PROXY_PROTOCOLS][-1:]
    if not broken:
        print('  primary has no direct proxy endpoint to break')
        return 1

    def break_primary(config):
        for outbound in config['outbounds']:
            if outbound['tag'] in broken:
                set_address(outbound, UNREACHABLE)

    t0 = time.time()
    with Core(profile, break_primary) as core:
        wait = args.switch_wait if warmup_seconds(profile) else 0
        deadline = t0 + wait + args.timeout * 2
        verdict = 'not_run'
        while True:
            verdict, a, b, c = stages(core, client, args.timeout)
            if verdict == 'ok' or time.time() > deadline:
                break
            time.sleep(3)
        reserve = [t for t in core.chosen_any() if t != primary and t != TOPO.DE_TAG
                   and by_tag.get(t, {}).get('protocol') in TOPO.PROXY_PROTOCOLS]
    print(f'  primary endpoint broken ({len(broken)} outbound): {verdict} after {time.time() - t0:.0f}s;',
          'reserve used' if reserve else 'no reserve observed', '|', fmt_stage('C', c, True))
    ok = verdict == 'ok'

    def break_all(config):
        for outbound in direct_outbounds(config):
            set_address(outbound, UNREACHABLE)

    with Core(profile, break_all) as core:
        time.sleep(warmup_seconds(profile))
        verdict, a, b, c = stages(core, client, args.timeout)
    leaked = any(s['rc'] == 0 and is_public_ip(s['body']) for s in (a, c))
    print(f'  all {len(direct_outbounds(profile))} first-hop endpoints broken:',
          'FAILS CLOSED' if not leaked else 'LEAK: got a public IP', '|',
          fmt_stage('A', a), '|', fmt_stage('C', c))
    return 0 if ok and not leaked else 1


def core_test(profile):
    if not CORE.is_file():
        return None
    run = subprocess.run([str(CORE), 'run', '-test', '-c', 'stdin:'], input=json.dumps(profile),
                         text=True, capture_output=True, timeout=15, env=CORE_ENV)
    if run.returncode == 0:
        return 'ok'
    lines = [line for line in (run.stdout + run.stderr).splitlines() if 'Failed' in line]
    return 'xray: ' + TOPO.redact(lines[-1] if lines else f'rc={run.returncode}')


def cmd_snapshot(args):
    items = profiles(args.feed)
    bad = 0
    for profile in items:
        try:
            info = TOPO.verify_paired(profile)
            structural = 'ok'
        except TOPO.Rejected as exc:
            info, structural = None, f'rejected: {exc}'
        core = core_test(profile) or 'core missing'
        ok = structural == 'ok' and core == 'ok'
        bad += not ok
        if not ok or args.verbose:
            detail = f" first_hops={len(info['endpoints'])}" if info else ''
            print(f"{'OK ' if ok else 'BAD'} [{profile['remarks']}] {structural}; {core}{detail}")
    print(f'profiles={len(items)} bad={bad} core={"present" if CORE.is_file() else "missing"}')
    return 1 if bad else 0


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def cmd_pf(args):
    repo = sha256(GUARD_REPO)
    try:
        installed = sha256(GUARD_INSTALLED)
    except OSError:
        installed = None
    print('Installed copy:', 'missing' if not installed else
          ('matches repository' if installed == repo else 'DIFFERS from repository'),
          f'(repo {repo[:12]}, installed {(installed or "-")[:12]})')
    print('Guard marker:', 'present' if GUARD_MARKER.exists() else 'absent')
    run = subprocess.run(['/usr/bin/sudo', '-n', str(GUARD_INSTALLED), 'status'],
                         capture_output=True, text=True)
    if 'password' in run.stderr or run.returncode not in (0, 1):
        print('Guard state: unknown without sudo (run: sudo', GUARD_INSTALLED, 'status)')
    else:
        print('Guard state:', ' / '.join(run.stdout.split('\n')).strip(' /'))
    guard = load('pair_guard', GUARD_REPO)
    try:
        allowed = {(p, ip, port) for p, ip, port in guard.endpoints(Path(args.feed))}
    except Exception as exc:  # report only the class: messages may contain hosts
        print('Allowlist from current snapshot: failed', type(exc).__name__)
        return 1
    print(f'Allowlist from current snapshot (repo guard logic): {len(allowed)} entries')
    items = profiles(args.feed)
    targets = [find(items, q) for q in args.titles] if args.titles else items
    missing_total = 0
    for profile in targets:
        missing = 0
        for proto, host, port in guard.direct_targets(profile):
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except socket.gaierror:
                missing += 1
                continue
            ips = {i[4][0] for i in infos}
            if not any((proto, ip, port) in allowed for ip in ips):
                missing += 1
        missing_total += missing
        if missing or args.titles:
            print(f"  [{profile['remarks']}] first hops not covered: {missing}"
                  + (' -> pf_would_block' if missing else ''))
    return 1 if missing_total else 0


def cmd_delivery(args):
    current = sha256(args.feed)[:12]
    mtime = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(Path(args.feed).stat().st_mtime))
    print(f'Published snapshot: sha {current}, written {mtime}')
    served = None
    try:
        for line in FEED_LOG.read_text().splitlines():
            if 'client=other' in line:
                continue  # manual requests, not Happ
            match = re.search(r'\[(.+?)\].*status=200(?: client=\w+)?(?: sha=(\w+))?', line)
            if match:
                served = match.groups()
    except FileNotFoundError:
        pass
    if served:
        when = time.strptime(served[0], '%d/%b/%Y %H:%M:%S')
        print(f'Last feed request: {time.strftime("%Y-%m-%d %H:%M:%S", when)}'
              f' sha {served[1] or "not logged (old feed server)"}')
    try:
        with sqlite3.connect(f'file:{HAPP_SUBS}?mode=ro', uri=True) as db:
            updated = db.execute('select max(updated_at) from subscriptions').fetchone()[0]
        print('Happ subscription store updated:', updated.replace('T', ' '))
    except sqlite3.Error as exc:
        updated = None
        print('Happ subscription store unreadable:', type(exc).__name__)
    if served and served[1] == current and updated:
        fetched = time.mktime(time.strptime(served[0], '%d/%b/%Y %H:%M:%S'))
        stored = time.mktime(time.strptime(updated, '%Y-%m-%dT%H:%M:%S'))
        published = Path(args.feed).stat().st_mtime
        ok = fetched >= published - 1 and stored >= fetched - 1
        print('Delivery:', 'Happ fetched and stored the current snapshot' if ok
              else 'current snapshot not yet stored by Happ')
        return 0 if ok else 1
    print('Delivery: unconfirmed (no feed request with the current sha yet)')
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--feed', default=str(FEED))
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('snapshot')
    p.add_argument('-v', '--verbose', action='store_true')
    p = sub.add_parser('probe')
    p.add_argument('titles', nargs='*')
    p.add_argument('--sample', type=int, default=5)
    p.add_argument('--timeout', type=int, default=12)
    p.add_argument('--retry-wait', type=int, default=10)
    p = sub.add_parser('reach')
    p.add_argument('title')
    p.add_argument('--timeout', type=int, default=6)
    p = sub.add_parser('failover')
    p.add_argument('title')
    p.add_argument('--timeout', type=int, default=10)
    p.add_argument('--switch-wait', type=int, default=60,
                   help='upper bound for observatory to mark the primary dead')
    p = sub.add_parser('pf')
    p.add_argument('titles', nargs='*')
    sub.add_parser('delivery')
    args = parser.parse_args()
    if args.command in ('probe', 'failover'):
        load_config()
    if args.command in ('probe', 'failover', 'reach') and not CORE.is_file():
        raise SystemExit('Happ core not found')
    handler = {'snapshot': cmd_snapshot, 'probe': cmd_probe, 'failover': cmd_failover,
               'pf': cmd_pf, 'delivery': cmd_delivery, 'reach': cmd_reach}[args.command]
    sys.exit(handler(args))


if __name__ == '__main__':
    main()
