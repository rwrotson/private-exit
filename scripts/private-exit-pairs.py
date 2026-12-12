#!/usr/bin/env python3
"""Build a local Happ JSON subscription with a German second hop.

Stages, each with its own error class in the log and in pairs-status.json:
  fetch    -> per source; failure keeps that source's cached entries
  convert  -> per profile; topology analysis (scripts/private_exit_topology.py)
  validate -> per profile; invariants + `xray run -test` with Happ's core
  publish  -> atomic replace; previous snapshot kept as paired-subscription.prev.json

The source URLs and generated subscription contain credentials. Never log them.
Usage: private-exit-pairs.py [--rollback]
"""
import base64
import contextlib
import fcntl
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import private_exit_topology as topo  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PRIVATE = ROOT / 'secrets/private-exit'
SOURCES = PRIVATE / 'subscriptions.txt'
CLIENT = PRIVATE / 'https-client.json'
OUTPUT = PRIVATE / 'paired-subscription.json'
HAPP = Path('/Applications/Happ.app/Contents')
CORE = topo.HAPP_CORE
MAX_FEED_BYTES = 5_000_000
DOWNGRADE_TTL = 72 * 3600  # keep a cached full JSON this long after a source falls back to URIs
PROXY_PROTOCOLS = set(topo.PROXY_PROTOCOLS)
# Local denylist for provider service profiles (all-in-one, per-service, routing-only).
# Structural checks reject profiles without a proxy path regardless of name.
SKIP_TITLE = re.compile(
    r'авто|auto|gemini|торрент|torrent|youtube|ютуб|белые списки|госуслуг|'
    r'protocol|протокол|резерв|reserve', re.I)

Rejected = topo.Rejected
paired_config = topo.paired_config
paired_native = topo.paired_native
field_rule = topo.field_rule
is_native = topo.is_native
build_pair = topo.build_pair


def paths():
    return {'cache': OUTPUT.with_name('paired-source-cache.json'),
            'overrides': OUTPUT.with_name('paired-overrides.json'),
            'status': OUTPUT.with_name('pairs-status.json'),
            'prev': OUTPUT.with_name('paired-subscription.prev.json'),
            'lock': OUTPUT.with_suffix('.lock')}


def log(message):
    print(time.strftime('%Y-%m-%dT%H:%M:%S ') + message, file=sys.stderr)


def decode_feed(data):
    text = data.decode('utf-8-sig').strip()
    try:
        value = json.loads(text)
        if isinstance(value, dict) and 'outbounds' in value:
            return [value]
        if isinstance(value, list):
            return value
    except json.JSONDecodeError:
        pass
    if not any(x in text for x in ('://', '\n')):
        text = base64.b64decode(text + '=' * (-len(text) % 4)).decode()
    lines = [x.strip() for x in text.splitlines() if x.strip() and not x.startswith('#')]
    if not any('://' in line for line in lines):
        raise ValueError('Unsupported subscription format')
    return lines


def value(query, key, default=''):
    return query.get(key, [default])[0]


def parse_node(link):
    parsed = urllib.parse.urlsplit(link)
    title = urllib.parse.unquote(parsed.fragment) or parsed.hostname or 'server'
    if SKIP_TITLE.search(title):
        return None
    q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    scheme = parsed.scheme.lower()
    if scheme == 'vless':
        settings = {'address': parsed.hostname, 'port': parsed.port,
                    'id': urllib.parse.unquote(parsed.username or ''),
                    'encryption': value(q, 'encryption', 'none')}
        if value(q, 'flow'):
            settings['flow'] = value(q, 'flow')
        outbound = {'tag': 'first-hop', 'protocol': 'vless', 'settings': settings}
        method = value(q, 'type', 'tcp').lower()
        security = value(q, 'security', 'none')
        stream = {'network': {'tcp': 'raw', 'ws': 'ws', 'grpc': 'grpc',
                              'xhttp': 'xhttp'}.get(method, method),
                  'security': security}
        if security == 'reality':
            stream['realitySettings'] = {
                'serverName': value(q, 'sni'), 'fingerprint': value(q, 'fp', 'chrome'),
                'password': value(q, 'pbk'), 'shortId': value(q, 'sid')}
        elif security == 'tls':
            stream['tlsSettings'] = {'serverName': value(q, 'sni', parsed.hostname),
                                     'fingerprint': value(q, 'fp', 'chrome')}
            if value(q, 'alpn'):
                stream['tlsSettings']['alpn'] = value(q, 'alpn').split(',')
        else:
            raise Rejected('unprotected_vless')
        if method == 'ws':
            stream['wsSettings'] = {'path': value(q, 'path', '/'),
                                    'headers': {'Host': value(q, 'host', parsed.hostname)}}
        elif method == 'grpc':
            stream['grpcSettings'] = {'serviceName': value(q, 'serviceName')}
        elif method == 'xhttp':
            stream['xhttpSettings'] = {'path': value(q, 'path', '/'),
                                       'mode': value(q, 'mode', 'auto')}
            if value(q, 'host'):
                stream['xhttpSettings']['host'] = value(q, 'host')
        elif method != 'tcp':
            raise Rejected('unsupported_transport', method)
        outbound['streamSettings'] = stream
    elif scheme in ('trojan',):
        outbound = {'tag': 'first-hop', 'protocol': 'trojan',
                    'settings': {'address': parsed.hostname, 'port': parsed.port,
                                 'password': urllib.parse.unquote(parsed.username or '')},
                    'streamSettings': {'network': value(q, 'type', 'raw'), 'security': 'tls',
                                       'tlsSettings': {'serverName': value(q, 'sni', parsed.hostname)}}}
    elif scheme in ('hysteria2', 'hy2'):
        outbound = {'tag': 'first-hop', 'protocol': 'hysteria',
                    'settings': {'version': 2, 'address': parsed.hostname, 'port': parsed.port},
                    'streamSettings': {'network': 'hysteria', 'security': 'tls',
                                       'tlsSettings': {'serverName': value(q, 'sni', parsed.hostname)},
                                       'hysteriaSettings': {'version': 2,
                                                            'auth': urllib.parse.unquote(parsed.username or '')}}}
    elif scheme == 'ss':
        authority = parsed.netloc
        if '@' in authority:
            credential, address = authority.rsplit('@', 1)
            if ':' not in credential:
                credential = base64.urlsafe_b64decode(
                    credential + '=' * (-len(credential) % 4)).decode()
        else:
            credential, address = base64.urlsafe_b64decode(
                authority + '=' * (-len(authority) % 4)).decode().rsplit('@', 1)
        method, password = credential.split(':', 1)
        host = urllib.parse.urlsplit('ss://' + address)
        outbound = {'tag': 'first-hop', 'protocol': 'shadowsocks',
                    'settings': {'address': host.hostname, 'port': host.port,
                                 'method': method, 'password': password}}
    else:
        raise Rejected('unsupported_protocol', scheme)
    return title, outbound


def origin(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Expected HTTPS subscription URL')
    return parsed.hostname, parsed.port or 443


class SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        if origin(request.full_url) != origin(new_url):
            raise ValueError('Cross-origin redirect refused')
        return super().redirect_request(request, fp, code, message, headers, new_url)


def happ_user_agent():
    try:
        version = subprocess.check_output(
            ['/usr/bin/plutil', '-extract', 'CFBundleShortVersionString', 'raw',
             str(HAPP / 'Info.plist')], stderr=subprocess.DEVNULL, text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        version = '1.0'
    return 'Happ/' + version


def fetch_links(url):
    origin(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), SameOriginRedirect())
    request = urllib.request.Request(url, headers={'User-Agent': happ_user_agent()})
    with opener.open(request, timeout=20) as response:
        body = response.read(MAX_FEED_BYTES + 1)
    if len(body) > MAX_FEED_BYTES:
        raise ValueError('Subscription exceeds size limit')
    return decode_feed(body)


def fetch_error(exc):
    """A loggable class for a fetch failure: never the URL or the server's message."""
    import errno as errno_names
    import http.client
    reason = exc
    for _ in range(4):  # unwrap nested URLError(reason=URLError(...))
        if isinstance(reason, urllib.error.HTTPError):
            return f'HTTP {reason.code}'
        if isinstance(reason, urllib.error.URLError) and not isinstance(reason.reason, str):
            reason = reason.reason
        else:
            break
    if isinstance(reason, urllib.error.URLError):
        return 'url error'
    if isinstance(reason, socket.gaierror):
        return 'DNS resolution failed'
    if isinstance(reason, ssl.SSLCertVerificationError):
        return 'TLS certificate rejected'
    if isinstance(reason, ssl.SSLError):
        return 'TLS error'
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return 'timeout'
    if isinstance(reason, http.client.RemoteDisconnected):
        return 'server closed connection'
    if isinstance(reason, http.client.HTTPException):
        return 'invalid HTTP response'
    if isinstance(reason, ValueError):
        return str(reason) if str(reason) in {'Cross-origin redirect refused',
                                             'Subscription exceeds size limit',
                                             'Unsupported subscription format'} else 'invalid response'
    if isinstance(reason, OSError) and reason.errno is not None:
        return f'{type(reason).__name__} ({errno_names.errorcode.get(reason.errno, reason.errno)})'
    return type(reason).__name__


def write_private_bytes(path, data):
    with tempfile.NamedTemporaryFile(mode='wb', dir=path.parent, prefix=path.name + '.',
                                     delete=False) as handle:
        temp = Path(handle.name)
        try:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            os.chmod(temp, 0o600)
            os.replace(temp, path)
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temp.unlink(missing_ok=True)


def write_private_json(path, data):
    write_private_bytes(path, (json.dumps(data, ensure_ascii=False, separators=(',', ':')) + '\n').encode())


def read_optional_json(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}


@contextlib.contextmanager
def locked():
    """Serialize refresh, pilot --publish and rollback."""
    with os.fdopen(os.open(paths()['lock'], os.O_CREAT | os.O_RDWR, 0o600), 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def reason_of(exc):
    if isinstance(exc, Rejected):
        return 'convert:' + exc.code
    if isinstance(exc, ValueError) and str(exc) in ('Missing endpoint', 'Missing native profile name'):
        return 'convert:' + str(exc).lower().replace(' ', '_')
    return 'convert:' + type(exc).__name__


def try_pair(title, node, client):
    config = build_pair(title, node, client)
    topo.verify_paired(config)
    return config


def source_nodes(links, previous, client, source_index, native_at=None, now=None, report=None):
    """Valid (title, node) entries of one fetched source.

    An invalid entry falls back to the previous valid version of the same title in
    this source. A full JSON entry replaced by a URI keeps the cached JSON while the
    downgrade is younger than DOWNGRADE_TTL.
    """
    now = time.time() if now is None else now
    report = {} if report is None else report
    details = report.setdefault('profiles', [])
    cached = dict(previous)
    nodes, seen, counts = [], set(), {}

    def note(title, state, reason=None):
        counts[state] = counts.get(state, 0) + 1
        entry = {'source': source_index, 'title': title, 'state': state}
        if reason:
            entry['reason'] = reason
        details.append(entry)

    def fallback(title, reason):
        node = cached.get(title)
        if node is not None:
            try:
                try_pair(title, node, client)
            except (ValueError, KeyError, TypeError, AttributeError, IndexError):
                node = None
        if node is None:
            note(title, 'rejected', reason)
        else:
            note(title, 'kept_previous', reason)
        return node

    for entry in links:
        title = None
        try:
            if is_native(entry):
                title = entry.get('remarks')
                if not isinstance(title, str) or not title.strip():
                    raise ValueError('Missing native profile name')
                if SKIP_TITLE.search(title):
                    note(title, 'skipped', 'denylist')
                    continue
                node = entry
            elif isinstance(entry, str):
                title = urllib.parse.unquote(urllib.parse.urlsplit(entry).fragment) or None
                parsed = parse_node(entry)
                if parsed is None:
                    note(title, 'skipped', 'denylist')
                    continue
                title, node = parsed
                if not node['settings'].get('address') or not node['settings'].get('port'):
                    raise ValueError('Missing endpoint')
            else:
                raise Rejected('unknown_entry_format')
            if title in seen:
                note(title, 'skipped', 'duplicate_in_source')
                continue
            state = 'fresh'
            if not is_native(node) and is_native(cached.get(title)):
                if native_at and now - native_at < DOWNGRADE_TTL:
                    node, state = cached[title], 'format_downgrade_cached'
                else:
                    state = 'format_downgrade'
            try_pair(title, node, client)
            note(title, state)
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
            if not isinstance(title, str):
                note(None, 'rejected', reason_of(exc))
                continue
            node = fallback(title, reason_of(exc))
            if node is None or title in seen:
                continue
        nodes.append((title, node))
        seen.add(title)
    bad = {k: v for k, v in counts.items() if k not in ('fresh',)}
    if bad:
        log(f'source {source_index}: ' + ', '.join(f'{k}={v}' for k, v in sorted(bad.items())))
    if not nodes:
        raise ValueError('Empty source')
    return nodes


def load_cache(path):
    raw = read_optional_json(path)
    if raw.get('version') == 2:
        return raw['sources']
    mtime = path.stat().st_mtime if path.exists() else None
    return {sid: {'entries': entries,
                  'native_at': mtime if any(is_native(n) for _, n in entries) else None}
            for sid, entries in raw.items()}


def load_overrides(path):
    """{title: (mode, node)}; plain legacy values mean mode 'fallback'."""
    result = {}
    for title, entry in read_optional_json(path).items():
        if isinstance(entry, dict) and set(entry) == {'mode', 'node'}:
            if entry['mode'] not in ('fallback', 'replace'):
                raise ValueError('Unknown override mode')
            result[title] = (entry['mode'], entry['node'])
        else:
            result[title] = ('fallback', entry)
    return result


def gate(profiles, previous):
    """Validate every built profile with Happ's core; fall back to the previous published one."""
    old = {p.get('remarks'): p for p in previous} if isinstance(previous, list) else {}

    def check(profile):
        try:
            topo.verify_paired(profile)
        except Rejected as exc:
            return 'validate:' + exc.code
        result = topo.core_test(profile, CORE)
        return None if result in (None, 'ok') else 'validate:' + result

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(check, profiles))
    accepted, notes = [], []
    for profile, reason in zip(profiles, results):
        if reason is None:
            accepted.append(profile)
            continue
        previous_profile = old.get(profile['remarks'])
        if previous_profile is not None and check(previous_profile) is None:
            accepted.append(previous_profile)
            notes.append({'remarks': profile['remarks'], 'state': 'kept_previous', 'reason': reason})
        else:
            notes.append({'remarks': profile['remarks'], 'state': 'rejected', 'reason': reason})
    return accepted, notes


def refresh():
    with locked():
        refresh_locked()


def refresh_locked():
    files = paths()
    urls = [x.strip() for x in SOURCES.read_text().splitlines()
            if x.strip() and not x.startswith('#')]
    if not urls or not all(x.startswith('https://') for x in urls):
        raise ValueError('Expected HTTPS subscription URLs')
    client = json.loads(CLIENT.read_text())
    cache = load_cache(files['cache'])
    overrides = load_overrides(files['overrides'])
    now = time.time()
    status = {'generated_at': time.strftime('%Y-%m-%dT%H:%M:%S'), 'core': CORE.is_file(),
              'sources': [], 'profiles': [], 'overrides': [], 'publish': None}
    updated, collected, fresh = {}, [], 0
    for source_index, url in enumerate(dict.fromkeys(urls)):
        source_id = hashlib.sha256(url.encode()).hexdigest()
        previous = cache.get(source_id) or {'entries': [], 'native_at': None}
        report = {'index': source_index}
        entries, native_at = previous['entries'], previous.get('native_at')
        try:
            links = fetch_links(url)
        except (ValueError, OSError) as exc:
            report['fetch'] = fetch_error(exc)
            log(f'source {source_index}: fetch failed ({report["fetch"]}); using cached entries')
        else:
            report['fetch'] = 'ok'
            report['format'] = ('native' if all(is_native(x) for x in links) else
                                'uri' if all(isinstance(x, str) for x in links) else 'mixed')
            try:
                entries = source_nodes(links, previous['entries'], client, source_index,
                                       native_at, now, report)
            except (ValueError, KeyError, TypeError) as exc:
                report['convert'] = 'empty source' if str(exc) == 'Empty source' else type(exc).__name__
                log(f'source {source_index}: no valid profiles ({report["convert"]}); using cached entries')
                entries = previous['entries']
            else:
                fresh += 1
                if any(is_native(x) for x in links):
                    native_at = now
                downgraded = [p for p in report.get('profiles', [])
                              if p['state'].startswith('format_downgrade')]
                if downgraded:
                    log(f'source {source_index}: full JSON replaced by URI for {len(downgraded)} profiles')
        report['entries'] = len(entries)
        status['profiles'] += report.pop('profiles', [])
        status['sources'].append(report)
        if entries:
            updated[source_id] = {'entries': entries, 'native_at': native_at}
            collected += [(source_index, title, node) for title, node in entries]

    # Same title from different providers: keep both, suffix all but the first source.
    first_source = {}
    for source_index, title, _node in collected:
        first_source.setdefault(title, source_index)
    named = {}
    for source_index, title, node in collected:
        name = title if first_source[title] == source_index else f'{title} [{source_index + 1}]'
        # Raw names belong to their first source. Allocate generated names around them.
        base, extra = name, 2
        if first_source[title] != source_index:
            while name in first_source or name in named:
                name = f'{base} ({extra})'
                extra += 1
        named[name] = node
    collisions = sum(1 for (i, t, _n) in collected if first_source[t] != i)
    if collisions:
        log(f'publish: {collisions} profile names shared between sources were suffixed')

    for title, (mode, node) in overrides.items():
        provider = named.get(title)
        if mode == 'fallback' and is_native(provider):
            status['overrides'].append({'title': title, 'mode': mode, 'state': 'shadowed_by_provider_json'})
            continue
        try:
            try_pair(title, node, client)
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
            status['overrides'].append({'title': title, 'mode': mode, 'state': 'rejected',
                                        'reason': reason_of(exc)})
            continue
        named[title] = node
        status['overrides'].append({'title': title, 'mode': mode, 'state': 'applied'})

    published = read_optional_json(OUTPUT)
    if not fresh and not cache and published:
        raise ValueError('No source refreshed and no cache; keeping the published subscription')
    built = []
    for title, node in named.items():
        try:
            built.append(build_pair(title, node, client))
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
            status['profiles'].append({'title': title, 'state': 'rejected', 'reason': reason_of(exc)})
    result, notes = gate(built, published)
    status['profiles'] += notes
    if isinstance(published, list):
        # Providers reorder their lists; keep Happ's list stable so an unchanged
        # snapshot is byte-identical and is not republished.
        rank = {p.get('remarks'): i for i, p in enumerate(published)}
        result.sort(key=lambda p: (p['remarks'] not in rank, rank.get(p['remarks'], 0)))
    if not result:
        raise ValueError('Refusing to publish an empty paired subscription')
    if fresh:
        write_private_json(files['cache'], {'version': 2, 'sources': updated})
    if published != result:
        if OUTPUT.exists():
            write_private_bytes(files['prev'], OUTPUT.read_bytes())
        write_private_json(OUTPUT, result)
        status['publish'] = 'published'
    else:
        status['publish'] = 'unchanged'
    status['snapshot_sha256'] = hashlib.sha256(OUTPUT.read_bytes()).hexdigest()
    status['count'] = len(result)
    write_private_json(files['status'], status)
    summary = (f'paired={len(result)} fresh_sources={fresh} cached_sources={len(updated) - fresh} '
               f'publish={status["publish"]} sha={status["snapshot_sha256"][:12]}')
    print(summary)
    log(summary)
    if not fresh and status['publish'] == 'unchanged':
        raise ValueError('No source refreshed; keeping the published subscription')


def rollback():
    files = paths()
    with locked():
        if not files['prev'].exists():
            raise SystemExit('No previous snapshot to roll back to')
        previous = files['prev'].read_bytes()
        json.loads(previous)
        current = OUTPUT.read_bytes() if OUTPUT.exists() else None
        write_private_bytes(OUTPUT, previous)
        if current is not None:
            write_private_bytes(files['prev'], current)
    log('rollback: restored previous snapshot sha=' + hashlib.sha256(previous).hexdigest()[:12])


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['--rollback']:
            rollback()
        else:
            refresh()
    except Exception as exc:
        message = str(exc) if isinstance(exc, ValueError) and str(exc).startswith(
            ('No source refreshed', 'Refusing', 'Expected HTTPS')) else type(exc).__name__
        log(f'pair refresh failed ({message})')
        sys.exit(1)
