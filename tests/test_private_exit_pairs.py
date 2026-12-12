import base64
import copy
import importlib.util
import json
import urllib.error
from io import BytesIO
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/private-exit-pairs.py'
SPEC = importlib.util.spec_from_file_location('private_exit_pairs', SCRIPT)
PAIR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PAIR)


@pytest.fixture(autouse=True)
def no_core(monkeypatch, tmp_path):
    # Unit fixtures use placeholder credentials; the real-core gate has its own tests.
    monkeypatch.setattr(PAIR, 'CORE', tmp_path / 'no-core')


def test_vless_reality_only_dials_germany_through_first_hop():
    parsed = PAIR.parse_node(
        'vless://00000000-0000-4000-8000-000000000001@first.example:443'
        '?security=reality&type=tcp&sni=cover.example&pbk=public&sid=abcd'
        '#Finland')
    result = PAIR.paired_config(
        *parsed, {'server': 'de.example', 'port': 443,
                  'uuid': '00000000-0000-4000-8000-000000000002',
                  'path': '/de/test', 'sni': 'de.example'})
    assert [x['tag'] for x in result['outbounds']] == ['de-exit', 'first-hop']
    assert result['outbounds'][0]['streamSettings']['sockopt']['dialerProxy'] == 'first-hop'
    assert result['outbounds'][1]['streamSettings']['realitySettings']['serverName'] == 'cover.example'
    assert result['routing']['rules'] == []


def test_decodes_both_subscription_formats_and_skips_special_profiles():
    links = ['vless://id@one.example:443?security=reality#Finland',
             'vless://id@two.example:443?security=reality#Auto+selection']
    assert PAIR.decode_feed(json.dumps(links).encode()) == links
    assert PAIR.decode_feed(base64.b64encode('\n'.join(links).encode())) == links
    assert PAIR.parse_node(links[1]) is None


def test_paired_config_keeps_a_verified_cascade():
    provider = {'tag': 'provider-exit', 'protocol': 'vless',
                'streamSettings': {'sockopt': {'dialerProxy': 'first-hop'}}}
    transit = {'tag': 'first-hop', 'protocol': 'vless'}
    paired = PAIR.paired_config('Cascade', [provider, transit], {
        'server': 'de.example', 'port': 443, 'uuid': 'id', 'sni': 'de.example', 'path': '/'})
    assert paired['outbounds'][0]['streamSettings']['sockopt']['dialerProxy'] == 'provider-exit'
    assert paired['outbounds'][1:] == [provider, transit]


def test_shadowsocks_and_hysteria2_sources():
    ss_auth = base64.urlsafe_b64encode(b'aes-128-gcm:secret').decode().rstrip('=')
    _, ss = PAIR.parse_node(f'ss://{ss_auth}@first.example:8388#France')
    _, hy = PAIR.parse_node('hysteria2://secret@first.example:443?sni=cover.example#Japan')
    assert ss['protocol'] == 'shadowsocks'
    assert ss['settings']['password'] == 'secret'
    assert hy['protocol'] == 'hysteria'
    assert hy['streamSettings']['hysteriaSettings']['auth'] == 'secret'


def test_xhttp_source_preserves_the_transport_host():
    _, outbound = PAIR.parse_node(
        'vless://id@edge.example:443?security=tls&type=xhttp'
        '&sni=tls.example&host=http.example&path=%2Fstream#Poland')
    stream = outbound['streamSettings']
    assert stream['tlsSettings']['serverName'] == 'tls.example'
    assert stream['xhttpSettings']['host'] == 'http.example'


def test_fetch_requests_native_json_and_restricts_redirects(monkeypatch):
    profile = {'remarks': 'Finland', 'outbounds': []}

    class Opener:
        def open(self, request, timeout):
            assert request.get_header('User-agent') == 'Happ/2.16.2'
            return BytesIO(json.dumps([profile]).encode())

    monkeypatch.setattr(PAIR, 'happ_user_agent', lambda: 'Happ/2.16.2')
    monkeypatch.setattr(PAIR.urllib.request, 'build_opener', lambda *_: Opener())
    assert PAIR.fetch_links('https://example.test/sub') == [profile]
    request = PAIR.urllib.request.Request('https://example.test/sub')
    redirect = PAIR.SameOriginRedirect()
    assert redirect.redirect_request(request, None, 301, '', {}, 'https://example.test:443/new')
    with pytest.raises(ValueError, match='Cross-origin redirect refused'):
        redirect.redirect_request(request, None, 301, '', {}, 'https://other.test/new')
    with pytest.raises(ValueError, match='Cross-origin redirect refused'):
        redirect.redirect_request(request, None, 301, '', {}, 'https://example.test:8443/new')


def test_native_pair_routes_clients_through_de_and_retains_internal_balancing():
    source = {'outbounds': [
        {'tag': 'primary-a', 'protocol': 'vless', 'settings': {'address': 'a.example', 'port': 443}},
        {'tag': 'dispatch', 'protocol': 'loopback', 'settings': {'inboundTag': 'reserve'}},
        {'tag': 'direct', 'protocol': 'freedom'},
    ], 'routing': {
        'rules': [
            {'type': 'field', 'inboundTag': ['reserve'], 'outboundTag': 'primary-a'},
            {'type': 'field', 'domain': ['example.test'], 'outboundTag': 'direct'},
            {'type': 'field', 'network': 'tcp,udp', 'balancerTag': 'select'},
        ],
        'balancers': [{'tag': 'select', 'selector': ['primary-'], 'fallbackTag': 'dispatch'}],
    }, 'observatory': {'subjectSelector': ['primary-']}}
    result = PAIR.paired_native('Finland', source, {
        'server': 'de.example', 'port': 443, 'uuid': 'id', 'sni': 'de.example', 'path': '/'})
    assert result['outbounds'][0]['streamSettings']['sockopt']['dialerProxy'] == 'paired-provider'
    # The freedom outbound is only used by a client domain rule: pruned, never dialed.
    assert 'direct' not in {o['tag'] for o in result['outbounds']}
    assert result['outbounds'][-1]['tag'] == 'paired-block'
    assert result['routing']['balancers'] == source['routing']['balancers']
    assert result['routing']['rules'][:3] == [
        PAIR.field_rule(['http', 'socks'], outboundTag='de-exit'),
        PAIR.field_rule(['paired-internal'], balancerTag='select'),
        PAIR.field_rule(['reserve'], outboundTag='primary-a'),
    ]
    assert result['routing']['rules'][-1]['outboundTag'] == 'paired-block'
    assert result['observatory'] == source['observatory']


def test_source_failure_uses_its_cache_and_does_not_block_other_sources(tmp_path, monkeypatch, capsys):
    sources = tmp_path / 'sources.txt'
    sources.write_text('https://first.test/sub\nhttps://second.test/sub\n')
    client = tmp_path / 'client.json'
    client.write_text(json.dumps({'server': 'de.example', 'port': 443,
                                  'uuid': 'id', 'sni': 'de.example', 'path': '/'}))
    output = tmp_path / 'paired.json'
    monkeypatch.setattr(PAIR, 'SOURCES', sources)
    monkeypatch.setattr(PAIR, 'CLIENT', client)
    monkeypatch.setattr(PAIR, 'OUTPUT', output)

    old = {
        'https://first.test/sub': ['vless://id@one.example:443?security=reality#Finland'],
        'https://second.test/sub': ['vless://id@two.example:443?security=reality#Poland'],
    }
    monkeypatch.setattr(PAIR, 'fetch_links', old.__getitem__)
    PAIR.refresh()

    def fetch(url):
        if 'first' in url:
            raise OSError('private URL')
        return ['vless://id@new.example:443?security=reality#Poland']

    monkeypatch.setattr(PAIR, 'fetch_links', fetch)
    PAIR.refresh()
    snapshot = output.read_text()
    profiles = json.loads(snapshot)
    assert [profile['remarks'] for profile in profiles] == ['Finland → DE', 'Poland → DE']
    assert [profile['outbounds'][1]['settings']['address'] for profile in profiles] == [
        'one.example', 'new.example',
    ]
    assert 'private URL' not in capsys.readouterr().err

    monkeypatch.setattr(PAIR, 'fetch_links', lambda url: ['unsupported://node'])
    with pytest.raises(ValueError, match='No source refreshed'):
        PAIR.refresh()
    assert output.read_text() == snapshot

    # A cached snapshot stays complete even when a local override changes offline.
    override = PAIR.parse_node('vless://id@override.test:443?security=reality#Finland')[1]
    (tmp_path / 'paired-overrides.json').write_text(json.dumps({'Finland': override}))
    PAIR.refresh()
    assert [profile['outbounds'][1]['settings']['address'] for profile in json.loads(output.read_text())] == [
        'override.test', 'new.example',
    ]
    override_profile = {'outbounds': [override]}
    (tmp_path / 'paired-overrides.json').write_text(json.dumps({'Finland': override_profile}))
    PAIR.refresh()
    assert json.loads(output.read_text())[0]['outbounds'][1]['tag'] == 'paired-provider'
    (tmp_path / 'paired-overrides.json').unlink()

    # A legacy aggregate has no provenance for an unavailable source.
    (tmp_path / 'paired-source-cache.json').unlink()
    monkeypatch.setattr(PAIR, 'fetch_links', lambda url: [*fetch(url), 'unsupported://node'])
    PAIR.refresh()
    assert [profile['remarks'] for profile in json.loads(output.read_text())] == ['Poland → DE']


# --- Lifecycle -------------------------------------------------------------

FIXTURES = Path(__file__).resolve().parent / 'fixtures/private_exit'
CLIENT = {'server': 'de.example', 'port': 443, 'uuid': '00000000-0000-4000-8000-000000000001',
          'sni': 'de.example', 'path': '/de'}
URI = 'vless://00000000-0000-4000-8000-000000000000@{host}:443?security=reality&type=tcp&sni=c.example#{title}'


def native(name='native_balancer_loopback', title=None):
    value = json.loads((FIXTURES / f'{name}.json').read_text())
    if title:
        value['remarks'] = title
    return value


@pytest.fixture
def env(tmp_path, monkeypatch):
    (tmp_path / 'sources.txt').write_text('https://one.test/sub\nhttps://two.test/sub\n')
    (tmp_path / 'client.json').write_text(json.dumps(CLIENT))
    monkeypatch.setattr(PAIR, 'SOURCES', tmp_path / 'sources.txt')
    monkeypatch.setattr(PAIR, 'CLIENT', tmp_path / 'client.json')
    monkeypatch.setattr(PAIR, 'OUTPUT', tmp_path / 'paired.json')
    feeds = {'https://one.test/sub': [native()], 'https://two.test/sub': [URI.format(host='u.example', title='Omega')]}

    def fetch(url):
        result = feeds[url]
        if isinstance(result, Exception):
            raise result
        return copy.deepcopy(result)

    monkeypatch.setattr(PAIR, 'fetch_links', fetch)
    return tmp_path, feeds


def published(tmp_path):
    return {p['remarks']: p for p in json.loads((tmp_path / 'paired.json').read_text())}


def status(tmp_path):
    return json.loads((tmp_path / 'pairs-status.json').read_text())


def test_format_downgrade_keeps_cached_json_until_ttl(env, monkeypatch):
    tmp_path, feeds = env
    PAIR.refresh()
    assert any(o['tag'] == 'paired-provider' for o in published(tmp_path)['Alpha EU → DE']['outbounds'])
    feeds['https://one.test/sub'] = [URI.format(host='a2.example', title='Alpha%20EU')]
    PAIR.refresh()
    kept = published(tmp_path)['Alpha EU → DE']
    assert any(o['tag'] == 'paired-provider' for o in kept['outbounds'])
    assert {'source': 0, 'title': 'Alpha EU', 'state': 'format_downgrade_cached'} in status(tmp_path)['profiles']
    real_time = PAIR.time.time
    monkeypatch.setattr(PAIR.time, 'time', lambda: real_time() + PAIR.DOWNGRADE_TTL + 1)
    PAIR.refresh()
    switched = published(tmp_path)['Alpha EU → DE']
    assert switched['outbounds'][1]['settings']['address'] == 'a2.example'
    assert {'source': 0, 'title': 'Alpha EU', 'state': 'format_downgrade'} in status(tmp_path)['profiles']


def test_invalid_entry_keeps_previous_valid_version_with_reason(env):
    tmp_path, feeds = env
    PAIR.refresh()
    broken = native()
    broken['outbounds'][0]['streamSettings']['sockopt'] = {'dialerProxy': 'ghost'}
    feeds['https://one.test/sub'] = [broken, native('native_bypass')]
    PAIR.refresh()
    profiles = published(tmp_path)
    assert 'primary-a' in [o['tag'] for o in profiles['Alpha EU → DE']['outbounds']]
    assert 'Gamma bypass list → DE' not in profiles
    states = {(p['title'], p['state'], p.get('reason')) for p in status(tmp_path)['profiles']}
    assert ('Alpha EU', 'kept_previous', 'convert:dangling_ref') in states
    assert ('Gamma bypass list', 'rejected', 'convert:no_proxy_path') in states


def test_same_name_from_two_providers_is_kept_and_suffixed(env):
    tmp_path, feeds = env
    feeds['https://two.test/sub'] = [URI.format(host='u.example', title='Alpha%20EU')]
    PAIR.refresh()
    assert set(published(tmp_path)) == {'Alpha EU → DE', 'Alpha EU [2] → DE'}


def test_partial_source_failure_and_no_fresh_source(env):
    tmp_path, feeds = env
    PAIR.refresh()
    snapshot = (tmp_path / 'paired.json').read_bytes()
    feeds['https://one.test/sub'] = OSError(65, 'no route to a private host')
    feeds['https://two.test/sub'] = [URI.format(host='u2.example', title='Omega')]
    PAIR.refresh()
    profiles = published(tmp_path)
    assert 'primary-a' in [o['tag'] for o in profiles['Alpha EU → DE']['outbounds']]
    assert profiles['Omega → DE']['outbounds'][1]['settings']['address'] == 'u2.example'
    assert status(tmp_path)['sources'][0]['fetch'] == 'OSError (EHOSTUNREACH)'
    feeds['https://two.test/sub'] = PAIR.urllib.error.URLError(PAIR.socket.timeout('t'))
    before = (tmp_path / 'paired.json').read_bytes()
    with pytest.raises(ValueError, match='No source refreshed'):
        PAIR.refresh()
    assert (tmp_path / 'paired.json').read_bytes() == before != snapshot
    assert status(tmp_path)['sources'][1]['fetch'] == 'timeout'


def test_override_modes(env):
    tmp_path, feeds = env
    feeds['https://two.test/sub'] = [URI.format(host='u.example', title='Omega')]
    local = PAIR.parse_node(URI.format(host='local.example', title='x'))[1]
    (tmp_path / 'paired-overrides.json').write_text(json.dumps({
        'Alpha EU': local,                                  # legacy = fallback: shadowed by provider JSON
        'Omega': {'mode': 'fallback', 'node': local},       # wins over a provider URI
        'Local only': {'mode': 'fallback', 'node': local},  # added
    }))
    PAIR.refresh()
    profiles = published(tmp_path)
    assert 'primary-a' in [o['tag'] for o in profiles['Alpha EU → DE']['outbounds']]
    assert profiles['Omega → DE']['outbounds'][1]['settings']['address'] == 'local.example'
    assert 'Local only → DE' in profiles
    states = {o['title']: o['state'] for o in status(tmp_path)['overrides']}
    assert states == {'Alpha EU': 'shadowed_by_provider_json', 'Omega': 'applied', 'Local only': 'applied'}
    (tmp_path / 'paired-overrides.json').write_text(json.dumps({'Alpha EU': {'mode': 'replace', 'node': local}}))
    PAIR.refresh()
    assert published(tmp_path)['Alpha EU → DE']['outbounds'][1]['settings']['address'] == 'local.example'


def test_publish_is_atomic_keeps_previous_and_rolls_back(env):
    tmp_path, feeds = env
    PAIR.refresh()
    first = (tmp_path / 'paired.json').read_bytes()
    feeds['https://two.test/sub'] = [URI.format(host='u3.example', title='Omega')]
    PAIR.refresh()
    second = (tmp_path / 'paired.json').read_bytes()
    assert (tmp_path / 'paired-subscription.prev.json').read_bytes() == first
    assert oct((tmp_path / 'paired.json').stat().st_mode & 0o777) == '0o600'
    assert not [p for p in tmp_path.iterdir() if p.name.startswith('paired.json.')]
    PAIR.rollback()
    assert (tmp_path / 'paired.json').read_bytes() == first
    assert (tmp_path / 'paired-subscription.prev.json').read_bytes() == second


def test_concurrent_refreshes_are_serialized(env, monkeypatch):
    import threading
    tmp_path, _feeds = env
    active, peak = [0], [0]
    original = PAIR.refresh_locked

    def tracked():
        active[0] += 1
        peak[0] = max(peak[0], active[0])
        PAIR.time.sleep(0.05)
        try:
            original()
        except ValueError:
            pass
        finally:
            active[0] -= 1

    monkeypatch.setattr(PAIR, 'refresh_locked', tracked)
    threads = [threading.Thread(target=PAIR.refresh) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert peak[0] == 1
    assert json.loads((tmp_path / 'paired.json').read_text())


def test_core_gate_rejects_and_falls_back_to_previous_profile(env, monkeypatch):
    tmp_path, feeds = env
    PAIR.refresh()
    good = published(tmp_path)['Omega → DE']
    feeds['https://two.test/sub'] = [URI.format(host='u4.example', title='Omega')]
    monkeypatch.setattr(PAIR.topo, 'core_test', lambda p, core=None: 'xray: bad' if 'u4.example' in json.dumps(p) else 'ok')
    PAIR.refresh()
    assert published(tmp_path)['Omega → DE'] == good
    assert {'remarks': 'Omega → DE', 'state': 'kept_previous', 'reason': 'validate:xray: bad'} in status(tmp_path)['profiles']


def test_status_and_log_contain_no_secrets(env, capsys):
    tmp_path, feeds = env
    feeds['https://one.test/sub'] = PAIR.urllib.error.URLError('https://one.test/sub?token=secret')
    PAIR.refresh()
    text = (tmp_path / 'pairs-status.json').read_text() + capsys.readouterr().err
    for secret in ('one.test', 'token', '00000000-0000-4000-8000', 'u.example', 'de.example'):
        assert secret not in text


def test_provider_reordering_does_not_republish(env):
    tmp_path, feeds = env
    feeds['https://two.test/sub'] = [URI.format(host='p.example', title='P'), URI.format(host='q.example', title='Q')]
    PAIR.refresh()
    first = (tmp_path / 'paired.json').read_bytes()
    feeds['https://two.test/sub'] = [URI.format(host='r.example', title='R'), *reversed(feeds['https://two.test/sub'])]
    PAIR.refresh()
    assert list(published(tmp_path))[-3:] == ['P → DE', 'Q → DE', 'R → DE']
    feeds['https://two.test/sub'] = list(reversed(feeds['https://two.test/sub']))
    before = (tmp_path / 'paired.json').read_bytes()
    PAIR.refresh()
    assert (tmp_path / 'paired.json').read_bytes() == before != first
    assert status(tmp_path)['publish'] == 'unchanged'


def test_generated_suffix_preserves_existing_provider_title(env):
    tmp_path, feeds = env
    feeds['https://one.test/sub'].append(URI.format(host='raw.example', title='Alpha%20EU%20%5B2%5D'))
    feeds['https://two.test/sub'] = [URI.format(host='duplicate.example', title='Alpha%20EU')]
    PAIR.refresh()
    profiles = published(tmp_path)
    assert profiles['Alpha EU [2] → DE']['outbounds'][1]['settings']['address'] == 'raw.example'
    assert profiles['Alpha EU [2] (2) → DE']['outbounds'][1]['settings']['address'] == 'duplicate.example'
