import importlib.util
import json
import socket
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'files/private-exit/pair-guard.py'
SPEC = importlib.util.spec_from_file_location('pair_guard', SCRIPT)
GUARD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GUARD)
GUARD.LEGACY = (Path(__file__).with_name('fixtures') / 'private_exit' / 'pf-anchor.conf').read_text()


def test_guard_limits_endpoint_and_dns_exceptions(tmp_path):
    feed = tmp_path / 'feed.json'
    feed.write_text(json.dumps([{'outbounds': [
        {'tag': 'de-exit', 'settings': {'address': 'germany.example', 'port': 443}},
        {'tag': 'first-hop', 'protocol': 'hysteria',
         'settings': {'address': 'first.example', 'port': 443}}]}]))

    def resolve(_host, port, **_kwargs):
        return [(socket.AF_INET, None, None, None, ('1.1.1.1', port))]

    entries = GUARD.endpoints(feed, resolve)
    assert entries == [('udp', '1.1.1.1', 443)]
    rules = GUARD.rules(entries, 'utun4', ['9.9.9.9'], 501)
    assert 'pass out quick on utun4 inet all' in rules
    assert 'pass out quick inet proto udp to 1.1.1.1 port 443 user 501' in rules
    assert 'pass out quick inet proto udp to 9.9.9.9 port 53 user 501' in rules
    assert 'pass out quick inet proto tcp to 9.9.9.9 port 53 user 0' in rules
    assert 'germany.example' not in rules
    assert 'pass out quick inet to 127.0.0.0/8' in rules
    assert rules.endswith('block drop out quick on ! lo0 all\n')
    assert 'pass out quick on utun4' not in GUARD.rules(entries, None, ['9.9.9.9'], 501)


def test_non_public_endpoint_fails_closed(tmp_path):
    feed = tmp_path / 'feed.json'
    feed.write_text(json.dumps([{'outbounds': [
        {'tag': 'first-hop', 'protocol': 'vless',
         'settings': {'address': 'bad.example', 'port': 443}}]}]))

    def resolve(_host, port, **_kwargs):
        return [(socket.AF_INET, None, None, None, ('127.0.0.1', port))]

    with pytest.raises(ValueError, match='No resolved'):
        GUARD.endpoints(feed, resolve)


def test_native_guard_uses_direct_proxy_endpoints_and_recognized_doh(tmp_path):
    feed = tmp_path / 'feed.json'
    feed.write_text(json.dumps([{
        'dns': {'servers': ['https+local://1.1.1.1/dns-query'],
                'hosts': {'pinned.example': '8.8.4.4'}},
        'outbounds': [
            {'tag': 'de-exit', 'protocol': 'vless'},
            {'tag': 'nested', 'protocol': 'vless',
             'streamSettings': {'sockopt': {'dialerProxy': 'transit'}}},
            {'tag': 'transit', 'protocol': 'vless',
             'settings': {'vnext': [{'address': '8.8.8.8', 'port': 8443}]}},
            {'tag': 'primary', 'protocol': 'trojan',
             'streamSettings': {'sockopt': {'domainStrategy': 'UseIPv4'}},
             'settings': {'servers': [{'address': 'pinned.example', 'port': 2096}]}},
        ],
    }]))

    def resolve(host, port, **_kwargs):
        return [(socket.AF_INET, None, None, None, (host, port))]

    assert GUARD.endpoints(feed, resolve) == [
        ('tcp', '1.1.1.1', 443), ('tcp', '8.8.4.4', 2096), ('tcp', '8.8.8.8', 8443),
    ]


def test_off_removes_marker_and_live_block_then_flushes_states(tmp_path, monkeypatch):
    marker = tmp_path / 'enabled'
    marker.touch()
    monkeypatch.setattr(GUARD, 'STATE', marker)
    actions = []
    monkeypatch.setattr(GUARD, 'write_rules', lambda data: actions.append(('rules', data)))
    monkeypatch.setattr(GUARD, 'flush_states', lambda: actions.append(('flush', None)))
    monkeypatch.setattr(GUARD, 'live_rules', lambda: GUARD.LEGACY)
    GUARD.off()
    assert not marker.exists()
    assert actions == [('rules', GUARD.LEGACY), ('flush', None)]


def test_refresh_without_marker_restores_legacy_anchor(tmp_path, monkeypatch):
    marker = tmp_path / 'missing'
    anchor = tmp_path / 'anchor'
    anchor.write_text('block drop out quick all\n')
    monkeypatch.setattr(GUARD, 'STATE', marker)
    monkeypatch.setattr(GUARD, 'ANCHOR', anchor)
    monkeypatch.setattr(GUARD, 'live_rules', lambda: anchor.read_text())
    monkeypatch.setattr(GUARD, 'write_rules', lambda data: anchor.write_text(data))
    monkeypatch.setattr(GUARD, 'flush_states', lambda: None)
    GUARD.refresh()
    assert anchor.read_text() == GUARD.LEGACY


def test_activation_failed_health_check_rolls_back(tmp_path, monkeypatch):
    marker = tmp_path / 'enabled'
    anchor = tmp_path / 'anchor'
    anchor.write_text(GUARD.LEGACY)
    feed = tmp_path / 'feed'
    feed.write_text('[]')
    cache = tmp_path / 'cache'
    conf = tmp_path / 'pf.conf'
    conf.write_text('load anchor "dev.rwrotson.private-exit" from "/etc/pf.anchors/dev.rwrotson.private-exit"\n')
    monkeypatch.setattr(GUARD, 'STATE', marker)
    monkeypatch.setattr(GUARD, 'ANCHOR', anchor)
    monkeypatch.setattr(GUARD, 'CACHE', cache)
    monkeypatch.setattr(GUARD, 'FEED', feed)
    monkeypatch.setattr(GUARD, 'HAPP_HOME', tmp_path)
    monkeypatch.setattr(GUARD, 'pf_enabled', lambda: True)
    monkeypatch.setattr(GUARD, 'anchor_attached', lambda: True)
    monkeypatch.setattr(GUARD, 'happ_processes_match_expected_users', lambda: True)
    monkeypatch.setattr(GUARD, 'endpoints', lambda _feed: [('tcp', '1.1.1.1', 443)])
    monkeypatch.setattr(GUARD, 'happ_dns', lambda: ['9.9.9.9'])
    monkeypatch.setattr(GUARD, 'tunnel', lambda: 'utun4')
    monkeypatch.setattr(GUARD, 'live_rules', lambda: anchor.read_text())
    monkeypatch.setattr(GUARD, 'write_rules', lambda data: anchor.write_text(data))
    monkeypatch.setattr(GUARD, 'flush_states', lambda: None)
    # The preflight succeeds; the post-activation check fails.
    calls = iter((None, ValueError('connection failed')))
    def check(_stage):
        result = next(calls)
        if result:
            raise result
    monkeypatch.setattr(GUARD, 'check_pair', check)
    monkeypatch.setattr(GUARD, 'check_local_proxy', lambda _stage: None)
    original_path = GUARD.Path
    monkeypatch.setattr(GUARD, 'Path', lambda path: conf if path == '/etc/pf.conf' else original_path(path))
    with pytest.raises(ValueError, match='connection failed'):
        GUARD.on()
    assert not marker.exists()
    assert anchor.read_text() == GUARD.LEGACY


def test_guard_l4_by_transport_local_dns_and_doh_union(tmp_path):
    feed = tmp_path / 'feed.json'
    feed.write_text(json.dumps([{
        'dns': {'servers': ['https+local://9.9.9.9/dns-query', 'tcp+local://8.8.4.4',
                            '1.0.0.1', {'address': 'quic+local://dns.example'}]},
        'outbounds': [
            {'tag': 'de-exit', 'protocol': 'vless', 'streamSettings': {'sockopt': {'dialerProxy': 'p'}}},
            {'tag': 'kcp', 'protocol': 'vless', 'streamSettings': {'network': 'kcp'},
             'settings': {'vnext': [{'address': 'kcp.example', 'port': 1000}]}},
            {'tag': 'h3', 'protocol': 'vless',
             'streamSettings': {'network': 'xhttp', 'tlsSettings': {'alpn': ['h3']},
                                'sockopt': {'domainStrategy': 'UseIPv4'}},
             'settings': {'address': 'cdn.example', 'port': 443}},
            {'tag': 'multi', 'protocol': 'shadowsocks',
             'settings': {'servers': [{'address': 'm1.example', 'port': 1}, {'address': 'm2.example', 'port': 2}]}},
        ],
    }]))
    system = {'kcp.example': '11.0.0.1', 'cdn.example': '11.0.0.2', 'm1.example': '11.0.0.3',
              'm2.example': '11.0.0.4', 'dns.example': '11.0.0.5'}

    def resolve(host, port, **_kwargs):
        return [(socket.AF_INET, None, None, None, (system.get(host, host), port))]

    asked = []

    def doh(resolver_ip, host):
        asked.append((resolver_ip, host))
        return ['11.0.1.7']  # the CDN answer Xray would get through DoH

    entries = GUARD.endpoints(feed, resolve, doh)
    assert ('udp', '11.0.0.1', 1000) in entries               # kcp
    assert ('udp', '11.0.0.2', 443) in entries                # xhttp over h3
    assert ('udp', '11.0.1.7', 443) in entries               # DoH answer for UseIPv4 hop
    assert {('tcp', '11.0.0.3', 1), ('tcp', '11.0.0.4', 2)} <= set(entries)
    assert {('tcp', '9.9.9.9', 443), ('tcp', '8.8.4.4', 53), ('udp', '11.0.0.5', 853)} <= set(entries)
    assert not any(ip == '1.0.0.1' for _, ip, _ in entries)  # routed DNS goes through the provider
    assert asked == [('9.9.9.9', 'cdn.example')]


def test_status_reports_filter_state_separately_from_installed_copy(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(GUARD, 'load_config', lambda: None)
    monkeypatch.setattr(GUARD, 'STATE', tmp_path / 'missing')
    monkeypatch.setattr(GUARD, 'CACHE', tmp_path / 'cache')
    monkeypatch.setattr(GUARD, 'LOCK', tmp_path / 'lock')
    monkeypatch.setattr(GUARD, 'pf_enabled', lambda: True)
    monkeypatch.setattr(GUARD, 'guard_in_live_rules', lambda: False)
    monkeypatch.setattr(GUARD, 'tunnel', lambda: 'utun4')
    monkeypatch.setattr(GUARD.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(GUARD.sys, 'argv', ['guard', 'status'])
    with pytest.raises(SystemExit) as exc:
        GUARD.main()
    out = capsys.readouterr().out
    assert exc.value.code == 1
    assert 'Pair guard: inactive' in out and 'PF: enabled' in out and 'Anchor rules: legacy' in out
    assert 'Installed copy sha256:' in out



@pytest.mark.parametrize('enabled, attached', [(False, True), (True, False)])
def test_activation_refuses_inactive_pf_or_unattached_anchor(tmp_path, monkeypatch, enabled, attached):
    marker = tmp_path / 'enabled'
    monkeypatch.setattr(GUARD, 'STATE', marker)
    monkeypatch.setattr(GUARD, 'pf_enabled', lambda: enabled)
    monkeypatch.setattr(GUARD, 'anchor_attached', lambda: attached)
    with pytest.raises(ValueError, match='PF must be enabled'):
        GUARD.on()
    assert not marker.exists()
