import copy
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures/private_exit'
PAIR_SPEC = importlib.util.spec_from_file_location('private_exit_pairs_t', ROOT / 'scripts/private-exit-pairs.py')
PAIR = importlib.util.module_from_spec(PAIR_SPEC)
PAIR_SPEC.loader.exec_module(PAIR)
TOPO = PAIR.topo  # the same module object the generator uses

CLIENT = {'server': 'de.example', 'port': 443, 'uuid': '00000000-0000-4000-8000-000000000001',
          'sni': 'de.example', 'path': '/de'}


def fixture(name):
    return json.loads((FIXTURES / f'{name}.json').read_text())


def tags(profile):
    return [o['tag'] for o in profile['outbounds']]


def uri_pairs():
    result = []
    for line in (FIXTURES / 'uri_subscription.txt').read_text().splitlines():
        try:
            parsed = PAIR.parse_node(line)
        except (ValueError, KeyError):
            continue
        if parsed:
            result.append(TOPO.build_pair(*parsed, CLIENT))
    return result


def test_balancer_loopback_keeps_selection_reserves_and_prunes_unused():
    paired = TOPO.paired_native('Alpha EU', fixture('native_balancer_loopback'), CLIENT)
    assert tags(paired) == ['de-exit', 'paired-provider', 'primary-a', 'primary-b', 'reserve-c',
                            'dispatch', 'direct', 'paired-block']
    # The provider's direct fallback is kept as a tag but can never dial out.
    assert paired['outbounds'][6] == {'tag': 'direct', 'protocol': 'blackhole'}
    assert [b['tag'] for b in paired['routing']['balancers']] == ['main', 'reserve']
    rules = paired['routing']['rules']
    assert rules[0] == TOPO.field_rule(['http', 'socks'], outboundTag='de-exit')
    assert rules[1] == TOPO.field_rule(['paired-internal'], balancerTag='main')
    assert rules[2]['inboundTag'] == ['in.reserve'] and rules[2]['balancerTag'] == 'reserve'
    assert rules[3] == {'type': 'field', 'inboundTag': ['client-dns'], 'outboundTag': 'dispatch'}
    assert rules[-1] == {'type': 'field', 'network': 'tcp,udp', 'outboundTag': 'paired-block'}
    assert len(rules) == 5  # both internal inbounds are settled by unconditional rules
    assert paired['observatory']['subjectSelector'] == ['primary-', 'reserve-']
    info = TOPO.verify_paired(paired)
    assert sorted(h for _, h, _ in info['endpoints']) == [
        'a.first.example', 'b.first.example', 'c.first.example']


def test_dialer_and_proxy_settings_chains_are_followed():
    paired = TOPO.paired_native('Beta', fixture('native_dialer_cascade'), CLIENT)
    info = TOPO.verify_paired(paired)
    # Only transit hops dial directly; exits are reached through them.
    assert sorted(h for _, h, _ in info['endpoints']) == ['t1.first.example', 't2.first.example']
    assert paired['burstObservatory']['subjectSelector'] == ['exit-']
    assert paired['routing']['rules'][1] == TOPO.field_rule(['paired-internal'], balancerTag='cascade')


def test_profile_without_proxy_path_is_rejected():
    with pytest.raises(TOPO.Rejected) as exc:
        TOPO.paired_native('Gamma', fixture('native_bypass'), CLIENT)
    assert exc.value.code == 'no_proxy_path'


def test_routed_dns_goes_through_the_provider_not_to_block():
    paired = TOPO.paired_native('Delta', fixture('native_single_routed_dns'), CLIENT)
    assert paired['dns']['tag'] == 'paired-dns'
    assert TOPO.field_rule(['paired-dns'], outboundTag='proxy') in paired['routing']['rules']
    assert 'direct' not in tags(paired)
    TOPO.verify_paired(paired)


@pytest.mark.parametrize('mutate, code', [
    (lambda s: s['outbounds'][0]['streamSettings'].setdefault('sockopt', {}).update(dialerProxy='ghost'),
     'dangling_ref'),
    (lambda s: s['outbounds'][1]['streamSettings'].setdefault('sockopt', {}).update(dialerProxy='primary-a')
     or s['outbounds'][0]['streamSettings'].setdefault('sockopt', {}).update(dialerProxy='primary-b'),
     'cycle'),
    (lambda s: s['outbounds'][2].update(tag='de-exit'), 'reserved_tag_collision'),
    (lambda s: s['outbounds'].append(dict(s['outbounds'][0])), 'duplicate_tag'),
    (lambda s: s['routing']['balancers'][0].update(selector=['']), 'selector_matches_reserved'),
    (lambda s: s['routing']['balancers'][0].update(selector=['de']), 'selector_matches_reserved'),
    (lambda s: s['observatory'].update(subjectSelector=['paired']), 'observatory_matches_reserved'),
    (lambda s: s['routing']['rules'].__setitem__(6, {'type': 'field', 'network': 'tcp,udp',
                                                     'balancerTag': 'ghost'}), 'dangling_ref'),
    (lambda s: s['routing']['rules'].__delitem__(4), 'no_proxy_path_or_unrouted'),
    (lambda s: s['outbounds'][0].update(protocol='wireguard'), 'unsupported_protocol'),
    (lambda s: s['outbounds'][0]['streamSettings'].update(network='quantum'), 'unsupported_transport'),
    (lambda s: s['outbounds'][3]['settings'].update(inboundTag='paired-internal'), 'reserved_tag_collision'),
])
def test_unsafe_or_unknown_constructs_are_rejected_with_a_reason(mutate, code):
    source = fixture('native_balancer_loopback')
    mutate(source)
    with pytest.raises(TOPO.Rejected) as exc:
        TOPO.paired_native('Alpha', source, CLIENT)
    if code == 'no_proxy_path_or_unrouted':
        # Removing the reserve's own rule makes the loopback fall back to the main
        # balancer, whose fallback is that loopback again: a routing loop.
        assert exc.value.code == 'cycle'
    else:
        assert exc.value.code == code


def test_mixed_inbound_rule_keeps_only_internal_tags():
    source = fixture('native_balancer_loopback')
    source['routing']['rules'][4]['inboundTag'] = ['socks', 'in.reserve']
    paired = TOPO.paired_native('Alpha', source, CLIENT)
    assert paired['routing']['rules'][2]['inboundTag'] == ['in.reserve']


def test_catch_all_network_is_normalized():
    source = fixture('native_balancer_loopback')
    source['routing']['rules'][6]['network'] = ' udp , tcp '
    assert TOPO.paired_native('Alpha', source, CLIENT)['routing']['rules'][1]['balancerTag'] == 'main'


def test_direct_in_round_robin_rotation_is_reported():
    source = fixture('native_balancer_loopback')
    source['routing']['balancers'][1]['selector'] = ['reserve-', 'direct']
    assert 'direct_in_rotation:reserve' in TOPO.analyze_native(source)['warnings']


@pytest.mark.parametrize('broken, code', [
    (lambda p: p['outbounds'].append({'tag': 'leak', 'protocol': 'freedom'}), 'direct_outbound_present'),
    (lambda p: p['routing']['rules'].insert(0, {'type': 'field', 'inboundTag': ['socks'],
                                                 'outboundTag': 'primary-a'}), 'client_traffic_not_pinned'),
    (lambda p: p['routing']['rules'].pop(), 'missing_final_block'),
    (lambda p: p['inbounds'].append({'tag': 'lan', 'listen': '0.0.0.0', 'port': 1, 'protocol': 'socks'}),
     'unexpected_inbound'),
    (lambda p: p['outbounds'][0]['streamSettings']['sockopt'].update(dialerProxy='de-exit'), 'cycle'),
])
def test_verify_paired_catches_published_profile_regressions(broken, code):
    paired = TOPO.paired_native('Alpha', fixture('native_balancer_loopback'), CLIENT)
    broken(paired)
    with pytest.raises(TOPO.Rejected) as exc:
        TOPO.verify_paired(paired)
    assert exc.value.code == code


def test_uri_formats_and_transport_l4():
    pairs = {p['remarks']: p for p in uri_pairs()}
    assert set(pairs) == {'Epsilon Reality → DE', 'Zeta WS → DE', 'Eta gRPC → DE', 'Theta XHTTP H3 → DE',
                          'Iota Trojan → DE', 'Kappa SS → DE', 'Lambda HY2 → DE', 'Alpha EU → DE'}
    l4 = {name: TOPO.verify_paired(p)['endpoints'][0][0] for name, p in pairs.items()}
    assert l4['Theta XHTTP H3 → DE'] == 'udp' and l4['Lambda HY2 → DE'] == 'udp'
    assert l4['Zeta WS → DE'] == 'tcp'
    with pytest.raises(TOPO.Rejected, match='unprotected_vless'):
        PAIR.parse_node([x for x in (FIXTURES / 'uri_subscription.txt').read_text().splitlines()
                         if 'Plain' in x][0])


def test_redact_removes_hosts_ips_and_uuids():
    line = 'dial tcp 203.0.113.9:443 a.first.example 00000000-0000-4000-8000-000000000000 failed'
    assert TOPO.redact(line) == 'dial tcp <x>:443 <x> <x> failed'


CORE = TOPO.HAPP_CORE


@pytest.mark.skipif(not CORE.is_file(), reason='Happ core not installed')
def test_every_supported_topology_passes_happ_core():
    profiles = [TOPO.paired_native(n, fixture(n), CLIENT) for n in (
        'native_balancer_loopback', 'native_dialer_cascade', 'native_single_routed_dns')] + uri_pairs()
    results = {p['remarks']: TOPO.core_test(p) for p in profiles}
    assert set(results.values()) == {'ok'}, results


@pytest.mark.skipif(not CORE.is_file(), reason='Happ core not installed')
def test_happ_core_does_not_catch_graph_errors_that_we_do():
    # Documents why the structural validator exists.
    paired = TOPO.paired_native('Beta', fixture('native_dialer_cascade'), CLIENT)
    dangling = copy.deepcopy(paired)
    next(o for o in dangling['outbounds'] if o['tag'] == 'exit-x')['streamSettings']['sockopt']['dialerProxy'] = 'ghost'
    assert TOPO.core_test(dangling) == 'ok'
    with pytest.raises(TOPO.Rejected, match='dangling_ref'):
        TOPO.verify_paired(dangling)
