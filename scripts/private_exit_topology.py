"""Topology analysis and pairing for Happ -> DE profiles.

A paired profile sends every client connection to the German VLESS/WS/TLS
entry (`de-exit`). The German connection is dialed through the provider's own
first-hop selection, kept intact via an internal loopback: balancers,
observatory, reserves and dialerProxy/proxySettings chains.

Rules:
- every path reachable from the provider selection must end in a proxy or a
  blackhole; provider `freedom` outbounds become blackholes (fail closed);
- unreachable outbounds and balancers are pruned, so the PF guard only opens
  endpoints that are really used;
- anything not understood is rejected with a reason code, never guessed.

Country names, emoji and hosts are data only. Python 3.9 compatible.
"""
import copy
import json
import os
import re
import subprocess
from pathlib import Path

from private_exit_config import CONFIG

DE_TAG = 'de-exit'
PROVIDER_TAG = 'paired-provider'
BLOCK_TAG = 'paired-block'
INTERNAL = 'paired-internal'
DNS_TAG = 'paired-dns'
CLIENT_INBOUNDS = ('http', 'socks')
RESERVED_OUTBOUNDS = {DE_TAG, PROVIDER_TAG, BLOCK_TAG}
RESERVED_INBOUNDS = {INTERNAL, DNS_TAG, *CLIENT_INBOUNDS}
SUFFIX = ' → DE'

# Protocol registry: name -> L4 used to reach the server. Add formats here.
PROXY_PROTOCOLS = {'vless': 'tcp', 'vmess': 'tcp', 'trojan': 'tcp', 'shadowsocks': 'tcp',
                   'hysteria': 'udp', 'socks': 'tcp', 'http': 'tcp'}
# Transport registry: streamSettings.network -> L4.
TRANSPORTS = {None: 'tcp', 'raw': 'tcp', 'tcp': 'tcp', 'ws': 'tcp', 'grpc': 'tcp',
              'httpupgrade': 'tcp', 'xhttp': 'tcp', 'splithttp': 'tcp', 'h2': 'tcp',
              'http': 'tcp', 'kcp': 'udp', 'mkcp': 'udp', 'hysteria': 'udp'}
TERMINAL_PROTOCOLS = {'blackhole'}
CATCH_ALL_KEYS = {'type', 'network', 'balancerTag', 'outboundTag', 'ruleTag'}
TARGET_KEYS = ('outboundTag', 'balancerTag')


class Rejected(ValueError):
    """A profile that cannot be paired safely. `code` is stable and loggable."""

    def __init__(self, code, detail=''):
        super().__init__(code + (': ' + detail if detail else ''))
        self.code = code


_HOSTISH = re.compile(r'(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{8}-[0-9a-f-]{27}|'
                      r'\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b', re.I)


def redact(text):
    """Remove IPs, UUIDs and domain names from a diagnostic line."""
    return _HOSTISH.sub('<x>', text)


def dependencies(outbound):
    stream = outbound.get('streamSettings') or {}
    tags = [((stream.get('sockopt') or {}).get('dialerProxy')),
            ((outbound.get('proxySettings') or {}).get('tag'))]
    return [t for t in tags if t]


def servers(outbound):
    settings = outbound.get('settings') or {}
    entries = settings.get('vnext') or settings.get('servers') or [settings]
    return [(s.get('address'), s.get('port')) for s in entries]


def l4(outbound):
    """L4 protocol used to reach the outbound's server, or Rejected."""
    protocol = outbound.get('protocol')
    if protocol not in PROXY_PROTOCOLS:
        raise Rejected('unsupported_protocol', str(protocol))
    stream = outbound.get('streamSettings') or {}
    network = stream.get('network')
    if network not in TRANSPORTS:
        raise Rejected('unsupported_transport', str(network))
    if PROXY_PROTOCOLS[protocol] == 'udp' or TRANSPORTS[network] == 'udp':
        return 'udp'
    alpn = (stream.get('tlsSettings') or {}).get('alpn') or []
    if network in ('xhttp', 'splithttp') and alpn and set(alpn) <= {'h3'}:
        return 'udp'
    return 'tcp'


def normalized_network(rule):
    return {x.strip() for x in str(rule.get('network', 'tcp,udp')).split(',') if x.strip()}


def is_catch_all(rule):
    return (rule.get('type', 'field') == 'field' and set(rule) <= CATCH_ALL_KEYS
            and any(k in rule for k in TARGET_KEYS) and normalized_network(rule) == {'tcp', 'udp'})


def is_unconditional_for_inbound(rule):
    return set(rule) <= CATCH_ALL_KEYS | {'inboundTag'} and normalized_network(rule) == {'tcp', 'udp'}


def target_of(rule):
    return {k: rule[k] for k in TARGET_KEYS if k in rule}


def _local_dns(server):
    address = server if isinstance(server, str) else (server or {}).get('address', '')
    return (address == 'localhost' or '+local://' in address or address == 'fakedns')


class Graph:
    """Routing graph of one Xray config, conservative (any rule may match)."""

    def __init__(self, outbounds, balancers, inbound_routes):
        self.out = {o['tag']: o for o in outbounds}
        self.order = [o['tag'] for o in outbounds]
        self.balancers = {b['tag']: b for b in balancers}
        self.inbound_routes = inbound_routes  # inbound tag -> [route targets]
        self.reached_outbounds, self.reached_balancers = [], []
        self.warnings = set()

    def balancer_members(self, tag):
        balancer = self.balancers.get(tag)
        if balancer is None:
            raise Rejected('dangling_ref', 'balancer ' + tag)
        selectors = balancer.get('selector') or []
        members = [t for t in self.order if any(t.startswith(s) for s in selectors)]
        fallback = balancer.get('fallbackTag')
        strategy = (balancer.get('strategy') or {}).get('type', 'random')
        if strategy in ('random', 'roundRobin') and any(
                self.out[t]['protocol'] == 'freedom' for t in members):
            self.warnings.add('direct_in_rotation:' + tag)
        if fallback:
            members.append(fallback)
        return members

    def edges(self, node):
        kind, tag = node
        if kind == 'route':
            return [('balancer', tag[1])] if tag[0] == 'balancerTag' else [('outbound', tag[1])]
        if kind == 'balancer':
            return [('outbound', t) for t in self.balancer_members(tag)]
        outbound = self.out.get(tag)
        if outbound is None:
            raise Rejected('dangling_ref', 'outbound ' + tag)
        protocol = outbound.get('protocol')
        if protocol == 'loopback':
            inbound = (outbound.get('settings') or {}).get('inboundTag')
            routes = self.inbound_routes.get(inbound)
            if not routes:
                raise Rejected('loopback_unrouted', tag)
            return [('route', r) for r in routes]
        if protocol in PROXY_PROTOCOLS:
            l4(outbound)
            return [('outbound', t) for t in dependencies(outbound)]
        if protocol in TERMINAL_PROTOCOLS or protocol == 'freedom':
            return []
        raise Rejected('unsupported_protocol', str(protocol))

    def walk(self, roots):
        """DFS from roots; rejects cycles and dangling references."""
        state = {}
        terminals = set()

        def visit(node):
            if state.get(node) == 'done':
                return
            if state.get(node) == 'active':
                raise Rejected('cycle', node[0] + ' ' + str(node[1] if node[0] != 'route' else node[1][1]))
            state[node] = 'active'
            if node[0] == 'outbound' and node[1] not in self.reached_outbounds:
                self.reached_outbounds.append(node[1])
            if node[0] == 'balancer' and node[1] not in self.reached_balancers:
                self.reached_balancers.append(node[1])
            following = self.edges(node)
            if node[0] == 'outbound' and not following:
                terminals.add(self.out[node[1]]['protocol'])
            for nxt in following:
                visit(nxt)
            state[node] = 'done'

        for root in roots:
            visit(root)
        return terminals


def route_key(target):
    key = 'balancerTag' if 'balancerTag' in target else 'outboundTag'
    return (key, target[key])


def analyze_native(source):
    """Return (paired-ready parts) for a full Xray JSON profile or raise Rejected."""
    outbounds = source.get('outbounds')
    if not isinstance(outbounds, list) or not outbounds:
        raise Rejected('no_outbounds')
    tags = [o.get('tag') for o in outbounds]
    if not all(isinstance(t, str) and t for t in tags):
        raise Rejected('missing_tag')
    if len(set(tags)) != len(tags):
        raise Rejected('duplicate_tag')
    if set(tags) & RESERVED_OUTBOUNDS:
        raise Rejected('reserved_tag_collision', ','.join(sorted(set(tags) & RESERVED_OUTBOUNDS)))
    routing = source.get('routing') or {}
    balancers = routing.get('balancers') or []
    if len({b.get('tag') for b in balancers}) != len(balancers):
        raise Rejected('duplicate_balancer')
    for balancer in balancers:
        for selector in balancer.get('selector') or []:
            if any(r.startswith(selector) for r in RESERVED_OUTBOUNDS):
                raise Rejected('selector_matches_reserved', balancer.get('tag', ''))
    for key in ('observatory', 'burstObservatory'):
        for selector in (source.get(key) or {}).get('subjectSelector') or []:
            if any(r.startswith(selector) for r in RESERVED_OUTBOUNDS):
                raise Rejected('observatory_matches_reserved', key)

    dns = copy.deepcopy(source.get('dns')) if source.get('dns') else None
    loop_inbounds = [(o.get('settings') or {}).get('inboundTag') for o in outbounds
                     if o.get('protocol') == 'loopback']
    if not all(isinstance(t, str) and t for t in loop_inbounds):
        raise Rejected('loopback_unrouted', 'missing inboundTag')
    internal = set(loop_inbounds)
    if dns and any(not _local_dns(s) for s in dns.get('servers') or []):
        # Routed DNS queries must go through the provider, never to paired-block.
        dns.setdefault('tag', DNS_TAG)
    if dns and dns.get('tag'):
        internal.add(dns['tag'])
    if internal & RESERVED_INBOUNDS - ({DNS_TAG} if dns and dns.get('tag') == DNS_TAG else set()):
        raise Rejected('reserved_tag_collision', 'inbound')

    rules = routing.get('rules') or []
    selection, selection_index = None, len(rules)
    for index, rule in enumerate(rules):
        if is_catch_all(rule):
            selection, selection_index = target_of(rule), index
            break
    if selection is None:
        selection = {'outboundTag': outbounds[0]['tag']}

    # Internal rules reachable in the source (before its catch-all), restricted
    # to internal inbound tags. Client-facing rules are dropped: every client
    # connection goes to DE.
    kept = []
    for rule in rules[:selection_index]:
        inbound = [t for t in rule.get('inboundTag') or [] if t in internal]
        if inbound and any(k in rule for k in TARGET_KEYS):
            kept.append(dict(rule, inboundTag=inbound))
    # Mirror the source catch-all for internal traffic no kept rule settles.
    settled = {t for r in kept if is_unconditional_for_inbound(r) for t in r['inboundTag']}
    internal_sorted = sorted(internal - settled)
    fallback_rule = ({'type': 'field', 'inboundTag': internal_sorted, **selection}
                     if internal_sorted else None)
    inbound_routes = {}
    for tag in internal:
        routes = []
        for rule in kept + ([fallback_rule] if fallback_rule else []):
            if tag in rule['inboundTag']:
                routes.append(route_key(target_of(rule)))
                if is_unconditional_for_inbound(rule):
                    break
        inbound_routes[tag] = routes
    for rule in kept:
        if 'balancerTag' in rule and rule['balancerTag'] not in {b.get('tag') for b in balancers}:
            raise Rejected('dangling_ref', 'balancer ' + rule['balancerTag'])
        if 'outboundTag' in rule and rule['outboundTag'] not in tags:
            raise Rejected('dangling_ref', 'outbound ' + rule['outboundTag'])

    graph = Graph(outbounds, balancers, inbound_routes)
    roots = [('route', route_key(selection))]
    if dns and dns.get('tag'):
        roots += [('route', r) for r in inbound_routes.get(dns['tag'], [])]
    terminals = graph.walk(roots)
    reached = set(graph.reached_outbounds)
    if not any(graph.out[t]['protocol'] in PROXY_PROTOCOLS for t in reached):
        raise Rejected('no_proxy_path', ','.join(sorted(terminals)) or 'empty')

    pruned = []
    for outbound in outbounds:
        if outbound['tag'] not in reached:
            continue
        outbound = copy.deepcopy(outbound)
        if outbound['protocol'] == 'freedom':
            # A provider fallback must never dial the German exit directly.
            outbound = {'tag': outbound['tag'], 'protocol': 'blackhole'}
        pruned.append(outbound)
    reached_internal = {(o.get('settings') or {}).get('inboundTag') for o in pruned
                        if o['protocol'] == 'loopback'}
    if dns and dns.get('tag'):
        reached_internal.add(dns['tag'])
    rules_out = [dict(r, inboundTag=[t for t in r['inboundTag'] if t in reached_internal])
                 for r in kept if set(r['inboundTag']) & reached_internal]
    if fallback_rule and set(fallback_rule['inboundTag']) & reached_internal:
        rules_out.append(dict(fallback_rule, inboundTag=sorted(
            set(fallback_rule['inboundTag']) & reached_internal)))
    extras = {}
    for key in ('observatory', 'burstObservatory'):
        if key in source:
            extras[key] = copy.deepcopy(source[key])
    return {
        'outbounds': pruned,
        'balancers': [copy.deepcopy(graph.balancers[t]) for t in sorted(
            graph.reached_balancers, key=[b['tag'] for b in balancers].index)],
        'selection': selection,
        'rules': rules_out,
        'domainStrategy': routing.get('domainStrategy', 'AsIs'),
        'dns': dns,
        'extras': extras,
        'warnings': sorted(graph.warnings),
        'pruned': len(outbounds) - len(pruned),
    }


def de_outbound(client, dialer):
    return {'tag': DE_TAG, 'protocol': 'vless',
            'settings': {'address': client['server'], 'port': client['port'],
                         'id': client['uuid'], 'encryption': 'none'},
            'streamSettings': {'network': 'ws', 'security': 'tls',
                               'tlsSettings': {'serverName': client['sni']},
                               'wsSettings': {'path': client['path'],
                                              'headers': {'Host': client['sni']}},
                               'sockopt': {'dialerProxy': dialer}}}


def client_inbounds():
    return [{'tag': 'socks', 'listen': '127.0.0.1', 'port': CONFIG['happ_socks_port'],
             'protocol': 'socks', 'settings': {'udp': True}},
            {'tag': 'http', 'listen': '127.0.0.1', 'port': CONFIG['happ_http_port'],
             'protocol': 'http', 'settings': {}}]


def field_rule(inbound, **target):
    return {'type': 'field', 'inboundTag': inbound, **target}


def paired_config(title, first_hop, client):
    """Pair a single outbound or an explicit cascade [entry, ..., transit]."""
    hops = first_hop if isinstance(first_hop, list) else [first_hop]
    return {'remarks': title + SUFFIX,
            'inbounds': client_inbounds(),
            'outbounds': [de_outbound(client, hops[0]['tag']), *copy.deepcopy(hops)],
            'routing': {'domainStrategy': 'AsIs', 'rules': []}}


def paired_native(title, source, client):
    parts = analyze_native(source)
    result = {
        'remarks': title + SUFFIX,
        'inbounds': client_inbounds(),
        'outbounds': [de_outbound(client, PROVIDER_TAG),
                      {'tag': PROVIDER_TAG, 'protocol': 'loopback', 'settings': {'inboundTag': INTERNAL}},
                      *parts['outbounds'], {'tag': BLOCK_TAG, 'protocol': 'blackhole'}],
        'routing': {
            'domainStrategy': parts['domainStrategy'],
            'balancers': parts['balancers'],
            'rules': [field_rule(list(CLIENT_INBOUNDS), outboundTag=DE_TAG),
                      field_rule([INTERNAL], **parts['selection']),
                      *parts['rules'],
                      {'type': 'field', 'network': 'tcp,udp', 'outboundTag': BLOCK_TAG}],
        },
    }
    if parts['dns']:
        result['dns'] = parts['dns']
    result.update(parts['extras'])
    return result


def is_native(node):
    return isinstance(node, dict) and 'outbounds' in node


def build_pair(title, node, client):
    if is_native(node):
        return paired_native(title, node, client)
    return paired_config(title, node, client)


def verify_paired(profile):
    """Invariant check on a published paired profile; returns first-hop info or raises Rejected.

    - client inbounds are loopback socks/http only and routed only to de-exit;
    - de-exit is dialed through a chain whose every terminal is a proxy or blackhole;
    - no freedom outbound exists; no dangling reference or cycle; tags unique.
    """
    outbounds = profile.get('outbounds') or []
    tags = [o.get('tag') for o in outbounds]
    if len(set(tags)) != len(tags):
        raise Rejected('duplicate_tag')
    if any(o.get('protocol') == 'freedom' for o in outbounds):
        raise Rejected('direct_outbound_present')
    for inbound in profile.get('inbounds') or []:
        if inbound.get('listen') != '127.0.0.1' or inbound.get('tag') not in CLIENT_INBOUNDS:
            raise Rejected('unexpected_inbound', str(inbound.get('tag')))
    by_tag = {o['tag']: o for o in outbounds}
    de = by_tag.get(DE_TAG)
    if not de or not dependencies(de):
        raise Rejected('missing_de_exit')
    rules = (profile.get('routing') or {}).get('rules') or []
    client_rules = [r for r in rules if set(r.get('inboundTag') or []) & set(CLIENT_INBOUNDS)]
    if outbounds[0]['tag'] != DE_TAG and not client_rules:
        raise Rejected('client_traffic_not_pinned')
    for rule in client_rules:
        if rule.get('outboundTag') != DE_TAG or set(rule) - {'type', 'inboundTag', 'outboundTag'}:
            raise Rejected('client_traffic_not_pinned')
    if client_rules and rules[0] is not client_rules[0]:
        raise Rejected('client_traffic_not_pinned', 'client rule must be first')
    if rules and not (is_catch_all(rules[-1]) and by_tag.get(rules[-1].get('outboundTag'), {})
                      .get('protocol') == 'blackhole'):
        raise Rejected('missing_final_block')
    if not rules and len(outbounds) < 2:
        raise Rejected('no_proxy_path')
    loop_routes, settled = {}, set()
    for rule in rules:
        for tag in rule.get('inboundTag') or []:
            if tag in settled or tag in CLIENT_INBOUNDS:
                continue
            loop_routes.setdefault(tag, []).append(route_key(target_of(rule)))
            if is_unconditional_for_inbound(rule):
                settled.add(tag)
    graph = Graph(outbounds, (profile.get('routing') or {}).get('balancers') or [], loop_routes)
    graph.walk([('outbound', d) for d in dependencies(de)])
    chain = set(graph.reached_outbounds)
    if DE_TAG in chain:
        raise Rejected('cycle', 'de-exit reaches itself')
    endpoints = []
    for tag in chain:
        outbound = by_tag[tag]
        if outbound['protocol'] in PROXY_PROTOCOLS and not dependencies(outbound):
            proto = l4(outbound)
            for address, port in servers(outbound):
                if not address or not isinstance(port, int):
                    raise Rejected('missing_endpoint', tag)
                endpoints.append((proto, address, port))
    if not endpoints:
        raise Rejected('no_proxy_path')
    return {'endpoints': endpoints, 'warnings': sorted(graph.warnings)}


HAPP_CORE = Path('/Applications/Happ.app/Contents/MacOS/core/xray')
HAPP_ASSETS = '/Applications/Happ.app/Contents/Resources'


def core_test(profile, core=HAPP_CORE, timeout=15):
    """`xray run -test` with Happ's own core. None if the core is absent, else 'ok' or a redacted reason."""
    core = Path(core)
    if not core.is_file():
        return None
    try:
        run = subprocess.run([str(core), 'run', '-test', '-c', 'stdin:'], input=json.dumps(profile),
                             text=True, capture_output=True, timeout=timeout,
                             env=dict(os.environ, XRAY_LOCATION_ASSET=HAPP_ASSETS))
    except subprocess.TimeoutExpired:
        return 'xray: test timeout'
    if run.returncode == 0:
        return 'ok'
    lines = [line for line in (run.stdout + run.stderr).splitlines() if 'Failed' in line]
    return 'xray: ' + redact(lines[-1].split('> ')[-1] if lines else 'rc=%d' % run.returncode)
