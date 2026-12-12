#!/usr/bin/env python3
"""Create one reviewable Happ profile from an exported source JSON."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRIVATE = ROOT / 'secrets/private-exit'
spec = importlib.util.spec_from_file_location('private_exit_pairs', ROOT / 'scripts/private-exit-pairs.py')
pairs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pairs)

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--source', type=Path, default=PRIVATE / 'pilot-source.json')
parser.add_argument('--outbound-tag', help='Test one standalone outbound instead of the full profile')
parser.add_argument('--title')
parser.add_argument('--publish', action='store_true', help='Save a verified override for the next refresh')
parser.add_argument('--replace', action='store_true',
                    help='With --publish: override the provider profile even if it is full JSON')
args = parser.parse_args()

source = json.loads(args.source.read_text())
client = json.loads((PRIVATE / 'https-client.json').read_text())
node = source
if args.outbound_tag:
    candidates = [item for item in source.get('outbounds', [])
                  if item.get('tag') == args.outbound_tag
                  and item.get('protocol') in pairs.PROXY_PROTOCOLS]
    if len(candidates) != 1:
        raise SystemExit('Expected one matching proxy outbound in the exported JSON')
    node = candidates[0].copy()
    if (node.get('streamSettings', {}).get('sockopt', {}).get('dialerProxy')
            or node.get('proxySettings', {}).get('tag')):
        raise SystemExit('This outbound requires other outbounds. Use the full profile.')
    node['tag'] = 'first-hop'
parser_mode = 'replace' if args.replace else 'fallback'
title = args.title or source.get('remarks') or 'Pilot'
try:
    config = pairs.try_pair(title, node, client)
except pairs.Rejected as exc:
    raise SystemExit(f'Cannot pair this profile: {exc}')
core = pairs.topo.core_test(config, pairs.CORE)
if core not in (None, 'ok'):
    raise SystemExit(f'Happ core rejected the paired profile: {core}')
target = PRIVATE / 'pilot-paired.json'
pairs.write_private_json(target, config)
print('Wrote', target, '(core test:', core or 'core missing', ')')
if args.publish:
    with pairs.locked():
        overrides_path = PRIVATE / 'paired-overrides.json'
        overrides = pairs.read_optional_json(overrides_path)
        overrides[title] = {'mode': parser_mode, 'node': node}
        pairs.write_private_json(overrides_path, overrides)
    print(f'Saved {parser_mode} override; it applies at the next refresh')
