#!/usr/bin/env python3
"""Refresh RU source ranges for the transport port; fail closed when stale."""
import ipaddress
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

STATE = Path('/var/lib/private-exit/ru-filter-updated')
REGISTRIES = ('afrinic', 'apnic', 'arin', 'lacnic', 'ripencc')
HOSTS = {'afrinic': 'ftp.afrinic.net', 'apnic': 'ftp.apnic.net',
         'arin': 'ftp.arin.net', 'lacnic': 'ftp.lacnic.net',
         'ripencc': 'ftp.ripe.net'}
URL = 'https://{host}/pub/stats/{registry}/delegated-{registry}-extended-latest'


def load_ranges():
    v4, v6 = set(), set()
    for registry in REGISTRIES:
        with urllib.request.urlopen(URL.format(host=HOSTS[registry], registry=registry), timeout=90) as response:
            for raw in response:
                parts = raw.decode('ascii', 'ignore').strip().split('|')
                if len(parts) < 7 or parts[1] != 'RU' or parts[6] not in ('allocated', 'assigned'):
                    continue
                if parts[2] == 'ipv4':
                    first = ipaddress.IPv4Address(parts[3])
                    last = ipaddress.IPv4Address(int(first) + int(parts[4]) - 1)
                    v4.update(map(str, ipaddress.summarize_address_range(first, last)))
                elif parts[2] == 'ipv6':
                    v6.add(str(ipaddress.IPv6Network(parts[3] + '/' + parts[4], strict=False)))
    if len(v4) < 1000 or len(v6) < 100:
        raise RuntimeError('RU range feed unexpectedly small')
    return sorted(v4), sorted(v6)


def install(port, v4=None, v6=None):
    body = 'table inet private_exit {\n'
    if v4 is None:
        body += ('chain input { type filter hook input priority -100; policy accept;\n'
                 f' tcp dport {port} drop\n'
                 '}\n')
    else:
        body += ('set ru4 { type ipv4_addr; flags interval; auto-merge; elements = { '
                 + ', '.join(v4) + ' }; }\n')
        body += ('set ru6 { type ipv6_addr; flags interval; auto-merge; elements = { '
                 + ', '.join(v6) + ' }; }\n')
        body += ('chain input { type filter hook input priority -100; policy accept;\n'
                 f'tcp dport {port} ip saddr @ru4 drop\n'
                 f'tcp dport {port} ip6 saddr @ru6 drop\n'
                 '}\n')
    body += '}\n'
    script = 'delete table inet private_exit\n' + body
    if subprocess.run(['nft', 'list', 'table', 'inet', 'private_exit'],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        subprocess.run(['nft', 'add', 'table', 'inet', 'private_exit'], check=True)
    with tempfile.NamedTemporaryFile(mode='w', prefix='private-exit-nft-', delete=False) as f:
        f.write(script)
        name = f.name
    try:
        subprocess.run(['nft', '-c', '-f', name], check=True)
        subprocess.run(['nft', '-f', name], check=True)
    finally:
        os.unlink(name)


if __name__ == '__main__':
    port = int(sys.argv[1])
    STATE.parent.mkdir(parents=True, exist_ok=True)
    try:
        install(port, *load_ranges())
        STATE.write_text(str(int(time.time())))
    except Exception:
        if not STATE.exists() or time.time() - int(STATE.read_text()) > 48 * 3600:
            install(port)  # Block the transport port while source data is stale.
        raise
