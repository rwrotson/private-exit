#!/usr/bin/env python3
"""Reconcile one 3x-ui Reality inbound without printing credentials."""
import json
import os
import secrets
import subprocess
import sys
import urllib.request
import uuid
from pathlib import Path

INSTALL = Path('/etc/x-ui/install-result.env')
CLIENT = Path('/etc/x-ui/private-exit-client.json')
CANDIDATES = ('www.heise.de', 'www.microsoft.com')


def install_values():
    values = {}
    for line in INSTALL.read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            key, value = line.split('=', 1)
            values[key] = value.strip().strip('"').strip("'")
    for required in ('XUI_API_TOKEN', 'XUI_PANEL_PORT', 'XUI_WEB_BASE_PATH'):
        if not values.get(required):
            raise RuntimeError(f'Missing {required} in {INSTALL}')
    return values


def probe(host):
    cmd = ['openssl', 's_client', '-connect', f'{host}:443', '-servername', host,
           '-tls1_3', '-alpn', 'h2', '-groups', 'X25519', '-verify_return_error']
    result = subprocess.run(cmd, input='', text=True, capture_output=True, timeout=10)
    output = result.stdout + result.stderr
    return (result.returncode == 0 and
            ('Protocol  : TLSv1.3' in output or 'New, TLSv1.3' in output)
            and 'ALPN protocol: h2' in output
            and 'Peer Temp Key: X25519' in output
            and 'Verify return code: 0 (ok)' in output)


def main():
    values = install_values()
    base = 'http://127.0.0.1:' + values['XUI_PANEL_PORT']
    base += '/' + values['XUI_WEB_BASE_PATH'].strip('/')
    base = base.rstrip('/')
    token = values['XUI_API_TOKEN']

    def api(method, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        request = urllib.request.Request(
            base + '/panel/api/' + path, data=data, method=method,
            headers={'Authorization': 'Bearer ' + token,
                     'Content-Type': 'application/json'})
        with urllib.request.urlopen(request, timeout=15) as response:
            body = json.load(response)
        if not body.get('success'):
            raise RuntimeError(f'3x-ui API {path}: {body.get("msg", "failure")}')
        return body.get('obj')

    existing = [x for x in api('GET', 'inbounds/list') if x.get('remark') == 'de-1']
    if len(existing) > 1:
        raise RuntimeError('Multiple de-1 inbounds; refusing to guess')
    if existing:
        if not CLIENT.exists():
            raise RuntimeError('Managed inbound exists but client secret is missing')
        if existing[0].get('listen') != '127.0.0.1':
            old = existing[0]
            inbound = {key: old[key] for key in
                       ('enable', 'remark', 'port', 'protocol', 'expiryTime',
                        'total', 'settings', 'streamSettings', 'sniffing')}
            inbound['listen'] = '127.0.0.1'
            api('POST', f"inbounds/update/{old['id']}", inbound)
            print('changed=true')
        else:
            print('changed=false')
    else:
        target = next((host for host in CANDIDATES if probe(host)), None)
        if target is None:
            raise RuntimeError('No Reality target passed TLS 1.3/h2/X25519 validation')
        pair = api('GET', 'server/getNewX25519Cert')
        client_id = str(uuid.uuid4())
        short_id = secrets.token_hex(8)
        client = {'server': sys.argv[1], 'port': 443, 'uuid': client_id,
                  'sni': target, 'public_key': pair['publicKey'],
                  'short_id': short_id, 'flow': 'xtls-rprx-vision',
                  'fingerprint': 'chrome'}
        inbound = {
            'enable': True, 'remark': 'de-1', 'listen': '127.0.0.1', 'port': 443,
            'protocol': 'vless', 'expiryTime': 0, 'total': 0,
            'settings': {'clients': [{'id': client_id, 'email': 'de-1',
                                      'flow': 'xtls-rprx-vision', 'enable': True}],
                         'decryption': 'none', 'fallbacks': []},
            'streamSettings': {
                'network': 'tcp', 'security': 'reality',
                'realitySettings': {'show': False, 'dest': f'{target}:443',
                                    'xver': 0, 'serverNames': [target],
                                    'privateKey': pair['privateKey'],
                                    'shortIds': [short_id]}},
            'sniffing': {'enabled': False, 'destOverride': []}}
        api('POST', 'inbounds/add', inbound)
        temp = CLIENT.with_suffix('.tmp')
        temp.write_text(json.dumps(client, indent=2) + '\n')
        os.chmod(temp, 0o600)
        os.replace(temp, CLIENT)
        print('changed=true')

    settings = api('POST', 'setting/all', {})
    if settings.get('webListen') != '127.0.0.1':
        settings['webListen'] = '127.0.0.1'
        api('POST', 'setting/update', settings)
        print('panel_bind_changed=true')
        subprocess.run(['systemctl', 'restart', 'x-ui'], check=True)


if __name__ == '__main__':
    main()
