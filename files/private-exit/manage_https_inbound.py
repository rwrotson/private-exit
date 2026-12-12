#!/usr/bin/env python3
"""Create the second-hop WebSocket inbound without exposing its client secret."""
import json
import os
import secrets
import sys
import tempfile
import urllib.request
import uuid
from pathlib import Path

INSTALL = Path('/etc/x-ui/install-result.env')
CLIENT = Path('/etc/x-ui/private-exit-https-client.json')
REMARK = 'de-https'


def main():
    name, port_text = sys.argv[1:]
    port = int(port_text)
    values = {}
    for line in INSTALL.read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            key, value = line.split('=', 1)
            values[key] = value.strip().strip('"').strip("'")
    base = 'http://127.0.0.1:' + values['XUI_PANEL_PORT']
    base += '/' + values['XUI_WEB_BASE_PATH'].strip('/')
    token = values['XUI_API_TOKEN']

    def api(method, path, payload=None):
        request = urllib.request.Request(
            base.rstrip('/') + '/panel/api/' + path,
            data=None if payload is None else json.dumps(payload).encode(),
            method=method,
            headers={'Authorization': 'Bearer ' + token,
                     'Content-Type': 'application/json'})
        with urllib.request.urlopen(request, timeout=15) as response:
            result = json.load(response)
        if not result.get('success'):
            raise RuntimeError('3x-ui API rejected ' + path)
        return result.get('obj')

    def publish(client_id, path):
        material = {'server': name, 'port': 443, 'uuid': client_id, 'path': path, 'sni': name}
        if CLIENT.is_file() and json.loads(CLIENT.read_text()) == material:
            print('changed=false')
            return
        fd, name_on_disk = tempfile.mkstemp(prefix=CLIENT.name + '.', dir=CLIENT.parent)
        temp = Path(name_on_disk)
        try:
            with os.fdopen(fd, 'w') as stream:
                stream.write(json.dumps(material) + '\n')
            os.replace(temp, CLIENT)
        finally:
            temp.unlink(missing_ok=True)
        print('changed=true')

    existing = [item for item in api('GET', 'inbounds/list')
                if item.get('remark') == REMARK]
    if len(existing) > 1:
        raise RuntimeError('Multiple managed HTTPS inbounds')
    if existing:
        item = existing[0]
        if item.get('listen') != '127.0.0.1' or item.get('port') != port:
            raise RuntimeError('Managed HTTPS inbound drifted; refusing to overwrite')
        settings = item['settings']
        stream = item['streamSettings']
        settings = json.loads(settings) if isinstance(settings, str) else settings
        stream = json.loads(stream) if isinstance(stream, str) else stream
        clients = [client for client in settings['clients'] if client.get('email') == REMARK]
        if (len(clients) != 1 or stream.get('network') != 'ws'
                or not stream.get('wsSettings', {}).get('path')):
            raise RuntimeError('Managed HTTPS credentials are ambiguous')
        publish(clients[0]['id'], stream['wsSettings']['path'])
        return

    client_id = str(uuid.uuid4())
    path = '/de/' + secrets.token_urlsafe(24)
    inbound = {
        'enable': True, 'remark': REMARK, 'listen': '127.0.0.1',
        'port': port, 'protocol': 'vless', 'expiryTime': 0, 'total': 0,
        'settings': {'clients': [{'id': client_id, 'email': REMARK,
                                  'enable': True}],
                     'decryption': 'none', 'fallbacks': []},
        'streamSettings': {'network': 'ws', 'security': 'none',
                           'wsSettings': {'path': path}},
        'sniffing': {'enabled': False, 'destOverride': []},
    }
    api('POST', 'inbounds/add', inbound)
    publish(client_id, path)


if __name__ == '__main__':
    main()
