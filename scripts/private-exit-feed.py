#!/usr/bin/env python3
"""Serve the generated Happ subscription on loopback only."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from private_exit_config import CONFIG

PRIVATE = Path(__file__).resolve().parent.parent / 'secrets/private-exit'
TOKEN = (PRIVATE / 'feed-token').read_text().strip()
FEED = PRIVATE / 'paired-subscription.json'


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/' + TOKEN:
            self.send_error(404)
            return
        try:
            data = FEED.read_bytes()
        except FileNotFoundError:
            self.send_error(503)
            return
        self.served_sha = hashlib.sha256(data).hexdigest()[:12]
        self.send_response(200)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('profile-update-interval', '1')
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args):
        pass

    def log_request(self, code='-', size='-'):
        # The default access log includes the URL and its subscription token.
        method = self.command if self.command in ('GET', 'HEAD') else 'other'
        sha = getattr(self, 'served_sha', None)
        agent = 'happ' if (self.headers.get('User-Agent') or '').lower().startswith('happ') else 'other'
        super().log_message('subscription request method=%s status=%s client=%s' + (' sha=%s' if sha else ''),
                            method, code, agent, *([sha] if sha else []))


if __name__ == '__main__':
    HTTPServer(('127.0.0.1', CONFIG['feed_port']), Handler).serve_forever()
