"""Zero-App-key GitHub webhook listener behind Tailscale Funnel."""
from __future__ import annotations
import argparse
import hashlib
import hmac
import json
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

__all__ = ['DEFAULT_PATH', 'MAX_BODY_BYTES', 'ALLOWED_EVENTS', 'verify_github_signature', 'create_webhook_server', 'assert_allowed_target', 'main']

DEFAULT_PATH = '/webhook/github'
MAX_BODY_BYTES = 262144
ALLOWED_EVENTS = frozenset({'pull_request', 'check_suite', 'check_run', 'workflow_run', 'status', 'ping'})
_FORBIDDEN = frozenset({'gateway-checks', 'sov-qa'})
_REPO_RE = re.compile(r'[a-z0-9-]+')
_SIG_RE = re.compile(r'[0-9a-f]{64}')

def assert_allowed_target(repo):
    if isinstance(repo, str) and repo.strip().lower() in _FORBIDDEN:
        raise ValueError('forbidden_repo')
    if not isinstance(repo, str) or _REPO_RE.fullmatch(repo) is None or repo in {'.', '..'}:
        raise ValueError('invalid_repo')
    return repo

def verify_github_signature(raw_body, signature_header, secret):
    if not isinstance(raw_body, (bytes, bytearray)) or not isinstance(signature_header, str) or not isinstance(secret, str) or not secret:
        return False
    if not signature_header.startswith('sha256='):
        return False
    provided = signature_header[7:]
    if _SIG_RE.fullmatch(provided) is None:
        return False
    expected = hmac.new(secret.encode('utf-8'), bytes(raw_body), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided)

def create_webhook_server(host, port, *, webhook_secret, allowed_repos, store, expected_owner='sovereignworks', path=DEFAULT_PATH, max_body_bytes=MAX_BODY_BYTES, max_requests_per_min=120, now_fn=None):
    if not isinstance(webhook_secret, str) or len(webhook_secret) < 16:
        raise ValueError('invalid_webhook_secret')
    if allowed_repos is None or isinstance(allowed_repos, (str, bytes)):
        raise ValueError('invalid_allowed_repos')
    allowed = set(allowed_repos)
    if not allowed:
        raise ValueError('invalid_allowed_repos')
    for repo in allowed:
        assert_allowed_target(repo)
    if store is None or not hasattr(store, 'mark_repo_dirty'):
        raise ValueError('invalid_store')
    if not isinstance(path, str) or not path.startswith('/'):
        raise ValueError('invalid_path')
    if isinstance(max_body_bytes, bool):
        raise ValueError('invalid_max_body_bytes')
    try:
        max_body_cap = int(max_body_bytes)
    except Exception:
        raise ValueError('invalid_max_body_bytes') from None
    if max_body_cap <= 0 or max_body_cap > MAX_BODY_BYTES:
        raise ValueError('invalid_max_body_bytes')
    limit_per_min = int(max_requests_per_min)
    if limit_per_min <= 0:
        raise ValueError('invalid_rate_limit')
    now = now_fn or time.time
    state = {'window_start': float(now()), 'count': 0}
    lock = threading.Lock()
    def _rate_limited():
        with lock:
            current = float(now())
            if current - state['window_start'] >= 60.0:
                state['window_start'] = current
                state['count'] = 0
            state['count'] += 1
            return state['count'] > limit_per_min
    class Handler(BaseHTTPRequestHandler):
        server_version = 'sovworks-webhook/1.0'
        def log_message(self, fmt, *args):
            return
        def _send_json(self, status, payload):
            body = json.dumps(payload).encode('utf-8')
            try:
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if getattr(self, 'command', None) != 'HEAD':
                    self.wfile.write(body)
            except Exception:
                pass
        def _non_post(self):
            if self.path != path:
                self._send_json(404, {'error': 'not_found'})
            else:
                self._send_json(405, {'error': 'method_not_allowed'})
        def __getattr__(self, name):
            if name.startswith('do_'):
                return self._non_post
            raise AttributeError(name)
        do_GET = _non_post
        do_PUT = _non_post
        do_PATCH = _non_post
        do_DELETE = _non_post
        do_HEAD = _non_post
        do_OPTIONS = _non_post
        do_TRACE = _non_post
        do_CONNECT = _non_post
        def do_POST(self):
            if self.path != path:
                self._send_json(404, {'error': 'not_found'})
                return
            if _rate_limited():
                self._send_json(429, {'error': 'rate_limited'})
                return
            if self.headers.get('Transfer-Encoding') is not None:
                self._send_json(400, {'error': 'invalid_transfer_encoding'})
                return
            all_lengths = self.headers.get_all('Content-Length') or []
            if len(all_lengths) != 1:
                self._send_json(400, {'error': 'invalid_content_length'})
                return
            length_raw = all_lengths[0]
            if not isinstance(length_raw, str) or not length_raw.isascii() or not length_raw.isdigit():
                self._send_json(400, {'error': 'invalid_content_length'})
                return
            if len(length_raw) > 10:
                self._send_json(413, {'error': 'payload_too_large'})
                return
            length = int(length_raw)
            if length > max_body_cap:
                self._send_json(413, {'error': 'payload_too_large'})
                return
            raw = self.rfile.read(length) if length else b''
            if len(raw) != length:
                self._send_json(400, {'error': 'invalid_content_length'})
                return
            sig = self.headers.get('X-Hub-Signature-256')
            if not verify_github_signature(raw, sig, webhook_secret):
                self._send_json(401, {'error': 'invalid_signature'})
                return
            delivery = self.headers.get('X-GitHub-Delivery')
            if not isinstance(delivery, str) or not delivery or not delivery.isascii() or delivery.strip() != delivery:
                self._send_json(400, {'error': 'missing_delivery'})
                return
            event = self.headers.get('X-GitHub-Event')
            if not isinstance(event, str) or not event or not event.isascii():
                self._send_json(400, {'error': 'missing_event'})
                return
            if event == 'ping':
                self._send_json(200, {'ok': True, 'event': 'ping'})
                return
            if event not in ALLOWED_EVENTS:
                self._send_json(202, {'ok': True, 'ignored': True})
                return
            try:
                payload = json.loads(raw.decode('utf-8'))
            except Exception:
                self._send_json(400, {'error': 'invalid_json'})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {'error': 'invalid_json'})
                return
            repo_obj = payload.get('repository')
            if not isinstance(repo_obj, dict):
                self._send_json(400, {'error': 'invalid_repository'})
                return
            repo_name = repo_obj.get('name')
            owner_obj = repo_obj.get('owner')
            if not isinstance(owner_obj, dict):
                self._send_json(400, {'error': 'invalid_repository'})
                return
            owner_login = owner_obj.get('login')
            if not isinstance(repo_name, str) or not repo_name or not isinstance(owner_login, str) or not owner_login:
                self._send_json(400, {'error': 'invalid_repository'})
                return
            if owner_login != expected_owner or repo_name not in allowed:
                self._send_json(403, {'error': 'repo_not_allowed'})
                return
            try:
                result = store.mark_repo_dirty(repo_name, delivery)
            except Exception:
                self._send_json(503, {'error': 'queue_unavailable'})
                return
            if isinstance(result, dict) and result.get('duplicate'):
                self._send_json(200, {'ok': True, 'duplicate': True})
                return
            generation = result.get('generation') if isinstance(result, dict) else None
            self._send_json(202, {'ok': True, 'enqueued': True, 'repo': repo_name, 'generation': generation})
    return ThreadingHTTPServer((host, int(port)), Handler)

def _read_secret_file(file_path):
    return Path(file_path).read_text(encoding='utf-8').strip()

def main(argv=None):
    parser = argparse.ArgumentParser(prog='sovworks-webhook')
    parser.add_argument('--webhook-secret-file', required=True)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=18800)
    parser.add_argument('--dsn-file', required=True)
    parser.add_argument('--allowed-repos', required=True)
    args = parser.parse_args(argv)
    secret = _read_secret_file(args.webhook_secret_file)
    dsn = _read_secret_file(args.dsn_file)
    repos = [p.strip() for p in str(args.allowed_repos).replace(',', ' ').split() if p.strip()]
    try:
        from .event_queue import PostgresDirtyFlagStore
    except Exception:
        from sov_qa.event_queue import PostgresDirtyFlagStore
    store = PostgresDirtyFlagStore(dsn)
    store.ensure_schema()
    server = create_webhook_server(args.host, args.port, webhook_secret=secret, allowed_repos=repos, store=store)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
