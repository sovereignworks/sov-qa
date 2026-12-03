import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import random
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import Mock, patch

from sov_qa import auto_merge_handoff as am
from sov_qa import event_queue as eq
from sov_qa import webhook_server as wh


REPO = 'widget-service'
OWNER = 'sovereignworks'
SHA = 'a' * 40
SECRET = 'synthetic-' + 'webhook-secret-12345'
TOKEN = 'gh' + 's_' + 'synthetic-token-only'
DSN = 'postgresql://fixture:' + 'gh' + 'p_' + 'synthetic-password@invalid/fixture'


def serve(case, server):
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
    thread.start()

    def stop():
        server.shutdown()
        server.server_close()
        thread.join(5)
        case.assertFalse(thread.is_alive(), 'server thread did not terminate')

    case.addCleanup(stop)
    return server.server_address[1]


class SQLiteFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='story-7ce5a3f1-')
        self.addCleanup(self.temp.cleanup)
        self.now = 100000.0
        self.store = eq.SqliteTestDirtyFlagStore(
            Path(self.temp.name) / 'queue.sqlite', now_fn=lambda: self.now)
        self.store.ensure_schema()


class WebhookTests(SQLiteFixture):
    def setUp(self):
        super().setUp()
        self.port = self.start_server(self.store)

    def start_server(self, store, limit=120):
        return serve(self, wh.create_webhook_server(
            '127.0.0.1', 0, webhook_secret=SECRET,
            allowed_repos=[REPO], store=store,
            max_requests_per_min=limit, now_fn=lambda: self.now))

    def body(self, repo=REPO):
        return json.dumps({
            'repository': {'name': repo, 'owner': {'login': OWNER}},
            'pull_requests': [],
            'check_suite': {'pull_requests': []},
        }).encode('utf-8')

    def request(self, *, body=None, event='pull_request', delivery='delivery-1',
                signature='valid', lengths=None, extra=(), method='POST',
                path='/webhook/github', port=None):
        body = self.body() if body is None else body
        lengths = [str(len(body))] if lengths is None else lengths
        headers = [('Host', '127.0.0.1'), ('Connection', 'close')]
        headers.extend(('Content-Length', value) for value in lengths)
        headers.extend([('X-GitHub-Delivery', delivery), ('X-GitHub-Event', event)])
        if signature == 'valid':
            signature = 'sha256=' + hmac.new(
                SECRET.encode('utf-8'), body, hashlib.sha256).hexdigest()
        if signature is not None:
            headers.append(('X-Hub-Signature-256', signature))
        headers.extend(extra)
        wire = (method + ' ' + path + ' HTTP/1.1\r\n' + ''.join(
            key + ': ' + value + '\r\n' for key, value in headers) + '\r\n').encode('ascii')
        with socket.create_connection(('127.0.0.1', port or self.port), timeout=5) as sock:
            sock.sendall(wire + body)
            sock.shutdown(socket.SHUT_WR)
            response = http.client.HTTPResponse(sock)
            try:
                response.begin()
                status = response.status
                payload = json.loads(response.read().decode('utf-8'))
            finally:
                response.close()
        return status, payload

    def assert_rejected(self, expected, code=None, **kwargs):
        status, payload = self.request(**kwargs)
        self.assertEqual(status, expected)
        if code is not None:
            self.assertEqual(payload, {'error': code})
        self.assertEqual(self.store.claim_dirty_repos(), [])

    def test_signed_events_and_replays(self):
        for generation, event in enumerate(('pull_request', 'check_suite'), 1):
            with self.subTest(event=event):
                delivery = 'delivery-' + str(generation)
                status, payload = self.request(event=event, delivery=delivery)
                self.assertEqual(status, 202)
                self.assertTrue(payload['enqueued'])
                self.assertEqual(payload['generation'], generation)
                rows = self.store.claim_dirty_repos()
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]['repo'], REPO)
                self.assertEqual(rows[0]['generation'], generation)
                self.assertEqual(rows[0]['last_delivery_id'], delivery)
                status, payload = self.request(event=event, delivery=delivery)
                self.assertEqual((status, payload), (200, {'ok': True, 'duplicate': True}))
                self.assertEqual(self.store.claim_dirty_repos(), rows)

    def test_missing_and_bad_hmac(self):
        for signature in (None, 'sha256=' + '0' * 64, 'sha1=' + '0' * 40):
            with self.subTest(signature=signature):
                self.assert_rejected(401, 'invalid_signature', signature=signature)

    def test_oversized_body(self):
        self.assert_rejected(413, 'payload_too_large', body=b'x' * (262144 + 1))

    def test_full_raw_length_is_bounded(self):
        self.assert_rejected(413, 'payload_too_large', body=b'1', lengths=['0' * 5000 + '1'])

    def test_query_path_is_not_endpoint(self):
        self.assert_rejected(404, 'not_found', path='/webhook/github?extra=1')

    def test_methods(self):
        for method in ('GET', 'TRACE'):
            with self.subTest(method=method):
                self.assert_rejected(405, 'method_not_allowed', method=method)

    def test_invalid_framing(self):
        cases = [
            {'extra': [('Transfer-Encoding', 'chunked')]},
            {'lengths': ['10', '10']},
            {'lengths': ['+10']},
            {'lengths': []},
            {'body': b'{}', 'lengths': ['10']},
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                self.assert_rejected(400, **kwargs)

    def test_unhashable_repository(self):
        self.assert_rejected(400, 'invalid_repository', body=self.body([]))

    def test_unallowlisted_repository(self):
        self.assert_rejected(403, 'repo_not_allowed', body=self.body('other-service'))

    def test_store_failure_is_503(self):
        failing = Mock()
        failing.mark_repo_dirty.side_effect = eq.EventQueueError(DSN)
        port = self.start_server(failing)
        self.assert_rejected(503, 'queue_unavailable', port=port)
        failing.mark_repo_dirty.assert_called_once_with(REPO, 'delivery-1')

    def test_rate_limit_burst_and_window_reset(self):
        port = self.start_server(self.store, limit=2)
        for index in range(2):
            status, _ = self.request(port=port, delivery='burst-' + str(index))
            self.assertEqual(status, 202)
        status, payload = self.request(port=port, delivery='burst-blocked')
        self.assertEqual((status, payload), (429, {'error': 'rate_limited'}))
        self.assertEqual(self.store.claim_dirty_repos()[0]['generation'], 2)
        self.now += 60
        status, _ = self.request(port=port, delivery='burst-next-window')
        self.assertEqual(status, 202)
        self.assertEqual(self.store.claim_dirty_repos()[0]['generation'], 3)


class QueueTests(SQLiteFixture):
    def test_coalescing_and_mid_run_generation_race(self):
        self.assertEqual(self.store.mark_repo_dirty(REPO, 'one')['generation'], 1)
        claimed = self.store.claim_dirty_repos()
        self.assertEqual(len(claimed), 1)
        self.assertEqual(claimed[0]['generation'], 1)
        self.assertEqual(self.store.mark_repo_dirty(REPO, 'two')['generation'], 2)
        self.assertFalse(self.store.ack_repo_clean(REPO, claimed[0]['generation']))
        dirty = self.store.claim_dirty_repos()
        self.assertEqual(len(dirty), 1)
        self.assertEqual(dirty[0]['generation'], 2)
        self.assertEqual(dirty[0]['last_delivery_id'], 'two')
        self.assertTrue(self.store.ack_repo_clean(REPO, 2))
        self.assertEqual(self.store.claim_dirty_repos(), [])

    def test_default_24_hour_dedupe_expiry(self):
        self.assertEqual(eq.DEFAULT_DEDUPE_TTL_S, 86400.0)
        self.store.mark_repo_dirty(REPO, 'same')
        self.now += 86399
        self.assertTrue(self.store.mark_repo_dirty(REPO, 'same')['duplicate'])
        self.assertEqual(self.store.claim_dirty_repos()[0]['generation'], 1)
        self.now += 2
        result = self.store.mark_repo_dirty(REPO, 'same')
        self.assertFalse(result['duplicate'])
        self.assertEqual(result['generation'], 2)

    def test_immediate_notification_and_dropped_notification_poll(self):
        self.store.mark_repo_dirty(REPO, 'wake')
        started = time.monotonic()
        self.assertTrue(self.store.wait_for_dirty_event(0))
        self.assertLess(time.monotonic() - started, 2)
        self.store.mark_repo_dirty(REPO, 'dropped')
        self.store._wake.clear()
        started = time.monotonic()
        self.assertFalse(self.store.wait_for_dirty_event(0.02))
        self.assertLessEqual(time.monotonic() - started, 2)
        self.assertEqual(self.store.claim_dirty_repos()[0]['generation'], 2)
        with patch.object(self.store._wake, 'wait', return_value=False) as wait:
            self.assertFalse(self.store.wait_for_dirty_event(1000))
        wait.assert_called_once_with(2.0)

    def test_forbidden_targets_never_enqueue(self):
        for repo in ('sov-qa', 'gateway-checks', ' SOV-QA ', [], '../escape'):
            with self.subTest(repo=repo):
                with self.assertRaises(eq.EventQueueError):
                    self.store.mark_repo_dirty(repo, 'blocked')
        self.assertEqual(self.store.claim_dirty_repos(), [])


class FakeConnection:
    def __init__(self, *, inserted=True, generation=1, rows=(), rowcount=1, error=None):
        self.inserted = inserted
        self.generation = generation
        self.rows = list(rows)
        self.rowcount = rowcount
        self.error = error
        self.sql = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False
        self.current = ''

    def cursor(self):
        return self

    def execute(self, sql, params=()):
        self.sql.append((sql, params))
        self.current = sql
        if self.error is not None:
            raise self.error
        return self

    def fetchone(self):
        if self.current.startswith('INSERT INTO webhook_deliveries'):
            return ('delivery',) if self.inserted else None
        return (self.generation,)

    def fetchall(self):
        return self.rows

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


class NotifyConnection(FakeConnection):
    def __init__(self, *, notifications=(), notify_error=None, **kwargs):
        super().__init__(**kwargs)
        self.notifications = notifications
        self.notify_error = notify_error
        self.timeouts = []

    def notifies(self, *, timeout):
        self.timeouts.append(timeout)
        if self.notify_error is not None:
            raise self.notify_error
        yield from self.notifications


class PostgresTests(unittest.TestCase):
    def store(self, conn):
        connect = Mock(return_value=conn)
        store = eq.PostgresDirtyFlagStore(DSN, connect_fn=connect, now_fn=lambda: 100000.0)
        return store, connect

    def assert_sanitized(self, operation, code='queue_unavailable'):
        with self.assertRaises(eq.EventQueueError) as caught:
            operation()
        self.assertEqual(str(caught.exception), code)
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertNotIn(DSN, str(caught.exception))
        self.assertNotIn(DSN, repr(caught.exception))

    def test_atomic_insert_notify_and_commit(self):
        conn = FakeConnection(generation=7)
        store, connect = self.store(conn)
        result = store.mark_repo_dirty(REPO, 'delivery')
        self.assertEqual(result, {'duplicate': False, 'enqueued': True, 'repo': REPO, 'generation': 7})
        connect.assert_called_once_with(DSN)
        statements = [' '.join(sql.split()).upper() for sql, _ in conn.sql]
        self.assertTrue(statements[0].startswith('DELETE FROM WEBHOOK_DELIVERIES'))
        self.assertEqual(conn.sql[0][1], (13600.0,))
        self.assertIn('ON CONFLICT (DELIVERY_ID) DO NOTHING RETURNING DELIVERY_ID', statements[1])
        self.assertEqual(conn.sql[1][1], ('delivery', REPO, 100000.0))
        self.assertIn('GENERATION = REPO_DIRTY_FLAGS.GENERATION + 1', statements[2])
        self.assertEqual(conn.sql[3], ('SELECT pg_notify(%s, %s)', (eq.NOTIFY_CHANNEL, REPO)))
        self.assertEqual(conn.commits, 1)
        self.assertTrue(conn.closed)

    def test_duplicate_does_not_increment_or_notify(self):
        conn = FakeConnection(inserted=False)
        store, _ = self.store(conn)
        result = store.mark_repo_dirty(REPO, 'delivery')
        self.assertEqual(result, {'duplicate': True, 'enqueued': False, 'repo': REPO, 'generation': None})
        self.assertEqual(len(conn.sql), 2)
        self.assertEqual(conn.commits, 1)
        self.assertTrue(conn.closed)

    def test_schema_claim_and_generation_guard(self):
        conn = FakeConnection()
        store, _ = self.store(conn)
        store.ensure_schema()
        self.assertEqual(len(conn.sql), 2)
        self.assertTrue(all(sql.startswith('CREATE TABLE IF NOT EXISTS') for sql, _ in conn.sql))
        self.assertEqual(conn.commits, 1)
        self.assertTrue(conn.closed)
        for row in ((REPO, 2, 100000.0, 'delivery'),
                    {'repo': REPO, 'generation': 2, 'updated_at': 100000.0, 'last_delivery_id': 'delivery'}):
            with self.subTest(row=row):
                conn = FakeConnection(rows=[row])
                store, _ = self.store(conn)
                self.assertEqual(store.claim_dirty_repos(), [
                    {'repo': REPO, 'generation': 2, 'updated_at': 100000.0, 'last_delivery_id': 'delivery'}])
                self.assertTrue(conn.closed)
        for count in (0, 1):
            with self.subTest(rowcount=count):
                conn = FakeConnection(rowcount=count)
                store, _ = self.store(conn)
                self.assertEqual(store.ack_repo_clean(REPO, 1), bool(count))
                self.assertEqual(conn.sql, [
                    ('UPDATE repo_dirty_flags SET dirty = FALSE WHERE repo = %s AND generation = %s', (REPO, 1))])
                self.assertTrue(conn.closed)

    def test_listen_immediate_notification_and_capped_fallback(self):
        for notifications, expected in (([object()], True), ([], False)):
            with self.subTest(expected=expected):
                conn = NotifyConnection(notifications=notifications)
                store, _ = self.store(conn)
                self.assertEqual(store.wait_for_dirty_event(999), expected)
                self.assertEqual(conn.sql, [('LISTEN sovworks_repo_dirty', ())])
                self.assertEqual(conn.timeouts, [2.0])
                self.assertEqual(conn.commits, 1)
                self.assertTrue(conn.closed)
        conn = FakeConnection()
        store, _ = self.store(conn)
        with patch('select.select', return_value=([], [], [])) as select:
            self.assertFalse(store.wait_for_dirty_event(999))
        select.assert_called_once_with([conn], [], [], 2.0)
        self.assertTrue(conn.closed)

    def test_all_five_boundaries_sanitize_cursor_errors(self):
        operations = (
            lambda store: store.ensure_schema(),
            lambda store: store.mark_repo_dirty(REPO, 'delivery'),
            lambda store: store.claim_dirty_repos(),
            lambda store: store.ack_repo_clean(REPO, 1),
            lambda store: store.wait_for_dirty_event(0),
        )
        for index, operation in enumerate(operations):
            for error_type in (RuntimeError, eq.EventQueueError):
                with self.subTest(boundary=index, error=error_type.__name__):
                    conn = FakeConnection(error=error_type(DSN))
                    store, _ = self.store(conn)
                    self.assert_sanitized(lambda: operation(store))
                    self.assertTrue(conn.closed)
                    if index == 1:
                        self.assertEqual(conn.rollbacks, 1)

    def test_connect_failure_is_sanitized_at_each_boundary(self):
        operations = (
            lambda store: store.ensure_schema(),
            lambda store: store.mark_repo_dirty(REPO, 'delivery'),
            lambda store: store.claim_dirty_repos(),
            lambda store: store.ack_repo_clean(REPO, 1),
            lambda store: store.wait_for_dirty_event(0),
        )
        for index, operation in enumerate(operations):
            with self.subTest(boundary=index):
                connect = Mock(side_effect=eq.EventQueueError(DSN))
                store = eq.PostgresDirtyFlagStore(DSN, connect_fn=connect)
                self.assert_sanitized(lambda: operation(store))
                connect.assert_called_once_with(DSN)

    def test_notification_select_and_poll_errors_are_not_swallowed(self):
        for error_type in (RuntimeError, eq.EventQueueError):
            with self.subTest(stage='notifies', error=error_type.__name__):
                conn = NotifyConnection(notify_error=error_type(DSN))
                store, _ = self.store(conn)
                self.assert_sanitized(lambda: store.wait_for_dirty_event(0))
                self.assertTrue(conn.closed)
            with self.subTest(stage='select', error=error_type.__name__):
                conn = FakeConnection()
                store, _ = self.store(conn)
                with patch('select.select', side_effect=error_type(DSN)):
                    self.assert_sanitized(lambda: store.wait_for_dirty_event(0))
                self.assertTrue(conn.closed)
            with self.subTest(stage='poll', error=error_type.__name__):
                conn = FakeConnection()
                conn.poll = Mock(side_effect=error_type(DSN))
                store, _ = self.store(conn)
                with patch('select.select', return_value=([conn], [], [])):
                    self.assert_sanitized(lambda: store.wait_for_dirty_event(0))
                conn.poll.assert_called_once_with()
                self.assertTrue(conn.closed)


# Temporary, deliberately non-production RSA certificate generation keeps the
# HTTPS fixture independent of openssl executables and third-party packages.
def der(tag, payload):
    size = len(payload)
    encoded = size.to_bytes(max(1, (size.bit_length() + 7) // 8), 'big')
    length = bytes([size]) if size < 128 else bytes([128 + len(encoded)]) + encoded
    return bytes([tag]) + length + payload


def seq(*items):
    return der(48, b''.join(items))


def integer(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), 'big')
    return der(2, (b'\x00' if raw[0] & 128 else b'') + raw)


def fixture_prime(rng):
    while True:
        value = rng.getrandbits(1024) | (1 << 1023) | 1
        if (value - 1) % 65537 == 0:
            continue
        if any(value % prime == 0 for prime in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)):
            continue
        odd = value - 1
        shifts = 0
        while odd % 2 == 0:
            shifts += 1
            odd //= 2
        probable = True
        for _ in range(32):
            witness = pow(rng.randrange(2, value - 1), odd, value)
            if witness in (1, value - 1):
                continue
            for _ in range(shifts - 1):
                witness = pow(witness, 2, value)
                if witness == value - 1:
                    break
            else:
                probable = False
                break
        if probable:
            return value


def tls_fixture(directory):
    import base64
    rng = random.Random(0x7CE5A3F1)
    p = fixture_prime(rng)
    q = fixture_prime(rng)
    if p == q:
        raise AssertionError('fixture primes must differ')
    modulus = p * q
    exponent = 65537
    private = pow(exponent, -1, (p - 1) * (q - 1))
    key = seq(*(integer(value) for value in (
        0, modulus, exponent, private, p, q,
        private % (p - 1), private % (q - 1), pow(q, -1, p))))
    rsa_algorithm = seq(der(6, bytes.fromhex('2a864886f70d010101')), der(5, b''))
    signature_algorithm = seq(der(6, bytes.fromhex('2a864886f70d01010b')), der(5, b''))
    name = seq(der(49, seq(der(6, bytes.fromhex('550403')), der(12, b'127.0.0.1'))))
    validity = seq(der(23, b'200101000000Z'), der(24, b'20990101000000Z'))
    public = seq(rsa_algorithm, der(3, b'\x00' + seq(integer(modulus), integer(exponent))))
    tbs = seq(integer(1), signature_algorithm, name, validity, name, public)
    digest_info = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(tbs).digest()
    width = (modulus.bit_length() + 7) // 8
    padded = b'\x00\x01' + b'\xff' * (width - len(digest_info) - 3) + b'\x00' + digest_info
    signature = pow(int.from_bytes(padded, 'big'), private, modulus).to_bytes(width, 'big')
    certificate = seq(tbs, signature_algorithm, der(3, b'\x00' + signature))

    def write_pem(filename, label, data):
        encoded = base64.b64encode(data).decode('ascii')
        contents = '-----BEGIN ' + label + '-----\n'
        contents += '\n'.join(encoded[index:index + 64] for index in range(0, len(encoded), 64))
        contents += '\n-----END ' + label + '-----\n'
        path = directory / filename
        path.write_text(contents, encoding='ascii')
        return path

    cert_path = write_pem('fixture-cert.pem', 'CERTIFICATE', certificate)
    key_path = write_pem('fixture-key.pem', 'RSA PRIVATE KEY', key)
    os.chmod(key_path, 0o600)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    return context


class AutoMergeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='story-7ce5a3f1-tls-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.context = tls_fixture(Path(cls.temp.name))

    def setUp(self):
        self.work = tempfile.TemporaryDirectory(prefix='story-7ce5a3f1-merge-')
        self.addCleanup(self.work.cleanup)
        directory = Path(self.work.name)
        self.log = directory / 'merge-calls.jsonl'
        self.log.write_text('', encoding='utf-8')
        self.stub = directory / 'sovworks-merge'
        script = '#!' + sys.executable + '\n'
        script += 'import json, sys\n'
        script += 'with open(' + repr(str(self.log)) + ', "a", encoding="utf-8") as stream:\n'
        script += '    stream.write(json.dumps(sys.argv[1:]) + "\\n")\n'
        script += 'print(json.dumps({"ok": True}))\n'
        self.stub.write_text(script, encoding='utf-8')
        os.chmod(self.stub, 0o700)
        self.run_data = {
            'id': 1234, 'name': 'review/cross-family', 'app': {'id': 6029924},
            'head_sha': SHA, 'status': 'completed', 'conclusion': 'success',
        }
        self.requests = []
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format_string, *values):
                return

            def do_GET(self):
                fixture.requests.append((self.path, self.headers.get('Authorization')))
                body = json.dumps({'check_runs': [fixture.run_data]}).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.addCleanup(server.server_close)
        server.socket = self.context.wrap_socket(server.socket, server_side=True)
        port = serve(self, server)
        self.base = 'https://127.0.0.1:' + str(port)
        client_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_context.check_hostname = False
        client_context.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=client_context))

    def command(self):
        return [str(self.stub), '--enable-auto-merge', '--repo', OWNER + '/' + REPO,
                '--pr', '17', '--head-sha', SHA, '--method', 'SQUASH']

    def enable(self, *, repo=REPO, files=None, **overrides):
        options = {
            'read_token': TOKEN, 'merge_cmd': self.command(),
            'opener': self.opener, 'api_base': self.base,
            'allowed_hosts': {'127.0.0.1'}, 'timeout_s': 5,
        }
        options.update(overrides)
        return am.enable_github_auto_merge(
            OWNER, repo, 17, SHA, ['src/widget.py'] if files is None else files, **options)

    def calls(self):
        # This is generated execution data, never repository source.
        return [json.loads(line) for line in self.log.read_text(encoding='utf-8').splitlines()]

    def assert_blocked(self, code, **kwargs):
        with self.assertRaises(am.AutoMergeHandoffError) as caught:
            self.enable(**kwargs)
        self.assertEqual(str(caught.exception), code)
        self.assertEqual(self.calls(), [])

    def test_exact_sha_check_enables_real_executable_handoff(self):
        result = self.enable(files=['src/widget.py', 'tests/test_widget.py'])
        self.assertEqual(result, {
            'ok': True, 'auto_merge_enabled': True, 'owner': OWNER,
            'repo': REPO, 'pr': 17, 'head_sha': SHA,
            'merge_method': 'SQUASH', 'review_check_id': 1234,
        })
        self.assertEqual(self.calls(), [self.command()[1:]])
        self.assertEqual(self.requests, [(
            '/repos/' + OWNER + '/' + REPO + '/commits/' + SHA + '/check-runs',
            'Bearer' + ' ' + TOKEN)])

    def test_forbidden_repositories(self):
        for repo in ('sov-qa', 'gateway-checks'):
            with self.subTest(repo=repo):
                self.assert_blocked('forbidden_repo', repo=repo)
        self.assertEqual(self.requests, [])

    def test_protected_file(self):
        self.assert_blocked('forbidden_protected_path', files=['src/widget.py', '.github/workflows/ci.yml'])
        self.assertEqual(self.requests, [])

    def test_wrong_app_stale_sha_failed_or_incomplete_check(self):
        original = dict(self.run_data)
        cases = [
            {'app': {'id': 999999}},
            {'head_sha': 'b' * 40},
            {'conclusion': 'failure'},
            {'status': 'in_progress'},
            {'name': 'untrusted-review'},
        ]
        for changes in cases:
            with self.subTest(changes=changes):
                self.run_data = dict(original, **changes)
                before = len(self.requests)
                self.assert_blocked('review_check_not_green')
                self.assertEqual(len(self.requests), before + 1)

    def test_identity_overrides_fail_before_network_or_merge(self):
        for overrides in ({'review_app_id': 999999}, {'check_name': 'untrusted-review'},
                          {'review_app_id': True}):
            with self.subTest(overrides=overrides):
                self.assert_blocked('invalid_review_identity', **overrides)
        self.assertEqual(self.requests, [])

    def test_invalid_callback_result_is_called_once_without_retry(self):
        for result in (None, [], 'success', True, {'ok': False}, {'ok': 1}):
            with self.subTest(result=result):
                callback = Mock(return_value=result)
                before = len(self.requests)
                self.assert_blocked('auto_merge_failed', merge_fn=callback)
                callback.assert_called_once_with(OWNER, REPO, 17, SHA, 'SQUASH')
                self.assertEqual(len(self.requests), before + 1)

    def test_callback_exception_is_sanitized_without_retry(self):
        for error_type in (TypeError, RuntimeError, am.AutoMergeHandoffError):
            with self.subTest(error=error_type.__name__):
                callback = Mock(side_effect=error_type(TOKEN))
                with self.assertRaises(am.AutoMergeHandoffError) as caught:
                    self.enable(merge_fn=callback)
                self.assertEqual(str(caught.exception), 'auto_merge_failed')
                self.assertIsNone(caught.exception.__cause__)
                self.assertTrue(caught.exception.__suppress_context__)
                self.assertNotIn(TOKEN, str(caught.exception))
                callback.assert_called_once_with(OWNER, REPO, 17, SHA, 'SQUASH')
                self.assertEqual(self.calls(), [])


if __name__ == '__main__':
    unittest.main()
