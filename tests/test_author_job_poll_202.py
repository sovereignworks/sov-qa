import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sov_qa.author_job import AuthorJobError, call_author_lane

CALL_ID = "a" * 32
RUNNING = {"id": CALL_ID, "state": "running"}
RESULT = {"summary": "ok", "files": {"a.py": "x = 1\n"}}
DONE = {
    "id": CALL_ID,
    "state": "done",
    "answer": json.dumps(RESULT),
    "result": RESULT,
}
ATT = {
    "id": CALL_ID,
    "state": "done",
    "caller": "sovworks-author",
    "family": "openai",
    "target_repo": "sovereignworks/sov-agent",
    "target_branch": "sovworks/e49c3501",
    "story_id": "e49c3501",
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._send(self.server.post_status, RUNNING)

    def do_GET(self):
        if self.path.endswith("/attestation"):
            self._send(200, ATT)
            return
        self.server.poll_count += 1
        polls = self.server.polls
        status, payload = polls[min(self.server.poll_count, len(polls)) - 1]
        self._send(status, payload)


class AuthorJobPoll202Test(unittest.TestCase):
    def _start(self, post_status, polls):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.post_status = post_status
        server.polls = polls
        server.poll_count = 0
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def cleanup():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(cleanup)
        return server, f"http://127.0.0.1:{server.server_address[1]}"

    def _call(self, url, **kwargs):
        return call_author_lane(
            url,
            token="test-token-123456",
            target_repo="sovereignworks/sov-agent",
            branch="sovworks/e49c3501",
            story_id="e49c3501",
            prompt="write a.py",
            poll_interval_s=0.01,
            deadline_s=5.0,
            opener=None,
            **kwargs,
        )

    def test_post_202_and_poll_202_then_done(self):
        server, url = self._start(202, [(202, RUNNING), (200, DONE)])
        res = self._call(url)
        self.assertIs(res["ok"], True)
        self.assertEqual(res["call_id"], CALL_ID)
        self.assertEqual(res["files"], {"a.py": "x = 1\n"})
        self.assertEqual(server.poll_count, 2)

    def test_post_200_running_and_first_poll_202_then_done(self):
        server, url = self._start(200, [(202, RUNNING), (200, DONE)])
        res = self._call(url)
        self.assertIs(res["ok"], True)
        self.assertEqual(res["call_id"], CALL_ID)
        self.assertEqual(res["files"], {"a.py": "x = 1\n"})
        self.assertEqual(server.poll_count, 2)

    def test_in_doubt_fails_fast_and_202_past_max_polls_fails(self):
        server, url = self._start(202, [(200, {"id": CALL_ID, "state": "in_doubt"})])
        with self.assertRaises(AuthorJobError) as ctx:
            self._call(url, max_polls=5)
        self.assertEqual(ctx.exception.code, "author_call_failed")
        self.assertEqual(server.poll_count, 1)

        server2, url2 = self._start(202, [(202, RUNNING)])
        with self.assertRaises(AuthorJobError) as ctx2:
            self._call(url2, max_polls=2)
        self.assertEqual(ctx2.exception.code, "author_call_failed")
        self.assertEqual(server2.poll_count, 2)


if __name__ == "__main__":
    unittest.main()
