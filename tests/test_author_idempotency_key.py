"""Tests for opaque broker idempotency_key generation and crash-replay deduplication."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from sov_qa import author as author_mod
from sov_qa.http_util import AgentClient

ENROLLED = {"owner": "sovereignworks", "external_product_repos": ("the-infinite-codex",)}


class _IdempotentBrokerDouble:
    """In-memory SQLite double mirroring sov-agent UNIQUE(caller, idempotency_key) + 409 request_hash check."""

    def __init__(self, *, drop_first_reply: bool = False) -> None:
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.execute(
            "CREATE TABLE runs (id TEXT PRIMARY KEY, idempotency_key TEXT UNIQUE, request_hash TEXT NOT NULL, state TEXT NOT NULL)"
        )
        self.lock = threading.Lock()
        self.drop_first_reply = drop_first_reply
        self.executor_runs = 0
        self.seen_keys: list[str] = []

    def submit(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        key = str(payload.get("idempotency_key") or "")
        req_hash = hashlib.sha256(json.dumps({
            "p": payload.get("prompt"), "s": payload.get("story_id"), "r": payload.get("workspace_ref"),
        }, sort_keys=True).encode()).hexdigest()
        with self.lock:
            self.seen_keys.append(key)
            if key:
                row = self.conn.execute("SELECT id, request_hash, state FROM runs WHERE idempotency_key=?", (key,)).fetchone()
                if row is not None:
                    if row[1] != req_hash:
                        return 409, {"error": "idempotency_conflict"}
                    return 200, {"id": row[0], "state": row[2]}
            self.executor_runs += 1
            cid = f"call_{self.executor_runs:08d}"
            self.conn.execute("INSERT INTO runs (id, idempotency_key, request_hash, state) VALUES (?, ?, ?, 'failed')", (cid, key or None, req_hash))
            if self.drop_first_reply and self.executor_runs == 1:
                return 502, {"error": "lost_reply_after_commit"}
            return 200, {"id": cid, "state": "failed", "error": "timeout"}


class TestAuthorIdempotencyKey(unittest.TestCase):
    def test_key_determinism_separation_and_zero_prompt_leak(self) -> None:
        k1 = author_mod.build_author_idempotency_key(operation_id="qa_codex_1", step_id="step_1", story_id="5f37557c", round_idx=1)
        k1_replay = author_mod.build_author_idempotency_key(operation_id="qa_codex_1", step_id="step_1", story_id="5f37557c", round_idx=1)
        k_rework = author_mod.build_author_idempotency_key(operation_id="qa_codex_1", step_id="step_1", story_id="5f37557c", round_idx=2)
        k_fresh_wf = author_mod.build_author_idempotency_key(operation_id="qa_codex_2", step_id="step_1", story_id="5f37557c", round_idx=1)
        k_fresh_step = author_mod.build_author_idempotency_key(operation_id="qa_codex_1", step_id="step_2", story_id="5f37557c", round_idx=1)
        k_nonce = author_mod.build_author_idempotency_key(operation_id="qa_codex_1", step_id="step_1", story_id="5f37557c", round_idx=1, attempt_nonce="retry-1")
        k_story = author_mod.build_author_idempotency_key(operation_id="qa_codex_1", step_id="step_1", story_id="other123", round_idx=1)

        self.assertEqual(k1, k1_replay)
        self.assertEqual(len({k1, k_rework, k_fresh_wf, k_fresh_step, k_nonce, k_story}), 6)
        self.assertTrue(k1.startswith("qa-author:") and len(k1) == 42)
        self.assertNotIn("5f37557c", k1)
        self.assertNotIn("qa_codex_1", k1)

    def test_lost_post_reply_replay_executes_once_and_conflict_returns_409(self) -> None:
        broker = _IdempotentBrokerDouble(drop_first_reply=True)

        class _H(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                ln = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(ln).decode("utf-8"))
                code, body = broker.submit(payload)
                data = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            agent = AgentClient("tok-author", base_url=f"http://127.0.0.1:{srv.server_address[1]}")
            story = {"id": "5f37557c", "title": "CODEX-11", "body": "SECRET_PROMPT_MARKER"}
            # First call commits in broker, reply is lost (502).
            with self.assertRaises(Exception):  # noqa: B017
                author_mod.author_story(
                    story, repo_slug="sovereignworks/the-infinite-codex", mirror_dir="/tmp/unused",
                    push_url="https://github.com/sovereignworks/the-infinite-codex.git",
                    enrolled=ENROLLED, agent=agent, max_rounds=1,
                    operation_id="qa_codex_1", step_id="step_1",
                )
            # Crash replay with identical operation/step/story/round returns the EXISTING run (1 executor run!).
            res_replay = author_mod.author_story(
                story, repo_slug="sovereignworks/the-infinite-codex", mirror_dir="/tmp/unused",
                push_url="https://github.com/sovereignworks/the-infinite-codex.git",
                enrolled=ENROLLED, agent=agent, max_rounds=1,
                operation_id="qa_codex_1", step_id="step_1",
            )
            self.assertEqual((res_replay["timed_out_call_ids"], broker.executor_runs, broker.seen_keys[0]), (["call_00000001"], 1, broker.seen_keys[1]))
            self.assertNotIn("SECRET_PROMPT_MARKER", broker.seen_keys[0])

            # Same key with changed input returns 409 conflict (no second run!).
            code, body = broker.submit({"prompt": "CHANGED", "story_id": "5f37557c", "workspace_ref": "main", "idempotency_key": broker.seen_keys[0]})
            self.assertEqual((code, body["error"], broker.executor_runs), (409, "idempotency_conflict", 1))

            # Fresh authorized attempt (new operation_id) and different story both run distinctly.
            res_fresh = author_mod.author_story(
                story, repo_slug="sovereignworks/the-infinite-codex", mirror_dir="/tmp/unused",
                push_url="https://github.com/sovereignworks/the-infinite-codex.git",
                enrolled=ENROLLED, agent=agent, max_rounds=1,
                operation_id="qa_codex_2", step_id="step_1",
            )
            res_other = author_mod.author_story(
                {"id": "other123", "title": "CODEX-12", "body": "other"}, repo_slug="sovereignworks/the-infinite-codex", mirror_dir="/tmp/unused",
                push_url="https://github.com/sovereignworks/the-infinite-codex.git",
                enrolled=ENROLLED, agent=agent, max_rounds=1,
                operation_id="qa_codex_2", step_id="step_1",
            )
            self.assertEqual((res_fresh["timed_out_call_ids"], res_other["timed_out_call_ids"], broker.executor_runs), (["call_00000002"], ["call_00000003"], 3))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
