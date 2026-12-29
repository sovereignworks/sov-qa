"""Tests for author timeout reconciliation (no blind repeat / masked rework) and paused bound-sprint idle exit."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa import author as author_mod
from sov_qa import loop as loop_mod

ENROLLED = {"owner": "sovereignworks", "external_product_repos": ("the-infinite-codex",)}


class _TimeoutAgent:
    def __init__(self, first_run: dict[str, Any], poll_run: dict[str, Any]) -> None:
        self.token = "tok-author"
        self.first_run = first_run
        self.poll_run = poll_run
        self.calls: list[dict[str, Any]] = []
        self.polled: list[str] = []

    def call_and_wait(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(dict(payload))
        return dict(self.first_run)

    def get_call(self, call_id: str) -> dict[str, Any]:
        self.polled.append(call_id)
        return dict(self.poll_run)


class _PausedAgile:
    def __init__(self, sprints: list[dict[str, Any]]) -> None:
        self.sprints = sprints
        self.token = "tok-agile"

    def rpc(self, op: str, **args: Any) -> Any:
        if op == "list_sprints":
            return list(self.sprints)
        raise AssertionError(f"unexpected rpc on paused sprint: {op}")


def _make_bare_mirror(root: Path) -> Path:
    work = root / "work"
    mirror = root / "the-infinite-codex.git"
    work.mkdir()
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    subprocess.run(["git", "-C", str(work), "init", "-b", "main"], check=True, capture_output=True, env=env)
    (work / "sov-program.toml").write_text('[commands]\ntest = ["python3", "-c", "print(1)"]\n', encoding="utf-8")
    (work / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "-A"], check=True, capture_output=True, env=env)
    subprocess.run(["git", "-C", str(work), "commit", "-m", "init"], check=True, capture_output=True, env=env)
    subprocess.run(["git", "-C", str(work), "clone", "--bare", str(work), str(mirror)], check=True, capture_output=True, env=env)
    return mirror


class TestAuthorTimeoutAndPausedSprint(unittest.TestCase):
    def test_timeout_stops_immediately_reconciles_once_and_never_masks_as_rework(self) -> None:
        agent = _TimeoutAgent(
            first_run={"id": "06f222e9", "state": "failed", "error": "timeout"},
            poll_run={"id": "06f222e9", "state": "failed", "error": "timeout"},
        )
        res = author_mod.author_story(
            {"id": "5f37557c", "title": "CODEX-11", "body": "outline import"},
            repo_slug="sovereignworks/the-infinite-codex",
            mirror_dir="/tmp/unused",
            push_url="https://github.com/sovereignworks/the-infinite-codex.git",
            enrolled=ENROLLED,
            agent=agent,  # type: ignore[arg-type]
            max_rounds=2,
            call_timeout_s=1200,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "author_call_timeout")
        self.assertEqual(res["rounds"], 1)
        self.assertEqual(res["timed_out_call_ids"], ["06f222e9"])
        self.assertEqual((len(agent.calls), agent.calls[0]["timeout_s"], agent.polled), (1, 1200, ["06f222e9"]))
        self.assertEqual(res["blocker"]["last_call_id"], "06f222e9")

    def test_timeout_recovers_finished_call_output_without_repeating_author(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mirror = _make_bare_mirror(Path(td))
            agent = _TimeoutAgent(
                first_run={"id": "efefa008", "state": "failed", "error": "timeout"},
                poll_run={"id": "efefa008", "state": "done", "workspace_patch": "", "changed_files": []},
            )
            res = author_mod.author_story(
                {"id": "5f37557c", "title": "CODEX-11", "body": "outline import"},
                repo_slug="sovereignworks/the-infinite-codex",
                mirror_dir=mirror,
                push_url="https://github.com/sovereignworks/the-infinite-codex.git",
                enrolled=ENROLLED,
                agent=agent,  # type: ignore[arg-type]
                max_rounds=1,
            )
            # Reconciled the finished call (empty_workspace_patch proves it left the timeout branch cleanly).
            self.assertEqual((res["last_error"], agent.polled, len(agent.calls)), ("empty_workspace_patch", ["efefa008"], 1))

    def test_paused_bound_sprint_exits_idle_zero_without_repeating_author(self) -> None:
        sprints = [{"id": "2b164536a6544fdb92704c76885c0c11", "status": "paused"}]
        sp, reason = loop_mod.select_active_sprint(sprints, bound_sprint_id="2b164536a6544fdb92704c76885c0c11")
        self.assertEqual((sp, reason), (None, "bound_sprint_paused:2b164536a6544fdb92704c76885c0c11"))

        agent = _TimeoutAgent(first_run={}, poll_run={})
        agile = _PausedAgile(sprints)
        for _ in range(3):
            out = loop_mod.run_active_sprint(
                program_code="CODEX", repo_slug="sovereignworks/the-infinite-codex",
                mirror_dir="/tmp/unused", push_url="https://github.com/sovereignworks/the-infinite-codex.git",
                enrolled=ENROLLED, agent=agent, agile=agile,  # type: ignore[arg-type]
                gh_builder=object(), gh_reviewer=object(), review_app_id=6105695,  # type: ignore[arg-type]
                bound_sprint_id="2b164536a6544fdb92704c76885c0c11",
            )
            self.assertEqual((out["ok"], out["idle"], out["paused"], out["reason"], agent.calls), (True, True, True, "bound_sprint_paused:2b164536a6544fdb92704c76885c0c11", []))

        # Missing or closed bound sprint still fails closed (ok=False).
        sp_miss, reason_miss = loop_mod.select_active_sprint([{"id": "2b164536a6544fdb92704c76885c0c11", "status": "closed"}], bound_sprint_id="2b164536a6544fdb92704c76885c0c11")
        self.assertEqual((sp_miss, reason_miss), (None, "bound_sprint_not_active:2b164536a6544fdb92704c76885c0c11"))

    def test_timeout_clamp_bounds(self) -> None:
        self.assertEqual(author_mod._clamp_author_timeout_s(None), 600)
        self.assertEqual(author_mod._clamp_author_timeout_s(10), 60)
        self.assertEqual(author_mod._clamp_author_timeout_s(99999), 1800)

    def test_real_agent_client_poll_error_and_wait_timeout_never_send_second_post(self) -> None:
        import json
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        from sov_qa.http_util import AgentClient

        # Scenario A: POST returns running, GET returns 502 (poll_error) -> single POST, author_call_poll_error!
        posts: list[dict[str, Any]] = []
        gets: list[str] = []

        class _H(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                ln = int(self.headers.get("Content-Length") or 0)
                posts.append(json.loads(self.rfile.read(ln).decode("utf-8")))
                data = json.dumps({"id": "call_06f222e9", "state": "running"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                gets.append(self.path)
                data = json.dumps({"error": "upstream_502"}).encode("utf-8")
                self.send_response(502)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            real_agent = AgentClient("tok-author", base_url=f"http://127.0.0.1:{srv.server_address[1]}")
            res = author_mod.author_story(
                {"id": "5f37557c", "title": "CODEX-11", "body": "outline import"},
                repo_slug="sovereignworks/the-infinite-codex",
                mirror_dir="/tmp/unused",
                push_url="https://github.com/sovereignworks/the-infinite-codex.git",
                enrolled=ENROLLED,
                agent=real_agent,
                max_rounds=2,
            )
            self.assertEqual((res["ok"], res["reason"], res["rounds"], res["timed_out_call_ids"], len(posts)), (False, "author_call_poll_error", 1, ["call_06f222e9"], 1))
            self.assertGreaterEqual(len(gets), 2)
        finally:
            srv.shutdown()
            srv.server_close()

        # Scenario B: call_and_wait raises TimeoutError -> captures call_id via on_call_created, aligns max_wait_s, 1 POST!
        seen_kw: dict[str, Any] = {}

        class _RaiseTimeoutAgent:
            token = "tok-author"

            def call_and_wait(self, payload: dict[str, Any], *, max_wait_s: float = 900.0, on_call_created: Any = None) -> dict[str, Any]:
                seen_kw["max_wait_s"] = max_wait_s
                seen_kw["posts"] = seen_kw.get("posts", 0) + 1
                if on_call_created is not None:
                    on_call_created("call_efefa008")
                raise TimeoutError("agent_call_timeout:call_efefa008")

            def get_call(self, call_id: str) -> dict[str, Any]:
                seen_kw["polled"] = call_id
                return {"id": call_id, "state": "running"}

        res_to = author_mod.author_story(
            {"id": "5f37557c", "title": "CODEX-11", "body": "outline import"},
            repo_slug="sovereignworks/the-infinite-codex",
            mirror_dir="/tmp/unused",
            push_url="https://github.com/sovereignworks/the-infinite-codex.git",
            enrolled=ENROLLED,
            agent=_RaiseTimeoutAgent(),  # type: ignore[arg-type]
            max_rounds=2,
            call_timeout_s=1200,
        )
        self.assertEqual((res_to["ok"], res_to["reason"], res_to["timed_out_call_ids"], seen_kw["posts"], seen_kw["polled"], seen_kw["max_wait_s"]), (False, "author_call_timeout", ["call_efefa008"], 1, "call_efefa008", 1500.0))

    def test_poll_error_with_sparse_reconcile_preserves_original_id_and_reason(self) -> None:
        agent = _TimeoutAgent(
            first_run={"id": "06f222e9", "state": "poll_error", "error": "agent_poll_error:06f222e9:timed out"},
            poll_run={"state": "running"},
        )
        res = author_mod.author_story(
            {"id": "5f37557c", "title": "CODEX-11", "body": "outline import"},
            repo_slug="sovereignworks/the-infinite-codex",
            mirror_dir="/tmp/unused",
            push_url="https://github.com/sovereignworks/the-infinite-codex.git",
            enrolled=ENROLLED,
            agent=agent,  # type: ignore[arg-type]
            max_rounds=2,
        )
        self.assertEqual((res["ok"], res["reason"], res["timed_out_call_ids"], len(agent.calls), agent.polled), (False, "author_call_poll_error", ["06f222e9"], 1, ["06f222e9"]))


if __name__ == "__main__":
    unittest.main()
