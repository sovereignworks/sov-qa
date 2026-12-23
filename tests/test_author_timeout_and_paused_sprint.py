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


if __name__ == "__main__":
    unittest.main()
