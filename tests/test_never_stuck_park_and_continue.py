"""Tests for Phase 1(a) NEVER STUCK: park with owner+reason, ring once, continue independent, crash-safe."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from sov_qa import loop as loop_mod


class _FakeAgile:
    def __init__(self, stories: list[dict[str, Any]]) -> None:
        self.stories = [dict(s) for s in stories]
        self.handoffs: list[dict[str, Any]] = []
        self.paused: list[dict[str, Any]] = []
        self.transitions: list[tuple[str, str]] = []

    def rpc(self, op: str, **kw: Any) -> Any:
        if op == "list_sprints":
            return [{"id": "sp-1", "status": "active"}]
        if op == "list_sprint_stories":
            return [dict(s) for s in self.stories]
        if op == "lint_story":
            sid = kw["story_id"]
            if sid == "s-lint-bad":
                return {"ok": False, "errors": ["missing acceptance criteria"]}
            return {"ok": True}
        if op == "transition_story":
            self.transitions.append((kw["story_id"], kw["new_status"]))
            for s in self.stories:
                if s["id"] == kw["story_id"]:
                    s["status"] = kw["new_status"]
            return {"ok": True}
        if op == "story_history":
            return {"deliveries": [], "reviews": []}
        if op == "post_handoff":
            self.handoffs.append(dict(kw))
            return {"id": f"h-{len(self.handoffs)}"}
        if op == "pause_sprint":
            self.paused.append(dict(kw))
            return {"ok": True}
        raise AssertionError(f"unexpected rpc: {op}")


class _FakeGH:
    def __init__(self) -> None:
        self.labels: list[tuple[int, list[str]]] = []

    def list_check_runs(self, owner: str, short: str, sha: str) -> list[dict[str, Any]]:
        if sha.startswith("bad"):
            return [{"id": 1, "name": "test", "app_id": 15368, "status": "completed", "conclusion": "failure"}]
        return [{"id": 1, "name": "test", "app_id": 15368, "status": "completed", "conclusion": "success"}]

    def add_labels(self, owner: str, short: str, pr_number: int, labels: list[str]) -> None:
        self.labels.append((pr_number, list(labels)))

    def list_open_prs(self, owner: str, short: str, use_etag: bool = False) -> list[dict[str, Any]]:
        return []

    def list_prs_for_head(self, owner: str, short: str, branch: str, state: str = "closed") -> list[dict[str, Any]]:
        return []


class _FakeAgent:
    def __init__(self, token: str) -> None:
        self.token = token


class TestNeverStuckParkAndContinue(unittest.TestCase):
    def _run_loop(
        self, agile: _FakeAgile, gh: _FakeGH, state_file: Path, *,
        park_and_continue: bool = True, max_story_attempts: int = 2,
    ) -> dict[str, Any]:
        enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"]}
        return loop_mod.run_active_sprint(
            program_code="CANARY", repo_slug="sovereignworks/sov-canary",
            mirror_dir="/tmp/m", push_url="https://example.invalid/r.git",
            enrolled=enrolled, agent=_FakeAgent("a"), reviewer_agent=_FakeAgent("r"),
            agile=agile, gh_builder=gh, gh_reviewer=gh, review_app_id=999,
            uat_url="http://127.0.0.1:9999",
            max_story_attempts=max_story_attempts,
            park_and_continue=park_and_continue,
            park_state_file=state_file,
        )

    def test_park_story_ring_once_continue_independent_and_skip_dependent(self) -> None:
        stories = [
            {"id": "s-bad-ci", "title": "CA-1 failing ci", "status": "ready"},
            {"id": "s-dep", "title": "CA-2 depends on CA-1", "status": "ready", "depends_on": ["s-bad-ci"]},
            {"id": "s-arch", "title": "CA-3 architect hold", "status": "ready"},
            {"id": "s-good", "title": "CA-4 independent good", "status": "ready"},
        ]
        agile = _FakeAgile(stories)
        gh = _FakeGH()
        author_calls: list[str] = []

        def fake_author(story: dict[str, Any], **kw: Any) -> dict[str, Any]:
            sid = story["id"]
            author_calls.append(sid)
            if sid == "s-bad-ci":
                return {"ok": True, "pr_number": 10, "commit_sha": "bad111", "rounds": 1}
            if sid == "s-arch":
                return {"ok": True, "pr_number": 11, "commit_sha": "good_arch", "rounds": 1}
            return {"ok": True, "pr_number": 12, "commit_sha": "good_ok", "rounds": 1}

        def fake_review(**kw: Any) -> dict[str, Any]:
            if kw["pr_number"] == 11:
                return {"approved": False, "stop_automatic_calls": True, "reason": "round_2_needs_more_work", "seats": []}
            return {"approved": True, "author_family": "google", "seats": []}

        def fake_ship(**kw: Any) -> dict[str, Any]:
            return {"delivered": True, "merge_sha": "m12", "delivery_id": "d12"}

        def fake_oracle(**kw: Any) -> dict[str, Any]:
            return {"ok": True, "passed": True}

        with tempfile.TemporaryDirectory() as td_s:
            state_file = Path(td_s) / "park_state.json"
            with (
                patch.object(loop_mod, "author_story", side_effect=fake_author),
                patch.object(loop_mod, "review_pr", side_effect=fake_review),
                patch.object(loop_mod, "ship_pr", side_effect=fake_ship),
                patch.object(loop_mod, "run_oracle", side_effect=fake_oracle),
                patch.object(loop_mod, "_wait_for_ci", side_effect=lambda _g, _o, _s, sha, _c, **_: (not sha.startswith("bad"), "ci_failed: boom")),
            ):
                res = self._run_loop(agile, gh, state_file)
                self.assertEqual(res["completed_count"], 1, res)
                self.assertEqual(res["parked_count"], 2, res)
                self.assertEqual(res["blocked_count"], 1, res)
                self.assertEqual(agile.paused, [])  # Sprint was NOT aborted!
                self.assertEqual(res["processed"][0]["story_id"], "s-good")
                self.assertNotIn("s-dep", author_calls)
                by_id = {p["story_id"]: p for p in res["parked"]}
                self.assertEqual(by_id["s-bad-ci"]["owner"], "neon")
                self.assertEqual(by_id["s-bad-ci"]["reason"], "ci_failed")
                self.assertEqual(by_id["s-arch"]["owner"], "architect")
                # Exact ONE notification per parked story (zero spam).
                self.assertEqual(len(agile.handoffs), 2)
                self.assertEqual(
                    {h["ref_id"] for h in agile.handoffs},
                    {"story-parked:sp-1:s-bad-ci", "story-parked:sp-1:s-arch"},
                )

                # Replay after simulated worker restart: zero re-runs, zero duplicate notifications!
                author_calls.clear()
                agile.handoffs.clear()
                agile.stories.append({"id": "s-new", "title": "CA-5 new independent", "status": "ready"})
                res2 = self._run_loop(agile, gh, state_file)
                self.assertEqual(author_calls, ["s-new"])
                self.assertEqual(agile.handoffs, [])
                self.assertEqual(res2["completed_count"], 1)
                self.assertEqual(res2["processed"][0]["story_id"], "s-new")

    def test_corrupt_park_state_fails_closed_and_sprint_errors_still_pause(self) -> None:
        agile = _FakeAgile([{"id": "s1", "title": "CA-1", "status": "ready"}])
        gh = _FakeGH()
        with tempfile.TemporaryDirectory() as td_s:
            state_file = Path(td_s) / "park_state.json"
            state_file.write_text("{corrupt json", encoding="utf-8")
            with self.assertRaises(ValueError):
                self._run_loop(agile, gh, state_file)

            # Sprint-level missing UAT URL still pauses the sprint cleanly.
            state_file.unlink()
            with (
                patch.object(loop_mod, "author_story", return_value={"ok": True, "pr_number": 5, "commit_sha": "ok1", "rounds": 1}),
                patch.object(loop_mod, "review_pr", return_value={"approved": True, "author_family": "google", "seats": []}),
                patch.object(loop_mod, "ship_pr", return_value={"delivered": True, "merge_sha": "m5", "delivery_id": "d5"}),
                patch.object(loop_mod, "_wait_for_ci", return_value=(True, "ok")),
            ):
                res_no_uat = loop_mod.run_active_sprint(
                    program_code="CANARY", repo_slug="sovereignworks/sov-canary",
                    mirror_dir="/tmp/m", push_url="https://example.invalid/r.git",
                    enrolled={"owner": "sovereignworks", "external_product_repos": ["sov-canary"]},
                    agent=_FakeAgent("a"), reviewer_agent=_FakeAgent("r"),
                    agile=agile, gh_builder=gh, gh_reviewer=gh, review_app_id=999,
                    uat_url=None, park_and_continue=True, park_state_file=state_file,
                )
            self.assertTrue(res_no_uat["paused"])
            self.assertEqual(res_no_uat["reason"], "verification_incomplete_no_uat_url")


if __name__ == "__main__":
    unittest.main()
