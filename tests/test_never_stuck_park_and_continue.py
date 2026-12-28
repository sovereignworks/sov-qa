"""Comprehensive tests for Phase 1(a) NEVER STUCK (HQ 847501d8 + Architect 1fb74d16)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from sov_qa import loop as loop_mod
from sov_qa import park_continue as pc


class _FakeAgile:
    def __init__(self, stories: list[dict[str, Any]]) -> None:
        self.stories = [dict(s) for s in stories]
        self.handoffs: list[dict[str, Any]] = []
        self.paused: list[dict[str, Any]] = []
        self.fail_next_post = False
        self.post_then_timeout = False

    def rpc(self, op: str, **kw: Any) -> Any:
        if op == "list_sprints":
            return [{"id": "sp-1", "status": "active"}]
        if op == "list_sprint_stories":
            return [dict(s) for s in self.stories]
        if op == "lint_story":
            return {"ok": True}
        if op == "transition_story":
            for s in self.stories:
                if s["id"] == kw["story_id"]:
                    s["status"] = kw["new_status"]
            return {"ok": True}
        if op == "story_history":
            return {"deliveries": [], "reviews": []}
        if op == "list_handoffs":
            return [
                h for h in self.handoffs
                if h.get("recipient") == kw.get("recipient") and h.get("ref_id") == kw.get("ref_id")
            ]
        if op == "post_handoff":
            if self.fail_next_post:
                self.fail_next_post = False
                raise TimeoutError("simulated timeout before commit")
            self.handoffs.append(dict(kw))
            if self.post_then_timeout:
                self.post_then_timeout = False
                raise TimeoutError("simulated timeout after commit")
            return {"id": f"h-{len(self.handoffs)}"}
        if op == "pause_sprint":
            self.paused.append(dict(kw))
            return {"ok": True}
        raise AssertionError(f"unexpected rpc: {op}")


class _FakeGH:
    def __init__(self) -> None:
        self.labels: list[tuple[int, list[str]]] = []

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
    def _run(self, agile: _FakeAgile, gh: _FakeGH, state_file: Path, *, max_story_attempts: int = 2, breaker_threshold: int = 2) -> dict[str, Any]:
        return loop_mod.run_active_sprint(
            program_code="CANARY", repo_slug="sovereignworks/sov-canary",
            mirror_dir="/tmp/m", push_url="https://example.invalid/r.git",
            enrolled={"owner": "sovereignworks", "external_product_repos": ["sov-canary"]},
            agent=_FakeAgent("a"), reviewer_agent=_FakeAgent("r"),
            agile=agile, gh_builder=gh, gh_reviewer=gh, review_app_id=999,
            uat_url="http://127.0.0.1:9999",
            max_story_attempts=max_story_attempts,
            park_and_continue=True, park_state_file=state_file,
            breaker_threshold=breaker_threshold,
        )

    def test_transitive_deps_both_lists_codes_unreadable_and_alert_reconcile(self) -> None:
        stories = [
            {"id": "s-c", "title": "CA-3 depends on B", "status": "ready", "blocked_by": ["CA-2"]},
            {"id": "s-a", "title": "CA-1 failing ci", "status": "ready", "labels": ["independent"]},
            {"id": "s-b", "title": "CA-2 depends on A", "status": "ready", "depends_on": ["s-a"], "blocked_by": ["CA-1"]},
            {"id": "s-bad-dep", "title": "CA-4 unreadable", "status": "ready", "depends_on": "CA-1"},
            {"id": "s-unk-dep", "title": "CA-5 unknown", "status": "ready", "labels": ["depends-on:NOPE-9"]},
            {"id": "s-d", "title": "CA-6 independent", "status": "ready", "labels": ["independent"]},
        ]
        agile = _FakeAgile(stories)
        agile.fail_next_post = True  # First alert times out BEFORE commit!
        gh = _FakeGH()
        seen_authors: list[str] = []

        def fake_author(story: dict[str, Any], **kw: Any) -> dict[str, Any]:
            seen_authors.append(story["id"])
            if story["id"] == "s-a":
                return {"ok": True, "pr_number": 10, "commit_sha": "bad1", "rounds": 1}
            return {"ok": True, "pr_number": 12, "commit_sha": "ok1", "rounds": 1}

        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            with (
                patch.object(loop_mod, "author_story", side_effect=fake_author),
                patch.object(loop_mod, "review_pr", return_value={"approved": True, "author_family": "google", "seats": []}),
                patch.object(loop_mod, "ship_pr", return_value={"delivered": True, "merge_sha": "m1", "delivery_id": "d1"}),
                patch.object(loop_mod, "run_oracle", return_value={"ok": True, "passed": True}),
                patch.object(loop_mod, "_wait_for_ci", side_effect=lambda _g, _o, _s, sha, _c, **_: (not sha.startswith("bad"), "ci fail")),
            ):
                res = self._run(agile, gh, sf)
                self.assertFalse(res["ok"])  # Blocked/parked remain!
                self.assertEqual(seen_authors, ["s-a", "s-a", "s-d"])  # A tried twice (bounded), ONLY independent D also ran!
                self.assertEqual(res["completed_count"], 1)
                self.assertEqual(res["parked_count"], 1)
                self.assertEqual(res["blocked_count"], 4)
                self.assertEqual(agile.handoffs, [])  # Initial alert timed out!

                # Next tick reconciles pending alert independently (NO rebuild of s-a!)
                seen_authors.clear()
                res2 = self._run(agile, gh, sf)
                self.assertEqual(seen_authors, [])
                self.assertEqual(len(agile.handoffs), 1)
                self.assertFalse(res2["ok"])

                # Test commit-before-ack crash: post succeeds on server, ACK times out -> next reconcile sends ZERO dup!
                agile.handoffs.clear()
                agile.post_then_timeout = True
                parked = pc.load_park_state(sf)
                parked["sp-1:s-a"]["notified"] = False
                parked["sp-1:s-a"]["notify_attempts"] = 0
                pc.save_park_state(sf, parked)
                pc.reconcile_pending_alerts(agile, parked, sf)
                self.assertEqual(len(agile.handoffs), 1)
                parked["sp-1:s-a"]["notified"] = False
                pc.reconcile_pending_alerts(agile, parked, sf)
                self.assertEqual(len(agile.handoffs), 1)

                # Owner release unparks s-a cleanly and records immutable release_history.
                rel = pc.release_parked_story(state_file=sf, sprint_id="sp-1", story_id="s-a", released_by="neon", reason="fixed flake")
                self.assertTrue(rel["ok"])
                doc = json.loads(sf.read_text(encoding="utf-8"))
                self.assertNotIn("sp-1:s-a", doc["parked"])
                self.assertEqual(len(doc["release_history"]), 1)

    def test_post_merge_oracle_and_ship_errors_always_pause_sprint(self) -> None:
        agile = _FakeAgile([
            {"id": "s1", "title": "CA-1", "status": "ready"},
            {"id": "s2", "title": "CA-2", "status": "ready"},
        ])
        gh = _FakeGH()
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            with (
                patch.object(loop_mod, "author_story", return_value={"ok": True, "pr_number": 5, "commit_sha": "ok1", "rounds": 1}),
                patch.object(loop_mod, "review_pr", return_value={"approved": True, "author_family": "google", "seats": []}),
                patch.object(loop_mod, "ship_pr", return_value={"delivered": True, "merge_sha": "m5", "delivery_id": "d5"}),
                patch.object(loop_mod, "run_oracle", return_value={"ok": True, "passed": False}),
                patch.object(loop_mod, "_wait_for_ci", return_value=(True, "ok")),
            ):
                res = self._run(agile, gh, sf)
            self.assertTrue(res["paused"])
            self.assertEqual(res["reason"], "oracle_failed")

    def test_breaker_trips_on_two_consecutive_external_failures_and_owner_hq(self) -> None:
        self.assertEqual(pc.owner_for_reason("needs_human_approval"), "hq")
        self.assertEqual(pc.owner_for_reason("policy_approval_required"), "hq")
        stories = [
            {"id": "s1", "title": "CA-1", "status": "ready", "labels": ["independent"]},
            {"id": "s2", "title": "CA-2", "status": "ready", "labels": ["independent"]},
            {"id": "s3", "title": "CA-3", "status": "ready", "labels": ["independent"]},
        ]
        agile = _FakeAgile(stories)
        gh = _FakeGH()
        seen: list[str] = []

        def fail_author(story: dict[str, Any], **kw: Any) -> dict[str, Any]:
            seen.append(story["id"])
            return {"ok": False, "reason": "author_failed"}

        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            with patch.object(loop_mod, "author_story", side_effect=fail_author):
                res = self._run(agile, gh, sf, breaker_threshold=2)
            self.assertTrue(res["paused"])
            self.assertEqual(res["reason"], "breaker_tripped:author_failed")
            self.assertEqual(seen, ["s1", "s2"])  # s3 was NOT burned!
            self.assertTrue(any(h["ref_id"] == "sprint-breaker:sp-1:author_failed" for h in agile.handoffs))

    def test_long_detail_saved_to_file_not_silently_cut(self) -> None:
        agile = _FakeAgile([])
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            big = "X" * 900
            entry = pc.park_story_once(
                agile=agile, parked={}, state_file=sf, sprint_id="sp-1", story_id="s-big",
                reason="ci_failed", detail=big, max_detail_chars=100,
            )
            self.assertIn("cut at 100 chars, full text at", entry["detail_preview"])
            self.assertEqual(Path(entry["detail_file"]).read_text(encoding="utf-8"), big)

    def test_sprint_order_fallback_cycles_and_ambiguous_codes(self) -> None:
        # Without explicit depends_on mapping, sprint order blocks everything after an unfinished/parked story,
        # except stories explicitly labeled "independent".
        stories = [
            {"id": "p1", "title": "CA-1", "position": 1, "status": "ready"},
            {"id": "p2", "title": "CA-2", "position": 2, "status": "ready"},
            {"id": "p3", "title": "CA-3", "position": 3, "status": "ready", "labels": ["independent"]},
            {"id": "c1", "title": "CY-1", "position": 4, "status": "ready", "depends_on": ["c2"]},
            {"id": "c2", "title": "CY-2", "position": 5, "status": "ready", "depends_on": ["c1"]},
            {"id": "d1", "title": "DUP-1", "position": 6, "status": "ready", "labels": ["independent"]},
            {"id": "d2", "title": "DUP-1", "position": 7, "status": "ready", "labels": ["independent"]},
            {"id": "a1", "title": "AMB-1", "position": 8, "status": "ready", "depends_on": ["DUP-1"]},
        ]
        blocked = pc.compute_blocked_stories(stories, "sp-1", {"sp-1:p1": {"story_id": "p1"}})
        self.assertIn("p2", blocked)
        self.assertNotIn("p3", blocked)
        self.assertEqual(blocked["c1"], ["circular_dependency:c1"])
        self.assertEqual(blocked["c2"], ["circular_dependency:c2"])
        self.assertEqual(blocked["a1"], ["ambiguous_dependency_code:DUP-1"])

    def test_corrupt_park_state_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            sf.write_text("{bad json", encoding="utf-8")
            with self.assertRaises(ValueError):
                pc.load_park_state(sf)


if __name__ == "__main__":
    unittest.main()
