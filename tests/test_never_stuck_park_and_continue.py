"""Consolidated regression tests for Phase 1(a) NEVER STUCK (HQ 17850d21/73fe2f7a + Architect c2eb5ba1/494d7b2c)."""
from __future__ import annotations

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
        self.fail_lookup = False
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
            if self.fail_lookup:
                raise TimeoutError("simulated inbox lookup outage")
            return [h for h in self.handoffs if h.get("recipient") == kw.get("recipient") and h.get("ref_id") == kw.get("ref_id")]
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

    def test_five_healthy_stories_without_mapping_all_verify_in_one_run(self) -> None:
        stories = [{"id": f"s{i}", "title": f"CA-{i}", "position": i, "status": "ready"} for i in range(1, 6)]
        agile = _FakeAgile(stories)
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            with (
                patch.object(loop_mod, "author_story", side_effect=lambda s, **_: {"ok": True, "pr_number": 10, "commit_sha": f"sha-{s['id']}", "rounds": 1}),
                patch.object(loop_mod, "review_pr", return_value={"approved": True, "author_family": "google", "seats": []}),
                patch.object(loop_mod, "ship_pr", return_value={"delivered": True, "merge_sha": "m", "delivery_id": "d"}),
                patch.object(loop_mod, "run_oracle", return_value={"ok": True, "passed": True}),
                patch.object(loop_mod, "_wait_for_ci", return_value=(True, "ok")),
            ):
                res = self._run(agile, _FakeGH(), sf)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["completed_count"], 5)
        self.assertEqual(agile.handoffs, [])

    def test_second_parking_alerts_again_owner_bound_release_and_cli(self) -> None:
        agile = _FakeAgile([])
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            p = pc.load_park_state(sf)
            e1 = pc.park_story_once(agile=agile, parked=p, state_file=sf, sprint_id="S", story_id="A", reason="ci_failed")
            self.assertEqual(len(agile.handoffs), 1)
            self.assertTrue(e1["notified"])
            # Wrong owner rejected!
            bad = pc.release_parked_story(state_file=sf, sprint_id="S", story_id="A", released_by="hq", reason="nope")
            self.assertFalse(bad["ok"])
            self.assertIn("release_wrong_owner", bad["reason"])
            # Correct owner via CLI succeeds and preserves review_budget_reset=False.
            rc = pc.main(["release", "--state-file", str(sf), "--sprint-id", "S", "--story-id", "A", "--released-by", "neon", "--reason", "fixed"])
            self.assertEqual(rc, 0)
            p2 = pc.load_park_state(sf)
            e2 = pc.park_story_once(agile=agile, parked=p2, state_file=sf, sprint_id="S", story_id="A", reason="ci_failed again")
            self.assertEqual(len(agile.handoffs), 2)
            self.assertTrue(e2["notified"])
            self.assertNotEqual(e1["occurrence_id"], e2["occurrence_id"])

    def test_outage_backoff_never_gives_up_forever(self) -> None:
        import time

        t0 = time.time()
        agile = _FakeAgile([])
        agile.fail_lookup = True
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            p = pc.load_park_state(sf)
            pc.park_story_once(agile=agile, parked=p, state_file=sf, sprint_id="S", story_id="A", reason="ci_failed")
            for step in range(1, 6):
                pc.reconcile_pending_alerts(agile, p, sf, now_ts=t0 + step * 10000.0)
            self.assertEqual(len(agile.handoffs), 0)
            self.assertFalse(p["S:A"]["notified"])
            # Outage clears -> delivers cleanly on next due tick!
            agile.fail_lookup = False
            sent = pc.reconcile_pending_alerts(agile, p, sf, now_ts=t0 + 999999.0)
            self.assertEqual(sent, 1)
            self.assertEqual(len(agile.handoffs), 1)
            self.assertTrue(p["S:A"]["notified"])

    def test_ambiguous_code_blocks_in_either_order_and_cycle_check(self) -> None:
        s_done = {"id": "1", "title": "HQ-1 done", "status": "done", "labels": ["independent"]}
        s_open = {"id": "2", "title": "HQ-1 open", "status": "ready", "labels": ["independent"]}
        s_dep = {"id": "3", "title": "HQ-3 dep", "status": "ready", "labels": ["depends-on:HQ-1"]}
        for order in ([s_done, s_open, s_dep], [s_open, s_done, s_dep]):
            blocked = pc.compute_blocked_stories(order, "S", {})
            self.assertEqual(blocked["3"], ["ambiguous_dependency_code:HQ-1"])
        cyc = [
            {"id": "c1", "title": "CY-1", "status": "ready", "depends_on": ["c2"]},
            {"id": "c2", "title": "CY-2", "status": "ready", "depends_on": ["c1"]},
        ]
        cb = pc.compute_blocked_stories(cyc, "S", {})
        self.assertEqual(cb["c1"], ["circular_dependency:c1"])
        self.assertEqual(cb["c2"], ["circular_dependency:c2"])

    def test_run_lease_blocks_second_worker_while_owner_release_works(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            p = pc.load_park_state(sf)
            pc.park_story_once(agile=_FakeAgile([]), parked=p, state_file=sf, sprint_id="S", story_id="A", reason="ci_failed")
            with pc.sprint_run_lease(sf) as held:
                self.assertTrue(held)
                res_busy = self._run(_FakeAgile([]), _FakeGH(), sf)
                self.assertTrue(res_busy["busy"])
                self.assertEqual(res_busy["reason"], "sprint_worker_already_running")
                # Release STILL works immediately while the run lease is held!
                rel = pc.release_parked_story(state_file=sf, sprint_id="S", story_id="A", released_by="neon", reason="fixed")
                self.assertTrue(rel["ok"])

    def test_exception_breaker_and_release_breaker_parked(self) -> None:
        stories = [
            {"id": "s1", "title": "CA-1", "status": "ready", "labels": ["independent"]},
            {"id": "s2", "title": "CA-2", "status": "ready", "labels": ["independent"]},
            {"id": "s3", "title": "CA-3", "status": "ready", "labels": ["independent"]},
        ]
        agile = _FakeAgile(stories)
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            with patch.object(loop_mod, "author_story", side_effect=RuntimeError("boom")):
                res = self._run(agile, _FakeGH(), sf, breaker_threshold=2)
            self.assertTrue(res["paused"])
            self.assertEqual(res["reason"], "breaker_tripped:exception:RuntimeError")
            rel = pc.release_breaker_parked(state_file=sf, sprint_id="sp-1", released_by="neon", reason="service restored")
            self.assertEqual(sorted(rel["released_stories"]), ["s1", "s2"])

    def test_detail_redacted_unique_and_no_tmp_fallback(self) -> None:
        agile = _FakeAgile([])
        secret = "ghp_1234567890abcdefghijklmnop"
        long_detail = f"fail token=supersecret {secret} " + ("X" * 300)
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            p = pc.load_park_state(sf)
            e1 = pc.park_story_once(agile=agile, parked=p, state_file=sf, sprint_id="S", story_id="B", reason="ci_failed", detail=long_detail, max_detail_chars=80)
            saved = Path(e1["detail_file"]).read_text(encoding="utf-8")
            self.assertNotIn("supersecret", saved)
            self.assertNotIn(secret, saved)
            self.assertIn("[REDACTED]", saved)
        e_nostate = pc.park_story_once(agile=agile, parked={}, state_file=None, sprint_id="S", story_id="B", reason="ci_failed", detail="Y" * 200, max_detail_chars=50)
        self.assertIsNone(e_nostate["detail_file"])
        self.assertIn("no state_file for full log", e_nostate["detail_preview"])

    def test_post_merge_oracle_always_pauses_and_corrupt_fails_closed(self) -> None:
        agile = _FakeAgile([{"id": "s1", "title": "CA-1", "status": "ready"}])
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            with (
                patch.object(loop_mod, "author_story", return_value={"ok": True, "pr_number": 5, "commit_sha": "ok1", "rounds": 1}),
                patch.object(loop_mod, "review_pr", return_value={"approved": True, "author_family": "google", "seats": []}),
                patch.object(loop_mod, "ship_pr", return_value={"delivered": True, "merge_sha": "m5", "delivery_id": "d5"}),
                patch.object(loop_mod, "run_oracle", return_value={"ok": True, "passed": False}),
                patch.object(loop_mod, "_wait_for_ci", return_value=(True, "ok")),
            ):
                res = self._run(agile, _FakeGH(), sf)
            self.assertTrue(res["paused"])
            self.assertEqual(res["reason"], "oracle_failed")
            bad = Path(td_s) / "bad.json"
            bad.write_text("{bad json", encoding="utf-8")
            with self.assertRaises(ValueError):
                pc.load_park_state(bad)


if __name__ == "__main__":
    unittest.main()
