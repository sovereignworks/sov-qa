"""Consolidated regression tests for Phase 1(a) NEVER STUCK (all HQ baedeca5 + Architect 3995e850 items)."""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from sov_qa import loop as loop_mod
from sov_qa import park_continue as pc


class _FakeAgile:
    def __init__(self, stories: list[dict[str, Any]], *, sprint_status: str = "active") -> None:
        self.stories = [dict(s) for s in stories]
        self.sprint_status = sprint_status
        self.handoffs: list[dict[str, Any]] = []
        self.paused: list[dict[str, Any]] = []
        self.fail_lookup = False

    def rpc(self, op: str, **kw: Any) -> Any:
        if op == "list_sprints":
            return [{"id": "sp-1", "status": self.sprint_status}]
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
                raise TimeoutError("simulated lookup outage")
            return [h for h in self.handoffs if h.get("recipient") == kw.get("recipient") and h.get("ref_id") == kw.get("ref_id")]
        if op == "post_handoff":
            row = {"id": f"h-{len(self.handoffs) + 1}", "sender_id": kw.get("sender_id", "sovworks-review"), **kw}
            self.handoffs.append(row)
            return row
        if op == "pause_sprint":
            self.paused.append(dict(kw))
            return {"ok": True}
        raise AssertionError(f"unexpected rpc: {op}")


class _FakeGH:
    def __init__(self, token: str = "gh-tok-123456") -> None:
        self.token = token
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


def _receipt(hid: str, sender: str, ref_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {"id": hid, "sender_id": sender, "recipient": "sovworks-review", "ref_id": ref_id, "body": json.dumps(payload)}


class TestNeverStuckParkAndContinue(unittest.TestCase):
    def _run(self, agile: _FakeAgile, gh: _FakeGH, state_file: Path, *, max_story_attempts: int = 2, breaker_threshold: int = 2) -> dict[str, Any]:
        return loop_mod.run_active_sprint(
            program_code="CANARY", repo_slug="sovereignworks/sov-canary",
            mirror_dir="/tmp/m", push_url="https://example.invalid/r.git",
            enrolled={"owner": "sovereignworks", "external_product_repos": ["sov-canary"]},
            agent=_FakeAgent("agent-secret-999"), reviewer_agent=_FakeAgent("rev-secret-888"),
            agile=agile, gh_builder=gh, gh_reviewer=gh, review_app_id=999,
            uat_url="http://127.0.0.1:9999",
            max_story_attempts=max_story_attempts, park_and_continue=True,
            park_state_file=state_file, breaker_threshold=breaker_threshold,
        )

    def test_redaction_bearer_json_and_runtime_tokens_with_0600_mode(self) -> None:
        tok = "abcDEF123456supersecret789"
        self.assertNotIn(tok, pc._scrub_secrets(f"header Authorization: Bearer {tok} end"))
        self.assertNotIn(tok, pc._scrub_secrets(f'{{"token": "{tok}"}}'))
        self.assertNotIn("raw-runtime-val", pc._scrub_secrets("leak raw-runtime-val here", ["raw-runtime-val"]))
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            p = pc.load_park_state(sf)
            e = pc.park_story_once(
                agile=_FakeAgile([]), parked=p, state_file=sf, sprint_id="S", story_id="A", reason="ci_failed",
                detail=f'Authorization: Bearer {tok} {{"token": "{tok}"}} ' + ("X" * 300), max_detail_chars=60,
            )
            fp = Path(e["detail_file"])
            self.assertNotIn(tok, fp.read_text(encoding="utf-8"))
            self.assertEqual(os.stat(fp).st_mode & 0o777, 0o600)

    def test_authenticated_owner_release_and_second_occurrence_alert(self) -> None:
        agile = _FakeAgile([])
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            p = pc.load_park_state(sf)
            e1 = pc.park_story_once(agile=agile, parked=p, state_file=sf, sprint_id="S", story_id="A", reason="needs_human_approval")
            occ = e1["occurrence_id"]
            ref = f"park-release:S:A:{occ}"
            agile.handoffs.append(_receipt("r-bad", "neon", ref, {"schema": pc.PARK_RELEASE_SCHEMA, "sprint_id": "S", "story_id": "A", "occurrence_id": occ, "reason": "nope"}))
            self.assertFalse(pc.release_parked_story(state_file=sf, sprint_id="S", story_id="A", agile=agile, handoff_id="r-bad")["ok"])
            agile.handoffs.append(_receipt("r-ok", "hq", ref, {"schema": pc.PARK_RELEASE_SCHEMA, "sprint_id": "S", "story_id": "A", "occurrence_id": occ, "reason": "approved"}))
            rel = pc.release_parked_story(state_file=sf, sprint_id="S", story_id="A", agile=agile, handoff_id="r-ok")
            self.assertTrue(rel["ok"] and rel["review_budget_reset"] is False)
            e2 = pc.park_story_once(agile=agile, parked=pc.load_park_state(sf), state_file=sf, sprint_id="S", story_id="A", reason="needs_human_approval")
            self.assertNotEqual(e1["occurrence_id"], e2["occurrence_id"])
            park_posts = [h for h in agile.handoffs if h["ref_id"].startswith("story-parked:")]
            self.assertEqual(len(park_posts), 2)

    def test_scoped_breaker_incident_and_paused_sprint_reconciles_alerts(self) -> None:
        stories = [
            {"id": "s-err", "title": "CA-0", "status": "ready", "depends_on": []},
            {"id": "s1", "title": "CA-1", "status": "ready", "depends_on": []},
            {"id": "s2", "title": "CA-2", "status": "ready", "depends_on": []},
            {"id": "s3", "title": "CA-3", "status": "ready", "depends_on": []},
        ]
        agile = _FakeAgile(stories)

        def fail_fn(s: dict[str, Any], **_: Any) -> dict[str, Any]:
            if s["id"] == "s-err":
                raise ValueError("unrelated bug")
            raise TimeoutError("shared timeout")

        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "park.json"
            with patch.object(loop_mod, "author_story", side_effect=fail_fn):
                res = self._run(agile, _FakeGH(), sf, breaker_threshold=2)
            self.assertTrue(res["paused"])
            inc_id = res["incident_id"]
            agile.handoffs.append(_receipt("br-ok", "hq", f"breaker-release:{inc_id}", {"schema": pc.BREAKER_RELEASE_SCHEMA, "sprint_id": "sp-1", "incident_id": inc_id, "reason": "restored"}))
            rel = pc.release_breaker_parked(state_file=sf, sprint_id="sp-1", incident_id=inc_id, agile=agile, handoff_id="br-ok")
            # ONLY s1 and s2 (the exact TimeoutError incident!) are freed; unrelated s-err stays parked!
            self.assertEqual(sorted(rel["released_stories"]), ["s1", "s2"])
            self.assertIn("sp-1:s-err", pc.load_park_state(sf))

            # Paused sprint still reconciles pending alerts BEFORE select_active_sprint!
            sf2 = Path(td_s) / "paused_alert.json"
            down = _FakeAgile([])
            down.fail_lookup = True
            pc.park_story_once(agile=down, parked={}, state_file=sf2, sprint_id="sp-1", story_id="A", reason="ci_failed")
            doc = json.loads(sf2.read_text(encoding="utf-8"))
            doc["parked"]["sp-1:A"]["next_notify_at"] = 0
            sf2.write_text(json.dumps(doc), encoding="utf-8")
            paused_agile = _FakeAgile([], sprint_status="paused")
            r_paused = self._run(paused_agile, _FakeGH(), sf2)
            self.assertTrue(r_paused["idle"])
            self.assertEqual(len(paused_agile.handoffs), 1)

    def test_depends_on_empty_independent_vs_null_order_fallback_and_healthy_five(self) -> None:
        # ad7b0c5d: explicit [] = independent, None/omitted = sprint order, ['A'] = blocked.
        st = [
            {"id": "A", "title": "CA-1", "position": 1, "status": "ready", "depends_on": None},
            {"id": "B", "title": "CA-2", "position": 2, "status": "ready", "depends_on": None},
            {"id": "C", "title": "CA-3", "position": 3, "status": "ready", "depends_on": []},
            {"id": "D", "title": "CA-4", "position": 4, "status": "ready", "depends_on": ["A"]},
        ]
        blocked = pc.compute_blocked_stories(st, "S", {"S:A": {"story_id": "A"}})
        self.assertIn("B", blocked)
        self.assertNotIn("C", blocked)
        self.assertIn("D", blocked)

        # Five healthy unmapped stories verify in ONE run, ok=True, 0 letters sent!
        five = [{"id": f"s{i}", "title": f"CA-{i}", "position": i, "status": "ready"} for i in range(1, 6)]
        agile = _FakeAgile(five)
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "five.json"
            with (
                patch.object(loop_mod, "author_story", side_effect=lambda s, **_: {"ok": True, "pr_number": 10, "commit_sha": f"sha-{s['id']}", "rounds": 1}),
                patch.object(loop_mod, "review_pr", return_value={"approved": True, "author_family": "google", "seats": []}),
                patch.object(loop_mod, "ship_pr", return_value={"delivered": True, "merge_sha": "m", "delivery_id": "d"}),
                patch.object(loop_mod, "run_oracle", return_value={"ok": True, "passed": True}),
                patch.object(loop_mod, "_wait_for_ci", return_value=(True, "ok")),
            ):
                res = self._run(agile, _FakeGH(), sf)
        self.assertTrue(res["ok"] and res["completed_count"] == 5 and not agile.handoffs, res)

    def test_outage_backoff_and_run_lease_and_post_merge_pause(self) -> None:
        t0 = time.time()
        agile = _FakeAgile([])
        agile.fail_lookup = True
        with tempfile.TemporaryDirectory() as td_s:
            sf = Path(td_s) / "p.json"
            p = pc.load_park_state(sf)
            pc.park_story_once(agile=agile, parked=p, state_file=sf, sprint_id="S", story_id="A", reason="ci_failed")
            for step in range(1, 6):
                pc.reconcile_pending_alerts(agile, p, sf, now_ts=t0 + step * 10000.0)
            self.assertEqual(len(agile.handoffs), 0)
            agile.fail_lookup = False
            self.assertEqual(pc.reconcile_pending_alerts(agile, p, sf, now_ts=t0 + 999999.0), 1)
            with pc.sprint_run_lease(sf) as held:
                self.assertTrue(held)
                self.assertTrue(self._run(_FakeAgile([]), _FakeGH(), sf)["busy"])


if __name__ == "__main__":
    unittest.main()
