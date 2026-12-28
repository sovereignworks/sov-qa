"""Tests for Option A signed Architect release of seat_recovery_exhausted holds + pre-flight check."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa import seat_release

REPO = "sovereignworks/sov-workflow"
PR = 54
TASK_KEY = f"{REPO}#{PR}"
HEAD = "a" * 40
BASE = "b" * 40


class _FakeAgile:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = list(rows)

    def rpc(self, op: str, **kw: Any) -> Any:
        assert op == "list_handoffs"
        return [
            r for r in self.rows
            if r.get("recipient") == kw.get("recipient") and r.get("ref_id") == kw.get("ref_id")
        ]


def _receipt(
    *, handoff_id: str = "rel-1", sender: str = "sovworks_architect",
    repo: str = REPO, pr: int = PR, head: str = HEAD, base: str = BASE,
    reason: str = "seat_recovery_exhausted", round_num: int = 1,
) -> dict[str, Any]:
    body = {
        "schema": seat_release.SEAT_RELEASE_SCHEMA,
        "action": "RELEASE_SEAT_RECOVERY_HOLD",
        "repo": repo,
        "pr_number": pr,
        "head_sha": head,
        "base_sha": base,
        "reason": reason,
        "round_number": round_num,
    }
    return {
        "id": handoff_id,
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"seat-release:{repo}#{pr}",
        "body": json.dumps(body, separators=(",", ":")),
    }


def _seed_hold(
    path: Path, *, reason: str = "seat_recovery_exhausted",
    head: str = HEAD, base: str = BASE,
    call_id: str | None = None, seats: list[dict] | None = None,
    dissent: list[dict] | None = None, extra: dict[str, Any] | None = None,
) -> None:
    entry: dict[str, Any] = {
        "task_key": TASK_KEY,
        "pr_key": TASK_KEY,
        "status": "awaiting_architect_decision",
        "author_family": "google",
        "base_sha": base,
        "in_progress_round": 1,
        "call_id": call_id,
        "tried_families": ["xai"],
        "finished_seats": list(seats or []),
        "dissent_history": list(dissent or []),
        "architect_decision": {
            "reason": reason,
            "task_key": TASK_KEY,
            "pr_key": TASK_KEY,
            "head_sha": head,
            "base_sha": base,
        },
    }
    if extra:
        entry.update(extra)
    path.write_text(json.dumps({TASK_KEY: entry}), encoding="utf-8")


class TestSeatRecoverySignedRelease(unittest.TestCase):
    def test_true_release_same_round_appends_history_and_refuses_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            ledger = Path(td_s) / "ledger.json"
            _seed_hold(ledger)
            agile = _FakeAgile([_receipt()])
            res = seat_release.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE,
                handoff_id="rel-1", agile=agile, ledger_path=ledger,
                agent_runs_for_pr=[],
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["round_number"], 1)
            saved = json.loads(ledger.read_text(encoding="utf-8"))[TASK_KEY]
            self.assertEqual(saved["status"], "pending_seat_recovery")
            self.assertEqual(saved["in_progress_round"], 1)
            # Original decision preserved in archive (nothing overwritten).
            self.assertEqual(len(saved["archived_architect_decisions"]), 1)
            self.assertEqual(saved["seat_release_history"][0]["handoff_id"], "rel-1")

            # Same receipt a second time MUST be refused.
            dup = seat_release.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE,
                handoff_id="rel-1", agile=agile, ledger_path=ledger,
                agent_runs_for_pr=[],
            )
            self.assertFalse(dup["ok"])
            self.assertEqual(dup["reason"], "seat_release_receipt_already_used")

    def test_refuses_wrong_head_call_in_doubt_dissent_and_pr65(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            td = Path(td_s)
            # 1. Wrong head SHA
            l1 = td / "l1.json"
            _seed_hold(l1)
            r_head = seat_release.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha="c" * 40, base_sha=BASE,
                handoff_id="rel-1", agile=_FakeAgile([_receipt()]), ledger_path=l1,
                agent_runs_for_pr=[],
            )
            self.assertFalse(r_head["ok"])
            self.assertIn("head_sha", r_head["reason"])

            # 2. Call in doubt (ledger call_id or agent run record present)
            l2 = td / "l2.json"
            _seed_hold(l2, call_id="call-123")
            r_call = seat_release.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE,
                handoff_id="rel-1", agile=_FakeAgile([_receipt()]), ledger_path=l2,
                agent_runs_for_pr=[],
            )
            self.assertFalse(r_call["ok"])
            self.assertEqual(r_call["reason"], "call_reserved_or_sent")

            l2b = td / "l2b.json"
            _seed_hold(l2b, call_id=None)
            r_run = seat_release.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE,
                handoff_id="rel-1", agile=_FakeAgile([_receipt()]), ledger_path=l2b,
                agent_runs_for_pr=[{"id": "run-x", "state": "failed"}],
            )
            self.assertFalse(r_run["ok"])
            self.assertEqual(r_run["reason"], "agent_run_present_or_unknown")

            # Unknown agent runs (None) MUST fail closed!
            r_unk = seat_release.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE,
                handoff_id="rel-1", agile=_FakeAgile([_receipt()]), ledger_path=l2b,
                agent_runs_for_pr=None,
            )
            self.assertFalse(r_unk["ok"])
            self.assertEqual(r_unk["reason"], "agent_run_present_or_unknown")

            # 3. Dissent or finished seat present
            l3 = td / "l3.json"
            _seed_hold(l3, dissent=[{"round": 1, "findings": ["issue"]}])
            r_dis = seat_release.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE,
                handoff_id="rel-1", agile=_FakeAgile([_receipt()]), ledger_path=l3,
                agent_runs_for_pr=[],
            )
            self.assertFalse(r_dis["ok"])
            self.assertEqual(r_dis["reason"], "dissent_or_finished_seat_present")

            # 4. #65 style hold (round_2_needs_more_work) MUST NEVER be touched!
            l4 = td / "l4.json"
            _seed_hold(l4, reason="round_2_needs_more_work")
            r_65 = seat_release.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE,
                handoff_id="rel-1", agile=_FakeAgile([_receipt(reason="round_2_needs_more_work")]), ledger_path=l4,
                agent_runs_for_pr=[],
            )
            self.assertFalse(r_65["ok"])
            self.assertIn("ineligible", r_65["reason"])

    def test_preflight_independent_reviewer_available(self) -> None:
        ok, fam = seat_release.check_independent_reviewer_available(
            author_family="openai",
            candidate_families=("openai", "google", "xai"),
            family_health={"google": True, "xai": False},
        )
        self.assertTrue(ok)
        self.assertEqual(fam, "google")

        ok_none, reason = seat_release.check_independent_reviewer_available(
            author_family="openai",
            candidate_families=("openai", "xai"),
            family_health={"xai": False},
        )
        self.assertFalse(ok_none)
        self.assertEqual(reason, "no_independent_reviewer_available")


if __name__ == "__main__":
    unittest.main()
