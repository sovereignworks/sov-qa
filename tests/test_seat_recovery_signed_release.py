"""End-to-end tests for Option A seat_recovery_exhausted signed release (all HQ d26ed641 items)."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa import review as rv
from sov_qa import seat_release as sr

REPO = "sovereignworks/sov-workflow"
PR = 54
TASK_KEY = f"{REPO}#{PR}"
HEAD = "d" * 40
BASE = "b" * 40


class _FakeAgile:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = list(rows)

    def rpc(self, op: str, **kw: Any) -> Any:
        assert op == "list_handoffs"
        return [r for r in self.rows if r.get("recipient") == kw.get("recipient") and r.get("ref_id") == kw.get("ref_id")]


def _receipt(
    hid: str = "rel-1",
    *,
    sender: str = "sovworks_architect",
    reason: str = "seat_recovery_exhausted",
    head_sha: str = HEAD,
    base_sha: str = BASE,
    pr_number: int = PR,
    round_number: int = 1,
) -> dict[str, Any]:
    return {
        "id": hid,
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"seat-release:{REPO}#{pr_number}",
        "body": json.dumps({
            "schema": sr.SEAT_RELEASE_SCHEMA, "action": sr.SEAT_RELEASE_ACTION,
            "repo": REPO, "pr_number": pr_number, "head_sha": head_sha, "base_sha": base_sha,
            "reason": reason, "round_number": round_number,
        }, separators=(",", ":")),
    }


def _make_agent_db(path: Path, rows: list[tuple[str, str, str, str, str]] = ()) -> Path:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE runs (id TEXT, state TEXT, target_repo TEXT, idempotency_key TEXT, story_id TEXT)")
    con.executemany("INSERT INTO runs VALUES (?, ?, ?, ?, ?)", rows)
    con.commit()
    con.close()
    return path


def _seed_54_shape(path: Path, *, seats: dict[str, Any] | None = None, extra: dict[str, Any] | None = None) -> None:
    binding = {
        "repo": REPO, "task_key": TASK_KEY, "pr_key": TASK_KEY, "round_number": 1,
        "base_sha": BASE, "head_sha": HEAD, "policy_seats": 1, "author_family": "openai",
        "scope_sha256": "6fdfcbd21c41b5a9",
    }
    entry: dict[str, Any] = {
        "task_key": TASK_KEY, "pr_key": TASK_KEY, "status": "awaiting_architect_decision",
        "in_progress_round": 1, "in_progress_head_sha": HEAD, "in_progress_base_sha": BASE,
        "in_progress_prior_sha": None, "max_rounds": 2,
        "seat_recovery": {
            "binding": binding,
            "seats": seats if seats is not None else {
                "0": {
                    "seat_idx": 0, "status": "exhausted", "attempts": 2, "fallback_attempts": 1,
                    "tried_families": ["xai"], "call_id": None, "primary_family": "xai",
                }
            },
        },
        "architect_decision": {
            "next_owner": "architect", "reason": "seat_recovery_exhausted",
            "task_key": TASK_KEY, "pr_key": TASK_KEY, "head_sha": HEAD, "prior_sha": None,
            "round_number": 1, "max_rounds": 2, "stop_automatic_calls": True,
        },
    }
    if extra:
        entry.update(extra)
    path.write_text(json.dumps({TASK_KEY: entry}, indent=2), encoding="utf-8")


class TestSeatRecoverySignedRelease(unittest.TestCase):
    def test_preflight_independent_reviewer_check(self) -> None:
        self.assertEqual(
            sr.check_independent_reviewer_available(
                author_family="openai", candidate_families=["openai", "xai", "google"],
                family_health={"openai": True, "xai": False, "google": True},
            ),
            (True, "google"),
        )
        self.assertEqual(
            sr.check_independent_reviewer_available(
                author_family="openai", candidate_families=["openai", "xai"],
                family_health={"openai": True, "xai": False},
            ),
            (False, "no_independent_reviewer_available"),
        )

    def test_refuses_in_flight_completed_seats_missing_binding_and_sqlite_runs(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            td = Path(td_s)
            agent_db = _make_agent_db(td / "empty.sqlite")
            agile = _FakeAgile([_receipt()])

            # A: seat has in_flight call_id inside seat_recovery.seats -> REFUSED!
            p_a = td / "a.json"
            _seed_54_shape(p_a, seats={"0": {"seat_idx": 0, "status": "in_flight", "call_id": "call-9"}})
            r_a = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, ledger_path=p_a, agent_ledger_path=agent_db)
            self.assertFalse(r_a["released"])
            self.assertIn("seat_call_in_flight_or_sent", r_a["reason"])

            # A2: seat completed -> REFUSED!
            p_a2 = td / "a2.json"
            _seed_54_shape(p_a2, seats={"0": {"seat_idx": 0, "status": "completed", "call_id": None}})
            r_a2 = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, ledger_path=p_a2, agent_ledger_path=agent_db)
            self.assertFalse(r_a2["released"])
            self.assertIn("seat_status_ineligible", r_a2["reason"])

            # C: missing seat_recovery.binding -> REFUSED!
            p_c = td / "c.json"
            _seed_54_shape(p_c, extra={"seat_recovery": {}})
            r_c = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, ledger_path=p_c, agent_ledger_path=agent_db)
            self.assertEqual((r_c["released"], r_c["reason"]), (False, "seat_recovery_binding_missing"))

            # D: exact key / in_doubt / cancelling / untagged running -> ALL BLOCK; PR #540 does NOT block!
            for label, rows, expected_sub in (
                ("untagged_running", [("c-untag", "running", REPO, "", "")], "agent_run_correlation_uncertain:c-untag:running"),
                ("exact_running", [("c-ex", "running", REPO, f"review:{REPO}#54:{HEAD}:r1:s0:a1", "")], "agent_run_present:c-ex:running"),
                ("in_doubt", [("c-id", "in_doubt", REPO, f"review:{REPO}#54:r1", "")], "agent_run_present:c-id:in_doubt"),
                ("cancelling", [("c-cn", "cancelling", REPO, f"review:{REPO}#54:r1", "")], "agent_run_present:c-cn:cancelling"),
            ):
                with self.subTest(case=label):
                    busy_db = _make_agent_db(td / f"{label}.sqlite", rows)
                    p_d = td / f"d_{label}.json"
                    _seed_54_shape(p_d)
                    r_d = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, ledger_path=p_d, agent_ledger_path=busy_db)
                    self.assertFalse(r_d["released"])
                    self.assertIn(expected_sub, r_d["reason"])

            # Other PR #540 with exact key does NOT falsely block #54!
            other_db = _make_agent_db(td / "other540.sqlite", [("c-540", "running", REPO, f"review:{REPO}#540:{HEAD}:r1:s0:a1", "")])
            self.assertEqual(sr._check_agent_ledger_no_runs(other_db, repo_slug=REPO, pr_number=PR, head_sha=HEAD), "")

            # D2: missing/unreadable SQLite ledger -> REFUSED!
            p_d = td / "d_miss.json"
            _seed_54_shape(p_d)
            r_d2 = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, ledger_path=p_d, agent_ledger_path=td / "nope.sqlite")
            self.assertEqual((r_d2["released"], r_d2["reason"]), (False, "agent_ledger_unavailable"))

    def test_release_54_shape_archives_seats_resets_fresh_and_review_preconditions_go(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            td = Path(td_s)
            # Failed unavailable row in SQLite does NOT block release (only active/done rows block!).
            agent_db = _make_agent_db(td / "agent.sqlite", [("old-503", "failed", REPO, f"rev:{PR}:{HEAD[:12]}", "")])
            p = td / "l54.json"
            _seed_54_shape(p)
            agile = _FakeAgile([_receipt("rel-54")])

            res = sr.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE,
                handoff_id="rel-54", agile=agile, ledger_path=p, agent_ledger_path=agent_db,
            )
            self.assertTrue(res["ok"] and res["released"], res)
            saved = json.loads(p.read_text(encoding="utf-8"))[TASK_KEY]
            self.assertEqual(saved["status"], "pending_seat_recovery")
            self.assertEqual(saved["seat_recovery"]["seats"], {})
            self.assertEqual(saved["seat_recovery"]["binding"]["scope_sha256"], "6fdfcbd21c41b5a9")
            self.assertIn("0", saved["seat_release_history"][0]["archived_seats"])

            # REAL review._check_round_preconditions now returns GO (None, 1) — NOT stale_head_during_seat_recovery!
            hold, next_round = rv._check_round_preconditions(
                saved, task_key=TASK_KEY, pr_key=TASK_KEY, head_sha=HEAD, max_rounds=2, base_sha=BASE,
            )
            self.assertIsNone(hold, hold)
            self.assertEqual(next_round, 1)

            # Duplicate replay of same receipt refused!
            dup = sr.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE,
                handoff_id="rel-54", agile=agile, ledger_path=p, agent_ledger_path=agent_db,
            )
            self.assertFalse(dup["released"])


if __name__ == "__main__":
    unittest.main()
