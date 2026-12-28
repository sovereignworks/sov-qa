"""Regression tests for zero-seat stale_head_evidence preflight handling (bab03473)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sov_qa import review as review_mod
from sov_qa import review_direct as direct_mod
from tests.test_two_round_review import (
    ENROLLED,
    SHA1,
    SHA2,
    _ok,
    _rej,
    _StubAgent,
    _StubGH,
)

_PATCH = [{"filename": "app.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1\n"}]


class TestZeroSeatStaleHeadPreflight(unittest.TestCase):
    def test_direct_review_typo_does_not_lock_and_preserves_history(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.json"
            no_mirror = Path(td) / "no-mirror"
            ag1 = _StubAgent([])
            first = direct_mod.review_direct_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=87, enrolled=ENROLLED,
                gh=_StubGH(SHA1, _PATCH), agent=ag1, author_family="google",
                ledger_path=ledger, mirror_root=no_mirror, task_key="t-typo",
                expected_head_sha=SHA2,
            )
            self.assertEqual((first["ok"], first["reason"], first["model_calls"], len(ag1.calls)), (False, "stale_head_evidence", 0, 0))
            mid = json.loads(ledger.read_text(encoding="utf-8"))["t-typo"]
            self.assertNotEqual(mid.get("status"), "awaiting_architect_decision")
            self.assertNotIn("status", mid)
            self.assertEqual(review_mod._entry_rank(mid), (0, 0, 0))
            self.assertEqual(
                review_mod._check_round_preconditions(
                    mid, task_key="t-typo", pr_key="sovereignworks/sov-canary#87",
                    head_sha=SHA1, max_rounds=2,
                ),
                (None, 1),
            )
            self.assertEqual(len(mid["preflight_errors"]), 1)
            self.assertEqual(mid["preflight_errors"][0]["expected_head_sha"], SHA2)
            self.assertEqual(mid["preflight_errors"][0]["live_head_sha"], SHA1)
            self.assertTrue(mid["preflight_errors"][0]["timestamp"])

            ag2 = _StubAgent([_ok("Clean")])
            second = direct_mod.review_direct_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=87, enrolled=ENROLLED,
                gh=_StubGH(SHA1, _PATCH), agent=ag2, author_family="google",
                ledger_path=ledger, mirror_root=no_mirror, task_key="t-typo",
                expected_head_sha=SHA1,
            )
            self.assertEqual((second["ok"], second["approved"], len(ag2.calls)), (True, True, 1))
            final = json.loads(ledger.read_text(encoding="utf-8"))["t-typo"]
            self.assertEqual(final["status"], "approved")
            self.assertEqual(len(final["preflight_errors"]), 1)
            self.assertEqual(final["preflight_errors"][0]["expected_head_sha"], SHA2)

    def test_real_refused_review_lock_still_blocks_retries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.json"
            no_mirror = Path(td) / "no-mirror"
            finding = [{"severity": "high", "issue": "Missing guard", "evidence": "app.py:1"}]
            direct_mod.review_direct_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=88, enrolled=ENROLLED,
                gh=_StubGH(SHA1, _PATCH), agent=_StubAgent([_rej("R1", finding)]), author_family="google",
                ledger_path=ledger, mirror_root=no_mirror, task_key="t-lock",
            )
            r2 = direct_mod.review_direct_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=88, enrolled=ENROLLED,
                gh=_StubGH(SHA2, _PATCH, compare_files=_PATCH), agent=_StubAgent([_rej("R2", finding)]),
                author_family="google", ledger_path=ledger, mirror_root=no_mirror, task_key="t-lock",
            )
            self.assertEqual(r2["reason"], "repeated_dispute")
            self.assertEqual(json.loads(ledger.read_text(encoding="utf-8"))["t-lock"]["status"], "awaiting_architect_decision")
            ag3 = _StubAgent([_ok("Should not run")])
            blocked = direct_mod.review_direct_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=88, enrolled=ENROLLED,
                gh=_StubGH(SHA2, _PATCH), agent=ag3, author_family="google",
                ledger_path=ledger, mirror_root=no_mirror, task_key="t-lock",
            )
            self.assertFalse(blocked["ok"])
            self.assertEqual(len(ag3.calls), 0)

    def test_review_pr_typo_does_not_lock_and_preserves_history(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "pr_ledger.json"
            ag1 = _StubAgent([])
            first = review_mod.review_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=89, enrolled=ENROLLED,
                gh=_StubGH(SHA1, _PATCH), agent=ag1, ledger_path=ledger, task_key="t-pr-typo",
                expected_head_sha=SHA2,
            )
            self.assertEqual((first["ok"], first["reason"], first["model_calls"], len(ag1.calls)), (False, "stale_head_evidence", 0, 0))
            mid = json.loads(ledger.read_text(encoding="utf-8"))["t-pr-typo"]
            self.assertNotEqual(mid.get("status"), "awaiting_architect_decision")
            self.assertEqual(len(mid["preflight_errors"]), 1)

            ag2 = _StubAgent([_ok("Clean")])
            second = review_mod.review_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=89, enrolled=ENROLLED,
                gh=_StubGH(SHA1, _PATCH), agent=ag2, ledger_path=ledger, task_key="t-pr-typo",
                expected_head_sha=SHA1,
            )
            self.assertEqual((second["ok"], second["approved"], len(ag2.calls)), (True, True, 1))
            final = json.loads(ledger.read_text(encoding="utf-8"))["t-pr-typo"]
            self.assertEqual(final["status"], "approved")
            self.assertEqual(len(final["preflight_errors"]), 1)
