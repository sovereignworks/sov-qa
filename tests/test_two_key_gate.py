"""Offline candidate tests & dry-run for two-key approval, cooling-off, revocation, stale base, and CI acyclicity."""
from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime, timedelta

from sov_qa.two_key_gate import (
    evaluate_merge_readiness,
    find_ci_dependency_cycles,
    is_trust_root_change,
    verify_two_key_approval,
)

REPO = "sovereignworks/sov-qa"
PR = 118
BASE_1 = "1" * 40
BASE_2 = "2" * 40
HEAD_1 = "a" * 40
HEAD_2 = "b" * 40
DIG_1 = "d" * 64
DIG_2 = "e" * 64
T0 = datetime(2026, 12, 19, 19, 0, 0, tzinfo=UTC)


def _row(
    sender: str,
    role: str,
    decision: str = "APPROVE",
    *,
    head_sha: str = HEAD_1,
    base_sha: str = BASE_1,
    digest: str = DIG_1,
    signed_at: datetime = T0,
    recipient: str = "sovworks-review",
) -> dict[str, object]:
    payload = {
        "schema": "sov-qa.two-key-approval/1",
        "decision": decision,
        "role": role,
        "repo": REPO,
        "pr_number": PR,
        "head_sha": head_sha,
        "base_sha": base_sha,
        "protected_blob_digest": digest,
        "signed_at": signed_at.isoformat().replace("+00:00", "Z"),
        "reason": "test",
    }
    return {
        "sender_id": sender,
        "recipient": recipient,
        "ref_id": f"two-key:{REPO}#{PR}",
        "body": json.dumps(payload, separators=(",", ":")),
    }


class TestTwoKeyGate(unittest.TestCase):
    def test_paired_distinct_non_author_identities(self) -> None:
        rows = [
            _row("sovworks_architect", "primary", signed_at=T0),
            _row("hq", "secondary", signed_at=T0 + timedelta(minutes=10)),
        ]
        # Distinct non-author pair passes immediately when not trust root.
        ok, msg = verify_two_key_approval(
            rows, repo_slug=REPO, pr_number=PR, pr_author_id="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(minutes=15),
        )
        self.assertEqual((ok, msg), (True, "ok:sovworks_architect+hq"))

        # Author cannot supply primary or secondary key.
        ok_auth, msg_auth = verify_two_key_approval(
            rows, repo_slug=REPO, pr_number=PR, pr_author_id="hq",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(minutes=15),
        )
        self.assertFalse(ok_auth)
        self.assertIn("author_cannot_approve:hq", msg_auth)

        # Same identity cannot act as both primary and secondary even if allowed in both sets.
        dup_rows = [
            _row("sovworks_architect", "primary", signed_at=T0),
            _row("sovworks_architect", "secondary", signed_at=T0 + timedelta(minutes=1)),
        ]
        ok_dup, _ = verify_two_key_approval(
            dup_rows, repo_slug=REPO, pr_number=PR, pr_author_id="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(minutes=15),
            allowed_secondary=frozenset({"sovworks_architect", "hq"}),
        )
        self.assertFalse(ok_dup)

        # Untrusted sender rejected.
        bad_rows = [_row("neon", "primary"), _row("hq", "secondary")]
        ok_bad, _ = verify_two_key_approval(
            bad_rows, repo_slug=REPO, pr_number=PR, pr_author_id="builder",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(minutes=15),
        )
        self.assertFalse(ok_bad)

    def test_cooling_off_from_later_receipt_and_reset_by_revision(self) -> None:
        self.assertTrue(is_trust_root_change(["sov_qa/approval_policy.json"]))
        self.assertTrue(is_trust_root_change([".github/workflows/ci.yml"]))
        self.assertFalse(is_trust_root_change(["docs/notes.md"]))

        # Primary at T0, secondary at T0 + 2h -> cooling off runs until T0 + 26h.
        t_later = T0 + timedelta(hours=2)
        rows = [
            _row("sovworks_architect", "primary", signed_at=T0),
            _row("helm", "secondary", signed_at=t_later),
        ]
        ok_early, msg_early = verify_two_key_approval(
            rows, repo_slug=REPO, pr_number=PR, pr_author_id="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=True, now_utc=T0 + timedelta(hours=25, minutes=59),
        )
        self.assertFalse(ok_early)
        self.assertEqual(msg_early, "cooling_off_active:60s")

        ok_due, msg_due = verify_two_key_approval(
            rows, repo_slug=REPO, pr_number=PR, pr_author_id="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=True, now_utc=T0 + timedelta(hours=26),
        )
        self.assertEqual((ok_due, msg_due), (True, "ok:sovworks_architect+helm"))

        # New revision (HEAD_2, DIG_2) at T0 + 10h invalidates old pair and restarts 24h clock.
        t_rev_p = T0 + timedelta(hours=10)
        t_rev_s = T0 + timedelta(hours=11)
        rev_rows = rows + [
            _row("sovworks_architect", "primary", head_sha=HEAD_2, digest=DIG_2, signed_at=t_rev_p),
            _row("helm", "secondary", head_sha=HEAD_2, digest=DIG_2, signed_at=t_rev_s),
        ]
        ok_rev_early, msg_rev_early = verify_two_key_approval(
            rev_rows, repo_slug=REPO, pr_number=PR, pr_author_id="neon",
            head_sha=HEAD_2, base_sha=BASE_1, protected_blob_digest=DIG_2,
            is_trust_root=True, now_utc=T0 + timedelta(hours=34),
        )
        self.assertFalse(ok_rev_early)
        self.assertEqual(msg_rev_early, "cooling_off_active:3600s")

        ok_rev_due, _ = verify_two_key_approval(
            rev_rows, repo_slug=REPO, pr_number=PR, pr_author_id="neon",
            head_sha=HEAD_2, base_sha=BASE_1, protected_blob_digest=DIG_2,
            is_trust_root=True, now_utc=T0 + timedelta(hours=35),
        )
        self.assertTrue(ok_rev_due)

    def test_revocation_and_stale_base_rejection(self) -> None:
        rows = [
            _row("sovworks_architect", "primary", signed_at=T0),
            _row("hq", "secondary", signed_at=T0 + timedelta(minutes=5)),
        ]
        # Stale base fails closed.
        ok_stale, msg_stale = verify_two_key_approval(
            rows, repo_slug=REPO, pr_number=PR, pr_author_id="neon",
            head_sha=HEAD_1, base_sha=BASE_2, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(hours=1),
        )
        self.assertFalse(ok_stale)
        self.assertIn("stale_base_sha", msg_stale)

        # Authenticated revocation blocks merge even after cooling-off.
        revoked = rows + [_row("hq", "secondary", decision="REVOKE", signed_at=T0 + timedelta(hours=2))]
        ok_rev, msg_rev = verify_two_key_approval(
            revoked, repo_slug=REPO, pr_number=PR, pr_author_id="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=True, now_utc=T0 + timedelta(hours=48),
        )
        self.assertEqual((ok_rev, msg_rev), (False, "revoked_by:hq"))

        # Untrusted revocation is ignored (cannot DoS valid approvals).
        fake_revoke = rows + [_row("random_user", "secondary", decision="REVOKE", signed_at=T0 + timedelta(hours=2))]
        ok_fake, _ = verify_two_key_approval(
            fake_revoke, repo_slug=REPO, pr_number=PR, pr_author_id="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(hours=3),
        )
        self.assertTrue(ok_fake)

    def test_no_ci_cycle_and_no_early_green(self) -> None:
        # Current cyclic design if policy-gate waits for test while test needs gate-guard.
        cyclic = {"gate-guard": ["test"], "test": ["gate-guard"]}
        self.assertEqual(find_ci_dependency_cycles(cyclic), ["gate-guard", "test"])

        # Decoupled candidate DAG: test & gate-guard run independently; policy-gate depends on both.
        acyclic = {"test": [], "gate-guard": [], "policy-gate": ["test", "gate-guard"]}
        self.assertEqual(find_ci_dependency_cycles(acyclic), [])

        # Never report ready if any required check is missing, pending, or failed.
        self.assertEqual(
            evaluate_merge_readiness(
                required_checks=("test", "sov-qa/review"),
                check_conclusions={"test": "success"},
                direct_review_ok=True, policy_gate_ok=True,
            ),
            (False, "required_check_not_success:sov-qa/review:missing"),
        )
        self.assertEqual(
            evaluate_merge_readiness(
                required_checks=("test", "sov-qa/review"),
                check_conclusions={"test": "success", "sov-qa/review": "success"},
                direct_review_ok=False, policy_gate_ok=True,
            ),
            (False, "direct_review_not_green"),
        )
        self.assertEqual(
            evaluate_merge_readiness(
                required_checks=("test", "sov-qa/review"),
                check_conclusions={"test": "success", "sov-qa/review": "success"},
                direct_review_ok=True, policy_gate_ok=True,
            ),
            (True, "ready"),
        )


if __name__ == "__main__":
    unittest.main()
