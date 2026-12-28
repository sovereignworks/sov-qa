"""Tests for replacing empty 24h trust-root cooling with trusted, merge-tree-bound evidence."""

from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime, timedelta
from typing import Any

from sov_qa.approval_gate import (
    _blob_digest_for_paths,
    evaluate_v3_policy_gate,
    load_approval_policy,
)
from sov_qa.two_key_gate import TWO_KEY_SCHEMA, verify_two_key_approval

REPO = "sovereignworks/sov-qa"
PR = 139
BASE_SHA = "1" * 40
HEAD_SHA = "2" * 40
MERGE_TREE = "3" * 40
OTHER_SHA = "9" * 40
T0 = datetime(2026, 12, 28, 15, 0, tzinfo=UTC)


def _approval_row(sender: str, role: str, *, digest: str, ts: datetime = T0, head: str = HEAD_SHA, base: str = BASE_SHA) -> dict[str, Any]:
    return {
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"two-key:{REPO}#{PR}",
        "created_at": ts.isoformat(),
        "body": json.dumps({
            "schema": TWO_KEY_SCHEMA,
            "decision": "APPROVE",
            "role": role,
            "repo": REPO,
            "pr_number": PR,
            "head_sha": head,
            "base_sha": base,
            "protected_blob_digest": digest,
            "signed_at": ts.isoformat(),
            "reason": "verified",
        }),
    }


def _evidence_row(
    *,
    sender: str = "sovworks-review",
    repo: str = REPO,
    pr: int = PR,
    head: str = HEAD_SHA,
    base: str = BASE_SHA,
    merge_tree: str = MERGE_TREE,
    result: str = "pass",
    checks: dict[str, str] | None = None,
    ts: datetime = T0,
    executed_by: str = "lunduke-stack",
) -> dict[str, Any]:
    return {
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"test-evidence:{repo}#{pr}",
        "created_at": ts.isoformat(),
        "body": json.dumps({
            "schema": "sov-qa.test-evidence/1",
            "repo": repo,
            "pr_number": pr,
            "head_sha": head,
            "base_sha": base,
            "tested_merge_tree": merge_tree,
            "checks": checks if checks is not None else {"ci": "pass", "test_stack": "pass"},
            "completed_at": ts.isoformat(),
            "result": result,
            "executed_by": executed_by,
        }),
    }


def _revoke_evidence_row(sender: str = "hq", ts: datetime = T0 + timedelta(seconds=10)) -> dict[str, Any]:
    return {
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"test-evidence:{REPO}#{PR}",
        "created_at": ts.isoformat(),
        "body": json.dumps({
            "schema": "sov-qa.test-evidence/1",
            "decision": "REVOKE",
            "repo": REPO,
            "pr_number": PR,
            "head_sha": HEAD_SHA,
            "base_sha": BASE_SHA,
            "tested_merge_tree": MERGE_TREE,
            "reason": "post-run defect found",
        }),
    }


class EvidenceReplacesCoolingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pol = load_approval_policy()
        self.digest = _blob_digest_for_paths(["sov_qa/approval_gate.py"], lambda _: "new")
        self.approvals = [
            _approval_row("sovworks_architect", "primary", digest=self.digest, ts=T0),
            _approval_row("hq", "secondary", digest=self.digest, ts=T0),
        ]

    def test_zero_cooling_without_evidence_refused(self) -> None:
        self.assertEqual(self.pol["two_key"]["cooling_off_hours"], 0)
        res = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_files=["sov_qa/approval_gate.py"],
            fetch_base_file=lambda _: "old", fetch_head_file=lambda _: "new",
            fetch_handoffs=lambda ref: list(self.approvals) if ref.startswith("two-key:") else [],
            expected_merge_tree=MERGE_TREE,
            now_utc=T0 + timedelta(seconds=1),
            policy=self.pol,
        )
        self.assertFalse(res["ok"])
        self.assertIn("evidence_missing", str(res["reason"]))

    def test_evidence_for_wrong_head_base_or_tree_refused(self) -> None:
        for field, bad_ev in (
            ("head_sha", _evidence_row(head=OTHER_SHA)),
            ("base_sha", _evidence_row(base=OTHER_SHA)),
            ("tested_merge_tree", _evidence_row(merge_tree=OTHER_SHA)),
        ):
            ok, msg = verify_two_key_approval(
                self.approvals,
                repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
                trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
                protected_blob_digest=self.digest, is_trust_root=True,
                now_utc=T0 + timedelta(seconds=5),
                cooling_off=timedelta(0),
                evidence_rows=[bad_ev],
                expected_merge_tree=MERGE_TREE,
            )
            self.assertFalse(ok, field)
            self.assertIn("evidence_binding_mismatch", msg, f"{field}: {msg}")

    def test_failed_stale_and_untrusted_evidence_refused(self) -> None:
        cases = [
            ("failed_result", _evidence_row(result="fail"), "evidence_failed"),
            ("failed_check", _evidence_row(checks={"ci": "pass", "test_stack": "fail"}), "evidence_failed"),
            ("stale", _evidence_row(ts=T0 - timedelta(days=10)), "evidence_stale"),
            ("author_emitter", _evidence_row(sender="neon"), "evidence_untrusted_emitter"),
        ]
        for label, bad_ev, expected in cases:
            ok, msg = verify_two_key_approval(
                self.approvals,
                repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
                trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
                protected_blob_digest=self.digest, is_trust_root=True,
                now_utc=T0 + timedelta(seconds=5),
                cooling_off=timedelta(0),
                evidence_rows=[bad_ev],
                expected_merge_tree=MERGE_TREE,
            )
            self.assertFalse(ok, label)
            self.assertIn(expected, msg, f"{label}: {msg}")

    def test_complete_trusted_evidence_passes_immediately_and_revoke_blocks(self) -> None:
        ev = _evidence_row(ts=T0 + timedelta(seconds=1))
        res_ok = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_files=["sov_qa/approval_gate.py"],
            fetch_base_file=lambda _: "old", fetch_head_file=lambda _: "new",
            fetch_handoffs=lambda ref: list(self.approvals) if ref.startswith("two-key:") else [ev],
            expected_merge_tree=MERGE_TREE,
            now_utc=T0 + timedelta(seconds=2),
            policy=self.pol,
        )
        self.assertTrue(res_ok["ok"], res_ok)
        self.assertIn("sovworks_architect+hq", str(res_ok["reason"]))

        # Revoke of evidence after pass -> refused.
        rev_ev = _revoke_evidence_row("hq", ts=T0 + timedelta(seconds=10))
        res_rev = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_files=["sov_qa/approval_gate.py"],
            fetch_base_file=lambda _: "old", fetch_head_file=lambda _: "new",
            fetch_handoffs=lambda ref: list(self.approvals) if ref.startswith("two-key:") else [ev, rev_ev],
            expected_merge_tree=MERGE_TREE,
            now_utc=T0 + timedelta(seconds=20),
            policy=self.pol,
        )
        self.assertFalse(res_rev["ok"])
        self.assertIn("evidence_revoked", str(res_rev["reason"]))

        # Revoke of two-key approval after pass -> refused.
        rev_key = {
            "sender_id": "hq", "recipient": "sovworks-review",
            "ref_id": f"two-key:{REPO}#{PR}",
            "created_at": (T0 + timedelta(seconds=15)).isoformat(),
            "body": json.dumps({
                "schema": TWO_KEY_SCHEMA, "decision": "REVOKE", "role": "secondary",
                "repo": REPO, "pr_number": PR, "head_sha": HEAD_SHA, "base_sha": BASE_SHA,
                "protected_blob_digest": self.digest, "signed_at": (T0 + timedelta(seconds=15)).isoformat(),
                "reason": "hold",
            }),
        }
        res_krev = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_files=["sov_qa/approval_gate.py"],
            fetch_base_file=lambda _: "old", fetch_head_file=lambda _: "new",
            fetch_handoffs=lambda ref: [*self.approvals, rev_key] if ref.startswith("two-key:") else [ev],
            expected_merge_tree=MERGE_TREE,
            now_utc=T0 + timedelta(seconds=20),
            policy=self.pol,
        )
        self.assertFalse(res_krev["ok"])
        self.assertIn("missing_distinct_pair", str(res_krev["reason"]))

    def test_tampered_negative_or_missing_cooling_never_silent_zero(self) -> None:
        for bad_val in (None, -5, "0", True):
            bad_pol = {**self.pol, "two_key": {**self.pol["two_key"], "cooling_off_hours": bad_val}}
            res = evaluate_v3_policy_gate(
                repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
                trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
                protected_files=["sov_qa/approval_gate.py"],
                fetch_base_file=lambda _: "old", fetch_head_file=lambda _: "new",
                fetch_handoffs=lambda ref: list(self.approvals) if ref.startswith("two-key:") else [],
                expected_merge_tree=MERGE_TREE,
                now_utc=T0 + timedelta(hours=1),
                policy=bad_pol,
            )
            self.assertFalse(res["ok"], f"bad_val={bad_val!r}")
            self.assertIn("cooling_off_active", str(res["reason"]), f"bad_val={bad_val!r}")
