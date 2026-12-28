"""Tests for replacing empty 24h trust-root cooling with trusted, merge-tree-bound evidence."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sov_qa import review_direct, routine_pr
from sov_qa.approval_gate import (
    _blob_digest_for_paths,
    compute_service_merge_tree,
    evaluate_v3_policy_gate,
    load_approval_policy,
)
from sov_qa.two_key_gate import TWO_KEY_SCHEMA, verify_two_key_approval

REPO = "sovereignworks/sov-qa"
OWNER = "sovereignworks"
SHORT = "sov-qa"
PR = 139
BASE_SHA = "1" * 40
HEAD_SHA = "2" * 40
MERGE_TREE = "3" * 40
OTHER_SHA = "9" * 40
REQ_CHECKS = {"refusal_proof": "pass", "story_run": "pass", "planted_faults": "pass"}
NOW_UTC = datetime.now(UTC)
T0 = NOW_UTC - timedelta(minutes=5)


def _approval_row(
    sender: str,
    role: str,
    *,
    digest: str,
    ts: datetime = T0,
    head: str = HEAD_SHA,
    base: str = BASE_SHA,
    pr: int = PR,
) -> dict[str, Any]:
    return {
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"two-key:{REPO}#{pr}",
        "created_at": ts.isoformat(),
        "body": json.dumps({
            "schema": TWO_KEY_SCHEMA,
            "decision": "APPROVE",
            "role": role,
            "repo": REPO,
            "pr_number": pr,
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
    run_id: str = "lunduke-run-001",
    result: str = "pass",
    checks: dict[str, str] | None = None,
    ts: datetime = T0,
    executed_by: str = "lunduke-stack",
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": "sov-qa.test-evidence/1",
        "repo": repo,
        "pr_number": pr,
        "head_sha": head,
        "base_sha": base,
        "tested_merge_tree": merge_tree,
        "checks": dict(REQ_CHECKS) if checks is None else checks,
        "completed_at": ts.isoformat(),
        "result": result,
        "executed_by": executed_by,
    }
    if run_id is not None:
        payload["run_id"] = run_id
    return {
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"test-evidence:{repo}#{pr}",
        "created_at": ts.isoformat(),
        "body": json.dumps(payload),
    }


def _revoke_evidence_row(sender: str = "sovworks-review", ts: datetime | None = None) -> dict[str, Any]:
    when = ts if ts is not None else (T0 + timedelta(seconds=10))
    return {
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"test-evidence:{REPO}#{PR}",
        "created_at": when.isoformat(),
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


class _FakeAgile:
    def __init__(self, rows_by_ref: dict[str, list[dict[str, Any]]]) -> None:
        self.rows_by_ref = rows_by_ref

    def rpc(self, op: str, **args: Any) -> Any:
        assert op == "list_handoffs"
        return list(self.rows_by_ref.get(str(args.get("ref_id") or ""), []))


class _FakeGH:
    def __init__(self, blobs: dict[tuple[str, str], str]) -> None:
        self.blobs = blobs
        self.checks: list[dict[str, Any]] = []

    def create_check_run(self, _o: str, _s: str, **kw: Any) -> dict[str, Any]:
        self.checks.append(kw)
        return kw

    def list_pr_file_patches(self, _o: str, _s: str, _n: int) -> list[dict[str, Any]]:
        return [{"filename": "sov_qa/approval_gate.py", "patch": "@@ -1 +1 @@\n-old\n+new\n"}]

    def get_file_text(self, _o: str, _s: str, ref: str, path: str) -> str | None:
        return self.blobs.get((ref, path))

    def get_file_content(self, _o: str, _s: str, path: str, ref: str) -> str | None:
        return self.blobs.get((ref, path))

    def get_merge_base_sha(self, _o: str, _s: str, base_sha: str, _head_sha: str) -> str:
        return base_sha


def _make_git_mirror(tmp: Path) -> tuple[Path, str, str, str, str, str]:
    """Create a real bare mirror with base commit and two sequential trust-root PR commits."""
    work = tmp / "work"
    mirror = tmp / "sov-qa.git"
    work.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.email", "t@local.invalid"], check=True)
    f = work / "sov_qa" / "approval_gate.py"
    f.parent.mkdir(parents=True)
    f.write_text("# base\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "."], check=True)
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "base"], check=True)
    base1 = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()

    subprocess.run(["git", "-C", str(work), "checkout", "-q", "-b", "pr1"], check=True)
    f.write_text("# change 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-am", "pr1"], check=True)
    head1 = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()

    # Second trust-root PR built after merging pr1 into main (proves no deadlock after first merge).
    subprocess.run(["git", "-C", str(work), "checkout", "-q", "main"], check=True)
    subprocess.run(["git", "-C", str(work), "merge", "-q", "--no-ff", "pr1", "-m", "merge pr1"], check=True)
    base2 = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", str(work), "checkout", "-q", "-b", "pr2"], check=True)
    f.write_text("# change 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-am", "pr2"], check=True)
    head2 = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()

    subprocess.run(["git", "clone", "-q", "--bare", str(work), str(mirror)], check=True)
    tree1, err1 = compute_service_merge_tree(mirror, base1, head1)
    assert not err1 and len(tree1) == 40, err1
    tree2, err2 = compute_service_merge_tree(mirror, base2, head2)
    assert not err2 and len(tree2) == 40, err2
    return tmp, base1, head1, tree1, base2, head2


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
        self.assertEqual(self.pol["evidence_gate"]["trusted_emitters"], ["sovworks-review"])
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

    def test_missing_required_checks_missing_run_id_and_reused_run_id_refused(self) -> None:
        cases = [
            ("arbitrary_x_pass", _evidence_row(checks={"x": "pass"}), "evidence_missing_required_checks"),
            ("missing_run_id", _evidence_row(run_id=""), "evidence_missing_run_id"),
            ("failed_result", _evidence_row(result="fail"), "evidence_failed"),
            ("failed_check", _evidence_row(checks={**REQ_CHECKS, "story_run": "fail"}), "evidence_failed"),
            ("stale", _evidence_row(ts=T0 - timedelta(days=10)), "evidence_stale"),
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

        # Same run_id bound to two different head SHAs -> refused.
        ev_head1 = _evidence_row(run_id="dup-run-42", head=HEAD_SHA)
        ev_head2 = _evidence_row(run_id="dup-run-42", head=OTHER_SHA, pr=140)
        ok_dup, msg_dup = verify_two_key_approval(
            self.approvals,
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_blob_digest=self.digest, is_trust_root=True,
            now_utc=T0 + timedelta(seconds=5),
            cooling_off=timedelta(0),
            evidence_rows=[ev_head1],
            prior_evidence_rows=[ev_head2],
            expected_merge_tree=MERGE_TREE,
        )
        self.assertFalse(ok_dup)
        self.assertIn("evidence_reused_run_id:dup-run-42", msg_dup)

    def test_signers_and_helm_and_author_cannot_emit_evidence(self) -> None:
        for bad_emitter in ("neon", "hq", "sovworks_architect", "helm"):
            ok, msg = verify_two_key_approval(
                self.approvals,
                repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
                trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
                protected_blob_digest=self.digest, is_trust_root=True,
                now_utc=T0 + timedelta(seconds=5),
                cooling_off=timedelta(0),
                evidence_rows=[_evidence_row(sender=bad_emitter)],
                expected_merge_tree=MERGE_TREE,
                # Even if a misconfigured policy listed a signer, code still excludes signers.
                trusted_evidence_emitters=frozenset({"sovworks-review", "hq", "sovworks_architect"}),
            )
            self.assertFalse(ok, bad_emitter)
            self.assertIn("evidence_untrusted_emitter", msg, f"{bad_emitter}: {msg}")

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

        rev_ev = _revoke_evidence_row("sovworks-review", ts=T0 + timedelta(seconds=10))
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

    def test_front_door_review_direct_and_routine_pr_no_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mirror_root, base1, head1, tree1, base2, head2 = _make_git_mirror(Path(td))
            mirror = mirror_root / f"{SHORT}.git"
            tree2, err2 = compute_service_merge_tree(mirror, base2, head2)
            self.assertEqual(err2, "")

            def make_case(pr_num: int, base: str, head: str, tree: str, content: str, run_id: str) -> tuple[dict[str, Any], _FakeAgile, _FakeGH]:
                digest = _blob_digest_for_paths(["sov_qa/approval_gate.py"], lambda _: content)
                pr_obj = {"number": pr_num, "base": {"sha": base}, "head": {"sha": head}, "user": {"login": "sovworks-builder[bot]"}}
                rows = {
                    f"two-key:{REPO}#{pr_num}": [
                        _approval_row("sovworks_architect", "primary", digest=digest, ts=T0, head=head, base=base, pr=pr_num),
                        _approval_row("hq", "secondary", digest=digest, ts=T0, head=head, base=base, pr=pr_num),
                    ],
                    f"test-evidence:{REPO}#{pr_num}": [
                        _evidence_row(sender="sovworks-review", pr=pr_num, head=head, base=base, merge_tree=tree, run_id=run_id, ts=T0),
                    ],
                }
                gh = _FakeGH({(base, "sov_qa/approval_gate.py"): "# prev\n", (head, "sov_qa/approval_gate.py"): content})
                return pr_obj, _FakeAgile(rows), gh

            patches = [{"filename": "sov_qa/approval_gate.py", "patch": "@@ -1 +1 @@\n-old\n+new\n"}]
            pr1, agile1, gh1 = make_case(139, base1, head1, tree1, "# change 1\n", "run-pr1")
            # 1) review_direct front door with two keys + evidence -> PASS
            blk1, _ = review_direct._check_direct_tamper_gate(
                gh1, OWNER, SHORT, pr1, head1, patches, mirror_root, agile=agile1, trusted_origin_author="neon",
            )
            self.assertIsNone(blk1, blk1)
            self.assertEqual(gh1.checks[-1]["conclusion"], "success")

            # 2) review_direct front door WITHOUT evidence -> REFUSED
            agile1_no_ev = _FakeAgile({f"two-key:{REPO}#139": agile1.rows_by_ref[f"two-key:{REPO}#139"]})
            blk1_no, _ = review_direct._check_direct_tamper_gate(
                gh1, OWNER, SHORT, pr1, head1, patches, mirror_root, agile=agile1_no_ev, trusted_origin_author="neon",
            )
            self.assertIsNotNone(blk1_no)
            self.assertIn("evidence_missing", str(blk1_no["reason"]))

            # 3) Second trust-root change right after the first -> PASS (NO DEADLOCK!)
            pr2, agile2, gh2 = make_case(140, base2, head2, tree2, "# change 2\n", "run-pr2")
            blk2, _ = review_direct._check_direct_tamper_gate(
                gh2, OWNER, SHORT, pr2, head2, patches, mirror_root, agile=agile2, trusted_origin_author="neon",
            )
            self.assertIsNone(blk2, blk2)

            # 4) routine_pr front door WITH mirror_root -> PASS
            target1 = routine_pr.RoutinePRTarget(repo=REPO, pr_number=139, required_ci_checks=("test",), origin_author="neon")
            _p, _a, r_hold_ok = routine_pr._check_protected_gate(
                gh1, OWNER, SHORT, target1, pr1, REPO, head1, False, agile=agile1, mirror_root=mirror_root,
            )
            self.assertIsNone(r_hold_ok, r_hold_ok)

            # 5) routine_pr front door WITHOUT mirror_root -> falls back loudly to 24h (never deadlocks)
            _p2, _a2, r_hold_fb = routine_pr._check_protected_gate(
                gh1, OWNER, SHORT, target1, pr1, REPO, head1, False, agile=agile1, mirror_root=None,
            )
            self.assertIsNotNone(r_hold_fb)
            self.assertIn("merge_tree_fallback_24h:mirror_missing", str(r_hold_fb["reason"]))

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
