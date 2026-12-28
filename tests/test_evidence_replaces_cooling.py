"""Tests for optional fast-path evidence, latest-result precedence, missing-mirror holds, and producer."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sov_qa import evidence_producer, review_direct, routine_pr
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
    completed_at: datetime | None = None,
    executed_by: str = "lunduke-stack",
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": "sov-qa.test-evidence/1",
        "run_id": run_id,
        "repo": repo,
        "pr_number": pr,
        "head_sha": head,
        "base_sha": base,
        "tested_merge_tree": merge_tree,
        "checks": dict(REQ_CHECKS) if checks is None else checks,
        "completed_at": (completed_at or ts).isoformat(),
        "result": result,
        "executed_by": executed_by,
    }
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
        if op == "post_handoff":
            ref = str(args.get("ref_id") or "")
            row = {
                "sender_id": "sovworks-review",
                "recipient": args.get("recipient"),
                "ref_id": ref,
                "created_at": datetime.now(UTC).isoformat(),
                "body": args.get("body"),
            }
            self.rows_by_ref.setdefault(ref, []).append(row)
            return row
        assert op == "list_handoffs"
        return list(self.rows_by_ref.get(str(args.get("ref_id") or ""), []))


class _FakeGH:
    def __init__(self, blobs: dict[tuple[str, str], str], pr_obj: dict[str, Any] | None = None) -> None:
        self.blobs = blobs
        self.pr_obj = pr_obj
        self.checks: list[dict[str, Any]] = []

    def get_pr(self, _o: str, _s: str, _n: int) -> dict[str, Any]:
        assert self.pr_obj is not None
        return self.pr_obj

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

    def test_absent_and_stale_completed_at_fall_back_to_24h(self) -> None:
        self.assertEqual(self.pol["two_key"]["cooling_off_hours"], 0)
        self.assertEqual(self.pol["evidence_gate"]["trusted_emitters"], ["sovworks-review"])
        # Absent evidence -> 24h fallback from later signature.
        res_abs = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_files=["sov_qa/approval_gate.py"],
            fetch_base_file=lambda _: "old", fetch_head_file=lambda _: "new",
            fetch_handoffs=lambda ref: list(self.approvals) if ref.startswith("two-key:") else [],
            expected_merge_tree=MERGE_TREE,
            now_utc=T0 + timedelta(seconds=10),
            policy=self.pol,
        )
        self.assertFalse(res_abs["ok"])
        self.assertIn("cooling_off_active:", str(res_abs["reason"]))
        self.assertIn("evidence_missing_fallback_24h", str(res_abs["reason"]))

        # Fresh row arrival (created_at=T0), stale completed_at (10 days old) -> 24h fallback.
        stale_ev = _evidence_row(ts=T0, completed_at=T0 - timedelta(days=10))
        res_stale = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_files=["sov_qa/approval_gate.py"],
            fetch_base_file=lambda _: "old", fetch_head_file=lambda _: "new",
            fetch_handoffs=lambda ref: list(self.approvals) if ref.startswith("two-key:") else [stale_ev],
            expected_merge_tree=MERGE_TREE,
            now_utc=T0 + timedelta(seconds=10),
            policy=self.pol,
        )
        self.assertFalse(res_stale["ok"])
        self.assertIn("cooling_off_active:", str(res_stale["reason"]))
        self.assertIn("evidence_stale_fallback_24h", str(res_stale["reason"]))

    def test_latest_authoritative_result_counts_and_conflicts_refuse(self) -> None:
        # Older pass + newer fail -> REFUSED (never masked by older pass).
        ev_pass = _evidence_row(run_id="r1", result="pass", ts=T0)
        ev_fail = _evidence_row(run_id="r2", result="fail", ts=T0 + timedelta(seconds=5))
        ok_f, msg_f = verify_two_key_approval(
            self.approvals, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_blob_digest=self.digest, is_trust_root=True,
            now_utc=T0 + timedelta(seconds=10), cooling_off=timedelta(0),
            evidence_rows=[ev_pass, ev_fail], expected_merge_tree=MERGE_TREE,
        )
        self.assertFalse(ok_f)
        self.assertEqual(msg_f, "evidence_failed")

        # Older pass + newer REVOKE -> REFUSED.
        ok_r, msg_r = verify_two_key_approval(
            self.approvals, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_blob_digest=self.digest, is_trust_root=True,
            now_utc=T0 + timedelta(seconds=20), cooling_off=timedelta(0),
            evidence_rows=[ev_pass, _revoke_evidence_row(ts=T0 + timedelta(seconds=10))],
            expected_merge_tree=MERGE_TREE,
        )
        self.assertFalse(ok_r)
        self.assertEqual(msg_r, "evidence_revoked")

        # Same timestamp pass + fail -> REFUSED as conflicting.
        ev_fail_tie = _evidence_row(run_id="r3", result="fail", ts=T0)
        ok_c, msg_c = verify_two_key_approval(
            self.approvals, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_blob_digest=self.digest, is_trust_root=True,
            now_utc=T0 + timedelta(seconds=10), cooling_off=timedelta(0),
            evidence_rows=[ev_pass, ev_fail_tie], expected_merge_tree=MERGE_TREE,
        )
        self.assertFalse(ok_c)
        self.assertEqual(msg_c, "evidence_conflicting")

    def test_missing_mirror_never_hides_failed_revoked_invalid_or_unreadable(self) -> None:
        cases: list[tuple[str, Any, str]] = [
            ("failed", [_evidence_row(result="fail")], "evidence_failed"),
            ("revoked", [_revoke_evidence_row()], "evidence_revoked"),
            ("invalid_json", [{"sender_id": "sovworks-review", "recipient": "sovworks-review", "ref_id": f"test-evidence:{REPO}#{PR}", "created_at": T0.isoformat(), "body": "{bad"}], "evidence_invalid:"),
            ("unreadable", None, "evidence_unreadable"),
            ("arbitrary_x_pass", [_evidence_row(checks={"x": "pass"})], "evidence_missing_required_checks"),
            ("missing_run_id", [_evidence_row(run_id="")], "evidence_missing_run_id"),
        ]
        for label, rows, expected in cases:
            ok, msg = verify_two_key_approval(
                self.approvals, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
                trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
                protected_blob_digest=self.digest, is_trust_root=True,
                now_utc=T0 + timedelta(seconds=10), cooling_off=timedelta(0),
                evidence_rows=rows, expected_merge_tree="",
                merge_tree_unavailable_reason="mirror_missing",
            )
            self.assertFalse(ok, label)
            self.assertNotIn("cooling_off_active", msg, f"{label}: must hold, not fall back: {msg}")
            self.assertIn(expected, msg, f"{label}: {msg}")

    def test_reused_run_id_and_signer_emitters_refused(self) -> None:
        # Same run_id bound to two different head SHAs within PR rows -> refused.
        ev1 = _evidence_row(run_id="dup-42", head=HEAD_SHA, ts=T0)
        ev2 = _evidence_row(run_id="dup-42", head=OTHER_SHA, ts=T0 - timedelta(seconds=5))
        ok_d, msg_d = verify_two_key_approval(
            self.approvals, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_blob_digest=self.digest, is_trust_root=True,
            now_utc=T0 + timedelta(seconds=10), cooling_off=timedelta(0),
            evidence_rows=[ev1, ev2], expected_merge_tree=MERGE_TREE,
        )
        self.assertFalse(ok_d)
        self.assertIn("evidence_reused_run_id:dup-42", msg_d)

        # Signers, helm, and author cannot emit evidence (even if policy listed a signer).
        for bad in ("neon", "hq", "sovworks_architect", "helm"):
            ok_e, msg_e = verify_two_key_approval(
                self.approvals, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
                trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
                protected_blob_digest=self.digest, is_trust_root=True,
                now_utc=T0 + timedelta(seconds=10), cooling_off=timedelta(0),
                evidence_rows=[_evidence_row(sender=bad)], expected_merge_tree=MERGE_TREE,
                trusted_evidence_emitters=frozenset({"sovworks-review", "hq", "sovworks_architect"}),
            )
            self.assertFalse(ok_e, bad)
            self.assertIn("evidence_untrusted_emitter", msg_e)

    def test_entry_functions_and_producer_end_to_end_no_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mirror_root, base1, head1, _tree1, base2, head2 = _make_git_mirror(Path(td))
            mirror = mirror_root / f"{SHORT}.git"
            patches = [{"filename": "sov_qa/approval_gate.py", "patch": "@@ -1 +1 @@\n-old\n+new\n"}]
            pass_cmd = [sys.executable, "-c", "print('ok')"]
            cmds = {"refusal_proof": pass_cmd, "story_run": pass_cmd, "planted_faults": pass_cmd}

            def setup_pr(pr_num: int, base: str, head: str, content: str, run_id: str) -> tuple[dict[str, Any], _FakeAgile, _FakeGH]:
                digest = _blob_digest_for_paths(["sov_qa/approval_gate.py"], lambda _: content)
                pr_obj = {
                    "number": pr_num, "state": "open", "draft": False,
                    "mergeable": True, "mergeable_state": "clean",
                    "base": {"ref": "main", "sha": base},
                    "head": {"sha": head, "repo": {"full_name": REPO}},
                    "user": {"login": "sovworks-builder[bot]"},
                }
                agile = _FakeAgile({
                    f"two-key:{REPO}#{pr_num}": [
                        _approval_row("sovworks_architect", "primary", digest=digest, ts=T0, head=head, base=base, pr=pr_num),
                        _approval_row("hq", "secondary", digest=digest, ts=T0, head=head, base=base, pr=pr_num),
                    ],
                })
                evidence_producer.emit_test_evidence(
                    agile, repo_slug=REPO, pr_number=pr_num, head_sha=head, base_sha=base,
                    mirror_dir=mirror, run_id=run_id, executed_by="lunduke-stack",
                    commands=cmds, cwd=Path(td), policy=self.pol,
                )
                gh = _FakeGH({(base, "sov_qa/approval_gate.py"): "# prev\n", (head, "sov_qa/approval_gate.py"): content}, pr_obj=pr_obj)
                return pr_obj, agile, gh

            pr1, agile1, gh1 = setup_pr(139, base1, head1, "# change 1\n", "prod-run-1")
            # 1) review_direct front door with producer-emitted evidence -> PASS
            blk1, _ = review_direct._check_direct_tamper_gate(
                gh1, OWNER, SHORT, pr1, head1, patches, mirror_root, agile=agile1, trusted_origin_author="neon",
            )
            self.assertIsNone(blk1, blk1)
            self.assertEqual(gh1.checks[-1]["conclusion"], "success")

            # 2) Second trust-root PR right after PR 1 -> PASS (no deadlock)
            pr2, agile2, gh2 = setup_pr(140, base2, head2, "# change 2\n", "prod-run-2")
            blk2, _ = review_direct._check_direct_tamper_gate(
                gh2, OWNER, SHORT, pr2, head2, patches, mirror_root, agile=agile2, trusted_origin_author="neon",
            )
            self.assertIsNone(blk2, blk2)

            # 3) routine_pr entry function _pre_merge_refresh_checks WITH mirror_root -> PASS
            target1 = routine_pr.RoutinePRTarget(repo=REPO, pr_number=139, required_ci_checks=("test",), origin_author="neon")
            _lp, meta_ok, blk_r = routine_pr._pre_merge_refresh_checks(
                gh1, OWNER, SHORT, target1, REPO, head1, {}, None, agile=agile1, mirror_root=mirror_root,
            )
            self.assertIsNone(blk_r, blk_r)
            self.assertIn("sovworks_architect+hq", str(meta_ok.get("human_approved_by")))

            # 4) routine_pr entry function WITHOUT mirror_root + absent evidence -> 24h fallback
            agile_no_ev = _FakeAgile({f"two-key:{REPO}#139": agile1.rows_by_ref[f"two-key:{REPO}#139"]})
            _lp2, _m2, blk_fb = routine_pr._pre_merge_refresh_checks(
                gh1, OWNER, SHORT, target1, REPO, head1, {}, None, agile=agile_no_ev, mirror_root=None,
            )
            self.assertIsNotNone(blk_fb)
            self.assertIn("cooling_off_active:", str(blk_fb["reason"]))
            self.assertIn("merge_tree_fallback_24h:mirror_missing", str(blk_fb["reason"]))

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
