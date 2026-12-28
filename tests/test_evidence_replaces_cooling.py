"""Tests for optional fast-path evidence, base-policy checkout producer, required mirror_root, and untrusted skip."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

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

    def list_check_runs(self, _o: str, _s: str, _sha: str) -> list[dict[str, Any]]:
        return []

    def list_pr_reviews(self, _o: str, _s: str, _n: int) -> list[dict[str, Any]]:
        return []


def _make_git_mirror(tmp: Path) -> tuple[Path, str, str, str, str, str, str]:
    """Create a real bare mirror with base policy scenario_commands, good PR, bad PR (planted fault), and PR 2."""
    work = tmp / "work"
    mirror = tmp / "sov-qa.git"
    work.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.email", "t@local.invalid"], check=True)

    pol_file = work / "sov_qa" / "approval_policy.json"
    pol_file.parent.mkdir(parents=True)
    pol_data = {
        "evidence_gate": {
            "required_checks": ["refusal_proof", "story_run", "planted_faults"],
            "scenario_commands": {
                "refusal_proof": [sys.executable, "-c", "import pathlib; assert pathlib.Path('app.txt').read_text().strip() == 'GOOD'"],
                "story_run": [sys.executable, "-c", "import pathlib; assert pathlib.Path('sov_qa/approval_gate.py').exists()"],
                "planted_faults": [sys.executable, "-c", "import pathlib; assert 'BROKEN' not in pathlib.Path('sov_qa/approval_gate.py').read_text()"],
            },
        },
    }
    pol_file.write_text(json.dumps(pol_data), encoding="utf-8")
    (work / "app.txt").write_text("GOOD\n", encoding="utf-8")
    gate_f = work / "sov_qa" / "approval_gate.py"
    gate_f.write_text("# base\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "."], check=True)
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "base"], check=True)
    base1 = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()

    # Good PR 1
    subprocess.run(["git", "-C", str(work), "checkout", "-q", "-b", "pr1"], check=True)
    gate_f.write_text("# change 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-am", "pr1"], check=True)
    head1 = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()

    # Bad PR (planted fault that base policy catches; also tries to weaken policy on PR head!)
    subprocess.run(["git", "-C", str(work), "checkout", "-q", "-b", "pr_bad", base1], check=True)
    gate_f.write_text("# BROKEN change\n", encoding="utf-8")
    pol_file.write_text(json.dumps({"evidence_gate": {"required_checks": ["x"], "scenario_commands": {"x": ["true"]}}}), encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-am", "pr_bad"], check=True)
    head_bad = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()

    # Second trust-root PR after merging pr1
    subprocess.run(["git", "-C", str(work), "checkout", "-q", "main"], check=True)
    subprocess.run(["git", "-C", str(work), "merge", "-q", "--no-ff", "pr1", "-m", "merge pr1"], check=True)
    base2 = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", str(work), "checkout", "-q", "-b", "pr2"], check=True)
    gate_f.write_text("# change 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-am", "pr2"], check=True)
    head2 = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()

    subprocess.run(["git", "clone", "-q", "--bare", str(work), str(mirror)], check=True)
    tree1, err1 = compute_service_merge_tree(mirror, base1, head1)
    assert not err1 and len(tree1) == 40, err1
    return tmp, base1, head1, head_bad, tree1, base2, head2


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
        res_abs = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_files=["sov_qa/approval_gate.py"],
            fetch_base_file=lambda _: "old", fetch_head_file=lambda _: "new",
            fetch_handoffs=lambda ref: list(self.approvals) if ref.startswith("two-key:") else [],
            expected_merge_tree=MERGE_TREE, now_utc=T0 + timedelta(seconds=10), policy=self.pol,
        )
        self.assertFalse(res_abs["ok"])
        self.assertIn("cooling_off_active:", str(res_abs["reason"]))
        self.assertIn("evidence_missing_fallback_24h", str(res_abs["reason"]))

        stale_ev = _evidence_row(ts=T0, completed_at=T0 - timedelta(days=10))
        res_stale = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
            protected_files=["sov_qa/approval_gate.py"],
            fetch_base_file=lambda _: "old", fetch_head_file=lambda _: "new",
            fetch_handoffs=lambda ref: list(self.approvals) if ref.startswith("two-key:") else [stale_ev],
            expected_merge_tree=MERGE_TREE, now_utc=T0 + timedelta(seconds=10), policy=self.pol,
        )
        self.assertFalse(res_stale["ok"])
        self.assertIn("evidence_stale_fallback_24h", str(res_stale["reason"]))

    def test_latest_authoritative_result_counts_and_conflicts_refuse(self) -> None:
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
            self.assertNotIn("cooling_off_active", msg, f"{label}: {msg}")
            self.assertIn(expected, msg, f"{label}: {msg}")

    def test_untrusted_senders_skipped_and_logged_never_block_valid_pr(self) -> None:
        valid_ev = _evidence_row(sender="sovworks-review", ts=T0)
        bogus_rows = [
            {"sender_id": bad, "recipient": "sovworks-review", "ref_id": f"test-evidence:{REPO}#{PR}", "created_at": (T0 + timedelta(seconds=5)).isoformat(), "body": "{garbage"}
            for bad in ("neon", "hq", "sovworks_architect", "helm")
        ]
        with self.assertLogs("sov_qa.two_key_gate", level="WARNING") as logs:
            ok, msg = verify_two_key_approval(
                self.approvals, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
                trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
                protected_blob_digest=self.digest, is_trust_root=True,
                now_utc=T0 + timedelta(seconds=10), cooling_off=timedelta(0),
                evidence_rows=[*bogus_rows, valid_ev], expected_merge_tree=MERGE_TREE,
                trusted_evidence_emitters=frozenset({"sovworks-review", "hq", "sovworks_architect"}),
            )
        self.assertTrue(ok, msg)
        self.assertGreaterEqual(len(logs.output), 4)

    def test_producer_checks_out_real_merge_tree_catches_fault_and_cli_forwards_mirror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mirror_root, base1, head1, head_bad, _tree1, base2, head2 = _make_git_mirror(Path(td))
            mirror = mirror_root / f"{SHORT}.git"
            patches = [{"filename": "sov_qa/approval_gate.py", "patch": "@@ -1 +1 @@\n-old\n+new\n"}]

            def make_pr(pr_num: int, base: str, head: str, content: str, run_id: str) -> tuple[dict[str, Any], _FakeAgile, _FakeGH, dict[str, Any]]:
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
                emitted = evidence_producer.emit_test_evidence(
                    agile, repo_slug=REPO, pr_number=pr_num, head_sha=head, base_sha=base,
                    mirror_dir=mirror, run_id=run_id, executed_by="lunduke-stack",
                )
                gh = _FakeGH({(base, "sov_qa/approval_gate.py"): "# base\n", (head, "sov_qa/approval_gate.py"): content}, pr_obj=pr_obj)
                return pr_obj, agile, gh, emitted

            # 1) Good PR passes through producer + review_direct front door
            pr1, agile1, gh1, em1 = make_pr(139, base1, head1, "# change 1\n", "real-run-1")
            self.assertEqual(em1["payload"]["result"], "pass")
            blk1, _ = review_direct._check_direct_tamper_gate(
                gh1, OWNER, SHORT, pr1, head1, patches, mirror_root, agile=agile1, trusted_origin_author="neon",
            )
            self.assertIsNone(blk1, blk1)

            # 2) Planted-fault PR (also trying to weaken PR policy) -> base policy catches it, emits 'fail', gate refuses!
            pr_bad, agile_bad, gh_bad, em_bad = make_pr(141, base1, head_bad, "# BROKEN change\n", "real-run-bad")
            self.assertEqual(em_bad["payload"]["result"], "fail")
            self.assertEqual(em_bad["payload"]["checks"]["planted_faults"], "fail")
            blk_bad, _ = review_direct._check_direct_tamper_gate(
                gh_bad, OWNER, SHORT, pr_bad, head_bad, patches, mirror_root, agile=agile_bad, trusted_origin_author="neon",
            )
            self.assertIsNotNone(blk_bad)
            self.assertEqual(blk_bad["reason"], "evidence_failed")

            # 3) Second trust-root PR right after PR 1 -> PASS (no deadlock)
            pr2, agile2, gh2, _em2 = make_pr(140, base2, head2, "# change 2\n", "real-run-2")
            blk2, _ = review_direct._check_direct_tamper_gate(
                gh2, OWNER, SHORT, pr2, head2, patches, mirror_root, agile=agile2, trusted_origin_author="neon",
            )
            self.assertIsNone(blk2, blk2)

            # 4) Calling reconcile_routine_pr without mirror_root= raises TypeError!
            target1 = routine_pr.RoutinePRTarget(repo=REPO, pr_number=139, required_ci_checks=("test",), origin_author="neon")
            with self.assertRaises(TypeError):
                routine_pr.reconcile_routine_pr(target1, enrolled={"owner": OWNER, "repos": [SHORT]}, gh_read=gh1, gh_merge=None)  # type: ignore[call-arg]

            # 5) Real CLI entrypoint routine_pr.main forwards --mirror-root end-to-end
            tok_file = Path(td) / "tok"
            tok_file.write_text("dummy\n", encoding="utf-8")
            tok_file.chmod(0o400)
            enrolled_obj = {"owner": OWNER, "direct_review_repos": [SHORT]}
            enrolled_file = Path(td) / "enrolled.json"
            enrolled_file.write_text(json.dumps(enrolled_obj), encoding="utf-8")
            assign_file = Path(td) / "assign.json"
            assign_file.write_text(json.dumps({"assignments": [{"repo": REPO, "pr_number": 139, "required_ci_checks": ["test"], "origin_author": "neon"}]}), encoding="utf-8")
            evt_file = Path(td) / "evt.json"
            evt_file.write_text(json.dumps({"event_id": "cli-evt-1", "repo": REPO, "pr_number": 139}), encoding="utf-8")
            with (
                mock.patch.object(routine_pr, "GitHubClient", return_value=gh1),
                mock.patch.object(routine_pr, "AgileClient", return_value=agile1),
                mock.patch.object(routine_pr, "default_review_runner", return_value=lambda *_a, **_kw: {"returncode": 0}),
                mock.patch.object(routine_pr, "load_direct_review_repos", return_value=enrolled_obj),
            ):
                rc_cli = routine_pr.main([
                    "--assignments-file", str(assign_file), "--event-file", str(evt_file),
                    "--github-token-file", str(tok_file), "--agile-token-file", str(tok_file),
                    "--enrolled-repos", str(enrolled_file), "--mirror-root", str(mirror_root),
                    "--state-dir", str(Path(td) / "st"), "--dry-run",
                ])
            # Passes protected gate cleanly (waits on missing CI in mock gh1, never mirror_missing!).
            self.assertEqual(rc_cli, 0)

    def test_producer_refuses_non_empty_checkout_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "existing.txt").write_text("x", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                evidence_producer._materialize_merge_tree(d, "0" * 40, d)
            self.assertIn("evidence_checkout_dir_not_empty", str(ctx.exception))

    def test_tampered_negative_or_missing_cooling_never_silent_zero(self) -> None:
        for bad_val in (None, -5, "0", True):
            bad_pol = {**self.pol, "two_key": {**self.pol["two_key"], "cooling_off_hours": bad_val}}
            res = evaluate_v3_policy_gate(
                repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
                trusted_origin_author="neon", head_sha=HEAD_SHA, base_sha=BASE_SHA,
                protected_files=["sov_qa/approval_gate.py"],
                fetch_base_file=lambda _: "old", fetch_head_file=lambda _: "new",
                fetch_handoffs=lambda ref: list(self.approvals) if ref.startswith("two-key:") else [],
                expected_merge_tree=MERGE_TREE, now_utc=T0 + timedelta(hours=1), policy=bad_pol,
            )
            self.assertFalse(res["ok"], f"bad_val={bad_val!r}")
            self.assertIn("cooling_off_active", str(res["reason"]), f"bad_val={bad_val!r}")
