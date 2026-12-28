"""Unit tests for v3 approval wiring across routine_pr and review_direct."""
from __future__ import annotations

import datetime
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from sov_qa.approval_gate import POLICY_CHECK_NAME, _blob_digest_for_paths
from sov_qa.review_direct import REVIEW_CHECK_NAME, _check_direct_tamper_gate
from sov_qa.routine_pr import (
    RoutinePRTarget,
    _build_required_check_map,
    _check_protected_gate,
    _pre_merge_refresh_checks,
    default_review_runner,
    dispatch_routine_pr_event,
)

BASE_SHA = "1" * 40
CMP_BASE_SHA = "2" * 40
HEAD_SHA = "3" * 40
REPO = "sovereignworks/sov-qa"
ENROLLED = {"owner": "sovereignworks", "direct_review_repos": ["sov-qa"]}

TACH_BASE = (
    'source_roots = ["."]\n'
    '[[modules]]\npath = "sov_qa.a"\ndepends_on = []\n'
)
TACH_LIVE_MAIN = (
    TACH_BASE
    + '[[modules]]\npath = "sov_qa.main_extra"\ndepends_on = []\n'
)
TACH_HEAD_ADD = (
    TACH_BASE
    + '[[modules]]\npath = "sov_qa.b"\ndepends_on = []\n'
)


def _two_key_rows(
    *,
    base_sha: str = BASE_SHA,
    head_sha: str = HEAD_SHA,
    digest: str,
    hours_ago: float = 25.0,
    revoked: bool = False,
) -> list[dict[str, Any]]:
    ts = (datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=hours_ago)).isoformat()
    rows: list[dict[str, Any]] = []
    for hid, sender, role in (("p1", "sovworks_architect", "primary"), ("s1", "hq", "secondary")):
        body = json.dumps({
            "schema": "sov-qa.two-key-approval/1",
            "decision": "APPROVE",
            "role": role,
            "repo": REPO,
            "pr_number": 119,
            "head_sha": head_sha,
            "base_sha": base_sha,
            "protected_blob_digest": digest,
            "signed_at": ts,
            "reason": "verified",
        })
        rows.append({
            "id": hid,
            "sender_id": sender,
            "recipient": "sovworks-review",
            "ref_id": f"two-key:{REPO}#119",
            "topic": f"two-key {role}",
            "body": body,
            "created_at": ts,
            "updated_at": ts,
        })
    if revoked:
        rts = (datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=5)).isoformat()
        rows.append({
            "id": "r1",
            "sender_id": "hq",
            "recipient": "sovworks-review",
            "ref_id": f"two-key:{REPO}#119",
            "topic": "two-key REVOKE",
            "body": json.dumps({
                "schema": "sov-qa.two-key-approval/1",
                "decision": "REVOKE",
                "role": "secondary",
                "repo": REPO,
                "pr_number": 119,
                "head_sha": head_sha,
                "base_sha": base_sha,
                "protected_blob_digest": digest,
                "signed_at": rts,
                "reason": "revoked",
            }),
            "created_at": rts,
            "updated_at": rts,
        })
    return rows


class _FakeAgile:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows

    def rpc(self, method: str, **kwargs: Any) -> list[dict[str, Any]]:
        assert method == "list_handoffs"
        return [r for r in self.rows if r.get("ref_id") == kwargs.get("ref_id")]


class _FakeGH:
    def __init__(
        self,
        *,
        patches: list[dict[str, Any]],
        blobs: dict[tuple[str, str], str | None],
        merge_base: str = BASE_SHA,
        checks: list[dict[str, Any]] | None = None,
    ) -> None:
        self.patches = patches
        self.blobs = blobs
        self.merge_base = merge_base
        self.checks = list(checks or [])
        self.created_checks: list[dict[str, Any]] = []

    def get_pr(self, owner: str, repo: str, pr_number: int) -> dict[str, Any]:
        return {
            "number": pr_number,
            "state": "open",
            "draft": False,
            "merged": False,
            "mergeable": True,
            "mergeable_state": "clean",
            "labels": [],
            "head": {"sha": HEAD_SHA, "ref": "feat/v3"},
            "base": {"sha": BASE_SHA, "ref": "main"},
            "user": {"login": "sovworks-builder[bot]"},
        }

    def list_pr_file_patches(self, owner: str, repo: str, pr_number: int) -> list[dict[str, Any]]:
        return list(self.patches)

    def get_file_content(self, owner: str, repo: str, path: str, *, ref: str) -> str | None:
        return self.blobs.get((ref, path))

    def get_merge_base_sha(self, owner: str, repo: str, base: str, head: str) -> str:
        return self.merge_base

    def list_check_runs(self, owner: str, repo: str, head_sha: str) -> list[dict[str, Any]]:
        return list(self.checks)

    def create_check_run(self, owner: str, repo: str, **kw: Any) -> dict[str, Any]:
        self.created_checks.append(dict(kw))
        return {"id": len(self.created_checks), **kw}


class TestV3WiringAndGates(unittest.TestCase):
    def test_default_review_runner_forwards_agile_paths_and_origin_author(self) -> None:
        captured: list[list[str]] = []

        class _Proc:
            returncode = 0
            stdout = '{"ok": true, "approved": true}'
            stderr = ""

        def fake_run(cmd: list[str], **kw: Any) -> _Proc:
            captured.append(list(cmd))
            return _Proc()

        runner = default_review_runner(
            review_bin="/usr/local/sbin/sov-qa-review-pr",
            github_token_file="/etc/sovworks/github_token_review",
            agent_token_file="/etc/sovworks/agent_token_review",
            agile_url="http://127.0.0.1:18780",
            agile_token_file="/etc/sovworks/agile_token_review",
        )
        with mock.patch("sov_qa.routine_pr.subprocess.run", side_effect=fake_run):
            runner(REPO, 119, "google", task_key=f"{REPO}#119", expected_head_sha=HEAD_SHA, origin_author="neon")
        argv = captured[0]
        self.assertIn("--agile-url", argv)
        self.assertEqual(argv[argv.index("--agile-url") + 1], "http://127.0.0.1:18780")
        self.assertIn("--agile-token-file", argv)
        self.assertEqual(argv[argv.index("--agile-token-file") + 1], "/etc/sovworks/agile_token_review")
        self.assertIn("--origin-author", argv)
        self.assertEqual(argv[argv.index("--origin-author") + 1], "neon")

        plain_runner = default_review_runner()
        with mock.patch("sov_qa.routine_pr.subprocess.run", side_effect=fake_run):
            plain_runner(REPO, 119, "google", task_key=f"{REPO}#119", expected_head_sha=HEAD_SHA)
        self.assertNotIn("--agile-token-file", captured[1])
        self.assertNotIn("--origin-author", captured[1])

    def test_review_direct_and_routine_pr_gates_for_valid_missing_revoked_cooling(self) -> None:
        rel = "sov_qa/approval_policy.json"
        patches = [{"filename": rel, "status": "modified", "patch": "@@ -1 +1 @@"}]
        base_blob = '{"schema_version": 3}\n'
        head_blob = '{"schema_version": 3, "note": "x"}\n'
        blobs = {(BASE_SHA, rel): base_blob, (HEAD_SHA, rel): head_blob}
        digest = _blob_digest_for_paths([rel], lambda p: blobs[(HEAD_SHA, p)])
        target = RoutinePRTarget(repo=REPO, pr_number=119, required_ci_checks=("test",), origin_author="neon")
        from unittest.mock import patch as _patch

        from sov_qa.approval_gate import load_approval_policy as _load_pol
        base_pol = _load_pol()
        cool_pol = {**base_pol, "two_key": {**base_pol["two_key"], "cooling_off_hours": 24}}

        cases = (
            ("valid", _two_key_rows(digest=digest, hours_ago=25.0), True, "success"),
            ("missing", [], False, "failure"),
            ("revoked", _two_key_rows(digest=digest, hours_ago=25.0, revoked=True), False, "failure"),
            ("cooling", _two_key_rows(digest=digest, hours_ago=1.0), False, "failure"),
        )
        for name, rows, want_ok, want_conclusion in cases:
            with self.subTest(case=name), _patch("sov_qa.approval_gate.load_approval_policy", return_value=cool_pol):
                gh = _FakeGH(patches=patches, blobs=blobs)
                agile: Any = _FakeAgile(rows)
                pr = gh.get_pr("sovereignworks", "sov-qa", 119)
                blocked, _ = _check_direct_tamper_gate(
                    gh, "sovereignworks", "sov-qa", pr, HEAD_SHA, patches, None,  # type: ignore[arg-type]
                    agile=agile, trusted_origin_author="neon",
                )
                self.assertEqual(blocked is None, want_ok)
                self.assertEqual(gh.created_checks[-1]["name"], POLICY_CHECK_NAME)
                self.assertEqual(gh.created_checks[-1]["conclusion"], want_conclusion)
                if name == "cooling":
                    assert blocked is not None
                    self.assertTrue(str(blocked["reason"]).startswith("cooling_off_active:"))

                prot, approver, hold = _check_protected_gate(
                    gh, "sovereignworks", "sov-qa", target, pr, REPO, HEAD_SHA, False, agile=agile,  # type: ignore[arg-type]
                )
                self.assertEqual(prot, [rel])
                self.assertEqual(hold is None, want_ok)
                req_map = _build_required_check_map(target, ("test",), prot, approver, agile)
                if want_ok:
                    self.assertIn(POLICY_CHECK_NAME, req_map)
                    self.assertIn(REVIEW_CHECK_NAME, req_map)
                else:
                    assert hold is not None
                    self.assertIn(hold["policy_class"], ("B", "C"))

                _, _, pre_blk = _pre_merge_refresh_checks(
                    gh, "sovereignworks", "sov-qa", target, REPO, HEAD_SHA, {}, None, agile=agile,  # type: ignore[arg-type]
                )
                self.assertEqual(pre_blk is None, want_ok)

    def test_compare_base_aligned_to_merge_base_for_routine_and_direct(self) -> None:
        patches = [{"filename": "tach.toml", "status": "modified", "patch": "@@ -1 +1 @@"}]
        blobs = {
            (CMP_BASE_SHA, "tach.toml"): TACH_BASE,
            (BASE_SHA, "tach.toml"): TACH_LIVE_MAIN,
            (HEAD_SHA, "tach.toml"): TACH_HEAD_ADD,
        }
        gh = _FakeGH(patches=patches, blobs=blobs, merge_base=CMP_BASE_SHA)
        agile: Any = _FakeAgile([])
        pr = gh.get_pr("sovereignworks", "sov-qa", 119)
        target = RoutinePRTarget(repo=REPO, pr_number=119, required_ci_checks=("test",), origin_author="neon")

        prot, approver, hold = _check_protected_gate(
            gh, "sovereignworks", "sov-qa", target, pr, REPO, HEAD_SHA, False, agile=agile,  # type: ignore[arg-type]
        )
        self.assertIsNone(hold)
        self.assertEqual(prot, ["tach.toml"])
        self.assertTrue(approver.startswith("policy_v3:auto_pass"))
        req_map = _build_required_check_map(target, ("test",), prot, approver, agile)
        self.assertNotIn(POLICY_CHECK_NAME, req_map)

        blocked, _ = _check_direct_tamper_gate(
            gh, "sovereignworks", "sov-qa", pr, HEAD_SHA, patches, None,  # type: ignore[arg-type]
            agile=agile, trusted_origin_author="neon",
        )
        self.assertIsNone(blocked)
        self.assertEqual(gh.created_checks[-1]["name"], POLICY_CHECK_NAME)
        self.assertEqual(gh.created_checks[-1]["conclusion"], "success")

    def test_unresolved_policy_holds_reevaluate_on_late_receipts_early_tick_and_keep_revoke(self) -> None:
        rel = "sov_qa/approval_policy.json"
        patches = [{"filename": rel, "status": "modified", "patch": "@@ -1 +1 @@"}]
        blobs = {(BASE_SHA, rel): '{"schema_version": 3}\n', (HEAD_SHA, rel): '{"schema_version": 3, "note": "x"}\n'}
        digest = _blob_digest_for_paths([rel], lambda p: blobs[(HEAD_SHA, p)])
        target = RoutinePRTarget(repo=REPO, pr_number=119, required_ci_checks=("test",), origin_author="neon")
        assignments = {(REPO.lower(), 119): target}
        evt = {"event_id": "tick:sov-qa#119:deadbeef", "repo": REPO, "pr_number": 119}

        def make_gh() -> _FakeGH:
            return _FakeGH(
                patches=patches,
                blobs=blobs,
                checks=[{"name": "test", "app_id": 15368, "app": {"id": 15368}, "status": "completed", "conclusion": "success", "id": 1}],
            )

        def make_runner(gh_obj: _FakeGH, calls: list[str]):
            def fake_runner(repo: str, pr_n: int, fam: str, **kw: Any) -> dict[str, Any]:
                calls.append(kw.get("origin_author", ""))
                gh_obj.checks.extend([
                    {"name": POLICY_CHECK_NAME, "app_id": 6105695, "app": {"id": 6105695}, "status": "completed", "conclusion": "success", "id": 2},
                    {"name": REVIEW_CHECK_NAME, "app_id": 6105695, "app": {"id": 6105695}, "status": "completed", "conclusion": "success", "id": 3},
                ])
                return {"returncode": 0, "result": {"ok": True, "approved": True}}

            return fake_runner

        # A1 -> A2: missing receipts first, then late valid receipts arrive with unchanged GitHub state.
        from unittest.mock import patch as _patch

        from sov_qa.approval_gate import load_approval_policy as _load_pol
        base_pol = _load_pol()
        cool_pol = {**base_pol, "two_key": {**base_pol["two_key"], "cooling_off_hours": 24}}
        with tempfile.TemporaryDirectory() as td, _patch("sov_qa.approval_gate.load_approval_policy", return_value=cool_pol):
            gh, agile, calls = make_gh(), _FakeAgile([]), []
            runner = make_runner(gh, calls)
            r1 = dispatch_routine_pr_event(evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None, review_runner=runner, state_dir=Path(td), agile=agile, mirror_root=None)  # type: ignore[arg-type]
            self.assertEqual((r1["action"], r1["reason"], calls), ("held", "missing_distinct_pair:insufficient_receipts", []))
            agile.rows = _two_key_rows(digest=digest, hours_ago=25.0)
            r2 = dispatch_routine_pr_event(evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None, review_runner=runner, state_dir=Path(td), agile=agile, mirror_root=None)  # type: ignore[arg-type]
            self.assertEqual((r2["reconciler_invoked"], r2["reason"], calls), (True, "merge_client_missing", ["neon"]))
            r3 = dispatch_routine_pr_event(evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None, review_runner=runner, state_dir=Path(td), agile=agile, mirror_root=None)  # type: ignore[arg-type]
            self.assertEqual((r3["reconciler_invoked"], r3["action"], calls), (False, "duplicate_event_ignored", ["neon"]))

        # Early cooling recheck (0s left) must NOT latch; once elapsed, reviewer runs exactly once.
        with tempfile.TemporaryDirectory() as td, _patch("sov_qa.approval_gate.load_approval_policy", return_value=cool_pol):
            gh, calls = make_gh(), []
            runner = make_runner(gh, calls)
            agile = _FakeAgile(_two_key_rows(digest=digest, hours_ago=24.0 - (0.5 / 3600.0)))
            re1 = dispatch_routine_pr_event(evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None, review_runner=runner, state_dir=Path(td), agile=agile, mirror_root=None)  # type: ignore[arg-type]
            self.assertTrue(str(re1["reason"]).startswith("cooling_off_active:"))
            self.assertEqual(calls, [])
            re2 = dispatch_routine_pr_event(evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None, review_runner=runner, state_dir=Path(td), agile=agile, mirror_root=None)  # type: ignore[arg-type]
            self.assertTrue(re2["reconciler_invoked"] and str(re2["reason"]).startswith("cooling_off_active:"))
            self.assertEqual(calls, [])
            agile.rows = _two_key_rows(digest=digest, hours_ago=25.0)
            re3 = dispatch_routine_pr_event(evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None, review_runner=runner, state_dir=Path(td), agile=agile, mirror_root=None)  # type: ignore[arg-type]
            self.assertEqual((re3["reconciler_invoked"], re3["reason"], calls), (True, "merge_client_missing", ["neon"]))
            re4 = dispatch_routine_pr_event(evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None, review_runner=runner, state_dir=Path(td), agile=agile, mirror_root=None)  # type: ignore[arg-type]
            self.assertEqual((re4["reconciler_invoked"], re4["action"], calls), (False, "duplicate_event_ignored", ["neon"]))

        # Revoked pair stays held across repeated ticks with zero reviewer calls.
        with tempfile.TemporaryDirectory() as td, _patch("sov_qa.approval_gate.load_approval_policy", return_value=cool_pol):
            gh, calls = make_gh(), []
            runner = make_runner(gh, calls)
            agile = _FakeAgile(_two_key_rows(digest=digest, hours_ago=25.0, revoked=True))
            for _ in range(2):
                rv = dispatch_routine_pr_event(evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None, review_runner=runner, state_dir=Path(td), agile=agile, mirror_root=None)  # type: ignore[arg-type]
                self.assertEqual((rv["action"], calls), ("held", []))
                self.assertIn("revoked", str(rv["reason"]))


if __name__ == "__main__":
    unittest.main()
