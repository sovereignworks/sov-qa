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


def _now_iso(delta_s: int = 0) -> str:
    return (datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=delta_s)).isoformat()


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

        cases = (
            ("valid", _two_key_rows(digest=digest, hours_ago=25.0), True, "success"),
            ("missing", [], False, "failure"),
            ("revoked", _two_key_rows(digest=digest, hours_ago=25.0, revoked=True), False, "failure"),
            ("cooling", _two_key_rows(digest=digest, hours_ago=1.0), False, "failure"),
        )
        for name, rows, want_ok, want_conclusion in cases:
            with self.subTest(case=name):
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
                    if name == "cooling":
                        self.assertIn("cooling_unlock_at", hold)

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

    def test_cooling_off_expiry_reevaluates_once_without_duplicate_inference(self) -> None:
        rel = "sov_qa/approval_policy.json"
        patches = [{"filename": rel, "status": "modified", "patch": "@@ -1 +1 @@"}]
        base_blob = '{"schema_version": 3}\n'
        head_blob = '{"schema_version": 3, "note": "x"}\n'
        blobs = {(BASE_SHA, rel): base_blob, (HEAD_SHA, rel): head_blob}
        digest = _blob_digest_for_paths([rel], lambda p: blobs[(HEAD_SHA, p)])
        target = RoutinePRTarget(repo=REPO, pr_number=119, required_ci_checks=("test",), origin_author="neon")
        assignments = {(REPO.lower(), 119): target}
        gh = _FakeGH(
            patches=patches,
            blobs=blobs,
            checks=[{"name": "test", "app_id": 15368, "app": {"id": 15368}, "status": "completed", "conclusion": "success", "id": 1}],
        )
        agile = _FakeAgile(_two_key_rows(digest=digest, hours_ago=1.0))
        evt = {"event_id": "tick:sov-qa#119:deadbeef", "repo": REPO, "pr_number": 119}

        with tempfile.TemporaryDirectory() as td:
            sdir = Path(td)
            r1 = dispatch_routine_pr_event(
                evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None,  # type: ignore[arg-type]
                state_dir=sdir, agile=agile,  # type: ignore[arg-type]
            )
            self.assertTrue(r1["reconciler_invoked"])
            self.assertTrue(str(r1["reason"]).startswith("cooling_off_active:"))

            r_dup = dispatch_routine_pr_event(
                evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None,  # type: ignore[arg-type]
                state_dir=sdir, agile=agile,  # type: ignore[arg-type]
            )
            self.assertFalse(r_dup["reconciler_invoked"])
            self.assertEqual(r_dup["action"], "duplicate_event_ignored")

            # Simulate 24h window elapsed on server and unlock timestamp reached in state.
            trig_path = sdir / "_trigger_state.json"
            st = json.loads(trig_path.read_text(encoding="utf-8"))
            st["processed_events"][evt["event_id"]]["cooling_unlock_at"] = _now_iso(-10)
            trig_path.write_text(json.dumps(st), encoding="utf-8")
            agile.rows = _two_key_rows(digest=digest, hours_ago=25.0)
            runner_calls: list[str] = []

            def fake_runner(repo: str, pr_n: int, fam: str, **kw: Any) -> dict[str, Any]:
                runner_calls.append(kw.get("origin_author", ""))
                gh.checks.extend([
                    {"name": POLICY_CHECK_NAME, "app_id": 6105695, "app": {"id": 6105695}, "status": "completed", "conclusion": "success", "id": 2},
                    {"name": REVIEW_CHECK_NAME, "app_id": 6105695, "app": {"id": 6105695}, "status": "completed", "conclusion": "success", "id": 3},
                ])
                return {"returncode": 0, "result": {"ok": True, "approved": True}}

            r_exp = dispatch_routine_pr_event(
                evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None,  # type: ignore[arg-type]
                review_runner=fake_runner, state_dir=sdir, agile=agile,  # type: ignore[arg-type]
            )
            self.assertTrue(r_exp["reconciler_invoked"])
            self.assertEqual(runner_calls, ["neon"])
            self.assertEqual(r_exp["reason"], "merge_client_missing")

            r_after = dispatch_routine_pr_event(
                evt, assignments=assignments, enrolled=ENROLLED, gh_read=gh, gh_merge=None,  # type: ignore[arg-type]
                review_runner=fake_runner, state_dir=sdir, agile=agile,  # type: ignore[arg-type]
            )
            self.assertFalse(r_after["reconciler_invoked"])
            self.assertEqual(runner_calls, ["neon"])


if __name__ == "__main__":
    unittest.main()
