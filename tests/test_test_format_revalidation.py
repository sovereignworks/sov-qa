"""Tests for narrow AST- and comment-identical test-only format revalidation."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from sov_qa.base_revalidation import (
    GITHUB_ACTIONS_APP_ID,
    SOVWORKS_REVIEWER_APP_ID,
    evaluate_test_format_revalidation,
    format_revalidation_check,
    should_attempt_test_format_revalidation,
)
from sov_qa.review_direct import _try_base_only_revalidation


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "t@example.com",
            "HOME": str(cwd),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
        },
    )
    return proc.stdout.strip()


class TestFormatRevalidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.work = self.root / "work"
        self.mirror_root = self.root / "mirrors"
        self.mirror = self.mirror_root / "sov-qa.git"
        self.work.mkdir()
        self.mirror_root.mkdir()
        _git(self.work, "init", "-b", "main")
        (self.work / "sov_qa").mkdir()
        (self.work / "tests").mkdir()
        (self.work / "sov_qa" / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
        (self.work / "tests" / "test_mod.py").write_text(
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self) -> None:\n        a = 1; b = 2  # keep\n        self.assertEqual(a + b, 3)\n",
            encoding="utf-8",
        )
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "base")
        self.base_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "checkout", "-b", "feat/x")
        (self.work / "sov_qa" / "mod.py").write_text("VALUE = 2\n", encoding="utf-8")
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "approved")
        self.approved_sha = _git(self.work, "rev-parse", "HEAD")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _clone_mirror(self) -> None:
        subprocess.run(["git", "clone", "--bare", str(self.work), str(self.mirror)], check=True, capture_output=True)

    def _prev(self, *, status: str = "approved", reason: str = "") -> dict:
        entry: dict = {
            "task_key": "sovereignworks/sov-qa#143",
            "pr_key": "sovereignworks/sov-qa#143",
            "author_family": "google",
            "base_ref": "main",
            "base_sha": self.base_sha,
            "approved_sha": self.approved_sha,
            "last_reviewed_sha": self.approved_sha,
            "rounds_completed": 2,
            "max_rounds": 2,
            "attempts": 2,
            "status": status,
            "dissent_history": [
                {
                    "round": 2,
                    "head_sha": self.approved_sha,
                    "approved": True,
                    "seats": [{"family": "openai", "call_id": "call-r2-ok", "verdict": "APPROVE", "summary": "OK"}],
                    "findings": [],
                    "out_of_scope_critical_findings": [],
                    "conflicting_findings": [],
                }
            ],
        }
        if reason:
            entry["architect_decision"] = {
                "task_key": "sovereignworks/sov-qa#143",
                "pr_key": "sovereignworks/sov-qa#143",
                "reason": reason,
                "prior_sha": self.approved_sha,
            }
        return entry

    def _pr(self) -> dict:
        return {
            "state": "open",
            "draft": False,
            "labels": [],
            "head": {"repo": {"full_name": "sovereignworks/sov-qa"}},
            "base": {"ref": "main", "repo": {"full_name": "sovereignworks/sov-qa"}},
        }

    def _orig_checks(self) -> list[dict]:
        return [
            {
                "id": 1001,
                "name": "sov-qa/review",
                "status": "completed",
                "conclusion": "success",
                "app_id": SOVWORKS_REVIEWER_APP_ID,
                "output_summary": (
                    "Direct PR review (author family: `google`, round `2/2`, workspace: `bwrap-mirror`)\n"
                    "- Seat 1 (`openai`, call `call-r2-ok`): **APPROVE** — OK"
                ),
            }
        ]

    def _ci_checks(self, *, conclusion: str = "success", app_id: int = GITHUB_ACTIONS_APP_ID) -> list[dict]:
        return [
            {
                "id": 2002,
                "name": "test",
                "status": "completed",
                "conclusion": conclusion,
                "app_id": app_id,
                "output_summary": "",
            }
        ]

    def _eval(self, head_sha: str, *, prev: dict | None = None, new_checks: list[dict] | None = None, policy_paths: list[str] | None = None) -> tuple[dict | None, str]:
        return evaluate_test_format_revalidation(
            prev=prev if prev is not None else self._prev(),
            pr=self._pr(),
            full_repo="sovereignworks/sov-qa",
            task_key="sovereignworks/sov-qa#143",
            pr_key="sovereignworks/sov-qa#143",
            author_family="google",
            needed=1,
            head_sha=head_sha,
            base_sha=self.base_sha,
            expected_head_sha=head_sha,
            policy_paths=policy_paths if policy_paths is not None else ["sov_qa/mod.py", "tests/test_mod.py"],
            mirror_root=self.mirror_root,
            short="sov-qa",
            orig_checks=self._orig_checks(),
            new_head_checks=new_checks if new_checks is not None else self._ci_checks(),
        )

    def test_accepts_identical_ast_and_comments_test_format_split(self) -> None:
        (self.work / "tests" / "test_mod.py").write_text(
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self) -> None:\n        a = 1\n        b = 2  # keep\n        self.assertEqual(a + b, 3)\n",
            encoding="utf-8",
        )
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "split-lines")
        head_sha = _git(self.work, "rev-parse", "HEAD")
        self._clone_mirror()

        self.assertTrue(should_attempt_test_format_revalidation(self._prev(), head_sha, self.base_sha))
        self.assertTrue(should_attempt_test_format_revalidation(self._prev(status="awaiting_architect_decision", reason="review_round_cap_reached"), head_sha, self.base_sha))
        self.assertFalse(should_attempt_test_format_revalidation(self._prev(status="awaiting_architect_decision", reason="round_2_needs_more_work"), head_sha, self.base_sha))

        proof, err = self._eval(head_sha)
        self.assertEqual(err, "")
        assert proof is not None
        self.assertEqual(proof["mode"], "test_only_format_revalidation")
        self.assertEqual(proof["ci_test_check_id"], 2002)
        title, summary = format_revalidation_check(proof, author_family="google", head_sha=head_sha, base_sha=self.base_sha, needed=1)
        self.assertIn("test-only format", title)
        self.assertIn(proof["proof_sha256"], summary)

        # Idempotent retry picks up existing proof check run.
        replay_checks = [
            *self._ci_checks(),
            {
                "id": 3003,
                "name": "sov-qa/review",
                "status": "completed",
                "conclusion": "success",
                "app_id": SOVWORKS_REVIEWER_APP_ID,
                "output_summary": summary,
            },
        ]
        replay, rerr = self._eval(head_sha, new_checks=replay_checks)
        self.assertEqual(rerr, "")
        assert replay is not None
        self.assertEqual(replay["existing_check_id"], 3003)

    def test_refuses_ast_change_and_comment_change(self) -> None:
        (self.work / "tests" / "test_mod.py").write_text(
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self) -> None:\n        a = 1\n        b = 2  # keep\n        self.assertEqual(a + b, 4)\n",
            encoding="utf-8",
        )
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "ast-change")
        ast_sha = _git(self.work, "rev-parse", "HEAD")

        _git(self.work, "reset", "--hard", self.approved_sha)
        (self.work / "tests" / "test_mod.py").write_text(
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self) -> None:\n        a = 1\n        b = 2  # noqa\n        self.assertEqual(a + b, 3)\n",
            encoding="utf-8",
        )
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "comment-change")
        cmt_sha = _git(self.work, "rev-parse", "HEAD")
        self._clone_mirror()

        self.assertEqual(self._eval(ast_sha), (None, "test_format_ast_changed"))
        self.assertEqual(self._eval(cmt_sha), (None, "test_format_comments_changed"))

    def test_refuses_non_test_path_non_direct_child_and_missing_ci(self) -> None:
        (self.work / "sov_qa" / "mod.py").write_text("VALUE = 3\n", encoding="utf-8")
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "src-change")
        src_sha = _git(self.work, "rev-parse", "HEAD")

        _git(self.work, "reset", "--hard", self.approved_sha)
        (self.work / "tests" / "test_mod.py").write_text(
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self) -> None:\n        a = 1\n        b = 2  # keep\n        self.assertEqual(a + b, 3)\n",
            encoding="utf-8",
        )
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "c1")
        c1_sha = _git(self.work, "rev-parse", "HEAD")
        (self.work / "tests" / "test_mod.py").write_text(
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self) -> None:\n        a = 1\n        b = 2  # keep\n        self.assertEqual(a + b,  3)\n",
            encoding="utf-8",
        )
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "c2")
        c2_sha = _git(self.work, "rev-parse", "HEAD")
        self._clone_mirror()

        self.assertEqual(self._eval(src_sha), (None, "test_format_non_test_path_forbidden"))
        self.assertEqual(self._eval(c2_sha), (None, "test_format_not_direct_child"))
        self.assertEqual(self._eval(c1_sha, new_checks=self._ci_checks(conclusion="failure")), (None, "ci_test_check_failed"))
        self.assertEqual(self._eval(c1_sha, new_checks=self._ci_checks(app_id=999)), (None, "ci_test_check_pending"))
        pending = [{"id": 2003, "name": "test", "status": "in_progress", "conclusion": None, "app_id": GITHUB_ACTIONS_APP_ID, "output_summary": ""}]
        self.assertEqual(self._eval(c1_sha, new_checks=pending), (None, "ci_test_check_pending"))

    def test_dispatcher_scopes_repo_preserves_round_gate_and_splits_pending_vs_failed(self) -> None:
        class _FakeGH:
            def __init__(self, checks_by_sha: dict[str, list[dict]], pr: dict) -> None:
                self.checks_by_sha = checks_by_sha
                self.pr = pr
                self.created: list[dict] = []

            def list_check_runs(self, _o: str, _r: str, sha: str) -> list[dict]:
                return list(self.checks_by_sha.get(sha, []))

            def get_pr(self, _o: str, _r: str, _n: int) -> dict:
                return self.pr

            def create_check_run(self, _o: str, _r: str, **kw: object) -> dict:
                self.created.append(dict(kw))
                return {"id": 4004}

        # 1. Non-QA repo (sov-agent with test-pg17) must return None immediately.
        self._clone_mirror()
        agent_prev = self._prev()
        agent_prev["task_key"] = "sovereignworks/sov-agent#109"
        agent_prev["pr_key"] = "sovereignworks/sov-agent#109"
        lp_agent = self.root / "agent_ledger.json"
        lp_agent.write_text(json.dumps({"sovereignworks/sov-agent#109": agent_prev}), encoding="utf-8")
        agent_gh = _FakeGH({}, {"state": "open", "draft": False, "labels": [], "head": {"sha": "a" * 40, "repo": {"full_name": "sovereignworks/sov-agent"}}, "base": {"sha": self.base_sha, "ref": "main", "repo": {"full_name": "sovereignworks/sov-agent"}}})
        res_agent = _try_base_only_revalidation(
            gh=agent_gh, owner="sovereignworks", short="sov-agent", full_repo="sovereignworks/sov-agent",
            pr_number=109, pr=agent_gh.pr, ledger_file=lp_agent, task_key="sovereignworks/sov-agent#109",
            pr_key="sovereignworks/sov-agent#109", clean_author="google", head_sha="a" * 40, base_sha=self.base_sha,
            max_rounds=2, expected_head_sha="a" * 40, policy_paths=["tests/test_mod.py"], mirror_root=self.mirror_root,
            advisory_budget_lines=[], budget_telemetry=None, advisory_budget_edit=False,
            review_app_id=SOVWORKS_REVIEWER_APP_ID, approved_destination_ref="main",
        )
        self.assertIsNone(res_agent)

        # 2. Ordinary QA source edit with budget left returns None (falls through to normal review).
        (self.work / "sov_qa" / "mod.py").write_text("VALUE = 9\n", encoding="utf-8")
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "src-edit")
        src_sha = _git(self.work, "rev-parse", "HEAD")
        src_mirror = self.root / "m_src" / "sov-qa.git"
        src_mirror.parent.mkdir()
        subprocess.run(["git", "clone", "--bare", str(self.work), str(src_mirror)], check=True, capture_output=True)
        qa_prev_r1 = self._prev()
        qa_prev_r1["rounds_completed"] = 1
        lp_qa = self.root / "qa_ledger.json"
        lp_qa.write_text(json.dumps({"sovereignworks/sov-qa#143": qa_prev_r1}), encoding="utf-8")
        src_pr = {**self._pr(), "head": {"sha": src_sha, "repo": {"full_name": "sovereignworks/sov-qa"}}, "base": {"sha": self.base_sha, "ref": "main", "repo": {"full_name": "sovereignworks/sov-qa"}}}
        src_gh = _FakeGH({self.approved_sha: self._orig_checks()}, src_pr)
        res_src = _try_base_only_revalidation(
            gh=src_gh, owner="sovereignworks", short="sov-qa", full_repo="sovereignworks/sov-qa",
            pr_number=143, pr=src_pr, ledger_file=lp_qa, task_key="sovereignworks/sov-qa#143",
            pr_key="sovereignworks/sov-qa#143", clean_author="google", head_sha=src_sha, base_sha=self.base_sha,
            max_rounds=2, expected_head_sha=src_sha, policy_paths=["sov_qa/mod.py"], mirror_root=src_mirror.parent,
            advisory_budget_lines=[], budget_telemetry=None, advisory_budget_edit=False,
            review_app_id=SOVWORKS_REVIEWER_APP_ID, approved_destination_ref="main",
        )
        self.assertIsNone(res_src)
        self.assertEqual(json.loads(lp_qa.read_text())["sovereignworks/sov-qa#143"]["status"], "approved")

        # 3. Eligible QA test-format split: pending -> retryable; failed -> non-retryable; success -> approved.
        _git(self.work, "reset", "--hard", self.approved_sha)
        (self.work / "tests" / "test_mod.py").write_text(
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self) -> None:\n        a = 1\n        b = 2  # keep\n        self.assertEqual(a + b, 3)\n",
            encoding="utf-8",
        )
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "fmt-split")
        fmt_sha = _git(self.work, "rev-parse", "HEAD")
        fmt_mirror = self.root / "m_fmt" / "sov-qa.git"
        fmt_mirror.parent.mkdir()
        subprocess.run(["git", "clone", "--bare", str(self.work), str(fmt_mirror)], check=True, capture_output=True)
        lp_fmt = self.root / "fmt_ledger.json"
        lp_fmt.write_text(json.dumps({"sovereignworks/sov-qa#143": self._prev()}), encoding="utf-8")
        fmt_pr = {**self._pr(), "head": {"sha": fmt_sha, "repo": {"full_name": "sovereignworks/sov-qa"}}, "base": {"sha": self.base_sha, "ref": "main", "repo": {"full_name": "sovereignworks/sov-qa"}}}
        kw: dict[str, object] = {
            "owner": "sovereignworks", "short": "sov-qa", "full_repo": "sovereignworks/sov-qa", "pr_number": 143,
            "pr": fmt_pr, "ledger_file": lp_fmt, "task_key": "sovereignworks/sov-qa#143", "pr_key": "sovereignworks/sov-qa#143",
            "clean_author": "google", "head_sha": fmt_sha, "base_sha": self.base_sha, "max_rounds": 2, "expected_head_sha": fmt_sha,
            "policy_paths": ["sov_qa/mod.py", "tests/test_mod.py"], "mirror_root": fmt_mirror.parent,
            "advisory_budget_lines": [], "budget_telemetry": None, "advisory_budget_edit": False,
            "review_app_id": SOVWORKS_REVIEWER_APP_ID, "approved_destination_ref": "main",
        }
        res_pend = _try_base_only_revalidation(gh=_FakeGH({self.approved_sha: self._orig_checks(), fmt_sha: []}, fmt_pr), **kw)
        assert res_pend is not None
        self.assertEqual((res_pend["reason"], res_pend["retryable"]), ("ci_test_check_pending", True))

        res_fail = _try_base_only_revalidation(gh=_FakeGH({self.approved_sha: self._orig_checks(), fmt_sha: self._ci_checks(conclusion="failure")}, fmt_pr), **kw)
        assert res_fail is not None
        self.assertEqual((res_fail["reason"], res_fail["retryable"]), ("ci_test_check_failed", False))
        self.assertEqual(json.loads(lp_fmt.read_text())["sovereignworks/sov-qa#143"]["status"], "approved")

        ok_gh = _FakeGH({self.approved_sha: self._orig_checks(), fmt_sha: self._ci_checks(conclusion="success")}, fmt_pr)
        res_ok = _try_base_only_revalidation(gh=ok_gh, **kw)
        assert res_ok is not None
        self.assertEqual((res_ok["ok"], res_ok["approved"], res_ok["mode"], res_ok["model_calls"]), (True, True, "test_only_format_revalidation", 0))
        self.assertEqual(len(ok_gh.created), 1)

    def test_refuses_added_file_and_ineligible_hold_reason(self) -> None:
        (self.work / "tests" / "test_extra.py").write_text("x = 1\n", encoding="utf-8")
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "add-file")
        add_sha = _git(self.work, "rev-parse", "HEAD")
        self._clone_mirror()

        self.assertEqual(
            self._eval(add_sha, policy_paths=["sov_qa/mod.py", "tests/test_mod.py", "tests/test_extra.py"]),
            (None, "test_format_non_modify_forbidden"),
        )
        self.assertEqual(
            self._eval(add_sha, prev=self._prev(status="awaiting_architect_decision", reason="approved_head_not_ancestor_of_new_head")),
            (None, "ledger_hold_ineligible:approved_head_not_ancestor_of_new_head"),
        )


if __name__ == "__main__":
    unittest.main()
