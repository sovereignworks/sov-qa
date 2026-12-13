"""Phase 3 tests: stacked parent-SHA pinning, strict merge-conflict classification, clean rebase, and Oracle failure triage."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa.author import author_story
from sov_qa.http_util import HttpClientError
from sov_qa.quality_gate import classify_oracle_failure
from sov_qa.ship import (
    GITHUB_ACTIONS_APP_ID,
    _classify_merge_http_error,
    try_clean_rebase,
)


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=str(cwd), check=True, capture_output=True, text=True,
    )
    return res.stdout.strip()


def _init_repo_with_origin(tmp: Path) -> tuple[Path, Path, str]:
    origin = tmp / "origin.git"
    origin.mkdir()
    _git(origin, "init", "--bare", "-b", "main")
    work = tmp / "work"
    _git(tmp, "clone", str(origin), str(work))
    (work / "sov-program.toml").write_text('[program]\nname = "demo"\n[commands]\ntest = ["python3", "-m", "unittest", "discover", "-s", "tests"]\n', encoding="utf-8")
    (work / "app.py").write_text('def greet():\n    return "hi"\n', encoding="utf-8")
    (work / "tests").mkdir()
    (work / "tests" / "test_app.py").write_text(
        'import unittest\nimport app\n\n\nclass T(unittest.TestCase):\n    def test_greet(self):\n        self.assertEqual(app.greet(), "hi")\n',
        encoding="utf-8",
    )
    _git(work, "add", ".")
    _git(work, "commit", "-m", "init")
    _git(work, "push", "-u", "origin", "main")
    main_sha = _git(work, "rev-parse", "HEAD")
    return origin, work, main_sha


class _FakeAgent:
    def __init__(self, patch: str, files: list[str], base_sha: str) -> None:
        self.patch = patch
        self.files = files
        self.base_sha = base_sha
        self.payloads: list[dict[str, Any]] = []

    def call_and_wait(self, payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        self.payloads.append(dict(payload))
        return {
            "id": "call-p3-001", "state": "done", "family": "openai",
            "workspace_patch": self.patch, "changed_files": list(self.files),
            "workspace_base_sha": self.base_sha, "answer": "ARCHITECT_BRIEF:\n- Intent: stacked child\n",
        }


class _FakeGH:
    def __init__(self, *, pr: dict[str, Any], check_runs: list[dict[str, Any]]) -> None:
        self.pr = pr
        self.check_runs = check_runs
        self.token = "tok"
        self.created_prs: list[dict[str, Any]] = []

    def get_pr(self, owner: str, short: str, num: int) -> dict[str, Any]:
        return dict(self.pr)

    def list_check_runs(self, owner: str, short: str, sha: str) -> list[dict[str, Any]]:
        return list(self.check_runs)

    def create_pr(self, owner: str, short: str, **kw: Any) -> dict[str, Any]:
        self.created_prs.append(dict(kw))
        return {"number": 42, "html_url": f"https://github.com/{owner}/{short}/pull/42"}

    def add_labels(self, owner: str, short: str, num: int, labels: list[str]) -> None:
        return None


class TestPhase3MergeAndOracle(unittest.TestCase):
    def test_classify_merge_http_error_never_misclassifies_missing_checks_or_blocked(self) -> None:
        head_sha = "a" * 40
        base_sha = "b" * 40
        req = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {999}}
        exc_405 = HttpClientError(405, "Pull Request is not mergeable")

        # 1. Missing approval check -> required_checks_failed, NEVER merge_conflict.
        gh_missing = _FakeGH(
            pr={"head": {"sha": head_sha}, "base": {"sha": base_sha}, "mergeable": False, "mergeable_state": "dirty"},
            check_runs=[{"id": 1, "name": "test", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "success"}],
        )
        res = _classify_merge_http_error(gh_missing, "sovereignworks", "demo", 7, head_sha, req, exc_405)  # type: ignore[arg-type]
        self.assertIsNotNone(res)
        self.assertEqual(res["reason"], "required_checks_failed")  # type: ignore[index]

        green_runs = [
            {"id": 1, "name": "test", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "success"},
            {"id": 2, "name": "sov-qa/review", "app_id": 999, "status": "completed", "conclusion": "success"},
        ]

        # 2. Protected-branch blocked/draft -> merge_blocked:*, NEVER merge_conflict.
        for state in ("blocked", "unstable", "draft"):
            gh_blk = _FakeGH(pr={"head": {"sha": head_sha}, "base": {"sha": base_sha}, "mergeable": False, "mergeable_state": state}, check_runs=green_runs)
            res_blk = _classify_merge_http_error(gh_blk, "sovereignworks", "demo", 7, head_sha, req, exc_405)  # type: ignore[arg-type]
            self.assertEqual(res_blk["reason"], f"merge_blocked:{state}")  # type: ignore[index]

        # 3. Head SHA moved -> head_sha_changed.
        gh_moved = _FakeGH(pr={"head": {"sha": "c" * 40}, "base": {"sha": base_sha}, "mergeable": False, "mergeable_state": "dirty"}, check_runs=green_runs)
        res_moved = _classify_merge_http_error(gh_moved, "sovereignworks", "demo", 7, head_sha, req, exc_405)  # type: ignore[arg-type]
        self.assertEqual(res_moved["reason"], "head_sha_changed")  # type: ignore[index]

        # 4. Checks green + dirty/mergeable=False -> real merge_conflict.
        gh_conf = _FakeGH(pr={"head": {"sha": head_sha}, "base": {"sha": base_sha}, "mergeable": False, "mergeable_state": "dirty"}, check_runs=green_runs)
        res_conf = _classify_merge_http_error(gh_conf, "sovereignworks", "demo", 7, head_sha, req, exc_405)  # type: ignore[arg-type]
        self.assertEqual(res_conf["reason"], "merge_conflict")  # type: ignore[index]
        self.assertEqual(res_conf["base_sha"], base_sha)  # type: ignore[index]

        # 5. Checks green + behind -> branch_behind.
        gh_behind = _FakeGH(pr={"head": {"sha": head_sha}, "base": {"sha": base_sha}, "mergeable": True, "mergeable_state": "behind"}, check_runs=green_runs)
        res_behind = _classify_merge_http_error(gh_behind, "sovereignworks", "demo", 7, head_sha, req, HttpClientError(409, "behind"))  # type: ignore[arg-type]
        self.assertEqual(res_behind["reason"], "branch_behind")  # type: ignore[index]

    def test_try_clean_rebase_succeeds_and_detects_real_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            origin, work, _ = _init_repo_with_origin(Path(td))
            # Feature branch edits feature.py (clean rebase) and app.py (conflict test).
            _git(work, "checkout", "-b", "story/clean")
            (work / "feature.py").write_text("X = 1\n", encoding="utf-8")
            _git(work, "add", "feature.py")
            _git(work, "commit", "-m", "add feature")
            _git(work, "push", "origin", "story/clean")

            _git(work, "checkout", "main")
            _git(work, "checkout", "-b", "story/conflict")
            (work / "app.py").write_text("def greet():\n    return 'story'\n", encoding="utf-8")
            _git(work, "add", "app.py")
            _git(work, "commit", "-m", "story edit app")
            _git(work, "push", "origin", "story/conflict")

            # Advance main on app.py.
            _git(work, "checkout", "main")
            (work / "app.py").write_text("def greet():\n    return 'main_v2'\n", encoding="utf-8")
            _git(work, "add", "app.py")
            _git(work, "commit", "-m", "main edit app")
            _git(work, "push", "origin", "main")
            new_main = _git(work, "rev-parse", "HEAD")

            clean = try_clean_rebase(origin, push_url=str(origin), branch="story/clean", base_branch="main")
            self.assertTrue(clean["ok"], clean)
            self.assertEqual(clean["base_sha"], new_main)
            self.assertEqual(_git(origin, "rev-parse", "story/clean^"), new_main)

            conf = try_clean_rebase(origin, push_url=str(origin), branch="story/conflict", base_branch="main")
            self.assertFalse(conf["ok"])
            self.assertEqual(conf["reason"], "text_conflict")
            self.assertIn("app.py", conf["conflict_files"])

    def test_stacked_author_story_pins_parent_sha_and_enforces_red_green_when_requested(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            origin, work, main_sha = _init_repo_with_origin(Path(td))
            # Story 1 branch on origin (unmerged!).
            _git(work, "checkout", "-b", "story/s1")
            (work / "app.py").write_text(
                'def greet():\n    return "hi"\n\n\ndef probe():\n    return ["/probe"]\n',
                encoding="utf-8",
            )
            _git(work, "add", "app.py")
            _git(work, "commit", "-m", "story 1 probe")
            _git(work, "push", "origin", "story/s1")
            s1_sha = _git(work, "rev-parse", "HEAD")

            # Prepare Story 2 patch building on top of s1_sha.
            (work / "app.py").write_text(
                'def greet():\n    return "hi"\n\n\ndef probe():\n    return ["/probe", "/echo"]\n',
                encoding="utf-8",
            )
            (work / "tests" / "test_app.py").write_text(
                'import unittest\nimport app\n\n\nclass T(unittest.TestCase):\n'
                '    def test_greet(self):\n        self.assertEqual(app.greet(), "hi")\n\n'
                '    def test_probe(self):\n        self.assertIn("/echo", app.probe())\n',
                encoding="utf-8",
            )
            patch = _git(work, "diff") + "\n"
            _git(work, "checkout", "--", ".")

            enrolled = {"owner": "sovereignworks", "external_product_repos": ("demo",)}
            agent = _FakeAgent(patch, ["app.py", "tests/test_app.py"], s1_sha)
            gh = _FakeGH(pr={}, check_runs=[])
            res = author_story(
                {"id": "story-child-002", "title": "Add /echo on top of /probe", "body": "Stacked child", "status": "ready"},
                repo_slug="sovereignworks/demo", mirror_dir=origin, push_url=str(origin), enrolled=enrolled,
                agent=agent, gh=gh, base_branch="story/s1", parent_commit_sha=s1_sha,  # type: ignore[arg-type]
                execution_mode="architect_direct", require_red_green=True, require_bwrap=False, max_rounds=1,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["parent_commit_sha"], s1_sha)
            self.assertEqual(res["base_branch"], "story/s1")
            self.assertEqual(gh.created_prs[0]["base"], "story/s1")
            self.assertIn(f"Sov-Parent-Sha: {s1_sha}", gh.created_prs[0]["body"])
            # Real git ancestry proof: s1_sha is ancestor of stacked child commit, main untouched!
            _git(origin, "merge-base", "--is-ancestor", s1_sha, res["commit_sha"])
            self.assertEqual(_git(origin, "rev-parse", "main"), main_sha)

            # Rework round (pr_number=42) on existing stacked PR MUST preserve prior child commit & succeed with push lease!
            child_sha_1 = res["commit_sha"]
            _git(work, "fetch", "origin", "story/story-child-:refs/remotes/origin/story/story-child-")
            _git(work, "checkout", "-B", "story/story-child-", "origin/story/story-child-")
            (work / "app.py").write_text(
                'def greet():\n    return "hi"\n\n\ndef probe():\n    return ["/probe", "/echo", "/ready"]\n',
                encoding="utf-8",
            )
            (work / "tests" / "test_app.py").write_text(
                'import unittest\nimport app\n\n\nclass T(unittest.TestCase):\n'
                '    def test_greet(self):\n        self.assertEqual(app.greet(), "hi")\n\n'
                '    def test_probe(self):\n        self.assertIn("/ready", app.probe())\n',
                encoding="utf-8",
            )
            rework_patch = _git(work, "diff") + "\n"
            _git(work, "checkout", "--", ".")
            rework_agent = _FakeAgent(rework_patch, ["app.py", "tests/test_app.py"], child_sha_1)
            rework_res = author_story(
                {"id": "story-child-002", "title": "Add /echo on top of /probe", "body": "Stacked child", "status": "in_review"},
                repo_slug="sovereignworks/demo", mirror_dir=origin, push_url=str(origin), enrolled=enrolled,
                agent=rework_agent, gh=gh, pr_number=42, base_branch="story/s1", parent_commit_sha=s1_sha,  # type: ignore[arg-type]
                execution_mode="architect_direct", require_red_green=True, require_bwrap=False, max_rounds=1,
            )
            self.assertTrue(rework_res["ok"], rework_res)
            self.assertEqual(rework_agent.payloads[0]["workspace_ref"], "story/story-child-")
            _git(origin, "merge-base", "--is-ancestor", child_sha_1, rework_res["commit_sha"])
            _git(origin, "merge-base", "--is-ancestor", s1_sha, rework_res["commit_sha"])

            # Stale workspace_base_sha on PR rework MUST fail push lease instead of overwriting concurrent branch update!
            stale_agent = _FakeAgent(rework_patch, ["app.py", "tests/test_app.py"], child_sha_1)
            with self.assertRaises(RuntimeError) as stale_exc:
                author_story(
                    {"id": "story-child-002", "title": "Stale rework", "body": "Stale", "status": "in_review"},
                    repo_slug="sovereignworks/demo", mirror_dir=origin, push_url=str(origin), enrolled=enrolled,
                    agent=stale_agent, gh=gh, pr_number=42, base_branch="story/s1", parent_commit_sha=s1_sha,  # type: ignore[arg-type]
                    execution_mode="architect_direct", require_red_green=True, require_bwrap=False, max_rounds=1,
                )
            self.assertIn("git_failed:push", str(stale_exc.exception))

            # require_red_green=True in architect_direct MUST reject a test that already passes on base!
            _git(work, "checkout", "main")
            (work / "app.py").write_text('def greet():\n    return "hi"\n\n\ndef noop():\n    return None\n', encoding="utf-8")
            (work / "tests" / "test_app.py").write_text(
                'import unittest\nimport app\n\n\nclass T(unittest.TestCase):\n'
                '    def test_greet(self):\n        self.assertEqual(app.greet(), "hi")\n\n'
                '    def test_still_green(self):\n        self.assertEqual(app.greet(), "hi")\n',
                encoding="utf-8",
            )
            bad_patch = _git(work, "diff") + "\n"
            _git(work, "checkout", "--", ".")
            bad_agent = _FakeAgent(bad_patch, ["app.py", "tests/test_app.py"], main_sha)
            bad_res = author_story(
                {"id": "repair-bad-rg", "title": "Repair without red test", "body": "fix", "status": "ready"},
                repo_slug="sovereignworks/demo", mirror_dir=origin, push_url=str(origin), enrolled=enrolled,
                agent=bad_agent, gh=None, branch_name="repair/bad-r1",  # type: ignore[arg-type]
                execution_mode="architect_direct", require_red_green=True, require_bwrap=False, max_rounds=1,
            )
            self.assertFalse(bad_res["ok"])
            self.assertIn("red_green_failed", bad_res["last_error"])

    def test_classify_oracle_failure_distinguishes_reproduced_defects_from_infra_env_and_ambiguity(self) -> None:
        self.assertEqual(classify_oracle_failure({"ok": False, "reason": "oracle_call_failed:timeout"})[:2], ("infra_or_reviewer_failure", False))
        self.assertEqual(
            classify_oracle_failure({"ok": True, "passed": False, "contract_update": {"needs_human_review": True}, "defects": [{"repro": "GET /x", "expected": "200", "actual": "500"}]})[:2],
            ("unreviewed_contract_amendment", False),
        )
        self.assertEqual(
            classify_oracle_failure({"ok": True, "passed": False, "summary": "Connection refused to UAT", "defects": [{"repro": "GET /x", "expected": "200", "actual": "err"}]})[:2],
            ("env_or_bad_test", False),
        )
        self.assertEqual(
            classify_oracle_failure({
                "ok": True, "passed": False, "summary": "Probe failed",
                "defects": [{"repro": "GET /x", "expected": "200", "actual": "Connection refused"}],
            })[:2],
            ("env_or_bad_test", False),
        )
        self.assertEqual(
            classify_oracle_failure({"ok": True, "passed": False, "summary": "bad check", "contract_update": {"eval_errors": ["invalid_or_missing_http_check"]}, "defects": []})[:2],
            ("env_or_bad_test", False),
        )
        self.assertEqual(
            classify_oracle_failure({"ok": True, "passed": False, "summary": "unclear behavior", "defects": [{"title": "maybe wrong", "repro": "GET /x"}]})[:2],
            ("ambiguous_or_unreproduced", False),
        )
        cls, eligible, detail = classify_oracle_failure({
            "ok": True, "passed": False, "summary": "header mismatch",
            "defects": [{"title": "Missing X-Foo", "repro": "GET /echo-headers", "expected": "200 with X-Foo", "actual": "200 without X-Foo"}],
        })
        self.assertEqual((cls, eligible), ("product_defect", True))
        self.assertIn("GET /echo-headers", detail)


if __name__ == "__main__":
    unittest.main()
