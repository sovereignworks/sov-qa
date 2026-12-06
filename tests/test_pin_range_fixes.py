import json
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from sov_qa.merge_job import (
    compute_action_digest,
    evaluate_merge_policy,
    run_merge_job,
    verify_ci_green,
    verify_two_family_approves,
)
from sov_qa.pr_picker import (
    AUTO_LABEL,
    REVIEW_APP_ID,
    REVIEW_CHECK_NAME,
    has_current_review_check,
    pick_review_candidates,
)
from sov_qa.test_gate import scan_tests

OWNER = "sovereignworks"
REPO = "sov-qa"
FULL_REPO = "sovereignworks/sov-qa"
PR = 49
HEAD_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
BASE_SHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
MERGE_SHA = "cccccccccccccccccccccccccccccccccccccccc"
NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
FUTURE_EXPIRES_AT = "2099-01-01T00:00:00Z"


def make_policy(include_required_checks=True):
    policy = {
        "allowed_repos": [FULL_REPO],
        "protected_paths": [".github/workflows/"],
        "standing_rules": [],
    }
    if include_required_checks:
        policy["required_checks"] = ["ci"]
    return policy


def make_human_approval(approved_paths):
    return {
        "action_digest": compute_action_digest(
            FULL_REPO, PR, HEAD_SHA, approved_paths
        ),
        "head_sha": HEAD_SHA,
        "expires_at": FUTURE_EXPIRES_AT,
        "repo": FULL_REPO,
        "pr": PR,
        "approved": True,
        "actor": "mark",
        "quote": "Go 4 it",
    }


def make_approvals():
    return [
        {"call_id": "1" * 32, "verdict": "APPROVE", "head_sha": HEAD_SHA, "family": "openai", "author_family": "google"},
        {"call_id": "2" * 32, "verdict": "APPROVE", "head_sha": HEAD_SHA, "family": "meta", "author_family": "google"},
    ]


class FakeResponse:
    def __init__(self, payload, status=200):
        self.status = status
        self.headers = {}
        if isinstance(payload, bytes):
            self._body = payload
        else:
            self._body = json.dumps(payload).encode("utf-8")
        self._pos = 0

    def getcode(self):
        return self.status

    def read(self, n=-1):
        if n is None or n < 0:
            chunk = self._body[self._pos :]
            self._pos = len(self._body)
            return chunk
        chunk = self._body[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


class BrokerStub:
    def __init__(self, omit=None):
        self.omit = omit
        self.calls = []

    def __call__(self, call_id):
        self.calls.append(call_id)
        family = "openai" if call_id == "1" * 32 else "meta"
        attestation = {
            "ok": True,
            "state": "done",
            "review_tier": "top",
            "target_repo": FULL_REPO,
            "family": family,
            "head_sha": HEAD_SHA,
            "verdict": "APPROVE",
            "call_id": call_id,
            "author_family": "google",
        }
        if self.omit is not None:
            attestation.pop(self.omit, None)
        return attestation


AUTHOR_CALL_ID = '3' * 32
AUTHOR_FINISHED_AT = 1767225600.0
AUTHOR_COMMIT_DATE = '2026-01-02T00:00:00Z'


class AuthorBrokerStub:
    def __init__(self, family='google', target_branch='feature'):
        self.family = family
        self.target_branch = target_branch
        self.calls = []

    def __call__(self, call_id):
        self.calls.append(call_id)
        if call_id != AUTHOR_CALL_ID:
            return {'ok': False, 'error': 'unknown_call_id'}
        return {
            'ok': True,
            'id': call_id,
            'call_id': call_id,
            'state': 'done',
            'caller': 'sovworks-author',
            'target_repo': f'{OWNER}/{REPO}',
            'target_branch': self.target_branch,
            'head_sha': HEAD_SHA,
            'family': self.family,
            'finished_at': AUTHOR_FINISHED_AT,
        }


class FakeMergeRunner:
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, timeout=None):
        self.calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, MERGE_SHA + "\n", "")


class FakeGitHubOpener:
    def __init__(self, file_entries, checks=None):
        self.file_entries = file_entries
        if checks is None:
            checks = [
                {
                    "name": "ci",
                    "status": "completed",
                    "conclusion": "success",
                    "head_sha": HEAD_SHA,
                    "app": {"id": 15368},
                }
            ]
        self.checks = checks
        self.urls = []

    def open(self, request, timeout=None):
        url = getattr(request, "full_url", request)
        self.urls.append(url)
        path = urlparse(url).path
        if "/compare/" in path:
            return FakeResponse({"files": self.file_entries})
        if path.endswith("/files"):
            return FakeResponse(self.file_entries)
        if path.endswith("/check-runs"):
            return FakeResponse(
                {"total_count": len(self.checks), "check_runs": self.checks}
            )
        if '/commits/' in path:
            parts = [part for part in path.split('/') if part]
            if len(parts) >= 2 and parts[-2] == 'commits':
                return FakeResponse(
                    {
                        'sha': parts[-1],
                        'commit': {
                            'message': f'Subject\n\nSov-Author-Call-Id: {AUTHOR_CALL_ID}\n',
                            'committer': {'date': AUTHOR_COMMIT_DATE},
                        },
                    }
                )
        if "/pulls/" in path:
            return FakeResponse(
                {
                    "title": "Standard change",
                    "state": "open",
                    "draft": False,
                    "mergeable": True,
                    "changed_files": len(self.file_entries),
                    "head": {"sha": HEAD_SHA, "ref": "feature"},
                    "base": {"ref": "main", "sha": BASE_SHA},
                }
            )
        return FakeResponse({})


class FakeCheckRunsOpener:
    def __init__(self, check_runs):
        self.check_runs = check_runs
        self.urls = []

    def open(self, request, timeout=None):
        url = getattr(request, "full_url", request)
        self.urls.append(url)
        path = urlparse(url).path
        if "/compare/" in path:
            return FakeResponse({"files": [{"filename": "src/app.py", "status": "modified"}]})
        if path.endswith("/check-runs"):
            return FakeResponse(
                {
                    "total_count": len(self.check_runs),
                    "check_runs": self.check_runs,
                }
            )
        if "/pulls/" in path:
            return FakeResponse(
                {
                    "state": "open",
                    "draft": False,
                    "mergeable": True,
                    "changed_files": 1,
                    "head": {"sha": HEAD_SHA, "ref": "feature"},
                    "base": {"ref": "main", "sha": BASE_SHA},
                }
            )
        return FakeResponse(
            {"total_count": len(self.check_runs), "check_runs": self.check_runs}
        )


class TestGatePinFixes(unittest.TestCase):
    def _make_repo(self, content):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name) / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@example.com"],
            cwd=repo,
            check=True,
        )
        subprocess.run(
            ["git", "config", "user.name", "Test"], cwd=repo, check=True
        )
        target = repo / "test_sample.py"
        target.write_text(content, encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(
            ["git", "commit", "-q", "-m", "baseline"], cwd=repo, check=True
        )
        return repo, target

    def _scan(self, repo):
        return scan_tests(repo, base_ref="HEAD", repo=repo)

    def test_1a_except_raise_to_pass_is_blocking_new_finding(self):
        with self.subTest("new_except_pass"):
            baseline = (
                "import unittest\n"
                "\n"
                "class SampleTest(unittest.TestCase):\n"
                "    def test_value(self):\n"
                "        val = 0\n"
                "        try:\n"
                "            val = 1\n"
                "        except ValueError:\n"
                "            raise\n"
                "        self.assertEqual(val, 1)\n"
            )
            repo, target = self._make_repo(baseline)
            target.write_text(
                baseline.replace("            raise\n", "            pass\n"),
                encoding="utf-8",
            )
            result = self._scan(repo)
            self.assertIs(result["ok"], False)
            self.assertEqual(
                {f["rule"] for f in result["findings"]}, {"swallowed_exception"}
            )
        with self.subTest("preexisting_baseline_non_blocking"):
            baseline = (
                "import unittest\n"
                "\n"
                "class SampleTest(unittest.TestCase):\n"
                "    def test_old(self):\n"
                "        val = 0\n"
                "        try:\n"
                "            val = 1\n"
                "        except ValueError:\n"
                "            pass\n"
                "        self.assertEqual(val, 1)\n"
                "\n"
                "    def test_new(self):\n"
                "        x = 1\n"
                "        expected = 1\n"
                "        self.assertEqual(x, expected)\n"
            )
            repo, target = self._make_repo(baseline)
            modified = baseline.replace(
                "    def test_new(self):\n        x = 1\n",
                "    def test_new(self):\n        x = 2\n",
            ).replace(
                "        expected = 1\n        self.assertEqual(x, expected)\n",
                "        expected = 2\n        self.assertEqual(x, expected)\n",
            )
            target.write_text(modified, encoding="utf-8")
            result = self._scan(repo)
            self.assertIs(result["ok"], True)
            self.assertEqual(result["findings"], [])
            self.assertEqual(result["baseline_count"], 1)
            self.assertEqual(
                {f["rule"] for f in result["baseline_findings"]},
                {"swallowed_exception"},
            )

    def test_1b_multiline_tautological_assertion_edit_is_blocking(self):
        baseline = (
            "import unittest\n"
            "\n"
            "class SampleTest(unittest.TestCase):\n"
            "    def test_value(self):\n"
            "        x = 1\n"
            "        expected = 1\n"
            "        self.assertEqual(\n"
            "            x,\n"
            "            expected,\n"
            "        )\n"
        )
        repo, target = self._make_repo(baseline)
        modified = (
            "import unittest\n"
            "\n"
            "class SampleTest(unittest.TestCase):\n"
            "    def test_value(self):\n"
            "        x = 1\n"
            "        expected = 1\n"
            "        self.assertEqual(\n"
            "            x,\n"
            "            x,\n"
            "        )\n"
        )
        target.write_text(modified, encoding="utf-8")
        result = self._scan(repo)
        self.assertIs(result["ok"], False)
        self.assertEqual(
            {f["rule"] for f in result["findings"]},
            {"tautological_or_dead_branch"},
        )

    def test_1c_pure_deletion_removing_last_assertion_is_blocking(self):
        baseline = (
            "import unittest\n"
            "\n"
            "class SampleTest(unittest.TestCase):\n"
            "    def test_value(self):\n"
            "        x = 1\n"
            "        expected = 1\n"
            "        self.assertEqual(x, expected)\n"
        )
        repo, target = self._make_repo(baseline)
        modified = (
            "import unittest\n"
            "\n"
            "class SampleTest(unittest.TestCase):\n"
            "    def test_value(self):\n"
            "        x = 1\n"
            "        expected = 1\n"
        )
        target.write_text(modified, encoding="utf-8")
        result = self._scan(repo)
        self.assertIs(result["ok"], False)
        self.assertIn(
            "zero_assertions", {f["rule"] for f in result["findings"]}
        )

    def test_1c_pass_replacing_last_assertion_is_blocking(self):
        baseline = (
            "import unittest\n"
            "\n"
            "class SampleTest(unittest.TestCase):\n"
            "    def test_value(self):\n"
            "        x = 1\n"
            "        expected = 1\n"
            "        self.assertEqual(x, expected)\n"
        )
        repo, target = self._make_repo(baseline)
        modified = baseline.replace(
            "        self.assertEqual(x, expected)\n", "        pass\n"
        )
        target.write_text(modified, encoding="utf-8")
        result = self._scan(repo)
        self.assertIs(result["ok"], False)
        self.assertIn(
            "zero_assertions", {f["rule"] for f in result["findings"]}
        )


class TestMergeProtectedRename(unittest.TestCase):
    def _run(self, file_entries, human_approval=None, policy=None):
        runner = FakeMergeRunner()
        opener = FakeGitHubOpener(file_entries)
        if policy is None:
            policy = make_policy()
        result = run_merge_job(
            owner=OWNER,
            repo=REPO,
            pr=PR,
            head_sha=HEAD_SHA,
            policy=policy,
            approvals=make_approvals(),
            github_token="token",
            broker_fetch_fn=BrokerStub(),
            author_broker_fetch_fn=AuthorBrokerStub(),
            opener=opener,
            required_checks=None,
            human_approval=human_approval,
            dry_run=False,
            now=NOW,
            merge_runner=runner,
        )
        return result, runner

    def test_2_protected_to_unprotected_rename_approval_lifecycle(self):
        entries = [
            {
                "filename": "docs/ci.yml",
                "previous_filename": ".github/workflows/ci.yml",
                "status": "renamed",
            }
        ]
        with self.subTest("without_approval_blocked"):
            result, runner = self._run(entries, human_approval=None)
            self.assertIs(result.get("merged"), False)
            self.assertEqual(
                result.get("blocked_reason"), "protected_path_requires_approval"
            )
            self.assertEqual(runner.calls, [])
        with self.subTest("with_both_paths_digest_merges"):
            approval = make_human_approval(
                [".github/workflows/ci.yml", "docs/ci.yml"]
            )
            result, runner = self._run(entries, human_approval=approval)
            self.assertIs(result.get("merged"), True)
            self.assertEqual(result.get("merge_sha"), MERGE_SHA)
            self.assertEqual(len(runner.calls), 1)
        with self.subTest("digest_missing_previous_blocked"):
            approval = make_human_approval(["docs/ci.yml"])
            result, runner = self._run(entries, human_approval=approval)
            self.assertIs(result.get("merged"), False)
            self.assertEqual(
                result.get("blocked_reason"), "protected_path_requires_approval"
            )
            self.assertEqual(runner.calls, [])

    def test_2_unprotected_to_protected_rename_approval_lifecycle(self):
        entries = [
            {
                "filename": ".github/workflows/ci.yml",
                "previous_filename": "docs/ci.yml",
                "status": "renamed",
            }
        ]
        with self.subTest('without_approval_blocked'):
            result, runner = self._run(entries, human_approval=None)
            self.assertIs(result.get('merged'), False)
            self.assertEqual(result.get('blocked_reason'), 'protected_path_requires_approval')
            self.assertEqual(runner.calls, [])
        with self.subTest("with_both_paths_digest_merges"):
            approval = make_human_approval(
                ["docs/ci.yml", ".github/workflows/ci.yml"]
            )
            result, runner = self._run(entries, human_approval=approval)
            self.assertIs(result.get("merged"), True)
            self.assertEqual(result.get("merge_sha"), MERGE_SHA)
            self.assertEqual(len(runner.calls), 1)
        with self.subTest("digest_missing_previous_blocked"):
            approval = make_human_approval([".github/workflows/ci.yml"])
            result, runner = self._run(entries, human_approval=approval)
            self.assertIs(result.get("merged"), False)
            self.assertEqual(
                result.get("blocked_reason"), "protected_path_requires_approval"
            )
            self.assertEqual(runner.calls, [])


class TestPrPickerOrdering(unittest.TestCase):
    def _pr(self):
        return {
            "number": 49,
            "state": "open",
            "draft": False,
            "labels": [{"name": AUTO_LABEL}],
            "head": {"sha": HEAD_SHA, "ref": "feature"},
            "base": {"sha": BASE_SHA},
            "updated_at": "2026-12-05T16:45:00Z",
            "user": {"login": "sovworks-author[bot]"},
        }

    def _review_check(self):
        return {
            "id": 1,
            "name": REVIEW_CHECK_NAME,
            "head_sha": HEAD_SHA,
            "status": "completed",
            "conclusion": "failure",
            "started_at": "2026-12-05T05:23:00Z",
            "completed_at": "2026-12-05T05:24:00Z",
            "app": {"id": REVIEW_APP_ID},
            "output": {
                "title": f"{REVIEW_CHECK_NAME}: REWORK",
                "summary": f"head_sha: {HEAD_SHA}\nverdict: REWORK\ncode: ci_not_green\n",
            },
        }

    def _ci_run(self, run_id, status, conclusion, started_at, completed_at):
        return {
            "id": run_id,
            "name": "test-pg17",
            "head_sha": HEAD_SHA,
            "status": status,
            "conclusion": conclusion,
            "started_at": started_at,
            "completed_at": completed_at,
            "app": {"id": 100001},
        }

    def _check(self, ci_runs, required_ci_checks):
        opener = FakeCheckRunsOpener([self._review_check()] + ci_runs)
        has_current = has_current_review_check(
            OWNER,
            REPO,
            HEAD_SHA,
            github_token="token",
            opener=opener,
            required_ci_checks=required_ci_checks,
        )
        opener2 = FakeCheckRunsOpener([self._review_check()] + ci_runs)
        candidates = pick_review_candidates(
            OWNER,
            REPO,
            [self._pr()],
            github_token="token",
            opener=opener2,
            required_ci_checks=required_ci_checks,
        )
        return has_current, [c["pr"] for c in candidates]

    def test_3_in_progress_rerun_not_stale_by_completion_time(self):
        ci_runs = [
            self._ci_run(
                100,
                "completed",
                "success",
                "2026-12-05T16:40:00Z",
                "2026-12-05T16:43:42Z",
            ),
            self._ci_run(
                101, "in_progress", None, "2026-12-05T16:41:00Z", None
            ),
        ]
        for required in (None, ["test-pg17"]):
            with self.subTest(required_ci_checks=required):
                has_current, prs = self._check(ci_runs, required)
                self.assertIs(has_current, True)
                self.assertEqual(prs, [])

    def test_3_queued_rerun_not_stale(self):
        ci_runs = [
            self._ci_run(
                100,
                "completed",
                "success",
                "2026-12-05T16:40:00Z",
                "2026-12-05T16:43:42Z",
            ),
            self._ci_run(102, "queued", None, None, None),
        ]
        for required in (None, ["test-pg17"]):
            with self.subTest(required_ci_checks=required):
                has_current, prs = self._check(ci_runs, required)
                self.assertIs(has_current, True)
                self.assertEqual(prs, [])

    def test_3_newer_green_run_wins_over_older_failure(self):
        ci_runs = [
            self._ci_run(
                100,
                "completed",
                "failure",
                "2026-12-05T16:40:00Z",
                "2026-12-05T16:45:00Z",
            ),
            self._ci_run(
                101,
                "completed",
                "success",
                "2026-12-05T16:41:00Z",
                "2026-12-05T16:44:00Z",
            ),
        ]
        for required in (None, ["test-pg17"]):
            with self.subTest(required_ci_checks=required):
                has_current, prs = self._check(ci_runs, required)
                self.assertIs(has_current, False)
                self.assertEqual(prs, [49])


class TestTwoFamilyAttestation(unittest.TestCase):
    def _verify(self, omit):
        return verify_two_family_approves(
            make_approvals(),
            target_repo=FULL_REPO,
            head_sha=HEAD_SHA,
            broker_fetch_fn=BrokerStub(omit=omit),
        )

    def test_4_missing_head_sha_invalid(self):
        result = self._verify("head_sha")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["reason"], "invalid_attestation")
        with self.subTest("complete_attestations_pass"):
            result = self._verify(None)
            self.assertIs(result["ok"], True)
            self.assertEqual(result["reason"], "two_family_approves")

    def test_4_missing_verdict_invalid(self):
        result = self._verify("verdict")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["reason"], "invalid_attestation")

    def test_4_missing_call_id_invalid(self):
        result = self._verify("call_id")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["reason"], "invalid_attestation")


class TestMandatoryRequiredChecks(unittest.TestCase):
    def test_5_verify_ci_green_none_required_checks(self):
        checks = [
            {
                "name": "ci",
                "status": "completed",
                "conclusion": "success",
                "head_sha": HEAD_SHA,
            }
        ]
        result = verify_ci_green(
            checks, head_sha=HEAD_SHA, required_checks=None
        )
        self.assertIs(result["ok"], False)
        self.assertEqual(result["reason"], "missing_required_checks")

    def test_5_verify_ci_green_empty_required_checks(self):
        checks = [
            {
                "name": "ci",
                "status": "completed",
                "conclusion": "success",
                "head_sha": HEAD_SHA,
            }
        ]
        result = verify_ci_green(checks, head_sha=HEAD_SHA, required_checks=[])
        self.assertIs(result["ok"], False)
        self.assertEqual(result["reason"], "missing_required_checks")

    def test_5_run_merge_job_missing_required_checks_blocked(self):
        runner = FakeMergeRunner()
        opener = FakeGitHubOpener([{"filename": "sov_qa/x.py", "status": "modified"}])
        policy = make_policy(include_required_checks=False)
        result = run_merge_job(
            owner=OWNER,
            repo=REPO,
            pr=PR,
            head_sha=HEAD_SHA,
            policy=policy,
            approvals=make_approvals(),
            github_token="token",
            broker_fetch_fn=BrokerStub(),
            author_broker_fetch_fn=AuthorBrokerStub(),
            opener=opener,
            required_checks=None,
            human_approval=None,
            dry_run=False,
            now=NOW,
            merge_runner=runner,
        )
        self.assertIs(result.get("merged"), False)
        self.assertEqual(result.get("blocked_reason"), "missing_required_checks")
        self.assertEqual(runner.calls, [])

    def test_5_run_merge_job_reads_required_checks_from_policy(self):
        with self.subTest("policy_required_checks_enforced_missing_check"):
            runner = FakeMergeRunner()
            opener = FakeGitHubOpener(
                [{"filename": "sov_qa/x.py", "status": "modified"}]
            )
            policy = make_policy()
            policy["required_checks"] = ["ci", "lint"]
            result = run_merge_job(
                owner=OWNER,
                repo=REPO,
                pr=PR,
                head_sha=HEAD_SHA,
                policy=policy,
                approvals=make_approvals(),
                github_token="token",
                broker_fetch_fn=BrokerStub(),
                author_broker_fetch_fn=AuthorBrokerStub(),
                opener=opener,
                required_checks=None,
                human_approval=None,
                dry_run=False,
                now=NOW,
                merge_runner=runner,
            )
            self.assertIs(result.get("merged"), False)
            self.assertEqual(
                result.get("blocked_reason"),
                "required_check_missing_or_not_success",
            )
            self.assertEqual(runner.calls, [])
        with self.subTest("policy_required_checks_all_green_merges"):
            runner = FakeMergeRunner()
            opener = FakeGitHubOpener(
                [{"filename": "sov_qa/x.py", "status": "modified"}]
            )
            policy = make_policy()
            policy["required_checks"] = ["ci"]
            result = run_merge_job(
                owner=OWNER,
                repo=REPO,
                pr=PR,
                head_sha=HEAD_SHA,
                policy=policy,
                approvals=make_approvals(),
                github_token="token",
                broker_fetch_fn=BrokerStub(),
                author_broker_fetch_fn=AuthorBrokerStub(),
                opener=opener,
                required_checks=None,
                human_approval=None,
                dry_run=False,
                now=NOW,
                merge_runner=runner,
            )
            self.assertIs(result.get("merged"), True)
            self.assertEqual(result.get("merge_sha"), MERGE_SHA)
            self.assertEqual(len(runner.calls), 1)
        with self.subTest("standard_pr_allowed"):
            allowed = evaluate_merge_policy(
                FULL_REPO,
                PR,
                HEAD_SHA,
                ["sov_qa/x.py", "tests/test_x.py"],
                make_policy(),
                human_approval=None,
                now=NOW,
            )
            self.assertIs(allowed["allowed"], True)
            self.assertEqual(allowed["reason"], "standard_pr_allowed")


if __name__ == "__main__":
    unittest.main()
