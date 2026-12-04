import contextlib
import io
import json
import os
import subprocess
import traceback
import unittest
from unittest import mock

from sov_qa import pr_picker, run_job


OWNER = "test-owner"
REPO = "sov-agent"
FORBIDDEN_REPO = "gateway-checks"
PR = 42
HEAD_SHA = "1234567890abcdef1234567890abcdef12345678"
MERGED_SHA = "abcdef1234567890abcdef1234567890abcdef12"
GH_TOKEN = "gh-secret-token-001"
AGENT_TOKEN = "agent-secret-token-002"
MERGE_SECRET = "merge-output-secret-003"
ALL_SECRETS = (GH_TOKEN, AGENT_TOKEN, MERGE_SECRET)


def _fake_snapshot(owner, repo, pr, github_token=None, opener=None, api_base=None, allowed_hosts=None):
    return {"head_sha": HEAD_SHA, "files": ["src/app.py"], "labels": ["sovworks-auto"]}


def _fake_ci(owner, repo, head_sha, github_token=None, opener=None, api_base=None, allowed_hosts=None):
    return {"conclusion": "success", "run_head_sha": HEAD_SHA, "run_url": "https://example.invalid/runs/1"}


def _make_review(result):
    def _check(owner, repo, head_sha, github_token=None, check_name=None, review_app_id=None, require_success=None, opener=None, api_base=None, allowed_hosts=None):
        return result
    return _check


def _runner_returning(returncode, stdout, stderr=""):
    def _run(cmd, capture_output=None, text=None, timeout=None, check=None, shell=None):
        return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=stderr)
    return _run


def _runner_timeout(output=None, stderr=None):
    if output is None:
        output = (MERGE_SECRET + " " + GH_TOKEN + " " + AGENT_TOKEN).encode("utf-8")
    if stderr is None:
        stderr = MERGE_SECRET + " " + AGENT_TOKEN + " " + GH_TOKEN
    def _run(cmd, capture_output=None, text=None, timeout=None, check=None, shell=None):
        raise subprocess.TimeoutExpired(cmd, timeout if timeout is not None else 1, output=output, stderr=stderr)
    return _run


def _runner_timeout_str_output_bytes_stderr():
    return _runner_timeout(output=MERGE_SECRET + " " + AGENT_TOKEN + " " + GH_TOKEN, stderr=(MERGE_SECRET + " " + GH_TOKEN + " " + AGENT_TOKEN).encode("utf-8"))


def _handoff_patches(review_result=True, subprocess_runner=None):
    stack = contextlib.ExitStack()
    stack.enter_context(mock.patch.object(run_job, "fetch_pr_snapshot", _fake_snapshot))
    stack.enter_context(mock.patch.object(run_job, "fetch_ci_evidence", _fake_ci))
    stack.enter_context(mock.patch.object(pr_picker, "has_current_review_check", _make_review(review_result)))
    if subprocess_runner is not None:
        stack.enter_context(mock.patch.object(run_job.subprocess, "run", subprocess_runner))
    return stack


def _make_autopilot():
    def _autopilot(*, owner, repo, pr, github_token, sov_agent_token, dry_run, expected_head_sha, merge_fn, api_base=None, allowed_hosts=None, opener=None):
        merge_fn(owner=owner, repo=repo, pr=pr, head_sha=expected_head_sha, dry_run=False)
        return {"ok": True, "done": True, "action": "merged", "head_sha": expected_head_sha, "merged_sha": MERGED_SHA}
    return _autopilot


def _autopilot_review_missing(*, owner, repo, pr, github_token, sov_agent_token, dry_run, expected_head_sha, merge_fn=None, api_base=None, allowed_hosts=None, opener=None):
    raise run_job.RunJobError("review_check_missing")


class TestMergeAttemptedReporting(unittest.TestCase):
    def _assert_no_secret_leakage(self, text):
        for secret in ALL_SECRETS:
            self.assertNotIn(secret, text)

    def _assert_no_exception_leakage(self, exc):
        formatted = "".join(traceback.format_exception(exc))
        self._assert_no_secret_leakage(formatted)
        self._assert_no_secret_leakage(str(exc))
        self._assert_no_secret_leakage(repr(exc.args))
        cause = getattr(exc, "__cause__", None)
        if cause is not None:
            self._assert_no_secret_leakage("".join(traceback.format_exception(cause)))
        context = getattr(exc, "__context__", None)
        if context is not None:
            self._assert_no_secret_leakage("".join(traceback.format_exception(context)))

    def _assert_attempted(self, exc, code):
        self.assertEqual(str(exc), code)
        self.assertIs(exc.merge_attempted, True)
        self.assertEqual(exc.repo, REPO)
        self.assertEqual(exc.pr, PR)
        self.assertEqual(exc.head_sha, HEAD_SHA)
        self._assert_no_exception_leakage(exc)

    def _assert_main_attempted(self, payload, raw, err_raw, code):
        self.assertEqual(payload, {"ok": False, "done": False, "error": code, "merge_attempted": True, "repo": REPO, "pr": PR, "head_sha": HEAD_SHA})
        self.assertEqual(err_raw, "")
        self._assert_no_secret_leakage(raw)
        self._assert_no_secret_leakage(err_raw)

    def _run_main_merge_only(self, subprocess_runner):
        buf = io.StringIO()
        err_buf = io.StringIO()
        with _handoff_patches(review_result=True, subprocess_runner=subprocess_runner):
            with mock.patch.dict(os.environ, {"GITHUB_TOKEN": GH_TOKEN}, clear=False):
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err_buf):
                    rc = run_job.main(["--owner", OWNER, "--repo", REPO, "--pr", str(PR), "--merge-only", "--merge", "--no-deploy", "--no-sudo"])
        raw = buf.getvalue()
        err_raw = err_buf.getvalue()
        self.assertEqual(err_raw, "")
        self._assert_no_secret_leakage(raw)
        self._assert_no_secret_leakage(err_raw)
        payload = json.loads(raw.strip().splitlines()[-1])
        return rc, payload, raw, err_raw

    def _call_handoff(self, merge_runner, review_result=True):
        with _handoff_patches(review_result=review_result):
            return run_job.run_merge_handoff_for_pr(OWNER, REPO, PR, github_token=GH_TOKEN, dry_run=False, deploy_after_merge=False, merge_use_sudo=False, merge_runner=merge_runner)

    def _call_autonomous(self, merge_runner, autopilot=None):
        with mock.patch.object(run_job, "fetch_pr_snapshot", _fake_snapshot):
            with mock.patch.object(run_job, "run_pr_autopilot", autopilot or _make_autopilot()):
                return run_job.run_autonomous_pr_job(OWNER, REPO, PR, sov_agent_token=AGENT_TOKEN, github_token=GH_TOKEN, dry_run=False, deploy_after_merge=False, merge_use_sudo=False, merge_runner=merge_runner)

    def test_missing_merge_sha_api_and_main(self):
        for bad_stdout in ("", "not-a-sha", '{"merged_sha": "nope"}'):
            with self.subTest(bad_stdout=bad_stdout):
                with self.assertRaises(run_job.RunJobError) as caught:
                    self._call_handoff(_runner_returning(0, bad_stdout))
                self._assert_attempted(caught.exception, "missing_merge_sha")
                rc, payload, raw, err_raw = self._run_main_merge_only(_runner_returning(0, bad_stdout))
                self.assertEqual(rc, 1)
                self._assert_main_attempted(payload, raw, err_raw, "missing_merge_sha")

    def test_merge_execution_failed_api_and_main_no_secret_leakage(self):
        leaky = _runner_returning(2, MERGE_SECRET + " " + GH_TOKEN + " " + AGENT_TOKEN, stderr=MERGE_SECRET + " " + AGENT_TOKEN + " " + GH_TOKEN)
        with self.assertRaises(run_job.RunJobError) as caught:
            self._call_handoff(leaky)
        self._assert_attempted(caught.exception, "merge_execution_failed")
        rc, payload, raw, err_raw = self._run_main_merge_only(leaky)
        self.assertEqual(rc, 1)
        self._assert_main_attempted(payload, raw, err_raw, "merge_execution_failed")

    def test_merge_timeout_api_and_main(self):
        for timeout_runner in (_runner_timeout(), _runner_timeout_str_output_bytes_stderr()):
            with self.subTest(timeout_runner=timeout_runner):
                with self.assertRaises(run_job.RunJobError) as caught:
                    self._call_handoff(timeout_runner)
                self._assert_attempted(caught.exception, "merge_timeout")
                rc, payload, raw, err_raw = self._run_main_merge_only(timeout_runner)
                self.assertEqual(rc, 1)
                self._assert_main_attempted(payload, raw, err_raw, "merge_timeout")

    def test_autonomous_post_merge_failures(self):
        cases = (("missing_merge_sha", _runner_returning(0, "")), ("merge_execution_failed", _runner_returning(3, MERGE_SECRET + " " + AGENT_TOKEN + " " + GH_TOKEN, stderr=MERGE_SECRET + " " + AGENT_TOKEN + " " + GH_TOKEN)), ("merge_timeout", _runner_timeout()), ("merge_timeout", _runner_timeout_str_output_bytes_stderr()))
        for code, runner in cases:
            with self.subTest(code=code, runner=runner):
                with self.assertRaises(run_job.RunJobError) as caught:
                    self._call_autonomous(runner)
                self._assert_attempted(caught.exception, code)

    def test_pre_merge_refusals_are_not_merge_attempted(self):
        calls = []
        def _recording_runner(cmd, capture_output=None, text=None, timeout=None, check=None, shell=None):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout=MERGED_SHA, stderr="")
        with self.assertRaises(run_job.RunJobError) as caught:
            self._call_handoff(_recording_runner, review_result=False)
        self.assertEqual(str(caught.exception), "review_check_missing")
        self.assertIs(caught.exception.merge_attempted, False)
        self._assert_no_exception_leakage(caught.exception)
        self.assertEqual(calls, [])
        with self.assertRaises(run_job.RunJobError) as caught_forbidden:
            run_job.run_merge_handoff_for_pr(OWNER, FORBIDDEN_REPO, PR, github_token=GH_TOKEN, dry_run=False, deploy_after_merge=False, merge_runner=_recording_runner)
        self.assertEqual(str(caught_forbidden.exception), "forbidden_repo")
        self.assertIsNot(caught_forbidden.exception.merge_attempted, True)
        self._assert_no_exception_leakage(caught_forbidden.exception)
        with self.assertRaises(run_job.RunJobError) as caught_auto_forbidden:
            run_job.run_autonomous_pr_job(OWNER, FORBIDDEN_REPO, PR, sov_agent_token=AGENT_TOKEN, github_token=GH_TOKEN, dry_run=False, deploy_after_merge=False)
        self.assertEqual(str(caught_auto_forbidden.exception), "forbidden_repo")
        self.assertIsNot(caught_auto_forbidden.exception.merge_attempted, True)
        self._assert_no_exception_leakage(caught_auto_forbidden.exception)
        with self.assertRaises(run_job.RunJobError) as caught_auto_review:
            self._call_autonomous(_recording_runner, autopilot=_autopilot_review_missing)
        self.assertIsNot(caught_auto_review.exception.merge_attempted, True)
        self.assertEqual(caught_auto_review.exception.repo, None)
        self._assert_no_exception_leakage(caught_auto_review.exception)
        buf = io.StringIO()
        err_buf = io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": GH_TOKEN}, clear=False):
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err_buf):
                rc = run_job.main(["--owner", OWNER, "--repo", FORBIDDEN_REPO, "--pr", str(PR), "--merge-only", "--merge", "--no-deploy"])
        raw = buf.getvalue()
        err_raw = err_buf.getvalue()
        self.assertEqual(err_raw, "")
        self._assert_no_secret_leakage(raw)
        self._assert_no_secret_leakage(err_raw)
        payload = json.loads(raw.strip().splitlines()[-1])
        self.assertEqual(rc, 1)
        self.assertEqual(payload.get("error"), "forbidden_repo")
        self.assertIsNot(payload.get("merge_attempted"), True)


if __name__ == "__main__":
    unittest.main()
