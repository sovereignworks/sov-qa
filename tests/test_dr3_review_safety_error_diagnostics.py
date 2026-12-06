"""Exercise review and safety polling CLI failure diagnostics."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from sov_qa import review_job, safety_poll


OWNER = "sovereignworks"
REPO = "sov-agent"
PR = 42
HEAD = "a" * 40
BASE = "b" * 40
CALL_ID = "author-call-42"
AGENT_URL = "https://broker.example.invalid"
AGENT_TOKEN = "fake-agent-token-for-diagnostics-731"
REVIEW_TOKEN = "fake-review-token-for-diagnostics-852"
EXCEPTION_SECRET = "fake-exception-token-for-diagnostics-963"


class ReviewSafetyErrorDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        patches = self.enterContext(ExitStack())
        self.patch = lambda *args, **kwargs: patches.enter_context(patch(*args, **kwargs))
        self.token_file = self.patch(
            "pathlib.Path.read_text", autospec=True, side_effect=self.token_text
        )
        self.snapshot = {
            "head_sha": HEAD,
            "base_sha": BASE,
            "files": ["sov_agent_lite/probes.py"],
            "body": f"Sov-Author-Call-Id: {CALL_ID}",
            "head_commit_message": "",
            "head_ref": "sovworks/test",
            "updated_at": "2026-12-04T05:00:00Z",
        }
        self.patch("sov_qa.review_job.fetch_github_head_timestamp", return_value=2000000000.0)

    def token_text(self, path, *, encoding):
        self.assertEqual(encoding, "ascii")
        return {"agent.token": AGENT_TOKEN, "review.token": REVIEW_TOKEN}[path.name]

    def fail_review_token_read(self, path, *, encoding):
        if path.name == "review.token":
            raise OSError(EXCEPTION_SECRET)
        return self.token_text(path, encoding=encoding)

    def invoke(self, main, *, repo=REPO, extra=()):
        stdout = io.StringIO()
        stderr = io.StringIO()
        argv = [
            "--owner", OWNER, "--repo", repo, "--dry-run",
            "--sov-agent-token-file", "agent.token",
            "--review-app-token-file", "review.token",
            "--agent-url", AGENT_URL,
            *extra,
        ]
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(argv)
        for stream in (stdout.getvalue(), stderr.getvalue()):
            for secret in (AGENT_TOKEN, REVIEW_TOKEN, EXCEPTION_SECRET):
                self.assertNotIn(secret, stream)
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(status, 1)
        result = json.loads(stdout.getvalue())
        self.assertIs(result["ok"], False)
        return result

    def review_cli(self, *, repo=REPO):
        return self.invoke(review_job.main, repo=repo, extra=("--pr", str(PR)))

    def safety_cli(self):
        return self.invoke(
            safety_poll.main, extra=("--state-path", "poll-state.json", "--grace-s", "0")
        )

    def assert_diagnostic(self, result, code, step):
        self.assertEqual(result["error"], code)
        self.assertEqual(result["error_code"], code)
        self.assertEqual(result["step"], step)

    def mock_broker_404(self):
        opener = self.patch("sov_qa.review_job.urllib.request.build_opener").return_value

        def missing(request, *, timeout):
            self.assertGreater(timeout, 0)
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(request.get_header("Authorization"), "Bear" + "er " + AGENT_TOKEN)
            raise HTTPError(
                request.full_url, 404, EXCEPTION_SECRET, {},
                io.BytesIO(EXCEPTION_SECRET.encode("ascii")),
            )

        opener.open.side_effect = missing
        return opener

    def assert_broker_fallback(self, opener):
        base = f"{AGENT_URL}/v1/calls/{CALL_ID}"
        self.assertEqual(
            [call.args[0].full_url for call in opener.open.call_args_list],
            [f"{base}/attestation", base],
        )

    def prepare_safety_candidate(self):
        self.patch(
            "sov_qa.safety_poll.load_poll_state",
            return_value=safety_poll._empty_state(),
        )
        self.patch(
            "sov_qa.safety_poll.fetch_open_prs_with_etag",
            return_value={
                "status": 200,
                "not_modified": False,
                "etag": None,
                "prs": [{"number": PR, "head": {"sha": HEAD}}],
            },
        )
        self.patch(
            "sov_qa.safety_poll.pick_review_candidates",
            return_value=[{"owner": OWNER, "repo": REPO, "pr": PR, "head_sha": HEAD}],
        )

    def test_review_broker_404_prints_attestation_diagnostic(self):
        self.patch("sov_qa.review_job.fetch_pr_snapshot", return_value=self.snapshot)
        opener = self.mock_broker_404()
        self.assert_diagnostic(self.review_cli(), "author_attestation_failed", "author_attestation")
        self.assert_broker_fallback(opener)

    def test_review_missing_author_call_id(self):
        self.snapshot["body"] = "No call trailer"
        self.patch("sov_qa.review_job.fetch_pr_snapshot", return_value=self.snapshot)
        self.assert_diagnostic(self.review_cli(), "author_call_id_missing", "extract_author_call_id")

    def test_review_forbidden_repo(self):
        fetch = self.patch("sov_qa.review_job.fetch_pr_snapshot")
        result = self.review_cli(repo="gateway-checks")
        self.assertEqual(result["error"], "forbidden_repo")
        self.assertEqual(result["error_code"], "forbidden_repo")
        self.assertIn(result["step"], ("validate_args", "check_allowed_files"))
        if result["step"] == "validate_args":
            fetch.assert_not_called()

    def test_review_requires_opposite_family(self):
        self.patch("sov_qa.review_job.fetch_pr_snapshot", return_value=self.snapshot)
        self.patch("sov_qa.review_job.resolve_author_family_from_broker", return_value="family-a")
        self.patch("sov_qa.review_job.pinned_pack_dirs", return_value=(Path("review"), Path("governance")))
        self.patch(
            "sov_qa.review_job.run_pr_autopilot",
            return_value={"review": {"reviewer_family": "FAMILY-A", "reviewer_call_id": "review-call-42"}},
        )
        self.assert_diagnostic(self.review_cli(), "opposite_family_required", "run_review")

    def test_review_preserves_governance_diagnostics(self):
        self.patch("sov_qa.review_job.fetch_pr_snapshot", return_value=self.snapshot)
        self.patch("sov_qa.review_job.resolve_author_family_from_broker", return_value="family-a")
        self.patch("sov_qa.review_job.pinned_pack_dirs", return_value=(Path("review"), Path("governance")))
        autopilot = self.patch("sov_qa.review_job.run_pr_autopilot")
        for action, reason, tier in (
            ("escalate_to_mark", "tier3_mark", "tier3_mark"),
            ("governance_blocked", "governance_not_approved", "tier2_governance"),
        ):
            with self.subTest(action=action):
                autopilot.return_value = dict(done=False, action=action, reason=reason, tier=tier)
                result = self.review_cli()
                self.assert_diagnostic(result, action, "run_review")
                self.assertEqual(result["summary"], f"{action}: {reason}")

    def test_tier2_go_reviews_publish_two_approvals(self):
        self.snapshot["files"] = ["Makefile"]
        self.patch("sov_qa.review_job.fetch_pr_snapshot", return_value=self.snapshot)
        self.patch("sov_qa.review_job.resolve_author_family_from_broker", return_value="family-a")
        self.patch("sov_qa.review_job.pinned_pack_dirs", return_value=(Path("review"), Path("governance")))
        self.patch("sov_qa.review_job._second_review_families", return_value=("family-b", "family-c"))
        autopilot = self.patch(
            "sov_qa.review_job.run_pr_autopilot",
            side_effect=[
                dict(done=False, action="tier2_approved_manual_merge", tier="tier2_governance",
                     rm_verdict={"verdict": "GO"}, reviewer_family=family, reviewer_call_id=call_id)
                for family, call_id in (("family-b", "review-call-42"), ("family-c", "review-call-43"))
            ],
        )
        post = self.patch("sov_qa.review_job.post_review_check_run", side_effect=[{"id": 1}, {"id": 2}])
        result = review_job.run_review_job_for_pr(
            OWNER, REPO, PR, read_token=REVIEW_TOKEN, review_app_token=REVIEW_TOKEN,
            sov_agent_token=AGENT_TOKEN, agent_url=AGENT_URL,
        )

        self.assertIs(result["ok"], True)
        self.assertEqual(result["tier"], "two-family")
        self.assertEqual(autopilot.call_count, 2)
        self.assertEqual(autopilot.call_args.kwargs["reviewer_select"]["family"], "family-c")
        self.assertEqual(
            [(call.kwargs["verdict"], call.kwargs["reviewer_family"]) for call in post.call_args_list],
            [("APPROVE", "family-b"), ("APPROVE", "family-c")],
        )
        self.assertEqual(result["check_runs"], [{"id": 1}, {"id": 2}])

    def test_review_token_file_read_error(self):
        self.token_file.side_effect = self.fail_review_token_read
        self.assert_diagnostic(self.review_cli(), "review_token_failed", "load_tokens")

    def test_safety_poll_preserves_returned_dispatch_diagnostic(self):
        self.prepare_safety_candidate()
        dispatch = self.patch(
            "sov_qa.review_job.run_review_job_for_pr",
            return_value={
                "ok": False, "error_code": "author_attestation_failed",
                "step": "author_attestation", "summary": EXCEPTION_SECRET,
            },
        )
        result = self.safety_cli()
        dispatch.assert_called_once()
        self.assert_diagnostic(result, "author_attestation_failed", "author_attestation")
        self.assertEqual(len(result["dispatched"]), 1)
        self.assert_diagnostic(result["dispatched"][0], "author_attestation_failed", "author_attestation")

    def test_safety_poll_preserves_raised_dispatch_diagnostic(self):
        self.prepare_safety_candidate()
        failure = review_job.ReviewJobError("author_attestation_failed", step="author_attestation")
        failure.args = (EXCEPTION_SECRET,)
        dispatch = self.patch("sov_qa.review_job.run_review_job_for_pr", side_effect=failure)
        self.assert_diagnostic(self.safety_cli(), "author_attestation_failed", "author_attestation")
        dispatch.assert_called_once()

    def test_safety_poll_token_error(self):
        self.token_file.side_effect = OSError(EXCEPTION_SECRET)
        self.assert_diagnostic(self.safety_cli(), "read_token_failed", "load_tokens")

    def test_safety_poll_review_token_file_read_error(self):
        self.token_file.side_effect = self.fail_review_token_read
        self.assert_diagnostic(self.safety_cli(), "review_token_failed", "load_tokens")

    def test_safety_poll_state_read_error(self):
        self.patch("pathlib.Path.open", side_effect=OSError(EXCEPTION_SECRET))
        self.assert_diagnostic(self.safety_cli(), "poll_state_read_failed", "load_state")

    def test_safety_poll_fetch_error(self):
        self.patch("sov_qa.safety_poll.load_poll_state", return_value=safety_poll._empty_state())
        fetch = self.patch("sov_qa.safety_poll.fetch_open_prs_with_etag", side_effect=OSError(EXCEPTION_SECRET))
        self.assert_diagnostic(self.safety_cli(), "pr_fetch_failed", "fetch_open_prs")
        fetch.assert_called_once()


if __name__ == "__main__":
    unittest.main()
