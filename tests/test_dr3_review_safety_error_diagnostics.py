"""Exercise review and safety polling CLI failure diagnostics."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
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
                if action == "escalate_to_mark":
                    self.assertEqual(result["summary"], f"needs-mark ({action}): {reason}")
                    self.assertIs(result["needs_mark"], True)
                    self.assertIs(result["label_applied"], False)
                else:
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
                dict(done=False, ok=True, action="tier2_approved_manual_merge", tier="tier2_governance",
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

    def test_tier2_without_ok_posts_only_failure(self):
        self.snapshot["files"] = ["pyproject.toml"]
        self.patch("sov_qa.review_job.fetch_pr_snapshot", return_value=self.snapshot)
        self.patch("sov_qa.review_job.resolve_author_family_from_broker", return_value="family-a")
        self.patch("sov_qa.review_job.pinned_pack_dirs", return_value=(Path("review"), Path("governance")))
        autopilot = self.patch(
            "sov_qa.review_job.run_pr_autopilot",
            return_value=dict(action="tier2_approved_manual_merge", tier="tier2_governance",
                              rm_verdict="GO", reviewer_family="family-b", reviewer_call_id="review-call-42"),
        )
        post = self.patch("sov_qa.review_job.post_review_check_run", return_value={"id": 1})
        result = review_job.run_review_job_for_pr(
            OWNER, REPO, PR, read_token=REVIEW_TOKEN, review_app_token=REVIEW_TOKEN,
            sov_agent_token=AGENT_TOKEN, agent_url=AGENT_URL,
        )
        self.assertIs(result["ok"], False)
        autopilot.assert_called_once()
        post.assert_called_once()
        self.assertEqual(post.call_args.kwargs["verdict"], "ERROR")
        self.assertEqual(post.call_args.kwargs["payload"]["conclusion"], "failure")

    def test_second_family_must_succeed_before_any_approval_is_posted(self):
        self.snapshot["files"] = ["pyproject.toml"]
        self.patch("sov_qa.review_job.fetch_pr_snapshot", return_value=self.snapshot)
        self.patch("sov_qa.review_job.resolve_author_family_from_broker", return_value="family-a")
        self.patch("sov_qa.review_job.pinned_pack_dirs", return_value=(Path("review"), Path("governance")))
        self.patch("sov_qa.review_job._second_review_families", return_value=("family-c",))
        autopilot = self.patch("sov_qa.review_job.run_pr_autopilot")
        post = self.patch("sov_qa.review_job.post_review_check_run", return_value={"id": 1})
        first = dict(ok=True, action="tier2_approved_manual_merge", tier="tier2_governance",
                     rm_verdict="GO", reviewer_family="family-b", reviewer_call_id="review-call-42")
        cases = (
            ("rework", dict(first, rm_verdict="REWORK", reviewer_family="family-c",
                            reviewer_call_id="review-call-43"), "REWORK"),
            ("pending", dict(action="blocked", reason="ci_not_green", ci={"pending": True}), "ERROR"),
            ("unavailable", RuntimeError("review unavailable"), "ERROR"),
        )
        for outcome, second, expected_verdict in cases:
            with self.subTest(outcome=outcome):
                autopilot.reset_mock()
                post.reset_mock()
                autopilot.side_effect = [first, second]
                result = review_job.run_review_job_for_pr(
                    OWNER, REPO, PR, read_token=REVIEW_TOKEN, review_app_token=REVIEW_TOKEN,
                    sov_agent_token=AGENT_TOKEN, agent_url=AGENT_URL,
                )
                self.assertIs(result["ok"], False)
                self.assertEqual(autopilot.call_count, 2)
                post.assert_called_once()
                self.assertEqual(post.call_args.kwargs["verdict"], expected_verdict)
                self.assertEqual(post.call_args.kwargs["payload"]["conclusion"], "failure")

    def test_review_second_family_escalation_does_not_try_third_family(self):
        self.snapshot["files"] = ["pyproject.toml"]
        self.patch("sov_qa.review_job.fetch_pr_snapshot", return_value=self.snapshot)
        self.patch("sov_qa.review_job.resolve_author_family_from_broker", return_value="family-a")
        self.patch("sov_qa.review_job.pinned_pack_dirs", return_value=(Path("review"), Path("governance")))
        self.patch("sov_qa.review_job._second_review_families", return_value=("family-b", "family-c", "family-d"))
        first = dict(
            ok=True, action="tier2_approved_manual_merge", tier="tier2_governance",
            rm_verdict={"verdict": "GO"}, reviewer_family="family-b", reviewer_call_id="review-call-42",
        )
        autopilot = self.patch(
            "sov_qa.review_job.run_pr_autopilot",
            side_effect=[
                first,
                dict(ok=False, action="escalate_to_mark", reason="diff_truncated", tier="tier2_governance"),
                dict(first, reviewer_family="family-d", reviewer_call_id="review-call-44"),
            ],
        )
        post = self.patch("sov_qa.review_job.post_review_check_run", return_value={"id": 1})
        result = review_job.run_review_job_for_pr(
            OWNER, REPO, PR, read_token=REVIEW_TOKEN, review_app_token=REVIEW_TOKEN,
            sov_agent_token=AGENT_TOKEN, agent_url=AGENT_URL,
        )

        self.assertIs(result["ok"], False)
        self.assertEqual(result["error_code"], "diff_truncated")
        self.assertIs(result["needs_mark"], True)
        self.assertEqual(result["recommended_label"], "needs-mark")
        self.assertEqual(autopilot.call_count, 2)
        self.assertEqual(autopilot.call_args.kwargs["reviewer_select"]["family"], "family-c")
        self.assertNotIn("APPROVE", [call.kwargs["verdict"] for call in post.call_args_list])

    def test_second_review_publish_failure_posts_error_under_same_check_name(self):
        self.patch("sov_qa.review_job.fetch_pr_snapshot", return_value=self.snapshot)
        self.patch("sov_qa.review_job.resolve_author_family_from_broker", return_value="family-a")
        self.patch("sov_qa.review_job.pinned_pack_dirs", return_value=(Path("review"), Path("governance")))
        self.patch("sov_qa.review_job._second_review_families", return_value=("family-c",))
        self.patch(
            "sov_qa.review_job.run_pr_autopilot",
            side_effect=[
                dict(
                    ok=True, done=False, action="tier2_approved_manual_merge", tier="tier2_governance",
                    reviewer_family=family, reviewer_call_id=call_id,
                    rm_verdict={"verdict": "GO", "summary": "Approved"},
                )
                for family, call_id in (("family-b", "call-b"), ("family-c", "call-c"))
            ],
        )
        publish_error = RuntimeError("second post failed")
        post = self.patch(
            "sov_qa.review_job.post_review_check_run",
            side_effect=[{"id": 1}, publish_error, {"id": 2}],
        )

        with self.assertRaises(RuntimeError) as raised:
            review_job.run_review_job_for_pr(
                OWNER, REPO, PR, read_token=REVIEW_TOKEN, review_app_token=REVIEW_TOKEN,
                sov_agent_token=AGENT_TOKEN, agent_url=AGENT_URL,
            )

        self.assertIs(raised.exception, publish_error)
        first, second, fallback = [call.kwargs for call in post.call_args_list]
        self.assertEqual([first["verdict"], second["verdict"], fallback["verdict"]], ["APPROVE", "APPROVE", "ERROR"])
        self.assertEqual(fallback["check_name"], first["check_name"])
        self.assertEqual(fallback["payload"]["conclusion"], "failure")
        self.assertIn("second_review_publish_failed", fallback["summary"])

    def test_incomplete_diff_posts_failure_and_labels_needs_mark(self):
        self.patch("sov_qa.review_job.fetch_pr_snapshot", return_value=self.snapshot)
        self.patch("sov_qa.review_job.resolve_author_family_from_broker", return_value="family-a")
        self.patch("sov_qa.review_job.pinned_pack_dirs", return_value=(Path("review"), Path("governance")))
        autopilot = self.patch("sov_qa.review_job.run_pr_autopilot")
        post = self.patch("sov_qa.review_job.post_review_check_run", return_value={"id": 1})
        for reason in ("diff_truncated", "diff_patch_missing"):
            with self.subTest(reason=reason):
                label = Mock()
                post.reset_mock()
                autopilot.return_value = dict(
                    ok=False, action="escalate_to_mark", reason=reason, tier="tier2_governance",
                    needs_mark=True, recommended_label="needs-mark",
                )
                result = review_job.run_review_job_for_pr(
                    OWNER, REPO, PR, read_token=REVIEW_TOKEN, review_app_token=REVIEW_TOKEN,
                    sov_agent_token=AGENT_TOKEN, agent_url=AGENT_URL, label_fn=label,
                )
                self.assertIs(result["ok"], False)
                self.assert_diagnostic(result, reason, "run_review")
                self.assertIs(result["needs_mark"], True)
                self.assertEqual(result["recommended_label"], "needs-mark")
                self.assertIs(result["label_applied"], True)
                label.assert_called_once_with(OWNER, REPO, PR, add_labels=("needs-mark",))
                post.assert_called_once()
                self.assertEqual(post.call_args.kwargs["verdict"], "ERROR")
                self.assertEqual(post.call_args.kwargs["payload"]["conclusion"], "failure")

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


class ReviewAutopilotHandoffTests(unittest.TestCase):
    def test_review_tier2_unmocked_autopilot_handoff(self):
        patches = self.enterContext(ExitStack())
        repo_root = Path(__file__).resolve().parents[1]
        snapshot = {
            "head_sha": HEAD,
            "base_sha": BASE,
            "head_ref": "sovworks/test",
            "head_commit_message": "",
            "updated_at": "2026-12-04T05:00:00Z",
            "title": "Update project configuration",
            "body": f"Sov-Author-Call-Id: {CALL_ID}",
            "files": ["pyproject.toml"],
            "diff_excerpt": "pyproject.toml (modified)\n+x=1",
            "diff_truncated": False,
            "patchless_files": [],
        }
        patches.enter_context(patch("sov_qa.review_job.fetch_pr_snapshot", return_value=snapshot))
        patches.enter_context(patch("sov_qa.review_job.resolve_author_family_from_broker", return_value="family-a"))
        patches.enter_context(patch(
            "sov_qa.review_job.pinned_pack_dirs",
            return_value=(repo_root / "review_pack", repo_root / "governance_pack"),
        ))
        patches.enter_context(patch(
            "sov_qa.review_job._second_review_families", return_value=("family-a", "family-b", "family-c"),
        ))
        patches.enter_context(patch(
            "sov_qa.pr_autopilot.fetch_ci_evidence",
            return_value={"ok": True, "run_url": f"https://github.com/{OWNER}/{REPO}/actions/runs/1"},
        ))

        def review(_context, *, select, **_kwargs):
            family = select.get("family", "family-b")
            return {"ok": True, "verdict": "GO", "reviewer_family": family, "reviewer_call_id": f"review-{family}"}

        skill = patches.enter_context(patch("sov_qa.pr_autopilot.review_with_skill", side_effect=review))
        post = patches.enter_context(patch(
            "sov_qa.review_job.post_review_check_run", side_effect=[{"id": 1}, {"id": 2}],
        ))
        response = Mock(headers={})
        response.getcode.return_value = 200
        response.read.return_value = b'{"check_suites": []}'
        opener = Mock()
        opener.open.return_value = response
        result = review_job.run_review_job_for_pr(
            OWNER, REPO, PR, read_token=REVIEW_TOKEN, review_app_token=REVIEW_TOKEN,
            sov_agent_token=AGENT_TOKEN, agent_url=AGENT_URL, opener=opener,
        )

        self.assertIs(result["ok"], True, result)
        self.assertEqual(result["tier"], "two-family")
        self.assertEqual(skill.call_count, 2)
        self.assertEqual(skill.call_args.kwargs["select"]["family"], "family-c")
        self.assertEqual(
            [(call.kwargs["verdict"], call.kwargs["reviewer_family"]) for call in post.call_args_list],
            [("APPROVE", "family-b"), ("APPROVE", "family-c")],
        )


if __name__ == "__main__":
    unittest.main()
