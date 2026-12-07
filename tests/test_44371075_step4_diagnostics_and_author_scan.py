"""Story 44371075 regressions. Live HTTP is replaced with in-memory responses."""

import contextlib
import io
import json
import unittest
import urllib.error
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from sov_qa import author_job, governance_runner, review_job, rm_skill_runner


OWNER = "sovereignworks"
REPO = "sov-qa"
PR = 23
HEAD = "a" * 40
BASE = "b" * 40
READ_TOKEN = "test-github-read-secret"
REVIEW_TOKEN = "test-github-review-secret"
AGENT_TOKEN = "test-broker-caller-secret"
AGENT_URL = "https://broker.example.invalid"


class Response(io.BytesIO):
    def __init__(self, request, status, value):
        super().__init__(json.dumps(value).encode("utf-8"))
        self.status = status
        self.headers = {"Content-Type": "application/json"}
        self.url = request.full_url

    def getcode(self):
        return self.status

    def geturl(self):
        return self.url


class Opener:
    def __init__(self, handler):
        self.handler = handler

    def open(self, request, timeout=None):
        return self.handler(request)

    __call__ = open


def forbidden(request):
    body = {"error": "forbidden", "detail": f"Bearer {AGENT_TOKEN} {AGENT_URL}/v1/calls"}
    raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, io.BytesIO(json.dumps(body).encode()))


def refused(request):
    raise ConnectionRefusedError(f"dial failed {AGENT_URL}/v1/calls {AGENT_TOKEN}")


class AuthorScanTests(unittest.TestCase):
    def test_unreadable_repo_is_skipped(self):
        agile = Mock()
        agile.list_ready_stories.return_value = []
        story = {"id": 44371075}
        seen = []

        def request(method, url, token, **kwargs):
            self.assertEqual(method, "GET")
            repo = urlsplit(url).path.split("/")[-2]
            seen.append(repo)
            if repo == "sov-canary":
                raise urllib.error.HTTPError(url, 404, f"missing {token} {AGENT_TOKEN}", {}, None)
            return 200, {}, []

        with (
            patch.object(author_job, "scoped_read_token", return_value=contextlib.nullcontext(READ_TOKEN)),
            patch.object(author_job, "_request", side_effect=request),
            patch.object(author_job, "find_rework_candidates", return_value=[]) as scan,
            patch.object(author_job, "pick_next_stories", return_value=[story]) as pick,
            patch.object(author_job, "_story_target_repo", return_value=REPO),
            patch.object(author_job, "run_story_authoring", return_value={"ok": True}) as author,
        ):
            result = author_job.run_author_job(
                owner=OWNER, repos=[REPO, "sov-canary"], agile_client=agile,
                agent_url=AGENT_URL, sov_agent_token=AGENT_TOKEN, dry_run=False,
            )
        self.assertEqual(seen, [REPO, "sov-canary"])
        self.assertEqual([call.args[1] for call in scan.call_args_list], [REPO])
        self.assertEqual(pick.call_args.kwargs["allowed_repos"], [REPO])
        self.assertEqual(author.call_args.kwargs["repo"], REPO)
        self.assertTrue(result["ok"])
        self.assertEqual(result["selected"], 1)
        self.assertEqual(len(result["skipped_repos"]), 1)
        skipped = result["skipped_repos"][0]
        self.assertEqual(skipped["repo"], "sov-canary")
        self.assertIn("404", skipped["error"])
        self.assertNotIn(READ_TOKEN, skipped["error"])
        self.assertNotIn(AGENT_TOKEN, skipped["error"])

    def test_all_unreadable_repos_fail_author_job(self):
        agile = Mock()
        agile.list_ready_stories.return_value = []
        repos = [REPO, "sov-canary"]

        def request(method, url, token, **kwargs):
            self.assertEqual(method, "GET")
            self.assertTrue(urlsplit(url).path.endswith("/pulls"))
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

        with (
            patch.object(author_job, "scoped_read_token", return_value=contextlib.nullcontext(READ_TOKEN)),
            patch.object(author_job, "_request", side_effect=request) as read,
            patch.object(author_job, "find_rework_candidates") as scan,
            patch.object(author_job, "pick_next_stories") as pick,
            patch.object(author_job, "run_story_authoring") as author,
        ):
            result = author_job.run_author_job(
                owner=OWNER, repos=repos, agile_client=agile,
                agent_url=AGENT_URL, sov_agent_token=AGENT_TOKEN, dry_run=False,
            )
        self.assertIs(result["ok"], False)
        self.assertEqual(result["error_code"], "all_repos_unreadable")
        self.assertEqual([entry["repo"] for entry in result["skipped_repos"]], repos)
        self.assertEqual(read.call_count, len(repos))
        scan.assert_not_called()
        pick.assert_not_called()
        author.assert_not_called()

    def test_main_generic_failure_retains_scrubbed_detail(self):
        stdout = io.StringIO()
        env = {
            "AGILE_API_URL": "https://agile.example.invalid",
            "AGILE_API_TOKEN": READ_TOKEN,
            "AGILE_URL": "https://agile.example.invalid",
            "AGILE_TOKEN": READ_TOKEN,
            "SOVWORKS_AGENT_URL": AGENT_URL,
            "SOV_AGENT_TOKEN": AGENT_TOKEN,
        }
        with (
            patch.dict("os.environ", env),
            patch.object(author_job, "AgileClient"),
            patch.object(author_job, "run_author_job", side_effect=RuntimeError(f"backend offline {AGENT_TOKEN}")) as run,
            contextlib.redirect_stdout(stdout),
        ):
            status = author_job.main([])
        run.assert_called_once()
        self.assertEqual(status, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["error_code"], "author_job_failed")
        self.assertIn("RuntimeError: backend offline", result["detail"])
        self.assertNotIn(AGENT_TOKEN, stdout.getvalue())


class ReviewDiagnosticsTests(unittest.TestCase):
    def test_broker_request_diagnostics(self):
        prompt = "Review forbidden_repo diff check."
        for handler, expected in (
            (forbidden, ("http_refused:403", "forbidden")),
            (refused, ("service_request_failed", "ConnectionRefusedError", "dial failed")),
        ):
            with self.subTest(handler=handler.__name__):
                with self.assertRaises(rm_skill_runner.ReviewSkillError) as raised:
                    rm_skill_runner.call_sov_agent(
                        base_url=AGENT_URL, token=AGENT_TOKEN, prompt=prompt,
                        select={"review_tier": "top"}, timeout_s=2.0,
                        opener=Opener(handler), api_mode="v1",
                    )
                error = str(raised.exception)
                for part in expected:
                    self.assertIn(part, error)
                self.assertNotIn(AGENT_TOKEN, error)
                self.assertNotIn(AGENT_URL, error)
                self.assertNotIn(prompt, error)

    def test_http_error_extractor_rejects_html_and_nested_values(self):
        extract = rm_skill_runner._extract_http_error_detail
        self.assertEqual(extract(b"<!doctype html><p>internal page</p>", AGENT_TOKEN), "")

        detail = extract(("request denied: Bear" + "er abc\x00def").encode("utf-8"), AGENT_TOKEN)
        self.assertIn("request denied", detail)
        self.assertNotIn("abc", detail)
        self.assertNotIn("def", detail)

        detail = extract(
            "request denied: Bear\u200ber secret999 https\u200b://evil.invalid/x".encode("utf-8"),
            AGENT_TOKEN,
        )
        self.assertIn("request denied", detail)
        self.assertNotIn("secret999", detail)
        self.assertNotIn("evil.invalid", detail)

        detail = extract("Bear\u200ber abc\x00def".encode("utf-8"), AGENT_TOKEN)
        self.assertNotIn("abc", detail)
        self.assertNotIn("def", detail)

        detail = extract("https\u200b://evil.invalid/\x00secret".encode("utf-8"), AGENT_TOKEN)
        self.assertNotIn("evil.invalid", detail)
        self.assertNotIn("secret", detail)
        self.assertEqual(extract(b'{"message":{"private":"ignore"},"error_code":"denied"}', AGENT_TOKEN), "denied")
        self.assertEqual(extract(b"network\x00\n  refused https://example.invalid/path", AGENT_TOKEN), "network refused")

    def test_call_rejects_excluded_selected_family(self):
        broker = Mock()
        with self.assertRaisesRegex(rm_skill_runner.ReviewSkillError, "^invalid_selection$"):
            rm_skill_runner.call_sov_agent(
                base_url=AGENT_URL, token=AGENT_TOKEN, prompt="Review.",
                select={"family": "openai"}, exclude_families=("openai",),
                opener=Opener(broker),
            )
        broker.assert_not_called()

    def test_call_rejects_different_served_family(self):
        def broker(request):
            self.assertEqual(json.loads(request.data)["select"]["family"], "google")
            return Response(request, 200, {
                "id": "1" * 32, "state": "done", "family": "meta", "answer": "ok",
            })

        with self.assertRaisesRegex(rm_skill_runner.ReviewSkillError, "^reviewer_family_changed$"):
            rm_skill_runner.call_sov_agent(
                base_url=AGENT_URL, token=AGENT_TOKEN, prompt="Review.",
                select={"family": "google"}, opener=Opener(broker),
            )

    def test_step4_result_classification(self):
        for detail, code in (
            ("http_refused:403: forbidden", "http_refused"),
            ("service_request_failed:ConnectionRefusedError: dial failed", "service_request_failed"),
            ("review_timeout", "review_timeout"),
            ("evidence_truncated: evidence too large", "evidence_truncated"),
            ("invalid_selection", "invalid_selection"),
            ("opposite_family_required", "review_failed"),
            ("unknown broker error", "review_failed"),
        ):
            with self.subTest(code=code):
                result = {"rm": {"ok": False, "error": detail}}
                self.assertEqual(review_job._extract_step4_error(result), (code, detail))
                self.assertIsNone(review_job._extract_step4_error(dict(result, reviewer_call_id="known")))


class ReviewPipelineTests(unittest.TestCase):
    def run_job(self, broker, *, diff="+test change", label_status=200, dry_run=False, author_family="anthropic"):
        posted = {}
        checks_url = "https://github.com/sovereignworks/sov-qa/actions/runs/1"
        filename = "sov_qa/governance_runner.py"
        sha_pair = {"head_sha": HEAD, "base_sha": BASE}
        snapshot = dict(
            sha_pair, title="Tier two regression", body="", state="open", draft=False,
            files=[filename], diff_excerpt=diff[:16000], diff_truncated=len(diff) > 16000, patchless_files=[],
            head={"sha": HEAD, "ref": "fix/story-44371075"}, base={"sha": BASE},
        )
        commit = {
            "sha": HEAD,
            "commit": {
                "message": "fix: test\n\nSov-Author-Call-Id: " + "c" * 32,
                "committer": {"date": "2026-12-06T20:00:00Z"},
            },
        }

        def github(request):
            path = urlsplit(request.full_url).path
            if path.endswith("/labels") and request.get_method() == "POST":
                posted.setdefault("labels", []).append(json.loads(request.data))
                if label_status == 403:
                    raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, io.BytesIO(b"{}"))
                return Response(request, label_status, [{"name": "needs-mark"}])
            if path.endswith("/check-runs") and request.get_method() == "POST":
                payload = json.loads(request.data)
                posted.setdefault("checks", []).append(payload)
                return Response(request, 201, dict(payload, id=1))
            if path.endswith(f"/pulls/{PR}"):
                return Response(request, 200, snapshot)
            if path.endswith(f"/pulls/{PR}/files"):
                return Response(request, 200, [{"filename": filename, "status": "modified", "patch": diff}])
            if path.endswith(f"/commits/{HEAD}"):
                return Response(request, 200, commit)
            if path.endswith(f"/pulls/{PR}/commits"):
                return Response(request, 200, [commit])
            if path.endswith("/check-runs"):
                return Response(request, 200, {"total_count": 1, "check_runs": [
                    {
                        "name": "test", "status": "completed", "conclusion": "success", "head_sha": HEAD,
                        "app": {"id": 15368},
                        "html_url": checks_url,
                    },
                ]})
            if path.endswith("/check-suites"):
                return Response(request, 200, {"check_suites": [{"head_sha": HEAD, "created_at": "2026-12-06T20:00:00Z"}]})
            if path.endswith("/status"):
                return Response(request, 200, {"state": "success", "statuses": []})
            if path.endswith("/actions/runs"):
                return Response(request, 200, {"total_count": 1, "workflow_runs": [
                    {
                        "id": 1, "name": "CI", "head_sha": HEAD, "status": "completed", "conclusion": "success",
                        "html_url": checks_url,
                    },
                ]})
            self.fail(f"Unexpected GitHub request {request.get_method()} {path}")

        agent = Mock(side_effect=broker)
        opener = Opener(github)
        result = review_job.run_review_job_for_pr(
            owner=OWNER, repo=REPO, pr=PR, read_token=READ_TOKEN,
            review_app_token=REVIEW_TOKEN, sov_agent_token=AGENT_TOKEN,
            agent_url=AGENT_URL, opener=opener, agent_opener=Opener(agent),
            author_attestation_fn=lambda *args, **kwargs: author_family,
            dry_run=dry_run, label_fn=None,
        )
        return result, posted, agent

    def test_round_one_preserves_step4_failure_in_result_and_check(self):
        for broker, code, detail in (
            (forbidden, "http_refused", ("403", "forbidden")),
            (refused, "service_request_failed", ("ConnectionRefusedError", "dial failed")),
        ):
            with self.subTest(code=code):
                result, posted, agent = self.run_job(broker)
                self.assertEqual(result["error_code"], code)
                summary = posted["checks"][0]["output"]["summary"]
                for fragment in detail:
                    self.assertIn(fragment, result["error_detail"])
                    self.assertIn(fragment, summary)
                for secret in (AGENT_TOKEN, READ_TOKEN, REVIEW_TOKEN, AGENT_URL):
                    self.assertNotIn(secret, json.dumps((result, posted)))
                agent.assert_called()

    def test_round_two_selects_second_family_through_real_rm_skill_runner(self):
        requests = []
        run_url = "https://github.com/sovereignworks/sov-qa/actions/runs/1"
        rounds = [
            ("meta", "1" * 32, "muse-wonder-1.0"),
            ("google", "2" * 32, "gemini-4-neon-high"),
        ]

        def broker(request):
            method, path = request.get_method(), urlsplit(request.full_url).path
            requests.append((method, path))
            self.assertEqual(request.get_header("Authorization"), "Bear" + "er " + AGENT_TOKEN)
            if (method, path) == ("GET", "/v1/capacity"):
                lanes = {
                    family: {"family": family, "review_tier": "top", "held": family == "xai"}
                    for family in ("openai", "meta", "xai", "google", "anthropic")
                }
                return Response(request, 200, {"lanes": lanes})

            self.assertEqual((method, path), ("POST", "/v1/calls"))
            round_index = requests.count(("POST", "/v1/calls")) - 1
            family, call_id, model = rounds[round_index]
            body = json.loads(request.data)
            self.assertEqual(body["exclude_family"], "openai")
            if round_index == 0:
                self.assertNotIn("family", body["select"])
            else:
                self.assertEqual(body["select"]["family"], "google")
                self.assertEqual(body["select"]["review_tier"], "top")
                self.assertEqual(body["select"]["capability"], "top_tier_review")

            verdict = {
                "schema_version": 1,
                "scope": "pr",
                "repo": REPO,
                "pr": PR,
                "head_sha": HEAD,
                "base_sha": BASE,
                "class": "gate",
                "verdict": "GO",
                "findings": [],
                "evidence": {"ci": {
                    "run_url": run_url,
                    "run_head_sha": HEAD,
                    "conclusion": "success",
                    "gate_stage": "ci",
                    "tested_main_sha": BASE,
                    "integration_result_ref": run_url,
                }},
                "reviewer": {
                    "call_id": call_id, "family": family,
                    "author_family": "openai", "model": model,
                },
            }
            return Response(request, 200, {
                "state": "done", "id": call_id, "family": family, "model": model,
                "review_tier": "top", "answer": json.dumps(verdict),
            })

        result, posted, _ = self.run_job(broker, author_family="openai", diff="x" * 11572)
        self.assertIs(result["ok"], True, result)
        self.assertEqual(result["tier"], "two-family")
        self.assertEqual(requests, [
            ("POST", "/v1/calls"), ("GET", "/v1/capacity"), ("POST", "/v1/calls"),
        ])
        checks = posted["checks"]
        self.assertEqual(len(checks), 2)
        for check, (family, call_id, _) in zip(checks, rounds):
            self.assertEqual(check["conclusion"], "success")
            self.assertIn(f"reviewer_family: {family}", check["output"]["summary"])
            self.assertIn(f"reviewer_call_id: {call_id}", check["output"]["summary"])

    def test_classify_only_escalates_long_tier_two_evidence(self):
        _, governance_pack = review_job.pinned_pack_dirs()
        broker = Mock(side_effect=AssertionError("classification called broker"))
        for key, size in (("diff_excerpt", 8001), ("diff_excerpt", 10000), ("diff", 16000)):
            with self.subTest(key=key, size=size):
                result = governance_runner.evaluate_governance(
                    {"repo": REPO, "pr": PR, "head_sha": HEAD, "base_sha": BASE,
                     "files": ["sov_qa/governance_runner.py"], "author_family": "anthropic", key: "x" * size},
                    pack_dir=governance_pack, base_url=AGENT_URL, token=AGENT_TOKEN,
                    opener=Opener(broker), classify_only=True,
                )
                self.assertEqual(result["tier"], "tier2_governance")
                self.assertEqual(result["decision"], "ESCALATE_TO_MARK")
                self.assertIn("evidence_truncated", result["reasons"])
        broker.assert_not_called()

    def test_default_label_success_and_forbidden_preserve_error_check(self):
        for status in (200, 403):
            with self.subTest(label_status=status):
                result, posted, broker = self.run_job(
                    lambda request: self.fail("escalated review called broker"),
                    diff="x" * 16005, label_status=status,
                )
                self.assertEqual(result["error_code"], "diff_truncated")
                self.assertTrue(result["needs_mark"])
                self.assertEqual(result["recommended_label"], "needs-mark")
                self.assertEqual(result["label_applied"], status == 200)
                self.assertEqual(posted["labels"], [{"labels": ["needs-mark"]}])
                self.assertIn("diff_truncated", posted["checks"][0]["output"]["summary"])
                self.assertEqual(posted["checks"][0]["conclusion"], "failure")
                broker.assert_not_called()

    def test_dry_run_escalation_does_not_post_label_or_check(self):
        result, posted, broker = self.run_job(
            lambda request: self.fail("escalated review called broker"), diff="x" * 16005, dry_run=True,
        )
        self.assertEqual(result["error_code"], "diff_truncated")
        self.assertTrue(result["needs_mark"])
        self.assertFalse(result["label_applied"])
        self.assertEqual(posted, {})
        broker.assert_not_called()
