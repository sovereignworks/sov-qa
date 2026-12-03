"""Offline behavioral and security tests for auto_merge_orchestrator.

Security regression tests intentionally fail while the corresponding
implementation defects remain. No tests are skipped or marked expectedFailure.
"""

import copy
import io
import json
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from sov_qa import auto_merge_orchestrator as orchestrator
from sov_qa.review_pack_validator import load_review_pack, validate_verdict


SHA = "a" * 40
BASE = "b" * 40
CALL = "1" * 32
OTHER_CALL = "2" * 32
TOKEN = "opaque_test_token_value_999"
API = "https://api.github.com"
RUN_URL = "https://github.com/example/project/actions/runs/123"


class StubOpener:
    def __init__(self, status=200, body=None, error=None):
        self.status = status
        self.body = body
        self.error = error
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return self.status, self.body


class ManagedResponse:
    def __init__(self, body=b"{}", status=200):
        self.body = body
        self.status = status
        self.entered = False
        self.closed = False

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.closed = True
        return False

    def read(self):
        return self.body


class OfflineCase(unittest.TestCase):
    def setUp(self):
        self.network_patch = patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("unexpected network transport"),
        )
        self.network = self.network_patch.start()
        self.addCleanup(self.network_patch.stop)

    def tearDown(self):
        self.network.assert_not_called()

    def assert_error(self, message, function, *args, **kwargs):
        with self.assertRaises(orchestrator.OrchestratorError) as caught:
            function(*args, **kwargs)
        self.assertEqual(str(caught.exception), message)

    def fetch(self, opener, **changes):
        arguments = {
            "owner": "example",
            "repo": "project",
            "head_sha": SHA,
            "github_token": TOKEN,
            "opener": opener,
        }
        arguments.update(changes)
        return orchestrator.fetch_ci_evidence(**arguments)

    def merge(self, opener, **changes):
        arguments = {
            "owner": "example",
            "repo": "project",
            "pr": 1,
            "head_sha": SHA,
            "commit_title": "Reviewed change",
            "commit_message": "Review evidence",
            "github_token": TOKEN,
            "opener": opener,
        }
        arguments.update(changes)
        return orchestrator.merge_pr_head_guarded(**arguments)

    def rm_verdict(self):
        return {
            "scope": "pr",
            "verdict": "GO",
            "repo": "example/project",
            "pr": 1,
            "head_sha": SHA,
            "base_sha": BASE,
            "reviewer": {"family": "Independent", "call_id": CALL},
            "evidence": {
                "ci": {
                    "run_url": RUN_URL,
                    "run_head_sha": SHA,
                    "conclusion": "success",
                    "gate_stage": "ci",
                }
            },
            "findings": [],
        }

    def evaluate(self, opener, **changes):
        arguments = {
            "owner": "example",
            "repo": "project",
            "pr": 1,
            "head_sha": SHA,
            "base_sha": BASE,
            "files": ["docs/example.md"],
            "author_family": "Muse",
            "governance_verdict": {
                "tier": "tier1_auto",
                "decision": "APPROVE",
            },
            "rm_verdict": self.rm_verdict(),
            "github_token": TOKEN,
            "opener": opener,
        }
        arguments.update(changes)
        return orchestrator.evaluate_and_merge_pr(**arguments)

    def opinions(self):
        return [
            {
                "family": "Independent",
                "decision": "APPROVE",
                "call_id": CALL,
            },
            {
                "family": "Second",
                "decision": "APPROVE",
                "call_id": OTHER_CALL,
            },
        ]

    def assert_rm_rejected(self, verdict):
        opener = StubOpener(body={"merged": True})
        self.assert_error(
            "invalid_rm_approval",
            self.evaluate,
            opener,
            rm_verdict=verdict,
        )
        self.assertEqual(opener.requests, [])


class ValidationTests(OfflineCase):
    def test_sha_is_exact_lowercase_hex(self):
        self.assertEqual(orchestrator.validate_sha40(SHA), SHA)
        for bad in (
            "a" * 39,
            "a" * 41,
            "A" * 40,
            SHA + "\n",
            "g" * 40,
            "",
            None,
            True,
            40,
        ):
            with self.subTest(value=bad):
                self.assert_error(
                    "invalid_sha", orchestrator.validate_sha40, bad
                )

    def test_owner_repo_validation(self):
        orchestrator._validate_owner_repo("Example-1", "project.name_2")
        for owner, repo, message in (
            ("", "project", "invalid_owner"),
            ("a/b", "project", "invalid_owner"),
            ("a\n", "project", "invalid_owner"),
            (None, "project", "invalid_owner"),
            ("..", "project", "invalid_owner"),
            ("example", "..", "invalid_owner"),
            ("example", "", "invalid_repo"),
            ("example", "x?y", "invalid_repo"),
            ("example", None, "invalid_repo"),
        ):
            with self.subTest(owner=owner, repo=repo):
                self.assert_error(
                    message, orchestrator._validate_owner_repo, owner, repo
                )

    def test_api_base_syntax(self):
        self.assertEqual(
            orchestrator._validate_api_base(API + "///"), API
        )
        for bad in (
            None,
            "",
            " " + API,
            API + "\n",
            "file:///tmp/example",
            "https:",
            "https:///missing-host",
            "https://[REDACTED]@example.test",
            "https://example.test:",
            "https://example.test:invalid",
            "https://example.test:99999",
            "https://example.test?query=1",
            "https://example.test#fragment",
            "https://[broken",
        ):
            with self.subTest(value=bad):
                self.assert_error(
                    "invalid_api_base",
                    orchestrator._validate_api_base,
                    bad,
                )

    def test_pr_token_and_author_helpers(self):
        self.assertEqual(orchestrator._validate_pr(3), 3)
        for bad in (True, False, 0, -1, "1", None, 1.0):
            with self.subTest(pr=bad):
                self.assert_error(
                    "invalid_pr", orchestrator._validate_pr, bad
                )
        self.assertEqual(orchestrator._validate_token(TOKEN), TOKEN)
        for bad in (None, "", " \t", 123):
            with self.subTest(token=bad):
                self.assert_error(
                    "invalid_token", orchestrator._validate_token, bad
                )
        self.assertEqual(
            orchestrator._author_families(" Muse, SECOND, muse, "),
            {"muse", "second"},
        )
        self.assertEqual(orchestrator._author_families(None), set())


class TransportHelperTests(OfflineCase):
    def test_extract_supported_response_shapes(self):
        class CodeResponse:
            def getcode(self):
                return 202

            def read(self):
                return b'{"accepted": true}'

        class BrokenCode:
            def getcode(self):
                raise ValueError("unavailable")

            def read(self):
                return b"{}"

        cases = [
            ((200, {"x": 1}), (200, {"x": 1})),
            ({"status": "201", "body": "ok"}, (201, "ok")),
            ({"code": 202, "data": [1]}, (202, [1])),
            (b"{}", (200, b"{}")),
            ("{}", (200, "{}")),
            ({"x": 1}, (200, {"x": 1})),
            ([1], (200, [1])),
            (object(), (200, b"")),
            (CodeResponse(), (202, b'{"accepted": true}')),
            (BrokenCode(), (200, b"{}")),
        ]
        for supplied, expected in cases:
            with self.subTest(response=type(supplied).__name__):
                self.assertEqual(
                    orchestrator._extract_status_and_body(supplied),
                    expected,
                )

    def test_extract_errors(self):
        class BrokenRead:
            status = 200

            def read(self):
                raise OSError("read failed")

        class BadStatus:
            status = "invalid"

        for supplied in (
            ("invalid", {}),
            {"status": "invalid", "body": {}},
            BrokenRead(),
            BadStatus(),
        ):
            with self.subTest(response=type(supplied).__name__):
                self.assert_error(
                    "github_api_unknown",
                    orchestrator._extract_status_and_body,
                    supplied,
                )

    def test_parse_body(self):
        for body in ({"x": 1}, b'{"x":1}', '{"x":1}'):
            with self.subTest(body=body):
                self.assertEqual(orchestrator._parse_body(body), {"x": 1})
        self.assertEqual(orchestrator._parse_body([1]), [1])
        for body in (
            None, b"", b" ", "", " ", b"\xff", b"{", "{", object()
        ):
            with self.subTest(body=repr(body)):
                self.assertIsNone(orchestrator._parse_body(body))

    def test_make_request(self):
        request = orchestrator._make_request(
            API + "/example", TOKEN, "PUT", {"z": 1, "a": "value"}
        )
        headers = {
            name.lower(): value for name, value in request.header_items()
        }
        self.assertEqual(request.get_method(), "PUT")
        self.assertEqual(json.loads(request.data), {"a": "value", "z": 1})
        self.assertEqual(headers["authorization"], "bear" + "er " + TOKEN)
        self.assertEqual(headers["content-type"], "application/json")
        self.assertEqual(
            headers["accept"], "application/vnd.github+json"
        )
        self.assertEqual(headers["x-github-api-version"], "2022-11-28")
        self.assertNotIn(TOKEN, request.full_url)
        self.assertNotIn(TOKEN.encode(), request.data)
        get_request = orchestrator._make_request(API, TOKEN)
        self.assertEqual(get_request.get_method(), "GET")
        self.assertIsNone(get_request.data)

    def test_execute_managed_and_default_transports(self):
        request = orchestrator._make_request(API, TOKEN)
        for use_default in (False, True):
            with self.subTest(default=use_default):
                response = ManagedResponse()
                with patch.object(
                    urllib.request,
                    "urlopen",
                    side_effect=AssertionError("global urlopen must not be used"),
                ) as global_urlopen, patch.object(
                    orchestrator, "build_github_opener"
                ) as build_opener:
                    transport = build_opener.return_value
                    transport.open.return_value = response
                    if use_default:
                        result = orchestrator._execute(
                            None, request, "github_api_unknown"
                        )
                        build_opener.assert_called_once_with()
                        transport.open.assert_called_once_with(
                            request, timeout=30
                        )
                    else:
                        result = orchestrator._execute(
                            lambda incoming: response,
                            request,
                            "github_api_unknown",
                        )
                        build_opener.assert_not_called()
                        transport.open.assert_not_called()
                    global_urlopen.assert_not_called()
                self.assertEqual(result, (200, b"{}"))
                self.assertTrue(response.entered)
                self.assertTrue(response.closed)

    def test_execute_legacy_opener_signatures(self):
        request = orchestrator._make_request(API, TOKEN)
        observations = []

        def keyword_opener(url, *, headers, data, method):
            observations.append((url, method, data, headers))
            return 200, {}

        self.assertEqual(
            orchestrator._execute(keyword_opener, request, "failure"),
            (200, {}),
        )
        self.assertEqual(observations[0][:3], (API, "GET", None))
        self.assertIn(
            TOKEN, json.dumps(observations[0][3])
        )

        urls = []

        def url_opener(url):
            if not isinstance(url, str):
                raise TypeError("URL required")
            urls.append(url)
            return 200, {}

        self.assertEqual(
            orchestrator._execute(url_opener, request, "failure"),
            (200, {}),
        )
        self.assertEqual(urls, [API])

    def test_execute_exception_mapping(self):
        request = orchestrator._make_request(API, TOKEN)
        self.assert_error(
            "merge_refused",
            orchestrator._execute,
            StubOpener(error=OSError("offline")),
            request,
            "merge_refused",
        )
        self.assert_error(
            "original",
            orchestrator._execute,
            StubOpener(
                error=orchestrator.OrchestratorError("original")
            ),
            request,
            "replacement",
        )
        with io.BytesIO(b'{"error":"denied"}') as body:
            error = urllib.error.HTTPError(
                API, 403, "denied", {}, body
            )
            try:
                self.assertEqual(
                    orchestrator._execute(
                        StubOpener(error=error), request, "failure"
                    ),
                    (403, b'{"error":"denied"}'),
                )
            finally:
                error.close()


class FetchTests(OfflineCase):
    def test_unfiltered_scan_selects_completed_matching_head(self):
        opener = StubOpener(
            body={
                "total_count": 2,
                "check_runs": [
                    {
                        "id": 1,
                        "name": "review/cross-family",
                        "head_sha": SHA,
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"id": 6029924},
                        "html_url": "https://github.com/example/project/runs/1",
                    },
                    {
                        "id": 2,
                        "name": "ci",
                        "head_sha": SHA,
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"id": 15368},
                        "html_url": RUN_URL,
                    },
                ]
            }
        )
        self.assertEqual(
            self.fetch(opener),
            {
                "run_url": RUN_URL,
                "run_head_sha": SHA,
                "conclusion": "success",
                "gate_stage": "ci",
            },
        )
        self.assertEqual(len(opener.requests), 1)
        request = opener.requests[0]
        self.assertEqual(
            request.full_url,
            API + f"/repos/example/project/commits/{SHA}/check-runs?per_page=100",
        )
        self.assertNotIn("head_sha=", request.full_url)
        self.assertEqual(request.get_method(), "GET")

    def test_failure_conclusion_is_preserved(self):
        opener = StubOpener(
            body={
                "total_count": 1,
                "check_runs": [{
                    "id": 1,
                    "name": "ci",
                    "head_sha": SHA,
                    "status": "completed",
                    "conclusion": "failure",
                    "app": {"id": 15368},
                    "html_url": RUN_URL,
                }]
            }
        )
        self.assertEqual(self.fetch(opener)["conclusion"], "failure")

    def test_non_200_is_unknown_not_missing(self):
        for status in (403, 500):
            with self.subTest(status=status):
                self.assert_error(
                    "github_api_unknown",
                    self.fetch,
                    StubOpener(status, {"total_count": 0, "check_runs": []}),
                )

    def test_missing_runs(self):
        for body in (
            {"total_count": 0, "check_runs": []},
            {"total_count": 1, "check_runs": "invalid"},
            {"total_count": 1, "check_runs": [{"head_sha": BASE, "status": "completed", "app": {"id": 15368}}]},
            {"total_count": 1, "check_runs": [{"head_sha": SHA, "status": "queued", "app": {"id": 15368}}]},
            {"total_count": 1, "check_runs": [{"head_sha": SHA, "status": "completed", "conclusion": "success", "name": "review/cross-family", "app": {"id": 6029924}}]},
        ):
            with self.subTest(body=body):
                self.assert_error(
                    "ci_run_missing", self.fetch, StubOpener(body=body)
                )

    def test_malformed_response_and_transport_failure(self):
        for body in (None, b"\xff", "{", [], "null", {}):
            with self.subTest(body=body):
                self.assert_error(
                    "github_api_unknown", self.fetch, StubOpener(body=body)
                )
        self.assert_error(
            "github_api_unknown",
            self.fetch,
            StubOpener(error=OSError("offline")),
        )

    def test_invalid_inputs_precede_transport(self):
        for changes, message in (
            ({"owner": "../example"}, "invalid_owner"),
            ({"repo": "project/other"}, "invalid_repo"),
            ({"api_base": API + "?x=1"}, "invalid_api_base"),
            ({"head_sha": SHA + "\n"}, "invalid_sha"),
            ({"github_token": ""}, "invalid_token"),
        ):
            with self.subTest(changes=changes):
                opener = StubOpener()
                self.assert_error(message, self.fetch, opener, **changes)
                self.assertEqual(opener.requests, [])


class MergeTests(OfflineCase):
    def test_dry_run_never_calls_transport(self):
        opener = StubOpener()
        result = self.merge(opener, dry_run=True, github_token="")
        self.assertEqual(
            result,
            {
                "merged": False,
                "dry_run": True,
                "head_sha": SHA,
                "merge_method": "squash",
                "commit_title": "Reviewed change",
                "commit_message": "Review evidence",
            },
        )
        self.assertEqual(opener.requests, [])

    def test_live_merge_is_head_guarded_squash(self):
        opener = StubOpener(
            body={"merged": True, "sha": BASE, "message": "Merged"}
        )
        result = self.merge(opener)
        self.assertTrue(result["merged"])
        self.assertFalse(result["dry_run"])
        self.assertEqual(result["head_sha"], SHA)
        self.assertEqual(result["sha"], BASE)
        self.assertEqual(len(opener.requests), 1)
        request = opener.requests[0]
        self.assertEqual(request.get_method(), "PUT")
        self.assertEqual(
            request.full_url, API + "/repos/example/project/pulls/1/merge"
        )
        self.assertEqual(
            json.loads(request.data),
            {
                "merge_method": "squash",
                "sha": SHA,
                "commit_title": "Reviewed change",
                "commit_message": "Review evidence",
            },
        )

    def test_merge_failures(self):
        for status, body in (
            (403, {"merged": True}),
            (500, {"merged": True}),
            (201, {"merged": True}),
            (200, {"merged": False}),
            (200, {"merged": 1}),
            (200, {"merged": "true"}),
            (200, {}),
            (200, []),
            (200, "{"),
            ("invalid", {}),
        ):
            with self.subTest(status=status, body=body):
                self.assert_error(
                    "merge_refused", self.merge, StubOpener(status, body)
                )
        self.assert_error(
            "merge_refused",
            self.merge,
            StubOpener(error=OSError("offline")),
        )

    def test_invalid_inputs_precede_transport(self):
        for changes, message in (
            ({"pr": True}, "invalid_pr"),
            ({"head_sha": "A" * 40}, "invalid_sha"),
            ({"owner": "../example"}, "invalid_owner"),
            ({"repo": "x/y"}, "invalid_repo"),
            ({"api_base": "https://[REDACTED]@example.test"}, "invalid_api_base"),
            ({"commit_title": None}, "merge_refused"),
            ({"commit_message": []}, "merge_refused"),
            ({"github_token": ""}, "invalid_token"),
        ):
            with self.subTest(changes=changes):
                opener = StubOpener()
                self.assert_error(message, self.merge, opener, **changes)
                self.assertEqual(opener.requests, [])


class OpinionTests(OfflineCase):
    def test_opinion_helpers(self):
        nested = {
            "reviewer": {
                "reviewer_family": " Second ",
                "reviewer_call_id": OTHER_CALL,
            },
            "status": "APPROVE",
        }
        self.assertEqual(orchestrator._opinion_family(nested), "Second")
        self.assertEqual(
            orchestrator._opinion_call_id(nested), OTHER_CALL
        )
        self.assertEqual(orchestrator._opinion_decision(nested), "APPROVE")
        for helper in (
            orchestrator._opinion_family,
            orchestrator._opinion_call_id,
            orchestrator._opinion_decision,
        ):
            with self.subTest(helper=helper.__name__):
                self.assertIsNone(helper(None))
                self.assertIsNone(helper({}))

    def test_tier2_supported_containers(self):
        for key in (
            "opinions", "reviews", "approvals", "reviewers", "votes",
            "approvers",
        ):
            with self.subTest(key=key):
                self.assertIsNone(orchestrator._check_tier2(
                    {key: self.opinions()}, "Muse"
                ))
        for key in ("opinions", "reviews", "approvals"):
            with self.subTest(nested_key=key):
                self.assertIsNone(orchestrator._check_tier2(
                    {"governance": {key: self.opinions()}}, "Muse"
                ))

    def test_tier2_rejects_invalid_opinions(self):
        cases = [[], self.opinions()[:1], [None, self.opinions()[1]]]
        for field, value in (
            ("family", " independent "),
            ("family", " MUSE "),
            ("family", ""),
            ("decision", "REWORK"),
            ("call_id", "rm-session"),
            ("call_id", CALL + "\n"),
            ("call_id", "A" * 32),
            ("call_id", "c_" + CALL),
        ):
            opinions = self.opinions()
            opinions[1][field] = value
            cases.append(opinions)
        for opinions in cases:
            with self.subTest(opinions=opinions):
                self.assert_error(
                    "invalid_governance_approval",
                    orchestrator._check_tier2,
                    {"opinions": opinions},
                    "Muse",
                )
        self.assert_error(
            "invalid_governance_approval",
            orchestrator._check_tier2,
            {},
            "Muse",
        )


class EvaluationTests(OfflineCase):
    def test_tier1_go_embeds_evidence_without_token(self):
        opener = StubOpener(body={"merged": True})
        result = self.evaluate(opener)
        self.assertEqual(result["action"], "merged")
        self.assertTrue(result["merged"])
        self.assertEqual(result["reviewer_call_id"], CALL)
        self.assertEqual(result["reviewer_family"], "Independent")
        self.assertEqual(result["ci_run_url"], RUN_URL)
        self.assertEqual(result["head_sha"], SHA)
        self.assertEqual(len(opener.requests), 1)
        payload = json.loads(opener.requests[0].data)
        for expected in (
            "reviewer_call_id: " + CALL,
            "reviewer_family: Independent",
            "ci_run_url: " + RUN_URL,
            "head_sha: " + SHA,
            "base_sha: " + BASE,
        ):
            self.assertIn(expected, payload["commit_message"])
        self.assertEqual(payload["sha"], SHA)
        self.assertEqual(payload["merge_method"], "squash")
        self.assertNotIn(TOKEN, json.dumps(result))
        self.assertNotIn(TOKEN, json.dumps(payload))

    def test_dry_run(self):
        opener = StubOpener()
        result = self.evaluate(opener, dry_run=True)
        self.assertEqual(result["action"], "dry_run")
        self.assertFalse(result["merged"])
        self.assertEqual(opener.requests, [])

    def test_tier3_and_explicit_escalation_never_merge(self):
        for governance in (
            {"tier": "tier3_mark", "decision": "APPROVE"},
            {"tier": "tier3_mark", "decision": "REWORK"},
            {"tier": "tier1_auto", "decision": "ESCALATE_TO_MARK"},
        ):
            with self.subTest(governance=governance):
                opener = StubOpener()
                result = self.evaluate(
                    opener,
                    governance_verdict=governance,
                    rm_verdict=None,
                )
                self.assertEqual(result["action"], "escalate_to_mark")
                self.assertFalse(result["merged"])
                self.assertEqual(opener.requests, [])

    def test_governance_rework_blocks(self):
        opener = StubOpener()
        result = self.evaluate(
            opener,
            governance_verdict={
                "tier": "tier1_auto",
                "decision": "REWORK",
                "blocking_policies": ["review-required"],
            },
        )
        self.assertEqual(result["action"], "blocked_governance")
        self.assertEqual(result["blocking_policies"], ["review-required"])
        self.assertFalse(result["merged"])
        self.assertEqual(opener.requests, [])

    def test_tier2_two_independent_approvals_merge(self):
        opener = StubOpener(body={"merged": True})
        result = self.evaluate(
            opener,
            governance_verdict={
                "tier": "tier2_governance",
                "decision": "APPROVE",
                "opinions": self.opinions(),
            },
        )
        self.assertTrue(result["merged"])
        self.assertEqual(result["tier"], "tier2_governance")
        self.assertEqual(len(opener.requests), 1)

    def test_tier2_invalid_approvals_never_reach_transport(self):
        cases = [self.opinions()[:1]]
        for field, value in (
            ("family", "Independent"),
            ("family", "Muse"),
            ("call_id", "rm-session"),
            ("decision", "REWORK"),
        ):
            opinions = self.opinions()
            opinions[1][field] = value
            cases.append(opinions)
        for opinions in cases:
            with self.subTest(opinions=opinions):
                opener = StubOpener(body={"merged": True})
                self.assert_error(
                    "invalid_governance_approval",
                    self.evaluate,
                    opener,
                    governance_verdict={
                        "tier": "tier2_governance",
                        "decision": "APPROVE",
                        "opinions": opinions,
                    },
                )
                self.assertEqual(opener.requests, [])

    def test_rm_rework_blocks(self):
        verdict = self.rm_verdict()
        verdict["verdict"] = "REWORK"
        opener = StubOpener()
        result = self.evaluate(opener, rm_verdict=verdict)
        self.assertEqual(result["action"], "blocked_review")
        self.assertFalse(result["merged"])
        self.assertEqual(opener.requests, [])

    def test_invalid_rm_identity_and_scope(self):
        for key, value in (
            ("scope", "post_merge"),
            ("head_sha", BASE),
            ("base_sha", SHA),
            ("pr", 2),
            ("repo", "elsewhere/project"),
            ("reviewer", None),
            ("evidence", None),
            ("findings", {}),
        ):
            with self.subTest(key=key, value=value):
                verdict = self.rm_verdict()
                verdict[key] = value
                self.assert_rm_rejected(verdict)
        self.assert_rm_rejected(None)

    def test_invalid_rm_reviewer(self):
        for changes in (
            {"call_id": "rm-session"},
            {"call_id": "c_" + CALL},
            {"call_id": CALL + "\n"},
            {"call_id": "A" * 32},
            {"call_id": None},
            {"family": " mUsE "},
            {"family": ""},
        ):
            with self.subTest(changes=changes):
                verdict = self.rm_verdict()
                verdict["reviewer"].update(changes)
                self.assert_rm_rejected(verdict)

    def test_rm_reviewer_cannot_match_any_author_family(self):
        verdict = self.rm_verdict()
        verdict["reviewer"]["family"] = " second "
        opener = StubOpener()
        self.assert_error(
            "invalid_rm_approval",
            self.evaluate,
            opener,
            author_family="Muse, Second",
            rm_verdict=verdict,
        )
        self.assertEqual(opener.requests, [])

    def test_rm_ci_and_blocking_findings(self):
        for changes in (
            {"conclusion": "failure"},
            {"conclusion": None},
            {"run_head_sha": BASE},
            {"run_head_sha": None},
        ):
            with self.subTest(changes=changes):
                verdict = self.rm_verdict()
                verdict["evidence"]["ci"].update(changes)
                self.assert_rm_rejected(verdict)
        verdict = self.rm_verdict()
        verdict["evidence"]["ci"] = None
        self.assert_rm_rejected(verdict)
        verdict = self.rm_verdict()
        verdict["findings"] = [{"blocking": True}]
        self.assert_rm_rejected(verdict)

    def test_invalid_top_level_arguments(self):
        cases = (
            ({"author_family": ""}, "invalid_governance_approval"),
            ({"files": None}, "invalid_governance_approval"),
            ({"governance_verdict": None}, "invalid_governance_approval"),
            ({"base_sha": "bad"}, "invalid_sha"),
            ({"pr": True}, "invalid_pr"),
            (
                {"governance_verdict": {
                    "tier": "unknown", "decision": "APPROVE"
                }},
                "unknown_tier",
            ),
        )
        for changes, message in cases:
            with self.subTest(changes=changes):
                opener = StubOpener()
                self.assert_error(
                    message, self.evaluate, opener, **changes
                )
                self.assertEqual(opener.requests, [])


class SmokeTests(OfflineCase):
    def report(self):
        return {
            "ok": True,
            "lanes": {
                "first": {
                    "pass": True,
                    "family": " Independent ",
                    "call_id": "c_" + CALL,
                },
                "second": {
                    "pass": True,
                    "family": "Second",
                    "call_id": OTHER_CALL,
                },
                "optional": {"skipped": True},
            },
        }

    def verify(self, report, **changes):
        arguments = {
            "repo": "sov-agent",
            "source_sha": SHA,
            "instance": "test-instance",
            "reviewer_family": "Independent",
            "reviewer_call_id": CALL,
        }
        arguments.update(changes)
        return orchestrator.verify_post_merge_smoke(report, **arguments)

    def assert_rework_contract(self, result):
        """Check post-merge evidence invariants and review-pack validation."""
        self.assertIs(result["done"], False)
        self.assertIs(result["ok"], False)
        verdict = result["post_merge_verdict"]
        self.assertEqual(verdict["schema_version"], 1)
        self.assertEqual(verdict["scope"], "post_merge")
        self.assertEqual(verdict["verdict"], "REWORK")
        self.assertEqual(verdict["repo"], "sov-agent")
        self.assertEqual(verdict["class"], "product")
        self.assertIsInstance(verdict["findings"], list)
        self.assertTrue(verdict["findings"])
        self.assertTrue(any(
            finding.get("blocking") is True and finding.get("rule") == "E7"
            for finding in verdict["findings"]
        ))
        reviewer = verdict["reviewer"]
        self.assertIsInstance(reviewer["family"], str)
        self.assertTrue(reviewer["family"].strip())
        self.assertRegex(reviewer["call_id"], r"\A[0-9a-f]{32}\Z")
        smoke = verdict["evidence"]["live_smoke"]
        self.assertEqual(smoke["source_sha"], SHA)
        self.assertEqual(smoke["instance"], "test-instance")
        self.assertIsInstance(smoke["calls"], list)
        for call in smoke["calls"]:
            self.assertRegex(call["call_id"], r"\A[0-9a-f]{32}\Z")
            self.assertIsInstance(call["family"], str)
            self.assertTrue(call["family"].strip())
        self.assertEqual(json.loads(json.dumps(verdict)), verdict)
        self.assertEqual(
            validate_verdict(
                verdict,
                load_review_pack(Path(__file__).resolve().parent.parent / "review_pack"),
            ),
            [],
        )

    def test_success_normalizes_calls_and_ignores_skipped_lanes(self):
        result = self.verify(self.report())
        self.assertIs(result["done"], True)
        self.assertIs(result["ok"], True)
        self.assertEqual(result["source_sha"], SHA)
        self.assertEqual(result["instance"], "test-instance")
        self.assertEqual(
            result["calls"],
            [
                {"lane": "first", "call_id": CALL, "family": "Independent"},
                {"lane": "second", "call_id": OTHER_CALL, "family": "Second"},
            ],
        )

    def test_failed_lane_emits_rework(self):
        report = self.report()
        report["lanes"]["first"]["pass"] = False
        self.assert_rework_contract(self.verify(report))

    def test_global_failure_emits_rework(self):
        report = self.report()
        report["ok"] = False
        self.assert_rework_contract(self.verify(report))

    def test_zero_non_skipped_lanes_emits_rework(self):
        for lanes in ({}, {"optional": {"skipped": True}}, None, []):
            with self.subTest(lanes=lanes):
                self.assert_rework_contract(
                    self.verify({"ok": True, "lanes": lanes})
                )

    def test_malformed_lane_emits_rework(self):
        report = self.report()
        report["lanes"]["broken"] = None
        self.assert_rework_contract(self.verify(report))

    def test_missing_family_keeps_failure_evidence_valid(self):
        report = self.report()
        del report["lanes"]["first"]["family"]
        self.assert_rework_contract(self.verify(report))

    def test_bad_call_id_keeps_failure_evidence_valid(self):
        for bad in ("rm-session", "", CALL + "\n", "A" * 32, None):
            with self.subTest(call_id=bad):
                report = self.report()
                report["lanes"]["first"]["call_id"] = bad
                self.assert_rework_contract(self.verify(report))

    def test_invalid_smoke_arguments(self):
        for changes, message in (
            ({"repo": ""}, "invalid_repo"),
            ({"source_sha": "bad"}, "invalid_sha"),
            ({"instance": ""}, "invalid_instance"),
        ):
            with self.subTest(changes=changes):
                self.assert_error(
                    message, self.verify, self.report(), **changes
                )
        self.assert_error(
            "invalid_smoke_report", self.verify, None
        )

    def test_reviewer_family_falls_back_to_script(self):
        report = self.report()
        report["ok"] = False
        result = self.verify(report, reviewer_family="")
        self.assertEqual(
            result["post_merge_verdict"]["reviewer"]["family"], "script"
        )
        self.assert_rework_contract(result)

    def test_invalid_reviewer_call_is_rejected_or_omitted(self):
        report = self.report()
        report["ok"] = False
        try:
            result = self.verify(report, reviewer_call_id="rm-session")
        except orchestrator.OrchestratorError as error:
            self.assertTrue(str(error))
        else:
            self.assert_rework_contract(result)


class SecurityRegressionTests(OfflineCase):
    def test_spoofed_github_host_is_rejected(self):
        opener = StubOpener(body={"workflow_runs": []})
        self.assert_error(
            "invalid_api_base",
            self.fetch,
            opener,
            api_base="https://api.github.com.evil.test",
        )
        self.assertEqual(opener.requests, [])

    def test_no_redirect_opener_refuses_redirects(self):
        request = urllib.request.Request(
            API + "/repos/example/project/actions/runs",
            headers={"Authorization": TOKEN},
        )
        destination = "https://evil.test/redirect-target"
        for code in (301, 302):
            with self.subTest(code=code):
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    orchestrator._NoRedirect().redirect_request(
                        request, None, code, "redirect", {}, destination
                    )
                self.assertEqual(caught.exception.code, code)
        opener = orchestrator.build_github_opener()
        redirect_handlers = [
            handler for handler in opener.handlers
            if isinstance(handler, urllib.request.HTTPRedirectHandler)
        ]
        self.assertTrue(redirect_handlers)
        self.assertTrue(all(
            isinstance(handler, orchestrator._NoRedirect)
            for handler in redirect_handlers
        ))
        for handler in redirect_handlers:
            for code in (301, 302):
                with self.subTest(handler=type(handler).__name__, code=code):
                    with self.assertRaises(urllib.error.HTTPError) as caught:
                        handler.redirect_request(
                            request, None, code, "redirect", {}, destination
                        )
                    self.assertEqual(caught.exception.code, code)

    def test_http_api_base_is_rejected_before_token_transport(self):
        opener = StubOpener(body={"workflow_runs": []})
        self.assert_error(
            "invalid_api_base",
            self.fetch,
            opener,
            api_base="http://api.github.com",
        )
        self.assertEqual(opener.requests, [])

    def test_token_in_review_metadata_never_reaches_merge_payload(self):
        for target in ("reviewer_family", "ci_run_url"):
            with self.subTest(target=target):
                verdict = self.rm_verdict()
                if target == "reviewer_family":
                    verdict["reviewer"]["family"] = TOKEN
                else:
                    verdict["evidence"]["ci"]["run_url"] = (
                        RUN_URL + "?value=" + TOKEN
                    )
                opener = StubOpener(body={"merged": True})
                try:
                    result = self.evaluate(opener, rm_verdict=verdict)
                except orchestrator.OrchestratorError:
                    self.assertEqual(opener.requests, [])
                else:
                    self.assertNotIn(TOKEN, json.dumps(result))
                    self.assertEqual(len(opener.requests), 1)
                    payload = json.loads(opener.requests[0].data)
                    self.assertNotIn(TOKEN, json.dumps(payload))

    def test_boolean_rm_pr_is_not_an_integer_pr_identity(self):
        verdict = self.rm_verdict()
        verdict["pr"] = True
        self.assert_rm_rejected(verdict)

    def test_malformed_findings_fail_closed(self):
        for findings in (
            ["unstructured blocking finding"],
            [{"blocking": "true"}],
            [{"blocking": 1}],
        ):
            with self.subTest(findings=findings):
                verdict = copy.deepcopy(self.rm_verdict())
                verdict["findings"] = findings
                self.assert_rm_rejected(verdict)


if __name__ == "__main__":
    unittest.main()
