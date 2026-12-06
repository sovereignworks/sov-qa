"""Offline behavioral and security tests for PR autopilot.

Security regression tests intentionally fail until their defects are fixed.
Dependency contracts and review-pack fixtures require repository validation.
"""

import copy
import io
import json
import os
import subprocess
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from sov_qa import auto_merge_orchestrator as orchestrator
from sov_qa import pr_autopilot as autopilot
from sov_qa import rm_skill_runner as reviews


TOKEN = "opaque_test_token_123"
AGENT_TOKEN = "opaque_agent_test_token_456"
HEAD = "a" * 40
BASE = "b" * 40
CI_URL = "https://github.com/example/demo/actions/runs/123"
CALL_ID = "offline-review-123"
FAMILY = "offline-independent-family"


class OfflineCase(unittest.TestCase):
    def setUp(self):
        self.network = self.enterContext(
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("unexpected network connection"),
            )
        )
        self.connect = self.enterContext(
            patch(
                "socket.create_connection",
                side_effect=AssertionError("unexpected network connection"),
            )
        )
        self.urlopen = self.enterContext(
            patch(
                "urllib.request.urlopen",
                side_effect=AssertionError("global urlopen is forbidden"),
            )
        )
        self.process = self.enterContext(
            patch(
                "subprocess.run",
                side_effect=AssertionError("unexpected subprocess"),
            )
        )

    def tearDown(self):
        self.network.assert_not_called()
        self.connect.assert_not_called()
        self.urlopen.assert_not_called()

    def assert_no_tokens(self, value):
        rendered = value if isinstance(value, str) else json.dumps(value)
        self.assertNotIn(TOKEN, rendered)
        self.assertNotIn(AGENT_TOKEN, rendered)

    def opener(self, responses):
        return Mock(side_effect=responses)

    def pr_data(self, **changes):
        data = {
            "state": "open",
            "draft": False,
            "head": {"sha": HEAD},
            "base": {"sha": BASE},
            "title": "Update documentation",
            "body": "Explain the behavior.",
            "user": {"login": "contributor"},
        }
        data.update(changes)
        return data

    def file_data(self, name="docs/guide.md", patch_text="+Updated"):
        return {
            "filename": name,
            "status": "modified",
            "patch": patch_text,
        }

    def fetch(self, opener, **changes):
        kwargs = {"github_token": TOKEN, "opener": opener}
        kwargs.update(changes)
        return autopilot.fetch_pr_snapshot(
            "example", "demo", 7, **kwargs
        )


class SnapshotTests(OfflineCase):
    def test_happy_path_and_pagination(self):
        first = [
            self.file_data("docs/page-%03d.md" % index)
            for index in range(100)
        ]
        last = [self.file_data("docs/final.md")]
        opener = self.opener([
            (200, json.dumps(self.pr_data()).encode()),
            (200, json.dumps(first).encode()),
            (200, last),
        ])

        result = self.fetch(opener)

        self.assertEqual(result["owner"], "example")
        self.assertEqual(result["repo"], "demo")
        self.assertEqual(result["pr"], 7)
        self.assertEqual(result["head_sha"], HEAD)
        self.assertEqual(result["base_sha"], BASE)
        self.assertEqual(result["author_login"], "contributor")
        self.assertEqual(result["title"], "Update documentation")
        self.assertEqual(result["body"], "Explain the behavior.")
        self.assertEqual(
            result["files"],
            [entry["filename"] for entry in first + last],
        )
        self.assertIn("docs/final.md (modified)\n+Updated", result["diff_excerpt"])
        self.assertEqual(opener.call_count, 3)
        requests = [call.args[0] for call in opener.call_args_list]
        self.assertEqual(
            [request.get_method() for request in requests],
            ["GET", "GET", "GET"],
        )
        self.assertEqual(
            requests[0].full_url,
            "https://api.github.com/repos/example/demo/pulls/7",
        )
        self.assertTrue(requests[1].full_url.endswith("per_page=100&page=1"))
        self.assertTrue(requests[2].full_url.endswith("per_page=100&page=2"))
        self.assertTrue(requests[0].get_header("Authorization").endswith(TOKEN))

    def test_invalid_api_bases_make_zero_requests(self):
        for base in (
            "http://api.github.com",
            "https://api.github.com.evil.test",
            "https://api.github.com@evil.test",
            "https://user@api.github.com",
            "https://api.github.com?redirect=evil",
            "https://api.github.com/#fragment",
        ):
            with self.subTest(base=base):
                opener = Mock()
                with self.assertRaisesRegex(
                    autopilot.AutopilotError, "^invalid_api_base$"
                ):
                    self.fetch(opener, api_base=base)
                opener.assert_not_called()

    def test_closed_and_draft_prs_stop_before_files(self):
        for changes, reason in (
            ({"state": "closed"}, "pr_not_open"),
            ({"draft": True}, "pr_draft"),
        ):
            with self.subTest(reason=reason):
                opener = self.opener([(200, self.pr_data(**changes))])
                with self.assertRaisesRegex(
                    autopilot.AutopilotError, "^" + reason + "$"
                ):
                    self.fetch(opener)
                self.assertEqual(opener.call_count, 1)

    def test_boolean_pr_number_is_rejected_without_requests(self):
        opener = Mock()
        with self.assertRaisesRegex(autopilot.AutopilotError, "^invalid_pr$"):
            autopilot.fetch_pr_snapshot(
                "example", "demo", True, github_token=TOKEN, opener=opener
            )
        opener.assert_not_called()

    def test_invalid_head_and_base_shas(self):
        for field in ("head", "base"):
            for value in ("short", "g" * 40, True, None):
                with self.subTest(field=field, value=value):
                    data = self.pr_data()
                    data[field] = {"sha": value}
                    opener = self.opener([(200, data)])
                    with self.assertRaisesRegex(
                        autopilot.AutopilotError, "^invalid_sha$"
                    ):
                        self.fetch(opener)
                    self.assertEqual(opener.call_count, 1)

    def test_unicode_diff_truncation_preserves_filenames(self):
        entry = self.file_data(patch_text="+" + "é🙂" * 100)
        full_diff = "docs/guide.md (modified)\n" + entry["patch"]
        for limit in (0, 1, 31, 1000):
            with self.subTest(limit=limit):
                opener = self.opener([(200, self.pr_data()), (200, [entry])])
                result = self.fetch(opener, max_diff_chars=limit)
                self.assertEqual(result["diff_excerpt"], full_diff[:limit])
                self.assertIs(result["diff_truncated"], len(full_diff) > limit)
                self.assertEqual(result["patchless_files"], [])
                self.assertEqual(result["files"], ["docs/guide.md"])
                self.assertEqual(
                    result["diff_excerpt"].encode("utf-8").decode("utf-8"),
                    result["diff_excerpt"],
                )

    def test_snapshot_records_files_without_patches(self):
        entry = self.file_data(name="image.png")
        del entry["patch"]
        opener = self.opener([(200, self.pr_data()), (200, [self.file_data(), entry])])
        result = self.fetch(opener)
        self.assertEqual(result["patchless_files"], ["image.png"])
        self.assertIn("image.png (modified)", result["diff_excerpt"])
        self.assertIs(result["diff_truncated"], False)

    def test_default_transport_uses_local_opener(self):
        transport = Mock()
        transport.open.side_effect = [
            (200, self.pr_data()),
            (200, [self.file_data()]),
        ]
        with patch.object(
            autopilot, "build_github_opener", return_value=transport
        ) as factory:
            result = self.fetch(None)
        self.assertEqual(result["head_sha"], HEAD)
        self.assertEqual(factory.call_count, 2)
        self.assertEqual(transport.open.call_count, 2)
        for call in transport.open.call_args_list:
            self.assertEqual(call.kwargs["timeout"], 30)

    def test_default_opener_refuses_redirects(self):
        opener = orchestrator.build_github_opener()
        handlers = [
            handler for handler in opener.handlers
            if isinstance(handler, urllib.request.HTTPRedirectHandler)
        ]
        self.assertEqual(len(handlers), 1)
        request = urllib.request.Request("https://api.github.com/repos/x/y")
        for destination in (
            "https://evil.test/",
            "http://api.github.com/",
            "https://api.github.com/another-path",
        ):
            with self.subTest(destination=destination):
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    handlers[0].redirect_request(
                        request, None, 302, "Found", {}, destination
                    )
                self.assertEqual(caught.exception.code, 302)

    def test_incomplete_file_listing_fails_closed(self):
        page = [
            self.file_data("docs/page-%03d.md" % index)
            for index in range(100)
        ]
        opener = self.opener(
            [(200, self.pr_data())] + [(200, page)] * 10
        )
        with self.assertRaisesRegex(
            autopilot.AutopilotError, "^pr_files_truncated$"
        ):
            self.fetch(opener)
        self.assertEqual(opener.call_count, 11)


class CommentTests(OfflineCase):
    def post(self, body, opener, **changes):
        return autopilot.post_pr_audit_comment(
            "example", "demo", 7, body,
            github_token=TOKEN, opener=opener, **changes
        )

    def test_happy_path(self):
        url = "https://github.com/example/demo/pull/7#issuecomment-9"
        opener = self.opener([(201, {"id": 9, "html_url": url})])
        result = self.post("Audit: review complete.", opener)
        self.assertEqual(result, {"ok": True, "id": 9, "html_url": url})
        opener.assert_called_once()
        request = opener.call_args.args[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(
            request.full_url,
            "https://api.github.com/repos/example/demo/issues/7/comments",
        )
        self.assertEqual(
            json.loads(request.data),
            {"body": "Audit: review complete."},
        )
        self.assert_no_tokens(request.data.decode())

    def test_token_in_body_is_refused_without_requests(self):
        opener = Mock()
        with self.assertRaisesRegex(
            autopilot.AutopilotError, "^token_in_comment$"
        ):
            self.post("Audit " + TOKEN, opener)
        opener.assert_not_called()

    def test_spoofed_host_is_refused_without_requests(self):
        opener = Mock()
        with self.assertRaisesRegex(
            autopilot.AutopilotError, "^invalid_api_base$"
        ):
            self.post(
                "Audit", opener, api_base="https://api.github.com.evil.test"
            )
        opener.assert_not_called()

    def test_http_error_body_and_transport_errors_do_not_leak(self):
        for response in (
            (403, TOKEN),
            RuntimeError("transport " + TOKEN),
            urllib.error.HTTPError(
                "https://api.github.com/", 403, TOKEN, {}, None
            ),
        ):
            with self.subTest(response_type=type(response).__name__):
                opener = self.opener([response])
                with self.assertRaises(autopilot.AutopilotError) as caught:
                    self.post("Audit", opener)
                self.assert_no_tokens(str(caught.exception))
                opener.assert_called_once()


class AutopilotTests(OfflineCase):
    def setUp(self):
        super().setUp()
        self.snapshot = {
            "owner": "example",
            "repo": "demo",
            "pr": 7,
            "head_sha": HEAD,
            "base_sha": BASE,
            "title": "Update documentation",
            "body": "Explain the behavior.",
            "author_login": "contributor",
            "files": ["docs/guide.md"],
            "diff_excerpt": "docs/guide.md (modified)\n+Updated",
        }
        self.snapshot_mock = self.enterContext(
            patch.object(
                autopilot, "fetch_pr_snapshot",
                autospec=True, return_value=self.snapshot,
            )
        )
        self.ci = self.enterContext(
            patch.object(
                autopilot, "fetch_ci_evidence",
                autospec=True,
                return_value={"ok": True, "run_url": CI_URL},
            )
        )
        self.governance = self.enterContext(
            patch.object(
                autopilot, "evaluate_governance",
                autospec=True,
                return_value={
                    "ok": True,
                    "tier": "tier1_auto",
                    "verdict": {"decision": "APPROVE", "tier": "tier1_auto"},
                },
            )
        )
        self.rm_result = {
            "verdict": "GO",
            "reviewer": {"call_id": CALL_ID, "family": FAMILY},
        }
        self.rm = self.enterContext(
            patch.object(
                autopilot, "review_with_skill",
                autospec=True, return_value=self.rm_result,
            )
        )
        self.merge = self.enterContext(
            patch.object(
                autopilot, "evaluate_and_merge_pr",
                autospec=True,
                return_value={"action": "dry_run", "done": True},
            )
        )
        self.agent = Mock(
            side_effect=AssertionError("unexpected LLM HTTP call")
        )
        self.github = Mock(
            side_effect=AssertionError("unexpected GitHub request")
        )

    def run_autopilot(self, **changes):
        kwargs = {
            "owner": "example",
            "repo": "demo",
            "pr": 7,
            "github_token": TOKEN,
            "sov_agent_url": "https://agent.invalid",
            "sov_agent_token": AGENT_TOKEN,
            "review_pack_dir": "review_pack",
            "governance_pack_dir": "governance_pack",
            "author_family": "offline-author-family",
            "test_family": "offline-test-family",
            "github_opener": self.github,
            "agent_opener": self.agent,
        }
        kwargs.update(changes)
        return autopilot.run_pr_autopilot(**kwargs)

    def assert_audit_fields(self, result):
        self.assertEqual(result["reviewer_call_id"], CALL_ID)
        self.assertEqual(result["reviewer_family"], FAMILY)
        self.assertEqual(result["ci_run_url"], CI_URL)
        self.assertEqual(result["head_sha"], HEAD)

    def test_ci_not_green_makes_zero_llm_calls(self):
        for evidence in (
            {"ok": False, "run_url": CI_URL},
            {"ok": True, "run_url": ""},
            None,
        ):
            with self.subTest(evidence=evidence):
                self.ci.return_value = evidence
                result = self.run_autopilot(dry_run=False)
                self.assertEqual(result["action"], "blocked")
                self.assertEqual(result["reason"], "ci_not_green")
                self.assertFalse(result["done"])
        self.governance.assert_not_called()
        self.rm.assert_not_called()
        self.merge.assert_not_called()
        self.agent.assert_not_called()
        self.github.assert_not_called()

    def test_ci_exception_is_sanitized_and_blocks_reviews(self):
        self.ci.side_effect = RuntimeError(TOKEN + " " + AGENT_TOKEN)
        result = self.run_autopilot()
        self.assertEqual(result["reason"], "ci_not_green")
        self.assert_no_tokens(result)
        self.governance.assert_not_called()
        self.rm.assert_not_called()
        self.merge.assert_not_called()

    def test_tier3_escalates_without_rm_or_merge(self):
        self.snapshot["files"] = [".github/workflows/ci.yml"]
        self.governance.return_value = {
            "tier": "tier3_mark",
            "verdict": {"decision": "ESCALATE", "tier": "tier3_mark"},
        }
        result = self.run_autopilot(dry_run=False)
        self.assertEqual(result["action"], "escalate_to_mark")
        self.assertFalse(result["done"])
        self.assertEqual(
            self.governance.call_args.args[0]["files"],
            [".github/workflows/ci.yml"],
        )
        self.rm.assert_not_called()
        self.merge.assert_not_called()
        self.agent.assert_not_called()

    def test_real_tier3_governance_makes_zero_llm_calls(self):
        # Exercise actual deterministic classification, not a mocked tier.
        from sov_qa.governance_runner import evaluate_governance

        self.snapshot["files"] = [".github/workflows/ci.yml"]
        self.governance.side_effect = evaluate_governance
        result = self.run_autopilot(dry_run=False)
        self.assertEqual(result["action"], "escalate_to_mark")
        self.assertFalse(result["done"])
        self.agent.assert_not_called()
        self.rm.assert_not_called()
        self.merge.assert_not_called()

    def test_real_tier2_governance_hands_off_to_rm(self):
        from sov_qa.governance_runner import evaluate_governance

        self.snapshot["files"] = ["sov_qa/governance_runner.py", "governance_pack/tier_rules.json"]
        self.governance.side_effect = evaluate_governance
        result = self.run_autopilot(repo="sov-qa", dry_run=False)

        self.assertNotIn("diff", self.governance.call_args.args[0])
        self.agent.assert_not_called()
        self.rm.assert_called_once()
        self.merge.assert_not_called()
        self.assertEqual(result["action"], "tier2_approved_manual_merge")
        self.assertEqual(result["tier"], "tier2_governance")
        self.assertEqual(result["reviewer_call_id"], CALL_ID)
        self.assertEqual(result["reviewer_family"], FAMILY)

    def test_tier2_approval_and_go_never_merge(self):
        self.snapshot["files"] = ["pyproject.toml"]
        self.governance.return_value = {
            "ok": True,
            "tier": "tier2_governance",
            "verdict": {
                "decision": "APPROVE", "tier": "tier2_governance"
            },
        }
        result = self.run_autopilot(dry_run=False)
        self.assertEqual(result["action"], "tier2_approved_manual_merge")
        self.assertEqual(result["reason"], "tier2_requires_manual_merge")
        self.assertFalse(result["done"])
        self.assertIs(result["ok"], True)
        self.rm.assert_called_once()
        self.merge.assert_not_called()
        self.github.assert_not_called()

    def test_incomplete_diff_escalates_before_review_or_merge(self):
        cases = (
            ("diff_truncated", {"diff_truncated": True}),
            ("diff_truncated", {"diff_excerpt": "+" * 16000}),
            ("diff_truncated", {"diff_excerpt": "+" * 16001}),
            ("diff_patch_missing", {"patchless_files": ["pyproject.toml"]}),
            ("diff_patch_missing", {"diff_excerpt": " \n"}),
        )
        for tier in ("tier1_auto", "tier2_governance"):
            self.governance.return_value = {
                "ok": True, "tier": tier, "verdict": {"decision": "APPROVE", "tier": tier},
            }
            for reason, evidence in cases if tier == "tier2_governance" else cases[:-1]:
                with self.subTest(tier=tier, reason=reason), patch.dict(self.snapshot, evidence):
                    result = self.run_autopilot(dry_run=False)
                    self.assertEqual(result["tier"], tier)
                    self.assertEqual(result["action"], "escalate_to_mark")
                    self.assertEqual(result["reason"], reason)
                    self.assertIs(result["needs_mark"], True)
                    self.assertEqual(result["recommended_label"], "needs-mark")
                    self.assertIs(result["ok"], False)
                    self.rm.assert_not_called()
                    self.merge.assert_not_called()

    def test_governance_rejection_blocks_rm_and_merge(self):
        self.governance.return_value["verdict"]["decision"] = "REJECT"
        result = self.run_autopilot(dry_run=False)
        self.assertEqual(result["action"], "governance_blocked")
        self.assertFalse(result["done"])
        self.rm.assert_not_called()
        self.merge.assert_not_called()

    def test_rm_rework_never_merges(self):
        self.rm_result["verdict"] = "REWORK"
        result = self.run_autopilot(dry_run=False)
        self.assertEqual(result["action"], "rework")
        self.assertEqual(result["reason"], "rm_not_go")
        self.assertFalse(result["done"])
        self.merge.assert_not_called()
        self.github.assert_not_called()

    def test_dry_run_records_audit_and_has_no_merge_put(self):
        result = self.run_autopilot(dry_run=True)
        self.assertEqual(result["action"], "dry_run")
        self.assertTrue(result["done"])
        self.assert_audit_fields(result)
        self.merge.assert_called_once()
        kwargs = self.merge.call_args.kwargs
        self.assertIs(kwargs["dry_run"], True)
        self.assertEqual(kwargs["head_sha"], HEAD)
        self.assertEqual(kwargs["base_sha"], BASE)
        self.assertEqual(
            kwargs["governance_verdict"],
            self.governance.return_value["verdict"],
        )
        self.assertEqual(kwargs["rm_verdict"], self.rm_result)
        self.assertEqual(self.rm.call_args.args[0]["ci_run_url"], CI_URL)
        self.github.assert_not_called()
        self.assert_no_tokens(result)

    def test_wrapped_rm_shape_preserves_reviewer_fields(self):
        self.rm.return_value = {
            "ok": True, "verdict": copy.deepcopy(self.rm_result)
        }
        result = self.run_autopilot()
        self.assertEqual(result["action"], "dry_run")
        self.assert_audit_fields(result)
        self.assertEqual(
            self.merge.call_args.kwargs["rm_verdict"], self.rm_result
        )

    def test_explicit_merge_posts_token_free_audit(self):
        self.merge.return_value = {"action": "merged", "done": True}
        self.github.side_effect = [(201, {"id": 42, "html_url": CI_URL})]
        result = self.run_autopilot(dry_run=False, post_comment=True)
        self.assertEqual(result["action"], "merged")
        self.assertTrue(result["done"])
        self.assert_audit_fields(result)
        self.assertTrue(result["comment"]["ok"])
        self.assertIs(self.merge.call_args.kwargs["dry_run"], False)
        self.github.assert_called_once()
        request = self.github.call_args.args[0]
        self.assertEqual(request.get_method(), "POST")
        body = json.loads(request.data)["body"]
        for expected in (CALL_ID, FAMILY, CI_URL, HEAD):
            self.assertIn(expected, body)
        self.assert_no_tokens(body)
        self.assert_no_tokens(result)

    def test_empty_merge_response_must_not_report_success(self):
        self.merge.return_value = {}
        with self.assertRaises(autopilot.AutopilotError):
            self.run_autopilot(dry_run=False)

    def test_unexpected_merge_exception_is_sanitized(self):
        self.merge.side_effect = RuntimeError(TOKEN + " " + AGENT_TOKEN)
        with self.assertRaises(autopilot.AutopilotError) as caught:
            self.run_autopilot(dry_run=False)
        self.assert_no_tokens(str(caught.exception))

    def test_agent_token_cannot_enter_audit_comment(self):
        self.rm_result["reviewer"]["call_id"] = AGENT_TOKEN
        self.merge.return_value = {"action": "merged", "done": True}
        self.github.side_effect = [(201, {"id": 42, "html_url": CI_URL})]
        with self.assertRaises(autopilot.AutopilotError) as caught:
            self.run_autopilot(dry_run=False, post_comment=True)
        self.github.assert_not_called()
        self.assert_no_tokens(str(caught.exception))

    def test_non_merge_branches_protect_agent_token_in_audit_comments(self):
        for action in (
            "governance_blocked",
            "rework",
            "tier2_approved_manual_merge",
        ):
            for inject_token in (True, False):
                with self.subTest(action=action, inject_token=inject_token):
                    tier = (
                        "tier2_governance"
                        if action == "tier2_approved_manual_merge"
                        else "tier1_auto"
                    )
                    self.snapshot["files"] = (
                        ["pyproject.toml"]
                        if tier == "tier2_governance"
                        else ["docs/guide.md"]
                    )
                    self.governance.return_value = {
                        "ok": action != "governance_blocked",
                        "tier": tier,
                        "verdict": {
                            "decision": (
                                "REJECT"
                                if action == "governance_blocked"
                                else "APPROVE"
                            ),
                            "tier": tier,
                        },
                    }
                    self.ci.return_value = {
                        "ok": True,
                        "run_url": (
                            AGENT_TOKEN
                            if inject_token and action == "governance_blocked"
                            else CI_URL
                        ),
                    }
                    self.rm.return_value = {
                        "verdict": "REWORK" if action == "rework" else "GO",
                        "reviewer": {
                            "call_id": (
                                AGENT_TOKEN
                                if inject_token and action != "governance_blocked"
                                else CALL_ID
                            ),
                            "family": FAMILY,
                        },
                    }
                    self.github.reset_mock()
                    self.github.side_effect = [
                        (201, {"id": 42, "html_url": CI_URL})
                    ]
                    if inject_token:
                        with self.assertRaises(autopilot.AutopilotError) as caught:
                            self.run_autopilot(dry_run=False, post_comment=True)
                        self.github.assert_not_called()
                        self.assert_no_tokens(str(caught.exception))
                    else:
                        result = self.run_autopilot(
                            dry_run=False, post_comment=True
                        )
                        self.assertEqual(result["action"], action)
                        self.assertFalse(result["done"])
                        self.assertTrue(result["comment"]["ok"])
                        self.github.assert_called_once()
                        request = self.github.call_args.args[0]
                        self.assertEqual(request.get_method(), "POST")
                        self.assert_no_tokens(json.loads(request.data))
                        self.assert_no_tokens(result)
                    self.merge.assert_not_called()
                    self.agent.assert_not_called()


class SmokeTests(OfflineCase):
    def smoke(self, **changes):
        kwargs = {
            "repo": "demo",
            "source_sha": HEAD,
            "instance": "offline-test",
            "reviewer_family": "script",
            "reviewer_call_id": "2" * 32,
        }
        kwargs.update(changes)
        return autopilot.run_post_merge_smoke_check(**kwargs)

    def report(self):
        return {
            "ok": True,
            "lanes": {
                "offline": {
                    "pass": True,
                    "call_id": "3" * 32,
                    "family": "offline",
                },
            },
        }

    def assert_rework(self, result):
        self.assertIs(result["done"], False)
        self.assertIs(result["ok"], False)
        verdict = result["post_merge_verdict"]
        self.assertEqual(verdict["scope"], "post_merge")
        self.assertEqual(verdict["verdict"], "REWORK")
        self.assertEqual(
            reviews.validate_verdict(
                verdict,
                reviews.load_review_pack(
                    Path(__file__).resolve().parent.parent / "review_pack"
                ),
            ),
            [],
        )

    def test_direct_smoke_report_pass(self):
        result = self.smoke(smoke_report=self.report())
        self.assertIs(result["done"], True)
        self.assertIs(result["ok"], True)
        self.process.assert_not_called()

    def test_injected_runner_json_pass(self):
        command = ["offline-smoke", "--json"]
        runner = Mock(
            return_value=subprocess.CompletedProcess(
                command, 0, stdout=json.dumps(self.report()), stderr=""
            )
        )
        result = self.smoke(smoke_cmd=command, runner=runner)
        self.assertIs(result["done"], True)
        self.assertIs(result["ok"], True)
        runner.assert_called_once_with(command, timeout=180.0)
        self.process.assert_not_called()

    def test_nonzero_garbage_and_nonobject_outputs_emit_valid_rework(self):
        for code, stdout in (
            (3, json.dumps(self.report())),
            (0, "not-json"),
            (0, "[]"),
            (0, ""),
        ):
            with self.subTest(code=code, stdout=stdout):
                runner = Mock(
                    return_value=subprocess.CompletedProcess(
                        ["offline-smoke"], code, stdout=stdout, stderr=""
                    )
                )
                result = self.smoke(
                    smoke_cmd=["offline-smoke"], runner=runner
                )
                self.assert_rework(result)
                runner.assert_called_once_with(
                    ["offline-smoke"], timeout=180.0
                )

    def test_runner_timeout_emits_valid_rework(self):
        runner = Mock(
            side_effect=subprocess.TimeoutExpired(["offline-smoke"], 1)
        )
        self.assert_rework(
            self.smoke(smoke_cmd=["offline-smoke"], runner=runner)
        )
        runner.assert_called_once()

    def test_default_subprocess_uses_argument_list_without_shell(self):
        command = ["offline-smoke", "literal;argument"]
        self.process.side_effect = None
        self.process.return_value = subprocess.CompletedProcess(
            command, 0, stdout=json.dumps(self.report()), stderr=""
        )
        result = self.smoke(smoke_cmd=command, timeout_s=12)
        self.assertIs(result["done"], True)
        self.process.assert_called_once()
        call = self.process.call_args
        self.assertEqual(call.args, (command,))
        self.assertIs(call.kwargs.get("shell", False), False)
        self.assertIs(call.kwargs["capture_output"], True)
        self.assertIs(call.kwargs["text"], True)
        self.assertIs(call.kwargs["check"], False)
        self.assertEqual(call.kwargs["timeout"], 12)

    def test_invalid_commands_are_rejected_before_execution(self):
        for command in (None, [], "", "offline-smoke", {}, [""], [7]):
            with self.subTest(command=command):
                runner = Mock()
                with self.assertRaisesRegex(
                    autopilot.AutopilotError, "^invalid_smoke_cmd$"
                ):
                    self.smoke(smoke_cmd=command, runner=runner)
                runner.assert_not_called()
        self.process.assert_not_called()

    def test_invalid_source_sha_is_rejected_before_execution(self):
        runner = Mock()
        with self.assertRaisesRegex(autopilot.AutopilotError, "^invalid_sha$"):
            self.smoke(
                source_sha="invalid", smoke_cmd=["offline-smoke"],
                runner=runner,
            )
        runner.assert_not_called()
        self.process.assert_not_called()


class CLITests(OfflineCase):
    def argv(self):
        return [
            "--owner", "example",
            "--repo", "demo",
            "--pr", "7",
            "--author-family", "offline-author-family",
            "--sov-agent-url", "https://agent.invalid",
        ]

    def invoke(self, argv, environment):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.dict(os.environ, environment, clear=True):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = autopilot.main(argv)
        self.assert_no_tokens(stdout.getvalue())
        self.assert_no_tokens(stderr.getvalue())
        return code, json.loads(stdout.getvalue())

    def test_missing_env_tokens_fail_cleanly(self):
        cases = (
            ({}, "missing_github_token"),
            ({"GITHUB_TOKEN": TOKEN}, "missing_sov_agent_token"),
            (
                {"SOV_AGENT_CALLER_TOKEN": AGENT_TOKEN},
                "missing_github_token",
            ),
        )
        with patch.object(autopilot, "run_pr_autopilot") as run:
            for environment, reason in cases:
                with self.subTest(reason=reason, environment=list(environment)):
                    code, result = self.invoke(self.argv(), environment)
                    self.assertEqual(code, 1)
                    self.assertEqual(
                        result,
                        {"done": False, "action": "error", "reason": reason},
                    )
            run.assert_not_called()

    def test_env_tokens_and_explicit_merge_switch(self):
        environment = {
            "GITHUB_TOKEN": TOKEN,
            "SOV_AGENT_CALLER_TOKEN": AGENT_TOKEN,
        }
        for flags, dry_run, action in (
            ([], True, "dry_run"),
            (["--merge"], False, "merged"),
        ):
            with self.subTest(dry_run=dry_run):
                with patch.object(
                    autopilot, "run_pr_autopilot", autospec=True,
                    return_value={"done": True, "action": action},
                ) as run:
                    code, result = self.invoke(
                        self.argv() + flags, environment
                    )
                self.assertEqual(code, 0)
                self.assertEqual(result["action"], action)
                run.assert_called_once()
                self.assertEqual(run.call_args.kwargs["github_token"], TOKEN)
                self.assertEqual(
                    run.call_args.kwargs["sov_agent_token"], AGENT_TOKEN
                )
                self.assertIs(run.call_args.kwargs["dry_run"], dry_run)

    def test_token_arguments_are_rejected_without_echoing_values(self):
        for flag in (
            "--github-token",
            "--sov-agent-token",
            "--sov-agent-caller-token",
        ):
            with self.subTest(flag=flag):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with patch.dict(os.environ, {}, clear=True):
                    with patch.object(autopilot, "run_pr_autopilot") as run:
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            with self.assertRaises(SystemExit) as caught:
                                autopilot.main(self.argv() + [flag, TOKEN])
                        self.assertEqual(caught.exception.code, 2)
                        run.assert_not_called()
                self.assert_no_tokens(stdout.getvalue())
                self.assert_no_tokens(stderr.getvalue())

    def test_cli_exception_output_is_sanitized(self):
        with patch.object(
            autopilot, "run_pr_autopilot",
            side_effect=RuntimeError(TOKEN + " " + AGENT_TOKEN),
        ):
            code, result = self.invoke(
                self.argv(),
                {
                    "GITHUB_TOKEN": TOKEN,
                    "SOV_AGENT_CALLER_TOKEN": AGENT_TOKEN,
                },
            )
        self.assertEqual(code, 1)
        self.assertEqual(result["action"], "error")
        self.assertEqual(result["reason"], "*** ***")

    def test_post_merge_only_end_to_end_without_tokens(self):
        report = {
            "ok": True,
            "lanes": {
                "offline": {
                    "pass": True,
                    "call_id": "3" * 32,
                    "family": "offline",
                },
            },
        }
        code, result = self.invoke(
            [
                "--post-merge-only",
                "--repo", "demo",
                "--source-sha", HEAD,
                "--instance", "offline-test",
                "--reviewer-call-id", "2" * 32,
                "--smoke-report-json", json.dumps(report),
            ],
            {},
        )
        self.assertEqual(code, 0)
        self.assertIs(result["done"], True)
        self.assertIs(result["ok"], True)
        self.process.assert_not_called()

    def test_post_merge_only_failure_returns_nonzero(self):
        code, result = self.invoke(
            [
                "--post-merge-only",
                "--repo", "demo",
                "--source-sha", HEAD,
                "--instance", "offline-test",
                "--reviewer-call-id", "2" * 32,
                "--smoke-report-json",
                json.dumps({"ok": False, "lanes": {}}),
            ],
            {},
        )
        self.assertEqual(code, 2)
        self.assertIs(result["done"], False)
        self.assertIs(result["ok"], False)
        verdict = result["post_merge_verdict"]
        self.assertEqual(verdict["scope"], "post_merge")
        self.assertEqual(verdict["verdict"], "REWORK")
        self.assertEqual(
            reviews.validate_verdict(
                verdict,
                reviews.load_review_pack(
                    Path(__file__).resolve().parent.parent / "review_pack"
                ),
            ),
            [],
        )
        self.process.assert_not_called()


if __name__ == "__main__":
    unittest.main()
