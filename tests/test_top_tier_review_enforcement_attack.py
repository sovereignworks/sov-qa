"""Adversarial tests for top-tier review policy and attempt logging.

Run:
    python3 -W error -m unittest \
        tests.test_top_tier_review_enforcement_attack

No real HTTP requests are made. Policy tests use the real repository pack
and mock prompt construction and verdict validation; ledger tests isolate
the review body.
Assertions express the required security behavior, including known red cases.
"""

import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from contextlib import ExitStack

from sov_qa import rm_skill_runner as runner


CLASSES = ("gate", "security", "broker-core")
DENIED = (
    "claude-haiku-4-5",
    "claude-haiku4-5",
    "gpt-5-mini",
    "gemini-flash",
    "gpt-oss-20b",
    "unlisted-review-model",
)
PREFIX_ATTACKS = (
    "claude-opus-unlisted",
    "claude-fable-unlisted",
    "gpt-6-unlisted",
    "gpt-5-unlisted",
    "gemini-unlisted-high",
    "gemini-unlisted-pro",
    "grok-4-unlisted",
    "muse-full-unlisted",
    "muse-wonder-1.0-unlisted",
)
TOP = (
    "claude-opus-4-6",
    "claude-fable-1.0",
    "gpt-6.2-sol",
    "gpt-6-astra",
    "gemini-4-neon-high",
    "grok-4.7",
    "muse-wonder-1.0",
)
HEAD = "a" * 40
NEXT_HEAD = "b" * 40
BASE = "c" * 40
TOKEN = "TEST_ONLY_TOKEN_MUST_NOT_APPEAR_IN_LEDGER"
PACK_DIR = Path(__file__).resolve().parents[1] / "review_pack"


def context(category="security", head=HEAD):
    return {
        "scope": "pr",
        "repo": "sov-qa",
        "pr": 20,
        "head_sha": head,
        "base_sha": BASE,
        "class": category,
        "author_family": "openai",
        "input": "Review PR 20",
        "files": [{
            "gate": "sov_qa/rm_skill_runner.py",
            "security": "src/auth.py",
            "broker-core": "src/router.py",
        }[category]],
        "diff": "diff --git a/example.py b/example.py\n",
    }


def verdict(outcome="GO", head=HEAD):
    return {
        "scope": "pr",
        "repo": "sovereignworks/sov-qa",
        "pr": 20,
        "head_sha": head,
        "base_sha": BASE,
        "class": "security",
        "verdict": outcome,
        "reviewer": {
            "family": "anthropic",
            "author_family": "openai",
            "model": "SELF_REPORTED_MODEL_MUST_BE_REPLACED",
            "call_id": "self-reported-call",
        },
        "evidence": {
            "repo": "sovereignworks/sov-qa",
            "pr": 20,
            "head_sha": head,
            "base_sha": BASE,
        },
        "findings": [],
    }


class ReachedAnswerParsing(Exception):
    """Stop after the real post-call policy, before verdict validation."""


class ModelClassificationTests(unittest.TestCase):
    def test_required_models_are_denied(self):
        for model in DENIED:
            with self.subTest(model=model):
                self.assertFalse(runner.is_top_tier_reviewer_model(model))

    def test_unlisted_prefix_variants_are_denied(self):
        for model in PREFIX_ATTACKS:
            with self.subTest(model=model):
                self.assertFalse(runner.is_top_tier_reviewer_model(model))

    def test_required_top_models_are_allowed(self):
        for model in TOP:
            with self.subTest(model=model):
                self.assertTrue(runner.is_top_tier_reviewer_model(model))

    def test_invalid_model_values_fail_closed(self):
        for model in (None, "", " ", 1, True, [], {}):
            with self.subTest(model=model):
                self.assertFalse(runner.is_top_tier_reviewer_model(model))


class AttestationTests(unittest.TestCase):
    def assert_error(self, code, response):
        with self.assertRaises(runner.ReviewSkillError) as caught:
            runner._extract_served_model(response)
        self.assertEqual(str(caught.exception), code)

    def test_supported_attestation_locations(self):
        model = "gpt-6.2-sol"
        lane = "client/service/" + model
        responses = (
            {"model": model},
            {"lane_key": lane},
            {"lane": lane},
            {"selection": {"model": model}},
            {"selected": {"model": model}},
            {"selection": {"lane_key": lane}},
            {"selected": {"lane": lane}},
            {"selection": lane},
            {"selected": lane},
        )
        for response in responses:
            with self.subTest(response=response):
                actual, _, _ = runner._extract_served_model(response)
                self.assertEqual(actual, model)

    def test_conflicting_models_fail_closed(self):
        responses = (
            {
                "model": "gpt-6.2-sol",
                "lane_key": "client/service/claude-haiku-4-5",
            },
            {
                "model": "gpt-6.2-sol",
                "selected": {"model": "gpt-5-mini"},
            },
            {
                "selection": {"model": "gpt-6.2-sol"},
                "selected": {"model": "gpt-5-mini"},
            },
            {"review_tier": "top", "selected": {"review_tier": "smoke"}},
        )
        for response in responses:
            with self.subTest(response=response):
                self.assert_error(
                    "conflicting_reviewer_model_attestation", response
                )

    def test_invalid_attestation_values_fail_closed(self):
        for field in ("model", "lane_key", "lane", "review_tier"):
            for value in ("", " ", 42, True, [], {}):
                with self.subTest(field=field, value=value):
                    self.assert_error(
                        "invalid_reviewer_model_attestation",
                        {field: value},
                    )

    def test_answer_model_is_not_broker_attestation(self):
        response = {"answer": json.dumps(verdict())}
        self.assertEqual(
            runner._extract_served_model(response), (None, None, None)
        )


class PolicyBoundaryTests(unittest.TestCase):
    """Exercise the actual pre-call and post-call policy.

    Pack loading and file classification use the real repository pack.
    Parsing is stopped deliberately after post-call enforcement so that
    unrelated verdict-schema requirements cannot masquerade as rejection.
    """

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)

        self.stack.enter_context(
            patch.object(runner, "build_review_prompt", return_value="review")
        )
        self.stack.enter_context(
            patch.object(runner, "validate_verdict", return_value=[])
        )
        self.parse = self.stack.enter_context(
            patch.object(
                runner,
                "extract_json_object",
                side_effect=ReachedAnswerParsing,
            )
        )
        self.broker = self.stack.enter_context(
            patch.object(runner, "call_sov_agent")
        )
        self.attestation = {
            "model": "claude-opus-4-6",
            "lane_key": "client/service/claude-opus-4-6",
            "review_tier": "top",
        }

        def serve(*args, **kwargs):
            kwargs["_attestation_sink"].update(self.attestation)
            return "broker-call", "anthropic", "{}"

        self.broker.side_effect = serve

    def invoke(self, category="security", select=None, **extra):
        return runner.review_with_skill(
            context(category),
            pack_dir=PACK_DIR,
            base_url="https://broker.invalid",
            token=TOKEN,
            opener=MagicMock(name="unused_network_opener"),
            require_files=False,
            select=select,
            **extra,
        )

    def assert_pre_call_denied(self, category, select):
        self.broker.reset_mock()
        self.parse.reset_mock()
        with self.assertRaises(runner.ReviewSkillError) as caught:
            self.invoke(category, select)
        self.assertIn(
            str(caught.exception),
            {
                "reviewer_model_below_top_tier",
                "reviewer_tier_below_top",
                "invalid_selection",
                "invalid_reviewer_model_attestation",
                "conflicting_reviewer_model_attestation",
            },
        )
        self.broker.assert_not_called()
        self.parse.assert_not_called()

    def assert_post_call_denied(self, category, attestation):
        self.broker.reset_mock()
        self.parse.reset_mock()
        self.attestation = attestation
        with self.assertRaises(runner.ReviewSkillError) as caught:
            self.invoke(category)
        self.assertIn(
            str(caught.exception),
            {
                "reviewer_model_below_top_tier",
                "reviewer_tier_below_top",
                "missing_reviewer_model_attestation",
                "invalid_reviewer_model_attestation",
            },
        )
        self.broker.assert_called_once()
        self.parse.assert_not_called()

    def test_denied_models_never_reach_broker(self):
        for category in CLASSES:
            for model in DENIED + PREFIX_ATTACKS:
                for selector in (
                    {"model": model},
                    {"lane": "client/service/" + model},
                    {"lane_key": "client/service/" + model},
                ):
                    with self.subTest(category=category, selector=selector):
                        self.assert_pre_call_denied(category, selector)

    def test_conflicting_selectors_never_reach_broker(self):
        selectors = (
            {
                "model": "gpt-6.2-sol",
                "lane_key": "client/service/claude-haiku-4-5",
            },
            {
                "model": "gpt-6.2-sol",
                "lane": "client/service/gpt-5-mini",
            },
            {
                "lane": "client/service/gpt-6.2-sol",
                "lane_key": "client/service/gemini-flash",
            },
            {"lane_key": "malformed"},
        )
        for category in CLASSES:
            for selector in selectors:
                with self.subTest(category=category, selector=selector):
                    self.assert_pre_call_denied(category, selector)

    def test_non_top_requested_tier_never_reaches_broker(self):
        for category in CLASSES:
            for tier in ("smoke", "standard", "", 1):
                with self.subTest(category=category, tier=tier):
                    self.assert_pre_call_denied(
                        category,
                        {"model": "gpt-6.2-sol", "review_tier": tier},
                    )

    def test_denied_attested_models_cannot_be_rescued_by_top_tier(self):
        for category in CLASSES:
            for model in DENIED + PREFIX_ATTACKS:
                with self.subTest(category=category, model=model):
                    self.assert_post_call_denied(
                        category,
                        {
                            "model": model,
                            "lane_key": "client/service/" + model,
                            "review_tier": "top",
                        },
                    )

    def test_missing_model_attestation_is_rejected(self):
        for category in CLASSES:
            for attestation in ({}, {"review_tier": "top"}):
                with self.subTest(
                    category=category, attestation=attestation
                ):
                    self.assert_post_call_denied(category, attestation)

    def test_non_top_attested_tier_is_rejected(self):
        for category in CLASSES:
            self.assert_post_call_denied(
                category,
                {"model": "gpt-6.2-sol", "review_tier": "smoke"},
            )

    def test_top_models_pass_policy_and_selectors_are_injected(self):
        for category in CLASSES:
            for model in TOP:
                with self.subTest(category=category, model=model):
                    self.broker.reset_mock()
                    self.attestation = {
                        "model": model,
                        "lane_key": "client/service/" + model,
                        "review_tier": "top",
                    }
                    original = {
                        "model": model,
                        "lane": "client/service/" + model,
                        "capability": "caller-supplied-capability",
                    }
                    before = dict(original)
                    with self.assertRaises(ReachedAnswerParsing):
                        self.invoke(category, original)
                    self.broker.assert_called_once()
                    selected = self.broker.call_args.kwargs["select"]
                    self.assertEqual(selected["model"], model)
                    self.assertEqual(selected["lane"], original["lane"])
                    self.assertEqual(selected["review_tier"], "top")
                    self.assertEqual(
                        selected["capability"], "top_tier_review"
                    )
                    self.assertEqual(original, before)

    def test_default_selection_receives_required_constraints(self):
        for category in CLASSES:
            with self.subTest(category=category):
                with self.assertRaises(ReachedAnswerParsing):
                    self.invoke(category)
                selected = self.broker.call_args.kwargs["select"]
                self.assertEqual(selected["review_tier"], "top")
                self.assertEqual(selected["capability"], "top_tier_review")

    def test_attested_model_overwrites_self_report_before_validation(self):
        for model in TOP:
            with self.subTest(model=model):
                answer = verdict()
                self.attestation = {"model": model, "review_tier": "top"}
                self.parse.side_effect = None
                self.parse.return_value = answer
                self.broker.reset_mock()
                self.parse.reset_mock()

                # Downstream evidence validation is outside this unit test.
                # The mutation must already have happened before it runs.
                with self.assertRaisesRegex(
                    runner.ReviewSkillError, "^review_target_mismatch$"
                ):
                    self.invoke()

                self.broker.assert_called_once()
                self.parse.assert_called_once()
                self.assertEqual(answer["reviewer"]["model"], model)
                self.assertEqual(
                    answer["reviewer"]["call_id"], "broker-call"
                )
                self.assertEqual(
                    answer["reviewer"]["family"], "anthropic"
                )

    def test_false_cannot_disable_high_stakes_policy(self):
        for category in CLASSES:
            with self.subTest(category=category):
                self.broker.reset_mock()
                self.attestation = {
                    "model": "gpt-5-mini",
                    "review_tier": "smoke",
                }
                with self.assertRaises(runner.ReviewSkillError):
                    self.invoke(
                        category,
                        {"model": "gpt-5-mini"},
                        require_top_tier=False,
                    )
                self.broker.assert_not_called()


class LedgerTests(unittest.TestCase):
    def setUp(self):
        # TemporaryDirectory owns the directory removed by its cleanup.
        self.temp = tempfile.TemporaryDirectory(
            prefix="review-enforcement-attack-"
        )
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.log = str(self.root / "attempts.jsonl")

    def rows(self):
        return runner.load_review_attempts(self.log)

    def review(self, ctx=None):
        return runner.review_with_skill(
            context() if ctx is None else ctx,
            pack_dir="unused-mocked-pack",
            base_url="https://broker.invalid",
            token=TOKEN,
            attempt_log_path=self.log,
        )

    def test_path_objects_are_supported(self):
        path = self.root / "path-object.jsonl"
        record = {
            "repo": "sov-qa", "pr": 20,
            "head_sha": HEAD, "verdict": "GO",
        }
        runner.record_review_attempt(path, record)
        self.assertEqual(runner.load_review_attempts(path), [record])

    def test_go_rework_and_sanitized_error_are_appended(self):
        with patch.object(
            runner, "_review_with_skill_impl", return_value=verdict()
        ):
            self.review()

        initial = Path(self.log).read_bytes()
        with patch.object(
            runner,
            "_review_with_skill_impl",
            side_effect=runner.ReviewSkillError("invalid_answer"),
        ):
            with self.assertRaisesRegex(
                runner.ReviewSkillError, "^invalid_answer$"
            ):
                self.review()

        self.assertTrue(Path(self.log).read_bytes().startswith(initial))
        with patch.object(
            runner,
            "_review_with_skill_impl",
            return_value=verdict("REWORK"),
        ):
            self.review()

        rows = self.rows()
        self.assertEqual(len(rows), 3)
        self.assertEqual(
            [row["verdict"] for row in rows], ["GO", None, "REWORK"]
        )
        self.assertEqual(rows[1]["error"], "invalid_answer")
        self.assertNotIn(TOKEN, Path(self.log).read_text("utf-8"))
        for row in rows:
            self.assertEqual(row["repo"], "sov-qa")
            self.assertEqual(row["pr"], 20)
            self.assertEqual(row["head_sha"], HEAD)
            self.assertTrue(row["timestamp"])

    def test_prior_rework_blocks_before_review_and_records_block(self):
        with patch.object(
            runner,
            "_review_with_skill_impl",
            return_value=verdict("REWORK"),
        ):
            self.review()

        with patch.object(runner, "_review_with_skill_impl") as body:
            with self.assertRaisesRegex(
                runner.ReviewSkillError, "^rework_shopping_blocked$"
            ):
                self.review()
            body.assert_not_called()

        rows = self.rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[-1]["error"], "rework_shopping_blocked")

    def test_new_head_allows_fresh_review(self):
        with patch.object(
            runner,
            "_review_with_skill_impl",
            return_value=verdict("REWORK"),
        ):
            self.review()

        with patch.object(
            runner,
            "_review_with_skill_impl",
            return_value=verdict(head=NEXT_HEAD),
        ) as body:
            self.review(context(head=NEXT_HEAD))
            body.assert_called_once()

        self.assertEqual(
            [row["head_sha"] for row in self.rows()], [HEAD, NEXT_HEAD]
        )

    def test_other_repo_or_pr_does_not_share_rework_block(self):
        runner.record_review_attempt(
            self.log,
            {
                "repo": "sovereignworks/sov-qa",
                "pr": 20,
                "head_sha": HEAD,
                "verdict": "REWORK",
            },
        )
        alternatives = (
            {"repo": "another-repo"},
            {"pr": 21},
        )
        for changes in alternatives:
            with self.subTest(changes=changes):
                ctx = context()
                ctx.update(changes)
                with patch.object(
                    runner,
                    "_review_with_skill_impl",
                    return_value=verdict(),
                ) as body:
                    self.review(ctx)
                    body.assert_called_once()

    @unittest.skipUnless(
        hasattr(os, "symlink"), "OS does not expose symlink support"
    )
    def test_final_symlink_is_rejected_for_read_and_write(self):
        target = self.root / "real.jsonl"
        target.write_text("", encoding="utf-8")
        link = self.root / "link.jsonl"
        link.symlink_to(target)

        operations = (
            lambda: runner.load_review_attempts(str(link)),
            lambda: runner.record_review_attempt(
                str(link), {"verdict": "GO"}
            ),
        )
        for operation in operations:
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(
                    runner.ReviewSkillError,
                    "^invalid_review_attempt_log$",
                ):
                    operation()
        self.assertEqual(target.read_bytes(), b"")

    @unittest.skipUnless(
        hasattr(os, "symlink"), "OS does not expose symlink support"
    )
    def test_symlinked_parent_is_rejected(self):
        actual = self.root / "actual"
        actual.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(actual, target_is_directory=True)
        path = str(alias / "attempts.jsonl")

        with self.assertRaisesRegex(
            runner.ReviewSkillError, "^invalid_review_attempt_log$"
        ):
            runner.record_review_attempt(path, {"verdict": "GO"})
        self.assertFalse((actual / "attempts.jsonl").exists())

    def test_corrupt_ledger_blocks_before_review(self):
        for contents in ("not-json\n", "[]\n", '{"verdict":'):
            with self.subTest(contents=contents):
                Path(self.log).write_text(contents, encoding="utf-8")
                with patch.object(
                    runner, "_review_with_skill_impl"
                ) as body:
                    with self.assertRaisesRegex(
                        runner.ReviewSkillError,
                        "^invalid_review_attempt_log$",
                    ):
                        self.review()
                    body.assert_not_called()

    def test_incomplete_rework_record_fails_closed(self):
        Path(self.log).write_text(
            '{"repo":"sovereignworks/sov-qa","pr":20,'
            '"verdict":"REWORK"}\n',
            encoding="utf-8",
        )
        with patch.object(
            runner, "_review_with_skill_impl", return_value=verdict()
        ) as body:
            with self.assertRaises(runner.ReviewSkillError):
                self.review()
            body.assert_not_called()

    def test_top_level_secrets_are_removed(self):
        runner.record_review_attempt(
            self.log,
            {
                "repo": "sov-qa",
                "pr": 20,
                "head_sha": HEAD,
                "verdict": "GO",
                "token": TOKEN,
                "Authorization": TOKEN,
                "api_key": TOKEN,
                "password": TOKEN,
                "client_secret": TOKEN,
            },
        )
        self.assertNotIn(TOKEN, Path(self.log).read_text("utf-8"))
        self.assertEqual(self.rows(), [{
            "repo": "sov-qa", "pr": 20,
            "head_sha": HEAD, "verdict": "GO",
        }])

    def test_nested_secrets_are_removed_and_record_is_persisted(self):
        record = {
            "repo": "sov-qa",
            "pr": 20,
            "head_sha": HEAD,
            "verdict": "GO",
            "details": {
                "authorization": TOKEN,
                "items": [{"api_key": TOKEN, "note": "retained"}],
            },
        }
        original = copy.deepcopy(record)
        runner.record_review_attempt(self.log, record)
        self.assertEqual(self.rows(), [{
            "repo": "sov-qa",
            "pr": 20,
            "head_sha": HEAD,
            "verdict": "GO",
            "details": {"items": [{"note": "retained"}]},
        }])
        self.assertNotIn(TOKEN, Path(self.log).read_text("utf-8"))
        self.assertEqual(record, original)

    def test_secret_key_variants_are_removed_from_persisted_records(self):
        for key in ("access_token", "refresh_token", "private_key"):
            with self.subTest(key=key):
                path = self.root / (key + ".jsonl")
                record = {
                    "repo": "sov-qa", "pr": 20,
                    "head_sha": HEAD, "verdict": "GO",
                    key: TOKEN,
                    "details": {key: TOKEN, "note": "retained"},
                }
                original = copy.deepcopy(record)
                runner.record_review_attempt(path, record)
                self.assertEqual(runner.load_review_attempts(path), [{
                    "repo": "sov-qa", "pr": 20,
                    "head_sha": HEAD, "verdict": "GO",
                    "details": {"note": "retained"},
                }])
                self.assertNotIn(TOKEN, path.read_text("utf-8"))
                self.assertEqual(record, original)

    def test_token_values_and_dictionary_keys_are_scrubbed(self):
        record = {
            "repo": "sov-qa", "pr": 20,
            "head_sha": HEAD, "verdict": "GO",
            "details": {
                "abc123": "x",
                "note": "before abc123 after",
                "items": [{"label": "abc123"}],
            },
        }
        original = copy.deepcopy(record)
        clean = runner._scrub_attempt_value(record, "abc123")
        runner.record_review_attempt(self.log, clean)
        self.assertEqual(self.rows(), [{
            "repo": "sov-qa", "pr": 20,
            "head_sha": HEAD, "verdict": "GO",
            "details": {
                "***": "x",
                "note": "before *** after",
                "items": [{"label": "***"}],
            },
        }])
        self.assertNotIn("abc123", Path(self.log).read_text("utf-8"))
        self.assertEqual(record, original)

    def test_wrapper_scrubs_token_values_and_dictionary_keys(self):
        answer = verdict()
        answer["reviewer"].update({
            "call_id": "before " + TOKEN + " after",
            "model": {TOKEN: "x", "label": TOKEN},
        })
        with patch.object(
            runner, "_review_with_skill_impl", return_value=answer
        ):
            self.review()
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verdict"], "GO")
        self.assertEqual(rows[0]["call_id"], "before *** after")
        self.assertEqual(rows[0]["model"], {"***": "x", "label": "***"})
        self.assertNotIn(TOKEN, Path(self.log).read_text("utf-8"))

    def test_short_token_preserves_repo_and_rework_block(self):
        ctx = context()
        ctx["repo"] = "abc-project"

        def invoke():
            return runner.review_with_skill(
                ctx,
                pack_dir="unused-mocked-pack",
                base_url="https://broker.invalid",
                token="abc",
                attempt_log_path=self.log,
            )

        with patch.object(
            runner, "_review_with_skill_impl", return_value=verdict("REWORK")
        ) as body:
            invoke()
            body.assert_called_once()
        with patch.object(runner, "_review_with_skill_impl") as body:
            for attempt in (2, 3):
                with self.subTest(attempt=attempt):
                    with self.assertRaisesRegex(
                        runner.ReviewSkillError, "^rework_shopping_blocked$"
                    ):
                        invoke()
            body.assert_not_called()
        rows = self.rows()
        self.assertEqual(len(rows), 3)
        self.assertEqual([row["repo"] for row in rows], ["abc-project"] * 3)
        self.assertEqual(rows[0]["verdict"], "REWORK")
        self.assertEqual(
            [row["error"] for row in rows[1:]],
            ["rework_shopping_blocked"] * 2,
        )

    def test_changed_base_and_class_do_not_bypass_prior_rework(self):
        runner.record_review_attempt(self.log, {
            "repo": "sov-qa", "pr": 20, "head_sha": HEAD,
            "base_sha": BASE, "class": "security", "verdict": "REWORK",
        })
        for changes in (
            {"base_sha": "d" * 40},
            {"class": "docs"},
            {"base_sha": "e" * 40, "class": "docs"},
        ):
            with self.subTest(changes=changes):
                ctx = context()
                ctx.update(changes)
                with patch.object(runner, "_review_with_skill_impl") as body:
                    with self.assertRaisesRegex(
                        runner.ReviewSkillError, "^rework_shopping_blocked$"
                    ):
                        self.review(ctx)
                    body.assert_not_called()
        rows = self.rows()
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0]["verdict"], "REWORK")
        self.assertEqual(
            [row["error"] for row in rows[1:]],
            ["rework_shopping_blocked"] * 3,
        )

    def test_rework_with_error_still_blocks_shopping(self):
        runner.record_review_attempt(self.log, {
            "repo": "sov-qa", "pr": 20, "head_sha": HEAD,
            "verdict": "REWORK", "error": "invalid_answer",
        })
        with patch.object(runner, "_review_with_skill_impl") as body:
            with self.assertRaisesRegex(
                runner.ReviewSkillError, "^rework_shopping_blocked$"
            ):
                self.review()
            body.assert_not_called()
        rows = self.rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["verdict"], "REWORK")
        self.assertEqual(rows[1]["error"], "rework_shopping_blocked")

    def test_unexpected_exception_is_recorded_without_exception_text(self):
        with patch.object(
            runner,
            "_review_with_skill_impl",
            side_effect=RuntimeError(TOKEN),
        ):
            with self.assertRaises(RuntimeError):
                self.review()

        self.assertTrue(
            Path(self.log).exists(),
            "Unexpected exceptions must leave a sanitized attempt record",
        )
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["error"])
        self.assertNotIn(TOKEN, Path(self.log).read_text("utf-8"))


if __name__ == "__main__":
    unittest.main()
