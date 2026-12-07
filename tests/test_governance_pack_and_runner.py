"""Security regression contracts for the governance runner.

All transport is synthetic. Unresolved security defects must fail tests.
Golden cases must supply inputs and explicit expected results.
"""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from sov_qa import governance_runner as runner


PACK = Path(__file__).resolve().parents[1] / "governance_pack"
AUTHOR = "muse"
FAMILIES = ("family_a", "family_b")
IDS = ("a" * 32, "b" * 32)
BASE_SHA = "1" * 40
HEAD_SHA = "2" * 40
ORIGIN = "https://review.invalid"


class Clock:
    def __init__(self):
        self.value = 0.0

    def monotonic(self):
        return self.value


class Transport:
    """POST/GET-aware script with assertions outside runner exception handling."""

    def __init__(self, events=(), clock=None):
        self.events = copy.deepcopy(list(events))
        self.clock = clock
        self.calls = []
        self.errors = []

    def __call__(self, url, data, headers, timeout):
        method = "GET" if data is None else "POST"
        payload = None
        if data is not None:
            payload = json.loads(data.decode("utf-8"))
        self.calls.append({
            "method": method,
            "url": url,
            "payload": payload,
            "headers": dict(headers),
            "timeout": timeout,
        })
        if not self.events:
            self.errors.append("unexpected_request")
            return {}
        event = self.events.pop(0)
        if method != event["method"]:
            self.errors.append("wrong_method")
        expected_url = ORIGIN + event["route"]
        if url != expected_url:
            self.errors.append("wrong_route")
        if timeout <= 0:
            self.errors.append("nonpositive_timeout")
        if self.clock is not None:
            self.clock.value += event.get("elapsed", 0.0)
        return copy.deepcopy(event["response"])


def terminal(index=0, decision="APPROVE", **changes):
    result = {
        "state": "done",
        "call_id": IDS[index],
        "served_family": FAMILIES[index],
        "answer": json.dumps({"decision": decision}),
    }
    result.update(changes)
    return result


def event(response, method="POST", index=0, elapsed=0.0):
    route = "/v1/calls"
    if method == "GET":
        route += "/" + IDS[index] + "?wait_s=0"
    return {
        "method": method,
        "route": route,
        "response": response,
        "elapsed": elapsed,
    }


class GovernanceSecurityTests(unittest.TestCase):
    def setUp(self):
        self.transports = []
        self.network_attempts = []

        def forbidden_network(*args, **kwargs):
            self.network_attempts.append(True)
            raise AssertionError("Real network access is forbidden")

        for name in ("urlopen", "build_opener"):
            guard = patch.object(
                runner.urllib.request, name, side_effect=forbidden_network
            )
            guard.start()
            self.addCleanup(guard.stop)
        self.pack = runner.load_governance_pack(PACK)

    def tearDown(self):
        # Check outside evaluate_governance, which may catch exceptions.
        self.assertEqual(self.network_attempts, [])
        for transport in self.transports:
            self.assertEqual(transport.errors, [])

    def transport(self, events=(), clock=None):
        result = Transport(events, clock)
        self.transports.append(result)
        return result

    def context(
        self, path="pyproject.toml", *, provenance_verified=True,
        evidence_cleared=True, **changes
    ):
        result = {
            "provenance_verified": provenance_verified,
            "evidence_cleared": evidence_cleared,
            "repo": "sov-qa",
            "pr": 14,
            "base_sha": BASE_SHA,
            "head_sha": HEAD_SHA,
            "author_family": AUTHOR,
            "files": [path],
            "diff": (
                "diff --git a/pyproject.toml b/pyproject.toml\n"
                "--- a/pyproject.toml\n+++ b/pyproject.toml\n"
                "@@ -1 +1 @@\n-old = 1\n+new = 2\n"
            ),
        }
        result.update(changes)
        return result

    def evaluate(self, context=None, transport=None, **options):
        if context is None:
            context = self.context()
        if transport is None:
            transport = self.transport([
                event(terminal(0)), event(terminal(1))
            ])
        arguments = {
            "pack_dir": PACK,
            "base_url": ORIGIN,
            "reviewers": FAMILIES,
            "opener": transport,
        }
        arguments.update(options)
        verdict = runner.evaluate_governance(context, **arguments)
        self.assertEqual(transport.errors, [])
        return verdict, transport

    def request(self, transport, **options):
        arguments = {
            "base_url": ORIGIN,
            "selector": {"family": FAMILIES[0]},
            "context": self.context(),
            "policies": {},
            "timeout_s": 5.0,
            "opener": transport,
        }
        arguments.update(options)
        return runner._request_opinion(**arguments)

    def assert_error(self, callback, code=None):
        with self.assertRaises(runner.GovernanceError) as caught:
            callback()
        if code is not None:
            self.assertEqual(str(caught.exception), code)

    def assert_denied(self, context, **options):
        verdict, transport = self.evaluate(context, **options)
        self.assertNotEqual(verdict["decision"], "APPROVE")
        return verdict, transport

    def valid_verdict(self):
        opinions = [
            {
                "family": family,
                "decision": "APPROVE",
                "call_id": call_id,
            }
            for family, call_id in zip(FAMILIES, IDS)
        ]
        return {
            "schema_version": "1.0",
            "decision": "APPROVE",
            "verdict": "APPROVE",
            "tier": "tier2_governance",
            "repo": "sov-qa",
            "pr": 14,
            "base_sha": BASE_SHA,
            "head_sha": HEAD_SHA,
            "blocking_policies": ["G2"],
            "policies_checked": ["G1", "G2"],
            "reasons": ["tier2_basename"],
            "escalate_reason": None,
            "author_family": AUTHOR,
            "opinions": opinions,
            "reviewer_opinions": copy.deepcopy(opinions),
        }

    def protected_freeze(self):
        pack = copy.deepcopy(self.pack)
        pack["policies"] = {
            "policies": [{"id": "G" + str(n)} for n in range(1, 7)],
            "freeze_active": True,
            "freeze_exempt_repos": [],
            "freeze_exempt_stories": [],
        }
        return pack

    # B1: revision binding, rename expansion, and complete evidence.

    def test_revision_binding_is_required_and_typed(self):
        invalid = {
            "repo": (None, "", "../outside", [], 12),
            "pr": (None, 0, -1, True, "14", []),
            "base_sha": (None, "", "a" * 39, "z" * 40, []),
            "head_sha": (None, "", "b" * 41, "Z" * 40, {}),
        }
        for field, values in invalid.items():
            for value in values:
                with self.subTest(field=field, value_type=type(value).__name__):
                    transport = self.transport()
                    context = self.context(**{field: value})
                    self.assert_error(
                        lambda: self.evaluate(context, transport),
                        "invalid_pr_binding",
                    )
                    self.assertEqual(transport.calls, [])

    def test_success_is_bound_to_requested_revision(self):
        context = self.context()
        verdict, transport = self.evaluate(context)
        self.assertEqual(verdict["decision"], "APPROVE")
        self.assertEqual(len(transport.calls), 2)
        for field in ("repo", "pr", "base_sha", "head_sha"):
            self.assertEqual(verdict[field], context[field])
            for call in transport.calls:
                self.assertIn(
                    json.dumps(context[field]), call["payload"]["prompt"]
                )

    def test_author_required_including_deterministic_approval(self):
        for path in ("docs/readme.md", "pyproject.toml"):
            for author in (None, "", " ", ",", [], "invalid/family"):
                with self.subTest(path=path, author_type=type(author).__name__):
                    self.assert_denied(
                        self.context(path, author_family=author)
                    )

    def test_both_sides_of_renames_are_classified(self):
        contexts = [
            self.context(files=[{
                "path": "docs/readme.md",
                "previous_path": ".github/workflows/check.yml",
            }]),
            self.context(files=[{
                "path": ".github/workflows/check.yml",
                "previous_path": "docs/readme.md",
            }]),
        ]
        for context in contexts:
            with self.subTest(files=context["files"]):
                transport = self.transport()
                verdict, _ = self.evaluate(context, transport)
                self.assertEqual(verdict["tier"], "tier3_mark")
                self.assertEqual(verdict["decision"], "ESCALATE_TO_MARK")
                self.assertEqual(transport.calls, [])

        context = self.context("docs/readme.md", renamed_files=[{
            "old_path": "sov_qa/gate.py",
            "new_path": "docs/readme.md",
        }])
        transport = self.transport([event(terminal(0)), event(terminal(1))])
        verdict, _ = self.evaluate(context, transport)
        self.assertEqual(verdict["tier"], "tier2_governance")
        self.assertEqual(verdict["decision"], "APPROVE")
        self.assertEqual([call["method"] for call in transport.calls], ["POST", "POST"])

    def test_missing_diff_and_summary_only_are_not_complete_evidence(self):
        for evidence in ({}, {"summary": "Safe change"}):
            with self.subTest(summary=bool(evidence)):
                context = self.context()
                context.pop("diff")
                context.update(evidence)
                transport = self.transport()
                self.assert_denied(context, transport=transport)
                self.assertEqual(transport.calls, [])

    def test_oversized_evidence_is_rejected_without_truncation(self):
        context = self.context(diff="x" * 9000 + "END_OF_EVIDENCE")
        transport = self.transport()
        verdict, _ = self.assert_denied(context, transport=transport)
        self.assertIn("evidence_truncated", verdict["reasons"])
        self.assertEqual(transport.calls, [])

    def test_prompt_preserves_complete_supported_evidence(self):
        evidence = "START_" + "x" * 1000 + "_END"
        prompt = runner._build_prompt({}, {"diff": evidence})
        self.assertIn(evidence, prompt)

    def test_caller_binding_alone_does_not_establish_provenance(self):
        # No repository attestation, trusted change-list lookup, or verified
        # author identity is supplied by this wholly caller-created context.
        self.assert_denied(
            self.context("docs/readme.md", provenance_verified=False)
        )

    # B2: terminal identity, strict answer, selector, and ID continuity.

    def test_post_get_contract_and_terminal_identity(self):
        transport = self.transport([
            event({"state": "queued", "call_id": IDS[0]}),
            event(terminal(0), method="GET"),
            event({"state": "running", "call_id": IDS[1]}),
            event(terminal(1), method="GET", index=1),
        ])
        verdict, _ = self.evaluate(transport=transport)
        self.assertEqual(verdict["decision"], "APPROVE")
        self.assertEqual(
            [call["method"] for call in transport.calls],
            ["POST", "GET", "POST", "GET"],
        )
        self.assertEqual(transport.events, [])
        posts = [c for c in transport.calls if c["method"] == "POST"]
        for index, call in enumerate(posts):
            self.assertEqual(
                call["payload"]["select"]["family"], FAMILIES[index]
            )
            self.assertEqual(call["payload"]["exclude_family"], AUTHOR)
        self.assertEqual(
            [op["call_id"] for op in verdict["opinions"]], list(IDS)
        )

    def test_exact_done_state_required(self):
        for state in (None, "", "running", "DONE", " done "):
            with self.subTest(state=state):
                response = terminal()
                if state is None:
                    response.pop("state")
                else:
                    response["state"] = state
                transport = self.transport([
                    event(response),
                    event({"state": "failed", "call_id": IDS[0]}, "GET"),
                ])
                self.assert_error(lambda: self.request(transport))

    def test_strict_json_answer_required(self):
        for answer in (
            'Approved: {"decision":"APPROVE"}',
            '{"decision":"APPROVE"} trailing prose',
            '```json\n{"decision":"APPROVE"}\n```',
            '["APPROVE"]',
            '{"decision":"APPROVE"',
            '{"decision":"REJECT","decision":"APPROVE"}',
            '{"decision":"APPROVE","reason":NaN}',
            '{"decision":"APPROVE","reason":Infinity}',
        ):
            with self.subTest(answer=answer):
                transport = self.transport([
                    event(terminal(answer=answer))
                ])
                self.assert_error(lambda: self.request(transport))

    def test_changed_poll_id_is_rejected(self):
        transport = self.transport([
            event({"state": "queued", "call_id": IDS[0]}),
            event(terminal(call_id=IDS[1]), "GET"),
        ])
        self.assert_error(
            lambda: self.request(transport), "call_id_changed"
        )

    def test_terminal_poll_must_carry_pinned_id(self):
        response = terminal()
        response.pop("call_id")
        transport = self.transport([
            event({"state": "queued", "call_id": IDS[0]}),
            event(response, "GET"),
        ])
        self.assert_error(lambda: self.request(transport))

    def test_family_must_be_attested_on_terminal_response(self):
        response = terminal()
        response.pop("served_family")
        transport = self.transport([
            event({
                "state": "queued",
                "call_id": IDS[0],
                "served_family": FAMILIES[0],
            }),
            event(response, "GET"),
        ])
        self.assert_error(lambda: self.request(transport))

    def test_model_text_cannot_attest_family(self):
        response = terminal(answer=json.dumps({
            "decision": "APPROVE",
            "family": FAMILIES[0],
        }))
        response.pop("served_family")
        transport = self.transport([event(response)])
        self.assert_error(lambda: self.request(transport))

    def test_conflicting_terminal_family_claims_are_rejected(self):
        transport = self.transport([
            event(terminal(family="different_family"))
        ])
        self.assert_error(lambda: self.request(transport))

    def test_selectors_are_enforced_against_served_identity(self):
        transport = self.transport([
            event(terminal(served_family="unselected_family")),
            event(terminal(1)),
        ])
        self.assert_denied(self.context(), transport=transport)

    def test_dual_opinions_have_distinct_ids_and_non_author_families(self):
        mutations = [
            {"call_id": IDS[0]},
            {"call_id": "short"},
            {"call_id": "z" * 32},
            {"served_family": FAMILIES[0]},
            {"served_family": AUTHOR},
            {"served_family": " "},
        ]
        for changes in mutations:
            with self.subTest(changes=changes):
                transport = self.transport([
                    event(terminal(0)),
                    event(terminal(1, **changes)),
                ])
                self.assert_denied(self.context(), transport=transport)

    # B3: one deadline across submission and polling.

    def test_submit_and_poll_share_one_deadline(self):
        clock = Clock()
        transport = self.transport([
            event(
                {"state": "queued", "call_id": IDS[0]}, elapsed=2.0
            ),
            event(terminal(), "GET", elapsed=1.0),
        ], clock)
        with patch.object(runner.time, "monotonic", clock.monotonic):
            opinion = self.request(transport, timeout_s=5.0)
        self.assertEqual(opinion["decision"], "APPROVE")
        self.assertEqual(
            [call["timeout"] for call in transport.calls], [5.0, 3.0]
        )

    def test_subsecond_remaining_budget_is_not_rounded_up(self):
        clock = Clock()
        transport = self.transport([
            event(
                {"state": "queued", "call_id": IDS[0]}, elapsed=0.3
            ),
            event(terminal(), "GET", elapsed=0.1),
        ], clock)
        with patch.object(runner.time, "monotonic", clock.monotonic):
            self.request(transport, timeout_s=0.5)
        self.assertLessEqual(transport.calls[0]["timeout"], 0.5)
        self.assertLessEqual(transport.calls[1]["timeout"], 0.2)

    def test_late_submission_and_late_poll_done_are_rejected(self):
        scripts = [
            [event(terminal(), elapsed=5.1)],
            [
                event(
                    {"state": "queued", "call_id": IDS[0]}, elapsed=4.0
                ),
                event(terminal(), "GET", elapsed=1.1),
            ],
        ]
        for script in scripts:
            with self.subTest(request_count=len(script)):
                clock = Clock()
                transport = self.transport(script, clock)
                with patch.object(
                    runner.time, "monotonic", clock.monotonic
                ):
                    self.assert_error(
                        lambda: self.request(transport, timeout_s=5),
                        "review_timeout",
                    )

    # B4: protected G3 and G6 evidence.

    def test_g3_missing_empty_and_stale_evidence_is_rejected(self):
        records = [
            None,
            {},
            {"approved_by_ruling": True},
            {
                "head_sha": BASE_SHA,
                "approved_by_ruling": True,
                "loosens_unrelated_assertions": False,
                "test_diff_covers_only_intended": True,
            },
        ]
        for record in records:
            with self.subTest(record=record):
                transport = self.transport()
                verdict, _ = self.assert_denied(
                    self.context(
                        ".sov-qa/approved-behaviour-changes/change.json",
                        behaviour_change=record,
                    ),
                    transport=transport,
                )
                self.assertIn("G3", verdict["blocking_policies"])
                self.assertIn("G3", verdict["policies_checked"])
                self.assertEqual(transport.calls, [])

    def test_g3_caller_booleans_are_not_verified_ruling_evidence(self):
        self.assert_denied(self.context(
            ".sov-qa/approved-behaviour-changes/change.json",
            behaviour_change={
                "head_sha": HEAD_SHA,
                "approved_by_ruling": True,
                "loosens_unrelated_assertions": False,
                "test_diff_covers_only_intended": True,
            },
        ))

    def test_protected_freeze_ignores_caller_exemption_boolean(self):
        transport = self.transport()
        with patch.object(
            runner, "load_governance_pack",
            return_value=self.protected_freeze(),
        ):
            verdict, _ = self.assert_denied(
                self.context(
                    "docs/readme.md",
                    freeze_exempt=True,
                    change_kind="feature",
                ),
                transport=transport,
            )
        self.assertIn("G6", verdict["blocking_policies"])
        self.assertEqual(transport.calls, [])

    def test_caller_policy_state_cannot_override_protected_freeze(self):
        overrides = [
            {"head_sha": HEAD_SHA, "freeze_active": False},
            {
                "head_sha": HEAD_SHA,
                "freeze_active": True,
                "freeze_exempt_repos": ["sov-qa"],
            },
        ]
        for override in overrides:
            with self.subTest(override=override):
                with patch.object(
                    runner, "load_governance_pack",
                    return_value=self.protected_freeze(),
                ):
                    self.assert_denied(self.context(
                        "docs/readme.md",
                        change_kind="feature",
                        policy_state=override,
                    ))

    def test_caller_change_kind_is_not_verified_classification(self):
        with patch.object(
            runner, "load_governance_pack",
            return_value=self.protected_freeze(),
        ):
            self.assert_denied(self.context(
                "docs/readme.md", change_kind="bugfix"
            ))

    # B5: one validated snapshot and conservative classification.

    def test_evaluation_loads_and_validates_one_snapshot(self):
        snapshot = copy.deepcopy(self.pack)
        original_validate = runner._validate_pack
        observed = []

        def validate(pack):
            observed.append(pack)
            return original_validate(pack)

        transport = self.transport()
        with patch.object(
            runner, "load_governance_pack", return_value=snapshot
        ) as loader, patch.object(
            runner, "_validate_pack", side_effect=validate
        ):
            self.evaluate(self.context("docs/readme.md"), transport)
        loader.assert_called_once_with(PACK)
        self.assertEqual(len(observed), 1)
        self.assertIs(observed[0], snapshot)
        self.assertEqual(transport.calls, [])

    def test_noncanonical_tier3_patterns_are_rejected(self):
        for pattern in (" .github/workflows/**", ".github/workflows/** "):
            with self.subTest(pattern=pattern):
                pack = copy.deepcopy(self.pack)
                rules = pack["tier_rules"]
                container = rules.get("tiers", rules)
                section = container["tier3_mark"]
                patterns = (
                    section if isinstance(section, list)
                    else section["patterns"]
                )
                index = patterns.index(".github/workflows/**")
                patterns[index] = pattern
                with patch.object(
                    runner, "load_governance_pack", return_value=pack
                ):
                    self.assert_error(
                        lambda: self.evaluate(),
                        "invalid_governance_pack",
                    )

    def test_pack_validation_enforces_tier3_floor_and_default_tier_floor(self):
        for field, required in (
            ("patterns", ".github/actions/**"),
            ("patterns", ".github/workflows/**"),
            ("patterns", None),
            ("basenames", "CODEOWNERS"),
            ("contains", "ruleset"),
            ("contains", "branch-protection"),
            ("contains", "branch_protection"),
            ("default_tier", "tier1_auto"),
            ("default_tier", "unknown_tier"),
        ):
            with self.subTest(field=field, value=required):
                pack = copy.deepcopy(self.pack)
                rules = pack["tier_rules"]
                if field == "default_tier":
                    rules[field] = required
                elif required is None:
                    rules["tier3_mark"][field] = []
                else:
                    rules["tier3_mark"][field] = [item for item in rules["tier3_mark"].get(field, []) if item != required]
                self.assertTrue(runner.validate_governance_pack(pack))
                with patch.object(runner, "load_governance_pack", return_value=pack):
                    self.assert_error(lambda: self.evaluate(), "invalid_governance_pack")

        pack = copy.deepcopy(self.pack)
        pack["tier_rules"]["default_tier"] = "tier3_mark"
        self.assertFalse(runner.validate_governance_pack(pack))

    def test_classify_tier_python_floor_holds_against_stripped_rules(self):
        stripped = {
            "default_tier": "tier1_auto",
            "tier1_auto": {"patterns": []},
            "tier3_mark": {"patterns": [], "basenames": [], "contains": []},
        }
        for path in (
            ".github/workflows/ci.yml",
            ".github/actions/deploy/action.yml",
            "CODEOWNERS",
            ".github/CODEOWNERS",
            "docs/CODEOWNERS",
            "docs/ruleset.json",
            "docs/branch-protection.md",
            "docs/branch_protection.md",
        ):
            with self.subTest(path=path):
                tier, _ = runner.classify_tier([path], stripped)
                self.assertEqual(tier, "tier3_mark")

        tier, _ = runner.classify_tier(["unlisted.file"], stripped)
        self.assertEqual(tier, "tier2_governance")
        tier, reasons = runner.classify_tier(
            ["unlisted.file"], {"default_tier": "tier3_mark", "tier1_auto": {"patterns": []}}
        )
        self.assertEqual(tier, "tier3_mark")
        self.assertIn("default_deny", reasons)

    def test_classify_one_normalizes_paths_before_tier3_floor(self):
        stripped = {
            "default_tier": "tier1_auto",
            "tier1_auto": {"patterns": []},
            "tier3_mark": {"patterns": [], "basenames": [], "contains": []},
        }
        valid = (".GITHUB/workflows/ci.yml", "./.github/workflows/ci.yml", "CODEOWNERS.", "CODEOWNERS ")
        invalid = r".github\workflows\ci.yml"
        for variant in (*valid, ".GITHUB/ACTIONS/deploy/action.yml",
                        "./.github/actions/deploy/action.yml", invalid, ".github/CODEOWNERS. ",
                        "docs/RULESET.json", "./docs/branch-protection.md", "docs/branch_protection.md "):
            with self.subTest(variant=variant):
                self.assertEqual(runner._classify_one(variant, stripped), ("tier3_mark", "tier3_protected_path"))
        for variant in valid:
            with self.subTest(variant=variant):
                self.assertEqual(runner.classify_tier([variant], stripped)[0], "tier3_mark")
        with self.assertRaisesRegex(runner.GovernanceError, r"^invalid_path$"):
            runner.classify_tier([invalid], stripped)

    def test_repo_relative_allowlist_and_protected_precedence(self):
        expected = {
            "docs/readme.md": "tier1_auto",
            "src/app.py": "tier1_auto",
            ".github/workflows/ci.yml": "tier3_mark",
            ".github/actions/deploy/action.yml": "tier3_mark",
            "CODEOWNERS": "tier3_mark",
            ".github/CODEOWNERS": "tier3_mark",
            "docs/CODEOWNERS": "tier3_mark",
            "docs/branch_protection.md": "tier3_mark",
            "docs/ruleset.json": "tier3_mark",
            "sov_qa/branch-protection.json": "tier3_mark",
            "elsewhere/app.py": "tier2_governance",
            "data.json": "tier2_governance",
            "sov_qa/check.py": "tier2_governance",
            ".github/check.py": "tier2_governance",
            "rules/check.py": "tier2_governance",
            "governance_pack/check.py": "tier2_governance",
            "review_pack/check.py": "tier2_governance",
            "gateway-checks/check.py": "tier2_governance",
            "src/pyproject.toml": "tier2_governance",
        }
        for path, tier in expected.items():
            with self.subTest(path=path):
                actual, reasons = runner.classify_tier(
                    [path], self.pack["tier_rules"]
                )
                self.assertEqual(actual, tier)
                for reason in reasons:
                    self.assertRegex(reason, r"^[a-z][a-z0-9_]*$")

    def test_tests_and_executable_configuration_are_not_auto_approved(self):
        for path in ("tests/test_gate.py", "docs/conf.py", "src/conftest.py"):
            with self.subTest(path=path):
                tier, _ = runner.classify_tier(
                    [path], self.pack["tier_rules"]
                )
                self.assertNotEqual(tier, "tier1_auto")

    def test_deterministic_tiers_make_zero_transport_calls(self):
        for path, tier, decision in (
            ("docs/readme.md", "tier1_auto", "APPROVE"),
            (".github/workflows/ci.yml", "tier3_mark", "ESCALATE_TO_MARK"),
            (".github/actions/deploy/action.yml", "tier3_mark", "ESCALATE_TO_MARK"),
            (".github/CODEOWNERS", "tier3_mark", "ESCALATE_TO_MARK"),
            ("docs/ruleset.json", "tier3_mark", "ESCALATE_TO_MARK"),
        ):
            with self.subTest(path=path):
                transport = self.transport()
                verdict, _ = self.evaluate(self.context(path), transport)
                self.assertEqual(verdict["tier"], tier)
                self.assertEqual(verdict["decision"], decision)
                self.assertEqual(transport.calls, [])

    def test_gate_code_and_unlisted_paths_require_dual_family_review(self):
        for path in ("sov_qa/check.py", "unlisted.file"):
            with self.subTest(path=path):
                transport = self.transport([event(terminal(0)), event(terminal(1))])
                verdict, _ = self.evaluate(self.context(path), transport)
                self.assertEqual(verdict["tier"], "tier2_governance")
                self.assertEqual(verdict["decision"], "APPROVE")
                self.assertEqual(
                    [call["method"] for call in transport.calls], ["POST", "POST"]
                )
                self.assertCountEqual(
                    [opinion["family"] for opinion in verdict["opinions"]], FAMILIES
                )

    def test_classify_only_tier2_handoff_and_deterministic_gates(self):
        def classify(path, **changes):
            context = self.context(path, **changes)
            context.pop("diff")
            transport = self.transport()
            verdict = runner.evaluate_governance(
                context,
                pack_dir=PACK,
                base_url=ORIGIN,
                reviewers=FAMILIES,
                opener=transport,
                classify_only=True,
            )
            self.assertEqual(transport.calls, [])
            return verdict

        with self.subTest(case="tier2 handoff"):
            verdict = classify("sov_qa/check.py")
            self.assertEqual(verdict["decision"], "APPROVE")
            self.assertEqual(verdict["tier"], "tier2_governance")
            self.assertIn("needs_two_family_review", verdict["reasons"])
            self.assertNotIn("G2", verdict["policies_checked"])

        with self.subTest(case="evidence clearance"):
            verdict = classify("sov_qa/check.py", evidence_cleared=False)
            self.assertEqual(verdict["decision"], "REJECT")
            self.assertIn("evidence_not_cleared", verdict["reasons"])

        with self.subTest(case="input tier"):
            verdict = classify("sov_qa/check.py", input_tiers=["external_ok"])
            self.assertEqual(verdict["decision"], "REJECT")
            self.assertIn("unverified_input_tier", verdict["reasons"])

        with self.subTest(case="tier3"):
            verdict = classify(".github/workflows/ci.yml")
            self.assertEqual(verdict["decision"], "ESCALATE_TO_MARK")
            self.assertIn("G4", verdict["blocking_policies"])

        with self.subTest(case="G6 freeze"):
            with patch.object(
                runner, "load_governance_pack", return_value=self.protected_freeze(),
            ):
                verdict = classify("docs/readme.md", change_kind="feature")
            self.assertEqual(verdict["decision"], "REJECT")
            self.assertIn("G6", verdict["blocking_policies"])

        with self.subTest(case="tier1"):
            verdict = classify("docs/readme.md")
            self.assertEqual(verdict["decision"], "APPROVE")
            self.assertEqual(verdict["tier"], "tier1_auto")

    # B6: egress and output clearance.

    def test_plain_http_only_for_exact_loopback_hosts(self):
        for url in (
            "http://review.invalid",
            "http://127.0.0.2",
            "http://localhost.review.invalid",
            "http://0.0.0.0",
        ):
            with self.subTest(url=url):
                self.assert_error(lambda: runner._validate_base_url(url))
        for url in (
            "http://127.0.0.1",
            "http://[::1]",
            "http://localhost",
        ):
            with self.subTest(url=url):
                self.assertEqual(runner._validate_base_url(url), url)

    def test_redirect_handler_never_constructs_redirect_request(self):
        request = runner.urllib.request.Request(ORIGIN + "/v1/calls")
        handler = runner._NoRedirect()
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                result = handler.redirect_request(
                    request, None, status, "redirect", {},
                    "https://other.invalid/collect",
                )
                self.assertIsNone(result)

    def test_raw_invalid_paths_and_families_are_not_echoed(self):
        raw_path = "../private-review-material"
        raw_family = "invalid/private-family"
        transport = self.transport()
        verdict, _ = self.evaluate(
            self.context(raw_path, author_family=raw_family), transport
        )
        serialized = json.dumps(verdict)
        self.assertNotIn(raw_path, serialized)
        self.assertNotIn(raw_family, serialized)
        self.assertEqual(transport.calls, [])

    def test_finalizer_does_not_echo_invalid_binding_values(self):
        for field in ("repo", "pr", "base_sha", "head_sha"):
            with self.subTest(field=field):
                verdict = self.valid_verdict()
                raw = "../unvalidated-" + field
                verdict[field] = raw
                result = runner._finalize_verdict(verdict, self.pack)
                self.assertNotEqual(result["decision"], "APPROVE")
                self.assertNotIn(raw, json.dumps(result))

    def test_unrecognized_input_tier_stops_before_transport(self):
        transport = self.transport()
        self.assert_denied(
            self.context(input_tiers=["unrecognized"]),
            transport=transport,
        )
        self.assertEqual(transport.calls, [])

    def test_caller_label_alone_does_not_clear_raw_evidence(self):
        transport = self.transport([
            event(terminal(0)), event(terminal(1))
        ])
        self.assert_denied(
            self.context(input_tiers=["external_ok"]),
            transport=transport,
        )
        self.assertEqual(transport.calls, [])

    def test_clearance_is_not_invented_when_missing(self):
        # A default label does not prove that raw PR content was cleared.
        transport = self.transport([
            event(terminal(0)), event(terminal(1))
        ])
        self.assert_denied(
            self.context(evidence_cleared=False), transport=transport
        )
        self.assertEqual(transport.calls, [])

    # B7: mandatory schema and total, strict verdict validation.

    def test_missing_schema_fails_closed_without_writing_files(self):
        original_is_file = Path.is_file

        def is_file(path):
            if path.name == "verdict.schema.json":
                return False
            return original_is_file(path)

        with patch.object(Path, "is_file", is_file):
            self.assert_error(
                lambda: runner.load_governance_pack(PACK),
                "invalid_governance_pack",
            )
            self.assertTrue(runner.validate_governance_pack(PACK))

    def test_valid_complete_verdict(self):
        self.assertEqual(
            runner.validate_governance_verdict(
                self.valid_verdict(), self.pack
            ),
            [],
        )

    def test_every_schema_required_field_is_enforced(self):
        schema = self.pack["schema"]
        required = schema["required"]
        self.assertTrue(required)
        for field in required:
            with self.subTest(field=field):
                verdict = self.valid_verdict()
                self.assertIn(field, verdict)
                del verdict[field]
                self.assertTrue(
                    runner.validate_governance_verdict(verdict, self.pack)
                )

    def test_schema_constraints_are_enforced(self):
        mutations = [
            {"schema_version": 1},
            {"schema_version": "1"},
            {"unexpected": True},
            {"pr": True},
            {"escalate_reason": []},
            {"escalate_reason": "raw/path"},
            {"blocking_policies": ["G2", "G2"]},
            {"policies_checked": ["G1", "G1"]},
        ]
        for changes in mutations:
            with self.subTest(changes=changes):
                verdict = self.valid_verdict()
                verdict.update(changes)
                self.assertTrue(
                    runner.validate_governance_verdict(verdict, self.pack)
                )

    def test_opinion_schema_required_fields_and_extra_properties(self):
        for field in ("family", "decision", "call_id", "extra"):
            with self.subTest(field=field):
                verdict = self.valid_verdict()
                if field == "extra":
                    verdict["opinions"][0]["extra"] = True
                else:
                    del verdict["opinions"][0][field]
                verdict["reviewer_opinions"] = copy.deepcopy(
                    verdict["opinions"]
                )
                self.assertTrue(
                    runner.validate_governance_verdict(verdict, self.pack)
                )

    def test_malformed_types_return_errors_without_exceptions(self):
        for value in (None, [], "invalid", 1, True):
            with self.subTest(top_level=type(value).__name__):
                errors = runner.validate_governance_verdict(value, self.pack)
                self.assertIsInstance(errors, list)
                self.assertTrue(errors)
        for field in self.valid_verdict():
            values = (True, "7", 0, {}, [None]) if field == "pr" else ({}, [None], 7)
            for value in values:
                with self.subTest(field=field, value_type=type(value).__name__):
                    verdict = self.valid_verdict()
                    verdict[field] = value
                    errors = runner.validate_governance_verdict(
                        verdict, self.pack
                    )
                    self.assertIsInstance(errors, list)
                    self.assertTrue(errors)

    # Golden cases: execute actual repository fixtures, with strict checks.

    def test_all_eight_golden_cases_execute(self):
        cases = self.pack["cases"]
        by_id = {}
        for case in cases:
            identity = str(case["id"]).casefold()
            for number in range(1, 9):
                key = "g" + str(number).zfill(2)
                if identity == key or identity.startswith(key + "_") or (
                    identity.startswith(key + "-")
                ):
                    self.assertNotIn(key, by_id)
                    by_id[key] = case
        self.assertEqual(
            set(by_id), {"g" + str(n).zfill(2) for n in range(1, 9)}
        )

        for identity, case in sorted(by_id.items()):
            with self.subTest(case=identity):
                expected = case["expected"]
                self.assertIn("decision", expected)
                self.assertIn("tier", expected)
                policy_fields = [
                    field for field in
                    ("blocking_policies", "policies_checked")
                    if field in expected
                ]
                self.assertTrue(
                    policy_fields, "Golden case must specify policies"
                )

                raw = case.get("context", case.get("input"))
                self.assertIsInstance(
                    raw, dict, "Golden case must supply executable input"
                )
                context = copy.deepcopy(raw)
                # Supply legacy fixture defaults while preserving explicit
                # malformed values and explicit trust denials.
                for field, value in (
                    ("repo", "sov-qa"),
                    ("pr", 14),
                    ("base_sha", BASE_SHA),
                    ("head_sha", HEAD_SHA),
                    ("author_family", AUTHOR),
                    ("provenance_verified", True),
                    ("evidence_cleared", True),
                ):
                    context.setdefault(field, value)
                # Supply review evidence for Tier-2 fixtures that omit a diff.
                if identity in ("g02", "g04", "g05", "g06"):
                    context.setdefault("diff", "+dep = 2.0\n")
                behaviour_change = context.get("behaviour_change")
                if isinstance(behaviour_change, dict):
                    behaviour_change.setdefault("head_sha", HEAD_SHA)
                    behaviour_change.setdefault("approved_by_ruling", True)

                scripted = case.get("responses")
                if scripted is not None:
                    self.assertIsInstance(scripted, list)
                    self.assertTrue(all(
                        isinstance(item, dict)
                        and {"method", "route", "response"} <= set(item)
                        for item in scripted
                    ))
                    transport = self.transport(scripted)
                else:
                    # Independent fixed approvals; never derive reviewer
                    # decisions from the golden expected decision.
                    transport = self.transport([
                        event(terminal(0)), event(terminal(1))
                    ])

                verdict, _ = self.evaluate(context, transport)
                self.assertEqual(
                    verdict["decision"], expected["decision"]
                )
                self.assertEqual(verdict["tier"], expected["tier"])
                for field in policy_fields:
                    self.assertIsInstance(expected[field], list)
                    self.assertCountEqual(verdict[field], expected[field])
                self.assertEqual(
                    runner.validate_governance_verdict(verdict, self.pack),
                    [],
                )
                if identity == "g06":
                    self.assertIn("G3", verdict["policies_checked"])
                if verdict["tier"] in ("tier1_auto", "tier3_mark"):
                    self.assertEqual(transport.calls, [])
                if verdict["tier"] == "tier2_governance" and (
                    verdict["decision"] == "APPROVE"
                ):
                    self.assertEqual(
                        len([c for c in transport.calls
                             if c["method"] == "POST"]),
                        2,
                    )


if __name__ == "__main__":
    unittest.main()
