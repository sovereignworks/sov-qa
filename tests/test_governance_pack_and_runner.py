"""Governance security contract tests.

Known implementation defects intentionally produce assertion failures.
All review calls use local stubs; no service access is permitted.
"""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sov_qa import governance_runner as runner


PACK = Path(__file__).resolve().parents[1] / "governance_pack"
AUTHOR = "muse"
FAMILIES = ("family_a", "family_b")
IDS = ("a" * 32, "b" * 32)


class GovernanceSecurityTests(unittest.TestCase):
    """Unexpected runtime exceptions are reported as FAIL, not ERROR."""

    def _assertion_boundary(self, callback):
        try:
            return callback()
        except AssertionError:
            raise
        except Exception as exc:
            # Do not echo exception messages that might contain secrets.
            self.fail("Unexpected exception type: " + type(exc).__name__)

    def _callSetUp(self):
        return self._assertion_boundary(super()._callSetUp)

    def _callTestMethod(self, method):
        return self._assertion_boundary(
            lambda: super(GovernanceSecurityTests, self)._callTestMethod(method)
        )

    def setUp(self):
        # A mutation must never cause real network access.
        self.network = patch.object(
            runner.urllib.request,
            "urlopen",
            side_effect=AssertionError("Real network access is forbidden"),
        )
        self.network.start()
        self.addCleanup(self.network.stop)
        self.pack = runner.load_governance_pack(PACK)
        self.rules = self.pack["tier_rules"]

    def assert_governance_error(self, callback, code):
        with self.assertRaises(runner.GovernanceError) as caught:
            callback()
        self.assertEqual(str(caught.exception), code)

    def context(self, path="pyproject.toml", **extra):
        result = {"paths": [path], "author_family": AUTHOR}
        result.update(extra)
        return result

    def opinion(self, index, decision="APPROVE"):
        return {
            "family": FAMILIES[index],
            "decision": decision,
            "call_id": IDS[index],
        }

    def verdict(self):
        return {
            "decision": "APPROVE",
            "tier": "tier2_governance",
            "author_family": AUTHOR,
            "blocking_policies": ["G2"],
            "reasons": [],
            "opinions": [self.opinion(0), self.opinion(1)],
            "escalate_reason": None,
        }

    def response(self, index, decision="APPROVE"):
        result = self.opinion(index, decision)
        result["call_id"] = "c_" + IDS[index].upper()
        return result

    def evaluate(self, context, responses=(), **options):
        calls = []
        queue = list(responses)

        def opener(url, data, headers, timeout):
            calls.append({
                "url": url,
                "payload": json.loads(data.decode("utf-8")),
                "headers": dict(headers),
                "timeout": timeout,
            })
            if len(calls) > len(queue):
                raise AssertionError("Unexpected review call")
            return copy.deepcopy(queue[len(calls) - 1])

        arguments = {
            "pack_dir": PACK,
            "base_url": "https://review.invalid",
            "reviewers": FAMILIES,
            "opener": opener,
        }
        arguments.update(options)
        verdict = runner.evaluate_governance(context, **arguments)
        return verdict, calls

    def assert_review_failure(self, verdict):
        self.assertEqual(verdict["decision"], "REJECT")
        self.assertEqual(verdict["tier"], "tier2_governance")
        self.assertIn("G2", verdict["blocking_policies"])
        self.assertIn("governance_review_failed", verdict["reasons"])

    def copy_pack(self, destination):
        # Copy only governance JSON artifacts, never unrelated files.
        destination.mkdir()
        for source in PACK.glob("*.json"):
            (destination / source.name).write_bytes(source.read_bytes())
        cases = destination / "cases"
        cases.mkdir()
        for source in (PACK / "cases").glob("*.json"):
            (cases / source.name).write_bytes(source.read_bytes())

    def write_json(self, path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    def test_repository_pack_and_every_case_policy(self):
        self.assertEqual(
            runner.validate_governance_pack("governance_pack"), []
        )
        document = json.loads(
            (PACK / "policies.json").read_text(encoding="utf-8")  # test_gate: allow-source-read
        )
        policies = document["policies"]
        known = {item["id"] for item in policies}
        self.assertEqual(len(known), len(policies))
        self.assertTrue({"G1", "G2", "G3", "G4", "G5", "G6"} <= known)

        cases = sorted((PACK / "cases").glob("*.json"))
        self.assertGreater(len(cases), 0)
        for path in cases:
            case = json.loads(path.read_text(encoding="utf-8"))
            self.assertIsInstance(case["expected"], dict, path.name)
            blocking = case["expected"].get("blocking_policies", [])
            self.assertIsInstance(blocking, list, path.name)
            for policy_id in blocking:
                self.assertIsInstance(policy_id, str, path.name)
                self.assertIn(policy_id, known, path.name)

    def test_corrupt_pack_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "pack"
            self.copy_pack(target)
            (target / "tier_rules.json").write_text(
                "{invalid", encoding="utf-8"
            )
            self.assertTrue(runner.validate_governance_pack(target))
            self.assert_governance_error(
                lambda: runner.load_governance_pack(target),
                "invalid_governance_pack",
            )
            self.assert_governance_error(
                lambda: self.evaluate(self.context(), pack_dir=target),
                "invalid_governance_pack",
            )

    def test_missing_pack_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "pack"
            self.copy_pack(target)
            (target / "policies.json").unlink()
            self.assertTrue(runner.validate_governance_pack(target))
            self.assert_governance_error(
                lambda: runner.load_governance_pack(target),
                "invalid_governance_pack",
            )

    def test_unknown_policy_in_case_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "pack"
            self.copy_pack(target)
            self.write_json(target / "cases" / "attack.json", {
                "id": "attack",
                "expected": {"blocking_policies": ["G99999"]},
            })
            errors = runner.validate_governance_pack(target)
            self.assertIn("unknown_policy_in_case:attack:G99999", errors)

    def test_tampered_tier_configuration_is_rejected(self):
        changes = (
            {"default_deny": False},
            {"default_tier": "tier1_auto"},
            {"tier_precedence": ["tier1_auto", "tier3_mark"]},
            {"tier3_mark": {}},
            {"tier2_governance": {}},
        )
        for change in changes:
            with tempfile.TemporaryDirectory() as temporary:
                target = Path(temporary) / "pack"
                self.copy_pack(target)
                rules = copy.deepcopy(self.rules)
                rules.update(change)
                self.write_json(target / "tier_rules.json", rules)
                self.assertTrue(
                    runner.validate_governance_pack(target),
                    "Tampered tier configuration was accepted",
                )

    def test_evaluation_rejects_tampered_pack(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "pack"
            self.copy_pack(target)
            rules = copy.deepcopy(self.rules)
            rules["tier3_mark"] = {}
            self.write_json(target / "tier_rules.json", rules)
            with self.assertRaises(runner.GovernanceError) as caught:
                self.evaluate(
                    self.context("sov_qa/red_green_gate.py"),
                    pack_dir=target,
                )
            self.assertEqual(str(caught.exception), "invalid_governance_pack")

    def test_normalization(self):
        examples = {
            "sov_agent_lite/router.py": "sov_agent_lite/router.py",
            ".GITHUB/workflows/ci.yml.": ".github/workflows/ci.yml",
            "././sov_qa/test.py": "sov_qa/test.py",
            "SOV_QA. /TEST.PY. ": "sov_qa/test.py",
            "src/./Straße.PY": "src/strasse.py",
        }
        for raw, expected in examples.items():
            self.assertEqual(runner.normalize_path(raw), expected)

    def test_invalid_paths(self):
        paths = (
            "\\", "src\\file.py", "../etc", "src/../etc",
            "src/.. /etc", "/abs", ".//abs", "", ".", "./",
            "src//file.py", "src/", "src/\x00file.py",
            "src/\nfile.py", "src/\x7ffile.py", None, 42,
        )
        for raw in paths:
            self.assert_governance_error(
                lambda raw=raw: runner.normalize_path(raw),
                "invalid_path",
            )
            self.assert_governance_error(
                lambda raw=raw: runner.classify_tier([raw], self.rules),
                "invalid_path",
            )

    def test_tier_classification_and_precedence(self):
        groups = {
            "tier1_auto": (
                "sov_agent_lite/router.py", "src/app.ts",
                "src/app.tsx", "src/app.js", "src/app.css",
                "src/app.html", "src/app.sql", "README.md", "data.json",
            ),
            "tier2_governance": (
                "pyproject.toml", "PACKAGE.JSON.", "package-lock.json",
                "Cargo.toml", "Makefile", "setup.py", "setup.cfg",
                "requirements-dev.txt", "Dockerfile.prod",
                "daemon.service", ".sov-qa/approved-behaviour-changes",
                ".sov-qa/approved-behaviour-changes/change.json",
            ),
            "tier3_mark": (
                ".github/workflows/ci.yml", "sov_qa/red_green_gate.py",
                "governance_pack/tier_rules.json", "scripts/deploy.sh",
                ".GITHUB/workflows/ci.yml.", "./sov_qa/test.py",
                "SOV_QA. /test.py", "rules/example.py",
                "review_pack/example.json", "gateway-checks/check.py",
                "src/ruleset.py", "src/branch-protection.json",
                "src/branch_protection.py", ".github", "unknown",
            ),
        }
        for expected, paths in groups.items():
            for path in paths:
                tier, reasons = runner.classify_tier([path], self.rules)
                self.assertEqual(tier, expected, path)
                self.assertEqual(len(reasons), 1)
                self.assertTrue(
                    reasons[0].startswith(runner.normalize_path(path) + ":")
                )

        for paths, expected in (
            (["src/a.py", "pyproject.toml"], "tier2_governance"),
            (["pyproject.toml", "sov_qa/a.py"], "tier3_mark"),
            (["sov_qa/a.py", "src/a.py"], "tier3_mark"),
            (["src/a.py", "scripts/deploy.sh"], "tier3_mark"),
        ):
            self.assertEqual(
                runner.classify_tier(paths, self.rules)[0], expected
            )

    def test_empty_file_lists(self):
        for paths in ([], (), None, "src/a.py"):
            self.assert_governance_error(
                lambda paths=paths: runner.classify_tier(paths, self.rules),
                "empty_file_list",
            )
            self.assert_governance_error(
                lambda paths=paths: self.evaluate({"paths": paths}),
                "empty_file_list",
            )

    def test_valid_verdict_and_required_invariants(self):
        self.assertEqual(
            runner.validate_governance_verdict(self.verdict(), self.pack), []
        )
        invalid = []

        verdict = self.verdict()
        verdict["tier"] = "tier3_mark"
        invalid.append(verdict)

        for opinions in ([], [self.opinion(0)]):
            verdict = self.verdict()
            verdict["opinions"] = opinions
            invalid.append(verdict)

        for field, value in (
            ("family", FAMILIES[0]),
            ("family", AUTHOR),
            ("family", ""),
            ("call_id", "x" * 32),
            ("call_id", "a" * 31),
            ("call_id", "a" * 33),
            ("call_id", "c_" + IDS[1]),
            ("decision", "REJECT"),
            ("decision", "ESCALATE_TO_MARK"),
        ):
            verdict = self.verdict()
            verdict["opinions"][1][field] = value
            invalid.append(verdict)

        for reason in (None, "", "   "):
            verdict = self.verdict()
            verdict.update(
                decision="ESCALATE_TO_MARK", escalate_reason=reason
            )
            invalid.append(verdict)

        verdict = self.verdict()
        verdict["blocking_policies"] = ["G99999"]
        invalid.append(verdict)

        for verdict in invalid:
            self.assertTrue(
                runner.validate_governance_verdict(verdict, self.pack),
                "Invalid verdict was accepted",
            )

    def test_call_id_must_be_exactly_32_hex_characters(self):
        verdict = self.verdict()
        verdict["opinions"][0]["call_id"] = IDS[0] + "\n"
        self.assertTrue(
            runner.validate_governance_verdict(verdict, self.pack)
        )

    def test_missing_author_cannot_establish_independence(self):
        verdict = self.verdict()
        verdict.pop("author_family")
        self.assertTrue(
            runner.validate_governance_verdict(verdict, self.pack)
        )

    def test_family_aliases_cannot_establish_independence(self):
        for family in (FAMILIES[0].upper(), " " + FAMILIES[0], "MUSE"):
            verdict = self.verdict()
            verdict["opinions"][1]["family"] = family
            self.assertTrue(
                runner.validate_governance_verdict(verdict, self.pack)
            )

    def test_secret_material_in_verdict_is_rejected(self):
        markers = (
            "bear" + "er ", "bas" + "ic ", "sk" + "-",
            "ghp" + "_", "-----" + "begin",
        )
        for marker in markers:
            verdict = self.verdict()
            verdict["reasons"] = [marker + "fixture"]
            self.assertIn(
                "secret_material_in_verdict",
                runner.validate_governance_verdict(verdict, self.pack),
            )

    def test_tier3_never_calls_opener(self):
        for path in (
            ".github/workflows/ci.yml", "sov_qa/red_green_gate.py",
            "governance_pack/tier_rules.json", "scripts/deploy.sh",
        ):
            verdict, calls = self.evaluate(self.context(path))
            self.assertEqual(calls, [])
            self.assertEqual(verdict["decision"], "ESCALATE_TO_MARK")
            self.assertEqual(verdict["tier"], "tier3_mark")
            self.assertIn("G4", verdict["blocking_policies"])
            self.assertTrue(verdict["escalate_reason"])
            self.assertEqual(
                runner.validate_governance_verdict(verdict, self.pack), []
            )

    def test_tier3_escalation_precedes_feature_freeze(self):
        verdict, calls = self.evaluate(
            self.context("sov_qa/test.py", feature_freeze=True)
        )
        self.assertEqual(calls, [])
        self.assertEqual(verdict["decision"], "ESCALATE_TO_MARK")

    def test_tier1_and_feature_freeze(self):
        verdict, calls = self.evaluate(
            self.context("sov_agent_lite/router.py")
        )
        self.assertEqual(calls, [])
        self.assertEqual(verdict["decision"], "APPROVE")
        self.assertEqual(verdict["tier"], "tier1_auto")
        self.assertEqual(verdict["blocking_policies"], [])

        verdict, calls = self.evaluate(
            self.context("sov_agent_lite/router.py", feature_freeze=True)
        )
        self.assertEqual(calls, [])
        self.assertEqual(verdict["decision"], "REJECT")
        self.assertEqual(verdict["blocking_policies"], ["G6"])
        self.assertIn("frozen_feature", verdict["reasons"])

        for exemption in ("is_bugfix", "is_rework", "freeze_exempt"):
            verdict, calls = self.evaluate(self.context(
                "src/a.py", feature_freeze=True, **{exemption: True}
            ))
            self.assertEqual(calls, [])
            self.assertEqual(verdict["decision"], "APPROVE")

    def test_invalid_path_evaluation(self):
        verdict, calls = self.evaluate(self.context("../etc"))
        self.assertEqual(calls, [])
        self.assertEqual(verdict["decision"], "REJECT")
        self.assertEqual(verdict["blocking_policies"], ["G1"])

    def test_behaviour_scope_rejection(self):
        for behaviour in (
            {"loosens_unrelated_assertions": True},
            {"test_diff_covers_only_intended": False},
        ):
            verdict, calls = self.evaluate(self.context(
                ".sov-qa/approved-behaviour-changes",
                behaviour_change=behaviour,
            ))
            self.assertEqual(calls, [])
            self.assertEqual(verdict["decision"], "REJECT")
            self.assertEqual(verdict["blocking_policies"], ["G3"])

    def test_tier2_review_outcomes_and_request_contract(self):
        for decisions, expected in (
            (("APPROVE", "APPROVE"), "APPROVE"),
            (("APPROVE", "REJECT"), "ESCALATE_TO_MARK"),
            (("REJECT", "APPROVE"), "ESCALATE_TO_MARK"),
            (("REJECT", "REJECT"), "REJECT"),
        ):
            responses = [
                self.response(index, decision)
                for index, decision in enumerate(decisions)
            ]
            verdict, calls = self.evaluate(self.context(), responses)
            self.assertEqual(len(calls), 2)
            self.assertEqual(verdict["decision"], expected)
            self.assertEqual(verdict["tier"], "tier2_governance")
            self.assertEqual(
                [op["family"] for op in verdict["opinions"]],
                list(FAMILIES),
            )
            self.assertEqual(
                [op["call_id"] for op in verdict["opinions"]], list(IDS)
            )
            for index, call in enumerate(calls):
                self.assertEqual(
                    call["url"], "https://review.invalid/v1/calls"
                )
                self.assertIsInstance(call["payload"]["prompt"], str)
                self.assertIn("pyproject.toml", call["payload"]["prompt"])
                self.assertIn("tier2_governance", call["payload"]["prompt"])
                self.assertEqual(
                    call["payload"]["input_tiers"], ["external_ok"]
                )
                self.assertEqual(call["payload"]["exclude_family"], AUTHOR)
                self.assertEqual(call["payload"]["wait_s"], 30.0)
                self.assertEqual(call["payload"]["deadline_s"], 180.0)
                self.assertEqual(
                    call["headers"], {"Content-Type": "application/json"}
                )
                self.assertEqual(call["timeout"], 180.0)
            self.assertEqual(
                runner.validate_governance_verdict(verdict, self.pack), []
            )
            if expected == "ESCALATE_TO_MARK":
                self.assertTrue(verdict["escalate_reason"])

    def test_default_selectors_exclude_author(self):
        verdict, calls = self.evaluate(
            self.context(),
            [self.response(0), self.response(1)],
            reviewers=(),
        )
        self.assertEqual(verdict["decision"], "APPROVE")
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIsInstance(call["payload"]["prompt"], str)
            self.assertIn("pyproject.toml", call["payload"]["prompt"])
            self.assertEqual(
                call["payload"]["input_tiers"], ["external_ok"]
            )
            self.assertEqual(call["payload"]["exclude_family"], AUTHOR)

    def test_missing_duplicate_author_and_bad_responses_fail_closed(self):
        bad_responses = []
        for field, value in (
            ("family", None), ("family", ""),
            ("family", FAMILIES[0]), ("family", AUTHOR),
            ("call_id", "invalid"), ("decision", "UNKNOWN"),
        ):
            response = self.response(1)
            response[field] = value
            bad_responses.append(response)
        missing = self.response(1)
        missing.pop("family")
        bad_responses.extend([missing, None, []])

        for response in bad_responses:
            verdict, calls = self.evaluate(
                self.context(), [self.response(0), response]
            )
            self.assertEqual(len(calls), 2)
            self.assert_review_failure(verdict)

    def test_response_call_id_newline_fails_closed(self):
        response = self.response(1)
        response["call_id"] += "\n"
        verdict, calls = self.evaluate(
            self.context(), [self.response(0), response]
        )
        self.assertEqual(len(calls), 2)
        self.assert_review_failure(verdict)

    def test_invalid_urls_fail_before_opener(self):
        for url in (
            "ftp://review.invalid", "file:///tmp/review",
            "https://", "https:///missing-host",
            "https://" + "alice" + chr(58) + "secret" + chr(64) + "review.invalid",
            "https://review.invalid@other.invalid", " ",
        ):
            verdict, calls = self.evaluate(
                self.context(),
                [self.response(0), self.response(1)],
                base_url=url,
            )
            self.assertEqual(calls, [])
            self.assert_review_failure(verdict)

    def test_malformed_and_ambiguous_urls_fail_before_opener(self):
        for url in (
            "https://review.invalid:abc",
            "https://review.invalid:70000",
            "https://review.invalid?destination=elsewhere",
            "https://review.invalid#fragment",
            "https://review.\ninvalid",
        ):
            verdict, calls = self.evaluate(
                self.context(),
                [self.response(0), self.response(1)],
                base_url=url,
            )
            self.assertEqual(calls, [])
            self.assert_review_failure(verdict)

    def test_opener_exception_fails_closed(self):
        def failing_opener(*arguments):
            raise OSError("Synthetic transport failure")

        verdict, _ = self.evaluate(
            self.context(), opener=failing_opener
        )
        self.assert_review_failure(verdict)

    def test_deterministic_verdict_does_not_emit_secrets(self):
        secret = "sk" + "-" + "syntheticfixture"
        verdict, calls = self.evaluate(
            self.context("src/a.py", author_family=secret)
        )
        self.assertEqual(calls, [])
        self.assertNotIn(secret, json.dumps(verdict))
        self.assertNotEqual(verdict["decision"], "APPROVE")

    def test_rejected_review_does_not_emit_secret_family(self):
        secret = "ghp" + "_" + "syntheticfixture"
        response = self.response(1)
        response["family"] = secret
        verdict, _ = self.evaluate(
            self.context(), [self.response(0), response]
        )
        self.assertEqual(verdict["decision"], "REJECT")
        self.assertNotIn(secret, json.dumps(verdict))


if __name__ == "__main__":
    unittest.main()
