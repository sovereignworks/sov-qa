"""Offline tests for the deterministic semantic protected-file approval classifier."""
from __future__ import annotations

import unittest

from sov_qa.approval_gate import (
    classify_program_toml_delta,
    classify_protected_pr,
    classify_tach_delta,
    compute_protected_blob_digest,
    load_approval_policy,
    verify_policy_approval_receipt,
)

_TACH_BASE = (
    'source_roots = ["."]\nexclude = ["tests"]\n\n'
    '[[modules]]\npath = "sov_workflow.runtime"\ndepends_on = []\n'
)
_TACH_ADD = _TACH_BASE + '\n[[modules]]\npath = "sov_workflow.household_runtime"\ndepends_on = ["sov_workflow.runtime"]\n'
_TACH_LOOSEN = (
    'source_roots = ["."]\nexclude = ["tests"]\n\n'
    '[[modules]]\npath = "sov_workflow.runtime"\ndepends_on = ["sov_workflow.other"]\n'
)
_TACH_REMOVE = 'source_roots = ["."]\nexclude = ["tests"]\nmodules = []\n'
_TACH_EXCL_CHANGE = (
    'source_roots = ["."]\nexclude = ["tests", "sov_workflow"]\n\n'
    '[[modules]]\npath = "sov_workflow.runtime"\ndepends_on = []\n'
)


def _prog(src: int, test: int, file_cap: int = 500) -> str:
    return (
        f'schema_version = 1\n[program]\nname = "x"\nkind = "service"\n'
        f'[limits]\nmax_file_lines = {file_cap}\nmax_src_lines = {src}\nmax_test_lines = {test}\n'
    )


class TestApprovalGate(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_approval_policy()

    def test_tach_classification_strictly_additive_only(self) -> None:
        self.assertEqual(classify_tach_delta(_TACH_BASE, _TACH_ADD), ("A", "tach_additive_modules:1"))
        self.assertEqual(classify_tach_delta(_TACH_BASE, _TACH_LOOSEN)[0], "C")
        self.assertEqual(classify_tach_delta(_TACH_BASE, _TACH_REMOVE)[0], "C")
        self.assertEqual(classify_tach_delta(_TACH_BASE, _TACH_EXCL_CHANGE)[0], "C")
        self.assertEqual(classify_tach_delta(None, _TACH_ADD), ("C", "tach_missing_evidence"))
        self.assertEqual(classify_tach_delta(_TACH_BASE, "not = [toml"), ("C", "tach_invalid_toml"))

    def test_program_toml_raise_tiers_and_ceilings(self) -> None:
        # <= 25% raise within ceiling -> Class A
        cls_a, _ = classify_program_toml_delta("sovereignworks/sov-agent", _prog(3000, 1500), _prog(3600, 1875), self.policy)
        self.assertEqual(cls_a, "A")
        # sov-canary#36: 1000 -> 4000 (+300%) within 4000 ceiling -> Class B
        cls_b1, _ = classify_program_toml_delta("sovereignworks/sov-canary", _prog(1000, 1000), _prog(1000, 4000), self.policy)
        self.assertEqual(cls_b1, "B")
        # sov-agent#79: 3000->3800 (+26.7%), 1500->2500 (+66.7%) within 3800/2500 ceilings -> Class B
        cls_b2, _ = classify_program_toml_delta("sovereignworks/sov-agent", _prog(3000, 1500), _prog(3800, 2500), self.policy)
        self.assertEqual(cls_b2, "B")
        # Exceeds ceiling -> Class C (no rolling inflation)
        cls_over, r_over = classify_program_toml_delta("sovereignworks/sov-canary", _prog(1000, 1000), _prog(1000, 4001), self.policy)
        self.assertEqual(cls_over, "C")
        self.assertIn("limit_exceeds_ceiling", r_over)
        # Decrease / file cap edit / unconfigured repo -> Class C
        self.assertEqual(classify_program_toml_delta("sovereignworks/sov-canary", _prog(1000, 2000), _prog(1000, 1500), self.policy)[0], "C")
        self.assertEqual(classify_program_toml_delta("sovereignworks/sov-canary", _prog(1000, 1000, 500), _prog(1000, 1200, 600), self.policy)[0], "C")
        self.assertEqual(classify_program_toml_delta("sovereignworks/unknown", _prog(100, 100), _prog(110, 110), self.policy)[0], "C")

    def test_strictest_change_wins_and_self_protection(self) -> None:
        base = {"tach.toml": _TACH_BASE, "sov-program.toml": _prog(3000, 1500)}
        head = {"tach.toml": _TACH_ADD, "sov-program.toml": _prog(3800, 2500)}
        # A + B -> B
        res_ab = classify_protected_pr(
            repo_slug="sovereignworks/sov-agent", protected_files=["tach.toml", "sov-program.toml"],
            fetch_base_file=base.get, fetch_head_file=head.get, policy=self.policy,
        )
        self.assertEqual((res_ab["class"], res_ab["approval_required"]), ("B", "architect"))
        # A + C (PR #118 shape: tach.toml + sov_qa/adjudication.py) -> C (v3 two_key)
        res_ac = classify_protected_pr(
            repo_slug="sovereignworks/sov-qa", protected_files=["tach.toml", "sov_qa/adjudication.py", "sov_qa/review_direct.py"],
            fetch_base_file=base.get, fetch_head_file=head.get, policy=self.policy,
        )
        self.assertEqual((res_ac["class"], res_ac["approval_required"]), ("C", "two_key"))
        # Self-protection: policy & gate files always Class C (v3 two_key).
        for self_file in ("sov_qa/approval_policy.json", "sov_qa/approval_gate.py", "sov_qa/two_key_gate.py", ".github/workflows/ci.yml", "AGENTS.md"):
            r = classify_protected_pr(
                repo_slug="sovereignworks/sov-qa", protected_files=[self_file],
                fetch_base_file=base.get, fetch_head_file=head.get, policy=self.policy,
            )
            self.assertEqual((r["class"], r["approval_required"]), ("C", "two_key"))

    def test_v2_non_gate_budget_capability_and_strict_policy_receipt(self) -> None:
        import json

        # Audited read-only report & docs -> Class B; authority-altering files stay C.
        r_doc = classify_protected_pr(repo_slug="sovereignworks/sov-qa", protected_files=["docs/note.md", "sov_qa/audit_smells.py"], fetch_base_file=lambda _: "", fetch_head_file=lambda _: "", policy=self.policy)
        self.assertEqual((r_doc["class"], r_doc["approval_required"]), ("B", "architect"))

        # Additive sov_budget.toml capability -> Class B; editing cap/control -> Class C.
        bud_base = 'schema_version = 1\nmax_file_statements = 260\ncapabilities = [{id = "a", note = "a"}]\n'
        bud_add = bud_base.replace('[{id = "a", note = "a"}]', '[{id = "a", note = "a"}, {id = "b", note = "b"}]')
        bud_loosen = bud_add.replace("260", "400")
        self.assertEqual(classify_protected_pr(repo_slug="sovereignworks/sov-workflow", protected_files=["sov_budget.toml"], fetch_base_file=lambda _: bud_base, fetch_head_file=lambda _: bud_add, policy=self.policy)["class"], "B")
        self.assertEqual(classify_protected_pr(repo_slug="sovereignworks/sov-workflow", protected_files=["sov_budget.toml"], fetch_base_file=lambda _: bud_base, fetch_head_file=lambda _: bud_loosen, policy=self.policy)["class"], "C")

        # Strict-JSON policy approval receipt verification (Option 1 reviewer App).
        digest = compute_protected_blob_digest([("sov-program.toml", "100644", "a" * 40)])
        payload = {
            "schema": "sov-qa.policy-approval/1", "decision": "APPROVE", "policy_class": "B",
            "repo": "sovereignworks/sov-canary", "pr_number": 36,
            "head_sha": "1" * 40, "base_sha": "2" * 40,
            "protected_blob_digest": digest, "reason": "within_ceiling",
        }
        row = {"sender_id": "sovworks_architect", "recipient": "sovworks-review", "ref_id": "policy-approval:sovereignworks/sov-canary#36", "body": json.dumps(payload, separators=(",", ":"))}
        self.assertEqual(verify_policy_approval_receipt(row, repo_slug="sovereignworks/sov-canary", pr_number=36, head_sha="1" * 40, base_sha="2" * 40, expected_class="B", protected_blob_digest=digest), (True, "ok"))
        self.assertFalse(verify_policy_approval_receipt({**row, "sender_id": "neon"}, repo_slug="sovereignworks/sov-canary", pr_number=36, head_sha="1" * 40, base_sha="2" * 40, expected_class="B", protected_blob_digest=digest)[0])
        self.assertFalse(verify_policy_approval_receipt({**row, "body": "DO NOT " + row["body"]}, repo_slug="sovereignworks/sov-canary", pr_number=36, head_sha="1" * 40, base_sha="2" * 40, expected_class="B", protected_blob_digest=digest)[0])
        self.assertFalse(verify_policy_approval_receipt(row, repo_slug="sovereignworks/sov-canary", pr_number=36, head_sha="1" * 40, base_sha="2" * 40, expected_class="C", protected_blob_digest=digest)[0])


if __name__ == "__main__":
    unittest.main()
