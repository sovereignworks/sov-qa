"""Offline tests for the deterministic semantic protected-file approval classifier."""
from __future__ import annotations

import unittest

from sov_qa.approval_gate import (
    classify_program_toml_delta,
    classify_protected_pr,
    classify_tach_delta,
    load_approval_policy,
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
        # A + C (PR #118 shape: tach.toml + sov_qa/adjudication.py) -> C
        res_ac = classify_protected_pr(
            repo_slug="sovereignworks/sov-qa", protected_files=["tach.toml", "sov_qa/adjudication.py", "sov_qa/review_direct.py"],
            fetch_base_file=base.get, fetch_head_file=head.get, policy=self.policy,
        )
        self.assertEqual((res_ac["class"], res_ac["approval_required"]), ("C", "owner"))
        # Self-protection: policy & gate files always Class C.
        for self_file in ("sov_qa/approval_policy.json", "sov_qa/approval_gate.py", ".github/workflows/ci.yml"):
            r = classify_protected_pr(
                repo_slug="sovereignworks/sov-qa", protected_files=[self_file],
                fetch_base_file=base.get, fetch_head_file=head.get, policy=self.policy,
            )
            self.assertEqual((r["class"], r["approval_required"]), ("C", "owner"))


if __name__ == "__main__":
    unittest.main()
