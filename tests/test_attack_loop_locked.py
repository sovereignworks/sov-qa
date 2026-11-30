"""Locked tests for sov_qa.attack_loop (Red-Blue reproducer-or-drop gate)."""
import os
from pathlib import Path
import tempfile
import unittest

from sov_qa import attack_loop as al


class AttackLoopLockedTests(unittest.TestCase):
    def test_forbids_prod_and_requires_reproducer_gate(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(al.AttackLoopPolicyError):
                al.run_attack_loop(Path(td), target_env="prod", personas=("happy_path",), attacker_fn=lambda *a: [])
            with self.assertRaises(al.AttackLoopPolicyError):
                al.run_attack_loop(Path(td), target_env="test", personas=("happy_path",), attacker_fn=lambda *a: [], require_reproducer=False)

    def test_drops_hallucinated_and_duplicate_bugs_then_verifies_blue_fix(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = root / "target_mod.py"
            mod.write_text("def divide(a, b):\n    return a / b\n", encoding="utf-8")

            def fake_attacker(persona, round_idx, known_fps):
                if round_idx > 1:
                    return []
                return [
                    al.AttackProposal(persona, "fake bug", "P1", "does not fail", "import target_mod; assert target_mod.divide(4, 2) == 2\n"),
                    al.AttackProposal(persona, "div by zero", "P1", "uncaught", "import target_mod; target_mod.divide(1, 0)\n"),
                    al.AttackProposal(persona, "div by zero dup", "P1", "dup", "import target_mod; target_mod.divide(9, 0)\n"),
                ]

            # Report-only sweep verifies dedup + hallucination drop
            rep_only = al.run_attack_loop(root, target_env="test", personas=("sad_path",), attacker_fn=fake_attacker, max_rounds=3)
            self.assertEqual(rep_only.proposals_seen, 3)
            self.assertEqual(rep_only.dropped_unreproduced, 1)
            self.assertEqual(rep_only.dropped_duplicates, 1)
            self.assertEqual(len(rep_only.verified_findings), 1)
            self.assertFalse(rep_only.clean)

            # Blue-fixer sweep fixes the real bug and proves clean convergence
            def blue_fixer(finding):
                mod.write_text("def divide(a, b):\n    return 0 if b == 0 else a / b\n", encoding="utf-8")
                return True

            rep_fix = al.run_attack_loop(root, target_env="test", personas=("sad_path",), attacker_fn=fake_attacker, max_rounds=3, fixer_fn=blue_fixer)
            self.assertEqual(len(rep_fix.verified_findings), 1)
            self.assertEqual(len(rep_fix.fixed_fingerprints), 1)
            self.assertTrue(rep_fix.clean)

    def test_reproducer_sandbox_scrubs_secret_env_vars(self):
        with tempfile.TemporaryDirectory() as td:
            os.environ["SOV_AGENT_TOKEN"] = "unit-test-dummy-value"
            try:
                ok_repro, rc, _, _ = al.verify_reproducer(
                    Path(td),
                    "import os; assert 'SOV_AGENT_TOKEN' not in os.environ\n",
                )
                self.assertFalse(ok_repro)
                self.assertEqual(rc, 0)
            finally:
                os.environ.pop("SOV_AGENT_TOKEN", None)


if __name__ == "__main__":
    unittest.main()
