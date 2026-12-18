"""Offline deterministic regressions for Story A's two real failures and bounded reviewer-infra failover."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tools.headless_batch.live_ops import LiveFactoryOps
from tools.headless_batch.receipt_reader import read_receipt_file
from tools.headless_batch.runner import CanonicalFactoryBatchRunner


class _FailoverOps:
    def __init__(self, reviews: list[dict[str, Any]]) -> None:
        self.mirror_dir = "/tmp/fake-mirror.git"
        self.reviews = list(reviews)
        self.review_calls: list[dict[str, Any]] = []
        self.author_calls = 0
        self.ship_calls = 0

    def get_story(self, sid: str) -> dict[str, Any]:
        return {"id": sid, "title": f"Story {sid[:6]}", "status": "ready"}

    def transition_story(self, sid: str, status: str, reason: str, *, role: str = "sovworks-author") -> dict[str, Any]:
        return {"id": sid, "status": status}

    def get_main_sha(self, base_branch: str = "main") -> str:
        return "main000"

    def sync_mirror_for_sha(self, sha: str, *, timeout_s: float = 180.0) -> bool:
        return True

    def find_open_pr_for_branch(self, branch: str) -> dict[str, Any] | None:
        return None

    def get_pr(self, pr_number: int) -> dict[str, Any]:
        return {}

    def list_check_runs(self, sha: str) -> list[dict[str, Any]]:
        return []

    def delete_remote_branch(self, branch: str) -> bool:
        return True

    def run_author(self, **kw: Any) -> dict[str, Any]:
        self.author_calls += 1
        return {"ok": True, "pr_number": 21, "commit_sha": "h21", "changed_files": ["a.py"]}

    def run_review(self, **kw: Any) -> dict[str, Any]:
        self.review_calls.append(kw)
        return self.reviews.pop(0)

    def run_ship_and_verify_main(self, **kw: Any) -> dict[str, Any]:
        self.ship_calls += 1
        return {"ok": True, "merge_sha": "m21"}


class TestReviewerFailoverAndPortableGate(unittest.TestCase):
    def test_google_infra_error_fails_over_once_to_anthropic_without_reauthor(self) -> None:
        ops = _FailoverOps([
            {
                "ok": False,
                "approved": False,
                "retryable": True,
                "reason": "reviewer_infra_failure",
                "author_family": "openai",
                "seats": [{"call_id": "g1", "family": "google", "verdict": "INFRA_ERROR"}],
            },
            {
                "ok": True,
                "approved": True,
                "author_family": "openai",
                "seats": [{"call_id": "a1", "family": "anthropic", "verdict": "APPROVE"}],
            },
        ])
        with tempfile.TemporaryDirectory() as td:
            sid = "e5106570b90144dc99e9d05883f0d780"
            runner = CanonicalFactoryBatchRunner(
                {
                    "batch_id": "rf-1",
                    "repo": "sovereignworks/sov-canary",
                    "run_dir": td,
                    "author_select": {"family": "openai"},
                    "review_fallback_families": ["google", "anthropic", "meta"],
                    "max_reviewer_infra_retries": 1,
                    "stories": [{"story_id": sid, "slug": "a", "allowed_files": ["a.py"]}],
                },
                ops=ops,
            )
            state = runner.run()
            self.assertEqual(state["status"], "completed")
            self.assertEqual(ops.author_calls, 1)
            self.assertEqual(len(ops.review_calls), 2)
            self.assertEqual(ops.review_calls[1]["default_top_family_override"], "anthropic")
            self.assertEqual(ops.review_calls[1]["candidate_families_override"], ("anthropic",))
            hist = state["stories"][sid]["review_failover_history"]
            self.assertEqual(len(hist), 1)
            self.assertEqual(hist[0]["fallback_family"], "anthropic")

    def test_partial_completed_decision_or_non_retryable_never_fails_over(self) -> None:
        ops = _FailoverOps([
            {
                "ok": False,
                "approved": False,
                "retryable": True,
                "reason": "reviewer_infra_failure",
                "author_family": "openai",
                "seats": [
                    {"call_id": "a1", "family": "anthropic", "verdict": "CHANGES_REQUESTED"},
                    {"call_id": "g1", "family": "google", "verdict": "INFRA_ERROR"},
                ],
            }
        ])
        with tempfile.TemporaryDirectory() as td:
            sid = "11112222333344445555666677778888"
            runner = CanonicalFactoryBatchRunner(
                {
                    "batch_id": "rf-partial",
                    "repo": "sovereignworks/sov-canary",
                    "run_dir": td,
                    "author_select": {"family": "openai"},
                    "review_fallback_families": ["meta"],
                    "max_reviewer_infra_retries": 2,
                    "stories": [{"story_id": sid, "slug": "p", "allowed_files": ["a.py"]}],
                },
                ops=ops,
            )
            state = runner.run()
            self.assertEqual(state["stories"][sid]["status"], "failed_review_infra")
            self.assertEqual(len(ops.review_calls), 1)

    def test_exhausted_failover_stops_review_infra_blocked(self) -> None:
        infra = {
            "ok": False,
            "approved": False,
            "retryable": True,
            "reason": "reviewer_infra_failure",
            "author_family": "openai",
            "seats": [{"call_id": "g1", "family": "google", "verdict": "INFRA_ERROR"}],
        }
        ops = _FailoverOps([infra, {**infra, "seats": [{"call_id": "m1", "family": "meta", "verdict": "INFRA_ERROR"}]}])
        with tempfile.TemporaryDirectory() as td:
            sid = "aaaa1111bbbb2222cccc3333dddd4444"
            runner = CanonicalFactoryBatchRunner(
                {
                    "batch_id": "rf-exhaust",
                    "repo": "sovereignworks/sov-canary",
                    "run_dir": td,
                    "author_select": {"family": "openai"},
                    "review_fallback_families": ["meta", "anthropic"],
                    "max_reviewer_infra_retries": 1,
                    "stories": [{"story_id": sid, "slug": "e", "allowed_files": ["a.py"]}],
                },
                ops=ops,
            )
            state = runner.run()
            self.assertEqual(state["stories"][sid]["status"], "failed_review_infra")
            self.assertEqual(state["stories"][sid]["stage"], "review_infra_blocked")
            self.assertEqual(len(ops.review_calls), 2)

    def test_verify_main_gate_imports_sov_qa_under_stripped_env(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        script = repo_root / "tools" / "headless_batch" / "verify_main_gate.py"
        probe = (
            f"import importlib.util; s = importlib.util.spec_from_file_location('vmg', '{script}'); "
            "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
            f"m.ensure_sov_qa_importable('{repo_root}'); m._load_sov_qa(); print('OK')"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-c", probe],
            env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "OK")

    def test_receipt_reader_and_done_receipt_without_pr_branch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.json"
            self.assertEqual(read_receipt_file(str(missing)), {"exists": False})
            valid = Path(td) / "done.json"
            valid.write_text(json.dumps({"status": "returned", "state": "done"}), encoding="utf-8")
            self.assertTrue(read_receipt_file(str(valid))["exists"])

        ops = object.__new__(LiveFactoryOps)
        ops._read_author_receipt = lambda _p: {  # type: ignore[method-assign]
            "exists": True,
            "receipt": {"binding": {"story_id": "s1"}, "status": "returned", "state": "done", "call_id": "c1", "changed_files": ["a.py"]},
        }
        ops.find_open_pr_for_branch = lambda _b: None  # type: ignore[method-assign]
        res = ops.reconcile_author_attempt(story_id="s1", branch="b1", receipt_path="/tmp/r.json")
        self.assertEqual(res["status"], "safe_to_retry")
        self.assertEqual(res["reason"], "done_receipt_without_pr_replay_safe")

    def test_evaluate_repo_gate_selects_legacy_and_fails_closed_on_missing_config(self) -> None:
        from sov_qa.quality_gate import split_gate_violations
        from tools.headless_batch.verify_main_gate import evaluate_repo_gate

        calls: list[str] = []

        def _fake_qg(_d: Path) -> dict[str, Any]:
            calls.append("quality_gate")
            return {"violations": ["test_cap_exceeded: 5100 lines (limit 5000)", "bad_logic"], "advisory_warnings": []}

        def _fake_sg(_d: Path) -> dict[str, Any]:
            calls.append("legacy_size_gate")
            return {"violations": ["file_cap_exceeded: a.py"], "advisory_warnings": []}

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mode, blocking, _advisory, _ = evaluate_repo_gate(root, quality_gate_fn=_fake_qg, size_gate_fn=_fake_sg, split_fn=split_gate_violations)
            self.assertEqual(mode, "missing_config")
            self.assertEqual(blocking, ["missing_required_program_config"])
            self.assertEqual(calls, [])

            (root / "sov-program.toml").write_text("schema_version = 1\n", encoding="utf-8")
            mode2, blocking2, advisory2, _ = evaluate_repo_gate(root, quality_gate_fn=_fake_qg, size_gate_fn=_fake_sg, split_fn=split_gate_violations)
            self.assertEqual(mode2, "legacy_size_gate")
            self.assertEqual(blocking2, [])
            self.assertEqual(advisory2, ["file_cap_exceeded: a.py"])
            self.assertEqual(calls, ["legacy_size_gate"])

            (root / "sov_budget.toml").write_text("schema_version = 1\n", encoding="utf-8")
            mode3, blocking3, advisory3, _ = evaluate_repo_gate(root, quality_gate_fn=_fake_qg, size_gate_fn=_fake_sg, split_fn=split_gate_violations)
            self.assertEqual(mode3, "quality_gate")
            self.assertEqual(blocking3, ["bad_logic"])
            self.assertEqual(advisory3, ["test_cap_exceeded: 5100 lines (limit 5000)"])
            self.assertEqual(calls, ["legacy_size_gate", "quality_gate"])


if __name__ == "__main__":
    unittest.main()
