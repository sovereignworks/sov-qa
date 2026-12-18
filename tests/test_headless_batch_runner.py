"""Offline tests for durable batch runner state, pre-gate receipts, snapshot preservation, and advisory size."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa.policy import check_changed_paths
from sov_qa.quality_gate import split_gate_violations
from tools.headless_batch.receipts import (
    AuthorCallbackAgent,
    classify_advisory_size_violations,
    run_with_preserved_snapshot,
)
from tools.headless_batch.runner import CanonicalFactoryBatchRunner


class _FakeOps:
    def __init__(self) -> None:
        self.mirror_dir = "/tmp/fake-mirror.git"
        self.main_sha = "base000"
        self.author_calls: list[dict[str, Any]] = []
        self.review_calls: list[dict[str, Any]] = []
        self.ship_calls: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []
        self.open_prs: dict[str, dict[str, Any]] = {}
        self.checks_by_sha: dict[str, list[dict[str, Any]]] = {}
        self.prs_by_num: dict[int, dict[str, Any]] = {}
        self.author_results: list[dict[str, Any]] = []
        self.review_results: list[dict[str, Any]] = []
        self.ship_results: list[dict[str, Any]] = []

    def get_story(self, sid: str) -> dict[str, Any]:
        return {"id": sid, "title": f"Story {sid[:6]}", "status": "ready"}

    def transition_story(self, sid: str, status: str, reason: str, *, role: str = "sovworks-author") -> dict[str, Any]:
        return {"id": sid, "status": status, "reason": reason, "role": role}

    def get_main_sha(self, base_branch: str = "main") -> str:
        return self.main_sha

    def sync_mirror_for_sha(self, sha: str, *, timeout_s: float = 180.0) -> bool:
        return True

    def find_open_pr_for_branch(self, branch: str) -> dict[str, Any] | None:
        return self.open_prs.get(branch)

    def get_pr(self, pr_number: int) -> dict[str, Any]:
        return self.prs_by_num.get(pr_number, {})

    def list_check_runs(self, sha: str) -> list[dict[str, Any]]:
        return self.checks_by_sha.get(sha, [])

    def delete_remote_branch(self, branch: str) -> bool:
        return True

    def run_author(self, **kw: Any) -> dict[str, Any]:
        self.author_calls.append(kw)
        if not self.author_results:
            raise AssertionError("unexpected run_author")
        item = self.author_results.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def run_review(self, **kw: Any) -> dict[str, Any]:
        self.review_calls.append(kw)
        if not self.review_results:
            raise AssertionError("unexpected run_review")
        return self.review_results.pop(0)

    def run_ship_and_verify_main(self, **kw: Any) -> dict[str, Any]:
        self.ship_calls.append(kw)
        if not self.ship_results:
            raise AssertionError("unexpected run_ship")
        return self.ship_results.pop(0)

    def emit_progress_event(self, snapshot: dict[str, Any], *, ref_id: str) -> dict[str, Any]:
        self.events.append({"ref_id": ref_id, "snapshot": snapshot})
        return {"ok": True}

    def post_architect_handoff(self, *, topic: str, body: str, ref_id: str) -> dict[str, Any]:
        self.events.append({"topic": topic, "body": body, "ref_id": ref_id})
        return {"ok": True}


class _FakeInnerAgent:
    def __init__(self, runs: dict[str, dict[str, Any]], *, fail_on_dispatch: Exception | None = None) -> None:
        self.runs = runs
        self.dispatches = 0
        self.fail_on_dispatch = fail_on_dispatch

    def call_and_wait(self, payload: dict[str, Any], **kw: Any) -> dict[str, Any]:
        self.dispatches += 1
        if self.fail_on_dispatch is not None:
            raise self.fail_on_dispatch
        return self.runs[f"c{self.dispatches}"]

    def get_call(self, cid: str) -> dict[str, Any]:
        return self.runs[cid]

    def get_attestation(self, cid: str) -> dict[str, Any]:
        return {"call_id": cid}

    def is_family_healthy(self, fam: str) -> bool:
        return True


def _base_spec(run_dir: Path, story_ids: list[str], **extra: Any) -> dict[str, Any]:
    return {
        "batch_id": "test-batch-01",
        "repo": "sovereignworks/sov-canary",
        "ref_id": "test-ref",
        "run_dir": str(run_dir),
        "emit_inbox_progress": True,
        "stories": [
            {"story_id": sid, "slug": f"s{i}", "allowed_files": ["pkg/mod.py", "tests/test_mod.py"]}
            for i, sid in enumerate(story_ids, 1)
        ],
        **extra,
    }


class TestHeadlessBatchRunner(unittest.TestCase):
    def test_single_state_source_ignores_stale_derived_report_and_preserves_interventions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td)
            ops = _FakeOps()
            sid = "aaaa1111bbbb2222cccc3333dddd4444"
            runner = CanonicalFactoryBatchRunner(_base_spec(run_dir, [sid]), ops=ops)
            runner.record_intervention(
                "repaired_receipt",
                story_id=sid,
                call_id="call-verified-1",
                original_error="size_gate_failed",
            )
            # Tamper derived write-only report; runner MUST ignore it and read batch_state.json.
            derived = json.loads(runner.evidence_file.read_text(encoding="utf-8"))
            derived["interventions"] = 0
            derived["recovery_history"] = []
            runner.evidence_file.write_text(json.dumps(derived), encoding="utf-8")

            ops.author_results.append({
                "ok": True,
                "pr_number": 10,
                "commit_sha": "head1",
                "changed_files": ["pkg/mod.py", "tests/test_mod.py"],
                "usage": [{"call_id": "call-verified-1", "family": "openai", "input_tokens": 100, "cache_read_tokens": 80, "output_tokens": 20}],
            })
            ops.review_results.append({"ok": True, "approved": True, "seats": [{"call_id": "rev1", "family": "anthropic", "verdict": "APPROVE"}]})
            ops.ship_results.append({"ok": True, "merge_sha": "merge1"})
            state = runner.run()
            self.assertEqual(state["status"], "completed")
            self.assertEqual(state["interventions"], 1)
            self.assertEqual(len(state["recovery_history"]), 1)
            self.assertEqual(state["recovery_history"][0]["original_error"], "size_gate_failed")
            progress = json.loads(runner.progress_file.read_text(encoding="utf-8"))
            self.assertEqual(progress["interventions"], 1)
            self.assertEqual(progress["owner"], "neon")
            self.assertIn("last_progress_utc", progress)
            self.assertGreaterEqual(len(ops.events), 2)

    def test_callback_receipt_reuses_done_call_with_zero_duplicate_dispatch_and_distinct_rounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rpath = Path(td) / "aaaa1111_initial.json"
            runs = {
                "c1": {"id": "c1", "state": "done", "answer": "MEMREF-1", "workspace_patch": "diff", "changed_files": ["a.py"]},
                "c2": {"id": "c2", "state": "done", "answer": "MEMREF-2", "workspace_patch": "diff2", "changed_files": ["a.py"]},
            }
            inner = _FakeInnerAgent(runs)
            probe = {"marker": "MEMREF-1", "header": "READ-ONLY MEMORY", "decoys": ["DECOY_X"]}
            agent = AuthorCallbackAgent(
                inner,
                receipt_path=rpath,
                story_id="s1",
                base_sha="b1",
                allowed_files=["a.py"],
                context_digest="d1",
                probe=probe,
                explicit_replay_call_id="c1",
            )
            out1 = agent.call_and_wait({"prompt": "READ-ONLY MEMORY MEMREF-1 r1"})
            self.assertEqual(out1["id"], "c1")
            self.assertEqual(inner.dispatches, 0)
            self.assertTrue(rpath.is_file())

            # Round 2 writes to distinct _r2 path and does NOT reuse _explicit_replay.
            agent2 = AuthorCallbackAgent(
                inner,
                receipt_path=rpath,
                story_id="s1",
                base_sha="b1",
                allowed_files=["a.py"],
                context_digest="d1",
                probe=probe,
                explicit_replay_call_id="c1",
            )
            reused = agent2.call_and_wait({"prompt": "READ-ONLY MEMORY MEMREF-1 r1"})
            self.assertEqual(reused["id"], "c1")
            self.assertTrue(agent2.receipts[0]["reused_from_receipt"])
            self.assertEqual(inner.dispatches, 0)

            fresh_r2 = agent2.call_and_wait({"prompt": "READ-ONLY MEMORY MEMREF-1 r2"})
            self.assertEqual(fresh_r2["id"], "c1")
            self.assertEqual(inner.dispatches, 1)
            r2_path = rpath.with_name("aaaa1111_initial_r2.json")
            self.assertTrue(r2_path.is_file())

    def test_ambiguous_reserved_receipt_and_binding_mismatch_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rpath = Path(td) / "story_initial.json"
            inner = _FakeInnerAgent({"c1": {"id": "c1", "state": "done", "answer": "", "workspace_patch": "", "changed_files": []}})
            agent = AuthorCallbackAgent(
                inner, receipt_path=rpath, story_id="s1", base_sha="b1", allowed_files=["a.py"], context_digest="d1"
            )
            # Simulate crash between reservation and dispatch return.
            rpath.write_text(json.dumps({
                "status": "reserved",
                "binding": {"story_id": "s1", "base_sha": "b1", "allowed_files": ["a.py"], "prompt_sha256": __import__("hashlib").sha256(b"p1").hexdigest(), "context_digest": "d1"},
                "call_id": "",
                "state": "reserved",
            }), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "ambiguous_author_receipt_reconcile_required"):
                agent.call_and_wait({"prompt": "p1"})
            self.assertEqual(inner.dispatches, 0)

            agent_mismatch = AuthorCallbackAgent(
                inner, receipt_path=rpath, story_id="s1", base_sha="b1", allowed_files=["a.py"], context_digest="d1"
            )
            with self.assertRaisesRegex(RuntimeError, "author_receipt_binding_mismatch_reconcile_required"):
                agent_mismatch.call_and_wait({"prompt": "different_prompt"})
            self.assertEqual(inner.dispatches, 0)

    def test_review_fix_pass_uses_distinct_receipt_path_and_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ops = _FakeOps()
            sid = "eeee5555ffff6666aaaa7777bbbb8888"
            runner = CanonicalFactoryBatchRunner(_base_spec(Path(td), [sid], max_qa_fix_rounds=1), ops=ops)
            ops.author_results = [
                {"ok": True, "pr_number": 21, "commit_sha": "h1", "changed_files": ["pkg/mod.py", "tests/test_mod.py"]},
                {"ok": True, "pr_number": 21, "commit_sha": "h2", "changed_files": ["pkg/mod.py", "tests/test_mod.py"]},
            ]
            ops.review_results = [
                {"ok": True, "approved": False, "seats": [{"verdict": "CHANGES_REQUESTED", "findings": ["fix edge case"]}]},
                {"ok": True, "approved": False, "seats": [{"verdict": "CHANGES_REQUESTED", "findings": ["still broken"]}]},
            ]
            state = runner.run()
            self.assertEqual(state["status"], "stopped_on_failure")
            self.assertEqual(state["stories"][sid]["status"], "failed_review")
            self.assertEqual(len(ops.author_calls), 2)
            self.assertEqual(len(ops.review_calls), 2)
            self.assertTrue(ops.author_calls[0]["callback_receipt_path"].endswith("eeee5555_initial.json"))
            self.assertTrue(ops.author_calls[1]["callback_receipt_path"].endswith("eeee5555_fix1.json"))

    def test_preserve_snapshot_and_advisory_size_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            snap = repo / "complexipy-snapshot.json"
            original = b'{"baseline": true}\n'
            snap.write_bytes(original)

            def _mutating_check() -> str:
                snap.write_bytes(b'{"mutated": true}\n')
                return "ok"

            self.assertEqual(run_with_preserved_snapshot(repo, _mutating_check), "ok")
            self.assertEqual(snap.read_bytes(), original)
            with self.assertRaises(PermissionError):
                check_changed_paths(["complexipy-snapshot.json"])

        blocking, advisory = classify_advisory_size_violations(
            ["test_cap_exceeded: 5087 lines (limit 5000)", "cognitive_complexity_exceeded: foo=22"],
            classifier=split_gate_violations,
        )
        self.assertEqual(advisory, ["test_cap_exceeded: 5087 lines (limit 5000)"])
        self.assertEqual(blocking, ["cognitive_complexity_exceeded: foo=22"])


if __name__ == "__main__":
    unittest.main()
