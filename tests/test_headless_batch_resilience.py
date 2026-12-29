"""Offline injected tests for reconciled transient retry, unknown-stop, duplicate crash/replay, and progress visibility."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tools.headless_batch.resilience import (
    build_progress_snapshot,
    classify_failure_kind,
    format_progress_event_body,
    run_reconciled_transient_retry,
)
from tools.headless_batch.runner import CanonicalFactoryBatchRunner


class _ReconcilingOps:
    def __init__(self) -> None:
        self.mirror_dir = "/tmp/fake-mirror.git"
        self.author_calls = 0
        self.review_calls = 0
        self.ship_calls = 0
        self.reconcile_responses: list[dict[str, Any]] = []
        self.author_behaviors: list[Any] = []
        self.open_prs: dict[str, dict[str, Any]] = {}
        self.checks_by_sha: dict[str, list[dict[str, Any]]] = {}
        self.prs_by_num: dict[int, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []

    def get_story(self, sid: str) -> dict[str, Any]:
        return {"id": sid, "title": f"Story {sid[:6]}", "status": "ready"}

    def transition_story(self, sid: str, status: str, reason: str, *, role: str = "sovworks-author") -> dict[str, Any]:
        return {"id": sid, "status": status}

    def get_main_sha(self, base_branch: str = "main") -> str:
        return "main000"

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

    def reconcile_author_attempt(self, *, story_id: str, branch: str, receipt_path: str, previous_head_sha: str = "") -> dict[str, Any]:
        if not self.reconcile_responses:
            return {"status": "unknown", "reason": "no_reconcile_response"}
        return self.reconcile_responses.pop(0)

    def run_author(self, **kw: Any) -> dict[str, Any]:
        self.author_calls += 1
        act = self.author_behaviors.pop(0)
        if isinstance(act, Exception):
            raise act
        return act

    def run_review(self, **kw: Any) -> dict[str, Any]:
        self.review_calls += 1
        return {"ok": True, "approved": True, "seats": [{"call_id": "r1", "family": "anthropic", "verdict": "APPROVE"}]}

    def run_ship_and_verify_main(self, **kw: Any) -> dict[str, Any]:
        self.ship_calls += 1
        return {"ok": True, "merge_sha": "merge99"}

    def emit_progress_event(self, snapshot: dict[str, Any], *, ref_id: str) -> dict[str, Any]:
        self.events.append(snapshot)
        return {"ok": True}


class TestHeadlessBatchResilience(unittest.TestCase):
    def test_classify_failure_kind(self) -> None:
        import subprocess

        self.assertEqual(classify_failure_kind(TimeoutError("broker timeout")), "transient_safe")
        self.assertEqual(classify_failure_kind(subprocess.TimeoutExpired(["cmd"], 10)), "transient_safe")
        self.assertEqual(classify_failure_kind("HTTP 503 Service Unavailable"), "transient_safe")
        self.assertEqual(classify_failure_kind("ambiguous_author_receipt_reconcile_required"), "unknown_stop")
        self.assertEqual(classify_failure_kind("author_receipt_binding_mismatch_reconcile_required"), "unknown_stop")
        self.assertEqual(classify_failure_kind("out_of_scope_files:secret.py"), "hard_fail")

    def test_no_reconciler_fails_closed_even_when_pr_already_exists_and_rejects_none_sha(self) -> None:
        class _NoReconcileOps(_ReconcilingOps):
            reconcile_author_attempt = None  # type: ignore[assignment]

            def run_review(self, **kw: Any) -> dict[str, Any]:
                self.review_calls += 1
                return {"ok": True, "approved": False, "seats": [{"verdict": "CHANGES_REQUESTED", "findings": ["fix bug"]}]}

        with tempfile.TemporaryDirectory() as td:
            ops = _NoReconcileOps()
            sid = "22223333444455556666777788889999"
            ops.author_behaviors = [
                {"ok": True, "pr_number": 55, "commit_sha": "oldhead", "changed_files": ["a.py"]},
                TimeoutError("fix pass timed out"),
            ]
            runner = CanonicalFactoryBatchRunner(
                {
                    "batch_id": "res-no-rec-1",
                    "repo": "sovereignworks/sov-canary",
                    "run_dir": td,
                    "max_transient_retries": 1,
                    "max_qa_fix_rounds": 1,
                    "stories": [{"story_id": sid, "slug": "nr1", "allowed_files": ["a.py"]}],
                },
                ops=ops,
            )
            state = runner.run()
            self.assertEqual(state["stories"][sid]["status"], "stopped_unknown")
            self.assertEqual(ops.review_calls, 1)
            self.assertIn("no_author_reconciler_configured", state["stories"][sid]["error"])

        with tempfile.TemporaryDirectory() as td:
            ops2 = _ReconcilingOps()
            sid2 = "33334444555566667777888899990000"
            ops2.author_behaviors = [{"ok": True, "pr_number": 56, "commit_sha": None, "changed_files": ["a.py"]}]
            runner2 = CanonicalFactoryBatchRunner(
                {
                    "batch_id": "res-none-sha-1",
                    "repo": "sovereignworks/sov-canary",
                    "run_dir": td,
                    "stories": [{"story_id": sid2, "slug": "ns1", "allowed_files": ["a.py"]}],
                },
                ops=ops2,
            )
            state2 = runner2.run()
            self.assertEqual(state2["stories"][sid2]["status"], "stopped_unknown")
            self.assertNotEqual(state2["stories"][sid2].get("head_sha"), "None")

    def test_live_ops_reconcile_author_attempt_strict_cases(self) -> None:
        from tools.headless_batch.live_ops import LiveFactoryOps

        ops = object.__new__(LiveFactoryOps)
        receipt_doc: dict[str, Any] = {"exists": False}
        live_pr: dict[str, Any] | None = None
        ops._read_author_receipt = lambda _p: receipt_doc  # type: ignore[method-assign]
        ops.find_open_pr_for_branch = lambda _b: live_pr  # type: ignore[method-assign]

        self.assertEqual(
            ops.reconcile_author_attempt(story_id="s1", branch="b1", receipt_path="/tmp/r.json")["status"],
            "safe_to_retry",
        )
        receipt_doc = {"exists": True, "receipt": {"binding": {"story_id": "s1"}, "status": "reserved", "state": "reserved", "call_id": ""}}
        self.assertEqual(
            ops.reconcile_author_attempt(story_id="s1", branch="b1", receipt_path="/tmp/r.json")["status"],
            "unknown",
        )
        receipt_doc = {"exists": True, "receipt": {"binding": {"story_id": "wrong"}, "status": "returned", "state": "done", "call_id": "c1", "changed_files": ["real.py"]}}
        self.assertEqual(
            ops.reconcile_author_attempt(story_id="s1", branch="b1", receipt_path="/tmp/r.json")["reason"],
            "receipt_binding_story_mismatch",
        )
        receipt_doc = {"exists": True, "receipt": {"binding": {"story_id": "s1"}, "status": "returned", "state": "done", "call_id": "c1", "changed_files": ["real.py"]}}
        live_pr = {"number": 8, "head": {"sha": "oldsha"}}
        self.assertEqual(
            ops.reconcile_author_attempt(story_id="s1", branch="b1", receipt_path="/tmp/r.json", previous_head_sha="oldsha")["status"],
            "unknown",
        )
        from unittest.mock import Mock

        from tools.headless_batch.receipt_reader import read_receipt_file

        live_pr = {"number": 8, "head": {"sha": "newsha"}}
        ops.owner, ops.short = "owner", "example"
        ops.gh_merge = Mock()
        ops.gh_merge.get_commit.return_value = {
            "commit": {"message": "Sov-Story-Id: s1\nSov-Author-Call-Id: c1"}
        }
        ops.gh_merge.list_pr_files.return_value = ["real.py"]
        ops.gh_merge.get_pr.return_value = live_pr
        done = ops.reconcile_author_attempt(story_id="s1", branch="b1", receipt_path="/tmp/r.json", previous_head_sha="oldsha")
        self.assertEqual(done["status"], "completed")
        self.assertEqual(done["result"]["changed_files"], ["real.py"])
        self.assertEqual(done["result"]["commit_sha"], "newsha")

        with tempfile.TemporaryDirectory() as td:
            first = Path(td) / "initial.json"
            first.write_text(json.dumps(receipt_doc["receipt"]))
            second = first.with_name("initial_r2.json")
            second.write_text(json.dumps(dict(receipt_doc["receipt"], call_id="c2", changed_files=["test.py"])))
            ops._read_author_receipt = read_receipt_file
            ops.gh_merge.get_commit.return_value["commit"]["message"] = "Sov-Story-Id: s1\nSov-Author-Call-Id: c2"
            ops.gh_merge.list_pr_files.return_value = ["real.py", "test.py"]
            def recover():
                return ops.reconcile_author_attempt(story_id="s1", branch="b1", receipt_path=str(first))

            result = recover()["result"]
            self.assertEqual(result["call_id"], "c2")
            self.assertEqual(result["changed_files"], ["real.py", "test.py"])
            ops.gh_merge.get_pr.return_value = {"head": {"sha": "moved"}}
            self.assertEqual(recover()["status"], "unknown")
            ops.gh_merge.get_pr.return_value = live_pr
            second.write_text(json.dumps(dict(receipt_doc["receipt"], call_id="c3")))
            self.assertEqual(recover()["status"], "unknown")
            second.write_text(json.dumps(dict(receipt_doc["receipt"], status="reserved")))
            self.assertEqual(recover()["status"], "unknown")

    def test_transient_retry_only_after_safe_reconcile_and_stops_at_bound(self) -> None:
        events: list[dict[str, Any]] = []
        calls = 0

        def _flaky_then_ok(_attempt: int) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise TimeoutError("transient timeout")
            return {"ok": True}

        res = run_reconciled_transient_retry(
            _flaky_then_ok,
            reconcile_fn=lambda: {"status": "safe_to_retry"},
            max_retries=1,
            on_event=events.append,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["attempts"], 2)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event"], "reconciled_transient_retry")

        exhausted_calls = 0

        def _always_timeout(_attempt: int) -> dict[str, Any]:
            nonlocal exhausted_calls
            exhausted_calls += 1
            raise TimeoutError("still down")

        exhausted = run_reconciled_transient_retry(
            _always_timeout,
            reconcile_fn=lambda: {"status": "safe_to_retry"},
            max_retries=1,
        )
        self.assertFalse(exhausted["ok"])
        self.assertEqual(exhausted["attempts"], 2)
        self.assertEqual(exhausted_calls, 2)
        self.assertIn("transient_retry_budget_exhausted", exhausted["error"])

    def test_unknown_reconcile_stops_without_duplicate_call(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ops = _ReconcilingOps()
            sid = "1234567890abcdef1234567890abcdef"
            ops.author_behaviors = [TimeoutError("broker socket reset")]
            ops.reconcile_responses = [{"status": "unknown", "reason": "inflight_reservation"}]
            runner = CanonicalFactoryBatchRunner(
                {
                    "batch_id": "res-unknown-1",
                    "repo": "sovereignworks/sov-canary",
                    "run_dir": td,
                    "max_transient_retries": 2,
                    "emit_inbox_progress": True,
                    "stories": [{"story_id": sid, "slug": "u1", "allowed_files": ["a.py"]}],
                },
                ops=ops,
            )
            state = runner.run()
            self.assertEqual(state["status"], "stopped_on_failure")
            self.assertEqual(state["stories"][sid]["status"], "stopped_unknown")
            self.assertEqual(ops.author_calls, 1)
            snap = json.loads((Path(td) / "progress.json").read_text(encoding="utf-8"))
            self.assertEqual(snap["next_action"], "manual_reconcile_required")
            self.assertIn("reconcile_blocked:inflight_reservation", snap["waiting_reason"])

    def test_transient_timeout_recovers_already_completed_artifact_via_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ops = _ReconcilingOps()
            sid = "abcdef1234567890abcdef1234567890"
            ops.author_behaviors = [TimeoutError("response dropped after commit")]
            ops.reconcile_responses = [{
                "status": "completed",
                "result": {"ok": True, "pr_number": 44, "commit_sha": "h44", "changed_files": ["a.py"]},
            }]
            runner = CanonicalFactoryBatchRunner(
                {
                    "batch_id": "res-reconcile-1",
                    "repo": "sovereignworks/sov-canary",
                    "run_dir": td,
                    "max_transient_retries": 1,
                    "stories": [{"story_id": sid, "slug": "r1", "allowed_files": ["a.py"]}],
                },
                ops=ops,
            )
            state = runner.run()
            self.assertEqual(state["status"], "completed")
            self.assertEqual(ops.author_calls, 1)
            self.assertEqual(ops.review_calls, 1)
            self.assertEqual(ops.ship_calls, 1)

    def test_duplicate_crash_replay_skips_completed_author_and_review(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ops = _ReconcilingOps()
            sid = "99998888777766665555444433332222"
            branch = f"story/{sid[:12]}"
            ops.open_prs[branch] = {"number": 77, "html_url": "https://example.invalid/77", "head": {"sha": "h77"}, "merged": False}
            ops.checks_by_sha["h77"] = [{"name": "sov-qa/review", "status": "completed", "conclusion": "success"}]
            ops.prs_by_num[77] = {"merged": True, "merge_commit_sha": "m77"}
            runner = CanonicalFactoryBatchRunner(
                {
                    "batch_id": "res-replay-1",
                    "repo": "sovereignworks/sov-canary",
                    "run_dir": td,
                    "stories": [{"story_id": sid, "slug": "d1", "allowed_files": ["a.py"]}],
                },
                ops=ops,
            )
            state = runner.run()
            self.assertEqual(state["status"], "completed")
            self.assertEqual(ops.author_calls, 0)
            self.assertEqual(ops.review_calls, 0)
            self.assertEqual(ops.ship_calls, 1)

    def test_progress_snapshot_contains_required_sanitized_fields(self) -> None:
        state = {
            "batch_id": "hq-b1",
            "status": "running",
            "interventions": 0,
            "queue": ["1111222233334444"],
            "stories": {
                "1111222233334444": {
                    "slug": "board_core",
                    "stage": "reviewing",
                    "status": "pending",
                    "author_runs": [{"usage": [{"call_id": "a1", "family": "openai", "input_tokens": 100, "cache_read_tokens": 90, "output_tokens": 10}]}],
                    "review_runs": [{"seats": [{"call_id": "r1", "family": "anthropic", "verdict": "APPROVE"}]}],
                }
            },
        }
        snap = build_progress_snapshot(state, owner="neon", waiting_reason="review_pending", attempt=1, next_action="await_review")
        for key in ("job_id", "owner", "stage", "last_progress_utc", "waiting_reason", "attempt", "per_call_usage", "next_action"):
            self.assertIn(key, snap)
        self.assertEqual(len(snap["per_call_usage"]), 2)
        self.assertEqual(snap["per_call_usage"][0]["outcome"], "unknown")
        usage = state["stories"]["1111222233334444"]["author_runs"][0]["usage"]
        usage[0]["outcome"] = "local_tests_failed"
        usage.append({"call_id": "a2", "outcome": "private test output"})
        event = build_progress_snapshot(state, active_story_id="1111222233334444")
        self.assertEqual(event["per_call_usage"][0]["outcome"], "local_tests_failed")
        self.assertEqual(event["per_call_usage"][1]["outcome"], "unknown")
        self.assertNotIn("private test output", format_progress_event_body(event))
        self.assertEqual(snap["per_call_usage"][1]["input_tokens"], "unknown")
        encoded = format_progress_event_body(snap)
        self.assertEqual(json.loads(encoded)["owner"], "neon")


if __name__ == "__main__":
    unittest.main()
