"""Offline regressions for cat-file-first mirror sync, bounded TimeoutExpired, and allowed-files ceiling."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from typing import Any

from tools.headless_batch.live_ops import LiveFactoryOps
from tools.headless_batch.receipts import check_allowed_story_files
from tools.headless_batch.runner import CanonicalFactoryBatchRunner


class _ProcResult:
    def __init__(self, returncode: int) -> None:
        self.returncode = returncode


class _FakeClock:
    def __init__(self) -> None:
        self.t = 0.0

    def now(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


class TestMirrorSyncAndScopeCeiling(unittest.TestCase):
    def _make_ops(self) -> LiveFactoryOps:
        ops = object.__new__(LiveFactoryOps)
        ops.mirror_dir = "/tmp/fake-mirror.git"
        return ops

    def test_present_commit_needs_no_sync(self) -> None:
        ops = self._make_ops()
        cmds: list[list[str]] = []

        def _run(cmd: list[str], **kw: Any) -> _ProcResult:
            cmds.append(cmd)
            return _ProcResult(0)

        self.assertTrue(ops.sync_mirror_for_sha("abc123", run_fn=_run, sleep_fn=lambda _s: None))
        self.assertEqual(len(cmds), 1)
        self.assertIn("cat-file", cmds[0])

    def test_timed_out_sync_rechecks_and_succeeds_when_commit_arrives(self) -> None:
        ops = self._make_ops()
        clock = _FakeClock()
        calls: list[str] = []
        cat_attempts = 0

        def _run(cmd: list[str], **kw: Any) -> _ProcResult:
            nonlocal cat_attempts
            if "cat-file" in cmd:
                cat_attempts += 1
                calls.append(f"cat:{cat_attempts}")
                return _ProcResult(0 if cat_attempts >= 2 else 1)
            calls.append("sync")
            clock.t += 90.0
            raise subprocess.TimeoutExpired(cmd, 90.0)

        ok = ops.sync_mirror_for_sha("def456", timeout_s=180.0, run_fn=_run, sleep_fn=clock.sleep, clock_fn=clock.now)
        self.assertTrue(ok)
        self.assertEqual(calls, ["cat:1", "sync", "cat:2"])

    def test_missing_commit_stops_within_total_deadline(self) -> None:
        ops = self._make_ops()
        clock = _FakeClock()
        sync_calls = 0

        def _run(cmd: list[str], **kw: Any) -> _ProcResult:
            nonlocal sync_calls
            if "cat-file" in cmd:
                return _ProcResult(1)
            sync_calls += 1
            clock.t += 60.0
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 90.0))

        ok = ops.sync_mirror_for_sha("missing", timeout_s=120.0, run_fn=_run, sleep_fn=clock.sleep, clock_fn=clock.now)
        self.assertFalse(ok)
        self.assertLessEqual(sync_calls, 2)
        self.assertLessEqual(clock.t, 125.0)

    def test_mirror_timeout_causes_zero_duplicate_author_inference(self) -> None:
        class _MirrorTimeoutOps:
            mirror_dir = "/tmp/fake.git"
            author_calls = 0

            def get_story(self, sid: str) -> dict[str, Any]:
                return {"id": sid, "title": "t", "status": "ready"}

            def transition_story(self, *a: Any, **kw: Any) -> dict[str, Any]:
                return {}

            def get_main_sha(self, base_branch: str = "main") -> str:
                return "sha1"

            def sync_mirror_for_sha(self, sha: str, *, timeout_s: float = 180.0) -> bool:
                return False

            def find_open_pr_for_branch(self, branch: str) -> dict[str, Any] | None:
                return None

            def run_author(self, **kw: Any) -> dict[str, Any]:
                self.author_calls += 1
                return {"ok": True}

        ops = _MirrorTimeoutOps()
        with tempfile.TemporaryDirectory() as td:
            runner = CanonicalFactoryBatchRunner(
                {
                    "batch_id": "m-timeout",
                    "repo": "sovereignworks/sov-canary",
                    "run_dir": td,
                    "stories": [{"story_id": "1234567890abcdef", "slug": "s1", "allowed_files": ["a.py"]}],
                },
                ops=ops,
            )
            state = runner.run()
            self.assertEqual(state["status"], "stopped_on_failure")
            self.assertEqual(ops.author_calls, 0)

    def test_allowed_files_is_ceiling_required_is_subset_and_extra_always_fails(self) -> None:
        allowed = ["hq_attention/__init__.py", "hq_attention/project.py", "hq_attention/render.py", "hq_attention/demo.py"]
        changed = ["hq_attention/project.py", "hq_attention/render.py", "hq_attention/demo.py"]
        self.assertEqual(check_allowed_story_files(changed, allowed), (True, []))
        ok_req, issues_req = check_allowed_story_files(changed, allowed, required_files=["hq_attention/demo.py"])
        self.assertTrue(ok_req)
        self.assertEqual(issues_req, [])
        ok_miss, issues_miss = check_allowed_story_files(changed, allowed, required_files=["hq_attention/__init__.py"])
        self.assertFalse(ok_miss)
        self.assertEqual(issues_miss, ["missing_required_files:hq_attention/__init__.py"])
        ok_extra, issues_extra = check_allowed_story_files([*changed, "unexpected.py"], allowed)
        self.assertFalse(ok_extra)
        self.assertEqual(issues_extra, ["out_of_scope_files:unexpected.py"])


if __name__ == "__main__":
    unittest.main()
