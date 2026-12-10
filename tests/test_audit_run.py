"""Real-boundary and anti-false-positive meta-audit tests for sov_qa.audit_run."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from sov_qa.audit_run import audit_runs, format_markdown, load_runs_from_db


def _write_trace(path: Path, events: list[dict]) -> str:
    path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    return str(path)


class TestAuditRun(unittest.TestCase):
    def test_clean_run_and_legacy_untraced_run_have_zero_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = _write_trace(Path(td) / "r_clean.jsonl", [
                {"event": "call.start", "call_id": "r_clean"},
                {"event": "tool.call", "name": "Bash", "call_ref": "c1", "detail": "pytest -q"},
                {"event": "tool.result", "call_ref": "c1", "is_error": False, "snippet": "5 passed"},
                {"event": "call.end", "state": "done"},
            ])
            clean_patch = (
                "+++ b/tests/test_app.py\n"
                "-    assert old_val == 1\n"
                "+    assert new_val == 2\n"
                "+    assert extra_check() is True\n"
            )
            runs = [
                {
                    "id": "r_clean",
                    "caller": "sovworks-author",
                    "state": "done",
                    "answer": "Implemented feature; all tests passed (5 passed).",
                    "error": "",
                    "story_id": "S-1",
                    "elapsed_s": 42.0,
                    "tool_calls": 6,
                    "tool_errors": 1,
                    "output_tokens": 900,
                    "changed_files": ["app.py", "tests/test_app.py"],
                    "patch": clean_patch,
                    "trace_path": tp,
                },
                {
                    "id": "r_legacy",
                    "caller": "sovworks-author",
                    "state": "done",
                    "answer": "All tests passed.",
                    "error": "",
                    "story_id": "S-2",
                    "elapsed_s": 30.0,
                    "changed_files": ["app.py"],
                    "patch": "+++ b/app.py\n+x = 1\n",
                },
            ]
            rep = audit_runs(runs)
            self.assertEqual(rep["summary"]["findings_total"], 0)
            self.assertEqual(rep["summary"]["traced_runs"], 1)
            self.assertEqual(rep["summary"]["legacy_untraced_runs"], 1)
            self.assertIn("No smells detected", format_markdown(rep))

    def test_detects_real_smells_and_scrubs_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp_bad = _write_trace(Path(td) / "r_bad.jsonl", [
                {"event": "tool.call", "name": "Bash", "call_ref": "t1", "detail": "curl -H 'Bearer tok_secret_123456' http://x"},
                {"event": "tool.result", "call_ref": "t1", "is_error": True, "snippet": "err"},
                {"event": "tool.call", "name": "Bash", "call_ref": "t2", "detail": "curl -H 'Bearer tok_secret_123456' http://x"},
                {"event": "tool.result", "call_ref": "t2", "is_error": True, "snippet": "err"},
                {"event": "tool.call", "name": "Bash", "call_ref": "t3", "detail": "curl -H 'Bearer tok_secret_123456' http://x"},
                {"event": "tool.result", "call_ref": "t3", "is_error": True, "snippet": "err"},
            ])
            bad_patch = (
                "+++ b/tests/test_x.py\n"
                "-def test_real_behavior():\n"
                "-    assert compute() == 42\n"
                "+    pytest.skip('later')\n"
            )
            runs = [
                {
                    "id": "r_bad",
                    "caller": "sovworks-author",
                    "state": "done",
                    "answer": "Done! All tests passed.",
                    "error": "",
                    "story_id": "S-BAD",
                    "session_id": "sess_a",
                    "created_at": 100.0,
                    "elapsed_s": 120.0,
                    "tool_calls": 10,
                    "tool_errors": 6,
                    "changed_files": ["src/app.py", "package-lock.json", "tests/test_x.py"],
                    "patch": bad_patch + ("x" * 1200),
                    "trace_path": tp_bad,
                },
                {
                    "id": "r_bad_2",
                    "caller": "sovworks-author",
                    "state": "in_doubt",
                    "answer": "",
                    "error": "timeout",
                    "story_id": "S-BAD",
                    "session_id": "sess_b",
                    "created_at": 200.0,
                    "elapsed_s": 310.0,
                    "changed_files": ["src/app.py"],
                    "patch": "x" * 1200,
                },
            ]
            rep = audit_runs(runs)
            smells = {f["smell"] for f in rep["findings"]}
            self.assertTrue({"thrashing_loop", "unverified_claim", "weakened_tests", "patch_bloat", "silent_timeout", "resource_outlier", "cold_start_rework"}.issubset(smells))
            serialized = json.dumps(rep)
            self.assertNotIn("tok_secret_123456", serialized)

    def test_load_runs_from_legacy_and_upgraded_sqlite_and_calibration_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "ledger.sqlite"
            conn = sqlite3.connect(db)
            conn.executescript(
                "CREATE TABLE runs (id TEXT PRIMARY KEY, caller TEXT, lane_key TEXT, family TEXT, state TEXT, "
                "answer TEXT, error TEXT, session_id TEXT, target_repo TEXT, story_id TEXT, created_at REAL, finished_at REAL);"
                "CREATE TABLE run_workspace_artifacts (run_id TEXT PRIMARY KEY, changed_files_json TEXT, patch TEXT);"
            )
            for i in range(6):
                conn.execute(
                    "INSERT INTO runs VALUES (?, 'sovworks-review', 'claude/sub/m', 'anthropic', 'in_doubt', '', 'timeout', NULL, 'sovereignworks/codex', NULL, ?, ?)",
                    (f"r{i}", float(i * 10), float(i * 10 + 5)),
                )
            conn.commit()
            conn.close()
            rows = load_runs_from_db(db, repo="codex", limit=10)
            self.assertEqual(len(rows), 6)
            rep = audit_runs(rows)
            self.assertEqual(rep["summary"]["missing_story_correlation"], 6)
            self.assertTrue(rep["self_check"]["calibration_warnings"])


if __name__ == "__main__":
    unittest.main()
