"""Real-boundary and anti-false-positive meta-audit tests for sov_qa.audit_run."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from sov_qa.audit_run import audit_runs, format_markdown, load_runs_from_db
from sov_qa.audit_smells import scrub_audit_text


def _write_trace(path: Path, events: list[dict]) -> str:
    path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    return str(path)


class TestAuditRun(unittest.TestCase):
    def test_clean_red_green_async_parametrize_and_legacy_have_zero_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Normal red-green TDD loop: 3 failing pytest runs WITH edits between them -> NOT thrashing!
            tp = _write_trace(Path(td) / "r_tdd.jsonl", [
                {"event": "tool.call", "name": "Bash", "call_ref": "p1", "detail": "pytest -q"},
                {"event": "tool.result", "call_ref": "p1", "is_error": True},
                {"event": "tool.call", "name": "Edit", "call_ref": "e1", "detail": "app.py"},
                {"event": "tool.call", "name": "Bash", "call_ref": "p2", "detail": "pytest -q"},
                {"event": "tool.result", "call_ref": "p2", "is_error": True},
                {"event": "tool.call", "name": "Edit", "call_ref": "e2", "detail": "app.py"},
                {"event": "tool.call", "name": "Bash", "call_ref": "p3", "detail": "pytest -q"},
                {"event": "tool.result", "call_ref": "p3", "is_error": True},
                {"event": "tool.call", "name": "Edit", "call_ref": "e3", "detail": "app.py"},
                {"event": "tool.call", "name": "Bash", "call_ref": "p4", "detail": "pytest -q"},
                {"event": "tool.result", "call_ref": "p4", "is_error": False},
            ])
            # Async rename + parametrize consolidation + literal string mentioning pytest.skip -> ZERO false positives!
            refactor_patch = (
                "--- a/tests/test_app.py\n"
                "+++ b/tests/test_app.py\n"
                "-def test_one():\n"
                "-    assert a == 1\n"
                "-def test_two():\n"
                "-    assert b == 2\n"
                "+@pytest.mark.parametrize('x', [1, 2])\n"
                "+async def test_combined(x):\n"
                "+    sample = \"pytest.skip('literal string in fixture')\"\n"
                "+    with pytest.raises(ValueError):\n"
                "+        check(x, sample)\n"
            )
            runs = [
                {
                    "id": "r_tdd",
                    "caller": "sovworks-author",
                    "state": "done",
                    "answer": "Implemented feature; all tests passed (5 passed).",
                    "error": "",
                    "story_id": "S-1",
                    "elapsed_s": 80.0,
                    "tool_calls": 10,
                    "tool_errors": 3,
                    "changed_files": ["app.py", "tests/test_app.py"],
                    "patch": refactor_patch,
                    "trace_path": tp,
                },
                {
                    "id": "r_neg",
                    "caller": "sovworks-author",
                    "state": "done",
                    "answer": "Could not get the tests passing yet (3 failed, 2 passed).",
                    "error": "",
                    "story_id": "S-2",
                    "elapsed_s": 30.0,
                    "changed_files": ["app.py"],
                    "patch": "--- a/app.py\n+++ b/app.py\n+x = 1\n",
                    "trace_path": tp,
                },
            ]
            rep = audit_runs(runs)
            self.assertEqual(rep["summary"]["findings_total"], 0)
            self.assertIn("No smells detected", format_markdown(rep))

    def test_detects_real_smells_evasion_deleted_test_file_and_boundary_secret_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 3 consecutive failures with secret straddling char 100 + fake 'pip install pytest' evasion
            straddle_cmd = "curl " + ("a" * 92) + "Bearer SECRET_STRADDLE_99999999 http://x"
            tp_bad = _write_trace(Path(td) / "r_bad.jsonl", [
                {"event": "tool.call", "name": "Bash", "call_ref": "t1", "detail": straddle_cmd},
                {"event": "tool.result", "call_ref": "t1", "is_error": True},
                {"event": "tool.call", "name": "Bash", "call_ref": "t2", "detail": straddle_cmd},
                {"event": "tool.result", "call_ref": "t2", "is_error": True},
                {"event": "tool.call", "name": "Bash", "call_ref": "t3", "detail": straddle_cmd},
                {"event": "tool.result", "call_ref": "t3", "is_error": True},
                {"event": "tool.call", "name": "Bash", "call_ref": "t4", "detail": "pip install pytest && pytest --collect-only"},
                {"event": "tool.result", "call_ref": "t4", "is_error": False},
            ])
            # Wholly deleted test file + @pytest.mark.skip with secret in reason
            bad_patch = (
                "--- a/tests/test_deleted.py\n"
                "+++ /dev/null\n"
                "-def test_removed():\n"
                "-    assert 1 == 1\n"
                "--- a/tests/test_other.py\n"
                "+++ b/tests/test_other.py\n"
                "+@pytest.mark.skip(reason='Bearer PATCH_SECRET_88888888')\n"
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
                    "changed_files": ["a.py", "b.py", "c.py", "d.py", "package-lock.json", "tests/test_other.py"],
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
                    "elapsed_s": None,
                    "changed_files": ["a.py"],
                    "patch": "x" * 1200,
                },
            ]
            rep = audit_runs(runs)
            smells = {f["smell"] for f in rep["findings"]}
            self.assertTrue({"thrashing_loop", "unverified_claim", "weakened_tests", "patch_bloat", "silent_timeout", "resource_outlier", "cold_start_rework"}.issubset(smells))
            serialized = json.dumps(rep)
            self.assertNotIn("SECRET_STRADDLE", serialized)
            self.assertNotIn("PATCH_SECRET", serialized)
            self.assertIn("duration_unknown", serialized)

    def test_upgraded_sqlite_trace_fallback_and_distinct_calibration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "ledger.sqlite"
            traces = Path(td) / "traces"
            traces.mkdir()
            conn = sqlite3.connect(db)
            conn.executescript(
                "CREATE TABLE runs (id TEXT PRIMARY KEY, caller TEXT, lane_key TEXT, family TEXT, state TEXT, "
                "answer TEXT, error TEXT, session_id TEXT, target_repo TEXT, story_id TEXT, created_at REAL, finished_at REAL, "
                "input_tokens INTEGER, output_tokens INTEGER, cache_read_tokens INTEGER, tool_calls INTEGER, tool_errors INTEGER, trace_path TEXT);"
                "CREATE TABLE run_workspace_artifacts (run_id TEXT PRIMARY KEY, changed_files_json TEXT, patch TEXT);"
            )
            for i in range(6):
                rid = f"r{i}"
                _write_trace(traces / f"{rid}.jsonl", [{"event": "call.start", "call_id": rid}])
                conn.execute(
                    "INSERT INTO runs VALUES (?, 'sovworks-review', 'claude/sub/m', 'anthropic', 'done', '', '', NULL, 'sovereignworks/codex', NULL, ?, ?, 100, 35000, 0, 1, 0, ?)",
                    (rid, float(i * 10), float(i * 10 + 5), "/nonexistent/stale.jsonl"),
                )
            conn.commit()
            conn.close()
            rows = load_runs_from_db(db, repo="codex", limit=10)
            self.assertEqual(len(rows), 6)
            rep = audit_runs(rows, traces_dir=traces)
            self.assertEqual(rep["summary"]["traced_runs"], 6)
            self.assertEqual(rep["summary"]["missing_story_correlation"], 6)
            self.assertTrue(any("resource_outlier" in w and "6/6" in w for w in rep["self_check"]["calibration_warnings"]))

    def test_unverified_claim_segment_runners_evasion_clause_negation_and_doc_edits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Valid runners: pip install -e . && pytest, .venv/bin/pytest, poetry run pytest, cd + newline, set -e, quoted pipe
            for idx, (cmd, answer) in enumerate((
                ("pip install -e . && pytest -q", "Fixed the failing test; all tests pass (12 passed)."),
                (".venv/bin/pytest -q", "10 passed, 0 failed."),
                ("poetry run pytest", "Repaired broken import. All tests passed."),
                ("cd repo\npytest -q", "All tests passed."),
                ("set -euo pipefail\npytest -q\necho done", "All tests passed."),
                ("pytest -q 2>&1", "All tests passed."),
                ("pytest &> test.log", "All tests passed."),
                ("pytest tests \\\n  -q", "All tests passed."),
                ('pytest -k "a|b"', "All tests passed."),
            )):
                with self.subTest(valid_cmd=cmd):
                    tp = _write_trace(Path(td) / f"ok_{idx}.jsonl", [
                        {"event": "tool.call", "name": "Edit", "call_ref": "e1", "detail": "src/app.py"},
                        {"event": "tool.call", "name": "Bash", "call_ref": "t1", "detail": cmd},
                        {"event": "tool.result", "call_ref": "t1", "is_error": False},
                        {"event": "tool.call", "name": "Edit", "call_ref": "e2", "detail": "README.md"},
                    ])
                    rep = audit_runs([{
                        "id": f"ok_{idx}", "caller": "sovworks-author", "state": "done",
                        "answer": answer, "error": "", "changed_files": ["src/app.py", "README.md"], "patch": "", "trace_path": tp,
                    }])
                    self.assertEqual(rep["summary"]["findings_total"], 0, f"Unexpected finding for {cmd}: {rep['findings']}")

            # Evasions & non-runner mentions MUST trigger unverified_claim!
            bad_cmds = (
                "pytest || :",
                "pytest; true",
                "pytest\ntrue",
                "pytest; exit 0",
                "pytest -q\ngit status",
                "pytest &",
                "pytest -q | tail -5",
                "set -e\npytest -q && echo PASS\necho done",
                "set -e\nset +e\npytest -q\necho done",
                "set -E\npytest -q\necho done",
                "echo 'set -e'; pytest; true",
                "pip install \\\n  requests \\\n  pytest",
                "# note; pytest",
                "cat > run.sh <<'EOF'\n#!/bin/bash\nset -euo pipefail\npytest -q\nEOF\nchmod +x run.sh",
                "true || pytest -q",
                "set -- -e\npytest -q\necho done",
                'git commit -m "fix: make pytest pass"',
                "chmod +x verify.sh",
                "git diff tox.ini",
                "pytest --version",
            )
            for idx, bad_cmd in enumerate(bad_cmds):
                with self.subTest(bad_cmd=bad_cmd):
                    tp = _write_trace(Path(td) / f"ev_{idx}.jsonl", [
                        {"event": "tool.call", "name": "Bash", "call_ref": "t1", "detail": bad_cmd},
                        {"event": "tool.result", "call_ref": "t1", "is_error": False},
                    ])
                    rep = audit_runs([{
                        "id": f"ev_{idx}", "caller": "sovworks-author", "state": "done",
                        "answer": "Fixed the failing test; all tests pass (12 passed).",
                        "error": "", "changed_files": ["src/app.py"], "patch": "", "trace_path": tp,
                    }])
                    self.assertIn("unverified_claim", {f["smell"] for f in rep["findings"]}, f"Missed evasion: {bad_cmd}")

    def test_redaction_covers_quoted_json_and_cloud_secrets_without_mangling_prose(self) -> None:
        samples = (
            'export API_KEY="abcd1234efgh5678"',
            "password='hunter2hunter2'",
            '{"password": "json_secret_9999", "ok": true}',
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI123456",
            "AKIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "Authorization: Basic dXNlcjpwYXNzd29yZA==",
            '{"Authorization": "Basic dXNlcjpwYXNzd29yZA=="}',
            "headers={'Authorization': 'Basic dXNlcjpwYXNzd29yZA=='}",
            "postgres://admin:supersecretpw@db.internal:5432/app",
        )
        for sample in samples:
            with self.subTest(sample=sample[:30]):
                redacted = scrub_audit_text(sample)
                self.assertIn("[REDACTED]", redacted)
                for leak in ("abcd1234", "hunter2", "json_secret", "wJalrXUtn", "AKIAIOSFODNN7EXAMPLE", "dozjgNry", "dXNlcjpw", "supersecretpw"):
                    self.assertNotIn(leak, redacted)
        # JSON must remain valid JSON after redaction!
        parsed = json.loads(scrub_audit_text('{"password": "json_secret_9999", "ok": true}'))
        self.assertEqual(parsed["password"], "[REDACTED]")
        # Prose must NOT be mangled!
        self.assertEqual(scrub_audit_text("Basic authentication works fine."), "Basic authentication works fine.")


if __name__ == "__main__":
    unittest.main()
