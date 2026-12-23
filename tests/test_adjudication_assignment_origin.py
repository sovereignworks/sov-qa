"""Isolated tests for adjudication.main() service-owned assignment provenance wiring (#51 dry transport)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from sov_qa import adjudication
from sov_qa.adjudication import _finding_fingerprint


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Neon", "GIT_AUTHOR_EMAIL": "neon@sovereignworks.local",
        "GIT_COMMITTER_NAME": "Neon", "GIT_COMMITTER_EMAIL": "neon@sovereignworks.local",
    }
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()


def _make_wf51_mirror(root: Path) -> dict[str, str]:
    work = root / "work"
    mirror = root / "sov-workflow.git"
    work.mkdir(parents=True)
    _git(work, "init", "-b", "main")
    (work / "shared_jobs").mkdir()
    (work / "shared_jobs" / "event_queue.py").write_text("x = 1\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "base")
    base_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-b", "feat/job2")
    for idx, msg in ((2, "r1"), (3, "r2"), (4, "r2-fix")):
        (work / "shared_jobs" / "event_queue.py").write_text(f"x = {idx}\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", msg)
    r1_sha = _git(work, "rev-parse", "HEAD~2")
    r2_sha = _git(work, "rev-parse", "HEAD~1")
    head_sha = _git(work, "rev-parse", "HEAD")
    tree_sha = _git(work, "rev-parse", f"{head_sha}^{{tree}}")
    _git(work, "clone", "--bare", str(work), str(mirror))
    return {"base_sha": base_sha, "r1_sha": r1_sha, "r2_sha": r2_sha, "head_sha": head_sha, "tree_sha": tree_sha}


def _serve_dry_apis(shas: dict[str, str], receipt_row: dict[str, Any], pr_user: str = "sovworks-builder[bot]", base_ref: str = "main"):
    writes: list[str] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, payload: Any) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path.endswith("/pulls/51"):
                self._send(200, {
                    "number": 51, "state": "open", "merged": False, "labels": [],
                    "user": {"login": pr_user},
                    "head": {"sha": shas["head_sha"]},
                    "base": {"sha": shas["base_sha"], "ref": base_ref},
                })
                return
            if path.endswith("/pulls/51/files"):
                self._send(200, [{"filename": "shared_jobs/event_queue.py"}])
                return
            if "/check-runs" in path:
                self._send(200, {"check_runs": []})
                return
            if path.endswith("/pulls/51/reviews"):
                self._send(200, [])
                return
            self._send(404, {"message": self.path})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            if self.path == "/v1/rpc":
                req_obj = json.loads(raw)
                if req_obj.get("op") == "list_handoffs":
                    self._send(200, {"ok": True, "result": [receipt_row]})
                    return
            writes.append(f"POST {self.path} {raw[:120]}")
            self._send(500, {"error": "unexpected_write_in_dry_run"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, writes


class TestAdjudicationAssignmentOrigin(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.mirror_root = self.td / "mirrors"
        self.mirror_root.mkdir()
        self.shas = _make_wf51_mirror(self.mirror_root)
        self.findings = ["f1", "f2", "f3", "f4"]
        self.fps = [_finding_fingerprint(f) for f in self.findings]
        self.task_key = "sovereignworks/sov-workflow#51"
        self.gh_tok = self.td / "gh.tok"
        self.ag_tok = self.td / "ag.tok"
        self.gh_tok.write_text("dummy-gh-token\n", encoding="utf-8")
        self.ag_tok.write_text("dummy-ag-token\n", encoding="utf-8")
        os.chmod(self.gh_tok, 0o600)
        os.chmod(self.ag_tok, 0o600)
        self.enrolled = self.td / "enrolled.json"
        self.enrolled.write_text(json.dumps({"owner": "sovereignworks", "external_product_repos": ["sov-workflow"]}), encoding="utf-8")
        self.ledger = self.td / "ledger.json"
        self._write_ledger({})
        ev = {"passed": 12, "failed": 0, "command": "check_expired_writer.py", "head_sha": self.shas["head_sha"], "evidence_sha256": "a" * 64}
        receipt = {
            "schema": "sov-qa.adjudication/1", "verdict": "APPROVE", "repo": "sovereignworks/sov-workflow",
            "pr_number": 51, "task_key": self.task_key, "head_sha": self.shas["head_sha"],
            "tree_sha": self.shas["tree_sha"], "base_sha": self.shas["base_sha"],
            "parent_sha": self.shas["r2_sha"], "expected_prior_round_sha": self.shas["r2_sha"],
            "no_new_findings": True, "resolved_fingerprints": self.fps, "test_evidence": ev,
        }
        self.receipt_row = {
            "id": "c084a1b9c4da47ce9ab7b1e633583149", "sender_id": "sovworks_architect",
            "recipient": "sovworks-review", "ref_id": "adjudication:sovereignworks/sov-workflow#51",
            "body": json.dumps(receipt, separators=(",", ":")),
        }
        self.disp = self.td / "disp.json"
        self.disp.write_text(json.dumps({
            "schema_version": 1, "verdict": "APPROVE", "handoff_id": "c084a1b9c4da47ce9ab7b1e633583149",
            "adjudicator": "sovworks_architect", "repo": "sovereignworks/sov-workflow", "pr_number": 51,
            "task_key": self.task_key, "head_sha": self.shas["head_sha"], "tree_sha": self.shas["tree_sha"],
            "base_sha": self.shas["base_sha"], "parent_sha": self.shas["r2_sha"],
            "expected_prior_round_sha": self.shas["r2_sha"], "no_new_findings": True,
            "resolved_findings": self.fps, "test_evidence": ev, "ci_required_checks": [],
        }), encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def _write_ledger(self, extra: dict[str, Any]) -> None:
        entry = {
            "task_key": self.task_key, "pr_key": self.task_key, "status": "awaiting_architect_decision",
            "author_family": "google", "attempts": 2, "rounds_completed": 2, "max_rounds": 2,
            "base_sha": self.shas["base_sha"], "last_reviewed_sha": self.shas["r2_sha"],
            "policy_paths": ["shared_jobs/event_queue.py"],
            "dissent_history": [
                {"round": 1, "head_sha": self.shas["r1_sha"], "approved": False, "findings": ["r1"]},
                {"round": 2, "head_sha": self.shas["r2_sha"], "approved": False, "findings": self.findings},
            ],
            "architect_decision": {"reason": "round_2_needs_more_work", "prior_sha": self.shas["r2_sha"], "stop_automatic_calls": True},
            "alias_keys": [self.task_key],
            **extra,
        }
        self.ledger.write_text(json.dumps({self.task_key: entry}), encoding="utf-8")

    def _run_main(self, assignments_path: Path, port: int, extra_args: list[str] | None = None) -> tuple[int, str]:
        argv = [
            "--repo", "sovereignworks/sov-workflow", "--pr", "51",
            "--disposition-file", str(self.disp),
            "--github-token-file", str(self.gh_tok), "--github-api", f"http://127.0.0.1:{port}",
            "--agile-url", f"http://127.0.0.1:{port}", "--agile-token-file", str(self.ag_tok),
            "--enrolled-repos", str(self.enrolled), "--assignments-file", str(assignments_path),
            "--ledger-file", str(self.ledger), "--mirror-root", str(self.mirror_root),
            "--task-key", self.task_key, "--dry-run", *(extra_args or []),
        ]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = adjudication.main(argv)
        return rc, buf.getvalue().strip()

    def _write_assignments(self, items: list[dict[str, Any]], name: str = "assignments.json") -> Path:
        p = self.td / name
        p.write_text(json.dumps({"assignments": items}), encoding="utf-8")
        return p

    def _good_item(self, **over: Any) -> dict[str, Any]:
        return {
            "repo": "sovereignworks/sov-workflow", "pr_number": 51,
            "required_ci_checks": ["test"], "base_ref": "main",
            "author_family": "google", "engineering_owner": "neon",
            "origin_author": "neon", "task_key": self.task_key,
            "expected_head_sha": self.shas["head_sha"], "enabled": True,
            **over,
        }

    def test_valid_dry_run_and_no_caller_principal_flag(self) -> None:
        srv, _, writes = _serve_dry_apis(self.shas, self.receipt_row)
        try:
            port = srv.server_address[1]
            asgn = self._write_assignments([self._good_item()])
            rc, out = self._run_main(asgn, port)
            self.assertEqual((rc, out, writes), (0, "adjudication_approved", []))
            self.assertEqual(json.loads(self.ledger.read_text(encoding="utf-8"))[self.task_key]["status"], "awaiting_architect_decision")
            # Caller-supplied principal flag must NOT exist.
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                self._run_main(asgn, port, ["--trusted-origin-author", "neon"])
            self.assertEqual(ctx.exception.code, 2)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_missing_conflicting_and_stale_provenance_fail_closed(self) -> None:
        srv, _, writes = _serve_dry_apis(self.shas, self.receipt_row)
        try:
            port = srv.server_address[1]
            cases = (
                ("missing_file", self.td / "absent.json", "assignment_file_unavailable"),
                ("missing_target", self._write_assignments([], "missing.json"), "assignment_missing_or_disabled"),
                ("disabled_target", self._write_assignments([self._good_item(enabled=False)], "disabled.json"), "assignment_missing_or_disabled"),
                ("missing_origin_no_owner_default", self._write_assignments([self._good_item(origin_author="")], "noorigin.json"), "assignment_origin_missing"),
                ("bot_origin_rejected", self._write_assignments([self._good_item(origin_author="sovworks-builder[bot]")], "bot.json"), "assignment_origin_invalid"),
                ("conflicting_task_key", self._write_assignments([self._good_item(task_key="sovereignworks/sov-workflow#99")], "badtk.json"), "assignment_task_key_conflict"),
                ("conflicting_base_ref", self._write_assignments([self._good_item(base_ref="release")], "badbase.json"), "assignment_base_ref_conflict"),
                ("stale_head_sha", self._write_assignments([self._good_item(expected_head_sha=self.shas["r2_sha"])], "stale.json"), "assignment_head_sha_stale"),
                ("missing_head_sha_pin", self._write_assignments([{k: v for k, v in self._good_item().items() if k != "expected_head_sha"}], "nopin.json"), "assignment_head_sha_missing"),
                ("conflicting_head_sha_fields", self._write_assignments([self._good_item(head_sha=self.shas["r2_sha"])], "conflictpin.json"), "assignment_head_sha_conflict"),
                ("disabled_plus_enabled_stale", self._write_assignments([self._good_item(enabled=False), self._good_item(expected_head_sha=self.shas["r2_sha"], enabled=True)], "dupdis.json"), "assignment_duplicate_entry"),
                ("enabled_other_plus_enabled_stale_neon", self._write_assignments([self._good_item(origin_author="other"), self._good_item(origin_author="neon", expected_head_sha=self.shas["r2_sha"])], "dupother.json"), "assignment_duplicate_entry"),
                ("duplicate_entries", self._write_assignments([self._good_item(origin_author="other"), self._good_item(origin_author="neon")], "dup.json"), "assignment_duplicate_entry"),
            )
            for name, asgn_path, expected in cases:
                with self.subTest(case=name):
                    rc, out = self._run_main(asgn_path, port)
                    self.assertEqual(rc, 1, out)
                    self.assertIn(expected, out)
            # Ledger author conflict fails closed inside adjudicate_pr_round_cap.
            self._write_ledger({"author_login": "other_engineer"})
            rc_led, out_led = self._run_main(self._write_assignments([self._good_item()]), port)
            self.assertEqual((rc_led, out_led), (1, "adjudication_rejected"))
            self.assertEqual(writes, [])
        finally:
            srv.shutdown()
            srv.server_close()

        # Non-bot PR user conflicting with assignment origin fails closed.
        self._write_ledger({})
        srv2, _, writes2 = _serve_dry_apis(self.shas, self.receipt_row, pr_user="markcromwell")
        try:
            rc_pr, out_pr = self._run_main(self._write_assignments([self._good_item()]), srv2.server_address[1])
            self.assertEqual((rc_pr, out_pr, writes2), (1, "adjudication_rejected", []))
        finally:
            srv2.shutdown()
            srv2.server_close()


if __name__ == "__main__":
    unittest.main()
