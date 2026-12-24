"""Unit tests for audited routine PR assignment writer deriving origin_author from Agile evidence."""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from sov_qa import assign_pr
from sov_qa.assign_pr import verify_origin_handoff_evidence

HEAD_SHA = "2e867d92d3df58f01ca2161a5079c2ec39ebb8e8"
OTHER_SHA = "9" * 40


def _serve_agile(rows: list[dict[str, Any]]):
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(length)
            data = json.dumps({"ok": True, "result": rows}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class TestAssignPr(unittest.TestCase):
    def test_direct_and_intake_predates_pr_verified_evidence(self) -> None:
        direct_row = {
            "id": "a1", "sender_id": "sovworks_architect", "recipient": "neon",
            "created_at": "2026-12-23T19:00:00Z",
            "topic": "Assign sovereignworks/sov-workflow#51",
            "body": f"Finish sovereignworks/sov-workflow#51 at {HEAD_SHA}.",
        }
        ev, err = verify_origin_handoff_evidence(
            [direct_row], repo_slug="sovereignworks/sov-workflow", pr_number=51,
            expected_head_sha=HEAD_SHA, origin_handoff_id="a1",
        )
        self.assertIsNone(err)
        assert ev is not None
        self.assertEqual((ev["origin_author"], ev["origin_handoff_id"], ev["origin_build_receipt_id"], ev["expected_head_sha"]), ("neon", "a1", "", HEAD_SHA))

        # Ordinary case: intake handoff predates PR creation, linked to build receipt from assigned principal.
        intake = {
            "id": "in1", "sender_id": "sovworks_architect", "recipient": "neon",
            "created_at": "2026-12-21T15:00:00Z", "topic": "JOB2 intake", "body": "Build JOB2 queue.",
        }
        build = {
            "id": "br1", "sender_id": "neon", "recipient": "sovworks_architect",
            "created_at": "2026-12-21T17:41:23Z", "topic": "JOB2 PR #51 open",
            "body": f"Opened sovereignworks/sov-workflow#51 head {HEAD_SHA}.",
        }
        ev2, err2 = verify_origin_handoff_evidence(
            [intake, build], repo_slug="sovereignworks/sov-workflow", pr_number=51,
            expected_head_sha=HEAD_SHA, origin_handoff_id="in1", build_receipt_handoff_id="br1",
        )
        self.assertIsNone(err2)
        assert ev2 is not None
        self.assertEqual((ev2["origin_author"], ev2["origin_handoff_id"], ev2["origin_build_receipt_id"]), ("neon", "in1", "br1"))

    def test_fail_closed_untrusted_bot_mismatch_and_pre_intake_receipt(self) -> None:
        cases = (
            ("missing", [], "a1", "", "origin_handoff_not_found"),
            ("untrusted_sender", [{"id": "a1", "sender_id": "neon", "recipient": "neon", "created_at": "2026-12-23T19:00:00Z", "body": f"sovereignworks/sov-workflow#51 {HEAD_SHA}"}], "a1", "", "origin_handoff_untrusted_sender"),
            ("bot_recipient", [{"id": "a1", "sender_id": "sovworks_architect", "recipient": "sovworks-builder[bot]", "created_at": "2026-12-23T19:00:00Z", "body": f"sovereignworks/sov-workflow#51 {HEAD_SHA}"}], "a1", "", "origin_principal_invalid"),
            ("empty_recipient", [{"id": "a1", "sender_id": "sovworks_architect", "recipient": "", "created_at": "2026-12-23T19:00:00Z", "body": f"sovereignworks/sov-workflow#51 {HEAD_SHA}"}], "a1", "", "origin_principal_invalid"),
            ("historical_pr_mismatch", [{"id": "a1", "sender_id": "sovworks_architect", "recipient": "neon", "created_at": "2026-12-23T19:00:00Z", "body": f"sovereignworks/sov-workflow#99 {HEAD_SHA}"}], "a1", "", "origin_target_mismatch"),
            ("missing_build_receipt", [{"id": "in1", "sender_id": "sovworks_architect", "recipient": "neon", "created_at": "2026-12-21T15:00:00Z", "body": "JOB2 intake"}], "in1", "", "origin_build_receipt_required"),
            ("build_receipt_wrong_sender", [
                {"id": "in1", "sender_id": "sovworks_architect", "recipient": "neon", "created_at": "2026-12-21T15:00:00Z", "body": "JOB2 intake"},
                {"id": "br1", "sender_id": "other", "recipient": "sovworks_architect", "created_at": "2026-12-21T17:41:23Z", "body": f"sovereignworks/sov-workflow#51 {HEAD_SHA}"},
            ], "in1", "br1", "origin_build_receipt_sender_mismatch"),
            ("build_receipt_predates_intake", [
                {"id": "in1", "sender_id": "sovworks_architect", "recipient": "neon", "created_at": "2026-12-21T18:00:00Z", "body": "JOB2 intake"},
                {"id": "br1", "sender_id": "neon", "recipient": "sovworks_architect", "created_at": "2026-12-21T17:41:23Z", "body": f"sovereignworks/sov-workflow#51 {HEAD_SHA}"},
            ], "in1", "br1", "origin_build_receipt_predates_assignment"),
            ("build_receipt_sha_mismatch", [
                {"id": "in1", "sender_id": "sovworks_architect", "recipient": "neon", "created_at": "2026-12-21T15:00:00Z", "body": "JOB2 intake"},
                {"id": "br1", "sender_id": "neon", "recipient": "sovworks_architect", "created_at": "2026-12-21T17:41:23Z", "body": f"sovereignworks/sov-workflow#51 {OTHER_SHA}"},
            ], "in1", "br1", "origin_build_receipt_head_sha_mismatch"),
            ("two_pr_ambiguous_message", [
                {"id": "a1", "sender_id": "sovworks_architect", "recipient": "neon", "created_at": "2026-12-23T19:00:00Z", "body": f"sovereignworks/sov-workflow#51 {OTHER_SHA} and sovereignworks/sov-qa#118 {HEAD_SHA}"},
            ], "a1", "", "origin_target_mismatch"),
            ("same_8char_prefix_diff_full_sha", [
                {"id": "a1", "sender_id": "sovworks_architect", "recipient": "neon", "created_at": "2026-12-23T19:00:00Z", "body": f"sovereignworks/sov-workflow#51 {HEAD_SHA[:8]}{'0' * 32}"},
            ], "a1", "", "origin_head_sha_mismatch"),
            ("short_12char_prefix_only_rejected", [
                {"id": "a1", "sender_id": "sovworks_architect", "recipient": "neon", "created_at": "2026-12-23T19:00:00Z", "body": f"sovereignworks/sov-workflow#51 {HEAD_SHA[:12]}"},
            ], "a1", "", "origin_build_receipt_required"),
            ("build_receipt_two_pr_ambiguous", [
                {"id": "in1", "sender_id": "sovworks_architect", "recipient": "neon", "created_at": "2026-12-21T15:00:00Z", "body": "JOB2 intake"},
                {"id": "br1", "sender_id": "neon", "recipient": "sovworks_architect", "created_at": "2026-12-21T17:41:23Z", "body": f"sovereignworks/sov-workflow#51 {OTHER_SHA} and sovereignworks/sov-qa#118 {HEAD_SHA}"},
            ], "in1", "br1", "origin_build_receipt_target_mismatch"),
        )
        for name, rows, aid, bid, expected in cases:
            with self.subTest(case=name):
                ev, err = verify_origin_handoff_evidence(
                    rows, repo_slug="sovereignworks/sov-workflow", pr_number=51,
                    expected_head_sha=HEAD_SHA, origin_handoff_id=aid, build_receipt_handoff_id=bid,
                )
                self.assertIsNone(ev)
                self.assertEqual(err, expected)

    def test_cli_writes_audit_rejects_free_origin_flag_and_duplicate_rows(self) -> None:
        rows = [
            {"id": "in1", "sender_id": "sovworks_architect", "recipient": "neon", "created_at": "2026-12-21T15:00:00Z", "body": "JOB2 intake"},
            {"id": "br1", "sender_id": "neon", "recipient": "sovworks_architect", "created_at": "2026-12-21T17:41:23Z", "body": f"sovereignworks/sov-workflow#51 {HEAD_SHA}"},
        ]
        srv = _serve_agile(rows)
        try:
            with tempfile.TemporaryDirectory() as td:
                tp = Path(td)
                asgn = tp / "assignments.json"
                audit = tp / "audit.jsonl"
                tok = tp / "ag.tok"
                tok.write_text("dummy\n", encoding="utf-8")
                os.chmod(tok, 0o600)
                base_argv = [
                    "--assignments-file", str(asgn), "--audit-file", str(audit),
                    "add", "--repo", "sovereignworks/sov-workflow", "--pr", "51",
                    "--required-ci", "test", "--expected-head-sha", HEAD_SHA,
                    "--origin-handoff-id", "in1", "--build-receipt-handoff-id", "br1",
                    "--agile-url", f"http://127.0.0.1:{srv.server_address[1]}",
                    "--agile-token-file", str(tok),
                ]
                # No free --origin-author flag accepted.
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                    assign_pr.main([*base_argv, "--origin-author", "neon"])
                self.assertEqual(ctx.exception.code, 2)

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = assign_pr.main(base_argv)
                self.assertEqual(rc, 0, buf.getvalue())
                saved = json.loads(asgn.read_text(encoding="utf-8"))["assignments"]
                self.assertEqual((saved[0]["origin_author"], saved[0]["origin_handoff_id"], saved[0]["origin_build_receipt_id"], saved[0]["expected_head_sha"]), ("neon", "in1", "br1", HEAD_SHA))
                aud = json.loads(audit.read_text(encoding="utf-8").splitlines()[-1])
                self.assertEqual((aud["origin_evidence"]["origin_handoff_id"], aud["origin_evidence"]["expected_head_sha"], aud["assignments_sha256"] != ""), ("in1", HEAD_SHA, True))

                # Duplicate rows in existing file fail closed before collapsing.
                dup_item = dict(saved[0])
                asgn.write_text(json.dumps({"assignments": [saved[0], dup_item]}), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "assignment_duplicate_entry"):
                    assign_pr.main(base_argv)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
