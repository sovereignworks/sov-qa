"""Tests for shared builder-written author provenance verified against the sov-agent SQLite run ledger."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sov_qa.adjudication import _resolve_origin_author
from sov_qa.approval_gate import _blob_digest_for_paths, evaluate_v3_policy_gate
from sov_qa.author_record import (
    AUTHOR_RECORD_RECIPIENT,
    AUTHOR_RECORD_SCHEMA,
    author_record_ref_id,
    extract_verified_author_record,
    record_author_provenance,
    resolve_verified_author_principal,
)

REPO = "sovereignworks/sov-qa"
PR = 135
BASE = "1" * 40
HEAD = "a" * 40
HEAD2 = "b" * 40
T0 = datetime(2026, 12, 28, 7, 0, 0, tzinfo=UTC)


def _make_agent_db(path: Path, rows: list[tuple[str, str, str, str, str, str]]) -> Path:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE runs (id TEXT, caller TEXT, family TEXT, lane_key TEXT, state TEXT, target_repo TEXT)")
    con.executemany("INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?)", rows)
    con.commit()
    con.close()
    return path


def _author_row(
    sender: str = "sovworks-author",
    *,
    repo: str = REPO,
    pr: int = PR,
    head_sha: str = HEAD,
    call_id: str = "call-123",
    lane: str = "google",
) -> dict[str, object]:
    return {
        "sender_id": sender,
        "recipient": AUTHOR_RECORD_RECIPIENT,
        "ref_id": author_record_ref_id(repo, pr),
        "created_at": T0.isoformat().replace("+00:00", "Z"),
        "body": json.dumps({
            "schema": AUTHOR_RECORD_SCHEMA, "repo": repo, "pr_number": pr,
            "head_sha": head_sha, "call_id": call_id, "lane": lane,
        }, separators=(",", ":")),
    }


def _two_key_row(sender: str, role: str, digest: str, ts: datetime) -> dict[str, object]:
    return {
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"two-key:{REPO}#{PR}",
        "created_at": ts.isoformat().replace("+00:00", "Z"),
        "body": json.dumps({
            "schema": "sov-qa.two-key-approval/1", "decision": "APPROVE", "role": role,
            "repo": REPO, "pr_number": PR, "head_sha": HEAD, "base_sha": BASE,
            "protected_blob_digest": digest, "signed_at": ts.isoformat().replace("+00:00", "Z"), "reason": "ok",
        }, separators=(",", ":")),
    }


class TestSharedAuthorRecord(unittest.TestCase):
    def test_record_author_provenance_posts_patch_binding(self) -> None:
        posted: list[dict[str, object]] = []

        class _FakeAgile:
            def rpc(self, op: str, **kw: object) -> dict[str, object]:
                posted.append(dict(kw))
                return {"id": "h-1"}

        record_author_provenance(
            _FakeAgile(), repo_slug=REPO, pr_number=PR, head_sha=HEAD,
            call_id="call-99", lane="openai", story_id="s-1", patch_sha256="c" * 64,
        )
        body = json.loads(str(posted[0]["body"]))
        self.assertEqual(body["patch_sha256"], "c" * 64)
        self.assertEqual(body["lane"], "openai")
        with self.assertRaises(ValueError):
            record_author_provenance(_FakeAgile(), repo_slug=REPO, pr_number=PR, head_sha="bad", call_id="c", lane="openai")
        with self.assertRaises(ValueError):
            record_author_provenance(_FakeAgile(), repo_slug=REPO, pr_number=PR, head_sha=HEAD, call_id="c", lane="openai", patch_sha256="bad")

    def test_builder_only_foreign_ignored_and_ledger_verified_origin(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            db = _make_agent_db(Path(td_s) / "agent.sqlite", [
                ("call-123", "neon", "google", "google_main", "done", REPO),
                ("call-hq", "hq", "google", "google_main", "done", REPO),
                ("call-wip", "neon", "google", "google_main", "running", REPO),
            ])
            # HQ sending a made-up record MUST be rejected (only sovworks-author allowed)!
            p_hq, err_hq = resolve_verified_author_principal(
                github_login="sovworks-builder[bot]", repo_slug=REPO, pr_number=PR,
                head_sha=HEAD, author_rows=[_author_row("hq", call_id="made-up-call")], agent_ledger_path=db,
            )
            self.assertEqual((p_hq, err_hq), ("", "author_record_missing"))

            # Honest builder record + foreign stray letter -> foreign ignored, NO conflict! Origin comes from SQLite caller!
            p_ok, err_ok = resolve_verified_author_principal(
                github_login="sovworks-builder[bot]", repo_slug=REPO, pr_number=PR,
                head_sha=HEAD, author_rows=[_author_row("sovworks-author"), _author_row("publishing", call_id="spam")],
                caller_origin="neon", agent_ledger_path=db,
            )
            self.assertEqual((p_ok, err_ok), ("neon", ""))

            # Two disagreeing BUILDER records -> author_record_conflict!
            rec_c, err_c = extract_verified_author_record(
                [_author_row("sovworks-author", call_id="call-123"), _author_row("sovworks-author", call_id="call-hq")],
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent_ledger_path=db,
            )
            self.assertIsNone(rec_c)
            self.assertEqual(err_c, "author_record_conflict")

            # Missing run / running run / lane mismatch / unreadable DB -> fail closed!
            self.assertEqual(extract_verified_author_record([_author_row("sovworks-author", call_id="nope")], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent_ledger_path=db)[1], "author_run_not_found")
            self.assertIn("author_run_not_done", extract_verified_author_record([_author_row("sovworks-author", call_id="call-wip")], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent_ledger_path=db)[1])
            self.assertEqual(extract_verified_author_record([_author_row("sovworks-author", lane="xai")], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent_ledger_path=db)[1], "author_record_lane_mismatch")
            self.assertEqual(extract_verified_author_record([_author_row("sovworks-author")], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent_ledger_path=Path(td_s) / "missing.sqlite")[1], "author_run_ledger_unavailable")
            self.assertEqual(extract_verified_author_record([_author_row("sovworks-author")], repo_slug=REPO, pr_number=PR, head_sha=HEAD2, agent_ledger_path=db)[1], "author_record_head_sha_mismatch")

    def test_v3_gate_and_adjudication_verify_sqlite_caller(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            db = _make_agent_db(Path(td_s) / "agent.sqlite", [
                ("call-123", "neon", "google", "google_main", "done", REPO),
                ("call-hq", "hq", "google", "google_main", "done", REPO),
            ])
            files = ["sov_qa/park_continue.py"]
            digest = _blob_digest_for_paths(files, lambda _r: "print(1)\n")
            tk = [_two_key_row("sovworks_architect", "primary", digest, T0), _two_key_row("hq", "secondary", digest, T0 + timedelta(minutes=1))]
            res_ok = evaluate_v3_policy_gate(
                repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", head_sha=HEAD, base_sha=BASE,
                protected_files=files, fetch_base_file=lambda _r: None, fetch_head_file=lambda _r: "print(1)\n",
                fetch_handoffs=lambda ref: [_author_row("sovworks-author")] if ref.startswith("author-record:") else tk,
                trusted_origin_author="neon", agent_ledger_path=db, now_utc=T0 + timedelta(hours=25),
            )
            self.assertTrue(res_ok["ok"], res_ok)

            # Origin derived from SQLite caller="hq" blocks hq from self-approving!
            res_self = evaluate_v3_policy_gate(
                repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", head_sha=HEAD, base_sha=BASE,
                protected_files=files, fetch_base_file=lambda _r: None, fetch_head_file=lambda _r: "print(1)\n",
                fetch_handoffs=lambda ref: [_author_row("sovworks-author", call_id="call-hq")] if ref.startswith("author-record:") else tk,
                trusted_origin_author="", agent_ledger_path=db, now_utc=T0 + timedelta(hours=25),
            )
            self.assertFalse(res_self["ok"])
            self.assertIn("author_cannot_approve:hq", res_self["reason"])

            pr = {"number": PR, "user": {"login": "sovworks-builder[bot]"}}
            self.assertEqual(_resolve_origin_author({}, pr, "neon", repo_slug=REPO, head_sha=HEAD, author_rows=[], agent_ledger_path=db), "")
            self.assertEqual(_resolve_origin_author({}, pr, "", repo_slug=REPO, head_sha=HEAD, author_rows=[_author_row("sovworks-author")], agent_ledger_path=db), "neon")


if __name__ == "__main__":
    unittest.main()
