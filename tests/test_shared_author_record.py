"""Tests for shared builder-written author provenance record (author_record.py + all 3 consumers)."""
from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime, timedelta

from sov_qa.adjudication import _resolve_origin_author
from sov_qa.approval_gate import evaluate_v3_policy_gate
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


def _author_row(
    sender: str = "neon",
    *,
    repo: str = REPO,
    pr: int = PR,
    head_sha: str = HEAD,
    call_id: str = "call-123",
    lane: str = "google",
    origin_principal: str = "",
) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema": AUTHOR_RECORD_SCHEMA,
        "repo": repo,
        "pr_number": pr,
        "head_sha": head_sha,
        "call_id": call_id,
        "lane": lane,
    }
    if origin_principal:
        payload["origin_principal"] = origin_principal
    return {
        "sender_id": sender,
        "recipient": AUTHOR_RECORD_RECIPIENT,
        "ref_id": author_record_ref_id(repo, pr),
        "created_at": T0.isoformat().replace("+00:00", "Z"),
        "body": json.dumps(payload, separators=(",", ":")),
    }


def _two_key_row(sender: str, role: str, digest: str, ts: datetime) -> dict[str, object]:
    return {
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"two-key:{REPO}#{PR}",
        "created_at": ts.isoformat().replace("+00:00", "Z"),
        "body": json.dumps({
            "schema": "sov-qa.two-key-approval/1",
            "decision": "APPROVE",
            "role": role,
            "repo": REPO,
            "pr_number": PR,
            "head_sha": HEAD,
            "base_sha": BASE,
            "protected_blob_digest": digest,
            "signed_at": ts.isoformat().replace("+00:00", "Z"),
            "reason": "ok",
        }, separators=(",", ":")),
    }


class TestSharedAuthorRecord(unittest.TestCase):
    def test_record_author_provenance_posts_authenticated_binding(self) -> None:
        posted: list[dict[str, object]] = []

        class _FakeAgile:
            def rpc(self, op: str, **kw: object) -> dict[str, object]:
                self.op = op
                posted.append(dict(kw))
                return {"id": "h-1"}

        record_author_provenance(
            _FakeAgile(), repo_slug=REPO, pr_number=PR,
            head_sha=HEAD, call_id="call-99", lane="openai", story_id="s-1",
        )
        self.assertEqual(len(posted), 1)
        self.assertEqual(posted[0]["recipient"], "sovworks-review")
        self.assertEqual(posted[0]["ref_id"], f"author-record:{REPO}#{PR}")
        body = json.loads(str(posted[0]["body"]))
        self.assertEqual(body["schema"], AUTHOR_RECORD_SCHEMA)
        self.assertEqual(body["head_sha"], HEAD)
        self.assertEqual(body["call_id"], "call-99")
        self.assertEqual(body["lane"], "openai")

        with self.assertRaises(ValueError):
            record_author_provenance(_FakeAgile(), repo_slug=REPO, pr_number=PR, head_sha="bad", call_id="c", lane="openai")
        with self.assertRaises(ValueError):
            record_author_provenance(_FakeAgile(), repo_slug=REPO, pr_number=PR, head_sha=HEAD, call_id="", lane="openai")
        with self.assertRaises(ValueError):
            record_author_provenance(_FakeAgile(), repo_slug=REPO, pr_number=PR, head_sha=HEAD, call_id="c", lane="")

    def test_extract_and_resolve_fail_closed_on_missing_mismatch_and_conflict(self) -> None:
        # Missing record on bot PR + caller-supplied origin -> MUST fail closed!
        p, err = resolve_verified_author_principal(
            github_login="sovworks-builder[bot]", repo_slug=REPO, pr_number=PR,
            head_sha=HEAD, author_rows=[], caller_origin="neon",
        )
        self.assertEqual(p, "")
        self.assertEqual(err, "author_record_missing")

        # Valid record resolves server-authenticated principal; matching caller confirms.
        rows = [_author_row("neon")]
        p_ok, err_ok = resolve_verified_author_principal(
            github_login="sovworks-builder[bot]", repo_slug=REPO, pr_number=PR,
            head_sha=HEAD, author_rows=rows, caller_origin="neon",
        )
        self.assertEqual((p_ok, err_ok), ("neon", ""))

        # Conflicting caller fails closed!
        p_cf, err_cf = resolve_verified_author_principal(
            github_login="sovworks-builder[bot]", repo_slug=REPO, pr_number=PR,
            head_sha=HEAD, author_rows=rows, caller_origin="hq",
        )
        self.assertEqual((p_cf, err_cf), ("", "author_identity_conflict"))

        # Wrong head_sha fails closed!
        rec, herr = extract_verified_author_record(rows, repo_slug=REPO, pr_number=PR, head_sha=HEAD2)
        self.assertIsNone(rec)
        self.assertEqual(herr, "author_record_head_sha_mismatch")

        # Two disagreeing records for same head_sha fail closed!
        dup_conflict = [_author_row("neon", call_id="c1"), _author_row("hq", call_id="c2")]
        rec_c, cerr = extract_verified_author_record(dup_conflict, repo_slug=REPO, pr_number=PR, head_sha=HEAD)
        self.assertIsNone(rec_c)
        self.assertEqual(cerr, "author_record_conflict")

        # Payload claiming different principal than server sender_id fails closed!
        spoof = [_author_row("neon", origin_principal="sovworks_architect")]
        rec_s, serr = extract_verified_author_record(spoof, repo_slug=REPO, pr_number=PR, head_sha=HEAD)
        self.assertIsNone(rec_s)
        self.assertEqual(serr, "author_record_principal_mismatch")

        # Bot sender_id rejected!
        bot = [_author_row("sovworks-builder[bot]")]
        rec_b, berr = extract_verified_author_record(bot, repo_slug=REPO, pr_number=PR, head_sha=HEAD)
        self.assertIsNone(rec_b)
        self.assertEqual(berr, "author_record_bot_sender")

    def test_v3_policy_gate_refuses_caller_origin_without_verified_author_record(self) -> None:
        from sov_qa.approval_gate import _blob_digest_for_paths

        files = ["sov_qa/park_continue.py"]
        digest = _blob_digest_for_paths(files, lambda _r: "print(1)\n")
        tk_rows = [
            _two_key_row("sovworks_architect", "primary", digest, T0),
            _two_key_row("hq", "secondary", digest, T0 + timedelta(minutes=1)),
        ]

        def _fetch_no_author(ref_id: str) -> list[dict[str, object]]:
            if ref_id.startswith("two-key:"):
                return tk_rows
            return []

        res_no = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            head_sha=HEAD, base_sha=BASE, protected_files=files,
            fetch_base_file=lambda _r: None, fetch_head_file=lambda _r: "print(1)\n",
            fetch_handoffs=_fetch_no_author, trusted_origin_author="neon",
            now_utc=T0 + timedelta(hours=25),
        )
        self.assertFalse(res_no["ok"])
        self.assertEqual(res_no["reason"], "author_record_missing")

        def _fetch_with_author(ref_id: str) -> list[dict[str, object]]:
            if ref_id.startswith("two-key:"):
                return tk_rows
            if ref_id.startswith("author-record:"):
                return [_author_row("neon")]
            return []

        res_ok = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            head_sha=HEAD, base_sha=BASE, protected_files=files,
            fetch_base_file=lambda _r: None, fetch_head_file=lambda _r: "print(1)\n",
            fetch_handoffs=_fetch_with_author, trusted_origin_author="neon",
            now_utc=T0 + timedelta(hours=25),
        )
        self.assertTrue(res_ok["ok"], res_ok)

        # Author of verified record cannot approve their own PR (even via caller_origin spoofing!).
        def _fetch_self_author(ref_id: str) -> list[dict[str, object]]:
            if ref_id.startswith("two-key:"):
                return tk_rows
            if ref_id.startswith("author-record:"):
                return [_author_row("hq")]
            return []

        res_self = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            head_sha=HEAD, base_sha=BASE, protected_files=files,
            fetch_base_file=lambda _r: None, fetch_head_file=lambda _r: "print(1)\n",
            fetch_handoffs=_fetch_self_author, trusted_origin_author="",
            now_utc=T0 + timedelta(hours=25),
        )
        self.assertFalse(res_self["ok"])
        self.assertIn("author_cannot_approve:hq", res_self["reason"])

    def test_adjudication_uses_same_verified_author_record(self) -> None:
        pr = {"number": PR, "user": {"login": "sovworks-builder[bot]"}}
        # Without verified author_rows, bare caller string MUST NOT satisfy adjudication!
        self.assertEqual(_resolve_origin_author({}, pr, "neon", repo_slug=REPO, head_sha=HEAD, author_rows=[]), "")
        self.assertEqual(
            _resolve_origin_author({}, pr, "", repo_slug=REPO, head_sha=HEAD, author_rows=[_author_row("neon")]),
            "neon",
        )


if __name__ == "__main__":
    unittest.main()
