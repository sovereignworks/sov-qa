"""Tests for shared author provenance: attestation endpoint + patch_sha256 binding + handmade-no-run acceptance."""
from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime, timedelta
from typing import Any

from sov_qa.adjudication import _resolve_origin_author
from sov_qa.approval_gate import _blob_digest_for_paths, evaluate_v3_policy_gate
from sov_qa.author_record import (
    AUTHOR_RECORD_RECIPIENT,
    AUTHOR_RECORD_SCHEMA,
    HANDMADE_ACCEPT_SCHEMA,
    HANDMADE_RECORD_SCHEMA,
    author_record_ref_id,
    extract_verified_author_record,
    handmade_accept_ref_id,
    record_author_provenance,
    resolve_verified_author_principal,
)

REPO = "sovereignworks/sov-qa"
PR = 135
BASE = "1" * 40
HEAD = "a" * 40
PATCH_OK = "c" * 64
PATCH_BAD = "d" * 64
T0 = datetime(2026, 12, 28, 7, 0, 0, tzinfo=UTC)


class _FakeAgent:
    def __init__(self, rows: dict[str, dict[str, Any]], *, fail: bool = False) -> None:
        self.rows = rows
        self.fail = fail

    def get_attestation(self, call_id: str) -> dict[str, Any]:
        if self.fail:
            raise RuntimeError("endpoint_down")
        return dict(self.rows.get(call_id) or {})


def _author_row(sender: str = "sovworks-author", *, call_id: str = "call-123", lane: str = "google", patch_sha256: str = PATCH_OK) -> dict[str, object]:
    return {
        "sender_id": sender, "recipient": AUTHOR_RECORD_RECIPIENT, "ref_id": author_record_ref_id(REPO, PR),
        "body": json.dumps({"schema": AUTHOR_RECORD_SCHEMA, "repo": REPO, "pr_number": PR, "head_sha": HEAD, "call_id": call_id, "lane": lane, "patch_sha256": patch_sha256}, separators=(",", ":")),
    }


def _handmade_row(maker: str = "neon") -> dict[str, object]:
    return {
        "sender_id": maker, "recipient": AUTHOR_RECORD_RECIPIENT, "ref_id": author_record_ref_id(REPO, PR),
        "body": json.dumps({"schema": HANDMADE_RECORD_SCHEMA, "mode": "handmade_no_run", "repo": REPO, "pr_number": PR, "head_sha": HEAD}, separators=(",", ":")),
    }


def _accept_row(maker: str = "neon", sender: str = "sovworks_architect") -> dict[str, object]:
    return {
        "sender_id": sender, "recipient": AUTHOR_RECORD_RECIPIENT, "ref_id": handmade_accept_ref_id(REPO, PR),
        "body": json.dumps({"schema": HANDMADE_ACCEPT_SCHEMA, "repo": REPO, "pr_number": PR, "head_sha": HEAD, "maker": maker}, separators=(",", ":")),
    }


def _two_key_row(sender: str, role: str, digest: str, ts: datetime) -> dict[str, object]:
    return {
        "sender_id": sender, "recipient": "sovworks-review", "ref_id": f"two-key:{REPO}#{PR}",
        "created_at": ts.isoformat().replace("+00:00", "Z"),
        "body": json.dumps({"schema": "sov-qa.two-key-approval/1", "decision": "APPROVE", "role": role, "repo": REPO, "pr_number": PR, "head_sha": HEAD, "base_sha": BASE, "protected_blob_digest": digest, "signed_at": ts.isoformat().replace("+00:00", "Z"), "reason": "ok"}, separators=(",", ":")),
    }


class TestSharedAuthorRecord(unittest.TestCase):
    def test_record_author_provenance_requires_patch_sha256(self) -> None:
        posted: list[dict[str, object]] = []

        class _FakeAgile:
            def rpc(self, op: str, **kw: object) -> dict[str, object]:
                posted.append(dict(kw))
                return {"id": "h-1"}

        record_author_provenance(_FakeAgile(), repo_slug=REPO, pr_number=PR, head_sha=HEAD, call_id="call-99", lane="openai", story_id="s-1", patch_sha256=PATCH_OK)
        self.assertEqual(json.loads(str(posted[0]["body"]))["patch_sha256"], PATCH_OK)
        with self.assertRaises(ValueError):
            record_author_provenance(_FakeAgile(), repo_slug=REPO, pr_number=PR, head_sha=HEAD, call_id="c", lane="openai", patch_sha256="")

    def test_builder_patch_binding_non_build_rejected_and_handmade_accept(self) -> None:
        agent = _FakeAgent({
            "call-123": {"id": "call-123", "caller": "neon", "family": "google", "lane": "google_main", "state": "done", "target_repo": REPO, "patch_sha256": PATCH_OK},
            "call-rev": {"id": "call-rev", "caller": "sovworks-review", "family": "google", "lane": "google_main", "state": "done", "target_repo": REPO, "patch_sha256": PATCH_OK},
        })
        # Matching patch_sha256 + independent actual_head_patch_sha256 + builder sender -> PASS!
        self.assertEqual(
            resolve_verified_author_principal(github_login="sovworks-builder[bot]", repo_slug=REPO, pr_number=PR, head_sha=HEAD, author_rows=[_author_row(), _author_row("hq", call_id="fake")], caller_origin="neon", agent=agent, actual_head_patch_sha256=PATCH_OK),
            ("neon", ""),
        )
        # Missing or mismatched independent head patch SHA-256 -> FAIL closed (never trust sender claim alone)!
        self.assertEqual(extract_verified_author_record([_author_row()], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent=agent)[1], "author_head_patch_unverified")
        self.assertEqual(extract_verified_author_record([_author_row()], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent=agent, actual_head_patch_sha256=PATCH_BAD)[1], "author_head_patch_mismatch")
        # Missing/down attestation endpoint -> FAIL closed!
        self.assertEqual(extract_verified_author_record([_author_row()], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent=None, actual_head_patch_sha256=PATCH_OK)[1], "author_run_ledger_unavailable")
        self.assertEqual(extract_verified_author_record([_author_row()], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent=_FakeAgent({}, fail=True), actual_head_patch_sha256=PATCH_OK)[1], "author_run_ledger_unavailable")
        # Mismatched patch_sha256 -> FAIL!
        self.assertEqual(extract_verified_author_record([_author_row(patch_sha256=PATCH_BAD)], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent=agent, actual_head_patch_sha256=PATCH_OK)[1], "author_run_patch_mismatch")
        # Conflicting patch_sha256 between two builder records -> FAIL!
        self.assertEqual(extract_verified_author_record([_author_row(patch_sha256=PATCH_OK), _author_row(patch_sha256=PATCH_BAD)], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent=agent, actual_head_patch_sha256=PATCH_OK)[1], "author_record_conflict")
        # Review call (non-build caller) -> FAIL!
        self.assertEqual(extract_verified_author_record([_author_row(call_id="call-rev")], repo_slug=REPO, pr_number=PR, head_sha=HEAD, agent=agent, actual_head_patch_sha256=PATCH_OK)[1], "author_run_not_a_build")
        # Hand-made without Architect acceptance -> FAIL!
        self.assertEqual(resolve_verified_author_principal(github_login="sovworks-builder[bot]", repo_slug=REPO, pr_number=PR, head_sha=HEAD, author_rows=[_handmade_row("neon")], accept_rows=[], agent=agent)[1], "handmade_accept_missing")
        # Hand-made WITH Architect acceptance -> PASS (author=neon)!
        self.assertEqual(resolve_verified_author_principal(github_login="sovworks-builder[bot]", repo_slug=REPO, pr_number=PR, head_sha=HEAD, author_rows=[_handmade_row("neon")], accept_rows=[_accept_row("neon")], agent=agent), ("neon", ""))

    def test_v3_gate_handmade_and_adjudication_verify_binding(self) -> None:
        files = ["sov_qa/park_continue.py"]
        digest = _blob_digest_for_paths(files, lambda _r: "print(1)\n")
        tk = [_two_key_row("sovworks_architect", "primary", digest, T0), _two_key_row("hq", "secondary", digest, T0 + timedelta(minutes=1))]
        # Hand-made PR by neon with Architect accept passes two-key gate!
        res_hm = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", head_sha=HEAD, base_sha=BASE,
            protected_files=files, fetch_base_file=lambda _r: None, fetch_head_file=lambda _r: "print(1)\n",
            fetch_handoffs=lambda ref: [_handmade_row("neon")] if ref.startswith("author-record:") else ([_accept_row("neon")] if ref.startswith("handmade-accept:") else tk),
            now_utc=T0 + timedelta(hours=25),
        )
        self.assertTrue(res_hm["ok"], res_hm)
        pr = {"number": PR, "user": {"login": "sovworks-builder[bot]"}}
        self.assertEqual(_resolve_origin_author({}, pr, "", repo_slug=REPO, head_sha=HEAD, author_rows=[_handmade_row("neon")], accept_rows=[_accept_row("neon")]), "neon")


if __name__ == "__main__":
    unittest.main()
