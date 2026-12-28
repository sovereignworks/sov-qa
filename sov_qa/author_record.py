"""Shared builder-written author provenance verified against the sov-agent SQLite run ledger."""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .two_key_gate import BOT_SUBMITTER_LOGINS, GITHUB_LOGIN_TO_PRINCIPAL

AUTHOR_RECORD_SCHEMA = "sov-qa.author-record/1"
AUTHOR_RECORD_RECIPIENT = "sovworks-review"
ALLOWED_BUILDER_SENDERS = frozenset({"sovworks-author"})
DEFAULT_AGENT_LEDGER_PATH = "/var/lib/sovworks/agent/ledger.sqlite"
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def author_record_ref_id(repo_slug: str, pr_number: int) -> str:
    """Return canonical Agile handoff ref_id for a PR's builder author record."""
    return f"author-record:{repo_slug}#{int(pr_number)}"


def record_author_provenance(
    agile: Any,
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    call_id: str,
    lane: str,
    story_id: str = "",
    patch_sha256: str = "",
) -> dict[str, Any]:
    """Post an author-record/1 handoff from the builder service binding repo/PR/head/call_id/lane/patch."""
    clean_sha = str(head_sha or "").strip().lower()
    clean_call = str(call_id or "").strip()
    clean_lane = str(lane or "").strip()
    if not _HEX40_RE.fullmatch(clean_sha):
        raise ValueError("author_record_invalid_head_sha")
    if not clean_call:
        raise ValueError("author_record_missing_call_id")
    if not clean_lane:
        raise ValueError("author_record_missing_lane")
    payload: dict[str, Any] = {
        "schema": AUTHOR_RECORD_SCHEMA,
        "repo": str(repo_slug).strip(),
        "pr_number": int(pr_number),
        "head_sha": clean_sha,
        "call_id": clean_call,
        "lane": clean_lane,
        "story_id": str(story_id or "").strip(),
    }
    clean_patch = str(patch_sha256 or "").strip().lower()
    if clean_patch:
        if not _HEX64_RE.fullmatch(clean_patch):
            raise ValueError("author_record_invalid_patch_sha256")
        payload["patch_sha256"] = clean_patch
    return agile.rpc(
        "post_handoff",
        recipient=AUTHOR_RECORD_RECIPIENT,
        topic=f"Author record: {repo_slug}#{int(pr_number)} ({clean_sha[:12]})",
        body=json.dumps(payload, sort_keys=True, separators=(",", ":")),
        ref_id=author_record_ref_id(repo_slug, int(pr_number)),
    )


def _lookup_agent_run(
    agent_ledger_path: str | Path, call_id: str, repo_slug: str,
) -> tuple[dict[str, str] | None, str]:
    path = Path(agent_ledger_path)
    if not path.is_file():
        return None, "author_run_ledger_unavailable"
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5.0)
        try:
            row = con.execute(
                "SELECT id, caller, family, lane_key, state, target_repo FROM runs WHERE id = ?",
                (call_id,),
            ).fetchone()
        finally:
            con.close()
    except sqlite3.Error:
        return None, "author_run_ledger_unavailable"
    if row is None:
        return None, "author_run_not_found"
    run_id, caller, family, lane_key, state, target_repo = (str(x or "").strip() for x in row)
    if state.lower() != "done":
        return None, f"author_run_not_done:{state}"
    short = repo_slug.split("/", 1)[-1]
    if target_repo and target_repo not in (repo_slug, short):
        return None, "author_run_repo_mismatch"
    actual_lane = family or lane_key
    if not caller or not actual_lane:
        return None, "author_run_missing_provenance"
    return {
        "call_id": run_id,
        "origin_principal": GITHUB_LOGIN_TO_PRINCIPAL.get(caller.casefold(), caller),
        "lane": actual_lane,
        "family": family,
        "lane_key": lane_key,
    }, ""


def _parse_builder_payload(
    raw_body: Any, repo_slug: str, pr_number: int, head_sha: str,
) -> tuple[dict[str, str] | None, str]:
    try:
        obj = json.loads(str(raw_body or ""))
    except (ValueError, TypeError):
        return None, "author_record_invalid_json"
    if not isinstance(obj, dict) or obj.get("schema") != AUTHOR_RECORD_SCHEMA:
        return None, "author_record_bad_schema"
    if obj.get("repo") != repo_slug or type(obj.get("pr_number")) is not int or obj.get("pr_number") != int(pr_number):
        return None, "author_record_pr_mismatch"
    rec_sha = str(obj.get("head_sha") or "").strip().lower()
    if not _HEX40_RE.fullmatch(rec_sha) or rec_sha != head_sha:
        return None, "author_record_head_sha_mismatch"
    call_id = str(obj.get("call_id") or "").strip()
    lane = str(obj.get("lane") or "").strip()
    if not call_id or not lane:
        return None, "author_record_missing_run_fields"
    return {"call_id": call_id, "lane": lane, "head_sha": rec_sha}, ""


def _collect_builder_records(
    rows: Iterable[dict[str, Any]], repo_slug: str, pr_number: int, clean_sha: str,
) -> tuple[list[dict[str, str]], str]:
    ref_id = author_record_ref_id(repo_slug, pr_number)
    matched: list[dict[str, str]] = []
    last_err = "author_record_missing"
    for row in rows:
        if not isinstance(row, dict):
            continue
        sender = row.get("sender_id")
        if not isinstance(sender, str) or sender not in ALLOWED_BUILDER_SENDERS:
            print(f"author_record_foreign_sender_ignored:{repo_slug}#{pr_number}:{sender!r}", file=sys.stderr)
            continue
        if row.get("recipient") != AUTHOR_RECORD_RECIPIENT or row.get("ref_id") != ref_id:
            last_err = "author_record_envelope_mismatch"
            continue
        rec, err = _parse_builder_payload(row.get("body"), repo_slug, pr_number, clean_sha)
        if rec is None:
            if err != "author_record_head_sha_mismatch" or last_err == "author_record_missing":
                last_err = err
            continue
        matched.append(rec)
    return matched, last_err


def _unique_builder_record(matched: list[dict[str, str]]) -> dict[str, str] | None:
    first = matched[0]
    for other in matched[1:]:
        if (other["call_id"], other["lane"]) != (first["call_id"], first["lane"]):
            return None
    return first


def extract_verified_author_record(
    rows: Iterable[dict[str, Any]],
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    agent_ledger_path: str | Path | None = None,
) -> tuple[dict[str, str] | None, str]:
    """Accept ONLY builder-sender records; ignore foreign senders; verify call_id/caller/lane in sov-agent ledger."""
    clean_sha = str(head_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean_sha):
        return None, "author_record_invalid_head_sha"
    matched, last_err = _collect_builder_records(rows, repo_slug, pr_number, clean_sha)
    if not matched:
        return None, last_err
    first = _unique_builder_record(matched)
    if first is None:
        return None, "author_record_conflict"
    ledger_path = DEFAULT_AGENT_LEDGER_PATH if agent_ledger_path is None else agent_ledger_path
    run_info, run_err = _lookup_agent_run(ledger_path, first["call_id"], repo_slug)
    if run_info is None:
        return None, run_err
    if first["lane"].casefold() not in {run_info["family"].casefold(), run_info["lane_key"].casefold(), run_info["lane"].casefold()}:
        return None, "author_record_lane_mismatch"
    return {
        "principal": run_info["origin_principal"],
        "sender_id": "sovworks-author",
        "call_id": run_info["call_id"],
        "lane": run_info["lane"],
        "head_sha": first["head_sha"],
    }, ""


def _map_non_bot_login(raw: str) -> str:
    clean = str(raw or "").strip().lower()
    if not clean or clean in BOT_SUBMITTER_LOGINS:
        return ""
    return GITHUB_LOGIN_TO_PRINCIPAL.get(clean, "")


def _check_caller_confirmation(principal: str, caller_origin: str) -> str:
    clean_caller = str(caller_origin or "").strip()
    if not clean_caller:
        return ""
    mapped_caller = GITHUB_LOGIN_TO_PRINCIPAL.get(clean_caller.casefold(), clean_caller)
    if mapped_caller.casefold() in BOT_SUBMITTER_LOGINS:
        return "author_identity_missing"
    if principal.casefold() != mapped_caller.casefold():
        return "author_identity_conflict"
    return ""


def resolve_verified_author_principal(
    *,
    github_login: str,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    author_rows: Iterable[dict[str, Any]] | None = None,
    caller_origin: str = "",
    agent_ledger_path: str | Path | None = None,
) -> tuple[str, str]:
    """Resolve non-bot author principal from builder record + sov-agent run ledger, or mapped GitHub login."""
    mapped_login = _map_non_bot_login(github_login)
    if caller_origin and str(caller_origin).strip().lower() in BOT_SUBMITTER_LOGINS:
        return "", "author_identity_missing"
    rec: dict[str, str] | None = None
    rec_err = "author_record_missing"
    if author_rows is not None:
        rec, rec_err = extract_verified_author_record(
            author_rows, repo_slug=repo_slug, pr_number=pr_number, head_sha=head_sha,
            agent_ledger_path=agent_ledger_path,
        )
        if rec_err == "author_record_conflict":
            return "", "author_record_conflict"
    principal = rec["principal"] if rec is not None else mapped_login
    if not principal:
        return "", rec_err if author_rows is not None else "author_identity_missing"
    if rec is not None and mapped_login and rec["principal"].casefold() != mapped_login.casefold():
        return "", "author_identity_conflict"
    conf_err = _check_caller_confirmation(principal, caller_origin)
    return ("", conf_err) if conf_err else (principal, "")
