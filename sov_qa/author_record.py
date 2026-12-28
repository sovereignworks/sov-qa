"""Shared builder-written author provenance record verified by two-key gate, direct review, and adjudication."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from .two_key_gate import BOT_SUBMITTER_LOGINS, GITHUB_LOGIN_TO_PRINCIPAL

AUTHOR_RECORD_SCHEMA = "sov-qa.author-record/1"
AUTHOR_RECORD_RECIPIENT = "sovworks-review"
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")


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
) -> dict[str, Any]:
    """Post an authenticated sov-qa.author-record/1 handoff binding principal, call_id, lane, and head_sha."""
    clean_sha = str(head_sha or "").strip().lower()
    clean_call = str(call_id or "").strip()
    clean_lane = str(lane or "").strip()
    if not _HEX40_RE.fullmatch(clean_sha):
        raise ValueError("author_record_invalid_head_sha")
    if not clean_call:
        raise ValueError("author_record_missing_call_id")
    if not clean_lane:
        raise ValueError("author_record_missing_lane")
    payload = {
        "schema": AUTHOR_RECORD_SCHEMA,
        "repo": str(repo_slug).strip(),
        "pr_number": int(pr_number),
        "head_sha": clean_sha,
        "call_id": clean_call,
        "lane": clean_lane,
        "story_id": str(story_id or "").strip(),
    }
    return agile.rpc(
        "post_handoff",
        recipient=AUTHOR_RECORD_RECIPIENT,
        topic=f"Author record: {repo_slug}#{int(pr_number)} ({clean_sha[:12]})",
        body=json.dumps(payload, sort_keys=True, separators=(",", ":")),
        ref_id=author_record_ref_id(repo_slug, int(pr_number)),
    )


def _check_author_envelope(row: dict[str, Any], repo_slug: str, pr_number: int) -> tuple[str, str]:
    sender = row.get("sender_id")
    if not isinstance(sender, str) or not sender or sender != sender.strip():
        return "", "author_record_malformed_sender"
    if sender.casefold() in BOT_SUBMITTER_LOGINS:
        return "", "author_record_bot_sender"
    if row.get("recipient") != AUTHOR_RECORD_RECIPIENT:
        return "", "author_record_wrong_recipient"
    if row.get("ref_id") != author_record_ref_id(repo_slug, pr_number):
        return "", "author_record_wrong_ref_id"
    return sender, ""


def _validate_run_fields(obj: dict[str, Any], sender: str) -> tuple[str, str, str]:
    call_id = str(obj.get("call_id") or "").strip()
    lane = str(obj.get("lane") or "").strip()
    if not call_id or not lane:
        return "", "", "author_record_missing_run_fields"
    claimed = str(obj.get("origin_principal") or "").strip()
    if claimed and claimed.casefold() != sender.casefold():
        return "", "", "author_record_principal_mismatch"
    return call_id, lane, ""


def _parse_author_payload(
    raw_body: Any, sender: str, repo_slug: str, pr_number: int, head_sha: str,
) -> tuple[dict[str, str] | None, str]:
    try:
        obj = json.loads(str(raw_body or ""))
    except (ValueError, TypeError):
        return None, "author_record_invalid_json"
    if not isinstance(obj, dict) or obj.get("schema") != AUTHOR_RECORD_SCHEMA:
        return None, "author_record_bad_schema"
    if obj.get("repo") != repo_slug or obj.get("pr_number") != int(pr_number):
        return None, "author_record_pr_mismatch"
    rec_sha = str(obj.get("head_sha") or "").strip().lower()
    if not _HEX40_RE.fullmatch(rec_sha) or rec_sha != head_sha:
        return None, "author_record_head_sha_mismatch"
    call_id, lane, run_err = _validate_run_fields(obj, sender)
    if run_err:
        return None, run_err
    return {
        "principal": GITHUB_LOGIN_TO_PRINCIPAL.get(sender.casefold(), sender),
        "sender_id": sender,
        "call_id": call_id,
        "lane": lane,
        "head_sha": rec_sha,
    }, ""


def _validate_author_row(
    row: dict[str, Any], *, repo_slug: str, pr_number: int, head_sha: str,
) -> tuple[dict[str, str] | None, str]:
    sender, env_err = _check_author_envelope(row, repo_slug, pr_number)
    if env_err:
        return None, env_err
    return _parse_author_payload(row.get("body"), sender, repo_slug, pr_number, head_sha)


def extract_verified_author_record(
    rows: Iterable[dict[str, Any]],
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
) -> tuple[dict[str, str] | None, str]:
    """Verify and return the unique matching builder author record for (repo_slug, pr_number, head_sha)."""
    clean_sha = str(head_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean_sha):
        return None, "author_record_invalid_head_sha"
    matched: list[dict[str, str]] = []
    last_err = "author_record_missing"
    for row in rows:
        if not isinstance(row, dict):
            continue
        rec, err = _validate_author_row(row, repo_slug=repo_slug, pr_number=pr_number, head_sha=clean_sha)
        if rec is not None:
            matched.append(rec)
        elif err != "author_record_head_sha_mismatch" or last_err == "author_record_missing":
            last_err = err
    if not matched:
        return None, last_err
    first = matched[0]
    for other in matched[1:]:
        if (other["principal"].casefold(), other["call_id"], other["lane"]) != (
            first["principal"].casefold(), first["call_id"], first["lane"],
        ):
            return None, "author_record_conflict"
    return first, ""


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
) -> tuple[str, str]:
    """Resolve non-bot author principal from verified builder record or mapped GitHub login; never trust bare caller_origin."""
    mapped_login = _map_non_bot_login(github_login)
    if caller_origin and _map_non_bot_login(caller_origin) == "" and str(caller_origin).strip().lower() in BOT_SUBMITTER_LOGINS:
        return "", "author_identity_missing"
    rec: dict[str, str] | None = None
    rec_err = "author_record_missing"
    if author_rows is not None:
        rec, rec_err = extract_verified_author_record(
            author_rows, repo_slug=repo_slug, pr_number=pr_number, head_sha=head_sha,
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
