"""Shared author provenance: builder SQLite+patch binding, plus Architect-accepted handmade-no-run record."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .two_key_gate import BOT_SUBMITTER_LOGINS, GITHUB_LOGIN_TO_PRINCIPAL

AUTHOR_RECORD_SCHEMA = "sov-qa.author-record/1"
HANDMADE_RECORD_SCHEMA = "sov-qa.handmade-author-record/1"
HANDMADE_ACCEPT_SCHEMA = "sov-qa.handmade-accept/1"
AUTHOR_RECORD_RECIPIENT = "sovworks-review"
ALLOWED_BUILDER_SENDERS = frozenset({"sovworks-author"})
ALLOWED_HANDMADE_ACCEPTERS = frozenset({"sovworks_architect"})
NON_BUILD_CALLERS = frozenset({"sovworks-review"})
DEFAULT_AGENT_LEDGER_PATH = "/var/lib/sovworks/agent/ledger.sqlite"
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def author_record_ref_id(repo_slug: str, pr_number: int) -> str:
    return f"author-record:{repo_slug}#{int(pr_number)}"


def handmade_accept_ref_id(repo_slug: str, pr_number: int) -> str:
    return f"handmade-accept:{repo_slug}#{int(pr_number)}"


def record_author_provenance(
    agile: Any, *, repo_slug: str, pr_number: int, head_sha: str, call_id: str, lane: str,
    story_id: str = "", patch_sha256: str = "",
) -> dict[str, Any]:
    """Post an author-record/1 handoff from the builder binding repo/PR/head/call_id/lane/patch_sha256."""
    clean_sha, clean_call, clean_lane = str(head_sha or "").strip().lower(), str(call_id or "").strip(), str(lane or "").strip()
    clean_patch = str(patch_sha256 or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean_sha):
        raise ValueError("author_record_invalid_head_sha")
    if not clean_call:
        raise ValueError("author_record_missing_call_id")
    if not clean_lane:
        raise ValueError("author_record_missing_lane")
    if not _HEX64_RE.fullmatch(clean_patch):
        raise ValueError("author_record_invalid_patch_sha256")
    payload = {
        "schema": AUTHOR_RECORD_SCHEMA, "repo": str(repo_slug).strip(), "pr_number": int(pr_number),
        "head_sha": clean_sha, "call_id": clean_call, "lane": clean_lane,
        "patch_sha256": clean_patch, "story_id": str(story_id or "").strip(),
    }
    return agile.rpc(
        "post_handoff", recipient=AUTHOR_RECORD_RECIPIENT,
        topic=f"Author record: {repo_slug}#{int(pr_number)} ({clean_sha[:12]})",
        body=json.dumps(payload, sort_keys=True, separators=(",", ":")),
        ref_id=author_record_ref_id(repo_slug, int(pr_number)),
    )


def _check_artifact_patch(con: sqlite3.Connection, call_id: str, expected_patch_sha: str) -> str:
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    if "run_workspace_artifacts" not in tables:
        return "author_run_artifact_missing"
    row = con.execute("SELECT patch_sha256, patch FROM run_workspace_artifacts WHERE run_id = ?", (call_id,)).fetchone()
    if row is None:
        return "author_run_artifact_missing"
    stored_sha = str(row[0] or "").strip().lower()
    actual_sha = stored_sha if _HEX64_RE.fullmatch(stored_sha) else (
        hashlib.sha256(str(row[1]).encode("utf-8")).hexdigest() if isinstance(row[1], str) and row[1] else ""
    )
    if not actual_sha:
        return "author_run_artifact_missing"
    return "" if actual_sha == expected_patch_sha else "author_run_patch_mismatch"


def _lookup_agent_run(
    agent_ledger_path: str | Path, call_id: str, repo_slug: str, expected_patch_sha: str,
) -> tuple[dict[str, str] | None, str]:
    path = Path(agent_ledger_path)
    if not path.is_file():
        return None, "author_run_ledger_unavailable"
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5.0)
        try:
            row = con.execute("SELECT id, caller, family, lane_key, state, target_repo FROM runs WHERE id = ?", (call_id,)).fetchone()
            art_err = _check_artifact_patch(con, call_id, expected_patch_sha) if row is not None else ""
        finally:
            con.close()
    except sqlite3.Error:
        return None, "author_run_ledger_unavailable"
    if row is None:
        return None, "author_run_not_found"
    run_id, caller, family, lane_key, state, target_repo = (str(x or "").strip() for x in row)
    if state.lower() != "done":
        return None, f"author_run_not_done:{state}"
    if caller.casefold() in NON_BUILD_CALLERS:
        return None, "author_run_not_a_build"
    if target_repo and target_repo not in (repo_slug, repo_slug.split("/", 1)[-1]):
        return None, "author_run_repo_mismatch"
    if art_err:
        return None, art_err
    actual_lane = family or lane_key
    if not caller or not actual_lane:
        return None, "author_run_missing_provenance"
    return {
        "call_id": run_id, "origin_principal": GITHUB_LOGIN_TO_PRINCIPAL.get(caller.casefold(), caller),
        "lane": actual_lane, "family": family, "lane_key": lane_key,
    }, ""


def _parse_builder_payload(raw_body: Any, repo_slug: str, pr_number: int, head_sha: str) -> tuple[dict[str, str] | None, str]:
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
    call_id, lane = str(obj.get("call_id") or "").strip(), str(obj.get("lane") or "").strip()
    patch_sha = str(obj.get("patch_sha256") or "").strip().lower()
    if not call_id or not lane or not _HEX64_RE.fullmatch(patch_sha):
        return None, "author_record_missing_run_fields"
    return {"call_id": call_id, "lane": lane, "head_sha": rec_sha, "patch_sha256": patch_sha}, ""


def _parse_handmade_row(row: dict[str, Any], repo_slug: str, pr_number: int, clean_sha: str) -> dict[str, str] | None:
    sender = row.get("sender_id")
    if not isinstance(sender, str) or not sender or sender.casefold() in BOT_SUBMITTER_LOGINS or sender in ALLOWED_BUILDER_SENDERS:
        return None
    if row.get("recipient") != AUTHOR_RECORD_RECIPIENT or row.get("ref_id") != author_record_ref_id(repo_slug, pr_number):
        return None
    try:
        obj = json.loads(str(row.get("body") or ""))
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict) or obj.get("schema") != HANDMADE_RECORD_SCHEMA or obj.get("mode") != "handmade_no_run":
        return None
    if obj.get("repo") != repo_slug or type(obj.get("pr_number")) is not int or obj.get("pr_number") != int(pr_number):
        return None
    if str(obj.get("head_sha") or "").strip().lower() != clean_sha:
        return None
    return {"principal": GITHUB_LOGIN_TO_PRINCIPAL.get(sender.casefold(), sender), "sender_id": sender, "head_sha": clean_sha, "mode": "handmade_no_run"}


def _has_architect_handmade_accept(rows: Iterable[dict[str, Any]], *, repo_slug: str, pr_number: int, head_sha: str, maker: str) -> bool:
    ref_id = handmade_accept_ref_id(repo_slug, pr_number)
    for row in rows:
        if not isinstance(row, dict) or row.get("sender_id") not in ALLOWED_HANDMADE_ACCEPTERS:
            continue
        if row.get("recipient") != AUTHOR_RECORD_RECIPIENT or row.get("ref_id") != ref_id:
            continue
        try:
            obj = json.loads(str(row.get("body") or ""))
        except (ValueError, TypeError):
            continue
        if (
            isinstance(obj, dict) and obj.get("schema") == HANDMADE_ACCEPT_SCHEMA
            and obj.get("repo") == repo_slug and obj.get("pr_number") == int(pr_number)
            and str(obj.get("head_sha") or "").strip().lower() == head_sha
            and str(obj.get("maker") or "").strip().casefold() == maker.casefold()
        ):
            return True
    return False


def _collect_builder_records(rows: Iterable[dict[str, Any]], repo_slug: str, pr_number: int, clean_sha: str) -> tuple[list[dict[str, str]], list[dict[str, str]], str]:
    ref_id = author_record_ref_id(repo_slug, pr_number)
    matched, handmade, last_err = [], [], "author_record_missing"
    for row in rows:
        if not isinstance(row, dict):
            continue
        sender = row.get("sender_id")
        if not isinstance(sender, str) or sender not in ALLOWED_BUILDER_SENDERS:
            hm = _parse_handmade_row(row, repo_slug, pr_number, clean_sha)
            if hm is not None:
                handmade.append(hm)
            else:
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
    return matched, handmade, last_err


def _unique_builder_record(matched: list[dict[str, str]]) -> dict[str, str] | None:
    first = matched[0]
    key = (first["call_id"], first["lane"], first["patch_sha256"])
    return None if any((o["call_id"], o["lane"], o["patch_sha256"]) != key for o in matched[1:]) else first


def extract_verified_author_record(
    rows: Iterable[dict[str, Any]], *, repo_slug: str, pr_number: int, head_sha: str,
    agent_ledger_path: str | Path | None = None, accept_rows: Iterable[dict[str, Any]] | None = None,
) -> tuple[dict[str, str] | None, str]:
    """Verify builder record (call_id + lane + patch_sha256) OR Architect-accepted handmade-no-run record."""
    clean_sha = str(head_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean_sha):
        return None, "author_record_invalid_head_sha"
    matched, handmade, last_err = _collect_builder_records(rows, repo_slug, pr_number, clean_sha)
    if matched:
        first = _unique_builder_record(matched)
        if first is None:
            return None, "author_record_conflict"
        ledger_path = DEFAULT_AGENT_LEDGER_PATH if agent_ledger_path is None else agent_ledger_path
        run_info, run_err = _lookup_agent_run(ledger_path, first["call_id"], repo_slug, first["patch_sha256"])
        if run_info is None:
            return None, run_err
        if first["lane"].casefold() not in {run_info["family"].casefold(), run_info["lane_key"].casefold(), run_info["lane"].casefold()}:
            return None, "author_record_lane_mismatch"
        return {"principal": run_info["origin_principal"], "sender_id": "sovworks-author", "call_id": run_info["call_id"], "lane": run_info["lane"], "head_sha": first["head_sha"], "patch_sha256": first["patch_sha256"]}, ""
    if len(handmade) == 1:
        maker = handmade[0]["sender_id"]
        if accept_rows is not None and _has_architect_handmade_accept(accept_rows, repo_slug=repo_slug, pr_number=pr_number, head_sha=clean_sha, maker=maker):
            return handmade[0], ""
        return None, "handmade_accept_missing"
    return None, ("author_record_conflict" if len(handmade) > 1 else last_err)


def _map_non_bot_login(raw: str) -> str:
    clean = str(raw or "").strip().lower()
    return "" if (not clean or clean in BOT_SUBMITTER_LOGINS) else GITHUB_LOGIN_TO_PRINCIPAL.get(clean, "")


def _check_caller_confirmation(principal: str, caller_origin: str) -> str:
    clean_caller = str(caller_origin or "").strip()
    if not clean_caller:
        return ""
    mapped_caller = GITHUB_LOGIN_TO_PRINCIPAL.get(clean_caller.casefold(), clean_caller)
    if mapped_caller.casefold() in BOT_SUBMITTER_LOGINS:
        return "author_identity_missing"
    return "author_identity_conflict" if principal.casefold() != mapped_caller.casefold() else ""


def resolve_verified_author_principal(
    *, github_login: str, repo_slug: str, pr_number: int, head_sha: str,
    author_rows: Iterable[dict[str, Any]] | None = None, caller_origin: str = "",
    agent_ledger_path: str | Path | None = None, accept_rows: Iterable[dict[str, Any]] | None = None,
) -> tuple[str, str]:
    """Resolve non-bot author principal from verified builder/handmade record or mapped GitHub login."""
    mapped_login = _map_non_bot_login(github_login)
    if caller_origin and str(caller_origin).strip().lower() in BOT_SUBMITTER_LOGINS:
        return "", "author_identity_missing"
    rec, rec_err = None, "author_record_missing"
    if author_rows is not None:
        rec, rec_err = extract_verified_author_record(
            author_rows, repo_slug=repo_slug, pr_number=pr_number, head_sha=head_sha,
            agent_ledger_path=agent_ledger_path, accept_rows=accept_rows,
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
