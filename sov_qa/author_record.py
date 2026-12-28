"""Shared author provenance: builder attestation+patch binding, plus Architect-accepted handmade-no-run record."""
from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable
from typing import Any

from .two_key_gate import BOT_SUBMITTER_LOGINS, GITHUB_LOGIN_TO_PRINCIPAL

AUTHOR_RECORD_SCHEMA = "sov-qa.author-record/1"
HANDMADE_RECORD_SCHEMA = "sov-qa.handmade-author-record/1"
HANDMADE_ACCEPT_SCHEMA = "sov-qa.handmade-accept/1"
AUTHOR_RECORD_RECIPIENT = "sovworks-review"
ALLOWED_BUILDER_SENDERS = frozenset({"sovworks-author"})
ALLOWED_HANDMADE_ACCEPTERS = frozenset({"sovworks_architect"})
NON_BUILD_CALLERS = frozenset({"sovworks-review"})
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


def _strip_field(val: Any) -> str:
    return str(val or "").strip()


def _validate_attestation_fields(
    att: dict[str, Any], call_id: str, repo_slug: str, expected_patch_sha: str,
) -> tuple[dict[str, str] | None, str]:
    run_id = _strip_field(att.get("id"))
    caller = _strip_field(att.get("caller"))
    family = _strip_field(att.get("family"))
    lane_key = _strip_field(att.get("lane") or att.get("lane_key"))
    state = _strip_field(att.get("state"))
    target_repo = _strip_field(att.get("target_repo"))
    patch_sha = _strip_field(att.get("patch_sha256") or att.get("workspace_patch_sha256")).lower()
    if state.lower() != "done":
        return None, f"author_run_not_done:{state}"
    if caller.casefold() in NON_BUILD_CALLERS:
        return None, "author_run_not_a_build"
    if target_repo and target_repo not in (repo_slug, repo_slug.split("/", 1)[-1]):
        return None, "author_run_repo_mismatch"
    if not _HEX64_RE.fullmatch(patch_sha):
        return None, "author_run_artifact_missing"
    if patch_sha != expected_patch_sha:
        return None, "author_run_patch_mismatch"
    actual_lane = family or lane_key
    if not caller or not actual_lane:
        return None, "author_run_missing_provenance"
    return {
        "call_id": run_id or call_id,
        "origin_principal": GITHUB_LOGIN_TO_PRINCIPAL.get(caller.casefold(), caller),
        "lane": actual_lane, "family": family, "lane_key": lane_key,
        "patch_sha256": patch_sha,
    }, ""


def _lookup_agent_run(
    agent: Any, call_id: str, repo_slug: str, expected_patch_sha: str,
) -> tuple[dict[str, str] | None, str]:
    if agent is None or not hasattr(agent, "get_attestation"):
        return None, "author_run_ledger_unavailable"
    try:
        att = agent.get_attestation(call_id)
    except Exception:  # noqa: BLE001 - fail closed when attestation endpoint cannot be queried
        return None, "author_run_ledger_unavailable"
    if not isinstance(att, dict) or not att:
        return None, "author_run_not_found"
    return _validate_attestation_fields(att, call_id, repo_slug, expected_patch_sha)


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


def _classify_author_row(
    row: dict[str, Any], repo_slug: str, pr_number: int, clean_sha: str, ref_id: str,
) -> tuple[str, dict[str, str] | None, str]:
    sender = row.get("sender_id")
    if not isinstance(sender, str) or sender not in ALLOWED_BUILDER_SENDERS:
        hm = _parse_handmade_row(row, repo_slug, pr_number, clean_sha)
        if hm is not None:
            return "handmade", hm, ""
        print(f"author_record_foreign_sender_ignored:{repo_slug}#{pr_number}:{sender!r}", file=sys.stderr)
        return "skip", None, ""
    if row.get("recipient") != AUTHOR_RECORD_RECIPIENT or row.get("ref_id") != ref_id:
        return "err", None, "author_record_envelope_mismatch"
    rec, err = _parse_builder_payload(row.get("body"), repo_slug, pr_number, clean_sha)
    return ("builder", rec, "") if rec is not None else ("err", None, err)


def _collect_builder_records(rows: Iterable[dict[str, Any]], repo_slug: str, pr_number: int, clean_sha: str) -> tuple[list[dict[str, str]], list[dict[str, str]], str]:
    ref_id = author_record_ref_id(repo_slug, pr_number)
    matched: list[dict[str, str]] = []
    handmade: list[dict[str, str]] = []
    last_err = "author_record_missing"
    for row in rows:
        if not isinstance(row, dict):
            continue
        kind, payload, err = _classify_author_row(row, repo_slug, pr_number, clean_sha, ref_id)
        if kind == "builder" and payload is not None:
            matched.append(payload)
        elif kind == "handmade" and payload is not None:
            handmade.append(payload)
        elif kind == "err" and (err != "author_record_head_sha_mismatch" or last_err == "author_record_missing"):
            last_err = err
    return matched, handmade, last_err


def _unique_builder_record(matched: list[dict[str, str]]) -> dict[str, str] | None:
    first = matched[0]
    key = (first["call_id"], first["lane"], first["patch_sha256"])
    return None if any((o["call_id"], o["lane"], o["patch_sha256"]) != key for o in matched[1:]) else first


def _verify_builder_match(
    matched: list[dict[str, str]], *, repo_slug: str, agent: Any, actual_head_patch_sha256: str = "",
) -> tuple[dict[str, str] | None, str]:
    first = _unique_builder_record(matched)
    if first is None:
        return None, "author_record_conflict"
    run_info, run_err = _lookup_agent_run(agent, first["call_id"], repo_slug, first["patch_sha256"])
    if run_info is None:
        return None, run_err
    allowed_lanes = {run_info["family"].casefold(), run_info["lane_key"].casefold(), run_info["lane"].casefold()}
    if first["lane"].casefold() not in allowed_lanes:
        return None, "author_record_lane_mismatch"
    clean_actual = str(actual_head_patch_sha256 or "").strip().lower()
    if not _HEX64_RE.fullmatch(clean_actual):
        return None, "author_head_patch_unverified"
    if clean_actual != run_info["patch_sha256"]:
        return None, "author_head_patch_mismatch"
    return {
        "principal": run_info["origin_principal"], "sender_id": "sovworks-author",
        "call_id": run_info["call_id"], "lane": run_info["lane"],
        "head_sha": first["head_sha"], "patch_sha256": run_info["patch_sha256"],
    }, ""


def extract_verified_author_record(
    rows: Iterable[dict[str, Any]], *, repo_slug: str, pr_number: int, head_sha: str,
    agent: Any = None, accept_rows: Iterable[dict[str, Any]] | None = None,
    actual_head_patch_sha256: str = "",
) -> tuple[dict[str, str] | None, str]:
    """Verify builder record via attestation endpoint + independent head diff SHA, OR handmade-no-run accept."""
    clean_sha = str(head_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean_sha):
        return None, "author_record_invalid_head_sha"
    matched, handmade, last_err = _collect_builder_records(rows, repo_slug, pr_number, clean_sha)
    if matched:
        return _verify_builder_match(matched, repo_slug=repo_slug, agent=agent, actual_head_patch_sha256=actual_head_patch_sha256)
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
    agent: Any = None, accept_rows: Iterable[dict[str, Any]] | None = None,
    actual_head_patch_sha256: str = "",
) -> tuple[str, str]:
    """Resolve non-bot author principal from verified builder/handmade record or mapped GitHub login."""
    mapped_login = _map_non_bot_login(github_login)
    if caller_origin and str(caller_origin).strip().lower() in BOT_SUBMITTER_LOGINS:
        return "", "author_identity_missing"
    rec, rec_err = None, "author_record_missing"
    if author_rows is not None:
        rec, rec_err = extract_verified_author_record(
            author_rows, repo_slug=repo_slug, pr_number=pr_number, head_sha=head_sha,
            agent=agent, accept_rows=accept_rows, actual_head_patch_sha256=actual_head_patch_sha256,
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
