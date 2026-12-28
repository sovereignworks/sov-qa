"""Signed Architect release for seat_recovery_exhausted holds with zero calls/seats/dissent + pre-flight check."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .http_util import validate_sha
from .review import (
    _all_alias_keys,
    _load_ledger,
    _load_task_entry,
    _review_file_lock,
    _save_ledger,
    _store_aliased_entry,
)

SEAT_RELEASE_SCHEMA = "sov-qa.seat-release/1"
SEAT_RELEASE_ACTION = "RELEASE_SEAT_RECOVERY_HOLD"
SEAT_RELEASE_RECIPIENT = "sovworks-review"
ALLOWED_RELEASE_REASON = "seat_recovery_exhausted"
ALLOWED_ADJUDICATORS = frozenset({"sovworks_architect"})
_RECEIPT_KEYS = frozenset({
    "schema", "action", "repo", "pr_number", "head_sha", "base_sha", "reason", "round_number",
})


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_json_key:{k}")
        out[k] = v
    return out


def _fail(reason: str) -> dict[str, Any]:
    return {"ok": False, "released": False, "reason": reason}


def check_independent_reviewer_available(
    *,
    author_family: str,
    candidate_families: Iterable[str],
    family_health: dict[str, bool],
) -> tuple[bool, str]:
    """Pre-flight check before opening a review round so a 503 never consumes a round."""
    author = str(author_family or "").strip().lower()
    for fam_raw in candidate_families:
        fam = str(fam_raw or "").strip().lower()
        if not fam or fam == author:
            continue
        if family_health.get(fam) is True:
            return True, fam
    return False, "no_independent_reviewer_available"


def _validate_receipt_payload(
    body: str, *, repo_slug: str, pr_number: int, head_sha: str, base_sha: str,
) -> tuple[dict[str, Any] | None, str]:
    try:
        obj = json.loads(body, object_pairs_hook=_no_dup_keys)
    except ValueError:
        return None, "seat_release_invalid_json"
    if not isinstance(obj, dict) or set(obj) != _RECEIPT_KEYS:
        return None, "seat_release_keys_mismatch"
    if obj["schema"] != SEAT_RELEASE_SCHEMA or obj["action"] != SEAT_RELEASE_ACTION:
        return None, "seat_release_schema_invalid"
    if obj["reason"] != ALLOWED_RELEASE_REASON:
        return None, f"seat_release_reason_ineligible:{obj['reason']}"
    if obj["repo"] != repo_slug or type(obj["pr_number"]) is not int or obj["pr_number"] != pr_number:
        return None, "seat_release_target_mismatch"
    if str(obj["head_sha"]).lower() != head_sha or str(obj["base_sha"]).lower() != base_sha:
        return None, "seat_release_head_sha_or_base_mismatch"
    if type(obj["round_number"]) is not int or obj["round_number"] < 1:
        return None, "seat_release_round_invalid"
    return obj, ""


def _fetch_and_verify_receipt(
    agile: Any, *, repo_slug: str, pr_number: int, head_sha: str, base_sha: str, handoff_id: str,
) -> tuple[dict[str, Any] | None, str, str]:
    if agile is None or not handoff_id:
        return None, "", "seat_release_provenance_missing"
    ref_id = f"seat-release:{repo_slug}#{pr_number}"
    try:
        rows = agile.rpc("list_handoffs", recipient=SEAT_RELEASE_RECIPIENT, ref_id=ref_id, limit=100)
    except Exception:  # noqa: BLE001 - fail closed when authenticated Agile cannot be queried
        return None, "", "seat_release_provenance_unavailable"
    if not isinstance(rows, list):
        return None, "", "seat_release_provenance_unverified"
    match = next((r for r in rows if isinstance(r, dict) and str(r.get("id") or "") == handoff_id), None)
    if match is None:
        return None, "", "seat_release_receipt_not_found"
    if str(match.get("sender_id") or "").strip() not in ALLOWED_ADJUDICATORS:
        return None, "", "untrusted_seat_release_sender"
    if str(match.get("recipient") or "").strip() != SEAT_RELEASE_RECIPIENT or str(match.get("ref_id") or "").strip() != ref_id:
        return None, "", "seat_release_envelope_mismatch"
    body = str(match.get("body") or "")
    obj, err = _validate_receipt_payload(body, repo_slug=repo_slug, pr_number=pr_number, head_sha=head_sha, base_sha=base_sha)
    if obj is None:
        return None, "", err
    return obj, hashlib.sha256(body.encode("utf-8")).hexdigest(), ""


def _check_entry_no_prior_work(
    prev: dict[str, Any], *, expected_round: int, agent_runs_for_pr: list[dict[str, Any]] | None,
) -> str:
    if prev.get("call_id") is not None or "in_progress_head_sha" in prev or "reserved_at" in prev:
        return "call_reserved_or_sent"
    if agent_runs_for_pr is None or len(agent_runs_for_pr) > 0:
        return "agent_run_present_or_unknown"
    if prev.get("finished_seats") or prev.get("dissent_history"):
        return "dissent_or_finished_seat_present"
    if int(prev.get("in_progress_round") or 0) != expected_round:
        return "round_number_mismatch"
    return ""


def _check_entry_clean_for_release(
    prev: dict[str, Any], *, head_sha: str, base_sha: str, handoff_id: str,
    expected_round: int, agent_runs_for_pr: list[dict[str, Any]] | None,
) -> str:
    if not prev:
        return "ledger_entry_missing"
    prior_hist = prev.get("seat_release_history") or []
    if any(isinstance(rec, dict) and rec.get("handoff_id") == handoff_id for rec in prior_hist):
        return "seat_release_receipt_already_used"
    if prev.get("status") != "awaiting_architect_decision":
        return f"ledger_status_ineligible:{prev.get('status')}"
    dec = prev.get("architect_decision")
    reason = dec.get("reason") if isinstance(dec, dict) else None
    if reason != ALLOWED_RELEASE_REASON:
        return f"ledger_hold_ineligible:{reason}"
    if str(dec.get("head_sha") or "").lower() != head_sha or str(prev.get("base_sha") or "").lower() != base_sha:
        return "ledger_head_sha_or_base_mismatch"
    return _check_entry_no_prior_work(prev, expected_round=expected_round, agent_runs_for_pr=agent_runs_for_pr)


def release_seat_recovery_hold(
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    handoff_id: str,
    agile: Any,
    ledger_path: str | Path,
    agent_runs_for_pr: list[dict[str, Any]] | None,
    task_key: str | None = None,
) -> dict[str, Any]:
    """Release a seat_recovery_exhausted hold ONLY with a signed Architect receipt and proven zero calls/dissent."""
    try:
        clean_head = validate_sha(head_sha)
        clean_base = validate_sha(base_sha)
    except ValueError:
        return _fail("invalid_head_sha_or_base")
    receipt, body_sha, rec_err = _fetch_and_verify_receipt(
        agile, repo_slug=repo_slug, pr_number=int(pr_number),
        head_sha=clean_head, base_sha=clean_base, handoff_id=str(handoff_id or "").strip(),
    )
    if receipt is None:
        return _fail(rec_err)
    pr_key = f"{repo_slug}#{int(pr_number)}"
    resolved_tk = str(task_key or pr_key).strip()
    ledger_file = Path(ledger_path)
    with _review_file_lock(ledger_file):
        ledger = _load_ledger(ledger_file)
        prev = _load_task_entry(ledger, resolved_tk, pr_key)
        entry_err = _check_entry_clean_for_release(
            prev, head_sha=clean_head, base_sha=clean_base, handoff_id=handoff_id,
            expected_round=int(receipt["round_number"]), agent_runs_for_pr=agent_runs_for_pr,
        )
        if entry_err:
            return _fail(entry_err)
        now = datetime.now(UTC).isoformat()
        archived = list(prev.get("archived_architect_decisions") or [])
        archived.append({**prev["architect_decision"], "released_by": "sovworks_architect", "released_at": now, "handoff_id": handoff_id})
        release_rec = {
            "handoff_id": handoff_id,
            "handoff_body_sha256": body_sha,
            "head_sha": clean_head,
            "base_sha": clean_base,
            "reason": ALLOWED_RELEASE_REASON,
            "round_number": int(receipt["round_number"]),
            "released_at": now,
        }
        updated = {
            **prev,
            "status": "pending_seat_recovery",
            "in_progress_round": int(receipt["round_number"]),
            "archived_architect_decisions": archived,
            "seat_release_history": [*list(prev.get("seat_release_history") or []), release_rec],
            "alias_keys": sorted(_all_alias_keys(ledger, resolved_tk, pr_key)),
        }
        updated.pop("architect_decision", None)
        _store_aliased_entry(ledger, resolved_tk, pr_key, updated)
        _save_ledger(ledger_file, ledger)
    return {
        "ok": True,
        "released": True,
        "repo": repo_slug,
        "pr_number": int(pr_number),
        "head_sha": clean_head,
        "base_sha": clean_base,
        "round_number": int(receipt["round_number"]),
        "handoff_id": handoff_id,
    }
