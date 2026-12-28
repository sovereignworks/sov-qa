"""Signed Architect release for seat_recovery_exhausted holds via narrow read-only sov-agent metadata endpoint."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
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
REVIEWER_CALLER = "sovworks-review"
ALLOWED_RELEASE_REASON = "seat_recovery_exhausted"
ALLOWED_ADJUDICATORS = frozenset({"sovworks_architect"})
_SAFE_DEAD_STATES = frozenset({"failed", "cancelled"})
_BLOCKING_SEAT_STATUSES = frozenset({"in_flight", "idempotency_hold", "completed", "done", "approved", "rejected"})
_REQUIRED_RECEIPT_KEYS = frozenset({
    "schema", "action", "repo", "pr_number", "head_sha", "base_sha", "reason", "round_number",
})
_OPTIONAL_RECEIPT_KEYS = frozenset({"cleared_run_ids", "round_started_at"})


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
    *, author_family: str, candidate_families: Iterable[str], family_health: dict[str, bool],
) -> tuple[bool, str]:
    """Pre-flight check before opening a review round so a 503 never consumes a round."""
    author = str(author_family or "").strip().lower()
    for fam_raw in candidate_families:
        fam = str(fam_raw or "").strip().lower()
        if fam and fam != author and family_health.get(fam) is True:
            return True, fam
    return False, "no_independent_reviewer_available"


def _parse_iso_ts(raw: Any) -> float | None:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool) and math.isfinite(float(raw)):
        return float(raw)
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return (dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)).timestamp()


def _extract_round_window(
    prev: dict[str, Any], *, fallback_start_raw: Any = None,
) -> tuple[float | None, float | None]:
    ledger_start = prev.get("round_started_at") or prev.get("in_progress_started_at")
    start_ts = _parse_iso_ts(ledger_start if ledger_start is not None else fallback_start_raw)
    raw_dec = prev.get("architect_decision")
    dec = raw_dec if isinstance(raw_dec, dict) else {}
    end_ts = _parse_iso_ts(prev.get("updated_at") or dec.get("recorded_at"))
    if start_ts is None or end_ts is None or start_ts > end_ts:
        return None, None
    return start_ts, end_ts


def _validate_cleared_run_ids(raw: Any) -> tuple[list[str] | None, str]:
    if not isinstance(raw, list) or any(not isinstance(item, str) or not item.strip() for item in raw):
        return None, "seat_release_cleared_run_ids_invalid"
    cleaned = [item.strip() for item in raw]
    if len(set(cleaned)) != len(cleaned):
        return None, "seat_release_cleared_run_ids_invalid"
    return cleaned, ""


def _check_receipt_fields(
    obj: dict[str, Any], *, repo_slug: str, pr_number: int, head_sha: str, base_sha: str,
) -> str:
    if obj["schema"] != SEAT_RELEASE_SCHEMA or obj["action"] != SEAT_RELEASE_ACTION:
        return "seat_release_schema_invalid"
    if obj["reason"] != ALLOWED_RELEASE_REASON:
        return f"seat_release_reason_ineligible:{obj['reason']}"
    if obj["repo"] != repo_slug or type(obj["pr_number"]) is not int or obj["pr_number"] != pr_number:
        return "seat_release_target_mismatch"
    if str(obj["head_sha"]).lower() != head_sha or str(obj["base_sha"]).lower() != base_sha:
        return "seat_release_head_sha_or_base_mismatch"
    if type(obj["round_number"]) is not int or obj["round_number"] < 1:
        return "seat_release_round_invalid"
    return ""


def _validate_receipt_payload(
    body: str, *, repo_slug: str, pr_number: int, head_sha: str, base_sha: str,
) -> tuple[dict[str, Any] | None, str]:
    try:
        obj = json.loads(body, object_pairs_hook=_no_dup_keys)
    except ValueError:
        return None, "seat_release_invalid_json"
    if not isinstance(obj, dict):
        return None, "seat_release_keys_mismatch"
    keys = set(obj)
    if not _REQUIRED_RECEIPT_KEYS.issubset(keys) or (keys - _REQUIRED_RECEIPT_KEYS - _OPTIONAL_RECEIPT_KEYS):
        return None, "seat_release_keys_mismatch"
    field_err = _check_receipt_fields(obj, repo_slug=repo_slug, pr_number=pr_number, head_sha=head_sha, base_sha=base_sha)
    if field_err:
        return None, field_err
    if "cleared_run_ids" in obj:
        cleared, err = _validate_cleared_run_ids(obj["cleared_run_ids"])
        if cleared is None:
            return None, err
        obj["cleared_run_ids"] = cleared
    if "round_started_at" in obj and _parse_iso_ts(obj["round_started_at"]) is None:
        return None, "seat_release_round_started_at_invalid"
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


def _key_matches_round(key: str, exact_prefix: str, short_prefix: str) -> bool:
    return key == short_prefix or key.startswith((exact_prefix, short_prefix + ":"))


def _classify_metadata_row(
    row: dict[str, Any], *, exact_prefix: str, short_prefix: str,
    window_start_ts: float, window_end_ts: float, cleared_ids: frozenset[str],
) -> tuple[str, str]:
    if str(row.get("caller") or "").strip() != REVIEWER_CALLER:
        return "", ""
    st = str(row.get("state") or "").strip().lower()
    if st in _SAFE_DEAD_STATES:
        return "", ""
    run_id = str(row.get("id") or "").strip()
    key = str(row.get("idempotency_key") or "").strip()
    if key:
        return ("blocking", f"{run_id}:{st}") if _key_matches_round(key, exact_prefix, short_prefix) else ("", "")
    if run_id in cleared_ids:
        return "", ""
    ts = float(row.get("created_at") or 0.0)
    return ("untagged", f"{run_id}:{st}") if window_start_ts <= ts <= window_end_ts else ("", "")


def _classify_metadata_runs(
    runs: list[dict[str, Any]], *, exact_prefix: str, short_prefix: str,
    window_start_ts: float, window_end_ts: float, cleared_run_ids: Iterable[str] = (),
) -> str:
    cleared = frozenset(str(cid).strip() for cid in cleared_run_ids if str(cid).strip())
    blocking: list[str] = []
    untagged: list[str] = []
    for row in runs:
        if not isinstance(row, dict):
            return "agent_metadata_malformed"
        kind, label = _classify_metadata_row(
            row, exact_prefix=exact_prefix, short_prefix=short_prefix,
            window_start_ts=window_start_ts, window_end_ts=window_end_ts, cleared_ids=cleared,
        )
        if kind == "blocking":
            blocking.append(label)
        elif kind == "untagged":
            untagged.append(label)
    if blocking:
        return f"agent_run_present:{','.join(blocking)}"
    if untagged:
        return f"agent_run_correlation_uncertain:{','.join(untagged[:5])}"
    return ""


def _check_agent_metadata_no_runs(
    agent: Any,
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    round_number: int,
    window_start_ts: float,
    window_end_ts: float,
    query_end_ts: float | None = None,
    cleared_run_ids: Iterable[str] = (),
) -> str:
    if agent is None or not hasattr(agent, "list_runs_metadata"):
        return "agent_metadata_unavailable"
    effective_query_end = max(window_end_ts, datetime.now(UTC).timestamp() if query_end_ts is None else query_end_ts)
    try:
        resp = agent.list_runs_metadata(
            caller=REVIEWER_CALLER,
            repo=repo_slug,
            window_start_ts=window_start_ts,
            window_end_ts=effective_query_end,
        )
    except Exception:  # noqa: BLE001 - fail closed when metadata endpoint cannot be read
        return "agent_metadata_unavailable"
    if not isinstance(resp, dict) or not resp.get("ok"):
        return "agent_metadata_unavailable"
    if resp.get("truncated") is True or resp.get("complete") is not True:
        return "agent_metadata_truncated"
    runs = resp.get("runs")
    if not isinstance(runs, list):
        return "agent_metadata_malformed"
    exact_prefix = f"review:{repo_slug}#{pr_number}:{head_sha}:r{round_number}:"
    short_prefix = f"review:{repo_slug}#{pr_number}:r{round_number}"
    return _classify_metadata_runs(
        runs, exact_prefix=exact_prefix, short_prefix=short_prefix,
        window_start_ts=window_start_ts, window_end_ts=window_end_ts, cleared_run_ids=cleared_run_ids,
    )


def _check_seats_clean(sr: dict[str, Any]) -> str:
    seats = sr.get("seats")
    if not isinstance(seats, dict):
        return "seat_recovery_seats_invalid"
    for idx, seat in seats.items():
        if not isinstance(seat, dict):
            return f"seat_recovery_seat_invalid:{idx}"
        if seat.get("call_id") is not None:
            return f"seat_call_in_flight_or_sent:{idx}"
        st = str(seat.get("status") or "").strip().lower()
        if st in _BLOCKING_SEAT_STATUSES:
            return f"seat_status_ineligible:{idx}:{st}"
    return ""


def _check_binding_matches(prev: dict[str, Any], *, repo_slug: str, pr_key: str, head_sha: str, base_sha: str, expected_round: int) -> str:
    sr = prev.get("seat_recovery")
    if not isinstance(sr, dict) or not isinstance(sr.get("binding"), dict):
        return "seat_recovery_binding_missing"
    b = sr["binding"]
    if str(b.get("repo") or "") != repo_slug or str(b.get("pr_key") or "") != pr_key:
        return "seat_recovery_binding_target_mismatch"
    if str(b.get("head_sha") or "").lower() != head_sha or str(b.get("base_sha") or "").lower() != base_sha:
        return "seat_recovery_binding_sha_mismatch"
    if int(b.get("round_number") or 0) != expected_round:
        return "seat_recovery_binding_round_mismatch"
    return _check_seats_clean(sr)


def _check_entry_no_prior_work(prev: dict[str, Any], *, head_sha: str, expected_round: int) -> str:
    in_prog_head = str(prev.get("in_progress_head_sha") or "").lower()
    if in_prog_head and in_prog_head != head_sha:
        return "in_progress_head_sha_mismatch"
    if prev.get("call_id") is not None or "reserved_at" in prev:
        return "call_reserved_or_sent"
    if prev.get("finished_seats") or prev.get("dissent_history"):
        return "dissent_or_finished_seat_present"
    if int(prev.get("in_progress_round") or 0) != expected_round:
        return "round_number_mismatch"
    return ""


def _check_entry_clean_for_release(
    prev: dict[str, Any], *, repo_slug: str, pr_key: str, head_sha: str, base_sha: str,
    handoff_id: str, expected_round: int,
) -> str:
    if not prev:
        return "ledger_entry_missing"
    if any(isinstance(rec, dict) and rec.get("handoff_id") == handoff_id for rec in (prev.get("seat_release_history") or [])):
        return "seat_release_receipt_already_used"
    if prev.get("status") != "awaiting_architect_decision":
        return f"ledger_status_ineligible:{prev.get('status')}"
    dec = prev.get("architect_decision")
    if not isinstance(dec, dict) or dec.get("reason") != ALLOWED_RELEASE_REASON:
        reason = dec.get("reason") if isinstance(dec, dict) else None
        return f"ledger_hold_ineligible:{reason}"
    ledger_base = str(prev.get("in_progress_base_sha") or prev.get("base_sha") or "").lower()
    if str(dec.get("head_sha") or "").lower() != head_sha or ledger_base != base_sha:
        return "ledger_head_sha_or_base_mismatch"
    prior_err = _check_entry_no_prior_work(prev, head_sha=head_sha, expected_round=expected_round)
    if prior_err:
        return prior_err
    return _check_binding_matches(prev, repo_slug=repo_slug, pr_key=pr_key, head_sha=head_sha, base_sha=base_sha, expected_round=expected_round)


def release_seat_recovery_hold(
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    handoff_id: str,
    agile: Any,
    agent: Any,
    ledger_path: str | Path,
    task_key: str | None = None,
) -> dict[str, Any]:
    """Release a seat_recovery_exhausted hold ONLY with signed receipt, round window, clean seats, and verified metadata endpoint."""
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
    cleared_ids = tuple(receipt.get("cleared_run_ids") or ())
    with _review_file_lock(ledger_file):
        ledger = _load_ledger(ledger_file)
        prev = _load_task_entry(ledger, resolved_tk, pr_key)
        entry_err = _check_entry_clean_for_release(
            prev, repo_slug=repo_slug, pr_key=pr_key, head_sha=clean_head, base_sha=clean_base,
            handoff_id=handoff_id, expected_round=int(receipt["round_number"]),
        )
        if entry_err:
            return _fail(entry_err)
        fallback_start = receipt.get("round_started_at")
        has_ledger_start = (prev.get("round_started_at") or prev.get("in_progress_started_at")) is not None
        win_start, win_end = _extract_round_window(prev, fallback_start_raw=fallback_start)
        if win_start is None or win_end is None:
            return _fail("round_window_missing")
        meta_err = _check_agent_metadata_no_runs(
            agent, repo_slug=repo_slug, pr_number=int(pr_number), head_sha=clean_head,
            round_number=int(receipt["round_number"]), window_start_ts=win_start, window_end_ts=win_end,
            cleared_run_ids=cleared_ids,
        )
        if meta_err:
            return _fail(meta_err)
        now = datetime.now(UTC).isoformat()
        prior_sr = prev["seat_recovery"]
        archived_dec = [*list(prev.get("archived_architect_decisions") or []), {**prev["architect_decision"], "released_by": "sovworks_architect", "released_at": now, "handoff_id": handoff_id}]
        release_rec = {
            "handoff_id": handoff_id, "handoff_body_sha256": body_sha,
            "head_sha": clean_head, "base_sha": clean_base, "reason": ALLOWED_RELEASE_REASON,
            "round_number": int(receipt["round_number"]), "released_at": now,
            "window_start_ts": win_start, "window_end_ts": win_end,
            "window_start_source": "ledger" if has_ledger_start else "receipt",
            "cleared_run_ids": list(cleared_ids),
            "archived_seats": dict(prior_sr.get("seats") or {}),
        }
        updated = {
            **prev,
            "status": "pending_seat_recovery",
            "in_progress_round": int(receipt["round_number"]),
            "in_progress_head_sha": clean_head,
            "in_progress_base_sha": clean_base,
            "seat_recovery": {"binding": dict(prior_sr["binding"]), "seats": {}},
            "archived_architect_decisions": archived_dec,
            "seat_release_history": [*list(prev.get("seat_release_history") or []), release_rec],
            "alias_keys": sorted(_all_alias_keys(ledger, resolved_tk, pr_key)),
        }
        updated.pop("architect_decision", None)
        _store_aliased_entry(ledger, resolved_tk, pr_key, updated)
        _save_ledger(ledger_file, ledger)
    return {
        "ok": True, "released": True, "repo": repo_slug, "pr_number": int(pr_number),
        "head_sha": clean_head, "base_sha": clean_base, "round_number": int(receipt["round_number"]),
        "handoff_id": handoff_id,
    }


def main(argv: list[str] | None = None) -> int:
    from .http_util import AgentClient, AgileClient, load_token_file

    parser = argparse.ArgumentParser(prog="sov-qa-seat-release")
    sub = parser.add_subparsers(dest="cmd", required=True)
    pr_rel = sub.add_parser("release")
    for flag, kw in (
        ("--repo", {"required": True}), ("--pr", {"type": int, "required": True}),
        ("--head-sha", {"required": True}), ("--base-sha", {"required": True}),
        ("--handoff-id", {"required": True}), ("--ledger-file", {"required": True}),
        ("--agent-url", {"default": "http://127.0.0.1:18790"}), ("--agent-token-file", {"required": True}),
        ("--agile-url", {"default": "http://127.0.0.1:18780"}), ("--agile-token-file", {"required": True}),
        ("--task-key", {"default": None}),
    ):
        pr_rel.add_argument(flag, **kw)  # type: ignore[arg-type]
    args = parser.parse_args(argv)
    agile = AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url)
    agent = AgentClient(load_token_file(args.agent_token_file), base_url=args.agent_url)
    res = release_seat_recovery_hold(
        repo_slug=args.repo, pr_number=args.pr, head_sha=args.head_sha, base_sha=args.base_sha,
        handoff_id=args.handoff_id, agile=agile, agent=agent, ledger_path=args.ledger_file,
        task_key=args.task_key,
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
