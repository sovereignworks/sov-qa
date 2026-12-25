"""Reconciled bounded transient retry, unknown-state stop, and sanitized progress reporting."""
from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from typing import Any

from tools.headless_batch.receipts import utc_now

_UNKNOWN_MARKERS = (
    "ambiguous_author_receipt",
    "ambiguous_author_replay",
    "author_receipt_binding_mismatch",
    "unknown_state",
    "reconcile_required",
    "unreconciled",
)

_TRANSIENT_MARKERS = (
    "timeouterror",
    "timeoutexpired",
    "timed out after",
    "connectionerror",
    "connection reset",
    "temporarily unavailable",
    "service unavailable",
    "reviewer_infra_failure",
    "rate_limited",
    "rate limit",
    "http 429",
    "http 502",
    "http 503",
    "http 504",
    "mirror_sync_timeout",
)


def classify_failure_kind(error: BaseException | str) -> str:
    """Classify a failure as ``unknown_stop``, ``transient_safe``, or ``hard_fail``."""
    if isinstance(error, (TimeoutError, ConnectionError, subprocess.TimeoutExpired)):
        return "transient_safe"
    text = f"{type(error).__name__}: {error}".lower() if isinstance(error, BaseException) else str(error).lower()
    if any(tok in text for tok in _UNKNOWN_MARKERS):
        return "unknown_stop"
    if any(tok in text for tok in _TRANSIENT_MARKERS):
        return "transient_safe"
    return "hard_fail"


def _handle_transient_failure(
    exc: Exception,
    *,
    attempt: int,
    cap: int,
    reconcile_fn: Callable[[], dict[str, Any]],
    on_event: Callable[[dict[str, Any]], None] | None,
) -> tuple[bool, dict[str, Any]]:
    """Return ``(should_retry, outcome)`` after classifying and reconciling a failed attempt."""
    kind = classify_failure_kind(exc)
    err_msg = f"{type(exc).__name__}: {exc}"
    if kind != "transient_safe":
        return False, {"ok": False, "result": None, "reconciled": False, "attempts": attempt, "failure_kind": kind, "error": err_msg}
    rec = _safe_reconcile(reconcile_fn)
    if rec.get("status") == "completed":
        return False, {"ok": True, "result": rec.get("result"), "reconciled": True, "attempts": attempt, "failure_kind": "none", "error": ""}
    if rec.get("status") != "safe_to_retry":
        return False, {"ok": False, "result": None, "reconciled": False, "attempts": attempt, "failure_kind": "unknown_stop", "error": f"reconcile_blocked:{rec.get('reason') or err_msg}"}
    if attempt > cap:
        return False, {"ok": False, "result": None, "reconciled": False, "attempts": attempt, "failure_kind": "transient_safe", "error": f"transient_retry_budget_exhausted:{err_msg}"}
    if on_event is not None:
        on_event({"event": "reconciled_transient_retry", "attempt": attempt, "waiting_reason": err_msg, "next_action": f"retry_attempt_{attempt + 1}"})
    return True, {}


def run_reconciled_transient_retry(
    operation: Callable[[int], dict[str, Any]],
    *,
    reconcile_fn: Callable[[], dict[str, Any]],
    max_retries: int = 1,
    on_event: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Run ``operation`` with bounded retries ONLY after reconciliation confirms safe non-dispatch.

    Returns a dict with ``ok``, ``result`` (if succeeded), ``reconciled`` (if recovered),
    ``attempts``, ``failure_kind`` (``none``/``transient_safe``/``unknown_stop``/``hard_fail``),
    and ``error``. Never retries ambiguous, unknown, or hard failures.
    """
    cap = max(0, int(max_retries))
    for attempt in range(1, cap + 2):
        try:
            res = operation(attempt)
        except Exception as exc:  # noqa: BLE001 - boundary classifies transient vs unknown_stop vs hard_fail
            should_retry, outcome = _handle_transient_failure(
                exc, attempt=attempt, cap=cap, reconcile_fn=reconcile_fn, on_event=on_event
            )
            if not should_retry:
                return outcome
            continue
        return {
            "ok": True,
            "result": res,
            "reconciled": False,
            "attempts": attempt,
            "failure_kind": "none",
            "error": "",
        }
    raise RuntimeError("unreachable_retry_state")


def _safe_reconcile(reconcile_fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        out = reconcile_fn()
    except Exception as exc:  # noqa: BLE001 - any reconcile failure must fail closed as unknown
        return {"status": "unknown", "reason": f"{type(exc).__name__}: {exc}"}
    if not isinstance(out, dict):
        return {"status": "unknown", "reason": "invalid_reconcile_result"}
    return out


_AUTHOR_OUTCOMES = (
    "authored", "agent_call_failed", "empty_workspace_patch",
    "local_tests_failed", "static_gate_failed", "coverage_failed",
)


def _extract_call_usage(entry: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for ar in entry.get("author_runs") or []:
        for u in ar.get("usage") or []:
            rows.append({
                "role": "author",
                "outcome": u.get("outcome") if u.get("outcome") in _AUTHOR_OUTCOMES else "unknown",
                "call_id": str(u.get("call_id") or "unknown"),
                "family": str(u.get("family") or "unknown"),
                "input_tokens": u.get("input_tokens", "unknown"),
                "cache_read_tokens": u.get("cache_read_tokens", "unknown"),
                "output_tokens": u.get("output_tokens", "unknown"),
            })
    for rr in entry.get("review_runs") or []:
        for seat in rr.get("seats") or []:
            rows.append({
                "role": "review",
                "call_id": str(seat.get("call_id") or "unknown"),
                "family": str(seat.get("family") or "unknown"),
                "verdict": str(seat.get("verdict") or "unknown"),
                "input_tokens": seat.get("input_tokens", "unknown"),
                "cache_read_tokens": seat.get("cache_read_tokens", "unknown"),
                "output_tokens": seat.get("output_tokens", "unknown"),
            })
    return rows


def build_progress_snapshot(
    state: dict[str, Any],
    *,
    owner: str = "neon",
    active_story_id: str = "",
    waiting_reason: str = "",
    attempt: int = 1,
    next_action: str = "",
) -> dict[str, Any]:
    """Build a sanitized live progress record safe for Architect Inbox/Agile readback."""
    sid = active_story_id or _infer_active_story_id(state)
    entry = (state.get("stories") or {}).get(sid) or {}
    return {
        "job_id": f"{state.get('batch_id')}:{sid[:8]}" if sid else str(state.get("batch_id") or ""),
        "batch_id": str(state.get("batch_id") or ""),
        "owner": str(owner),
        "story_id": sid,
        "slug": str(entry.get("slug") or ""),
        "stage": str(entry.get("stage") or state.get("status") or "queued"),
        "status": str(entry.get("status") or state.get("status") or "running"),
        "last_progress_utc": utc_now(),
        "waiting_reason": str(waiting_reason or entry.get("waiting_reason") or ""),
        "attempt": int(attempt),
        "interventions": int(state.get("interventions") or 0),
        "per_call_usage": _extract_call_usage(entry) if entry else [],
        "next_action": str(next_action or _default_next_action(state, entry)),
    }


def _infer_active_story_id(state: dict[str, Any]) -> str:
    stories = state.get("stories") or {}
    for sid in state.get("queue") or []:
        if (stories.get(sid) or {}).get("status") != "done":
            return str(sid)
    queue = state.get("queue") or []
    return str(queue[-1]) if queue else ""


def _default_next_action(state: dict[str, Any], entry: dict[str, Any]) -> str:
    st = str(entry.get("status") or state.get("status") or "")
    if state.get("status") == "completed":
        return "await_architect_acceptance"
    if st == "stopped_unknown":
        return "manual_reconcile_required"
    if st.startswith("failed_") or st == "error":
        return "inspect_failure_before_retry"
    return f"continue_{entry.get('stage') or 'queue'}"


def format_progress_event_body(snapshot: dict[str, Any]) -> str:
    """Format a compact secret-free JSON progress event for scoped Inbox visibility."""
    return json.dumps(snapshot, separators=(",", ":"), sort_keys=True)
