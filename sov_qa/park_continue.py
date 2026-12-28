"""Durable per-story park-and-continue state with once-only Agile notification and dependency checks."""
from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_ARCHITECT_REASONS = frozenset({
    "round_2_needs_more_work",
    "review_round_cap_reached",
    "seat_recovery_exhausted",
    "escalate_to_architect",
    "stop_automatic_calls",
})
_MARK_REASONS = frozenset({
    "needs_human_approval",
    "policy_approval_required",
    "protected_approval_required",
})


def load_park_state(state_file: str | Path | None) -> dict[str, dict[str, Any]]:
    """Load persisted parked-story map; fail closed on corrupt JSON or non-dict payloads."""
    if state_file is None:
        return {}
    path = Path(state_file)
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError("park_state_must_be_dict")
    parked = raw.get("parked", raw)
    if not isinstance(parked, dict):
        raise TypeError("park_state_parked_must_be_dict")
    out: dict[str, dict[str, Any]] = {}
    for k, v in parked.items():
        if not isinstance(v, dict):
            raise TypeError(f"park_state_entry_invalid:{k}")
        out[str(k)] = dict(v)
    return out


def save_park_state(state_file: str | Path | None, parked: dict[str, dict[str, Any]]) -> None:
    """Persist parked-story map atomically so worker crashes never lose or double-ring entries."""
    if state_file is None:
        return
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps({"schema_version": 1, "parked": parked}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def owner_for_reason(reason: str, *, review: dict[str, Any] | None = None) -> str:
    """Determine the single accountable owner for a parked story."""
    clean = str(reason or "").strip().lower()
    if clean in _MARK_REASONS:
        return "mark"
    if clean in _ARCHITECT_REASONS or (isinstance(review, dict) and (review.get("stop_automatic_calls") or review.get("escalate_to_architect"))):
        return "architect"
    return "neon"


def story_dependencies(story: dict[str, Any]) -> list[str]:
    """Return explicit story IDs this story depends on."""
    raw = story.get("depends_on") or story.get("blocked_by") or ()
    if isinstance(raw, (list, tuple, set)):
        return [str(x).strip() for x in raw if str(x).strip()]
    return []


def is_blocked_by_parked(story: dict[str, Any], sprint_id: str, parked: dict[str, dict[str, Any]]) -> list[str]:
    """Return parked dependency story IDs blocking this story (empty if independent)."""
    return [dep for dep in story_dependencies(story) if f"{sprint_id}:{dep}" in parked]


def _notify_parked_once(agile: Any, entry: dict[str, Any]) -> bool:
    owner = str(entry["owner"])
    recipient = "sovworks_architect" if owner == "architect" else ("mark" if owner == "mark" else "neon")
    ref_id = f"story-parked:{entry['sprint_id']}:{entry['story_id']}"
    topic = f"Story parked ({owner}): {entry['reason']} ({entry['story_id'][:12]})"[:120]
    body = (
        f"Story `{entry['story_id']}` in sprint `{entry['sprint_id']}` parked after bounded tries "
        f"(sprint continues with independent stories).\n"
        f"- Owner: `{owner}`\n"
        f"- Reason: `{entry['reason']}`\n"
        f"- Attempts: `{entry.get('attempts', 0)}`\n"
        f"- PR: `{entry.get('pr_number')}`\n"
        f"- Detail: {str(entry.get('detail') or '')[:500]}"
    )
    try:
        agile.rpc("post_handoff", recipient=recipient, topic=topic, body=body, ref_id=ref_id)
        return True
    except Exception:  # noqa: BLE001 - notification error must not corrupt park state or stall independent work
        return False


def park_story_once(
    *,
    agile: Any,
    parked: dict[str, dict[str, Any]],
    state_file: str | Path | None,
    sprint_id: str,
    story_id: str,
    reason: str,
    attempts: int = 0,
    pr_number: int | None = None,
    review: dict[str, Any] | None = None,
    detail: str = "",
) -> dict[str, Any]:
    """Record a parked story durably and ring its owner's Agile Inbox exactly once."""
    key = f"{sprint_id}:{story_id}"
    existing = parked.get(key)
    if existing is not None:
        if not existing.get("notified") and _notify_parked_once(agile, existing):
            existing["notified"] = True
            save_park_state(state_file, parked)
        return existing
    entry: dict[str, Any] = {
        "sprint_id": sprint_id,
        "story_id": story_id,
        "owner": owner_for_reason(reason, review=review),
        "reason": str(reason or "story_failed"),
        "attempts": int(attempts),
        "pr_number": pr_number,
        "detail": str(detail or "")[:1000],
        "parked_at": datetime.now(UTC).isoformat(),
        "notified": False,
    }
    parked[key] = entry
    save_park_state(state_file, parked)
    if _notify_parked_once(agile, entry):
        entry["notified"] = True
        save_park_state(state_file, parked)
    return entry
