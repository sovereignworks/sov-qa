"""Durable per-story park-and-continue with flock, transitive deps, breaker, unpark, and alert reconciliation."""
from __future__ import annotations

import fcntl
import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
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
_HQ_REASONS = frozenset({
    "needs_human_approval",
    "policy_approval_required",
    "protected_approval_required",
})
_EXTERNAL_BREAKER_REASONS = frozenset({
    "author_failed",
    "reviewer_infra_failure",
    "reviewer_infra_failed",
    "ci_timeout",
})
_LABEL_DEP_PREFIXES = ("depends-on:", "depends_on:", "blocked-by:", "blocked_by:")
_STORY_CODE_RE = re.compile(r"^\s*([A-Z]{2,12}-\d+[A-Za-z0-9]*)\b")
DEFAULT_MAX_DETAIL_CHARS = 500
DEFAULT_MAX_NOTIFY_ATTEMPTS = 3
DEFAULT_BREAKER_THRESHOLD = 2


def _story_code(story: dict[str, Any]) -> str:
    m = _STORY_CODE_RE.match(str(story.get("title") or ""))
    return m.group(1) if m else ""


@contextmanager
def park_state_lock(state_file: str | Path | None) -> Iterator[None]:
    """Exclusive flock guarding concurrent workers sharing one parked_stories.json."""
    if state_file is None:
        yield
        return
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_suffix(path.suffix + ".lock")
    with lock_path.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _load_park_doc(state_file: str | Path | None) -> dict[str, Any]:
    if state_file is None:
        return {"schema_version": 1, "parked": {}, "release_history": []}
    path = Path(state_file)
    if not path.exists():
        return {"schema_version": 1, "parked": {}, "release_history": []}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError("park_state_must_be_dict")
    parked = raw.get("parked", raw)
    if not isinstance(parked, dict):
        raise TypeError("park_state_parked_must_be_dict")
    for k, v in parked.items():
        if not isinstance(v, dict):
            raise TypeError(f"park_state_entry_invalid:{k}")
    rel = raw.get("release_history", [])
    if not isinstance(rel, list):
        raise TypeError("park_state_release_history_must_be_list")
    return {"schema_version": 1, "parked": {str(k): dict(v) for k, v in parked.items()}, "release_history": list(rel)}


def load_park_state(state_file: str | Path | None) -> dict[str, dict[str, Any]]:
    """Load persisted parked-story map; fail closed on corrupt JSON or non-dict payloads."""
    return _load_park_doc(state_file)["parked"]


def _save_park_doc(state_file: str | Path | None, doc: dict[str, Any]) -> None:
    if state_file is None:
        return
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def save_park_state(state_file: str | Path | None, parked: dict[str, dict[str, Any]], *, release_history: list[dict[str, Any]] | None = None) -> None:
    """Persist parked-story map atomically under caller's lock."""
    hist = list(release_history) if release_history is not None else (_load_park_doc(state_file)["release_history"] if state_file and Path(state_file).exists() else [])
    _save_park_doc(state_file, {"schema_version": 1, "parked": parked, "release_history": hist})


def owner_for_reason(reason: str, *, review: dict[str, Any] | None = None) -> str:
    """Determine the single accountable owner (never 'mark'; non-public/spend approvals go to 'hq')."""
    clean = str(reason or "").strip().lower()
    if clean in _HQ_REASONS:
        return "hq"
    if clean in _ARCHITECT_REASONS or (isinstance(review, dict) and (review.get("stop_automatic_calls") or review.get("escalate_to_architect"))):
        return "architect"
    return "neon"


def is_breaker_reason(reason: str) -> bool:
    """Return True for external/infrastructure failures that trip the consecutive-failure breaker."""
    clean = str(reason or "").strip().lower()
    return clean in _EXTERNAL_BREAKER_REASONS or clean.startswith("exception:")


def _extract_list_field(story: dict[str, Any], field: str) -> tuple[list[str], str | None]:
    if field not in story or story[field] is None:
        return [], None
    val = story[field]
    if not isinstance(val, (list, tuple, set)):
        return [], f"unreadable_dependency_field:{field}"
    out: list[str] = []
    for item in val:
        if not isinstance(item, str) or not item.strip():
            return [], f"unreadable_dependency_value:{field}"
        out.append(item.strip())
    return out, None


def _extract_label_deps(story: dict[str, Any]) -> tuple[list[str], str | None]:
    labels = story.get("labels")
    if labels is None:
        return [], None
    if not isinstance(labels, list):
        return [], "unreadable_dependency_field:labels"
    out: list[str] = []
    for lbl in labels:
        if not isinstance(lbl, str):
            continue
        low = lbl.strip().lower()
        for pre in _LABEL_DEP_PREFIXES:
            if low.startswith(pre):
                tok = lbl.strip()[len(pre):].strip()
                if not tok:
                    return [], f"unreadable_dependency_value:{lbl}"
                out.append(tok)
    return out, None


def parse_story_dependencies(story: dict[str, Any]) -> tuple[list[str], str | None]:
    """Union BOTH depends_on and blocked_by (plus dep labels); fail closed on unreadable values."""
    deps: list[str] = []
    for field in ("depends_on", "blocked_by"):
        part, err = _extract_list_field(story, field)
        if err:
            return [], err
        deps.extend(part)
    lbl_deps, lbl_err = _extract_label_deps(story)
    if lbl_err:
        return [], lbl_err
    deps.extend(lbl_deps)
    return sorted(set(deps)), None


def _resolve_dep_id(tok: str, by_id: dict[str, dict[str, Any]], by_code: dict[str, str]) -> str | None:
    if tok in by_id:
        return tok
    return by_code.get(tok)


def _code_index(by_id: dict[str, dict[str, Any]]) -> tuple[dict[str, str], set[str]]:
    seen: dict[str, list[str]] = {}
    for sid, s in by_id.items():
        code = _story_code(s)
        if code:
            seen.setdefault(code, []).append(sid)
    unambiguous = {code: sids[0] for code, sids in seen.items() if len(sids) == 1}
    ambiguous = {code for code, sids in seen.items() if len(sids) > 1}
    return unambiguous, ambiguous


def _is_marked_independent(story: dict[str, Any]) -> bool:
    if story.get("independent") is True:
        return True
    labels = story.get("labels")
    if isinstance(labels, list):
        return any(isinstance(lbl, str) and lbl.strip().lower() == "independent" for lbl in labels)
    return False


def _resolve_deps_for_story(
    story: dict[str, Any],
    by_id: dict[str, dict[str, Any]],
    by_code: dict[str, str],
    ambiguous_codes: set[str],
) -> tuple[list[str], list[str], bool]:
    raw_deps, parse_err = parse_story_dependencies(story)
    if parse_err:
        return [], [parse_err], False
    has_explicit = bool(raw_deps)
    resolved: list[str] = []
    errors: list[str] = []
    for tok in raw_deps:
        if tok in ambiguous_codes:
            errors.append(f"ambiguous_dependency_code:{tok}")
            continue
        dep_id = _resolve_dep_id(tok, by_id, by_code)
        if dep_id is None:
            errors.append(f"unknown_dependency:{tok}")
        else:
            resolved.append(dep_id)
    return resolved, errors, has_explicit


def _find_cycle_nodes(deps_map: dict[str, list[str]]) -> set[str]:
    color: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    cyclic: set[str] = set()

    def dfs(node: str, stack: list[str]) -> None:
        color[node] = 1
        stack.append(node)
        for nxt in deps_map.get(node, ()):
            st = color.get(nxt, 0)
            if st == 1:
                idx = stack.index(nxt)
                cyclic.update(stack[idx:])
            elif st == 0 and nxt in deps_map:
                dfs(nxt, stack)
        stack.pop()
        color[node] = 2

    for sid in list(deps_map):
        if color.get(sid, 0) == 0:
            dfs(sid, [])
    return cyclic


def _ordered_stories(stories: list[dict[str, Any]]) -> list[dict[str, Any]]:
    valid = [s for s in stories if isinstance(s, dict) and s.get("id")]
    if all(isinstance(s.get("position"), (int, float)) for s in valid):
        return sorted(valid, key=lambda s: (float(s["position"]), str(s["id"])))
    return valid


def _propagate_blocked(
    deps_map: dict[str, list[str]], by_id: dict[str, dict[str, Any]],
    sprint_id: str, parked: dict[str, dict[str, Any]], blocked: dict[str, list[str]],
) -> None:
    changed = True
    while changed:
        changed = False
        for sid, dep_ids in deps_map.items():
            if sid in blocked:
                continue
            reasons = [
                f"dependency_not_done:{d}" for d in dep_ids
                if by_id[d].get("status") not in ("verified", "done") or f"{sprint_id}:{d}" in parked or d in blocked
            ]
            if reasons:
                blocked[sid] = reasons
                changed = True


def compute_blocked_stories(
    stories: list[dict[str, Any]],
    sprint_id: str,
    parked: dict[str, dict[str, Any]],
    *,
    order_fallback: bool = True,
) -> dict[str, list[str]]:
    """Compute transitive blocked reasons; without explicit deps, sprint order applies unless labeled 'independent'."""
    ordered = _ordered_stories(stories)
    by_id = {str(s["id"]): s for s in ordered}
    by_code, ambiguous_codes = _code_index(by_id)
    blocked: dict[str, list[str]] = {}
    deps_map: dict[str, list[str]] = {}
    prior_ids: list[str] = []
    for story in ordered:
        sid = str(story["id"])
        is_done = story.get("status") in ("verified", "done")
        is_parked = f"{sprint_id}:{sid}" in parked
        if not is_done and not is_parked:
            resolved, errors, has_explicit = _resolve_deps_for_story(story, by_id, by_code, ambiguous_codes)
            if errors:
                blocked[sid] = errors
            elif has_explicit or not order_fallback or _is_marked_independent(story):
                deps_map[sid] = resolved
            else:
                # Until sov-agile stores authoritative depends_on, sprint order is the dependency.
                deps_map[sid] = list(prior_ids)
        prior_ids.append(sid)
    for sid in _find_cycle_nodes(deps_map):
        blocked[sid] = [f"circular_dependency:{sid}"]
    _propagate_blocked(deps_map, by_id, sprint_id, parked, blocked)
    return blocked


def _save_full_detail(state_file: str | Path | None, sprint_id: str, story_id: str, detail: str, max_chars: int) -> tuple[str, str | None]:
    clean = str(detail or "")
    if len(clean) <= max_chars:
        return clean, None
    base = Path(state_file).parent / "park_details" if state_file is not None else Path("/tmp/sov_park_details")
    base.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", f"{sprint_id}_{story_id}")
    out = base / f"{safe}.log"
    out.write_text(clean, encoding="utf-8")
    return f"{clean[:max_chars]}... (cut at {max_chars} chars, full text at {out})", str(out)


def _already_posted_ref(agile: Any, recipient: str, ref_id: str) -> bool | None:
    """Return True if ref_id already exists on server, False if proven absent, None if lookup failed."""
    try:
        rows = agile.rpc("list_handoffs", recipient=recipient, ref_id=ref_id, limit=5)
    except Exception:  # noqa: BLE001 - ambiguous lookup must not blindly duplicate alert
        return None
    if not isinstance(rows, list):
        return None
    return any(isinstance(r, dict) and str(r.get("ref_id") or "") == ref_id for r in rows)


def _attempt_notify_entry(agile: Any, entry: dict[str, Any], *, max_notify_attempts: int = DEFAULT_MAX_NOTIFY_ATTEMPTS) -> bool:
    if entry.get("notified") or int(entry.get("notify_attempts") or 0) >= max_notify_attempts:
        return bool(entry.get("notified"))
    owner = str(entry["owner"])
    recipient = "sovworks_architect" if owner == "architect" else owner
    ref_id = f"story-parked:{entry['sprint_id']}:{entry['story_id']}"
    exists = _already_posted_ref(agile, recipient, ref_id)
    if exists is True:
        entry["notified"] = True
        return True
    if exists is None:
        entry["notify_attempts"] = int(entry.get("notify_attempts") or 0) + 1
        return False
    topic = f"Story parked ({owner}): {entry['reason']} ({entry['story_id'][:12]})"[:120]
    body = (
        f"Story `{entry['story_id']}` in sprint `{entry['sprint_id']}` parked after bounded tries "
        f"(sprint continues with independent stories).\n"
        f"- Owner: `{owner}`\n"
        f"- Reason: `{entry['reason']}`\n"
        f"- Attempts: `{entry.get('attempts', 0)}`\n"
        f"- PR: `{entry.get('pr_number')}`\n"
        f"- Detail: {entry.get('detail_preview') or ''}"
    )
    entry["notify_attempts"] = int(entry.get("notify_attempts") or 0) + 1
    try:
        agile.rpc("post_handoff", recipient=recipient, topic=topic, body=body, ref_id=ref_id)
        entry["notified"] = True
        return True
    except Exception:  # noqa: BLE001 - retry boundedly on next tick via reconcile_pending_alerts
        return False


def reconcile_pending_alerts(
    agile: Any,
    parked: dict[str, dict[str, Any]],
    state_file: str | Path | None,
    *,
    max_notify_attempts: int = DEFAULT_MAX_NOTIFY_ATTEMPTS,
) -> int:
    """Reconcile any un-delivered parked alerts independently of story execution (at-least-once)."""
    sent = 0
    dirty = False
    for entry in parked.values():
        if entry.get("notified") or int(entry.get("notify_attempts") or 0) >= max_notify_attempts:
            continue
        before = int(entry.get("notify_attempts") or 0)
        if _attempt_notify_entry(agile, entry, max_notify_attempts=max_notify_attempts):
            sent += 1
            dirty = True
        elif int(entry.get("notify_attempts") or 0) != before:
            dirty = True
    if dirty:
        save_park_state(state_file, parked)
    return sent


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
    max_detail_chars: int = DEFAULT_MAX_DETAIL_CHARS,
    max_notify_attempts: int = DEFAULT_MAX_NOTIFY_ATTEMPTS,
) -> dict[str, Any]:
    """Record a parked story durably (no silent truncation) and attempt owner alert (at-least-once)."""
    key = f"{sprint_id}:{story_id}"
    existing = parked.get(key)
    if existing is not None:
        if not existing.get("notified"):
            _attempt_notify_entry(agile, existing, max_notify_attempts=max_notify_attempts)
            save_park_state(state_file, parked)
        return existing
    preview, detail_file = _save_full_detail(state_file, sprint_id, story_id, detail, max_detail_chars)
    entry: dict[str, Any] = {
        "sprint_id": sprint_id,
        "story_id": story_id,
        "owner": owner_for_reason(reason, review=review),
        "reason": str(reason or "story_failed"),
        "attempts": int(attempts),
        "pr_number": pr_number,
        "detail_preview": preview,
        "detail_file": detail_file,
        "parked_at": datetime.now(UTC).isoformat(),
        "notified": False,
        "notify_attempts": 0,
    }
    parked[key] = entry
    save_park_state(state_file, parked)
    _attempt_notify_entry(agile, entry, max_notify_attempts=max_notify_attempts)
    save_park_state(state_file, parked)
    return entry


def release_parked_story(
    *,
    state_file: str | Path,
    sprint_id: str,
    story_id: str,
    released_by: str,
    reason: str,
) -> dict[str, Any]:
    """Owner release removing a story from active parked map; appends immutable history, never resets review budget."""
    clean_by = str(released_by or "").strip()
    clean_reason = str(reason or "").strip()
    if not clean_by or not clean_reason:
        return {"ok": False, "reason": "release_owner_and_reason_required"}
    key = f"{sprint_id}:{story_id}"
    with park_state_lock(state_file):
        doc = _load_park_doc(state_file)
        entry = doc["parked"].pop(key, None)
        if entry is None:
            return {"ok": False, "reason": "parked_story_not_found"}
        rec = {
            "sprint_id": sprint_id,
            "story_id": story_id,
            "released_by": clean_by,
            "reason": clean_reason,
            "released_at": datetime.now(UTC).isoformat(),
            "prior_parked_entry": entry,
        }
        doc["release_history"].append(rec)
        _save_park_doc(state_file, doc)
    return {"ok": True, "released": True, "story_id": story_id, "sprint_id": sprint_id, "review_budget_reset": False}
