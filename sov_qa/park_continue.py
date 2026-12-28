"""Durable per-story park-and-continue: short locks, run lease, unique alert IDs, backoff retry, breaker, and owner CLI."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_AUTH_PATTERN = re.compile(
    r"(?i)(token|secret|password|authorization|api[_-]?key|bearer)([=:\s]+)[^\s,;\"']+"
    r"|\b(gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,})\b"
)


def _redact_detail(text: str) -> str:
    return _AUTH_PATTERN.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]" if m.group(1) else "[REDACTED]", str(text or ""))

_ARCHITECT_REASONS = frozenset({
    "round_2_needs_more_work", "review_round_cap_reached", "seat_recovery_exhausted",
    "escalate_to_architect", "stop_automatic_calls",
})
_HQ_REASONS = frozenset({"needs_human_approval", "policy_approval_required", "protected_approval_required"})
_EXTERNAL_BREAKER_REASONS = frozenset({"author_failed", "reviewer_infra_failure", "reviewer_infra_failed", "ci_timeout"})
_LABEL_DEP_PREFIXES = ("depends-on:", "depends_on:", "blocked-by:", "blocked_by:")
_STORY_CODE_RE = re.compile(r"^\s*([A-Z]{2,12}-\d+[A-Za-z0-9]*)\b")
DEFAULT_MAX_DETAIL_CHARS = 500
DEFAULT_BACKOFF_BASE_S = 30.0
DEFAULT_BACKOFF_CAP_S = 3600.0
DEFAULT_BREAKER_THRESHOLD = 2


def _story_code(story: dict[str, Any]) -> str:
    m = _STORY_CODE_RE.match(str(story.get("title") or ""))
    return m.group(1) if m else ""


def _backoff_seconds(failures: int, *, base_s: float = DEFAULT_BACKOFF_BASE_S, cap_s: float = DEFAULT_BACKOFF_CAP_S) -> float:
    exp = min(max(0, failures - 1), 8)
    return min(cap_s, base_s * (2 ** exp))


@contextmanager
def park_state_lock(state_file: str | Path | None) -> Iterator[None]:
    """Short exclusive flock guarding one read-modify-write cycle on parked_stories.json."""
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


@contextmanager
def sprint_run_lease(state_file: str | Path | None) -> Iterator[bool]:
    """Non-blocking single-worker run lease separate from park_state_lock (allows concurrent owner release)."""
    if state_file is None:
        yield True
        return
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    lease_path = path.with_suffix(path.suffix + ".run.lock")
    with lease_path.open("a+", encoding="utf-8") as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _empty_doc() -> dict[str, Any]:
    return {"schema_version": 1, "parked": {}, "release_history": [], "park_counters": {}}


def _load_park_doc(state_file: str | Path | None) -> dict[str, Any]:
    if state_file is None:
        return _empty_doc()
    path = Path(state_file)
    if not path.exists():
        return _empty_doc()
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
    ctrs = raw.get("park_counters", {})
    if not isinstance(ctrs, dict):
        raise TypeError("park_state_counters_must_be_dict")
    return {
        "schema_version": 1,
        "parked": {str(k): dict(v) for k, v in parked.items()},
        "release_history": list(rel),
        "park_counters": {str(k): int(v) for k, v in ctrs.items()},
    }


def load_park_state(state_file: str | Path | None) -> dict[str, dict[str, Any]]:
    """Load persisted parked-story map under short lock; fail closed on corrupt JSON or bad types."""
    with park_state_lock(state_file):
        return _load_park_doc(state_file)["parked"]


def _save_park_doc(state_file: str | Path | None, doc: dict[str, Any]) -> None:
    if state_file is None:
        return
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def save_park_state(
    state_file: str | Path | None,
    parked: dict[str, dict[str, Any]],
    *,
    release_history: list[dict[str, Any]] | None = None,
) -> None:
    """Persist parked-story map atomically under short lock, preserving release_history and counters."""
    with park_state_lock(state_file):
        cur = _load_park_doc(state_file)
        hist = list(release_history) if release_history is not None else cur["release_history"]
        _save_park_doc(state_file, {"schema_version": 1, "parked": parked, "release_history": hist, "park_counters": cur["park_counters"]})


def owner_for_reason(reason: str, *, review: dict[str, Any] | None = None) -> str:
    """Determine single accountable owner (never 'mark'; non-public/spend approvals go to 'hq')."""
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
    """Union depends_on, blocked_by, and dep labels; fail closed on unreadable values."""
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


def _code_index(by_id: dict[str, dict[str, Any]]) -> tuple[dict[str, str], set[str]]:
    seen: dict[str, list[str]] = {}
    for sid, s in by_id.items():
        code = _story_code(s)
        if code:
            seen.setdefault(code, []).append(sid)
    return (
        {c: sids[0] for c, sids in seen.items() if len(sids) == 1},
        {c for c, sids in seen.items() if len(sids) > 1},
    )


def _is_marked_independent(story: dict[str, Any]) -> bool:
    if story.get("independent") is True:
        return True
    labels = story.get("labels")
    return isinstance(labels, list) and any(isinstance(lbl, str) and lbl.strip().lower() == "independent" for lbl in labels)


def _resolve_deps_for_story(
    story: dict[str, Any], by_id: dict[str, dict[str, Any]], by_code: dict[str, str], ambiguous: set[str],
) -> tuple[list[str], list[str], bool]:
    raw_deps, parse_err = parse_story_dependencies(story)
    if parse_err:
        return [], [parse_err], False
    resolved, errors = [], []
    for tok in raw_deps:
        if tok in ambiguous:
            errors.append(f"ambiguous_dependency_code:{tok}")
        else:
            dep_id = tok if tok in by_id else by_code.get(tok)
            if dep_id is None:
                errors.append(f"unknown_dependency:{tok}")
            else:
                resolved.append(dep_id)
    return resolved, errors, bool(raw_deps)


def _find_cycle_nodes(deps_map: dict[str, list[str]]) -> set[str]:
    color: dict[str, int] = {}
    cyclic: set[str] = set()

    def dfs(node: str, stack: list[str]) -> None:
        color[node] = 1
        stack.append(node)
        for nxt in deps_map.get(node, ()):
            st = color.get(nxt, 0)
            if st == 1:
                cyclic.update(stack[stack.index(nxt):])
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
    stories: list[dict[str, Any]], sprint_id: str, parked: dict[str, dict[str, Any]], *, order_fallback: bool = True,
) -> dict[str, list[str]]:
    """Compute transitive blocked reasons; without explicit deps, sprint order applies unless labeled 'independent'."""
    ordered = _ordered_stories(stories)
    by_id = {str(s["id"]): s for s in ordered}
    by_code, ambiguous = _code_index(by_id)
    blocked: dict[str, list[str]] = {}
    deps_map: dict[str, list[str]] = {}
    prior_ids: list[str] = []
    for story in ordered:
        sid = str(story["id"])
        if story.get("status") not in ("verified", "done") and f"{sprint_id}:{sid}" not in parked:
            resolved, errors, has_explicit = _resolve_deps_for_story(story, by_id, by_code, ambiguous)
            if errors:
                blocked[sid] = errors
            elif has_explicit or not order_fallback or _is_marked_independent(story):
                deps_map[sid] = resolved
            else:
                deps_map[sid] = list(prior_ids)
        prior_ids.append(sid)
    for sid in _find_cycle_nodes(deps_map):
        blocked[sid] = [f"circular_dependency:{sid}"]
    _propagate_blocked(deps_map, by_id, sprint_id, parked, blocked)
    return blocked


def _save_full_detail(
    state_file: str | Path | None, sprint_id: str, story_id: str, occurrence_id: str, detail: str, max_chars: int,
) -> tuple[str, str | None]:
    cleaned = _redact_detail(str(detail or ""))
    if len(cleaned) <= max_chars:
        return cleaned, None
    if state_file is None:
        return f"{cleaned[:max_chars]}... (cut at {max_chars} chars; no state_file for full log)", None
    base = Path(state_file).parent / "park_details"
    base.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", f"{sprint_id}_{story_id}_{occurrence_id}")
    out = base / f"{safe}.log"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(cleaned)
    return f"{cleaned[:max_chars]}... (cut at {max_chars} chars, full text at {out})", str(out)


def _alert_ref_id(entry: dict[str, Any]) -> str:
    occ = str(entry.get("occurrence_id") or "")
    return f"story-parked:{entry['sprint_id']}:{entry['story_id']}:{occ}" if occ else f"story-parked:{entry['sprint_id']}:{entry['story_id']}"


def _already_posted_ref(agile: Any, recipient: str, ref_id: str) -> bool | None:
    try:
        rows = agile.rpc("list_handoffs", recipient=recipient, ref_id=ref_id, limit=5)
    except Exception:  # noqa: BLE001 - ambiguous lookup retries with backoff, never drops forever
        return None
    if not isinstance(rows, list):
        return None
    return any(isinstance(r, dict) and str(r.get("ref_id") or "") == ref_id for r in rows)


def _attempt_notify_entry(agile: Any, entry: dict[str, Any], *, now_ts: float | None = None, ignore_backoff: bool = False) -> bool:
    if entry.get("notified"):
        return True
    cur_ts = datetime.now(UTC).timestamp() if now_ts is None else now_ts
    next_at = float(entry.get("next_notify_at") or 0.0)
    if not ignore_backoff and cur_ts < next_at:
        return False
    owner = str(entry["owner"])
    recipient = "sovworks_architect" if owner == "architect" else owner
    ref_id = _alert_ref_id(entry)
    exists = _already_posted_ref(agile, recipient, ref_id)
    if exists is True:
        entry["notified"] = True
        entry["next_notify_at"] = 0.0
        return True
    if exists is None:
        fails = int(entry.get("lookup_failures") or 0) + 1
        entry["lookup_failures"] = fails
        entry["next_notify_at"] = cur_ts + _backoff_seconds(fails)
        return False
    entry["notify_attempts"] = int(entry.get("notify_attempts") or 0) + 1
    body = (
        f"Story `{entry['story_id']}` in sprint `{entry['sprint_id']}` parked (occurrence `{entry.get('occurrence_id') or 'legacy'}`).\n"
        f"- Owner: `{owner}`\n- Reason: `{entry['reason']}`\n"
        f"- Attempts: `{entry.get('attempts', 0)}`\n- PR: `{entry.get('pr_number')}`\n"
        f"- Detail: {entry.get('detail_preview') or ''}"
    )
    try:
        agile.rpc("post_handoff", recipient=recipient, topic=f"Story parked ({owner}): {entry['reason']} ({entry['story_id'][:12]})"[:120], body=body, ref_id=ref_id)
        entry["notified"] = True
        entry["next_notify_at"] = 0.0
        return True
    except Exception:  # noqa: BLE001 - retry with exponential backoff until confirmed delivered
        entry["next_notify_at"] = cur_ts + _backoff_seconds(int(entry["notify_attempts"]))
        return False


def reconcile_pending_alerts(agile: Any, parked: dict[str, dict[str, Any]], state_file: str | Path | None, *, now_ts: float | None = None, ignore_backoff: bool = False) -> int:
    """Reconcile un-delivered alerts independently with exponential backoff; never gives up on outages."""
    sent = 0
    dirty: dict[str, dict[str, Any]] = {}
    for key, entry in list(parked.items()):
        if entry.get("notified"):
            continue
        before = (entry.get("notified"), entry.get("notify_attempts"), entry.get("lookup_failures"), entry.get("next_notify_at"))
        if _attempt_notify_entry(agile, entry, now_ts=now_ts, ignore_backoff=ignore_backoff):
            sent += 1
        after = (entry.get("notified"), entry.get("notify_attempts"), entry.get("lookup_failures"), entry.get("next_notify_at"))
        if after != before:
            dirty[key] = dict(entry)
    if dirty and state_file is not None:
        with park_state_lock(state_file):
            doc = _load_park_doc(state_file)
            for key, upd in dirty.items():
                cur = doc["parked"].get(key)
                if cur is not None and cur.get("occurrence_id") == upd.get("occurrence_id"):
                    doc["parked"][key] = upd
            _save_park_doc(state_file, doc)
    return sent


def park_story_once(
    *, agile: Any, parked: dict[str, dict[str, Any]], state_file: str | Path | None,
    sprint_id: str, story_id: str, reason: str, attempts: int = 0, pr_number: int | None = None,
    review: dict[str, Any] | None = None, detail: str = "", max_detail_chars: int = DEFAULT_MAX_DETAIL_CHARS,
    breaker_group: bool = False,
) -> dict[str, Any]:
    """Durably record a parked story with a fresh occurrence ID (short lock) and attempt owner alert (at-least-once)."""
    key = f"{sprint_id}:{story_id}"
    with park_state_lock(state_file):
        doc = _load_park_doc(state_file) if state_file is not None else {"schema_version": 1, "parked": parked, "release_history": [], "park_counters": {}}
        existing = doc["parked"].get(key)
        if existing is not None:
            parked[key] = existing
            entry = existing
        else:
            seq = int(doc["park_counters"].get(key) or 0) + 1
            doc["park_counters"][key] = seq
            occ_id = f"{seq}-{uuid.uuid4().hex[:10]}"
            preview, detail_file = _save_full_detail(state_file, sprint_id, story_id, occ_id, detail, max_detail_chars)
            entry = {
                "sprint_id": sprint_id, "story_id": story_id, "occurrence_id": occ_id,
                "owner": owner_for_reason(reason, review=review), "reason": str(reason or "story_failed"),
                "attempts": int(attempts), "pr_number": pr_number, "breaker_group": bool(breaker_group),
                "detail_preview": preview, "detail_file": detail_file,
                "parked_at": datetime.now(UTC).isoformat(), "notified": False,
                "notify_attempts": 0, "lookup_failures": 0, "next_notify_at": 0.0,
            }
            doc["parked"][key] = entry
            parked[key] = entry
            _save_park_doc(state_file, doc)
    if not entry.get("notified"):
        _attempt_notify_entry(agile, entry, ignore_backoff=True)
        with park_state_lock(state_file):
            doc = _load_park_doc(state_file) if state_file is not None else {"schema_version": 1, "parked": parked, "release_history": [], "park_counters": {}}
            cur = doc["parked"].get(key)
            if cur is not None and cur.get("occurrence_id") == entry.get("occurrence_id"):
                doc["parked"][key] = dict(entry)
                _save_park_doc(state_file, doc)
            parked[key] = dict(entry)
    return entry


def release_parked_story(*, state_file: str | Path, sprint_id: str, story_id: str, released_by: str, reason: str) -> dict[str, Any]:
    """Owner-bound release removing a story from active parked map; immutable history, never resets review budget."""
    clean_by, clean_reason = str(released_by or "").strip(), str(reason or "").strip()
    if not clean_by or not clean_reason:
        return {"ok": False, "reason": "release_owner_and_reason_required"}
    key = f"{sprint_id}:{story_id}"
    with park_state_lock(state_file):
        doc = _load_park_doc(state_file)
        entry = doc["parked"].get(key)
        if entry is None:
            return {"ok": False, "reason": "parked_story_not_found"}
        expected_owner = str(entry.get("owner") or "").strip()
        if expected_owner and clean_by.casefold() != expected_owner.casefold():
            return {"ok": False, "reason": f"release_wrong_owner:{clean_by}:expected:{expected_owner}"}
        doc["parked"].pop(key)
        doc["release_history"].append({
            "sprint_id": sprint_id, "story_id": story_id, "released_by": clean_by, "reason": clean_reason,
            "released_at": datetime.now(UTC).isoformat(), "prior_parked_entry": entry, "review_budget_reset": False,
        })
        _save_park_doc(state_file, doc)
    return {"ok": True, "released": True, "story_id": story_id, "sprint_id": sprint_id, "review_budget_reset": False}


def release_breaker_parked(*, state_file: str | Path, sprint_id: str, released_by: str, reason: str) -> dict[str, Any]:
    """Release all external-failure breaker-parked stories for a sprint with prior attempts recorded in history."""
    clean_by, clean_reason = str(released_by or "").strip(), str(reason or "").strip()
    if not clean_by or not clean_reason:
        return {"ok": False, "reason": "release_owner_and_reason_required"}
    released: list[str] = []
    with park_state_lock(state_file):
        doc = _load_park_doc(state_file)
        for key in list(doc["parked"]):
            entry = doc["parked"][key]
            if entry.get("sprint_id") == sprint_id and is_breaker_reason(str(entry.get("reason") or "")):
                doc["parked"].pop(key)
                doc["release_history"].append({
                    "sprint_id": sprint_id, "story_id": entry["story_id"], "released_by": clean_by,
                    "reason": clean_reason, "released_at": datetime.now(UTC).isoformat(),
                    "breaker_resume": True, "prior_parked_entry": entry, "review_budget_reset": False,
                })
                released.append(str(entry["story_id"]))
        _save_park_doc(state_file, doc)
    return {"ok": True, "released_stories": released, "review_budget_reset": False}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-park")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_st = sub.add_parser("status")
    p_st.add_argument("--state-file", type=Path, required=True)
    for name in ("release", "release-breaker"):
        p = sub.add_parser(name)
        p.add_argument("--state-file", type=Path, required=True)
        p.add_argument("--sprint-id", required=True)
        if name == "release":
            p.add_argument("--story-id", required=True)
        p.add_argument("--released-by", required=True)
        p.add_argument("--reason", required=True)
    args = parser.parse_args(argv)
    if args.cmd == "status":
        res: dict[str, Any] = _load_park_doc(args.state_file)
    elif args.cmd == "release":
        res = release_parked_story(state_file=args.state_file, sprint_id=args.sprint_id, story_id=args.story_id, released_by=args.released_by, reason=args.reason)
    else:
        res = release_breaker_parked(state_file=args.state_file, sprint_id=args.sprint_id, released_by=args.released_by, reason=args.reason)
    print(json.dumps(res, indent=2))
    return 0 if (args.cmd == "status" or res.get("ok")) else 1


if __name__ == "__main__":
    sys.exit(main())
