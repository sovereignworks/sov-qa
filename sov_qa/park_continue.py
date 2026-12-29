"""Durable park-and-continue: authenticated owner/incident release, token redaction, durable alerts, run lease."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import uuid
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    from .http_util import scrub_secrets as _http_scrub_secrets
except ImportError:  # pragma: no cover - direct importlib load
    def _http_scrub_secrets(text: str, secrets: tuple[str, ...] = ()) -> str:
        out = str(text)
        for sec in (s for s in secrets if s):
            out = out.replace(sec, "[REDACTED]")
        return out

_ARCHITECT_REASONS = frozenset({
    "round_2_needs_more_work", "review_round_cap_reached", "seat_recovery_exhausted",
    "escalate_to_architect", "stop_automatic_calls",
})
_HQ_REASONS = frozenset({"needs_human_approval", "policy_approval_required", "protected_approval_required"})
_EXTERNAL_BREAKER_REASONS = frozenset({"author_failed", "reviewer_infra_failure", "reviewer_infra_failed", "ci_timeout"})
_LABEL_DEP_PREFIXES = ("depends-on:", "depends_on:", "blocked-by:", "blocked_by:")
_STORY_CODE_RE = re.compile(r"^\s*([A-Z]{2,12}-\d+[A-Za-z0-9]*)\b")
_BEARER_RE = re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;\"']+")
_KV_RE = re.compile(r"(?i)(\"?(?:token|secret|password|api[_-]?key|access[_-]?token|refresh[_-]?token)\"?\s*[:=]\s*\"?)([^\s,;\"'}]+)")
_PREFIX_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,})\b")

PARK_RELEASE_SCHEMA = "sov-qa.park-release/1"
BREAKER_RELEASE_SCHEMA = "sov-qa.breaker-release/1"
RELEASE_RECIPIENT = "sovworks-review"
BREAKER_RELEASE_OWNERS = frozenset({"hq", "neon"})
DEFAULT_MAX_DETAIL_CHARS = 500
DEFAULT_BACKOFF_BASE_S = 30.0
DEFAULT_BACKOFF_CAP_S = 3600.0
DEFAULT_BREAKER_THRESHOLD = 2


def _scrub_secrets(text: str, secrets: Iterable[str] = ()) -> str:
    """Redact exact runtime secrets first, then Bearer headers, JSON/KV token values, and key prefixes."""
    toks = tuple(str(s) for s in secrets if s)
    out = _http_scrub_secrets(str(text or ""), toks)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _KV_RE.sub(r"\1[REDACTED]", out)
    return _PREFIX_RE.sub("[REDACTED]", out)


def _story_code(story: dict[str, Any]) -> str:
    m = _STORY_CODE_RE.match(str(story.get("title") or ""))
    return m.group(1) if m else ""


def _backoff_seconds(failures: int, *, base_s: float = DEFAULT_BACKOFF_BASE_S, cap_s: float = DEFAULT_BACKOFF_CAP_S) -> float:
    return min(cap_s, base_s * (2 ** min(max(0, failures - 1), 8)))


@contextmanager
def park_state_lock(state_file: str | Path | None) -> Iterator[None]:
    """Short exclusive flock guarding one read-modify-write cycle on parked_stories.json."""
    if state_file is None:
        yield
        return
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(path.suffix + ".lock").open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@contextmanager
def sprint_run_lease(state_file: str | Path | None) -> Iterator[bool]:
    """Non-blocking single-worker run lease separate from park_state_lock (allows concurrent release)."""
    if state_file is None:
        yield True
        return
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(path.suffix + ".run.lock").open("a+", encoding="utf-8") as fh:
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
    return {"schema_version": 1, "parked": {}, "release_history": [], "park_counters": {}, "pending_alerts": {}}


def _load_park_doc(state_file: str | Path | None) -> dict[str, Any]:
    if state_file is None or not Path(state_file).exists():
        return _empty_doc()
    raw = json.loads(Path(state_file).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError("park_state_must_be_dict")
    parked = raw.get("parked", raw)
    if not isinstance(parked, dict) or any(not isinstance(v, dict) for v in parked.values()):
        raise TypeError("park_state_parked_must_be_dict_of_dicts")
    rel, ctrs, alerts = raw.get("release_history", []), raw.get("park_counters", {}), raw.get("pending_alerts", {})
    if not isinstance(rel, list) or not isinstance(ctrs, dict) or not isinstance(alerts, dict):
        raise TypeError("park_state_metadata_invalid")
    return {
        "schema_version": 1, "parked": {str(k): dict(v) for k, v in parked.items()},
        "release_history": list(rel), "park_counters": {str(k): int(v) for k, v in ctrs.items()},
        "pending_alerts": {str(k): dict(v) for k, v in alerts.items() if isinstance(v, dict)},
    }


def load_park_state(state_file: str | Path | None) -> dict[str, dict[str, Any]]:
    with park_state_lock(state_file):
        return _load_park_doc(state_file)["parked"]


def _save_park_doc(state_file: str | Path | None, doc: dict[str, Any]) -> None:
    if state_file is None:
        return
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, path)


def owner_for_reason(reason: str, *, review: dict[str, Any] | None = None) -> str:
    clean = str(reason or "").strip().lower()
    if clean in _HQ_REASONS:
        return "hq"
    if clean in _ARCHITECT_REASONS or (isinstance(review, dict) and (review.get("stop_automatic_calls") or review.get("escalate_to_architect"))):
        return "architect"
    return "neon"


def is_breaker_reason(reason: str) -> bool:
    clean = str(reason or "").strip().lower()
    return clean in _EXTERNAL_BREAKER_REASONS or clean.startswith("exception:")


def _extract_list_field(story: dict[str, Any], field: str) -> tuple[list[str], bool, str | None]:
    if field not in story or story[field] is None:
        return [], False, None
    val = story[field]
    if not isinstance(val, (list, tuple, set)):
        return [], False, f"unreadable_dependency_field:{field}"
    out: list[str] = []
    for item in val:
        if not isinstance(item, str) or not item.strip():
            return [], False, f"unreadable_dependency_value:{field}"
        out.append(item.strip())
    return out, True, None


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


def _parse_deps_with_presence(story: dict[str, Any]) -> tuple[list[str], bool, str | None]:
    """Return (deps, explicit_depends_on_set, error). Explicit depends_on=[] means confirmed independent (ad7b0c5d)."""
    deps: list[str] = []
    explicit_list = False
    for field in ("depends_on", "blocked_by"):
        part, present, err = _extract_list_field(story, field)
        if err:
            return [], False, err
        if field == "depends_on" and present:
            explicit_list = True
        deps.extend(part)
    lbl_deps, lbl_err = _extract_label_deps(story)
    if lbl_err:
        return [], False, lbl_err
    deps.extend(lbl_deps)
    return sorted(set(deps)), explicit_list, None


def parse_story_dependencies(story: dict[str, Any]) -> tuple[list[str], str | None]:
    deps, _explicit, err = _parse_deps_with_presence(story)
    return deps, err


def _code_index(by_id: dict[str, dict[str, Any]]) -> tuple[dict[str, str], set[str]]:
    seen: dict[str, list[str]] = {}
    for sid, s in by_id.items():
        code = _story_code(s)
        if code:
            seen.setdefault(code, []).append(sid)
    return ({c: sids[0] for c, sids in seen.items() if len(sids) == 1}, {c for c, sids in seen.items() if len(sids) > 1})


def _is_marked_independent(story: dict[str, Any]) -> bool:
    if story.get("independent") is True:
        return True
    labels = story.get("labels")
    return isinstance(labels, list) and any(isinstance(lbl, str) and lbl.strip().lower() == "independent" for lbl in labels)


def _resolve_deps_for_story(
    story: dict[str, Any], by_id: dict[str, dict[str, Any]], by_code: dict[str, str], ambiguous: set[str],
) -> tuple[list[str], list[str], bool]:
    raw_deps, explicit_list, parse_err = _parse_deps_with_presence(story)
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
    # ad7b0c5d: explicit depends_on=[] means confirmed independent; NULL/omitted falls back to sprint order.
    return resolved, errors, bool(raw_deps) or explicit_list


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
    return sorted(valid, key=lambda s: (float(s["position"]), str(s["id"]))) if all(isinstance(s.get("position"), (int, float)) for s in valid) else valid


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
    """Compute transitive blocks; depends_on=[] is independent, NULL/omitted uses sprint order (ad7b0c5d)."""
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
    state_file: str | Path | None, sprint_id: str, story_id: str, occ_id: str,
    detail: str, max_chars: int, secrets: Iterable[str] = (),
) -> tuple[str, str | None]:
    cleaned = _scrub_secrets(str(detail or ""), secrets)
    if len(cleaned) <= max_chars:
        return cleaned, None
    if state_file is None:
        return f"{cleaned[:max_chars]}... (cut at {max_chars} chars; no state_file for full log)", None
    base = Path(state_file).parent / "park_details"
    base.mkdir(parents=True, exist_ok=True)
    out = base / f"{re.sub(r'[^A-Za-z0-9._-]', '_', f'{sprint_id}_{story_id}_{occ_id}')}.log"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(cleaned)
    return f"{cleaned[:max_chars]}... (cut at {max_chars} chars, full text at {out})", str(out)


def _alert_ref_id(entry: dict[str, Any]) -> str:
    if entry.get("ref_id"):
        return str(entry["ref_id"])
    occ = str(entry.get("occurrence_id") or "")
    return f"story-parked:{entry['sprint_id']}:{entry['story_id']}:{occ}" if occ else f"story-parked:{entry['sprint_id']}:{entry['story_id']}"


def _already_posted_ref(agile: Any, recipient: str, ref_id: str) -> bool | None:
    try:
        rows = agile.rpc("list_handoffs", recipient=recipient, ref_id=ref_id, limit=5)
    except Exception:  # noqa: BLE001 - retry with backoff on outage
        return None
    return any(isinstance(r, dict) and str(r.get("ref_id") or "") == ref_id for r in rows) if isinstance(rows, list) else None


def _park_alert_payload(entry: dict[str, Any]) -> tuple[str, str, str]:
    owner = entry.get("owner")
    recipient = str(entry.get("recipient") or ("sovworks_architect" if owner == "architect" else entry.get("owner", "neon")))
    topic = str(entry.get("topic") or f"Story parked ({owner}): {entry.get('reason')} ({str(entry.get('story_id') or '')[:12]})")[:120]
    body = str(entry.get("body") or (
        f"Story `{entry['story_id']}` in sprint `{entry['sprint_id']}` parked (occurrence `{entry.get('occurrence_id') or 'legacy'}`).\n"
        f"- Owner: `{owner}`\n- Reason: `{entry['reason']}`\n"
        f"- Attempts: `{entry.get('attempts', 0)}`\n- PR: `{entry.get('pr_number')}`\n"
        f"- Detail: {entry.get('detail_preview') or ''}"
    ))
    return recipient, topic, body


def _attempt_notify_entry(agile: Any, entry: dict[str, Any], *, now_ts: float | None = None, ignore_backoff: bool = False) -> bool:
    if entry.get("notified"):
        return True
    cur_ts = datetime.now(UTC).timestamp() if now_ts is None else now_ts
    if not ignore_backoff and cur_ts < float(entry.get("next_notify_at") or 0.0):
        return False
    recipient, topic, body = _park_alert_payload(entry)
    ref_id = _alert_ref_id(entry)
    exists = _already_posted_ref(agile, recipient, ref_id)
    if exists is True:
        entry.update({"notified": True, "next_notify_at": 0.0})
        return True
    if exists is None:
        fails = int(entry.get("lookup_failures") or 0) + 1
        entry.update({"lookup_failures": fails, "next_notify_at": cur_ts + _backoff_seconds(fails)})
        return False
    entry["notify_attempts"] = int(entry.get("notify_attempts") or 0) + 1
    try:
        agile.rpc("post_handoff", recipient=recipient, topic=topic, body=body, ref_id=ref_id)
        entry.update({"notified": True, "next_notify_at": 0.0})
        return True
    except Exception:  # noqa: BLE001 - retry with backoff until delivered
        entry["next_notify_at"] = cur_ts + _backoff_seconds(int(entry["notify_attempts"]))
        return False


def queue_durable_alert(state_file: str | Path | None, *, agile: Any, ref_id: str, recipient: str, topic: str, body: str, secrets: Iterable[str] = ()) -> dict[str, Any]:
    """Durably enqueue a system alert (e.g., breaker trip) and attempt immediate delivery."""
    entry: dict[str, Any] = {
        "ref_id": ref_id, "recipient": recipient, "topic": topic[:120],
        "body": _scrub_secrets(body, secrets), "notified": False,
        "notify_attempts": 0, "lookup_failures": 0, "next_notify_at": 0.0,
    }
    if state_file is not None:
        with park_state_lock(state_file):
            doc = _load_park_doc(state_file)
            entry = doc["pending_alerts"].setdefault(ref_id, entry)
            _save_park_doc(state_file, doc)
    _attempt_notify_entry(agile, entry, ignore_backoff=True)
    if state_file is not None:
        with park_state_lock(state_file):
            doc = _load_park_doc(state_file)
            doc["pending_alerts"][ref_id] = dict(entry)
            _save_park_doc(state_file, doc)
    return entry


def _reconcile_bucket(agile: Any, items: dict[str, dict[str, Any]], *, now_ts: float | None, ignore_backoff: bool) -> tuple[int, dict[str, dict[str, Any]]]:
    sent, dirty = 0, {}
    for key, entry in list(items.items()):
        if entry.get("notified"):
            continue
        before = (entry.get("notified"), entry.get("notify_attempts"), entry.get("lookup_failures"), entry.get("next_notify_at"))
        if _attempt_notify_entry(agile, entry, now_ts=now_ts, ignore_backoff=ignore_backoff):
            sent += 1
        if (entry.get("notified"), entry.get("notify_attempts"), entry.get("lookup_failures"), entry.get("next_notify_at")) != before:
            dirty[key] = dict(entry)
    return sent, dirty


def reconcile_pending_alerts(agile: Any, parked: dict[str, dict[str, Any]], state_file: str | Path | None, *, now_ts: float | None = None, ignore_backoff: bool = False) -> int:
    """Reconcile un-delivered parked AND durable system/breaker alerts even when sprint is paused."""
    doc_alerts: dict[str, dict[str, Any]] = {}
    if state_file is not None:
        with park_state_lock(state_file):
            doc_alerts = _load_park_doc(state_file)["pending_alerts"]
    s1, d1 = _reconcile_bucket(agile, parked, now_ts=now_ts, ignore_backoff=ignore_backoff)
    s2, d2 = _reconcile_bucket(agile, doc_alerts, now_ts=now_ts, ignore_backoff=ignore_backoff)
    if (d1 or d2) and state_file is not None:
        with park_state_lock(state_file):
            doc = _load_park_doc(state_file)
            for key, upd in d1.items():
                if key in doc["parked"] and doc["parked"][key].get("occurrence_id") == upd.get("occurrence_id"):
                    doc["parked"][key] = upd
            for key, upd in d2.items():
                doc["pending_alerts"][key] = upd
            _save_park_doc(state_file, doc)
    return s1 + s2


def tag_breaker_incident(state_file: str | Path | None, sprint_id: str, story_ids: Iterable[str], incident_id: str) -> None:
    """Tag ONLY the stories in a specific breaker streak with incident_id."""
    if state_file is None:
        return
    with park_state_lock(state_file):
        doc = _load_park_doc(state_file)
        for sid in story_ids:
            entry = doc["parked"].get(f"{sprint_id}:{sid}")
            if entry is not None:
                entry["breaker_incident_id"] = incident_id
        _save_park_doc(state_file, doc)


def park_story_once(
    *, agile: Any, parked: dict[str, dict[str, Any]], state_file: str | Path | None,
    sprint_id: str, story_id: str, reason: str, attempts: int = 0, pr_number: int | None = None,
    review: dict[str, Any] | None = None, detail: str = "", max_detail_chars: int = DEFAULT_MAX_DETAIL_CHARS,
    secrets: Iterable[str] = (),
) -> dict[str, Any]:
    key = f"{sprint_id}:{story_id}"
    with park_state_lock(state_file):
        doc = _load_park_doc(state_file) if state_file is not None else _empty_doc()
        existing = doc["parked"].get(key)
        if existing is not None:
            entry = existing
        else:
            seq = int(doc["park_counters"].get(key) or 0) + 1
            doc["park_counters"][key] = seq
            occ_id = f"{seq}-{uuid.uuid4().hex[:10]}"
            preview, detail_file = _save_full_detail(state_file, sprint_id, story_id, occ_id, detail, max_detail_chars, secrets)
            entry = {
                "sprint_id": sprint_id, "story_id": story_id, "occurrence_id": occ_id,
                "owner": owner_for_reason(reason, review=review), "reason": str(reason or "story_failed"),
                "attempts": int(attempts), "pr_number": pr_number, "breaker_incident_id": "",
                "detail_preview": preview, "detail_file": detail_file,
                "parked_at": datetime.now(UTC).isoformat(), "notified": False,
                "notify_attempts": 0, "lookup_failures": 0, "next_notify_at": 0.0,
            }
            doc["parked"][key] = entry
            _save_park_doc(state_file, doc)
        parked[key] = entry
    if not entry.get("notified"):
        _attempt_notify_entry(agile, entry, ignore_backoff=True)
        with park_state_lock(state_file):
            doc = _load_park_doc(state_file) if state_file is not None else _empty_doc()
            cur = doc["parked"].get(key)
            if cur is not None and cur.get("occurrence_id") == entry.get("occurrence_id"):
                doc["parked"][key] = dict(entry)
                _save_park_doc(state_file, doc)
            parked[key] = dict(entry)
    return entry


def _fetch_auth_release_receipt(agile: Any, *, handoff_id: str, ref_id: str, schema: str, allowed_senders: frozenset[str]) -> tuple[dict[str, Any] | None, str, str]:
    if agile is None or not handoff_id:
        return None, "", "release_receipt_missing"
    try:
        rows = agile.rpc("list_handoffs", recipient=RELEASE_RECIPIENT, ref_id=ref_id, limit=50)
    except Exception:  # noqa: BLE001
        return None, "", "release_receipt_unavailable"
    match = next((r for r in (rows if isinstance(rows, list) else []) if isinstance(r, dict) and str(r.get("id") or "") == handoff_id), None)
    if match is None:
        return None, "", "release_receipt_not_found"
    sender = str(match.get("sender_id") or "").strip()
    if sender not in allowed_senders:
        return None, "", f"release_wrong_owner:{sender}"
    try:
        obj = json.loads(str(match.get("body") or ""))
    except ValueError:
        return None, "", "release_receipt_invalid_json"
    if not isinstance(obj, dict) or obj.get("schema") != schema or not str(obj.get("reason") or "").strip():
        return None, "", "release_receipt_bad_payload"
    return obj, sender, ""


def release_parked_story(*, state_file: str | Path, sprint_id: str, story_id: str, agile: Any, handoff_id: str) -> dict[str, Any]:
    """Release a parked story ONLY via an authenticated Agile receipt from the recorded owner (never typed name)."""
    key = f"{sprint_id}:{story_id}"
    with park_state_lock(state_file):
        doc = _load_park_doc(state_file)
        entry = doc["parked"].get(key)
        if entry is None:
            return {"ok": False, "reason": "parked_story_not_found"}
        owner = str(entry.get("owner") or "").strip()
        allowed = frozenset({"sovworks_architect" if owner == "architect" else owner}) if owner else frozenset()
        occ = str(entry.get("occurrence_id") or "")
        obj, sender, err = _fetch_auth_release_receipt(agile, handoff_id=handoff_id, ref_id=f"park-release:{sprint_id}:{story_id}:{occ}", schema=PARK_RELEASE_SCHEMA, allowed_senders=allowed)
        if obj is None:
            return {"ok": False, "reason": err}
        if obj.get("sprint_id") != sprint_id or obj.get("story_id") != story_id or str(obj.get("occurrence_id") or "") != occ:
            return {"ok": False, "reason": "release_receipt_target_mismatch"}
        doc["parked"].pop(key)
        doc["release_history"].append({
            "sprint_id": sprint_id, "story_id": story_id, "released_by": sender, "handoff_id": handoff_id,
            "reason": str(obj["reason"]).strip(), "released_at": datetime.now(UTC).isoformat(),
            "prior_parked_entry": entry, "review_budget_reset": False,
        })
        _save_park_doc(state_file, doc)
    return {"ok": True, "released": True, "story_id": story_id, "sprint_id": sprint_id, "review_budget_reset": False}


def release_breaker_parked(*, state_file: str | Path, sprint_id: str, incident_id: str, agile: Any, handoff_id: str) -> dict[str, Any]:
    """Release ONLY stories tagged with exact breaker incident_id via an authenticated owner receipt."""
    obj, sender, err = _fetch_auth_release_receipt(agile, handoff_id=handoff_id, ref_id=f"breaker-release:{incident_id}", schema=BREAKER_RELEASE_SCHEMA, allowed_senders=BREAKER_RELEASE_OWNERS)
    if obj is None:
        return {"ok": False, "reason": err}
    if obj.get("sprint_id") != sprint_id or obj.get("incident_id") != incident_id:
        return {"ok": False, "reason": "breaker_receipt_target_mismatch"}
    released: list[str] = []
    with park_state_lock(state_file):
        doc = _load_park_doc(state_file)
        if any(isinstance(h, dict) and h.get("handoff_id") == handoff_id for h in doc["release_history"]):
            return {"ok": False, "reason": "release_receipt_already_used"}
        for key in list(doc["parked"]):
            entry = doc["parked"][key]
            if entry.get("sprint_id") == sprint_id and entry.get("breaker_incident_id") == incident_id:
                doc["parked"].pop(key)
                doc["release_history"].append({
                    "sprint_id": sprint_id, "story_id": entry["story_id"], "released_by": sender,
                    "handoff_id": handoff_id, "incident_id": incident_id, "reason": str(obj["reason"]).strip(),
                    "released_at": datetime.now(UTC).isoformat(), "breaker_resume": True,
                    "prior_parked_entry": entry, "review_budget_reset": False,
                })
                released.append(str(entry["story_id"]))
        _save_park_doc(state_file, doc)
    return {"ok": True, "incident_id": incident_id, "released_stories": released, "review_budget_reset": False}


def main(argv: list[str] | None = None) -> int:
    from .http_util import AgileClient, load_token_file

    parser = argparse.ArgumentParser(prog="sov-qa-park")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status").add_argument("--state-file", type=Path, required=True)
    for name in ("release", "release-breaker"):
        p = sub.add_parser(name)
        p.add_argument("--state-file", type=Path, required=True)
        p.add_argument("--sprint-id", required=True)
        p.add_argument("--story-id" if name == "release" else "--incident-id", required=True)
        p.add_argument("--handoff-id", required=True)
        p.add_argument("--agile-url", default="http://127.0.0.1:18780")
        p.add_argument("--agile-token-file", required=True)
    args = parser.parse_args(argv)
    if args.cmd == "status":
        res: dict[str, Any] = _load_park_doc(args.state_file)
    else:
        agile = AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url)
        res = (
            release_parked_story(state_file=args.state_file, sprint_id=args.sprint_id, story_id=args.story_id, agile=agile, handoff_id=args.handoff_id)
            if args.cmd == "release"
            else release_breaker_parked(state_file=args.state_file, sprint_id=args.sprint_id, incident_id=args.incident_id, agile=agile, handoff_id=args.handoff_id)
        )
    print(json.dumps(res, indent=2))
    return 0 if (args.cmd == "status" or res.get("ok")) else 1


if __name__ == "__main__":
    raise SystemExit(main())
