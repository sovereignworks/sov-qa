"""Real read-only workspace cross-family PR review with broker attestation & ledger."""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

from .http_util import (
    AgentClient,
    AgileClient,
    GitHubClient,
    load_token_file,
    validate_call_id,
    validate_sha,
)
from .policy import (
    DEFAULT_ENROLLED_REPOS_PATH,
    assert_external_product_repo,
    check_changed_paths,
    load_enrolled_repos,
    load_required_skill,
    required_reviewer_families,
)

SKILLS_DIR = Path(__file__).resolve().parent.parent / "skills"
REVIEW_CHECK_NAME = "sov-qa/review"
DEFAULT_REVIEW_LEDGER_PATH = "/var/lib/sovworks/qa/review_ledger.json"
_CALL_TRAILER_RE = re.compile(r"(?im)^\s*Sov-Author-Call-Id:\s*([A-Za-z0-9_-]{4,64})\s*$")
_STORY_TRAILER_RE = re.compile(r"(?im)^\s*Sov-Story-Id:\s*([A-Za-z0-9_-]{4,64})\s*$")
_BASE_SHA_TRAILER_RE = re.compile(r"(?im)^\s*Sov-Base-Sha:\s*([0-9a-f]{40})\s*$")
_PATCH_SHA_TRAILER_RE = re.compile(r"(?im)^\s*Sov-Patch-Sha256:\s*([0-9a-f]{64})\s*$")


def extract_author_call_id(text: str) -> str:
    match = _CALL_TRAILER_RE.search(text or "")
    if not match:
        raise ValueError("missing_author_call_id")
    return validate_call_id(match.group(1))


def extract_story_id(text: str) -> str | None:
    return m.group(1) if (m := _STORY_TRAILER_RE.search(text or "")) else None


_EVIDENCE_RE = re.compile(
    r"([A-Za-z0-9_./-]+\.[A-Za-z0-9]+:\d+|AssertionError|Traceback|FAILED|\brc=\d+|exit[ _]code|status \d{3})",
    re.IGNORECASE,
)
_RUNTIME_FAIL_RE = re.compile(r"(AssertionError|Traceback \(most recent call last\)|\bFAILED\s*\(|\bERROR:\s+test_|\brc=[1-9]\d*)")
_FILE_LINE_RE = re.compile(r"([A-Za-z0-9_./-]+\.[A-Za-z0-9]+):(\d+)")
_HUNK_NEW_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)


def _norm_ref_path(path: str) -> str:
    return path.removeprefix("./")


def _patch_added_lines(patch: str) -> set[int]:
    """Return actual added new-file line numbers (never context lines); fallback to deletion anchor if deletion-only."""
    added: set[int] = set()
    deleted_anchors: set[int] = set()
    cur: int | None = None
    for raw in patch.splitlines():
        if m := _HUNK_NEW_RE.match(raw):
            cur = int(m.group(1))
        elif cur is None or raw.startswith(("+++", "---", "\\")):
            continue
        elif raw.startswith("+"):
            added.add(cur)
            cur += 1
        elif raw.startswith("-"):
            deleted_anchors.add(max(1, cur))
        else:
            cur += 1
    return added or deleted_anchors


def _changed_lines_by_file(compare_files: list[dict]) -> dict[str, set[int]]:
    """Parse actual added (or deletion-anchor) new-file line numbers from GitHub compare file patches."""
    by_file: dict[str, set[int]] = {}
    for item in compare_files:
        fname = _norm_ref_path(str(item.get("filename") or "").strip())
        if fname:
            by_file[fname] = _patch_added_lines(str(item.get("patch") or ""))
    return by_file


def _extract_prior_scope_lines(prior_findings: list[str]) -> dict[str, set[int]]:
    lines: dict[str, set[int]] = {}
    for finding in prior_findings:
        for path, raw_ln in _FILE_LINE_RE.findall(finding):
            lines.setdefault(_norm_ref_path(path), set()).add(int(raw_ln))
    return lines


def _finding_in_rereview_scope(
    finding: str,
    *,
    changed_lines: dict[str, set[int]],
    prior_lines: dict[str, set[int]] | None = None,
    prior_files: set[str] | None = None,
) -> bool:
    """Allow re-review blocking findings ONLY on failing tests, prior finding lines (±3), or lines touched since prior_sha."""
    if _RUNTIME_FAIL_RE.search(finding):
        return True
    refs = _FILE_LINE_RE.findall(finding)
    if not refs:
        return False
    for path, raw_ln in refs:
        norm, ln = _norm_ref_path(path), int(raw_ln)
        if prior_lines is not None:
            if any(abs(ln - t) <= 3 for t in prior_lines.get(norm, ())):
                return True
        elif prior_files and norm in prior_files:
            return True
        if any(abs(ln - t) <= 3 for t in changed_lines.get(norm, ())):
            return True
    return False


_NON_BLOCKING_SEVERITIES = frozenset({"low", "nit", "nitpick", "style", "cosmetic", "info", "suggestion", "minor_style"})
_MEDIUM_SEVERITIES = frozenset({"medium", "med", "moderate", "followup", "follow_up"})
_CRITICAL_SEVERITIES = frozenset({"critical", "crit", "p0", "sev0"})
_EXPLICIT_NIT_RE = re.compile(r"^\s*\[?\s*(?:nit|nitpick|style|cosmetic|low)\s*\]?\s*[:\-]", re.IGNORECASE)
_NIT_TEXT_RE = re.compile(
    r"\b(?:variable name|rename\s+[`'\"]?\w+[`'\"]?\s+(?:to|for)|naming\s+(?:convention|clarity|style)|"
    r"cosmetic|formatting|whitespace|docstring\s+style|minor\s+style)\b",
    re.IGNORECASE,
)
_DEFECT_TEXT_RE = re.compile(
    r"\b(bug|crash\w*|fail\w*|error\w*|exception\w*|wrong|broken|leak\w*|race|deadlock|corrupt\w*|overwrit\w*|missing\s+test|security|bypass\w*|regression|timeout|stall\w*|duplicat\w*|mismatch\w*|strip\w*|drop\w*|los[et]\w*)",
    re.IGNORECASE,
)
MAX_REVIEW_ROUNDS = 2
MAX_R2_DELTA_CHARS = 120_000
MAX_R2_COMPARE_FILES = 300
MAX_RETRYABLE_PER_SHA_PR = 3
REVIEW_PROFILES = frozenset({"standard", "synthetic_prototype"})


_SEVERITY_MAP: dict[str, tuple[str, bool]] = {
    **{k: ("critical", False) for k in _CRITICAL_SEVERITIES},
    **{k: ("high", False) for k in ("high", "blocker", "major", "error", "p1")},
    **{k: ("medium", True) for k in _MEDIUM_SEVERITIES},
    **{k: ("low", True) for k in _NON_BLOCKING_SEVERITIES},
}


def _classify_dict_severity(item: dict) -> tuple[str, bool, bool] | None:
    """Return (canonical_severity, is_non_blocking, has_conflict); preserves explicit severity, never downgrades Critical."""
    sev = str(item.get("severity") or "").strip().lower()
    mapped = _SEVERITY_MAP.get(sev)
    blk = item.get("blocking") if isinstance(item.get("blocking"), bool) else None
    if mapped is not None:
        canon, default_non_blocking = mapped
        if blk is None or blk == (not default_non_blocking):
            return canon, default_non_blocking, False
        # Conflicting severity vs blocking flag: preserve explicit severity, hold for adjudication, never downgrade Critical.
        return canon, False, True
    if blk is not None:
        return ("high", False, False) if blk else ("low", True, False)
    return None


def _classify_severity(item: object, issue: str) -> tuple[str, bool, bool]:
    """Return (canonical_severity, is_non_blocking, has_conflict) preserving blocker/major/nit compatibility."""
    if isinstance(item, dict) and (hit := _classify_dict_severity(item)) is not None:
        return hit
    if _RUNTIME_FAIL_RE.search(issue):
        return "high", False, False
    if _EXPLICIT_NIT_RE.search(issue) or (_NIT_TEXT_RE.search(issue) and not _DEFECT_TEXT_RE.search(issue)):
        return "low", True, False
    return "high", False, False


def _finding_fingerprint(text: str) -> str:
    """Stable normalized fingerprint for detecting repeated disputes across R1 -> R2."""
    core = text.split("[evidence:", 1)[0]
    cleaned = re.sub(r":\d+", "", core.lower())
    cleaned = re.sub(r"[^a-z0-9]+", " ", cleaned).strip()
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16] if cleaned else ""


def _extract_verdict_dict(text: str) -> dict | None:
    """Extract the last JSON object containing 'verdict' even when preceded by status JSON lines."""
    dec, objs, pos = json.JSONDecoder(), [], 0
    while (idx := text.find("{", pos)) != -1:
        try:
            obj, end = dec.raw_decode(text, idx)
        except ValueError:
            pos = idx + 1
            continue
        if isinstance(obj, dict):
            objs.append(obj)
        pos = max(end, idx + 1)
    return next((o for o in reversed(objs) if "verdict" in o), objs[-1] if objs else None)


def _normalize_finding_detail(item: object) -> tuple[str, bool, str, bool]:
    """Return (formatted_finding, is_grounded_blocking, canonical_severity, has_conflict)."""
    if isinstance(item, dict):
        issue = str(item.get("issue") or item.get("detail") or item.get("summary") or "").strip() or json.dumps(item, sort_keys=True)
        evidence = str(item.get("evidence") or item.get("repro") or "").strip()
        text = (f"{issue} [evidence: {evidence}]" if evidence else issue)[:500]
        sev, non_blocking, conflict = _classify_severity(item, issue)
        if non_blocking:
            return text, False, sev, conflict
        grounded = bool(len(issue) >= 4 and evidence and _EVIDENCE_RE.search(f"{evidence} {issue}"))
        return text, grounded, sev, conflict
    text = str(item or "").strip()[:500]
    sev, non_blocking, conflict = _classify_severity(item, text)
    if non_blocking:
        return text, False, sev, conflict
    return text, bool(text and _EVIDENCE_RE.search(text)), sev, conflict


def _normalize_finding(item: object) -> tuple[str, bool]:
    """Return (formatted_finding, is_grounded_blocking)."""
    text, ok_ev, _, _ = _normalize_finding_detail(item)
    return text, ok_ev


def _invalid_verdict(summary: str, finding: str) -> dict:
    return {
        "verdict": "CHANGES_REQUESTED", "summary": summary, "findings": [finding],
        "grounded_findings": [], "critical_findings": [], "conflicting_findings": [],
        "finding_severities": [], "medium_followups": [], "nits": [],
        "evidence_valid": False,
    }


def _collect_verdict_findings(raw_items: object) -> tuple[list[str], list[str], list[str], list[str], list[dict], list[str], list[str]]:
    findings, grounded, criticals, conflicts, severities, mediums, nits = [], [], [], [], [], [], []
    if not isinstance(raw_items, list):
        return findings, grounded, criticals, conflicts, severities, mediums, nits
    for item in raw_items[:25]:
        fmt, ok_ev, sev, conflict = _normalize_finding_detail(item)
        if not fmt:
            continue
        findings.append(fmt)
        severities.append({"severity": sev, "blocking": ok_ev, "conflict": conflict, "finding": fmt})
        if sev == "critical":
            criticals.append(fmt)
        if conflict:
            conflicts.append(fmt)
        if ok_ev:
            grounded.append(fmt)
        elif not conflict and sev == "medium":
            mediums.append(fmt)
        elif not conflict and sev == "low":
            nits.append(fmt)
    return findings, grounded, criticals, conflicts, severities, mediums, nits


def parse_verdict_json(raw_answer: str) -> dict:
    """Fail-closed strict JSON verdict parser enforcing concrete evidence and shared severity taxonomy."""
    text = (raw_answer or "").strip()
    if "{" not in text or "}" not in text:
        return _invalid_verdict("malformed_review_output", "No JSON verdict found")
    parsed = _extract_verdict_dict(text)
    if parsed is None:
        return _invalid_verdict("malformed_review_json", "Invalid JSON verdict")
    verdict = str(parsed.get("verdict") or "").strip().upper()
    if verdict not in ("APPROVE", "CHANGES_REQUESTED"):
        return _invalid_verdict("invalid_verdict_value", f"Unexpected verdict: {verdict!r}")
    findings, grounded, criticals, conflicts, severities, mediums, nits = _collect_verdict_findings(parsed.get("findings"))
    return {
        "verdict": verdict, "summary": str(parsed.get("summary") or "").strip()[:1000],
        "findings": findings, "grounded_findings": grounded, "critical_findings": criticals,
        "conflicting_findings": conflicts, "finding_severities": severities,
        "medium_followups": mediums, "nits": nits,
        "evidence_valid": (verdict == "APPROVE") or bool(grounded) or bool(conflicts) or bool(criticals),
    }


def _retryable_result(
    reason: str, full_repo: str, pr_number: int, head_sha: str, author_family: str, seats: list[dict],
) -> dict:
    return {
        "ok": False, "approved": False, "retryable": True, "reason": reason,
        "repo": full_repo, "pr_number": pr_number, "head_sha": head_sha,
        "author_family": author_family, "seats": seats,
    }


def _resolve_ledger_path(ledger_path: str | Path | None) -> Path | None:
    """Resolve a durable review ledger path; return None (fail-closed hold) when no durable path is writable."""
    if ledger_path:
        return Path(ledger_path)
    if (env := os.environ.get("SOV_QA_REVIEW_LEDGER", "").strip()):
        return Path(env)
    prod = Path(DEFAULT_REVIEW_LEDGER_PATH)
    if prod.parent.is_dir() and os.access(prod.parent, os.W_OK):
        return prod
    return None


def _load_ledger(path: Path | None) -> dict:
    if path is None or not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _save_ledger(path: Path | None, data: dict) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(json.dumps(data, indent=2) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    tmp.replace(path)


@contextlib.contextmanager
def _review_file_lock(ledger_file: Path | None, *, scope_name: str | None = None, non_blocking: bool = False):
    """Durable file lock (blocking for ledger writes; non-blocking for duplicate concurrent task detection)."""
    if ledger_file is None:
        yield True
        return
    ledger_file.parent.mkdir(parents=True, exist_ok=True)
    if scope_name:
        safe = hashlib.sha256(scope_name.encode("utf-8")).hexdigest()
        lock_path = ledger_file.parent / f".{ledger_file.name}.{safe}.lock"
    else:
        lock_path = ledger_file.with_suffix(ledger_file.suffix + ".lock")
    with lock_path.open("a+", encoding="utf-8") as fh:
        flags = (fcntl.LOCK_EX | fcntl.LOCK_NB) if non_blocking else fcntl.LOCK_EX
        try:
            fcntl.flock(fh.fileno(), flags)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@contextlib.contextmanager
def _review_scope_locks(ledger_file: Path | None, task_key: str, pr_key: str):
    """Acquire non-blocking locks for all distinct scope keys in canonical sorted order."""
    with contextlib.ExitStack() as stack:
        for name in sorted({k for k in (task_key, pr_key) if k}):
            if not stack.enter_context(_review_file_lock(ledger_file, scope_name=name, non_blocking=True)):
                yield False
                return
        yield True


def _resolve_task_key(full_repo: str, pr_number: int, *, task_key: str | None = None, story_id: str | None = None) -> tuple[str, str]:
    pr_key = f"{full_repo}#{pr_number}"
    if isinstance(task_key, str) and task_key.strip():
        return task_key.strip()[:160], pr_key
    if isinstance(story_id, str) and story_id.strip():
        return f"{full_repo}:story:{story_id.strip()[:80]}", pr_key
    return pr_key, pr_key


def _max_rounds_for_profile(review_profile: str) -> int:
    clean = str(review_profile or "standard").strip().lower()
    if clean not in REVIEW_PROFILES:
        raise ValueError(f"invalid_review_profile:{review_profile!r}")
    return 1 if clean == "synthetic_prototype" else MAX_REVIEW_ROUNDS


def _build_architect_decision(
    *,
    reason: str,
    task_key: str,
    pr_key: str,
    head_sha: str,
    prior_sha: str | None,
    round_number: int,
    max_rounds: int,
    findings: list[str],
    dissent: list[dict],
    out_of_scope_critical: list[str] | None = None,
) -> dict:
    return {
        "next_owner": "architect",
        "reason": reason,
        "task_key": task_key,
        "pr_key": pr_key,
        "head_sha": head_sha,
        "prior_sha": prior_sha,
        "round_number": round_number,
        "max_rounds": max_rounds,
        "findings": list(findings[:25]),
        "dissent": list(dissent[-10:]),
        "out_of_scope_critical_findings": list((out_of_scope_critical or [])[:15]),
        "stop_automatic_calls": True,
    }


_LEDGER_STATUS_RANK = {
    "awaiting_architect_decision": 4, "in_progress": 3, "pending_seat_recovery": 3, "rejected": 2, "approved": 1,
}


def _all_alias_keys(ledger: dict, task_key: str, pr_key: str) -> set[str]:
    keys = {k for k in (task_key, pr_key) if k}
    queue = list(keys)
    while queue:
        cur = ledger.get(queue.pop())
        if not isinstance(cur, dict):
            continue
        for raw in (cur.get("task_key"), cur.get("pr_key"), *(cur.get("alias_keys") or [])):
            if isinstance(raw, str) and (clean := raw.strip()) and clean not in keys:
                keys.add(clean)
                queue.append(clean)
    return keys


def _entry_rank(entry: dict) -> tuple[int, int, int]:
    st = str(entry.get("status") or "")
    stopped = 1 if (st == "awaiting_architect_decision" or isinstance(entry.get("architect_decision"), dict)) else 0
    rounds = int(entry.get("rounds_completed") or entry.get("attempts") or 0)
    return (stopped, rounds, _LEDGER_STATUS_RANK.get(st, 0))


def _store_aliased_entry(ledger: dict, task_key: str, pr_key: str, entry: dict) -> None:
    aliases = sorted(_all_alias_keys(ledger, task_key, pr_key))
    tagged = {**entry, "alias_keys": aliases}
    for key in aliases:
        ledger[key] = tagged


def _load_task_entry(ledger: dict, task_key: str, pr_key: str) -> dict:
    cands = [e for k in _all_alias_keys(ledger, task_key, pr_key) if isinstance((e := ledger.get(k)), dict)]
    return dict(max(cands, key=_entry_rank)) if cands else {}


def _escalation_block(
    reason: str,
    *,
    task_key: str,
    pr_key: str,
    head_sha: str,
    prior_sha: str | None,
    round_number: int,
    max_rounds: int,
    prev: dict,
    existing_dec: dict | None = None,
    extra: dict | None = None,
) -> dict:
    dec = existing_dec or _build_architect_decision(
        reason=reason, task_key=task_key, pr_key=pr_key, head_sha=head_sha,
        prior_sha=prior_sha, round_number=round_number, max_rounds=max_rounds,
        findings=list(prev.get("findings") or []), dissent=list(prev.get("dissent_history") or []),
    )
    return {
        "ok": False, "approved": False, "reason": reason, "head_sha": head_sha,
        "round_number": round_number, "max_rounds": max_rounds, "stop_automatic_calls": True,
        "escalate_to_architect": True, "next_owner": "architect", "architect_decision": dec,
        "seats": [], **(extra or {}),
    }


def _prior_reviewed_sha(prev: dict) -> str | None:
    return str(prev.get("last_reviewed_sha") or prev.get("rejected_sha") or prev.get("approved_sha") or "") or None


def _check_r2_binding(
    prev: dict,
    *,
    task_key: str,
    pr_key: str,
    head_sha: str,
    base_sha: str | None,
    prior_sha: str | None,
    rounds_done: int,
    next_round: int,
    max_rounds: int,
) -> dict | None:
    if rounds_done < 1:
        return None
    prev_base, cur_base = str(prev.get("base_sha") or "").strip(), str(base_sha or "").strip()
    if not prev_base or not cur_base:
        return _escalation_block(
            "base_sha_missing_requires_reconciliation", task_key=task_key, pr_key=pr_key, head_sha=head_sha,
            prior_sha=prior_sha, round_number=next_round, max_rounds=max_rounds, prev=prev,
            extra={"prior_base_sha": prev_base or None, "base_sha": cur_base or None},
        )
    if cur_base != prev_base:
        return _escalation_block(
            "base_sha_drift", task_key=task_key, pr_key=pr_key, head_sha=head_sha,
            prior_sha=prior_sha, round_number=next_round, max_rounds=max_rounds, prev=prev,
            extra={"prior_base_sha": prev_base, "base_sha": cur_base},
        )
    if not prior_sha:
        return _escalation_block(
            "r2_delta_unavailable", task_key=task_key, pr_key=pr_key, head_sha=head_sha,
            prior_sha=None, round_number=next_round, max_rounds=max_rounds, prev=prev,
        )
    return None


def _check_seat_recovery_hold(
    prev: dict, *, task_key: str, pr_key: str, head_sha: str, base_sha: str | None,
    prior_sha: str | None, next_round: int, max_rounds: int,
) -> dict | None:
    raw_rec = prev.get("seat_recovery")
    rec: dict = raw_rec if isinstance(raw_rec, dict) else {}
    raw_bind = rec.get("binding")
    bind: dict = raw_bind if isinstance(raw_bind, dict) else {}
    if bind.get("head_sha") == head_sha and str(bind.get("base_sha") or "") == str(base_sha or ""):
        return None
    return _escalation_block(
        "stale_head_during_seat_recovery", task_key=task_key, pr_key=pr_key, head_sha=head_sha,
        prior_sha=prior_sha, round_number=int(prev.get("in_progress_round") or next_round), max_rounds=max_rounds,
        prev=prev, extra={"expected_recovery_head_sha": bind.get("head_sha"), "expected_recovery_base_sha": bind.get("base_sha")},
    )


def _check_status_holds(
    prev: dict,
    *,
    task_key: str,
    pr_key: str,
    head_sha: str,
    base_sha: str | None = None,
    prior_sha: str | None,
    rounds_done: int,
    next_round: int,
    max_rounds: int,
) -> dict | None:
    status = prev.get("status")
    if status == "in_progress":
        return _escalation_block(
            "interrupted_review_requires_reconciliation", task_key=task_key, pr_key=pr_key, head_sha=head_sha,
            prior_sha=prior_sha, round_number=int(prev.get("in_progress_round") or next_round), max_rounds=max_rounds,
            prev=prev, extra={"in_progress_head_sha": prev.get("in_progress_head_sha"), "reserved_at": prev.get("reserved_at")},
        )
    if status == "pending_seat_recovery":
        return _check_seat_recovery_hold(
            prev, task_key=task_key, pr_key=pr_key, head_sha=head_sha, base_sha=base_sha,
            prior_sha=prior_sha, next_round=next_round, max_rounds=max_rounds,
        )
    if status == "awaiting_architect_decision":
        return _escalation_block(
            "awaiting_architect_decision", task_key=task_key, pr_key=pr_key, head_sha=head_sha,
            prior_sha=prior_sha, round_number=rounds_done, max_rounds=max_rounds, prev=prev,
            existing_dec=prev.get("architect_decision") if isinstance(prev.get("architect_decision"), dict) else None,
        )
    if status == "approved" and prev.get("approved_sha") == head_sha:
        return {
            "ok": False, "approved": False, "reason": "already_approved_sha", "head_sha": head_sha,
            "round_number": rounds_done, "max_rounds": max_rounds, "stop_automatic_calls": True, "seats": [],
        }
    return None


def _check_round_preconditions(
    prev: dict,
    *,
    task_key: str,
    pr_key: str,
    head_sha: str,
    max_rounds: int,
    base_sha: str | None = None,
    expected_head_sha: str | None = None,
    max_retryable: int | None = None,
) -> tuple[dict | None, int]:
    """Enforce bounded two-round cap, exact-head evidence, durable in-progress hold, and base binding BEFORE model call."""
    rounds_done = int(prev.get("rounds_completed") or prev.get("attempts") or 0)
    resuming = prev.get("status") == "pending_seat_recovery"
    next_round = int(prev.get("in_progress_round") or (rounds_done + 1)) if resuming else (rounds_done + 1)
    prior_sha = _prior_reviewed_sha(prev)
    if expected_head_sha and validate_sha(expected_head_sha) != head_sha:
        return _escalation_block(
            "stale_head_evidence", task_key=task_key, pr_key=pr_key, head_sha=head_sha,
            prior_sha=prior_sha, round_number=next_round, max_rounds=max_rounds, prev=prev,
            extra={"expected_head_sha": expected_head_sha},
        ), next_round
    if (hold := _check_status_holds(prev, task_key=task_key, pr_key=pr_key, head_sha=head_sha, base_sha=base_sha, prior_sha=prior_sha, rounds_done=rounds_done, next_round=next_round, max_rounds=max_rounds)) is not None:
        return hold, next_round
    rejected_shas = set(prev.get("rejected_shas") or []) | ({str(prev["rejected_sha"])} if prev.get("rejected_sha") else set())
    if not resuming and head_sha in rejected_shas:
        return {"ok": False, "approved": False, "reason": "rework_shopping_blocked", "head_sha": head_sha, "stop_automatic_calls": True, "seats": []}, next_round
    if rounds_done >= max_rounds:
        return _escalation_block(
            "review_round_cap_reached", task_key=task_key, pr_key=pr_key, head_sha=head_sha,
            prior_sha=prior_sha, round_number=next_round, max_rounds=max_rounds, prev=prev,
        ), next_round
    if (bind_err := _check_r2_binding(prev, task_key=task_key, pr_key=pr_key, head_sha=head_sha, base_sha=base_sha, prior_sha=prior_sha, rounds_done=rounds_done, next_round=next_round, max_rounds=max_rounds)) is not None:
        return bind_err, next_round
    if max_retryable is not None and int((prev.get("retryable_by_sha") or {}).get(head_sha, 0)) >= max_retryable:
        return {"ok": False, "approved": False, "reason": "retryable_cap_exceeded", "head_sha": head_sha, "stop_automatic_calls": True, "seats": []}, next_round
    return None, next_round


def _is_pure_empty_rename(item: dict) -> bool:
    return str(item.get("status") or "").lower() == "renamed" and int(item.get("changes") or 0) == 0


def _patch_counts_match_metadata(patch: str, item: dict) -> bool:
    added = deleted = 0
    hunk_seen = False
    for line in patch.splitlines():
        if line.startswith("@@ "):
            hunk_seen = True
        elif hunk_seen and line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif hunk_seen and line.startswith("-") and not line.startswith("---"):
            deleted += 1
    if not hunk_seen:
        return False
    reported = int(item.get("changes") or 0)
    if reported > 0 and (added + deleted) != reported:
        return False
    if item.get("additions") is not None and added != int(item["additions"]):
        return False
    return not (item.get("deletions") is not None and deleted != int(item["deletions"]))


def _format_r2_item_chunk(item: dict) -> str | None:
    fname = str(item.get("filename") or "").strip()
    prev = str(item.get("previous_filename") or "").strip()
    status = str(item.get("status") or "").lower()
    patch = str(item.get("patch") or "")
    if not fname or (status == "renamed" and not prev):
        return None
    if _is_pure_empty_rename(item):
        return f"### {fname}\n(renamed from {prev}; 0 line changes)"
    if not patch.strip() or not _patch_counts_match_metadata(patch, item):
        return None
    hdr = f"### {fname} (renamed from {prev})" if status == "renamed" else f"### {fname}"
    return f"{hdr}\n{patch}"


def _collect_r2_patch_chunks(comp: list[dict]) -> list[str] | None:
    chunks: list[str] = []
    for item in comp:
        chunk = _format_r2_item_chunk(item)
        if chunk is None:
            return None
        chunks.append(chunk)
    return chunks


def _fetch_compare_with_ancestry(
    gh: GitHubClient, owner: str, short: str, prior_sha: str, head_sha: str,
) -> tuple[list[dict] | None, str]:
    meta_fn = getattr(gh, "compare_commits_meta", None)
    if callable(meta_fn):
        meta = meta_fn(owner, short, prior_sha, head_sha)
        if not isinstance(meta, dict):
            return None, "r2_delta_unavailable"
        mb, st = str(meta.get("merge_base_sha") or "").strip(), str(meta.get("status") or "").strip().lower()
        if mb != prior_sha or (st and st not in ("ahead", "identical")):
            return None, "r2_prior_sha_not_ancestor"
        files = meta.get("files")
        return (files if isinstance(files, list) else None), ""
    mb_fn = getattr(gh, "get_merge_base_sha", None)
    if callable(mb_fn):
        mb = mb_fn(owner, short, prior_sha, head_sha)
        if mb != prior_sha:
            return None, "r2_prior_sha_not_ancestor"
    comp = gh.compare_commits(owner, short, prior_sha, head_sha)
    return (comp if isinstance(comp, list) else None), ""


def _load_strict_r2_delta(
    gh: GitHubClient, owner: str, short: str, prior_sha: str, head_sha: str,
) -> tuple[dict[str, set[int]] | None, str, str]:
    """Fetch complete exact prior_sha..head_sha delta for R2; fail closed on non-ancestor, missing patch, or truncation."""
    try:
        comp, anc_err = _fetch_compare_with_ancestry(gh, owner, short, prior_sha, head_sha)
    except Exception:  # noqa: BLE001
        return None, "", "r2_delta_unavailable"
    if anc_err:
        return None, "", anc_err
    if not isinstance(comp, list) or not comp:
        return None, "", "r2_delta_unavailable"
    if len(comp) >= MAX_R2_COMPARE_FILES:
        return None, "", "r2_delta_truncated"
    chunks = _collect_r2_patch_chunks(comp)
    if chunks is None:
        return None, "", "r2_delta_incomplete"
    changed = _changed_lines_by_file(comp)
    if not changed or any(not changed.get(_norm_ref_path(str(it["filename"]))) for it in comp if not _is_pure_empty_rename(it)):
        return None, "", "r2_delta_incomplete"
    delta_text = "\n\n".join(chunks)
    if len(delta_text) > MAX_R2_DELTA_CHARS:
        return None, "", "r2_delta_truncated"
    return changed, delta_text, ""


def _scope_one_r2_seat(
    seat: dict, *, changed_lines: dict[str, set[int]], prior_lines: dict[str, set[int]],
) -> tuple[bool, list[str]]:
    crit_set = set(seat.get("critical_findings") or [])
    in_scope, oos_crit = [], []
    for finding in (seat.get("grounded_findings") or []):
        if _finding_in_rereview_scope(finding, changed_lines=changed_lines, prior_lines=prior_lines):
            in_scope.append(finding)
        elif finding in crit_set:
            oos_crit.append(finding)
    if oos_crit:
        seat["preserved_out_of_scope_critical"] = oos_crit
    if not in_scope and not oos_crit:
        return False, oos_crit
    seat["grounded_findings"] = in_scope + oos_crit
    seat["findings"] = in_scope + oos_crit
    return True, oos_crit


def _scope_r2_seats(
    seats: list[dict], *, changed_lines: dict[str, set[int]], prior_lines: dict[str, set[int]],
) -> tuple[bool, list[str]]:
    """Scope R2 findings to delta/prior finding lines while preserving any observed out-of-scope critical failures separately."""
    out_of_scope_criticals: list[str] = []
    for seat in seats:
        if seat["verdict"] != "CHANGES_REQUESTED" or str(seat.get("summary") or "").startswith("reviewer_same_family:"):
            continue
        ok, oos_crit = _scope_one_r2_seat(seat, changed_lines=changed_lines, prior_lines=prior_lines)
        out_of_scope_criticals.extend(oos_crit)
        if not ok:
            return False, out_of_scope_criticals
    return True, out_of_scope_criticals


def _atomic_check_and_reserve_round(
    ledger_file: Path | None,
    task_key: str,
    pr_key: str,
    *,
    head_sha: str,
    base_sha: str | None,
    max_rounds: int,
    expected_head_sha: str | None,
    max_retryable: int | None,
) -> tuple[dict, dict | None, int]:
    """Atomically check round preconditions and reserve in_progress across all aliases under one ledger lock."""
    if ledger_file is None:
        return {}, None, 1
    with _review_file_lock(ledger_file):
        ledger = _load_ledger(ledger_file)
        prev = _load_task_entry(ledger, task_key, pr_key)
        pre_err, round_number = _check_round_preconditions(
            prev, task_key=task_key, pr_key=pr_key, head_sha=head_sha,
            base_sha=base_sha, max_rounds=max_rounds, expected_head_sha=expected_head_sha,
            max_retryable=max_retryable,
        )
        if pre_err is not None:
            if (
                pre_err.get("escalate_to_architect")
                and pre_err.get("reason") != "interrupted_review_requires_reconciliation"
                and isinstance(pre_err.get("architect_decision"), dict)
            ):
                esc = {**prev, "status": "awaiting_architect_decision", "architect_decision": pre_err["architect_decision"]}
                _store_aliased_entry(ledger, task_key, pr_key, esc)
                _save_ledger(ledger_file, ledger)
            return prev, pre_err, round_number
        entry = {
            **prev, "task_key": task_key, "pr_key": pr_key, "status": "in_progress",
            "in_progress_round": round_number, "in_progress_head_sha": head_sha,
            "in_progress_base_sha": str(base_sha or prev.get("base_sha") or ""),
            "in_progress_prior_sha": _prior_reviewed_sha(prev), "max_rounds": max_rounds,
            "reserved_at": datetime.now(UTC).isoformat(),
        }
        _store_aliased_entry(ledger, task_key, pr_key, entry)
        _save_ledger(ledger_file, ledger)
        return prev, None, round_number


def _restore_unstarted_round(
    ledger_file: Path | None, task_key: str, pr_key: str, prev: dict,
) -> None:
    if ledger_file is None:
        return
    with _review_file_lock(ledger_file):
        ledger = _load_ledger(ledger_file)
        aliases = _all_alias_keys(ledger, task_key, pr_key)
        if prev:
            _store_aliased_entry(ledger, task_key, pr_key, prev)
        else:
            for key in aliases:
                ledger.pop(key, None)
        _save_ledger(ledger_file, ledger)


def _persist_seat_recovery(
    ledger_file: Path | None,
    task_key: str,
    pr_key: str,
    prev: dict,
    *,
    head_sha: str,
    base_sha: str | None,
    prior_sha: str | None,
    round_number: int,
    max_rounds: int,
    seat_recovery: dict,
    status: str = "in_progress",
) -> None:
    """Persist per-seat verdicts, call IDs, attempts, and binding durably across restarts."""
    entry = {
        **prev,
        "task_key": task_key,
        "pr_key": pr_key,
        "status": status,
        "in_progress_round": round_number,
        "in_progress_head_sha": head_sha,
        "in_progress_base_sha": str(base_sha or prev.get("base_sha") or ""),
        "in_progress_prior_sha": prior_sha,
        "max_rounds": max_rounds,
        "seat_recovery": seat_recovery,
        "updated_at": datetime.now(UTC).isoformat(),
    }
    _write_round_ledger(ledger_file, task_key, pr_key, entry)


def _record_retryable_state(
    ledger_file: Path | None, task_key: str, pr_key: str, prev: dict, head_sha: str,
) -> None:
    """Clear in-progress reservation on clean retryable seat completion and increment retryable counter."""
    if ledger_file is None:
        return
    with _review_file_lock(ledger_file):
        ledger = _load_ledger(ledger_file)
        cur = _load_task_entry(ledger, task_key, pr_key)
        retries = {**dict(cur.get("retryable_by_sha") or {}), head_sha: int((cur.get("retryable_by_sha") or {}).get(head_sha, 0)) + 1}
        restored = {k: v for k, v in prev.items() if not k.startswith("in_progress_") and k != "reserved_at"}
        restored["retryable_by_sha"] = retries
        _store_aliased_entry(ledger, task_key, pr_key, restored)
        _save_ledger(ledger_file, ledger)


MAX_PREFLIGHT_ERRORS = 50


def _record_preflight_error(
    ledger_file: Path | None,
    task_key: str,
    pr_key: str,
    *,
    reason: str,
    expected_head_sha: str,
    live_head_sha: str,
) -> None:
    """Append a zero-seat preflight mismatch to ledger history without locking status.

    Note: a round already running concurrently builds its entry from an earlier
    snapshot, so one diagnostic preflight note can be lost on overwrite; acceptable for a note.
    """
    if ledger_file is None:
        return
    with _review_file_lock(ledger_file):
        ledger = _load_ledger(ledger_file)
        cur = dict(_load_task_entry(ledger, task_key, pr_key))
        history = list(cur.get("preflight_errors") or [])
        dropped = int(cur.get("preflight_errors_dropped") or 0)
        history.append({
            "timestamp": datetime.now(UTC).isoformat(),
            "reason": reason,
            "expected_head_sha": expected_head_sha,
            "live_head_sha": live_head_sha,
        })
        if len(history) > MAX_PREFLIGHT_ERRORS:
            dropped += len(history) - MAX_PREFLIGHT_ERRORS
            history = history[-MAX_PREFLIGHT_ERRORS:]
        cur["preflight_errors"] = history
        if dropped:
            cur["preflight_errors_dropped"] = dropped
        _store_aliased_entry(ledger, task_key, pr_key, cur)
        _save_ledger(ledger_file, ledger)


def _persist_escalation(
    ledger_file: Path | None, task_key: str, pr_key: str, prev: dict, decision: dict,
) -> None:
    if ledger_file is None:
        return
    with _review_file_lock(ledger_file):
        ledger = _load_ledger(ledger_file)
        entry = {
            **_load_task_entry(ledger, task_key, pr_key),
            **prev,
            "status": "awaiting_architect_decision",
            "architect_decision": decision,
        }
        _store_aliased_entry(ledger, task_key, pr_key, entry)
        _save_ledger(ledger_file, ledger)


def _determine_stop_reason(
    *,
    approved: bool,
    conflicting_findings: list[str],
    repeated_dispute: bool,
    out_of_scope_critical: list[str],
    round_number: int,
    max_rounds: int,
) -> tuple[bool, str]:
    if conflicting_findings:
        return True, "conflicting_severity_adjudication"
    if approved:
        return False, ""
    if repeated_dispute:
        return True, "repeated_dispute"
    if out_of_scope_critical:
        return True, "out_of_scope_critical_failure"
    if round_number < max_rounds:
        return False, ""
    return True, ("synthetic_prototype_round_cap_reached" if max_rounds == 1 else "round_2_needs_more_work")


def _write_round_ledger(
    ledger_file: Path | None, task_key: str, pr_key: str, entry: dict,
) -> None:
    if ledger_file is None:
        return
    with _review_file_lock(ledger_file):
        ledger = _load_ledger(ledger_file)
        _store_aliased_entry(ledger, task_key, pr_key, entry)
        _save_ledger(ledger_file, ledger)


def _build_round_ledger_entry(
    *,
    task_key: str,
    pr_key: str,
    prev: dict,
    head_sha: str,
    base_sha: str | None,
    prior_sha: str | None,
    round_number: int,
    max_rounds: int,
    approved: bool,
    must_stop: bool,
    decision: dict | None,
    dissent_history: list[dict],
    all_findings: list[str],
    all_fps: set[str],
    extra_fields: dict | None = None,
) -> dict:
    base = {
        "task_key": task_key, "pr_key": pr_key, "attempts": round_number, "rounds_completed": round_number,
        "max_rounds": max_rounds, "last_reviewed_sha": head_sha,
        "base_sha": str(base_sha or prev.get("base_sha") or ""),
        "dissent_history": dissent_history, "architect_decision": decision,
        **(extra_fields or {}),
    }
    if prev.get("preflight_errors"):
        base["preflight_errors"] = list(prev["preflight_errors"])
    if prev.get("preflight_errors_dropped"):
        base["preflight_errors_dropped"] = int(prev["preflight_errors_dropped"])
    if approved:
        return {**base, "approved_sha": head_sha, "status": "approved"}
    prior_list = [*list(prev.get("rejected_shas") or []), *([prior_sha] if prior_sha else []), head_sha]
    return {
        **base, "rejected_sha": head_sha, "rejected_shas": list(dict.fromkeys(prior_list))[-20:],
        "findings": all_findings[:25], "finding_fingerprints": sorted(all_fps)[:50],
        "status": "awaiting_architect_decision" if must_stop else "changes_requested",
    }


def _finalize_round_outcome(
    *,
    ledger_file: Path | None,
    task_key: str,
    pr_key: str,
    prev: dict,
    head_sha: str,
    base_sha: str | None = None,
    prior_sha: str | None,
    round_number: int,
    max_rounds: int,
    approved: bool,
    seats: list[dict],
    all_findings: list[str],
    out_of_scope_critical: list[str],
    conflicting_findings: list[str] | None = None,
    extra_fields: dict | None = None,
) -> dict:
    """Persist durable round state, detect conflicts / repeated disputes / R2 cap, and preserve dissent."""
    conflicts = list(conflicting_findings or [])
    dissent_entry = {
        "round": round_number, "head_sha": head_sha, "approved": approved,
        "seats": [{"family": s.get("family"), "call_id": s.get("call_id"), "verdict": s.get("verdict"), "summary": str(s.get("summary") or "")[:300]} for s in seats],
        "findings": list(all_findings[:25]), "out_of_scope_critical_findings": list(out_of_scope_critical[:15]),
        "conflicting_findings": conflicts[:15],
    }
    dissent_history = [*list(prev.get("dissent_history") or []), dissent_entry][-10:]
    prior_fps = set(prev.get("finding_fingerprints") or []) or {fp for f in (prev.get("findings") or []) if (fp := _finding_fingerprint(str(f)))}
    cur_fps = {fp for f in all_findings if (fp := _finding_fingerprint(f))}
    repeated_dispute = bool(not approved and round_number >= 2 and (cur_fps & prior_fps))
    must_stop, stop_reason = _determine_stop_reason(
        approved=approved, conflicting_findings=conflicts, repeated_dispute=repeated_dispute,
        out_of_scope_critical=out_of_scope_critical, round_number=round_number, max_rounds=max_rounds,
    )
    decision = (
        _build_architect_decision(
            reason=stop_reason, task_key=task_key, pr_key=pr_key, head_sha=head_sha, prior_sha=prior_sha,
            round_number=round_number, max_rounds=max_rounds, findings=all_findings,
            dissent=dissent_history, out_of_scope_critical=out_of_scope_critical,
        )
        if must_stop else None
    )
    if decision is not None and conflicts:
        decision["conflicting_findings"] = conflicts[:15]
    entry = _build_round_ledger_entry(
        task_key=task_key, pr_key=pr_key, prev=prev, head_sha=head_sha, base_sha=base_sha, prior_sha=prior_sha,
        round_number=round_number, max_rounds=max_rounds, approved=approved, must_stop=must_stop,
        decision=decision, dissent_history=dissent_history, all_findings=all_findings, all_fps=prior_fps | cur_fps,
        extra_fields=extra_fields,
    )
    _write_round_ledger(ledger_file, task_key, pr_key, entry)
    return {
        "round_number": round_number, "max_rounds": max_rounds, "task_key": task_key,
        "repeated_dispute": repeated_dispute, "stop_automatic_calls": must_stop,
        "escalate_to_architect": must_stop, "next_owner": "architect" if must_stop else None,
        "architect_decision": decision, "out_of_scope_critical_findings": out_of_scope_critical,
        "conflicting_findings": conflicts,
        **({"reason": stop_reason} if stop_reason else {}),
    }


def _review_prompt(
    repo_slug: str,
    pr: dict,
    changed_files: list[str],
    skill_text: str,
    *,
    story_context: dict | None = None,
    prior_sha: str | None = None,
    prior_findings: list[str] | None = None,
    incremental_files: list[str] | None = None,
) -> str:
    parts = [
        skill_text.strip(),
        f"\nRepository: {repo_slug}",
        f"PR #{pr['number']}: {pr.get('title', '')}",
        f"Head SHA: {pr['head']['sha']}",
        f"Changed files ({len(changed_files)}): {', '.join(changed_files)}",
        f"PR Description:\n{pr.get('body', '')}",
    ]
    if story_context:
        parts.append(
            f"\nStory Title: {story_context.get('title', '')}\n"
            f"Story Acceptance Criteria / Specification:\n{str(story_context.get('body') or '')[:4000]}"
        )
    if prior_sha and incremental_files is not None:
        prior_txt = "\n".join(f"- {f}" for f in (prior_findings or [])) or "- (none recorded)"
        parts.append(
            f"\nROUND 2 DELTA-ONLY REVIEW — SCOPED RE-REVIEW MODE (NO CUMULATIVE RE-AUDIT; prior reviewed SHA: {prior_sha}):\n"
            f"Inspect ONLY the exact prior-tree to current-tree delta (`git diff {prior_sha}..{pr['head']['sha']}`) "
            f"covering: {', '.join(incremental_files) or '(none)'}, plus prior findings and directly affected behavior.\n"
            f"Verify these prior blocking findings are resolved:\n{prior_txt}\n"
            "Do NOT re-audit untouched lines unless a test fails or a critical failure is observed."
        )
    parts.append(
        "\nInspect the real files on disk and run the repo test suite. "
        'Reply ONLY with JSON: {"verdict": "APPROVE" | "CHANGES_REQUESTED", "summary": "...", '
        '"findings": [{"severity": "critical|high|medium|low", "issue": "...", "evidence": "file:line or failing test output / repro"}]}.'
    )
    return "\n".join(parts)


def _with_story_id(payload: dict, att: dict) -> dict:
    if att.get("story_id"):
        payload["story_id"] = str(att["story_id"])
    return payload


def _check_trailer_digest(att: dict, trailer_src: str, field: str, regex: re.Pattern[str], err: str) -> None:
    expected = att.get(field)
    if not expected:
        return
    match = regex.search(trailer_src)
    if not match or expected != match.group(1):
        raise PermissionError(err)


def _verify_author_attestation(
    gh: GitHubClient, agent: AgentClient, owner: str, short: str, full_repo: str, pr: dict, head_sha: str,
) -> tuple[str, str, dict, str]:
    head_commit = gh.get_commit(owner, short, head_sha)
    commit_msg = str((head_commit.get("commit") or {}).get("message") or "")
    trailer_src = commit_msg or str(pr.get("body") or "")
    author_call_id = extract_author_call_id(trailer_src)
    att = agent.get_attestation(author_call_id)
    head_branch = str((pr.get("head") or {}).get("ref") or "")
    att_branch = att.get("target_branch")
    if att.get("state") != "done" or att.get("target_repo") not in (full_repo, short) or not att_branch or att_branch != head_branch:
        raise PermissionError("invalid_author_attestation")
    _check_trailer_digest(att, trailer_src, "workspace_base_sha", _BASE_SHA_TRAILER_RE, "author_attestation_base_sha_mismatch")
    _check_trailer_digest(att, trailer_src, "workspace_patch_sha256", _PATCH_SHA_TRAILER_RE, "author_attestation_patch_sha_mismatch")
    author_family = str(att.get("family") or "").strip().lower()
    if not author_family:
        raise PermissionError("missing_author_family_in_attestation")
    return author_call_id, author_family, att, trailer_src


def _eval_pr_seat_run(run: dict, seat_idx: int, used_families: set[str]) -> tuple[dict, bool]:
    fam = str(run.get("family") or "").strip().lower()
    if run.get("state") != "done" or not fam:
        verdict = {"verdict": "INFRA_ERROR", "summary": f"reviewer_infra_failed:{run.get('error') or run.get('state')}", "findings": [f"Reviewer seat {seat_idx + 1} infra failure: state={run.get('state')} error={run.get('error')}"]}
        return {"call_id": run.get("id"), "family": fam, "lane_key": run.get("lane_key"), "model": run.get("model"), "input_tokens": run.get("input_tokens"), "output_tokens": run.get("output_tokens"), "cache_read_tokens": run.get("cache_read_tokens"), **verdict}, True
    if fam in used_families:
        verdict = {"verdict": "CHANGES_REQUESTED", "summary": f"reviewer_same_family:{fam}", "findings": [f"Reviewer seat {seat_idx + 1} violated cross-family rule: family={fam}"]}
    else:
        used_families.add(fam)
        verdict = parse_verdict_json(str(run.get("answer") or ""))
    return {"call_id": run.get("id"), "family": fam, "lane_key": run.get("lane_key"), "model": run.get("model"), "input_tokens": run.get("input_tokens"), "output_tokens": run.get("output_tokens"), "cache_read_tokens": run.get("cache_read_tokens"), **verdict}, False


def _run_pr_review_seats(
    *,
    agent: AgentClient,
    att: dict,
    prompt: str,
    short: str,
    full_repo: str,
    head_sha: str,
    author_family: str,
    needed: int,
    candidate_families: tuple[str, ...],
) -> tuple[list[dict], bool]:
    seats: list[dict] = []
    used_families: set[str] = {author_family}
    for seat_idx in range(needed):
        payload = _with_story_id({
            "prompt": prompt, "input_tiers": ["external_ok"], "writable_workspace": False,
            "workspace_repo": short, "workspace_ref": head_sha, "exclude_family": author_family,
            "target_repo": full_repo, "timeout_s": 300, "wait_s": 60,
        }, att)
        if seat_idx > 0:
            next_fam = next((f for f in candidate_families if f not in used_families), None)
            if not next_fam:
                raise RuntimeError("insufficient_distinct_reviewer_families")
            payload["select"] = {"family": next_fam, "review_tier": "top"}
        else:
            payload["select"] = {"review_tier": "top"}
        seat_doc, failed = _eval_pr_seat_run(agent.call_and_wait(payload), seat_idx, used_families)
        seats.append(seat_doc)
        if failed:
            return seats, True
    return seats, False


def review_pr(
    *,
    repo_slug: str,
    pr_number: int,
    enrolled: dict,
    gh: GitHubClient,
    agent: AgentClient,
    agile: AgileClient | None = None,
    review_id: str | None = None,
    reviewer_id: str | None = None,
    ledger_path: str | Path | None = None,
    candidate_families: tuple[str, ...] = ("anthropic", "google", "openai", "meta", "xai"),
    task_key: str | None = None,
    review_profile: str = "standard",
    expected_head_sha: str | None = None,
) -> dict:
    """Review a PR inside a real read-only bwrap workspace with bounded two-round cross-family enforcement."""
    max_rounds = _max_rounds_for_profile(review_profile)
    owner, short = assert_external_product_repo(repo_slug, enrolled)
    full_repo = f"{owner}/{short}"
    pr = gh.get_pr(owner, short, pr_number)
    head_sha = validate_sha(str(pr["head"]["sha"]))
    base_sha = str((pr.get("base") or {}).get("sha") or "").strip()
    pr_files = gh.list_pr_files(owner, short, pr_number)

    try:
        safe_files = check_changed_paths(pr_files)
    except (PermissionError, ValueError) as exc:
        gh.create_check_run(
            owner, short, name=REVIEW_CHECK_NAME, head_sha=head_sha,
            conclusion="failure", title="Protected path violation", summary=str(exc),
        )
        return {"ok": False, "approved": False, "reason": str(exc), "head_sha": head_sha}

    ledger_file = _resolve_ledger_path(ledger_path)
    pr_key = f"{full_repo}#{pr_number}"
    if ledger_file is None:
        return _escalation_block(
            "review_ledger_unavailable", task_key=task_key or pr_key, pr_key=pr_key,
            head_sha=head_sha, prior_sha=None, round_number=0, max_rounds=max_rounds, prev={},
        )
    # Fast fail-closed check before attestation/model calls when PR key already locked/exhausted/interrupted.
    pre_ledger = _load_ledger(ledger_file)
    fast_prev = _load_task_entry(pre_ledger, task_key or pr_key, pr_key)
    fast_err, _ = _check_round_preconditions(
        fast_prev, task_key=task_key or pr_key, pr_key=pr_key, head_sha=head_sha,
        base_sha=base_sha, max_rounds=max_rounds, expected_head_sha=expected_head_sha,
        max_retryable=MAX_RETRYABLE_PER_SHA_PR,
    )
    if fast_err is not None:
        is_zero_seat_stale = (
            fast_err.get("reason") == "stale_head_evidence"
            and fast_prev.get("status") not in ("in_progress", "pending_seat_recovery")
        )
        if is_zero_seat_stale and expected_head_sha:
            _record_preflight_error(
                ledger_file, task_key or pr_key, pr_key,
                reason="stale_head_evidence",
                expected_head_sha=validate_sha(expected_head_sha),
                live_head_sha=head_sha,
            )
            return {**fast_err, "escalate_to_architect": False, "model_calls": 0}
        if fast_err.get("escalate_to_architect") and isinstance(fast_err.get("architect_decision"), dict):
            _persist_escalation(ledger_file, task_key or pr_key, pr_key, fast_prev, fast_err["architect_decision"])
        return fast_err

    author_call_id, author_family, att, trailer_src = _verify_author_attestation(gh, agent, owner, short, full_repo, pr, head_sha)
    story_id = extract_story_id(trailer_src) or (str(att["story_id"]) if att.get("story_id") else None)
    resolved_task_key, pr_key = _resolve_task_key(full_repo, pr_number, task_key=task_key, story_id=story_id)
    with _review_scope_locks(ledger_file, resolved_task_key, pr_key) as acquired:
        if not acquired:
            return {
                "ok": False, "approved": False, "reason": "duplicate_concurrent_review",
                "task_key": resolved_task_key, "head_sha": head_sha, "stop_automatic_calls": True, "seats": [],
            }
        prev, pre_err, round_number = _atomic_check_and_reserve_round(
            ledger_file, resolved_task_key, pr_key, head_sha=head_sha, base_sha=base_sha,
            max_rounds=max_rounds, expected_head_sha=expected_head_sha, max_retryable=MAX_RETRYABLE_PER_SHA_PR,
        )
        if pre_err is not None:
            return pre_err

        needed = required_reviewer_families(safe_files)
        skill_text = load_required_skill(SKILLS_DIR / "review.md")
        prior_sha = _prior_reviewed_sha(prev)
        prior_findings = [str(f) for f in (prev.get("findings") or [])]
        changed_lines: dict[str, set[int]] | None = None
        prior_lines = _extract_prior_scope_lines(prior_findings)
        if round_number >= 2 or prior_sha:
            changed_lines, _, delta_err = _load_strict_r2_delta(gh, owner, short, prior_sha or "", head_sha)
            if changed_lines is None:
                dec = _build_architect_decision(
                    reason=delta_err or "r2_delta_unavailable", task_key=resolved_task_key, pr_key=pr_key,
                    head_sha=head_sha, prior_sha=prior_sha, round_number=round_number,
                    max_rounds=max_rounds, findings=prior_findings, dissent=list(prev.get("dissent_history") or []),
                )
                _persist_escalation(ledger_file, resolved_task_key, pr_key, prev, dec)
                return {
                    "ok": False, "approved": False, "reason": delta_err or "r2_delta_unavailable", "head_sha": head_sha,
                    "prior_sha": prior_sha, "round_number": round_number, "max_rounds": max_rounds,
                    "stop_automatic_calls": True, "escalate_to_architect": True, "next_owner": "architect",
                    "architect_decision": dec, "seats": [],
                }
        story_context: dict | None = None
        if agile is not None and story_id:
            try:
                hist = agile.rpc("story_history", story_id=story_id)
                if isinstance(hist, dict) and isinstance(hist.get("story"), dict):
                    story_context = hist["story"]
            except Exception:  # noqa: BLE001
                story_context = None
        prompt = _review_prompt(
            full_repo, pr, safe_files, skill_text, story_context=story_context,
            prior_sha=prior_sha, prior_findings=prior_findings,
            incremental_files=sorted(changed_lines) if changed_lines is not None else None,
        )
        seats, infra_error = _run_pr_review_seats(
            agent=agent, att=att, prompt=prompt, short=short, full_repo=full_repo,
            head_sha=head_sha, author_family=author_family, needed=needed, candidate_families=candidate_families,
        )
        if infra_error:
            if any(s.get("verdict") == "CHANGES_REQUESTED" for s in seats):
                dissent_entry = {"round": round_number, "head_sha": head_sha, "seats": [{"family": s["family"], "verdict": s["verdict"], "call_id": s.get("call_id")} for s in seats]}
                dec = _build_architect_decision(
                    reason="seat_routing_fault_with_dissent", task_key=resolved_task_key, pr_key=pr_key, head_sha=head_sha,
                    prior_sha=prior_sha, round_number=round_number, max_rounds=max_rounds,
                    findings=[f for s in seats for f in (s.get("grounded_findings") or s.get("findings") or [])],
                    dissent=[*list(prev.get("dissent_history") or []), dissent_entry],
                )
                _persist_escalation(ledger_file, resolved_task_key, pr_key, prev, dec)
                return {**_retryable_result("reviewer_infra_failure", full_repo, pr_number, head_sha, author_family, seats), "stop_automatic_calls": True, "escalate_to_architect": True, "next_owner": "architect", "architect_decision": dec}
            _record_retryable_state(ledger_file, resolved_task_key, pr_key, prev, head_sha)
            return _retryable_result("reviewer_infra_failure", full_repo, pr_number, head_sha, author_family, seats)
        if any(s["verdict"] == "CHANGES_REQUESTED" and not s.get("evidence_valid", True) for s in seats):
            _record_retryable_state(ledger_file, resolved_task_key, pr_key, prev, head_sha)
            return _retryable_result("ungrounded_review_findings", full_repo, pr_number, head_sha, author_family, seats)
        out_of_scope_critical: list[str] = []
        conflicting_findings = [f for s in seats for f in (s.get("conflicting_findings") or [])]
        critical_findings = [f for s in seats for f in (s.get("critical_findings") or [])]
        if changed_lines is not None and not conflicting_findings:
            scope_ok, out_of_scope_critical = _scope_r2_seats(seats, changed_lines=changed_lines, prior_lines=prior_lines)
            if not scope_ok:
                _record_retryable_state(ledger_file, resolved_task_key, pr_key, prev, head_sha)
                return _retryable_result("out_of_scope_rereview_findings", full_repo, pr_number, head_sha, author_family, seats)

        blocking_findings = [f for s in seats for f in (s.get("grounded_findings") or [])]
        reviewer_families = [s["family"] for s in seats if s["family"] and s["family"] != author_family]
        approved = (
            len(set(reviewer_families)) >= needed
            and all(s["verdict"] == "APPROVE" for s in seats)
            and not conflicting_findings
            and not critical_findings
            and not blocking_findings
        )
        summary_lines = [
            f"Author family (broker-attested): `{author_family}` (call `{author_call_id}`) | Round `{round_number}/{max_rounds}`",
            f"Required non-author families: `{needed}` | Reviewer families: `{', '.join(reviewer_families)}`",
            *(f"- Seat {idx} (`{seat['family']}`, call `{seat.get('call_id')}`): **{seat['verdict']}** — {seat['summary']}" for idx, seat in enumerate(seats, 1)),
        ]
        all_findings = [f for seat in seats for f in (seat.get("grounded_findings") or seat.get("conflicting_findings") or seat["findings"])]
        summary = "\n".join(summary_lines)
        gh.create_check_run(
            owner, short, name=REVIEW_CHECK_NAME, head_sha=head_sha,
            conclusion="success" if approved else "action_required",
            title="Cross-family review approved" if approved else "Changes requested",
            summary=summary,
        )
        conv = _finalize_round_outcome(
            ledger_file=ledger_file, task_key=resolved_task_key, pr_key=pr_key, prev=prev,
            head_sha=head_sha, base_sha=base_sha, prior_sha=prior_sha, round_number=round_number,
            max_rounds=max_rounds, approved=approved, seats=seats, all_findings=all_findings,
            out_of_scope_critical=out_of_scope_critical, conflicting_findings=conflicting_findings,
        )
        if agile is not None and review_id and reviewer_id:
            agile.rpc("claim_review", review_id=review_id, reviewer_id=reviewer_id)
            agile.rpc("record_review_verdict", review_id=review_id, reviewer_id=reviewer_id, verdict="approved" if approved else "changes_requested", summary=summary[:1000], findings=all_findings[:25])
        return {
            "ok": True, "approved": approved, "repo": full_repo, "pr_number": pr_number,
            "head_sha": head_sha, "author_family": author_family, "reviewer_families": reviewer_families,
            "required_families": needed, "seats": seats, **conv,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-review")
    for flag, kw in (
        ("--repo", {"required": True}), ("--pr", {"type": int, "required": True}),
        ("--enrolled-repos", {"default": str(DEFAULT_ENROLLED_REPOS_PATH)}),
        ("--github-api", {"default": "https://api.github.com"}), ("--github-token-file", {"required": True}),
        ("--agent-url", {"default": "http://127.0.0.1:18790"}), ("--agent-token-file", {"required": True}),
        ("--agile-url", {"default": "http://127.0.0.1:18780"}), ("--agile-token-file", {}),
        ("--review-id", {}), ("--reviewer-id", {}),
        ("--ledger-file", {"default": DEFAULT_REVIEW_LEDGER_PATH}),
        ("--task-key", {"default": None}),
        ("--review-profile", {"default": "standard", "choices": ("standard", "synthetic_prototype")}),
        ("--expected-head-sha", {"default": None}),
    ):
        parser.add_argument(flag, **kw)  # type: ignore[arg-type]
    args = parser.parse_args(argv)

    result = review_pr(
        repo_slug=args.repo, pr_number=args.pr, enrolled=load_enrolled_repos(args.enrolled_repos),
        gh=GitHubClient(load_token_file(args.github_token_file), api_base=args.github_api),
        agent=AgentClient(load_token_file(args.agent_token_file), base_url=args.agent_url),
        agile=AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url) if args.agile_token_file else None,
        review_id=args.review_id, reviewer_id=args.reviewer_id, ledger_path=args.ledger_file,
        task_key=args.task_key, review_profile=args.review_profile, expected_head_sha=args.expected_head_sha,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("approved") else (2 if result.get("retryable") else 1)


if __name__ == "__main__":
    sys.exit(main())
