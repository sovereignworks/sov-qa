"""Deterministic v3 two-key + 24h trust-root cooling-off verifier (server created_at & non-bot origin)."""
from __future__ import annotations

import json
import logging
from collections.abc import Iterable

_LOG = logging.getLogger(__name__)
from datetime import UTC, datetime, timedelta
from typing import Any

TWO_KEY_SCHEMA = "sov-qa.two-key-approval/1"
TWO_KEY_RECEIPT_KEYS = frozenset({
    "schema", "decision", "role", "repo", "pr_number",
    "head_sha", "base_sha", "protected_blob_digest", "signed_at", "reason",
})
DEFAULT_PRIMARY_DECIDERS = frozenset({"sovworks_architect"})
DEFAULT_SECONDARY_DECIDERS = frozenset({"hq", "helm"})
EVIDENCE_SCHEMA = "sov-qa.test-evidence/1"
DEFAULT_EVIDENCE_EMITTERS = frozenset({"sovworks-review"})
DEFAULT_REQUIRED_EVIDENCE_CHECKS = frozenset({"refusal_proof", "story_run", "planted_faults"})
DEFAULT_EVIDENCE_MAX_AGE = timedelta(hours=168)
COOLING_OFF_WINDOW = timedelta(hours=24)
MAX_CLOCK_SKEW = timedelta(seconds=60)
MIN_PLAUSIBLE_UTC = datetime(2020, 1, 1, tzinfo=UTC)
BOT_SUBMITTER_LOGINS = frozenset({
    "sovworks-builder[bot]",
    "sovworks-builder",
    "github-actions[bot]",
    "dependabot[bot]",
    "renovate[bot]",
})
GITHUB_LOGIN_TO_PRINCIPAL = {
    "sovworks-architect": "sovworks_architect",
    "sovworks_architect": "sovworks_architect",
}


def _norm_path_set(values: Iterable[Any] | None) -> set[str]:
    return {str(p).strip().replace("\\", "/").lstrip("/").lower() for p in (values or ())}


def _matches_any(norm: str, exact: set[str], prefixes: tuple[str, ...]) -> bool:
    return norm in exact or any(norm.startswith(p) for p in prefixes)


def is_trust_root_change(protected_files: Iterable[str], policy: dict[str, Any] | None = None) -> bool:
    """Default every Class C protected file to trust-root (24h cooling-off), derived from policy JSON."""
    pol = policy or {}
    c_exact, c_pre = _norm_path_set(pol.get("class_c_explicit_exact")), tuple(_norm_path_set(pol.get("class_c_explicit_prefixes")))
    b_exact, b_pre = _norm_path_set(pol.get("class_b_non_gate_exact")), tuple(_norm_path_set(pol.get("class_b_non_gate_prefixes")))
    for rel in protected_files:
        norm = str(rel or "").strip().replace("\\", "/").lstrip("/").lower()
        if not norm:
            continue
        if _matches_any(norm, c_exact, c_pre) or policy is None:
            return True
        if not _matches_any(norm, b_exact, b_pre):
            return True
    return False


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_json_key:{k}")
        out[k] = v
    return out


def _parse_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(UTC)


def _check_envelope(row: dict[str, Any], repo_slug: str, pr_number: int) -> tuple[str | None, str | None]:
    raw_sender = row.get("sender_id")
    if not isinstance(raw_sender, str) or not raw_sender or raw_sender != raw_sender.strip():
        return None, "missing_or_malformed_sender"
    if row.get("recipient") != "sovworks-review":
        return None, "wrong_recipient"
    if row.get("ref_id") != f"two-key:{repo_slug}#{pr_number}":
        return None, "wrong_ref_id"
    return raw_sender, None


def resolve_actual_author_principal(github_login: str, *, trusted_origin_author: str = "") -> str:
    """Resolve real non-bot author principal; without trusted origin, fail closed for markcromwell and unmapped logins."""
    origin = str(trusted_origin_author or "").strip()
    if origin:
        if origin.lower() in BOT_SUBMITTER_LOGINS:
            return ""
        return GITHUB_LOGIN_TO_PRINCIPAL.get(origin.lower(), origin)
    login = str(github_login or "").strip().lower()
    if not login or login in BOT_SUBMITTER_LOGINS:
        return ""
    return GITHUB_LOGIN_TO_PRINCIPAL.get(login, "")


def _parse_server_created_at(row: dict[str, Any], now_utc: datetime) -> datetime | None:
    ts = _parse_utc(row.get("created_at"))
    if ts is None or ts < MIN_PLAUSIBLE_UTC or ts > now_utc + MAX_CLOCK_SKEW:
        return None
    return ts


def _parse_envelope_and_payload(
    row: dict[str, Any],
    *,
    repo_slug: str,
    pr_number: int,
    now_utc: datetime,
) -> tuple[dict[str, Any] | None, str | None, datetime | None, str | None]:
    sender, env_err = _check_envelope(row, repo_slug, pr_number)
    if env_err is not None or sender is None:
        return None, None, None, env_err
    body = str(row.get("body") or "")
    if not body.startswith("{") or not body.endswith("}"):
        return None, None, None, "not_strict_json"
    try:
        obj = json.loads(body, object_pairs_hook=_no_dup_keys)
    except ValueError as exc:
        return None, None, None, f"invalid_json:{exc}"
    if not isinstance(obj, dict) or set(obj) != TWO_KEY_RECEIPT_KEYS or obj["schema"] != TWO_KEY_SCHEMA:
        return None, None, None, "schema_or_keys_mismatch"
    if obj["repo"] != repo_slug or type(obj["pr_number"]) is not int or obj["pr_number"] != pr_number:
        return None, None, None, "target_mismatch"
    # Authoritative timestamp is server-recorded created_at ONLY; payload signed_at is ignored for cooldown/ordering.
    server_ts = _parse_server_created_at(row, now_utc)
    return (obj, sender, server_ts, None) if server_ts is not None else (None, None, None, "invalid_server_created_at")


def _check_binding_and_time(
    obj: dict[str, Any],
    ts: datetime,
    *,
    head_sha: str,
    base_sha: str,
    protected_blob_digest: str,
    now_utc: datetime,
) -> str | None:
    if ts > now_utc + MAX_CLOCK_SKEW:
        return "future_signed_at"
    if obj["base_sha"] != base_sha:
        return "stale_base_sha"
    if obj["head_sha"] != head_sha:
        return "head_sha_mismatch"
    if obj["protected_blob_digest"] != protected_blob_digest:
        return "protected_blob_digest_mismatch"
    return None


def _collect_latest_revocations(
    rows: Iterable[dict[str, Any]],
    *,
    repo_slug: str,
    pr_number: int,
    allowed_revokers: frozenset[str],
    now_utc: datetime,
) -> dict[str, datetime]:
    latest_rev: dict[str, datetime] = {}
    for row in rows:
        obj, sender, ts, err = _parse_envelope_and_payload(row, repo_slug=repo_slug, pr_number=pr_number, now_utc=now_utc)
        if err is not None or obj is None or sender is None or ts is None:
            continue
        if obj["decision"] != "REVOKE" or sender not in allowed_revokers:
            continue
        # Any well-formed REVOKE from an allowed signer for this repo/PR blocks until signer re-approves.
        latest_rev[sender] = max(ts, latest_rev.get(sender, ts))
    return latest_rev


def _filter_revoked_approvals(
    approvals: dict[str, datetime], latest_rev: dict[str, datetime],
) -> tuple[dict[str, datetime], list[str]]:
    active: dict[str, datetime] = {}
    revoked: list[str] = []
    for sender, app_ts in approvals.items():
        rev_ts = latest_rev.get(sender)
        if rev_ts is not None and rev_ts >= app_ts:
            revoked.append(f"revoked_by:{sender}")
        else:
            active[sender] = app_ts
    return active, revoked


def _record_role_approval(
    role: Any,
    sender: str,
    ts: datetime,
    *,
    primaries: dict[str, datetime],
    secondaries: dict[str, datetime],
    allowed_primary: frozenset[str],
    allowed_secondary: frozenset[str],
) -> str | None:
    if role == "primary" and sender in allowed_primary:
        primaries[sender] = max(ts, primaries.get(sender, ts))
        return None
    if role == "secondary" and sender in allowed_secondary:
        secondaries[sender] = max(ts, secondaries.get(sender, ts))
        return None
    return f"untrusted_role_or_sender:{role}:{sender}"


def _extract_valid_approvals(
    rows: Iterable[dict[str, Any]],
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    protected_blob_digest: str,
    pr_author: str,
    allowed_primary: frozenset[str],
    allowed_secondary: frozenset[str],
    now_utc: datetime,
) -> tuple[dict[str, datetime], dict[str, datetime], list[str]]:
    primaries: dict[str, datetime] = {}
    secondaries: dict[str, datetime] = {}
    rejections: list[str] = []
    for row in rows:
        obj, sender, ts, err = _parse_envelope_and_payload(row, repo_slug=repo_slug, pr_number=pr_number, now_utc=now_utc)
        if err is not None or obj is None or sender is None or ts is None:
            rejections.append(err or "invalid_receipt")
            continue
        if obj["decision"] != "APPROVE":
            continue
        bind_err = _check_binding_and_time(
            obj, ts, head_sha=head_sha, base_sha=base_sha,
            protected_blob_digest=protected_blob_digest, now_utc=now_utc,
        )
        if bind_err is not None:
            rejections.append(bind_err)
            continue
        if sender.casefold() == pr_author.casefold():
            rejections.append(f"author_cannot_approve:{sender}")
            continue
        role_err = _record_role_approval(
            obj["role"], sender, ts, primaries=primaries, secondaries=secondaries,
            allowed_primary=allowed_primary, allowed_secondary=allowed_secondary,
        )
        if role_err is not None:
            rejections.append(role_err)
    return primaries, secondaries, rejections


def _is_hex40(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 40 and all(ch in "0123456789abcdef" for ch in value)


def _check_evidence_body(
    body: dict[str, Any],
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    expected_merge_tree: str,
    required_checks: frozenset[str] = DEFAULT_REQUIRED_EVIDENCE_CHECKS,
) -> tuple[str, datetime | None]:
    """Validate an evidence body; return (status_or_err, completed_at_utc).

    Status is 'pass' on full validity, or an error string ('evidence_failed', 'evidence_missing_required_checks:...',
    'evidence_binding_mismatch:...', etc.). When expected_merge_tree is empty (mirror missing), binding checks
    repo/pr/head/base and still flags failed/missing-required-check/invalid bodies.
    """
    if body.get("schema") != EVIDENCE_SCHEMA:
        return "evidence_invalid_schema", None
    run_id = body.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip() or any(ch.isspace() for ch in run_id):
        return "evidence_missing_run_id", None
    fields: list[tuple[str, Any]] = [
        ("repo", repo_slug), ("pr_number", int(pr_number)),
        ("head_sha", head_sha), ("base_sha", base_sha),
    ]
    if _is_hex40(expected_merge_tree):
        fields.append(("tested_merge_tree", expected_merge_tree))
    for field, want in fields:
        if body.get(field) != want:
            return f"evidence_binding_mismatch:{field}", None
    if not isinstance(body.get("executed_by"), str) or not body["executed_by"].strip():
        return "evidence_missing_executor", None
    completed_at = _parse_utc(body.get("completed_at"))
    if completed_at is None:
        return "evidence_invalid_completed_at", None
    if body.get("result") != "pass":
        return "evidence_failed", completed_at
    checks = body.get("checks")
    if not isinstance(checks, dict) or not checks:
        return "evidence_failed", completed_at
    missing_req = sorted(name for name in required_checks if name not in checks)
    if missing_req:
        return f"evidence_missing_required_checks:{','.join(missing_req)}", completed_at
    if any(v != "pass" for v in checks.values()):
        return "evidence_failed", completed_at
    return "pass", completed_at


def _parse_evidence_row(
    row: Any,
    *,
    ref_want: str,
    pr_author: str,
    now_utc: datetime,
    trusted_emitters: frozenset[str],
) -> tuple[str, dict[str, Any] | None, datetime | None]:
    """Validate envelope, emitter trust, server timestamp, and JSON payload for one evidence row."""
    if not isinstance(row, dict) or row.get("recipient") != "sovworks-review" or row.get("ref_id") != ref_want:
        return "skip", None, None
    sender = str(row.get("sender_id") or "").strip()
    if not sender or sender == pr_author or sender not in trusted_emitters:
        _LOG.warning("skipping test-evidence row from untrusted sender %r on %s", sender, ref_want)
        return "skip", None, None
    ts = _parse_server_created_at(row, now_utc)
    if ts is None:
        return "evidence_invalid_server_ts", None, None
    try:
        body = json.loads(str(row.get("body") or ""), object_pairs_hook=_no_dup_keys)
    except ValueError:
        return "evidence_invalid_json", None, None
    if not isinstance(body, dict):
        return "evidence_invalid_json", None, None
    return "ok", body, ts


def _run_id_binding_entry(
    row: Any, *, trusted_emitters: frozenset[str],
) -> tuple[str, tuple[str, str, str]] | None:
    if not isinstance(row, dict) or row.get("recipient") != "sovworks-review":
        return None
    if not str(row.get("ref_id") or "").startswith("test-evidence:"):
        return None
    sender = str(row.get("sender_id") or "").strip()
    if sender not in trusted_emitters:
        return None
    try:
        body = json.loads(str(row.get("body") or ""), object_pairs_hook=_no_dup_keys)
    except ValueError:
        return None
    if not isinstance(body, dict) or body.get("schema") != EVIDENCE_SCHEMA or body.get("decision") == "REVOKE":
        return None
    rid = body.get("run_id")
    return (
        (rid.strip(), (str(body.get("head_sha") or ""), str(body.get("base_sha") or ""), str(body.get("tested_merge_tree") or "")))
        if isinstance(rid, str) and rid.strip()
        else None
    )


def _collect_run_id_bindings(
    rows: Iterable[dict[str, Any]],
    *,
    trusted_emitters: frozenset[str],
) -> dict[str, set[tuple[str, str, str]]]:
    """Map every run_id emitted by a trusted sender within this PR to its claimed (head, base, merge_tree) tuples."""
    bindings: dict[str, set[tuple[str, str, str]]] = {}
    for row in rows:
        item = _run_id_binding_entry(row, trusted_emitters=trusted_emitters)
        if item is not None:
            bindings.setdefault(item[0], set()).add(item[1])
    return bindings


def _classify_evidence_row(
    row: Any,
    *,
    ref_want: str,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    expected_merge_tree: str,
    pr_author: str,
    now_utc: datetime,
    trusted_emitters: frozenset[str],
    required_checks: frozenset[str],
    run_bindings: dict[str, set[tuple[str, str, str]]],
) -> tuple[str, str, datetime | None, datetime | None]:
    """Return (bucket, reason, server_ts, completed_at) for one evidence row.

    Buckets: 'skip', 'mismatch' (valid row for older head/base/tree), 'invalid' (always refuse),
    'auth' (authoritative pass/fail/revoke for current PR/head/base/tree).
    """
    status, body, ts = _parse_evidence_row(
        row, ref_want=ref_want, pr_author=pr_author,
        now_utc=now_utc, trusted_emitters=trusted_emitters,
    )
    if status == "skip":
        return "skip", "", None, None
    if status != "ok" or body is None or ts is None:
        return "invalid", status, None, None
    if body.get("decision") == "REVOKE":
        same = body.get("schema") == EVIDENCE_SCHEMA and body.get("repo") == repo_slug and body.get("pr_number") == int(pr_number)
        return ("auth", "evidence_revoked", ts, None) if same else ("mismatch", "revoke_other_target", ts, None)
    rid_raw = body.get("run_id")
    if isinstance(rid_raw, str) and len(run_bindings.get(rid_raw.strip(), set())) > 1:
        return "invalid", f"evidence_reused_run_id:{rid_raw.strip()}", ts, None
    res, completed_at = _check_evidence_body(
        body, repo_slug=repo_slug, pr_number=pr_number,
        head_sha=head_sha, base_sha=base_sha, expected_merge_tree=expected_merge_tree,
        required_checks=required_checks,
    )
    if res.startswith("evidence_binding_mismatch:"):
        return "mismatch", res, ts, completed_at
    if res in ("evidence_invalid_schema", "evidence_missing_run_id", "evidence_missing_executor", "evidence_invalid_completed_at"):
        return "invalid", res, ts, completed_at
    return "auth", ("evidence_verified" if res == "pass" else res), ts, completed_at


def _decide_latest_auth(
    auth_rows: list[tuple[str, datetime, datetime | None]],
    *,
    now_utc: datetime,
    expected_merge_tree: str,
    merge_tree_unavailable_reason: str,
    max_age: timedelta,
) -> tuple[str, str]:
    latest_ts = max(ts for _, ts, _ in auth_rows)
    latest = [(reason, cat) for reason, ts, cat in auth_rows if ts == latest_ts]
    if len({r for r, _ in latest}) > 1:
        return "refused", "evidence_conflicting"
    top_reason, completed_at = latest[0]
    if top_reason != "evidence_verified":
        return "refused", top_reason
    if completed_at is None or completed_at > now_utc + MAX_CLOCK_SKEW:
        return "refused", "evidence_future_completed_at"
    if not _is_hex40(expected_merge_tree):
        return "fallback_24h", f"merge_tree_fallback_24h:{merge_tree_unavailable_reason or 'missing'}"
    if now_utc - completed_at > max_age:
        return "fallback_24h", "evidence_stale_fallback_24h"
    return "verified", "evidence_verified"


def _evaluate_evidence_status(
    rows: Iterable[dict[str, Any]] | None,
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    expected_merge_tree: str,
    merge_tree_unavailable_reason: str = "",
    pr_author: str,
    now_utc: datetime,
    trusted_emitters: frozenset[str] = DEFAULT_EVIDENCE_EMITTERS,
    required_checks: frozenset[str] = DEFAULT_REQUIRED_EVIDENCE_CHECKS,
    max_age: timedelta = DEFAULT_EVIDENCE_MAX_AGE,
) -> tuple[str, str]:
    """Return ('verified' | 'fallback_24h' | 'refused', reason).

    - Valid latest authoritative pass within max_age of completed_at -> 'verified' (fast path).
    - Confirmed absence or expired latest pass -> 'fallback_24h' (never deadlocks).
    - Failed, revoked, conflicting, invalid, unreadable, or reused run_id -> 'refused' (even without a mirror).
    """
    if rows is None:
        return "refused", "evidence_unreadable"
    row_list = list(rows)
    run_bindings = _collect_run_id_bindings(row_list, trusted_emitters=trusted_emitters)
    ref_want = f"test-evidence:{repo_slug}#{pr_number}"
    classified = [
        _classify_evidence_row(
            row, ref_want=ref_want, repo_slug=repo_slug, pr_number=pr_number,
            head_sha=head_sha, base_sha=base_sha, expected_merge_tree=expected_merge_tree,
            pr_author=pr_author, now_utc=now_utc, trusted_emitters=trusted_emitters,
            required_checks=required_checks, run_bindings=run_bindings,
        )
        for row in row_list
    ]
    invalids = sorted({reason for bucket, reason, _, _ in classified if bucket == "invalid"})
    if invalids:
        return "refused", f"evidence_invalid:{','.join(invalids)}"
    auth_rows = [(reason, ts, cat) for bucket, reason, ts, cat in classified if bucket == "auth" and ts is not None]
    if auth_rows:
        return _decide_latest_auth(
            auth_rows, now_utc=now_utc, expected_merge_tree=expected_merge_tree,
            merge_tree_unavailable_reason=merge_tree_unavailable_reason, max_age=max_age,
        )
    if not _is_hex40(expected_merge_tree):
        return "fallback_24h", f"merge_tree_fallback_24h:{merge_tree_unavailable_reason or 'missing'}"
    return "fallback_24h", "evidence_missing_fallback_24h"


def verify_test_evidence(
    rows: Iterable[dict[str, Any]] | None,
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    expected_merge_tree: str,
    pr_author: str,
    now_utc: datetime,
    trusted_emitters: frozenset[str] = DEFAULT_EVIDENCE_EMITTERS,
    required_checks: frozenset[str] = DEFAULT_REQUIRED_EVIDENCE_CHECKS,
    max_age: timedelta = DEFAULT_EVIDENCE_MAX_AGE,
) -> tuple[bool, str]:
    """Verify trusted, fresh (by completed_at), latest authoritative evidence bound to repo/head/base/merge_tree."""
    status, reason = _evaluate_evidence_status(
        rows, repo_slug=repo_slug, pr_number=pr_number,
        head_sha=head_sha, base_sha=base_sha, expected_merge_tree=expected_merge_tree,
        pr_author=pr_author, now_utc=now_utc,
        trusted_emitters=trusted_emitters, required_checks=required_checks, max_age=max_age,
    )
    return status == "verified", reason


def _check_trust_root_gate(
    *,
    pair: tuple[str, str, datetime],
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    author: str,
    now: datetime,
    cooling_off: timedelta,
    evidence_rows: Iterable[dict[str, Any]] | None,
    expected_merge_tree: str,
    merge_tree_unavailable_reason: str,
    trusted_evidence_emitters: frozenset[str],
    required_evidence_checks: frozenset[str],
    evidence_max_age: timedelta,
) -> tuple[bool, str]:
    fallback_reason = ""
    if cooling_off == timedelta(0):
        # A signer may never prove his own case by emitting evidence for this PR.
        non_signer_emitters = trusted_evidence_emitters - {pair[0], pair[1]}
        ev_status, ev_reason = _evaluate_evidence_status(
            evidence_rows, repo_slug=repo_slug, pr_number=pr_number,
            head_sha=head_sha, base_sha=base_sha, expected_merge_tree=expected_merge_tree,
            merge_tree_unavailable_reason=merge_tree_unavailable_reason,
            pr_author=author, now_utc=now,
            trusted_emitters=non_signer_emitters, required_checks=required_evidence_checks,
            max_age=evidence_max_age,
        )
        if ev_status == "verified":
            return True, ""
        if ev_status == "refused":
            return False, ev_reason
        fallback_reason = f":{ev_reason}"
    effective_cool = COOLING_OFF_WINDOW if cooling_off == timedelta(0) else cooling_off
    unlock_at = pair[2] + effective_cool
    if now < unlock_at:
        remaining = int((unlock_at - now).total_seconds())
        return False, f"cooling_off_active:{remaining}s{fallback_reason}"
    return True, ""


def verify_two_key_approval(
    rows: Iterable[dict[str, Any]],
    *,
    repo_slug: str,
    pr_number: int,
    pr_author_id: str,
    head_sha: str,
    base_sha: str,
    protected_blob_digest: str,
    is_trust_root: bool,
    now_utc: datetime,
    trusted_origin_author: str = "",
    allowed_primary: frozenset[str] = DEFAULT_PRIMARY_DECIDERS,
    allowed_secondary: frozenset[str] = DEFAULT_SECONDARY_DECIDERS,
    cooling_off: timedelta = COOLING_OFF_WINDOW,
    evidence_rows: Iterable[dict[str, Any]] | None = None,
    expected_merge_tree: str = "",
    merge_tree_unavailable_reason: str = "",
    trusted_evidence_emitters: frozenset[str] = DEFAULT_EVIDENCE_EMITTERS,
    required_evidence_checks: frozenset[str] = DEFAULT_REQUIRED_EVIDENCE_CHECKS,
    evidence_max_age: timedelta = DEFAULT_EVIDENCE_MAX_AGE,
) -> tuple[bool, str]:
    """Verify paired distinct non-author receipts using server created_at, revocations, and cooling or evidence."""
    author = resolve_actual_author_principal(pr_author_id, trusted_origin_author=trusted_origin_author)
    if not author:
        return False, "missing_or_bot_pr_author_id"
    if now_utc.tzinfo is None:
        return False, "naive_now_utc"
    now = now_utc.astimezone(UTC)
    row_list = list(rows)
    latest_rev = _collect_latest_revocations(
        row_list, repo_slug=repo_slug, pr_number=pr_number,
        allowed_revokers=allowed_primary | allowed_secondary,
        now_utc=now,
    )
    primaries, secondaries, rejections = _extract_valid_approvals(
        row_list, repo_slug=repo_slug, pr_number=pr_number,
        head_sha=head_sha, base_sha=base_sha,
        protected_blob_digest=protected_blob_digest, pr_author=author,
        allowed_primary=allowed_primary, allowed_secondary=allowed_secondary,
        now_utc=now,
    )
    primaries, rev_p = _filter_revoked_approvals(primaries, latest_rev)
    secondaries, rev_s = _filter_revoked_approvals(secondaries, latest_rev)
    pair = _pick_earliest_distinct_pair(primaries, secondaries)
    if pair is None:
        all_reasons = sorted(set(rev_p + rev_s + rejections))
        return False, f"missing_distinct_pair:{','.join(all_reasons) or 'insufficient_receipts'}"
    if is_trust_root:
        tr_ok, tr_msg = _check_trust_root_gate(
            pair=pair, repo_slug=repo_slug, pr_number=pr_number,
            head_sha=head_sha, base_sha=base_sha, author=author, now=now,
            cooling_off=cooling_off, evidence_rows=evidence_rows,
            expected_merge_tree=expected_merge_tree,
            merge_tree_unavailable_reason=merge_tree_unavailable_reason,
            trusted_evidence_emitters=trusted_evidence_emitters,
            required_evidence_checks=required_evidence_checks,
            evidence_max_age=evidence_max_age,
        )
        if not tr_ok:
            return False, tr_msg
    return True, f"ok:{pair[0]}+{pair[1]}"


def _pick_earliest_distinct_pair(
    primaries: dict[str, datetime],
    secondaries: dict[str, datetime],
) -> tuple[str, str, datetime] | None:
    best: tuple[str, str, datetime] | None = None
    for p_sender, p_ts in primaries.items():
        for s_sender, s_ts in secondaries.items():
            if p_sender == s_sender:
                continue
            later = max(p_ts, s_ts)
            if best is None or later < best[2]:
                best = (p_sender, s_sender, later)
    return best


def find_ci_dependency_cycles(job_needs: dict[str, list[str]]) -> list[str]:
    """Return sorted job names participating in any dependency cycle (empty means acyclic DAG)."""
    visiting: set[str] = set()
    visited: set[str] = set()
    cyclic: set[str] = set()

    def dfs(node: str) -> None:
        if node in visited:
            return
        if node in visiting:
            cyclic.add(node)
            return
        visiting.add(node)
        for dep in job_needs.get(node, ()):
            dfs(dep)
            if dep in cyclic:
                cyclic.add(node)
        visiting.remove(node)
        visited.add(node)

    for job in sorted(job_needs):
        dfs(job)
    return sorted(cyclic)


def evaluate_merge_readiness(
    *,
    required_checks: tuple[str, ...],
    check_conclusions: dict[str, str],
    direct_review_ok: bool,
    policy_gate_ok: bool,
) -> tuple[bool, str]:
    """Fail closed unless every required check is success AND review + policy gate agree."""
    if not required_checks:
        return False, "no_required_checks_configured"
    for name in required_checks:
        status = str(check_conclusions.get(name) or "missing").strip().lower()
        if status != "success":
            return False, f"required_check_not_success:{name}:{status}"
    if not direct_review_ok:
        return False, "direct_review_not_green"
    if not policy_gate_ok:
        return False, "policy_gate_not_green"
    return True, "ready"
