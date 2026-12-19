"""Deterministic v3 two-key + 24h trust-root cooling-off verifier (server created_at & non-bot origin)."""
from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

TWO_KEY_SCHEMA = "sov-qa.two-key-approval/1"
TWO_KEY_RECEIPT_KEYS = frozenset({
    "schema", "decision", "role", "repo", "pr_number",
    "head_sha", "base_sha", "protected_blob_digest", "signed_at", "reason",
})
DEFAULT_PRIMARY_DECIDERS = frozenset({"sovworks_architect"})
DEFAULT_SECONDARY_DECIDERS = frozenset({"hq", "helm"})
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
    "markcromwell": "markcromwell",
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
    """Resolve real non-bot author principal; bot submissions fail closed without trusted assignment origin."""
    origin = str(trusted_origin_author or "").strip()
    if origin:
        if origin.lower() in BOT_SUBMITTER_LOGINS:
            return ""
        return GITHUB_LOGIN_TO_PRINCIPAL.get(origin.lower(), origin)
    login = str(github_login or "").strip()
    if not login or login.lower() in BOT_SUBMITTER_LOGINS:
        return ""
    return GITHUB_LOGIN_TO_PRINCIPAL.get(login.lower(), login)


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
        if sender == pr_author:
            rejections.append(f"author_cannot_approve:{sender}")
            continue
        role_err = _record_role_approval(
            obj["role"], sender, ts, primaries=primaries, secondaries=secondaries,
            allowed_primary=allowed_primary, allowed_secondary=allowed_secondary,
        )
        if role_err is not None:
            rejections.append(role_err)
    return primaries, secondaries, rejections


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
) -> tuple[bool, str]:
    """Verify paired distinct non-author receipts using server created_at, server-ordered revocations, and 24h cooling-off."""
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
    later_ts = pair[2]
    if is_trust_root:
        unlock_at = later_ts + cooling_off
        if now < unlock_at:
            remaining = int((unlock_at - now).total_seconds())
            return False, f"cooling_off_active:{remaining}s"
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
