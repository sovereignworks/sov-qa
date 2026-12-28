"""Deterministic base-only update review revalidation with exact git tree proof."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import subprocess
import tokenize
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SOVWORKS_REVIEWER_APP_ID = 6105695
GITHUB_ACTIONS_APP_ID = 15368
DEFAULT_APPROVED_DESTINATION_REF = "main"
TEST_FORMAT_REVAL_REPOS = frozenset({"sovereignworks/sov-qa"})
VALID_DIFF_STATUSES = frozenset({"A", "D", "M", "T"})
CANONICAL_FAMILIES = frozenset({"google", "anthropic", "openai", "xai", "meta"})
HOLD_LABELS = frozenset({
    "hold", "do-not-merge", "wip", "needs-human-decision",
    "production-rollout", "paid-run", "policy-change", "permissions-change", "irreversible",
})
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_TEST_PY_PATH_RE = re.compile(r"^tests/(?:[A-Za-z0-9_.-]+/)*test_[A-Za-z0-9_.-]*\.py$")
_AUTHOR_FAMILY_RE = re.compile(r"\(author family:\s*`([a-z]+)`")
_SEAT_LINE_RE = re.compile(r"Seat\s+\d+\s*\(`([a-z]+)`,\s*call\s*`([^`]+)`\):\s*\*\*([A-Z_]+)\*\*")
_PROOF_SHA_RE = re.compile(r"Revalidation proof SHA-256:\s*`([0-9a-f]{64})`")

DiffEntry = tuple[str, str, str, str, str, str]


def _is_sha40(val: object) -> str:
    s = str(val or "").strip().lower()
    return s if _SHA_RE.fullmatch(s) else ""


def _sha256_json(payload: object) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _has_hold_label(pr: dict[str, Any]) -> list[str]:
    return sorted({
        h for lb in (pr.get("labels") or [])
        if (h := str(lb.get("name") if isinstance(lb, dict) else lb).strip().lower()) in HOLD_LABELS
    })


def _same_repo_exact(pr: dict[str, Any], full_repo: str) -> bool:
    target = full_repo.strip().lower()
    h_repo = str(((pr.get("head") or {}).get("repo") or {}).get("full_name") or "").strip().lower()
    b_repo = str(((pr.get("base") or {}).get("repo") or {}).get("full_name") or "").strip().lower()
    return bool(target and h_repo == target and b_repo == target)


def _git_run(mirror: Path, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", "-c", "safe.directory=*", "-c", "core.quotepath=false", "-C", str(mirror), *args],
            check=False, capture_output=True, text=True, timeout=timeout,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None


def _git_has_commit(mirror: Path, sha: str) -> bool:
    proc = _git_run(mirror, "cat-file", "-e", f"{sha}^{{commit}}", timeout=15)
    return proc is not None and proc.returncode == 0


def _git_is_ancestor(mirror: Path, ancestor: str, descendant: str) -> bool:
    proc = _git_run(mirror, "merge-base", "--is-ancestor", ancestor, descendant, timeout=20)
    return proc is not None and proc.returncode == 0


def read_git_diff_entries(mirror: Path, base_sha: str, head_sha: str) -> list[DiffEntry] | None:
    """Return sorted exact (old_mode, new_mode, old_oid, new_oid, status, path) entries or None on error."""
    proc = _git_run(mirror, "diff-tree", "-r", "--raw", "--full-index", "--no-renames", "-z", base_sha, head_sha)
    if proc is None or proc.returncode != 0:
        return None
    tokens = proc.stdout.split("\x00")
    if tokens and tokens[-1] == "":
        tokens.pop()
    if len(tokens) % 2 != 0:
        return None
    entries: list[DiffEntry] = []
    for idx in range(0, len(tokens), 2):
        meta, path = tokens[idx], tokens[idx + 1]
        if not meta.startswith(":") or not path:
            return None
        parts = meta[1:].split(" ")
        if len(parts) != 5 or parts[4] not in VALID_DIFF_STATUSES:
            return None
        entries.append((parts[0], parts[1], parts[2].lower(), parts[3].lower(), parts[4], path))
    return sorted(entries, key=lambda e: (e[5], e[0], e[1], e[2], e[3], e[4]))


def _check_architect_hold_eligible(prev: dict[str, Any], task_key: str, pr_key: str, approved_sha: str) -> str:
    status = str(prev.get("status") or "").strip()
    if status == "approved":
        return ""
    if status != "awaiting_architect_decision":
        return f"ledger_status_ineligible:{status or 'missing'}"
    dec = prev.get("architect_decision")
    if not isinstance(dec, dict):
        return "ledger_missing_architect_decision"
    if dec.get("reason") != "review_round_cap_reached":
        return f"ledger_hold_ineligible:{dec.get('reason') or 'unknown'}"
    if dec.get("task_key") != task_key or dec.get("pr_key") != pr_key:
        return "ledger_decision_binding_mismatch"
    if _is_sha40(dec.get("prior_sha")) != approved_sha:
        return "ledger_decision_prior_sha_mismatch"
    return ""


def _validate_one_seat(seat: object, author_family: str) -> tuple[dict[str, str] | None, str]:
    if not isinstance(seat, dict) or seat.get("verdict") != "APPROVE":
        return None, "ledger_seat_not_approved"
    fam = str(seat.get("family") or "").strip().lower()
    cid = str(seat.get("call_id") or "").strip()
    if not cid or fam not in CANONICAL_FAMILIES:
        return None, "ledger_seat_evidence_incomplete"
    if fam == author_family:
        return None, "ledger_candidate_self_approval"
    return {"family": fam, "call_id": cid, "summary": str(seat.get("summary") or "")[:300]}, ""


def _validate_approved_seats(entry: dict[str, Any], author_family: str, needed: int) -> tuple[list[dict[str, str]] | None, str]:
    if entry.get("approved") is not True:
        return None, "ledger_latest_round_not_approved"
    if entry.get("out_of_scope_critical_findings") or entry.get("conflicting_findings"):
        return None, "ledger_unresolved_findings"
    raw_seats = entry.get("seats")
    if not isinstance(raw_seats, list) or not raw_seats:
        return None, "ledger_missing_approved_seats"
    seats: list[dict[str, str]] = []
    for raw in raw_seats:
        seat, err = _validate_one_seat(raw, author_family)
        if seat is None:
            return None, err
        seats.append(seat)
    if len({s["family"] for s in seats}) < needed:
        return None, "ledger_insufficient_reviewer_families"
    return seats, ""


def _check_ledger_bindings(prev: dict[str, Any], task_key: str, pr_key: str, author_family: str) -> str:
    if not isinstance(prev, dict) or not prev:
        return "ledger_entry_missing"
    if any(prev.get(k) for k in ("revoked", "revoked_at", "hold", "hold_reason", "in_progress_head_sha")):
        return "ledger_entry_held_or_revoked"
    if prev.get("task_key") != task_key or prev.get("pr_key") != pr_key:
        return "ledger_binding_mismatch"
    rec_author = str(prev.get("author_family") or "").strip().lower()
    if rec_author and rec_author != author_family:
        return "ledger_author_family_mismatch"
    return ""


def _check_ledger_shas(prev: dict[str, Any], task_key: str, pr_key: str) -> tuple[str, str, str]:
    approved_sha = _is_sha40(prev.get("approved_sha"))
    old_base_sha = _is_sha40(prev.get("base_sha"))
    if not approved_sha or not old_base_sha:
        return "", "", "ledger_missing_approved_or_base_sha"
    last_sha = _is_sha40(prev.get("last_reviewed_sha"))
    if last_sha and last_sha != approved_sha:
        return "", "", "ledger_last_reviewed_sha_mismatch"
    rej = {_is_sha40(x) for x in (prev.get("rejected_shas") or [])} | {_is_sha40(prev.get("rejected_sha"))}
    if approved_sha in rej:
        return "", "", "ledger_approved_sha_rejected"
    if (hold_err := _check_architect_hold_eligible(prev, task_key, pr_key, approved_sha)):
        return "", "", hold_err
    return approved_sha, old_base_sha, ""


def _validate_ledger_evidence(
    prev: dict[str, Any], *, task_key: str, pr_key: str, author_family: str, needed: int,
) -> tuple[dict[str, Any] | None, str]:
    if (bind_err := _check_ledger_bindings(prev, task_key, pr_key, author_family)):
        return None, bind_err
    approved_sha, old_base_sha, sha_err = _check_ledger_shas(prev, task_key, pr_key)
    if sha_err:
        return None, sha_err
    history = prev.get("dissent_history")
    if not isinstance(history, list) or not history or not isinstance(history[-1], dict):
        return None, "ledger_missing_review_history"
    latest = history[-1]
    if _is_sha40(latest.get("head_sha")) != approved_sha:
        return None, "ledger_history_head_mismatch"
    seats, seat_err = _validate_approved_seats(latest, author_family, needed)
    if seats is None:
        return None, seat_err
    return {
        "approved_sha": approved_sha,
        "old_base_sha": old_base_sha,
        "old_base_ref": str(prev.get("base_ref") or "").strip(),
        "approved_round": int(latest.get("round") or prev.get("rounds_completed") or 1),
        "rounds_completed": int(prev.get("rounds_completed") or prev.get("attempts") or 0),
        "attempts": int(prev.get("attempts") or prev.get("rounds_completed") or 0),
        "max_rounds": int(prev.get("max_rounds") or 2),
        "seats": seats,
        "reviewer_families": [s["family"] for s in seats],
        "call_ids": [s["call_id"] for s in seats],
    }, ""


def _verify_check_summary(summary: str, author_family: str, seats: list[dict[str, str]]) -> str:
    am = _AUTHOR_FAMILY_RE.search(summary)
    if not am or am.group(1) != author_family:
        return "trusted_check_author_family_mismatch"
    parsed_seats = {(m.group(1), m.group(2)): m.group(3) for m in _SEAT_LINE_RE.finditer(summary)}
    if not parsed_seats:
        return "trusted_check_seat_evidence_missing"
    if any(parsed_seats.get((seat["family"], seat["call_id"])) != "APPROVE" for seat in seats):
        return "trusted_check_seat_mismatch"
    return ""


def _verify_trusted_check_run(
    checks: list[dict[str, Any]], *, check_name: str, app_id: int, author_family: str, seats: list[dict[str, str]],
) -> tuple[int | None, str]:
    trusted = [c for c in checks if isinstance(c, dict) and c.get("name") == check_name and c.get("app_id") == app_id]
    if not trusted:
        return None, "trusted_review_check_missing"
    latest = max(trusted, key=lambda c: (int(c.get("id") or 0), str(c.get("completed_at") or "")))
    if str(latest.get("status") or "").lower() != "completed" or str(latest.get("conclusion") or "").lower() != "success":
        return None, "trusted_review_check_not_success"
    if (sum_err := _verify_check_summary(str(latest.get("output_summary") or ""), author_family, seats)):
        return None, sum_err
    return int(latest.get("id") or 0), ""


def _find_existing_proof_check(
    checks: list[dict[str, Any]], *, check_name: str, app_id: int, proof_sha256: str,
) -> int | None:
    trusted = [
        c for c in checks
        if isinstance(c, dict) and c.get("name") == check_name and c.get("app_id") == app_id
        and str(c.get("status") or "").lower() == "completed"
        and str(c.get("conclusion") or "").lower() == "success"
    ]
    for chk in sorted(trusted, key=lambda c: int(c.get("id") or 0), reverse=True):
        m = _PROOF_SHA_RE.search(str(chk.get("output_summary") or ""))
        if m and m.group(1) == proof_sha256:
            return int(chk.get("id") or 0)
    return None


def _verify_git_contribution(
    mirror: Path, *, old_base: str, approved_sha: str, new_base: str, new_head: str, policy_paths: list[str],
) -> tuple[dict[str, Any] | None, str]:
    if not mirror.is_dir():
        return None, "mirror_unavailable"
    for sha in (old_base, approved_sha, new_base, new_head):
        if not _git_has_commit(mirror, sha):
            return None, "mirror_commit_missing"
    if not _git_is_ancestor(mirror, old_base, approved_sha):
        return None, "old_base_not_ancestor_of_approved_head"
    if not _git_is_ancestor(mirror, approved_sha, new_head):
        return None, "approved_head_not_ancestor_of_new_head"
    if not _git_is_ancestor(mirror, new_base, new_head):
        return None, "target_base_not_included_in_new_head"
    if not _git_is_ancestor(mirror, old_base, new_base):
        return None, "old_base_or_parent_not_integrated_in_target_base"
    old_entries = read_git_diff_entries(mirror, old_base, approved_sha)
    new_entries = read_git_diff_entries(mirror, new_base, new_head)
    if not old_entries or not new_entries:
        return None, "git_diff_unavailable_or_empty"
    if old_entries != new_entries:
        return None, "contribution_diff_changed"
    new_paths = {e[5] for e in new_entries}
    if not new_paths.issubset(set(policy_paths)):
        return None, "pr_files_mismatch_with_git_diff"
    base_delta = read_git_diff_entries(mirror, old_base, new_base)
    if base_delta is None:
        return None, "base_delta_unavailable"
    return {
        "changed_file_count": len(old_entries),
        "contribution_sha256": _sha256_json(old_entries),
        "base_delta_count": len(base_delta),
        "base_delta_sha256": _sha256_json(base_delta),
    }, ""


def should_attempt_base_revalidation(prev: dict[str, Any], head_sha: str, base_sha: str) -> bool:
    """Return True only when an approved SHA exists and both head and base moved."""
    approved_sha = _is_sha40(prev.get("approved_sha"))
    old_base = _is_sha40(prev.get("base_sha"))
    new_head = _is_sha40(head_sha)
    new_base = _is_sha40(base_sha)
    return bool(approved_sha and old_base and new_head and new_base and new_head != approved_sha and new_base != old_base)


def should_attempt_test_format_revalidation(
    prev: dict[str, Any], head_sha: str, base_sha: str, *, full_repo: str = "",
) -> bool:
    """Return True only for allowlisted repo when approved SHA exists, base is unchanged, and head moved."""
    if full_repo and full_repo.strip().lower() not in TEST_FORMAT_REVAL_REPOS:
        return False
    approved_sha = _is_sha40(prev.get("approved_sha"))
    old_base = _is_sha40(prev.get("base_sha"))
    new_head = _is_sha40(head_sha)
    new_base = _is_sha40(base_sha)
    if not (approved_sha and old_base and new_head and new_base and new_head != approved_sha and new_base == old_base):
        return False
    status = str(prev.get("status") or "").strip()
    if status == "approved":
        return True
    dec = prev.get("architect_decision")
    return status == "awaiting_architect_decision" and isinstance(dec, dict) and dec.get("reason") == "review_round_cap_reached"


def _is_test_py_path(path: str) -> bool:
    return bool(_TEST_PY_PATH_RE.fullmatch(path) and ".." not in path.split("/"))


def _verify_ci_test_check(checks: list[dict[str, Any]], *, app_id: int = GITHUB_ACTIONS_APP_ID) -> tuple[int | None, str]:
    matches = [c for c in checks if isinstance(c, dict) and c.get("name") == "test" and c.get("app_id") == app_id]
    if not matches:
        return None, "ci_test_check_pending"
    latest = max(matches, key=lambda c: (int(c.get("id") or 0), str(c.get("completed_at") or "")))
    if str(latest.get("status") or "").lower() != "completed":
        return None, "ci_test_check_pending"
    if str(latest.get("conclusion") or "").lower() != "success":
        return None, "ci_test_check_failed"
    return int(latest.get("id") or 0), ""


def _read_git_blob_text(mirror: Path, rev: str, path: str) -> str | None:
    proc = _git_run(mirror, "show", f"{rev}:{path}")
    if proc is None or proc.returncode != 0:
        return None
    return proc.stdout


def _extract_comments(src: str) -> list[str] | None:
    try:
        return [tok.string for tok in tokenize.generate_tokens(io.StringIO(src).readline) if tok.type == tokenize.COMMENT]
    except (tokenize.TokenError, IndentationError):
        return None


def _python_ast_and_comments_equal(old_src: str, new_src: str) -> str:
    try:
        old_tree = ast.parse(old_src, type_comments=True)
        new_tree = ast.parse(new_src, type_comments=True)
    except SyntaxError:
        return "test_format_syntax_error"
    if ast.dump(old_tree, include_attributes=False) != ast.dump(new_tree, include_attributes=False):
        return "test_format_ast_changed"
    old_comments = _extract_comments(old_src)
    new_comments = _extract_comments(new_src)
    if old_comments is None or new_comments is None or old_comments != new_comments:
        return "test_format_comments_changed"
    return ""


def _verify_direct_parent(mirror: Path, approved_sha: str, new_head: str) -> bool:
    proc = _git_run(mirror, "rev-list", "--parents", "-n", "1", new_head, timeout=15)
    if proc is None or proc.returncode != 0:
        return False
    parts = proc.stdout.strip().split()
    return len(parts) == 2 and parts[0].lower() == new_head and parts[1].lower() == approved_sha


def _verify_test_format_entry(mirror: Path, approved_sha: str, new_head: str, entry: DiffEntry, allowed: set[str]) -> str:
    old_mode, new_mode, _, _, status, path = entry
    if status != "M" or old_mode != "100644" or new_mode != "100644":
        return "test_format_non_modify_forbidden"
    if not _is_test_py_path(path):
        return "test_format_non_test_path_forbidden"
    if path not in allowed:
        return "pr_files_mismatch_with_git_diff"
    old_src = _read_git_blob_text(mirror, approved_sha, path)
    new_src = _read_git_blob_text(mirror, new_head, path)
    if old_src is None or new_src is None:
        return "test_format_blob_unavailable"
    return _python_ast_and_comments_equal(old_src, new_src)


def _verify_test_format_only(
    mirror: Path, *, approved_sha: str, new_head: str, policy_paths: list[str],
) -> tuple[dict[str, Any] | None, str]:
    if not mirror.is_dir():
        return None, "mirror_unavailable"
    if not (_git_has_commit(mirror, approved_sha) and _git_has_commit(mirror, new_head)):
        return None, "mirror_commit_missing"
    if not _verify_direct_parent(mirror, approved_sha, new_head):
        return None, "test_format_not_direct_child"
    entries = read_git_diff_entries(mirror, approved_sha, new_head)
    if not entries:
        return None, "git_diff_unavailable_or_empty"
    allowed = set(policy_paths)
    for entry in entries:
        if (err := _verify_test_format_entry(mirror, approved_sha, new_head, entry, allowed)):
            return None, err
    return {
        "changed_file_count": len(entries),
        "contribution_sha256": _sha256_json(entries),
        "base_delta_count": 0,
        "base_delta_sha256": _sha256_json([]),
    }, ""


def evaluate_test_format_revalidation(
    *,
    prev: dict[str, Any],
    pr: dict[str, Any],
    full_repo: str,
    task_key: str,
    pr_key: str,
    author_family: str,
    needed: int,
    head_sha: str,
    base_sha: str,
    expected_head_sha: str | None,
    policy_paths: list[str],
    mirror_root: Path | None,
    short: str,
    orig_checks: list[dict[str, Any]],
    new_head_checks: list[dict[str, Any]],
    check_name: str = "sov-qa/review",
    review_app_id: int = SOVWORKS_REVIEWER_APP_ID,
    ci_app_id: int = GITHUB_ACTIONS_APP_ID,
) -> tuple[dict[str, Any] | None, str]:
    """Validate narrow AST- and comment-identical test-only formatting on a direct child of approved head."""
    if full_repo.strip().lower() not in TEST_FORMAT_REVAL_REPOS:
        return None, "test_format_repo_ineligible"
    if (pre_err := _check_pr_preconditions(pr, full_repo, head_sha, expected_head_sha)):
        return None, pre_err
    ev, ev_err = _validate_ledger_evidence(prev, task_key=task_key, pr_key=pr_key, author_family=author_family, needed=needed)
    if ev is None:
        return None, ev_err
    clean_head = _is_sha40(head_sha)
    if _is_sha40(base_sha) != ev["old_base_sha"] or clean_head == ev["approved_sha"]:
        return None, "test_format_base_or_head_ineligible"
    mirror = (mirror_root / f"{short}.git") if mirror_root is not None else Path("/nonexistent")
    git_proof, git_err = _verify_test_format_only(
        mirror, approved_sha=ev["approved_sha"], new_head=clean_head, policy_paths=policy_paths,
    )
    if git_proof is None:
        return None, git_err
    orig_check_id, chk_err = _verify_trusted_check_run(
        orig_checks, check_name=check_name, app_id=review_app_id, author_family=author_family, seats=ev["seats"],
    )
    if orig_check_id is None:
        return None, chk_err
    ci_test_check_id, ci_err = _verify_ci_test_check(new_head_checks, app_id=ci_app_id)
    if ci_test_check_id is None:
        return None, ci_err
    new_base_ref = str((pr.get("base") or {}).get("ref") or "").strip()
    mode = "test_only_format_revalidation"
    proof_sha256 = _sha256_json({
        "repo": full_repo, "pr_key": pr_key, "task_key": task_key, "author_family": author_family,
        "mode": mode, "approved_sha": ev["approved_sha"], "old_base_sha": ev["old_base_sha"],
        "head_sha": clean_head, "parent_sha": ev["approved_sha"], "new_base_sha": base_sha,
        "contribution_sha256": git_proof["contribution_sha256"],
        "call_ids": ev["call_ids"], "orig_check_id": orig_check_id, "ci_test_check_id": ci_test_check_id,
    })
    existing_check_id = _find_existing_proof_check(
        new_head_checks, check_name=check_name, app_id=review_app_id, proof_sha256=proof_sha256,
    )
    return {
        **ev, **git_proof, "mode": mode, "new_base_ref": new_base_ref,
        "orig_check_id": orig_check_id, "ci_test_check_id": ci_test_check_id,
        "existing_check_id": existing_check_id, "proof_sha256": proof_sha256,
        "revalidated_at": datetime.now(UTC).isoformat(),
    }, ""


def _resolve_revalidation_mode(old_base_ref: str, new_base_ref: str, approved_destination_ref: str) -> tuple[str, str]:
    if old_base_ref and new_base_ref != old_base_ref:
        if new_base_ref != approved_destination_ref:
            return "", "retarget_destination_not_approved"
        return "stacked_parent_retarget", ""
    return "base_only_update", ""


def _check_pr_preconditions(pr: dict[str, Any], full_repo: str, head_sha: str, expected_head_sha: str | None) -> str:
    if expected_head_sha and _is_sha40(expected_head_sha) != head_sha.strip().lower():
        return "stale_head_evidence"
    if not _same_repo_exact(pr, full_repo):
        return "cross_repo_pr_forbidden"
    return "hold_label_present" if _has_hold_label(pr) else ""


def evaluate_base_revalidation(
    *,
    prev: dict[str, Any],
    pr: dict[str, Any],
    full_repo: str,
    task_key: str,
    pr_key: str,
    author_family: str,
    needed: int,
    head_sha: str,
    base_sha: str,
    expected_head_sha: str | None,
    policy_paths: list[str],
    mirror_root: Path | None,
    short: str,
    orig_checks: list[dict[str, Any]],
    new_head_checks: list[dict[str, Any]],
    check_name: str = "sov-qa/review",
    review_app_id: int = SOVWORKS_REVIEWER_APP_ID,
    approved_destination_ref: str = DEFAULT_APPROVED_DESTINATION_REF,
) -> tuple[dict[str, Any] | None, str]:
    """Validate deterministic base-only update eligibility and return (proof_dict, '') or (None, reason)."""
    if (pre_err := _check_pr_preconditions(pr, full_repo, head_sha, expected_head_sha)):
        return None, pre_err
    ev, ev_err = _validate_ledger_evidence(prev, task_key=task_key, pr_key=pr_key, author_family=author_family, needed=needed)
    if ev is None:
        return None, ev_err
    if _is_sha40(head_sha) == ev["approved_sha"] or _is_sha40(base_sha) == ev["old_base_sha"]:
        return None, "head_or_base_sha_unchanged"
    new_base_ref = str((pr.get("base") or {}).get("ref") or "").strip()
    mode, mode_err = _resolve_revalidation_mode(ev["old_base_ref"], new_base_ref, approved_destination_ref)
    if mode_err:
        return None, mode_err
    orig_check_id, chk_err = _verify_trusted_check_run(
        orig_checks, check_name=check_name, app_id=review_app_id, author_family=author_family, seats=ev["seats"],
    )
    if orig_check_id is None:
        return None, chk_err
    mirror = (mirror_root / f"{short}.git") if mirror_root is not None else Path("/nonexistent")
    git_proof, git_err = _verify_git_contribution(
        mirror, old_base=ev["old_base_sha"], approved_sha=ev["approved_sha"],
        new_base=base_sha, new_head=head_sha, policy_paths=policy_paths,
    )
    if git_proof is None:
        return None, git_err
    proof_sha256 = _sha256_json({
        "repo": full_repo, "pr_key": pr_key, "task_key": task_key, "author_family": author_family,
        "mode": mode, "approved_sha": ev["approved_sha"], "old_base_sha": ev["old_base_sha"],
        "head_sha": head_sha, "new_base_sha": base_sha, "new_base_ref": new_base_ref,
        "contribution_sha256": git_proof["contribution_sha256"],
        "call_ids": ev["call_ids"], "orig_check_id": orig_check_id,
    })
    existing_check_id = _find_existing_proof_check(
        new_head_checks, check_name=check_name, app_id=review_app_id, proof_sha256=proof_sha256,
    )
    return {
        **ev, **git_proof, "mode": mode, "new_base_ref": new_base_ref,
        "orig_check_id": orig_check_id, "existing_check_id": existing_check_id,
        "proof_sha256": proof_sha256, "revalidated_at": datetime.now(UTC).isoformat(),
    }, ""


def format_revalidation_check(
    proof: dict[str, Any], *, author_family: str, head_sha: str, base_sha: str, needed: int,
    advisory_budget_lines: list[str] | None = None,
) -> tuple[str, str]:
    """Return (title, summary) for the deterministic base-only revalidation check run."""
    mode = proof["mode"]
    if mode == "test_only_format_revalidation":
        title = "Cross-family direct review revalidated (test-only format)"
    elif mode == "stacked_parent_retarget":
        title = "Cross-family direct review revalidated (stacked parent retarget)"
    else:
        title = "Cross-family direct review revalidated (base-only update)"
    old_ref = proof["old_base_ref"] or "(unrecorded)"
    new_ref = proof["new_base_ref"] or "(unrecorded)"
    lines = [
        f"Deterministic base-only review revalidation (author family: `{author_family}`, model_calls: `0`, mode: `{mode}`)",
        f"Original approved head: `{proof['approved_sha']}` | Original base: `{proof['old_base_sha']}` (`{old_ref}`)",
        f"Revalidated head: `{head_sha}` | Revalidated base: `{base_sha}` (`{new_ref}`)",
        f"Required non-author families: `{needed}` | Original reviewer families: `{', '.join(proof['reviewer_families'])}`",
        f"Original review call IDs: `{', '.join(proof['call_ids'])}` | Trusted App check ID: `{proof['orig_check_id']}`",
        f"Original ledger budget preserved: rounds_completed=`{proof['rounds_completed']}/{proof['max_rounds']}`, attempts=`{proof['attempts']}`",
        f"Contribution proof: `{proof['changed_file_count']}` files, diff-tree SHA-256=`{proof['contribution_sha256']}` (exact paths, modes, preimage & postimage OIDs)",
        f"Base delta: `{proof['base_delta_count']}` files, SHA-256=`{proof['base_delta_sha256']}`",
        f"Revalidation proof SHA-256: `{proof['proof_sha256']}`",
        *(advisory_budget_lines or []),
        *(
            f"- Original seat {idx} (`{seat['family']}`, call `{seat['call_id']}`): **APPROVE** — {seat['summary']}"
            for idx, seat in enumerate(proof["seats"], 1)
        ),
    ]
    return title, "\n".join(lines)[:60_000]


def verify_live_pr_unchanged(
    live_pr: dict[str, Any], *, full_repo: str, head_sha: str, base_sha: str, base_ref: str,
) -> str:
    """Recheck live GitHub PR state immediately before posting the revalidation check run."""
    if str(live_pr.get("state") or "").lower() != "open" or live_pr.get("draft") is True:
        return "live_pr_not_open_or_draft"
    if not _same_repo_exact(live_pr, full_repo):
        return "live_pr_cross_repo_mismatch"
    if _has_hold_label(live_pr):
        return "live_pr_hold_label_present"
    live_head = _is_sha40((live_pr.get("head") or {}).get("sha"))
    live_base = _is_sha40((live_pr.get("base") or {}).get("sha"))
    live_ref = str((live_pr.get("base") or {}).get("ref") or "").strip()
    if live_head != head_sha or live_base != base_sha or live_ref != base_ref:
        return "live_pr_ref_changed"
    return ""


def build_revalidated_ledger_entry(prev: dict[str, Any], proof: dict[str, Any], *, head_sha: str, base_sha: str, check_id: int) -> dict[str, Any]:
    """Preserve all prior budget/history/approved_sha fields and append deterministic revalidation proof."""
    entry = dict(prev)
    if prev.get("status") == "awaiting_architect_decision" and isinstance(prev.get("architect_decision"), dict):
        archived = list(prev.get("archived_architect_decisions") or [])
        archived.append({**prev["architect_decision"], "adjudicated_by": "deterministic_base_revalidation", "adjudicated_at": proof["revalidated_at"], "revalidated_head_sha": head_sha})
        entry["archived_architect_decisions"] = archived[-10:]
        entry["architect_decision"] = None
    record = {
        "mode": proof["mode"],
        "approved_sha": proof["approved_sha"],
        "old_base_sha": proof["old_base_sha"],
        "old_base_ref": proof["old_base_ref"],
        "revalidated_head_sha": head_sha,
        "revalidated_base_sha": base_sha,
        "revalidated_base_ref": proof["new_base_ref"],
        "contribution_sha256": proof["contribution_sha256"],
        "changed_file_count": proof["changed_file_count"],
        "base_delta_count": proof["base_delta_count"],
        "base_delta_sha256": proof["base_delta_sha256"],
        "orig_check_id": proof["orig_check_id"],
        "check_run_id": check_id,
        "proof_sha256": proof["proof_sha256"],
        "call_ids": proof["call_ids"],
        "reviewer_families": proof["reviewer_families"],
        "model_calls": 0,
        "revalidated_at": proof["revalidated_at"],
    }
    entry["status"] = "approved"
    entry["revalidated_head_sha"] = head_sha
    entry["revalidated_base_sha"] = base_sha
    entry["revalidated_base_ref"] = proof["new_base_ref"]
    entry["revalidation_history"] = [*list(prev.get("revalidation_history") or []), record][-20:]
    return entry
