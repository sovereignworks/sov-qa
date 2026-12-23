"""Trusted, fail-closed post-R2 Architect adjudication verifier and check publisher."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .approval_gate import (
    POLICY_CHECK_NAME,
    evaluate_v3_policy_gate,
    format_policy_gate_summary,
)
from .base_revalidation import SOVWORKS_REVIEWER_APP_ID
from .http_util import (
    AgileClient,
    GitHubClient,
    HttpClientError,
    load_token_file,
    validate_sha,
)
from .policy import (
    DEFAULT_ENROLLED_REPOS_PATH,
    git_unchanged_protected_approval,
    is_protected_path,
    latest_unrevoked_human_approval,
    parse_repo_slug,
)
from .review import (
    DEFAULT_REVIEW_LEDGER_PATH,
    REVIEW_CHECK_NAME,
    _all_alias_keys,
    _load_ledger,
    _load_task_entry,
    _review_file_lock,
    _save_ledger,
    _store_aliased_entry,
)
from .routine_pr import RoutinePRTarget, _validate_target
from .two_key_gate import BOT_SUBMITTER_LOGINS, resolve_actual_author_principal

DEFAULT_ASSIGNMENTS_PATH = Path("/etc/sovworks/routine_prs/assignments.json")

ADJUDICATOR_ALIASES: frozenset[str] = frozenset({"sovworks_architect", "architect"})

ALLOWED_ADJUDICATORS = frozenset({"sovworks_architect"})
ADJUDICATION_RECIPIENT = "sovworks-review"
RECEIPT_SCHEMA = "sov-qa.adjudication/1"
RECEIPT_KEYS = frozenset({
    "schema", "verdict", "repo", "pr_number", "task_key",
    "head_sha", "tree_sha", "base_sha", "parent_sha",
    "expected_prior_round_sha", "no_new_findings", "resolved_fingerprints",
})
HOLD_LABELS = frozenset({"hold", "do-not-merge", "wip", "needs-human-decision", "blocked"})
DISPOSITION_SCHEMA_VERSION = 1
GITHUB_ACTIONS_APP_ID = 15368
TRUSTED_NO_CI_REPOS: frozenset[str] = frozenset({"sovereignworks/sov-workflow"})
TRUSTED_REQUIRED_CHECKS: dict[str, tuple[str, ...]] = {
    "sovereignworks/sov-qa": ("gate-guard", "test"),
    "sovereignworks/sov-agent": ("test-pg17",),
    "sovereignworks/sov-canary": ("test",),
}
_HEX64_CHARS = frozenset("0123456789abcdef")


def _norm_finding(text: str) -> str:
    return " ".join(str(text or "").strip().lower().split())


def _finding_fingerprint(text: str) -> str:
    return hashlib.sha256(_norm_finding(text).encode("utf-8")).hexdigest()[:16]


def _git_mirror(mirror_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", f"safe.directory={mirror_dir}", "--git-dir", str(mirror_dir), *args],
        check=False, capture_output=True, text=True, timeout=20,
    )


def _validate_sha_map(disp: dict[str, Any]) -> tuple[dict[str, str] | None, str | None]:
    shas: dict[str, str] = {}
    for field in ("head_sha", "tree_sha", "base_sha", "parent_sha", "expected_prior_round_sha"):
        try:
            shas[field] = validate_sha(str(disp.get(field) or "").strip())
        except ValueError:
            return None, f"invalid_or_missing_sha:{field}"
    return shas, None


def _valid_hex64(value: Any) -> bool:
    raw = str(value or "").strip().lower()
    return len(raw) == 64 and all(ch in _HEX64_CHARS for ch in raw)


def _valid_test_evidence(test_ev: Any, head_sha: str, *, require_digest: bool = False) -> bool:
    if not isinstance(test_ev, dict):
        return False
    passed_ok = type(test_ev.get("passed")) is int and test_ev["passed"] > 0
    cmd_ok = bool(str(test_ev.get("command") or "").strip())
    sha_ok = str(test_ev.get("head_sha") or "").strip().lower() == head_sha
    digest_ok = (not require_digest) or _valid_hex64(test_ev.get("evidence_sha256"))
    return passed_ok and test_ev.get("failed") == 0 and cmd_ok and sha_ok and digest_ok


def _validate_adjudication_identity(disp: dict[str, Any]) -> tuple[str, str, str | None]:
    if disp.get("schema_version") != DISPOSITION_SCHEMA_VERSION:
        return "", "", "invalid_disposition_schema"
    if str(disp.get("verdict") or "").strip().upper() != "APPROVE":
        return "", "", "disposition_not_approve"
    adjudicator = str(disp.get("adjudicator") or "").strip()
    if adjudicator not in ALLOWED_ADJUDICATORS:
        return "", "", f"untrusted_adjudicator:{adjudicator or 'missing'}"
    handoff_id = str(disp.get("handoff_id") or "").strip()
    if not handoff_id:
        return "", "", "missing_handoff_id"
    if disp.get("no_new_findings") is not True:
        return "", "", "new_findings_not_cleared"
    return adjudicator, handoff_id, None


def _validate_disposition_shape(disp: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(disp, dict):
        return None, "invalid_disposition_schema"
    adjudicator, handoff_id, id_err = _validate_adjudication_identity(disp)
    if id_err is not None:
        return None, id_err
    shas, sha_err = _validate_sha_map(disp)
    if sha_err is not None or shas is None:
        return None, sha_err or "invalid_or_missing_sha"
    if not _valid_test_evidence(disp.get("test_evidence"), shas["head_sha"]):
        return None, "missing_or_invalid_test_evidence"
    resolved = disp.get("resolved_findings")
    if not isinstance(resolved, list):
        return None, "missing_resolved_findings"
    req_checks = disp.get("ci_required_checks")
    return {
        "handoff_id": handoff_id, "adjudicator": adjudicator,
        "repo": str(disp.get("repo") or "").strip(), "pr_number": int(disp.get("pr_number") or 0),
        "task_key": str(disp.get("task_key") or "").strip(), **shas,
        "resolved_findings": resolved, "test_evidence": dict(disp["test_evidence"]),
        "ci_required_checks": list(req_checks) if isinstance(req_checks, list) else [],
    }, None


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate_json_key:{key}")
        out[key] = val
    return out


def _adjudication_ref_id(full_repo: str, pr_number: int) -> str:
    return f"adjudication:{full_repo}#{pr_number}"


def _parse_strict_receipt_json(body: str) -> tuple[dict[str, Any] | None, str | None]:
    if not body or not body.startswith("{") or not body.endswith("}"):
        return None, "handoff_body_not_strict_json"
    try:
        obj = json.loads(body, object_pairs_hook=_no_duplicate_keys)
    except ValueError as exc:
        return None, f"handoff_body_invalid_json:{exc}"
    if not isinstance(obj, dict):
        return None, "handoff_receipt_keys_mismatch"
    keys = set(obj)
    if keys != RECEIPT_KEYS and keys != (RECEIPT_KEYS | {"test_evidence"}):
        return None, "handoff_receipt_keys_mismatch"
    fps = obj.get("resolved_fingerprints")
    if not isinstance(fps, list) or not fps or not all(isinstance(x, str) and len(x) == 16 and all(c in _HEX64_CHARS for c in x) for x in fps):
        return None, "handoff_receipt_resolved_fingerprints_invalid"
    if len(set(fps)) != len(fps):
        return None, "handoff_receipt_resolved_fingerprints_duplicate"
    return obj, None


def _verify_receipt_test_evidence(obj: dict[str, Any], parsed: dict[str, Any], full_repo: str) -> str | None:
    if "test_evidence" in obj:
        rec_ev = obj["test_evidence"]
        if not isinstance(rec_ev, dict) or rec_ev != parsed["test_evidence"]:
            return "handoff_receipt_test_evidence_mismatch"
        if not _valid_test_evidence(rec_ev, parsed["head_sha"], require_digest=(full_repo in TRUSTED_NO_CI_REPOS)):
            return "handoff_receipt_test_evidence_invalid"
    elif full_repo in TRUSTED_NO_CI_REPOS:
        return "handoff_receipt_test_evidence_required"
    return None


def _verify_receipt_fields(obj: dict[str, Any], full_repo: str, pr_number: int, resolved_tk: str, parsed: dict[str, Any]) -> str | None:
    if obj["schema"] != RECEIPT_SCHEMA or obj["verdict"] != "APPROVE":
        return "handoff_receipt_verdict_invalid"
    if obj["no_new_findings"] is not True:
        return "handoff_receipt_new_findings_open"
    if obj["repo"] != full_repo or type(obj["pr_number"]) is not int or obj["pr_number"] != pr_number:
        return "handoff_body_target_mismatch"
    if obj["task_key"] != resolved_tk:
        return "handoff_receipt_task_key_mismatch"
    for field in ("head_sha", "tree_sha", "base_sha", "parent_sha", "expected_prior_round_sha"):
        if obj[field] != parsed[field]:
            return f"handoff_body_ref_mismatch:{field}"
    return _verify_receipt_test_evidence(obj, parsed, full_repo)


def _check_handoff_envelope(match: dict[str, Any] | None, ref_id: str, adjudicator: str) -> str | None:
    if match is None:
        return "disposition_handoff_not_found"
    sender = str(match.get("sender_id") or "").strip()
    if sender not in ALLOWED_ADJUDICATORS or sender != adjudicator:
        return f"untrusted_handoff_sender:{sender or 'missing'}"
    if str(match.get("recipient") or "").strip() != ADJUDICATION_RECIPIENT or str(match.get("ref_id") or "").strip() != ref_id:
        return "handoff_envelope_mismatch"
    return None


def _verify_handoff_provenance(
    agile: AgileClient | None, full_repo: str, pr_number: int, resolved_tk: str, parsed: dict[str, Any],
) -> tuple[str, list[str], str | None]:
    """Fetch handoff via per-PR scoped lookup from sov-agile and require strict machine JSON receipt."""
    if agile is None:
        return "", [], "disposition_provenance_unverified"
    ref_id = _adjudication_ref_id(full_repo, pr_number)
    try:
        rows = agile.rpc("list_handoffs", recipient=ADJUDICATION_RECIPIENT, ref_id=ref_id, limit=200)
    except Exception:  # noqa: BLE001 - fail closed when authenticated source cannot be queried
        return "", [], "disposition_provenance_unavailable"
    if not isinstance(rows, list):
        return "", [], "disposition_provenance_unverified"
    match = next((r for r in rows if isinstance(r, dict) and str(r.get("id") or "") == parsed["handoff_id"]), None)
    if (env_err := _check_handoff_envelope(match, ref_id, parsed["adjudicator"])) is not None:
        return "", [], env_err
    assert match is not None
    body = str(match.get("body") or "")
    obj, json_err = _parse_strict_receipt_json(body)
    if json_err is not None or obj is None:
        return "", [], json_err or "handoff_body_not_strict_json"
    if (ref_err := _verify_receipt_fields(obj, full_repo, pr_number, resolved_tk, parsed)) is not None:
        return "", [], ref_err
    return hashlib.sha256(body.encode("utf-8")).hexdigest(), list(obj["resolved_fingerprints"]), None


def _trusted_required_checks(full_repo: str, enrolled: dict[str, Any]) -> tuple[str, ...]:
    entry = enrolled.get(full_repo) if isinstance(enrolled, dict) else None
    cfg_checks = entry.get("required_checks") if isinstance(entry, dict) else None
    base = list(TRUSTED_REQUIRED_CHECKS.get(full_repo) or ())
    if isinstance(cfg_checks, list):
        for name in cfg_checks:
            clean = str(name or "").strip()
            if clean and clean not in base:
                base.append(clean)
    return tuple(base)


def _verify_git_refs(mirror_dir: Path, parsed: dict[str, Any]) -> str | None:
    if not mirror_dir.is_dir():
        return "mirror_missing"
    tree_p = _git_mirror(mirror_dir, "rev-parse", "--verify", f"{parsed['head_sha']}^{{tree}}")
    if tree_p.returncode != 0 or tree_p.stdout.strip().lower() != parsed["tree_sha"]:
        return "tree_sha_mismatch"
    par_p = _git_mirror(mirror_dir, "show", "-s", "--format=%P", parsed["head_sha"])
    parents = [p.strip().lower() for p in par_p.stdout.split() if p.strip()]
    if par_p.returncode != 0 or parents != [parsed["parent_sha"]]:
        return "parent_sha_mismatch"
    mb_p = _git_mirror(mirror_dir, "merge-base", parsed["head_sha"], parsed["base_sha"])
    if mb_p.returncode != 0 or mb_p.stdout.strip().lower() != parsed["base_sha"]:
        return "base_sha_not_ancestor"
    return None


def _check_one_required(name: str, req_id: Any, latest: dict[str, dict[str, Any]]) -> str | None:
    chk = latest.get(name) if name else None
    if chk is None or chk.get("status") != "completed" or chk.get("conclusion") != "success":
        return f"required_ci_check_not_green:{name or 'unnamed'}"
    if req_id is not None and int(chk.get("id") or 0) != int(req_id):
        return f"required_ci_check_id_mismatch:{name}"
    return None


def _check_app_id(chk: dict[str, Any]) -> int | None:
    if isinstance(chk.get("app_id"), int):
        return int(chk["app_id"])
    app = chk.get("app")
    if isinstance(app, dict) and isinstance(app.get("id"), int):
        return int(app["id"])
    return None


def _check_matches_target(chk: Any, head_sha: str, expected_app_id: int | None) -> str:
    if not isinstance(chk, dict):
        return ""
    name = str(chk.get("name") or "")
    if not name or name == REVIEW_CHECK_NAME:
        return ""
    chk_sha = str(chk.get("head_sha") or "").strip().lower()
    if chk_sha and chk_sha != head_sha:
        return ""
    app_id = _check_app_id(chk)
    if expected_app_id is not None and app_id != expected_app_id:
        return ""
    return name


def _latest_matching_checks(
    checks: list[dict[str, Any]], head_sha: str, expected_app_id: int | None,
) -> dict[str, dict[str, Any]]:
    latest: dict[str, tuple[tuple[int, str], dict[str, Any]]] = {}
    for chk in checks:
        name = _check_matches_target(chk, head_sha, expected_app_id)
        if not name:
            continue
        # Check-run IDs are monotonic in GitHub API; a newer queued/in-progress run with
        # completed_at="" must always supersede an older completed green run.
        key = (int(chk.get("id") or 0), str(chk.get("completed_at") or chk.get("started_at") or ""))
        prev = latest.get(name)
        if prev is None or key >= prev[0]:
            latest[name] = (key, chk)
    return {name: pair[1] for name, pair in latest.items()}


def _verify_required_checks(
    checks: list[dict[str, Any]],
    trusted_names: tuple[str, ...],
    caller_pins: list[Any],
    *,
    full_repo: str = "",
    head_sha: str = "",
    test_evidence: dict[str, Any] | None = None,
    expected_app_id: int | None = GITHUB_ACTIONS_APP_ID,
) -> str | None:
    if not trusted_names:
        if full_repo in TRUSTED_NO_CI_REPOS:
            if _valid_test_evidence(test_evidence, head_sha, require_digest=True):
                return None
            return "no_ci_test_evidence_digest_required"
        return "trusted_required_checks_missing"
    latest = _latest_matching_checks(checks, head_sha, expected_app_id)
    pin_ids = {
        str(r.get("name") or "").strip(): r.get("id")
        for r in caller_pins
        if isinstance(r, dict) and str(r.get("name") or "").strip()
    }
    for name in trusted_names:
        if (err := _check_one_required(name, pin_ids.get(name), latest)) is not None:
            return err
    return None


def _check_pr_header(pr: dict[str, Any], parsed: dict[str, Any]) -> str | None:
    if str(pr.get("state") or "").lower() != "open" or pr.get("merged"):
        return "pr_not_open"
    labels = {str(lbl.get("name") or "").strip().lower() for lbl in (pr.get("labels") or []) if isinstance(lbl, dict)}
    if labels & HOLD_LABELS:
        return "hold_label_present"
    if str((pr.get("head") or {}).get("sha") or "").strip().lower() != parsed["head_sha"]:
        return "live_head_sha_mismatch"
    if str((pr.get("base") or {}).get("sha") or "").strip().lower() != parsed["base_sha"]:
        return "live_base_sha_mismatch"
    return None


def _verify_live_pr_and_checks(
    gh: GitHubClient, owner: str, short: str, pr_number: int,
    parsed: dict[str, Any], trusted_names: tuple[str, ...],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str], str | None]:
    pr = gh.get_pr(owner, short, pr_number)
    if (hdr_err := _check_pr_header(pr, parsed)) is not None:
        return {}, [], [], hdr_err
    patches = gh.list_pr_file_patches(owner, short, pr_number)
    files = [str(p.get("filename") or "") for p in patches if isinstance(p, dict) and p.get("filename")]
    if not files:
        return {}, [], [], "pr_files_empty"
    checks = gh.list_check_runs(owner, short, parsed["head_sha"])
    if (
        chk_err := _verify_required_checks(
            checks,
            trusted_names,
            parsed["ci_required_checks"],
            full_repo=f"{owner}/{short}",
            head_sha=parsed["head_sha"],
            test_evidence=parsed["test_evidence"],
        )
    ) is not None:
        return {}, [], [], chk_err
    return {**pr, "number": int(pr.get("number") or pr_number)}, checks, files, None


def _read_mirror_file(mirror_dir: Path, rev: str, rel_path: str) -> str | None:
    if not mirror_dir.is_dir():
        return None
    proc = _git_mirror(mirror_dir, "show", f"{rev}:{rel_path}")
    return proc.stdout if proc.returncode == 0 else None


def _agile_handoff_fetcher(agile: AgileClient | None) -> Any:
    if agile is None:
        return None

    def _fetch(ref_id: str) -> list[dict[str, Any]]:
        rows = agile.rpc("list_handoffs", recipient=ADJUDICATION_RECIPIENT, ref_id=ref_id, limit=200)
        return [r for r in (rows if isinstance(rows, list) else []) if isinstance(r, dict)]

    return _fetch


def _try_v3_protected_gate(
    pr: dict[str, Any], mirror_dir: Path, owner: str, short: str,
    files: list[str], head_sha: str, base_sha: str, agile: AgileClient, trusted_origin_author: str,
) -> tuple[bool, str | None, dict[str, str] | None]:
    author_login = str(trusted_origin_author or ((pr.get("user") or {}).get("login")) or "").strip()
    v3 = evaluate_v3_policy_gate(
        repo_slug=f"{owner}/{short}", pr_number=int(pr.get("number") or 0), pr_author_id=author_login,
        head_sha=head_sha, base_sha=base_sha, protected_files=[f for f in files if is_protected_path(f)],
        fetch_base_file=lambda rel: _read_mirror_file(mirror_dir, base_sha, rel),
        fetch_head_file=lambda rel: _read_mirror_file(mirror_dir, head_sha, rel),
        fetch_handoffs=_agile_handoff_fetcher(agile),
        trusted_origin_author=trusted_origin_author,
    )
    if v3.get("ok"):
        pending = {
            "policy_class": str(v3["policy_class"]),
            "head_sha": head_sha,
            "base_sha": base_sha,
            "digest": str(v3["protected_blob_digest"]),
            "reason": str(v3["reason"]),
            "approved_by": str(v3["approved_by"]),
        }
        return True, None, pending
    reason = str(v3.get("reason") or "")
    # Narrow fallback ONLY when no v3 receipt exists at all; never mask revoked/cooling/invalid v3 decisions.
    missing_receipt = reason in {"policy_receipt_missing", "missing_distinct_pair:insufficient_receipts"}
    return (not missing_receipt), (None if missing_receipt else (reason or "policy_v3_blocked")), None


def _verify_protected_approvals(
    gh: GitHubClient, owner: str, short: str, pr: dict[str, Any],
    files: list[str], head_sha: str, *, mirror_root: Path | None = None,
    agile: AgileClient | None = None, trusted_origin_author: str = "",
) -> tuple[str | None, dict[str, str] | None]:
    if not any(is_protected_path(f) for f in files):
        return None, None
    base_sha = str((pr.get("base") or {}).get("sha") or "").strip().lower()
    mirror_dir = (mirror_root or Path("/var/lib/sovworks/mirrors")) / f"{short}.git"
    if agile is not None and mirror_dir.is_dir():
        decided, err, pending = _try_v3_protected_gate(pr, mirror_dir, owner, short, files, head_sha, base_sha, agile, trusted_origin_author)
        if decided:
            return err, pending
    # Retain existing valid legacy @markcromwell approvals during migration when no v3 receipt exists.
    reviews = gh.list_pr_reviews(owner, short, int(pr.get("number") or 0))
    login, approved_sha = latest_unrevoked_human_approval(reviews)
    if login.lower() == "markcromwell" and approved_sha == head_sha:
        return None, None
    if (
        login.lower() == "markcromwell"
        and len(base_sha) == 40
        and mirror_dir.is_dir()
        and git_unchanged_protected_approval(mirror_dir, base_sha, head_sha, reviews).lower() == "markcromwell"
    ):
        return None, None
    return "protected_approval_required", None


def _verify_narrow_repair_scope(mirror_dir: Path, prev: dict[str, Any], parsed: dict[str, Any]) -> str | None:
    prior_sha = parsed["expected_prior_round_sha"]
    head_sha = parsed["head_sha"]
    anc = _git_mirror(mirror_dir, "merge-base", "--is-ancestor", prior_sha, head_sha)
    if anc.returncode != 0:
        return "prior_round_not_ancestor"
    policy_paths = {str(p).strip() for p in (prev.get("policy_paths") or []) if str(p).strip()}
    if not policy_paths:
        return "prior_policy_paths_missing"
    diff_p = _git_mirror(mirror_dir, "diff", "--name-only", f"{prior_sha}..{head_sha}")
    if diff_p.returncode != 0:
        return "repair_diff_unavailable"
    changed = [line.strip() for line in diff_p.stdout.splitlines() if line.strip()]
    if not changed:
        return "repair_diff_empty"
    unrelated = [p for p in changed if p not in policy_paths]
    if unrelated:
        return f"unrelated_repair_path:{unrelated[0]}"
    return None


def _one_covered_fp(item: Any) -> tuple[str, str | None]:
    if isinstance(item, dict):
        if item.get("status") not in (None, "resolved", "fixed", "verified"):
            return "", "unresolved_finding_status"
        raw = str(item.get("fingerprint") or "").strip().lower()
        return raw or (_finding_fingerprint(str(item["finding"])) if item.get("finding") else ""), None
    if isinstance(item, str) and item.strip():
        raw = item.strip().lower()
        is_hex16 = len(raw) == 16 and all(c in "0123456789abcdef" for c in raw)
        return (raw if is_hex16 else _finding_fingerprint(item)), None
    return "", None


def _extract_covered_fps(resolved_items: list[Any]) -> tuple[set[str], str | None]:
    covered: set[str] = set()
    for item in resolved_items:
        fp, err = _one_covered_fp(item)
        if err is not None:
            return set(), err
        if fp:
            covered.add(fp)
    return covered, None


def _verify_findings_resolved(
    prev: dict[str, Any], resolved_items: list[Any], receipt_fps: list[str],
) -> tuple[list[str], str | None]:
    dissent = prev.get("dissent_history") or []
    last_entry = dissent[-1] if dissent and isinstance(dissent[-1], dict) else {}
    last_findings = list(last_entry.get("findings") or prev.get("findings") or [])
    if not last_findings:
        return [], "prior_findings_absent"
    expected = [_finding_fingerprint(f) for f in last_findings]
    expected_set = set(expected)
    if set(receipt_fps) != expected_set:
        return [], "handoff_receipt_findings_mismatch"
    covered, err = _extract_covered_fps(resolved_items)
    if err is not None:
        return [], err
    if covered != expected_set:
        missing = expected_set - covered
        return [], (f"unresolved_findings:{len(missing)}" if missing else "disposition_findings_mismatch")
    return expected, None


def _compute_proof_sha256(
    parsed: dict[str, Any], full_repo: str, pr_number: int,
    resolved_fps: list[str], handoff_body_sha256: str, trusted_names: tuple[str, ...],
) -> str:
    payload = {
        "handoff_id": parsed["handoff_id"], "handoff_body_sha256": handoff_body_sha256,
        "adjudicator": parsed["adjudicator"], "repo": full_repo, "pr_number": pr_number,
        "task_key": parsed["task_key"], "head_sha": parsed["head_sha"], "tree_sha": parsed["tree_sha"],
        "base_sha": parsed["base_sha"], "parent_sha": parsed["parent_sha"],
        "expected_prior_round_sha": parsed["expected_prior_round_sha"],
        "resolved_fingerprints": resolved_fps, "test_evidence": parsed["test_evidence"],
        "trusted_required_checks": list(trusted_names),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _find_replay_record(prev: dict[str, Any], parsed: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    for rec in prev.get("adjudication_history") or []:
        if not (isinstance(rec, dict) and rec.get("handoff_id") == parsed["handoff_id"]):
            continue
        same_refs = (
            rec.get("head_sha") == parsed["head_sha"]
            and rec.get("tree_sha") == parsed["tree_sha"]
            and rec.get("base_sha") == parsed["base_sha"]
        )
        return (rec, None) if (same_refs and rec.get("check_run_id")) else (None, "adjudication_replay_mismatch")
    return None, None


def _resolve_origin_author(prev: dict[str, Any], pr: dict[str, Any] | None, trusted_origin_author: str) -> str:
    pr_login = str(((pr or {}).get("user") or {}).get("login") or "").strip() if isinstance(pr, dict) else ""
    trusted = str(trusted_origin_author or prev.get("trusted_origin_author") or prev.get("author_login") or "").strip()
    return resolve_actual_author_principal(pr_login, trusted_origin_author=trusted)


def _check_origin_vs_ledger(prev: dict[str, Any], resolved_trusted: str) -> str | None:
    prev_origin = str(prev.get("trusted_origin_author") or prev.get("author_login") or "").strip()
    resolved_prev = resolve_actual_author_principal("", trusted_origin_author=prev_origin) if prev_origin else ""
    if resolved_prev and resolved_prev.casefold() != resolved_trusted.casefold():
        return "assignment_origin_conflict"
    return None


def _origin_conflict_error(prev: dict[str, Any], pr: dict[str, Any] | None, trusted_origin_author: str) -> str | None:
    if not trusted_origin_author:
        return None
    resolved_trusted = resolve_actual_author_principal("", trusted_origin_author=trusted_origin_author)
    if not resolved_trusted:
        return "author_identity_missing"
    if (led_err := _check_origin_vs_ledger(prev, resolved_trusted)) is not None:
        return led_err
    pr_login = str(((pr or {}).get("user") or {}).get("login") or "").strip() if isinstance(pr, dict) else ""
    if pr_login and pr_login.lower() not in BOT_SUBMITTER_LOGINS:
        non_bot_pr = resolve_actual_author_principal(pr_login, trusted_origin_author="") or pr_login
        if non_bot_pr.casefold() != resolved_trusted.casefold():
            return "assignment_origin_conflict"
    return None


def _verify_origin_not_self(prev: dict[str, Any], pr: dict[str, Any] | None, trusted_origin_author: str, adjudicator: str) -> str | None:
    if (conflict := _origin_conflict_error(prev, pr, trusted_origin_author)) is not None:
        return conflict
    origin = _resolve_origin_author(prev, pr, trusted_origin_author)
    if not origin:
        return "author_identity_missing"
    adj = adjudicator.lower()
    if origin.lower() == adj or (origin.lower() in ADJUDICATOR_ALIASES and adj in ADJUDICATOR_ALIASES):
        return "self_adjudication_forbidden"
    return None


def _check_replay_or_hold(
    prev: dict[str, Any], parsed: dict[str, Any], *, pr: dict[str, Any] | None = None, trusted_origin_author: str = "",
) -> tuple[dict[str, Any] | None, str | None]:
    replay, rep_err = _find_replay_record(prev, parsed)
    if replay is not None or rep_err is not None:
        return replay, rep_err
    if not prev:
        return None, "ledger_entry_missing"
    if prev.get("status") != "awaiting_architect_decision":
        return None, f"ledger_status_ineligible:{prev.get('status')}"
    dec = prev.get("architect_decision")
    reason = dec.get("reason") if isinstance(dec, dict) else None
    if reason != "round_2_needs_more_work":
        return None, f"ledger_hold_ineligible:{reason}"
    if "in_progress_head_sha" in prev or "reserved_at" in prev:
        return None, "review_in_progress"
    if str(prev.get("last_reviewed_sha") or "").strip().lower() != parsed["expected_prior_round_sha"]:
        return None, "prior_round_sha_mismatch"
    if parsed["parent_sha"] != parsed["expected_prior_round_sha"]:
        return None, "parent_prior_sha_mismatch"
    return None, _verify_origin_not_self(prev, pr, trusted_origin_author, parsed["adjudicator"])


def _publish_check_idempotent(
    gh: GitHubClient, owner: str, short: str, checks: list[dict[str, Any]],
    parsed: dict[str, Any], proof_sha: str, handoff_body_sha: str,
    resolved_count: int, review_app_id: int,
) -> tuple[int, bool]:
    for chk in checks:
        ok_meta = (
            isinstance(chk, dict) and chk.get("name") == REVIEW_CHECK_NAME
            and chk.get("app_id") == review_app_id
            and chk.get("status") == "completed" and chk.get("conclusion") == "success"
        )
        summary_text = str(chk.get("output_summary") or (chk.get("output") or {}).get("summary") or "")
        if ok_meta and proof_sha in summary_text:
            return int(chk.get("id") or 0), True
    summary = (
        f"Trusted post-R2 Architect adjudication approved corrections on `{parsed['head_sha']}`.\n\n"
        f"- Handoff: `{parsed['handoff_id']}` (body SHA-256 `{handoff_body_sha}`)\n"
        f"- Adjudicator: `{parsed['adjudicator']}`\n"
        f"- Tree: `{parsed['tree_sha']}`\n- Parent: `{parsed['parent_sha']}`\n- Base: `{parsed['base_sha']}`\n"
        f"- Resolved findings: `{resolved_count}`\n"
        f"- Test evidence: `{parsed['test_evidence']['passed']} passed, 0 failed` (`{parsed['test_evidence']['command']}`)\n"
        f"- Proof SHA-256: `{proof_sha}`\n- Model calls: `0`\n"
    )
    posted = gh.create_check_run(
        owner, short, name=REVIEW_CHECK_NAME, head_sha=parsed["head_sha"],
        conclusion="success", title="Approved by trusted post-R2 Architect adjudication", summary=summary,
    )
    return int((posted or {}).get("id") or 0), False


def _fail(reason: str, *, retryable: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "approved": False, "reason": reason}
    if retryable:
        out["retryable"] = True
    return out


def _add_enrolled_entries(found: set[str], owner: str, entries: Any) -> None:
    if not isinstance(entries, list):
        return
    for entry in entries:
        if isinstance(entry, str):
            entry_owner, short = parse_repo_slug(entry, default_owner=owner)
            if entry_owner.lower() == owner.lower():
                found.add(f"{owner}/{short}")


def _enrolled_repo_set(enrolled: dict[str, Any]) -> set[str]:
    if not isinstance(enrolled, dict):
        return set()
    owner_raw = enrolled.get("owner")
    if isinstance(owner_raw, str) and ("external_product_repos" in enrolled or "council_readonly_repos" in enrolled):
        owner = parse_repo_slug(f"{owner_raw.strip()}/probe")[0]
        found: set[str] = set()
        for key in ("external_product_repos", "council_readonly_repos", "direct_review_repos"):
            _add_enrolled_entries(found, owner, enrolled.get(key))
        return found
    return set(enrolled.get("repos") or enrolled.keys())


def _preflight_target(
    repo_slug: str, pr_number: int, parsed: dict[str, Any], enrolled: dict[str, Any], task_key: str | None,
) -> tuple[str, str, str, str, str | None]:
    full_repo = str(repo_slug or "").strip()
    allowed = _enrolled_repo_set(enrolled)
    if full_repo not in allowed or "/" not in full_repo:
        return "", "", "", "", "repo_not_enrolled"
    owner, short = full_repo.split("/", 1)
    if parsed["repo"] != full_repo or parsed["pr_number"] != int(pr_number):
        return "", "", "", "", "disposition_target_mismatch"
    pr_key = f"{full_repo}#{pr_number}"
    resolved_tk = str(task_key or parsed["task_key"] or pr_key).strip()
    if parsed["task_key"] and parsed["task_key"] != resolved_tk:
        return "", "", "", "", "task_key_mismatch"
    return owner, short, resolved_tk, pr_key, None


def _persist_adjudication(
    ledger_file: Path, ledger: dict[str, Any], prev: dict[str, Any], *,
    resolved_tk: str, pr_key: str, parsed: dict[str, Any],
    resolved_fps: list[str], proof_sha: str, handoff_body_sha: str, check_id: int,
) -> None:
    now = datetime.now(UTC).isoformat()
    record = {
        "handoff_id": parsed["handoff_id"], "handoff_body_sha256": handoff_body_sha,
        "adjudicator": parsed["adjudicator"], "adjudicated_at": now,
        "head_sha": parsed["head_sha"], "tree_sha": parsed["tree_sha"], "base_sha": parsed["base_sha"],
        "parent_sha": parsed["parent_sha"], "expected_prior_round_sha": parsed["expected_prior_round_sha"],
        "resolved_fingerprints": resolved_fps, "test_evidence": parsed["test_evidence"],
        "proof_sha256": proof_sha, "check_run_id": check_id, "model_calls": 0,
    }
    archived = list(prev.get("archived_architect_decisions") or [])
    prior_dec = prev.get("architect_decision")
    if isinstance(prior_dec, dict):
        archived.append({**prior_dec, "adjudicated_by": parsed["adjudicator"], "adjudicated_at": now, "handoff_id": parsed["handoff_id"], "proof_sha256": proof_sha})
    updated = {
        **prev, "status": "approved", "approved_sha": parsed["head_sha"], "base_sha": parsed["base_sha"],
        "approved_by_adjudication": True, "adjudication_handoff_id": parsed["handoff_id"],
        "archived_architect_decisions": archived,
        "adjudication_history": [*list(prev.get("adjudication_history") or []), record],
        "alias_keys": sorted(_all_alias_keys(ledger, resolved_tk, pr_key)),
    }
    updated.pop("architect_decision", None)
    _store_aliased_entry(ledger, resolved_tk, pr_key, updated)
    _save_ledger(ledger_file, ledger)


def _run_external_checks(
    gh: GitHubClient, agile: AgileClient | None, owner: str, short: str, pr_number: int,
    resolved_tk: str, parsed: dict[str, Any], enrolled: dict[str, Any], mirror_root: Path | None,
    *, trusted_origin_author: str = "",
) -> tuple[str, list[str], tuple[str, ...], list[dict[str, Any]], dict[str, Any], dict[str, str] | None, str | None, bool]:
    full_repo = f"{owner}/{short}"
    handoff_sha, receipt_fps, prov_err = _verify_handoff_provenance(agile, full_repo, pr_number, resolved_tk, parsed)
    if prov_err is not None:
        return "", [], (), [], {}, None, prov_err, False
    trusted_names = _trusted_required_checks(full_repo, enrolled)
    if (git_err := _verify_git_refs((mirror_root or Path("/var/lib/sovworks/mirrors")) / f"{short}.git", parsed)) is not None:
        return "", [], (), [], {}, None, git_err, False
    try:
        pr, checks, files, live_err = _verify_live_pr_and_checks(gh, owner, short, pr_number, parsed, trusted_names)
    except (HttpClientError, TimeoutError, OSError):
        return "", [], (), [], {}, None, "adjudication_github_transient_error", True
    if live_err is not None:
        return "", [], (), [], {}, None, live_err, False
    prot_err, pending_policy = _verify_protected_approvals(gh, owner, short, pr, files, parsed["head_sha"], mirror_root=mirror_root, agile=agile, trusted_origin_author=trusted_origin_author)
    if prot_err is not None:
        return "", [], (), [], {}, None, prot_err, False
    return handoff_sha, receipt_fps, trusted_names, checks, pr, pending_policy, None, False


def _publish_pending_policy_check(gh: GitHubClient, owner: str, short: str, pending: dict[str, str] | None) -> None:
    if pending is None:
        return
    summary = format_policy_gate_summary(
        policy_class=pending["policy_class"], head_sha=pending["head_sha"], base_sha=pending["base_sha"],
        digest=pending["digest"], reason=pending["reason"], approved_by=pending["approved_by"],
    )
    gh.create_check_run(
        owner, short, name=POLICY_CHECK_NAME, head_sha=pending["head_sha"],
        conclusion="success", title=f"Policy v3 Class {pending['policy_class']} verified", summary=summary,
    )


def adjudicate_pr_round_cap(
    *,
    repo_slug: str,
    pr_number: int,
    disposition: dict[str, Any],
    enrolled: dict[str, Any],
    gh: GitHubClient,
    agile: AgileClient | None = None,
    ledger_path: str | Path = DEFAULT_REVIEW_LEDGER_PATH,
    mirror_root: Path | None = None,
    task_key: str | None = None,
    review_app_id: int = SOVWORKS_REVIEWER_APP_ID,
    trusted_origin_author: str = "",
    dry_run: bool = False,
) -> dict[str, Any]:
    """Verify an authenticated Architect handoff against exact refs/CI/ledger and publish sov-qa/review idempotently."""
    parsed, shape_err = _validate_disposition_shape(disposition)
    if shape_err is not None or parsed is None:
        return _fail(shape_err or "invalid_disposition")
    owner, short, resolved_tk, pr_key, tgt_err = _preflight_target(repo_slug, pr_number, parsed, enrolled, task_key)
    if tgt_err is not None:
        return _fail(tgt_err)
    handoff_sha, receipt_fps, trusted_names, checks, pr, pending_policy, ext_err, retryable = _run_external_checks(
        gh, agile, owner, short, pr_number, resolved_tk, parsed, enrolled, mirror_root,
        trusted_origin_author=trusted_origin_author,
    )
    if ext_err is not None:
        return _fail(ext_err, retryable=retryable)
    ledger_file = Path(ledger_path)
    with _review_file_lock(ledger_file):
        ledger = _load_ledger(ledger_file)
        prev = _load_task_entry(ledger, resolved_tk, pr_key)
        replay, hold_err = _check_replay_or_hold(prev, parsed, pr=pr, trusted_origin_author=trusted_origin_author)
        if hold_err is not None:
            return _fail(hold_err)
        if replay is not None:
            return {"ok": True, "approved": True, "idempotent_retry": True, "reason": "adjudication_already_recorded", "check_run_id": replay["check_run_id"], "proof_sha256": replay["proof_sha256"], "head_sha": parsed["head_sha"], "handoff_id": parsed["handoff_id"], "model_calls": 0}
        resolved_fps, find_err = _verify_findings_resolved(prev, parsed["resolved_findings"], receipt_fps)
        if find_err is not None:
            return _fail(find_err)
        mirror_dir = (mirror_root or Path("/var/lib/sovworks/mirrors")) / f"{short}.git"
        if (scope_err := _verify_narrow_repair_scope(mirror_dir, prev, parsed)) is not None:
            return _fail(scope_err)
        proof_sha = _compute_proof_sha256(parsed, f"{owner}/{short}", pr_number, resolved_fps, handoff_sha, trusted_names)
        if dry_run:
            return {
                "ok": True, "approved": True, "dry_run": True, "repo": f"{owner}/{short}",
                "pr_number": pr_number, "task_key": resolved_tk, "head_sha": parsed["head_sha"],
                "tree_sha": parsed["tree_sha"], "base_sha": parsed["base_sha"], "parent_sha": parsed["parent_sha"],
                "handoff_id": parsed["handoff_id"], "proof_sha256": proof_sha,
                "resolved_findings_count": len(resolved_fps), "model_calls": 0,
            }
        _publish_pending_policy_check(gh, owner, short, pending_policy)
        check_id, idempotent = _publish_check_idempotent(gh, owner, short, checks, parsed, proof_sha, handoff_sha, len(resolved_fps), review_app_id)
        _persist_adjudication(ledger_file, ledger, prev, resolved_tk=resolved_tk, pr_key=pr_key, parsed=parsed, resolved_fps=resolved_fps, proof_sha=proof_sha, handoff_body_sha=handoff_sha, check_id=check_id)
    return {
        "ok": True, "approved": True, "idempotent_retry": idempotent, "repo": f"{owner}/{short}",
        "pr_number": pr_number, "task_key": resolved_tk, "head_sha": parsed["head_sha"],
        "tree_sha": parsed["tree_sha"], "base_sha": parsed["base_sha"], "parent_sha": parsed["parent_sha"],
        "handoff_id": parsed["handoff_id"], "handoff_body_sha256": handoff_sha,
        "adjudicator": parsed["adjudicator"], "check_run_id": check_id,
        "proof_sha256": proof_sha, "resolved_findings_count": len(resolved_fps), "model_calls": 0,
    }


def _load_enrolled_repos(path: str | Path) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        return raw
    raise ValueError("invalid_enrolled_repos")


def _extract_single_assignment_row(path: Path, repo_slug: str, pr_number: int) -> tuple[dict[str, Any] | None, str | None]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None, "assignment_file_unavailable"
    items = raw.get("assignments") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return None, "assignment_file_unavailable"
    want_repo = repo_slug.strip().lower()
    matches = [
        it for it in items
        if isinstance(it, dict) and str(it.get("repo") or "").strip().lower() == want_repo and int(it.get("pr_number") or 0) == int(pr_number)
    ]
    if len(matches) > 1:
        return None, "assignment_duplicate_entry"
    if not matches or matches[0].get("enabled") is False:
        return None, "assignment_missing_or_disabled"
    return matches[0], None


def _resolve_unambiguous_head_pin(entry: dict[str, Any]) -> tuple[str, str | None]:
    exp_sha = str(entry.get("expected_head_sha") or "").strip().lower()
    head_sha = str(entry.get("head_sha") or "").strip().lower()
    if exp_sha and head_sha and exp_sha != head_sha:
        return "", "assignment_head_sha_conflict"
    pin = exp_sha or head_sha
    if not pin:
        return "", "assignment_head_sha_missing"
    try:
        return validate_sha(pin), None
    except ValueError:
        return "", "assignment_head_sha_invalid"


def _pr_nested_field(pr_meta: dict[str, Any] | None, section: str, key: str) -> str:
    if not isinstance(pr_meta, dict):
        return ""
    sub = pr_meta.get(section)
    return str(sub.get(key) or "").strip() if isinstance(sub, dict) else ""


def _check_assignment_revision_evidence(
    raw_entry: dict[str, Any], target_task_key: str, target_base_ref: str,
    disp: dict[str, Any], pr_meta: dict[str, Any] | None,
) -> str | None:
    disp_tk = str(disp.get("task_key") or "").strip()
    if target_task_key and disp_tk and target_task_key != disp_tk:
        return "assignment_task_key_conflict"
    base_ref = _pr_nested_field(pr_meta, "base", "ref")
    if base_ref and target_base_ref and base_ref != target_base_ref:
        return "assignment_base_ref_conflict"
    pinned_sha, pin_err = _resolve_unambiguous_head_pin(raw_entry)
    if pin_err is not None:
        return pin_err
    disp_sha = str(disp.get("head_sha") or "").strip().lower()
    live_sha = _pr_nested_field(pr_meta, "head", "sha").lower()
    return "assignment_head_sha_stale" if (disp_sha and pinned_sha != disp_sha) or (live_sha and pinned_sha != live_sha) else None


def _build_target_from_row(row: dict[str, Any]) -> tuple[RoutinePRTarget | None, str | None]:
    try:
        target = RoutinePRTarget(
            repo=str(row["repo"]).strip(), pr_number=int(row["pr_number"]),
            required_ci_checks=tuple(str(c).strip() for c in (row.get("required_ci_checks") or ()) if str(c).strip()),
            base_ref=str(row.get("base_ref") or "main").strip(),
            author_family=str(row.get("author_family") or "google").strip(),
            engineering_owner=str(row.get("engineering_owner") or "neon").strip(),
            use_merge_queue=bool(row.get("use_merge_queue")),
            task_key=str(row.get("task_key") or "").strip(),
            review_profile=str(row.get("review_profile") or "standard").strip(),
            origin_author=str(row.get("origin_author") or "").strip(),
        )
        _validate_target(target)
    except (KeyError, ValueError, TypeError):
        return None, "assignment_file_unavailable"
    return target, None


def _load_assignment_provenance(
    assignments_path: str | Path, repo_slug: str, pr_number: int, disp: dict[str, Any],
    *, pr_meta: dict[str, Any] | None = None,
) -> tuple[str, str | None]:
    # Read ONCE into a single snapshot; require exactly one enabled match and validate everything on that row.
    row, row_err = _extract_single_assignment_row(Path(assignments_path), repo_slug, pr_number)
    if row_err is not None or row is None:
        return "", row_err or "assignment_missing_or_disabled"
    target, tgt_err = _build_target_from_row(row)
    if tgt_err is not None or target is None:
        return "", tgt_err or "assignment_file_unavailable"
    # Never default origin_author to engineering_owner.
    explicit_origin = str(target.origin_author or "").strip()
    if not explicit_origin:
        return "", "assignment_origin_missing"
    resolved = resolve_actual_author_principal("", trusted_origin_author=explicit_origin)
    if not resolved:
        return "", "assignment_origin_invalid"
    if (rev_err := _check_assignment_revision_evidence(row, target.task_key, target.base_ref, disp, pr_meta)) is not None:
        return "", rev_err
    return resolved, None


def _parse_cli_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="sov-qa-adjudicate")
    for flag, kw in (
        ("--repo", {"required": True}),
        ("--pr", {"type": int, "required": True}),
        ("--disposition-file", {"required": True}),
        ("--github-token-file", {"required": True}),
        ("--github-api", {"default": "https://api.github.com"}),
        ("--agile-url", {"default": "http://127.0.0.1:18780"}),
        ("--agile-token-file", {"required": True}),
        ("--enrolled-repos", {"default": str(DEFAULT_ENROLLED_REPOS_PATH)}),
        ("--assignments-file", {"default": str(DEFAULT_ASSIGNMENTS_PATH)}),
        ("--ledger-file", {"default": str(DEFAULT_REVIEW_LEDGER_PATH)}),
        ("--mirror-root", {"default": "/var/lib/sovworks/mirrors"}),
        ("--task-key", {"default": None}),
        ("--dry-run", {"action": "store_true"}),
    ):
        parser.add_argument(flag, **kw)  # type: ignore[arg-type]
    # Deliberately NO --trusted-origin-author flag: principal comes strictly from service-owned assignments.json.
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_cli_args(argv)
    disp = json.loads(Path(args.disposition_file).read_text(encoding="utf-8"))
    gh = GitHubClient(load_token_file(args.github_token_file), api_base=args.github_api)
    owner, short = parse_repo_slug(args.repo)
    try:
        pr_meta = gh.get_pr(owner, short, int(args.pr))
    except (HttpClientError, TimeoutError, OSError):
        print(json.dumps({"ok": False, "approved": False, "reason": "adjudication_github_transient_error"}))
        return 1
    origin_author, prov_err = _load_assignment_provenance(args.assignments_file, args.repo, args.pr, disp, pr_meta=pr_meta)
    if prov_err is not None:
        print(json.dumps({"ok": False, "approved": False, "reason": prov_err}))
        return 1
    res = adjudicate_pr_round_cap(
        repo_slug=args.repo, pr_number=args.pr, disposition=disp,
        enrolled=_load_enrolled_repos(args.enrolled_repos),
        gh=gh, agile=AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url),
        ledger_path=args.ledger_file, mirror_root=Path(args.mirror_root),
        task_key=args.task_key, dry_run=bool(args.dry_run), trusted_origin_author=origin_author,
    )
    approved = bool(res.get("ok") and res.get("approved"))
    print("adjudication_approved" if approved else "adjudication_rejected")
    return 0 if approved else 1


if __name__ == "__main__":
    raise SystemExit(main())
