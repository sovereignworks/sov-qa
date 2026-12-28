"""Deterministic semantic classifier & receipt verifier for protected-file PR deltas (no AI, fail closed)."""
from __future__ import annotations

import hashlib
import json
import tomllib
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .two_key_gate import (
    DEFAULT_EVIDENCE_EMITTERS,
    DEFAULT_EVIDENCE_MAX_AGE,
    DEFAULT_PRIMARY_DECIDERS,
    DEFAULT_REQUIRED_EVIDENCE_CHECKS,
    DEFAULT_SECONDARY_DECIDERS,
    is_trust_root_change,
    resolve_actual_author_principal,
    verify_two_key_approval,
)

DEFAULT_POLICY_PATH = Path(__file__).with_name("approval_policy.json")
POLICY_CHECK_NAME = "sov-qa/policy-gate"
SOVWORKS_REVIEWER_APP_ID = 6105695
AGILE_HANDOFF_FETCH_LIMIT = 200
_ALLOWED_TACH_ADD_KEYS = frozenset({"path", "depends_on"})
CLASS_RANK = {"A": 1, "B": 2, "C": 3}
APPROVAL_MAP = {"A": "auto_pass", "B": "architect", "C": "two_key"}
LEGACY_APPROVAL_MAP = {"A": "auto_pass", "B": "architect", "C": "owner"}
ALLOWED_LEGACY_LIMIT_KEYS = ("max_src_lines", "max_test_lines")
POLICY_RECEIPT_SCHEMA = "sov-qa.policy-approval/1"
POLICY_RECEIPT_KEYS = frozenset({
    "schema", "decision", "policy_class", "repo", "pr_number",
    "head_sha", "base_sha", "protected_blob_digest", "reason",
})
ALLOWED_POLICY_DECIDERS = frozenset({"sovworks_architect"})


def load_approval_policy(path: str | Path = DEFAULT_POLICY_PATH) -> dict[str, Any]:
    """Load and validate the machine-readable approval policy JSON."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema_version") not in (1, 2, 3):
        raise ValueError("invalid_approval_policy_schema")
    ratio = raw.get("class_a_max_raise_ratio")
    if isinstance(ratio, bool) or not isinstance(ratio, (int, float)) or not 0.0 < float(ratio) <= 1.0:
        raise ValueError("invalid_class_a_max_raise_ratio")
    ceilings = raw.get("legacy_ceilings")
    if not isinstance(ceilings, dict):
        raise TypeError("invalid_legacy_ceilings")
    return raw


def _approval_label(cls: str, policy: dict[str, Any]) -> str:
    labels = policy.get("approval_labels")
    if isinstance(labels, dict) and isinstance(labels.get(cls), str) and labels[cls].strip():
        return str(labels[cls]).strip()
    return (APPROVAL_MAP if int(policy.get("schema_version") or 1) >= 3 else LEGACY_APPROVAL_MAP)[cls]


def _parse_toml(raw: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if raw is None or not raw.strip():
        return None, "missing_evidence"
    try:
        return tomllib.loads(raw), None
    except (tomllib.TOMLDecodeError, ValueError):
        return None, "invalid_toml"


def _modules_by_path(doc: dict[str, Any]) -> tuple[dict[str, dict[str, Any]] | None, str | None]:
    mods = doc.get("modules")
    if not isinstance(mods, list):
        return None, "tach_modules_missing"
    by_path: dict[str, dict[str, Any]] = {}
    for entry in mods:
        if not isinstance(entry, dict):
            return None, "tach_module_invalid"
        mpath = str(entry.get("path") or "").strip()
        if not mpath or mpath in by_path:
            return None, "tach_module_path_invalid_or_duplicate"
        by_path[mpath] = dict(entry)
    return by_path, None


def _tach_additions_safe(added: list[str], head_mods: dict[str, dict[str, Any]]) -> str | None:
    for mpath in added:
        entry = head_mods[mpath]
        if mpath.strip() == "<root>" or not (set(entry) <= _ALLOWED_TACH_ADD_KEYS):
            return f"tach_disallowed_module_attrs:{mpath}"
    return None


def classify_tach_delta(base_text: str | None, head_text: str | None) -> tuple[str, str]:
    """Return ('A'|'C', reason) for tach.toml: strictly additive new modules only."""
    base_doc, base_err = _parse_toml(base_text)
    head_doc, head_err = _parse_toml(head_text)
    if base_err is not None or head_err is not None or base_doc is None or head_doc is None:
        return "C", f"tach_{base_err or head_err}"
    base_meta = {k: v for k, v in base_doc.items() if k != "modules"}
    head_meta = {k: v for k, v in head_doc.items() if k != "modules"}
    if base_meta != head_meta:
        return "C", "tach_top_level_rules_changed"
    base_mods, bm_err = _modules_by_path(base_doc)
    head_mods, hm_err = _modules_by_path(head_doc)
    if bm_err is not None or hm_err is not None or base_mods is None or head_mods is None:
        return "C", bm_err or hm_err or "tach_modules_invalid"
    for mpath, b_entry in base_mods.items():
        if mpath not in head_mods:
            return "C", f"tach_module_removed:{mpath}"
        if head_mods[mpath] != b_entry:
            return "C", f"tach_module_modified:{mpath}"
    added = sorted(set(head_mods) - set(base_mods))
    if (bad := _tach_additions_safe(added, head_mods)) is not None:
        return "C", bad
    return ("A", f"tach_additive_modules:{len(added)}") if added else ("A", "tach_no_semantic_change")


def _strip_allowed_limits(doc: dict[str, Any]) -> dict[str, Any]:
    out = dict(doc)
    limits = doc.get("limits")
    if isinstance(limits, dict):
        out["limits"] = {k: v for k, v in limits.items() if k not in ALLOWED_LEGACY_LIMIT_KEYS}
    return out


def _classify_limit_key(key: str, base_val: Any, head_val: Any, ceiling: Any, max_ratio: float) -> tuple[str, str]:
    if type(base_val) is not int or type(head_val) is not int or base_val <= 0 or head_val <= 0:
        return "C", f"limit_invalid_type:{key}"
    if head_val < base_val:
        return "C", f"limit_decreased:{key}"
    if type(ceiling) is not int or head_val > ceiling:
        return "C", f"limit_exceeds_ceiling:{key}"
    ratio = (head_val - base_val) / base_val
    if ratio <= max_ratio:
        return "A", f"limit_raised_small:{key}:{base_val}->{head_val}"
    return "B", f"limit_raised_within_ceiling:{key}:{base_val}->{head_val}"


def classify_program_toml_delta(
    repo_slug: str,
    base_text: str | None,
    head_text: str | None,
    policy: dict[str, Any],
) -> tuple[str, str]:
    """Return ('A'|'B'|'C', reason) for sov-program.toml legacy aggregate line limits."""
    base_doc, base_err = _parse_toml(base_text)
    head_doc, head_err = _parse_toml(head_text)
    if base_err is not None or head_err is not None or base_doc is None or head_doc is None:
        return "C", f"program_toml_{base_err or head_err}"
    if _strip_allowed_limits(base_doc) != _strip_allowed_limits(head_doc):
        return "C", "program_toml_non_limit_field_changed"
    ceilings = (policy.get("legacy_ceilings") or {}).get(repo_slug)
    if not isinstance(ceilings, dict):
        return "C", f"no_ceiling_configured:{repo_slug}"
    b_lim_raw, h_lim_raw = base_doc.get("limits"), head_doc.get("limits")
    b_lim = b_lim_raw if isinstance(b_lim_raw, dict) else {}
    h_lim = h_lim_raw if isinstance(h_lim_raw, dict) else {}
    max_ratio = float(policy["class_a_max_raise_ratio"])
    worst, reasons = "A", []
    for key in ALLOWED_LEGACY_LIMIT_KEYS:
        bv, hv = b_lim.get(key), h_lim.get(key)
        if bv == hv:
            continue
        cls, reason = _classify_limit_key(key, bv, hv, ceilings.get(key), max_ratio)
        reasons.append(reason)
        if CLASS_RANK[cls] > CLASS_RANK[worst]:
            worst = cls
    return worst, (";".join(reasons) if reasons else "program_toml_no_semantic_change")


def _is_class_b_non_gate(norm: str, policy: dict[str, Any]) -> bool:
    low = norm.lower()
    c_exact = {str(p).strip().replace("\\", "/").lstrip("/").lower() for p in (policy.get("class_c_explicit_exact") or ())}
    c_pre = tuple(str(p).strip().replace("\\", "/").lstrip("/").lower() for p in (policy.get("class_c_explicit_prefixes") or ()))
    if low in c_exact or any(low.startswith(p) for p in c_pre):
        return False
    if low.rsplit("/", 1)[-1] == "codeowners":
        return False
    b_exact = {str(p).strip().replace("\\", "/").lstrip("/").lower() for p in (policy.get("class_b_non_gate_exact") or ())}
    b_pre = tuple(str(p).strip().replace("\\", "/").lstrip("/").lower() for p in (policy.get("class_b_non_gate_prefixes") or ()))
    return low in b_exact or any(low.startswith(p) for p in b_pre)


def _is_advisory_budget_add_only(base_text: str | None, head_text: str | None) -> bool:
    """Allow strictly additive capability entries in sov_budget.toml under Class B without weakening rules."""
    base_doc, base_err = _parse_toml(base_text)
    head_doc, head_err = _parse_toml(head_text)
    if base_err is not None or head_err is not None or base_doc is None or head_doc is None:
        return False
    if {k: v for k, v in base_doc.items() if k != "capabilities"} != {k: v for k, v in head_doc.items() if k != "capabilities"}:
        return False
    b_caps, h_caps = base_doc.get("capabilities"), head_doc.get("capabilities")
    if not (isinstance(b_caps, list) and isinstance(h_caps, list)):
        return False
    return h_caps[: len(b_caps)] == b_caps and len(h_caps) > len(b_caps)


def classify_one_protected_file(
    repo_slug: str,
    rel_path: str,
    *,
    fetch_base_file: Callable[[str], str | None],
    fetch_head_file: Callable[[str], str | None],
    policy: dict[str, Any],
) -> tuple[str, str]:
    """Classify one protected file; unknown or trust-root paths always fail closed to Class C."""
    norm = rel_path.strip().replace("\\", "/").lstrip("/").lower()
    if norm == "tach.toml":
        return classify_tach_delta(fetch_base_file(rel_path), fetch_head_file(rel_path))
    if norm == "sov-program.toml":
        return classify_program_toml_delta(repo_slug, fetch_base_file(rel_path), fetch_head_file(rel_path), policy)
    if norm == "sov_budget.toml" and policy.get("schema_version", 1) >= 2:
        if _is_advisory_budget_add_only(fetch_base_file(rel_path), fetch_head_file(rel_path)):
            return "B", "advisory_budget_capability_added"
        return "C", "owner_gated_budget_rule_changed"
    if policy.get("schema_version", 1) >= 2 and _is_class_b_non_gate(norm, policy):
        return "B", f"audited_non_gate_path:{norm}"
    return "C", f"owner_gated_protected_path:{norm}"


def classify_protected_pr(
    *,
    repo_slug: str,
    protected_files: list[str],
    fetch_base_file: Callable[[str], str | None],
    fetch_head_file: Callable[[str], str | None],
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify a PR's protected-file changes; strictest class wins (C > B > A)."""
    pol = policy if policy is not None else load_approval_policy()
    if not protected_files:
        return {"class": "A", "approval_required": "auto_pass", "reasons": ["no_protected_files"], "file_results": [], "strictest_file": ""}
    worst, strictest_file = "A", ""
    file_results: list[dict[str, str]] = []
    reasons: list[str] = []
    for rel in protected_files:
        cls, reason = classify_one_protected_file(repo_slug, rel, fetch_base_file=fetch_base_file, fetch_head_file=fetch_head_file, policy=pol)
        file_results.append({"path": rel, "class": cls, "reason": reason})
        reasons.append(reason)
        if CLASS_RANK[cls] > CLASS_RANK[worst] or not strictest_file:
            worst, strictest_file = cls, rel
    return {"class": worst, "approval_required": _approval_label(worst, pol), "reasons": reasons, "file_results": file_results, "strictest_file": strictest_file}


def exact_mirror_safe_directory_env(repo_slug: str, mirror_root: str | Path = "/var/lib/sovworks/mirrors") -> dict[str, str]:
    """Return exact single-mirror safe.directory git env (no wildcard)."""
    short = str(repo_slug or "").strip().split("/")[-1]
    if not short or short in (".", "..") or any(c in short for c in ("/", "\\", "*", "\0")):
        raise ValueError(f"invalid_repo_name:{repo_slug!r}")
    mirror = (Path(mirror_root) / f"{short}.git").resolve()
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "safe.directory",
        "GIT_CONFIG_VALUE_0": str(mirror),
    }


def compute_protected_blob_digest(entries: list[tuple[str, str, str]]) -> str:
    """Compute canonical digest of (path, mode, blob_sha) tuples for content-bound reuse."""
    ordered = sorted((str(p), str(m), str(b).lower()) for p, m, b in entries)
    return hashlib.sha256(json.dumps(ordered, separators=(",", ":")).encode("utf-8")).hexdigest()


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_json_key:{k}")
        out[k] = v
    return out


def _check_policy_envelope(handoff_row: dict[str, Any], repo_slug: str, pr_number: int) -> str | None:
    sender = handoff_row.get("sender_id")
    if not isinstance(sender, str) or sender not in ALLOWED_POLICY_DECIDERS:
        return f"untrusted_policy_decider:{sender or 'missing'}"
    if handoff_row.get("recipient") != "sovworks-review":
        return "policy_receipt_wrong_recipient"
    if handoff_row.get("ref_id") != f"policy-approval:{repo_slug}#{pr_number}":
        return "policy_receipt_wrong_ref_id"
    return None


def _check_policy_payload(
    obj: dict[str, Any], repo_slug: str, pr_number: int,
    head_sha: str, base_sha: str, expected_class: str, protected_blob_digest: str,
) -> str | None:
    if obj["schema"] != POLICY_RECEIPT_SCHEMA or obj["decision"] != "APPROVE":
        return "policy_receipt_decision_invalid"
    if obj["policy_class"] != expected_class or expected_class != "B":
        return "policy_receipt_class_invalid"
    if obj["repo"] != repo_slug or type(obj["pr_number"]) is not int or obj["pr_number"] != pr_number:
        return "policy_receipt_target_mismatch"
    if obj["head_sha"] != head_sha or obj["base_sha"] != base_sha or obj["protected_blob_digest"] != protected_blob_digest:
        return "policy_receipt_ref_or_blob_mismatch"
    return None


def verify_policy_approval_receipt(
    handoff_row: dict[str, Any],
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    expected_class: str,
    protected_blob_digest: str,
) -> tuple[bool, str]:
    """Strictly verify an authenticated Agile receipt for Option 1 reviewer-App policy gate."""
    if (env_err := _check_policy_envelope(handoff_row, repo_slug, pr_number)) is not None:
        return False, env_err
    body = str(handoff_row.get("body") or "")
    if not body.startswith("{") or not body.endswith("}"):
        return False, "policy_receipt_not_strict_json"
    try:
        obj = json.loads(body, object_pairs_hook=_no_dup_keys)
    except ValueError as exc:
        return False, f"policy_receipt_invalid_json:{exc}"
    if not isinstance(obj, dict) or set(obj) != POLICY_RECEIPT_KEYS:
        return False, "policy_receipt_keys_mismatch"
    if (pay_err := _check_policy_payload(obj, repo_slug, pr_number, head_sha, base_sha, expected_class, protected_blob_digest)) is not None:
        return False, pay_err
    return True, "ok"


def _parse_class_b_revoke(row: dict[str, Any], expected_ref: str) -> tuple[str, dict[str, Any]] | None:
    sender = str(row.get("sender_id") or "").strip()
    if sender not in ALLOWED_POLICY_DECIDERS:
        return None
    if str(row.get("recipient") or "").strip() != "sovworks-review" or str(row.get("ref_id") or "").strip() != expected_ref:
        return None
    body = str(row.get("body") or "")
    if not (body.startswith("{") and body.endswith("}")):
        return None
    try:
        obj = json.loads(body, object_pairs_hook=_no_dup_keys)
    except ValueError:
        return None
    if not isinstance(obj, dict) or set(obj) != POLICY_RECEIPT_KEYS:
        return None
    return (sender, obj) if obj.get("schema") == POLICY_RECEIPT_SCHEMA and obj.get("decision") == "REVOKE" else None


def _is_class_b_revoked(
    rows: Iterable[dict[str, Any]], *, repo_slug: str, pr_number: int,
    head_sha: str, base_sha: str, protected_blob_digest: str,
) -> str | None:
    expected_ref = f"policy-approval:{repo_slug}#{pr_number}"
    for row in rows:
        parsed = _parse_class_b_revoke(row, expected_ref)
        if parsed is None:
            continue
        sender, obj = parsed
        if (
            obj.get("head_sha") == head_sha
            and obj.get("base_sha") == base_sha
            and obj.get("protected_blob_digest") == protected_blob_digest
        ):
            return f"policy_receipt_revoked_by:{sender}"
    return None


def _verify_class_b_rows(
    rows: Iterable[dict[str, Any]], *, repo_slug: str, pr_number: int,
    head_sha: str, base_sha: str, protected_blob_digest: str,
    pr_author_id: str = "", trusted_origin_author: str = "",
) -> tuple[bool, str, str]:
    row_list = list(rows)
    if (rev := _is_class_b_revoked(
        row_list, repo_slug=repo_slug, pr_number=pr_number,
        head_sha=head_sha, base_sha=base_sha, protected_blob_digest=protected_blob_digest,
    )) is not None:
        return False, rev, ""
    actual_author = resolve_actual_author_principal(pr_author_id, trusted_origin_author=trusted_origin_author)
    if not actual_author:
        return False, "missing_or_unmapped_pr_author_id", ""
    last_err = "policy_receipt_missing"
    for row in row_list:
        ok, err = verify_policy_approval_receipt(
            row, repo_slug=repo_slug, pr_number=pr_number, head_sha=head_sha,
            base_sha=base_sha, expected_class="B", protected_blob_digest=protected_blob_digest,
        )
        if ok:
            sender = str(row.get("sender_id") or "")
            if sender.casefold() == actual_author.casefold():
                last_err = f"author_cannot_approve_class_b:{sender}"
                continue
            return True, "policy_v3_architect_approved", sender
        last_err = err
    return False, last_err, ""


def format_policy_gate_summary(*, policy_class: str, head_sha: str, base_sha: str, digest: str, reason: str, approved_by: str) -> str:
    """Emit canonical machine-parseable summary binding App 6105695 policy-gate check to exact PR state."""
    token = json.dumps({
        "v": 3, "class": policy_class, "head_sha": head_sha,
        "base_sha": base_sha, "digest": digest, "approved_by": approved_by, "reason": reason,
    }, separators=(",", ":"))
    return f"SOV_QA_POLICY_GATE_JSON:{token}"


def _extract_policy_gate_meta(summary: str) -> dict[str, Any] | None:
    marker = "SOV_QA_POLICY_GATE_JSON:"
    if marker not in summary:
        return None
    try:
        meta = json.loads(summary.split(marker, 1)[1].strip().splitlines()[0])
    except (ValueError, IndexError):
        return None
    return meta if isinstance(meta, dict) else None


def has_verified_policy_gate_check(
    checks: Iterable[dict[str, Any]], *, repo_class: str, head_sha: str, base_sha: str, digest: str,
    app_id: int = SOVWORKS_REVIEWER_APP_ID, check_name: str = POLICY_CHECK_NAME,
) -> tuple[bool, str]:
    """Verify completed success sov-qa/policy-gate check run issued by trusted reviewer App 6105695."""
    matching = [
        c for c in checks
        if isinstance(c, dict) and c.get("name") == check_name and int(c.get("app_id") or 0) == app_id
    ]
    if not matching:
        return False, "policy_gate_check_missing"
    latest = max(matching, key=lambda c: (int(c.get("id") or 0), str(c.get("completed_at") or "")))
    if str(latest.get("status") or "").lower() != "completed" or str(latest.get("conclusion") or "").lower() != "success":
        return False, f"policy_gate_check_not_success:{latest.get('conclusion') or latest.get('status') or 'unknown'}"
    output = latest.get("output")
    summary = str(output.get("summary") if isinstance(output, dict) else (latest.get("output_summary") or ""))
    meta = _extract_policy_gate_meta(summary)
    if meta is None:
        return False, "policy_gate_binding_missing_or_invalid"
    expected = {"v": 3, "class": repo_class, "head_sha": head_sha, "base_sha": base_sha, "digest": digest}
    if any(meta.get(k) != v for k, v in expected.items()):
        return False, "policy_gate_binding_mismatch"
    return True, str(meta.get("reason") or "policy_v3_app_verified")


def _blob_digest_for_paths(
    protected_files: list[str], fetch_head_file: Callable[[str], str | None],
) -> str:
    entries: list[tuple[str, str, str]] = []
    for rel in protected_files:
        raw = fetch_head_file(rel)
        blob = hashlib.sha256((raw or "").encode("utf-8")).hexdigest() if raw is not None else "deleted"
        entries.append((rel, "100644" if raw is not None else "000000", blob))
    return compute_protected_blob_digest(entries)


def _bounded_two_key_cfg(pol: dict[str, Any]) -> tuple[frozenset[str], frozenset[str], timedelta]:
    raw_tk = pol.get("two_key")
    tk_cfg: dict[str, Any] = raw_tk if isinstance(raw_tk, dict) else {}
    prim = frozenset(str(x) for x in (tk_cfg.get("primary_deciders") or ())) & DEFAULT_PRIMARY_DECIDERS or DEFAULT_PRIMARY_DECIDERS
    sec = frozenset(str(x) for x in (tk_cfg.get("secondary_deciders") or ())) & DEFAULT_SECONDARY_DECIDERS or DEFAULT_SECONDARY_DECIDERS
    raw_hours = tk_cfg.get("cooling_off_hours")
    if isinstance(raw_hours, bool) or not isinstance(raw_hours, int) or raw_hours < 0:
        cool = timedelta(hours=24)  # Missing, invalid, or negative never silently becomes 0.
    else:
        cool = timedelta(hours=raw_hours)
    return prim, sec, cool


def compute_service_merge_tree(mirror_dir: Path | None, base_sha: str, head_sha: str) -> tuple[str, str]:
    """Compute exact merge tree from base and head in the service mirror; never trust PR or evidence."""
    if mirror_dir is None or not mirror_dir.is_dir():
        return "", "mirror_missing"
    if not (len(base_sha) == 40 and len(head_sha) == 40):
        return "", "invalid_sha"
    import subprocess

    proc = subprocess.run(
        ["git", "-C", str(mirror_dir), "merge-tree", "--write-tree", "--no-messages", base_sha, head_sha],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        return "", f"git_merge_tree_failed:{proc.returncode}"
    tree = (proc.stdout or "").strip().splitlines()[0].strip().lower() if (proc.stdout or "").strip() else ""
    if len(tree) != 40 or any(ch not in "0123456789abcdef" for ch in tree):
        return "", "git_merge_tree_invalid_output"
    return tree, ""


def _bounded_evidence_cfg(pol: dict[str, Any]) -> tuple[frozenset[str], frozenset[str], timedelta]:
    raw_ev = pol.get("evidence_gate")
    ev_cfg: dict[str, Any] = raw_ev if isinstance(raw_ev, dict) else {}
    raw_em = ev_cfg.get("trusted_emitters")
    emitters = frozenset(str(x).strip() for x in raw_em if str(x).strip()) if isinstance(raw_em, list) and raw_em else DEFAULT_EVIDENCE_EMITTERS
    raw_req = ev_cfg.get("required_checks")
    req_checks = frozenset(str(x).strip() for x in raw_req if str(x).strip()) if isinstance(raw_req, list) and raw_req else DEFAULT_REQUIRED_EVIDENCE_CHECKS
    raw_age = ev_cfg.get("max_age_hours")
    if isinstance(raw_age, bool) or not isinstance(raw_age, int) or raw_age < 1:
        max_age = DEFAULT_EVIDENCE_MAX_AGE
    else:
        max_age = timedelta(hours=raw_age)
    return emitters, req_checks, max_age


def _resolve_evidence_inputs(
    *,
    is_trust_root: bool,
    cooling_off: timedelta,
    mirror_dir: Path | None,
    base_sha: str,
    head_sha: str,
    expected_merge_tree: str,
    merge_tree_unavailable_reason: str,
    repo_slug: str,
    pr_number: int,
    fetch_handoffs: Callable[[str], list[dict[str, Any]]],
) -> tuple[list[dict[str, Any]] | None, str, str, str | None]:
    if not (is_trust_root and cooling_off == timedelta(0)):
        return None, expected_merge_tree, merge_tree_unavailable_reason, None
    eff_tree, eff_unavail = (
        compute_service_merge_tree(mirror_dir, base_sha, head_sha)
        if not expected_merge_tree and mirror_dir is not None
        else (expected_merge_tree, merge_tree_unavailable_reason)
    )
    if eff_unavail:
        return None, eff_tree, eff_unavail, None
    ev_rows = fetch_handoffs(f"test-evidence:{repo_slug}#{pr_number}")
    if len(ev_rows) >= AGILE_HANDOFF_FETCH_LIMIT:
        return None, eff_tree, eff_unavail, "evidence_handoff_list_truncated"
    return ev_rows, eff_tree, eff_unavail, None


def evaluate_v3_policy_gate(
    *,
    repo_slug: str,
    pr_number: int,
    pr_author_id: str,
    head_sha: str,
    base_sha: str,
    protected_files: list[str],
    fetch_base_file: Callable[[str], str | None],
    fetch_head_file: Callable[[str], str | None],
    fetch_handoffs: Callable[[str], list[dict[str, Any]]] | None,
    trusted_origin_author: str = "",
    expected_merge_tree: str = "",
    mirror_dir: Path | None = None,
    merge_tree_unavailable_reason: str = "",
    prior_evidence_rows: Iterable[dict[str, Any]] | None = None,
    now_utc: datetime | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Single canonical v3 fail-closed policy evaluator shared by reviewer, CI, and merge reconciler."""
    pol = policy if policy is not None else load_approval_policy()
    cls_rep = classify_protected_pr(
        repo_slug=repo_slug, protected_files=protected_files,
        fetch_base_file=fetch_base_file, fetch_head_file=fetch_head_file, policy=pol,
    )
    pclass = str(cls_rep["class"])
    digest = _blob_digest_for_paths(protected_files, fetch_head_file)
    base_out = {
        "policy_class": pclass, "approval_required": cls_rep["approval_required"],
        "protected_files": list(protected_files), "protected_blob_digest": digest,
        "reasons": list(cls_rep["reasons"]), "trust_root": is_trust_root_change(protected_files, pol),
    }
    if pclass == "A":
        return {**base_out, "ok": True, "reason": "policy_v3_auto_pass", "approved_by": "policy_v3:auto_pass"}
    if fetch_handoffs is None:
        return {**base_out, "ok": False, "reason": "policy_v3_agile_client_required", "approved_by": ""}
    prefix = "policy-approval" if pclass == "B" else "two-key"
    rows = fetch_handoffs(f"{prefix}:{repo_slug}#{pr_number}")
    if len(rows) >= AGILE_HANDOFF_FETCH_LIMIT:
        return {**base_out, "ok": False, "reason": "policy_v3_handoff_list_truncated", "approved_by": ""}
    if pclass == "B":
        ok, reason, who = _verify_class_b_rows(
            rows, repo_slug=repo_slug, pr_number=pr_number,
            head_sha=head_sha, base_sha=base_sha, protected_blob_digest=digest,
            pr_author_id=pr_author_id, trusted_origin_author=trusted_origin_author,
        )
        return {**base_out, "ok": ok, "reason": reason, "approved_by": who}
    prim, sec, cool = _bounded_two_key_cfg(pol)
    ev_emitters, ev_req_checks, ev_max_age = _bounded_evidence_cfg(pol)
    ev_rows, eff_tree, eff_unavail, ev_err = _resolve_evidence_inputs(
        is_trust_root=bool(base_out["trust_root"]), cooling_off=cool,
        mirror_dir=mirror_dir, base_sha=base_sha, head_sha=head_sha,
        expected_merge_tree=expected_merge_tree, merge_tree_unavailable_reason=merge_tree_unavailable_reason,
        repo_slug=repo_slug, pr_number=pr_number, fetch_handoffs=fetch_handoffs,
    )
    if ev_err is not None:
        return {**base_out, "ok": False, "reason": ev_err, "approved_by": ""}
    ok, msg = verify_two_key_approval(
        rows, repo_slug=repo_slug, pr_number=pr_number, pr_author_id=pr_author_id,
        head_sha=head_sha, base_sha=base_sha, protected_blob_digest=digest,
        is_trust_root=bool(base_out["trust_root"]), now_utc=now_utc or datetime.now(UTC),
        trusted_origin_author=trusted_origin_author,
        allowed_primary=prim, allowed_secondary=sec, cooling_off=cool,
        evidence_rows=ev_rows, expected_merge_tree=eff_tree,
        merge_tree_unavailable_reason=eff_unavail,
        trusted_evidence_emitters=ev_emitters, required_evidence_checks=ev_req_checks,
        evidence_max_age=ev_max_age, prior_evidence_rows=prior_evidence_rows,
    )
    return {**base_out, "ok": ok, "reason": msg, "approved_by": msg.split(":", 1)[1] if ok and ":" in msg else ""}


def _fetch_github_check_runs(repo_slug: str, head_sha: str, token: str, api_base: str) -> list[dict[str, Any]]:
    import urllib.request

    url = f"{api_base.rstrip('/')}/repos/{repo_slug}/commits/{head_sha}/check-runs?per_page=100"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    runs = data.get("check_runs") if isinstance(data, dict) else []
    out: list[dict[str, Any]] = []
    for item in (runs or []):
        if isinstance(item, dict):
            app = item.get("app")
            out.append({**item, "app_id": int(app["id"]) if isinstance(app, dict) and app.get("id") else int(item.get("app_id") or 0)})
    return out


def verify_ci_v3_gate(
    repo_dir: str | Path,
    base_ref: str,
    head_ref: str,
    tampered_files: list[str],
    *,
    repo_slug: str,
    fetch_base_file: Callable[[str], str | None],
    fetch_head_file: Callable[[str], str | None],
    resolve_sha: Callable[[Path, str], str],
    token: str = "",
    api_base: str = "https://api.github.com",
    checks_override: Iterable[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify v3 policy in CI with zero extra secrets (Class A auto-pass; Class B/C require App 6105695 check)."""
    if not tampered_files:
        return {"ok": True, "reason": "clean", "policy_class": "A", "approved_by": None}
    pol = load_approval_policy()
    cls_rep = classify_protected_pr(
        repo_slug=repo_slug, protected_files=tampered_files,
        fetch_base_file=fetch_base_file, fetch_head_file=fetch_head_file, policy=pol,
    )
    pclass = str(cls_rep["class"])
    if pclass == "A":
        return {"ok": True, "reason": "policy_v3_auto_pass", "policy_class": "A", "approved_by": "policy_v3:auto_pass"}
    root = Path(repo_dir).resolve()
    head_sha = resolve_sha(root, head_ref)
    base_sha = resolve_sha(root, base_ref)
    digest = _blob_digest_for_paths(tampered_files, fetch_head_file)
    if checks_override is not None:
        checks = list(checks_override)
    elif token and repo_slug and len(head_sha) == 40:
        try:
            checks = _fetch_github_check_runs(repo_slug, head_sha, token, api_base)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "reason": f"policy_v3_check_fetch_failed:{type(exc).__name__}", "policy_class": pclass, "approved_by": None}
    else:
        return {"ok": False, "reason": "policy_v3_check_evidence_missing", "policy_class": pclass, "approved_by": None}
    ok, msg = has_verified_policy_gate_check(checks, repo_class=pclass, head_sha=head_sha, base_sha=base_sha, digest=digest)
    return {"ok": ok, "reason": msg, "policy_class": pclass, "approved_by": f"app:{SOVWORKS_REVIEWER_APP_ID}" if ok else None}
