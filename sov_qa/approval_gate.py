"""Deterministic semantic classifier for protected-file PR deltas (no AI, fail closed)."""
from __future__ import annotations

import json
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

DEFAULT_POLICY_PATH = Path(__file__).with_name("approval_policy.json")
CLASS_RANK = {"A": 1, "B": 2, "C": 3}
APPROVAL_MAP = {"A": "auto_pass", "B": "architect", "C": "owner"}
ALLOWED_LEGACY_LIMIT_KEYS = ("max_src_lines", "max_test_lines")


def load_approval_policy(path: str | Path = DEFAULT_POLICY_PATH) -> dict[str, Any]:
    """Load and validate the machine-readable approval policy JSON."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise ValueError("invalid_approval_policy_schema")
    ratio = raw.get("class_a_max_raise_ratio")
    if isinstance(ratio, bool) or not isinstance(ratio, (int, float)) or not 0.0 < float(ratio) <= 1.0:
        raise ValueError("invalid_class_a_max_raise_ratio")
    ceilings = raw.get("legacy_ceilings")
    if not isinstance(ceilings, dict):
        raise TypeError("invalid_legacy_ceilings")
    return raw


def _parse_toml(raw: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if raw is None or not raw.strip():
        return None, "missing_evidence"
    try:
        doc = tomllib.loads(raw)
    except (tomllib.TOMLDecodeError, ValueError):
        return None, "invalid_toml"
    return doc, None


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
    if not added:
        return "A", "tach_no_semantic_change"
    return "A", f"tach_additive_modules:{len(added)}"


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


def classify_one_protected_file(
    repo_slug: str,
    rel_path: str,
    *,
    fetch_base_file: Callable[[str], str | None],
    fetch_head_file: Callable[[str], str | None],
    policy: dict[str, Any],
) -> tuple[str, str]:
    """Classify one protected file; unknown protected paths always fail closed to Class C."""
    norm = rel_path.strip().lstrip("/")
    if norm == "tach.toml":
        return classify_tach_delta(fetch_base_file(norm), fetch_head_file(norm))
    if norm == "sov-program.toml":
        return classify_program_toml_delta(repo_slug, fetch_base_file(norm), fetch_head_file(norm), policy)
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
    worst = "A"
    strictest_file = ""
    file_results: list[dict[str, str]] = []
    reasons: list[str] = []
    for rel in protected_files:
        cls, reason = classify_one_protected_file(repo_slug, rel, fetch_base_file=fetch_base_file, fetch_head_file=fetch_head_file, policy=pol)
        file_results.append({"path": rel, "class": cls, "reason": reason})
        reasons.append(reason)
        if CLASS_RANK[cls] > CLASS_RANK[worst] or not strictest_file:
            worst = cls
            strictest_file = rel
    return {
        "class": worst,
        "approval_required": APPROVAL_MAP[worst],
        "reasons": reasons,
        "file_results": file_results,
        "strictest_file": strictest_file,
    }
