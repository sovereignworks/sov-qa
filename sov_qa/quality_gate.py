"""SOTA anti-gaming quality, cognitive-complexity, and capability-budget gate."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

from .ast_metrics import (
    HUMAN_GATE_APPROVERS,  # noqa: F401
    analyze_python_file,
    check_gate_tamper,  # noqa: F401
    find_duplicate_clones,
    find_gate_tamper_paths,  # noqa: F401
    git_unchanged_protected_approval,  # noqa: F401
    github_pr_human_approver,  # noqa: F401
    is_advisory_budget_only_toml_diff,  # noqa: F401
    is_workflow_only_gate_edit,  # noqa: F401
    latest_human_gate_approver,  # noqa: F401
    latest_unrevoked_human_approval,  # noqa: F401
    owner_workflow_push_approver,  # noqa: F401
    pyproject_gate_sections_equal,  # noqa: F401
    read_git_regular_file,
    resolve_merge_base,
)

# Skipped anywhere (VCS / Python bytecode / tool caches).
RECURSIVE_SKIP_DIRS = frozenset({".git", "__pycache__", ".mypy_cache", ".ruff_cache"})
# Skipped ONLY at repo root so nested package dirs like pkg/build/ or pkg/dist/ cannot evade gates.
ROOT_SKIP_DIRS = frozenset({".venv", "venv", "node_modules", "build", "dist"})

EXECUTION_MODES = ("autonomous_sprint", "architect_direct")
ADVISORY_SIZE_PREFIXES = (
    "file_stmt_cap_exceeded:",
    "func_stmt_cap_exceeded:",
    "capability_budget_exceeded:",
    "src_cap_exceeded:",
    "file_cap_exceeded:",
    "test_file_cap_exceeded:",
    "test_cap_exceeded:",
)
_BRIEF_HEADER_RE = re.compile(r"(?im)^(?:#+\s*)?ARCHITECT_BRIEF\s*:?\s*$")


def split_gate_violations(
    violations: list[str], *, execution_mode: str = "autonomous_sprint",
) -> tuple[list[str], list[str]]:
    """In architect_direct mode, treat size/statement caps as advisory; keep complexity/format/safety hard."""
    if execution_mode != "architect_direct":
        return list(violations), []
    return (
        [v for v in violations if not v.startswith(ADVISORY_SIZE_PREFIXES)],
        [v for v in violations if v.startswith(ADVISORY_SIZE_PREFIXES)],
    )


def extract_decision_brief(answer: str, *, max_chars: int = 1600) -> str:
    """Extract compact ARCHITECT_BRIEF section from an author summary (or trimmed fallback)."""
    text = (answer or "").strip()
    if not text:
        return ""
    match = _BRIEF_HEADER_RE.search(text)
    return (text[match.end() :].strip() if match else text)[:max_chars].strip()


_ENV_OR_TEST_MARKERS = (
    "connection refused", "timed out", "name or service not known",
    "invalid_or_missing_http_check", "invalid_check_object", "invalid_headers",
    "invalid expect_contains", "invalid expect_body_contains", "missing_expectation",
    "missing_path", "status 0", '"status": 0', "missing_uat_auth", "uat_auth_path_mismatch",
)


def _is_reproduced_defect(item: Any) -> bool:
    return isinstance(item, dict) and all(str(item.get(k) or "").strip() for k in ("repro", "expected", "actual"))


def classify_oracle_failure(oracle_res: dict[str, Any]) -> tuple[str, bool, str]:
    """Classify a failed Oracle run; ONLY concrete reproduced product defects are repair-eligible."""
    reason = str(oracle_res.get("reason") or "").strip()
    if not oracle_res.get("ok") or reason.startswith(("oracle_call_failed", "oracle_plan_leaked", "oracle_output_leaked")):
        return "infra_or_reviewer_failure", False, reason or "oracle_infra_failure"
    cu = oracle_res.get("contract_update")
    if isinstance(cu, dict) and cu.get("needs_human_review"):
        return "unreviewed_contract_amendment", False, "oracle_contract_needs_human_review"
    blob = (str(oracle_res.get("summary") or "") + " " + json.dumps((oracle_res.get("freeze"), oracle_res.get("replay"), cu, oracle_res.get("defects")))).lower()
    if any(m in blob for m in _ENV_OR_TEST_MARKERS):
        return "env_or_bad_test", False, str(oracle_res.get("summary") or "oracle_env_or_bad_test")[:300]
    repro = [d for d in (oracle_res.get("defects") or []) if _is_reproduced_defect(d)]
    if repro:
        detail = "; ".join(f"{d.get('title', 'defect')}: repro={d['repro']} expected={d['expected']} actual={d['actual']}" for d in repro[:3])
        return "product_defect", True, detail[:1200]
    return "ambiguous_or_unreproduced", False, str(oracle_res.get("summary") or "no_reproduced_product_defect")[:300]


def extract_run_usage(run: dict[str, Any]) -> dict[str, Any]:
    """Extract actual lane/model/token usage fields recorded by sov-agent."""
    return {
        ("call_id" if k == "id" else k): run[k]
        for k in ("id", "family", "lane_key", "model", "input_tokens", "output_tokens", "cache_read_tokens")
        if run.get(k) is not None
    }

DEFAULT_BUDGET: dict[str, Any] = {
    "schema_version": 1,
    "mode": "capability_budget",
    "base_statements": 600,
    "per_capability_statements": 220,
    "max_file_statements": 260,
    "max_func_statements": 65,
    "max_cognitive_complexity": 15,
    "max_test_file_lines": 500,
    "max_test_lines": 5000,
    "max_inline_blob_lines": 35,
    "min_clone_statements": 12,
    "forbid_multi_stmt_lines": True,
    "enforce_format": False,
    "exclude_paths": (),
    "file_statement_overrides": {},
    "func_statement_overrides": {},
    "capabilities": (),
}


def parse_budget_toml(text: str) -> dict[str, Any]:
    """Parse and normalize sov_budget.toml content."""
    raw = tomllib.loads(text)
    if not isinstance(raw, dict):
        raise TypeError("invalid_sov_budget_toml")
    mode = str(raw.get("mode") or DEFAULT_BUDGET["mode"]).strip()
    if mode not in ("capability_budget", "product_auto"):
        raise ValueError(f"invalid_budget_mode:{mode}")
    caps_raw = raw.get("capabilities") or []
    if not isinstance(caps_raw, list):
        raise TypeError("invalid_budget_capabilities")
    caps = _dedup_capabilities([_normalize_capability(c) for c in caps_raw])
    return {
        "schema_version": int(raw.get("schema_version", 1)),
        "mode": mode,
        "base_statements": max(
            0, int(raw.get("base_statements", DEFAULT_BUDGET["base_statements"]))
        ),
        "per_capability_statements": max(
            0,
            int(raw.get("per_capability_statements", DEFAULT_BUDGET["per_capability_statements"])),
        ),
        "max_file_statements": int(
            raw.get("max_file_statements", DEFAULT_BUDGET["max_file_statements"])
        ),
        "max_func_statements": int(
            raw.get("max_func_statements", DEFAULT_BUDGET["max_func_statements"])
        ),
        "max_cognitive_complexity": int(
            raw.get("max_cognitive_complexity", DEFAULT_BUDGET["max_cognitive_complexity"])
        ),
        "max_test_file_lines": int(
            raw.get("max_test_file_lines", DEFAULT_BUDGET["max_test_file_lines"])
        ),
        "max_test_lines": int(raw.get("max_test_lines", DEFAULT_BUDGET["max_test_lines"])),
        "max_inline_blob_lines": int(
            raw.get("max_inline_blob_lines", DEFAULT_BUDGET["max_inline_blob_lines"])
        ),
        "min_clone_statements": int(
            raw.get("min_clone_statements", DEFAULT_BUDGET["min_clone_statements"])
        ),
        "forbid_multi_stmt_lines": bool(raw.get("forbid_multi_stmt_lines", True)),
        "enforce_format": bool(raw.get("enforce_format", False)),
        "exclude_paths": tuple(str(x).strip("/") for x in (raw.get("exclude_paths") or [])),
        "file_statement_overrides": {
            str(k): int(v) for k, v in (raw.get("file_statement_overrides") or {}).items()
        },
        "func_statement_overrides": {
            str(k): int(v) for k, v in (raw.get("func_statement_overrides") or {}).items()
        },
        "capabilities": caps,
    }


def load_budget_config(repo_dir: str | Path) -> dict[str, Any] | None:
    """Load sov_budget.toml if present; returns None for legacy line-cap repos."""
    cfg_path = Path(repo_dir) / "sov_budget.toml"
    if not cfg_path.is_file():
        return None
    return parse_budget_toml(cfg_path.read_text(encoding="utf-8"))


def _normalize_capability(entry: Any) -> dict[str, Any]:
    if isinstance(entry, str) and entry.strip():
        return {"id": entry.strip(), "extra_statements": 0}
    if isinstance(entry, dict) and str(entry.get("id") or "").strip():
        extra = int(entry.get("extra_statements", 0))
        if extra < 0:
            raise ValueError(f"negative_extra_statements:{entry['id']}")
        return {
            "id": str(entry["id"]).strip(),
            "story": str(entry.get("story") or "").strip(),
            "note": str(entry.get("note") or "").strip(),
            "extra_statements": extra,
        }
    raise ValueError(f"invalid_capability_entry:{entry!r}")


def _dedup_capabilities(caps: list[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    seen: set[str] = set()
    for cap in caps:
        cid = cap["id"].lower()
        if cid in seen:
            raise ValueError(f"duplicate_capability_id:{cap['id']}")
        seen.add(cid)
    return tuple(caps)


def compute_statement_cap(cfg: dict[str, Any]) -> int:
    """Compute total statement ceiling from base + registered capabilities."""
    return (
        int(cfg["base_statements"])
        + len(cfg["capabilities"]) * int(cfg["per_capability_statements"])
        + sum(int(c.get("extra_statements", 0)) for c in cfg["capabilities"])
    )


def _should_skip_dir(name: str, at_root: bool) -> bool:
    if name in RECURSIVE_SKIP_DIRS:
        return True
    return at_root and (name in ROOT_SKIP_DIRS or name.endswith(".egg-info"))


def _filter_subdirs(cur: Path, root: Path, dirnames: list[str], symlinks: list[str]) -> list[str]:
    at_root = cur == root
    kept: list[str] = []
    for d in sorted(dirnames):
        if _should_skip_dir(d, at_root):
            continue
        dp = cur / d
        if dp.is_symlink():
            symlinks.append(f"symlinked_dir_forbidden: {dp.relative_to(root).as_posix()}")
            continue
        kept.append(d)
    return kept


def _iter_python_files(
    root: Path, exclude_paths: tuple[str, ...]
) -> tuple[list[tuple[Path, str]], list[str]]:
    found, symlinks = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath)
        dirnames[:] = _filter_subdirs(cur, root, dirnames, symlinks)
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            full = cur / name
            rel = full.relative_to(root).as_posix()
            if any(rel == ex or rel.startswith(ex + "/") for ex in exclude_paths):
                continue
            if full.is_symlink():
                symlinks.append(f"symlinked_source_forbidden: {rel}")
            else:
                found.append((full, rel))
    return found, symlinks


def _is_test_rel(rel: str) -> bool:
    """Classify tests strictly by root tests/ directory (never source modules named test_*.py)."""
    return rel.startswith("tests/")


def _sanitize_targets(root: Path, changed_files: list[str] | None) -> tuple[list[str], list[str]]:
    """Validate target paths stay inside root and cannot be parsed as CLI flags."""
    if not changed_files:
        return [], []
    safe, errors = [], []
    for raw in changed_files:
        if not raw.endswith(".py"):
            continue
        if raw.startswith(("-", "/")) or ".." in Path(raw).parts:
            errors.append(f"unsafe_target_path: {raw}")
        elif (cand := root / raw).is_symlink():
            errors.append(f"symlinked_target_forbidden: {raw}")
        elif cand.is_file():
            if not cand.resolve().is_relative_to(root):
                errors.append(f"target_escapes_repo: {raw}")
            else:
                safe.append(cand.relative_to(root).as_posix())
    return safe, errors


def _run_subprocess_gate(
    cmd: list[str], cwd: Path, label: str, timeout_s: float = 60.0
) -> list[str]:
    try:
        proc = subprocess.run(
            cmd, cwd=str(cwd), capture_output=True, text=True, check=False, timeout=timeout_s
        )
    except subprocess.TimeoutExpired:
        return [f"{label}: timed_out_after_{int(timeout_s)}s"]
    if proc.returncode == 0:
        return []
    lines = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()]
    if not lines:
        return [f"{label}: exited_nonzero_code_{proc.returncode}"]
    return [f"{label}: {ln}" for ln in lines[:20]]


def run_complexipy_check(
    repo_dir: Path,
    *,
    max_complexity: int = 15,
    diff_ref: str | None = None,
    targets: list[str] | None = None,
) -> list[str]:
    """Run Rust complexipy cognitive complexity check (fail-closed, isolated, no inline ignores)."""
    exe = shutil.which("complexipy")
    if not exe:
        return ["complexipy_missing: install complexipy to enforce cognitive complexity"]
    cmd = [
        exe,
        "--isolated",
        "--no-ignore",
        "--max-complexity-allowed",
        str(max_complexity),
        "--failed",
        "--plain",
        "-e",
        "tests",
        "-e",
        "scripts",
    ]
    if diff_ref:
        cmd.extend(["--diff", diff_ref])
    cmd.append("--")
    cmd.extend(targets if targets else ["."])
    return _run_subprocess_gate(cmd, repo_dir, "cognitive_complexity_exceeded")


def run_ruff_format_check(repo_dir: Path, targets: list[str] | None = None) -> list[str]:
    """Run ruff format --check (fail-closed) so line-count cannot be gamed by cramming."""
    exe = shutil.which("ruff")
    if not exe:
        return ["ruff_missing: install ruff to enforce canonical formatting"]
    cmd = [exe, "format", "--check", "--", *(targets if targets else ["."])]
    return _run_subprocess_gate(cmd, repo_dir, "format_not_canonical")


def _check_source_file(
    info: dict[str, Any], cfg: dict[str, Any], violations: list[str], advisory: list[str]
) -> None:
    rel = info["rel"]
    if "parse_error" in info:
        violations.append(f"unparsable_source: {rel} ({info['parse_error']})")
        return
    file_cap = cfg["file_statement_overrides"].get(rel, cfg["max_file_statements"])
    if info["statements"] > file_cap:
        advisory.append(
            f"file_stmt_cap_exceeded: {rel} has {info['statements']} stmts (limit {file_cap})"
        )
    if cfg["forbid_multi_stmt_lines"] and info["multi_stmt_lines"]:
        sample = ",".join(str(n) for n in info["multi_stmt_lines"][:5])
        violations.append(f"multi_stmt_line_forbidden: {rel} lines {sample}")
    for fn_name, count, lineno in info["func_stmts"]:
        fn_key = f"{rel}:{fn_name}"
        fn_cap = cfg["func_statement_overrides"].get(fn_key, cfg["max_func_statements"])
        if count > fn_cap:
            violations.append(
                f"func_stmt_cap_exceeded: {fn_key}:{lineno} has {count} stmts (limit {fn_cap})"
            )
    for lineno, span in info["inline_blobs"]:
        violations.append(
            f"inline_blob_exceeded: {rel}:{lineno} has {span}-line string literal "
            f"(limit {cfg['max_inline_blob_lines']}; move to assets/)"
        )


def _check_test_file_shape(info: dict[str, Any], cfg: dict[str, Any], violations: list[str]) -> int:
    rel = info["rel"]
    if "parse_error" in info:
        violations.append(f"unparsable_test: {rel} ({info['parse_error']})")
        return 0
    if info["nbnc_lines"] > cfg["max_test_file_lines"]:
        violations.append(
            f"test_file_cap_exceeded: {rel} has {info['nbnc_lines']} lines "
            f"(limit {cfg['max_test_file_lines']})"
        )
    if cfg["forbid_multi_stmt_lines"] and info["multi_stmt_lines"]:
        sample = ",".join(str(n) for n in info["multi_stmt_lines"][:5])
        violations.append(f"multi_stmt_line_forbidden: {rel} lines {sample}")
    return int(info["nbnc_lines"])


def _scan_repo_files(
    root: Path, cfg: dict[str, Any]
) -> tuple[int, int, int, int, dict[str, int], list[tuple[str, str, int, int]], list[str], list[str]]:
    found, violations = _iter_python_files(root, cfg["exclude_paths"])
    advisory: list[str] = []
    src_statements, src_lines, test_lines, max_file_stmts = 0, 0, 0, 0
    file_stmts: dict[str, int] = {}
    all_windows: list[tuple[str, str, int, int]] = []
    for full, rel in found:
        info = analyze_python_file(
            full,
            rel,
            max_blob_lines=cfg["max_inline_blob_lines"],
            clone_window=cfg["min_clone_statements"],
        )
        if _is_test_rel(rel):
            test_lines += _check_test_file_shape(info, cfg, violations)
            continue
        _check_source_file(info, cfg, violations, advisory)
        if "parse_error" in info:
            continue
        src_statements += info["statements"]
        src_lines += info["nbnc_lines"]
        file_stmts[rel] = int(info["statements"])
        max_file_stmts = max(max_file_stmts, info["statements"])
        all_windows.extend(info["clone_windows"])
    return src_statements, src_lines, test_lines, max_file_stmts, file_stmts, all_windows, violations, advisory


def _is_skipped_git_rel(rel: str, exclude_paths: tuple[str, ...]) -> bool:
    parts = Path(rel).parts
    if not rel.endswith(".py") or _is_test_rel(rel):
        return True
    if any(p in RECURSIVE_SKIP_DIRS for p in parts[:-1]):
        return True
    if len(parts) > 1 and (parts[0] in ROOT_SKIP_DIRS or parts[0].endswith(".egg-info")):
        return True
    return any(rel == ex or rel.startswith(ex + "/") for ex in exclude_paths)


def _count_git_blob_statements(root: Path, ref: str, rel: str) -> tuple[bool, int]:
    """Return (ok, stmt_count) for one git blob; ok=False only on git timeout/OS failure."""
    try:
        show = subprocess.run(["git", "show", f"{ref}:{rel}"], cwd=str(root), capture_output=True, check=False, timeout=20)
    except (subprocess.TimeoutExpired, OSError):
        return False, 0
    if show.returncode != 0:
        return True, -1
    try:
        tree = ast.parse(show.stdout, filename=rel)
    except (SyntaxError, UnicodeDecodeError, ValueError, RecursionError):
        return True, -1
    return True, sum(1 for node in ast.walk(tree) if isinstance(node, ast.stmt))


def _git_source_statements(root: Path, ref: str) -> tuple[dict[str, Any], int, dict[str, int]] | None:
    """Measure source Python statement counts and budget config directly from a git tree ref."""
    try:
        ls = subprocess.run(["git", "ls-tree", "-r", "-z", ref], cwd=str(root), capture_output=True, text=True, check=False, timeout=30)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if ls.returncode != 0:
        return None
    entries = [e for e in ls.stdout.split("\x00") if "\t" in e]
    has_budget = any(e.split("\t", 1)[1] == "sov_budget.toml" for e in entries)
    raw_cfg = read_git_regular_file(root, ref, "sov_budget.toml") if has_budget else None
    if has_budget and raw_cfg is None:
        return None
    try:
        cfg = parse_budget_toml(raw_cfg) if raw_cfg is not None else dict(DEFAULT_BUDGET)
    except (tomllib.TOMLDecodeError, TypeError, ValueError):
        return None
    file_stmts: dict[str, int] = {}
    for entry in entries:
        meta, rel = entry.split("\t", 1)
        if meta.split(" ", 1)[0] not in ("100644", "100755") or _is_skipped_git_rel(rel, cfg["exclude_paths"]):
            continue
        ok, cnt = _count_git_blob_statements(root, ref, rel)
        if not ok:
            return None
        if cnt >= 0:
            file_stmts[rel] = cnt
    return cfg, sum(file_stmts.values()), file_stmts


def _file_cap_for(cfg: dict[str, Any], rel: str) -> int:
    return int(cfg["file_statement_overrides"].get(rel, cfg["max_file_statements"]))


def _collect_file_growth(
    base_cfg: dict[str, Any],
    base_files: dict[str, int],
    head_cfg: dict[str, Any],
    head_files: dict[str, int],
    advisory: list[str],
) -> tuple[list[dict[str, Any]], bool]:
    raised = False
    grown: list[dict[str, Any]] = []
    for rel in sorted(set(base_files) | set(head_files)):
        b_cnt, h_cnt = base_files.get(rel, 0), head_files.get(rel, 0)
        b_lim, h_lim = _file_cap_for(base_cfg, rel), _file_cap_for(head_cfg, rel)
        if h_lim > b_lim:
            raised = True
        if h_cnt != b_cnt:
            grown.append({
                "path": rel, "base_statements": b_cnt, "head_statements": h_cnt,
                "delta": h_cnt - b_cnt, "base_limit": b_lim, "head_limit": h_lim,
            })
        if h_cnt > b_lim and h_lim > b_lim:
            advisory.append(
                f"base_file_stmt_cap_exceeded: {rel} has {h_cnt} stmts "
                f"(base limit {b_lim}, head limit {h_lim}, delta {h_cnt - b_cnt:+d})"
            )
    return grown, raised


def _build_statement_growth(
    *,
    base_ref: str,
    base_cfg: dict[str, Any],
    base_total: int,
    base_files: dict[str, int],
    head_cfg: dict[str, Any],
    head_total: int,
    head_files: dict[str, int],
    advisory: list[str],
) -> dict[str, Any]:
    base_cap = compute_statement_cap(base_cfg) if base_cfg["mode"] == "capability_budget" else None
    head_cap = compute_statement_cap(head_cfg) if head_cfg["mode"] == "capability_budget" else None
    delta = head_total - base_total
    grown_files, any_file_raised = _collect_file_growth(base_cfg, base_files, head_cfg, head_files, advisory)
    cap_raised = base_cap is not None and head_cap is not None and head_cap > base_cap
    budget_raised = bool(cap_raised or head_cfg["max_file_statements"] > base_cfg["max_file_statements"] or any_file_raised)
    if base_cap is not None and head_total > base_cap and (head_cap is None or head_cap > base_cap):
        advisory.append(
            f"base_capability_budget_exceeded: {head_total} stmts "
            f"(base cap {base_cap}, head cap {head_cap}, delta {delta:+d})"
        )
    if budget_raised:
        advisory.append(
            f"budget_raised_in_pr: base_cap={base_cap} -> head_cap={head_cap} "
            f"(actual {base_total} -> {head_total}, delta {delta:+d})"
        )
    return {
        "base_ref": base_ref,
        "base_src_statements": base_total,
        "head_src_statements": head_total,
        "delta": delta,
        "base_statement_cap": base_cap,
        "head_statement_cap": head_cap,
        "budget_raised_in_pr": budget_raised,
        "grown_files": sorted(grown_files, key=lambda x: (-abs(int(x["delta"])), str(x["path"])))[:20],
    }


def summarize_git_statement_growth(repo_dir: str | Path, base_ref: str, head_ref: str) -> dict[str, Any] | None:
    """Compute advisory statement growth & warnings directly between two git refs (works on bare mirrors)."""
    root = Path(repo_dir).resolve()
    cmp_base = resolve_merge_base(root, base_ref, head_ref) or base_ref
    base_res = _git_source_statements(root, cmp_base)
    head_res = _git_source_statements(root, head_ref)
    if base_res is None or head_res is None:
        return None
    base_cfg, base_total, base_files = base_res
    head_cfg, head_total, head_files = head_res
    advisory: list[str] = []
    head_cap = compute_statement_cap(head_cfg) if head_cfg["mode"] == "capability_budget" else None
    if head_cap is not None and head_total > head_cap:
        advisory.append(
            f"capability_budget_exceeded: {head_total} stmts (cap {head_cap} "
            f"for {len(head_cfg['capabilities'])} capabilities)"
        )
    for rel, cnt in sorted(head_files.items()):
        lim = _file_cap_for(head_cfg, rel)
        if cnt > lim:
            advisory.append(f"file_stmt_cap_exceeded: {rel} has {cnt} stmts (limit {lim})")
    growth = _build_statement_growth(
        base_ref=cmp_base, base_cfg=base_cfg, base_total=base_total, base_files=base_files,
        head_cfg=head_cfg, head_total=head_total, head_files=head_files, advisory=advisory,
    )
    return {"statement_growth": growth, "advisory_warnings": advisory}


def _compute_optional_growth(
    root: Path,
    base_ref: str | None,
    cfg: dict[str, Any],
    src_statements: int,
    file_stmts: dict[str, int],
    advisory: list[str],
) -> dict[str, Any] | None:
    if not base_ref:
        return None
    cmp_base = resolve_merge_base(root, base_ref, "HEAD") or base_ref
    base_res = _git_source_statements(root, cmp_base)
    if base_res is None:
        return None
    base_cfg, base_total, base_files = base_res
    return _build_statement_growth(
        base_ref=cmp_base, base_cfg=base_cfg, base_total=base_total, base_files=base_files,
        head_cfg=cfg, head_total=src_statements, head_files=file_stmts, advisory=advisory,
    )


def check_quality_gate(
    repo_dir: str | Path,
    *,
    run_complexipy: bool = False,
    diff_ref: str | None = None,
    base_ref: str | None = None,
    run_format_check: bool = False,
    changed_files: list[str] | None = None,
    max_complexity_cap: int | None = None,
) -> dict[str, Any]:
    """Run SOTA AST statement, anti-golfing, clone, blob, and advisory capability-budget gate."""
    root = Path(repo_dir).resolve()
    cfg = load_budget_config(root) or dict(DEFAULT_BUDGET)
    src_statements, src_lines, test_lines, max_file_stmts, file_stmts, all_windows, violations, advisory = (
        _scan_repo_files(root, cfg)
    )
    violations.extend(find_duplicate_clones(all_windows, cfg["min_clone_statements"]))
    stmt_cap = compute_statement_cap(cfg)
    if cfg["mode"] == "capability_budget" and src_statements > stmt_cap:
        advisory.append(
            f"capability_budget_exceeded: {src_statements} stmts (cap {stmt_cap} "
            f"for {len(cfg['capabilities'])} capabilities)"
        )
    if cfg["max_test_lines"] > 0 and test_lines > cfg["max_test_lines"]:
        violations.append(f"test_cap_exceeded: {test_lines} lines (limit {cfg['max_test_lines']})")

    targets, target_errs = _sanitize_targets(root, changed_files)
    violations.extend(target_errs)
    if run_complexipy:
        cpx_limit = min(cfg["max_cognitive_complexity"], max_complexity_cap) if max_complexity_cap is not None else cfg["max_cognitive_complexity"]
        violations.extend(
            run_complexipy_check(
                root,
                max_complexity=cpx_limit,
                diff_ref=diff_ref,
                targets=targets or None,
            )
        )
    if run_format_check or cfg["enforce_format"]:
        violations.extend(run_ruff_format_check(root, targets=targets or None))

    growth = _compute_optional_growth(root, base_ref, cfg, src_statements, file_stmts, advisory)

    cap_out = stmt_cap if cfg["mode"] == "capability_budget" else None
    return {
        "ok": not violations,
        "mode": cfg["mode"],
        "src_statements": src_statements,
        "statement_cap": cap_out,
        "capabilities_count": len(cfg["capabilities"]),
        "max_file_statements_seen": max_file_stmts,
        "src_lines": src_lines,
        "test_lines": test_lines,
        "limits": {
            "max_file_statements": cfg["max_file_statements"],
            "max_func_statements": cfg["max_func_statements"],
            "max_cognitive_complexity": cfg["max_cognitive_complexity"],
            "max_test_file_lines": cfg["max_test_file_lines"],
            "max_test_lines": cfg["max_test_lines"],
            "max_inline_blob_lines": cfg["max_inline_blob_lines"],
            "min_clone_statements": cfg["min_clone_statements"],
            "statement_cap": cap_out,
        },
        "violations": violations,
        "advisory_warnings": advisory,
        "statement_growth": growth,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-quality-gate")
    for flag, kw in (
        ("--repo", {"default": "."}),
        ("--with-complexipy", {"action": "store_true"}),
        ("--diff", {"dest": "diff_ref", "default": None}),
        ("--base", {"dest": "base_ref", "default": None}),
        ("--with-format", {"action": "store_true"}),
    ):
        parser.add_argument(flag, **kw)  # type: ignore[arg-type]
    args = parser.parse_args(argv)
    report = check_quality_gate(
        args.repo,
        run_complexipy=args.with_complexipy,
        diff_ref=args.diff_ref,
        base_ref=args.base_ref,
        run_format_check=args.with_format,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
