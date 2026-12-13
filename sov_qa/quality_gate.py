"""SOTA anti-gaming quality, cognitive-complexity, and capability-budget gate."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

from .ast_metrics import analyze_python_file, find_duplicate_clones

# Skipped anywhere (VCS / Python bytecode / tool caches).
RECURSIVE_SKIP_DIRS = frozenset({".git", "__pycache__", ".mypy_cache", ".ruff_cache"})
# Skipped ONLY at repo root so nested package dirs like pkg/build/ or pkg/dist/ cannot evade gates.
ROOT_SKIP_DIRS = frozenset({".venv", "venv", "node_modules", "build", "dist"})

HUMAN_GATE_APPROVERS = frozenset({"markcromwell"})
GATE_CONFIG_EXACT = frozenset({
    "sov_budget.toml", "sov-program.toml", "complexipy-snapshot.json", "complexipy.toml",
    ".complexipy.toml", "ruff.toml", ".ruff.toml", "pyrightconfig.json", ".flake8",
    "setup.cfg", "tach.toml", "codeowners", "scripts/quality_gate.py",
})
GATE_CONFIG_PREFIXES = (".github/workflows/", ".github/codeowners", ".sovworks/", ".sov-qa/", "rules/", "skills/")
PYPROJECT_GATE_KEYS = ("ruff", "pyright", "complexipy", "pytest", "sov", "tach", "mypy")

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


def load_budget_config(repo_dir: str | Path) -> dict[str, Any] | None:
    """Load sov_budget.toml if present; returns None for legacy line-cap repos."""
    cfg_path = Path(repo_dir) / "sov_budget.toml"
    if not cfg_path.is_file():
        return None
    raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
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
    base = int(cfg["base_statements"])
    per_cap = int(cfg["per_capability_statements"])
    extra = sum(int(c.get("extra_statements", 0)) for c in cfg["capabilities"])
    return base + len(cfg["capabilities"]) * per_cap + extra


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
    found: list[tuple[Path, str]] = []
    symlinks: list[str] = []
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
                continue
            found.append((full, rel))
    return found, symlinks


def _is_test_rel(rel: str) -> bool:
    """Classify tests strictly by root tests/ directory (never source modules named test_*.py)."""
    return rel.startswith("tests/")


def _sanitize_targets(root: Path, changed_files: list[str] | None) -> tuple[list[str], list[str]]:
    """Validate target paths stay inside root and cannot be parsed as CLI flags."""
    if not changed_files:
        return [], []
    safe: list[str] = []
    errors: list[str] = []
    for raw in changed_files:
        if not raw.endswith(".py"):
            continue
        if raw.startswith(("-", "/")) or ".." in Path(raw).parts:
            errors.append(f"unsafe_target_path: {raw}")
            continue
        cand = root / raw
        if cand.is_symlink():
            errors.append(f"symlinked_target_forbidden: {raw}")
            continue
        if not cand.is_file():
            continue
        if not cand.resolve().is_relative_to(root):
            errors.append(f"target_escapes_repo: {raw}")
            continue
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


def _check_source_file(info: dict[str, Any], cfg: dict[str, Any], violations: list[str]) -> None:
    rel = info["rel"]
    if "parse_error" in info:
        violations.append(f"unparsable_source: {rel} ({info['parse_error']})")
        return
    file_cap = cfg["file_statement_overrides"].get(rel, cfg["max_file_statements"])
    if info["statements"] > file_cap:
        violations.append(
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
) -> tuple[int, int, int, int, list[tuple[str, str, int, int]], list[str]]:
    found, violations = _iter_python_files(root, cfg["exclude_paths"])
    src_statements, src_lines, test_lines, max_file_stmts = 0, 0, 0, 0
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
        _check_source_file(info, cfg, violations)
        if "parse_error" in info:
            continue
        src_statements += info["statements"]
        src_lines += info["nbnc_lines"]
        max_file_stmts = max(max_file_stmts, info["statements"])
        all_windows.extend(info["clone_windows"])
    return src_statements, src_lines, test_lines, max_file_stmts, all_windows, violations


def check_quality_gate(
    repo_dir: str | Path,
    *,
    run_complexipy: bool = False,
    diff_ref: str | None = None,
    run_format_check: bool = False,
    changed_files: list[str] | None = None,
) -> dict[str, Any]:
    """Run SOTA AST statement, anti-golfing, clone, blob, and capability-budget gate."""
    root = Path(repo_dir).resolve()
    cfg = load_budget_config(root) or dict(DEFAULT_BUDGET)
    src_statements, src_lines, test_lines, max_file_stmts, all_windows, violations = (
        _scan_repo_files(root, cfg)
    )
    violations.extend(find_duplicate_clones(all_windows, cfg["min_clone_statements"]))
    stmt_cap = compute_statement_cap(cfg)
    if cfg["mode"] == "capability_budget" and src_statements > stmt_cap:
        violations.append(
            f"capability_budget_exceeded: {src_statements} stmts (cap {stmt_cap} "
            f"for {len(cfg['capabilities'])} capabilities)"
        )
    if cfg["max_test_lines"] > 0 and test_lines > cfg["max_test_lines"]:
        violations.append(f"test_cap_exceeded: {test_lines} lines (limit {cfg['max_test_lines']})")

    targets, target_errs = _sanitize_targets(root, changed_files)
    violations.extend(target_errs)
    if run_complexipy:
        violations.extend(
            run_complexipy_check(
                root,
                max_complexity=cfg["max_cognitive_complexity"],
                diff_ref=diff_ref,
                targets=targets or None,
            )
        )
    if run_format_check or cfg["enforce_format"]:
        violations.extend(run_ruff_format_check(root, targets=targets or None))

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
    }


def _gate_tamper_label(raw: str, patch: str) -> str | None:
    if not raw:
        return None
    low = raw.replace("\\", "/").lstrip("/").lower()
    if low in GATE_CONFIG_EXACT or any(low.startswith(p) for p in GATE_CONFIG_PREFIXES):
        return raw
    if low == "pyproject.toml" and (not patch or any(f"tool.{k}" in patch.lower() or f"[{k}]" in patch.lower() for k in PYPROJECT_GATE_KEYS)):
        return "pyproject.toml:gate_config"
    return None


def find_gate_tamper_paths(items: list[dict[str, Any]] | list[str]) -> list[str]:
    """Return sorted gate/budget/quality/CI config paths touched by a PR diff or file list."""
    found: set[str] = set()
    for it in items:
        names = (it,) if isinstance(it, str) else (str(it.get("filename") or ""), str(it.get("previous_filename") or ""))
        patch = "" if isinstance(it, str) else str(it.get("patch") or "")
        found.update(lbl for n in names if (lbl := _gate_tamper_label(n, patch)))
    return sorted(found)


def _load_git_pyproject_gates(root: Path, ref: str) -> dict[str, Any]:
    proc = subprocess.run(["git", "show", f"{ref}:pyproject.toml"], cwd=str(root), capture_output=True, text=True, check=False, timeout=20)
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}
    tools = tomllib.loads(proc.stdout).get("tool") or {}
    return {k: tools.get(k) for k in PYPROJECT_GATE_KEYS if k in tools}


def check_gate_tamper(
    repo_dir: str | Path, base_ref: str, head_ref: str = "HEAD", *, human_approved_by: str = "",
) -> dict[str, Any]:
    """Fail closed if git diff base_ref...head_ref modifies gate/budget/quality/CI config without human approval."""
    root = Path(repo_dir).resolve()
    proc = subprocess.run(["git", "diff", "--name-status", f"{base_ref}...{head_ref}"], cwd=str(root), capture_output=True, text=True, check=False, timeout=30)
    if proc.returncode != 0:
        return {"ok": False, "reason": "gate_guard_git_diff_failed", "tampered_files": []}
    paths = [p for ln in proc.stdout.splitlines() if ln.strip() for p in ln.split("\t")[1:]]
    tampered = [p for p in find_gate_tamper_paths(paths) if p != "pyproject.toml:gate_config"]
    if any(p.replace("\\", "/").lstrip("/").lower() == "pyproject.toml" for p in paths) and (
        _load_git_pyproject_gates(root, base_ref) != _load_git_pyproject_gates(root, head_ref)
    ):
        tampered.append("pyproject.toml:gate_config")
    approver = human_approved_by.strip().lower()
    if tampered and approver not in HUMAN_GATE_APPROVERS:
        return {"ok": False, "reason": "gate_config_self_edit_requires_human_approval", "tampered_files": sorted(set(tampered))}
    return {"ok": True, "reason": "human_approved_gate_edit" if tampered else "clean", "approved_by": approver or None, "tampered_files": sorted(set(tampered))}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-quality-gate")
    for flag, kw in (("--repo", {"default": "."}), ("--with-complexipy", {"action": "store_true"}), ("--diff", {"dest": "diff_ref", "default": None}), ("--with-format", {"action": "store_true"})):
        parser.add_argument(flag, **kw)  # type: ignore[arg-type]
    args = parser.parse_args(argv)
    report = check_quality_gate(
        args.repo,
        run_complexipy=args.with_complexipy,
        diff_ref=args.diff_ref,
        run_format_check=args.with_format,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
