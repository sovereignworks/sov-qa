"""SOTA anti-gaming AST quality, clone, cognitive-complexity, and capability-budget gate."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        ".mypy_cache",
        ".ruff_cache",
        "build",
        "dist",
    }
)

DEFAULT_BUDGET: dict[str, Any] = {
    "schema_version": 1,
    "mode": "capability_budget",
    "base_statements": 600,
    "per_capability_statements": 220,
    "max_file_statements": 260,
    "max_func_statements": 65,
    "max_cognitive_complexity": 15,
    "max_test_file_lines": 500,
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
    caps = tuple(_normalize_capability(c) for c in caps_raw)
    return {
        "schema_version": int(raw.get("schema_version", 1)),
        "mode": mode,
        "base_statements": int(raw.get("base_statements", DEFAULT_BUDGET["base_statements"])),
        "per_capability_statements": int(
            raw.get("per_capability_statements", DEFAULT_BUDGET["per_capability_statements"])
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
        return {
            "id": str(entry["id"]).strip(),
            "story": str(entry.get("story") or "").strip(),
            "extra_statements": int(entry.get("extra_statements", 0)),
        }
    raise ValueError(f"invalid_capability_entry:{entry!r}")


def compute_statement_cap(cfg: dict[str, Any]) -> int:
    """Compute total statement ceiling from base + registered capabilities."""
    base = int(cfg["base_statements"])
    per_cap = int(cfg["per_capability_statements"])
    extra = sum(int(c.get("extra_statements", 0)) for c in cfg["capabilities"])
    return base + len(cfg["capabilities"]) * per_cap + extra


def _count_nbnc_lines(text: str) -> int:
    return sum(1 for line in text.splitlines() if (s := line.strip()) and not s.startswith("#"))


def _docstring_node_ids(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
        ):
            val = node.body[0].value
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                ids.add(id(val))
    return ids


def _owned_stmt_count(func: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Count AST statements owned by a function without double-counting nested def/class bodies."""
    total = 0
    stack: list[ast.AST] = list(func.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            total += 1
            continue
        if isinstance(node, ast.stmt):
            total += 1
        stack.extend(ast.iter_child_nodes(node))
    return total


def _normalize_stmt_shape(stmt: ast.stmt) -> str:
    """Normalize an AST statement to a structural token string (identifier/literal agnostic)."""
    tokens: list[str] = []
    stack: list[ast.AST] = [stmt]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Name):
            tokens.append("NAME")
        elif isinstance(node, ast.Constant):
            tokens.append(f"CONST:{type(node.value).__name__}")
        elif isinstance(node, ast.Attribute):
            tokens.append(f"ATTR:{node.attr}")
            stack.append(node.value)
        else:
            tokens.append(type(node).__name__)
            stack.extend(reversed(list(ast.iter_child_nodes(node))))
    return "|".join(tokens)


def _extract_clone_windows(tree: ast.AST, rel: str, window_size: int) -> list[tuple[str, str, int]]:
    """Return (hash, rel_func_label, lineno) for each sliding window of normalized statements."""
    if window_size <= 0:
        return []
    out: list[tuple[str, str, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if len(node.body) < window_size:
            continue
        shapes = [_normalize_stmt_shape(s) for s in node.body]
        for idx in range(len(shapes) - window_size + 1):
            sig = "\n".join(shapes[idx : idx + window_size])
            digest = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:16]
            line = getattr(node.body[idx], "lineno", node.lineno)
            out.append((digest, f"{rel}:{node.name}", int(line)))
    return out


def analyze_python_file(
    path: Path, rel: str, *, max_blob_lines: int = 35, clone_window: int = 12
) -> dict[str, Any]:
    """Analyze one Python file for statements, function sizes, one-liners, blobs, and clones."""
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=rel)
    nbnc = _count_nbnc_lines(text)
    doc_ids = _docstring_node_ids(tree)
    line_counts: dict[int, int] = {}
    func_stmts: list[tuple[str, int, int]] = []
    blobs: list[tuple[int, int]] = []
    stmt_total = 0

    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            stmt_total += 1
            ln = getattr(node, "lineno", 0)
            if ln:
                line_counts[ln] = line_counts.get(ln, 0) + 1
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_stmts.append((node.name, _owned_stmt_count(node), int(node.lineno)))
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in doc_ids
            and node.value.count("\n") >= max_blob_lines
        ):
            blobs.append((int(getattr(node, "lineno", 0)), node.value.count("\n") + 1))

    multi_lines = sorted(ln for ln, count in line_counts.items() if count > 1)
    clones = _extract_clone_windows(tree, rel, clone_window)
    return {
        "rel": rel,
        "nbnc_lines": nbnc,
        "statements": stmt_total,
        "func_stmts": func_stmts,
        "multi_stmt_lines": multi_lines,
        "inline_blobs": blobs,
        "clone_windows": clones,
    }


def _iter_python_files(root: Path, exclude_paths: tuple[str, ...]) -> list[tuple[Path, str]]:
    found: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in SKIP_DIRS and not d.endswith(".egg-info")
        ]
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            if any(rel == ex or rel.startswith(ex + "/") for ex in exclude_paths):
                continue
            found.append((full, rel))
    return found


def _is_test_rel(rel: str) -> bool:
    return rel.startswith("tests/") or Path(rel).name.startswith("test_")


def _find_duplicate_clones(
    windows: list[tuple[str, str, int]],
) -> list[str]:
    seen: dict[str, tuple[str, int]] = {}
    reported: set[tuple[str, str]] = set()
    violations: list[str] = []
    for digest, label, line in windows:
        prev = seen.get(digest)
        if prev is None:
            seen[digest] = (label, line)
            continue
        prev_label, prev_line = prev
        if prev_label == label and abs(prev_line - line) < 12:
            continue
        pair = (min(prev_label, label), max(prev_label, label))
        if pair in reported:
            continue
        reported.add(pair)
        violations.append(f"ast_clone_detected: {prev_label}:{prev_line} duplicates {label}:{line}")
    return violations


def run_complexipy_check(
    repo_dir: Path,
    *,
    max_complexity: int = 15,
    diff_ref: str | None = None,
    targets: list[str] | None = None,
) -> list[str]:
    """Run Rust complexipy cognitive complexity check if installed."""
    exe = shutil.which("complexipy")
    if not exe:
        return ["complexipy_missing: install complexipy to enforce cognitive complexity"]
    cmd = [
        exe,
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
    cmd.extend(targets if targets else ["."])
    proc = subprocess.run(cmd, cwd=str(repo_dir), capture_output=True, text=True, check=False)
    if proc.returncode == 0:
        return []
    lines = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()]
    return [f"cognitive_complexity_exceeded: {ln}" for ln in lines[:20]]


def run_ruff_format_check(repo_dir: Path, targets: list[str] | None = None) -> list[str]:
    """Run ruff format --check so line-count cannot be gamed by formatting compression."""
    exe = shutil.which("ruff")
    if not exe:
        return ["ruff_missing: install ruff to enforce canonical formatting"]
    cmd = [exe, "format", "--check", *(targets if targets else ["."])]
    proc = subprocess.run(cmd, cwd=str(repo_dir), capture_output=True, text=True, check=False)
    if proc.returncode == 0:
        return []
    lines = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()]
    return [f"format_not_canonical: {ln}" for ln in lines[:10]]


def _check_source_file(info: dict[str, Any], cfg: dict[str, Any], violations: list[str]) -> None:
    rel = info["rel"]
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


def _scan_repo_files(
    root: Path, cfg: dict[str, Any]
) -> tuple[int, int, int, int, list[tuple[str, str, int]], list[str]]:
    violations: list[str] = []
    src_statements, src_lines, test_lines, max_file_stmts = 0, 0, 0, 0
    all_windows: list[tuple[str, str, int]] = []
    for full, rel in _iter_python_files(root, cfg["exclude_paths"]):
        if _is_test_rel(rel):
            t_lines = _count_nbnc_lines(full.read_text(encoding="utf-8"))
            test_lines += t_lines
            if t_lines > cfg["max_test_file_lines"]:
                violations.append(
                    f"test_file_cap_exceeded: {rel} has {t_lines} lines "
                    f"(limit {cfg['max_test_file_lines']})"
                )
            continue
        info = analyze_python_file(
            full,
            rel,
            max_blob_lines=cfg["max_inline_blob_lines"],
            clone_window=cfg["min_clone_statements"],
        )
        src_statements += info["statements"]
        src_lines += info["nbnc_lines"]
        max_file_stmts = max(max_file_stmts, info["statements"])
        _check_source_file(info, cfg, violations)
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
    violations.extend(_find_duplicate_clones(all_windows))
    stmt_cap = compute_statement_cap(cfg)
    if cfg["mode"] == "capability_budget" and src_statements > stmt_cap:
        violations.append(
            f"capability_budget_exceeded: {src_statements} stmts (cap {stmt_cap} "
            f"for {len(cfg['capabilities'])} capabilities)"
        )

    targets = [f for f in (changed_files or []) if f.endswith(".py") and (root / f).is_file()]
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
            "max_inline_blob_lines": cfg["max_inline_blob_lines"],
            "min_clone_statements": cfg["min_clone_statements"],
            "statement_cap": cap_out,
        },
        "violations": violations,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-quality-gate")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--with-complexipy", action="store_true")
    parser.add_argument("--diff", dest="diff_ref", default=None)
    parser.add_argument("--with-format", action="store_true")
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
