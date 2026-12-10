"""Pure AST code-shape analysis: statements, one-liners, string blobs, and structural clones."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any


def count_nbnc_lines(text: str) -> int:
    """Count non-blank, non-comment source lines."""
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


def _extract_clone_windows(
    tree: ast.AST, rel: str, window_size: int
) -> list[tuple[str, str, int, int]]:
    """Return (hash, rel_func_label, stmt_idx, lineno) for each normalized statement window."""
    if window_size <= 0:
        return []
    out: list[tuple[str, str, int, int]] = []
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
            out.append((digest, f"{rel}:{node.name}", idx, int(line)))
    return out


def analyze_python_file(
    path: Path, rel: str, *, max_blob_lines: int = 35, clone_window: int = 12
) -> dict[str, Any]:
    """Analyze one Python file for statements, function sizes, one-liners, blobs, and clones."""
    try:
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=rel)
    except (SyntaxError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        return {"rel": rel, "parse_error": f"{type(exc).__name__}: {exc}"}

    nbnc = count_nbnc_lines(text)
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


def find_duplicate_clones(windows: list[tuple[str, str, int, int]], window_size: int) -> list[str]:
    """Detect non-overlapping duplicate normalized AST statement windows across functions/files."""
    seen: dict[str, tuple[str, int, int]] = {}
    reported: set[tuple[str, str]] = set()
    violations: list[str] = []
    for digest, label, idx, line in windows:
        prev = seen.get(digest)
        if prev is None:
            seen[digest] = (label, idx, line)
            continue
        prev_label, prev_idx, prev_line = prev
        if prev_label == label and abs(prev_idx - idx) < window_size:
            continue
        pair = (min(prev_label, label), max(prev_label, label))
        if pair in reported:
            continue
        reported.add(pair)
        violations.append(f"ast_clone_detected: {prev_label}:{prev_line} duplicates {label}:{line}")
    return violations
