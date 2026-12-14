"""Pure AST code-shape analysis: statements, one-liners, string blobs, and structural clones."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import tomllib
import urllib.request
from pathlib import Path
from typing import Any

HUMAN_GATE_APPROVERS = frozenset({"markcromwell"})
GATE_CONFIG_EXACT = frozenset({
    "sov_budget.toml", "sov-program.toml", "complexipy-snapshot.json", "complexipy.toml",
    ".complexipy.toml", "ruff.toml", ".ruff.toml", "pyrightconfig.json", ".flake8",
    "tach.toml", "codeowners", ".github/codeowners", "docs/codeowners",
    "scripts/quality_gate.py",
})
GATE_CONFIG_PREFIXES = (".github/workflows/", ".github/codeowners", ".sovworks/", ".sov-qa/", "rules/", "skills/")
PYPROJECT_GATE_KEYS = ("ruff", "pyright", "complexipy", "pytest", "sov", "tach", "mypy")


def count_nbnc_lines(text: str) -> int:
    """Count non-blank, non-comment source lines."""
    return sum(1 for line in text.splitlines() if (s := line.strip()) and not s.startswith("#"))


def _docstring_node_ids(tree: ast.AST) -> set[int]:
    return {
        id(val)
        for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(val := node.body[0].value, ast.Constant)
        and isinstance(val.value, str)
    }


def _owned_stmt_count(func: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Count AST statements owned by a function without double-counting nested def/class bodies."""
    total, stack = 0, list[ast.AST](func.body)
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
    tokens, stack = list[str](), list[ast.AST]([stmt])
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
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or len(node.body) < window_size:
            continue
        shapes = [_normalize_stmt_shape(s) for s in node.body]
        for idx in range(len(shapes) - window_size + 1):
            digest = hashlib.sha256("\n".join(shapes[idx : idx + window_size]).encode("utf-8")).hexdigest()[:16]
            out.append((digest, f"{rel}:{node.name}", idx, int(getattr(node.body[idx], "lineno", node.lineno))))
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

    nbnc, doc_ids = count_nbnc_lines(text), _docstring_node_ids(tree)
    line_counts, func_stmts, blobs, stmt_total = {}, [], [], 0

    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            stmt_total += 1
            if ln := getattr(node, "lineno", 0):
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

    return {
        "rel": rel, "nbnc_lines": nbnc, "statements": stmt_total, "func_stmts": func_stmts,
        "multi_stmt_lines": sorted(ln for ln, count in line_counts.items() if count > 1),
        "inline_blobs": blobs, "clone_windows": _extract_clone_windows(tree, rel, clone_window),
    }


def find_duplicate_clones(windows: list[tuple[str, str, int, int]], window_size: int) -> list[str]:
    """Detect non-overlapping duplicate normalized AST statement windows across functions/files."""
    seen, reported, violations = {}, set(), []
    for digest, label, idx, line in windows:
        if (prev := seen.get(digest)) is None:
            seen[digest] = (label, idx, line)
            continue
        prev_label, prev_idx, prev_line = prev
        pair = (min(prev_label, label), max(prev_label, label))
        if (prev_label == label and abs(prev_idx - idx) < window_size) or pair in reported:
            continue
        reported.add(pair)
        violations.append(f"ast_clone_detected: {prev_label}:{prev_line} duplicates {label}:{line}")
    return violations


def _gate_tamper_label(raw: str) -> str | None:
    if not raw:
        return None
    low = raw.replace("\\", "/").lstrip("/").lower()
    if low in GATE_CONFIG_EXACT or any(low.startswith(p) for p in GATE_CONFIG_PREFIXES):
        return raw
    return "pyproject.toml:gate_config" if low == "pyproject.toml" else None


def find_gate_tamper_paths(items: list[dict[str, Any]] | list[str]) -> list[str]:
    """Return sorted gate/budget/quality/CI config paths touched by a PR diff or file list."""
    return sorted({
        lbl
        for it in items
        for n in ((it,) if isinstance(it, str) else (str(it.get("filename") or ""), str(it.get("previous_filename") or "")))
        if (lbl := _gate_tamper_label(n))
    })


def is_workflow_only_gate_edit(tampered: list[str]) -> bool:
    """Return True iff every protected path is strictly under .github/workflows/."""
    return bool(tampered) and all(p.replace("\\", "/").lstrip("/").lower().startswith(".github/workflows/") for p in tampered)


def _login(obj: Any) -> str:
    return str((obj or {}).get("login") or "").strip().lower() if isinstance(obj, dict) else ""


def _same_pr_repo(pr: dict[str, Any]) -> bool:
    h_repo, b_repo = (
        str(((pr.get(side) or {}).get("repo") or {}).get("full_name") or "").strip().lower()
        for side in ("head", "base")
    )
    return not (h_repo and b_repo) or h_repo == b_repo


def _head_matches_pr_sha(root: Path, head_ref: str, sha: str, base_sha: str) -> bool:
    proc = subprocess.run(["git", "rev-list", "--parents", "-n", "1", head_ref], cwd=str(root), capture_output=True, text=True, check=False, timeout=20)
    toks = proc.stdout.strip().lower().split() if proc.returncode == 0 else []
    return bool(toks) and (toks[0] == sha or (len(toks) == 3 and toks[2] == sha and (not base_sha or toks[1] == base_sha)))


def owner_workflow_push_approver(
    pr: dict[str, Any], head_sha: str, activities: list[Any], tampered: list[str],
) -> str:
    """Return owner login iff PR is workflow-only and latest GitHub branch activity proves owner pushed head_sha."""
    head_ref, sha = str((pr.get("head") or {}).get("ref") or "").strip(), head_sha.strip().lower()
    if not (is_workflow_only_gate_edit(tampered) and len(sha) == 40 and head_ref and _same_pr_repo(pr) and _login(pr.get("user")) in HUMAN_GATE_APPROVERS):
        return ""
    ref_matches = [a for a in activities if isinstance(a, dict) and str(a.get("ref") or "") == f"refs/heads/{head_ref}"]
    if not ref_matches or ref_matches[0].get("activity_type") not in ("push", "branch_creation", "force_push") or str(ref_matches[0].get("after") or "").lower() != sha:
        return ""
    head_actors = [_login(a.get("actor")) for a in ref_matches if str(a.get("after") or "").lower() == sha]
    return head_actors[0] if head_actors and all(a in HUMAN_GATE_APPROVERS for a in head_actors) else ""


def github_pr_owner_workflow_actor(root: Path, head_ref: str = "HEAD") -> str:
    """Return owner login in GitHub Actions pull_request iff authenticated sender/actor/author pushed checked-out head."""
    actor, ev_path = os.environ.get("GITHUB_ACTOR", "").strip().lower(), os.environ.get("GITHUB_EVENT_PATH", "").strip()
    if os.environ.get("GITHUB_EVENT_NAME", "").strip() != "pull_request" or actor not in HUMAN_GATE_APPROVERS or not (ev_path and Path(ev_path).is_file()):
        return ""
    try:
        ev = json.loads(Path(ev_path).read_text(encoding="utf-8"))
        pr, action, sender = ev.get("pull_request") or {}, str(ev.get("action") or "").strip().lower(), _login(ev.get("sender"))
        sha, base_sha = str((pr.get("head") or {}).get("sha") or "").strip().lower(), str((pr.get("base") or {}).get("sha") or "").strip().lower()
        ok_meta = action in ("opened", "synchronize") and sender in HUMAN_GATE_APPROVERS and _login(pr.get("user")) in HUMAN_GATE_APPROVERS
        return sender if (ok_meta and len(sha) == 40 and _same_pr_repo(pr) and _head_matches_pr_sha(root, head_ref, sha, base_sha)) else ""
    except Exception:  # noqa: BLE001
        return ""


def _load_git_pyproject_gates(root: Path, ref: str) -> dict[str, Any]:
    proc = subprocess.run(["git", "show", f"{ref}:pyproject.toml"], cwd=str(root), capture_output=True, text=True, check=False, timeout=20)
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}
    try:
        tools = tomllib.loads(proc.stdout).get("tool") or {}
    except tomllib.TOMLDecodeError:
        return {"__invalid_toml__": proc.stdout}
    return {k: tools.get(k) for k in PYPROJECT_GATE_KEYS if k in tools}


def latest_human_gate_approver(reviews: list[Any], sha: str) -> str:
    """Return human approver login iff their latest non-comment review on exact head sha is APPROVED."""
    latest = {
        login: state
        for rev in reviews
        if isinstance(rev, dict)
        and rev.get("commit_id") == sha
        and (login := str((rev.get("user") or {}).get("login") or "").strip().lower()) in HUMAN_GATE_APPROVERS
        and (state := str(rev.get("state") or "").upper()) in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED")
    }
    return next((u for u, st in latest.items() if st == "APPROVED"), "")


def github_pr_human_approver() -> str:
    """Return approved human login when running in GitHub Actions PR with an exact-SHA approval."""
    tok, repo, ev_path = (os.environ.get(k, "").strip() for k in ("GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_EVENT_PATH"))
    if not (tok and repo and ev_path and Path(ev_path).is_file()):
        return ""
    try:
        pr = json.loads(Path(ev_path).read_text(encoding="utf-8")).get("pull_request") or {}
        num, sha, api = int(pr.get("number") or 0), str((pr.get("head") or {}).get("sha") or ""), os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
        all_reviews: list[Any] = []
        for page in range(1, 11 if (num and len(sha) == 40) else 1):
            req = urllib.request.Request(f"{api}/repos/{repo}/pulls/{num}/reviews?per_page=100&page={page}", headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                batch = json.loads(resp.read())
            if not isinstance(batch, list):
                break
            all_reviews.extend(batch)
            if len(batch) < 100:
                break
        return latest_human_gate_approver(all_reviews, sha)
    except Exception:  # noqa: BLE001
        return ""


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
    if tampered and approver not in HUMAN_GATE_APPROVERS and is_workflow_only_gate_edit(tampered):
        approver = github_pr_owner_workflow_actor(root, head_ref)
    if tampered and approver not in HUMAN_GATE_APPROVERS:
        return {"ok": False, "reason": "gate_config_self_edit_requires_human_approval", "tampered_files": sorted(set(tampered))}
    return {"ok": True, "reason": "human_approved_gate_edit" if tampered else "clean", "approved_by": approver or None, "tampered_files": sorted(set(tampered))}
