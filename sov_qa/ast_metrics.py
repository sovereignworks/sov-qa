"""Pure AST code-shape analysis: statements, one-liners, string blobs, and structural clones."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import tomllib
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

HUMAN_GATE_APPROVERS = frozenset({"markcromwell"})
GATE_CONFIG_EXACT = frozenset({
    "sov_budget.toml", "sov-program.toml", "complexipy-snapshot.json", "complexipy.toml",
    ".complexipy.toml", "ruff.toml", ".ruff.toml", "pyrightconfig.json", ".flake8",
    "tach.toml", "codeowners", ".github/codeowners", "docs/codeowners", "agents.md",
    "scripts/quality_gate.py",
    "uv.lock", "poetry.lock", "requirements.txt", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
})
GATE_CONFIG_PREFIXES = (
    ".github/", ".sovworks/", ".sov-qa/", "sov_qa/",
    "rules/", "skills/", "governance_pack/", "review_pack/",
)
PYPROJECT_GATE_KEYS = ("ruff", "pyright", "complexipy", "pytest", "sov", "tach", "mypy")
ADVISORY_BUDGET_KEYS = frozenset({
    "base_statements", "per_capability_statements", "max_file_statements",
    "file_statement_overrides", "capabilities",
})
PROTECTED_BUDGET_KEYS = frozenset({
    "schema_version", "mode", "max_func_statements", "func_statement_overrides",
    "max_cognitive_complexity", "max_test_file_lines", "max_test_lines",
    "max_inline_blob_lines", "min_clone_statements", "forbid_multi_stmt_lines",
    "enforce_format", "exclude_paths",
})
_KNOWN_BUDGET_KEYS = ADVISORY_BUDGET_KEYS | PROTECTED_BUDGET_KEYS
_CAPABILITY_KEYS = frozenset({"id", "story", "note", "extra_statements"})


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
    return bool(h_repo and b_repo and h_repo == b_repo)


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
    actor = _login(ref_matches[0].get("actor"))
    return actor if actor in HUMAN_GATE_APPROVERS else ""


def _fetch_repo_activities(api: str, repo: str, ref: str, tok: str) -> list[Any]:
    q = urllib.parse.urlencode({"ref": ref.strip(), "per_page": 30})
    req = urllib.request.Request(
        f"{api}/repos/{repo}/activity?{q}",
        headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read())
    return data if isinstance(data, list) else []


def _load_owner_workflow_event(
    ev_path: str, repo: str, root: Path, head_ref: str,
) -> tuple[dict[str, Any], str, str] | None:
    ev = json.loads(Path(ev_path).read_text(encoding="utf-8"))
    pr = ev.get("pull_request") or {}
    action = str(ev.get("action") or "").strip().lower()
    if action not in ("opened", "synchronize") or _login(ev.get("sender")) not in HUMAN_GATE_APPROVERS:
        return None
    pr_head, base = pr.get("head") or {}, pr.get("base") or {}
    pr_head_ref, sha = str(pr_head.get("ref") or "").strip(), str(pr_head.get("sha") or "").strip().lower()
    base_sha = str(base.get("sha") or "").strip().lower()
    base_repo = str((base.get("repo") or {}).get("full_name") or "").strip().lower()
    if not (pr_head_ref and len(sha) == 40 and base_repo == repo.lower() and _head_matches_pr_sha(root, head_ref, sha, base_sha)):
        return None
    return pr, pr_head_ref, sha


def github_pr_owner_workflow_actor(
    root: Path, head_ref: str = "HEAD", tampered: list[str] | None = None,
) -> str:
    """Return owner login in GitHub Actions pull_request iff branch activity proves owner pushed checked-out head."""
    actor = os.environ.get("GITHUB_ACTOR", "").strip().lower()
    tok, repo, ev_path = (os.environ.get(k, "").strip() for k in ("GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_EVENT_PATH"))
    tampered_paths = list(tampered) if tampered is not None else [".github/workflows/ci.yml"]
    if (
        os.environ.get("GITHUB_EVENT_NAME", "").strip() != "pull_request"
        or actor not in HUMAN_GATE_APPROVERS
        or not (tok and repo and ev_path and Path(ev_path).is_file() and is_workflow_only_gate_edit(tampered_paths))
    ):
        return ""
    try:
        loaded = _load_owner_workflow_event(ev_path, repo, root, head_ref)
        if loaded is None:
            return ""
        pr, pr_head_ref, sha = loaded
        api = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
        return owner_workflow_push_approver(pr, sha, _fetch_repo_activities(api, repo, pr_head_ref, tok), tampered_paths)
    except Exception:  # noqa: BLE001
        return ""


def _parse_pyproject_gates(text: str | None) -> dict[str, Any] | None:
    if text is None or not text.strip():
        return {}
    try:
        tools = tomllib.loads(text).get("tool") or {}
    except tomllib.TOMLDecodeError:
        return None
    if not isinstance(tools, dict):
        return None
    return {k: tools.get(k) for k in PYPROJECT_GATE_KEYS if k in tools}


def pyproject_gate_sections_equal(text_a: str | None, text_b: str | None) -> bool:
    """Return True iff both pyproject.toml texts are present, parse cleanly, and have identical gate tool sections."""
    if text_a is None or text_b is None:
        return False
    ga, gb = _parse_pyproject_gates(text_a), _parse_pyproject_gates(text_b)
    return ga is not None and gb is not None and ga == gb


def _load_git_pyproject_gates(root: Path, ref: str) -> dict[str, Any]:
    proc = subprocess.run(["git", "show", f"{ref}:pyproject.toml"], cwd=str(root), capture_output=True, text=True, check=False, timeout=20)
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}
    parsed = _parse_pyproject_gates(proc.stdout)
    return {"__invalid_toml__": proc.stdout} if parsed is None else parsed


def _is_hex_sha(val: Any) -> bool:
    s = str(val or "").strip().lower()
    return len(s) == 40 and all(c in "0123456789abcdef" for c in s)


def latest_unrevoked_human_approval(reviews: list[Any]) -> tuple[str, str]:
    """Return (login, approved_sha) iff a human gate approver's latest PR-wide review is APPROVED."""
    latest: dict[str, tuple[str, str]] = {}
    for rev in reviews:
        if not isinstance(rev, dict):
            continue
        login = _login(rev.get("user"))
        state = str(rev.get("state") or "").upper()
        if login in HUMAN_GATE_APPROVERS and state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[login] = (state, str(rev.get("commit_id") or "").strip().lower())
    for login, (state, commit_id) in latest.items():
        if state == "APPROVED" and _is_hex_sha(commit_id):
            return login, commit_id
    return "", ""


def latest_human_gate_approver(reviews: list[Any], sha: str) -> str:
    """Return human approver login iff their latest unrevoked review is APPROVED on exact head sha."""
    target = sha.strip().lower()
    login, approved_sha = latest_unrevoked_human_approval(reviews)
    return login if (login and approved_sha == target) else ""


def _resolve_git_commit(root: Path, ref: str) -> str:
    try:
        proc = subprocess.run(["git", "rev-parse", "--verify", f"{ref}^{{commit}}"], cwd=str(root), capture_output=True, text=True, check=False, timeout=20)
    except (subprocess.TimeoutExpired, OSError):
        return ""
    sha = proc.stdout.strip().lower()
    return sha if (proc.returncode == 0 and _is_hex_sha(sha)) else ""


def _protected_paths_with_github(paths: list[str]) -> list[str]:
    found = set(find_gate_tamper_paths(paths))
    for raw in paths:
        norm = raw.replace("\\", "/").lstrip("/")
        if norm.lower().startswith(".github/"):
            found.add(norm)
    return sorted(found)


def _git_diff_name_status_z(root: Path, *diff_args: str) -> list[tuple[str, list[str]]] | None:
    """Run NUL-delimited unquoted git diff --name-status (handles non-ASCII, spaces, renames)."""
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", "diff", "-z", "--name-status", *diff_args],
            cwd=str(root), capture_output=True, text=True, check=False, timeout=30,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode != 0:
        return None
    tokens = proc.stdout.split("\x00")
    if tokens and tokens[-1] == "":
        tokens.pop()
    rows: list[tuple[str, list[str]]] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        need = 2 if status[:1] in ("R", "C") else 1
        if idx + need >= len(tokens):
            return None
        rows.append((status, tokens[idx + 1 : idx + 1 + need]))
        idx += 1 + need
    return rows


def _git_protected_delta_paths(root: Path, ref_a: str, ref_b: str) -> list[str] | None:
    """Return protected paths changed between ref_a and ref_b (two-dot exact tree diff), or None on error."""
    rows = _git_diff_name_status_z(root, ref_a, ref_b)
    if rows is None:
        return None
    paths = [p for _, ps in rows for p in ps]
    tampered = [p for p in _protected_paths_with_github(paths) if p != "pyproject.toml:gate_config"]
    if any(p.replace("\\", "/").lstrip("/").lower() == "pyproject.toml" for p in paths) and _load_git_pyproject_gates(root, ref_a) != _load_git_pyproject_gates(root, ref_b):
        tampered.append("pyproject.toml:gate_config")
    if "sov_budget.toml" in tampered:
        b_rows = [(st, ps) for st, ps in rows if any(p.replace("\\", "/").lstrip("/").lower() == "sov_budget.toml" for p in ps)]
        if (
            len(b_rows) == 1
            and b_rows[0][0] == "M"
            and b_rows[0][1] == ["sov_budget.toml"]
            and is_advisory_budget_only_toml_diff(read_git_regular_file(root, ref_a, "sov_budget.toml"), read_git_regular_file(root, ref_b, "sov_budget.toml"))
        ):
            tampered = [p for p in tampered if p != "sov_budget.toml"]
    return sorted(set(tampered))


def git_unchanged_protected_approval(
    root: Path, base_sha: str, head_sha: str, reviews: list[Any], *, base_ref: str = "",
) -> str:
    """Return unrevoked human approver iff approved exact head or an ancestor on same unmoved base with unchanged protected content."""
    login, approved_sha = latest_unrevoked_human_approval(reviews)
    head = head_sha.strip().lower()
    if not login:
        return ""
    if approved_sha == head:
        return login
    base = base_sha.strip().lower()
    if not (_is_hex_sha(base) and _is_hex_sha(head)):
        return ""
    if base_ref and _resolve_git_commit(root, base_ref) != base:
        return ""
    if not _resolve_git_commit(root, approved_sha):
        return ""
    if resolve_merge_base(root, base, approved_sha, strict=True) != base:
        return ""
    if resolve_merge_base(root, base, head, strict=True) != base:
        return ""
    if resolve_merge_base(root, approved_sha, head, strict=True) != approved_sha:
        return ""
    delta = _git_protected_delta_paths(root, approved_sha, head)
    return login if delta == [] else ""


def _fetch_pr_reviews(api: str, repo: str, num: int, tok: str) -> list[Any]:
    all_reviews: list[Any] = []
    for page in range(1, 11):
        req = urllib.request.Request(
            f"{api}/repos/{repo}/pulls/{num}/reviews?per_page=100&page={page}",
            headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            batch = json.loads(resp.read())
        if not isinstance(batch, list):
            break
        all_reviews.extend(batch)
        if len(batch) < 100:
            break
    return all_reviews


def _load_verified_pr_ref(ev_path: str, root: Path | None, head_ref: str) -> tuple[int, str, str, bool] | None:
    pr = json.loads(Path(ev_path).read_text(encoding="utf-8")).get("pull_request") or {}
    num = int(pr.get("number") or 0)
    head = pr.get("head") or {}
    sha = str(head.get("sha") or "").strip().lower()
    base_sha = str((pr.get("base") or {}).get("sha") or "").strip().lower()
    if not (num and _is_hex_sha(sha)):
        return None
    if root is not None and not _head_matches_pr_sha(root, head_ref, sha, base_sha):
        return None
    if head.get("repo") is not None and not _same_pr_repo(pr):
        return None
    return num, sha, base_sha, _same_pr_repo(pr)


def github_pr_human_approver(root: Path | None = None, head_ref: str = "HEAD", *, base_ref: str = "") -> str:
    """Return unrevoked human approver for exact head SHA or unchanged protected content on same PR and base."""
    tok, repo, ev_path = (os.environ.get(k, "").strip() for k in ("GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_EVENT_PATH"))
    if not (tok and repo and ev_path and Path(ev_path).is_file()):
        return ""
    try:
        pr_ref = _load_verified_pr_ref(ev_path, root, head_ref)
        if pr_ref is None:
            return ""
        num, sha, base_sha, same_repo = pr_ref
        api = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
        reviews = _fetch_pr_reviews(api, repo, num, tok)
        if (exact := latest_human_gate_approver(reviews, sha)):
            return exact
        if root is None or not (same_repo and _is_hex_sha(base_sha)):
            return ""
        eff_base = base_ref.strip()
        if not eff_base and (bref := os.environ.get("GITHUB_BASE_REF", "").strip()) and _resolve_git_commit(root, f"origin/{bref}"):
            eff_base = f"origin/{bref}"
        return git_unchanged_protected_approval(root, base_sha, sha, reviews, base_ref=eff_base)
    except Exception:  # noqa: BLE001
        return ""


def _is_strict_int(val: Any) -> bool:
    return type(val) is int


def _strict_equal(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_strict_equal(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(_strict_equal(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def _valid_override_path(key: Any) -> bool:
    if not isinstance(key, str) or not key.strip() or "\x00" in key or "\\" in key or key.startswith("/"):
        return False
    return ".." not in Path(key).parts


def _valid_capability_entry(entry: Any) -> str | None:
    if isinstance(entry, str):
        return entry.strip().lower() if entry.strip() else None
    if not isinstance(entry, dict) or not (set(entry) <= _CAPABILITY_KEYS):
        return None
    cid = entry.get("id")
    if not isinstance(cid, str) or not cid.strip():
        return None
    if any(k in entry and not isinstance(entry[k], str) for k in ("story", "note")):
        return None
    if "extra_statements" in entry and not (_is_strict_int(entry["extra_statements"]) and entry["extra_statements"] >= 0):
        return None
    return cid.strip().lower()


def _valid_capability_list(caps: Any) -> bool:
    if not isinstance(caps, list):
        return False
    seen: set[str] = set()
    for entry in caps:
        cid = _valid_capability_entry(entry)
        if not cid or cid in seen:
            return False
        seen.add(cid)
    return True


def _valid_file_overrides(ov: Any) -> bool:
    return isinstance(ov, dict) and all(_valid_override_path(k) and _is_strict_int(v) and v >= 1 for k, v in ov.items())


def validate_advisory_budget_fields(data: Any) -> bool:
    """Strictly validate known schema keys and nested types for advisory budget-only fields."""
    if not isinstance(data, dict) or not (set(data) <= _KNOWN_BUDGET_KEYS):
        return False
    for key in ("base_statements", "per_capability_statements"):
        if key in data and not (_is_strict_int(data[key]) and data[key] >= 0):
            return False
    if "max_file_statements" in data and not (_is_strict_int(data["max_file_statements"]) and data["max_file_statements"] >= 1):
        return False
    if "file_statement_overrides" in data and not _valid_file_overrides(data["file_statement_overrides"]):
        return False
    return "capabilities" not in data or _valid_capability_list(data["capabilities"])


def is_advisory_budget_only_toml_diff(base_text: str | None, head_text: str | None) -> bool:
    """Return True iff base & head parse cleanly and ONLY validated 5-key advisory budget fields changed."""
    if base_text is None or head_text is None:
        return False
    try:
        base_data, head_data = tomllib.loads(base_text), tomllib.loads(head_text)
    except tomllib.TOMLDecodeError:
        return False
    if not (isinstance(base_data, dict) and validate_advisory_budget_fields(head_data)):
        return False
    non_advisory = (set(base_data) | set(head_data)) - ADVISORY_BUDGET_KEYS
    return all(k in base_data and k in head_data and _strict_equal(base_data[k], head_data[k]) for k in non_advisory)


def read_git_regular_file(root: Path, ref: str, rel_path: str) -> str | None:
    """Read UTF-8 content of rel_path at git ref iff it exists as a regular non-symlink blob."""
    try:
        ls = subprocess.run(["git", "ls-tree", "-z", ref, "--", rel_path], cwd=str(root), capture_output=True, text=True, check=False, timeout=20)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if ls.returncode != 0 or not ls.stdout:
        return None
    header = ls.stdout.split("\x00", 1)[0]
    mode = header.split(" ", 1)[0] if " " in header else ""
    if mode not in ("100644", "100755"):
        return None
    try:
        show = subprocess.run(["git", "show", f"{ref}:{rel_path}"], cwd=str(root), capture_output=True, text=True, check=False, timeout=20)
    except (subprocess.TimeoutExpired, OSError):
        return None
    return show.stdout if show.returncode == 0 else None


def resolve_merge_base(root: Path, base_ref: str, head_ref: str, *, strict: bool = False) -> str | None:
    """Resolve git merge-base between base_ref and head_ref (None on failure if strict=True, else base_ref)."""
    fallback: str | None = None if strict else base_ref
    try:
        proc = subprocess.run(["git", "merge-base", base_ref, head_ref], cwd=str(root), capture_output=True, text=True, check=False, timeout=20)
    except (subprocess.TimeoutExpired, OSError):
        return fallback
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else fallback


def _is_git_advisory_budget_only_change(root: Path, base_ref: str, head_ref: str, diff_rows: list[tuple[str, list[str]]]) -> bool:
    budget_rows = [(st, ps) for st, ps in diff_rows if any(p.replace("\\", "/").lstrip("/").lower() == "sov_budget.toml" for p in ps)]
    if len(budget_rows) != 1 or budget_rows[0][0] != "M" or budget_rows[0][1] != ["sov_budget.toml"]:
        return False
    cmp_base = resolve_merge_base(root, base_ref, head_ref, strict=True)
    if cmp_base is None:
        return False
    base_txt = read_git_regular_file(root, cmp_base, "sov_budget.toml")
    head_txt = read_git_regular_file(root, head_ref, "sov_budget.toml")
    return is_advisory_budget_only_toml_diff(base_txt, head_txt)


def _pyproject_gate_changed(root: Path, base_ref: str, head_ref: str) -> bool:
    cmp_base = resolve_merge_base(root, base_ref, head_ref, strict=True)
    if cmp_base is None:
        return True
    return _load_git_pyproject_gates(root, cmp_base) != _load_git_pyproject_gates(root, head_ref)


def _format_v3_gate_result(verdict: dict[str, Any], tampered: list[str], advisory_budget_edit: bool) -> dict[str, Any]:
    ok_v3 = bool(verdict.get("ok"))
    return {
        "ok": ok_v3,
        "reason": str(verdict.get("reason") or ("policy_v3_approved" if ok_v3 else "policy_v3_denied")),
        "approved_by": verdict.get("approved_by") if ok_v3 else None,
        "policy_class": verdict.get("policy_class"),
        "tampered_files": sorted(set(tampered)),
        "advisory_budget_edit": advisory_budget_edit,
    }


def check_gate_tamper(
    repo_dir: str | Path,
    base_ref: str,
    head_ref: str = "HEAD",
    *,
    human_approved_by: str = "",
    v3_policy_verdict: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Fail closed if git diff base_ref...head_ref modifies gate/budget/quality/CI config without authorized approval."""
    root = Path(repo_dir).resolve()
    diff_rows = _git_diff_name_status_z(root, f"{base_ref}...{head_ref}")
    if diff_rows is None:
        return {"ok": False, "reason": "gate_guard_git_diff_failed", "tampered_files": []}
    paths = [p for _, ps in diff_rows for p in ps]
    tampered = [p for p in find_gate_tamper_paths(paths) if p != "pyproject.toml:gate_config"]
    if any(p.replace("\\", "/").lstrip("/").lower() == "pyproject.toml" for p in paths) and _pyproject_gate_changed(root, base_ref, head_ref):
        tampered.append("pyproject.toml:gate_config")
    advisory_budget_edit = False
    if tampered == ["sov_budget.toml"] and _is_git_advisory_budget_only_change(root, base_ref, head_ref, diff_rows):
        tampered = []
        advisory_budget_edit = True
    if tampered and v3_policy_verdict is not None:
        return _format_v3_gate_result(v3_policy_verdict, tampered, advisory_budget_edit)
    approver = human_approved_by.strip().lower()
    if tampered and approver not in HUMAN_GATE_APPROVERS and is_workflow_only_gate_edit(tampered):
        approver = github_pr_owner_workflow_actor(root, head_ref, tampered=tampered)
    if tampered and approver not in HUMAN_GATE_APPROVERS:
        return {"ok": False, "reason": "gate_config_self_edit_requires_human_approval", "tampered_files": sorted(set(tampered)), "advisory_budget_edit": advisory_budget_edit}
    reason = "human_approved_gate_edit" if tampered else ("advisory_budget_edit" if advisory_budget_edit else "clean")
    return {"ok": True, "reason": reason, "approved_by": approver or None, "tampered_files": sorted(set(tampered)), "advisory_budget_edit": advisory_budget_edit}
