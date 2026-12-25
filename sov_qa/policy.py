"""Canonical security policy, external-product repo gating, config loaders, and size_gate."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .quality_gate import (
    HUMAN_GATE_APPROVERS,  # noqa: F401
    check_gate_tamper,
    check_quality_gate,
    find_gate_tamper_paths,  # noqa: F401
    git_unchanged_protected_approval,  # noqa: F401
    github_pr_human_approver,
    is_advisory_budget_only_toml_diff,  # noqa: F401
    is_workflow_only_gate_edit,  # noqa: F401
    latest_human_gate_approver,  # noqa: F401
    latest_unrevoked_human_approval,  # noqa: F401
    owner_workflow_push_approver,  # noqa: F401
    pyproject_gate_sections_equal,  # noqa: F401
    read_git_regular_file,
    resolve_merge_base,
    summarize_git_statement_growth,  # noqa: F401
)

# Hard-blocked internal SovWorks repos — SovWorks NEVER modifies SovWorks in code.
INTERNAL_FORBIDDEN_REPOS = frozenset({
    "sov-qa",
    "sov-agent",
    "sov-agile",
    "sov-templates",
    "gateway-checks",
    "sov-client",
    "sov-console",
})

# Single canonical protected-path policy shared by author, review, and ship.
PROTECTED_PREFIXES = (
    ".github/",
    ".sovworks/",
    ".sov-qa/",
    "sov_qa/",
    "governance_pack/",
    "review_pack/",
    "rules/",
    "skills/",
)
PROTECTED_EXACT = frozenset({
    "sov-program.toml",
    "sov_budget.toml",
    "complexipy-snapshot.json",
    "complexipy.toml",
    ".complexipy.toml",
    "ruff.toml",
    ".ruff.toml",
    "pyrightconfig.json",
    ".flake8",
    "AGENTS.md",
    "tach.toml",
    "CODEOWNERS",
    "docs/CODEOWNERS",
    ".gitattributes",
    "scripts/quality_gate.py",
})

# Sensitive paths requiring 2 distinct non-author model families in review.
SENSITIVE_TOKENS = (
    "auth",
    "security",
    "secret",
    "crypto",
    "permission",
    "migration",
    "migrations/",
    "dockerfile",
    "pyproject.toml",
    "package.json",
    "package-lock.json",
    "requirements.txt",
)

DEFAULT_ENROLLED_REPOS_PATH = Path("/etc/sovworks/enrolled-repos.json")
_REPO_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$", re.ASCII)


def parse_repo_slug(repo: str, default_owner: str = "sovereignworks") -> tuple[str, str]:
    """Return (owner, name) after strict validation."""
    if not isinstance(repo, str) or not repo.strip() or len(repo) > 128:
        raise ValueError("invalid_repo_name")
    parts = repo.strip().split("/")
    if len(parts) == 1:
        owner, name = default_owner, parts[0]
    elif len(parts) == 2:
        owner, name = parts
    else:
        raise ValueError("invalid_repo_name")
    for seg in (owner, name):
        if seg in (".", "..") or _REPO_SEG_RE.fullmatch(seg) is None:
            raise ValueError("invalid_repo_name")
    return owner, name


def load_enrolled_repos(path: str | Path = DEFAULT_ENROLLED_REPOS_PATH) -> dict:
    """Load external product repo enrollment config."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not raw:
        raise ValueError("invalid_enrolled_repos_config")
    owner = str(raw.get("owner") or "sovereignworks").strip()
    if _REPO_SEG_RE.fullmatch(owner) is None:
        raise ValueError("invalid_enrolled_owner")
    repos = raw.get("external_product_repos")
    if not isinstance(repos, list) or not all(isinstance(r, str) for r in repos):
        raise ValueError("invalid_external_product_repos")
    cleaned: list[str] = []
    for entry in repos:
        entry_owner, short = parse_repo_slug(entry, default_owner=owner)
        if short.lower() in INTERNAL_FORBIDDEN_REPOS:
            raise PermissionError(f"internal_repo_forbidden:{short}")
        if "/" in entry.strip():
            cleaned.append(f"{entry_owner}/{short}")
        else:
            cleaned.append(short)
    return {"owner": owner, "external_product_repos": tuple(cleaned)}


def assert_external_product_repo(repo: str, enrolled: dict) -> tuple[str, str]:
    """Enforce that repo is an enrolled external product under an exact matching owner, never internal."""
    expected_owner = str(enrolled.get("owner") or "sovereignworks").strip()
    owner, short = parse_repo_slug(repo, default_owner=expected_owner)
    if short.lower() in INTERNAL_FORBIDDEN_REPOS:
        raise PermissionError(f"internal_repo_forbidden:{short}")
    allowed_slugs: set[str] = set()
    for entry in enrolled.get("external_product_repos", ()):
        if not isinstance(entry, str):
            continue
        entry_owner, entry_short = parse_repo_slug(entry, default_owner=expected_owner)
        allowed_slugs.add(f"{entry_owner.lower()}/{entry_short.lower()}")
    if f"{owner.lower()}/{short.lower()}" not in allowed_slugs:
        if owner.lower() != expected_owner.lower():
            raise PermissionError(f"owner_mismatch:{owner}")
        raise PermissionError(f"repo_not_enrolled:{owner}/{short}")
    return owner, short


def validate_push_target(push_url: str, owner: str, short: str) -> str:
    """Bind push_url to the validated external product repo (blocks pushing to internal repos)."""
    if not isinstance(push_url, str) or not push_url.strip():
        raise ValueError("invalid_push_url")
    cleaned = push_url.strip().rstrip("/")
    low = cleaned.lower().removesuffix(".git")
    tail = low.rsplit("/", 1)[-1]
    if tail in INTERNAL_FORBIDDEN_REPOS:
        raise PermissionError(f"internal_push_target_forbidden:{tail}")
    if low.startswith(("http://", "https://", "ssh://", "git@")):
        expected_suffix = f"/{owner.lower()}/{short.lower()}"
        colon_suffix = f":{owner.lower()}/{short.lower()}"
        if not low.endswith((expected_suffix, colon_suffix)):
            raise PermissionError(f"push_url_repo_mismatch:{owner}/{short}")
    elif not os.path.isabs(cleaned):
        raise PermissionError("push_url_must_be_explicit_url_or_abs_path")
    return push_url


def normalize_rel_path(path: str) -> str:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("invalid_path")
    if path.startswith(":"):
        raise PermissionError(f"git_magic_pathspec_forbidden:{path}")
    norm = path.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise PermissionError(f"absolute_path_forbidden:{path}")
    parts = [p for p in norm.split("/") if p != ""]
    if not parts or any(p in (".", "..") for p in parts):
        raise PermissionError(f"path_traversal_forbidden:{path}")
    return "/".join(parts)


def is_protected_path(path: str) -> bool:
    norm = normalize_rel_path(path)
    low = norm.lower()
    if norm in PROTECTED_EXACT or low in {p.lower() for p in PROTECTED_EXACT}:
        return True
    return any(low.startswith(prefix) for prefix in PROTECTED_PREFIXES)


def check_changed_paths(paths: list[str] | tuple[str, ...]) -> list[str]:
    """Validate changed paths and raise PermissionError on any protected or unsafe path."""
    if not paths:
        raise ValueError("no_changed_files")
    normalized: list[str] = []
    for raw in paths:
        norm = normalize_rel_path(raw)
        if is_protected_path(norm):
            raise PermissionError(f"protected_path_forbidden:{norm}")
        normalized.append(norm)
    return normalized


def is_sensitive_path(path: str) -> bool:
    low = normalize_rel_path(path).lower()
    return any(tok in low for tok in SENSITIVE_TOKENS)


def required_reviewer_families(paths: list[str] | tuple[str, ...]) -> int:
    return 2 if any(is_sensitive_path(p) for p in paths) else 1


def load_program_config(repo_dir: str | Path) -> dict:
    """Load sov-program.toml ([limits] and [commands]) with safe defaults."""
    cfg_path = Path(repo_dir) / "sov-program.toml"
    data = tomllib.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
    limits, commands, testing = data.get("limits", {}), data.get("commands", {}), data.get("testing", {})
    default_test = ["python3", "-W", "error", "-m", "unittest", "discover", "-s", "tests", "-v"]
    test_cmd, setup_cmd = commands.get("test", default_test), commands.get("setup")
    if not isinstance(test_cmd, list) or not test_cmd or not all(isinstance(x, str) for x in test_cmd):
        raise ValueError("invalid_program_test_command")
    if setup_cmd is not None and (not isinstance(setup_cmd, list) or not all(isinstance(x, str) for x in setup_cmd)):
        raise ValueError("invalid_program_setup_command")
    return {
        "name": str(data.get("program", {}).get("name") or Path(repo_dir).name),
        "limits": {
            "max_file_lines": int(limits.get("max_file_lines", 500)),
            "max_src_lines": int(limits.get("max_src_lines", 2500)),
            "max_test_lines": int(limits.get("max_test_lines", 1500)),
        },
        "testing": {
            "test_network": bool(testing.get("test_network", False)),
        },
        "commands": {
            "setup": setup_cmd,
            "test": test_cmd,
            "lint": commands.get("lint"),
            "build": commands.get("build"),
        },
    }


def load_deploy_config(repo_dir: str | Path) -> dict | None:
    """Load .sovworks/deploy.toml if present."""
    if not (path := Path(repo_dir) / ".sovworks" / "deploy.toml").is_file():
        return None
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    for label in ("deploy_cmd", "smoke_cmd"):
        if not isinstance(cmd := data.get(label), list) or not cmd or not all(isinstance(x, str) for x in cmd):
            raise ValueError(f"invalid_{label}")
    return {
        "environment": str(data.get("environment") or "uat"),
        "deploy_cmd": data["deploy_cmd"],
        "smoke_cmd": data["smoke_cmd"],
        "deploy_timeout_s": float(data.get("deploy_timeout_s", 120.0)),
        "smoke_timeout_s": float(data.get("smoke_timeout_s", 60.0)),
        "idempotent_deploy": data.get("idempotent_deploy") is True,
    }


def smoke_live_sha_state(output: str, merge_sha: str) -> str:
    """Return 'match', 'mismatch', or 'none' for live revision tokens reported in smoke output."""
    shas = re.findall(r"\b(?:live_sha|live|deployed_sha|sov_live_sha)\s*[=:]\s*([0-9a-f]{7,40})\b", output, re.IGNORECASE) + [
        s for ln in output.splitlines() if re.fullmatch(r"[0-9a-f]{12,40}", s := ln.strip(), re.IGNORECASE)
    ]
    return "none" if not shas else ("match" if all(len(t) >= 12 and merge_sha.lower().startswith(t.lower()) for t in shas) else "mismatch")


def _count_lines(path: Path) -> int:
    """Count non-blank, non-comment code lines so readable formatting/comments aren't penalized."""
    with path.open("r", encoding="utf-8") as handle:
        return sum(1 for line in handle if (s := line.strip()) and not s.startswith("#"))


def _detect_ci_gate_base(root: Path) -> str:
    base = os.environ.get("SOV_GATE_GUARD_BASE", "").strip()
    ws, bref = os.environ.get("GITHUB_WORKSPACE", "").strip(), os.environ.get("GITHUB_BASE_REF", "").strip()
    if not base and os.environ.get("GITHUB_EVENT_NAME") == "pull_request" and bref and (root / ".git").exists() and (not ws or root == Path(ws).resolve()):
        return f"origin/{bref}"
    return base


def _ci_gate_tamper_violations(root: Path, base: str) -> list[str]:
    if not base:
        return []
    rep = check_gate_tamper(root, base, human_approved_by=github_pr_human_approver(root))
    tampered = [str(x) for x in (rep.get("tampered_files") or [])]
    return [] if rep["ok"] else [f"{rep['reason']}: {', '.join(tampered) or 'diff_error'}"]


def check_size_gate(
    repo_dir: str | Path,
    *,
    hard_max_file: int | None = None,
    hard_max_src: int | None = None,
    hard_max_test: int | None = None,
) -> dict:
    """Enforce sov_budget.toml (SOTA AST statement/capability gate) or legacy sov-program.toml caps."""
    root = Path(repo_dir).resolve()
    ci_base = _detect_ci_gate_base(root)
    tamper_viol = _ci_gate_tamper_violations(root, ci_base)
    if (root / "sov_budget.toml").is_file() and hard_max_file is None and hard_max_src is None and hard_max_test is None:
        rep = check_quality_gate(root, base_ref=ci_base or None)
        return {**rep, "violations": [*rep["violations"], *tamper_viol], "ok": not (rep["violations"] or tamper_viol)}
    cfg = load_program_config(root)
    limits = dict(cfg["limits"])
    defaults = (500, 3000, 2000) if (cfg["name"] == "sov-qa" or (root / "sov_qa").is_dir()) else (None, None, None)
    for key, val, dval in zip(("max_file_lines", "max_src_lines", "max_test_lines"), (hard_max_file, hard_max_src, hard_max_test), defaults, strict=True):
        cap = dval if val is None else val
        if cap is not None:
            limits[key] = min(limits[key], cap)
    src_lines, test_lines, violations = 0, 0, list(tamper_viol)
    skip_dirs = {".git", ".venv", "venv", "__pycache__", "node_modules", ".mypy_cache", ".ruff_cache", "build", "dist"}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs and not d.endswith(".egg-info")]
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            lines = _count_lines(full)
            if lines > limits["max_file_lines"]:
                violations.append(f"file_cap_exceeded: {rel} has {lines} lines (limit {limits['max_file_lines']})")
            if rel.startswith("tests/"):
                test_lines += lines
            else:
                src_lines += lines

    for flag_val, lim_key, label in ((src_lines, "max_src_lines", "src"), (test_lines, "max_test_lines", "test")):
        if flag_val > limits[lim_key]:
            violations.append(f"{label}_cap_exceeded: {flag_val} lines (limit {limits[lim_key]})")
    return {
        "ok": not violations,
        "src_lines": src_lines,
        "test_lines": test_lines,
        "limits": limits,
        "violations": violations,
    }


def sanitize_prompt_str(val: object, max_len: int) -> str:
    """Collapse whitespace/newlines, neutralize fence markers, and cap length for prompt safety."""
    text = " ".join(str(val or "").split()).replace("```", "'''")
    for seq, rep in (("<<", "< <"), (">>", "> >")):
        while seq in text:
            text = text.replace(seq, rep)
    return text[:max_len]


def load_required_skill(skill_path: Path) -> str:
    """Fail-closed loader for required role skill markdown files (never silently degrades to '')."""
    if not skill_path.is_file():
        raise FileNotFoundError(f"missing_required_skill:{skill_path}")
    text = skill_path.read_text(encoding="utf-8").strip()
    if not text:
        raise ValueError(f"empty_required_skill:{skill_path}")
    return text


def load_validated_contract(contract_path: Path) -> dict:
    """Fail-closed loader for Living Oracle contracts shared by oracle, plan, and loop."""
    if not contract_path.is_file():
        raise FileNotFoundError(f"oracle_contract_not_found:{contract_path}")
    data = json.loads(contract_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("oracles"), list):
        raise ValueError(f"invalid_oracle_contract:{contract_path}")  # noqa: TRY004
    if data.get("amendments") is not None and not isinstance(data.get("amendments"), list):
        raise ValueError(f"invalid_oracle_contract_amendments:{contract_path}")
    if data.get("evaluations") is not None and not isinstance(data.get("evaluations"), list):
        raise ValueError(f"invalid_oracle_contract_evaluations:{contract_path}")
    int(data.get("version") or 1)
    return data


def apply_contract_amendments(
    contract: dict, amendments: list[dict], *, call_id: str = "",
) -> tuple[int, bool]:
    """Apply auditable anti-gaming Living Oracle amendments in place; returns (applied_count, needs_human_review)."""
    oracles, am_log = contract["oracles"], contract.setdefault("amendments", [])
    mut_keys = ("name", "detail", "check", "kind", "story_code")
    snap_keys, caps = (*mut_keys, "status"), {"name": 120, "detail": 300, "kind": 24, "story_code": 40}
    applied, needs_review_applied = 0, False
    for item in amendments:
        act, dirn = str(item.get("action") or "").strip().lower(), str(item.get("direction") or "").strip().lower()
        oid, reason, evidence = sanitize_prompt_str(item.get("oracle_id"), 40), sanitize_prompt_str(item.get("reason"), 500), sanitize_prompt_str(item.get("evidence"), 500)
        if act not in ("add", "amend", "deprecate") or not oid or not reason or not evidence or (act == "amend" and dirn == "added"):
            continue
        dirn = "added" if act == "add" else ("deprecated" if act == "deprecate" else (dirn if dirn in ("tightened", "relaxed") else "relaxed"))
        existing = next((o for o in oracles if o.get("id") == oid), None)
        from_ver, after, before_snap = int(contract.get("version") or 1), item.get("after") if isinstance(item.get("after"), dict) else None, None
        to_ver = from_ver + 1
        if act == "add":
            if existing is not None or after is None:
                continue
            chk = after.get("check") if isinstance(after.get("check"), dict) else None
            new_o = {
                "id": oid, "story_code": sanitize_prompt_str(after.get("story_code"), 40),
                "name": sanitize_prompt_str(after.get("name") or oid, 120),
                "kind": sanitize_prompt_str(after.get("kind") or ("http" if chk is not None else "manual"), 24),
                "detail": sanitize_prompt_str(after.get("detail"), 300),
                "check": chk,
                "status": "active", "introduced_version": to_ver, "last_modified_version": to_ver,
            }
            oracles.append(new_o)
            after_snap, needs_review = {k: new_o[k] for k in snap_keys}, False
        else:
            if existing is None or str(existing.get("status") or "").lower() == "deprecated":
                continue
            before_snap, needs_review = {k: existing.get(k) for k in snap_keys}, True
            if act == "amend":
                if after is None or not any(k in after for k in mut_keys):
                    continue
                after_snap = {
                    **before_snap,
                    **{k: ((after[k] if isinstance(after[k], dict) else None) if k == "check" else sanitize_prompt_str(after[k], caps[k])) for k in mut_keys if k in after},
                }
                if after_snap == before_snap:
                    continue
            else:
                after_snap = {**before_snap, "status": "deprecated"}
        am_log.append({
            "amendment_id": f"AMD-{len(am_log) + 1:03d}", "oracle_id": oid, "action": act,
            "direction": dirn, "from_version": from_ver, "to_version": to_ver,
            "status": "pending_human_review" if needs_review else "applied",
            "before": before_snap, "after": after_snap, "reason": reason,
            "evidence": evidence, "proposed_by": "oracle", "call_id": call_id,
            "needs_human_review": needs_review, "timestamp_utc": datetime.now(UTC).isoformat(),
        })
        if not needs_review:
            contract["version"] = to_ver
        applied += 1
        needs_review_applied = needs_review_applied or needs_review
    return applied, needs_review_applied


def check_gate_tamper_v3(repo_dir: str | Path, base_ref: str, head_ref: str = "HEAD") -> dict[str, Any]:
    """Run v3 deterministic policy check using trusted-baseline classifier and App 6105695 check run."""
    import subprocess

    from .approval_gate import verify_ci_v3_gate

    root = Path(repo_dir).resolve()
    prelim = check_gate_tamper(root, base_ref, head_ref, human_approved_by="")
    tampered = [str(x) for x in (prelim.get("tampered_files") or [])]
    if prelim.get("ok") or prelim.get("reason") == "gate_guard_git_diff_failed":
        return prelim
    cmp_base = resolve_merge_base(root, base_ref, head_ref, strict=True) or base_ref

    def _sha(p: Path, ref: str) -> str:
        proc = subprocess.run(["git", "rev-parse", ref], cwd=str(p), capture_output=True, text=True, check=False, timeout=15)
        return proc.stdout.strip() if proc.returncode == 0 else ""

    verdict = verify_ci_v3_gate(
        root, base_ref, head_ref, tampered,
        repo_slug=os.environ.get("GITHUB_REPOSITORY", "").strip(),
        fetch_base_file=lambda rel: read_git_regular_file(root, cmp_base, rel),
        fetch_head_file=lambda rel: read_git_regular_file(root, head_ref, rel),
        resolve_sha=_sha,
        token=os.environ.get("GITHUB_TOKEN", "").strip(),
        api_base=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
    )
    return check_gate_tamper(root, base_ref, head_ref, v3_policy_verdict=verdict)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-policy")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("size-gate").add_argument("--repo", default=".")
    gg = sub.add_parser("gate-guard")
    for fl, df in (("--repo", "."), ("--base", ""), ("--head", "HEAD"), ("--human-approver", "")):
        gg.add_argument(fl, default=df, required=(fl == "--base"))
    gg.add_argument("--github-pr-approver", action="store_true")
    gg.add_argument("--policy-v3", action="store_true")
    args = parser.parse_args(argv)
    if args.cmd == "size-gate":
        report = check_size_gate(args.repo)
    elif args.policy_v3:
        report = check_gate_tamper_v3(args.repo, args.base, args.head)
    else:
        approver = args.human_approver or (github_pr_human_approver(Path(args.repo).resolve(), args.head) if args.github_pr_approver else "")
        report = check_gate_tamper(args.repo, args.base, args.head, human_approved_by=approver)
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
