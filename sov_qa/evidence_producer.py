"""Produce real sov-qa.test-evidence/1 handoffs by checking out and testing the exact merge tree.

Who runs it: the sov-qa reviewer service, under the `sovworks-review` account, after fetching
`base_sha` and `head_sha` into the service mirror and before `sov-qa/policy-gate` evaluates a
Class C trust-root PR. Commands are loaded strictly from `sov_qa/approval_policy.json` at `base_sha`
(never from the PR head or caller).
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .approval_gate import compute_service_merge_tree
from .two_key_gate import DEFAULT_REQUIRED_EVIDENCE_CHECKS, EVIDENCE_SCHEMA


def _load_base_policy_commands(mirror_dir: Path, base_sha: str) -> tuple[frozenset[str], dict[str, list[str]]]:
    """Read required_checks and scenario_commands strictly from base_sha's protected approval_policy.json."""
    proc = subprocess.run(
        ["git", "-C", str(mirror_dir), "show", f"{base_sha}:sov_qa/approval_policy.json"],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"evidence_base_policy_unreadable:{proc.returncode}")
    pol = json.loads(proc.stdout)
    raw_ev = pol.get("evidence_gate") if isinstance(pol, dict) else None
    ev_cfg: dict[str, Any] = raw_ev if isinstance(raw_ev, dict) else {}
    raw_req = ev_cfg.get("required_checks")
    req = (
        frozenset(str(x).strip() for x in raw_req if str(x).strip())
        if isinstance(raw_req, list) and raw_req
        else DEFAULT_REQUIRED_EVIDENCE_CHECKS
    )
    raw_cmds = ev_cfg.get("scenario_commands")
    if not isinstance(raw_cmds, dict) or not raw_cmds:
        raise RuntimeError("evidence_base_commands_missing")
    commands: dict[str, list[str]] = {}
    for name, cmd in raw_cmds.items():
        if not isinstance(name, str) or not isinstance(cmd, list) or not cmd or any(not isinstance(a, str) or not a for a in cmd):
            raise RuntimeError(f"evidence_base_command_invalid:{name!r}")
        commands[name] = list(cmd)
    missing = sorted(name for name in req if name not in commands)
    if missing:
        raise RuntimeError(f"evidence_missing_required_commands:{','.join(missing)}")
    return req, commands


def _materialize_merge_tree(mirror_dir: Path, merge_tree: str, dest: Path) -> None:
    """Check out exactly merge_tree into empty dest and verify both index tree id and worktree cleanliness."""
    if not dest.is_dir() or any(dest.iterdir()):
        raise RuntimeError("evidence_checkout_dir_not_empty")
    with tempfile.NamedTemporaryFile(prefix="sov-qa-idx-", delete=False) as tmp_idx:
        idx_path = Path(tmp_idx.name)
    idx_path.unlink(missing_ok=True)
    env = {**os.environ, "GIT_INDEX_FILE": str(idx_path)}
    try:
        subprocess.run(["git", "-C", str(mirror_dir), "read-tree", merge_tree], env=env, check=True, capture_output=True, text=True)
        wt = subprocess.run(["git", "-C", str(mirror_dir), "write-tree"], env=env, check=True, capture_output=True, text=True)
        if wt.stdout.strip().lower() != merge_tree.lower():
            raise RuntimeError(f"evidence_tree_mismatch:{wt.stdout.strip()}!={merge_tree}")
        subprocess.run(
            ["git", f"--git-dir={mirror_dir}", f"--work-tree={dest}", "checkout-index", "-a", "-f"],
            env=env, check=True, capture_output=True, text=True,
        )
        if not any(dest.iterdir()):
            raise RuntimeError("evidence_checkout_empty")
        subprocess.run(
            ["git", f"--git-dir={mirror_dir}", f"--work-tree={dest}", "update-index", "--refresh"],
            env=env, check=True, capture_output=True, text=True,
        )
        df = subprocess.run(
            ["git", f"--git-dir={mirror_dir}", f"--work-tree={dest}", "diff-files", "--quiet"],
            env=env, check=False, capture_output=True, text=True,
        )
        if df.returncode != 0:
            raise RuntimeError(f"evidence_worktree_drift:{df.returncode}:{df.stderr}")
    finally:
        idx_path.unlink(missing_ok=True)


def run_required_evidence_checks(
    commands: dict[str, list[str]],
    *,
    cwd: Path,
    required_checks: frozenset[str] = DEFAULT_REQUIRED_EVIDENCE_CHECKS,
) -> tuple[dict[str, str], dict[str, dict[str, Any]], bool]:
    """Run every required scenario command verbatim and return (checks_map, details, all_passed)."""
    missing = sorted(name for name in required_checks if name not in commands)
    if missing:
        raise ValueError(f"missing_required_evidence_commands:{','.join(missing)}")
    checks: dict[str, str] = {}
    details: dict[str, dict[str, Any]] = {}
    for name in sorted(commands):
        proc = subprocess.run(commands[name], cwd=cwd, capture_output=True, text=True, check=False)
        ok = proc.returncode == 0
        checks[name] = "pass" if ok else "fail"
        details[name] = {"exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    all_passed = all(v == "pass" for v in checks.values())
    return checks, details, all_passed


def emit_test_evidence(
    agile: Any,
    *,
    repo_slug: str,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    mirror_dir: Path,
    run_id: str,
    executed_by: str,
    recipient: str = "sovworks-review",
) -> dict[str, Any]:
    """Compute merge tree, check it out fresh, run base-policy commands, and post sov-qa.test-evidence/1."""
    clean_run_id = str(run_id or "").strip()
    if not clean_run_id or any(ch.isspace() for ch in clean_run_id):
        raise ValueError("invalid_run_id")
    merge_tree, mt_err = compute_service_merge_tree(mirror_dir, base_sha, head_sha)
    if mt_err:
        raise RuntimeError(f"cannot_compute_merge_tree:{mt_err}")
    req, commands = _load_base_policy_commands(mirror_dir, base_sha)
    with tempfile.TemporaryDirectory(prefix="sov-qa-ev-") as td:
        checkout_dir = Path(td) / "tree"
        checkout_dir.mkdir()
        _materialize_merge_tree(mirror_dir, merge_tree, checkout_dir)
        checks, details, all_passed = run_required_evidence_checks(commands, cwd=checkout_dir, required_checks=req)
    payload = {
        "schema": EVIDENCE_SCHEMA,
        "run_id": clean_run_id,
        "repo": repo_slug,
        "pr_number": int(pr_number),
        "head_sha": head_sha,
        "base_sha": base_sha,
        "tested_merge_tree": merge_tree,
        "checks": checks,
        "completed_at": datetime.now(UTC).isoformat(),
        "result": "pass" if all_passed else "fail",
        "executed_by": executed_by,
    }
    handoff = agile.rpc(
        "post_handoff",
        recipient=recipient,
        ref_id=f"test-evidence:{repo_slug}#{int(pr_number)}",
        needs_human_approval=False,
        topic=f"test-evidence {repo_slug}#{int(pr_number)} {head_sha[:12]} ({payload['result']})",
        body=json.dumps(payload),
    )
    return {"payload": payload, "details": details, "handoff": handoff}
