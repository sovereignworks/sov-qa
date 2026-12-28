"""Produce real sov-qa.test-evidence/1 handoffs bound to the service-computed merge tree."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .approval_gate import compute_service_merge_tree, load_approval_policy
from .two_key_gate import DEFAULT_REQUIRED_EVIDENCE_CHECKS, EVIDENCE_SCHEMA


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
    commands: dict[str, list[str]],
    cwd: Path,
    recipient: str = "sovworks-review",
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute merge tree from mirror, run required commands, and post sov-qa.test-evidence/1 row."""
    clean_run_id = str(run_id or "").strip()
    if not clean_run_id or any(ch.isspace() for ch in clean_run_id):
        raise ValueError("invalid_run_id")
    merge_tree, mt_err = compute_service_merge_tree(mirror_dir, base_sha, head_sha)
    if mt_err:
        raise RuntimeError(f"cannot_compute_merge_tree:{mt_err}")
    pol = policy if policy is not None else load_approval_policy()
    raw_req = (pol.get("evidence_gate") or {}).get("required_checks")
    req = frozenset(str(x).strip() for x in raw_req if str(x).strip()) if isinstance(raw_req, list) and raw_req else DEFAULT_REQUIRED_EVIDENCE_CHECKS
    checks, details, all_passed = run_required_evidence_checks(commands, cwd=cwd, required_checks=req)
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
