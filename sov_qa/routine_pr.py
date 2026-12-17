"""Scoped routine PR review & merge reconciler (no bulk sweep, no auto-deploy, fail-closed)."""
from __future__ import annotations

import argparse
import dataclasses
import datetime
import fcntl
import hashlib
import inspect
import json
import os
import subprocess
import sys
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .http_util import (
    AgileClient,
    GitHubClient,
    HttpClientError,
    load_token_file,
    validate_sha,
)
from .policy import (
    DEFAULT_ENROLLED_REPOS_PATH,
    find_gate_tamper_paths,
    latest_unrevoked_human_approval,
    normalize_rel_path,
)
from .review import REVIEW_CHECK_NAME
from .review_direct import (
    CANONICAL_FAMILIES,
    assert_direct_review_repo,
    load_direct_review_repos,
    resolve_pr_human_gate_approver,
)
from .ship import (
    GITHUB_ACTIONS_APP_ID,
    _classify_merge_http_error,
    _enqueue_and_wait,
    verify_required_checks,
)

SOVWORKS_REVIEWER_APP_ID = 6105695
HOLD_LABELS = frozenset({
    "hold", "do-not-merge", "wip", "needs-human-decision",
    "production-rollout", "paid-run", "policy-change", "permissions-change", "irreversible",
})


@dataclasses.dataclass(frozen=True)
class RoutinePRTarget:
    """Explicit single-PR authorization scope (no org/repo bulk sweep)."""

    repo: str
    pr_number: int
    required_ci_checks: tuple[str, ...]
    base_ref: str = "main"
    author_family: str = "google"
    engineering_owner: str = "neon"
    trusted_ci_app_id: int = GITHUB_ACTIONS_APP_ID
    review_app_id: int = SOVWORKS_REVIEWER_APP_ID
    use_merge_queue: bool = False
    task_key: str = ""
    review_profile: str = "standard"


def _validate_target(target: RoutinePRTarget) -> tuple[str, ...]:
    if not isinstance(target.pr_number, int) or isinstance(target.pr_number, bool) or target.pr_number < 1:
        raise ValueError(f"invalid_pr_number:{target.pr_number!r}")
    if target.author_family.strip().lower() not in CANONICAL_FAMILIES:
        raise ValueError(f"invalid_author_family:{target.author_family!r}")
    if target.review_profile not in ("standard", "synthetic_prototype"):
        raise ValueError(f"invalid_review_profile:{target.review_profile!r}")
    if not str(target.base_ref or "").strip() or target.trusted_ci_app_id < 1 or target.review_app_id < 1:
        raise ValueError("invalid_target_base_or_app_ids")
    checks = tuple(dict.fromkeys(str(c or "").strip() for c in target.required_ci_checks if str(c or "").strip()))
    if not checks or len(checks) != len(target.required_ci_checks):
        raise ValueError("required_ci_checks_must_be_non_empty_unique")
    return checks


@contextmanager
def _target_lock(state_dir: Path | None, key: str):
    if state_dir is None:
        yield
        return
    lp = state_dir / f"{key}.lock"
    lp.parent.mkdir(parents=True, exist_ok=True)
    with lp.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _save_state(state_dir: Path | None, key: str, state: dict[str, Any], res: dict[str, Any]) -> None:
    if state_dir is None:
        return
    state_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.datetime.now(datetime.UTC).isoformat()
    entry = {"ts": ts, "head_sha": res.get("head_sha", ""), "action": res.get("action", ""), "reason": res.get("reason", "")}
    hist = list(state.get("history") or [])
    if not hist or tuple(hist[-1][k] for k in ("head_sha", "action", "reason")) != tuple(entry[k] for k in ("head_sha", "action", "reason")):
        hist.append(entry)
    state.update({"history": hist[-50:], "last_action": entry["action"], "last_reason": entry["reason"], "updated_at": ts})
    tmp = state_dir / f"{key}.json.tmp"
    tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, state_dir / f"{key}.json")


def _protected_paths(patches: list[dict[str, Any]]) -> list[str]:
    found = set(find_gate_tamper_paths(patches))
    for item in patches:
        for raw in (str(item.get("filename") or "").strip(), str(item.get("previous_filename") or "").strip()):
            if raw and (norm := normalize_rel_path(raw)).lower().startswith(".github/"):
                found.add(norm)
    return sorted(found)


def _latest_check(checks: list[dict[str, Any]], name: str, app_id: int) -> dict[str, Any] | None:
    trusted = [c for c in checks if isinstance(c, dict) and c.get("name") == name and c.get("app_id") == app_id]
    return max(trusted, key=lambda c: (int(c.get("id") or 0), str(c.get("completed_at") or ""))) if trusted else None


def _evaluate_ci(checks: list[dict[str, Any]], names: tuple[str, ...], app_id: int) -> tuple[str, list[str]]:
    failed, pending = [], []
    for name in names:
        latest = _latest_check(checks, name, app_id)
        if latest is None or str(latest.get("status") or "").lower() != "completed":
            pending.append(name)
        elif (conc := str(latest.get("conclusion") or "").lower()) != "success":
            failed.append(f"{name}:{conc or 'unknown'}")
    return ("failed", failed) if failed else (("pending", pending) if pending else ("success", []))


def _res(*, ok: bool, action: str, reason: str, repo: str, pr_number: int, head_sha: str = "", **extra: Any) -> dict[str, Any]:
    return {"ok": ok, "action": action, "reason": reason, "repo": repo, "pr_number": pr_number, "head_sha": head_sha, "merged": False, "deploy_skipped": True, **extra}


def _route_failure(
    state: dict[str, Any], router: Callable[[dict[str, Any]], None] | None, target: RoutinePRTarget,
    full_repo: str, head_sha: str, action: str, reason: str, detail: Any,
    *, dedupe_reason: str | None = None, dry_run: bool = False,
) -> dict[str, Any]:
    routed_map = dict(state.get("routed") or {})
    rkey = f"{head_sha}:{dedupe_reason or reason}"
    sent = False
    if not dry_run and router is not None and not routed_map.get(rkey):
        ts = datetime.datetime.now(datetime.UTC).isoformat()
        router({"repo": full_repo, "pr_number": target.pr_number, "head_sha": head_sha, "engineering_owner": target.engineering_owner, "reason": reason, "detail": detail, "ts": ts})
        routed_map[rkey] = ts
        state["routed"] = dict(list(routed_map.items())[-20:])
        sent = True
    return _res(ok=False, action=action, reason=reason, repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, routed=sent, engineering_owner=target.engineering_owner)


def _parse_runner_json(stdout: str) -> dict[str, Any] | None:
    text = (stdout or "").strip()
    if "{" not in text:
        return None
    dec, pos, last = json.JSONDecoder(), 0, None
    while (idx := text.find("{", pos)) != -1:
        try:
            obj, end = dec.raw_decode(text, idx)
        except ValueError:
            pos = idx + 1
            continue
        if isinstance(obj, dict):
            last = obj
        pos = max(end, idx + 1)
    return last


def default_review_runner(
    *, review_bin: str = "/usr/local/sbin/sov-qa-review-pr", github_token_file: str = "/etc/sovworks/github_token_review",
    agent_token_file: str = "/etc/sovworks/agent_token_review", timeout_s: float = 960.0,
) -> Callable[..., dict[str, Any]]:
    """Invoke the existing sanctioned read-only sov-qa-review-pr runner (zero new credentials)."""

    def _run(
        repo: str, pr_number: int, author_family: str, *,
        task_key: str | None = None, expected_head_sha: str | None = None, review_profile: str = "standard",
    ) -> dict[str, Any]:
        cmd = [
            review_bin, "--repo", repo, "--pr", str(pr_number), "--author-family", author_family,
            "--github-token-file", github_token_file, "--agent-token-file", agent_token_file,
            "--review-profile", review_profile,
        ]
        if task_key:
            cmd.extend(["--task-key", task_key])
        if expected_head_sha:
            cmd.extend(["--expected-head-sha", expected_head_sha])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout_s)
        return {"returncode": proc.returncode, "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-2000:], "result": _parse_runner_json(proc.stdout)}

    return _run


def _invoke_review_runner(
    runner: Callable[..., dict[str, Any]], full_repo: str, pr_number: int, author_family: str, *,
    task_key: str, expected_head_sha: str, review_profile: str,
) -> dict[str, Any]:
    try:
        params = inspect.signature(runner).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        params, has_varkw = {}, False
    kw = {k: v for k, v in (("task_key", task_key), ("expected_head_sha", expected_head_sha), ("review_profile", review_profile)) if has_varkw or k in params}
    return runner(full_repo, pr_number, author_family, **kw)


def _route_architect_stop(
    state: dict[str, Any], router: Callable[[dict[str, Any]], None] | None, target: RoutinePRTarget,
    full_repo: str, head_sha: str, task_key: str, payload: dict[str, Any], *, dry_run: bool = False,
) -> dict[str, Any]:
    reason = str(payload.get("reason") or "architect_decision_required")
    raw_dec = payload.get("architect_decision")
    dec = raw_dec if isinstance(raw_dec, dict) else {"next_owner": "architect", "reason": reason, "task_key": task_key, "head_sha": head_sha, "stop_automatic_calls": True}
    routed_map = dict(state.get("routed") or {})
    rkey, sent = f"{task_key}:architect_hold", False
    if not dry_run and router is not None and not routed_map.get(rkey):
        ts = datetime.datetime.now(datetime.UTC).isoformat()
        router({"repo": full_repo, "pr_number": target.pr_number, "head_sha": head_sha, "next_owner": "architect", "reason": reason, "architect_decision": dec, "ts": ts})
        routed_map[rkey] = ts
        state["routed"] = dict(list(routed_map.items())[-20:])
        sent = True
    if not dry_run:
        state["architect_hold"] = {"task_key": task_key, "head_sha": head_sha, "reason": reason, "architect_decision": dec}
    return _res(
        ok=False, action="architect_decision_routed", reason=reason, repo=full_repo, pr_number=target.pr_number,
        head_sha=head_sha, routed=sent, next_owner="architect", stop_automatic_calls=True,
        escalate_to_architect=True, architect_decision=dec,
    )


def _check_pr_eligibility(pr: dict[str, Any], target: RoutinePRTarget, full_repo: str) -> dict[str, Any] | None:
    head_sha = validate_sha(str((pr.get("head") or {}).get("sha") or ""))
    if pr.get("merged") and pr.get("merge_commit_sha"):
        return _res(ok=True, action="already_merged", reason="already_merged", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, merged=True, merge_sha=validate_sha(str(pr["merge_commit_sha"])))
    if str(pr.get("state") or "").lower() != "open":
        return _res(ok=False, action="held", reason=f"pr_not_open:{pr.get('state')}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    if pr.get("draft") is True:
        return _res(ok=False, action="held", reason="pr_is_draft", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    if (holds := sorted({h for lb in (pr.get("labels") or []) if (h := str(lb.get("name") if isinstance(lb, dict) else lb).strip().lower()) in HOLD_LABELS})):
        return _res(ok=False, action="held", reason=f"hold_label_present:{','.join(holds)}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, hold_labels=holds)
    if (base_ref := str((pr.get("base") or {}).get("ref") or "").strip()) != target.base_ref:
        return _res(ok=False, action="held", reason=f"base_ref_mismatch:{base_ref}!={target.base_ref}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    return None


def _check_protected_gate(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, pr: dict[str, Any], full_repo: str, head_sha: str, revision_changed: bool,
) -> tuple[list[str], str, dict[str, Any] | None]:
    patches = gh_read.list_pr_file_patches(owner, short, target.pr_number)
    if not patches:
        return [], "", _res(ok=False, action="held", reason="no_changed_files", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    if not (protected := _protected_paths(patches)):
        return [], "", None
    if (approver := resolve_pr_human_gate_approver(gh_read, owner, short, pr, head_sha)):
        return protected, approver, None
    return protected, "", _res(ok=False, action="held", reason="protected_path_requires_exact_head_human_approval", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, protected_files=protected, revision_changed=revision_changed)


def _check_mergeability(
    pr: dict[str, Any], target: RoutinePRTarget, full_repo: str, head_sha: str, state: dict[str, Any], failure_router: Callable[[dict[str, Any]], None] | None, *, dry_run: bool = False,
) -> dict[str, Any] | None:
    mstate = str(pr.get("mergeable_state") or "").strip().lower()
    if pr.get("mergeable") is False or mstate in ("dirty", "behind"):
        reason = "branch_behind" if mstate == "behind" else "merge_conflict"
        return _route_failure(state, failure_router, target, full_repo, head_sha, "behind_routed" if reason == "branch_behind" else "conflict_routed", reason, mstate, dry_run=dry_run)
    return None


def _extract_runner_payload(run_out: object) -> dict[str, Any]:
    if not isinstance(run_out, dict):
        return {}
    raw_res = run_out.get("result")
    if isinstance(raw_res, dict):
        return raw_res
    if isinstance(run_out.get("stdout"), str) and (parsed := _parse_runner_json(run_out["stdout"])) is not None:
        return parsed
    return run_out


def _trigger_missing_review(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, full_repo: str, head_sha: str, task_key: str,
    checks: list[dict[str, Any]], *, review_runner: Callable[..., dict[str, Any]], failure_router: Callable[[dict[str, Any]], None] | None, state: dict[str, Any], dry_run: bool,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, dict[str, Any] | None]:
    if dry_run:
        return checks, None, _res(ok=True, action="needs_review", reason="dry_run_would_trigger_review", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, task_key=task_key)
    try:
        run_out = _invoke_review_runner(
            review_runner, full_repo, target.pr_number, target.author_family,
            task_key=task_key, expected_head_sha=head_sha, review_profile=target.review_profile,
        )
    except (OSError, subprocess.SubprocessError, TimeoutError, RuntimeError) as exc:
        return checks, None, _res(ok=False, action="held", reason=f"review_runner_error:{type(exc).__name__}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    parsed = _extract_runner_payload(run_out)
    if parsed.get("stop_automatic_calls") or parsed.get("escalate_to_architect"):
        return checks, None, _route_architect_stop(state, failure_router, target, full_repo, head_sha, task_key, parsed, dry_run=dry_run)
    if str(parsed.get("reason") or "") == "seat_pending_reconciliation":
        return checks, None, _res(ok=True, action="waiting", reason="seat_pending_reconciliation", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, pending_call_ids=list(parsed.get("pending_call_ids") or []))
    if validate_sha(str((gh_read.get_pr(owner, short, target.pr_number).get("head") or {}).get("sha") or "")) != head_sha:
        return checks, None, _res(ok=True, action="waiting", reason="head_sha_changed_during_review", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    checks = gh_read.list_check_runs(owner, short, head_sha)
    return checks, _latest_check(checks, REVIEW_CHECK_NAME, target.review_app_id), None


def _evaluate_review_gate(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, full_repo: str, head_sha: str,
    checks: list[dict[str, Any]], *, review_runner: Callable[..., dict[str, Any]], failure_router: Callable[[dict[str, Any]], None] | None, state: dict[str, Any], dry_run: bool,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    task_key = str(target.task_key or "").strip() or f"{full_repo}#{target.pr_number}"
    hold = state.get("architect_hold")
    if isinstance(hold, dict) and hold.get("task_key") == task_key:
        return checks, _route_architect_stop(state, failure_router, target, full_repo, head_sha, task_key, hold, dry_run=dry_run)
    rev = _latest_check(checks, REVIEW_CHECK_NAME, target.review_app_id)
    if rev is None:
        checks, rev, early = _trigger_missing_review(
            gh_read, owner, short, target, full_repo, head_sha, task_key, checks,
            review_runner=review_runner, failure_router=failure_router, state=state, dry_run=dry_run,
        )
        if early is not None:
            return checks, early
    if rev is None:
        return checks, _res(ok=False, action="held", reason="review_check_missing_after_run", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    if str(rev.get("status") or "").lower() in ("queued", "in_progress"):
        return checks, _res(ok=True, action="waiting", reason="review_in_flight", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    if str(rev.get("conclusion") or "").lower() == "action_required":
        return checks, _route_failure(state, failure_router, target, full_repo, head_sha, "changes_requested_routed", "changes_requested", str(rev.get("output_summary") or "")[:1000], dry_run=dry_run)
    return checks, None


def _pre_merge_refresh_checks(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget,
    full_repo: str, head_sha: str, state: dict[str, Any], failure_router: Callable[[dict[str, Any]], None] | None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None]:
    live_pr = gh_read.get_pr(owner, short, target.pr_number)
    if (elig := _check_pr_eligibility(live_pr, target, full_repo)) is not None:
        return live_pr, {}, elig
    if validate_sha(str((live_pr.get("head") or {}).get("sha") or "")) != head_sha:
        return live_pr, {}, _res(ok=True, action="waiting", reason="head_sha_changed_before_merge", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    if (m_blk := _check_mergeability(live_pr, target, full_repo, head_sha, state, failure_router)) is not None:
        return live_pr, {}, m_blk
    protected, approver, prot_hold = _check_protected_gate(gh_read, owner, short, target, live_pr, full_repo, head_sha, False)
    if prot_hold is not None:
        return live_pr, {}, {**prot_hold, "human_approved_by": ""}
    return live_pr, {"protected_files": protected, "human_approved_by": approver}, None


def _merge_exact_head(
    gh_read: GitHubClient, gh_merge: GitHubClient, owner: str, short: str, target: RoutinePRTarget,
    full_repo: str, head_sha: str, required_map: dict[str, set[int]], state: dict[str, Any], failure_router: Callable[[dict[str, Any]], None] | None,
) -> dict[str, Any]:
    live_pr, fresh_meta, block = _pre_merge_refresh_checks(gh_read, owner, short, target, full_repo, head_sha, state, failure_router)
    if block is not None:
        return block
    if target.use_merge_queue:
        mq_sha = _enqueue_and_wait(gh_merge, owner, short, target.pr_number, live_pr, head_sha)
        return {**(_res(ok=True, action="merged", reason="merged_via_queue", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, merged=True, merge_sha=mq_sha) if mq_sha else _res(ok=False, action="held", reason="merge_queue_failed", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)), **fresh_meta}
    try:
        merged = gh_merge.merge_pr(owner, short, target.pr_number, sha=head_sha, method="squash")
    except HttpClientError as exc:
        if (classified := _classify_merge_http_error(gh_read, owner, short, target.pr_number, head_sha, required_map, exc)) is None:
            raise
        reason = str(classified.get("reason") or "merge_refused")
        return {**(_route_failure(state, failure_router, target, full_repo, head_sha, "conflict_routed", reason, classified) if reason in ("merge_conflict", "branch_behind") else _res(ok=False, action="held", reason=reason, repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, detail=classified)), **fresh_meta}
    return {**(_res(ok=True, action="merged", reason="routine_pr_merged", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, merged=True, merge_sha=validate_sha(str(merged["sha"]))) if merged.get("merged") else _res(ok=False, action="held", reason="github_merge_refused", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)), **fresh_meta}


def _parse_iso_ts(raw: object) -> datetime.datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.datetime.fromisoformat(text)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=datetime.UTC)
    except ValueError:
        return None


def _current_human_approval_ts(gh_read: GitHubClient, owner: str, short: str, pr: dict[str, Any], head_sha: str) -> tuple[str, datetime.datetime | None]:
    reviews = gh_read.list_pr_reviews(owner, short, int(pr["number"]))
    approver = resolve_pr_human_gate_approver(gh_read, owner, short, pr, head_sha, reviews=reviews)
    _, approved_sha = latest_unrevoked_human_approval(reviews)
    if not approver or not approved_sha:
        return "", None
    matched = [
        r for r in reviews
        if isinstance(r, dict) and str(r.get("commit_id") or "").strip().lower() == approved_sha
        and str(r.get("state") or "").upper() == "APPROVED"
        and str((r.get("user") or {}).get("login") or "").strip().lower() == approver.lower()
    ]
    ts_vals = [dt for r in matched if (dt := _parse_iso_ts(r.get("submitted_at"))) is not None]
    return approver, (max(ts_vals) if ts_vals else None)


_GUARD_STEP_TOKENS = ("gate-guard", "gate tamper", "approval guard")


def _job_failed_only_for_gate_guard(job: dict[str, Any]) -> bool:
    name = str(job.get("name") or "")
    conc = str(job.get("conclusion") or "").lower()
    if conc in ("success", "skipped", ""):
        return True
    failed_steps = [s for s in (job.get("steps") or []) if isinstance(s, dict) and str(s.get("conclusion") or "").lower() == "failure"]
    if not failed_steps:
        return False
    if name == "gate-guard":
        return all(any(tok in str(s.get("name") or "").lower() for tok in _GUARD_STEP_TOKENS) for s in failed_steps)
    return all("gate-guard" in str(s.get("name") or "").lower() for s in failed_steps)


def _is_sole_stale_approval_failure(jobs: list[dict[str, Any]], approved_at: datetime.datetime) -> bool:
    guard = next((j for j in jobs if str(j.get("name") or "") == "gate-guard"), None)
    if not isinstance(guard, dict) or str(guard.get("conclusion") or "").lower() != "failure":
        return False
    guard_done = _parse_iso_ts(guard.get("completed_at"))
    return guard_done is not None and guard_done < approved_at and all(_job_failed_only_for_gate_guard(j) for j in jobs)


def _find_stale_approval_run(runs: list[dict[str, Any]]) -> tuple[bool, int]:
    if any(str(r.get("status") or "").lower() in ("queued", "in_progress", "waiting", "pending", "requested") for r in runs):
        return True, 0
    failed_runs = [r for r in runs if str(r.get("conclusion") or "").lower() == "failure" and int(r.get("id") or 0) > 0]
    return False, (int(max(failed_runs, key=lambda r: int(r.get("id") or 0))["id"]) if failed_runs else 0)


def _maybe_rerun_stale_approval_ci(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, pr: dict[str, Any], full_repo: str, head_sha: str,
    protected: list[str], state: dict[str, Any], *, ci_rerun_client: GitHubClient | None, dry_run: bool,
) -> dict[str, Any] | None:
    if not protected or not hasattr(gh_read, "list_workflow_runs_for_sha") or not hasattr(gh_read, "list_workflow_run_jobs"):
        return None
    approver, approved_at = _current_human_approval_ts(gh_read, owner, short, pr, head_sha)
    if not approver or approved_at is None:
        return None
    active, run_id = _find_stale_approval_run(gh_read.list_workflow_runs_for_sha(owner, short, head_sha))
    if active:
        return _res(ok=True, action="waiting", reason="ci_run_active", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, human_approved_by=approver)
    reruns = dict(state.get("ci_reruns") or {})
    rerun_key = f"{head_sha}:{run_id}"
    if not run_id or reruns.get(rerun_key) or not _is_sole_stale_approval_failure(gh_read.list_workflow_run_jobs(owner, short, run_id), approved_at):
        return None
    if dry_run:
        return _res(ok=True, action="would_rerun_stale_approval_ci", reason="dry_run_stale_approval_gate_rerun", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, run_id=run_id, human_approved_by=approver)
    client = ci_rerun_client or gh_read
    if not hasattr(client, "rerun_failed_jobs"):
        return None
    try:
        client.rerun_failed_jobs(owner, short, run_id)
    except HttpClientError as exc:
        return _res(ok=False, action="held", reason=f"ci_rerun_refused:{exc.status}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, run_id=run_id)
    reruns[rerun_key] = {"head_sha": head_sha, "run_id": run_id, "approved_by": approver, "ts": datetime.datetime.now(datetime.UTC).isoformat()}
    state["ci_reruns"] = dict(list(reruns.items())[-20:])
    return _res(ok=True, action="ci_rerun_triggered", reason="stale_approval_gate_rerun", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, run_id=run_id, human_approved_by=approver)


def _reconcile_locked(
    target: RoutinePRTarget, ci_checks: tuple[str, ...], owner: str, short: str, full_repo: str,
    *, gh_read: GitHubClient, gh_merge: GitHubClient | None, review_runner: Callable[..., dict[str, Any]],
    failure_router: Callable[[dict[str, Any]], None] | None, state: dict[str, Any], dry_run: bool,
    ci_rerun_client: GitHubClient | None = None,
) -> dict[str, Any]:
    pr = gh_read.get_pr(owner, short, target.pr_number)
    if (elig := _check_pr_eligibility(pr, target, full_repo)) is not None:
        return elig
    head_sha = validate_sha(str((pr.get("head") or {}).get("sha") or ""))
    rev_changed = bool(state.get("last_head_sha")) and state["last_head_sha"] != head_sha
    state["last_head_sha"] = head_sha
    protected, approver, prot_hold = _check_protected_gate(gh_read, owner, short, target, pr, full_repo, head_sha, rev_changed)
    if prot_hold is not None:
        return prot_hold
    if (m_blk := _check_mergeability(pr, target, full_repo, head_sha, state, failure_router, dry_run=dry_run)) is not None:
        return m_blk
    checks = gh_read.list_check_runs(owner, short, head_sha)
    ci_state, ci_items = _evaluate_ci(checks, ci_checks, target.trusted_ci_app_id)
    if ci_state == "pending":
        return _res(ok=True, action="waiting", reason=f"waiting_for_ci:{','.join(ci_items)}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, revision_changed=rev_changed)
    if ci_state == "failed":
        if (rerun_res := _maybe_rerun_stale_approval_ci(gh_read, owner, short, target, pr, full_repo, head_sha, protected, state, ci_rerun_client=ci_rerun_client, dry_run=dry_run)) is not None:
            return rerun_res
        return _route_failure(state, failure_router, target, full_repo, head_sha, "ci_failed_routed", f"ci_failed:{','.join(ci_items)}", ci_items, dedupe_reason="ci_failed", dry_run=dry_run)
    checks, rev_early = _evaluate_review_gate(gh_read, owner, short, target, full_repo, head_sha, checks, review_runner=review_runner, failure_router=failure_router, state=state, dry_run=dry_run)
    meta = {"protected_files": protected, "human_approved_by": approver, "revision_changed": rev_changed}
    if rev_early is not None:
        return {**rev_early, **meta}
    required_map = {**{name: {target.trusted_ci_app_id} for name in ci_checks}, REVIEW_CHECK_NAME: {target.review_app_id}}
    ok_checks, bad = verify_required_checks(checks, required_checks=required_map)
    if not ok_checks:
        return _res(ok=False, action="held", reason=f"required_checks_failed:{','.join(bad)}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    if dry_run:
        return {**_res(ok=True, action="ready_to_merge", reason="dry_run_merge_eligible", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha), **meta}
    if gh_merge is None:
        return _res(ok=False, action="held", reason="merge_client_missing", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    return {**meta, **_merge_exact_head(gh_read, gh_merge, owner, short, target, full_repo, head_sha, required_map, state, failure_router)}


def reconcile_routine_pr(
    target: RoutinePRTarget, *, enrolled: dict[str, Any], gh_read: GitHubClient, gh_merge: GitHubClient | None,
    review_runner: Callable[..., dict[str, Any]] | None = None, failure_router: Callable[[dict[str, Any]], None] | None = None,
    state_dir: Path | None = None, dry_run: bool = False, ci_rerun_client: GitHubClient | None = None,
) -> dict[str, Any]:
    """Reconcile one explicitly authorized PR through protected-path, CI, review, and non-deploying merge gates."""
    ci_checks = _validate_target(target)
    owner, short = assert_direct_review_repo(target.repo, enrolled)
    full_repo, key = f"{owner}/{short}", f"{owner}__{short}__{target.pr_number}"
    with _target_lock(state_dir, key):
        p = (state_dir / f"{key}.json") if state_dir is not None else None
        raw = json.loads(p.read_text(encoding="utf-8")) if (p is not None and p.is_file()) else None
        state = raw if isinstance(raw, dict) else {"last_head_sha": "", "routed": {}, "history": []}
        res = _reconcile_locked(target, ci_checks, owner, short, full_repo, gh_read=gh_read, gh_merge=gh_merge, review_runner=review_runner or default_review_runner(), failure_router=failure_router, state=state, dry_run=dry_run, ci_rerun_client=ci_rerun_client)
        if not dry_run:
            _save_state(state_dir, key, state, res)
        return res


def load_routine_assignments(path: Path | str) -> dict[tuple[str, int], RoutinePRTarget]:
    """Load ONLY explicitly assigned routine PR targets (no blanket repo sweep)."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items = raw.get("assignments") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise TypeError("invalid_routine_assignments")
    out: dict[tuple[str, int], RoutinePRTarget] = {}
    for it in items:
        if not isinstance(it, dict) or it.get("enabled", True) is False:
            continue
        t = RoutinePRTarget(
            repo=str(it["repo"]).strip(), pr_number=int(it["pr_number"]),
            required_ci_checks=tuple(str(c).strip() for c in (it.get("required_ci_checks") or ()) if str(c).strip()),
            base_ref=str(it.get("base_ref") or "main").strip(), author_family=str(it.get("author_family") or "google").strip(),
            engineering_owner=str(it.get("engineering_owner") or "neon").strip(), use_merge_queue=bool(it.get("use_merge_queue")),
            task_key=str(it.get("task_key") or "").strip(), review_profile=str(it.get("review_profile") or "standard").strip(),
        )
        _validate_target(t)
        out[(t.repo.lower(), t.pr_number)] = t
    return out


def agile_architect_ci_notifier(
    agile: AgileClient, *, sender_id: str | None = None, recipient: str = "sovworks_architect", ref_id: str = "qa-routine-pr",
) -> Callable[[dict[str, Any]], None]:
    """Build a durable Architect stale-CI rerun notifier over existing sov-agile handoff access."""
    extra = {"sender_id": s} if (s := str(sender_id or "").strip()) else {}

    def _notify(evt: dict[str, Any]) -> None:
        agile.rpc(
            "post_handoff", recipient=recipient, ref_id=ref_id, needs_human_approval=False,
            topic=f"Routine QA · stale CI rerun needed · {evt['repo']}#{evt['pr_number']} ({str(evt['head_sha'])[:8]})",
            body=f"Routine PR trigger hit `{evt['reason']}` on `{evt['repo']}#{evt['pr_number']}` (head `{evt['head_sha']}`, workflow run `{evt['run_id']}`, event `{evt['event_id']}`). Existing factory App token lacks `actions:write`; please rerun failed jobs once verified.",
            **extra,
        )
    return _notify


def _load_trigger_state(state_dir: Path) -> dict[str, Any]:
    p = state_dir / "_trigger_state.json"
    raw = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None
    st = raw if isinstance(raw, dict) else {}
    return {
        "processed_events": dict(st.get("processed_events") or {}),
        "architect_ci_notices": dict(st.get("architect_ci_notices") or {}),
        "targets": dict(st.get("targets") or {}),
    }


def _save_trigger_state(state_dir: Path, st: dict[str, Any]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    st["processed_events"] = dict(list(st["processed_events"].items())[-200:])
    st["architect_ci_notices"] = dict(list(st["architect_ci_notices"].items())[-100:])
    tmp = state_dir / f"._trigger_state.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, state_dir / "_trigger_state.json")


def _maybe_notify_architect_ci_403(
    res: dict[str, Any], st: dict[str, Any], event_id: str,
    architect_notifier: Callable[[dict[str, Any]], None] | None, *, dry_run: bool,
) -> bool:
    if res.get("action") != "held" or not str(res.get("reason") or "").startswith("ci_rerun_refused:403"):
        return False
    notice_key = f"{res.get('repo', '')}#{res.get('pr_number', 0)}:{res.get('head_sha', '')}:{res.get('run_id', 0)}"
    if notice_key in st["architect_ci_notices"] or dry_run or architect_notifier is None:
        return False
    architect_notifier({"repo": res.get("repo", ""), "pr_number": res.get("pr_number", 0), "head_sha": res.get("head_sha", ""), "run_id": res.get("run_id", 0), "reason": res["reason"], "event_id": event_id})
    st["architect_ci_notices"][notice_key] = {"event_id": event_id, "ts": datetime.datetime.now(datetime.UTC).isoformat()}
    return True


def dispatch_routine_pr_event(
    event: dict[str, Any], *, assignments: dict[tuple[str, int], RoutinePRTarget], enrolled: dict[str, Any],
    gh_read: GitHubClient, gh_merge: GitHubClient | None, review_runner: Callable[..., dict[str, Any]] | None = None,
    failure_router: Callable[[dict[str, Any]], None] | None = None,
    architect_notifier: Callable[[dict[str, Any]], None] | None = None,
    state_dir: Path, dry_run: bool = False, ci_rerun_client: GitHubClient | None = None,
) -> dict[str, Any]:
    """Dispatch one routine PR event ONLY for explicitly assigned targets with replay dedup and 403 Architect routing."""
    event_id = str(event.get("event_id") or "").strip()
    repo = str(event.get("repo") or "").strip()
    pr_number = int(event.get("pr_number") or 0)
    if not event_id or not repo or pr_number <= 0:
        raise ValueError("invalid_routine_pr_event")
    with _target_lock(state_dir, "_trigger"):
        st = _load_trigger_state(state_dir)
        if event_id in st["processed_events"]:
            return {"ok": True, "action": "duplicate_event_ignored", "reason": "duplicate_event_replay", "event_id": event_id, "repo": repo, "pr_number": pr_number, "reconciler_invoked": False}
        target = assignments.get((repo.lower(), pr_number))
        if target is None:
            return {"ok": True, "action": "ignored", "reason": "unassigned_pr", "event_id": event_id, "repo": repo, "pr_number": pr_number, "reconciler_invoked": False}
        res = reconcile_routine_pr(target, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=review_runner, failure_router=failure_router, state_dir=state_dir, dry_run=dry_run, ci_rerun_client=ci_rerun_client)
        notified = _maybe_notify_architect_ci_403(res, st, event_id, architect_notifier, dry_run=dry_run)
        out = {**res, "event_id": event_id, "reconciler_invoked": True, "architect_ci_notified": notified}
        if not dry_run:
            now = datetime.datetime.now(datetime.UTC).isoformat()
            st["processed_events"][event_id] = {"repo": target.repo, "pr_number": pr_number, "action": res.get("action"), "reason": res.get("reason"), "ts": now}
            st["targets"][f"{target.repo.lower()}#{pr_number}"] = {"event_id": event_id, "head_sha": res.get("head_sha", ""), "action": res.get("action"), "reason": res.get("reason"), "merged": bool(res.get("merged")), "architect_ci_notified": notified, "ts": now}
            _save_trigger_state(state_dir, st)
        return out


def _event_fingerprint_parts(checks: list[dict[str, Any]], reviews: list[dict[str, Any]]) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]]]:
    chk_sig = sorted(
        (str(c.get("name") or ""), int((c.get("app") or {}).get("id") or c.get("app_id") or 0), str(c.get("status") or "").lower(), str(c.get("conclusion") or "").lower(), str(c.get("completed_at") or ""))
        for c in checks if isinstance(c, dict)
    )
    rev_sig = sorted(
        (str((r.get("user") or {}).get("login") or "").lower(), str(r.get("state") or "").upper(), str(r.get("commit_id") or "").lower(), str(r.get("submitted_at") or ""))
        for r in reviews if isinstance(r, dict)
    )
    return chk_sig, rev_sig


def build_pr_event_id(
    target: RoutinePRTarget, pr: dict[str, Any], checks: list[dict[str, Any]], reviews: list[dict[str, Any]],
) -> str:
    """Produce a deterministic state-fingerprint event_id for one assigned PR (no duplicate on unchanged state)."""
    head = str((pr.get("head") or {}).get("sha") or "").strip().lower()
    base = pr.get("base") or {}
    base_sha, base_ref = str(base.get("sha") or "").strip().lower(), str(base.get("ref") or "").strip()
    labels = sorted(str(lb.get("name") or "").strip().lower() for lb in (pr.get("labels") or []) if isinstance(lb, dict))
    chk_sig, rev_sig = _event_fingerprint_parts(checks, reviews)
    blob = json.dumps({"r": target.repo.lower(), "n": target.pr_number, "h": head, "b": base_sha, "br": base_ref, "d": bool(pr.get("draft")), "s": pr.get("state"), "m": bool(pr.get("merged")), "mb": pr.get("mergeable"), "ms": pr.get("mergeable_state"), "l": labels, "c": chk_sig, "v": rev_sig}, sort_keys=True)
    return f"tick:{target.repo.lower()}#{target.pr_number}:{hashlib.sha256(blob.encode('utf-8')).hexdigest()[:16]}"


def run_assigned_routine_tick(
    *, assignments_path: Path | str, enrolled: dict[str, Any], gh_read: GitHubClient, gh_merge: GitHubClient | None,
    review_runner: Callable[..., dict[str, Any]] | None = None, failure_router: Callable[[dict[str, Any]], None] | None = None,
    architect_notifier: Callable[[dict[str, Any]], None] | None = None, state_dir: Path,
    max_targets: int = 10, dry_run: bool = False, ci_rerun_client: GitHubClient | None = None,
) -> dict[str, Any]:
    """Bounded oneshot tick over ONLY explicitly enabled, assigned PRs (empty/missing list -> zero-call no-op)."""
    p = Path(assignments_path)
    assignments = load_routine_assignments(p) if p.is_file() else {}
    if not assignments:
        return {"ok": True, "action": "noop", "reason": "no_enabled_assignments", "processed": 0, "results": []}
    results: list[dict[str, Any]] = []
    for (_, _), target in sorted(assignments.items())[: max(1, int(max_targets))]:
        owner, short = assert_direct_review_repo(target.repo, enrolled)
        pr = gh_read.get_pr(owner, short, target.pr_number)
        head_sha = str((pr.get("head") or {}).get("sha") or "").strip()
        checks = gh_read.list_check_runs(owner, short, head_sha) if len(head_sha) == 40 else []
        reviews = gh_read.list_pr_reviews(owner, short, target.pr_number)
        evt = {"event_id": build_pr_event_id(target, pr, checks, reviews), "repo": target.repo, "pr_number": target.pr_number}
        results.append(dispatch_routine_pr_event(evt, assignments=assignments, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=review_runner, failure_router=failure_router, architect_notifier=architect_notifier, state_dir=state_dir, dry_run=dry_run, ci_rerun_client=ci_rerun_client))
    return {"ok": all(bool(r.get("ok")) or r.get("action") == "held" for r in results), "action": "tick_completed", "processed": len(results), "results": results}


def _parse_routine_cli(argv: list[str] | None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="sov-qa-routine-pr")
    for flag, kw in (
        ("--repo", {"default": ""}), ("--pr", {"type": int, "default": 0}),
        ("--required-ci", {"action": "append", "default": []}), ("--base-ref", {"default": "main"}),
        ("--author-family", {"default": "google", "choices": CANONICAL_FAMILIES}), ("--engineering-owner", {"default": "neon"}),
        ("--enrolled-repos", {"default": str(DEFAULT_ENROLLED_REPOS_PATH)}), ("--github-api", {"default": "https://api.github.com"}),
        ("--github-token-file", {"required": True}), ("--merge-token-file", {"default": ""}), ("--ci-rerun-token-file", {"default": ""}),
        ("--review-bin", {"default": "/usr/local/sbin/sov-qa-review-pr"}), ("--review-github-token-file", {"default": "/etc/sovworks/github_token_review"}),
        ("--review-agent-token-file", {"default": "/etc/sovworks/agent_token_review"}), ("--state-dir", {"default": "/var/lib/sovworks/qa/routine_prs"}),
        ("--use-merge-queue", {"action": "store_true"}), ("--dry-run", {"action": "store_true"}),
        ("--task-key", {"default": ""}), ("--review-profile", {"default": "standard", "choices": ("standard", "synthetic_prototype")}),
        ("--assignments-file", {"default": ""}), ("--event-file", {"default": ""}),
        ("--tick-assigned", {"action": "store_true"}), ("--max-targets", {"type": int, "default": 10}),
        ("--agile-url", {"default": "http://127.0.0.1:18780"}), ("--agile-token-file", {"default": ""}),
    ):
        ap.add_argument(flag, **kw)  # type: ignore[arg-type]
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_routine_cli(argv)
    enrolled = load_direct_review_repos(args.enrolled_repos)
    gh_read = GitHubClient(load_token_file(args.github_token_file), api_base=args.github_api)
    gh_merge = GitHubClient(load_token_file(args.merge_token_file), api_base=args.github_api) if args.merge_token_file else None
    ci_rerun = GitHubClient(load_token_file(args.ci_rerun_token_file), api_base=args.github_api) if args.ci_rerun_token_file else None
    runner = default_review_runner(review_bin=args.review_bin, github_token_file=args.review_github_token_file, agent_token_file=args.review_agent_token_file)
    notifier = agile_architect_ci_notifier(AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url)) if args.agile_token_file else None
    if args.tick_assigned:
        if not args.assignments_file:
            raise SystemExit("--assignments-file is required with --tick-assigned")
        res = run_assigned_routine_tick(assignments_path=args.assignments_file, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=runner, architect_notifier=notifier, state_dir=Path(args.state_dir), max_targets=args.max_targets, dry_run=bool(args.dry_run), ci_rerun_client=ci_rerun)
    elif args.assignments_file or args.event_file:
        if not (args.assignments_file and args.event_file):
            raise SystemExit("both --assignments-file and --event-file are required for event dispatch")
        res = dispatch_routine_pr_event(
            json.loads(Path(args.event_file).read_text(encoding="utf-8")), assignments=load_routine_assignments(args.assignments_file),
            enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=runner, architect_notifier=notifier,
            state_dir=Path(args.state_dir), dry_run=bool(args.dry_run), ci_rerun_client=ci_rerun,
        )
    else:
        res = reconcile_routine_pr(
            RoutinePRTarget(repo=args.repo, pr_number=args.pr, required_ci_checks=tuple(args.required_ci), base_ref=args.base_ref, author_family=args.author_family, engineering_owner=args.engineering_owner, use_merge_queue=bool(args.use_merge_queue), task_key=args.task_key, review_profile=args.review_profile),
            enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=runner,
            state_dir=Path(args.state_dir) if args.state_dir else None, dry_run=bool(args.dry_run), ci_rerun_client=ci_rerun,
        )
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
