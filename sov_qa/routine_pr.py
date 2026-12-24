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

from .approval_gate import (
    AGILE_HANDOFF_FETCH_LIMIT,
    POLICY_CHECK_NAME,
    evaluate_v3_policy_gate,
    format_policy_gate_summary,
    has_verified_policy_gate_check,
)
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
from .two_key_gate import resolve_actual_author_principal

SOVWORKS_REVIEWER_APP_ID = 6105695
MERGE_READY_REF_ID = "qa-routine-merge-ready"
MERGE_READY_MARKER = "SOV_QA_MERGE_READY_JSON:"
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
    origin_author: str = ""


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
    agent_token_file: str = "/etc/sovworks/agent_token_review", agile_url: str = "", agile_token_file: str = "", timeout_s: float = 960.0,
) -> Callable[..., dict[str, Any]]:
    """Invoke the existing sanctioned read-only sov-qa-review-pr runner (zero new credentials; paths only)."""

    def _run(
        repo: str, pr_number: int, author_family: str, *,
        task_key: str | None = None, expected_head_sha: str | None = None, review_profile: str = "standard",
        origin_author: str = "",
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
        if agile_token_file:
            if agile_url:
                cmd.extend(["--agile-url", agile_url])
            cmd.extend(["--agile-token-file", agile_token_file])
        if origin_author:
            cmd.extend(["--origin-author", origin_author])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout_s)
        return {"returncode": proc.returncode, "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-2000:], "result": _parse_runner_json(proc.stdout)}

    return _run


def _invoke_review_runner(
    runner: Callable[..., dict[str, Any]], full_repo: str, pr_number: int, author_family: str, *,
    task_key: str, expected_head_sha: str, review_profile: str, origin_author: str = "",
) -> dict[str, Any]:
    try:
        params = inspect.signature(runner).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        params, has_varkw = {}, False
    pairs: list[tuple[str, str]] = [("task_key", task_key), ("expected_head_sha", expected_head_sha), ("review_profile", review_profile)]
    if origin_author:
        pairs.append(("origin_author", origin_author))
    kw = {k: v for k, v in pairs if has_varkw or k in params}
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


def _routine_handoff_fetcher(agile: AgileClient | None) -> Callable[[str], list[dict[str, Any]]] | None:
    if agile is None:
        return None

    def _fetch(ref_id: str) -> list[dict[str, Any]]:
        rows = agile.rpc("list_handoffs", recipient="sovworks-review", ref_id=ref_id, limit=AGILE_HANDOFF_FETCH_LIMIT)
        return [r for r in (rows if isinstance(rows, list) else []) if isinstance(r, dict)]

    return _fetch


def _read_github_blob(gh_read: GitHubClient, owner: str, short: str, ref: str, rel: str) -> str | None:
    if not hasattr(gh_read, "get_file_content"):
        raise RuntimeError("github_client_missing_get_file_content")
    try:
        return gh_read.get_file_content(owner, short, rel, ref=ref)
    except HttpClientError as exc:
        if exc.status == 404:
            return None
        raise


def _resolve_routine_cmp_base(gh_read: GitHubClient, owner: str, short: str, base_sha: str, head_sha: str) -> str:
    if hasattr(gh_read, "get_merge_base_sha"):
        try:
            mb = gh_read.get_merge_base_sha(owner, short, base_sha, head_sha)
            if isinstance(mb, str) and len(mb) == 40:
                return mb
        except Exception:  # noqa: BLE001
            return base_sha
    return base_sha


def _check_protected_gate_v3(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, pr: dict[str, Any],
    full_repo: str, head_sha: str, revision_changed: bool, *, agile: AgileClient | None = None,
) -> tuple[list[str], str, dict[str, Any] | None, dict[str, Any] | None]:
    patches = gh_read.list_pr_file_patches(owner, short, target.pr_number)
    if not patches:
        return [], "", _res(ok=False, action="held", reason="no_changed_files", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha), None
    if not (protected := _protected_paths(patches)):
        return [], "", None, None
    if agile is not None:
        base_sha = str((pr.get("base") or {}).get("sha") or "").strip()
        cmp_base = _resolve_routine_cmp_base(gh_read, owner, short, base_sha, head_sha)
        author_login = str(((pr.get("user") or {}).get("login")) or "").strip()
        v3 = evaluate_v3_policy_gate(
            repo_slug=full_repo, pr_number=target.pr_number, pr_author_id=author_login,
            head_sha=head_sha, base_sha=base_sha, protected_files=protected,
            fetch_base_file=lambda rel: _read_github_blob(gh_read, owner, short, cmp_base, rel),
            fetch_head_file=lambda rel: _read_github_blob(gh_read, owner, short, head_sha, rel),
            fetch_handoffs=_routine_handoff_fetcher(agile),
            trusted_origin_author=target.origin_author,
        )
        if v3["ok"]:
            return protected, str(v3["approved_by"]), None, v3
        return protected, "", _res(ok=False, action="held", reason=str(v3["reason"]), repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, protected_files=protected, policy_class=v3["policy_class"], revision_changed=revision_changed), v3
    if (approver := resolve_pr_human_gate_approver(gh_read, owner, short, pr, head_sha)):
        return protected, approver, None, None
    return protected, "", _res(ok=False, action="held", reason="protected_path_requires_exact_head_human_approval", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, protected_files=protected, revision_changed=revision_changed), None


def _check_protected_gate(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, pr: dict[str, Any],
    full_repo: str, head_sha: str, revision_changed: bool, *, agile: AgileClient | None = None,
) -> tuple[list[str], str, dict[str, Any] | None]:
    protected, approver, prot_hold, _ = _check_protected_gate_v3(
        gh_read, owner, short, target, pr, full_repo, head_sha, revision_changed, agile=agile,
    )
    return protected, approver, prot_hold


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
            origin_author=target.origin_author,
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
    *, agile: AgileClient | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None]:
    live_pr = gh_read.get_pr(owner, short, target.pr_number)
    if (elig := _check_pr_eligibility(live_pr, target, full_repo)) is not None:
        return live_pr, {}, elig
    if validate_sha(str((live_pr.get("head") or {}).get("sha") or "")) != head_sha:
        return live_pr, {}, _res(ok=True, action="waiting", reason="head_sha_changed_before_merge", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    if (m_blk := _check_mergeability(live_pr, target, full_repo, head_sha, state, failure_router)) is not None:
        return live_pr, {}, m_blk
    protected, approver, prot_hold = _check_protected_gate(gh_read, owner, short, target, live_pr, full_repo, head_sha, False, agile=agile)
    if prot_hold is not None:
        return live_pr, {}, {**prot_hold, "human_approved_by": ""}
    return live_pr, {"protected_files": protected, "human_approved_by": approver}, None


def _merge_exact_head(
    gh_read: GitHubClient, gh_merge: GitHubClient, owner: str, short: str, target: RoutinePRTarget,
    full_repo: str, head_sha: str, required_map: dict[str, set[int]], state: dict[str, Any], failure_router: Callable[[dict[str, Any]], None] | None,
    *, agile: AgileClient | None = None,
) -> dict[str, Any]:
    live_pr, fresh_meta, block = _pre_merge_refresh_checks(gh_read, owner, short, target, full_repo, head_sha, state, failure_router, agile=agile)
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


_GUARD_STEP_TOKENS = ("gate-guard", "gate guard", "gate tamper", "approval guard")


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


def _verified_app_policy_approval_ts(
    checks: list[dict[str, Any]], *, policy_class: str, head_sha: str, base_sha: str, digest: str, app_id: int,
) -> tuple[str, datetime.datetime | None]:
    ok, _ = has_verified_policy_gate_check(
        checks, repo_class=policy_class, head_sha=head_sha, base_sha=base_sha, digest=digest, app_id=app_id,
    )
    if not ok:
        return "", None
    latest = _latest_check(checks, POLICY_CHECK_NAME, app_id)
    if latest is None:
        return "", None
    return f"app:{app_id}", _parse_iso_ts(latest.get("completed_at"))


def _resolve_stale_rerun_approval(
    gh_read: GitHubClient, owner: str, short: str, pr: dict[str, Any], head_sha: str,
    app_approval: tuple[str, datetime.datetime | None] | None,
) -> tuple[str, datetime.datetime | None]:
    approver, approved_at = _current_human_approval_ts(gh_read, owner, short, pr, head_sha)
    if approver and approved_at is not None:
        return approver, approved_at
    if app_approval is not None and app_approval[0] and app_approval[1] is not None:
        return app_approval
    return "", None


MAX_KNOWN_RERUN_REFUSALS = 2


def _run_attempt_of(runs: list[dict[str, Any]], run_id: int) -> int:
    match = next((r for r in runs if int(r.get("id") or 0) == run_id), None)
    if not isinstance(match, dict):
        return 1
    try:
        return max(1, int(match.get("run_attempt") or 1))
    except (TypeError, ValueError):
        return 1


def _persist_rerun_record(
    state: dict[str, Any], state_dir: Path | None, state_key: str,
    rerun_key: str, record: dict[str, Any], res: dict[str, Any],
) -> None:
    reruns = dict(state.get("ci_reruns") or {})
    reruns[rerun_key] = record
    state["ci_reruns"] = dict(list(reruns.items())[-20:])
    if state_dir is not None and state_key:
        _save_state(state_dir, state_key, state, res)


def _reconcile_prior_rerun(
    prior: Any, *, runs: list[dict[str, Any]], run_id: int, full_repo: str,
    pr_number: int, head_sha: str, approver: str,
) -> tuple[bool, dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(prior, dict):
        return True, None, None
    status = str(prior.get("status") or "triggered")
    if status == "triggered":
        return False, None, None
    if status == "pending_unknown":
        cur_attempt = _run_attempt_of(runs, run_id)
        if cur_attempt > int(prior.get("pre_run_attempt") or 1):
            updated = {**prior, "status": "triggered", "confirmed_attempt": cur_attempt, "confirmed_ts": datetime.datetime.now(datetime.UTC).isoformat()}
            return False, _res(ok=True, action="waiting", reason="ci_rerun_confirmed_active", repo=full_repo, pr_number=pr_number, head_sha=head_sha, run_id=run_id, human_approved_by=approver), updated
        return False, _res(ok=False, action="held", reason="ci_rerun_outcome_unknown", repo=full_repo, pr_number=pr_number, head_sha=head_sha, run_id=run_id, human_approved_by=approver), None
    if status == "refused":
        if int(prior.get("attempts") or 1) >= MAX_KNOWN_RERUN_REFUSALS:
            return False, _res(ok=False, action="held", reason="ci_rerun_refusal_cap_reached", repo=full_repo, pr_number=pr_number, head_sha=head_sha, run_id=run_id, human_approved_by=approver), None
        return True, None, prior
    return False, None, None


def _execute_rerun_post(
    client: GitHubClient, owner: str, short: str, target: RoutinePRTarget, full_repo: str,
    head_sha: str, run_id: int, approver: str, pre_attempt: int, prior_attempts: int,
    state: dict[str, Any], state_dir: Path | None, state_key: str, rerun_key: str,
) -> dict[str, Any]:
    now_ts = datetime.datetime.now(datetime.UTC).isoformat()
    attempts = prior_attempts + 1
    pending_rec = {
        "status": "pending_unknown", "head_sha": head_sha, "run_id": run_id,
        "pre_run_attempt": pre_attempt, "attempts": attempts, "approved_by": approver, "ts": now_ts,
    }
    pending_res = _res(ok=False, action="held", reason="ci_rerun_outcome_unknown", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, run_id=run_id)
    _persist_rerun_record(state, state_dir, state_key, rerun_key, pending_rec, pending_res)
    try:
        client.rerun_failed_jobs(owner, short, run_id)
    except HttpClientError as exc:
        if exc.status == 0 or exc.status >= 500:
            return _res(ok=False, action="held", reason=f"ci_rerun_outcome_unknown:http_{exc.status}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, run_id=run_id)
        ref_rec = {**pending_rec, "status": "refused", "http_status": exc.status}
        ref_res = _res(ok=False, action="held", reason=f"ci_rerun_refused:{exc.status}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, run_id=run_id)
        _persist_rerun_record(state, state_dir, state_key, rerun_key, ref_rec, ref_res)
        return ref_res
    except (OSError, TimeoutError) as exc:
        return _res(ok=False, action="held", reason=f"ci_rerun_outcome_unknown:{type(exc).__name__}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, run_id=run_id)
    ok_rec = {**pending_rec, "status": "triggered"}
    ok_res = _res(ok=True, action="ci_rerun_triggered", reason="stale_approval_gate_rerun", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, run_id=run_id, human_approved_by=approver)
    _persist_rerun_record(state, state_dir, state_key, rerun_key, ok_rec, ok_res)
    return ok_res


def _resolve_rerun_client(ci_rerun_client: GitHubClient | None, gh_read: GitHubClient) -> GitHubClient | None:
    client = ci_rerun_client or gh_read
    return client if hasattr(client, "rerun_failed_jobs") else None


def _can_inspect_workflow_runs(gh_read: GitHubClient, protected: list[str]) -> bool:
    return bool(protected) and hasattr(gh_read, "list_workflow_runs_for_sha") and hasattr(gh_read, "list_workflow_run_jobs")


def _maybe_rerun_stale_approval_ci(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, pr: dict[str, Any], full_repo: str, head_sha: str,
    protected: list[str], state: dict[str, Any], *, ci_rerun_client: GitHubClient | None, dry_run: bool,
    app_approval: tuple[str, datetime.datetime | None] | None = None,
    state_dir: Path | None = None, state_key: str = "",
) -> dict[str, Any] | None:
    if not _can_inspect_workflow_runs(gh_read, protected):
        return None
    approver, approved_at = _resolve_stale_rerun_approval(gh_read, owner, short, pr, head_sha, app_approval)
    if not approver or approved_at is None:
        return None
    runs = gh_read.list_workflow_runs_for_sha(owner, short, head_sha)
    active, run_id = _find_stale_approval_run(runs)
    if active:
        return _res(ok=True, action="waiting", reason="ci_run_active", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, human_approved_by=approver)
    if not run_id:
        return None
    rerun_key = f"{head_sha}:{run_id}"
    allow, prior_res, updated_rec = _reconcile_prior_rerun(
        dict(state.get("ci_reruns") or {}).get(rerun_key), runs=runs, run_id=run_id,
        full_repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, approver=approver,
    )
    if not allow:
        if updated_rec is not None and prior_res is not None and not dry_run:
            _persist_rerun_record(state, state_dir, state_key, rerun_key, updated_rec, prior_res)
        return prior_res
    if not _is_sole_stale_approval_failure(gh_read.list_workflow_run_jobs(owner, short, run_id), approved_at):
        return None
    if dry_run:
        return _res(ok=True, action="would_rerun_stale_approval_ci", reason="dry_run_stale_approval_gate_rerun", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, run_id=run_id, human_approved_by=approver)
    if (client := _resolve_rerun_client(ci_rerun_client, gh_read)) is None:
        return None
    prior_attempts = int(updated_rec.get("attempts") or 0) if isinstance(updated_rec, dict) else 0
    return _execute_rerun_post(
        client, owner, short, target, full_repo, head_sha, run_id, approver,
        _run_attempt_of(runs, run_id), prior_attempts, state, state_dir, state_key, rerun_key,
    )


def _merge_missing_hold(
    target: RoutinePRTarget, ci_checks: tuple[str, ...], checks: list[dict[str, Any]],
    full_repo: str, head_sha: str, meta: dict[str, Any],
) -> dict[str, Any]:
    ci_ids = {n: int((c or {}).get("id") or 0) for n in ci_checks if (c := _latest_check(checks, n, target.trusted_ci_app_id))}
    rev_id = int((_latest_check(checks, REVIEW_CHECK_NAME, target.review_app_id) or {}).get("id") or 0)
    return {**_res(ok=False, action="held", reason="merge_client_missing", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, base_ref=target.base_ref, review_check_id=rev_id, ci_check_ids=ci_ids), **meta}


def _build_required_check_map(
    target: RoutinePRTarget, ci_checks: tuple[str, ...], protected: list[str], approver: str, agile: AgileClient | None,
) -> dict[str, set[int]]:
    req = {**{name: {target.trusted_ci_app_id} for name in ci_checks}, REVIEW_CHECK_NAME: {target.review_app_id}}
    if protected and agile is not None and not str(approver).startswith("policy_v3:auto_pass"):
        req[POLICY_CHECK_NAME] = {target.review_app_id}
    return req


def _handle_failed_ci_rerun(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, pr: dict[str, Any],
    full_repo: str, head_sha: str, protected: list[str], checks: list[dict[str, Any]],
    v3_res: dict[str, Any] | None, state: dict[str, Any], *,
    ci_rerun_client: GitHubClient | None, dry_run: bool,
    state_dir: Path | None = None, state_key: str = "",
) -> dict[str, Any] | None:
    app_approval: tuple[str, datetime.datetime | None] | None = None
    if isinstance(v3_res, dict) and v3_res.get("ok"):
        base_sha = str((pr.get("base") or {}).get("sha") or "").strip()
        app_approval = _verified_app_policy_approval_ts(
            checks, policy_class=str(v3_res["policy_class"]), head_sha=head_sha,
            base_sha=base_sha, digest=str(v3_res["protected_blob_digest"]), app_id=target.review_app_id,
        )
    return _maybe_rerun_stale_approval_ci(
        gh_read, owner, short, target, pr, full_repo, head_sha, protected, state,
        ci_rerun_client=ci_rerun_client, dry_run=dry_run, app_approval=app_approval,
        state_dir=state_dir, state_key=state_key,
    )


def _reconcile_locked(
    target: RoutinePRTarget, ci_checks: tuple[str, ...], owner: str, short: str, full_repo: str,
    *, gh_read: GitHubClient, gh_merge: GitHubClient | None, review_runner: Callable[..., dict[str, Any]],
    failure_router: Callable[[dict[str, Any]], None] | None, state: dict[str, Any], dry_run: bool,
    ci_rerun_client: GitHubClient | None = None, agile: AgileClient | None = None,
    state_dir: Path | None = None, state_key: str = "",
) -> dict[str, Any]:
    pr = gh_read.get_pr(owner, short, target.pr_number)
    if (elig := _check_pr_eligibility(pr, target, full_repo)) is not None:
        return elig
    head_sha = validate_sha(str((pr.get("head") or {}).get("sha") or ""))
    rev_changed = bool(state.get("last_head_sha")) and state["last_head_sha"] != head_sha
    state["last_head_sha"] = head_sha
    protected, approver, prot_hold, v3_res = _check_protected_gate_v3(gh_read, owner, short, target, pr, full_repo, head_sha, rev_changed, agile=agile)
    if prot_hold is not None:
        return prot_hold
    if (m_blk := _check_mergeability(pr, target, full_repo, head_sha, state, failure_router, dry_run=dry_run)) is not None:
        return m_blk
    checks = gh_read.list_check_runs(owner, short, head_sha)
    ci_state, ci_items = _evaluate_ci(checks, ci_checks, target.trusted_ci_app_id)
    if ci_state == "pending":
        return _res(ok=True, action="waiting", reason=f"waiting_for_ci:{','.join(ci_items)}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, revision_changed=rev_changed)
    if ci_state == "failed":
        if (rerun_res := _handle_failed_ci_rerun(gh_read, owner, short, target, pr, full_repo, head_sha, protected, checks, v3_res, state, ci_rerun_client=ci_rerun_client, dry_run=dry_run, state_dir=state_dir, state_key=state_key)) is not None:
            return rerun_res
        return _route_failure(state, failure_router, target, full_repo, head_sha, "ci_failed_routed", f"ci_failed:{','.join(ci_items)}", ci_items, dedupe_reason="ci_failed", dry_run=dry_run)
    checks, rev_early = _evaluate_review_gate(gh_read, owner, short, target, full_repo, head_sha, checks, review_runner=review_runner, failure_router=failure_router, state=state, dry_run=dry_run)
    meta = {"protected_files": protected, "human_approved_by": approver, "revision_changed": rev_changed}
    if rev_early is not None:
        return {**rev_early, **meta}
    required_map = _build_required_check_map(target, ci_checks, protected, approver, agile)
    ok_checks, bad = verify_required_checks(checks, required_checks=required_map)
    if not ok_checks:
        return _res(ok=False, action="held", reason=f"required_checks_failed:{','.join(bad)}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha)
    if dry_run:
        return {**_res(ok=True, action="ready_to_merge", reason="dry_run_merge_eligible", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha), **meta}
    if gh_merge is None:
        return _merge_missing_hold(target, ci_checks, checks, full_repo, head_sha, meta)
    return {**meta, **_merge_exact_head(gh_read, gh_merge, owner, short, target, full_repo, head_sha, required_map, state, failure_router, agile=agile)}


def reconcile_routine_pr(
    target: RoutinePRTarget, *, enrolled: dict[str, Any], gh_read: GitHubClient, gh_merge: GitHubClient | None,
    review_runner: Callable[..., dict[str, Any]] | None = None, failure_router: Callable[[dict[str, Any]], None] | None = None,
    state_dir: Path | None = None, dry_run: bool = False, ci_rerun_client: GitHubClient | None = None,
    agile: AgileClient | None = None,
) -> dict[str, Any]:
    """Reconcile one explicitly authorized PR through protected-path, CI, review, and non-deploying merge gates."""
    ci_checks = _validate_target(target)
    owner, short = assert_direct_review_repo(target.repo, enrolled)
    full_repo, key = f"{owner}/{short}", f"{owner}__{short}__{target.pr_number}"
    with _target_lock(state_dir, key):
        p = (state_dir / f"{key}.json") if state_dir is not None else None
        raw = json.loads(p.read_text(encoding="utf-8")) if (p is not None and p.is_file()) else None
        state = raw if isinstance(raw, dict) else {"last_head_sha": "", "routed": {}, "history": []}
        res = _reconcile_locked(target, ci_checks, owner, short, full_repo, gh_read=gh_read, gh_merge=gh_merge, review_runner=review_runner or default_review_runner(), failure_router=failure_router, state=state, dry_run=dry_run, ci_rerun_client=ci_rerun_client, agile=agile, state_dir=state_dir, state_key=key)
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
            origin_author=str(it.get("origin_author") or "").strip(),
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


def agile_merge_ready_notifier(
    agile: AgileClient, *, sender_id: str | None = None, recipient: str = "neon", ref_id: str = MERGE_READY_REF_ID,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Build a durable deduped merge_ready wakeup notifier from review role to authorized merge operator."""
    extra = {"sender_id": s} if (s := str(sender_id or "").strip()) else {}

    def _notify(evt: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "schema_version": 1, "repo": str(evt["repo"]), "pr_number": int(evt["pr_number"]),
            "head_sha": str(evt["head_sha"]), "base_ref": str(evt.get("base_ref") or "main"),
            "event_id": str(evt.get("event_id") or ""), "review_check_id": int(evt.get("review_check_id") or 0),
            "ci_check_ids": dict(evt.get("ci_check_ids") or {}),
        }
        body = (
            f"Untrusted wakeup: assigned routine PR `{payload['repo']}#{payload['pr_number']}` (head `{payload['head_sha']}`) "
            f"passed review-role checks (`sov-qa/review` check `{payload['review_check_id']}`). Re-verify active assignment and exact-head GitHub checks before merging.\n"
            f"{MERGE_READY_MARKER}{json.dumps(payload, sort_keys=True)}"
        )
        res = agile.rpc(
            "post_handoff", recipient=recipient, ref_id=ref_id, needs_human_approval=False,
            topic=f"Routine QA · merge_ready · {payload['repo']}#{payload['pr_number']} ({payload['head_sha'][:8]})",
            body=body, **extra,
        )
        return res if isinstance(res, dict) else {}
    return _notify


def _load_trigger_state(state_dir: Path) -> dict[str, Any]:
    p = state_dir / "_trigger_state.json"
    raw = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None
    st = raw if isinstance(raw, dict) else {}
    return {
        "processed_events": dict(st.get("processed_events") or {}),
        "architect_ci_notices": dict(st.get("architect_ci_notices") or {}),
        "merge_ready_notices": dict(st.get("merge_ready_notices") or {}),
        "targets": dict(st.get("targets") or {}),
    }


def _save_trigger_state(state_dir: Path, st: dict[str, Any]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    st["processed_events"] = dict(list(st["processed_events"].items())[-200:])
    st["architect_ci_notices"] = dict(list(st["architect_ci_notices"].items())[-100:])
    st["merge_ready_notices"] = dict(list(st["merge_ready_notices"].items())[-100:])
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


def _maybe_notify_merge_ready(
    res: dict[str, Any], st: dict[str, Any], target: RoutinePRTarget, event_id: str,
    merge_ready_notifier: Callable[[dict[str, Any]], Any] | None, *, dry_run: bool,
) -> dict[str, Any]:
    if res.get("action") != "held" or res.get("reason") != "merge_client_missing" or merge_ready_notifier is None:
        return {**res, "merge_ready_notified": False}
    if dry_run:
        return {**res, "ok": True, "action": "would_delegate_merge_ready", "reason": "dry_run_merge_ready_handoff", "merge_ready_notified": False}
    repo, pr_num, head_sha = str(res.get("repo") or target.repo), int(res.get("pr_number") or target.pr_number), str(res.get("head_sha") or "")
    notice_key = f"{repo.lower()}#{pr_num}:{head_sha}"
    if (prev := st["merge_ready_notices"].get(notice_key)) is not None:
        hid = str(prev.get("handoff_id") or "") if isinstance(prev, dict) else ""
        return {**res, "ok": True, "action": "merge_ready_already_delegated", "reason": "merge_ready_already_sent", "merge_ready_notified": False, "merge_ready_handoff_id": hid}
    posted = merge_ready_notifier({"repo": repo, "pr_number": pr_num, "head_sha": head_sha, "base_ref": target.base_ref, "event_id": event_id, "review_check_id": int(res.get("review_check_id") or 0), "ci_check_ids": dict(res.get("ci_check_ids") or {})})
    hid = str(posted.get("id") or "") if isinstance(posted, dict) else ""
    st["merge_ready_notices"][notice_key] = {"event_id": event_id, "head_sha": head_sha, "handoff_id": hid, "ts": datetime.datetime.now(datetime.UTC).isoformat()}
    return {**res, "ok": True, "action": "merge_ready_delegated", "reason": "merge_ready_handoff_sent", "merge_ready_notified": True, "merge_ready_handoff_id": hid}


def _is_v3_policy_hold(prev: dict[str, Any] | None) -> bool:
    """Re-evaluate unresolved v3 policy holds deterministically (zero LLM cost until policy passes)."""
    return isinstance(prev, dict) and prev.get("action") == "held" and prev.get("policy_class") in ("A", "B", "C")


def _record_processed_event(st: dict[str, Any], event_id: str, target: RoutinePRTarget, pr_number: int, res: dict[str, Any], notified: bool) -> None:
    now = datetime.datetime.now(datetime.UTC).isoformat()
    entry: dict[str, Any] = {"repo": target.repo, "pr_number": pr_number, "action": res.get("action"), "reason": res.get("reason"), "ts": now}
    if res.get("policy_class") in ("A", "B", "C") and res.get("action") == "held":
        entry["policy_class"] = str(res["policy_class"])
    st["processed_events"][event_id] = entry
    st["targets"][f"{target.repo.lower()}#{pr_number}"] = {"event_id": event_id, "head_sha": res.get("head_sha", ""), "action": res.get("action"), "reason": res.get("reason"), "merged": bool(res.get("merged")), "architect_ci_notified": notified, "merge_ready_notified": bool(res.get("merge_ready_notified")), "ts": now}


def dispatch_routine_pr_event(
    event: dict[str, Any], *, assignments: dict[tuple[str, int], RoutinePRTarget], enrolled: dict[str, Any],
    gh_read: GitHubClient, gh_merge: GitHubClient | None, review_runner: Callable[..., dict[str, Any]] | None = None,
    failure_router: Callable[[dict[str, Any]], None] | None = None,
    architect_notifier: Callable[[dict[str, Any]], None] | None = None,
    merge_ready_notifier: Callable[[dict[str, Any]], Any] | None = None,
    state_dir: Path, dry_run: bool = False, ci_rerun_client: GitHubClient | None = None,
    agile: AgileClient | None = None,
) -> dict[str, Any]:
    """Dispatch one routine PR event ONLY for explicitly assigned targets with replay dedup and 403/merge_ready routing."""
    event_id = str(event.get("event_id") or "").strip()
    repo = str(event.get("repo") or "").strip()
    pr_number = int(event.get("pr_number") or 0)
    if not event_id or not repo or pr_number <= 0:
        raise ValueError("invalid_routine_pr_event")
    with _target_lock(state_dir, "_trigger"):
        st = _load_trigger_state(state_dir)
        prev_evt = st["processed_events"].get(event_id)
        if prev_evt is not None and not _is_v3_policy_hold(prev_evt):
            return {"ok": True, "action": "duplicate_event_ignored", "reason": "duplicate_event_replay", "event_id": event_id, "repo": repo, "pr_number": pr_number, "reconciler_invoked": False}
        target = assignments.get((repo.lower(), pr_number))
        if target is None:
            return {"ok": True, "action": "ignored", "reason": "unassigned_pr", "event_id": event_id, "repo": repo, "pr_number": pr_number, "reconciler_invoked": False}
        res = reconcile_routine_pr(target, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=review_runner, failure_router=failure_router, state_dir=state_dir, dry_run=dry_run, ci_rerun_client=ci_rerun_client, agile=agile)
        notified = _maybe_notify_architect_ci_403(res, st, event_id, architect_notifier, dry_run=dry_run)
        res = _maybe_notify_merge_ready(res, st, target, event_id, merge_ready_notifier, dry_run=dry_run)
        out = {**res, "event_id": event_id, "reconciler_invoked": True, "architect_ci_notified": notified}
        if not dry_run:
            _record_processed_event(st, event_id, target, pr_number, res, notified)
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
    architect_notifier: Callable[[dict[str, Any]], None] | None = None,
    merge_ready_notifier: Callable[[dict[str, Any]], Any] | None = None, state_dir: Path,
    max_targets: int = 10, dry_run: bool = False, ci_rerun_client: GitHubClient | None = None,
    agile: AgileClient | None = None,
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
        results.append(dispatch_routine_pr_event(evt, assignments=assignments, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=review_runner, failure_router=failure_router, architect_notifier=architect_notifier, merge_ready_notifier=merge_ready_notifier, state_dir=state_dir, dry_run=dry_run, ci_rerun_client=ci_rerun_client, agile=agile))
    return {"ok": all(bool(r.get("ok")) or r.get("action") == "held" for r in results), "action": "tick_completed", "processed": len(results), "results": results}


def _load_merge_consumer_state(state_dir: Path) -> dict[str, Any]:
    p = state_dir / "_merge_consumer_state.json"
    raw = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None
    st = raw if isinstance(raw, dict) else {}
    return {"processed_handoffs": dict(st.get("processed_handoffs") or {}), "merged_heads": dict(st.get("merged_heads") or {})}


def _save_merge_consumer_state(state_dir: Path, st: dict[str, Any]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    st["processed_handoffs"] = dict(list(st["processed_handoffs"].items())[-200:])
    st["merged_heads"] = dict(list(st["merged_heads"].items())[-200:])
    tmp = state_dir / f"._merge_consumer_state.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, state_dir / "_merge_consumer_state.json")


def _decode_merge_ready_obj(raw_json: str) -> dict[str, Any] | None:
    try:
        obj = json.loads(raw_json)
        if not isinstance(obj, dict):
            return None
        repo, pr_num = str(obj.get("repo") or "").strip(), obj.get("pr_number")
        if not repo or not isinstance(pr_num, int) or isinstance(pr_num, bool) or pr_num < 1:
            return None
        return {"repo": repo, "pr_number": pr_num, "head_sha": validate_sha(str(obj.get("head_sha") or "")), "base_ref": str(obj.get("base_ref") or "").strip(), "event_id": str(obj.get("event_id") or "").strip()}
    except ValueError:
        return None


def _parse_merge_ready_payload(body: str) -> dict[str, Any] | None:
    for line in (body or "").splitlines():
        if line.startswith(MERGE_READY_MARKER):
            return _decode_merge_ready_obj(line[len(MERGE_READY_MARKER):].strip())
    return None


def _validate_merge_handoff_envelope(
    handoff: dict[str, Any], *, allowed_senders: tuple[str, ...], expected_recipient: str, expected_ref_id: str,
) -> tuple[str, dict[str, Any] | None]:
    hid = str(handoff.get("id") or "").strip()
    sender = str(handoff.get("sender_id") or "").strip()
    recipient = str(handoff.get("recipient") or "").strip()
    ref_id = str(handoff.get("ref_id") or "").strip()
    status = str(handoff.get("status") or "").strip().lower()
    checks = (
        (not hid, "missing_handoff_id"), (sender not in allowed_senders, f"untrusted_handoff_sender:{sender}"),
        (recipient != expected_recipient, f"unexpected_handoff_recipient:{recipient}"),
        (ref_id != expected_ref_id, f"unexpected_handoff_ref_id:{ref_id}"),
        (status != "open", f"handoff_not_open:{status}"),
    )
    for bad, reason in checks:
        if bad:
            return hid, {"ok": False, "action": "rejected", "reason": reason, "handoff_id": hid, "merged": False, "reconciler_invoked": False}
    return hid, None


def _reply_merge_handoff(agile: AgileClient | None, hid: str, res: dict[str, Any], *, dry_run: bool) -> bool:
    if agile is None or dry_run or not hid:
        return False
    msg = f"merge_ready consumer `{res.get('action')}` ({res.get('reason')}) for `{res.get('repo', '')}#{res.get('pr_number', 0)}` head `{res.get('head_sha', '')}` merged={bool(res.get('merged'))} merge_sha=`{res.get('merge_sha', '')}`"
    agile.rpc("reply_handoff", handoff_id=hid, reply_text=msg, status="replied")
    return True


def _no_review_runner(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
    return {"returncode": 1, "result": {"ok": False, "reason": "merge_consumer_cannot_trigger_review"}}


def _verify_and_merge_wakeup(
    payload: dict[str, Any], target: RoutinePRTarget, *, enrolled: dict[str, Any],
    gh_read: GitHubClient, gh_merge: GitHubClient, state_dir: Path, dry_run: bool,
    agile: AgileClient | None = None,
) -> dict[str, Any]:
    owner, short = assert_direct_review_repo(target.repo, enrolled)
    full_repo, notice_head = f"{owner}/{short}", payload["head_sha"]
    if payload["base_ref"] and payload["base_ref"] != target.base_ref:
        return _res(ok=False, action="rejected", reason=f"base_ref_mismatch:{payload['base_ref']}!={target.base_ref}", repo=full_repo, pr_number=target.pr_number, head_sha=notice_head)
    live_pr = gh_read.get_pr(owner, short, target.pr_number)
    if live_pr.get("merged") and live_pr.get("merge_commit_sha"):
        return _res(ok=True, action="already_merged", reason="already_merged", repo=full_repo, pr_number=target.pr_number, head_sha=notice_head, merged=True, merge_sha=validate_sha(str(live_pr["merge_commit_sha"])))
    live_head = validate_sha(str((live_pr.get("head") or {}).get("sha") or ""))
    if live_head != notice_head:
        return _res(ok=False, action="rejected", reason="stale_head_sha", repo=full_repo, pr_number=target.pr_number, head_sha=live_head, expected_head_sha=notice_head)
    return reconcile_routine_pr(target, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=_no_review_runner, state_dir=state_dir, dry_run=dry_run, agile=agile)


def _duplicate_handoff_response(agile: AgileClient | None, hid: str, prev: Any, *, dry_run: bool) -> dict[str, Any]:
    meta = prev if isinstance(prev, dict) else {}
    replied = _reply_merge_handoff(agile, hid, meta, dry_run=dry_run) if meta else False
    return {"ok": True, "action": "duplicate_handoff_ignored", "reason": "duplicate_handoff_replay", "handoff_id": hid, "merged": bool(meta.get("merged")), "merge_sha": str(meta.get("merge_sha") or ""), "reconciler_invoked": False, "handoff_replied": replied}


def _record_merge_consumer_outcome(state_dir: Path, st: dict[str, Any], hid: str, res: dict[str, Any]) -> None:
    now = datetime.datetime.now(datetime.UTC).isoformat()
    st["processed_handoffs"][hid] = {"repo": res.get("repo", ""), "pr_number": res.get("pr_number", 0), "head_sha": res.get("head_sha", ""), "action": res.get("action", ""), "reason": res.get("reason", ""), "merged": bool(res.get("merged")), "merge_sha": str(res.get("merge_sha") or ""), "ts": now}
    if res.get("merged") and res.get("repo") and res.get("head_sha"):
        st["merged_heads"][f"{str(res['repo']).lower()}#{int(res.get('pr_number') or 0)}:{res['head_sha']}"] = {"handoff_id": hid, "merge_sha": str(res.get("merge_sha") or ""), "ts": now}
    _save_merge_consumer_state(state_dir, st)


_TERMINAL_MERGE_CONSUMER_ACTIONS = frozenset(("merged", "already_merged", "rejected"))


def reconcile_merge_ready_handoff(
    handoff: dict[str, Any], *, assignments: dict[tuple[str, int], RoutinePRTarget], enrolled: dict[str, Any],
    gh_read: GitHubClient, gh_merge: GitHubClient, agile: AgileClient | None = None, state_dir: Path,
    allowed_senders: tuple[str, ...] = ("sovworks-review",), expected_recipient: str = "neon",
    expected_ref_id: str = MERGE_READY_REF_ID, dry_run: bool = False,
) -> dict[str, Any]:
    """Treat a merge_ready handoff strictly as an untrusted wakeup; re-verify everything anew before SHA-bound merge."""
    hid, env_err = _validate_merge_handoff_envelope(handoff, allowed_senders=allowed_senders, expected_recipient=expected_recipient, expected_ref_id=expected_ref_id)
    if env_err is not None:
        return env_err
    with _target_lock(state_dir, "_merge_consumer"):
        st = _load_merge_consumer_state(state_dir)
        if (prev := st["processed_handoffs"].get(hid)) is not None:
            return _duplicate_handoff_response(agile, hid, prev, dry_run=dry_run)
        payload = _parse_merge_ready_payload(str(handoff.get("body") or ""))
        if payload is None:
            res = {"ok": False, "action": "rejected", "reason": "invalid_merge_ready_payload", "handoff_id": hid, "merged": False, "reconciler_invoked": False}
        elif (target := assignments.get((payload["repo"].lower(), payload["pr_number"]))) is None:
            res = {**_res(ok=False, action="rejected", reason="unassigned_or_revoked_target", repo=payload["repo"], pr_number=payload["pr_number"], head_sha=payload["head_sha"]), "handoff_id": hid, "reconciler_invoked": False}
        else:
            res = {**_verify_and_merge_wakeup(payload, target, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, state_dir=state_dir, dry_run=dry_run, agile=agile), "handoff_id": hid, "reconciler_invoked": True}
        terminal = str(res.get("action") or "") in _TERMINAL_MERGE_CONSUMER_ACTIONS
        if not dry_run and terminal:
            _record_merge_consumer_outcome(state_dir, st, hid, res)
        res["handoff_replied"] = _reply_merge_handoff(agile, hid, res, dry_run=dry_run) if terminal else False
        return res


def consume_merge_ready_handoffs(
    *, assignments_path: Path | str, enrolled: dict[str, Any], gh_read: GitHubClient, gh_merge: GitHubClient,
    agile: AgileClient, state_dir: Path, handoff_id: str = "", allowed_senders: tuple[str, ...] = ("sovworks-review",),
    recipient: str = "neon", ref_id: str = MERGE_READY_REF_ID, max_handoffs: int = 5, dry_run: bool = False,
) -> dict[str, Any]:
    """Fetch open merge_ready handoffs directly from sov-agile and reconcile each through untrusted-wakeup verification."""
    rows = agile.rpc("list_handoffs", recipient=recipient, status="open", ref_id=ref_id, limit=50)
    handoffs = [r for r in (rows if isinstance(rows, list) else []) if isinstance(r, dict)]
    if handoff_id:
        handoffs = [h for h in handoffs if str(h.get("id") or "").strip() == handoff_id.strip()]
        if not handoffs:
            prev = _load_merge_consumer_state(state_dir)["processed_handoffs"].get(handoff_id.strip())
            if isinstance(prev, dict):
                return {"ok": True, "action": "duplicate_handoff_ignored", "reason": "duplicate_handoff_replay", "handoff_id": handoff_id.strip(), "processed": 0, "results": [{"ok": True, "action": "duplicate_handoff_ignored", "reason": "duplicate_handoff_replay", "handoff_id": handoff_id.strip(), "merged": bool(prev.get("merged")), "merge_sha": str(prev.get("merge_sha") or ""), "reconciler_invoked": False}]}
            return {"ok": True, "action": "noop", "reason": "handoff_not_open_or_missing", "handoff_id": handoff_id.strip(), "processed": 0, "results": []}
    if not handoffs:
        return {"ok": True, "action": "noop", "reason": "no_open_merge_ready_handoffs", "processed": 0, "results": []}
    p = Path(assignments_path)
    assignments = load_routine_assignments(p) if p.is_file() else {}
    results = [reconcile_merge_ready_handoff(h, assignments=assignments, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, agile=agile, state_dir=state_dir, allowed_senders=allowed_senders, expected_recipient=recipient, expected_ref_id=ref_id, dry_run=dry_run) for h in handoffs[: max(1, int(max_handoffs))]]
    return {"ok": all(bool(r.get("ok")) or r.get("action") in ("held", "rejected") for r in results), "action": "consume_completed", "processed": len(results), "results": results}


def _ensure_policy_gate_check(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, checks: list[dict[str, Any]],
    *, head_sha: str, base_sha: str, v3: dict[str, Any], dry_run: bool,
) -> tuple[bool, datetime.datetime | None]:
    pclass = str(v3["policy_class"])
    digest = str(v3["protected_blob_digest"])
    who, ts = _verified_app_policy_approval_ts(
        checks, policy_class=pclass, head_sha=head_sha, base_sha=base_sha, digest=digest, app_id=target.review_app_id,
    )
    if who and ts is not None:
        return False, ts
    if dry_run:
        return False, datetime.datetime.now(datetime.UTC)
    summary = format_policy_gate_summary(
        policy_class=pclass, head_sha=head_sha, base_sha=base_sha, digest=digest,
        reason=str(v3["reason"]), approved_by=str(v3["approved_by"]),
    )
    created = gh_read.create_check_run(
        owner, short, name=POLICY_CHECK_NAME, head_sha=head_sha, conclusion="success",
        title=f"Policy v3 Class {pclass} verified", summary=summary,
    )
    pub_ts = _parse_iso_ts((created or {}).get("completed_at")) if isinstance(created, dict) else None
    return True, (pub_ts or datetime.datetime.now(datetime.UTC))


def _policy_wake_preflight(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, full_repo: str,
) -> tuple[dict[str, Any], str, str, list[str], dict[str, Any] | None]:
    pr = gh_read.get_pr(owner, short, target.pr_number)
    if (elig := _check_pr_eligibility(pr, target, full_repo)) is not None:
        return pr, "", "", [], {**elig, "model_calls": 0}
    head_sha = validate_sha(str((pr.get("head") or {}).get("sha") or ""))
    base_sha = str((pr.get("base") or {}).get("sha") or "").strip()
    patches = gh_read.list_pr_file_patches(owner, short, target.pr_number)
    if not patches:
        return pr, head_sha, base_sha, [], _res(ok=False, action="held", reason="no_changed_files", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, model_calls=0)
    if not (protected := _protected_paths(patches)):
        return pr, head_sha, base_sha, [], _res(ok=True, action="noop", reason="no_protected_files", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, model_calls=0)
    pr_login = str(((pr.get("user") or {}).get("login")) or "").strip()
    if not resolve_actual_author_principal(pr_login, trusted_origin_author=target.origin_author):
        return pr, head_sha, base_sha, protected, _res(ok=False, action="held", reason="missing_or_bot_pr_author_id", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, protected_files=protected, model_calls=0)
    return pr, head_sha, base_sha, protected, None


def _run_policy_wake_locked(
    gh_read: GitHubClient, agile: AgileClient, owner: str, short: str, target: RoutinePRTarget,
    full_repo: str, key: str, state_dir: Path | None, *, ci_rerun_client: GitHubClient | None, dry_run: bool,
) -> dict[str, Any]:
    p = (state_dir / f"{key}.json") if state_dir is not None else None
    raw = json.loads(p.read_text(encoding="utf-8")) if (p is not None and p.is_file()) else None
    state = raw if isinstance(raw, dict) else {"last_head_sha": "", "routed": {}, "history": []}
    pr, head_sha, base_sha, protected, early = _policy_wake_preflight(gh_read, owner, short, target, full_repo)
    if early is not None:
        return early
    cmp_base = _resolve_routine_cmp_base(gh_read, owner, short, base_sha, head_sha)
    pr_login = str(((pr.get("user") or {}).get("login")) or "").strip()
    v3 = evaluate_v3_policy_gate(
        repo_slug=full_repo, pr_number=target.pr_number, pr_author_id=pr_login,
        head_sha=head_sha, base_sha=base_sha, protected_files=protected,
        fetch_base_file=lambda rel: _read_github_blob(gh_read, owner, short, cmp_base, rel),
        fetch_head_file=lambda rel: _read_github_blob(gh_read, owner, short, head_sha, rel),
        fetch_handoffs=_routine_handoff_fetcher(agile),
        trusted_origin_author=target.origin_author,
    )
    if not v3.get("ok"):
        return _res(ok=False, action="held", reason=str(v3.get("reason") or "policy_v3_blocked"), repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, protected_files=protected, policy_class=v3.get("policy_class"), model_calls=0)
    checks = gh_read.list_check_runs(owner, short, head_sha)
    published, approved_at = _ensure_policy_gate_check(gh_read, owner, short, target, checks, head_sha=head_sha, base_sha=base_sha, v3=v3, dry_run=dry_run)
    return _finish_policy_wake(gh_read, owner, short, target, pr, full_repo, head_sha, protected, checks, v3, state, key, state_dir, published=published, approved_at=approved_at, ci_rerun_client=ci_rerun_client, dry_run=dry_run)


def _finish_policy_wake(
    gh_read: GitHubClient, owner: str, short: str, target: RoutinePRTarget, pr: dict[str, Any],
    full_repo: str, head_sha: str, protected: list[str], checks: list[dict[str, Any]], v3: dict[str, Any],
    state: dict[str, Any], key: str, state_dir: Path | None, *,
    published: bool, approved_at: datetime.datetime | None, ci_rerun_client: GitHubClient | None, dry_run: bool,
) -> dict[str, Any]:
    app_approval = (f"app:{target.review_app_id}", approved_at) if approved_at is not None else None
    ci_state, ci_items = _evaluate_ci(checks, target.required_ci_checks, target.trusted_ci_app_id)
    if ci_state != "failed":
        return _res(ok=True, action="policy_published" if published else "policy_verified", reason=str(v3.get("reason") or "policy_v3_verified"), repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, protected_files=protected, policy_class=v3.get("policy_class"), policy_check_published=published, model_calls=0)
    rerun_res = _maybe_rerun_stale_approval_ci(gh_read, owner, short, target, pr, full_repo, head_sha, protected, state, ci_rerun_client=ci_rerun_client, dry_run=dry_run, app_approval=app_approval, state_dir=state_dir, state_key=key)
    if rerun_res is None:
        return _res(ok=False, action="held", reason=f"ci_failed_non_stale:{','.join(ci_items)}", repo=full_repo, pr_number=target.pr_number, head_sha=head_sha, policy_check_published=published, policy_class=v3.get("policy_class"), model_calls=0)
    out = {**rerun_res, "policy_check_published": published, "policy_class": v3.get("policy_class"), "model_calls": 0}
    if not dry_run:
        _save_state(state_dir, key, state, out)
    return out


def reconcile_policy_only_wake(
    repo_slug: str, pr_number: int, *, assignments: dict[tuple[str, int], RoutinePRTarget],
    enrolled: dict[str, Any], gh_read: GitHubClient, agile: AgileClient | None,
    state_dir: Path | None = None, ci_rerun_client: GitHubClient | None = None, dry_run: bool = False,
) -> dict[str, Any]:
    """Deterministic pre-CI policy-only wake: binds App check and triggers at most one stale gate-guard rerun (0 model calls, 0 merges)."""
    target = assignments.get((repo_slug.strip().lower(), int(pr_number)))
    if target is None:
        return _res(ok=False, action="rejected", reason="unassigned_or_revoked_target", repo=repo_slug, pr_number=int(pr_number), model_calls=0)
    owner, short = assert_direct_review_repo(target.repo, enrolled)
    full_repo = f"{owner}/{short}"
    if agile is None:
        return _res(ok=False, action="held", reason="policy_v3_agile_client_required", repo=full_repo, pr_number=target.pr_number, model_calls=0)
    key = f"{owner}__{short}__{target.pr_number}"
    with _target_lock(state_dir, key):
        return _run_policy_wake_locked(gh_read, agile, owner, short, target, full_repo, key, state_dir, ci_rerun_client=ci_rerun_client, dry_run=dry_run)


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
        ("--merge-ready-recipient", {"default": ""}), ("--consume-merge-ready", {"action": "store_true"}),
        ("--handoff-id", {"default": ""}), ("--allowed-merge-sender", {"action": "append", "default": []}),
        ("--policy-only-wake", {"action": "store_true"}),
    ):
        ap.add_argument(flag, **kw)  # type: ignore[arg-type]
    return ap.parse_args(argv)


def _dispatch_policy_wake_cli(
    args: argparse.Namespace, *, enrolled: dict[str, Any], gh_read: GitHubClient,
    ci_rerun: GitHubClient | None, agile: AgileClient | None,
) -> dict[str, Any]:
    if not (args.assignments_file and args.repo and args.pr):
        raise SystemExit("--policy-only-wake requires --assignments-file, --repo, and --pr")
    return reconcile_policy_only_wake(
        args.repo, args.pr, assignments=load_routine_assignments(args.assignments_file),
        enrolled=enrolled, gh_read=gh_read, agile=agile,
        state_dir=Path(args.state_dir) if args.state_dir else None,
        ci_rerun_client=ci_rerun, dry_run=bool(args.dry_run),
    )


def _dispatch_cli_mode(
    args: argparse.Namespace, *, enrolled: dict[str, Any], gh_read: GitHubClient, gh_merge: GitHubClient | None,
    ci_rerun: GitHubClient | None, runner: Callable[..., dict[str, Any]], agile: AgileClient | None,
    notifier: Callable[[dict[str, Any]], None] | None, merge_ready: Callable[[dict[str, Any]], Any] | None,
) -> dict[str, Any]:
    if args.consume_merge_ready:
        if not (args.assignments_file and gh_merge is not None and agile is not None):
            raise SystemExit("--consume-merge-ready requires --assignments-file, --merge-token-file, and --agile-token-file")
        senders = tuple(s.strip() for s in args.allowed_merge_sender if s.strip()) or ("sovworks-review",)
        return consume_merge_ready_handoffs(assignments_path=args.assignments_file, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, agile=agile, state_dir=Path(args.state_dir), handoff_id=args.handoff_id, allowed_senders=senders, recipient=args.merge_ready_recipient or "neon", max_handoffs=args.max_targets, dry_run=bool(args.dry_run))
    if args.tick_assigned:
        if not args.assignments_file:
            raise SystemExit("--assignments-file is required with --tick-assigned")
        return run_assigned_routine_tick(assignments_path=args.assignments_file, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=runner, architect_notifier=notifier, merge_ready_notifier=merge_ready, state_dir=Path(args.state_dir), max_targets=args.max_targets, dry_run=bool(args.dry_run), ci_rerun_client=ci_rerun, agile=agile)
    if args.assignments_file or args.event_file:
        if not (args.assignments_file and args.event_file):
            raise SystemExit("both --assignments-file and --event-file are required for event dispatch")
        return dispatch_routine_pr_event(json.loads(Path(args.event_file).read_text(encoding="utf-8")), assignments=load_routine_assignments(args.assignments_file), enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=runner, architect_notifier=notifier, merge_ready_notifier=merge_ready, state_dir=Path(args.state_dir), dry_run=bool(args.dry_run), ci_rerun_client=ci_rerun, agile=agile)
    return reconcile_routine_pr(RoutinePRTarget(repo=args.repo, pr_number=args.pr, required_ci_checks=tuple(args.required_ci), base_ref=args.base_ref, author_family=args.author_family, engineering_owner=args.engineering_owner, use_merge_queue=bool(args.use_merge_queue), task_key=args.task_key, review_profile=args.review_profile), enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, review_runner=runner, state_dir=Path(args.state_dir) if args.state_dir else None, dry_run=bool(args.dry_run), ci_rerun_client=ci_rerun, agile=agile)


def main(argv: list[str] | None = None) -> int:
    args = _parse_routine_cli(argv)
    gh_read = GitHubClient(load_token_file(args.github_token_file), api_base=args.github_api)
    gh_merge = GitHubClient(load_token_file(args.merge_token_file), api_base=args.github_api) if args.merge_token_file else None
    ci_rerun = GitHubClient(load_token_file(args.ci_rerun_token_file), api_base=args.github_api) if args.ci_rerun_token_file else None
    runner = default_review_runner(
        review_bin=args.review_bin, github_token_file=args.review_github_token_file,
        agent_token_file=args.review_agent_token_file,
        agile_url=args.agile_url if args.agile_token_file else "",
        agile_token_file=args.agile_token_file,
    )
    agile = AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url) if args.agile_token_file else None
    notifier = agile_architect_ci_notifier(agile) if agile is not None else None
    merge_ready = agile_merge_ready_notifier(agile, recipient=args.merge_ready_recipient) if (agile is not None and args.merge_ready_recipient) else None
    enrolled = load_direct_review_repos(args.enrolled_repos)
    res = (
        _dispatch_policy_wake_cli(args, enrolled=enrolled, gh_read=gh_read, ci_rerun=ci_rerun, agile=agile)
        if args.policy_only_wake
        else _dispatch_cli_mode(args, enrolled=enrolled, gh_read=gh_read, gh_merge=gh_merge, ci_rerun=ci_rerun, runner=runner, agile=agile, notifier=notifier, merge_ready=merge_ready)
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
