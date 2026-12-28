"""Unattended autonomous sprint execution loop (only executes human-approved active sprints)."""
from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from .author import author_story
from .http_util import AgentClient, AgileClient, GitHubClient, load_token_file
from .oracle import load_uat_auth, run_oracle
from .park_continue import (
    DEFAULT_BREAKER_THRESHOLD,
    compute_blocked_stories,
    is_breaker_reason,
    load_park_state,
    park_story_once,
    queue_durable_alert,
    reconcile_pending_alerts,
    sprint_run_lease,
    tag_breaker_incident,
)
from .policy import (
    DEFAULT_ENROLLED_REPOS_PATH,
    assert_external_product_repo,
    load_enrolled_repos,
    load_validated_contract,
)
from .review import REVIEW_CHECK_NAME, review_pr
from .ship import GITHUB_ACTIONS_APP_ID, ship_pr, verify_required_checks

_STORY_CODE_RE = re.compile(r"^\s*([A-Z]{2,12}-\d+[A-Za-z0-9]*)\b")


def _story_code(title: object) -> str:
    return m.group(1) if (m := _STORY_CODE_RE.match(str(title or ""))) else ""


def _wait_for_ci(
    gh: GitHubClient,
    owner: str,
    short: str,
    sha: str,
    ci_check: str,
    *,
    timeout_s: float = 300.0,
    poll_s: float = 5.0,
) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        runs = gh.list_check_runs(owner, short, sha)
        ok, _ = verify_required_checks(runs, required_checks={ci_check: {GITHUB_ACTIONS_APP_ID}})
        if ok:
            return True, "ci_passed"
        failed = [
            c for c in runs
            if c.get("name") == ci_check
            and c.get("app_id") == GITHUB_ACTIONS_APP_ID
            and c.get("status") == "completed"
            and c.get("conclusion") != "success"
        ]
        if failed:
            job_id = int(failed[-1].get("id") or 0)
            log_tail = gh.get_job_logs(owner, short, job_id) if job_id and hasattr(gh, "get_job_logs") else ""
            summary = str(failed[-1].get("output_summary") or (failed[-1].get("output") or {}).get("summary") or failed[-1].get("conclusion") or "failed")
            detail = log_tail or summary
            return False, f"CI check '{ci_check}' failed:\n{detail[-2000:]}"
        time.sleep(poll_s)
    return False, f"ci_timeout: CI check '{ci_check}' timed out"


def _is_ci_timeout(detail: str) -> bool:
    return (detail or "").strip().lower().startswith("ci_timeout:")


def _new_telemetry() -> dict:
    return {
        "autonomous_completions": 0,
        "auto_recovered_failures": 0,
        "escalations_paused": 0,
        "neon_interventions": 0,
        "human_interventions": 0,
        "phase_timings_s": {"coding": 0.0, "ci_wait": 0.0, "review": 0.0, "ship": 0.0, "oracle": 0.0},
        "model_calls": {"author": 0, "review": 0, "oracle": 0},
    }


def _add_phase_time(tel: dict, phase: str, t0: float) -> None:
    tel["phase_timings_s"][phase] = round(float(tel["phase_timings_s"][phase]) + (time.monotonic() - t0), 4)


def _pause(
    agile: AgileClient, sprint_id: str, story_id: str, reason: str, processed: list[dict],
    telemetry: dict | None = None, **extra: object,
) -> dict:
    agile.rpc("pause_sprint", sprint_id=sprint_id, reason=f"{reason}:{story_id}")
    if telemetry is not None:
        telemetry["escalations_paused"] = int(telemetry["escalations_paused"]) + 1
        extra["sprint_telemetry"] = telemetry
    return {"ok": False, "paused": True, "sprint_id": sprint_id, "story_id": story_id, "reason": reason, "processed": processed, **extra}


def _already_delivered(agile: AgileClient, story_id: str, full_repo: str) -> dict | None:
    hist = agile.rpc("story_history", story_id=story_id)
    if not isinstance(hist, dict):
        return None
    deliveries = [d for d in (hist.get("deliveries") or []) if isinstance(d, dict)]
    reviews = [r for r in (hist.get("reviews") or []) if isinstance(r, dict)]
    if not deliveries or not reviews:
        return None
    latest_del, latest_rev = deliveries[-1], reviews[-1]
    if (
        latest_del.get("status") != "verified"
        or latest_del.get("repo") != full_repo
        or latest_rev.get("status") != "merged"
        or not latest_rev.get("merge_sha")
        or latest_rev.get("merge_sha") != latest_del.get("commit_sha")
    ):
        return None
    return {"delivery_id": latest_del.get("id"), "merge_sha": latest_del["commit_sha"], "author_family": latest_rev.get("author_family")}


def _run_mirror_sync(cmd: list[str] | None) -> tuple[bool, str]:
    if not cmd:
        return True, ""
    proc = subprocess.run(cmd, check=False, text=True, capture_output=True, timeout=60)
    if proc.returncode != 0:
        return False, ((proc.stderr or proc.stdout or "").strip()[-400:] or f"rc={proc.returncode}")
    return True, ""


def _review_feedback(rev: dict) -> str:
    lines: list[str] = []
    for seat in rev.get("seats") or []:
        blocked = [str(f) for f in (seat.get("grounded_findings") or seat.get("critical_findings") or []) if f]
        if seat.get("verdict") != "APPROVE" or blocked:
            lines.append(str(seat.get("summary") or ""))
            lines.extend(blocked or [str(f) for f in (seat.get("findings") or []) if f])
    return "\n".join(line for line in lines if line)[:1500] or str(rev.get("reason") or "changes_requested")


def select_active_sprint(sprints: list[dict], *, bound_sprint_id: str | None = None) -> tuple[dict | None, str]:
    """Select the exact bound active sprint (or sole active sprint); fail closed on ambiguity or mismatch."""
    active = [s for s in sprints if isinstance(s, dict) and s.get("status") == "active"]
    if bound_sprint_id:
        match = next((s for s in active if s.get("id") == bound_sprint_id), None)
        return (match, "ok") if match is not None else (None, f"bound_sprint_not_active:{bound_sprint_id}")
    if not active:
        return None, "no_active_approved_sprint"
    if len(active) > 1:
        return None, "multiple_active_sprints"
    return active[0], "ok"


def _matching_review(agile: AgileClient, story_id: str, head_sha: str, statuses: tuple[str, ...]) -> tuple[str | None, str | None]:
    try:
        hist = agile.rpc("story_history", story_id=story_id)
        for r in reversed((hist.get("reviews") or []) if isinstance(hist, dict) else []):
            if isinstance(r, dict) and r.get("status") in statuses and r.get("target_sha") in (None, "", head_sha):
                return r.get("id"), r.get("author_family")
    except Exception:  # noqa: BLE001
        return None, None
    return None, None


def _match_story_pr(cand: dict, branch_ref: str, full_repo: str) -> tuple[str, bool] | None:
    head = cand.get("head") or {}
    head_repo = str(((head.get("repo") or {}).get("full_name")) or "").lower()
    head_sha = str(head.get("sha") or "")
    if str(head.get("ref") or "") != branch_ref or head_repo != full_repo or not head_sha:
        return None
    is_merged = bool(cand.get("merged_at") or cand.get("merged")) and bool(cand.get("merge_commit_sha"))
    if cand.get("state") == "closed" and not is_merged:
        return None
    return head_sha, is_merged


def recover_story_pr(gh: GitHubClient, agile: AgileClient, owner: str, short: str, story_id: str, *, branch_name: str = "") -> dict | None:
    """Single canonical PR + review recovery (handles both open PRs and post-merge mid-ship crashes)."""
    branch_ref, full_repo = (branch_name or f"story/{story_id[:12]}"), f"{owner}/{short}".lower()
    cands = list(gh.list_open_prs(owner, short, use_etag=False) or []) if hasattr(gh, "list_open_prs") else []
    if hasattr(gh, "list_prs_for_head"):
        cands.extend(gh.list_prs_for_head(owner, short, branch_ref, state="closed") or [])
    for cand in cands:
        matched = _match_story_pr(cand, branch_ref, full_repo)
        if matched is None:
            continue
        head_sha, is_merged = matched
        statuses = ("approved", "open", "claimed") if is_merged else ("open", "claimed")
        rev_id, author_family = _matching_review(agile, story_id, head_sha, statuses)
        return {
            "ok": True, "pr_number": int(cand["number"]), "commit_sha": head_sha,
            "review_id": rev_id, "merged": is_merged, "author_family": author_family,
        }
    return None


already_delivered = _already_delivered


def _timed_review_pr(
    tel: dict, *, repo_slug: str, pr_number: int, enrolled: dict, gh: GitHubClient,
    agent: AgentClient, agile: AgileClient, review_id: str | None, reviewer_id: str, ledger_path: str | Path | None,
    task_key: str | None = None, expected_head_sha: str | None = None, review_profile: str = "standard",
) -> dict:
    rev: dict | None = None
    t0 = time.monotonic()
    for _ in range(2):
        rev = review_pr(
            repo_slug=repo_slug, pr_number=pr_number, enrolled=enrolled, gh=gh,
            agent=agent, agile=agile, review_id=review_id, reviewer_id=reviewer_id, ledger_path=ledger_path,
            task_key=task_key, expected_head_sha=expected_head_sha, review_profile=review_profile,
        )
        tel["model_calls"]["review"] += len(rev.get("seats") or [])
        if rev.get("approved") or not rev.get("retryable"):
            break
    _add_phase_time(tel, "review", t0)
    assert rev is not None
    return rev


def _record_park_or_pause(
    *, park_and_continue: bool, agile: AgileClient, parked_state: dict, parked_this_run: list[dict],
    park_state_file: str | Path | None, sprint_id: str, sid: str, reason: str, processed: list[dict],
    tel: dict, attempts: int = 0, pr_number: int | None = None, review: dict | None = None,
    detail: str = "", secrets: tuple[str, ...] = (), **extra: object,
) -> dict | None:
    if not park_and_continue:
        return _pause(agile, sprint_id, sid, reason, processed, telemetry=tel, pr_number=pr_number, **extra)
    entry = park_story_once(
        agile=agile, parked=parked_state, state_file=park_state_file, sprint_id=sprint_id,
        story_id=sid, reason=reason, attempts=attempts, pr_number=pr_number,
        review=review, detail=detail, secrets=secrets,
    )
    if not any(p.get("story_id") == sid for p in parked_this_run):
        parked_this_run.append(entry)
    tel["escalations_paused"] = int(tel["escalations_paused"]) + 1
    return None


def _precheck_park_skip(
    story: dict, sprint_id: str, parked_state: dict, blocked_map: dict[str, list[str]],
    parked_this_run: list[dict], blocked_this_run: list[dict],
) -> bool:
    sid = story["id"]
    if f"{sprint_id}:{sid}" in parked_state:
        if not any(p.get("story_id") == sid for p in parked_this_run):
            parked_this_run.append(parked_state[f"{sprint_id}:{sid}"])
        return True
    reasons = blocked_map.get(sid)
    if reasons:
        blocked_this_run.append({"story_id": sid, "blocked_by": reasons})
        return True
    return False


def _refresh_park_blocked(
    park_and_continue: bool, stories: list[dict], sprint_id: str, park_state_file: str | Path | None,
    *, reconcile_agile: AgileClient | None = None,
) -> tuple[dict[str, dict], dict[str, list[str]]]:
    if not park_and_continue:
        return {}, {}
    st = load_park_state(park_state_file)
    if reconcile_agile is not None:
        reconcile_pending_alerts(reconcile_agile, st, park_state_file)
    return st, compute_blocked_stories(stories, sprint_id, st)


def _advance_breaker(
    agile: AgileClient, sprint_id: str, sid: str, reason: str,
    breaker: list[Any], threshold: int, park_state_file: str | Path | None,
    processed: list[dict], tel: dict, parked: list[dict], blocked: list[dict],
    secrets: tuple[str, ...] = (),
) -> dict | None:
    if not is_breaker_reason(reason):
        breaker[:] = ["", []]
        return None
    sids = [*breaker[1], sid] if breaker[0] == reason else [sid]
    breaker[:] = [reason, sids]
    if len(sids) >= max(1, threshold):
        incident_id = f"{sprint_id}:{reason}:{uuid.uuid4().hex[:8]}"
        tag_breaker_incident(park_state_file, sprint_id, sids, incident_id)
        queue_durable_alert(
            park_state_file, agile=agile, ref_id=f"sprint-breaker:{incident_id}",
            recipient="hq", topic=f"Sprint breaker tripped: {reason} ({len(sids)}x)",
            body=f"Sprint `{sprint_id}` paused after `{len(sids)}` consecutive `{reason}` failures (incident `{incident_id}`, stories `{sids}`).",
            secrets=secrets,
        )
        return _pause(
            agile, sprint_id, sid, f"breaker_tripped:{reason}", processed,
            telemetry=tel, parked=parked, blocked=blocked, incident_id=incident_id,
        )
    return None


def _post_breaker_once(agile: AgileClient, sprint_id: str, reason: str, count: int) -> None:
    try:
        agile.rpc(
            "post_handoff",
            recipient="neon",
            topic=f"Sprint breaker tripped: {reason} ({count}x)",
            body=f"Sprint `{sprint_id}` paused after `{count}` consecutive external failures (`{reason}`).",
            ref_id=f"sprint-breaker:{sprint_id}:{reason}",
        )
    except Exception as exc:  # noqa: BLE001
        print(f"sprint_breaker_notify_failed:{sprint_id}:{reason}:{type(exc).__name__}", file=sys.stderr)


def _run_author_attempt(
    *, story: dict, feedback: str, pr_number: int | None, attempt: int, recovered_in_story: bool,
    repo_slug: str, mirror_dir: str | Path, push_url: str, enrolled: dict,
    agent: AgentClient, agile: AgileClient, gh_builder: GitHubClient, select: dict | None,
    require_bwrap: bool, tel: dict,
) -> tuple[dict, dict, int | None, bool, str | None]:
    t0 = time.monotonic()
    auth = author_story(
        story, repo_slug=repo_slug, mirror_dir=mirror_dir, push_url=push_url, enrolled=enrolled,
        agent=agent, agile=agile, gh=gh_builder, pr_number=pr_number, select=select,
        require_bwrap=require_bwrap, initial_feedback=feedback,
    )
    _add_phase_time(tel, "coding", t0)
    tel["model_calls"]["author"] += max(1, int(auth.get("rounds") or 1))
    recovered_in_story = recovered_in_story or attempt > 1 or int(auth.get("rounds") or 1) > 1
    if not auth.get("ok"):
        return story, auth, pr_number, recovered_in_story, str(auth.get("reason") or "author_failed")
    raw_pr = auth.get("pr_number")
    pr_number = int(raw_pr) if raw_pr is not None else None
    if pr_number is None:
        return story, auth, None, recovered_in_story, "missing_pr_number"
    return {**story, "status": "in_review"}, auth, pr_number, recovered_in_story, None


def _run_ci_and_review_step(
    *, auth: dict, pr_number: int, sid: str, attempt: int, max_attempts: int,
    repo_slug: str, enrolled: dict, gh_builder: GitHubClient, gh_reviewer: GitHubClient,
    rev_agent: AgentClient, rev_agile: AgileClient, mirror_sync_cmd: list[str] | None,
    owner: str, short: str, ci_check: str, ci_timeout_s: float,
    reviewer_id: str, ledger_path: str | Path | None, review_profile: str, tel: dict,
) -> tuple[str, dict | None, str, str, dict | None]:
    sync_ok, sync_err = _run_mirror_sync(mirror_sync_cmd)
    if not sync_ok:
        return "return", None, "mirror_sync_failed", "", {"detail": sync_err, "sprint_fatal": True}
    t0 = time.monotonic()
    ci_ok, ci_detail = _wait_for_ci(gh_builder, owner, short, auth["commit_sha"], ci_check, timeout_s=ci_timeout_s)
    _add_phase_time(tel, "ci_wait", t0)
    if not ci_ok:
        if _is_ci_timeout(ci_detail):
            return "return", None, "ci_timeout", "", {"commit_sha": auth["commit_sha"], "detail": ci_detail}
        return "continue", None, "ci_failed", ci_detail, None
    rev = _timed_review_pr(
        tel, repo_slug=repo_slug, pr_number=pr_number, enrolled=enrolled, gh=gh_reviewer,
        agent=rev_agent, agile=rev_agile, review_id=auth.get("review_id"),
        reviewer_id=reviewer_id, ledger_path=ledger_path,
        task_key=f"{owner}/{short}:story:{sid}", expected_head_sha=str(auth["commit_sha"]),
        review_profile=review_profile,
    )
    if rev.get("approved"):
        return "break", rev, "", "", None
    reason = str(rev.get("reason") or "changes_requested")
    if rev.get("retryable") or rev.get("stop_automatic_calls") or attempt >= max_attempts:
        return "break", rev, reason, "", None
    return "continue", rev, reason, _review_feedback(rev), None


def _run_story_build_review(
    *, story: dict, sid: str, recovered: dict | None, max_story_attempts: int,
    repo_slug: str, mirror_dir: str | Path, push_url: str, enrolled: dict,
    agent: AgentClient, agile: AgileClient, gh_builder: GitHubClient, gh_reviewer: GitHubClient,
    rev_agent: AgentClient, rev_agile: AgileClient, mirror_sync_cmd: list[str] | None,
    owner: str, short: str, ci_check: str, ci_timeout_s: float,
    reviewer_id: str, ledger_path: str | Path | None, select: dict | None,
    require_bwrap: bool, review_profile: str, tel: dict,
) -> tuple[dict | None, dict | None, int | None, str, int, bool, dict | None]:
    feedback, auth, rev, last_fail_reason, pr_number, recovered_in_story = "", None, None, "author_failed", None, False
    max_attempts = max(1, max_story_attempts)
    attempt = 0
    for attempt in range(1, max_attempts + 1):
        if attempt == 1 and recovered is not None:
            auth, pr_number, recovered_in_story = recovered, int(recovered["pr_number"]), True
        else:
            story, auth, pr_number, recovered_in_story, err = _run_author_attempt(
                story=story, feedback=feedback, pr_number=pr_number, attempt=attempt,
                recovered_in_story=recovered_in_story, repo_slug=repo_slug, mirror_dir=mirror_dir,
                push_url=push_url, enrolled=enrolled, agent=agent, agile=agile, gh_builder=gh_builder,
                select=select, require_bwrap=require_bwrap, tel=tel,
            )
            if err is not None:
                last_fail_reason = err
                break
        assert auth is not None and pr_number is not None
        action, rev, reason, feedback, extra = _run_ci_and_review_step(
            auth=auth, pr_number=pr_number, sid=sid, attempt=attempt, max_attempts=max_attempts,
            repo_slug=repo_slug, enrolled=enrolled, gh_builder=gh_builder, gh_reviewer=gh_reviewer,
            rev_agent=rev_agent, rev_agile=rev_agile, mirror_sync_cmd=mirror_sync_cmd,
            owner=owner, short=short, ci_check=ci_check, ci_timeout_s=ci_timeout_s,
            reviewer_id=reviewer_id, ledger_path=ledger_path, review_profile=review_profile, tel=tel,
        )
        if reason:
            last_fail_reason = reason
        if action == "return":
            return auth, rev, pr_number, last_fail_reason, attempt, recovered_in_story, extra
        if action == "break":
            break
    return auth, rev, pr_number, last_fail_reason, attempt, recovered_in_story, None


def run_active_sprint(
    *,
    program_code: str,
    repo_slug: str,
    mirror_dir: str | Path,
    push_url: str,
    enrolled: dict,
    agent: AgentClient,
    agile: AgileClient,
    gh_builder: GitHubClient,
    gh_reviewer: GitHubClient,
    review_app_id: int,
    reviewer_agent: AgentClient | None = None,
    agile_reviewer: AgileClient | None = None,
    mirror_sync_cmd: list[str] | None = None,
    reviewer_id: str = "sovworks-review",
    ci_check: str = "test",
    uat_url: str | None = None,
    uat_auth_file: str | Path | None = None,
    oracle_contract_path: str | Path | None = None,
    plan_out: str | Path | None = None,
    ledger_path: str | Path | None = None,
    provenance_dir: str | Path | None = None,
    select: dict | None = None,
    ci_timeout_s: float = 300.0,
    max_story_attempts: int = 2,
    require_bwrap: bool = True,
    bound_sprint_id: str | None = None,
    review_profile: str = "standard",
    park_and_continue: bool = False,
    park_state_file: str | Path | None = None,
    breaker_threshold: int = DEFAULT_BREAKER_THRESHOLD,
) -> dict:
    """Execute all ready stories in the single human-approved active sprint; pause cleanly on escalation."""
    owner, short = assert_external_product_repo(repo_slug, enrolled)
    if reviewer_agent is not None and reviewer_agent.token == agent.token:
        raise ValueError("reviewer_agent_token_must_differ_from_author")
    rev_agent = reviewer_agent if reviewer_agent is not None else agent
    rev_agile = agile_reviewer if agile_reviewer is not None else agile
    uat_auth = load_uat_auth(uat_auth_file) if uat_auth_file else None
    if oracle_contract_path:
        load_validated_contract(Path(oracle_contract_path))
    with sprint_run_lease(park_state_file if park_and_continue else None) as leased:
        if not leased:
            return {"ok": False, "busy": True, "reason": "sprint_worker_already_running"}
        if park_and_continue:
            reconcile_pending_alerts(agile, load_park_state(park_state_file), park_state_file)
        secrets = tuple(str(getattr(c, "token", "") or "") for c in (agent, reviewer_agent, agile, rev_agile, gh_builder, gh_reviewer) if c is not None)
        sprints = agile.rpc("list_sprints", program_code=program_code)
        sprint, sprint_reason = select_active_sprint(sprints, bound_sprint_id=bound_sprint_id)
        if sprint is None:
            return {"ok": sprint_reason == "no_active_approved_sprint", "idle": sprint_reason == "no_active_approved_sprint", "reason": sprint_reason}
        sprint_id = sprint["id"]
        stories = [dict(s) for s in agile.rpc("list_sprint_stories", sprint_id=sprint_id)]
        sprint_codes = {_story_code(s.get("title")) for s in stories} - {""}
        verified_codes = {_story_code(s.get("title")) for s in stories if s.get("status") in ("verified", "done")} - {""}
        processed, parked_this_run, blocked_this_run = [], [], []
        breaker: list[Any] = ["", []]
        parked_state, blocked_map = _refresh_park_blocked(park_and_continue, stories, sprint_id, park_state_file)
        tel = _new_telemetry()

        for story in stories:
            if story.get("status") in ("verified", "done"):
                continue
            sid = story["id"]
            if park_and_continue:
                parked_state, blocked_map = _refresh_park_blocked(True, stories, sprint_id, park_state_file)
                if _precheck_park_skip(story, sprint_id, parked_state, blocked_map, parked_this_run, blocked_this_run):
                    continue
            recovered_in_story = False
            attempt = 0
            merge_attempted = False
            try:
                lint = agile.rpc("lint_story", story_id=sid)
                if not lint.get("ok"):
                    paused = _record_park_or_pause(
                        park_and_continue=park_and_continue, agile=agile, parked_state=parked_state,
                        parked_this_run=parked_this_run, park_state_file=park_state_file, sprint_id=sprint_id,
                        sid=sid, reason="story_lint_failed", processed=processed, tel=tel, detail=str(lint), lint=lint,
                    )
                    if paused is not None:
                        return paused
                    blocked_map = compute_blocked_stories(stories, sprint_id, parked_state)
                    continue

                prior = _already_delivered(agile, sid, f"{owner}/{short}") if story.get("status") == "in_review" else None
                pr_number, merge_sha, delivery_id, author_family = None, None, None, None

                if prior is not None:
                    merge_sha, delivery_id, author_family = prior["merge_sha"], prior["delivery_id"], prior["author_family"]
                    recovered_in_story, merge_attempted = True, True
                else:
                    if story.get("status") == "backlog":
                        agile.rpc("transition_story", story_id=sid, new_status="ready")
                        story = {**story, "status": "ready"}
                    recovered = recover_story_pr(gh_builder, agile, owner, short, sid) if story.get("status") == "in_review" else None
                    if recovered is not None and recovered.get("merged"):
                        auth, pr_number, recovered_in_story, merge_attempted = recovered, int(recovered["pr_number"]), True, True
                        rev, last_fail_reason, extra_err = {"approved": True, "author_family": recovered.get("author_family")}, "", None
                    else:
                        auth, rev, pr_number, last_fail_reason, attempt, rec_flag, extra_err = _run_story_build_review(
                            story=story, sid=sid, recovered=recovered, max_story_attempts=max_story_attempts,
                            repo_slug=repo_slug, mirror_dir=mirror_dir, push_url=push_url, enrolled=enrolled,
                            agent=agent, agile=agile, gh_builder=gh_builder, gh_reviewer=gh_reviewer,
                            rev_agent=rev_agent, rev_agile=rev_agile, mirror_sync_cmd=mirror_sync_cmd,
                            owner=owner, short=short, ci_check=ci_check, ci_timeout_s=ci_timeout_s,
                            reviewer_id=reviewer_id, ledger_path=ledger_path, select=select,
                            require_bwrap=require_bwrap, review_profile=review_profile, tel=tel,
                        )
                        recovered_in_story = recovered_in_story or rec_flag
                    if extra_err and extra_err.get("sprint_fatal"):
                        return _pause(agile, sprint_id, sid, last_fail_reason, processed, telemetry=tel, pr_number=pr_number, detail=extra_err.get("detail"))
                    if not auth or not auth.get("ok") or not rev or not rev.get("approved") or pr_number is None:
                        if pr_number is not None:
                            gh_builder.add_labels(owner, short, pr_number, ["needs-mark" if not park_and_continue else "parked"])
                        paused = _record_park_or_pause(
                            park_and_continue=park_and_continue, agile=agile, parked_state=parked_state,
                            parked_this_run=parked_this_run, park_state_file=park_state_file, sprint_id=sprint_id,
                            sid=sid, reason=last_fail_reason, processed=processed, tel=tel,
                            attempts=attempt, pr_number=pr_number, review=rev, author=auth,
                            detail=str((extra_err or {}).get("detail") or ""), secrets=secrets,
                        )
                        if paused is not None:
                            return paused
                        tripped = _advance_breaker(
                            agile, sprint_id, sid, last_fail_reason, breaker,
                            breaker_threshold, park_state_file, processed, tel, parked_this_run, blocked_this_run, secrets,
                        )
                        if tripped is not None:
                            return tripped
                        blocked_map = compute_blocked_stories(stories, sprint_id, parked_state)
                        continue
                    merge_attempted = True
                    t0 = time.monotonic()
                    shipped = ship_pr(
                        repo_slug=repo_slug, pr_number=pr_number, enrolled=enrolled, gh=gh_builder, mirror_dir=mirror_dir,
                        required_checks={ci_check: {GITHUB_ACTIONS_APP_ID}, REVIEW_CHECK_NAME: {review_app_id}},
                        agile=rev_agile, story_id=sid, review_id=auth.get("review_id"), provenance_dir=provenance_dir,
                    )
                    _add_phase_time(tel, "ship", t0)
                    if not shipped.get("delivered"):
                        return _pause(agile, sprint_id, sid, str(shipped.get("reason") or "ship_failed"), processed, telemetry=tel, ship=shipped)
                    merge_sha, delivery_id, author_family = shipped["merge_sha"], shipped.get("delivery_id"), rev.get("author_family")

                sync_ok, sync_err = _run_mirror_sync(mirror_sync_cmd)
                if not sync_ok:
                    return _pause(agile, sprint_id, sid, "mirror_sync_failed", processed, telemetry=tel, pr_number=pr_number, detail=sync_err)

                cur_code = _story_code(story.get("title"))
                if not uat_url:
                    return _pause(agile, sprint_id, sid, "verification_incomplete_no_uat_url", processed, telemetry=tel, pr_number=pr_number, merge_sha=merge_sha, delivery_id=delivery_id)
                deferred_codes = sprint_codes - verified_codes - ({cur_code} if cur_code else set())
                t0 = time.monotonic()
                tel["model_calls"]["oracle"] += 1
                oracle_res = run_oracle(
                    repo_slug=repo_slug, uat_url=uat_url, enrolled=enrolled, agent=rev_agent, agile=rev_agile,
                    story_id=sid, delivery_id=delivery_id, author_family=author_family,
                    plan_out=plan_out, uat_auth=uat_auth, oracle_contract_path=oracle_contract_path,
                    deferred_story_codes=deferred_codes or None,
                )
                _add_phase_time(tel, "oracle", t0)
                if not oracle_res.get("ok") or not oracle_res.get("passed"):
                    return _pause(agile, sprint_id, sid, "oracle_failed", processed, telemetry=tel, pr_number=pr_number, merge_sha=merge_sha, oracle=oracle_res)

                agile.rpc("transition_story", story_id=sid, new_status="verified")
                story["status"] = "verified"
                if cur_code:
                    verified_codes.add(cur_code)
                parked_state, blocked_map = _refresh_park_blocked(park_and_continue, stories, sprint_id, park_state_file)
                breaker[:] = ["", []]
                tel["autonomous_completions"] += 1
                if recovered_in_story:
                    tel["auto_recovered_failures"] += 1
                processed.append({"story_id": sid, "pr_number": pr_number, "merge_sha": merge_sha, "delivery_id": delivery_id, "oracle": oracle_res})
            except Exception as exc:  # noqa: BLE001
                if merge_attempted:
                    return _pause(agile, sprint_id, sid, f"post_merge_exception:{type(exc).__name__}", processed, telemetry=tel, detail=str(exc))
                exc_reason = f"exception:{type(exc).__name__}"
                paused = _record_park_or_pause(
                    park_and_continue=park_and_continue, agile=agile, parked_state=parked_state,
                    parked_this_run=parked_this_run, park_state_file=park_state_file, sprint_id=sprint_id,
                    sid=sid, reason=exc_reason, processed=processed, tel=tel,
                    attempts=attempt, detail=str(exc), secrets=secrets,
                )
                if paused is not None:
                    return paused
                tripped = _advance_breaker(
                    agile, sprint_id, sid, exc_reason, breaker,
                    breaker_threshold, park_state_file, processed, tel, parked_this_run, blocked_this_run, secrets,
                )
                if tripped is not None:
                    return tripped
                blocked_map = compute_blocked_stories(stories, sprint_id, parked_state)
                continue

    return {
        "ok": not parked_this_run and not blocked_this_run, "sprint_id": sprint_id,
        "completed_count": len(processed), "parked_count": len(parked_this_run),
        "blocked_count": len(blocked_this_run),
        "parked": parked_this_run, "blocked": blocked_this_run,
        "reviewer_agent_isolated": reviewer_agent is not None, "processed": processed, "sprint_telemetry": tel,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-loop")
    arg_specs: tuple[tuple[str, dict[str, object]], ...] = (
        ("--program", {"required": True}), ("--repo", {"required": True}),
        ("--mirror-dir", {"required": True}), ("--push-url", {"required": True}),
        ("--enrolled-repos", {"default": str(DEFAULT_ENROLLED_REPOS_PATH)}),
        ("--agent-url", {"default": "http://127.0.0.1:18790"}), ("--agent-token-file", {"required": True}),
        ("--reviewer-agent-token-file", {}), ("--agile-url", {"default": "http://127.0.0.1:18780"}),
        ("--agile-token-file", {"required": True}), ("--reviewer-agile-token-file", {}),
        ("--builder-github-token-file", {"required": True}), ("--reviewer-github-token-file", {"required": True}),
        ("--review-app-id", {"type": int, "required": True}), ("--mirror-sync-cmd", {}),
        ("--uat-url", {}), ("--uat-auth-file", {}), ("--oracle-contract", {}), ("--plan-out", {}),
        ("--ledger-file", {"default": "/var/lib/sovworks/qa/review_ledger.json"}),
        ("--provenance-dir", {"default": "/var/lib/sovworks/qa/provenance"}),
        ("--max-story-attempts", {"type": int, "default": 2}), ("--select-model", {}), ("--ci-check", {"default": "test"}),
        ("--review-profile", {"default": "standard", "choices": ("standard", "synthetic_prototype")}),
        ("--park-and-continue", {"action": "store_true"}),
        ("--park-state-file", {"default": "/var/lib/sovworks/qa/parked_stories.json"}),
    )
    for flag, kw in arg_specs:
        parser.add_argument(flag, **kw)  # type: ignore[arg-type]
    args = parser.parse_args(argv)
    res = run_active_sprint(
        program_code=args.program, repo_slug=args.repo, mirror_dir=args.mirror_dir, push_url=args.push_url,
        enrolled=load_enrolled_repos(args.enrolled_repos),
        agent=AgentClient(load_token_file(args.agent_token_file), base_url=args.agent_url),
        reviewer_agent=AgentClient(load_token_file(args.reviewer_agent_token_file), base_url=args.agent_url) if args.reviewer_agent_token_file is not None else None,
        agile=AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url),
        agile_reviewer=AgileClient(load_token_file(args.reviewer_agile_token_file), base_url=args.agile_url) if args.reviewer_agile_token_file is not None else None,
        mirror_sync_cmd=shlex.split(args.mirror_sync_cmd) if args.mirror_sync_cmd else None,
        gh_builder=GitHubClient(load_token_file(args.builder_github_token_file)),
        gh_reviewer=GitHubClient(load_token_file(args.reviewer_github_token_file)),
        review_app_id=args.review_app_id, uat_url=args.uat_url, uat_auth_file=args.uat_auth_file,
        oracle_contract_path=args.oracle_contract, plan_out=args.plan_out,
        ledger_path=args.ledger_file, provenance_dir=args.provenance_dir, max_story_attempts=args.max_story_attempts,
        select={"model": args.select_model} if args.select_model else None, ci_check=args.ci_check,
        review_profile=args.review_profile,
        park_and_continue=args.park_and_continue,
        park_state_file=args.park_state_file,
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
