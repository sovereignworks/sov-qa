"""Unattended autonomous sprint execution loop (only executes human-approved active sprints)."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .author import author_story
from .http_util import AgentClient, AgileClient, GitHubClient, load_token_file
from .oracle import run_oracle
from .policy import (
    DEFAULT_ENROLLED_REPOS_PATH,
    assert_external_product_repo,
    load_enrolled_repos,
)
from .review import REVIEW_CHECK_NAME, review_pr
from .ship import GITHUB_ACTIONS_APP_ID, ship_pr, verify_required_checks


def _wait_for_ci(gh: GitHubClient, owner: str, short: str, sha: str, ci_check: str, *, timeout_s: float = 300.0, poll_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        runs = gh.list_check_runs(owner, short, sha)
        ok, _ = verify_required_checks(runs, required_checks={ci_check: {GITHUB_ACTIONS_APP_ID}})
        if ok:
            return True
        failed = [c for c in runs if c.get("name") == ci_check and c.get("app_id") == GITHUB_ACTIONS_APP_ID and c.get("status") == "completed" and c.get("conclusion") != "success"]
        if failed:
            return False
        time.sleep(poll_s)
    return False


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
    reviewer_id: str = "sovworks-review",
    ci_check: str = "test",
    uat_url: str | None = None,
    plan_out: str | Path | None = None,
    ledger_path: str | Path | None = None,
    select: dict | None = None,
    ci_timeout_s: float = 300.0,
    require_bwrap: bool = True,
) -> dict:
    """Execute all ready stories in the single human-approved active sprint; pause cleanly on escalation."""
    owner, short = assert_external_product_repo(repo_slug, enrolled)
    sprints = agile.rpc("list_sprints", program_code=program_code)
    active = [s for s in sprints if s.get("status") == "active"]
    if not active:
        return {"ok": True, "idle": True, "reason": "no_active_approved_sprint"}
    sprint = active[0]
    sprint_id = sprint["id"]
    stories = agile.rpc("list_sprint_stories", sprint_id=sprint_id)
    processed: list[dict] = []

    for story in stories:
        if story.get("status") in ("verified", "done"):
            continue
        sid = story["id"]
        try:
            lint = agile.rpc("lint_story", story_id=sid)
            if not lint.get("ok"):
                agile.rpc("pause_sprint", sprint_id=sprint_id, reason=f"story_lint_failed:{sid}")
                return {"ok": False, "paused": True, "sprint_id": sprint_id, "story_id": sid, "reason": "story_lint_failed", "lint": lint, "processed": processed}

            if story.get("status") == "backlog":
                agile.rpc("transition_story", story_id=sid, new_status="ready")
                story = {**story, "status": "ready"}

            auth = author_story(
                story, repo_slug=repo_slug, mirror_dir=mirror_dir, push_url=push_url,
                enrolled=enrolled, agent=agent, agile=agile, gh=gh_builder, select=select, require_bwrap=require_bwrap,
            )
            if not auth.get("ok"):
                agile.rpc("pause_sprint", sprint_id=sprint_id, reason=f"author_failed:{sid}")
                return {"ok": False, "paused": True, "sprint_id": sprint_id, "story_id": sid, "reason": auth.get("reason"), "author": auth, "processed": processed}

            if not _wait_for_ci(gh_builder, owner, short, auth["commit_sha"], ci_check, timeout_s=ci_timeout_s):
                agile.rpc("pause_sprint", sprint_id=sprint_id, reason=f"ci_failed:{sid}")
                return {"ok": False, "paused": True, "sprint_id": sprint_id, "story_id": sid, "reason": "ci_failed", "pr_number": auth["pr_number"], "processed": processed}

            rev = review_pr(
                repo_slug=repo_slug, pr_number=auth["pr_number"], enrolled=enrolled, gh=gh_reviewer,
                agent=agent, agile=agile, review_id=auth.get("review_id"), reviewer_id=reviewer_id,
                ledger_path=ledger_path, status_mode="check-run",
            )
            if not rev.get("approved"):
                agile.rpc("pause_sprint", sprint_id=sprint_id, reason=f"review_not_approved:{sid}")
                return {"ok": False, "paused": True, "sprint_id": sprint_id, "story_id": sid, "reason": rev.get("reason") or "changes_requested", "review": rev, "processed": processed}

            shipped = ship_pr(
                repo_slug=repo_slug, pr_number=auth["pr_number"], enrolled=enrolled, gh=gh_builder,
                mirror_dir=mirror_dir, required_checks={ci_check: {GITHUB_ACTIONS_APP_ID}, REVIEW_CHECK_NAME: {review_app_id}},
                agile=agile, story_id=sid, review_id=auth.get("review_id"), require_review_status=False,
            )
            if not shipped.get("delivered"):
                agile.rpc("pause_sprint", sprint_id=sprint_id, reason=f"ship_failed:{sid}")
                return {"ok": False, "paused": True, "sprint_id": sprint_id, "story_id": sid, "reason": shipped.get("reason"), "ship": shipped, "processed": processed}

            agile.rpc("transition_story", story_id=sid, new_status="verified")
            oracle_res = None
            if uat_url:
                oracle_res = run_oracle(
                    repo_slug=repo_slug, uat_url=uat_url, enrolled=enrolled, agent=agent, agile=agile,
                    story_id=sid, delivery_id=shipped.get("delivery_id"), author_family=rev.get("author_family"), plan_out=plan_out,
                )
            processed.append({"story_id": sid, "pr_number": auth["pr_number"], "merge_sha": shipped["merge_sha"], "delivery_id": shipped.get("delivery_id"), "oracle": oracle_res})
        except Exception as exc:  # noqa: BLE001
            agile.rpc("pause_sprint", sprint_id=sprint_id, reason=f"exception:{type(exc).__name__}:{sid}")
            return {"ok": False, "paused": True, "sprint_id": sprint_id, "story_id": sid, "reason": f"exception:{type(exc).__name__}:{exc}", "processed": processed}

    return {"ok": True, "sprint_id": sprint_id, "completed_count": len(processed), "processed": processed}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-loop")
    parser.add_argument("--program", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--mirror-dir", required=True)
    parser.add_argument("--push-url", required=True)
    parser.add_argument("--enrolled-repos", default=str(DEFAULT_ENROLLED_REPOS_PATH))
    parser.add_argument("--agent-url", default="http://127.0.0.1:18790")
    parser.add_argument("--agent-token-file", required=True)
    parser.add_argument("--agile-url", default="http://127.0.0.1:18780")
    parser.add_argument("--agile-token-file", required=True)
    parser.add_argument("--builder-github-token-file", required=True)
    parser.add_argument("--reviewer-github-token-file", required=True)
    parser.add_argument("--review-app-id", type=int, required=True)
    parser.add_argument("--uat-url")
    parser.add_argument("--plan-out")
    parser.add_argument("--ledger-file", default="/var/lib/sovworks/qa/review_ledger.json")
    parser.add_argument("--select-model")
    parser.add_argument("--ci-check", default="test")
    args = parser.parse_args(argv)

    enrolled = load_enrolled_repos(args.enrolled_repos)
    res = run_active_sprint(
        program_code=args.program, repo_slug=args.repo, mirror_dir=args.mirror_dir, push_url=args.push_url,
        enrolled=enrolled, agent=AgentClient(load_token_file(args.agent_token_file), base_url=args.agent_url),
        agile=AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url),
        gh_builder=GitHubClient(load_token_file(args.builder_github_token_file)),
        gh_reviewer=GitHubClient(load_token_file(args.reviewer_github_token_file)),
        review_app_id=args.review_app_id, uat_url=args.uat_url, plan_out=args.plan_out,
        ledger_path=args.ledger_file, select={"model": args.select_model} if args.select_model else None, ci_check=args.ci_check,
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
