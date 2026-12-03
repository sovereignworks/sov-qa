"""Review-only job; never invokes merge or deployment.

Findings: the supplied snapshot has no author-family field, and autopilot
requires configuration not specified by this milestone. The default adapter
uses SOV_QA_AUTHOR_FAMILIES (a JSON login-to-family map) and
SOV_QA_AGENT_URL; missing configuration produces a failure check. Review and
governance packs resolve beneath mirror_root/repo. Custom review callbacks
return verdict, summary, reviewer_family, reviewer_call_id, and author_family;
a configured author identity takes precedence over callback metadata.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path

from .auto_merge_orchestrator import validate_sha40
from .pr_autopilot import fetch_pr_snapshot, run_pr_autopilot
from .pr_picker import REVIEW_CHECK_NAME, _positive_id, _target
from .read_token import DEFAULT_MIRROR_ROOT, _base, _request, _scrub, _token, scoped_read_token
from .run_job import assert_allowed_files, assert_allowed_target


class ReviewJobError(RuntimeError):
    """A fixed, non-secret review failure."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_arguments\n")


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def post_review_check_run(owner: str, repo: str, head_sha: str, *, verdict: str, summary: str, reviewer_family: str, reviewer_call_id: str, review_app_token: str, check_name=REVIEW_CHECK_NAME, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0) -> dict:
    try:
        _target(owner, repo)
        validate_sha40(head_sha)
        _token(review_app_token)
        base = _base(api_base, allowed_hosts)
        if not _text(reviewer_family) or not _text(reviewer_call_id) or not _text(check_name):
            raise ValueError
        if not isinstance(verdict, str) or not isinstance(summary, str):
            raise ValueError
        conclusion = "success" if verdict == "APPROVE" else "failure"
        output = _scrub({
            "title": f"{check_name}: {verdict}",
            "summary": (f"head_sha: {head_sha}\nverdict: {verdict}\n"
                        f"reviewer_family: {reviewer_family}\nreviewer_call_id: {reviewer_call_id}\n\n{summary}")
        }, review_app_token)
        payload = {"name": check_name, "head_sha": head_sha, "status": "completed",
                   "conclusion": conclusion, "output": output}
        _, _, result = _request("POST", f"{base}/repos/{owner}/{repo}/check-runs",
                                review_app_token, opener=opener, timeout_s=timeout_s,
                                payload=payload, accepted=(201,))
        if not isinstance(result, dict):
            raise ValueError
        return _scrub(result, review_app_token)
    except Exception:
        raise ReviewJobError("review_check_post_failed") from None


def _configured_author(snapshot):
    family = _text(snapshot.get("author_family"))
    if family:
        return family
    mapping = json.loads(os.environ.get("SOV_QA_AUTHOR_FAMILIES", "{}"))
    if not isinstance(mapping, dict):
        raise ReviewJobError("invalid_author_mapping")
    return _text(mapping.get(snapshot.get("author_login")))


def run_review_job_for_pr(owner: str, repo: str, pr: int, *, read_token: str, review_app_token: str, sov_agent_token: str, review_fn=None, expected_head_sha: str | None = None, check_name=REVIEW_CHECK_NAME, opener=None, api_base="https://api.github.com", allowed_hosts=None, mirror_root=DEFAULT_MIRROR_ROOT, timeout_s=600.0) -> dict:
    assert_allowed_target(repo)
    try:
        _target(owner, repo)
        _positive_id(pr)
        for token in (read_token, review_app_token, sov_agent_token):
            _token(token)
        _base(api_base, allowed_hosts)
        if expected_head_sha is not None:
            validate_sha40(expected_head_sha)
        snapshot = fetch_pr_snapshot(owner, repo, pr, github_token=read_token,
                                     opener=opener, api_base=api_base, allowed_hosts=allowed_hosts)
        head_sha = validate_sha40(snapshot["head_sha"])
        validate_sha40(snapshot["base_sha"])
    except Exception:
        raise ReviewJobError("review_snapshot_failed") from None
    if expected_head_sha is not None and head_sha != expected_head_sha:
        raise ReviewJobError("review_head_drift")
    secrets = (read_token, review_app_token, sov_agent_token)
    verdict, summary = "ERROR", "review_failed"
    reviewer_family, reviewer_call_id = "unavailable", "unavailable"
    try:
        assert_allowed_files(snapshot["files"])
    except Exception:
        summary = "protected_path_requires_human"
    else:
        try:
            author_family = _configured_author(snapshot)
            if review_fn is not None:
                result = review_fn(copy.deepcopy(snapshot))
            else:
                agent_url = os.environ.get("SOV_QA_AGENT_URL", "")
                if not author_family or not agent_url:
                    raise ReviewJobError("review_configuration_missing")
                root = Path(mirror_root) / repo
                result = run_pr_autopilot(
                    owner=owner, repo=repo, pr=pr, github_token=read_token,
                    sov_agent_url=agent_url, sov_agent_token=sov_agent_token,
                    review_pack_dir=root / "review_pack",
                    governance_pack_dir=root / "governance_pack",
                    author_family=author_family, dry_run=True, post_comment=False,
                    github_opener=opener, api_base=api_base, allowed_hosts=allowed_hosts,
                    timeout_s=timeout_s, expected_head_sha=head_sha,
                    snapshot=copy.deepcopy(snapshot))
            if not isinstance(result, dict):
                raise ReviewJobError("invalid_review_result")
            review = result.get("review", result)
            if not isinstance(review, dict):
                raise ReviewJobError("invalid_review_result")
            author_family = author_family or _text(result.get("author_family"))
            family = _text(review.get("reviewer_family"))
            call_id = _text(review.get("reviewer_call_id"))
            if not author_family or not family or not call_id or family.casefold() == author_family.casefold():
                raise ReviewJobError("opposite_family_required")
            reviewer_family, reviewer_call_id = family, call_id
            verdict = review.get("verdict", "ERROR")
            summary = review.get("summary", "review_completed")
            if not isinstance(verdict, str) or not isinstance(summary, str):
                raise ReviewJobError("invalid_review_result")
            if result.get("ok") is False or review.get("ok") is False:
                verdict, summary = "ERROR", "review_failed"
        except Exception:
            verdict, summary = "ERROR", "review_failed_or_identity_invalid"
    clean = _scrub({"verdict": verdict, "summary": summary,
                    "reviewer_family": reviewer_family, "reviewer_call_id": reviewer_call_id}, *secrets)
    # Preserve the actual decision even if redaction changes its display text.
    approved = verdict == "APPROVE"
    check = post_review_check_run(
        owner, repo, head_sha, verdict="APPROVE" if approved else "ERROR",
        summary=f"reported_verdict: {clean['verdict']}\n{clean['summary']}",
        reviewer_family=clean["reviewer_family"], reviewer_call_id=clean["reviewer_call_id"],
        review_app_token=review_app_token, check_name=check_name, opener=opener,
        api_base=api_base, allowed_hosts=allowed_hosts, timeout_s=timeout_s)
    return _scrub({"ok": approved, "owner": owner, "repo": repo, "pr": pr,
                   "head_sha": head_sha, **clean, "check_run": check}, *secrets)


def main(argv=None):
    parser = _Parser(description="Run a review-only PR job")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--read-token-cmd", default="default")
    parser.add_argument("--review-app-token-file", required=True, type=Path)
    parser.add_argument("--sov-agent-token-file", required=True, type=Path)
    parser.add_argument("--api-base", default="https://api.github.com")
    parser.add_argument("--mirror-root", default=DEFAULT_MIRROR_ROOT)
    args = parser.parse_args(argv)
    try:
        _target(args.owner, args.repo)
        _positive_id(args.pr)
        _base(args.api_base)
        command = None if args.read_token_cmd == "default" else json.loads(args.read_token_cmd)
        review_token = _token(args.review_app_token_file.read_text(encoding="ascii").strip())
        agent_token = _token(args.sov_agent_token_file.read_text(encoding="ascii").strip())
        with scoped_read_token(cmd=command, api_base=args.api_base) as token:
            result = run_review_job_for_pr(args.owner, args.repo, args.pr,
                read_token=token, review_app_token=review_token, sov_agent_token=agent_token,
                api_base=args.api_base, mirror_root=args.mirror_root)
        print(json.dumps(result, allow_nan=False))
        return 0 if result["ok"] else 1
    except Exception:
        print(json.dumps({"ok": False, "error": "review_job_failed"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
