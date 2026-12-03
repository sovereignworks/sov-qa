"""Read-only PR discovery and exact-head review evidence."""
from __future__ import annotations

import re

from .auto_merge_orchestrator import validate_sha40
from .read_token import _base, _request, _token
from .run_job import assert_allowed_target

REVIEW_APP_ID = 6029924
REVIEW_CHECK_NAME = "sovworks-review"


def _target(owner, repo):
    assert_allowed_target(repo)
    if not isinstance(owner, str) or re.fullmatch(r"[A-Za-z0-9_.-]+", owner) is None or owner in {".", ".."}:
        raise ValueError("invalid_owner")


def _positive_id(value):
    if type(value) is not int or value <= 0:
        raise ValueError("invalid_pr")
    return value


def fetch_open_prs_with_etag(owner: str, repo: str, *, github_token: str, etag: str | None = None, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0) -> dict:
    _target(owner, repo)
    _token(github_token)
    base = _base(api_base, allowed_hosts)
    headers = {}
    if etag is not None:
        if not isinstance(etag, str) or any(ord(c) < 32 or ord(c) == 127 for c in etag):
            raise ValueError("invalid_etag")
        headers["If-None-Match"] = etag
    status, response_headers, prs = _request(
        "GET", f"{base}/repos/{owner}/{repo}/pulls?state=open&per_page=100",
        github_token, opener=opener, timeout_s=timeout_s, headers=headers, accepted=(200, 304))
    response_etag = response_headers.get("ETag")
    if status == 304:
        return {"not_modified": True, "etag": response_etag or etag, "prs": None, "status": 304}
    if not isinstance(prs, list) or any(not isinstance(pr, dict) for pr in prs):
        raise ValueError("invalid_pr_response")
    # Fail closed rather than treating a truncated repository as fully scanned.
    if 'rel="next"' in response_headers.get("Link", ""):
        raise ValueError("pr_list_truncated")
    return {"not_modified": False, "etag": response_etag, "prs": prs, "status": 200}


def has_current_review_check(owner: str, repo: str, head_sha: str, *, github_token: str, check_name=REVIEW_CHECK_NAME, review_app_id=REVIEW_APP_ID, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0) -> bool:
    _target(owner, repo)
    validate_sha40(head_sha)
    _token(github_token)
    base = _base(api_base, allowed_hosts)
    if not isinstance(check_name, str) or not check_name.strip() or type(review_app_id) is not int or review_app_id <= 0:
        raise ValueError("invalid_review_identity")
    for page in range(1, 101):
        url = f"{base}/repos/{owner}/{repo}/commits/{head_sha}/check-runs?per_page=100"
        if page > 1:
            url += f"&page={page}"
        _, headers, data = _request("GET", url, github_token, opener=opener, timeout_s=timeout_s)
        if not isinstance(data, dict) or not isinstance(data.get("check_runs"), list):
            raise ValueError("invalid_check_response")
        for check in data["check_runs"]:
            if not isinstance(check, dict):
                continue
            app = check.get("app")
            if (check.get("name") == check_name and check.get("status") == "completed"
                    and check.get("head_sha") == head_sha and isinstance(app, dict)
                    and type(app.get("id")) is int and app["id"] == review_app_id):
                return True
        if 'rel="next"' not in headers.get("Link", ""):
            return False
    raise ValueError("check_list_truncated")


def pick_review_candidates(owner: str, repo: str, prs: list[dict], *, github_token: str, check_name=REVIEW_CHECK_NAME, review_app_id=REVIEW_APP_ID, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0) -> list[dict]:
    _target(owner, repo)
    _token(github_token)
    _base(api_base, allowed_hosts)
    if not isinstance(prs, list):
        raise ValueError("invalid_pr_response")
    candidates = []
    for pr in prs:
        if not isinstance(pr, dict):
            raise ValueError("invalid_pr_response")
        if pr.get("draft") or pr.get("state") != "open":
            continue
        head, base = pr.get("head"), pr.get("base")
        if not isinstance(head, dict) or not isinstance(base, dict):
            raise ValueError("invalid_pr_response")
        head_sha = validate_sha40(head.get("sha"))
        base_sha = validate_sha40(base.get("sha"))
        number = _positive_id(pr.get("number"))
        if has_current_review_check(owner, repo, head_sha, github_token=github_token,
                                    check_name=check_name, review_app_id=review_app_id,
                                    opener=opener, api_base=api_base,
                                    allowed_hosts=allowed_hosts, timeout_s=timeout_s):
            continue
        user = pr.get("user")
        candidates.append({"owner": owner, "repo": repo, "pr": number,
                           "head_sha": head_sha, "base_sha": base_sha,
                           "updated_at": pr.get("updated_at"),
                           "author_login": user.get("login", "") if isinstance(user, dict) else ""})
    return sorted(candidates, key=lambda candidate: candidate["pr"])
