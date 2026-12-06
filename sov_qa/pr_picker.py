"""Read-only PR discovery and exact-head review evidence."""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Sequence
from urllib.parse import urlencode

from .auto_merge_orchestrator import validate_sha40
from .read_token import _base, _request, _token
from .run_job import assert_allowed_target, is_two_family_pr

REVIEW_APP_ID = 6029924
REVIEW_CHECK_NAME = "review/cross-family"
AUTO_LABEL = "sovworks-auto"


class PRPickerError(ValueError):
    pass


def is_valid_etag(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r'(?:W/)?"[\x21\x23-\x7e\x80-\xff]*"', value) is not None


def _target(owner, repo):
    assert_allowed_target(repo)
    if not isinstance(owner, str) or re.fullmatch(r"[A-Za-z0-9_.-]+", owner) is None or owner in {".", ".."}:
        raise ValueError("invalid_owner")


def _positive_id(value):
    if type(value) is not int or value <= 0:
        raise ValueError("invalid_pr")
    return value


def _validate_required_label(required_label):
    if required_label is None:
        return
    if not isinstance(required_label, str) or not required_label.strip():
        raise ValueError("invalid_label")


def _has_required_label(pr, required_label):
    if required_label is None:
        return True
    labels = pr.get("labels")
    if not isinstance(labels, list):
        return False
    return any(isinstance(label, dict) and label.get("name") == required_label for label in labels)


def _has_manual_merge_label(labels):
    if not isinstance(labels, list):
        return False
    for item in labels:
        name = item.get("name") if isinstance(item, dict) else item
        if isinstance(name, str) and name.casefold() in {"needs-mark", "needs-mark-merge"}:
            return True
    return False


def _weak_etag_equal(a: str, b: str) -> bool:
    return a.removeprefix("W/") == b.removeprefix("W/")


def fetch_open_prs_with_etag(owner: str, repo: str, *, github_token: str, etag: str | None = None, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0) -> dict:
    _target(owner, repo)
    _token(github_token)
    base = _base(api_base, allowed_hosts)
    headers = {}
    if etag is not None:
        if not is_valid_etag(etag):
            raise PRPickerError("invalid_etag")
        headers["If-None-Match"] = etag
    status, response_headers, prs = _request(
        "GET", f"{base}/repos/{owner}/{repo}/pulls?state=open&per_page=100",
        github_token, opener=opener, timeout_s=timeout_s, headers=headers,
        accepted=(200, 304) if etag is not None else (200,))
    raw_etag = response_headers.get("ETag")
    if status == 304:
        if raw_etag is not None and (
            not is_valid_etag(raw_etag) or etag is None or not _weak_etag_equal(etag, raw_etag)
        ):
            raise PRPickerError("etag_mismatch")
        return {
            "not_modified": True,
            "etag": raw_etag if raw_etag is not None else etag,
            "prs": None,
            "status": 304,
        }
    response_etag = raw_etag if is_valid_etag(raw_etag) else None
    if not isinstance(prs, list) or any(not isinstance(pr, dict) for pr in prs):
        raise ValueError("invalid_pr_response")
    _link = response_headers.get("Link") or response_headers.get("link") or ""
    if isinstance(_link, str) and 'rel="next"' in _link.lower():
        raise ValueError("pr_list_truncated")
    return {"not_modified": False, "etag": response_etag, "prs": prs, "status": 200}


DEFAULT_MAX_ERROR_RETRIES = 3


def _is_error_review_check(check: dict, *, check_name: str = REVIEW_CHECK_NAME) -> bool:
    output = check.get("output")
    if check.get("conclusion") == "success" or not isinstance(output, dict):
        return False

    title = output.get("title")
    if isinstance(title, str) and title.strip().casefold() == f"{check_name}: error".casefold():
        return True

    summary = output.get("summary")
    if isinstance(summary, str):
        for line in summary.splitlines():
            line = line.strip()
            if not line:
                break
            if line.casefold() == "verdict: error":
                return True
    return False


def _parse_utc_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    try:
        timestamp = datetime.fromisoformat(value)
        if timestamp.utcoffset() is None:
            return None
        return timestamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _is_ci_not_green_review_check(
    check: dict, *, check_name: str = REVIEW_CHECK_NAME
) -> bool:
    if (
        check.get("name") != check_name
        or check.get("status") != "completed"
        or check.get("conclusion") == "success"
    ):
        return False

    output = check.get("output")
    summary = output.get("summary") if isinstance(output, dict) else None
    if not isinstance(summary, str):
        return False

    for line in summary.splitlines():
        if not line.strip():
            break
        field, separator, value = line.partition(":")
        if (
            separator
            and field.strip().casefold() in {"reviewer_call_id", "code"}
            and value.strip().casefold() == "ci_not_green"
        ):
            return True
    return False


def _latest_green_ci_completed_at(
    all_ci_checks: Sequence[dict],
    *,
    required_ci_checks: Sequence[str] | None = None,
) -> datetime | None:
    latest_by_name = {}

    for check in all_ci_checks:
        name = check.get("name")
        if not isinstance(name, str) or not name.strip():
            continue

        started_at = _parse_utc_timestamp(check.get("started_at"))
        completed_at = _parse_utc_timestamp(check.get("completed_at"))
        check_id = check.get("id")
        cid = check_id if type(check_id) is int else 0

        previous = latest_by_name.get(name)
        if previous is None:
            supersedes = True
        else:
            prev_started, prev_id, prev_check, _ = previous
            if started_at is not None and prev_started is not None:
                supersedes = (started_at, cid) > (prev_started, prev_id)
            elif started_at is None and prev_started is None:
                supersedes = cid > prev_id
            elif started_at is None:
                supersedes = check.get("status") != "completed" and cid > max(0, prev_id)
            else:
                supersedes = prev_check.get("status") == "completed" or cid > prev_id

        if supersedes:
            latest_by_name[name] = (started_at, cid, check, completed_at)

    names = latest_by_name if required_ci_checks is None else required_ci_checks
    latest_completed_at = None
    for name in names:
        latest = latest_by_name.get(name)
        if latest is None:
            return None
        _, _, check, completed_at = latest
        if (
            check.get("status") != "completed"
            or check.get("conclusion") != "success"
            or completed_at is None
        ):
            return None
        if latest_completed_at is None or completed_at > latest_completed_at:
            latest_completed_at = completed_at

    return latest_completed_at


def has_current_review_check(
    owner: str,
    repo: str,
    head_sha: str,
    *,
    github_token: str,
    check_name=REVIEW_CHECK_NAME,
    review_app_id=REVIEW_APP_ID,
    opener=None,
    api_base="https://api.github.com",
    allowed_hosts=None,
    timeout_s=30.0,
    require_success: bool = False,
    max_error_retries: int = DEFAULT_MAX_ERROR_RETRIES,
    required_ci_checks: Sequence[str] | None = None,
) -> bool:
    _target(owner, repo)
    validate_sha40(head_sha)
    _token(github_token)
    base = _base(api_base, allowed_hosts)
    if (
        not isinstance(check_name, str)
        or not check_name.strip()
        or type(review_app_id) is not int
        or review_app_id <= 0
    ):
        raise ValueError("invalid_review_identity")
    if not isinstance(require_success, bool):
        raise ValueError("invalid_review_identity")
    if type(max_error_retries) is not int or max_error_retries < 0:
        raise ValueError("invalid_review_identity")

    all_checks = []
    for page in range(1, 101):
        url = f"{base}/repos/{owner}/{repo}/commits/{head_sha}/check-runs?filter=all&per_page=100"
        if page > 1:
            url += f"&page={page}"
        _, headers, data = _request(
            "GET", url, github_token, opener=opener, timeout_s=timeout_s
        )
        if not isinstance(data, dict) or not isinstance(data.get("check_runs"), list):
            raise ValueError("invalid_check_response")
        all_checks.extend(data["check_runs"])
        link_value = headers.get("Link") or headers.get("link") or ""
        if not (isinstance(link_value, str) and 'rel="next"' in link_value.lower()):
            break
    else:
        raise ValueError("check_list_truncated")

    review_checks = []
    all_ci_checks = []
    for check in all_checks:
        if not isinstance(check, dict) or check.get("head_sha") != head_sha:
            continue
        app = check.get("app")
        from_review_app = isinstance(app, dict) and app.get("id") == review_app_id
        if check.get("name") == check_name:
            if from_review_app and type(app.get("id")) is int:
                review_checks.append(check)
        elif not require_success and not from_review_app:
            all_ci_checks.append(check)

    if require_success:
        latest = None
        latest_key = None
        for check in review_checks:
            if type(check.get("id")) is not int or check["id"] <= 0:
                continue
            started = check.get("started_at")
            key = (check["id"], started if isinstance(started, str) else "")
            if latest is None or key > latest_key:
                latest = check
                latest_key = key
        return bool(
            latest is not None
            and latest.get("status") == "completed"
            and latest.get("conclusion") == "success"
        )

    latest_ci_completed_at = _latest_green_ci_completed_at(
        all_ci_checks, required_ci_checks=required_ci_checks
    )
    error_count = 0
    for check in review_checks:
        if check.get("status") != "completed":
            continue
        if _is_error_review_check(check, check_name=check_name):
            error_count += 1
            continue
        if latest_ci_completed_at is not None and _is_ci_not_green_review_check(
            check, check_name=check_name
        ):
            review_completed_at = _parse_utc_timestamp(check.get("completed_at"))
            if (
                review_completed_at is not None
                and latest_ci_completed_at > review_completed_at
            ):
                continue
        return True

    return error_count > 0 and error_count >= max_error_retries



def _two_family_header(check, head_sha):
    output = check.get("output")
    summary = output.get("summary") or output.get("text") if isinstance(output, dict) else None
    if not isinstance(summary, str):
        return None
    lines = summary.splitlines()
    if not lines or lines[0] != f"head_sha: {head_sha}":
        return None
    fields = {}
    required = {"reviewer_family", "author_family", "verdict"}
    for line in lines[1:]:
        if not line.strip():
            break
        field, _, value = line.partition(":")
        if field not in required:
            continue
        if field in fields or not value.strip():
            return None
        fields[field] = value.strip()
    if fields.keys() != required or fields["verdict"] not in {"APPROVE", "REWORK", "ERROR"}:
        return None
    reviewer = fields["reviewer_family"].casefold()
    if reviewer == "unavailable":
        return None
    return reviewer, fields["author_family"].casefold(), fields["verdict"]


def has_two_family_review_checks(owner, repo, head_sha, *, github_token, check_name=REVIEW_CHECK_NAME, review_app_id=REVIEW_APP_ID, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0) -> bool:
    _target(owner, repo)
    validate_sha40(head_sha)
    _token(github_token)
    base = _base(api_base, allowed_hosts)
    if not isinstance(check_name, str) or not check_name.strip() or type(review_app_id) is not int or review_app_id <= 0:
        raise ValueError("invalid_review_identity")
    query = urlencode({"check_name": check_name, "filter": "all", "per_page": 100})
    latest = {}
    latest_blocking_key = None
    latest_blocking_id = 0
    for page in range(1, 101):
        url = f"{base}/repos/{owner}/{repo}/commits/{head_sha}/check-runs?{query}"
        if page > 1:
            url += f"&page={page}"
        _, headers, data = _request("GET", url, github_token, opener=opener, timeout_s=timeout_s)
        if not isinstance(data, dict) or not isinstance(data.get("check_runs"), list):
            raise ValueError("invalid_check_response")
        for check in data["check_runs"]:
            if not isinstance(check, dict):
                continue
            app = check.get("app")
            if (
                check.get("name") != check_name or check.get("head_sha") != head_sha
                or not isinstance(app, dict)
                or type(app.get("id")) is not int or app["id"] != review_app_id
            ):
                continue
            started = check.get("started_at")
            run_id = check.get("id")
            key = (started if isinstance(started, str) else "", run_id if type(run_id) is int else 0)
            parsed = _two_family_header(check, head_sha)
            completed = check.get("status") == "completed"
            approved = (completed and check.get("conclusion") == "success"
                        and parsed is not None and parsed[2] == "APPROVE")
            if not approved and not key[0]:
                if key[1] <= 0:
                    return False
                latest_blocking_id = max(latest_blocking_id, key[1])
            elif not completed or parsed is None:
                if latest_blocking_key is None or key > latest_blocking_key:
                    latest_blocking_key = key
            if parsed is None:
                continue
            family, author, _ = parsed
            previous = latest.get(family)
            if previous is None:
                latest[family] = (key, author, approved)
                continue
            previous_key = previous[0]
            order_key, previous_order_key = key, previous_key
            if (not key[0] or not previous_key[0]) and key[1] > 0 and previous_key[1] > 0:
                order_key, previous_order_key = key[1], previous_key[1]
            if order_key > previous_order_key:
                latest[family] = (key, author, approved)
            elif order_key == previous_order_key and (author != previous[1] or not approved):
                latest[family] = (key, author, False)
        link = headers.get("Link") or headers.get("link") or ""
        if not (isinstance(link, str) and 'rel="next"' in link.lower()):
            break
    else:
        raise ValueError("check_list_truncated")
    return (
        len(latest) >= 2
        and all(family != author and approved for family, (_, author, approved) in latest.items())
        and len({author for _, author, _ in latest.values()}) == 1
        and (latest_blocking_key is None or latest_blocking_key < min(key for key, _, _ in latest.values()))
        and (latest_blocking_id == 0 or all(key[1] > latest_blocking_id for key, _, _ in latest.values()))
    )


def pick_review_candidates(owner: str, repo: str, prs: list[dict], *, github_token: str, check_name=REVIEW_CHECK_NAME, review_app_id=REVIEW_APP_ID, required_label: str | None = AUTO_LABEL, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0, max_error_retries: int = DEFAULT_MAX_ERROR_RETRIES, required_ci_checks: Sequence[str] | None = None) -> list[dict]:
    _target(owner, repo)
    _token(github_token)
    _base(api_base, allowed_hosts)
    _validate_required_label(required_label)
    if type(max_error_retries) is not int or max_error_retries < 0:
        raise ValueError("invalid_review_identity")
    if not isinstance(prs, list):
        raise ValueError("invalid_pr_response")
    candidates = []
    for pr in prs:
        if not isinstance(pr, dict):
            raise ValueError("invalid_pr_response")
        if pr.get("draft") or pr.get("state") != "open":
            continue
        if not _has_required_label(pr, required_label):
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
                                    allowed_hosts=allowed_hosts, timeout_s=timeout_s,
                                    require_success=False, max_error_retries=max_error_retries, required_ci_checks=required_ci_checks):
            continue
        user = pr.get("user")
        candidates.append({"owner": owner, "repo": repo, "pr": number,
                           "head_sha": head_sha, "base_sha": base_sha,
                           "updated_at": pr.get("updated_at"),
                           "author_login": user.get("login", "") if isinstance(user, dict) else ""})
    return sorted(candidates, key=lambda candidate: candidate["pr"])


def pick_merge_candidates(owner, repo, prs, *, github_token, check_name=REVIEW_CHECK_NAME, review_app_id=REVIEW_APP_ID, required_label: str | None = AUTO_LABEL, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0) -> list[dict]:
    _target(owner, repo)
    _token(github_token)
    _base(api_base, allowed_hosts)
    _validate_required_label(required_label)
    if not isinstance(prs, list):
        raise ValueError("invalid_pr_response")
    candidates = []
    for pr in prs:
        if not isinstance(pr, dict):
            raise ValueError("invalid_pr_response")
        if pr.get("draft") or pr.get("state") != "open":
            continue
        if not _has_required_label(pr, required_label):
            continue
        head, base = pr.get("head"), pr.get("base")
        if not isinstance(head, dict) or not isinstance(base, dict):
            raise ValueError("invalid_pr_response")
        head_sha = validate_sha40(head.get("sha"))
        base_sha = validate_sha40(base.get("sha"))
        number = _positive_id(pr.get("number"))
        if _has_manual_merge_label(pr.get("labels")):
            continue
        review_options = dict(github_token=github_token, check_name=check_name, review_app_id=review_app_id,
                              opener=opener, api_base=api_base, allowed_hosts=allowed_hosts, timeout_s=timeout_s)
        if is_two_family_pr(repo, pr.get("files") if isinstance(pr.get("files"), list) else None):
            review_ok = has_two_family_review_checks(owner, repo, head_sha, **review_options)
        else:
            review_ok = has_current_review_check(owner, repo, head_sha, require_success=True, **review_options)
        if not review_ok:
            continue
        user = pr.get("user")
        candidates.append({"owner": owner, "repo": repo, "pr": number,
                           "head_sha": head_sha, "base_sha": base_sha,
                           "updated_at": pr.get("updated_at"),
                           "author_login": user.get("login", "") if isinstance(user, dict) else ""})
    return sorted(candidates, key=lambda candidate: candidate["pr"])
