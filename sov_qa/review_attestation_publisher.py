# FILE: sov_qa/review_attestation_publisher.py
"""Publish review checks from verified broker attestations."""

from __future__ import annotations

import math
import os
import re
import subprocess
import urllib.parse
from collections.abc import Sequence
from datetime import datetime, timezone

from .auto_merge_orchestrator import validate_sha40
from .pr_picker import REVIEW_CHECK_NAME, _positive_id, _target
from .read_token import _base, _request, _scrub, _token
from .run_job import assert_allowed_target, is_two_family_pr


_LINK_ENTRY = re.compile(
    r'\s*<([^<>]+)>\s*\x3b\s*rel\s*=\s*"([^"]+)"\s*(?:,|$)',
    re.IGNORECASE,
)


def _next_link(headers):
    next_urls = []
    for header in headers:
        if not isinstance(header, str) or not header.strip() or header.rstrip().endswith(","):
            raise ValueError("invalid_link_header")
        remaining = header.strip()
        while remaining:
            match = _LINK_ENTRY.match(remaining)
            if match is None:
                raise ValueError("invalid_link_header")
            url, relations = match.groups()
            if "next" in relations.lower().split():
                next_urls.append(url)
            remaining = remaining[match.end():].strip()
    if len(next_urls) > 1:
        raise ValueError("invalid_link_header")
    return next_urls[0] if next_urls else None


def _pr_file_paths(pr_url, pr, pr_data, read_token, *, opener, timeout_s):
    from .review_job import ReviewJobError

    files_url = f"{pr_url}/files"
    expected_url = urllib.parse.urlsplit(files_url)
    repository_id = pr_data.get("base")
    if isinstance(repository_id, dict):
        repository_id = repository_id.get("repo")
    if isinstance(repository_id, dict):
        repository_id = repository_id.get("id")

    allowed_paths = {expected_url.path}
    if type(repository_id) is int and repository_id > 0:
        allowed_paths.add(f"/repositories/{repository_id}/pulls/{pr}/files")

    paths = []
    filenames = set()
    expected_count = pr_data.get("changed_files")
    try:
        if "changed_files" in pr_data and (
            type(expected_count) is not int or expected_count < 1
        ):
            raise ValueError("invalid_changed_files_count")

        for page in range(1, 31):
            query = "per_page=100" if page == 1 else f"per_page=100&page={page}"
            url = f"{files_url}?{query}"
            _, headers, rows = _request(
                "GET", url, read_token, opener=opener, timeout_s=timeout_s
            )
            if not isinstance(rows, list) or not 1 <= len(rows) <= 100:
                raise ValueError("invalid_files_page")

            for row in rows:
                if not isinstance(row, dict):
                    raise ValueError("invalid_file")
                filename = row.get("filename")
                if not isinstance(filename, str) or not filename.strip() or filename in filenames:
                    raise ValueError("invalid_filename")
                filenames.add(filename)
                paths.append(filename)
                if "previous_filename" in row:
                    previous = row["previous_filename"]
                    if not isinstance(previous, str) or not previous.strip():
                        raise ValueError("invalid_previous_filename")
                    paths.append(previous)

            links = []
            if headers is not None:
                get_all = getattr(headers, "get_all", None)
                if get_all is not None:
                    links = get_all("Link") or []
                else:
                    link = headers.get("Link") or headers.get("link")
                    if link is not None:
                        links = [link]

            next_url = _next_link(links)
            if next_url is None:
                if expected_count is not None and expected_count != len(filenames):
                    raise ValueError("incomplete_files")
                if expected_count is None and len(filenames) >= 3000:
                    raise ValueError("possibly_truncated_files")
                return paths

            if page == 30 or len(rows) != 100:
                raise ValueError("incomplete_files")

            candidate = urllib.parse.urlsplit(urllib.parse.urljoin(url, next_url))
            params = urllib.parse.parse_qs(candidate.query, strict_parsing=True)
            if (
                candidate.scheme != expected_url.scheme
                or candidate.netloc != expected_url.netloc
                or candidate.path not in allowed_paths
                or candidate.fragment
                or params != {"per_page": ["100"], "page": [str(page + 1)]}
            ):
                raise ValueError("invalid_files_page_link")
    except Exception:
        raise ReviewJobError("pr_fetch_failed", step="fetch_pr_snapshot") from None

    raise ReviewJobError("pr_fetch_failed", step="fetch_pr_snapshot")


def _extract_commit_trailer_author_call_id(commit_message: str) -> str | None:
    from .review_job import ReviewJobError, _AUTHOR_CALL_ID_RE

    if "\x00" in commit_message:
        raise ReviewJobError("author_attestation_failed", step="author_attestation")

    clean_env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    clean_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_DIR=os.devnull)
    try:
        proc = subprocess.run(
            ["git", "interpret-trailers", "--parse", "--unfold"],
            input=commit_message.encode('utf-8'),
            capture_output=True,
            check=False,
            timeout=5,
            env=clean_env,
            cwd=os.path.sep,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReviewJobError("author_attestation_failed", step="author_attestation") from exc
    if proc.returncode != 0:
        raise ReviewJobError("author_attestation_failed", step="author_attestation")

    try:
        decoded = proc.stdout.decode('utf-8', errors='strict')
    except UnicodeDecodeError as exc:
        raise ReviewJobError("author_attestation_failed", step="author_attestation") from exc

    found: set[str] = set()
    for line in decoded.split('\n'):
        key, sep, val = line.partition(":")
        if not sep or key.strip(' \t').casefold() != "sov-author-call-id":
            continue
        val = val.strip(' \t')
        if re.fullmatch(_AUTHOR_CALL_ID_RE, val) is None:
            raise ReviewJobError("invalid_author_call_id", step="extract_author_call_id")
        found.add(val)
    if len(found) > 1:
        raise ReviewJobError("ambiguous_author_call_id", step="extract_author_call_id")
    return next(iter(found), None)


def _verify_review(
    call_id, *, agent_base, agent_token, agent_opener, timeout_s,
    expected_repo, head_sha, author_family,
):
    from .merge_job import extract_canonical_approve_verdict
    from .review_job import ReviewJobError, _broker_get

    def invalid():
        return ReviewJobError("invalid_review_attestation", step="review_attestation")

    def get_record(url):
        try:
            status, record = _broker_get(
                url, agent_token, opener=agent_opener, timeout_s=timeout_s
            )
        except Exception:
            raise invalid() from None
        if status != 200 or not isinstance(record, dict):
            raise invalid()
        return record

    quoted = urllib.parse.quote(call_id, safe="")
    call_url = f"{agent_base}/v1/calls/{quoted}"
    att = get_record(f"{call_url}/attestation")
    call_row = get_record(call_url)
    target_repo = att.get("target_repo")
    if (
        att.get("ok") is not True
        or att.get("review_tier") != "top"
        or not isinstance(target_repo, str)
        or target_repo != expected_repo
    ):
        raise invalid()
    if att.get("head_sha") != head_sha or call_row.get("head_sha") != head_sha:
        raise ReviewJobError("head_sha_mismatch", step="review_attestation")
    try:
        extract_canonical_approve_verdict(att, call_row, call_id)
    except ValueError as exc:
        if str(exc) == "head_sha_mismatch":
            raise ReviewJobError("head_sha_mismatch", step="review_attestation") from None
        raise invalid() from None

    family = att.get("family")
    if not isinstance(family, str) or family.strip().casefold() in {"", "unavailable"}:
        raise invalid()
    family = family.strip()
    if family.casefold() == author_family.strip().casefold():
        raise ReviewJobError("opposite_family_required", step="review_attestation")

    lane_key = att.get("lane_key")
    if lane_key is not None and (
        not isinstance(lane_key, str) or lane_key.splitlines() != [lane_key]
    ):
        raise invalid()

    return {"reviewer_family": family, "call_id": call_id, "lane_key": lane_key}


_STRICT_UTC_TS_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|\+00:00)"
)


def _parse_strict_utc_timestamp(value: object) -> float:
    from datetime import datetime, timezone

    if not isinstance(value, str) or _STRICT_UTC_TS_RE.fullmatch(value) is None:
        raise ValueError("committer date must be strict RFC3339 UTC")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    commit_time = datetime.fromisoformat(normalized)
    if commit_time.utcoffset() != timezone.utc.utcoffset(None):
        raise ValueError("committer date must be in UTC")
    return commit_time.timestamp()


def publish_attested_review_checks(
    owner: str,
    repo: str,
    pr: int,
    head_sha: str,
    review_call_ids: Sequence[str],
    *,
    read_token: str,
    review_app_token: str,
    sov_agent_token: str,
    agent_url: str | None = None,
    author_call_id: str | None = None,
    check_name: str = REVIEW_CHECK_NAME,
    opener=None,
    agent_opener=None,
    api_base: str = "https://api.github.com",
    allowed_hosts=None,
    timeout_s: float = 30.0,
    require_two_families: bool = True,
    dry_run: bool = False,
) -> dict:
    from .review_job import (
        ReviewJobError,
        _AUTHOR_CALL_ID_RE,
        _resolve_error_code,
        _validate_agent_url,
        build_review_check_payload,
        extract_author_call_id,
        post_review_check_run,
        resolve_author_family_from_broker,
    )

    try:
        assert_allowed_target(repo)
        _target(owner, repo)
        _positive_id(pr)
        validate_sha40(head_sha)
        read_token = _token(read_token)
        review_app_token = _token(review_app_token)
        sov_agent_token = _token(sov_agent_token)
        base = _base(api_base, allowed_hosts)
    except Exception as exc:
        raise ReviewJobError(
            _resolve_error_code(exc, "validate_args"), step="validate_args"
        ) from None
    secrets = (read_token, review_app_token, sov_agent_token)

    if (
        not isinstance(dry_run, bool)
        or not isinstance(require_two_families, bool)
        or isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
    ):
        raise ReviewJobError("invalid_arguments", step="validate_args")
    try:
        timeout_s = float(timeout_s)
    except (OverflowError, ValueError):
        raise ReviewJobError("invalid_arguments", step="validate_args") from None
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ReviewJobError("invalid_arguments", step="validate_args")

    resolved_agent_url = (
        agent_url
        if agent_url is not None
        else (os.environ.get("SOV_AGENT_URL") or "http://127.0.0.1:18790")
    )
    agent_base = _validate_agent_url(resolved_agent_url)

    if not isinstance(review_call_ids, (list, tuple)) or not review_call_ids:
        raise ReviewJobError("invalid_arguments", step="validate_args")
    call_ids = tuple(review_call_ids)
    if any(
        not isinstance(call_id, str) or re.fullmatch(_AUTHOR_CALL_ID_RE, call_id) is None
        for call_id in call_ids
    ):
        raise ReviewJobError("invalid_arguments", step="validate_args")
    if len({call_id.lower() for call_id in call_ids}) != len(call_ids):
        raise ReviewJobError("duplicate_review_call_id", step="validate_args")

    expected_repo = f"{owner}/{repo}"
    pr_url = f"{base}/repos/{expected_repo}/pulls/{pr}"
    try:
        _, _, pr_data = _request("GET", pr_url, read_token, opener=opener, timeout_s=timeout_s)
    except Exception:
        raise ReviewJobError("pr_fetch_failed", step="fetch_pr_snapshot") from None
    if (
        not isinstance(pr_data, dict)
        or pr_data.get("state") != "open"
        or pr_data.get("draft") is not False
    ):
        raise ReviewJobError("pr_not_open", step="fetch_pr_snapshot")
    pr_body = pr_data.get("body")
    if pr_body is not None and not isinstance(pr_body, str):
        raise ReviewJobError("invalid_pr_body", step="fetch_pr_snapshot")
    head = pr_data.get("head")
    if not isinstance(head, dict) or head.get("sha") != head_sha:
        raise ReviewJobError("head_sha_mismatch", step="fetch_pr_snapshot")
    expected_branch = head.get("ref")
    if (
        not isinstance(expected_branch, str)
        or expected_branch.strip() != expected_branch
        or not expected_branch
    ):
        raise ReviewJobError("author_attestation_failed", step="author_attestation")

    commit_url = f"{base}/repos/{owner}/{repo}/commits/{head_sha}"
    try:
        _, _, commit_data = _request(
            "GET", commit_url, read_token, opener=opener, timeout_s=timeout_s
        )
    except Exception:
        raise ReviewJobError("pr_fetch_failed", step="fetch_pr_snapshot") from None
    if not isinstance(commit_data, dict) or commit_data.get("sha") != head_sha:
        raise ReviewJobError("author_attestation_failed", step="author_attestation")
    commit_obj = commit_data.get("commit")
    if not isinstance(commit_obj, dict):
        raise ReviewJobError("author_attestation_failed", step="author_attestation")
    commit_message = commit_obj.get("message")
    if not isinstance(commit_message, str):
        raise ReviewJobError("author_attestation_failed", step="author_attestation")
    committer = commit_obj.get("committer")
    committer_date = committer.get("date") if isinstance(committer, dict) else None
    try:
        head_commit_ts = _parse_strict_utc_timestamp(committer_date)
    except (ValueError, OverflowError, OSError):
        raise ReviewJobError("author_attestation_failed", step="author_attestation") from None

    allow_single_family = not require_two_families
    if allow_single_family:
        initial_base = pr_data.get("base")
        initial_base_sha = initial_base.get("sha") if isinstance(initial_base, dict) else None
        expected_changed_files = pr_data.get("changed_files")
        if not isinstance(initial_base_sha, str) or re.fullmatch(r"[0-9a-fA-F]{40}", initial_base_sha) is None:
            raise ReviewJobError("pr_snapshot_changed", step="fetch_pr_snapshot")

    file_paths = _pr_file_paths(
        pr_url, pr, pr_data, read_token, opener=opener, timeout_s=timeout_s
    )
    if allow_single_family:
        try:
            _, _, confirm_pr = _request(
                "GET", pr_url, read_token, opener=opener, timeout_s=timeout_s
            )
        except Exception:
            raise ReviewJobError("pr_fetch_failed", step="fetch_pr_snapshot") from None
        if not isinstance(confirm_pr, dict):
            raise ReviewJobError("pr_snapshot_changed", step="fetch_pr_snapshot")
        confirm_head = confirm_pr.get("head")
        confirm_base = confirm_pr.get("base")
        confirmed_changed_files = confirm_pr.get("changed_files")
        if (
            not isinstance(confirm_head, dict)
            or confirm_head.get("sha") != head_sha
            or not isinstance(confirm_base, dict)
            or confirm_base.get("sha") != initial_base_sha
            or ("changed_files" in confirm_pr) != ("changed_files" in pr_data)
            or type(confirmed_changed_files) is not type(expected_changed_files)
            or confirmed_changed_files != expected_changed_files
            or ("changed_files" in pr_data and type(expected_changed_files) is not int)
        ):
            raise ReviewJobError("pr_snapshot_changed", step="fetch_pr_snapshot")
    two_family_required = bool(require_two_families or is_two_family_pr(repo, file_paths))

    commit_id = _extract_commit_trailer_author_call_id(commit_message)
    if not commit_id:
        raise ReviewJobError("author_call_id_missing", step="extract_author_call_id")
    if author_call_id is not None:
        if (
            not isinstance(author_call_id, str)
            or re.fullmatch(_AUTHOR_CALL_ID_RE, author_call_id) is None
        ):
            raise ReviewJobError("invalid_author_call_id", step="extract_author_call_id")
        if author_call_id != commit_id:
            raise ReviewJobError("ambiguous_author_call_id", step="extract_author_call_id")
    body_id = extract_author_call_id(pr_body or "")
    if body_id and body_id != commit_id:
        raise ReviewJobError("ambiguous_author_call_id", step="extract_author_call_id")
    resolved_author_call_id = commit_id

    from .review_job import _broker_get, _validate_author_binding

    quoted_author_id = urllib.parse.quote(resolved_author_call_id, safe="")
    author_url = f"{agent_base}/v1/calls/{quoted_author_id}/attestation"
    try:
        status, data = _broker_get(
            author_url, sov_agent_token, opener=agent_opener, timeout_s=timeout_s
        )
    except Exception:
        raise ReviewJobError("author_attestation_failed", step="author_attestation") from None
    if (
        status != 200
        or not isinstance(data, dict)
        or data.get("ok") is not True
        or data.get("state") != "done"
    ):
        raise ReviewJobError("author_attestation_failed", step="author_attestation")

    attested_id = data.get("call_id") or data.get("id")
    lane_key = data.get("lane_key")
    if (
        not isinstance(attested_id, str)
        or attested_id != resolved_author_call_id
        or any(key in data and data[key] != resolved_author_call_id for key in ("call_id", "id"))
        or not isinstance(data.get("head_sha"), str)
        or data.get("head_sha") != head_sha
        or data.get("target_repo") != expected_repo
        or data.get("review_tier") is not None
        or data.get("verdict") is not None
        or (isinstance(lane_key, str) and lane_key.startswith("review"))
    ):
        raise ReviewJobError("author_attestation_failed", step="author_attestation")

    try:
        _validate_author_binding(
            data,
            expected_caller="sovworks-author",
            expected_repo=expected_repo,
            expected_branch=expected_branch,
            head_commit_ts=head_commit_ts,
            clock_skew_s=0.0,
            require_binding=True,
        )
    except Exception:
        raise ReviewJobError("author_attestation_failed", step="author_attestation") from None
    author_family = data.get("family")
    if (
        not isinstance(author_family, str)
        or author_family.strip().casefold() in {"", "unavailable"}
    ):
        raise ReviewJobError("author_attestation_failed", step="author_attestation")

    verified = [
        _verify_review(
            call_id, agent_base=agent_base, agent_token=sov_agent_token,
            agent_opener=agent_opener, timeout_s=timeout_s, expected_repo=expected_repo,
            head_sha=head_sha, author_family=author_family,
        )
        for call_id in call_ids
    ]
    distinct_families = sorted({item["reviewer_family"].casefold() for item in verified})
    min_families = 2 if two_family_required else 1
    if len(distinct_families) < min_families:
        raise ReviewJobError("insufficient_review_families", step="review_attestation")

    verified.sort(key=lambda item: (item["reviewer_family"].casefold(), item["call_id"]))
    payloads = []
    summaries = []
    for item in verified:
        lines = [
            f"published_from_broker_attestation: {item['call_id']}",
            "review_tier: top",
        ]
        if item["lane_key"] is not None:
            lines.append(f"lane_key: {item['lane_key']}")
        summary = "\n".join(lines)
        summaries.append(summary)
        payloads.append(
            build_review_check_payload(
                head_sha,
                verdict="APPROVE",
                summary=summary,
                reviewer_family=item["reviewer_family"],
                reviewer_call_id=item["call_id"],
                author_family=author_family,
                check_name=check_name,
                secrets=secrets,
            )
        )

    check_runs = []
    if not dry_run:
        for item, summary, payload in zip(verified, summaries, payloads):
            check_runs.append(
                post_review_check_run(
                    owner, repo, head_sha,
                    verdict="APPROVE",
                    summary=summary,
                    reviewer_family=item["reviewer_family"],
                    reviewer_call_id=item["call_id"],
                    author_family=author_family,
                    check_name=check_name,
                    review_app_token=review_app_token,
                    opener=opener,
                    api_base=api_base,
                    allowed_hosts=allowed_hosts,
                    timeout_s=timeout_s,
                    payload=payload,
                )
            )

    result = {
        "ok": True,
        "mode": "publish_attestations",
        "dry_run": dry_run,
        "owner": owner,
        "repo": repo,
        "pr": pr,
        "head_sha": head_sha,
        "author_family": author_family,
        "author_call_id": resolved_author_call_id,
        "reviewer_families": distinct_families,
        "reviewer_call_ids": [item["call_id"] for item in verified],
        "tier": "two-family" if two_family_required else "one-review",
        "check_runs": check_runs,
        "check_run": check_runs[0] if check_runs else None,
    }
    if dry_run:
        result["would_post_check_runs"] = payloads
        result["would_post_check_run"] = payloads[0]
    return _scrub(result, *secrets)
