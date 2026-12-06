# FILE: sov_qa/review_attestation_publisher.py
"""Publish review checks from verified broker attestations."""

from __future__ import annotations

import json
import math
import os
import re
import urllib.parse
from collections.abc import Sequence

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


def _verify_review(
    call_id, *, agent_base, agent_token, agent_opener, timeout_s,
    expected_repo, head_sha, author_family,
):
    from .review_job import ReviewJobError, _binding_repo_match, _broker_get

    def invalid():
        return ReviewJobError("invalid_review_attestation", step="review_attestation")

    def get_record(url):
        try:
            status, record = _broker_get(
                url, agent_token, opener=agent_opener, timeout_s=timeout_s
            )
        except Exception:
            raise invalid() from None
        if status != 200 or not isinstance(record, dict) or record.get("state") != "done":
            raise invalid()
        return record

    def validate_record(record):
        if record.get("suspected_secret"):
            raise invalid()
        if "id" in record:
            record_id = record["id"]
            if not isinstance(record_id, str) or record_id.lower() != call_id.lower():
                raise invalid()

    quoted = urllib.parse.quote(call_id, safe="")
    call_url = f"{agent_base}/v1/calls/{quoted}"
    att = get_record(f"{call_url}/attestation")
    if att.get("ok") is not True or att.get("review_tier") != "top":
        raise invalid()
    validate_record(att)

    family = att.get("family")
    if not isinstance(family, str) or family.strip().casefold() in {"", "unavailable"}:
        raise invalid()
    family = family.strip()
    if family.casefold() == author_family.strip().casefold():
        raise ReviewJobError("opposite_family_required", step="review_attestation")

    call_row = get_record(call_url)
    validate_record(call_row)

    answer = call_row.get("answer")
    ans_json = None
    if isinstance(answer, str):
        try:
            parsed = json.loads(answer)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            ans_json = parsed

    records = (att, call_row) if ans_json is None else (att, call_row, ans_json)
    heads = [record["head_sha"] for record in records if "head_sha" in record]
    if not heads or any(not isinstance(value, str) or value != head_sha for value in heads):
        raise ReviewJobError("head_sha_mismatch", step="review_attestation")

    repos = [record["target_repo"] for record in records if "target_repo" in record]
    if ans_json is not None and "repo" in ans_json:
        repos.append(ans_json["repo"])
    if not repos or any(
        not isinstance(value, str) or not _binding_repo_match(expected_repo, value)
        for value in repos
    ):
        raise invalid()

    verdicts = [record["verdict"] for record in records if "verdict" in record]
    if ans_json is None and isinstance(answer, str):
        verdicts.extend(re.findall(r"(?im)^[ \t]*VERDICT[ \t]*:([^\r\n]*)", answer))
    if not verdicts or any(
        not isinstance(value, str) or value.strip().upper() not in {"APPROVE", "GO"}
        for value in verdicts
    ):
        raise invalid()

    lane_key = att.get("lane_key")
    if lane_key is not None and (
        not isinstance(lane_key, str) or lane_key.splitlines() != [lane_key]
    ):
        raise invalid()

    return {"reviewer_family": family, "call_id": call_id, "lane_key": lane_key}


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
        fetch_head_commit_message,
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
    head = pr_data.get("head")
    if not isinstance(head, dict) or head.get("sha") != head_sha:
        raise ReviewJobError("head_sha_mismatch", step="fetch_pr_snapshot")

    file_paths = _pr_file_paths(
        pr_url, pr, pr_data, read_token, opener=opener, timeout_s=timeout_s
    )
    two_family_required = bool(require_two_families or is_two_family_pr(repo, file_paths))

    if author_call_id is not None:
        if (
            not isinstance(author_call_id, str)
            or re.fullmatch(_AUTHOR_CALL_ID_RE, author_call_id) is None
        ):
            raise ReviewJobError("invalid_author_call_id", step="extract_author_call_id")
        resolved_author_call_id = author_call_id
    else:
        body_id = extract_author_call_id(pr_data.get("body") or "")
        message = fetch_head_commit_message(
            owner, repo, head_sha, github_token=read_token, opener=opener,
            api_base=api_base, allowed_hosts=allowed_hosts, timeout_s=timeout_s,
        )
        commit_id = extract_author_call_id(message)
        if body_id and commit_id and body_id != commit_id:
            raise ReviewJobError("ambiguous_author_call_id", step="extract_author_call_id")
        resolved_author_call_id = body_id or commit_id
        if not resolved_author_call_id:
            raise ReviewJobError("author_call_id_missing", step="extract_author_call_id")

    author_family = resolve_author_family_from_broker(
        resolved_author_call_id,
        agent_url=resolved_agent_url,
        sov_agent_token=sov_agent_token,
        opener=agent_opener,
        timeout_s=timeout_s,
        expected_repo=expected_repo,
    )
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
