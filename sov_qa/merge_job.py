"""Evaluate GitHub pull request merge gates and delegate approved merges to sovworks-merge."""

from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import math
import os
import re
import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote, urlsplit
from urllib.request import build_opener

from .pr_picker import REVIEW_APP_ID, REVIEW_CHECK_NAME, _is_ci_not_green_review_check
from .review_job import _NoRedirect, _broker_get

from sov_qa.auto_merge_orchestrator import (
    _execute,
    _make_request,
    build_github_opener,
    validate_sha40,
)


class MergeJobError(RuntimeError):
    """A merge job could not safely reach a decision."""


DEFAULT_MERGE_HELPER_CMD = (
    "sudo", "-n", "-u", "sovworks-merge", "/usr/local/sbin/sovworks-merge"
)
SOVWORKS_MERGE_ORG = "sovereignworks"
DEFAULT_ALLOWED_BASE_BRANCHES = ("main",)
GITHUB_ACTIONS_APP_ID = 15368

_DEFAULT_PROTECTED_PATHS = [".github/", ".sov-qa/", "packs/"]
_ACCEPTABLE_CONCLUSIONS = ("success", "neutral", "skipped")
_REPO_PART = re.compile(r"[A-Za-z0-9_.-]+")
_CALL_ID = re.compile(r"[0-9a-fA-F]{32}")
_SHA40 = re.compile(r"[0-9a-fA-F]{40}")
_PAGE_SIZE = 100
_MAX_PAGES = 30


def compute_action_digest(
    repo: str, pr: int, head_sha: str, files: list[str]
) -> str:
    action = {
        "action": "merge_pr",
        "repo": repo,
        "pr": pr,
        "head_sha": head_sha,
        "files": sorted(files),
    }
    canonical = json.dumps(action, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _string_list(value: object) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, str) and bool(item.strip()) for item in value
    )


def _normalize_path(path: str) -> str:
    normalized = path.replace("\\", "/")
    if (
        not normalized
        or normalized.startswith("/")
        or re.match(r"^[A-Za-z]:", normalized)
        or "\x00" in normalized
        or ".." in normalized.split("/")
    ):
        raise ValueError("invalid repository path")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts:
        raise ValueError("invalid repository path")
    return "/".join(parts)


def _approval_is_current(
    approval: dict, head_sha: str, action_digest: str, now: datetime | None
) -> bool:
    if (
        approval.get("head_sha") != head_sha
        or approval.get("action_digest") != action_digest
        or not isinstance(approval.get("actor"), str)
        or not approval["actor"].strip()
        or not isinstance(approval.get("quote"), str)
        or not approval["quote"].strip()
    ):
        return False
    if "expires_at" not in approval:
        return True
    expires_at = approval["expires_at"]
    if not isinstance(expires_at, str):
        return False
    try:
        expiry = datetime.fromisoformat(expires_at)
        instant = datetime.now(UTC) if now is None else now
        return (
            expiry.utcoffset() == timedelta(0)
            and isinstance(instant, datetime)
            and instant.utcoffset() is not None
            and expiry > instant
        )
    except (ValueError, OverflowError):
        return False


def evaluate_merge_policy(
    repo: str,
    pr: int,
    head_sha: str,
    files: list[str],
    policy: dict,
    *,
    human_approval: dict | None = None,
    now: datetime | None = None,
) -> dict:
    def denied(reason: str, **details: object) -> dict:
        return {"allowed": False, "reason": reason, "matched_rule": None, **details}

    def allowed(reason: str, matched_rule: str | None = None) -> dict:
        return {"allowed": True, "reason": reason, "matched_rule": matched_rule}

    if not files:
        return denied("repo_not_allowed")
    if not isinstance(policy, dict):
        return denied("invalid_policy")
    allowed_repos = policy.get("allowed_repos", [])
    if not _string_list(allowed_repos) or repo not in allowed_repos:
        return denied("repo_not_allowed")
    if not _string_list(files):
        return denied("invalid_file_path")

    prefixes = policy.get("protected_paths", _DEFAULT_PROTECTED_PATHS)
    rules = policy.get("standing_rules", [])
    if not _string_list(prefixes) or not isinstance(rules, list):
        return denied("invalid_policy")
    try:
        protected_paths = [
            _normalize_path(path) + ("/" if path.endswith(("/", "\\")) else "")
            for path in prefixes
        ]
    except ValueError:
        return denied("invalid_policy")

    for rule in rules:
        if (
            not isinstance(rule, dict)
            or not isinstance(rule.get("id"), str)
            or not rule["id"].strip()
            or not _string_list(rule.get("repos"))
            or not _string_list(rule.get("exact_files"))
        ):
            return denied("invalid_policy")
        try:
            for path in rule["exact_files"]:
                _normalize_path(path)
        except ValueError:
            return denied("invalid_policy")

    try:
        normalized_files = [(file, _normalize_path(file)) for file in files]
    except ValueError:
        return denied("invalid_file_path")
    protected_hits = [
        file
        for file, normalized in normalized_files
        if any(
            normalized == prefix.rstrip("/") or normalized.startswith(prefix)
            for prefix in protected_paths
        )
    ]
    if not protected_hits:
        return allowed("standard_pr_allowed")

    file_set = set(files)
    for rule in rules:
        if repo in rule["repos"] and file_set.issubset(rule["exact_files"]):
            return allowed("standing_rule_allowed", rule["id"])

    digest = compute_action_digest(repo, pr, head_sha, files)
    if isinstance(human_approval, dict) and _approval_is_current(
        human_approval, head_sha, digest, now
    ):
        return allowed("human_approval_allowed", f"approval:{human_approval['actor']}")
    return denied(
        "protected_path_requires_approval",
        protected_hits=protected_hits,
        action_digest=digest,
    )


def _valid_required_check_apps(apps: object) -> bool:
    return isinstance(apps, dict) and all(
        isinstance(name, str) and name.strip() and type(app_id) is int and app_id > 0
        for name, app_id in apps.items()
    )


def verify_ci_green(
    check_runs: list[dict],
    *,
    head_sha: str,
    required_checks: list[str] | None = None,
    required_check_apps: dict[str, int] | None = None,
) -> dict:
    if required_check_apps is not None and not _valid_required_check_apps(required_check_apps):
        return {
            "ok": False,
            "reason": "invalid_policy",
            "checked": 0,
            "failing": [],
            "pending": [],
            "missing_required": [],
        }

    valid_required = (
        isinstance(required_checks, list)
        and len(required_checks) > 0
        and _string_list(required_checks)
    )
    if not valid_required:
        return {
            "ok": False,
            "reason": "missing_required_checks",
            "checked": 0,
            "failing": [],
            "pending": [],
            "missing_required": [],
        }

    matching = [
        run
        for run in check_runs
        if isinstance(run, dict) and run.get("head_sha") == head_sha
    ] if isinstance(check_runs, list) else []

    from .review_attestation_publisher import _parse_strict_utc_timestamp

    def parsed_timestamp(run: dict, field: str):
        try:
            return _parse_strict_utc_timestamp(run.get(field))
        except (TypeError, ValueError):
            return None

    unique_runs = []
    records_by_id = {}
    distinct_suite_ids = set()
    for run in matching:
        name = run.get("name")
        app = run.get("app")
        suite = run.get("check_suite")
        app_id = app.get("id") if isinstance(app, dict) else None
        suite_id = suite.get("id") if isinstance(suite, dict) else None
        if type(suite_id) is int and suite_id > 0:
            distinct_suite_ids.add(suite_id)
        run_id = run.get("id")
        if type(run_id) is int and run_id > 0:
            out = run.get("output")
            record = (
                name, app_id, suite_id, run.get("status"), run.get("conclusion"),
                run.get("started_at"), run.get("completed_at"), run.get("external_id"),
                "run_attempt" in run, run.get("run_attempt"),
                (out.get("title"), out.get("summary"), out.get("text")) if isinstance(out, dict) else out,
            )
            if run_id in records_by_id:
                previous = records_by_id[run_id]
                if any(type(old) is not type(new) or old != new for old, new in zip(previous, record)):
                    return {
                        "ok": False,
                        "reason": "conflicting_check_run_id",
                        "checked": len(matching),
                        "failing": [],
                        "pending": [],
                        "missing_required": [],
                    }
                continue
            records_by_id[run_id] = record
        unique_runs.append((run, name, app_id, suite_id))

    if len(distinct_suite_ids) >= 1000:
        return {
            "ok": False,
            "reason": "check_suites_truncated",
            "checked": len(matching),
            "failing": [],
            "pending": [],
            "missing_required": [],
        }

    effective_runs: list[dict] = []
    grouped_runs: dict[tuple[str, int, int], list[dict]] = {}
    for run, name, app_id, suite_id in unique_runs:
        if (
            isinstance(name, str)
            and name.strip()
            and name != REVIEW_CHECK_NAME
            and type(app_id) is int
            and type(suite_id) is int
            and suite_id > 0
        ):
            grouped_runs.setdefault((name, app_id, suite_id), []).append(run)
        else:
            effective_runs.append(run)

    for group in grouped_runs.values():
        if len(group) == 1:
            effective_runs.append(group[0])
            continue
        parsed = []
        for run in group:
            run_id = run.get("id")
            if type(run_id) is not int or run_id <= 0:
                break
            started_at = parsed_timestamp(run, "started_at")
            if started_at is None:
                break
            completed_at = None
            if run.get("status") == "completed":
                completed_at = parsed_timestamp(run, "completed_at")
                if completed_at is None or completed_at < started_at:
                    break
            parsed.append((started_at, run_id, completed_at, run))
        else:
            parsed.sort(key=lambda item: (item[0], item[1]))
            ordered_runs = [run for _, _, _, run in parsed]
            attempts = [run.get("run_attempt") for run in ordered_runs]
            has_attempts = any("run_attempt" in run for run in ordered_runs)
            increasing_attempts = all(type(attempt) is int and attempt > 0 for attempt in attempts) and all(
                earlier < later for earlier, later in zip(attempts, attempts[1:])
            )
            external_ids = [run.get("external_id") for run in ordered_runs]
            has_external_id = any(isinstance(value, str) and value for value in external_ids)
            same_external_id = has_external_id and all(
                isinstance(value, str) and value == external_ids[0] for value in external_ids
            )
            if (
                (not has_attempts or increasing_attempts)
                and (not has_external_id or same_external_id)
                and (increasing_attempts or same_external_id)
                and all(
                    completed_at is not None and completed_at <= next_start
                    for (_, _, completed_at, _), (next_start, _, _, _) in zip(parsed, parsed[1:])
                )
            ):
                effective_runs.append(ordered_runs[-1])
                continue
        effective_runs.extend(group)

    def check_name(run: dict) -> str:
        name = run.get("name")
        return name if isinstance(name, str) and name.strip() else "<unnamed>"

    pending = sorted(
        check_name(run) for run in effective_runs if run.get("status") != "completed"
    )
    def matches_app(run: dict, expected_app_id: int) -> bool:
        app = run.get("app")
        return isinstance(app, dict) and type(app.get("id")) is int and app["id"] == expected_app_id

    def succeeded(run: dict) -> bool:
        return run.get("status") == "completed" and run.get("conclusion") == "success"

    def run_timestamp(run: dict):
        return parsed_timestamp(run, "completed_at") or parsed_timestamp(run, "started_at")

    apps = required_check_apps or {}
    required = set(required_checks)
    missing = []
    latest_success = {}
    for req in sorted(required):
        expected_app_id = apps.get(req, GITHUB_ACTIONS_APP_ID)
        trusted_runs = [
            run for run in effective_runs
            if run.get("name") == req and matches_app(run, expected_app_id)
        ]
        if not trusted_runs or not all(succeeded(run) for run in trusted_runs):
            missing.append(req)
        latest_success[req] = max(
            (timestamp for run in trusted_runs if succeeded(run)
             if (timestamp := run_timestamp(run)) is not None),
            default=None,
        )

    def superseded_review_check(run: dict) -> bool:
        if (
            run.get("name") != REVIEW_CHECK_NAME
            or REVIEW_CHECK_NAME in required
            or not matches_app(run, REVIEW_APP_ID)
            or not _is_ci_not_green_review_check(run)
        ):
            return False
        timestamp = run_timestamp(run)
        return timestamp is not None and all(
            success_timestamp is not None and success_timestamp > timestamp
            for success_timestamp in latest_success.values()
        )

    failing = sorted(
        check_name(run)
        for run in effective_runs
        if run.get("status") == "completed"
        and run.get("conclusion") not in _ACCEPTABLE_CONCLUSIONS
        and not superseded_review_check(run)
    )

    if not matching:
        reason = "no_check_runs"
    elif pending:
        reason = "checks_pending"
    elif failing:
        reason = "checks_failed"
    elif missing:
        reason = "required_check_missing_or_not_success"
    elif any(
        not isinstance(run.get("name"), str) or not run["name"].strip()
        for run in matching
    ):
        reason = "invalid_check_run"
    else:
        reason = "checks_green"
    return {
        "ok": reason == "checks_green",
        "reason": reason,
        "checked": len(matching),
        "failing": failing,
        "pending": pending,
        "missing_required": missing,
    }


def verify_two_family_approves(
    approvals: list[dict],
    *,
    target_repo: str,
    head_sha: str,
    broker_fetch_fn,
    expected_author_family: str | None = None,
    author_call_id: str | None = None,
    author_broker_fetch_fn=None,
    expected_branch: str | None = None,
    head_commit_ts: float | None = None,
) -> dict:
    families: set[str] = set()
    declared_authors: set[str] = set()
    trusted_authors: set[str] = set()
    valid_call_ids: list[str] = []

    def result(reason: str) -> dict:
        return {
            "ok": reason == "two_family_approves",
            "reason": reason,
            "families": sorted(families),
            "call_ids": valid_call_ids,
        }

    if not isinstance(approvals, list) or len(approvals) < 2:
        return result("insufficient_approvals")

    seen: set[str] = set()
    for entry in approvals:
        if not isinstance(entry, dict):
            return result("invalid_approval")
        call_id = entry.get("call_id")
        if not isinstance(call_id, str) or _CALL_ID.fullmatch(call_id) is None:
            return result("invalid_call_id")
        if call_id.lower() in seen:
            return result("duplicate_call_id")
        seen.add(call_id.lower())
        if entry.get("verdict") != "APPROVE":
            return result("invalid_verdict")
        if entry.get("head_sha") != head_sha:
            return result("approval_head_sha_mismatch")

    if expected_author_family is not None:
        family = _normalize_author_family(expected_author_family)
        if family is None:
            return result("invalid_attestation")
        trusted_authors.add(family)

    from .review_job import _AUTHOR_CALL_ID_RE

    if author_call_id is not None and (
        not isinstance(author_call_id, str)
        or re.fullmatch(_AUTHOR_CALL_ID_RE, author_call_id) is None
    ):
        return result("invalid_attestation")
    if any(isinstance(entry, dict) and "author_call_id" in entry for entry in approvals):
        for entry in approvals:
            if not isinstance(entry, dict):
                return result("invalid_attestation")
            entry_author_call_id = entry.get("author_call_id")
            if (
                not isinstance(entry_author_call_id, str)
                or re.fullmatch(_AUTHOR_CALL_ID_RE, entry_author_call_id) is None
            ):
                return result("invalid_attestation")
            if author_call_id is None:
                author_call_id = entry_author_call_id
            elif entry_author_call_id != author_call_id:
                return result("invalid_attestation")

    if author_call_id is not None:
        fetch_author = broker_fetch_fn if author_broker_fetch_fn is None else author_broker_fetch_fn
        try:
            author_attestation = fetch_author(author_call_id)
        except Exception:
            return result("broker_fetch_failed")
        if not isinstance(author_attestation, dict):
            return result("invalid_attestation")
        attested_author_id = author_attestation.get("call_id") or author_attestation.get("id")
        lane_key = author_attestation.get("lane_key")
        if (
            author_attestation.get("caller") != "sovworks-author"
            or not isinstance(attested_author_id, str)
            or attested_author_id != author_call_id
            or any(key in author_attestation and author_attestation[key] != author_call_id for key in ("call_id", "id"))
            or author_attestation.get("review_tier") is not None
            or author_attestation.get("verdict") is not None
            or (isinstance(lane_key, str) and lane_key.startswith("review"))
            or author_attestation.get("ok") is not True
            or author_attestation.get("state") != "done"
            or author_attestation.get("target_repo") != target_repo
            or author_attestation.get("head_sha") != head_sha
            or (
                expected_branch is not None
                and author_attestation.get("target_branch") != expected_branch
            )
        ):
            return result("invalid_attestation")
        from .review_job import _validate_author_binding

        try:
            _validate_author_binding(
                author_attestation,
                expected_caller="sovworks-author",
                expected_repo=target_repo,
                expected_branch=expected_branch,
                head_commit_ts=head_commit_ts,
                clock_skew_s=0.0,
                require_binding=True,
            )
        except Exception:
            return result("invalid_attestation")
        family = _normalize_author_family(author_attestation.get("family"))
        if family is None:
            return result("invalid_attestation")
        trusted_authors.add(family)

    for entry in approvals:
        call_id = entry["call_id"]
        try:
            attestation = broker_fetch_fn(call_id)
        except Exception:
            return result("broker_fetch_failed")
        if not isinstance(attestation, dict):
            return result("invalid_attestation")
        family = attestation.get("family")
        attested_head_sha = attestation.get("head_sha")
        attested_call_id = attestation.get("call_id")
        if (
            attestation.get("ok") is not True
            or attestation.get("state") != "done"
            or attestation.get("review_tier") != "top"
            or attestation.get("target_repo") != target_repo
            or not isinstance(family, str)
            or attested_head_sha is None
            or attested_head_sha != head_sha
            or attestation.get("verdict") != "APPROVE"
            or not isinstance(attested_call_id, str)
            or attested_call_id.lower() != call_id.lower()
        ):
            return result("invalid_attestation")
        attested_family = family.strip().casefold()
        if attested_family in {"", "unavailable"}:
            return result("invalid_attestation")
        declared_family = entry.get("family")
        if (
            not isinstance(declared_family, str)
            or declared_family.strip().casefold() != attested_family
        ):
            return result("invalid_attestation")
        if "author_family" in attestation:
            attested_author = _normalize_author_family(attestation["author_family"])
            if attested_author is None:
                return result("invalid_attestation")
            trusted_authors.add(attested_author)
        author_fam = _normalize_author_family(entry.get("author_family"))
        if author_fam is None:
            return result("invalid_attestation")
        declared_authors.add(author_fam)
        if len(declared_authors) > 1:
            return result("invalid_attestation")
        families.add(attested_family)
        valid_call_ids.append(call_id)

    if (
        len(trusted_authors) != 1
        or trusted_authors != declared_authors
        or families & trusted_authors
    ):
        return result("invalid_attestation")

    if len(families) < 2:
        return result("insufficient_distinct_families")
    return result("two_family_approves")


def _normalize_author_family(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    family = value.strip().casefold()
    return family if family and family != "unavailable" else None


def _trusted_author_family_from_check_runs(check_runs, head_sha: str) -> str | None:
    """Return an empty string when a trusted check has invalid or conflicting evidence."""
    authors: set[str] = set()
    for check in check_runs:
        if (
            not isinstance(check, dict)
            or check.get("name") != REVIEW_CHECK_NAME
            or check.get("head_sha") != head_sha
            or check.get("status") != "completed"
            or check.get("conclusion") != "success"
        ):
            continue
        app = check.get("app")
        if not isinstance(app, dict) or app.get("id") != REVIEW_APP_ID:
            continue
        output = check.get("output")
        summary = output.get("summary") if isinstance(output, dict) else None
        if not isinstance(summary, str):
            return ""
        fields: dict[str, str] = {}
        for line in summary.splitlines():
            if not line.strip():
                break
            key, separator, value = line.partition(":")
            key = key.strip()
            if separator and key in {"head_sha", "author_family"}:
                if key in fields:
                    return ""
                fields[key] = value.strip()
        author = _normalize_author_family(fields.get("author_family"))
        if fields.get("head_sha") != head_sha or author is None:
            return ""
        authors.add(author)
        if len(authors) > 1:
            return ""
    return next(iter(authors), None)


def _call_http_helper(helper, values: dict):
    """Bind the orchestrator's private HTTP helper parameters by name."""
    args = []
    kwargs = {}
    for parameter in inspect.signature(helper).parameters.values():
        if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
            continue
        if parameter.name in values:
            value = values[parameter.name]
        elif parameter.default is not parameter.empty:
            if parameter.kind != parameter.POSITIONAL_ONLY:
                continue
            value = parameter.default
        else:
            raise MergeJobError("unsupported HTTP helper signature")
        if parameter.kind == parameter.POSITIONAL_ONLY:
            args.append(value)
        else:
            kwargs[parameter.name] = value
    return helper(*args, **kwargs)


def _https_host(base: str) -> str:
    if not isinstance(base, str) or any(
        character.isspace() or ord(character) < 32 for character in base
    ) or "\\" in base:
        raise MergeJobError("invalid HTTPS API base")
    parsed = urlsplit(base)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise MergeJobError("invalid HTTPS API base")
    return parsed.hostname.lower()


def _adapt_opener(opener):
    if opener is None or callable(opener):
        return opener
    return lambda req: opener.open(req, timeout=30)


def _github_get(url: str, token: str, opener, allowed_hosts):
    request = _call_http_helper(
        _make_request,
        {
            "url": url,
            "method": "GET",
            "github_token": token,
            "token": token,
            "payload": None,
            "body": None,
            "data": None,
            "allowed_hosts": allowed_hosts,
        },
    )
    response = _call_http_helper(
        _execute,
        {
            "opener": _adapt_opener(opener),
            "request": request,
            "req": request,
            "allowed_hosts": allowed_hosts,
            "timeout": 30,
            "error_message": "github_get_failed",
        },
    )
    if isinstance(response, tuple) and len(response) == 2:
        status, response = response
        if status != 200:
            raise MergeJobError("GitHub GET failed")
    if isinstance(response, (str, bytes, bytearray)):
        response = json.loads(response)
    return response


def _fetch_pages(fetch, route: str, *, member: str | None = None) -> list:
    items = []
    total = None
    for page in range(1, _MAX_PAGES + 1):
        sep = "&" if "?" in route else "?"
        query = f"{sep}per_page={_PAGE_SIZE}"
        if page > 1:
            query += f"&page={page}"
        payload = fetch(route + query)
        if member is None:
            batch = payload
        else:
            if not isinstance(payload, dict):
                raise MergeJobError("invalid paginated response")
            batch = payload.get(member)
            if "total_count" in payload:
                reported_total = payload["total_count"]
                if (
                    type(reported_total) is not int
                    or reported_total < 0
                    or (total is not None and reported_total != total)
                ):
                    raise MergeJobError("inconsistent paginated response")
                total = reported_total
            elif total is not None:
                raise MergeJobError("inconsistent paginated response")

        if not isinstance(batch, list) or len(batch) > _PAGE_SIZE:
            raise MergeJobError("invalid paginated response")
        items.extend(batch)
        if total is not None:
            if len(items) > total or (len(batch) < _PAGE_SIZE and len(items) != total):
                raise MergeJobError("inconsistent paginated response")
            if len(items) == total:
                return items
        elif len(batch) < _PAGE_SIZE:
            return items

    raise MergeJobError("GitHub pagination limit reached")


def _valid_repo_part(part: object) -> bool:
    return (
        isinstance(part, str)
        and part not in (".", "..")
        and _REPO_PART.fullmatch(part) is not None
    )


def _run_merge_helper(cmd: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        shell=False,
    )


def _has_required_labels(pr_obj: dict, labels: Sequence[str] | None) -> bool:
    if not labels:
        return True
    entries = pr_obj.get("labels")
    return isinstance(entries, list) and all(
        any(isinstance(entry, dict) and entry.get("name") == label for entry in entries)
        for label in labels
    )


def run_merge_job(
    *,
    owner: str,
    repo: str,
    pr: int,
    head_sha: str,
    policy: dict,
    approvals: list[dict],
    github_token: str,
    broker_fetch_fn,
    opener=None,
    api_base: str = "https://api.github.com",
    allowed_hosts=None,
    required_checks: list[str] | None = None,
    required_labels: Sequence[str] | None = None,
    human_approval: dict | None = None,
    dry_run: bool = False,
    now: datetime | None = None,
    merge_runner=None,
    merge_cmd_prefix: Sequence[str] | None = None,
    merge_timeout_s: float = 120.0,
    author_broker_fetch_fn=None,
    hold_path: "Path | None" = None,
) -> dict:
    full_repo = f"{owner}/{repo}"
    context = {"dry_run": dry_run, "pr": pr, "repo": full_repo, "head_sha": head_sha}
    ci_res = rev_res = pol_res = None

    def blocked(reason: str) -> dict:
        return {
            "merged": False,
            **context,
            "blocked_reason": reason,
            "ci": ci_res,
            "reviews": rev_res,
            "policy": pol_res,
        }

    if required_labels is not None:
        if isinstance(required_labels, str) or not isinstance(required_labels, Sequence):
            return blocked("invalid_policy")
        required_labels = tuple(required_labels)
        if any(
            not isinstance(label, str) or not label.strip() or label != label.strip()
            for label in required_labels
        ):
            return blocked("invalid_policy")

    try:
        valid_sha = validate_sha40(head_sha)
    except Exception:
        return blocked("invalid_head_sha")
    if valid_sha is False or not isinstance(head_sha, str) or not _SHA40.fullmatch(head_sha):
        return blocked("invalid_head_sha")
    if type(pr) is not int or pr <= 0:
        return blocked("invalid_pr")
    if not _valid_repo_part(owner) or not _valid_repo_part(repo):
        return blocked("invalid_repo")
    if type(dry_run) is not bool:
        return blocked("invalid_dry_run")
    if not isinstance(github_token, str) or not github_token.strip():
        return blocked("missing_github_token")

    try:
        api_host = _https_host(api_base)
        hosts = ("api.github.com",) if allowed_hosts is None else tuple(allowed_hosts)
        if api_host not in hosts:
            return blocked("github_host_not_allowed")
        opener = opener or build_github_opener()
    except Exception:
        return blocked("github_configuration_error")

    repo_route = f"/repos/{owner}/{repo}"
    pr_route = f"{repo_route}/pulls/{pr}"

    def fetch(route: str):
        return _github_get(api_base.rstrip("/") + route, github_token, opener, hosts)

    try:
        live_pr = fetch(pr_route)
    except Exception:
        return blocked("github_pr_fetch_failed")
    if not isinstance(live_pr, dict):
        return blocked("invalid_pr_response")
    base = live_pr.get("base")
    if not isinstance(base, dict):
        return blocked("invalid_pr_response")
    base_sha = base.get("sha")
    if not isinstance(base_sha, str) or not _SHA40.fullmatch(base_sha):
        return blocked("invalid_pr_response")
    context["base_sha"] = base_sha
    base_ref = base.get("ref")
    if not isinstance(base_ref, str) or not base_ref.strip():
        return blocked("invalid_pr_response")
    context["base_ref"] = base_ref
    expected_changed_files = live_pr.get("changed_files")
    if type(expected_changed_files) is not int or expected_changed_files <= 0:
        return blocked("invalid_pr_response")
    if isinstance(policy, dict) and "allowed_base_branches" in policy:
        allowed_base_branches = policy["allowed_base_branches"]
        if not isinstance(allowed_base_branches, (list, tuple)) or not allowed_base_branches or any(
            not isinstance(branch, str) or not branch.strip() for branch in allowed_base_branches
        ):
            return blocked("invalid_policy")
    else:
        allowed_base_branches = DEFAULT_ALLOWED_BASE_BRANCHES
    if base_ref not in allowed_base_branches:
        return blocked("base_branch_not_allowed")
    head = live_pr.get("head")
    if not isinstance(head, dict) or head.get("sha") != head_sha:
        return blocked("head_sha_mismatch")
    head_ref = head.get("ref")
    if not isinstance(head_ref, str) or not head_ref.strip():
        return blocked("invalid_pr_response")
    context["head_ref"] = head_ref
    if live_pr.get("state") != "open":
        return blocked("pr_not_open")
    if live_pr.get("draft") is not False:
        return blocked("pr_draft_or_unknown")
    if live_pr.get("mergeable") is not True:
        return blocked("pr_mergeability_unconfirmed")
    if not _has_required_labels(live_pr, required_labels):
        return blocked("required_label_missing")
    title = live_pr.get("title")
    if not isinstance(title, str) or not title.strip():
        return blocked("invalid_pr_title")

    def _verify_pr_snapshot() -> str | None:
        try:
            snapshot = fetch(pr_route)
        except Exception:
            return "github_pr_fetch_failed"
        if not isinstance(snapshot, dict):
            return "invalid_pr_response"
        snapshot_head = snapshot.get("head")
        if not isinstance(snapshot_head, dict) or snapshot_head.get("sha") != head_sha:
            return "head_sha_mismatch"
        snapshot_head_ref = snapshot_head.get("ref")
        if not isinstance(snapshot_head_ref, str) or snapshot_head_ref != head_ref:
            return "head_ref_mismatch"
        snapshot_base = snapshot.get("base")
        if (
            not isinstance(snapshot_base, dict)
            or snapshot_base.get("sha") != base_sha
            or not isinstance(snapshot_base.get("ref"), str)
            or snapshot_base.get("ref") != base_ref
        ):
            return "base_sha_mismatch"
        if snapshot.get("state") != "open":
            return "pr_not_open"
        if snapshot.get("draft") is not False:
            return "pr_draft_or_unknown"
        if snapshot.get("mergeable") is not True:
            return "pr_mergeability_unconfirmed"
        if not _has_required_labels(snapshot, required_labels):
            return "required_label_missing"
        snapshot_changed_files = snapshot.get("changed_files")
        if type(snapshot_changed_files) is not int or snapshot_changed_files != len(files):
            return "incomplete_changed_files"
        return None

    try:
        file_entries = _fetch_pages(fetch, pr_route + "/files")
    except Exception:
        return blocked("github_files_fetch_failed")
    if any(
        not isinstance(entry, dict)
        or not isinstance(entry.get("filename"), str)
        or not entry["filename"].strip()
        for entry in file_entries
    ):
        return blocked("invalid_changed_files")
    files = [entry["filename"] for entry in file_entries]
    seen_paths = set(files)
    if len(seen_paths) != len(files):
        return blocked("invalid_changed_files")
    if expected_changed_files != len(files):
        return blocked("incomplete_changed_files")
    snapshot_error = _verify_pr_snapshot()
    if snapshot_error is not None:
        return blocked(snapshot_error)

    affected_paths = files.copy()
    for entry in file_entries:
        if "previous_filename" not in entry and entry.get("status") != "renamed":
            continue
        previous_filename = entry.get("previous_filename")
        if not isinstance(previous_filename, str) or not previous_filename.strip():
            return blocked("invalid_changed_files")
        if previous_filename not in seen_paths:
            seen_paths.add(previous_filename)
            affected_paths.append(previous_filename)

    try:
        compare = fetch(f"{repo_route}/compare/{base_sha}...{head_sha}")
    except Exception:
        return blocked("github_compare_fetch_failed")
    if not isinstance(compare, dict) or not isinstance(compare.get("files"), list):
        return blocked("invalid_changed_files")

    compare_files = compare["files"]
    compare_filenames = set()
    compare_affected_paths = []
    for entry in compare_files:
        if not isinstance(entry, dict):
            return blocked("invalid_changed_files")
        filename = entry.get("filename")
        if not isinstance(filename, str) or not filename.strip() or filename in compare_filenames:
            return blocked("invalid_changed_files")
        compare_filenames.add(filename)
        compare_affected_paths.append(filename)
        if "previous_filename" in entry or entry.get("status") == "renamed":
            previous_filename = entry.get("previous_filename")
            if not isinstance(previous_filename, str) or not previous_filename.strip():
                return blocked("invalid_changed_files")
            compare_affected_paths.append(previous_filename)

    if len(compare_files) != expected_changed_files:
        return blocked("incomplete_changed_files")
    compare_affected_paths = list(dict.fromkeys(compare_affected_paths))
    if set(compare_affected_paths) != set(affected_paths):
        return blocked("pr_files_compare_mismatch")

    try:
        check_runs = _fetch_pages(
            fetch,
            f"{repo_route}/commits/{head_sha}/check-runs?filter=all",
            member="check_runs",
        )
    except Exception:
        return blocked("github_checks_fetch_failed")

    effective_required_checks = (
        required_checks
        if required_checks is not None
        else (policy.get("required_checks") if isinstance(policy, dict) else None)
    )
    policy_apps = policy.get("required_check_apps") if isinstance(policy, dict) else None
    if policy_apps is not None and not _valid_required_check_apps(policy_apps):
        return blocked("invalid_policy")
    ci_res = verify_ci_green(
        check_runs,
        head_sha=head_sha,
        required_checks=effective_required_checks,
        required_check_apps=policy_apps,
    )
    if not ci_res["ok"]:
        return blocked(ci_res["reason"])
    trusted_author_from_checks = _trusted_author_family_from_check_runs(check_runs, head_sha)
    if trusted_author_from_checks == "":
        return blocked("invalid_attestation")
    if author_broker_fetch_fn is None:
        return blocked("invalid_attestation")

    from .review_attestation_publisher import (
        _extract_commit_trailer_author_call_id,
        _parse_strict_utc_timestamp,
    )

    try:
        commit_data = fetch(f"/repos/{full_repo}/commits/{head_sha}")
        if not isinstance(commit_data, dict) or commit_data.get("sha") != head_sha:
            return blocked("invalid_attestation")
        commit = commit_data["commit"]
        head_commit_ts = _parse_strict_utc_timestamp(commit["committer"]["date"])
        commit_message = commit["message"]
        if head_commit_ts is None or not isinstance(commit_message, str):
            return blocked("invalid_attestation")
        trailer_author_call_id = _extract_commit_trailer_author_call_id(commit_message)
        if trailer_author_call_id is None:
            return blocked("invalid_attestation")
    except Exception:
        return blocked("invalid_attestation")

    has_author_call_id = isinstance(approvals, list) and any(
        isinstance(entry, dict) and "author_call_id" in entry for entry in approvals
    )
    if has_author_call_id and any(
        not isinstance(entry, dict) or entry.get("author_call_id") != trailer_author_call_id
        for entry in approvals
    ):
        return blocked("invalid_attestation")
    rev_res = verify_two_family_approves(
        approvals,
        target_repo=full_repo,
        head_sha=head_sha,
        broker_fetch_fn=broker_fetch_fn,
        expected_author_family=trusted_author_from_checks,
        author_broker_fetch_fn=author_broker_fetch_fn,
        author_call_id=trailer_author_call_id,
        expected_branch=head_ref,
        head_commit_ts=head_commit_ts,
    )
    if not rev_res["ok"]:
        return blocked(rev_res["reason"])
    pol_res = evaluate_merge_policy(
        full_repo, pr, head_sha, compare_affected_paths, policy,
        human_approval=human_approval, now=now
    )
    if not pol_res["allowed"]:
        return blocked(pol_res["reason"])

    if merge_cmd_prefix is None and owner != SOVWORKS_MERGE_ORG:
        return blocked("unsupported_merge_owner")
    prefix = DEFAULT_MERGE_HELPER_CMD if merge_cmd_prefix is None else merge_cmd_prefix
    if not isinstance(prefix, (tuple, list)) or not prefix or any(
        not isinstance(arg, str) or not arg or "\x00" in arg for arg in prefix
    ):
        return blocked("invalid_merge_command")
    if not isinstance(merge_timeout_s, (int, float)) or isinstance(merge_timeout_s, bool):
        return blocked("invalid_merge_timeout")
    try:
        if not math.isfinite(merge_timeout_s) or merge_timeout_s <= 0:
            return blocked("invalid_merge_timeout")
    except OverflowError:
        return blocked("invalid_merge_timeout")

    # /usr/local/sbin/sovworks-merge is an out-of-repo root sudo helper with a
    # fixed three-argument CLI (repo, pr, head_sha). It wraps GitHub REST
    # PUT /pulls/{n}/merge, whose only SHA precondition is `sha` (no `base_sha`).
    # _verify_pr_snapshot() rechecks base/head refs, SHAs, file count, and
    # mergeability immediately before invocation.
    cmd = [*prefix, repo, str(pr), head_sha]
    merge_sha = None
    if not dry_run:
        from pathlib import Path

        if hold_path is not None and Path(hold_path).exists():
            return blocked("pipeline_held")
        snapshot_error = _verify_pr_snapshot()
        if snapshot_error is not None:
            return blocked(snapshot_error)
        try:
            final_check_runs = _fetch_pages(
                fetch, f"{repo_route}/commits/{head_sha}/check-runs?filter=all", member="check_runs"
            )
        except Exception:
            return blocked("github_checks_fetch_failed")
        ci_res = verify_ci_green(
            final_check_runs,
            head_sha=head_sha,
            required_checks=effective_required_checks,
            required_check_apps=policy_apps,
        )
        if not ci_res["ok"]:
            return blocked(ci_res["reason"])
        final_trusted_author = _trusted_author_family_from_check_runs(final_check_runs, head_sha)
        if final_trusted_author == "" or (
            trusted_author_from_checks is not None and final_trusted_author != trusted_author_from_checks
        ):
            return blocked("invalid_attestation")
        if hold_path is not None and Path(hold_path).exists():
            return blocked("pipeline_held")
        runner = _run_merge_helper if merge_runner is None else merge_runner
        try:
            proc = runner(cmd, timeout=merge_timeout_s)
            returncode = getattr(proc, "returncode", None)
            stdout = getattr(proc, "stdout", None)
        except Exception:
            return blocked("merge_helper_failed")
        if type(returncode) is not int or not isinstance(stdout, str):
            return blocked("merge_helper_failed")

        for raw_line in reversed(stdout.splitlines()):
            line = raw_line.strip()
            if line:
                if _SHA40.fullmatch(line):
                    merge_sha = line
                break

        if returncode == 3:
            return blocked("merge_helper_refused")
        if returncode == 5:
            return {
                "merged": False,
                **context,
                "blocked_reason": "merge_revoke_failed",
                "merge_sha": merge_sha,
                "ci": ci_res,
                "reviews": rev_res,
                "policy": pol_res,
            }
        if returncode != 0:
            return blocked("merge_helper_failed")
        if merge_sha is None:
            return blocked("invalid_merge_sha")

    return {
        "merged": not dry_run,
        **context,
        "merge_sha": merge_sha,
        "merge_command": cmd,
        "families": rev_res["families"],
        "matched_rule": pol_res["matched_rule"],
        "ci": ci_res,
        "reviews": rev_res,
        "policy": pol_res,
    }


class _NoBrokerRedirects(_NoRedirect):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise MergeJobError("broker redirect rejected")


def fetch_broker_author_attestation(
    base_url: str,
    call_id: str,
    caller_token: str,
    *,
    opener=None,
    timeout_s: float = 30.0,
) -> dict:
    base = base_url.rstrip("/")
    calls_prefix = f"{base}/calls" if base.endswith("/v1") else f"{base}/v1/calls"
    try:
        status, att = _broker_get(
            f"{calls_prefix}/{quote(call_id, safe='')}/attestation",
            caller_token,
            opener=opener,
            timeout_s=timeout_s,
        )
    except Exception as exc:
        raise MergeJobError("broker_author_attestation_fetch_failed") from exc
    if status != 200 or not isinstance(att, dict):
        raise MergeJobError("broker_author_attestation_fetch_failed")
    att_call_id = att.get("call_id") or att.get("id")
    if (
        att.get("ok") is not True
        or att.get("state") != "done"
        or att.get("caller") != "sovworks-author"
        or not isinstance(att_call_id, str)
        or att_call_id != call_id
        or any(key in att and att[key] != call_id for key in ("call_id", "id"))
    ):
        raise MergeJobError("broker_author_attestation_fetch_failed")
    return {**att, "call_id": att_call_id}


def extract_canonical_approve_verdict(att: dict, call_row: dict, call_id: str) -> str:
    row_id = call_row.get("id")
    if (
        not isinstance(row_id, str)
        or row_id != call_id
        or ("call_id" in call_row and call_row["call_id"] != call_id)
        or ("id" in att and att["id"] != call_id)
        or ("call_id" in att and att["call_id"] != call_id)
    ):
        raise ValueError("call_id_mismatch")
    if att.get("state") != "done" or call_row.get("state") != "done":
        raise ValueError("invalid_state")
    att_head_sha = att.get("head_sha")
    if (
        not isinstance(att_head_sha, str)
        or not att_head_sha
        or call_row.get("head_sha") != att_head_sha
    ):
        raise ValueError("head_sha_mismatch")
    if any(record.get("verdict") not in (None, "APPROVE") for record in (att, call_row)):
        raise ValueError("invalid_verdict")
    answer = call_row.get("answer")
    if not isinstance(answer, str) or not answer:
        raise ValueError("invalid_verdict")
    matched_lines = []
    opening_fence = None
    for line in answer.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(">"):
            continue
        fence_match = re.match(r"`{3,}|~{3,}", stripped)
        if fence_match:
            fence = fence_match.group()
            if opening_fence is None:
                opening_fence = fence
            elif fence.startswith(opening_fence):
                opening_fence = None
            continue
        if opening_fence is None and re.search(r"(?i)\bverdict\s*:", line):
            matched_lines.append(line)
    if not matched_lines or any(line != "VERDICT: APPROVE" for line in matched_lines):
        raise ValueError("invalid_verdict")
    return "APPROVE"


def fetch_broker_attestation(
    base_url: str,
    call_id: str,
    caller_token: str,
    *,
    opener=None,
    timeout_s: float = 30.0,
) -> dict:
    base = base_url.rstrip("/")
    calls_prefix = f"{base}/calls" if base.endswith("/v1") else f"{base}/v1/calls"
    call_url = f"{calls_prefix}/{quote(call_id, safe='')}"
    status, att = _broker_get(
        f"{call_url}/attestation", caller_token, opener=opener, timeout_s=timeout_s
    )
    row_status, row = _broker_get(
        call_url, caller_token, opener=opener, timeout_s=timeout_s
    )
    if (
        status != 200
        or not isinstance(att, dict)
        or att.get("ok") is not True
        or att.get("state") != "done"
    ):
        raise MergeJobError("broker_attestation_fetch_failed")
    if row_status != 200 or not isinstance(row, dict):
        raise MergeJobError("broker_call_fetch_failed")
    try:
        verdict = extract_canonical_approve_verdict(att, row, call_id)
    except ValueError as exc:
        raise MergeJobError("broker_call_fetch_failed") from exc
    return {**att, "call_id": call_id, "verdict": verdict}


def _broker_fetcher(base_url: str, caller_token: str):
    _https_host(base_url)
    opener = build_opener(_NoBrokerRedirects())
    return lambda call_id: fetch_broker_attestation(
        base_url, call_id, caller_token, opener=opener, timeout_s=30.0
    )


def _broker_author_fetcher(base_url: str, caller_token: str):
    _https_host(base_url)
    opener = build_opener(_NoBrokerRedirects())
    return lambda call_id: fetch_broker_author_attestation(
        base_url, call_id, caller_token, opener=opener, timeout_s=30.0
    )


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _reject_json_constant(value: str):
    raise ValueError("invalid JSON constant")


def _load_json(path: Path):
    with path.open(encoding="utf-8") as source:
        return json.load(
            source,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )


class _JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise MergeJobError("invalid_arguments")


def main(argv: list[str] | None = None) -> int:
    parser = _JsonArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--approvals", type=Path, required=True)
    parser.add_argument("--human-approval", type=Path)
    parser.add_argument("--required-check", action="append")
    parser.add_argument("--broker-url", default=os.environ.get("SOV_AGENT_V1_URL"))
    parser.add_argument("--dry-run", action="store_true")

    def fail(reason: str, dry_run: bool = False) -> int:
        print(json.dumps({"merged": False, "dry_run": dry_run, "blocked_reason": reason}))
        return 1

    try:
        args = parser.parse_args(argv)
    except MergeJobError:
        return fail("invalid_arguments")

    parts = args.repo.split("/")
    if len(parts) != 2 or not all(_valid_repo_part(part) for part in parts):
        return fail("invalid_repo", args.dry_run)
    github_token = os.environ.get("GITHUB_TOKEN", "")
    caller_token = os.environ.get("SOV_AGENT_CALLER_TOKEN", "")
    if not github_token.strip():
        return fail("missing_github_token", args.dry_run)
    if not caller_token.strip():
        return fail("missing_broker_token", args.dry_run)
    try:
        broker_fetch_fn = _broker_fetcher(args.broker_url, caller_token)
        author_broker_fetch_fn = _broker_author_fetcher(args.broker_url, caller_token)
    except (MergeJobError, ValueError):
        return fail("invalid_broker_url", args.dry_run)

    try:
        policy = _load_json(args.policy)
        approvals = _load_json(args.approvals)
        human_approval = _load_json(args.human_approval) if args.human_approval else None
    except (OSError, ValueError, RecursionError):
        return fail("invalid_json_input", args.dry_run)
    if args.human_approval is not None and not isinstance(human_approval, dict):
        return fail("invalid_human_approval", args.dry_run)

    result = run_merge_job(
        owner=parts[0],
        repo=parts[1],
        pr=args.pr,
        head_sha=args.head_sha,
        policy=policy,
        approvals=approvals,
        github_token=github_token,
        broker_fetch_fn=broker_fetch_fn,
        author_broker_fetch_fn=author_broker_fetch_fn,
        required_checks=args.required_check,
        human_approval=human_approval,
        dry_run=args.dry_run,
    )
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result["merged"] or (args.dry_run and "blocked_reason" not in result) else 1


if __name__ == "__main__":
    raise SystemExit(main())
