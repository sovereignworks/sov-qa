"""Evaluate GitHub pull request merge gates and delegate approved merges to sovworks-merge."""

from __future__ import annotations

import hashlib
import inspect
import json
import math
import re
import subprocess
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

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

_DEFAULT_PROTECTED_PATHS = [".github/", ".sov-qa/", "packs/"]
_ACCEPTABLE_CONCLUSIONS = ("success", "neutral", "skipped")
_APPROVED_VERDICTS = frozenset({"APPROVE", "GO"})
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


def verify_ci_green(
    check_runs: list[dict],
    *,
    head_sha: str,
    required_checks: list[str] | None = None,
) -> dict:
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

    def check_name(run: dict) -> str:
        name = run.get("name")
        return name if isinstance(name, str) and name.strip() else "<unnamed>"

    pending = sorted(
        check_name(run) for run in matching if run.get("status") != "completed"
    )
    failing = sorted(
        check_name(run)
        for run in matching
        if run.get("status") == "completed"
        and run.get("conclusion") not in _ACCEPTABLE_CONCLUSIONS
    )
    successful_names = {
        run["name"]
        for run in matching
        if run.get("status") == "completed"
        and run.get("conclusion") == "success"
        and isinstance(run.get("name"), str)
        and run["name"].strip()
    }
    missing = sorted(set(required_checks) - successful_names)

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
    author_family: str | None = None,
) -> dict:
    families: set[str] = set()
    valid_call_ids: list[str] = []

    def result(reason: str) -> dict:
        return {
            "ok": reason == "two_family_approves",
            "reason": reason,
            "families": sorted(families),
            "call_ids": valid_call_ids,
        }

    caller_author_family = None
    if author_family is not None:
        if not isinstance(author_family, str):
            return result("invalid_attestation")
        caller_author_family = author_family.strip().lower()
        if caller_author_family in ("", "unavailable"):
            return result("invalid_attestation")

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
        verdict = entry.get("verdict")
        if not isinstance(verdict, str) or verdict not in _APPROVED_VERDICTS:
            return result("invalid_verdict")
        if entry.get("head_sha") != head_sha:
            return result("approval_head_sha_mismatch")

    expected_author_family = caller_author_family
    for entry in approvals:
        call_id = entry["call_id"]
        try:
            attestation = broker_fetch_fn(call_id)
        except Exception:
            return result("broker_fetch_failed")
        if not isinstance(attestation, dict):
            return result("invalid_attestation")
        family = attestation.get("family")
        if (
            attestation.get("ok") is not True
            or attestation.get("state") != "done"
            or attestation.get("review_tier") != "top"
            or attestation.get("suspected_secret") is True
            or not isinstance(family, str)
            or not family.strip()
        ):
            return result("invalid_attestation")

        att_author = attestation.get("author_family")
        if not isinstance(att_author, str):
            return result("invalid_attestation")
        norm_att_author = att_author.strip().lower()
        if norm_att_author in ("", "unavailable") or (
            expected_author_family is not None and norm_att_author != expected_author_family
        ):
            return result("invalid_attestation")
        expected_author_family = norm_att_author

        norm_family = family.strip().lower()
        reviewer_family = entry.get("family")
        entry_author_family = entry.get("author_family")
        if (
            norm_family in ("unavailable", norm_att_author)
            or (
                isinstance(reviewer_family, str)
                and reviewer_family.strip()
                and norm_family != reviewer_family.strip().lower()
            )
            or (
                entry_author_family is not None
                and (
                    not isinstance(entry_author_family, str)
                    or entry_author_family.strip().lower() != norm_att_author
                )
            )
        ):
            return result("invalid_attestation")

        attested_ids = [attestation[key] for key in ("id", "call_id") if key in attestation]
        if not attested_ids or any(
            not isinstance(attested_id, str) or attested_id.lower() != call_id.lower()
            for attested_id in attested_ids
        ):
            return result("invalid_attestation")

        attested_head = attestation.get("head_sha")
        verdict = attestation.get("verdict")
        if (
            not _repo_matches(attestation.get("target_repo"), target_repo)
            or not isinstance(attested_head, str)
            or attested_head != head_sha
            or not isinstance(verdict, str)
            or verdict not in _APPROVED_VERDICTS
        ):
            return result("invalid_attestation")

        families.add(norm_family)
        valid_call_ids.append(call_id)

    if len(families) < 2:
        return result("insufficient_distinct_families")
    return result("two_family_approves")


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
        query = f"?per_page={_PAGE_SIZE}"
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


def _repo_matches(attested_repo: object, expected_repo: str) -> bool:
    return isinstance(attested_repo, str) and "/" in attested_repo and attested_repo == expected_repo


def _run_merge_helper(
    cmd: list[str], *, timeout: float
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False, shell=False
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
    human_approval: dict | None = None,
    dry_run: bool = False,
    now: datetime | None = None,
    merge_runner=None,
    merge_cmd_prefix: Sequence[str] | None = None,
    merge_timeout_s: float = 120.0,
    author_family: str | None = None,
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
    head = live_pr.get("head")
    if not isinstance(head, dict) or head.get("sha") != head_sha:
        return blocked("head_sha_mismatch")
    if live_pr.get("state") != "open":
        return blocked("pr_not_open")
    if live_pr.get("draft") is not False:
        return blocked("pr_draft_or_unknown")
    if live_pr.get("mergeable") is not True:
        return blocked("pr_mergeability_unconfirmed")
    title = live_pr.get("title")
    if not isinstance(title, str) or not title.strip():
        return blocked("invalid_pr_title")

    try:
        file_entries = _fetch_pages(fetch, pr_route + "/files")
    except Exception:
        return blocked("github_files_fetch_failed")
    if not file_entries:
        return blocked("no_changed_files")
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
    if "changed_files" in live_pr and (
        type(live_pr["changed_files"]) is not int or live_pr["changed_files"] != len(files)
    ):
        return blocked("incomplete_changed_files")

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
        check_runs = _fetch_pages(
            fetch, f"{repo_route}/commits/{head_sha}/check-runs", member="check_runs"
        )
    except Exception:
        return blocked("github_checks_fetch_failed")

    effective_required_checks = (
        required_checks
        if required_checks is not None
        else (policy.get("required_checks") if isinstance(policy, dict) else None)
    )
    ci_res = verify_ci_green(
        check_runs, head_sha=head_sha, required_checks=effective_required_checks
    )
    if not ci_res["ok"]:
        return blocked(ci_res["reason"])
    rev_res = verify_two_family_approves(
        approvals,
        target_repo=full_repo,
        head_sha=head_sha,
        broker_fetch_fn=broker_fetch_fn,
        author_family=author_family,
    )
    if not rev_res["ok"]:
        return blocked(rev_res["reason"])
    pol_res = evaluate_merge_policy(
        full_repo, pr, head_sha, affected_paths, policy, human_approval=human_approval, now=now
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

    cmd = [*prefix, repo, str(pr), head_sha]
    merge_sha = None
    if not dry_run:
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
        if returncode not in (0, 5):
            return blocked("merge_helper_failed")
        if merge_sha is None:
            return blocked("invalid_merge_sha")
        if returncode == 5:
            sys.stderr.write("WARNING: sovworks-merge exited 5 (token revoke failed); merge landed, continuing\n")

    return {
        "merged": not dry_run,
        **context,
        "merge_sha": merge_sha,
        "revoke_failed": not dry_run and returncode == 5,
        "merge_command": cmd,
        "families": rev_res["families"],
        "matched_rule": pol_res["matched_rule"],
        "ci": ci_res,
        "reviews": rev_res,
        "policy": pol_res,
    }
