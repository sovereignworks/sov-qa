"""Review-only job; never invokes merge or deployment."""
from __future__ import annotations

import argparse
import copy
import fcntl
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

from .auto_merge_orchestrator import validate_sha40
from .pr_autopilot import fetch_pr_snapshot, run_pr_autopilot
from .pr_picker import REVIEW_CHECK_NAME, _positive_id, _target
from .read_token import DEFAULT_MIRROR_ROOT, _base, _request, _scrub, _token, pinned_pack_dirs, scoped_read_token, scoped_review_token
from .run_job import assert_allowed_target, is_two_family_pr, validate_pr_file_paths


def _sanitize_failure_detail(detail: str, *secrets: str) -> str:
    detail = re.sub(r"[\s\x00-\x1f\x7f-\x9f]+", " ", detail)
    detail = re.sub(r"\b(?:Bearer|Basic)\s+\S+", " ", detail, flags=re.IGNORECASE)
    detail = re.sub(r"https?://\S+", " ", detail, flags=re.IGNORECASE)
    return _scrub(" ".join(detail.split()), *secrets)[:240]


__all__ = [
    "ReviewJobError",
    "build_review_check_payload",
    "extract_author_call_id",
    "fetch_head_commit_message",
    "fetch_head_commit_timestamp",
    "fetch_pr_commit_message",
    "fetch_pr_head_commit",
    "pinned_pack_dirs",
    "post_review_check_run", "post_pr_labels",
    "resolve_author_family_from_broker",
    "run_review_job",
    "run_review_job_for_pr",
    "main",
]

_MAX_AGENT_JSON = 4 * 1024 * 1024
_AUTHOR_CALL_ID_RE = r"[A-Za-z0-9_.-]{4,128}"


_SAFE_ERROR_CODES = frozenset({
    "author_attestation_failed",
    "author_call_id_missing",
    "invalid_author_call_id",
    "ambiguous_author_call_id",
    "head_sha_mismatch",
    "review_head_drift",
    "escalate_to_mark",
    "governance_blocked",
    "diff_truncated",
    "diff_patch_missing",
    "evidence_truncated",
    "http_refused",
    "service_request_failed",
    "review_timeout",
    "opposite_family_required",
    "reviewer_family_changed",
    "review_configuration_missing",
    "invalid_review_result",
    "forbidden_repo",
    "forbidden_protected_path",
    "review_check_post_failed",
    "read_token_failed",
    "review_token_failed",
    "invalid_arguments",
    "invalid_selection",
    "invalid_token",
    "invalid_target",
    "pr_fetch_failed",
    "review_failed",
    "review_job_failed",
    "ci_not_green",
    "ci_pending",
    "invalid_review_attestation",
    "insufficient_review_families",
    "pr_not_open",
    "duplicate_review_call_id",
})
_SAFE_STEPS = frozenset({
    "validate_args",
    "load_tokens",
    "fetch_pr_snapshot",
    "check_allowed_files",
    "extract_author_call_id",
    "author_attestation",
    "review_attestation",
    "run_review",
    "post_review_check",
    "ci_check",
    "unknown",
})
_ERROR_CODE_ALIASES = {"missing_author_call_id": "author_call_id_missing", "review_snapshot_failed": "pr_fetch_failed", "review_head_drift": "review_head_drift", "author_attestation_missing": "author_attestation_failed", "protected_path_requires_human": "forbidden_protected_path", "review_failed_or_identity_invalid": "review_failed", "invalid_dry_run": "invalid_arguments"}


def _safe_error_code(value, default="review_job_failed"):
    raw = getattr(value, "code", None)
    if not isinstance(raw, str) or not raw:
        raw = value if isinstance(value, str) else (str(value) if isinstance(value, BaseException) else "")
    raw = _ERROR_CODE_ALIASES.get(raw.strip(), raw.strip())
    return raw if raw in _SAFE_ERROR_CODES else default


def _safe_step(value, fallback="unknown"):
    raw = value if isinstance(value, str) else getattr(value, "step", None)
    if isinstance(raw, str) and raw in _SAFE_STEPS:
        return raw
    if isinstance(fallback, str) and fallback in _SAFE_STEPS:
        return fallback
    return "unknown"


def _resolve_error_code(exc, step=None):
    code = _safe_error_code(exc, default="")
    if code:
        return code
    class_name = type(exc).__name__ if isinstance(exc, BaseException) else ""
    if "ReadToken" in class_name:
        return "read_token_failed"
    if "ReviewToken" in class_name:
        return "review_token_failed"
    effective_step = _safe_step(exc, step if isinstance(step, str) else "unknown")
    return {"validate_args": "invalid_arguments", "load_tokens": "read_token_failed", "fetch_pr_snapshot": "pr_fetch_failed", "check_allowed_files": "forbidden_protected_path", "extract_author_call_id": "author_call_id_missing", "author_attestation": "author_attestation_failed", "run_review": "review_failed", "post_review_check": "review_check_post_failed"}.get(effective_step, "review_job_failed")


def _capture_call(fn):
    try:
        return fn(), None
    except Exception as exc:
        return None, exc


class ReviewJobError(RuntimeError):
    """A fixed, non-secret review failure."""

    def __init__(self, code, *, step=None, detail=None):
        self.code = code
        self.step = step
        self.detail = detail
        super().__init__(code)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_arguments\n")


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def extract_author_call_id(text: str) -> str | None:
    if not isinstance(text, str):
        return None
    found = []
    for line in text.splitlines():
        stripped = line.lstrip(" \t")
        lowered = stripped.lower()
        prefix = None
        for candidate in ("sov-author-call-id:", "author-call-id:"):
            if lowered.startswith(candidate):
                prefix = candidate
                break
        if prefix is None:
            continue
        raw_value = stripped[len(prefix):].strip(" \t")
        if re.fullmatch(r"[A-Za-z0-9_.-]{4,128}", raw_value) is None:
            raise ReviewJobError("invalid_author_call_id", step="extract_author_call_id")
        if raw_value not in found:
            found.append(raw_value)
    if len(found) > 1:
        raise ReviewJobError("ambiguous_author_call_id", step="extract_author_call_id")
    return found[0] if found else None


def fetch_head_commit_message(owner, repo, head_sha, *, github_token, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0) -> str:
    _target(owner, repo)
    validate_sha40(head_sha)
    _token(github_token)
    base = _base(api_base, allowed_hosts)
    _, _, data = _request("GET", f"{base}/repos/{owner}/{repo}/commits/{head_sha}", github_token, opener=opener, timeout_s=timeout_s)
    if not isinstance(data, dict):
        raise ValueError("invalid_commit_response")
    commit = data.get("commit")
    if not isinstance(commit, dict):
        return ""
    message = commit.get("message")
    return message if isinstance(message, str) else ""


def _parse_commit_timestamp(value):
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        from datetime import datetime, timezone as _tz
        parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_tz.utc)
        result = parsed.timestamp()
        return result if math.isfinite(result) else None
    except Exception:
        return None


def fetch_pr_head_commit(owner, repo, head_sha, *, github_token, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0) -> dict:
    _target(owner, repo)
    validate_sha40(head_sha)
    _token(github_token)
    base = _base(api_base, allowed_hosts)
    _, _, data = _request("GET", f"{base}/repos/{owner}/{repo}/commits/{head_sha}", github_token, opener=opener, timeout_s=timeout_s)
    if not isinstance(data, dict):
        raise ValueError("invalid_commit_response")
    commit = data.get("commit") if isinstance(data.get("commit"), dict) else {}
    message = commit.get("message") if isinstance(commit.get("message"), str) else ""
    timestamp = None
    committer = commit.get("committer")
    if isinstance(committer, dict):
        timestamp = _parse_commit_timestamp(committer.get("date"))
    return {"sha": head_sha, "message": message, "timestamp": timestamp, "commit_ts": timestamp, "head_commit_ts": timestamp}


def fetch_pr_commit_message(owner, repo, head_sha, *, github_token, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0) -> str:
    return fetch_pr_head_commit(owner, repo, head_sha, github_token=github_token, opener=opener, api_base=api_base, allowed_hosts=allowed_hosts, timeout_s=timeout_s)["message"]


def fetch_head_commit_timestamp(owner, repo, head_sha, *, github_token, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0):
    return fetch_pr_head_commit(owner, repo, head_sha, github_token=github_token, opener=opener, api_base=api_base, allowed_hosts=allowed_hosts, timeout_s=timeout_s)["timestamp"]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect_refused", headers, fp)


def _extract_failing_tests_and_excerpts(
    text: str, *, max_excerpt_chars: int = 800, max_tests: int = 12,
) -> list[tuple[str, str]]:
    if max_tests <= 0:
        return []
    max_excerpt_chars = max(0, max_excerpt_chars)
    # GitHub Actions prefixes job log lines with timestamps.
    text = re.sub(r"(?m)^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z[ \t]", "", text)
    lines = text.splitlines()
    boundary = re.compile(r"(?:={10,}\s*$|-{10,}\s*$|Ran \d+ tests?\b)")
    results = []
    seen = set()
    unittest_matched = False
    for index, line in enumerate(lines):
        match = re.match(r"^(?:FAIL|ERROR):\s+(.+?)\s*$", line)
        if match:
            unittest_matched = True
            test_id = match.group(1)
            if test_id in seen:
                continue
            remaining = max_excerpt_chars
            excerpt_lines = []
            for following in range(index + 1, len(lines)):
                excerpt_line = lines[following]
                if following == index + 1 and re.match(r"^-{10,}\s*$", excerpt_line):
                    continue
                if remaining <= 0 or boundary.match(excerpt_line):
                    break
                excerpt_lines.append(excerpt_line[:remaining])
                remaining -= len(excerpt_line) + 1
            excerpt = "\n".join(excerpt_lines).strip()
        else:
            match = re.match(r"^FAILED\s+(\S+)", line)
            if not match:
                continue
            test_id = match.group(1)
            if test_id in seen:
                continue
            excerpt = line[:max_excerpt_chars].rstrip()
        seen.add(test_id)
        results.append((test_id, excerpt))
        if len(results) == max_tests:
            return results

    if not unittest_matched:
        fields = {}
        decoder = json.JSONDecoder()
        for match in re.finditer(r'"(stage|errored_on_base|passed_on_base|reason)"\s*:\s*', text):
            key = match.group(1)
            if key in fields:
                continue
            try:
                value, end = decoder.raw_decode(text, match.end())
            except (ValueError, RecursionError):
                continue
            literal = text[match.end():end]
            fields[key] = f'"{key}": {literal}'
        if fields and "red_green_gate" not in seen:
            excerpt = "\n".join(fields.values())[:max_excerpt_chars].rstrip()
            results.append(("red_green_gate", excerpt))
    return results


def _fetch_ci_check_diagnostics(
    owner, repo, check_id, *, read_token, opener=None,
    api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0,
) -> list[str]:
    if type(check_id) is not int or check_id <= 0:
        return []
    try:
        _target(owner, repo)
        token = _token(read_token)
        base = _base(api_base, allowed_hosts)
    except Exception:
        return []

    chunks = []
    repo_url = f"{base}/repos/{owner}/{repo}"
    try:
        _, _, annotations = _request(
            "GET", f"{repo_url}/check-runs/{check_id}/annotations?per_page=50",
            token, opener=opener, timeout_s=timeout_s, accepted=(200,),
        )
        if isinstance(annotations, list):
            for annotation in annotations:
                if not isinstance(annotation, dict):
                    continue
                path = _text(annotation.get("path"))
                line = annotation.get("start_line")
                location = f"{path}:{line}" if path and type(line) is int else path
                diagnostic = " ".join(filter(None, (
                    location, _text(annotation.get("title")), _text(annotation.get("message")),
                )))
                if diagnostic:
                    chunks.append(diagnostic)
    except Exception:
        pass

    return _scrub(chunks, token)


def _build_ci_rework_summary(
    owner, repo, ci, *, read_token, opener=None, api_base="https://api.github.com",
    allowed_hosts=None, timeout_s=30.0, max_total_chars=6000, head_sha=None,
) -> str:
    raw_checks = ci.get("failing_checks")
    checks = [check for check in raw_checks if isinstance(check, dict)] if isinstance(raw_checks, list) else []
    if not checks and head_sha:
        try:
            base = _base(api_base, allowed_hosts)
            url = f"{base}/repos/{owner}/{repo}/commits/{head_sha}/check-runs?per_page=100"
            _, _, response = _request(
                "GET", url, read_token, opener=opener, timeout_s=timeout_s, accepted=(200,),
            )
            check_runs = response.get("check_runs") if isinstance(response, dict) else None
            if isinstance(check_runs, list):
                checks = [
                    {
                        "id": cr.get("id"),
                        "name": cr.get("name"),
                        "conclusion": cr.get("conclusion"),
                        "url": cr.get("html_url") or cr.get("details_url") or cr.get("url") or "",
                        "output": cr.get("output") if isinstance(cr.get("output"), dict) else {},
                    }
                    for cr in check_runs
                    if isinstance(cr, dict)
                    and cr.get("head_sha") == head_sha
                    and cr.get("name") != REVIEW_CHECK_NAME
                    and not (isinstance(cr.get("app"), dict) and cr["app"].get("id") == 6029924)
                    and cr.get("status") == "completed"
                    and cr.get("conclusion") not in {"success", "neutral", "skipped"}
                ]
        except Exception:
            checks = []
    if not checks:
        checks = [{
            "name": "CI",
            "conclusion": ci.get("conclusion"),
            "url": ci.get("run_url"),
            "output": {"summary": ci.get("error")},
        }]

    sections = ["ci_not_green: CI failed on current head; rework required (no reviewer model call)."]
    for check in checks:
        name = _text(check.get("name")) or "CI"
        conclusion = _text(check.get("conclusion")) or "unknown"
        url = _text(check.get("url"))
        lines = [f"Failing check: {name} ({conclusion}) {url}".rstrip()]
        output = check.get("output")
        chunks = []
        if isinstance(output, dict):
            chunks.extend(filter(None, (_text(output.get(key)) for key in ("title", "summary", "text"))))
        check_id = check.get("id")
        if type(check_id) is int and check_id > 0:
            chunks.extend(_fetch_ci_check_diagnostics(
                owner, repo, check_id, read_token=read_token, opener=opener,
                api_base=api_base, allowed_hosts=allowed_hosts, timeout_s=timeout_s,
            ))
        diagnostics = _scrub("\n".join(chunks), read_token)
        tests = _extract_failing_tests_and_excerpts(diagnostics)
        if tests:
            lines.append("Failing tests:")
            lines.extend(f"- {test_id}" for test_id, _ in tests)
            lines.extend(f"--- {test_id} ---\n{excerpt}" for test_id, excerpt in tests if excerpt)
        elif diagnostics:
            lines.append(diagnostics[-800:].strip())
        else:
            lines.append("(no check-run output or job log available)")
        sections.append("\n".join(lines))

    summary = _scrub("\n\n".join(sections), read_token)
    return summary[:max(0, max_total_chars)].rstrip()


def _validate_agent_url(agent_url):
    try:
        if not isinstance(agent_url, str) or not agent_url or agent_url.strip() != agent_url:
            raise ValueError
        if any(ord(c) < 33 or ord(c) == 127 for c in agent_url):
            raise ValueError
        parsed = urllib.parse.urlsplit(agent_url)
        if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
            raise ValueError
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError
        parsed.port
        host = parsed.hostname
        loopback = host in {"127.0.0.1", "localhost", "::1"}
        if parsed.scheme == "http" and not loopback:
            raise ValueError
        if not loopback and re.fullmatch(r"[A-Za-z0-9.-]+", host) is None:
            raise ValueError
        return agent_url.rstrip("/")
    except Exception:
        raise ReviewJobError("author_attestation_failed") from None


def _broker_get(url, token, *, opener=None, timeout_s=30.0):
    response = None
    primary_failed = False
    try:
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not math.isfinite(timeout_s) or timeout_s <= 0:
            raise ValueError
        headers = {"Authorization": "Bear" + "er " + _token(token), "Accept": "application/json"}
        request = urllib.request.Request(url, headers=headers, method="GET")
        if opener is not None:
            transport = opener
            if isinstance(transport, urllib.request.OpenerDirector):
                for _handler in getattr(transport, "handlers", []):
                    if isinstance(_handler, urllib.request.HTTPRedirectHandler) and not isinstance(_handler, _NoRedirect):
                        raise ValueError
        else:
            transport = urllib.request.build_opener(_NoRedirect())
        try:
            if hasattr(transport, "open"):
                response = transport.open(request, timeout=timeout_s)
            elif callable(transport):
                try:
                    response = transport(request, timeout=timeout_s)
                except TypeError:
                    response = transport(request)
            else:
                raise ValueError
        except urllib.error.HTTPError as exc:
            response = exc
        status = response.getcode() if hasattr(response, "getcode") else getattr(response, "status", None)
        if isinstance(status, int) and 300 <= status < 400:
            raise ValueError
        if status == 404:
            return 404, None
        if isinstance(response, dict):
            return status, response
        body = None
        if hasattr(response, "read"):
            body = response.read(_MAX_AGENT_JSON + 1)
        if body is None:
            raise ValueError
        if isinstance(body, (bytes, bytearray)) and len(body) > _MAX_AGENT_JSON:
            raise ValueError
        if isinstance(body, (bytes, bytearray)):
            body = bytes(body).decode("utf-8")
        data = json.loads(body) if isinstance(body, str) and body else None
        return status, data
    except ReviewJobError:
        primary_failed = True
        raise
    except Exception:
        primary_failed = True
        raise ReviewJobError("author_attestation_failed") from None
    except BaseException:
        primary_failed = True
        raise
    finally:
        close = response.close if response is not None and hasattr(response, "close") else None
        if close is not None:
            try:
                close()
            except Exception:
                if not primary_failed:
                    raise ReviewJobError("author_attestation_failed", step="author_attestation") from None


def _binding_repo_match(expected, actual):
    if not isinstance(expected, str) or not isinstance(actual, str) or not expected.strip() or not actual.strip() or expected.strip() != expected or actual.strip() != actual:
        return False
    ep, ap = expected.split("/"), actual.split("/")
    if len(ep) not in (1, 2) or len(ap) not in (1, 2):
        return False
    if any(part in {".", ".."} or re.fullmatch(r"[A-Za-z0-9_.-]+", part) is None for part in ep + ap):
        return False
    if expected == actual:
        return True
    if len(ep) == 1 or len(ap) == 1:
        return ep[-1] == ap[-1]
    return False


def _validate_author_binding(data, *, expected_caller=None, expected_repo=None, expected_branch=None, head_commit_ts=None, clock_skew_s=0.0, require_binding=False):
    def fail():
        raise ReviewJobError("author_attestation_failed", step="author_attestation")
    if not isinstance(require_binding, bool):
        fail()
    if head_commit_ts is not None and (isinstance(head_commit_ts, bool) or not isinstance(head_commit_ts, (int, float)) or not math.isfinite(float(head_commit_ts))):
        fail()
    if isinstance(clock_skew_s, bool) or not isinstance(clock_skew_s, (int, float)) or not math.isfinite(float(clock_skew_s)):
        fail()
    if require_binding:
        if expected_caller != "sovworks-author" or expected_repo is None or expected_branch is None or head_commit_ts is None or clock_skew_s != 0:
            fail()
        caller = data.get("caller")
        trepo = data.get("target_repo")
        tbranch = data.get("target_branch")
        finished = data.get("finished_at")
        if not isinstance(caller, str) or not caller.strip():
            fail()
        if not isinstance(trepo, str) or not trepo.strip() or not _binding_repo_match(trepo, trepo):
            fail()
        if not isinstance(tbranch, str) or not tbranch.strip():
            fail()
        if isinstance(finished, bool) or not isinstance(finished, (int, float)) or not math.isfinite(float(finished)):
            fail()
    if expected_caller is not None and (require_binding or "caller" in data):
        if not isinstance(expected_caller, str) or not expected_caller or data.get("caller") != expected_caller:
            fail()
    if expected_repo is not None and (require_binding or data.get("target_repo") is not None):
        if not _binding_repo_match(expected_repo, data.get("target_repo")):
            fail()
    if expected_branch is not None and (require_binding or data.get("target_branch") is not None):
        if not isinstance(expected_branch, str) or not expected_branch or data.get("target_branch") != expected_branch:
            fail()
    if head_commit_ts is not None and (require_binding or data.get("finished_at") is not None):
        finished = data.get("finished_at")
        if isinstance(finished, bool) or not isinstance(finished, (int, float)) or not math.isfinite(float(finished)):
            fail()
        deadline = float(head_commit_ts) + float(clock_skew_s)
        if float(finished) > deadline or (require_binding and float(finished) == deadline):
            fail()


def resolve_author_family_from_broker(call_id: str, *, agent_url: str, sov_agent_token: str, opener=None, timeout_s: float = 30.0, expected_caller: str | None = None, expected_repo: str | None = None, expected_branch: str | None = None, head_commit_ts: float | None = None, clock_skew_s: float = 0.0, require_binding: bool = False) -> str:
    try:
        if not isinstance(call_id, str) or re.fullmatch(_AUTHOR_CALL_ID_RE, call_id) is None:
            raise ValueError
        _token(sov_agent_token)
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not math.isfinite(timeout_s) or timeout_s <= 0:
            raise ValueError
        base = _validate_agent_url(agent_url)
    except ReviewJobError:
        raise
    except Exception:
        raise ReviewJobError("author_attestation_failed") from None
    quoted = urllib.parse.quote(call_id, safe="")
    status, data = _broker_get(f"{base}/v1/calls/{quoted}/attestation", sov_agent_token, opener=opener, timeout_s=float(timeout_s))
    if status == 404:
        status, data = _broker_get(f"{base}/v1/calls/{quoted}", sov_agent_token, opener=opener, timeout_s=float(timeout_s))
    if status != 200 or not isinstance(data, dict):
        raise ReviewJobError("author_attestation_failed", step="author_attestation")
    if data.get("state") != "done":
        raise ReviewJobError("author_attestation_failed", step="author_attestation")
    _validate_author_binding(data, expected_caller=expected_caller, expected_repo=expected_repo, expected_branch=expected_branch, head_commit_ts=head_commit_ts, clock_skew_s=clock_skew_s, require_binding=require_binding)
    family = data.get("family")
    if not isinstance(family, str) or not family.strip():
        raise ReviewJobError("author_attestation_failed", step="author_attestation")
    return family.strip()


def build_review_check_payload(head_sha, *, verdict, summary, reviewer_family, reviewer_call_id, author_family=None, check_name=REVIEW_CHECK_NAME, secrets=()):
    validate_sha40(head_sha)
    if not _text(reviewer_family) or not _text(reviewer_call_id) or not _text(check_name):
        raise ValueError("invalid_check_payload")
    if not isinstance(summary, str):
        raise ValueError("invalid_check_payload")
    header_values = [verdict, reviewer_family, reviewer_call_id, check_name]
    if author_family is not None:
        header_values.append(author_family)
    if any(not isinstance(value, str) or "\r" in value or "\n" in value or len(value.splitlines()) > 1
           for value in header_values):
        raise ValueError("invalid_check_payload")
    header = [f"head_sha: {head_sha}", f"verdict: {verdict}",
              f"reviewer_family: {reviewer_family}", f"reviewer_call_id: {reviewer_call_id}"]
    if author_family:
        header.append(f"author_family: {author_family}")
    secret_tuple = tuple(secrets) if isinstance(secrets, (list, tuple)) else (secrets,)
    conclusion = "success" if verdict == "APPROVE" else "failure"
    output = _scrub({
        "title": f"{check_name}: {verdict}",
        "summary": "\n".join(header) + "\n\n" + summary,
    }, *secret_tuple)
    return {"name": check_name, "head_sha": head_sha, "status": "completed", "conclusion": conclusion, "output": output}


def post_review_check_run(owner: str, repo: str, head_sha: str, *, verdict: str, summary: str, reviewer_family: str, reviewer_call_id: str, review_app_token: str, author_family: str | None = None, check_name=REVIEW_CHECK_NAME, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0, payload=None) -> dict:
    try:
        _target(owner, repo)
        validate_sha40(head_sha)
        _token(review_app_token)
        base = _base(api_base, allowed_hosts)
        payload = payload if payload is not None else build_review_check_payload(head_sha, verdict=verdict, summary=summary, reviewer_family=reviewer_family, reviewer_call_id=reviewer_call_id, author_family=author_family, check_name=check_name, secrets=(review_app_token,))
        _, _, result = _request("POST", f"{base}/repos/{owner}/{repo}/check-runs",
                                review_app_token, opener=opener, timeout_s=timeout_s,
                                payload=payload, accepted=(201,))
        if not isinstance(result, dict):
            raise ValueError
        return _scrub(result, review_app_token)
    except Exception:
        raise ReviewJobError("review_check_post_failed", step="post_review_check") from None


def post_pr_labels(owner: str, repo: str, pr: int, *, add_labels: tuple[str, ...] = ("needs-mark",), review_app_token: str, opener=None, api_base: str = "https://api.github.com", allowed_hosts=None, timeout_s: float = 30.0):
    _target(owner, repo)
    _positive_id(pr)
    _token(review_app_token)
    base = _base(api_base, allowed_hosts)
    if not isinstance(add_labels, (tuple, list)) or not add_labels or any(
        not isinstance(label, str) or not label.strip() for label in add_labels
    ):
        raise ReviewJobError("invalid_arguments", step="validate_args")
    _request(
        "POST", f"{base}/repos/{owner}/{repo}/issues/{pr}/labels", review_app_token,
        opener=opener, timeout_s=min(float(timeout_s), 15.0),
        payload={"labels": list(add_labels)}, accepted=(200, 201),
    )


def _snapshot_head_ref(snapshot):
    if not isinstance(snapshot, dict):
        return None
    for key in ("head_ref", "head_branch", "pr_head_ref", "target_branch", "branch"):
        value = snapshot.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    head = snapshot.get("head")
    if isinstance(head, dict):
        for key in ("ref", "branch", "name"):
            value = head.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return None


def _snapshot_commit_ts(snapshot):
    if not isinstance(snapshot, dict):
        return None
    for key in ("github_head_ts", "check_suite_created_at", "updated_at", "created_at", "head_commit_ts"):
        value = snapshot.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value)):
            return float(value)
        parsed = _parse_commit_timestamp(value)
        if parsed is not None:
            return parsed
    return None


def fetch_github_head_timestamp(owner, repo, head_sha, *, github_token, snapshot=None, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0):
    _target(owner, repo)
    validate_sha40(head_sha)
    _token(github_token)
    base = _base(api_base, allowed_hosts)
    earliest = None
    try:
        for page in range(1, 101):
            url = f"{base}/repos/{owner}/{repo}/commits/{head_sha}/check-suites"
            if page > 1:
                url += f"?page={page}"
            status, headers, data = _request("GET", url, github_token, opener=opener, timeout_s=timeout_s)
            suites = data.get("check_suites") if status == 200 and isinstance(data, dict) else None
            if not isinstance(suites, list):
                break
            for suite in suites:
                if isinstance(suite, dict) and suite.get("head_sha") == head_sha:
                    timestamp = _parse_commit_timestamp(suite.get("created_at"))
                    if timestamp is not None and (earliest is None or timestamp < earliest):
                        earliest = timestamp
            link = headers.get("Link") or headers.get("link") or ""
            if not (isinstance(link, str) and 'rel="next"' in link.lower()):
                break
    except Exception:
        pass
    if earliest is not None:
        return earliest
    if isinstance(snapshot, dict):
        return _snapshot_commit_ts({key: snapshot.get(key) for key in ("updated_at", "created_at")})
    return None


def _update_seen_author_calls(path, key, binding, *, dry_run):
    try:
        with path.open(encoding="utf-8") as source:
            data = json.load(source)
    except FileNotFoundError:
        data = {"calls": {}}
    if not isinstance(data, dict) or not isinstance(data.get("calls"), dict):
        raise ValueError
    calls = data["calls"]
    identity = ("owner", "repo", "pr", "head_sha")
    for record in calls.values():
        if (not isinstance(record, dict) or type(record.get("pr")) is not int
                or any(not isinstance(record.get(field), str) or not record[field]
                       for field in ("owner", "repo", "head_sha"))):
            raise ValueError
    if key in calls:
        if any(calls[key][field] != binding[field] for field in identity):
            raise ValueError
        return
    if dry_run:
        return
    calls[key] = binding
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            json.dump(data, output, allow_nan=False)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def verify_and_record_author_call_binding(call_id, *, owner, repo, pr, head_sha, branch, author_ledger_path=None, seen_calls_path=None, dry_run=False):
    try:
        key = call_id.lower()
        if author_ledger_path is not None:
            matched = False
            with Path(author_ledger_path).open(encoding="utf-8") as source:
                for line in source:
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    if not isinstance(row, dict):
                        raise ValueError
                    if str(row.get("author_call_id") or "").strip().lower() != key:
                        continue
                    matched = True
                    if (not _binding_repo_match(repo, row.get("repo")) or row.get("branch") != branch
                            or row.get("head_sha") != head_sha
                            or (row.get("pr") is not None and (type(row["pr"]) is not int or row["pr"] != pr))):
                        raise ValueError
            if not matched:
                raise ValueError
        if seen_calls_path is not None:
            path = Path(seen_calls_path)
            binding = dict(owner=owner, repo=repo, pr=pr, branch=branch, head_sha=head_sha)
            if dry_run:
                _update_seen_author_calls(path, key, binding, dry_run=True)
            else:
                lock_path = path.with_name(path.name + ".lock")
                with lock_path.open("a", encoding="utf-8") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    _update_seen_author_calls(path, key, binding, dry_run=False)
    except (OSError, ValueError, TypeError, AttributeError):
        raise ReviewJobError("author_attestation_failed", step="author_attestation") from None


def _second_review_families(agent_url, token, *, opener=None):
    try:
        status, capacity = _broker_get(f"{_validate_agent_url(agent_url)}/v1/capacity", token, opener=opener)
        lanes = capacity.get("lanes") if isinstance(capacity, dict) else capacity
        if isinstance(lanes, dict):
            lanes = list(lanes.values())
        if status == 200 and isinstance(lanes, list):
            return tuple(dict.fromkeys(
                _text(lane.get("family")).casefold() for lane in lanes
                if isinstance(lane, dict) and lane.get("review_tier") == "top"
                and not lane.get("held") and _text(lane.get("family"))
            ))
    except ReviewJobError:
        pass
    return ("openai", "meta", "google", "xai", "anthropic")


def _extract_step4_error(result):
    if not isinstance(result, dict) or _text(result.get("reviewer_family")) or _text(result.get("reviewer_call_id")):
        return None
    rm = result.get("rm")
    if not isinstance(rm, dict) or rm.get("ok") is not False:
        return None
    raw_err = _text(rm.get("error"))
    if not raw_err:
        return None
    for code in ("http_refused", "review_timeout", "service_request_failed"):
        if raw_err.startswith(code):
            return code, raw_err
    prefix = raw_err.split(":", 1)[0].strip()
    if prefix in _SAFE_ERROR_CODES and prefix != "opposite_family_required":
        return prefix, raw_err
    return "review_failed", raw_err


def run_review_job_for_pr(owner: str, repo: str, pr: int, *, read_token: str, review_app_token: str, sov_agent_token: str, review_fn=None, expected_head_sha: str | None = None, check_name=REVIEW_CHECK_NAME, opener=None, api_base="https://api.github.com", allowed_hosts=None, mirror_root=DEFAULT_MIRROR_ROOT, timeout_s=600.0, dry_run: bool = False, agent_url: str | None = None, agent_opener=None, author_attestation_fn=None, require_author_binding: bool = True, author_ledger_path=None, seen_calls_path=None, label_fn=None) -> dict:
    step = "validate_args"
    try:
        assert_allowed_target(repo)
    except Exception as exc:
        raise ReviewJobError(_resolve_error_code(exc, step), step=_safe_step(exc, step)) from None
    if not isinstance(dry_run, bool):
        raise ReviewJobError("invalid_arguments", step=step)
    if not isinstance(require_author_binding, bool) or (review_fn is None and require_author_binding is not True):
        raise ReviewJobError("invalid_arguments", step=step)
    try:
        _target(owner, repo)
        _positive_id(pr)
        for token in (read_token, review_app_token, sov_agent_token):
            _token(token)
        _base(api_base, allowed_hosts)
        if expected_head_sha is not None:
            validate_sha40(expected_head_sha)
        step = "fetch_pr_snapshot"
        snapshot = fetch_pr_snapshot(owner, repo, pr, github_token=read_token,
                                     opener=opener, api_base=api_base, allowed_hosts=allowed_hosts)
        head_sha = validate_sha40(snapshot["head_sha"])
        validate_sha40(snapshot["base_sha"])
    except Exception as exc:
        raise ReviewJobError(_resolve_error_code(exc, step), step=_safe_step(exc, step)) from None
    if expected_head_sha is not None and head_sha != expected_head_sha:
        raise ReviewJobError("review_head_drift", step="fetch_pr_snapshot")
    secrets = (read_token, review_app_token, sov_agent_token)
    verdict, summary = "ERROR", "review_failed"
    approved = False
    needs_mark = False
    label_applied = False
    failure_detail = None

    def default_label_fn(owner, repo, pr, *, add_labels):
        return post_pr_labels(
            owner, repo, pr, add_labels=add_labels, review_app_token=review_app_token,
            opener=opener, api_base=api_base, allowed_hosts=allowed_hosts,
            timeout_s=min(float(timeout_s), 15.0),
        )

    effective_label_fn = label_fn if label_fn is not None else default_label_fn
    two_family = False
    author_family = ""
    reviewer_family, reviewer_call_id = "unavailable", "unavailable"
    failure_code = None
    failure_step = None
    step = "check_allowed_files"
    try:
        validate_pr_file_paths(snapshot["files"])
        two_family = is_two_family_pr(repo, snapshot["files"])
    except Exception as exc:
        summary = "protected_path_requires_human"
        failure_code = _resolve_error_code(exc, step)
        failure_step = _safe_step(exc, step)
    else:
        step = "extract_author_call_id"
        try:
            body_call_id = extract_author_call_id(snapshot.get("body", ""))
        except ReviewJobError as exc:
            raise ReviewJobError(_safe_error_code(exc, default="invalid_author_call_id"), step="extract_author_call_id") from None
        except Exception:
            raise ReviewJobError("invalid_author_call_id", step="extract_author_call_id") from None
        commit_call_id = None
        if "head_commit_message" in snapshot:
            try:
                commit_call_id = extract_author_call_id(snapshot.get("head_commit_message", ""))
            except ReviewJobError as exc:
                raise ReviewJobError(_safe_error_code(exc, default="invalid_author_call_id"), step="extract_author_call_id") from None
            except Exception:
                raise ReviewJobError("invalid_author_call_id", step="extract_author_call_id") from None
        if "head_commit_message" not in snapshot and (review_fn is None or body_call_id is not None):
            fetched_message = ""
            try:
                fetched_message = fetch_head_commit_message(owner, repo, head_sha, github_token=read_token, opener=opener, api_base=api_base, allowed_hosts=allowed_hosts, timeout_s=timeout_s if isinstance(timeout_s, (int, float)) and timeout_s <= 30 else 30.0)
            except ReviewJobError as exc:
                raise ReviewJobError(_safe_error_code(exc, default="author_call_id_missing"), step="extract_author_call_id") from None
            except Exception:
                raise ReviewJobError("author_call_id_missing", step="extract_author_call_id") from None
            try:
                commit_call_id = extract_author_call_id(fetched_message)
            except ReviewJobError as exc:
                raise ReviewJobError(_safe_error_code(exc, default="invalid_author_call_id"), step="extract_author_call_id") from None
            except Exception:
                raise ReviewJobError("invalid_author_call_id", step="extract_author_call_id") from None
        if body_call_id is not None and commit_call_id is not None and body_call_id != commit_call_id:
            raise ReviewJobError("ambiguous_author_call_id", step="extract_author_call_id")
        author_call_id = body_call_id or commit_call_id
        raw_agent_url = agent_url if agent_url is not None else os.environ.get("SOV_QA_AGENT_URL", "")
        resolved_agent_url = raw_agent_url.strip() if isinstance(raw_agent_url, str) else ""
        step = "author_attestation"
        def _attest(call):
            try:
                return _text(call())
            except ReviewJobError as exc:
                recognized = _safe_error_code(exc, default="")
                if recognized:
                    raise ReviewJobError(recognized, step=_safe_step(exc, "author_attestation")) from None
                raise ReviewJobError("author_attestation_failed", step="author_attestation") from None
            except Exception:
                raise ReviewJobError("author_attestation_failed", step="author_attestation") from None
        if review_fn is None and not author_call_id:
            raise ReviewJobError("author_call_id_missing", step="extract_author_call_id")
        pr_head_ref = _snapshot_head_ref(snapshot)
        head_commit_ts = _snapshot_commit_ts(snapshot)
        if require_author_binding:
            if author_call_id is None or pr_head_ref is None:
                raise ReviewJobError("author_attestation_failed", step="author_attestation")
            try:
                head_commit_ts = fetch_github_head_timestamp(
                    owner, repo, head_sha, github_token=read_token, snapshot=snapshot,
                    opener=opener, api_base=api_base, allowed_hosts=allowed_hosts,
                    timeout_s=timeout_s if isinstance(timeout_s, (int, float)) and timeout_s <= 30 else 30.0)
            except Exception:
                raise ReviewJobError("author_attestation_failed", step="author_attestation") from None
            if head_commit_ts is None:
                raise ReviewJobError("author_attestation_failed", step="author_attestation")
        def _call_custom(fn):
            try:
                return fn(author_call_id, expected_caller="sovworks-author", expected_repo=f"{owner}/{repo}", expected_branch=pr_head_ref, head_commit_ts=head_commit_ts, clock_skew_s=0.0, require_binding=require_author_binding)
            except TypeError:
                if require_author_binding:
                    raise ReviewJobError("author_attestation_failed", step="author_attestation") from None
                return fn(author_call_id)
        def _call_broker():
            return resolve_author_family_from_broker(author_call_id, agent_url=resolved_agent_url, sov_agent_token=sov_agent_token, opener=agent_opener, expected_caller="sovworks-author", expected_repo=f"{owner}/{repo}", expected_branch=pr_head_ref, head_commit_ts=head_commit_ts, clock_skew_s=0.0, require_binding=require_author_binding)
        if review_fn is None:
            if author_attestation_fn is not None:
                author_family = _attest(lambda: _call_custom(author_attestation_fn))
            else:
                author_family = _attest(_call_broker)
        else:
            if author_call_id is not None:
                if author_attestation_fn is not None:
                    author_family = _attest(lambda: _call_custom(author_attestation_fn))
                elif resolved_agent_url:
                    author_family = _attest(_call_broker)
                else:
                    raise ReviewJobError("author_attestation_failed", step="author_attestation")
            else:
                author_family = _text(snapshot.get("author_family"))
        if author_call_id is not None and not author_family:
            raise ReviewJobError("author_attestation_failed", step="author_attestation")
        if author_call_id is not None and (author_ledger_path is not None or seen_calls_path is not None):
            verify_and_record_author_call_binding(
                author_call_id, owner=owner, repo=repo, pr=pr, head_sha=head_sha, branch=pr_head_ref,
                author_ledger_path=author_ledger_path, seen_calls_path=seen_calls_path, dry_run=dry_run)

        def request_review(*, round_number=1, candidate=None):
            review_snapshot = copy.deepcopy(snapshot)
            if review_fn is not None:
                if round_number == 2:
                    review_snapshot.update(exclude_families=[author_family, reviewer_family], review_round=2)
                return review_fn(review_snapshot)
            if not resolved_agent_url:
                raise ReviewJobError("review_configuration_missing", step="run_review")
            review_pack_dir, governance_pack_dir = pinned_pack_dirs()
            reviewer_select = {"review_tier": "top"}
            if candidate is not None:
                reviewer_select["family"] = candidate
            return run_pr_autopilot(
                owner=owner, repo=repo, pr=pr, github_token=read_token,
                sov_agent_url=resolved_agent_url, sov_agent_token=sov_agent_token,
                review_pack_dir=review_pack_dir, governance_pack_dir=governance_pack_dir,
                author_family=author_family, dry_run=True, post_comment=False,
                github_opener=opener, agent_opener=agent_opener, api_base=api_base,
                allowed_hosts=allowed_hosts, timeout_s=timeout_s, expected_head_sha=head_sha,
                snapshot=review_snapshot, reviewer_select=reviewer_select)

        def parse_review(result, *, second=False):
            if isinstance(result, dict) and result.get("action") in ("escalate_to_mark", "governance_blocked"):
                action = result["action"]
                if action == "escalate_to_mark" and result.get("reason") in ("diff_truncated", "diff_patch_missing", "evidence_truncated"):
                    action = result["reason"]
                raise ReviewJobError(action, step="run_review")
            step4_err = _extract_step4_error(result)
            if step4_err is not None:
                raise ReviewJobError(step4_err[0], step="run_review", detail=step4_err[1])
            if not isinstance(result, dict) or not isinstance(result.get("review", result), dict):
                raise ReviewJobError("invalid_review_result")
            review = result.get("review", result)
            author = author_family or (_text(result.get("author_family")) if author_call_id is None else "")
            broker_keys = ("broker_call", "broker_attestation", "attestation")
            missing = object()
            record = next(
                (source[key] for source in (result, review) for key in broker_keys if key in source),
                missing,
            )
            family, call_id = "", ""
            if record is missing:
                family = _text(review.get("reviewer_family"))
                call_id = _text(review.get("reviewer_call_id"))
            elif isinstance(record, dict):
                family = _text(record.get("family")) or _text(record.get("reviewer_family"))
                call_id = (
                    _text(record.get("call_id"))
                    or _text(record.get("id"))
                    or _text(record.get("reviewer_call_id"))
                )
            if not family or not call_id:
                family, call_id = "", ""

            excluded = {author.casefold(), "unavailable"}
            if second:
                excluded.add(reviewer_family.casefold())
            if (not author or not family or not call_id or family.casefold() in excluded
                    or (second and call_id.casefold() == reviewer_call_id.casefold())):
                raise ReviewJobError("opposite_family_required")
            reported = review.get("verdict")
            if reported is None:
                rm_v = result.get("rm_verdict")
                if isinstance(rm_v, dict):
                    reported = rm_v.get("verdict")
                elif isinstance(rm_v, str):
                    reported = rm_v
                if not isinstance(reported, str):
                    rm = result.get("rm")
                    reported = rm.get("verdict") if isinstance(rm, dict) else None
            if reported is None:
                reported = "ERROR"
            text = review.get("summary", "review_completed")
            if not isinstance(reported, str) or not isinstance(text, str):
                raise ReviewJobError("invalid_review_result")
            if any(value.splitlines() != [value] for value in (author, family, call_id)):
                raise ReviewJobError("invalid_review_result")
            if result.get("ok") is False or review.get("ok") is False:
                reported, text = "ERROR", "review_failed"
            if review_fn is None:
                action = result.get("action")
                accepted = (
                    reported in {"APPROVE", "GO"}
                    and result.get("ok") is True
                    and (
                        action in {"dry_run", "merged"}
                        or (
                            action == "tier2_approved_manual_merge"
                            and result.get("tier") == "tier2_governance"
                        )
                    )
                )
            else:
                accepted = reported == "APPROVE"
            return author, family, call_id, reported, text, accepted

        step = "run_review"
        try:
            raw_review = request_review()
            if isinstance(raw_review, dict) and (
                raw_review.get("tier") == "tier2_governance"
                or raw_review.get("action") == "tier2_approved_manual_merge"
            ):
                two_family = True
            if isinstance(raw_review, dict) and raw_review.get("action") in ("escalate_to_mark", "governance_blocked"):
                reason = _text(raw_review.get("reason")) or raw_review["action"]
                action_code = reason if reason in ("diff_truncated", "diff_patch_missing", "evidence_truncated") else raw_review["action"]
                failure_code = action_code
                failure_step = "run_review"
                verdict = "ERROR"
                approved = False
                if raw_review.get("needs_mark") is True or action_code in ("diff_truncated", "diff_patch_missing", "evidence_truncated", "escalate_to_mark"):
                    needs_mark = True
                    summary = f"needs-mark ({action_code}): {reason}"
                    if not dry_run:
                        try:
                            effective_label_fn(owner, repo, pr, add_labels=("needs-mark",))
                        except Exception:
                            pass
                        else:
                            label_applied = True
                else:
                    summary = f"{action_code}: {reason}"
            elif (isinstance(raw_review, dict) and raw_review.get("action") == "blocked"
                    and raw_review.get("reason") == "ci_not_green"):
                ci = raw_review.get("ci")
                if not isinstance(ci, dict):
                    ci = {}
                is_failed = (
                    ci.get("failed") is True
                    or bool(ci.get("failing_checks"))
                    or ci.get("conclusion") not in (None, "", "success", "neutral", "skipped")
                    or ci.get("error") == "invalid_ci_evidence"
                )
                is_pending = not is_failed and (
                    ci.get("pending") is True or ci.get("error") == "ci_run_missing"
                )
                if is_pending:
                    pending_result = {
                        "ok": True,
                        "dry_run": dry_run,
                        "action": "wait",
                        "reason": "ci_pending",
                        "owner": owner,
                        "repo": repo,
                        "pr": pr,
                        "head_sha": head_sha,
                        "verdict": "PENDING",
                        "summary": "ci_pending: waiting for CI checks to complete",
                        "reviewer_family": "ci",
                        "reviewer_call_id": "ci_pending",
                        "tier": "two-family" if two_family else "one-review",
                        "check_runs": [],
                        "check_run": None,
                    }
                    if dry_run:
                        pending_result.update(would_post_check_run=None, would_post_check_runs=[])
                    return _scrub(pending_result, *secrets)

                reviewer_family = "ci"
                reviewer_call_id = "ci_not_green"
                approved = False
                failure_code = "ci_not_green"
                failure_step = "ci_check"
                if is_failed:
                    verdict = "REWORK"
                    summary = _build_ci_rework_summary(
                        owner, repo, ci, read_token=read_token, opener=opener,
                        api_base=api_base, allowed_hosts=allowed_hosts, timeout_s=timeout_s,
                        head_sha=head_sha,
                    )
                else:
                    verdict = "ERROR"
                    summary = "ci_not_green: " + str(ci.get("error") or "ci_evidence_unavailable")
            else:
                author_family, reviewer_family, reviewer_call_id, verdict, summary, approved = parse_review(raw_review)
        except Exception as exc:
            failure_code = _resolve_error_code(exc, _safe_step(exc, step))
            failure_step = _safe_step(exc, step)
            verdict, summary = "ERROR", "review_failed_or_identity_invalid"
            if isinstance(getattr(exc, "detail", None), str) and exc.detail.strip():
                failure_detail = _sanitize_failure_detail(exc.detail, *secrets)
                if failure_detail:
                    summary = f"{failure_code}: {failure_detail}"
            approved = False
    clean = _scrub({"verdict": verdict, "summary": summary,
                    "reviewer_family": reviewer_family, "reviewer_call_id": reviewer_call_id}, *secrets)
    check_runs = []
    would_post_check_runs = []

    def publish_review(family, call_id, reported, text, accepted):
        check_fields = dict(
            verdict="APPROVE" if accepted else "REWORK" if reported == "REWORK" else "ERROR",
            summary=f"reported_verdict: {reported}\n{text}", reviewer_family=family,
            reviewer_call_id=call_id, author_family=author_family or "unavailable", check_name=check_name)
        payload = build_review_check_payload(head_sha, **check_fields, secrets=secrets)
        if dry_run:
            would_post_check_runs.append(payload)
        else:
            check_runs.append(post_review_check_run(
                owner, repo, head_sha, **check_fields, review_app_token=review_app_token,
                opener=opener, api_base=api_base, allowed_hosts=allowed_hosts,
                timeout_s=timeout_s, payload=payload))

    if two_family and approved:
        approved = False
        published_second = False
        excluded = {author_family.casefold(), reviewer_family.casefold()}
        candidates = (None,) if review_fn is not None else (
            family for family in _second_review_families(resolved_agent_url, sov_agent_token, opener=agent_opener)
            if family.casefold() not in excluded)
        for candidate in candidates:
            try:
                _, family, call_id, reported, text, accepted = parse_review(
                    request_review(round_number=2, candidate=candidate), second=True)
            except Exception as exc:
                failure_code = _resolve_error_code(exc, "run_review")
                failure_step = "run_review"
                failure_detail = None
                if isinstance(getattr(exc, "detail", None), str) and exc.detail.strip():
                    failure_detail = _sanitize_failure_detail(exc.detail, *secrets)
                if failure_code in ("escalate_to_mark", "governance_blocked", "diff_truncated", "diff_patch_missing", "evidence_truncated"):
                    needs_mark = True
                    if not dry_run:
                        try:
                            effective_label_fn(owner, repo, pr, add_labels=("needs-mark",))
                        except Exception:
                            pass
                        else:
                            label_applied = True
                    break
                continue
            if accepted:
                publish_review(reviewer_family, reviewer_call_id, verdict, summary, True)
                try:
                    publish_review(family, call_id, reported, text, True)
                except Exception:
                    try:
                        publish_review("unavailable", "unavailable", "ERROR", "second_review_publish_failed", False)
                    except Exception:
                        pass
                    raise
                approved = True
                failure_code = failure_step = None
            else:
                publish_review(family, call_id, reported, text, False)
            published_second = True
            break
        if not published_second:
            second_summary = "second_review_failed"
            if failure_detail:
                second_summary = f"{failure_code or 'second_review_failed'}: {failure_detail}"
            publish_review("unavailable", "unavailable", "ERROR", second_summary, False)
        else:
            failure_detail = None
    else:
        publish_review(reviewer_family, reviewer_call_id, verdict, summary, approved)
    failure_info = {}
    if not approved:
        code = failure_code or "review_failed"
        failure_info = {"error": code, "error_code": code, "step": failure_step or "run_review"}
        if failure_detail:
            failure_info["error_detail"] = failure_detail
    result = {"ok": approved, "dry_run": dry_run, "owner": owner, "repo": repo, "pr": pr,
              "head_sha": head_sha, **clean, **failure_info,
              "tier": "two-family" if two_family else "one-review", "check_runs": check_runs,
              "check_run": check_runs[0] if check_runs else None}
    if needs_mark:
        result.update(needs_mark=True, recommended_label="needs-mark", label_applied=label_applied)
    if dry_run:
        result.update(
            would_post_check_run=would_post_check_runs[0] if would_post_check_runs else None,
            would_post_check_runs=would_post_check_runs,
        )
    return _scrub(result, *secrets)


def main(argv=None):
    parser = _Parser(description="Run a review-only PR job")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--read-token-cmd", default="review-token")
    parser.add_argument("--review-app-token-file", type=Path, default=None)
    parser.add_argument("--review-token-cmd", default="default")
    parser.add_argument("--sov-agent-token-file", required=True, type=Path)
    parser.add_argument("--api-base", default="https://api.github.com")
    parser.add_argument("--mirror-root", default=DEFAULT_MIRROR_ROOT)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--agent-url", default=None)
    parser.add_argument("--require-author-binding", action="store_true")
    parser.add_argument("--author-ledger-path", type=Path)
    parser.add_argument("--seen-calls-path", type=Path)
    args = parser.parse_args(argv)
    step = "validate_args"
    try:
        _target(args.owner, args.repo)
        _positive_id(args.pr)
        _base(args.api_base)

        review_cmd = None
        if args.review_token_cmd != "default":
            review_cmd = json.loads(args.review_token_cmd)
            if not isinstance(review_cmd, list):
                raise ValueError("invalid_arguments")
        if args.read_token_cmd == "review-token":
            read_cmd = None
            use_review_for_reads = True
        elif args.read_token_cmd == "default":
            read_cmd = None
            use_review_for_reads = False
        else:
            read_cmd = json.loads(args.read_token_cmd)
            use_review_for_reads = False
        step = "load_tokens"
        agent_token = _token(args.sov_agent_token_file.read_text(encoding="ascii").strip())
        seen_calls_path = args.seen_calls_path
        if seen_calls_path is None:
            configured_path = os.environ.get("SOVWORKS_SEEN_CALLS_PATH")
            if configured_path:
                seen_calls_path = Path(configured_path)
            elif Path("/var/lib/sovworks-review").is_dir():
                seen_calls_path = Path("/var/lib/sovworks-review/author-call-bindings.json")

        def _run(review_token):
            def _run_with_read_token(read_token):
                return run_review_job_for_pr(
                    args.owner,
                    args.repo,
                    args.pr,
                    read_token=read_token,
                    review_app_token=review_token,
                    sov_agent_token=agent_token,
                    api_base=args.api_base,
                    mirror_root=args.mirror_root,
                    dry_run=args.dry_run,
                    agent_url=args.agent_url,
                    require_author_binding=True,
                    author_ledger_path=args.author_ledger_path,
                    seen_calls_path=seen_calls_path,
                )

            if use_review_for_reads:
                return _run_with_read_token(review_token)
            with scoped_read_token(cmd=read_cmd, api_base=args.api_base) as token:
                return _run_with_read_token(token)

        if args.review_app_token_file is None:
            with scoped_review_token(cmd=review_cmd, api_base=args.api_base) as review_token:
                result = _run(review_token)
        else:
            try:
                review_token = _token(args.review_app_token_file.read_text(encoding="ascii").strip())
            except (OSError, ValueError):
                raise ReviewJobError("review_token_failed", step="load_tokens") from None
            result = _run(review_token)
        if isinstance(result, dict) and result.get("ok") is False:
            _main_code = result.get("error_code") or result.get("error") or "review_failed"
            _main_step = result.get("step") or "run_review"
            result = {**result, "error": _main_code, "error_code": _main_code, "step": _main_step}
        print(json.dumps(result, allow_nan=False))
        return 0 if result["ok"] else 1
    except Exception as exc:
        safe_code = _resolve_error_code(exc, step)
        safe_step = _safe_step(exc, step)
        print(json.dumps({"ok": False, "error": safe_code, "error_code": safe_code, "step": safe_step}))
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
