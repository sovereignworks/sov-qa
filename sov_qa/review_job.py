"""Review-only job; never invokes merge or deployment."""
from __future__ import annotations

import argparse
import copy
import json
import math
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

from .auto_merge_orchestrator import validate_sha40
from .pr_autopilot import fetch_pr_snapshot, run_pr_autopilot
from .pr_picker import REVIEW_CHECK_NAME, _positive_id, _target
from .read_token import DEFAULT_MIRROR_ROOT, _base, _request, _scrub, _token, pinned_pack_dirs, scoped_read_token, scoped_review_token
from .run_job import assert_allowed_files, assert_allowed_target

__all__ = ["ReviewJobError", "build_review_check_payload", "extract_author_call_id", "fetch_head_commit_message", "pinned_pack_dirs", "post_review_check_run", "resolve_author_family_from_broker", "run_review_job_for_pr", "main"]

_MAX_AGENT_JSON = 4 * 1024 * 1024
_AUTHOR_CALL_ID_RE = r"[A-Za-z0-9_.-]{4,128}"


_SAFE_ERROR_CODES = frozenset({"author_attestation_failed", "missing_author_call_id", "invalid_author_call_id", "ambiguous_author_call_id", "head_sha_mismatch", "review_head_drift", "opposite_family_required", "review_configuration_missing", "invalid_review_result", "forbidden_repo", "forbidden_protected_path", "review_check_post_failed", "read_token_failed", "review_token_failed", "invalid_arguments", "invalid_token", "invalid_target", "pr_fetch_failed", "review_failed", "review_job_failed"})
_SAFE_STEPS = frozenset({"validate_args", "load_tokens", "fetch_pr_snapshot", "check_allowed_files", "extract_author_call_id", "author_attestation", "run_review", "post_review_check", "unknown"})
_ERROR_CODE_ALIASES = {"author_call_id_missing": "missing_author_call_id", "review_snapshot_failed": "pr_fetch_failed", "review_head_drift": "review_head_drift", "author_attestation_missing": "author_attestation_failed", "protected_path_requires_human": "forbidden_protected_path", "review_failed_or_identity_invalid": "review_failed", "invalid_dry_run": "invalid_arguments"}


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
    return {"validate_args": "invalid_arguments", "load_tokens": "read_token_failed", "fetch_pr_snapshot": "pr_fetch_failed", "check_allowed_files": "forbidden_protected_path", "extract_author_call_id": "missing_author_call_id", "author_attestation": "author_attestation_failed", "run_review": "review_failed", "post_review_check": "review_check_post_failed"}.get(effective_step, "review_job_failed")


def _capture_call(fn):
    try:
        return fn(), None
    except Exception as exc:
        return None, exc


class ReviewJobError(RuntimeError):
    """A fixed, non-secret review failure."""

    def __init__(self, code, *, step=None):
        self.code = code
        self.step = step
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect_refused", headers, fp)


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


def resolve_author_family_from_broker(call_id: str, *, agent_url: str, sov_agent_token: str, opener=None, timeout_s: float = 30.0) -> str:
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
        raise ReviewJobError("author_attestation_failed")
    if data.get("state") != "done":
        raise ReviewJobError("author_attestation_failed")
    family = data.get("family")
    if not isinstance(family, str) or not family.strip():
        raise ReviewJobError("author_attestation_failed")
    return family.strip()


def build_review_check_payload(head_sha, *, verdict, summary, reviewer_family, reviewer_call_id, check_name=REVIEW_CHECK_NAME, secrets=()):
    validate_sha40(head_sha)
    if not _text(reviewer_family) or not _text(reviewer_call_id) or not _text(check_name):
        raise ValueError("invalid_check_payload")
    if not isinstance(verdict, str) or not isinstance(summary, str):
        raise ValueError("invalid_check_payload")
    secret_tuple = tuple(secrets) if isinstance(secrets, (list, tuple)) else (secrets,)
    conclusion = "success" if verdict == "APPROVE" else "failure"
    output = _scrub({
        "title": f"{check_name}: {verdict}",
        "summary": (f"head_sha: {head_sha}\nverdict: {verdict}\n"
                    f"reviewer_family: {reviewer_family}\nreviewer_call_id: {reviewer_call_id}\n\n{summary}")
    }, *secret_tuple)
    return {"name": check_name, "head_sha": head_sha, "status": "completed", "conclusion": conclusion, "output": output}


def post_review_check_run(owner: str, repo: str, head_sha: str, *, verdict: str, summary: str, reviewer_family: str, reviewer_call_id: str, review_app_token: str, check_name=REVIEW_CHECK_NAME, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0, payload=None) -> dict:
    try:
        _target(owner, repo)
        validate_sha40(head_sha)
        _token(review_app_token)
        base = _base(api_base, allowed_hosts)
        payload = payload if payload is not None else build_review_check_payload(head_sha, verdict=verdict, summary=summary, reviewer_family=reviewer_family, reviewer_call_id=reviewer_call_id, check_name=check_name, secrets=(review_app_token,))
        _, _, result = _request("POST", f"{base}/repos/{owner}/{repo}/check-runs",
                                review_app_token, opener=opener, timeout_s=timeout_s,
                                payload=payload, accepted=(201,))
        if not isinstance(result, dict):
            raise ValueError
        return _scrub(result, review_app_token)
    except Exception:
        raise ReviewJobError("review_check_post_failed", step="post_review_check") from None


def run_review_job_for_pr(owner: str, repo: str, pr: int, *, read_token: str, review_app_token: str, sov_agent_token: str, review_fn=None, expected_head_sha: str | None = None, check_name=REVIEW_CHECK_NAME, opener=None, api_base="https://api.github.com", allowed_hosts=None, mirror_root=DEFAULT_MIRROR_ROOT, timeout_s=600.0, dry_run: bool = False, agent_url: str | None = None, agent_opener=None, author_attestation_fn=None) -> dict:
    # Finding #16: broker call-to-PR binding is bounded by Gen 5 broker DB schema per Helm 2026-12-03T21:24Z decision; a present author_call_id is always validated via author_attestation_fn or broker, absence is only tolerated for legacy review_fn unit tests.
    step = "validate_args"
    try:
        assert_allowed_target(repo)
    except Exception as exc:
        raise ReviewJobError(_resolve_error_code(exc, step), step=_safe_step(exc, step)) from None
    if not isinstance(dry_run, bool):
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
    reviewer_family, reviewer_call_id = "unavailable", "unavailable"
    failure_code = None
    failure_step = None
    step = "check_allowed_files"
    try:
        assert_allowed_files(snapshot["files"])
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
                raise ReviewJobError(_safe_error_code(exc, default="missing_author_call_id"), step="extract_author_call_id") from None
            except Exception:
                raise ReviewJobError("missing_author_call_id", step="extract_author_call_id") from None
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
        author_family = ""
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
        if review_fn is None:
            if not author_call_id:
                raise ReviewJobError("missing_author_call_id", step="extract_author_call_id")
            elif author_attestation_fn is not None:
                author_family = _attest(lambda: author_attestation_fn(author_call_id))
            else:
                author_family = _attest(lambda: resolve_author_family_from_broker(author_call_id, agent_url=resolved_agent_url, sov_agent_token=sov_agent_token, opener=agent_opener))
        else:
            if author_call_id is not None:
                if author_attestation_fn is not None:
                    author_family = _attest(lambda: author_attestation_fn(author_call_id))
                elif resolved_agent_url:
                    author_family = _attest(lambda: resolve_author_family_from_broker(author_call_id, agent_url=resolved_agent_url, sov_agent_token=sov_agent_token, opener=agent_opener))
                else:
                    raise ReviewJobError("author_attestation_failed", step="author_attestation")
            else:
                author_family = _text(snapshot.get("author_family"))
        if author_call_id is not None and not author_family:
            raise ReviewJobError("author_attestation_failed", step="author_attestation")
        step = "run_review"
        try:
            if review_fn is not None:
                result = review_fn(copy.deepcopy(snapshot))
            else:
                if not resolved_agent_url:
                    raise ReviewJobError("review_configuration_missing", step="run_review")
                review_pack_dir, governance_pack_dir = pinned_pack_dirs()
                result = run_pr_autopilot(
                    owner=owner, repo=repo, pr=pr, github_token=read_token,
                    sov_agent_url=resolved_agent_url, sov_agent_token=sov_agent_token,
                    review_pack_dir=review_pack_dir,
                    governance_pack_dir=governance_pack_dir,
                    author_family=author_family, dry_run=True, post_comment=False,
                    github_opener=opener, api_base=api_base, allowed_hosts=allowed_hosts,
                    timeout_s=timeout_s, expected_head_sha=head_sha,
                    snapshot=copy.deepcopy(snapshot), reviewer_select={"review_tier": "top"})
            if not isinstance(result, dict):
                raise ReviewJobError("invalid_review_result")
            review = result.get("review", result)
            if not isinstance(review, dict):
                raise ReviewJobError("invalid_review_result")
            author_family = author_family or (_text(result.get("author_family")) if author_call_id is None else "")
            family = _text(review.get("reviewer_family"))
            call_id = _text(review.get("reviewer_call_id"))
            if not author_family or not family or not call_id or family.casefold() == author_family.casefold():
                raise ReviewJobError("opposite_family_required")
            reviewer_family, reviewer_call_id = family, call_id
            verdict = review.get("verdict")
            if verdict is None:
                rm_v = result.get("rm_verdict")
                if isinstance(rm_v, str):
                    verdict = rm_v
                elif isinstance(result.get("rm"), dict):
                    verdict = (result.get("rm") or {}).get("verdict")
            if verdict is None:
                verdict = "ERROR"
            summary = review.get("summary", "review_completed")
            if not isinstance(verdict, str) or not isinstance(summary, str):
                raise ReviewJobError("invalid_review_result")
            if result.get("ok") is False or review.get("ok") is False:
                verdict, summary = "ERROR", "review_failed"
            if review_fn is None:
                approved = verdict in ("APPROVE", "GO") and result.get("ok") is True and result.get("action") in ("dry_run", "merged")
            else:
                approved = verdict == "APPROVE" and result.get("ok") is not False and review.get("ok") is not False
        except Exception as exc:
            failure_code = _resolve_error_code(exc, _safe_step(exc, step))
            failure_step = _safe_step(exc, step)
            verdict, summary = "ERROR", "review_failed_or_identity_invalid"
            approved = False
    clean = _scrub({"verdict": verdict, "summary": summary,
                    "reviewer_family": reviewer_family, "reviewer_call_id": reviewer_call_id}, *secrets)
    failure_info = {"error": failure_code, "error_code": failure_code, "step": failure_step or "run_review"} if failure_code else ({"error": "review_failed", "error_code": "review_failed", "step": "run_review"} if not approved else {})
    payload = build_review_check_payload(head_sha, verdict="APPROVE" if approved else "ERROR", summary=f"reported_verdict: {clean['verdict']}\n{clean['summary']}", reviewer_family=clean["reviewer_family"], reviewer_call_id=clean["reviewer_call_id"], check_name=check_name, secrets=secrets)
    if dry_run:
        return _scrub({"ok": approved, "dry_run": True, "owner": owner, "repo": repo, "pr": pr, "head_sha": head_sha, **clean, **failure_info, "check_run": None, "would_post_check_run": payload}, *secrets)
    step = "post_review_check"
    check = post_review_check_run(
        owner, repo, head_sha, verdict="APPROVE" if approved else "ERROR",
        summary=f"reported_verdict: {clean['verdict']}\n{clean['summary']}",
        reviewer_family=clean["reviewer_family"], reviewer_call_id=clean["reviewer_call_id"],
        review_app_token=review_app_token, check_name=check_name, opener=opener,
        api_base=api_base, allowed_hosts=allowed_hosts, timeout_s=timeout_s, payload=payload)
    return _scrub({"ok": approved, "dry_run": False, "owner": owner, "repo": repo, "pr": pr,
                   "head_sha": head_sha, **clean, **failure_info, "check_run": check}, *secrets)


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
        def _run(review_token):
            if use_review_for_reads:
                return run_review_job_for_pr(args.owner, args.repo, args.pr, read_token=review_token, review_app_token=review_token, sov_agent_token=agent_token, api_base=args.api_base, mirror_root=args.mirror_root, dry_run=args.dry_run, agent_url=args.agent_url)
            with scoped_read_token(cmd=read_cmd, api_base=args.api_base) as token:
                return run_review_job_for_pr(args.owner, args.repo, args.pr, read_token=token, review_app_token=review_token, sov_agent_token=agent_token, api_base=args.api_base, mirror_root=args.mirror_root, dry_run=args.dry_run, agent_url=args.agent_url)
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
