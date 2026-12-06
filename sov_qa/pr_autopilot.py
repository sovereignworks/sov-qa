"""Zero-LLM deterministic PR autopilot driver.

Standard library only. Fail-closed everywhere. No token leakage.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    from .auto_merge_orchestrator import (
        OrchestratorError,
        build_github_opener,
        evaluate_and_merge_pr,
        fetch_ci_evidence,
        validate_sha40,
        verify_post_merge_smoke,
    )
    from .governance_runner import GovernanceError, evaluate_governance
    from .read_token import pinned_pack_dirs
    from .rm_skill_runner import ReviewSkillError, review_with_skill
except ImportError:  # pragma: no cover - direct module execution
    from sov_qa.auto_merge_orchestrator import (  # type: ignore
        OrchestratorError,
        build_github_opener,
        evaluate_and_merge_pr,
        fetch_ci_evidence,
        validate_sha40,
        verify_post_merge_smoke,
    )
    from sov_qa.governance_runner import GovernanceError, evaluate_governance  # type: ignore
    from sov_qa.read_token import pinned_pack_dirs  # type: ignore
    from sov_qa.rm_skill_runner import ReviewSkillError, review_with_skill  # type: ignore

__all__ = [
    "AutopilotError",
    "fetch_pr_snapshot",
    "post_pr_audit_comment",
    "run_pr_autopilot",
    "run_post_merge_smoke_check",
    "main",
]

_OWNER_RE = re.compile(r"\A[a-zA-Z0-9_.\-]+\Z")
_REPO_SLUG_RE = re.compile(r"\A[a-z0-9\-]+\Z")
_SHA40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_DEFAULT_ALLOWED_HOSTS = frozenset({"api.github.com"})
_MAX_DIFF_CHARS = 16000


class AutopilotError(Exception):
    """Fail-closed autopilot failure. Message never contains tokens."""


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _sanitize(text: Any, *secrets: str) -> str:
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(secret, "***")
    return out


def _validate_owner(owner: Any) -> str:
    if not isinstance(owner, str) or _OWNER_RE.match(owner) is None:
        raise AutopilotError("invalid_owner")
    if owner in (".", ".."):
        raise AutopilotError("invalid_owner")
    return owner


def _validate_repo(repo: Any) -> str:
    if not isinstance(repo, str) or _REPO_SLUG_RE.match(repo) is None:
        raise AutopilotError("invalid_repo")
    if repo in (".", ".."):
        raise AutopilotError("invalid_repo")
    return repo


def _validate_pr(pr: Any) -> int:
    if isinstance(pr, bool) or not isinstance(pr, int) or pr < 1:
        raise AutopilotError("invalid_pr")
    return pr


def _validate_token(token: Any, code: str = "invalid_token") -> str:
    if not isinstance(token, str) or not token or "\r" in token or "\n" in token:
        raise AutopilotError(code)
    return token


def _normalize_allowed_hosts(allowed_hosts: Any) -> set[str]:
    if allowed_hosts is None:
        return set(_DEFAULT_ALLOWED_HOSTS)
    if isinstance(allowed_hosts, str):
        host = allowed_hosts.strip().casefold()
        return {host} if host else set()
    try:
        hosts: set[str] = set()
        for item in allowed_hosts:  # type: ignore[union-attr]
            if isinstance(item, str) and item.strip():
                hosts.add(item.strip().casefold())
        return hosts
    except Exception:
        raise AutopilotError("invalid_api_base") from None


def _validate_api_base(api_base: Any, allowed_hosts: Any = None) -> str:
    if not isinstance(api_base, str) or not api_base:
        raise AutopilotError("invalid_api_base")
    if api_base.strip() != api_base or any(ch.isspace() for ch in api_base):
        raise AutopilotError("invalid_api_base")
    if "?" in api_base or "#" in api_base:
        raise AutopilotError("invalid_api_base")
    stripped = api_base.rstrip("/")
    if not stripped:
        raise AutopilotError("invalid_api_base")
    try:
        parsed = urllib.parse.urlparse(api_base)
    except Exception:
        raise AutopilotError("invalid_api_base") from None
    if parsed.scheme != "https":
        raise AutopilotError("invalid_api_base")
    if not parsed.netloc or not parsed.hostname:
        raise AutopilotError("invalid_api_base")
    if parsed.username is not None or parsed.password is not None:
        raise AutopilotError("invalid_api_base")
    if "@" in parsed.netloc:
        raise AutopilotError("invalid_api_base")
    if parsed.query or parsed.fragment:
        raise AutopilotError("invalid_api_base")
    try:
        _ = parsed.port
    except Exception:
        raise AutopilotError("invalid_api_base") from None
    allowed = _normalize_allowed_hosts(allowed_hosts)
    hostname = parsed.hostname.casefold()
    if hostname not in allowed:
        raise AutopilotError("invalid_api_base")
    return stripped


def _validate_owner_repo_pr(owner: Any, repo: Any, pr: Any) -> tuple[str, str, int]:
    return _validate_owner(owner), _validate_repo(repo), _validate_pr(pr)


def _validate_sha(value: Any) -> str:
    try:
        return validate_sha40(value)  # type: ignore[arg-type]
    except Exception:
        raise AutopilotError("invalid_sha") from None
    except BaseException:
        raise


def _auth_value(token: str) -> str:
    return "Bear" + "er " + token


# ---------------------------------------------------------------------------
# HTTP helpers (never global urlopen)
# ---------------------------------------------------------------------------

def _extract_status_body(raw: Any) -> tuple[int, Any]:
    # Injected opener may return (status, body) tuple.
    if isinstance(raw, tuple) and len(raw) == 2:
        status, body = raw
        try:
            return int(status), body
        except Exception:
            raise AutopilotError("invalid_github_response") from None
    # Response object.
    status = None
    for attr in ("status", "code"):
        val = getattr(raw, attr, None)
        if isinstance(val, int):
            status = val
            break
    if status is None:
        getcode = getattr(raw, "getcode", None)
        if callable(getcode):
            try:
                status = int(getcode())
            except Exception:
                status = None
    if status is None:
        raise AutopilotError("invalid_github_response")
    body: Any = b""
    read = getattr(raw, "read", None)
    if callable(read):
        try:
            body = read()
        except Exception:
            raise AutopilotError("invalid_github_response") from None
    else:
        body = getattr(raw, "body", b"") or b""
    return int(status), body


def _open_request(opener: Any, req: urllib.request.Request) -> tuple[int, Any]:
    try:
        if opener is None:
            raw = build_github_opener().open(req, timeout=30)
            return _extract_status_body(raw)
        if callable(opener):
            # Injected callable: opener(req) or opener(req, timeout=...)
            try:
                raw = opener(req)
            except TypeError:
                raw = opener(req, timeout=30)
            return _extract_status_body(raw)
        open_method = getattr(opener, "open", None)
        if callable(open_method):
            raw = open_method(req, timeout=30)
            return _extract_status_body(raw)
        raise AutopilotError("invalid_opener")
    except AutopilotError:
        raise
    except urllib.error.HTTPError as exc:
        body: Any = b""
        try:
            if exc.fp is not None:
                body = exc.read()
        except Exception:
            body = b""
        return int(exc.code), body
    except AutopilotError:
        raise
    except Exception:
        raise AutopilotError("github_request_failed") from None


def _parse_json_body(body: Any, token: str) -> Any:
    if isinstance(body, dict) or isinstance(body, list):
        return body
    if isinstance(body, (bytes, bytearray)):
        text = bytes(body).decode("utf-8", errors="strict") if body else ""
    elif isinstance(body, str):
        text = body
    else:
        raise AutopilotError("invalid_json")
    if not text.strip():
        raise AutopilotError("invalid_json")
    try:
        return json.loads(text)
    except Exception:
        raise AutopilotError("invalid_json") from None


def _github_request(
    *,
    method: str,
    url: str,
    token: str,
    opener: Any,
    payload: dict | None = None,
) -> tuple[int, Any]:
    headers = {
        "Authorization": _auth_value(token),
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "sov-pr-autopilot",
    }
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    status, body = _open_request(opener, req)
    if isinstance(body, (bytes, bytearray, str)) and token.encode() in (body if isinstance(body, (bytes, bytearray)) else body.encode()):
        # Never propagate a body echoing the token.
        body = b""
    return status, body


# ---------------------------------------------------------------------------
# 2. fetch_pr_snapshot
# ---------------------------------------------------------------------------

def fetch_pr_snapshot(
    owner: str,
    repo: str,
    pr: int,
    *,
    github_token: str,
    opener=None,
    api_base: str = "https://api.github.com",
    allowed_hosts=None,
    max_diff_chars: int = _MAX_DIFF_CHARS,
    max_pages: int = 10,
) -> dict:
    owner, repo, pr = _validate_owner_repo_pr(owner, repo, pr)
    token = _validate_token(github_token, "invalid_github_token")
    base = _validate_api_base(api_base, allowed_hosts)
    if isinstance(max_diff_chars, bool) or not isinstance(max_diff_chars, int) or max_diff_chars < 0:
        raise AutopilotError("invalid_max_diff_chars")
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1:
        raise AutopilotError("invalid_max_pages")

    pr_url = f"{base}/repos/{owner}/{repo}/pulls/{pr}"
    status, body = _github_request(method="GET", url=pr_url, token=token, opener=opener)
    if status != 200:
        raise AutopilotError(f"github_http_{status}")
    pr_data = _parse_json_body(body, token)
    if not isinstance(pr_data, dict):
        raise AutopilotError("invalid_pr_response")
    if pr_data.get("state") != "open":
        raise AutopilotError("pr_not_open")
    if pr_data.get("draft") is True:
        raise AutopilotError("pr_draft")

    head = pr_data.get("head") if isinstance(pr_data.get("head"), dict) else {}
    base_info = pr_data.get("base") if isinstance(pr_data.get("base"), dict) else {}
    head_sha = _validate_sha(head.get("sha"))
    base_sha = _validate_sha(base_info.get("sha"))

    title = pr_data.get("title") if isinstance(pr_data.get("title"), str) else ""
    body_text = pr_data.get("body") if isinstance(pr_data.get("body"), str) else ""
    user = pr_data.get("user") if isinstance(pr_data.get("user"), dict) else {}
    author_login = user.get("login") if isinstance(user.get("login"), str) else ""

    files: list[str] = []
    seen_files: set[str] = set()
    diff_parts: list[str] = []
    patchless_files: list[str] = []
    for page in range(1, max_pages + 1):
        files_url = f"{base}/repos/{owner}/{repo}/pulls/{pr}/files?per_page=100&page={page}"
        f_status, f_body = _github_request(method="GET", url=files_url, token=token, opener=opener)
        if f_status != 200:
            raise AutopilotError(f"github_http_{f_status}")
        page_data = _parse_json_body(f_body, token)
        if not isinstance(page_data, list):
            raise AutopilotError("invalid_files_response")
        for entry in page_data:
            if not isinstance(entry, dict):
                continue
            filename = entry.get("filename")
            if not isinstance(filename, str) or not filename:
                continue
            for _name in (filename, entry.get("previous_filename")):
                if isinstance(_name, str) and _name and _name not in seen_files:
                    seen_files.add(_name)
                    files.append(_name)
            status_str = entry.get("status") if isinstance(entry.get("status"), str) else ""
            patch = entry.get("patch") if isinstance(entry.get("patch"), str) else ""
            if patch:
                diff_parts.append(f"{filename} ({status_str})\n{patch}")
            else:
                patchless_files.append(filename)
                diff_parts.append(f"{filename} ({status_str})")
        if len(page_data) != 100:
            break
    else:
        raise AutopilotError("pr_files_truncated")

    diff_excerpt = "\n".join(diff_parts)
    diff_truncated = len(diff_excerpt) > max_diff_chars
    if diff_truncated:
        diff_excerpt = diff_excerpt[:max_diff_chars]

    if "labels" in pr_data:
        if not isinstance(pr_data["labels"], list) or any(not isinstance(lbl, dict) or not isinstance(lbl.get("name"), str) or not lbl["name"].strip() for lbl in pr_data["labels"]):
            raise AutopilotError("invalid_labels_response")
    raw_labels = pr_data.get("labels", [])
    return {
        "owner": owner,
        "repo": repo,
        "pr": pr,
        "head_sha": head_sha,
        "base_sha": base_sha,
        "title": title,
        "body": body_text,
        "author_login": author_login,
        "head_ref": head.get("ref") if isinstance(head.get("ref"), str) else "",
        "base_ref": base_info.get("ref") if isinstance(base_info.get("ref"), str) else "",
        "updated_at": pr_data.get("updated_at") if isinstance(pr_data.get("updated_at"), str) else "",
        "created_at": pr_data.get("created_at") if isinstance(pr_data.get("created_at"), str) else "",
        "labels": [lbl["name"] for lbl in raw_labels],
        "files": files,
        "diff_excerpt": diff_excerpt,
        "diff_truncated": diff_truncated,
        "patchless_files": patchless_files,
    }


# ---------------------------------------------------------------------------
# 3. post_pr_audit_comment
# ---------------------------------------------------------------------------

def post_pr_audit_comment(
    owner: str,
    repo: str,
    pr: int,
    body: str,
    *,
    github_token: str,
    opener=None,
    api_base: str = "https://api.github.com",
    allowed_hosts=None,
    forbidden_tokens=(),
) -> dict:
    owner, repo, pr = _validate_owner_repo_pr(owner, repo, pr)
    token = _validate_token(github_token, "invalid_github_token")
    base = _validate_api_base(api_base, allowed_hosts)
    if not isinstance(body, str) or not body.strip():
        raise AutopilotError("invalid_comment_body")
    if token in body:
        raise AutopilotError("token_in_comment")
    _forbidden = (forbidden_tokens,) if isinstance(forbidden_tokens, str) else (forbidden_tokens or ())
    for _secret in _forbidden:
        if isinstance(_secret, str) and _secret and _secret in body:
            raise AutopilotError("secret_in_comment")

    url = f"{base}/repos/{owner}/{repo}/issues/{pr}/comments"
    status, resp_body = _github_request(
        method="POST", url=url, token=token, opener=opener, payload={"body": body}
    )
    if status not in (200, 201):
        raise AutopilotError(f"github_http_{status}")
    data = _parse_json_body(resp_body, token)
    if not isinstance(data, dict):
        raise AutopilotError("invalid_comment_response")
    return {"ok": True, "id": data.get("id"), "html_url": data.get("html_url")}


# ---------------------------------------------------------------------------
# Governance / RM extraction helpers
# ---------------------------------------------------------------------------

def _gov_decision(gov_res: Any) -> tuple[Any, str | None, str | None]:
    """Return (raw_verdict, decision_upper, tier)."""
    if not isinstance(gov_res, dict):
        return None, None, None
    tier = gov_res.get("tier") if isinstance(gov_res.get("tier"), str) else None
    raw_verdict = gov_res.get("verdict")
    decision: str | None = None
    if isinstance(raw_verdict, dict):
        for key in ("decision", "verdict", "outcome", "result"):
            val = raw_verdict.get(key)
            if isinstance(val, str) and val.strip():
                decision = val.strip().upper()
                break
        if tier is None and isinstance(raw_verdict.get("tier"), str):
            tier = raw_verdict["tier"]
    elif isinstance(raw_verdict, str) and raw_verdict.strip():
        decision = raw_verdict.strip().upper()
    if decision is None:
        for key in ("decision", "outcome"):
            val = gov_res.get(key)
            if isinstance(val, str) and val.strip():
                decision = val.strip().upper()
                break
    return raw_verdict, decision, tier


def _rm_verdict_obj(rm_res: Any) -> tuple[dict | None, bool]:
    """Return (verdict_obj, ok_flag). Handles wrapped and direct shapes."""
    if not isinstance(rm_res, dict):
        return None, False
    ok_val = rm_res.get("ok")
    inner = rm_res.get("verdict")
    if isinstance(inner, dict):
        return inner, ok_val is not False
    if isinstance(inner, str):
        # Direct verdict shape returned by review_with_skill.
        return rm_res, ok_val is not False
    # Direct verdict without nested wrapper.
    if isinstance(rm_res.get("verdict"), str):
        return rm_res, ok_val is not False
    return None, False


def _reviewer_fields(verdict_obj: dict | None, rm_res: Any) -> tuple[str | None, str | None]:
    broker_keys = ("broker_call", "broker_attestation", "attestation")
    call_id_keys = ("call_id", "reviewer_call_id")
    family_keys = ("family", "reviewer_family")

    def read_pair(source: Any, id_keys: tuple[str, ...]) -> tuple[str | None, str | None]:
        if not isinstance(source, dict):
            return None, None

        def first_nonblank(keys: tuple[str, ...]) -> str | None:
            for key in keys:
                value = source.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
            return None

        call_id = first_nonblank(id_keys)
        family = first_nonblank(family_keys)
        if call_id is None or family is None:
            return None, None
        return call_id, family

    if isinstance(rm_res, dict):
        for key in broker_keys:
            if key in rm_res:
                return read_pair(rm_res[key], (*call_id_keys, "id"))
        if any(key in rm_res for key in (*call_id_keys, *family_keys)):
            return read_pair(rm_res, call_id_keys)
        if "reviewer" in rm_res:
            return read_pair(rm_res["reviewer"], call_id_keys)

    if isinstance(verdict_obj, dict):
        return read_pair(verdict_obj.get("reviewer"), call_id_keys)
    return None, None


def _audit_comment_body(
    *,
    tier: str | None,
    action: str,
    head_sha: str,
    ci_run_url: str,
    reviewer_call_id: str | None,
    reviewer_family: str | None,
) -> str:
    lines = [
        "## PR Autopilot Audit",
        "",
        f"- action: `{action}`",
        f"- tier: `{tier or 'unknown'}`",
        f"- head_sha: `{head_sha}`",
        f"- ci_run_url: {ci_run_url or 'n/a'}",
        f"- reviewer_call_id: `{reviewer_call_id or 'n/a'}`",
        f"- reviewer_family: `{reviewer_family or 'n/a'}`",
    ]
    return "\n".join(lines)


def _maybe_post_comment(
    *,
    post_comment: bool,
    owner: str,
    repo: str,
    pr: int,
    token: str,
    opener: Any,
    api_base: str,
    allowed_hosts: Any,
    tier: str | None,
    action: str,
    head_sha: str,
    ci_run_url: str,
    reviewer_call_id: str | None,
    reviewer_family: str | None,
    sov_agent_token: str,
    forbidden_tokens=(),
) -> dict | None:
    if not post_comment:
        return None
    _secrets: list[str] = []
    for _s in (token, sov_agent_token):
        if isinstance(_s, str) and _s and _s not in _secrets:
            _secrets.append(_s)
    _extra = (forbidden_tokens,) if isinstance(forbidden_tokens, str) else (forbidden_tokens or ())
    for _s in _extra:
        if isinstance(_s, str) and _s and _s not in _secrets:
            _secrets.append(_s)
    for _field in (reviewer_call_id, reviewer_family):
        if isinstance(_field, str) and any(_sec in _field for _sec in _secrets):
            raise AutopilotError("secret_in_comment")
    body = _audit_comment_body(
        tier=tier,
        action=action,
        head_sha=head_sha,
        ci_run_url=ci_run_url,
        reviewer_call_id=reviewer_call_id,
        reviewer_family=reviewer_family,
    )
    if any(_sec in body for _sec in _secrets):
        raise AutopilotError("secret_in_comment")
    try:
        return post_pr_audit_comment(
            owner, repo, pr, body,
            github_token=token, opener=opener, api_base=api_base, allowed_hosts=allowed_hosts,
            forbidden_tokens=tuple(_secrets),
        )
    except AutopilotError as exc:
        if str(exc) in ("secret_in_comment", "token_in_comment"):
            raise AutopilotError("secret_in_comment") from None
        return {"ok": False, "error": _sanitize(str(exc), *_secrets)}
    except Exception as exc:
        return {"ok": False, "error": _sanitize(str(exc), *_secrets)}


# ---------------------------------------------------------------------------
# 4. run_pr_autopilot
# ---------------------------------------------------------------------------

def run_pr_autopilot(
    *,
    owner: str,
    repo: str,
    pr: int,
    github_token: str,
    sov_agent_url: str,
    sov_agent_token: str,
    review_pack_dir: Path | str | None = None,
    governance_pack_dir: Path | str | None = None,
    author_family: str,
    test_family: str = "",
    api_mode: str = "v1",
    reviewer_select: dict | None = None,
    governance_reviewers: tuple = (),
    fallback_family: str | None = None,
    dry_run: bool = True,
    post_comment: bool = False,
    github_opener=None,
    agent_opener=None,
    api_base: str = "https://api.github.com",
    allowed_hosts=None,
    timeout_s: float = 180.0,
    expected_head_sha: str | None = None,
    snapshot: dict | None = None,
    attempt_log_path: Path | str | None = None,
    merge_fn=None,
) -> dict:
    owner, repo, pr = _validate_owner_repo_pr(owner, repo, pr)
    token = _validate_token(github_token, "invalid_github_token")
    if fallback_family is not None:
        raise AutopilotError("fallback_family_forbidden")
    _validate_token(sov_agent_token, "invalid_sov_agent_token")
    if not isinstance(sov_agent_url, str) or not sov_agent_url.strip():
        raise AutopilotError("invalid_sov_agent_url")
    if not isinstance(author_family, str):
        raise AutopilotError("invalid_author_family")
    base = _validate_api_base(api_base, allowed_hosts)
    if review_pack_dir is None or governance_pack_dir is None:
        _pinned = pinned_pack_dirs()
        if isinstance(_pinned, dict):
            _pinned_review = _pinned.get("review_pack_dir") or _pinned.get("review") or _pinned.get("review_pack")
            _pinned_governance = _pinned.get("governance_pack_dir") or _pinned.get("governance") or _pinned.get("governance_pack")
        elif isinstance(_pinned, (tuple, list)) and len(_pinned) >= 2:
            _pinned_review, _pinned_governance = _pinned[0], _pinned[1]
        else:
            _pinned_review = getattr(_pinned, "review_pack_dir", None)
            _pinned_governance = getattr(_pinned, "governance_pack_dir", None)
        if review_pack_dir is None:
            review_pack_dir = _pinned_review
        if governance_pack_dir is None:
            governance_pack_dir = _pinned_governance

    # Step 1: snapshot
    try:
        snap = snapshot if snapshot is not None else fetch_pr_snapshot(
            owner, repo, pr,
            github_token=token, opener=github_opener, api_base=base, allowed_hosts=allowed_hosts,
        )
        if not isinstance(snap, dict):
            raise AutopilotError("invalid_pr_snapshot")
        if any(
            not isinstance(snap.get(key), str)
            or re.fullmatch(r"[0-9a-fA-F]{40}", snap[key]) is None
            for key in ("head_sha", "base_sha")
        ):
            raise AutopilotError("invalid_pr_snapshot")
        if (
            not isinstance(snap.get("files"), list)
            or not snap["files"]
            or any(not isinstance(snap.get(key), str) for key in ("title", "body"))
        ):
            raise AutopilotError("invalid_pr_snapshot")
        for entry in snap["files"]:
            if isinstance(entry, str) and entry.strip():
                continue
            if isinstance(entry, dict) and any(
                isinstance(entry.get(key), str) and entry[key].strip()
                for key in ("path", "new_path", "filename", "name", "file")
            ):
                continue
            raise AutopilotError("invalid_pr_snapshot")
        snap = dict(snap)
        snap.setdefault("diff_excerpt", "")
        if not isinstance(snap["diff_excerpt"], str):
            raise AutopilotError("invalid_pr_snapshot")
        if expected_head_sha is not None and snap["head_sha"] != expected_head_sha:
            raise AutopilotError("head_sha_changed")
    except AutopilotError:
        raise
    except Exception as exc:
        raise AutopilotError(_sanitize(str(exc), token, sov_agent_token)) from None
    head_sha = snap["head_sha"]
    base_sha = snap["base_sha"]

    # Step 2: CI evidence (no LLM on failure)
    try:
        ci = fetch_ci_evidence(
            owner, repo, head_sha,
            github_token=token, opener=github_opener, api_base=base, allowed_hosts=allowed_hosts,
        )
    except Exception as exc:
        error = _sanitize(str(exc), token, sov_agent_token)
        ci = {"ok": False, "error": error}
        if error == "ci_run_missing":
            ci["pending"] = True
    if not isinstance(ci, dict):
        ci = {"ok": False}
    ci_run_url = ""
    for key in ("run_url", "html_url", "url"):
        if isinstance(ci.get(key), str) and ci[key]:
            ci_run_url = ci[key]
            break
    ci_green = ci.get("ok") is True or (
        ci.get("ok") is not False
        and ci.get("conclusion") == "success"
        and ci.get("run_head_sha") == head_sha
    )
    if ci_green:
        ci = dict(ci, ok=True)
    elif ci.get("pending") is not True:
        failed_conclusion = ci.get("conclusion") not in (None, "", "success", "neutral", "skipped")
        if ci.get("failing_checks") or (
            failed_conclusion
            and (ci.get("status") == "completed" or ci.get("run_head_sha") == head_sha)
        ):
            ci = dict(ci, ok=False, pending=False, failed=True)
    if not ci_green or not ci_run_url:
        return {
            "done": False,
            "action": "blocked",
            "reason": "ci_not_green",
            "owner": owner,
            "repo": repo,
            "pr": pr,
            "head_sha": head_sha,
            "base_sha": base_sha,
            "ci": ci,
        }

    if not ci_run_url and isinstance(ci.get("run_url"), str):
        ci_run_url = ci["run_url"]

    # Step 3: governance
    gov_ctx = {
        "repo": repo,
        "pr": pr,
        "head_sha": head_sha,
        "base_sha": base_sha,
        "files": snap["files"],
        "author_family": author_family,
        "diff_summary": snap["title"],
        "diff_excerpt": snap["diff_excerpt"],
    }
    try:
        gov_res = evaluate_governance(
            gov_ctx,
            pack_dir=governance_pack_dir,
            base_url=sov_agent_url,
            token=sov_agent_token,
            reviewers=governance_reviewers,
            timeout_s=timeout_s,
            opener=agent_opener,
            api_mode=api_mode,
            classify_only=True,
        )
    except (GovernanceError, OrchestratorError, ReviewSkillError) as exc:
        return {
            "done": False,
            "action": "governance_blocked",
            "reason": _sanitize(str(exc), token, sov_agent_token),
            "owner": owner, "repo": repo, "pr": pr,
            "head_sha": head_sha, "base_sha": base_sha, "ci": ci,
        }
    except Exception as exc:
        return {
            "done": False,
            "action": "governance_blocked",
            "reason": _sanitize(str(exc), token, sov_agent_token),
            "owner": owner, "repo": repo, "pr": pr,
            "head_sha": head_sha, "base_sha": base_sha, "ci": ci,
        }

    gov_verdict, gov_decision, tier = _gov_decision(gov_res)
    gov_ok_false = isinstance(gov_res, dict) and gov_res.get("ok") is False
    if not isinstance(gov_res, dict):
        return {
            "done": False, "action": "governance_blocked", "reason": "invalid_governance_response",
            "owner": owner, "repo": repo, "pr": pr,
            "head_sha": head_sha, "base_sha": base_sha, "ci": ci, "governance": gov_res,
        }
    if tier == "tier3_mark" or gov_decision == "ESCALATE_TO_MARK":
        esc_reason = "tier3_mark"
        if tier != "tier3_mark":
            verdict = gov_verdict if isinstance(gov_verdict, dict) else gov_res
            esc_reason = verdict.get("escalate_reason") or (
                "evidence_truncated" if "evidence_truncated" in (verdict.get("reasons") or ())
                else "escalate_to_mark"
            )
        result: dict[str, Any] = {
            "done": False, "ok": False, "action": "escalate_to_mark", "reason": esc_reason,
            "needs_mark": True, "recommended_label": "needs-mark",
            "owner": owner, "repo": repo, "pr": pr,
            "head_sha": head_sha, "base_sha": base_sha,
            "tier": tier, "ci": ci, "governance": gov_res,
            "governance_verdict": gov_verdict,
        }
        comment = _maybe_post_comment(
            post_comment=post_comment, owner=owner, repo=repo, pr=pr, token=token, sov_agent_token=sov_agent_token,
            opener=github_opener, api_base=base, allowed_hosts=allowed_hosts,
            tier=tier, action=result["action"], head_sha=head_sha,
            ci_run_url=ci_run_url, reviewer_call_id=None, reviewer_family=None,
        )
        if comment is not None:
            result["comment"] = comment
        return result
    if gov_ok_false or gov_decision != "APPROVE":
        result = {
            "done": False, "action": "governance_blocked",
            "reason": "governance_not_approved",
            "owner": owner, "repo": repo, "pr": pr,
            "head_sha": head_sha, "base_sha": base_sha,
            "tier": tier, "ci": ci, "governance": gov_res,
            "governance_verdict": gov_verdict,
        }
        comment = _maybe_post_comment(
            post_comment=post_comment, owner=owner, repo=repo, pr=pr, token=token, sov_agent_token=sov_agent_token,
            opener=github_opener, api_base=base, allowed_hosts=allowed_hosts,
            tier=tier, action=result["action"], head_sha=head_sha,
            ci_run_url=ci_run_url, reviewer_call_id=None, reviewer_family=None,
        )
        if comment is not None:
            result["comment"] = comment
        return result

    diff_excerpt = snap["diff_excerpt"]
    raw_patchless = snap.get("patchless_files")
    diff_truncated = snap.get("diff_truncated") is True or (
        snap.get("diff_truncated") is not False and len(diff_excerpt) >= _MAX_DIFF_CHARS
    )
    diff_patch_missing = (
        ("patchless_files" in snap and not isinstance(raw_patchless, list))
        or (isinstance(raw_patchless, list) and len(raw_patchless) > 0)
        or (tier == "tier2_governance" and not diff_excerpt.strip())
    )
    if diff_truncated or diff_patch_missing:
        reason = "diff_truncated" if diff_truncated else "diff_patch_missing"
        result = {
            "done": False, "ok": False, "action": "escalate_to_mark",
            "reason": reason, "needs_mark": True, "recommended_label": "needs-mark",
            "owner": owner, "repo": repo, "pr": pr,
            "head_sha": head_sha, "base_sha": base_sha,
            "tier": tier, "ci": ci, "governance": gov_res,
            "governance_verdict": gov_verdict,
        }
        comment = _maybe_post_comment(
            post_comment=post_comment, owner=owner, repo=repo, pr=pr, token=token, sov_agent_token=sov_agent_token,
            opener=github_opener, api_base=base, allowed_hosts=allowed_hosts,
            tier=tier, action=result["action"], head_sha=head_sha,
            ci_run_url=ci_run_url, reviewer_call_id=None, reviewer_family=None,
        )
        if comment is not None:
            result["comment"] = comment
        return result

    # Step 4: RM skill review
    rm_input = "\n".join(
        part for part in (snap["title"], snap["body"], diff_excerpt) if part
    ) or snap["title"] or head_sha
    rm_ctx: dict[str, Any] = {
        "repo": repo,
        "pr": pr,
        "head_sha": head_sha,
        "base_sha": base_sha,
        "files": snap["files"],
        "author_family": author_family,
        "test_family": test_family,
        "ci_run_url": ci_run_url,
        "ci_conclusion": "success",
        "ci": {
            "run_url": ci_run_url,
            "run_head_sha": head_sha,
            "conclusion": "success",
            "gate_stage": str(ci.get("gate_stage") or "ci"),
            "tested_main_sha": ci.get("tested_main_sha") or base_sha,
            "integration_result_ref": ci.get("integration_result_ref") or ci_run_url,
        },
        "diff_excerpt": diff_excerpt,
        "title": snap["title"],
        "body": snap["body"],
        "input": rm_input,
    }
    for _evidence_key in ("red_on_base", "full_suite", "mutation"):
        if _evidence_key in ci:
            rm_ctx[_evidence_key] = ci[_evidence_key]
    try:
        rm_res = review_with_skill(
            rm_ctx,
            attempt_log_path=attempt_log_path,
            pack_dir=review_pack_dir,
            base_url=sov_agent_url,
            token=sov_agent_token,
            select=reviewer_select,
            timeout_s=timeout_s,
            opener=agent_opener,
            api_mode=api_mode,
        )
    except (ReviewSkillError, GovernanceError, OrchestratorError) as exc:
        rm_res = {"ok": False, "error": _sanitize(str(exc), token, sov_agent_token)}
    except Exception as exc:
        rm_res = {"ok": False, "error": _sanitize(str(exc), token, sov_agent_token)}

    rm_verdict_obj, rm_ok = _rm_verdict_obj(rm_res)
    reviewer_call_id, reviewer_family = _reviewer_fields(rm_verdict_obj, rm_res)
    rm_go = (
        rm_ok
        and isinstance(rm_verdict_obj, dict)
        and rm_verdict_obj.get("verdict") == "GO"
        and not (isinstance(rm_res, dict) and rm_res.get("ok") is False)
    )
    if not rm_go:
        result = {
            "done": False, "action": "rework", "reason": "rm_not_go",
            "owner": owner, "repo": repo, "pr": pr,
            "head_sha": head_sha, "base_sha": base_sha,
            "tier": tier, "ci": ci, "governance": gov_res,
            "governance_verdict": gov_verdict, "rm": rm_res,
            "rm_verdict": rm_verdict_obj,
            "reviewer_call_id": reviewer_call_id,
            "reviewer_family": reviewer_family,
            "ci_run_url": ci_run_url,
        }
        comment = _maybe_post_comment(
            post_comment=post_comment, owner=owner, repo=repo, pr=pr, token=token, sov_agent_token=sov_agent_token,
            opener=github_opener, api_base=base, allowed_hosts=allowed_hosts,
            tier=tier, action="rework", head_sha=head_sha,
            ci_run_url=ci_run_url, reviewer_call_id=reviewer_call_id,
            reviewer_family=reviewer_family,
        )
        if comment is not None:
            result["comment"] = comment
        return result

    # Step 5: tier gate before merge
    if tier != "tier1_auto":
        result = {
            "done": False, "ok": True, "action": "tier2_approved_manual_merge",
            "reason": "tier2_requires_manual_merge",
            "owner": owner, "repo": repo, "pr": pr,
            "head_sha": head_sha, "base_sha": base_sha,
            "tier": tier, "ci": ci, "governance": gov_res,
            "governance_verdict": gov_verdict, "rm": rm_res,
            "rm_verdict": rm_verdict_obj,
            "reviewer_call_id": reviewer_call_id,
            "reviewer_family": reviewer_family,
            "ci_run_url": ci_run_url,
        }
        comment = _maybe_post_comment(
            post_comment=post_comment, owner=owner, repo=repo, pr=pr, token=token, sov_agent_token=sov_agent_token,
            opener=github_opener, api_base=base, allowed_hosts=allowed_hosts,
            tier=tier, action=result["action"], head_sha=head_sha,
            ci_run_url=ci_run_url, reviewer_call_id=reviewer_call_id,
            reviewer_family=reviewer_family,
        )
        if comment is not None:
            result["comment"] = comment
        return result

    # Governance verdict passed to orchestrator: exact extracted shape,
    # falling back to a synthesized dict when extraction was scalar/None.
    gov_for_merge: Any = gov_verdict
    if gov_for_merge is None:
        gov_for_merge = {"decision": gov_decision, "tier": tier}
    elif isinstance(gov_for_merge, str):
        gov_for_merge = {"decision": gov_for_merge, "tier": tier, "verdict": gov_for_merge}

    try:
        merge_res = evaluate_and_merge_pr(
            owner=owner, repo=repo, pr=pr,
            head_sha=head_sha, base_sha=base_sha,
            files=snap["files"], author_family=author_family,
            governance_verdict=gov_for_merge, rm_verdict=rm_verdict_obj,
            github_token=token, dry_run=True if merge_fn is not None else dry_run,
            opener=github_opener, api_base=base, allowed_hosts=allowed_hosts,
        )
        if merge_fn is not None and not dry_run:
            # The orchestrator must finish every invariant check before the
            # sole write authority is invoked.
            if not isinstance(merge_res, dict) or merge_res.get("action") != "dry_run":
                raise AutopilotError("invalid_merge_result")
            executed = merge_fn(
                owner=owner, repo=repo, pr=pr, head_sha=head_sha, dry_run=False,
            )
            if not isinstance(executed, dict) or executed.get("action") != "merged":
                raise AutopilotError("invalid_merge_result")
            executed_sha = executed.get("merged_sha") or executed.get("sha")
            if (
                not isinstance(executed_sha, str)
                or re.fullmatch(r"[0-9a-fA-F]{40}", executed_sha) is None
                or any(
                    executed.get(key) is not None and executed[key] != executed_sha
                    for key in ("sha", "merged_sha")
                )
            ):
                raise AutopilotError("invalid_merge_result")
            merge_res = dict(merge_res)
            merge_res.update(action="merged", sha=executed_sha, merged_sha=executed_sha)
    except (OrchestratorError, GovernanceError, ReviewSkillError) as exc:
        raise AutopilotError(_sanitize(str(exc), token, sov_agent_token)) from None
    except AutopilotError:
        raise
    except Exception as exc:
        raise AutopilotError(_sanitize(str(exc), token, sov_agent_token)) from None
    if not isinstance(merge_res, dict):
        raise AutopilotError("invalid_merge_result")

    _expected_action = "dry_run" if dry_run else "merged"
    if merge_res.get("action") not in ("merged", "dry_run") or merge_res.get("action") != _expected_action:
        raise AutopilotError("invalid_merge_result")
    action = merge_res["action"]
    merged_sha = merge_res.get("merged_sha")
    if merged_sha is None:
        merged_sha = merge_res.get("sha")
    for key in ("merged_sha", "sha"):
        value = merge_res.get(key)
        if value is not None and (
            not isinstance(value, str)
            or re.fullmatch(r"[0-9a-fA-F]{40}", value) is None
            or value != merged_sha
        ):
            raise AutopilotError("invalid_merge_result")
    if merge_fn is not None and not dry_run and merged_sha is None:
        raise AutopilotError("invalid_merge_result")
    if merged_sha is None and action == "dry_run":
        merged_sha = head_sha
    result = dict(merge_res)
    result.update({
        "done": True,
        "ok": True,
        "sha": merged_sha,
        "merged_sha": merged_sha,
        "merge_result": {
            "ok": True,
            "action": action,
            "sha": merged_sha,
            "merged_sha": merged_sha,
        },
        "action": action,
        "owner": owner, "repo": repo, "pr": pr,
        "head_sha": head_sha, "base_sha": base_sha,
        "tier": merge_res.get("tier", tier),
        "ci": ci,
        "governance": gov_res,
        "governance_verdict": gov_verdict,
        "rm": rm_res,
        "rm_verdict": rm_verdict_obj,
        "reviewer_call_id": merge_res.get("reviewer_call_id", reviewer_call_id),
        "reviewer_family": merge_res.get("reviewer_family", reviewer_family),
        "ci_run_url": merge_res.get("ci_run_url", ci_run_url),
    })
    # Step 6: audit comment
    comment = _maybe_post_comment(
        post_comment=post_comment, owner=owner, repo=repo, pr=pr, token=token, sov_agent_token=sov_agent_token,
        opener=github_opener, api_base=base, allowed_hosts=allowed_hosts,
        tier=result["tier"], action=action, head_sha=head_sha,
        ci_run_url=result["ci_run_url"],
        reviewer_call_id=result["reviewer_call_id"],
        reviewer_family=result["reviewer_family"],
    )
    if comment is not None:
        result["comment"] = comment
    return result


# ---------------------------------------------------------------------------
# 5. run_post_merge_smoke_check
# ---------------------------------------------------------------------------

def run_post_merge_smoke_check(
    *,
    repo: str,
    source_sha: str,
    instance: str,
    smoke_cmd: list[str] | tuple[str, ...] | None = None,
    smoke_report: dict | None = None,
    reviewer_family: str = "script",
    reviewer_call_id: str | None = None,
    timeout_s: float = 180.0,
    runner=None,
) -> dict:
    _validate_repo(repo)
    sha = _validate_sha(source_sha)
    if not isinstance(instance, str) or not instance.strip():
        raise AutopilotError("invalid_instance")

    report: dict
    if smoke_report is not None:
        if not isinstance(smoke_report, dict):
            raise AutopilotError("invalid_smoke_report")
        report = smoke_report
    else:
        if not isinstance(smoke_cmd, (list, tuple)) or not smoke_cmd:
            raise AutopilotError("invalid_smoke_cmd")
        cmd: list[str] = []
        for part in smoke_cmd:
            if not isinstance(part, str) or not part:
                raise AutopilotError("invalid_smoke_cmd")
            cmd.append(part)
        stdout: str = ""
        returncode = 0
        try:
            if runner is not None:
                raw = runner(cmd, timeout=timeout_s) if _runner_accepts_timeout(runner) else runner(cmd)
                stdout, returncode = _coerce_runner_result(raw)
            else:
                proc = subprocess.run(
                    list(cmd), capture_output=True, text=True, timeout=timeout_s, check=False
                )
                stdout = proc.stdout or ""
                returncode = proc.returncode
        except AutopilotError:
            raise
        except Exception:
            report = {"ok": False, "lanes": {}}
            return _call_verify(report, repo, sha, instance, reviewer_family, reviewer_call_id)
        if returncode != 0:
            report = {"ok": False, "lanes": {}}
        else:
            try:
                parsed = json.loads(stdout)
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                report = parsed
            else:
                report = {"ok": False, "lanes": {}}
    return _call_verify(report, repo, sha, instance, reviewer_family, reviewer_call_id)


def _runner_accepts_timeout(runner: Any) -> bool:
    # Be tolerant: try timeout kwarg first at call site via inspection fallback.
    # Simpler heuristic: most test runners accept (cmd, timeout=...).
    return True


def _coerce_runner_result(raw: Any) -> tuple[str, int]:
    if hasattr(raw, "stdout") or hasattr(raw, "returncode"):
        out = getattr(raw, "stdout", "") or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        return str(out), int(getattr(raw, "returncode", 0) or 0)
    if isinstance(raw, tuple) and len(raw) == 2:
        first, second = raw
        # (returncode, stdout) or (stdout, returncode)
        if isinstance(first, int) and isinstance(second, str):
            return second, first
        if isinstance(first, str) and isinstance(second, int):
            return first, second
    if isinstance(raw, str):
        return raw, 0
    if isinstance(raw, dict) and "stdout" in raw:
        return str(raw.get("stdout") or ""), int(raw.get("returncode", 0) or 0)
    raise AutopilotError("invalid_smoke_runner_result")


def _call_verify(report, repo, sha, instance, reviewer_family, reviewer_call_id):
    try:
        return verify_post_merge_smoke(
            report, repo=repo, source_sha=sha, instance=instance,
            reviewer_family=reviewer_family, reviewer_call_id=reviewer_call_id,
        )
    except OrchestratorError as exc:
        raise AutopilotError(str(exc)) from None


# ---------------------------------------------------------------------------
# 6. CLI
# ---------------------------------------------------------------------------

def _parse_governance_reviewers(raw: str | None) -> tuple:
    if not raw:
        return ()
    return tuple(part.strip() for part in raw.split(",") if part.strip())


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):  # type: ignore[override]
        sys.stderr.write("pr_autopilot: error: invalid arguments\n")
        raise SystemExit(2)


def main(argv: list[str] | None = None) -> int:
    parser = _SafeArgumentParser(prog="pr_autopilot")
    parser.add_argument("--owner", default="")
    parser.add_argument("--repo", default="")
    parser.add_argument("--pr", type=int, default=0)
    parser.add_argument("--author-family", default="")
    parser.add_argument("--test-family", default="")
    parser.add_argument("--sov-agent-url", default="")
    parser.add_argument("--review-pack-dir", default=None)
    parser.add_argument("--governance-pack-dir", default=None)
    parser.add_argument("--api-mode", choices=("v1", "gen4"), default="v1")
    parser.add_argument("--reviewer-select-json", default=None)
    parser.add_argument("--governance-reviewers", default=None)
    parser.add_argument("--fallback-family", default=None)
    parser.add_argument("--merge", action="store_true")
    parser.add_argument("--post-comment", action="store_true")
    parser.add_argument("--api-base", default="https://api.github.com")
    parser.add_argument("--timeout-s", type=float, default=180.0)
    parser.add_argument("--post-merge-only", action="store_true")
    parser.add_argument("--source-sha", default="")
    parser.add_argument("--instance", default="")
    parser.add_argument("--smoke-cmd", nargs="*", default=None)
    parser.add_argument("--smoke-report-json", default=None)
    parser.add_argument("--reviewer-family", default="script")
    parser.add_argument("--reviewer-call-id", default=None)

    args = parser.parse_args(argv)
    github_token = os.environ.get("GITHUB_TOKEN", "")
    sov_token = os.environ.get("SOV_AGENT_CALLER_TOKEN", "")

    try:
        if args.post_merge_only:
            smoke_cmd: list[str] | None = None
            if args.smoke_cmd:
                if len(args.smoke_cmd) == 1 and " " in args.smoke_cmd[0]:
                    smoke_cmd = shlex.split(args.smoke_cmd[0])
                else:
                    smoke_cmd = list(args.smoke_cmd)
            smoke_report: dict | None = None
            if args.smoke_report_json:
                parsed_report = json.loads(args.smoke_report_json)
                if not isinstance(parsed_report, dict):
                    raise AutopilotError("invalid_smoke_report")
                smoke_report = parsed_report
            result = run_post_merge_smoke_check(
                repo=args.repo,
                source_sha=args.source_sha,
                instance=args.instance,
                smoke_cmd=smoke_cmd,
                smoke_report=smoke_report,
                reviewer_family=args.reviewer_family,
                reviewer_call_id=args.reviewer_call_id,
                timeout_s=args.timeout_s,
            )
            print(json.dumps(result, sort_keys=True))
            return 0 if result.get("done") is True else 2

        if not github_token:
            raise AutopilotError("missing_github_token")
        if not sov_token:
            raise AutopilotError("missing_sov_agent_token")

        reviewer_select: dict | None = None
        if args.reviewer_select_json:
            reviewer_select = json.loads(args.reviewer_select_json)
            if not isinstance(reviewer_select, dict):
                raise AutopilotError("invalid_reviewer_select")

        result = run_pr_autopilot(
            owner=args.owner,
            repo=args.repo,
            pr=args.pr,
            github_token=github_token,
            sov_agent_url=args.sov_agent_url,
            sov_agent_token=sov_token,
            review_pack_dir=args.review_pack_dir,
            governance_pack_dir=args.governance_pack_dir,
            author_family=args.author_family,
            test_family=args.test_family,
            api_mode=args.api_mode,
            reviewer_select=reviewer_select,
            governance_reviewers=_parse_governance_reviewers(args.governance_reviewers),
            fallback_family=args.fallback_family,
            dry_run=not args.merge,
            post_comment=args.post_comment,
            api_base=args.api_base,
            timeout_s=args.timeout_s,
        )
        print(json.dumps(result, sort_keys=True, default=str))
        if result.get("action") in ("merged", "dry_run") or result.get("done") is True:
            return 0
        return 2
    except Exception as exc:
        safe = _sanitize(str(exc), github_token, sov_token)
        print(json.dumps({"done": False, "action": "error", "reason": safe}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
