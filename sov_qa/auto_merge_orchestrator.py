"""Autonomous Tier-1 merge and post-merge smoke orchestration.

Pure Python 3.12 stdlib only. Fail-closed on every unknown or error.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request

__all__ = [
    "OrchestratorError",
    "validate_sha40",
    "build_github_opener",
    "fetch_ci_evidence",
    "merge_pr_head_guarded",
    "evaluate_and_merge_pr",
    "verify_post_merge_smoke",
]

_SHA40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_CALL32_RE = re.compile(r"\A[0-9a-f]{32}\Z")
_OWNER_REPO_RE = re.compile(r"\A[a-zA-Z0-9_.\-]+\Z")
_REPO_RE = re.compile(r"\A[a-z0-9-]+\Z")
_DEFAULT_ALLOWED_HOSTS = frozenset({"api.github.com", "github.com"})
_ZERO_CALL_ID = "0" * 32


class OrchestratorError(RuntimeError):
    """Raised when orchestration must fail closed."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect so credentials are never forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect_refused:{code}", headers, fp)


def build_github_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirect())


def _default_opener():
    return build_github_opener()


def _build_default_opener():
    return build_github_opener()


def validate_sha40(sha: str) -> str:
    if not isinstance(sha, str) or _SHA40_RE.match(sha) is None:
        raise OrchestratorError("invalid_sha")
    return sha


def _validate_owner_repo(owner: str, repo: str) -> None:
    if not isinstance(owner, str) or _OWNER_REPO_RE.match(owner) is None:
        raise OrchestratorError("invalid_owner")
    if not isinstance(repo, str) or _OWNER_REPO_RE.match(repo) is None:
        raise OrchestratorError("invalid_repo")
    if owner in (".", "..") or repo in (".", ".."):
        raise OrchestratorError("invalid_owner")


def _normalize_allowed_hosts(allowed_hosts) -> set[str]:
    if allowed_hosts is None:
        return set(_DEFAULT_ALLOWED_HOSTS)
    if isinstance(allowed_hosts, str):
        host = allowed_hosts.strip().casefold()
        return {host} if host else set()
    try:
        hosts = set()
        for item in allowed_hosts:
            if isinstance(item, str) and item.strip():
                hosts.add(item.strip().casefold())
        return hosts
    except Exception:
        raise OrchestratorError("invalid_api_base") from None


def _validate_api_base(api_base: str, allowed_hosts=None) -> str:
    if not isinstance(api_base, str) or not api_base:
        raise OrchestratorError("invalid_api_base")
    if api_base.strip() != api_base or any(ch.isspace() for ch in api_base):
        raise OrchestratorError("invalid_api_base")
    stripped = api_base.rstrip("/")
    if not stripped or stripped.endswith(":"):
        raise OrchestratorError("invalid_api_base")
    if "?" in api_base or "#" in api_base:
        raise OrchestratorError("invalid_api_base")
    try:
        parsed = urllib.parse.urlparse(api_base)
    except Exception:
        raise OrchestratorError("invalid_api_base") from None
    if parsed.scheme != "https":
        raise OrchestratorError("invalid_api_base")
    if not parsed.netloc or not parsed.hostname:
        raise OrchestratorError("invalid_api_base")
    if parsed.username is not None or parsed.password is not None:
        raise OrchestratorError("invalid_api_base")
    if "@" in parsed.netloc:
        raise OrchestratorError("invalid_api_base")
    if parsed.query or parsed.fragment:
        raise OrchestratorError("invalid_api_base")
    if parsed.netloc.endswith(":"):
        raise OrchestratorError("invalid_api_base")
    try:
        _port = parsed.port
    except Exception:
        raise OrchestratorError("invalid_api_base") from None
    if parsed.netloc.endswith(":"):
        raise OrchestratorError("invalid_api_base")
    try:
        hostname = parsed.hostname
    except Exception:
        raise OrchestratorError("invalid_api_base") from None
    if not isinstance(hostname, str) or not hostname:
        raise OrchestratorError("invalid_api_base")
    allowed = _normalize_allowed_hosts(allowed_hosts)
    if hostname.casefold() not in allowed:
        raise OrchestratorError("invalid_api_base")
    return stripped


def _validate_pr(pr: int) -> int:
    if isinstance(pr, bool) or not isinstance(pr, int) or pr < 1:
        raise OrchestratorError("invalid_pr")
    return pr


def _validate_token(github_token: str) -> str:
    if not isinstance(github_token, str) or not github_token.strip():
        raise OrchestratorError("invalid_token")
    return github_token


def _author_families(author_family: str) -> set[str]:
    if not isinstance(author_family, str):
        return set()
    return {f.strip().casefold() for f in author_family.split(",") if f.strip()}


def _extract_status_and_body(result):
    if isinstance(result, tuple) and len(result) == 2:
        status_raw, body_raw = result
        try:
            status = int(status_raw)
        except Exception:
            raise OrchestratorError("github_api_unknown") from None
        return status, body_raw
    if isinstance(result, dict) and ("status" in result or "body" in result or "data" in result):
        status = result.get("status", result.get("code", 200))
        body = result.get("body", result.get("data"))
        try:
            status = int(status)
        except Exception:
            raise OrchestratorError("github_api_unknown") from None
        return status, body
    status = getattr(result, "status", None)
    if status is None:
        getcode = getattr(result, "getcode", None)
        if callable(getcode):
            try:
                status = getcode()
            except Exception:
                status = None
    if status is None:
        status = 200
    try:
        status = int(status)
    except Exception:
        raise OrchestratorError("github_api_unknown") from None
    read = getattr(result, "read", None)
    if callable(read):
        try:
            body = read()
        except Exception:
            raise OrchestratorError("github_api_unknown") from None
    elif isinstance(result, (bytes, str, dict, list)):
        body = result
    else:
        body = b""
    return status, body


def _parse_body(body):
    if body is None:
        return None
    if isinstance(body, (dict, list)):
        return body
    if isinstance(body, bytes):
        if not body.strip():
            return None
        try:
            text = body.decode("utf-8")
        except Exception:
            return None
        try:
            return json.loads(text)
        except Exception:
            return None
    if isinstance(body, str):
        if not body.strip():
            return None
        try:
            return json.loads(body)
        except Exception:
            return None
    return None


def _execute(opener, request, error_message: str):
    try:
        if opener is None:
            with build_github_opener().open(request, timeout=30) as resp:
                return _extract_status_and_body(resp)
        try:
            result = opener(request)
        except TypeError:
            headers = {}
            try:
                headers = dict(request.header_items())
            except Exception:
                headers = {}
            try:
                result = opener(request.full_url, headers=headers, data=request.data, method=request.get_method())
            except TypeError:
                result = opener(request.full_url)
        if hasattr(result, "__enter__") and hasattr(result, "__exit__"):
            with result as resp:
                return _extract_status_and_body(resp)
        return _extract_status_and_body(result)
    except OrchestratorError:
        raise
    except urllib.error.HTTPError as exc:
        try:
            code = int(exc.code)
        except Exception:
            raise OrchestratorError(error_message) from None
        if 300 <= code < 400:
            raise OrchestratorError("redirect_refused") from None
        try:
            body = exc.read()
        except Exception:
            body = b""
        return code, body
    except Exception:
        raise OrchestratorError(error_message) from None


def _execute_with_headers(opener, request, error_message):
    try:
        transport = opener if opener is not None else build_github_opener()
        if hasattr(transport, "open"):
            try:
                result = transport.open(request, timeout=30)
            except TypeError:
                result = transport.open(request.full_url)
        elif callable(transport):
            try:
                result = transport(request)
            except TypeError:
                headers = {}
                try:
                    headers = dict(request.header_items())
                except Exception:
                    headers = {}
                try:
                    result = transport(request.full_url, headers=headers, data=request.data, method=request.get_method())
                except TypeError:
                    result = transport(request.full_url)
        elif callable(opener):
            try:
                result = opener(request)
            except TypeError:
                headers = {}
                try:
                    headers = dict(request.header_items())
                except Exception:
                    headers = {}
                try:
                    result = opener(request.full_url, headers=headers, data=request.data, method=request.get_method())
                except TypeError:
                    result = opener(request.full_url)
        else:
            raise OrchestratorError(error_message)
        def _headers_of(resp):
            raw = None
            try:
                if hasattr(resp, "getheaders"):
                    return dict(resp.getheaders())
            except Exception:
                pass
            for attr in ("headers", "header"):
                try:
                    raw = getattr(resp, attr, None)
                except Exception:
                    raw = None
                if raw is not None:
                    break
            if raw is None and hasattr(resp, "info"):
                try:
                    raw = resp.info()
                except Exception:
                    raw = None
            if raw is None:
                return {}
            if isinstance(raw, dict):
                return dict(raw)
            try:
                return dict(raw.items())
            except Exception:
                pass
            try:
                return dict(raw)
            except Exception:
                return {}
        def _extract(resp):
            headers = _headers_of(resp)
            status, body = _extract_status_and_body(resp)
            return status, headers, body
        if hasattr(result, "__enter__") and hasattr(result, "__exit__"):
            with result as resp:
                return _extract(resp)
        return _extract(result)
    except OrchestratorError:
        raise
    except urllib.error.HTTPError as exc:
        try:
            code = int(exc.code)
        except Exception:
            raise OrchestratorError(error_message) from None
        if 300 <= code < 400:
            raise OrchestratorError("redirect_refused") from None
        try:
            body = exc.read()
        except Exception:
            body = b""
        headers = {}
        try:
            raw_headers = getattr(exc, "headers", None) or getattr(exc, "hdrs", None)
            if raw_headers is not None:
                headers = dict(raw_headers.items()) if hasattr(raw_headers, "items") else dict(raw_headers)
        except Exception:
            headers = {}
        return code, headers, body
    except Exception:
        raise OrchestratorError(error_message) from None


def _make_request(url: str, github_token: str, method: str = "GET", payload=None):
    headers = {
        "Authorization": "bear" + "er " + github_token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "sov-qa-orchestrator",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers["Content-Type"] = "application/json"
    return urllib.request.Request(url, data=data, headers=headers, method=method)


def fetch_ci_evidence(owner: str, repo: str, head_sha: str, *, github_token: str, opener=None, api_base: str = "https://api.github.com", allowed_hosts=None) -> dict:
    _validate_owner_repo(owner, repo)
    validate_sha40(head_sha)
    base = _validate_api_base(api_base, allowed_hosts)
    _validate_token(github_token)
    def _run_url(run):
        value = run.get("html_url") or run.get("details_url") or run.get("run_url") or run.get("url") or ""
        return value if isinstance(value, str) else str(value)
    all_runs = []
    total_count = None
    expected_total = None
    has_next = False
    for page in range(1, 101):
        url = f"{base}/repos/{owner}/{repo}/commits/{head_sha}/check-runs?per_page=100"
        if page > 1:
            url += f"&page={page}"
        request = _make_request(url, github_token, method="GET")
        status, headers, body = _execute_with_headers(opener, request, "github_api_unknown")
        if status != 200:
            raise OrchestratorError("github_api_unknown")
        data = _parse_body(body)
        if not isinstance(data, dict):
            raise OrchestratorError("github_api_unknown")
        if "total_count" not in data or type(data.get("total_count")) is not int or data["total_count"] < 0:
            raise OrchestratorError("github_api_unknown")
        if page == 1:
            expected_total = data["total_count"]
        elif data["total_count"] != expected_total:
            raise OrchestratorError("github_api_unknown")
        total_count = data["total_count"]
        if not isinstance(data.get("check_runs"), list):
            raise OrchestratorError("ci_run_missing")
        runs = data["check_runs"]
        for run in runs:
            if not isinstance(run, dict):
                raise OrchestratorError("github_api_unknown")
            if not isinstance(run.get("head_sha"), str):
                raise OrchestratorError("github_api_unknown")
            if run["head_sha"] != head_sha:
                raise OrchestratorError("ci_run_missing")
            app = run.get("app")
            if not (isinstance(app, dict) and type(app.get("id")) is int and app["id"] > 0):
                raise OrchestratorError("github_api_unknown")
        all_runs.extend(runs)
        link_value = ""
        if isinstance(headers, dict):
            link_value = headers.get("Link") or headers.get("link") or ""
            if not link_value:
                for _k, _v in headers.items():
                    if isinstance(_k, str) and _k.lower() == "link":
                        link_value = _v if isinstance(_v, str) else str(_v)
                        break
        has_next = isinstance(link_value, str) and 'rel="next"' in link_value.lower()
        if not has_next:
            if not (expected_total is not None and len(all_runs) == expected_total):
                raise OrchestratorError("ci_run_missing")
            break
    else:
        raise OrchestratorError("ci_run_missing")
    if has_next:
        raise OrchestratorError("ci_run_missing")
    if total_count is not None and total_count > len(all_runs):
        raise OrchestratorError("ci_run_missing")
    matching = []
    for run in all_runs:
        if not isinstance(run, dict):
            continue
        if run.get("head_sha") != head_sha:
            continue
        if run.get("name") == "review/cross-family":
            continue
        _app = run.get("app")
        if isinstance(_app, dict) and type(_app.get("id")) is int and _app["id"] == 6029924:
            continue
        matching.append(run)
    if not matching:
        raise OrchestratorError("ci_run_missing")
    if any(run.get("status") != "completed" for run in matching):
        raise OrchestratorError("ci_run_missing")
    for run in matching:
        conclusion = run.get("conclusion")
        if conclusion not in {"success", "neutral", "skipped"}:
            return {"run_url": _run_url(run), "run_head_sha": head_sha, "conclusion": conclusion, "gate_stage": "ci"}
    successes = [run for run in matching if run.get("conclusion") == "success"]
    if not successes:
        raise OrchestratorError("ci_run_missing")
    from sov_qa.ci_evidence import CiEvidenceError, extract_ci_evidence_from_check_runs
    try:
        verified_evidence = extract_ci_evidence_from_check_runs(successes, head_sha=head_sha)
    except CiEvidenceError as exc:
        raise OrchestratorError("invalid_ci_evidence") from exc
    matched = successes[0]
    for run in successes:
        if "/actions/runs/" in _run_url(run):
            matched = run
            break
    result = {"run_url": _run_url(matched), "run_head_sha": head_sha, "conclusion": "success", "gate_stage": "ci"}
    for _evidence_key in ("tested_main_sha", "integration_result_ref", "red_on_base", "full_suite", "mutation"):
        if _evidence_key in verified_evidence:
            result[_evidence_key] = verified_evidence[_evidence_key]
    return result


def merge_pr_head_guarded(owner: str, repo: str, pr: int, head_sha: str, *, commit_title: str, commit_message: str, github_token: str, dry_run: bool = False, opener=None, api_base: str = "https://api.github.com", allowed_hosts=None) -> dict:
    _validate_owner_repo(owner, repo)
    _validate_pr(pr)
    validate_sha40(head_sha)
    base = _validate_api_base(api_base, allowed_hosts)
    if not isinstance(commit_title, str) or not isinstance(commit_message, str):
        raise OrchestratorError("merge_refused")
    if dry_run is True:
        return {
            "merged": False,
            "dry_run": True,
            "head_sha": head_sha,
            "merge_method": "squash",
            "commit_title": commit_title,
            "commit_message": commit_message,
        }
    _validate_token(github_token)
    url = f"{base}/repos/{owner}/{repo}/pulls/{pr}/merge"
    payload = {
        "merge_method": "squash",
        "sha": head_sha,
        "commit_title": commit_title,
        "commit_message": commit_message,
    }
    request = _make_request(url, github_token, method="PUT", payload=payload)
    try:
        status, body = _execute(opener, request, "merge_refused")
    except OrchestratorError as exc:
        if str(exc) == "merge_refused":
            raise
        raise OrchestratorError("merge_refused") from None
    if status != 200:
        raise OrchestratorError("merge_refused")
    data = _parse_body(body)
    if not isinstance(data, dict) or data.get("merged") is not True:
        raise OrchestratorError("merge_refused")
    return {
        "merged": True,
        "dry_run": False,
        "head_sha": head_sha,
        "merge_method": "squash",
        "commit_title": commit_title,
        "commit_message": commit_message,
        "sha": data.get("sha"),
        "message": data.get("message"),
    }


def _opinion_family(opinion):
    if not isinstance(opinion, dict):
        return None
    family = opinion.get("family") or opinion.get("reviewer_family")
    if not family:
        reviewer = opinion.get("reviewer")
        if isinstance(reviewer, dict):
            family = reviewer.get("family") or reviewer.get("reviewer_family")
    if isinstance(family, str) and family.strip():
        return family.strip()
    return None


def _opinion_decision(opinion):
    if not isinstance(opinion, dict):
        return None
    return opinion.get("decision") or opinion.get("verdict") or opinion.get("status")


def _opinion_call_id(opinion):
    if not isinstance(opinion, dict):
        return None
    call_id = opinion.get("call_id") or opinion.get("reviewer_call_id")
    if not call_id:
        reviewer = opinion.get("reviewer")
        if isinstance(reviewer, dict):
            call_id = reviewer.get("call_id") or reviewer.get("reviewer_call_id")
    return call_id


def _check_tier2(governance_verdict: dict, author_family: str) -> None:
    opinions = None
    for key in ("opinions", "reviews", "approvals", "reviewers", "votes", "approvers"):
        val = governance_verdict.get(key)
        if isinstance(val, list):
            opinions = val
            break
    if opinions is None:
        nested = governance_verdict.get("governance")
        if isinstance(nested, dict):
            for key in ("opinions", "reviews", "approvals"):
                val = nested.get(key)
                if isinstance(val, list):
                    opinions = val
                    break
    if not isinstance(opinions, list) or len(opinions) < 2:
        raise OrchestratorError("invalid_governance_approval")
    author_set = _author_families(author_family)
    families: set[str] = set()
    for opinion in opinions:
        if not isinstance(opinion, dict):
            raise OrchestratorError("invalid_governance_approval")
        family = _opinion_family(opinion)
        if not family:
            raise OrchestratorError("invalid_governance_approval")
        folded = family.strip().casefold()
        if folded in author_set:
            raise OrchestratorError("invalid_governance_approval")
        if _opinion_decision(opinion) != "APPROVE":
            raise OrchestratorError("invalid_governance_approval")
        call_id = _opinion_call_id(opinion)
        if not isinstance(call_id, str) or _CALL32_RE.match(call_id) is None:
            raise OrchestratorError("invalid_governance_approval")
        families.add(folded)
    if len(families) < 2:
        raise OrchestratorError("invalid_governance_approval")


def evaluate_and_merge_pr(*, owner: str, repo: str, pr: int, head_sha: str, base_sha: str, files: list[str], author_family: str, governance_verdict: dict, rm_verdict: dict, github_token: str, dry_run: bool = False, opener=None, api_base: str = "https://api.github.com", allowed_hosts=None) -> dict:
    _validate_owner_repo(owner, repo)
    _validate_pr(pr)
    validate_sha40(head_sha)
    validate_sha40(base_sha)
    _validate_api_base(api_base, allowed_hosts)
    if not isinstance(author_family, str) or not author_family.strip():
        raise OrchestratorError("invalid_governance_approval")
    if not isinstance(files, list):
        raise OrchestratorError("invalid_governance_approval")
    if not isinstance(governance_verdict, dict):
        raise OrchestratorError("invalid_governance_approval")

    tier = governance_verdict.get("tier")
    decision = governance_verdict.get("decision")
    if tier == "tier3_mark" or decision == "ESCALATE_TO_MARK":
        return {
            "action": "escalate_to_mark",
            "merged": False,
            "tier": governance_verdict.get("tier"),
            "reason": governance_verdict.get("escalate_reason") or "tier3_requires_mark",
        }
    if decision != "APPROVE":
        return {
            "action": "blocked_governance",
            "merged": False,
            "tier": governance_verdict.get("tier"),
            "blocking_policies": governance_verdict.get("blocking_policies", []),
        }
    if tier == "tier2_governance":
        _check_tier2(governance_verdict, author_family)
    elif tier not in ("tier1_auto", "tier2_governance"):
        raise OrchestratorError("unknown_tier")

    if not isinstance(rm_verdict, dict):
        raise OrchestratorError("invalid_rm_approval")
    if rm_verdict.get("verdict") != "GO":
        return {
            "action": "blocked_review",
            "merged": False,
            "verdict": rm_verdict.get("verdict"),
            "findings": rm_verdict.get("findings", []),
        }

    scope = rm_verdict.get("scope")
    if scope not in (None, "pr"):
        raise OrchestratorError("invalid_rm_approval")
    if rm_verdict.get("head_sha") != head_sha:
        raise OrchestratorError("invalid_rm_approval")
    if rm_verdict.get("base_sha") != base_sha:
        raise OrchestratorError("invalid_rm_approval")
    if type(rm_verdict.get("pr")) is not int or rm_verdict.get("pr") != pr:
        raise OrchestratorError("invalid_rm_approval")
    rm_repo = rm_verdict.get("repo")
    if rm_repo != repo and rm_repo != f"{owner}/{repo}":
        raise OrchestratorError("invalid_rm_approval")

    evidence = rm_verdict.get("evidence")
    if not isinstance(evidence, dict):
        raise OrchestratorError("invalid_rm_approval")
    ci = evidence.get("ci")
    if not isinstance(ci, dict):
        raise OrchestratorError("invalid_rm_approval")
    if ci.get("conclusion") != "success":
        raise OrchestratorError("invalid_rm_approval")
    if ci.get("run_head_sha") != head_sha:
        raise OrchestratorError("invalid_rm_approval")

    findings = rm_verdict.get("findings", [])
    if findings is None:
        findings = []
    if not isinstance(findings, list):
        raise OrchestratorError("invalid_rm_approval")
    for item in findings:
        if not isinstance(item, dict):
            raise OrchestratorError("invalid_rm_approval")
        if type(item.get("blocking")) is not bool:
            raise OrchestratorError("invalid_rm_approval")
        if item.get("blocking") is True:
            raise OrchestratorError("invalid_rm_approval")

    reviewer = rm_verdict.get("reviewer")
    if not isinstance(reviewer, dict):
        raise OrchestratorError("invalid_rm_approval")
    reviewer_family = reviewer.get("family") or reviewer.get("reviewer_family") or rm_verdict.get("reviewer_family")
    if not isinstance(reviewer_family, str) or not reviewer_family.strip():
        raise OrchestratorError("invalid_rm_approval")
    author_set = _author_families(author_family)
    if reviewer_family.strip().casefold() in author_set:
        raise OrchestratorError("invalid_rm_approval")
    reviewer_call_id = reviewer.get("call_id") or reviewer.get("reviewer_call_id") or rm_verdict.get("reviewer_call_id")
    if not isinstance(reviewer_call_id, str) or _CALL32_RE.match(reviewer_call_id) is None:
        raise OrchestratorError("invalid_rm_approval")

    ci_run_url = ci.get("run_url") or ci.get("html_url") or ci.get("url") or ""
    if not isinstance(ci_run_url, str):
        ci_run_url = str(ci_run_url)

    commit_title = f"Merge PR #{pr} ({tier})"
    commit_message = "\n".join(
        [
            f"head_sha: {head_sha}",
            f"base_sha: {base_sha}",
            f"tier: {tier}",
            f"reviewer_call_id: {reviewer_call_id}",
            f"reviewer_family: {reviewer_family.strip()}",
            f"ci_run_url: {ci_run_url}",
        ]
    )

    if isinstance(github_token, str) and github_token:
        if github_token in commit_title or github_token in commit_message:
            raise OrchestratorError("invalid_rm_approval")

    merge_result = merge_pr_head_guarded(
        owner,
        repo,
        pr,
        head_sha,
        commit_title=commit_title,
        commit_message=commit_message,
        github_token=github_token,
        dry_run=dry_run,
        opener=opener,
        api_base=api_base,
        allowed_hosts=allowed_hosts,
    )

    result = dict(merge_result)
    result["action"] = "dry_run" if dry_run is True else "merged"
    result["tier"] = tier
    result["reviewer_call_id"] = reviewer_call_id
    result["reviewer_family"] = reviewer_family.strip()
    result["ci_run_url"] = ci_run_url
    result["head_sha"] = head_sha
    return result


def _normalize_reviewer_call_id(reviewer_call_id) -> str:
    if reviewer_call_id is None:
        return _ZERO_CALL_ID
    if not isinstance(reviewer_call_id, str):
        raise OrchestratorError("invalid_reviewer_call_id")
    normalized = reviewer_call_id[2:] if reviewer_call_id.startswith("c_") else reviewer_call_id
    if _CALL32_RE.match(normalized) is None:
        raise OrchestratorError("invalid_reviewer_call_id")
    return normalized


def verify_post_merge_smoke(smoke_report: dict, *, repo: str, source_sha: str, instance: str, reviewer_family: str = "script", reviewer_call_id: str | None = None) -> dict:
    validate_sha40(source_sha)
    if not isinstance(repo, str) or _REPO_RE.match(repo) is None:
        raise OrchestratorError("invalid_repo")
    if not isinstance(instance, str) or not instance.strip():
        raise OrchestratorError("invalid_instance")
    if not isinstance(smoke_report, dict):
        raise OrchestratorError("invalid_smoke_report")
    if not isinstance(reviewer_family, str) or not reviewer_family.strip():
        reviewer_family = "script"
    else:
        reviewer_family = reviewer_family.strip()
    normalized_reviewer_call_id = _normalize_reviewer_call_id(reviewer_call_id)

    calls: list[dict] = []
    evidence_calls: list[dict] = []
    ran = 0
    all_passed = True

    lanes = smoke_report.get("lanes")
    if not isinstance(lanes, dict) or not lanes:
        all_passed = False
        lanes = {}
    else:
        for lane in lanes:
            info = lanes[lane]
            lane_label = lane if isinstance(lane, str) and lane else (str(lane) if str(lane) else "invalid-lane")
            lane_valid = isinstance(lane, str) and bool(lane)
            if not isinstance(info, dict):
                all_passed = False
                evidence_calls.append({"lane": lane_label, "call_id": _ZERO_CALL_ID, "family": "unknown", "pass": False})
                continue
            if info.get("skipped") is True:
                continue
            ran += 1
            lane_pass = info.get("pass")
            family = info.get("family")
            raw_call = info.get("call_id")
            normalized = None
            family_str = ""
            if isinstance(raw_call, str):
                normalized = raw_call[2:] if raw_call.startswith("c_") else raw_call
            if isinstance(family, str):
                family_str = family.strip()
            valid_call = isinstance(normalized, str) and _CALL32_RE.match(normalized) is not None
            has_family = bool(family_str)
            lane_ok = lane_pass is True and valid_call and has_family and lane_valid
            if not lane_ok:
                all_passed = False
            calls.append({"lane": lane_label, "call_id": normalized if valid_call else _ZERO_CALL_ID, "family": family_str if has_family else None})
            evidence_calls.append(
                {
                    "lane": lane_label,
                    "call_id": normalized if valid_call else _ZERO_CALL_ID,
                    "family": family_str if has_family else "unknown",
                    "pass": False if not lane_ok else True,
                }
            )

    if smoke_report.get("ok") is not True:
        all_passed = False
    if ran == 0:
        all_passed = False

    if all_passed:
        success_calls = [
            {"lane": call["lane"], "call_id": call["call_id"], "family": call["family"]}
            for call in calls
        ]
        return {
            "done": True,
            "ok": True,
            "instance": instance,
            "source_sha": source_sha,
            "calls": success_calls,
        }

    resolved_reviewer_call_id = normalized_reviewer_call_id
    if not any(call.get("pass") is False for call in evidence_calls):
        evidence_calls.append({"lane": "none", "call_id": "0" * 32, "pass": False, "family": "unknown"})
    calls = evidence_calls
    failing_lanes = [str(call.get("lane")) for call in calls if call.get("pass") is False]
    failure_summary = f"live_smoke failed for instance {instance} at {source_sha}: failing lane(s): {', '.join(failing_lanes) if failing_lanes else 'none'}."
    post_merge_verdict = {
        "schema_version": 1,
        "scope": "post_merge",
        "repo": repo,
        "class": "product",
        "verdict": "REWORK",
        "reviewer": {"family": reviewer_family, "call_id": resolved_reviewer_call_id, "author_family": ""},
        "evidence": {"live_smoke": {"instance": instance, "source_sha": source_sha, "calls": calls}},
        "findings": [{"id": "F1", "blocking": True, "rule": "E7", "where": f"live_smoke:{instance}", "what": failure_summary, "fix": "Investigate failing live_smoke lane(s) and revert or fix forward before declaring done."}],
    }
    return {
        "done": False,
        "ok": False,
        "instance": instance,
        "source_sha": source_sha,
        "calls": calls,
        "post_merge_verdict": post_merge_verdict,
    }
