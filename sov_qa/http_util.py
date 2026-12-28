"""Shared GitHub, sov-agent, and sov-agile HTTP clients with strict validation."""
from __future__ import annotations

import base64
import json
import os
import re
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_CALL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
MAX_HTTP_BYTES = 4 * 1024 * 1024


class HttpClientError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def validate_sha(sha: str) -> str:
    if not isinstance(sha, str) or _SHA_RE.fullmatch(sha) is None:
        raise ValueError("invalid_git_sha")
    return sha


def validate_branch(branch: str) -> str:
    if (
        not isinstance(branch, str)
        or _BRANCH_RE.fullmatch(branch) is None
        or ".." in branch
        or branch.endswith(("/", ".", ".lock"))
    ):
        raise ValueError("invalid_branch_name")
    return branch


def validate_call_id(call_id: str) -> str:
    if not isinstance(call_id, str) or _CALL_ID_RE.fullmatch(call_id) is None:
        raise ValueError("invalid_call_id")
    return call_id


def load_token_file(path: str | Path) -> str:
    """Load a secret token from a 0400/0600 regular non-symlink file."""
    p, info = Path(path), os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise PermissionError(f"token_file_must_be_regular_file:{p.name}")
    if info.st_mode & 0o077:
        raise PermissionError(f"insecure_token_file_mode:{p.name}")
    token = p.read_text(encoding="utf-8").strip()
    if not token or "\x00" in token or "\n" in token:
        raise ValueError(f"invalid_token_file:{p.name}")
    return token


def scrub_secrets(text: str, secrets: tuple[str, ...] = ()) -> str:
    out = str(text)
    for sec in (s for s in secrets if s):
        out = out.replace(sec, "[REDACTED]")
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _ = newurl
        raise urllib.error.HTTPError(req.full_url, code, f"redirect_blocked:{code}", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect())


def http_json(
    method: str,
    url: str,
    *,
    token: str | None = None,
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
    etag: str | None = None,
    timeout_s: float = 30.0,
) -> tuple[int, dict | list | None, str | None]:
    """Perform an HTTP JSON request with no redirects, token scrubbing, and ETag support."""
    req_headers = {"Accept": "application/json", "User-Agent": "sov-qa/0.2", **(headers or {})}
    if token:
        req_headers["Authorization"] = f"Bearer {token}"
    if etag:
        req_headers["If-None-Match"] = etag
    body = None
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req, secrets = urllib.request.Request(url, data=body, headers=req_headers, method=method), ((token,) if token else ())
    try:
        with _OPENER.open(req, timeout=timeout_s) as resp:
            raw = resp.read(MAX_HTTP_BYTES + 1)
            if len(raw) > MAX_HTTP_BYTES:
                raise HttpClientError(502, "response_too_large")
            data = json.loads(raw.decode("utf-8")) if raw else None
            return resp.status, data, resp.headers.get("ETag")
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return 304, None, exc.headers.get("ETag") if exc.headers else etag
        try:
            detail = exc.read(1024).decode("utf-8", errors="replace")
        except OSError:
            detail = ""
        raise HttpClientError(exc.code, scrub_secrets(f"http_{exc.code}: {detail}", secrets)) from None
    except urllib.error.URLError as exc:
        raise HttpClientError(0, scrub_secrets(f"url_error: {exc.reason}", secrets)) from None


class GitHubClient:
    def __init__(self, token: str, api_base: str = "https://api.github.com"):
        self.token, self.api_base, self._etags = token, api_base.rstrip("/"), {}

    def _headers(self) -> dict[str, str]:
        return {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}

    def _req(self, method: str, path: str, payload: dict | None = None, *, use_etag: bool = False):
        url = self.api_base + path
        etag = self._etags.get(url) if use_etag else None
        status, data, new_etag = http_json(
            method, url, token=self.token, payload=payload, headers=self._headers(), etag=etag,
        )
        if new_etag and use_etag:
            self._etags[url] = new_etag
        return status, data

    def list_open_prs(self, owner: str, repo: str, *, use_etag: bool = True, max_pages: int = 10) -> list[dict] | None:
        prs: list[dict] = []
        for page in range(1, max(1, max_pages) + 1):
            path = f"/repos/{owner}/{repo}/pulls?state=open&per_page=100&page={page}"
            status, data = self._req("GET", path, use_etag=use_etag and page == 1)
            if page == 1 and status == 304:
                return None
            batch = list(data or [])
            if page == 1 and len(batch) >= 100:
                self._etags.pop(self.api_base + path, None)
            prs.extend(batch)
            if len(batch) < 100:
                return prs
        return prs

    def list_prs_for_head(self, owner: str, repo: str, head_branch: str, *, state: str = "all") -> list[dict]:
        q = urllib.parse.urlencode({"state": state, "head": f"{owner}:{head_branch}", "per_page": 20})
        _, data = self._req("GET", f"/repos/{owner}/{repo}/pulls?{q}", use_etag=False)
        return list(data or []) if isinstance(data, list) else []

    def get_pr(self, owner: str, repo: str, number: int) -> dict:
        return dict(self._req("GET", f"/repos/{owner}/{repo}/pulls/{int(number)}")[1] or {})

    def list_pr_reviews(self, owner: str, repo: str, number: int) -> list[dict]:
        out: list[dict] = []
        for page in range(1, 11):
            batch = list(self._req("GET", f"/repos/{owner}/{repo}/pulls/{int(number)}/reviews?per_page=100&page={page}")[1] or [])
            out.extend(r for r in batch if isinstance(r, dict))
            if len(batch) < 100:
                return out
        return out

    def list_repo_activities(self, owner: str, repo: str, *, ref: str = "", per_page: int = 30) -> list[dict]:
        params = {"per_page": max(1, min(int(per_page), 100)), **({"ref": ref.strip()} if ref.strip() else {})}
        _, data = self._req("GET", f"/repos/{owner}/{repo}/activity?{urllib.parse.urlencode(params)}", use_etag=False)
        return [item for item in (data or []) if isinstance(item, dict)] if isinstance(data, list) else []

    def get_commit(self, owner: str, repo: str, sha: str) -> dict:
        return dict(self._req("GET", f"/repos/{owner}/{repo}/commits/{validate_sha(sha)}")[1] or {})

    def get_file_content(self, owner: str, repo: str, path: str, *, ref: str) -> str | None:
        clean_path = path.lstrip("/")
        q = urllib.parse.urlencode({"ref": validate_sha(ref)})
        try:
            _, data = self._req("GET", f"/repos/{owner}/{repo}/contents/{clean_path}?{q}", use_etag=False)
        except HttpClientError:
            return None
        if not isinstance(data, dict) or data.get("type") != "file" or data.get("encoding") != "base64":
            return None
        raw = str(data.get("content") or "")
        try:
            return base64.b64decode(raw, validate=False).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None

    def list_pr_files(self, owner: str, repo: str, number: int) -> list[str]:
        return [
            name
            for item in self.list_pr_file_patches(owner, repo, number)
            for name in (item["filename"], item["previous_filename"])
            if name
        ]

    @staticmethod
    def _parse_patch_item(item: dict) -> dict | None:
        fname = str(item.get("filename") or "").strip()
        if not fname:
            return None
        return {
            "filename": fname,
            "previous_filename": str(item.get("previous_filename") or "").strip(),
            "status": str(item.get("status") or ""),
            "patch": str(item.get("patch") or ""),
        }

    def list_pr_file_patches(self, owner: str, repo: str, number: int) -> list[dict]:
        items: list[dict] = []
        for page in range(1, 31):
            _, data = self._req("GET", f"/repos/{owner}/{repo}/pulls/{int(number)}/files?per_page=100&page={page}")
            if data is not None and not isinstance(data, list):
                raise HttpClientError(502, "unexpected_pr_files_payload")
            batch = list(data or [])
            items.extend(parsed for item in batch if (parsed := self._parse_patch_item(item)) is not None)
            if len(batch) < 100:
                return items
        raise PermissionError("pr_files_truncated_over_3000")

    def create_pr(self, owner: str, repo: str, *, title: str, body: str, head: str, base: str = "main") -> dict:
        return dict(self._req("POST", f"/repos/{owner}/{repo}/pulls", {"title": title, "body": body, "head": validate_branch(head), "base": validate_branch(base)})[1] or {})

    def add_labels(self, owner: str, repo: str, number: int, labels: list[str]) -> None:
        self._req("POST", f"/repos/{owner}/{repo}/issues/{int(number)}/labels", {"labels": labels})

    def compare_commits_meta(self, owner: str, repo: str, base: str, head: str) -> dict:
        data = self._req("GET", f"/repos/{owner}/{repo}/compare/{validate_sha(base)}...{validate_sha(head)}")[1]
        raw = data if isinstance(data, dict) else {}
        files = [
            {
                "filename": str(f.get("filename") or ""),
                "previous_filename": str(f.get("previous_filename") or ""),
                "patch": str(f.get("patch") or ""),
                "status": str(f.get("status") or ""),
                "changes": int(f.get("changes") or 0),
                **({"additions": int(f["additions"])} if f.get("additions") is not None else {}),
                **({"deletions": int(f["deletions"])} if f.get("deletions") is not None else {}),
            }
            for f in (raw.get("files") or [])
            if isinstance(f, dict) and f.get("filename")
        ]
        mb = str((raw.get("merge_base_commit") or {}).get("sha") or "").strip()
        return {
            "status": str(raw.get("status") or "").strip().lower(),
            "merge_base_sha": mb if _SHA_RE.fullmatch(mb) else "",
            "files": files,
        }

    def compare_commits(self, owner: str, repo: str, base: str, head: str) -> list[dict]:
        return list(self.compare_commits_meta(owner, repo, base, head)["files"])

    def get_merge_base_sha(self, owner: str, repo: str, base: str, head: str) -> str | None:
        try:
            data = self._req("GET", f"/repos/{owner}/{repo}/compare/{validate_sha(base)}...{validate_sha(head)}")[1]
        except HttpClientError:
            return None
        sha = str(((data if isinstance(data, dict) else {}).get("merge_base_commit") or {}).get("sha") or "").strip()
        return sha if _SHA_RE.fullmatch(sha) else None

    def list_check_runs(self, owner: str, repo: str, sha: str) -> list[dict]:
        data = self._req("GET", f"/repos/{owner}/{repo}/commits/{validate_sha(sha)}/check-runs?per_page=100")[1]
        return [
            {
                "id": int(item.get("id") or 0), "name": str(item.get("name") or ""),
                "status": str(item.get("status") or ""), "conclusion": item.get("conclusion"),
                "app_id": (item.get("app") or {}).get("id"), "completed_at": str(item.get("completed_at") or ""),
                "head_sha": str(item.get("head_sha") or ""),
                "output_summary": str((item.get("output") or {}).get("summary") or ""),
            }
            for item in (data if isinstance(data, dict) else {}).get("check_runs", [])
        ]

    def create_check_run(self, owner: str, repo: str, *, name: str, head_sha: str, conclusion: str, title: str, summary: str) -> dict:
        data = self._req("POST", f"/repos/{owner}/{repo}/check-runs", {
            "name": name, "head_sha": validate_sha(head_sha), "status": "completed",
            "conclusion": conclusion, "output": {"title": title[:200], "summary": summary[:60000]},
        })[1]
        return dict(data) if isinstance(data, dict) else {}

    def merge_pr(self, owner: str, repo: str, number: int, *, sha: str, method: str = "squash") -> dict:
        data = self._req("PUT", f"/repos/{owner}/{repo}/pulls/{int(number)}/merge", {"sha": validate_sha(sha), "merge_method": method})[1]
        return dict(data) if isinstance(data, dict) else {}

    def list_workflow_runs_for_sha(self, owner: str, repo: str, head_sha: str) -> list[dict]:
        data = self._req("GET", f"/repos/{owner}/{repo}/actions/runs?head_sha={validate_sha(head_sha)}&per_page=30")[1]
        runs = (data if isinstance(data, dict) else {}).get("workflow_runs", [])
        return [dict(r) for r in runs if isinstance(r, dict)]

    def list_workflow_run_jobs(self, owner: str, repo: str, run_id: int) -> list[dict]:
        data = self._req("GET", f"/repos/{owner}/{repo}/actions/runs/{int(run_id)}/jobs?per_page=100")[1]
        jobs = (data if isinstance(data, dict) else {}).get("jobs", [])
        return [dict(j) for j in jobs if isinstance(j, dict)]

    def rerun_failed_jobs(self, owner: str, repo: str, run_id: int) -> dict:
        _, data = self._req("POST", f"/repos/{owner}/{repo}/actions/runs/{int(run_id)}/rerun-failed-jobs", {})
        return dict(data) if isinstance(data, dict) else {"ok": True}

    def _graphql(self, query: str, variables: dict) -> dict:
        _, data = self._req("POST", "/graphql", {"query": query, "variables": variables})
        if not isinstance(data, dict) or data.get("errors"):
            msg = scrub_secrets(str((data or {}).get("errors") if isinstance(data, dict) else data), (self.token,))[:300]
            raise HttpClientError(422, f"graphql_failed:{msg}")
        return data.get("data") or {}

    def enqueue_pr(self, pr_node_id: str, *, expected_head_oid: str) -> dict:
        q = "mutation($id:ID!,$oid:GitObjectID!){enqueuePullRequest(input:{pullRequestId:$id,expectedHeadOid:$oid}){mergeQueueEntry{id state}}}"
        entry = ((self._graphql(q, {"id": pr_node_id, "oid": validate_sha(expected_head_oid)}).get("enqueuePullRequest") or {}).get("mergeQueueEntry")) or {}
        if not entry.get("id"):
            raise HttpClientError(422, "graphql_enqueue_empty_entry")
        return entry

    def dequeue_pr(self, pr_node_id: str) -> None:
        self._graphql("mutation($id:ID!){dequeuePullRequest(input:{id:$id}){mergeQueueEntry{id}}}", {"id": pr_node_id})

    def get_job_logs(self, owner: str, repo: str, job_id: int, *, max_chars: int = 2500) -> str:
        """Fetch tail of a GitHub Actions job log (follows only trusted HTTPS redirects without auth)."""
        def _read_tail(resp) -> str:
            buf, total, keep = bytearray(), 0, max(max_chars * 4, 8192)
            while total < 4 * 1024 * 1024 and (chunk := resp.read(65536)):
                total += len(chunk)
                buf.extend(chunk)
                if len(buf) > keep:
                    del buf[:-keep]
            return scrub_secrets(buf.decode("utf-8", errors="replace"), (self.token,))[-max_chars:]

        req = urllib.request.Request(
            f"{self.api_base}/repos/{owner}/{repo}/actions/jobs/{int(job_id)}/logs",
            headers={**self._headers(), "Authorization": f"Bearer {self.token}", "User-Agent": "sov-qa/0.2"},
            method="GET",
        )
        try:
            with _OPENER.open(req, timeout=20.0) as resp:
                return _read_tail(resp)
        except urllib.error.HTTPError as exc:
            if exc.code not in (301, 302, 303, 307, 308) or not exc.headers:
                return ""
            target_url = str(exc.headers.get("Location") or "")
        except OSError:
            return ""
        parsed, api_host = urllib.parse.urlparse(target_url), (urllib.parse.urlparse(self.api_base).hostname or "").lower()
        host = (parsed.hostname or "").lower()
        loopback_ok = api_host in ("127.0.0.1", "localhost") and host in ("127.0.0.1", "localhost")
        https_trusted = parsed.scheme == "https" and host.endswith((".githubusercontent.com", ".blob.core.windows.net"))
        if not (https_trusted or (loopback_ok and parsed.scheme in ("http", "https"))):
            return ""
        try:
            with _OPENER.open(urllib.request.Request(target_url, headers={"User-Agent": "sov-qa/0.2"}, method="GET"), timeout=20.0) as resp:
                return _read_tail(resp)
        except (urllib.error.URLError, OSError):
            return ""


def _lane_healthy_for_family(spec: Any, target: str, now: float) -> bool:
    if not isinstance(spec, dict) or str(spec.get("family") or "").strip().lower() != target:
        return False
    roles = [str(r).strip().lower() for r in (spec.get("allowed_roles") or [])]
    if roles and "review" not in roles:
        return False
    paused = spec.get("paused_until")
    return int(spec.get("workers") or 0) > 0 and (paused is None or float(paused) <= now)


class AgentClient:
    def __init__(self, token: str, base_url: str = "http://127.0.0.1:18790"):
        self.token = token
        self.base_url = base_url.rstrip("/")

    def call_and_wait(
        self, payload: dict, *, poll_s: float = 2.0, max_wait_s: float = 900.0,
        on_call_created: Callable[[str], None] | None = None,
    ) -> dict:
        _, run, _ = http_json("POST", f"{self.base_url}/v1/calls", token=self.token, payload=payload, timeout_s=75.0)
        assert isinstance(run, dict)
        call_id = validate_call_id(run["id"])
        if on_call_created is not None:
            on_call_created(call_id)
        deadline = time.monotonic() + max_wait_s
        while run.get("state") == "running":
            if time.monotonic() >= deadline:
                raise TimeoutError(f"agent_call_timeout:{call_id}")
            time.sleep(poll_s)
            try:
                _, run, _ = http_json("GET", f"{self.base_url}/v1/calls/{call_id}", token=self.token, timeout_s=15.0)
            except (HttpClientError, TimeoutError, OSError) as exc:
                fam = str(run.get("family") or (payload.get("select") or {}).get("family") or "").strip().lower()
                return {"id": call_id, "state": "poll_error", "family": fam, "error": f"agent_poll_error:{call_id}:{exc}"}
            assert isinstance(run, dict)
        return run

    def is_family_healthy(self, family: str) -> bool:
        target = family.strip().lower()
        if not target:
            return False
        try:
            _, data, _ = http_json("GET", f"{self.base_url}/v1/capacity", token=self.token, timeout_s=10.0)
        except HttpClientError as exc:
            return exc.status in (404, 405, 501)
        except (TimeoutError, OSError):
            return False
        lanes = data.get("lanes") if isinstance(data, dict) else None
        now = time.time()
        return isinstance(lanes, dict) and any(_lane_healthy_for_family(s, target, now) for s in lanes.values())

    def get_call(self, call_id: str) -> dict:
        _, data, _ = http_json("GET", f"{self.base_url}/v1/calls/{validate_call_id(call_id)}", token=self.token, timeout_s=15.0)
        return dict(data) if isinstance(data, dict) else {}

    def get_attestation(self, call_id: str) -> dict:
        validate_call_id(call_id)
        _, data, _ = http_json("GET", f"{self.base_url}/v1/calls/{call_id}/attestation", token=self.token, timeout_s=15.0)
        return dict(data or {})

    def list_runs_metadata(
        self,
        *,
        caller: str,
        repo: str,
        window_start_ts: float,
        window_end_ts: float,
        limit: int | None = None,
    ) -> dict:
        params: dict[str, Any] = {
            "caller": caller,
            "repo": repo,
            "window_start_ts": repr(float(window_start_ts)),
            "window_end_ts": repr(float(window_end_ts)),
        }
        if limit is not None:
            params["limit"] = str(int(limit))
        qs = urllib.parse.urlencode(params)
        _, data, _ = http_json("GET", f"{self.base_url}/v1/runs/metadata?{qs}", token=self.token, timeout_s=15.0)
        return dict(data or {}) if isinstance(data, dict) else {}


class AgileClient:
    def __init__(self, token: str, base_url: str = "http://127.0.0.1:18780"):
        self.token = token
        self.base_url = base_url.rstrip("/")

    def rpc(self, op: str, **args) -> Any:
        _, data, _ = http_json(
            "POST", f"{self.base_url}/v1/rpc",
            token=self.token,
            payload={"schema_version": 1, "op": op, "args": args},
            timeout_s=15.0,
        )
        if not isinstance(data, dict) or not data.get("ok"):
            raise RuntimeError(f"agile_rpc_failed:{op}")
        return data.get("result")
