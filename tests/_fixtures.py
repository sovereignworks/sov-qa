"""Shared test fixtures: git repo helpers, local JSON HTTP servers, and stub GitHub clients."""
from __future__ import annotations

import json
import os
import subprocess
import threading
import unittest
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from sov_qa.http_util import HttpClientError


def run_git(cwd: Path, *args: str) -> str:
    env = {**os.environ, "LANG": "C.UTF-8", "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@local", "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@local"}
    proc = subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@local", *args], cwd=str(cwd), env=env, capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def commit_file(repo: Path, rel: str, content: str, msg: str) -> str:
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    run_git(repo, "add", rel)
    run_git(repo, "commit", "--no-gpg-sign", "-m", msg)
    return run_git(repo, "rev-parse", "HEAD")


def init_product_repo(root: Path, files: dict[str, str], *, bare_name: str = "remote.git", work_name: str = "seed") -> tuple[Path, Path, str]:
    remote, work = root / bare_name, root / work_name
    run_git(root, "init", "--bare", "-b", "main", str(remote))
    run_git(root, "clone", str(remote), str(work))
    run_git(work, "checkout", "-B", "main")
    for rel, content in files.items():
        path = work / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    run_git(work, "add", "-A")
    run_git(work, "commit", "--no-gpg-sign", "-m", "initial")
    run_git(work, "push", "-u", "origin", "main")
    run_git(remote, "symbolic-ref", "HEAD", "refs/heads/main")
    return remote, work, run_git(work, "rev-parse", "HEAD")


class JsonHandler(BaseHTTPRequestHandler):
    """Quiet HTTP handler with JSON/bytes helpers for local real-boundary tests."""

    def log_message(self, format: str, *args: object) -> None:
        del format, args

    def read_json(self) -> Any:
        length = int(self.headers.get("Content-Length", "0") or 0)
        return json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

    def send_bytes(self, code: int, body: bytes, content_type: str = "text/plain", *, headers: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, code: int, payload: Any, *, headers: dict[str, str] | None = None) -> None:
        self.send_bytes(code, json.dumps(payload).encode("utf-8"), content_type="application/json", headers=headers)


def serve_http(handler_cls: type[BaseHTTPRequestHandler], case: unittest.TestCase | None = None) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    if case is not None:
        case.addCleanup(srv.server_close)
        case.addCleanup(srv.shutdown)
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


@contextmanager
def json_server(handler_fn: Callable[[str, str], tuple[int, Any]]) -> Iterator[str]:
    class _Handler(JsonHandler):
        def do_GET(self) -> None:
            status, payload = handler_fn(self.path, str(self.headers.get("Authorization") or ""))
            self.send_json(status, payload)

        def do_POST(self) -> None:
            self.read_json()
            self.do_GET()

    srv, url = serve_http(_Handler)
    try:
        yield url
    finally:
        srv.shutdown()
        srv.server_close()


@dataclass(kw_only=True)
class StubGitHub:
    """Configurable GitHub client stub shared by gate-guard, budget, and routine-PR tests."""

    head_sha: str = "1" * 40
    base_sha: str = "b" * 40
    base_ref: str = "main"
    head_ref: str = "feat/test"
    head_repo: str = "sovereignworks/sov-workflow"
    base_repo: str = "sovereignworks/sov-workflow"
    pr_user: str = "sovworks-builder[bot]"
    title: str = "PR"
    body: str = ""
    state: str = "open"
    draft: bool = False
    merged: bool = False
    merge_commit_sha: str = ""
    mergeable: bool | None = True
    mergeable_state: str = "clean"
    labels: list[dict[str, str]] = field(default_factory=list)
    patches: list[dict[str, Any]] = field(default_factory=lambda: [{"filename": "src/app.py", "patch": "@@ -1 +1 @@"}])
    compare_files: list[dict[str, Any]] | None = None
    compare_map: dict[tuple[str, str], dict[str, Any]] | None = None
    compare_error: Exception | None = None
    reviews: list[dict[str, Any]] = field(default_factory=list)
    activities: list[dict[str, Any]] | Exception | None = None
    checks_by_sha: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    workflow_runs: list[dict[str, Any]] = field(default_factory=list)
    workflow_jobs: list[dict[str, Any]] = field(default_factory=list)
    rerun_error: Exception | None = None
    by_ref: dict[str, str | None] = field(default_factory=dict)
    commit_message: str = ""
    merge_base: str | None = None
    merge_error: HttpClientError | None = None
    merged_sha: str = "a" * 40
    token: str | None = None
    checks: list[dict[str, Any]] = field(default_factory=list, init=False)
    merge_calls: list[tuple[str, str, int, str, str]] = field(default_factory=list, init=False)
    compare_calls: list[tuple[str, str]] = field(default_factory=list, init=False)
    reruns: list[int] = field(default_factory=list, init=False)
    created_prs: list[dict[str, Any]] = field(default_factory=list, init=False)
    labels_added: list[tuple[int, list[str]]] = field(default_factory=list, init=False)

    def get_pr(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        del owner, repo
        return {
            "number": number, "state": self.state, "draft": self.draft, "title": self.title, "body": self.body,
            "merged": self.merged, "merge_commit_sha": self.merge_commit_sha, "mergeable": self.mergeable,
            "mergeable_state": self.mergeable_state, "labels": self.labels, "user": {"login": self.pr_user},
            "head": {"sha": self.head_sha, "ref": self.head_ref, "repo": {"full_name": self.head_repo}},
            "base": {"sha": self.base_sha, "ref": self.base_ref, "repo": {"full_name": self.base_repo}},
        }

    def list_pr_file_patches(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        del owner, repo, number
        return list(self.patches)

    def list_pr_files(self, owner: str, repo: str, number: int) -> list[str]:
        del owner, repo, number
        return [str(p["filename"]) for p in self.patches]

    def get_commit(self, owner: str, repo: str, sha: str) -> dict[str, Any]:
        del owner, repo
        return {"sha": sha, "commit": {"message": self.commit_message}}

    def compare_commits(self, owner: str, repo: str, base: str, head: str) -> list[dict[str, Any]]:
        del owner, repo
        self.compare_calls.append((base, head))
        if self.compare_error is not None:
            raise self.compare_error
        return list(self.patches if self.compare_files is None else self.compare_files)

    def compare_commits_meta(self, owner: str, repo: str, base: str, head: str) -> dict[str, Any]:
        if self.compare_map is not None:
            self.compare_calls.append((base, head))
            return dict(self.compare_map[(base, head)])
        return {"status": "ahead", "merge_base_sha": base, "files": self.compare_commits(owner, repo, base, head)}

    def list_workflow_runs_for_sha(self, owner: str, repo: str, sha: str) -> list[dict[str, Any]]:
        del owner, repo, sha
        return list(self.workflow_runs)

    def list_workflow_run_jobs(self, owner: str, repo: str, run_id: int) -> list[dict[str, Any]]:
        del owner, repo, run_id
        return list(self.workflow_jobs)

    def rerun_failed_jobs(self, owner: str, repo: str, run_id: int) -> dict[str, Any]:
        del owner, repo
        if self.rerun_error is not None:
            raise self.rerun_error
        self.reruns.append(run_id)
        return {"ok": True}

    def create_pr(self, owner: str, repo: str, **kwargs: Any) -> dict[str, Any]:
        self.created_prs.append({"owner": owner, "repo": repo, **kwargs})
        return {"number": 42, "html_url": f"https://github.com/{owner}/{repo}/pull/42"}

    def add_labels(self, owner: str, repo: str, pr_number: int, labels: list[str]) -> None:
        del owner, repo
        self.labels_added.append((pr_number, list(labels)))

    def list_pr_reviews(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        del owner, repo, number
        return list(self.reviews)

    def list_repo_activities(self, owner: str, repo: str, *, ref: str = "", per_page: int = 30) -> list[dict[str, Any]]:
        del owner, repo, ref, per_page
        if isinstance(self.activities, Exception):
            raise self.activities
        return list(self.activities or [])

    def get_merge_base_sha(self, owner: str, repo: str, base: str, head: str) -> str | None:
        del owner, repo, base, head
        return self.merge_base

    def get_file_content(self, owner: str, repo: str, path: str, *, ref: str) -> str | None:
        del owner, repo, path
        return self.by_ref.get(ref)

    def list_check_runs(self, owner: str, repo: str, sha: str) -> list[dict[str, Any]]:
        del owner, repo
        return list(self.checks_by_sha.get(sha, []))

    def create_check_run(self, owner: str, repo: str, **kw: Any) -> dict[str, Any]:
        del owner, repo
        self.checks.append(kw)
        return {"id": len(self.checks)}

    def merge_pr(self, owner: str, repo: str, number: int, *, sha: str, method: str = "squash") -> dict[str, Any]:
        self.merge_calls.append((owner, repo, number, sha, method))
        if self.merge_error is not None:
            raise self.merge_error
        if sha != self.head_sha:
            raise HttpClientError(409, "Head branch was modified")
        self.merged, self.state, self.merge_commit_sha = True, "closed", self.merged_sha
        return {"merged": True, "sha": self.merged_sha}


class QueuedAgent:
    """Queued stub AgentClient supporting sequential responses/exceptions, get_call reconciliation, and health checks."""

    def __init__(self, responses: list[dict[str, Any] | Exception], *, get_calls: dict[str, list[dict[str, Any] | Exception]] | None = None, unhealthy: set[str] | None = None) -> None:
        self.responses, self.get_calls, self.unhealthy = list(responses), {k: list(v) for k, v in (get_calls or {}).items()}, set(unhealthy or ())
        self.dispatches: list[dict[str, Any]] = []
        self.reconciles: list[str] = []

    def is_family_healthy(self, family: str) -> bool:
        return family.strip().lower() not in self.unhealthy

    def _pop(self, items: list[dict[str, Any] | Exception]) -> dict[str, Any]:
        item = items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def get_call(self, call_id: str) -> dict[str, Any]:
        self.reconciles.append(call_id)
        return self._pop(self.get_calls[call_id])

    def call_and_wait(self, payload: dict[str, Any], *, on_call_created: Callable[[str], None] | None = None, **_kw: Any) -> dict[str, Any]:
        self.dispatches.append(dict(payload))
        item = self.responses.pop(0)
        if isinstance(item, tuple) and len(item) == 2 and callable(on_call_created):
            on_call_created(str(item[0]))
            item = item[1]
        if isinstance(item, Exception):
            raise item
        return item


class StaticAgent:
    """Stub AgentClient returning a static/JSON answer and recording prompts."""

    def __init__(self, answer_payload: dict[str, Any] | str, *, family: str = "anthropic", lane_key: str = "claude", call_id: str = "call-1") -> None:
        self.answer_payload, self.family, self.lane_key, self.call_id, self.prompts = answer_payload, family, lane_key, call_id, []

    def call_and_wait(self, payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        self.prompts.append(str(payload.get("prompt") or ""))
        ans = self.answer_payload if isinstance(self.answer_payload, str) else json.dumps(self.answer_payload)
        return {"id": self.call_id, "state": "done", "family": self.family, "lane_key": self.lane_key, "answer": ans}


class StubAgile:
    """Stub AgileClient dispatching rpc(op, **kwargs) from a static map and recording calls."""

    def __init__(self, responses: dict[str, Any] | None = None, *, default: Any = None) -> None:
        self.responses, self.default, self.calls = dict(responses or {}), ({"ok": True} if default is None else default), []

    def rpc(self, op: str, **kwargs: Any) -> Any:
        self.calls.append((op, dict(kwargs)))
        val = self.responses.get(op, self.default)
        return val(kwargs) if callable(val) else val
