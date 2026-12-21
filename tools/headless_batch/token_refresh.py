"""Auto-refreshing GitHub token client and interpreter preflight for headless batches."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sov_qa.http_util import GitHubClient, HttpClientError, load_token_file

DEFAULT_MAX_TOKEN_AGE_S = 2400.0
DEFAULT_REFRESH_CMD = ("sudo", "-n", "systemctl", "start", "sovworks-gh-app-refresh.service")
REPO_PACKAGE_MAP = {
    "sovereignworks/sov-workflow": "sov_workflow",
    "sovereignworks/sov-agile": "sov_agile",
    "sovereignworks/sov-agent": "sov_agent_lite",
    "sovereignworks/sov-control": "sov_control",
}


def default_refresh_tokens() -> None:
    """Invoke the authorized host GitHub App installation token refresh service."""
    proc = subprocess.run(
        DEFAULT_REFRESH_CMD,
        text=True,
        capture_output=True,
        check=False,
        timeout=30.0,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-400:]
        raise RuntimeError(f"gh_token_refresh_failed:rc={proc.returncode}:{detail}")


class RefreshingGitHubClient(GitHubClient):
    """GitHubClient that reloads rotating token files, refreshes before expiry, and recovers once on 401.

    Mutating requests never blindly retry after 401: if a reconcile callback is supplied it must
    inspect remote state and return ('done', data) to suppress duplicate writes, ('retry', None)
    to allow a single retry, or ('abort', reason) to stop.
    """

    def __init__(
        self,
        token_path: str | Path,
        api_base: str = "https://api.github.com",
        *,
        max_age_s: float = DEFAULT_MAX_TOKEN_AGE_S,
        refresh_fn: Callable[[], None] | None = None,
        clock_fn: Callable[[], float] = time.time,
        reconcile_fn: Callable[[str, str, dict | None, RefreshingGitHubClient], tuple[str, Any]] | None = None,
    ) -> None:
        self.token_path = Path(token_path)
        self.max_age_s = float(max_age_s)
        self.refresh_fn = default_refresh_tokens if refresh_fn is None else refresh_fn
        self.clock_fn = clock_fn
        self.reconcile_fn = reconcile_fn
        self._last_mtime: float = 0.0
        self.refresh_count: int = 0
        self.recovery_401_count: int = 0
        initial = load_token_file(self.token_path)
        self._last_mtime = float(os.lstat(self.token_path).st_mtime)
        super().__init__(initial, api_base=api_base)

    @property
    def token(self) -> str:
        self._reload_if_changed()
        return self._token

    @token.setter
    def token(self, value: str) -> None:
        self._token = value

    def _reload_if_changed(self) -> bool:
        try:
            mtime = float(os.lstat(self.token_path).st_mtime)
        except OSError:
            return False
        if mtime != self._last_mtime:
            new_tok = load_token_file(self.token_path)
            self._last_mtime = mtime
            changed = new_tok != self._token
            self._token = new_tok
            return changed
        return False

    def _token_age_s(self) -> float:
        return max(0.0, self.clock_fn() - self._last_mtime)

    def ensure_fresh(self, *, force_refresh: bool = False) -> bool:
        """Ensure token is reloaded from disk and refreshed proactively before expiry.

        Returns True if the in-memory token value changed.
        """
        old = self._token
        reloaded = self._reload_if_changed()
        if not force_refresh and self._token_age_s() < self.max_age_s:
            return reloaded
        if reloaded and not force_refresh and self._token_age_s() < self.max_age_s:
            return True
        if force_refresh and reloaded:
            # Disk already rotated ahead of our cached token; no external refresh needed yet.
            return True
        self.refresh_fn()
        self.refresh_count += 1
        self._reload_if_changed()
        return self._token != old

    def _recover_once_on_401(self) -> bool:
        """Reload or refresh once; return True only when a distinct token was obtained."""
        self.recovery_401_count += 1
        changed = self.ensure_fresh(force_refresh=True)
        return changed

    def _req(self, method: str, path: str, payload: dict | None = None, *, use_etag: bool = False):
        self.ensure_fresh()
        try:
            return super()._req(method, path, payload, use_etag=use_etag)
        except HttpClientError as exc:
            if exc.status != 401:
                raise
            changed = self._recover_once_on_401()
            if not changed:
                raise HttpClientError(401, f"http_401_unchanged_authority_after_refresh: {exc}") from None
            is_read = method.upper() in ("GET", "HEAD")
            if is_read:
                return super()._req(method, path, payload, use_etag=use_etag)
            if self.reconcile_fn is None:
                raise HttpClientError(401, f"http_401_mutation_requires_reconcile: {exc}") from None
            action, result = self.reconcile_fn(method.upper(), path, payload, self)
            if action == "done":
                return 200, result
            if action == "retry":
                return super()._req(method, path, payload, use_etag=False)
            raise HttpClientError(401, f"http_401_mutation_reconcile_abort:{result}") from None

    def _graphql(self, query: str, variables: dict) -> dict:
        self.ensure_fresh()
        try:
            return super()._graphql(query, variables)
        except HttpClientError as exc:
            if exc.status != 401:
                raise
            changed = self._recover_once_on_401()
            if not changed:
                raise HttpClientError(401, f"http_401_unchanged_authority_after_refresh: {exc}") from None
            is_mutation = "mutation" in query.lower()
            if not is_mutation:
                return super()._graphql(query, variables)
            raise HttpClientError(401, f"http_401_graphql_mutation_requires_reconcile: {exc}") from None


def reconcile_merge_on_401(
    method: str,
    path: str,
    payload: dict | None,
    client: RefreshingGitHubClient,
) -> tuple[str, Any]:
    """Check remote PR state before retrying a merge PUT after a 401 auth failure."""
    _ = payload
    parts = path.strip("/").split("/")
    if method == "PUT" and len(parts) == 6 and parts[0] == "repos" and parts[3] == "pulls" and parts[5] == "merge":
        owner, repo, pr_num = parts[1], parts[2], int(parts[4])
        pr = client.get_pr(owner, repo, pr_num)
        if pr.get("merged"):
            return "done", {"merged": True, "sha": pr.get("merge_commit_sha") or ""}
        if pr.get("state") == "open":
            return "retry", None
        return "abort", f"pr_not_open:{pr.get('state')}"
    return "abort", f"unreconciled_mutation:{method}:{path}"


def check_runner_python_preflight(
    repo: str,
    *,
    python_bin: str = "",
    executable: str = "",
    sov_qa_root: str = "",
    find_spec_fn: Callable[[str], Any] = importlib.util.find_spec,
) -> dict[str, Any]:
    """Detect when a batch runner's venv shadows a target repo package with an older install."""
    pkg = REPO_PACKAGE_MAP.get(repo)
    findings: list[str] = []
    origin = ""
    if pkg:
        spec = find_spec_fn(pkg)
        if spec is not None:
            origin = str(getattr(spec, "origin", "") or "")
            if not origin and getattr(spec, "submodule_search_locations", None):
                origin = str(next(iter(spec.submodule_search_locations)))
            if origin and python_bin and str(Path(python_bin).parent.parent) in str(Path(executable or "/usr/bin/python3")):
                findings.append(f"runner_python_shadows_target_package:{pkg}:{origin}")
    if sov_qa_root and not Path(sov_qa_root).is_dir():
        findings.append(f"missing_sov_qa_root:{sov_qa_root}")
    if findings:
        raise RuntimeError("runner_preflight_failed:" + ";".join(findings))
    return {"ok": True, "repo": repo, "target_package": pkg, "shadowed_origin": origin}
