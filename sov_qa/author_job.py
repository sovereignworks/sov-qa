"""SovWorks author + 3-round rework loop (stdlib-only, fail-closed)."""
from __future__ import annotations
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from .auto_merge_orchestrator import validate_sha40
from .pr_picker import REVIEW_APP_ID, REVIEW_CHECK_NAME
from .read_token import DEFAULT_AUTHOR_TOKEN_CMD, DEFAULT_READ_TOKEN_CMD, _base, _request, _scrub, _token, author_token, scoped_read_token
from .review_job import extract_author_call_id, resolve_author_family_from_broker

__all__ = ["AuthorJobError", "AgileClient", "MAX_REWORK_ROUNDS", "ALLOWLISTED_REPOS", "ALLOWED_REPOS", "apply_author_changes", "apply_author_response", "append_ledger_row", "build_author_prompt", "call_author_lane", "check_changed_paths", "commit_workspace", "count_rework_rounds", "create_commit", "evaluate_deadman_alerts", "extract_blocking_findings", "extract_payload_paths", "find_rework_candidates", "get_changed_paths", "main", "open_or_update_pr", "pick_next_stories", "prepare_workspace", "push_branch", "record_delivery", "run_author_job", "run_rework_cycle", "run_story_authoring", "select_next_story", "sync_merged_story", "update_pr_labels", "validate_agile_url", "write_prometheus_metrics"]

MAX_REWORK_ROUNDS = 3
ALLOWLISTED_REPOS = frozenset({"sov-agent", "sov-agile", "sov-canary", "sov-client", "sov-console", "sov-qa"})
ALLOWED_REPOS = ALLOWLISTED_REPOS
AUTO_LABEL = "sovworks-auto"
_DEFAULT_OWNER = "sovereignworks"
_CALL_ID_RE = re.compile(r"[0-9a-fA-F]{32}")
_STORY8_RE = re.compile(r"[0-9a-z_-]{4,16}")
_PROTECTED_COMPONENTS = frozenset({".github", ".sov-qa", "governance_pack", "review_pack", "rules"})
_FORBIDDEN_GIT_BASENAMES = frozenset({".gitattributes", ".gitmodules"})
_PROTECTED_FILES = frozenset({"sov_qa/review_job.py", "sov_qa/run_job.py", "sov_qa/author_job.py", "sov_qa/pr_picker.py"})
_MAX_JSON = 4 * 1024 * 1024

class AuthorJobError(RuntimeError):
    def __init__(self, code, *, step=None, detail=None):
        self.code = code
        self.error_code = code
        self.step = step or "unknown"
        self.detail = detail
        super().__init__(code)

def _fail(code, step="unknown"):
    raise AuthorJobError(code, step=step)

def _text(v):
    return v.strip() if isinstance(v, str) else ""

def _finite(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))

def _parse_ts(v):
    if _finite(v):
        return float(v)
    if isinstance(v, datetime):
        return v.timestamp()
    if isinstance(v, str) and v.strip():
        s = v.strip()
        try:
            return float(s)
        except Exception:
            pass
        try:
            d = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith("Z") else s)
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d.timestamp()
        except Exception:
            return None
    return None

def _now_iso():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def _repo_suffix(v):
    if not isinstance(v, str) or not v.strip() or any(c.isspace() for c in v):
        return None
    parts = v.strip().split("/")
    if len(parts) not in (1, 2) or any(p in {".", ".."} or re.fullmatch(r"[A-Za-z0-9_.-]+", p) is None for p in parts):
        return None
    if len(parts) == 2 and parts[0].lower() != _DEFAULT_OWNER:
        return None
    return parts[-1]

def _repos_match(a, b):
    if not isinstance(a, str) or not isinstance(b, str) or a.strip() != a or b.strip() != b or not a or not b:
        return False
    if a == b:
        return True
    pa, pb = a.split("/"), b.split("/")
    if len(pa) not in (1, 2) or len(pb) not in (1, 2):
        return False
    if any(re.fullmatch(r"[A-Za-z0-9_.-]+", p) is None for p in pa + pb):
        return False
    if len(pa) == 1 or len(pb) == 1:
        return pa[-1] == pb[-1]
    return False

def validate_agile_url(value, allowed_hosts=None):
    try:
        if not isinstance(value, str) or not value or value.strip() != value or any(ord(c) < 33 or ord(c) == 127 for c in value):
            raise ValueError
        p = urllib.parse.urlsplit(value)
        if p.username is not None or p.password is not None or p.query or p.fragment or not p.hostname:
            raise ValueError
        p.port
        host = p.hostname.lower()
        hosts = None
        if allowed_hosts is not None:
            hosts = {allowed_hosts.lower()} if isinstance(allowed_hosts, str) else {str(h).lower() for h in allowed_hosts}
            if host not in hosts:
                raise ValueError
        loopback = host in {"127.0.0.1", "localhost", "[REDACTED]"}
        if p.scheme == "https":
            pass
        elif p.scheme == "http" and loopback and (hosts is None or host in hosts):
            pass
        else:
            raise ValueError
        return value.rstrip("/")
    except Exception:
        raise AuthorJobError("invalid_agile_url", step="validate_args") from None

def _validate_agent_url(value):
    try:
        if not isinstance(value, str) or not value or value.strip() != value or any(ord(c) < 33 or ord(c) == 127 for c in value):
            raise ValueError
        p = urllib.parse.urlsplit(value)
        if p.username is not None or p.password is not None or p.query or p.fragment or not p.hostname:
            raise ValueError
        p.port
        loopback = p.hostname in {"127.0.0.1", "localhost", "[REDACTED]"}
        if p.scheme not in {"http", "https"} or (p.scheme == "http" and not loopback):
            raise ValueError
        return value.rstrip("/")
    except Exception:
        raise AuthorJobError("author_call_failed", step="call_author_lane") from None

def _http_json(method, url, *, token=None, payload=None, opener=None, timeout_s=30.0, headers=None, accepted=(200,), step="http"):
    response = None
    try:
        if not _finite(timeout_s) or float(timeout_s) <= 0:
            raise ValueError
        h = {"Accept": "application/json"}
        if token is not None:
            h["Authorization"] = "Bearer " + _token(token)
        if headers:
            h.update(headers)
        data = None
        if payload is not None:
            data = json.dumps(payload, allow_nan=False).encode("utf-8")
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=h, method=method)
        transport = opener
        if transport is None:
            transport = urllib.request.build_opener(_NoRedirect())
        try:
            if hasattr(transport, "open"):
                response = transport.open(req, timeout=float(timeout_s))
            elif callable(transport):
                try:
                    response = transport(req, timeout=float(timeout_s))
                except TypeError:
                    response = transport(req)
            else:
                raise ValueError
        except urllib.error.HTTPError as exc:
            response = exc
        if isinstance(response, dict):
            return 200, response
        status = response.getcode() if hasattr(response, "getcode") else getattr(response, "status", None)
        if isinstance(status, int) and 300 <= status < 400:
            raise AuthorJobError("http_request_failed", step=step, detail=f"redirect_refused: http_{status}")
        if status not in accepted:
            excerpt = response.read(512) if hasattr(response, "read") else b""
            if isinstance(excerpt, (bytes, bytearray)):
                excerpt = excerpt.decode("utf-8", errors="replace")
            excerpt = " ".join(excerpt.split()) if isinstance(excerpt, str) else ""
            detail = f"http_{status}: {excerpt}" if excerpt else f"http_{status}"
            raise AuthorJobError("http_request_failed", step=step, detail=_scrub(detail, token)[:300])
        body = response.read(_MAX_JSON + 1) if hasattr(response, "read") else b""
        if isinstance(body, (bytes, bytearray, str)) and len(body) > _MAX_JSON:
            raise AuthorJobError("http_request_failed", step=step, detail="response_too_large")
        if isinstance(body, (bytes, bytearray)):
            body = bytes(body).decode("utf-8")
        if body is None or body == "":
            return status, None
        return status, json.loads(body) if isinstance(body, str) else body
    except AuthorJobError:
        raise
    except json.JSONDecodeError:
        raise AuthorJobError("http_request_failed", step=step, detail="invalid_json_response") from None
    except Exception as exc:
        detail = _scrub(f"transport_error: {type(exc).__name__}", token)[:300]
        raise AuthorJobError("http_request_failed", step=step, detail=detail) from None
    finally:
        if response is not None and hasattr(response, "close"):
            try:
                response.close()
            except Exception:
                pass

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect_refused", headers, fp)

AGILE_STORY_STATUSES = frozenset({"todo", "in_progress", "review", "accepted", "parked"})


class AgileClient:
    def __init__(self, base_url=None, token=None, *, agile_url=None, agile_token=None, opener=None, timeout_s=30.0, allowed_hosts=None):
        url = agile_url if agile_url is not None else base_url
        self.base_url = validate_agile_url(url, allowed_hosts=allowed_hosts)
        self.agile_url = self.base_url
        tok = agile_token if agile_token is not None else token
        if tok is not None:
            try:
                _token(tok)
            except Exception:
                raise AuthorJobError("invalid_agile_token", step="validate_args") from None
        self._token_value = tok
        self.agile_token = tok
        self.opener = opener
        self.timeout_s = timeout_s
    def _request(self, method, path, payload=None, headers=None):
        try:
            return _http_json(method, self.base_url + path, token=self._token_value, payload=payload, opener=self.opener, timeout_s=self.timeout_s, headers=headers, accepted=(200, 201, 204), step="agile_api")[1]
        except AuthorJobError as exc:
            raise AuthorJobError("agile_request_failed", step="agile_api") from None
    @staticmethod
    def _story_id(story_id):
        if not isinstance(story_id, str) or story_id.strip() in {".", ".."} or re.fullmatch(r"[A-Za-z0-9_.-]+", story_id.strip()) is None:
            raise AuthorJobError("invalid_story_id", step="validate_args")
        return story_id.strip()
    def list_ready_stories(self, label="sovworks-auto"):
        if not isinstance(label, str) or not label.strip():
            raise AuthorJobError("invalid_arguments", step="validate_args")
        q = urllib.parse.urlencode({"label": label, "status": "todo", "archived": "false"})
        data = self._request("GET", "/v1/backlog-stories/search?" + q)
        items = data
        if isinstance(data, dict):
            for k in ("stories", "items", "data", "results"):
                if isinstance(data.get(k), list):
                    items = data[k]
                    break
            else:
                items = []
        if not isinstance(items, list) or any(not isinstance(x, dict) for x in items):
            raise AuthorJobError("agile_request_failed", step="agile_api")
        return items
    def get_story(self, story_id):
        sid = self._story_id(story_id)
        data = self._request("GET", "/v1/backlog-stories/" + urllib.parse.quote(sid, safe=""))
        if not isinstance(data, dict):
            raise AuthorJobError("agile_request_failed", step="agile_api")
        return data
    def set_story_status(self, story_id, status, *, by="sovworks-author", reason=""):
        if status not in {"in_progress", "review", "parked"}:
            raise AuthorJobError("invalid_story_status", step="agile_api")
        if not isinstance(by, str) or not by.strip() or not isinstance(reason, str):
            raise AuthorJobError("invalid_arguments", step="validate_args")
        sid = self._story_id(story_id)
        data = self._request("PUT", "/v1/backlog-stories/" + urllib.parse.quote(sid, safe="") + "/status", payload={"status": status, "by": by, "reason": reason})
        return data if isinstance(data, dict) else {"ok": True, "story_id": sid, "status": status}
    def record_delivery(self, story_id, sha, *, deploy_report_id=None):
        sid = self._story_id(story_id)
        try:
            validate_sha40(sha)
        except Exception:
            raise AuthorJobError("invalid_sha", step="agile_api") from None
        payload = {"sha": sha}
        if deploy_report_id is not None:
            payload["deploy_report_id"] = deploy_report_id
        key = hashlib.sha256((sid + ":" + sha).encode("utf-8")).hexdigest()
        data = self._request("POST", "/v1/backlog-stories/" + urllib.parse.quote(sid, safe="") + "/delivery", payload=payload, headers={"Idempotency-Key": key})
        return data if isinstance(data, dict) else {"ok": True, "story_id": sid, "sha": sha}
    list_stories = list_ready_stories

def _story_labels(story):
    out = []
    if not isinstance(story, dict):
        return out
    raw = story.get("labels")
    if isinstance(raw, list):
        for x in raw:
            if isinstance(x, str):
                out.append(x)
            elif isinstance(x, dict) and isinstance(x.get("name"), str):
                out.append(x["name"])
    elif isinstance(raw, str):
        out.append(raw)
    return out

def _story_target_repo(story):
    if not isinstance(story, dict):
        return None
    for k in ("target_repo", "repo", "repository", "targetRepo"):
        v = story.get(k)
        if isinstance(v, str) and _repo_suffix(v):
            return _repo_suffix(v)
        if isinstance(v, dict):
            for kk in ("name", "full_name", "repo"):
                if isinstance(v.get(kk), str) and _repo_suffix(v[kk]):
                    return _repo_suffix(v[kk])
    for lab in _story_labels(story):
        if lab.startswith("repo:") and _repo_suffix(lab[5:]):
            return _repo_suffix(lab[5:])
    body = story.get("body") or story.get("description") or ""
    if isinstance(body, str):
        m = re.search(r"(?im)^\s*Repo:\s*([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)\s*$", body)
        if m and _repo_suffix(m.group(1)):
            return _repo_suffix(m.group(1))
    return None

def _pr_labels(pr):
    out = []
    raw = pr.get("labels") if isinstance(pr, dict) else None
    if isinstance(raw, list):
        for x in raw:
            if isinstance(x, str):
                out.append(x)
            elif isinstance(x, dict) and isinstance(x.get("name"), str):
                out.append(x["name"])
    return out

def _pr_head_ref(pr):
    head = pr.get("head") if isinstance(pr, dict) else None
    if isinstance(head, dict) and isinstance(head.get("ref"), str):
        return head["ref"]
    for k in ("head_ref", "head_branch", "branch"):
        if isinstance(pr.get(k), str):
            return pr[k]
    return None

def _pr_repo(pr, default=None):
    if isinstance(pr, dict):
        for k in ("repo", "target_repo", "repository"):
            if isinstance(pr.get(k), str) and _repo_suffix(pr[k]):
                return _repo_suffix(pr[k])
        base = pr.get("base")
        if isinstance(base, dict) and isinstance(base.get("repo"), dict) and isinstance(base["repo"].get("name"), str):
            return base["repo"]["name"]
    return default

def pick_next_stories(stories, open_prs=None, *, allowed_repos=None, repos=None, max_per_repo=1, max_in_flight_per_repo=None, max_total=2, max_in_flight_total=None):
    allow = set(allowed_repos if allowed_repos is not None else repos if repos is not None else ALLOWLISTED_REPOS)
    per = max_in_flight_per_repo if max_in_flight_per_repo is not None else max_per_repo
    total_cap = max_in_flight_total if max_in_flight_total is not None else max_total
    if not isinstance(stories, list) or type(per) is not int or per < 0 or type(total_cap) is not int or total_cap < 0:
        raise AuthorJobError("invalid_arguments", step="pick_next_stories")
    counts = {}
    total = 0
    for pr in (open_prs or []):
        if not isinstance(pr, dict) or pr.get("state", "open") != "open" or pr.get("draft"):
            continue
        if AUTO_LABEL not in _pr_labels(pr):
            continue
        ref = _pr_head_ref(pr)
        if ref is not None and not ref.startswith("sovworks/"):
            continue
        r = _pr_repo(pr)
        if r is None:
            continue
        counts[r] = counts.get(r, 0) + 1
        total += 1
    picked = []
    for story in stories:
        if not isinstance(story, dict):
            continue
        labels = _story_labels(story)
        if AUTO_LABEL not in labels or "needs-mark" in labels or "parked" in labels:
            continue
        status = story.get("status")
        if (status != "todo" or story.get("archived", False) is not False
                or story.get("archived_at") is not None):
            continue
        repo = _story_target_repo(story)
        if repo is None or repo not in allow:
            continue
        if counts.get(repo, 0) >= per or total >= total_cap:
            continue
        picked.append(story)
        counts[repo] = counts.get(repo, 0) + 1
        total += 1
    return picked

def select_next_story(stories, open_prs=None, **kw):
    picked = pick_next_stories(stories, open_prs, **kw)
    return picked[0] if picked else None

def _story8(story_id):
    if not isinstance(story_id, str) or not story_id.strip():
        raise AuthorJobError("invalid_story_id", step="prepare_workspace")
    s = story_id.strip().lower()
    if _STORY8_RE.fullmatch(s):
        return s
    cleaned = re.sub(r"[^0-9a-z_-]", "", s).strip("-_")
    if len(cleaned) > 16:
        cleaned = cleaned[:8]
    if _STORY8_RE.fullmatch(cleaned) is None:
        raise AuthorJobError("invalid_story_id", step="prepare_workspace")
    return cleaned

def _run_cmd(cmd, *, cwd=None, runner=None, env=None, timeout_s=120.0, step="git"):
    try:
        env_keys = ("HOME", "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TZ")
        eff_env = {key: os.environ[key] for key in env_keys if key in os.environ}
        eff_env["GIT_CONFIG_NOSYSTEM"] = "1"
        eff_env["GIT_TERMINAL_PROMPT"] = "0"
        if env is not None:
            eff_env.update(env)
        cmd_list = list(cmd)
        if cmd_list and cmd_list[0] == "git":
            hardening = (
                "core.hooksPath=" + os.devnull,
                "core.fsmonitor=false",
                "core.attributesFile=" + os.devnull,
                "filter.lfs.smudge=",
                "filter.lfs.clean=",
                "filter.lfs.process=",
            )
            args = cmd_list[1:]
            for setting in hardening:
                if args[:2] == ["-c", setting]:
                    del args[:2]
            flags = [arg for setting in hardening for arg in ("-c", setting)]
            cmd_list = ["git", *flags, *args]
        execute = subprocess.run if runner is None else runner
        result = execute(cmd_list, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout_s, check=False, shell=False, env=eff_env)
        if isinstance(result, int):
            rc, out = result, ""
        else:
            rc = getattr(result, "returncode", 0)
            out = getattr(result, "stdout", "") or ""
        if rc != 0:
            raise ValueError
        return out if isinstance(out, str) else ""
    except Exception:
        raise AuthorJobError("git_failed", step=step) from None

def prepare_workspace(mirror_root, repo, story_id, *, workspace_root=None, work_root=None, branch=None, rework=False, existing_branch=False, runner=None, base_ref="origin/main", timeout_s=120.0):
    repo_name = _repo_suffix(repo)
    if repo_name not in ALLOWLISTED_REPOS:
        raise AuthorJobError("invalid_repo", step="prepare_workspace")
    s8 = _story8(story_id)
    br = branch or ("sovworks/" + s8)
    if br == "main" or not br.startswith("sovworks/") or re.fullmatch(r"sovworks/[0-9a-z_-]{4,16}", br) is None:
        raise AuthorJobError("invalid_branch", step="prepare_workspace")
    root = Path(mirror_root)
    mirror = root / (repo_name + ".git")
    if not mirror.exists():
        mirror = root / repo_name
    if not mirror.exists():
        raise AuthorJobError("mirror_missing", step="prepare_workspace")
    ws_base = workspace_root or work_root
    if ws_base is not None:
        ws = Path(ws_base)
        if ws.name != repo_name + "-" + s8 and not str(ws).endswith(s8):
            ws = ws / (repo_name + "-" + s8)
    else:
        ws = Path(tempfile.mkdtemp(prefix="sovworks-" + repo_name + "-" + s8 + "-"))
        existed = True
        if existed:
            try:
                ws.rmdir()
            except Exception:
                pass
    if ws.exists() and any(ws.iterdir()):
        raise AuthorJobError("workspace_exists", step="prepare_workspace")
    ws.parent.mkdir(parents=True, exist_ok=True)
    git = ["git", "-c", "core.hooksPath=" + os.devnull]
    _run_cmd([*git, "clone", str(mirror), str(ws)], runner=runner, timeout_s=timeout_s, step="prepare_workspace")
    git_workspace = [*git, "-C", str(ws)]
    _run_cmd([*git_workspace, "fetch", "origin"], runner=runner, timeout_s=timeout_s, step="prepare_workspace")
    do_rework = bool(rework or existing_branch)
    if do_rework:
        _run_cmd([*git_workspace, "fetch", "origin", "+refs/heads/" + br + ":refs/remotes/origin/" + br], runner=runner, timeout_s=timeout_s, step="prepare_workspace")
        _run_cmd([*git_workspace, "checkout", "-B", br, "origin/" + br], runner=runner, timeout_s=timeout_s, step="prepare_workspace")
    else:
        _run_cmd([*git_workspace, "checkout", "-b", br, base_ref], runner=runner, timeout_s=timeout_s, step="prepare_workspace")
    return ws

def _contains_privacy_filtered_literal(text):
    patterns = (
        r"-----(?:BEGIN|END) [^\r\n]+?-----",
        r"(?i:\b[a-z][a-z0-9+.-]*://[^\s/:@'\"]+:[^\s/@'\"]+@)",
        r"(?i:\b(?:gh[pous]_|github_pat_|sk-|xox[bpas]-)[a-z0-9_-]+)",
        r"(?i:\bAKIA[0-9A-Z]{16}(?![0-9A-Z]))",
        r"(?i:\beyJ[a-z0-9_-]*\.[a-z0-9_-]+\.[a-z0-9_-]+)",
        r"(?i:\b(?:Basic|Bearer)\s+[A-Za-z0-9._~+/=-]{8,})",
        r"(?i:(?<![\w-])(?:[a-z0-9-]+\.)+ts\.net\b)",
    )
    if any(re.search(pattern, text) for pattern in patterns):
        return True
    for candidate in re.findall(r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\d|\.[0-9])", text):
        try:
            address = ipaddress.IPv4Address(candidate)
        except ValueError:
            continue
        a, b, _, _ = address.packed
        if (
            a == 10
            or (a == 172 and 16 <= b <= 31)
            or (a == 192 and b == 168)
            or (a == 100 and 64 <= b <= 127)
        ):
            return True
    for candidate in re.findall(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f]*:[0-9A-Fa-f:]+(?:\.[0-9]+){0,3}(?:%[\w.-]+)?\.?", text):
        try:
            address = ipaddress.IPv6Address(candidate.rstrip(".").split("%", 1)[0])
        except ValueError:
            continue
        if address.is_private or address.is_link_local:
            return True
    return False


def _collect_workspace_context(workspace, story, *, findings="", max_list_files=200, max_context_bytes=120_000, max_file_bytes=45_000):
    if workspace is None:
        return [], []
    ws = Path(workspace)
    try:
        if ws.is_symlink() or not ws.is_dir():
            return [], []
        root = ws.resolve()
    except (OSError, RuntimeError):
        return [], []
    ignored_dirs = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
    all_paths = []
    for directory, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        parent = Path(directory)
        dirnames[:] = sorted(name for name in dirnames if not name.startswith(".") and name not in ignored_dirs and not (parent / name).is_symlink())
        for name in filenames:
            path = parent / name
            try:
                if not path.is_symlink() and path.is_file() and path.resolve().is_relative_to(root):
                    rel = path.relative_to(root).as_posix()
                    if not _contains_privacy_filtered_literal(rel):
                        all_paths.append(rel)
            except (OSError, RuntimeError):
                continue
    all_paths.sort()
    file_list = all_paths[:max_list_files]
    if len(all_paths) > max_list_files:
        file_list.append(f"... (+{len(all_paths) - max_list_files} more)")

    fields = ("title", "body", "description", "acceptance_criteria", "acceptanceCriteria")
    story_blob = "\n".join([*(str(story.get(field) or "") for field in fields), findings])
    stopwords = set("the and for with that this from when only never even every other all are not can will should must into their them then than also each both more some have has been does done use using used add new one two".split())
    tokens = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", story_blob.lower())) - stopwords
    extensions = {".py", ".toml", ".sql", ".json", ".yml", ".yaml", ".md"}
    protected = {"credentials", "credential", "secrets", "secret", "id_rsa", "id_ed25519"}
    candidates = []
    for rel in all_paths:
        path = root / rel
        name = path.name.lower()
        suffix = path.suffix.lower()
        if (suffix not in extensions or rel == "sov-program.toml" or rel.startswith(".github/")
                or name.startswith((".", "credentials.", "secrets.")) or path.stem.lower() in protected):
            continue
        try:
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
                continue
            if not 0 < path.stat().st_size <= max_file_bytes:
                continue
            with path.open("rb") as source:
                raw = source.read(max_file_bytes + 1)
            if not raw or len(raw) > max_file_bytes or b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="strict")
        except (OSError, RuntimeError, UnicodeError):
            continue
        is_test = rel.startswith("tests/")
        lower_rel, lower_text = rel.lower(), text.lower()
        path_hits = sum(token in lower_rel for token in tokens)
        content_hits = sum(token in lower_text for token in tokens)
        score = 20 * path_hits + (1 if is_test else 3) * content_hits
        if not is_test and suffix == ".py" and content_hits:
            score += 2
        if _contains_privacy_filtered_literal(text):
            block = f"--- {rel} [omitted: contains privacy-filtered literal] ---"
        else:
            block = f"--- {rel} ---\n{text}\n--- end {rel} ---"
        block_bytes = len(block.encode("utf-8"))
        if block_bytes > max_context_bytes:
            continue
        candidates.append((score, is_test, rel, len(raw), block, block_bytes))

    matched = any(candidate[0] > 0 for candidate in candidates)
    if matched:
        candidates = [item for item in candidates if item[0] > 0]
        candidates.sort(key=lambda candidate: (-candidate[0], candidate[1], candidate[2]))
    else:
        candidates = [item for item in candidates if not item[1] and item[2].lower().endswith(".py")]
        candidates.sort(key=lambda candidate: (candidate[3], candidate[2]))
    excerpts = []
    remaining = max_context_bytes

    def pack(batch, reserve=0):
        nonlocal remaining
        unpacked = []
        for index, candidate in enumerate(batch):
            _, _, _, _, block, block_bytes = candidate
            cost = block_bytes + bool(excerpts)
            if cost <= remaining - reserve:
                excerpts.append(block)
                remaining -= cost
            else:
                unpacked.append(candidate)
            if remaining < 256:
                unpacked.extend(batch[index + 1:])
                break
        return unpacked

    if matched:
        prod_candidates = [c for c in candidates if not c[1]]
        test_candidates = [c for c in candidates if c[1]]
        if test_candidates and max_context_bytes >= 1024:
            test_reserve = min(35_000, max_context_bytes // 3)
            unpacked_prod = pack(prod_candidates, reserve=test_reserve)
            pack(test_candidates)
            if remaining >= 256:
                pack(unpacked_prod)
            return file_list, excerpts
    pack(candidates)
    return file_list, excerpts


def build_author_prompt(story, *, repo=None, sov_program_toml=None, workspace=None, blocking_findings=None, previous_check_summary=None, rework_findings=None, check_summary=None):
    if not isinstance(story, dict):
        raise AuthorJobError("invalid_story", step="build_author_prompt")
    toml_text = ""
    if isinstance(sov_program_toml, str):
        toml_text = sov_program_toml
    elif sov_program_toml is not None:
        try:
            toml_text = Path(sov_program_toml).read_text(encoding="utf-8")
        except Exception:
            toml_text = ""
    if not toml_text and workspace is not None:
        p = Path(workspace) / "sov-program.toml"
        if p.is_file() and not p.is_symlink():
            try:
                toml_text = p.read_text(encoding="utf-8")
            except Exception:
                toml_text = ""
    ac = story.get("acceptance_criteria") or story.get("acceptanceCriteria") or ""
    if isinstance(ac, (list, tuple)):
        ac_text = "\n".join("- " + str(x) for x in ac)
    else:
        ac_text = str(ac)
    findings = blocking_findings or rework_findings or ""
    prev = previous_check_summary or check_summary or ""
    parts = ["You are the SovWorks code_author lane. Implement exactly this story.", "Story-Id: " + str(story.get("id", "")), "Title: " + str(story.get("title", "")), "Target-Repo: " + str(repo or _story_target_repo(story) or ""), "Body:", str(story.get("body") or story.get("description") or ""), "Acceptance criteria:", ac_text, "Repo sov-program.toml:", toml_text, "Test hygiene rules: tests first; use Python stdlib unittest.TestCase (discovered by python3 -m unittest discover -s tests; never import pytest); assertions on exact error codes and exact errors; no sleeps; no fixed ports; no hardcoded /tmp paths; use temporary directories and ephemeral ports.", "Output ONLY the JSON object (no leading prose, no markdown fences): {\"files\": {rel: content}, \"edits\": {rel: [{\"old\": ..., \"new\": ...}]}, \"summary\": \"...\"}. Do not commit, push, or open a PR; the job does that."]
    if findings:
        parts += ["Blocking findings (rework, same author family, same branch):", str(findings)]
    if prev:
        parts += ["Previous check-run summary:", str(prev)]
    file_list, excerpts = _collect_workspace_context(workspace, story, findings=str(findings))
    if file_list:
        parts += ["Repo files:", "\n".join(file_list)]
        if excerpts:
            parts += ["Repo source excerpts (use these directly; do not run shell commands to dump files):", "\n".join(excerpts)]
    return "\n".join(parts)

def _broker_json(method, url, token, *, payload=None, opener=None, timeout_s=30.0, accepted=(200, 201)):
    try:
        return _http_json(method, url, token=token, payload=payload, opener=opener, timeout_s=timeout_s, accepted=accepted, step="call_author_lane")
    except AuthorJobError as exc:
        raise AuthorJobError("author_call_failed", step="call_author_lane", detail=_scrub(exc.detail, token)) from None

def _unwrap_payload(data):
    cur = data
    for _ in range(4):
        if isinstance(cur, str):
            try:
                cur = json.loads(cur)
            except json.JSONDecodeError:
                cleaned = "\n".join(line for line in cur.splitlines() if not line.lstrip().startswith("```"))
                decoder = json.JSONDecoder()
                payload = cur
                for match in re.finditer(r"\{", cleaned):
                    try:
                        candidate, _ = decoder.raw_decode(cleaned, match.start())
                    except json.JSONDecodeError:
                        continue
                    if isinstance(candidate, dict) and ("files" in candidate or "edits" in candidate):
                        payload = candidate
                return payload
            continue
        if isinstance(cur, dict):
            if "files" in cur or "edits" in cur:
                return cur
            hit = None
            for k in ("answer", "result", "output", "response", "author_result", "data", "payload"):
                if k in cur:
                    hit = cur[k]
                    break
            if hit is None:
                return cur
            cur = hit
            continue
        return cur
    return cur

def call_author_lane(agent_url, token=None, *, sov_agent_token=None, owner=_DEFAULT_OWNER, repo=None, target_repo=None, branch=None, story_id=None, prompt=None, author_family=None, family=None, deadline_s=600.0, timeout_s=30.0, opener=None, idempotency_key=None, poll_interval_s=2.0, max_polls=None):
    tok = sov_agent_token if sov_agent_token is not None else token
    try:
        base = _validate_agent_url(agent_url)
    except AuthorJobError as exc:
        raise AuthorJobError(exc.code, step=exc.step, detail="invalid_agent_url") from None
    try:
        _token(tok)
    except Exception:
        raise AuthorJobError("author_call_failed", step="call_author_lane", detail="invalid_broker_token") from None

    repo_suffix = _repo_suffix(repo) if repo else None
    trepo = target_repo or (owner + "/" + repo_suffix if repo_suffix else None)
    if not trepo or _repo_suffix(repo or trepo) is None or _repo_suffix(trepo) is None:
        raise AuthorJobError("author_call_failed", step="call_author_lane", detail="invalid_target_repo")
    if not branch:
        raise AuthorJobError("author_call_failed", step="call_author_lane", detail="missing_branch")
    if not story_id:
        raise AuthorJobError("author_call_failed", step="call_author_lane", detail="missing_story_id")
    if not isinstance(prompt, str):
        raise AuthorJobError("author_call_failed", step="call_author_lane", detail="invalid_prompt")

    fam = author_family or family
    select = {"review_tier": "top"}
    if fam:
        select["family"] = fam
    idem = idempotency_key or hashlib.sha256((str(story_id) + ":" + str(branch) + ":" + hashlib.sha256(prompt.encode("utf-8")).hexdigest()).encode("utf-8")).hexdigest()
    payload = {
        "prompt": prompt,
        "select": select,
        "input_tiers": ["external_ok"],
        "idempotency_key": idem,
        "wait_s": 0,
        "deadline_s": deadline_s,
        "target_repo": trepo,
        "target_branch": branch,
        "story_id": story_id,
    }
    deadline = time.monotonic() + deadline_s
    _, created = _broker_json("POST", base + "/v1/calls", tok, payload=payload, opener=opener, timeout_s=timeout_s, accepted=(200, 201, 202))
    if not isinstance(created, dict):
        raise AuthorJobError("author_call_failed", step="call_author_lane", detail="invalid_create_response")
    call_id = created.get("id") or created.get("call_id")
    if not isinstance(call_id, str) or not call_id.strip():
        raise AuthorJobError("author_call_failed", step="call_author_lane", detail="missing_call_id")
    call_id = call_id.strip()
    final = created
    state = final.get("state") or final.get("status")
    polls = 0
    while state not in ("done", "completed", "success", "succeeded"):
        if isinstance(state, str) and state in {"failed", "error", "cancelled", "canceled", "in_doubt"}:
            detail = f"call_state_{state}"
            error = final.get("error")
            if error:
                detail = f"{detail}: {_scrub(str(error).strip(), tok)}"
            raise AuthorJobError("author_call_failed", step="call_author_lane", detail=detail[:300])
        remaining = deadline - time.monotonic()
        if remaining <= 0 or (max_polls is not None and polls >= max_polls):
            raise AuthorJobError("author_call_failed", step="call_author_lane", detail="poll_timeout")
        if poll_interval_s:
            time.sleep(min(float(poll_interval_s), remaining))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AuthorJobError("author_call_failed", step="call_author_lane", detail="poll_timeout")
        polls += 1
        _, final = _broker_json("GET", base + "/v1/calls/" + urllib.parse.quote(call_id, safe="") + "?wait_s=0", tok, opener=opener, timeout_s=min(timeout_s, remaining), accepted=(200, 202))
        if not isinstance(final, dict):
            raise AuthorJobError("author_call_failed", step="call_author_lane", detail="invalid_poll_response")
        state = final.get("state") or final.get("status")

    _, att = _broker_json("GET", base + "/v1/calls/" + urllib.parse.quote(call_id, safe="") + "/attestation", tok, opener=opener, timeout_s=timeout_s, accepted=(200,))
    if not isinstance(att, dict):
        raise AuthorJobError("author_attestation_failed", step="call_author_lane", detail="invalid_attestation_response")
    att_id = att.get("id") or att.get("call_id")
    att_family = att.get("family") or att.get("author_family")
    if not isinstance(att_id, str) or _CALL_ID_RE.fullmatch(att_id.strip()) is None or not isinstance(att_family, str) or not att_family.strip():
        raise AuthorJobError("author_attestation_failed", step="call_author_lane", detail="invalid_attestation_identity")
    if att.get("state") != "done" or att.get("caller") != "sovworks-author" or (fam is not None and att_family.strip() != fam):
        raise AuthorJobError("author_attestation_failed", step="call_author_lane", detail="invalid_attestation_state_caller_or_family")
    if _CALL_ID_RE.fullmatch(call_id) is None or att_id.strip().lower() != call_id.lower():
        raise AuthorJobError("author_attestation_failed", step="call_author_lane", detail="attestation_call_id_mismatch")
    if att.get("target_repo") is not None and not _repos_match(trepo, att.get("target_repo")):
        raise AuthorJobError("author_attestation_failed", step="call_author_lane", detail="attestation_repo_mismatch")
    if att.get("target_repo") is None or att.get("target_branch") is None or att.get("story_id") is None:
        raise AuthorJobError("author_attestation_failed", step="call_author_lane", detail="missing_attestation_target_or_story")
    if att.get("target_branch") != branch or str(att.get("story_id")) != str(story_id):
        raise AuthorJobError("author_attestation_failed", step="call_author_lane", detail="attestation_branch_or_story_mismatch")
    result_payload = _unwrap_payload(final)
    return {"ok": True, "call_id": att_id.strip(), "id": att_id.strip(), "author_call_id": att_id.strip(), "family": att_family.strip(), "author_family": att_family.strip(), "attestation": att, "response": result_payload, "result": result_payload, "files": result_payload.get("files", {}) if isinstance(result_payload, dict) else {}, "edits": result_payload.get("edits", {}) if isinstance(result_payload, dict) else {}, "summary": result_payload.get("summary", "") if isinstance(result_payload, dict) else "", "state": "done"}

def _safe_rel_path(workspace, rel):
    if not isinstance(rel, str) or not rel or rel.strip() != rel or "\\" in rel:
        raise AuthorJobError("invalid_author_path", step="apply_author_changes")
    if os.path.isabs(rel):
        raise AuthorJobError("invalid_author_path", step="apply_author_changes")
    parts = rel.split("/")
    if parts[-1].casefold() in _FORBIDDEN_GIT_BASENAMES:
        raise AuthorJobError("invalid_author_path", step="apply_author_changes")
    if any(p.lower() in {"", ".", "..", ".git"} or "\x00" in p for p in parts):
        raise AuthorJobError("invalid_author_path", step="apply_author_changes")
    root = Path(workspace).resolve()
    cur = root
    for p in parts[:-1]:
        cur = cur / p
        if cur.is_symlink():
            raise AuthorJobError("invalid_author_path", step="apply_author_changes")
    target = root.joinpath(*parts)
    if target.is_symlink():
        raise AuthorJobError("invalid_author_path", step="apply_author_changes")
    try:
        target.resolve().relative_to(root)
    except Exception:
        raise AuthorJobError("invalid_author_path", step="apply_author_changes") from None
    return target

def _payload_changes(payload):
    data = _unwrap_payload(payload)
    if not isinstance(data, dict):
        raise AuthorJobError("invalid_author_response", step="apply_author_changes")
    files = data.get("files", {})
    edits = data.get("edits", {})
    if not isinstance(files, dict) or not isinstance(edits, dict):
        raise AuthorJobError("invalid_author_response", step="apply_author_changes")
    return files, edits


def extract_payload_paths(payload) -> list[str]:
    files, edits = _payload_changes(payload)
    return list(dict.fromkeys([*files, *edits]))


def apply_author_changes(workspace, payload):
    files, edits = _payload_changes(payload)
    root = Path(workspace)
    if not root.is_dir():
        raise AuthorJobError("invalid_author_response", step="apply_author_changes")
    targets = {rel: _safe_rel_path(root, rel) for rel in dict.fromkeys([*files, *edits])}
    pending = {}
    for rel, content in files.items():
        if not isinstance(content, str):
            raise AuthorJobError("invalid_author_response", step="apply_author_changes")
        pending[rel] = content
    for rel, ops in edits.items():
        if not isinstance(ops, list):
            raise AuthorJobError("invalid_author_response", step="apply_author_changes")
        target = targets[rel]
        if rel in pending:
            text = pending[rel].replace("\r\n", "\n").replace("\r", "\n")
        elif target.is_file():
            text = target.read_text(encoding="utf-8")
        else:
            raise AuthorJobError("invalid_author_response", step="apply_author_changes")
        for op in ops:
            if not isinstance(op, dict) or not isinstance(op.get("old"), str) or not isinstance(op.get("new"), str) or text.count(op["old"]) != 1:
                raise AuthorJobError("invalid_author_response", step="apply_author_changes")
            text = text.replace(op["old"], op["new"], 1)
        pending[rel] = text
    for rel, content in pending.items():
        target = targets[rel]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return list(pending)

apply_author_response = apply_author_changes
apply_structured_response = apply_author_changes

def check_changed_paths(changed_paths, story=None, *, labels=None, story_labels=None, repo=None):
    if changed_paths is None or (isinstance(changed_paths, (list, tuple)) and len(changed_paths) == 0):
        raise AuthorJobError("empty_author_diff", step="check_changed_paths")
    if not isinstance(changed_paths, (list, tuple)):
        raise AuthorJobError("invalid_changed_paths", step="check_changed_paths")
    labs = list(labels or story_labels or (_story_labels(story) if isinstance(story, dict) else []))
    needs_mark = "needs-mark-merge" in labs
    repo_name = _repo_suffix(repo) if repo else None
    gate_code_allowed = "gate-code" in labs and (repo_name == "sov-qa" or "repo:sov-qa" in labs)
    out = []
    for raw in changed_paths:
        if not isinstance(raw, str) or not raw:
            raise AuthorJobError("protected_path_requires_mark_merge", step="check_changed_paths")
        norm = raw.replace("\\", "/")
        parts = norm.casefold().split("/")
        if parts[-1] in _FORBIDDEN_GIT_BASENAMES:
            raise AuthorJobError("invalid_author_path", step="check_changed_paths")
        if parts[:2] == [".github", "workflows"]:
            raise AuthorJobError("workflow_path_forbidden", step="check_changed_paths")
        if norm.startswith("/") or any(p in {"", ".", ".."} for p in parts):
            raise AuthorJobError("protected_path_requires_mark_merge", step="check_changed_paths")
        protected_dir = not _PROTECTED_COMPONENTS.isdisjoint(parts)
        gate_code = norm.startswith("sov_qa/") or norm in _PROTECTED_FILES
        if not needs_mark and (protected_dir or (gate_code and not gate_code_allowed)):
            raise AuthorJobError("protected_path_requires_mark_merge", step="check_changed_paths")
        out.append(norm)
    if not out:
        raise AuthorJobError("empty_author_diff", step="check_changed_paths")
    return out

def get_changed_paths(workspace, *, runner=None):
    out = _run_cmd(["git", "-C", str(workspace), "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all"], runner=runner, step="check_changed_paths")
    return [record[3:] for record in out.split("\x00") if record]

def create_commit(workspace, *, author_call_id, story_id, message=None, runner=None):
    if not isinstance(author_call_id, str) or _CALL_ID_RE.fullmatch(author_call_id.strip()) is None:
        raise AuthorJobError("invalid_author_call_id", step="create_commit")
    cid = author_call_id.strip()
    git_workspace = ["git", "-c", "core.hooksPath=" + os.devnull, "-C", str(workspace)]
    _run_cmd([*git_workspace, "add", "-A"], runner=runner, step="create_commit")
    subject = message or ("SovWorks author " + str(story_id))
    trailers = "Sov-Author-Call-Id: " + cid + "\nSov-Story-Id: " + str(story_id)
    _run_cmd([*git_workspace, "-c", "commit.gpgSign=false", "-c", "user.name=SovWorks Author", "-c", "user.email=sovworks-author@localhost", "commit", "-m", subject, "-m", trailers], runner=runner, step="create_commit")
    sha = _run_cmd(["git", "-C", str(workspace), "rev-parse", "HEAD"], runner=runner, step="create_commit").strip()
    return sha

commit_workspace = create_commit

def push_branch(workspace, owner, repo, branch, *, author_token_cmd=DEFAULT_AUTHOR_TOKEN_CMD, runner=None, token_runner=None, opener=None, api_base="https://api.github.com", allowed_hosts=None):
    repo_name = _repo_suffix(repo)
    if repo_name not in ALLOWLISTED_REPOS or not isinstance(owner, str) or re.fullmatch(r"[A-Za-z0-9-]+", owner) is None:
        raise AuthorJobError("invalid_target_repo", step="push_branch")
    if not isinstance(branch, str) or re.fullmatch(r"sovworks/[0-9a-z_-]{4,16}", branch) is None:
        raise AuthorJobError("invalid_branch", step="push_branch")
    import base64 as _b64
    with author_token(repo_name, helper_cmd=author_token_cmd, runner=token_runner, opener=opener, api_base=api_base, allowed_hosts=allowed_hosts) as tok:
        basic = _b64.b64encode(("x-access-token:" + tok).encode("utf-8")).decode("ascii")
        env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader", "GIT_CONFIG_VALUE_0": "Authorization: Basic " + basic}
        url = "https://github.com/" + owner + "/" + repo_name + ".git"
        _run_cmd(["git", "-c", "core.hooksPath=" + os.devnull, "-C", str(workspace), "-c", "http.followRedirects=false", "push", url, "HEAD:refs/heads/" + branch], runner=runner, env=env, step="push_branch")
    return True

def open_or_update_pr(owner, repo, branch, *, github_token, title, body, labels=None, base_branch="main", opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0):
    repo_name = _repo_suffix(repo)
    base = _base(api_base, allowed_hosts)
    head = urllib.parse.quote(owner + ":" + branch, safe="")
    _, _, existing = _request("GET", base + "/repos/" + owner + "/" + repo_name + "/pulls?state=open&head=" + head, github_token, opener=opener, timeout_s=timeout_s)
    pr_number = None
    result = None
    if isinstance(existing, list) and existing and isinstance(existing[0], dict):
        pr_number = existing[0].get("number")
        _, _, result = _request("PATCH", base + "/repos/" + owner + "/" + repo_name + "/pulls/" + str(pr_number), github_token, opener=opener, timeout_s=timeout_s, payload={"title": title, "body": body}, accepted=(200,))
    else:
        _, _, result = _request("POST", base + "/repos/" + owner + "/" + repo_name + "/pulls", github_token, opener=opener, timeout_s=timeout_s, payload={"title": title, "head": branch, "base": base_branch, "body": body}, accepted=(201,))
        if isinstance(result, dict):
            pr_number = result.get("number")
    if type(pr_number) is not int or pr_number <= 0:
        raise AuthorJobError("pr_create_failed", step="open_pr")
    labs = list(labels or [])
    if labs:
        _request("POST", base + "/repos/" + owner + "/" + repo_name + "/issues/" + str(pr_number) + "/labels", github_token, opener=opener, timeout_s=timeout_s, payload={"labels": labs}, accepted=(200, 201))
    return _scrub(result, github_token) if isinstance(result, dict) else {"number": pr_number}

def update_pr_labels(owner, repo, pr, *, add_labels=(), remove_labels=(), github_token, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0):
    repo_name = _repo_suffix(repo)
    base = _base(api_base, allowed_hosts)
    if add_labels:
        _request("POST", base + "/repos/" + owner + "/" + repo_name + "/issues/" + str(pr) + "/labels", github_token, opener=opener, timeout_s=timeout_s, payload={"labels": list(add_labels)}, accepted=(200, 201))
    for lab in remove_labels:
        _request("DELETE", base + "/repos/" + owner + "/" + repo_name + "/issues/" + str(pr) + "/labels/" + urllib.parse.quote(str(lab), safe=""), github_token, opener=opener, timeout_s=timeout_s, accepted=(200, 204))
    return True

def _update_pr_body(owner, repo, pr, body, *, github_token, opener=None, api_base="https://api.github.com", allowed_hosts=None):
    repo_name = _repo_suffix(repo)
    base = _base(api_base, allowed_hosts)
    _request("PATCH", base + "/repos/" + owner + "/" + repo_name + "/pulls/" + str(pr), github_token, opener=opener, payload={"body": body}, accepted=(200,))
    return True

def append_ledger_row(ledger_path, row):
    if ledger_path is None or not isinstance(row, dict):
        raise AuthorJobError("invalid_ledger_row", step="ledger")
    balanced = {"timestamp": row.get("timestamp") or _now_iso(), "action": row.get("action"), "story_id": row.get("story_id"), "repo": row.get("repo"), "branch": row.get("branch"), "pr": row.get("pr"), "head_sha": row.get("head_sha"), "author_call_id": row.get("author_call_id"), "author_family": row.get("author_family"), "rework_round": row.get("rework_round"), "review_check_id": row.get("review_check_id"), "verdict": row.get("verdict"), "merge_sha": row.get("merge_sha"), "deploy_report_id": row.get("deploy_report_id"), "error_code": row.get("error_code"), "ok": bool(row.get("ok"))}
    p = Path(ledger_path)
    if p.parent and str(p.parent):
        p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(balanced, allow_nan=False, sort_keys=True) + "\n")
    return balanced

def evaluate_deadman_alerts(*, now=None, last_run_ts=None, ready_stories_count=0, rework_stuck_stories=(), open_prs=(), **kw):
    if now is None:
        now = kw.get("now_ts") or time.time()
    now_f = _parse_ts(now)
    if now_f is None:
        raise AuthorJobError("invalid_arguments", step="deadman")
    ready = ready_stories_count if type(ready_stories_count) is int else kw.get("ready_count", 0)
    alerts = []
    last_f = _parse_ts(last_run_ts)
    if isinstance(ready, int) and ready > 0 and (last_f is None or now_f - last_f > 7200):
        alerts.append("author_job_stalled")
    stuck = rework_stuck_stories or kw.get("stuck_stories") or []
    if isinstance(stuck, (list, tuple, set)) and len(stuck) > 0:
        alerts.append("story_stuck_in_rework")
    for pr in (open_prs or []):
        age = None
        if isinstance(pr, dict):
            if _finite(pr.get("age_s")):
                age = float(pr["age_s"])
            elif _finite(pr.get("age_seconds")):
                age = float(pr["age_seconds"])
            else:
                created = _parse_ts(pr.get("created_at") or pr.get("created") or pr.get("opened_at"))
                if created is not None:
                    age = now_f - created
        elif _finite(pr):
            age = float(pr)
        if age is not None and age > 86400:
            alerts.append("pr_open_over_24h")
            break
    return alerts

def write_prometheus_metrics(metrics_path, stats):
    if metrics_path is None or not isinstance(stats, dict):
        raise AuthorJobError("invalid_metrics", step="metrics")
    lines = []
    for k in sorted(stats):
        v = stats[k]
        name = re.sub(r"[^a-zA-Z0-9_]", "_", str(k))
        if not name.startswith("sovworks_"):
            name = "sovworks_" + name
        if isinstance(v, bool):
            lines.append(name + " " + ("1" if v else "0"))
        elif _finite(v):
            lines.append(name + " " + repr(float(v)))
        elif isinstance(v, (list, tuple, set)):
            lines.append(name + " " + str(len(v)))
    alerts = evaluate_deadman_alerts(now=time.time(), last_run_ts=stats.get("last_run_ts"), ready_stories_count=stats.get("ready_stories_count", 0) if isinstance(stats.get("ready_stories_count", 0), int) else 0, rework_stuck_stories=stats.get("rework_stuck_stories", []), open_prs=stats.get("open_prs", [])) if stats else []
    lines.append("sovworks_active_alerts " + str(len(alerts)))
    p = Path(metrics_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=p.name + ".", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        os.replace(tmp, p)
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass
        raise AuthorJobError("metrics_write_failed", step="metrics") from None
    return p

def extract_blocking_findings(check_run):
    if not isinstance(check_run, dict):
        return ""
    out = check_run.get("output") if isinstance(check_run.get("output"), dict) else {}
    parts = []
    for k in ("summary", "text"):
        if isinstance(out.get(k), str) and out[k]:
            parts.append(out[k])
    return "\n".join(parts)

def _parse_body_field(body, names):
    if not isinstance(body, str):
        return None
    for line in body.splitlines():
        s = line.strip()
        for n in names:
            if s.lower().startswith(n.lower()) and ":" in s:
                v = s.split(":", 1)[1].strip().strip("`")
                if v:
                    return v
    return None

def parse_pr_story_id(body):
    return _parse_body_field(body, ("Story-Id", "Sov-Story-Id"))

def find_rework_candidates(owner, repo, prs, *, github_token=None, check_runs_by_sha=None, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=30.0, check_name=REVIEW_CHECK_NAME, review_app_id=REVIEW_APP_ID):
    from .pr_picker import _is_error_review_check

    out = []
    if not isinstance(prs, list):
        raise AuthorJobError("invalid_pr_response", step="find_rework")
    tok = github_token
    for pr in prs:
        if not isinstance(pr, dict) or pr.get("draft") or pr.get("state", "open") != "open":
            continue
        labs = _pr_labels(pr)
        if AUTO_LABEL not in labs or "needs-mark" in labs:
            continue
        ref = _pr_head_ref(pr)
        if ref is not None and not ref.startswith("sovworks/"):
            continue
        head = pr.get("head") if isinstance(pr.get("head"), dict) else {}
        head_sha = head.get("sha") or pr.get("head_sha")
        runs = []
        if isinstance(check_runs_by_sha, dict):
            runs = check_runs_by_sha.get(head_sha) or []
        elif isinstance(check_runs_by_sha, list):
            runs = check_runs_by_sha
        elif tok and head_sha:
            base = _base(api_base, allowed_hosts)
            _, _, data = _request("GET", base + "/repos/" + owner + "/" + _repo_suffix(repo) + "/commits/" + str(head_sha) + "/check-runs?per_page=100", tok, opener=opener, timeout_s=timeout_s)
            runs = data.get("check_runs", []) if isinstance(data, dict) else []
        latest = None
        latest_key = None
        for c in runs if isinstance(runs, list) else []:
            if not isinstance(c, dict) or c.get("name") != check_name:
                continue
            app = c.get("app") if isinstance(c.get("app"), dict) else {}
            if type(app.get("id")) is not int or app["id"] != review_app_id:
                continue
            if not head_sha or c.get("head_sha") != head_sha:
                continue
            key = (c.get("id") if type(c.get("id")) is int else 0, c.get("started_at") or "")
            if latest is None or key > latest_key:
                latest, latest_key = c, key
        if latest is None or latest.get("status") != "completed" or latest.get("conclusion") != "failure":
            continue
        if _is_error_review_check(latest, check_name=check_name):
            continue
        body = pr.get("body") or ""
        out.append({"owner": owner, "repo": repo, "pr": pr.get("number"), "head_sha": head_sha, "branch": ref, "story_id": parse_pr_story_id(body), "author_call_id": _parse_body_field(body, ("Sov-Author-Call-Id",)), "blocking_findings": extract_blocking_findings(latest), "review_check_id": latest.get("id"), "check_run": latest, "pr_data": pr})
    return out


def count_rework_rounds(ledger_path=None, *, repo=None, pr=None, story_id=None, commits=None, ledger_rows=None):
    if isinstance(commits, (list, tuple)):
        n = 0
        for c in commits:
            txt = c if isinstance(c, str) else (c.get("message", "") if isinstance(c, dict) else "")
            if isinstance(txt, str) and "sov-author-call-id:" in txt.lower():
                n += 1
        return max(0, n - 1)
    rows = ledger_rows
    if rows is None and ledger_path is not None:
        rows = []
        p = Path(ledger_path)
        if p.is_file():
            for line in p.read_text(encoding="utf-8").splitlines():
                try:
                    r = json.loads(line)
                except Exception:
                    continue
                if isinstance(r, dict):
                    rows.append(r)
    count = 0
    for r in rows or []:
        if repo is not None and r.get("repo") not in (None, repo, _repo_suffix(repo)):
            continue
        if pr is not None and r.get("pr") not in (None, pr):
            continue
        if story_id is not None and r.get("story_id") not in (None, story_id):
            continue
        if r.get("action") in {"rework", "rework_dispatched", "author_rework", "reworked"}:
            count += 1
        elif isinstance(r.get("rework_round"), int) and r["rework_round"] > count and r.get("action") not in {"authored", "author"}:
            count = r["rework_round"]
    return count

count_rework_rounds_from_ledger = count_rework_rounds

def _call_author_fn(fn, ctx):
    try:
        return fn(ctx)
    except TypeError:
        pass
    try:
        return fn(prompt=ctx["prompt"], workspace=ctx["workspace"], author_family=ctx.get("author_family"), branch=ctx["branch"], story_id=ctx["story_id"], repo=ctx["repo"], owner=ctx["owner"])
    except TypeError:
        return fn(ctx["prompt"])

def _normalize_lane_result(res, fallback_family=None):
    if not isinstance(res, dict):
        raise AuthorJobError("author_call_failed", step="call_author_lane")
    payload = _unwrap_payload(res)
    cid = res.get("author_call_id") or res.get("call_id") or res.get("id") or (payload.get("author_call_id") if isinstance(payload, dict) else None)
    fam = res.get("author_family") or res.get("family") or fallback_family or (res.get("attestation", {}).get("family") if isinstance(res.get("attestation"), dict) else None)
    return cid, fam, payload

def run_story_authoring(story, *, owner=_DEFAULT_OWNER, repo=None, agile_client=None, agent_url=None, sov_agent_token=None, agent_opener=None, mirror_root=None, workspace_root=None, author_token_cmd=DEFAULT_AUTHOR_TOKEN_CMD, github_opener=None, api_base="https://api.github.com", allowed_hosts=None, ledger_path=None, deadline_s=600.0, author_call_fn=None, runner=None, dry_run=False, rehearsal: bool = False):
    if dry_run and rehearsal:
        raise AuthorJobError("invalid_arguments", step="validate_args")
    if not isinstance(story, dict):
        raise AuthorJobError("invalid_story", step="author_story")
    story_id = story.get("id") or story.get("story_id")
    repo_name = repo or _story_target_repo(story)
    if repo_name:
        repo_name = _repo_suffix(repo_name)
    if not story_id or repo_name not in ALLOWLISTED_REPOS:
        raise AuthorJobError("invalid_target_repo", step="author_story")
    s8 = _story8(str(story_id))
    branch = "sovworks/" + s8
    if dry_run:
        return {"ok": True, "dry_run": True, "action": "would_author", "story_id": story_id, "repo": repo_name, "branch": branch, "pr": None}
    if mirror_root is None:
        raise AuthorJobError("workspace_failed", step="prepare_workspace")
    if agile_client is not None and not story.get("body") and not story.get("description") and not story.get("acceptance_criteria"):
        detail = agile_client.get_story(str(story_id))
        merged_story = {**detail, **story}
        if "labels" in detail and "labels" in story:
            labels = []
            for source in (detail, story):
                source_labels = source.get("labels") or []
                if isinstance(source_labels, str):
                    source_labels = [source_labels]
                for label in source_labels:
                    if label not in labels:
                        labels.append(label)
            merged_story["labels"] = labels
        story = merged_story
    from contextlib import ExitStack
    from tempfile import TemporaryDirectory

    with ExitStack() as cleanup:
        if rehearsal and workspace_root is None:
            workspace_root = cleanup.enter_context(TemporaryDirectory(prefix="sov-author-workspace-"))
        ws = prepare_workspace(mirror_root, repo_name, str(story_id), workspace_root=workspace_root, runner=runner)
        prompt = build_author_prompt(story, repo=repo_name, workspace=ws)
        if author_call_fn is not None:
            res = _call_author_fn(author_call_fn, {"prompt": prompt, "workspace": str(ws), "author_family": None, "branch": branch, "story_id": story_id, "repo": repo_name, "owner": owner})
        else:
            if not agent_url or not sov_agent_token:
                raise AuthorJobError("author_call_failed", step="call_author_lane")
            res = call_author_lane(agent_url, sov_agent_token=sov_agent_token, owner=owner, repo=repo_name, branch=branch, story_id=str(story_id), prompt=prompt, deadline_s=deadline_s, opener=agent_opener)
        cid, fam, payload = _normalize_lane_result(res)
        if not isinstance(cid, str) or _CALL_ID_RE.fullmatch(cid.strip()) is None:
            raise AuthorJobError("invalid_author_call_id", step="call_author_lane")
        check_changed_paths(extract_payload_paths(payload), story=story, repo=repo_name)
        apply_author_changes(ws, payload)
        changed_paths = get_changed_paths(ws, runner=runner)
        check_changed_paths(changed_paths, story=story, repo=repo_name)
        head_sha = create_commit(ws, author_call_id=cid, story_id=str(story_id), runner=runner)
        if rehearsal:
            bare_dir = cleanup.enter_context(TemporaryDirectory(prefix="sov-author-bare-"))
            git = ["git", "-c", "core.hooksPath=" + os.devnull]
            _run_cmd([*git, "init", "--bare", bare_dir], runner=runner, step="push_branch")
            _run_cmd([*git, "-C", str(ws), "push", bare_dir, "HEAD:refs/heads/" + branch], runner=runner, step="push_branch")
            return {"ok": True, "rehearsal": True, "action": "rehearsed", "story_id": story_id, "repo": repo_name, "branch": branch, "pr": None, "head_sha": head_sha, "author_call_id": cid, "author_family": fam, "changed_paths": changed_paths}
    push_branch(ws, owner, repo_name, branch, author_token_cmd=author_token_cmd, runner=runner, opener=github_opener, api_base=api_base, allowed_hosts=allowed_hosts)
    labs = ["needs-mark-merge"] if "needs-mark-merge" in _story_labels(story) else [AUTO_LABEL]
    title = _text(story.get("title")) or ("SovWorks " + str(story_id))
    body = title + "\n\nStory-Id: " + str(story_id) + "\nSov-Author-Call-Id: " + cid + "\nSov-Story-Id: " + str(story_id) + "\n"
    with author_token(repo_name, helper_cmd=author_token_cmd, opener=github_opener, api_base=api_base, allowed_hosts=allowed_hosts) as pr_tok:
        pr_res = open_or_update_pr(owner, repo_name, branch, github_token=pr_tok, title=title, body=body, labels=labs, opener=github_opener, api_base=api_base, allowed_hosts=allowed_hosts)
    pr_num = pr_res.get("number") if isinstance(pr_res, dict) else None
    if agile_client is not None:
        agile_client.set_story_status(str(story_id), "in_progress", by="sovworks-author", reason="author_pr_opened")
    row = None
    if ledger_path:
        row = append_ledger_row(ledger_path, {"action": "authored", "story_id": story_id, "repo": repo_name, "branch": branch, "pr": pr_num, "head_sha": head_sha, "author_call_id": cid, "author_family": fam, "rework_round": 0, "ok": True})
    return {"ok": True, "action": "authored", "story_id": story_id, "repo": repo_name, "branch": branch, "pr": pr_num, "head_sha": head_sha, "author_call_id": cid, "author_family": fam, "ledger_row": row}

def sync_merged_story(story_id, merge_sha=None, *, agile_client=None, deploy_report_id=None, pr_data=None, reason="merged"):
    data = pr_data
    if isinstance(story_id, dict):
        data = story_id
        story_id = parse_pr_story_id(data.get("body") or "") or data.get("story_id")
        merge_sha = merge_sha or data.get("merge_commit_sha") or data.get("merge_sha")
    if not story_id or not isinstance(story_id, str):
        raise AuthorJobError("invalid_story_id", step="sync_merged")
    try:
        validate_sha40(merge_sha)
    except Exception:
        raise AuthorJobError("invalid_merge_sha", step="sync_merged") from None
    if agile_client is None:
        raise AuthorJobError("agile_client_missing", step="sync_merged")
    agile_client.set_story_status(story_id, "review", by="sovworks-author", reason=reason)
    return {"ok": True, "action": "synced_merged_story", "story_id": story_id, "merge_sha": merge_sha, "deploy_report_id": None, "delivered": False, "delivery": None}

def _merge_main_if_behind(ws, *, base_ref="origin/main", runner=None, timeout_s=120.0):
    git = ["git", "-c", "core.hooksPath=" + os.devnull, "-C", str(ws)]
    try:
        behind_raw = _run_cmd(
            [*git, "rev-list", "--count", "HEAD.." + base_ref],
            runner=runner, timeout_s=timeout_s, step="prepare_workspace",
        )
    except AuthorJobError:
        return False
    count = behind_raw.strip()
    behind = int(count) if count.isascii() and count.isdigit() else 0
    if behind <= 0:
        return False
    try:
        _run_cmd(
            [*git, "-c", "user.name=sovworks-author",
             "-c", "user.email=sovworks-author@sovereignworks.local",
             "merge", "--no-edit", base_ref],
            runner=runner, timeout_s=timeout_s, step="prepare_workspace",
        )
    except AuthorJobError:
        try:
            _run_cmd([*git, "merge", "--abort"], runner=runner, timeout_s=30.0, step="prepare_workspace")
        except AuthorJobError:
            pass
        raise AuthorJobError("rework_merge_conflict", step="prepare_workspace") from None
    return True


def run_rework_cycle(owner=_DEFAULT_OWNER, repo=None, pr=None, *, pr_data=None, github_token=None, read_token=None, agile_client=None, agent_url=None, sov_agent_token=None, agent_opener=None, opener=None, github_opener=None, api_base="https://api.github.com", allowed_hosts=None, mirror_root=None, workspace_root=None, ledger_path=None, max_rework_rounds=MAX_REWORK_ROUNDS, author_call_fn=None, author_token_cmd=DEFAULT_AUTHOR_TOKEN_CMD, runner=None, dry_run=False, check_runs=None, story_id=None, author_family=None, blocking_findings=None, previous_check_summary=None, rework_rounds=None, head_sha=None, branch=None, deadline_s=600.0):
    if type(max_rework_rounds) is not int or not 0 <= max_rework_rounds <= MAX_REWORK_ROUNDS:
        raise AuthorJobError("invalid_arguments", step="rework")
    data = pr_data if isinstance(pr_data, dict) else {}
    if isinstance(pr, dict) and not data:
        data = pr
        pr = data.get("number")
    pr_num = pr if type(pr) is int else data.get("number")
    repo_name = _repo_suffix(repo or _pr_repo(data) or "")
    if repo_name not in ALLOWLISTED_REPOS or type(pr_num) is not int or pr_num <= 0:
        raise AuthorJobError("invalid_arguments", step="rework")
    labs = _pr_labels(data)
    if "needs-mark" in labs:
        return {"ok": True, "action": "skipped_needs_mark", "repo": repo_name, "pr": pr_num, "story_id": story_id}
    body = data.get("body") or ""
    sid = story_id or parse_pr_story_id(body) or data.get("story_id")
    recorded_ref = _pr_head_ref(data)
    head_ref = branch or recorded_ref
    if not isinstance(sid, str) or head_ref != "sovworks/" + _story8(sid) or (recorded_ref is not None and recorded_ref != head_ref):
        raise AuthorJobError("author_attestation_failed", step="rework")
    cur_head = head_sha or (data.get("head", {}).get("sha") if isinstance(data.get("head"), dict) else None) or data.get("head_sha")
    findings = blocking_findings
    review_check_id = None
    if findings is None and check_runs is not None:
        cands = find_rework_candidates(owner, repo_name, [dict(data, number=pr_num)], check_runs_by_sha={cur_head: check_runs} if cur_head else check_runs)
        if not cands:
            return {"ok": True, "action": "skipped_no_rework", "repo": repo_name, "pr": pr_num, "story_id": sid}
        findings = cands[0]["blocking_findings"]
        review_check_id = cands[0].get("review_check_id")
    if findings is None:
        findings = ""
    recorded_rounds = count_rework_rounds(ledger_path, repo=repo_name, pr=pr_num, story_id=sid)
    rounds = max(recorded_rounds, rework_rounds) if type(rework_rounds) is int else recorded_rounds
    orig_call = None
    if rounds >= max_rework_rounds:
        if not dry_run:
            with author_token(repo_name, helper_cmd=author_token_cmd, opener=opener or github_opener, api_base=api_base, allowed_hosts=allowed_hosts) as tok:
                update_pr_labels(owner, repo_name, pr_num, add_labels=("needs-mark",), remove_labels=(AUTO_LABEL,), github_token=tok, opener=opener or github_opener, api_base=api_base, allowed_hosts=allowed_hosts)
            if agile_client is not None and sid:
                agile_client.set_story_status(str(sid), "parked", by="sovworks-author", reason=str(findings)[:500])
            if ledger_path:
                append_ledger_row(ledger_path, {"action": "parked_max_rework", "story_id": sid, "repo": repo_name, "branch": head_ref, "pr": pr_num, "head_sha": cur_head, "author_call_id": orig_call, "author_family": author_family, "rework_round": rounds, "review_check_id": review_check_id, "verdict": "REWORK", "error_code": "max_rework_rounds", "ok": False})
        return {"ok": True, "action": "parked_max_rework", "repo": repo_name, "pr": pr_num, "story_id": sid, "rework_round": rounds, "review_check_id": review_check_id}
    if dry_run:
        return {"ok": True, "dry_run": True, "action": "would_rework", "repo": repo_name, "pr": pr_num, "story_id": sid, "branch": head_ref, "rework_round": rounds}
    if not sid or not head_ref or not head_ref.startswith("sovworks/"):
        raise AuthorJobError("author_attestation_failed", step="rework")
    if mirror_root is None:
        raise AuthorJobError("workspace_failed", step="prepare_workspace")
    ws = prepare_workspace(mirror_root, repo_name, str(sid), workspace_root=workspace_root, branch=head_ref, rework=True, runner=runner)
    commit_msg = _run_cmd(["git", "-C", str(ws), "log", "-1", "--format=%B"], runner=runner, step="rework")
    commit_call = extract_author_call_id(commit_msg)
    if commit_call is None:
        commit_msg = _run_cmd(
            ["git", "-C", str(ws), "log", "--first-parent", "--grep=Sov-Author-Call-Id:",
             "-n", "1", "--format=%B"],
            runner=runner, step="rework",
        )
        commit_call = extract_author_call_id(commit_msg)
    if not commit_call:
        raise AuthorJobError("author_attestation_failed", step="rework")
    orig_call = commit_call
    _merge_main_if_behind(ws, runner=runner)
    fam = author_family
    if fam is None and orig_call and agent_url and sov_agent_token:
        fam = resolve_author_family_from_broker(orig_call, agent_url=agent_url, sov_agent_token=sov_agent_token, opener=agent_opener)
    if not fam:
        raise AuthorJobError("author_attestation_failed", step="rework")
    story_stub = {"id": sid, "title": data.get("title", ""), "body": body}
    prompt = build_author_prompt(story_stub, repo=repo_name, workspace=ws, blocking_findings=findings, previous_check_summary=previous_check_summary or findings)
    if author_call_fn is not None:
        res = _call_author_fn(author_call_fn, {"prompt": prompt, "workspace": str(ws), "author_family": fam, "branch": head_ref, "story_id": sid, "repo": repo_name, "owner": owner})
        cid, fam2, payload = _normalize_lane_result(res, fallback_family=fam)
        if fam2 != fam:
            raise AuthorJobError("author_attestation_failed", step="rework")
    else:
        if not agent_url or not sov_agent_token:
            raise AuthorJobError("author_call_failed", step="call_author_lane")
        res = call_author_lane(agent_url, sov_agent_token=sov_agent_token, owner=owner, repo=repo_name, branch=head_ref, story_id=str(sid), prompt=prompt, author_family=fam, deadline_s=deadline_s, opener=agent_opener)
        cid, fam, payload = _normalize_lane_result(res, fallback_family=fam)
    if not isinstance(cid, str) or _CALL_ID_RE.fullmatch(cid.strip()) is None:
        raise AuthorJobError("invalid_author_call_id", step="call_author_lane")
    if isinstance(orig_call, str) and cid.strip().lower() == orig_call.strip().lower():
        raise AuthorJobError("author_attestation_failed", step="rework")
    check_changed_paths(extract_payload_paths(payload), labels=labs, repo=repo_name)
    apply_author_changes(ws, payload)
    check_changed_paths(get_changed_paths(ws, runner=runner), labels=labs, repo=repo_name)
    new_head = create_commit(ws, author_call_id=cid, story_id=str(sid), runner=runner)
    push_branch(ws, owner, repo_name, head_ref, author_token_cmd=author_token_cmd, runner=runner, opener=github_opener, api_base=api_base, allowed_hosts=allowed_hosts)
    with author_token(repo_name, helper_cmd=author_token_cmd, opener=opener or github_opener, api_base=api_base, allowed_hosts=allowed_hosts) as tok:
        if re.search(r"(?im)^Sov-Author-Call-Id:.*$", body):
            new_body = re.sub(r"(?im)^Sov-Author-Call-Id:.*$", "Sov-Author-Call-Id: " + cid, body)
        else:
            new_body = body + "\nSov-Author-Call-Id: " + cid + "\n"
        _update_pr_body(owner, repo_name, pr_num, new_body, github_token=tok, opener=opener or github_opener, api_base=api_base, allowed_hosts=allowed_hosts)
    if ledger_path:
        append_ledger_row(ledger_path, {"action": "rework", "story_id": sid, "repo": repo_name, "branch": head_ref, "pr": pr_num, "head_sha": new_head, "author_call_id": cid, "author_family": fam, "rework_round": rounds + 1, "review_check_id": review_check_id, "verdict": "REWORK", "ok": True})
    return {"ok": True, "action": "reworked", "repo": repo_name, "pr": pr_num, "story_id": sid, "branch": head_ref, "head_sha": new_head, "author_call_id": cid, "author_family": fam, "rework_round": rounds + 1, "review_check_id": review_check_id}

def run_author_job(*, owner=_DEFAULT_OWNER, repos=None, agile_client=None, agent_url=None, sov_agent_token=None, mirror_root=None, workspace_root=None, ledger_path=None, author_token_cmd=DEFAULT_AUTHOR_TOKEN_CMD, open_prs_by_repo=None, dry_run=False, rehearsal: bool = False, max_rework_rounds: int = MAX_REWORK_ROUNDS, **kw):
    if dry_run and rehearsal:
        raise AuthorJobError("invalid_arguments", step="validate_args")
    if type(max_rework_rounds) is not int or not 0 <= max_rework_rounds <= MAX_REWORK_ROUNDS:
        raise AuthorJobError("invalid_arguments", step="validate_args")
    repo_list = list(repos) if repos else sorted(ALLOWLISTED_REPOS)
    if agile_client is None:
        raise AuthorJobError("agile_client_missing", step="author_job")
    stories = agile_client.list_ready_stories(label=AUTO_LABEL)
    repo_list = list(dict.fromkeys(_repo_suffix(repo) for repo in repo_list))
    if any(repo not in ALLOWLISTED_REPOS for repo in repo_list) or not isinstance(owner, str) or re.fullmatch(r"[A-Za-z0-9-]+", owner) is None:
        raise AuthorJobError("invalid_target_repo", step="author_job")
    rework_candidates = []
    skipped_repos = []
    failed_repos = set()
    readable_repos = repo_list
    if open_prs_by_repo is None and rehearsal:
        open_prs_by_repo = {}
    if open_prs_by_repo is None and not dry_run:
        open_prs_by_repo = {}
        base = _base(kw.get("api_base", "https://api.github.com"), kw.get("allowed_hosts"))
        opener = kw.get("github_opener")
        with scoped_read_token(cmd=kw.get("read_token_cmd", DEFAULT_READ_TOKEN_CMD), opener=opener, api_base=base, allowed_hosts=kw.get("allowed_hosts")) as token:
            for name in repo_list:
                try:
                    _, _, pulls = _request("GET", f"{base}/repos/{owner}/{name}/pulls?state=open&per_page=100", token, opener=opener, timeout_s=30.0)
                    if not isinstance(pulls, list) or len(pulls) >= 100 or any(not isinstance(pr, dict) for pr in pulls):
                        raise AuthorJobError("invalid_pr_response", step="author_job")
                except Exception as exc:
                    failed_repos.add(name)
                    skipped_repos.append({
                        "repo": name,
                        "error": _scrub(f"{type(exc).__name__}: {exc}", token, sov_agent_token)[:240],
                    })
                else:
                    open_prs_by_repo[name] = pulls
            readable_repos = [name for name in repo_list if name not in failed_repos]
            for name in readable_repos:
                rework_candidates.extend(find_rework_candidates(
                    owner, name, open_prs_by_repo.get(name, []),
                    github_token=token, check_runs_by_sha=kw.get("check_runs_by_sha"),
                    opener=opener, api_base=base, allowed_hosts=kw.get("allowed_hosts"),
                ))
    elif not rehearsal and open_prs_by_repo is not None:
        read_token = kw.get("read_token") or kw.get("github_token")
        check_runs_by_sha = kw.get("check_runs_by_sha")
        if check_runs_by_sha is not None or read_token:
            for name in readable_repos:
                rework_candidates.extend(find_rework_candidates(
                    owner, name, open_prs_by_repo.get(name, []),
                    github_token=read_token, check_runs_by_sha=check_runs_by_sha,
                    opener=kw.get("github_opener") or kw.get("opener"),
                    api_base=kw.get("api_base", "https://api.github.com"),
                    allowed_hosts=kw.get("allowed_hosts"),
                ))

    results = []
    rework_results = []
    for cand in rework_candidates:
        result = run_rework_cycle(
            owner, cand["repo"], cand["pr"], pr_data=cand["pr_data"],
            agile_client=agile_client, agent_url=agent_url, sov_agent_token=sov_agent_token,
            mirror_root=mirror_root, workspace_root=workspace_root, ledger_path=ledger_path,
            max_rework_rounds=max_rework_rounds, author_token_cmd=author_token_cmd,
            dry_run=dry_run, check_runs=[cand["check_run"]], story_id=cand.get("story_id"),
            **{k: v for k, v in kw.items() if k in {
                "agent_opener", "github_opener", "opener", "api_base", "allowed_hosts",
                "deadline_s", "author_call_fn", "runner", "author_family", "rework_rounds",
            }},
        )
        rework_results.append(result)
        results.append(result)

    open_prs = [dict(pr, repo=name) for name, pulls in (open_prs_by_repo or {}).items() for pr in pulls]
    selected_all = pick_next_stories(stories, open_prs, allowed_repos=readable_repos) if readable_repos else []
    for story in selected_all:
        results.append(run_story_authoring(story, owner=owner, repo=_story_target_repo(story), agile_client=agile_client, agent_url=agent_url, sov_agent_token=sov_agent_token, mirror_root=mirror_root, workspace_root=workspace_root, ledger_path=ledger_path, author_token_cmd=author_token_cmd, dry_run=dry_run, rehearsal=rehearsal, **{k: v for k, v in kw.items() if k in {"agent_opener", "github_opener", "api_base", "allowed_hosts", "deadline_s", "author_call_fn", "runner"}}))
    all_repos_unreadable = bool(skipped_repos) and not readable_repos
    return {
        "ok": not all_repos_unreadable and all(r.get("ok") for r in results),
        "selected": len(selected_all),
        "rework": sum(1 for r in rework_results if r.get("action") in {"reworked", "would_rework"}),
        "parked": sum(1 for r in rework_results if r.get("action") == "parked_max_rework"),
        "results": results,
        "skipped_repos": skipped_repos,
        "error_code": "all_repos_unreadable" if all_repos_unreadable else None,
        "step": None,
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_arguments\n")

def _parse_cmd_arg(value, default):
    if value is None or value == "default":
        return default
    if value == "none":
        return default
    data = json.loads(value)
    if not isinstance(data, list) or any(not isinstance(x, str) for x in data):
        raise ValueError
    return tuple(data)

def main(argv=None):
    parser = _Parser(description="SovWorks author + rework job")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--rehearsal", action="store_true")
    parser.add_argument("--story-json", default=None)
    parser.add_argument("--owner", default=_DEFAULT_OWNER)
    parser.add_argument("--repos", default=",".join(sorted(ALLOWLISTED_REPOS)))
    parser.add_argument("--agile-url", default=None)
    parser.add_argument("--agent-url", default=None)
    parser.add_argument("--mirror-root", default="/var/lib/sovworks/mirrors/sovereignworks")
    parser.add_argument("--ledger-path", default=None)
    parser.add_argument("--metrics-path", default=None)
    parser.add_argument("--max-rework-rounds", type=int, default=MAX_REWORK_ROUNDS)
    parser.add_argument("--author-token-cmd", default="default")
    parser.add_argument("--read-token-cmd", default="default")
    parser.add_argument("--json", action="store_true", dest="json_output")
    args = parser.parse_args(argv)
    step = "validate_args"
    secrets = tuple(v for v in (os.environ.get("SOVWORKS_AGILE_TOKEN"), os.environ.get("SOVWORKS_AGENT_TOKEN"), os.environ.get("SOV_AGENT_TOKEN"), os.environ.get("AGILE_TOKEN")) if v)
    try:
        if not args.rehearsal and args.story_json is not None or args.dry_run and args.rehearsal:
            raise AuthorJobError("invalid_arguments", step=step)
        repos = [r.strip() for r in str(args.repos).split(",") if r.strip()] if isinstance(args.repos, str) else list(args.repos)
        if not repos or any(_repo_suffix(r) not in ALLOWLISTED_REPOS for r in repos):
            raise AuthorJobError("invalid_arguments", step=step)
        if type(args.max_rework_rounds) is not int or args.max_rework_rounds < 0 or args.max_rework_rounds > MAX_REWORK_ROUNDS:
            raise AuthorJobError("invalid_arguments", step=step)
        author_cmd = _parse_cmd_arg(args.author_token_cmd, DEFAULT_AUTHOR_TOKEN_CMD)
        story = None
        if args.story_json is not None:
            try:
                with open(args.story_json, encoding="utf-8") as story_file:
                    story = json.load(story_file)
            except (OSError, ValueError):
                raise AuthorJobError("invalid_arguments", step=step) from None
            if not isinstance(story, dict):
                raise AuthorJobError("invalid_arguments", step=step)
            if _story_target_repo(story) not in {_repo_suffix(repo) for repo in repos} or re.fullmatch(r"[A-Za-z0-9-]+", args.owner) is None:
                raise AuthorJobError("invalid_arguments", step=step)
        if args.dry_run:
            summary = {"ok": True, "dry_run": True, "error_code": None, "step": None, "owner": args.owner, "repos": repos, "selected": 0, "authored": 0, "rework": 0, "parked": 0, "max_rework_rounds": args.max_rework_rounds}
            print(json.dumps(_scrub(summary, *secrets), allow_nan=False))
            return 0
        step = "load_tokens"
        agile_url = args.agile_url or os.environ.get("SOVWORKS_AGILE_URL") or os.environ.get("AGILE_URL")
        agent_url = args.agent_url or os.environ.get("SOV_QA_AGENT_URL") or os.environ.get("SOVWORKS_AGENT_URL")
        agile_token = os.environ.get("SOVWORKS_AGILE_TOKEN") or os.environ.get("AGILE_TOKEN")
        agent_token = os.environ.get("SOVWORKS_AGENT_TOKEN") or os.environ.get("SOV_AGENT_TOKEN")
        if not agent_url or not agent_token or (story is None and not agile_url):
            raise AuthorJobError("invalid_arguments", step=step)
        step = "author_job"
        if story is not None:
            story_result = run_story_authoring(story, owner=args.owner, agent_url=agent_url, sov_agent_token=agent_token, mirror_root=args.mirror_root, rehearsal=True)
            result = {"ok": story_result.get("ok"), "selected": 1, "results": [story_result]}
        else:
            client = AgileClient(agile_url, agile_token)
            result = run_author_job(owner=args.owner, repos=repos, agile_client=client, agent_url=agent_url, sov_agent_token=agent_token, mirror_root=args.mirror_root, ledger_path=args.ledger_path, author_token_cmd=author_cmd, read_token_cmd=_parse_cmd_arg(args.read_token_cmd, DEFAULT_READ_TOKEN_CMD), dry_run=False, rehearsal=args.rehearsal, max_rework_rounds=args.max_rework_rounds)
        summary = {
            "ok": bool(result.get("ok")),
            "dry_run": False,
            "error_code": None if result.get("ok") else (result.get("error_code") or "author_job_failed"),
            "step": None if result.get("ok") else step,
            "selected": result.get("selected", 0),
            "authored": len(result.get("results", [])),
            "rework": result.get("rework", 0),
            "parked": result.get("parked", 0),
            "results": result.get("results", []),
        }
        if args.rehearsal:
            summary["rehearsal"] = True
        if result.get("skipped_repos"):
            summary["skipped_repos"] = result["skipped_repos"]
        if args.metrics_path and not args.rehearsal:
            write_prometheus_metrics(args.metrics_path, {"author_selected": summary["selected"], "author_authored": summary["authored"], "last_run_ts": time.time()})
        print(json.dumps(_scrub(summary, *secrets), allow_nan=False))
        return 0 if summary["ok"] else 1
    except AuthorJobError as exc:
        summary = {"ok": False, "error_code": exc.code, "error": exc.code, "step": exc.step or step}
        if isinstance(exc.detail, str) and exc.detail.strip():
            summary["detail"] = _scrub(exc.detail.strip(), *secrets)
        if args.rehearsal:
            summary["rehearsal"] = True
        print(json.dumps(_scrub(summary, *secrets), allow_nan=False))
        return 1
    except Exception as exc:
        summary = {
            "ok": False, "error_code": "author_job_failed", "error": "author_job_failed", "step": step,
            "detail": _scrub(f"{type(exc).__name__}: {exc}", *secrets)[:240],
        }
        if args.rehearsal:
            summary["rehearsal"] = True
        print(json.dumps(_scrub(summary, *secrets), allow_nan=False))
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
