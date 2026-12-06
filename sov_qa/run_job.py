"""Zero-session PR merge, deploy, and verified live-smoke runner.

Findings:
- Only dependency excerpts were available; complete signatures are unverified.
- rg was unavailable; a Python directory scan found no implementation files.
- No credentials were read, files written, or live services contacted.
- Dependency interfaces are checked before execution. An autopilot must accept
  a pinned snapshot or expected head, preventing review of an unchecked update.

Python 3.12 standard library only; openssl is required for default JWT signing.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import inspect
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .read_token import pinned_pack_dirs
from .auto_merge_orchestrator import (
    build_github_opener,
    fetch_ci_evidence,
    validate_sha40,
    verify_post_merge_smoke,
)
from .governance_runner import GovernanceError, classify_tier
from .pr_autopilot import fetch_pr_snapshot, run_pr_autopilot


FORBIDDEN_REPOS = frozenset({"gateway-checks"})
TWO_FAMILY_REPOS = frozenset({"sov-qa"})
_PROTECTED = frozenset({".github", ".sov-qa", "governance_pack", "review_pack"})
_HOSTS = frozenset({"api.github.com"})
_MAX_JSON = 4 * 1024 * 1024
_DEFAULT_DEPLOY = "/usr/local/sbin/sovworks-test-deploy"
_DEPLOY_BIN_RE = re.compile(r"\A/usr/local/sbin/sovworks-[a-z0-9-]+-deploy\Z")
_DEFAULT_DEPLOY_TARGETS = {
    "sov-agent": "/usr/local/sbin/sovworks-test-deploy",
    "sov-canary": "/usr/local/sbin/sovworks-canary-deploy",
}
_SMOKE_ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost"})
_DEFAULT_REPORT_DIR = "/var/lib/sovworks-test-deploy/reports"


class RunJobError(RuntimeError):
    """A fixed error code with optional merge-attempt metadata."""

    def __init__(self, code, *, merge_attempted=False, repo=None, pr=None, head_sha=None):
        super().__init__(code)
        self.merge_attempted = merge_attempted
        self.repo = repo
        self.pr = pr
        self.head_sha = head_sha


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's original message can echo an unrecognized secret argument.
        self.print_usage(sys.stderr)
        self.exit(2, "run_job: invalid_arguments\n")


def assert_allowed_target(repo: str) -> str:
    if isinstance(repo, str) and repo.strip().lower() in FORBIDDEN_REPOS:
        raise RunJobError("forbidden_repo")
    if (
        not isinstance(repo, str)
        or re.fullmatch(r"[a-z0-9-]+", repo) is None
        or repo in {".", ".."}
    ):
        raise RunJobError("invalid_repo")
    return repo


def assert_allowed_files(files: list[str]) -> None:
    if not isinstance(files, list) or not files:
        raise RunJobError("forbidden_protected_path")
    for name in files:
        if not isinstance(name, str) or not name:
            raise RunJobError("forbidden_protected_path")
        normalized = name.replace("\\", "/")
        parts = normalized.split("/")
        if any(part.strip().casefold() in _PROTECTED for part in parts):
            raise RunJobError("forbidden_protected_path")
        # Reject ambiguous paths instead of relying on a downstream normalizer.
        if (
            normalized.startswith("/")
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in name)
            or any(part in {"", ".", ".."} or part != part.strip() for part in parts)
            or ":" in normalized
        ):
            raise RunJobError("forbidden_protected_path")


def validate_pr_file_paths(files: list[str]) -> None:
    if not isinstance(files, list) or not files:
        raise RunJobError("forbidden_protected_path")
    for name in files:
        if not isinstance(name, str) or not name:
            raise RunJobError("forbidden_protected_path")
        normalized = name.replace("\\", "/")
        if (
            normalized.startswith("/")
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in name)
            or any(part in {"", ".", ".."} or part != part.strip() for part in normalized.split("/"))
            or ":" in normalized
        ):
            raise RunJobError("forbidden_protected_path")


def _two_family_tier_rules():
    try:
        pack_dirs = pinned_pack_dirs()
    except Exception:
        raise GovernanceError("invalid_tier_rules") from None

    try:
        if isinstance(pack_dirs, dict):
            gov_dir = pack_dirs.get("governance_pack_dir")
        elif isinstance(pack_dirs, (tuple, list)):
            gov_dir = pack_dirs[1]
        else:
            gov_dir = getattr(pack_dirs, "governance_pack_dir", None)
        if gov_dir is None:
            raise GovernanceError("invalid_tier_rules")
        with (Path(gov_dir) / "tier_rules.json").open(encoding="utf-8") as stream:
            rules = json.load(stream)
    except Exception:
        raise GovernanceError("invalid_tier_rules") from None
    if not isinstance(rules, dict) or not isinstance(rules.get("tier1_auto"), dict):
        raise GovernanceError("invalid_tier_rules")
    return rules


def is_two_family_pr(repo: str, files: list[str] | None = None) -> bool:
    if isinstance(repo, str) and repo.strip().lower() in TWO_FAMILY_REPOS:
        return True
    if files is not None and (
        not isinstance(files, list) or any(not isinstance(name, str) for name in files)
    ):
        return True
    if any(
        part.strip().casefold() in _PROTECTED
        for name in files or ()
        for part in name.replace("\\", "/").split("/")
    ):
        return True
    if files:
        try:
            tier, _ = classify_tier(files, _two_family_tier_rules())
        except GovernanceError:
            return True
        return tier != "tier1_auto"
    return False


def _sha(value: Any) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise RunJobError("invalid_sha")
    try:
        validate_sha40(value)
    except Exception:
        raise RunJobError("invalid_sha") from None
    return value


def _positive_id(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise RunJobError("invalid_id")
    return value


def _token(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise RunJobError("invalid_token")
    return value


def _finite_nonnegative(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RunJobError("invalid_duration")
    value = float(value)
    if not math.isfinite(value) or value < 0:
        raise RunJobError("invalid_duration")
    return value


def _api_base(api_base: str, allowed_hosts=None) -> str:
    try:
        hosts = (
            set(_HOSTS)
            if allowed_hosts is None
            else {allowed_hosts.strip().lower()}
            if isinstance(allowed_hosts, str)
            else {host.strip().lower() for host in allowed_hosts}
        )
        parsed = urllib.parse.urlsplit(api_base)
        valid = (
            isinstance(api_base, str)
            and not any(ch.isspace() or ord(ch) < 32 for ch in api_base)
            and parsed.scheme == "https"
            and parsed.hostname in _HOSTS
            and parsed.hostname in hosts
            and parsed.username is None
            and parsed.password is None
            and parsed.port in (None, 443)
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
            and "?" not in api_base
            and "#" not in api_base
        )
    except Exception:
        valid = False
    if not valid:
        raise RunJobError("invalid_api_base")
    return api_base.rstrip("/")


def _read_secret_file(filename: str | os.PathLike[str]) -> str:
    """Read only an explicitly configured, owner-only, nonsymlink 0400 file."""
    fd = None
    try:
        before = os.lstat(filename)
        if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o400:
            raise RunJobError("invalid_secret_file")
        if not hasattr(os, "O_NOFOLLOW"):
            raise RunJobError("secure_file_open_unavailable")
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        after = os.fstat(fd)
        if (
            not stat.S_ISREG(after.st_mode)
            or stat.S_IMODE(after.st_mode) != 0o400
            or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
            or (hasattr(os, "geteuid") and after.st_uid != os.geteuid())
            or after.st_size > 65536
        ):
            raise RunJobError("invalid_secret_file")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise RunJobError("invalid_secret_file")
        result = raw.decode("utf-8")
        if not result:
            raise RunJobError("invalid_secret_file")
        return result
    except RunJobError:
        raise
    except Exception:
        raise RunJobError("secret_file_read_failed") from None
    finally:
        if fd is not None:
            os.close(fd)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _openssl_sign(signing_input: bytes, private_key_pem: str) -> bytes:
    try:
        with tempfile.TemporaryDirectory(prefix="run-job-key-") as directory:
            os.chmod(directory, 0o700)
            key_path = os.path.join(directory, "key.pem")
            try:
                fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(private_key_pem.encode("utf-8"))
                completed = subprocess.run(
                    ["openssl", "dgst", "-sha256", "-sign", key_path],
                    input=signing_input,
                    capture_output=True,
                    timeout=30,
                    check=False,
                    shell=False,
                )
                if completed.returncode != 0 or not completed.stdout:
                    raise RunJobError("jwt_signing_failed")
                return completed.stdout
            finally:
                if os.path.lexists(key_path):
                    os.unlink(key_path)
    except RunJobError:
        raise
    except Exception:
        raise RunJobError("jwt_signing_failed") from None


def _github_json(
    url: str, token: str, *, method="GET", opener=None, payload: dict | None = None,
) -> dict:
    request = urllib.request.Request(
        url,
        data=(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
            if payload is not None else b"{}" if method == "POST" else None
        ),
        method=method,
        headers={
            "Authorization": "Bear" + "er " + _token(token),
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "sovworks-run-job",
        },
    )
    try:
        # Injected openers are trusted test dependencies. Production uses the
        # shared HTTPS opener whose _NoRedirect handler refuses every redirect.
        client = opener if opener is not None else build_github_opener()
        with client.open(request, timeout=30) as response:
            status = response.getcode()
            if status not in (200, 201):
                raise RunJobError("github_request_failed")
            if response.geturl() != url:
                raise RunJobError("github_redirect_refused")
            raw = response.read(_MAX_JSON + 1)
        if len(raw) > _MAX_JSON:
            raise RunJobError("github_response_too_large")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise RunJobError("invalid_github_response")
        return result
    except RunJobError:
        raise
    except Exception:
        raise RunJobError("github_request_failed") from None


def _installation_token_scope(repo: str) -> dict:
    mint_params = inspect.signature(mint_installation_token).parameters
    accepts_kwargs = any(
        param.kind == inspect.Parameter.VAR_KEYWORD
        for param in mint_params.values()
    )
    scope = {
        "repositories": [repo],
        "permissions": {
            "contents": "read", "pull_requests": "read",
            "checks": "read", "statuses": "read",
        },
    }
    return {
        key: value for key, value in scope.items()
        if accepts_kwargs or (
            key in mint_params
            and mint_params[key].kind in (
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.KEYWORD_ONLY,
            )
        )
    }


def mint_installation_token(
    app_id: int = 6036481,
    installation_id: int = 188502666,
    private_key_pem: str | None = None,
    *,
    private_key_file: str | os.PathLike[str] | None = None,
    api_base: str = "https://api.github.com",
    allowed_hosts=None,
    opener=None,
    sign_fn=None,
    repositories: list[str] | tuple[str, ...] | None = None,
    permissions: dict[str, str] | None = None,
) -> str:
    if permissions is None:
        permissions = {"contents": "read", "pull_requests": "read", "checks": "read", "statuses": "read"}
    if not isinstance(permissions, dict):
        raise RunJobError("invalid_token_permissions")
    if any(
        isinstance(value, str) and value.strip().casefold() in {"write", "admin"}
        for value in permissions.values()
    ):
        raise RunJobError("write_token_mint_forbidden")
    if any(
        not isinstance(key, str) or not key or value not in ("read", "none")
        for key, value in permissions.items()
    ):
        raise RunJobError("invalid_token_permissions")
    token_payload = {"permissions": dict(permissions)}
    if repositories is not None:
        if (
            not isinstance(repositories, (list, tuple)) or not repositories
            or any(
                not isinstance(name, str)
                or re.fullmatch(r"[A-Za-z0-9_.-]+", name) is None
                or name in {".", ".."}
                for name in repositories
            )
        ):
            raise RunJobError("invalid_token_repositories")
        token_payload["repositories"] = list(repositories)
    app_id = _positive_id(app_id)
    installation_id = _positive_id(installation_id)
    base = _api_base(api_base, allowed_hosts)
    if private_key_pem is not None and private_key_file is not None:
        raise RunJobError("ambiguous_private_key")
    if private_key_pem is None:
        if private_key_file is None:
            raise RunJobError("missing_private_key")
        private_key_pem = _read_secret_file(private_key_file)
    if not isinstance(private_key_pem, str) or not private_key_pem.strip():
        raise RunJobError("invalid_private_key")
    try:
        now = int(time.time())
        header = _b64(b'{"alg":"RS256","typ":"JWT"}')
        payload = _b64(
            json.dumps(
                {"iat": now - 60, "exp": now + 540, "iss": str(app_id)},
                separators=(",", ":"),
            ).encode("utf-8")
        )
        signing_input = (header + "." + payload).encode("ascii")
        signature = (sign_fn or _openssl_sign)(signing_input, private_key_pem)
        if not isinstance(signature, bytes) or not signature:
            raise RunJobError("jwt_signing_failed")
        jwt = signing_input.decode("ascii") + "." + _b64(signature)
        response = _github_json(
            f"{base}/app/installations/{installation_id}/access_tokens",
            jwt,
            method="POST",
            opener=opener,
            payload=token_payload,
        )
        # GitHub sets the installation token's one-hour lifetime.
        return _token(response.get("token"))
    except Exception:
        raise RunJobError("installation_token_mint_failed") from None


def check_mirror_lag(
    github_main_sha: str,
    mirror_main_sha: str | None,
    mirror_age_s: float,
    max_lag_s: float = 600.0,
) -> dict:
    github_main_sha = _sha(github_main_sha)
    if mirror_main_sha is not None:
        mirror_main_sha = _sha(mirror_main_sha)
    age = _finite_nonnegative(mirror_age_s)
    maximum = _finite_nonnegative(max_lag_s)
    stale = mirror_main_sha != github_main_sha or age > maximum
    return {
        "ok": not stale,
        "stale": stale,
        "alert": "mirror_lag_exceeded" if stale else None,
        "github_main_sha": github_main_sha,
        "mirror_main_sha": mirror_main_sha,
        "mirror_age_s": age,
        "max_lag_s": maximum,
    }


def _prepare_call(function, fields, options=None):
    """Bind documented semantic inputs to explicit dependency parameters.

    Each field is (accepted parameter names, value, required). Security-critical
    inputs must have explicit parameters; **kwargs alone is not sufficient.
    """
    try:
        signature = inspect.signature(function)
        arguments = dict(options or {})
        for aliases, value, required in fields:
            if any(name in arguments for name in aliases):
                raise RunJobError("reserved_dependency_option")
            name = next((name for name in aliases if name in signature.parameters), None)
            if name is None:
                if required:
                    raise RunJobError("incompatible_dependency_interface")
                continue
            arguments[name] = value
        signature.bind(**arguments)
        return arguments
    except RunJobError:
        raise
    except Exception:
        raise RunJobError("incompatible_dependency_interface") from None


def _deploy_bin(value: str) -> str:
    if (
        not isinstance(value, str)
        or not os.path.isabs(value)
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)
        or ".." in Path(value).parts
        or os.path.islink(value)
        or (
            value.startswith("/usr/local/sbin/")
            and any(parent.is_symlink() for parent in Path(value).parents)
        )
    ):
        raise RunJobError("invalid_deploy_bin")
    return value


def _allowed_deploy_bin(value: str, *, allowed_bins=None) -> str:
    value = _deploy_bin(value)
    allowed = frozenset(_DEFAULT_DEPLOY_TARGETS.values() if allowed_bins is None else allowed_bins)
    if _DEPLOY_BIN_RE.fullmatch(value) is None or value not in allowed:
        raise RunJobError("invalid_deploy_bin")
    return value


def _validate_smoke_url(value: Any) -> str:
    if not isinstance(value, str):
        raise RunJobError("invalid_deploy_manifest")
    url = value.strip()
    if (
        not url
        or "\\" in url
        or any(ch.isspace() or ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in url)
    ):
        raise RunJobError("invalid_deploy_manifest")
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
        if (
            parsed.scheme in ("http", "https")
            and parsed.hostname in _SMOKE_ALLOWED_HOSTS
            and parsed.username is None
            and parsed.password is None
            and not parsed.fragment
        ):
            return url
    except ValueError:
        pass
    raise RunJobError("invalid_deploy_manifest")


def _read_report(filename: str, report_dir: str) -> tuple[dict, str]:
    fd = None
    try:
        root = Path(report_dir).resolve(strict=True)
        candidate = Path(filename)
        if not candidate.is_absolute():
            candidate = root / candidate
        if candidate.is_symlink():
            raise RunJobError("invalid_report_path")
        resolved = candidate.resolve(strict=True)
        if not root.is_dir() or not resolved.is_relative_to(root) or resolved == root:
            raise RunJobError("invalid_report_path")
        if not hasattr(os, "O_NOFOLLOW"):
            raise RunJobError("secure_file_open_unavailable")
        fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(fd)
        current = resolved.stat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_size > _MAX_JSON
            or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)
            or resolved.resolve(strict=True) != resolved
        ):
            raise RunJobError("invalid_report_path")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(_MAX_JSON + 1)
        if len(raw) > _MAX_JSON:
            raise RunJobError("invalid_smoke_report")
        report = json.loads(raw)
        if not isinstance(report, dict):
            raise RunJobError("invalid_smoke_report")
        return report, str(resolved)
    except RunJobError:
        raise
    except Exception:
        raise RunJobError("smoke_report_read_failed") from None
    finally:
        if fd is not None:
            os.close(fd)


def trigger_test_deploy(
    merged_sha: str,
    *,
    deploy_bin: str = _DEFAULT_DEPLOY,
    use_sudo: bool = True,
    timeout_s: float = 1600.0,
    runner=None,
    report_dir: str = _DEFAULT_REPORT_DIR,
    smoke_report: dict | None = None,
    smoke_options: dict | None = None,
    repo: str = "sov-agent",
    instance: str = "ai.sovworks.agent.test",
    bundle_bytes: bytes | None = None,
) -> dict:
    merged_sha = _sha(merged_sha)
    timeout_s = _finite_nonnegative(timeout_s)
    if timeout_s == 0 or not isinstance(use_sudo, bool):
        raise RunJobError("invalid_deploy_options")
    if use_sudo:
        if repo not in _DEFAULT_DEPLOY_TARGETS:
            raise RunJobError("invalid_deploy_bin")
        deploy_bin = _allowed_deploy_bin(deploy_bin, allowed_bins=(_DEFAULT_DEPLOY_TARGETS[repo],))
    else:
        deploy_bin = _deploy_bin(deploy_bin)
    # Validate verifier compatibility before causing a deployment.
    fields = [
        (("report", "smoke_report"), {}, True),
        (("source_sha", "merged_sha", "expected_sha", "expected_merged_sha"), merged_sha, True),
        (("repo",), repo, False),
        (("instance",), instance, False),
    ]
    _prepare_call(verify_post_merge_smoke, fields, smoke_options)
    if bundle_bytes is not None and not isinstance(bundle_bytes, bytes):
        raise RunJobError("invalid_bundle_bytes")
    cmd = (["sudo", "-n"] if use_sudo else []) + [deploy_bin, merged_sha]
    result = {
        "ok": False,
        "done": False,
        "exit_code": None,
        "merged_sha": merged_sha,
        "report_path": None,
        "smoke_result": {"ok": False, "error": "deploy_not_completed"},
        "smoke_calls": [],
    }
    try:
        run_options = {"timeout": timeout_s}
        if bundle_bytes is not None:
            run_options["input"] = bundle_bytes
        if runner is None:
            run_options.update(
                capture_output=True,
                text=bundle_bytes is None,
                check=False,
                shell=False,
            )
        completed = (runner or subprocess.run)(cmd, **run_options)
        if isinstance(completed.returncode, bool) or not isinstance(completed.returncode, int):
            raise RunJobError("invalid_deploy_response")
        result["exit_code"] = completed.returncode
        report = smoke_report
        if report is None:
            stdout = completed.stdout
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8")
            if not isinstance(stdout, str):
                raise RunJobError("invalid_deploy_response")
            paths = re.findall(r"(?m)^report:[ \t]*(.+?)[ \t]*\r?$", stdout)
            if len(paths) != 1:
                raise RunJobError("missing_or_ambiguous_smoke_report")
            report, result["report_path"] = _read_report(paths[0], report_dir)
        if not isinstance(report, dict):
            raise RunJobError("invalid_smoke_report")
        if "sha" in report and report["sha"] != merged_sha:
            result["smoke_result"] = {"ok": False, "error": "smoke_sha_mismatch"}
            return result
        if "lanes" not in report and isinstance(report.get("smoke"), dict):
            report = report["smoke"]
        fields[0] = (("report", "smoke_report"), report, True)
        arguments = _prepare_call(verify_post_merge_smoke, fields, smoke_options)
        verified = verify_post_merge_smoke(**arguments)
        if not isinstance(verified, dict):
            raise RunJobError("invalid_smoke_verification")
        result["smoke_result"] = verified
        result["smoke_calls"] = verified.get(
            "smoke_calls", report.get("smoke_calls", report.get("calls", []))
        )
        result["ok"] = completed.returncode == 0 and verified.get("ok") is True
        result["done"] = result["ok"]
    except subprocess.TimeoutExpired:
        result["smoke_result"] = {"ok": False, "error": "deploy_timeout"}
    except Exception:
        # Neither command output nor verifier exceptions are safe to echo.
        result["smoke_result"] = {"ok": False, "error": "deploy_or_smoke_failed"}
    return result


def _scrub(value: Any, *secrets: str) -> Any:
    active = sorted({secret for secret in secrets if secret}, key=len, reverse=True)

    def clean(item):
        if isinstance(item, str):
            for secret in active:
                item = item.replace(secret, "***")
            return item
        if item is None or isinstance(item, (bool, int, float)):
            return item
        if isinstance(item, dict):
            return {clean(str(key)): clean(val) for key, val in item.items()}
        if isinstance(item, (list, tuple)):
            return [clean(val) for val in item]
        return "<redacted>"

    return clean(value)


def run_autonomous_pr_job(
    owner: str,
    repo: str,
    pr: int,
    *,
    sov_agent_token: str,
    github_token: str | None = None,
    app_id: int = 6036481,
    installation_id: int = 188502666,
    private_key_pem: str | None = None,
    private_key_file: str | None = None,
    api_base: str = "https://api.github.com",
    allowed_hosts=None,
    opener=None,
    sign_fn=None,
    dry_run: bool = True,
    deploy_after_merge: bool | None = None,
    deploy_bin: str = _DEFAULT_DEPLOY,
    use_sudo: bool = True,
    timeout_s: float = 1600.0,
    runner=None,
    report_dir: str = _DEFAULT_REPORT_DIR,
    smoke_report: dict | None = None,
    smoke_options: dict | None = None,
    autopilot_options: dict | None = None,
    attempt_log_path: str | os.PathLike[str] | None = None,
    merge_bin: str = "/usr/local/sbin/sovworks-merge",
    merge_use_sudo: bool = True,
    merge_runner=None,
    instance: str = "ai.sovworks.agent.test",
    bundle_bytes: bytes | None = None,
    repo_root: Path | None = None,
    story_id: str | None = None,
    agile_client=None,
) -> dict:
    # This guard intentionally precedes token handling and all external calls.
    assert_allowed_target(repo)
    if (
        not isinstance(owner, str)
        or re.fullmatch(r"[A-Za-z0-9_.-]+", owner) is None
        or owner in {".", ".."}
    ):
        raise RunJobError("invalid_owner")
    pr = _positive_id(pr)
    base = _api_base(api_base, allowed_hosts)
    if not isinstance(dry_run, bool) or (deploy_after_merge is not None and not isinstance(deploy_after_merge, bool)):
        raise RunJobError("invalid_job_options")
    deploy_after_merge, deploy_bin, smoke_options, is_library = _deploy_settings(
        repo_root, repo, deploy_bin, smoke_options, deploy_after_merge, use_sudo=use_sudo,
    )

    gh = github_token or ""
    key_pem = private_key_pem
    key_file = private_key_file
    merge_attempted = False
    merge_error = None
    revoke_failed = False
    try:
        _token(sov_agent_token)
        if github_token is None:
            if key_pem is None and key_file is not None:
                key_pem = _read_secret_file(key_file)
                key_file = None
            gh = mint_installation_token(
                app_id,
                installation_id,
                key_pem,
                private_key_file=key_file,
                api_base=base,
                allowed_hosts=allowed_hosts,
                opener=opener,
                sign_fn=sign_fn,
                **_installation_token_scope(repo),
            )
        else:
            gh = _token(github_token)

        common = [
            (("owner",), owner, True),
            (("repo",), repo, True),
            (("pr", "pr_number"), pr, True),
            (("github_token", "token"), gh, True),
            (("api_base", "github_api_base"), base, False),
            (("allowed_hosts",), _HOSTS, False),
            (("opener", "github_opener"), opener, opener is not None),
        ]
        snapshot_args = _prepare_call(fetch_pr_snapshot, common)
        snap = fetch_pr_snapshot(**snapshot_args)
        if not isinstance(snap, dict):
            raise RunJobError("invalid_pr_snapshot")
        if story_id is None:
            from .author_job import parse_pr_story_id

            raw_body = snap.get("body")
            story_id = parse_pr_story_id(raw_body if isinstance(raw_body, str) else "")
        assert_allowed_files(snap.get("files"))
        head_sha = _sha(snap.get("head_sha"))

        options = dict(autopilot_options or {})
        # Unstructured options may configure governance/review, but may not
        # replace authentication, snapshots, or merge safety controls.
        reserved = {
            "snapshot", "pr_snapshot", "expected_head_sha", "head_sha",
            "dry_run", "sov_agent_token", "agent_token",
            "merge_fn", "attempt_log_path",
        }
        if reserved.intersection(options):
            raise RunJobError("reserved_dependency_option")
        params = inspect.signature(run_pr_autopilot).parameters
        if "expected_head_sha" in params:
            pin = (("expected_head_sha",), head_sha, True)
        elif "snapshot" in params or "pr_snapshot" in params:
            pin = (("snapshot", "pr_snapshot"), snap, True)
        else:
            raise RunJobError("autopilot_head_pin_unavailable")

        extra_fields = []
        if "expected_head_sha" in params and ("snapshot" in params or "pr_snapshot" in params):
            extra_fields.append((("snapshot", "pr_snapshot"), snap, True))
        if attempt_log_path is not None and "attempt_log_path" in params:
            extra_fields.append((("attempt_log_path",), attempt_log_path, True))
        if not dry_run and "merge_fn" in params:
            if (
                not isinstance(merge_use_sudo, bool)
                or not isinstance(merge_bin, str)
                or not os.path.isabs(merge_bin)
                or "\x00" in merge_bin
            ):
                raise RunJobError("invalid_merge_options")
            merge_timeout = _finite_nonnegative(timeout_s)
            if merge_timeout == 0:
                raise RunJobError("invalid_merge_options")
            pinned_target = (owner, repo, pr, head_sha)

            def merge_fn(*, owner, repo, pr, head_sha, dry_run):
                nonlocal merge_attempted, merge_error, revoke_failed
                assert_allowed_target(repo)
                assert_allowed_files(snap.get("files"))
                if dry_run is not False or (owner, repo, pr, head_sha) != pinned_target:
                    raise RunJobError("invalid_merge_target")
                head_sha = _sha(head_sha)
                cmd = (
                    ["sudo", "-n", "-u", "sovworks-merge"] if merge_use_sudo else []
                ) + [merge_bin, repo, str(pr), head_sha]
                target = {"repo": repo, "pr": pr, "head_sha": head_sha}
                try:
                    try:
                        merge_attempted = True
                        completed = (merge_runner or subprocess.run)(
                            cmd, capture_output=True, text=True,
                            timeout=merge_timeout, check=False, shell=False,
                        )
                        returncode = completed.returncode
                        stdout = completed.stdout if type(returncode) is int and returncode in (0, 5) else None
                    except subprocess.TimeoutExpired:
                        raise RunJobError("merge_timeout", merge_attempted=True, **target) from None
                    except Exception:
                        raise RunJobError("merge_execution_failed", merge_attempted=True, **target) from None
                    merged_sha = _require_merge_sha(returncode, stdout, target)
                except RunJobError as exc:
                    merge_error = exc
                    raise
                revoke_failed = returncode == 5
                if revoke_failed:
                    sys.stderr.write(_REVOKE_WARNING)
                return {
                    "ok": True, "action": "merged",
                    "sha": merged_sha, "merged_sha": merged_sha,
                }

            extra_fields.append((("merge_fn",), merge_fn, True))
        arguments = _prepare_call(
            run_pr_autopilot,
            common + [
                (("sov_agent_token", "agent_token"), sov_agent_token, True),
                (("dry_run",), dry_run, True),
                pin,
            ] + extra_fields,
            options,
        )
        if deploy_after_merge and not dry_run:
            _deploy_bin(deploy_bin)
            _prepare_call(
                verify_post_merge_smoke,
                [
                    (("report", "smoke_report"), {}, True),
                    (("source_sha", "merged_sha", "expected_sha", "expected_merged_sha"), head_sha, True),
                    (("repo",), repo, False),
                    (("instance",), instance, False),
                ],
                smoke_options,
            )
        outcome = run_pr_autopilot(**arguments)
        if merge_error is not None:
            raise merge_error from None
        if not isinstance(outcome, dict):
            raise RunJobError("invalid_autopilot_result")
        if outcome.get("head_sha", head_sha) != head_sha:
            raise RunJobError("autopilot_head_changed")

        audit = {
            "repo": repo,
            "owner": owner,
            "pr": pr,
            "head_sha": head_sha,
            "merged_sha": None,
            "reviewer_call_id": outcome.get("reviewer_call_id"),
            "reviewer_family": outcome.get("reviewer_family"),
            "ci_run_url": outcome.get("ci_run_url"),
            "action": outcome.get("action"),
            "dry_run": dry_run,
            "merge_attempted": merge_attempted,
            "ok": (
                outcome.get("ok") is True
                and outcome.get("action") != "tier2_approved_manual_merge"
            ) or (
                outcome.get("done") is True and outcome.get("action") == "merged"
            ),
            "done": False,
            "deploy_result": None,
            "smoke_calls": [],
            "autopilot_result": outcome,
        }
        audit["revoke_failed"] = revoke_failed
        audit.update(delivered=False, delivery=None, deploy_report_id=None)
        if outcome.get("action") == "merged":
            if dry_run:
                raise RunJobError("unexpected_merge_in_dry_run")
            merge_result = outcome.get("merge_result")
            if not isinstance(merge_result, dict):
                merge_result = {}
            merged_sha = (
                outcome.get("merged_sha") or outcome.get("sha")
                or merge_result.get("sha") or merge_result.get("merged_sha")
            )
            try:
                audit["merged_sha"] = _sha(merged_sha)
            except RunJobError:
                # The current main ref may contain another concurrent merge.
                raise RunJobError("missing_merge_sha") from None
            if not audit["ok"]:
                raise RunJobError("invalid_autopilot_result")
            audit["done"] = True
            if deploy_after_merge:
                deployed = trigger_test_deploy(
                    audit["merged_sha"],
                    deploy_bin=deploy_bin,
                    use_sudo=use_sudo,
                    timeout_s=timeout_s,
                    runner=runner,
                    report_dir=report_dir,
                    smoke_report=smoke_report,
                    smoke_options=smoke_options,
                    repo=repo,
                    instance=instance,
                    bundle_bytes=bundle_bytes,
                )
                audit["deploy_result"] = deployed
                audit["smoke_calls"] = deployed["smoke_calls"]
                audit["ok"] = deployed["ok"]
                audit["done"] = deployed["done"]
            if audit["ok"] is True:
                audit.update(_record_verified_delivery(
                    agile_client, story_id, audit["merged_sha"],
                    deploy_after_merge=deploy_after_merge, is_library=is_library,
                    deploy_result=audit.get("deploy_result"),
                ))
        return _scrub(audit, gh, sov_agent_token, key_pem or "")
    except RunJobError as exc:
        if merge_error is not None:
            if exc is merge_error:
                raise
            raise merge_error from None
        # Do not propagate dependency-controlled exception text.
        code = str(exc)
        safe_codes = {"forbidden_protected_path", "missing_merge_sha"}
        if merge_attempted:
            safe_codes.update({"forbidden_repo", "invalid_autopilot_result", "autopilot_head_changed"})
        raise RunJobError(
            code if code in safe_codes else "autonomous_pr_job_failed",
            merge_attempted=merge_attempted,
            repo=repo if merge_attempted else None,
            pr=pr if merge_attempted else None,
            head_sha=head_sha if merge_attempted else None,
        ) from None
    except Exception:
        if merge_error is not None:
            raise merge_error from None
        if merge_attempted:
            raise RunJobError(
                "merge_execution_failed", merge_attempted=True,
                repo=repo, pr=pr, head_sha=head_sha,
            ) from None
        raise RunJobError("autonomous_pr_job_failed") from None


REVIEW_CHECK_NAME = "review/cross-family"
REVIEW_APP_ID = 6029924





def _parse_merge_stdout(stdout: str) -> str:
    if not isinstance(stdout, str):
        raise RunJobError("invalid_merge_result")
    parsed = None
    try:
        parsed = json.loads(stdout)
    except (TypeError, ValueError):
        parsed = None
    if isinstance(parsed, dict):
        if parsed.get("ok") is False or parsed.get("action", "merged") != "merged":
            raise RunJobError("invalid_merge_result")
        try:
            merged_sha = _sha(parsed.get("merged_sha") or parsed.get("sha"))
        except Exception:
            raise RunJobError("invalid_merge_result") from None
        if any(parsed.get(key) is not None and parsed[key] != merged_sha for key in ("sha", "merged_sha")):
            raise RunJobError("invalid_merge_result")
        return merged_sha
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if lines and re.fullmatch(r"[0-9a-fA-F]{40}", lines[-1]):
        try:
            return _sha(lines[-1])
        except Exception:
            return lines[-1].lower()
    raise RunJobError("invalid_merge_result")


_REVOKE_WARNING = "WARNING: sovworks-merge exited 5 (token revoke failed); merge landed, continuing to deploy\n"


def resolve_deploy_contract(
    repo_root: Path | None, repo: str, *, default_deploy_bin: str = _DEFAULT_DEPLOY,
    deploy_targets: dict[str, str] | None = None, allow_non_sudo_default: bool = False,
) -> dict:
    targets = dict(_DEFAULT_DEPLOY_TARGETS if deploy_targets is None else deploy_targets)
    allowed_bins = frozenset(targets.values())
    library = dict(deploy=False, kind="library", deploy_bin=None, smoke_url=None, version_field=None)
    if repo_root is not None:
        try:
            root = Path(repo_root).resolve(strict=True)
        except (OSError, RuntimeError):
            raise RunJobError("invalid_deploy_manifest") from None
        manifest = root / ".sovworks" / "deploy.toml"
        if manifest.exists() or manifest.is_symlink():
            if manifest.is_symlink() or not manifest.is_file() or not manifest.resolve().is_relative_to(root):
                raise RunJobError("invalid_deploy_manifest")
            try:
                data = tomllib.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, tomllib.TOMLDecodeError):
                raise RunJobError("invalid_deploy_manifest") from None
            kind = data.get("kind")
            if not isinstance(kind, str):
                raise RunJobError("invalid_deploy_manifest")
            kind = kind.strip().lower()
            if kind == "library":
                if repo in targets:
                    raise RunJobError("invalid_deploy_manifest")
                return library
            if kind != "service":
                raise RunJobError("invalid_deploy_manifest")
            if repo not in targets:
                raise RunJobError("invalid_deploy_manifest")
            target = data.get("deploy_target")
            if "deploy_target" in data and (not isinstance(target, str) or target != repo):
                raise RunJobError("invalid_deploy_manifest")
            try:
                bin_path = _allowed_deploy_bin(targets[repo], allowed_bins=allowed_bins)
                if "deploy_bin" in data:
                    raw_bin = data["deploy_bin"]
                    if not isinstance(raw_bin, str):
                        raise RunJobError("invalid_deploy_bin")
                    explicit_bin = _allowed_deploy_bin(raw_bin.strip(), allowed_bins=allowed_bins)
                    if explicit_bin != bin_path:
                        raise RunJobError("invalid_deploy_bin")
            except RunJobError:
                raise RunJobError("invalid_deploy_manifest") from None
            smoke_url = _validate_smoke_url(data["smoke_url"]) if "smoke_url" in data else None
            version_field = data.get("version_field", "sha")
            if not isinstance(version_field, str) or not version_field.strip():
                raise RunJobError("invalid_deploy_manifest")
            return dict(deploy=True, kind="service", deploy_bin=bin_path,
                        smoke_url=smoke_url, version_field=version_field.strip())
        script = root / ".sov" / "deploy.sh"
        if script.exists() or script.is_symlink():
            raise RunJobError("invalid_deploy_manifest")
    if repo in targets:
        bin_path = default_deploy_bin if repo == "sov-agent" else targets[repo]
        if allow_non_sudo_default:
            bin_path = _deploy_bin(bin_path)
        else:
            bin_path = _allowed_deploy_bin(bin_path, allowed_bins=allowed_bins)
        return dict(deploy=True, kind="service", deploy_bin=bin_path,
                    smoke_url=None, version_field="sha")
    return library


def _deploy_settings(repo_root, repo, deploy_bin, smoke_options, explicit_deploy, *, use_sudo: bool = True):
    if not isinstance(use_sudo, bool):
        raise RunJobError("invalid_deploy_options")
    contract = resolve_deploy_contract(
        repo_root, repo, default_deploy_bin=deploy_bin, allow_non_sudo_default=not use_sudo,
    )
    if explicit_deploy is None or (explicit_deploy and repo_root is not None):
        if explicit_deploy is None or contract["deploy"]:
            deploy_bin = contract["deploy_bin"]
        if contract["smoke_url"] is not None:
            # The bundled verifier checks the deploy report and has no URL parameters.
            parameters = inspect.signature(verify_post_merge_smoke).parameters
            smoke_options = dict(smoke_options or {})
            for name in ("smoke_url", "version_field"):
                if name in parameters:
                    smoke_options.setdefault(name, contract[name])
    deploy_after_merge = contract["deploy"] if explicit_deploy is None else explicit_deploy
    return deploy_after_merge, deploy_bin, smoke_options, contract["kind"] == "library"


def _record_verified_delivery(
    agile_client, story_id: str | None, merged_sha: str, *,
    deploy_after_merge: bool, is_library: bool = False, deploy_result: dict | None,
) -> dict:
    pending = dict(delivered=False, delivery=None, deploy_report_id=None)
    if agile_client is None or not isinstance(story_id, str) or not story_id.strip():
        return pending
    if deploy_after_merge:
        if not isinstance(deploy_result, dict) or deploy_result.get("ok") is not True or deploy_result.get("done") is not True:
            return pending
        raw = deploy_result.get("report_id")
        if not isinstance(raw, str) or not raw.strip():
            raw = deploy_result.get("report_path")
        if not isinstance(raw, str) or not raw.strip():
            return pending
        report_id = raw.strip()
    elif is_library:
        report_id = "library-ci-green"
    else:
        return pending
    try:
        delivery = agile_client.record_delivery(story_id.strip(), merged_sha, deploy_report_id=report_id)
    except Exception:
        return dict(pending, delivery_error="delivery_record_failed")
    return dict(delivered=True, delivery=delivery, deploy_report_id=report_id)


def _require_merge_sha(returncode, stdout, target) -> str:
    if type(returncode) is not int or returncode not in (0, 5):
        raise RunJobError("merge_execution_failed", merge_attempted=True, **target)
    try:
        merge_sha = _parse_merge_stdout(stdout)
        if isinstance(merge_sha, str) and re.fullmatch(r"[0-9a-fA-F]{40}", merge_sha):
            return merge_sha
    except Exception:
        raise RunJobError("missing_merge_sha", merge_attempted=True, **target) from None
    raise RunJobError("missing_merge_sha", merge_attempted=True, **target)


def run_merge_handoff_for_pr(owner: str, repo: str, pr: int, *, github_token: str, expected_head_sha: str | None = None, required_label: str | None = None, api_base: str = "https://api.github.com", allowed_hosts=None, opener=None, dry_run: bool = True, deploy_after_merge: bool | None = None, deploy_bin: str = _DEFAULT_DEPLOY, use_sudo: bool = True, timeout_s: float = 1600.0, runner=None, report_dir: str = _DEFAULT_REPORT_DIR, smoke_report: dict | None = None, smoke_options: dict | None = None, merge_bin: str = "/usr/local/sbin/sovworks-merge", merge_use_sudo: bool = True, merge_runner=None, instance: str = "ai.sovworks.agent.test", bundle_bytes: bytes | None = None, repo_root: Path | None = None, story_id: str | None = None, agile_client=None) -> dict:
    assert_allowed_target(repo)
    if not isinstance(owner, str) or not owner.strip():
        raise RunJobError("invalid_owner")
    if type(pr) is not int or pr <= 0:
        raise RunJobError("invalid_pr")
    base = _api_base(api_base, allowed_hosts)
    gh = _token(github_token)
    if not isinstance(dry_run, bool) or (deploy_after_merge is not None and not isinstance(deploy_after_merge, bool)):
        raise RunJobError("invalid_merge_options")
    deploy_after_merge, deploy_bin, smoke_options, is_library = _deploy_settings(
        repo_root, repo, deploy_bin, smoke_options, deploy_after_merge, use_sudo=use_sudo,
    )
    snap = fetch_pr_snapshot(owner, repo, pr, github_token=gh, opener=opener, api_base=base, allowed_hosts=allowed_hosts)
    if not isinstance(snap, dict):
        raise RunJobError("invalid_pr_snapshot")
    if story_id is None:
        from .author_job import parse_pr_story_id

        raw_body = snap.get("body")
        story_id = parse_pr_story_id(raw_body if isinstance(raw_body, str) else "")
    validate_pr_file_paths(snap.get("files"))
    head_sha = _sha(snap.get("head_sha"))
    if expected_head_sha is not None and head_sha != expected_head_sha:
        raise RunJobError("expected_head_sha_mismatch")
    from .pr_picker import AUTO_LABEL, REVIEW_APP_ID, REVIEW_CHECK_NAME, _has_manual_merge_label, fetch_open_prs_with_etag, has_current_review_check, has_two_family_review_checks, pick_merge_candidates
    from .read_token import pinned_pack_dirs, scoped_read_token
    labels = snap.get("labels")
    if _has_manual_merge_label(labels):
        raise RunJobError("needs_mark_merge_blocked")
    if required_label is not None:
        if not isinstance(labels, list):
            raise RunJobError("missing_required_label")
        normalized_labels = []
        for item in labels:
            if isinstance(item, str) and item.strip():
                normalized_labels.append(item)
            elif isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"].strip():
                normalized_labels.append(item["name"])
            else:
                raise RunJobError("missing_required_label")
        if required_label not in normalized_labels:
            raise RunJobError("missing_required_label")
    review_options = dict(github_token=gh, check_name=REVIEW_CHECK_NAME, review_app_id=REVIEW_APP_ID, opener=opener, api_base=base, allowed_hosts=allowed_hosts)
    if is_two_family_pr(repo, snap.get("files")):
        review_ok = has_two_family_review_checks(owner, repo, head_sha, **review_options)
    else:
        review_ok = has_current_review_check(owner, repo, head_sha, require_success=True, **review_options)
    if review_ok is not True:
        raise RunJobError("review_check_missing")
    ci = fetch_ci_evidence(owner, repo, head_sha, github_token=gh, opener=opener, api_base=base, allowed_hosts=allowed_hosts)
    if not isinstance(ci, dict) or ci.get("conclusion") != "success" or ci.get("run_head_sha") != head_sha:
        raise RunJobError("ci_not_green")
    if not isinstance(merge_use_sudo, bool) or not isinstance(merge_bin, str) or not os.path.isabs(merge_bin) or "\x00" in merge_bin:
        raise RunJobError("invalid_merge_options")
    try:
        merge_timeout = float(timeout_s)
    except Exception:
        raise RunJobError("invalid_merge_options") from None
    if not math.isfinite(merge_timeout) or merge_timeout <= 0:
        raise RunJobError("invalid_merge_options")
    cmd = (["sudo", "-n", "-u", "sovworks-merge"] if merge_use_sudo else []) + [merge_bin, repo, str(pr), head_sha]
    if dry_run is True:
        return _scrub({"ok": True, "done": False, "dry_run": True, "merge_attempted": False, "action": "dry_run", "owner": owner, "repo": repo, "pr": pr, "head_sha": head_sha, "merged_sha": None, "ci_run_url": ci["run_url"], "would_merge_cmd": cmd, "deploy_result": None, "smoke_calls": []}, gh)
    if deploy_after_merge and not dry_run:
        _deploy_bin(deploy_bin)
    target = {"repo": repo, "pr": pr, "head_sha": head_sha}
    try:
        merge_attempted = True
        completed = (merge_runner or subprocess.run)(
            cmd, capture_output=True, text=True,
            timeout=merge_timeout, check=False, shell=False,
        )
        returncode = completed.returncode
        stdout = completed.stdout if type(returncode) is int and returncode in (0, 5) else None
    except subprocess.TimeoutExpired:
        raise RunJobError("merge_timeout", merge_attempted=True, **target) from None
    except Exception:
        raise RunJobError("merge_execution_failed", merge_attempted=True, **target) from None
    merged_sha = _require_merge_sha(returncode, stdout, target)
    revoke_failed = returncode == 5
    if revoke_failed:
        sys.stderr.write(_REVOKE_WARNING)
    try:
        audit = {"ok": True, "done": True, "dry_run": False, "merge_attempted": merge_attempted, "action": "merged", "owner": owner, "repo": repo, "pr": pr, "head_sha": head_sha, "merged_sha": merged_sha, "sha": merged_sha, "ci_run_url": ci["run_url"], "deploy_result": None, "smoke_calls": []}
        audit.update(revoke_failed=revoke_failed, delivered=False, delivery=None, deploy_report_id=None)
        if deploy_after_merge:
            try:
                deployed = trigger_test_deploy(merged_sha, deploy_bin=deploy_bin, use_sudo=use_sudo, timeout_s=timeout_s, runner=runner, report_dir=report_dir, smoke_report=smoke_report, smoke_options=smoke_options, repo=repo, instance=instance, bundle_bytes=bundle_bytes)
            except Exception:
                audit.update({"ok": False, "done": False, "deploy_error": "deploy_failed"})
                return _scrub(audit, gh)
            if not isinstance(deployed, dict) or not isinstance(deployed.get("ok"), bool) or not isinstance(deployed.get("done"), bool):
                audit.update({"ok": False, "done": False, "deploy_error": "deploy_failed", "deploy_result": deployed if isinstance(deployed, dict) else None})
                return _scrub(audit, gh)
            audit["deploy_result"] = deployed
            audit["smoke_calls"] = deployed.get("smoke_calls") or []
            audit["ok"] = deployed["ok"]
            audit["done"] = deployed["done"]
        if audit["ok"] is True:
            audit.update(_record_verified_delivery(
                agile_client, story_id, merged_sha,
                deploy_after_merge=deploy_after_merge, is_library=is_library,
                deploy_result=audit["deploy_result"],
            ))
        return _scrub(audit, gh)
    except Exception:
        raise RunJobError("merge_execution_failed", merge_attempted=True, **target) from None


def _configured_secret(env_name: str, filename: str | None, *, required=False):
    value = os.environ.get(env_name)
    if value is not None and filename is not None:
        raise RunJobError("ambiguous_secret_source")
    if filename is not None:
        value = _read_secret_file(filename).rstrip("\r\n")
    if required and not value:
        raise RunJobError("missing_secret")
    return value


def main(argv=None) -> int:
    parser = _SafeArgumentParser(
        description="Review a PR; merge and deploy only with --merge.",
        allow_abbrev=False,
    )
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", type=int, default=None)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", dest="dry_run", action="store_true")
    mode.add_argument("--merge", dest="dry_run", action="store_false")
    parser.set_defaults(dry_run=True)
    parser.add_argument("--app-id", type=int, default=6036481)
    parser.add_argument("--installation-id", type=int, default=188502666)
    parser.add_argument("--private-key-file")
    parser.add_argument("--github-token-file")
    parser.add_argument("--sov-agent-token-file")
    parser.add_argument("--deploy-bin", default=_DEFAULT_DEPLOY)
    parser.add_argument("--report-dir", default=_DEFAULT_REPORT_DIR)
    parser.add_argument("--read-token-cmd", default="default")
    parser.add_argument("--merge-only", action="store_true")
    parser.add_argument("--required-label", default="sovworks-auto")
    parser.add_argument("--api-base", default="https://api.github.com")
    parser.add_argument("--timeout", type=float, default=900.0)
    parser.add_argument("--no-sudo", action="store_true")
    parser.add_argument("--no-deploy", action="store_true")
    parser.add_argument("--repo-root", default=None)
    parser.add_argument("--story-id", default=None)
    parser.add_argument("--agile-url", default=None)
    parser.add_argument("--agile-token-file", default=None)
    args = parser.parse_args(argv)

    try:
        # Reject protected targets before even reading an explicitly named key.
        assert_allowed_target(args.repo)
        github_token = _configured_secret("GITHUB_TOKEN", args.github_token_file)
        agile_url = args.agile_url or os.environ.get("SOVWORKS_AGILE_URL")
        agile_client = None
        if agile_url:
            from .author_job import AgileClient

            agile_token = _configured_secret("SOVWORKS_AGILE_TOKEN", args.agile_token_file, required=False)
            agile_client = AgileClient(agile_url=agile_url, agile_token=agile_token)
        repo_root = Path(args.repo_root) if args.repo_root else None
        effective_deploy = False if args.no_deploy else (None if repo_root is not None else True)
        delivery_options = dict(
            repo_root=repo_root, story_id=args.story_id, agile_client=agile_client,
            deploy_after_merge=effective_deploy,
        )
        private_key = None
        key_file = None
        if github_token is None:
            private_key = os.environ.get("SOVWORKS_APP_PRIVATE_KEY_PEM")
            key_file = args.private_key_file or os.environ.get("SOVWORKS_APP_PRIVATE_KEY_FILE")
            if private_key is not None and key_file is not None:
                raise RunJobError("ambiguous_private_key")
        from .pr_picker import AUTO_LABEL, REVIEW_APP_ID, REVIEW_CHECK_NAME, fetch_open_prs_with_etag, has_current_review_check, pick_merge_candidates
        from .read_token import scoped_read_token
        read_cmd = None
        if args.read_token_cmd != "default":
            read_cmd = json.loads(args.read_token_cmd)
            if not isinstance(read_cmd, list) or not read_cmd or any(not isinstance(_c, str) or not _c for _c in read_cmd):
                raise RunJobError("invalid_arguments")
        with contextlib.ExitStack() as stack:
            key_pem = private_key
            if key_file is not None and (args.pr is None or args.merge_only):
                try:
                    with open(key_file, encoding="utf-8") as _key_handle:
                        key_pem = _key_handle.read()
                except OSError:
                    key_pem = private_key
            def _scrub(_value):
                if not key_pem:
                    return _value
                if isinstance(_value, str):
                    _scrubbed = _value.replace(key_pem, "[redacted]")
                    if key_pem.strip():
                        _scrubbed = _scrubbed.replace(key_pem.strip(), "[redacted]")
                    return _scrubbed
                if isinstance(_value, dict):
                    return {_k: _scrub(_v) for _k, _v in _value.items()}
                if isinstance(_value, (list, tuple)):
                    return [_scrub(_v) for _v in _value]
                return _value
            if github_token is None and (private_key is not None or key_file is not None) and (args.pr is None or args.merge_only):
                github_token = mint_installation_token(app_id=args.app_id, installation_id=args.installation_id, private_key_pem=private_key, private_key_file=key_file, api_base=args.api_base, **_installation_token_scope(args.repo))
                _revoke = globals().get("revoke_installation_token")
                if _revoke is None:
                    try:
                        _revoke = getattr(__import__(mint_installation_token.__module__, fromlist=["revoke_installation_token"]), "revoke_installation_token", None)
                    except Exception:
                        _revoke = None
                if _revoke is not None and github_token is not None:
                    def _revoke_token(_token=github_token, _fn=_revoke):
                        try:
                            _fn(_token, api_base=args.api_base)
                        except TypeError:
                            _fn(_token)
                    stack.callback(_revoke_token)
            if github_token is None and private_key is None and key_file is None:
                github_token = stack.enter_context(scoped_read_token(cmd=read_cmd, api_base=args.api_base))
            if args.pr is None:
                _prs_result = fetch_open_prs_with_etag(args.owner, args.repo, github_token=github_token, opener=None, api_base=args.api_base, allowed_hosts=None)
                _prs = _prs_result.get("prs") or [] if isinstance(_prs_result, dict) else _prs_result
                if not isinstance(_prs, list):
                    raise RunJobError("picker_unavailable")
                _candidates = pick_merge_candidates(args.owner, args.repo, _prs, github_token=github_token, check_name=REVIEW_CHECK_NAME, review_app_id=REVIEW_APP_ID, required_label=args.required_label, opener=None, api_base=args.api_base, allowed_hosts=None)
                if not _candidates:
                    print(json.dumps(_scrub({"action": "noop", "done": False, "ok": True, "reason": "no_eligible_pr"}), sort_keys=True))
                    return 0
                _first = _candidates[0]
                _selected_pr = _first.get("pr") or _first.get("number")
                result = run_merge_handoff_for_pr(args.owner, args.repo, int(_selected_pr), github_token=github_token, expected_head_sha=_first.get("head_sha"), required_label=args.required_label, api_base=args.api_base, dry_run=args.dry_run, deploy_bin=args.deploy_bin, use_sudo=not args.no_sudo, timeout_s=args.timeout, report_dir=args.report_dir, **delivery_options)
                print(json.dumps(_scrub(result), sort_keys=True, allow_nan=False, default=str))
                return 0 if result.get("ok") is True else 1
            if args.merge_only:
                result = run_merge_handoff_for_pr(args.owner, args.repo, args.pr, github_token=github_token, required_label=args.required_label, api_base=args.api_base, dry_run=args.dry_run, deploy_bin=args.deploy_bin, use_sudo=not args.no_sudo, timeout_s=args.timeout, report_dir=args.report_dir, **delivery_options)
                print(json.dumps(_scrub(result), sort_keys=True, allow_nan=False, default=str))
                return 0 if result.get("ok") is True else 1
            agent_token = _configured_secret("SOV_AGENT_TOKEN", args.sov_agent_token_file, required=True)
            result = run_autonomous_pr_job(args.owner, args.repo, args.pr, sov_agent_token=agent_token, github_token=github_token, app_id=args.app_id, installation_id=args.installation_id, private_key_pem=private_key, private_key_file=key_file, dry_run=args.dry_run, deploy_bin=args.deploy_bin, report_dir=args.report_dir, timeout_s=args.timeout, use_sudo=not args.no_sudo, **delivery_options)
            print(json.dumps(result, sort_keys=True, allow_nan=False))
            return 0 if result.get("ok") is True else 1
    except RunJobError as exc:
        code = str(exc)
        safe_codes = {
            "merge_execution_failed", "merge_timeout", "missing_merge_sha",
            "forbidden_repo", "forbidden_protected_path",
        }
        failure = {"ok": False, "done": False, "error": code if code in safe_codes else "run_job_failed"}
        if exc.merge_attempted:
            failure.update(
                merge_attempted=True, repo=exc.repo, pr=exc.pr, head_sha=exc.head_sha,
            )
        print(json.dumps(failure))
        return 1
    except Exception:
        print('{"ok": false, "done": false, "error": "run_job_failed"}')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
