"""Scoped installation tokens and bounded GitHub transport.

Findings: implemented from the supplied excerpts; no commands, filesystem
reads, service calls, or tests were executed. Existing files are unchanged.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from .auto_merge_orchestrator import build_github_opener

DEFAULT_READ_TOKEN_CMD = ("sudo", "-n", "-u", "sovworks-merge", "/usr/local/sbin/sovworks-read-token")
DEFAULT_MIRROR_ROOT = "/var/lib/sovworks/mirrors/sovereignworks"
ALLOWED_API_HOSTS = frozenset({"api.github.com"})
_MAX_JSON = 4 * 1024 * 1024


class ReadTokenError(RuntimeError):
    """Contains only fixed, non-secret error codes."""


def _token(value):
    if not isinstance(value, str) or not value or not value.isascii():
        raise ValueError("invalid_token")
    if any(ch.isspace() or ord(ch) < 33 or ord(ch) == 127 for ch in value):
        raise ValueError("invalid_token")
    return value


def _base(value, allowed_hosts=None):
    try:
        hosts = ALLOWED_API_HOSTS if allowed_hosts is None else (
            {allowed_hosts.lower()} if isinstance(allowed_hosts, str)
            else {host.lower() for host in allowed_hosts}
        )
        if not isinstance(value, str) or any(ord(c) < 33 or ord(c) == 127 for c in value):
            raise ValueError
        parsed = urllib.parse.urlsplit(value)
        loopback = allowed_hosts is not None and parsed.hostname in {"127.0.0.1", "localhost"} and parsed.hostname in hosts
        if (parsed.hostname not in hosts or parsed.username is not None
                or parsed.password is not None or parsed.query or parsed.fragment
                or parsed.path not in {"", "/"}
                or parsed.scheme not in ({"https", "http"} if loopback else {"https"})):
            raise ValueError
        parsed.port
        return value.rstrip("/")
    except Exception:
        raise ValueError("invalid_api_base") from None


def _scrub(value, *secrets):
    if isinstance(value, dict):
        return {_scrub(str(k), *secrets): _scrub(v, *secrets) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_scrub(v, *secrets) for v in value]
    if not isinstance(value, str):
        return value
    for secret in sorted({s for s in secrets if isinstance(s, str) and s}, key=len, reverse=True):
        value = value.replace(secret, "[redacted]")
    prefix = "gh" + "[pso ur]".replace(" ", "") + "_"
    value = re.sub(prefix + r"[A-Za-z0-9_]+", "[redacted]", value)
    value = re.sub(r"github_pat_[A-Za-z0-9_]+", "[redacted]", value)
    value = re.sub(r"(?i)\b(?:bearer|token)\s+\S+", "[redacted]", value)
    return value


def _request(method, url, token, *, opener=None, timeout_s=30.0, headers=None, payload=None, accepted=(200,)):
    """Injected openers must enforce the same no-redirect contract."""
    response = None
    try:
        request_headers = {"Authorization": "token " + _token(token), "Accept": "application/vnd.github+json"}
        request_headers.update(headers or {})
        data = None
        if payload is not None:
            data = json.dumps(payload, allow_nan=False).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
        transport = opener if opener is not None else build_github_opener()
        try:
            response = transport.open(request, timeout=timeout_s)
        except urllib.error.HTTPError as exc:
            response = exc
        status = response.getcode()
        if status not in accepted:
            raise ValueError
        response_headers = response.headers
        if status in {204, 304, 401}:
            return status, response_headers, None
        body = response.read(_MAX_JSON + 1)
        if len(body) > _MAX_JSON:
            raise ValueError
        return status, response_headers, json.loads(body)
    except Exception:
        raise ValueError("github_request_failed") from None
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass


def mint_read_token(*, cmd=None, timeout_s=15.0) -> str:
    try:
        command = DEFAULT_READ_TOKEN_CMD if cmd is None else cmd
        if not isinstance(command, (list, tuple)) or not command:
            raise ValueError
        if any(not isinstance(part, str) or not part or "\x00" in part for part in command):
            raise ValueError
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout_s, check=False, shell=False)
        if result.returncode != 0 or not isinstance(result.stdout, str):
            raise ValueError
        output = result.stdout
        # Permit a single conventional line terminator, never extra lines/spaces.
        if output.endswith("\r\n"):
            output = output[:-2]
        elif output.endswith("\n"):
            output = output[:-1]
        return _token(output)
    except Exception:
        raise ReadTokenError("read_token_mint_failed") from None


def revoke_installation_token(token: str, *, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=15.0) -> bool:
    try:
        base = _base(api_base, allowed_hosts)
        _request("DELETE", base + "/installation/token", token, opener=opener,
                 timeout_s=timeout_s, accepted=(204, 401))
        return True
    except Exception:
        raise ReadTokenError("read_token_revoke_failed") from None


@contextmanager
def scoped_read_token(*, cmd=None, opener=None, api_base="https://api.github.com", allowed_hosts=None, timeout_s=15.0):
    try:
        _base(api_base, allowed_hosts)
    except Exception:
        raise ReadTokenError("read_token_revoke_failed") from None
    token = mint_read_token(cmd=cmd, timeout_s=timeout_s)
    body_error = None
    try:
        yield token
    except BaseException as exc:
        body_error = exc
        raise
    finally:
        try:
            revoke_installation_token(token, opener=opener, api_base=api_base,
                                      allowed_hosts=allowed_hosts, timeout_s=timeout_s)
        except BaseException:
            if body_error is None:
                raise ReadTokenError("read_token_revoke_failed") from None
            body_error.add_note("read_token_revoke_failed")
