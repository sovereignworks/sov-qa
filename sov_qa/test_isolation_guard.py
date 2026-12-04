"""Fail-closed test isolation helpers; importing this module performs no I/O."""

import argparse
import json
import os
import re
import shlex
import urllib.request
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit


class TestIsolationError(RuntimeError):
    """An isolation failure identified solely by a fixed, non-secret code."""

    __test__ = False
    _CODES = frozenset({
        "prod_dsn_refused", "invalid_dsn", "invalid_worker_id",
        "invalid_url", "outbound_blocked_under_pytest",
    })

    def __init__(self, code):
        self.code = code if isinstance(code, str) and code in self._CODES else "invalid_dsn"
        super().__init__(self.code)


def is_pytest_active(env=None) -> bool:
    environment = os.environ if env is None else env
    return bool(environment.get("PYTEST_CURRENT_TEST"))


def guard_notifier_send(target, *, payload=None, env=None, raise_on_pytest=False) -> dict:
    if is_pytest_active(env):
        if raise_on_pytest:
            raise TestIsolationError("outbound_blocked_under_pytest")
        return {
            "sent": False, "suppressed": True,
            "reason": "pytest_active", "target": str(target),
        }
    return {
        "sent": False, "suppressed": False,
        "allowed": True, "target": str(target),
    }


def guarded_notify_webhook(url, payload, *, timeout_s=5.0, headers=None,
                           env=None, opener=None) -> dict:
    try:
        if not isinstance(url, str) or any(c.isspace() or ord(c) < 32 for c in url):
            raise ValueError
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError
        parsed.port  # Validate port syntax without opening a connection.
    except (ValueError, TypeError):
        raise TestIsolationError("invalid_url") from None

    if is_pytest_active(env):
        return {
            "sent": False, "suppressed": True,
            "reason": "pytest_active", "url": url,
        }

    request_headers = {"Content-Type": "application/json"}
    if headers is not None:
        request_headers.update(headers)
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers=request_headers, method="POST",
    )
    send = urllib.request.urlopen if opener is None else opener
    with send(request, timeout=timeout_s) as response:
        status = getattr(response, "status", None)
        if status is None:
            status = response.getcode()
    return {"sent": True, "suppressed": False, "status": status}


_RESERVED_DATABASES = frozenset({
    "sov", "sovworks", "publishing", "postgres", "template0", "template1",
    "prod", "production", "main", "live",
})


def require_test_dsn(dsn) -> str:
    try:
        if not isinstance(dsn, str) or not dsn:
            raise ValueError
        if any(ord(c) < 32 or ord(c) == 127 for c in dsn):
            raise ValueError
        if re.search(r"%(?![0-9A-Fa-f]{2})", dsn):
            raise ValueError
        parsed = urlsplit(dsn)
        if parsed.scheme not in {"postgresql", "postgres"} or parsed.fragment:
            raise ValueError
        host = parsed.hostname
        parsed.port
        database = unquote(parsed.path.lstrip("/"), errors="strict")
        query = parse_qsl(parsed.query, keep_blank_values=True, errors="strict")
    except (ValueError, TypeError, UnicodeError):
        raise TestIsolationError("invalid_dsn") from None

    name = database.lower()
    if (
        not host or host.lower() not in {"127.0.0.1", "localhost", "::1"}
        or not name or "/" in name
        or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in name)
        or name in _RESERVED_DATABASES
        or not (name == "test" or name.endswith("_test") or name.startswith("test_"))
    ):
        raise TestIsolationError("prod_dsn_refused")

    # Connection query overrides could defeat the authority/path checks above.
    if any(key.lower() in {"host", "hostaddr", "port", "dbname", "service", "servicefile"}
           for key, _ in query):
        raise TestIsolationError("prod_dsn_refused")
    return dsn


def _without_search_path(options):
    # libpq options use backslash escaping, not shell quote processing.
    lexer = shlex.shlex(options, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    lexer.quotes = ""
    try:
        tokens = list(lexer)
    except ValueError:
        raise TestIsolationError("invalid_dsn") from None

    remaining = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "-c":
            if index + 1 >= len(tokens) or "=" not in tokens[index + 1]:
                raise TestIsolationError("invalid_dsn")
            assignment = tokens[index + 1]
            if assignment.split("=", 1)[0].lower().replace("-", "_") != "search_path":
                remaining.extend((token, assignment))
            index += 2
            continue
        if token.startswith("-c"):
            assignment = token[2:]
            if "=" not in assignment:
                raise TestIsolationError("invalid_dsn")
            if assignment.split("=", 1)[0].lower().replace("-", "_") == "search_path":
                index += 1
                continue
        if token.startswith("--"):
            setting = token[2:].split("=", 1)[0].lower().replace("-", "_")
            if setting == "search_path":
                if "=" not in token:
                    raise TestIsolationError("invalid_dsn")
                index += 1
                continue
        remaining.append(token)
        index += 1
    return remaining


def worker_test_dsn(dsn, worker_id=None, *, env=None) -> tuple[str, str]:
    require_test_dsn(dsn)
    environment = os.environ if env is None else env
    if worker_id is None:
        worker_id = environment.get("PYTEST_XDIST_WORKER", "master")
    if not isinstance(worker_id, str) or re.fullmatch(r"[A-Za-z0-9_]+", worker_id) is None:
        raise TestIsolationError("invalid_worker_id")
    schema = f"sov_test_{worker_id.lower()}"
    # PostgreSQL truncates identifiers beyond 63 bytes, risking worker collisions.
    if len(schema.encode("ascii")) > 63:
        raise TestIsolationError("invalid_worker_id")

    parsed = urlsplit(dsn)
    pairs = parse_qsl(parsed.query, keep_blank_values=True, errors="strict")
    preserved = []
    option_tokens = []
    for key, value in pairs:
        if key == "options":
            option_tokens.extend(_without_search_path(value))
        else:
            preserved.append((key, value))
    option_tokens.extend(("-c", f"search_path={schema}"))
    options = " ".join(
        "".join("\\" + char if char.isspace() or char == "\\" else char
                for char in token)
        for token in option_tokens
    )
    preserved.append(("options", options))
    isolated_dsn = urlunsplit((
        parsed.scheme, parsed.netloc, parsed.path,
        urlencode(preserved), parsed.fragment,
    ))
    return isolated_dsn, schema


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check test isolation without network access.")
    checks = parser.add_mutually_exclusive_group(required=True)
    checks.add_argument("--check-dsn", metavar="DSN")
    checks.add_argument("--check-pytest-env", action="store_true")
    arguments = parser.parse_args(argv)
    if arguments.check_pytest_env:
        print(json.dumps({"pytest_active": is_pytest_active()}))
        return 0
    try:
        require_test_dsn(arguments.check_dsn)
    except TestIsolationError as error:
        print(json.dumps({"valid": False, "error": error.code}))
        return 1
    print(json.dumps({"valid": True}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
