"""Quote-aware shell command parser for detecting genuine, unmasked test-runner executions."""
from __future__ import annotations

import re
import shlex
from pathlib import Path

_SINGLE_RUNNERS = frozenset({"pytest", "py.test", "unittest", "vitest", "jest", "tox", "nox", "verify.sh"})
_TWO_TOK_RUNNERS = frozenset({
    ("npm", "test"), ("npm", "t"), ("pnpm", "test"), ("yarn", "test"), ("bun", "test"),
    ("make", "test"), ("make", "check"), ("cargo", "test"), ("go", "test"), ("mvn", "test"), ("dotnet", "test"),
})
_NON_EXEC_FLAGS = frozenset({
    "--collect-only", "--co", "--version", "-V", "--help", "-h", "--fixtures", "--markers", "--no-run", "--listTests", "--notest",
})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_QUOTED_RE = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'[^']*')""")
_HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


def _skip_opt_flags(tokens: list[str], idx: int) -> int:
    while idx < len(tokens) and tokens[idx].startswith("-"):
        has_arg = idx + 1 < len(tokens) and not tokens[idx + 1].startswith("-") and "=" not in tokens[idx]
        idx += 2 if has_arg else 1
    return idx


def _wrapper_advance(tokens: list[str], i: int) -> int:
    tok = tokens[i]
    base = Path(tok).name.lower()
    nxt = tokens[i + 1].lower() if i + 1 < len(tokens) else ""
    if _ENV_ASSIGN_RE.fullmatch(tok) or base in ("env", "time", "bash", "sh", "npx"):
        return i + 1
    if base in ("poetry", "uv", "pipenv", "hatch") and nxt == "run":
        return _skip_opt_flags(tokens, i + 2)
    if (base in ("python", "python3") and nxt == "-m") or (base == "timeout" and i + 1 < len(tokens)):
        return i + 2
    return i


def _strip_wrappers(tokens: list[str]) -> list[str]:
    i = 0
    while i < len(tokens):
        nxt_i = _wrapper_advance(tokens, i)
        if nxt_i == i:
            break
        i = nxt_i
    return tokens[i:]


def _segment_runs_tests(seg: str, *, has_pipefail: bool) -> bool:
    stripped = seg.strip()
    if not stripped or stripped.startswith("#"):
        return False
    unquoted = _QUOTED_RE.sub('""', stripped)
    if re.search(r"(?<!\|)\|(?!\|)", unquoted) and not has_pipefail:
        return False
    try:
        tokens = shlex.split(stripped, comments=True)
    except ValueError:
        tokens = stripped.split()
    rem = _strip_wrappers(tokens)
    if not rem or any(t in _NON_EXEC_FLAGS for t in rem[1:]):
        return False
    cmd = Path(rem[0]).name.lower()
    if cmd in _SINGLE_RUNNERS:
        return True
    arg1 = rem[1].lower() if len(rem) > 1 else ""
    arg2 = rem[2].lower() if len(rem) > 2 else ""
    return (cmd, arg1) in _TWO_TOK_RUNNERS or (cmd in ("npm", "pnpm", "yarn", "bun") and arg1 == "run" and (arg2 == "test" or arg2.startswith("test:")))


def _apply_set_tok(tok: str, nxt: str, errexit: bool, pipefail: bool) -> tuple[bool, bool]:
    if len(tok) < 2 or tok[0] not in ("-", "+") or tok[1] == tok[0]:
        return errexit, pipefail
    enable = tok[0] == "-"
    flags = tok[1:]
    if "e" in flags or ("o" in flags and nxt == "errexit"):
        errexit = enable
    if "o" in flags and nxt == "pipefail":
        pipefail = enable
    return errexit, pipefail


def _update_shell_opts(seg: str, errexit: bool, pipefail: bool) -> tuple[bool, bool]:
    try:
        toks = shlex.split(seg, comments=True)
    except ValueError:
        toks = seg.split()
    if not toks or toks[0] != "set":
        return errexit, pipefail
    for idx, tok in enumerate(toks[1:], start=1):
        if tok == "--":
            break
        nxt = toks[idx + 1] if idx + 1 < len(toks) else ""
        errexit, pipefail = _apply_set_tok(tok, nxt, errexit, pipefail)
    return errexit, pipefail


def _is_bg_amp(detail: str, i: int) -> bool:
    prev = detail[i - 1] if i > 0 else ""
    nxt = detail[i + 1] if i + 1 < len(detail) else ""
    return prev not in (">", "<", "&", "|") and nxt not in (">", "&")


def _scan_quoted(detail: str, i: int, quote: str, buf: list[str]) -> tuple[int, str]:
    ch = detail[i]
    if quote == '"' and ch == "\\" and i + 1 < len(detail):
        buf.append(detail[i : i + 2])
        return i + 2, quote
    buf.append(ch)
    return i + 1, ("" if ch == quote else quote)


def _match_sep(detail: str, i: int) -> str:
    if detail[i : i + 2] in ("&&", "||"):
        return detail[i : i + 2]
    ch = detail[i]
    if ch in (";", "\n") or (ch == "&" and _is_bg_amp(detail, i)):
        return ch
    return ""


def _scan_escape_or_comment(detail: str, i: int, buf: list[str]) -> int:
    ch = detail[i]
    if ch == "\\" and i + 1 < len(detail):
        buf.append(" " if detail[i + 1] == "\n" else detail[i : i + 2])
        return i + 2
    if ch == "#" and (not buf or buf[-1].isspace()):
        nl = detail.find("\n", i)
        return len(detail) if nl == -1 else nl
    return i


def _split_shell_segments(detail: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    buf: list[str] = []
    quote = ""
    i, n = 0, len(detail)
    while i < n:
        ch = detail[i]
        if quote:
            i, quote = _scan_quoted(detail, i, quote, buf)
        elif (nxt := _scan_escape_or_comment(detail, i, buf)) != i:
            i = nxt
        elif ch in ("'", '"'):
            quote, i = ch, i + 1
            buf.append(ch)
        elif sep := _match_sep(detail, i):
            out.append(("".join(buf).strip(), sep))
            buf, i = [], i + len(sep)
        else:
            buf.append(ch)
            i += 1
    out.append(("".join(buf).strip(), ""))
    return [(s, sep) for s, sep in out if s]


def _strip_heredocs(detail: str) -> str:
    kept: list[str] = []
    end_marker: str | None = None
    for line in detail.splitlines():
        if end_marker is not None:
            if line.strip() == end_marker:
                end_marker = None
            continue
        kept.append(line)
        m = _HEREDOC_RE.search(line)
        if m and not line.lstrip().startswith("#"):
            end_marker = m.group(2)
    return "\n".join(kept)


def is_real_test_cmd(detail: str) -> bool:
    segs = _split_shell_segments(_strip_heredocs(detail))
    errexit = pipefail = False
    for idx, (seg, sep) in enumerate(segs):
        errexit, pipefail = _update_shell_opts(seg, errexit, pipefail)
        prev_sep = segs[idx - 1][1] if idx > 0 else ""
        if prev_sep == "||" or sep in ("||", "&") or not _segment_runs_tests(seg, has_pipefail=pipefail):
            continue
        tail_seps = [s_sep for _, s_sep in segs[idx:-1]]
        if not tail_seps or all(s_sep == "&&" for s_sep in tail_seps):
            return True
        if errexit and sep in (";", "\n") and all(s_sep in (";", "\n") for s_sep in tail_seps):
            return True
    return False
