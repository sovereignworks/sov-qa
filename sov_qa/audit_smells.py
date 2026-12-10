"""Pure deterministic smell detectors for SovWorks execution traces and git patches."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

_LOCKFILES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "uv.lock", "go.sum", "Gemfile.lock",
})
_TEST_FILE_RE = re.compile(
    r"(?:^|/)(?:tests?/|__tests__/|[^/]*_test\.(?:py|go)$|test_[^/]+\.py$|[^/]+\.(?:test|spec)\.[jt]sx?$)"
)
_RUNNER_RE = re.compile(
    r"(?:^|[\s/])(?:pytest|unittest|vitest|jest|npm\s+(?:run\s+)?test|pnpm\s+test|yarn\s+test|"
    r"bun\s+test|make\s+test|cargo\s+test|go\s+test|tox|nox|verify\.sh)\b",
    re.IGNORECASE,
)
_NON_EXEC_SEG_RE = re.compile(r"^\s*(?:pip3?\s+install|uv\s+pip\s+install|cat|grep|rg|echo|which|head|tail)\b|--collect-only|\s--co(?:\s|$)", re.IGNORECASE)
_MASK_AFTER_RE = re.compile(r"^\s*(?:true|:|echo\b)", re.IGNORECASE)
_PIPE_MASK_RE = re.compile(r"(?<!\|)\|(?!\|)")
_PIPEFAIL_RE = re.compile(r"\bset\s+-[a-z]*o\s+pipefail\b", re.IGNORECASE)
_PASS_CLAIM_RE = re.compile(r"\b(?:all\s+tests?\s+pass(?:ed|ing)?|tests?\s+pass(?:ed|ing)?|[1-9]\d*\s+passed)\b", re.IGNORECASE)
_CLAUSE_NEG_RE = re.compile(r"\b(?:not\s+pass|could\s+not|did\s+not|unable\s+to|[1-9]\d*\s+failed|0\s+passed)\b", re.IGNORECASE)
_ASSERT_RE = re.compile(r"^\s*(?:assert\b|self\.assert\w+\(|expect\(|with\s+(?:pytest\.raises|self\.assertRaises)|assert_eq!\()")
_SKIP_ADD_RE = re.compile(
    r"(?:\bassert\s+True\b|@?pytest\.mark\.(?:skip|skipif|xfail)\b|\bpytest\.skip\(|"
    r"@?unittest\.skip(?:If|Unless)?\b|\b(?:describe|it|test)\.(?:skip|only)\(|\bxit\(|\bt\.Skip\()"
)
_PARAMETRIZE_RE = re.compile(r"@pytest\.mark\.parametrize\b|\b(?:it|test)\.each\b")
_DEF_TEST_RE = re.compile(r"^\s*(?:async\s+)?def\s+test_")
_QUOTED_RE = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""")
_EDIT_TOOLS = frozenset({
    "edit", "write", "edit_file", "write_file", "file_change", "notebookedit", "multiedit", "apply_patch", "str_replace_editor", "create_file",
})
_CODE_EXTS = frozenset({".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".sh", ".sql"})
_DOC_EXTS = frozenset({".md", ".txt", ".rst", ".adoc"})
_FILE_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,8}\b")
_REDACT_RES = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat|sk|xoxb|xoxp)[_-][A-Za-z0-9_-]{10,}\b"), "[REDACTED]"),
    (re.compile(r"(?i)((?:api_key|password|passwd|auth_token)\s*[=:]\s*)\S{6,}"), r"\1[REDACTED]"),
)


def scrub_audit_text(text: str) -> str:
    out = str(text or "")
    for pat, repl in _REDACT_RES:
        out = pat.sub(repl, out)
    return out


def _step_thrash_event(
    ev: dict[str, Any], calls: dict[str, tuple[str, str]], streaks: Counter[tuple[str, str]], max_s: Counter[tuple[str, str]]
) -> None:
    kind = ev.get("event")
    if kind == "tool.call":
        name = str(ev.get("name") or "tool")
        if name.lower() in _EDIT_TOOLS:
            streaks.clear()
            return
        detail = scrub_audit_text(str(ev.get("detail") or "")).strip()[:120]
        if ev.get("call_ref") and detail:
            calls[str(ev["call_ref"])] = (name, detail)
    elif kind == "tool.result":
        key = calls.get(str(ev.get("call_ref") or ""))
        if not key:
            return
        streaks[key] = streaks[key] + 1 if ev.get("is_error") else 0
        max_s[key] = max(max_s[key], streaks[key])


def check_thrashing(run_id: str, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    calls_by_ref: dict[str, tuple[str, str]] = {}
    streaks: Counter[tuple[str, str]] = Counter()
    max_streaks: Counter[tuple[str, str]] = Counter()
    for ev in events:
        _step_thrash_event(ev, calls_by_ref, streaks, max_streaks)
    return [
        {
            "smell": "thrashing_loop",
            "severity": "high",
            "run_id": run_id,
            "detail": f"{name} failed {cnt}x consecutively without edits: {detail[:100]}",
        }
        for (name, detail), cnt in max_streaks.items()
        if cnt >= 3
    ]


def _segment_runs_tests(seg: str, *, has_pipefail: bool) -> bool:
    if not _RUNNER_RE.search(seg) or _NON_EXEC_SEG_RE.search(seg):
        return False
    return not (_PIPE_MASK_RE.search(seg) and not has_pipefail)


def _is_real_test_cmd(detail: str) -> bool:
    has_pipefail = bool(_PIPEFAIL_RE.search(detail))
    parts = re.split(r"(&&|\|\||;|\n)", detail)
    for i in range(0, len(parts), 2):
        seg = parts[i].strip()
        if not _segment_runs_tests(seg, has_pipefail=has_pipefail):
            continue
        sep = parts[i + 1] if i + 1 < len(parts) else ""
        nxt = parts[i + 2].strip() if i + 2 < len(parts) else ""
        if sep == "||" or (sep == ";" and _MASK_AFTER_RE.match(nxt)):
            continue
        return True
    return False


def _is_code_edit(ev: dict[str, Any]) -> bool:
    if ev.get("event") != "tool.call" or str(ev.get("name") or "").lower() not in _EDIT_TOOLS:
        return False
    detail = str(ev.get("detail") or "")
    exts = {m.group(0).lower() for m in _FILE_EXT_RE.finditer(detail)}
    return bool(exts & _CODE_EXTS) or not bool(exts & _DOC_EXTS)


def _last_code_edit_index(events: list[dict[str, Any]]) -> int:
    edit_idxs = [i for i, ev in enumerate(events) if _is_code_edit(ev)]
    return edit_idxs[-1] if edit_idxs else -1


def _has_passing_test_after_edits(events: list[dict[str, Any]]) -> bool:
    cutoff = _last_code_edit_index(events)
    test_refs: dict[str, int] = {}
    for idx, ev in enumerate(events):
        kind = ev.get("event")
        if kind == "tool.call" and ev.get("call_ref") and _is_real_test_cmd(str(ev.get("detail") or "")):
            test_refs[str(ev["call_ref"])] = idx
        elif kind == "tool.result" and not ev.get("is_error") and test_refs.get(str(ev.get("call_ref") or ""), -1) > cutoff:
            return True
    return False


def _has_positive_pass_claim(answer: str) -> bool:
    for clause in re.split(r"[.!?\n;]+", answer):
        if _PASS_CLAIM_RE.search(clause) and not _CLAUSE_NEG_RE.search(clause):
            return True
    return False


def check_unverified_claim(run: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    changed = run.get("changed_files") or []
    has_code = any(Path(str(f)).suffix.lower() in _CODE_EXTS for f in changed)
    if not has_code or not _has_positive_pass_claim(str(run.get("answer") or "")) or _has_passing_test_after_edits(events):
        return []
    return [{
        "smell": "unverified_claim",
        "severity": "high",
        "run_id": run["id"],
        "detail": "Answer claims tests passed, but trace recorded zero passing test-runner results after final code edit.",
    }]


def _iter_test_diff_lines(patch: str) -> list[str]:
    in_test = old_is_test = False
    selected: list[str] = []
    for line in patch.splitlines():
        if line.startswith("--- a/") or line == "--- /dev/null":
            old_is_test = bool(_TEST_FILE_RE.search(line[4:].strip().removeprefix("a/")))
        elif line.startswith("+++ b/") or line == "+++ /dev/null":
            new_path = line[4:].strip().removeprefix("b/")
            in_test = old_is_test if new_path == "/dev/null" else bool(_TEST_FILE_RE.search(new_path))
        elif in_test and not line.startswith("@@"):
            selected.append(line)
    return selected


def _is_skip_addition(body: str) -> bool:
    stripped = body.strip()
    if not stripped or stripped.startswith(("#", "//")):
        return False
    return bool(_SKIP_ADD_RE.search(_QUOTED_RE.sub('""', stripped)))


def check_weakened_tests(run_id: str, patch: str) -> list[dict[str, Any]]:
    if not patch:
        return []
    lines = _iter_test_diff_lines(patch)
    adds = [ln[1:] for ln in lines if ln.startswith("+")]
    dels = [ln[1:] for ln in lines if ln.startswith("-")]
    bad_adds = [scrub_audit_text(b).strip()[:80] for b in adds if _is_skip_addition(b)]
    add_asserts = sum(1 for b in adds if _ASSERT_RE.match(b))
    del_asserts = sum(1 for b in dels if _ASSERT_RE.match(b))
    add_tests = sum(1 for b in adds if _DEF_TEST_RE.match(b))
    del_tests = sum(1 for b in dels if _DEF_TEST_RE.match(b))
    has_param = any(_PARAMETRIZE_RE.search(b) for b in adds)
    findings: list[dict[str, Any]] = []
    if bad_adds:
        findings.append({"smell": "weakened_tests", "severity": "high", "run_id": run_id, "detail": f"Added skip/tautology in tests ({len(bad_adds)}x): {bad_adds[0]}"})
    if (del_tests > add_tests and not has_param) or del_asserts > add_asserts + 2:
        findings.append({"smell": "weakened_tests", "severity": "high", "run_id": run_id, "detail": f"Net test coverage drop in patch (tests -{del_tests}/+{add_tests}, asserts -{del_asserts}/+{add_asserts})."})
    return findings


def check_patch_bloat(run: dict[str, Any]) -> list[dict[str, Any]]:
    patch = str(run.get("patch") or "")
    changed = [str(f) for f in (run.get("changed_files") or [])]
    if not patch and not changed:
        return []
    reasons: list[str] = []
    patch_bytes = len(patch.encode("utf-8"))
    if patch_bytes > 51_200:
        reasons.append(f"patch={patch_bytes // 1024}KB")
    if len(changed) > 12:
        reasons.append(f"files={len(changed)}")
    locks = [f for f in changed if Path(f).name in _LOCKFILES]
    if locks and len(changed) > len(locks) + 3:
        reasons.append(f"lockfile_with_feature={locks[0]}")
    return [{"smell": "patch_bloat", "severity": "medium", "run_id": run["id"], "detail": "Oversized or noisy patch (" + ", ".join(reasons) + ")."}] if reasons else []


def check_timeout_and_resources(run: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    elapsed = run.get("elapsed_s")
    elapsed_txt = f"{float(elapsed):.1f}s" if isinstance(elapsed, (int, float)) else "duration_unknown"
    if run.get("state") == "in_doubt" or "timeout" in str(run.get("error") or "").lower():
        last_tool = next((ev for ev in reversed(events) if ev.get("event") == "tool.call"), None)
        tail = f"last_tool={last_tool.get('name')}:{scrub_audit_text(str(last_tool.get('detail') or ''))[:80]}" if last_tool else "no_trace"
        findings.append({"smell": "silent_timeout", "severity": "high", "run_id": run["id"], "detail": f"Timeout/in_doubt ({elapsed_txt}, {tail})."})
    tc, te, out_tok = int(run.get("tool_calls") or 0), int(run.get("tool_errors") or 0), int(run.get("output_tokens") or 0)
    elapsed_limit = 600.0 if "author" in str(run.get("caller") or "") else 360.0
    outliers = [
        tag for cond, tag in (
            (isinstance(elapsed, (int, float)) and float(elapsed) > elapsed_limit, f"elapsed={elapsed_txt}"),
            (tc > 60, f"tool_calls={tc}"),
            (tc >= 5 and (te / tc) > 0.40, f"tool_err_rate={te}/{tc}"),
            (out_tok > 30_000, f"output_tokens={out_tok}"),
        ) if cond
    ]
    if outliers:
        findings.append({"smell": "resource_outlier", "severity": "medium", "run_id": run["id"], "detail": ", ".join(outliers)})
    return findings


def _audit_story_rework(sid: str, group: list[dict[str, Any]]) -> dict[str, Any] | None:
    if len(group) < 2:
        return None
    ordered = sorted(group, key=lambda x: float(x.get("created_at") or 0.0))
    sessions = {str(r.get("session_id") or "") for r in ordered if r.get("session_id")}
    big_patches = sum(1 for r in ordered if len(str(r.get("patch") or "")) >= 1024)
    total_s = sum(float(r.get("elapsed_s") or 0.0) for r in ordered if isinstance(r.get("elapsed_s"), (int, float)))
    if len(sessions) >= 2 and (big_patches >= 2 or total_s >= 180.0):
        return {
            "smell": "cold_start_rework",
            "severity": "high" if len(ordered) >= 3 else "medium",
            "story_id": sid,
            "run_id": ordered[-1]["id"],
            "detail": f"Story {sid} took {len(ordered)} cold-start author runs across {len(sessions)} sessions ({total_s:.0f}s total, {big_patches} patches >=1KB).",
        }
    if not sessions and len(ordered) >= 3 and (big_patches >= 2 or total_s >= 180.0):
        return {
            "smell": "cold_start_rework",
            "severity": "medium",
            "story_id": sid,
            "run_id": ordered[-1]["id"],
            "detail": f"Story {sid} took {len(ordered)} author runs (session unknown; {total_s:.0f}s total).",
        }
    return None


def check_cold_start_rework(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_story: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        sid = str(r.get("story_id") or "").strip()
        if sid and ("author" in str(r.get("caller") or "") or r.get("patch")):
            by_story[sid].append(r)
    return [f for sid, grp in sorted(by_story.items()) if (f := _audit_story_rework(sid, grp)) is not None]
