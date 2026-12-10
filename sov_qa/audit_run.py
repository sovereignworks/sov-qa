"""Deterministic execution-trace & diff forensic smell auditor (sov-audit-run)."""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .http_util import AgentClient, scrub_secrets

_LOCKFILES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "uv.lock",
})
_TEST_FILE_RE = re.compile(r"(?:^|/)(?:tests?/|[^/]*_test\.py$|test_[^/]+\.py$|[^/]+\.(?:test|spec)\.[jt]sx?$)")
_TEST_CMD_RE = re.compile(r"\b(?:pytest|unittest|vitest|jest|npm\s+test|cargo\s+test|go\s+test|verify\.sh)\b", re.IGNORECASE)
_PASS_CLAIM_RE = re.compile(r"\b(?:all\s+tests?\s+pass(?:ed|ing)?|tests?\s+pass(?:ed|ing)?|\d+\s+passed)\b", re.IGNORECASE)
_ASSERT_RE = re.compile(r"^\s*(?:assert\b|self\.assert\w+\(|expect\()")
_SKIP_ADD_RE = re.compile(r"\b(?:assert\s+True\b|pytest\.skip\(|unittest\.skip\b|(?:it|test)\.skip\()")
_DEF_TEST_RE = re.compile(r"^\s*def\s+test_")
_CODE_EXTS = frozenset({".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".sh", ".sql"})
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_MAX_JUDGE_BYTES = 16 * 1024


def _scrub(text: str) -> str:
    return _BEARER_RE.sub(r"\1[REDACTED]", scrub_secrets(text))


def _parse_json_line(line: str) -> dict[str, Any] | None:
    text = line.strip()
    if not text.startswith("{"):
        return None
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _load_trace_events(trace_path: str | None) -> list[dict[str, Any]]:
    if not trace_path:
        return []
    p = Path(trace_path)
    if not p.is_file():
        return []
    try:
        raw = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [obj for line in raw if (obj := _parse_json_line(line)) is not None]


def _count_tool_failures(events: list[dict[str, Any]]) -> Counter[tuple[str, str]]:
    calls_by_ref: dict[str, tuple[str, str]] = {}
    fails: Counter[tuple[str, str]] = Counter()
    for ev in events:
        kind = ev.get("event")
        if kind == "tool.call" and ev.get("call_ref"):
            calls_by_ref[str(ev["call_ref"])] = (str(ev.get("name") or "tool"), str(ev.get("detail") or "")[:120].strip())
        elif kind == "tool.result" and ev.get("is_error"):
            ref = str(ev.get("call_ref") or "")
            key = calls_by_ref.get(ref) or (str(ev.get("name") or "tool"), str(ev.get("snippet") or "")[:80].strip())
            fails[key] += 1
    return fails


def _check_thrashing(run_id: str, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "smell": "thrashing_loop",
            "severity": "high",
            "run_id": run_id,
            "detail": _scrub(f"{name} failed {count}x on similar target: {detail[:100]}"),
        }
        for (name, detail), count in _count_tool_failures(events).items()
        if count >= 3
    ]


def _has_passing_test_event(events: list[dict[str, Any]]) -> bool:
    test_refs: set[str] = set()
    for ev in events:
        if ev.get("event") == "tool.call" and _TEST_CMD_RE.search(str(ev.get("detail") or "")):
            ref = str(ev.get("call_ref") or "")
            if not ref:
                return True
            test_refs.add(ref)
        elif ev.get("event") == "tool.result" and str(ev.get("call_ref") or "") in test_refs and not ev.get("is_error"):
            return True
    return False


def _check_unverified_claim(run: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    changed = run.get("changed_files") or []
    has_code = any(Path(str(f)).suffix.lower() in _CODE_EXTS for f in changed)
    if not has_code or not _PASS_CLAIM_RE.search(str(run.get("answer") or "")) or _has_passing_test_event(events):
        return []
    return [{
        "smell": "unverified_claim",
        "severity": "high",
        "run_id": run["id"],
        "detail": "Answer claims tests passed, but trace recorded zero passing test-runner invocations.",
    }]


def _iter_test_diff_lines(patch: str) -> list[str]:
    in_test = False
    selected: list[str] = []
    for line in patch.splitlines():
        if line.startswith("+++ "):
            in_test = bool(_TEST_FILE_RE.search(line[4:].strip().removeprefix("b/")))
        elif in_test and not line.startswith(("---", "@@")):
            selected.append(line)
    return selected


def _check_weakened_tests(run_id: str, patch: str) -> list[dict[str, Any]]:
    if not patch:
        return []
    lines = _iter_test_diff_lines(patch)
    adds = [ln[1:] for ln in lines if ln.startswith("+")]
    dels = [ln[1:] for ln in lines if ln.startswith("-")]
    bad_adds = [b.strip()[:80] for b in adds if _SKIP_ADD_RE.search(b)]
    add_asserts = sum(1 for b in adds if _ASSERT_RE.match(b))
    del_asserts = sum(1 for b in dels if _ASSERT_RE.match(b))
    add_tests = sum(1 for b in adds if _DEF_TEST_RE.match(b))
    del_tests = sum(1 for b in dels if _DEF_TEST_RE.match(b))
    findings: list[dict[str, Any]] = []
    if bad_adds:
        findings.append({
            "smell": "weakened_tests",
            "severity": "high",
            "run_id": run_id,
            "detail": f"Added skip/tautology in tests ({len(bad_adds)}x): {bad_adds[0]}",
        })
    if del_tests > add_tests or del_asserts > add_asserts + 2:
        findings.append({
            "smell": "weakened_tests",
            "severity": "high",
            "run_id": run_id,
            "detail": f"Net test coverage drop in patch (tests -{del_tests}/+{add_tests}, asserts -{del_asserts}/+{add_asserts}).",
        })
    return findings


def _check_patch_bloat(run: dict[str, Any]) -> list[dict[str, Any]]:
    patch = str(run.get("patch") or "")
    changed = [str(f) for f in (run.get("changed_files") or [])]
    if not patch and not changed:
        return []
    reasons: list[str] = []
    patch_bytes = len(patch.encode("utf-8"))
    if patch_bytes > 35_840:
        reasons.append(f"patch={patch_bytes // 1024}KB")
    if len(changed) > 12:
        reasons.append(f"files={len(changed)}")
    locks = [f for f in changed if Path(f).name in _LOCKFILES]
    if locks and len(changed) > len(locks):
        reasons.append(f"lockfile={locks[0]}")
    return [{"smell": "patch_bloat", "severity": "medium", "run_id": run["id"], "detail": "Oversized or noisy patch (" + ", ".join(reasons) + ")."}] if reasons else []


def _check_timeout_and_resources(run: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    elapsed = float(run.get("elapsed_s") or 0.0)
    if run.get("state") == "in_doubt" or "timeout" in str(run.get("error") or "").lower():
        last_tool = next((ev for ev in reversed(events) if ev.get("event") == "tool.call"), None)
        tail = f"last_tool={last_tool.get('name')}:{str(last_tool.get('detail') or '')[:80]}" if last_tool else "blind_timeout_no_trace"
        findings.append({"smell": "silent_timeout", "severity": "high", "run_id": run["id"], "detail": _scrub(f"Timeout/in_doubt after {elapsed:.1f}s ({tail}).")})
    tc, te, out_tok = int(run.get("tool_calls") or 0), int(run.get("tool_errors") or 0), int(run.get("output_tokens") or 0)
    outliers = [
        tag for cond, tag in (
            (elapsed > 300.0, f"elapsed={elapsed:.1f}s"),
            (tc > 60, f"tool_calls={tc}"),
            (tc >= 5 and (te / tc) > 0.40, f"tool_err_rate={te}/{tc}"),
            (out_tok > 30_000, f"output_tokens={out_tok}"),
        ) if cond
    ]
    if outliers:
        findings.append({"smell": "resource_outlier", "severity": "medium", "run_id": run["id"], "detail": ", ".join(outliers)})
    return findings


def _check_run_smells(run: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings = _check_timeout_and_resources(run, events)
    findings.extend(_check_patch_bloat(run))
    findings.extend(_check_weakened_tests(run["id"], str(run.get("patch") or "")))
    if events:
        findings.extend(_check_thrashing(run["id"], events))
        findings.extend(_check_unverified_claim(run, events))
    return findings


def _audit_story_rework(sid: str, group: list[dict[str, Any]]) -> dict[str, Any] | None:
    if len(group) < 2:
        return None
    ordered = sorted(group, key=lambda x: float(x.get("created_at") or 0.0))
    sessions = {str(r.get("session_id") or "") for r in ordered if r.get("session_id")}
    big_patches = sum(1 for r in ordered if len(str(r.get("patch") or "")) >= 1024)
    total_s = sum(float(r.get("elapsed_s") or 0.0) for r in ordered)
    if len(sessions) == 1 or (big_patches < 2 and total_s < 180.0):
        return None
    return {
        "smell": "cold_start_rework",
        "severity": "high" if len(ordered) >= 3 else "medium",
        "story_id": sid,
        "run_id": ordered[-1]["id"],
        "detail": f"Story {sid} took {len(ordered)} cold-start author runs ({total_s:.0f}s total, {big_patches} patches >=1KB).",
    }


def _check_cold_start_rework(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_story: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        sid = str(r.get("story_id") or "").strip()
        if sid and ("author" in str(r.get("caller") or "") or r.get("patch")):
            by_story[sid].append(r)
    return [f for sid, grp in sorted(by_story.items()) if (f := _audit_story_rework(sid, grp)) is not None]


def _resolve_trace_path(run: dict[str, Any], traces_dir: str | Path | None) -> str | None:
    tpath = run.get("trace_path")
    if tpath:
        return str(tpath)
    if traces_dir is not None:
        cand = Path(traces_dir) / f"{run['id']}.jsonl"
        if cand.is_file():
            return str(cand)
    return None


def load_runs_from_db(
    db_path: str | Path,
    *,
    story_id: str | None = None,
    run_id: str | None = None,
    repo: str | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    conn = sqlite3.connect(f"file:{Path(db_path)}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(runs)")}
        sel_opt = "".join(f", r.{c}" for c in ("input_tokens", "output_tokens", "cache_read_tokens", "tool_calls", "tool_errors", "trace_path") if c in cols)
        clauses, params = [], []
        for val, clause, bind in (
            (story_id, "r.story_id = ?", story_id),
            (run_id, "r.id = ?", run_id),
            (repo, "r.target_repo LIKE ?", f"%{repo}%"),
        ):
            if val:
                clauses.append(clause)
                params.append(bind)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT r.id, r.caller, r.lane_key, r.family, r.state, r.answer, r.error, r.session_id, "
            f"r.target_repo, r.story_id, r.created_at, r.finished_at{sel_opt}, a.changed_files_json, a.patch "
            f"FROM runs r LEFT JOIN run_workspace_artifacts a ON a.run_id = r.id {where} ORDER BY r.created_at DESC LIMIT ?"
        )
        rows = conn.execute(sql, (*params, int(limit))).fetchall()
    finally:
        conn.close()
    out: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        c_at = float(item.get("created_at") or 0.0)
        f_at = float(item.get("finished_at") or c_at)
        item["elapsed_s"] = round(max(0.0, f_at - c_at), 2)
        item["changed_files"] = json.loads(item.pop("changed_files_json", None) or "[]")
        out.append(item)
    return out


def audit_runs(runs: list[dict[str, Any]], *, traces_dir: str | Path | None = None) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    traced = legacy = missing_corr = 0
    for run in runs:
        events = _load_trace_events(_resolve_trace_path(run, traces_dir))
        traced += int(bool(events))
        legacy += int(not events)
        caller = str(run.get("caller") or "")
        if ("review" in caller or "oracle" in caller) and not str(run.get("story_id") or "").strip():
            missing_corr += 1
        findings.extend(_check_run_smells(run, events))
    findings.extend(_check_cold_start_rework(runs))
    by_smell = Counter(f["smell"] for f in findings)
    by_sev = Counter(f["severity"] for f in findings)
    cal_warnings = [
        f"smell '{smell}' fired on {cnt}/{len(runs)} runs (>60%); verify threshold calibration"
        for smell, cnt in by_smell.items()
        if len(runs) >= 5 and (cnt / len(runs)) > 0.60
    ]
    return {
        "ok": True,
        "summary": {
            "runs_scanned": len(runs),
            "traced_runs": traced,
            "legacy_untraced_runs": legacy,
            "missing_story_correlation": missing_corr,
            "findings_total": len(findings),
            "by_severity": dict(by_sev),
            "by_smell": dict(by_smell),
        },
        "self_check": {
            "trace_coverage_pct": round((100.0 * traced / len(runs)), 1) if runs else 0.0,
            "calibration_warnings": cal_warnings,
            "secret_scrubbing": "enabled",
        },
        "findings": findings,
    }


def format_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    sc = report["self_check"]
    lines = [
        "# SovWorks Forensic Run Audit (`sov-audit-run`)",
        f"- **Runs scanned:** {s['runs_scanned']} (traced: {s['traced_runs']}, legacy untraced: {s['legacy_untraced_runs']}, coverage: {sc['trace_coverage_pct']}%)",
        f"- **Findings:** {s['findings_total']} (`{s['by_severity']}`)",
        f"- **Missing `story_id` on review/oracle runs:** {s['missing_story_correlation']}",
    ]
    if sc["calibration_warnings"]:
        lines.append("- **Audit Self-Check Warnings:** " + "; ".join(sc["calibration_warnings"]))
    lines.append("\n## Findings")
    if not report["findings"]:
        lines.append("_No smells detected._")
    for f in report["findings"][:40]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['smell']}`** (`{str(f.get('run_id', ''))[:12]}`): {f['detail']}")
    if report.get("judge"):
        lines.append("\n## Cross-Family Judge Assessment\n" + str(report["judge"]))
    return "\n".join(lines) + "\n"


def run_judge(report: dict[str, Any], *, agent: AgentClient, family: str = "anthropic") -> str:
    compact = {"summary": report["summary"], "self_check": report["self_check"], "findings": report["findings"][:30]}
    blob = _scrub(json.dumps(compact, ensure_ascii=False, indent=2))[:_MAX_JUDGE_BYTES]
    prompt = (
        "You are auditing BOTH a SovWorks build run AND the forensic auditor (`sov-audit-run`) itself.\n"
        "Review this deterministic scorecard. In <= 10 concise bullet points:\n"
        "1. Top real factory or generated-code defects worth fixing.\n"
        "2. Meta-audit of the auditor: flag any likely false positives, blind spots, or silly thresholds.\n\n"
        f"SCORECARD:\n{blob}"
    )
    res = agent.call_and_wait({
        "prompt": prompt,
        "select": {"family": family, "review_tier": "top"},
        "input_tiers": ["external_ok"],
        "writable_workspace": False,
        "timeout_s": 120,
        "wait_s": 60,
    }, max_wait_s=150.0)
    return _scrub(str(res.get("answer") or res.get("error") or ""))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SovWorks forensic execution-trace & diff auditor")
    p.add_argument("--db", default="/var/lib/sovworks/agent/ledger.sqlite")
    p.add_argument("--traces-dir", default="")
    p.add_argument("--story", default="")
    p.add_argument("--run", default="")
    p.add_argument("--repo", default="")
    p.add_argument("--last", type=int, default=50)
    p.add_argument("--markdown", action="store_true")
    p.add_argument("--out", default="")
    p.add_argument("--judge", action="store_true")
    p.add_argument("--judge-family", default="anthropic")
    p.add_argument("--agent-url", default="http://127.0.0.1:18790")
    p.add_argument("--agent-token-file", default="/etc/sovworks/agent_token_review")
    p.add_argument("--fail-on", choices=("none", "high", "medium"), default="none")
    args = p.parse_args(argv)
    traces = Path(args.traces_dir) if args.traces_dir else (Path(args.db).parent / "traces")
    runs = load_runs_from_db(args.db, story_id=args.story or None, run_id=args.run or None, repo=args.repo or None, limit=args.last)
    report = audit_runs(runs, traces_dir=traces)
    if args.judge:
        tok = Path(args.agent_token_file).read_text(encoding="utf-8").strip()
        report["judge"] = run_judge(report, agent=AgentClient(tok, args.agent_url), family=args.judge_family)
    rendered = format_markdown(report) if args.markdown else json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    sev = report["summary"]["by_severity"]
    if args.fail_on == "high" and sev.get("high", 0) > 0:
        return 2
    if args.fail_on == "medium" and (sev.get("high", 0) + sev.get("medium", 0)) > 0:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
