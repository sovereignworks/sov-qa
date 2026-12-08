"""Advanced QA: Live Oracle exploration, deterministic QA plan freeze/replay, and Lunduke feedback."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

from .http_util import AgentClient, AgileClient, load_token_file
from .policy import (
    DEFAULT_ENROLLED_REPOS_PATH,
    assert_external_product_repo,
    load_enrolled_repos,
)

SKILLS_DIR = Path(__file__).resolve().parent.parent / "skills"
MAX_FEEDBACK_DEFECTS = 5
_SEVERITY_MAP = {"critical": "blocker", "blocker": "blocker", "high": "blocker", "medium": "warn", "warn": "warn", "warning": "warn", "low": "info", "info": "info"}


def _map_severity(raw: object) -> str:
    return _SEVERITY_MAP.get(str(raw or "").strip().lower(), "warn")


def _normalize_checks(raw_checks: list) -> list[dict]:
    out: list[dict] = []
    for c in raw_checks:
        if not isinstance(c, dict):
            continue
        path = c.get("path")
        if not isinstance(path, str) or not path.strip():
            continue
        norm = dict(c)
        if "expect_json_subset" not in norm:
            for alias in ("expect_json_values", "expect_json"):
                if isinstance(norm.get(alias), dict):
                    norm["expect_json_subset"] = norm[alias]
                    break
        out.append(norm)
        if len(out) >= 50:
            break
    return out


def parse_oracle_json(raw: str) -> dict:
    text = (raw or "").strip()
    if "```" in text:
        blocks = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        if blocks:
            text = blocks[-1].strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        return {"passed": False, "summary": "malformed_oracle_output", "qa_plan": {"checks": []}, "defects": []}
    try:
        data = json.loads(text[start : end + 1])
    except ValueError:
        return {"passed": False, "summary": "invalid_oracle_json", "qa_plan": {"checks": []}, "defects": []}
    if not isinstance(data, dict):
        return {"passed": False, "summary": "invalid_oracle_json", "qa_plan": {"checks": []}, "defects": []}
    raw_checks = (data.get("qa_plan") or {}).get("checks") if isinstance(data.get("qa_plan"), dict) else None
    checks = raw_checks if isinstance(raw_checks, list) else []
    raw_def = data.get("defects")
    defects = raw_def if isinstance(raw_def, list) else []
    return {
        "passed": bool(data.get("passed")),
        "summary": str(data.get("summary") or "").strip()[:1000],
        "qa_plan": {"checks": _normalize_checks(checks)},
        "defects": [d for d in defects if isinstance(d, dict)][:MAX_FEEDBACK_DEFECTS],
    }


def replay_qa_plan(plan: dict, base_url: str, *, timeout_s: float = 15.0) -> dict:
    """Deterministically execute a frozen HTTP/JSON QA plan against a live UAT URL (0 LLM tokens)."""
    checks = plan.get("checks") or []
    results: list[dict] = []
    root = base_url.rstrip("/")
    for idx, chk in enumerate(checks):
        name = str(chk.get("name") or f"check_{idx + 1}")
        method = str(chk.get("method") or "GET").upper()
        raw_path = chk.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            results.append({"name": name, "ok": False, "error": "missing_path"})
            continue
        path = raw_path.strip()
        if not path.startswith("/"):
            path = "/" + path
        body_bytes = json.dumps(chk["json"]).encode("utf-8") if "json" in chk else None
        headers = {"Accept": "application/json"}
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(root + path, data=body_bytes, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                status, raw = resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read().decode("utf-8", errors="replace")
        except OSError as exc:
            results.append({"name": name, "ok": False, "error": str(exc)})
            continue

        errs: list[str] = []
        want_status = chk.get("expect_status")
        if want_status is not None and status != int(want_status):
            errs.append(f"status {status} != {want_status}")
        for needle in chk.get("expect_contains") or []:
            if str(needle) not in raw:
                errs.append(f"missing substring {needle!r}")
        if chk.get("expect_json_keys") or chk.get("expect_json_subset"):
            parsed_ok = True
            parsed: object = None
            try:
                parsed = json.loads(raw)
            except ValueError:
                errs.append("response is not valid JSON")
                parsed_ok = False
            if parsed_ok and isinstance(parsed, dict):
                for key in chk.get("expect_json_keys") or []:
                    if key not in parsed:
                        errs.append(f"missing json key {key!r}")
                for k, v in (chk.get("expect_json_subset") or {}).items():
                    if parsed.get(k) != v:
                        errs.append(f"json[{k!r}]={parsed.get(k)!r} != {v!r}")
            elif parsed_ok:
                errs.append("response JSON is not an object")
        results.append({"name": name, "ok": not errs, "status": status, "errors": errs})
    return {"ok": bool(checks) and all(r["ok"] for r in results), "total": len(results), "results": results}


def freeze_qa_plan(plan: dict, base_url: str, out_path: Path) -> dict:
    """Flake-gate: require 2 consecutive clean replay passes before freezing a deterministic QA plan."""
    r1 = replay_qa_plan(plan, base_url)
    r2 = replay_qa_plan(plan, base_url) if r1["ok"] else {"ok": False, "results": []}
    if not (r1["ok"] and r2["ok"]):
        return {"frozen": False, "run1": r1, "run2": r2}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(out_path.suffix + ".tmp")
    tmp.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    tmp.replace(out_path)
    return {"frozen": True, "path": str(out_path), "checks": r1["total"]}


def run_oracle(
    *,
    repo_slug: str,
    uat_url: str,
    enrolled: dict,
    agent: AgentClient,
    agile: AgileClient | None = None,
    story_id: str | None = None,
    delivery_id: str | None = None,
    author_family: str | None = None,
    plan_out: str | Path | None = None,
    timeout_s: float = 300.0,
) -> dict:
    """Explore live deployed app, freeze flake-checked deterministic QA plan, file Lunduke defects."""
    owner, short = assert_external_product_repo(repo_slug, enrolled)
    full_repo = f"{owner}/{short}"
    skill_path = SKILLS_DIR / "oracle.md"
    skill_text = skill_path.read_text(encoding="utf-8") if skill_path.is_file() else ""
    prompt = "\n".join([
        skill_text.strip(),
        f"\nTarget external product repo (mounted read-only): {full_repo}",
        f"LIVE UAT URL to test directly: {uat_url}",
        f"Story ID: {story_id or 'none'}",
        "\nProbe the LIVE UAT URL thoroughly, generate a deterministic `qa_plan`, and return ONLY strict JSON.",
    ])
    payload: dict = {
        "prompt": prompt,
        "input_tiers": ["external_ok"],
        "writable_workspace": False,
        "workspace_repo": short,
        "workspace_ref": "main",
        "target_repo": full_repo,
        "select": {"review_tier": "top"},
        "timeout_s": timeout_s,
        "wait_s": 60,
    }
    if author_family:
        payload["exclude_family"] = author_family
    run = agent.call_and_wait(payload, max_wait_s=timeout_s + 30.0)
    if run.get("state") != "done":
        return {"ok": False, "passed": False, "reason": f"oracle_call_failed:{run.get('error') or run.get('state')}"}

    parsed = parse_oracle_json(str(run.get("answer") or ""))
    freeze_res = None
    if plan_out and parsed["qa_plan"]["checks"]:
        freeze_res = freeze_qa_plan(parsed["qa_plan"], uat_url, Path(plan_out))

    replay_ok = freeze_res["frozen"] if freeze_res is not None else True
    overall_pass = parsed["passed"] and not parsed["defects"] and replay_ok
    filed_stories: list[str] = []
    if agile is not None and story_id:
        digest = hashlib.sha256(json.dumps(parsed, sort_keys=True).encode()).hexdigest()
        agile.rpc(
            "record_evidence",
            story_id=story_id,
            kind="oracle",
            passed=overall_pass,
            summary=f"oracle ({run.get('family')}) passed={overall_pass}: {parsed['summary'][:160]}",
            exit_code=0 if overall_pass else 1,
            artifact_sha256=digest,
        )
    if agile is not None and delivery_id and parsed["defects"]:
        for defect in parsed["defects"][:MAX_FEEDBACK_DEFECTS]:
            title = str(defect.get("title") or "Fix live UAT defect").strip()[:120]
            expected = str(defect.get("expected") or "Match specification behavior").strip()
            repro = str(defect.get("repro") or uat_url).strip()
            actual = str(defect.get("actual") or "Unexpected live response").strip()
            obs = agile.rpc(
                "record_observation",
                delivery_id=delivery_id,
                kind="feedback",
                severity=_map_severity(defect.get("severity")),
                summary=title[:200],
            )
            body = (
                f"## Goal\nFix live UAT defect found by Oracle: {title}\n\n"
                f"## Acceptance Criteria\n- Expected behavior: {expected}\n"
                f"- Regression test added covering the reproduction case\n\n"
                f"## Out of Scope\n- Unrelated refactoring\n\n"
                f"## Verification\nRepro before fix: `{repro}` (observed: `{actual}`).\n"
            )
            fb = agile.rpc("propose_feedback_story", observation_id=obs["id"], title=title, body=body)
            filed_stories.append(fb["id"])

    return {
        "ok": True,
        "passed": overall_pass,
        "call_id": run.get("id"),
        "family": run.get("family"),
        "summary": parsed["summary"],
        "freeze": freeze_res,
        "defects": parsed["defects"],
        "filed_feedback_stories": filed_stories,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-oracle")
    sub = parser.add_subparsers(dest="cmd", required=True)
    exp = sub.add_parser("explore")
    exp.add_argument("--repo", required=True)
    exp.add_argument("--uat-url", required=True)
    exp.add_argument("--enrolled-repos", default=str(DEFAULT_ENROLLED_REPOS_PATH))
    exp.add_argument("--agent-url", default="http://127.0.0.1:18790")
    exp.add_argument("--agent-token-file", required=True)
    exp.add_argument("--agile-url", default="http://127.0.0.1:18780")
    exp.add_argument("--agile-token-file")
    exp.add_argument("--story-id")
    exp.add_argument("--delivery-id")
    exp.add_argument("--author-family")
    exp.add_argument("--plan-out")
    rep = sub.add_parser("replay")
    rep.add_argument("--plan", required=True)
    rep.add_argument("--uat-url", required=True)
    args = parser.parse_args(argv)
    if args.cmd == "replay":
        res = replay_qa_plan(json.loads(Path(args.plan).read_text(encoding="utf-8")), args.uat_url)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    enrolled = load_enrolled_repos(args.enrolled_repos)
    agent = AgentClient(load_token_file(args.agent_token_file), base_url=args.agent_url)
    agile = AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url) if args.agile_token_file else None
    res = run_oracle(
        repo_slug=args.repo, uat_url=args.uat_url, enrolled=enrolled, agent=agent, agile=agile,
        story_id=args.story_id, delivery_id=args.delivery_id, author_family=args.author_family, plan_out=args.plan_out,
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("passed") else 1


if __name__ == "__main__":
    sys.exit(main())
