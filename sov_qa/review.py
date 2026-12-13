"""Real read-only workspace cross-family PR review with broker attestation & ledger."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from .http_util import (
    AgentClient,
    AgileClient,
    GitHubClient,
    load_token_file,
    validate_call_id,
    validate_sha,
)
from .policy import (
    DEFAULT_ENROLLED_REPOS_PATH,
    assert_external_product_repo,
    check_changed_paths,
    load_enrolled_repos,
    load_required_skill,
    required_reviewer_families,
)

SKILLS_DIR = Path(__file__).resolve().parent.parent / "skills"
REVIEW_CHECK_NAME = "sov-qa/review"
_CALL_TRAILER_RE = re.compile(r"(?im)^\s*Sov-Author-Call-Id:\s*([A-Za-z0-9_-]{4,64})\s*$")
_STORY_TRAILER_RE = re.compile(r"(?im)^\s*Sov-Story-Id:\s*([A-Za-z0-9_-]{4,64})\s*$")
_BASE_SHA_TRAILER_RE = re.compile(r"(?im)^\s*Sov-Base-Sha:\s*([0-9a-f]{40})\s*$")
_PATCH_SHA_TRAILER_RE = re.compile(r"(?im)^\s*Sov-Patch-Sha256:\s*([0-9a-f]{64})\s*$")


def extract_author_call_id(text: str) -> str:
    match = _CALL_TRAILER_RE.search(text or "")
    if not match:
        raise ValueError("missing_author_call_id")
    return validate_call_id(match.group(1))


def extract_story_id(text: str) -> str | None:
    match = _STORY_TRAILER_RE.search(text or "")
    return match.group(1) if match else None


_EVIDENCE_RE = re.compile(
    r"([A-Za-z0-9_./-]+\.[A-Za-z0-9]+:\d+|AssertionError|Traceback|FAILED|\brc=\d+|exit[ _]code|status \d{3})",
    re.IGNORECASE,
)
_RUNTIME_FAIL_RE = re.compile(r"(AssertionError|Traceback \(most recent call last\)|\bFAILED\s*\(|\bERROR:\s+test_|\brc=[1-9]\d*)")
_FILE_LINE_RE = re.compile(r"([A-Za-z0-9_./-]+\.[A-Za-z0-9]+):(\d+)")
_HUNK_NEW_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)


def _norm_ref_path(path: str) -> str:
    return path.removeprefix("./")


def _changed_lines_by_file(compare_files: list[dict]) -> dict[str, set[int]]:
    """Parse modified new-file line numbers from GitHub compare file patches."""
    by_file: dict[str, set[int]] = {}
    for item in compare_files:
        fname = _norm_ref_path(str(item.get("filename") or "").strip())
        if not fname:
            continue
        lines: set[int] = set()
        for m in _HUNK_NEW_RE.finditer(str(item.get("patch") or "")):
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            for ln in range(start, start + max(1, count)):
                lines.add(ln)
        by_file[fname] = lines
    return by_file


def _finding_in_rereview_scope(
    finding: str, *, changed_lines: dict[str, set[int]], prior_files: set[str],
) -> bool:
    """Allow re-review blocking findings ONLY on failing tests, prior findings, or lines touched since prior_sha."""
    if _RUNTIME_FAIL_RE.search(finding):
        return True
    refs = _FILE_LINE_RE.findall(finding)
    if not refs:
        return False
    for path, raw_ln in refs:
        norm = _norm_ref_path(path)
        ln = int(raw_ln)
        if norm in prior_files:
            return True
        if norm in changed_lines:
            touched = changed_lines[norm]
            if not touched or any(abs(ln - t) <= 3 for t in touched):
                return True
    return False


_NON_BLOCKING_SEVERITIES = frozenset({"nit", "style", "cosmetic", "info", "suggestion", "minor_style"})
_EXPLICIT_NIT_RE = re.compile(r"^\s*\[?\s*(?:nit|nitpick|style|cosmetic)\s*\]?\s*[:\-]", re.IGNORECASE)
_NIT_TEXT_RE = re.compile(
    r"\b(?:variable name|rename\s+[`'\"]?\w+[`'\"]?\s+(?:to|for)|naming\s+(?:convention|clarity|style)|"
    r"cosmetic|formatting|whitespace|docstring\s+style|minor\s+style)\b",
    re.IGNORECASE,
)
_DEFECT_TEXT_RE = re.compile(
    r"\b(bug|crash\w*|fail\w*|error\w*|exception\w*|wrong|broken|leak\w*|race|deadlock|corrupt\w*|overwrit\w*|missing\s+test|security|bypass\w*|regression|timeout|stall\w*|duplicat\w*|mismatch\w*|strip\w*|drop\w*|los[et]\w*)",
    re.IGNORECASE,
)


def _is_non_blocking_nit(item: object, issue: str) -> bool:
    if isinstance(item, dict):
        if isinstance(item.get("blocking"), bool):
            return not item["blocking"]
        if sev := str(item.get("severity") or "").strip().lower():
            return sev in _NON_BLOCKING_SEVERITIES
    return bool(not _RUNTIME_FAIL_RE.search(issue) and (_EXPLICIT_NIT_RE.search(issue) or (_NIT_TEXT_RE.search(issue) and not _DEFECT_TEXT_RE.search(issue))))


def _extract_verdict_dict(text: str) -> dict | None:
    """Extract the last JSON object containing 'verdict' even when preceded by status JSON lines."""
    dec, objs, pos = json.JSONDecoder(), [], 0
    while (idx := text.find("{", pos)) != -1:
        try:
            obj, end = dec.raw_decode(text, idx)
        except ValueError:
            pos = idx + 1
            continue
        if isinstance(obj, dict):
            objs.append(obj)
        pos = max(end, idx + 1)
    return next((o for o in reversed(objs) if "verdict" in o), objs[-1] if objs else None)


def _normalize_finding(item: object) -> tuple[str, bool]:
    """Return (formatted_finding, is_grounded_blocking)."""
    if isinstance(item, dict):
        issue = str(item.get("issue") or item.get("detail") or item.get("summary") or "").strip() or json.dumps(item, sort_keys=True)
        evidence = str(item.get("evidence") or item.get("repro") or "").strip()
        text = (f"{issue} [evidence: {evidence}]" if evidence else issue)[:500]
        if _is_non_blocking_nit(item, issue):
            return text, False
        return text, bool(len(issue) >= 4 and evidence and _EVIDENCE_RE.search(f"{evidence} {issue}"))
    text = str(item or "").strip()[:500]
    if _is_non_blocking_nit(item, text):
        return text, False
    return text, bool(text and _EVIDENCE_RE.search(text))


def _invalid_verdict(summary: str, finding: str) -> dict:
    return {"verdict": "CHANGES_REQUESTED", "summary": summary, "findings": [finding], "grounded_findings": [], "nits": [], "evidence_valid": False}


def parse_verdict_json(raw_answer: str) -> dict:
    """Fail-closed strict JSON verdict parser enforcing concrete evidence for blocking findings."""
    text = (raw_answer or "").strip()
    if "{" not in text or "}" not in text:
        return _invalid_verdict("malformed_review_output", "No JSON verdict found")
    parsed = _extract_verdict_dict(text)
    if parsed is None:
        return _invalid_verdict("malformed_review_json", "Invalid JSON verdict")
    verdict = str(parsed.get("verdict") or "").strip().upper()
    if verdict not in ("APPROVE", "CHANGES_REQUESTED"):
        return _invalid_verdict("invalid_verdict_value", f"Unexpected verdict: {verdict!r}")
    findings, grounded, nits = [], [], []
    for item in (raw_f[:25] if isinstance(raw_f := parsed.get("findings"), list) else []):
        fmt, ok_ev = _normalize_finding(item)
        if fmt:
            findings.append(fmt)
            if ok_ev:
                grounded.append(fmt)
            elif _is_non_blocking_nit(item, fmt):
                nits.append(fmt)
    return {
        "verdict": verdict, "summary": str(parsed.get("summary") or "").strip()[:1000],
        "findings": findings, "grounded_findings": grounded, "nits": nits,
        "evidence_valid": (verdict == "APPROVE") or bool(grounded),
    }


def _retryable_result(
    reason: str, full_repo: str, pr_number: int, head_sha: str, author_family: str, seats: list[dict],
) -> dict:
    return {
        "ok": False, "approved": False, "retryable": True, "reason": reason,
        "repo": full_repo, "pr_number": pr_number, "head_sha": head_sha,
        "author_family": author_family, "seats": seats,
    }


def _load_ledger(path: Path | None) -> dict:
    if path is None or not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _save_ledger(path: Path | None, data: dict) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _review_prompt(
    repo_slug: str,
    pr: dict,
    changed_files: list[str],
    skill_text: str,
    *,
    story_context: dict | None = None,
    prior_sha: str | None = None,
    prior_findings: list[str] | None = None,
    incremental_files: list[str] | None = None,
) -> str:
    parts = [
        skill_text.strip(),
        f"\nRepository: {repo_slug}",
        f"PR #{pr['number']}: {pr.get('title', '')}",
        f"Head SHA: {pr['head']['sha']}",
        f"Changed files ({len(changed_files)}): {', '.join(changed_files)}",
        f"PR Description:\n{pr.get('body', '')}",
    ]
    if story_context:
        parts.append(
            f"\nStory Title: {story_context.get('title', '')}\n"
            f"Story Acceptance Criteria / Specification:\n{str(story_context.get('body') or '')[:4000]}"
        )
    if prior_sha and incremental_files is not None:
        prior_txt = "\n".join(f"- {f}" for f in (prior_findings or [])) or "- (none recorded)"
        parts.append(
            f"\nSCOPED RE-REVIEW MODE (prior rejected SHA: {prior_sha}):\n"
            f"Inspect ONLY the incremental diff (`git diff {prior_sha}..{pr['head']['sha']}`) "
            f"covering: {', '.join(incremental_files) or '(none)'}.\n"
            f"Verify these prior blocking findings are resolved:\n{prior_txt}\n"
            "Do NOT raise new findings on lines untouched since the prior SHA unless a test fails."
        )
    parts.append(
        "\nInspect the real files on disk and run the repo test suite. "
        'Reply ONLY with JSON: {"verdict": "APPROVE" | "CHANGES_REQUESTED", "summary": "...", '
        '"findings": [{"issue": "...", "evidence": "file:line or failing test output / repro"}]}.'
    )
    return "\n".join(parts)


def _with_story_id(payload: dict, att: dict) -> dict:
    if att.get("story_id"):
        payload["story_id"] = str(att["story_id"])
    return payload


def review_pr(
    *,
    repo_slug: str,
    pr_number: int,
    enrolled: dict,
    gh: GitHubClient,
    agent: AgentClient,
    agile: AgileClient | None = None,
    review_id: str | None = None,
    reviewer_id: str | None = None,
    ledger_path: str | Path | None = None,
    candidate_families: tuple[str, ...] = ("anthropic", "google", "openai", "meta", "xai"),
) -> dict:
    """Review a PR inside a real read-only bwrap workspace with cross-family enforcement."""
    owner, short = assert_external_product_repo(repo_slug, enrolled)
    full_repo = f"{owner}/{short}"
    pr = gh.get_pr(owner, short, pr_number)
    head_sha = validate_sha(str(pr["head"]["sha"]))
    pr_files = gh.list_pr_files(owner, short, pr_number)

    # Canonical protected-path enforcement.
    try:
        safe_files = check_changed_paths(pr_files)
    except (PermissionError, ValueError) as exc:
        gh.create_check_run(
            owner, short, name=REVIEW_CHECK_NAME, head_sha=head_sha,
            conclusion="failure", title="Protected path violation", summary=str(exc),
        )
        return {"ok": False, "approved": False, "reason": str(exc), "head_sha": head_sha}

    # Rework-shopping ledger: block re-reviewing the exact same rejected SHA.
    ledger_file = Path(ledger_path) if ledger_path else None
    ledger = _load_ledger(ledger_file)
    pr_key = f"{full_repo}#{pr_number}"
    prev = ledger.get(pr_key) or {}
    if prev.get("rejected_sha") == head_sha:
        return {
            "ok": False,
            "approved": False,
            "reason": "rework_shopping_blocked",
            "head_sha": head_sha,
        }

    # Verify trusted broker attestation from head commit message first (prevents stale PR body on rework).
    head_commit = gh.get_commit(owner, short, head_sha)
    commit_msg = str((head_commit.get("commit") or {}).get("message") or "")
    trailer_src = commit_msg or str(pr.get("body") or "")
    author_call_id = extract_author_call_id(trailer_src)
    att = agent.get_attestation(author_call_id)
    head_branch = str((pr.get("head") or {}).get("ref") or "")
    att_branch = att.get("target_branch")
    if (
        att.get("state") != "done"
        or att.get("target_repo") not in (full_repo, short)
        or not att_branch
        or not head_branch
        or att_branch != head_branch
    ):
        raise PermissionError("invalid_author_attestation")
    base_match = _BASE_SHA_TRAILER_RE.search(trailer_src)
    if att.get("workspace_base_sha") and (not base_match or att["workspace_base_sha"] != base_match.group(1)):
        raise PermissionError("author_attestation_base_sha_mismatch")
    patch_match = _PATCH_SHA_TRAILER_RE.search(trailer_src)
    if att.get("workspace_patch_sha256") and (not patch_match or att["workspace_patch_sha256"] != patch_match.group(1)):
        raise PermissionError("author_attestation_patch_sha_mismatch")
    author_family = str(att.get("family") or "").strip().lower()
    if not author_family:
        raise PermissionError("missing_author_family_in_attestation")

    needed = required_reviewer_families(safe_files)
    skill_text = load_required_skill(SKILLS_DIR / "review.md")
    prior_sha = str(prev.get("rejected_sha") or "") or None
    prior_findings = [str(f) for f in (prev.get("findings") or [])]
    changed_lines: dict[str, set[int]] | None = None
    prior_files = {_norm_ref_path(p) for f in prior_findings for p, _ in _FILE_LINE_RE.findall(f)}
    if prior_sha:
        try:
            comp = gh.compare_commits(owner, short, prior_sha, head_sha)
            if comp:
                changed_lines = _changed_lines_by_file(comp)
        except Exception:  # noqa: BLE001
            changed_lines = None
    story_context: dict | None = None
    story_id = extract_story_id(trailer_src)
    if agile is not None and story_id:
        try:
            hist = agile.rpc("story_history", story_id=story_id)
            if isinstance(hist, dict) and isinstance(hist.get("story"), dict):
                story_context = hist["story"]
        except Exception:  # noqa: BLE001
            story_context = None
    prompt = _review_prompt(
        full_repo, pr, safe_files, skill_text,
        story_context=story_context,
        prior_sha=prior_sha if changed_lines is not None else None,
        prior_findings=prior_findings,
        incremental_files=sorted(changed_lines) if changed_lines is not None else None,
    )

    seats: list[dict] = []
    used_families: set[str] = {author_family}
    infra_error = False
    for seat_idx in range(needed):
        payload = _with_story_id({
            "prompt": prompt,
            "input_tiers": ["external_ok"],
            "writable_workspace": False,
            "workspace_repo": short,
            "workspace_ref": head_sha,
            "exclude_family": author_family,
            "target_repo": full_repo,
            "timeout_s": 300,
            "wait_s": 60,
        }, att)
        if seat_idx > 0:
            next_fam = next((f for f in candidate_families if f not in used_families), None)
            if not next_fam:
                raise RuntimeError("insufficient_distinct_reviewer_families")
            payload["select"] = {"family": next_fam, "review_tier": "top"}
        else:
            payload["select"] = {"review_tier": "top"}

        run = agent.call_and_wait(payload)
        fam = str(run.get("family") or "").strip().lower()
        if run.get("state") != "done" or not fam:
            infra_error = True
            verdict = {
                "verdict": "INFRA_ERROR",
                "summary": f"reviewer_infra_failed:{run.get('error') or run.get('state')}",
                "findings": [f"Reviewer seat {seat_idx + 1} infra failure: state={run.get('state')} error={run.get('error')}"],
            }
            seats.append({
                "call_id": run.get("id"), "family": fam, "lane_key": run.get("lane_key"), "model": run.get("model"),
                "input_tokens": run.get("input_tokens"), "output_tokens": run.get("output_tokens"),
                "cache_read_tokens": run.get("cache_read_tokens"), **verdict,
            })
            break
        elif fam in used_families:
            verdict = {
                "verdict": "CHANGES_REQUESTED",
                "summary": f"reviewer_same_family:{fam}",
                "findings": [f"Reviewer seat {seat_idx + 1} violated cross-family rule: family={fam}"],
            }
        else:
            used_families.add(fam)
            verdict = parse_verdict_json(str(run.get("answer") or ""))
        seats.append({
            "call_id": run.get("id"), "family": fam, "lane_key": run.get("lane_key"), "model": run.get("model"),
            "input_tokens": run.get("input_tokens"), "output_tokens": run.get("output_tokens"),
            "cache_read_tokens": run.get("cache_read_tokens"), **verdict,
        })

    if infra_error:
        return _retryable_result("reviewer_infra_failure", full_repo, pr_number, head_sha, author_family, seats)
    if any(s["verdict"] == "CHANGES_REQUESTED" and not s.get("evidence_valid", True) for s in seats):
        return _retryable_result("ungrounded_review_findings", full_repo, pr_number, head_sha, author_family, seats)
    if changed_lines is not None:
        for seat in seats:
            if seat["verdict"] != "CHANGES_REQUESTED" or str(seat.get("summary") or "").startswith("reviewer_same_family:"):
                continue
            in_scope = [
                f for f in (seat.get("grounded_findings") or [])
                if _finding_in_rereview_scope(f, changed_lines=changed_lines, prior_files=prior_files)
            ]
            if not in_scope:
                return _retryable_result("out_of_scope_rereview_findings", full_repo, pr_number, head_sha, author_family, seats)
            seat["grounded_findings"] = in_scope
            seat["findings"] = in_scope

    reviewer_families = [s["family"] for s in seats if s["family"] and s["family"] != author_family]
    distinct_ok = len(set(reviewer_families)) >= needed
    approved = distinct_ok and all(s["verdict"] == "APPROVE" for s in seats)

    summary_lines = [
        f"Author family (broker-attested): `{author_family}` (call `{author_call_id}`)",
        f"Required non-author families: `{needed}` | Reviewer families: `{', '.join(reviewer_families)}`",
    ]
    all_findings: list[str] = []
    for idx, seat in enumerate(seats, 1):
        summary_lines.append(f"- Seat {idx} (`{seat['family']}`, call `{seat.get('call_id')}`): **{seat['verdict']}** — {seat['summary']}")
        all_findings.extend(seat.get("grounded_findings") or seat["findings"])
    summary = "\n".join(summary_lines)

    gh.create_check_run(
        owner, short,
        name=REVIEW_CHECK_NAME,
        head_sha=head_sha,
        conclusion="success" if approved else "action_required",
        title="Cross-family review approved" if approved else "Changes requested",
        summary=summary,
    )

    if not approved:
        ledger[pr_key] = {
            "rejected_sha": head_sha,
            "attempts": int(prev.get("attempts", 0)) + 1,
            "findings": all_findings[:25],
        }
        _save_ledger(ledger_file, ledger)
    elif pr_key in ledger:
        ledger.pop(pr_key, None)
        _save_ledger(ledger_file, ledger)

    if agile is not None and review_id and reviewer_id:
        agile.rpc("claim_review", review_id=review_id, reviewer_id=reviewer_id)
        agile.rpc(
            "record_review_verdict",
            review_id=review_id,
            reviewer_id=reviewer_id,
            verdict="approved" if approved else "changes_requested",
            summary=summary[:1000],
            findings=all_findings[:25],
        )

    return {
        "ok": True,
        "approved": approved,
        "repo": full_repo,
        "pr_number": pr_number,
        "head_sha": head_sha,
        "author_family": author_family,
        "reviewer_families": reviewer_families,
        "required_families": needed,
        "seats": seats,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-review")
    for flag, kw in (
        ("--repo", {"required": True}), ("--pr", {"type": int, "required": True}),
        ("--enrolled-repos", {"default": str(DEFAULT_ENROLLED_REPOS_PATH)}),
        ("--github-api", {"default": "https://api.github.com"}), ("--github-token-file", {"required": True}),
        ("--agent-url", {"default": "http://127.0.0.1:18790"}), ("--agent-token-file", {"required": True}),
        ("--agile-url", {"default": "http://127.0.0.1:18780"}), ("--agile-token-file", {}),
        ("--review-id", {}), ("--reviewer-id", {}),
        ("--ledger-file", {"default": "/var/lib/sovworks/qa/review_ledger.json"}),
    ):
        parser.add_argument(flag, **kw)  # type: ignore[arg-type]
    args = parser.parse_args(argv)

    result = review_pr(
        repo_slug=args.repo, pr_number=args.pr, enrolled=load_enrolled_repos(args.enrolled_repos),
        gh=GitHubClient(load_token_file(args.github_token_file), api_base=args.github_api),
        agent=AgentClient(load_token_file(args.agent_token_file), base_url=args.agent_url),
        agile=AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url) if args.agile_token_file else None,
        review_id=args.review_id, reviewer_id=args.reviewer_id, ledger_path=args.ledger_file,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("approved") else (2 if result.get("retryable") else 1)


if __name__ == "__main__":
    sys.exit(main())
