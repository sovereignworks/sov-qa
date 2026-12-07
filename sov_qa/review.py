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


def parse_verdict_json(raw_answer: str) -> dict:
    """Fail-closed strict JSON verdict parser."""
    text = (raw_answer or "").strip()
    if "```" in text:
        blocks = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        if blocks:
            text = blocks[-1].strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        return {"verdict": "CHANGES_REQUESTED", "summary": "malformed_review_output", "findings": ["No JSON verdict found"]}
    try:
        parsed = json.loads(text[start : end + 1])
    except ValueError:
        return {"verdict": "CHANGES_REQUESTED", "summary": "malformed_review_json", "findings": ["Invalid JSON verdict"]}
    verdict = str(parsed.get("verdict") or "").strip().upper()
    if verdict not in ("APPROVE", "CHANGES_REQUESTED"):
        return {"verdict": "CHANGES_REQUESTED", "summary": "invalid_verdict_value", "findings": [f"Unexpected verdict: {verdict!r}"]}
    findings = parsed.get("findings")
    if not isinstance(findings, list):
        findings = []
    return {
        "verdict": verdict,
        "summary": str(parsed.get("summary") or "").strip()[:1000],
        "findings": [str(f)[:500] for f in findings[:25]],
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


def _review_prompt(repo_slug: str, pr: dict, changed_files: list[str], skill_text: str) -> str:
    return "\n".join([
        skill_text.strip(),
        f"\nRepository: {repo_slug}",
        f"PR #{pr['number']}: {pr.get('title', '')}",
        f"Head SHA: {pr['head']['sha']}",
        f"Changed files ({len(changed_files)}): {', '.join(changed_files)}",
        f"PR Description:\n{pr.get('body', '')}",
        (
            "\nInspect the real files on disk and run the repo test suite. "
            'Reply ONLY with JSON: {"verdict": "APPROVE" | "CHANGES_REQUESTED", "summary": "...", "findings": ["file:line ..."]}.'
        ),
    ])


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
    status_mode: str = "check-run",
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
        if status_mode == "commit-status":
            gh.create_commit_status(owner, short, sha=head_sha, state="failure", context=REVIEW_CHECK_NAME, description=str(exc))
        else:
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
    skill_path = SKILLS_DIR / "review.md"
    skill_text = skill_path.read_text(encoding="utf-8") if skill_path.is_file() else ""
    prompt = _review_prompt(full_repo, pr, safe_files, skill_text)

    seats: list[dict] = []
    used_families: set[str] = {author_family}
    infra_error = False
    for seat_idx in range(needed):
        payload: dict = {
            "prompt": prompt,
            "input_tiers": ["external_ok"],
            "writable_workspace": False,
            "workspace_repo": short,
            "workspace_ref": head_sha,
            "exclude_family": author_family,
            "target_repo": full_repo,
            "timeout_s": 300,
            "wait_s": 60,
        }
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
            seats.append({"call_id": run.get("id"), "family": fam, **verdict})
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
        seats.append({"call_id": run.get("id"), "family": fam, **verdict})

    if infra_error:
        # Never poison the rework-shopping ledger or Agile verdict on transient reviewer infra errors.
        return {
            "ok": False,
            "approved": False,
            "retryable": True,
            "reason": "reviewer_infra_failure",
            "repo": full_repo,
            "pr_number": pr_number,
            "head_sha": head_sha,
            "author_family": author_family,
            "seats": seats,
        }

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
        all_findings.extend(seat["findings"])
    summary = "\n".join(summary_lines)

    if status_mode == "commit-status":
        gh.create_commit_status(
            owner, short,
            sha=head_sha,
            state="success" if approved else "failure",
            context=REVIEW_CHECK_NAME,
            description=(f"Approved by {', '.join(reviewer_families)} (author={author_family})"
                         if approved else f"Changes requested ({', '.join(reviewer_families)})"),
        )
    else:
        gh.create_check_run(
            owner, short,
            name=REVIEW_CHECK_NAME,
            head_sha=head_sha,
            conclusion="success" if approved else "action_required",
            title="Cross-family review approved" if approved else "Changes requested",
            summary=summary,
        )

    if not approved:
        ledger[pr_key] = {"rejected_sha": head_sha, "attempts": int(prev.get("attempts", 0)) + 1}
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
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--enrolled-repos", default=str(DEFAULT_ENROLLED_REPOS_PATH))
    parser.add_argument("--github-api", default="https://api.github.com")
    parser.add_argument("--github-token-file", required=True)
    parser.add_argument("--agent-url", default="http://127.0.0.1:18790")
    parser.add_argument("--agent-token-file", required=True)
    parser.add_argument("--agile-url", default="http://127.0.0.1:18780")
    parser.add_argument("--agile-token-file")
    parser.add_argument("--review-id")
    parser.add_argument("--reviewer-id")
    parser.add_argument("--ledger-file", default="/var/lib/sovworks/qa/review_ledger.json")
    parser.add_argument("--status-mode", choices=("check-run", "commit-status"), default="check-run")
    args = parser.parse_args(argv)

    enrolled = load_enrolled_repos(args.enrolled_repos)
    gh = GitHubClient(load_token_file(args.github_token_file), api_base=args.github_api)
    agent = AgentClient(load_token_file(args.agent_token_file), base_url=args.agent_url)
    agile = AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url) if args.agile_token_file else None
    result = review_pr(
        repo_slug=args.repo,
        pr_number=args.pr,
        enrolled=enrolled,
        gh=gh,
        agent=agent,
        agile=agile,
        review_id=args.review_id,
        reviewer_id=args.reviewer_id,
        ledger_path=args.ledger_file,
        status_mode=args.status_mode,
    )
    print(json.dumps(result, indent=2))
    if result.get("approved"):
        return 0
    return 2 if result.get("retryable") else 1


if __name__ == "__main__":
    sys.exit(main())
