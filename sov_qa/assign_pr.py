"""Audited routine PR assignment writer deriving origin_author from verified Agile handoff evidence."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from .http_util import AgileClient, GitHubClient, load_token_file, validate_sha
from .routine_pr import load_routine_assignments
from .two_key_gate import resolve_actual_author_principal

ASSIGNMENTS_PATH = Path("/etc/sovworks/routine_prs/assignments.json")
AUDIT_PATH = Path("/etc/sovworks/routine_prs/assignments_audit.jsonl")
TRUSTED_ASSIGNERS = frozenset({"sovworks_architect", "hq", "helm", "markcromwell"})
_PR_NUM_RE = re.compile(r"(?:#|pr\s+#?)(\d+)", re.IGNORECASE)
_REPO_SLUG_RE = re.compile(r"\b([a-z0-9_.-]+/[a-z0-9_.-]+)\b", re.IGNORECASE)
_FULL_SHA_RE = re.compile(r"\b([0-9a-f]{40})\b", re.IGNORECASE)


def _load_doc(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw.get("assignments") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise TypeError("invalid_assignments_file")
    return list(items)


def _parse_ts(raw: object) -> datetime.datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.datetime.fromisoformat(text)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=datetime.UTC)
    except ValueError:
        return None


def _text_of(row: dict[str, Any]) -> str:
    return f"{row.get('topic') or ''}\n{row.get('body') or ''}"


def _mentions_exact_target(text: str, repo_slug: str, pr_number: int) -> tuple[bool, bool]:
    """Return (matches_exact_single_repo_and_pr, has_mismatch_or_ambiguity)."""
    want_repo = repo_slug.strip().lower()
    slugs = {m.lower() for m in _REPO_SLUG_RE.findall(text)}
    pr_nums = {int(m) for m in _PR_NUM_RE.findall(text)}
    # Hold multi-PR / multi-repo / mismatched historical evidence fail-closed (no retroactive inference).
    if len(slugs) > 1 or len(pr_nums) > 1:
        return False, True
    if slugs and slugs != {want_repo}:
        return False, True
    if pr_nums and pr_nums != {pr_number}:
        return False, True
    return (slugs == {want_repo} and pr_nums == {pr_number}), False


def _mentions_exact_full_sha(text: str, head_sha: str) -> tuple[bool, bool]:
    """Return (matches_exact_single_full_40_hex_sha, has_mismatch_or_ambiguity)."""
    want = head_sha.strip().lower()
    shas = {m.lower() for m in _FULL_SHA_RE.findall(text)}
    if not shas:
        return False, False
    if shas != {want}:
        return False, True
    return True, False


def _find_handoff(rows: list[dict[str, Any]], handoff_id: str) -> dict[str, Any] | None:
    want = handoff_id.strip()
    return next((r for r in rows if isinstance(r, dict) and str(r.get("id") or "").strip() == want), None)


def _verify_build_receipt(
    rows: list[dict[str, Any]], build_receipt_id: str, *, assigned_principal: str,
    assigned_at: datetime.datetime | None, repo_slug: str, pr_number: int, expected_head_sha: str,
) -> tuple[dict[str, Any] | None, str | None]:
    row = _find_handoff(rows, build_receipt_id)
    if row is None:
        return None, "origin_build_receipt_not_found"
    sender = resolve_actual_author_principal("", trusted_origin_author=str(row.get("sender_id") or ""))
    if not sender or sender.casefold() != assigned_principal.casefold():
        return None, "origin_build_receipt_sender_mismatch"
    if str(row.get("recipient") or "").strip().lower() not in TRUSTED_ASSIGNERS:
        return None, "origin_build_receipt_recipient_untrusted"
    rec_at = _parse_ts(row.get("created_at"))
    if assigned_at is not None and (rec_at is None or rec_at < assigned_at):
        return None, "origin_build_receipt_predates_assignment"
    text = _text_of(row)
    matched, mismatch = _mentions_exact_target(text, repo_slug, pr_number)
    if mismatch or not matched:
        return None, "origin_build_receipt_target_mismatch"
    sha_ok, sha_bad = _mentions_exact_full_sha(text, expected_head_sha)
    if sha_bad or not sha_ok:
        return None, "origin_build_receipt_head_sha_mismatch"
    return row, None


def verify_origin_handoff_evidence(
    rows: list[dict[str, Any]], *, repo_slug: str, pr_number: int, expected_head_sha: str,
    origin_handoff_id: str, build_receipt_handoff_id: str = "",
) -> tuple[dict[str, Any] | None, str | None]:
    """Derive non-bot origin_author strictly from verified single-target Agile assignment (+ optional build receipt)."""
    head_sha = validate_sha(expected_head_sha)
    assign = _find_handoff(rows, origin_handoff_id)
    if assign is None:
        return None, "origin_handoff_not_found"
    sender = str(assign.get("sender_id") or "").strip()
    if sender.lower() not in TRUSTED_ASSIGNERS:
        return None, "origin_handoff_untrusted_sender"
    recipient = str(assign.get("recipient") or "").strip()
    principal = resolve_actual_author_principal("", trusted_origin_author=recipient)
    if not principal:
        return None, "origin_principal_invalid"
    text = _text_of(assign)
    matched, mismatch = _mentions_exact_target(text, repo_slug, pr_number)
    if mismatch:
        return None, "origin_target_mismatch"
    sha_ok, sha_bad = _mentions_exact_full_sha(text, head_sha)
    if sha_bad:
        return None, "origin_head_sha_mismatch"
    if matched and sha_ok:
        return {
            "origin_author": principal, "origin_handoff_id": str(assign["id"]),
            "origin_build_receipt_id": "", "origin_handoff_sender": sender,
            "origin_handoff_created_at": str(assign.get("created_at") or ""),
            "expected_head_sha": head_sha,
        }, None
    if not build_receipt_handoff_id:
        return None, "origin_build_receipt_required"
    rec, err = _verify_build_receipt(
        rows, build_receipt_handoff_id, assigned_principal=principal,
        assigned_at=_parse_ts(assign.get("created_at")),
        repo_slug=repo_slug, pr_number=pr_number, expected_head_sha=head_sha,
    )
    if err is not None or rec is None:
        return None, err or "origin_build_receipt_invalid"
    return {
        "origin_author": principal, "origin_handoff_id": str(assign["id"]),
        "origin_build_receipt_id": str(rec["id"]), "origin_handoff_sender": sender,
        "origin_handoff_created_at": str(assign.get("created_at") or ""),
        "expected_head_sha": head_sha,
    }, None


def _check_no_duplicates(items: list[dict[str, Any]], repo: str, pr_number: int) -> None:
    key = (repo.strip().lower(), int(pr_number))
    matches = [
        it for it in items
        if isinstance(it, dict) and str(it.get("repo") or "").strip().lower() == key[0] and int(it.get("pr_number") or 0) == key[1]
    ]
    if len(matches) > 1:
        raise ValueError("assignment_duplicate_entry")


def _save_and_audit(
    path: Path, audit_path: Path, items: list[dict[str, Any]], *,
    action: str, repo: str, pr_number: int, reason: str,
    before: dict[str, Any] | None, after: dict[str, Any] | None,
    evidence: dict[str, Any] | None = None,
) -> str:
    payload = json.dumps({"assignments": items}, indent=2) + "\n"
    tmp = path.with_suffix(f".json.{os.getpid()}.tmp")
    tmp.write_text(payload, encoding="utf-8")
    try:
        load_routine_assignments(tmp)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    rec: dict[str, Any] = {
        "ts_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "action": action, "actor": os.environ.get("SUDO_USER") or os.environ.get("USER") or "root",
        "repo": repo, "pr_number": pr_number, "reason": reason,
        "before": before, "after": after, "assignments_sha256": digest,
    }
    if evidence:
        rec["origin_evidence"] = evidence
    with audit_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
    os.chmod(audit_path, 0o644)
    if path == ASSIGNMENTS_PATH:
        subprocess.run(["logger", "-t", "sov-qa-assign-pr", f"action={action} actor={rec['actor']} repo={repo} pr={pr_number} sha256={digest[:12]}"], check=False)
    return digest


def _fetch_evidence_rows(agile: AgileClient, ref_id: str) -> list[dict[str, Any]]:
    kwargs: dict[str, Any] = {"limit": 200}
    if ref_id:
        kwargs["ref_id"] = ref_id
    res = agile.rpc("list_handoffs", **kwargs)
    return list(res) if isinstance(res, list) else []


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="sov-qa-assign-pr")
    ap.add_argument("--assignments-file", default=str(ASSIGNMENTS_PATH))
    ap.add_argument("--audit-file", default=str(AUDIT_PATH))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    p_add = sub.add_parser("add")
    for flag, kw in (
        ("--repo", {"required": True}), ("--pr", {"type": int, "required": True}),
        ("--required-ci", {"action": "append", "required": True}),
        ("--base-ref", {"default": "main"}), ("--author-family", {"default": "google"}),
        ("--engineering-owner", {"default": "neon"}),
        ("--review-profile", {"default": "standard", "choices": ("standard", "synthetic_prototype")}),
        ("--task-key", {"default": ""}), ("--reason", {"default": ""}),
        ("--expected-head-sha", {"required": True}), ("--origin-handoff-id", {"required": True}),
        ("--build-receipt-handoff-id", {"default": ""}), ("--origin-ref-id", {"default": ""}),
        ("--agile-url", {"default": "http://127.0.0.1:18780"}), ("--agile-token-file", {"required": True}),
        ("--github-api", {"default": "https://api.github.com"}), ("--github-token-file", {"default": ""}),
    ):
        p_add.add_argument(flag, **kw)  # type: ignore[arg-type]
    # Deliberately NO free --origin-author flag: origin is derived from verified Agile handoffs.
    for name in ("disable", "remove"):
        p = sub.add_parser(name)
        p.add_argument("--repo", required=True)
        p.add_argument("--pr", type=int, required=True)
        p.add_argument("--reason", default="")
    return ap.parse_args(argv)


def _handle_add(args: argparse.Namespace, path: Path, audit_path: Path, items: list[dict[str, Any]]) -> int:
    _check_no_duplicates(items, args.repo, args.pr)
    head_sha = validate_sha(args.expected_head_sha)
    if args.github_token_file:
        owner, short = args.repo.strip().split("/", 1)
        pr = GitHubClient(load_token_file(args.github_token_file), api_base=args.github_api).get_pr(owner, short, int(args.pr))
        live_sha = str(((pr.get("head") or {}).get("sha")) or "").strip().lower()
        if live_sha != head_sha:
            print(json.dumps({"ok": False, "reason": "expected_head_sha_mismatch_live"}))
            return 1
    agile = AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url)
    evidence, err = verify_origin_handoff_evidence(
        _fetch_evidence_rows(agile, args.origin_ref_id.strip()),
        repo_slug=args.repo.strip(), pr_number=int(args.pr), expected_head_sha=head_sha,
        origin_handoff_id=args.origin_handoff_id.strip(),
        build_receipt_handoff_id=args.build_receipt_handoff_id.strip(),
    )
    if err is not None or evidence is None:
        print(json.dumps({"ok": False, "reason": err or "origin_verification_failed"}))
        return 1
    key = (args.repo.strip().lower(), int(args.pr))
    before = next((it for it in items if isinstance(it, dict) and str(it.get("repo", "")).strip().lower() == key[0] and int(it.get("pr_number") or 0) == key[1]), None)
    rest = [it for it in items if not (isinstance(it, dict) and str(it.get("repo", "")).strip().lower() == key[0] and int(it.get("pr_number") or 0) == key[1])]
    after = {
        "repo": args.repo.strip(), "pr_number": int(args.pr),
        "required_ci_checks": list(dict.fromkeys(c.strip() for c in args.required_ci if c.strip())),
        "base_ref": args.base_ref.strip(), "author_family": args.author_family.strip(),
        "engineering_owner": args.engineering_owner.strip(), "review_profile": args.review_profile,
        "task_key": args.task_key.strip(), "enabled": True,
        "origin_author": evidence["origin_author"],
        "origin_handoff_id": evidence["origin_handoff_id"],
        "origin_build_receipt_id": evidence["origin_build_receipt_id"],
        "expected_head_sha": evidence["expected_head_sha"],
    }
    rest.append(after)
    digest = _save_and_audit(path, audit_path, rest, action="add", repo=args.repo.strip(), pr_number=int(args.pr), reason=args.reason.strip(), before=before, after=after, evidence=evidence)
    print(json.dumps({"ok": True, "action": "add", "repo": args.repo.strip(), "pr_number": int(args.pr), "origin_author": evidence["origin_author"], "assignments_sha256": digest, "count": len(rest)}))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    path, audit_path = Path(args.assignments_file), Path(args.audit_file)
    items = _load_doc(path)
    if args.cmd == "list":
        print(json.dumps({"assignments": items}, indent=2))
        return 0
    if os.geteuid() != 0 and path == ASSIGNMENTS_PATH:
        print("ERR: must run as root (sudo) to modify /etc/sovworks/routine_prs/assignments.json", file=sys.stderr)
        return 1
    if args.cmd == "add":
        return _handle_add(args, path, audit_path, items)
    key = (args.repo.strip().lower(), int(args.pr))
    _check_no_duplicates(items, args.repo, args.pr)
    before = next((it for it in items if isinstance(it, dict) and str(it.get("repo", "")).strip().lower() == key[0] and int(it.get("pr_number") or 0) == key[1]), None)
    if before is None:
        print("ERR: assignment not found", file=sys.stderr)
        return 1
    rest = [it for it in items if not (isinstance(it, dict) and str(it.get("repo", "")).strip().lower() == key[0] and int(it.get("pr_number") or 0) == key[1])]
    after = {**before, "enabled": False} if args.cmd == "disable" else None
    if after is not None:
        rest.append(after)
    digest = _save_and_audit(path, audit_path, rest, action=args.cmd, repo=args.repo.strip(), pr_number=int(args.pr), reason=args.reason.strip(), before=before, after=after)
    print(json.dumps({"ok": True, "action": args.cmd, "repo": args.repo.strip(), "pr_number": int(args.pr), "assignments_sha256": digest, "count": len(rest)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
