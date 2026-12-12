"""Linear ship pipeline: App-ID-pinned CI check -> merge -> deploy -> live SHA smoke -> Agile delivery."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .http_util import (
    AgileClient,
    GitHubClient,
    HttpClientError,
    load_token_file,
    validate_sha,
)
from .policy import (
    DEFAULT_ENROLLED_REPOS_PATH,
    assert_external_product_repo,
    check_changed_paths,
    load_deploy_config,
    load_enrolled_repos,
)
from .review import REVIEW_CHECK_NAME, extract_story_id

GITHUB_ACTIONS_APP_ID = 15368
MERGE_REVOKED_EXIT_CODE = 5


def verify_required_checks(
    check_runs: list[dict],
    *,
    required_checks: dict[str, set[int]],
) -> tuple[bool, list[str]]:
    """Verify the LATEST run of every required check succeeded from a pinned GitHub App ID (fail closed)."""
    if not required_checks:
        return False, ["no_required_checks_configured"]
    missing_or_bad: list[str] = []
    for name, allowed_app_ids in required_checks.items():
        if not allowed_app_ids:
            missing_or_bad.append(f"unpinned_check_app_id:{name}")
            continue
        trusted = [c for c in check_runs if c.get("name") == name and c.get("app_id") in allowed_app_ids]
        if not trusted:
            missing_or_bad.append(f"check_missing_or_untrusted_app:{name}")
            continue
        latest = max(trusted, key=lambda c: (int(c.get("id") or 0), str(c.get("completed_at") or "")))
        if latest.get("status") != "completed" or latest.get("conclusion") != "success":
            missing_or_bad.append(f"latest_check_not_success:{name}:{latest.get('conclusion')}")
    return (not missing_or_bad), missing_or_bad


def _run_hook(cmd: list[str], *, sha: str, repo: str, cwd: Path, timeout_s: float) -> tuple[int, str]:
    expanded = [part.replace("{sha}", sha).replace("{repo}", repo) for part in cmd]
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "HOME": os.environ.get("HOME", "/tmp"),
        "SOV_MERGE_SHA": sha,
        "SOV_REPO": repo,
    }
    proc = subprocess.run(expanded, cwd=str(cwd), env=env, text=True, capture_output=True, check=False, timeout=timeout_s)
    out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    return proc.returncode, out[-2000:]


def _checkout_sha(
    mirror_dir: Path,
    sha: str,
    dest: Path,
    *,
    remote_url: str | None = None,
    git_token: str | None = None,
) -> None:
    with tempfile.TemporaryDirectory(prefix="sov-gitcfg-") as cfg_dir:
        gitconfig = Path(cfg_dir) / "gitconfig"
        gitconfig.write_text(
            f"[safe]\n\tdirectory = {mirror_dir.resolve()}\n\tdirectory = {dest.resolve()}\n",
            encoding="utf-8",
        )
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(gitconfig),
        }
        if git_token:
            askpass = Path(cfg_dir) / "askpass.sh"
            askpass.write_text(
                "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf 'x-access-token\\n' ;;\n"
                "  *) printf '%s\\n' \"$SOV_GIT_TOKEN\" ;;\nesac\n",
                encoding="utf-8",
            )
            os.chmod(askpass, 0o700)
            env["GIT_ASKPASS"] = str(askpass)
            env["SOV_GIT_TOKEN"] = git_token
        subprocess.run(
            ["git", "-c", f"core.hooksPath={os.devnull}", "clone", "--no-hardlinks", str(mirror_dir), str(dest)],
            env=env, check=True, capture_output=True, text=True, timeout=60,
        )
        res = subprocess.run(
            ["git", "-c", f"core.hooksPath={os.devnull}", "checkout", "--detach", sha],
            cwd=str(dest), env=env, capture_output=True, text=True, check=False, timeout=60,
        )
        if res.returncode != 0:
            fetch_target = remote_url or "origin"
            last_exc: Exception | None = None
            for attempt in range(3):
                try:
                    subprocess.run(
                        ["git", "-c", f"core.hooksPath={os.devnull}", "fetch", fetch_target, sha],
                        cwd=str(dest), env=env, check=True, capture_output=True, text=True, timeout=60,
                    )
                    last_exc = None
                    break
                except subprocess.CalledProcessError as exc:
                    last_exc = exc
                    if attempt < 2:
                        time.sleep(2.0)
            if last_exc is not None:
                raise last_exc
            subprocess.run(
                ["git", "-c", f"core.hooksPath={os.devnull}", "checkout", "--detach", "FETCH_HEAD"],
                cwd=str(dest), env=env, check=True, capture_output=True, text=True, timeout=60,
            )


def _enqueue_and_wait(gh: GitHubClient, owner: str, short: str, pr_number: int, pr: dict, head_sha: str, *, timeout_s: float = 300.0, poll_s: float = 5.0) -> str | None:
    node_id = str(pr.get("node_id") or "")
    if not node_id:
        return None
    gh.enqueue_pr(node_id, expected_head_oid=head_sha)
    merged_sha: str | None = None
    try:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            cur = gh.get_pr(owner, short, pr_number)
            if str((cur.get("head") or {}).get("sha") or "") != head_sha:
                return None
            if cur.get("merged") and cur.get("merge_commit_sha"):
                merged_sha = validate_sha(str(cur["merge_commit_sha"]))
                return merged_sha
            if cur.get("state") == "closed":
                return None
            time.sleep(poll_s)
        return None
    finally:
        if merged_sha is None:
            try:
                gh.dequeue_pr(node_id)
            except Exception as exc:  # noqa: BLE001
                print(f"[sov-qa] dequeue_pr warning: {exc}", file=sys.stderr)


def _merge_via_queue(
    gh: GitHubClient, owner: str, short: str, pr_number: int, pr: dict, head_sha: str,
    *, timeout_s: float, poll_s: float,
) -> tuple[str | None, dict | None]:
    mq_sha = _enqueue_and_wait(gh, owner, short, pr_number, pr, head_sha, timeout_s=timeout_s, poll_s=poll_s)
    return (mq_sha, None) if mq_sha else (None, {"ok": False, "reason": "merge_queue_failed", "head_sha": head_sha})


def _merge_or_reconcile(
    gh: GitHubClient, owner: str, short: str, pr_number: int, pr: dict, head_sha: str, full_repo: str,
    mirror_dir: str | Path, *, merge_cmd: list[str] | None, use_merge_queue: bool,
    merge_queue_timeout_s: float, merge_queue_poll_s: float,
) -> tuple[str | None, dict | None]:
    if pr.get("merged") and pr.get("merge_commit_sha"):
        return validate_sha(str(pr["merge_commit_sha"])), None
    if merge_cmd:
        rc, out = _run_hook(merge_cmd, sha=head_sha, repo=full_repo, cwd=Path(mirror_dir), timeout_s=60.0)
        if rc == MERGE_REVOKED_EXIT_CODE:
            return None, {"ok": False, "reason": "merge_revoked", "head_sha": head_sha, "detail": out}
        if rc != 0:
            return None, {"ok": False, "reason": f"merge_cmd_failed_rc_{rc}", "head_sha": head_sha, "detail": out}
        return validate_sha(out.splitlines()[-1].strip()), None
    if use_merge_queue:
        return _merge_via_queue(gh, owner, short, pr_number, pr, head_sha, timeout_s=merge_queue_timeout_s, poll_s=merge_queue_poll_s)
    try:
        merged = gh.merge_pr(owner, short, pr_number, sha=head_sha)
    except HttpClientError as exc:
        if exc.status in (405, 422) and "merge queue" in str(exc).lower():
            return _merge_via_queue(gh, owner, short, pr_number, pr, head_sha, timeout_s=merge_queue_timeout_s, poll_s=merge_queue_poll_s)
        raise
    return (validate_sha(str(merged["sha"])), None) if merged.get("merged") else (None, {"ok": False, "reason": "github_merge_refused", "head_sha": head_sha})


def ship_pr(
    *, repo_slug: str, pr_number: int, enrolled: dict, gh: GitHubClient, mirror_dir: str | Path,
    required_checks: dict[str, set[int]], agile: AgileClient | None = None, story_id: str | None = None,
    review_id: str | None = None, merge_cmd: list[str] | None = None, deploy_config_override: dict | None = None,
    provenance_dir: str | Path | None = None, use_merge_queue: bool = False,
    merge_queue_timeout_s: float = 300.0, merge_queue_poll_s: float = 5.0,
) -> dict:
    """Gate, merge (or idempotently reconcile already-merged PR), deploy, smoke-verify, and mark delivered."""
    owner, short = assert_external_product_repo(repo_slug, enrolled)
    full_repo = f"{owner}/{short}"
    pr = gh.get_pr(owner, short, pr_number)
    head_sha = validate_sha(str(pr["head"]["sha"]))
    resolved_story = story_id or extract_story_id(str(pr.get("body") or ""))

    # 1. Protected-path check at ship time (single canonical list from policy.py).
    pr_files = gh.list_pr_files(owner, short, pr_number)
    check_changed_paths(pr_files)

    # 2. App-ID-pinned check-runs (fail closed — no unpinned commit-status fallback).
    check_runs = gh.list_check_runs(owner, short, head_sha)
    checks_ok, bad = verify_required_checks(check_runs, required_checks=required_checks)
    if not checks_ok:
        return {"ok": False, "reason": "required_checks_failed", "failures": bad, "head_sha": head_sha}

    # 3. Merge PR or reconcile already-merged PR after mid-ship crash.
    reconciled_merge = bool(pr.get("merged") and pr.get("merge_commit_sha"))
    merge_sha, merge_err = _merge_or_reconcile(
        gh, owner, short, pr_number, pr, head_sha, full_repo, mirror_dir,
        merge_cmd=merge_cmd, use_merge_queue=use_merge_queue,
        merge_queue_timeout_s=merge_queue_timeout_s, merge_queue_poll_s=merge_queue_poll_s,
    )
    if merge_err is not None or merge_sha is None:
        return merge_err or {"ok": False, "reason": "merge_failed", "head_sha": head_sha}

    # 4. Load .sovworks/deploy.toml at merge_sha (or explicit override).
    with tempfile.TemporaryDirectory(prefix="sov-ship-") as tmp:
        checkout = Path(tmp) / short
        if deploy_config_override is not None:
            deploy_cfg = deploy_config_override
            work_cwd = Path(tmp)
        else:
            _checkout_sha(
                Path(mirror_dir),
                merge_sha,
                checkout,
                remote_url=f"https://github.com/{owner}/{short}.git",
                git_token=gh.token,
            )
            deploy_cfg = load_deploy_config(checkout)
            work_cwd = checkout
        if deploy_cfg is None:
            return {"ok": False, "reason": "missing_deploy_toml", "merge_sha": merge_sha}

        # 5. Deploy merged SHA.
        dep_rc, dep_out = _run_hook(deploy_cfg["deploy_cmd"], sha=merge_sha, repo=full_repo, cwd=work_cwd, timeout_s=deploy_cfg["deploy_timeout_s"])
        if dep_rc != 0:
            return {"ok": False, "delivered": False, "reason": "deploy_failed", "merge_sha": merge_sha, "exit_code": dep_rc, "output": dep_out}

        # 6. Run live SHA + E2E smoke check. Broken smoke NEVER marks delivered!
        smoke_rc, smoke_out = _run_hook(deploy_cfg["smoke_cmd"], sha=merge_sha, repo=full_repo, cwd=work_cwd, timeout_s=deploy_cfg["smoke_timeout_s"])
        smoke_hash = hashlib.sha256(f"{merge_sha}:{smoke_out}".encode()).hexdigest()
        ev_id = None
        if agile is not None and resolved_story:
            ev = agile.rpc(
                "record_evidence", story_id=resolved_story, kind="smoke", environment=deploy_cfg["environment"],
                passed=(smoke_rc == 0), summary=f"live smoke sha={merge_sha[:12]} rc={smoke_rc}",
                exit_code=smoke_rc, artifact_sha256=smoke_hash,
            )
            ev_id = ev["id"]

        if smoke_rc != 0:
            return {"ok": False, "delivered": False, "reason": "smoke_failed", "merge_sha": merge_sha, "exit_code": smoke_rc, "output": smoke_out}

        # 7. Smoke passed -> record delivery in sov-agile FIRST, then write best-effort provenance receipt!
        provenance = {
            "schema_version": 1, "repo": full_repo, "pr_number": pr_number, "head_sha": head_sha,
            "merge_sha": merge_sha, "story_id": resolved_story, "review_id": review_id,
            "environment": deploy_cfg["environment"], "required_checks": {k: sorted(v) for k, v in required_checks.items()},
            "smoke_sha256": smoke_hash, "deployed_at_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        }
        delivery_id = None
        if agile is not None and resolved_story and ev_id:
            delivery = agile.rpc(
                "record_delivery", story_id=resolved_story, repo=full_repo, commit_sha=merge_sha,
                environment=deploy_cfg["environment"], status="verified", evidence_ids=[ev_id],
            )
            delivery_id = delivery["id"]
            if review_id:
                try:
                    agile.rpc("record_review_merge", review_id=review_id, merge_sha=merge_sha, current_target_sha=head_sha)
                except HttpClientError as exc:
                    if not (reconciled_merge and exc.status in (400, 409)):
                        raise
            agile.rpc(
                "record_observation", delivery_id=delivery_id, kind="observation", severity="info",
                summary=f"Verified live smoke for {full_repo}@{merge_sha[:12]} smoke={smoke_hash[:12]}",
            )

        provenance_path = None
        provenance_error = None
        if provenance_dir is not None:
            try:
                pdir = Path(provenance_dir)
                pdir.mkdir(parents=True, exist_ok=True)
                pfile = pdir / f"{short}-{merge_sha[:12]}.provenance.json"
                pfile.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
                provenance_path = str(pfile)
            except OSError as exc:
                provenance_error = str(exc)

    return {
        "ok": True, "delivered": True, "reconciled_merge": reconciled_merge, "repo": full_repo, "pr_number": pr_number,
        "head_sha": head_sha, "merge_sha": merge_sha, "story_id": resolved_story, "delivery_id": delivery_id,
        "smoke_output": smoke_out, "provenance": provenance, "provenance_path": provenance_path, "provenance_error": provenance_error,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-ship")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--mirror-dir", required=True)
    parser.add_argument("--enrolled-repos", default=str(DEFAULT_ENROLLED_REPOS_PATH))
    parser.add_argument("--github-api", default="https://api.github.com")
    parser.add_argument("--github-token-file", required=True)
    parser.add_argument("--agile-url", default="http://127.0.0.1:18780")
    parser.add_argument("--agile-token-file")
    parser.add_argument("--story-id")
    parser.add_argument("--review-id")
    parser.add_argument("--ci-check", action="append", default=None)
    parser.add_argument("--ci-app-id", type=int, default=GITHUB_ACTIONS_APP_ID)
    parser.add_argument("--review-app-id", type=int, required=True)
    parser.add_argument("--provenance-dir", default="/var/lib/sovworks/qa/provenance")
    parser.add_argument("--merge-cmd", nargs="+")
    parser.add_argument("--merge-queue", action="store_true")
    args = parser.parse_args(argv)

    if args.ci_app_id <= 0 or args.review_app_id <= 0:
        raise ValueError("positive_app_id_required")
    enrolled = load_enrolled_repos(args.enrolled_repos)
    gh = GitHubClient(load_token_file(args.github_token_file), api_base=args.github_api)
    agile = AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url) if args.agile_token_file else None
    ci_checks = args.ci_check or ["test"]
    req_checks: dict[str, set[int]] = {name: {args.ci_app_id} for name in ci_checks}
    req_checks[REVIEW_CHECK_NAME] = {args.review_app_id}
    result = ship_pr(
        repo_slug=args.repo, pr_number=args.pr, enrolled=enrolled, gh=gh, mirror_dir=args.mirror_dir,
        required_checks=req_checks, agile=agile, story_id=args.story_id, review_id=args.review_id,
        merge_cmd=args.merge_cmd, provenance_dir=args.provenance_dir, use_merge_queue=args.merge_queue,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
