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
    assert_isolated_deploy_config,
    check_changed_paths,
    load_deploy_config,
    load_enrolled_repos,
    smoke_live_sha_state,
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


def _git_env(cfg_dir: Path, *, safe_dirs: tuple[Path, ...] = (), git_token: str | None = None) -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "LANG": "C.UTF-8", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    if safe_dirs:
        gc = cfg_dir / "gitconfig"
        gc.write_text("[safe]\n" + "".join(f"\tdirectory = {d.resolve()}\n" for d in safe_dirs), encoding="utf-8")
        env["GIT_CONFIG_GLOBAL"] = str(gc)
    if git_token:
        ap = cfg_dir / "askpass.sh"
        ap.write_text("#!/bin/sh\ncase \"$1\" in\n *Username*) printf 'x-access-token\\n';;\n *) printf '%s\\n' \"$SOV_GIT_TOKEN\";;\nesac\n", encoding="utf-8")
        os.chmod(ap, 0o700)
        env.update({"GIT_ASKPASS": str(ap), "SOV_GIT_TOKEN": git_token})
    return env


def _checkout_sha(
    mirror_dir: Path, sha: str, dest: Path, *, remote_url: str | None = None, git_token: str | None = None,
) -> None:
    with tempfile.TemporaryDirectory(prefix="sov-gitcfg-") as cfg_dir:
        env = _git_env(Path(cfg_dir), safe_dirs=(mirror_dir, dest), git_token=git_token)
        g = ["git", "-c", f"core.hooksPath={os.devnull}"]
        subprocess.run([*g, "clone", "--no-hardlinks", str(mirror_dir), str(dest)], env=env, check=True, capture_output=True, text=True, timeout=60)
        res = subprocess.run([*g, "checkout", "--detach", sha], cwd=str(dest), env=env, capture_output=True, text=True, check=False, timeout=60)
        if res.returncode != 0:
            for attempt in range(3):
                fetch = subprocess.run([*g, "fetch", remote_url or "origin", sha], cwd=str(dest), env=env, check=False, capture_output=True, text=True, timeout=60)
                if fetch.returncode == 0:
                    break
                if attempt == 2:
                    raise subprocess.CalledProcessError(fetch.returncode, fetch.args, output=fetch.stdout, stderr=fetch.stderr)
                time.sleep(2.0)
            subprocess.run([*g, "checkout", "--detach", "FETCH_HEAD"], cwd=str(dest), env=env, check=True, capture_output=True, text=True, timeout=60)


def _pr_matches_target(cur: dict, head_sha: str, expected_base_branch: str) -> bool:
    return (str((cur.get("head") or {}).get("sha") or ""), str((cur.get("base") or {}).get("ref") or "")) == (head_sha, expected_base_branch)


def _enqueue_and_wait(
    gh: GitHubClient, owner: str, short: str, pr_number: int, pr: dict, head_sha: str,
    *, expected_base_branch: str = "main", timeout_s: float = 300.0, poll_s: float = 5.0,
) -> str | None:
    if not (node_id := str(pr.get("node_id") or "")):
        return None
    gh.enqueue_pr(node_id, expected_head_oid=head_sha)
    merged_sha, deadline = None, time.monotonic() + timeout_s
    try:
        while time.monotonic() < deadline:
            cur = gh.get_pr(owner, short, pr_number)
            if not _pr_matches_target(cur, head_sha, expected_base_branch):
                return None
            if cur.get("merged") and cur.get("merge_commit_sha"):
                return (merged_sha := validate_sha(str(cur["merge_commit_sha"])))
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
    *, expected_base_branch: str = "main", timeout_s: float, poll_s: float,
) -> tuple[str | None, dict | None]:
    return (mq_sha, None) if (mq_sha := _enqueue_and_wait(gh, owner, short, pr_number, pr, head_sha, expected_base_branch=expected_base_branch, timeout_s=timeout_s, poll_s=poll_s)) else (None, {"ok": False, "reason": "merge_queue_failed", "head_sha": head_sha})


def _classify_merge_http_error(
    gh: GitHubClient, owner: str, short: str, pr_number: int, expected_head_sha: str,
    required_checks: dict[str, set[int]], exc: HttpClientError,
) -> dict | None:
    """Recheck live PR head, base, mergeable state, and required checks before classifying a source conflict."""
    if exc.status not in (405, 409):
        return None
    pr = gh.get_pr(owner, short, pr_number)
    cur_head = validate_sha(str(pr["head"]["sha"]))
    if cur_head != expected_head_sha:
        return {"ok": False, "reason": "head_sha_changed", "head_sha": expected_head_sha, "current_head_sha": cur_head}
    checks_ok, bad = verify_required_checks(gh.list_check_runs(owner, short, expected_head_sha), required_checks=required_checks)
    if not checks_ok:
        return {"ok": False, "reason": "required_checks_failed", "failures": bad, "head_sha": expected_head_sha}
    mstate = str(pr.get("mergeable_state") or "").strip().lower()
    if mstate in ("blocked", "unstable", "draft"):
        return {"ok": False, "reason": f"merge_blocked:{mstate}", "head_sha": expected_head_sha, "mergeable_state": mstate}
    base_sha = str((pr.get("base") or {}).get("sha") or "")
    if pr.get("mergeable") is False or mstate == "dirty":
        return {"ok": False, "reason": "merge_conflict", "head_sha": expected_head_sha, "base_sha": base_sha, "mergeable_state": mstate}
    if mstate == "behind":
        return {"ok": False, "reason": "branch_behind", "head_sha": expected_head_sha, "base_sha": base_sha, "mergeable_state": mstate}
    return None


def try_clean_rebase(
    mirror_dir: str | Path, *, push_url: str, branch: str, base_branch: str = "main", git_token: str | None = None,
) -> dict:
    """Deterministic clean replay (0 LLM tokens); returns text_conflict with file list if manual/author resolution is needed."""
    with tempfile.TemporaryDirectory(prefix="sov-rebase-") as td:
        work = Path(td) / "repo"
        env = _git_env(Path(td), safe_dirs=(Path(mirror_dir), work), git_token=git_token)
        g = ["git", "-c", f"core.hooksPath={os.devnull}", "-c", "user.name=SovWorks Author", "-c", "user.email=author@sovereignworks.local"]
        def _g(args: list[str], *, cwd: Path = work, check: bool = True) -> subprocess.CompletedProcess[str]:
            return subprocess.run([*g, *args], cwd=str(cwd), env=env, check=check, capture_output=True, text=True, timeout=60)
        _g(["clone", "--no-hardlinks", str(mirror_dir), str(work)], cwd=Path(td))
        _g(["fetch", push_url, f"+refs/heads/{base_branch}:refs/remotes/origin/{base_branch}", f"+refs/heads/{branch}:refs/remotes/origin/{branch}"])
        _g(["checkout", "-B", branch, f"origin/{branch}"])
        base_sha, old_sha = validate_sha(_g(["rev-parse", f"origin/{base_branch}"]).stdout.strip()), validate_sha(_g(["rev-parse", "HEAD"]).stdout.strip())
        if _g(["rebase", f"origin/{base_branch}"], check=False).returncode != 0:
            cfiles = [f for f in _g(["diff", "--name-only", "--diff-filter=U"], check=False).stdout.splitlines() if f]
            _g(["rebase", "--abort"], check=False)
            return {"ok": False, "reason": "text_conflict", "base_sha": base_sha, "old_sha": old_sha, "conflict_files": cfiles}
        new_sha, push = validate_sha(_g(["rev-parse", "HEAD"]).stdout.strip()), _g(["push", f"--force-with-lease=refs/heads/{branch}:{old_sha}", push_url, f"HEAD:refs/heads/{branch}"], check=False)
        return {"ok": True, "rebased_sha": new_sha, "base_sha": base_sha, "old_sha": old_sha} if push.returncode == 0 else {
            "ok": False, "reason": "rebase_push_failed", "base_sha": base_sha, "detail": (push.stderr or push.stdout).strip()[:300],
        }


def _run_merge_cmd(merge_cmd: list[str], head_sha: str, full_repo: str, mirror_dir: str | Path) -> tuple[str | None, dict | None]:
    rc, out = _run_hook(merge_cmd, sha=head_sha, repo=full_repo, cwd=Path(mirror_dir), timeout_s=60.0)
    if rc != 0:
        return None, {"ok": False, "reason": "merge_revoked" if rc == MERGE_REVOKED_EXIT_CODE else f"merge_cmd_failed_rc_{rc}", "head_sha": head_sha, "detail": out}
    return validate_sha(out.splitlines()[-1].strip()), None


def _merge_or_reconcile(
    gh: GitHubClient, owner: str, short: str, pr_number: int, pr: dict, head_sha: str, full_repo: str,
    mirror_dir: str | Path, *, required_checks: dict[str, set[int]], merge_cmd: list[str] | None,
    use_merge_queue: bool, merge_queue_timeout_s: float, merge_queue_poll_s: float,
    expected_base_branch: str = "main",
) -> tuple[str | None, dict | None]:
    if pr.get("merged") and pr.get("merge_commit_sha"):
        return validate_sha(str(pr["merge_commit_sha"])), None
    if not _pr_matches_target(gh.get_pr(owner, short, pr_number), head_sha, expected_base_branch):
        return None, {"ok": False, "delivered": False, "reason": "pr_base_branch_mismatch", "expected_base_branch": expected_base_branch, "head_sha": head_sha}
    if merge_cmd:
        return _run_merge_cmd(merge_cmd, head_sha, full_repo, mirror_dir)
    if use_merge_queue:
        return _merge_via_queue(gh, owner, short, pr_number, pr, head_sha, expected_base_branch=expected_base_branch, timeout_s=merge_queue_timeout_s, poll_s=merge_queue_poll_s)
    try:
        merged = gh.merge_pr(owner, short, pr_number, sha=head_sha)
    except HttpClientError as exc:
        if exc.status in (405, 422) and "merge queue" in str(exc).lower():
            return _merge_via_queue(gh, owner, short, pr_number, pr, head_sha, expected_base_branch=expected_base_branch, timeout_s=merge_queue_timeout_s, poll_s=merge_queue_poll_s)
        if (classified := _classify_merge_http_error(gh, owner, short, pr_number, head_sha, required_checks, exc)) is not None:
            return None, classified
        raise
    return (validate_sha(str(merged["sha"])), None) if merged.get("merged") else (None, {"ok": False, "reason": "github_merge_refused", "head_sha": head_sha})


def _reconcile_existing_delivery(
    agile: AgileClient | None, *, story_id: str | None, review_id: str | None,
    full_repo: str, pr_number: int, head_sha: str, merge_sha: str, smoke_output: str = "",
) -> dict | None:
    if agile is None or not story_id:
        return None
    hist = agile.rpc("story_history", story_id=story_id)
    if not (existing := next(
        (str(d.get("id") or "") for d in reversed((hist.get("deliveries") or []) if isinstance(hist, dict) else [])
         if isinstance(d, dict) and d.get("status") == "verified" and d.get("repo") == full_repo and d.get("commit_sha") == merge_sha),
        "",
    )):
        return None
    _reconcile_review_merge(agile, review_id, merge_sha, head_sha, reconciled_merge=True)
    return {
        "ok": True, "delivered": True, "reconciled_merge": True, "reconciled_deploy": True,
        "deploy_skipped": True, "repo": full_repo, "pr_number": pr_number, "head_sha": head_sha,
        "merge_sha": merge_sha, "story_id": story_id, "delivery_id": existing,
        **({"smoke_output": smoke_output} if smoke_output else {}),
    }


def _reconcile_review_merge(
    agile: AgileClient, review_id: str | None, merge_sha: str, head_sha: str, *, reconciled_merge: bool,
) -> None:
    if not review_id:
        return
    try:
        agile.rpc("record_review_merge", review_id=review_id, merge_sha=merge_sha, current_target_sha=head_sha)
    except HttpClientError as exc:
        if not (reconciled_merge and exc.status in (400, 409)):
            raise


def _has_deploy_receipt(provenance_dir: str | Path | None, short: str, merge_sha: str) -> bool:
    return provenance_dir is not None and any(
        (Path(provenance_dir) / f"{short}-{merge_sha[:12]}.{ext}").is_file() for ext in ("provenance.json", "deployed.json")
    )


def _write_receipt_file(provenance_dir: str | Path | None, filename: str, payload: dict) -> tuple[str | None, str | None]:
    if provenance_dir is None:
        return None, None
    try:
        p = Path(provenance_dir) / filename
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return str(p), None
    except OSError as exc:
        return None, str(exc)


def _deploy_or_reconcile_live(
    deploy_cfg: dict, *, merge_sha: str, full_repo: str, short: str, work_cwd: Path,
    reconciled_merge: bool, provenance_dir: str | Path | None,
) -> tuple[bool, int, str, dict | None]:
    """Require positive live SHA evidence (or receipt+smoke / explicit idempotent_deploy) on reconciled merge; pause if ambiguous."""
    if reconciled_merge:
        has_receipt = _has_deploy_receipt(provenance_dir, short, merge_sha)
        pre_rc, pre_out = _run_hook(deploy_cfg["smoke_cmd"], sha=merge_sha, repo=full_repo, cwd=work_cwd, timeout_s=float(deploy_cfg.get("smoke_timeout_s", 60.0)))
        sha_state = smoke_live_sha_state(pre_out, merge_sha)
        if pre_rc == 0 and (sha_state == "match" or (has_receipt and sha_state == "none")):
            return True, 0, pre_out, None
        if not (deploy_cfg.get("idempotent_deploy") is True and not has_receipt):
            return False, pre_rc, pre_out, {"ok": False, "delivered": False, "reason": "ambiguous_deploy_state", "merge_sha": merge_sha, "exit_code": pre_rc, "output": pre_out}
    dep_rc, dep_out = _run_hook(deploy_cfg["deploy_cmd"], sha=merge_sha, repo=full_repo, cwd=work_cwd, timeout_s=float(deploy_cfg.get("deploy_timeout_s", 120.0)))
    if dep_rc != 0:
        return False, dep_rc, dep_out, {"ok": False, "delivered": False, "reason": "deploy_failed", "merge_sha": merge_sha, "exit_code": dep_rc, "output": dep_out}
    _write_receipt_file(provenance_dir, f"{short}-{merge_sha[:12]}.deployed.json", {"repo": full_repo, "merge_sha": merge_sha, "deployed_at_utc": datetime.datetime.now(datetime.UTC).isoformat()})
    smoke_rc, smoke_out = _run_hook(deploy_cfg["smoke_cmd"], sha=merge_sha, repo=full_repo, cwd=work_cwd, timeout_s=float(deploy_cfg.get("smoke_timeout_s", 60.0)))
    return False, smoke_rc, smoke_out, None


def _validate_ship_target(pr: dict, *, expected_base_branch: str, deploy_config_override: dict | None, head_sha: str) -> dict | None:
    actual_base = str((pr.get("base") or {}).get("ref") or "")
    if actual_base != expected_base_branch:
        return {"ok": False, "delivered": False, "reason": "pr_base_branch_mismatch", "expected_base_branch": expected_base_branch, "actual_base_branch": actual_base, "head_sha": head_sha}
    if expected_base_branch != "main":
        if deploy_config_override is None:
            return {"ok": False, "delivered": False, "reason": "isolated_mode_requires_trusted_deploy_override", "expected_base_branch": expected_base_branch, "head_sha": head_sha}
        try:
            assert_isolated_deploy_config(deploy_config_override)
        except (PermissionError, ValueError) as exc:
            return {"ok": False, "delivered": False, "reason": str(exc), "expected_base_branch": expected_base_branch, "head_sha": head_sha}
    return None


def ship_pr(
    *, repo_slug: str, pr_number: int, enrolled: dict, gh: GitHubClient, mirror_dir: str | Path,
    required_checks: dict[str, set[int]], agile: AgileClient | None = None, story_id: str | None = None,
    review_id: str | None = None, merge_cmd: list[str] | None = None, deploy_config_override: dict | None = None,
    provenance_dir: str | Path | None = None, use_merge_queue: bool = False,
    merge_queue_timeout_s: float = 300.0, merge_queue_poll_s: float = 5.0,
    expected_base_branch: str = "main",
) -> dict:
    """Gate, merge (or idempotently reconcile already-merged PR), deploy, smoke-verify, and mark delivered."""
    owner, short = assert_external_product_repo(repo_slug, enrolled)
    full_repo, pr = f"{owner}/{short}", gh.get_pr(owner, short, pr_number)
    if target_err := _validate_ship_target(pr, expected_base_branch=expected_base_branch, deploy_config_override=deploy_config_override, head_sha=(head_sha := validate_sha(str(pr["head"]["sha"])))):
        return target_err
    resolved_story = story_id or extract_story_id(str(pr.get("body") or ""))

    check_changed_paths(gh.list_pr_files(owner, short, pr_number))
    checks_ok, bad = verify_required_checks(gh.list_check_runs(owner, short, head_sha), required_checks=required_checks)
    if not checks_ok:
        return {"ok": False, "reason": "required_checks_failed", "failures": bad, "head_sha": head_sha}

    reconciled_merge = bool(pr.get("merged") and pr.get("merge_commit_sha"))
    merge_sha, merge_err = _merge_or_reconcile(
        gh, owner, short, pr_number, pr, head_sha, full_repo, mirror_dir,
        required_checks=required_checks, merge_cmd=merge_cmd, use_merge_queue=use_merge_queue,
        merge_queue_timeout_s=merge_queue_timeout_s, merge_queue_poll_s=merge_queue_poll_s,
        expected_base_branch=expected_base_branch,
    )
    if merge_err is not None or merge_sha is None:
        return merge_err or {"ok": False, "reason": "merge_failed", "head_sha": head_sha}

    with tempfile.TemporaryDirectory(prefix="sov-ship-") as tmp:
        checkout = Path(tmp) / short
        if deploy_config_override is not None:
            deploy_cfg, work_cwd = deploy_config_override, Path(tmp)
        else:
            _checkout_sha(Path(mirror_dir), merge_sha, checkout, remote_url=f"https://github.com/{owner}/{short}.git", git_token=gh.token)
            deploy_cfg, work_cwd = load_deploy_config(checkout), checkout
        if deploy_cfg is None:
            return {"ok": False, "reason": "missing_deploy_toml", "merge_sha": merge_sha}

        reconciled_deploy, smoke_rc, smoke_out, dep_err = _deploy_or_reconcile_live(
            deploy_cfg, merge_sha=merge_sha, full_repo=full_repo, short=short, work_cwd=work_cwd,
            reconciled_merge=reconciled_merge, provenance_dir=provenance_dir,
        )
        if dep_err is not None:
            return dep_err
        if reconciled_deploy and (
            rec := _reconcile_existing_delivery(agile, story_id=resolved_story, review_id=review_id, full_repo=full_repo, pr_number=pr_number, head_sha=head_sha, merge_sha=merge_sha, smoke_output=smoke_out)
        ):
            return rec

        smoke_hash, ev_id = hashlib.sha256(f"{merge_sha}:{smoke_out}".encode()).hexdigest(), None
        if agile is not None and resolved_story:
            ev_id = agile.rpc(
                "record_evidence", story_id=resolved_story, kind="smoke", environment=deploy_cfg["environment"],
                passed=(smoke_rc == 0), summary=f"live smoke sha={merge_sha[:12]} rc={smoke_rc}",
                exit_code=smoke_rc, artifact_sha256=smoke_hash,
            )["id"]
        if smoke_rc != 0:
            return {"ok": False, "delivered": False, "reason": "smoke_failed", "merge_sha": merge_sha, "exit_code": smoke_rc, "output": smoke_out}

        provenance = {
            "schema_version": 1, "repo": full_repo, "pr_number": pr_number, "head_sha": head_sha,
            "merge_sha": merge_sha, "story_id": resolved_story, "review_id": review_id,
            "environment": deploy_cfg["environment"], "required_checks": {k: sorted(v) for k, v in required_checks.items()},
            "smoke_sha256": smoke_hash, "deployed_at_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        }
        delivery_id = None
        if agile is not None and resolved_story and ev_id:
            delivery_id = agile.rpc(
                "record_delivery", story_id=resolved_story, repo=full_repo, commit_sha=merge_sha,
                environment=deploy_cfg["environment"], status="verified", evidence_ids=[ev_id],
            )["id"]
            _reconcile_review_merge(agile, review_id, merge_sha, head_sha, reconciled_merge=reconciled_merge)
            agile.rpc(
                "record_observation", delivery_id=delivery_id, kind="observation", severity="info",
                summary=f"Verified live smoke for {full_repo}@{merge_sha[:12]} smoke={smoke_hash[:12]}",
            )

        provenance_path, provenance_error = _write_receipt_file(provenance_dir, f"{short}-{merge_sha[:12]}.provenance.json", provenance)

    return {
        "ok": True, "delivered": True, "reconciled_merge": reconciled_merge, "reconciled_deploy": reconciled_deploy,
        "deploy_skipped": reconciled_deploy, "repo": full_repo, "pr_number": pr_number, "head_sha": head_sha,
        "merge_sha": merge_sha, "story_id": resolved_story, "delivery_id": delivery_id,
        "smoke_output": smoke_out, "provenance": provenance, "provenance_path": provenance_path, "provenance_error": provenance_error,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-ship")
    for flag, kw in (
        ("--repo", {"required": True}), ("--pr", {"type": int, "required": True}),
        ("--mirror-dir", {"required": True}), ("--enrolled-repos", {"default": str(DEFAULT_ENROLLED_REPOS_PATH)}),
        ("--github-api", {"default": "https://api.github.com"}), ("--github-token-file", {"required": True}),
        ("--agile-url", {"default": "http://127.0.0.1:18780"}), ("--agile-token-file", {}),
        ("--story-id", {}), ("--review-id", {}), ("--ci-check", {"action": "append", "default": None}),
        ("--ci-app-id", {"type": int, "default": GITHUB_ACTIONS_APP_ID}),
        ("--review-app-id", {"type": int, "required": True}),
        ("--provenance-dir", {"default": "/var/lib/sovworks/qa/provenance"}),
        ("--merge-cmd", {"nargs": "+"}), ("--merge-queue", {"action": "store_true"}),
    ):
        parser.add_argument(flag, **kw)  # type: ignore[arg-type]
    args = parser.parse_args(argv)

    if args.ci_app_id <= 0 or args.review_app_id <= 0:
        raise ValueError("positive_app_id_required")
    req_checks: dict[str, set[int]] = {**{name: {args.ci_app_id} for name in (args.ci_check or ["test"])}, REVIEW_CHECK_NAME: {args.review_app_id}}
    result = ship_pr(
        repo_slug=args.repo, pr_number=args.pr, enrolled=load_enrolled_repos(args.enrolled_repos),
        gh=GitHubClient(load_token_file(args.github_token_file), api_base=args.github_api),
        mirror_dir=args.mirror_dir, required_checks=req_checks,
        agile=AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url) if args.agile_token_file else None,
        story_id=args.story_id, review_id=args.review_id, merge_cmd=args.merge_cmd,
        provenance_dir=args.provenance_dir, use_merge_queue=args.merge_queue,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
