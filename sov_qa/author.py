"""Real writable-workspace authoring loop for enrolled external product repos."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .http_util import (
    AgentClient,
    AgileClient,
    GitHubClient,
    load_token_file,
    validate_branch,
    validate_sha,
)
from .policy import (
    DEFAULT_ENROLLED_REPOS_PATH,
    assert_external_product_repo,
    check_changed_paths,
    check_size_gate,
    load_enrolled_repos,
    load_program_config,
    load_required_skill,
    validate_push_target,
)
from .quality_gate import (
    EXECUTION_MODES,
    check_quality_gate,
    extract_decision_brief,
    extract_run_usage,
    split_gate_violations,
)
from .red_green import check_red_green
from .test_gate import check_test_file

SKILLS_DIR = Path(__file__).resolve().parent.parent / "skills"


def _run_git(
    cwd: Path,
    args: list[str],
    *,
    input_text: str | None = None,
    timeout_s: float = 120.0,
    git_token: str | None = None,
) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "SovWorks Author",
        "GIT_AUTHOR_EMAIL": "author@sovereignworks.local",
        "GIT_COMMITTER_NAME": "SovWorks Author",
        "GIT_COMMITTER_EMAIL": "author@sovereignworks.local",
    }
    with tempfile.TemporaryDirectory(prefix="sov-gitcfg-") as td:
        gitconfig = Path(td) / "gitconfig"
        gitconfig.write_text("[safe]\n\tdirectory = *\n", encoding="utf-8")
        env["GIT_CONFIG_GLOBAL"] = str(gitconfig)
        if git_token:
            askpass = Path(td) / "askpass.sh"
            askpass.write_text(
                "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf 'x-access-token\\n' ;;\n"
                "  *) printf '%s\\n' \"$SOV_GIT_TOKEN\" ;;\nesac\n",
                encoding="utf-8",
            )
            os.chmod(askpass, 0o700)
            env.update({"GIT_ASKPASS": str(askpass), "SOV_GIT_TOKEN": git_token})
        proc = subprocess.run(
            [
                "git", "--literal-pathspecs",
                "-c", f"core.hooksPath={os.devnull}",
                "-c", "core.fsmonitor=false",
                *args,
            ],
            cwd=str(cwd),
            env=env,
            input=input_text,
            text=True,
            capture_output=True,
            check=False,
            timeout=timeout_s,
        )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:400]
        if git_token:
            detail = detail.replace(git_token, "[REDACTED]")
        raise RuntimeError(f"git_failed:{' '.join(args[:3])}:{detail}")
    return proc.stdout


def _sandbox_cmd(
    cmd: list[str],
    test_dir: Path,
    *,
    require_bwrap: bool = True,
    allow_network: bool = False,
) -> list[str]:
    """Wrap untrusted test commands inside bwrap (hiding /etc/sovworks; unsharing net by default)."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        if require_bwrap:
            raise RuntimeError("bwrap_required_for_local_tests")
        return cmd
    wrapped = [
        bwrap, "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--die-with-parent",
        *([] if allow_network else ["--unshare-net"]),
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr",
    ]
    for sys_dir in ("/bin", "/lib", "/lib64", "/etc", "/opt", "/run/systemd/resolve"):
        wrapped.extend(["--ro-bind-try", sys_dir, sys_dir])
    wrapped.extend([*(["--tmpfs", "/etc/sovworks"] if os.path.isdir("/etc/sovworks") else []), "--bind", str(test_dir), str(test_dir), "--chdir", str(test_dir), "--", *cmd])
    return wrapped


def _actual_changed_files(work: Path) -> list[str]:
    """Compute actual modified/added/deleted/untracked paths from git (never trusting broker lists)."""
    raw = _run_git(work, ["status", "--porcelain=v1", "-z", "-uall"])
    tokens = [t for t in raw.split("\x00") if t]
    paths: list[str] = []
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        status = entry[:2]
        rel = entry[3:]
        if rel:
            cand = work / rel
            if cand.is_symlink():
                raise PermissionError(f"symlink_in_patch_forbidden:{rel}")
            paths.append(rel)
        if "R" in status or "C" in status:
            idx += 1
            if idx < len(tokens) and tokens[idx]:
                paths.append(tokens[idx])
        idx += 1
    return paths


def _run_local_tests(
    repo_dir: Path, cfg: dict, *, timeout_s: float = 180.0, require_bwrap: bool = True,
) -> tuple[int, str]:
    """Run repo tests inside bwrap on a .git-free copy so tests cannot poison .git/config or mutate the commit."""
    allow_net = bool((cfg.get("testing") or {}).get("test_network", False))
    with tempfile.TemporaryDirectory(prefix="sov-author-test-") as td:
        test_copy = Path(td) / "tree"
        shutil.copytree(repo_dir, test_copy, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "HOME": str(test_copy),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        setup_cmd = cfg["commands"].get("setup")
        steps = [c for c in (setup_cmd, cfg["commands"]["test"]) if c]
        rc, out = 0, ""
        for step_cmd in steps:
            proc = subprocess.run(
                _sandbox_cmd(step_cmd, test_copy, require_bwrap=require_bwrap, allow_network=allow_net),
                cwd=str(test_copy), env=env, text=True, capture_output=True, check=False, timeout=timeout_s,
            )
            rc, out = proc.returncode, ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-2000:]
            if rc != 0:
                break
        return rc, out


def _check_static_product_gates(
    work: Path, safe_files: list[str], *, execution_mode: str = "autonomous_sprint",
) -> tuple[bool, str, list[str]]:
    """Run deterministic quality/size gate and AST test_gate on product changes before committing."""
    if (work / "sov_budget.toml").is_file() or execution_mode == "architect_direct":
        size_rep = check_quality_gate(
            work,
            run_complexipy=True,
            run_format_check=(execution_mode == "architect_direct"),
            changed_files=safe_files,
            max_complexity_cap=15 if execution_mode == "architect_direct" else None,
        )
    else:
        size_rep = check_size_gate(work)
    blocking, advisory = split_gate_violations(list(size_rep["violations"]), execution_mode=execution_mode)
    if blocking:
        return False, "size_gate_failed: " + "; ".join(blocking), advisory
    if findings := [f for rel in safe_files if rel.endswith(".py") and (rel.startswith("tests/") or Path(rel).name.startswith("test_")) and (cand := work / rel).is_file() for f in check_test_file(cand)]:
        return False, "test_gate_failed: " + "; ".join(findings[:10]), advisory
    return True, "", advisory


def _author_prompt(
    story: dict,
    repo_slug: str,
    skill_text: str,
    feedback: str = "",
    *,
    has_prior_patch: bool = False,
    execution_mode: str = "autonomous_sprint",
    decision_brief: str = "",
) -> str:
    parts = [
        skill_text.strip(),
        f"\nTarget external product repo: {repo_slug}",
        f"Story ID: {story['id']}",
        f"Title: {story.get('title', '')}",
        f"Description:\n{story.get('body', '')}",
    ]
    if decision_brief.strip():
        parts.append(f"\nPrior decision brief (honor intent, constraints, and rationale):\n{decision_brief.strip()[:1600]}")
    if execution_mode == "architect_direct":
        parts.append(
            "\nExecution mode: architect_direct. Keep cognitive complexity <= 15 on edited functions, "
            "run `ruff format` on edited Python files, never edit gate/budget/CI config, and end your final summary with:\n"
            "ARCHITECT_BRIEF:\n- Intent:\n- Constraints:\n- Rationale:\n- Rejected options:\n- Evidence:"
        )
    if feedback:
        note = "Your previous changes are already applied in this workspace; fix in place rather than starting from scratch.\n" if has_prior_patch else ""
        parts.append(f"\nPrevious attempt failed local verification. {note}Fix these exact issues:\n{feedback}")
    parts.append(
        "\nEdit the repo files directly, run the test suite from sov-program.toml (or unittest), "
        "verify all tests pass, and summarize your changes."
    )
    return "\n".join(parts)


def _apply_and_capture_patch(
    work: Path,
    base_sha: str,
    patch: str,
    *,
    prior_patch: str,
    prior_base_sha: str,
    run_base_sha: str,
) -> tuple[list[str], str]:
    """Apply prior + incremental candidate patches cleanly and return (safe_changed_files, cumulative_patch)."""
    if prior_patch and run_base_sha and run_base_sha != prior_base_sha:
        _run_git(work, ["apply", "--whitespace=nowarn", "-"], input_text=prior_patch)
    _run_git(work, ["apply", "--whitespace=nowarn", "-"], input_text=patch)
    actual_files = check_changed_paths(_actual_changed_files(work))
    if not prior_patch:
        return actual_files, patch
    _run_git(work, ["add", "-N", "--", *actual_files])
    combined = _run_git(work, ["diff", "--no-ext-diff", "--no-textconv", base_sha, "--", *actual_files])
    return actual_files, (combined or patch)


def _build_author_call_payload(
    *, prompt: str, short: str, full_repo: str, branch: str, base_branch: str, story_id: str,
    pr_number: int | None, prior_patch: str, prior_base_sha: str, select: dict | None,
    parent_commit_sha: str = "", reparent_onto_base: bool = False,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "prompt": prompt,
        "input_tiers": ["external_ok"],
        "writable_workspace": True,
        "workspace_repo": short,
        "workspace_ref": prior_base_sha or (parent_commit_sha if (reparent_onto_base and parent_commit_sha) else (branch if pr_number is not None else (parent_commit_sha or base_branch))),
        "target_repo": full_repo,
        "target_branch": branch,
        "story_id": story_id,
        "timeout_s": 600,
        "wait_s": 60,
    }
    if prior_patch:
        payload["workspace_patch"] = prior_patch
    if select:
        payload["select"] = select
    return payload


def _record_agile_post_author(
    agile: AgileClient | None,
    story: dict,
    *,
    commit_sha: str,
    patch_sha: str,
    brief_out: str,
    advisory_warnings: list[str],
) -> dict | None:
    if agile is None:
        return None
    story_id = str(story["id"])
    if brief_out:
        agile.rpc("record_evidence", story_id=story_id, kind="brief", passed=True, summary=brief_out[:1500], artifact_sha256=patch_sha)
    if advisory_warnings:
        agile.rpc("record_evidence", story_id=story_id, kind="advisory", passed=True, summary="; ".join(advisory_warnings)[:1500], artifact_sha256=patch_sha)
    cur_status = story.get("status")
    if cur_status == "ready":
        agile.rpc("transition_story", story_id=story_id, new_status="in_progress")
        cur_status = "in_progress"
    if cur_status == "in_progress":
        agile.rpc("transition_story", story_id=story_id, new_status="in_review")
    res = agile.rpc("request_review", story_id=story_id, target_sha=commit_sha)
    return res if isinstance(res, dict) else None


def _verify_test_coverage(
    work: Path,
    safe_files: list[str],
    *,
    execution_mode: str,
    main_base_sha: str,
    commit_sha: str,
    cfg: dict,
    require_bwrap: bool,
    require_red_green: bool = False,
) -> tuple[bool, str, str]:
    has_py_src = any(f.endswith(".py") and not (f.startswith("tests/") or Path(f).name.startswith("test_")) for f in safe_files)
    if execution_mode == "architect_direct" and not require_red_green:
        amr = [f for f in _run_git(work, ["diff", "--name-only", "--diff-filter=AMR", f"{main_base_sha}..{commit_sha}"]).splitlines() if f]
        has_test = any(f.endswith(".py") and (f.startswith("tests/") or Path(f).name.startswith("test_")) and (work / f).is_file() for f in amr)
        if has_py_src and not has_test:
            return False, "missing_tests_for_code_change", "Python source files changed without adding or updating any test file. Add tests covering the change."
        return True, "", ""
    allow_net = bool((cfg.get("testing") or {}).get("test_network", False))
    rg = check_red_green(
        work, main_base_sha, cfg["commands"]["test"], head_ref=commit_sha, timeout_s=180.0,
        setup_cmd=cfg["commands"].get("setup"),
        cmd_wrapper=lambda c, d, net=allow_net: _sandbox_cmd(c, d, require_bwrap=require_bwrap, allow_network=net),
    )
    if has_py_src and rg.get("skipped"):
        return False, "missing_tests_for_code_change", "Python source files changed without adding or updating any test file. Add tests covering the change."
    if not rg["ok"]:
        return False, f"red_green_failed:{rg['reason']}", f"Red-then-green gate failed ({rg['reason']}): changed tests must fail on base and pass on head."
    return True, "", ""


def _checkout_author_worktree(
    tmp: str, short: str, mirror_dir: str | Path, push_url: str, *, branch: str, base_branch: str,
    pr_number: int | None, pinned_parent: str, prior_base_sha: str, run: dict, git_token: str | None,
    reparent_onto_base: bool = False, expected_lease_sha: str = "",
) -> tuple[Path, str, str, str, str]:
    work = Path(tmp) / short
    _run_git(Path(tmp), ["clone", "--no-hardlinks", str(mirror_dir), str(work)])
    if fetch_specs := [s for s in (
        f"+refs/heads/{branch}:refs/remotes/origin/{branch}" if pr_number is not None else "",
        f"+refs/heads/{base_branch}:refs/remotes/origin/{base_branch}" if (pinned_parent or base_branch != "main") else "",
    ) if s]:
        _run_git(work, ["fetch", push_url, *fetch_specs], git_token=git_token)
    reparent = bool(reparent_onto_base and pr_number is not None and pinned_parent)
    if reparent and validate_sha(_run_git(work, ["rev-parse", f"origin/{base_branch}"]).strip()) != pinned_parent:
        raise RuntimeError(f"base_branch_advanced_during_conflict_repair:{base_branch}")
    run_base_sha = validate_sha(str(run["workspace_base_sha"])) if run.get("workspace_base_sha") else ""
    candidates = (prior_base_sha, pinned_parent) if reparent else (
        (prior_base_sha, run_base_sha, f"origin/{branch}") if pr_number is not None else (prior_base_sha, pinned_parent, run_base_sha, f"origin/{base_branch}")
    )
    _run_git(work, ["checkout", "-B", branch, next(ref for ref in candidates if ref)])
    base_sha = validate_sha(_run_git(work, ["rev-parse", "HEAD"]).strip())
    return work, base_sha, (pinned_parent or validate_sha(_run_git(work, ["merge-base", f"origin/{base_branch}", "HEAD"]).strip())), run_base_sha, (expected_lease_sha if reparent else base_sha)


def _ls_remote_head(mirror_dir: str | Path, push_url: str, branch: str, git_token: str | None) -> str:
    return validate_sha(out[0]) if (out := _run_git(Path(mirror_dir), ["ls-remote", push_url, f"refs/heads/{branch}"], git_token=git_token).split()) else ""


def _check_open_pr_branch_conflict(gh: GitHubClient | None, owner: str, short: str, branch: str, base_branch: str) -> str:
    if gh is not None and any(
        (c.get("head") or {}).get("ref") == branch
        and str(((c.get("head") or {}).get("repo") or {}).get("full_name") or "").lower() == f"{owner}/{short}".lower()
        and str((c.get("base") or {}).get("ref") or "") != base_branch
        for c in ((gh.list_prs_for_head(owner, short, branch, state="open") if hasattr(gh, "list_prs_for_head") else (gh.list_open_prs(owner, short, use_etag=False) if hasattr(gh, "list_open_prs") else [])) or [])
    ):
        raise PermissionError(f"existing_open_pr_base_mismatch:branch={branch}:expected={base_branch}")
    return ""


def _preflight_pr_target(
    gh: GitHubClient | None, owner: str, short: str, pr_number: int | None, *,
    base_branch: str, branch: str, mirror_dir: str | Path, push_url: str,
    pinned_parent: str, reparent_onto_base: bool,
) -> str:
    if reparent_onto_base and (pr_number is None or not pinned_parent):
        raise ValueError("reparent_onto_base_requires_pr_and_parent_sha")
    if pr_number is None:
        return _check_open_pr_branch_conflict(gh, owner, short, branch, base_branch)
    if gh is None or not hasattr(gh, "get_pr") or (cur_pr := gh.get_pr(owner, short, pr_number)) is None:
        raise PermissionError("pr_base_verification_requires_github_client")
    if (actual := str((cur_pr.get("base") or {}).get("ref") or "")) != base_branch:
        raise PermissionError(f"pr_base_branch_mismatch:expected={base_branch}:actual={actual or '<missing>'}")
    if not reparent_onto_base:
        return ""
    if _ls_remote_head(mirror_dir, push_url, base_branch, gh.token) != pinned_parent:
        raise RuntimeError(f"base_branch_advanced_during_conflict_repair:{base_branch}")
    return validate_sha(head_sha) if (head_sha := str((cur_pr.get("head") or {}).get("sha") or "")) else _ls_remote_head(mirror_dir, push_url, branch, gh.token)


def author_story(
    story: dict,
    *,
    repo_slug: str,
    mirror_dir: str | Path,
    push_url: str,
    enrolled: dict,
    agent: AgentClient,
    agile: AgileClient | None = None,
    gh: GitHubClient | None = None,
    base_branch: str = "main",
    max_rounds: int = 2,
    pr_number: int | None = None,
    select: dict | None = None,
    require_bwrap: bool = True,
    initial_feedback: str = "",
    execution_mode: str = "autonomous_sprint",
    decision_brief: str = "",
    parent_commit_sha: str = "",
    branch_name: str = "",
    require_red_green: bool = False,
    reparent_onto_base: bool = False,
) -> dict:
    """Author a story in a real writable bwrap workspace, run deterministic gates locally, then commit/push/PR."""
    if execution_mode not in EXECUTION_MODES:
        raise ValueError(f"invalid_execution_mode:{execution_mode}")
    owner, short = assert_external_product_repo(repo_slug, enrolled)
    validate_push_target(push_url, owner, short)
    full_repo, story_id = f"{owner}/{short}", str(story["id"])
    validate_branch(base_branch)
    pinned_parent, branch = (validate_sha(parent_commit_sha) if parent_commit_sha else ""), validate_branch(branch_name or f"story/{story_id[:12]}")
    reparent_lease_sha = _preflight_pr_target(
        gh, owner, short, pr_number, base_branch=base_branch, branch=branch,
        mirror_dir=mirror_dir, push_url=push_url, pinned_parent=pinned_parent, reparent_onto_base=reparent_onto_base,
    )
    skill_text, usage_calls = load_required_skill(SKILLS_DIR / "author.md"), []
    feedback, last_error, prior_patch, prior_base_sha = initial_feedback, "author_failed", "", ""

    for round_idx in range(1, max_rounds + 1):
        run = agent.call_and_wait(
            _build_author_call_payload(
                prompt=_author_prompt(story, full_repo, skill_text, feedback=feedback, has_prior_patch=bool(prior_patch), execution_mode=execution_mode, decision_brief=decision_brief),
                short=short, full_repo=full_repo, branch=branch, base_branch=base_branch,
                story_id=story_id, pr_number=pr_number, prior_patch=prior_patch, prior_base_sha=prior_base_sha,
                select=select, parent_commit_sha=pinned_parent, reparent_onto_base=reparent_onto_base,
            )
        )
        call_id = str(run.get("id") or "")
        usage_calls.append(extract_run_usage(run))
        if run.get("state") != "done":
            last_error = feedback = f"agent_call_failed:{run.get('error') or run.get('state')}"
            continue

        patch, changed_files = str(run.get("workspace_patch") or ""), list(run.get("changed_files") or [])
        if not patch.strip() or not changed_files:
            last_error, feedback = "empty_workspace_patch", "No file changes were produced. Implement the story and add tests."
            continue

        check_changed_paths(changed_files)
        brief_out = extract_decision_brief(str(run.get("answer") or "")) if execution_mode == "architect_direct" else ""

        with tempfile.TemporaryDirectory(prefix="sov-author-git-") as tmp:
            work, base_sha, main_base_sha, run_base_sha, lease_sha = _checkout_author_worktree(
                tmp, short, mirror_dir, push_url, branch=branch, base_branch=base_branch,
                pr_number=pr_number, pinned_parent=pinned_parent, prior_base_sha=prior_base_sha,
                run=run, git_token=gh.token if gh is not None else None, reparent_onto_base=reparent_onto_base,
                expected_lease_sha=reparent_lease_sha,
            )
            cfg = load_program_config(work)
            actual_files, combined_patch = _apply_and_capture_patch(
                work, base_sha, patch, prior_patch=prior_patch, prior_base_sha=prior_base_sha, run_base_sha=run_base_sha,
            )

            rc, test_out = _run_local_tests(work, cfg, require_bwrap=require_bwrap)
            att_base_sha, patch_sha = run_base_sha or base_sha, hashlib.sha256(patch.encode("utf-8")).hexdigest()
            if agile is not None:
                agile.rpc(
                    "record_evidence", story_id=story_id, kind="test", passed=(rc == 0),
                    summary=f"author round {round_idx} ({execution_mode}) local test rc={rc}",
                    exit_code=rc, artifact_sha256=patch_sha,
                )
            if rc != 0:
                last_error, feedback, prior_patch, prior_base_sha = f"local_tests_failed_rc_{rc}", test_out, combined_patch, base_sha
                continue

            gates_ok, gate_err, advisory_warnings = _check_static_product_gates(work, actual_files, execution_mode=execution_mode)
            if not gates_ok:
                last_error, feedback, prior_patch, prior_base_sha = gate_err.split(":", 1)[0], gate_err, combined_patch, base_sha
                continue

            safe_files = check_changed_paths(_actual_changed_files(work))
            if set(safe_files) != set(actual_files):
                raise PermissionError("working_tree_changed_unexpectedly")
            _run_git(work, ["add", "--", *safe_files])
            _run_git(work, ["commit", "--no-gpg-sign", "-m", (
                f"feat({short}): {story.get('title', story_id)[:72]}\n\n"
                f"Sov-Story-Id: {story_id}\nSov-Author-Call-Id: {call_id}\n"
                f"Sov-Execution-Mode: {execution_mode}\n{(parent_trailer := f'Sov-Parent-Sha: {pinned_parent}\n' if pinned_parent else '')}Sov-Base-Sha: {att_base_sha}\nSov-Patch-Sha256: {patch_sha}\n"
            )])
            commit_sha = validate_sha(_run_git(work, ["rev-parse", "HEAD"]).strip())
            if pinned_parent:
                _run_git(work, ["merge-base", "--is-ancestor", pinned_parent, commit_sha])

            cov_ok, cov_err, cov_fb = _verify_test_coverage(
                work, safe_files, execution_mode=execution_mode, main_base_sha=main_base_sha,
                commit_sha=commit_sha, cfg=cfg, require_bwrap=require_bwrap, require_red_green=require_red_green,
            )
            if not cov_ok:
                last_error, feedback, prior_patch, prior_base_sha = cov_err, cov_fb, combined_patch, base_sha
                continue

            _preflight_pr_target(
                gh, owner, short, pr_number, base_branch=base_branch, branch=branch,
                mirror_dir=mirror_dir, push_url=push_url, pinned_parent=pinned_parent, reparent_onto_base=reparent_onto_base,
            )
            _run_git(work, ["push", f"--force-with-lease=refs/heads/{branch}:{lease_sha}" if pr_number is not None else "--force-with-lease", push_url, f"HEAD:refs/heads/{branch}"], git_token=gh.token if gh is not None else None)

        pr_url = ""
        if gh is not None and pr_number is None:
            pr = gh.create_pr(
                owner, short, title=str(story.get("title") or f"Story {story_id[:12]}"), head=branch, base=base_branch,
                body=(
                    f"Automated external-product change for story `{story_id}`.\n\n"
                    f"Sov-Story-Id: {story_id}\nSov-Author-Call-Id: {call_id}\nSov-Execution-Mode: {execution_mode}\n"
                    f"{parent_trailer}Sov-Base-Sha: {att_base_sha}\nSov-Patch-Sha256: {patch_sha}\n"
                    f"Local tests: PASS (`{' '.join(cfg['commands']['test'])}`)\n"
                    f"{(f'\n### Decision Brief\n{brief_out[:1200]}\n' if brief_out else '')}"
                ),
            )
            pr_number, pr_url = int(pr["number"]), str(pr.get("html_url") or "")

        return {
            "ok": True, "repo": full_repo, "story_id": story_id, "branch": branch, "base_branch": base_branch,
            "parent_commit_sha": pinned_parent, "commit_sha": commit_sha,
            "call_id": call_id, "changed_files": safe_files, "pr_number": pr_number, "pr_url": pr_url,
            "review_id": (_record_agile_post_author(agile, story, commit_sha=commit_sha, patch_sha=patch_sha, brief_out=brief_out, advisory_warnings=advisory_warnings) or {}).get("id"),
            "rounds": round_idx, "execution_mode": execution_mode, "decision_brief": brief_out, "advisory_warnings": advisory_warnings, "usage": usage_calls,
        }

    if gh is not None and pr_number is not None:
        gh.add_labels(owner, short, pr_number, ["needs-mark"])
    return {
        "ok": False, "repo": full_repo, "story_id": story_id, "reason": "max_rework_rounds_exceeded",
        "last_error": last_error, "rounds": max_rounds, "execution_mode": execution_mode, "usage": usage_calls,
        "blocker": {
            "reason": last_error,
            "next_owner": "architect" if execution_mode == "architect_direct" else "operator",
            "preserved_patch_sha": hashlib.sha256(prior_patch.encode("utf-8")).hexdigest() if prior_patch else "",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-author")
    for flag, kw in (
        ("--repo", {"required": True}), ("--story-id", {"required": True}), ("--story-title", {"required": True}),
        ("--story-body", {"default": ""}), ("--mirror-dir", {"required": True}), ("--push-url", {"required": True}),
        ("--base-branch", {"default": "main"}), ("--enrolled-repos", {"default": str(DEFAULT_ENROLLED_REPOS_PATH)}),
        ("--agent-url", {"default": "http://127.0.0.1:18790"}), ("--agent-token-file", {"required": True}),
        ("--agile-url", {"default": "http://127.0.0.1:18780"}), ("--agile-token-file", {}),
        ("--github-api", {"default": "https://api.github.com"}), ("--github-token-file", {}),
        ("--max-rounds", {"type": int, "default": 2}), ("--select-model", {}), ("--select-family", {}),
        ("--execution-mode", {"default": "autonomous_sprint", "choices": EXECUTION_MODES}),
        ("--decision-brief", {"default": ""}),
    ):
        parser.add_argument(flag, **kw)  # type: ignore[arg-type]
    args = parser.parse_args(argv)
    result = author_story(
        {"id": args.story_id, "title": args.story_title, "body": args.story_body, "status": "ready"},
        repo_slug=args.repo, mirror_dir=args.mirror_dir, push_url=args.push_url,
        enrolled=load_enrolled_repos(args.enrolled_repos),
        agent=AgentClient(load_token_file(args.agent_token_file), base_url=args.agent_url),
        agile=AgileClient(load_token_file(args.agile_token_file), base_url=args.agile_url) if args.agile_token_file else None,
        gh=GitHubClient(load_token_file(args.github_token_file), api_base=args.github_api) if args.github_token_file else None,
        base_branch=args.base_branch, max_rounds=args.max_rounds,
        select={k: v for k, v in (("model", args.select_model), ("family", args.select_family)) if v} or None,
        execution_mode=args.execution_mode, decision_brief=args.decision_brief,
    )
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
