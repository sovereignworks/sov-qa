"""Lean git base-vs-head red-then-green CI gate (zero repo mutation)."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def _git(repo: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", "-c", f"core.hooksPath={os.devnull}", *args],
        cwd=str(repo),
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git_failed:{' '.join(args[:3])}:{(proc.stderr or proc.stdout).strip()[:300]}")
    return proc.stdout


def _export_ref(repo: Path, ref: str, dest: Path) -> None:
    proc = subprocess.run(
        ["git", "archive", "--format=tar", ref],
        cwd=str(repo),
        capture_output=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git_archive_failed:{ref}:{proc.stderr.decode('utf-8', 'replace')[:200]}")
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tf:
        tf.write(proc.stdout)
        tar_path = Path(tf.name)
    try:
        with tarfile.open(tar_path, "r") as tar:
            tar.extractall(dest, filter="data")
    finally:
        tar_path.unlink(missing_ok=True)


def _changed_test_files(repo: Path, base_ref: str, head_ref: str) -> list[str]:
    raw = _git(repo, ["diff", "--name-only", "--find-renames", "--diff-filter=AMR", f"{base_ref}..{head_ref}"])
    return [
        line.strip()
        for line in raw.splitlines()
        if line.strip().endswith(".py")
        and (line.strip().startswith("tests/") or Path(line.strip()).name.startswith("test_"))
    ]


def _scrubbed_env(cwd: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "HOME": str(cwd),
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _run_cmd(
    cmd: list[str],
    cwd: Path,
    timeout_s: float,
    *,
    cmd_wrapper=None,
    scrub_env: bool = True,
) -> tuple[int, str]:
    exec_cmd = cmd_wrapper(cmd, cwd) if cmd_wrapper is not None else cmd
    proc = subprocess.run(
        exec_cmd,
        cwd=str(cwd),
        env=_scrubbed_env(cwd) if scrub_env else None,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout_s,
    )
    out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    return proc.returncode, out[-16000:]


def _is_block_start(stripped: str) -> bool:
    return stripped.startswith(("FAIL:", "ERROR:", "ERROR ", "FAILED ")) or (
        stripped.startswith("===") and any(tok in stripped for tok in ("FAILURES", "ERRORS", "short test summary"))
    )


def _extract_failure_evidence(output: str) -> str:
    """Extract unittest/pytest failure and error blocks, ignoring passing test lines."""
    chunks: list[str] = []
    in_block = False
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.endswith(("... FAIL", "... ERROR")):
            chunks.append(line)
        elif _is_block_start(stripped):
            in_block = True
            chunks.append(line)
        elif in_block and stripped.startswith("Ran ") and " test" in stripped:
            in_block = False
        elif in_block and not stripped.endswith(("... ok", "... skipped")) and " PASSED" not in stripped:
            chunks.append(line)
    return "\n".join(chunks)


def _changed_test_failed_on_base(base_out: str, changed_tests: list[str]) -> bool:
    """Return True only when base test output shows a failure/error in at least one changed test file."""
    evidence = _extract_failure_evidence(base_out)
    if not evidence:
        return False
    for rel in changed_tests:
        norm = rel.replace("\\", "/")
        tokens = (norm, Path(norm).name, Path(norm).stem)
        if any(re.search(rf"(?<![A-Za-z0-9_]){re.escape(tok)}(?![A-Za-z0-9_])", evidence) for tok in tokens if tok):
            return True
    return False


def check_red_green(
    repo_dir: str | Path,
    base_ref: str,
    test_cmd: list[str],
    *,
    head_ref: str = "HEAD",
    timeout_s: float = 180.0,
    setup_cmd: list[str] | None = None,
    cmd_wrapper=None,
) -> dict:
    """Verify changed/new tests FAIL on base_ref (red) and PASS on head_ref (green)."""
    repo = Path(repo_dir).resolve()
    changed_tests = _changed_test_files(repo, base_ref, head_ref)
    if not changed_tests:
        return {"ok": True, "skipped": True, "reason": "no_changed_test_files", "changed_tests": []}

    with tempfile.TemporaryDirectory(prefix="sov-redgreen-") as tmp:
        base_dir = Path(tmp) / "base"
        head_dir = Path(tmp) / "head"
        _export_ref(repo, base_ref, base_dir)
        _export_ref(repo, head_ref, head_dir)

        # Copy the PR's changed/new test files onto the base tree and run tests -> MUST FAIL.
        for rel in changed_tests:
            src = head_dir / rel
            dst = base_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

        if setup_cmd:
            s_rc, s_out = _run_cmd(setup_cmd, base_dir, timeout_s, cmd_wrapper=cmd_wrapper)
            if s_rc != 0:
                return {"ok": False, "reason": "base_setup_failed", "changed_tests": changed_tests, "base_rc": s_rc, "head_rc": None, "base_tail": s_out[-500:], "head_tail": ""}
            h_rc, h_out = _run_cmd(setup_cmd, head_dir, timeout_s, cmd_wrapper=cmd_wrapper)
            if h_rc != 0:
                return {"ok": False, "reason": "head_setup_failed", "changed_tests": changed_tests, "base_rc": None, "head_rc": h_rc, "base_tail": "", "head_tail": h_out[-500:]}

        base_rc, base_out = _run_cmd(test_cmd, base_dir, timeout_s, cmd_wrapper=cmd_wrapper)
        head_rc, head_out = _run_cmd(test_cmd, head_dir, timeout_s, cmd_wrapper=cmd_wrapper)

    changed_failed = (base_rc != 0) and _changed_test_failed_on_base(base_out, changed_tests)
    ok = changed_failed and (head_rc == 0)
    reason = "ok"
    if base_rc == 0:
        reason = "tests_passed_on_base_not_red"
    elif not changed_failed:
        reason = "base_failure_unrelated_to_changed_tests"
    elif head_rc != 0:
        reason = "tests_failed_on_head_not_green"
    return {
        "ok": ok,
        "reason": reason,
        "changed_tests": changed_tests,
        "base_rc": base_rc,
        "head_rc": head_rc,
        "base_tail": base_out[-500:],
        "head_tail": head_out[-500:],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-qa-red-green")
    for flag, kw in (
        ("--repo", {"default": "."}), ("--base", {"required": True}), ("--head", {"default": "HEAD"}),
        ("--timeout-s", {"type": float, "default": 120.0}), ("--test-cmd", {"nargs": argparse.REMAINDER, "required": True}),
    ):
        parser.add_argument(flag, **kw)  # type: ignore[arg-type]
    args = parser.parse_args(argv)
    cmd = list(args.test_cmd[1:] if args.test_cmd and args.test_cmd[0] == "--" else args.test_cmd)
    if not cmd:
        print("empty --test-cmd", file=sys.stderr)
        return 2
    report = check_red_green(args.repo, args.base, cmd, head_ref=args.head, timeout_s=args.timeout_s)
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
