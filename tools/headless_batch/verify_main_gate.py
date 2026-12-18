"""Clean origin/main verification gate invoked by ship_pr smoke_cmd (zero prod deploy)."""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_TEST_CMD = ["python3", "-W", "error", "-m", "unittest", "discover", "-s", "tests", "-v"]


def ensure_sov_qa_importable(sov_qa_root: str = "") -> str | None:
    """Ensure ``sov_qa`` is importable even under stripped smoke_cmd environments."""
    try:
        __import__("sov_qa")
    except ModuleNotFoundError:
        candidates = [
            sov_qa_root,
            os.environ.get("SOV_QA_ROOT", ""),
            str(Path(__file__).resolve().parents[2]),
        ]
        for raw in candidates:
            if not raw:
                continue
            cand = str(Path(raw).resolve())
            if (Path(cand) / "sov_qa").is_dir() and cand not in sys.path:
                sys.path.insert(0, cand)
                return cand
        return None
    return ""


def _load_sov_qa() -> tuple[Any, Any, Any, Any]:
    from sov_qa.author import _run_local_tests
    from sov_qa.http_util import load_token_file
    from sov_qa.quality_gate import check_quality_gate, split_gate_violations

    return _run_local_tests, load_token_file, check_quality_gate, split_gate_violations


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--sha", required=True)
    ap.add_argument("--github-token-file", required=True)
    ap.add_argument("--base-branch", default="main")
    ap.add_argument("--python-bin", default="")
    ap.add_argument("--sov-qa-root", default="")
    args = ap.parse_args(argv)

    ensure_sov_qa_importable(args.sov_qa_root)
    _run_local_tests, load_token_file, check_quality_gate, split_gate_violations = _load_sov_qa()

    tok = load_token_file(args.github_token_file)
    auth = base64.b64encode(f"x-access-token:{tok}".encode()).decode("ascii")
    td = Path(tempfile.mkdtemp(prefix="sov-main-gate-"))
    try:
        repo_dir = td / "repo"
        path_env = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
        env = {"PATH": path_env, "LANG": "C.UTF-8", "GIT_TERMINAL_PROMPT": "0", "HOME": str(td)}
        clone_cmd = [
            "git",
            "-c",
            f"http.https://github.com/.extraHeader=Authorization: Basic {auth}",
            "clone",
            "--branch",
            args.base_branch,
            "--single-branch",
            f"https://github.com/{args.repo}.git",
            str(repo_dir),
        ]
        proc = subprocess.run(clone_cmd, env=env, text=True, capture_output=True, check=False, timeout=120)
        if proc.returncode != 0:
            print(f"clone_failed: {proc.stderr[-400:]}", file=sys.stderr)
            return 2
        anc = subprocess.run(["git", "-C", str(repo_dir), "merge-base", "--is-ancestor", args.sha, "HEAD"], check=False)
        if anc.returncode != 0:
            print(f"merge_sha_not_in_main: {args.sha}", file=sys.stderr)
            return 3
        test_cmd = [args.python_bin, *DEFAULT_TEST_CMD[1:]] if args.python_bin else list(DEFAULT_TEST_CMD)
        cfg = {"commands": {"test": test_cmd}, "testing": {"test_network": False}}
        rc, out = _run_local_tests(repo_dir, cfg, timeout_s=180.0, require_bwrap=True)
        qg = check_quality_gate(repo_dir)
        blocking, split_adv = split_gate_violations(
            list(qg.get("violations") or []),
            execution_mode="architect_direct",
        )
        advisory = [*list(qg.get("advisory_warnings") or []), *split_adv]
        print(json.dumps({
            "sha": args.sha,
            "test_rc": rc,
            "quality_violations": blocking,
            "advisory_warnings": advisory,
            "total_statements": qg.get("total_statements"),
        }))
        if rc != 0:
            print(out[-1200:], file=sys.stderr)
            return 4
        if blocking:
            print("quality_gate_violations: " + "; ".join(blocking[:15]), file=sys.stderr)
            return 5
        return 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
