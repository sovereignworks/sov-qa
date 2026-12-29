"""Live role-separated adapter invoking sov_qa modules under configured service users."""
from __future__ import annotations

import hashlib
import inspect
import json
import subprocess
import time
from pathlib import Path
from typing import Any

from sov_qa.http_util import AgileClient, http_json, load_token_file
from sov_qa.policy import load_enrolled_repos
from sov_qa.ship import ship_pr
from tools.headless_batch.agile_closure import (
    _reconcile_review_merge,
    close_story_in_agile,
)
from tools.headless_batch.receipt_reader import read_receipt_file
from tools.headless_batch.receipts import (
    AuthorCallbackAgent,
    atomic_write_json,
    build_author_callback_binding,
    classify_advisory_size_violations,
    run_with_preserved_snapshot,
)
from tools.headless_batch.resilience import format_progress_event_body
from tools.headless_batch.token_refresh import (
    RefreshingGitHubClient,
    reconcile_merge_on_401,
)

REVIEW_APP_ID = 6105695
REVIEW_CHECK_NAME = "sov-qa/review"
MIRROR_ROOT = Path("/var/lib/sovworks/mirrors")


class TopSeatFamilyForwardingAgentClient:
    """Forwarding AgentClient supplying select.family only on unspecified top readonly review seats."""

    def __init__(self, inner: Any, *, default_top_family: str = "google") -> None:
        self._inner = inner
        self.default_top_family = default_top_family

    def call_and_wait(self, payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        fwd = dict(payload)
        sel = fwd.get("select")
        if (
            fwd.get("writable_workspace") is False
            and isinstance(sel, dict)
            and sel.get("review_tier") == "top"
            and not sel.get("family")
        ):
            new_sel = dict(sel)
            new_sel["family"] = self.default_top_family
            fwd["select"] = new_sel
        return self._inner.call_and_wait(fwd, **kwargs)

    def get_attestation(self, call_id: str) -> dict[str, Any]:
        return self._inner.get_attestation(call_id)

    def get_call(self, call_id: str) -> dict[str, Any]:
        return self._inner.get_call(call_id)

    def is_family_healthy(self, family: str) -> bool:
        return self._inner.is_family_healthy(family)


def _build_agile_closure_script() -> str:
    helpers = inspect.getsource(_reconcile_review_merge) + "\n" + inspect.getsource(close_story_in_agile)
    return (
        "import json, sys\nfrom typing import Any\n"
        "sys.path.insert(0, '/opt/sovworks/sov-qa/current')\n"
        "from sov_qa.http_util import AgileClient, load_token_file\n"
        + helpers
        + "\nprint(json.dumps(close_story_in_agile(json.loads(sys.stdin.read()))))\n"
    )


class LiveFactoryOps:
    """Invokes canonical sov_qa modules under configured role-separated Linux identities."""

    def __init__(
        self,
        *,
        repo: str,
        review_ledger_path: str,
        provenance_dir: str,
        review_default_top_family: str = "",
        review_candidate_families: tuple[str, ...] = ("google", "xai", "meta"),
        runtime_path_env: str = "/usr/local/bin:/usr/bin:/bin",
        python_bin: str = "",
        sov_qa_root: str = "/opt/sovworks/sov-qa/current",
    ) -> None:
        self.owner, self.short = repo.split("/", 1)
        self.full_repo = f"{self.owner}/{self.short}"
        self.mirror_dir = str(MIRROR_ROOT / f"{self.short}.git")
        self.push_url = f"https://github.com/{self.full_repo}.git"
        self.review_ledger_path = review_ledger_path
        self.provenance_dir = provenance_dir
        self.review_default_top_family = review_default_top_family
        self.review_candidate_families = tuple(review_candidate_families)
        self.runtime_path_env = runtime_path_env
        self.python_bin = python_bin
        self.sov_qa_root = sov_qa_root
        self.gh_merge = RefreshingGitHubClient(
            "/etc/sovworks/github_token_merge",
            reconcile_fn=reconcile_merge_on_401,
        )
        self.agile_po = AgileClient(load_token_file("/etc/sovworks/agile_token_neon"))

    def _run_as_user(
        self,
        user: str,
        code: str,
        payload: dict[str, Any],
        *,
        timeout_s: float = 1200.0,
        path_env: str | None = None,
    ) -> dict[str, Any]:
        cmd = ["sudo", "-n", "-u", user]
        if path_env:
            cmd.extend(["env", f"PATH={path_env}"])
        cmd.extend(["/usr/bin/python3", "-c", code])
        proc = subprocess.run(cmd, input=json.dumps(payload), text=True, capture_output=True, check=False, timeout=timeout_s)
        if proc.returncode != 0:
            raise RuntimeError(f"role_exec_failed:{user}:rc={proc.returncode}:{(proc.stderr or proc.stdout)[-800:]}")
        lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
        if not lines:
            raise RuntimeError(f"role_exec_empty_output:{user}")
        return json.loads(lines[-1])

    def get_story(self, story_id: str) -> dict[str, Any]:
        hist = self.agile_po.rpc("story_history", story_id=story_id)
        story = hist.get("story") if isinstance(hist, dict) else None
        if story is None:
            raise LookupError(f"story_not_found:{story_id}")
        if not isinstance(story, dict):
            raise TypeError(f"invalid_story_payload:{story_id}")
        return story

    def transition_story(self, story_id: str, new_status: str, reason: str, *, role: str = "sovworks-author") -> dict[str, Any]:
        tok_map = {"sovworks-author": "/etc/sovworks/agile_token_author", "sovworks-ship": "/etc/sovworks/agile_token_ship"}
        code = (
            "import json, sys\n"
            "sys.path.insert(0, '/opt/sovworks/sov-qa/current')\n"
            "from sov_qa.http_util import AgileClient, load_token_file\n"
            "req = json.loads(sys.stdin.read())\n"
            "c = AgileClient(load_token_file(req['tok']))\n"
            "print(json.dumps(c.rpc('transition_story', story_id=req['story_id'], new_status=req['new_status'], reason=req['reason'])))"
        )
        return self._run_as_user(role, code, {"tok": tok_map[role], "story_id": story_id, "new_status": new_status, "reason": reason}, timeout_s=30.0)

    def get_main_sha(self, base_branch: str = "main") -> str:
        _, data, _ = http_json("GET", f"https://api.github.com/repos/{self.full_repo}/git/ref/heads/{base_branch}", token=self.gh_merge.token, timeout_s=20.0)
        assert isinstance(data, dict)
        return str(((data.get("object") or {}).get("sha")) or "").strip()

    def sync_mirror_for_sha(
        self,
        sha: str,
        *,
        timeout_s: float = 180.0,
        poll_interval_s: float = 5.0,
        run_fn: Any = subprocess.run,
        sleep_fn: Any = time.sleep,
        clock_fn: Any = time.monotonic,
    ) -> bool:
        """Check mirror first, run bounded sync only when missing, and recheck within total deadline."""
        deadline = clock_fn() + timeout_s
        while True:
            proc = run_fn(
                ["git", "-c", "safe.directory=*", "-C", self.mirror_dir, "cat-file", "-e", f"{sha}^{{commit}}"],
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0:
                return True
            remaining = deadline - clock_fn()
            if remaining <= 0:
                return False
            sync_timeout = min(90.0, remaining)
            try:
                run_fn(["sudo", "-n", "/usr/local/sbin/sov-mirror-sync"], capture_output=True, check=False, timeout=sync_timeout)
            except subprocess.TimeoutExpired:
                pass
            if clock_fn() >= deadline:
                recheck = run_fn(
                    ["git", "-c", "safe.directory=*", "-C", self.mirror_dir, "cat-file", "-e", f"{sha}^{{commit}}"],
                    capture_output=True,
                    check=False,
                )
                return recheck.returncode == 0
            sleep_fn(min(poll_interval_s, max(0.0, deadline - clock_fn())))

    def find_open_pr_for_branch(self, branch: str) -> dict[str, Any] | None:
        prs = self.gh_merge.list_prs_for_head(self.owner, self.short, f"{self.owner}:{branch}")
        for pr in prs:
            if str(pr.get("state") or "").lower() == "open":
                return pr
        return prs[0] if prs else None

    def _read_author_receipt(self, receipt_path: str) -> dict[str, Any]:
        reader_src = inspect.getsource(read_receipt_file)
        code = (
            "import json, sys\nfrom pathlib import Path\nfrom typing import Any\n"
            + reader_src
            + "\nprint(json.dumps(read_receipt_file(str(json.loads(sys.stdin.read())['receipt_path']))))\n"
        )
        return self._run_as_user("sovworks-author", code, {"receipt_path": receipt_path}, timeout_s=20.0)

    def _validate_done_receipt(self, receipt: Any, *, story_id: str) -> tuple[list[str], str] | str:
        if not isinstance(receipt, dict):
            return "malformed_receipt"
        binding = receipt.get("binding")
        if not isinstance(binding, dict) or str(binding.get("story_id") or "") != story_id:
            return "receipt_binding_story_mismatch"
        if receipt.get("status") != "returned" or receipt.get("state") != "done" or not receipt.get("call_id"):
            return "ambiguous_receipt_state"
        changed = receipt.get("changed_files")
        if not isinstance(changed, list):
            return "receipt_missing_changed_files"
        return [str(f) for f in changed], str(receipt["call_id"])

    def _extract_pr_identity(self, branch: str) -> tuple[int | None, str]:
        existing_pr = self.find_open_pr_for_branch(branch)
        if not isinstance(existing_pr, dict):
            return None, ""
        pr_num_raw = existing_pr.get("number")
        head = existing_pr.get("head")
        pr_head_raw = head.get("sha") if isinstance(head, dict) else None
        pr_head = pr_head_raw.strip() if isinstance(pr_head_raw, str) else ""
        return (int(pr_num_raw) if pr_num_raw else None), pr_head

    def reconcile_author_attempt(
        self,
        *,
        story_id: str,
        branch: str,
        receipt_path: str,
        previous_head_sha: str = "",
    ) -> dict[str, Any]:
        """Reconcile a timed-out author attempt from receipt + live PR without fabricating fields."""
        if not receipt_path:
            return {"status": "unknown", "reason": "missing_receipt_path"}
        try:
            doc = self._read_author_receipt(receipt_path)
        except (OSError, RuntimeError, ValueError) as exc:
            return {"status": "unknown", "reason": f"receipt_read_failed:{type(exc).__name__}"}
        pr_num, pr_head = self._extract_pr_identity(branch)
        if not doc.get("exists"):
            if pr_num and (not previous_head_sha or pr_head != previous_head_sha):
                return {"status": "unknown", "reason": f"pr_changed_without_receipt:{story_id}"}
            return {"status": "safe_to_retry", "reason": "no_receipt_dispatched"}
        parsed = self._validate_done_receipt(doc.get("receipt"), story_id=story_id)
        if isinstance(parsed, str):
            return {"status": "unknown", "reason": parsed}
        _, call_id = parsed
        if not pr_num or not pr_head:
            return {"status": "safe_to_retry", "reason": "done_receipt_without_pr_replay_safe"}
        if previous_head_sha and pr_head == previous_head_sha:
            return {"status": "unknown", "reason": "pr_head_unchanged_after_fix_attempt"}
        # A repair receipt describes only its own delta. Check attribution against
        # the immutable head and use the entire PR for the runner's file checks.
        try:
            commit = self.gh_merge.get_commit(self.owner, self.short, pr_head)
            lines = commit["commit"]["message"].splitlines()
            if f"Sov-Story-Id: {story_id}" not in lines or f"Sov-Author-Call-Id: {call_id}" not in lines:
                return {"status": "unknown", "reason": "receipt_head_mismatch"}
            changed_files = self.gh_merge.list_pr_files(self.owner, self.short, pr_num)
            if not changed_files or self.get_pr(pr_num)["head"]["sha"] != pr_head:
                return {"status": "unknown", "reason": "pr_files_or_head_uncertain"}
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
            return {"status": "unknown", "reason": f"pr_evidence_unavailable:{type(exc).__name__}"}
        return {
            "status": "completed",
            "result": {"ok": True, "pr_number": pr_num, "commit_sha": pr_head, "changed_files": changed_files, "call_id": call_id, "reconciled": True},
        }

    def get_pr(self, pr_number: int) -> dict[str, Any]:
        return self.gh_merge.get_pr(self.owner, self.short, pr_number)

    def list_check_runs(self, sha: str) -> list[dict[str, Any]]:
        return self.gh_merge.list_check_runs(self.owner, self.short, sha)

    def delete_remote_branch(self, branch: str) -> bool:
        try:
            http_json("DELETE", f"https://api.github.com/repos/{self.full_repo}/git/refs/heads/{branch}", token=self.gh_merge.token, timeout_s=20.0)
            return True
        except (OSError, RuntimeError, ValueError):
            return False

    def run_author(self, **kwargs: Any) -> dict[str, Any]:
        shared_src = "\n".join(
            inspect.getsource(obj)
            for obj in (atomic_write_json, build_author_callback_binding, run_with_preserved_snapshot, classify_advisory_size_violations, AuthorCallbackAgent)
        )
        code = (
            "import hashlib, json, os, sys\nfrom datetime import UTC, datetime\nfrom pathlib import Path\nfrom typing import Any\n"
            "def utc_now() -> str:\n    return datetime.now(UTC).isoformat()\n"
            + shared_src
            + "\nsys.path.insert(0, '/opt/sovworks/sov-qa/current')\n"
            + "import sov_qa.quality_gate as _qg\nimport sov_qa.author as _qa_auth\n"
            "_orig_cplx = _qg.run_complexipy_check\n"
            "_qg.run_complexipy_check = lambda repo_dir, *a, **kw: run_with_preserved_snapshot(Path(repo_dir), _orig_cplx, repo_dir, *a, **kw)\n"
            "_orig_split = _qg.split_gate_violations\n"
            "_qa_auth.split_gate_violations = lambda violations, **kw: classify_advisory_size_violations(violations, classifier=_orig_split)\n"
            "from sov_qa.author import author_story\n"
            "from sov_qa.http_util import AgentClient, AgileClient, GitHubClient, load_token_file\n"
            "from sov_qa.policy import load_enrolled_repos\n"
            "req = json.loads(sys.stdin.read())\n"
            "raw_agent = AgentClient(load_token_file('/etc/sovworks/agent_token_author'))\n"
            "agent = AuthorCallbackAgent(raw_agent, receipt_path=Path(req['callback_receipt_path']), story_id=req['story']['id'], base_sha=req['parent_commit_sha'], allowed_files=req.get('allowed_files') or [], context_digest=req.get('context_digest') or '', probe=req.get('memory_probe'), explicit_replay_call_id=req.get('replay_call_id') or '') if req.get('callback_receipt_path') else raw_agent\n"
            "extra = {'decision_brief': req['decision_brief']} if req.get('decision_brief') else {}\n"
            "res = author_story(req['story'], repo_slug=req['repo'], mirror_dir=req['mirror_dir'], push_url=req['push_url'], enrolled=load_enrolled_repos(), agent=agent, agile=AgileClient(load_token_file('/etc/sovworks/agile_token_author')), gh=GitHubClient(load_token_file('/etc/sovworks/github_token_author')), base_branch='main', max_rounds=req['max_rounds'], pr_number=req['pr_number'], select=req['select'], require_bwrap=True, initial_feedback=req['initial_feedback'], execution_mode='autonomous_sprint', parent_commit_sha=req['parent_commit_sha'], branch_name=req['branch'], require_red_green=True, **extra)\n"
            "if isinstance(agent, AuthorCallbackAgent): res['author_memory_deliveries'] = agent.receipts\n"
            "print(json.dumps(res))\n"
        )
        payload = {"repo": self.full_repo, "mirror_dir": self.mirror_dir, "push_url": self.push_url, **kwargs}
        return self._run_as_user("sovworks-author", code, payload, timeout_s=1500.0, path_env=self.runtime_path_env)

    def run_review(
        self,
        *,
        pr_number: int,
        review_id: str | None,
        story_id: str,
        expected_head_sha: str,
        candidate_families_override: tuple[str, ...] | None = None,
        default_top_family_override: str | None = None,
    ) -> dict[str, Any]:
        fwd_src = inspect.getsource(TopSeatFamilyForwardingAgentClient)
        code = (
            "import json, sys\nfrom typing import Any\n"
            + fwd_src
            + "\nsys.path.insert(0, '/opt/sovworks/sov-qa/current')\n"
            + "from sov_qa.review import review_pr\n"
            "from sov_qa.http_util import AgentClient, AgileClient, GitHubClient, load_token_file\n"
            "from sov_qa.policy import load_enrolled_repos\n"
            "req = json.loads(sys.stdin.read())\n"
            "raw_agent = AgentClient(load_token_file('/etc/sovworks/agent_token_review'))\n"
            "agent = TopSeatFamilyForwardingAgentClient(raw_agent, default_top_family=req['default_top_family']) if req.get('default_top_family') else raw_agent\n"
            "agile = AgileClient(load_token_file('/etc/sovworks/agile_token_review'))\n"
            "res = review_pr(repo_slug=req['repo'], pr_number=req['pr_number'], enrolled=load_enrolled_repos(), gh=GitHubClient(load_token_file('/etc/sovworks/github_token_review')), agent=agent, agile=agile, review_id=req['review_id'], reviewer_id='sovworks-review', ledger_path=req['ledger_path'], candidate_families=tuple(req['candidate_families']), task_key=req['task_key'], review_profile='standard', expected_head_sha=req['expected_head_sha'])\n"
            "if res.get('ok'):\n"
            "    seats_meta = [{'call_id': s.get('call_id'), 'family': s.get('family'), 'lane_key': s.get('lane_key'), 'verdict': s.get('verdict')} for s in (res.get('seats') or [])]\n"
            "    try:\n"
            "        agile.rpc('record_evidence', story_id=req['story_id'], kind='review_attribution', passed=bool(res.get('approved')), summary=f\"PR #{req['pr_number']} head={req['expected_head_sha'][:12]} review_id={req.get('review_id')} seats={json.dumps(seats_meta)}\")\n"
            "    except Exception:\n"
            "        pass\n"
            "print(json.dumps(res))\n"
        )
        return self._run_as_user(
            "sovworks-review",
            code,
            {
                "repo": self.full_repo, "pr_number": pr_number, "review_id": review_id, "story_id": story_id,
                "ledger_path": self.review_ledger_path, "task_key": f"story:{story_id}", "expected_head_sha": expected_head_sha,
                "default_top_family": default_top_family_override if default_top_family_override is not None else self.review_default_top_family,
                "candidate_families": list(candidate_families_override if candidate_families_override is not None else self.review_candidate_families),
            },
            timeout_s=900.0,
            path_env=self.runtime_path_env,
        )

    def run_ship_and_verify_main(self, *, pr_number: int, story_id: str, review_id: str | None, head_sha: str = "") -> dict[str, Any]:
        self.gh_merge.ensure_fresh()
        verify_script = str(Path(__file__).resolve().parent / "verify_main_gate.py")
        smoke_cmd = [
            "/usr/bin/python3", verify_script,
            "--repo", self.full_repo, "--sha", "{sha}",
            "--github-token-file", "/etc/sovworks/github_token_merge",
            "--sov-qa-root", self.sov_qa_root,
        ]
        if self.python_bin:
            smoke_cmd.extend(["--python-bin", self.python_bin])
        res = ship_pr(
            repo_slug=self.full_repo, pr_number=pr_number, enrolled=load_enrolled_repos(),
            gh=self.gh_merge, mirror_dir=self.mirror_dir, required_checks={REVIEW_CHECK_NAME: {REVIEW_APP_ID}},
            agile=None, story_id=story_id, review_id=review_id,
            deploy_config_override={"environment": "local", "deploy_cmd": ["/bin/true"], "smoke_cmd": smoke_cmd, "deploy_timeout_s": 30.0, "smoke_timeout_s": 240.0},
            provenance_dir=self.provenance_dir, use_merge_queue=False,
        )
        if res.get("ok") and res.get("merge_sha"):
            merge_sha = str(res["merge_sha"])
            smoke_hash = str(res.get("smoke_sha256") or hashlib.sha256(merge_sha.encode()).hexdigest())
            res["agile_closure"] = self._run_as_user(
                "sovworks-ship",
                _build_agile_closure_script(),
                {"story_id": story_id, "repo": self.full_repo, "merge_sha": merge_sha, "head_sha": str(res.get("head_sha") or head_sha), "smoke_hash": smoke_hash, "review_id": review_id},
                timeout_s=60.0,
            )
        return res

    def emit_progress_event(self, snapshot: dict[str, Any], *, ref_id: str) -> dict[str, Any]:
        return self.post_architect_handoff(
            topic=f"Progress {snapshot['job_id']} [{snapshot['stage']}:{snapshot['status']}]",
            body=format_progress_event_body(snapshot),
            ref_id=ref_id,
        )

    def post_architect_handoff(self, *, topic: str, body: str, ref_id: str) -> dict[str, Any]:
        return self.agile_po.rpc("post_handoff", recipient="sovworks_architect", topic=topic, body=body, ref_id=ref_id)
