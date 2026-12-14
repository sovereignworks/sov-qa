"""Offline tests proving isolated base_branch enforcement, trusted deploy override, and real-Git conflict reparenting."""
from __future__ import annotations

import http.server
import subprocess
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from sov_qa.author import author_story
from sov_qa.loop import recover_story_pr
from sov_qa.oracle import run_oracle
from sov_qa.policy import load_deploy_config_file
from sov_qa.ship import GITHUB_ACTIONS_APP_ID, ship_pr, try_clean_rebase


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), check=True, capture_output=True, text=True)
    return proc.stdout.strip()


class _FakeGH:
    def __init__(self, pr: dict, *, prs: list[dict] | None = None) -> None:
        self.token = None
        self.pr = pr
        self.prs = prs or [pr]
        self.merge_calls = 0

    def list_open_prs(self, owner: str, short: str, use_etag: bool = False) -> list[dict]:
        return list(self.prs)

    def list_prs_for_head(self, owner: str, short: str, head: str, state: str = "closed") -> list[dict]:
        return list(self.prs) if state == "open" else []

    def get_pr(self, owner: str, short: str, pr_number: int) -> dict:
        return dict(self.pr)

    def list_pr_files(self, owner: str, short: str, pr_number: int) -> list[str]:
        return ["app.py"]

    def list_check_runs(self, owner: str, short: str, sha: str) -> list[dict]:
        return [
            {"id": 1, "name": "test", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "success"},
            {"id": 2, "name": "sov-qa/review", "app_id": 6105695, "status": "completed", "conclusion": "success"},
        ]

    def merge_pr(self, owner: str, short: str, pr_number: int, sha: str) -> dict:
        self.merge_calls += 1
        return {"merged": True, "sha": sha}

    def add_labels(self, owner: str, short: str, pr_number: int, labels: list[str]) -> None:
        return None


class _FakeAgile:
    def rpc(self, method: str, **kwargs):
        if method == "story_history":
            return {"reviews": [{"id": "rev-1", "target_sha": kwargs.get("sha") or "a" * 40, "status": "open"}], "deliveries": []}
        return {"id": "rec-1", "ok": True}


class IsolatedTargetAndConflictReparentTests(unittest.TestCase):
    def test_recover_story_pr_rejects_mismatched_base_branch(self) -> None:
        sha_main, sha_trial = "a" * 40, "b" * 40
        prs = [
            {"number": 10, "state": "open", "head": {"ref": "story/st-1", "sha": sha_main, "repo": {"full_name": "sovereignworks/sov-canary"}}, "base": {"ref": "main"}},
            {"number": 11, "state": "open", "head": {"ref": "story/st-1", "sha": sha_trial, "repo": {"full_name": "sovereignworks/sov-canary"}}, "base": {"ref": "trial/recovery-20261214"}},
        ]
        gh = _FakeGH(prs[0], prs=prs)
        agile = _FakeAgile()
        hit = recover_story_pr(gh, agile, "sovereignworks", "sov-canary", "st-1", base_branch="trial/recovery-20261214")  # type: ignore[arg-type]
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit["pr_number"], 11)
        self.assertEqual(hit["base_branch"], "trial/recovery-20261214")
        miss = recover_story_pr(gh, agile, "sovereignworks", "sov-canary", "st-1", base_branch="trial/other")  # type: ignore[arg-type]
        self.assertIsNone(miss)

    def test_ship_pr_fails_closed_on_mismatched_base_missing_override_and_live_override(self) -> None:
        enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"]}
        req = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {6105695}}
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            pr_main = {"number": 5, "head": {"sha": "c" * 40}, "base": {"ref": "main"}, "body": "Sov-Story-Id: st-1"}
            gh1 = _FakeGH(pr_main)
            r_mis = ship_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=5, enrolled=enrolled, gh=gh1, mirror_dir=td,  # type: ignore[arg-type]
                required_checks=req, expected_base_branch="trial/recovery-20261214",
                deploy_config_override={"environment": "disp", "deploy_cmd": ["/bin/true"], "smoke_cmd": ["/bin/true"], "deploy_timeout_s": 5.0, "smoke_timeout_s": 5.0},
            )
            self.assertEqual(r_mis["reason"], "pr_base_branch_mismatch")
            self.assertEqual(gh1.merge_calls, 0)

            pr_trial = {"number": 6, "head": {"sha": "d" * 40}, "base": {"ref": "trial/recovery-20261214"}, "body": "Sov-Story-Id: st-1"}
            gh2 = _FakeGH(pr_trial)
            r_no_ov = ship_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=enrolled, gh=gh2, mirror_dir=td,  # type: ignore[arg-type]
                required_checks=req, expected_base_branch="trial/recovery-20261214",
            )
            self.assertEqual(r_no_ov["reason"], "isolated_mode_requires_trusted_deploy_override")
            self.assertEqual(gh2.merge_calls, 0)

            live_toml = td / "live.toml"
            live_toml.write_text('environment = "uat"\ndeploy_cmd = ["/usr/local/sbin/sov-deploy-app", "sov-canary", "{sha}"]\nsmoke_cmd = ["/bin/true"]\n', encoding="utf-8")
            with self.assertRaises(PermissionError):
                load_deploy_config_file(live_toml, disallow_live_deploy=True)
            gh3 = _FakeGH(pr_trial)
            r_live = ship_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=enrolled, gh=gh3, mirror_dir=td,  # type: ignore[arg-type]
                required_checks=req, expected_base_branch="trial/recovery-20261214",
                deploy_config_override={"environment": "uat", "deploy_cmd": ["/usr/local/sbin/sov-deploy-app", "sov-canary", "{sha}"], "smoke_cmd": ["/bin/true"], "deploy_timeout_s": 5.0, "smoke_timeout_s": 5.0},
            )
            self.assertIn("live_deploy_forbidden_in_isolated_mode", r_live["reason"])
            self.assertEqual(gh3.merge_calls, 0)

            # Empty isolated deploy override MUST fail closed BEFORE merge_pr is ever called
            r_empty = ship_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=enrolled, gh=gh3, mirror_dir=td,  # type: ignore[arg-type]
                required_checks=req, expected_base_branch="trial/recovery-20261214", deploy_config_override={},
            )
            self.assertFalse(r_empty["delivered"])
            self.assertIn("invalid_deploy_environment", r_empty["reason"])
            self.assertEqual(gh3.merge_calls, 0)

            # Missing PR base metadata MUST fail closed across recover_story_pr, author_story, and ship_pr even for main
            gh_nb = _FakeGH({"number": 6, "state": "open", "head": {"ref": "story/st-nobase", "sha": "a" * 40, "repo": {"full_name": "sovereignworks/sov-canary"}}, "body": ""})
            self.assertIsNone(recover_story_pr(gh_nb, _FakeAgile(), "sovereignworks", "sov-canary", "st-nobase", branch_name="story/st-nobase", base_branch="main"))  # type: ignore[arg-type]
            r_nb = ship_pr(repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=enrolled, gh=gh_nb, mirror_dir=td, required_checks=req, expected_base_branch="main")  # type: ignore[arg-type]
            self.assertEqual(r_nb["reason"], "pr_base_branch_mismatch")
            self.assertEqual(gh_nb.merge_calls, 0)
            # Merge-queue polling MUST reject a PR whose base is retargeted to main during enqueue/poll!
            dep_marker = td / "mq_deployed.txt"
            gh_mq = _FakeGH({"number": 6, "node_id": "PR_MQ_1", "state": "open", "head": {"sha": "a" * 40}, "base": {"ref": "trial/recovery-20261214"}, "body": ""})
            gh_mq.enqueue_pr = lambda _nid, expected_head_oid="": gh_mq.pr.update({"base": {"ref": "main"}, "merged": True, "merge_commit_sha": "b" * 40})  # type: ignore[attr-defined]
            gh_mq.dequeue_pr = lambda _nid: None  # type: ignore[attr-defined]
            r_mq = ship_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=enrolled, gh=gh_mq, mirror_dir=td,  # type: ignore[arg-type]
                required_checks=req, expected_base_branch="trial/recovery-20261214", use_merge_queue=True,
                merge_queue_poll_s=0.01, deploy_config_override={"environment": "disp", "deploy_cmd": ["python3", "-c", f"open({str(dep_marker)!r},'w').write('x')"], "smoke_cmd": ["/bin/true"], "deploy_timeout_s": 5.0, "smoke_timeout_s": 5.0},
            )
            self.assertFalse(r_mq["ok"])
            self.assertEqual(r_mq["reason"], "merge_queue_failed")
            self.assertFalse(dep_marker.exists())
            # Direct AND merge-queue shipping MUST reject a PR retargeted from isolated branch to main during check collection BEFORE enqueueing!
            for use_mq in (False, True):
                enq = {"n": 0}
                gh_dir = _FakeGH({"number": 6, "node_id": "PR_MQ_2", "state": "open", "head": {"sha": "a" * 40}, "base": {"ref": "trial/recovery-20261214"}, "body": ""})
                gh_dir.enqueue_pr = lambda _nid, expected_head_oid="", _e=enq: _e.__setitem__("n", _e["n"] + 1)  # type: ignore[attr-defined]
                orig_checks = gh_dir.list_check_runs
                gh_dir.list_check_runs = lambda o, s, sh, _g=gh_dir, _oc=orig_checks: (_g.pr.update({"base": {"ref": "main"}}), _oc(o, s, sh))[1]  # type: ignore[method-assign]
                r_dir = ship_pr(
                    repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=enrolled, gh=gh_dir, mirror_dir=td,  # type: ignore[arg-type]
                    required_checks=req, expected_base_branch="trial/recovery-20261214", use_merge_queue=use_mq,
                    deploy_config_override={"environment": "disp", "deploy_cmd": ["/bin/true"], "smoke_cmd": ["/bin/true"], "deploy_timeout_s": 5.0, "smoke_timeout_s": 5.0},
                )
                self.assertFalse(r_dir["delivered"])
                self.assertEqual(r_dir["reason"], "pr_base_branch_mismatch")
                self.assertEqual((gh_dir.merge_calls, enq["n"]), (0, 0))
            # merge_cmd MUST retain precedence over use_merge_queue when both are supplied
            enq_prec = {"n": 0}
            gh_prec = _FakeGH({"number": 6, "node_id": "PR_MQ_3", "state": "open", "head": {"sha": "a" * 40}, "base": {"ref": "trial/recovery-20261214"}, "body": ""})
            gh_prec.enqueue_pr = lambda _nid, expected_head_oid="": enq_prec.__setitem__("n", enq_prec["n"] + 1)  # type: ignore[attr-defined]
            r_prec = ship_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=enrolled, gh=gh_prec, mirror_dir=td,  # type: ignore[arg-type]
                required_checks=req, expected_base_branch="trial/recovery-20261214", merge_cmd=["python3", "-c", "import sys; sys.exit(5)"],
                use_merge_queue=True, deploy_config_override={"environment": "disp", "deploy_cmd": ["/bin/true"], "smoke_cmd": ["/bin/true"], "deploy_timeout_s": 5.0, "smoke_timeout_s": 5.0},
            )
            self.assertEqual((r_prec["reason"], enq_prec["n"]), ("merge_revoked", 0))
            # Fresh authoring (pr_number=None) MUST fail closed if an open same-repo PR on the branch targets a different base!
            gh_open_mis = _FakeGH(
                {"number": 6, "base": {"ref": "main"}, "head": {"sha": "a" * 40}},
                prs=[{"number": 99, "state": "open", "base": {"ref": "main"}, "head": {"ref": "story/st-conflict", "sha": "a" * 40, "repo": {"full_name": "sovereignworks/sov-canary"}}}],
            )
            with self.assertRaisesRegex(PermissionError, "existing_open_pr_base_mismatch"):
                author_story(
                    {"id": "st-conflict", "title": "t", "body": "b"}, repo_slug="sovereignworks/sov-canary",
                    mirror_dir=td, push_url="https://github.com/sovereignworks/sov-canary.git",
                    enrolled=enrolled, agent=object(), gh=gh_open_mis, pr_number=None, base_branch="trial/recovery-20261214", branch_name="story/st-conflict",  # type: ignore[arg-type]
                )
            with self.assertRaises(PermissionError):
                author_story(
                    {"id": "st-nobase", "title": "t", "body": "b"}, repo_slug="sovereignworks/sov-canary",
                    mirror_dir=td, push_url="https://github.com/sovereignworks/sov-canary.git",
                    enrolled=enrolled, agent=object(), gh=gh_nb, pr_number=6, base_branch="main",  # type: ignore[arg-type]
                )

    def test_ship_pr_uses_trusted_override_ignoring_author_editable_deploy_toml(self) -> None:
        enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"]}
        req = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {6105695}}
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            repo = td / "repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.email", "t@example.com")
            _git(repo, "config", "user.name", "T")
            (repo / ".sovworks").mkdir()
            (repo / ".sovworks" / "deploy.toml").write_text(
                'environment = "uat"\ndeploy_cmd = ["/bin/false"]\nsmoke_cmd = ["/bin/false"]\n', encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            sha = _git(repo, "rev-parse", "HEAD")
            pr = {"number": 7, "head": {"sha": sha}, "base": {"ref": "trial/recovery-20261214"}, "body": "Sov-Story-Id: st-1"}
            gh = _FakeGH(pr)
            marker = td / "deployed.txt"
            trusted = {
                "environment": "disposable-uat",
                "deploy_cmd": ["python3", "-c", f"open({str(marker)!r}, 'w').write('ok')"],
                "smoke_cmd": ["python3", "-c", "import sys; print('live_sha=' + sys.argv[1])", "{sha}"],
                "deploy_timeout_s": 10.0, "smoke_timeout_s": 10.0,
            }
            res = ship_pr(
                repo_slug="sovereignworks/sov-canary", pr_number=7, enrolled=enrolled, gh=gh, mirror_dir=repo,  # type: ignore[arg-type]
                required_checks=req, expected_base_branch="trial/recovery-20261214", deploy_config_override=trusted,
            )
            self.assertTrue(res["delivered"])
            self.assertEqual(marker.read_text(encoding="utf-8"), "ok")

    def test_real_git_conflict_reparenting_on_disposable_branch_keeps_main_untouched(self) -> None:
        enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"]}
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            remote, work = td / "remote.git", td / "work"
            _git(td, "init", "--bare", str(remote))
            _git(td, "clone", str(remote), str(work))
            _git(work, "config", "user.email", "t@example.com")
            _git(work, "config", "user.name", "T")
            (work / "sov-program.toml").write_text(
                'schema_version = 1\n[program]\nname = "sov-canary"\n[commands]\ntest = ["python3", "-m", "unittest", "discover", "-s", "tests"]\n',
                encoding="utf-8",
            )
            (work / "app.py").write_text("def greet():\n    return 'base'\n", encoding="utf-8")
            (work / "tests").mkdir()
            (work / "tests" / "test_app.py").write_text(
                "import unittest\nfrom app import greet\nclass T(unittest.TestCase):\n    def test_g(self):\n        self.assertTrue(greet())\n",
                encoding="utf-8",
            )
            _git(work, "add", ".")
            _git(work, "commit", "-m", "init main")
            _git(work, "branch", "-M", "main")
            main_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "main")

            # Disposable trial branch with a conflicting commit T1, and story branch S1 from main_sha
            _git(work, "checkout", "-b", "trial/recovery-20261214")
            (work / "app.py").write_text("def greet():\n    return 'trial-base'\n", encoding="utf-8")
            _git(work, "commit", "-am", "trial base edit")
            t1_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "trial/recovery-20261214")

            _git(work, "checkout", "-b", "story/st-conflict", main_sha)
            (work / "app.py").write_text("def greet():\n    return 'story-feature'\n", encoding="utf-8")
            _git(work, "commit", "-am", "conflicting story edit")
            s1_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "story/st-conflict")

            # 1. Clean rebase against trial branch MUST fail with real text_conflict on app.py
            reb = try_clean_rebase(remote, push_url=str(remote), branch="story/st-conflict", base_branch="trial/recovery-20261214")
            self.assertFalse(reb["ok"])
            self.assertEqual(reb["reason"], "text_conflict")
            self.assertEqual(reb["conflict_files"], ["app.py"])
            self.assertEqual(reb["base_sha"], t1_sha)

            # 1b. Demonstrate failure BEFORE fix (reparent_onto_base=False):
            # Updating the conflicting branch without reparenting succeeds in pushing a commit on top of s1_sha,
            # yet t1_sha is STILL NOT an ancestor and try_clean_rebase STILL fails with text_conflict!
            _git(work, "checkout", "-B", "tmp-old", s1_sha)
            (work / "app.py").write_text("def greet():\n    return 'story-feature-v2'\n", encoding="utf-8")
            (work / "tests" / "test_app.py").write_text(
                'import unittest\nfrom app import greet\n\n\nclass T(unittest.TestCase):\n'
                '    def test_g(self):\n        self.assertIn("story-feature-v2", greet())\n',
                encoding="utf-8",
            )
            non_reparent_patch = _git(work, "diff") + "\n"
            _git(work, "checkout", "--", ".")

            class _PreFixAgent:
                def call_and_wait(self, payload: dict) -> dict:
                    return {"id": "call-old-1", "state": "done", "workspace_base_sha": s1_sha, "workspace_patch": non_reparent_patch, "changed_files": ["app.py", "tests/test_app.py"]}

            gh_old = _FakeGH({"number": 42, "head": {"sha": s1_sha}, "base": {"ref": "trial/recovery-20261214"}})
            # Existing-PR authoring without gh client OR reparent_onto_base without parent_commit_sha MUST fail closed before authoring!
            with self.assertRaises(PermissionError):
                author_story(
                    {"id": "st-conflict", "title": "t", "body": "b"}, repo_slug="sovereignworks/sov-canary",
                    mirror_dir=remote, push_url=str(remote), enrolled=enrolled, agent=_PreFixAgent(),  # type: ignore[arg-type]
                    base_branch="trial/recovery-20261214", pr_number=42, branch_name="story/st-conflict", require_bwrap=False,
                )
            with self.assertRaises(ValueError):
                author_story(
                    {"id": "st-conflict", "title": "t", "body": "b"}, repo_slug="sovereignworks/sov-canary",
                    mirror_dir=remote, push_url=str(remote), enrolled=enrolled, agent=_PreFixAgent(), gh=gh_old,  # type: ignore[arg-type]
                    base_branch="trial/recovery-20261214", pr_number=42, branch_name="story/st-conflict",
                    require_bwrap=False, reparent_onto_base=True,
                )

            old_res = author_story(
                {"id": "st-conflict", "title": "TRIAL-A Resolve conflict", "body": "Combine both changes"},
                repo_slug="sovereignworks/sov-canary", mirror_dir=remote, push_url=str(remote),
                enrolled=enrolled, agent=_PreFixAgent(), gh=gh_old,  # type: ignore[arg-type]
                base_branch="trial/recovery-20261214", pr_number=42, branch_name="story/st-conflict",
                max_rounds=1, require_bwrap=False, reparent_onto_base=False,
            )
            self.assertTrue(old_res["ok"], old_res)
            # Pre-fix failure proven: t1_sha is NOT an ancestor of pushed commit and conflict persists!
            anc = subprocess.run(["git", "merge-base", "--is-ancestor", t1_sha, old_res["commit_sha"]], cwd=str(remote), check=False)
            self.assertNotEqual(anc.returncode, 0)
            still_conf = try_clean_rebase(remote, push_url=str(remote), branch="story/st-conflict", base_branch="trial/recovery-20261214")
            self.assertFalse(still_conf["ok"])
            self.assertEqual(still_conf["reason"], "text_conflict")

            # 2. Conflict repair author_story with parent_commit_sha=t1_sha & reparent_onto_base=True re-parents onto t1_sha retaining BOTH changes!
            _git(work, "checkout", "-B", "tmp-diff", t1_sha)
            (work / "app.py").write_text("def greet():\n    return 'trial-base+story-feature'\n", encoding="utf-8")
            (work / "tests" / "test_app.py").write_text(
                "import unittest\nfrom app import greet\nclass T(unittest.TestCase):\n    def test_g(self):\n"
                "        self.assertIn('trial-base', greet())\n        self.assertIn('story-feature', greet())\n",
                encoding="utf-8",
            )
            resolved_patch = _git(work, "diff") + "\n"
            _git(work, "checkout", "--", ".")
            seen_payload: dict = {}

            class _FakeAgent:
                def call_and_wait(self, payload: dict) -> dict:
                    seen_payload.update(payload)
                    return {"id": "call-conf-1", "state": "done", "workspace_base_sha": t1_sha, "workspace_patch": resolved_patch, "changed_files": ["app.py", "tests/test_app.py"]}

            # Stale PR head lease (s1_sha behind old_res['commit_sha']) MUST be rejected so concurrent commits are never overwritten!
            gh_stale = _FakeGH({"number": 42, "head": {"sha": s1_sha}, "base": {"ref": "trial/recovery-20261214"}})
            with self.assertRaises(RuntimeError) as ctx_lease:
                author_story(
                    {"id": "st-conflict", "title": "TRIAL-A Resolve conflict", "body": "Combine both changes"},
                    repo_slug="sovereignworks/sov-canary", mirror_dir=remote, push_url=str(remote),
                    enrolled=enrolled, agent=_FakeAgent(), gh=gh_stale,  # type: ignore[arg-type]
                    base_branch="trial/recovery-20261214", parent_commit_sha=t1_sha,
                    pr_number=42, branch_name="story/st-conflict", max_rounds=1, require_bwrap=False, reparent_onto_base=True,
                )
            self.assertIn("stale info", str(ctx_lease.exception))
            self.assertEqual(_git(remote, "rev-parse", "refs/heads/story/st-conflict"), old_res["commit_sha"])

            # Retargeting PR base to main DURING authoring MUST fail closed BEFORE git push!
            gh_ret = _FakeGH({"number": 42, "head": {"sha": old_res["commit_sha"]}, "base": {"ref": "trial/recovery-20261214"}})

            class _RetargetAgent:
                def call_and_wait(self, payload: dict) -> dict:
                    gh_ret.pr["base"] = {"ref": "main"}
                    return {"id": "call-ret-1", "state": "done", "workspace_base_sha": t1_sha, "workspace_patch": resolved_patch, "changed_files": ["app.py", "tests/test_app.py"]}

            with self.assertRaises(PermissionError):
                author_story(
                    {"id": "st-conflict", "title": "TRIAL-A Retargeted", "body": "Combine both changes"},
                    repo_slug="sovereignworks/sov-canary", mirror_dir=remote, push_url=str(remote),
                    enrolled=enrolled, agent=_RetargetAgent(), gh=gh_ret,  # type: ignore[arg-type]
                    base_branch="trial/recovery-20261214", parent_commit_sha=t1_sha,
                    pr_number=42, branch_name="story/st-conflict", max_rounds=1, require_bwrap=False, reparent_onto_base=True,
                )
            self.assertEqual(_git(remote, "rev-parse", "refs/heads/story/st-conflict"), old_res["commit_sha"])

            # Valid current PR head lease succeeds and re-parents cleanly onto t1_sha
            gh = _FakeGH({"number": 42, "head": {"sha": old_res["commit_sha"]}, "base": {"ref": "trial/recovery-20261214"}})
            res = author_story(
                {"id": "st-conflict", "title": "TRIAL-A Resolve conflict", "body": "Combine both changes"},
                repo_slug="sovereignworks/sov-canary", mirror_dir=remote, push_url=str(remote),
                enrolled=enrolled, agent=_FakeAgent(), gh=gh,  # type: ignore[arg-type]
                base_branch="trial/recovery-20261214", parent_commit_sha=t1_sha,
                pr_number=42, branch_name="story/st-conflict", max_rounds=1, require_bwrap=False, reparent_onto_base=True,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(seen_payload["workspace_ref"], t1_sha)
            new_sha = res["commit_sha"]
            # Verify parent IS t1_sha (clean fast-forward mergeable onto trial/recovery-20261214!), BOTH edits retained, and main untouched!
            self.assertEqual(_git(remote, "rev-parse", f"{new_sha}^"), t1_sha)
            merged_app = _git(remote, "show", f"{new_sha}:app.py")
            self.assertIn("trial-base", merged_app)
            self.assertIn("story-feature", merged_app)
            self.assertEqual(_git(remote, "rev-parse", "refs/heads/main"), main_sha)
            self.assertEqual(_git(remote, "rev-parse", "refs/heads/story/st-conflict"), new_sha)

            # 3. If origin/trial advances past pinned parent_commit_sha before push, conflict repair MUST fail closed!
            _git(work, "checkout", "-B", "trial-adv", t1_sha)
            (work / "app.py").write_text("def greet():\n    return 'trial-base-v2'\n", encoding="utf-8")
            _git(work, "commit", "-am", "trial advances again")
            _git(work, "push", "origin", "HEAD:refs/heads/trial/recovery-20261214")
            gh_adv = _FakeGH({"number": 42, "head": {"sha": new_sha}, "base": {"ref": "trial/recovery-20261214"}})
            with self.assertRaises(RuntimeError) as ctx_adv:
                author_story(
                    {"id": "st-conflict", "title": "TRIAL-A Stale parent", "body": "Combine both changes"},
                    repo_slug="sovereignworks/sov-canary", mirror_dir=remote, push_url=str(remote),
                    enrolled=enrolled, agent=_FakeAgent(), gh=gh_adv,  # type: ignore[arg-type]
                    base_branch="trial/recovery-20261214", parent_commit_sha=t1_sha,
                    pr_number=42, branch_name="story/st-conflict", max_rounds=1, require_bwrap=False, reparent_onto_base=True,
                )
            self.assertIn("base_branch_advanced_during_conflict_repair", str(ctx_adv.exception))
            self.assertEqual(_git(remote, "rev-parse", "refs/heads/story/st-conflict"), new_sha)

            # 4. Advancing origin/trial during final pre-push check (after local tests) MUST ALSO fail closed!
            t2_sha = _git(remote, "rev-parse", "refs/heads/trial/recovery-20261214")
            gh_late = _FakeGH({"number": 42, "head": {"sha": new_sha}, "base": {"ref": "trial/recovery-20261214"}})
            get_n = {"n": 0}
            orig_get = gh_late.get_pr

            def _advance_on_second_get(o: str, s: str, prn: int) -> dict:
                get_n["n"] += 1
                if get_n["n"] == 2:
                    _git(work, "checkout", "-B", "trial-adv2", t2_sha)
                    (work / "app.py").write_text("def greet():\n    return 'trial-base-v3'\n", encoding="utf-8")
                    _git(work, "commit", "-am", "late advance")
                    _git(work, "push", "origin", "HEAD:refs/heads/trial/recovery-20261214")
                return orig_get(o, s, prn)

            gh_late.get_pr = _advance_on_second_get  # type: ignore[method-assign]
            _git(work, "checkout", "-B", "tmp-diff2", t2_sha)
            (work / "app.py").write_text("def greet():\n    return 'trial-base-v2+story-feature'\n", encoding="utf-8")
            (work / "tests" / "test_app.py").write_text("import unittest\nfrom app import greet\nclass T(unittest.TestCase):\n    def test_g(self):\n        self.assertIn('story-feature', greet())\n", encoding="utf-8")
            patch_t2 = _git(work, "diff") + "\n"
            _git(work, "checkout", "--", ".")
            late_agent = type("_LA", (), {"call_and_wait": lambda _s, _p: {"id": "call-late-1", "state": "done", "workspace_base_sha": t2_sha, "workspace_patch": patch_t2, "changed_files": ["app.py", "tests/test_app.py"]}})()
            with self.assertRaises(RuntimeError) as ctx_late:
                author_story(
                    {"id": "st-conflict", "title": "TRIAL-A Late Advance", "body": "Combine"},
                    repo_slug="sovereignworks/sov-canary", mirror_dir=remote, push_url=str(remote),
                    enrolled=enrolled, agent=late_agent, gh=gh_late,  # type: ignore[arg-type]
                    base_branch="trial/recovery-20261214", parent_commit_sha=t2_sha,
                    pr_number=42, branch_name="story/st-conflict", max_rounds=1, require_bwrap=False, reparent_onto_base=True,
                )
            self.assertIn("base_branch_advanced_during_conflict_repair", str(ctx_late.exception))
            self.assertEqual(_git(remote, "rev-parse", "refs/heads/story/st-conflict"), new_sha)

    def test_failed_disposable_deployment_rolls_back_and_blocks_verified_delivery(self) -> None:
        enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"]}
        req = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {6105695}}
        prev_sha, bad_sha = "1" * 40, "2" * 40
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            live_file = td / "live_sha.txt"
            live_file.write_text(prev_sha, encoding="utf-8")

            class _Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    cur = live_file.read_text(encoding="utf-8").strip()
                    code = 500 if cur == bad_sha else 200
                    self.send_response(code)
                    self.end_headers()
                    self.wfile.write(f"live_sha={cur}\n".encode())

                def log_message(self, *_args: object) -> None:
                    return None

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                deploy_script = td / "deploy_with_rollback.py"
                deploy_script.write_text(
                    "import pathlib, sys, urllib.request\n"
                    "lf, sha, url = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]\n"
                    "prev = lf.read_text().strip()\n"
                    "lf.write_text(sha)\n"
                    "try:\n"
                    "    urllib.request.urlopen(url, timeout=3).read()\n"
                    "except Exception:\n"
                    "    lf.write_text(prev)\n"
                    "    print(f'rolled_back_to={prev}')\n"
                    "    sys.exit(1)\n",
                    encoding="utf-8",
                )
                calls: list[tuple[str, dict]] = []

                class _RecAgile:
                    def rpc(self, method: str, **kw: object) -> dict:
                        calls.append((method, dict(kw)))
                        return {"id": f"{method}-1", "ok": True}

                gh = _FakeGH({"number": 8, "head": {"sha": bad_sha}, "base": {"ref": "trial/recovery-20261214"}, "body": "Sov-Story-Id: st-rb"})
                trusted = {
                    "environment": "disposable-uat",
                    "deploy_cmd": ["python3", str(deploy_script), str(live_file), "{sha}", f"http://127.0.0.1:{port}/version"],
                    "smoke_cmd": ["python3", "-c", f"import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:{port}/version').read().decode())"],
                    "deploy_timeout_s": 10.0, "smoke_timeout_s": 10.0,
                }
                res = ship_pr(
                    repo_slug="sovereignworks/sov-canary", pr_number=8, enrolled=enrolled, gh=gh, mirror_dir=td,  # type: ignore[arg-type]
                    required_checks=req, agile=_RecAgile(), story_id="st-rb",  # type: ignore[arg-type]
                    expected_base_branch="trial/recovery-20261214", deploy_config_override=trusted,
                )
                self.assertFalse(res["ok"])
                self.assertFalse(res["delivered"])
                self.assertEqual(res["reason"], "deploy_failed")
                self.assertIn(f"rolled_back_to={prev_sha}", res["output"])
                # Verify live localhost disposable UAT rolled back cleanly to prev_sha and ZERO verified deliveries recorded!
                live_body = urllib.request.urlopen(f"http://127.0.0.1:{port}/version", timeout=3).read().decode()
                self.assertIn(f"live_sha={prev_sha}", live_body)
                self.assertFalse(any(m == "record_delivery" for m, _ in calls))
            finally:
                srv.shutdown()
                srv.server_close()

    def test_oracle_threads_base_branch_to_workspace_ref(self) -> None:
        enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"]}
        captured: dict = {}

        class _OracleAgent:
            def call_and_wait(self, payload: dict, max_wait_s: float = 330.0) -> dict:
                captured.update(payload)
                return {"state": "failed", "error": "stop_after_capture"}

        with mock.patch("sov_qa.oracle.load_required_skill", return_value="skill"):
            res = run_oracle(
                repo_slug="sovereignworks/sov-canary", uat_url="http://127.0.0.1:18999",
                enrolled=enrolled, agent=_OracleAgent(), base_branch="trial/recovery-20261214",  # type: ignore[arg-type]
            )
        self.assertFalse(res["ok"])
        self.assertEqual(captured["workspace_ref"], "trial/recovery-20261214")


if __name__ == "__main__":
    unittest.main()
