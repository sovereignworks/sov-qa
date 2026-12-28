"""End-to-end tests for adjudication -> base_revalidation, sov-shell check pin, and author provenance."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa.adjudication import (
    TRUSTED_REQUIRED_CHECKS,
    _finding_fingerprint,
    adjudicate_pr_round_cap,
)
from sov_qa.base_revalidation import (
    SOVWORKS_REVIEWER_APP_ID,
    build_revalidated_ledger_entry,
    evaluate_base_revalidation,
    format_revalidation_check,
    should_attempt_base_revalidation,
)
from tests._adjudication_fixtures import _FakeAgile, _FakeGH

REPO = "sovereignworks/sov-shell"
PR_NUM = 35
TASK_KEY = f"{REPO}#{PR_NUM}"
FINDING_TEXT = "Jobs created before this change lack an asset snapshot."


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True, stderr=subprocess.DEVNULL).strip()


def _init_adj_repo(td: Path) -> tuple[Path, Path, dict[str, str]]:
    work = td / "work"
    mirror_root = td / "mirrors"
    mirror_root.mkdir()
    bare = mirror_root / "sov-shell.git"
    work.mkdir()
    _git(work, "init", "-b", "main")
    _git(work, "config", "user.name", "Neon")
    _git(work, "config", "user.email", "neon@sovereignworks.local")
    (work / "sov_shell").mkdir()
    (work / "sov_shell" / "app.py").write_text("v1 = 1\n", encoding="utf-8")
    (work / "docs.md").write_text("base\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "base")
    base_sha = _git(work, "rev-parse", "HEAD")

    _git(work, "checkout", "-b", "feat")
    (work / "sov_shell" / "app.py").write_text("v2 = 2\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "round 2 rejected")
    prior_sha = _git(work, "rev-parse", "HEAD")

    (work / "sov_shell" / "app.py").write_text("v3 = 3\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "corrected head")
    head_sha = _git(work, "rev-parse", "HEAD")
    tree_sha = _git(work, "rev-parse", f"{head_sha}^{{tree}}")

    # Disjoint commit on main after base_sha
    _git(work, "checkout", "main")
    (work / "docs.md").write_text("disjoint main update\n", encoding="utf-8")
    _git(work, "add", "docs.md")
    _git(work, "commit", "-m", "disjoint main")
    new_base_sha = _git(work, "rev-parse", "HEAD")

    # Clean merge of main into feat
    _git(work, "checkout", "feat")
    _git(work, "merge", "--no-edit", "main")
    merged_head_sha = _git(work, "rev-parse", "HEAD")

    subprocess.run(["git", "clone", "--bare", str(work), str(bare)], check=True, capture_output=True)
    shas = {
        "base_sha": base_sha,
        "parent_sha": prior_sha,
        "expected_prior_round_sha": prior_sha,
        "head_sha": head_sha,
        "tree_sha": tree_sha,
        "new_base_sha": new_base_sha,
        "merged_head_sha": merged_head_sha,
    }
    return work, mirror_root, shas


def _make_receipt(shas: dict[str, str], *, handoff_id: str = "h-adj-1") -> dict[str, Any]:
    body_obj = {
        "schema": "sov-qa.adjudication/1",
        "verdict": "APPROVE",
        "repo": REPO,
        "pr_number": PR_NUM,
        "task_key": TASK_KEY,
        "head_sha": shas["head_sha"],
        "tree_sha": shas["tree_sha"],
        "base_sha": shas["base_sha"],
        "parent_sha": shas["parent_sha"],
        "expected_prior_round_sha": shas["expected_prior_round_sha"],
        "no_new_findings": True,
        "resolved_fingerprints": [_finding_fingerprint(FINDING_TEXT)],
    }
    return {
        "id": handoff_id,
        "sender_id": "sovworks_architect",
        "recipient": "sovworks-review",
        "ref_id": f"adjudication:{REPO}#{PR_NUM}",
        "body": json.dumps(body_obj, separators=(",", ":")),
    }


def _make_disposition(shas: dict[str, str], *, handoff_id: str = "h-adj-1") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "verdict": "APPROVE",
        "adjudicator": "sovworks_architect",
        "handoff_id": handoff_id,
        "repo": REPO,
        "pr_number": PR_NUM,
        "task_key": TASK_KEY,
        "head_sha": shas["head_sha"],
        "tree_sha": shas["tree_sha"],
        "base_sha": shas["base_sha"],
        "parent_sha": shas["parent_sha"],
        "expected_prior_round_sha": shas["expected_prior_round_sha"],
        "no_new_findings": True,
        "resolved_findings": [FINDING_TEXT],
        "test_evidence": {"command": "pytest", "passed": 13, "failed": 0, "head_sha": shas["head_sha"]},
        "ci_required_checks": [{"name": "test", "id": 102}],
    }


def _seed_r2_hold(ledger_path: Path, shas: dict[str, str], *, trusted_origin_author: str = "") -> None:
    entry: dict[str, Any] = {
        "task_key": TASK_KEY,
        "pr_key": TASK_KEY,
        "status": "awaiting_architect_decision",
        "author_family": "google",
        "base_ref": "main",
        "base_sha": shas["base_sha"],
        "last_reviewed_sha": shas["parent_sha"],
        "rejected_sha": shas["parent_sha"],
        "rejected_shas": [shas["parent_sha"]],
        "rounds_completed": 2,
        "attempts": 2,
        "max_rounds": 2,
        "policy_paths": ["sov_shell/app.py"],
        "findings": [FINDING_TEXT],
        "finding_fingerprints": [_finding_fingerprint(FINDING_TEXT)],
        "dissent_history": [
            {
                "round": 2,
                "head_sha": shas["parent_sha"],
                "approved": False,
                "seats": [{"family": "openai", "call_id": "c-r2", "verdict": "CHANGES_REQUESTED", "summary": "r2"}],
                "findings": [FINDING_TEXT],
                "out_of_scope_critical_findings": [],
                "conflicting_findings": [],
            }
        ],
        "architect_decision": {
            "reason": "round_2_needs_more_work",
            "task_key": TASK_KEY,
            "pr_key": TASK_KEY,
            "head_sha": shas["parent_sha"],
        },
    }
    if trusted_origin_author:
        entry["trusted_origin_author"] = trusted_origin_author
    ledger_path.write_text(json.dumps({TASK_KEY: entry}), encoding="utf-8")


def _pr_obj(head_sha: str, base_sha: str) -> dict[str, Any]:
    return {
        "state": "open",
        "draft": False,
        "labels": [],
        "head": {"sha": head_sha, "repo": {"full_name": REPO}},
        "base": {"sha": base_sha, "ref": "main", "repo": {"full_name": REPO}},
    }


class TestAdjudicationBaseRevalidation(unittest.TestCase):
    def test_sov_shell_pinned_in_trusted_required_checks(self) -> None:
        self.assertEqual(TRUSTED_REQUIRED_CHECKS.get(REPO), ("test",))

        with tempfile.TemporaryDirectory() as td_s:
            td = Path(td_s)
            _, mirror_root, shas = _init_adj_repo(td)
            ledger = td / "ledger.json"
            _seed_r2_hold(ledger, shas, trusted_origin_author="neon")
            agile = _FakeAgile([_make_receipt(shas)])
            enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-shell"]}

            # Missing CI check 'test' MUST fail closed.
            gh_no_ci = _FakeGH(shas, files=["sov_shell/app.py"], checks=[])
            res_no_ci = adjudicate_pr_round_cap(
                repo_slug=REPO, pr_number=PR_NUM, disposition=_make_disposition(shas),
                enrolled=enrolled, gh=gh_no_ci, agile=agile, ledger_path=ledger, mirror_root=mirror_root,
            )
            self.assertFalse(res_no_ci["ok"])
            self.assertEqual(res_no_ci["reason"], "required_ci_check_not_green:test")

            # Green Actions 'test' check succeeds.
            gh_ok = _FakeGH(
                shas, files=["sov_shell/app.py"],
                checks=[{"id": 102, "name": "test", "app_id": 15368, "status": "completed", "conclusion": "success"}],
            )
            res_ok = adjudicate_pr_round_cap(
                repo_slug=REPO, pr_number=PR_NUM, disposition=_make_disposition(shas),
                enrolled=enrolled, gh=gh_ok, agile=agile, ledger_path=ledger, mirror_root=mirror_root,
            )
            self.assertTrue(res_ok["ok"], res_ok)

    def test_conflicting_or_missing_bot_origin_author_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            td = Path(td_s)
            _, mirror_root, shas = _init_adj_repo(td)
            ledger = td / "ledger.json"
            _seed_r2_hold(ledger, shas, trusted_origin_author="neon")
            agile = _FakeAgile([_make_receipt(shas)])
            enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-shell"]}
            gh = _FakeGH(
                shas, files=["sov_shell/app.py"],
                checks=[{"id": 102, "name": "test", "app_id": 15368, "status": "completed", "conclusion": "success"}],
            )
            # Conflict between operator origin and ledger origin MUST fail closed.
            res_conflict = adjudicate_pr_round_cap(
                repo_slug=REPO, pr_number=PR_NUM, disposition=_make_disposition(shas),
                enrolled=enrolled, gh=gh, agile=agile, ledger_path=ledger, mirror_root=mirror_root,
                trusted_origin_author="hq",
            )
            self.assertFalse(res_conflict["ok"])
            self.assertEqual(res_conflict["reason"], "author_identity_conflict")

            # Missing both operator and ledger origin on bot PR MUST fail closed.
            _seed_r2_hold(ledger, shas, trusted_origin_author="")
            res_missing = adjudicate_pr_round_cap(
                repo_slug=REPO, pr_number=PR_NUM, disposition=_make_disposition(shas),
                enrolled=enrolled, gh=gh, agile=agile, ledger_path=ledger, mirror_root=mirror_root,
            )
            self.assertFalse(res_missing["ok"])
            self.assertEqual(res_missing["reason"], "author_identity_missing")

            # Operator --origin-author alone MUST NOT replace missing ledger provenance on a bot PR.
            res_unchecked = adjudicate_pr_round_cap(
                repo_slug=REPO, pr_number=PR_NUM, disposition=_make_disposition(shas),
                enrolled=enrolled, gh=gh, agile=agile, ledger_path=ledger, mirror_root=mirror_root,
                trusted_origin_author="neon",
            )
            self.assertFalse(res_unchecked["ok"])
            self.assertEqual(res_unchecked["reason"], "author_identity_missing")

    def test_full_hold_adjudication_base_revalidation_and_tamper_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            td = Path(td_s)
            work, mirror_root, shas = _init_adj_repo(td)
            ledger = td / "ledger.json"
            _seed_r2_hold(ledger, shas, trusted_origin_author="neon")
            agile = _FakeAgile([_make_receipt(shas)])
            enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-shell"]}
            gh = _FakeGH(
                shas, files=["sov_shell/app.py"],
                checks=[{"id": 102, "name": "test", "app_id": 15368, "status": "completed", "conclusion": "success"}],
            )
            adj = adjudicate_pr_round_cap(
                repo_slug=REPO, pr_number=PR_NUM, disposition=_make_disposition(shas),
                enrolled=enrolled, gh=gh, agile=agile, ledger_path=ledger, mirror_root=mirror_root,
            )
            self.assertTrue(adj["ok"], adj)
            prev = json.loads(ledger.read_text(encoding="utf-8"))[TASK_KEY]
            # last_reviewed_sha and dissent_history MUST remain truthful (never rewritten to approved_sha).
            self.assertEqual(prev["last_reviewed_sha"], shas["parent_sha"])
            self.assertEqual(prev["dissent_history"][-1]["head_sha"], shas["parent_sha"])
            self.assertFalse(prev["dissent_history"][-1]["approved"])
            self.assertTrue(should_attempt_base_revalidation(prev, shas["merged_head_sha"], shas["new_base_sha"]))

            orig_checks = [{**c, "head_sha": shas["head_sha"]} for c in gh.posted_checks]
            proof, err = evaluate_base_revalidation(
                prev=prev, pr=_pr_obj(shas["merged_head_sha"], shas["new_base_sha"]),
                full_repo=REPO, task_key=TASK_KEY, pr_key=TASK_KEY, author_family="google", needed=1,
                head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"],
                expected_head_sha=shas["merged_head_sha"], policy_paths=["sov_shell/app.py"],
                mirror_root=mirror_root, short="sov-shell", orig_checks=orig_checks, new_head_checks=[],
            )
            self.assertEqual(err, "")
            assert proof is not None
            self.assertEqual(proof["approval_kind"], "adjudication")
            self.assertEqual(proof["seats"], [])
            title, summary = format_revalidation_check(
                proof, author_family="google", head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"], needed=1,
            )
            self.assertIn("adjudication", title.lower())
            self.assertNotIn("Original seat 1", summary)
            self.assertIn(proof["proof_sha256"], summary)

            # Repeat/idempotent retry finds existing check run with matching proof_sha256.
            new_head_checks = [{
                "id": 999, "name": "sov-qa/review", "app_id": SOVWORKS_REVIEWER_APP_ID,
                "status": "completed", "conclusion": "success", "output_summary": summary,
            }]
            proof_repeat, err_repeat = evaluate_base_revalidation(
                prev=prev, pr=_pr_obj(shas["merged_head_sha"], shas["new_base_sha"]),
                full_repo=REPO, task_key=TASK_KEY, pr_key=TASK_KEY, author_family="google", needed=1,
                head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"],
                expected_head_sha=shas["merged_head_sha"], policy_paths=["sov_shell/app.py"],
                mirror_root=mirror_root, short="sov-shell", orig_checks=orig_checks, new_head_checks=new_head_checks,
            )
            self.assertEqual(err_repeat, "")
            assert proof_repeat is not None
            self.assertEqual(proof_repeat["existing_check_id"], 999)

            # Already-held #69 regression: exact ledger_last_reviewed_sha_mismatch recovers deterministically.
            held_69 = {
                **prev,
                "status": "awaiting_architect_decision",
                "architect_decision": {
                    "reason": "ledger_last_reviewed_sha_mismatch",
                    "task_key": TASK_KEY, "pr_key": TASK_KEY, "prior_sha": shas["head_sha"],
                },
            }
            proof_69, err_69 = evaluate_base_revalidation(
                prev=held_69, pr=_pr_obj(shas["merged_head_sha"], shas["new_base_sha"]),
                full_repo=REPO, task_key=TASK_KEY, pr_key=TASK_KEY, author_family="google", needed=1,
                head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"],
                expected_head_sha=shas["merged_head_sha"], policy_paths=["sov_shell/app.py"],
                mirror_root=mirror_root, short="sov-shell", orig_checks=orig_checks, new_head_checks=[],
            )
            self.assertEqual(err_69, "")
            assert proof_69 is not None
            updated = build_revalidated_ledger_entry(held_69, proof_69, head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"], check_id=1000)
            self.assertEqual(updated["status"], "approved")
            self.assertEqual(updated["last_reviewed_sha"], shas["parent_sha"])

            # Unrelated hold MUST stay refused even with approved_by_adjudication=True.
            bad_hold = {
                **prev, "status": "awaiting_architect_decision",
                "architect_decision": {"reason": "seat_recovery_exhausted", "task_key": TASK_KEY, "pr_key": TASK_KEY, "prior_sha": shas["head_sha"]},
            }
            _, err_bad_hold = evaluate_base_revalidation(
                prev=bad_hold, pr=_pr_obj(shas["merged_head_sha"], shas["new_base_sha"]),
                full_repo=REPO, task_key=TASK_KEY, pr_key=TASK_KEY, author_family="google", needed=1,
                head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"],
                expected_head_sha=shas["merged_head_sha"], policy_paths=["sov_shell/app.py"],
                mirror_root=mirror_root, short="sov-shell", orig_checks=orig_checks, new_head_checks=[],
            )
            self.assertIn("ledger_hold_ineligible", err_bad_hold)

            # Tampered original check summary or wrong check ID MUST fail closed.
            tampered_chk = [{**orig_checks[0], "output_summary": orig_checks[0]["output_summary"].replace(adj["proof_sha256"], "0" * 64)}]
            _, err_tamp = evaluate_base_revalidation(
                prev=prev, pr=_pr_obj(shas["merged_head_sha"], shas["new_base_sha"]),
                full_repo=REPO, task_key=TASK_KEY, pr_key=TASK_KEY, author_family="google", needed=1,
                head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"],
                expected_head_sha=shas["merged_head_sha"], policy_paths=["sov_shell/app.py"],
                mirror_root=mirror_root, short="sov-shell", orig_checks=tampered_chk, new_head_checks=[],
            )
            self.assertNotEqual(err_tamp, "")

            wrong_id_chk = [{**orig_checks[0], "id": orig_checks[0]["id"] + 77}]
            _, err_id = evaluate_base_revalidation(
                prev=prev, pr=_pr_obj(shas["merged_head_sha"], shas["new_base_sha"]),
                full_repo=REPO, task_key=TASK_KEY, pr_key=TASK_KEY, author_family="google", needed=1,
                head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"],
                expected_head_sha=shas["merged_head_sha"], policy_paths=["sov_shell/app.py"],
                mirror_root=mirror_root, short="sov-shell", orig_checks=wrong_id_chk, new_head_checks=[],
            )
            self.assertNotEqual(err_id, "")

            # Original check run with absent, empty, or wrong head_sha MUST fail closed.
            no_head = {k: v for k, v in orig_checks[0].items() if k != "head_sha"}
            for bad_chk in (no_head, {**orig_checks[0], "head_sha": ""}, {**orig_checks[0], "head_sha": "0" * 40}):
                _, err_h = evaluate_base_revalidation(
                    prev=prev, pr=_pr_obj(shas["merged_head_sha"], shas["new_base_sha"]),
                    full_repo=REPO, task_key=TASK_KEY, pr_key=TASK_KEY, author_family="google", needed=1,
                    head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"],
                    expected_head_sha=shas["merged_head_sha"], policy_paths=["sov_shell/app.py"],
                    mirror_root=mirror_root, short="sov-shell", orig_checks=[bad_chk], new_head_checks=[],
                )
                self.assertEqual(err_h, "trusted_adjudication_check_head_mismatch")

            # Extra unresolved R2 finding MUST fail closed (exact last-dissent coverage required).
            extra_finding_prev = {
                **prev,
                "dissent_history": [{**prev["dissent_history"][-1], "findings": [FINDING_TEXT, "second unresolved finding"]}],
            }
            _, err_unres = evaluate_base_revalidation(
                prev=extra_finding_prev, pr=_pr_obj(shas["merged_head_sha"], shas["new_base_sha"]),
                full_repo=REPO, task_key=TASK_KEY, pr_key=TASK_KEY, author_family="google", needed=1,
                head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"],
                expected_head_sha=shas["merged_head_sha"], policy_paths=["sov_shell/app.py"],
                mirror_root=mirror_root, short="sov-shell", orig_checks=orig_checks, new_head_checks=[],
            )
            self.assertEqual(err_unres, "adjudication_unresolved_findings")

            # Tampered handoff body digest in ledger MUST fail closed.
            bad_digest_prev = {
                **prev,
                "adjudication_history": [{**prev["adjudication_history"][-1], "handoff_body_sha256": hashlib.sha256(b"fake").hexdigest()}],
            }
            _, err_dig = evaluate_base_revalidation(
                prev=bad_digest_prev, pr=_pr_obj(shas["merged_head_sha"], shas["new_base_sha"]),
                full_repo=REPO, task_key=TASK_KEY, pr_key=TASK_KEY, author_family="google", needed=1,
                head_sha=shas["merged_head_sha"], base_sha=shas["new_base_sha"],
                expected_head_sha=shas["merged_head_sha"], policy_paths=["sov_shell/app.py"],
                mirror_root=mirror_root, short="sov-shell", orig_checks=orig_checks, new_head_checks=[],
            )
            self.assertNotEqual(err_dig, "")

            # Changed code after adjudication MUST fail closed.
            (work / "sov_shell" / "app.py").write_text("v3_tampered = 99\n", encoding="utf-8")
            _git(work, "add", "sov_shell/app.py")
            _git(work, "commit", "-m", "sneaky edit")
            sneaky_sha = _git(work, "rev-parse", "HEAD")
            subprocess.run(["git", "-C", str(mirror_root / "sov-shell.git"), "fetch", str(work), "feat:feat"], check=True, capture_output=True)
            _, err_chg = evaluate_base_revalidation(
                prev=prev, pr=_pr_obj(sneaky_sha, shas["new_base_sha"]),
                full_repo=REPO, task_key=TASK_KEY, pr_key=TASK_KEY, author_family="google", needed=1,
                head_sha=sneaky_sha, base_sha=shas["new_base_sha"],
                expected_head_sha=sneaky_sha, policy_paths=["sov_shell/app.py"],
                mirror_root=mirror_root, short="sov-shell", orig_checks=orig_checks, new_head_checks=[],
            )
            self.assertEqual(err_chg, "contribution_diff_changed")

    def test_review_direct_main_never_leaks_planted_tokens(self) -> None:
        import contextlib
        import io
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from sov_qa import review_direct

        gh_canary = "CANARY_GH_TOK_1a2b3c4d5e6f"
        ag_canary = "CANARY_AG_TOK_7a8b9c0d1e2f"
        agile_canary = "CANARY_AGILE_TOK_3a4b5c6d7e8f"
        mode = "gh_err"

        class _Loopback(BaseHTTPRequestHandler):
            def do_GET(self):
                self._respond()

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length") or "0"))
                self._respond()

            def _respond(self):
                if mode == "gh_err":
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"message": f"boom {gh_canary}"}).encode("utf-8"))
                    return
                if self.path.startswith("/repos/"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({
                        "state": "open", "draft": False, "labels": [], "user": {"login": "neon"},
                        "head": {"sha": "a" * 40, "repo": {"full_name": REPO}},
                        "base": {"sha": "b" * 40, "ref": "main", "repo": {"full_name": REPO}},
                    }).encode("utf-8"))
                    return
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": f"agent boom {ag_canary} {agile_canary}"}).encode("utf-8"))

            def log_message(self, *_a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), _Loopback)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            with tempfile.TemporaryDirectory() as td_s:
                td = Path(td_s)
                tok_files = []
                for nm, val in (("gh", gh_canary), ("ag", ag_canary), ("agile", agile_canary)):
                    p = td / nm
                    p.write_text(f"{val}\n", encoding="utf-8")
                    p.chmod(0o600)
                    tok_files.append(str(p))
                enrolled = td / "enrolled.json"
                enrolled.write_text(json.dumps({"owner": "sovereignworks", "external_product_repos": ["sov-shell"]}), encoding="utf-8")
                argv = [
                    "--repo", REPO, "--pr", str(PR_NUM), "--author-family", "google",
                    "--enrolled-repos", str(enrolled),
                    "--github-api", url, "--agent-url", url, "--agile-url", f"{url}/mcp",
                    "--github-token-file", tok_files[0], "--agent-token-file", tok_files[1], "--agile-token-file", tok_files[2],
                    "--ledger-file", str(td / "ledger.json"),
                ]
                for mode in ("gh_err", "ag_err"):
                    from sov_qa.http_util import HttpClientError

                    out, err = io.StringIO(), io.StringIO()
                    raised = ""
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        try:
                            rc = review_direct.main(argv)
                            self.assertNotEqual(rc, 0)
                        except HttpClientError as exc:
                            raised = str(exc)
                    blob = out.getvalue() + err.getvalue() + raised
                    for c in (gh_canary, ag_canary, agile_canary):
                        self.assertNotIn(c, blob)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
