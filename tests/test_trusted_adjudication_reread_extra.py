"""Split adjudication/reread tests plus malformed-adjudication and safe CLI summary regressions."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from sov_qa import base_revalidation as br
from sov_qa import review_direct as rd
from sov_qa.adjudication import _finding_fingerprint, adjudicate_pr_round_cap
from sov_qa.review import REVIEW_CHECK_NAME
from sov_qa.review_direct import MAX_STALE_HEAD_REREADS, _fetch_pr_with_head_reread
from tests._adjudication_fixtures import _FakeAgile, _FakeGH
from tests.test_trusted_adjudication_and_reread import (
    _make_pr_mirror,
    _StaleThenFreshGH,
)


class TestTrustedAdjudicationRereadExtra(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.mirror_root, self.shas = _make_pr_mirror(self.td / "mirrors")
        self.ledger = self.td / "ledger.json"
        self.findings = [
            "Cached resume ignores configured marker_expires_at.",
            "Same-repo fallback fails without explicit trust.",
            "Malformed approved record missing version passes preflight.",
        ]
        self.task_key = "sov-qa:pr117:runner-memory-source-and-resume-init"
        self.pr_key = "sovereignworks/sov-qa#117"
        entry = {
            "task_key": self.task_key, "pr_key": self.pr_key, "status": "awaiting_architect_decision",
            "author_family": "google", "attempts": 2, "rounds_completed": 2, "max_rounds": 2,
            "base_sha": self.shas["base_sha"], "last_reviewed_sha": self.shas["r2_sha"],
            "policy_paths": ["tools/runner.py"], "trusted_origin_author": "neon",
            "dissent_history": [
                {"round": 1, "head_sha": self.shas["r1_sha"], "approved": False, "findings": ["r1 issue"]},
                {"round": 2, "head_sha": self.shas["r2_sha"], "approved": False, "findings": self.findings},
            ],
            "architect_decision": {"reason": "round_2_needs_more_work", "prior_sha": self.shas["r2_sha"], "stop_automatic_calls": True},
            "alias_keys": [self.task_key, self.pr_key],
        }
        self.ledger.write_text(json.dumps({self.task_key: entry, self.pr_key: entry}), encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def _handoff_row(self) -> dict[str, Any]:
        payload = {
            "schema": "sov-qa.adjudication/1", "verdict": "APPROVE",
            "repo": "sovereignworks/sov-qa", "pr_number": 117, "task_key": self.task_key,
            "head_sha": self.shas["head_sha"], "tree_sha": self.shas["tree_sha"],
            "base_sha": self.shas["base_sha"], "parent_sha": self.shas["r2_sha"],
            "expected_prior_round_sha": self.shas["r2_sha"], "no_new_findings": True,
            "resolved_fingerprints": [_finding_fingerprint(f) for f in self.findings],
        }
        return {
            "id": "154d182702ed4418843c588a7b5f33cd", "sender_id": "sovworks_architect",
            "recipient": "sovworks-review", "ref_id": "adjudication:sovereignworks/sov-qa#117",
            "body": json.dumps(payload, separators=(",", ":")),
        }

    def _disp(self, **over: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "schema_version": 1, "verdict": "APPROVE", "handoff_id": "154d182702ed4418843c588a7b5f33cd",
            "adjudicator": "sovworks_architect", "repo": "sovereignworks/sov-qa", "pr_number": 117,
            "task_key": self.task_key, "head_sha": self.shas["head_sha"], "tree_sha": self.shas["tree_sha"],
            "base_sha": self.shas["base_sha"], "parent_sha": self.shas["r2_sha"],
            "expected_prior_round_sha": self.shas["r2_sha"], "no_new_findings": True,
            "resolved_findings": [{"finding": f, "status": "verified"} for f in self.findings],
            "test_evidence": {"passed": 30, "failed": 0, "command": "unittest tests/test_headless_batch_*.py", "head_sha": self.shas["head_sha"]},
            "ci_required_checks": [{"name": "gate-guard", "id": 101}, {"name": "test", "id": 102}],
        }
        base.update(over)
        return base

    def test_bot_origin_alias_self_adjudication_and_readonly_v3_gate(self) -> None:
        enrolled = {"sovereignworks/sov-qa": {}}
        agile = _FakeAgile([self._handoff_row()])
        saved_led = json.loads(self.ledger.read_text(encoding="utf-8"))
        no_orig = json.loads(self.ledger.read_text(encoding="utf-8"))
        for k in (self.task_key, self.pr_key):
            no_orig[k].pop("trusted_origin_author", None)
        self.ledger.write_text(json.dumps(no_orig), encoding="utf-8")
        gh_bot = _FakeGH(self.shas)
        res_bot = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled=enrolled, gh=gh_bot, agile=agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertFalse(res_bot["ok"] or res_bot["approved"])
        self.assertEqual(res_bot["reason"], "author_identity_missing")
        self.assertEqual(gh_bot.posted_checks, [])

        alias_led = json.loads(json.dumps(saved_led))
        for k in (self.task_key, self.pr_key):
            alias_led[k]["trusted_origin_author"] = "architect"
        self.ledger.write_text(json.dumps(alias_led), encoding="utf-8")
        gh_alias = _FakeGH(self.shas)
        res_alias = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled=enrolled, gh=gh_alias, agile=agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="architect",
        )
        self.assertFalse(res_alias["ok"] or res_alias["approved"])
        self.assertEqual(res_alias["reason"], "self_adjudication_forbidden")
        self.assertEqual(gh_alias.posted_checks, [])
        self.ledger.write_text(json.dumps(saved_led), encoding="utf-8")

        v3_ok = {"ok": True, "policy_class": "B", "protected_blob_digest": "d" * 64, "reason": "policy_v3_architect_approved", "approved_by": "sovworks_architect"}
        with patch("sov_qa.adjudication.evaluate_v3_policy_gate", return_value=v3_ok):
            gh_dry = _FakeGH(self.shas, files=["sov_qa/adjudication.py"])
            res_dry = adjudicate_pr_round_cap(
                repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
                enrolled=enrolled, gh=gh_dry, agile=agile, ledger_path=self.ledger,
                mirror_root=self.mirror_root, task_key=self.task_key, dry_run=True, trusted_origin_author="neon",
            )
            self.assertTrue(res_dry["ok"] and res_dry["dry_run"], res_dry)
            self.assertEqual(gh_dry.posted_checks, [])

            for label, disp_ov, origin, expected in (
                ("missing_origin", {}, "", "missing_or_bot_pr_author_id"),
                ("self_alias", {}, "architect", "self_adjudication_forbidden"),
                ("unresolved_findings", {"resolved_findings": []}, "neon", "unresolved_findings"),
            ):
                with self.subTest(rejected=label):
                    gh_rej = _FakeGH(self.shas, files=["sov_qa/adjudication.py"])
                    if label == "missing_origin":
                        with patch("sov_qa.adjudication.evaluate_v3_policy_gate", return_value={"ok": False, "reason": "missing_or_bot_pr_author_id"}):
                            res_rej = adjudicate_pr_round_cap(
                                repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(**disp_ov),
                                enrolled=enrolled, gh=gh_rej, agile=agile, ledger_path=self.ledger,
                                mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author=origin,
                            )
                    elif label == "self_alias":
                        cur_led = json.loads(self.ledger.read_text(encoding="utf-8"))
                        orig_copy = json.loads(json.dumps(cur_led))
                        for k in (self.task_key, self.pr_key):
                            cur_led[k]["trusted_origin_author"] = "architect"
                        self.ledger.write_text(json.dumps(cur_led), encoding="utf-8")
                        try:
                            res_rej = adjudicate_pr_round_cap(
                                repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(**disp_ov),
                                enrolled=enrolled, gh=gh_rej, agile=agile, ledger_path=self.ledger,
                                mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author=origin,
                            )
                        finally:
                            self.ledger.write_text(json.dumps(orig_copy), encoding="utf-8")
                    else:
                        res_rej = adjudicate_pr_round_cap(
                            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(**disp_ov),
                            enrolled=enrolled, gh=gh_rej, agile=agile, ledger_path=self.ledger,
                            mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author=origin,
                        )
                    self.assertFalse(res_rej["ok"] or res_rej["approved"])
                    self.assertIn(expected, res_rej["reason"])
                    self.assertEqual(gh_rej.posted_checks, [])

            gh_pub = _FakeGH(self.shas, files=["sov_qa/adjudication.py"])
            res_pub = adjudicate_pr_round_cap(
                repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
                enrolled=enrolled, gh=gh_pub, agile=agile, ledger_path=self.ledger,
                mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
            )
            self.assertTrue(res_pub["ok"] and res_pub["approved"], res_pub)
            self.assertEqual(len(gh_pub.posted_checks), 2)
            self.assertEqual(gh_pub.posted_checks[1]["name"], REVIEW_CHECK_NAME)

        legacy_reviews = [{"state": "APPROVED", "commit_id": self.shas["head_sha"], "user": {"login": "markcromwell"}}]
        for bad_reason in (
            "policy_receipt_revoked_by:markcromwell",
            "cooling_off_active:3600s",
            "policy_receipt_ref_or_blob_mismatch",
            "missing_distinct_pair:policy_receipt_revoked_by:markcromwell",
        ):
            with self.subTest(v3_fail=bad_reason), patch("sov_qa.adjudication.evaluate_v3_policy_gate", return_value={"ok": False, "reason": bad_reason}):
                gh_fb = _FakeGH(self.shas, files=["sov_qa/adjudication.py"], reviews=legacy_reviews)
                res_fb = adjudicate_pr_round_cap(
                    repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
                    enrolled=enrolled, gh=gh_fb, agile=agile, ledger_path=self.ledger,
                    mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
                )
                self.assertFalse(res_fb["ok"] or res_fb["approved"])
                self.assertEqual(res_fb["reason"], bad_reason)
                self.assertEqual(gh_fb.posted_checks, [])

    def test_bounded_stale_head_reread_resolves_or_stops_cleanly(self) -> None:
        sleeps: list[float] = []
        gh_lag = _StaleThenFreshGH([self.shas["r2_sha"], self.shas["r2_sha"], self.shas["head_sha"]])
        _, got = _fetch_pr_with_head_reread(gh_lag, "sovereignworks", "sov-qa", 117, expected_head_sha=self.shas["head_sha"], retry_backoff_s=0.1, sleep_fn=sleeps.append)
        self.assertEqual((got, gh_lag.calls, len(sleeps)), (self.shas["head_sha"], 3, 2))

        sleeps2: list[float] = []
        gh_stuck = _StaleThenFreshGH([self.shas["r2_sha"]])
        _, stuck = _fetch_pr_with_head_reread(gh_stuck, "sovereignworks", "sov-qa", 117, expected_head_sha=self.shas["head_sha"], retry_backoff_s=0.1, sleep_fn=sleeps2.append)
        self.assertEqual((stuck, gh_stuck.calls, len(sleeps2)), (self.shas["r2_sha"], 1 + MAX_STALE_HEAD_REREADS, MAX_STALE_HEAD_REREADS))

    def test_malformed_adjudication_refuses_without_fallthrough(self) -> None:
        for bad in (None, "not-a-dict", []):
            with (
                self.subTest(adj=bad),
                patch.object(br, "_verify_trusted_check_run", side_effect=AssertionError("must_not_fall_through")),
            ):
                ev = {"approval_kind": "adjudication", "adjudication": bad, "approved_sha": "a" * 40, "old_base_sha": "b" * 40, "seats": []}
                cid, proof, err = br._verify_evidence_checks_and_git(
                    ev=ev, orig_checks=[], check_name="sov-qa/review", review_app_id=1,
                    author_family="openai", mirror=Path("."), head_sha="a" * 40, base_sha="b" * 40, policy_paths=[],
                )
                self.assertEqual((cid, proof, err), (None, None, "adjudication_record_malformed"))

        with (
            patch.object(br, "_verify_trusted_check_run", return_value=(77, "")),
            patch.object(br, "_verify_git_contribution", return_value=({"ok": True}, "")),
        ):
            ev_norm = {"approval_kind": "standard", "approved_sha": "a" * 40, "old_base_sha": "b" * 40, "seats": []}
            cid, proof, err = br._verify_evidence_checks_and_git(
                ev=ev_norm, orig_checks=[], check_name="sov-qa/review", review_app_id=1,
                author_family="openai", mirror=Path("."), head_sha="a" * 40, base_sha="b" * 40, policy_paths=[],
            )
            self.assertEqual((cid, proof, err), (77, {"ok": True}, ""))

    def test_cli_safe_summary_strips_secrets_and_preserves_exit_codes(self) -> None:
        from sov_qa import routine_pr as rp

        secret = "Bearer SUPER_SECRET_TOKEN_12345"
        cases = (
            (0, {"ok": True, "approved": True, "repo": "sovereignworks/sov-qa", "pr_number": 134, "head_sha": "a" * 40, "round_number": 1, "check_id": 99, "reason": f"ok:{secret}", "seats": [{"family": "openai", "verdict": "APPROVE", "summary": secret}], "detail": secret}),
            (2, {"ok": False, "approved": False, "retryable": True, "reason": f"reviewer_infra_failed:{secret}", "pending_call_ids": ["call-1", f"bad {secret}"], "seats": []}),
            (1, {
                "ok": False, "approved": False, "retryable": False, "stop_automatic_calls": True, "escalate_to_architect": True,
                "reason": f"seat_recovery_exhausted:{secret}",
                "architect_decision": {
                    "next_owner": "architect", "reason": f"seat_recovery_exhausted:{secret}", "stop_automatic_calls": True,
                    "task_key": "sov-qa:pr134:fix", "pr_key": "sovereignworks/sov-qa#134",
                    "head_sha": "a" * 40, "prior_sha": "b" * 40, "round_number": 2, "max_rounds": 2,
                    "findings": [secret, "f2"],
                },
            }),
        )
        for expected_rc, payload in cases:
            with (
                self.subTest(rc=expected_rc),
                patch.object(rd, "load_direct_review_repos", return_value={}),
                patch.object(rd, "load_token_file", return_value="tok"),
                patch.object(rd, "review_direct_pr", return_value=payload),
            ):
                out_buf, err_buf = io.StringIO(), io.StringIO()
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    rc = rd.main(["--repo", "sovereignworks/sov-qa", "--pr", "134", "--author-family", "google", "--github-token-file", "x", "--agent-token-file", "y"])
                self.assertEqual(rc, expected_rc)
                self.assertNotIn("SUPER_SECRET_TOKEN_12345", out_buf.getvalue())
                self.assertNotIn("SUPER_SECRET_TOKEN_12345", err_buf.getvalue())
                parsed = json.loads(out_buf.getvalue())
                self.assertNotIn(":", parsed["reason"])
                if expected_rc == 2:
                    self.assertEqual(parsed["pending_call_ids"], ["call-1"])
                if expected_rc == 1:
                    self.assertTrue(parsed["stop_automatic_calls"] and parsed["escalate_to_architect"])
                    dec = parsed["architect_decision"]
                    self.assertEqual(
                        (dec["reason"], dec["task_key"], dec["pr_key"], dec["head_sha"], dec["prior_sha"], dec["round_number"], dec["max_rounds"], dec["findings_count"], dec["details_source"]),
                        ("seat_recovery_exhausted", "sov-qa:pr134:fix", "sovereignworks/sov-qa#134", "a" * 40, "b" * 40, 2, 2, 2, "review_ledger"),
                    )
                    routed: list[dict[str, Any]] = []
                    state: dict[str, Any] = {"routed": {}}
                    target = rp.RoutinePRTarget(repo="sovereignworks/sov-qa", pr_number=134, author_family="google", required_ci_checks=())
                    rp._route_architect_stop(state, routed.append, target, "sovereignworks/sov-qa", "a" * 40, "sov-qa:pr134:fix", parsed)
                    self.assertEqual(len(routed), 1)
                    self.assertEqual(state["architect_hold"]["architect_decision"]["findings_count"], 2)
                    self.assertEqual(state["architect_hold"]["architect_decision"]["details_source"], "review_ledger")
                    self.assertNotIn("SUPER_SECRET_TOKEN_12345", json.dumps(routed[0]))
        # Verify real loop/default task_key shapes are preserved; invalid non-empty becomes 'unreadable'.
        for raw_tk, expected_tk in (
            ("sovereignworks/sov-workflow#54", "sovereignworks/sov-workflow#54"),
            ("sovereignworks/sov-qa:story:3f2a9c1b", "sovereignworks/sov-qa:story:3f2a9c1b"),
            ("task-1", "task-1"),
            ("bad key with spaces", "unreadable"),
            ("", ""),
        ):
            dec = rd._safe_architect_decision({"task_key": raw_tk})
            self.assertEqual(dec["task_key"] if dec else None, expected_tk)


if __name__ == "__main__":
    unittest.main()
