"""Offline candidate tests & dry-run for two-key approval, cooling-off, revocation, stale base, and CI acyclicity."""
from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime, timedelta

from sov_qa.two_key_gate import (
    evaluate_merge_readiness,
    find_ci_dependency_cycles,
    is_trust_root_change,
    verify_two_key_approval,
)

REPO = "sovereignworks/sov-qa"
PR = 118
BASE_1 = "1" * 40
BASE_2 = "2" * 40
HEAD_1 = "a" * 40
HEAD_2 = "b" * 40
DIG_1 = "d" * 64
DIG_2 = "e" * 64
T0 = datetime(2026, 12, 19, 19, 0, 0, tzinfo=UTC)


def _row(
    sender: str,
    role: str,
    decision: str = "APPROVE",
    *,
    head_sha: str = HEAD_1,
    base_sha: str = BASE_1,
    digest: str = DIG_1,
    signed_at: datetime = T0,
    server_created_at: datetime | None = None,
    recipient: str = "sovworks-review",
) -> dict[str, object]:
    srv = signed_at if server_created_at is None else server_created_at
    payload = {
        "schema": "sov-qa.two-key-approval/1",
        "decision": decision,
        "role": role,
        "repo": REPO,
        "pr_number": PR,
        "head_sha": head_sha,
        "base_sha": base_sha,
        "protected_blob_digest": digest,
        "signed_at": signed_at.isoformat().replace("+00:00", "Z"),
        "reason": "test",
    }
    return {
        "sender_id": sender,
        "recipient": recipient,
        "ref_id": f"two-key:{REPO}#{PR}",
        "created_at": srv.isoformat().replace("+00:00", "Z"),
        "body": json.dumps(payload, separators=(",", ":")),
    }


class TestTwoKeyGate(unittest.TestCase):
    def test_paired_distinct_non_author_identities(self) -> None:
        rows = [
            _row("sovworks_architect", "primary", signed_at=T0),
            _row("hq", "secondary", signed_at=T0 + timedelta(minutes=10)),
        ]
        # Distinct non-author pair passes immediately when not trust root.
        ok, msg = verify_two_key_approval(
            rows, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(minutes=15),
        )
        self.assertEqual((ok, msg), (True, "ok:sovworks_architect+hq"))

        # Author cannot supply primary or secondary key (including casefold match).
        ok_auth, msg_auth = verify_two_key_approval(
            rows, repo_slug=REPO, pr_number=PR, pr_author_id="markcromwell",
            trusted_origin_author="HQ",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(minutes=15),
        )
        self.assertFalse(ok_auth)
        self.assertIn("author_cannot_approve:hq", msg_auth)

        # Without trusted_origin_author, markcromwell and unmapped logins fail closed.
        for login in ("markcromwell", "random-human"):
            ok_un, msg_un = verify_two_key_approval(
                rows, repo_slug=REPO, pr_number=PR, pr_author_id=login,
                head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
                is_trust_root=False, now_utc=T0 + timedelta(minutes=15),
            )
            self.assertEqual((ok_un, msg_un), (False, "missing_or_bot_pr_author_id"))

        # Same identity cannot act as both primary and secondary even if allowed in both sets.
        dup_rows = [
            _row("sovworks_architect", "primary", signed_at=T0),
            _row("sovworks_architect", "secondary", signed_at=T0 + timedelta(minutes=1)),
        ]
        ok_dup, _ = verify_two_key_approval(
            dup_rows, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(minutes=15),
            allowed_secondary=frozenset({"sovworks_architect", "hq"}),
        )
        self.assertFalse(ok_dup)

        # Untrusted sender rejected.
        bad_rows = [_row("neon", "primary"), _row("hq", "secondary")]
        ok_bad, _ = verify_two_key_approval(
            bad_rows, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="builder",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(minutes=15),
        )
        self.assertFalse(ok_bad)

    def test_cooling_off_from_later_receipt_and_reset_by_revision(self) -> None:
        from sov_qa.approval_gate import load_approval_policy

        pol = load_approval_policy()
        self.assertTrue(is_trust_root_change(["sov_qa/approval_policy.json"], pol))
        self.assertTrue(is_trust_root_change([".github/workflows/ci.yml"], pol))
        self.assertTrue(is_trust_root_change(["docs/notes.md"]))  # fail-closed when policy omitted
        self.assertFalse(is_trust_root_change(["docs/notes.md"], pol))

        # Primary at T0, secondary at T0 + 2h -> cooling off runs until T0 + 26h.
        t_later = T0 + timedelta(hours=2)
        rows = [
            _row("sovworks_architect", "primary", signed_at=T0),
            _row("helm", "secondary", signed_at=t_later),
        ]
        ok_early, msg_early = verify_two_key_approval(
            rows, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=True, now_utc=T0 + timedelta(hours=25, minutes=59),
        )
        self.assertFalse(ok_early)
        self.assertEqual(msg_early, "cooling_off_active:60s")

        ok_due, msg_due = verify_two_key_approval(
            rows, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=True, now_utc=T0 + timedelta(hours=26),
        )
        self.assertEqual((ok_due, msg_due), (True, "ok:sovworks_architect+helm"))

        # New revision (HEAD_2, DIG_2) at T0 + 10h invalidates old pair and restarts 24h clock.
        t_rev_p = T0 + timedelta(hours=10)
        t_rev_s = T0 + timedelta(hours=11)
        rev_rows = rows + [
            _row("sovworks_architect", "primary", head_sha=HEAD_2, digest=DIG_2, signed_at=t_rev_p),
            _row("helm", "secondary", head_sha=HEAD_2, digest=DIG_2, signed_at=t_rev_s),
        ]
        ok_rev_early, msg_rev_early = verify_two_key_approval(
            rev_rows, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_2, base_sha=BASE_1, protected_blob_digest=DIG_2,
            is_trust_root=True, now_utc=T0 + timedelta(hours=34),
        )
        self.assertFalse(ok_rev_early)
        self.assertEqual(msg_rev_early, "cooling_off_active:3600s")

        ok_rev_due, _ = verify_two_key_approval(
            rev_rows, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_2, base_sha=BASE_1, protected_blob_digest=DIG_2,
            is_trust_root=True, now_utc=T0 + timedelta(hours=35),
        )
        self.assertTrue(ok_rev_due)

    def test_revocation_and_stale_base_rejection(self) -> None:
        rows = [
            _row("sovworks_architect", "primary", signed_at=T0),
            _row("hq", "secondary", signed_at=T0 + timedelta(minutes=5)),
        ]
        # Stale base fails closed.
        ok_stale, msg_stale = verify_two_key_approval(
            rows, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_2, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(hours=1),
        )
        self.assertFalse(ok_stale)
        self.assertIn("stale_base_sha", msg_stale)

        # Authenticated revocation (even naming another revision) blocks merge until re-approved.
        revoked = rows + [_row("hq", "secondary", decision="REVOKE", head_sha=HEAD_2, base_sha=BASE_2, digest=DIG_2, signed_at=T0 + timedelta(hours=2))]
        ok_rev, msg_rev = verify_two_key_approval(
            revoked, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=True, now_utc=T0 + timedelta(hours=48),
        )
        self.assertEqual((ok_rev, msg_rev), (False, "missing_distinct_pair:revoked_by:hq"))

        # Untrusted revocation is ignored (cannot DoS valid approvals).
        fake_revoke = rows + [_row("random_user", "secondary", decision="REVOKE", signed_at=T0 + timedelta(hours=2))]
        ok_fake, _ = verify_two_key_approval(
            fake_revoke, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(hours=3),
        )
        self.assertTrue(ok_fake)

    def test_no_ci_cycle_and_no_early_green(self) -> None:
        # Current cyclic design if policy-gate waits for test while test needs gate-guard.
        cyclic = {"gate-guard": ["test"], "test": ["gate-guard"]}
        self.assertEqual(find_ci_dependency_cycles(cyclic), ["gate-guard", "test"])

        # Decoupled candidate DAG: test & gate-guard run independently; policy-gate depends on both.
        acyclic = {"test": [], "gate-guard": [], "policy-gate": ["test", "gate-guard"]}
        self.assertEqual(find_ci_dependency_cycles(acyclic), [])

        # Never report ready if any required check is missing, pending, or failed.
        self.assertEqual(
            evaluate_merge_readiness(
                required_checks=("test", "sov-qa/review"),
                check_conclusions={"test": "success"},
                direct_review_ok=True, policy_gate_ok=True,
            ),
            (False, "required_check_not_success:sov-qa/review:missing"),
        )
        self.assertEqual(
            evaluate_merge_readiness(
                required_checks=("test", "sov-qa/review"),
                check_conclusions={"test": "success", "sov-qa/review": "success"},
                direct_review_ok=False, policy_gate_ok=True,
            ),
            (False, "direct_review_not_green"),
        )
        self.assertEqual(
            evaluate_merge_readiness(
                required_checks=("test", "sov-qa/review"),
                check_conclusions={"test": "success", "sov-qa/review": "success"},
                direct_review_ok=True, policy_gate_ok=True,
            ),
            (True, "ready"),
        )

    def test_v3_end_to_end_gate_ci_check_and_workflow_acyclic(self) -> None:
        from sov_qa.approval_gate import (
            POLICY_CHECK_NAME,
            SOVWORKS_REVIEWER_APP_ID,
            evaluate_v3_policy_gate,
            format_policy_gate_summary,
            has_verified_policy_gate_check,
            verify_ci_v3_gate,
        )

        # Class A additive tach.toml auto-passes without Agile receipts or owner click.
        t_base = 'source_roots = ["."]\n[[modules]]\npath = "a"\ndepends_on = []\n'
        t_head = t_base + '[[modules]]\npath = "b"\ndepends_on = []\n'
        res_a = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon", head_sha=HEAD_1, base_sha=BASE_1,
            protected_files=["tach.toml"], fetch_base_file=lambda _: t_base, fetch_head_file=lambda _: t_head,
            fetch_handoffs=None, now_utc=T0,
        )
        self.assertTrue(res_a["ok"])
        self.assertEqual(res_a["policy_class"], "A")

        # Class B requires valid Architect receipt and fails closed on revocation.
        doc_base = {"docs/a.md": "v1"}
        doc_head = {"docs/a.md": "v2"}
        res_b_miss = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon", head_sha=HEAD_1, base_sha=BASE_1,
            protected_files=["docs/a.md"], fetch_base_file=doc_base.get, fetch_head_file=doc_head.get,
            fetch_handoffs=lambda _: [], now_utc=T0,
        )
        self.assertFalse(res_b_miss["ok"])
        self.assertEqual(res_b_miss["policy_class"], "B")
        b_digest = res_b_miss["protected_blob_digest"]
        b_row = {
            "sender_id": "sovworks_architect", "recipient": "sovworks-review",
            "ref_id": f"policy-approval:{REPO}#{PR}",
            "body": json.dumps({
                "schema": "sov-qa.policy-approval/1", "decision": "APPROVE", "policy_class": "B",
                "repo": REPO, "pr_number": PR, "head_sha": HEAD_1, "base_sha": BASE_1,
                "protected_blob_digest": b_digest, "reason": "ok",
            }, separators=(",", ":")),
        }
        res_b_ok = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon", head_sha=HEAD_1, base_sha=BASE_1,
            protected_files=["docs/a.md"], fetch_base_file=doc_base.get, fetch_head_file=doc_head.get,
            fetch_handoffs=lambda _: [b_row], now_utc=T0,
        )
        self.assertTrue(res_b_ok["ok"])
        b_rev = {**b_row, "body": b_row["body"].replace('"APPROVE"', '"REVOKE"')}
        res_b_rev = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon", head_sha=HEAD_1, base_sha=BASE_1,
            protected_files=["docs/a.md"], fetch_base_file=doc_base.get, fetch_head_file=doc_head.get,
            fetch_handoffs=lambda _: [b_row, b_rev], now_utc=T0,
        )
        self.assertFalse(res_b_rev["ok"])
        self.assertIn("revoked", res_b_rev["reason"])

        # App 6105695 check-run verifier binds class, head, base, and digest.
        summary = format_policy_gate_summary(
            policy_class="B", head_sha=HEAD_1, base_sha=BASE_1, digest=b_digest,
            reason="policy_v3_architect_approved", approved_by="sovworks_architect",
        )
        good_chk = {"id": 1, "name": POLICY_CHECK_NAME, "app_id": SOVWORKS_REVIEWER_APP_ID, "status": "completed", "conclusion": "success", "output": {"summary": summary}}
        self.assertTrue(has_verified_policy_gate_check([good_chk], repo_class="B", head_sha=HEAD_1, base_sha=BASE_1, digest=b_digest)[0])
        self.assertFalse(has_verified_policy_gate_check([{**good_chk, "app_id": 999}], repo_class="B", head_sha=HEAD_1, base_sha=BASE_1, digest=b_digest)[0])
        self.assertFalse(has_verified_policy_gate_check([good_chk], repo_class="B", head_sha=HEAD_2, base_sha=BASE_1, digest=b_digest)[0])
        ci_ok = verify_ci_v3_gate(
            ".", BASE_1, HEAD_1, ["docs/a.md"], repo_slug=REPO,
            fetch_base_file=doc_base.get, fetch_head_file=doc_head.get,
            resolve_sha=lambda _p, r: r, checks_override=[good_chk],
        )
        self.assertTrue(ci_ok["ok"])

    def test_server_created_at_backdate_revocation_order_and_bot_origin(self) -> None:
        # Backdated payload signed_at (48h earlier) CANNOT shorten 24h cooling-off from server created_at.
        backdated = [
            _row("sovworks_architect", "primary", signed_at=T0 - timedelta(hours=48), server_created_at=T0),
            _row("hq", "secondary", signed_at=T0 - timedelta(hours=48), server_created_at=T0 + timedelta(hours=2)),
        ]
        ok_bd, msg_bd = verify_two_key_approval(
            backdated, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=True, now_utc=T0 + timedelta(hours=25),
        )
        self.assertEqual((ok_bd, msg_bd), (False, "cooling_off_active:3600s"))

        # Missing / implausible server created_at fails closed.
        missing_ts = [{k: v for k, v in r.items() if k != "created_at"} for r in backdated]
        self.assertFalse(verify_two_key_approval(
            missing_ts, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(hours=3),
        )[0])

        # Same-timestamp tie: REVOKE wins; strictly later server re-APPROVE restarts 24h clock.
        tie_rows = backdated + [_row("hq", "secondary", decision="REVOKE", server_created_at=T0 + timedelta(hours=2))]
        self.assertFalse(verify_two_key_approval(
            tie_rows, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=True, now_utc=T0 + timedelta(hours=48),
        )[0])
        reapproved = tie_rows + [_row("hq", "secondary", decision="APPROVE", server_created_at=T0 + timedelta(hours=4))]
        self.assertEqual(
            verify_two_key_approval(
                reapproved, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
                head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
                is_trust_root=True, now_utc=T0 + timedelta(hours=27),
            ),
            (False, "cooling_off_active:3600s"),
        )
        self.assertTrue(verify_two_key_approval(
            reapproved, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=True, now_utc=T0 + timedelta(hours=28),
        )[0])

        # builder[bot] fails closed without trusted_origin_author; trusted origin blocks self-approval.
        self.assertEqual(
            verify_two_key_approval(
                backdated, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
                head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
                is_trust_root=False, now_utc=T0 + timedelta(hours=3),
            ),
            (False, "missing_or_bot_pr_author_id"),
        )
        self.assertFalse(verify_two_key_approval(
            backdated, repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]",
            trusted_origin_author="hq",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(hours=3),
        )[0])

    def test_hq_review_blockers_detector_casefold_tach_clamp_and_truncation(self) -> None:
        from sov_qa.approval_gate import (
            AGILE_HANDOFF_FETCH_LIMIT,
            classify_protected_pr,
            classify_tach_delta,
            evaluate_v3_policy_gate,
            load_approval_policy,
        )
        from sov_qa.ast_metrics import find_gate_tamper_paths
        from sov_qa.routine_pr import _protected_paths

        pol = load_approval_policy()
        # Finding 1 & 6: EVERY Class C exact/prefix path is detected AND trust-root (24h).
        must_protect = [
            *pol["class_c_explicit_exact"],
            *[f"{p}probe.yml" for p in pol["class_c_explicit_prefixes"]],
            ".github/actions/my-action/action.yml",
            ".github/dependabot.yml",
        ]
        for path in must_protect:
            self.assertTrue(find_gate_tamper_paths([path]), f"find_gate_tamper_paths missed {path}")
            self.assertTrue(_protected_paths([{"filename": path}]), f"_protected_paths missed {path}")
            self.assertTrue(is_trust_root_change([path], pol), f"is_trust_root_change missed {path}")

        # Finding 11: casefolded docs/Codeowners -> Class C, never B.
        r_case = classify_protected_pr(
            repo_slug=REPO, protected_files=["docs/Codeowners"],
            fetch_base_file=lambda _: "", fetch_head_file=lambda _: "* @x\n", policy=pol,
        )
        self.assertEqual(r_case["class"], "C")

        # Finding 12: tach.toml addition with utility/unchecked/<root> -> Class C.
        t_base = 'source_roots = ["."]\n[[modules]]\npath = "a"\ndepends_on = []\n'
        for bad_add in (
            '[[modules]]\npath = "b"\ndepends_on = []\nutility = true\n',
            '[[modules]]\npath = "b"\ndepends_on = []\nunchecked = true\n',
            '[[modules]]\npath = "<root>"\ndepends_on = []\n',
        ):
            self.assertEqual(classify_tach_delta(t_base, t_base + bad_add)[0], "C", bad_add)

        # Finding 2 & 3: GitHub login mapping + strict sender_id (no whitespace/case normalization).
        self.assertFalse(verify_two_key_approval(
            [_row("sovworks_architect", "primary"), _row("hq", "secondary")],
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-architect",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(hours=1),
        )[0])
        self.assertFalse(verify_two_key_approval(
            [_row("Sovworks_Architect", "primary"), _row("hq", "secondary")],
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
            head_sha=HEAD_1, base_sha=BASE_1, protected_blob_digest=DIG_1,
            is_trust_root=False, now_utc=T0 + timedelta(hours=1),
        )[0])

        # Finding 4: truncation guard fails closed at limit=200.
        many = [_row("hq", "secondary") for _ in range(AGILE_HANDOFF_FETCH_LIMIT)]
        res_trunc = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon", head_sha=HEAD_1, base_sha=BASE_1,
            protected_files=["sov_qa/two_key_gate.py"],
            fetch_base_file=lambda _: "", fetch_head_file=lambda _: "x",
            fetch_handoffs=lambda _: many, now_utc=T0 + timedelta(hours=48), policy=pol,
        )
        self.assertEqual((res_trunc["ok"], res_trunc["reason"]), (False, "policy_v3_handoff_list_truncated"))

        # Finding 13: tampered policy JSON cannot reduce cooling_off < 24h or add neon to deciders.
        from sov_qa.approval_gate import _blob_digest_for_paths

        x_digest = _blob_digest_for_paths(["sov_qa/two_key_gate.py"], lambda _: "x")
        weak_pol = {**pol, "two_key": {"primary_deciders": ["neon"], "secondary_deciders": ["neon"], "cooling_off_hours": -5}}
        res_weak = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="builder", head_sha=HEAD_1, base_sha=BASE_1,
            protected_files=["sov_qa/two_key_gate.py"],
            fetch_base_file=lambda _: "", fetch_head_file=lambda _: "x",
            fetch_handoffs=lambda _: [_row("sovworks_architect", "primary", digest=x_digest, server_created_at=T0), _row("hq", "secondary", digest=x_digest, server_created_at=T0)],
            now_utc=T0 + timedelta(hours=1), policy=weak_pol,
        )
        self.assertFalse(res_weak["ok"])
        self.assertIn("cooling_off_active", res_weak["reason"])

        # Finding 11: Class B blocks author self-approval.
        doc_res = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-architect", head_sha=HEAD_1, base_sha=BASE_1,
            protected_files=["docs/a.md"], fetch_base_file=lambda _: "v1", fetch_head_file=lambda _: "v2",
            fetch_handoffs=lambda _: [], now_utc=T0, policy=pol,
        )
        b_row = {
            "sender_id": "sovworks_architect", "recipient": "sovworks-review",
            "ref_id": f"policy-approval:{REPO}#{PR}",
            "body": json.dumps({
                "schema": "sov-qa.policy-approval/1", "decision": "APPROVE", "policy_class": "B",
                "repo": REPO, "pr_number": PR, "head_sha": HEAD_1, "base_sha": BASE_1,
                "protected_blob_digest": doc_res["protected_blob_digest"], "reason": "self",
            }, separators=(",", ":")),
        }
        res_b_self = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-architect", head_sha=HEAD_1, base_sha=BASE_1,
            protected_files=["docs/a.md"], fetch_base_file=lambda _: "v1", fetch_head_file=lambda _: "v2",
            fetch_handoffs=lambda _: [b_row], now_utc=T0, policy=pol,
        )
        self.assertEqual((res_b_self["ok"], res_b_self["reason"]), (False, "author_cannot_approve_class_b:sovworks_architect"))
        # SHOULD #11: Class B fails closed when author is empty/unmapped (e.g. markcromwell without origin_author).
        res_b_empty = evaluate_v3_policy_gate(
            repo_slug=REPO, pr_number=PR, pr_author_id="markcromwell", head_sha=HEAD_1, base_sha=BASE_1,
            protected_files=["docs/a.md"], fetch_base_file=lambda _: "v1", fetch_head_file=lambda _: "v2",
            fetch_handoffs=lambda _: [b_row], now_utc=T0, policy=pol,
        )
        self.assertEqual((res_b_empty["ok"], res_b_empty["reason"]), (False, "missing_or_unmapped_pr_author_id"))

    def test_clock_only_zero_cooling_and_all_refusals(self) -> None:
        from sov_qa.approval_gate import (
            _blob_digest_for_paths,
            evaluate_v3_policy_gate,
            load_approval_policy,
        )

        pol = load_approval_policy()
        self.assertEqual(pol["two_key"]["cooling_off_hours"], 0)
        digest = _blob_digest_for_paths(["sov_qa/two_key_gate.py"], lambda _: "x")

        def eval_rows(rows: list[dict[str, object]], *, head: str = HEAD_1, use_pol: dict | None = None) -> dict[str, object]:
            return evaluate_v3_policy_gate(
                repo_slug=REPO, pr_number=PR, pr_author_id="sovworks-builder[bot]", trusted_origin_author="neon",
                head_sha=head, base_sha=BASE_1, protected_files=["sov_qa/two_key_gate.py"],
                fetch_base_file=lambda _: "", fetch_head_file=lambda _: "x",
                fetch_handoffs=lambda _: rows, now_utc=T0, policy=use_pol or pol,
            )

        pair = [_row("sovworks_architect", "primary", digest=digest, server_created_at=T0), _row("hq", "secondary", digest=digest, server_created_at=T0)]
        self.assertEqual((eval_rows(pair)["ok"], eval_rows(pair)["reason"]), (True, "ok:sovworks_architect+hq"))
        self.assertFalse(eval_rows(pair[:1])["ok"])  # one receipt refused
        dup = [_row("sovworks_architect", "primary", digest=digest, server_created_at=T0), _row("sovworks_architect", "secondary", digest=digest, server_created_at=T0)]
        self.assertFalse(eval_rows(dup)["ok"])  # same person twice refused
        self.assertFalse(eval_rows(pair, head=HEAD_2)["ok"])  # moved head refused
        revoked = [*pair, _row("hq", "secondary", decision="REVOKE", digest=digest, server_created_at=T0 + timedelta(seconds=1))]
        self.assertFalse(eval_rows(revoked)["ok"])  # revoked refused
        # Missing / bool / invalid cooling_off_hours still fail closed to 24h.
        for bad_val in (None, True, False, -1, "0"):
            bad_pol = {**pol, "two_key": {**pol["two_key"], "cooling_off_hours": bad_val}}
            res_bad = eval_rows(pair, use_pol=bad_pol)
            self.assertEqual((res_bad["ok"], "cooling_off_active:" in str(res_bad["reason"])), (False, True))
        # Red CI remains refused by merge readiness even with 0 cooling-off.
        ok_ci, msg_ci = evaluate_merge_readiness(
            required_checks=("test",), check_conclusions={"test": "failure"},
            direct_review_ok=True, policy_gate_ok=True,
        )
        self.assertFalse(ok_ci)
        self.assertIn("test", msg_ci)


if __name__ == "__main__":
    unittest.main()
