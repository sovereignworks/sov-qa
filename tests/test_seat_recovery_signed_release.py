"""End-to-end tests for Option A seat_recovery_exhausted signed release via metadata endpoint."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa import review as rv
from sov_qa import review_direct as rd
from sov_qa import seat_release as sr

REPO = "sovereignworks/sov-workflow"
PR = 54
TASK_KEY = f"{REPO}#{PR}"
HEAD = "d" * 40
BASE = "b" * 40
WIN_START = "2026-12-28T05:50:00+00:00"
WIN_END = "2026-12-28T05:54:00+00:00"


class _FakeAgile:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = list(rows)

    def rpc(self, op: str, **kw: Any) -> Any:
        assert op == "list_handoffs"
        return [r for r in self.rows if r.get("recipient") == kw.get("recipient") and r.get("ref_id") == kw.get("ref_id")]


class _FakeAgent:
    def __init__(self, runs: list[dict[str, Any]] = (), *, complete: bool = True, truncated: bool = False, fail: bool = False) -> None:
        self.runs = list(runs)
        self.complete = complete
        self.truncated = truncated
        self.fail = fail
        self.queries: list[dict[str, Any]] = []

    def list_runs_metadata(self, *, caller: str, repo: str, window_start_ts: float, window_end_ts: float, limit: int | None = None) -> dict[str, Any]:
        self.queries.append({"caller": caller, "repo": repo, "start": window_start_ts, "end": window_end_ts, "limit": limit})
        if self.fail:
            raise RuntimeError("agent_down")
        filtered = [
            r for r in self.runs
            if r.get("caller") == caller and r.get("target_repo") == repo
            and window_start_ts <= float(r.get("created_at") or 0.0) <= window_end_ts
        ]
        return {"ok": True, "runs": filtered, "complete": self.complete, "truncated": self.truncated}


def _receipt(
    hid: str = "rel-1",
    *,
    sender: str = "sovworks_architect",
    reason: str = "seat_recovery_exhausted",
    head_sha: str = HEAD,
    base_sha: str = BASE,
    pr_number: int = PR,
    round_number: int = 1,
    cleared_run_ids: list[str] | None = None,
    round_started_at: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": sr.SEAT_RELEASE_SCHEMA, "action": sr.SEAT_RELEASE_ACTION,
        "repo": REPO, "pr_number": pr_number, "head_sha": head_sha, "base_sha": base_sha,
        "reason": reason, "round_number": round_number,
    }
    if cleared_run_ids is not None:
        payload["cleared_run_ids"] = cleared_run_ids
    if round_started_at is not None:
        payload["round_started_at"] = round_started_at
    return {
        "id": hid,
        "sender_id": sender,
        "recipient": "sovworks-review",
        "ref_id": f"seat-release:{REPO}#{pr_number}",
        "body": json.dumps(payload, separators=(",", ":")),
    }


def _seed_54_shape(path: Path, *, seats: dict[str, Any] | None = None, extra: dict[str, Any] | None = None) -> None:
    binding = {
        "repo": REPO, "task_key": TASK_KEY, "pr_key": TASK_KEY, "round_number": 1,
        "base_sha": BASE, "head_sha": HEAD, "policy_seats": 1, "author_family": "openai",
        "scope_sha256": "6fdfcbd21c41b5a9",
    }
    entry: dict[str, Any] = {
        "task_key": TASK_KEY, "pr_key": TASK_KEY, "status": "awaiting_architect_decision",
        "in_progress_round": 1, "in_progress_head_sha": HEAD, "in_progress_base_sha": BASE,
        "in_progress_prior_sha": None, "max_rounds": 2,
        "round_started_at": WIN_START, "updated_at": WIN_END,
        "seat_recovery": {
            "binding": binding,
            "seats": seats if seats is not None else {
                "0": {
                    "seat_idx": 0, "status": "exhausted", "attempts": 2, "fallback_attempts": 1,
                    "tried_families": ["xai"], "call_id": None, "primary_family": "xai",
                }
            },
        },
        "architect_decision": {
            "next_owner": "architect", "reason": "seat_recovery_exhausted",
            "task_key": TASK_KEY, "pr_key": TASK_KEY, "head_sha": HEAD, "prior_sha": None,
            "round_number": 1, "max_rounds": 2, "stop_automatic_calls": True,
        },
    }
    if extra:
        entry.update(extra)
    path.write_text(json.dumps({TASK_KEY: entry}, indent=2), encoding="utf-8")


class TestSeatRecoverySignedRelease(unittest.TestCase):
    def test_preflight_independent_reviewer_check(self) -> None:
        self.assertEqual(
            sr.check_independent_reviewer_available(
                author_family="openai", candidate_families=["openai", "xai", "google"],
                family_health={"openai": True, "xai": False, "google": True},
            ),
            (True, "google"),
        )
        self.assertEqual(
            sr.check_independent_reviewer_available(
                author_family="openai", candidate_families=["openai", "xai"],
                family_health={"openai": True, "xai": False},
            ),
            (False, "no_independent_reviewer_available"),
        )

    def test_caller_window_truncation_missing_window_and_cleared_ids(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            td = Path(td_s)
            agile = _FakeAgile([_receipt()])
            ts_in = sr._parse_iso_ts("2026-12-28T05:53:13+00:00")
            assert ts_in is not None

            # Unrelated old sovworks-author BUILD is ignored; query filters caller='sovworks-review' and round window!
            agent_hist = _FakeAgent([
                {"id": "old-build", "caller": "sovworks-author", "target_repo": REPO, "state": "done", "idempotency_key": None, "created_at": 1.0},
            ])
            p_ok = td / "ok.json"
            _seed_54_shape(p_ok)
            res = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, agent=agent_hist, ledger_path=p_ok)
            self.assertTrue(res["released"], res)
            self.assertEqual(agent_hist.queries[0]["caller"], "sovworks-review")
            self.assertEqual(agent_hist.queries[0]["start"], sr._parse_iso_ts(WIN_START))
            self.assertGreaterEqual(agent_hist.queries[0]["end"], sr._parse_iso_ts(WIN_END))

            # Missing round_started_at -> REFUSED without receipt fallback; succeeds WITH receipt round_started_at!
            p_nowin = td / "nowin.json"
            _seed_54_shape(p_nowin, extra={"round_started_at": None})
            r_nw = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, agent=_FakeAgent(), ledger_path=p_nowin)
            self.assertEqual((r_nw["released"], r_nw["reason"]), (False, "round_window_missing"))
            agile_fb = _FakeAgile([_receipt("rel-fb", round_started_at=WIN_START)])
            r_fb = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-fb", agile=agile_fb, agent=_FakeAgent(), ledger_path=p_nowin)
            self.assertTrue(r_fb["released"], r_fb)
            saved_fb = json.loads(p_nowin.read_text(encoding="utf-8"))[TASK_KEY]
            self.assertEqual(saved_fb["seat_release_history"][0]["window_start_source"], "receipt")

            # Late arrival after WIN_END: exact keyed run at WIN_END+5 MUST block; untagged run at WIN_END+5 ignored!
            ts_end = sr._parse_iso_ts(WIN_END)
            assert ts_end is not None
            agent_late_key = _FakeAgent([
                {"id": "late-key", "caller": "sovworks-review", "target_repo": REPO, "state": "running", "idempotency_key": f"review:{REPO}#54:{HEAD}:r1:s0:a1", "created_at": ts_end + 5.0},
            ])
            p_late = td / "late.json"
            _seed_54_shape(p_late)
            r_late = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, agent=agent_late_key, ledger_path=p_late)
            self.assertEqual((r_late["released"], r_late["reason"]), (False, "agent_run_present:late-key:running"))
            agent_late_untag = _FakeAgent([
                {"id": "late-other", "caller": "sovworks-review", "target_repo": REPO, "state": "done", "idempotency_key": None, "created_at": ts_end + 5.0},
            ])
            r_late_u = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, agent=agent_late_untag, ledger_path=p_late)
            self.assertTrue(r_late_u["released"], r_late_u)

            # Truncated metadata response -> REFUSED!
            p_trunc = td / "trunc.json"
            _seed_54_shape(p_trunc)
            r_tr = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, agent=_FakeAgent(complete=False, truncated=True), ledger_path=p_trunc)
            self.assertEqual((r_tr["released"], r_tr["reason"]), (False, "agent_metadata_truncated"))

            # Relevant untagged review run in window -> HELD unless receipt lists cleared_run_ids!
            agent_unc = _FakeAgent([
                {"id": "run-66", "caller": "sovworks-review", "target_repo": REPO, "state": "done", "idempotency_key": None, "created_at": ts_in},
            ])
            p_unc = td / "unc.json"
            _seed_54_shape(p_unc)
            r_unc = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-1", agile=agile, agent=agent_unc, ledger_path=p_unc)
            self.assertEqual((r_unc["released"], r_unc["reason"]), (False, "agent_run_correlation_uncertain:run-66:done"))

            agile_clr = _FakeAgile([_receipt("rel-clr", cleared_run_ids=["run-66"])])
            r_clr = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-clr", agile=agile_clr, agent=agent_unc, ledger_path=p_unc)
            self.assertTrue(r_clr["released"], r_clr)
            saved = json.loads(p_unc.read_text(encoding="utf-8"))[TASK_KEY]
            self.assertEqual(saved["seat_release_history"][0]["cleared_run_ids"], ["run-66"])

            # Keyed exact run CANNOT be bypassed by cleared_run_ids!
            agent_keyed = _FakeAgent([
                {"id": "run-ex", "caller": "sovworks-review", "target_repo": REPO, "state": "running", "idempotency_key": f"review:{REPO}#54:{HEAD}:r1:s0:a1", "created_at": ts_in},
            ])
            p_key = td / "key.json"
            _seed_54_shape(p_key)
            agile_k = _FakeAgile([_receipt("rel-k", cleared_run_ids=["run-ex"])])
            r_key = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-k", agile=agile_k, agent=agent_keyed, ledger_path=p_key)
            self.assertEqual((r_key["released"], r_key["reason"]), (False, "agent_run_present:run-ex:running"))

    def test_release_54_shape_idempotency_generation_and_duplicate_replay(self) -> None:
        with tempfile.TemporaryDirectory() as td_s:
            td = Path(td_s)
            p = td / "l54.json"
            _seed_54_shape(p)
            ts_in = sr._parse_iso_ts("2026-12-28T05:53:13+00:00")
            assert ts_in is not None
            agent = _FakeAgent([
                {"id": "old-503", "caller": "sovworks-review", "target_repo": REPO, "state": "failed", "idempotency_key": f"rev:{PR}:{HEAD[:12]}", "created_at": ts_in},
            ])
            agile = _FakeAgile([_receipt("rel-54")])
            res = sr.release_seat_recovery_hold(
                repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE,
                handoff_id="rel-54", agile=agile, agent=agent, ledger_path=p,
            )
            self.assertTrue(res["ok"] and res["released"], res)
            saved = json.loads(p.read_text(encoding="utf-8"))[TASK_KEY]
            hold, next_round = rv._check_round_preconditions(saved, task_key=TASK_KEY, pr_key=TASK_KEY, head_sha=HEAD, max_rounds=2, base_sha=BASE)
            self.assertIsNone(hold, hold)
            self.assertEqual(next_round, 1)

            # Release generation changes idempotency_key prefix after release!
            binding = {"pr_key": TASK_KEY, "head_sha": HEAD, "round_number": 1}
            self.assertEqual(rd._idem_prefix(binding, 0), f"review:{TASK_KEY}:{HEAD}:r1")
            self.assertEqual(rd._idem_prefix(binding, len(saved["seat_release_history"])), f"review:{TASK_KEY}:{HEAD}:r1:g1")
            self.assertNotEqual(rd._idem_prefix(binding, 0), rd._idem_prefix(binding, 1))

            # Duplicate replay refused; unavailable agent refused!
            self.assertFalse(sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-54", agile=agile, agent=agent, ledger_path=p)["released"])
            p_down = td / "down.json"
            _seed_54_shape(p_down)
            r_down = sr.release_seat_recovery_hold(repo_slug=REPO, pr_number=PR, head_sha=HEAD, base_sha=BASE, handoff_id="rel-54", agile=agile, agent=_FakeAgent(fail=True), ledger_path=p_down)
            self.assertEqual((r_down["released"], r_down["reason"]), (False, "agent_metadata_unavailable"))

    def test_crash_fallback_and_retry_same_replay_exact_select_and_conflict_halts(self) -> None:
        import copy

        class _Crash(BaseException):
            pass

        class _RouterStandin:
            def __init__(self, *, crash_first: bool = False) -> None:
                self.crash_first = crash_first
                self.by_key: dict[str, tuple[str, dict[str, Any]]] = {}
                self.sent: list[dict[str, Any]] = []

            def call_and_wait(self, payload: dict[str, Any], on_call_created: Any = None) -> dict[str, Any]:
                self.sent.append(copy.deepcopy(payload))
                if self.crash_first:
                    self.crash_first = False
                    raise _Crash
                key = str(payload["idempotency_key"])
                digest = rd._payload_sha256(payload)
                if key in self.by_key:
                    prev_sha, prev_run = self.by_key[key]
                    if prev_sha != digest:
                        return {"id": None, "state": "failed", "error": "http_409: idempotency_conflict"}
                    if on_call_created is not None:
                        on_call_created(prev_run["id"])
                    return dict(prev_run)
                fam = str((payload.get("select") or {}).get("family") or "xai")
                run = {"id": f"call-{len(self.by_key) + 1}", "state": "done", "family": fam, "answer": json.dumps({"verdict": "APPROVE", "summary": "ok", "findings": []})}
                self.by_key[key] = (digest, run)
                if on_call_created is not None:
                    on_call_created(run["id"])
                return dict(run)

        cases = (
            ("alias_plus_family", {"alias": "top-review", "family": "xai"}, "initial", {"seat_idx": 0, "status": "new", "attempts": 0, "same_family_retries": 0, "fallback_attempts": 0, "tried_families": []}),
            ("fallback_google_after_xai", {"family": "google", "review_tier": "top"}, "fallback", {"seat_idx": 0, "status": "new", "attempts": 1, "same_family_retries": 0, "fallback_attempts": 0, "primary_family": "xai", "family": "xai", "tried_families": ["xai"]}),
            ("retry_same", {"family": "xai", "review_tier": "top"}, "retry_same", {"seat_idx": 0, "status": "new", "attempts": 1, "same_family_retries": 0, "fallback_attempts": 0, "primary_family": "xai", "family": "xai", "tried_families": ["xai"]}),
        )
        for name, sel, mode, seat in cases:
            with self.subTest(case=name):
                saved: dict[str, Any] = {}
                router = _RouterStandin(crash_first=True)
                try:
                    rd._dispatch_seat_attempt(
                        agent=router, base_payload={"prompt": "P"}, seat_st=seat, sel=sel, mode=mode,  # type: ignore[arg-type]
                        used_families={"openai"}, unavailable_families=set(),
                        persist_fn=lambda *_a, _s=saved, _st=seat: _s.update(copy.deepcopy(_st)),
                        retry_backoff_s=0.0, sleep_fn=lambda _s: None, idempotency_prefix=f"review:{TASK_KEY}:{HEAD}:r1",
                    )
                except _Crash:
                    pass
                bad_saved = copy.deepcopy(saved)
                state, out = rd._recover_or_run_seat(
                    agent=router, base_payload={"prompt": "P"}, seat_idx=0, seat_st=saved,  # type: ignore[arg-type]
                    primary_alias="top-review", used_families={"openai"}, unavailable_families=set(),
                    candidate_families=("xai", "google"), persist_fn=lambda *_a: None,
                    retry_backoff_s=0.0, sleep_fn=lambda _s: None, idempotency_prefix=f"review:{TASK_KEY}:{HEAD}:r1",
                )
                self.assertEqual(state, "completed", (name, out))
                self.assertEqual(router.sent[0], router.sent[1])
                self.assertEqual(len(router.by_key), 1)

                # Same key + altered prompt text MUST enter sticky idempotency_hold WITHOUT sending (including run 2)!
                router_m = _RouterStandin()
                m_state, m_out = rd._recover_or_run_seat(
                    agent=router_m, base_payload={"prompt": "DIFFERENT"}, seat_idx=0, seat_st=bad_saved,  # type: ignore[arg-type]
                    primary_alias="top-review", used_families={"openai"}, unavailable_families=set(),
                    candidate_families=("xai", "google"), persist_fn=lambda *_a: None,
                    retry_backoff_s=0.0, sleep_fn=lambda _s: None, idempotency_prefix=f"review:{TASK_KEY}:{HEAD}:r1",
                )
                self.assertEqual((m_state, bad_saved["status"]), ("idempotency_hold", "idempotency_hold"))
                self.assertEqual(m_out["summary"] if m_out else "", "idempotency_replay_payload_mismatch")
                self.assertEqual(len(router_m.sent), 0)
                m2_state, _m2_out = rd._recover_or_run_seat(
                    agent=router_m, base_payload={"prompt": "DIFFERENT"}, seat_idx=0, seat_st=bad_saved,  # type: ignore[arg-type]
                    primary_alias="top-review", used_families={"openai"}, unavailable_families=set(),
                    candidate_families=("xai", "google"), persist_fn=lambda *_a: None,
                    retry_backoff_s=0.0, sleep_fn=lambda _s: None, idempotency_prefix=f"review:{TASK_KEY}:{HEAD}:r1",
                )
                self.assertEqual((m2_state, len(router_m.sent)), ("idempotency_hold", 0))
                self.assertIn("dispatch_select", bad_saved)
                self.assertIn("dispatch_payload_sha256", bad_saved)

        # Missing dispatch record MUST enter sticky idempotency_hold across two runs (0 calls sent)!
        miss_seat: dict[str, Any] = {"seat_idx": 0, "status": "in_flight", "call_id": None, "attempts": 1, "tried_families": ["xai"]}
        miss_router = _RouterStandin()
        for _ in range(2):
            ms, mout = rd._recover_or_run_seat(
                agent=miss_router, base_payload={"prompt": "P"}, seat_idx=0, seat_st=miss_seat,  # type: ignore[arg-type]
                primary_alias="top-review", used_families={"openai"}, unavailable_families=set(),
                candidate_families=("xai", "google"), persist_fn=lambda *_a: None,
                retry_backoff_s=0.0, sleep_fn=lambda _s: None, idempotency_prefix=f"review:{TASK_KEY}:{HEAD}:r1",
            )
            self.assertEqual((ms, miss_seat["status"], len(miss_router.sent)), ("idempotency_hold", "idempotency_hold", 0))
            self.assertEqual((mout or {}).get("summary"), "idempotency_replay_missing_dispatch_record")

        # Router returning idempotency_conflict MUST enter sticky idempotency_hold across two runs!
        st_c: dict[str, Any] = {"seat_idx": 0, "status": "in_flight", "attempts": 1, "tried_families": ["xai"], "dispatch_select": {"family": "xai"}, "dispatch_payload_sha256": "abc"}
        c_st, c_out, c_kind = rd._record_seat_call_result(st_c, {"id": None, "state": "failed", "error": "http_409: idempotency_conflict"}, "xai", {"openai"}, set(), lambda *_a: None)
        self.assertEqual((c_st, c_kind, st_c["status"]), ("idempotency_hold", "idempotency_conflict", "idempotency_hold"))
        self.assertIn("idempotency_conflict", (c_out or {}).get("summary", ""))
        c_router = _RouterStandin()
        c2_st, _c2_out = rd._recover_or_run_seat(
            agent=c_router, base_payload={"prompt": "P"}, seat_idx=0, seat_st=st_c,  # type: ignore[arg-type]
            primary_alias="top-review", used_families={"openai"}, unavailable_families=set(),
            candidate_families=("xai", "google"), persist_fn=lambda *_a: None,
            retry_backoff_s=0.0, sleep_fn=lambda _s: None, idempotency_prefix=f"review:{TASK_KEY}:{HEAD}:r1",
        )
        self.assertEqual((c2_st, len(c_router.sent)), ("idempotency_hold", 0))

        # _handle_seat_recovery_outcome MUST escalate idempotency_hold persistently and preserve seat_recovery!
        with tempfile.TemporaryDirectory() as td_s:
            lf = Path(td_s) / "esc.json"
            sr_cur = {"binding": {"pr_key": TASK_KEY}, "seats": {"0": dict(st_c)}}
            lf.write_text(json.dumps({TASK_KEY: {"status": "in_progress", "seat_recovery": sr_cur}}), encoding="utf-8")
            esc = rd._handle_seat_recovery_outcome(
                "idempotency_hold", ledger_file=lf, task_key=TASK_KEY, pr_key=TASK_KEY, prev={},
                full_repo=REPO, pr_number=PR, head_sha=HEAD, prior_sha=None, round_number=1, max_rounds=2,
                clean_author="openai", seats=[c_out] if c_out else [], pending_ids=[],
            )
            self.assertIsNotNone(esc)
            assert esc is not None
            self.assertTrue(esc["stop_automatic_calls"])
            self.assertFalse(esc["retryable"])
            saved_esc = json.loads(lf.read_text(encoding="utf-8"))[TASK_KEY]
            self.assertEqual(saved_esc["status"], "awaiting_architect_decision")
            self.assertEqual(saved_esc["seat_recovery"]["seats"]["0"]["dispatch_select"], {"family": "xai"})
            self.assertEqual(saved_esc["seat_recovery"]["seats"]["0"]["dispatch_payload_sha256"], "abc")


if __name__ == "__main__":
    unittest.main()
