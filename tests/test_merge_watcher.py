import contextlib
import io
import json
import re
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from sov_qa.merge_watcher import DEFAULT_HOLD_PATH
from sov_qa.merge_watcher import KNOWN_BLOCKED_REASONS
from sov_qa.merge_watcher import MergeWatcherError
from sov_qa.merge_watcher import extract_approvals_from_check_runs
from sov_qa.merge_watcher import load_watcher_state
from sov_qa.merge_watcher import reconcile_merge_queue
from sov_qa.merge_watcher import save_watcher_state
from sov_qa.merge_watcher import main
from sov_qa.merge_job import compute_action_digest
from sov_qa.merge_job import run_merge_job
from sov_qa.pr_picker import AUTO_LABEL
from sov_qa.pr_picker import REVIEW_APP_ID
from sov_qa.pr_picker import REVIEW_CHECK_NAME

OWNER = "sovereignworks"
REPO = "widgets"
FULL_REPO = "sovereignworks/widgets"
PR = 7
HEAD_SHA = "a" * 40
OTHER_SHA = "b" * 40
MERGE_SHA = "c" * 40
CALL_META = "1" * 32
CALL_GOOGLE = "2" * 32
TOKEN = "gh-test-token"
NOW = datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


class FakeResponse:
    def __init__(self, code, body, headers=None):
        self._code = code
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.headers = dict(headers or {})
        self._pos = 0

    def getcode(self):
        return self._code

    def read(self, n=-1):
        if n is None or n < 0:
            chunk = self._body[self._pos:]
            self._pos = len(self._body)
            return chunk
        chunk = self._body[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk

    def close(self):
        return None


class FakeGitHubOpener:
    def __init__(self, prs=None, details=None, files=None, check_runs=None, etag='"v1"'):
        self.prs = list(prs or [])
        self.details = dict(details or {})
        self.files = dict(files or {})
        self.check_runs = dict(check_runs or {})
        self.etag = etag
        self.requests = []

    def open(self, request, timeout=None):
        url = request.full_url if hasattr(request, "full_url") else request.get_full_url()
        method = request.get_method() if hasattr(request, "get_method") else "GET"
        headers = {}
        if hasattr(request, "header_items"):
            headers = {str(k).casefold(): v for k, v in request.header_items()}
        self.requests.append({"url": url, "method": method, "headers": headers, "timeout": timeout})
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(url)
        path = parsed.path
        if re.fullmatch(r"/repos/[^/]+/[^/]+/pulls", path):
            if headers.get("if-none-match") == self.etag:
                return FakeResponse(304, b"", {"ETag": self.etag})
            return FakeResponse(200, self.prs, {"ETag": self.etag})
        match = re.fullmatch(r"/repos/[^/]+/[^/]+/pulls/(\d+)", path)
        if match:
            return FakeResponse(200, self.details[int(match.group(1))])
        match = re.fullmatch(r"/repos/[^/]+/[^/]+/pulls/(\d+)/files", path)
        if match:
            return FakeResponse(200, [{"filename": name} for name in self.files[int(match.group(1))]])
        match = re.fullmatch(r"/repos/[^/]+/[^/]+/commits/([0-9a-fA-F]+)/check-runs", path)
        if match:
            runs = list(self.check_runs.get(match.group(1), []))
            return FakeResponse(200, {"total_count": len(runs), "check_runs": runs})
        if path.endswith("/status"):
            return FakeResponse(200, {"state": "success", "statuses": []})
        return FakeResponse(404, {"message": "not found"})


class FakeBrokerFetcher:
    def __init__(self, records):
        self.records = dict(records)
        self.calls = []

    def __call__(self, call_id):
        self.calls.append(call_id)
        return dict(self.records[call_id])


class FakeMergeRunner:
    def __init__(self, merge_sha=MERGE_SHA, returncode=0, stdout=None):
        self.calls = []
        self.merge_sha = merge_sha
        self.returncode = returncode
        self.stdout = merge_sha + "\n" if stdout is None else stdout

    def __call__(self, cmd, timeout=None):
        self.calls.append(list(cmd))
        return subprocess.CompletedProcess(list(cmd), self.returncode, self.stdout, "")


def make_summary(head_sha, verdict, family, call_id, author):
    lines = []
    lines.append(f"head_sha: {head_sha}")
    lines.append(f"verdict: {verdict}")
    lines.append(f"reviewer_family: {family}")
    lines.append(f"reviewer_call_id: {call_id}")
    lines.append(f"author_family: {author}")
    lines.append("")
    lines.append("review body")
    return "\n".join(lines)


def make_run(family="meta", call_id=CALL_META, verdict="APPROVE", author="anthropic", started="2024-01-01T00:00:00Z", check_id=1, app_id=None, head_sha=HEAD_SHA, status="completed", conclusion="success", name=None):
    return {
        "id": check_id,
        "name": REVIEW_CHECK_NAME if name is None else name,
        "app": {"id": REVIEW_APP_ID if app_id is None else app_id},
        "head_sha": head_sha,
        "status": status,
        "conclusion": conclusion,
        "started_at": started,
        "output": {"summary": make_summary(head_sha, verdict, family, call_id, author)},
    }


def make_pr(files_changed=2):
    return {
        "number": PR,
        "state": "open",
        "draft": False,
        "mergeable": True,
        "mergeable_state": "clean",
        "title": "Add feature",
        "head": {"sha": HEAD_SHA, "ref": "feature"},
        "base": {"ref": "main", "sha": OTHER_SHA},
        "changed_files": files_changed,
        "labels": [{"name": AUTO_LABEL}],
        "user": {"login": "dev"},
    }


def ci_run(name, check_id):
    return {"id": check_id, "name": name, "app": {"id": 123}, "head_sha": HEAD_SHA, "status": "completed", "conclusion": "success", "started_at": "2024-01-01T00:00:00Z", "output": {"summary": "", "text": ""}}


def approval_runs():
    return [
        make_run("meta", CALL_META, check_id=11, started="2024-01-01T01:00:00Z"),
        make_run("google", CALL_GOOGLE, check_id=12, started="2024-01-01T02:00:00Z"),
        ci_run("ci", 21),
        ci_run("test", 22),
    ]


def broker_records():
    records = {}
    for call_id, family in ((CALL_META, "meta"), (CALL_GOOGLE, "google")):
        records[call_id] = {"ok": True, "state": "done", "review_tier": "top", "target_repo": FULL_REPO, "head_sha": HEAD_SHA, "verdict": "APPROVE", "family": family, "call_id": call_id}
    return records


def build_opener(files=None):
    pr = make_pr(files_changed=len(files or ["src/app.py"]))
    runs = approval_runs()
    return FakeGitHubOpener(prs=[pr], details={PR: pr}, files={PR: list(files or ["src/app.py"])}, check_runs={HEAD_SHA: runs})


def call_reconcile(opener, state_path, **overrides):
    kwargs = {
        "state_path": Path(state_path),
        "policy": {"allowed_repos": [FULL_REPO], "protected_paths": [".github/", ".sov-qa/", "packs/"], "standing_rules": [], "required_checks": ["ci"]},
        "github_token": TOKEN,
        "broker_fetch_fn": FakeBrokerFetcher(broker_records()),
        "opener": opener,
        "now": NOW,
    }
    kwargs.update(overrides)
    return reconcile_merge_queue(OWNER, [REPO], **kwargs)


def make_human_approval(head_sha=HEAD_SHA):
    digest = compute_action_digest(FULL_REPO, PR, head_sha, [".github/workflows/ci.yml", "tests/test_ci.py"])
    if isinstance(digest, bytes):
        digest = digest.decode()
    return {"action_digest": str(digest), "digest": str(digest), "head_sha": head_sha, "target_repo": FULL_REPO, "repo": FULL_REPO, "pr": PR, "number": PR, "approved": True, "verdict": "APPROVE", "approver": "human-reviewer", "approved_by": "human-reviewer", "family": "human", "actor": "mark", "quote": "merge approved", "expires_at": "2099-01-01T00:00:00Z"}


class MergeWatcherTests(unittest.TestCase):
    def test_extract_approvals_from_check_runs(self):
        check_sha_mismatch = make_run("meta", "8" * 32, check_id=41, started="2024-01-01T05:00:00Z", head_sha=OTHER_SHA)
        check_sha_mismatch["output"] = {"summary": make_summary(HEAD_SHA, "APPROVE", "meta", "8" * 32, "anthropic")}
        summary_sha_mismatch = make_run("google", "9" * 32, check_id=42, started="2024-01-01T06:00:00Z", head_sha=HEAD_SHA)
        summary_sha_mismatch["output"] = {"summary": make_summary(OTHER_SHA, "APPROVE", "google", "9" * 32, "anthropic")}
        runs = [
            make_run("meta", CALL_META, check_id=1, started="2024-01-01T01:00:00Z"),
            make_run("google", CALL_GOOGLE, check_id=2, started="2024-01-01T02:00:00Z"),
            make_run("apple", "3" * 32, check_id=3, app_id=999),
            make_run("apple", "4" * 32, check_id=4, head_sha=OTHER_SHA),
            make_run("apple", "5" * 32, check_id=5, status="in_progress", conclusion="success"),
            make_run("apple", "6" * 32, check_id=6, conclusion="failure"),
            make_run("anthropic", "7" * 32, check_id=7),
            make_run("apple", "not-hex", check_id=8),
            check_sha_mismatch,
            summary_sha_mismatch,
        ]
        result = extract_approvals_from_check_runs(runs, head_sha=HEAD_SHA)
        self.assertEqual([entry["family"] for entry in result], ["google", "meta"])
        self.assertEqual([entry["call_id"] for entry in result], [CALL_GOOGLE, CALL_META])
        self.assertTrue(all(entry["verdict"] == "APPROVE" for entry in result))
        self.assertTrue(all(entry["head_sha"] == HEAD_SHA for entry in result))
        self.assertTrue(all(entry["author_family"] == "anthropic" for entry in result))
        disagree = [
            make_run("meta", CALL_META, author="anthropic", check_id=1),
            make_run("google", CALL_GOOGLE, author="openai", check_id=2),
        ]
        self.assertEqual(extract_approvals_from_check_runs(disagree, head_sha=HEAD_SHA), [])
        superseded = [
            make_run("meta", CALL_META, verdict="APPROVE", check_id=20, started="2024-01-01T03:00:00Z"),
            make_run("meta", CALL_META, verdict="REWORK", check_id=99, started="2024-01-01T01:00:00Z"),
            make_run("google", CALL_GOOGLE, verdict="REWORK", check_id=30, started="2024-01-01T04:00:00Z"),
            make_run("google", CALL_GOOGLE, verdict="APPROVE", check_id=98, started="2024-01-01T01:00:00Z"),
        ]
        latest = extract_approvals_from_check_runs(superseded, head_sha=HEAD_SHA)
        self.assertEqual([entry["family"] for entry in latest], ["meta"])

    def test_reconcile_happy_path_merges_via_merge_job_and_skips_repeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            opener = build_opener()
            broker = FakeBrokerFetcher(broker_records())
            runner = FakeMergeRunner()
            triage_calls = []
            spy_calls = []

            def spy(**kwargs):
                spy_calls.append(kwargs)
                self.assertIs(kwargs["merge_runner"], runner)
                return run_merge_job(**kwargs)

            first = call_reconcile(opener, state_path, broker_fetch_fn=broker, merge_runner=runner, merge_job_fn=spy, triage_fn=lambda case: triage_calls.append(case))
            self.assertTrue(first["ok"])
            self.assertFalse(first["held"])
            self.assertEqual(len(first["merged"]), 1)
            self.assertEqual(first["merged"][0]["merge_sha"], MERGE_SHA)
            self.assertEqual(first["merged"][0]["pr"], PR)
            self.assertEqual(first["merged"][0]["head_sha"], HEAD_SHA)
            self.assertEqual(len(spy_calls), 1)
            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(runner.calls[0], ["sudo", "-n", "-u", "sovworks-merge", "/usr/local/sbin/sovworks-merge", REPO, str(PR), HEAD_SHA])
            self.assertEqual(triage_calls, [])
            self.assertEqual(set(broker.calls), {CALL_META, CALL_GOOGLE})
            self.assertTrue(state_path.exists())
            saved = load_watcher_state(state_path)
            key = f"{REPO}#{PR}@{HEAD_SHA}"
            self.assertEqual(saved["processed"][key]["status"], "merged")
            self.assertEqual(saved["processed"][key]["merge_sha"], MERGE_SHA)
            opener.etag = "etag-v2"
            second = call_reconcile(opener, state_path, broker_fetch_fn=broker, merge_runner=runner, merge_job_fn=spy, triage_fn=lambda case: triage_calls.append(case))
            self.assertTrue(second["ok"])
            self.assertEqual(second["not_modified"], 0)
            self.assertEqual(second["merged"], [])
            self.assertEqual(len(spy_calls), 1)
            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(triage_calls, [])
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            opener = build_opener()
            broker = FakeBrokerFetcher(broker_records())
            runner = FakeMergeRunner(returncode=5, stdout=MERGE_SHA + "\n")
            triage_calls = []
            spy_calls = []

            def spy_revoke(**kwargs):
                spy_calls.append(kwargs)
                self.assertIs(kwargs["merge_runner"], runner)
                result = run_merge_job(**kwargs)
                self.assertIs(result["merged"], True)
                self.assertIs(result["revoke_failed"], True)
                self.assertEqual(result["merge_sha"], MERGE_SHA)
                return result

            call_reconcile(opener, state_path, broker_fetch_fn=broker, merge_runner=runner, merge_job_fn=spy_revoke, triage_fn=lambda case: triage_calls.append(case))
            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(len(spy_calls), 1)
            saved = load_watcher_state(state_path)
            key = f"{REPO}#{PR}@{HEAD_SHA}"
            self.assertEqual(saved["processed"][key]["status"], "merged")
            opener.etag = "etag-v2"
            second = call_reconcile(opener, state_path, broker_fetch_fn=broker, merge_runner=runner, merge_job_fn=spy_revoke, triage_fn=lambda case: triage_calls.append(case))
            self.assertEqual(second["not_modified"], 0)
            self.assertEqual(len(spy_calls), 1)
            self.assertEqual(len(runner.calls), 1)

    def test_hold_file_blocks_all_reconciliation(self):
        with tempfile.TemporaryDirectory() as tmp:
            hold = Path(tmp) / "HOLD"
            hold.write_text("hold\n", encoding="utf-8")
            opener = build_opener()
            runner = FakeMergeRunner()
            triage_calls = []
            job_calls = []

            def stub_job(**kwargs):
                job_calls.append(kwargs)
                return {"merged": True, "merge_sha": MERGE_SHA}

            result = call_reconcile(opener, Path(tmp) / "state.json", hold_path=hold, merge_runner=runner, merge_job_fn=stub_job, triage_fn=lambda case: triage_calls.append(case))
            self.assertTrue(result["ok"])
            self.assertTrue(result["held"])
            self.assertEqual(result["merged"], [])
            self.assertEqual(result["hold_path"], str(hold))
            self.assertEqual(opener.requests, [])
            self.assertEqual(runner.calls, [])
            self.assertEqual(triage_calls, [])
            self.assertEqual(job_calls, [])
            self.assertTrue(DEFAULT_HOLD_PATH.name == "HOLD")

    def test_dry_run_does_not_merge_or_persist_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            opener = build_opener()
            runner = FakeMergeRunner()
            triage_calls = []
            spy_calls = []

            def spy_merge_job(**kwargs):
                spy_calls.append(dict(kwargs))
                return run_merge_job(**kwargs)

            result = call_reconcile(opener, state_path, dry_run=True, merge_runner=runner, merge_job_fn=spy_merge_job, triage_fn=lambda case: triage_calls.append(case))
            self.assertTrue(result["dry_run"])
            self.assertEqual(len(result["would_merge"]), 1)
            self.assertEqual(result["merged"], [])
            self.assertEqual(len(spy_calls), 1)
            self.assertIs(spy_calls[0]["dry_run"], True)
            self.assertIs(spy_calls[0]["merge_runner"], runner)
            self.assertEqual(runner.calls, [])
            self.assertEqual(triage_calls, [])
            self.assertFalse(state_path.exists())
            blocked_state_path = Path(tmp) / "blocked-state.json"
            before_bytes = json.dumps({"etags": {}, "processed": {}, "escalations": {}}, sort_keys=True).encode() + b"\n"
            blocked_state_path.write_bytes(before_bytes)
            blocked_opener = build_opener(files=[".github/workflows/ci.yml", "tests/test_ci.py"])
            blocked_runner = FakeMergeRunner()
            blocked_triage_calls = []
            blocked_spy_calls = []

            def blocked_spy_merge_job(**kwargs):
                blocked_spy_calls.append(dict(kwargs))
                return run_merge_job(**kwargs)

            blocked = call_reconcile(blocked_opener, blocked_state_path, dry_run=True, merge_runner=blocked_runner, merge_job_fn=blocked_spy_merge_job, approval_lookup_fn=lambda repo, pr, sha: None, triage_fn=lambda case: blocked_triage_calls.append(case))
            self.assertTrue(blocked["dry_run"])
            self.assertEqual(len(blocked["blocked"]), 1)
            self.assertEqual(blocked["blocked"][0]["blocked_reason"], "protected_path_requires_approval")
            self.assertEqual(blocked["merged"], [])
            self.assertEqual(len(blocked_spy_calls), 1)
            self.assertIs(blocked_spy_calls[0]["dry_run"], True)
            self.assertIs(blocked_spy_calls[0]["merge_runner"], blocked_runner)
            self.assertEqual(blocked_runner.calls, [])
            self.assertEqual(blocked_triage_calls, [])
            self.assertEqual(blocked_state_path.read_bytes(), before_bytes)

    def test_known_blocked_reason_does_not_call_ai_triage_until_max_attempts(self):
        self.assertIn("protected_path_requires_approval", KNOWN_BLOCKED_REASONS)
        self.assertIn("merge_helper_refused", KNOWN_BLOCKED_REASONS)
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            triage_calls = []
            empty_opener = FakeGitHubOpener(prs=[], details={}, files={}, check_runs={}, etag="etag-cached")
            first_empty = call_reconcile(empty_opener, state_path, triage_fn=lambda case: triage_calls.append(dict(case)))
            self.assertEqual(first_empty["not_modified"], 0)
            self.assertEqual(load_watcher_state(state_path)["etags"][REPO], "etag-cached")
            before_empty_requests = len(empty_opener.requests)
            second_empty = call_reconcile(empty_opener, state_path, triage_fn=lambda case: triage_calls.append(dict(case)))
            self.assertEqual(second_empty["not_modified"], 1)
            empty_pull_requests = [entry for entry in empty_opener.requests[before_empty_requests:] if re.search(r"/pulls(\?|$)", entry["url"])]
            self.assertEqual(len(empty_pull_requests), 1)
            self.assertEqual(empty_pull_requests[0]["method"], "GET")
            self.assertEqual(empty_pull_requests[0]["headers"].get("if-none-match"), "etag-cached")
            self.assertEqual(load_watcher_state(state_path)["etags"][REPO], "etag-cached")
            self.assertEqual(triage_calls, [])
            opener = build_opener()
            opener.etag = "etag-blocked"

            def stub_job(**kwargs):
                return {"merged": False, "blocked_reason": "protected_path_requires_approval"}

            self.assertEqual(load_watcher_state(state_path)["etags"][REPO], "etag-cached")
            first_blocked = call_reconcile(opener, state_path, merge_job_fn=stub_job, triage_fn=lambda case: triage_calls.append(dict(case)), max_attempts_before_escalate=3)
            self.assertEqual(first_blocked["not_modified"], 0)
            self.assertEqual(len(triage_calls), 0)
            self.assertEqual(first_blocked["blocked"][0]["attempts"], 1)
            self.assertFalse(first_blocked["blocked"][0]["escalated"])
            st = load_watcher_state(state_path)
            st["etags"][REPO] = opener.etag
            save_watcher_state(state_path, st)
            self.assertEqual(load_watcher_state(state_path)["etags"][REPO], "etag-blocked")
            self.assertEqual(load_watcher_state(state_path)["etags"][REPO], opener.etag)
            before_second = len(opener.requests)
            second_blocked = call_reconcile(opener, state_path, merge_job_fn=stub_job, triage_fn=lambda case: triage_calls.append(dict(case)), max_attempts_before_escalate=3)
            self.assertEqual(second_blocked["not_modified"], 0)
            second_pull_requests = [entry for entry in opener.requests[before_second:] if re.search(r"/pulls(\?|$)", entry["url"])]
            self.assertEqual(len(second_pull_requests), 1)
            self.assertEqual(second_pull_requests[0]["method"], "GET")
            self.assertNotIn("if-none-match", second_pull_requests[0]["headers"])
            self.assertNotEqual(second_pull_requests[0]["headers"].get("if-none-match"), opener.etag)
            self.assertEqual(len(triage_calls), 0)
            self.assertEqual(second_blocked["blocked"][0]["attempts"], 2)
            self.assertFalse(second_blocked["blocked"][0]["escalated"])
            before_third = len(opener.requests)
            third_blocked = call_reconcile(opener, state_path, merge_job_fn=stub_job, triage_fn=lambda case: triage_calls.append(dict(case)), max_attempts_before_escalate=3)
            self.assertEqual(third_blocked["not_modified"], 0)
            third_pull_requests = [entry for entry in opener.requests[before_third:] if re.search(r"/pulls(\?|$)", entry["url"])]
            self.assertEqual(len(third_pull_requests), 1)
            self.assertEqual(third_pull_requests[0]["method"], "GET")
            self.assertNotIn("if-none-match", third_pull_requests[0]["headers"])
            self.assertNotEqual(third_pull_requests[0]["headers"].get("if-none-match"), opener.etag)
            self.assertEqual(len(triage_calls), 1)
            self.assertEqual(third_blocked["blocked"][0]["attempts"], 3)
            self.assertTrue(third_blocked["blocked"][0]["escalated"])
            before_fourth = len(opener.requests)
            fourth_blocked = call_reconcile(opener, state_path, merge_job_fn=stub_job, triage_fn=lambda case: triage_calls.append(dict(case)), max_attempts_before_escalate=3)
            self.assertEqual(fourth_blocked["not_modified"], 0)
            fourth_pull_requests = [entry for entry in opener.requests[before_fourth:] if re.search(r"/pulls(\?|$)", entry["url"])]
            self.assertEqual(len(fourth_pull_requests), 1)
            self.assertEqual(fourth_pull_requests[0]["method"], "GET")
            self.assertNotIn("if-none-match", fourth_pull_requests[0]["headers"])
            self.assertNotEqual(fourth_pull_requests[0]["headers"].get("if-none-match"), opener.etag)
            self.assertEqual(len(triage_calls), 1)
            self.assertEqual(fourth_blocked["blocked"][0]["attempts"], 4)
            saved = load_watcher_state(state_path)
            self.assertEqual(len(saved["escalations"]), 1)

    def test_unseen_failure_escalates_immediately_once(self):
        scenarios = [
            ({"merged": False, "blocked_reason": "unexpected_weird_gate_xyz"}, "unexpected_weird_gate_xyz"),
            (RuntimeError("boom"), "merge_job_exception"),
        ]
        for outcome, expected_reason in scenarios:
            with tempfile.TemporaryDirectory() as tmp:
                state_path = Path(tmp) / "state.json"
                opener = build_opener()
                triage_calls = []

                def stub_job(**kwargs):
                    if isinstance(outcome, Exception):
                        raise outcome
                    return dict(outcome)

                first = call_reconcile(opener, state_path, merge_job_fn=stub_job, triage_fn=lambda case: triage_calls.append(dict(case)))
                self.assertEqual(len(first["blocked"]), 1)
                self.assertEqual(first["blocked"][0]["blocked_reason"], expected_reason)
                self.assertTrue(first["blocked"][0]["unseen"])
                self.assertTrue(first["blocked"][0]["escalated"])
                self.assertEqual(len(triage_calls), 1)
                self.assertNotIn(TOKEN, json.dumps(triage_calls[0]))
                opener.etag = '"v99"'
                second = call_reconcile(opener, state_path, merge_job_fn=stub_job, triage_fn=lambda case: triage_calls.append(dict(case)))
                self.assertEqual(len(triage_calls), 1)
                self.assertEqual(second["blocked"][0]["blocked_reason"], expected_reason)

    def test_protected_path_merges_when_approval_lookup_provides_sha_bound_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            files = [".github/workflows/ci.yml", "tests/test_ci.py"]
            opener = build_opener(files=files)
            runner = FakeMergeRunner()
            triage_calls = []
            lookup_calls = []

            def make_lookup(return_value):
                def lookup(repo, pr, sha):
                    lookup_calls.append((repo, pr, sha))
                    return return_value
                return lookup

            blocked = call_reconcile(opener, state_path, merge_runner=runner, approval_lookup_fn=make_lookup(None), triage_fn=lambda case: triage_calls.append(case))
            self.assertEqual(len(blocked["blocked"]), 1)
            self.assertEqual(blocked["blocked"][0]["blocked_reason"], "protected_path_requires_approval")
            self.assertEqual(runner.calls, [])
            self.assertEqual(triage_calls, [])
            self.assertTrue(lookup_calls)
            self.assertTrue(all(call == (FULL_REPO, PR, HEAD_SHA) for call in lookup_calls))
            lookup_calls.clear()
            stale_approval = make_human_approval(OTHER_SHA)
            opener.etag = '"v77"'
            stale = call_reconcile(opener, state_path, merge_runner=runner, approval_lookup_fn=make_lookup(stale_approval), triage_fn=lambda case: triage_calls.append(case))
            self.assertEqual(len(stale["blocked"]), 1)
            self.assertEqual(stale["blocked"][0]["blocked_reason"], "protected_path_requires_approval")
            self.assertEqual(stale["merged"], [])
            self.assertEqual(runner.calls, [])
            self.assertEqual(triage_calls, [])
            self.assertTrue(lookup_calls)
            self.assertTrue(all(call == (FULL_REPO, PR, HEAD_SHA) for call in lookup_calls))
            lookup_calls.clear()
            approval = make_human_approval(HEAD_SHA)
            opener.etag = '"v78"'
            merged = call_reconcile(opener, state_path, merge_runner=runner, approval_lookup_fn=make_lookup(approval), triage_fn=lambda case: triage_calls.append(case))
            self.assertEqual(len(merged["merged"]), 1)
            self.assertEqual(merged["merged"][0]["merge_sha"], MERGE_SHA)
            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(triage_calls, [])
            self.assertTrue(lookup_calls)
            self.assertTrue(all(call == (FULL_REPO, PR, HEAD_SHA) for call in lookup_calls))

    def test_forbidden_repo_and_corrupt_state_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            opener_forbidden = build_opener()
            broker_forbidden = FakeBrokerFetcher(broker_records())
            runner_forbidden = FakeMergeRunner()
            triage_forbidden = []
            with self.assertRaises(MergeWatcherError) as caught:
                reconcile_merge_queue(OWNER, ["gateway-checks"], state_path=state_path, policy={"allowed_repos": ["sovereignworks/gateway-checks"], "protected_paths": [], "standing_rules": []}, github_token=TOKEN, broker_fetch_fn=broker_forbidden, opener=opener_forbidden, merge_runner=runner_forbidden, triage_fn=lambda case: triage_forbidden.append(case), now=NOW)
            self.assertEqual(caught.exception.code, "forbidden_repo")
            self.assertEqual(opener_forbidden.requests, [])
            self.assertEqual(broker_forbidden.calls, [])
            self.assertEqual(runner_forbidden.calls, [])
            self.assertEqual(triage_forbidden, [])
            state_path.write_text("{not valid json", encoding="utf-8")
            opener_corrupt = build_opener()
            broker_corrupt = FakeBrokerFetcher(broker_records())
            runner_corrupt = FakeMergeRunner()
            triage_corrupt = []
            with self.assertRaises(MergeWatcherError) as caught2:
                call_reconcile(opener_corrupt, state_path, broker_fetch_fn=broker_corrupt, merge_runner=runner_corrupt, triage_fn=lambda case: triage_corrupt.append(case))
            self.assertEqual(caught2.exception.code, "watcher_state_read_failed")
            self.assertEqual(opener_corrupt.requests, [])
            self.assertEqual(broker_corrupt.calls, [])
            self.assertEqual(runner_corrupt.calls, [])
            self.assertEqual(triage_corrupt, [])
            empty = load_watcher_state(Path(tmp) / "missing.json")
            self.assertEqual(empty, {"etags": {}, "processed": {}, "escalations": {}})
            target = Path(tmp) / "saved.json"
            save_watcher_state(target, {"etags": {}, "processed": {}, "escalations": {}})
            self.assertEqual(load_watcher_state(target), {"etags": {}, "processed": {}, "escalations": {}})

    def test_cli_main_dry_run_and_hold(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            token_file = root / "token.txt"
            token_file.write_text("broker-token\n", encoding="utf-8")
            policy_file = root / "policy.json"
            policy_file.write_text("{}", encoding="utf-8")
            state_path = root / "state.json"
            hold = root / "HOLD"
            hold.write_text("hold\n", encoding="utf-8")
            argv = ["--owner", OWNER, "--repo", REPO, "--state-path", str(state_path), "--policy", str(policy_file), "--sov-agent-token-file", str(token_file), "--hold-path", str(hold), "--broker-url", "http://127.0.0.1:18790", "--dry-run"]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(argv)
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["held"])
            self.assertNotIn(TOKEN, out.getvalue())
            self.assertNotIn("broker-token", out.getvalue())
            captured = {}

            def fake_reconcile(owner, repos, **kwargs):
                captured["owner"] = owner
                captured["repos"] = list(repos)
                captured["kwargs"] = kwargs
                return {"ok": True, "held": False, "dry_run": kwargs.get("dry_run", False), "repos_checked": 1, "not_modified": 0, "candidates_found": 0, "merged": [], "would_merge": [], "blocked": [], "escalated": []}

            import sov_qa.merge_watcher as watcher_module
            mocked = mock.Mock(side_effect=fake_reconcile)
            argv2 = ["--owner", OWNER, "--repo", REPO, "--state-path", str(state_path), "--policy", str(policy_file), "--sov-agent-token-file", str(token_file), "--hold-path", str(root / "NO_HOLD"), "--broker-url", "http://127.0.0.1:18790", "--dry-run"]
            out2 = io.StringIO()
            stack = contextlib.ExitStack()
            stack.enter_context(mock.patch.object(watcher_module, "reconcile_merge_queue", mocked))
            if hasattr(watcher_module, "scoped_read_token"):
                @contextlib.contextmanager
                def fake_scoped(*args, **kwargs):
                    yield "broker-token"
                stack.enter_context(mock.patch.object(watcher_module, "scoped_read_token", fake_scoped))
            with stack:
                with contextlib.redirect_stdout(out2):
                    code2 = main(argv2)
            self.assertEqual(code2, 0)
            payload2 = json.loads(out2.getvalue())
            self.assertTrue(payload2["ok"])
            self.assertFalse(payload2["held"])
            self.assertEqual(captured["owner"], OWNER)
            self.assertEqual(captured["repos"], [REPO])
            self.assertIs(mocked.call_args.kwargs["dry_run"], True)
            self.assertNotIn("broker-token", out2.getvalue())


class MergeWatcherHttpTests(unittest.TestCase):
    def _make_server(self, mode, meta_id=CALL_META, google_id=CALL_GOOGLE):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        requests = []
        records = {
            f"/v1/calls/{meta_id}/attestation": {
                "created_at": 1796504227.9496222,
                "family": "meta",
                "id": meta_id,
                "lane_key": "muse/muse-sub/muse-wonder-1.0",
                "ok": True,
                "review_tier": "top",
                "state": "done",
            },
            f"/v1/calls/{google_id}/attestation": {
                "created_at": 1796563005.789612,
                "family": "google",
                "id": google_id,
                "lane_key": "agy/google-sub/gemini-4-neon-high",
                "ok": True,
                "review_tier": "top",
                "state": "done",
            },
        }

        meta_row_path = f"/v1/calls/{meta_id}"
        for call_id, verdict in ((meta_id, "GO"), (google_id, "APPROVE")):
            review = {
                "schema_version": 1,
                "repo": REPO,
                "pr": PR,
                "head_sha": HEAD_SHA,
                "verdict": verdict,
            }
            if call_id == meta_id:
                if mode == "same_caller_rework":
                    review["verdict"] = "REWORK"
                elif mode == "wrong_repo":
                    review["repo"] = "other-repo"
                elif mode == "wrong_head_sha":
                    review["head_sha"] = OTHER_SHA
            row = {
                "id": call_id,
                "state": "done",
                "suspected_secret": False,
                "answer": json.dumps(review),
            }
            records[f"/v1/calls/{call_id}"] = row

        meta_row = records[meta_row_path]
        if mode == "non_json_answer":
            meta_row["answer"] = "Looks good"
        elif mode == "suspected_secret":
            meta_row["suspected_secret"] = True
        elif mode == "wrong_id":
            meta_row["id"] = "0" * 32
        elif mode == "wrong_family":
            records[f"{meta_row_path}/attestation"]["family"] = "openai"

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                if self.path not in records or (mode == "row_404" and self.path == meta_row_path):
                    self.send_error(404)
                    return
                if mode == "500":
                    self.send_error(500)
                    return
                payload = [] if mode == "list" else records[self.path]
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}", requests

    def _write_policy(self, directory):
        import json
        from pathlib import Path

        policy_path = Path(directory) / "policy.json"
        policy_path.write_text(json.dumps({
            "allowed_repos": [FULL_REPO],
            "protected_paths": [".github/", ".sov-qa/", "packs/"],
            "standing_rules": [],
            "required_checks": ["ci"],
        }), encoding="utf-8")
        return policy_path

    def _run_cli(self, policy_path, state_path, broker_url, opener, runner):
        import contextlib
        import io
        from unittest.mock import patch

        from sov_qa import merge_watcher as watcher_module

        token_path = state_path.parent / "agent-token"
        token_path.write_text("test-agent-token\n", encoding="utf-8")
        hold_path = state_path.parent / "NO_HOLD"

        orig_reconcile = watcher_module.reconcile_merge_queue
        results = []

        def reconcile(*args, **kwargs):
            kwargs.update(opener=opener, merge_runner=runner, now=NOW)
            result = orig_reconcile(*args, **kwargs)
            results.append(result)
            return result

        def scoped_read_token(cmd=None):
            self.assertIsNone(cmd)
            return contextlib.nullcontext("test-github-token")

        with patch.object(watcher_module, "reconcile_merge_queue", side_effect=reconcile), \
                patch.object(watcher_module, "scoped_read_token", side_effect=scoped_read_token):
            with contextlib.redirect_stdout(io.StringIO()):
                watcher_module.main([
                    "--owner", OWNER,
                    "--repo", REPO,
                    "--state-path", str(state_path),
                    "--policy", str(policy_path),
                    "--sov-agent-token-file", str(token_path),
                    "--hold-path", str(hold_path),
                    "--broker-url", broker_url,
                ])
        self.assertEqual(len(results), 1)
        return results[0]

    def test_cli_default_http_broker_fetch_merges_and_fails_closed_on_500(self):
        import tempfile
        from pathlib import Path

        cases = (
            ("ok", 1),
            ("500", 0),
            ("list", 0),
            ("suspected_secret", 0),
            ("wrong_id", 0),
            ("wrong_family", 0),
            ("row_404", 0),
            ("non_json_answer", 0),
            ("same_caller_rework", 0),
            ("wrong_repo", 0),
            ("wrong_head_sha", 0),
        )
        for mode, expected_merges in cases:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                broker_url, requests = self._make_server(mode)
                policy_path = self._write_policy(directory)
                state_path = Path(directory) / "state.json"
                opener = build_opener()
                runner = FakeMergeRunner()

                self._run_cli(policy_path, state_path, broker_url, opener, runner)

                self.assertEqual(len(runner.calls), expected_merges)
                expected_paths = {
                    f"/v1/calls/{CALL_META}/attestation",
                    f"/v1/calls/{CALL_GOOGLE}/attestation",
                    f"/v1/calls/{CALL_META}",
                    f"/v1/calls/{CALL_GOOGLE}",
                }
                if expected_merges:
                    self.assertEqual(set(requests), expected_paths)
                else:
                    self.assertTrue(requests)
                    self.assertLessEqual(set(requests), expected_paths)

    def test_real_captured_broker_review_attestation_fixture_merges(self):
        meta_id = "2bb8a7a3887b411390a8c6d4e27edb8e"
        google_id = "71c93a0bc1ad42c196e9aa13ee837b80"
        legacy_etag = '"legacy-open-etag"'

        with tempfile.TemporaryDirectory() as directory:
            broker_url, requests = self._make_server("ok", meta_id, google_id)
            policy_path = self._write_policy(directory)
            state_path = Path(directory) / "state.json"
            state_path.write_text(json.dumps({
                "etags": {REPO: legacy_etag},
                "processed": {},
                "escalations": {},
            }), encoding="utf-8")

            opener = build_opener()
            opener.etag = legacy_etag
            opener.check_runs[HEAD_SHA] = [
                make_run("meta", meta_id, verdict="GO", check_id=11, started="2024-01-01T01:00:00Z"),
                make_run("google", google_id, check_id=12, started="2024-01-01T02:00:00Z"),
                ci_run("ci", 21),
                ci_run("test", 22),
            ]
            runner = FakeMergeRunner()
            result = self._run_cli(policy_path, state_path, f"{broker_url}/v1", opener, runner)

            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(set(requests), {
                f"/v1/calls/{meta_id}/attestation",
                f"/v1/calls/{google_id}/attestation",
                f"/v1/calls/{meta_id}",
                f"/v1/calls/{google_id}",
            })
            self.assertEqual(result["not_modified"], 0)
            pull_requests = [
                request for request in opener.requests
                if request["url"].split("?", 1)[0].endswith(f"/repos/{OWNER}/{REPO}/pulls")
            ]
            self.assertEqual(len(pull_requests), 1)

            with self.subTest(mode="same_caller_rework"):
                broker_url, requests = self._make_server("same_caller_rework", meta_id, google_id)
                rework_opener = build_opener()
                rework_opener.check_runs[HEAD_SHA] = list(opener.check_runs[HEAD_SHA])
                rework_runner = FakeMergeRunner()
                self._run_cli(
                    policy_path,
                    Path(directory) / "rework-state.json",
                    f"{broker_url}/v1",
                    rework_opener,
                    rework_runner,
                )
                self.assertIn(f"/v1/calls/{meta_id}/attestation", requests)
                self.assertIn(f"/v1/calls/{meta_id}", requests)
                self.assertEqual(len(rework_runner.calls), 0)
            self.assertNotIn("if-none-match", pull_requests[0]["headers"])
            state = load_watcher_state(state_path)
            self.assertEqual(state["etag_scope"], "empty_only")
            self.assertNotIn(REPO, state["etags"])

    def test_etag_not_cached_while_open_pr_uneligible_then_merges_when_ready(self):
        import tempfile
        from pathlib import Path

        class RecordingOpener:
            def __init__(self, opener):
                self.opener = opener
                self.pull_headers = []

            def open(self, request, *args, **kwargs):
                from urllib.parse import urlsplit

                path = urlsplit(request.full_url).path
                if path == f"/repos/{OWNER}/{REPO}/pulls":
                    headers = {name.lower(): value for name, value in request.header_items()}
                    self.pull_headers.append(headers.get("if-none-match"))
                return self.opener.open(request, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            broker_url, _ = self._make_server("ok")
            policy_path = self._write_policy(directory)
            state_path = Path(directory) / "state.json"
            runner = FakeMergeRunner()
            open_etag = '"open-v1"'
            empty_etag = '"empty-v2"'

            pending_base = build_opener()
            pending_base.check_runs[HEAD_SHA] = []
            pending_base.etag = open_etag
            pending = RecordingOpener(pending_base)
            self._run_cli(policy_path, state_path, broker_url, pending, runner)
            self.assertEqual(pending.pull_headers, [None])
            self.assertEqual(len(runner.calls), 0)

            ready_base = build_opener()
            ready_base.etag = open_etag
            ready = RecordingOpener(ready_base)
            self._run_cli(policy_path, state_path, broker_url, ready, runner)
            self.assertEqual(ready.pull_headers, [None])
            self.assertEqual(len(runner.calls), 1)

            empty_base = FakeGitHubOpener(prs=[], details={}, files={}, check_runs={}, etag=empty_etag)
            empty = RecordingOpener(empty_base)
            self._run_cli(policy_path, state_path, broker_url, empty, runner)

            unchanged_base = FakeGitHubOpener(prs=[], details={}, files={}, check_runs={}, etag=empty_etag)
            unchanged = RecordingOpener(unchanged_base)
            result = self._run_cli(policy_path, state_path, broker_url, unchanged, runner)
            self.assertEqual(unchanged.pull_headers, [empty_etag])
            self.assertEqual(result["not_modified"], 1)
            self.assertEqual(len(runner.calls), 1)


if __name__ == "__main__":
    unittest.main()
