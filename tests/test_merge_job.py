import json
import subprocess
import unittest
from datetime import datetime
from datetime import timezone
from urllib.parse import urlparse

import sov_qa.merge_job as merge_job_mod
from sov_qa.merge_job import compute_action_digest
from sov_qa.merge_job import evaluate_merge_policy
from sov_qa.merge_job import run_merge_job
from sov_qa.merge_job import verify_ci_green
from sov_qa.merge_job import verify_two_family_approves


OWNER = "sovereignworks"
REPO_NAME = "sov-qa"
FULL_REPO = "sovereignworks/sov-qa"
PR_NUMBER = 42
HEAD_SHA = "a" * 40
OTHER_SHA = "b" * 40
MERGE_SHA = "9" * 40
NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
FUTURE_EXPIRES_AT = "2099-01-01T00:00:00Z"
PAST_EXPIRES_AT = "2000-01-01T00:00:00Z"
CALL_AUTHOR = 'a' * 32
AUTHOR_FINISHED_AT = 1767225600.0
AUTHOR_COMMIT_DATE = '2026-01-02T00:00:00Z'
AUTHOR_COMMIT_MESSAGE = f'Subject\n\nSov-Author-Call-Id: {CALL_AUTHOR}\n'
STANDARD_FILES = ["sov_qa/x.py", "tests/test_x.py"]
WORKFLOW_FILES = [
    ".github/workflows/ci.yml",
    "tests/test_ci_evidence_workflow_contract.py",
]
WORKFLOW_EXTRA_FILES = [".github/workflows/ci.yml", "sov_agent_lite/x.py"]
EXPECTED_MERGE_CMD = [
    "sudo",
    "-n",
    "-u",
    "sovworks-merge",
    "/usr/local/sbin/sovworks-merge",
    REPO_NAME,
    str(PR_NUMBER),
    HEAD_SHA,
]


class FakeResponse:
    def __init__(self, payload, status=200):
        self.status = status
        self.headers = {}
        self._body = json.dumps(payload).encode("utf-8")

    def read(self, n=-1):
        return self._body if n is None or n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


def make_author_attestation(owner=OWNER, call_id=CALL_AUTHOR, **overrides):
    record = {
        'ok': True,
        'id': call_id,
        'call_id': call_id,
        'state': 'done',
        'caller': 'sovworks-author',
        'target_repo': f'{owner}/{REPO_NAME}',
        'target_branch': 'feature',
        'head_sha': HEAD_SHA,
        'family': 'google',
        'finished_at': AUTHOR_FINISHED_AT,
    }
    record.update(overrides)
    return record


class FakeAuthorBrokerFetcher:
    def __init__(self, owner=OWNER, records=None):
        if records is None:
            records = {CALL_AUTHOR: make_author_attestation(owner=owner)}
        self.records = dict(records)
        self.calls = []

    def __call__(self, call_id):
        self.calls.append(call_id)
        record = self.records.get(call_id)
        if record is None:
            return {'ok': False, 'error': 'unknown_call_id'}
        return dict(record)


class FakeGitHubOpener:
    def __init__(self, live_head_sha, files, check_runs):
        self.live_head_sha = live_head_sha
        self.files = list(files)
        self.check_runs = list(check_runs)
        self.calls = []
        self.commit_message = AUTHOR_COMMIT_MESSAGE
        self.commit_date = AUTHOR_COMMIT_DATE

    def open(self, request, timeout=None):
        method = self._method_of(request)
        url = self._url_of(request)
        body = self._body_of(request)
        self.calls.append((method, url, body))
        path = urlparse(url).path
        if method == "PUT" and path.endswith("/merge"):
            raise AssertionError("GitHub PUT /merge must never be called")
        if method == "GET" and path.endswith("/files"):
            payload = [{"filename": name} for name in self.files]
            return FakeResponse(payload)
        if method == "GET" and "/compare/" in path:
            payload = {"files": [{"filename": name} for name in self.files]}
            return FakeResponse(payload)
        if method == "GET" and "/check-runs" in path:
            payload = {
                "total_count": len(self.check_runs),
                "check_runs": self.check_runs,
            }
            return FakeResponse(payload)
        if method == 'GET' and '/commits/' in path:
            parts = [part for part in path.split('/') if part]
            if len(parts) >= 2 and parts[-2] == 'commits':
                payload = {
                    'sha': parts[-1],
                    'commit': {
                        'message': self.commit_message,
                        'committer': {'date': self.commit_date},
                    },
                }
                return FakeResponse(payload)
        if method == "GET" and "/pulls/" in path:
            payload = {
                "state": "open",
                "draft": False,
                "mergeable": True,
                "title": "Standard change",
                "changed_files": len(self.files),
                "head": {"sha": self.live_head_sha, "ref": "feature"},
                "base": {"ref": "main", "sha": OTHER_SHA},
            }
            return FakeResponse(payload)
        return FakeResponse({})

    def merge_calls(self):
        found = []
        for method, url, body in self.calls:
            if method == "PUT" and urlparse(url).path.endswith("/merge"):
                found.append((method, url, body))
        return found

    @staticmethod
    def _method_of(request):
        getter = getattr(request, "get_method", None)
        if callable(getter):
            return getter()
        return getattr(request, "method", "GET")

    @staticmethod
    def _url_of(request):
        return getattr(request, "full_url", str(request))

    @staticmethod
    def _body_of(request):
        raw = getattr(request, "data", None)
        if raw is None:
            return None
        if isinstance(raw, bytes):
            return json.loads(raw.decode("utf-8"))
        return raw


class FakeMergeRunner:
    def __init__(self, returncode=0, stdout=None, stderr="", exc=None):
        self.returncode = returncode
        self.stdout = MERGE_SHA + "\n" if stdout is None else stdout
        self.stderr = stderr
        self.exc = exc
        self.calls = []

    def __call__(self, cmd, timeout=None):
        self.calls.append((list(cmd), timeout))
        if self.exc is not None:
            raise self.exc
        return subprocess.CompletedProcess(
            cmd, self.returncode, self.stdout, self.stderr
        )


class FakeBrokerFetcher:
    def __init__(self, approvals):
        self.calls = []
        self._by_call_id = {}
        for approval in approvals:
            call_id = approval["call_id"]
            if call_id not in self._by_call_id:
                self._by_call_id[call_id] = dict(approval)

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        call_id = self._extract_call_id(args, kwargs)
        if call_id is None or call_id not in self._by_call_id:
            return {}
        payload = dict(self._by_call_id[call_id])
        payload.setdefault("ok", True)
        payload.setdefault("state", "done")
        payload.setdefault("author_family", "google")
        payload["attested"] = True
        payload["verified"] = True
        payload["broker_verified"] = True
        return payload

    def _extract_call_id(self, args, kwargs):
        for value in kwargs.values():
            found = self._call_id_from_value(value)
            if found is not None:
                return found
        for value in args:
            found = self._call_id_from_value(value)
            if found is not None:
                return found
        return None

    def _call_id_from_value(self, value):
        if isinstance(value, dict):
            return value.get("call_id") or value.get("broker_call_id")
        if isinstance(value, str):
            for known in self._by_call_id:
                if known in value:
                    return known
            return value
        return None


def make_check_run(name="ci", head_sha=HEAD_SHA, status="completed", conclusion="success"):
    return {
        "name": name, "app": {"id": 15368},
        "check_name": name,
        "head_sha": head_sha,
        "status": status,
        "conclusion": conclusion,
    }


def make_approval(family, call_id, **overrides):
    approval = {
        "family": family,
        "author_family": "google",
        "model_family": family,
        "provider": family,
        "reviewer_family": family,
        "call_id": call_id,
        "broker_call_id": call_id,
        "target_repo": FULL_REPO,
        "repo": FULL_REPO,
        "head_sha": HEAD_SHA,
        "sha": HEAD_SHA,
        "review_tier": "top",
        "tier": "top",
        "verdict": "APPROVE",
        "decision": "APPROVE",
        "outcome": "APPROVE",
        "review_decision": "APPROVE",
        "status": "APPROVED",
    }
    approval.update(overrides)
    return approval


def make_two_family_approvals():
    return [
        make_approval("openai", "1" * 32),
        make_approval("meta", "2" * 32),
    ]


def make_policy(include_standing_rule=True):
    standing_rules = []
    if include_standing_rule:
        standing_rules = [
            {
                "id": "sov_qa_pin_bump",
                "name": "sov_qa_pin_bump",
                "rule_id": "sov_qa_pin_bump",
                "rule": "sov_qa_pin_bump",
                "exact_files": list(WORKFLOW_FILES),
                "files": list(WORKFLOW_FILES),
                "exact_file_set": list(WORKFLOW_FILES),
                "repo": FULL_REPO,
                "target_repo": FULL_REPO,
                "repos": [FULL_REPO],
                "allow_protected": True,
                "bypass_protected": True,
            }
        ]
    return {
        "allowed_repos": [FULL_REPO, REPO_NAME],
        "merge_method": "squash",
        "protected_paths": [".github/workflows/"],
        "protected_prefixes": [".github/workflows/"],
        "protected_path_prefixes": [".github/workflows/"],
        "protected_patterns": [".github/workflows/**"],
        "protected_globs": [".github/workflows/**"],
        "standing_rules": standing_rules,
    }


def make_human_approval(files, head_sha=HEAD_SHA, expires_at=FUTURE_EXPIRES_AT):
    digest = compute_action_digest(FULL_REPO, PR_NUMBER, head_sha, list(files))
    return {
        "action_digest": digest,
        "head_sha": head_sha,
        "sha": head_sha,
        "expires_at": expires_at,
        "repo": FULL_REPO,
        "target_repo": FULL_REPO,
        "pr": PR_NUMBER,
        "approved": True,
        "actor": "mark",
        "quote": "Go 4 it",
        "approved_by": "human-reviewer",
        "approver": "human-reviewer",
        "decision": "APPROVE",
        "verdict": "APPROVE",
    }


class TestMergeJob(unittest.TestCase):
    def run_job(
        self,
        files,
        live_head_sha=HEAD_SHA,
        check_runs=None,
        approvals=None,
        broker_records=None,
        policy=None,
        human_approval=None,
        dry_run=False,
        required_checks=None,
        owner=OWNER,
        merge_runner=None,
        merge_cmd_prefix=None,
        runner_returncode=0,
        runner_stdout=None,
        runner_stderr="",
        runner_exc=None,
        author_broker_fetch_fn=None,
    ):
        if author_broker_fetch_fn is None:
            author_broker_fetch_fn = FakeAuthorBrokerFetcher(owner=owner)
        if check_runs is None:
            check_runs = [make_check_run()]
        if approvals is None:
            approvals = make_two_family_approvals()
        if policy is None:
            policy = make_policy()
        if required_checks is None:
            required_checks = ["ci"]
        opener = FakeGitHubOpener(live_head_sha, files, check_runs)
        broker = FakeBrokerFetcher(approvals if broker_records is None else broker_records)
        if merge_runner is None:
            runner = FakeMergeRunner(
                returncode=runner_returncode,
                stdout=runner_stdout,
                stderr=runner_stderr,
                exc=runner_exc,
            )
        else:
            runner = merge_runner
        result = run_merge_job(
            owner=owner,
            repo=REPO_NAME,
            pr=PR_NUMBER,
            head_sha=HEAD_SHA,
            policy=policy,
            approvals=approvals,
            github_token="fake-token",
            broker_fetch_fn=broker,
            opener=opener,
            required_checks=required_checks,
            human_approval=human_approval,
            dry_run=dry_run,
            now=NOW,
            merge_runner=runner,
            merge_cmd_prefix=merge_cmd_prefix,
            author_broker_fetch_fn=author_broker_fetch_fn,
        )
        return result, opener, broker, runner

    def assert_blocked_without_merge(self, result, opener, runner=None):
        self.assertIs(result.get("merged"), False)
        self.assertEqual(opener.merge_calls(), [])
        if runner is not None:
            self.assertEqual(runner.calls, [])

    def assert_merged_via_helper(self, result, opener, runner):
        self.assertIs(result.get("merged"), True)
        self.assertEqual(result.get("merge_sha"), MERGE_SHA)
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][0], EXPECTED_MERGE_CMD)
        self.assertEqual(runner.calls[0][1], 120.0)
        merge_command = result.get("merge_command")
        self.assertIsNotNone(merge_command)
        self.assertEqual(list(merge_command), EXPECTED_MERGE_CMD)

    def test_compute_action_digest_is_deterministic_and_sensitive(self):
        first = compute_action_digest(FULL_REPO, PR_NUMBER, HEAD_SHA, STANDARD_FILES)
        again = compute_action_digest(FULL_REPO, PR_NUMBER, HEAD_SHA, STANDARD_FILES)
        self.assertIsInstance(first, str)
        self.assertEqual(first, again)
        self.assertEqual(len(first), 64)
        self.assertTrue(all(char in "0123456789abcdef" for char in first.lower()))
        changed_files = compute_action_digest(
            FULL_REPO, PR_NUMBER, HEAD_SHA, ["sov_qa/other.py"]
        )
        changed_sha = compute_action_digest(
            FULL_REPO, PR_NUMBER, OTHER_SHA, STANDARD_FILES
        )
        changed_repo = compute_action_digest(
            "sovereignworks/other", PR_NUMBER, HEAD_SHA, STANDARD_FILES
        )
        changed_pr = compute_action_digest(FULL_REPO, 43, HEAD_SHA, STANDARD_FILES)
        self.assertNotEqual(first, changed_files)
        self.assertNotEqual(first, changed_sha)
        self.assertNotEqual(first, changed_repo)
        self.assertNotEqual(first, changed_pr)

    def test_verify_ci_green_direct(self):
        result = verify_ci_green(
            [make_check_run()],
            head_sha=HEAD_SHA,
            required_checks=["ci"],
        )
        self.assertIs(result.get("ok"), True)
        bad_cases = [
            [make_check_run(status="in_progress", conclusion=None)],
            [make_check_run(status="queued", conclusion=None)],
            [make_check_run(conclusion="failure")],
            [make_check_run(head_sha=OTHER_SHA)],
            [make_check_run(name="lint")],
            [],
        ]
        for check_runs in bad_cases:
            with self.subTest(check_runs=check_runs):
                result = verify_ci_green(
                    check_runs,
                    head_sha=HEAD_SHA,
                    required_checks=["ci"],
                )
                self.assertIs(result.get("ok"), False)

    def test_verify_two_family_approves_direct(self):
        approvals = make_two_family_approvals()
        broker = FakeBrokerFetcher(approvals)
        result = verify_two_family_approves(
            approvals,
            target_repo=FULL_REPO,
            head_sha=HEAD_SHA,
            broker_fetch_fn=broker,
        )
        self.assertIs(result.get("ok"), True)
        self.assertEqual(len(broker.calls), 2)
        self.assertEqual({call[0][0] for call in broker.calls}, {"1" * 32, "2" * 32})
        same_family = [
            make_approval("openai", "1" * 32),
            make_approval("openai", "3" * 32),
        ]
        result = verify_two_family_approves(
            same_family,
            target_repo=FULL_REPO,
            head_sha=HEAD_SHA,
            broker_fetch_fn=FakeBrokerFetcher(same_family),
        )
        self.assertIs(result.get("ok"), False)
        approvals = make_two_family_approvals()
        partial_broker = FakeBrokerFetcher([approvals[0]])
        self.assertIs(
            verify_two_family_approves(
                approvals,
                target_repo=FULL_REPO,
                head_sha=HEAD_SHA,
                broker_fetch_fn=partial_broker,
            ).get("ok"),
            False,
        )
        _, opener, _, _ = self.run_job(
            WORKFLOW_FILES, policy=make_policy(include_standing_rule=False)
        )
        runner = FakeMergeRunner()
        res = run_merge_job(
            owner=OWNER,
            repo=REPO_NAME,
            pr=PR_NUMBER,
            head_sha=HEAD_SHA,
            policy=make_policy(),
            approvals=approvals,
            github_token="fake-token",
            broker_fetch_fn=partial_broker,
            opener=opener,
            required_checks=["ci"],
            now=NOW,
            merge_runner=runner,
        )
        self.assertIs(res.get("merged"), False)
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(runner.calls, [])

    def test_evaluate_merge_policy_direct(self):
        allowed = evaluate_merge_policy(
            FULL_REPO,
            PR_NUMBER,
            HEAD_SHA,
            STANDARD_FILES,
            make_policy(),
            now=NOW,
        )
        self.assertNotEqual(allowed.get("blocked_reason"), "repo_not_allowed")
        self.assertNotEqual(
            allowed.get("blocked_reason"), "protected_path_requires_approval"
        )
        blocked = evaluate_merge_policy(
            FULL_REPO,
            PR_NUMBER,
            HEAD_SHA,
            WORKFLOW_FILES,
            make_policy(include_standing_rule=False),
            now=NOW,
        )
        self.assertIs(blocked.get("allowed"), False)
        self.assertEqual(
            blocked.get("reason"), "protected_path_requires_approval"
        )
        matched = evaluate_merge_policy(
            FULL_REPO,
            PR_NUMBER,
            HEAD_SHA,
            WORKFLOW_FILES,
            make_policy(include_standing_rule=True),
            now=NOW,
        )
        self.assertEqual(matched.get("matched_rule"), "sov_qa_pin_bump")

    def test_happy_path_standard_pr_merges_with_squash_and_exact_sha(self):
        result, opener, broker, runner = self.run_job(STANDARD_FILES)
        self.assert_merged_via_helper(result, opener, runner)
        self.assertGreaterEqual(len(broker.calls), 1)
        dry_result, dry_opener, dry_broker, dry_runner = self.run_job(
            STANDARD_FILES, dry_run=True
        )
        self.assertIs(dry_result.get("merged"), False)
        self.assertIs(dry_result.get("dry_run"), True)
        self.assertIsNone(dry_result.get("merge_sha"))
        self.assertFalse(dry_result.get("blocked_reason"))
        dry_command = dry_result.get("merge_command")
        self.assertIsNotNone(dry_command)
        self.assertEqual(list(dry_command), EXPECTED_MERGE_CMD)
        self.assertEqual(dry_opener.merge_calls(), [])
        self.assertEqual(dry_runner.calls, [])
        self.assertGreaterEqual(len(dry_broker.calls), 1)

    def test_blocks_on_head_sha_mismatch_toctou(self):
        result, opener, broker, runner = self.run_job(
            STANDARD_FILES, live_head_sha=OTHER_SHA
        )
        self.assertIs(result.get("merged"), False)
        self.assertEqual(result.get("blocked_reason"), "head_sha_mismatch")
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(runner.calls, [])

    def test_blocks_on_pending_failing_or_missing_required_ci(self):
        cases = [
            (
                "pending",
                [make_check_run(status="in_progress", conclusion=None)],
                ["ci"],
            ),
            (
                "queued",
                [make_check_run(status="queued", conclusion=None)],
                ["ci"],
            ),
            (
                "failing",
                [make_check_run(conclusion="failure")],
                ["ci"],
            ),
            (
                "stale_sha_only",
                [make_check_run(head_sha=OTHER_SHA)],
                ["ci"],
            ),
            (
                "missing_required",
                [make_check_run(name="lint")],
                ["ci"],
            ),
            (
                "missing_second_required",
                [make_check_run(name="ci")],
                ["ci", "lint"],
            ),
            ("no_checks", [], ["ci"]),
        ]
        for label, check_runs, required_checks in cases:
            with self.subTest(label=label):
                result, opener, broker, runner = self.run_job(
                    STANDARD_FILES,
                    check_runs=check_runs,
                    required_checks=required_checks,
                )
                self.assert_blocked_without_merge(result, opener, runner)

    def test_blocks_on_same_family_or_mismatched_review_attestation(self):
        cases = [
            (
                "same_family",
                [
                    make_approval("openai", "1" * 32),
                    make_approval("openai", "3" * 32),
                ],
            ),
            (
                "duplicate_call_id",
                [
                    make_approval("openai", "0a" * 16),
                    make_approval("meta", "0a" * 16),
                ],
            ),
            (
                "wrong_target_repo",
                [
                    make_approval("openai", "1" * 32),
                    make_approval(
                        "meta",
                        "2" * 32,
                        target_repo="sovereignworks/other",
                        repo="sovereignworks/other",
                    ),
                ],
            ),
            (
                "review_tier_not_top",
                [
                    make_approval("openai", "1" * 32),
                    make_approval(
                        "meta",
                        "2" * 32,
                        review_tier="standard",
                        tier="standard",
                    ),
                ],
            ),
            (
                "approval_head_sha_mismatch",
                [
                    make_approval("openai", "1" * 32),
                    make_approval(
                        "meta",
                        "2" * 32,
                        head_sha=OTHER_SHA,
                        sha=OTHER_SHA,
                    ),
                ],
            ),
            (
                "single_approval_only",
                [make_approval("openai", "1" * 32)],
            ),
            (
                "non_approve_verdict",
                [
                    make_approval("openai", "1" * 32),
                    make_approval(
                        "meta",
                        "2" * 32,
                        verdict="REQUEST_CHANGES",
                        decision="REQUEST_CHANGES",
                        outcome="REQUEST_CHANGES",
                        review_decision="REQUEST_CHANGES",
                    ),
                ],
            ),
        ]
        for label, approvals in cases:
            with self.subTest(label=label):
                result, opener, broker, runner = self.run_job(
                    STANDARD_FILES, approvals=approvals
                )
                self.assert_blocked_without_merge(result, opener, runner)
        valid_approvals = [make_approval("openai", "1" * 32), make_approval("meta", "2" * 32)]
        broker_cases = [
            (
                "broker_wrong_repo",
                [
                    make_approval("openai", "1" * 32),
                    make_approval(
                        "meta",
                        "2" * 32,
                        target_repo="sovereignworks/other-repo",
                    ),
                ],
            ),
            (
                "broker_wrong_head_sha",
                [
                    make_approval("openai", "1" * 32),
                    make_approval("meta", "2" * 32, head_sha=OTHER_SHA),
                ],
            ),
            (
                "broker_wrong_tier",
                [
                    make_approval("openai", "1" * 32),
                    make_approval("meta", "2" * 32, review_tier="draft", tier="draft"),
                ],
            ),
            (
                "broker_non_approve_verdict",
                [
                    make_approval("openai", "1" * 32),
                    make_approval(
                        "meta",
                        "2" * 32,
                        verdict="REQUEST_CHANGES",
                        decision="REQUEST_CHANGES",
                        outcome="REQUEST_CHANGES",
                        review_decision="REQUEST_CHANGES",
                    ),
                ],
            ),
            (
                "broker_missing_record",
                [make_approval("openai", "1" * 32)],
            ),
        ]
        for label, broker_records in broker_cases:
            with self.subTest(label=label):
                result, opener, broker, runner = self.run_job(
                    STANDARD_FILES,
                    approvals=valid_approvals,
                    broker_records=broker_records,
                )
                self.assert_blocked_without_merge(result, opener, runner)

    def test_protected_workflow_blocked_unless_standing_rule_or_sha_bound_approval(self):
        blocked, blocked_opener, blocked_broker, blocked_runner = self.run_job(
            WORKFLOW_FILES, policy=make_policy(include_standing_rule=False)
        )
        self.assertIs(blocked.get("merged"), False)
        self.assertEqual(
            blocked.get("blocked_reason"), "protected_path_requires_approval"
        )
        self.assertEqual(blocked_opener.merge_calls(), [])
        self.assertEqual(blocked_runner.calls, [])
        matched, matched_opener, matched_broker, matched_runner = self.run_job(
            WORKFLOW_FILES, policy=make_policy(include_standing_rule=True)
        )
        self.assert_merged_via_helper(matched, matched_opener, matched_runner)
        self.assertEqual(matched.get("matched_rule"), "sov_qa_pin_bump")
        extra, extra_opener, extra_broker, extra_runner = self.run_job(
            WORKFLOW_EXTRA_FILES, policy=make_policy(include_standing_rule=True)
        )
        self.assertIs(extra.get("merged"), False)
        self.assertEqual(
            extra.get("blocked_reason"), "protected_path_requires_approval"
        )
        self.assertEqual(extra_opener.merge_calls(), [])
        self.assertEqual(extra_runner.calls, [])
        superset_files = [*WORKFLOW_FILES, "sov_agent_lite/x.py"]
        sup, sup_opener, sup_broker, sup_runner = self.run_job(
            superset_files, policy=make_policy(include_standing_rule=True)
        )
        self.assertIs(sup.get("merged"), False)
        self.assertEqual(sup.get("blocked_reason"), "protected_path_requires_approval")
        self.assertEqual(sup_opener.merge_calls(), [])
        self.assertEqual(sup_runner.calls, [])
        approval = make_human_approval(WORKFLOW_FILES)
        approved, approved_opener, approved_broker, approved_runner = self.run_job(
            WORKFLOW_FILES,
            policy=make_policy(include_standing_rule=False),
            human_approval=approval,
        )
        self.assert_merged_via_helper(approved, approved_opener, approved_runner)
        wrong_sha_approval = make_human_approval(WORKFLOW_FILES, head_sha=OTHER_SHA)
        wrong, wrong_opener, wrong_broker, wrong_runner = self.run_job(
            WORKFLOW_FILES,
            policy=make_policy(include_standing_rule=False),
            human_approval=wrong_sha_approval,
        )
        self.assert_blocked_without_merge(wrong, wrong_opener, wrong_runner)
        expired_approval = make_human_approval(
            WORKFLOW_FILES, expires_at=PAST_EXPIRES_AT
        )
        expired, expired_opener, expired_broker, expired_runner = self.run_job(
            WORKFLOW_FILES,
            policy=make_policy(include_standing_rule=False),
            human_approval=expired_approval,
        )
        self.assert_blocked_without_merge(expired, expired_opener, expired_runner)

    def test_repo_not_allowed_fails_closed(self):
        policy = make_policy()
        policy["allowed_repos"] = ["sovereignworks/other-repo"]
        result, opener, broker, runner = self.run_job(STANDARD_FILES, policy=policy)
        self.assertIs(result.get("merged"), False)
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(runner.calls, [])
        self.assertTrue(result.get("blocked_reason"))

    def test_merge_helper_refused_exit_3(self):
        result, opener, broker, runner = self.run_job(
            STANDARD_FILES, runner_returncode=3
        )
        self.assertIs(result.get("merged"), False)
        self.assertEqual(result.get("blocked_reason"), "merge_helper_refused")
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][0], EXPECTED_MERGE_CMD)

    def test_merge_helper_failed_exit_4(self):
        result, opener, broker, runner = self.run_job(
            STANDARD_FILES, runner_returncode=4
        )
        self.assertIs(result.get("merged"), False)
        self.assertEqual(result.get("blocked_reason"), "merge_helper_failed")
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][0], EXPECTED_MERGE_CMD)

    def test_merge_helper_failed_exit_2(self):
        result, opener, broker, runner = self.run_job(
            STANDARD_FILES, runner_returncode=2
        )
        self.assertIs(result.get("merged"), False)
        self.assertEqual(result.get("blocked_reason"), "merge_helper_failed")
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][0], EXPECTED_MERGE_CMD)

    def test_merge_helper_invalid_sha_on_success_exit(self):
        result, opener, broker, runner = self.run_job(
            STANDARD_FILES, runner_returncode=0, runner_stdout="ok\n"
        )
        self.assertIs(result.get("merged"), False)
        self.assertEqual(result.get("blocked_reason"), "invalid_merge_sha")
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][0], EXPECTED_MERGE_CMD)

    def test_merge_helper_revoke_failed_exit_5_preserves_merge_sha(self):
        result, opener, broker, runner = self.run_job(
            STANDARD_FILES,
            runner_returncode=5,
            runner_stdout=MERGE_SHA + "\n",
        )
        self.assertIs(result.get("merged"), False)
        self.assertEqual(result.get("blocked_reason"), "merge_revoke_failed")
        self.assertEqual(result.get("merge_sha"), MERGE_SHA)
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][0], EXPECTED_MERGE_CMD)

    def test_merge_helper_runner_raising_oserror_fails_closed(self):
        result, opener, broker, runner = self.run_job(
            STANDARD_FILES, runner_exc=OSError("helper unavailable")
        )
        self.assertIs(result.get("merged"), False)
        self.assertEqual(result.get("blocked_reason"), "merge_helper_failed")
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][0], EXPECTED_MERGE_CMD)

    def test_unsupported_merge_owner_with_default_helper_fails_closed(self):
        other_repo = "otherowner/" + REPO_NAME
        policy = make_policy()
        policy["allowed_repos"] = [other_repo]
        approvals = [
            make_approval("openai", "1" * 32, target_repo=other_repo),
            make_approval("meta", "2" * 32, target_repo=other_repo),
        ]
        result, opener, broker, runner = self.run_job(
            STANDARD_FILES, approvals=approvals, policy=policy, owner="otherowner"
        )
        self.assertIs(result.get("merged"), False)
        self.assertEqual(result.get("blocked_reason"), "unsupported_merge_owner")
        self.assertEqual(opener.merge_calls(), [])
        self.assertEqual(runner.calls, [])

    def test_merge_job_module_does_not_expose_merge_pr_head_guarded(self):
        self.assertFalse(hasattr(merge_job_mod, "merge_pr_head_guarded"))


if __name__ == "__main__":
    unittest.main()
