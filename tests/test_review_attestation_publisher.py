import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlparse

from sov_qa.review_job import ReviewJobError, main, publish_attested_review_checks

READ_TOKEN = "tok_read_test_1234567890"
REVIEW_TOKEN = "tok_review_test_1234567890"
AGENT_TOKEN = "tok_agent_test_1234567890"
OWNER = "sovereignworks"
REPO = "sov-qa"
PR_NUMBER = 123
HEAD_SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA = "ffffffffffffffffffffffffffffffffffffffff"
AUTHOR_CALL_ID = "call_author_1"
REVIEW_META = "call_review_meta"
REVIEW_META_2 = "call_review_meta_2"
REVIEW_GOOGLE = "call_review_google"
AGENT_URL = "http://127.0.0.1:18790"
CHECK_NAME = "review/cross-family"
APPROVE_ANSWER = "VERDICT: APPROVE\n\nLooks good."


class FakeResponse:
    def __init__(self, code, payload):
        if isinstance(payload, bytes):
            self._data = payload
        else:
            self._data = json.dumps(payload).encode("utf-8")
        self._code = code
        self._offset = 0
        self.headers = {}

    def getcode(self):
        return self._code

    def read(self, size=-1):
        if size is None or size < 0:
            chunk = self._data[self._offset :]
            self._offset = len(self._data)
            return chunk
        chunk = self._data[self._offset : self._offset + size]
        self._offset += len(chunk)
        return chunk

    def close(self):
        return None


def record_request(request):
    url = request.get_full_url()
    data = getattr(request, "data", None)
    parsed = None
    if data:
        parsed = json.loads(data.decode("utf-8"))
    headers = {}
    for key, value in request.headers.items():
        headers[str(key).lower()] = str(value)
    return {
        "method": request.get_method(),
        "url": url,
        "path": urlparse(url).path,
        "headers": headers,
        "data": data,
        "json": parsed,
    }


class GitHubOpener:
    def __init__(self):
        self.requests = []
        self.posts = []
        self.pr_payload = {}
        self.files_payload = []
        self.commit_payload = {}
        self._next_id = 7000

    def open(self, request, timeout=None):
        record = record_request(request)
        self.requests.append(record)
        path = record["path"]
        if record["method"] == "POST" and path.endswith("/check-runs"):
            self.posts.append(record)
            self._next_id += 1
            payload = record["json"] or {}
            body = {
                "id": self._next_id,
                "name": payload.get("name"),
                "head_sha": payload.get("head_sha"),
                "status": payload.get("status"),
                "conclusion": payload.get("conclusion"),
                "output": payload.get("output"),
            }
            return FakeResponse(201, body)
        if record["method"] == "GET" and path.endswith("/files"):
            return FakeResponse(200, self.files_payload)
        if record["method"] == "GET" and "/commits/" in path:
            return FakeResponse(200, self.commit_payload)
        if record["method"] == "GET" and "/pulls/" in path:
            return FakeResponse(200, self.pr_payload)
        return FakeResponse(404, {"message": "unexpected path " + path})


class BrokerOpener:
    def __init__(self, attestations, calls):
        self.requests = []
        self.attestations = attestations
        self.calls = calls

    def open(self, request, timeout=None):
        record = record_request(request)
        self.requests.append(record)
        parts = [part for part in record["path"].split("/") if part]
        if len(parts) == 4 and parts[0] == "v1" and parts[1] == "calls":
            payload = self.attestations.get(parts[2])
            if parts[3] == "attestation" and payload is not None:
                return FakeResponse(200, payload)
        if len(parts) == 3 and parts[0] == "v1" and parts[1] == "calls":
            payload = self.calls.get(parts[2])
            if payload is not None:
                return FakeResponse(200, payload)
        return FakeResponse(404, {"message": "unknown call"})


def make_attestation(call_id, family, target_repo):
    return {
        "id": call_id,
        "ok": True,
        "state": "done",
        "family": family,
        "review_tier": "top",
        "target_repo": target_repo,
        "head_sha": HEAD_SHA,
        "lane_key": "review/top",
    }


def make_broker(target_repo="sovereignworks/sov-qa"):
    specs = [
        (AUTHOR_CALL_ID, "openai"),
        (REVIEW_META, "meta"),
        (REVIEW_META_2, "meta"),
        (REVIEW_GOOGLE, "google"),
    ]
    attestations = {}
    calls = {}
    for call_id, family in specs:
        attestations[call_id] = make_attestation(call_id, family, target_repo)
        calls[call_id] = {
            "id": call_id, "state": "done", "answer": APPROVE_ANSWER, "head_sha": HEAD_SHA,
        }
    return BrokerOpener(attestations, calls)


def make_github(pr_head=HEAD_SHA, state="open", draft=False, files=None):
    opener = GitHubOpener()
    opener.pr_payload = {
        "state": state,
        "draft": draft,
        "body": "Pull request body",
        "head": {"sha": pr_head},
    }
    if files is None:
        opener.files_payload = [{"filename": "sov_qa/x.py"}]
    else:
        opener.files_payload = [{"filename": name} for name in files]
    message = "msg\n\nSov-Author-Call-Id: " + AUTHOR_CALL_ID
    opener.commit_payload = {"sha": HEAD_SHA, "commit": {"message": message}}
    return opener


def summary_headers(payload):
    summary = payload["output"]["summary"]
    first_block = summary.split("\n\n", 1)[0]
    headers = {}
    for line in first_block.splitlines():
        if ": " in line:
            key, value = line.split(": ", 1)
            headers[key] = value
    return headers


class PublishAttestedReviewChecksTests(unittest.TestCase):
    def setUp(self):
        self.github = make_github()
        self.broker = make_broker()

    def run_publish(self, **overrides):
        github = overrides.pop("github", self.github)
        broker = overrides.pop("broker", self.broker)
        kwargs = {
            "owner": OWNER,
            "repo": REPO,
            "pr": PR_NUMBER,
            "head_sha": HEAD_SHA,
            "review_call_ids": [REVIEW_META, REVIEW_GOOGLE],
            "read_token": READ_TOKEN,
            "review_app_token": REVIEW_TOKEN,
            "sov_agent_token": AGENT_TOKEN,
            "agent_url": AGENT_URL,
            "opener": github,
            "agent_opener": broker,
        }
        kwargs.update(overrides)
        return publish_attested_review_checks(**kwargs)

    def assert_error(self, code, github=None, broker=None, **overrides):
        gh = self.github if github is None else github
        br = self.broker if broker is None else broker
        with self.assertRaises(ReviewJobError) as caught:
            self.run_publish(github=gh, broker=br, **overrides)
        exc = caught.exception
        values = [
            getattr(exc, "code", None),
            getattr(exc, "error_code", None),
            getattr(exc, "message", None),
            str(exc),
        ]
        matched = False
        for value in values:
            if value == code:
                matched = True
            if isinstance(value, str) and code in value:
                matched = True
        self.assertTrue(matched, values)
        self.assertEqual(gh.posts, [])

    def assert_posted_payload(self, payload, family, call_id):
        self.assertEqual(payload["name"], CHECK_NAME)
        self.assertEqual(payload["head_sha"], HEAD_SHA)
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["conclusion"], "success")
        summary = payload["output"]["summary"]
        lines = summary.splitlines()
        self.assertEqual(lines[0], "head_sha: " + HEAD_SHA)
        headers = summary_headers(payload)
        self.assertEqual(headers["head_sha"], HEAD_SHA)
        self.assertEqual(headers["verdict"], "APPROVE")
        self.assertEqual(headers["reviewer_family"], family)
        self.assertEqual(headers["reviewer_call_id"], call_id)
        self.assertEqual(headers["author_family"], "openai")

    def test_real_broker_attestation_and_json_review_skill_answer_publishes(self):
        for case in ("approved", "rework", "wrong_repo"):
            with self.subTest(case=case):
                broker = make_broker()
                github = make_github()
                for call_id, family, created_at, lane_key, verdict in (
                    (REVIEW_META, "meta", 1796504227.9496222, "muse/muse-sub/muse-wonder-1.0", "GO"),
                    (REVIEW_GOOGLE, "google", 1796563005.789612, "agy/google-sub/gemini-4-neon-high", "APPROVE"),
                ):
                    broker.attestations[call_id] = {
                        "created_at": created_at,
                        "family": family,
                        "id": call_id,
                        "lane_key": lane_key,
                        "ok": True,
                        "review_tier": "top",
                        "state": "done",
                    }
                    review = {
                        "schema_version": 1,
                        "repo": REPO,
                        "pr": PR_NUMBER,
                        "head_sha": HEAD_SHA,
                        "verdict": verdict,
                    }
                    if call_id == REVIEW_META:
                        if case == "rework":
                            review["verdict"] = "REWORK"
                        elif case == "wrong_repo":
                            review["repo"] = "other-repo"
                    broker.calls[call_id] = {
                        "id": call_id,
                        "state": "done",
                        "suspected_secret": False,
                        "answer": json.dumps(review),
                    }

                if case == "approved":
                    self.run_publish(github=github, broker=broker)
                    self.assertEqual(len(github.posts), 2)
                else:
                    self.assert_error("invalid_review_attestation", github=github, broker=broker)

    def test_happy_path_two_family_publish(self):
        result = self.run_publish()
        self.assertTrue(result["ok"])
        self.assertEqual(result["mode"], "publish_attestations")
        self.assertFalse(result["dry_run"])
        self.assertEqual(result["owner"], OWNER)
        self.assertEqual(result["repo"], REPO)
        self.assertEqual(result["pr"], PR_NUMBER)
        self.assertEqual(result["head_sha"], HEAD_SHA)
        self.assertEqual(result["author_family"], "openai")
        self.assertEqual(result["author_call_id"], AUTHOR_CALL_ID)
        self.assertEqual(result["reviewer_families"], ["google", "meta"])
        self.assertEqual(result["reviewer_call_ids"], [REVIEW_GOOGLE, REVIEW_META])
        self.assertEqual(result["tier"], "two-family")
        self.assertEqual(len(result["check_runs"]), 2)
        self.assertIn(result["check_run"], result["check_runs"])
        self.assertEqual(len(self.github.posts), 2)
        seen = {}
        for record in self.github.posts:
            payload = record["json"]
            headers = summary_headers(payload)
            seen[headers["reviewer_family"]] = (payload, headers)
            auth = record["headers"].get("authorization", "")
            self.assertIn(REVIEW_TOKEN, auth)
        self.assertEqual(sorted(seen), ["google", "meta"])
        self.assert_posted_payload(seen["meta"][0], "meta", REVIEW_META)
        self.assert_posted_payload(seen["google"][0], "google", REVIEW_GOOGLE)
        self.assertNotEqual(seen["meta"][1]["reviewer_family"], "openai")
        self.assertNotEqual(seen["google"][1]["reviewer_family"], "openai")
        self.assertTrue(any("/commits/" in r["path"] for r in self.github.requests))
        dumped = json.dumps(result)
        for token in (READ_TOKEN, REVIEW_TOKEN, AGENT_TOKEN):
            self.assertNotIn(token, dumped)

    def test_explicit_author_call_id(self):
        result = self.run_publish(author_call_id=AUTHOR_CALL_ID)
        self.assertEqual(result["author_call_id"], AUTHOR_CALL_ID)
        self.assertEqual(result["author_family"], "openai")
        self.assertFalse(any("/commits/" in r["path"] for r in self.github.requests))

    def test_dry_run_posts_nothing(self):
        result = self.run_publish(dry_run=True)
        self.assertTrue(result["ok"])
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["tier"], "two-family")
        self.assertEqual(len(result["would_post_check_runs"]), 2)
        self.assertIn(result["would_post_check_run"], result["would_post_check_runs"])
        self.assertEqual(self.github.posts, [])
        families = []
        for payload in result["would_post_check_runs"]:
            headers = summary_headers(payload)
            families.append(headers["reviewer_family"])
            self.assert_posted_payload(
                payload, headers["reviewer_family"], headers["reviewer_call_id"]
            )
        self.assertEqual(sorted(families), ["google", "meta"])

    def test_single_family_allowed_only_for_non_two_family_repo(self):
        broker = make_broker(target_repo="sovereignworks/sov-client")
        github = make_github(files=["sov_client/x.py"])
        result = self.run_publish(
            github=github,
            broker=broker,
            repo="sov-client",
            review_call_ids=[REVIEW_META],
            require_two_families=False,
        )
        self.assertEqual(result["tier"], "one-review")
        self.assertEqual(result["reviewer_families"], ["meta"])
        self.assertEqual(len(github.posts), 1)
        self.assert_posted_payload(github.posts[0]["json"], "meta", REVIEW_META)

    def test_single_family_rejected_for_sov_qa_without_requirement(self):
        self.assert_error(
            "insufficient_review_families",
            review_call_ids=[REVIEW_META],
            require_two_families=False,
        )

    def test_single_family_rejected_for_github_files_without_requirement(self):
        broker = make_broker(target_repo="sovereignworks/sov-client")
        github = make_github(files=[".github/workflows/ci.yml"])
        self.assert_error(
            "insufficient_review_families",
            github=github,
            broker=broker,
            repo="sov-client",
            review_call_ids=[REVIEW_META],
            require_two_families=False,
        )

    def test_insufficient_with_only_one_family_by_default(self):
        self.assert_error(
            "insufficient_review_families", review_call_ids=[REVIEW_META]
        )

    def test_insufficient_with_two_calls_from_same_family(self):
        self.assert_error(
            "insufficient_review_families",
            review_call_ids=[REVIEW_META, REVIEW_META_2],
        )

    def test_head_sha_mismatch_when_pr_head_moved(self):
        github = make_github(pr_head=OTHER_SHA)
        self.assert_error("head_sha_mismatch", github=github)

    def test_head_sha_mismatch_from_broker(self):
        self.broker.attestations[REVIEW_META]["head_sha"] = OTHER_SHA
        self.broker.calls[REVIEW_META]["head_sha"] = OTHER_SHA
        self.assert_error("head_sha_mismatch")

    def test_pr_not_open_when_closed(self):
        github = make_github(state="closed")
        self.assert_error("pr_not_open", github=github)

    def test_pr_not_open_when_draft(self):
        github = make_github(draft=True)
        self.assert_error("pr_not_open", github=github)

    def test_opposite_family_required(self):
        self.broker.attestations[REVIEW_META]["family"] = "openai"
        self.assert_error("opposite_family_required")

    def test_duplicate_review_call_id(self):
        self.assert_error(
            "duplicate_review_call_id", review_call_ids=[REVIEW_META, REVIEW_META]
        )

    def test_forbidden_repo(self):
        broker = make_broker(target_repo="sovereignworks/gateway-checks")
        self.assert_error("forbidden_repo", broker=broker, repo="gateway-checks")

    def test_invalid_review_attestation_variants(self):
        cases = []

        def target(broker):
            broker.attestations[REVIEW_META]["target_repo"] = "sovereignworks/other"

        cases.append(("target", target))

        def tier(broker):
            broker.attestations[REVIEW_META]["review_tier"] = "standard"

        cases.append(("tier", tier))

        def state(broker):
            broker.attestations[REVIEW_META]["state"] = "running"

        cases.append(("state", state))

        def not_ok(broker):
            broker.attestations[REVIEW_META]["ok"] = False

        cases.append(("ok", not_ok))

        def rework(broker):
            broker.calls[REVIEW_META]["answer"] = "VERDICT: REWORK\n\nRedo it."

        cases.append(("rework", rework))

        def missing(broker):
            broker.calls[REVIEW_META]["answer"] = "Looks good without a verdict."

        cases.append(("missing", missing))

        def conflict(broker):
            broker.calls[REVIEW_META]["answer"] = (
                "VERDICT: APPROVE\nVERDICT: REWORK\n\nConflict."
            )

        cases.append(("conflict", conflict))
        for name, mutate in cases:
            with self.subTest(case=name):
                github = make_github()
                broker = make_broker()
                mutate(broker)
                self.assert_error(
                    "invalid_review_attestation", github=github, broker=broker
                )

    def test_atomic_failure_posts_no_check_runs(self):
        self.broker.calls[REVIEW_GOOGLE]["answer"] = "VERDICT: REWORK\n\nRedo it."
        self.assert_error("invalid_review_attestation")
        self.assertEqual(self.github.posts, [])

    def test_cli_publish_dry_run_and_missing_head_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            review_path = root / "review.txt"
            agent_path = root / "agent.txt"
            review_path.write_text(REVIEW_TOKEN, encoding="utf-8")
            agent_path.write_text(AGENT_TOKEN, encoding="utf-8")

            def cli_args(include_head):
                args = [
                    "--owner",
                    OWNER,
                    "--repo",
                    REPO,
                    "--pr",
                    str(PR_NUMBER),
                    "--publish-call-id",
                    REVIEW_META,
                    "--publish-call-id",
                    REVIEW_GOOGLE,
                    "--author-call-id",
                    AUTHOR_CALL_ID,
                    "--agent-url",
                    AGENT_URL,
                    "--review-app-token-file",
                    str(review_path),
                    "--sov-agent-token-file",
                    str(agent_path),
                    "--dry-run",
                ]
                if include_head:
                    args.extend(["--head-sha", HEAD_SHA])
                return args

            fake = {"ok": True, "mode": "publish_attestations", "dry_run": True}
            target = "sov_qa.review_job.publish_attested_review_checks"
            with mock.patch(target, return_value=fake) as mocked:
                with contextlib.redirect_stdout(io.StringIO()):
                    code = main(cli_args(True))
            self.assertEqual(code, 0)
            mocked.assert_called_once()
            flat = str(mocked.call_args)
            self.assertIn(HEAD_SHA, flat)
            self.assertIn(REVIEW_META, flat)
            self.assertIn(REVIEW_GOOGLE, flat)
            self.assertIn(REVIEW_TOKEN, flat)
            self.assertIn(AGENT_TOKEN, flat)
            self.assertIn("True", flat)
            with mock.patch(target, return_value=fake) as mocked_missing:
                captured = io.StringIO()
                with contextlib.redirect_stdout(captured):
                    missing_code = main(cli_args(False))
            self.assertEqual(missing_code, 1)
            mocked_missing.assert_not_called()
            parsed = json.loads(captured.getvalue().strip())
            self.assertIs(parsed.get("ok"), False)
            self.assertEqual(parsed.get("error_code"), "invalid_arguments")


class ReviewHeadBindingTests(unittest.TestCase):
    def test_review_missing_null_or_different_head_sha_refused(self):
        cases = [
            (source, value)
            for source in ("attestation", "call_row", "answer")
            for value in (None, "f" * 40)
        ]
        cases.append(("missing_everywhere", None))
        for source, value in cases:
            with self.subTest(source=source, head_sha=value):
                broker = make_broker()
                attestation = broker.attestations[REVIEW_META]
                call_row = broker.calls[REVIEW_META]
                if source == "attestation":
                    attestation["head_sha"] = value
                elif source == "call_row":
                    call_row["head_sha"] = value
                elif source == "answer":
                    call_row["answer"] = json.dumps({
                        "schema_version": 1,
                        "repo": REPO,
                        "pr": PR_NUMBER,
                        "head_sha": value,
                        "verdict": "GO",
                    })
                else:
                    attestation.pop("head_sha")
                    call_row.pop("head_sha")
                github = make_github()

                with self.assertRaises(ReviewJobError) as raised:
                    publish_attested_review_checks(
                        owner=OWNER,
                        repo=REPO,
                        pr=PR_NUMBER,
                        head_sha=HEAD_SHA,
                        review_call_ids=[REVIEW_META, REVIEW_GOOGLE],
                        read_token=READ_TOKEN,
                        review_app_token=REVIEW_TOKEN,
                        sov_agent_token=AGENT_TOKEN,
                        agent_url=AGENT_URL,
                        opener=github,
                        agent_opener=broker,
                    )
                self.assertEqual(raised.exception.code, "head_sha_mismatch")
                self.assertEqual(github.posts, [])


if __name__ == "__main__":
    unittest.main()
