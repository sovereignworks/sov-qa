import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlparse

from sov_qa.pr_autopilot import _reviewer_fields
from sov_qa.review_job import run_review_job_for_pr
from sov_qa.rm_skill_runner import ReviewSkillError, review_with_skill

BROKER_CALL_ID = "2bb8a7a3887b411390a8c6d4e27edb8e"
HEAD_SHA = "a" * 40
BASE_SHA = "b" * 40


class _JsonResponse:
    def __init__(self, payload, status=200, url=""):
        self._payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self._offset = 0
        self.status = status
        self.code = status
        self._url = url
        self.headers = {}

    def read(self, n=-1):
        if n is None or n < 0:
            chunk = self._payload[self._offset :]
            self._offset = len(self._payload)
            return chunk
        chunk = self._payload[self._offset : self._offset + n]
        self._offset += len(chunk)
        return chunk

    def geturl(self):
        return self._url

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _FakeBrokerOpener:
    def __init__(self, model_verdict):
        broker_payload = {
            "id": BROKER_CALL_ID,
            "state": "done",
            "family": "meta",
            "selected": {
                "model_family": "meta",
                "model": "muse-wonder-1.0",
                "lane_key": "muse/muse-sub/muse-wonder-1.0",
                "review_tier": "top",
            },
            "answer": json.dumps(model_verdict),
        }
        self._payload = json.dumps(broker_payload).encode("utf-8")
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        return _JsonResponse(self._payload, status=200, url="http://127.0.0.1:18790/v1/calls")


class _FakeGitHubOpener:
    def __init__(self):
        self.check_run_payloads = []
        self.requests = []
        self._pr = {
            "number": 49,
            "state": "open",
            "draft": False,
            "merged": False,
            "title": "Router change",
            "body": "PR 49 diff excerpt",
            "html_url": "https://github.com/sovereignworks/sov-agent/pull/49",
            "user": {"login": "sov-contributor", "type": "User"},
            "author_association": "CONTRIBUTOR",
            "labels": [],
            "head": {
                "sha": HEAD_SHA,
                "ref": "feature-branch",
                "label": "sovereignworks:feature-branch",
                "repo": {"full_name": "sovereignworks/sov-agent", "fork": False},
            },
            "base": {
                "sha": BASE_SHA,
                "ref": "main",
                "repo": {"full_name": "sovereignworks/sov-agent", "fork": False},
            },
        }
        self._files = [
            {
                "filename": "sov_agent_lite/router.py",
                "status": "modified",
                "additions": 1,
                "deletions": 0,
                "changes": 1,
                "patch": "@@ -1 +1 @@\n+change",
            }
        ]
        self._commit = {
            "sha": HEAD_SHA,
            "commit": {
                "message": "feat: router change",
                "author": {"name": "Sov Contributor", "email": "dev@example.com", "date": "2026-01-01T00:00:00Z"},
                "committer": {"name": "Sov Contributor", "email": "dev@example.com", "date": "2026-01-01T00:00:00Z"},
            },
            "author": {"login": "sov-contributor", "type": "User"},
            "parents": [{"sha": BASE_SHA}],
        }

    def open(self, req, timeout=None):
        self.requests.append(req)
        url = req.get_full_url()
        path = urlparse(url).path
        method = req.get_method()
        if "/check-runs" in path and method in ("POST", "PATCH", "PUT"):
            body = req.data.decode("utf-8") if req.data else "{}"
            payload = json.loads(body) if body else {}
            self.check_run_payloads.append(payload)
            return _JsonResponse(
                {"id": 1, "name": "review/cross-family", "head_sha": HEAD_SHA},
                status=201,
                url=url,
            )
        if path.endswith("/pulls/49/files"):
            return _JsonResponse(self._files, status=200, url=url)
        if path.endswith("/pulls/49"):
            return _JsonResponse(self._pr, status=200, url=url)
        if "/commits/" in path:
            return _JsonResponse(self._commit, status=200, url=url)
        return _JsonResponse({}, status=200, url=url)


def _make_context():
    return {
        "repo": "sov-agent",
        "pr": 49,
        "head_sha": HEAD_SHA,
        "base_sha": BASE_SHA,
        "class": "product",
        "scope": "pr",
        "author_family": "openai",
        "files": ["sov_agent_lite/router.py"],
        "ci": {
            "run_url": "https://github.com/sovereignworks/sov-console/actions/runs/1",
            "run_head_sha": HEAD_SHA,
            "conclusion": "success",
            "gate_stage": "ci",
            "tested_main_sha": BASE_SHA,
            "integration_result_ref": "https://github.com/sovereignworks/sov-console/actions/runs/1",
        },
        "input": "PR 49 diff excerpt",
    }


def _make_model_verdict(context, reviewer_mode):
    verdict = {
        "repo": "sov-agent",
        "pr": 49,
        "head_sha": HEAD_SHA,
        "base_sha": BASE_SHA,
        "class": "product",
        "scope": "pr",
        "verdict": "GO",
        "summary": "Looks good.",
        "findings": [],
        "evidence": {"ci": context["ci"]},
    }
    if reviewer_mode == "none":
        verdict["reviewer"] = None
    if reviewer_mode == "forged":
        verdict["reviewer"] = {
            "family": "anthropic",
            "call_id": "1" * 32,
            "author_family": "anthropic",
            "unexpected_key": "placeholder",
        }
    return verdict


class TestBrokerReviewerIdentity(unittest.TestCase):
    def test_review_with_skill_reviewer_comes_from_broker_not_model(self):
        pack_dir = Path(__file__).resolve().parents[1] / 'review_pack'
        expected_reviewer = {
            "call_id": BROKER_CALL_ID,
            "family": "meta",
            "model": "muse-wonder-1.0",
            "author_family": "openai",
        }
        for reviewer_mode in ("omit", "none", "forged"):
            with self.subTest(reviewer_mode=reviewer_mode):
                context = _make_context()
                context['repo'] = 'sov-console'
                context['files'] = ['src/app.py']
                model_verdict = _make_model_verdict(context, reviewer_mode)
                model_verdict['schema_version'] = 1
                model_verdict['repo'] = 'sov-console'
                model_verdict.pop('summary', None)
                opener = _FakeBrokerOpener(model_verdict)
                with tempfile.TemporaryDirectory() as tmpdir:
                    try:
                        result = review_with_skill(
                            context,
                            pack_dir=pack_dir,
                            base_url="http://127.0.0.1:18790",
                            token="tok_test_1234567890",
                            timeout_s=30.0,
                            opener=opener,
                            api_mode="v1",
                            require_files=True,
                            attempt_log_path=Path(tmpdir) / "attempts.jsonl",
                        )
                    except ReviewSkillError as exc:
                        self.assertIsNone(exc)
                        return
                candidate = result.get("verdict") if isinstance(result, dict) else None
                verdict = candidate if isinstance(candidate, dict) else result
                self.assertEqual(verdict["reviewer"], expected_reviewer)
                self.assertEqual(verdict["verdict"], "GO")

    def test_reviewer_fields_come_from_broker_record_not_verdict(self):
        verdict_obj = {
            "verdict": "GO",
            "reviewer": {"family": "anthropic", "call_id": "1" * 32},
        }
        omitted_verdict_obj = {
            "verdict": "GO",
        }
        none_verdict_obj = {
            "verdict": "GO",
            "reviewer": None,
        }
        forged_extra_key_verdict_obj = {
            "verdict": "GO",
            "reviewer": {
                "family": "anthropic",
                "call_id": "1" * 32,
                "unexpected_key": "junk",
            },
        }
        partial_verdict_obj = {
            "verdict": "GO",
            "reviewer": {"family": "anthropic", "call_id": "1" * 32},
        }
        cases = (
            (
                "top_level",
                verdict_obj,
                {"ok": True, "call_id": BROKER_CALL_ID, "family": "meta", "verdict": verdict_obj},
                (BROKER_CALL_ID, "meta"),
            ),
            (
                "nested_broker_call",
                verdict_obj,
                {
                    "ok": True,
                    "broker_call": {"id": BROKER_CALL_ID, "family": "meta"},
                    "verdict": verdict_obj,
                },
                (BROKER_CALL_ID, "meta"),
            ),
            (
                "omitted_reviewer",
                omitted_verdict_obj,
                {
                    "ok": True,
                    "broker_call": {"id": BROKER_CALL_ID, "family": "meta"},
                    "verdict": omitted_verdict_obj,
                },
                (BROKER_CALL_ID, "meta"),
            ),
            (
                "none_reviewer",
                none_verdict_obj,
                {
                    "ok": True,
                    "call_id": BROKER_CALL_ID,
                    "family": "meta",
                    "verdict": none_verdict_obj,
                },
                (BROKER_CALL_ID, "meta"),
            ),
            (
                "forged_reviewer_unexpected_key",
                forged_extra_key_verdict_obj,
                {
                    "ok": True,
                    "broker_call": {"id": BROKER_CALL_ID, "family": "meta"},
                    "verdict": forged_extra_key_verdict_obj,
                },
                (BROKER_CALL_ID, "meta"),
            ),
            (
                "partial_broker_call_fail_closed",
                partial_verdict_obj,
                {
                    "ok": True,
                    "broker_call": {"id": BROKER_CALL_ID},
                    "verdict": {
                        "verdict": "GO",
                        "reviewer": {"family": "anthropic", "call_id": "1" * 32},
                    },
                },
                (None, None),
            ),
            (
                "partial_top_level_fail_closed",
                partial_verdict_obj,
                {
                    "ok": True,
                    "call_id": BROKER_CALL_ID,
                    "verdict": {
                        "verdict": "GO",
                        "reviewer": {"family": "anthropic", "call_id": "1" * 32},
                    },
                },
                (None, None),
            ),
        )
        for label, case_verdict_obj, rm_res, expected in cases:
            with self.subTest(shape=label):
                self.assertEqual(_reviewer_fields(case_verdict_obj, rm_res), expected)

    def test_review_job_reviewer_identity_comes_from_broker_record(self):
        cases = (
            (
                "broker_call",
                {"broker_call": {"id": BROKER_CALL_ID, "family": "meta"}},
                {
                    "verdict": "APPROVE",
                    "summary": "good",
                    "reviewer_family": "anthropic",
                    "reviewer_call_id": "1" * 32,
                },
                True,
            ),
            (
                "attestation",
                {"attestation": {"id": BROKER_CALL_ID, "family": "meta"}},
                {
                    "verdict": "APPROVE",
                    "summary": "good",
                    "reviewer_family": "openai",
                    "reviewer_call_id": "1" * 32,
                },
                True,
            ),
            (
                "omitted_reviewer_fields",
                {"broker_call": {"id": BROKER_CALL_ID, "family": "meta"}},
                {
                    "verdict": "APPROVE",
                    "summary": "good",
                },
                True,
            ),
            (
                "null_reviewer_fields_and_nested_forged_reviewer",
                {"broker_call": {"id": BROKER_CALL_ID, "family": "meta"}},
                {
                    "verdict": "APPROVE",
                    "summary": "good",
                    "reviewer_family": None,
                    "reviewer_call_id": None,
                    "reviewer": {
                        "family": "anthropic",
                        "call_id": "1" * 32,
                        "unexpected_key": "junk",
                    },
                },
                True,
            ),
            (
                "partial_broker_call_fail_closed",
                {"broker_call": {"id": BROKER_CALL_ID}},
                {
                    "verdict": "APPROVE",
                    "summary": "good",
                    "reviewer_family": "meta",
                    "reviewer_call_id": "1" * 32,
                },
                False,
            ),
        )
        for label, broker_record, review, expected_ok in cases:
            with self.subTest(shape=label):
                review_result = {
                    "ok": True,
                    "author_family": "openai",
                    "review": review,
                }
                review_result.update(broker_record)

                def _review_fn(snapshot, _result=review_result):
                    return _result

                opener = _FakeGitHubOpener()
                res = run_review_job_for_pr(
                    "sovereignworks",
                    "sov-agent",
                    49,
                    read_token="tok_read_1234",
                    review_app_token="tok_rev_1234",
                    sov_agent_token="tok_agent_1234",
                    review_fn=_review_fn,
                    require_author_binding=False,
                    expected_head_sha=HEAD_SHA,
                    opener=opener,
                    api_base="https://api.github.com",
                    allowed_hosts={"api.github.com"},
                )
                summaries = []
                for posted in opener.check_run_payloads:
                    output = posted.get("output") if isinstance(posted.get("output"), dict) else {}
                    summaries.append(output.get("summary") or posted.get("summary") or "")
                summary_text = "\n".join(summaries)
                if expected_ok:
                    self.assertIs(res["ok"], True)
                    self.assertEqual(res["reviewer_family"], "meta")
                    self.assertEqual(res["reviewer_call_id"], BROKER_CALL_ID)
                    self.assertIn("reviewer_family: meta", summary_text)
                    self.assertIn("reviewer_call_id: " + BROKER_CALL_ID, summary_text)
                    self.assertNotIn("anthropic", summary_text)
                    self.assertNotIn("1" * 32, summary_text)
                else:
                    self.assertIs(res["ok"], False)
                    self.assertEqual(res["error_code"], "opposite_family_required")
                    self.assertNotEqual(
                        (res.get("reviewer_family"), res.get("reviewer_call_id")),
                        ("meta", BROKER_CALL_ID),
                    )
                    self.assertNotIn("reviewer_family: meta", summary_text)
                    self.assertNotIn("reviewer_call_id: " + BROKER_CALL_ID, summary_text)


if __name__ == "__main__":
    unittest.main()
