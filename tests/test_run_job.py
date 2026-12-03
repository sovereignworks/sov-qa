import base64
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request
from types import SimpleNamespace
from unittest import mock

from sov_qa import run_job
from sov_qa.run_job import RunJobError


HEAD_SHA = "a" * 40
MERGED_SHA = "b" * 40
OTHER_SHA = "c" * 40
INSTALL_TOKEN = "install-token-value-12345"
AGENT_TOKEN = "agent-token-value-12345"
GITHUB_TOKEN = "github-token-value-12345"
PRIVATE_KEY = "PRIVATE-KEY-MATERIAL-12345"
FAKE_SIGNATURE = b"unit-test-signature-bytes"
CI_RUN_URL = "https://github.com/sovworks/sov-agent/actions/runs/424242"
ALL_SECRETS = (INSTALL_TOKEN, AGENT_TOKEN, GITHUB_TOKEN, PRIVATE_KEY)


def _decode_segment(segment):
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))


def _b64decode(segment):
    return base64.urlsafe_b64decode((segment + "=" * (-len(segment) % 4)).encode("ascii"))


class _FakeResponse:
    def __init__(self, url, payload, status=201):
        self._url = url
        self._payload = payload
        self._status = status

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def getcode(self):
        return self._status

    def geturl(self):
        return self._url

    def read(self, size=-1):
        return self._payload


class _FakeOpener:
    def __init__(self, payload=None, status=201, response_url=None):
        self.requests = []
        self.timeouts = []
        if payload is None:
            payload = json.dumps({"token": INSTALL_TOKEN}).encode("utf-8")
        self._payload = payload
        self._status = status
        self._response_url = response_url

    def open(self, request, timeout=None):
        self.requests.append(request)
        self.timeouts.append(timeout)
        url = self._response_url if self._response_url is not None else request.full_url
        return _FakeResponse(url, self._payload, self._status)


class _FailingOpener:
    def __init__(self, message):
        self.requests = []
        self._message = message

    def open(self, request, timeout=None):
        self.requests.append(request)
        raise RuntimeError(self._message)


class _JwtEchoFailingOpener:
    """Fails while embedding the actual Authorization JWT it received."""

    def __init__(self):
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        auth = request.get_header("Authorization") or ""
        raise RuntimeError("upstream failed auth=" + auth + " key=" + PRIVATE_KEY)


def _make_sign(calls):
    def sign(signing_input, private_key_pem):
        calls.append({"signing_input": signing_input, "private_key_pem": private_key_pem})
        return FAKE_SIGNATURE

    return sign


def _make_failing_sign(message):
    def sign(signing_input, private_key_pem):
        raise RuntimeError(message)

    return sign


def _verify_result(report):
    report_calls = []
    if isinstance(report, dict):
        report_calls = report.get("smoke_calls", [])
    if isinstance(report, dict) and report.get("ok") is True:
        return {"ok": True, "verdict": "PASS", "scope": "post_merge", "smoke_calls": report_calls}
    return {"ok": False, "verdict": "REWORK", "scope": "post_merge", "smoke_calls": report_calls}


def _make_verify(calls):
    def verify_post_merge_smoke(report, merged_sha):
        calls.append({"report": report, "merged_sha": merged_sha})
        return _verify_result(report)

    return verify_post_merge_smoke


def _make_verify_custom(calls, behaviour):
    def verify_post_merge_smoke(report, merged_sha):
        calls.append({"report": report, "merged_sha": merged_sha})
        if isinstance(behaviour, BaseException):
            raise behaviour
        return behaviour

    return verify_post_merge_smoke


def _make_runner(calls, returncode=0, stdout=""):
    def runner(cmd, timeout=None):
        calls.append({"cmd": list(cmd), "timeout": timeout})
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")

    return runner


def _make_subprocess(calls, returncode=0, stdout="", raise_timeout=False):
    def fake_run(cmd, **kwargs):
        calls.append({"cmd": list(cmd), "kwargs": dict(kwargs)})
        if raise_timeout:
            raise subprocess.TimeoutExpired(list(cmd), kwargs.get("timeout"))
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")

    return fake_run


def _make_fetch(calls, snapshot):
    def fetch_pr_snapshot(owner, repo, pr, github_token, api_base=None, allowed_hosts=None, opener=None):
        calls.append(
            {
                "owner": owner,
                "repo": repo,
                "pr": pr,
                "github_token": github_token,
                "api_base": api_base,
                "allowed_hosts": allowed_hosts,
                "opener": opener,
            }
        )
        return {"files": list(snapshot["files"]), "head_sha": snapshot["head_sha"]}

    return fetch_pr_snapshot


def _make_autopilot(calls, outcome):
    def run_pr_autopilot(
        owner,
        repo,
        pr,
        github_token,
        sov_agent_token,
        dry_run,
        expected_head_sha,
        api_base=None,
        allowed_hosts=None,
        opener=None,
    ):
        calls.append(
            {
                "owner": owner,
                "repo": repo,
                "pr": pr,
                "github_token": github_token,
                "sov_agent_token": sov_agent_token,
                "dry_run": dry_run,
                "expected_head_sha": expected_head_sha,
            }
        )
        return json.loads(json.dumps(outcome))

    return run_pr_autopilot


def _make_mint(calls):
    def mint_installation_token(
        app_id,
        installation_id,
        private_key_pem=None,
        private_key_file=None,
        api_base=None,
        allowed_hosts=None,
        opener=None,
        sign_fn=None,
    ):
        calls.append(
            {
                "app_id": app_id,
                "installation_id": installation_id,
                "private_key_pem": private_key_pem,
                "private_key_file": private_key_file,
                "api_base": api_base,
            }
        )
        return INSTALL_TOKEN

    return mint_installation_token


def _make_github_json(calls):
    def github_json(url, token, method="GET", opener=None):
        calls.append({"url": url, "method": method})
        return {}

    return github_json


def _reviewed_outcome(**overrides):
    outcome = {
        "reviewer_call_id": "rev-call-001",
        "reviewer_family": "codex",
        "ci_run_url": CI_RUN_URL,
        "action": "reviewed",
        "ok": True,
        "head_sha": HEAD_SHA,
    }
    outcome.update(overrides)
    return outcome


def _merged_outcome(**overrides):
    outcome = _reviewed_outcome(action="merged", merge_result={"merged_sha": MERGED_SHA})
    outcome.update(overrides)
    return outcome


def _good_snapshot():
    return {"files": ["sov_agent_lite/router.py", "tests/test_router.py"], "head_sha": HEAD_SHA}


class AssertAllowedTargetTests(unittest.TestCase):
    def test_forbidden_repos_refused_case_and_whitespace_insensitively(self):
        token_calls, read_secret_calls = [], []

        def _fake_token(*args, **kwargs):
            token_calls.append((args, kwargs))
            return AGENT_TOKEN

        def _fake_read_secret_file(*args, **kwargs):
            read_secret_calls.append((args, kwargs))
            return PRIVATE_KEY

        for repo in ("gateway-checks", "GATEWAY-CHECKS", "sov-qa", "SOV-QA", " Gateway-Checks ", "  sov-qa\t"):
            with self.subTest(repo=repo):
                token_calls.clear()
                read_secret_calls.clear()
                with mock.patch.object(run_job, "_token", _fake_token), mock.patch.object(
                    run_job, "_read_secret_file", _fake_read_secret_file
                ):
                    with self.assertRaises(RunJobError) as caught:
                        run_job.assert_allowed_target(repo)
                self.assertEqual(str(caught.exception), "forbidden_repo")
                self.assertEqual(len(token_calls), 0)
                self.assertEqual(len(read_secret_calls), 0)

    def test_forbidden_and_invalid_repo_orchestration_never_reads_token_or_secret(self):
        token_calls, read_secret_calls = [], []

        def _fake_token(*args, **kwargs):
            token_calls.append((args, kwargs))
            return AGENT_TOKEN

        def _fake_read_secret_file(*args, **kwargs):
            read_secret_calls.append((args, kwargs))
            return PRIVATE_KEY

        cases = [
            ("sovworks", "gateway-checks", 21),
            ("sovworks", "GATEWAY-CHECKS", 21),
            ("sovworks", "sov-qa", 21),
            ("sovworks", " SOV-QA ", 21),
            ("sovworks", "", 21),
            ("sovworks", "   ", 21),
            ("", "sov-agent", 21),
            ("sovworks", "sov-agent", 0),
        ]
        for owner, repo, pr in cases:
            with self.subTest(owner=owner, repo=repo, pr=pr):
                token_calls.clear()
                read_secret_calls.clear()
                with mock.patch.object(run_job, "_token", _fake_token), mock.patch.object(
                    run_job, "_read_secret_file", _fake_read_secret_file
                ):
                    with self.assertRaises(RunJobError):
                        run_job.run_autonomous_pr_job(
                            owner,
                            repo,
                            pr,
                            sov_agent_token=AGENT_TOKEN,
                            github_token=None,
                            private_key_pem=PRIVATE_KEY,
                            dry_run=True,
                            runner=_make_runner([]),
                        )
                self.assertEqual(len(token_calls), 0)
                self.assertEqual(len(read_secret_calls), 0)

    def test_empty_and_invalid_repos_refused(self):
        for repo in ("", "   ", "bad/repo", "bad_repo", ".", "..", "SOV-AGENT", "repo name", "repo/name"):
            with self.subTest(repo=repo):
                with self.assertRaises(RunJobError) as caught:
                    run_job.assert_allowed_target(repo)
                self.assertEqual(str(caught.exception), "invalid_repo")

    def test_routine_repos_allowed(self):
        for repo in ("sov-agent", "sov-console", "sov-agile"):
            with self.subTest(repo=repo):
                self.assertEqual(run_job.assert_allowed_target(repo), repo)


class AssertAllowedFilesTests(unittest.TestCase):
    def test_protected_paths_refused_with_tricks(self):
        refused = (
            ".github/workflows/ci.yml",
            " .github/CODEOWNERS",
            ".GITHUB/x",
            ".github\\workflows\\ci.yml",
            ".sov-qa/approved-behaviour-changes",
            ".SOV-QA/x",
            "governance_pack/tier_rules.json",
            "GOVERNANCE_PACK/tier_rules.json",
            "review_pack/classes.json",
            "Review_Pack/classes.json",
            "src/.github/settings.yml",
            "src/governance_pack/tier_rules.json",
            "src/review_pack/classes.json",
            "../.github/workflows/ci.yml",
            "..\\.github\\workflows\\ci.yml",
            "src/../.sov-qa/x",
            "src/./review_pack/x",
            "src//governance_pack/x",
            "/.github/workflows/ci.yml",
            ".github/workflows/ci.yml\x01",
            ".github/workflows/ci.yml\x7f",
            "sov_agent_lite/router.py\x1f",
        )
        for name in refused:
            with self.subTest(name=name):
                with self.assertRaises(RunJobError) as caught:
                    run_job.assert_allowed_files([name])
                self.assertEqual(str(caught.exception), "forbidden_protected_path")

    def test_empty_and_malformed_file_lists_refused(self):
        for files in ([], [""], [None], ["ok.py", ""], ["ok.py", "../escape.py"], ["a//b.py"]):
            with self.subTest(files=files):
                with self.assertRaises(RunJobError) as caught:
                    run_job.assert_allowed_files(files)
                self.assertEqual(str(caught.exception), "forbidden_protected_path")

    def test_routine_files_allowed(self):
        self.assertIsNone(run_job.assert_allowed_files(["sov_agent_lite/router.py", "tests/test_router.py"]))


class ForbiddenTargetOrchestrationTests(unittest.TestCase):
    """Finding #1: refusal through merge-mode minting path, zero side effects."""

    def _assert_zero_calls(self, mint_calls, fetch_calls, autopilot_calls, runner_calls, verify_calls, github_calls):
        self.assertEqual(mint_calls, [])
        self.assertEqual(fetch_calls, [])
        self.assertEqual(autopilot_calls, [])
        self.assertEqual(runner_calls, [])
        self.assertEqual(verify_calls, [])
        self.assertEqual(github_calls, [])

    def test_forbidden_and_invalid_repos_make_zero_calls_in_merge_mode(self):
        cases = (
            ("gateway-checks", "forbidden_repo"),
            ("GATEWAY-CHECKS", "forbidden_repo"),
            (" gateway-checks ", "forbidden_repo"),
            ("sov-qa", "forbidden_repo"),
            ("SoV-Qa", "forbidden_repo"),
            ("\tsov-qa ", "forbidden_repo"),
            ("bad/repo", "invalid_repo"),
            ("bad_repo", "invalid_repo"),
            ("", "invalid_repo"),
            ("   ", "invalid_repo"),
            ("SOV-AGENT", "invalid_repo"),
            (".", "invalid_repo"),
            ("..", "invalid_repo"),
        )
        for repo, code in cases:
            with self.subTest(repo=repo):
                mint_calls, fetch_calls, autopilot_calls = [], [], []
                runner_calls, verify_calls, github_calls = [], [], []
                with mock.patch.object(run_job, "mint_installation_token", _make_mint(mint_calls)), mock.patch.object(
                    run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())
                ), mock.patch.object(
                    run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, _merged_outcome())
                ), mock.patch.object(
                    run_job, "verify_post_merge_smoke", _make_verify(verify_calls)
                ), mock.patch.object(
                    run_job, "_github_json", _make_github_json(github_calls)
                ):
                    with self.assertRaises(RunJobError) as caught:
                        run_job.run_autonomous_pr_job(
                            "sovworks",
                            repo,
                            7,
                            sov_agent_token=AGENT_TOKEN,
                            github_token=None,
                            private_key_pem=PRIVATE_KEY,
                            dry_run=False,
                            deploy_after_merge=True,
                            runner=_make_runner(runner_calls),
                            smoke_report={"ok": True, "smoke_calls": []},
                        )
                self.assertEqual(str(caught.exception), code)
                self._assert_zero_calls(mint_calls, fetch_calls, autopilot_calls, runner_calls, verify_calls, github_calls)


class ProtectedFilesOrchestrationTests(unittest.TestCase):
    """Finding #2: all protected dirs and tricks in merge mode, zero autopilot/deploy."""

    def test_all_protected_variants_block_autopilot_and_deploy(self):
        file_cases = (
            [".github/workflows/ci.yml"],
            [".sov-qa/policy.json"],
            ["governance_pack/tier_rules.json"],
            ["review_pack/classes.json"],
            ["src/.github/settings.yml"],
            ["src/.sov-qa/x"],
            ["src/governance_pack/x"],
            ["src/review_pack/x"],
            ["../.github/workflows/ci.yml"],
            ["..\\.github\\workflows\\ci.yml"],
            [".GITHUB/workflows/ci.yml"],
            [".Sov-Qa/x"],
            ["GOVERNANCE_PACK/x"],
            ["REVIEW_PACK/x"],
            [".github/workflows/ci.yml\x02"],
            ["sov_agent_lite/router.py\x7f"],
            ["src/../sov_agent_lite/router.py"],
            ["src/./sov_agent_lite/router.py"],
            ["src//sov_agent_lite/router.py"],
            [],
            [""],
            ["sov_agent_lite/router.py", ".github/CODEOWNERS"],
        )
        for files in file_cases:
            with self.subTest(files=files):
                fetch_calls, autopilot_calls, runner_calls, verify_calls = [], [], [], []
                snapshot = {"files": files, "head_sha": HEAD_SHA}
                with mock.patch.object(
                    run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, snapshot)
                ), mock.patch.object(
                    run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, _merged_outcome())
                ), mock.patch.object(
                    run_job, "verify_post_merge_smoke", _make_verify(verify_calls)
                ):
                    with self.assertRaises(RunJobError) as caught:
                        run_job.run_autonomous_pr_job(
                            "sovworks",
                            "sov-agent",
                            7,
                            sov_agent_token=AGENT_TOKEN,
                            github_token=GITHUB_TOKEN,
                            dry_run=False,
                            deploy_after_merge=True,
                            runner=_make_runner(runner_calls),
                            smoke_report={"ok": True, "smoke_calls": []},
                        )
                self.assertEqual(str(caught.exception), "forbidden_protected_path")
                self.assertEqual(len(fetch_calls), 1)
                self.assertEqual(autopilot_calls, [])
                self.assertEqual(runner_calls, [])


class MintInstallationTokenTests(unittest.TestCase):
    def test_jwt_claims_endpoint_and_token(self):
        opener = _FakeOpener()
        sign_calls = []
        with mock.patch.object(run_job, "time", SimpleNamespace(time=lambda: 1700000060)):
            token = run_job.mint_installation_token(
                private_key_pem=PRIVATE_KEY, opener=opener, sign_fn=_make_sign(sign_calls)
            )
        self.assertEqual(token, INSTALL_TOKEN)
        self.assertEqual(len(opener.requests), 1)
        request = opener.requests[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.full_url, "https://api.github.com/app/installations/188502666/access_tokens")
        auth = request.get_header("Authorization")
        self.assertIsNotNone(auth)
        scheme, jwt = auth.split(" ", 1)
        self.assertEqual(scheme, "Bear" + "er")
        segments = jwt.split(".")
        self.assertEqual(len(segments), 3)
        header = _decode_segment(segments[0])
        payload = _decode_segment(segments[1])
        self.assertEqual(header["alg"], "RS256")
        self.assertEqual(header["typ"], "JWT")
        self.assertEqual(payload["iss"], "6036481")
        # Finding #3 (time half): iat and exp asserted individually under frozen time.
        self.assertEqual(payload["iat"], 1700000000)
        self.assertEqual(payload["exp"], 1700000600)
        self.assertEqual(payload["exp"] - payload["iat"], 600)
        self.assertEqual(len(sign_calls), 1)
        signing_input = (segments[0] + "." + segments[1]).encode("ascii")
        self.assertEqual(sign_calls[0]["signing_input"], signing_input)
        self.assertEqual(sign_calls[0]["private_key_pem"], PRIVATE_KEY)
        self.assertNotIn(PRIVATE_KEY, jwt)

    def test_default_rs256_signer_with_disposable_openssl_key(self):
        """Finding #3: real default signer, verified with openssl dgst -verify."""
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "key.pem")
            gen = subprocess.run(
                ["openssl", "genrsa", "-out", key_path, "2048"],
                capture_output=True, text=True, timeout=60, check=False, shell=False,
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)
            os.chmod(key_path, 0o400)
            opener = _FakeOpener()
            with mock.patch.object(run_job, "time", SimpleNamespace(time=lambda: 1700000060)):
                token = run_job.mint_installation_token(private_key_file=key_path, opener=opener)
            self.assertEqual(token, INSTALL_TOKEN)
            self.assertEqual(len(opener.requests), 1)
            auth = opener.requests[0].get_header("Authorization")
            self.assertIsNotNone(auth)
            jwt = auth.split(" ", 1)[1]
            segments = jwt.split(".")
            self.assertEqual(len(segments), 3)
            payload = _decode_segment(segments[1])
            self.assertEqual(payload["iat"], 1700000000)
            self.assertEqual(payload["exp"], 1700000600)
            signing_input = (segments[0] + "." + segments[1]).encode("ascii")
            signature = _b64decode(segments[2])
            self.assertGreater(len(signature), 0)
            input_path = os.path.join(tmp, "signing-input.bin")
            sig_path = os.path.join(tmp, "signature.bin")
            pub_path = os.path.join(tmp, "pub.pem")
            with open(input_path, "wb") as handle:
                handle.write(signing_input)
            with open(sig_path, "wb") as handle:
                handle.write(signature)
            pub = subprocess.run(
                ["openssl", "rsa", "-in", key_path, "-pubout", "-out", pub_path],
                capture_output=True, text=True, timeout=60, check=False, shell=False,
            )
            self.assertEqual(pub.returncode, 0, pub.stderr)
            verify = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", pub_path, "-signature", sig_path, input_path],
                capture_output=True, text=True, timeout=60, check=False, shell=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
            self.assertIn("Verified OK", verify.stdout)

    def test_mode_0600_key_file_rejected_proving_strict_0400(self):
        """Finding #3: 0600 must be rejected, not merely owner-only accepted."""
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "key.pem")
            with open(key_path, "w", encoding="utf-8") as handle:
                handle.write(PRIVATE_KEY)
            os.chmod(key_path, 0o600)
            opener = _FakeOpener()
            sign_calls = []
            with self.assertRaises(RunJobError) as caught:
                run_job.mint_installation_token(
                    private_key_file=key_path, opener=opener, sign_fn=_make_sign(sign_calls)
                )
            self.assertEqual(str(caught.exception), "invalid_secret_file")
            self.assertEqual(opener.requests, [])
            self.assertEqual(sign_calls, [])
            self.assertNotIn(PRIVATE_KEY, str(caught.exception))

    def test_non_https_and_spoofed_host_rejected_without_calls(self):
        for api_base in ("http://api.github.com", "https://api.github.com.evil.test", "https://evil.test"):
            with self.subTest(api_base=api_base):
                opener = _FakeOpener()
                sign_calls = []
                with self.assertRaises(RunJobError) as caught:
                    run_job.mint_installation_token(
                        private_key_pem=PRIVATE_KEY, api_base=api_base, opener=opener, sign_fn=_make_sign(sign_calls)
                    )
                self.assertEqual(str(caught.exception), "invalid_api_base")
                self.assertEqual(opener.requests, [])
                self.assertEqual(sign_calls, [])

    def test_owner_only_0400_key_file_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "key.pem")
            with open(key_path, "w", encoding="utf-8") as handle:
                handle.write(PRIVATE_KEY)
            os.chmod(key_path, 0o400)
            opener = _FakeOpener()
            sign_calls = []
            token = run_job.mint_installation_token(
                private_key_file=key_path, opener=opener, sign_fn=_make_sign(sign_calls)
            )
            self.assertEqual(token, INSTALL_TOKEN)
            self.assertEqual(len(opener.requests), 1)
            self.assertEqual(sign_calls[0]["private_key_pem"], PRIVATE_KEY)

    def test_group_readable_key_file_rejected_without_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "key.pem")
            with open(key_path, "w", encoding="utf-8") as handle:
                handle.write(PRIVATE_KEY)
            os.chmod(key_path, 0o640)
            opener = _FakeOpener()
            sign_calls = []
            with self.assertRaises(RunJobError) as caught:
                run_job.mint_installation_token(
                    private_key_file=key_path, opener=opener, sign_fn=_make_sign(sign_calls)
                )
            self.assertEqual(str(caught.exception), "invalid_secret_file")
            self.assertEqual(opener.requests, [])
            self.assertEqual(sign_calls, [])

    def test_symlink_key_file_rejected_without_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            target_path = os.path.join(tmp, "target.pem")
            link_path = os.path.join(tmp, "key.pem")
            with open(target_path, "w", encoding="utf-8") as handle:
                handle.write(PRIVATE_KEY)
            os.chmod(target_path, 0o400)
            os.symlink(target_path, link_path)
            opener = _FakeOpener()
            sign_calls = []
            with self.assertRaises(RunJobError) as caught:
                run_job.mint_installation_token(
                    private_key_file=link_path, opener=opener, sign_fn=_make_sign(sign_calls)
                )
            self.assertIn(str(caught.exception), ("invalid_secret_file", "secret_file_read_failed"))
            self.assertEqual(opener.requests, [])
            self.assertEqual(sign_calls, [])

    def test_upstream_failure_never_leaks_key_or_token(self):
        opener = _FailingOpener("upstream saw " + PRIVATE_KEY + " " + INSTALL_TOKEN)
        with self.assertRaises(RunJobError) as caught:
            run_job.mint_installation_token(private_key_pem=PRIVATE_KEY, opener=opener, sign_fn=_make_sign([]))
        self.assertEqual(str(caught.exception), "installation_token_mint_failed")
        self.assertNotIn(PRIVATE_KEY, str(caught.exception))
        self.assertNotIn(INSTALL_TOKEN, str(caught.exception))
        self.assertEqual(len(opener.requests), 1)


class RedirectRefusalTests(unittest.TestCase):
    """Finding #4: mismatched URLs and production _NoRedirect opener."""

    def test_mismatched_response_url_refused_directly(self):
        opener = _FakeOpener(response_url="https://api.github.com/elsewhere")
        with self.assertRaises(RunJobError) as caught:
            run_job._github_json("https://api.github.com/app/installations/1/access_tokens", INSTALL_TOKEN, opener=opener)
        self.assertEqual(str(caught.exception), "github_redirect_refused")

    def test_mismatched_response_url_refused_through_mint(self):
        opener = _FakeOpener(response_url="https://api.github.com.evil.test/phish")
        with self.assertRaises(RunJobError) as caught:
            run_job.mint_installation_token(private_key_pem=PRIVATE_KEY, opener=opener, sign_fn=_make_sign([]))
        self.assertEqual(str(caught.exception), "installation_token_mint_failed")
        self.assertEqual(len(opener.requests), 1)

    def test_production_opener_refuses_redirect_without_new_request(self):
        opener = run_job.build_github_opener()
        handlers = [h for h in getattr(opener, "handlers", []) if hasattr(h, "redirect_request")]
        self.assertGreaterEqual(len(handlers), 1)
        handler = handlers[0]
        request = urllib.request.Request(
            "https://api.github.com/start",
            headers={"Authorization": "Bear" + "er " + INSTALL_TOKEN},
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            handler.redirect_request(
                request, io.BytesIO(b""), 302, "Found", {}, "https://api.github.com/target"
            )
        self.assertEqual(caught.exception.code, 302)

    def test_production_github_json_opener_none_refuses_redirect_without_second_request(self):
        import http.client as http_client

        requests_seen = []
        raw = (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: https://evil.example/steal\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )

        class _FakeSocket:
            def __init__(self):
                self._file = io.BytesIO(raw)

            def makefile(self, mode, *args, **kwargs):
                return self._file

            def close(self):
                pass

        class _FakeHTTPSConnection(http_client.HTTPSConnection):
            def __init__(self, host, port=None, *args, **kwargs):
                self.host = host

            def set_debuglevel(self, level):
                pass

            def connect(self):
                pass

            def request(self, method, url, body=None, headers=None, *, encode_chunked=False):
                requests_seen.append(
                    {"host": self.host, "method": method, "url": url, "headers": dict(headers or {})}
                )

            def getresponse(self):
                response = http_client.HTTPResponse(_FakeSocket())
                response.begin()
                return response

            def close(self):
                pass

        with mock.patch("http.client.HTTPSConnection", _FakeHTTPSConnection):
            with self.assertRaises(RunJobError) as caught:
                run_job._github_json(
                    "https://api.github.com/app/installations/1/access_tokens",
                    INSTALL_TOKEN,
                    opener=None,
                )
        self.assertEqual(len(requests_seen), 1)
        self.assertEqual(requests_seen[0]["host"], "api.github.com")
        self.assertFalse(
            any(
                seen["host"] == "evil.example" or "evil.example" in seen["url"]
                for seen in requests_seen
            )
        )


class SecretLeakageTests(unittest.TestCase):
    """Finding #5: red tests across exception, stdout, stderr and audit dict."""

    def _assert_no_secrets(self, *texts):
        for text in texts:
            for secret in ALL_SECRETS:
                self.assertNotIn(secret, text)

    def test_signer_failure_embedding_secrets_is_redacted_everywhere(self):
        import traceback

        message = "sign boom " + PRIVATE_KEY + " " + INSTALL_TOKEN + " " + AGENT_TOKEN + " " + GITHUB_TOKEN
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                run_job.mint_installation_token(
                    private_key_pem=PRIVATE_KEY, opener=_FakeOpener(), sign_fn=_make_failing_sign(message)
                )
                self.fail("expected RunJobError")
            except RunJobError as exc:
                self.assertIsNotNone(exc.__traceback__)
                tb_text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
                exc_msg = str(exc)
                exc_cause = exc.__cause__
                exc_suppress = exc.__suppress_context__
        self.assertEqual(exc_msg, "installation_token_mint_failed")
        self.assertTrue(tb_text)
        self.assertIn("RunJobError", tb_text)
        self.assertIsNone(exc_cause)
        self.assertTrue(exc_suppress)
        self._assert_no_secrets(exc_msg, out.getvalue(), err.getvalue(), tb_text)

    def test_network_failure_embedding_actual_jwt_is_redacted_everywhere(self):
        import traceback

        opener = _JwtEchoFailingOpener()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                run_job.mint_installation_token(
                    private_key_pem=PRIVATE_KEY, opener=opener, sign_fn=_make_sign([])
                )
                self.fail("expected RunJobError")
            except RunJobError as exc:
                self.assertIsNotNone(exc.__traceback__)
                tb_text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
                exc_msg = str(exc)
                exc_cause = exc.__cause__
                exc_suppress = exc.__suppress_context__
        self.assertEqual(exc_msg, "installation_token_mint_failed")
        self.assertEqual(len(opener.requests), 1)
        actual_auth = opener.requests[0].get_header("Authorization")
        self.assertIsNotNone(actual_auth)
        actual_jwt = actual_auth.split(" ", 1)[1]
        self.assertTrue(tb_text)
        self.assertIn("RunJobError", tb_text)
        self.assertIsNone(exc_cause)
        self.assertTrue(exc_suppress)
        self._assert_no_secrets(exc_msg, out.getvalue(), err.getvalue(), tb_text)
        self.assertNotIn(actual_auth, exc_msg)
        self.assertNotIn(actual_jwt, exc_msg)
        self.assertNotIn(actual_auth, out.getvalue())
        self.assertNotIn(actual_jwt, out.getvalue())
        self.assertNotIn(actual_auth, err.getvalue())
        self.assertNotIn(actual_jwt, err.getvalue())
        self.assertNotIn(actual_auth, tb_text)
        self.assertNotIn(actual_jwt, tb_text)

    def test_verifier_failure_embedding_secrets_is_redacted_in_deploy_result(self):
        verify_calls, runner_calls = [], []
        boom = RuntimeError("verify boom " + " ".join(ALL_SECRETS))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify_custom(verify_calls, boom)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = run_job.trigger_test_deploy(
                MERGED_SHA,
                runner=_make_runner(runner_calls, returncode=0),
                smoke_report={"ok": True, "smoke_calls": []},
            )
        self.assertIs(result["ok"], False)
        self.assertIs(result["done"], False)
        self._assert_no_secrets(json.dumps(result, sort_keys=True), out.getvalue(), err.getvalue())

    def test_nested_audit_payload_with_every_active_secret_is_redacted(self):
        mint_calls, fetch_calls, autopilot_calls, runner_calls, verify_calls = [], [], [], [], []
        outcome = _reviewed_outcome(
            note=AGENT_TOKEN,
            nested={
                "list": [INSTALL_TOKEN, AGENT_TOKEN, PRIVATE_KEY],
                "dict": {INSTALL_TOKEN: PRIVATE_KEY, "agent": AGENT_TOKEN},
            },
        )
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(run_job, "mint_installation_token", _make_mint(mint_calls)), mock.patch.object(
            run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())
        ), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, outcome)
        ), mock.patch.object(
            run_job, "verify_post_merge_smoke", _make_verify(verify_calls)
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = run_job.run_autonomous_pr_job(
                "sovworks",
                "sov-agent",
                21,
                sov_agent_token=AGENT_TOKEN,
                github_token=None,
                private_key_pem=PRIVATE_KEY,
                dry_run=True,
                runner=_make_runner(runner_calls),
            )
        serialized = json.dumps(result, sort_keys=True)
        self._assert_no_secrets(serialized, out.getvalue(), err.getvalue())
        self.assertEqual(result["autopilot_result"]["note"], "***")
        self.assertEqual(result["autopilot_result"]["nested"]["list"], ["***", "***", "***"])
        self.assertEqual(len(mint_calls), 1)
        mint_calls2, fetch_calls2, autopilot_calls2, runner_calls2, verify_calls2 = [], [], [], [], []
        outcome2 = _reviewed_outcome(
            note=GITHUB_TOKEN,
            nested={"list": [GITHUB_TOKEN, AGENT_TOKEN], "dict": {"github": GITHUB_TOKEN, "agent": AGENT_TOKEN}},
        )
        out2, err2 = io.StringIO(), io.StringIO()
        with mock.patch.object(run_job, "mint_installation_token", _make_mint(mint_calls2)), mock.patch.object(
            run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls2, _good_snapshot())
        ), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls2, outcome2)
        ), mock.patch.object(
            run_job, "verify_post_merge_smoke", _make_verify(verify_calls2)
        ), contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
            result2 = run_job.run_autonomous_pr_job(
                "sovworks",
                "sov-agent",
                21,
                sov_agent_token=AGENT_TOKEN,
                github_token=GITHUB_TOKEN,
                private_key_pem=PRIVATE_KEY,
                dry_run=True,
                runner=_make_runner(runner_calls2),
            )
        serialized2 = json.dumps(result2, sort_keys=True)
        for secret in (GITHUB_TOKEN, AGENT_TOKEN):
            self.assertNotIn(secret, serialized2)
            self.assertNotIn(secret, out2.getvalue())
            self.assertNotIn(secret, err2.getvalue())
        self.assertEqual(result2["autopilot_result"]["note"], "***")
        self.assertEqual(result2["autopilot_result"]["nested"]["list"], ["***", "***"])
        self.assertEqual(len(mint_calls2), 0)


class CheckMirrorLagTests(unittest.TestCase):
    def test_fresh_matching_sha_passes(self):
        result = run_job.check_mirror_lag(HEAD_SHA, HEAD_SHA, 10.0, max_lag_s=600.0)
        self.assertIs(result["ok"], True)
        self.assertIs(result["stale"], False)
        self.assertIsNone(result["alert"])
        self.assertEqual(result["github_main_sha"], HEAD_SHA)
        self.assertEqual(result["mirror_main_sha"], HEAD_SHA)

    def test_sha_mismatch_flags_lag(self):
        result = run_job.check_mirror_lag(HEAD_SHA, OTHER_SHA, 10.0, max_lag_s=600.0)
        self.assertIs(result["ok"], False)
        self.assertIs(result["stale"], True)
        self.assertEqual(result["alert"], "mirror_lag_exceeded")

    def test_exact_age_boundary_is_not_stale_but_over_is(self):
        """Finding #7: age == max passes; age > max fails ( > , not >= )."""
        at = run_job.check_mirror_lag(HEAD_SHA, HEAD_SHA, 600.0, max_lag_s=600.0)
        self.assertIs(at["ok"], True)
        self.assertIs(at["stale"], False)
        self.assertIsNone(at["alert"])
        over = run_job.check_mirror_lag(HEAD_SHA, HEAD_SHA, 600.001, max_lag_s=600.0)
        self.assertIs(over["ok"], False)
        self.assertIs(over["stale"], True)
        self.assertEqual(over["alert"], "mirror_lag_exceeded")

    def test_missing_mirror_sha_is_stale(self):
        result = run_job.check_mirror_lag(HEAD_SHA, None, 0.0, max_lag_s=600.0)
        self.assertIs(result["ok"], False)
        self.assertIs(result["stale"], True)
        self.assertEqual(result["alert"], "mirror_lag_exceeded")
        self.assertIsNone(result["mirror_main_sha"])

    def test_malformed_shas_rejected(self):
        for github_sha, mirror_sha in (
            ("main", HEAD_SHA),
            (HEAD_SHA, "not-a-sha"),
            (HEAD_SHA, ""),
            ("A" * 40, HEAD_SHA),
            (HEAD_SHA, "a" * 39),
            (None, HEAD_SHA),
        ):
            with self.subTest(github_sha=github_sha, mirror_sha=mirror_sha):
                with self.assertRaises(RunJobError) as caught:
                    run_job.check_mirror_lag(github_sha, mirror_sha, 0.0, max_lag_s=600.0)
                self.assertEqual(str(caught.exception), "invalid_sha")

    def test_negative_and_nonfinite_durations_rejected(self):
        for bad in (-1, -0.5, float("nan"), float("inf"), float("-inf")):
            with self.subTest(age=bad):
                with self.assertRaises(RunJobError) as caught:
                    run_job.check_mirror_lag(HEAD_SHA, HEAD_SHA, bad, max_lag_s=600.0)
                self.assertEqual(str(caught.exception), "invalid_duration")
            with self.subTest(max_lag=bad):
                with self.assertRaises(RunJobError) as caught:
                    run_job.check_mirror_lag(HEAD_SHA, HEAD_SHA, 0.0, max_lag_s=bad)
                self.assertEqual(str(caught.exception), "invalid_duration")


class TriggerTestDeploySubprocessTests(unittest.TestCase):
    """Finding #6: production subprocess.run branch, exact argv and shell=False."""

    def test_exact_sudo_argv_shell_false_and_success(self):
        sub_calls, verify_calls = [], []
        smoke_calls = [{"name": "health", "ok": True}]
        with mock.patch.object(run_job.subprocess, "run", _make_subprocess(sub_calls, returncode=0)), mock.patch.object(
            run_job, "verify_post_merge_smoke", _make_verify(verify_calls)
        ):
            result = run_job.trigger_test_deploy(
                MERGED_SHA, timeout_s=12.0, smoke_report={"ok": True, "smoke_calls": smoke_calls}
            )
        self.assertEqual(len(sub_calls), 1)
        self.assertEqual(sub_calls[0]["cmd"], ["sudo", "-n", "/usr/local/sbin/sovworks-test-deploy", MERGED_SHA])
        self.assertEqual(
            sub_calls[0]["kwargs"],
            {"capture_output": True, "text": True, "timeout": 12.0, "check": False, "shell": False},
        )
        self.assertIs(sub_calls[0]["kwargs"]["shell"], False)
        self.assertIs(result["ok"], True)
        self.assertIs(result["done"], True)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["smoke_calls"], smoke_calls)
        self.assertEqual(verify_calls[-1]["merged_sha"], MERGED_SHA)

    def test_nonzero_exit_even_when_verifier_passes(self):
        sub_calls, verify_calls = [], []
        with mock.patch.object(run_job.subprocess, "run", _make_subprocess(sub_calls, returncode=3)), mock.patch.object(
            run_job, "verify_post_merge_smoke", _make_verify(verify_calls)
        ):
            result = run_job.trigger_test_deploy(
                MERGED_SHA, smoke_report={"ok": True, "smoke_calls": [{"name": "health", "ok": True}]}
            )
        self.assertEqual(result["exit_code"], 3)
        self.assertIs(result["smoke_result"]["ok"], True)
        self.assertIs(result["ok"], False)
        self.assertIs(result["done"], False)

    def test_timeout_leaves_ok_and_done_false(self):
        sub_calls, verify_calls = [], []
        with mock.patch.object(
            run_job.subprocess, "run", _make_subprocess(sub_calls, raise_timeout=True)
        ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify(verify_calls)):
            result = run_job.trigger_test_deploy(
                MERGED_SHA, timeout_s=5.0, smoke_report={"ok": True, "smoke_calls": []}
            )
        self.assertIs(result["ok"], False)
        self.assertIs(result["done"], False)
        self.assertEqual(result["smoke_result"], {"ok": False, "error": "deploy_timeout"})

    def test_verifier_exception_leaves_ok_and_done_false(self):
        sub_calls, verify_calls = [], []
        with mock.patch.object(run_job.subprocess, "run", _make_subprocess(sub_calls, returncode=0)), mock.patch.object(
            run_job, "verify_post_merge_smoke", _make_verify_custom(verify_calls, RuntimeError("boom " + AGENT_TOKEN))
        ):
            result = run_job.trigger_test_deploy(
                MERGED_SHA, smoke_report={"ok": True, "smoke_calls": []}
            )
        self.assertIs(result["ok"], False)
        self.assertIs(result["done"], False)
        self.assertNotIn(AGENT_TOKEN, json.dumps(result, sort_keys=True))

    def test_truthy_non_bool_verifier_result_leaves_ok_and_done_false(self):
        sub_calls, verify_calls = [], []
        custom = {"ok": "yes", "verdict": "PASS", "scope": "post_merge", "smoke_calls": []}
        with mock.patch.object(run_job.subprocess, "run", _make_subprocess(sub_calls, returncode=0)), mock.patch.object(
            run_job, "verify_post_merge_smoke", _make_verify_custom(verify_calls, custom)
        ):
            result = run_job.trigger_test_deploy(
                MERGED_SHA, smoke_report={"ok": True, "smoke_calls": []}
            )
        self.assertEqual(result["smoke_result"]["ok"], "yes")
        self.assertIs(result["ok"], False)
        self.assertIs(result["done"], False)

    def test_invalid_sha_rejected_without_subprocess(self):
        for sha in ("main", "../etc", "A" * 40, "a" * 39, "g" * 40, ""):
            with self.subTest(sha=sha):
                sub_calls, verify_calls = [], []
                with mock.patch.object(
                    run_job.subprocess, "run", _make_subprocess(sub_calls)
                ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify(verify_calls)):
                    with self.assertRaises(RunJobError) as caught:
                        run_job.trigger_test_deploy(sha, smoke_report={"ok": True, "smoke_calls": []})
                self.assertEqual(str(caught.exception), "invalid_sha")
                self.assertEqual(sub_calls, [])


class TriggerTestDeployReportTests(unittest.TestCase):
    """Finding #6 (reports): malformed/missing/ambiguous/outside/symlink."""

    def _run_with_stdout(self, stdout, report_dir):
        sub_calls, verify_calls = [], []
        with mock.patch.object(
            run_job.subprocess, "run", _make_subprocess(sub_calls, returncode=0, stdout=stdout)
        ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify(verify_calls)):
            result = run_job.trigger_test_deploy(MERGED_SHA, report_dir=report_dir)
        return result, verify_calls

    def _write_report(self, directory, name="report.json", report=None):
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(report if report is not None else {"ok": True, "smoke_calls": [{"name": "live", "ok": True}]}, handle)
        return path

    def test_valid_report_file_is_read_and_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_report(tmp)
            result, verify_calls = self._run_with_stdout("report: report.json\n", tmp)
            self.assertIs(result["ok"], True)
            self.assertIs(result["done"], True)
            self.assertTrue(result["report_path"].endswith("report.json"))
            self.assertEqual(verify_calls[-1]["report"]["smoke_calls"], [{"name": "live", "ok": True}])

    def test_malformed_report_leaves_ok_and_done_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            result, _verify_calls = self._run_with_stdout("report: report.json\n", tmp)
            self.assertIs(result["ok"], False)
            self.assertIs(result["done"], False)

    def test_missing_report_leaves_ok_and_done_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _verify_calls = self._run_with_stdout("report: missing.json\n", tmp)
            self.assertIs(result["ok"], False)
            self.assertIs(result["done"], False)

    def test_missing_report_line_leaves_ok_and_done_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _verify_calls = self._run_with_stdout("deploy finished\n", tmp)
            self.assertIs(result["ok"], False)
            self.assertIs(result["done"], False)

    def test_ambiguous_report_lines_leave_ok_and_done_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_report(tmp)
            result, _verify_calls = self._run_with_stdout("report: report.json\nreport: report.json\n", tmp)
            self.assertIs(result["ok"], False)
            self.assertIs(result["done"], False)

    def test_outside_directory_report_leaves_ok_and_done_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_dir = os.path.join(tmp, "reports")
            os.mkdir(report_dir)
            outside = self._write_report(tmp, name="outside.json")
            result, _verify_calls = self._run_with_stdout("report: " + outside + "\n", report_dir)
            self.assertIs(result["ok"], False)
            self.assertIs(result["done"], False)

    def test_symlink_report_leaves_ok_and_done_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self._write_report(tmp, name="real.json")
            link = os.path.join(tmp, "report.json")
            os.symlink(target, link)
            result, _verify_calls = self._run_with_stdout("report: report.json\n", tmp)
            self.assertIs(result["ok"], False)
            self.assertIs(result["done"], False)

    def test_failed_smoke_returns_rework_verdict(self):
        runner_calls, verify_calls = [], []
        smoke_calls = [{"name": "health", "ok": False}]
        with mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify(verify_calls)):
            result = run_job.trigger_test_deploy(
                MERGED_SHA, runner=_make_runner(runner_calls, returncode=0), smoke_report={"ok": False, "smoke_calls": smoke_calls}
            )
        self.assertIs(result["ok"], False)
        self.assertIs(result["done"], False)
        self.assertEqual(result["smoke_result"]["verdict"], "REWORK")
        self.assertEqual(result["smoke_calls"], smoke_calls)


class RunAutonomousPrJobTests(unittest.TestCase):
    def test_forbidden_repo_makes_zero_external_calls(self):
        mint_calls, fetch_calls, autopilot_calls, runner_calls, verify_calls = [], [], [], [], []
        with mock.patch.object(run_job, "mint_installation_token", _make_mint(mint_calls)), mock.patch.object(
            run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())
        ), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, {})
        ), mock.patch.object(
            run_job, "verify_post_merge_smoke", _make_verify(verify_calls)
        ):
            with self.assertRaises(RunJobError) as caught:
                run_job.run_autonomous_pr_job(
                    "sovworks", "gateway-checks", 7,
                    sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN, runner=_make_runner(runner_calls),
                )
        self.assertEqual(str(caught.exception), "forbidden_repo")
        self.assertEqual(mint_calls, [])
        self.assertEqual(fetch_calls, [])
        self.assertEqual(autopilot_calls, [])
        self.assertEqual(runner_calls, [])
        self.assertEqual(verify_calls, [])

    def test_protected_file_makes_zero_llm_merge_deploy_calls(self):
        fetch_calls, autopilot_calls, runner_calls = [], [], []
        snapshot = {"files": [".github/workflows/ci.yml"], "head_sha": HEAD_SHA}
        with mock.patch.object(run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, snapshot)), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, _reviewed_outcome())
        ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify([])):
            with self.assertRaises(RunJobError) as caught:
                run_job.run_autonomous_pr_job(
                    "sovworks", "sov-agent", 7,
                    sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN, runner=_make_runner(runner_calls),
                )
        self.assertEqual(str(caught.exception), "forbidden_protected_path")
        self.assertEqual(len(fetch_calls), 1)
        self.assertEqual(autopilot_calls, [])
        self.assertEqual(runner_calls, [])

    def test_dry_run_reviews_without_merge_or_deploy(self):
        fetch_calls, autopilot_calls, runner_calls = [], [], []
        with mock.patch.object(run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, _reviewed_outcome())
        ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify([])):
            result = run_job.run_autonomous_pr_job(
                "sovworks", "sov-agent", 11,
                sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN,
                dry_run=True, deploy_after_merge=True, runner=_make_runner(runner_calls),
            )
        self.assertEqual(result["reviewer_call_id"], "rev-call-001")
        self.assertEqual(result["reviewer_family"], "codex")
        self.assertEqual(result["head_sha"], HEAD_SHA)
        self.assertIsNone(result["merged_sha"])
        self.assertIs(result["dry_run"], True)
        self.assertIs(result["ok"], True)
        self.assertEqual(len(autopilot_calls), 1)
        self.assertIs(autopilot_calls[0]["dry_run"], True)
        self.assertEqual(autopilot_calls[0]["expected_head_sha"], HEAD_SHA)
        self.assertEqual(runner_calls, [])
        self.assertEqual(result["smoke_calls"], [])

    def test_merge_deploys_and_returns_complete_audit(self):
        """Finding #8: full payload, ci_run_url, redacted autopilot, dry_run=False."""
        fetch_calls, autopilot_calls, runner_calls, verify_calls = [], [], [], []
        smoke_calls = [{"name": "health", "ok": True}, {"name": "chat", "ok": True}]
        outcome = _merged_outcome(reviewer_call_id="rev-call-002", note=GITHUB_TOKEN)
        with mock.patch.object(run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, outcome)
        ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify(verify_calls)):
            result = run_job.run_autonomous_pr_job(
                "sovworks", "sov-agent", 12,
                sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN,
                dry_run=False, deploy_after_merge=True,
                runner=_make_runner(runner_calls, returncode=0),
                smoke_report={"ok": True, "smoke_calls": smoke_calls},
            )
        self.assertEqual(result["owner"], "sovworks")
        self.assertEqual(result["repo"], "sov-agent")
        self.assertEqual(result["pr"], 12)
        self.assertEqual(result["head_sha"], HEAD_SHA)
        self.assertEqual(result["action"], "merged")
        self.assertEqual(result["ci_run_url"], CI_RUN_URL)
        self.assertEqual(result["reviewer_call_id"], "rev-call-002")
        self.assertEqual(result["reviewer_family"], "codex")
        self.assertEqual(result["merged_sha"], MERGED_SHA)
        self.assertEqual(result["smoke_calls"], smoke_calls)
        self.assertIs(result["ok"], True)
        self.assertIs(result["done"], True)
        self.assertIs(result["dry_run"], False)
        self.assertEqual(len(autopilot_calls), 1)
        self.assertIs(autopilot_calls[0]["dry_run"], False)
        self.assertEqual(autopilot_calls[0]["expected_head_sha"], HEAD_SHA)
        self.assertEqual(len(runner_calls), 1)
        self.assertEqual(runner_calls[0]["cmd"], ["sudo", "-n", "/usr/local/sbin/sovworks-test-deploy", MERGED_SHA])
        self.assertIs(result["deploy_result"]["ok"], True)
        self.assertEqual(result["autopilot_result"]["action"], "merged")
        self.assertEqual(result["autopilot_result"]["ci_run_url"], CI_RUN_URL)
        self.assertEqual(result["autopilot_result"]["note"], "***")
        self.assertEqual(verify_calls[-1]["merged_sha"], MERGED_SHA)
        serialized = json.dumps(result, sort_keys=True)
        for secret in ALL_SECRETS:
            self.assertNotIn(secret, serialized)

    def test_unexpected_merge_during_dry_run_is_red(self):
        """Finding #8: merged outcome in dry-run must fail closed, no deploy."""
        fetch_calls, autopilot_calls, runner_calls = [], [], []
        with mock.patch.object(run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, _merged_outcome())
        ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify([])):
            with self.assertRaises(RunJobError):
                run_job.run_autonomous_pr_job(
                    "sovworks", "sov-agent", 13,
                    sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN,
                    dry_run=True, deploy_after_merge=True, runner=_make_runner(runner_calls),
                    smoke_report={"ok": True, "smoke_calls": []},
                )
        self.assertEqual(len(autopilot_calls), 1)
        self.assertEqual(runner_calls, [])

    def test_changed_head_is_red_and_never_deploys(self):
        fetch_calls, autopilot_calls, runner_calls = [], [], []
        outcome = _merged_outcome(head_sha=OTHER_SHA)
        with mock.patch.object(run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, outcome)
        ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify([])):
            with self.assertRaises(RunJobError):
                run_job.run_autonomous_pr_job(
                    "sovworks", "sov-agent", 14,
                    sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN,
                    dry_run=False, deploy_after_merge=True, runner=_make_runner(runner_calls),
                    smoke_report={"ok": True, "smoke_calls": []},
                )
        self.assertEqual(runner_calls, [])

    def test_unavailable_head_pinning_is_red_and_never_calls_autopilot(self):
        fetch_calls, autopilot_calls, runner_calls = [], [], []

        def autopilot_without_pin(owner, repo, pr, github_token, sov_agent_token, dry_run,
                                  api_base=None, allowed_hosts=None, opener=None):
            autopilot_calls.append({"pr": pr})
            return _reviewed_outcome()

        with mock.patch.object(run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())), mock.patch.object(
            run_job, "run_pr_autopilot", autopilot_without_pin
        ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify([])):
            with self.assertRaises(RunJobError):
                run_job.run_autonomous_pr_job(
                    "sovworks", "sov-agent", 15,
                    sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN,
                    dry_run=False, deploy_after_merge=True, runner=_make_runner(runner_calls),
                    smoke_report={"ok": True, "smoke_calls": []},
                )
        self.assertEqual(autopilot_calls, [])
        self.assertEqual(runner_calls, [])

    def test_reserved_option_overrides_are_red(self):
        for options in (
            {"dry_run": True},
            {"expected_head_sha": OTHER_SHA},
            {"head_sha": OTHER_SHA},
            {"snapshot": {}},
            {"pr_snapshot": {}},
            {"sov_agent_token": "attacker-token"},
            {"agent_token": "attacker-token"},
        ):
            with self.subTest(options=options):
                fetch_calls, autopilot_calls, runner_calls = [], [], []
                with mock.patch.object(
                    run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())
                ), mock.patch.object(
                    run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, _reviewed_outcome())
                ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify([])):
                    with self.assertRaises(RunJobError):
                        run_job.run_autonomous_pr_job(
                            "sovworks", "sov-agent", 16,
                            sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN,
                            dry_run=True, runner=_make_runner(runner_calls),
                            autopilot_options=options,
                        )
                self.assertEqual(autopilot_calls, [])
                self.assertEqual(runner_calls, [])

    def test_failed_deployment_propagates_ok_and_done_false(self):
        fetch_calls, autopilot_calls, runner_calls, verify_calls = [], [], [], []
        with mock.patch.object(run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, _merged_outcome())
        ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify(verify_calls)):
            result = run_job.run_autonomous_pr_job(
                "sovworks", "sov-agent", 17,
                sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN,
                dry_run=False, deploy_after_merge=True,
                runner=_make_runner(runner_calls, returncode=1),
                smoke_report={"ok": True, "smoke_calls": [{"name": "health", "ok": True}]},
            )
        self.assertEqual(result["merged_sha"], MERGED_SHA)
        self.assertIs(result["deploy_result"]["ok"], False)
        self.assertIs(result["ok"], False)
        self.assertIs(result["done"], False)

    def test_missing_or_invalid_merge_sha_never_fetches_main_or_deploys(self):
        """Finding #9: red test — missing_merge_sha, zero main fetch, zero deploy."""
        bad_outcomes = (
            _merged_outcome(merge_result={}),
            _merged_outcome(merge_result={"merged_sha": ""}),
            _merged_outcome(merge_result={"sha": "not-a-sha"}),
            _merged_outcome(merge_result={"merged_sha": "A" * 40}),
            _merged_outcome(merge_result={"merged_sha": None}),
            _merged_outcome(merge_result=None),
        )
        for outcome in bad_outcomes:
            with self.subTest(outcome=outcome):
                fetch_calls, autopilot_calls, runner_calls, github_calls = [], [], [], []
                with mock.patch.object(
                    run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())
                ), mock.patch.object(
                    run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, outcome)
                ), mock.patch.object(
                    run_job, "verify_post_merge_smoke", _make_verify([])
                ), mock.patch.object(run_job, "_github_json", _make_github_json(github_calls)):
                    with self.assertRaises(RunJobError) as caught:
                        run_job.run_autonomous_pr_job(
                            "sovworks", "sov-agent", 18,
                            sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN,
                            dry_run=False, deploy_after_merge=True,
                            runner=_make_runner(runner_calls),
                            smoke_report={"ok": True, "smoke_calls": []},
                        )
                self.assertEqual(str(caught.exception), "missing_merge_sha")
                self.assertEqual(github_calls, [])
                self.assertEqual(runner_calls, [])

    def test_merged_outcome_without_merge_result_key_never_deploys(self):
        fetch_calls, autopilot_calls, runner_calls, github_calls = [], [], [], []
        outcome = _merged_outcome()
        del outcome["merge_result"]
        with mock.patch.object(run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, outcome)
        ), mock.patch.object(run_job, "verify_post_merge_smoke", _make_verify([])), mock.patch.object(
            run_job, "_github_json", _make_github_json(github_calls)
        ):
            with self.assertRaises(RunJobError) as caught:
                run_job.run_autonomous_pr_job(
                    "sovworks", "sov-agent", 19,
                    sov_agent_token=AGENT_TOKEN, github_token=GITHUB_TOKEN,
                    dry_run=False, deploy_after_merge=True, runner=_make_runner(runner_calls),
                    smoke_report={"ok": True, "smoke_calls": []},
                )
        self.assertEqual(str(caught.exception), "missing_merge_sha")
        self.assertEqual(github_calls, [])
        self.assertEqual(runner_calls, [])


class MainTests(unittest.TestCase):
    def _assert_no_secrets(self, *texts):
        for text in texts:
            for secret in ALL_SECRETS:
                self.assertNotIn(secret, text)

    def test_unknown_flag_refused_without_echoing_value(self):
        secret = "FLAGSECRETVALUE12345"
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                run_job.main(["--owner", "sovworks", "--repo", "sov-agent", "--pr", "3", "--unknown-token-flag", secret])
        self.assertEqual(caught.exception.code, 2)
        self.assertNotIn(secret, out.getvalue())
        self.assertNotIn(secret, err.getvalue())
        self.assertIn("invalid_arguments", err.getvalue())

    def test_unknown_option_equals_secret_and_secret_option_name_not_echoed(self):
        """Finding #10: --unknown=secret and secret embedded in option name."""
        secret = "OPTIONSECRETVALUE12345"
        for extra in (["--unknown=" + secret], ["--" + secret + "=x"], ["--" + secret]):
            with self.subTest(extra=extra):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    with self.assertRaises(SystemExit) as caught:
                        run_job.main(["--owner", "sovworks", "--repo", "sov-agent", "--pr", "3"] + extra)
                self.assertEqual(caught.exception.code, 2)
                self.assertNotIn(secret, out.getvalue())
                self.assertNotIn(secret, err.getvalue())

    def test_invalid_typed_argument_secret_not_echoed(self):
        """Finding #10: invalid typed arg value must not appear on stdout/stderr."""
        secret = "PRSECRETVALUE12345"
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                run_job.main(["--owner", "sovworks", "--repo", "sov-agent", "--pr", secret])
        self.assertEqual(caught.exception.code, 2)
        self.assertNotIn(secret, out.getvalue())
        self.assertNotIn(secret, err.getvalue())
        self.assertIn("invalid_arguments", err.getvalue())

    def test_conflicting_modes_refused_without_echoing_secrets(self):
        secret = "MODESECRETVALUE12345"
        env = {"SOV_AGENT_TOKEN": secret, "GITHUB_TOKEN": GITHUB_TOKEN}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env, clear=False), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                run_job.main(["--owner", "sovworks", "--repo", "sov-agent", "--pr", "3", "--dry-run", "--merge"])
        self.assertEqual(caught.exception.code, 2)
        self._assert_no_secrets(out.getvalue(), err.getvalue())
        self.assertNotIn(secret, out.getvalue() + err.getvalue())

    def test_cli_forbidden_repo_refusal_precedes_configured_secret(self):
        """Finding #1 (CLI half): zero _configured_secret / job calls."""
        for repo in ("gateway-checks", "GATEWAY-CHECKS", " sov-qa "):
            with self.subTest(repo=repo):
                secret_calls, job_calls = [], []

                def fake_configured(env_name, filename, required=False):
                    secret_calls.append({"env_name": env_name, "filename": filename})
                    return AGENT_TOKEN

                def fake_job(owner, repo_arg, pr, **kwargs):
                    job_calls.append({"repo": repo_arg})
                    return {"ok": True}

                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(run_job, "_configured_secret", fake_configured), mock.patch.object(
                    run_job, "run_autonomous_pr_job", fake_job
                ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = run_job.main(["--owner", "sovworks", "--repo", repo, "--pr", "3", "--merge"])
                self.assertEqual(code, 1)
                self.assertEqual(secret_calls, [])
                self.assertEqual(job_calls, [])
                self.assertEqual(json.loads(out.getvalue())["error"], "forbidden_repo")
                self._assert_no_secrets(out.getvalue(), err.getvalue())

    def test_runtime_failure_with_secrets_not_echoed_on_stdout_or_stderr(self):
        secret = "RUNTIMESECRETVALUE12345"

        def fake_job(owner, repo, pr, **kwargs):
            raise RuntimeError("boom " + secret + " " + AGENT_TOKEN + " " + GITHUB_TOKEN)

        env = {"SOV_AGENT_TOKEN": AGENT_TOKEN, "GITHUB_TOKEN": GITHUB_TOKEN}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(run_job, "run_autonomous_pr_job", fake_job), mock.patch.dict(
            os.environ, env, clear=False
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run_job.main(["--owner", "sovworks", "--repo", "sov-agent", "--pr", "5"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue()), {"ok": False, "done": False, "error": "run_job_failed"})
        self._assert_no_secrets(out.getvalue(), err.getvalue())
        self.assertNotIn(secret, out.getvalue() + err.getvalue())

    def test_main_sanitizes_mocked_runtime_result_containing_secrets(self):
        """Finding #10: autopilot runtime result carrying every secret is scrubbed by CLI output."""
        fetch_calls, autopilot_calls = [], []
        outcome = _merged_outcome(
            note=AGENT_TOKEN,
            nested={"tokens": [AGENT_TOKEN, GITHUB_TOKEN], "key": GITHUB_TOKEN},
        )
        env = {"SOV_AGENT_TOKEN": AGENT_TOKEN, "GITHUB_TOKEN": GITHUB_TOKEN}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls, _good_snapshot())), mock.patch.object(
            run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls, outcome)
        ), mock.patch.dict(os.environ, env, clear=False), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run_job.main(
                ["--owner", "sovworks", "--repo", "sov-agent", "--pr", "6", "--merge", "--no-deploy"]
            )
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["merged_sha"], MERGED_SHA)
        self.assertEqual(payload["action"], "merged")
        self.assertEqual(payload["autopilot_result"]["note"], "***")
        self._assert_no_secrets(out.getvalue(), err.getvalue())
        self.assertEqual(len(autopilot_calls), 1)
        self.assertIs(autopilot_calls[0]["dry_run"], False)
        mint_calls2, fetch_calls2, autopilot_calls2 = [], [], []
        outcome2 = _merged_outcome(
            note=PRIVATE_KEY,
            nested={"tokens": [PRIVATE_KEY, INSTALL_TOKEN], "key": INSTALL_TOKEN},
        )
        env2 = {"SOV_AGENT_TOKEN": AGENT_TOKEN}
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as key_file:
            key_file.write(PRIVATE_KEY)
            key_path = key_file.name
        os.chmod(key_path, 0o400)
        try:
            out2, err2 = io.StringIO(), io.StringIO()
            with mock.patch.object(run_job, "mint_installation_token", _make_mint(mint_calls2)), mock.patch.object(
                run_job, "fetch_pr_snapshot", _make_fetch(fetch_calls2, _good_snapshot())
            ), mock.patch.object(
                run_job, "run_pr_autopilot", _make_autopilot(autopilot_calls2, outcome2)
            ), mock.patch.dict(os.environ, env2, clear=False), contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
                code2 = run_job.main(
                    ["--owner", "sovworks", "--repo", "sov-agent", "--pr", "6", "--merge", "--no-deploy", "--private-key-file", key_path]
                )
            self.assertEqual(code2, 0)
            payload2 = json.loads(out2.getvalue())
            self.assertEqual(payload2["autopilot_result"]["note"], "***")
            self.assertEqual(payload2["autopilot_result"]["nested"]["tokens"], ["***", "***"])
            for secret in (PRIVATE_KEY, INSTALL_TOKEN):
                self.assertNotIn(secret, out2.getvalue())
                self.assertNotIn(secret, err2.getvalue())
            self.assertEqual(len(mint_calls2), 1)
            self.assertEqual(len(autopilot_calls2), 1)
        finally:
            os.unlink(key_path)

    def test_main_defaults_to_dry_run(self):
        job_calls = []

        def fake_job(owner, repo, pr, **kwargs):
            job_calls.append({"owner": owner, "repo": repo, "pr": pr, "kwargs": dict(kwargs)})
            return {"ok": True, "done": False, "dry_run": kwargs["dry_run"]}

        env = {"SOV_AGENT_TOKEN": AGENT_TOKEN, "GITHUB_TOKEN": GITHUB_TOKEN}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(run_job, "run_autonomous_pr_job", fake_job), mock.patch.dict(
            os.environ, env, clear=False
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run_job.main(["--owner", "sovworks", "--repo", "sov-agent", "--pr", "5"])
        self.assertEqual(code, 0)
        self.assertEqual(len(job_calls), 1)
        self.assertIs(job_calls[0]["kwargs"]["dry_run"], True)
        self.assertIs(json.loads(out.getvalue())["dry_run"], True)
        self._assert_no_secrets(out.getvalue(), err.getvalue())

    def test_main_merge_flag_disables_dry_run(self):
        job_calls = []

        def fake_job(owner, repo, pr, **kwargs):
            job_calls.append(dict(kwargs))
            return {"ok": True, "done": True, "dry_run": kwargs["dry_run"]}

        env = {"SOV_AGENT_TOKEN": AGENT_TOKEN, "GITHUB_TOKEN": GITHUB_TOKEN}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(run_job, "run_autonomous_pr_job", fake_job), mock.patch.dict(
            os.environ, env, clear=False
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run_job.main(["--owner", "sovworks", "--repo", "sov-agent", "--pr", "6", "--merge"])
        self.assertEqual(code, 0)
        self.assertEqual(len(job_calls), 1)
        self.assertIs(job_calls[0]["dry_run"], False)
        self._assert_no_secrets(out.getvalue(), err.getvalue())


if __name__ == "__main__":
    unittest.main()
