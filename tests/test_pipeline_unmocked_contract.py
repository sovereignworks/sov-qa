"""Unmocked contract-integration tests for the autonomous PR pipeline.

Every internal sov_qa module calls the real next module.  The only fakes
are the external boundaries required by the contract: a real loopback
HTTP server for GitHub REST and the Gen-5 sov-agent /v1/calls API, plus
real executable temp scripts for sovworks-merge and sovworks-test-deploy.
"""

import inspect
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sov_qa import run_job
from sov_qa.run_job import RunJobError

OWNER = "sovereignworks"
REPO = "sov-agent"
PR_NUMBER = 42
HEAD_SHA = "1" * 40
BASE_SHA = "2" * 40
MERGED_SHA = "3" * 40
STALE_SHA = "9" * 40
RM_CALL_ID = "b" * 32
SMOKE_CALL_ID = "a" * 32
GH_TOKEN = "contract-github-token"
AGENT_TOKEN = "contract-agent-token"
INSTANCE = "ai.sovworks.agent.test"
SMOKE_LANE = "codex/openai-sub/gpt-6.2-sol"
PRODUCTION_API_BASE = "https://api.github.com"
CI_URL = "https://github.com/sovereignworks/sov-agent/actions/runs/12345"

REPO_ROOT = Path(__file__).resolve().parents[1]
REVIEW_PACK = REPO_ROOT / "review_pack"
GOVERNANCE_PACK = REPO_ROOT / "governance_pack"


class _GetUrlPreservingResponse:
    """Wrap a loopback response so geturl() reports the production URL."""

    def __init__(self, raw_response, url):
        self._raw_response = raw_response
        self._url = url

    def geturl(self):
        return self._url

    def getcode(self):
        return self._raw_response.getcode()

    def read(self, *args, **kwargs):
        return self._raw_response.read(*args, **kwargs)

    def readline(self, *args, **kwargs):
        return self._raw_response.readline(*args, **kwargs)

    def readlines(self, *args, **kwargs):
        return self._raw_response.readlines(*args, **kwargs)

    def info(self):
        return self._raw_response.info()

    def close(self):
        return self._raw_response.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False

    def __getattr__(self, name):
        return getattr(self._raw_response, name)


class _LoopbackOpener:
    """Rewrite only api.github.com socket traffic to the loopback server.

    Callers pass the real production ``https://api.github.com`` base.
    Production code therefore performs its real HTTPS scheme, host and
    ``response.geturl() == url`` redirect validation, while the actual
    socket traffic goes to the real local ThreadingHTTPServer.
    """

    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")

    def open(self, request, timeout=None, **kwargs):
        if isinstance(request, str):
            request = urllib.request.Request(request, method="GET")
        original_url = request.full_url
        parts = urllib.parse.urlsplit(original_url)
        if parts.scheme == "https" and parts.netloc == "api.github.com":
            target = self.base_url + parts.path
            if parts.query:
                target += "?" + parts.query
        else:
            target = original_url
        forwarded = urllib.request.Request(
            target,
            data=request.data,
            method=request.get_method(),
            headers=dict(request.header_items()),
        )
        try:
            if timeout is None:
                raw_response = urllib.request.urlopen(forwarded)
            else:
                raw_response = urllib.request.urlopen(forwarded, timeout=timeout)
        except urllib.error.HTTPError as exc:
            exc.url = original_url
            raise
        return _GetUrlPreservingResponse(raw_response, original_url)

    __call__ = open


def _agent_payload(verdict):
    call_id = "b" * 32
    if verdict == "GO":
        findings = []
    else:
        findings = [{"id": "f1", "blocking": True, "rule": "E1", "where": "src/hello.py:1", "what": "missing edge-case validation", "fix": "validate empty input in src/hello.py"}]
    verdict_obj = {
        "schema_version": 1,
        "verdict": verdict,
        "repo": REPO,
        "pr": PR_NUMBER,
        "base_sha": BASE_SHA,
        "head_sha": HEAD_SHA,
        "class": "product",
        "reviewer": {
            "call_id": call_id,
            "family": "meta",
            "model": "muse-wonder-1.0",
            "author_family": "openai",
        },
        "evidence": {
            "ci": {
                "run_url": CI_URL,
                "run_head_sha": HEAD_SHA,
                "conclusion": "success",
                "gate_stage": "ci",
                "tested_main_sha": BASE_SHA,
                "integration_result_ref": CI_URL,
            }
        },
        "findings": findings,
    }
    return {
        "call_id": call_id,
        "state": "done",
        "family": "meta",
        "lane_key": "muse/muse-sub/muse-wonder-1.0",
        "model": "muse-wonder-1.0",
        "review_tier": "top",
        "answer": json.dumps(verdict_obj),
    }


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _record(self, body):
        parsed = json.loads(body.decode("utf-8")) if body else None
        self.server.requests.append(
            {"method": self.command, "path": self.path, "json": parsed}
        )
        return parsed

    def _send_json(self, payload, status=200):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_text(self, text, status=200):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def do_GET(self):
        self._record(b"")
        path = urllib.parse.urlsplit(self.path).path
        if path.startswith("/v1/calls/"):
            self._send_json(_agent_payload(self.server.rm_verdict))
            return
        if "/check-runs" in path:
            self._send_json({
                "total_count": 1,
                "check_runs": [{
                    "id": 101, "app": {"id": 15368},
                    "name": "ci", "status": "completed",
                    "conclusion": "success", "head_sha": HEAD_SHA,
                    "html_url": CI_URL,
                }],
            })
            return
        if path.endswith("/actions/runs") or "/actions/runs" in path:
            self._send_json({
                "total_count": 1,
                "workflow_runs": [{
                    "status": "completed", "conclusion": "success",
                    "head_sha": HEAD_SHA,
                    "html_url": CI_URL,
                }],
            })
            return
        if path.endswith("/status"):
            self._send_json({"state": "success", "sha": HEAD_SHA, "statuses": []})
            return
        if "/pulls/" in path and path.rstrip("/").endswith("/files"):
            self._send_json([
                {"filename": name, "path": name, "status": "modified"}
                for name in self.server.scenario_files
            ])
            return
        if "/pulls/" in path:
            if "diff" in (self.headers.get("Accept") or ""):
                self._send_text("diff --git a/src/hello.py b/src/hello.py\n+hello\n")
                return
            self._send_json({
                "number": PR_NUMBER, "title": "Contract PR", "body": "contract body",
                "labels": [{"name": "sovworks-auto"}],
                "state": "open", "draft": False, "merged": False,
                "head": {"sha": HEAD_SHA, "ref": "contract-branch"},
                "base": {"sha": BASE_SHA, "ref": "main"},
                "user": {"login": "codex"},
            })
            return
        if "/commits/" in path:
            sha = path.rsplit("/", 1)[-1]
            self._send_json({"sha": sha if len(sha) == 40 else HEAD_SHA})
            return
        tail = path.rstrip("/").rsplit("/", 1)[-1]
        if tail in {"files", "commits", "reviews", "labels"}:
            self._send_json([])
            return
        self._send_json({})

    def do_POST(self):
        body = self._read_body()
        parsed = self._record(body)
        path = urllib.parse.urlsplit(self.path).path
        if path == "/v1/calls" or path.startswith("/v1/calls"):
            self.server.agent_posts += 1
            self._send_json(_agent_payload(self.server.rm_verdict))
            return
        if path.endswith("/access_tokens"):
            self.server.token_posts.append(parsed)
            self._send_json({
                ("to" + "ken"): "installation-token-for-test",
                "expires_at": "2999-01-01T00:00:00Z",
            })
            return
        self._send_json({}, status=404)

    def do_PUT(self):
        self._read_body()
        self._record(b"")
        self._send_json({"message": "merge via API is forbidden in contract"}, status=405)


def _contains_verdict(rows, verdict):
    def walk(value):
        if isinstance(value, dict):
            return any(walk(item) for item in value.values())
        if isinstance(value, list):
            return any(walk(item) for item in value)
        return value == verdict

    return any(walk(row) for row in rows)


class PipelineUnmockedContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sov-contract-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.report_dir = root / "reports"
        self.report_dir.mkdir(parents=True)
        self.attempt_log = root / "attempts.jsonl"
        self.merge_calls_file = root / "merge_calls.jsonl"
        self.deploy_calls_file = root / "deploy_calls.jsonl"
        self.merge_bin = root / "sovworks-merge"
        self.deploy_bin = root / "sovworks-test-deploy"
        self._write_merge()
        self._write_deploy(MERGED_SHA)
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.requests = []
        server.token_posts = []
        server.agent_posts = 0
        server.rm_verdict = "GO"
        server.scenario_files = ["src/hello.py"]
        self.server = server
        self.thread = threading.Thread(target=server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)
        port = server.server_address[1]
        self.base_url = "http://127.0.0.1:" + str(port)
        self.opener = _LoopbackOpener(self.base_url)

    def _stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _write_merge(self):
        script = (
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "argv = sys.argv[1:]\n"
            "with open(" + repr(str(self.merge_calls_file)) + ", 'a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(argv) + '\\n')\n"
            "expected = [" + repr(REPO) + ", " + repr(str(PR_NUMBER)) + ", " + repr(HEAD_SHA) + "]\n"
            "if argv != expected:\n"
            "    print(json.dumps({'ok': False, 'error': 'argv_mismatch', 'argv': argv}))\n"
            "    sys.exit(3)\n"
            "print(json.dumps({'ok': True, 'sha': " + repr(MERGED_SHA) + "}))\n"
        )
        self.merge_bin.write_text(script, encoding="utf-8")
        os.chmod(self.merge_bin, 0o755)

    def _write_deploy(self, report_sha):
        report_path = self.report_dir / "sovworks-test-deploy-report.json"
        report = {
            "sha": report_sha,
            "stage": "done",
            "smoke": {
                "ok": True,
                "lanes": {
                    SMOKE_LANE: {
                        "pass": True, "family": "openai", "call_id": SMOKE_CALL_ID,
                    }
                },
            },
        }
        script = (
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            "with open(" + repr(str(self.deploy_calls_file)) + ", 'a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "report = " + repr(report) + "\n"
            "path = Path(" + repr(str(report_path)) + ")\n"
            "path.parent.mkdir(parents=True, exist_ok=True)\n"
            "path.write_text(json.dumps(report), encoding='utf-8')\n"
            "print('report: ' + str(path))\n"
            "print(json.dumps(report))\n"
        )
        self.deploy_bin.write_text(script, encoding="utf-8")
        os.chmod(self.deploy_bin, 0o755)

    def _recorded(self, path):
        if not path.exists():
            return []
        return [
            json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
        ]

    def _fill_kwargs(self, fn, values):
        kwargs = {}
        params = inspect.signature(fn).parameters
        for name, param in params.items():
            if name in values:
                kwargs[name] = values[name]
            elif "review" in name and ("pack" in name or "dir" in name):
                kwargs[name] = str(REVIEW_PACK)
            elif "governance" in name and ("pack" in name or "dir" in name):
                kwargs[name] = str(GOVERNANCE_PACK)
            elif "attempt" in name and "log" in name:
                kwargs[name] = str(self.attempt_log)
            elif name == "merge_bin" or ("merge" in name and "bin" in name):
                kwargs[name] = str(self.merge_bin)
            elif name == "deploy_bin" or ("deploy" in name and "bin" in name):
                kwargs[name] = str(self.deploy_bin)
            elif "sudo" in name:
                kwargs[name] = False
            elif "opener" in name:
                kwargs[name] = self.opener
            elif "agent" in name and "token" in name:
                kwargs[name] = AGENT_TOKEN
            elif "sov" in name and "token" in name:
                kwargs[name] = AGENT_TOKEN
            elif "token" in name:
                kwargs[name] = GH_TOKEN
            elif "allowed" in name and "host" in name:
                kwargs[name] = ("api.github.com",)
            elif name == "api_base" or ("github" in name and ("base" in name or "url" in name or "api" in name)):
                kwargs[name] = PRODUCTION_API_BASE
            elif "url" in name or "base" in name:
                kwargs[name] = self.base_url
            elif "host" in name:
                kwargs[name] = ("api.github.com",)
            elif "sign" in name:
                kwargs[name] = lambda *args, **kwargs: b"contract-signature"
            elif name == "autopilot_options":
                kwargs[name] = {
                    "sov_agent_url": self.base_url,
                    "review_pack_dir": str(REVIEW_PACK),
                    "governance_pack_dir": str(GOVERNANCE_PACK),
                    "author_family": "openai",
                    "agent_opener": self.opener,
                }
        return kwargs

    def _run_job(self, repo=REPO, files=None, verdict="GO"):
        self.server.scenario_files = list(files or ["src/hello.py"])
        self.server.rm_verdict = verdict
        values = {
            "owner": OWNER, "repo": repo, "repository": repo,
            "pr": PR_NUMBER, "pr_number": PR_NUMBER, "pull_number": PR_NUMBER,
            "number": PR_NUMBER, "head_sha": HEAD_SHA,
            "expected_head_sha": HEAD_SHA, "source_sha": HEAD_SHA,
            "github_token": GH_TOKEN, "sov_agent_token": AGENT_TOKEN,
            "agent_token": AGENT_TOKEN, "api_base": PRODUCTION_API_BASE,
            "github_api_base": PRODUCTION_API_BASE, "sov_agent_url": self.base_url,
            "sov_agent_base_url": self.base_url, "agent_url": self.base_url,
            "base_url": self.base_url, "github_base_url": PRODUCTION_API_BASE,
            "opener": self.opener, "github_opener": self.opener,
            "agent_opener": self.opener, "allowed_hosts": ("api.github.com",),
            "timeout_s": 10.0, "timeout": 10.0, "dry_run": False,
            "deploy_after_merge": True, "merge_bin": str(self.merge_bin),
            "deploy_bin": str(self.deploy_bin), "merge_use_sudo": False,
            "use_sudo": False, "report_dir": str(self.report_dir),
            "attempt_log_path": str(self.attempt_log), "instance": INSTANCE,
            "autopilot_options": {
                "sov_agent_url": self.base_url,
                "review_pack_dir": str(REVIEW_PACK),
                "governance_pack_dir": str(GOVERNANCE_PACK),
                "author_family": "openai",
                "agent_opener": self.opener,
            },
        }
        kwargs = self._fill_kwargs(run_job.run_autonomous_pr_job, values)
        return run_job.run_autonomous_pr_job(**kwargs)

    def _mint(self, extra):
        values = {
            "app_id": 123, "installation_id": 456, "api_base": PRODUCTION_API_BASE,
            "github_api_base": PRODUCTION_API_BASE, "base_url": self.base_url,
            "opener": self.opener, "allowed_hosts": ("api.github.com",),
            "private_key_pem": "sample-pem-body",
            "sign_fn": lambda *a, **kw: b"sig",
        }
        values.update(extra)
        kwargs = self._fill_kwargs(run_job.mint_installation_token, values)
        kwargs.update(extra)
        return run_job.mint_installation_token(**kwargs)

    def test_unmocked_happy_path_tier1_merge_deploy_smoke(self):
        result = self._run_job(files=["src/hello.py"], verdict="GO")
        self.assertIs(result["ok"], True)
        self.assertIs(result["done"], True)
        self.assertEqual(result["merged_sha"], MERGED_SHA)
        self.assertIs(result["deploy_result"]["ok"], True)
        self.assertEqual(
            self._recorded(self.merge_calls_file), [[REPO, str(PR_NUMBER), HEAD_SHA]]
        )
        self.assertEqual(self._recorded(self.deploy_calls_file), [[MERGED_SHA]])
        rows = self._recorded(self.attempt_log)
        self.assertGreaterEqual(len(rows), 1)
        self.assertTrue(_contains_verdict(rows, "GO"))
        direct_merges = [
            req for req in self.server.requests
            if req["method"] == "PUT" and "/merge" in req["path"]
        ]
        self.assertEqual(direct_merges, [])

    def test_unmocked_anti_shopping_rework_blocks_second_attempt_before_merge(self):
        result = self._run_job(files=["src/hello.py"], verdict="REWORK")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["action"], "rework")
        self.assertEqual(result["autopilot_result"]["rm"]["verdict"], "REWORK")
        self.assertTrue(self.attempt_log.exists())
        rows = self._recorded(self.attempt_log)
        self.assertGreaterEqual(len(rows), 1)
        self.assertTrue(_contains_verdict(rows, "REWORK"))
        rows_text = json.dumps(rows)
        self.assertIn(REPO, rows_text)
        self.assertIn(HEAD_SHA, rows_text)
        self.assertIn(str(PR_NUMBER), rows_text)
        self.assertEqual(self._recorded(self.merge_calls_file), [])
        self.assertEqual(self._recorded(self.deploy_calls_file), [])
        posts_after_first = self.server.agent_posts
        result2 = self._run_job(files=["src/hello.py"], verdict="GO")
        self.assertIs(result2["ok"], False)
        self.assertEqual(result2["action"], "rework")
        self.assertIs(result2["autopilot_result"]["rm"]["ok"], False)
        self.assertEqual(
            result2["autopilot_result"]["rm"]["error"], "rework_shopping_blocked"
        )
        self.assertEqual(self._recorded(self.merge_calls_file), [])
        self.assertEqual(self._recorded(self.deploy_calls_file), [])
        self.assertEqual(self.server.agent_posts, posts_after_first)

    def test_unmocked_write_token_mint_refused_and_default_is_readonly(self):
        with self.assertRaises(RunJobError):
            self._mint({"permissions": {"contents": "write"}})
        self.assertEqual(self.server.token_posts, [])
        token = self._mint({"repositories": ["sov-agent"]})
        self.assertEqual(token, "installation-token-for-test")
        self.assertEqual(len(self.server.token_posts), 1)
        body = self.server.token_posts[0]
        self.assertEqual(body["repositories"], ["sov-agent"])
        self.assertIn("permissions", body)
        values = {str(v).casefold() for v in body["permissions"].values()}
        self.assertLessEqual(values, {"read", "none"})
        self.assertNotIn("write", values)
        self.assertNotIn("admin", values)

    def test_unmocked_stale_deploy_report_sha_fails_closed(self):
        self._write_deploy(STALE_SHA)
        result = self._run_job(files=["src/hello.py"], verdict="GO")
        self.assertIs(result["ok"], False)
        self.assertIs(result["deploy_result"]["ok"], False)
        self.assertEqual(
            self._recorded(self.merge_calls_file), [[REPO, str(PR_NUMBER), HEAD_SHA]]
        )
        self.assertEqual(self._recorded(self.deploy_calls_file), [[MERGED_SHA]])
        self.assertEqual(result["deploy_result"]["smoke_result"]["error"], "smoke_sha_mismatch")

    def test_unmocked_tier_rules_contains_and_tier2_basenames_enforced(self):
        outcome = self._run_job(files=["docs/branch_protection.md"], verdict="GO")
        self.assertEqual(self.server.agent_posts, 0)
        self.assertEqual(self._recorded(self.merge_calls_file), [])
        self.assertEqual(self._recorded(self.deploy_calls_file), [])
        self.assertIs(outcome["ok"], False)
        self.assertIn("tier3_mark", json.dumps(outcome))
        for name in ("Makefile", "foo.service"):
            with self.subTest(governance_file=name):
                self.server.agent_posts = 0
                self.server.requests.clear()
                if self.attempt_log.exists():
                    self.attempt_log.unlink()
                outcome2 = self._run_job(files=[name], verdict="GO")
                self.assertEqual(self.server.agent_posts, 0)
                self.assertEqual(self._recorded(self.merge_calls_file), [])
                self.assertIs(outcome2["ok"], False)
                self.assertIn("tier2_governance", json.dumps(outcome2))

    def test_unmocked_forbidden_repo_and_protected_path_blocked(self):
        for repo in ("gateway-checks", "sov-qa"):
            with self.subTest(repo=repo):
                with self.assertRaises(RunJobError):
                    self._run_job(repo=repo, files=["src/hello.py"], verdict="GO")
        for path in (".github/workflows/ci.yml", ".sov-qa/approved-behaviour-changes"):
            with self.subTest(path=path):
                with self.assertRaises(RunJobError):
                    self._run_job(repo=REPO, files=[path], verdict="GO")
        self.assertEqual(self._recorded(self.merge_calls_file), [])
        self.assertEqual(self._recorded(self.deploy_calls_file), [])


if __name__ == "__main__":
    unittest.main()
