"""Real-socket contracts for the dry-run fixes and review-token helper.

The sovworks-review-token and sovworks-merge tests verify consumer-side
contracts using executable temporary stubs. PR #20 is tier1_auto and requires
no governance LLM call.

No production credentials, databases, or services are used. This file has not
been executed as part of its authorship.
"""

import copy
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sov_qa import read_token, rm_skill_runner
from sov_qa.auto_merge_orchestrator import OrchestratorError, fetch_ci_evidence
from sov_qa.pr_picker import (
    fetch_open_prs_with_etag,
    pick_merge_candidates,
    pick_review_candidates,
)
from sov_qa.read_token import pinned_pack_dirs, scoped_review_token
from sov_qa.review_job import ReviewJobError, run_review_job_for_pr
from sov_qa.run_job import RunJobError, run_merge_handoff_for_pr
from sov_qa.safety_poll import run_safety_poll_sweep


OWNER = "sovereignworks"
REPO = "sov-agent"
HEAD_SHA = "1" * 40
BASE_SHA = "2" * 40
MERGED_SHA = "3" * 40
GH_TOKEN = "contract-github-token"
AGENT_TOKEN = "contract-agent-token"
API_BASE = "https://api.github.com"
ALLOWED_HOSTS = {"api.github.com"}
REPO_PATH = f"/repos/{OWNER}/{REPO}"
CI_URL = (
    f"https://github.com/{OWNER}/{REPO}"
    "/actions/runs/999001/job/1"
)
AUTHOR_TRAILER = "Sov-Author-Call-Id: call_author_20"


class _GetUrlPreservingResponse:
    def __init__(self, raw_response, url):
        self._raw_response = raw_response
        self._url = url

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self._raw_response.close()
        return False

    def __getattr__(self, name):
        return getattr(self._raw_response, name)


class _LoopbackOpener:
    """Preserve GitHub URL validation while sending requests over loopback."""

    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")
        self._transport = urllib.request.build_opener(
            urllib.request.ProxyHandler({})
        )

    def open(self, request, timeout=None, **kwargs):
        if isinstance(request, str):
            request = urllib.request.Request(request, method="GET")
        original_url = request.full_url
        parts = urllib.parse.urlsplit(original_url)
        if parts.scheme != "https" or parts.netloc != "api.github.com":
            raise AssertionError(f"Unexpected external URL: {original_url}")
        target = self.base_url + parts.path
        if parts.query:
            target += "?" + parts.query
        forwarded = urllib.request.Request(
            target,
            data=request.data,
            method=request.get_method(),
            headers=dict(request.header_items()),
        )
        try:
            response = self._transport.open(forwarded, timeout=timeout)
        except urllib.error.HTTPError as exc:
            exc.url = original_url
            raise
        return _GetUrlPreservingResponse(response, original_url)

    __call__ = open


def _pr(number, labelled):
    return {
        "number": number,
        "title": "feat: probes",
        "body": "feat: probes\n\n" + AUTHOR_TRAILER + "\n",
        "labels": [{"name": "sovworks-auto"}] if labelled else [],
        "state": "open",
        "draft": False,
        "merged": False,
        "mergeable": True,
        "updated_at": "2023-11-14T22:13:20Z",
        "head": {"sha": HEAD_SHA, "ref": f"contract-pr-{number}"},
        "base": {"sha": BASE_SHA, "ref": "main"},
        "user": {"login": "sov-gateway-admin[bot]"},
    }


def _ci_check():
    return {
        "id": 501,
        "name": "test-pg17",
        "status": "completed",
        "conclusion": "success",
        "head_sha": HEAD_SHA,
        "app": {"id": 15368},
        "html_url": CI_URL,
    }


def _review_check():
    return {
        "id": 9001,
        "name": "review/cross-family",
        "status": "completed",
        "conclusion": "success",
        "head_sha": HEAD_SHA,
        "app": {"id": 6029924},
        "started_at": "2023-11-14T22:15:00Z",
    }


def _verdict():
    return {
        "schema_version": 1,
        "verdict": "GO",
        "scope": "pr",
        "repo": REPO,
        "pr": 20,
        "base_sha": BASE_SHA,
        "head_sha": HEAD_SHA,
        "class": "broker-core",
        "reviewer": {
            "call_id": "11111111222222223333333344444444",
            "family": "anthropic",
            "model": "claude-opus-5-5",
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
        "findings": [],
    }


class _Fixture:
    def __init__(self):
        self.prs = [_pr(19, False), _pr(20, True)]
        self.pr20_files = ["sov_agent_lite/router_lifecycle.py", "sov_agent_lite/server.py", "tests/test_6d6ae54d_probes_e2e_attack.py"]
        self.commit_message = "feat: probes\n\n" + AUTHOR_TRAILER + "\n"
        self.checks = [_ci_check()]
        self.total_count = None
        self.posted_checks = []
        self.actions_runs_hits = 0
        self.revoke_count = 0
        self.revoke_authorizations = []
        self.github_requests = []
        self.broker_calls = []
        self.attestation_requests = []
        self.unexpected_requests = []
        self.broker_rejections = []
        self.lanes = [
            {"family": "openai", "review_tier": "top", "capability": "top_tier_review"},
            {"family": "anthropic", "review_tier": "top", "capability": "top_tier_review"},
        ]


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    @property
    def fixture(self):
        return self.server.fixture

    def _send(self, payload, status=200, content_type="application/json"):
        if status == 204:
            data = b""
        elif content_type == "application/json":
            data = json.dumps(payload).encode("utf-8")
        else:
            data = payload.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _unexpected(self):
        self.fixture.unexpected_requests.append((self.command, self.path))
        self._send({"error": "unexpected_contract_request"}, 404)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        state = self.fixture
        if self.server.role == "broker":
            state.attestation_requests.append(path)
            if path == "/v1/calls/call_author_20/attestation":
                self._send({
                    "ok": True,
                    "id": "call_author_20",
                    "state": "done",
                    "lane_key": "codex/openai-sub/gpt-6-astra",
                    "family": "openai",
                    "review_tier": "top",
                    "created_at": 1700000000.0,
                    "caller": "sovworks-author",
                    "target_repo": "sovereignworks/sov-agent",
                    "target_branch": "contract-pr-20",
                    "finished_at": 1699999990.0,
                })
            elif path in {"/v1/calls/call_unknown_99/attestation", "/v1/calls/call_unknown_99"}:
                self._send({"ok": False, "error": "call_not_found"}, 404)
            else:
                self._unexpected()
            return

        state.github_requests.append(("GET", self.path))
        if path.startswith(REPO_PATH + "/actions/runs"):
            state.actions_runs_hits += 1
            self._send({"message": "Resource not accessible"}, 403)
        elif path == REPO_PATH + "/pulls":
            query = urllib.parse.parse_qs(
                urllib.parse.urlsplit(self.path).query
            )
            if query != {"state": ["open"], "per_page": ["100"]}:
                self._unexpected()
                return
            self._send(state.prs)
        elif path == REPO_PATH + "/pulls/20/files":
            self._send([{
                "filename": filename,
                "path": filename,
                "status": "modified",
                "additions": 1,
                "deletions": 0,
                "patch": "@@ -0,0 +1 @@\n+PROBE_ENABLED = True\n",
            } for filename in state.pr20_files])
        elif path == REPO_PATH + "/pulls/20":
            if "diff" in (self.headers.get("Accept") or ""):
                self._send(
                    "".join(
                        f"diff --git a/{filename} b/{filename}\n"
                        f"--- a/{filename}\n"
                        f"+++ b/{filename}\n"
                        "@@ -0,0 +1 @@\n+PROBE_ENABLED = True\n"
                        for filename in state.pr20_files
                    ),
                    content_type="text/plain; charset=utf-8",
                )
            else:
                self._send(state.prs[1])
        elif path == REPO_PATH + f"/commits/{HEAD_SHA}/check-suites":
            self._send({
                "total_count": 1,
                "check_suites": [{
                    "id": 1,
                    "head_sha": HEAD_SHA,
                    "created_at": "2023-11-14T22:13:20Z",
                }],
            })
        elif path == REPO_PATH + f"/commits/{HEAD_SHA}/check-runs":
            checks = copy.deepcopy(state.checks)
            checks.extend(
                {
                    **copy.deepcopy(payload),
                    "id": 9001 + index,
                    "app": {"id": 6029924},
                }
                for index, payload in enumerate(state.posted_checks)
            )
            self._send({
                "total_count": (
                    len(checks)
                    if state.total_count is None
                    else state.total_count
                ),
                "check_runs": checks,
            })
        elif path == REPO_PATH + f"/commits/{HEAD_SHA}":
            self._send({
                "sha": HEAD_SHA,
                "commit": {"message": state.commit_message},
            })
        elif path == REPO_PATH + f"/commits/{BASE_SHA}":
            self._send({"sha": BASE_SHA, "commit": {"message": "base"}})
        elif path == REPO_PATH + f"/commits/{HEAD_SHA}/status":
            self._send({"state": "success", "sha": HEAD_SHA, "statuses": []})
        elif path in {
            REPO_PATH + "/pulls/20/reviews",
            REPO_PATH + "/issues/20/comments",
        }:
            self._send([])
        else:
            self._unexpected()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        path = urllib.parse.urlsplit(self.path).path
        state = self.fixture
        if self.server.role == "broker" and path == "/v1/calls":
            state.broker_calls.append(payload)
            excluded = payload.get("exclude_family", "")
            if isinstance(excluded, str):
                excluded = {
                    item.strip() for item in excluded.split(",") if item.strip()
                }
            else:
                excluded = set(excluded)
            select = payload.get("select") or {}
            lanes = [
                lane for lane in state.lanes
                if lane["family"] not in excluded
                and all(lane.get(key) == value for key, value in select.items())
            ]
            if not lanes:
                state.broker_rejections.append(payload)
                self._send({"error": "no_eligible_lane"}, 409)
                return
            lane = next(
                (lane for lane in lanes if lane["family"] == "anthropic"),
                lanes[0],
            )
            answer = _verdict()
            answer["reviewer"]["family"] = lane["family"]
            self._send({
                "id": "c_11111111222222223333333344444444",
                "call_id": "c_11111111222222223333333344444444",
                "state": "done",
                "family": lane["family"],
                "review_tier": lane["review_tier"],
                "lane_key": "claude/anthropic-sub/claude-opus-5-5",
                "model": "claude-opus-5-5",
                "answer": json.dumps(answer),
            })
        elif (
            self.server.role == "github"
            and path == REPO_PATH + "/check-runs"
        ):
            state.github_requests.append(("POST", self.path))
            state.posted_checks.append(payload)
            self._send({"id": 9001, **payload}, 201)
        else:
            self._unexpected()

    def do_DELETE(self):
        self.fixture.github_requests.append(("DELETE", self.path))
        if (
            self.server.role == "github"
            and self.path == "/installation/token"
        ):
            self.fixture.revoke_count += 1
            self.fixture.revoke_authorizations.append(
                self.headers.get("Authorization")
            )
            self._send(None, 204)
        else:
            self._unexpected()


class DryRunNineFixesE2EContract(unittest.TestCase):
    def setUp(self):
        self.fixture = _Fixture()
        self.temp = tempfile.TemporaryDirectory(prefix="dryrun-contract-")
        self.addCleanup(self.temp.cleanup)
        self.temp_path = Path(self.temp.name)
        self.gh_url = self._start_server("github")
        self.broker_url = self._start_server("broker")
        self.gh_opener = _LoopbackOpener(self.gh_url)
        self.gh_options = {
            "opener": self.gh_opener,
            "api_base": API_BASE,
            "allowed_hosts": ALLOWED_HOSTS,
        }
        # Keep real loopback broker requests independent of ambient proxies.
        self._set_env("NO_PROXY", "127.0.0.1,localhost")
        self._set_env("no_proxy", "127.0.0.1,localhost")

    def _start_server(self, role):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.fixture = self.fixture
        server.role = role
        self.addCleanup(server.server_close)
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        thread.start()
        self.addCleanup(self._stop_server, server, thread)
        return f"http://127.0.0.1:{server.server_address[1]}"

    def _stop_server(self, server, thread):
        server.shutdown()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(), "Loopback server did not stop")

    def _set_env(self, name, value):
        old = os.environ.get(name)
        present = name in os.environ

        def restore():
            if present:
                os.environ[name] = old
            else:
                os.environ.pop(name, None)

        self.addCleanup(restore)
        os.environ[name] = value

    def _script(self, name, source):
        script = self.temp_path / name
        script.write_text(
            f"#!{sys.executable}\n" + source,
            encoding="utf-8",
        )
        script.chmod(0o700)
        return script

    def _open_prs(self, token=GH_TOKEN):
        response = fetch_open_prs_with_etag(
            OWNER, REPO, github_token=token, **self.gh_options
        )
        self.assertFalse(response["not_modified"])
        self.assertEqual([pr["number"] for pr in response["prs"]], [19, 20])
        return response["prs"]

    def _review(self, dry_run=True, token=GH_TOKEN):
        return run_review_job_for_pr(
            OWNER,
            REPO,
            20,
            read_token=token,
            review_app_token=token,
            sov_agent_token=AGENT_TOKEN,
            expected_head_sha=HEAD_SHA,
            dry_run=dry_run,
            agent_url=self.broker_url,
            mirror_root="/nonexistent/mirror/path",
            timeout_s=30,
            **self.gh_options,
        )

    def _assert_no_boundary_errors(self):
        self.assertEqual(self.fixture.unexpected_requests, [])
        self.assertEqual(self.fixture.broker_rejections, [])
        self.assertEqual(self.fixture.actions_runs_hits, 0)

    def test_e2e_pr20_dryrun_and_live_review_with_review_token_helper(self):
        script = self._script(
            "sovworks-review-token",
            'print("gh" + "s_" + "reviewtok999")\n',
        )
        state_path = self.temp_path / "poll-state.json"
        with scoped_review_token(
            cmd=[str(script)], **self.gh_options
        ) as review_token:
            minted_review_token = "gh" + "s_" + "reviewtok999"
            self.assertEqual(review_token, minted_review_token)
            candidates = pick_review_candidates(
                OWNER,
                REPO,
                self._open_prs(review_token),
                github_token=review_token,
                **self.gh_options,
            )
            self.assertEqual([candidate["pr"] for candidate in candidates], [20])

            def dispatch(candidate, *, read_token, dry_run):
                self.assertEqual(candidate["pr"], 20)
                self.assertEqual(candidate["head_sha"], HEAD_SHA)
                self.assertIs(dry_run, True)
                return self._review(dry_run=dry_run, token=read_token)

            summary = run_safety_poll_sweep(
                OWNER,
                [REPO],
                github_token=review_token,
                dry_run=True,
                state_path=state_path,
                review_dispatch_fn=dispatch,
                grace_s=0,
                now_fn=lambda: 1700001000.0,
                **self.gh_options,
            )
            self.assertIs(summary["ok"], True, summary)
            self.assertIs(summary["dry_run"], True)
            self.assertEqual(len(summary["dispatched"]), 1)
            self.assertEqual(self.fixture.actions_runs_hits, 0)
            self.assertEqual(len(self.fixture.posted_checks), 0)
            self.assertFalse(state_path.exists())
            self.assertFalse(any(
                method == "POST"
                for method, path in self.fixture.github_requests
            ))
            would_post = summary["dispatched"][0]["would_post_check_run"]
            self.assertEqual(would_post["name"], "review/cross-family")
            self.assertEqual(would_post["head_sha"], HEAD_SHA)
            self.assertEqual(would_post["conclusion"], "success")

            before_live = len(self.fixture.broker_calls)
            live = self._review(dry_run=False, token=review_token)
            self.assertIs(live["ok"], True, live)
            self.assertGreater(len(self.fixture.broker_calls), before_live)
            self.assertEqual(len(self.fixture.posted_checks), 1)
            posted = self.fixture.posted_checks[0]
            self.assertEqual(posted["name"], "review/cross-family")
            self.assertEqual(posted["conclusion"], "success")
            self.assertEqual(posted["head_sha"], HEAD_SHA)
            self.assertGreaterEqual(len(self.fixture.broker_calls), 2)
            for payload in self.fixture.broker_calls:
                self.assertEqual(payload.get("select"), {"review_tier": "top", "capability": "top_tier_review"})
                self.assertEqual(payload.get("exclude_family"), "openai")
            for name, serialized in (
                ("summary", json.dumps(summary)),
                ("would_post", json.dumps(would_post)),
                ("posted_checks", json.dumps(self.fixture.posted_checks)),
            ):
                with self.subTest(serialized_output=name):
                    self.assertNotIn(minted_review_token, serialized)
                    self.assertNotIn(AGENT_TOKEN, serialized)
            self.assertIn(
                "/v1/calls/call_author_20/attestation",
                self.fixture.attestation_requests,
            )
            self.assertEqual(self.fixture.revoke_count, 0)

        self.assertEqual(self.fixture.revoke_count, 1)
        self.assertEqual(
            self.fixture.revoke_authorizations,
            ["token " + minted_review_token],
        )
        self._assert_no_boundary_errors()

    def test_fail_closed_missing_or_conflicting_author_call_id_and_ci_tampering(self):
        self._set_env("SOV_QA_AUTHOR_FAMILIES", "openai")
        cases = [
            ("missing", "feat: probes\n", "feat: probes\n"),
            (
                "conflicting",
                "feat: probes\n\n" + AUTHOR_TRAILER + "\n",
                "feat: probes\n\nSov-Author-Call-Id: call_other_99\n",
            ),
            (
                "unknown",
                "feat: probes\n\nSov-Author-Call-Id: call_unknown_99\n",
                "feat: probes\n\nSov-Author-Call-Id: call_unknown_99\n",
            ),
        ]
        for name, body, message in cases:
            with self.subTest(author_case=name):
                self.fixture.prs[1]["body"] = body
                self.fixture.commit_message = message
                expected_error = {
                    "missing": "author_call_id_missing",
                    "conflicting": "ambiguous_author_call_id",
                    "unknown": "author_attestation_failed",
                }[name]
                with self.assertRaises(ReviewJobError) as caught:
                    self._review()
                self.assertEqual(str(caught.exception), expected_error)
                self.assertEqual(self.fixture.posted_checks, [])
                self.assertEqual(self.fixture.broker_calls, [])

        malformed_cases = [
            ("review_only", [_review_check()], 1, "ci_run_missing"),
            ("truncated", [_ci_check()], 2, "ci_run_missing"),
            ("null_entry", [_ci_check(), None], 2, "github_api_unknown"),
            (
                "in_progress_alongside_completed",
                [
                    _ci_check(),
                    {
                        **_ci_check(),
                        "id": 502,
                        "status": "in_progress",
                        "conclusion": None,
                    },
                ],
                2,
                "ci_run_missing",
            ),
        ]
        for app in (None, {}, {"id": None}, {"id": "15368"}, {"id": True}):
            check = _ci_check()
            if app is None:
                del check["app"]
            else:
                check["app"] = app
            malformed_cases.append(
                (f"invalid_app_{app!r}", [check], 1, "github_api_unknown")
            )

        for name, checks, total, error in malformed_cases:
            with self.subTest(ci_case=name):
                self.fixture.checks = checks
                self.fixture.total_count = total
                with self.assertRaisesRegex(
                    OrchestratorError, "^" + error + "$"
                ):
                    fetch_ci_evidence(
                        OWNER,
                        REPO,
                        HEAD_SHA,
                        github_token=GH_TOKEN,
                        **self.gh_options,
                    )

        with self.subTest(pinned_packs=True):
            # Production defines its installation root as parents[1].
            install_root = Path(read_token.__file__).resolve().parents[1]
            packs = pinned_pack_dirs()
            self.assertEqual(len(packs), 2)
            self.assertEqual(
                set(packs),
                {
                    install_root / "review_pack",
                    install_root / "governance_pack",
                },
            )
            for pack in packs:
                self.assertTrue(pack.is_dir())
                self.assertFalse(pack.is_symlink())
                self.assertNotEqual(pack, install_root)
                self.assertTrue(pack.is_relative_to(install_root))
                self.assertEqual(pack, pack.resolve())
                for walk_root, directories, files in os.walk(
                    pack, followlinks=False
                ):
                    for entry in (
                        Path(walk_root),
                        *(Path(walk_root) / name for name in directories + files),
                    ):
                        self.assertFalse(entry.is_symlink(), str(entry))
                        self.assertTrue(
                            entry.resolve().is_relative_to(install_root),
                            str(entry),
                        )

        self.assertEqual(self.fixture.posted_checks, [])
        self._assert_no_boundary_errors()

    def test_real_positional_sovworks_merge_handoff_and_merge_picker(self):
        argv_path = self.temp_path / "merge-invocations.jsonl"
        script = self._script(
            "sovworks-merge",
            "import json\n"
            "import sys\n"
            f"with open({str(argv_path)!r}, 'a', encoding='utf-8') as stream:\n"
            "    stream.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            f"print({MERGED_SHA!r})\n",
        )
        completed = {
            **_review_check(),
            "id": 9001,
            "started_at": "2026-12-03T12:00:00Z",
        }
        queued = {
            **completed,
            "id": 9002,
            "status": "queued",
            "conclusion": None,
            "started_at": None,
        }
        self.fixture.checks = [_ci_check(), queued, completed]
        candidates = pick_merge_candidates(
            OWNER,
            REPO,
            self._open_prs(),
            github_token=GH_TOKEN,
            **self.gh_options,
        )
        self.assertEqual(candidates, [])

        older_queued = {**queued, "id": 8000, "started_at": None}
        self.fixture.checks = [_ci_check(), older_queued, completed]
        candidates = pick_merge_candidates(
            OWNER,
            REPO,
            self._open_prs(),
            github_token=GH_TOKEN,
            **self.gh_options,
        )
        self.assertEqual([candidate["pr"] for candidate in candidates], [20])
        self.fixture.checks = [_ci_check(), completed]

        options = {
            **self.gh_options,
            "github_token": GH_TOKEN,
            "expected_head_sha": HEAD_SHA,
            "required_label": "sovworks-auto",
            "deploy_after_merge": False,
            "merge_use_sudo": False,
            "merge_bin": str(script),
        }
        dry = run_merge_handoff_for_pr(
            OWNER, REPO, 20, dry_run=True, **options
        )
        self.assertIs(dry["ok"], True)
        self.assertEqual(dry["action"], "dry_run")
        self.assertEqual(
            dry["would_merge_cmd"],
            [str(script), REPO, "20", HEAD_SHA],
        )
        self.assertFalse(argv_path.exists())

        live = run_merge_handoff_for_pr(
            OWNER, REPO, 20, dry_run=False, **options
        )
        self.assertIs(live["ok"], True, live)
        self.assertIs(live["done"], True)
        self.assertEqual(live["action"], "merged")
        self.assertEqual(live["merged_sha"], MERGED_SHA)
        records = argv_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            [json.loads(line) for line in records],
            [[REPO, "20", HEAD_SHA]],
        )

        # A fresh log proves the rejected invocation makes zero helper calls.
        argv_path.unlink()
        self.fixture.prs[1]["labels"] = []
        with self.assertRaisesRegex(RunJobError, "^missing_required_label$"):
            run_merge_handoff_for_pr(
                OWNER, REPO, 20, dry_run=False, **options
            )
        self.assertFalse(argv_path.exists())
        self.assertEqual(self.fixture.posted_checks, [])
        self._assert_no_boundary_errors()

    def test_rm_skill_runner_sends_exclude_family_with_select(self):
        rm_skill_runner.call_sov_agent(
            self.broker_url,
            AGENT_TOKEN,
            "review prompt",
            exclude_families=("openai",),
            select={"review_tier": "top"},
        )
        self.assertEqual(len(self.fixture.broker_calls), 1)
        payload = self.fixture.broker_calls[0]
        self.assertEqual(payload["select"], {"review_tier": "top"})
        self.assertEqual(payload["exclude_family"], "openai")
        self._assert_no_boundary_errors()


if __name__ == "__main__":
    unittest.main()
