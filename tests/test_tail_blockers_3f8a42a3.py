import io
import json
import os
import subprocess
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from sov_qa import author_job, pr_picker, run_job


HEAD_SHA = "a" * 40
MERGE_SHA = "b" * 40
STORY = "3f8a42a3"
REPORT_ID = "deploy-7"


class TailBlockerTests(unittest.TestCase):
    def run_handoff(
        self, returncode, *, smoke_ok, repo="sov-agent", repo_root=None,
        deploy_after_merge=None, expect_deploy=True, merge_sha=MERGE_SHA, delivery_error=None,
    ):
        agile = Mock()
        agile.record_delivery.return_value = {"ok": True}
        agile.record_delivery.side_effect = delivery_error
        merge_runner = Mock(return_value=subprocess.CompletedProcess(
            args=[], returncode=returncode, stdout=merge_sha + "\n", stderr="",
        ))
        smoke_calls = [{"ok": smoke_ok}]

        def deploy(sha, **kwargs):
            self.assertEqual(sha, MERGE_SHA)
            self.assertEqual(kwargs["repo"], repo)
            agile.record_delivery.assert_not_called()
            return dict(ok=smoke_ok, done=smoke_ok, report_id=REPORT_ID, smoke_calls=smoke_calls)

        stderr = io.StringIO()
        with (
            patch.object(run_job, "fetch_pr_snapshot", return_value={"head_sha": HEAD_SHA, "files": [], "labels": []}),
            patch.object(run_job, "validate_pr_file_paths"),
            patch.object(run_job, "is_two_family_pr", return_value=False),
            patch.object(pr_picker, "has_current_review_check", return_value=True),
            patch.object(run_job, "fetch_ci_evidence", return_value={
                "conclusion": "success", "run_head_sha": HEAD_SHA,
                "run_url": "https://github.com/sovereignworks/sov-agent/actions/runs/1",
            }),
            patch.object(run_job, "trigger_test_deploy", side_effect=deploy) as deploy_mock,
            redirect_stderr(stderr),
        ):
            audit = run_job.run_merge_handoff_for_pr(
                "sovereignworks", repo, 1, github_token="ghp_" + "x" * 36,
                dry_run=False, merge_runner=merge_runner, story_id=STORY, agile_client=agile,
                repo_root=repo_root, deploy_after_merge=deploy_after_merge,
            )
        merge_runner.assert_called_once()
        if expect_deploy:
            deploy_mock.assert_called_once()
            self.assertEqual(audit["smoke_calls"], smoke_calls)
        else:
            deploy_mock.assert_not_called()
        return audit, agile, stderr.getvalue()

    def test_exit5_revoke_failure_still_deploys_and_records_delivery(self):
        audit, agile, stderr = self.run_handoff(5, smoke_ok=True)
        self.assertIs(audit["revoke_failed"], True)
        self.assertIs(audit["ok"], True)
        self.assertIs(audit["done"], True)
        self.assertIs(audit["delivered"], True)
        self.assertEqual(audit["deploy_report_id"], REPORT_ID)
        self.assertEqual(stderr, "WARNING: sovworks-merge exited 5 (token revoke failed); merge landed, continuing to deploy\n")
        agile.record_delivery.assert_called_once_with(STORY, MERGE_SHA, deploy_report_id=REPORT_ID)

    def test_failed_smoke_never_records_delivery(self):
        audit, agile, stderr = self.run_handoff(0, smoke_ok=False)
        self.assertIs(audit["revoke_failed"], False)
        self.assertIs(audit["ok"], False)
        self.assertIs(audit["delivered"], False)
        self.assertIsNone(audit["delivery"])
        self.assertIsNone(audit["deploy_report_id"])
        self.assertEqual(stderr, "")
        agile.record_delivery.assert_not_called()

    def test_author_repo_allowlist_includes_canary_and_client(self):
        self.assertIn("sov-canary", author_job.ALLOWLISTED_REPOS)
        self.assertIn("sov-client", author_job.ALLOWLISTED_REPOS)

    def test_resolve_deploy_contract_manifest_script_and_library(self):
        resolve = run_job.resolve_deploy_contract
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / ".sovworks" / "deploy.toml"
            manifest.parent.mkdir()
            canary_bin = "/usr/local/sbin/sovworks-canary-deploy"
            smoke_url = "http://127.0.0.1:8089/version"
            for selector in (f'deploy_bin = "{canary_bin}"', 'deploy_target = "sov-canary"'):
                with self.subTest(selector=selector):
                    manifest.write_text(
                        f'kind = "service"\n{selector}\nsmoke_url = "{smoke_url}"\nversion_field = "commit"\n',
                        encoding="utf-8",
                    )
                    self.assertEqual(resolve(root, "sov-canary"), dict(
                        deploy=True, kind="service", deploy_bin=canary_bin,
                        smoke_url=smoke_url, version_field="commit",
                    ))
            for setting in (
                'deploy_bin = "/usr/local/sbin/canary-deploy"',
                'deploy_bin = "/tmp/evil.sh"',
                'deploy_target = "sov-agent"',
                'deploy_bin = "/usr/local/sbin/sovworks-test-deploy"',
                'smoke_url = "https://canary.example/version"',
                'smoke_url = "http://127.0.0.1:notaport/version"',
                'smoke_url = "http://127.0.0.1:99999/version"',
                r'smoke_url = "http://127.0.0.1:80\\evil.com"',
            ):
                with self.subTest(setting=setting):
                    manifest.write_text(f'kind = "service"\n{setting}\n', encoding="utf-8")
                    with self.assertRaisesRegex(run_job.RunJobError, "^invalid_deploy_manifest$"):
                        resolve(root, "sov-canary")
            script = root / ".sov" / "deploy.sh"
            script.parent.mkdir()
            script.write_text("#!/bin/sh\n", encoding="utf-8")
            script.chmod(0o755)
            manifest.write_text('kind = "library"\n', encoding="utf-8")
            library = dict(deploy=False, kind="library", deploy_bin=None, smoke_url=None, version_field=None)
            self.assertEqual(resolve(root, "sov-qa"), library)
            for repo in ("sov-canary", "sov-agent"):
                with self.subTest(repo=repo):
                    with self.assertRaisesRegex(run_job.RunJobError, "^invalid_deploy_manifest$"):
                        resolve(root, repo)
            manifest.unlink()
            with self.assertRaisesRegex(run_job.RunJobError, "^invalid_deploy_manifest$"):
                resolve(root, "sov-canary")
            script.unlink()
            self.assertEqual(resolve(root, "sov-canary"), dict(
                deploy=True, kind="service", deploy_bin="/usr/local/sbin/sovworks-canary-deploy",
                smoke_url=None, version_field="sha",
            ))
            with self.assertRaisesRegex(run_job.RunJobError, "^invalid_deploy_bin$"):
                resolve(root, "sov-agent", default_deploy_bin="/usr/local/sbin/agent-deploy")
            fallback = "/usr/local/sbin/sovworks-test-deploy"
            with patch.object(run_job.os.path, "islink", return_value=True):
                with self.assertRaisesRegex(run_job.RunJobError, "^invalid_deploy_bin$"):
                    resolve(None, "sov-agent", default_deploy_bin=fallback)
            linked_bin = root / "linked-deploy"
            linked_bin.symlink_to(root / "deploy")
            with self.assertRaisesRegex(run_job.RunJobError, "^invalid_deploy_bin$"):
                resolve(root, "sov-agent", default_deploy_bin=str(linked_bin), allow_non_sudo_default=True)
            self.assertEqual(resolve(root, "sov-agent", default_deploy_bin=fallback), dict(
                deploy=True, kind="service", deploy_bin=fallback, smoke_url=None, version_field="sha",
            ))
            self.assertEqual(resolve(root, "unknown-repo"), library)

        with self.assertRaisesRegex(run_job.RunJobError, "^invalid_deploy_bin$"):
            run_job.trigger_test_deploy(MERGE_SHA, deploy_bin="/tmp/evil.sh", use_sudo=True)
        for repo in ("sov-canary", "sov-qa"):
            with self.subTest(repo=repo):
                with self.assertRaisesRegex(run_job.RunJobError, "^invalid_deploy_bin$"):
                    run_job.trigger_test_deploy(
                        MERGE_SHA, repo=repo,
                        deploy_bin="/usr/local/sbin/sovworks-test-deploy", use_sudo=True,
                    )

    def test_canary_governance_paths_require_two_families(self):
        self.assertIs(run_job.is_two_family_pr("sov-canary", ["pyproject.toml"]), True)
        self.assertIs(run_job.is_two_family_pr("sov-canary", ["src/app.py"]), False)
        with patch.object(run_job, "pinned_pack_dirs", side_effect=ValueError("invalid_pinned_pack")):
            self.assertIs(run_job.is_two_family_pr("sov-canary", ["src/app.py"]), True)

    def test_cli_records_verified_deploy_report_on_agile(self):
        deliveries = []

        class AgileHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                deliveries.append((self.path, payload))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "11")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

        with tempfile.TemporaryDirectory() as directory, HTTPServer(("127.0.0.1", 0), AgileHandler) as agile:
            root = Path(directory)
            deploy_bin = "/usr/local/sbin/sovworks-canary-deploy"
            manifest = root / ".sovworks" / "deploy.toml"
            manifest.parent.mkdir()
            manifest.write_text(
                f'kind = "service"\ndeploy_target = "sov-canary"\ndeploy_bin = "{deploy_bin}"\n'
                'smoke_url = "http://127.0.0.1:8089/version"\n', encoding="utf-8",
            )
            report = root / "reports" / "smoke.json"
            report.parent.mkdir()
            report.write_text(json.dumps({
                "sha": MERGE_SHA, "ok": True,
                "lanes": {"canary": {"pass": True, "family": "script", "call_id": "1" * 32}},
            }), encoding="utf-8")
            commands = []

            def runner(cmd, **kwargs):
                commands.append(cmd)
                if cmd == ["sudo", "-n", "-u", "sovworks-merge", "/usr/local/sbin/sovworks-merge", "sov-canary", "1", HEAD_SHA]:
                    return subprocess.CompletedProcess(cmd, 0, MERGE_SHA + "\n", "")
                self.assertEqual(cmd, ["sudo", "-n", deploy_bin, MERGE_SHA])
                self.assertEqual(deliveries, [])
                return subprocess.CompletedProcess(cmd, 0, f"report: {report}\n", "")

            stdout = io.StringIO()
            thread = threading.Thread(target=agile.serve_forever, kwargs={"poll_interval": 0.01})
            thread.start()
            try:
                with (
                    patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_" + "x" * 36, "NO_PROXY": "127.0.0.1"}, clear=True),
                    patch.object(run_job, "fetch_pr_snapshot", return_value={
                        "head_sha": HEAD_SHA, "files": ["src/app.py"], "labels": ["sovworks-auto"],
                        "body": f"Sov-Story-Id: {STORY}",
                    }),
                    patch.object(pr_picker, "has_current_review_check", return_value=True),
                    patch.object(run_job, "fetch_ci_evidence", return_value={
                        "conclusion": "success", "run_head_sha": HEAD_SHA,
                        "run_url": "https://github.com/sovereignworks/sov-canary/actions/runs/1",
                    }),
                    patch.object(run_job.subprocess, "run", side_effect=runner),
                    redirect_stdout(stdout),
                ):
                    exit_code = run_job.main([
                        "--owner", "sovereignworks", "--repo", "sov-canary", "--pr", "1",
                        "--merge", "--merge-only", "--repo-root", str(root),
                        "--report-dir", str(report.parent), "--agile-url", f"http://127.0.0.1:{agile.server_port}",
                    ])
            finally:
                agile.shutdown()
                thread.join()
            audit = json.loads(stdout.getvalue())
            self.assertEqual(exit_code, 0, audit)
            self.assertEqual(len(commands), 2)
            self.assertIs(audit["delivered"], True)
            self.assertEqual(deliveries, [(f"/v1/backlog-stories/{STORY}/delivery", {
                "sha": MERGE_SHA, "deploy_report_id": str(report.resolve()),
            })])

    def test_author_sync_merged_story_never_calls_record_delivery(self):
        agile = Mock()
        result = author_job.sync_merged_story(STORY, MERGE_SHA, agile_client=agile, deploy_report_id=REPORT_ID)
        agile.set_story_status.assert_called_once_with(STORY, "review", by="sovworks-author", reason="merged")
        agile.record_delivery.assert_not_called()
        self.assertIs(result["delivered"], False)
        self.assertIsNone(result["delivery"])
        self.assertIsNone(result["deploy_report_id"])

    def test_service_repo_deploy_disabled_never_records_library_delivery(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        audit, agile, _ = self.run_handoff(0, smoke_ok=True, deploy_after_merge=False, expect_deploy=False)
        self.assertIs(audit["ok"], True)
        self.assertIs(audit["delivered"], False)
        agile.record_delivery.assert_not_called()

        with TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / ".sovworks" / "deploy.toml"
            manifest.parent.mkdir()
            manifest.write_text('kind = "library"\n', encoding="utf-8")
            audit, agile, _ = self.run_handoff(
                0, smoke_ok=True, repo="sov-qa", repo_root=root, expect_deploy=False,
            )
        self.assertIs(audit["delivered"], True)
        self.assertEqual(audit["deploy_report_id"], "library-ci-green")
        agile.record_delivery.assert_called_once_with(STORY, MERGE_SHA, deploy_report_id="library-ci-green")

    def test_invalid_deploy_manifests_fail_closed(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            parent = Path(directory)
            root = parent / "repo"
            manifest = root / ".sovworks" / "deploy.toml"
            manifest.parent.mkdir(parents=True)
            for contents in ("", 'kind = "service"\ndeploy_bin = ""\n', 'kind = "service"\nsmoke_url = 123\n'):
                with self.subTest(contents=contents):
                    manifest.write_text(contents, encoding="utf-8")
                    with self.assertRaisesRegex(run_job.RunJobError, "invalid_deploy_manifest"):
                        run_job.resolve_deploy_contract(root, "sov-agent")
            manifest.unlink()
            outside = parent / "deploy.toml"
            outside.write_text('kind = "library"\n', encoding="utf-8")
            manifest.symlink_to(outside)
            with self.assertRaisesRegex(run_job.RunJobError, "invalid_deploy_manifest"):
                run_job.resolve_deploy_contract(root, "sov-agent")

        with self.assertRaises(run_job.RunJobError):
            self.run_handoff(5, smoke_ok=True, merge_sha="", expect_deploy=False)

    def test_delivery_api_error_preserves_verified_deploy_result(self):
        audit, agile, _ = self.run_handoff(0, smoke_ok=True, delivery_error=RuntimeError("agile down"))
        self.assertIs(audit["ok"], True)
        self.assertEqual(audit["merged_sha"], MERGE_SHA)
        self.assertIs(audit["deploy_result"]["done"], True)
        self.assertIs(audit["delivered"], False)
        self.assertEqual(audit["delivery_error"], "delivery_record_failed")
        agile.record_delivery.assert_called_once_with(STORY, MERGE_SHA, deploy_report_id=REPORT_ID)
