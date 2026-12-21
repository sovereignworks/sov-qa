"""Unit tests for RefreshingGitHubClient and runner interpreter preflight."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from sov_qa.http_util import HttpClientError
from tools.headless_batch.token_refresh import (
    RefreshingGitHubClient,
    check_runner_python_preflight,
    reconcile_merge_on_401,
)


def _write_tok(path: Path, value: str, mtime: float) -> None:
    path.write_text(value + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    os.utime(path, (mtime, mtime))


class TestRefreshingGitHubClient(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tok_path = Path(self._tmp.name) / "github_token_merge"
        self.now = 1000.0
        _write_tok(self.tok_path, "tok-old-111111111111", self.now)

    def test_reloads_rotated_file_without_calling_refresh(self):
        refreshes = 0

        def refresh():
            nonlocal refreshes
            refreshes += 1

        client = RefreshingGitHubClient(
            self.tok_path, max_age_s=60.0, refresh_fn=refresh, clock_fn=lambda: self.now
        )
        self.assertEqual(client.token, "tok-old-111111111111")
        _write_tok(self.tok_path, "tok-new-222222222222", self.now + 5.0)
        self.assertEqual(client.token, "tok-new-222222222222")
        self.assertEqual(refreshes, 0)

    def test_proactive_refresh_before_expiry(self):
        refreshes = 0

        def refresh():
            nonlocal refreshes
            refreshes += 1
            _write_tok(self.tok_path, "tok-refreshed-333333", self.now)

        client = RefreshingGitHubClient(
            self.tok_path, max_age_s=60.0, refresh_fn=refresh, clock_fn=lambda: self.now
        )
        self.now += 59.0
        self.assertFalse(client.ensure_fresh())
        self.assertEqual(refreshes, 0)
        self.now += 2.0
        self.assertTrue(client.ensure_fresh())
        self.assertEqual(refreshes, 1)
        self.assertEqual(client.token, "tok-refreshed-333333")

    def test_read_401_recovers_once_and_persistent_401_stops(self):
        refreshes = 0

        def refresh():
            nonlocal refreshes
            refreshes += 1
            _write_tok(self.tok_path, "tok-fresh-4444444444", self.now + 10.0)

        client = RefreshingGitHubClient(
            self.tok_path, max_age_s=3600.0, refresh_fn=refresh, clock_fn=lambda: self.now
        )
        seen_tokens: list[str] = []

        def fake_http(method, url, *, token=None, **_kw):
            seen_tokens.append(str(token))
            if token == "tok-old-111111111111":
                raise HttpClientError(401, "http_401: Bad credentials")
            return 200, {"number": 36, "state": "open"}, None

        with mock.patch("sov_qa.http_util.http_json", side_effect=fake_http):
            pr = client.get_pr("sovereignworks", "sov-workflow", 36)
        self.assertEqual(pr["number"], 36)
        self.assertEqual(seen_tokens, ["tok-old-111111111111", "tok-fresh-4444444444"])
        self.assertEqual(refreshes, 1)

        # Persistent 401 stops after exactly one refresh + one retry
        calls = 0

        def always_401(method, url, *, token=None, **_kw):
            nonlocal calls
            calls += 1
            raise HttpClientError(401, "http_401: Denied")

        def refresh_again():
            _write_tok(self.tok_path, "tok-still-bad-555555", self.now + 20.0)

        client.refresh_fn = refresh_again
        with (
            mock.patch("sov_qa.http_util.http_json", side_effect=always_401),
            self.assertRaises(HttpClientError) as ctx,
        ):
            client.get_pr("sovereignworks", "sov-workflow", 36)
        self.assertEqual(ctx.exception.status, 401)
        self.assertEqual(calls, 2)

    def test_unchanged_authority_after_refresh_does_not_retry(self):
        calls = 0

        def fake_http(method, url, **_kw):
            nonlocal calls
            calls += 1
            raise HttpClientError(401, "http_401: Bad credentials")

        client = RefreshingGitHubClient(
            self.tok_path, max_age_s=3600.0, refresh_fn=lambda: None, clock_fn=lambda: self.now
        )
        with (
            mock.patch("sov_qa.http_util.http_json", side_effect=fake_http),
            self.assertRaises(HttpClientError) as ctx,
        ):
            client.get_pr("sovereignworks", "sov-workflow", 36)
        self.assertEqual(ctx.exception.status, 401)
        self.assertIn("unchanged_authority", str(ctx.exception))
        self.assertEqual(calls, 1)

    def test_merge_401_reconciles_already_merged_without_duplicate_put(self):
        def refresh():
            _write_tok(self.tok_path, "tok-fresh-6666666666", self.now + 10.0)

        client = RefreshingGitHubClient(
            self.tok_path,
            max_age_s=3600.0,
            refresh_fn=refresh,
            clock_fn=lambda: self.now,
            reconcile_fn=reconcile_merge_on_401,
        )
        calls: list[tuple[str, str]] = []

        def fake_http(method, url, *, token=None, **_kw):
            calls.append((method, url.split("api.github.com", 1)[-1]))
            if method == "PUT" and token == "tok-old-111111111111":
                raise HttpClientError(401, "http_401: Bad credentials")
            if method == "GET":
                return 200, {"merged": True, "merge_commit_sha": "a" * 40, "state": "closed"}, None
            raise AssertionError(f"unexpected duplicate mutation: {method} {url}")

        with mock.patch("sov_qa.http_util.http_json", side_effect=fake_http):
            res = client.merge_pr("sovereignworks", "sov-workflow", 36, sha="b" * 40)
        self.assertEqual(res, {"merged": True, "sha": "a" * 40})
        self.assertEqual(
            calls,
            [
                ("PUT", "/repos/sovereignworks/sov-workflow/pulls/36/merge"),
                ("GET", "/repos/sovereignworks/sov-workflow/pulls/36"),
            ],
        )

    def test_merge_401_retries_once_when_remote_pr_still_open(self):
        def refresh():
            _write_tok(self.tok_path, "tok-fresh-7777777777", self.now + 10.0)

        client = RefreshingGitHubClient(
            self.tok_path,
            max_age_s=3600.0,
            refresh_fn=refresh,
            clock_fn=lambda: self.now,
            reconcile_fn=reconcile_merge_on_401,
        )
        puts = 0

        def fake_http(method, url, *, token=None, **_kw):
            nonlocal puts
            if method == "PUT":
                puts += 1
                if token == "tok-old-111111111111":
                    raise HttpClientError(401, "http_401: Bad credentials")
                return 200, {"merged": True, "sha": "c" * 40}, None
            return 200, {"merged": False, "state": "open"}, None

        with mock.patch("sov_qa.http_util.http_json", side_effect=fake_http):
            res = client.merge_pr("sovereignworks", "sov-workflow", 36, sha="b" * 40)
        self.assertEqual(res, {"merged": True, "sha": "c" * 40})
        self.assertEqual(puts, 2)

    def test_unreconciled_mutation_fails_closed_without_retry(self):
        def refresh():
            _write_tok(self.tok_path, "tok-fresh-8888888888", self.now + 10.0)

        client = RefreshingGitHubClient(
            self.tok_path,
            max_age_s=3600.0,
            refresh_fn=refresh,
            clock_fn=lambda: self.now,
            reconcile_fn=reconcile_merge_on_401,
        )
        posts = 0

        def fake_http(method, url, **_kw):
            nonlocal posts
            posts += 1
            raise HttpClientError(401, "http_401: Bad credentials")

        with (
            mock.patch("sov_qa.http_util.http_json", side_effect=fake_http),
            self.assertRaises(HttpClientError) as ctx,
        ):
            client.create_pr("sovereignworks", "sov-workflow", title="T", body="B", head="story/abc")
        self.assertEqual(ctx.exception.status, 401)
        self.assertIn("reconcile_abort", str(ctx.exception))
        self.assertEqual(posts, 1)


class TestRunnerPythonPreflight(unittest.TestCase):
    def test_detects_shadowed_target_package_in_venv(self):
        fake_spec = SimpleNamespace(
            origin="/opt/sovworks/sov-workflow/4aa71439fb16/sov_workflow/__init__.py",
            submodule_search_locations=None,
        )
        with self.assertRaises(RuntimeError) as ctx:
            check_runner_python_preflight(
                "sovereignworks/sov-workflow",
                python_bin="/opt/sovworks/workflow-venv/bin/python",
                executable="/opt/sovworks/workflow-venv/bin/python",
                find_spec_fn=lambda _name: fake_spec,
            )
        self.assertIn("runner_python_shadows_target_package:sov_workflow", str(ctx.exception))

        # System interpreter passes cleanly
        res = check_runner_python_preflight(
            "sovereignworks/sov-workflow",
            python_bin="/opt/sovworks/workflow-venv/bin/python",
            executable="/usr/bin/python3",
            find_spec_fn=lambda _name: fake_spec,
        )
        self.assertTrue(res["ok"])
