"""Tests for author vs reviewer agent token isolation in sov_qa.loop."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sov_qa import loop as loop_mod
from sov_qa.http_util import AgentClient
from sov_qa.loop import run_active_sprint

ENROLLED = {"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}


class _FakeAgile:
    def rpc(self, op, **kwargs):
        if op == "list_sprints":
            return [{"id": "sp-iso", "status": "active"}]
        if op == "list_sprint_stories":
            return [{"id": "st-iso", "title": "t", "status": "ready"}]
        if op == "lint_story":
            return {"ok": True, "findings": []}
        return {"ok": True}


class TestLoopAgentIsolation(unittest.TestCase):
    def test_separate_reviewer_agent_used_for_review_retry_and_oracle(self):
        author_agent = AgentClient("author-tok", base_url="http://127.0.0.1:18790")
        reviewer_agent = AgentClient("review-tok", base_url="http://127.0.0.1:18790")
        seen_review: list[object] = []
        seen: dict[str, object] = {}

        def fake_author(story, **kw):
            seen["author"] = kw["agent"]
            return {"ok": True, "pr_number": 7, "commit_sha": "a" * 40, "review_id": "rev-7"}

        def fake_review(**kw):
            seen_review.append(kw["agent"])
            if len(seen_review) == 1:
                return {"ok": False, "approved": False, "retryable": True, "reason": "reviewer_infra_failure"}
            return {"ok": True, "approved": True, "author_family": "openai", "seats": [{"verdict": "APPROVE"}]}

        def fake_ship(**kw):
            return {"ok": True, "delivered": True, "merge_sha": "b" * 40, "delivery_id": "del-7"}

        def fake_oracle(**kw):
            seen["oracle"] = kw["agent"]
            return {"ok": True, "passed": True}

        with (
            mock.patch("sov_qa.loop.author_story", side_effect=fake_author),
            mock.patch("sov_qa.loop._wait_for_ci", return_value=(True, "ci_passed")),
            mock.patch("sov_qa.loop.review_pr", side_effect=fake_review),
            mock.patch("sov_qa.loop.ship_pr", side_effect=fake_ship),
            mock.patch("sov_qa.loop.run_oracle", side_effect=fake_oracle),
        ):
            res = run_active_sprint(
                program_code="CANARY", repo_slug="sov-canary", mirror_dir="/tmp",
                push_url="https://github.com/sovereignworks/sov-canary.git", enrolled=ENROLLED,
                agent=author_agent, reviewer_agent=reviewer_agent, agile=_FakeAgile(),
                gh_builder=mock.Mock(), gh_reviewer=mock.Mock(), review_app_id=6105695,
                uat_url="http://sov-apps:8091",
            )
        self.assertTrue(res["ok"], res)
        self.assertIs(seen["author"], author_agent)
        self.assertEqual(len(seen_review), 2)
        self.assertTrue(all(a is reviewer_agent for a in seen_review))
        self.assertIs(seen["oracle"], reviewer_agent)

    def test_duplicate_reviewer_token_is_rejected_and_none_falls_back(self):
        author_agent = AgentClient("same-tok", base_url="http://127.0.0.1:18790")
        dup_reviewer = AgentClient("same-tok", base_url="http://127.0.0.1:18790")
        with self.assertRaisesRegex(ValueError, "reviewer_agent_token_must_differ_from_author"):
            run_active_sprint(
                program_code="CANARY", repo_slug="sov-canary", mirror_dir="/tmp",
                push_url="https://github.com/sovereignworks/sov-canary.git", enrolled=ENROLLED,
                agent=author_agent, reviewer_agent=dup_reviewer, agile=_FakeAgile(),
                gh_builder=mock.Mock(), gh_reviewer=mock.Mock(), review_app_id=6105695,
            )

        seen: dict[str, object] = {}
        with (
            mock.patch("sov_qa.loop.author_story", return_value={"ok": True, "pr_number": 8, "commit_sha": "c" * 40}),
            mock.patch("sov_qa.loop._wait_for_ci", return_value=(True, "ci_passed")),
            mock.patch("sov_qa.loop.review_pr", side_effect=lambda **kw: seen.setdefault("review", kw["agent"]) and {"ok": True, "approved": True, "author_family": "openai", "seats": [{"verdict": "APPROVE"}]}),
            mock.patch("sov_qa.loop.ship_pr", return_value={"ok": True, "delivered": True, "merge_sha": "d" * 40, "delivery_id": "del-8"}),
            mock.patch("sov_qa.loop.run_oracle", side_effect=lambda **kw: seen.setdefault("oracle", kw["agent"]) and {"ok": True, "passed": True}),
        ):
            res = run_active_sprint(
                program_code="CANARY", repo_slug="sov-canary", mirror_dir="/tmp",
                push_url="https://github.com/sovereignworks/sov-canary.git", enrolled=ENROLLED,
                agent=author_agent, reviewer_agent=None, agile=_FakeAgile(),
                gh_builder=mock.Mock(), gh_reviewer=mock.Mock(), review_app_id=6105695,
                uat_url="http://sov-apps:8091",
            )
        self.assertTrue(res["ok"], res)
        self.assertIs(seen["review"], author_agent)
        self.assertIs(seen["oracle"], author_agent)

    def test_cli_parses_optional_reviewer_agent_token_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            enrolled_path = root / "enrolled.json"
            enrolled_path.write_text(json.dumps({"owner": "sovereignworks", "external_product_repos": ["sov-canary"]}), encoding="utf-8")
            for fname, tok in (
                ("ag_auth", "tok-author"), ("ag_rev", "tok-review"),
                ("agile", "tok-agile"), ("gh_b", "tok-ghb"), ("gh_r", "tok-ghr"),
            ):
                p = root / fname
                p.write_text(tok + "\n", encoding="utf-8")
                p.chmod(0o600)
            base_argv = [
                "--program", "CANARY", "--repo", "sov-canary", "--mirror-dir", str(root),
                "--push-url", "https://github.com/sovereignworks/sov-canary.git",
                "--enrolled-repos", str(enrolled_path),
                "--agent-url", "http://127.0.0.1:19999",
                "--agent-token-file", str(root / "ag_auth"),
                "--agile-token-file", str(root / "agile"),
                "--builder-github-token-file", str(root / "gh_b"),
                "--reviewer-github-token-file", str(root / "gh_r"),
                "--review-app-id", "6105695",
            ]
            captured: dict[str, object] = {}
            with mock.patch("sov_qa.loop.run_active_sprint", side_effect=lambda **kw: captured.update(kw) or {"ok": True, "idle": True}):
                self.assertEqual(loop_mod.main([*base_argv, "--reviewer-agent-token-file", str(root / "ag_rev")]), 0)
            self.assertEqual(captured["agent"].token, "tok-author")
            self.assertEqual(captured["reviewer_agent"].token, "tok-review")
            self.assertEqual(captured["reviewer_agent"].base_url, "http://127.0.0.1:19999")

            captured.clear()
            with mock.patch("sov_qa.loop.run_active_sprint", side_effect=lambda **kw: captured.update(kw) or {"ok": True, "idle": True}):
                self.assertEqual(loop_mod.main(base_argv), 0)
            self.assertIsNone(captured["reviewer_agent"])

    def test_loop_defers_only_unshipped_future_story_codes_and_ignores_plain_hyphenated_titles(self):
        author_agent = AgentClient("author-tok", base_url="http://127.0.0.1:18790")
        reviewer_agent = AgentClient("review-tok", base_url="http://127.0.0.1:18790")
        seen_deferred: list[set[str] | None] = []

        class SprintAgile:
            def rpc(self, op, **kwargs):
                if op == "list_sprints":
                    return [{"id": "sp-prog", "status": "active"}]
                if op == "list_sprint_stories":
                    return [
                        {"id": "st-0", "title": "CODEX-01a Already done", "status": "verified"},
                        {"id": "st-1", "title": "CODEX-02c Login page", "status": "ready"},
                        {"id": "st-2", "title": "Sign-in bugfix (no code)", "status": "backlog"},
                        {"id": "st-3", "title": "CODEX-03a Story tables", "status": "backlog"},
                    ]
                if op == "lint_story":
                    return {"ok": True, "findings": []}
                return {"ok": True}

        with (
            mock.patch("sov_qa.loop.author_story", return_value={"ok": True, "pr_number": 9, "commit_sha": "e" * 40}),
            mock.patch("sov_qa.loop._wait_for_ci", return_value=(True, "ci_passed")),
            mock.patch("sov_qa.loop.review_pr", return_value={"ok": True, "approved": True, "author_family": "openai", "seats": [{"verdict": "APPROVE"}]}),
            mock.patch("sov_qa.loop.ship_pr", return_value={"ok": True, "delivered": True, "merge_sha": "f" * 40, "delivery_id": "del-9"}),
            mock.patch("sov_qa.loop.run_oracle", side_effect=lambda **kw: seen_deferred.append(kw.get("deferred_story_codes")) or {"ok": True, "passed": True}),
        ):
            res = run_active_sprint(
                program_code="CODEX", repo_slug="sov-canary", mirror_dir="/tmp",
                push_url="https://github.com/sovereignworks/sov-canary.git", enrolled=ENROLLED,
                agent=author_agent, reviewer_agent=reviewer_agent, agile=SprintAgile(),
                gh_builder=mock.Mock(), gh_reviewer=mock.Mock(), review_app_id=6105695,
                uat_url="http://sov-apps:8091",
            )
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["reviewer_agent_isolated"])
        # CODEX-02c defers only CODEX-03a; uncoded bugfix defers only CODEX-03a ("Sign-in" is NOT parsed as a code); CODEX-03a defers None (full check).
        self.assertEqual(seen_deferred, [{"CODEX-03a"}, {"CODEX-03a"}, None])


if __name__ == "__main__":
    unittest.main()
