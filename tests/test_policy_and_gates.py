"""Real-boundary tests for policy, size_gate, test_gate, and git red_green gate."""
from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sov_qa.http_util import GitHubClient
from sov_qa.policy import (
    INTERNAL_FORBIDDEN_REPOS,
    assert_external_product_repo,
    check_changed_paths,
    check_size_gate,
    load_deploy_config,
    load_enrolled_repos,
    load_program_config,
    load_required_skill,
    required_reviewer_families,
    validate_push_target,
)
from sov_qa.red_green import check_red_green
from sov_qa.test_gate import check_test_file


def _git(cwd: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@local",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@local",
    }
    proc = subprocess.run(["git", *args], cwd=str(cwd), env=env, check=True, text=True, capture_output=True)
    return proc.stdout.strip()


class TestPolicyAndGates(unittest.TestCase):
    def test_internal_repos_hard_blocked_even_if_in_enrolled_config(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "enrolled.json"
            cfg.write_text(json.dumps({"owner": "sovereignworks", "external_product_repos": ["sov-qa"]}), encoding="utf-8")
            with self.assertRaisesRegex(PermissionError, "internal_repo_forbidden"):
                load_enrolled_repos(cfg)

            cfg.write_text(json.dumps({"owner": "sovereignworks", "external_product_repos": ["sov-canary", "my-app"]}), encoding="utf-8")
            enrolled = load_enrolled_repos(cfg)
            self.assertEqual(assert_external_product_repo("sov-canary", enrolled), ("sovereignworks", "sov-canary"))
            self.assertEqual(assert_external_product_repo("sovereignworks/my-app", enrolled), ("sovereignworks", "my-app"))
            for internal in INTERNAL_FORBIDDEN_REPOS:
                with self.assertRaisesRegex(PermissionError, "internal_repo_forbidden"):
                    assert_external_product_repo(internal, {"owner": "sovereignworks", "external_product_repos": (internal,)})
            with self.assertRaisesRegex(PermissionError, "repo_not_enrolled"):
                assert_external_product_repo("unknown-repo", enrolled)
            with self.assertRaisesRegex(PermissionError, "owner_mismatch"):
                assert_external_product_repo("evilorg/sov-canary", enrolled)
            with self.assertRaisesRegex(PermissionError, "internal_push_target_forbidden"):
                validate_push_target("https://github.com/sovereignworks/sov-qa.git", "sovereignworks", "sov-canary")
            with self.assertRaisesRegex(PermissionError, "push_url_repo_mismatch"):
                validate_push_target("https://github.com/evilorg/sov-canary.git", "sovereignworks", "sov-canary")
            self.assertEqual(
                validate_push_target("https://github.com/sovereignworks/sov-canary.git", "sovereignworks", "sov-canary"),
                "https://github.com/sovereignworks/sov-canary.git",
            )

    def test_protected_paths_and_sensitive_family_count(self):
        self.assertEqual(check_changed_paths(["app/main.py", "tests/test_main.py"]), ["app/main.py", "tests/test_main.py"])
        self.assertEqual(required_reviewer_families(["app/main.py", "tests/test_main.py"]), 1)
        self.assertEqual(required_reviewer_families(["app/auth_middleware.py"]), 2)
        self.assertEqual(required_reviewer_families(["pyproject.toml"]), 2)
        for bad in (
            ".github/workflows/ci.yml",
            ".sovworks/deploy.toml",
            "sov_qa/policy.py",
            "sov-program.toml",
            "AGENTS.md",
            "agents.md",
            "skills/author.md",
            "../escape.py",
            "/etc/passwd",
            r".github\workflows\ci.yml",
            ":(glob)**",
            ":(top).github/workflows/ci.yml",
        ):
            with self.assertRaises(PermissionError):
                check_changed_paths([bad])

    def test_size_gate_enforces_file_src_and_test_caps(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sov-program.toml").write_text(
                '[program]\nname = "demo"\n[limits]\nmax_file_lines = 10\nmax_src_lines = 15\nmax_test_lines = 12\n',
                encoding="utf-8",
            )
            (root / "pkg").mkdir()
            (root / "tests").mkdir()
            (root / "pkg" / "a.py").write_text("# comment\n\n" + "x = 1\n" * 8, encoding="utf-8")
            (root / "tests" / "test_a.py").write_text("# comment\n\n" + "y = 1\n" * 8, encoding="utf-8")
            ok_rep = check_size_gate(root)
            self.assertTrue(ok_rep["ok"])
            self.assertEqual(ok_rep["src_lines"], 8)
            self.assertEqual(ok_rep["test_lines"], 8)

            # Exceed per-file cap and total src cap
            (root / "pkg" / "b.py").write_text("z = 2\n" * 12, encoding="utf-8")
            bad_rep = check_size_gate(root)
            self.assertFalse(bad_rep["ok"])
            joined = "\n".join(bad_rep["violations"])
            self.assertIn("file_cap_exceeded: pkg/b.py", joined)
            self.assertIn("src_cap_exceeded", joined)

            # Hard upper ceiling cannot be raised via sov-program.toml for sov-qa
            (root / "sov-program.toml").write_text(
                '[program]\nname = "sov-qa"\n[limits]\nmax_file_lines = 99999\nmax_src_lines = 99999\nmax_test_lines = 99999\n',
                encoding="utf-8",
            )
            capped = check_size_gate(root)
            self.assertEqual(capped["limits"]["max_file_lines"], 500)
            self.assertEqual(capped["limits"]["max_src_lines"], 3000)
            self.assertEqual(capped["limits"]["max_test_lines"], 2000)

    def test_program_and_deploy_config_loaders(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sov-program.toml").write_text(
                '[program]\nname = "canary"\n[commands]\ntest = ["python3", "-m", "unittest"]\nsetup = ["true"]\n',
                encoding="utf-8",
            )
            cfg = load_program_config(root)
            self.assertEqual(cfg["commands"]["test"], ["python3", "-m", "unittest"])
            self.assertEqual(cfg["commands"]["setup"], ["true"])
            self.assertIsNone(load_deploy_config(root))

            (root / ".sovworks").mkdir()
            (root / ".sovworks" / "deploy.toml").write_text(
                'environment = "uat"\ndeploy_cmd = ["./deploy.sh", "{sha}"]\nsmoke_cmd = ["./smoke.sh", "{sha}"]\n',
                encoding="utf-8",
            )
            dcfg = load_deploy_config(root)
            self.assertEqual(dcfg["environment"], "uat")
            self.assertEqual(dcfg["deploy_cmd"], ["./deploy.sh", "{sha}"])

    def test_ast_test_gate_catches_fake_tests_and_accepts_real_tests(self):
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / "test_good.py"
            good.write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_math(self):\n"
                "        self.assertEqual(2 + 2, 4)\n",
                encoding="utf-8",
            )
            self.assertEqual(check_test_file(good), [])

            bad = Path(td) / "test_bad.py"
            bad.write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_empty(self):\n"
                "        pass\n"
                "    def test_tautology(self):\n"
                "        self.assertTrue(True)\n"
                "    @unittest.skip('')\n"
                "    def test_skipped(self):\n"
                "        self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )
            findings = "\n".join(check_test_file(bad))
            self.assertIn("missing_real_assertion", findings)
            self.assertIn("tautological_assertion", findings)
            self.assertIn("unjustified_skip", findings)

    def test_red_green_gate_with_real_git_repo(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "demo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            (repo / "calc.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom calc import add\n"
                "class C(unittest.TestCase):\n"
                "    def test_zero(self):\n"
                "        self.assertEqual(add(0, 0), 0)\n",
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # Fix bug AND add test that fails on base, passes on head
            (repo / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (repo / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom calc import add\n"
                "class C(unittest.TestCase):\n"
                "    def test_zero(self):\n"
                "        self.assertEqual(add(0, 0), 0)\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(2, 3), 5)\n",
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "fix add")
            os.environ["SOV_REDGREEN_LEAK_TEST"] = "must_not_leak"
            try:
                res = check_red_green(
                    repo,
                    base_sha,
                    [sys.executable, "-c", "import os, unittest; assert 'SOV_REDGREEN_LEAK_TEST' not in os.environ; assert os.path.exists('setup.flag'); r = unittest.main(module=None, argv=['u', 'discover', '-s', 'tests'], exit=False); raise SystemExit(0 if r.result.wasSuccessful() else 1)"],
                    setup_cmd=[sys.executable, "-c", "open('setup.flag', 'w').write('ok')"],
                )
            finally:
                os.environ.pop("SOV_REDGREEN_LEAK_TEST", None)
            self.assertTrue(res["ok"], res)
            self.assertNotEqual(res["base_rc"], 0)
            self.assertEqual(res["head_rc"], 0)

            # Negative proof: test that already passes on base fails red-green gate!
            _git(repo, "checkout", "-b", "weak", base_sha)
            (repo / "tests" / "test_weak.py").write_text(
                "import unittest\nfrom calc import add\n"
                "class W(unittest.TestCase):\n"
                "    def test_still_zero(self):\n"
                "        self.assertEqual(add(5, 5), 0)\n",
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "weak test")
            bad = check_red_green(repo, base_sha, [sys.executable, "-m", "unittest", "discover", "-s", "tests"])
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["reason"], "tests_passed_on_base_not_red")

    def test_property_policy_invariants_never_escape_or_allow_internal(self):
        rng = random.Random(20261208)
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_-"
        protected_roots = [".github", ".sovworks", "skills", "rules", "sov_qa"]
        for _ in range(200):
            seg = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 10)))
            root = rng.choice(protected_roots)
            sep = rng.choice(["/", "\\"])
            candidate = f"{root}{sep}{seg}.py"
            with self.assertRaises(PermissionError):
                check_changed_paths([candidate])
            traversal = f"{seg}/../{seg}.py"
            with self.assertRaises(PermissionError):
                check_changed_paths([traversal])
            internal = rng.choice(sorted(INTERNAL_FORBIDDEN_REPOS))
            with self.assertRaises(PermissionError):
                assert_external_product_repo(internal, {"owner": "sovereignworks", "external_product_repos": (internal,)})
            with self.assertRaises(PermissionError):
                validate_push_target(f"https://github.com/sovereignworks/{internal}.git", "sovereignworks", "sov-canary")

    def test_load_required_skill_fails_closed_on_missing_or_empty(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(FileNotFoundError):
                load_required_skill(root / "missing.md")
            empty = root / "empty.md"
            empty.write_text("   \n\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_required_skill(empty)
            good = root / "author.md"
            good.write_text("# Author Rules\nBe exact.\n", encoding="utf-8")
            self.assertEqual(load_required_skill(good), "# Author Rules\nBe exact.")

    def test_red_green_rejects_unrelated_base_failure_and_infra_errors(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "demo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            (repo / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (repo / "tests").mkdir()
            # Pre-existing unrelated test named alphabetically BEFORE the PR's changed test (tests/test_alpha_unrelated.py)
            (repo / "tests" / "test_alpha_unrelated.py").write_text(
                "import unittest\nfrom pathlib import Path\n"
                "class U(unittest.TestCase):\n"
                "    def test_preexisting(self):\n"
                "        self.assertTrue(Path('unrelated.ok').exists())\n",
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # PR adds a weak test that ALREADY passes on base, while also fixing the unrelated file on head.
            (repo / "unrelated.ok").write_text("ok\n", encoding="utf-8")
            (repo / "tests" / "test_new.py").write_text(
                "import unittest\nfrom calc import add\n"
                "class N(unittest.TestCase):\n"
                "    def test_already_passing(self):\n"
                "        self.assertEqual(add(2, 2), 4)\n",
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "weak new test plus unrelated fix")

            # Verbose unittest prints `test_already_passing (test_new.N...) ... ok` and fails test_unrelated.
            # red_green MUST reject this because test_new itself did NOT fail on base!
            res = check_red_green(repo, base_sha, [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])
            self.assertFalse(res["ok"], res)
            self.assertEqual(res["reason"], "base_failure_unrelated_to_changed_tests")

            # Infra failure (non-zero exit with no changed-test failure) must also be rejected.
            infra = check_red_green(
                repo,
                base_sha,
                [sys.executable, "-c", "import pathlib, sys; sys.exit(0 if pathlib.Path('unrelated.ok').exists() else 2)"],
            )
            self.assertFalse(infra["ok"], infra)
            self.assertEqual(infra["reason"], "base_failure_unrelated_to_changed_tests")

    def test_github_list_open_prs_paginates_all_pages_and_respects_etag(self):
        gh = GitHubClient("tok", api_base="http://127.0.0.1:9")
        calls: list[tuple[str, bool]] = []
        page1 = [{"number": i} for i in range(1, 101)]
        page2 = [{"number": 101}, {"number": 102}]

        def fake_req(method: str, path: str, payload=None, *, use_etag: bool = False):
            _ = (method, payload)
            calls.append((path, use_etag))
            if path.endswith("&page=1"):
                return 200, page1
            if path.endswith("&page=2"):
                return 200, page2
            return 200, []

        gh._req = fake_req  # type: ignore[method-assign]
        res = gh.list_open_prs("sovereignworks", "demo", use_etag=True)
        self.assertEqual(len(res or []), 102)
        self.assertEqual(res[-1]["number"], 102)  # type: ignore[index]
        self.assertEqual(calls, [
            ("/repos/sovereignworks/demo/pulls?state=open&per_page=100&page=1", True),
            ("/repos/sovereignworks/demo/pulls?state=open&per_page=100&page=2", False),
        ])

        # Single-page 304 Not Modified still returns None cleanly.
        gh._req = lambda *_a, **_kw: (304, None)  # type: ignore[method-assign]
        self.assertIsNone(gh.list_open_prs("sovereignworks", "demo", use_etag=True))


if __name__ == "__main__":
    unittest.main()
