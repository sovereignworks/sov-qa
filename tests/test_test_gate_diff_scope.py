import inspect
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sov_qa.test_gate import scan_tests


def _clean_env(extra=None):
    env = dict(os.environ)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env.pop("BASE_SHA", None)
    env["PYTHONPATH"] = str(Path.cwd()) + os.pathsep + env.get("PYTHONPATH", "")
    if extra:
        env.update(extra)
    return env


def _git(repo, *args):
    completed = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=_clean_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


def _init_repo(repo):
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")


def _commit_all(repo, message):
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message)


def _head_sha(repo, ref="HEAD"):
    return _git(repo, "rev-parse", ref)


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def _field(result, name):
    if isinstance(result, dict):
        return result.get(name)
    return getattr(result, name, None)


def _rule(finding):
    if isinstance(finding, dict):
        return finding.get("rule", finding.get("rule_id", finding.get("code")))
    return getattr(finding, "rule", getattr(finding, "rule_id", None))


def _line(finding):
    if isinstance(finding, dict):
        value = finding.get("line", finding.get("lineno"))
        return int(value)
    return int(getattr(finding, "line", getattr(finding, "lineno")))


def _rules(findings):
    return sorted(_rule(finding) for finding in findings)


def _run_cli(target, repo, extra_args, env_extra=None):
    command = [
        sys.executable,
        "-W",
        "error",
        "-m",
        "sov_qa.test_gate",
        str(target),
        "--repo",
        str(repo),
        *extra_args,
    ]
    return subprocess.run(
        command,
        env=_clean_env(env_extra),
        capture_output=True,
        text=True,
    )


def _sample_with_two_handlers():
    lines = [
        "import unittest",
        "",
        "",
        "class TestSample(unittest.TestCase):",
        "    def test_alpha_handler(self):",
        '        value = len("abcd")',
        "        try:",
        "            risky()",
        "        except Exception:",
        "            pass",
        "        self.assertEqual(value, 4)",
        "",
        "    def test_beta_handler(self):",
        '        value = len("xy")',
        "        try:",
        "            risky()",
        "        except Exception:",
        "            pass",
        "        self.assertEqual(value, 2)",
        "",
    ]
    return "\n".join(lines)


def _sample_with_one_handler_and_valid_test():
    lines = [
        "import unittest",
        "",
        "",
        "class TestSample(unittest.TestCase):",
        "    def test_valid(self):",
        "        x = 1",
        "        self.assertEqual(x, 1)",
        "",
        "    def test_existing_handler(self):",
        '        value = len("abc")',
        "        try:",
        "            risky()",
        "        except Exception:",
        "            pass",
        "        self.assertEqual(value, 3)",
        "",
    ]
    return "\n".join(lines)


def _valid_added_class(class_name, method_name):
    lines = [
        "",
        f"class {class_name}(unittest.TestCase):",
        f"    def {method_name}(self):",
        "        total = 20 + 22",
        "        self.assertEqual(total, 42)",
        "",
    ]
    return "\n".join(lines)


class TestTestGateDiffScope(unittest.TestCase):
    def test_baseline_findings_in_same_file_including_shifted_lines_pass_with_non_blocking_summary(self):
        self.assertIn("base_ref", inspect.signature(scan_tests).parameters)
        self.assertIn("repo", inspect.signature(scan_tests).parameters)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            sample = repo / "tests" / "test_sample.py"
            base_content = _sample_with_two_handlers()
            _write(sample, base_content)
            _commit_all(repo, "base with two swallowed handlers")
            base_sha = _head_sha(repo)
            _git(repo, "checkout", "-b", "feature")
            inserted_lines = ["import os", "", "INSERTED_VALUE = 41", ""]
            feature_content = (
                "\n".join(inserted_lines)
                + base_content
                + _valid_added_class("TestAddedValid", "test_added_valid")
            )
            _write(sample, feature_content)
            _commit_all(repo, "insert valid lines above handlers")
            target = repo / "tests"

            result = scan_tests(target, base_ref=base_sha, repo=repo)
            self.assertEqual(_field(result, "ok"), True)
            self.assertEqual(_field(result, "findings"), [])
            self.assertEqual(_field(result, "baseline_count"), 2)
            baseline_findings = _field(result, "baseline_findings")
            self.assertEqual(len(baseline_findings), 2)
            self.assertEqual(_rules(baseline_findings), ["swallowed_exception", "swallowed_exception"])

            base_lines = base_content.splitlines()
            feature_lines = feature_content.splitlines()
            base_except_lines = [
                index + 1 for index, text in enumerate(base_lines) if "except Exception:" in text
            ]
            feature_try_lines = [
                index + 1 for index, text in enumerate(feature_lines) if text.strip() == "try:"
            ]
            self.assertEqual(len(base_except_lines), 2)
            self.assertEqual(len(feature_try_lines), 2)
            baseline_lines = sorted(_line(finding) for finding in baseline_findings)
            expected_shifted_lines = [idx for idx, line in enumerate(feature_content.splitlines(), 1) if line.strip() == "except Exception:"]
            self.assertEqual(baseline_lines, expected_shifted_lines)
            self.assertNotEqual(baseline_lines, base_except_lines)
            self.assertEqual(baseline_lines[0] > base_except_lines[0], True)
            self.assertEqual(baseline_lines[1] > base_except_lines[1], True)
            for finding_line in baseline_lines:
                matched = [
                    try_line
                    for try_line in feature_try_lines
                    if finding_line >= try_line and finding_line <= try_line + 3
                ]
                self.assertEqual(len(matched), 1)

            json_result = _run_cli(target, repo, ["--base", base_sha, "--json"])
            self.assertEqual(json_result.returncode, 0)
            payload = json.loads(json_result.stdout)
            self.assertEqual(payload.get("ok"), True)
            self.assertEqual(payload.get("findings"), [])
            self.assertEqual(payload.get("baseline_count"), 2)
            self.assertEqual(len(payload.get("baseline_findings")), 2)
            self.assertEqual(sorted(_line(finding) for finding in payload.get("baseline_findings")), expected_shifted_lines)

            text_result = _run_cli(target, repo, ["--base", base_sha])
            self.assertEqual(text_result.returncode, 0)
            self.assertIn("OK", text_result.stdout)
            self.assertIn("baseline_summary:", text_result.stdout)
            self.assertIn("non-blocking", text_result.stdout)

    def test_added_and_edited_lines_fail_while_baseline_findings_stay_non_blocking(self):
        self.assertIn("base_ref", inspect.signature(scan_tests).parameters)
        self.assertIn("repo", inspect.signature(scan_tests).parameters)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            sample = repo / "tests" / "test_sample.py"
            base_content = _sample_with_one_handler_and_valid_test()
            _write(sample, base_content)
            _commit_all(repo, "base with one handler and one valid test")
            base_sha = _head_sha(repo)
            _git(repo, "checkout", "-b", "feature")
            feature_content = base_content.replace(
                "        self.assertEqual(x, 1)", "        self.assertTrue(True)"
            )
            feature_content += "\n".join(
                [
                    "    def test_new_handler(self):",
                    '        other = len("z")',
                    "        try:",
                    "            risky()",
                    "        except Exception:",
                    "            pass",
                    "        self.assertEqual(other, 1)",
                    "",
                ]
            )
            _write(sample, feature_content)
            _commit_all(repo, "add handler and edit assertion into tautology")
            target = repo / "tests"

            updated_lines = feature_content.splitlines()

            def _except_line_for(method_name):
                start = next(
                    index
                    for index, text in enumerate(updated_lines)
                    if f"def {method_name}(" in text
                )
                end = next(
                    (
                        index
                        for index in range(start + 1, len(updated_lines))
                        if updated_lines[index].startswith("    def ")
                        or updated_lines[index].startswith("class ")
                    ),
                    len(updated_lines),
                )
                return next(
                    index + 1
                    for index in range(start, end)
                    if "except Exception:" in updated_lines[index]
                )

            existing_except_line = _except_line_for("test_existing_handler")
            new_except_line = _except_line_for("test_new_handler")
            edited_line = next(
                index + 1
                for index, text in enumerate(updated_lines)
                if "self.assertTrue(True)" in text
            )

            result = scan_tests(target, base_ref=base_sha, repo=repo)
            self.assertEqual(_field(result, "ok"), False)
            findings = _field(result, "findings")
            self.assertEqual(len(findings), 2)
            self.assertEqual(
                _rules(findings),
                ["swallowed_exception", "tautological_or_dead_branch"],
            )
            baseline_findings = _field(result, "baseline_findings")
            self.assertEqual(len(baseline_findings), 1)
            self.assertEqual(_rules(baseline_findings), ["swallowed_exception"])
            self.assertEqual(_field(result, "baseline_count"), 1)
            findings_by_rule = {_rule(finding): finding for finding in findings}
            self.assertEqual(
                _line(findings_by_rule["swallowed_exception"]), new_except_line
            )
            self.assertEqual(
                _line(findings_by_rule["tautological_or_dead_branch"]), edited_line
            )
            self.assertEqual(_line(baseline_findings[0]), existing_except_line)

            text_result = _run_cli(target, repo, ["--base", base_sha])
            self.assertEqual(text_result.returncode, 1)
            self.assertIn("swallowed_exception", text_result.stdout)
            self.assertIn("tautological_or_dead_branch", text_result.stdout)
            self.assertIn("baseline_summary: 1", text_result.stdout)
            text_lines = text_result.stdout.splitlines()
            baseline_start = next(
                (
                    index
                    for index, line in enumerate(text_lines)
                    if "baseline (non-blocking):" in line
                ),
                None,
            )
            self.assertIsNotNone(baseline_start)
            blocking_lines = text_lines[:baseline_start]
            blocking_lines = [line for line in blocking_lines if not line.startswith(("baseline_summary:", "baseline (non-blocking):"))]
            baseline_lines = text_lines[baseline_start:]
            self.assertEqual(len(blocking_lines), 2, blocking_lines)
            self.assertFalse(any(f":{existing_except_line}: swallowed_exception:" in line for line in blocking_lines), blocking_lines)
            self.assertTrue(
                any(
                    f":{new_except_line}: swallowed_exception:" in line
                    for line in blocking_lines
                )
            )
            self.assertTrue(
                any(
                    f":{edited_line}: tautological_or_dead_branch:" in line
                    for line in blocking_lines
                )
            )
            self.assertTrue(
                any(
                    f":{existing_except_line}: swallowed_exception:" in line
                    for line in baseline_lines
                )
            )

            json_result = _run_cli(target, repo, ["--base", base_sha, "--json"])
            self.assertEqual(json_result.returncode, 1)
            payload = json.loads(json_result.stdout)
            self.assertEqual(payload.get("ok"), False)
            self.assertEqual(len(payload.get("findings")), 2)
            self.assertEqual(
                sorted(finding.get("rule") for finding in payload.get("findings")),
                ["swallowed_exception", "tautological_or_dead_branch"],
            )
            self.assertEqual(len(payload.get("baseline_findings")), 1)
            self.assertEqual(payload.get("baseline_count"), 1)
            json_findings_by_rule = {
                finding.get("rule"): finding for finding in payload.get("findings")
            }
            self.assertEqual(
                _line(json_findings_by_rule["swallowed_exception"]), new_except_line
            )
            self.assertEqual(
                _line(json_findings_by_rule["tautological_or_dead_branch"]),
                edited_line,
            )
            self.assertEqual(
                _line(payload.get("baseline_findings")[0]), existing_except_line
            )

    def test_merge_base_diff_ignores_unrelated_commits_on_advanced_base_branch(self):
        self.assertIn("base_ref", inspect.signature(scan_tests).parameters)
        self.assertIn("repo", inspect.signature(scan_tests).parameters)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            sample = repo / "tests" / "test_sample.py"
            base_content = _sample_with_one_handler_and_valid_test()
            _write(sample, base_content)
            _commit_all(repo, "B: test file with one swallowed handler")
            base_b_sha = _head_sha(repo)
            _git(repo, "checkout", "-b", "pr")
            pr_content = base_content + _valid_added_class("TestCleanAddition", "test_clean_addition")
            _write(sample, pr_content)
            _commit_all(repo, "pr: add clean test")
            _git(repo, "checkout", "main")
            main_content = "\n".join(
                [
                    "import unittest",
                    "",
                    "",
                    "class TestSample(unittest.TestCase):",
                    "    def test_valid(self):",
                    "        x = 1",
                    "        self.assertEqual(x, 1)",
                    "",
                    "    def test_existing_clean(self):",
                    "        y = 2",
                    "        self.assertEqual(y, 2)",
                    "",
                ]
            )
            _write(sample, main_content)
            _commit_all(repo, "M: remove swallowed handler on main")
            main_sha = _head_sha(repo)
            self.assertNotEqual(main_sha, base_b_sha)
            _git(repo, "checkout", "pr")
            target = repo / "tests"

            result = scan_tests(target, base_ref=main_sha, repo=repo)
            self.assertEqual(_field(result, "ok"), True)
            self.assertEqual(_field(result, "findings"), [])
            self.assertEqual(_field(result, "baseline_count"), 1)
            self.assertEqual(len(_field(result, "baseline_findings")), 1)
            self.assertEqual(str(_field(result, "merge_base")).strip(), base_b_sha)

            json_result = _run_cli(target, repo, ["--base", main_sha, "--json"])
            self.assertEqual(json_result.returncode, 0)
            payload = json.loads(json_result.stdout)
            self.assertEqual(payload.get("ok"), True)
            self.assertEqual(payload.get("findings"), [])
            self.assertEqual(payload.get("baseline_count"), 1)
            self.assertEqual(str(payload.get("merge_base")).strip(), base_b_sha)

    def test_new_file_blocks_base_sha_env_fallback_all_lines_override_and_invalid_base_fails_closed(self):
        self.assertIn("base_ref", inspect.signature(scan_tests).parameters)
        self.assertIn("repo", inspect.signature(scan_tests).parameters)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            sample = repo / "tests" / "test_sample.py"
            _write(sample, _sample_with_one_handler_and_valid_test())
            _commit_all(repo, "base for new file subcase")
            base_sha = _head_sha(repo)
            _git(repo, "checkout", "-b", "feature")
            bad_file = repo / "tests" / "test_new_bad.py"
            bad_lines = [
                "import unittest",
                "",
                "",
                "class TestNewBad(unittest.TestCase):",
                "    def test_new_bad_handler(self):",
                '        value = len("nope")',
                "        try:",
                "            risky()",
                "        except Exception:",
                "            pass",
                "        self.assertEqual(value, 4)",
                "",
            ]
            _write(bad_file, "\n".join(bad_lines))
            _commit_all(repo, "add brand new bad test file")
            target = repo / "tests"
            result = scan_tests(target, base_ref=base_sha, repo=repo)
            self.assertEqual(_field(result, "ok"), False)
            findings = _field(result, "findings")
            self.assertEqual(len(findings), 1)
            self.assertEqual(_rules(findings), ["swallowed_exception"])

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            sample = repo / "tests" / "test_sample.py"
            base_content = _sample_with_one_handler_and_valid_test()
            _write(sample, base_content)
            _commit_all(repo, "base for env fallback subcase")
            base_sha = _head_sha(repo)
            _git(repo, "checkout", "-b", "feature")
            feature_content = (
                "import os\n" + base_content + _valid_added_class("TestEnvFallback", "test_env_fallback")
            )
            _write(sample, feature_content)
            _commit_all(repo, "feature with only baseline findings")
            target = repo / "tests"

            env_result = _run_cli(target, repo, [], env_extra={"BASE_SHA": base_sha})
            self.assertEqual(env_result.returncode, 0)
            self.assertIn("OK", env_result.stdout)
            self.assertIn("baseline_summary:", env_result.stdout)
            self.assertIn("non-blocking", env_result.stdout)

            all_lines_result = _run_cli(
                target, repo, ["--all-lines"], env_extra={"BASE_SHA": base_sha}
            )
            self.assertEqual(all_lines_result.returncode, 1)
            self.assertIn("swallowed_exception", all_lines_result.stdout)

            invalid_result = scan_tests(target, base_ref="nonexistent-ref-0000", repo=repo)
            self.assertEqual(_field(invalid_result, "ok"), False)
            invalid_rules = _rules(_field(invalid_result, "findings") or [])
            extra_rule = _field(invalid_result, "rule")
            if extra_rule is not None:
                invalid_rules = [*invalid_rules, extra_rule]
            self.assertIn("input_error", invalid_rules)

            cli_invalid = _run_cli(target, repo, ["--base", "nonexistent-ref-0000"])
            self.assertEqual(cli_invalid.returncode, 1)
            self.assertIn("input_error", cli_invalid.stdout)


if __name__ == "__main__":
    unittest.main()
