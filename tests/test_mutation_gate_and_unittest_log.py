import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import sov_qa.mutation_gate as mutation_gate
from sov_qa import ci_evidence


def _ci_argv(head_sha, extra):
    return ['--head-sha', head_sha, *extra]


class MutationGateTests(unittest.TestCase):
    def _git(self, repo, *args):
        return subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    def _write(self, repo, name, text):
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def _commit(self, repo, message):
        self._git(repo, 'add', '-A')
        self._git(repo, 'commit', '-q', '-m', message)
        return self._git(repo, 'rev-parse', 'HEAD')

    def _make_repo(self, base_files, head_files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name) / 'repo'
        repo.mkdir()
        self._git(repo, 'init', '-q')
        self._git(repo, 'config', 'user.email', 'test@example.com')
        self._git(repo, 'config', 'user.name', 'Test User')
        self._git(repo, 'config', 'commit.gpgsign', 'false')
        for name, text in base_files.items():
            self._write(repo, name, text)
        base_sha = self._commit(repo, 'base')
        for name, text in head_files.items():
            self._write(repo, name, text)
        head_sha = self._commit(repo, 'head')
        return repo, base_sha, head_sha

    def _gate(self, repo, base_sha, extra=()):
        out = io.StringIO()
        argv = ['--repo', str(repo), '--base', base_sha, '--json', *extra, '--test-cmd', sys.executable, '-m', 'unittest', 'test_guarded']
        with contextlib.redirect_stdout(out):
            code = mutation_gate.main(argv)
        raw = out.getvalue().strip()
        return code, json.loads(raw.splitlines()[-1]), raw

    def _extract(self, summary, head_sha):
        runs = [{'name': 'tests', 'status': 'completed', 'conclusion': 'success', 'head_sha': head_sha, 'output': {'title': 'tests', 'summary': summary, 'text': summary}}]
        return ci_evidence.extract_ci_evidence_from_check_runs(runs, head_sha=head_sha)

    def test_strong_tests_kill_all_mutants_and_ci_evidence_round_trip(self):
        base = {'guarded.py': 'def describe(value):\n    return "base"\n', 'test_guarded.py': 'import unittest\nimport guarded\n\nclass GuardedTests(unittest.TestCase):\n    def test_negative(self):\n        with self.assertRaises(ValueError):\n            guarded.describe(-1)\n    def test_zero(self):\n        self.assertEqual(guarded.describe(0), "zero")\n    def test_positive(self):\n        self.assertEqual(guarded.describe(1), "positive")\n\nif __name__ == "__main__":\n    unittest.main()\n'}
        head = {'guarded.py': 'def describe(value):\n    if value < 0:\n        raise ValueError("negative")\n    if value == 0:\n        return "zero"\n    return "positive"\n'}
        repo, base_sha, head_sha = self._make_repo(base, head)
        code, payload, raw = self._gate(repo, base_sha)
        self.assertEqual(code, 0)
        self.assertTrue(payload['ok'])
        self.assertEqual(payload['stage'], 'mutation_verified')
        mutation = payload['mutation']
        self.assertEqual(mutation['tool'], 'sov_qa.mutation_gate')
        self.assertGreater(mutation['mutants'], 0)
        self.assertEqual(mutation['killed'], mutation['mutants'])
        self.assertEqual(mutation['survivors'], [])
        self.assertEqual(mutation['crash_not_kill'], [])
        with tempfile.TemporaryDirectory() as artifact_dir:
            root = Path(artifact_dir)
            mutation_json = root / 'mutation.json'
            summary = root / 'summary.md'
            mutation_json.write_text(raw, encoding='utf-8')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                ci_code = ci_evidence.main(_ci_argv(head_sha, ['--mutation-json', str(mutation_json), '--append-summary', str(summary)]))
            self.assertEqual(ci_code, 0)
            summary_text = summary.read_text(encoding='utf-8')
            self.assertTrue(summary_text.strip())
            extracted = self._extract(summary_text, head_sha)
            self.assertEqual(set(extracted.keys()), {'mutation'})
            self.assertEqual(extracted['mutation'], mutation)

    def test_weak_test_leaves_survivor_and_strictness(self):
        base = {'guarded.py': 'def double_positive(value):\n    return value * 2\n', 'test_guarded.py': 'import unittest\nimport guarded\n\nclass GuardedTests(unittest.TestCase):\n    def test_call_without_assertion(self):\n        guarded.double_positive(2)\n\nif __name__ == "__main__":\n    unittest.main()\n'}
        head = {'guarded.py': 'def double_positive(value):\n    if value < 0:\n        return 0\n    return value * 2\n'}
        repo, base_sha, _head_sha = self._make_repo(base, head)
        code, payload, _raw = self._gate(repo, base_sha, ['--max-per-file', '1'])
        self.assertEqual(code, 0)
        self.assertFalse(payload['ok'])
        self.assertEqual(payload['stage'], 'mutation_survivors')
        self.assertEqual(payload['mutation']['killed'], 0)
        self.assertEqual(payload['mutation']['crash_not_kill'], [])
        self.assertEqual(len(payload['mutation']['survivors']), 1)
        survivor = payload['mutation']['survivors'][0]
        self.assertEqual(set(survivor), {'file', 'kind', 'line', 'new_line'})
        self.assertEqual(survivor['file'], 'guarded.py')
        self.assertIsInstance(survivor['kind'], str)
        self.assertTrue(survivor['kind'])
        self.assertEqual(survivor['line'], 2)
        self.assertIs(survivor['new_line'], True)
        strict_code, strict_payload, _strict_raw = self._gate(repo, base_sha, ['--max-per-file', '1', '--strict'])
        self.assertEqual(strict_code, 1)
        self.assertEqual(strict_payload['stage'], 'mutation_survivors')
        self.assertFalse(strict_payload['ok'])

    def test_error_mutant_is_crash_not_kill(self):
        base = {'guarded.py': 'def safe_divisor(value):\n    return value\n', 'test_guarded.py': 'import unittest\nimport guarded\n\nclass GuardedTests(unittest.TestCase):\n    def test_reciprocal(self):\n        self.assertEqual(10 / guarded.safe_divisor(0), 10)\n\nif __name__ == "__main__":\n    unittest.main()\n'}
        head = {'guarded.py': 'def safe_divisor(value):\n    if value == 0:\n        return 1\n    return value\n'}
        repo, base_sha, _head_sha = self._make_repo(base, head)
        code, payload, _raw = self._gate(repo, base_sha, ['--max-per-file', '1', '--strict'])
        self.assertEqual(code, 1)
        self.assertFalse(payload['ok'])
        self.assertEqual(payload['stage'], 'mutation_crash_not_kill')
        self.assertEqual(payload['mutation']['mutants'], 1)
        self.assertEqual(payload['mutation']['killed'], 0)
        self.assertEqual(payload['mutation']['survivors'], [])
        self.assertEqual(len(payload['mutation']['crash_not_kill']), 1)
        crash = payload['mutation']['crash_not_kill'][0]
        self.assertEqual(crash['file'], 'guarded.py')
        self.assertEqual(crash['line'], 2)
        self.assertIs(crash['new_line'], True)
        self.assertEqual(crash['reason'], 'non_assertion_failure')

    def test_timeout_mutant_is_crash_not_kill(self):
        base = {'guarded.py': 'def done(value):\n    return False\n', 'test_guarded.py': 'import unittest\nimport guarded\n\nclass GuardedTests(unittest.TestCase):\n    def test_done(self):\n        while not guarded.done(True):\n            pass\n        self.assertTrue(guarded.done(True))\n\nif __name__ == "__main__":\n    unittest.main()\n'}
        head = {'guarded.py': 'def done(value):\n    if value:\n        return True\n    return False\n'}
        repo, base_sha, _head_sha = self._make_repo(base, head)
        code, payload, _raw = self._gate(repo, base_sha, ['--max-per-file', '1', '--timeout', '3', '--strict'])
        self.assertEqual(code, 1)
        self.assertFalse(payload['ok'])
        self.assertEqual(payload['stage'], 'mutation_crash_not_kill')
        self.assertEqual(payload['mutation']['mutants'], 1)
        self.assertEqual(payload['mutation']['killed'], 0)
        self.assertEqual(len(payload['mutation']['crash_not_kill']), 1)
        crash = payload['mutation']['crash_not_kill'][0]
        self.assertEqual(crash['file'], 'guarded.py')
        self.assertEqual(crash['line'], 2)
        self.assertIs(crash['new_line'], True)
        self.assertEqual(crash['reason'], 'timeout')

    def test_failing_baseline_fails_closed(self):
        base = {'guarded.py': 'def describe(value):\n    return "base"\n', 'test_guarded.py': 'import unittest\nimport guarded\n\nclass GuardedTests(unittest.TestCase):\n    def test_positive(self):\n        self.assertEqual(guarded.describe(1), "wrong")\n\nif __name__ == "__main__":\n    unittest.main()\n'}
        head = {'guarded.py': 'def describe(value):\n    if value < 0:\n        raise ValueError("negative")\n    return "positive"\n'}
        repo, base_sha, _head_sha = self._make_repo(base, head)
        code, payload, _raw = self._gate(repo, base_sha)
        self.assertEqual(code, 1)
        self.assertFalse(payload['ok'])
        self.assertEqual(payload['stage'], 'baseline_failed')
        self.assertEqual(payload['mutation']['mutants'], 0)
        self.assertEqual(payload['mutation']['killed'], 0)

    def test_unchanged_lines_are_not_mutated(self):
        base_files = {'guarded.py': 'def old_guard(value):\n    if value < 0:\n        return 0\n    return value\n\ndef label(value):\n    return "old"\n', 'test_guarded.py': 'import unittest\nimport guarded\n\nclass GuardedTests(unittest.TestCase):\n    def test_label_without_assertion(self):\n        guarded.label(True)\n\nif __name__ == "__main__":\n    unittest.main()\n'}
        head_files = {'guarded.py': 'def old_guard(value):\n    if value < 0:\n        return 0\n    return value\n\ndef label(value):\n    if value:\n        return "new"\n    return "old"\n'}
        repo, base_sha, _head_sha = self._make_repo(base_files, head_files)
        code, payload, _raw = self._gate(repo, base_sha)
        self.assertEqual(code, 0)
        self.assertEqual(payload['stage'], 'mutation_survivors')
        self.assertGreater(payload['mutation']['mutants'], 0)
        self.assertTrue(payload['mutation']['survivors'])
        for survivor in payload['mutation']['survivors']:
            self.assertEqual(survivor['file'], 'guarded.py')
            self.assertIn(survivor['line'], (7, 8))
            self.assertIs(survivor['new_line'], True)
        for crash in payload['mutation']['crash_not_kill']:
            self.assertIn(crash['line'], (7, 8))

    def test_doc_and_comment_only_diff_has_no_mutants(self):
        base = {'guarded.py': 'def answer():\n    return 42\n', 'test_guarded.py': 'import unittest\nimport guarded\n\nclass GuardedTests(unittest.TestCase):\n    def test_answer(self):\n        self.assertEqual(guarded.answer(), 42)\n\nif __name__ == "__main__":\n    unittest.main()\n'}
        head = {'guarded.py': '"""Answer helpers."""\n# A descriptive comment.\ndef answer():\n    return 42\n'}
        repo, base_sha, _head_sha = self._make_repo(base, head)
        code, payload, _raw = self._gate(repo, base_sha)
        self.assertEqual(code, 0)
        self.assertTrue(payload['ok'])
        self.assertEqual(payload['stage'], 'no_mutants')
        self.assertEqual(payload['mutation']['mutants'], 0)
        self.assertEqual(payload['mutation']['killed'], 0)
        self.assertEqual(payload['mutation']['survivors'], [])
        self.assertEqual(payload['mutation']['crash_not_kill'], [])


class UnittestLogTests(unittest.TestCase):
    def _run_ci(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ci_evidence.main(argv)
        return code, out.getvalue() + err.getvalue()

    def _extract(self, summary, head_sha):
        runs = [{'name': 'tests', 'status': 'completed', 'conclusion': 'success', 'head_sha': head_sha, 'output': {'title': 'tests', 'summary': summary, 'text': summary}}]
        return ci_evidence.extract_ci_evidence_from_check_runs(runs, head_sha=head_sha)

    def test_parse_ok(self):
        self.assertEqual(ci_evidence.parse_unittest_summary('Ran 236 tests in 42.1s\n\nOK\n'), {'ran': 236, 'ok': True, 'skipped': 0})

    def test_parse_ok_with_skips(self):
        self.assertEqual(ci_evidence.parse_unittest_summary('Ran 236 tests in 42.1s\n\nOK (skipped=4)\n'), {'ran': 236, 'ok': True, 'skipped': 4})

    def test_parse_failed(self):
        self.assertEqual(ci_evidence.parse_unittest_summary('Ran 1 test in 0.01s\n\nFAILED (failures=1)\n'), {'ran': 1, 'ok': False, 'skipped': 0})

    def test_parse_rejects_unparseable_and_empty_logs(self):
        for text in ('', 'not a unittest log\n', 'Ran many tests in 1s\n\nOK\n', 'Ran 2 tests in 0.1s\n\nMAYBE\n'):
            with self.subTest(text=text):
                with self.assertRaises(ci_evidence.CiEvidenceError):
                    ci_evidence.parse_unittest_summary(text)

    def test_unittest_log_cli_round_trip(self):
        head_sha = '1' * 40
        with tempfile.TemporaryDirectory() as artifact_dir:
            root = Path(artifact_dir)
            log = root / 'unittest.log'
            summary = root / 'summary.md'
            log.write_text('Ran 236 tests in 42.1s\n\nOK (skipped=4)\n', encoding='utf-8')
            code, _text = self._run_ci(_ci_argv(head_sha, ['--unittest-log', str(log), '--append-summary', str(summary)]))
            self.assertEqual(code, 0)
            summary_text = summary.read_text(encoding='utf-8')
            self.assertTrue(summary_text.strip())
            extracted = self._extract(summary_text, head_sha)
            self.assertEqual(set(extracted.keys()), {'full_suite'})
            self.assertEqual(extracted['full_suite'], {'ran': 236, 'ok': True, 'skipped': 4})

    def test_unittest_log_cli_fails_closed(self):
        head_sha = '2' * 40
        with tempfile.TemporaryDirectory() as artifact_dir:
            root = Path(artifact_dir)
            bad = root / 'bad.log'
            empty = root / 'empty.log'
            good = root / 'good.log'
            bad.write_text('garbage without a summary\n', encoding='utf-8')
            empty.write_text('', encoding='utf-8')
            good.write_text('Ran 3 tests in 0.2s\n\nOK\n', encoding='utf-8')
            for argv in (_ci_argv(head_sha, ['--unittest-log', str(bad)]), _ci_argv(head_sha, ['--unittest-log', str(empty)]), _ci_argv(head_sha, ['--unittest-log', str(good), '--full-suite-ran', '3'])):
                with self.subTest(argv=argv):
                    code, text = self._run_ci(argv)
                    self.assertEqual(code, 1)
                    self.assertIn('invalid_ci_evidence', text)


if __name__ == '__main__':
    unittest.main()
