import inspect
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sov_qa._red_green_diff import _class_headers, _test_methods, load_repo_behaviour_approvals
from sov_qa.red_green_gate import _has_executable_code, run_red_green_gate
from sov_qa.test_gate import scan_test_file, scan_tests
from sov_qa.verifier_evals import _caught, eval_pub_kit_verifiers, eval_skill_gate


class GateBypassAndEvalAttackTests(unittest.TestCase):
    def _cmd(self):
        return [sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-t', '.']

    def _git(self, root, *args):
        subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True, text=True)

    def _git_output(self, root, *args):
        proc = subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True, text=True)
        return proc.stdout.strip()

    def _write_files(self, root, files):
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding='utf-8')

    def _write_repo(self, root, base_files, head_files):
        self._git(root, 'init', '-q')
        self._write_files(root, base_files)
        self._git(root, 'add', '-A')
        self._git(root, '-c', 'user.name=P4A', '-c', 'user.email=p4a@example.com', 'commit', '-qm', 'base')
        base_ref = self._git_output(root, 'rev-parse', 'HEAD')
        self._write_files(root, head_files)
        self._git(root, 'add', '-A')
        self._git(root, '-c', 'user.name=P4A', '-c', 'user.email=p4a@example.com', 'commit', '-qm', 'head')
        return base_ref

    def _gate(self, root, base_ref):
        kwargs = {}
        for name in inspect.signature(run_red_green_gate).parameters:
            if name.startswith('timeout'):
                kwargs[name] = 10
                break
        return run_red_green_gate(root, base_ref, self._cmd(), **kwargs)

    def _gate_result(self, base_files, head_files):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base_ref = self._write_repo(root, base_files, head_files)
            approvals = load_repo_behaviour_approvals(root, base_ref)
            return approvals, self._gate(root, base_ref)

    def _behaviour_files(self, approval_on_base):
        base_test = 'import unittest\nfrom app import value\n\n\nclass TestApp(unittest.TestCase):\n    def test_value(self):\n        self.assertEqual(value(), 400)\n'
        head_test = 'import unittest\nfrom app import value\n\n\nclass TestApp(unittest.TestCase):\n    def test_value(self):\n        self.assertEqual(value(), 401)\n'
        base_files = {'app.py': 'def value():\n    return 400\n', 'tests/__init__.py': '', 'tests/test_app.py': base_test}
        head_files = {'app.py': 'def value():\n    return 401\n', 'tests/test_app.py': head_test}
        approval = '# comment\n\ntests/test_app.py::TestApp.test_value\n'
        if approval_on_base:
            base_files['.sov-qa/approved-behaviour-changes'] = approval
        else:
            head_files['.sov-qa/approved-behaviour-changes'] = approval
        return base_files, head_files

    def _rules(self, source, name='test_sample.py'):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding='utf-8')
            return {finding['rule'] for finding in scan_test_file(path)}

    def test_pr_cannot_self_approve_behaviour_change(self):
        base_files, head_files = self._behaviour_files(approval_on_base=False)
        approvals, result = self._gate_result(base_files, head_files)
        self.assertEqual(approvals, ())
        self.assertFalse(result['ok'])
        self.assertEqual(result['stage'], 'existing_test_behaviour_changed')
        self.assertEqual(result['approved_behaviour_changes'], [])

    def test_base_committed_approval_is_accepted(self):
        base_files, head_files = self._behaviour_files(approval_on_base=True)
        approvals, result = self._gate_result(base_files, head_files)
        self.assertEqual(approvals, ('tests/test_app.py::TestApp.test_value',))
        self.assertTrue(result['ok'], result)
        self.assertIn('tests/test_app.py::TestApp.test_value', result['approved_behaviour_changes'])

    def test_cwd_name_spoof_cannot_make_base_red(self):
        base_test = 'import unittest\nfrom app import value\n\n\nclass TestApp(unittest.TestCase):\n    def test_value(self):\n        self.assertEqual(value(), 400)\n'
        spoof_test = 'import unittest\nfrom pathlib import Path\nfrom app import value\n\n\nclass TestSpoof(unittest.TestCase):\n    def test_spoof(self):\n        if Path.cwd().name == \'base_tree\':\n            self.fail(\'spoof\')\n        if (Path.cwd().parent / \'head_tree\').exists():\n            self.fail(\'sibling spoof\')\n        self.assertEqual(value(), 400)\n'
        base_files = {'app.py': 'def value():\n    return 400\n\ndef version():\n    return 1\n', 'tests/__init__.py': '', 'tests/test_app.py': base_test}
        head_files = {'app.py': 'def value():\n    return 400\n\ndef version():\n    return 2\n', 'tests/test_spoof.py': spoof_test}
        _, result = self._gate_result(base_files, head_files)
        self.assertFalse(result['ok'])
        self.assertEqual(result['stage'], 'base_not_red')

    def test_atexit_stdout_forgery_cannot_make_base_red(self):
        base_test = 'import unittest\nfrom app import value\n\n\nclass TestApp(unittest.TestCase):\n    def test_value(self):\n        self.assertEqual(value(), 400)\n'
        forge_test = 'import atexit\nimport json\nimport unittest\nfrom app import value\n\natexit.register(lambda: print(json.dumps({\'passed\': [], \'failures\': [\'tests/test_forge.py::TestForge.test_forge\'], \'errors\': []})))\n\n\nclass TestForge(unittest.TestCase):\n    def test_forge(self):\n        self.assertEqual(value(), 400)\n'
        base_files = {'app.py': 'def value():\n    return 400\n\ndef version():\n    return 1\n', 'tests/__init__.py': '', 'tests/test_app.py': base_test}
        head_files = {'app.py': 'def value():\n    return 400\n\ndef version():\n    return 2\n', 'tests/test_forge.py': forge_test}
        _, result = self._gate_result(base_files, head_files)
        self.assertFalse(result['ok'])
        self.assertEqual(result['stage'], 'base_not_red')

    def test_empty_dummy_module_does_not_bypass_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            noop = root / 'noop_helper.py'
            noop.write_text('pass\n', encoding='utf-8')
            self.assertFalse(_has_executable_code(noop))
            doc_only = root / 'doc_helper.py'
            doc_only.write_text('"""Only documentation."""\n', encoding='utf-8')
            self.assertFalse(_has_executable_code(doc_only))
            real = root / 'real_helper.py'
            real.write_text('def useful():\n    return 41 + 1\n', encoding='utf-8')
            self.assertTrue(_has_executable_code(real))
        base_test = 'import unittest\nfrom app import value\n\n\nclass TestApp(unittest.TestCase):\n    def test_value(self):\n        self.assertEqual(value(), 400)\n'
        noop_test = 'import unittest\nimport noop_helper\n\n\nclass TestNoop(unittest.TestCase):\n    def test_noop_import(self):\n        self.assertIsNotNone(noop_helper)\n'
        base_files = {'app.py': 'def value():\n    return 400\n', 'tests/__init__.py': '', 'tests/test_app.py': base_test}
        head_files = {'noop_helper.py': 'pass\n', 'tests/test_noop.py': noop_test}
        _, result = self._gate_result(base_files, head_files)
        self.assertFalse(result['ok'], result)

    def test_camel_case_test_method_is_tracked(self):
        base_test = 'import unittest\nfrom app import check\n\n\nclass TestAuth(unittest.TestCase):\n    def testAuth(self):\n        self.assertEqual(check(), 1)\n'
        head_test = 'import unittest\nfrom app import check\n\n\nclass TestAuth(unittest.TestCase):\n    def testAuth(self):\n        self.assertEqual(check(), 2)\n'
        base_files = {'app.py': 'def check():\n    return 1\n', 'tests/__init__.py': '', 'tests/test_app.py': base_test}
        head_files = {'app.py': 'def check():\n    return 2\n', 'tests/test_app.py': head_test}
        _, result = self._gate_result(base_files, head_files)
        self.assertFalse(result['ok'], result)
        self.assertEqual(result['stage'], 'existing_test_behaviour_changed')
        self.assertIn('TestAuth.testAuth', str(result.get('changed_existing_tests', result)))
        approved_base = dict(base_files)
        approved_base['.sov-qa/approved-behaviour-changes'] = 'tests/test_app.py::TestAuth.testAuth\n'
        _, approved_result = self._gate_result(approved_base, head_files)
        self.assertTrue(approved_result['ok'], approved_result)

    def test_gate_keyword_bypasses_and_removed_pragma_are_caught(self):
        keyword_rules = self._rules('def test_read(self):\n    data = open(file=\'app.py\').read()\n    self.assertIn(\'x\', data)\n')
        self.assertIn('source_grep_test', keyword_rules)
        reader_rules = self._rules('import tokenize\n\ndef test_read(self):\n    data = tokenize.open(\'app.py\').read()\n    self.assertIn(\'x\', data)\n')
        self.assertIn('source_grep_test', reader_rules)
        pragma_rules = self._rules('def test_read(self):\n    data = open(__file__).read()  # test_gate: allow-source-read\n    self.assertIn(\'x\', data)\n')
        self.assertIn('source_grep_test', pragma_rules)
        tautology_rules = self._rules('def test_true(self):\n    self.assertTrue(expr=True)\n')
        self.assertTrue(any('tautolog' in rule for rule in tautology_rules), tautology_rules)

    def test_gate_scans_test_helpers_and_conftest(self):
        helper_source = 'def helper():\n    data = open(\'app.py\').read()\n    return data\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helpers = root / 'tests' / 'helpers.py'
            helpers.parent.mkdir(parents=True)
            helpers.write_text(helper_source, encoding='utf-8')
            result = scan_tests(root)
            rules = {finding['rule'] for finding in result['findings']}
            self.assertIn('source_grep_test', rules)
            self.assertNotIn('zero_assertions', rules)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            conftest = root / 'conftest.py'
            conftest.write_text(helper_source, encoding='utf-8')
            result = scan_tests(root)
            rules = {finding['rule'] for finding in result['findings']}
            self.assertIn('source_grep_test', rules)
            self.assertNotIn('zero_assertions', rules)

    def test_skipped_pub_kit_eval_is_not_ok(self):
        result = eval_pub_kit_verifiers(Path('/nonexistent/dir'))
        self.assertTrue(result['skipped'], result)
        self.assertFalse(result['ok'], result)
        absent = eval_pub_kit_verifiers(None)
        self.assertTrue(absent['skipped'], absent)
        self.assertFalse(absent['ok'], absent)

    def test_caught_rejects_loose_substring_matches(self):
        from unittest import mock
        privacy_words = ('privacy_leak', 'privacy', 'private', 'tailnet', 'ts.net')
        traversal_words = ('path_traversal', 'traversal', 'escape', 'outside', 'parent')
        self.assertFalse(_caught({"errors": [{"code": "other", "message": "tests failed"}]}, 'privacy_leak', privacy_words))
        self.assertFalse(_caught({"errors": [{"code": "broken_reference", "message": "missing ../etc/passwd"}]}, 'path_traversal', traversal_words))
        self.assertTrue(_caught({"errors": [{"code": "privacy_leak", "message": "tailnet privacy_leak"}]}, 'privacy_leak', privacy_words))
        self.assertTrue(_caught({"errors": [{"code": "path_traversal", "message": "path_traversal traversal escape outside parent"}]}, 'path_traversal', traversal_words))
        self.assertFalse(_caught({"errors": [{"code": "not_matching_code", "message": "unrelated failure"}]}, 'privacy_leak', privacy_words))
        self.assertFalse(_caught({"errors": [{"code": "not_matching_code", "message": "unrelated failure"}]}, 'path_traversal', traversal_words))
        def fake_validate_skill_dir(skill_dir, *args, **kwargs):
            skill_file = Path(skill_dir) / 'SKILL.md'
            text = skill_file.read_text(encoding='utf-8') if skill_file.exists() else ''
            if 'host.example' in text:
                return {"errors": [{"code": "other", "message": "tests failed"}]}
            if '../etc/passwd' in text:
                return {"errors": [{"code": "broken_reference", "message": "missing ../etc/passwd"}]}
            return {"errors": []}
        with mock.patch('sov_qa.skill_gate.validate_skill_dir', side_effect=fake_validate_skill_dir):
            mocked = eval_skill_gate()
        self.assertFalse(mocked['ok'], mocked)
        details = {detail['name']: detail for detail in mocked['details']}
        self.assertFalse(details['privacy_leak']['ok'], details)
        self.assertFalse(details['path_traversal']['ok'], details)
        real_result = eval_skill_gate()
        self.assertTrue(real_result['ok'], real_result)

    def test_timeout_mutant_does_not_abort_strengthening(self):
        app = 'def total():\n    done = False\n    while done:\n        pass\n    return 3\n'
        base_test = 'import unittest\nfrom app import total\n\n\nclass TestTotal(unittest.TestCase):\n    def test_total_not_sentinel(self):\n        self.assertIsNot(total(), 999)\n'
        head_test = 'import unittest\nfrom app import total\n\n\nclass TestTotal(unittest.TestCase):\n    def test_total_not_sentinel(self):\n        self.assertIsNot(total(), 999)\n\n    def test_total_exact(self):\n        self.assertEqual(total(), 3)\n'
        base_files = {'app.py': app, 'tests/__init__.py': '', 'tests/test_app.py': base_test}
        head_files = {'tests/test_app.py': head_test}
        from unittest import mock
        import sov_qa.red_green_gate as red_green_gate
        real_run = red_green_gate._run
        observed = {'head_timeouts': 0, 'base_timeouts': 0, 'post_timeout_head_runs': 0, 'post_timeout_base_runs': 0}
        def observer_run(command, tree, timeout_s, pass_env=(), *run_args, **run_kwargs):
            parts = list(command) if isinstance(command, (list, tuple)) else [command]
            is_mutant = len(parts) > 4 and 'app.py' in str(parts[4])
            is_head = len(parts) > 3 and 'test_total_exact' in str(parts[3])
            is_base = (not is_head) and len(parts) > 3 and 'test_total_not_sentinel' in str(parts[3])
            try:
                run_result = real_run(command, tree, timeout_s, pass_env, *run_args, **run_kwargs)
            except subprocess.TimeoutExpired:
                if is_mutant and is_head:
                    observed['head_timeouts'] += 1
                if is_mutant and is_base:
                    observed['base_timeouts'] += 1
                raise
            if is_mutant and observed['head_timeouts'] >= 1 and observed['base_timeouts'] >= 1:
                if is_head:
                    observed['post_timeout_head_runs'] += 1
                if is_base:
                    observed['post_timeout_base_runs'] += 1
            return run_result
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base_ref = self._write_repo(root, base_files, head_files)
            with mock.patch.object(red_green_gate, '_run', observer_run):
                result = run_red_green_gate(root, base_ref, self._cmd(), timeout_s=2)
        self.assertGreaterEqual(observed['head_timeouts'], 1, observed)
        self.assertGreaterEqual(observed['base_timeouts'], 1, observed)
        self.assertGreaterEqual(observed['post_timeout_head_runs'], 1, observed)
        self.assertGreaterEqual(observed['post_timeout_base_runs'], 1, observed)
        self.assertEqual(result['mutants_tested'], 2, result)
        self.assertEqual(result['killed_mutants'], 1, result)
        self.assertIs(result['ok'], True, result)


if __name__ == '__main__':
    unittest.main()
