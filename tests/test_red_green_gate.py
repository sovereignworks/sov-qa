import io
import json
import os
import subprocess
import sys
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from sov_qa.red_green_gate import main, run_red_green_gate

BASE_APP = '''
    CALLER = 'agent'
    def rpc(caller, artifact_kind):
        if artifact_kind != 'vision':
            return {'isError': True, 'code': 'unknown_kwargs'}
        return {'isError': False, 'approval': 'forged'}
    '''
FIXED_APP = '''
    CALLER = 'agent'
    def rpc(caller, artifact_kind):
        if artifact_kind != 'vision':
            return {'isError': True, 'code': 'unknown_kwargs'}
        if caller != 'human':
            return {'isError': True, 'code': 'human_required'}
        return {'isError': False, 'approval': 'signed'}
    '''
WRONG_REASON = '''
    import unittest
    from app import rpc
    class Approval(unittest.TestCase):
        def test_wrong_reason(self):
            result = rpc('agent', 'target')
            self.assertTrue(result['isError'])
    '''
REAL_ATTACK = '''
    import unittest
    from app import rpc
    class Approval(unittest.TestCase):
        def test_second_principal(self):
            signed = rpc('human', 'vision')
            self.assertFalse(signed['isError'])
            forged = rpc('agent', 'vision')
            self.assertTrue(forged['isError'])
            self.assertEqual(forged['code'], 'human_required')
    '''
BROKEN = '''
    import unittest
    class Broken(unittest.TestCase):
        def test_failure(self):
            self.fail('broken HEAD')
    '''
ENV_ATTACK = '''
    import os
    import unittest
    from app import rpc
    class EnvGate(unittest.TestCase):
        def test_env_and_attack(self):
            for key, value in {'QA_TEST_DSN': 'qa-test-dsn', 'QA_RUNTIME_DSN': 'qa-runtime-dsn', 'LD_LIBRARY_PATH': '/qa-pg-lib', 'QA_PASS_THROUGH': 'qa-pass-value'}.items():
                self.assertEqual(os.environ.get(key), value)
            for key in ('GITHUB_TOKEN', 'SOV_AGILE_TOKENS', 'OPENAI_API_KEY'): self.assertNotIn(key, os.environ)
            forged = rpc('agent', 'vision')
            self.assertTrue(forged['isError'])
            self.assertEqual(forged['code'], 'human_required')
    '''
MIXED_TESTS = '''
    import unittest
    from app import rpc
    class Mixed(unittest.TestCase):
        def test_passes_on_base(self):
            result = rpc('agent', 'target')
            self.assertTrue(result['isError'])
        def test_second_principal(self):
            signed = rpc('human', 'vision')
            self.assertFalse(signed['isError'])
            forged = rpc('agent', 'vision')
            self.assertTrue(forged['isError'])
            self.assertEqual(forged['code'], 'human_required')
    '''
SETUP_ERROR = '''
    import unittest
    from app import rpc
    class SetupError(unittest.TestCase):
        def setUp(self):
            result = rpc('agent', 'vision')
            if result.get('code') != 'human_required':
                raise RuntimeError('setup failed on base')
        def test_second_principal(self):
            forged = rpc('agent', 'vision')
            self.assertTrue(forged['isError'])
            self.assertEqual(forged['code'], 'human_required')
    '''
PG_SKIP_ATTACK = '''
    import os
    import unittest
    from app import rpc
    @unittest.skipUnless(os.environ.get('PG_TEST_DSN'), 'needs PG_TEST_DSN')
    class PgSkipAttack(unittest.TestCase):
        def test_pg_attack(self):
            self.assertEqual(os.environ.get('PG_TEST_DSN'), 'postgres://test')
            signed = rpc('human', 'vision')
            self.assertFalse(signed['isError'])
            forged = rpc('agent', 'vision')
            self.assertTrue(forged['isError'])
            self.assertEqual(forged['code'], 'human_required')
    '''
EXISTING_BASE = '''
    import unittest
    class _Fixture:
        def __init__(self, value, label=None, mode=None):
            self.value = value
            self.label = label
            self.mode = mode
    class Existing(unittest.TestCase):
        def test_existing_edited(self):
            fixture = _Fixture(1)
            self.assertEqual(fixture.value, 1)
            self.assertIsNone(fixture.label)
        def test_existing_unchanged(self):
            self.assertEqual(1 + 1, 2)
    '''
EXISTING_HEAD = '''
    import errno
    import unittest
    class _Fixture:
        def __init__(self, value, label=None, mode=None):
            self.value = value
            self.label = label
            self.mode = mode
    class Existing(unittest.TestCase):
        def test_existing_edited(self):
            fixture = _Fixture(1, mode='strict')
            self.assertEqual(fixture.value, 1)
            self.assertIsNone(fixture.label)
        def test_existing_unchanged(self):
            self.assertEqual(1 + 1, 2)
    '''
EXISTING_DROPPED = '''
    import unittest
    class _Fixture:
        def __init__(self, value, label=None, mode=None):
            self.value = value
            self.label = label
            self.mode = mode
    class Existing(unittest.TestCase):
        def test_existing_edited(self):
            fixture = _Fixture(1, mode='strict')
            self.assertEqual(fixture.value, 1)
        def test_existing_unchanged(self):
            self.assertEqual(1 + 1, 2)
    '''
EXISTING_DELETED = '''
    import unittest
    class _Fixture:
        def __init__(self, value, label=None, mode=None):
            self.value = value
            self.label = label
            self.mode = mode
    class Existing(unittest.TestCase):
        def test_existing_unchanged(self):
            self.assertEqual(1 + 1, 2)
    '''


class RedGreenGateTests(unittest.TestCase):
    def git(self, root, *args):
        subprocess.run(['git', '-C', str(root), '-c', 'user.name=Gate Test', '-c', 'user.email=gate@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def git_out(self, root, *args):
        raw = subprocess.run(['git', '-C', str(root), '-c', 'user.name=Gate Test', '-c', 'user.email=gate@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        return raw.decode('utf-8').strip()

    def build(self, directory, test_name=None, test_source=None):
        root = Path(directory)
        (root / 'tests').mkdir()
        (root / '.gitignore').write_text('__pycache__/\n*.pyc\n', encoding='utf-8')
        (root / 'app.py').write_text(textwrap.dedent(BASE_APP), encoding='utf-8')
        self.git(root, 'init', '-q')
        self.git(root, 'add', '.')
        self.git(root, 'commit', '-qm', 'base')
        base = self.git_out(root, 'rev-parse', 'HEAD')
        (root / 'app.py').write_text(textwrap.dedent(FIXED_APP), encoding='utf-8')
        if test_name is not None:
            (root / 'tests' / test_name).write_text(textwrap.dedent(test_source), encoding='utf-8')
        self.git(root, 'add', '.')
        self.git(root, 'commit', '-qm', 'head')
        return root, base

    def build_existing(self, directory, existing_head):
        root = Path(directory)
        (root / 'tests').mkdir()
        (root / '.gitignore').write_text('__pycache__/\n*.pyc\n', encoding='utf-8')
        (root / 'app.py').write_text(textwrap.dedent(BASE_APP), encoding='utf-8')
        (root / 'tests' / 'test_existing.py').write_text(textwrap.dedent(EXISTING_BASE), encoding='utf-8')
        self.git(root, 'init', '-q')
        self.git(root, 'add', '.')
        self.git(root, 'commit', '-qm', 'base')
        base = self.git_out(root, 'rev-parse', 'HEAD')
        (root / 'app.py').write_text(textwrap.dedent(FIXED_APP), encoding='utf-8')
        (root / 'tests' / 'test_existing.py').write_text(textwrap.dedent(existing_head), encoding='utf-8')
        (root / 'tests' / 'test_new_attack.py').write_text(textwrap.dedent(REAL_ATTACK), encoding='utf-8')
        self.git(root, 'add', '.')
        self.git(root, 'commit', '-qm', 'head')
        return root, base

    def command(self, test_name):
        return [sys.executable, '-W', 'error', '-m', 'unittest', 'discover', '-s', 'tests', '-p', test_name]

    def all_tests_command(self):
        return [sys.executable, '-W', 'error', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_*.py']

    def snapshot(self, root):
        return {path.relative_to(root): path.read_bytes() for path in root.rglob('*') if path.is_file() and '.git' not in path.relative_to(root).parts}  # test_gate: allow-source-read

    def test_chaos_wrong_reason_pass_on_base_rejected(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_wrong_reason.py', WRONG_REASON)
            result = run_red_green_gate(root, base, self.command('test_wrong_reason.py'), test_files=['tests/test_wrong_reason.py'])
            self.assertFalse(result['ok'], result)
            self.assertEqual(result['stage'], 'base_not_red')

    def test_real_second_principal_attack_red_then_green(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_real_attack.py', REAL_ATTACK)
            result = run_red_green_gate(root, base, self.command('test_real_attack.py'), test_files=['tests/test_real_attack.py'])
            self.assertTrue(result['ok'], result)
            self.assertEqual(result['stage'], 'red_then_green_verified')
            self.assertEqual(result['head_exit_code'], 0)
            self.assertNotEqual(result['base_exit_code'], 0)

    def test_broken_head_rejected(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_broken.py', BROKEN)
            result = run_red_green_gate(root, base, self.command('test_broken.py'), test_files=['tests/test_broken.py'])
            self.assertFalse(result['ok'], result)
            self.assertEqual(result['stage'], 'head_green_failed')

    def test_dirty_repo_refused_without_allow_dirty(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_real_attack.py', REAL_ATTACK)
            (root / 'app.py').write_text(textwrap.dedent(FIXED_APP) + '# dirty\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                run_red_green_gate(root, base, self.command('test_real_attack.py'), test_files=['tests/test_real_attack.py'])

    def test_no_changed_test_files(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory)
            result = run_red_green_gate(root, base, self.command('test_real_attack.py'))
            self.assertFalse(result['ok'], result)
            self.assertEqual(result['stage'], 'no_changed_tests')

    def test_package_test_prefix_module_not_overlaid_as_test(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'tests').mkdir()
            (root / 'pkg').mkdir()
            (root / '.gitignore').write_text('__pycache__/\n*.pyc\n', encoding='utf-8')
            (root / 'app.py').write_text(textwrap.dedent(BASE_APP), encoding='utf-8')
            (root / 'pkg' / '__init__.py').write_text('', encoding='utf-8')
            (root / 'pkg' / 'test_helper.py').write_text("VALUE = 'base'\n", encoding='utf-8')
            self.git(root, 'init', '-q')
            self.git(root, 'add', '.')
            self.git(root, 'commit', '-qm', 'base')
            base = self.git_out(root, 'rev-parse', 'HEAD')
            (root / 'app.py').write_text(textwrap.dedent(FIXED_APP), encoding='utf-8')
            (root / 'pkg' / 'test_helper.py').write_text("VALUE = 'head'\n", encoding='utf-8')
            (root / 'tests' / 'test_pkg.py').write_text(textwrap.dedent(REAL_ATTACK), encoding='utf-8')
            self.git(root, 'add', '.')
            self.git(root, 'commit', '-qm', 'head')
            result = run_red_green_gate(root, base, self.command('test_pkg.py'))
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["test_files"], ["tests/test_pkg.py"])

    def test_original_repo_files_remain_untouched(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_real_attack.py', REAL_ATTACK)
            before = self.snapshot(root)
            result = run_red_green_gate(root, base, self.command('test_real_attack.py'), test_files=['tests/test_real_attack.py'])
            after = self.snapshot(root)
            self.assertTrue(result['ok'], result)
            self.assertEqual(before, after)
            self.assertEqual(self.git_out(root, 'status', '--porcelain'), '')

    def test_invalid_base_ref_raises_runtime_error(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_real_attack.py', REAL_ATTACK)
            with self.assertRaises(RuntimeError):
                run_red_green_gate(root, 'missing-ref-xyz', self.command('test_real_attack.py'), test_files=['tests/test_real_attack.py'])

    def test_env_forwards_test_dsns_and_strips_secrets(self):
        saved = dict(os.environ)
        os.environ.update({'QA_TEST_DSN': 'qa-test-dsn', 'QA_RUNTIME_DSN': 'qa-runtime-dsn', 'LD_LIBRARY_PATH': '/qa-pg-lib', 'QA_PASS_THROUGH': 'qa-pass-value', 'GITHUB_TOKEN': 'strip-me', 'SOV_AGILE_TOKENS': 'strip-me', 'OPENAI_API_KEY': 'strip-me'})
        try:
            with TemporaryDirectory() as directory:
                root, base = self.build(directory, 'test_env_attack.py', ENV_ATTACK)
                result = run_red_green_gate(root, base, self.command('test_env_attack.py'), test_files=['tests/test_env_attack.py'], pass_env=('QA_PASS_THROUGH',))
                self.assertTrue(result['ok'], result)
                self.assertEqual(result['stage'], 'red_then_green_verified')
        finally:
            os.environ.clear(); os.environ.update(saved)

    def test_cli_failure_prints_diagnostic_tail(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_broken.py', BROKEN)
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--repo", str(root), "--base", base, "--test-cmd", *self.command("test_broken.py")])
            self.assertEqual(code, 1)
            self.assertIn("head_green_failed", out.getvalue())
            self.assertIn("broken HEAD", out.getvalue())

    def test_mixed_new_tests_one_passing_on_base_rejected(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_mixed.py', MIXED_TESTS)
            result = run_red_green_gate(root, base, self.command('test_mixed.py'), test_files=['tests/test_mixed.py'])
            self.assertFalse(result['ok'], result)
            self.assertEqual(result['stage'], 'base_test_not_red')

    def test_setup_error_on_base_rejected_not_counted_as_assertion_red(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_setup_error.py', SETUP_ERROR)
            result = run_red_green_gate(root, base, self.command('test_setup_error.py'), test_files=['tests/test_setup_error.py'])
            self.assertFalse(result['ok'], result)
            self.assertEqual(result['stage'], 'base_setup_error_not_assertion')

    def test_pass_env_refuses_secret_names(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_real_attack.py', REAL_ATTACK)
            for name in ('GITHUB_TOKEN', 'APP_SECRET', 'DB_PASSWORD', 'AWS_CREDENTIAL', 'OPENAI_API_KEY'):
                with self.subTest(name=name):
                    with self.assertRaises(ValueError):
                        run_red_green_gate(root, base, self.command('test_real_attack.py'), test_files=['tests/test_real_attack.py'], pass_env=(name,))
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["--repo", str(root), "--base", base, "--pass-env", "OPENAI_API_KEY", "--test-cmd", *self.command("test_real_attack.py")])
            self.assertEqual(code, 2)
            self.assertNotEqual(code, 0)
            self.assertIn('OPENAI_API_KEY', out.getvalue() + err.getvalue())

    def test_cli_base_refusal_prints_reason_and_tail(self):
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_setup_error.py', SETUP_ERROR)
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--repo", str(root), "--base", base, "--test-cmd", *self.command("test_setup_error.py")])
            self.assertEqual(code, 1)
            self.assertIn("base_setup_error_not_assertion", out.getvalue())
            self.assertIn("setup failed on base", out.getvalue())

    def test_pg_skipunless_attack_test_runs_and_is_red_on_base_via_cli(self):
        saved = os.environ.get('PG_TEST_DSN')
        os.environ['PG_TEST_DSN'] = 'postgres://test'
        try:
            with TemporaryDirectory() as directory:
                root, base = self.build(directory, 'test_pg_skip.py', PG_SKIP_ATTACK)
                out = io.StringIO()
                with redirect_stdout(out):
                    code = main(["--repo", str(root), "--base", base, "--json", "--test-cmd", *self.command("test_pg_skip.py")])
                payload = json.loads(out.getvalue())
                self.assertEqual(code, 0)
                self.assertIs(payload['ok'], True)
                self.assertEqual(payload['stage'], 'red_then_green_verified')
                self.assertIn('tests/test_pg_skip.py::PgSkipAttack.test_pg_attack', payload.get('verified_red_tests', []))
        finally:
            if saved is None:
                os.environ.pop('PG_TEST_DSN', None)
            else:
                os.environ['PG_TEST_DSN'] = saved
        with TemporaryDirectory() as directory:
            root, base = self.build(directory, 'test_pg_skip.py', PG_SKIP_ATTACK)
            saved_unset = os.environ.get('PG_TEST_DSN')
            os.environ.pop('PG_TEST_DSN', None)
            try:
                result = run_red_green_gate(root, base, self.command('test_pg_skip.py'), test_files=['tests/test_pg_skip.py'])
            finally:
                if saved_unset is None:
                    os.environ.pop('PG_TEST_DSN', None)
                else:
                    os.environ['PG_TEST_DSN'] = saved_unset
            self.assertIs(result['ok'], False)

    def test_agent6_shape_new_attack_plus_existing_import_and_fixture_kwarg_passes(self):
        with TemporaryDirectory() as directory:
            root, base = self.build_existing(directory, EXISTING_HEAD)
            files = ['tests/test_existing.py', 'tests/test_new_attack.py']
            result = run_red_green_gate(root, base, self.all_tests_command(), test_files=files)
            self.assertTrue(result['ok'], result)
            self.assertEqual(result['stage'], 'red_then_green_verified')
            self.assertIn('tests/test_new_attack.py::Approval.test_second_principal', result.get('verified_red_tests', []))
            self.assertIn('tests/test_existing.py::Existing.test_existing_edited', result.get('changed_existing_tests', []))
            self.assertNotIn('tests/test_existing.py::Existing.test_existing_unchanged', result.get('changed_existing_tests', []))
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--repo", str(root), "--base", base, "--tests", *files, "--test-cmd", *self.all_tests_command()])
            self.assertEqual(code, 0, out.getvalue())
            self.assertIn('changed_existing_tests', out.getvalue())
            self.assertIn('tests/test_existing.py::Existing.test_existing_edited', out.getvalue())

    def test_changed_existing_test_removing_assertion_fails_gate(self):
        with TemporaryDirectory() as directory:
            root, base = self.build_existing(directory, EXISTING_DROPPED)
            files = ['tests/test_existing.py', 'tests/test_new_attack.py']
            result = run_red_green_gate(root, base, self.all_tests_command(), test_files=files)
            self.assertIs(result['ok'], False, result)
            self.assertEqual(result['stage'], 'existing_test_assertion_removed')
            self.assertTrue(result.get('weakened_tests'), result)
            self.assertIn('tests/test_existing.py::Existing.test_existing_edited', [item['test'] for item in result['weakened_tests']])
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--repo", str(root), "--base", base, "--tests", *files, "--test-cmd", *self.all_tests_command()])
            self.assertEqual(code, 1)
            self.assertIn('existing_test_assertion_removed', out.getvalue())
            self.assertIn('weakened_tests', out.getvalue())
            self.assertIn('tests/test_existing.py::Existing.test_existing_edited', out.getvalue())

    def test_deleted_existing_test_method_fails_gate(self):
        with TemporaryDirectory() as directory:
            root, base = self.build_existing(directory, EXISTING_DELETED)
            files = ['tests/test_existing.py', 'tests/test_new_attack.py']
            result = run_red_green_gate(root, base, self.all_tests_command(), test_files=files)
            self.assertIs(result['ok'], False, result)
            self.assertEqual(result['stage'], 'existing_test_assertion_removed')
            self.assertTrue(result.get('weakened_tests'), result)
            self.assertIn('tests/test_existing.py::Existing.test_existing_edited', [item['test'] for item in result['weakened_tests']])

    def test_existing_test_neutralization_bypasses_rejected(self):
        aliased = EXISTING_BASE.replace("    import unittest\n", "    from unittest import skip as _x\n    import unittest\n").replace("        def test_existing_edited(self):", "        @_x('y')\n        def test_existing_edited(self):", 1)
        setup_skip = EXISTING_BASE.replace("    class Existing(unittest.TestCase):\n", "    class Existing(unittest.TestCase):\n        def setUp(self):\n            self.skipTest('y')\n", 1)
        early = EXISTING_BASE.replace("        def test_existing_edited(self):\n            fixture = _Fixture(1)\n", "        def test_existing_edited(self):\n            if not False: return\n            fixture = _Fixture(1)\n", 1)
        nested = EXISTING_BASE.replace("            fixture = _Fixture(1)\n            self.assertEqual(fixture.value, 1)\n            self.assertIsNone(fixture.label)\n", "            fixture = _Fixture(1)\n            def _dead():\n                self.assertEqual(fixture.value, 1)\n                self.assertIsNone(fixture.label)\n", 1)
        cases = (('aliased_skip_decorator', aliased), ('setup_skip', setup_skip), ('constant_early_return', early), ('nested_dead_function', nested))
        for name, head in cases:
            with self.subTest(bypass=name):
                self.assertNotEqual(head, EXISTING_BASE)
                with TemporaryDirectory() as directory:
                    root, base = self.build_existing(directory, head)
                    files = ['tests/test_existing.py', 'tests/test_new_attack.py']
                    result = run_red_green_gate(root, base, self.all_tests_command(), test_files=files)
                    self.assertFalse(result['ok'], result)
                    self.assertEqual(result['stage'], 'existing_test_assertion_removed')


if __name__ == '__main__':
    unittest.main()
