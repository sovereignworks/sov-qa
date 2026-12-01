import io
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

    def command(self, test_name):
        return [sys.executable, '-W', 'error', '-m', 'unittest', 'discover', '-s', 'tests', '-p', test_name]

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


if __name__ == '__main__':
    unittest.main()
