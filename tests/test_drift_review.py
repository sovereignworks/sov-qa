import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sov_qa.drift_review import build_drift_review, check_repo, check_target, count_repo_lines, main


class DriftReviewTests(unittest.TestCase):
    def test_repo_thresholds_and_counting(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'sov-program.toml').write_text('[limits]\nmax_src_lines = 10\nmax_test_lines = 10\n', encoding='utf-8')
            (root / 'tests').mkdir()
            (root / 'tests' / 'helper.py').write_text('pass\n', encoding='utf-8')
            (root / 'test_top.py').write_text('pass', encoding='utf-8')
            for skipped in ['.git', '.venv', '__pycache__', 'node_modules', '.pytest_cache', 'dist', 'build']:
                (root / skipped).mkdir()
                (root / skipped / 'ignored.py').write_text('pass\n' * 20, encoding='utf-8')
            for count, status in [(8, 'GREEN'), (9, 'WATCH'), (10, 'WATCH'), (11, 'RED')]:
                with self.subTest(count=count):
                    (root / 'app.py').write_text('pass\n' * count, encoding='utf-8')
                    result = check_repo('demo', root)
                    self.assertEqual((result['src_lines'], result['test_lines'], result['status']), (count, 2, status))
            self.assertEqual(check_repo('demo', root, max_src=20, max_test=1)['status'], 'RED')

    def test_count_repo_lines_excludes_blank_comment_and_regression(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'app.py').write_text('pass\n\n# comment\n   # indented comment\nvalue = 1\n', encoding='utf-8')
            (root / 'tests').mkdir()
            (root / 'tests' / 'test_foo.py').write_text('pass\n\n# comment\n', encoding='utf-8')
            (root / 'tests' / 'test_foo_regression.py').write_text('pass\n' * 20, encoding='utf-8')
            (root / 'test_bar_regression.py').write_text('pass\n' * 20, encoding='utf-8')
            self.assertEqual(count_repo_lines(root), (2, 1))

    def test_count_repo_lines_excludes_docstrings(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = '"""Module doc.\nMore module doc.\n"""\nvalue = 1\nclass Thing:\n    """Class doc.\n    More class doc.\n    """\n    def run(self):\n        """Run doc.\n        More run doc.\n        """\n        return value\n    async def fetch(self):\n        """Fetch doc."""\n        return value\n# trailing comment\n'
            (root / 'app.py').write_text(source, encoding='utf-8')
            self.assertEqual(count_repo_lines(root), (6, 0))

    def test_targets(self):
        responses = [{'ok': True, 'git_sha': 'abcdefghijklmnop'}, {'books': [{'error_count': 2}, {'error_count': 3}]}]
        with patch('sov_qa.drift_review._http', side_effect=responses) as fetch:
            result = check_target('uat', 'https://uat.example/', http_fn=fetch)
            self.assertEqual(result, dict(name='uat', ok=True, status='GREEN', git_sha='abcdefghijkl', books=2, errors=5))
            self.assertEqual([call.args[0] for call in fetch.call_args_list], ['https://uat.example/health', 'https://uat.example/api/reports'])
        for response in [OSError('offline'), {'ok': 1}, []]:
            with patch('sov_qa.drift_review._http', side_effect=[response]) as fetch:
                self.assertEqual(check_target('prod', 'https://prod.example', http_fn=fetch), dict(name='prod', ok=False, status='RED', error='unreachable'))
        with patch('sov_qa.drift_review._http', side_effect=[{'ok': True}, ValueError()]) as fetch:
            self.assertEqual(check_target('uat', 'https://uat.example', http_fn=fetch)['books'], 0)

    def test_review(self):
        repo = dict(name='demo', head_sha='unknown', src_lines=9, src_cap=10, test_lines=0, test_cap=10)
        for status, verdict in [('GREEN', 'ON TRACK'), ('WATCH', 'WATCH'), ('RED', 'OFF TRACK')]:
            review = build_drift_review([dict(repo, status=status)], [], generated_at='fixed')
            self.assertEqual((review['schema_version'], review['generated_at'], review['verdict']), (1, 'fixed', verdict))
            self.assertIn('| demo | unknown | 9 / 10 | 0 / 10 |', review['markdown'])
            self.assertIn('| Target | Git SHA | Books | Errors | Status |', review['markdown'])
            self.assertIn('## Skills & Vault', review['markdown'])
        self.assertEqual(build_drift_review([], [dict(name='prod', status='RED')])['verdict'], 'OFF TRACK')

    def test_review_skills_and_vault_verdicts(self):
        skill_error = [dict(name='bad-skill', kind='skill', path='skills/bad-skill', errors=[dict(code='expired', message='expired', severity='ERROR')], warnings=[], status='RED')]
        review = build_drift_review([], [], skills=skill_error, generated_at='fixed')
        self.assertEqual(review['verdict'], 'OFF TRACK')
        self.assertIn('## Skills & Vault', review['markdown'])
        self.assertIn('bad-skill', review['markdown'])
        vault_warn = [dict(name='vault', kind='vault', path='vault', errors=[], warnings=[dict(code='stale', message='stale', severity='WARNING')], status='WATCH')]
        warned = build_drift_review([], [], vaults=vault_warn, generated_at='fixed')
        self.assertEqual(warned['verdict'], 'WATCH')
        self.assertIn('## Skills & Vault', warned['markdown'])

    def test_cli_outputs(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'app.py').write_text('pass\n', encoding='utf-8')
            md, data = root / 'output' / 'review.md', root / 'output' / 'review.json'
            for cap, code, verdict in [(10, 0, 'ON TRACK'), (0, 2, 'OFF TRACK')]:
                with redirect_stdout(io.StringIO()) as output:
                    result = main(['--repo', f'demo={root}:{cap}:10', '--out-md', str(md), '--out-json', str(data)])
                review = json.loads(data.read_text(encoding='utf-8'))
                self.assertEqual((result, review['verdict']), (code, verdict))
                self.assertEqual(md.read_text(encoding='utf-8'), review['markdown'])
                self.assertEqual(output.getvalue(), f'VERDICT: {verdict} (repos=1, targets=0)\n')

    def test_cli_skills_root_and_vault(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'app.py').write_text('pass\n', encoding='utf-8')
            skills = root / 'skills-root'
            skills.mkdir()
            (skills / 'SKILL.md').write_text('# Skill\n', encoding='utf-8')
            vault = root / 'vault'
            vault.mkdir()
            md, data = root / 'review.md', root / 'review.json'
            skill_raw = dict(errors=[dict(code='expired', message='skill expired')], warnings=[])
            vault_raw = dict(errors=[], warnings=[dict(code='stale', message='vault stale')])
            with patch('sov_qa.drift_review.validate_skill_dir', return_value=skill_raw) as skill_fn, patch('sov_qa.drift_review.validate_vault', return_value=vault_raw) as vault_fn:
                with redirect_stdout(io.StringIO()):
                    result = main(['--repo', f'demo={root}:10:10', '--skills-root', str(skills), '--vault', str(vault), '--out-md', str(md), '--out-json', str(data)])
            review = json.loads(data.read_text(encoding='utf-8'))
            self.assertEqual(result, 2)
            self.assertEqual(review['verdict'], 'OFF TRACK')
            self.assertIn('## Skills & Vault', review['markdown'])
            self.assertIn('expired', review['markdown'])
            skill_fn.assert_called_once_with(skills)
            vault_fn.assert_called_once_with(vault)
            warn_raw = dict(errors=[], warnings=[dict(code='stale', message='stale')])
            with patch('sov_qa.drift_review.validate_skill_dir', return_value=warn_raw), patch('sov_qa.drift_review.validate_vault', return_value=dict(errors=[], warnings=[])):
                with redirect_stdout(io.StringIO()):
                    warned = main(['--skills-root', str(skills), '--vault', str(vault), '--out-md', str(md), '--out-json', str(data)])
            self.assertEqual(warned, 0)
            self.assertEqual(json.loads(data.read_text(encoding='utf-8'))['verdict'], 'WATCH')


if __name__ == '__main__':
    unittest.main()
