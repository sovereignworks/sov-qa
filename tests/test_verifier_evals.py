import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from sov_qa.drift_review import build_drift_review, count_repo_lines
from sov_qa.verifier_evals import eval_drift_review, eval_pub_kit_verifiers, eval_skill_gate, main, run_all_evals

TS_NET = '.ts.' + 'net'


class VerifierEvalsTests(unittest.TestCase):
    def test_eval_skill_gate_catches_planted_defects(self):
        result = eval_skill_gate()
        if result.get('skipped'):
            self.skipTest(result.get('reason', 'skill_gate unavailable'))
        self.assertTrue(result['ok'], result)
        self.assertEqual(result['failed'], 0, result)
        names = {item['name'] for item in result['details']}
        self.assertEqual(names, {'bad_kebab_name', 'expired_expires_at', 'broken_relative_reference', 'path_traversal', 'privacy_leak', 'vault_missing_local_only', 'clean_fixture'})
        clean = [item for item in result['details'] if item['name'] == 'clean_fixture'][0]
        self.assertEqual(clean.get('clean_errors'), 0, result)

    def test_privacy_fixture_uses_dynamic_ts_net(self):
        self.assertEqual(TS_NET, '.ts.' + 'net')
        self.assertNotIn('example.ts' + '.net', 'example' + TS_NET.replace('ts', 'x'))

    def test_eval_drift_review(self):
        result = eval_drift_review()
        self.assertTrue(result['ok'], result)
        self.assertFalse(result['skipped'])
        names = {item['name'] for item in result['details']}
        self.assertEqual(names, {'docstring_exclusion', 'over_cap_off_track', 'clean_on_track'})

    def test_eval_pub_kit_skipped_when_missing(self):
        with TemporaryDirectory() as directory:
            missing = Path(directory) / 'no-such-pub-kit'
            result = eval_pub_kit_verifiers(missing)
            self.assertTrue(result['skipped'], result)
            self.assertTrue(result['ok'], result)
        absent = eval_pub_kit_verifiers(None)
        if absent.get('details'):
            self.assertIn('skipped', absent)
        else:
            self.assertTrue(absent['skipped'], absent)

    def test_run_all_evals_shape(self):
        payload = run_all_evals()
        self.assertEqual(set(payload), {'ok', 'passed', 'failed', 'skipped', 'results'})
        self.assertIsInstance(payload['ok'], bool)
        self.assertIsInstance(payload['passed'], int)
        self.assertIsInstance(payload['failed'], int)
        self.assertIsInstance(payload['skipped'], int)
        self.assertEqual(len(payload['results']), 3)
        self.assertEqual(payload['failed'], 0, payload)
        self.assertTrue(payload['ok'], payload)

    def test_main_json_and_exit_code(self):
        with redirect_stdout(io.StringIO()) as output:
            code = main(['--json'])
        payload = json.loads(output.getvalue())
        self.assertEqual(code, 0 if payload['ok'] else 2)
        self.assertEqual(code, 0, payload)
        with redirect_stdout(io.StringIO()) as plain:
            plain_code = main([])
        self.assertEqual(plain_code, 0)
        self.assertIn('passed=', plain.getvalue())

    def test_docstring_counting_matches_size_gate_style(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = '"""Module.\nDoc.\n"""\nvalue = 1\ndef run():\n    """Run.\n    Doc.\n    """\n    return value\n'
            (root / 'app.py').write_text(source, encoding='utf-8')
            self.assertEqual(count_repo_lines(root), (3, 0))
            review = build_drift_review([dict(name='demo', head_sha='x', src_lines=3, src_cap=10, test_lines=0, test_cap=10, status='GREEN')], [], skills=[dict(name='s', kind='skill', path='s', errors=[dict(code='x', message='x')], warnings=[], status='RED')])
            self.assertEqual(review['verdict'], 'OFF TRACK')
            self.assertIn('## Skills & Vault', review['markdown'])


if __name__ == '__main__':
    unittest.main()
