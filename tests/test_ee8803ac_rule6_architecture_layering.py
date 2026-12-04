import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from sov_qa.layer_gate import (
    LayerGateError,
    SOV_QA_LAYER_RULES,
    check_layer_rules,
    main,
)


def make_package(parent, files):
    root = Path(parent) / 'sov_qa'
    root.mkdir()
    (root / '__init__.py').write_text('', encoding='utf-8')
    for name, source in files.items():
        (root / name).write_text(source, encoding='utf-8')
    return root


class ArchitectureLayeringTests(unittest.TestCase):
    def test_live_package(self):
        result = check_layer_rules(Path('sov_qa'), 'sov_qa', SOV_QA_LAYER_RULES)
        self.assertIs(result['ok'], True)
        self.assertEqual(result['violations'], [])
        self.assertGreaterEqual(result['scanned'], 20)

    def test_rejects_each_forbidden_dependency(self):
        cases = [
            ('webhook_server.py', 'import sov_qa.run_job\n',
             'sov_qa.run_job', 'webhook_zero_app_key_boundary'),
            ('webhook_server.py', 'from . import read_token\n',
             'sov_qa.read_token', 'webhook_zero_app_key_boundary'),
            ('event_queue.py',
             'def deferred():\n    from sov_qa.review_job import run_review\n',
             'sov_qa.review_job', 'leaf_primitives_no_orchestrators'),
            ('test_gate.py', 'import sov_qa.auto_merge_handoff\n',
             'sov_qa.auto_merge_handoff', 'qa_gates_no_orchestrators'),
        ]
        for filename, source, target, rule in cases:
            with self.subTest(filename=filename, target=target):
                with tempfile.TemporaryDirectory() as temporary:
                    root = make_package(temporary, {filename: source})
                    result = check_layer_rules(root, 'sov_qa', SOV_QA_LAYER_RULES)
                    self.assertIs(result['ok'], False)
                    self.assertEqual(result['scanned'], 2)
                    self.assertTrue(any(
                        violation['rule'] == rule
                        and violation['imported'] == target
                        and violation['source_module'] == 'sov_qa.' + Path(filename).stem
                        and violation['line'] == (2 if filename == 'event_queue.py' else 1)
                        for violation in result['violations']
                    ), result)

    def test_allowed_dependency(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = make_package(temporary, {
                'webhook_server.py': 'from . import event_queue\n',
                'event_queue.py': 'import json\n',
            })
            result = check_layer_rules(root, 'sov_qa', SOV_QA_LAYER_RULES)
            self.assertIs(result['ok'], True)
            self.assertEqual(result['violations'], [])

    def test_webhook_rejects_wildcard_imports(self):
        cases = [
            ('from sov_qa import *\n', 'sov_qa', 1),
            ('from . import *\n', 'sov_qa', 1),
            ('def deferred():\n    from sov_qa import *\n', 'sov_qa', 2),
            ('def deferred():\n    from . import *\n', 'sov_qa', 2),
            ('from sov_qa.event_queue import *\n', 'sov_qa.event_queue', 1),
            ('from .event_queue import *\n', 'sov_qa.event_queue', 1),
        ]
        for source, target, line in cases:
            with self.subTest(source=source):
                with tempfile.TemporaryDirectory() as temporary:
                    root = make_package(temporary, {'webhook_server.py': source})
                    result = check_layer_rules(root, 'sov_qa', SOV_QA_LAYER_RULES)
                    self.assertIs(result['ok'], False)
                    self.assertEqual(result['scanned'], 2)
                    self.assertEqual(result['violations'], [{
                        'rule': 'webhook_zero_app_key_boundary',
                        'source_module': 'sov_qa.webhook_server',
                        'file': str(root / 'webhook_server.py'),
                        'line': line,
                        'imported': target,
                        'reason': 'wildcard_import_not_allowed',
                    }])

    def test_empty_allowlist_and_invalid_allowlist_types(self):
        rules = [{
            'name': 'no_internal_imports',
            'modules': ['webhook_server'],
            'allowed_internal_imports': [],
        }]
        for source in ('', 'import json\n', 'from pathlib import Path\n'):
            with self.subTest(accepted_source=source):
                with tempfile.TemporaryDirectory() as temporary:
                    root = make_package(temporary, {'webhook_server.py': source})
                    result = check_layer_rules(root, 'sov_qa', rules)
                    self.assertIs(result['ok'], True)
                    self.assertEqual(result['violations'], [])
                    self.assertEqual(result['scanned'], 2)

        cases = [
            ('import sov_qa\n', 'sov_qa', 1),
            ('import sov_qa.event_queue\n', 'sov_qa.event_queue', 1),
            ('from sov_qa import event_queue\n', 'sov_qa.event_queue', 1),
            ('from . import event_queue\n', 'sov_qa.event_queue', 1),
            ('import sov_qa.skill_gate\n', 'sov_qa.skill_gate', 1),
            ('def deferred():\n    import sov_qa.event_queue\n',
             'sov_qa.event_queue', 2),
        ]
        for source, target, line in cases:
            with self.subTest(rejected_source=source):
                with tempfile.TemporaryDirectory() as temporary:
                    root = make_package(temporary, {'webhook_server.py': source})
                    result = check_layer_rules(root, 'sov_qa', rules)
                    self.assertIs(result['ok'], False)
                    self.assertEqual(result['violations'], [{
                        'rule': 'no_internal_imports',
                        'source_module': 'sov_qa.webhook_server',
                        'file': str(root / 'webhook_server.py'),
                        'line': line,
                        'imported': target,
                        'reason': 'not_in_allowed_internal_imports:',
                    }])

        for invalid in ('str', [123], ['']):
            with self.subTest(invalid_allowlist=invalid):
                with tempfile.TemporaryDirectory() as temporary:
                    root = make_package(temporary, {'webhook_server.py': ''})
                    invalid_rules = [{
                        'name': 'no_internal_imports',
                        'modules': ['webhook_server'],
                        'allowed_internal_imports': invalid,
                    }]
                    with self.assertRaises(LayerGateError) as raised:
                        check_layer_rules(root, 'sov_qa', invalid_rules)
                    self.assertEqual(raised.exception.code, 'invalid_rules')
                    self.assertEqual(str(raised.exception), 'invalid_rules')

    def test_webhook_rejects_dependency_outside_allowlist(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = make_package(temporary, {
                'webhook_server.py': 'import sov_qa.skill_gate\n',
            })
            result = check_layer_rules(root, 'sov_qa', SOV_QA_LAYER_RULES)
            self.assertIs(result['ok'], False)
            self.assertEqual(result['scanned'], 2)
            self.assertEqual(result['violations'], [{
                'rule': 'webhook_zero_app_key_boundary',
                'source_module': 'sov_qa.webhook_server',
                'file': str(root / 'webhook_server.py'),
                'line': 1,
                'imported': 'sov_qa.skill_gate',
                'reason': 'not_in_allowed_internal_imports:sov_qa.event_queue',
            }])

    def test_missing_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(LayerGateError) as raised:
                check_layer_rules(Path(temporary) / 'missing', 'sov_qa', SOV_QA_LAYER_RULES)
            self.assertEqual(raised.exception.code, 'invalid_package_root')

    def test_syntax_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = make_package(temporary, {'event_queue.py': 'def broken(:\n'})
            with self.assertRaises(LayerGateError) as raised:
                check_layer_rules(root, 'sov_qa', SOV_QA_LAYER_RULES)
            self.assertEqual(raised.exception.code, 'syntax_error')

    def test_empty_rules(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = make_package(temporary, {})
            with self.assertRaises(LayerGateError) as raised:
                check_layer_rules(root, 'sov_qa', [])
            self.assertEqual(raised.exception.code, 'invalid_rules')

    def test_cli_live_package(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main([
                '--package-root', 'sov_qa', '--package-name', 'sov_qa',
                '--preset', 'sov_qa', '--json',
            ])
        self.assertEqual(status, 0)
        result = json.loads(output.getvalue())
        self.assertIs(result['ok'], True)
        self.assertEqual(result['violations'], [])
        self.assertGreaterEqual(result['scanned'], 20)

    def test_cli_violating_package(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = make_package(temporary, {
                'webhook_server.py': 'import sov_qa.run_job\n',
            })
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main([
                    '--package-root', str(root), '--package-name', 'sov_qa',
                    '--preset', 'sov_qa', '--json',
                ])
            self.assertEqual(status, 1)
            result = json.loads(output.getvalue())
            self.assertIs(result['ok'], False)
            self.assertTrue(result['violations'])


if __name__ == '__main__':
    unittest.main()
