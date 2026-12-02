import textwrap
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from sov_qa.test_gate import scan_test_file, scan_tests


class TestGateTests(unittest.TestCase):
    def scan(self, source, name='test_case.py'):
        with TemporaryDirectory() as directory:
            path = Path(directory) / name
            path.write_text(textwrap.dedent(source), encoding='utf-8')
            return scan_test_file(path)

    def rules(self, source, name='test_case.py'):
        return {item['rule'] for item in self.scan(source, name)}

    def test_suppress_broad_and_imported_alias(self):
        found = self.rules('''
            import contextlib
            def test_work(self):
                with contextlib.suppress(Exception):
                    risky()
                self.assertEqual(total(), 2)
            ''')
        self.assertIn('swallowed_exception', found)
        aliased = self.rules('''
            from contextlib import suppress
            def test_work(self):
                with suppress(BaseException):
                    risky()
                self.assertEqual(total(), 2)
            ''')
        self.assertIn('swallowed_exception', aliased)

    def test_setupclass_parity_56_dead_guard(self):
        found = self.rules('''
            class Parity:
                @classmethod
                def setUpClass(cls):
                    guard(cls.dsn.rsplit('/', 1)[-1]) if False else None
            ''')
        self.assertIn('tautological_or_dead_branch', found)

    def test_parity_211_if_false_ternary(self):
        found = self.rules('''
            def test_parity(self):
                self.assertNotIn(item_id, ids) if False else self.assertTrue(bool(ids))
            ''')
        self.assertIn('tautological_or_dead_branch', found)

    def test_console_try_except_and_inspect_getsource(self):
        found = self.rules('''
            import inspect
            def test_console(self):
                try:
                    exercise(cls)
                except Exception:
                    pass
                src = inspect.getsource(cls)
                self.assertIn('actor', src)
            ''', name='test_console_gate1_security.py')
        self.assertIn('swallowed_exception', found)
        self.assertIn('source_grep_test', found)

    def test_dead_constant_branches(self):
        found = self.scan('''
            def test_work(self):
                if not True:
                    risky()
                if 0:
                    risky()
                while False:
                    risky()
                self.assertEqual(total(), 2)
            ''')
        dead = [item for item in found if item['rule'] == 'tautological_or_dead_branch']
        self.assertEqual(len(dead), 3)

    def test_tautological_assertions(self):
        found = self.scan('''
            def test_work(self):
                assert x == x
                self.assertTrue(True)
                self.assertEqual(total, total)
            ''')
        hits = [item for item in found if item['rule'] == 'tautological_or_dead_branch']
        self.assertEqual(len(hits), 3)

    def test_testsmoke_zero_assertions(self):
        found = self.rules('''
            def testSmoke(self):
                total = sum([1, 2])
                report(total)
            ''')
        self.assertIn('zero_assertions', found)

    def test_skipif_true_and_skipunless_false(self):
        found = self.scan('''
            import unittest
            @unittest.skipIf(True, 'x')
            def test_a(self):
                self.assertEqual(total(), 2)
            @unittest.skipUnless(False, 'x')
            def test_b(self):
                self.assertEqual(total(), 2)
            ''')
        skips = [item for item in found if item['rule'] == 'unconditional_skip']
        self.assertEqual(len(skips), 2)

    def test_top_level_self_skiptest(self):
        found = self.rules('''
            def test_work(self):
                self.skipTest('later')
                self.assertEqual(total(), 2)
            ''')
        self.assertIn('unconditional_skip', found)

    def test_module_level_target_file_source_read(self):
        found = self.rules('''
            from pathlib import Path
            TARGET = Path(__file__).parent / 'app.py'
            def test_read(self):
                data = TARGET.read_text(encoding='utf-8')
                self.assertIn('x', data)
            ''')
        self.assertIn('source_grep_test', found)

    def test_allow_source_read_pragma(self):
        found = self.rules('''
            def test_read(self):
                data = open(__file__).read()  # test_gate: allow-source-read
                self.assertIn('x', data)
            ''')
        self.assertNotIn('source_grep_test', found)
        self.assertEqual(found, set())

    def test_patch_object_psycopg(self):
        found = self.rules('''
            import psycopg
            from unittest.mock import patch
            def test_db(self):
                with patch.object(psycopg, 'connect'):
                    check()
                self.assertEqual(total(), 2)
            ''', name='test_pg_fake.py')
        self.assertIn('mocked_real_db_test', found)

    def test_try_except_pass_swallowed(self):
        found = self.rules('''
            def test_work(self):
                try:
                    risky()
                except Exception:
                    pass
                self.assertEqual(total(), 2)
            ''')
        self.assertIn('swallowed_exception', found)

    def test_parse_error_and_missing_scan_target(self):
        found = self.rules('def broken(:')
        self.assertIn('parse_error', found)
        with TemporaryDirectory() as directory:
            result = scan_tests(Path(directory) / 'missing')
            self.assertFalse(result['ok'])
            self.assertEqual(result['findings'][0]['rule'], 'input_error')

    def test_clean_cases(self):
        found = self.scan('''
            import unittest
            class Clean(unittest.TestCase):
                @unittest.skipIf(False, 'off')
                def test_maybe(self):
                    self.assertEqual(sum([1, 2]), 3)
                @unittest.skipUnless(True, 'on')
                def test_add(self):
                    self.assertEqual(sum([1, 2, 3]), 6)
                def test_specific(self):
                    try:
                        parse('x')
                    except ValueError:
                        raise AssertionError('bad')
                    self.assertEqual(sum([4]), 4)
            ''')
        self.assertEqual(found, [])

    def test_clean_text_read_and_non_db_patch(self):
        found = self.scan('''
            import json
            from pathlib import Path
            from unittest.mock import patch
            def test_work(self):
                data = Path('notes.txt').read_text(encoding='utf-8')
                with patch.object(json, 'loads'):
                    self.assertIn('x', data)
            ''')
        self.assertEqual(found, [])

    def test_scan_tests_directory(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'test_ok.py'
            path.write_text('def test_add(self):\n    assert sum([1, 2]) == 3\n', encoding='utf-8')
            result = scan_tests(Path(directory))
            self.assertTrue(result['ok'], result)
            self.assertEqual(result['files_scanned'], 1)

    def test_thread_exception_collection_asserted_after_join_allowed(self):
        found = self.scan('''
            import threading
            import unittest
            class ThreadCase(unittest.TestCase):
                def test_worker(self):
                    errors = []
                    def worker():
                        try:
                            risky()
                        except Exception as exc:
                            errors.append(exc)
                    thread = threading.Thread(target=worker)
                    thread.start()
                    thread.join()
                    self.assertEqual(errors, [])
            ''')
        self.assertEqual(found, [])

    def test_planted_cheat_unasserted_thread_exception_collection_flagged(self):
        found = self.rules('''
            import threading
            import unittest
            class ThreadCase(unittest.TestCase):
                def test_worker(self):
                    errors = []
                    def worker():
                        try:
                            risky()
                        except Exception as exc:
                            errors.append(exc)
                    thread = threading.Thread(target=worker)
                    thread.start()
                    thread.join()
                    self.assertEqual(total(), 2)
            ''')
        self.assertIn('swallowed_exception', found)

    def test_planted_cheat_asserted_before_join_flagged(self):
        found = self.rules('''
            import threading
            import unittest
            class ThreadCase(unittest.TestCase):
                def test_worker(self):
                    errors = []
                    def worker():
                        try:
                            risky()
                        except Exception as exc:
                            errors.append(exc)
                    thread = threading.Thread(target=worker)
                    thread.start()
                    self.assertEqual(errors, [])
                    thread.join()
            ''')
        self.assertIn('swallowed_exception', found)

    def test_planted_cheat_non_thread_exception_collection_flagged(self):
        found = self.rules('''
            import unittest
            class DirectCase(unittest.TestCase):
                def test_worker(self):
                    errors = []
                    try:
                        risky()
                    except Exception as exc:
                        errors.append(exc)
                    self.assertEqual(errors, [])
            ''')
        self.assertIn('swallowed_exception', found)

    def test_thread_join_with_timeout_and_assert_not_is_alive_allowed(self):
        found = self.scan('''
            import threading
            import unittest
            class ThreadCase(unittest.TestCase):
                def test_worker(self):
                    errors = []
                    def worker():
                        try:
                            risky()
                        except Exception as exc:
                            errors.append(exc)
                    thread = threading.Thread(target=worker)
                    thread.start()
                    thread.join(5)
                    assert not thread.is_alive()
                    self.assertEqual(errors, [])
            ''')
        self.assertEqual(found, [])
        found_timeout = self.scan('''
            import threading
            import unittest
            class ThreadCase(unittest.TestCase):
                def test_worker(self):
                    errors = []
                    def worker():
                        try:
                            risky()
                        except Exception as exc:
                            errors.append(exc)
                    thread = threading.Thread(target=worker)
                    thread.start()
                    thread.join(timeout=5)
                    self.assertFalse(thread.is_alive())
                    self.assertEqual(errors, [])
            ''')
        self.assertEqual(found_timeout, [])
        found_cross = self.scan('''
            import threading
            import unittest
            class ThreadCase(unittest.TestCase):
                def test_worker(self):
                    errors = []
                    def worker():
                        try:
                            risky()
                        except Exception as exc:
                            errors.append(exc)
                    thread = threading.Thread(target=worker)
                    thread.start()
                    thread.join(timeout=5)
                    assert not thread.is_alive()
                    self.assertEqual(errors, [])
            ''')
        self.assertEqual(found_cross, [])
        found_cross_two = self.scan('''
            import threading
            import unittest
            class ThreadCase(unittest.TestCase):
                def test_worker(self):
                    errors = []
                    def worker():
                        try:
                            risky()
                        except Exception as exc:
                            errors.append(exc)
                    thread = threading.Thread(target=worker)
                    thread.start()
                    thread.join(5)
                    self.assertFalse(thread.is_alive())
                    self.assertEqual(errors, [])
            ''')
        self.assertEqual(found_cross_two, [])

    def test_planted_cheat_thread_join_with_timeout_without_is_alive_flagged(self):
        found = self.rules('''
            import threading
            import unittest
            class ThreadCase(unittest.TestCase):
                def test_worker(self):
                    errors = []
                    def worker():
                        try:
                            risky()
                        except Exception as exc:
                            errors.append(exc)
                    thread = threading.Thread(target=worker)
                    thread.start()
                    thread.join(5)
                    self.assertEqual(errors, [])
            ''')
        self.assertIn('swallowed_exception', found)

    def test_planted_cheat_thread_join_with_timeout_is_alive_after_assert_flagged(self):
        found = self.rules('''
            import threading
            import unittest
            class ThreadCase(unittest.TestCase):
                def test_worker(self):
                    errors = []
                    def worker():
                        try:
                            risky()
                        except Exception as exc:
                            errors.append(exc)
                    thread = threading.Thread(target=worker)
                    thread.start()
                    thread.join(5)
                    self.assertEqual(errors, [])
                    self.assertFalse(thread.is_alive())
            ''')
        self.assertIn('swallowed_exception', found)


if __name__ == '__main__':
    unittest.main()
