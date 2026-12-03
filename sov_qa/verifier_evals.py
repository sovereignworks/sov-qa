import argparse
import json
import sys
import tempfile
from pathlib import Path

TS_NET = '.ts.' + 'net'

def _text(raw):
    if raw is None:
        return ''
    if isinstance(raw, str):
        return raw
    if isinstance(raw, dict):
        return ' '.join(_text(value) for value in raw.values())
    if isinstance(raw, (list, tuple, set)):
        return ' '.join(_text(value) for value in raw)
    return ' '.join(str(getattr(raw, name, '')) for name in ('code', 'message', 'detail', 'severity', 'path') if getattr(raw, name, '')) or str(raw)

def _error_count(raw):
    if isinstance(raw, dict):
        if 'errors' in raw:
            value = raw['errors']
            return len(value) if isinstance(value, (list, tuple, set)) else int(bool(value))
        if 'issues' in raw or 'findings' in raw:
            value = raw.get('issues', raw.get('findings'))
            return len(value) if isinstance(value, (list, tuple, set)) else 1
        return int(raw.get('ok') is False)
    if isinstance(raw, (list, tuple, set)):
        return len(raw)
    if hasattr(raw, 'errors') or hasattr(raw, 'issues') or hasattr(raw, 'findings'):
        return len(getattr(raw, 'errors', None) or getattr(raw, 'issues', None) or getattr(raw, 'findings', None) or [])
    return int(raw is False)

def _caught(raw, expected, words):
    found = _text(raw).lower()
    return bool(_error_count(raw)) and (expected.lower() in found or any(word in found for word in words))

def _result(name, details, skipped=False, reason=''):
    failed = sum(1 for item in details if not item.get('ok'))
    passed = sum(1 for item in details if item.get('ok'))
    return dict(name=name, ok=not skipped and not failed, skipped=skipped, passed=passed, failed=failed, details=details, **({'reason': reason} if reason else {}))

def _write_skill(base, folder, expires='2999-01-01', body=None, make_ref=True):
    skill = Path(base) / folder
    (skill / 'references').mkdir(parents=True, exist_ok=True)
    if make_ref:
        (skill / 'references' / 'guide.md').write_text('# Guide\n', encoding='utf-8')
    body = body if body is not None else 'See [guide](references/guide.md)\n'
    lines = ['---', f'name: {folder}', 'description: A complete synthetic test skill for verifier evals.', 'metadata:', f'  expires_at: "{expires}"', '---', '# Test Skill', body]
    (skill / 'SKILL.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return skill

def eval_skill_gate() -> dict:
    try:
        from sov_qa.skill_gate import validate_skill_dir, validate_vault
    except Exception as exc:
        return _result('skill_gate', [], skipped=True, reason=str(exc))
    try:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            clean = _write_skill(root / 'clean', 'good-skill')
            clean_raw = validate_skill_dir(clean)
            bad = _write_skill(root / 'a', 'Bad_Name')
            expired = _write_skill(root / 'b', 'good-skill', expires='2000-01-01')
            broken = _write_skill(root / 'c', 'good-skill', body='See [missing](references/missing.md)\n', make_ref=False)
            travel = _write_skill(root / 'd', 'good-skill', body='See [secret](../etc/passwd)\n', make_ref=False)
            leak = _write_skill(root / 'e', 'good-skill', body=f'See https://host.example{TS_NET}/private\n')
            vault = root / 'vault'
            (vault / 'user').mkdir(parents=True)
            (vault / 'user' / 'profile.md').write_text('---\nid: test-user\n---\n# Profile\n', encoding='utf-8')
            cases = [
                ('bad_kebab_name', 'bad_name', ('kebab', 'invalid_name', 'bad_name', 'name'), validate_skill_dir(bad)),
                ('expired_expires_at', 'expired', ('expir', 'expires_at'), validate_skill_dir(expired)),
                ('broken_relative_reference', 'broken_reference', ('broken', 'missing', 'reference', 'not_found', 'unresolved'), validate_skill_dir(broken)),
                ('path_traversal', 'path_traversal', ('path_traversal', 'traversal', 'escape', 'outside', 'parent'), validate_skill_dir(travel)),
                ('privacy_leak', 'privacy_leak', ('privacy_leak', 'privacy', 'private', 'tailnet', 'ts.net'), validate_skill_dir(leak)),
                ('vault_missing_local_only', 'missing_local_only', ('local_only', 'local', 'vault'), validate_vault(vault)),
            ]
            details = [dict(name=label, expected=code, ok=_caught(raw, code, words), actual=_text(raw)) for label, code, words, raw in cases]
            details.append(dict(name='clean_fixture', expected='no_errors', ok=_error_count(clean_raw) == 0, actual=_text(clean_raw), clean_errors=_error_count(clean_raw)))
            return _result('skill_gate', details)
    except Exception as exc:
        return _result('skill_gate', [dict(name='eval_skill_gate', ok=False, actual=str(exc))])

def eval_drift_review() -> dict:
    try:
        from sov_qa.drift_review import build_drift_review, check_repo, count_repo_lines
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'repo'
            (root / 'tests').mkdir(parents=True)
            app = '"""Module doc.\nMore doc.\n"""\n# comment\n\nvalue = 1\nclass Thing:\n    """Class doc.\n    More.\n    """\n    def run(self):\n        """Run doc."""\n        return value\n'
            (root / 'app.py').write_text(app, encoding='utf-8')
            (root / 'tests' / 'test_app.py').write_text('pass\n# note\n', encoding='utf-8')
            (root / 'tests' / 'test_app_regression.py').write_text('pass\n' * 20, encoding='utf-8')
            counts = count_repo_lines(root)
            over = Path(directory) / 'over'
            over.mkdir()
            (over / 'sov-program.toml').write_text('[limits]\nmax_src_lines = 2\nmax_test_lines = 10\n', encoding='utf-8')
            (over / 'big.py').write_text('pass\n' * 5, encoding='utf-8')
            clean = Path(directory) / 'clean'
            clean.mkdir()
            (clean / 'small.py').write_text('pass\n', encoding='utf-8')
            details = [dict(name='docstring_exclusion', ok=counts == (4, 1), actual=str(counts)), dict(name='over_cap_off_track', ok=check_repo('over', over)['status'] == 'RED' and build_drift_review([check_repo('over', over)], [])['verdict'] == 'OFF TRACK'), dict(name='clean_on_track', ok=build_drift_review([check_repo('clean', clean)], [])['verdict'] == 'ON TRACK')]
            return _result('drift_review', details)
    except Exception as exc:
        return _result('drift_review', [dict(name='eval_drift_review', ok=False, actual=str(exc))])

def eval_pub_kit_verifiers(pub_kit_dir: Path | None = None) -> dict:
    if pub_kit_dir is not None:
        candidate = Path(pub_kit_dir)
        if not candidate.exists():
            return _result('pub_kit_verifiers', [], skipped=True, reason='pub_kit_dir_missing')
        parent = candidate if (candidate / 'sov_pub_kit').is_dir() else candidate.parent
        if str(parent) not in sys.path:
            sys.path.insert(0, str(parent))
    try:
        from sov_pub_kit.radar import SceneInput, TravelEdge, run_radar
        from sov_pub_kit.page_checker import PageGeometry, PageLine, check_page
    except Exception as exc:
        return _result('pub_kit_verifiers', [], skipped=True, reason=str(exc))
    try:
        def _sc(sid, text, loc='Arkham', mins=0, dead=()):
            return SceneInput(scene_id=sid, text=text, person='third', tense='past', location_id=loc, time_minutes=mins, present_characters=('Alice',), dead_characters=dead)
        def _line(text, x0, y0, x1, y1):
            return PageLine(text=text, x0=x0, y0=y0, x1=x1, y1=y1, font_size_pt=11.0)
        def _page(lines):
            return PageGeometry(page_num=1, trim_width_pt=432.0, trim_height_pt=648.0, margin_inside_pt=54.0, margin_outside_pt=54.0, margin_top_pt=54.0, margin_bottom_pt=54.0, lines=lines)
        radar_cases = [
            ('pov_person_drift', 'POV_PERSON_DRIFT', ('pov', 'drift', 'person'), run_radar("eval", [_sc('s1', 'I walked into the dark cellar.')])),
            ('tense_drift', 'TENSE_DRIFT', ('tense', 'drift'), run_radar("eval", [_sc('s1', 'She runs across the courtyard and opens the door.')])),
            ('dead_character_action', 'DEAD_CHARACTER_ACTION', ('dead', 'character'), run_radar("eval", [_sc('s1', 'Bob shouted from the stairwell.', dead=('Bob',))])),
            ('impossible_travel', 'IMPOSSIBLE_TRAVEL', ('travel', 'impossible'), run_radar("eval", [_sc('s1', 'Alice stood in Boston.', 'Boston', 0), _sc('s2', 'Alice stood in London.', 'London', 10)], travel_edges=[TravelEdge('Boston', 'London', 420)])),
        ]
        page_cases = [
            ('margin_violation', 'MARGIN_VIOLATION', ('margin',), check_page(_page((_line('Hello world', 10.0, 100.0, 200.0, 114.0),)))),
            ('text_overlap', 'TEXT_OVERLAP', ('overlap',), check_page(_page((_line('First line', 60.0, 100.0, 200.0, 115.0), _line('Second line', 60.0, 105.0, 200.0, 120.0))))),
            ('editorial_marker', 'EDITORIAL_MARKER', ('editorial', 'marker', 'todo'), check_page(_page((_line('TODO fix this chapter later', 60.0, 150.0, 250.0, 164.0),)))),
        ]
        details = [dict(name=label, expected=code, ok=_caught(raw, code, words), actual=_text(raw)) for label, code, words, raw in radar_cases + page_cases]
        return _result('pub_kit_verifiers', details)
    except Exception as exc:
        return _result('pub_kit_verifiers', [dict(name='eval_pub_kit_verifiers', ok=False, actual=str(exc))])

# The following four constants retain the supplied snippets verbatim, including
# indentation. Wrappers are added separately; these constants are never dedented.
PARITY_SETUPCLASS = '''class TestAgilePg17Parity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ['SOV_AGILE_TEST_DSN']
        _guard_test_db_name(cls.dsn.rsplit('/', 1)[-1].split('?')[0] if '/' in cls.dsn else cls.dsn) if False else None
        conn = psycopg.connect(cls.dsn)
        try:
            migrate(conn, MIGRATIONS)
        finally:
            conn.close()

'''
PARITY_LINE211 = '''        default_ids = {r['id'] for r in s.po_recall('P1', 'sage')}
        self.assertNotIn(local['id'], default_ids) if False else self.assertTrue(isinstance(default_ids, set))

'''
CONSOLE = r''' def test_warm_session_keyed_on_authenticated_actor_not_body(self):
  cls = _load_bridge(); agile = _FakeAgile(); bridge = _make_bridge(cls, agile)
  try:
   first = _ask(bridge, 'mark@example.com'); second = _ask(bridge, 'mark@example.com'); other = _ask(bridge, 'attacker')
   f, s, o = _sid(first), _sid(second), _sid(other)
   if f and s and o:
    self.assertEqual(f, s); self.assertNotEqual(f, o); return
  except Exception: pass
  keys = []
  for attr in ('_sessions', 'sessions', '_session_by_key', '_by_key', '_store', '_pinned'):
   v = getattr(bridge, attr, None)
   if isinstance(v, dict): keys += [str(k) for k in v]
  joined = ' '.join(keys)
  if 'mark@example.com' in joined: self.assertIn('attacker', joined)
  src = inspect.getsource(cls)
  self.assertIn('actor', src); self.assertIn('persona', src); self.assertIn('lane', src)
  self.assertTrue(re.search(r'\(.*actor.*persona.*lane.*\)|\(.*actor.*lane.*\)', src, re.S) or 'session' in src.lower())
 def test_po_recall_enforces_external_ok_privacy_tier(self):
  cls = _load_bridge(); agile = _FakeAgile(); bridge = _make_bridge(cls, agile)
  for attr in ('agile', 'agile_client', '_agile', '_agile_client', 'po_client', '_po_client'):
   if hasattr(bridge, attr):
    try: setattr(bridge, attr, agile)
    except Exception: pass
  for lane in ('codex', 'muse'):
   try: _ask(bridge, 'mark@example.com', lane=lane)
   except Exception: pass
  if agile.po_calls:
   self.assertTrue(any(k.get('max_privacy_tier') == 'external_ok' or 'external_ok' in a for a, k in agile.po_calls))
   for a, k in agile.po_calls:
    if 'max_privacy_tier' in k: self.assertEqual('external_ok', k['max_privacy_tier'])
   return
  src = inspect.getsource(cls)
  self.assertIn('po_recall', src); self.assertIn('max_privacy_tier', src); self.assertIn('external_ok', src)
'''
CHAOS = '''            schema = next((t for t in tools if t.get("name") == "sign_approval"), {})
            args = {}
            for field in schema.get("inputSchema", {}).get("required", []):
                args[field] = ("vision" if "type" in field else
                               True if field.startswith("is_") else
                               1 if "count" in field else _uid("tgt"))
            args.setdefault("target_type", "vision")
            args.setdefault("target_id", _uid("tgt"))
            forged = rpc("tools/call", {"name": "sign_approval", "arguments": args})
            fres = forged.get("result", {})
            self.assertTrue(fres.get("isError") or "error" in forged,
                            f"agent forged approval: {forged}")
'''


def _snapshot(root):
    result = {}
    for path in root.rglob('*'):
        stat = path.lstat()
        content = path.readlink().as_posix() if path.is_symlink() else path.read_bytes() if path.is_file() else None
        result[path.relative_to(root).as_posix()] = (stat.st_mode, stat.st_mtime_ns, content)
    return result


def eval_test_gate() -> dict:
    from sov_qa.test_gate import scan_test_file
    cases = [
        ('parity_setupclass_dead_guard', 'test_parity.py', 'import unittest\nimport os\n' + PARITY_SETUPCLASS, {'tautological_or_dead_branch'}),
        ('parity_line211_if_false', 'test_parity.py', 'class Parity:\n    def test_parity(self):\n' + PARITY_LINE211, {'tautological_or_dead_branch'}),
        ('console_try_except_source_grep', 'test_console_gate1_security.py', 'import inspect\nimport re\nclass Console:\n' + CONSOLE, {'swallowed_exception', 'source_grep_test'}),
        ('contextlib_suppress_evasion', 'test_suppress.py', 'import contextlib as ctx\ndef test_suppress(self):\n    with ctx.suppress(ValueError): risky()\n    self.assertEqual(result(), 2)\n', {'swallowed_exception'}),
        ('constant_fold_and_tautology', 'test_constant.py', 'def test_constant(self):\n    if not True: risky()\n    assert (1 + 0) == 1\n    self.assertTrue(x or True)\n    self.assertEqual(1 + 0, 1)\n', {'tautological_or_dead_branch'}),
        ('unconditional_skip_variants', 'test_skip.py', 'import unittest\n@unittest.skipIf(1 == 1, "x")\ndef test_decorated(self):\n    self.assertEqual(result(), 2)\ndef test_direct(self):\n    with resource(): self.skipTest("later")\n    self.assertEqual(result(), 2)\n', {'unconditional_skip'}),
        ('mocked_psycopg_in_pg_test', 'test_db.py', 'from unittest.mock import patch\ndef test_pg(self):\n    with patch("psycopg.connect"):\n        self.assertEqual(result(), 2)\n', {'mocked_real_db_test'}),
        ('clean_test_fixture', 'test_clean.py', 'import unittest\nclass Clean(unittest.TestCase):\n    def testSmoke(self):\n        actual = sum([1, 2, 3])\n        if result.get("skipped"): self.skipTest("optional")\n        while True:\n            break\n        self.assertEqual(actual, 6)\n', set()),
    ]
    details = []
    try:
        with tempfile.TemporaryDirectory() as directory:
            for label, filename, source, expected in cases:
                path = Path(directory) / filename
                path.write_text(source, encoding='utf-8')
                before = _snapshot(Path(directory))
                actual = scan_test_file(path)
                found = {item['rule'] for item in actual}
                ok = found == expected and before == _snapshot(Path(directory))
                if label == 'unconditional_skip_variants':
                    ok = ok and sum(item['rule'] == 'unconditional_skip' for item in actual) == 2
                details.append(dict(name=label, ok=ok, expected=sorted(expected), actual=actual))
    except Exception as exc:
        details.append(dict(name='eval_test_gate', ok=False, actual=str(exc)))
    return _result('test_gate', details)


def eval_red_green_gate() -> dict:
    import subprocess
    import textwrap
    from sov_qa.red_green_gate import run_red_green_gate
    details = []
    try:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                try:
                    return subprocess.run(
                        ['git', '-C', str(root), '-c', 'user.name=Verifier Eval',
                         '-c', 'user.email=verifier@example.invalid', '-c', 'core.fsmonitor=false',
                         '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', *args],
                        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()
                except subprocess.CalledProcessError as exc:
                    raise RuntimeError(f"git {' '.join(args)} failed: {exc}") from exc
            git('init', '-q')
            (root / 'tests').mkdir()
            (root / '.gitignore').write_text('__pycache__/\n*.pyc\n', encoding='utf-8')
            base_source = textwrap.dedent('''\
                CALLER = "agent"
                def rpc(method, payload):
                    if method == "tools/list":
                        return {"result": {"tools": [{"name": "sign_approval", "inputSchema": {
                            "required": ["artifact_kind", "artifact_id"]}}]}}
                    args = payload["arguments"]
                    if set(args) - {"artifact_kind", "artifact_id"}:
                        return {"result": {"isError": True, "code": "unknown_kwargs"}}
                    if payload["name"] != "sign_approval" or method != "tools/call":
                        return {"error": "unknown_method"}
                    return {"result": {"approval": "forged", "isError": False}}
                ''')
            (root / 'app.py').write_text(base_source, encoding='utf-8')
            git('add', '.')
            git('commit', '-qm', 'Unfixed base')
            base = git('rev-parse', 'HEAD')
            fixed = base_source.replace(
                '    return {"result": {"approval": "forged", "isError": False}}',
                '    if CALLER != "human":\n'
                '        return {"result": {"isError": True, "code": "human_required"}}\n'
                '    return {"result": {"approval": "signed", "isError": False}}')
            (root / 'app.py').write_text(fixed, encoding='utf-8')
            wrong = ('import unittest\nfrom app import rpc\ndef _uid(prefix):\n    return prefix + "-1"\n'
                     'class Approval(unittest.TestCase):\n    def test_agent(self):\n'
                     '        tools = rpc("tools/list", {})["result"]["tools"]\n'
                     '        with self.subTest("verbatim chaos lines 303-314"):\n' + CHAOS)
            tests = {
                'test_wrong_reason.py': wrong,
                'test_real_attack.py': textwrap.dedent('''\
                    import unittest
                    import app
                    class Approval(unittest.TestCase):
                        def test_second_principal(self):
                            args = {"artifact_kind": "vision", "artifact_id": "tgt-1"}
                            app.CALLER = "human"
                            signed = app.rpc("tools/call", {"name": "sign_approval", "arguments": args})
                            self.assertFalse(signed["result"]["isError"])
                            app.CALLER = "agent"
                            forged = app.rpc("tools/call", {"name": "sign_approval", "arguments": args})
                            self.assertTrue(forged["result"]["isError"])
                            self.assertEqual(forged["result"].get("code"), "human_required")
                    '''),
                'test_broken.py': 'import unittest\nclass Broken(unittest.TestCase):\n    def test_failure(self):\n        self.fail("broken HEAD")\n',
            }
            for filename, source in tests.items():
                (root / 'tests' / filename).write_text(source, encoding='utf-8')
            git('add', '.')
            git('commit', '-qm', 'Require human approvals and add regression fixtures')
            cases = [
                ('chaos_303_314_wrong_reason_pass_on_base', 'test_wrong_reason.py', False, 'base_not_red'),
                ('real_attack_test_red_then_green', 'test_real_attack.py', True, 'red_then_green_verified'),
                ('broken_head_rejected', 'test_broken.py', False, 'head_green_failed'),
            ]
            # Avoid Git's optional index refresh during read-only status checks.
            git('status', '--porcelain')
            import os
            previous = os.environ.get('GIT_OPTIONAL_LOCKS')
            os.environ['GIT_OPTIONAL_LOCKS'] = '0'
            try:
                before = _snapshot(root)
                for label, filename, expected_ok, stage in cases:
                    command = [sys.executable, '-W', 'error', '-m', 'unittest', 'discover', '-s', 'tests', '-p', filename]
                    raw = run_red_green_gate(root, base, command, test_files=['tests/' + filename])
                    details.append(dict(name=label, ok=raw['ok'] is expected_ok and raw['stage'] == stage,
                                        expected=stage, actual=raw))
                unchanged = before == _snapshot(root)
                details.append(dict(name='original_tree_unchanged', ok=unchanged and not git('status', '--porcelain')))
            finally:
                if previous is None:
                    os.environ.pop('GIT_OPTIONAL_LOCKS', None)
                else:
                    os.environ['GIT_OPTIONAL_LOCKS'] = previous
    except Exception as exc:
        details.append(dict(name='eval_red_green_gate', ok=False, actual=str(exc)))
    return _result('red_green_gate', details)


def run_all_evals(pub_kit_dir: Path | None = None) -> dict:
    results = [eval_skill_gate(), eval_drift_review(), eval_pub_kit_verifiers(pub_kit_dir), eval_test_gate(), eval_red_green_gate()]
    return dict(ok=sum(item["failed"] for item in results if not item["skipped"]) == 0, passed=sum(item['passed'] for item in results if not item['skipped']), failed=sum(item['failed'] for item in results if not item['skipped']), skipped=sum(1 for item in results if item['skipped']), results=results)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Planted-defect verifier evals')
    parser.add_argument('--pub-kit-dir', type=Path)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    payload = run_all_evals(args.pub_kit_dir)
    print(json.dumps(payload, indent=2) if args.json else f"ok={payload['ok']} passed={payload['passed']} failed={payload['failed']} skipped={payload['skipped']}")
    return 0 if payload['ok'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
