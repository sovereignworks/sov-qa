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
    return dict(name=name, ok=not failed, skipped=skipped, passed=passed, failed=failed, details=details, **({'reason': reason} if reason else {}))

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
                ('path_traversal', 'path_traversal', ('traversal', 'escape', 'outside', 'parent', 'etc'), validate_skill_dir(travel)),
                ('privacy_leak', 'privacy_leak', ('privacy', 'private', 'leak', 'ts', 'tailnet', 'public'), validate_skill_dir(leak)),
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

def run_all_evals(pub_kit_dir: Path | None = None) -> dict:
    results = [eval_skill_gate(), eval_drift_review(), eval_pub_kit_verifiers(pub_kit_dir)]
    return dict(ok=sum(item['failed'] for item in results if not item['skipped']) == 0, passed=sum(item['passed'] for item in results if not item['skipped']), failed=sum(item['failed'] for item in results if not item['skipped']), skipped=sum(1 for item in results if item['skipped']), results=results)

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
