import contextlib
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from sov_qa.skill_gate import compile_po_brief, estimate_tokens, main, parse_frontmatter, validate_skill_dir, validate_vault


class SkillGateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.skill = self.root / 'sample-skill'
        self.skill.mkdir()
        self.today = date(2026, 6, 1)

    def write(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def skill_text(self, metadata='', body='Useful guidance.', name='sample-skill'):
        return f'---\nname: {name}\ndescription: A sufficiently detailed description.\n{metadata}---\n{body}'

    def check_skill(self, text, **kwargs):
        self.write(self.skill / 'SKILL.md', text)
        return {f['code'] for f in validate_skill_dir(self.skill, today=self.today, **kwargs)}

    def test_parser(self):
        text = '---\nname: "sample-skill"\ndescription: >-\n  First line\n  second line\nmetadata:\n  privacy_tier: public\n  note: \'Owner\'\'s note\'\n---\nBody\n'
        front, body = parse_frontmatter(text)
        self.assertEqual(front['description'], 'First line second line')
        self.assertEqual(front['metadata']['note'], "Owner's note")
        self.assertEqual(body, 'Body\n')
        self.assertEqual(parse_frontmatter('plain'), ({}, 'plain'))
        self.assertEqual(parse_frontmatter('---\nx: |\n  a\n  b\n---\n')[0]['x'], 'a\nb\n')
        self.assertEqual(parse_frontmatter('---\nmetadata: {privacy_tier: "public", note: "a,b"}\n---\n')[0]['metadata']['note'], 'a,b')
        with self.assertRaises(ValueError):
            parse_frontmatter('---\nname: unfinished')

    def test_parser_sequences(self):
        # P1: owner frontmatter must accept block and inline YAML lists.
        for indentation in ('', '  '):
            with self.subTest(indentation=indentation):
                text = f'---\nrepos:\n{indentation}- a\n{indentation}- b\ntags: [x, y]\n---\nBody\n'
                front, body = parse_frontmatter(text)
                self.assertEqual(front, {'repos': ['a', 'b'], 'tags': ['x', 'y']})
                self.assertEqual(body, 'Body\n')
        front, _ = parse_frontmatter('---\ntags: ["x,y", \'Owner\'\'s tag\', ""]\nempty: []\n---\n')
        self.assertEqual(front['tags'], ['x,y', "Owner's tag", ''])
        self.assertEqual(front['empty'], [])
        front, _ = parse_frontmatter('---\nmetadata:\n  tags:\n    - "x,y"\n    # Comment\n\n    - \'Owner\'\'s tag\'\n  privacy_tier: public\nname: sample-skill\n---\n')
        self.assertEqual(front['metadata'], {'tags': ['x,y', "Owner's tag"], 'privacy_tier': 'public'})
        self.assertEqual(front['name'], 'sample-skill')
        with self.assertRaises(ValueError):
            parse_frontmatter('---\nrepos:\n  - a\n    - b\n---\n')
        with self.assertRaises(ValueError):
            parse_frontmatter('---\nrepos:\n  - a\nrepos: [b]\n---\n')

    def test_estimate(self):
        self.assertEqual(estimate_tokens(' \n'), 0)
        self.assertEqual(estimate_tokens('one'), 2)
        self.assertEqual(estimate_tokens('one two three'), 4)

    def test_required_fields_and_budget(self):
        self.assertEqual(validate_skill_dir(self.skill)[0]['code'], 'MISSING_SKILL_MD')
        self.assertEqual(self.check_skill('plain'), {'MISSING_FRONTMATTER', 'INVALID_NAME', 'MISSING_DESCRIPTION'})
        self.assertEqual(self.check_skill(self.skill_text()), set())
        self.assertIn('INVALID_NAME', self.check_skill(self.skill_text(name='other')))
        self.assertIn('INVALID_NAME', self.check_skill(self.skill_text(name='Upper')))
        self.assertIn('TOKEN_BUDGET_EXCEEDED', self.check_skill(self.skill_text(), max_tokens=0))
        findings = validate_skill_dir(self.skill, max_tokens=0)
        self.assertEqual(set(findings[0]), {'path', 'code', 'severity', 'message'})
        self.assertEqual(findings[0]['severity'], 'warn')

    def test_dates(self):
        metadata = 'metadata:\n  verified_at: 2026-02-30\n  expires_at: 2026-05-31\n'
        self.assertEqual(self.check_skill(self.skill_text(metadata)), {'INVALID_DATE', 'EXPIRED_SKILL'})
        self.assertEqual(self.check_skill(self.skill_text('metadata:\n  expires_at: 2026-06-01\n')), set())
        self.assertIn('INVALID_DATE', self.check_skill(self.skill_text('metadata:\n  verified_at: 20260601\n')))

    def test_references(self):
        self.write(self.skill / 'guide.md', 'Guide')
        body = '[guide](guide.md#section) [web](https://example.com) [anchor](#section)'
        self.assertEqual(self.check_skill(self.skill_text(body=body)), set())
        for link in ('missing.md', '../outside.md', '%2e%2e/outside.md'):
            self.write(self.root / 'outside.md', 'Outside')
            self.assertIn('BROKEN_REFERENCE', self.check_skill(self.skill_text(body=f'[link]({link})')))
        try:
            (self.skill / 'escape.md').symlink_to(self.root / 'outside.md')
        except (OSError, NotImplementedError):
            self.skipTest('symlinks unsupported')
        self.assertIn('BROKEN_REFERENCE', self.check_skill(self.skill_text(body='[link](escape.md)')))

    def test_privacy(self):
        samples = ['.'.join(map(str, parts)) for parts in [(10, 1, 2, 3), (172, 16, 2, 3), (192, 168, 2, 3), (100, 64, 2, 3), (100, 127, 2, 3)]]
        samples += ['example' + '.ts' + '.net', 'ghp' + '_placeholder', 'github_pat' + '_placeholder', 'sk' + '-placeholder', '-----' + 'BEGIN EXAMPLE']
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertIn('PUBLIC_PRIVACY_LEAK', self.check_skill(self.skill_text(body=sample)))
                self.assertEqual(self.check_skill(self.skill_text('metadata:\n  privacy_tier: local_only\n', sample)), set())
        self.assertEqual(self.check_skill(self.skill_text(body='https://example.com')), set())

    def test_vault(self):
        self.write(self.root / 'user/profile.md', '---\nprivacy_tier: local_only\n---\nSeveral profile words')
        context = self.root / 'apps/demo/ACTIVE-CONTEXT.md'
        self.write(context, '---\nmetadata:\n  privacy_tier: local_only\n  updated_at: 2026-05-01\n---\nSeveral context words')
        self.write(self.root / 'apps/demo/owner.md', 'Missing metadata')
        codes = {f['code'] for f in validate_vault(self.root, today=self.today, profile_max_tokens=0, context_max_tokens=0)}
        self.assertEqual(codes, {'PROFILE_TOKEN_BUDGET', 'CONTEXT_TOKEN_BUDGET', 'STALE_CONTEXT', 'MISSING_FRONTMATTER', 'PRIVACY_TIER_REQUIRED'})
        self.write(context, '---\nprivacy_tier: local_only\nupdated_at: 2026-05-02\n---\nContext')
        self.assertNotIn('STALE_CONTEXT', {f['code'] for f in validate_vault(self.root, today=self.today)})

    def test_brief_and_cli(self):
        repo = self.root / 'repo'
        skill_path = self.write(repo / '.agents/skills/sample-skill/SKILL.md', self.skill_text(body='BODY_MUST_NOT_APPEAR'))
        self.write(self.root / 'user/profile.md', '---\nprivacy_tier: local_only\n---\nProfile text')
        self.write(self.root / 'apps/demo/owner.md', '---\nprivacy_tier: local_only\nrepos:\n  - sovereignworks/sov-pub-kit\n  - sovereignworks/sov-pub-studio\n---\nOwner text')
        brief = compile_po_brief('demo', vault_dir=self.root, app_repos=[repo], max_brief_tokens=0)
        self.assertEqual(brief['privacy_tier'], 'local_only')
        self.assertTrue(brief['over_budget'])
        self.assertEqual(set(brief['skills'][0]), {'name', 'description', 'path'})
        self.assertNotIn('BODY_MUST_NOT_APPEAR', brief['brief_markdown'])
        self.assertEqual(brief['estimated_tokens'], estimate_tokens(brief['brief_markdown']))
        self.assertEqual(brief, compile_po_brief('demo', vault_dir=self.root, app_repos=[repo], max_brief_tokens=0))
        self.assertEqual(brief, compile_po_brief('demo', vault_dir=self.root, skill_dirs=[skill_path.parent], max_brief_tokens=0))
        self.assertEqual(brief, compile_po_brief('demo', vault_dir=self.root, app_repos=[repo], skill_dirs=[skill_path.parent], max_brief_tokens=0))
        with self.assertRaises(ValueError):
            compile_po_brief('../escape', vault_dir=self.root)
        for invalid, expected in [(False, 0), (True, 2)]:
            self.write(self.skill / 'SKILL.md', 'plain' if invalid else self.skill_text())
            with contextlib.redirect_stdout(io.StringIO()) as stream:
                status = main(['--skills-root', str(self.root), '--json'])
            self.assertEqual(status, expected)
            self.assertEqual(json.loads(stream.getvalue())['skills_checked'], 2)

    def test_brief_cli_skill_sources(self):
        # P1: CLI brief compilation must forward both discovered skills and repos.
        repo = self.root / 'repo'
        repo_skill = self.write(repo / '.agents/skills/repo-skill/SKILL.md', self.skill_text(name='repo-skill', body='BODY_MUST_NOT_APPEAR'))
        standalone = self.write(self.skill / 'SKILL.md', self.skill_text(body='BODY_MUST_NOT_APPEAR'))
        other_repo = self.root / 'other-repo'
        other_skill = self.write(other_repo / '.agents/skills/other-skill/SKILL.md', self.skill_text(name='other-skill'))
        cases = [
            (['--skills-root', str(self.skill)], [standalone]),
            (['--app-repo', str(repo)], [repo_skill]),
            (['--app-repo', str(repo), '--app-repo', str(other_repo)], [repo_skill, other_skill]),
            (['--skills-root', str(self.skill), '--app-repo', str(repo)], [standalone, repo_skill]),
            (['--skills-root', str(repo), '--app-repo', str(repo)], [repo_skill]),
        ]
        for options, expected_paths in cases:
            with self.subTest(options=options):
                with contextlib.redirect_stdout(io.StringIO()) as stream:
                    status = main(['--brief-app', 'demo', '--vault', str(self.root), '--json', *options])
                output = json.loads(stream.getvalue())
                self.assertEqual(status, 0)
                self.assertEqual(output['findings'], [])
                cards = output['brief']['skills']
                self.assertEqual([card['path'] for card in cards], sorted(map(str, expected_paths)))
                self.assertEqual([card['name'] for card in cards], [path.parent.name for path in sorted(expected_paths, key=str)])
                for card in cards:
                    self.assertEqual(set(card), {'name', 'description', 'path'})
                    self.assertEqual(card['description'], 'A sufficiently detailed description.')
                self.assertNotIn('BODY_MUST_NOT_APPEAR', output['brief']['brief_markdown'])


if __name__ == '__main__':
    unittest.main()
