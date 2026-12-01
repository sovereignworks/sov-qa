"""Dependency-free validation and assembly of skills and owner context."""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
from datetime import date
from pathlib import Path
from typing import Sequence
from urllib.parse import unquote, urlsplit


def _scalar(value: str):
    value = value.strip()
    if (value.startswith('{') and value.endswith('}')) or (value.startswith('[') and value.endswith(']')):
        pairs = re.split(r''',(?=(?:[^'"]|'[^']*'|"[^"]*")*$)''', value[1:-1])
        if value.startswith('['):
            return [_scalar(item) for item in pairs if item.strip()]
        result = {}
        for pair in filter(str.strip, pairs):
            key, separator, item = pair.partition(':')
            if not separator:
                raise ValueError('Invalid inline mapping')
            result[str(_scalar(key))] = _scalar(item)
        return result
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    if value.startswith('"'):
        return json.loads(value)
    return re.split(r'\s+#', value, maxsplit=1)[0].rstrip()


def _sequence(lines, index, end, minimum):
    items, depth = [], None
    while index < end:
        line = lines[index].rstrip('\r\n')
        if not line.strip() or line.lstrip().startswith('#'):
            index += 1
            continue
        match = re.fullmatch(r'( *)-\s+(.*)', line)
        if not match or len(match[1]) < minimum:
            break
        if depth is not None and len(match[1]) != depth:
            raise ValueError('Inconsistent sequence indentation')
        depth = len(match[1])
        items.append(_scalar(match[2]))
        index += 1
    return items, index


def _block_scalar(lines, index, end, indentation, value):
    block = []
    while index < end:
        following = lines[index].rstrip('\r\n')
        depth = len(following) - len(following.lstrip(' '))
        if following.strip() and depth <= indentation:
            break
        block.append(following)
        index += 1
    margin = min((len(s) - len(s.lstrip(' ')) for s in block if s.strip()), default=0)
    pieces = [s[margin:] if s.strip() else '' for s in block]
    rendered = ''
    for position, piece in enumerate(pieces):
        rendered += piece
        following = pieces[position + 1] if position + 1 < len(pieces) else None
        folded = value.startswith('>') and piece and following
        ordinary = folded and not piece.startswith(' ') and not following.startswith(' ')
        rendered += ' ' if ordinary else '\n'
    return rendered.rstrip('\n') + ('' if value.endswith('-') else '\n'), index


def parse_frontmatter(text: str) -> tuple[dict, str]:
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].rstrip('\r\n') != '---':
        return {}, text
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == '---'), None)
    if end is None:
        raise ValueError('Unterminated frontmatter')
    result, metadata, index = {}, None, 1
    while index < end:
        line = lines[index].rstrip('\r\n')
        index += 1
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        match = re.fullmatch(r'( *)([A-Za-z_][\w-]*):(?:\s+(.*))?', line)
        if not match:
            raise ValueError('Unsupported frontmatter syntax')
        indentation, key, value = match.groups()
        if indentation and metadata is None:
            raise ValueError('Only metadata may contain nested keys')
        target = metadata if indentation else result
        if not indentation:
            metadata = None
        if key in target:
            raise ValueError('Duplicate frontmatter key')
        if key == 'metadata' and not indentation and not value:
            metadata = result[key] = {}
            continue
        if value in ('|', '|-', '>', '>-'):
            target[key], index = _block_scalar(lines, index, end, len(indentation), value)
        elif value:
            target[key] = _scalar(value)
        else:
            items, index = _sequence(lines, index, end, len(indentation))
            target[key] = items if items else ''
    return result, ''.join(lines[end + 1:])


def estimate_tokens(text: str) -> int:
    return max(1, (len(text.split()) * 4 + 2) // 3) if text.strip() else 0


def _finding(path, code, severity, message):
    return dict(path=str(path), code=code, severity=severity, message=message)


def _document(path, findings):
    text = path.read_text(encoding='utf-8')
    try:
        front, body = parse_frontmatter(text)
    except ValueError:
        front, body = {}, text
    if not front:
        findings.append(_finding(path, 'MISSING_FRONTMATTER', 'error', 'Valid frontmatter is required.'))
    return front, body, text


def _metadata(front):
    value = front.get('metadata', {})
    return value if isinstance(value, dict) else {}


def _iso(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
        raise ValueError('Expected YYYY-MM-DD')
    return date.fromisoformat(value)


def _private(text):
    if re.search(r'\.ts\.net\b|ghp_|github_pat_|sk-|-----BEGIN ', text, re.I):
        return True
    for candidate in re.findall(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])', text):
        try:
            address = ipaddress.IPv4Address(candidate)
        except ValueError:
            continue
        a, b, _, _ = address.packed
        if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127):
            return True
    return False


def validate_skill_dir(skill_dir: Path, *, today: date | None = None, max_tokens: int = 3000) -> list[dict]:
    path, findings = skill_dir / 'SKILL.md', []
    if not path.is_file():
        return [_finding(path, 'MISSING_SKILL_MD', 'error', 'SKILL.md is required.')]
    front, body, text = _document(path, findings)
    metadata, today = _metadata(front), today or date.today()
    name, description = front.get('name'), front.get('description')
    checks = [
        (not isinstance(name, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', name) or name != skill_dir.name, 'INVALID_NAME', 'error', 'Name must be lowercase kebab-case and match the directory.'),
        (not isinstance(description, str) or len(description.strip()) < 15, 'MISSING_DESCRIPTION', 'error', 'Description must contain at least 15 characters.'),
        (estimate_tokens(body) > max_tokens, 'TOKEN_BUDGET_EXCEEDED', 'warn', 'Skill body exceeds its token budget.'),
        (metadata.get('privacy_tier', 'public') == 'public' and _private(text), 'PUBLIC_PRIVACY_LEAK', 'error', 'Public skill contains private addresses or secret-like text.'),
    ]
    findings.extend(_finding(path, code, severity, message) for failed, code, severity, message in checks if failed)
    for key in ('verified_at', 'expires_at'):
        if key not in metadata:
            continue
        try:
            parsed = _iso(metadata[key])
        except ValueError:
            findings.append(_finding(path, 'INVALID_DATE', 'error', f'{key} must be YYYY-MM-DD.'))
            continue
        if key == 'expires_at' and parsed < today:
            findings.append(_finding(path, 'EXPIRED_SKILL', 'warn', 'Skill verification has expired.'))
    for match in re.finditer(r'\[[^\]\n]*\]\(\s*(<[^>]*>|[^\s)]+)(?:\s+[^)]*)?\)', body):
        link = match[1].strip('<>')
        if link.lower().startswith(('http://', 'https://', 'mailto:', '#', 'file://')):
            continue
        try:
            target = (skill_dir / unquote(urlsplit(link).path)).resolve()
            valid = target.is_relative_to(skill_dir.resolve()) and target.exists()
        except (ValueError, OSError, RuntimeError):
            valid = False
        if not valid:
            findings.append(_finding(path, 'BROKEN_REFERENCE', 'error', 'Reference is missing or escapes the skill directory.'))
    return findings


def validate_vault(vault_dir: Path, *, today: date | None = None, profile_max_tokens: int = 400, context_max_tokens: int = 1200) -> list[dict]:
    findings, today = [], today or date.today()
    paths = [vault_dir / 'user/profile.md', *sorted(vault_dir.glob('apps/*/owner.md')), *sorted(vault_dir.glob('apps/*/ACTIVE-CONTEXT.md'))]
    for path in paths:
        if not path.is_file():
            continue
        front, body, _ = _document(path, findings)
        fields = {**_metadata(front), **front}
        if fields.get('privacy_tier') != 'local_only':
            findings.append(_finding(path, 'PRIVACY_TIER_REQUIRED', 'error', 'Vault privacy_tier must be local_only.'))
        budget = {'profile.md': (profile_max_tokens, 'PROFILE_TOKEN_BUDGET'), 'ACTIVE-CONTEXT.md': (context_max_tokens, 'CONTEXT_TOKEN_BUDGET')}.get(path.name)
        if budget and estimate_tokens(body) > budget[0]:
            findings.append(_finding(path, budget[1], 'warn', 'Document exceeds its token budget.'))
        if 'updated_at' in fields:
            try:
                updated = _iso(fields['updated_at'])
            except ValueError:
                findings.append(_finding(path, 'INVALID_DATE', 'error', 'updated_at must be YYYY-MM-DD.'))
                continue
            if path.name == 'ACTIVE-CONTEXT.md' and (today - updated).days > 30:
                findings.append(_finding(path, 'STALE_CONTEXT', 'warn', 'Context is older than 30 days.'))
    return findings


def compile_po_brief(app_name: str, *, vault_dir: Path, app_repos: Sequence[Path] = (), skill_dirs: Sequence[Path] = (), max_brief_tokens: int = 2000) -> dict:
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', app_name):
        raise ValueError('app_name must be a single directory name')
    sections, skills = [f'# Product owner brief: {app_name}'], []
    paths = [vault_dir / 'user/profile.md', vault_dir / 'apps' / app_name / 'owner.md', vault_dir / 'apps' / app_name / 'ACTIVE-CONTEXT.md']
    for path in paths:
        if not path.resolve().is_relative_to(vault_dir.resolve()):
            raise ValueError('Vault document escapes vault directory')
        if path.is_file():
            _, body = parse_frontmatter(path.read_text(encoding='utf-8'))
            sections.append(f'## {path.name}\n\n{body.strip()}')
    discovered = {path for repo in app_repos for path in repo.glob('.agents/skills/*/SKILL.md') if path.is_file()}
    discovered.update(directory / 'SKILL.md' for directory in skill_dirs if (directory / 'SKILL.md').is_file())
    for path in sorted(discovered, key=str):
        front, _ = parse_frontmatter(path.read_text(encoding='utf-8'))
        card = dict(name=front.get('name', path.parent.name), description=front.get('description', ''), path=str(path))
        skills.append(card)
        sections.append('## Skill card\n\n' + json.dumps(card, ensure_ascii=False, sort_keys=True))
    markdown = '\n\n'.join(sections) + '\n'
    tokens = estimate_tokens(markdown)
    return dict(app=app_name, privacy_tier='local_only', skills=skills, estimated_tokens=tokens, over_budget=tokens > max_brief_tokens, brief_markdown=markdown)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--skills-root', action='append', type=Path, default=[])
    parser.add_argument('--app-repo', action='append', type=Path, default=[])
    parser.add_argument('--vault', type=Path)
    parser.add_argument('--brief-app')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    if args.brief_app and not args.vault:
        parser.error('--brief-app requires --vault')
    directories = sorted({p.parent for root in args.skills_root for p in root.rglob('SKILL.md') if p.is_file()}, key=str)
    findings = [finding for directory in directories for finding in validate_skill_dir(directory)]
    if args.vault:
        findings.extend(validate_vault(args.vault))
    errors = sum(f['severity'] == 'error' for f in findings)
    summary = dict(ok=errors == 0, error_count=errors, warn_count=sum(f['severity'] == 'warn' for f in findings), skills_checked=len(directories), findings=findings)
    if args.brief_app:
        brief = compile_po_brief(args.brief_app, vault_dir=args.vault, app_repos=args.app_repo, skill_dirs=directories)
        output = dict(summary, brief=brief) if args.json else brief
    else:
        output = summary
    print(json.dumps(output, indent=2, ensure_ascii=False))
    return 2 if errors else 0


if __name__ == '__main__':
    raise SystemExit(main())
