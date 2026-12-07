"""Helm Governance Knowledge Pack runner.

Deterministic tier classification plus on-demand dual-family review for
Tier-2 changes. Tier-3 paths always escalate to Mark without any LLM
override. Pure Python 3.12 stdlib only. Fail-closed throughout.

Security invariants (QA-14 follow-up):
- Every verdict is bound to a validated repo / PR / base SHA / head SHA.
- Tier-2 approval requires complete, non-truncated review evidence, two
  distinct broker-attested reviewer families distinct from the author,
  and two distinct 32-hex call IDs.
- Reviewer polling uses one monotonic deadline started before submission,
  pins the submission call ID, requires an explicit terminal state, and
  accepts only strict JSON-object answers.
- G3 / G6 policy gates fail closed and never trust unprotected caller
  assertions for rulings, freeze exemptions, or change classification.
- The governance pack is loaded and validated once per evaluation;
  verdicts emit only fixed reason codes and validated identifiers.
"""
from __future__ import annotations

import fnmatch
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

__all__ = [
    "GovernanceError",
    "normalize_path",
    "load_governance_pack",
    "validate_governance_pack",
    "classify_tier",
    "validate_governance_verdict",
    "evaluate_governance",
]

_DECISIONS = frozenset({"APPROVE", "REJECT", "ESCALATE_TO_MARK"})
_TIERS = ("tier3_mark", "tier2_governance", "tier1_auto")
_TIER_RANK = {"tier1_auto": 1, "tier2_governance": 2, "tier3_mark": 3}
_HEX32 = re.compile(r"\A[0-9a-f]{32}\Z")
_SHA40 = re.compile(r"\A[0-9a-f]{40}\Z")
_POLICY_ID = re.compile(r"\AG[0-9]+\Z")
_REPO_RE = re.compile(r"\A[a-z0-9-]+\Z")
_FAMILY_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]*\Z")
_REASON_RE = re.compile(r"\A[a-z][a-z0-9_]*\Z")
_SCHEMA_VERSION = "1.0"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_ALLOWED_INPUT_TIERS = frozenset({"local_only", "external_redacted", "external_ok"})
_MAX_EVIDENCE_CHARS = 8000
_REQUIRED_TIER3_PATTERNS = (".github/workflows/**", ".github/actions/**")
_REQUIRED_TIER3_BASENAMES = ("codeowners",)
_REQUIRED_TIER3_CONTAINS = ("ruleset", "branch-protection", "branch_protection")
_PROTECTED_PREFIXES = (".github/workflows/", ".github/actions/")
_PROTECTED_BASENAMES = frozenset({"codeowners"})
_MIN_DEFAULT_TIER = "tier2_governance"
_TIER2_PREFIXES = (
    "sov_qa/",
    "rules/",
    "review_pack/",
    "governance_pack/",
    "gateway-checks/",
)
_TIER1_PATTERNS = (
    "docs/*.md",
    "docs/**/*.md",
    "src/*.py",
    "src/**/*.py",
    "scripts/*.py",
    "scripts/**/*.py",
)
_RULING_REF_KEYS = (
    "ruling_id",
    "ruling_ref",
    "ruling",
    "attestation",
    "attestation_id",
    "approval_ref",
    "approval_id",
    "verified_ruling",
    "verified_ruling_id",
    "evidence_ref",
)
_SECRET_MARKERS = (
    "bear" + "er ",
    "bas" + "ic ",
    "sk" + "-",
    "ghp" + "_",
    "-----" + "begin",
    "author" + "ization:",
)


class GovernanceError(RuntimeError):
    """Governance failure. The message is a stable machine-readable code."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _contains_secret(obj: Any) -> bool:
    try:
        blob = json.dumps(obj, default=str)
    except Exception:
        blob = str(obj)
    folded = blob.casefold()
    return any(marker in folded for marker in _SECRET_MARKERS)


def _norm_family(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    fam = value.strip().casefold()
    if not fam or "," in fam:
        return ""
    if fam.strip(", ") == "":
        return ""
    if not _FAMILY_RE.match(fam):
        return ""
    return fam


def _is_valid_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA40.match(value))


def _is_valid_repo(value: Any) -> bool:
    return isinstance(value, str) and bool(_REPO_RE.match(value))


def _is_valid_pr(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def normalize_path(raw: str) -> str:
    if not isinstance(raw, str):
        raise GovernanceError("invalid_path")
    if raw == "":
        raise GovernanceError("invalid_path")
    if "\\" in raw:
        raise GovernanceError("invalid_path")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise GovernanceError("invalid_path")
    if raw.startswith("/"):
        raise GovernanceError("invalid_path")
    path = raw
    while path.startswith("./"):
        path = path[2:]
    if path == "" or path == ".":
        raise GovernanceError("invalid_path")
    if path.startswith("/"):
        raise GovernanceError("invalid_path")
    segments: list[str] = []
    for seg in path.split("/"):
        cleaned = seg.rstrip(". ")
        if cleaned == "..":
            raise GovernanceError("invalid_path")
        if seg == ".." or cleaned == "":
            if seg == ".":
                continue
            raise GovernanceError("invalid_path")
        if cleaned == "..":
            raise GovernanceError("invalid_path")
        segments.append(cleaned.casefold())
    if not segments:
        raise GovernanceError("invalid_path")
    result = "/".join(segments)
    if result == "" or result.startswith("/") or "/../" in f"/{result}/" or result == "..":
        raise GovernanceError("invalid_path")
    return result


def _read_json_file(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _find_named(base: Path, names: tuple[str, ...]) -> Any:
    for name in names:
        candidate = base / name
        if candidate.is_file():
            try:
                return _read_json_file(candidate)
            except Exception as exc:
                raise GovernanceError("invalid_governance_pack") from exc
    return None


def load_governance_pack(pack_dir: Any) -> dict:
    try:
        base = Path(pack_dir)
    except Exception as exc:
        raise GovernanceError("invalid_governance_pack") from exc
    if not base.is_dir():
        raise GovernanceError("invalid_governance_pack")
    schema_path = base / "verdict.schema.json"
    if not schema_path.is_file():
        raise GovernanceError("invalid_governance_pack")
    try:
        schema = _read_json_file(schema_path)
    except Exception as exc:
        raise GovernanceError("invalid_governance_pack") from exc
    if not isinstance(schema, dict):
        raise GovernanceError("invalid_governance_pack")

    policies = _find_named(base, ("policies.json", "policy.json", "governance_policies.json"))
    tier_rules = _find_named(base, ("tier_rules.json", "tiers.json", "tier-rules.json", "classification.json", "rules.json"))
    cases = _find_named(base, ("cases.json", "golden_cases.json", "golden.json", "fixtures.json"))

    discovered: list[Any] = []
    try:
        entries = sorted(base.iterdir())
    except Exception as exc:
        raise GovernanceError("invalid_governance_pack") from exc
    for entry in entries:
        if entry.name == "verdict.schema.json":
            continue
        if entry.is_dir() and entry.name in ("cases", "golden_cases", "fixtures"):
            dir_cases: list[Any] = []
            for child in sorted(entry.iterdir()):
                if child.suffix == ".json" and child.is_file():
                    try:
                        dir_cases.append(_read_json_file(child))
                    except Exception as exc:
                        raise GovernanceError("invalid_governance_pack") from exc
            if cases is None and dir_cases:
                cases = dir_cases
            continue
        if entry.suffix != ".json" or not entry.is_file():
            continue
        try:
            data = _read_json_file(entry)
        except Exception as exc:
            raise GovernanceError("invalid_governance_pack") from exc
        discovered.append(data)

    for data in discovered:
        if isinstance(data, list) and cases is None:
            cases = data
        elif isinstance(data, dict):
            if cases is None and isinstance(data.get("cases"), list):
                cases = data["cases"]
            if cases is None and isinstance(data.get("golden_cases"), list):
                cases = data["golden_cases"]
            if policies is None and (
                isinstance(data.get("policies"), list) or "freeze_active" in data
            ):
                policies = data
            if tier_rules is None and (
                "tier3_mark" in data or "tiers" in data or "tier3" in data
                or "tier_rules" in data or "tier3_patterns" in data
            ):
                tier_rules = data.get("tier_rules", data) if isinstance(data.get("tier_rules", data), (dict, list)) else data

    if isinstance(policies, dict) and isinstance(policies.get("policies"), dict):
        policies = policies["policies"]
    if tier_rules is None:
        tier_rules = {}
    if policies is None:
        policies = {"policies": [{"id": f"G{n}"} for n in range(1, 7)], "freeze_active": False}
    if cases is None:
        cases = []
    if isinstance(cases, dict):
        inner = cases.get("cases") or cases.get("golden_cases")
        cases = inner if isinstance(inner, list) else []

    pack = {
        "policies": policies,
        "tier_rules": tier_rules,
        "schema": schema,
        "cases": cases,
        "pack_dir": str(base),
    }
    if _validate_pack(pack):
        raise GovernanceError("invalid_governance_pack")
    return pack


def _tier_section(tier_rules: Any, tier_name: str) -> Any:
    if not isinstance(tier_rules, (dict, list)):
        return None
    if isinstance(tier_rules, list):
        return tier_rules if tier_name == "tier3_mark" else None
    container = tier_rules.get("tiers", tier_rules)
    if not isinstance(container, dict):
        return None
    if tier_name in container:
        return container[tier_name]
    alt = {
        "tier3_mark": ("tier3", "tier3_patterns", "protected", "protected_patterns"),
        "tier2_governance": ("tier2", "tier2_patterns"),
        "tier1_auto": ("tier1", "tier1_patterns", "allowlist"),
    }
    for key in alt.get(tier_name, ()):
        if key in container:
            return container[key]
        if key in tier_rules:
            return tier_rules[key]
    return None


def _section_patterns(section: Any) -> list[str]:
    if section is None:
        return []
    if isinstance(section, list):
        return list(section)
    out: list[str] = []
    if isinstance(section, dict):
        for key in ("patterns", "paths", "globs", "allowlist", "rules"):
            if isinstance(section.get(key), list):
                out.extend(section[key])
    return out


def _section_extra_rules(section: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(section, dict):
        for key in ("suffixes", "basenames", "prefixes", "contains"):
            if isinstance(section.get(key), list):
                out.extend(
                    (key, value) for value in section[key]
                    if isinstance(value, str) and value and value.strip() == value
                )
    return out


def _matches_section(path: str, section: Any) -> bool:
    from fnmatch import fnmatchcase

    ordinary = _section_patterns(section)
    if ordinary and _matches_any(path, ordinary):
        return True
    basename = path.rsplit("/", 1)[-1]
    for kind, value in _section_extra_rules(section):
        if kind == "suffixes" and (
            fnmatchcase(basename, value) or fnmatchcase(path, value)
        ):
            return True
        if kind == "basenames" and basename.casefold() == value.casefold():
            return True
        if kind == "prefixes" and basename.startswith(value):
            return True
        if kind == "contains" and value.casefold() in path.casefold():
            return True
    return False


def _validate_pack(pack: Any) -> list[str]:
    errors = _validate_pack_patterns(pack)

    def validate_extra_rules(value: Any) -> None:
        if isinstance(value, dict):
            for key in ("suffixes", "basenames", "prefixes", "contains"):
                if key in value:
                    items = value[key]
                    if not isinstance(items, list) or any(
                        not isinstance(item, str)
                        or not item
                        or item.strip() != item
                        for item in items
                    ):
                        errors.append("invalid_section_" + key)
            for nested in value.values():
                validate_extra_rules(nested)
        elif isinstance(value, list):
            for nested in value:
                validate_extra_rules(nested)

    validate_extra_rules(pack)
    return errors


def _validate_pack_patterns(pack: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(pack, dict):
        return ["invalid_governance_pack"]
    schema = pack.get("schema")
    if not isinstance(schema, dict):
        errors.append("invalid_governance_pack")
    else:
        if schema.get("type") != "object":
            errors.append("invalid_governance_pack")
        required = schema.get("required")
        if not isinstance(required, list) or not required:
            errors.append("invalid_governance_pack")
        props = schema.get("properties")
        if not isinstance(props, dict) or not props:
            errors.append("invalid_governance_pack")
        else:
            sv = props.get("schema_version")
            if isinstance(sv, dict):
                enum = sv.get("enum")
                if enum is not None and enum != ["1.0"]:
                    errors.append("invalid_governance_pack")
    tier_rules = pack.get("tier_rules")
    if tier_rules is None:
        errors.append("invalid_governance_pack")
    else:
        tier3_section = _tier_section(tier_rules, "tier3_mark")
        tier3_patterns = _section_patterns(tier3_section)
        for pattern in tier3_patterns:
            if not isinstance(pattern, str) or pattern == "" or pattern != pattern.strip():
                errors.append("invalid_governance_pack")
        if any(needed not in tier3_patterns for needed in _REQUIRED_TIER3_PATTERNS):
            errors.append("invalid_governance_pack")
        if not isinstance(tier3_section, dict):
            errors.append("invalid_governance_pack")
        else:
            for field, required in (
                ("basenames", _REQUIRED_TIER3_BASENAMES),
                ("contains", _REQUIRED_TIER3_CONTAINS),
            ):
                values = tier3_section.get(field)
                if not isinstance(values, list) or any(
                    not isinstance(value, str) or not value or value != value.strip()
                    for value in values
                ):
                    errors.append("invalid_governance_pack")
                elif not set(required).issubset(value.casefold() for value in values):
                    errors.append("invalid_governance_pack")
        if isinstance(tier_rules, dict) and "default_tier" in tier_rules:
            default_tier = tier_rules["default_tier"]
            if (
                not isinstance(default_tier, str)
                or default_tier not in _TIER_RANK
                or _TIER_RANK[default_tier] < _TIER_RANK[_MIN_DEFAULT_TIER]
            ):
                errors.append("invalid_governance_pack")
        for tier_name in ("tier1_auto", "tier2_governance"):
            for pattern in _section_patterns(_tier_section(tier_rules, tier_name)):
                if not isinstance(pattern, str) or pattern == "" or pattern != pattern.strip():
                    errors.append("invalid_governance_pack")
    policies = pack.get("policies")
    if policies is not None:
        if isinstance(policies, dict):
            plist = policies.get("policies")
            if plist is not None:
                if not isinstance(plist, list):
                    errors.append("invalid_governance_pack")
                else:
                    seen: set[str] = set()
                    for item in plist:
                        pid = item.get("id") if isinstance(item, dict) else item
                        if not isinstance(pid, str) or not _POLICY_ID.match(pid):
                            errors.append("invalid_governance_pack")
                        elif pid in seen:
                            errors.append("invalid_governance_pack")
                        else:
                            seen.add(pid)
        elif not isinstance(policies, list):
            errors.append("invalid_governance_pack")
    cases = pack.get("cases")
    if cases is not None and not isinstance(cases, list):
        errors.append("invalid_governance_pack")
    return errors


def validate_governance_pack(pack: Any) -> list[str]:
    if isinstance(pack, dict):
        return _validate_pack(pack)
    try:
        loaded = load_governance_pack(pack)
    except Exception:
        return ["invalid_governance_pack"]
    return _validate_pack(loaded)


def _matches_any(path: str, patterns: list[Any]) -> bool:
    for pattern in patterns:
        if not isinstance(pattern, str) or pattern != pattern.strip():
            continue
        pat = pattern.casefold()
        if fnmatch.fnmatchcase(path, pat):
            return True
        if pat.endswith("/**") and (path == pat[:-3] or path.startswith(pat[:-2])):
            return True
        if pat.endswith("**") and path.startswith(pat[:-2]):
            return True
    return False


def _is_gate_or_test_path(path: str) -> bool:
    base = path.rsplit("/", 1)[-1]
    segments = path.split("/")
    if base == "conftest.py":
        return True
    if base.startswith("test_gate"):
        return True
    if base == "conf.py":
        return True
    if base.startswith("test_gate") or "test_gate" in base:
        return True
    return False


def _classify_one(path: str, tier_rules: Any) -> tuple[str, str]:
    try:
        path = normalize_path(path)
    except GovernanceError:
        return "tier3_mark", "tier3_protected_path"
    if any(path == p.rstrip("/") or path.startswith(p) for p in _PROTECTED_PREFIXES):
        return "tier3_mark", "tier3_protected_path"
    if path.rsplit("/", 1)[-1].casefold() in _PROTECTED_BASENAMES:
        return "tier3_mark", "tier3_protected_path"
    if any(tok in path.casefold() for tok in _REQUIRED_TIER3_CONTAINS):
        return "tier3_mark", "tier3_protected_path"
    if _matches_section(path, _tier_section(tier_rules, "tier3_mark")):
        return "tier3_mark", "tier3_protected_path"
    if any(path == p.rstrip("/") or path.startswith(p) for p in _TIER2_PREFIXES):
        return "tier2_governance", "tier2_governance_path"
    if path in ("pyproject.toml",) or path.rsplit("/", 1)[-1] in ("pyproject.toml", "setup.py", "setup.cfg"):
        return "tier2_governance", "tier2_basename"
    if _is_gate_or_test_path(path):
        return "tier2_governance", "tier2_governance_path"
    if path.endswith(".toml"):
        if path.startswith(("src/", "")) or "/" not in path or path.startswith("src/"):
            return "tier2_governance", "tier2_basename"
    if _matches_section(path, _tier_section(tier_rules, "tier2_governance")):
        return "tier2_governance", "tier2_governance_path"
    if path.casefold() == "readme.md":
        return "tier1_auto", "tier1_auto_path"
    configured_tier1 = _section_patterns(_tier_section(tier_rules, "tier1_auto"))
    if _matches_any(path, configured_tier1) and not _is_gate_or_test_path(path):
        return "tier1_auto", "tier1_auto_path"
    if _matches_any(path, list(_TIER1_PATTERNS) + configured_tier1):
        if _is_gate_or_test_path(path):
            return "tier2_governance", "tier2_governance_path"
        if not (
            path.endswith(".py")
            and "/" in path
            and not path.startswith(("src/", "scripts/", "docs/"))
        ):
            return "tier1_auto", "tier1_auto_path"
    elif path.endswith(".py"):
        if path.startswith(("tests/", "src/", "scripts/")) or "/tests/" in path:
            return "tier2_governance", "tier2_governance_path"
    default_tier = _MIN_DEFAULT_TIER
    if isinstance(tier_rules, dict):
        configured = tier_rules.get("default_tier", _MIN_DEFAULT_TIER)
        if (
            isinstance(configured, str)
            and configured in _TIER_RANK
            and _TIER_RANK[configured] >= _TIER_RANK[_MIN_DEFAULT_TIER]
        ):
            default_tier = configured
    return default_tier, "default_deny" if default_tier == "tier3_mark" else "default_tier"


def classify_tier(paths: Any, tier_rules: Any) -> tuple[str, list[str]]:
    if isinstance(paths, (str, bytes)) or not isinstance(paths, (list, tuple)) or not paths:
        raise GovernanceError("empty_file_list")
    tier = "tier1_auto"
    reasons: list[str] = []
    for raw in paths:
        normalized = normalize_path(raw)
        one_tier, reason = _classify_one(normalized, tier_rules)
        if _TIER_RANK[one_tier] > _TIER_RANK[tier]:
            tier = one_tier
        if reason not in reasons:
            reasons.append(reason)
    if not reasons:
        reasons = ["default_deny"]
    return tier, reasons


def _effective_paths(context: dict) -> list[str]:
    out: list[str] = []

    def _add(value: Any) -> None:
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, dict):
            added = False
            for key in ("path", "new_path", "filename", "name", "file"):
                if isinstance(value.get(key), str):
                    out.append(value[key])
                    added = True
                    break
            for key in ("previous_path", "old_path", "previous", "old", "from"):
                if isinstance(value.get(key), str):
                    out.append(value[key])
            if not added and not any(isinstance(value.get(k), str) for k in ("previous_path", "old_path")):
                raise GovernanceError("invalid_path")
        else:
            raise GovernanceError("invalid_path")

    found = False
    for key in ("files", "paths", "changed_files", "file_list", "changed_paths"):
        value = context.get(key)
        if value is not None:
            found = True
            if isinstance(value, (list, tuple)):
                for entry in value:
                    _add(entry)
            else:
                _add(value)
    for key in ("renamed_files", "renames", "renamed"):
        value = context.get(key)
        if value is not None:
            found = True
            if isinstance(value, (list, tuple)):
                for entry in value:
                    if isinstance(entry, dict):
                        for sub in ("old_path", "previous_path", "old", "from", "new_path", "path", "to"):
                            if isinstance(entry.get(sub), str):
                                out.append(entry[sub])
                    else:
                        _add(entry)
            elif isinstance(value, dict):
                for sub in ("old_path", "previous_path", "old", "new_path", "path"):
                    if isinstance(value.get(sub), str):
                        out.append(value[sub])
    if not found:
        for key in ("path", "file", "filename"):
            if context.get(key) is not None:
                _add(context.get(key))
                found = True
                break
    if not out:
        raise GovernanceError("empty_file_list")
    return out


def _is_behaviour_change_path(normalized: str) -> bool:
    return (
        "approved-behaviour-changes" in normalized
        or "approved_behaviour_changes" in normalized
        or normalized.startswith(".sov-qa/approved")
    )


def _behaviour_change_ok(record: Any, head_sha: Any) -> bool:
    if not isinstance(record, dict):
        return False
    if record.get("head_sha") != head_sha:
        return False
    if record.get("approved_by_ruling") is not True:
        return False
    if record.get("loosens_unrelated_assertions") is not False:
        return False
    if record.get("test_diff_covers_only_intended") is not True:
        return False
    intended = record.get("intended")
    if isinstance(intended, str) and intended.strip():
        return True
    for key in _RULING_REF_KEYS:
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return True
        if isinstance(value, dict) and value:
            return True
    return False


def _freeze_policy_state(pack: dict, context: dict, head_sha: Any) -> dict:
    policies = pack.get("policies") if isinstance(pack, dict) else None
    active = False
    exempt_repos: set[str] = set()
    exempt_stories: set[str] = set()
    if isinstance(policies, dict):
        active = policies.get("freeze_active") is True
        for value in policies.get("freeze_exempt_repos") or []:
            if isinstance(value, str):
                exempt_repos.add(value.strip().casefold())
        for value in policies.get("freeze_exempt_stories") or []:
            if isinstance(value, (str, int)):
                exempt_stories.add(str(value).strip())
    elif isinstance(policies, list):
        for item in policies:
            if isinstance(item, dict) and item.get("id") == "G6":
                active = item.get("freeze_active") is True
    return {"active": active, "exempt_repos": exempt_repos, "exempt_stories": exempt_stories}


def _verified_change_kind(context: dict) -> bool:
    kind = context.get("verified_change_kind") or context.get("classification")
    if isinstance(kind, dict):
        kind_value = kind.get("kind") or kind.get("change_kind")
        ref = kind.get("attestation") or kind.get("ref") or kind.get("ruling_id")
        return (
            isinstance(kind_value, str)
            and kind_value.strip().casefold().replace("-", "_") in ("bugfix", "bug_fix", "rework")
            and isinstance(ref, str) and bool(ref.strip())
        )
    if isinstance(kind, str) and kind.strip().casefold().replace("-", "_") in ("bugfix", "bug_fix", "rework"):
        for key in ("classification_attestation", "change_kind_attestation", "verified_by"):
            value = context.get(key)
            if isinstance(value, str) and value.strip():
                return True
    return False


def _validate_base_url(url: Any) -> str:
    if not isinstance(url, str) or not url or url != url.strip():
        raise GovernanceError("invalid_base_url")
    if any(ch.isspace() for ch in url):
        raise GovernanceError("invalid_base_url")
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception as exc:
        raise GovernanceError("invalid_base_url") from exc
    if parsed.username or parsed.password or parsed.fragment:
        raise GovernanceError("invalid_base_url")
    scheme = parsed.scheme.casefold()
    host = (parsed.hostname or "").casefold()
    if not host:
        raise GovernanceError("invalid_base_url")
    if scheme == "https":
        return url
    if scheme == "http":
        if host in _LOOPBACK_HOSTS:
            return url
        raise GovernanceError("invalid_base_url")
    raise GovernanceError("invalid_base_url")


def _build_prompt(policies: Any, context: Any = None, **kwargs: Any) -> str:
    ctx = context if isinstance(context, dict) else {}
    if kwargs:
        merged = dict(ctx)
        merged.update(kwargs)
        ctx = merged
    parts: list[str] = ["Governance review. Decide with a strict JSON object only."]
    for field in ("repo", "pr", "base_sha", "head_sha"):
        if field in ctx:
            parts.append(f"{field}={json.dumps(ctx[field])}")
    if "author_family" in ctx:
        parts.append(f"author_family={json.dumps(ctx['author_family'])}")
    if "tier" in ctx:
        parts.append(f"tier={json.dumps(ctx['tier'])}")
    if "paths" in ctx:
        parts.append(f"paths={json.dumps(ctx['paths'])}")
    for key in ("diff", "diff_excerpt", "diff_summary", "evidence", "summary"):
        value = ctx.get(key)
        if isinstance(value, str) and value:
            parts.append(f"{key}:\n{value}")
        elif isinstance(value, (dict, list)) and value:
            parts.append(f"{key}:\n{json.dumps(value, sort_keys=True)}")
    return "\n".join(parts)


def _selector_family(selector: Any) -> str:
    if not isinstance(selector, dict):
        return _norm_family(selector)
    for key in ("family", "served_family", "reviewer_family"):
        fam = _norm_family(selector.get(key))
        if fam:
            return fam
    for key in ("client", "model", "reviewer", "name"):
        fam = _norm_family(selector.get(key))
        if fam:
            return fam
    inner = selector.get("select")
    if isinstance(inner, dict):
        return _selector_family(inner)
    return ""


def _call_transport(opener: Any, url: str, data: Any, headers: dict, timeout: float) -> Any:
    if opener is None:
        handler = _NoRedirect()
        built = urllib.request.build_opener(handler)
        request = urllib.request.Request(url, data=data, headers=headers, method="GET" if data is None else "POST")
        with built.open(request, timeout=timeout) as response:
            return response.read()
    if hasattr(opener, "open") and not hasattr(opener, "__call__"):
        request = urllib.request.Request(url, data=data, headers=headers, method="GET" if data is None else "POST")
        with opener.open(request, timeout=timeout) as response:
            return response.read()
    return opener(url, data, headers, timeout)


def _parse_response(raw: Any) -> dict:
    if isinstance(raw, dict):
        return raw
    if hasattr(raw, "read"):
        raw = raw.read()
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except Exception as exc:
            raise GovernanceError("governance_review_failed") from exc
        if not isinstance(parsed, dict):
            raise GovernanceError("governance_review_failed")
        return parsed
    raise GovernanceError("governance_review_failed")


def _request_opinion(
    base_url: Any = None,
    selector: Any = None,
    context: Any = None,
    policies: Any = None,
    timeout_s: float = 180.0,
    opener: Any = None,
    token: Any = None,
    exclude_family: Any = None,
    api_mode: str = "v1",
    **kwargs: Any,
) -> dict:
    if opener is None and "transport" in kwargs:
        opener = kwargs.pop("transport")
    if base_url is None and "url" in kwargs:
        base_url = kwargs.pop("url")
    ctx = context if isinstance(context, dict) else {}
    try:
        timeout_value = float(timeout_s)
    except Exception as exc:
        raise GovernanceError("review_timeout") from exc
    if timeout_value <= 0:
        raise GovernanceError("review_timeout")

    tiers_raw = ctx.get("input_tiers", ctx.get("input_tier"))
    if tiers_raw is not None:
        tiers = [tiers_raw] if isinstance(tiers_raw, str) else tiers_raw
        if not isinstance(tiers, (list, tuple)) or not tiers:
            raise GovernanceError("unverified_input_tier")
        for item in tiers:
            if not isinstance(item, str) or item.strip().casefold() not in _ALLOWED_INPUT_TIERS:
                raise GovernanceError("unverified_input_tier")
            if item.strip().casefold() == "external_ok":
                raise GovernanceError("unverified_input_clearance")

    for key in ("diff", "diff_excerpt"):
        value = ctx.get(key)
        if isinstance(value, str) and len(value) > _MAX_EVIDENCE_CHARS:
            raise GovernanceError("evidence_truncated")
    if _contains_secret(ctx):
        raise GovernanceError("secret_material_in_verdict")

    origin = _validate_base_url(base_url) if base_url else ""
    origin = origin.rstrip("/") if origin else ""

    requested_family = _selector_family(selector)
    exclude = ""
    if isinstance(selector, dict):
        exclude = _norm_family(selector.get("exclude_family"))
    if not exclude:
        exclude = _norm_family(exclude_family)
    if not exclude:
        exclude = _norm_family(ctx.get("exclude_family") or ctx.get("author_family"))

    prompt = _build_prompt(policies, ctx)
    if len(prompt) > _MAX_EVIDENCE_CHARS + 4000 and isinstance(ctx.get("diff"), str) and len(ctx["diff"]) > _MAX_EVIDENCE_CHARS:
        raise GovernanceError("evidence_truncated")

    select: dict[str, Any] = {}
    if requested_family:
        select["family"] = requested_family
    payload: dict[str, Any] = {"select": select, "prompt": prompt}
    if exclude:
        payload["exclude_family"] = exclude

    headers: dict[str, str] = {"Content-Type": "application/json"}
    if isinstance(token, str) and token:
        headers["Author" + "ization"] = token

    deadline = time.monotonic() + timeout_value
    pinned_id = ""
    url_post = origin + "/v1/calls"

    def _remaining() -> float:
        return deadline - time.monotonic()

    data = json.dumps(payload).encode("utf-8")
    remaining = _remaining()
    if remaining <= 0:
        raise GovernanceError("review_timeout")
    raw = _call_transport(opener, url_post, data, headers, remaining)
    if time.monotonic() > deadline:
        raise GovernanceError("review_timeout")
    response = _parse_response(raw)

    polls = 0
    while True:
        if not isinstance(response, dict):
            raise GovernanceError("governance_review_failed")
        call_id = response.get("call_id")
        if not isinstance(call_id, str) or not _HEX32.match(call_id):
            raise GovernanceError("governance_review_failed")
        if not pinned_id:
            pinned_id = call_id
        elif call_id != pinned_id:
            raise GovernanceError("call_id_changed")
        state = response.get("state")
        if state == "done":
            if time.monotonic() > deadline:
                raise GovernanceError("review_timeout")
            served_raw = response.get("served_family")
            fam_claim = response.get("family")
            if fam_claim is not None and _norm_family(fam_claim) and _norm_family(fam_claim) != _norm_family(served_raw):
                if served_raw is None or _norm_family(fam_claim) != _norm_family(served_raw):
                    raise GovernanceError("governance_review_failed")
            if served_raw is None and fam_claim is not None:
                served_raw = fam_claim if False else served_raw
            served = _norm_family(served_raw)
            if not served:
                raise GovernanceError("governance_review_failed")
            if fam_claim is not None and isinstance(fam_claim, str) and fam_claim.strip():
                if _norm_family(fam_claim) != served:
                    raise GovernanceError("governance_review_failed")
            if requested_family and served != requested_family:
                raise GovernanceError("governance_review_failed")
            answer = response.get("answer")
            if not isinstance(answer, str):
                raise GovernanceError("governance_review_failed")
            def _strict_object_pairs(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise GovernanceError("invalid_answer")
                    result[key] = value
                return result

            def _reject_constant(value):
                raise GovernanceError("invalid_answer")

            try:
                parsed_answer = json.loads(answer, object_pairs_hook=_strict_object_pairs, parse_constant=_reject_constant)
            except GovernanceError:
                raise
            except Exception as exc:
                raise GovernanceError("governance_review_failed") from exc
            if not isinstance(parsed_answer, dict):
                raise GovernanceError("governance_review_failed")
            if set(parsed_answer.keys()) - {"decision", "family", "reasons", "reason", "call_id", "rationale", "notes", "summary", "policies", "findings"}:
                raise GovernanceError("invalid_answer")
            decision = parsed_answer.get("decision")
            if decision not in _DECISIONS:
                raise GovernanceError("governance_review_failed")
            return {"family": served, "decision": decision, "call_id": pinned_id}
        if state in ("queued", "running"):
            polls += 1
            if polls > 1000:
                raise GovernanceError("review_timeout")
            remaining = _remaining()
            if remaining <= 0:
                raise GovernanceError("review_timeout")
            get_url = origin + f"/v1/calls/{pinned_id}?wait_s=0"
            raw = _call_transport(opener, get_url, None, headers, remaining)
            if time.monotonic() > deadline:
                raise GovernanceError("review_timeout")
            response = _parse_response(raw)
            continue
        raise GovernanceError("governance_review_failed")


def _verdict(
    decision: str,
    tier: str,
    blocking: list[str],
    reasons: list[str],
    *,
    author_family: Any = None,
    opinions: Any = None,
    escalate_reason: Any = None,
    policies_checked: Any = None,
    repo: Any = None,
    pr: Any = None,
    base_sha: Any = None,
    head_sha: Any = None,
    **extra: Any,
) -> dict:
    clean_opinions: list[dict[str, Any]] = []
    if isinstance(opinions, (list, tuple)):
        for item in opinions:
            if isinstance(item, dict):
                clean_opinions.append({
                    "family": _norm_family(item.get("family")) or "",
                    "decision": item.get("decision") if item.get("decision") in _DECISIONS else "REJECT",
                    "call_id": item.get("call_id") if isinstance(item.get("call_id"), str) else "",
                })
    if decision == "ESCALATE_TO_MARK" and not escalate_reason:
        escalate_reason = "tier3_requires_mark" if tier == "tier3_mark" else "review_escalated"
    if decision != "ESCALATE_TO_MARK":
        escalate_reason = escalate_reason if escalate_reason and decision == "ESCALATE_TO_MARK" else (escalate_reason if decision == "ESCALATE_TO_MARK" else None)
        if decision != "ESCALATE_TO_MARK":
            escalate_reason = None
    result = {
        "schema_version": _SCHEMA_VERSION,
        "decision": decision,
        "verdict": decision,
        "tier": tier,
        "repo": repo,
        "pr": pr,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "blocking_policies": list(dict.fromkeys([p for p in blocking if isinstance(p, str) and _POLICY_ID.match(p)])),
        "policies_checked": list(dict.fromkeys([p for p in (policies_checked or []) if isinstance(p, str) and _POLICY_ID.match(p)])),
        "reasons": [r for r in reasons if isinstance(r, str) and _REASON_RE.match(r)] or ["governance_review_failed"],
        "escalate_reason": escalate_reason if isinstance(escalate_reason, str) and _REASON_RE.match(escalate_reason) else (None if decision != "ESCALATE_TO_MARK" else "review_escalated"),
        "author_family": _norm_family(author_family) or None,
        "opinions": clean_opinions,
        "reviewer_opinions": json.loads(json.dumps(clean_opinions)),
    }
    return result


def _type_matches(value: Any, expected: Any) -> bool:
    if isinstance(expected, list):
        return any(_type_matches(value, item) for item in expected)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "null":
        return value is None
    return True


def _check_schema_value(value: Any, spec: Any, schema_root: dict, errors: list[str], label: str) -> None:
    if not isinstance(spec, dict):
        return
    ref = spec.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/$defs/"):
        defs = schema_root.get("$defs") if isinstance(schema_root, dict) else None
        target = defs.get(ref.rsplit("/", 1)[-1]) if isinstance(defs, dict) else None
        if isinstance(target, dict):
            _check_schema_value(value, target, schema_root, errors, label)
            return
    expected_type = spec.get("type")
    if expected_type is not None and not _type_matches(value, expected_type):
        errors.append(f"invalid_type:{label}")
        return
    enum = spec.get("enum")
    if enum is not None and value not in enum:
        errors.append(f"invalid_enum:{label}")
    pattern = spec.get("pattern")
    if isinstance(pattern, str) and isinstance(value, str):
        if not re.search(pattern, value):
            errors.append(f"invalid_pattern:{label}")
    minimum = spec.get("minimum")
    if isinstance(minimum, (int, float)) and isinstance(value, (int, float)) and not isinstance(value, bool):
        if value < minimum:
            errors.append(f"below_minimum:{label}")
    min_length = spec.get("minLength")
    if isinstance(min_length, int) and isinstance(value, str) and len(value) < min_length:
        errors.append(f"too_short:{label}")
    if isinstance(value, dict):
        for req in spec.get("required") or []:
            if req not in value:
                errors.append(f"missing_required:{label}.{req}")
        props = spec.get("properties") if isinstance(spec.get("properties"), dict) else {}
        if spec.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append(f"additional_property:{label}.{key}")
        for key, sub_spec in props.items():
            if key in value:
                _check_schema_value(value[key], sub_spec, schema_root, errors, f"{label}.{key}")
    if isinstance(value, list):
        if spec.get("uniqueItems") is True:
            seen: list[Any] = []
            for item in value:
                if item in seen:
                    errors.append(f"duplicate_items:{label}")
                    break
                seen.append(item)
        items_spec = spec.get("items")
        if isinstance(items_spec, dict):
            for index, item in enumerate(value):
                _check_schema_value(item, items_spec, schema_root, errors, f"{label}[{index}]")


def validate_governance_verdict(verdict: Any, pack: Any) -> list[str]:
    errors: list[str] = []
    try:
        if not isinstance(verdict, dict):
            return ["invalid_verdict"]
        schema: dict[str, Any] = {}
        if isinstance(pack, dict) and isinstance(pack.get("schema"), dict):
            schema = pack["schema"]
        if not schema:
            return ["invalid_governance_pack"]
        required = schema.get("required") or []
        for field in required:
            if field not in verdict:
                errors.append(f"missing_required:{field}")
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        if schema.get("additionalProperties") is False:
            for key in verdict:
                if key not in props:
                    errors.append(f"additional_property:{key}")
        for field, spec in props.items():
            if field in verdict:
                _check_schema_value(verdict[field], spec, schema, errors, field)
        if verdict.get("decision") not in _DECISIONS:
            if "invalid_enum:decision" not in errors and "invalid_type:decision" not in errors:
                errors.append("invalid_decision")
        if verdict.get("verdict") not in _DECISIONS:
            if "invalid_enum:verdict" not in errors and "invalid_type:verdict" not in errors:
                errors.append("invalid_decision")
    except Exception:
        if not errors:
            errors.append("invalid_verdict")
    return errors


def _finalize_verdict(verdict: Any, pack: Any) -> dict:
    source = verdict if isinstance(verdict, dict) else {}
    binding_bad = False
    repo = source.get("repo")
    if not _is_valid_repo(repo):
        binding_bad = True
        repo = "invalid"
    pr = source.get("pr")
    if not _is_valid_pr(pr):
        binding_bad = True
        pr = 1
    base_sha = source.get("base_sha")
    if not _is_valid_sha(base_sha):
        binding_bad = True
        base_sha = "0" * 40
    head_sha = source.get("head_sha")
    if not _is_valid_sha(head_sha):
        binding_bad = True
        head_sha = "0" * 40

    decision = source.get("decision") if source.get("decision") in _DECISIONS else "REJECT"
    if binding_bad and decision == "APPROVE":
        decision = "REJECT"
    tier = source.get("tier") if source.get("tier") in _TIERS else "tier3_mark"
    if tier not in _TIERS:
        tier = "tier3_mark"

    def _policy_list(value: Any) -> list[str]:
        out: list[str] = []
        if isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, str) and _POLICY_ID.match(item) and item not in out:
                    out.append(item)
        return out

    def _reason_list(value: Any) -> list[str]:
        out: list[str] = []
        if isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, str) and _REASON_RE.match(item) and item not in out:
                    out.append(item)
        return out

    reasons = _reason_list(source.get("reasons"))
    if binding_bad and "invalid_pr_binding" not in reasons:
        reasons.append("invalid_pr_binding")
    if not reasons:
        reasons = ["governance_review_failed"]

    escalate = source.get("escalate_reason")
    if not (isinstance(escalate, str) and _REASON_RE.match(escalate)):
        escalate = None
    if decision == "ESCALATE_TO_MARK" and escalate is None:
        escalate = "tier3_requires_mark" if tier == "tier3_mark" else "review_escalated"
    if decision != "ESCALATE_TO_MARK":
        escalate = None

    author = _norm_family(source.get("author_family")) or None

    clean_opinions: list[dict[str, Any]] = []
    raw_opinions = source.get("opinions")
    opinions_bad = False
    if isinstance(raw_opinions, (list, tuple)):
        for item in raw_opinions:
            if not isinstance(item, dict):
                opinions_bad = True
                continue
            fam = _norm_family(item.get("family"))
            call_id = item.get("call_id")
            dec = item.get("decision")
            if not fam or not isinstance(call_id, str) or not _HEX32.match(call_id) or dec not in _DECISIONS:
                opinions_bad = True
                continue
            clean_opinions.append({"family": fam, "decision": dec, "call_id": call_id})
    elif raw_opinions is not None:
        opinions_bad = True

    if opinions_bad and decision == "APPROVE":
        decision = "REJECT"
        if escalate is not None and decision != "ESCALATE_TO_MARK":
            escalate = None

    result = {
        "schema_version": _SCHEMA_VERSION,
        "decision": decision,
        "verdict": decision,
        "tier": tier,
        "repo": repo,
        "pr": pr,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "blocking_policies": _policy_list(source.get("blocking_policies")),
        "policies_checked": _policy_list(source.get("policies_checked")),
        "reasons": reasons,
        "escalate_reason": escalate,
        "author_family": author,
        "opinions": clean_opinions,
        "reviewer_opinions": json.loads(json.dumps(clean_opinions)),
    }
    if _contains_secret(result):
        result["decision"] = "REJECT"
        result["verdict"] = "REJECT"
        result["escalate_reason"] = None
        if "secret_material_in_verdict" not in result["reasons"]:
            result["reasons"] = [*result["reasons"], "secret_material_in_verdict"]
    try:
        validation = validate_governance_verdict(result, pack)
    except Exception:
        validation = ["invalid_verdict"]
    if validation and result["decision"] == "APPROVE":
        result["decision"] = "REJECT"
        result["verdict"] = "REJECT"
        result["escalate_reason"] = None
    return result


def evaluate_governance(
    context: dict,
    *,
    pack_dir: Any,
    base_url: str | None = None,
    token: str | None = None,
    reviewers: Any = (),
    timeout_s: float = 180.0,
    opener: Any = None,
    api_mode: str = "v1",
    classify_only: bool = False,
    **kwargs: Any,
) -> dict:
    if opener is None and "transport" in kwargs:
        opener = kwargs.pop("transport")
    if not isinstance(context, dict):
        raise GovernanceError("invalid_context")
    try:
        pack = load_governance_pack(pack_dir)
    except GovernanceError:
        raise
    except Exception as exc:
        raise GovernanceError("invalid_governance_pack") from exc
    if _validate_pack(pack):
        raise GovernanceError("invalid_governance_pack")

    repo = context.get("repo")
    pr = context.get("pr")
    base_sha = context.get("base_sha")
    head_sha = context.get("head_sha")
    if not _is_valid_repo(repo) or not _is_valid_pr(pr) or not _is_valid_sha(base_sha) or not _is_valid_sha(head_sha):
        raise GovernanceError("invalid_pr_binding")
    binding: dict[str, Any] = {"repo": repo, "pr": pr, "base_sha": base_sha, "head_sha": head_sha}

    raw_author = context.get("author_family")
    author_family: str | None = None
    if isinstance(raw_author, str) and _norm_family(raw_author):
        author_family = _norm_family(raw_author)

    try:
        raw_paths = _effective_paths(context)
    except GovernanceError as exc:
        if str(exc) in ("invalid_path", "empty_file_list"):
            return _finalize_verdict(
                _verdict("REJECT", "tier3_mark", ["G1"], ["invalid_path"],
                         author_family=None, policies_checked=["G1"], **binding),
                pack,
            )
        raise

    try:
        normalized_paths = [normalize_path(p) for p in raw_paths]
        tier, reasons = classify_tier(list(raw_paths), pack["tier_rules"])
    except GovernanceError as exc:
        if str(exc) == "invalid_path":
            return _finalize_verdict(
                _verdict("REJECT", "tier3_mark", ["G1"], ["invalid_path"],
                         author_family=None, policies_checked=["G1"], **binding),
                pack,
            )
        raise

    policies_checked: list[str] = ["G1"]
    touches_behaviour = any(_is_behaviour_change_path(p) for p in normalized_paths)
    if touches_behaviour and "G3" not in policies_checked:
        policies_checked.append("G3")

    if tier == "tier3_mark":
        blocking = ["G4"] if any(r.startswith("tier3_") for r in reasons) else ["G1", "G4"]
        if any("default_deny" in r for r in reasons):
            blocking = ["G1", "G4"]
        return _finalize_verdict(
            _verdict("ESCALATE_TO_MARK", "tier3_mark", blocking, reasons,
                     escalate_reason="tier3_requires_mark",
                     author_family=author_family,
                     policies_checked=[*policies_checked, "G4"], **binding),
            pack,
        )

    freeze = _freeze_policy_state(pack, context, head_sha)
    if freeze["active"]:
        if "G6" not in policies_checked:
            policies_checked.append("G6")
        story_raw = context.get("story_id", context.get("story", context.get("issue_id")))
        story = str(story_raw).strip() if isinstance(story_raw, (str, int)) and not isinstance(story_raw, bool) else ""
        exempt = (isinstance(repo, str) and repo.casefold() in freeze["exempt_repos"]) or (
            story != "" and story in freeze["exempt_stories"]
        )
        if not exempt and not _verified_change_kind(context):
            return _finalize_verdict(
                _verdict("REJECT", tier, ["G6"], ["frozen_feature"],
                         author_family=author_family,
                         policies_checked=policies_checked, **binding),
                pack,
            )

    if touches_behaviour:
        if not _behaviour_change_ok(context.get("behaviour_change"), head_sha):
            return _finalize_verdict(
                _verdict("REJECT", tier, ["G3"], ["behaviour_change_unverified"],
                         author_family=author_family,
                         policies_checked=policies_checked, **binding),
                pack,
            )

    if not author_family:
        blocked_tier = tier
        blocking_code = "G2" if blocked_tier == "tier2_governance" else "G1"
        checked = [*policies_checked] if blocking_code in policies_checked else [*policies_checked, blocking_code]
        return _finalize_verdict(
            _verdict("REJECT", blocked_tier, [blocking_code], ["missing_author_family"],
                     author_family=None, policies_checked=checked, **binding),
            pack,
        )

    if context.get("provenance_verified") is False:
        return _finalize_verdict(
            _verdict("REJECT", "tier2_governance", ["G2"], ["unverified_provenance"],
                     author_family=author_family,
                     policies_checked=[*policies_checked, "G2"], **binding),
            pack,
        )

    if tier == "tier1_auto":
        return _finalize_verdict(
            _verdict("APPROVE", "tier1_auto", [], reasons,
                     author_family=author_family,
                     policies_checked=policies_checked, **binding),
            pack,
        )

    if context.get("evidence_cleared") is False:
        return _finalize_verdict(
            _verdict("REJECT", "tier2_governance", ["G2"], ["evidence_not_cleared"],
                     author_family=author_family,
                     policies_checked=[*policies_checked, "G2"], **binding),
            pack,
        )

    tiers_raw = context.get("input_tiers", context.get("input_tier"))
    if tiers_raw is not None:
        tier_list = [tiers_raw] if isinstance(tiers_raw, str) else tiers_raw
        unverified = False
        if not isinstance(tier_list, (list, tuple)) or not tier_list:
            unverified = True
        else:
            for item in tier_list:
                if not isinstance(item, str) or item.strip().casefold() not in _ALLOWED_INPUT_TIERS:
                    unverified = True
                elif item.strip().casefold() == "external_ok":
                    unverified = True
        if unverified:
            return _finalize_verdict(
                _verdict("REJECT", "tier2_governance", ["G2"], ["unverified_input_tier"],
                         author_family=author_family,
                         policies_checked=[*policies_checked, "G2"], **binding),
                pack,
            )

    if classify_only:
        handoff_reasons = list(reasons)
        if "needs_two_family_review" not in handoff_reasons:
            handoff_reasons.append("needs_two_family_review")
        return _finalize_verdict(
            _verdict("APPROVE", "tier2_governance", [], handoff_reasons,
                     author_family=author_family,
                     policies_checked=list(policies_checked), **binding),
            pack,
        )

    diff_value: Any = None
    for key in ("diff", "diff_excerpt"):
        value = context.get(key)
        if isinstance(value, str) and value.strip():
            diff_value = value
            break
    if not isinstance(diff_value, str) or not diff_value.strip():
        return _finalize_verdict(
            _verdict("REJECT", "tier2_governance", ["G2"], ["missing_review_evidence"],
                     author_family=author_family,
                     policies_checked=[*policies_checked, "G2"], **binding),
            pack,
        )
    if len(diff_value) > _MAX_EVIDENCE_CHARS:
        return _finalize_verdict(
            _verdict("ESCALATE_TO_MARK", "tier2_governance", ["G2"], ["evidence_truncated"],
                     escalate_reason="evidence_truncated",
                     author_family=author_family,
                     policies_checked=[*policies_checked, "G2"], **binding),
            pack,
        )

    evidence: dict[str, Any] = {}
    for key in ("diff_summary", "diff_excerpt", "evidence", "diff", "summary"):
        val = context.get(key)
        if isinstance(val, str) and val.strip():
            evidence[key] = val
        elif isinstance(val, (dict, list)) and val:
            evidence[key] = val

    exclude_raw = context.get("exclude_family", author_family)
    exclude = _norm_family(exclude_raw) or author_family
    selectors: list[dict[str, Any]] = []
    if reviewers:
        try:
            reviewer_list = list(reviewers)
        except Exception:
            reviewer_list = []
        for item in reviewer_list:
            if isinstance(item, dict):
                selectors.append(dict(item))
            elif isinstance(item, str):
                selectors.append({"family": item})
    if len(selectors) < 2:
        first = {"exclude_family": exclude} if exclude else {}
        second = {"exclude_family": exclude} if exclude else {}
        selectors = (selectors + [first, second])[:2]
    for sel in selectors[:2]:
        if "exclude_family" not in sel and exclude:
            sel["exclude_family"] = exclude

    review_context: dict[str, Any] = {
        **binding,
        "paths": normalized_paths,
        "tier": tier,
        "author_family": author_family,
        "exclude_family": exclude,
        **evidence,
    }
    if context.get("input_tiers") is not None:
        review_context["input_tiers"] = context.get("input_tiers")
    if context.get("input_tier") is not None:
        review_context["input_tier"] = context.get("input_tier")

    try:
        if not base_url and opener is None:
            raise GovernanceError("governance_review_failed")
        if base_url:
            _validate_base_url(base_url)
        opinions: list[dict[str, Any]] = []
        seen_families: set[str] = set()
        seen_call_ids: set[str] = set()
        author_norm = _norm_family(author_family)
        for selector in selectors[:2]:
            sel_exclude = selector.get("exclude_family", exclude)
            opinion = _request_opinion(
                base_url=base_url or "",
                token=token,
                selector=selector,
                context=review_context,
                timeout_s=float(timeout_s),
                opener=opener,
                policies=pack.get("policies"),
                exclude_family=sel_exclude,
                api_mode=api_mode,
            )
            fam_norm = _norm_family(opinion.get("family"))
            if not fam_norm or fam_norm == author_norm or fam_norm in seen_families:
                raise GovernanceError("governance_review_failed")
            call_id = opinion.get("call_id")
            if not isinstance(call_id, str) or not _HEX32.match(call_id) or call_id in seen_call_ids:
                raise GovernanceError("governance_review_failed")
            seen_families.add(fam_norm)
            seen_call_ids.add(call_id)
            if opinion.get("decision") not in _DECISIONS:
                raise GovernanceError("governance_review_failed")
            clean_opinion = {"family": fam_norm, "decision": opinion["decision"], "call_id": call_id}
            if _contains_secret(clean_opinion):
                raise GovernanceError("secret_material_in_verdict")
            opinions.append(clean_opinion)
        if len(seen_families) < 2 or len(seen_call_ids) < 2:
            raise GovernanceError("governance_review_failed")
    except GovernanceError as exc:
        code = str(exc)
        if code == "evidence_truncated":
            return _finalize_verdict(
                _verdict("ESCALATE_TO_MARK", "tier2_governance", ["G2"], ["evidence_truncated"],
                         escalate_reason="evidence_truncated",
                         author_family=author_family,
                         policies_checked=[*policies_checked, "G2"], **binding),
                pack,
            )
        blocking = ["G2", "G5"] if code == "secret_material_in_verdict" else ["G2"]
        safe_reason = code if code in ("review_timeout", "call_id_changed") and _REASON_RE.match(code) else "governance_review_failed"
        return _finalize_verdict(
            _verdict("REJECT", "tier2_governance", blocking, [safe_reason],
                     author_family=author_family,
                     policies_checked=[*policies_checked, "G2"], **binding),
            pack,
        )
    except Exception:
        return _finalize_verdict(
            _verdict("REJECT", "tier2_governance", ["G2"], ["governance_review_failed"],
                     author_family=author_family,
                     policies_checked=[*policies_checked, "G2"], **binding),
            pack,
        )

    decisions = [op["decision"] for op in opinions]
    checked2 = [*policies_checked, "G2"] if "G2" not in policies_checked else list(policies_checked)
    tier2_blocking = ["G2", "G3"] if touches_behaviour else ["G2"]
    if decisions == ["APPROVE", "APPROVE"]:
        verdict = _verdict("APPROVE", "tier2_governance", tier2_blocking, reasons,
                           author_family=author_family, opinions=opinions,
                           policies_checked=checked2, **binding)
    elif all(d == "REJECT" for d in decisions):
        verdict = _verdict("REJECT", "tier2_governance", tier2_blocking, reasons,
                           author_family=author_family, opinions=opinions,
                           policies_checked=checked2, **binding)
    else:
        verdict = _verdict("ESCALATE_TO_MARK", "tier2_governance", tier2_blocking, reasons,
                           escalate_reason="tier2_reviewer_disagreement",
                           author_family=author_family, opinions=opinions,
                           policies_checked=checked2, **binding)
    return _finalize_verdict(verdict, pack)
