"""Fail-closed review-pack and verdict validation using only the stdlib."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

VERDICTS = {"GO", "REWORK", "SKIP_UNVERIFIED", "FROZEN", "HOLD"}
CLASS_ORDER = [
    "gate", "security", "broker-core", "wiring",
    "product", "tests-only", "docs",
]
X_RULES = {
    "evidence.ci.run_head_sha must equal head_sha",
    "for class gate or security, reviewer.family must differ from reviewer.author_family",
}
_SCHEMA_KEYS = {
    "$schema", "$id", "$defs", "$ref", "title", "description", "default",
    "type", "properties", "required", "additionalProperties", "items",
    "enum", "const", "pattern", "minLength", "minimum", "allOf",
    "if", "then", "else", "not", "contains", "x-validator-rules",
}
_TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}


def _json_value(value: Any, depth: int = 0) -> bool:
    if depth > 64:
        return False
    if value is None or type(value) in (str, bool, int):
        return True
    if type(value) is float:
        return math.isfinite(value)
    if type(value) is list:
        return all(_json_value(item, depth + 1) for item in value)
    if type(value) is dict:
        return all(
            type(key) is str and _json_value(item, depth + 1)
            for key, item in value.items()
        )
    return False


def _pairs(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _constant(_: str) -> None:
    raise ValueError("non-finite JSON number")


def strict_json_loads(text: str) -> Any:
    """Reject duplicate keys, NaN, infinity, and excessive nesting."""
    try:
        value = json.loads(
            text, object_pairs_hook=_pairs, parse_constant=_constant
        )
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("invalid JSON") from exc
    if not _json_value(value):
        raise ValueError("invalid JSON value")
    return value


def load_review_pack(pack_dir: Path | str) -> dict:
    """Load the three required objects and all cases in filename order."""
    try:
        root = Path(pack_dir)
        if not root.is_dir() or not (root / "cases").is_dir():
            raise ValueError("missing review pack or cases directory")

        def read(path: Path) -> dict:
            if not path.is_file():
                raise ValueError(f"missing required file: {path.name}")
            value = strict_json_loads(path.read_text(encoding="utf-8"))
            if type(value) is not dict:
                raise ValueError(f"expected JSON object: {path.name}")
            return value

        pack = {
            "classes": read(root / "classes.json"),
            "evidence": read(root / "evidence.json"),
            "schema": read(root / "verdict.schema.json"),
            "cases": [
                read(path)
                for path in sorted((root / "cases").glob("*.json"))
            ],
        }
        return pack
    except (OSError, UnicodeError, TypeError, ValueError, RecursionError) as exc:
        raise ValueError("cannot load review pack") from exc


def valid_rule_ids(pack: dict) -> set[str]:
    try:
        bars = pack["classes"]["bars"]
        rules = pack["evidence"]["rules"]
        if type(bars) is not dict or type(rules) is not list:
            raise ValueError("invalid rule definitions")
        ids = set(bars)
        for rule in rules:
            if type(rule) is not dict:
                raise ValueError("invalid evidence rule")
            rule_id = rule["id"]
            if type(rule_id) is not str or not rule_id:
                raise ValueError("invalid evidence rule ID")
            ids.add(rule_id)
        if any(type(item) is not str or not item for item in ids):
            raise ValueError("invalid bar ID")
        return ids
    except (KeyError, TypeError) as exc:
        raise ValueError("invalid rule definitions") from exc


def _resolve(ref: str, root: dict) -> Any:
    if not ref.startswith("#/"):
        raise ValueError("only local JSON-pointer references are supported")
    node: Any = root
    for part in ref[2:].split("/"):
        if re.search(r"~(?![01])", part):
            raise ValueError("invalid JSON pointer")
        part = part.replace("~1", "/").replace("~0", "~")
        if type(node) is not dict or part not in node:
            raise ValueError("unresolved schema reference")
        node = node[part]
    return node


def _check_schema(schema: Any, root: dict, depth: int = 0) -> None:
    """Audit the supported schema dialect; unsupported keywords refuse."""
    if depth > 64:
        raise ValueError("recursive or excessively nested schema")
    if type(schema) is bool:
        return
    if type(schema) is not dict or set(schema) - _SCHEMA_KEYS:
        raise ValueError("unsupported or malformed schema")

    for key in ("$schema", "$id", "title", "description"):
        if key in schema and type(schema[key]) is not str:
            raise ValueError("malformed schema annotation")
    if "$schema" in schema and schema["$schema"] != (
        "https://json-schema.org/draft/2020-12/schema"
    ):
        raise ValueError("unsupported schema dialect")
    if "x-validator-rules" in schema:
        rules = schema["x-validator-rules"]
        if (
            type(rules) is not list
            or any(type(rule) is not str or rule not in X_RULES for rule in rules)
        ):
            raise ValueError("unsupported validator rule")

    if "type" in schema:
        kinds = schema["type"]
        kinds = kinds if type(kinds) is list else [kinds]
        if (
            not kinds
            or any(type(kind) is not str or kind not in _TYPES for kind in kinds)
            or len(set(kinds)) != len(kinds)
        ):
            raise ValueError("invalid schema type")
    if "required" in schema:
        required = schema["required"]
        if (
            type(required) is not list
            or any(type(key) is not str for key in required)
            or len(set(required)) != len(required)
        ):
            raise ValueError("invalid required list")
    if "enum" in schema:
        values = schema["enum"]
        if type(values) is not list or not values:
            raise ValueError("invalid enum")
        for index, value in enumerate(values):
            if any(_equal(value, previous) for previous in values[:index]):
                raise ValueError("duplicate enum value")
    if "pattern" in schema:
        if type(schema["pattern"]) is not str:
            raise ValueError("invalid pattern")
        re.compile(schema["pattern"])
    if "minLength" in schema:
        value = schema["minLength"]
        if type(value) is not int or value < 0:
            raise ValueError("invalid minLength")
    if "minimum" in schema:
        if type(schema["minimum"]) not in (int, float):
            raise ValueError("invalid minimum")

    for key in ("properties", "$defs"):
        if key in schema:
            if type(schema[key]) is not dict:
                raise ValueError("invalid schema mapping")
            for child in schema[key].values():
                _check_schema(child, root, depth + 1)
    for key in (
        "additionalProperties", "items", "if", "then", "else", "not", "contains"
    ):
        if key in schema:
            _check_schema(schema[key], root, depth + 1)
    if ("then" in schema or "else" in schema) and "if" not in schema:
        raise ValueError("conditional branch without if")
    if "allOf" in schema:
        if type(schema["allOf"]) is not list or not schema["allOf"]:
            raise ValueError("invalid allOf")
        for child in schema["allOf"]:
            _check_schema(child, root, depth + 1)
    if "$ref" in schema:
        if type(schema["$ref"]) is not str:
            raise ValueError("invalid reference")
        _check_schema(_resolve(schema["$ref"], root), root, depth + 1)


def _equal(left: Any, right: Any) -> bool:
    if type(left) is bool or type(right) is bool:
        return type(left) is type(right) and left == right
    if type(left) in (int, float) and type(right) in (int, float):
        return left == right
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(
            _equal(left[key], right[key]) for key in left
        )
    if type(left) is list:
        return len(left) == len(right) and all(
            _equal(a, b) for a, b in zip(left, right)
        )
    return left == right


def _is_type(value: Any, kind: str) -> bool:
    return {
        "object": type(value) is dict,
        "array": type(value) is list,
        "string": type(value) is str,
        "integer": type(value) is int,
        "number": type(value) in (int, float),
        "boolean": type(value) is bool,
        "null": value is None,
    }[kind]


def _schema_errors(
    value: Any, schema: Any, root: dict, path: str = "$", depth: int = 0
) -> list[str]:
    if depth > 128:
        return [f"{path}: validation depth exceeded"]
    if type(schema) is bool:
        return [] if schema else [f"{path}: forbidden"]
    errors: list[str] = []

    def child(item: Any, rule: Any, location: str = path) -> list[str]:
        return _schema_errors(item, rule, root, location, depth + 1)

    if "$ref" in schema:
        errors.extend(child(value, _resolve(schema["$ref"], root)))
    if "type" in schema:
        kinds = schema["type"]
        kinds = kinds if type(kinds) is list else [kinds]
        if not any(_is_type(value, kind) for kind in kinds):
            errors.append(f"{path}: invalid type")
    if "const" in schema and not _equal(value, schema["const"]):
        errors.append(f"{path}: incorrect constant")
    if "enum" in schema and not any(
        _equal(value, member) for member in schema["enum"]
    ):
        errors.append(f"{path}: outside enum")
    if type(value) is str:
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{path}: string too short")
        if "pattern" in schema:
            pattern = schema["pattern"]
            # Reject final-newline bypasses of Python's $ anchor.
            matched = re.search(pattern, value)
            if not matched or (
                pattern.endswith("$") and matched.end() != len(value)
            ):
                errors.append(f"{path}: pattern mismatch")
    if type(value) in (int, float) and "minimum" in schema:
        if value < schema["minimum"]:
            errors.append(f"{path}: below minimum")
    if type(value) is dict:
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}.{key}: required")
        properties = schema.get("properties", {})
        for key, item in value.items():
            if key in properties:
                errors.extend(child(item, properties[key], f"{path}.{key}"))
            elif "additionalProperties" in schema:
                errors.extend(child(
                    item, schema["additionalProperties"], f"{path}.{key}"
                ))
    if type(value) is list:
        if "items" in schema:
            for index, item in enumerate(value):
                errors.extend(child(item, schema["items"], f"{path}[{index}]"))
        if "contains" in schema and not any(
            not child(item, schema["contains"]) for item in value
        ):
            errors.append(f"{path}: required array member absent")
    for rule in schema.get("allOf", []):
        errors.extend(child(value, rule))
    if "not" in schema and not child(value, schema["not"]):
        errors.append(f"{path}: forbidden combination")
    if "if" in schema:
        branch = "then" if not child(value, schema["if"]) else "else"
        if branch in schema:
            errors.extend(child(value, schema[branch]))
    return errors


def _pack_errors(pack: Any) -> list[str]:
    try:
        if type(pack) is not dict or not _json_value(pack):
            raise ValueError("invalid pack object")
        classes = pack["classes"]
        order = classes["class_order"]
        definitions = classes["classes"]
        bars = classes["bars"]
        if (
            type(order) is not list
            or not order
            or any(type(name) is not str for name in order)
            or len(set(order)) != len(order)
            or type(definitions) is not dict
            or type(bars) is not dict
        ):
            raise ValueError("invalid class definitions")
        # Classification must not be weakened by reordering or dropping classes.
        if order != CLASS_ORDER:
            raise ValueError("unsupported class order")
        if any(name not in definitions for name in order):
            raise ValueError("undefined class")
        if any(type(text) is not str or not text for text in bars.values()):
            raise ValueError("invalid bar text")
        for name, definition in definitions.items():
            if name not in order or type(definition) is not dict:
                raise ValueError("invalid class")
            bar = definition["bar"]
            checklist = definition["checklist"]
            if (
                type(bar) is not list
                or any(type(item) is not str or item not in bars for item in bar)
                or type(checklist) is not list
                or any(type(item) is not str for item in checklist)
            ):
                raise ValueError("invalid class bar or checklist")
        ids = valid_rule_ids(pack)
        evidence_ids = []
        for rule in pack["evidence"]["rules"]:
            if type(rule.get("rule")) is not str or not rule["rule"]:
                raise ValueError("invalid evidence rule text")
            evidence_ids.append(rule["id"])
        if len(set(evidence_ids)) != len(evidence_ids):
            raise ValueError("duplicate evidence rule ID")
        if set(evidence_ids) & set(bars):
            raise ValueError("ambiguous rule ID")

        schema = pack["schema"]
        if type(schema) is not dict:
            raise ValueError("invalid verdict schema")
        _check_schema(schema, schema)
        cases = pack["cases"]
        if type(cases) is not list or not cases:
            raise ValueError("empty or invalid case collection")
        seen = set()
        errors = []
        for index, case in enumerate(cases):
            label = f"case[{index}]"
            if type(case) is not dict:
                errors.append(f"{label}: expected object")
                continue
            case_id = case.get("id")
            if type(case_id) is not str or not case_id.strip() or case_id in seen:
                errors.append(f"{label}: missing or duplicate ID")
            else:
                seen.add(case_id)
            if type(case.get("class")) is not str or case["class"] not in order:
                errors.append(f"{label}: invalid class")
            expected = case.get("expected")
            if type(expected) is not dict:
                errors.append(f"{label}: missing expected result")
                continue
            if (
                type(expected.get("verdict")) is not str
                or expected["verdict"] not in VERDICTS
            ):
                errors.append(f"{label}: invalid expected verdict")
            rules = expected.get("blocking_rules")
            if type(rules) is not list:
                errors.append(f"{label}: invalid blocking_rules")
            elif any(type(rule) is not str or rule not in ids for rule in rules):
                errors.append(f"{label}: unknown blocking rule")
        return errors
    except (KeyError, TypeError, ValueError, RecursionError, re.error, Warning):
        return ["invalid review pack structure or unsupported schema"]


def validate_review_pack(pack_dir: Path | str) -> list[str]:
    try:
        return _pack_errors(load_review_pack(pack_dir))
    except ValueError:
        return ["cannot load review pack"]


def _object(
    value: Any, allowed: set[str], required: set[str], path: str
) -> list[str]:
    if type(value) is not dict:
        return [f"{path}: expected object"]
    errors = []
    if set(value) - allowed:
        errors.append(f"{path}: unknown keys")
    if required - set(value):
        errors.append(f"{path}: missing required keys")
    return errors


def _text(value: Any, pattern: str | None = None) -> bool:
    return type(value) is str and (
        pattern is None or re.fullmatch(pattern, value) is not None
    )


def validate_verdict(verdict: dict, pack: dict) -> list[str]:
    """Enforce the supplied schema plus mandatory gate invariants."""
    pack_errors = _pack_errors(pack)
    if pack_errors:
        return pack_errors
    if type(verdict) is not dict or not _json_value(verdict):
        return ["verdict: expected a finite JSON object"]

    try:
        errors = _schema_errors(verdict, pack["schema"], pack["schema"])
        allowed = {
            "schema_version", "repo", "pr", "head_sha", "base_sha", "class",
            "verdict", "merged_by", "reviewer", "evidence", "findings", "scope",
        }
        errors.extend(_object(
            verdict, allowed,
            {"schema_version", "repo", "class", "verdict", "reviewer", "findings"},
            "verdict",
        ))
        if type(verdict.get("schema_version")) is not int or verdict["schema_version"] != 1:
            errors.append("schema_version: expected integer 1")
        repo = verdict.get("repo")
        if not _text(repo, r"[a-z0-9-]+"):
            errors.append("repo: invalid")
        category = verdict.get("class")
        outcome = verdict.get("verdict")
        scope = verdict.get("scope", "pr")
        if type(category) is not str or category not in pack["classes"]["class_order"]:
            errors.append("class: invalid")
        if type(outcome) is not str or outcome not in VERDICTS:
            errors.append("verdict: invalid outcome")
        if type(scope) is not str or scope not in {"pr", "post_merge"}:
            errors.append("scope: invalid")
        for key in ("head_sha", "base_sha"):
            if key in verdict and not _text(verdict[key], r"[0-9a-f]{40}"):
                errors.append(f"{key}: invalid")
        if "pr" in verdict and verdict["pr"] is not None:
            if type(verdict["pr"]) is not int or verdict["pr"] < 1:
                errors.append("pr: invalid")
        if "merged_by" in verdict and (
            type(verdict["merged_by"]) is not str
            or verdict["merged_by"] not in {"mark", "rm_on_helm_go", "auto_tier1"}
        ):
            errors.append("merged_by: invalid")

        reviewer = verdict.get("reviewer")
        errors.extend(_object(
            reviewer, {"family", "model", "call_id", "author_family"},
            {"family", "call_id", "author_family"}, "reviewer",
        ))
        if type(reviewer) is dict:
            family = reviewer.get("family")
            author = reviewer.get("author_family")
            if not _text(family) or not family.strip():
                errors.append("reviewer.family: required non-blank string")
            if not _text(author):
                errors.append("reviewer.author_family: expected string")
            if not _text(reviewer.get("call_id"), r"(?:[0-9a-f]{32})"):
                errors.append("reviewer.call_id: invalid")
            if "model" in reviewer and not _text(reviewer["model"]):
                errors.append("reviewer.model: invalid")
            authors = (
                {p.strip().casefold() for p in author.split(",") if p.strip()}
                if _text(author) else set()
            )
            if (category in ("gate", "security") or outcome == "GO") and not authors:
                errors.append("reviewer.author_family: required non-blank for GO, gate, or security")
            if (
                _text(family)
                and (category in ("gate", "security") or outcome == "GO")
                and family.strip().casefold() in authors
            ):
                errors.append("reviewer.family: same-family review prohibited")

        findings = verdict.get("findings")
        if type(findings) is not list:
            errors.append("findings: expected array")
            findings = []
        ids = valid_rule_ids(pack)
        good_findings = []
        for index, finding in enumerate(findings):
            location = f"findings[{index}]"
            errors.extend(_object(
                finding,
                {"id", "blocking", "rule", "where", "what", "fix", "follow_up", "waits_on"},
                {"id", "blocking", "rule", "where", "what", "fix"},
                location,
            ))
            if type(finding) is not dict:
                continue
            good_findings.append(finding)
            if type(finding.get("blocking")) is not bool:
                errors.append(f"{location}.blocking: expected boolean")
            for key in ("id", "rule", "where", "what", "fix", "follow_up", "waits_on"):
                if key in finding and not _text(finding[key]):
                    errors.append(f"{location}.{key}: expected string")
            for key in ("id", "where", "what", "fix"):
                if not _text(finding.get(key)) or not finding[key].strip():
                    errors.append(f"{location}.{key}: required non-blank string")
            if not _text(finding.get("rule")) or finding["rule"] not in ids:
                errors.append(f"{location}.rule: unknown rule")

        evidence = verdict.get("evidence", {})
        errors.extend(_object(
            evidence, {"ci", "red_on_base", "full_suite", "mutation", "live_smoke"},
            set(), "evidence",
        ))
        if type(evidence) is not dict:
            evidence = {}
        ci = evidence.get("ci")
        if "ci" in evidence:
            errors.extend(_object(
                ci, {"run_url", "run_head_sha", "conclusion", "gate_stage", "tested_main_sha", "integration_result_ref"},
                {"run_url", "run_head_sha", "conclusion", "gate_stage"}, "evidence.ci",
            ))
            if type(ci) is dict:
                url = ci.get("run_url")
                if (
                    not _text(repo, r"[a-z0-9-]+")
                    or not _text(url)
                    or re.fullmatch(
                        rf"https://github\.com/sovereignworks/{re.escape(repo)}/actions/runs/[0-9]+(?:/(?:job|attempts)/[0-9]+)?",
                        url,
                    ) is None
                ):
                    errors.append("evidence.ci.run_url: invalid")
                if not _text(ci.get("run_head_sha"), r"[0-9a-f]{40}"):
                    errors.append("evidence.ci.run_head_sha: invalid")
                if (
                    not _text(ci.get("conclusion"))
                    or ci["conclusion"] not in
                    {"success", "failure", "cancelled", "pending", "unknown"}
                ):
                    errors.append("evidence.ci.conclusion: invalid")
                if not _text(ci.get("gate_stage")) or not ci["gate_stage"].strip():
                    errors.append("evidence.ci.gate_stage: blank or invalid")
                if "tested_main_sha" in ci and not _text(ci.get("tested_main_sha"), r"[0-9a-f]{40}"):
                    errors.append("evidence.ci.tested_main_sha: invalid")
                if "integration_result_ref" in ci and not (
                    _text(ci.get("integration_result_ref")) and ci["integration_result_ref"].strip()
                ):
                    errors.append("evidence.ci.integration_result_ref: invalid")
                if "head_sha" in verdict and ci.get("run_head_sha") != verdict["head_sha"]:
                    errors.append("evidence.ci.run_head_sha: head mismatch")

        blocking = any(item.get("blocking") is True for item in good_findings)
        if scope == "pr" and outcome in ("GO", "REWORK"):
            if type(verdict.get("pr")) is not int or verdict["pr"] < 1:
                errors.append("pr: positive integer required")
            for key in ("head_sha", "base_sha"):
                if key not in verdict:
                    errors.append(f"{key}: required")
            if type(ci) is not dict:
                errors.append("evidence.ci: required")
        if outcome == "GO":
            if blocking:
                errors.append("GO: blocking findings prohibited")
            if type(ci) is not dict or ci.get("conclusion") != "success":
                errors.append("GO: successful CI required")
            if scope == "post_merge":
                errors.append("GO: post_merge prohibited")
        if outcome == "REWORK" and not blocking:
            errors.append("REWORK: blocking finding required")
        if outcome == "SKIP_UNVERIFIED":
            if not any(item.get("rule") == "E1" for item in good_findings):
                errors.append("SKIP_UNVERIFIED: E1 finding required")
            if "ci" in evidence:
                errors.append("SKIP_UNVERIFIED: CI prohibited")
        if outcome == "HOLD" and not any(
            _text(item.get("waits_on")) and item["waits_on"].strip()
            for item in good_findings
        ):
            errors.append("HOLD: named waits_on required")
        if scope == "post_merge":
            if outcome != "REWORK":
                errors.append("post_merge: REWORK required")
            smoke = evidence.get("live_smoke")
            if type(smoke) is not dict:
                errors.append("post_merge: live_smoke required")
            else:
                if "head_sha" in verdict and smoke.get("source_sha") != verdict["head_sha"]:
                    errors.append("live_smoke.source_sha: head mismatch")
                calls = smoke.get("calls")
                if (
                    not _text(smoke.get("instance"))
                    or not _text(smoke.get("source_sha"), r"[0-9a-f]{40}")
                    or type(calls) is not list
                ):
                    errors.append("live_smoke: invalid required fields")
                else:
                    if not any(
                        type(call) is dict and call.get("pass") is False
                        for call in calls
                    ):
                        errors.append("live_smoke: failed call required")
                    for call in calls:
                        if (
                            type(call) is not dict
                            or not _text(call.get("lane"))
                            or not _text(call.get("call_id"), r"[0-9a-f]{32}")
                            or type(call.get("pass")) is not bool
                        ):
                            errors.append("live_smoke: invalid call")
        return list(dict.fromkeys(errors))
    except (KeyError, TypeError, ValueError, RecursionError, re.error, Warning):
        return ["verdict validation failed closed"]
