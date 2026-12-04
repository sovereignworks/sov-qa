"""AST-based architecture layering gate.

Stdlib-only enforcement of import boundaries. Lazy (in-function) and
conditional imports are inspected exactly like top-level imports so
layering cannot be bypassed by moving an import inside a function.
"""
from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

__all__ = [
    "LayerGateError",
    "SOV_QA_LAYER_RULES",
    "extract_imports",
    "check_layer_rules",
    "main",
]

_ERROR_CODES = frozenset(
    {"invalid_package_root", "invalid_rules", "syntax_error", "zero_files_scanned"}
)


class LayerGateError(RuntimeError):
    """Layer gate failure carrying a fixed, non-secret error code."""

    def __init__(self, code: str) -> None:
        if code not in _ERROR_CODES:
            code = "invalid_rules"
        super().__init__(code)
        self.code = code


SOV_QA_LAYER_RULES: list[dict] = [
    {
        "name": "webhook_zero_app_key_boundary",
        "modules": ["webhook_server"],
        "allowed_internal_imports": ["sov_qa.event_queue"],
        "forbidden_imports": [
            "sov_qa.run_job",
            "sov_qa.review_job",
            "sov_qa.pr_autopilot",
            "sov_qa.auto_merge_handoff",
            "sov_qa.read_token",
            "sov_qa.safety_poll",
        ],
    },
    {
        "name": "leaf_primitives_no_orchestrators",
        "modules": [
            "_env_scrub",
            "_red_green_diff",
            "_thread_collect",
            "auto_merge_handoff",
            "auto_merge_orchestrator",
            "event_queue",
            "governance_runner",
            "review_pack_validator",
            "skill_gate",
            "attack_loop",
        ],
        "forbidden_imports": [
            "sov_qa.pr_autopilot",
            "sov_qa.run_job",
            "sov_qa.review_job",
            "sov_qa.safety_poll",
            "sov_qa.webhook_server",
        ],
    },
    {
        "name": "qa_gates_no_orchestrators",
        "modules": [
            "test_gate",
            "red_green_gate",
            "_mutate_strengthen",
            "verifier_evals",
        ],
        "forbidden_imports": [
            "sov_qa.pr_autopilot",
            "sov_qa.run_job",
            "sov_qa.review_job",
            "sov_qa.safety_poll",
            "sov_qa.webhook_server",
            "sov_qa.auto_merge_handoff",
        ],
    },
    {
        "name": "read_token_no_orchestrators",
        "modules": ["read_token"],
        "forbidden_imports": [
            "sov_qa.run_job",
            "sov_qa.review_job",
            "sov_qa.safety_poll",
            "sov_qa.webhook_server",
            "sov_qa.pr_autopilot",
        ],
    },
]

_PRESETS: dict[str, list[dict]] = {"sov_qa": SOV_QA_LAYER_RULES}


def _relative_parts(file_path: Path, package_root: Path) -> list[str]:
    try:
        rel = Path(file_path).resolve().relative_to(Path(package_root).resolve())
    except ValueError:
        try:
            rel = Path(file_path).relative_to(Path(package_root))
        except ValueError:
            raise LayerGateError("invalid_package_root") from None
    parts = list(rel.with_suffix("").parts)
    if not parts:
        raise LayerGateError("invalid_package_root")
    return parts


def _module_info(file_path: Path, package_name: str, package_root: Path) -> tuple[str, list[str]]:
    parts = _relative_parts(file_path, package_root)
    if parts[-1] == "__init__":
        module_parts = parts[:-1]
        package_parts = list(module_parts)
    else:
        module_parts = list(parts)
        package_parts = list(parts[:-1])
    source_module = package_name
    if module_parts:
        source_module = package_name + "." + ".".join(module_parts)
    return source_module, package_parts


def extract_imports(file_path: Path, package_name: str, package_root: Path) -> list[dict]:
    file_path = Path(file_path)
    package_root = Path(package_root)
    if not package_name or not isinstance(package_name, str):
        raise LayerGateError("invalid_package_root")
    if not file_path.is_file():
        raise LayerGateError("invalid_package_root")
    try:
        source = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise LayerGateError("syntax_error") from None
    try:
        tree = ast.parse(source, filename=str(file_path))
    except SyntaxError:
        raise LayerGateError("syntax_error") from None
    source_module, package_parts = _module_info(file_path, package_name, package_root)
    full_package_parts = package_name.split(".") + package_parts
    results: list[dict] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported = alias.name
                results.append(
                    {
                        "file": str(file_path),
                        "line": node.lineno,
                        "lineno": node.lineno,
                        "col": node.col_offset,
                        "source_module": source_module,
                        "module": imported,
                        "imported": imported,
                        "target": imported,
                        "name": alias.asname or alias.name,
                        "imported_name": None,
                        "alias": alias.name,
                        "asname": alias.asname,
                        "level": 0,
                        "candidates": [imported],
                    }
                )
        elif isinstance(node, ast.ImportFrom):
            level = int(node.level or 0)
            raw_module = node.module or ""
            if level > 0:
                if level - 1 >= len(full_package_parts):
                    base_parts: list[str] = []
                elif level == 1:
                    base_parts = list(full_package_parts)
                else:
                    base_parts = full_package_parts[: - (level - 1)]
                resolved_parts = list(base_parts)
                if raw_module:
                    resolved_parts.extend(raw_module.split("."))
                resolved_base = ".".join(resolved_parts)
            else:
                resolved_base = raw_module
            for alias in node.names:
                if alias.name == "*":
                    target = resolved_base
                    candidates = [resolved_base] if resolved_base else []
                elif resolved_base:
                    target = resolved_base + "." + alias.name
                    candidates = [resolved_base, target]
                else:
                    target = alias.name
                    candidates = [alias.name]
                results.append(
                    {
                        "file": str(file_path),
                        "line": node.lineno,
                        "lineno": node.lineno,
                        "col": node.col_offset,
                        "source_module": source_module,
                        "module": resolved_base,
                        "imported": target,
                        "target": target,
                        "name": alias.name,
                        "imported_name": alias.name,
                        "alias": alias.name,
                        "asname": alias.asname,
                        "level": level,
                        "candidates": candidates,
                    }
                )
    return results


def _is_str_list(value: object) -> bool:
    return isinstance(value, list) and len(value) > 0 and all(
        isinstance(item, str) and bool(item) for item in value
    )


def _is_str_list_allow_empty(value: object) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, str) and bool(item) for item in value
    )


def _validate_rules(rules: object) -> list[dict]:
    if not isinstance(rules, list) or not rules:
        raise LayerGateError("invalid_rules")
    for rule in rules:
        if not isinstance(rule, dict):
            raise LayerGateError("invalid_rules")
        if not isinstance(rule.get("name"), str) or not rule.get("name"):
            raise LayerGateError("invalid_rules")
        modules = rule.get("modules")
        if modules != "*" and not _is_str_list(modules):
            raise LayerGateError("invalid_rules")
        has_forbidden = "forbidden_imports" in rule
        has_allowed = "allowed_internal_imports" in rule
        if not has_forbidden and not has_allowed:
            raise LayerGateError("invalid_rules")
        if has_forbidden and not _is_str_list(rule.get("forbidden_imports")):
            raise LayerGateError("invalid_rules")
        if has_allowed and not _is_str_list_allow_empty(rule.get("allowed_internal_imports")):
            raise LayerGateError("invalid_rules")
    return rules


def _matches_prefix(candidate: str, prefix: str) -> bool:
    return candidate == prefix or candidate.startswith(prefix + ".")


def _normalize_dotted(value: str, package_name: str) -> str:
    if value == package_name or value.startswith(package_name + ".") or "." in value:
        return value
    return package_name + "." + value


def _rule_applies(rule: dict, source_module: str, package_name: str) -> bool:
    modules = rule.get("modules")
    if modules == "*":
        return True
    if source_module == package_name:
        relative = ""
    elif source_module.startswith(package_name + "."):
        relative = source_module[len(package_name) + 1:]
    else:
        relative = source_module
    for entry in modules:  # type: ignore[union-attr]
        if entry == "*":
            return True
        normalized = _normalize_dotted(entry, package_name)
        if relative == entry or source_module == entry or source_module == normalized:
            return True
        if entry == relative.split(".")[0] and "." not in entry and relative == entry:
            return True
    return False


def check_layer_rules(package_root: Path, package_name: str, rules: list[dict]) -> dict:
    package_root = Path(package_root)
    if not isinstance(package_name, str) or not package_name:
        raise LayerGateError("invalid_package_root")
    if not package_root.exists() or not package_root.is_dir():
        raise LayerGateError("invalid_package_root")
    validated = _validate_rules(rules)
    files = sorted(
        path
        for path in package_root.rglob("*.py")
        if "__pycache__" not in path.parts
    )
    if not files:
        raise LayerGateError("zero_files_scanned")
    violations: list[dict] = []
    for file_path in files:
        source_module, _pkg_parts = _module_info(file_path, package_name, package_root)
        imports = extract_imports(file_path, package_name, package_root)
        applicable = [
            rule for rule in validated if _rule_applies(rule, source_module, package_name)
        ]
        if not applicable:
            continue
        for entry in imports:
            candidates: list[str] = list(entry.get("candidates") or [])
            if not candidates:
                candidates = [str(entry.get("target") or entry.get("imported") or "")]
            target = str(entry.get("target") or entry.get("imported") or "")
            for rule in applicable:
                forbidden = [
                    _normalize_dotted(item, package_name) if False else item
                    for item in (rule.get("forbidden_imports") or [])
                ]
                matched: list[tuple[str, str]] = []
                for prefix in forbidden:
                    hit = next(
                        (c for c in candidates if _matches_prefix(c, prefix)), None
                    )
                    if hit is not None:
                        matched.append((prefix, hit))
                if matched:
                    for prefix, hit in matched:
                        violations.append(
                            {
                                "rule": rule["name"],
                                "source_module": source_module,
                                "file": str(file_path),
                                "line": int(entry["line"]),
                                "imported": hit,
                                "reason": f"forbidden_import:{prefix}",
                            }
                        )
                    continue
                allowed_raw = rule.get("allowed_internal_imports")
                if allowed_raw is not None:
                    allowed = list(allowed_raw)  # type: ignore[arg-type]
                    is_internal = target == package_name or target.startswith(
                        package_name + "."
                    )
                    is_wildcard = (
                        entry.get("name") == "*"
                        or entry.get("imported_name") == "*"
                    )
                    if is_wildcard and (
                        is_internal or int(entry.get("level") or 0) > 0
                    ):
                        violations.append(
                            {
                                "rule": rule["name"],
                                "source_module": source_module,
                                "file": str(file_path),
                                "line": int(entry["line"]),
                                "imported": target,
                                "reason": "wildcard_import_not_allowed",
                            }
                        )
                    elif is_internal:
                        if not any(_matches_prefix(target, item) for item in allowed):
                            violations.append(
                                {
                                    "rule": rule["name"],
                                    "source_module": source_module,
                                    "file": str(file_path),
                                    "line": int(entry["line"]),
                                    "imported": target,
                                    "reason": "not_in_allowed_internal_imports:"
                                    + ",".join(allowed),
                                }
                            )
    return {"ok": not violations, "scanned": len(files), "violations": violations}


def _load_rules_json(path: Path) -> list[dict]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise LayerGateError("invalid_rules") from None
    if isinstance(data, dict) and "rules" in data:
        data = data["rules"]
    if not isinstance(data, list):
        raise LayerGateError("invalid_rules")
    return _validate_rules(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="layer_gate")
    parser.add_argument("--package-root", required=True)
    parser.add_argument("--package-name", required=True)
    parser.add_argument("--preset", choices=sorted(_PRESETS.keys()), default=None)
    parser.add_argument("--rules-json", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.rules_json:
            rules = _load_rules_json(Path(args.rules_json))
        elif args.preset:
            rules = _PRESETS[args.preset]
        else:
            raise LayerGateError("invalid_rules")
        result = check_layer_rules(Path(args.package_root), args.package_name, rules)
    except LayerGateError as exc:
        payload = {"ok": False, "error": exc.code}
        if args.json:
            print(json.dumps(payload, sort_keys=True), file=sys.stderr)
        else:
            print(exc.code, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif result["ok"]:
        print(f"ok scanned={result['scanned']}")
    else:
        for violation in result["violations"]:
            print(
                f"{violation['file']}:{violation['line']}: "
                f"{violation['rule']}: {violation['source_module']} "
                f"imports {violation['imported']} ({violation['reason']})"
            )
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
