"""Fail-closed Semgrep test-hygiene gate."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

__all__ = [
    "DEFAULT_HYGIENE_RULES",
    "SemgrepGateError",
    "main",
    "pinned_hygiene_rules_path",
    "run_semgrep_hygiene",
]

DEFAULT_HYGIENE_RULES = Path(__file__).resolve().parents[1] / "rules" / "test_hygiene.yml"

_FALLBACK_SEMGREP = Path("/home/sovops/.local/bin/semgrep")
_SAFE_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL")
_SKIP_DIR_NAMES = frozenset({".git", "__pycache__", ".venv", "venv"})


class SemgrepGateError(RuntimeError):
    """Fail-closed gate error carrying a fixed, non-secret error code."""


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def pinned_hygiene_rules_path() -> Path:
    rules = DEFAULT_HYGIENE_RULES
    if rules.is_symlink():
        raise SemgrepGateError("hygiene_rules_invalid")
    if not rules.exists() or not rules.is_file():
        raise SemgrepGateError("hygiene_rules_not_found")
    resolved = rules.resolve()
    root = _repo_root()
    if resolved == root or root not in resolved.parents:
        raise SemgrepGateError("hygiene_rules_invalid")
    candidate = Path(os.path.abspath(rules))
    if root in candidate.parents:
        current = root
        for part in candidate.relative_to(root).parts:
            current = current / part
            if current.is_symlink():
                raise SemgrepGateError("hygiene_rules_invalid")
    if resolved.is_symlink() or not resolved.is_file():
        raise SemgrepGateError("hygiene_rules_invalid")
    return resolved


def _validate_rules_path(rules_path: Path | None) -> Path:
    if rules_path is None:
        return pinned_hygiene_rules_path()
    raw_path = rules_path
    if ".." in Path(raw_path).parts:
        raise SemgrepGateError("hygiene_rules_invalid")
    raw = Path(raw_path)
    parts = raw.parts
    if raw.is_absolute():
        anchor = raw.anchor
        current = Path(anchor) if anchor else Path(Path.cwd().anchor)
        remaining = parts[1:] if parts and parts[0] == anchor else parts
    else:
        current = Path.cwd()
        remaining = parts
    effective = [part for part in remaining if part not in (".", "")]
    for index, part in enumerate(effective):
        current = current / part
        if current.is_symlink():
            if _is_macos_temp_symlink_exemption(current):
                current = current.resolve()
            else:
                raise SemgrepGateError("hygiene_rules_invalid")
        if index < len(effective) - 1:
            if not current.exists():
                raise SemgrepGateError("hygiene_rules_invalid")
            if not current.is_dir():
                raise SemgrepGateError("hygiene_rules_invalid")
    resolved = current.resolve()
    root = _repo_root()
    if resolved == root or root not in resolved.parents:
        raise SemgrepGateError("hygiene_rules_invalid")
    if not resolved.exists() or not resolved.is_file():
        raise SemgrepGateError("hygiene_rules_not_found")
    return resolved


def _resolve_semgrep_bin(semgrep_bin: str | None) -> str:
    if semgrep_bin is not None:
        if not str(semgrep_bin).strip():
            raise SemgrepGateError("semgrep_not_installed")
        return str(semgrep_bin)
    found = shutil.which("semgrep")
    if found:
        return found
    if _FALLBACK_SEMGREP.is_file():
        return str(_FALLBACK_SEMGREP)
    raise SemgrepGateError("semgrep_not_installed")


def _safe_env() -> dict[str, str]:
    return {key: os.environ[key] for key in _SAFE_ENV_KEYS if key in os.environ}


def _system_symlink_exemptions() -> set[Path]:
    exemptions: set[Path] = {Path("/var") / "run", Path("/var") / "lock"}
    for base_text in (tempfile.gettempdir(), str(Path.cwd())):
        base = Path(os.path.abspath(base_text))
        if os.path.realpath(base) == str(base):
            continue
        current = Path(base.anchor)
        for part in base.parts[1:]:
            current = current / part
            if current.is_symlink():
                exemptions.add(current)
    return exemptions


def _is_macos_temp_symlink_exemption(current: Path) -> bool:
    if sys.platform != "darwin":
        return False
    trusted = {"/var": "/private/var", "/tmp": "/private/tmp", "/etc": "/private/etc"}
    expected_dest = trusted.get(str(current))
    if expected_dest is None:
        return False
    return os.path.realpath(str(current)) == expected_dest


def _reject_symlink_components(raw_path: Path) -> Path:
    if ".." in Path(raw_path).parts:
        raise SemgrepGateError("invalid_target")
    raw = Path(raw_path)
    parts = raw.parts
    if raw.is_absolute():
        anchor = raw.anchor
        current = Path(anchor) if anchor else Path(Path.cwd().anchor)
        remaining = parts[1:] if parts and parts[0] == anchor else parts
    else:
        current = Path.cwd()
        remaining = parts
    effective = [part for part in remaining if part not in (".", "")]
    for index, part in enumerate(effective):
        current = current / part
        if current.is_symlink():
            if _is_macos_temp_symlink_exemption(current):
                current = current.resolve()
            else:
                raise SemgrepGateError("invalid_target")
        if index < len(effective) - 1:
            if not current.exists():
                raise SemgrepGateError("invalid_target")
            if not current.is_dir():
                raise SemgrepGateError("invalid_target")
    return current.resolve()


def _on_walk_error(error: OSError) -> None:
    raise SemgrepGateError("target_unreadable") from None


def _expand_directory(path: Path) -> list[str]:
    expanded: list[Path] = []
    for root, dirnames, filenames in os.walk(path, followlinks=False, onerror=_on_walk_error):
        root_path = Path(root)
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in _SKIP_DIR_NAMES and not (root_path / name).is_symlink()
        )
        for name in filenames:
            candidate = root_path / name
            if candidate.suffix != ".py":
                continue
            if candidate.is_symlink():
                continue
            if not candidate.is_file():
                continue
            expanded.append(candidate)
    expanded.sort(key=lambda item: str(item))
    if not expanded:
        raise SemgrepGateError("zero_files_scanned")
    return [str(item) for item in expanded]


def run_semgrep_hygiene(
    targets: list[str | Path],
    *,
    rules_path: Path | None = None,
    semgrep_bin: str | None = None,
    timeout_s: float = 120.0,
) -> dict:
    if isinstance(targets, (str, Path)) or not isinstance(targets, (list, tuple)):
        raise SemgrepGateError("invalid_targets")
    if len(targets) == 0:
        raise SemgrepGateError("invalid_targets")
    if not isinstance(timeout_s, (int, float)) or isinstance(timeout_s, bool) or timeout_s <= 0:
        raise SemgrepGateError("invalid_timeout")
    target_strs: list[str] = []
    for target in targets:
        if isinstance(target, str) and not target.strip():
            raise SemgrepGateError("invalid_target")
        if isinstance(target, Path) and not str(target).strip():
            raise SemgrepGateError("invalid_target")
        path = Path(target)
        validated = _reject_symlink_components(path)
        if not validated.exists():
            raise SemgrepGateError("target_not_found")
        if validated.is_dir():
            target_strs.extend(_expand_directory(validated))
        else:
            target_strs.append(str(validated))
    rules = _validate_rules_path(rules_path)
    binary = _resolve_semgrep_bin(semgrep_bin)
    command = [
        binary,
        "--config",
        str(rules),
        "--json",
        "--quiet",
        "--metrics=off",
        "--no-git-ignore",
        *target_strs,
    ]
    try:
        proc = subprocess.run(
            command,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env=_safe_env(),
            check=False,
        )
    except FileNotFoundError:
        raise SemgrepGateError("semgrep_not_installed") from None
    except subprocess.TimeoutExpired:
        raise SemgrepGateError("semgrep_execution_failed") from None
    except OSError:
        raise SemgrepGateError("semgrep_execution_failed") from None
    if proc.returncode not in (0, 1):
        raise SemgrepGateError("semgrep_execution_failed")
    try:
        data = json.loads(proc.stdout)
    except (ValueError, TypeError):
        raise SemgrepGateError("semgrep_execution_failed") from None
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise SemgrepGateError("semgrep_execution_failed")
    if data.get("errors"):
        raise SemgrepGateError("semgrep_scan_errors")
    paths_obj = data.get("paths")
    scanned = paths_obj.get("scanned") if isinstance(paths_obj, dict) else None
    if not isinstance(scanned, list) or len(scanned) == 0:
        raise SemgrepGateError("zero_files_scanned")
    findings: list[dict] = []
    for result in data["results"]:
        if not isinstance(result, dict):
            raise SemgrepGateError("semgrep_execution_failed")
        try:
            check_id = result["check_id"]
            raw_path = result["path"]
            line = result["start"]["line"]
            message = result["extra"]["message"]
        except (KeyError, TypeError, AttributeError):
            raise SemgrepGateError("semgrep_execution_failed") from None
        if not isinstance(check_id, str) or not check_id.strip():
            raise SemgrepGateError("semgrep_execution_failed")
        rule_id = check_id.split(".")[-1]
        if not rule_id.strip():
            raise SemgrepGateError("semgrep_execution_failed")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise SemgrepGateError("semgrep_execution_failed")
        if not isinstance(message, str) or not message.strip():
            raise SemgrepGateError("semgrep_execution_failed")
        if isinstance(line, bool) or not isinstance(line, int) or line <= 0:
            raise SemgrepGateError("semgrep_execution_failed")
        findings.append(
            {
                "rule_id": rule_id,
                "path": raw_path,
                "line": line,
                "message": message,
            }
        )
    return {
        "ok": len(findings) == 0,
        "findings": findings,
        "rules_path": str(rules),
        "targets": target_strs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov_qa.semgrep_gate")
    parser.add_argument("targets", nargs="*", help="Target paths to scan")
    parser.add_argument("--rules", dest="rules", type=Path, default=None)
    parser.add_argument("--json", dest="json_output", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = run_semgrep_hygiene(
            list(args.targets),
            rules_path=args.rules,
        )
    except SemgrepGateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json_output:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        for finding in result["findings"]:
            print(
                f"{finding['path']}:{finding['line']}: "
                f"{finding['rule_id']}: {finding['message']}"
            )
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
