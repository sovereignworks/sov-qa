"""Per-test timeout and suite-budget reporting for JUnit XML results."""
from __future__ import annotations
import argparse
import json
import math
import os
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
__all__ = ["DEFAULT_PER_TEST_TIMEOUT_S", "DEFAULT_PR_BUDGET_S", "SuiteBudgetError", "check_suite_budget", "main", "parse_junit_durations", "run_command_with_budget"]
DEFAULT_PR_BUDGET_S = 120.0
DEFAULT_PER_TEST_TIMEOUT_S = 30.0
_MAX_JUNIT_BYTES = 32 * 1024 * 1024
_DEFAULT_TOP_N = 20
_ERR_INVALID_JUNIT = "invalid_junit_xml"
_ERR_INVALID_BUDGET = "invalid_budget"
_ERR_INVALID_COMMAND = "invalid_command"
class SuiteBudgetError(RuntimeError):
    """Fail-closed budget/JUnit error carrying a fixed non-secret code."""

def _validate_positive_seconds(value: float, *, allow_zero: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SuiteBudgetError(_ERR_INVALID_BUDGET)
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        raise SuiteBudgetError(_ERR_INVALID_BUDGET) from None
    if not math.isfinite(number):
        raise SuiteBudgetError(_ERR_INVALID_BUDGET)
    if allow_zero:
        if number < 0:
            raise SuiteBudgetError(_ERR_INVALID_BUDGET)
    elif number <= 0:
        raise SuiteBudgetError(_ERR_INVALID_BUDGET)
    return number

def _validate_top_n(top_n: int) -> int:
    if isinstance(top_n, bool) or not isinstance(top_n, int) or top_n <= 0:
        raise SuiteBudgetError(_ERR_INVALID_BUDGET)
    return top_n

def _parse_time_attribute(raw: str | None, *, skipped: bool) -> float:
    if raw is None:
        if skipped:
            return 0.0
        raise SuiteBudgetError(_ERR_INVALID_JUNIT)
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
        raise SuiteBudgetError(_ERR_INVALID_JUNIT) from None
    if not math.isfinite(value) or value < 0:
        raise SuiteBudgetError(_ERR_INVALID_JUNIT)
    return value

def _testsuite_duration(suite_elem: ET.Element) -> float:
    raw_time = suite_elem.attrib.get("time")
    if raw_time is not None:
        return _parse_time_attribute(raw_time, skipped=False)
    total_s = 0.0
    for own_testcase in suite_elem.findall("testcase"):
        own_skipped = own_testcase.find("skipped") is not None
        total_s += _parse_time_attribute(own_testcase.get("time"), skipped=own_skipped)
    for child_suite in suite_elem.findall("testsuite"):
        total_s += _testsuite_duration(child_suite)
    return total_s

def _outermost_testsuites(elem: ET.Element):
    if elem.tag == "testsuite":
        yield elem
        return
    for child in elem:
        if child.tag == "testsuite":
            yield child
        else:
            yield from _outermost_testsuites(child)

def parse_junit_durations(junit_path: Path, *, top_n: int = _DEFAULT_TOP_N) -> dict:
    """Parse JUnit XML into per-test durations and suite totals. Each testsuite duration is computed recursively with _testsuite_duration: an explicit time attribute is used when present, otherwise direct testcase durations plus direct child testsuite durations are summed without double counting. Fails closed with SuiteBudgetError('invalid_junit_xml') for a missing/unreadable file, XML larger than 32 MiB, malformed XML, or a missing/invalid time on any non-skipped testcase. top_n is validated and defaults to _DEFAULT_TOP_N (20), so a bare parse_junit_durations(path) call returns slowest/durations_top sliced to the 20 slowest tests. durations_all, tests, all_tests and testcases always contain the full list sorted by time descending, so callers such as check_suite_budget can slice durations_all[:top_n] for any top_n, including top_n > 20."""
    validated_top_n = _validate_top_n(top_n)
    path = Path(junit_path)
    try:
        size = path.stat().st_size
    except OSError:
        raise SuiteBudgetError(_ERR_INVALID_JUNIT) from None
    if size > _MAX_JUNIT_BYTES:
        raise SuiteBudgetError(_ERR_INVALID_JUNIT)
    try:
        raw_bytes = path.read_bytes()
    except OSError:
        raise SuiteBudgetError(_ERR_INVALID_JUNIT) from None
    if len(raw_bytes) > _MAX_JUNIT_BYTES:
        raise SuiteBudgetError(_ERR_INVALID_JUNIT)
    try:
        root = ET.fromstring(raw_bytes)
    except (ET.ParseError, ValueError, OverflowError):
        raise SuiteBudgetError(_ERR_INVALID_JUNIT) from None
    collected: list[dict] = []
    skipped = 0
    failures = 0
    errors = 0
    testcase_total_s = 0.0
    for testcase in root.iter("testcase"):
        classname = testcase.get("classname", "")
        name = testcase.get("name", "")
        is_skipped = testcase.find("skipped") is not None
        if is_skipped:
            skipped += 1
        if testcase.find("failure") is not None:
            failures += 1
        if testcase.find("error") is not None:
            errors += 1
        time_s = _parse_time_attribute(testcase.get("time"), skipped=is_skipped)
        testcase_total_s += time_s
        collected.append({"id": f"{classname}::{name}", "classname": classname, "name": name, "time_s": time_s})
    if root.tag == "testsuite":
        testsuites = [root]
    elif root.tag == "testsuites":
        testsuites = list(root.findall("testsuite"))
    else:
        testsuites = list(_outermost_testsuites(root))
    if testsuites:
        suite_wall_s = 0.0
        for testsuite in testsuites:
            suite_wall_s += _testsuite_duration(testsuite)
    else:
        suite_wall_s = testcase_total_s
    all_tests = sorted(collected, key=lambda item: item["time_s"], reverse=True)
    slowest_all = [{"id": test["id"], "time_s": test["time_s"]} for test in all_tests]
    durations_top = slowest_all[:validated_top_n]
    slowest = durations_top
    total = len(all_tests)
    return {"total": total, "total_tests": total, "ran": total - skipped, "skipped": skipped, "failures": failures, "errors": errors, "suite_wall_s": suite_wall_s, "slowest": slowest, "durations_top": durations_top, "durations_all": all_tests, "tests": all_tests, "all_tests": all_tests, "testcases": all_tests}

def check_suite_budget(junit_path: Path, *, max_suite_s: float = DEFAULT_PR_BUDGET_S, max_test_s: float = DEFAULT_PER_TEST_TIMEOUT_S, wall_clock_s: float | None = None, top_n: int = 20) -> dict:
    """Check parsed JUnit durations against suite and per-test budgets."""
    max_suite = _validate_positive_seconds(max_suite_s)
    max_test = _validate_positive_seconds(max_test_s)
    top = _validate_top_n(top_n)
    wall_clock: float | None = None
    if wall_clock_s is not None:
        wall_clock = _validate_positive_seconds(wall_clock_s, allow_zero=True)
    parsed = parse_junit_durations(junit_path, top_n=top)
    ran = int(parsed["ran"])
    skipped_count = int(parsed["skipped"])
    effective_suite_s = wall_clock if wall_clock is not None else float(parsed["suite_wall_s"])
    durations_all = parsed.get("durations_all")
    if not isinstance(durations_all, list):
        durations_all = parsed["all_tests"]
    full_sorted = sorted(durations_all, key=lambda item: item["time_s"], reverse=True)
    slow_tests = [{"id": test["id"], "time_s": test["time_s"]} for test in full_sorted if test["time_s"] > max_test]
    durations_top = [{"id": test["id"], "time_s": test["time_s"]} for test in full_sorted[:top]]
    if ran == 0:
        ok = False
        reason = "zero_tests_ran"
    elif slow_tests:
        ok = False
        reason = "per_test_timeout_exceeded"
    elif effective_suite_s > max_suite:
        ok = False
        reason = "pr_suite_budget_exceeded"
    else:
        ok = True
        reason = "ok"
    return {"ok": ok, "reason": reason, "ran": ran, "skipped": skipped_count, "effective_suite_s": effective_suite_s, "max_suite_s": max_suite, "max_test_s": max_test, "slow_tests": slow_tests, "durations_top": durations_top}

def _terminate_process_group(proc: subprocess.Popen) -> None:
    pgid = proc.pid
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        term_sent = False
    else:
        term_sent = True
    _ = term_sent
    deadline = time.monotonic() + 2.0
    proc_alive = proc.poll() is None
    group_alive = True
    while proc_alive or group_alive:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            group_alive = False
        except PermissionError:
            group_alive = True
        else:
            group_alive = True
        proc_alive = proc.poll() is None
        if not proc_alive and not group_alive:
            break
        remaining_s = deadline - time.monotonic()
        if remaining_s <= 0:
            break
        time.sleep(min(0.05, remaining_s))
    if proc_alive or group_alive:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            kill_sent = False
        else:
            kill_sent = True
        _ = kill_sent
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        _ = proc.poll()

def run_command_with_budget(cmd: list[str], *, max_suite_s: float = DEFAULT_PR_BUDGET_S, junit_path: Path | None = None, max_test_s: float = DEFAULT_PER_TEST_TIMEOUT_S, cwd: Path | None = None, top_n: int = _DEFAULT_TOP_N) -> dict:
    """Run cmd (no shell) under the suite wall-clock budget. On timeout the entire process group is terminated so child workers cannot survive. When junit_path is given the JUnit budget check is also applied using measured wall-clock time, with top_n propagated to check_suite_budget for durations_top."""
    max_suite = _validate_positive_seconds(max_suite_s)
    max_test = _validate_positive_seconds(max_test_s)
    top = _validate_top_n(top_n)
    if not isinstance(cmd, list) or not cmd or any(not isinstance(part, str) or not part for part in cmd):
        raise SuiteBudgetError(_ERR_INVALID_COMMAND)
    start = time.monotonic()
    try:
        proc = subprocess.Popen(cmd, shell=False, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=Path(cwd) if cwd is not None else None)
    except OSError:
        raise SuiteBudgetError(_ERR_INVALID_COMMAND) from None
    try:
        proc.wait(timeout=max_suite)
    except subprocess.TimeoutExpired:
        _terminate_process_group(proc)
        wall_clock_s = time.monotonic() - start
        return {"ok": False, "reason": "pr_suite_budget_exceeded", "wall_clock_s": wall_clock_s, "max_suite_s": max_suite}
    except OSError:
        raise SuiteBudgetError(_ERR_INVALID_COMMAND) from None
    wall_clock_s = time.monotonic() - start
    if proc.returncode != 0:
        return {"ok": False, "reason": "test_command_failed", "returncode": proc.returncode, "wall_clock_s": wall_clock_s}
    if junit_path is not None:
        try:
            result = check_suite_budget(Path(junit_path), max_suite_s=max_suite, max_test_s=max_test, wall_clock_s=wall_clock_s, top_n=top)
        except SuiteBudgetError as exc:
            return {"ok": False, "reason": str(exc) or _ERR_INVALID_JUNIT, "returncode": proc.returncode, "wall_clock_s": wall_clock_s, "max_suite_s": max_suite, "max_test_s": max_test}
        return {**result, "returncode": proc.returncode, "wall_clock_s": wall_clock_s}
    if wall_clock_s <= max_suite:
        return {"ok": True, "reason": "ok", "returncode": proc.returncode, "wall_clock_s": wall_clock_s, "max_suite_s": max_suite, "max_test_s": max_test}
    return {"ok": False, "reason": "pr_suite_budget_exceeded", "returncode": proc.returncode, "wall_clock_s": wall_clock_s, "max_suite_s": max_suite, "max_test_s": max_test}

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sov_qa.suite_budget", description="Check JUnit durations against suite/per-test budgets.")
    parser.add_argument("--junit", type=Path, default=None, help="JUnit XML path")
    parser.add_argument("--max-suite-s", type=float, default=DEFAULT_PR_BUDGET_S)
    parser.add_argument("--max-test-s", type=float, default=DEFAULT_PER_TEST_TIMEOUT_S)
    parser.add_argument("--wall-clock-s", type=float, default=None)
    parser.add_argument("--top", type=int, default=_DEFAULT_TOP_N)
    parser.add_argument("--json", action="store_true", help="Print JSON result")
    parser.add_argument("--run-cmd", action="store_true", help="Run the command after '--' under the suite budget via run_command_with_budget")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command to run when --run-cmd is set")
    return parser

def _empty_result(args: argparse.Namespace, reason: str) -> dict:
    return {"ok": False, "reason": reason, "ran": 0, "skipped": 0, "effective_suite_s": 0.0, "max_suite_s": args.max_suite_s, "max_test_s": args.max_test_s, "slow_tests": [], "durations_top": []}

def _normalize_run_result(raw: dict, args: argparse.Namespace) -> dict:
    result = dict(raw)
    wall_clock_s = result.get("wall_clock_s")
    if "effective_suite_s" not in result:
        result["effective_suite_s"] = float(wall_clock_s) if wall_clock_s is not None else 0.0
    result.setdefault("ran", 0)
    result.setdefault("skipped", 0)
    result.setdefault("max_suite_s", args.max_suite_s)
    result.setdefault("max_test_s", args.max_test_s)
    result.setdefault("slow_tests", [])
    if "durations_top" not in result:
        result["durations_top"] = list(result.get("slowest", []))[: args.top] if isinstance(result.get("slowest"), list) else []
    elif isinstance(result.get("durations_top"), list):
        result["durations_top"] = list(result["durations_top"])[: args.top]
    return result

def main(argv: list[str] | None = None) -> int:
    """CLI entry point: exit 0 when the suite is within budget, else 1."""
    args = _build_parser().parse_args(argv)
    command = list(getattr(args, "command", None) or [])
    if command and command[0] == "--":
        command = command[1:]
    if getattr(args, "run_cmd", False):
        if not command:
            result: dict = _empty_result(args, _ERR_INVALID_COMMAND)
        else:
            try:
                raw_result = run_command_with_budget(command, max_suite_s=args.max_suite_s, max_test_s=args.max_test_s, junit_path=args.junit, top_n=args.top)
                result = _normalize_run_result(raw_result, args)
            except SuiteBudgetError as exc:
                result = _empty_result(args, str(exc) or _ERR_INVALID_COMMAND)
    elif command:
        result = _empty_result(args, _ERR_INVALID_COMMAND)
    elif args.junit is None:
        result = _empty_result(args, _ERR_INVALID_JUNIT)
    else:
        try:
            result = check_suite_budget(Path(args.junit), max_suite_s=args.max_suite_s, max_test_s=args.max_test_s, wall_clock_s=args.wall_clock_s, top_n=args.top)
        except SuiteBudgetError as exc:
            result = _empty_result(args, str(exc) or _ERR_INVALID_JUNIT)
            result["max_suite_s"] = args.max_suite_s
            result["max_test_s"] = args.max_test_s
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"ok={result['ok']} reason={result['reason']} ran={result['ran']} skipped={result['skipped']} effective_suite_s={result['effective_suite_s']:.4f} max_suite_s={result['max_suite_s']} max_test_s={result['max_test_s']}")
        print("Slowest tests:")
        for entry in result["durations_top"]:
            print(f"{entry['time_s']:.4f}s {entry['id']}")
        if result["slow_tests"]:
            print("Tests exceeding per-test timeout:")
            for entry in result["slow_tests"]:
                print(f"{entry['time_s']:.4f}s {entry['id']}")
    return 0 if result["ok"] else 1

if __name__ == "__main__":
    sys.exit(main())
