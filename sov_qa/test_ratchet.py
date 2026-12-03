"""Fail-closed JUnit test-count and skip ratchet."""

import argparse
import json
import sys
from pathlib import Path
import xml.etree.ElementTree as ET


MAX_JUNIT_BYTES = 32 * 1024 * 1024


class TestRatchetError(RuntimeError):
    """Ratchet error exposing only a fixed, non-secret error code."""

    def __init__(self, code: str):
        if code not in {"invalid_junit_xml", "invalid_counts"}:
            code = "invalid_counts"
        super().__init__(code)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_junit_counts(junit_path: Path) -> dict:
    """Read bounded JUnit XML and count testcase elements directly."""
    try:
        with junit_path.open("rb") as stream:
            if junit_path.stat().st_size > MAX_JUNIT_BYTES:
                raise TestRatchetError("invalid_junit_xml")
            data = stream.read(MAX_JUNIT_BYTES + 1)
        if len(data) > MAX_JUNIT_BYTES:
            raise TestRatchetError("invalid_junit_xml")
        root = ET.fromstring(data)
    except (OSError, ValueError, ET.ParseError):
        raise TestRatchetError("invalid_junit_xml") from None

    total = skipped = failures = errors = 0
    reasonless_skips = []
    for testcase in root.iter():
        if _local_name(testcase.tag) != "testcase":
            continue
        total += 1
        children = list(testcase)
        skip_elements = [
            child for child in children if _local_name(child.tag) == "skipped"
        ]
        if skip_elements:
            skipped += 1
            if any(
                not (
                    element.get("message", "").strip()
                    or "".join(element.itertext()).strip()
                )
                for element in skip_elements
            ):
                reasonless_skips.append(
                    f"{testcase.get('classname', '')}::{testcase.get('name', '')}"
                )
        failures += int(any(_local_name(c.tag) == "failure" for c in children))
        errors += int(any(_local_name(c.tag) == "error" for c in children))

    return {
        "total": total,
        "ran": total - skipped,
        "skipped": skipped,
        "failures": failures,
        "errors": errors,
        "reasonless_skips": reasonless_skips,
    }


def _validate_counts(counts: dict) -> None:
    if not isinstance(counts, dict):
        raise TestRatchetError("invalid_counts")
    for field in ("total", "ran", "skipped", "failures", "errors"):
        value = counts.get(field)
        if type(value) is not int or value < 0:
            raise TestRatchetError("invalid_counts")
    reasons = counts.get("reasonless_skips")
    if not isinstance(reasons, list) or any(not isinstance(r, str) for r in reasons):
        raise TestRatchetError("invalid_counts")
    if (
        counts["ran"] + counts["skipped"] != counts["total"]
        or counts["failures"] > counts["total"]
        or counts["errors"] > counts["total"]
        or len(reasons) > counts["skipped"]
    ):
        raise TestRatchetError("invalid_counts")


def evaluate_ratchet(
    head_counts: dict,
    base_counts: dict | None = None,
    *,
    min_ran: int = 1,
    allow_count_drop: bool = False,
) -> dict:
    _validate_counts(head_counts)
    if base_counts is not None:
        _validate_counts(base_counts)
    if type(min_ran) is not int or type(allow_count_drop) is not bool:
        raise TestRatchetError("invalid_counts")

    violations = []
    if head_counts["ran"] <= 0:
        violations.append("zero_tests_ran")
    if head_counts["ran"] < min_ran:
        violations.append("below_min_tests")
    if head_counts["reasonless_skips"]:
        violations.append("skip_missing_reason")
    if base_counts is not None:
        if not allow_count_drop and head_counts["ran"] < base_counts["ran"]:
            violations.append("test_count_dropped")
        if head_counts["skipped"] > base_counts["skipped"]:
            violations.append("skip_count_increased")
    return {
        "ok": len(violations) == 0,
        "violations": violations,
        "head": head_counts,
        "base": base_counts,
    }


class _InvalidArguments(Exception):
    pass


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise _InvalidArguments()


def _emit(report: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, sort_keys=True))
    elif "error" in report:
        print(f"Test ratchet error: {report['error']}")
    else:
        status = "PASS" if report["ok"] else "FAIL"
        counts = report["head"]
        print(
            f"{status}: ran={counts['ran']} skipped={counts['skipped']} "
            f"total={counts['total']}"
        )
        for violation in report["violations"]:
            print(violation)


def main(argv=None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in arguments
    parser = _ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--head-junit", type=Path, required=True)
    parser.add_argument("--base-junit", type=Path)
    parser.add_argument("--min-ran", type=int, default=1)
    parser.add_argument("--json", action="store_true")
    try:
        options = parser.parse_args(arguments)
    except _InvalidArguments:
        _emit({"ok": False, "error": "invalid_arguments"}, as_json)
        return 2
    except SystemExit as exc:
        return int(exc.code)

    try:
        head = parse_junit_counts(options.head_junit)
        base = (
            parse_junit_counts(options.base_junit)
            if options.base_junit is not None
            else None
        )
        report = evaluate_ratchet(head, base, min_ran=options.min_ran)
    except TestRatchetError as exc:
        _emit({"ok": False, "error": str(exc)}, options.json)
        return 2
    _emit(report, options.json)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
