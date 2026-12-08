import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sov_qa.po_gates import (
    ARCHITECTURE_CHANGE_CLASSES,
    check_pr_oracle_separation,
    summarize_sprint_changes,
    DEFAULT_CANARY_CAPS,
    SANDBOX_FORBIDDEN_ACTIONS,
    VALID_AUTHORITIES,
    VALID_GATES,
    PoGateError,
    build_gate_approval,
    compute_manifest,
    constitution_template,
    diff_oracle_bundle,
    evaluate_canary_state,
    lock_oracle_bundle,
    main,
    stop_canary,
    validate_ears_criteria,
    validate_spec_kit_dir,
    verify_gate_approval,
    verify_manifest,
    verify_oracle_bundle,
)

HEAD_SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA = "abcdef0123456789abcdef0123456789abcdef01"
VALID_EARS = "WHEN the user submits the form, THE SYSTEM SHALL validate every required field"
SECOND_EARS = "THE SYSTEM SHALL display the dashboard summary within two seconds"


def _write(root, rel, content):
    target = Path(root) / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")
    return target


def _run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue()


class TestConstantsAndError(unittest.TestCase):
    def test_po_gate_error_carries_code(self):
        err = PoGateError("invalid_gate")
        self.assertEqual(err.code, "invalid_gate")
        self.assertEqual(str(err), "invalid_gate")
        self.assertIsInstance(err, ValueError)

    def test_valid_gates_constant(self):
        self.assertEqual(VALID_GATES, frozenset({"A", "B"}))
        self.assertIn("A", VALID_GATES)
        self.assertIn("B", VALID_GATES)
        self.assertNotIn("C", VALID_GATES)

    def test_valid_authorities_constant(self):
        self.assertEqual(
            VALID_AUTHORITIES,
            frozenset({"human_owner", "simulated_owner_sandbox"}),
        )
        self.assertIn("human_owner", VALID_AUTHORITIES)

    def test_sandbox_forbidden_actions_constant(self):
        self.assertIn("oracle_rebaseline", SANDBOX_FORBIDDEN_ACTIONS)
        self.assertIn("scope_relaxation", SANDBOX_FORBIDDEN_ACTIONS)
        self.assertIn("modify_releasability_checklist", SANDBOX_FORBIDDEN_ACTIONS)
        self.assertIn("production_deploy", SANDBOX_FORBIDDEN_ACTIONS)
        self.assertNotIn("gate_approve", SANDBOX_FORBIDDEN_ACTIONS)

    def test_default_canary_caps_constant(self):
        self.assertEqual(DEFAULT_CANARY_CAPS["max_interview_rounds"], 8)
        self.assertEqual(DEFAULT_CANARY_CAPS["max_elapsed_s"], 7200)
        self.assertEqual(DEFAULT_CANARY_CAPS["max_tokens"], 500000)
        self.assertEqual(DEFAULT_CANARY_CAPS["max_attempts_per_story"], 3)
        self.assertEqual(DEFAULT_CANARY_CAPS["max_no_progress_cycles"], 2)


class TestConstitutionTemplate(unittest.TestCase):
    def test_valid_project_name_includes_house_rules(self):
        text = constitution_template("Sovereign QA")
        lowered = text.lower()
        self.assertIn("Sovereign QA", text)
        self.assertTrue(text.startswith("#"))
        self.assertIn("vendor lock-in", lowered)
        self.assertIn("sov-client", lowered)
        self.assertIn("cli-first", lowered)
        self.assertIn("ears", lowered)
        self.assertIn("the system shall", lowered)
        self.assertIn("playwright", lowered)
        self.assertIn("--update-snapshots", lowered)
        self.assertIn("sha-256", lowered)
        self.assertIn("gate a", lowered)
        self.assertIn("gate b", lowered)
        self.assertIn("product owner", lowered)
        self.assertIn("tech lead", lowered)

    def test_constitution_mentions_tests_first_and_reviews(self):
        lowered = constitution_template("Demo Project").lower()
        self.assertIn("test", lowered)
        self.assertIn("red", lowered)
        self.assertIn("green", lowered)
        self.assertIn("non-claude", lowered)
        self.assertIn("opposite-family", lowered)

    def test_constitution_mentions_three_layer_oracle(self):
        lowered = constitution_template("Demo Project").lower()
        self.assertIn("3-layer", lowered)
        self.assertIn("oracle", lowered)
        self.assertIn("forbidden", lowered)

    def test_blank_name_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            constitution_template("   ")
        self.assertEqual(ctx.exception.code, "invalid_project_name")

    def test_empty_name_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            constitution_template("")
        self.assertEqual(ctx.exception.code, "invalid_project_name")

    def test_non_string_name_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            constitution_template(None)
        self.assertEqual(ctx.exception.code, "invalid_project_name")

    def test_numeric_name_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            constitution_template(123)
        self.assertEqual(ctx.exception.code, "invalid_project_name")


class TestValidateEarsCriteria(unittest.TestCase):
    def test_ubiquitous_form_passes(self):
        result = validate_ears_criteria([SECOND_EARS])
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "valid")
        self.assertEqual(result["valid_count"], 1)
        self.assertEqual(result["invalid"], [])

    def test_event_driven_form_passes(self):
        result = validate_ears_criteria([VALID_EARS])
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_count"], 1)

    def test_event_driven_without_comma_passes(self):
        result = validate_ears_criteria(
            ["WHEN the user logs in THE SYSTEM SHALL show the home page"]
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_count"], 1)

    def test_state_driven_form_passes(self):
        result = validate_ears_criteria(
            ["WHILE offline mode is active THE SYSTEM SHALL queue outgoing messages locally"]
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_count"], 1)

    def test_unwanted_behavior_form_passes(self):
        result = validate_ears_criteria(
            ["IF the payment fails THEN THE SYSTEM SHALL show a clear error message"]
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_count"], 1)

    def test_optional_feature_form_passes(self):
        result = validate_ears_criteria(
            ["WHERE dark mode is enabled THE SYSTEM SHALL render the dark theme palette"]
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_count"], 1)

    def test_case_insensitive_form_passes(self):
        result = validate_ears_criteria(
            ["when the user logs in, the system shall show the home page"]
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_count"], 1)

    def test_multiple_valid_criteria_pass(self):
        result = validate_ears_criteria([VALID_EARS, SECOND_EARS])
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_count"], 2)
        self.assertEqual(result["invalid"], [])

    def test_tuple_input_passes(self):
        result = validate_ears_criteria((VALID_EARS,))
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_count"], 1)

    def test_empty_list_fails(self):
        result = validate_ears_criteria([])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "empty_criteria")
        self.assertEqual(result["valid_count"], 0)
        self.assertEqual(result["invalid"], [])

    def test_non_sequence_string_fails_as_empty(self):
        result = validate_ears_criteria(VALID_EARS)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "empty_criteria")
        self.assertEqual(result["valid_count"], 0)

    def test_none_fails_as_empty(self):
        result = validate_ears_criteria(None)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "empty_criteria")

    def test_vague_text_without_shall_fails(self):
        result = validate_ears_criteria(["The system should be fast and friendly"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_ears_criteria")
        self.assertEqual(result["valid_count"], 0)
        self.assertEqual(len(result["invalid"]), 1)
        self.assertEqual(result["invalid"][0]["index"], 0)
        self.assertEqual(result["invalid"][0]["text"], "The system should be fast and friendly")
        self.assertTrue(result["invalid"][0]["reason"])

    def test_truncated_shall_fails(self):
        result = validate_ears_criteria(["THE SYSTEM SHALL"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_ears_criteria")
        self.assertEqual(result["valid_count"], 0)
        self.assertEqual(result["invalid"][0]["index"], 0)

    def test_single_word_response_fails(self):
        result = validate_ears_criteria(["THE SYSTEM SHALL go"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["valid_count"], 0)
        self.assertEqual(len(result["invalid"]), 1)

    def test_blank_criterion_fails(self):
        result = validate_ears_criteria(["   "])
        self.assertFalse(result["ok"])
        self.assertEqual(result["valid_count"], 0)
        self.assertEqual(len(result["invalid"]), 1)

    def test_mixed_valid_and_invalid_reports_index(self):
        result = validate_ears_criteria([VALID_EARS, "be fast please", SECOND_EARS])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_ears_criteria")
        self.assertEqual(result["valid_count"], 2)
        self.assertEqual(len(result["invalid"]), 1)
        self.assertEqual(result["invalid"][0]["index"], 1)
        self.assertEqual(result["invalid"][0]["text"], "be fast please")

    def test_when_without_shall_fails(self):
        result = validate_ears_criteria(["WHEN the user clicks the button does something"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["valid_count"], 0)


class FilesystemCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.root = self.base / "repo"
        self.root.mkdir(parents=True)

    def _spec_dir(self, name="spec_kit", spec_body=None, tasks_body=None):
        spec_dir = self.root / name
        spec_dir.mkdir(parents=True, exist_ok=True)
        _write(spec_dir, "constitution.md", constitution_template("Demo"))
        _write(spec_dir, "spec.md", spec_body if spec_body is not None else "- " + VALID_EARS + "\n- " + SECOND_EARS + "\n")
        _write(spec_dir, "plan.md", "# Plan\nBuild in small steps.\n")
        _write(spec_dir, "tasks.md", tasks_body if tasks_body is not None else "- [ ] Implement the gate\n- [ ] Verify the gate\n")
        return spec_dir


class TestValidateSpecKitDir(FilesystemCase):
    def test_complete_spec_kit_dir_passes(self):
        spec_dir = self._spec_dir()
        result = validate_spec_kit_dir(spec_dir)
        self.assertTrue(result["ok"])
        self.assertEqual(result["ears_count"], 2)
        self.assertEqual(result["errors"], [])
        self.assertIn("constitution.md", result["files"])
        self.assertIn("spec.md", result["files"])
        self.assertIn("plan.md", result["files"])
        self.assertIn("tasks.md", result["files"])

    def test_spec_dir_accepts_string_path(self):
        spec_dir = self._spec_dir()
        result = validate_spec_kit_dir(str(spec_dir))
        self.assertTrue(result["ok"])
        self.assertEqual(result["ears_count"], 2)

    def test_plain_ears_lines_pass(self):
        spec_dir = self._spec_dir(spec_body=VALID_EARS + "\n" + SECOND_EARS + "\n")
        result = validate_spec_kit_dir(spec_dir)
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["ears_count"], 1)

    def test_numbered_ears_lines_pass(self):
        spec_dir = self._spec_dir(spec_body="1. " + VALID_EARS + "\n2. " + SECOND_EARS + "\n")
        result = validate_spec_kit_dir(spec_dir)
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["ears_count"], 1)

    def test_star_bullet_ears_lines_pass(self):
        spec_dir = self._spec_dir(spec_body="* " + VALID_EARS + "\n")
        result = validate_spec_kit_dir(spec_dir)
        self.assertTrue(result["ok"])
        self.assertEqual(result["ears_count"], 1)

    def test_missing_spec_dir_fails_closed(self):
        result = validate_spec_kit_dir(self.root / "does_not_exist")
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "missing_spec_dir")
        self.assertEqual(result["ears_count"], 0)

    def test_spec_path_that_is_a_file_fails_closed(self):
        target = _write(self.root, "not_a_dir.txt", "content")
        result = validate_spec_kit_dir(target)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "missing_spec_dir")

    def test_missing_required_file_fails_closed(self):
        spec_dir = self._spec_dir()
        (spec_dir / "plan.md").unlink()
        result = validate_spec_kit_dir(spec_dir)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "missing_spec_file")
        self.assertTrue(result["errors"])

    def test_empty_required_file_fails_closed(self):
        spec_dir = self._spec_dir()
        _write(spec_dir, "plan.md", "")
        result = validate_spec_kit_dir(spec_dir)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "missing_spec_file")

    def test_missing_ears_criteria_fails_closed(self):
        spec_dir = self._spec_dir(spec_body="# Spec\nThe product will be helpful.\n")
        result = validate_spec_kit_dir(spec_dir)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "missing_ears_criteria")
        self.assertEqual(result["ears_count"], 0)

    def test_malformed_shall_line_fails_closed(self):
        body = "- " + VALID_EARS + "\n- THE SYSTEM SHALL\n"
        spec_dir = self._spec_dir(spec_body=body)
        result = validate_spec_kit_dir(spec_dir)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "missing_ears_criteria")

    def test_vague_shall_line_fails_closed(self):
        spec_dir = self._spec_dir(spec_body="- The user shall be very happy\n")
        result = validate_spec_kit_dir(spec_dir)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "missing_ears_criteria")

    def test_missing_tasks_fails_closed(self):
        spec_dir = self._spec_dir(tasks_body="# Tasks\nDo the work eventually.\n")
        result = validate_spec_kit_dir(spec_dir)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "missing_tasks")

    def test_completed_task_items_count_as_tasks(self):
        spec_dir = self._spec_dir(tasks_body="- [x] Finished item\n")
        result = validate_spec_kit_dir(spec_dir)
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["ears_count"], 1)


class TestComputeAndVerifyManifest(FilesystemCase):
    def _two_files(self):
        _write(self.root, "a.txt", b"alpha")
        _write(self.root, "docs/b.txt", b"beta content")

    def test_compute_manifest_hashes_exact_bytes(self):
        self._two_files()
        manifest = compute_manifest(self.root, ["a.txt", "docs/b.txt"])
        entries = {item["path"]: item["sha256"] for item in manifest["files"]}
        self.assertEqual(entries["a.txt"], hashlib.sha256(b"alpha").hexdigest())
        self.assertEqual(entries["docs/b.txt"], hashlib.sha256(b"beta content").hexdigest())
        self.assertRegex(manifest["manifest_sha256"], r"^[0-9a-f]{64}$")

    def test_compute_manifest_is_deterministic_regardless_of_order(self):
        self._two_files()
        first = compute_manifest(self.root, ["docs/b.txt", "a.txt"])
        second = compute_manifest(self.root, ["a.txt", "docs/b.txt"])
        self.assertEqual(first["manifest_sha256"], second["manifest_sha256"])
        self.assertEqual(first["files"], second["files"])
        self.assertEqual([item["path"] for item in first["files"]], ["a.txt", "docs/b.txt"])

    def test_compute_manifest_sha_matches_canonical_json(self):
        self._two_files()
        manifest = compute_manifest(self.root, ["a.txt", "docs/b.txt"])
        canonical = json.dumps(manifest["files"], separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.assertEqual(manifest["manifest_sha256"], hashlib.sha256(canonical).hexdigest())

    def test_compute_manifest_deduplicates_paths(self):
        self._two_files()
        manifest = compute_manifest(self.root, ["a.txt", "a.txt", "docs/b.txt"])
        self.assertEqual(len(manifest["files"]), 2)
        self.assertEqual([item["path"] for item in manifest["files"]], ["a.txt", "docs/b.txt"])

    def test_compute_manifest_rejects_invalid_repo_root(self):
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(self.base / "missing_root", ["a.txt"])
        self.assertEqual(ctx.exception.code, "invalid_repo_root")

    def test_compute_manifest_rejects_file_as_repo_root(self):
        target = _write(self.root, "a.txt", "alpha")
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(target, ["a.txt"])
        self.assertEqual(ctx.exception.code, "invalid_repo_root")

    def test_compute_manifest_rejects_empty_paths(self):
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(self.root, [])
        self.assertEqual(ctx.exception.code, "empty_manifest_paths")

    def test_compute_manifest_rejects_dotdot_traversal(self):
        _write(self.base, "outside.txt", "outside")
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(self.root, ["../outside.txt"])
        self.assertEqual(ctx.exception.code, "invalid_manifest_path")

    def test_compute_manifest_rejects_nested_dotdot_traversal(self):
        self._two_files()
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(self.root, ["docs/../../outside.txt"])
        self.assertEqual(ctx.exception.code, "invalid_manifest_path")

    def test_compute_manifest_rejects_absolute_path(self):
        self._two_files()
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(self.root, ["/etc/passwd"])
        self.assertEqual(ctx.exception.code, "invalid_manifest_path")

    def test_compute_manifest_rejects_backslash_path(self):
        self._two_files()
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(self.root, ["docs\\b.txt"])
        self.assertEqual(ctx.exception.code, "invalid_manifest_path")

    def test_compute_manifest_rejects_nul_byte_path(self):
        self._two_files()
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(self.root, ["bad\x00.txt"])
        self.assertEqual(ctx.exception.code, "invalid_manifest_path")

    def test_compute_manifest_rejects_missing_file(self):
        self._two_files()
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(self.root, ["missing.txt"])
        self.assertEqual(ctx.exception.code, "missing_manifest_file")

    def test_compute_manifest_rejects_directory_as_file(self):
        (self.root / "subdir").mkdir()
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(self.root, ["subdir"])
        self.assertEqual(ctx.exception.code, "missing_manifest_file")

    def test_compute_manifest_rejects_symlink_escaping_root(self):
        outside = _write(self.base, "outside.txt", "outside bytes")
        link = self.root / "link.txt"
        link.symlink_to(outside)
        with self.assertRaises(PoGateError) as ctx:
            compute_manifest(self.root, ["link.txt"])
        self.assertEqual(ctx.exception.code, "path_escapes_root")

    def test_compute_manifest_allows_symlink_inside_root(self):
        target = _write(self.root, "real.txt", "real bytes")
        link = self.root / "alias.txt"
        link.symlink_to(target)
        manifest = compute_manifest(self.root, ["alias.txt"])
        self.assertEqual(manifest["files"][0]["sha256"], hashlib.sha256(b"real bytes").hexdigest())
        self.assertEqual(manifest["files"][0]["path"], "alias.txt")

    def test_verify_manifest_valid(self):
        self._two_files()
        manifest = compute_manifest(self.root, ["a.txt", "docs/b.txt"])
        result = verify_manifest(self.root, manifest)
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "manifest_valid")
        self.assertFalse(result["gate_reopened"])
        self.assertEqual(result["drifted_paths"], [])
        self.assertEqual(result["missing_paths"], [])
        self.assertEqual(result["expected_sha256"], manifest["manifest_sha256"])
        self.assertEqual(result["actual_sha256"], manifest["manifest_sha256"])

    def test_verify_manifest_detects_post_approval_edit(self):
        self._two_files()
        manifest = compute_manifest(self.root, ["a.txt", "docs/b.txt"])
        _write(self.root, "a.txt", b"alpha edited")
        result = verify_manifest(self.root, manifest)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "manifest_drifted")
        self.assertTrue(result["gate_reopened"])
        self.assertIn("a.txt", result["drifted_paths"])
        self.assertNotEqual(result["actual_sha256"], result["expected_sha256"])

    def test_verify_manifest_detects_deleted_file(self):
        self._two_files()
        manifest = compute_manifest(self.root, ["a.txt", "docs/b.txt"])
        (self.root / "docs" / "b.txt").unlink()
        result = verify_manifest(self.root, manifest)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "manifest_drifted")
        self.assertTrue(result["gate_reopened"])
        self.assertIn("docs/b.txt", result["missing_paths"])

    def test_verify_manifest_detects_tampered_manifest_sha(self):
        self._two_files()
        manifest = compute_manifest(self.root, ["a.txt", "docs/b.txt"])
        tampered = {"manifest_sha256": "0" * 64, "files": [dict(item) for item in manifest["files"]]}
        result = verify_manifest(self.root, tampered)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "manifest_drifted")
        self.assertTrue(result["gate_reopened"])
        self.assertEqual(result["expected_sha256"], "0" * 64)
        self.assertEqual(result["actual_sha256"], manifest["manifest_sha256"])

    def test_verify_manifest_detects_tampered_file_hash(self):
        self._two_files()
        manifest = compute_manifest(self.root, ["a.txt", "docs/b.txt"])
        files = [dict(item) for item in manifest["files"]]
        files[0]["sha256"] = "f" * 64
        tampered = {"manifest_sha256": manifest["manifest_sha256"], "files": files}
        result = verify_manifest(self.root, tampered)
        self.assertFalse(result["ok"])
        self.assertTrue(result["gate_reopened"])
        self.assertIn("a.txt", result["drifted_paths"])

    def test_verify_manifest_rejects_malformed_manifest(self):
        result = verify_manifest(self.root, {"manifest_sha256": "not-hex", "files": []})
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_manifest")
        self.assertTrue(result["gate_reopened"])

    def test_verify_manifest_rejects_empty_manifest_dict(self):
        result = verify_manifest(self.root, {})
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_manifest")

    def test_verify_manifest_rejects_missing_file_entry_fields(self):
        result = verify_manifest(self.root, {"manifest_sha256": "a" * 64, "files": [{"path": "a.txt"}]})
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_manifest")


class TestGateApproval(FilesystemCase):
    def setUp(self):
        super().setUp()
        _write(self.root, "a.txt", b"alpha")
        _write(self.root, "docs/b.txt", b"beta content")
        self.paths = ["a.txt", "docs/b.txt"]
        self.now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)

    def _build(self, **overrides):
        kwargs = {
            "gate": "A",
            "repo": "sovereignworks/sov-qa",
            "head_sha": HEAD_SHA,
            "repo_root": self.root,
            "rel_paths": self.paths,
            "actor": "Alice Owner",
            "quote": "Approved for implementation",
            "now": self.now,
        }
        kwargs.update(overrides)
        return build_gate_approval(**kwargs)

    def _verify(self, approval, **overrides):
        kwargs = {
            "expected_gate": "A",
            "expected_repo": "sovereignworks/sov-qa",
            "expected_head_sha": HEAD_SHA,
            "repo_root": self.root,
            "now": self.now,
        }
        kwargs.update(overrides)
        return verify_gate_approval(approval, **kwargs)

    def test_gate_a_approval_builds_and_verifies(self):
        approval = self._build()
        manifest = compute_manifest(self.root, self.paths)
        self.assertEqual(approval["gate"], "A")
        self.assertEqual(approval["repo"], "sovereignworks/sov-qa")
        self.assertEqual(approval["head_sha"], HEAD_SHA)
        self.assertEqual(approval["actor"], "Alice Owner")
        self.assertEqual(approval["quote"], "Approved for implementation")
        self.assertEqual(approval["authority"], "human_owner")
        self.assertEqual(approval["manifest_sha256"], manifest["manifest_sha256"])
        self.assertEqual(approval["files"], manifest["files"])
        result = self._verify(approval)
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "gate_approved")
        self.assertFalse(result["gate_reopened"])
        self.assertEqual(result["drifted_paths"], [])
        self.assertEqual(result["manifest_sha256"], manifest["manifest_sha256"])

    def test_gate_b_approval_builds_and_verifies(self):
        approval = self._build(gate="B", actor="Bob Tech Lead")
        result = self._verify(approval, expected_gate="B")
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "gate_approved")
        self.assertEqual(approval["gate"], "B")

    def test_gate_approval_strips_actor_and_quote(self):
        approval = self._build(actor="  Alice Owner  ", quote="  Approved  ")
        self.assertEqual(approval["actor"], "Alice Owner")
        self.assertEqual(approval["quote"], "Approved")

    def test_gate_approval_records_expiry(self):
        expires = (self.now + timedelta(days=1)).isoformat()
        approval = self._build(expires_at=expires)
        self.assertEqual(approval["expires_at"], expires)
        result = self._verify(approval, now=self.now + timedelta(hours=1))
        self.assertTrue(result["ok"])

    def test_invalid_gate_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(gate="C")
        self.assertEqual(ctx.exception.code, "invalid_gate")

    def test_invalid_repo_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(repo="no-slash-here")
        self.assertEqual(ctx.exception.code, "invalid_repo")

    def test_invalid_head_sha_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(head_sha="not-a-sha")
        self.assertEqual(ctx.exception.code, "invalid_head_sha")

    def test_blank_actor_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(actor="   ")
        self.assertEqual(ctx.exception.code, "invalid_actor")

    def test_blank_quote_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(quote="")
        self.assertEqual(ctx.exception.code, "invalid_quote")

    def test_invalid_authority_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(authority="robot")
        self.assertEqual(ctx.exception.code, "invalid_authority")

    def test_expired_approval_at_build_rejected(self):
        expires = (self.now - timedelta(hours=1)).isoformat()
        with self.assertRaises(PoGateError) as ctx:
            self._build(expires_at=expires)
        self.assertEqual(ctx.exception.code, "approval_expired")

    def test_expiry_equal_to_now_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(expires_at=self.now.isoformat())
        self.assertEqual(ctx.exception.code, "approval_expired")

    def test_invalid_expires_at_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(expires_at="not-a-timestamp")
        self.assertEqual(ctx.exception.code, "invalid_expires_at")

    def test_editing_file_after_gate_a_reports_living_spec_without_reopening(self):
        approval = self._build()
        _write(self.root, "a.txt", b"alpha changed after approval")
        result = self._verify(approval)
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "living_spec_updated")
        self.assertFalse(result["gate_reopened"])
        self.assertFalse(result["reapproval_required"])
        self.assertIn("a.txt", result["drifted_paths"])
        self.assertEqual(result["what_changed"]["changed_paths"], ["a.txt"])
        self.assertEqual(result["what_changed"]["missing_paths"], [])

    def test_expired_approval_fails_verification(self):
        expires = (self.now + timedelta(hours=1)).isoformat()
        approval = self._build(expires_at=expires)
        result = self._verify(approval, now=self.now + timedelta(hours=2))
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "approval_expired")

    def test_verify_rejects_wrong_gate(self):
        approval = self._build()
        result = self._verify(approval, expected_gate="B")
        self.assertFalse(result["ok"])
        self.assertEqual(result["drifted_paths"], [])

    def test_verify_rejects_wrong_repo(self):
        approval = self._build()
        result = self._verify(approval, expected_repo="other/project")
        self.assertFalse(result["ok"])
        self.assertFalse(result["gate_reopened"])

    def test_verify_rejects_wrong_head_sha(self):
        approval = self._build()
        result = self._verify(approval, expected_head_sha=OTHER_SHA)
        self.assertFalse(result["ok"])
        self.assertFalse(result["gate_reopened"])

    def test_verify_rejects_empty_approval(self):
        result = self._verify({})
        self.assertFalse(result["ok"])
        self.assertEqual(result["drifted_paths"], [])

    def test_verify_rejects_blank_actor_in_approval(self):
        approval = self._build()
        approval["actor"] = "   "
        result = self._verify(approval)
        self.assertFalse(result["ok"])
        self.assertFalse(result["gate_reopened"])

    def test_simulated_owner_allowed_in_sandbox_for_gate_approve(self):
        approval = self._build(authority="simulated_owner_sandbox", sandbox=True)
        self.assertEqual(approval["authority"], "simulated_owner_sandbox")
        self.assertTrue(approval["sandbox"])
        result = self._verify(approval, sandbox=True)
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "gate_approved")

    def test_simulated_owner_requires_sandbox_at_build(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(authority="simulated_owner_sandbox", sandbox=False)
        self.assertEqual(ctx.exception.code, "sandbox_required_for_simulated_owner")

    def test_simulated_owner_forbidden_oracle_rebaseline_at_build(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(authority="simulated_owner_sandbox", sandbox=True, action="oracle_rebaseline")
        self.assertEqual(ctx.exception.code, "simulated_owner_action_forbidden")

    def test_simulated_owner_forbidden_scope_relaxation_at_build(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(authority="simulated_owner_sandbox", sandbox=True, action="scope_relaxation")
        self.assertEqual(ctx.exception.code, "simulated_owner_action_forbidden")

    def test_simulated_owner_forbidden_production_deploy_at_build(self):
        with self.assertRaises(PoGateError) as ctx:
            self._build(authority="simulated_owner_sandbox", sandbox=True, action="production_deploy")
        self.assertEqual(ctx.exception.code, "simulated_owner_action_forbidden")

    def test_verify_simulated_owner_requires_sandbox_context(self):
        approval = self._build(authority="simulated_owner_sandbox", sandbox=True)
        result = self._verify(approval, sandbox=False)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "sandbox_required_for_simulated_owner")

    def test_verify_simulated_owner_requires_approval_sandbox_flag(self):
        approval = self._build(authority="simulated_owner_sandbox", sandbox=True)
        approval["sandbox"] = False
        result = self._verify(approval, sandbox=True)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "sandbox_required_for_simulated_owner")

    def test_verify_simulated_owner_forbidden_action_refused(self):
        approval = self._build(authority="simulated_owner_sandbox", sandbox=True)
        result = self._verify(approval, sandbox=True, action="oracle_rebaseline")
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "simulated_owner_action_forbidden")

    def test_verify_simulated_owner_forbidden_scope_action_refused(self):
        approval = self._build(authority="simulated_owner_sandbox", sandbox=True)
        result = self._verify(approval, sandbox=True, action="scope_relaxation")
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "simulated_owner_action_forbidden")


class TestOracleBundle(FilesystemCase):
    def setUp(self):
        super().setUp()
        _write(self.root, "oracle/journey_one.txt", "journey one steps")
        _write(self.root, "oracle/journey_two.txt", "journey two steps")
        _write(self.root, "oracle/contract_one.txt", "contract payload")
        _write(self.root, "oracle/visual_one.txt", "visual baseline")
        _write(self.root, "oracle/playwright_config.txt", "workers: 1\nretries: 0\n")
        self.journeys = ["oracle/journey_one.txt", "oracle/journey_two.txt"]
        self.contracts = ["oracle/contract_one.txt"]
        self.visuals = ["oracle/visual_one.txt"]
        self.configs = ["oracle/playwright_config.txt"]
        self.all_paths = self.journeys + self.contracts + self.visuals + self.configs

    def _lock(self, **overrides):
        kwargs = {
            "journey_paths": list(reversed(self.journeys)),
            "contract_paths": self.contracts,
            "visual_paths": self.visuals,
            "config_paths": self.configs,
            "approved_by": "Alice Owner",
            "head_sha": HEAD_SHA,
        }
        kwargs.update(overrides)
        return lock_oracle_bundle(self.root, **kwargs)

    def test_lock_oracle_bundle_structure(self):
        lock = self._lock()
        manifest = compute_manifest(self.root, self.all_paths)
        self.assertEqual(lock["schema_version"], 1)
        self.assertEqual(lock["head_sha"], HEAD_SHA)
        self.assertEqual(lock["approved_by"], "Alice Owner")
        self.assertEqual(lock["max_diff_pixel_ratio"], 0.02)
        self.assertTrue(lock["ci_update_snapshots_forbidden"])
        self.assertEqual(lock["layers"]["journeys"], sorted(self.journeys))
        self.assertEqual(lock["layers"]["contracts"], self.contracts)
        self.assertEqual(lock["layers"]["visuals"], self.visuals)
        self.assertEqual(lock["layers"]["config"], self.configs)
        self.assertEqual(lock["manifest_sha256"], manifest["manifest_sha256"])
        self.assertEqual(lock["files"], manifest["files"])

    def test_lock_with_only_journeys_passes(self):
        lock = lock_oracle_bundle(
            self.root,
            journey_paths=self.journeys,
            approved_by="Alice Owner",
            head_sha=HEAD_SHA,
        )
        self.assertEqual(lock["layers"]["journeys"], sorted(self.journeys))
        self.assertEqual(lock["layers"]["contracts"], [])
        self.assertEqual(len(lock["files"]), 2)

    def test_lock_rejects_missing_journeys(self):
        with self.assertRaises(PoGateError) as ctx:
            self._lock(journey_paths=[])
        self.assertEqual(ctx.exception.code, "missing_journey_oracles")

    def test_lock_rejects_tolerance_above_limit(self):
        with self.assertRaises(PoGateError) as ctx:
            self._lock(max_diff_pixel_ratio=0.06)
        self.assertEqual(ctx.exception.code, "invalid_visual_tolerance")

    def test_lock_rejects_negative_tolerance(self):
        with self.assertRaises(PoGateError) as ctx:
            self._lock(max_diff_pixel_ratio=-0.01)
        self.assertEqual(ctx.exception.code, "invalid_visual_tolerance")

    def test_lock_rejects_bool_tolerance(self):
        with self.assertRaises(PoGateError) as ctx:
            self._lock(max_diff_pixel_ratio=True)
        self.assertEqual(ctx.exception.code, "invalid_visual_tolerance")

    def test_lock_accepts_tolerance_at_limit(self):
        lock = self._lock(max_diff_pixel_ratio=0.05)
        self.assertEqual(lock["max_diff_pixel_ratio"], 0.05)
        self.assertTrue(lock["ci_update_snapshots_forbidden"])

    def test_lock_rejects_invalid_head_sha(self):
        with self.assertRaises(PoGateError) as ctx:
            self._lock(head_sha="short")
        self.assertEqual(ctx.exception.code, "invalid_head_sha")

    def test_lock_rejects_blank_approved_by(self):
        with self.assertRaises(PoGateError) as ctx:
            self._lock(approved_by="  ")
        self.assertEqual(ctx.exception.code, "invalid_actor")

    def test_lock_rejects_update_snapshots_flag_in_config(self):
        _write(self.root, "oracle/playwright_config.txt", "npx playwright test --update-snapshots\n")
        with self.assertRaises(PoGateError) as ctx:
            self._lock()
        self.assertEqual(ctx.exception.code, "snapshot_update_forbidden_in_ci")

    def test_lock_rejects_update_snapshots_setting_in_config(self):
        _write(self.root, "oracle/playwright_config.txt", "updateSnapshots: 'all'\n")
        with self.assertRaises(PoGateError) as ctx:
            self._lock()
        self.assertEqual(ctx.exception.code, "snapshot_update_forbidden_in_ci")

    def test_lock_rejects_update_snapshots_in_journey(self):
        _write(self.root, "oracle/journey_one.txt", "run with --update-snapshots please")
        with self.assertRaises(PoGateError) as ctx:
            self._lock()
        self.assertEqual(ctx.exception.code, "snapshot_update_forbidden_in_ci")

    def test_verify_oracle_bundle_valid(self):
        lock = self._lock()
        result = verify_oracle_bundle(self.root, lock)
        self.assertTrue(result["ok"])
        self.assertEqual(result["drifted_paths"], [])
        self.assertEqual(result["missing_paths"], [])

    def test_diff_oracle_bundle_no_changes(self):
        lock = self._lock()
        result = diff_oracle_bundle(self.root, lock)
        self.assertTrue(result["ok"])
        self.assertEqual(result["changed"], [])
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["added"], [])

    def test_diff_oracle_bundle_detects_changed_file(self):
        lock = self._lock()
        _write(self.root, "oracle/contract_one.txt", "contract changed")
        result = diff_oracle_bundle(self.root, lock)
        self.assertFalse(result["ok"])
        self.assertIn("oracle/contract_one.txt", result["changed"])
        self.assertEqual(result["missing"], [])

    def test_diff_oracle_bundle_detects_missing_file(self):
        lock = self._lock()
        (self.root / "oracle" / "visual_one.txt").unlink()
        result = diff_oracle_bundle(self.root, lock)
        self.assertFalse(result["ok"])
        self.assertIn("oracle/visual_one.txt", result["missing"])

    def test_diff_oracle_bundle_detects_added_file(self):
        lock = self._lock()
        _write(self.root, "oracle/extra.txt", "extra oracle")
        result = diff_oracle_bundle(self.root, lock, current_paths=self.all_paths + ["oracle/extra.txt"])
        self.assertFalse(result["ok"])
        self.assertIn("oracle/extra.txt", result["added"])
        self.assertEqual(result["changed"], [])

    def test_verify_oracle_bundle_detects_drift(self):
        lock = self._lock()
        _write(self.root, "oracle/journey_one.txt", "journey changed")
        result = verify_oracle_bundle(self.root, lock)
        self.assertFalse(result["ok"])
        self.assertIn("oracle/journey_one.txt", result["drifted_paths"])

    def test_verify_oracle_bundle_detects_missing_file(self):
        lock = self._lock()
        (self.root / "oracle" / "journey_two.txt").unlink()
        result = verify_oracle_bundle(self.root, lock)
        self.assertFalse(result["ok"])
        self.assertIn("oracle/journey_two.txt", result["missing_paths"])

    def test_verify_oracle_bundle_rescans_forbidden_snapshot_update(self):
        lock = self._lock()
        _write(self.root, "oracle/playwright_config.txt", "run --update-snapshots in ci\n")
        refreshed = compute_manifest(self.root, self.all_paths)
        relocked = dict(lock)
        relocked["manifest_sha256"] = refreshed["manifest_sha256"]
        relocked["files"] = refreshed["files"]
        result = verify_oracle_bundle(self.root, relocked)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "snapshot_update_forbidden_in_ci")

    def test_verify_oracle_bundle_rejects_disabled_ci_guard(self):
        lock = self._lock()
        broken = dict(lock)
        broken["ci_update_snapshots_forbidden"] = False
        result = verify_oracle_bundle(self.root, broken)
        self.assertFalse(result["ok"])
        self.assertIn("drifted_paths", result)

    def test_verify_oracle_bundle_rejects_empty_journeys_layer(self):
        lock = self._lock()
        broken = dict(lock)
        broken["layers"] = {"journeys": [], "contracts": [], "visuals": [], "config": []}
        result = verify_oracle_bundle(self.root, broken)
        self.assertFalse(result["ok"])
        self.assertIn("missing_paths", result)

    def test_verify_oracle_bundle_rejects_excessive_tolerance(self):
        lock = self._lock()
        broken = dict(lock)
        broken["max_diff_pixel_ratio"] = 0.5
        result = verify_oracle_bundle(self.root, broken)
        self.assertFalse(result["ok"])
        self.assertIn("drifted_paths", result)


class TestCanaryState(unittest.TestCase):
    def _running_state(self, **overrides):
        state = {
            "interview_rounds": 1,
            "elapsed_s": 60,
            "tokens_used": 1000,
            "max_story_attempts": 1,
            "no_progress_cycles": 0,
        }
        state.update(overrides)
        return state

    def test_within_caps_is_running(self):
        result = evaluate_canary_state(self._running_state())
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "running")
        self.assertEqual(result["reason"], "within_caps")
        self.assertTrue(result["preserve_evidence"])

    def test_empty_state_is_running(self):
        result = evaluate_canary_state({})
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "running")
        self.assertEqual(result["reason"], "within_caps")

    def test_exactly_at_caps_is_still_running(self):
        state = self._running_state(
            interview_rounds=8,
            elapsed_s=7200,
            tokens_used=500000,
            max_story_attempts=3,
            no_progress_cycles=1,
        )
        result = evaluate_canary_state(state)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "running")

    def test_interview_rounds_cap_blocks(self):
        result = evaluate_canary_state(self._running_state(interview_rounds=9))
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reason"], "max_interview_rounds_exceeded")
        self.assertEqual(result["cap_hit"], "max_interview_rounds")
        self.assertTrue(result["preserve_evidence"])

    def test_elapsed_cap_blocks(self):
        result = evaluate_canary_state(self._running_state(elapsed_s=7201))
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "max_elapsed_s_exceeded")
        self.assertEqual(result["cap_hit"], "max_elapsed_s")
        self.assertTrue(result["preserve_evidence"])

    def test_tokens_cap_blocks(self):
        result = evaluate_canary_state(self._running_state(tokens_used=500001))
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "max_tokens_exceeded")
        self.assertEqual(result["cap_hit"], "max_tokens")
        self.assertTrue(result["preserve_evidence"])

    def test_attempts_per_story_cap_blocks(self):
        result = evaluate_canary_state(self._running_state(max_story_attempts=4))
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "max_attempts_per_story_exceeded")
        self.assertEqual(result["cap_hit"], "max_attempts_per_story")
        self.assertTrue(result["preserve_evidence"])

    def test_no_progress_cap_blocks_at_limit(self):
        result = evaluate_canary_state(self._running_state(no_progress_cycles=2))
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "max_no_progress_cycles_exceeded")
        self.assertEqual(result["cap_hit"], "max_no_progress_cycles")
        self.assertTrue(result["preserve_evidence"])

    def test_custom_caps_are_enforced(self):
        result = evaluate_canary_state(
            self._running_state(tokens_used=11), caps={"max_tokens": 10}
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "max_tokens_exceeded")
        self.assertEqual(result["cap_hit"], "max_tokens")

    def test_custom_caps_can_raise_limit(self):
        result = evaluate_canary_state(
            self._running_state(tokens_used=600000), caps={"max_tokens": 700000}
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "running")

    def test_non_positive_cap_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            evaluate_canary_state(self._running_state(), caps={"max_tokens": 0})
        self.assertEqual(ctx.exception.code, "invalid_canary_caps")

    def test_bool_cap_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            evaluate_canary_state(self._running_state(), caps={"max_tokens": True})
        self.assertEqual(ctx.exception.code, "invalid_canary_caps")

    def test_negative_cap_rejected(self):
        with self.assertRaises(PoGateError) as ctx:
            evaluate_canary_state(self._running_state(), caps={"max_elapsed_s": -5})
        self.assertEqual(ctx.exception.code, "invalid_canary_caps")

    def test_stopped_canary_blocks(self):
        result = evaluate_canary_state(self._running_state(stopped=True))
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reason"], "canary_stopped")
        self.assertTrue(result["preserve_evidence"])

    def test_checklist_modified_by_simulated_owner_blocks(self):
        result = evaluate_canary_state(
            self._running_state(checklist_modified_by_simulated_owner=True)
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reason"], "simulated_owner_self_dealing_blocked")
        self.assertTrue(result["preserve_evidence"])

    def test_oracle_modified_by_simulated_owner_blocks(self):
        result = evaluate_canary_state(
            self._running_state(oracle_modified_by_simulated_owner=True)
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "simulated_owner_self_dealing_blocked")
        self.assertTrue(result["preserve_evidence"])

    def test_owner_accepted_all_gates_met_is_releasable(self):
        state = self._running_state(
            owner_accepted=True,
            frozen_checklist_passed=True,
            build_sha=HEAD_SHA,
            accepted_build_sha=HEAD_SHA,
            oracle_verified=True,
        )
        result = evaluate_canary_state(state)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "releasable")
        self.assertEqual(result["reason"], "canary_releasable")
        self.assertEqual(result["build_sha"], HEAD_SHA)
        self.assertTrue(result["preserve_evidence"])

    def test_owner_accepted_build_sha_mismatch_blocks(self):
        state = self._running_state(
            owner_accepted=True,
            frozen_checklist_passed=True,
            build_sha=HEAD_SHA,
            accepted_build_sha=OTHER_SHA,
            oracle_verified=True,
        )
        result = evaluate_canary_state(state)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reason"], "releasability_gate_unmet")
        self.assertTrue(result["preserve_evidence"])

    def test_owner_accepted_without_frozen_checklist_blocks(self):
        state = self._running_state(
            owner_accepted=True,
            frozen_checklist_passed=False,
            build_sha=HEAD_SHA,
            accepted_build_sha=HEAD_SHA,
            oracle_verified=True,
        )
        result = evaluate_canary_state(state)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "releasability_gate_unmet")

    def test_owner_accepted_without_oracle_verification_blocks(self):
        state = self._running_state(
            owner_accepted=True,
            frozen_checklist_passed=True,
            build_sha=HEAD_SHA,
            accepted_build_sha=HEAD_SHA,
            oracle_verified=False,
        )
        result = evaluate_canary_state(state)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "releasability_gate_unmet")

    def test_owner_accepted_with_blank_build_sha_blocks(self):
        state = self._running_state(
            owner_accepted=True,
            frozen_checklist_passed=True,
            build_sha="",
            accepted_build_sha="",
            oracle_verified=True,
        )
        result = evaluate_canary_state(state)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "releasability_gate_unmet")

    def test_cap_breach_takes_priority_over_releasability(self):
        state = self._running_state(
            tokens_used=999999,
            owner_accepted=True,
            frozen_checklist_passed=True,
            build_sha=HEAD_SHA,
            accepted_build_sha=HEAD_SHA,
            oracle_verified=True,
        )
        result = evaluate_canary_state(state)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "max_tokens_exceeded")
        self.assertEqual(result["status"], "blocked")

    def test_stop_canary_returns_blocked_copy(self):
        state = self._running_state()
        stopped = stop_canary(state, reason="budget_review", actor="mark")
        self.assertTrue(stopped["stopped"])
        self.assertEqual(stopped["stop_reason"], "budget_review")
        self.assertEqual(stopped["stopped_by"], "mark")
        self.assertEqual(stopped["status"], "blocked")
        self.assertTrue(stopped["preserve_evidence"])
        self.assertEqual(stopped["interview_rounds"], 1)

    def test_stop_canary_does_not_mutate_input(self):
        state = self._running_state()
        snapshot = dict(state)
        stopped = stop_canary(state)
        self.assertEqual(state, snapshot)
        self.assertNotIn("stopped", state)
        self.assertIsNot(stopped, state)

    def test_stop_canary_defaults(self):
        stopped = stop_canary(self._running_state())
        self.assertEqual(stopped["stop_reason"], "operator_stop")
        self.assertEqual(stopped["stopped_by"], "mark")
        self.assertTrue(stopped["stopped"])

    def test_stopped_state_from_stop_canary_evaluates_blocked(self):
        stopped = stop_canary(self._running_state())
        result = evaluate_canary_state(stopped)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "canary_stopped")
        self.assertEqual(result["status"], "blocked")


class TestCli(FilesystemCase):
    def test_cli_constitution_success(self):
        code, output = _run_cli(["constitution", "--project", "Demo Project"])
        self.assertEqual(code, 0)
        self.assertIn("Demo Project", output)
        self.assertIn("Gate A", output)

    def test_cli_validate_spec_success_json(self):
        spec_dir = self._spec_dir()
        code, output = _run_cli(["validate-spec", "--spec-dir", str(spec_dir)])
        data = json.loads(output)
        self.assertEqual(code, 0)
        self.assertTrue(data["ok"])
        self.assertGreaterEqual(data["ears_count"], 1)

    def test_cli_validate_spec_failure_json(self):
        code, output = _run_cli(["validate-spec", "--spec-dir", str(self.root / "missing_spec")])
        data = json.loads(output)
        self.assertEqual(code, 1)
        self.assertFalse(data["ok"])
        self.assertEqual(data["reason"], "missing_spec_dir")

    def test_cli_manifest_success_json(self):
        _write(self.root, "a.txt", b"alpha")
        code, output = _run_cli(["manifest", "--repo-root", str(self.root), "a.txt"])
        data = json.loads(output)
        self.assertEqual(code, 0)
        self.assertRegex(data["manifest_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(data["files"][0]["path"], "a.txt")
        self.assertEqual(data["files"][0]["sha256"], hashlib.sha256(b"alpha").hexdigest())

    def test_cli_manifest_missing_file_fails(self):
        code, output = _run_cli(["manifest", "--repo-root", str(self.root), "missing.txt"])
        data = json.loads(output)
        self.assertEqual(code, 1)
        self.assertFalse(data["ok"])
        self.assertEqual(data["reason"], "missing_manifest_file")

    def test_cli_verify_oracle_success_json(self):
        _write(self.root, "oracle/journey_one.txt", "journey steps")
        _write(self.root, "oracle/playwright_config.txt", "workers: 1\n")
        lock = lock_oracle_bundle(
            self.root,
            journey_paths=["oracle/journey_one.txt"],
            config_paths=["oracle/playwright_config.txt"],
            approved_by="Alice Owner",
            head_sha=HEAD_SHA,
        )
        lock_file = _write(self.root, "oracle_lock.json", json.dumps(lock))
        code, output = _run_cli(
            ["verify-oracle", "--repo-root", str(self.root), "--lock-file", str(lock_file)]
        )
        data = json.loads(output)
        self.assertEqual(code, 0)
        self.assertTrue(data["ok"])

    def test_cli_verify_oracle_drift_fails_json(self):
        _write(self.root, "oracle/journey_one.txt", "journey steps")
        lock = lock_oracle_bundle(
            self.root,
            journey_paths=["oracle/journey_one.txt"],
            approved_by="Alice Owner",
            head_sha=HEAD_SHA,
        )
        lock_file = _write(self.root, "oracle_lock.json", json.dumps(lock))
        _write(self.root, "oracle/journey_one.txt", "journey changed after lock")
        code, output = _run_cli(
            ["verify-oracle", "--repo-root", str(self.root), "--lock-file", str(lock_file)]
        )
        data = json.loads(output)
        self.assertEqual(code, 1)
        self.assertFalse(data["ok"])
        self.assertIn("oracle/journey_one.txt", data["drifted_paths"])

    def test_cli_eval_canary_running_json(self):
        state = {"interview_rounds": 1, "elapsed_s": 10, "tokens_used": 100}
        state_file = _write(self.root, "canary_state.json", json.dumps(state))
        code, output = _run_cli(["eval-canary", "--state-file", str(state_file)])
        data = json.loads(output)
        self.assertEqual(code, 0)
        self.assertTrue(data["ok"])
        self.assertEqual(data["status"], "running")
        self.assertEqual(data["reason"], "within_caps")

    def test_cli_eval_canary_blocked_json(self):
        state = {"interview_rounds": 1, "tokens_used": 500001}
        state_file = _write(self.root, "canary_state.json", json.dumps(state))
        code, output = _run_cli(["eval-canary", "--state-file", str(state_file)])
        data = json.loads(output)
        self.assertEqual(code, 1)
        self.assertFalse(data["ok"])
        self.assertEqual(data["status"], "blocked")
        self.assertEqual(data["reason"], "max_tokens_exceeded")

    def test_cli_eval_canary_releasable_json(self):
        state = {
            "owner_accepted": True,
            "frozen_checklist_passed": True,
            "build_sha": HEAD_SHA,
            "accepted_build_sha": HEAD_SHA,
            "oracle_verified": True,
        }
        state_file = _write(self.root, "canary_state.json", json.dumps(state))
        code, output = _run_cli(["eval-canary", "--state-file", str(state_file)])
        data = json.loads(output)
        self.assertEqual(code, 0)
        self.assertEqual(data["status"], "releasable")
        self.assertEqual(data["build_sha"], HEAD_SHA)

    def test_cli_usage_error_returns_two(self):
        code, output = _run_cli([])
        self.assertEqual(code, 2)
        self.assertIsInstance(output, str)



class TestRound2ReviewRegressions(FilesystemCase):
    def test_post_approval_symlink_escape_with_identical_bytes(self):
        content = "# Vision\nApproved vision.\n"
        _write(self.root, "docs/vision.md", content)
        manifest = compute_manifest(self.root, ["docs/vision.md"])
        approval = build_gate_approval(
            gate="A",
            repo="sovereignworks/sov-qa",
            head_sha=HEAD_SHA,
            repo_root=self.root,
            rel_paths=["docs/vision.md"],
            actor="mark",
            quote="Gate A approved",
        )
        initial_manifest = verify_manifest(self.root, manifest)
        self.assertTrue(initial_manifest["ok"])
        initial_approval = verify_gate_approval(
            approval,
            expected_gate="A",
            expected_repo="sovereignworks/sov-qa",
            expected_head_sha=HEAD_SHA,
            repo_root=self.root,
        )
        self.assertTrue(initial_approval["ok"])

        ext_dir = tempfile.TemporaryDirectory()
        self.addCleanup(ext_dir.cleanup)
        ext_root = Path(ext_dir.name)
        _write(ext_root, "vision.md", content)
        internal_path = self.root / "docs" / "vision.md"
        external_path = ext_root / "vision.md"
        self.assertEqual(internal_path.read_bytes(), external_path.read_bytes())
        internal_path.unlink()
        internal_path.symlink_to(external_path)
        self.assertTrue(internal_path.is_symlink())
        self.assertEqual(internal_path.read_bytes(), external_path.read_bytes())

        manifest_result = verify_manifest(self.root, manifest)
        self.assertFalse(manifest_result["ok"])
        self.assertTrue(manifest_result["gate_reopened"])
        self.assertIn("docs/vision.md", manifest_result["drifted_paths"])

        approval_result = verify_gate_approval(
            approval,
            expected_gate="A",
            expected_repo="sovereignworks/sov-qa",
            expected_head_sha=HEAD_SHA,
            repo_root=self.root,
        )
        self.assertFalse(approval_result["ok"])
        self.assertTrue(approval_result["gate_reopened"])
        self.assertIn("docs/vision.md", approval_result["drifted_paths"])

    def test_gate_b_drift_and_sandbox_forbidden_actions(self):
        spec_content = "# Spec\nGate B specification.\n"
        journey_content = "test('journey', async () => {});\n"
        _write(self.root, "spec/spec.md", spec_content)
        _write(self.root, "oracle/journey.spec.ts", journey_content)
        approval = build_gate_approval(
            gate="B",
            repo="sovereignworks/sov-qa",
            head_sha=HEAD_SHA,
            repo_root=self.root,
            rel_paths=["spec/spec.md", "oracle/journey.spec.ts"],
            actor="mark",
            quote="Gate B approved",
        )
        initial = verify_gate_approval(
            approval,
            expected_gate="B",
            expected_repo="sovereignworks/sov-qa",
            expected_head_sha=HEAD_SHA,
            repo_root=self.root,
        )
        self.assertTrue(initial["ok"])

        _write(
            self.root,
            "oracle/journey.spec.ts",
            "test('journey', async () => { /* drifted */ });\n",
        )
        result = verify_gate_approval(approval, expected_gate="B", expected_repo="sovereignworks/sov-qa", expected_head_sha=HEAD_SHA, repo_root=self.root)
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "living_spec_updated")
        self.assertFalse(result["gate_reopened"])
        self.assertFalse(result["reapproval_required"])
        self.assertEqual(result["what_changed"], {"changed_paths": ["oracle/journey.spec.ts"], "missing_paths": []})
        self.assertEqual(result["architecture_changes"], [])
        arch_result = verify_gate_approval(approval, expected_gate="B", expected_repo="sovereignworks/sov-qa", expected_head_sha=HEAD_SHA, repo_root=self.root, architecture_changes=["new_database"])
        self.assertIn("new_database", ARCHITECTURE_CHANGE_CLASSES)
        self.assertFalse(arch_result["ok"])
        self.assertEqual(arch_result["reason"], "architecture_change_requires_reapproval")
        self.assertTrue(arch_result["gate_reopened"])
        self.assertTrue(arch_result["reapproval_required"])
        self.assertEqual(arch_result["what_changed"], {"changed_paths": ["oracle/journey.spec.ts"], "missing_paths": []})
        self.assertEqual(arch_result["architecture_changes"], ["new_database"])

        _write(self.root, "oracle/journey.spec.ts", journey_content)

        expected_forbidden = {
            "oracle_rebaseline",
            "scope_relaxation",
            "modify_releasability_checklist",
            "production_deploy",
        }
        self.assertEqual(set(SANDBOX_FORBIDDEN_ACTIONS), expected_forbidden)
        self.assertEqual(len(SANDBOX_FORBIDDEN_ACTIONS), 4)

        sandbox_approval = build_gate_approval(
            gate="B",
            repo="sovereignworks/sov-qa",
            head_sha=HEAD_SHA,
            repo_root=self.root,
            rel_paths=["spec/spec.md", "oracle/journey.spec.ts"],
            actor="simulated-owner",
            quote="Sandbox Gate B approved",
            authority="simulated_owner_sandbox",
            sandbox=True,
            action="gate_approve",
        )
        sandbox_initial = verify_gate_approval(
            sandbox_approval,
            expected_gate="B",
            expected_repo="sovereignworks/sov-qa",
            expected_head_sha=HEAD_SHA,
            repo_root=self.root,
            sandbox=True,
            action="gate_approve",
        )
        self.assertTrue(sandbox_initial["ok"])

        for forbidden in sorted(SANDBOX_FORBIDDEN_ACTIONS):
            with self.subTest(action=forbidden):
                with self.assertRaises(PoGateError) as build_ctx:
                    build_gate_approval(
                        gate="B",
                        repo="sovereignworks/sov-qa",
                        head_sha=HEAD_SHA,
                        repo_root=self.root,
                        rel_paths=["spec/spec.md", "oracle/journey.spec.ts"],
                        actor="simulated-owner",
                        quote="Sandbox attempted forbidden action",
                        authority="simulated_owner_sandbox",
                        sandbox=True,
                        action=forbidden,
                    )
                self.assertEqual(
                    build_ctx.exception.code,
                    "simulated_owner_action_forbidden",
                )

                verify_result = verify_gate_approval(
                    sandbox_approval,
                    expected_gate="B",
                    expected_repo="sovereignworks/sov-qa",
                    expected_head_sha=HEAD_SHA,
                    repo_root=self.root,
                    sandbox=True,
                    action=forbidden,
                )
                self.assertFalse(verify_result["ok"])
                self.assertEqual(
                    verify_result["reason"],
                    "simulated_owner_action_forbidden",
                )

    def test_oracle_layers_files_membership_mismatch(self):
        _write(self.root, "oracle/journey_main.txt", "journey main\n")
        _write(self.root, "oracle/contract_api.json", '{"ok": true}\n')
        lock = lock_oracle_bundle(
            self.root,
            journey_paths=["oracle/journey_main.txt"],
            contract_paths=["oracle/contract_api.json"],
            approved_by="Alice Owner",
            head_sha=HEAD_SHA,
        )
        initial = verify_oracle_bundle(self.root, lock)
        self.assertTrue(initial["ok"])
        self.assertEqual(
            lock["layers"]["journeys"], ["oracle/journey_main.txt"]
        )
        self.assertEqual(
            lock["layers"]["contracts"], ["oracle/contract_api.json"]
        )

        lock_missing_layer = json.loads(json.dumps(lock))
        lock_missing_layer["layers"]["contracts"] = []
        self.assertEqual(lock_missing_layer["files"], lock["files"])
        self.assertEqual(
            lock_missing_layer["manifest_sha256"], lock["manifest_sha256"]
        )
        self.assertEqual(
            lock_missing_layer["layers"]["journeys"],
            ["oracle/journey_main.txt"],
        )
        result_missing = verify_oracle_bundle(self.root, lock_missing_layer)
        self.assertFalse(result_missing["ok"])
        self.assertEqual(result_missing["reason"], "invalid_oracle_lock")

        _write(self.root, "oracle/unmanifested.json", '{"extra": true}\n')
        lock_unmanifested = json.loads(json.dumps(lock))
        lock_unmanifested["layers"]["contracts"] = [
            "oracle/contract_api.json",
            "oracle/unmanifested.json",
        ]
        self.assertEqual(lock_unmanifested["files"], lock["files"])
        self.assertEqual(
            lock_unmanifested["manifest_sha256"], lock["manifest_sha256"]
        )
        self.assertEqual(
            lock_unmanifested["layers"]["journeys"],
            ["oracle/journey_main.txt"],
        )
        result_unmanifested = verify_oracle_bundle(
            self.root, lock_unmanifested
        )
        self.assertFalse(result_unmanifested["ok"])
        self.assertEqual(result_unmanifested["reason"], "invalid_oracle_lock")

        single_lock = lock_oracle_bundle(
            self.root,
            journey_paths=["oracle/journey_main.txt"],
            contract_paths=[],
            approved_by="Alice Owner",
            head_sha=HEAD_SHA,
        )
        lock_removed_file = json.loads(json.dumps(lock))
        lock_removed_file["files"] = single_lock["files"]
        lock_removed_file["manifest_sha256"] = single_lock["manifest_sha256"]
        lock_removed_file["layers"]["journeys"] = [
            "oracle/journey_main.txt",
            "oracle/contract_api.json",
        ]
        self.assertEqual(
            {entry["path"] for entry in lock_removed_file["files"]},
            {"oracle/journey_main.txt"},
        )
        self.assertTrue(lock_removed_file["layers"]["journeys"])
        result_removed = verify_oracle_bundle(self.root, lock_removed_file)
        self.assertFalse(result_removed["ok"])
        self.assertEqual(result_removed["reason"], "invalid_oracle_lock")

    def test_stop_and_anti_self_dealing_override_releasability(self):
        base = {
            "owner_accepted": True,
            "frozen_checklist_passed": True,
            "build_sha": HEAD_SHA,
            "accepted_build_sha": HEAD_SHA,
            "oracle_verified": True,
            "checklist_modified_by_simulated_owner": False,
            "oracle_modified_by_simulated_owner": False,
            "stopped": False,
            "elapsed_seconds": 60,
            "max_elapsed_seconds": 3600,
            "duration_seconds": 60,
            "max_duration_seconds": 3600,
            "error_count": 0,
            "max_error_count": 5,
            "error_rate": 0.0,
            "max_error_rate": 0.05,
            "p95_latency_ms": 100,
            "max_p95_latency_ms": 500,
            "latency_ms": 100,
            "max_latency_ms": 500,
        }
        baseline = evaluate_canary_state(dict(base))
        self.assertTrue(baseline["ok"])
        self.assertEqual(baseline["status"], "releasable")
        self.assertTrue(baseline["preserve_evidence"])

        stopped_state = stop_canary(
            dict(base), reason="operator_halt", actor="mark"
        )
        self.assertIs(stopped_state["stopped"], True)
        self.assertEqual(stopped_state["status"], "blocked")
        self.assertIs(stopped_state["preserve_evidence"], True)
        stopped_result = evaluate_canary_state(stopped_state)
        self.assertIs(stopped_result["ok"], False)
        self.assertEqual(stopped_result["status"], "blocked")
        self.assertEqual(stopped_result["reason"], "canary_stopped")
        self.assertIs(stopped_result["preserve_evidence"], True)

        checklist_result = evaluate_canary_state(
            {**base, "checklist_modified_by_simulated_owner": True}
        )
        self.assertFalse(checklist_result["ok"])
        self.assertEqual(checklist_result["status"], "blocked")
        self.assertEqual(
            checklist_result["reason"], "simulated_owner_self_dealing_blocked"
        )
        self.assertTrue(checklist_result["preserve_evidence"])

        oracle_result = evaluate_canary_state(
            {**base, "oracle_modified_by_simulated_owner": True}
        )
        self.assertFalse(oracle_result["ok"])
        self.assertEqual(oracle_result["status"], "blocked")
        self.assertEqual(
            oracle_result["reason"], "simulated_owner_self_dealing_blocked"
        )
        self.assertTrue(oracle_result["preserve_evidence"])

    def test_cli_malformed_json_verify_oracle_and_eval_canary(self):
        _write(self.root, "bad.json", "{not valid json")
        bad_path = str(self.root / "bad.json")

        code, out = _run_cli(["verify-oracle", "--repo-root", str(self.root), "--lock-file", bad_path])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertEqual(data["reason"], "invalid_json_file")

        code, out = _run_cli(["eval-canary", "--state-file", bad_path])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertEqual(data["reason"], "invalid_json_file")

    def test_expiry_timestamp_with_seconds(self):
        _write(self.root, "docs/vision.md", "# Vision\nExpiry test.\n")
        for expires_at in (
            "2030-01-01T00:00:00Z",
            "2030-01-01T00:00:00.250+00:00",
        ):
            with self.subTest(expires_at=expires_at):
                approval = build_gate_approval(
                    gate="A",
                    repo="sovereignworks/sov-qa",
                    head_sha=HEAD_SHA,
                    repo_root=self.root,
                    rel_paths=["docs/vision.md"],
                    actor="mark",
                    quote="Gate A approved with expiry",
                    expires_at=expires_at,
                )
                result = verify_gate_approval(
                    approval,
                    expected_gate="A",
                    expected_repo="sovereignworks/sov-qa",
                    expected_head_sha=HEAD_SHA,
                    repo_root=self.root,
                )
                self.assertTrue(result["ok"])
                self.assertFalse(result["gate_reopened"])



class TestLivingSpecAndPrSeparation(TestGateApproval):
    def test_architecture_change_classes_constant(self):
        self.assertEqual(set(ARCHITECTURE_CHANGE_CLASSES), {"new_database", "new_external_service", "new_cost_class"})
        self.assertEqual(len(ARCHITECTURE_CHANGE_CLASSES), 3)

    def test_constitution_template_reflects_living_spec_and_pr_lock(self):
        template = constitution_template("Demo Project")
        normalized = " ".join(template.lower().split())
        self.assertIn("Demo Project", template)
        self.assertIn("living", normalized)
        self.assertIn("direction", normalized)
        self.assertIn("what changed", normalized)
        self.assertIn("new database", normalized)
        self.assertIn("new external service", normalized)
        self.assertIn("new cost class", normalized)
        self.assertIn("same pr", normalized)
        self.assertIn("opposite-family", normalized)

    def test_verify_gate_approval_all_architecture_classes_and_invalid(self):
        for change_class in sorted(ARCHITECTURE_CHANGE_CLASSES):
            with self.subTest(change_class=change_class):
                approval = self._build()
                result = self._verify(approval, architecture_changes=[change_class])
                self.assertFalse(result["ok"])
                self.assertEqual(result["reason"], "architecture_change_requires_reapproval")
                self.assertTrue(result["gate_reopened"])
                self.assertTrue(result["reapproval_required"])
        approval = self._build()
        result = self._verify(approval, architecture_changes=["ui_color"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_architecture_change")
        approval = self._build()
        result = self._verify(approval, architecture_changes="new_database")
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_architecture_change")

    def test_tampered_manifest_in_approval_fails_closed(self):
        approval = self._build()
        approval["manifest_sha256"] = "0" * 64
        result = self._verify(approval)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_manifest")
        self.assertTrue(result["gate_reopened"])
        self.assertTrue(result["reapproval_required"])

    def test_verify_gate_approval_symlink_escape_fails_closed(self):
        approval = self._build()
        original_bytes = (self.root / "a.txt").read_bytes()
        outside_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(outside_tmp.cleanup)
        outside_path = Path(outside_tmp.name) / "outside_a.txt"
        outside_path.write_bytes(original_bytes)
        (self.root / "a.txt").unlink()
        (self.root / "a.txt").symlink_to(outside_path)
        result = self._verify(approval)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "path_escapes_root")
        self.assertTrue(result["gate_reopened"])
        self.assertTrue(result["reapproval_required"])

    def test_summarize_sprint_changes_all_paths(self):
        approval = self._build()
        result = summarize_sprint_changes(self.root, approval, current_paths=["a.txt", "docs/b.txt"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "no_changes")
        self.assertEqual(result["changed_paths"], [])
        self.assertEqual(result["missing_paths"], [])
        self.assertEqual(result["added_paths"], [])
        self.assertFalse(result["reapproval_required"])
        _write(self.root, "a.txt", b"alpha sprint change")
        (self.root / "docs/b.txt").unlink()
        _write(self.root, "c.txt", b"gamma")
        result = summarize_sprint_changes(self.root, approval, current_paths=["a.txt", "c.txt"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "sprint_changes_summarized")
        self.assertEqual(result["changed_paths"], ["a.txt"])
        self.assertEqual(result["missing_paths"], ["docs/b.txt"])
        self.assertEqual(result["added_paths"], ["c.txt"])
        self.assertFalse(result["reapproval_required"])
        result = summarize_sprint_changes(self.root, approval, current_paths=["a.txt", "c.txt"], architecture_changes=["new_cost_class"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "architecture_change_requires_reapproval")
        self.assertTrue(result["reapproval_required"])
        self.assertEqual(result["architecture_changes"], ["new_cost_class"])
        result = summarize_sprint_changes(self.root, approval, current_paths=["../outside.txt"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_manifest_path")

    def test_check_pr_oracle_separation_strict(self):
        result = check_pr_oracle_separation(changed_paths=["src/app.py"], oracle_paths=["tests/oracle.spec.ts"], author_family="openai")
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "pr_separation_satisfied")
        self.assertFalse(result["requires_cross_family_review"])
        result = check_pr_oracle_separation(changed_paths=["tests/oracle.spec.ts"], oracle_paths=["tests/oracle.spec.ts"], author_family="openai")
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "pr_separation_satisfied")
        self.assertFalse(result["requires_cross_family_review"])
        result = check_pr_oracle_separation(changed_paths=["src/app.py", "tests/oracle.spec.ts"], oracle_paths=["tests/oracle.spec.ts"], author_family="openai", cross_family_approved=False)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "same_pr_oracle_and_code_requires_cross_family_review")
        self.assertTrue(result["requires_cross_family_review"])
        result = check_pr_oracle_separation(changed_paths=["src/app.py", "tests/oracle.spec.ts"], oracle_paths=["tests/oracle.spec.ts"], author_family="openai", reviewer_family="OpenAI", cross_family_approved=True)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "same_pr_oracle_and_code_requires_cross_family_review")
        self.assertTrue(result["requires_cross_family_review"])
        for bad_family in ("unknown", "", "   "):
            with self.subTest(author_family=bad_family):
                result = check_pr_oracle_separation(changed_paths=["src/app.py", "tests/oracle.spec.ts"], oracle_paths=["tests/oracle.spec.ts"], author_family=bad_family, reviewer_family="meta", cross_family_approved=True)
                self.assertFalse(result["ok"])
                self.assertEqual(result["reason"], "same_pr_oracle_and_code_requires_cross_family_review")
                self.assertTrue(result["requires_cross_family_review"])
        result = check_pr_oracle_separation(changed_paths=["src/app.py", "tests/oracle.spec.ts"], oracle_paths=["tests/oracle.spec.ts"], author_family="meta", reviewer_family="unknown", cross_family_approved=True)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "same_pr_oracle_and_code_requires_cross_family_review")
        self.assertTrue(result["requires_cross_family_review"])
        result = check_pr_oracle_separation(changed_paths=["src/app.py", "tests/oracle.spec.ts"], oracle_paths=["tests/oracle.spec.ts"], author_family="openai", reviewer_family="meta", cross_family_approved=True)
        self.assertTrue(result["ok"])
        self.assertEqual(result["reason"], "cross_family_review_verified")
        self.assertTrue(result["requires_cross_family_review"])
        result = check_pr_oracle_separation(changed_paths=["src/app.py", "tests/oracle.spec.ts"], oracle_paths=["tests/oracle.spec.ts"], author_family="openai", reviewer_family="meta", cross_family_approved=False)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "same_pr_oracle_and_code_requires_cross_family_review")
        self.assertTrue(result["requires_cross_family_review"])
        result = check_pr_oracle_separation(changed_paths=["src/app.py", "tests/oracle.spec.ts"], oracle_paths=["tests/oracle.spec.ts"], author_family="openai", reviewer_family="meta")
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "same_pr_oracle_and_code_requires_cross_family_review")
        self.assertTrue(result["requires_cross_family_review"])
        result = check_pr_oracle_separation(changed_paths=["../escape.py"], oracle_paths=["tests/oracle.spec.ts"], author_family="openai")
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "invalid_manifest_path")

    def test_cli_check_pr_separation_exact_exit_codes(self):
        distinct_payload = {"changed_paths": ["src/app.py", "tests/oracle.spec.ts"], "oracle_paths": ["tests/oracle.spec.ts"], "author_family": "openai", "reviewer_family": "meta", "cross_family_approved": True}
        _write(self.root, "pr_distinct.json", json.dumps(distinct_payload).encode())
        code, stdout = _run_cli(["check-pr-separation", "--pr-file", str(self.root / "pr_distinct.json")])
        data = json.loads(stdout)
        self.assertEqual(code, 0)
        self.assertIs(data["ok"], True)
        self.assertEqual(data["reason"], "cross_family_review_verified")
        same_payload = {"changed_paths": ["src/app.py", "tests/oracle.spec.ts"], "oracle_paths": ["tests/oracle.spec.ts"], "author_family": "openai", "reviewer_family": "OpenAI", "cross_family_approved": True}
        _write(self.root, "pr_same.json", json.dumps(same_payload).encode())
        code, stdout = _run_cli(["check-pr-separation", "--pr-file", str(self.root / "pr_same.json")])
        data = json.loads(stdout)
        self.assertEqual(code, 1)
        self.assertIs(data["ok"], False)
        self.assertEqual(data["reason"], "same_pr_oracle_and_code_requires_cross_family_review")
        trap_payload = {"changed_paths": ["src/app.py", "tests/oracle.spec.ts"], "oracle_paths": ["tests/oracle.spec.ts"], "author_family": "openai", "reviewer_family": "meta", "cross_family_approved": "false"}
        _write(self.root, "pr_trap.json", json.dumps(trap_payload).encode())
        code, stdout = _run_cli(["check-pr-separation", "--pr-file", str(self.root / "pr_trap.json")])
        data = json.loads(stdout)
        self.assertEqual(code, 1)
        self.assertIs(data["ok"], False)
        self.assertEqual(data["reason"], "same_pr_oracle_and_code_requires_cross_family_review")
        _write(self.root, "pr_bad.json", b"{bad")
        code, stdout = _run_cli(["check-pr-separation", "--pr-file", str(self.root / "pr_bad.json")])
        data = json.loads(stdout)
        self.assertEqual(code, 1)
        self.assertIs(data["ok"], False)
        self.assertEqual(data["reason"], "invalid_json_file")

    def test_oracle_rejects_boolean_numeric_and_dynamic_update_snapshots(self):
        _write(self.root, "oracle/journey.spec.ts", "test('journey', async () => {});\n")
        for raw in ("true", "1", "process.env.UPD"):
            with self.subTest(update_snapshots=raw):
                _write(self.root, "oracle/playwright.config.ts", "export default { updateSnapshots: " + raw + " };\n")
                with self.assertRaises(PoGateError) as ctx:
                    lock_oracle_bundle(self.root, journey_paths=["oracle/journey.spec.ts"], config_paths=["oracle/playwright.config.ts"], approved_by="Alice Owner", head_sha=HEAD_SHA)
                self.assertEqual(str(ctx.exception), "snapshot_update_forbidden_in_ci")
        for raw in ('"none"', "false"):
            with self.subTest(update_snapshots=raw):
                _write(self.root, "oracle/playwright.config.ts", "export default { updateSnapshots: " + raw + " };\n")
                result = lock_oracle_bundle(self.root, journey_paths=["oracle/journey.spec.ts"], config_paths=["oracle/playwright.config.ts"], approved_by="Alice Owner", head_sha=HEAD_SHA)
                self.assertIsNotNone(result)
        _write(self.root, "oracle/playwright.config.ts", 'const cfg = {}; cfg["updateSnapshots"] = "all"; export default cfg;\n')
        with self.assertRaises(PoGateError) as ctx:
            lock_oracle_bundle(self.root, journey_paths=["oracle/journey.spec.ts"], config_paths=["oracle/playwright.config.ts"], approved_by="Alice Owner", head_sha=HEAD_SHA)
        self.assertEqual(str(ctx.exception), "snapshot_update_forbidden_in_ci")
        _write(self.root, "oracle/playwright.config.ts", 'const cfg = {}; cfg["updateSnapshots"] = "none"; export default cfg;\n')
        result = lock_oracle_bundle(self.root, journey_paths=["oracle/journey.spec.ts"], config_paths=["oracle/playwright.config.ts"], approved_by="Alice Owner", head_sha=HEAD_SHA)
        self.assertIsNotNone(result)

    def test_verify_gate_approval_validates_approved_at(self):
        for case in ("missing", "none", "malformed", "future"):
            with self.subTest(case=case):
                approval = self._build(expires_at="2026-01-02T00:00:00Z")
                if case == "missing":
                    approval.pop("approved_at")
                elif case == "none":
                    approval["approved_at"] = None
                elif case == "malformed":
                    approval["approved_at"] = "not-a-timestamp"
                else:
                    approval["approved_at"] = "2026-01-01T12:01:00Z"
                result = self._verify(approval)
                self.assertFalse(result["ok"])
                self.assertEqual(result["reason"], "invalid_approved_at")
        with self.subTest(case="approved_at_equals_expires_at"):
            approval = self._build(expires_at="2026-01-02T00:00:00Z")
            approval["approved_at"] = "2026-01-01T11:00:00Z"
            approval["expires_at"] = "2026-01-01T11:00:00Z"
            result = self._verify(approval)
            self.assertIs(result["ok"], False)
            self.assertEqual(result["reason"], "invalid_approved_at")
        with self.subTest(case="approved_at_after_expires_at"):
            approval = self._build(expires_at="2026-01-02T00:00:00Z")
            approval["approved_at"] = "2026-01-01T11:00:00Z"
            approval["expires_at"] = "2026-01-01T10:00:00Z"
            result = self._verify(approval)
            self.assertIs(result["ok"], False)
            self.assertEqual(result["reason"], "invalid_approved_at")


if __name__ == "__main__":
    unittest.main()
