"""Owner-qualified external product enrollment prevents cross-owner collisions."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sov_qa.policy import assert_external_product_repo, load_enrolled_repos


class TestOwnerQualifiedEnrollment(unittest.TestCase):
    def _load(self, data: dict) -> dict:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "enrolled-repos.json"
            p.write_text(json.dumps(data), encoding="utf-8")
            return load_enrolled_repos(p)

    def test_preserves_foreign_owner_and_prevents_collision(self) -> None:
        enrolled = self._load({
            "owner": "sovereignworks",
            "external_product_repos": ["sov-workflow", "markcromwell/cromwell-hq"],
        })
        self.assertEqual(enrolled["external_product_repos"], ("sov-workflow", "markcromwell/cromwell-hq"))
        self.assertEqual(assert_external_product_repo("sov-workflow", enrolled), ("sovereignworks", "sov-workflow"))
        self.assertEqual(
            assert_external_product_repo("sovereignworks/sov-workflow", enrolled),
            ("sovereignworks", "sov-workflow"),
        )
        self.assertEqual(
            assert_external_product_repo("markcromwell/cromwell-hq", enrolled),
            ("markcromwell", "cromwell-hq"),
        )
        # Case-insensitive exact match works for the enrolled foreign owner
        self.assertEqual(
            assert_external_product_repo("MarkCromwell/Cromwell-HQ", enrolled),
            ("MarkCromwell", "Cromwell-HQ"),
        )
        # Foreign repo MUST NOT match default owner (bare or qualified)
        with self.assertRaisesRegex(PermissionError, "^repo_not_enrolled:sovereignworks/cromwell-hq$"):
            assert_external_product_repo("cromwell-hq", enrolled)
        with self.assertRaisesRegex(PermissionError, "^repo_not_enrolled:sovereignworks/cromwell-hq$"):
            assert_external_product_repo("sovereignworks/cromwell-hq", enrolled)
        # Default-owner repo MUST NOT match foreign owner
        with self.assertRaisesRegex(PermissionError, "^owner_mismatch:markcromwell$"):
            assert_external_product_repo("markcromwell/sov-workflow", enrolled)
        # Unenrolled foreign owner rejected
        with self.assertRaisesRegex(PermissionError, "^owner_mismatch:otherorg$"):
            assert_external_product_repo("otherorg/cromwell-hq", enrolled)

    def test_internal_repo_still_forbidden_under_foreign_owner(self) -> None:
        with self.assertRaisesRegex(PermissionError, "^internal_repo_forbidden:sov-qa$"):
            self._load({
                "owner": "sovereignworks",
                "external_product_repos": ["markcromwell/sov-qa"],
            })
        enrolled = {"owner": "sovereignworks", "external_product_repos": ("markcromwell/sov-qa",)}
        with self.assertRaisesRegex(PermissionError, "^internal_repo_forbidden:sov-qa$"):
            assert_external_product_repo("markcromwell/sov-qa", enrolled)

    def test_same_owner_qualified_entry_stays_distinct(self) -> None:
        enrolled = self._load({
            "owner": "sovereignworks",
            "external_product_repos": ["sovereignworks/sov-canary"],
        })
        self.assertEqual(enrolled["external_product_repos"], ("sovereignworks/sov-canary",))
        self.assertEqual(assert_external_product_repo("sov-canary", enrolled), ("sovereignworks", "sov-canary"))
        with self.assertRaisesRegex(PermissionError, "^owner_mismatch:markcromwell$"):
            assert_external_product_repo("markcromwell/sov-canary", enrolled)


if __name__ == "__main__":
    unittest.main()
