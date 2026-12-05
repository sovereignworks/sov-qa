import json
import unittest

from sov_qa.pr_picker import AUTO_LABEL
from sov_qa.pr_picker import REVIEW_APP_ID
from sov_qa.pr_picker import REVIEW_CHECK_NAME
from sov_qa.pr_picker import has_current_review_check
from sov_qa.pr_picker import pick_review_candidates


OWNER = "sovereignworks"
REPO = "sov-agent"
SHA = "1234567890abcdef1234567890abcdef12345678"
BASE_SHA = "abcdef1234567890abcdef1234567890abcdef12"
GITHUB_TOKEN = "tok_read_test_1234567890"
REVIEW_COMPLETED_AT = "2026-12-05T05:24:00Z"
REVIEW_STARTED_AT = "2026-12-05T05:23:00Z"
CI_FAILED_COMPLETED_AT = "2026-12-05T16:35:00Z"
CI_GREEN_COMPLETED_AT = "2026-12-05T16:43:42Z"
CI_GREEN_STARTED_AT = "2026-12-05T16:40:00Z"


class FakeResponse:
    def __init__(self, body):
        self._body = body
        self.status = 200
        self.headers = {}

    def read(self, n=-1):
        if n is None or n < 0:
            return self._body
        return self._body[:n]

    def getcode(self):
        return self.status

    def close(self):
        return None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class FakeOpener:
    def __init__(self, check_runs):
        self.check_runs = list(check_runs)
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        body = json.dumps(
            {
                "total_count": len(self.check_runs),
                "check_runs": self.check_runs,
            }
        ).encode("utf-8")
        return FakeResponse(body)


def make_pr():
    return {
        "number": 49,
        "state": "open",
        "draft": False,
        "labels": [{"name": AUTO_LABEL}],
        "head": {"sha": SHA},
        "base": {"sha": BASE_SHA},
        "updated_at": "2026-12-05T16:45:00Z",
        "user": {"login": "sovworks-author[bot]"},
    }


def ci_not_green_text():
    return (
        f"head_sha: {SHA}\n"
        "verdict: REWORK\n"
        "reviewer_family: ci\n"
        "reviewer_call_id: ci_not_green\n"
        "author_family: openai\n"
        "\n"
        "reported_verdict: REWORK\n"
        "ci_not_green: CI failed on current head; rework required."
    )


def ci_not_green_code_header_text():
    return (
        f"head_sha: {SHA}\n"
        "verdict: REWORK\n"
        "code: ci_not_green\n"
        "\n"
        "Required CI checks were not green when this review was made."
    )


def real_rework_text():
    return (
        "reviewer_family: meta\n"
        "reviewer_call_id: " + "a" * 32 + "\n"
        "verdict: REWORK\n"
        "decision: REWORK\n"
        "\n"
        "The reviewer found real defects. "
        "This prose mentions ci_not_green only as background."
    )


def make_review_check(check_id, summary, completed_at=REVIEW_COMPLETED_AT):
    return {
        "id": check_id,
        "name": REVIEW_CHECK_NAME,
        "head_sha": SHA,
        "status": "completed",
        "conclusion": "failure",
        "started_at": REVIEW_STARTED_AT,
        "completed_at": completed_at,
        "app": {"id": REVIEW_APP_ID},
        "output": {
            "title": f"{REVIEW_CHECK_NAME}: REWORK",
            "summary": summary,
        },
    }


def make_ci_check(
    check_id,
    name,
    conclusion="success",
    status="completed",
    started_at=CI_GREEN_STARTED_AT,
    completed_at=CI_GREEN_COMPLETED_AT,
):
    return {
        "id": check_id,
        "name": name,
        "head_sha": SHA,
        "status": status,
        "conclusion": conclusion if status == "completed" else None,
        "started_at": started_at,
        "completed_at": completed_at,
        "app": {"id": 100001},
        "output": {
            "title": name,
            "summary": name,
            "text": "",
        },
    }


def failed_pg17_check(check_id=2):
    return make_ci_check(
        check_id,
        "test-pg17",
        conclusion="failure",
        started_at="2026-12-05T16:30:00Z",
        completed_at=CI_FAILED_COMPLETED_AT,
    )


def green_pg17_check(check_id=3):
    return make_ci_check(
        check_id,
        "test-pg17",
        conclusion="success",
        started_at=CI_GREEN_STARTED_AT,
        completed_at=CI_GREEN_COMPLETED_AT,
    )


class PrPickerCiNotGreenStaleTest(unittest.TestCase):
    def has_current(self, check_runs, required_ci_checks=None):
        kwargs = {}
        if required_ci_checks is not None:
            kwargs["required_ci_checks"] = required_ci_checks
        return has_current_review_check(
            OWNER,
            REPO,
            SHA,
            github_token=GITHUB_TOKEN,
            opener=FakeOpener(check_runs),
            require_success=False,
            **kwargs,
        )

    def pick(self, check_runs, required_ci_checks=None):
        kwargs = {}
        if required_ci_checks is not None:
            kwargs["required_ci_checks"] = required_ci_checks
        return pick_review_candidates(
            OWNER,
            REPO,
            [make_pr()],
            github_token=GITHUB_TOKEN,
            opener=FakeOpener(check_runs),
            **kwargs,
        )

    def test_stale_ci_not_green_review_is_repicked_after_later_green_ci(self):
        variants = [
            ("plain", ci_not_green_text()),
            ("code_header", ci_not_green_code_header_text()),
        ]
        for variant_name, review_text in variants:
            for required in (None, ["test-pg17"]):
                with self.subTest(
                    variant=variant_name,
                    required_ci_checks=required,
                ):
                    check_runs = [
                        make_review_check(1, review_text),
                        failed_pg17_check(),
                        green_pg17_check(),
                    ]
                    self.assertIs(
                        self.has_current(check_runs, required_ci_checks=required),
                        False,
                    )
                    candidates = self.pick(
                        check_runs,
                        required_ci_checks=required,
                    )
                    self.assertEqual([item["pr"] for item in candidates], [49])
                    self.assertEqual(len(candidates), 1)
                    self.assertEqual(candidates[0]["head_sha"], SHA)
                    self.assertEqual(candidates[0]["base_sha"], BASE_SHA)
                    self.assertEqual(candidates[0]["owner"], OWNER)
                    self.assertEqual(candidates[0]["repo"], REPO)

    def test_real_rework_is_not_repicked_even_after_later_green_ci(self):
        for required in (None, ["test-pg17"]):
            with self.subTest(required_ci_checks=required):
                check_runs = [
                    make_review_check(1, real_rework_text()),
                    failed_pg17_check(),
                    green_pg17_check(),
                ]
                self.assertIs(
                    self.has_current(check_runs, required_ci_checks=required),
                    True,
                )
                self.assertEqual(
                    self.pick(check_runs, required_ci_checks=required),
                    [],
                )

                mixed_check_runs = [
                    make_review_check(1, ci_not_green_code_header_text()),
                    make_review_check(4, real_rework_text()),
                    failed_pg17_check(),
                    green_pg17_check(),
                ]
                self.assertEqual(
                    self.pick(mixed_check_runs, required_ci_checks=required),
                    [],
                )

                earlier_real_later_stale_check_runs = [
                    make_review_check(
                        1,
                        real_rework_text(),
                        completed_at="2026-12-05T05:20:00Z",
                    ),
                    make_review_check(
                        4,
                        ci_not_green_code_header_text(),
                        completed_at=REVIEW_COMPLETED_AT,
                    ),
                    failed_pg17_check(),
                    green_pg17_check(),
                ]
                self.assertIs(
                    self.has_current(
                        earlier_real_later_stale_check_runs,
                        required_ci_checks=required,
                    ),
                    True,
                )
                self.assertEqual(
                    self.pick(
                        earlier_real_later_stale_check_runs,
                        required_ci_checks=required,
                    ),
                    [],
                )

    def test_ci_still_red_or_pending_does_not_repick_ci_not_green(self):
        review = make_review_check(1, ci_not_green_code_header_text())
        cases = [
            (
                "failed_latest_pg17",
                [
                    review,
                    make_ci_check(
                        2,
                        "test-pg17",
                        conclusion="failure",
                        started_at="2026-12-05T16:40:00Z",
                        completed_at=CI_GREEN_COMPLETED_AT,
                    ),
                ],
                (None, ["test-pg17"]),
            ),
            (
                "pending_second_check",
                [
                    review,
                    green_pg17_check(),
                    make_ci_check(
                        4,
                        "lint",
                        status="in_progress",
                        started_at="2026-12-05T16:41:00Z",
                        completed_at=None,
                    ),
                ],
                (None, ["test-pg17", "lint"]),
            ),
            (
                "failed_second_check",
                [
                    review,
                    green_pg17_check(),
                    make_ci_check(
                        4,
                        "lint",
                        conclusion="failure",
                        started_at="2026-12-05T16:41:00Z",
                        completed_at="2026-12-05T16:44:00Z",
                    ),
                ],
                (None, ["test-pg17", "lint"]),
            ),
            (
                "newer_in_progress_rerun",
                [
                    review,
                    green_pg17_check(),
                    make_ci_check(
                        4,
                        "test-pg17",
                        status="in_progress",
                        started_at="2026-12-05T16:50:00Z",
                        completed_at=None,
                    ),
                ],
                (None, ["test-pg17"]),
            ),
            (
                "no_ci_checks",
                [review],
                (None, ["test-pg17"]),
            ),
            (
                "missing_required_check",
                [review, green_pg17_check()],
                (["test-pg17", "lint"],),
            ),
        ]
        for case_name, check_runs, required_options in cases:
            for required_option in required_options:
                with self.subTest(
                    case=case_name,
                    required_ci_checks=required_option,
                ):
                    self.assertIs(
                        self.has_current(
                            check_runs,
                            required_ci_checks=required_option,
                        ),
                        True,
                    )
                    self.assertEqual(
                        self.pick(check_runs, required_ci_checks=required_option),
                        [],
                    )

    def test_green_ci_completed_before_or_at_ci_not_green_review_is_not_repicked(self):
        cases = [
            (
                "green_before_review",
                make_ci_check(
                    2,
                    "test-pg17",
                    conclusion="success",
                    started_at="2026-12-05T05:18:00Z",
                    completed_at="2026-12-05T05:20:00Z",
                ),
            ),
            (
                "green_at_review_time",
                make_ci_check(
                    2,
                    "test-pg17",
                    conclusion="success",
                    started_at="2026-12-05T05:22:00Z",
                    completed_at="2026-12-05T05:24:00Z",
                ),
            ),
            (
                "green_missing_completed_at",
                make_ci_check(
                    2,
                    "test-pg17",
                    conclusion="success",
                    started_at=CI_GREEN_STARTED_AT,
                    completed_at=None,
                ),
            ),
            (
                "green_invalid_completed_at",
                make_ci_check(
                    2,
                    "test-pg17",
                    conclusion="success",
                    started_at=CI_GREEN_STARTED_AT,
                    completed_at="not-a-timestamp",
                ),
            ),
        ]
        for case_name, green_check in cases:
            for required in (None, ["test-pg17"]):
                with self.subTest(
                    case=case_name,
                    required_ci_checks=required,
                ):
                    check_runs = [
                        make_review_check(1, ci_not_green_code_header_text()),
                        green_check,
                    ]
                    self.assertIs(
                        self.has_current(check_runs, required_ci_checks=required),
                        True,
                    )
                    self.assertEqual(
                        self.pick(check_runs, required_ci_checks=required),
                        [],
                    )


if __name__ == "__main__":
    unittest.main()
