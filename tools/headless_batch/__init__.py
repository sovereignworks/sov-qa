"""Durable, gate-preserving headless batch runner package for SovWorks.

This package is intentionally decoupled from ``sov_qa`` runtime modules so it
can be version-controlled, reviewed, and tested offline without altering
protected baseline files or deployed production paths.
"""
from tools.headless_batch.receipts import (
    AuthorCallbackAgent,
    atomic_write_json,
    build_author_callback_binding,
    check_allowed_story_files,
    classify_advisory_size_violations,
    run_with_preserved_snapshot,
    utc_now,
)
from tools.headless_batch.resilience import (
    build_progress_snapshot,
    classify_failure_kind,
    format_progress_event_body,
    run_reconciled_transient_retry,
)
from tools.headless_batch.runner import CanonicalFactoryBatchRunner

__all__ = [
    "AuthorCallbackAgent",
    "CanonicalFactoryBatchRunner",
    "atomic_write_json",
    "build_author_callback_binding",
    "build_progress_snapshot",
    "check_allowed_story_files",
    "classify_advisory_size_violations",
    "classify_failure_kind",
    "format_progress_event_body",
    "run_reconciled_transient_retry",
    "run_with_preserved_snapshot",
    "utc_now",
]
