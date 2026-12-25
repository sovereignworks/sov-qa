# SovWorks Test Proof Gate (`v1`) — One-Page Standard

> **Rule:** In every `sovereignworks` repository, a change may land **only** when that repository's own test suite ran on the **exact PR `head_sha`**, collected and passed **more than zero** tests, had **zero** failures or errors, and **did not drop** collected or passed counts below the base commit without explicit review.
>
> **Links to POTETO.md:** **P3** (every confirmed failure becomes a deterministic check) and **P6** (tests that are tested — CI cannot pass with removed, gutted, or all-skipped suites).

## 1. Why NOT `output.summary` Markers

HQ's review of draft #1 caught two real defects, both fixed in this revision:

1. **GitHub Actions leaves `output.summary` empty (`len == 0`)** on its own job checks (verified live on `sov-workflow` commit `f63be6bb`). Reading `output.summary` would refuse every real run.
2. **Self-declared markers can be faked** by a PR editing a workflow to print `collected=1, passed=1` or skipping 226 of 227 tests.

## 2. Trusted Design (`sov_qa.test_proof`)

1. Each repo's CI writes `pytest --junitxml=test-results.xml` and uploads it as Actions artifact **`sov-test-junit`** (`actions/upload-artifact` pinned to commit SHA `ea165f8d...`).
2. At merge time, the trusted side (`sov-qa-ship` / reviewer) checks:
   - The **latest** completed `success` check run from pinned **GitHub Actions App ID `15368`** (`details_url` -> `run_id`).
   - Fetches `/repos/{owner}/{repo}/actions/runs/{run_id}` and requires `run.head_sha == pr_head_sha` (**older SHA refused**).
   - Downloads the `sov-test-junit` zip directly from that exact `run_id` (capped at `5 MiB`, strips `Authorization` on redirect, rejects `<!DOCTYPE`/`<!ENTITY>` XML).
   - Enforces every count rule + **base-commit non-regression floor**:

| Check | Refusal code | Catches |
|---|---|---|
| Pinned App `15368`, completed `success`, valid `run_id` | `test_proof_missing_or_untrusted` / `test_proof_check_not_success` | Spoofed/pending/failing checks |
| Artifact `sov-test-junit` unique, non-expired, valid zip & XML | `test_proof_artifact_missing_or_ambiguous` / `test_proof_artifact_invalid` | Format-only CI, non-zip, broken XML |
| Base commit (`pr.base.sha`) proof fetched automatically inside `ship_pr` | `test_proof_base_missing` / `test_proof_base_invalid:*` | Unanchored floor (unless explicit one-time `--test-proof-bootstrap`) |
| `run.head_sha == pr_head_sha` | `test_proof_head_sha_mismatch` | **Result from an older commit** |
| `collected > 0` | `test_proof_no_tests_collected` | **Tests removed / empty suite** |
| `passed > 0` | `test_proof_all_tests_skipped` | **All tests skipped (exit 0)** |
| `failed == 0`, `errors == 0`, sum == `collected` | `test_proof_failures_present` / `test_proof_count_mismatch` | Failures or tampered counts |
| `collected >= base.collected` & `passed >= base.passed` | `test_proof_collected_dropped` / `test_proof_passed_dropped` | **226/227 skipped or `collected=1, passed=1` gutting** |

## 3. Rollout Order: Projects First, Switch Last

`--test-proof-check` defaults to **`None`** (off) in `sov-qa-ship` so landing this verifier does **not** break existing repos before they emit `sov-test-junit`:

1. **Step 1 (now):** Land verifier library + emit `sov-test-junit` in `sov-workflow#60` (first case, 227 tests on `ubuntu-latest`).
2. **Step 2:** Add `sov-test-junit` upload across the remaining repos (org currently has **23** non-archived repos: 17 with workflows, 6 without; `sov-shell` blocked on private sibling deps `the-infinite-codex` + `sov-cover`, desk blocker `b88a4c2`).
3. **Step 3 (switch last):** Enable `--test-proof-check test` per repo only **after** `main` produces verified `sov-test-junit` artifacts for the base-commit floor. Protected `.github/workflows/*.yml` edits remain under two-key/Architect review.
