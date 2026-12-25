# SovWorks Test Proof Gate (`v1`) — One-Page Standard

> **Rule:** In every `sovereignworks` repository, a change may land **only** when that repository's own test suite ran on the **exact PR `head_sha`**, collected and passed **more than zero** tests, and had **zero** failures or errors. Missing check, zero tests, all skipped, or proof from an older commit = **refused**.
>
> **Links to POTETO.md:** **P3** (every confirmed failure becomes a deterministic check) and **P6** (tests that are tested — CI cannot quietly pass with removed or all-skipped suites).

## 1. Machine-Checkable Proof Payload (`sov-test-proof` v1)

Each repository's CI test check (pinned to GitHub Actions App ID `15368`) emits a single marker in its check-run `output.summary`:

```markdown
<!-- sov-test-proof: {"v":1,"head_sha":"<40-hex>","collected":227,"passed":216,"failed":0,"errors":0,"skipped":11} -->
```

Helper `sov_qa.test_proof.parse_junit_xml_to_proof(xml_path, head_sha=...)` derives the exact payload from `pytest --junitxml=...` without extra dependencies.

## 2. Fail-Closed Rules (`sov_qa.test_proof.verify_test_proof`)

A landing is **refused** unless the **latest** completed check run matching the required check name (and pinned App ID `15368`) satisfies **every** rule:

| Check | Refusal code | Catches |
|---|---|---|
| Check exists from pinned App ID `15368`, `status=="completed"`, `conclusion=="success"` | `test_proof_missing_or_untrusted` / `test_proof_check_not_success` | Spoofed/pending/failing checks |
| Valid `<!-- sov-test-proof: {...} -->` JSON (`v == 1`, exact key set, strict `int`, no `bool`) | `test_proof_invalid_payload` | Missing marker, format-only CI, malformed proof |
| `proof.head_sha == pr_head_sha` (40 lowercase hex) | `test_proof_head_sha_mismatch` | **Result from an older commit** |
| `collected > 0` | `test_proof_no_tests_collected` | **Tests removed / empty suite** |
| `passed > 0` | `test_proof_all_tests_skipped` | **All tests skipped (exit 0 in pytest/unittest)** |
| `failed == 0` and `errors == 0` | `test_proof_failures_present` | Any failing or erroring test |
| `passed + failed + errors + skipped == collected` | `test_proof_count_mismatch` | Tampered or truncated summary |

## 3. Repository Audit (`github.com/sovereignworks`, 23 repos)

The brief referenced 14 projects; the live org currently has **23** non-archived repos (**17** with workflows, **6** without):

- **Case 1 (draft live):** `sov-workflow` — [PR #60](https://github.com/sovereignworks/sov-workflow/pull/60) runs `227` tests on `ubuntu-latest` (`216 passed, 11 skipped`), proven green → red → green. Next step after this gate lands: emit the `sov-test-proof` marker from `pytest --junitxml`.
- **Blocked on private deps:** `sov-shell` — tests pass `53/53` locally in `/opt/sovworks/uat/venv`, but `20/21` test files import private `the-infinite-codex` and `sov-cover` at module load; public `ubuntu-latest` needs read-only access or a self-hosted runner (Desk blocker `b88a4c2`).
- **Other 15 repos with workflows (add marker emitter):** `gateway-checks`, `ninth-charter`, `sov`, `sov-agent`, `sov-agile`, `sov-canary`, `sov-client`, `sov-console`, `sov-control`, `sov-cover`, `sov-expert`, `sov-factory`, `sov-manual`, `sov-pub-kit`, `sov-qa`, `the-infinite-codex`.
- **Other 5 repos without workflows (add CI + marker):** `gateway-sandbox` (priv), `sov-app-gateway` (priv), `sov-bt` (priv), `sov-templates` (pub, docs/templates), `sovereignworks.dev` (priv).

## 4. Landing Path

`sov_qa/test_proof.py` and `sov_qa/ship.py` are protected factory gate files: this draft lands only via the **normal two-key road** after independent review and CI green (no emergency bypass, no rule/right change). Enforcement defaults ON in `sov-qa-ship` CLI (`--test-proof-check test`).
