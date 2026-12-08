# Gen 4 → Gen 5.1 Lean Rebuild Disposition (`eda8f96`)

Commit `eda8f96` replaced ~42,500 lines of Gen 4 orchestration sprawl with a lean (<2,500 LOC) stdlib core. This document records the explicit keep/retire decision for each removed Gen 4 subsystem so nothing is lost silently.

| Removed Gen 4 Component | Decision | Gen 5.1 Replacement / Rationale |
|---|---|---|
| `red_green_gate` | **Restored & wired** | `sov_qa/red_green.py`, now executed inside `bwrap` during `author.py` on every product PR before push/review. |
| `test_gate` / AST integrity checks | **Restored & wired** | `sov_qa/test_gate.py`, executed on `sov-qa` CI and on changed product test files inside `author.py`. |
| `mutation_gate` | **Restored (targeted)** | `mutmut` installed in `/opt/sovworks/qa-tools-venv` and scaffolded per product via `sov-init-product` (`scripts/mutate.sh` scoped to `core/`/`engine/`). |
| `verifier_evals` / `skill_gate` | **Restored (lean)** | Externalized to `sov-eval` (in `sov-templates`) with real model runs and ablation mode (`full` vs `minimal` prompt) rather than coupling eval fixtures into `sov-qa` runtime. |
| `attack_loop` (Red–Blue attacker/reproducer) | **Replaced** | Replaced by `sov_qa/oracle.py` (**Explore → Freeze → Replay** against real UAT environments with 2x flake-gate, 0-token replay, and PG17 Lunduke feedback stories) + separate `skills/security_scan.md`. |
| `governance_runner` / `governance_pack` (8 cases) | **Retired → mechanical** | Replaced by deterministic GitHub Rulesets, two separated GitHub Apps (`sovworks-builder` + `sovworks-reviewer`), `policy.py` protected paths, and broker `patch_sha256` attestation binding. |
| `review_pack` (24 prose rubric packs) | **Retired** | Replaced by concise, non-poisoning `skills/review.md` with structured evidence enforcement (`review.py`) and per-product deterministic static analysis (`pyright`, `ruff`, `tach`, `vulture`). |
| `merge_job` (custom merge daemon) | **Retired** | Replaced by linear `ship.py` calling GitHub's native ruleset-enforced merge API directly with App-ID-pinned check verification and `provenance.json` receipts. |
