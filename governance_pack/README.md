# Helm Governance Knowledge Pack

Data-driven replacement for persistent Helm CLI sessions (Mark decision `8a7bca18`, `b066053e`).
Policy lives in versioned JSON, evaluated deterministically by `sov_qa/governance_runner.py`.
No LLM can override Mark on Tier-3 paths.

## Layout

- `tier_rules.json` — default-deny 3-tier path classification.
- `policies.json` — governance rules `G1`..`G6`.
- `verdict.schema.json` — JSON Schema for governance verdicts.
- `cases/g01..g08` — golden conformance cases with `expected.blocking_policies`.

## Tiers

| Tier | Meaning | Outcome |
|------|---------|---------|
| `tier3_mark` | `.github/workflows/**`, `.github/actions/**`, `CODEOWNERS` at any path, and paths containing `ruleset`, `branch-protection`, or `branch_protection` | Always `ESCALATE_TO_MARK` with zero LLM calls |
| `tier2_governance` | Gate code, rules, review and governance packs, gateway checks, dependency and build files, approved behaviour changes, and default-deny paths | Auto-merge after `APPROVE` from two independent non-author AI families via `sov-agent` and green CI |
| `tier1_auto` | Explicit allow-list source/docs only | `APPROVE`, ready for RM skill + auto-merge |

Unmatched paths default to `tier2_governance` and require dual-family approval.

## Runner

- `normalize_path` — strict, fail-closed path normalization (policy `G1`).
- `classify_tier` — deterministic strictest-tier classification.
- `validate_governance_verdict` — schema and invariant validation.
- `evaluate_governance` — tier3 short-circuits to Mark, tier1 auto-approves, tier2 requires two distinct non-author families via `sov-agent` `/v1/calls`.

## Usage

