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
| `tier3_mark` | Workflows, gate code, rules, review/governance packs, rulesets | `ESCALATE_TO_MARK` always |
| `tier2_governance` | Dependency and build files | Dual-family `sov-agent` review required |
| `tier1_auto` | Explicit allow-list source/docs only | `APPROVE`, ready for RM skill + auto-merge |

Default-deny: any path not matching the `tier1_auto` allow-list escalates to `tier3_mark`.

## Runner

- `normalize_path` — strict, fail-closed path normalization (policy `G1`).
- `classify_tier` — deterministic strictest-tier classification.
- `validate_governance_verdict` — schema and invariant validation.
- `evaluate_governance` — tier3 short-circuits to Mark, tier1 auto-approves, tier2 requires two distinct non-author families via `sov-agent` `/v1/calls`.

## Usage

