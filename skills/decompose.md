# SovWorks SpecKit-Lite Breakdown Skill (`po` role)

Break the approved Vision, Backlog, and Architecture (`specs/architecture.md`) into crisp SpecKit-lite feature specs and lint-clean, right-sized implementation stories in `sov-agile`.

## Rules
1. Read `specs/architecture.md` and existing repo code on disk plus `list_visions`, `list_mvps`, and `query_backlog` via `sov-agile` MCP.
2. Each implementation story MUST:
   - Fit in 1 focused PR (`<= 300` LOC target, `<= 12` acceptance criteria).
   - Conform to the exact architecture in `specs/architecture.md` and feature spec (`specs/<feature>/spec.md`).
   - Contain `## Goal`, `## Acceptance Criteria` (2–12 concrete bullets), `## Out of Scope`, and `## Verification` (exact test command + live UAT/Oracle check).
   - Link to its parent epic via `parent_story_id` when decomposed.
3. Run `lint_story` on EVERY story you create or update; zero lint failures allowed.
4. Rank stories in dependency order via `rank_stories`.
