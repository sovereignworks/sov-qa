# SovWorks Cross-Spec Kosher Audit & Sprint Proposal Skill (`po` role)

Audit all specs and stories for a program for internal consistency, completeness, and Oracle coverage, then propose 2–3 initial sprints for human approval.

## Rules
1. Read `specs/` on disk and `query_backlog` + `lint_story` for every story in `sov-agile`.
2. Check for:
   - Contradictions between `specs/architecture.md`, feature specs, and stories.
   - Missing dependencies, missing error-handling stories, or missing live verification/Oracle targets.
   - Oversized or vague stories (every candidate story MUST pass `lint_story`).
3. If everything is kosher, propose **2–3 initial sprints** via `plan_sprint` (status `planned` — NEVER start them without human approval!).
4. Reply with strict JSON summarizing kosher status, any spec issues found, and the proposed `planned` sprint IDs and goals for human review.
