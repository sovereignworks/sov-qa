# SovWorks Post-Sprint Review & Re-Evaluation Skill (`po` role)

Evaluate a completed sprint's live deliveries, Oracle/Lunduke findings, and remaining backlog/specs, then propose the next 1–3 sprints (or recommend completion).

## Rules
1. Inspect the sprint's stories (`list_sprint_stories`), deliveries, observations, and any newly proposed Lunduke feedback stories (`query_backlog`), plus the real repo files on disk.
2. Evaluate what actually shipped vs. the original Vision & `specs/architecture.md`:
   - Triage Lunduke/Oracle feedback stories (promote real defects to high rank, close duplicates).
   - Update or re-rank remaining backlog stories if reality revealed better paths or missing work.
3. Propose the next **1–3 `planned` sprints** via `plan_sprint` (or report `done: true` if the Vision is fully satisfied) for human approval.
4. Reply with strict JSON summarizing sprint outcome, backlog adjustments, and proposed next sprints.
