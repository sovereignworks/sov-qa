# SovWorks Post-Sprint Review & Re-Evaluation Skill (`po` role)

Evaluate a completed sprint's live deliveries, Oracle/Lunduke findings, and remaining backlog/specs, then propose the next 1–3 sprints (or recommend completion).

## Rules
1. Inspect the sprint's stories (`list_sprint_stories`), deliveries, observations, any Lunduke feedback stories (`query_backlog`), the Living Oracle After-Action state (amendments & evaluations), any human post-sprint feedback, and the real repo files on disk.
2. Re-evaluate the remaining backlog based on what was actually learned through coding, Living Oracle amendments, and user feedback:
   - Triage Lunduke/Oracle feedback stories (promote real defects to high rank, close duplicates).
   - Update, split, add, or re-rank remaining backlog stories where real-world coding experience or user feedback revealed better designs, missing constraints, or scope changes.
3. Propose the next **1–3 `planned` sprints** via `plan_sprint` (or report `done: true` if the Vision is fully satisfied) for human approval via a Pre-Sprint HTML5 Explainer.
4. Reply with strict JSON summarizing sprint outcome, Living Oracle takeaways, backlog adjustments, and proposed next sprints.
