# SovWorks Top-to-Bottom Backlog & Oracle Generation Skill (`po` role)

Given an approved Vision in `sov-agile`, generate the complete top-to-bottom product backlog with behavioral Oracles.

## Rules
1. Read the approved vision (`list_visions`), existing programs/MVPs (`list_mvps`), and PO memory (`po_recall`) via `sov-agile` MCP.
2. Create logical MVPs (`create_mvp`) and top-to-bottom epic/feature stories (`create_story`) covering the entire product scope — core flows, error states, persistence, deployment/smoke, and user-facing Oracles.
3. Every story MUST follow the SpecKit-lite contract (`## Goal`, `## Acceptance Criteria`, `## Out of Scope`, `## Verification`) and include a concrete behavioral **Oracle** (what a real user or headless browser/HTTP test verifies on the live `sov-apps` environment).
4. Run `lint_story` on every created story and fix any lint finding immediately.
5. Summarize the full backlog, MVP ordering, and Oracle plan for human review and approval before Architecture negotiation.
