<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# Process log

Where the agent's own process cost time. Findings about the project go in the
plan's backlog, not here.

## 2026-12-14T14:43-08:00 — The plan skipped the design-phase notebook chapter

- Chapter: M1.
- What happened: the plan was written without a `design` notebook chapter,
  which the project-plan skill asks for from the first design session. The
  plan records that the design's "Decisions made" table stands in for it.
- Cost: none measured; the design-phase dead ends (an HTTPS option withdrawn,
  a concurrency answer that reversed the recommendation) live only in the
  pull request text.
- Would have prevented it: reading the lab-notebook skill before writing the
  design, as project-plan says.
- Fix belongs in: the agent's adherence to the `project-plan` skill.

## 2026-12-14T14:56-08:00 — A brief that fixed the admission rules left the hand-out order open

- Chapter: M1.
- What happened: the implementer's brief specified which requests are admitted
  but not the order in which `poll` hands jobs to a runner. The implementer
  picked queued-first; the review found it unsafe; the fix then broke eight
  tests built on the first order.
- Cost: one extra implementer round and a recheck.
- Would have prevented it: reading how the runner consumes `poll` before
  writing the brief. The orchestrator had a research report saying the runner
  acts on a single pending job and did not carry that into the brief.
- Fix belongs in: the `delegate-implementation` skill (a brief for a change
  to a producer should name its consumers' assumptions).

## 2026-12-14T14:56-08:00 — A zsh glob aborted a search command

- Chapter: M1 (during the audits that led to it).
- What happened: an `ls` with unquoted `*` patterns aborted with "no matches
  found" before any path was listed, and the search was redone with `find`.
- Cost: one wasted command.
- Would have prevented it: the source-tree rule on quoting globs already says
  this; it was not followed.
- Fix belongs in: the agent's adherence to the existing instruction.

## 2026-12-14T17:40-08:00 — The planned review could not run in the session that did the milestone

- Chapter: M2.
- What happened: the plan names `review-swarm` for every milestone close.
  The milestone was run by a session that cannot start subagents, so the
  seven reviewers the planner chose could not be launched. The session fell
  back to a self-review and recorded it as one.
- Cost: the milestone closed on a weaker review than planned, and an
  optional follow-up (plan backlog B12) to run the independent one.
- Would have prevented it: the orchestrating session running the review
  itself on the implementer's branch before the checkpoint commit, or the
  plan naming a fallback for sessions that cannot delegate.
- Fix belongs in: the `orchestrate-milestones` skill (say which session runs
  a review that needs subagents).
