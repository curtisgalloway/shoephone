<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# M4b — End to end through the runner, and the approve page

Plan: [recipe jobs](../superpowers/plans/2026-12-09-recipe-jobs.md#m4b--end-to-end-through-the-runner-and-the-approve-page).
Evidence: [M4b](../evidence/M4b.md).

## 2026-12-14T19:03-08:00 — Opening

Goal: the second half of M4, the plan's steps 5 to 7. The real runner takes
a recipe job from the poll to its finish (validate, submit, wait, claim,
check, run, report), journals it, and recovers it after a restart; it
uploads its catalog; the approve page shows a recipe and rebuilds the bytes
it signs. Backlog items B7, B9, B16, B18 and B20 bind this milestone.

Starting revision: `d6debbc`, the head of M4a's branch, whose pull request
was open. Branch `recipes-m4b`, no pre-existing working-tree changes. The
orchestrating session rebases this branch after M4a merges, so nothing at
or before `d6debbc` is touched here. The closing review is the
orchestrating session's.

First action, before any edit: the starting commit was exported to a
private run directory and the library test subset from B18
(`cargo test --lib -- server:: notify:: store:: recipe`) was started there
thirty times, so the measurement is of the starting commit and not of a
tree being edited.

## 2026-12-14T19:06-08:00 — Observation

B18 reproduces at the starting commit: 3 of 30 subset runs failed, each
with one failing test, three different tests:

- `notify::tests::non_2xx_is_an_error_and_a_closed_port_is_an_error`: the
  error was not "HTTP 403". This is not an executor test. Its stand-in
  server reads once and answers; when the request arrives in two pieces
  the server closes with data unread, and the client can see a reset in
  place of the answer. Not caused by recipes.
- `runner::exec::recipe::tests::a_last_line_without_a_newline_is_read`: the
  run returned no fields where one was expected.
- `runner::exec::recipe::tests::the_bypass_runs_the_staged_copy_and_removes_it`:
  `run.success()` was false.

Neither executor failure says what the run looked like. The exported copy's
test helper now prints the run, the log, the record file and whether the
process holds descriptor 3, and sixty more runs are going.
