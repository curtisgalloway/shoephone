<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# M4b — End to end through the runner, and the approve page

Plan: [recipe jobs](../superpowers/plans/2026-12-09-recipe-jobs.md#m4b--end-to-end-through-the-runner-and-the-approve-page).
Evidence: [M4b](../evidence/M4b.md).

The opening and the first observation were written when they happened. The
entries from 19:07 on were written together at 19:34; each carries the time
the thing happened, taken from the times the commands printed and from the
commit log.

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

## 2026-12-14T19:07-08:00 — Decision

Where a recipe's journal lives. A project's journal is
`state_dir/projects/<name>/journal.json`, and the loop's journal helper
takes any name, so a recipe's claim would have landed under `projects/`
with no change at all. Chosen instead: `state_dir/recipes/<name>/`. Reasons:
a runner from before recipes reads only its configured projects'
directories, so it starts on whatever this one wrote (rollout rule 4); a
recipe's record can never sit where a later project of the same name would
find it; and startup can recover every journal in the directory, including
one for a recipe since removed from the configuration. The run report goes
in the journal entry as one optional field, not written for a trust or an
apply, so their entries stay the bytes they were.

## 2026-12-14T19:07-08:00 — Decision

Rollout rule 2 leaves a choice: a runner with no `[recipes]` table uploads
no catalog, or an empty one. Chosen: nothing at all. "Behaves as before"
then means no request the runner did not make before. The cost is written
in the evidence file: a daemon that expects recipes from such a runner
keeps asking, and a catalog from an earlier run of the runner stays with
the daemon until the daemon restarts.

## 2026-12-14T19:10-08:00 — Observation

The sixty printed runs: 9 failed, all on executor tests, and every failing
run reads the same. `exit_status: None`, about 30 ms after the start, the
log holding only "== exit signal" and the record file empty: the command
was ended by a signal before the script wrote its first line. The process
held descriptor 3 in most of them, which rules out the idea that the
standard library's own pipe had landed on 3. No retry had fired, which
rules out the backlog's guess of a "text file busy" race.

## 2026-12-14T19:11-08:00 — Dead end

Looked for who sends the signal: the group kills in the secret resolver and
the streaming loop, a process id reused after a reap, a guarded descriptor
hit by `dup2`. None fits: every kill is of a child not yet reaped, and
macOS hands out process ids in sequence.

## 2026-12-14T19:11-08:00 — Observation

The operating system keeps a crash report for each of these. All 26 of
today's reports for the test binary have one stack: the child, still inside
`fork`, in the C library's after-fork handler, in the notification
library's handler, aborting on a run-once gate that looks corrupt ("crashed
on child side of fork pre-exec"). The gate is held by a thread of the
parent that the child does not have: another test was inside that library's
first-use setup when this test forked. Only a recipe launch forks, because
it has a `pre_exec` step; Terraform's test launches are spawned.

## 2026-12-14T19:12-08:00 — Decision

Fix B18 at the fork, in test builds on macOS only: call the notification
library once before a recipe is started, so its setup is finished (by this
thread, or by waiting for the one doing it) and stays finished. Weighed:
serializing the executor tests, which would not help the integration tests
that fork beside a daemon's threads; and starting the command without a
`pre_exec` step in tests, which would stop testing the step itself. The
function is empty on Linux and in a deployed build.

## 2026-12-14T19:16-08:00 — Observation

The starting commit with only that change: 80 of 80 subset runs pass, and
no new crash report was written. Before: 12 of 90 failed, 11 of them on an
executor test.

## 2026-12-14T19:22-08:00 — Checkpoint

The runner half is committed ("the runner runs a recipe end to end"): the
loop's recipe branch, the catalog, the journal, the shared character rules,
the log limit, the fix for B18. The four checks pass; `tests/runner_loop.rs`
passes with no test changed.

## 2026-12-14T19:24-08:00 — Decision

What the page shows for an argument. Each one is on a line of its own in
JSON string form, so an empty argument, a space at either end and the
boundary between two arguments can all be seen, and a typed backslash
cannot pass for one of the page's escapes. Anything outside printable ASCII
is shown as an escape and the request is not signed. The page's copy of the
two character rules is compared with the Rust functions at every code
point, so the copy cannot drift without a test failing.

## 2026-12-14T19:27-08:00 — Checkpoint

The page half is committed ("the approve page shows and signs a recipe").
Twenty-eight temporary code changes were then run against the tests.

## 2026-12-14T19:29-08:00 — Observation

Twenty-seven of the twenty-eight made a test fail. The one that did not:
removing the journal's "started" entry before the command runs. No test
could see it, because no test stops a runner in the middle of a command.
A test was added in which the command reads the journal itself.

## 2026-12-14T19:30-08:00 — Decision

From the orchestrating session, after a security review of the page commit:
the description and the secret names are shown but not tied to the signed
bytes, and the page must say so in words and layout, never by color alone.
The scope format does not change. Built as two labeled parts; the question
of binding the display text in a later scope version is backlog B22. Two
more temporary changes (the label dropped; the description moved into the
checked part) each fail the page test.

## 2026-12-14T19:34-08:00 — Checkpoint

Implementation complete, review pending. The four checks pass at `f017118`:
578 passed, 0 failed, 1 ignored. The subset on the final tree: 40 of 40.
All thirty temporary changes fail a test. The records (evidence, plan,
`RUNNER.md`, `AGENTS.md`, this chapter) are committed after this entry.
Open: the closing review, which the orchestrating session runs; then the
fixes, the recheck and the checkpoint commit. Not a closing entry: the
milestone is not complete.

## 2026-12-14T19:40-08:00 — Observation

The review came back: eight verified findings, seven distinct, one medium.
The branch had been rebased onto `main` meanwhile, so the hashes in the
entries above are from before it (`f017118` is now `526bf76`). The medium
one is real and is a copy: `orphan_recipe` was written beside Terraform's
`orphan` and took its shape, including the gap where a claim is journaled,
its answer is lost, and nothing is left to look at the job again.

## 2026-12-14T19:42-08:00 — Decision

How a lost orphan claim is settled. The runner keeps the recipe's name and
the job in memory and, at the top of each pass, asks the daemon for the
job's status: claimed means the claim arrived, so it is reported failed
with nothing run; approved means it did not, and the next poll hands the
job out again; anything else closes the journal entry. Weighed: retrying
the claim blindly, which the daemon refuses as already claimed and which
says nothing about a job that ended another way. Memory is enough: a
restart reads the journal and reports the open claim itself. Terraform's
`orphan` keeps its gap by the orchestrating session's decision (backlog
B23).

## 2026-12-14T19:48-08:00 — Closing

M4b is complete. The fixes are in `d965fa6`; the four checks pass there
(581 passed, 0 failed, 1 ignored) and the library test subset passed
25 of 25 runs. Six more temporary changes, one or two for each fix, each
fail a test. One fix could not be watched working: the page keeps an
argument's spaces by a style rule, and the test harness has no layout
engine, so the test checks the rule and the text and says so. Accepted and
documented: a recipe table that the tighter rules refuse stops the whole
runner from loading, so `RUNNER.md` says to run `check-config` first.
Next: M5, the runner verifies the approval itself.
