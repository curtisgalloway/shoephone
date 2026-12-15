<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# M4a — The daemon knows recipe jobs

Plan: [recipe jobs](../superpowers/plans/2026-12-09-recipe-jobs.md#m4a--the-daemon-knows-recipe-jobs).
Evidence: [M4a](../evidence/M4a.md).

The opening and the three decisions were written at 18:23, before the
first edit. The entries after them were written together at 18:43; each
carries the time the thing happened, taken from the commit log and from
the times on the run logs.

## 2026-12-14T18:23-08:00 — Opening

Goal: the daemon half of M4, the plan's steps 1 to 4. The daemon reads
`[recipes.<name>]`, takes a runner's catalog, files a recipe request at
`POST /api/run`, lists recipes at `GET /api/recipes`, carries a recipe scope
and its display to the approver, hands the claim to the runner, records the
outcome with its declared result fields, and writes a ledger line and sends
a push for every step. The page and the runner's loop are M4b.

The orchestrating session chose the split on 2026-12-14, because M1 to M3
each filled a session. Starting revision: `2cb5d98`, the head of M3's
branch, whose pull request was open; branch `recipes-m4a`; no pre-existing
working-tree changes. The orchestrating session rebases this branch after
M3 merges, so nothing at or before `2cb5d98` is touched here.

No real runner can run a recipe yet, so the tests play the runner over
HTTP, as `tests/jobs.rs` does for Terraform jobs. The closing review is the
orchestrating session's, not this session's.

## 2026-12-14T18:23-08:00 — Decision

What stands between a configured recipe and a queued job. Rollout rule 1
says a request must never hang when no runner can run recipes, and rule 3
says a daemon upgraded before its runner must keep working.

Chosen: a recipe request is admitted only when the recipe is in the
daemon's configuration **and** in the catalog that recipe's own runner has
uploaded to this daemon process. A runner that does not know recipes never
uploads one, so every request for its recipes is refused
`recipe_unavailable` before it is queued: no job, no ledger line, no gate
slot. The catalog also carries each recipe's `timeout_minutes`, which is
what backlog B14 needs.

The catalog is kept in memory only. Weighed against saving it in the state
directory: a saved copy would survive a daemon restart, but it would also
outlive a runner whose configuration changed while the daemon was down,
and it would add a file a rollback has to think about. In memory, a daemon
restart forgets the catalog, so the daemon asks for it again: the answer to
a runner's poll carries the header `shoephone-recipe-catalog: wanted` while
the daemon has recipes configured for that runner and holds no catalog from
it. An older runner ignores the header. M4b's runner uploads at start and
whenever it sees the header.

## 2026-12-14T18:23-08:00 — Decision

The parameters wire form stays M2's text of `name=value` lines, in
`RunBody.params`. The daemon's existing bodies already carry opaque text
the runner interprets (`ApplyBody.manifest`), the job state machine has
held `params: String` since M1, and the runner's `parse_params` is tested
against exactly that text. A JSON object would need a second canonical form
on the way to the runner and buys nothing the CLI's `--param name=value`
needs. The daemon bounds the text (16 KiB, the runner's own limit), hands
it to the runner unchanged, and never ledgers, pushes or returns it.

## 2026-12-14T18:23-08:00 — Decision

Ledger and push names. Three job events carry the job's kind (requested,
started, waiting) and two are recipe-only (ran, failed); those five get
recipe names of their own. The rest (approved, refused, declined, timed
out, killed, unknown outcome) carry no kind in the state machine and keep
the shared `job_` and `plan_refused` names, whose push wording ("A request
was approved.") already fits a recipe. Adding a kind to those events would
have changed M1's state machine and most of its tests for no gain the
approver can see. So that a shared line is never ambiguous, the daemon now
refuses a configuration in which a recipe and a project share a name, as
the runner has since M3.

## 2026-12-14T18:29-08:00 — Result

The daemon's code compiles and the first commit is made (`f90ba76`). Three
lines changed in the runner, which this milestone was not meant to touch:
`FinishBody` gained a `run` field, and the runner builds that struct field
by field in three places. Each got `run: None`. The field is left out of
the JSON when unset, so the runner's requests and its journal are the same
bytes as before. Two test harnesses that build a `Config` field by field
needed one line each for the same reason.

Every new field on an existing wire type (`RunnerJob.params`,
`DisplayWire.recipe`, `JobStatus.run`, `FinishBody.run`) is skipped when
unset. That is what lets the rule 2 test compare bodies: a Terraform job's
messages carry no trace of recipes.

## 2026-12-14T18:33-08:00 — Surprise

A `trusted` result sent for a recipe job is refused `wrong_runner` (403),
not `scope_mismatch` (400) as the test first expected. `finish_trusted`
looks the name up as a project before it looks at the job's kind, and a
recipe's name is no project. Read through: nothing is written before that
refusal, so a recipe job cannot reach the trust registry. The test now
expects 403 and also reads the registry to see it is empty. No code
changed.

## 2026-12-14T18:38-08:00 — Surprise

Two of the fifteen runs failed a test in `src/runner/exec/recipe/tests.rs`,
M3's executor, which the temporary change could not have touched. Running
the same subset of the library tests on the unchanged tree: 3 failures in
16 runs, a different test each time. To learn whether this milestone
caused it, the starting revision was exported with `git archive` into a
private directory and the same subset run there: 9 failures in 24 runs. So
it was there before. The whole library suite passed 12 of 12 here and the
project checks have not failed on it. Not investigated further: it is the
runner's test code, and M4b works there. Recorded as backlog B18.

Dead end avoided: the first reading of the script's output was that two
temporary changes had been caught by executor tests, which would have been
written down as coverage. The log showed the failing assertion was
`run.success()` in a test with no path to the changed line.

## 2026-12-14T18:39-08:00 — Result

Fifteen temporary code changes, each run against the tests and reverted by
a script that restores the file whatever happens (begun at 18:34, finished
with the second pass at 18:39). All fifteen made a test fail. Six were first caught only by a unit test, because `cargo test` stops
at the first failing binary, which left open whether the HTTP-level tests
would have caught them; those six were run again against
`tests/recipe_jobs.rs` alone and each failed there too.

## 2026-12-14T18:43-08:00 — Checkpoint

Implementation complete, review pending. The four project checks pass at
`2ee835d`: 544 tests passed, none failed, one ignored. The plan shows M4
split into M4a and M4b, the design records `parallel` and the catalog's
two extra duties, `AGENTS.md` has a "Recipe jobs" row, and the evidence
file has a stub where the review goes.

What stands open is in the plan's backlog: B7's last placeholder (the page
test), B9's claim-time check, B16 and the new B18 for M4b; B19, a decision
for the operator; three more items under B1 for the approver app.

Next: the orchestrating session runs the review over `2cb5d98..` this
branch's head and returns its decisions. The checkpoint commit comes after
that.

## 2026-12-14T18:58-08:00 — Review

Second session. The orchestrating session merged M3, rebased this branch
onto `e4839f8` (the commits are now `440987a`, `6f094a2`, `8153907`),
renumbered this chapter's two backlog items to B18 and B19, and ran
`review-swarm` at the full tier in two parts. Fourteen findings verified,
twelve after two duplicate pairs were merged, all low, all to be fixed.

## 2026-12-14T18:58-08:00 — Decision

S-F1, which characters a recipe's arguments may hold. The review offered
two shapes: a longer list of characters to refuse, or an allowed set. For
arguments and secret names the allowed set was taken: printable ASCII.
These are the texts the approver reads and the daemon can neither clean up
(the arguments are bound to a digest) nor trace to a signature (the secret
names). A refuse-list has to name every character that renders blank or
not at all, and that list is long, grows, and fails open. The cost is
real and recorded in B11: no recipe can take a non-ASCII argument.

The description, the catalog and a run report's values keep a refuse-list
(`unseen`), now with the format characters, the blank letters and every
white-space character but the plain space. A description is the operator's
own text; refusing an accented letter there would turn a harmless
configuration into a recipe that can never be submitted.

## 2026-12-14T18:58-08:00 — Decision

S-F2, the closed form of a recipe failure. The decision as sent said to
refuse a recipe failure or refusal that carries `addresses`. M2's runner
puts the name of the parameter that did not fit in `addresses`, and only a
well-formed name; that is the one thing R2 and the CLI need from a
refusal. Kept: on a refusal, `addresses` may hold plain parameter names
and nothing else; `detail` must be absent. On a failed run nothing may be
named, and `detail` is an exit status or absent, which is all
`recipe_finish_result` produces for a command that started. A name of
that form cannot carry a value, so the property the finding wanted holds.
Flagged in the hand-back for the orchestrating session to confirm.

One consequence for M4b, written into its section: the last case of
`recipe_finish_result` passes a refusal's own failure through as
`recipe_failed`, and the daemon now refuses that if it carries an address
or a detail.

## 2026-12-14T18:58-08:00 — Surprise

T-F2's wider check counted wrong the first time: the helper was written to
expect 22 replies for a trust and an apply and there are 20 (ten each). It
failed on its own count before it could say anything about the bodies.
With the count right, none of the twenty carries a recipe field, so the
finding was a gap in what the test looked at and not a leak.

## 2026-12-14T18:58-08:00 — Result

All twelve fixed in `f6ce14c`. S-F3 has no test: the gap was between two
lock scopes in one handler, and the check now runs inside the scope that
files the job. S-F5 got a page test after all: the harness's stubs are
enough to render a job and read the band and the buttons back.

Eight temporary changes against the fixes each made a test fail, run with
`--no-fail-fast` this time. A ninth did not compile and proved nothing.

The four checks pass at `f6ce14c`: 547 passed, none failed, one ignored.

## 2026-12-14T18:58-08:00 — Checkpoint

M4a complete. The plan's M4a entry is down to its outcome, status and
limitations snapshot, and its definition moved to the evidence file. M4b
is next; its section carries the wire shapes and the two rules this review
added. The recheck of the fixes is the orchestrating session's.
