<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# M4a — The daemon knows recipe jobs

Plan: [recipe jobs](../superpowers/plans/2026-12-09-recipe-jobs.md#m4a--the-daemon-knows-recipe-jobs).
Evidence: [M4a](../evidence/M4a.md).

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
