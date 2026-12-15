<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# M4a — The daemon knows recipe jobs: evidence

Design: [recipe job design](../superpowers/specs/2026-12-07-recipe-job-design.md), as revised 2026-12-09 and amended 2026-12-14 (the `parallel` field and the catalog's two extra duties).
Plan: [recipe jobs](../superpowers/plans/2026-12-09-recipe-jobs.md#m4a--the-daemon-knows-recipe-jobs).
Notebook: [M4a chapter](../notebook/M4a.md).

**Status: complete.** The independent review ran after the implementation
and before the checkpoint commit; its findings are settled under
[Review](#review).

Starting revision: the work began at `2cb5d98`, the head of M3's branch,
while M3's pull request was open. After M3 merged, the orchestrating
session rebased this branch onto `origin/main` at `e4839f8`, which is the
starting revision now. Branch `recipes-m4a`, no pre-existing working-tree
changes. Milestone commits: `440987a` (the implementation), `6f094a2` (the
tests), `8153907` (the records before review), `f6ce14c` (review fixes),
then the checkpoint commit `recipes: M4a — the daemon knows recipe jobs`.
The notebook's first session names the first two by their hashes from
before the rebase.

## Milestone definition

Moved here from the plan when the milestone closed.

**Design coverage:** R1 (the daemon's refusal), R6, R8 (what the daemon
carries), R11.
**Dependencies:** M1. (M3's executor is not called from here.)
**In scope:** the daemon's recipe configuration and routes; wire types; the
catalog upload; ledger kinds; pushes; the test-hook approval; backlog B7
(the daemon's placeholders) and B14 (the daemon's side).
**Out of scope:** the approve page's recipe view, the runner's loop, the
runner producing its catalog, B16 and the rest of B9 (all M4b);
runner-side signature checks (M5); the CLI verbs (M6).

#### Implementation steps

1. `src/config.rs`: `[recipes.<name>] runner = "..."` and `parallel`,
   checked at load like projects. The daemon calls `Jobs::set_recipes`.
2. `src/api.rs`: `RunBody`, the recipe scope and display wire types, the
   catalog types, and the run report on `JobStatus`.
3. `src/server.rs`: `POST /api/run`, `GET /api/recipes`, the runner's catalog
   upload, and the recipe arms in `job_status`, `job_pending_view`,
   `runner_job`, `scope_from_wire`/`scope_to_wire`, `check_consistency`,
   `runner_finish`, `result_name`, and the `test_approve_job` hook.
4. `src/store.rs` and `src/notify.rs`: ledger kinds and push kinds for recipe
   events. `push_for_job` stays exhaustive.

#### Acceptance criteria

- [x] A daemon-level test takes a recipe from request to `ran` with a
      test-hook approval, with the test acting as the runner, and the
      declared result field arrives in the job status.
- [x] A request for a recipe the daemon does not list is refused before it is
      queued.
- [x] The ledger holds a line, and the fake push topic a push, for each of:
      requested, started, waiting, approved, finished.
- [x] `GET /api/recipes` returns the runner's catalog and no secret name's
      value.
- [x] Rollout rules 1 to 4 each have a test or a statement in this file
      (rule 5 does not apply: the runner's loop is untouched).

#### Testing and review

- Tests: `tests/recipe_jobs.rs` (new), unit tests in `src/server.rs`,
  `src/config.rs` and `src/notify.rs`.
- Verify with: the project checks.
- Review focus: the unauthenticated agent-side endpoints (body limits, what
  they reveal); that every job event still pushes; what a runner can make
  the daemon show an agent or the approver.
- Review method: `review-swarm`, run by the orchestrating session, which
  can start reviewers; the implementing session cannot.

## Terms

- **Catalog**: what a runner tells the daemon it can run: each recipe's
  name, description, parameter declarations, definition digest and timeout.
- **Listed**: a recipe an agent can ask for now. It is in the daemon's
  `[recipes]` table, its own runner has put it in a catalog since the
  daemon started, and its timeout is below the claim lifetime.
- **Claim lifetime**: how long the daemon waits for a runner to report on a
  job it claimed before recording `outcome_unknown` (`claim_ttl`, 3 hours by
  default).
- **Run report**: what a finished recipe run sends back: an exit status, a
  duration and the declared result fields.
- **Test hook**: the test-only route that approves a waiting job with no
  security key. A deployed build does not have it.
- **Gate, scope, runner, recipe**: as in the design's Terms block.

## Why M4 was split

The plan's M4 named a safe split: steps 1 to 4 (the daemon) as M4a, steps 5
and 6 (the page and the runner's loop) as M4b. The orchestrating session
chose it on 2026-12-14, because M1 to M3 each filled a session. The plan's
Status table and sections now show the two milestones, with M4's six
acceptance criteria divided between them and none dropped.

## What was built

- `src/config.rs`: `[recipes.<name>]` with `runner` and `parallel`
  (`RecipeConfig`), checked at load: the name is a slug, the runner is
  configured, and no project has the same name. `Config::recipe_infos`.
- `src/api.rs`: `RunBody`; `RecipeScopeWire` and `JobScopeWire::Recipe`;
  `RecipeDisplay` and `DisplayWire.recipe`; `CatalogBody`, `CatalogRecipe`,
  `ParamView`, `CatalogReply`, `CatalogUnlisted`; `RecipesReply`,
  `RecipeView`; `RunView`, on `JobStatus.run` and `FinishBody.run`;
  `RunnerJob.params`; the limits and the catalog header's name.
- `src/server.rs`: the routes `POST /api/run`, `GET /api/recipes` and
  `POST /api/runner/recipes`; `recipe_entry` (the three refusals);
  `check_catalog`, `check_recipe_display`, `check_run`; the recipe arms in
  `job_status`, `job_pending_view`, `runner_job`, `scope_from_wire`,
  `scope_to_wire`, `check_consistency`, `runner_submit`, `runner_claim` and
  `runner_finish`; the catalog header on a poll's answer; the daemon calls
  `Jobs::set_recipes` at start.
- `src/notify.rs`: `Push::RecipeStarted`, `RecipeWaiting`, `RecipeRan`,
  `RecipeFailed`.
- `src/store.rs`: the recipe ledger kinds are final.
- `tests/recipe_jobs.rs` (new, 17 tests); `tests/common/mod.rs` gains
  `test_config` and `start_config`.
- `AGENTS.md`: a "Recipe jobs" row in the decisions table, and the
  unauthenticated-endpoints and notifications rows name the new routes and
  the recipe push.

`src/job.rs` and `src/scope.rs` (M1's state machine and scope) are
unchanged. `tests/fixtures/job-scope-vectors.json` is unchanged.

### The routes

| Route | Who | What it does |
|---|---|---|
| `POST /api/run` | an agent, no credential | Files a recipe request: `recipe`, `params`, `reason`, `requester`, `context`. Answers with the job id and match code, like `trust` and `apply`. |
| `GET /api/recipes` | an agent, no credential | The listed recipes, sorted: name, description, parameter declarations, definition digest, timeout, `parallel`. |
| `POST /api/runner/recipes` | a runner, signed | Replaces that runner's catalog. The answer says what was listed, what was not and why, and which configured recipes the catalog left out. |

A recipe job then moves through the routes the other job kinds use:
`/api/runner/poll`, `submit`, `refuse`, `claim`, `finish`, `/api/pending`,
`/api/approve/*`, `/api/decline`, `/api/job/{id}`.

### What a request is refused for, in order

1. `unknown_recipe` (400): not in the daemon's table.
2. `recipe_unavailable` (409): in the table, but its runner has not listed
   it.
3. `recipe_timeout_too_long` (409): listed with a timeout that is not below
   the claim lifetime.
4. `busy` (409), `cooldown`, `rate_capped` (429): admission and the shared
   gate, as for every request.
5. `params_too_large` (413): the parameters text is over 16 KiB.
6. `reason_required` (400).

None of these queues a job, writes a ledger line or sends a push.

### Ledger and push names

| Step | Ledger kind | Push kind | Push text |
|---|---|---|---|
| Requested | `recipe_requested` | `job_requested` (shared) | A request was filed. |
| A runner took it | `recipe_started` | `recipe_started` | A command request is being checked. |
| Waiting on the approver | `recipe_waiting` | `recipe_waiting` | A command is waiting for your approval. |
| Approved | `job_approved` (shared) | `job_approved` (shared) | A request was approved. |
| Ran, exit status 0 | `recipe_ran` | `recipe_ran` | A command ran. |
| Ran and failed | `recipe_failed` | `recipe_failed` | A command failed. |
| Refused before the approver was asked | `plan_refused` (shared) | `plan_refused` (shared) | A request was refused. |
| Declined, timed out, unknown outcome | `job_declined`, `job_timed_out`, `outcome_unknown` (shared) | `request_declined`, `request_timed_out`, `outcome_unknown` (shared) | as for the other kinds |

Only `recipe_waiting` interrupts (time-sensitive). `recipe_failed` is
`active`, like a failed apply; the other two are passive.

## Verification

Run from the repository root at `f6ce14c`, after the review fixes, on the
macOS build machine. The checkpoint commit changes only Markdown. The full
output is kept in a private run directory outside the repository.

| Check | Result |
|---|---|
| `cargo fmt --check` | no output, exit 0 |
| `cargo clippy --all-targets -- -D warnings` | `Finished`, no warnings, exit 0 |
| `cargo test` | exit 0; 547 passed, 0 failed, 1 ignored across the 17 test binaries (544 before the review fixes; M3's count at its close was 520, by a way of counting that includes the line described next, so 548 by that way). The library suite: `test result: ok. 412 passed; 0 failed; 1 ignored`. `tests/recipe_jobs.rs`: `test result: ok. 17 passed; 0 failed`. `tests/page.rs`: `3 passed`. The ignored test is M3's Linux-only one. One library test starts the test binary again for a single test, which prints a further `1 passed; 412 filtered out` line. |
| `cargo build --release` | `Finished`, exit 0 |

Before the review fixes the library suite was also run twelve times in a
row: 409 passed each time.
See backlog B18 for what a subset of it does.

### Acceptance criteria

All tests named here are in `tests/recipe_jobs.rs` unless a module is
given. In each the test is the runner: it signs its requests with a
runner's key and calls the daemon's runner endpoints over HTTP.

| Criterion | Test | What it shows |
|---|---|---|
| A recipe goes from request to `ran` with a test-hook approval, and a declared result field arrives in the job status | `a_recipe_goes_from_request_to_ran_and_the_declared_field_arrives` | Catalog upload, `POST /api/run`, poll (the parameters text arrives as sent), submit, the pending view (the scope and the display, as submitted), the test-hook approval, the approved job on the next poll, the claim (it returns the submitted scope; a second claim is `already_claimed`), finish `ran` with `fields = {record_id}`. The job status ends `done`, `ran`, with `run.exit_status` 0, the duration and the field. |
| A request for a recipe the daemon does not list is refused before it is queued | `an_unlisted_recipe_is_refused_before_it_is_queued` | An unknown name is `unknown_recipe`; a configured recipe no runner has listed is `recipe_unavailable`, and stays so when the runner lists only its other recipe; a project's name is not a recipe's. Afterward the ledger is empty, no push arrived, `GET /api/status` shows no job, the runner's poll is empty, and the next request is filed at once. |
| The ledger holds a line, and the fake push topic a push, for each of requested, started, waiting, approved, finished | `a_recipe_goes_from_request_to_ran_and_the_declared_field_arrives` | The job's ledger kinds, in order: `recipe_requested`, `recipe_started`, `recipe_waiting`, `job_approved`, `recipe_ran`, each with the recipe's name in `host`. The push bodies, in order: the five in the table above, and no sixth. `a_failed_recipe_reports_its_status_and_no_fields` shows the same for a failed run (`recipe_failed`, "A command failed."). |
| `GET /api/recipes` returns the uploaded catalog and no secret value | `the_recipe_list_is_the_uploaded_catalog_and_holds_no_secret` | The whole reply is compared with the expected JSON for two recipes. The upload carried an `env` table with a secret's name and value and a program path; none of the four strings is in the reply. A catalog has no field for them, so they are dropped when the upload is read. |

Further tests, by the plan's review focus:

- **The unauthenticated endpoints: body limits and what they reveal.**
  `a_request_body_is_bounded_and_needs_a_reason` (16 KiB plus one byte is
  `params_too_large`; four times the limit is refused before parsing;
  exactly the limit is filed and reaches the runner whole; an empty reason
  is refused). The first test above also checks that the parameter value
  `PARAMVALUE123` is in no job status the agent saw, not in
  `GET /api/status` and not in the ledger, and that the result field and
  the secret name are not in the ledger.
  `server::tests::the_daemons_parameters_limit_is_the_runners`.
- **Every job event still pushes.**
  `server::tests::push_for_job_is_exhaustive` (now with the six recipe
  cases); `notify::tests::recipe_pushes_have_their_own_kinds_and_wording`;
  `notify::tests::only_waiting_job_pushes_interrupt`. `push_for_job` has no
  `_` arm on the event.
- **What a runner can make the daemon show.**
  `a_recipe_scope_must_fit_the_job_and_its_display` (a display whose
  arguments do not hash to the signed digest, a missing or Terraform
  display, a scope for another recipe or kind, a malformed digest: each
  refused, the job unmoved);
  `server::tests::a_recipe_display_must_back_the_signed_arguments_digest`;
  `server::tests::a_recipe_display_that_could_mislead_a_reader_is_refused`
  (a newline, a text-direction override, a zero-width space, a NUL, in an
  argument, the description or a secret name);
  `server::tests::a_trust_or_apply_display_may_not_carry_a_recipe`;
  `a_catalog_upload_is_signed_and_checked` (unsigned and wrongly signed
  uploads are 401; eleven malformed catalogs are each refused whole, and a
  refused upload leaves the last good one standing);
  `server::tests::a_run_report_is_held_to_the_runners_limits` and
  `a_failed_recipe_reports_its_status_and_no_fields` (a failed run may
  carry no fields; `ran` needs exit status 0; a field value of two lines is
  refused; a Terraform result does not fit a recipe job, and `trusted`
  writes nothing to the trust registry).
- **The gate (R6).** `a_recipe_request_shares_the_gate` (busy while an SSH
  request waits; the cooldown after that request's decline covers a recipe
  request) and
  `a_waiting_recipe_blocks_other_requests_and_a_decline_costs_a_cooldown`.
- **The configuration.** `config::tests::recipes_are_checked_like_projects`.
- **The wire form.**
  `server::tests::the_scope_wire_form_round_trips_a_recipe`.

### The tests can fail

Fifteen temporary changes to the code were each run against the tests and
then reverted. Each made at least one test fail. Six of them were first
caught only by a unit test, because `cargo test` stops at the first failing
binary; those six were run again against `tests/recipe_jobs.rs` alone, and
each failed there too (the second column).

| Change | Tests that failed |
|---|---|
| A recipe with no catalog entry is admitted | `an_unlisted_recipe_is_refused_before_it_is_queued`, `a_runner_that_does_not_know_recipes_still_trusts_and_applies`, two more |
| `Jobs::set_recipes` is not called | thirteen of the seventeen |
| A finished run is pushed as "A plan was applied." | `push_for_job_is_exhaustive`; `a_recipe_goes_from_request_to_ran_and_the_declared_field_arrives` |
| A waiting recipe is pushed as a waiting plan | the same two |
| The ledger kind for a finished run is `applied` | `a_recipe_goes_from_request_to_ran_and_the_declared_field_arrives` |
| The arguments digest is not compared | `a_recipe_display_must_back_the_signed_arguments_digest`; `a_recipe_scope_must_fit_the_job_and_its_display` |
| A hostile character is allowed in display text | `a_recipe_display_that_could_mislead_a_reader_is_refused`, `a_run_report_is_held_to_the_runners_limits`; `a_catalog_upload_is_signed_and_checked`, `a_failed_recipe_reports_its_status_and_no_fields` |
| Every timeout is treated as fitting | `a_recipe_that_could_outlive_its_claim_is_not_listed_and_is_refused` |
| Another runner's catalog entry is kept | `the_recipe_list_is_the_uploaded_catalog_and_holds_no_secret` |
| A failed run may carry fields | `a_run_report_is_held_to_the_runners_limits`; `a_failed_recipe_reports_its_status_and_no_fields` |
| The run report is not kept | `a_recipe_goes_from_request_to_ran_and_the_declared_field_arrives`, `a_failed_recipe_reports_its_status_and_no_fields` |
| The catalog header is never sent | `the_daemon_asks_for_a_catalog_until_it_has_one`, `a_runner_that_does_not_know_recipes_still_trusts_and_applies` |
| The parameters text is not bounded | `a_request_body_is_bounded_and_needs_a_reason` |
| The parameters are not handed to the runner | `a_recipe_goes_from_request_to_ran_and_the_declared_field_arrives`, `a_request_body_is_bounded_and_needs_a_reason` |
| `params` is written as `null` in a Terraform job's poll answer | `without_a_recipes_table_the_daemon_behaves_as_before`, `a_runner_that_does_not_know_recipes_still_trusts_and_applies` |

### Backlog B7

Every `// recipes: M4 wires this` placeholder in `src/` is removed.
`rg 'recipes: M4 wires this' src tests` now prints one line:

```
tests/page.rs:87:    if (v.kind === 'recipe') continue; // recipes: M4 wires this
```

| Placeholder at M1 | Now |
|---|---|
| `server.rs`, `push_for_job`: a waiting recipe pushed as `ApplyWaiting`, a finished one as `Applied`, a failed one as `ApplyFailed` | `RecipeWaiting`, `RecipeRan`, `RecipeFailed`; and a started one is `RecipeStarted` |
| `server.rs`, `result_name`, `job_status`, `job_pending_view`, `runner_job`: provisional names | Final: `recipe`, `ran`, `recipe_failed`. The comments are gone; the names did not change |
| `server.rs`, `scope_to_wire`: no wire form, so the pending view hid a waiting recipe | `JobScopeWire::Recipe`; `scope_to_wire` no longer returns an `Option` |
| `server.rs`, `runner_claim`: refused a recipe job as `recipe_unwired` | Claims it and returns the scope |
| `store.rs`: provisional ledger kind names | Final, as in the table above. The names did not change |
| Nothing called `Jobs::set_recipes` | `Daemon::new` does, from `[recipes.<name>]` with `runner` and `parallel` |
| The design did not record `parallel` | It does, under "How the daemon knows the recipes" |
| `tests/page.rs` skips recipe vectors | **Left, on purpose.** The approve page cannot build a recipe scope until M4b changes it, and the skip goes with that change |

### Backlog B14

Decided by the orchestrating session on 2026-12-14, in the operator's
place: the catalog a runner uploads carries each recipe's
`timeout_minutes`, and the daemon refuses to list, and refuses requests
for, a recipe whose timeout is not below its claim lifetime, with its own
category, and logs why. Reason: a run longer than the claim lifetime would
be reported `outcome_unknown` while still running.

Built as decided. `timeout_fits` compares the two; an entry that fails is
answered `timeout_too_long` in the upload's reply, left out of
`GET /api/recipes`, refused `recipe_timeout_too_long` at `POST /api/run`,
and logged with both numbers. Test:
`a_recipe_that_could_outlive_its_claim_is_not_listed_and_is_refused` (with
a claim lifetime of 30 minutes, a timeout of 30 is refused and one of 29 is
listed). What M4b owes: the runner must send the field.

## Rollout rules

| Rule | How this milestone met it |
|---|---|
| 1. `main` is safe to deploy | With M4a alone no runner can run a recipe, and none uploads a catalog. So with a `[recipes]` table configured, every request is refused `recipe_unavailable` before it is queued (`an_unlisted_recipe_is_refused_before_it_is_queued`). If a catalog does exist and a job is queued, it still cannot hang: a runner that refuses it ends it at once with no cooldown (`a_recipe_job_its_runner_refuses_ends_cleanly_with_no_cooldown`); one nothing picks up ends `plan_failed` at the planning timeout and frees the slot (`a_recipe_job_nothing_picks_up_times_out_and_frees_the_slot`); one that reaches the approver ends by a decline or the approval timeout, since the web page shows a kind it does not know under an "unknown request" band with the approve button off, and refuses to sign it (review S-F5; `page_rebuilds_trust_and_apply_bytes` in `tests/page.rs` runs both); a claimed one that is never reported lapses to `outcome_unknown` (M1's `a_claimed_recipe_lapses_to_outcome_unknown_on_its_own_clock_beside_a_later_one`, and `a_recipe_whose_outcome_is_lost_ends_outcome_unknown` for a reported one). The existing requests' paths changed in these ways only: `runner_poll` returns a header map that is empty unless recipes are configured for that runner; `scope_to_wire` lost its `Option`; `job_status` takes one more argument; `check_consistency` refuses a trust or apply display that carries a `recipe` field; `file_job` takes a check that is empty for a trust and an apply; the approve page's job view takes its labels from `jobLabels`, which gives a trust and an apply the words they had. |
| 2. Recipes are inert until configured | `without_a_recipes_table_the_daemon_behaves_as_before`: `POST /api/run` is `unknown_recipe`; `GET /api/recipes` is an empty list; a catalog uploaded anyway lists nothing; the poll's answer has no catalog header; then a trust and an apply run start to finish, and none of the twenty bodies the daemon answered with, each read as the bytes received (review T-F2), contains a `params`, `run` or `recipe` field; the ten pushes and the ten ledger kinds are the ones from before this plan. The existing suites (`tests/jobs.rs`, `tests/runner_loop.rs` and the rest) pass with no test changed. |
| 3. Mixed versions work | Tested, the mix this milestone can: a daemon that knows recipes with a runner that does not. `a_runner_that_does_not_know_recipes_still_trusts_and_applies`: the daemon asks for a catalog with a response header such a runner never reads; it sends none; its recipe stays unlisted and refused; its trust and apply run start to finish with bodies that carry no recipe field. A runner handed a recipe job anyway refuses it as an unknown kind (the existing runner's `on_work` does exactly this; read, not run) and the daemon ends the job cleanly (`a_recipe_job_its_runner_refuses_ends_cleanly_with_no_cooldown`). **Not tested here:** the other mix, a runner that knows recipes with a daemon that does not. There is no such runner yet; it is M4b's criterion. **One case that does not end at once:** a runner downgraded between a recipe's submit and its claim. The older runner claims the approval it has no plan for and cannot read the recipe scope in the answer, so the job is left claimed and ends `outcome_unknown`, at the claim lifetime at the latest. Nothing ran. Reasoned from the runner's `orphan` code, not tested. |
| 4. Rolling back is possible | Nothing new is saved. Recipe jobs, catalogs and run reports live in memory; `a_recipe_job_adds_nothing_to_the_saved_state` reads `state.json` with a recipe claimed and finds the three fields it had before, version 1, and no recipe name or parameter, and finds the catalog in no file. **What a rollback of the daemon needs:** the `[recipes]` table removed from its configuration, because the older daemon refuses an unknown table and would not start. **What it loses:** recipe jobs in flight, which a restart drops in any case. **The ledger** gains five kinds. An older daemon reads the ledger for exactly `requested`, `approved`, `declined`, `timed_out` and `killed` (SSH windows) and for `trusted`; every other kind falls to a default arm (`Store::ledger_facts`; read). It serves the lines to the page and the app unchanged. The web page prints any kind as text with underscores turned to spaces. What the app's ledger view does with an unknown kind was not checked from this repository. → B1 |
| 5. The runner's loop changes last | Not applicable. `src/runner/run.rs` gained three lines, `run: None` in its three `FinishBody` values, forced by the new field. The field is left out of the JSON when it is unset, so what the runner sends, and what its journal holds, are the same bytes as before. |

R13: no existing test's assertions changed except one, listed below. No
existing fixture changed.

Existing tests and harness changed, and why:

- `notify::tests::only_waiting_job_pushes_interrupt`: its list of
  interrupting pushes gained `RecipeWaiting`. Forced: a waiting recipe
  asks the person, as a waiting plan does.
- `server::tests::push_for_job_is_exhaustive`: six cases added, none
  changed.
- `tests/common/mod.rs` and `tests/webauthn.rs`: one line each,
  `recipes: Default::default()`, because each builds a `Config` field by
  field. `tests/common/mod.rs` also splits `start_everything` into
  `test_config` and `start_config`; every existing caller gets the same
  daemon.

## Builder's calls

Where the design or the plan left a choice open. Each is open to change in
review. The ones that differ from the design's wording are in backlog B11
for M9's "Changes during the build".

Decided by the orchestrating session on 2026-12-14, in the operator's
place, and built as decided:

- **B14**, above.
- **The parameters wire form.** Kept as M2's text of `name=value` lines,
  in `RunBody.params`. Why not a JSON object: the daemon's bodies already
  carry opaque text the runner interprets (`ApplyBody.manifest`), the state
  machine has held `params: String` since M1, and the runner's
  `parse_params` is tested against that text. The daemon bounds it at
  16 KiB (the runner's own limit; a test holds the two equal), hands it to
  the runner unchanged, and never ledgers, pushes or returns it.
- **The new unauthenticated endpoints** follow the "Unauthenticated
  agent-side endpoints" decision: bounded bodies, the shared gate, no
  secret. The catalog upload is a runner endpoint with the runner
  signature.
- **`AGENTS.md`** has a "Recipe jobs" row.

The implementing session's own:

- **A recipe is available only when its own runner has listed it.** This
  is how rollout rules 1 and 3 are met: a runner that does not know recipes
  leaves them refused before anything is queued, with no version number
  exchanged. See the notebook's first Decision entry.
- **The catalog is kept in memory, and the daemon asks for it again** with
  the response header `shoephone-recipe-catalog: wanted` on a poll's
  answer. Weighed against saving it in the state directory; see the
  notebook.
- **A runner speaks only for its own recipes.** An entry for a recipe the
  table gives another runner, or does not have, is not kept.
- **A bad catalog is refused whole** (`bad_catalog`), and the previous one
  stands. An entry with too long a timeout is not a bad catalog: it is
  kept, so the refusal can say why.
- **The catalog's definition digest is not compared with a submitted
  scope's.** The catalog is display data and can be older than the
  program file. The runner's own check at claim is what binds the run.
- **Shared ledger and push kinds** for the events that carry no kind
  (approved, refused, declined, timed out, killed, unknown outcome), and
  the rule that a recipe may not share a project's name, so a shared line
  is never ambiguous. See the notebook.
- **Push levels.** Waiting interrupts; failed is `active`; started and ran
  are passive.
- **The display.** `display.recipe = { description, args, secrets }`. The
  daemon checks the arguments against the signed digest with the runner's
  own `args_digest`. It cannot clean an argument up without breaking that
  digest, so an argument with a control, invisible or text-direction
  character is refused instead; so are such a description or secret name.
  Limits: 64 arguments of 4 KiB, 64 secret names of 256 characters, a
  description of 200.
- **Arguments and secret names are printable ASCII only** (U+0020 to
  U+007E; review S-F1). An allowed set was chosen over a list of
  characters to refuse, because the list of characters that render blank
  or invisible grows with Unicode and a missing entry is a way to show the
  approver one command and run another. Cost: a recipe cannot take an
  argument with a non-ASCII character; the runner should refuse such a
  value itself, with its own category, before it submits. The description
  (the operator's text) and the catalog may hold other letters, and refuse
  every control, format, blank and non-ASCII space character
  (`unseen` in `src/server.rs`).
- **A recipe job's failure has a closed form** (review S-F2). A refusal
  before the approver is asked may list parameter names
  (`^[a-z_][a-z0-9_]{0,63}$`, at most 32) and carries no detail. A
  `recipe_failed` lists nothing, and its detail is absent or an exit
  status (`^-?[0-9]{1,11}$`). The review decision said to refuse any
  failure that carries `addresses`; parameter names are kept on a refusal
  because that is where M2's runner names the parameter that did not fit,
  which is what R2 and the CLI need, and a name of that form cannot carry a
  value. Raised with the orchestrating session in the hand-back.
- **The run report.** `run = { exit_status, duration_ms, fields }`. The
  daemon holds it to the runner's limits again (16 fields, plain names,
  values of one readable line and at most 256 characters), because it
  serves it without authentication. `ran` needs exit status 0; a failed run
  carries no fields. A report that breaks a rule is refused (400) and the
  job stays claimed.
- **Status codes.** `recipe_unavailable` and `recipe_timeout_too_long`
  are 409, not 5xx: the CLI's client reads a 5xx as "it may have
  happened", and here nothing did.
- **A daemon whose configuration gives a recipe and a project one name
  does not start.**
- **`kill` does not reach a recipe request.** M1 decided a kill by project
  leaves recipes alone, and no kill by recipe was added. → B19

## Review

**Method: `review-swarm`, run by the orchestrating session**, as the plan
names, at the milestone's close and before the checkpoint commit. The
session that implemented the milestone cannot start reviewers and did not
substitute a self-review.

- Tier: full (3,676 changed lines in 16 files; triggers: concurrency,
  persisted format, secrets/auth). The planner required a split, so the
  same seven reviewers (security, correctness, compat, docs, history,
  conventions, perf) ran twice: once over the source and the documents,
  once over the tests. All fourteen runs delivered.
- Scope: the three commits before review, `e4839f8..8153907`.
- Mechanical check: 14 findings verified, 0 dropped. Nothing high or
  critical. The checker flagged two groups as possible duplicates (source
  F9 with F10; tests F2 with F3). The orchestrating session resolved both
  as plain duplicates itself and ran no referee, leaving twelve findings.
- Artifact: the two run directories (`verified.json` and the reviewers'
  output for each part) are in a private run directory outside the
  repository, kept by the orchestrating session.

Decisions are the orchestrating session's: every finding to be fixed. IDs
are prefixed S (the source part) and T (the tests part). All fixes are in
`f6ce14c`.

| ID | Sev | Arm | Location | Finding | Decision and reason | Outcome and the check that covers it |
|----|-----|-----|----------|---------|---------------------|--------------------------------------|
| S-F1 | low | security | `src/server.rs`, `readable` | Invisible and blank look-alike characters outside the path-display list passed into a recipe's arguments and secret names. | Fix with a recipe-specific rule, leaving the Terraform display alone: the approver must not read one value while the command gets another. | Arguments and secret names must be printable ASCII (`plain_ascii`); other recipe text refuses everything `unseen` lists. The Terraform path still calls `is_hostile_char` and is untouched. Test: `server::tests::an_argument_or_secret_name_is_printable_ascii_only` (thirteen code points, in an argument, a secret name and a description). The page must apply the same rule in M4b. |
| S-F2 | low | security | `src/server.rs`, `runner_finish` | A recipe failure or refusal could carry 1,000 addresses and 2,048 characters of free text, served without authentication. | Fix: a second barrier behind the runner, as the run report already has. | `check_recipe_failure`, called in `runner_finish` for `recipe_failed` and in `runner_refuse` for a recipe job. A failed run: no addresses, detail absent or an exit status. A refusal: parameter names only (kept, see Builder's calls), no detail. Tests: `server::tests::a_recipe_failure_is_held_to_a_closed_form`; `a_failed_recipe_reports_its_status_and_no_fields` and `a_recipe_job_its_runner_refuses_ends_cleanly_with_no_cooldown` (each refused over HTTP, the job unmoved, the value in no status). |
| S-F3 | low | correctness | `src/server.rs`, `run` | The catalog was checked in one lock scope and the job filed in another. | Fix: repeat the check where the job is filed. | `file_job` takes a check and runs it under the lock it files under; `run` passes `recipe_entry`. No test: the gap was between two lock scopes inside one handler, and nothing outside the process can place an upload between them on purpose. The check is now inside the scope by construction; removing the early check as well would change the order of refusals, so both stand. |
| S-F4 | low | correctness | `src/server.rs`, `RUN_BODY_LIMIT` | The body limit assumed JSON at most doubles the text; a control character takes six bytes. | Fix: size it for six. | `MAX_PARAMS_BYTES * 6 + 16 * 1024`. Test: `a_request_body_is_bounded_and_needs_a_reason` files 16 KiB of U+0001, whose body is over 96 KiB, and the runner gets it whole. |
| S-F5 | low | compat | `src/server.rs`, `job_pending_view`; `assets/approve.html` | A waiting recipe now reaches the unchanged page, which would label it APPLY. | Fix now: `main` must be safe to deploy with M4a alone. | The page's `jobLabels` knows trust and apply; any other kind gets the band "UNKNOWN REQUEST", the text "This page does not know this kind of request and cannot approve it", an approve button that stays off, and a working decline. Test: `page_rebuilds_trust_and_apply_bytes` renders a recipe job under the harness's stubs and checks the band, the heading, the button and that no label says "apply"; then an apply job, which reads as before. |
| S-F6 | low | docs | `src/api.rs`, `JobPendingView` | The comment said trust or apply only. | Fix. | Reworded. |
| S-F7 | low | docs | `src/notify.rs`, `Push` | Three comments said trust or apply only. | Fix. | Reworded, and the one on `PlanRefused`; `JobKilled`'s says nothing cancels a recipe this way yet. |
| S-F8 | low | docs | `src/server.rs`, `Inner.jobs` | The comment said Terraform jobs only. | Fix. | Reworded. |
| S-F9, S-F10 | low | history, conventions | `src/server.rs`, `push_for_job` | The `Started` arm sent every kind but `recipe` to `PlanStarted` through a catch-all. | Fix: name the kinds, as the `Waiting` arm does. | `"trust" \| "apply" => Push::PlanStarted`, `"recipe" => Push::RecipeStarted`, and the same `debug_assert` fallback. Test: `server::tests::push_for_job_is_exhaustive` (a started trust, apply and recipe). |
| T-F1 | low | correctness | `tests/recipe_jobs.rs` | `GET /api/status` was read after the job finished, when it shows no job, so the check could not fail. | Fix: read it while the job is unfinished. | Read after filing, after submit and after claim, each time asserting the job is in it; the three bodies join the ones searched for the parameter value. A temporary change that put the parameters in the job's status made the test fail. |
| T-F2, T-F3 | low | correctness, docs | `tests/recipe_jobs.rs`, `trust_then_apply` | It returned five re-serialized bodies and its comment said "every body". | Fix: collect every reply as received. | Twenty bodies for the two jobs (the filing, both polls, submit, the pending view, the overall status, the approval, the claim, the finish, the job status), each the bytes received. |
| T-F4 | low | docs | `tests/recipe_jobs.rs` | A comment described a reason refusal the test did not exercise. | Fix the comment. | It now says a second request is `busy` whatever else is wrong with it. |

Eight temporary changes were run against the fixes and reverted, each
making a test fail: the old character list in `readable`; the ASCII rule
off; a recipe refusal unchecked; a failed run's failure unchecked; the
body limit back at twice; an unknown kind labeled as an apply; the approve
button released for an unknown kind; the parameters added to the job
status.

### Recheck (orchestrator, 2026-12-14)

One recheck reviewer read the fix range (`8153907..352bc3a`) and the quote
checker confirmed each resolution: all 14 finding ids (12 distinct findings)
resolved, 0 unresolved, 2 new findings, both low. The orchestrator reran the
four project checks on the checkpoint: 548 passed, 0 failed, 1 ignored (the
count includes one nested run line).

| ID | Sev | Finding | Decision (orchestrator) |
|----|-----|---------|-------------------------|
| N1 | low | The daemon's `unseen` list is stricter than the runner's rules for catalog descriptions and run-report values, so once a runner sends them a no-break space or variation selector fails a whole catalog upload or turns a successful run's finish into a 400 and `outcome_unknown` | Deferred to M4b as backlog B20, blocking its completion. No runner sends either yet, and the fix is the runner holding itself to the daemon's rule, which is M4b's code |
| N2 | low | The plan's M4b Submit bullet still stated the old character rule | Fixed by the orchestrator in the plan |

Two fixes differ from what the orchestrator asked, and the orchestrator
accepted both:

- S-F1 allows only printable ASCII in recipe arguments and secret names,
  where the decision offered a refuse-list or an allowed set. An allowed set
  cannot be passed by a character nobody listed. The cost, no non-ASCII
  arguments, is in B11 for the operator to reopen.
- S-F2 keeps parameter names (never values) in a recipe refusal's
  `addresses`, where the decision said to refuse any. The CLI needs the name
  to say which parameter was wrong, and the name's form cannot carry a value.

## Limitations at completion

Snapshot as of the M4a checkpoint.

- No runner can run a recipe, and the approve page cannot sign one (it
  shows one as an unknown kind). By design. → M4b
- The last `// recipes: M4 wires this` placeholder is in `tests/page.rs`.
  → B7, M4b
- The runner does not yet send a catalog, so with M4a alone every recipe
  is `recipe_unavailable`. → M4b, B14
- The claim-time digest check and the log cap are the runner's. → B9, B16
- Rollout rule 3's other mix is untested. → M4b
- A recipe's arguments and secret names must be printable ASCII, and the
  page and the runner do not yet apply the same rule. → M4b, B11
- The approver app has not seen a recipe job, the new push kinds or the
  new ledger kinds. → B1
- A recipe request cannot be killed. → B19
- M3's executor tests fail now and then when run as a subset; found here,
  present at the starting revision. → B18
- A runner downgraded between submit and claim leaves the job claimed,
  for up to the claim lifetime. Accepted: nothing runs, and it ends
  `outcome_unknown`.
