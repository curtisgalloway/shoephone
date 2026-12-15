<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# M4b — End to end through the runner, and the approve page: evidence

Design: [recipe job design](../superpowers/specs/2026-12-07-recipe-job-design.md), as revised 2026-12-09 and amended 2026-12-14.
Plan: [recipe jobs](../superpowers/plans/2026-12-09-recipe-jobs.md#m4b--end-to-end-through-the-runner-and-the-approve-page).
Notebook: [M4b chapter](../notebook/M4b.md).

**Status: complete.** The independent review ran after the implementation
and before the checkpoint commit; its findings are settled under
[Review](#review).

Starting revision: `d6debbc`, the head of M4a's branch, whose pull request
was open. Branch `recipes-m4b`, no pre-existing working-tree changes. The
orchestrating session rebased the branch onto `main` at `c23ac03` after M4a
merged, which is the starting revision now. Milestone commits: four with
the prefix `recipes: M4b implementation —` ("the runner runs a recipe end
to end", `bb8c87e`; "the approve page shows and signs a recipe", `e2378ce`;
"say on the page what the signature covers", `526bf76`; "records before
review", `a3bbcdd`), then `d965fa6` (review fixes), then the checkpoint
commit `recipes: M4b — a recipe runs end to end`. Hashes named elsewhere in
this file and in the notebook from before the rebase: `f017118` is
`526bf76`.

## Milestone definition

Moved here from the plan when the milestone closed.

**Design coverage:** R2, R3 (the check at claim), R8 (end to end).
**Dependencies:** M4a, M3.
**In scope:** the approve page; the runner loop's recipe dispatch; the
runner producing and uploading its catalog; the claim-time digest check
(B9); the log cap (B16).
**Out of scope:** runner-side signature checks (M5); the CLI verbs (M6);
concurrency in the runner (M7).

#### Implementation steps

5. `assets/approve.html`: show a recipe scope (name, description, rendered
   arguments, secret names) and rebuild its bytes. The page must recompute
   the arguments digest from the displayed arguments the way
   `runner::recipe::args_digest` does, as it recomputes a diff's. It must
   also apply the daemon's own rule before it shows or signs anything
   (M4a review S-F1): every argument and every secret name is printable
   ASCII only (U+0020 to U+007E), and the description holds no control,
   format, blank or non-ASCII space character (`unseen` in
   `src/server.rs` is the list). Add `recipe` to `jobLabels`, which M4a
   added so that a kind the page does not know is shown as unknown and
   cannot be approved; keep that behavior for any other kind.
6. `src/runner/run.rs`: dispatch on the recipe kind: validate, submit, wait,
   claim, check the claimed scope equals the submitted one and the definition
   digest still matches, execute, finish. Journal entries and startup
   recovery cover recipe claims.
7. The runner's catalog: build it from the loaded recipes and upload it at
   start and whenever a poll's answer carries the header
   `shoephone-recipe-catalog: wanted`. A daemon that does not know the
   upload (404) is carried on without.

What M4a fixed for these steps (the wire shapes, in `src/api.rs`):

- Poll: `RunnerJob` with `kind = "recipe"`, the recipe's name in `project`
  and the agent's text in `params` (hand it to `parse_params`).
- Submit: `SubmitBody` with `scope = { kind: "recipe", recipe, definition,
  args, tree, runner_nonce }` and `display.recipe = { description, args,
  secrets }`. The daemon refuses a display whose `args` do not hash to the
  scope's `args`; any argument or secret name that is not printable ASCII
  (U+0020 to U+007E); and a description with a control, invisible, blank
  look-alike or text-direction character (the daemon's `unseen` list).
- Refuse (a bad parameter, a recipe it cannot prepare): `RefuseBody` with
  `result = "refused"` and the failure's category, as for the other kinds.
  For a recipe job the daemon takes a closed form only (M4a review S-F2):
  `addresses` holds parameter names, each `^[a-z_][a-z0-9_]{0,63}$` and at
  most 32, and `detail` is absent. M2's refusals already have this form.
  The runner should also refuse, with its own category, a rendered
  argument that is not printable ASCII, since the daemon will refuse the
  display.
- Claim: the reply is the same recipe scope.
- Finish: `result = "ran"` with `run = { exit_status: 0, duration_ms,
  fields }`; or `result = "recipe_failed"` with a `failure` and, when the
  command started, `run = { exit_status?, duration_ms }` with no fields; or
  `outcome_unknown`. `recipe_finish_result` already produces the result and
  the failure. A `recipe_failed` failure carries no `addresses`, and its
  `detail` is absent or an exit status in decimal (`^-?[0-9]{1,11}$`);
  anything else is refused with 400 and the job stays claimed. So a
  refusal's failure passed through `recipe_finish_result` (its last case)
  must have no addresses and no detail, or be reduced to its category
  first.
- Catalog: `POST /api/runner/recipes` with `CatalogBody`; the reply says
  what was listed, what was not and why, and what the daemon expected and
  did not get.

#### Acceptance criteria

- [x] An integration test runs a recipe through the real runner loop from
      request to `ran` with a test-hook approval, and the declared result
      field arrives.
- [x] A bad parameter ends `refused` with no strike.
- [x] A recipe definition changed between submit and claim ends without
      running.
- [x] The approve page test (`tests/page.rs`) signs a recipe scope whose
      bytes match the vectors, and no longer skips them.
- [x] Rollout rule 3's other mix: a runner that knows recipes with a daemon
      that does not (the catalog upload answers 404) still trusts and
      applies.
- [x] Rollout rule 2: a runner with no `[recipes]` table sends no catalog
      and behaves as before.

#### Testing and review

- Tests: `tests/runner_loop.rs`, `tests/page.rs`.
- Verify with: the project checks.
- Review focus: the page's own encoding of the scope; the runner's claim
  step; the journal.

#### Session sizing

Files to start: the design, this section, `src/api.rs` (the types named
above), `src/runner/run.rs`, `src/runner/exec/recipe.rs`,
`assets/approve.html`, `tests/page.rs`, `tests/recipe_jobs.rs` (it shows
each call a runner makes). Safe split: the page (step 5) can close alone.

Review method: `review-swarm`, run by the orchestrating session, which can
start reviewers; the implementing session cannot.

## Terms

- **Catalog**: what a runner tells the daemon it can run: each recipe's
  name, description, parameter declarations, definition digest and timeout.
- **Claim**: the runner taking an approval, once. What it does next is
  bound by the scope the approver signed.
- **Definition digest**: the SHA-256 over a recipe's table and the contents
  of its program file. The approver signs it.
- **Journal**: the runner's record, on disk, of a claim and its result, so
  that a restart can report what was open.
- **Run report**: what a finished recipe run sends back: an exit status, a
  duration and the declared result fields.
- **Display**: what the approver is shown beside the signed scope.
- **Subset run**: `cargo test --lib -- server:: notify:: store:: recipe`,
  the selection of library tests in which backlog B18 was first seen.
- **Scope, gate, runner, recipe**: as in the design's Terms block.

## What was built

- `src/runner/run.rs`: the recipe branch of the loop. `plan_recipe` (check
  the parameters, render the arguments, build the scope and the display),
  `execute_recipe` and `run_claimed_recipe` (the checks after the claim,
  then the run), `recipe_report` (the form of the finish), `orphan_recipe`,
  `recover_recipe` and `recipe_journals` (startup), `catalog` and
  `offer_catalog`, `report_recipe`.
- `src/runner/recipe.rs`: `Recipe::catalog_entry`, `Recipe::secret_names`,
  the refusal `param_not_ascii`, and the load-time rules that match the
  daemon's.
- `src/runner/client.rs`: `upload_catalog`, and `poll` notes the catalog
  header (`take_catalog_wanted`).
- `src/runner/journal.rs` and `src/runner/state.rs`: `begin_recipe`,
  `report_run`, `reported_run`, the journal's `run` field,
  `ProjectPaths::for_recipe`.
- `src/runner/exec/sandbox.rs` and `src/runner/exec/recipe.rs`: the
  streaming loop's limits (`Streaming`), the recipe log limit, the bounded
  queue, the rule for a result value, and the macOS-only setup before a
  fork.
- `src/text.rs` (new): `unseen`, `readable`, `plain_ascii`, moved out of
  `src/server.rs`, which now imports them.
- `assets/approve.html`: the recipe view (`renderRecipe`, `recipeBytes`,
  `argsDigest`, `recipeDisplayProblems`, the `recipe` entry in
  `jobLabels`).
- Tests: `tests/runner_recipes.rs` (new, 18 tests), `tests/page.rs` (one
  new test and two changed places), and unit tests beside each change.
- Documents: `RUNNER.md` (recipe jobs, the catalog, state, going back to an
  older runner), `AGENTS.md` (the "Recipe jobs" row).

`src/job.rs`, `src/scope.rs`, `src/config.rs`, `src/api.rs`,
`src/notify.rs` and `src/store.rs` are unchanged. `src/server.rs` lost
three function bodies to `src/text.rs` and gained an import; nothing else
in it changed. `tests/fixtures/job-scope-vectors.json` is unchanged (R13).

### A recipe job through the runner

1. **Poll.** A job of kind `recipe` arrives with the recipe's name and the
   agent's parameters text.
2. **Before anyone is asked.** The parameters are parsed and checked
   against this runner's own definition. A fault in the request ends the
   job `refused`; a fault of the runner's (a program it cannot read, a user
   that does not exist) ends it `plan_failed`. Neither costs a cooldown.
   The job directory is handed to the recipe's user and the pinned context
   is recorded.
3. **Submit.** The scope (name, definition digest, arguments digest, no
   tree, a fresh runner nonce) and the display (description, arguments,
   secret names). No secret has been resolved.
4. **Claim.** The claim is journaled, then sent.
5. **After the claim, in this order.** The claimed scope equals the
   submitted one (`scope_mismatch`). The scope names this recipe and these
   arguments. The definition digest, taken again with the program file as
   it is now, equals the signed one (`recipe_changed`). The pinned context
   is unchanged (`context_changed`). Only then: the secrets are resolved,
   the start is journaled, and M3's `run_recipe` is called with the signed
   digest, which it checks once more against the bytes it runs.
6. **Finish.** `ran` with the run report, or `recipe_failed`. Journaled
   with the report before it is sent, re-sent until delivered.

## Verification

Run from the repository root on the macOS build machine at `d965fa6`,
after the review fixes. The checkpoint commit changes only Markdown. The
full output of each is kept in a private run directory outside the
repository.

| Check | Result |
|---|---|
| `cargo fmt --check` | no output, exit 0 |
| `cargo clippy --all-targets -- -D warnings` | `Finished`, no warnings, exit 0 |
| `cargo test` | exit 0; 581 passed, 0 failed, 1 ignored across 18 test binaries (578 before the review fixes; 548 at M4a's close by the same way of counting, which includes one nested `1 passed` line). The library suite: `test result: ok. 426 passed; 0 failed; 1 ignored`. `tests/runner_recipes.rs`: `18 passed`. `tests/page.rs`: `4 passed`. `tests/runner_loop.rs`: `22 passed`, unchanged. `tests/recipe_jobs.rs`: `17 passed`, unchanged. The ignored test is M3's Linux-only one. |
| `cargo build --release` | `Finished`, exit 0 |

### Acceptance criteria

Tests are in `tests/runner_recipes.rs` unless a file or module is given.
Each runs the real daemon and the real runner loop in one process, over
HTTP, with the sandbox bypass and a shell script as the recipe's program.

| Criterion | Test | What it shows |
|---|---|---|
| A recipe goes through the real runner loop from request to `ran` with a test-hook approval, and the declared result field arrives | `a_recipe_runs_from_request_to_ran_and_the_declared_field_arrives` | Before the runner starts the recipe is `recipe_unavailable`. After it starts, `GET /api/recipes` lists it with the timeout and no secret. The pending view shows the rendered arguments, whose digest is the signed one, the description and the secret's name. Nothing runs and no secret is resolved before the approval. After it: `ran`, exit status 0, `fields = {record_id}`. The command ran once with the approved arguments and the secret. What it printed is in the log and in no status or ledger line. Ledger kinds in order: `recipe_requested`, `recipe_started`, `recipe_waiting`, `job_approved`, `recipe_ran`. |
| A bad parameter ends `refused` with no strike | `a_bad_parameter_ends_refused_with_no_strike`; `an_argument_that_is_not_printable_ascii_is_refused_by_the_runner` | Four bad requests in a row (a constraint, a missing name, an unknown name, a repeated name), each `refused` with its category and the parameter's name, never the value; the ledger shows the approver was never asked; nothing ran. A good request filed right after goes straight to `waiting`. The second test: a non-ASCII value is the runner's own `param_not_ascii`, not the daemon refusing the display. |
| A definition changed between submit and claim ends without running | `a_definition_changed_between_submit_and_claim_runs_nothing` | The program is replaced after the approval. The job ends `recipe_failed`, category `recipe_changed`, with no addresses, no detail and no run report. Neither program ran, and the secret command was never called: the refusal is at the claim, before secrets (B9). |
| The approve page signs a recipe scope whose bytes match the vectors, and no longer skips them | `tests/page.rs`: `page_shows_and_signs_a_recipe`, `page_rebuilds_trust_and_apply_bytes` | Both recipe vectors: bytes, hex challenge and base64url challenge. `verifyJob` returns the first vector's bytes with only the arguments digest replaced by the one it computed from the arguments on screen. The vector loop in the older test has no skip. |
| Rule 3's other mix: a runner that knows recipes with a daemon that does not still trusts and applies | `a_daemon_that_does_not_know_recipes_is_carried_on_without` | See [Rollout rules](#rollout-rules). |
| Rule 2: a runner with no `[recipes]` table sends no catalog and behaves as before | `a_runner_with_no_recipes_sends_no_catalog_and_behaves_as_before` | See [Rollout rules](#rollout-rules). |

Further tests, by the plan's review focus:

- **The runner's claim step.**
  `a_claim_that_hands_back_another_scope_runs_nothing` (a stand-in between
  the runner and the daemon changes the arguments digest in the claim's
  answer: `scope_mismatch`, nothing run, no secret resolved);
  `a_lost_claim_reply_still_runs_the_recipe_exactly_once`;
  `a_command_that_fails_reports_its_status_and_no_field`;
  `runner::run::tests::a_recipe_report_is_in_the_form_the_daemon_takes`
  (a refusal after the claim is cut to its category; a failed run carries
  its status and no field; a field the daemon would refuse is left out);
  `runner::run::tests::a_recipe_refusal_names_parameters_only_and_says_which_side_was_at_fault`.
- **The journal.** `the_start_is_journaled_before_the_command_runs` (the
  command reads the journal itself);
  `a_result_cut_off_before_finish_is_resent_at_startup_with_its_fields`;
  `a_restart_reports_each_open_recipe_claim_and_runs_nothing` (an approval
  with the runner gone is `plan_lost`; a claim with nothing started is
  `runner_restarted`; a command that started and never returned is
  `outcome_unknown`);
  `a_result_the_restarted_daemon_forgot_is_ledgered_outcome_unknown`;
  `runner::journal::tests::a_recipe_claim_run_and_report_round_trip`;
  `runner::journal::tests::a_terraform_entry_is_the_bytes_it_was_and_an_older_runner_reads_a_recipe_entry`.
- **The catalog.** `the_catalog_is_sent_again_when_the_daemon_asks` (once
  at start, not again unasked, again when a restarted daemon's poll answer
  asks, and an upload that could not be sent is tried on the next pass);
  `runner::recipe::tests::the_catalog_entry_describes_the_recipe_and_holds_no_secret`.
- **The page's own encoding of the scope.** `page_shows_and_signs_a_recipe`:
  the page's arguments digest equals the runner's for seven lists (an empty
  list, an empty argument, bytes that are not ASCII); its two character
  rules equal the daemon's at every one of the 1,112,064 code points; a
  changed, added, dropped or joined argument is refused; so are a
  non-ASCII argument or secret name, an unseen character in the
  description, too many or too long of each, a pinned tree, and a kind,
  name, nonce or challenge that does not fit. What is shown is checked as
  text, including that hostile text appears only as escapes.

### The tests can fail

Thirty temporary changes to the code were each run against the tests and
reverted, with `--no-fail-fast` and the failing tests printed. Each made at
least one test fail. One (the start not journaled) survived the first run;
`the_start_is_journaled_before_the_command_runs` was written for it.

| Change | A test that failed |
|---|---|
| Page: the arguments digest is not compared | `page_shows_and_signs_a_recipe` |
| Page: the display rules are not applied before signing | the same |
| Page: a pinned tree is signed | the same |
| Page: the recipe bytes misspell a field | the same, and `page_rebuilds_trust_and_apply_bytes` |
| Page: plain ASCII widened to Latin-1 | `page_shows_and_signs_a_recipe` |
| Page: the unseen list loses the variation selectors | the same |
| Page: the recipe kind is forgotten | the same |
| Page: an argument's length taken in characters, not bytes | the same |
| Page: shown arguments not escaped | the same |
| Page: a recipe labeled as an apply | the same |
| Page: the "not covered by your signature" label dropped | the same |
| Page: the description shown in the checked part | the same |
| Runner: no definition check at the claim | `a_definition_changed_between_submit_and_claim_runs_nothing` |
| Runner: the claimed scope not compared | `a_claim_that_hands_back_another_scope_runs_nothing` |
| Runner: no catalog at start | twelve of the tests |
| Runner: the catalog header ignored | `the_catalog_is_sent_again_when_the_daemon_asks` |
| Runner: a runner with no recipes sends an empty catalog | `a_runner_with_no_recipes_sends_no_catalog_and_behaves_as_before` |
| Runner: a 404 tried again every pass | `a_daemon_that_does_not_know_recipes_is_carried_on_without` |
| Runner: the run report not journaled | `a_result_cut_off_before_finish_is_resent_at_startup_with_its_fields` |
| Runner: a recipe result journaled under `projects/` | `a_recipe_runs_from_request_to_ran_and_the_declared_field_arrives`, two more |
| Runner: a forgotten recipe result not re-sent as unknown | `a_result_the_restarted_daemon_forgot_is_ledgered_outcome_unknown` |
| Runner: report fields not held to the daemon's rule | `a_recipe_report_is_in_the_form_the_daemon_takes` |
| Runner: a refusal after the claim keeps its addresses and detail | the same |
| Runner: a non-ASCII argument not refused | `an_argument_that_is_not_printable_ascii_is_refused_by_the_runner` |
| Runner: the description rule not applied at load | `a_definition_the_daemon_would_refuse_is_refused_at_load` |
| Executor: an unreadable result value kept | `the_filter_drops_a_value_the_daemon_would_refuse` |
| Executor: no log limit | `a_recipes_log_stops_at_its_limit_and_says_so`, one more |
| Runner: startup does not recover recipe journals | three tests |
| Runner: no start entry before the command runs | `the_start_is_journaled_before_the_command_runs` |
| Runner: secrets resolved before the checks after the claim | `a_definition_changed_between_submit_and_claim_runs_nothing`, one more |

## Rollout rules

| Rule | How this milestone met it |
|---|---|
| 1. `main` is safe to deploy | With recipes configured on both sides a recipe can now run, approved on the web page. Every way it can fail ends the job and frees the gate: a bad request is `refused` and a runner-side fault `plan_failed` before anyone is asked (`a_bad_parameter_ends_refused_with_no_strike`); a display the daemon refuses ends `plan_failed`/`submit_refused` (the existing path, read); a decline or a timeout ends it at the daemon as for any job (M4a's tests); after the claim, a changed scope, definition or context ends it `recipe_failed` with nothing run (two tests above); a failed command reports its status; a lost claim or finish is retried from the journal; a restart reports what was open (the journal tests above); a claimed job the daemon never hears about lapses to `outcome_unknown` (M1, M4a). On the page a recipe is signed only when what is on screen backs the signed bytes. The paths of an SSH grant, an attest, a trust and an apply are changed only as listed under rule 5 and in "What was built". |
| 2. Recipes are inert until configured | **Decided: a runner with no `[recipes]` table uploads no catalog at all, not an empty one.** Why: "behaves as before" then means the runner makes no request it did not make before, which is the strictest reading and the easiest to test. The cost: a daemon with recipes configured for such a runner keeps asking in a header the runner ignores, and a runner that had recipes and is restarted without them leaves its last catalog with the daemon until the daemon restarts; a request for such a recipe is then queued and refused `unknown_recipe` by the runner at once, with no cooldown. Test: `a_runner_with_no_recipes_sends_no_catalog_and_behaves_as_before`. The daemon has a recipe configured for the runner, so it asks on every poll; after a start, a trust and an apply it still holds no catalog from the runner (an empty one would have stopped it asking); the recipe stays `recipe_unavailable`; no `state_dir/recipes/` exists; the trust and the apply ran start to finish. The daemon's half of this rule is M4a's `without_a_recipes_table_the_daemon_behaves_as_before`, which still passes unchanged. `tests/runner_loop.rs` (22 tests, a runner with no recipes) passes with no test changed. |
| 3. Mixed versions work | **A new runner, a daemon that does not know recipes:** `a_daemon_that_does_not_know_recipes_is_carried_on_without`. The older daemon is a small stand-in in the test, placed between the real runner and a real daemon that has no `[recipes]` table. It answers `POST /api/runner/recipes` with 404 and an empty body, which is what the web framework answers for a path with no route, and it passes no catalog header on. Every other request goes to the real daemon unchanged, so trust and apply are the real paths. This was chosen over configuring the test daemon without recipes, because that daemon still has the route and answers 200. The test: the runner's one upload at start is answered 404 and it carries on; a trust and an apply run start to finish; after those five passes the upload count is still 1. **A new daemon, a runner that does not know recipes:** M4a's `a_runner_that_does_not_know_recipes_still_trusts_and_applies`, which still passes unchanged. **Not tested:** a real older daemon binary; the stand-in models the two differences a runner can observe (the route and the header) and nothing else. |
| 4. Rolling back is possible | The runner's journal gained recipe claims, in a directory of its own: `state_dir/recipes/<name>/journal.json`. **An older runner starts on what the new one wrote.** It reads only `state_dir/projects/<name>/` for the projects in its configuration, and a project's files are written exactly as before: `a_terraform_entry_is_the_bytes_it_was_and_an_older_runner_reads_a_recipe_entry` pins the bytes of each Terraform journal phase, and shows a recipe's entry (with its new `run` field) parsing as the older journal shape. **What a rollback loses:** a recipe claim or result left open in `state_dir/recipes/` is never reported by the older runner, so the daemon records that job `outcome_unknown` when its claim lifetime runs out (3 hours by default). **What the operator does first:** let running recipes finish and check that every recipe journal says `done`, then remove the `[recipes]` tables from the runner's configuration, which an older runner refuses. `RUNNER.md` says both, under "Going back to an older runner". Not run: an actual older binary against this state directory; M9's test deployment does that. **Going forward (review S-F5, accepted):** the configuration is something on disk too, and this version refuses recipe tables an earlier one loaded (a description with an invisible character, a literal argument or secret reference that is not printable ASCII, more than 64 choices). A runner that cannot load its configuration does not start, Terraform included. No released runner ran a recipe before this one, a bad recipe table has stopped the configuration from loading since M2, and failing loudly at load is the existing convention. `RUNNER.md`, "Upgrading a runner that has recipe tables", says to run `check-config` with the new binary first. |
| 5. The runner's loop changes last | A recipe branch was added; how a Terraform job moves through the loop was not changed. The single-job assumption stays (B8, B13). Every changed or added statement on the Terraform path of `src/runner/run.rs` is listed below. |

### Every statement on the Terraform path of `run.rs` that changed

Six statements were replaced (the whole list `git diff -U0` shows as
removed lines, besides the import list):

| Where | Before | After | For a Terraform job | Test |
|---|---|---|---|---|
| `Runner::paths` | `ProjectPaths::new(state_dir, project)` | `state_paths(state_dir, self.recipes.contains_key(project), project)` | The same directory: a recipe may not share a project's name (refused at config load and in `Runner::new`), so the lookup is false for every project | `tests/runner_loop.rs`, all 22; `trust_and_apply_run_beside_a_configured_recipe` |
| `startup`, last statement | `self.deliver().map_err(StartupError::Retry)` | the same with `?`, then `self.catalog_due = true; self.offer_catalog(); Ok(())` | The same result; `offer_catalog` returns at once with no recipes, and can never fail startup | `startup_with_the_daemon_unreachable_retries` (runner_loop); `a_runner_with_no_recipes_sends_no_catalog_and_behaves_as_before` |
| `send_finish`, the forgotten-job arm | `matches!(result, "applied" \| "apply_failed")` | adds `"ran" \| "recipe_failed"` | Unchanged: a Terraform result is never one of the two new names | `result_for_a_job_the_restarted_daemon_forgot_is_ledgered_outcome_unknown` (runner_loop) |
| `deliver`, the journal's path | `ProjectPaths::new(state_dir, &u.project)` | `state_paths(state_dir, u.recipe, &u.project)` | The same path: `u.recipe` is false for every Terraform result | `transient_finish_failure_is_delivered_on_retry` (runner_loop) |
| `deliver`, the journal write | `journal.report(id, result, failure)` | `journal.report_run(id, result, failure, u.body.run.as_ref())` | The same bytes: `run` is `None`, and `report` is now `report_run` with `None` | `a_terraform_entry_is_the_bytes_it_was_...`; `result_of_an_apply_cut_off_before_finish_is_resent_at_startup` (runner_loop) |
| `deliver`, after delivery | `self.paths(&u.project)` | `state_paths(state_dir, u.recipe, &u.project)` | The same path | `lost_trusted_finish_reply_keeps_the_trust` (runner_loop) |

One more was replaced by the review fixes (S-F2):

| Where | Before | After | For a Terraform job | Test |
|---|---|---|---|---|
| `orphan`, the journal | `self.journal(&j.project)` | `state_paths(state_dir, false, &j.project)`, a project's journal by the job's kind | The same journal: before this line, a trust or apply whose project is one of the runner's recipes has been logged and returned, and every other name got the project's directory already | `approval_without_a_plan_is_failed_plan_lost` (runner_loop); `a_job_whose_kind_does_not_fit_its_name_is_not_claimed` |

Statements added inside functions a Terraform job passes through, with
nothing removed:

| Where | Added | For a Terraform job |
|---|---|---|
| `Runner::new` | Builds the checked recipes from `cfg.recipes`; refuses a recipe that shares a project's name | An empty map with no `[recipes]` table |
| `startup` | A loop over `state_dir/recipes/` before `deliver` | No directory, no iteration |
| `step` | After the poll: `if take_catalog_wanted() { catalog_due = true }` and `offer_catalog()` | With no recipes, returns at once; with recipes, at most one upload, whose failure is logged and never returned |
| `orphan` | First statement: `if j.kind == "recipe" { return self.orphan_recipe(j) }` | Not taken |
| `orphan` (review S-F2) | Second statement: `if self.recipes.contains_key(&j.project) { log; return Ok(()) }` | Not taken: no project shares a recipe's name |
| `step` (review S-F3) | After `deliver`: `self.settle_orphans()?` | Returns at once, with no request, unless a recipe orphan's claim reply was lost; it can return an error only from delivering that recipe's result, as `deliver` itself can |
| `on_work` | One match arm, `"recipe" => self.plan_recipe(..)`, before the `_` arm | Not taken |
| `execute` | First statement: `if matches!(p.work, Work::Recipe { .. }) { return self.execute_recipe(..) }` | Not taken |
| `Work::kind` | One arm | Not taken |
| `recover`, `report` | `recipe: false` in the two `Unreported` values they build | A field read only by `deliver`, as above |

Outside `run.rs`, on a path Terraform shares: `RunnerClient::post` now
calls `post_seeing` with a closure that does nothing, and `poll` reads one
response header; `run_streaming` now calls `run_streaming_with` with
Terraform's old limits (`only_a_recipe_has_a_log_limit_and_a_bounded_queue`
pins them, and
`terraform_output_is_logged_whole_and_kept_whatever_a_recipes_limit_is`
runs 9 MiB through Terraform's entry point); `state::Journal` gained a
field that is not written when unset.

R13: no existing test's assertions changed except in `tests/page.rs`,
below. No existing fixture's content changed; `fake-recipe.sh` gained one
mode.

Existing tests and fixtures changed, and why:

- `tests/page.rs`, `page_rebuilds_trust_and_apply_bytes`: two places, both
  forced by the page learning the recipe kind (B7). The vector loop's skip
  of recipe vectors is gone and recipe vectors are checked. The block that
  showed a recipe job as an unknown kind now uses the kind `future`, since
  a recipe is no longer unknown; its assertions are otherwise the same,
  and it also checks that `constructor` and `__proto__` are unknown kinds.
- `tests/fixtures/fake-recipe.sh`: a new mode, `chatter`, for the log
  limit. No existing mode changed.

## Backlog

**B7 (the last placeholder).** `rg 'recipes: M4 wires this'` over `src`,
`tests` and `assets` prints nothing. The skip in `tests/page.rs` is gone.

**B9 (the check at claim).** `run_claimed_recipe` calls
`Recipe::definition_digest` again and refuses `recipe_changed` before
`resolve_recipe`; then passes the signed digest to `run_recipe`, which
compares it with the hash of the bytes it copied. Tests:
`a_definition_changed_between_submit_and_claim_runs_nothing` (the secret
command's call log is empty), and the temporary change "secrets resolved
before the checks" fails it.

**B14 (the runner's side).** The catalog entry carries `timeout_minutes`
(`a_recipe_runs_...` reads it back from `GET /api/recipes`), and the runner
logs each entry the daemon did not list, with its reason.

**B16 (the log limit and the queue).** A recipe run's log keeps at most
8 MiB of output (`MAX_RECIPE_LOG_BYTES`); at the limit one line is written,
`== output truncated: the log limit of N bytes was reached; the rest was
not kept`, and the rest is read and thrown away, so the command is neither
stopped nor slowed and the exit line still follows. None of a recipe's
output is kept in memory (M3 kept up to 16 MiB and dropped it), and its
reader threads feed a queue of at most 16 chunks of 64 KiB. Terraform's
entry point, `run_streaming`, passes the limits it always had: no log
limit, an unbounded queue, 16 MiB kept. Tests:
`a_recipes_log_stops_at_its_limit_and_says_so`,
`a_recipe_under_its_limit_is_logged_whole`,
`terraform_output_is_logged_whole_and_kept_whatever_a_recipes_limit_is`,
`only_a_recipe_has_a_log_limit_and_a_bounded_queue`. Not shown by a test:
that the bounded queue bounds memory. The test pins the queue's size; the
effect follows from the standard library's bounded channel.

**B20 (one rule, two callers).** `src/text.rs` holds `unseen`, `readable`
and `plain_ascii`; `src/server.rs` and the runner both call them. The
runner refuses at load, and so in `check-config`: a description that is not
`readable`; a literal argument or a secret reference that is not
`plain_ascii`; a pattern or a choice that is not `readable`, and more than
64 choices (`a_definition_the_daemon_would_refuse_is_refused_at_load`). It
drops a result value that is not `readable` in `filter_results`
(`the_filter_drops_a_value_the_daemon_would_refuse`), and holds the
report's fields to the rule once more before sending. End to end:
`a_recipe_runs_...`, whose program writes a field with a no-break space;
the job still ends `ran` with the other field. The runner's own category
for a non-ASCII argument is `param_not_ascii`; a refusal after the claim is
cut to its category.

### Backlog B18

**Reproduced, cause found, fixed.**

| Tree | Subset runs | Failed on an executor test | Failed on anything |
|---|---|---|---|
| The starting commit, `d6debbc` | 30 | 2 | 3 |
| The same, with the test helper printing each run | 60 | 9 | 9 |
| The starting commit with only the fix | 80 | 0 | 0 |
| The tree before the review (`526bf76`) | 40 | 0 | 0 |
| The tree after the review fixes (`d965fa6`) | 25 | 0 | 0 |

The third failure in the first row was a notify test, not an executor
test; it is backlog B21.

Every failing executor run looked the same once printed: the command was
ended by a signal about 30 ms after it was started, before the script had
written its first line. The operating system's crash reports for the test
binary say why. All 26 of that day's reports have one stack: the forked
child, still inside `fork`, in the C library's after-fork handler, in the
notification library's handler, aborting on a run-once gate that is "held"
by a thread the child does not have ("crashed on child side of fork
pre-exec"). So: another test's thread was inside that library's first-use
setup at the instant a recipe test forked.

Why only recipe tests: a recipe's command is started with a `pre_exec`
step (it puts the result pipe on descriptor 3), so the standard library
forks and execs. Terraform's test launches have no such step and are
spawned without a fork. Why the subset more than the whole suite: timing;
the subset puts the server tests' first calls into that library next to
the recipe tests' forks.

The backlog's guess (a "text file busy" race on the test-only program
copy) was wrong; the retry M3 added for that stays, since that race is
real too.

The fix: in test builds on macOS only, `settle_before_fork` calls the
notification library once before a recipe is started, which either does
that first-use setup or waits for the thread doing it. It is complete from
then on, so no later fork can meet it half done. A deployed runner is
Linux, where none of this exists, and the function is empty there.

**What only CI can confirm:** that the Linux build compiles the empty
variant and that the new tests pass on Linux. They use `/bin/sh`,
`/bin/cat`, `/usr/bin/head`, `/usr/bin/tr` and a `printf` with octal
escapes, as the existing fixtures do, and no descriptor number, process
group or `/proc` that M3 did not already use. The page test needs a `node`
whose regular expressions know `\p{White_Space}`.

## Builder's calls

Decided by the orchestrating session on 2026-12-14, in the operator's
place, and built as decided:

- M4 was split into M4a and M4b.
- Arguments and secret names are printable ASCII only; a refusal's
  `addresses` carry parameter names only and no `detail`; a failed run
  carries no addresses and a numeric `detail`.
- B14: the runner sends each recipe's `timeout_minutes` in the catalog.
- **The page labels what the signature does not cover** (decided after an
  automated security review of the page commit; finding: medium). The
  recipe's name and arguments are tied to the signed bytes; the description
  and the secret names are shown, and nothing the page can check ties them
  to what is signed, because the definition digest that covers them also
  covers the program's contents. The scope format is not changed: M1's
  vectors and the approved design fix it. The page shows a recipe in two
  parts with headings in words, "Checked against what you sign" (the name
  and the arguments) and "From the daemon, not covered by your signature"
  (the description and the secret names, in a dashed box, with a sentence
  saying the page cannot check them). The distinction is never a color
  alone. Whether a later scope version should bind the display text is
  backlog B22, the operator's decision. After M5 the runner checks the
  approval against the definition digest it computes itself, so a daemon
  that lies about a description cannot change what runs, only what the
  description says.

The implementing session's own, each open to change in review:

- **A recipe's journal is under `state_dir/recipes/<name>/`**, not under
  `projects/`. A runner from before recipes never reads it, a recipe's
  record can never sit where a later project of that name would look, and
  startup recovers every journal found there, whether or not the
  configuration still has the recipe.
- **A claim with nothing started is `recipe_failed`/`runner_restarted`; a
  command that had started is `outcome_unknown`.** The journal's `begin`
  entry is what tells them apart, as for an apply.
- **A runner with no recipes uploads nothing**; see rule 2.
- **A 404 on the upload is not tried again** until the daemon asks with
  its header, which only a daemon that knows recipes sends. Any other
  refusal of the catalog stops offers until the runner restarts, so a
  catalog the daemon will not take is not sent every two seconds.
- **The catalog leaves out a recipe whose program cannot be read, and one
  that names a `source`** (not built until M8), so a request for either is
  refused before it is queued.
- **The approver is shown each secret's reference as its name**, deduped
  and sorted. The design says "the names (never the values) of the
  secrets"; the reference is the secret's name in the store, and it says
  more than the environment variable's name would. It is visible in the
  unauthenticated pending view while a request waits. If the operator's
  references should not be shown there, show the variable names instead.
- **`refused` for a fault in the request** (a parameter, an unknown
  recipe, a recipe with a source), **`plan_failed` for the runner's own**
  (a program it cannot read, no such user). Neither costs a cooldown.
- **The log limit is 8 MiB per run**, a constant. At the gate's six
  requests an hour that is at most about 1.2 GiB of recipe logs a day.
- **On the page, each argument is shown in JSON string form** on a line of
  its own, so an empty argument, a space at either end and the boundary
  between two arguments can all be seen.
- **The page does not sign a scope with a source tree** until M8 gives it
  something to show for one (B10).
- **Two more load-time refusals than B20 asked for**: a parameter's
  pattern and choices, because the daemon's catalog check holds them to
  `readable` too and one bad one refuses the whole upload.

## Review

**Method: `review-swarm`, run by the orchestrating session**, as the plan
names, at the milestone's close and before the checkpoint commit. The
session that implemented the milestone cannot start reviewers and did not
substitute a self-review.

- Tier: full (4,299 changed lines in 23 files; triggers: concurrency,
  persisted format, secrets/auth). The planner required a split, so the
  seven reviewers (security, correctness, compat, docs, history,
  conventions, perf) ran twice: once over the source, the page and the
  documents, once over the tests. All fourteen runs delivered.
- Scope: the four implementation commits on `main` at `c23ac03`, through
  `a3bbcdd`.
- Mechanical check: 8 findings verified, 0 dropped. Nothing high or
  critical; one medium. The checker flagged one group as possible
  duplicates (source F4 with F6). The orchestrating session resolved it as
  a plain duplicate itself and ran no referee, leaving seven findings.
- Artifact: the two run directories (`verified.json` and the reviewers'
  output for each part) are in a private run directory outside the
  repository, kept by the orchestrating session.
- Also, earlier: an automated security review of the page commit, run by
  the orchestrating session during the implementation, with one medium
  finding (the description and secret names are not tied to the signed
  bytes). Its decision and fix are under "Builder's calls"; `526bf76`.

Decisions are the orchestrating session's. IDs are prefixed S (the source
part) and T (the tests part). All fixes are in `d965fa6`.

| ID | Sev | Arm | Location | Finding | Decision and reason | Outcome and the check that covers it |
|----|-----|-----|----------|---------|---------------------|--------------------------------------|
| S-F3 | medium | correctness | `src/runner/run.rs`, `orphan_recipe` | The claim is journaled, and on a transient claim error the function returned with nothing pending and the entry open. If the claim had arrived and only its answer was lost, the recipe's journal stayed `claimed` until a restart and refused every later claim of the recipe. | Fix for recipes: remember the job and settle it on a later pass. Do not change Terraform's `orphan`, which has the same shape (rollout rule 5); backlog it for the operator. | `orphan_recipe` records the job in `unsettled`; `settle_orphans`, called from `step` after `deliver`, asks the daemon for the job: claimed is reported `recipe_failed`/`plan_lost`, approved is left for the next poll, anything else closes the entry. Test: `a_lost_reply_to_an_orphans_claim_does_not_block_the_recipe` (a stand-in passes the claim on and answers 503; the next pass settles it with no restart, and the next request of the recipe runs). Terraform's path: backlog B23. |
| S-F2 | low | security | `src/runner/run.rs`, `orphan` | A daemon that handed out a `trust` or `apply` whose project is one of the runner's recipe names had `orphan` journal the claim under the recipe's directory and report under the project's, leaving the recipe's journal open. | Fix: choose the journal by the job's kind, and refuse a job whose kind does not fit its name. | `orphan` logs and does not claim a trust or apply named after a recipe, and takes a project's journal by kind; `orphan_recipe` does the same for a recipe named after a project. A new job of that sort was already refused (`unknown_project`, `unknown_recipe`). Test: `a_job_whose_kind_does_not_fit_its_name_is_not_claimed` (both directions, and a new job). |
| S-F4, S-F6 | low | correctness, compat | `src/runner/run.rs`, `recipe_journals` | A stray entry that is not a directory under `state_dir/recipes/` made startup fatal, Terraform included. | Fix: pass over what is not a recipe's state directory, and log it. | Only a directory whose name `ProjectPaths::for_recipe` accepts is recovered; anything else is logged and skipped. Test: `a_stray_entry_among_the_recipe_journals_does_not_stop_the_runner` (two stray files; a trust and an apply run; a real journal beside them is still recovered). |
| S-F1 | low | security | `assets/approve.html`, `renderRecipe` | A browser draws a run of spaces as one, so `"a b"` and `"a  b"`, which the signature tells apart, looked the same. | Fix: keep spaces as written, in a fixed-width font; correct the comment. | Argument and secret-name lines carry the class `argline`, styled `white-space: break-spaces` and monospace. Test: `page_shows_and_signs_a_recipe`. **What it can see:** the harness has no layout engine, so it does not observe what a browser draws. It checks that the text handed to the page differs for one space and two, that every such line carries the class, and that the stylesheet gives the class that rule. Not checked in a browser. |
| S-F5 | low | compat | `src/runner/recipe.rs`, `Recipe::new` | The tighter load-time rules make a configuration that loaded before fail to load, which stops the Terraform side too. | Accept and document: no released runner ran recipes, a bad recipe table has stopped the load since M2, and failing loudly at load is the convention. | `RUNNER.md`, "Upgrading a runner that has recipe tables": run `check-config` with the new binary before restarting. Noted under rollout rule 4 above. No code change. |
| T-F1 | low | docs | `tests/runner_recipes.rs`, `the_catalog_is_sent_again_when_the_daemon_asks` | A comment said trust and apply go on while an upload fails; the test drove neither. | Fix by making it true. | The test now files a trust and plans it on the very pass whose upload fails a second time, then sees the upload go on the next pass and the trust finish. |
| T-F2 | low | docs | `tests/runner_recipes.rs`, `daemon_wants_a_catalog` | The comment said the helper returns the header's value; it returns whether the header is there. | Fix the comment. | Reworded. |

Noted by a docs reviewer and not filed: `RUNNER.md` said "1 MiB in
transit". Corrected to 18 chunks of 64 KiB (16 queued, one in each of the
two reader threads).

Six temporary changes were run against the fixes and reverted, each making
a test fail: the settling step removed; each of the two kind checks
removed; a stray file taken for a recipe; the class dropped from argument
lines; the style rule's `white-space` removed.

The orchestrating session also confirmed these builder's calls as its own:
no catalog upload at all from a runner with no recipes; `refused` against
`plan_failed`; no retry after a 404 until the header asks; the page not
signing a scope with a source tree until M8; the two extra load-time
refusals; and that the approver is shown each secret's reference, which is
readable in the unauthenticated pending view while a request waits (kept: a
reference is not a credential and says which secret a run will use; stated
in `RUNNER.md` and `AGENTS.md`; the alternative is backlog B24, for the
operator).

### Recheck (orchestrator, 2026-12-14)

One recheck reviewer read the fix range (`a3bbcdd..f8a6af0`) and the quote
checker confirmed each resolution: S-F1, S-F2, S-F3, S-F4 with S-F6, T-F1
and T-F2 resolved, 0 unresolved, 1 new finding. S-F5 was accepted, not
fixed, and was not rechecked. The orchestrator reran the four project checks
on the checkpoint: 581 passed, 0 failed, 1 ignored.

| ID | Sev | Finding | Decision (orchestrator) |
|----|-----|---------|-------------------------|
| N1 | low | The new guard in `orphan_recipe` leaves an approved recipe job that is named after one of the runner's projects unclaimed, so the runner is handed it on every poll and serves nothing else until it lapses. Before the fix it was claimed and failed at once | Accepted for M4b, bound to M7 through B8. It needs a daemon whose recipe table names one of the runner's projects, which an honest pair of configurations does not have, and a daemon that misbehaves can already stop a runner's work by handing out nothing. M7 replaces the rule that the runner is handed one approved job until it claims it, and must make a job the runner will not claim no longer hold the loop |

## What M5, M6 and M7 inherit

- **M5.** The runner's check of the approval goes in
  `run_claimed_recipe`, before the definition digest is taken again. Two
  other places claim a recipe job and run nothing (`orphan_recipe` and
  `settle_orphans`, which fail the job `plan_lost`); they need no check,
  but M5's "refuses a claim with no assertion" must not make them report
  something other than a failure. The
  runner nonce is in the submitted scope (`Pending.scope`) and is not
  journaled yet; M5's replay refusal needs it recorded. The test-hook
  approval satisfies everything today. `tests/runner_recipes.rs` has the
  fixture, and a stand-in between runner and daemon that can change a
  claim's answer.
- **M6.** The CLI reads `GET /api/recipes` and files `POST /api/run`; a
  refusal's `failure.addresses` names the parameter, and the new category
  `param_not_ascii` exists. `recipe_failed` carries `run.exit_status` and
  `failure.detail` with the status.
- **M7.** `step` now calls `settle_orphans` after `deliver`; a loop that
  keeps polling while workers run must keep that call on the polling
  thread. The loop still runs one job at a time, and a recipe's command
  runs on the loop's own thread, so nothing is polled while it runs (B8).
  Each recipe has one journal, which holds one job (`only`): two runs of a
  `parallel` recipe need the journal keyed by job. `private_dir` still
  races (B13). The catalog upload is in `step`, after the poll.
- **M8.** The catalog leaves out a recipe with a source, the runner
  refuses its scope, and the page refuses to sign a scope with a tree.
  All three are marked (B10).

## Limitations at completion

Snapshot as of the M4b checkpoint.

- The runner does not verify the approver's signature. By design. → M5
- No CLI verb. → M6
- One job at a time on the runner. → B8, B13, M7
- The real sandbox path for a recipe has never run. → B15
- The page cannot tie the description or the secret names to the signed
  bytes, and says so. → B22
- A secret's reference is readable in the pending view while a request
  waits. → B24
- The page's handling of spaces was checked from its text and its
  stylesheet, not in a browser.
- The page does not sign a scope that pins a source tree. → B10
- Terraform's orphan path can leave a journal entry open after a lost
  claim reply. → B23
- A recipe request cannot be killed. → B19
- The approver app has not seen a recipe job. → B1
- A notify test fails rarely on its own account. → B21
- An older runner leaves an open recipe claim unreported. Accepted, and
  `RUNNER.md` says what to do first.
