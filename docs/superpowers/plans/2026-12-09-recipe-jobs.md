<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# Recipe jobs: implementation plan

Design: [recipe job design](../specs/2026-12-07-recipe-job-design.md), as
revised 2026-12-09. Requirement labels `R1` to `R13` are defined there.

Project checks, run from the repository root:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

Notebook: `docs/notebook/` (one chapter per milestone, created by M1 following
the `lab-notebook` skill); process log: `docs/process-log.md`. Design-phase
decisions are recorded in the design's "Decisions made" table, not in a
notebook chapter.

## Terms

- **Milestone**: one session's worth of work that ends in something testable.
  Each has an ID (`M1`, `M2`, ...).
- **Evidence file**: `docs/evidence/<ID>.md`, the record of what was run and
  what the review found when a milestone closed.
- **Backlog**: the table at the end of this file. It is the one current list
  of open obligations.
- **Recipe, runner, scope, gate, assertion**: as in the design's Terms block.

## Conventions

- Working branch: one branch per milestone, `recipes-m<N>`, from current
  `origin/main`, merged by pull request before the next milestone starts.
- Checkpoint commit prefix: `recipes: M<N> — <title>`.
- Design gate: the operator answered every open question in structured
  interviews on 2026-12-07 and 2026-12-09 and then chose "Write the build
  plan". The design as revised 2026-12-09 is the approved revision.
- User overrides: none. One milestone per session; pushes and merges need the
  operator's go-ahead, as the repository's rules say.
- Review method: `review-swarm`, once per milestone at its close (`--close`,
  tier chosen by its planner). Fixes are confirmed by its recheck. M5 also
  gets the repository's `/security-review`, because it adds signature
  verification.
- Review order: review and fixes come before the checkpoint commit, which is
  the last step.
- Current obligations: the [backlog](#backlog) below. Limitations recorded in
  a finished milestone are snapshots; work from the backlog.
- Public repository: no real host names, vault names, addresses or home paths
  in any file or commit message. Recipe examples use invented names.

## Rollout rules

**(operator, 2026-12-14)** The existing service keeps working throughout.
Recipes are an addition inside the same daemon and runner; there is no
single cutover. Merging a milestone deploys nothing: the operator upgrades
the daemon and the runner separately, when they choose. These rules bind
every milestone, and each milestone's evidence file says how it met them.

1. **`main` is safe to deploy after every milestone.** A milestone does not
   merge with a path that an existing request (SSH grant, attest, trust,
   apply) can reach and that is half-built. Unfinished recipe paths stay
   unreachable or refuse cleanly.
2. **Recipes are inert until configured.** With no `[recipes]` table in the
   daemon's configuration and none in the runner's, the daemon and the runner
   behave as they did before this plan. Each milestone from M4 on has a test
   that says so.
3. **Mixed versions work.** The daemon and the runner are upgraded at
   different times, in either order. From M4 on, a milestone that changes
   what they say to each other tests both mixes: a new daemon with a runner
   that does not know recipes, and a new runner with a daemon that does not.
   Trust and apply must work in both. An old runner handed a recipe job
   refuses it; a new runner whose catalog upload is not understood carries
   on without it.
4. **Rolling back is possible.** A milestone that changes anything saved on
   disk (the daemon's state file, the ledger, the runner's journal or its
   trusted record) keeps the previous version able to start on what the new
   one wrote, or says in its evidence file exactly what a rollback loses.
5. **The runner's loop changes last and is proven before it is deployed.**
   M7 changes the loop every Terraform job goes through. A runner built from
   M7 or later is not deployed until the Linux verification in M9 has passed,
   or M7's own check on a test deployment has. M7's evidence file records
   which.

## Status

| ID | Outcome | Depends on | Status |
|----|---------|------------|--------|
| M1 | The scope format and the job state machine know recipe jobs, with the concurrency rules | none | complete ([evidence](../../evidence/M1.md)) |
| M2 | The runner reads recipe definitions, validates parameters and builds a scope | M1 | complete ([evidence](../../evidence/M2.md)) |
| M3 | The runner executes a recipe in the sandbox and filters what comes back | M2 | complete ([evidence](../../evidence/M3.md)) |
| M4a | The daemon knows recipe jobs: its configuration, the agent's and the runner's routes, the catalog, ledger lines and pushes | M1 | complete ([evidence](../../evidence/M4a.md)) |
| M4b | A recipe runs end to end through the real runner, and the approve page shows and signs one | M4a, M3 | in_progress: implementation complete, review pending ([evidence](../../evidence/M4b.md)) |
| M5 | The runner verifies the approver's signature itself | M4b | pending |
| M6 | `shoephone run` and `shoephone recipes`, exit code 103, and the agent-facing docs | M4a | pending |
| M7 | Several approved recipes run at once on the runner | M4b | pending |
| M8 | Recipes that run from a source tree pinned by commit | M5, M7 | pending |
| M9 | Final verification on Linux, and the operator-facing docs | M5, M6, M7, M8 | pending |

## Design coverage

| Requirement | Milestones | Verification |
|-------------|------------|--------------|
| R1 Named recipes | M2, M4a | unit tests on rendering; integration test that an unlisted recipe is refused |
| R2 Parameters | M2, M4b | unit tests per type and constraint; integration test that a bad value ends `refused` with no strike |
| R3 Signed scope | M1, M2, M4b, M5 | fixed scope vectors; test that a changed definition or argument is refused at claim |
| R4 Runner-side verification | M5 | unit tests with generated keys for each refusal; integration test with a software authenticator |
| R5 One approval, one run | M1 | state-machine test that a second claim is refused |
| R6 Shared gate | M1, M4a | state-machine tests; integration test that a recipe request is `busy` while an SSH request waits |
| R7 Concurrency | M1, M7 | state-machine tests for each limit; integration test with two slow recipes |
| R8 Output | M3, M4a, M4b | unit tests on the result filter; integration test that no output text reaches the job status |
| R9 Sandbox and secrets | M3, M9 | unit tests on the environment; the real sandbox test on Linux |
| R10 Source trees | M8 | integration test with a local git remote whose branch moves after approval |
| R11 Audit | M4a | integration test that reads the ledger and the fake push topic for each event |
| R12 CLI | M6 | CLI tests on exit codes and `--json` shapes |
| R13 No regression | every milestone | the existing suite, and unchanged existing scope vectors |

## M1 — Scope format and job state machine

Outcome: the recipe scope format with vectors, the third job kind, and the
concurrency rules in the job state machine. Dependencies: none.
Status: complete. Evidence: [M1](../../evidence/M1.md). Notebook:
[M1](../../notebook/M1.md).

Limitations at completion (snapshot, M1, `9831f83`):

- Recipe jobs cannot be created yet; placeholders marked
  `// recipes: M4 wires this` stand in for pushes, the wire scope, ledger
  kinds and the approve-page test. → M4, B7 (the daemon's placeholders were
  removed in M4a; the approve-page test's is M4b's)
- The runner loop assumes one job at a time. → B8
- The approver app's vector copy is behind. → B1

## M2 — Runner: recipe definitions, parameters, scope

Outcome: the runner reads `[recipes.<name>]` tables, checks parameter values,
renders the argument list and builds a recipe scope with its two digests;
`shoephone-runner check-config` reports configuration errors without
starting. Dependencies: M1.
Status: complete. Evidence: [M2](../../evidence/M2.md). Notebook:
[M2](../../notebook/M2.md).

Limitations at completion (snapshot, M2, `cc0b12d`):

- Nothing runs a recipe or files one; the runner only parses, checks,
  renders and digests. By design. → M3, M4
- The root refusal is by user name, and the definition digest is taken by
  path when asked; the executor must refuse uid 0 and re-take the digest at
  claim. → B9
- A recipe with a `source` loads but is refused a scope
  (`recipe_source_unsupported`). → M8, B10
- Narrower than the design's wording: no list parameters, no parameter
  defaults, and a brace in `args` only as a whole `{name}`. → B11
- The implementing session's review was a self-review; the orchestrator
  then ran the independent one (one low finding, fixed). B12 closed.

## M3 — Runner: sandboxed execution and filtered results

Outcome: the runner can run one recipe: it resolves the recipe's secrets,
starts its program from a hashed private copy as the recipe's user in the
sandbox, enforces the timeout, logs all output, and reports only the exit
status, the duration and filtered result fields. Nothing calls it until M4.
Dependencies: M2.
Status: complete. Evidence: [M3](../../evidence/M3.md). Notebook:
[M3](../../notebook/M3.md).

Limitations at completion (snapshot, M3, `2ec51d0`):

- Nothing calls the executor. By design. → M4
- The claim-time digest check is M4's. → B9
- The real sandbox path for recipes has never run; every end-to-end test
  used the test bypass on macOS. → B15
- Two jobs creating one log directory at once can fail. → B13
- `timeout_minutes` is not checked against the daemon's claim lifetime. → B14
- A recipe's output is logged without a size cap. → B16
- Result rules beyond the design's wording. → B11

## M4 — End to end through the daemon (split into M4a and M4b)

**Split, 2026-12-14.** The orchestrating session used the safe split this
section named, because M1 to M3 each filled a session: steps 1 to 4 (the
daemon) became M4a, steps 5 and 6 (the page and the runner's loop) became
M4b. The acceptance criteria were divided between them and none was
dropped: each of the original six is in exactly one of the two sections
below, and the one that had two halves ("an unlisted recipe is refused; a
bad parameter ends `refused`") was cut at the semicolon.

## M4a — The daemon knows recipe jobs

Outcome: the daemon reads `[recipes.<name>]`, takes a runner's catalog,
files a recipe request at `POST /api/run`, lists recipes at
`GET /api/recipes`, carries a recipe's scope and display to the approver
and its claim to the runner, records the outcome with its declared result
fields, and writes a ledger line and sends a push for every step.
Dependencies: M1.
Status: complete. Evidence: [M4a](../../evidence/M4a.md). Notebook:
[M4a](../../notebook/M4a.md).

Limitations at completion (snapshot, M4a, `f6ce14c`):

- No runner can run a recipe and the approve page cannot sign one. By
  design. → M4b
- The last `// recipes: M4 wires this` placeholder is in `tests/page.rs`.
  → B7
- The runner sends no catalog yet, so every recipe is `recipe_unavailable`.
  → M4b, B14
- The claim-time digest check and the log cap are the runner's. → B9, B16
- Rollout rule 3's other mix (a new runner, an older daemon) is untested.
  → M4b
- Arguments and secret names must be printable ASCII; the page and the
  runner do not apply the same rule yet. → M4b, B11
- The approver app has not seen a recipe job or the new kinds. → B1
- A recipe request cannot be killed. → B19
- M3's executor tests fail now and then as a subset. → B18

## M4b — End to end through the runner, and the approve page

**Design coverage:** R2, R3 (the check at claim), R8 (end to end).
**Dependencies:** M4a, M3.
**In scope:** the approve page; the runner loop's recipe dispatch; the
runner producing and uploading its catalog; the claim-time digest check
(B9); the log cap (B16).
**Out of scope:** runner-side signature checks (M5); the CLI verbs (M6);
concurrency in the runner (M7).

### Implementation steps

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

### Acceptance criteria

- [ ] An integration test runs a recipe through the real runner loop from
      request to `ran` with a test-hook approval, and the declared result
      field arrives.
- [ ] A bad parameter ends `refused` with no strike.
- [ ] A recipe definition changed between submit and claim ends without
      running.
- [ ] The approve page test (`tests/page.rs`) signs a recipe scope whose
      bytes match the vectors, and no longer skips them.
- [ ] Rollout rule 3's other mix: a runner that knows recipes with a daemon
      that does not (the catalog upload answers 404) still trusts and
      applies.
- [ ] Rollout rule 2: a runner with no `[recipes]` table sends no catalog
      and behaves as before.

### Testing and review

- Tests: `tests/runner_loop.rs`, `tests/page.rs`.
- Verify with: the project checks.
- Review focus: the page's own encoding of the scope; the runner's claim
  step; the journal.

### Session sizing

Files to start: the design, this section, `src/api.rs` (the types named
above), `src/runner/run.rs`, `src/runner/exec/recipe.rs`,
`assets/approve.html`, `tests/page.rs`, `tests/recipe_jobs.rs` (it shows
each call a runner makes). Safe split: the page (step 5) can close alone.

### Evidence and findings

Status: in_progress. The implementation and its tests are done and the
project checks pass; the closing review (`review-swarm`, run by the
orchestrating session) has not run, so the milestone is not complete.
Evidence: [M4b](../../evidence/M4b.md). Notebook:
[M4b](../../notebook/M4b.md).

## M5 — The runner verifies the approval

**Design coverage:** R3, R4.
**Dependencies:** M4b.
**In scope:** device public keys in the runner's configuration; the daemon
keeping and forwarding the assertion; verification in the runner; replay
refusal; a console command to print the keys.
**Out of scope:** the same check for `trust` and `apply` (backlog B2).

### Implementation steps

1. `shoephoned devices --export-keys`: print each enrolled device's handle
   and public key in the form the runner's configuration takes.
2. `src/runner/config.rs`: `[approvers.<handle>] public_key = "..."` and the
   relying-party id.
3. Daemon: keep the verified assertion (authenticator data, client data,
   signature, credential id) with the approved job and return it with the
   claim. It is not secret.
4. New `src/runner/approval.rs`: recompute the challenge from the runner's
   own scope and runner nonce; check the client data's challenge, type and
   origin; check the relying-party hash and the user-presence flag; verify
   the signature against the listed key for that credential id. Decide at
   the start whether to call `webauthn-rs` or verify directly with the
   primitives it brings; record the choice and why in the notebook.
5. The runner refuses a recipe claim with no assertion or a failing one, and
   reports `approval_unverified`. The journal records the runner nonce so a
   nonce is used once.
6. The test-hook approval cannot satisfy this check. Integration tests use a
   software authenticator, as `tests/webauthn.rs` does.

### Acceptance criteria

- [ ] A recipe runs when a listed device approved it.
- [ ] Each of these is refused, with its own test: no assertion; a signature
      by an unlisted key; an assertion for a different scope; a different
      relying party; user presence not set; an assertion replayed for a
      second job.
- [ ] With the daemon's approval forged (the job marked approved, no valid
      assertion), nothing runs.
- [ ] `trust` and `apply` still work with no approver keys configured.

### Testing and review

- Tests: unit tests in `approval.rs` with generated keys; integration tests.
- Verify with: the project checks.
- Review focus: this is the security core. Review method: `review-swarm`
  and `/security-review`.

### Session sizing

Files to start: the design, `tests/webauthn.rs`, the approve handlers in
`src/server.rs`, `src/runner/run.rs` around claim. Uncertainty: how much of
`webauthn-rs` is usable without its ceremony state. If that investigation
takes more than a third of the session, stop and record it as a bounded
investigation before writing the verifier.

### Evidence and findings

Status: pending. Evidence: `docs/evidence/M5.md`. Notebook:
`docs/notebook/M5.md`.

## M6 — CLI and agent-facing docs

**Design coverage:** R12.
**Dependencies:** M4a (the daemon's routes; its tests play the runner, as M4a's do).
**In scope:** `shoephone run`, `shoephone recipes`, exit code 103, `SKILL.md`,
the `skills/shoephone/SKILL.md` copy, the exit-code list in `AGENTS.md`.
**Out of scope:** operator docs (M9).

### Implementation steps

1. `src/client.rs`: `run` and `recipes`.
2. `src/bin/shoephone.rs`: the two verbs, `--param name=value` (repeatable),
   `--reason` (required, as for `request`), `--json`, the wait loop and
   `report_job` arms.
3. `src/exit.rs`: `RecipeFailed = 103`.
4. `SKILL.md`: the verbs, the JSON shapes, the exit table.

### Acceptance criteria

- [ ] `shoephone run` exits 0 on `ran`, 103 on `recipe_failed`, 12 on a
      decline or timeout, and 102 on `outcome_unknown`.
- [ ] `--json` prints one document on stdout with the result fields.
- [ ] A missing `--reason` is refused before any request is sent.
- [ ] `shoephone recipes` lists names, descriptions and parameters.
- [ ] `shoephone --skill` shows the new verbs.

### Testing and review

- Tests: `tests/cli.rs`.
- Verify with: the project checks, and the CI-style run with stdout piped and
  stdin closed.
- Review focus: the CLI contract in `AGENTS.md`.

### Session sizing

Small. Could share a session with M7 only if the operator says so.

### Evidence and findings

Status: pending. Evidence: `docs/evidence/M6.md`. Notebook:
`docs/notebook/M6.md`.

## M7 — Several recipes at once on the runner

**Design coverage:** R7.
**Dependencies:** M4b.
**In scope:** a worker per claimed job; the journal and startup recovery with
several jobs; per-job directories and logs.
**Out of scope:** changing the daemon's limits (M1 set them).

### Implementation steps

1. `src/runner/run.rs`: the loop keeps polling while workers run claimed
   recipes. Trust and apply stay on the loop's own thread, one at a time.
2. The journal: entries keyed by job; concurrent appends are whole lines.
3. Startup recovery handles several unfinished claims.
4. Shutdown: a signal waits for running recipes up to their timeouts, then
   reports `outcome_unknown` through the journal.

### Acceptance criteria

- [ ] Two slow recipes approved one after the other overlap in time, and
      both report.
- [ ] A recipe runs while a Terraform plan is being prepared.
- [ ] After a runner restart with two claims in the journal, both are
      reported, neither is run twice.
- [ ] One recipe's failure or timeout does not affect another's.

### Testing and review

- Tests: `tests/runner_loop.rs`.
- Verify with: the project checks, run three times to look for flaky timing.
- Review focus: shared state between workers; the journal; recovery.

### Session sizing

Files to start: `src/runner/run.rs` (the loop, `recover`, the journal).
Uncertainty: how much of the loop assumes one job. Safe split: recovery
(step 3) in its own session.

### Evidence and findings

Status: pending. Evidence: `docs/evidence/M7.md`. Notebook:
`docs/notebook/M7.md`.

## M8 — Recipes that run from a source tree

**Design coverage:** R10.
**Dependencies:** M5, M7.
**In scope:** `source = { remote, branch }` on a recipe; fetching the branch
head at submit; the tree digest in the scope; the commit id and subject in
the display; running in a copy of that tree.
**Out of scope:** private remotes that need a credential beyond a read-only
deploy key resolved like any other runner secret.

### Implementation steps

1. Fetch as the unprivileged review user into a per-recipe mirror; resolve
   the branch head to a commit; export that commit's tree to the job
   directory. Reuse the tree digest in `src/runner/tree.rs`.
2. The scope's `tree` is that digest. The display adds the commit id and the
   subject line, sanitized like other display text.
3. At claim, the job directory's tree is re-hashed and must equal the signed
   digest. The branch is not fetched again.
4. Size and file-count limits on the fetched tree, as for trust archives.

### Acceptance criteria

- [ ] The command runs in exactly the approved commit's tree.
- [ ] A commit pushed to the branch after the request does not change what
      runs.
- [ ] A tree altered on disk between submit and claim is refused.
- [ ] A fetch failure ends the job `refused` before anyone is asked.

### Testing and review

- Tests: integration tests with a local bare git repository as the remote.
- Verify with: the project checks.
- Review focus: git run with a cleared environment; what a hostile
  repository can make the fetch or export do; the limits.

### Session sizing

Files to start: `src/runner/tree.rs`, the trust path in `src/runner/run.rs`.

### Evidence and findings

Status: pending. Evidence: `docs/evidence/M8.md`. Notebook:
`docs/notebook/M8.md`.

## M9 — Final verification and operator docs

**Design coverage:** all, across milestones; R9 on real hardware.
**Dependencies:** M5, M6, M7, M8.

### Implementation steps

1. On a Linux host: the full test suite and the real `bwrap` sandbox test,
   extended to check that a recipe cannot read the runner's key,
   configuration or another recipe's job directory. Reaching that host needs
   the operator; record the result in the evidence file.
2. One scenario by hand on a test deployment: enroll a device, copy its key
   to the runner, run a recipe from the CLI, approve on the device.
3. `RUNNER.md`, `README.md`, `docs/DESIGN.md`, `AGENTS.md` (the decisions
   table, the invariants, the exit codes, the build status line), and
   `contrib/runner/shoephone-runner.toml.example` with an invented recipe.
4. Re-read the design against what was built; record each difference in the
   design under "Changes during the build".

### Acceptance criteria

- [ ] Every requirement R1 to R13 has a passing check named in the evidence
      file.
- [ ] Each rollout rule has a passing check named in the evidence file,
      including an upgrade and a rollback of both programs on the test
      deployment with a window open and a Terraform job trusted.
- [ ] The Linux run is recorded, or the milestone stays `blocked` with the
      reason.
- [ ] The docs describe what was built, and nothing in them names a real
      host, vault or address.

### Testing and review

- Review method: `review-swarm` over the whole change since M1's starting
  revision.

### Evidence and findings

Status: pending. Evidence: `docs/evidence/M9.md`. Notebook:
`docs/notebook/M9.md`.

## Backlog

The current obligations list.

| ID | Obligation | Source | Status |
|----|------------|--------|--------|
| B1 | The approver app shows and signs a recipe scope. It lives in its own repository and vendors `tests/fixtures/job-scope-vectors.json`. Until then the web approve page is the approver for recipes. Since M1 the daemon's copy of that file has two recipe vectors the app's copy lacks, so the app's comparison check fails until the file is copied and the app skips or handles the `recipe` kind. Since M4a the daemon also sends the app things it has never seen, all of them only once a recipe is configured and listed: a waiting job of kind `recipe` in `GET /api/pending`, whose `scope` and `display.recipe` an app that decodes strictly may fail on, taking the rest of that view with it; the push kinds `recipe_started`, `recipe_waiting`, `recipe_ran` and `recipe_failed`, which a device that registered a list of kinds does not receive until it adds them; and the ledger kinds `recipe_requested`, `recipe_started`, `recipe_waiting`, `recipe_ran` and `recipe_failed`. Until the app handles these, recipes should be configured only where approving on the web page is acceptable. Not checked from this repository: what the app does with each. | design, Risks; M1 review F4; M4a | open |
| B2 | Runner-side approval verification for `trust` and `apply`. | design, Later | optional |
| B3 | Phone-approved writes into the secrets manager. | design, Later; operator 2026-12-07 "Design it later" | deferred: needs its own design |
| B4 | A hosted daemon: container packaging and a deploy guide. | the conversation that led to this plan | deferred: after M5 |
| B5 | The estate's own recipes, the recipe vault and the runner's service account. These belong in the operator's private infrastructure repository, not here. | design, Decisions | open, outside this repository |
| B6 | Agents were still handing Terraform to the operator: the estate's instruction files do not say when to use the runner, and one apply failed at `init`. Fixes belong in the private infrastructure repository. | design, "What this does not cover" | open, outside this repository |
| B7 | M4 must remove every `// recipes: M4 wires this` placeholder before it closes: recipe push kinds with their own wording (today a recipe would be pushed as "A plan was applied."); a wire form for the recipe scope, so the pending view shows a waiting recipe and `runner_claim` stops refusing one; final ledger kind names; the approve-page test no longer skipping recipe vectors; the daemon calling `Jobs::set_recipes` from a `[recipes.<name>]` table that carries `runner` and `parallel`. Record the `parallel` field in the design. | M1 limitations; M1 review F2, F3 | The daemon's part done in M4a, 2026-12-14 ([evidence](../../evidence/M4a.md#backlog-b7)): every placeholder in `src/` is gone, and the design records `parallel`. The last placeholder, the approve-page test's skip of recipe vectors, was removed in M4b, 2026-12-14 ([evidence](../../evidence/M4b.md#backlog)): `rg 'recipes: M4 wires this'` finds nothing, and `page_shows_and_signs_a_recipe` checks both recipe vectors. Resolved in M4b, pending its review |
| B8 | The runner loop treats any poll answer other than its approved job as the end of that job, and will be handed the same approved job on every poll until it claims it. M7 must replace both assumptions when the runner runs several jobs. | M1 review F1 | open, blocks M7's completion |
| B9 | M3's executor must (a) refuse a recipe whose `user` resolves to uid 0, since M2 refuses only the name `root`; (b) compile each result pattern with the anchoring compiler in `src/runner/schema.rs`, which M2 uses only to check that it compiles; and (c) run the program whose bytes were hashed. M4's claim step must call `Recipe::definition_digest` again and compare it with the signed scope before anything runs. | M2 review F2, F3 | M3's parts (a), (b) and (c) done 2026-12-14 ([evidence](../../evidence/M3.md#backlog-b9)); `run_recipe` takes the signed digest and refuses `recipe_changed`. The independent review found (a) tested at the lookup only, not through a launch; that part of the proof is in B15. The claim step done in M4b, 2026-12-14 ([evidence](../../evidence/M4b.md#backlog)): `run_claimed_recipe` takes the definition digest again and refuses `recipe_changed` before any secret is resolved, then passes the signed digest to `run_recipe`. Test: `a_definition_changed_between_submit_and_claim_runs_nothing`. Resolved in M4b, pending its review |
| B10 | M8 must remove the `// recipes: M8 wires this` refusal in `Recipe::prepare`, which gives a recipe with a `source` no scope so that it can never be signed with `tree=none`. | M2 | open, blocks M8's completion. Since M4b the approve page also refuses to sign a recipe scope whose `tree` is set, because it has nothing to show for one; M8 must give the page the commit id and subject to show and remove that refusal (`verifyJob` and `renderRecipe` in `assets/approve.html`) |
| B11 | M9's "Changes during the build" must record what M2 fixed beyond the design: parameters are `string`, `number` or `bool` (no lists, no defaults); a string's choice list is spelled `one_of`; a brace in `args` is allowed only as a whole `{name}`; a recipe's `env` may not use the `LD_` or `SHOEPHONE_` prefixes; the arguments digest and canonical definition formats (see the M2 evidence file); `timeout_minutes` defaults to 10; the parameters text is `name=value` lines (M4a kept it for the wire form, in `RunBody.params`). From M3: the result descriptor is number 3; fields are reported only for exit status 0; a field written twice is dropped; the limits (16 KiB, 64 lines, 256 characters); a recipe's environment has no `PATH` or `HOME`; the program is run from a staged copy; the recipe context digest and that it is not in the scope; a resolved secret anywhere on the result descriptor drops every field; a recipe may not have a project's name; recipes need bubblewrap 0.5 or later (see the M3 evidence file's builder's calls and review table). From M4a (see its evidence file's builder's calls): the catalog is uploaded to `POST /api/runner/recipes`, carries `timeout_minutes`, is kept in memory and is asked for again with a poll response header; a recipe is refused `recipe_unavailable` until its own runner lists it; the daemon refuses a recipe that shares a project's name; the ledger and push kinds, and which ones a recipe shares with the other job kinds; the limits on a display and on a run report; `kill` does not reach a recipe request; a recipe's arguments and secret names are printable ASCII only, so a recipe cannot take a non-ASCII argument; a recipe job's failure has a closed form (parameter names on a refusal, an exit status on a failed run). From M4b (see its evidence file's builder's calls): a recipe's journal is under `state_dir/recipes/<name>/`; a runner with no recipes uploads no catalog at all; the approver is shown each secret's reference as its name; the runner's own refusal `param_not_ascii`; a literal argument and a secret reference must be printable ASCII and a description, pattern and choice readable, at load; `refused` for a fault in the request and `plan_failed` for the runner's own; the log limit of 8 MiB per recipe run; the approve page shows arguments in JSON string form, labels the description and secret names as not covered by the signature (B22), and does not sign a scope with a source tree until M8. | M2, M3, M4a, M4b | open, blocks M9's completion |
| B12 | M2's closing review was a self-review by the implementing session, checked by the `review-swarm` quote checker, because that session could not start reviewers. The planned full-tier run (seven reviewers) did not happen. The operator or the orchestrator may run it over `717f9a8..cc0b12d`; M9's whole-change review covers this code in any case. | M2 review | done 2026-12-14: the orchestrator ran it over `717f9a8..bc34f04`; one low finding, fixed (evidence M2) |
| B13 | `private_dir` in `src/runner/exec/log.rs` fails when two threads create the same log directory at once, so two jobs' first logs can end `log_unavailable`. Not reachable while the runner runs one job at a time. M7 must fix it (it is Terraform-path code) and remove the workaround in the test `several_recipes_at_once_each_get_their_own_fields`. | M3 | open, blocks M7's completion |
| B14 | A recipe's `timeout_minutes` has no upper bound in the runner, and one longer than the daemon's claim lifetime has the daemon report `outcome_unknown` while the command still runs. M4 wires the daemon's side and must decide: refuse such a recipe, warn at `check-config`, or leave it documented in `RUNNER.md` as it is now. | M2 limitations; M3 | The daemon's side done in M4a, 2026-12-14, by the orchestrating session's decision ([evidence](../../evidence/M4a.md#backlog-b14)): a catalog entry whose `timeout_minutes` is not below `claim_ttl` is not listed, a request for it is refused `recipe_timeout_too_long`, and the daemon logs why. The runner's side done in M4b, 2026-12-14: the catalog carries `timeout_minutes` and the runner logs each `unlisted` entry with its reason. Resolved in M4b, pending its review |
| B15 | M9's Linux run must include `cargo test bwrap_runs_a_recipe_from_the_verified_bytes -- --ignored`, which has never passed anywhere, and must confirm what M3 could only build: `--perms 0555 --ro-bind-data` mounting the staged program executable at its own path (also over a file under the read-only `/usr`), descriptor 3 reaching the command through bwrap, and a recipe running as its own user as root starts it. Also, from the M3 review: `launch_recipe` reached past its not-root refusal, so that the uid 0 refusal (B9 part a) is shown through a launch and not only at the lookup (F5); and the bwrap version check for `--perms` run against the host's real bwrap, with the installed version recorded (F3). Also, from the CI failure after M3's checkpoint: through real bwrap, the command has only descriptors 0 to 3 open when the runner itself holds an inheritable one, and bwrap still receives the staged program's descriptor after the sweep. If bwrap cannot do the mount, B9 part (c) reopens. | M3 evidence, bypass list; M3 review F3, F5; M3 CI failure | open, blocks M9's completion |
| B16 | `run_streaming` in `src/runner/exec/sandbox.rs` writes a command's whole output to the log with no size cap, and its reader threads feed a channel with no bound. Terraform's output is known and bounded in practice; a recipe's is not, so a chatty or looping recipe could fill the log disk and the runner's memory for up to its timeout. Before a recipe can be reached, M4 must cap the bytes logged per recipe run (with a truncation marker in the log) and bound the reader channel, either without changing what a Terraform job gets or with a test that proves it unchanged. | M3 review F8 | Done in M4b, 2026-12-14 ([evidence](../../evidence/M4b.md#backlog)): a recipe's log keeps at most 8 MiB of one run's output with one truncation line, none of the output is kept in memory, and its reader threads feed a queue of at most 16 chunks. Terraform's entry point keeps its old limits; `terraform_output_is_logged_whole_and_kept_whatever_a_recipes_limit_is` runs 9 MiB through it and finds every byte. Resolved in M4b, pending its review |
| B17 | A Terraform command inherits any descriptor the runner process holds without close-on-exec (one handed down by whatever started the runner, or opened by a library). M3 closed this for recipe commands only, by the orchestrator's decision not to change Terraform's launch. Decide whether `command` in `src/runner/exec/sandbox.rs` should do the same sweep; it would change the path every Terraform job goes through, so it belongs with M7's loop change or M9's verification. | M3 CI failure | optional: the operator decides |
| B18 | The executor's tests in `src/runner/exec/recipe/tests.rs` fail now and then when the library tests are run as a subset. Measured 2026-12-14 on the macOS build machine with `cargo test --lib -- server:: notify:: store:: recipe`: 9 of 24 runs failed at M3's head (`2cb5d98`, exported to a private directory) and 3 of 16 at M4a's, each time one to three of these tests, a different one each time (`a_changed_program_or_definition_runs_nothing` most often; the failing assertion seen was `run.success()`). The whole library suite passed 12 of 12 and `runner::exec::recipe` alone 8 of 8, so the project checks have not failed on it yet, but nothing says CI cannot. Not investigated: the likely cause is the test-only copy of the program being started while another test's thread holds a file open for writing across a fork. M4b works in this code and should find the cause and fix it, or serialize those tests. | M4a, found while running temporary code changes | Cause found and fixed in M4b, 2026-12-14 ([evidence](../../evidence/M4b.md#backlog-b18)). It was not the cause guessed here. On macOS the forked child crashed inside `fork` itself, in the C library's after-fork handler, when another test's thread was in the middle of the notification library's first-use setup; the system's crash reports name it, 26 of 26. Only a recipe launch forks, because it has a `pre_exec` step. In test builds on macOS that setup is now finished before the fork. Measured on the starting commit: 11 of 90 subset runs failed on an executor test before, 0 of 80 with only this change. Linux and a deployed runner are not affected. Resolved in M4b, pending its review |
| B19 | `POST /api/kill` takes a host or a project, so nothing but the approver's decline, or its timeout, ends a recipe request that is waiting, and nothing voids an approved one before its runner claims it. M1 decided that a kill by project leaves recipe jobs alone and the design does not say whether a recipe can be killed. Decide before M6 gives agents the verb: add `kill` by recipe name (a stranger's kill would cost the requester a cooldown, as it does today), or record that a recipe request is ended only by the approver. | M4a | open: a decision for the operator, not blocking M4b |
| B20 | The daemon's `unseen` list (`src/server.rs`) is stricter than the runner's own rules for a catalog's descriptions and a run report's field values: a no-break space or a variation selector there makes the daemon refuse a whole catalog upload, or answer a successful run's finish with 400 so that the job ends `outcome_unknown`. Before a runner sends either, M4b must make the runner hold both to the daemon's rule itself: refuse such a description at config load (and in `check-config`), and drop such a result field as it drops one that fails its pattern, so a finish is never refused for it. Put the rule in one function both sides call. | M4a recheck N1 | Done in M4b, 2026-12-14 ([evidence](../../evidence/M4b.md#backlog)): the rules are in `src/text.rs`, called by the daemon and the runner. The runner refuses such a description (and a literal argument, secret reference, pattern or choice the daemon would refuse) at load and in `check-config`, drops such a result value in `filter_results`, and holds the report's fields to the rule once more before sending. Resolved in M4b, pending its review |
| B21 | `notify::tests::non_2xx_is_an_error_and_a_closed_port_is_an_error` failed once in 170 runs of the library test subset (2026-12-14, on the starting commit of M4b). Its stand-in server reads once and answers 403; when the request arrives in two pieces it closes with data unread and the client can see a connection reset in place of the answer. Not recipe code and not caused by it. Fix the stand-in to read the whole request before it answers. | M4b, found while measuring B18 | open, optional: a test-only fix outside the recipe work |
| B22 | On the approve page, a recipe's name and arguments are tied to the signed bytes, but its description and secret names are not: the definition digest covers them only on the runner, and the page cannot recompute it because it includes the program's hash. The page labels them as the daemon's word (M4b, by the orchestrating session's decision after a security review). Decide whether a later scope version should carry a digest of the display text (description and secret names) so an approver's device can check them. It would change the signed format, which M1's vectors and the approved design fix, so it is a design change. M9's "Changes during the build" must record the labeling and this open question. After M5 the runner checks the approval against its own definition digest, so a daemon that lies about a description cannot change what runs. | M4b security review; orchestrator 2026-12-14 | open, operator's decision, not blocking |

## Next session

- Current milestone and status: M4b, `in_progress`. The implementation, its
  tests, the documents and the project checks are done. What is left is the
  closing review, which the orchestrating session runs, then the fixes, the
  recheck and the checkpoint commit `recipes: M4b — <title>`.
- Completed work and evidence: [M1 evidence](../../evidence/M1.md),
  [M2 evidence](../../evidence/M2.md), [M3 evidence](../../evidence/M3.md),
  [M4a evidence](../../evidence/M4a.md). In progress:
  [M4b evidence](../../evidence/M4b.md).
- Commits for M4b, on branch `recipes-m4b` (from `d6debbc`, the head of
  M4a's branch; the orchestrating session rebases it onto `main` after M4a
  merges): `recipes: M4b implementation — the runner runs a recipe end to
  end`, `recipes: M4b implementation — the approve page shows and signs a
  recipe`, and the follow-ups after them with the same prefix. No
  uncommitted milestone work.
- Remaining decisions: B19 (whether a recipe request can be killed) and B22
  (whether a later scope version binds the display text) are the
  operator's; neither blocks M4b.
- Current obligations: the [backlog](#backlog). B8 and B13 bind M7; B10
  binds M8 (and now names the page's refusal of a pinned tree); B11 and B15
  bind M9; B1 lists what the approver app has not seen; B17, B19 and B22
  are the operator's; B21 is an optional test fix.
- Context boundary: an early stop by design. The implementing session
  cannot start reviewers, so it stops before the review.
- Resume action: the orchestrating session runs `review-swarm --close` over
  `d6debbc..recipes-m4b` and resumes the implementing session with the
  findings. After the checkpoint, M5 (the runner verifies the approval) or
  M6 (the CLI verbs) is next; M6 depends only on M4a.
- Read first for M5: the design; this plan's Conventions, Rollout rules and
  M5; the [notebook index](../../notebook/index.md); the M4b evidence
  file's "What M5, M6 and M7 inherit"; `src/runner/run.rs`
  (`run_claimed_recipe` is where the check goes, before the definition
  digest is taken again); `tests/runner_recipes.rs`; `tests/webauthn.rs`.
