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

## Status

| ID | Outcome | Depends on | Status |
|----|---------|------------|--------|
| M1 | The scope format and the job state machine know recipe jobs, with the concurrency rules | none | pending |
| M2 | The runner reads recipe definitions, validates parameters and builds a scope | M1 | pending |
| M3 | The runner executes a recipe in the sandbox and filters what comes back | M2 | pending |
| M4 | A recipe runs end to end through the daemon, with ledger lines, pushes and the approve page | M1, M3 | pending |
| M5 | The runner verifies the approver's signature itself | M4 | pending |
| M6 | `shoephone run` and `shoephone recipes`, exit code 103, and the agent-facing docs | M4 | pending |
| M7 | Several approved recipes run at once on the runner | M4 | pending |
| M8 | Recipes that run from a source tree pinned by commit | M5, M7 | pending |
| M9 | Final verification on Linux, and the operator-facing docs | M5, M6, M7, M8 | pending |

## Design coverage

| Requirement | Milestones | Verification |
|-------------|------------|--------------|
| R1 Named recipes | M2, M4 | unit tests on rendering; integration test that an unlisted recipe is refused |
| R2 Parameters | M2, M4 | unit tests per type and constraint; integration test that a bad value ends `refused` with no strike |
| R3 Signed scope | M1, M2, M5 | fixed scope vectors; test that a changed definition or argument is refused at claim |
| R4 Runner-side verification | M5 | unit tests with generated keys for each refusal; integration test with a software authenticator |
| R5 One approval, one run | M1 | state-machine test that a second claim is refused |
| R6 Shared gate | M1, M4 | state-machine tests; integration test that a recipe request is `busy` while an SSH request waits |
| R7 Concurrency | M1, M7 | state-machine tests for each limit; integration test with two slow recipes |
| R8 Output | M3, M4 | unit tests on the result filter; integration test that no output text reaches the job status |
| R9 Sandbox and secrets | M3, M9 | unit tests on the environment; the real sandbox test on Linux |
| R10 Source trees | M8 | integration test with a local git remote whose branch moves after approval |
| R11 Audit | M4 | integration test that reads the ledger and the fake push topic for each event |
| R12 CLI | M6 | CLI tests on exit codes and `--json` shapes |
| R13 No regression | every milestone | the existing suite, and unchanged existing scope vectors |

## M1 — Scope format and job state machine

**Design coverage:** R3, R5, R6, R7 (daemon side), R13.
**Dependencies:** none.
**In scope:** the `shoephone-recipe-v1` scope and its vectors; `JobKind::Recipe`
and `JobScope::Recipe`; new results `Ran` and `RecipeFailed`; the concurrency
rules in `Jobs`.
**Out of scope:** HTTP routes, the runner, ledger and push names.

### Implementation steps

1. `src/scope.rs`: add `RecipeScope` with `bytes_to_sign` and
   `is_well_formed`, following `TrustScope` and `ApplyScope`. Fields: recipe
   name (same slug rule as a project), definition digest, arguments digest,
   tree digest or `none`, runner nonce, then the daemon's nonce last.
2. `tests/fixtures/job-scope-vectors.json`: add recipe vectors. Do not change
   an existing vector. Extend `tests/job_vectors.rs`.
3. `src/job.rs`: add the kind, the scope variant, and the two results. Every
   exhaustive match on kind or scope gets its recipe arm: `submit`, `approve`,
   `claim`, `finish`, `Entry::settle`.
4. `src/job.rs`: replace "refuse `Busy` while any job is not `Done`" with the
   design's rules. A recipe request is admitted when no job is queued, working
   or waiting, the running count is under `max_running`, and no run of the
   same recipe is approved or claimed unless that recipe is marked parallel.
   `trust` and `apply` are refused while another `trust` or `apply` is
   unfinished, as now, and are not blocked by a running recipe.
5. `src/grant.rs` `Policy`: add `max_running_recipes` (default 4).
6. Saved state (`grant::Snapshot`): jobs are still not saved. Confirm that a
   restart with a recipe running frees nothing it should not, and add a test.

### Acceptance criteria

- [ ] Recipe scope bytes match the new vectors byte for byte; a scope with a
      malformed field has no bytes to sign.
- [ ] Existing trust and apply vectors and tests pass unchanged.
- [ ] A second claim of an approved recipe is refused `AlreadyClaimed`.
- [ ] A recipe request is refused `Busy` while any request awaits a verdict,
      and admitted while another recipe is running.
- [ ] The fifth concurrent recipe is refused; a second run of a non-parallel
      recipe is refused; a parallel one is admitted.
- [ ] A `trust` request is admitted while a recipe runs and refused while an
      `apply` is unfinished.

### Testing and review

- Tests: unit tests in `src/job.rs` and `src/scope.rs`; the vectors test.
- Verify with: the project checks.
- Review focus: every match that gained an arm; that the relaxed busy rule
  cannot let two requests wait for a verdict at once; that trust and apply
  behave exactly as before.

### Session sizing

Files to start: the design, `src/job.rs`, `src/scope.rs`, `src/gate.rs`,
`tests/job_vectors.rs`. `src/job.rs` is 2,216 lines, most of it tests. Safe
split: steps 1 and 2 (the scope) can close alone if the state-machine work
grows.

### Evidence and findings

Status: pending. Evidence: `docs/evidence/M1.md`. Notebook:
`docs/notebook/M1.md`.

## M2 — Runner: recipe definitions, parameters, scope

**Design coverage:** R1, R2, R3.
**Dependencies:** M1.
**In scope:** parsing `[recipes.<name>]` in the runner's configuration;
parameter validation; rendering the argument list; the definition digest; the
runner nonce; building a `RecipeScope`.
**Out of scope:** running anything; the daemon.

### Implementation steps

1. `src/runner/config.rs`: the recipe table: `description`, `program`,
   `args`, `user`, `timeout_minutes`, `parallel`, `params`, `env`, `result`,
   and (parsed, unused until M8) `source`. Refuse at load: a relative
   `program`, a placeholder naming no parameter, a parameter never used, an
   `env` name on the reserved list, a `user` that is root.
2. New `src/runner/recipe.rs`: validate parameter values with the types in
   `src/runner/schema.rs`; refuse unknown and duplicate names; refuse a value
   starting with `-` unless the parameter allows it; refuse control and
   bidirectional-override characters, as the manifest rules do.
3. Rendering: each placeholder fills one whole argument. The arguments digest
   is the SHA-256 of the rendered list, one argument per line, with a length
   prefix so that an argument containing a newline cannot collide.
4. Definition digest: a canonical text of the definition plus the SHA-256 of
   the program file, hashed.
5. `shoephone-runner check-config` (or the existing equivalent; discover it)
   reports recipe configuration errors without starting.

### Acceptance criteria

- [ ] Each load-time refusal in step 1 has a test.
- [ ] A value outside its constraint, an unknown name, a duplicate and a
      leading dash are each refused with a distinct category.
- [ ] No parameter value can add an argument or change another argument.
- [ ] Changing any covered part of a definition, or the program file's
      contents, changes the definition digest.
- [ ] Two different argument lists never share an arguments digest in the
      tests, including lists that differ only in where a newline falls.

### Testing and review

- Tests: unit tests in `src/runner/recipe.rs` and `config.rs`.
- Verify with: the project checks.
- Review focus: injection through parameters; the canonical forms; that
  nothing here reads a secret.

### Session sizing

Files to start: the design, `src/runner/config.rs`, `src/runner/schema.rs`,
`src/runner/exec/secret.rs` (the reserved names). One new module and its
tests.

### Evidence and findings

Status: pending. Evidence: `docs/evidence/M2.md`. Notebook:
`docs/notebook/M2.md`.

## M3 — Runner: sandboxed execution and filtered results

**Design coverage:** R8, R9.
**Dependencies:** M2.
**In scope:** resolving a recipe's secrets; running the command as its user
in the sandbox; the timeout; the log; result fields; the exit status.
**Out of scope:** the poll loop and the daemon; source trees.

### Implementation steps

1. `src/runner/exec.rs`: a recipe execution path beside Terraform's, reusing
   `resolve`, `launch`/`command`, `run_streaming` and the log writer. The
   sandbox user is the recipe's `user`, not `terraform_user`.
2. Environment: cleared, then the recipe's `env`. Secrets resolved by
   `secret_command` as root, as today.
3. Result fields: the command gets one extra file descriptor. The runner
   reads `name=value` lines from it, bounded in count and size, keeps declared
   names whose value matches the pattern, and drops any value containing a
   resolved secret of 8 or more characters.
4. Outcome: `ran` with exit status 0; `recipe_failed` otherwise, with the
   exit status; a timeout kills the process group and reports
   `recipe_failed` with category `timeout`.
5. Extend the context digest so a changed sandbox setting or program hash
   between submit and claim is caught.

### Acceptance criteria

- [ ] The command sees only its declared environment.
- [ ] An undeclared result name, a value failing its pattern, and a value
      containing a secret are each dropped, with tests.
- [ ] Nothing written to standard output or standard error appears in the
      value the runner would report.
- [ ] A command that outlives its timeout is killed, children included.
- [ ] The full output is in the log file with mode 0600.

### Testing and review

- Tests: unit tests using the `test-hooks` sandbox bypass and small shell
  fixtures under `tests/fixtures/`.
- Verify with: the project checks.
- Review focus: every path by which command output could reach the report;
  the file-descriptor handling; process-group cleanup.

### Session sizing

Files to start: the design, `src/runner/exec.rs`, `src/runner/exec/sandbox.rs`,
`src/runner/exec/secret.rs`. Uncertainty: passing an extra descriptor through
`bwrap`. Safe split: result fields (step 3) can move to their own session.

### Evidence and findings

Status: pending. Evidence: `docs/evidence/M3.md`. Notebook:
`docs/notebook/M3.md`.

## M4 — End to end through the daemon

**Design coverage:** R1, R2, R6, R8, R11.
**Dependencies:** M1, M3.
**In scope:** the daemon's recipe configuration and routes; wire types; the
runner's catalog; the runner loop's recipe dispatch; ledger kinds; pushes;
the approve page; the test-hook approval.
**Out of scope:** runner-side signature checks (M5); the CLI verbs (M6);
concurrency in the runner (M7).

### Implementation steps

1. `src/config.rs`: `[recipes.<name>] runner = "..."`, checked at load like
   projects.
2. `src/api.rs`: `RunBody`, the recipe scope and display wire types, the
   catalog types, and `result` fields on `JobStatus`.
3. `src/server.rs`: `POST /api/run`, `GET /api/recipes`, the runner's catalog
   upload, and the recipe arms in `job_status`, `job_pending_view`,
   `runner_job`, `scope_from_wire`/`scope_to_wire`, `check_consistency`,
   `runner_finish`, `result_name`, and the `test_approve_job` hook.
4. `src/store.rs` and `src/notify.rs`: ledger kinds and push kinds for recipe
   events. `push_for_job` stays exhaustive.
5. `assets/approve.html`: show a recipe scope (name, description, rendered
   arguments, secret names) and rebuild its bytes.
6. `src/runner/run.rs`: dispatch on the recipe kind: validate, submit, wait,
   claim, check the claimed scope equals the submitted one and the definition
   digest still matches, execute, finish. Journal entries and startup
   recovery cover recipe claims.

### Acceptance criteria

- [ ] An integration test runs a recipe from request to `ran` with a
      test-hook approval, and the declared result field arrives.
- [ ] A request for a recipe the daemon does not list is refused before it is
      queued; a bad parameter ends `refused` with no strike.
- [ ] The ledger holds a line, and the fake push topic a push, for each of:
      requested, started, waiting, approved, finished.
- [ ] A recipe definition changed between submit and claim ends without
      running.
- [ ] `GET /api/recipes` returns the runner's catalog and no secret name's
      value.
- [ ] The approve page test (`tests/page.rs`) signs a recipe scope whose
      bytes match the vectors.

### Testing and review

- Tests: `tests/jobs.rs`, `tests/runner_loop.rs`, `tests/page.rs`.
- Verify with: the project checks.
- Review focus: the unauthenticated agent-side endpoints (body limits, what
  they reveal); that every job event still pushes; the page's own encoding of
  the scope.

### Session sizing

The largest milestone: it touches `server.rs` (3,100 lines), the page and the
runner loop. Safe split: steps 1 to 4 (daemon) as M4a, steps 5 and 6 (page and
runner loop) as M4b. Decide at the start from how M1 to M3 went.

### Evidence and findings

Status: pending. Evidence: `docs/evidence/M4.md`. Notebook:
`docs/notebook/M4.md`.

## M5 — The runner verifies the approval

**Design coverage:** R3, R4.
**Dependencies:** M4.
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
**Dependencies:** M4.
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
**Dependencies:** M4.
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
| B1 | The approver app shows and signs a recipe scope. It lives in its own repository and vendors `tests/fixtures/job-scope-vectors.json`. Until then the web approve page is the approver for recipes. | design, Risks | open |
| B2 | Runner-side approval verification for `trust` and `apply`. | design, Later | optional |
| B3 | Phone-approved writes into the secrets manager. | design, Later; operator 2026-12-07 "Design it later" | deferred: needs its own design |
| B4 | A hosted daemon: container packaging and a deploy guide. | the conversation that led to this plan | deferred: after M5 |
| B5 | The estate's own recipes, the recipe vault and the runner's service account. These belong in the operator's private infrastructure repository, not here. | design, Decisions | open, outside this repository |
| B6 | Agents were still handing Terraform to the operator: the estate's instruction files do not say when to use the runner, and one apply failed at `init`. Fixes belong in the private infrastructure repository. | design, "What this does not cover" | open, outside this repository |

## Next session

- Current milestone and status: none started. M1 is next.
- Completed work and evidence: the design and this plan.
- Remaining decisions: none blocking M1.
- Current obligations: the [backlog](#backlog); none bears on M1.
- Resume action: begin M1 on a new branch `recipes-m1` from `origin/main`.
- Read first: the design; this plan's Conventions and M1; `src/job.rs`,
  `src/scope.rs`, `src/gate.rs`.
