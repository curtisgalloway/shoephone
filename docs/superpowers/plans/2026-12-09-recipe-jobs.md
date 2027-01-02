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
   behave as they did before this plan. (One exception, by the operator's
   decision of 2026-12-23: a Terraform-only runner also waits at a stop,
   B74.) Each milestone from M4 on has a test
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
| M4b | A recipe runs end to end through the real runner, and the approve page shows and signs one | M4a, M3 | complete ([evidence](../../evidence/M4b.md)) |
| M5 | The runner verifies the approver's signature itself | M4b | complete ([evidence](../../evidence/M5.md)) |
| M6 | `shoephone run` and `shoephone recipes`, exit code 103, and the agent-facing docs | M4a | complete ([evidence](../../evidence/M6.md)) |
| M7 | Several approved recipes run at once on the runner | M4b | complete ([evidence](../../evidence/M7.md)) |
| M8 | Recipes that run from a source tree pinned by commit | M5, M7 | complete ([evidence](../../evidence/M8.md)) |
| M9 | Final verification on Linux, and the operator-facing docs | M5, M6, M7, M8 | complete ([evidence](../../evidence/M9.md)) |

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

Outcome: the real runner takes a recipe job from the poll to its finish
(check the parameters, submit, wait, claim, check the claimed scope and the
definition digest, run, report), journals it and recovers it after a
restart, and uploads its catalog; the web approve page shows a recipe and
signs one. With recipes configured on both sides a recipe can run.
Dependencies: M4a, M3.
Status: complete. Evidence: [M4b](../../evidence/M4b.md). Notebook:
[M4b](../../notebook/M4b.md).

Limitations at completion (snapshot, M4b, `d965fa6`):

- The runner does not verify the approver's signature; the test-hook
  approval satisfies everything. By design. → M5
- No CLI verb. → M6
- One job at a time on the runner, and a recipe's command runs on the
  loop's own thread. → B8, B13, M7
- The real sandbox path for a recipe has never run. → B15
- The page cannot tie a recipe's description or secret names to the signed
  bytes, and says so. → B22
- A secret's reference is shown to the approver and is readable in the
  unauthenticated pending view while a request waits. → B24
- The page does not sign a scope that pins a source tree. → B10
- Terraform's orphan path can leave a journal entry open after a lost
  claim reply, as the recipe's could before the review. → B23
- An older runner leaves an open recipe claim unreported. Accepted;
  `RUNNER.md` says what to do first.
- A recipe request cannot be killed. → B19
- The approver app has not seen a recipe job. → B1
- A notify test fails rarely on its own account. → B21

## M5 — The runner verifies the approval

Outcome: for a recipe job the runner checks the approver's signature
itself, against device keys in its own configuration, over the scope and
runner nonce it submitted and within its own time limit, and runs nothing
otherwise; the daemon keeps the assertion and hands it over with the
claim; `shoephoned devices --export-keys` prints the keys. Dependencies:
M4b.
Status: complete. Evidence: [M5](../../evidence/M5.md). Notebook:
[M5](../../notebook/M5.md).

Limitations at completion (snapshot, M5, `db2cc1a`):

- The runner proves which bytes a listed device signed, not what the
  person was shown. The web approve page is served by the daemon, so a
  daemon under someone else's control can still get a recipe run with one
  tap. → B32 (in front of B4), B1, B22
- The keys the runner trusts are exported from the daemon's own device
  file; the operator confirms each by one approval. Nothing shows a key
  fingerprint on the device. → B35
- A claim whose answer is lost runs nothing: the approval went with the
  answer. Accepted for M5. → B30
- A daemon older than this runner forwards no approval, so every recipe
  ends `approval_unverified` after the approver has tapped. `RUNNER.md`
  gives daemon-first as the order. Accepted.
- A recipe-configured runner upgraded without approver tables refuses
  every recipe, and `check-config` exits 0 with a warning. Accepted.
- The nonce record holds one job per recipe. → B33
- User verification is not required by the runner. → B34
- A clock stepped backward on the runner while an approval is pending
  costs that approval. By decision.
- The daemon's refusal of a recipe approval from a device with no ES256
  key is tested as a decision, not through such a device.
- Not run: a real older daemon or runner binary; a browser, a hardware key
  or the app as the approver; anything on Linux before CI. → M9
- The same check for `trust` and `apply`. → B2

## M6 — CLI and agent-facing docs

Outcome: `shoephone run <recipe> [--param name=value ...] --reason "..."`
and `shoephone recipes`, both with `--json`; exit code 103 for an approved
recipe run that did not end with exit status 0; `SKILL.md` with the verbs,
the JSON shapes and one table giving every recipe refusal and outcome its
exit code. Dependencies: M4a.
Status: complete. Evidence: [M6](../../evidence/M6.md). Notebook:
[M6](../../notebook/M6.md).

Limitations at completion (snapshot, M6, the review-fix commit
`recipes: M6 review fixes — no flag's value is echoed, daemon text is
filtered`):

- Operator-facing documents (`README.md`, `RUNNER.md`, `docs/DESIGN.md`)
  and `AGENTS.md`'s "Build status" row do not mention the verbs. → M9
- A waiting recipe request cannot be withdrawn from the CLI. → B19
- One exit code, 103, for a command that failed and a run the runner
  stopped before it started; the exit codes the plan did not fix were
  decided by the orchestrating session. → B41
- No test runs the CLI against the real runner; the tests play the runner.
  → M9 (its step 2)
- The check for a daemon without recipes used a stand-in, not an older
  binary. → M9 (its upgrade and rollback check)
- `doctor` says nothing about recipes. → B42
- The approver app has not seen a recipe job. → B1

## M7 — Several recipes at once on the runner

Outcome: a claimed recipe runs on a worker thread of its own while the
runner's loop goes on polling, so several approved recipes run at once and
beside a trust or an apply, which stay on the loop's thread, one at a
time; the runner keeps its own limits whatever the daemon hands out; a
recipe job's journal and nonce record are keyed by job; startup reports
every open claim once; a signal stops the taking of work and waits for
running recipes. The daemon is not changed. Dependencies: M4b.
Status: complete. Evidence: [M7](../../evidence/M7.md). Notebook:
[M7](../../notebook/M7.md).

**Deployment (updated 2026-12-23).** M7 held back every runner built
from it until M9's Linux verification. That verification has passed: a
runner built from M9 or later may be deployed; one built from M3 to M8
cannot run a `#!/bin/sh` recipe and should not be deployed for recipes
([M9 evidence](../../evidence/M9.md)).

Limitations at completion (snapshot, M7, the review-fix commit
`recipes: M7 review fixes — the limit holds, records are checked before
they are written`):

- Not deployable until M9's Linux verification. → M9
- An approval waiting for room on the runner holds back everything queued
  behind it at the daemon, a trust or an apply included, when the daemon's
  limits are looser than the runner's. → B50
- Under the shipped service unit a stop signals the commands too, so the
  wait for running recipes does not happen there. → B51
- Not run: the second signal, a signal during a Terraform step, several
  recipes at once through the real sandbox. → B52
- A pass makes one status request per submitted job; a daemon that accepts
  requests and does not answer can hold a pass for up to 16 minutes. → B53
- A recipe's result is sent only when the polling thread is free: after
  the current Terraform plan or apply, if one is in progress.
- A rollback to an M5 runner loses the report of a recipe job claimed and
  not yet reported; a stop says when records are open and `RUNNER.md`
  gives the steps. Accepted in review.
- An upgraded runner with recipe tables runs up to four recipes at once,
  and beside a Terraform step, with no change to its configuration.
  Accepted in review; stated in `RUNNER.md`.
- A daemon that hands a job out under a kind its own status contradicts
  leaves that job claimed until its lifetime runs out.
- A timeout was tested at the executor, not through the loop.
- Terraform's `orphan` gap and descriptor inheritance are as they were.
  → B23, B17
- The real sandbox path for a recipe has never run. → B15
- Not run: a real older runner binary on the new layout; anything on Linux
  before CI. → M9

## M8 — Recipes that run from a source tree

Outcome: a recipe with `source = { remote, branch }` is fetched when its
request is planned, by the unprivileged review user into a repository of
that job's own; the commit's tree is exported by the root process into the
job directory, byte for byte as committed, and its digest is the scope's
`tree`; the approver is shown the commit id and subject, labeled as not
covered by the signature; at claim the tree is hashed again, and the
command runs in it, read-only, with one writable directory beside it.
Dependencies: M5, M7.
Status: complete. Evidence: [M8](../../evidence/M8.md). Notebook:
[M8](../../notebook/M8.md).

M8 added B64 to what M9's Linux verification had to cover; it was
covered, and that verification has passed (see M7's note above).

Limitations at completion (snapshot, M8, the checkpoint commit
`recipes: M8 — recipes that run from a source tree`):

- Nothing of M8 has run as root, under the sandbox, against a remote that
  is not a local directory, or on Linux before CI. → B64, M9
- Private remotes are not supported: no credential is resolved for a
  fetch, and no `ssh` remote loads. → B60
- A tree with a symbolic link in it is refused whole. → B62
- The tree is read-only to the command; a build that writes into its tree
  must copy it to the writable directory beside it. → B65
- The commit id and subject the approver is shown are not tied to the
  signed bytes. → B66
- Terraform's hand-over of a job directory has the by-path walk a security
  check found in the recipe's; it is unchanged. A process running as the
  review user during a fetch can decide what is exported (what runs is
  still what was signed). → B61
- A fetch holds the runner's loop for up to 140 s at the default time
  limit and 300 s at most; the job's state is read after the fetch, not
  during it. → B68
- Two existing executor tests failed once during the build. → B67

## M9 — Final verification and operator docs

Outcome: the recipe path was run on Linux as root through the real
sandbox and on a test deployment, which found and fixed one fault (the
sandbox had no `/bin`, so no `#!/bin/sh` recipe could start in M3 to M8);
every requirement and rollout rule has a named passing check; the
operator documents, the example configuration and the design's "Changes
during the build" describe what was built; the runner's systemd unit
waits for running work at a stop. Dependencies: M5, M6, M7, M8.
Status: complete (2026-12-23). Evidence: [M9](../../evidence/M9.md),
which holds the milestone's definition and its review. Notebook:
[M9](../../notebook/M9.md).

**Deployment:** a runner built from M9 or later may be deployed. One
built from M3 to M8 should not be deployed for recipes.

Limitations at completion (snapshot, M9, the commit `recipes: M9
implementation — review fixes`):

- Not shown: a real Terraform binary (a stand-in program was used), a
  physical hardware key or a phone as the approver, the daemon and the
  runner on two hosts, a second name for uid 0. → B73
- The approver app does not handle recipes. → B1
- A stop ends a Terraform-only runner at once, mid-apply, as it always
  did; only a runner with a recipe waits. → B74
- The Linux run was made at `644d1a5` and repeated at `a845a9b`, after
  code changed for the review. The root tests were rerun after
  their last change (`d83ef8e`), and the review's recheck resolved every
  finding.
- The cross-milestone review was two reviewers, not the full swarm this
  plan names; the orchestrating session's decision, for the operator.
- Five daemon tests fail when the suite runs as root. → B71
- A refused source tree's entry is not named in the runner's log. → B72
- The runner loads an approver key whose private half is public
  knowledge. → B70

## Backlog

The current obligations list.

| ID | Obligation | Source | Status |
|----|------------|--------|--------|
| B1 | The approver app shows and signs a recipe scope. It lives in its own repository and vendors `tests/fixtures/job-scope-vectors.json`. Until then the web approve page is the approver for recipes. Since M1 the daemon's copy of that file has two recipe vectors the app's copy lacks, so the app's comparison check fails until the file is copied and the app skips or handles the `recipe` kind. Since M4a the daemon also sends the app things it has never seen, all of them only once a recipe is configured and listed: a waiting job of kind `recipe` in `GET /api/pending`, whose `scope` and `display.recipe` an app that decodes strictly may fail on, taking the rest of that view with it; the push kinds `recipe_started`, `recipe_waiting`, `recipe_ran` and `recipe_failed`, which a device that registered a list of kinds does not receive until it adds them; and the ledger kinds `recipe_requested`, `recipe_started`, `recipe_waiting`, `recipe_ran` and `recipe_failed`. Until the app handles these, recipes should be configured only where approving on the web page is acceptable. Not checked from this repository: what the app does with each. Since M8 a recipe scope may pin a `tree`, and its display then has `recipe.source` (`commit`, `subject`); the app must show the commit, labeled as not covered by the signature, before it signs such a scope, and until it does it should refuse one. | design, Risks; M1 review F4; M4a | **resolved** 2026-12-23 in the app, version 0.5.0 (`shoephone-app` pull request 14). It rebuilds the arguments digest and the signed bytes from what its card shows before it signs; keeps the description, secret names and source commit apart as not covered; refuses a pinned tree with no commit; and knows the four push kinds and the ledger kinds. Its end-to-end run had this daemon and `Approvers::verify` accept two recipes it signed, one of them pinned to a tree. Not run: a physical phone, and the whole runner acting on an approval from the app |
| B2 | Runner-side approval verification for `trust` and `apply`. | design, Later | **resolved** 2026-12-30 by portable daemon P6: `[approval] terraform = "required"`, off by default ([evidence](../../evidence/P6.md)) |
| B3 | Phone-approved writes into the secrets manager. | design, Later; operator 2026-12-07 "Design it later" | deferred: needs its own design |
| B4 | A hosted daemon: container packaging and a deploy guide. | the conversation that led to this plan | **resolved** 2026-12-30 by the [hosting guides](../../hosting/README.md) for a VM and a machine at home (portable daemon P7.1). The Cloudflare Worker has never been deployed; it and its guide wait for portable daemon P5.6 |
| B5 | The estate's own recipes, the recipe vault and the runner's service account. These belong in the operator's private infrastructure repository, not here. | design, Decisions | **first recipes live** 2026-12-23: two that change public DNS records, approved in the iPhone app (one create, one refusal by the program, one delete). They needed no new secret, vault or service account. Further recipes follow there, outside this repository |
| B6 | Agents were still handing Terraform to the operator: the estate's instruction files do not say when to use the runner, and one apply failed at `init`. Fixes belong in the private infrastructure repository. | design, "What this does not cover" | open, outside this repository |
| B7 | M4 must remove every `// recipes: M4 wires this` placeholder before it closes: recipe push kinds with their own wording (today a recipe would be pushed as "A plan was applied."); a wire form for the recipe scope, so the pending view shows a waiting recipe and `runner_claim` stops refusing one; final ledger kind names; the approve-page test no longer skipping recipe vectors; the daemon calling `Jobs::set_recipes` from a `[recipes.<name>]` table that carries `runner` and `parallel`. Record the `parallel` field in the design. | M1 limitations; M1 review F2, F3 | The daemon's part done in M4a, 2026-12-14 ([evidence](../../evidence/M4a.md#backlog-b7)): every placeholder in `src/` is gone, and the design records `parallel`. The last placeholder, the approve-page test's skip of recipe vectors, was removed in M4b, 2026-12-14 ([evidence](../../evidence/M4b.md#backlog)): `rg 'recipes: M4 wires this'` finds nothing, and `page_shows_and_signs_a_recipe` checks both recipe vectors. Resolved in M4b |
| B8 | The runner loop treats any poll answer other than its approved job as the end of that job, and will be handed the same approved job on every poll until it claims it. M7 must replace both assumptions when the runner runs several jobs.  From the M4b recheck (N1): a job the runner declines to claim (a kind that does not fit its name) is handed to it again on every poll and holds the loop until it lapses; M7 must make such a job not hold the loop. | M1 review F1 | Done in M7, 2026-12-14 ([evidence](../../evidence/M7.md#backlog)): submitted jobs are kept by id and the daemon is asked what became of each one a poll did not answer about; a recipe approval that had to wait is claimed when there is room without being handed out again; a job whose kind does not fit its name is claimed and failed in one pass. No daemon change. What a runner-side answer cannot do is B50. Resolved in M7 |
| B9 | M3's executor must (a) refuse a recipe whose `user` resolves to uid 0, since M2 refuses only the name `root`; (b) compile each result pattern with the anchoring compiler in `src/runner/schema.rs`, which M2 uses only to check that it compiles; and (c) run the program whose bytes were hashed. M4's claim step must call `Recipe::definition_digest` again and compare it with the signed scope before anything runs. | M2 review F2, F3 | M3's parts (a), (b) and (c) done 2026-12-14 ([evidence](../../evidence/M3.md#backlog-b9)); `run_recipe` takes the signed digest and refuses `recipe_changed`. The independent review found (a) tested at the lookup only, not through a launch; that part of the proof is in B15. The claim step done in M4b, 2026-12-14 ([evidence](../../evidence/M4b.md#backlog)): `run_claimed_recipe` takes the definition digest again and refuses `recipe_changed` before any secret is resolved, then passes the signed digest to `run_recipe`. Test: `a_definition_changed_between_submit_and_claim_runs_nothing`. Resolved in M4b |
| B10 | M8 must remove the `// recipes: M8 wires this` refusal in `Recipe::prepare`, which gives a recipe with a `source` no scope so that it can never be signed with `tree=none`. | M2 | Done in M8, 2026-12-22 ([evidence](../../evidence/M8.md#b10)): the refusal in `Recipe::prepare`, the refusal of a scope with a tree after the approval check, the approve page's refusal, and a fourth the entry did not name (the runner's catalog left such a recipe out). A recipe with a source can still never get a scope that says `tree=none` (`recipe_tree_missing`). Resolved in M8. Since M4b the approve page also refuses to sign a recipe scope whose `tree` is set, because it has nothing to show for one; M8 must give the page the commit id and subject to show and remove that refusal (`verifyJob` and `renderRecipe` in `assets/approve.html`) |
| B11 | M9's "Changes during the build" must record what M2 fixed beyond the design: parameters are `string`, `number` or `bool` (no lists, no defaults); a string's choice list is spelled `one_of`; a brace in `args` is allowed only as a whole `{name}`; a recipe's `env` may not use the `LD_` or `SHOEPHONE_` prefixes; the arguments digest and canonical definition formats (see the M2 evidence file); `timeout_minutes` defaults to 10; the parameters text is `name=value` lines (M4a kept it for the wire form, in `RunBody.params`). From M3: the result descriptor is number 3; fields are reported only for exit status 0; a field written twice is dropped; the limits (16 KiB, 64 lines, 256 characters); a recipe's environment has no `PATH` or `HOME`; the program is run from a staged copy; the recipe context digest and that it is not in the scope; a resolved secret anywhere on the result descriptor drops every field; a recipe may not have a project's name; recipes need bubblewrap 0.5 or later (see the M3 evidence file's builder's calls and review table). From M4a (see its evidence file's builder's calls): the catalog is uploaded to `POST /api/runner/recipes`, carries `timeout_minutes`, is kept in memory and is asked for again with a poll response header; a recipe is refused `recipe_unavailable` until its own runner lists it; the daemon refuses a recipe that shares a project's name; the ledger and push kinds, and which ones a recipe shares with the other job kinds; the limits on a display and on a run report; `kill` does not reach a recipe request; a recipe's arguments and secret names are printable ASCII only, so a recipe cannot take a non-ASCII argument; a recipe job's failure has a closed form (parameter names on a refusal, an exit status on a failed run). From M4b (see its evidence file's builder's calls): a recipe's journal is under `state_dir/recipes/<name>/`; a runner with no recipes uploads no catalog at all; the approver is shown each secret's reference as its name; the runner's own refusal `param_not_ascii`; a literal argument and a secret reference must be printable ASCII and a description, pattern and choice readable, at load; `refused` for a fault in the request and `plan_failed` for the runner's own; the log limit of 8 MiB per recipe run; the approve page shows arguments in JSON string form, labels the description and secret names as not covered by the signature (B22), and does not sign a scope with a source tree until M8. | M2, M3, M4a, M4b | "Changes during the build" written in M9, 2026-12-23 ([evidence](../../evidence/M9.md#backlog)), in the design, from this row, the evidence files' builder's calls and `AGENTS.md`; not yet reviewed. Extended with what the Linux run showed. Resolved in M9, subject to its review |
| B12 | M2's closing review was a self-review by the implementing session, checked by the `review-swarm` quote checker, because that session could not start reviewers. The planned full-tier run (seven reviewers) did not happen. The operator or the orchestrator may run it over `717f9a8..cc0b12d`; M9's whole-change review covers this code in any case. | M2 review | done 2026-12-14: the orchestrator ran it over `717f9a8..bc34f04`; one low finding, fixed (evidence M2) |
| B13 | `private_dir` in `src/runner/exec/log.rs` fails when two threads create the same log directory at once, so two jobs' first logs can end `log_unavailable`. Not reachable while the runner runs one job at a time. M7 must fix it (it is Terraform-path code) and remove the workaround in the test `several_recipes_at_once_each_get_their_own_fields`. | M3 | Done in M7, 2026-12-14 ([evidence](../../evidence/M7.md#backlog)): the calls take turns within the process; the checks a single caller sees are unchanged; the workaround is removed, and that test and a new one fail with the fix taken out. Resolved in M7 |
| B14 | A recipe's `timeout_minutes` has no upper bound in the runner, and one longer than the daemon's claim lifetime has the daemon report `outcome_unknown` while the command still runs. M4 wires the daemon's side and must decide: refuse such a recipe, warn at `check-config`, or leave it documented in `RUNNER.md` as it is now. | M2 limitations; M3 | The daemon's side done in M4a, 2026-12-14, by the orchestrating session's decision ([evidence](../../evidence/M4a.md#backlog-b14)): a catalog entry whose `timeout_minutes` is not below `claim_ttl` is not listed, a request for it is refused `recipe_timeout_too_long`, and the daemon logs why. The runner's side done in M4b, 2026-12-14: the catalog carries `timeout_minutes` and the runner logs each `unlisted` entry with its reason. Resolved in M4b |
| B15 | M9's Linux run must include `cargo test bwrap_runs_a_recipe_from_the_verified_bytes -- --ignored`, which has never passed anywhere, and must confirm what M3 could only build: `--perms 0555 --ro-bind-data` mounting the staged program executable at its own path (also over a file under the read-only `/usr`), descriptor 3 reaching the command through bwrap, and a recipe running as its own user as root starts it. Also, from the M3 review: `launch_recipe` reached past its not-root refusal, so that the uid 0 refusal (B9 part a) is shown through a launch and not only at the lookup (F5); and the bwrap version check for `--perms` run against the host's real bwrap, with the installed version recorded (F3). Also, from the CI failure after M3's checkpoint: through real bwrap, the command has only descriptors 0 to 3 open when the runner itself holds an inheritable one, and bwrap still receives the staged program's descriptor after the sweep. If bwrap cannot do the mount, B9 part (c) reopens. | M3 evidence, bypass list; M3 review F3, F5; M3 CI failure | Done in M9, 2026-12-23 ([evidence](../../evidence/M9.md#m3s-sandbox-path-b15), rows L4 to L11). The ignored test failed on its first run on Linux: on a merged-`/usr` host the sandbox had no `/bin`, so no `#!/bin/sh` program could start; fixed (`3d5374f`), and it passes. The rest was shown by root tests in `tests/linux_root.rs` with bubblewrap 0.12.0, so B9 part (c) stays closed. Not done: the root refusal was shown for a user whose primary group is root's, not for a second name of uid 0 (B73). Resolved in M9 |
| B16 | `run_streaming` in `src/runner/exec/sandbox.rs` writes a command's whole output to the log with no size cap, and its reader threads feed a channel with no bound. Terraform's output is known and bounded in practice; a recipe's is not, so a chatty or looping recipe could fill the log disk and the runner's memory for up to its timeout. Before a recipe can be reached, M4 must cap the bytes logged per recipe run (with a truncation marker in the log) and bound the reader channel, either without changing what a Terraform job gets or with a test that proves it unchanged. | M3 review F8 | Done in M4b, 2026-12-14 ([evidence](../../evidence/M4b.md#backlog)): a recipe's log keeps at most 8 MiB of one run's output with one truncation line, none of the output is kept in memory, and its reader threads feed a queue of at most 16 chunks. Terraform's entry point keeps its old limits; `terraform_output_is_logged_whole_and_kept_whatever_a_recipes_limit_is` runs 9 MiB through it and finds every byte. Resolved in M4b |
| B17 | A Terraform command inherits any descriptor the runner process holds without close-on-exec (one handed down by whatever started the runner, or opened by a library). M3 closed this for recipe commands only, by the orchestrator's decision not to change Terraform's launch. Decide whether `command` in `src/runner/exec/sandbox.rs` should do the same sweep; it would change the path every Terraform job goes through, so it belongs with M7's loop change or M9's verification. | M3 CI failure | optional: the operator decides |
| B18 | The executor's tests in `src/runner/exec/recipe/tests.rs` fail now and then when the library tests are run as a subset. Measured 2026-12-14 on the macOS build machine with `cargo test --lib -- server:: notify:: store:: recipe`: 9 of 24 runs failed at M3's head (`2cb5d98`, exported to a private directory) and 3 of 16 at M4a's, each time one to three of these tests, a different one each time (`a_changed_program_or_definition_runs_nothing` most often; the failing assertion seen was `run.success()`). The whole library suite passed 12 of 12 and `runner::exec::recipe` alone 8 of 8, so the project checks have not failed on it yet, but nothing says CI cannot. Not investigated: the likely cause is the test-only copy of the program being started while another test's thread holds a file open for writing across a fork. M4b works in this code and should find the cause and fix it, or serialize those tests. | M4a, found while running temporary code changes | Cause found and fixed in M4b, 2026-12-14 ([evidence](../../evidence/M4b.md#backlog-b18)). It was not the cause guessed here. On macOS the forked child crashed inside `fork` itself, in the C library's after-fork handler, when another test's thread was in the middle of the notification library's first-use setup; the system's crash reports name it, 26 of 26. Only a recipe launch forks, because it has a `pre_exec` step. In test builds on macOS that setup is now finished before the fork. Measured on the starting commit: 11 of 90 subset runs failed on an executor test before, 0 of 80 with only this change. Linux and a deployed runner are not affected. Resolved in M4b |
| B19 | `POST /api/kill` takes a host or a project, so nothing but the approver's decline, or its timeout, ends a recipe request that is waiting, and nothing voids an approved one before its runner claims it. M1 decided that a kill by project leaves recipe jobs alone and the design does not say whether a recipe can be killed. Decide before M6 gives agents the verb: add `kill` by recipe name (a stranger's kill would cost the requester a cooldown, as it does today), or record that a recipe request is ended only by the approver. | M4a | open: a decision for the operator, not blocking M4b. M6 shipped the `run` verb with no way to withdraw a waiting recipe request from the CLI, by the orchestrating session's decision (2026-12-14); `SKILL.md` says so. If a kill by recipe is added, the CLI needs a verb for it and `SKILL.md` a line |
| B20 | The daemon's `unseen` list (`src/server.rs`) is stricter than the runner's own rules for a catalog's descriptions and a run report's field values: a no-break space or a variation selector there makes the daemon refuse a whole catalog upload, or answer a successful run's finish with 400 so that the job ends `outcome_unknown`. Before a runner sends either, M4b must make the runner hold both to the daemon's rule itself: refuse such a description at config load (and in `check-config`), and drop such a result field as it drops one that fails its pattern, so a finish is never refused for it. Put the rule in one function both sides call. | M4a recheck N1 | Done in M4b, 2026-12-14 ([evidence](../../evidence/M4b.md#backlog)): the rules are in `src/text.rs`, called by the daemon and the runner. The runner refuses such a description (and a literal argument, secret reference, pattern or choice the daemon would refuse) at load and in `check-config`, drops such a result value in `filter_results`, and holds the report's fields to the rule once more before sending. Resolved in M4b |
| B21 | `notify::tests::non_2xx_is_an_error_and_a_closed_port_is_an_error` failed once in 170 runs of the library test subset (2026-12-14, on the starting commit of M4b). Its stand-in server reads once and answers 403; when the request arrives in two pieces it closes with data unread and the client can see a connection reset in place of the answer. Not recipe code and not caused by it. Fix the stand-in to read the whole request before it answers. | M4b, found while measuring B18 | open, optional: a test-only fix outside the recipe work |
| B23 | The Terraform path's `orphan` in `src/runner/run.rs` journals a claim for an approval it has no plan for and, when the claim's answer is lost, returns with nothing pending and the entry open. If the claim did arrive, that project's journal stays `claimed` until the runner restarts and refuses every later claim for the project. M4b's review found this shape in the new recipe copy (S-F3) and fixed it there (`settle_orphans`); the Terraform path was left alone because rollout rule 5 forbids changing how a Terraform job moves through the loop in this milestone. It needs a restart between a submit and its approval, then a lost claim reply. Decide whether to give `orphan` the same settling step, with M7's loop change or M9's verification. | M4b review S-F3; orchestrator 2026-12-14 | optional: the operator decides |
| B24 | The approver is shown each secret's reference as the secret's name, and the daemon's pending view carries it without a credential while a request waits, so an agent can read which references a recipe uses. Kept by the orchestrating session's decision (2026-12-14): a reference is not a credential, and it tells the approver which secret a run will use, which an environment variable's name does not. `RUNNER.md` and `AGENTS.md` say a reference is not private. The alternative is to show the environment variable's name. For the operator's review; M9's "Changes during the build" must record whichever stands. | M4b builder's call; orchestrator 2026-12-14 | open, operator's decision, not blocking |
| B22 | On the approve page, a recipe's name and arguments are tied to the signed bytes, but its description and secret names are not: the definition digest covers them only on the runner, and the page cannot recompute it because it includes the program's hash. The page labels them as the daemon's word (M4b, by the orchestrating session's decision after a security review). Decide whether a later scope version should carry a digest of the display text (description and secret names) so an approver's device can check them. It would change the signed format, which M1's vectors and the approved design fix, so it is a design change. M9's "Changes during the build" must record the labeling and this open question. After M5 the runner checks the approval against its own definition digest, so a daemon that lies about a description cannot change what runs. | M4b security review; orchestrator 2026-12-14 | open, operator's decision, not blocking |
| B30 | A recipe claim whose answer is lost on the way back runs nothing since M5: the approval travels in that answer and the daemon hands it out once, so the job ends `recipe_failed` / `approval_unverified` and the request must be made and approved again. Before M5 such a claim still ran. Decide whether the daemon should let a runner read the approval of a job it has claimed a second time (a new signed runner route; safe in principle, because the approval is not secret and the runner's nonce record spends it once) or whether one more tap after a network fault is acceptable. | M5 builder's call; M5 review S-F3 | open, optional: the operator decides. Accepted for M5 by the orchestrating session, 2026-12-14: one more tap after a network fault, against a second route to an assertion ([evidence](../../evidence/M5.md#review)) |
| B31 | `tests/common/softkey.rs` holds a copy of the software authenticator in `tests/webauthn.rs`, made so that M5 changed no line of that file. Have `tests/webauthn.rs` use the shared one. | M5 | open, optional: test-only tidying |
| B32 | What M5 does not prove. The runner now proves that a device it lists signed exactly the scope it submitted. It cannot prove what the person was shown. The web approve page is served by the daemon, so a daemon under someone else's control can file a request of its own, have the runner submit a true scope for it, and serve a page that shows something else while the key signs that scope's challenge. An approver that is not the daemon's own page (the app, B1) recomputes the challenge from what it displays, and for a recipe the arguments are tied to the signed bytes (the description and secret names are not, B22). Until the app handles recipes, "a daemon under someone else's control can refuse work or lose results, and nothing more" holds only when the approver reads the request in something the daemon does not serve. This bears on B4 (a hosted daemon). Record it in M9's "Changes during the build". | M5 threat table; M5 security review X-F1 (high) | **open, narrower**, and it covers Terraform trust and apply with `[approval] terraform` as much as recipes. An approval made in the app is given for what the app showed, so it is closed for a runner whose `[approvers]` lists only devices that run the app. It stays open where a hardware key used on the web page is listed, because the daemon serves that page; the hosting guides say to use such a daemon for SSH access only |
| B33 | `state_dir/recipes/<name>/nonce.json` holds one job per recipe, like the recipe's journal. Two runs of a `parallel` recipe submitted before either is claimed would overwrite each other's record, and the first claim would end `approval_unverified`. Not reachable while the runner takes one job at a time. M7 must key the record by job when it keys the journal by job. | M5 | Done in M7, 2026-12-14 ([evidence](../../evidence/M7.md#backlog)): each recipe job has its own directory, `state_dir/recipes/<name>/jobs/<job>/`, holding its journal and its nonce record, removed when the job is over. Resolved in M7 |
| B34 | The runner accepts an approval made with user presence alone (a touch, no PIN or biometric), as the daemon does, so that a hardware key with no PIN works. Decide whether the runner should have its own stricter setting (`require_user_verification`) for recipes. | M5 builder's call; M5 security review X-F4 | open, optional: the operator decides |
| B35 | Nothing shows a device's credential id or key fingerprint on the device itself, so an operator cannot compare an exported `[approvers.<handle>]` table with the device before pasting it. `shoephoned devices --export-keys` reads the daemon's own device file, so a daemon host compromised before the export can get a key of its own pasted into the runner's configuration. Today's check is after the paste: one approval per device and the runner's log line naming the table that verified it, and one table per device held (`RUNNER.md`, "Approver keys"). Have the app or the approve page show the credential id and a fingerprint of the public key at enrollment, and have `--export-keys` and `check-config` print the same fingerprint per table. | M5 security review X-F3 | **resolved** 2026-12-30 for devices that run the app: it shows the fingerprint that `check-config` computes (portable daemon P3 and P6). A hardware key shows none, so its table still cannot be checked |
| B40 | `AGENTS.md`'s "Recipe jobs" row still ends "Not built yet: the runner's own check of the approver's signature, the CLI verbs, ...", and its "Build status" row still counts "the five CLI verbs plus `trust` and `apply`". M6 built the verbs and left both rows alone, because M5 was editing the "Recipe jobs" row in another branch at the same time and the row is one line. Whoever merges M5 and M6 takes "the CLI verbs" out of that sentence; the "Build status" row is M9's (its step 3). | M6 | The "Recipe jobs" row fixed in M6, 2026-12-14, by the orchestrating session's decision after review findings F5 and F6 ([evidence](../../evidence/M6.md#review)): it says the CLI has the verbs `run` and `recipes` and no longer lists them as not built. The "Build status" row is in M9's step 3. Resolved in M6 |
| B41 | Exit codes M6 chose where the plan was silent, for the operator's review: `recipe_unavailable`, `recipe_timeout_too_long` and a daemon with no recipe routes exit 3 (a missing precondition), not 30 or 23; `shoephone recipes` with nothing listed exits 1; and `recipe_failed` exits 103 whether the command started and failed or the runner stopped the run before the command started (the category and a `null` exit status tell them apart). Changing any of them later changes a shipped contract, so look before the first release that has the verbs. See the M6 evidence file's builder's calls. | M6 builder's calls | Decided by the orchestrating session, 2026-12-14, in the operator's place: keep all three as built ([evidence](../../evidence/M6.md#backlog)). Open for the operator's review, not blocking. Recorded in the design's "Changes during the build" (M9) |
| B42 | `shoephone doctor` says nothing about recipes: whether the daemon serves them and how many are listed. | M6 | optional |
| B50 | An approved job is handed out by the daemon's poll ahead of anything queued, until it is claimed. Since M7 the runner leaves a recipe approval unclaimed while its own limit on running recipes (or its own rule against two runs of one recipe) is in the way, and for that time the daemon hands the runner no new request, a trust or an apply included. With the daemon's limits no looser than the runner's (both default to 4, and `parallel` the same on both sides) the daemon refuses such a request `busy` before anyone is asked and this cannot happen; `RUNNER.md` says to keep them so. To make it not matter, the poll could take a list of approvals the runner is holding off, and hand out queued work past them. That changes what the runner and the daemon say to each other, so it needs both mixed-version tests. | M7 builder's call | open, optional: the operator decides |
| B51 | `contrib/systemd/shoephone-runner.service` has `TimeoutStopSec=30s` and the default `KillMode`, under which a stop signals every process of the service. Since M7 a runner with recipes waits for running recipes at the first signal, but under that unit the commands are signaled too, so a running recipe ends `recipe_failed` / `signal`. To let recipes finish, the unit needs `KillMode=mixed` and a `TimeoutStopSec` longer than the longest recipe timeout, which also changes how a Terraform command is stopped (it would no longer get the signal itself). M7 left the unit alone and described the choice in `RUNNER.md`. Decide with M9's operator documents, on the Linux host. | M7 | open, the operator's decision. M9 (2026-12-23) left the unit's settings as they were, because this row recommends neither, and wrote the choice and its cost into the unit's comments, `RUNNER.md` and the install checklist ([evidence](../../evidence/M9.md#decisions)). Decided 2026-12-23 by the orchestrating session on what was measured on Linux (evidence rows L13 and L15), for the operator's review: the unit ships `KillMode=mixed` and `TimeoutStopSec=15min`. Under the old settings a stop ended a running recipe `recipe_failed` / `signal` and cut off an apply (`outcome_unknown`); under `mixed` both finished. The cost is in the unit's comment and `RUNNER.md`: a stop or a reboot can take that long, and a second signal stops at once. Measured after the review: a runner with no recipes is ended at once by a stop under the old unit and the new alike (B74). Resolved in M9 |
| B52 | Not run in M7, because the runner binary cannot run a recipe or Terraform without the sandbox and the build machine has none: a second `SIGTERM` while a recipe is running (the process must exit at once, and the next start must report that job `outcome_unknown`); a first signal while a Terraform step is in progress on the loop (the step must finish before the runner stops); and several recipes at once through bwrap as their own users. M9's Linux run must do all three. | M7 | Done in M9, 2026-12-23 ([evidence](../../evidence/M9.md#m7s-loop-b52), rows L12 to L15): the second signal and several recipes at once by root tests; a signal during a Terraform step on the test deployment, with a stand-in Terraform program (B73 for a real one). Resolved in M9 |
| B53 | Since M7 each pass of the runner's loop asks the daemon for the status of every job it has submitted, other than the one the poll just answered about, one blocking request each. With a daemon that keeps its own rules that is none or one small request a pass. The runner's client allows 60 s for a whole request, so a daemon that accepts requests and does not answer could hold one pass for up to 16 minutes (the bound of 16 submitted jobs), where the poll alone could hold it for one; nothing is polled and no result is sent meanwhile, though running recipes go on. Give status reads a shorter limit of their own, or stop a pass's reads at the first one that times out. Raised by the first, interrupted run of M7's review and not by the second; judged by reading the code. | M7 review | open, optional |
| B60 | Private remotes for a recipe's source. M8 resolves no credential for a fetch: a remote that carries one is refused at config load, and nothing passes a deploy key to git. The plan allows "a read-only deploy key resolved like any other runner secret", but a runner secret is resolved only after the runner has verified the approval, and a fetch happens before anyone is asked. That needs a decision: a secret resolved before approval (for the fetch only, never given to a recipe's command), written to a file only the fetching user can read and removed after. Until then only remotes anyone can read are supported. `ssh://` and `user@host:path` remotes are refused at load (the orchestrating session's decision after the review, S-F8: git's ssh would use whatever SSH files the review user happens to have, and no key is handled); a design for private remotes must cover ssh keys and host keys as well as tokens. | M8; orchestrator 2026-12-22; M8 review S-F8 | open, the operator's decision |
| B61 | `exec::hand_over` (Terraform's: a trust job's directory to the review user, a plan's checkout to the Terraform user) changes the top directory's owner first and then walks by path, so the new owner can swap an entry for a symbolic link while root is still walking and have root change the owner of a file of its choosing. It needs a process already running as that user at that moment. M8's security check found this in the recipe's use and M8 wrote `exec::give` (descriptors only, deepest first, the top last) for recipes; the Terraform path was left alone under rollout rule 5. Replace `hand_over` with `give` on the Terraform path, with the statement-by-statement account rule 5 asks for and a Linux run as root. Related, from the same check: git for a recipe's source runs as the review user, which also parses trust archives; a process running as that user during a fetch can decide what is exported (what runs is still what was signed). A user of its own for the fetch would close that. | M8 security check, finding 1 | open, the operator's decision; M9 |
| B62 | A source tree with a symbolic link in it is refused whole (`source_tree_refused`): the export uses the trust archive's unpacker, which takes only regular files and directories. Many repositories have a link. Decide whether a link whose target stays inside the tree may be exported (as a link, and then covered by the digest), or whether such a repository must be changed. | M8 builder's call | open, the operator's decision |
| B63 | The export is `git archive`, which honors `export-ignore`, `export-subst` and end-of-line attributes from the commit's own `.gitattributes`: a repository could leave files out of its export, have text expanded (and with `%G` have git start a signature program), or have files re-encoded, all before anyone approved. | M8 builder's call; M8 review S-F1 | Closed in M8's review fixes, 2026-12-22 ([evidence](../../evidence/M8.md#review)): each fetch's repository gets an `info/attributes` of the runner's own, which git ranks above every `.gitattributes` in a commit and which turns those attributes off for every path, and the signature programs are set to one that does nothing. A tree is exported byte for byte as committed (`a_commits_own_attributes_change_nothing_of_what_is_exported`). What this gives up, for M9's "Changes during the build": a tree is not what a release archive of the repository would hold where those attributes are used. Resolved in M8 |
| B64 | What M9's Linux run must do for M8, none of which has run anywhere: git as the review user (the drop, its reach into `<job dir>/fetch` through 0711 directories, and no reach into `<job dir>/tree`); the tree owned by root with the recipe's user's group, readable and not writable by that user; bwrap as the recipe's user binding that tree read-only and `work` read-write, with the working directory in the tree; a write to the tree refused and a write to `../work` allowed; `exec::give` run as root over a tree with planted links; the file-size limit and the repository watch at small values; `/usr/bin/true` present (the signature programs are set to it) and `git` at the configured path; a git command's leftover child killed and no inherited descriptor, as root with the user dropped; the test `a_fetch_directory_that_cannot_be_removed_refuses_the_job`, which skips as root, run as an ordinary user; a fetch over `https` and one refused redirect; `fetch.fsckObjects` against a real repository with long history; a recipe with a source run end to end from the CLI. | M8 | Done in M9, 2026-12-23 ([evidence](../../evidence/M9.md#m8s-source-trees-b64), rows L16 to L26). Found on the way: a local remote must be owned by the review user, or git refuses it (now in `RUNNER.md`); the runner's log does not name the entry a tree was refused for (B72). A fetch is at depth 1, so git's object checks never see a repository's history; that is the design, and `RUNNER.md` says so. Resolved in M9 |
| B65 | A recipe with a source runs with the exported tree as its working directory, read-only, and one writable directory at `../work`. Nothing but that position tells the command where to write, and a build that writes into its own tree must copy it first. The design says the command "runs in a copy of exactly that tree"; the read-only tree is the orchestrating session's decision after M8's security check. For the operator: confirm, or ask for a writable copy made after the hash; and decide whether the command should be told the two paths (an environment variable would be outside the recipe's signed `env`). M9's "Changes during the build" must record whichever stands. | M8 security check, finding 2; M8 builder's call | open, the operator's decision |
| B66 | The commit id and subject line the approver is shown for a recipe with a source are not tied to the signed bytes: the signed `tree` is the runner's own digest of the exported files, which a device cannot recompute and which is not a git tree id. The page labels them as the daemon's word, with B22's description and secret names. The runner's check (M5) keeps a daemon from changing what runs; nothing lets the approver check that the tree is the commit's. Decide with B22 whether a later scope version carries the commit id. | M8 | open, the operator's decision, not blocking |
| B67 | `runner::exec::recipe::tests::a_command_that_outlives_its_timeout_is_killed_with_its_children` and `one_runs_timeout_does_not_end_a_run_beside_it` failed together once in 26 runs of the library suite on the macOS build machine during M8's implementation (2026-12-22), in a run that took 30 s where the others take 6. Each starts a command with a time limit of 1.5 s or 3 s and needs it to have written a line first. | M8; M8 review T-F7 | A likely cause was found by the review and removed, 2026-12-22 ([evidence](../../evidence/M8.md#review)): M8's test helpers ran a bare `git` with a cleared environment, which makes the standard library fork to search for it, and a fork in this test binary is what M4b found can kill or stall a child on macOS. The helpers now start git by its absolute path. Afterward the library suite ran 131 times and neither test failed in any of them. That is consistent with the cause and does not prove it: one failure in 26 would be absent from that many runs about one time in 170 by chance alone. Still worth doing, test-only: give those two tests a start signal that does not depend on a time limit. Open, optional |
| B68 | While a recipe's source is fetched the runner's loop does nothing else, and it reads the job's state only when the fetch has returned (then it submits nothing for a job the daemon has ended). A remote that hangs therefore holds the loop for the whole of the fetch's limit even when the daemon has already given the job up: up to 140 s at the default `fetch_timeout_seconds` and 300 s at most (the setting is refused above 220 so that one fetch and export stays within half the daemon's default planning limit). To stop a fetch as soon as its job is over, read the job's state while git runs, as a Terraform plan does between steps, and kill the fetch. That needs the status read to happen on the polling thread while it waits for git, or the fetch to move to a worker. | M8 review S-F14; orchestrator 2026-12-22 | open, optional: the operator's |
| B69 | `tests/common/mod.rs`'s `scratch` makes each integration test's directory under the system's temporary directory with a name built from the process id and the test's name, which another local user could guess and create first. Pre-existing and test-only; M8's own fixture (`tests/runner_source.rs`) uses a `tempfile` directory instead, and the shared helper was left alone so that no existing test changed. Give the helper a `tempfile` directory. | M8 review T-F1 | open, optional: test-only |
| B70 | The runner loads any point on the P-256 curve as an approver's key (`[approvers.<handle>] public_key`), including points whose private key is public knowledge: the curve's base point (private key 1) and its small multiples. M9's first example configuration listed the base point as a placeholder, which an operator copying the file unchanged would have deployed as an approver anyone can forge; an automated security check found it, and the example now lists no approver at all (the shape is in comments, with text that is not a key). A possible hardening: refuse known-weak keys at load and in `check-config` (at least the base point; a short list of small multiples). Existing unit tests use the base point as a fixture and would need another key. Also: the comment in `tests/runner_check_config.rs` that calls the base point "nobody's" is wrong and should say it is a fixture only. | M9; automated security check; orchestrator 2026-12-23 | open, optional: the operator decides |
| B71 | Five tests in `tests/jobs.rs` fail when the suite is run as root: `an_undone_trust_sends_no_push`, `finish_trusted_save_failure_leaves_job_claimed_and_retry_succeeds`, `finish_trusted_with_broken_ledger_is_refused`, `rollback_without_a_previous_record_removes_the_file_entry` and `finish_trusted_with_failing_ledger_rolls_the_trust_back`. Each simulates a write failure with `chmod` (a 0555 directory or a 0000 file), which root is not held by. They pass as an ordinary user, which is how CI runs them. Make them skip as root and say so, or fail the write another way. | M9, the suite as root (evidence row L2) | open, optional: test-only |
| B72 | When a source tree is refused (`source_tree_refused`: a symbolic link, or a file name the unpacker does not take), the runner's own log says only `git archive: signal: 9 (SIGKILL)` and the category. It does not say which entry was refused or why, so an operator cannot tell what to change in the repository. Name the entry and the reason in the runner's log (never in what the daemon is told). | M9, the Linux run (evidence row L25) | open, optional |
| B73 | What M9's verification did not show. Terraform ran as a stand-in program on the test deployment, so a real Terraform binary has not been through the sandbox as it is since the `/bin` fix, nor through a stop under the unit's new settings. The approver was a software security key, and separately a browser's virtual one: no physical hardware key and no phone approved a recipe in this milestone. The daemon and the runner were on one host, with the relying party's origin on loopback. The refusal of a recipe user that resolves to root was shown for a user whose primary group is root's, not for a second name of uid 0. Each of these is for the first real deployment to show; `contrib/runner/README.md`'s Linux checks are the place to run them. | M9 | **mostly shown** 2026-12-23 at the first real deployment: a real Terraform binary applied a plan with no changes, and an iPhone approved three recipe runs with the daemon and the runner on separate hosts and a real origin. Open: a physical hardware key approving a recipe, a stop during a real Terraform apply, and a second name of uid 0 |
| B74 | A runner with no recipe configured did not handle the stop signal: a `systemctl stop`, a restart or a reboot ended it at once and its Terraform command with it, and an apply that was running was reported `outcome_unknown`. Measured 2026-12-23. Now the first signal is handled on every runner: an apply in progress finishes and its result is sent, nothing new is claimed, and a job that was being planned is refused `plan_failed` / `runner_stopping`. This is an exception to rollout rule 2, by the operator's decision of 2026-12-23 ("start on B74"). | M9 review (M-F2, high; M-F13) and the measurement that followed | **resolved** 2026-12-23. On Linux as root, with the real binary, the real sandbox and a stand-in Terraform program (`tests/linux_root.rs`): `a_stop_waits_for_the_apply_in_progress_on_a_runner_with_no_recipe`, `a_second_signal_cuts_an_apply_off_and_the_next_start_reports_outcome_unknown`, `a_stop_during_init_refuses_the_job_and_runs_no_plan`, `a_stop_during_the_last_planning_command_asks_nobody`. 22 root tests and 747 others passed at `d234d5f`; the three `a_stop_` tests fail with the old behavior put back. Not tested: a signal that arrives while a poll is in flight and the poll brings an approved job (by reading only), and this build under systemd itself. |
| B75 | A stop while a claim's answer is lost: the daemon has the claim, the runner's journal says `claimed`, nothing has run, and the job waits in `pending` for the next pass to find out. A signal then ends the loop first, and the next start reports the job `outcome_unknown` and marks the project's baseline uncertain, although nothing was applied. True of a killed runner before B74 too. `drain` could ask what became of such a claim and settle it. | B74 review | optional |
| B76 | A job whose poll answer or submit was lost sat in `working` until `plan_timeout`, with nobody asked. The daemon handed a job out once, and the runner does not send a submit twice. **Done 2026-12-24:** the daemon hands a `Working` job out again when its runner polls, because a runner that polls is preparing nothing. Seen on the operator's deployment, 6 s after a recipe had changed the DNS of the router between the two hosts; that this was the cause is likely, not shown. | first use of a recipe | done |
| B77 | Terraform's log has no size limit, and the queue its output is read through has none either (`TERRAFORM` in `src/runner/exec/sandbox.rs`), unlike a recipe's (B16). Filling the runner's disk or memory needs trusted, approved code that prints without end, within `terraform_timeout_minutes`. Give Terraform a limit on bytes logged and a bounded queue, without cutting what the runner reads from it. | P7, final security review (S4) | optional: the operator decides |
| B78 | A pending request ended by `disavow` counts as a decline, with its cooldown, and the CLI prints "window on <host> closed" although no window was open (seen in the browser test of P7). Decide whether that is meant | optional |
| B79 | On the web page, a verdict that arrives late, when another request already waits, is shown for about 0.3 s before the new card clears it. | P7, the rerun in a browser | optional |
| B80 | The attest card on the web page shows no match code, though the page's verdict line and the CLI name one. | P7 | optional |

## Next session

Rewritten by the implementing session on 2026-12-23, at M9's close.

- Current milestone and status: **M1 to M9 are complete. The plan has no
  milestone left.**
- Evidence: one file per milestone under `docs/evidence/`;
  [M9](../../evidence/M9.md) has the requirement and rollout-rule tables,
  the Linux run, and the closing review.
- Uncommitted milestone work: none on `recipes-m9` from this session.
- Checks at this session's last commit, on the macOS build machine:
  `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`
  clean; `cargo test` 745 passed, 0 failed, 1 ignored; `cargo build
  --release` succeeded. On Linux at `a845a9b`: 747 passed, 0 failed; both
  ignored sandbox tests and the 18 root tests pass.
- **Deployment:** the daemon and the CLI may be deployed from `main`. A
  runner built from M9 or later may be deployed; one built from M3 to M8
  should not be deployed for recipes. Installing the new systemd unit
  changes how a stop behaves (B51). A Terraform-only runner built from
  M9 is still ended at once by a stop; one built after B74 waits for the
  apply in progress.
- What comes next, none of it a milestone of this plan:
  1. **B74**: done 2026-12-23, after this plan's last milestone.
  2. **B1**: done 2026-12-23, in app version 0.5.0. B32 is closed for a
     runner that lists only devices running the app.
  3. **B5**: the first recipes are live since 2026-12-23, in the
     operator's private infrastructure repository; more follow there. B73
     lists what that deployment showed and what is still open.
- Decisions made in the operator's place in M9, for review: the unit's
  stop settings (B51); the example configuration that lists no approver
  (B70); the closing review's method (two reviewers across the
  milestones, not the full swarm).
- Remaining decisions, all the operator's: B17, B19, B22, B23, B24, B30,
  B34, B41, B50, B60, B61, B62, B65, B66, B68, B70.
- Current obligations: the [backlog](#backlog). B32 stands in front of
  B4; B21, B31, B35, B42, B53, B67, B68, B69, B70, B71, B72 and
  B75 are optional.
- Read first for any later work on recipes: `AGENTS.md` ("Recipe jobs",
  "Recipe rollout"); the design's "Changes during the build"; the M9
  evidence file.
