<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# Recipes: an agent runs one named command with secrets after one phone tap

Status: approved by the operator for planning, 2026-12-09, and built in
milestones M1 to M8 of the build plan between 2026-12-14 and 2026-12-22.
The sections down to [Risks](#risks) are the design as approved and are
kept as written; where the build differs, [Changes during the
build](#changes-during-the-build) at the end says how, and that section
wins. The final verification on Linux (the plan's M9) passed on
2026-12-23; the section's last part says what it showed. Decisions marked **(operator)** were made by the operator, on
2026-12-07 or 2026-12-09 as the table under [Decisions made](#decisions-made)
says; **(builder's call)** marks the author's defaults, open to change in
review. The build plan is
[`../plans/2026-12-09-recipe-jobs.md`](../plans/2026-12-09-recipe-jobs.md).

## Terms

- **Recipe**: one command the runner is configured to run, known by name. Its
  program, its arguments, the secrets it receives and its sandbox are fixed in
  the runner's configuration. An agent chooses a recipe and supplies
  parameter values; it never supplies the command.
- **Parameter**: a value the agent supplies for one run, such as a DNS record
  name. Each parameter has a declared type and constraint, and a value that
  does not fit is refused before anyone is asked.
- **Runner**: the single-purpose host that already holds the credentials
  Terraform needs (see the plan-approval design). It has no agent account.
  Recipes run there.
- **Runner secret**: a secret the runner resolves for a recipe and places in
  that command's environment. It must never reach the agent.
- **Recipe vault**: the one secrets-store vault the runner's own account can
  read. It holds only the secrets recipes use.
- **Scope**: the exact text the approver's device signs. For a recipe it
  names the recipe, a digest of its definition, and the parameter values.
- **Approver, daemon, window, gate, ledger**: as in `docs/DESIGN.md` and
  `AGENTS.md`. The gate is the shared rule of one request awaiting a verdict
  at a time, an hourly cap, and a cooldown after a decline.
- **Assertion**: the signed answer a WebAuthn device (the phone app or a
  hardware key) produces when the person approves. It proves that the
  enrolled device signed one specific challenge.

The full glossary is in `docs/DESIGN.md`.

## Why

The operator's goal, in their words (2026-12-05): "avoid the case where I'm
away from my desktop but an action requires me to do something that requires
a 1Password authentication at the desktop."

Two audits of the operator's past agent sessions were run on 2026-12-05 and
2026-12-07 to find out where that happens. They were automated searches of
session transcripts, read by an agent and not re-checked by hand. Most counts
are lower bounds. Machines are named by role.

### Audit 1: work that stopped on a desktop secrets-manager prompt

About 730 sessions searched, 2026-08-12 to 2026-12-05.

| What blocked | Sessions | Did the secret need to reach the agent? |
|---|---|---|
| SSH to estate hosts through the secrets manager's desktop SSH agent (app locked, or prompt unanswered) | 30 | No: a signature or a short certificate is enough |
| Push or fetch to the hosted git remote of the infrastructure repo, same agent | 17 | No |
| One-off commands needing a human-only secret: a DNS token, the backup repository password, a git-server admin token, a network-controller key, API keys | about 11 | Mostly no; one installer stores a key on the local machine |
| Writing new items into the secrets manager (new tokens, recovery keys) | about 9 | No, but it needs a write path |
| Terraform plan or apply (state-backend password, provider credentials) | 7 or 8 | No |
| A secrets-injecting run aborted because its env file mixed readable and human-only references | 7 | Not a real block; splitting the file fixes it |
| A desktop secrets-manager prompt that timed out or hung | 3 | Yes as it was done |
| Ansible playbooks needing SSH approval and a privilege password | 2 | No |
| The local credential store locked while the operator was away | 2 | No |

Already covered when the audit ran: about 19 real `shoephone request` calls
for admin SSH, 2026-09-25 to 2026-12-05.

### Audit 2: actions the agent harness's safety classifier refused

177 refusals in 98 sessions, 2026-08-13 to 2026-12-06. The operator ran about
27 of them by hand; about 28 more were handed back with no record that they
were done.

| What was refused | Refusals | Run by hand | Handed back, unresolved |
|---|---|---|---|
| Changes on estate hosts over SSH | 36 | about 11 | about 1 |
| Credential handling (reading keys, listing vault items) | 26 | about 4 | 0 |
| Production deploys and live-service administration | 19 | 2 | about 16 |
| Git history and branch operations | 14 | 2 | about 4 |
| Source-forge merges and repository administration | 8 | 3 | 0 |

Three `shoephone request` calls were themselves refused. That is outside
this design: the agent harness's permission rules belong to the operator,
and an agent cannot loosen its own.

### What the audits say

- Releasing a secret's value to the agent is almost never needed. In nearly
  every case a command run somewhere else, with the secret, would have done.
- The largest blocks (SSH and the git remote, 47 sessions) need no new job
  kind. The git remote was fixed by configuration on 2026-12-07; SSH needs
  more hosts on the existing tiers.
- The rest has one shape: a known command, a human-only secret, and a
  person who should say yes. That is about 20 sessions of one-off commands,
  Terraform and Ansible, plus the 19 refused deploys.

## Decisions made

All **(operator)**, from two structured interviews.

| Question | Decision | Date |
|---|---|---|
| What may an agent ask the runner to run? | Named recipes only. No free-form commands. | 2026-12-07 |
| How does the runner get its secrets? | A new vault that holds only what recipes use, read by the runner's own service account. | 2026-12-07 |
| What do the first recipes cover? | One-off API calls; Worker and site deploys; backup operations; Terraform and Ansible. | 2026-12-07 |
| Phone-approved writes into the secrets manager? | Not now. Recorded under [Later](#later). | 2026-12-07 |
| Does the runner verify the approver's signature itself? | Yes, for recipe jobs. | 2026-12-09 |
| May a recipe return values? | Declared result fields only, each with a pattern. | 2026-12-09 |
| What does a deploy recipe build from? | The head of a named branch, pinned by commit in the scope. One approval per deploy. | 2026-12-09 |
| Does the runner hold an SSH credential for Ansible? | No. Ansible stays on shoephone SSH windows. | 2026-12-09 |
| One recipe at a time? | No. Several may run at once. | 2026-12-09 |

## Design

### A recipe is runner configuration, not agent input

A recipe is a table in the runner's configuration file, which is root-only on
the runner and deployed from the operator's private infrastructure
repository. An agent has no account on the runner and cannot change it.

```toml
[recipes.dns-record-delete]
description = "Delete one DNS record in the estate zone"
program = "/usr/local/lib/shoephone-recipes/dns-record-delete"
args = ["--name", "{name}", "--type", "{type}"]
user = "recipe-dns"
timeout_minutes = 2

[recipes.dns-record-delete.params]
name = { type = "string", pattern = "^[a-z0-9-]{1,40}$" }
type = { type = "string", one_of = ["A", "AAAA", "CNAME", "TXT"] }

[recipes.dns-record-delete.env]
DNS_TOKEN = { secret = "dns-zone-token" }
```

Rules **(builder's call)**:

- `program` is an absolute path to an executable on the runner. `args` is a
  list, and each parameter is substituted into one whole list element. There
  is no shell, so a parameter value cannot become a second command or an
  option the recipe did not intend. A value that starts with `-` is refused
  unless the parameter says `allow_leading_dash = true`.
- Parameters use the types and constraints the Terraform schema already has
  (`src/runner/schema.rs`): unknown names, duplicates and out-of-range values
  are refused. A recipe with no parameters is allowed.
- Secrets reach the command only as environment variables, resolved by the
  runner's existing `secret_command`. A parameter can never name a secret.
- The reserved-name list that protects Terraform's environment applies here
  too, with the recipe's own additions.

### What the phone shows and signs

The runner builds the scope, as it does for Terraform. The approver sees the
recipe's name and description, the full argument list with the values filled
in, the names (never the values) of the secrets the command receives, and
the requester's reason.

The signed bytes follow the existing convention: versioned, one field per
line, nonce last, and the challenge is their SHA-256.

```
shoephone-recipe-v1
recipe=<name>
definition=<sha256 of the recipe's canonical definition>
args=<sha256 of the rendered argument list, one argument per line>
tree=<sha256 of the source tree, or "none">
runner_nonce=<256 bits, hex, drawn by the runner>
nonce=<the daemon's nonce>
```

- `definition` covers the program path and its file hash, the argument
  template, the parameter declarations, the secret names, the user and the
  sandbox settings. If the recipe changes between the request and the claim,
  the digest no longer matches and the run is refused.
- `args` binds the approval to these parameter values. Changing one needs a
  new approval.
- `tree` is for recipes that run from source, such as a deploy; see
  [Recipes that run from a source tree](#recipes-that-run-from-a-source-tree).
- `runner_nonce` is new. It lets the runner tell a fresh approval from a
  replayed one without trusting the daemon; see the next section.

### The runner checks the approval itself

Today the runner acts on the daemon's word that a job was approved. Nothing
on the runner checks the approver's signature. For Terraform that is bounded
by the trusted revision and the schema, though a daemon under someone else's
control could still get new code trusted. For recipes the bound would be "any
configured recipe, with any allowed parameters, at any time", with no person
involved.

So for recipe jobs **(operator)**:

- The runner's configuration lists the approver devices' public keys. The
  operator copies each one there at enrollment, at the runner's console.
- When the phone approves, the daemon keeps the assertion and hands it to the
  runner with the claim.
- The runner recomputes the challenge from its own copy of the scope and its
  own `runner_nonce`, and verifies the assertion against a listed device key,
  including the relying-party id and the user-presence flag. It runs the
  command only if that passes.

With this, a daemon under someone else's control can refuse work or lose
results, and nothing more. That is the same property the design already
claims for a tunnel provider, and it is what makes a hosted daemon
acceptable later.

### Lifecycle, limits and the ledger

A recipe is a third job kind beside `trust` and `apply`, and reuses their
states: queued, working, waiting, approved, claimed, done.

1. `shoephone run <recipe> --param name=value --reason "..."` files the job.
   It passes the shared gate: one request awaiting a verdict at a time, six
   an hour, a cooldown after a decline or a timeout.
2. The runner takes the job, validates the parameters, renders the argument
   list, and submits the scope. A parameter that does not fit ends the job as
   refused, with no cooldown and no prompt.
3. The phone shows the scope. The person approves or declines.
4. The runner claims the job once, verifies the approval, resolves the
   secrets, and runs the command in its sandbox.
5. The runner reports the outcome. The agent's CLI returns.

An approval is good for one run. Every step is a ledger line and a
content-free push, as for the other job kinds. A claimed job that never
reports lapses to `outcome_unknown` after the existing claim lifetime.

### Several recipes may run at once

**(operator)** Today one job exists at a time: a new request is refused
while any job is unfinished. For recipes that rule is relaxed after the
approval, and only there.

- **Asking stays one at a time.** The gate's slot is held from filing until
  the verdict, exactly as now, so the phone never shows two questions.
- **Running does not block asking.** Once a recipe is approved, its slot is
  free. The next request may be filed while the first is still running.

Limits **(builder's call)**:

- At most `max_running` recipes run at once on a runner (default 4). A
  request that would exceed it is refused `busy` before anyone is asked.
- A recipe never runs beside another run of itself, unless its definition
  says `parallel = true`. Two backups of one repository at once is a
  mistake; two DNS changes are not.
- `trust` and `apply` keep today's rule among themselves: one at a time. A
  recipe may run beside one of them.

The runner therefore runs each claimed job in its own worker and keeps
polling. Its journal already records every claim and unreported result, so
recovery after a restart covers several jobs the same way it covers one.

### How the daemon knows the recipes

The daemon's configuration names each recipe and the runner that serves it,
as it does for projects **(builder's call)**:

```toml
[recipes.dns-record-delete]
runner = "runner-a"
parallel = false
```

`parallel` (recorded 2026-12-14, a builder's call made in M1) is the
daemon's copy of the recipe's "runs may overlap" flag, off by default. The
daemon's admission rules use this copy; the runner's definition has the
same flag and the definition digest covers it.

A request for a recipe the daemon does not list is refused before it is
queued. The definition itself stays on the runner. So that an agent can see
what it may ask for, the runner sends the daemon a catalog when it starts:
each recipe's name, description and parameter declarations, with the
definition digest. The catalog is display data. The runner alone decides
what a recipe does, and it validates every request against its own
definition, never the daemon's copy.

Added 2026-12-14 while building the daemon's side (M4a; orchestrator's
decisions, made in the operator's place): the catalog also carries each
recipe's `timeout_minutes`, and it doubles as the sign that a runner can
run the recipe at all. A recipe the daemon lists but whose runner has not
put it in a catalog is refused before it is queued, so a runner that does
not know recipes leaves them unavailable instead of leaving requests to
time out. A recipe whose timeout is not below the daemon's claim lifetime
is not listed and is refused too, because the daemon would report such a
run `outcome_unknown` while it was still going.

### What comes back to the agent

Nothing a command prints is returned by default. The agent gets the outcome
(`ran`, `recipe_failed`, `outcome_unknown`, `declined`, `timed_out`), the
exit status, and the run time. Full output goes to a root-only log on the
runner, as Terraform's does.

Some recipes are only useful if they return something: a created record's
id, a backup snapshot's name. A recipe may declare result fields
**(operator)**:

```toml
[recipes.backup-snapshot.result]
snapshot = { pattern = "^[0-9a-f]{8}$" }
```

The command writes `name=value` lines to a dedicated file descriptor. The
runner returns only declared names whose values match their pattern, and
drops any value that contains a resolved secret, as it already does for
Terraform addresses. Standard output and standard error are never returned.

### Sandbox

The existing Terraform sandbox is reused: an unprivileged user, `bwrap` with
all namespaces unshared except the network, a cleared environment, a
read-only system, and a private job directory. Network egress is limited per
user by the runner's packet filter, so a recipe that should reach only the
DNS provider runs as a user that can reach only the DNS provider. That is
why each recipe names its `user`.

### Recipes that run from a source tree

An API call or a backup command needs no source code. A deploy does: it
builds and publishes whatever is in a repository, and it runs that
repository's build scripts beside a publishing credential.

For these, a recipe names a `source` **(operator)**: a git remote and a branch the runner can read. At submit, the runner
fetches the branch head, and the scope's `tree` is the digest of that tree.
The phone shows the commit id and its subject line. The command runs in a
copy of exactly that tree. The approver is not reviewing code on the phone;
the review is whatever protects that branch on the forge. The recipe only
ties the deploy to one commit that is already on the branch.

### Secrets

Unchanged from the Terraform runner, except for where they live. The runner
resolves each `{ secret = "..." }` through `secret_command`, as root, with a
time limit and a size cap. The command it calls reads from the recipe vault
only. The daemon holds none of these, which keeps the rule that the daemon
never holds a credential for anything it approves.

### CLI

`shoephone run <recipe> [--param name=value ...] --reason "..."`, with
`--json` as for the other verbs. `shoephone recipes` lists the configured
recipes with their descriptions and parameters, so an agent can discover
what it may ask for. Neither takes a credential, like the other agent-side
endpoints.

One new tool-specific exit code, `103` `recipe_failed`: the command ran and
exited nonzero. Every other outcome fits the existing codes.

### What this does not cover

- **Terraform that was still handed to the operator.** The audit's 7 or 8
  sessions are not a missing job kind. The runner serves two narrow
  projects, the estate's main Terraform root is deliberately not one of
  them, and no instruction file tells an agent when to use `shoephone apply`.
  The one recorded attempt, on 2026-12-04, failed at `init` before any
  prompt. These are fixes in the operator's infrastructure repository.
- **Ansible.** **(operator)** The runner does not hold an SSH credential, so
  a playbook is not a recipe. Agents keep running playbooks themselves over
  a shoephone SSH window.
- **SSH host coverage.** More hosts on the read-only tier and in the
  daemon's principal table. Configuration in the infrastructure repository.

## Later

- **Writes into the secrets manager.** About 9 audited sessions stopped
  because a new token or recovery key had to be stored and the agent's
  account is read-only. A write recipe would give the runner a credential
  that can change a vault, which needs its own design. **(operator)**
  2026-12-07: "Design it later."
- **Free-form commands.** Declined by the operator in favor of named recipes.
- **End-to-end approval checks for `trust` and `apply`.** The same
  runner-side verification, applied to the existing job kinds.
- **A hosted daemon.** Depends on the item above and on the saved grant
  state.

## Requirements

Labels are stable; the build plan refers to them.

- **R1 Named recipes.** An agent can run only a recipe in the runner's
  configuration. It supplies parameter values and nothing else. No shell
  interprets any part of the command.
- **R2 Parameters.** Every value is checked against its declared type and
  constraint. A request that fails is refused before anyone is asked and
  costs no cooldown.
- **R3 Signed scope.** The approver signs the recipe name, the definition
  digest, the rendered arguments digest, the tree digest, the runner's nonce
  and the daemon's nonce. If the definition, the arguments or the tree differ
  at claim from what was signed, nothing runs.
- **R4 Runner-side verification.** The runner runs a recipe only after it
  has itself verified the approver's assertion against a device key in its
  own configuration, over a challenge it computed. An assertion for another
  scope, another relying party, an unlisted device, or one already used is
  refused.
- **R5 One approval, one run.** A claim succeeds once.
- **R6 Shared gate.** Recipe requests share the gate with SSH grants and
  Terraform jobs: one request awaiting a verdict, the hourly cap, the
  cooldown.
- **R7 Concurrency.** Approved recipes may run at once, within
  `max_running`, never two runs of one recipe unless it allows that, and
  beside at most one Terraform job.
- **R8 Output.** The agent receives the outcome, the exit status, the
  duration, and declared result fields that match their patterns and contain
  no resolved secret. Standard output and standard error are never returned.
- **R9 Sandbox and secrets.** A recipe runs as its configured unprivileged
  user, in the existing sandbox, with a cleared environment. Secrets arrive
  only as environment variables resolved by the runner.
- **R10 Source trees.** A recipe with a source runs exactly the commit the
  approver was shown. A branch that moves after the approval does not change
  what runs.
- **R11 Audit.** Every step of a recipe job is a ledger line and a push. A
  claimed job that never reports becomes `outcome_unknown`.
- **R12 CLI.** `shoephone run` and `shoephone recipes` follow the CLI
  contract: `--json`, the exit-code bands, exit `103` for a command that ran
  and failed, and `SKILL.md`.
- **R13 No regression.** `trust`, `apply` and SSH grants behave as before.
  The existing scope vectors are unchanged and new ones are added for the
  approver app.

## Verification strategy

- Unit tests for each pure piece: the scope bytes against fixed vectors,
  parameter validation, rendering, the definition digest, assertion
  verification with generated keys, the job state machine and its
  concurrency rules.
- Integration tests with the daemon and runner in one process, driven over
  real HTTP, using the `test-hooks` sandbox bypass and a software
  authenticator for the approval.
- The project checks on every milestone: `cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings`, `cargo test`,
  `cargo build --release`.
- On a Linux host before deployment: the full test suite and the real
  `bwrap` sandbox test, which cannot run on the macOS build machine.

## Risks

- **WebAuthn verification in the runner** is new security code. The runner
  reuses the library the daemon already depends on where it can.
- **Concurrency in the runner** changes a loop that is single-job today.
  The journal and recovery paths get the most review attention.
- **A deploy recipe runs a repository's build scripts beside a publishing
  credential.** The protection is the forge's rules for that branch, which
  this design does not control. The runner's packet filter limits where
  such a build can send anything.
- **The approver app** vendors the scope vectors and needs its own change
  to show a recipe. Until then the web approve page is the approver.

## Changes during the build

Written 2026-12-23, at the plan's M9, by re-reading the sections above
against the code at the end of M8. Each row is a place where what was
built differs from, or says more than, the approved text. "Evidence" names
the milestone whose evidence file (`docs/evidence/<ID>.md`) has the
reasoning; "B" numbers are rows of the build plan's backlog, which is
where anything still open is tracked. **(orchestrator)** marks a decision
the orchestrating session made in the operator's place, open to the
operator's review; **(builder's call)** one the implementing session made;
**(review)** one a milestone's review forced.

Terms used below that the sections above do not define: the **catalog** is
the list of recipes a runner tells the daemon it can run; the **display**
is what the daemon passes to the approver to read, beside the signed
scope; the **job directory** is the private directory the runner makes for
one job; the **review user** is the runner's unprivileged account that
already reviews trust archives.

### How the work was divided

| Design | Built | Evidence |
|---|---|---|
| The plan's M4 was one milestone: the daemon, the approve page and the runner's loop. | Split on 2026-12-14 into M4a (the daemon: configuration, routes, catalog, ledger, pushes) and M4b (the runner's loop end to end, and the approve page). No acceptance criterion was dropped. **(orchestrator)** | plan, M4 |
| Nothing said how the work reaches a running service. | Five rollout rules **(operator, 2026-12-14)**: `main` is deployable after every milestone; recipes are inert until configured; mixed daemon and runner versions work; a rollback is possible or its cost is stated; a runner built from M7 or later is not deployed until the Linux verification has passed. | plan, Rollout rules |

### A recipe's definition

| Design | Built | Evidence |
|---|---|---|
| "Parameters use the types and constraints the Terraform schema already has." | A parameter is `string` (with `pattern` or `one_of`, optionally `max_len`), `number` (optionally `min`, `max`, `integer`) or `bool`. No list parameters and no defaults. `one_of` holds at most 64 values. **(builder's call)** | M2, M4b |
| "Each parameter is substituted into one whole list element." | A brace in `args` is allowed only as a whole `{name}` element. A placeholder that names no parameter, and a parameter no placeholder uses, are refused at load. One parameter may fill two arguments. | M2 |
| "The reserved-name list ... applies here too, with the recipe's own additions." | The additions are the prefixes `LD_` and `SHOEPHONE_`. | M2 |
| No default was given for a recipe's timeout. | `timeout_minutes` defaults to 10. A recipe whose timeout is not below the daemon's claim lifetime is not listed and is refused `recipe_timeout_too_long`. **(orchestrator)** | M2, M4a (B14) |
| "The parameters" travel from the CLI to the runner; no form was given. | A text of `name=value` lines, at most 16 KiB. The daemon never reads it, never ledgers, pushes or returns it. | M2, M4a |
| The `definition` digest "covers the program path and its file hash, the argument template, the parameter declarations, the secret names, the user and the sandbox settings." | A versioned canonical text with exactly those parts, plus `parallel`; it holds no secret value. The arguments digest is over the rendered list, one argument per line; both formats are fixed by vectors. A separate **context digest** (the sandbox program and the user's numeric ids) is checked at claim and is not in the signed scope. `fetch_timeout_seconds` is not in the definition digest. | M2, M3, M8 |
| Nothing about names shared with projects. | A recipe may not have a project's name, on the runner (its log directory is named after it) or on the daemon. | M3, M4a |
| Nothing about which characters a recipe's text may hold. | The approver is shown printable ASCII only: a literal argument, a rendered argument and a secret reference must be printable ASCII (a parameter value that is not is refused `param_not_ascii`), and a description, pattern and choice must be readable text with no control, invisible or look-alike blank character. So a recipe cannot take a non-ASCII argument. The rules are one set of functions (`src/text.rs`) that the daemon and the runner both call; the approve page has its own copy, which a test compares with those functions at every code point. **(review)** | M4a, M4b (B20) |
| `user` is "an unprivileged user". | Loading refuses the name `root`; a launch refuses any user that resolves to uid 0 or gid 0. | M2, M3 (B9) |

### What the approver reads and signs

| Design | Built | Evidence |
|---|---|---|
| The approver "sees the recipe's name and description, the full argument list ..., the names (never the values) of the secrets". | The name and the arguments are checked by the approve page against the signed bytes. The description and the secret names cannot be: the definition digest that covers them includes the program's hash, which a device cannot recompute. The page shows them under a label saying they are the daemon's word and not covered by the signature. Whether a later scope version should carry a digest of that text is open. | M4b (B22) |
| "the names ... of the secrets" | Each secret is shown by its **reference** (what `secret_command` is given), not by its environment variable's name, because the reference says which secret a run will use. A reference is therefore not private: the unauthenticated pending view carries it while a request waits. **(orchestrator)**, open for the operator. | M4b (B24) |
| The page shows the arguments. | In JSON string form, each one whole, every space kept as written. | M4b |
| "The phone shows the commit id and its subject line." | It does, and neither is in the signed bytes: the signed `tree` is the runner's own digest of the exported files, not a git tree id, so nothing lets a device check that the tree is that commit's. The page labels both as the daemon's word. | M8 (B66) |
| The approver is "the phone". | Until the approver app handles recipes, the web approve page is the approver for them. The app has not seen a recipe job, its push kinds or its ledger kinds. **Since 2026-12-23** app version 0.5.0 handles all of them. | M1, M4a (B1) |

### The runner checks the approval itself

| Design | Built | Evidence |
|---|---|---|
| "The runner reuses the library the daemon already depends on where it can." | It could not: `webauthn-rs` verifies only against ceremony state it made itself. The runner verifies the ES256 signature directly with `ring`, which was already present. Only ES256 (P-256) keys can approve a recipe; the daemon refuses a recipe approval from a device with any other key. | M5 |
| "The operator copies each one there at enrollment, at the runner's console." | `shoephoned devices --export-keys` prints one `[approvers.<handle>]` table per device (credential id and public key). The runner also needs an `[approval]` table with the relying-party id and the origins. A key that is not a point on the curve is refused at load. The export reads the daemon's own device file, so it is only as good as the daemon's host was when it ran; each table is confirmed afterward by one approval from the device. Nothing shows a key fingerprint on the device yet. | M5 (B35) |
| The runner checks "the relying-party id and the user-presence flag". | Also: the credential id is listed; the backup flags say the credential is not synced (unless `allow_synced_credentials`); the client data is an assertion made at a listed origin over the runner's own challenge. User verification (a PIN or biometric) is not required, as in the daemon; the signature counter is not used, because the runner nonce is what stops a replay. | M5 (B34) |
| A replay is stopped by `runner_nonce`. | The nonce is recorded on disk for its job before the submit and spent once, after the approval verifies and before anything starts. Since M7 the record is one per job. | M5, M7 (B33) |
| No time limit of the runner's own. | The runner refuses an approval older than `[approval] max_age_minutes` (default 15), measured from the submit on two clocks, its monotonic clock and its wall clock, either one refusing, so time spent suspended counts. A wall clock stepped backward while an approval is pending costs that approval. Without this a daemon could hold a real approval and release it later. **(review)** | M5 |
| "It runs the command only if that passes." | Fail closed, with no switch. No approval with the claim (an older daemon, the test hook, a lost claim answer) runs nothing and ends `recipe_failed` / `approval_unverified`; with recipes configured and no approver listed, every recipe job ends `plan_failed` / `no_approver_keys` before anyone is asked. | M5 |
| A lost claim answer was not discussed. | The approval travels in the claim's answer and the daemon hands it out once, so a recipe claim whose answer is lost runs nothing and must be requested and approved again. (A trust or an apply in the same position is still carried out.) Accepted **(orchestrator)**. | M5 (B30) |
| "With this, a daemon under someone else's control can refuse work or lose results, and nothing more." | **Not true as built, and the sentence above must not be relied on.** The check proves which bytes a listed device signed. It does not prove what the person was shown: the web approve page is served by the daemon, so a daemon under someone else's control can show one request while the key signs another, and one tap then runs a configured recipe with parameters of its choosing. The claim holds only when the approver reads the request in something the daemon does not serve (the app, from version 0.5.0, 2026-12-23). While a runner lists a device that approves on the web page, its recipes should not be configured beside a daemon trusted less than the runner, and a hosted daemon should not serve them. **(review, high)** | M5 (B32, in front of B4) |

### Lifecycle, limits and the ledger

| Design | Built | Evidence |
|---|---|---|
| `max_running` | The key is `max_running_recipes`: `[policy] max_running_recipes` on the daemon and a top-level `max_running_recipes` on the runner, both default 4. | M1, M7 |
| The limits are stated once. | They are enforced twice. The daemon refuses a request over a limit `busy` before anyone is asked. The runner keeps the same limits on its own, whatever the daemon hands out: an approval over one is left unclaimed, not failed, and claimed when there is room. If the daemon's limits are looser than the runner's, an approval waiting for room holds back everything queued behind it, a trust or an apply included. | M7 (B50) |
| "The runner sends the daemon a catalog when it starts." | At start, and again whenever a poll's answer asks for it (the daemon keeps catalogs in memory and has none after a restart). It goes to a signed runner route, `POST /api/runner/recipes`. A runner with no recipes sends nothing; a daemon that answers 404 is carried on without. | M4a, M4b |
| A parameter that does not fit "ends the job as refused". | `refused` is for a fault in the request; a fault of the runner's own (a program it cannot read, a user that does not exist) ends `plan_failed`. A source that cannot be fetched is `refused`. A failure has a closed form: a category, with parameter names on a refusal or an exit status on a failed run. Nothing a command printed, and no parameter value, is in it. | M4a, M4b, M8 |
| "Every step is a ledger line and a content-free push." | Ledger kinds `recipe_requested`, `recipe_started`, `recipe_waiting`, `recipe_ran`, `recipe_failed`; approval, refusal, decline, timeout and unknown outcome share the existing job kinds. Push kinds `recipe_started`, `recipe_waiting` (the only one that interrupts), `recipe_ran`, `recipe_failed`. | M4a |
| Nothing about ending a waiting recipe request. | `kill` takes a host or a project and does not reach a recipe request; only the approver's decline or the timeout ends one. Open for the operator. | M4a (B19) |
| "The runner therefore runs each claimed job in its own worker." | A claimed recipe runs on a thread of its own; a trust and an apply stay on the loop's thread, one at a time. Only the loop's thread talks to the daemon. A worker that panics fails its own job only. | M7 |
| "Its journal already records every claim." | A project's journal is unchanged. A recipe job's journal and nonce record are a directory of its own, `state_dir/recipes/<name>/jobs/<job>/`, removed when the job is over. (M4b first kept one journal per recipe; a runner still reads that older file at start.) | M4b, M7 |
| Nothing about what the runner assumes of the daemon. | The loop assumes nothing about what a poll answers: every submitted job is kept until the daemon says it is over (at most 16), a job that is running or whose result is undelivered is never acted on again whatever the daemon names, and an approval whose kind does not fit its name is claimed and failed at once. | M7 (B8) |
| Nothing about stopping the runner. | A runner with recipes takes the first `SIGTERM` or `SIGINT` as "take no new work and wait for running recipes", and warns at the stop when recipe job records are still open; a second signal ends it, and what was running is reported `outcome_unknown` at the next start. The shipped systemd unit was changed in M9 to signal the runner alone (`KillMode=mixed`, 15 minutes), so the wait happens under it, for a Terraform step as well. A runner with no recipe configured did not handle the signal and was ended at once, mid-apply, until B74: now every runner waits, and one told to stop while it plans refuses the job `runner_stopping`. **(orchestrator; the operator for B74, 2026-12-23)** | M7, M9 (B51), B74 |
| Nothing about directories left by a project that is no longer configured. | At start the runner recovers a stray directory under `state_dir/projects/` only when it holds a journal and nothing else (what the runner itself makes for a misnamed approval); a directory with anything else in it is a project's own state and is never touched. **(review)** | M7 |

### What comes back to the agent

| Design | Built | Evidence |
|---|---|---|
| "The command writes `name=value` lines to a dedicated file descriptor." | Descriptor 3. | M3 |
| "The runner returns only declared names whose values match their pattern, and drops any value that contains a resolved secret." | Also: fields are reported only for exit status 0; a field written twice is dropped; a value is at most 256 characters; more than 16 KiB or 64 lines on the descriptor drops every field; a resolved secret of 8 or more characters anywhere on the descriptor drops every field, not only the value that holds it. A pattern is anchored at both ends. | M3 |
| "Full output goes to a root-only log on the runner." | The log keeps at most 8 MiB of one run's output, then one truncation line; the rest is read and thrown away so the command is not slowed. Terraform's log is unchanged. **(review)** | M4b (B16) |
| The outcomes listed are `ran`, `recipe_failed`, `outcome_unknown`, `declined`, `timed_out`. | Also `refused` and `plan_failed`, before anyone is asked. | M4b |
| The Terraform error text rule did not exist. | It was added on 2026-12-21 for failed Terraform plans and never applies to a recipe. | `AGENTS.md`, "Terraform error text" |

### Sandbox and secrets

| Design | Built | Evidence |
|---|---|---|
| "The existing Terraform sandbox is reused." | The same bubblewrap sandbox with a recipe's own bindings: the job directory, the program, the read-only system. The environment is exactly the recipe's `env` table: no `PATH` and no `HOME` unless the recipe declares one. Standard input is `/dev/null`. The command has only descriptors 0 to 3 open. | M3 |
| `program` is "an absolute path to an executable on the runner". | The runner does not execute that path. It copies the file once into a private copy, hashing the bytes as it copies, compares the definition digest taken with that hash against the signed one, and has the sandbox execute the copy, mounted read-only at the program's own path. So a file replaced after the check does not change what runs. This needs bubblewrap 0.5 or later (`--perms`); an older one refuses the recipe. A program over 512 MiB is refused. | M3 (B9, B15) |
| Secrets are resolved "as root, with a time limit and a size cap". | Unchanged, and only after the approval has verified, the nonce is spent and the definition, context and tree have been checked again. | M4b, M5, M8 |

### Recipes that run from a source tree

| Design | Built | Evidence |
|---|---|---|
| "A git remote and a branch the runner can read." | `source = { remote, branch }`, optionally `fetch_timeout_seconds` (default 60, 1 to 220). A remote is `https://`, `file:///` or an absolute path. `ssh` remotes, and a remote with a user part, a query or a fragment, are refused at load. **Private remotes are not supported**: no credential is resolved for a fetch, because a runner secret is resolved only after an approval and a fetch happens before anyone is asked. | M8 (B60) |
| "At submit, the runner fetches the branch head." | git runs as the review user, never as root, in a new empty repository for that job, with a cleared environment, no configuration, hooks, credential helper, prompt or submodules, one transport, a time limit that kills its process group, and limits on what it may write. The repository is removed when the export has ended; nothing git wrote is kept between jobs and there is no mirror. The fetch is shallow (`--depth=1`, one ref) with `fetch.fsckObjects`. The fetch holds the runner's loop while it runs: 140 s at the default limit, 300 s at most. **(review)** for the limits. | M8 (B68) |
| "The scope's `tree` is the digest of that tree." | The runner's own SHA-256 over the exported files and directories (directories included, so an empty one counts). git never writes the tree: `git archive` writes to a pipe and the root process unpacks it with the trust archive's unpacker (regular files and directories only, 64 MiB, 10,000 entries). | M8 |
| Nothing about what a tree may hold. | A tree with a symbolic link is refused whole. A submodule is an empty directory; a Git LFS file is its pointer. Open for the operator. | M8 (B62) |
| Nothing about the repository's own export rules. | A commit's `.gitattributes` does not shape its export: the runner's own attributes file outranks it and turns off `export-ignore`, `export-subst`, re-encoding, line-ending conversion and filters, and the signature programs are set to one that does nothing. A tree is exported byte for byte as committed, so it is not what a release archive of that repository would hold where those attributes are used. **(review)** | M8 (B63, closed) |
| "The command runs in a copy of exactly that tree." | The command's working directory is the exported tree itself, **read-only**: the files are root's, readable by the recipe's user through its group, and the sandbox binds the tree read-only. One empty directory beside it, `../work`, is the command's to write. A build that writes into its own tree must copy it there first. The tree is hashed again at claim, before any secret is resolved, and nothing runs unless it is the digest that was signed (`source_tree_changed`). **(orchestrator)**, after a security check during the build; open for the operator, with whether the command should be told the two paths. | M8 (B65) |
| "A branch that moves after the approval does not change what runs." | The branch is not fetched again after the submit, so a later push changes nothing for that job. | M8 |
| Handing a directory to an unprivileged user was assumed to exist. | Recipes use a new routine that works on open descriptors only, deepest first, the top last. Terraform's older routine walks by path and is unchanged; replacing it is the operator's decision. | M8 (B61) |

### CLI

| Design | Built | Evidence |
|---|---|---|
| "`103` `recipe_failed`: the command ran and exited nonzero." | 103 is every `recipe_failed`: the command exited nonzero, timed out or was killed, or the runner stopped the run before the command started (for example `approval_unverified`, `recipe_changed`, `source_tree_changed`). The category, and a `null` exit status, tell them apart. **(orchestrator)**, open for the operator. | M6 (B41) |
| "Every other outcome fits the existing codes." | The choices the design left open: `recipe_unavailable`, `recipe_timeout_too_long` and a daemon with no recipe routes exit 3; `shoephone recipes` with nothing listed exits 1; a refused parameter exits 30 and names the parameter, never the value. **(orchestrator)** | M6 (B41) |
| Nothing about withdrawing a request. | A waiting recipe request cannot be withdrawn from the CLI. | M6 (B19) |
| Nothing about messages. | No message repeats what might be a parameter value, and text from the daemon is filtered before it is printed. `shoephone doctor` says nothing about recipes. | M6 (B42) |

### What the Linux verification showed, and what is still not shown

Written 2026-12-23; the build plan's M9 evidence file has the detail.

- The real sandbox path for a recipe, git as the review user, the tree's
  ownership and the read-only bind ran on Linux as root (B15, B52, B64).
  The run found one fault: the sandbox bound `/usr` and recreated only
  `/lib` and `/lib64`, so on a host where `/bin` is a link into `/usr`
  there was no `/bin/sh` and no recipe that is a shell script could
  start, in every build from M3 to M8. The sandbox now has `/bin` and
  `/sbin` as the host has them, for Terraform and for recipes alike.
- A local source repository must be owned by the review user, or git
  refuses it.
- The shipped systemd unit now signals the runner alone at a stop
  (`KillMode=mixed`) and waits 15 minutes, so that running recipes and a
  Terraform step finish. **(orchestrator)**, on measurements, for the
  operator's review (B51). In M9 this held only for a runner with at least
  one recipe; since B74 it holds for every runner.
- Not shown: a real Terraform binary, a physical hardware key or a phone
  as the approver, the daemon and the runner on two hosts.
- The approver app was not part of this build. It shows and signs a recipe
  scope from version 0.5.0, 2026-12-23 (B1).
- The same runner-side check for `trust` and `apply` is still under
  [Later](#later) (B2).
