<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# Recipes: an agent runs one named command with secrets after one phone tap

Status: approved by the operator for planning, 2026-12-09. Nothing here is
built. Decisions marked **(operator)** were made by the operator, on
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
