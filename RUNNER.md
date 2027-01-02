<!--
SPDX-FileCopyrightText: 2026 Curtis Galloway
SPDX-License-Identifier: Apache-2.0
-->
# shoephone-runner {{VERSION}}

The runner is the single-purpose host that holds credentials agents must
not have: Terraform's, and the secrets of any recipe. It polls the
shoephone daemon for jobs and does three kinds of work, each only after a
person approved it, in the phone app or on the daemon's web page:

- a **trust**: it reviews the agent's bundle of a Terraform project in a
  credential-free worker;
- an **apply**: it plans at the trusted revision and applies the one saved
  plan that was approved;
- a **recipe**: it runs one named command from its own configuration, with
  the secrets that command needs, after checking the approver's signature
  itself. An agent chooses the recipe and supplies parameter values, never
  the command.

It reports digests, an exit status and declared result fields back. Full
Terraform output, and everything a recipe's command prints, stays on the
runner. Agents do not run it; the operator does.

Where to read what: [Config](#config) for every key;
[Approver keys](#approver-keys), [Recipe jobs](#recipe-jobs),
[Recipes that run from a source tree](#recipes-that-run-from-a-source-tree)
and [Recipe runs](#recipe-runs) for recipes;
[Upgrading](#upgrading-a-runner-that-has-recipe-tables) and
[Going back to an older runner](#going-back-to-an-older-runner) before
changing the binary; [State](#state) for what is on disk. Installing a
runner is `contrib/runner/README.md`. Why recipes are built this way, and
where the build differs from the approved design, is
`docs/superpowers/specs/2026-12-07-recipe-job-design.md` ("Changes during
the build").

## Verbs

- `shoephone-runner [--config <file>] run`: the poll loop.
- `shoephone-runner [--config <file>] [--json] check-config`: read and check
  the config, then stop. Starts nothing.
- `shoephone-runner review-worker <job-dir>`: the credential-free review
  step, started by `run`. Reads `request.json`, writes `review.json`.
- `shoephone-runner [--json] diff-digest <baseline-digest|none>
  <baseline-checkout|-> <candidate-checkout> <project-path>`: the operator's
  check of a trust review whose diff was too large to show.
- `shoephone-runner --skill`: print this document. `--version` prints the
  version.

`--config` defaults to `/etc/shoephone-runner/shoephone-runner.toml`. An
example with placeholder values is
`contrib/runner/shoephone-runner.toml.example`: a Terraform project, the
`[approval]` table, a plain recipe and a recipe with a `source`. It lists
no approver device, on purpose; the tables come only from `shoephoned
devices --export-keys` (see [Approver keys](#approver-keys)). The
repository's tests load that file through `check-config`, so it is a
configuration this version accepts.

### run

Startup: probe the sandbox (warnings on stderr), prune old logs, remove
every job directory and plan copy an earlier run left behind, say on stderr
whether [Terraform approvals are checked](#checking-terraform-approvals)
(`Terraform approval check: required` or `off`), then act on
whatever `journal.json` left open, before the first poll:

- a claimed apply, or one still `applying`, is reported `outcome_unknown`
  (the baseline is marked `uncertain`);
- a claimed trust is reported `apply_failed` with category
  `runner_restarted`, and a half-installed trust is put back;
- a result journaled but not acknowledged is sent again.

Each recipe job that is claimed here has a journal of its own, in
`state_dir/recipes/<name>/jobs/<job>/`, and startup acts on every one it
finds, whether or not the configuration still has the recipe. It also reads
the one journal per recipe, `state_dir/recipes/<name>/journal.json`, that a
runner from before several recipes ran at once kept, so a claim such a
runner left open is reported too. For each open job:

- a recipe claimed with nothing started is reported `recipe_failed` with
  category `runner_restarted`: nothing ran;
- a recipe whose command had started and never returned is reported
  `outcome_unknown`: check what it did before anything else;
- a result journaled but not acknowledged is sent again, with its exit
  status, run time and result fields.

Each open job is reported once and none is run again, however many there
are. A job directory with nothing open in it (a scope that was submitted
and never claimed) is removed. Two open records that name one job are
reported once: with the result both hold, or `outcome_unknown` when they
differ.

Startup also looks at every directory under `state_dir/projects/` that is
not one of this runner's projects. The runner makes one, holding
`journal.json` and nothing else, when it claims an approved trust or apply
under a name it does not serve as a project (see "A kind that does not fit
its name" under [Recipe jobs](#recipe-jobs)), and what is open in such a
journal is reported in the same way as above. **A directory that holds
anything besides a journal is a project's own state and is never touched,
open journal included**: it is what a project leaves when it is taken out
of the configuration. If its journal has a job open, startup names the
directory in the log and leaves it exactly as it is. Put the project back
in the configuration and the next start recovers it as it always did: an
apply that may have run marks the baseline `uncertain`, and a trust
installed and not yet recorded is kept or undone. A journal that cannot be
read in a directory like either is logged and passed over.

Startup does not finish until the daemon has every one of these (it retries
with backoff). An unreadable journal, or a job directory whose journal
names another job, stops the runner (exit 3) until the operator checks the
project, or the recipe's last run, by hand. The recipe records are all read
before any is written, so a start that is refused over one of them leaves
every recipe journal as it found it. Anything
directly under `state_dir/recipes/` that is not a directory, and anything
under a recipe's `jobs/` that is not a directory named by a job id, is
logged and passed over; it does not stop the runner. With no
`state_dir/recipes/` directory, as on a runner that has never run a recipe,
none of the recipe steps happens.

Last, a runner with a `[recipes]` table uploads its **catalog** (see
[Recipe jobs](#recipe-jobs)). A runner with none sends nothing.

The loop polls every `poll_seconds` (a top-level key, 1 to 30, default 2),
backing off to 30 s while the daemon cannot be reached; the back-off starts
from 2 s whatever `poll_seconds` is. A longer interval asks less of the
daemon, which matters where each request is paid for or counted against a
quota, and each approval and job then waits up to that long to be noticed. A
finished recipe ends the wait early, so its result is not delayed by it. It does a trust or an apply itself, one at a time; a claimed
recipe runs on a thread of its own while the loop goes on polling (see
[Recipe jobs](#recipe-jobs)). It never polls while it prepares a job, so when
it polls with a job still `working`, the daemon knows that the job was lost on
the way (a dropped reply, or a restart) and hands it out again; the job's
planning limit still counts from the request. Every request is signed with the
runner key over a fresh nonce and the current time; a `stale_signature`
refusal is retried with a new signature. The daemon URL must be `https://`
(rustls with the platform verifier, so a private CA in the system trust
store works); plain `http://` is refused unless the host is `localhost` or a
loopback address. No redirect is followed, so give the daemon's own address.

Every claim is journaled before it is sent, and every result before
`finish` is sent. A `finish` that fails transiently is retried on each pass,
before any new poll, until the daemon has it or refuses it for good; a
refusal of a retry whose first copy did arrive (the job status already shows
that result) counts as delivered. If the daemon no longer knows the job (it
restarted), an `applied`, `apply_failed`, `ran` or `recipe_failed` result is
sent again as `outcome_unknown`, which the daemon records for a job it forgot, so the
ledger still has a line for it. A transient failure fetching an archive,
or sending a refusal, is retried for up to 60 s; an archive still out of
reach ends the job `plan_failed` with category `archive_unavailable`. If the
daemon never hears back about a claimed job, it records the outcome as
unknown after its `claim_ttl` (default 3 h). Keep `terraform_timeout_minutes`
well under the daemon's `claim_ttl` (default 180 minutes): the daemon has no
way to tell a long apply from a lost runner, and an apply still running when
the claim lapses is recorded as an unknown outcome. The executor writes the
apply's result into the journal as `reporting` the moment Terraform returns,
so a crash before `finish` is sent is re-sent at the next start.

- **Trust.** The baseline is the daemon's trusted record, which must match
  the local `trusted.json` and `trusted/` tree (otherwise the job is refused
  `baseline_mismatch`; `shoephoned untrust` clears it). The archive is
  unpacked into `state_dir/jobs/<id>/candidate`, the baseline's execution
  input is copied beside it, the directory is handed to `review_user`, and
  `review-worker` runs as that user with no credentials and an environment
  of only `PATH`. The root process then unpacks the archive itself and
  repeats the review against `trusted/`; unless the candidate, diff and
  schema digests, the three counts and `schema_changed` all equal the
  worker's, and the worker's diff text hashes to that digest, the job is
  refused `review_inconsistent`. The worker's diff text (which must hash to
  root's own diff digest) is what the approver is shown, with root's own
  review warnings beside it, labeled unsigned (Ruling 33); the worker's
  warnings are only counted in the log. On approval root unpacks and reviews the
  archive once more, against the trusted tree as it is then, installs only
  the execution input as `trusted/` (leaving `install.json` and the previous
  tree as `trusted.prev/` until the daemon has the result), writes
  `trusted.json`, and reports `trusted`; if the daemon refuses it, the
  previous trust is put back. A `trusted` result the daemon already holds
  (its reply was lost, or the daemon restarted after recording it, so its
  trust record names this job) is accepted again with no new ledger line,
  and the runner keeps the trust.

  This is a deliberate deviation from the design, which has the root
  process never parse repository content: root parses the tar archive, the
  HCL that names local modules, and the text diff. Without that, a
  compromised review worker could forge the diff the operator approves.
  The parsers are memory-safe Rust with the same size, file-count and time
  limits as the worker's unpack.
- **Apply.** Refused `no_trusted_revision` unless the daemon's record, the
  local `trusted.json` and a fresh digest of `trusted/` agree, and the
  schema file still hashes to the recorded schema digest. The manifest is
  validated against that schema; Terraform gets only its canonical text.
  The execution input is copied from `trusted/` into
  `state_dir/jobs/<id>/checkout`, handed to `terraform_user`, and planned.
  After `init` and again after `plan` the runner reads the job's status, and
  if the job is no longer being planned (killed, or past the daemon's
  planning timeout) it stops there, removes the job directory and plan copy,
  and reports nothing. If the runner was told to stop meanwhile, it
  stops there too, and refuses the job `plan_failed` / `runner_stopping`. The daemon's `plan_timeout_minutes` (default 10)
  covers everything from the request to the submit, so it must exceed the
  expected `init` plus `plan` time; it is independent of
  `terraform_timeout_minutes`, which limits each Terraform command on its
  own.
  A plan that deletes or replaces anything without `--allow-destroy` is
  refused `destroy_not_requested` with those addresses. No address that
  contains a value `secret_command` returned (8 characters or longer) ever
  leaves the runner: such an address is dropped from any failure before it
  is journaled or sent, and a plan whose change list names one is refused
  `plan_address_refused`. A plan that imports a resource or moves one from
  another address is refused `plan_import_refused` or `plan_move_refused`,
  since the signed change list has no word for either; trust a change
  without the `import` or `moved` block instead. Otherwise the
  scope (counts, destructive flag and address text from one plan summary)
  and the display (canonical manifest, the `applied.json` baseline, the
  address text) are submitted. The daemon refuses the job `untrusted` at
  submit, approval or claim when the scope's revision and schema are not
  what the project is trusted at then, so a `shoephoned untrust` stops an
  apply that has not started. On approval the job is claimed, the local
  trusted tree is checked again against the approved revision and schema
  (`apply_failed` with category `untrusted` otherwise) and the pinned
  context is recomputed; a change fails the job `apply_failed` with
  category `context_changed` before anything runs. The scope the claim
  returns must equal the one submitted, field for field (`scope_mismatch`
  otherwise). `applied.json` is
  marked `uncertain` (keeping the last applied manifest) before Terraform
  starts and set to `applied` with the new manifest only on success. A
  `terraform_timeout` or a Terraform killed by a signal
  (`terraform_crashed`) is reported `outcome_unknown`; any other failure
  `apply_failed`.

- **Recipe.** See [Recipe jobs](#recipe-jobs).

A job's directory and root-only plan copy are removed when it ends, however
it ends: applied, failed, refused, declined, timed out or killed (noticed
when the daemon's job status says it is over). An approval the runner has
no plan for (it restarted after submitting) is claimed and failed with
`plan_lost`, so nothing is applied, and no recipe is run, from it.

`state_dir/jobs` is created 0711 so each worker user can reach its own 0700
job directory; `state_dir` itself must therefore be traversable (0711 or
0755) by `review_user` and `terraform_user`.

### review-worker

`request.json` holds `baseline_dir` (null for a first trust), `candidate_dir`,
`project`, `policy_version`, `project_path`, `schema_file`, `variables` (the
runner-supplied variable names only) and the archive header modes that
`unpack` returned: `candidate_modes`, and `baseline_modes` when there is a
baseline. A missing field is a bad request (exit 3). `review.json` holds the
scope, the diff (absent when over 256 KiB), the verification command and the
warnings, or a `failure`. A refused review (including `no_changes`, a
candidate equal to the baseline) exits 30.

### diff-digest

Recomputes the execution input of each checkout from the files on disk (modes
from the permission bits, normalized to 0644 or 0755), refuses unless the
baseline checkout's digest equals `<baseline-digest>` (use `none` and `-` for
a first trust), and prints two lines on stdout, `candidate <digest>` and
`diff <digest>`; with `--json`, `{"candidate": .., "diff": ..}`. Both must
equal the digests on the approve page. Exit 0 on success; 30 with a message on
stderr when the baseline does not match or an input is refused; 2 on usage.

Both checkouts must be clean exports of the revisions, made with `git
worktree add` or `git archive | tar x`: no `.terraform/` directory and no
untracked files, since every file under the project and its modules is part
of the digest. A `.git` directory at the checkout root is ignored.

### check-config

Reads the config exactly as `run` does and stops: it contacts nothing,
resolves no secret and runs no command. On success it prints
`config ok: <n> projects, <m> recipes`, then one line per recipe,
`recipe <name> definition <digest>`; with `--json`,
`{"projects": [..], "recipes": [{"name": .., "definition": ..}],
"approvers": [..], "approver_fingerprints": {..}}`, `approvers` being the
names of the `[approvers.<handle>]` tables. For each of them it also prints
`approver <handle> fingerprint <eight groups of hex>` (in JSON,
`approver_fingerprints`, by handle), computed by the runner from the
`public_key` configured; `run` logs the same lines when it starts. The
digest is the definition digest an approver would sign for that recipe today.
It covers the recipe's table and the contents of its program file, so it
changes when either does. Exit 0 on success; 3 with a message on stderr when
the config is missing or invalid, a recipe's program is not a readable
regular file, or `[approval] terraform` is `required` with no approver
listed (`run` refuses to start on the same file). With recipes configured and no approver listed it still exits
0, because Terraform is served as usual, and warns on stderr that every
recipe request will be refused (see [Approver keys](#approver-keys)).

## Config

One TOML file, unknown fields refused. A file that does not parse stops the
runner with its path, the line and the kind of mistake (such as `unknown
field`), without the value or the name of the key at fault. `daemon` is the
daemon's final address: no redirect is followed. Top level: `name`, `daemon`, `key`,
`state_dir`, `log_dir`, `log_days` (default 30), `terraform`, `plugin_dir`,
`bwrap`, `git` (default `/usr/bin/git`; an absolute path, started only for a
recipe that has a `source`), `review_user`, `terraform_user`,
`secret_command`, `secret_env`, `terraform_timeout_minutes` (default 60). Each
`[projects.<name>]` has `path`, `terraform_version`, `schema_file` (default
`shoephone-schema.toml`) and the tables `backend_config`, `env` and
`variables`. Project names match `^[A-Za-z0-9._-]{1,64}$`; paths are
relative with no `..`.

Every value in those tables is `{ value = "..." }` or `{ secret = "ref" }`.
`secret_command` is run with the reference appended as its last argument, in
an environment holding only `PATH=/usr/bin:/bin` and the runner variables
named in `secret_env` (default empty), with no stdin and a 30 s limit; its
stdout, at most 64 KiB with one trailing newline removed, is the secret.
Runner-supplied `variables` must not overlap the project's schema; that is
checked when the project is trusted.

`max_running_recipes`, a top-level key beside `terraform_timeout_minutes`
(default 4; 0 is refused), is how many approved recipes this runner runs at
once; see [Recipe jobs](#recipe-jobs).

A **recipe** is a command the runner may run by name; an agent supplies only
parameter values. The runner's loop takes recipe jobs (see
[Recipe jobs](#recipe-jobs) and [Recipe runs](#recipe-runs)). With no
`[recipes.<name>]` table the runner behaves as it did before recipes
existed: it uploads no catalog, sends nothing new, and creates nothing under
`state_dir/recipes/`. Before going back to an older build, read
[Going back to an older runner](#going-back-to-an-older-runner). Each `[recipes.<name>]` has `description`, `program` (an
absolute path with no empty, `.` or `..` segment), `args`, `user` (an unprivileged account;
loading refuses the name `root`, and a run refuses any name that resolves to
uid 0 or gid 0), `timeout_minutes` (default 10), `parallel` (default false),
the tables `params`, `env` and `result`, and optionally
`source = { remote = "...", branch = "..." }` (see
[Recipes that run from a source tree](#recipes-that-run-from-a-source-tree)).
Refused at load: a recipe with the same name as a project (its log
directory is named after it, as a project's is), an element of `args` that holds a brace without being
exactly `{name}`, a placeholder that names no parameter, a parameter no
placeholder uses, and an `env` name that is reserved for projects or starts
with `LD_` or `SHOEPHONE_`. Also refused at load, and so by `check-config`,
is text the daemon would refuse to show a person: a `description` with a
control, invisible or blank look-alike character in it (a no-break space and
a variation selector are two; other letters are fine); a literal element of
`args`, or a secret reference in `env`, that is not printable ASCII (a
reference is also at most 256 characters, because the approver is shown it
as the secret's name); and a parameter's `pattern` or `one_of` with such a
character in it, or `one_of` with more than 64 values. The daemon applies
the same rules to what the runner sends, with the same code, so a
configuration that loads is one the daemon will list. A parameter is
`{ type = "string", pattern = "..." }` or
`{ type = "string", one_of = [..] }` (optionally `max_len`),
`{ type = "number" }` (optionally `min`, `max`, `integer`), or
`{ type = "bool" }`; add `allow_leading_dash = true` to accept a value that
starts with `-`. A result field is `{ pattern = "..." }`.

Two more tables say whose approval of a recipe the runner accepts (see
[Approver keys](#approver-keys)). `[approval]` has `rp_id`, `origins` (a
list, at least one), `allow_synced_credentials` (default false) and
`max_age_minutes` (default 15; 0 is refused) and `terraform`, `"off"`
(default) or `"required"` (see
[Checking Terraform approvals](#checking-terraform-approvals)). Each
`[approvers.<handle>]` has `credential_id` and `public_key`, both unpadded
URL-safe base64, the key being the device's uncompressed P-256 point (65
bytes). Refused at load: an approver with no `[approval]` table, an empty
`rp_id`, no origin, an origin that is not a scheme and host with no trailing
slash, a key that is not a point on the P-256 curve (a mistyped key is
caught here, not at the first approval), and one credential id listed
twice. A
trust or an apply reads neither table unless `terraform` is `required`.

## Approver keys

A **relying party** is WebAuthn's name for the site a device is enrolled
with; the daemon's `rp_id` is its id, and `rp_origin` is the address the
approver's browser or app loads. An **assertion** is the signed answer a
device gives when the person approves.

The runner does not take the daemon's word that a recipe job was approved.
It checks the approver's signature itself, against device keys in its own
configuration, and runs nothing otherwise. There is no setting that turns
this off.

**What the check proves, and what it does not.** It proves that a device
listed here signed these exact bytes (the recipe, its definition, the
arguments, this job's nonces) for this job. It does not prove what the
person was shown when they approved. The web approve page is served by the
daemon, at the origin listed in `[approval]`, so a daemon under someone
else's control can file a request of its own, let the runner build a true
scope for it, and show the approver one request while the key signs
another. One tap then yields an approval that passes every check below, and
the recipe runs with its secrets. What narrows this is an approver with its
own display code that the daemon does not serve: the iPhone app, from
version 0.5.0, recomputes what is signed from the name and arguments it
displays. (The description, the secret names and a source commit are still
the daemon's word there, and the app says so.) So list only devices that run
the app if you can. If you list a hardware key used on the web page, treat
the daemon's host as able to get a configured recipe run with parameters of
its choosing if the approver taps, and do not configure recipes on a runner
whose daemon is trusted less than the runner itself.

A runner that has recipes needs the keys:

1. At the daemon's console, where `enroll` is run:
   `shoephoned devices --export-keys`. It prints one table per enrolled
   device and nothing else:

   ```toml
   # fingerprint, as the daemon states it: 0123 4567 89ab cdef 0123 4567 89ab cdef
   [approvers.1a2b3c4d]
   credential_id = "..."
   public_key = "..."
   ```

   The comment is the key's fingerprint (the first 16 bytes of the SHA-256
   of the public key). It is only a convenience and proves nothing: the
   daemon wrote it, and could write one key's fingerprint over another key.
   Compare what the runner computes, in step 3.

   The table's name is the device's handle, which `shoephoned devices` lists
   beside the device's name. Neither value is secret. A device whose key is
   not ES256 is left out and named on stderr; the daemon refuses such a
   device's approval of a recipe (`device_cannot_approve_recipes`), and the
   request keeps waiting for a device that can. Run the export when a
   device is enrolled, in the same sitting at the console, not later from
   a host that may have been tampered with since.
2. Paste the tables for the devices that may approve recipes into the
   runner's configuration, and add the `[approval]` table with the daemon's
   own `rp_id` and `rp_origin`:

   ```toml
   [approval]
   rp_id = "approve.example.internal"
   origins = ["https://approve.example.internal"]
   ```

3. `shoephone-runner check-config`, **at the runner**. It prints
   `approver <handle> fingerprint ...` for each table, computed from the key
   the runner will check signatures with. Compare each with the fingerprint
   the app on that device shows for its own key. Keep exactly one table per
   device you hold, each matching, and remove any other. This applies to the
   approvers of recipes as much as of Terraform.
4. Restart the runner (its start lines repeat the fingerprints), then
   approve one request from each device and read the log: `job <id>:
   approval by device "<handle>" verified`. That shows the table is in use.
   **It does not show that the key is that device's:** a daemon under
   someone else's control can throw the device's answer away and sign the
   same challenge with a key it swapped in.

Do this at the runner's console, from the daemon's console output, and do
not fetch keys from the daemon's API. **The export is only as good as the
daemon's host was when it ran.** It reads the daemon's own device file,
which the daemon's host can write, and it prints no name. A daemon host
compromised before an export can have its own credential in that file, and
an operator who pastes every table gives that key the power to approve any
recipe, and any trust and apply. Only the fingerprint comparison of step 3
shows this. **A hardware key used on the web page shows no fingerprint, so
for one there is no such check today**: a runner whose daemon is trusted
less than the runner itself should list only devices running the app.

Enrolling a new device does not make it an approver of recipes until its
table is added here; forgetting a device at the daemon does not stop the
runner accepting it until its table is removed here. Set
`allow_synced_credentials = true` only if the daemon has it set: without
it a credential that says it may be synced between devices is refused.

What the runner checks on every recipe claim, before it resolves a secret:
an approval came with the claim; its credential id is listed; the ES256
signature verifies against that device's key; the signed data names this
`rp_id`, says the user was present, and does not say the credential may be
synced; the signed client data is an assertion, made at a listed origin,
over the challenge the runner computes from the scope it submitted, the
nonce it drew for that job, and the daemon's nonce; and the runner's nonce
has not been used before (`nonce.json`, under [State](#state)). Before
all of that it checks the approval's age: the claim's answer must arrive
within `max_age_minutes` (in `[approval]`, default 15, at least 1) of the
moment the runner submitted the scope. The runner measures that on two
clocks of its own and refuses if either says too old: its monotonic clock,
which cannot be set back but may stand still while the machine is suspended
or a virtual machine is paused, and its wall clock, which counts that time.
If the wall clock reads earlier at the claim than it did at the submit, the
age cannot be known and the approval is refused too: **a clock stepped
backward while an approval is pending costs that approval**, and one
stepped forward by more than the limit does as well. The request has to be
made and approved again. The daemon's own timeouts are shorter (a request waits 5
minutes for its verdict by default), but the runner does not rely on them. If
the daemon's `[policy] approval_ttl_minutes` is raised, raise
`max_age_minutes` to at least that wait plus the time an approved job may
wait for its claim, or an approval given late in the wait is refused as too
old after the person has tapped. The runner keeps its own limit because
without one a daemon could hold a real approval and hand it over
hours later, at a time of its choosing. A runner restart drops every
pending job in any case, so an approval never outlives the runner process
that submitted its scope. User
verification (a PIN or biometric) is not required, as the daemon does not
require it, and the signature counter is not used: the nonce is what stops
a replay. Any failure ends the job `recipe_failed`, category
`approval_unverified`, with nothing run; the reason is in the runner's own
log (`job <id>: not run: ...`), not in what the daemon is told. One failure
has its own category: when `nonce.json` cannot be read or written the job
ends `recipe_failed` / `journal_unavailable`, also with nothing run,
because that is a fault of the runner's storage and not of the approval.

## Checking Terraform approvals

By default the runner takes the daemon's word that a trust or an apply was
approved. With `terraform = "required"` under `[approval]`, it installs no
new trust and applies no plan without a signature, by a device listed in its
own `[approvers]`, over exactly what it submitted. It then needs at least one
approver: with none, neither `run` nor `check-config` accepts the file.

**Turn it on in this order.** An older daemon fails every trust and apply
closed, an older runner does not start with the `terraform` key, and an
older app cannot approve a trust.

1. The app, to version 0.7.0 or later, on each approving device.
2. The daemon.
3. The runner.
4. The approver tables, with each fingerprint compared
   ([Approver keys](#approver-keys)), and then `terraform = "required"`;
   `shoephone-runner check-config`; restart.
5. **Trust each project once more.** A revision trusted before the check was
   on was trusted on the daemon's word, so the runner no longer builds on
   it: an apply is refused `no_trusted_revision` (the log says why) until
   the project is trusted again. That trust names no baseline, so the
   approver is shown the whole tree. If that is too large to show (over
   256 KiB), the page gives a `shoephone-runner diff-digest` command
   instead: run it on a clean checkout and compare its two digests with the
   page before approving. Nothing has to be done at the daemon.

**What it protects against.** A daemon that is under someone else's control,
or only broken, cannot get code trusted or a plan applied by saying it was
approved, by handing over an approval of something else, of another job or
of yesterday, or by handing one over twice.

**What it does not.** It does not prove what the person was shown (see the
limit under [Approver keys](#approver-keys): the web page is served by the
daemon). And `terraform plan` runs with the project's credentials before
anyone is asked to approve an apply, on code that is already trusted; the
check guards what is trusted and what is applied, not the plan.

**How.**

- A trust: the runner draws a nonce, records it in
  `projects/<name>/nonce.json` and puts it in the scope, which the device
  then signs as `shoephone-trust-v2`. After the claim: the signature, the
  age, the nonce marked used, and only then the new tree.
- An apply: the signature is checked against the scope the runner computed
  from its saved plan, then the age, then the plan's digest is added to
  `projects/<name>/used-plans.json`, and only then does Terraform run. One
  plan is applied at most once, whichever job or signature asks.
- A trust installed this way is marked `"verified": true` in
  `trusted.json`. Only a marked one is built on while the check is on; one
  installed while it was off is not marked. Where the daemon still records
  an unmarked revision, the runner submits a trust with no baseline and says
  which revision it replaces, and the daemon refuses it
  (`stale_baseline`) if that changes before it is recorded.
- The signature, the relying party, the origin, user presence, synced
  credentials and `max_age_minutes` are checked as for a recipe.

A trust or an apply that fails the check ends `apply_failed`, category
`approval_unverified`, with nothing trusted and nothing run; the reason is in
the runner's log. That is also how a lost answer to the claim ends, and an
older daemon. A record that cannot be read or written ends the job
`journal_unavailable` (`plan_failed` when a trust's nonce could not be
written, before anyone is asked). The daemon refuses the approval of such a
job from a device with no ES256 key (`device_cannot_approve_recipes`).

## Recipe jobs

A recipe job goes through the same loop as a trust or an apply. A trust and
an apply are done by the loop itself, one at a time, as before. A claimed
recipe runs on a thread of its own while the loop goes on polling, so
several recipes run at once, and a recipe runs beside a trust or an apply.

- **Several at once, and the runner's own limits.** The runner runs at most
  `max_running_recipes` recipes at once (a top-level key; default 4; 0 is
  refused), and never two runs of one recipe unless this runner's own
  `[recipes.<name>]` table says `parallel = true`. These are the runner's
  rules: it keeps them whatever the daemon's `[policy]
  max_running_recipes` and `[recipes.<name>] parallel` say and whatever the
  daemon hands out. An approval over a limit is not failed. It is left
  unclaimed and claimed when a running recipe has ended, whether or not the
  daemon hands it out again; if that takes longer than the runner's
  `max_age_minutes` or the daemon's own limit for an unclaimed approval, it
  ends there with nothing run. **Keep the daemon's limits no looser than
  the runner's.** The daemon hands out an approved job ahead of anything
  queued until it is claimed, so while an approval waits for room on the
  runner, the runner is handed no new request, a trust or an apply
  included. With the two limits equal (both default to 4) and `parallel`
  the same on both sides, the daemon refuses such a request `busy` before
  anyone is asked and this never happens.
- **What is done on which thread.** Everything up to and including the
  claim, and every exchange with the daemon, is the loop's. The recipe's
  thread verifies the approval, marks the nonce used, checks the
  definition, resolves the secrets, journals the start and runs the
  command. Its result is taken in by the loop's next pass (within about a
  tenth of a second when the loop is idle; after the current Terraform step
  when the loop is planning or applying) and sent then.
- **One recipe does not affect another.** A command that fails or is killed
  at its timeout ends its own job. If the runner's own code fails on a
  recipe's thread (a panic), that job alone is reported: `recipe_failed`,
  category `worker_panicked`, when nothing had been started, and
  `outcome_unknown` once the start had been journaled. The loop and the
  other recipes go on.
- **A job handed out twice.** The runner does not trust the daemon to name
  a job once. While a recipe is running, or its result is not delivered
  yet, an answer from the daemon that names that job again (as new work,
  as approved, under any kind) is logged and nothing is done with it.
- **Stopping.** Every runner, with or without recipes, takes the first
  `SIGTERM` or `SIGINT` as "stop" and logs that it was told to. It finishes
  the apply (or trust) in progress and sends its result, takes no new
  work, waits for the recipes that are running, each within its own
  `timeout_minutes`, sends their results and exits 0. A plan in progress is
  not finished, since a plan does not outlive the process and changes
  nothing: it stops after the Terraform command (for a trust the review,
  for a recipe the fetch) it is in, and the job is refused `plan_failed`, category `runner_stopping`, with nobody asked. The
  agent files it again once the runner is back. A second signal ends the
  runner at once, and everything in the sandbox with it. Whatever was still running then
  is found in its journal at the next start and reported
  `outcome_unknown`; a result that could not be sent is sent at the next
  start. A job that was submitted and not yet claimed is dropped, as at any
  restart: if it is approved later, the next start claims it and reports it
  failed with nothing run. Under systemd the shipped unit sends the first
  signal to the runner alone (`KillMode=mixed`) and waits up to
  `TimeoutStopSec` (15 minutes as shipped); to stop at once, start the
  stop with `systemctl stop --no-block shoephone-runner` and then send
  the second signal with `systemctl kill --kill-whom=main
  shoephone-runner` (`--kill-who` before systemd 252).
  See the notes on stopping in
  [Upgrading](#upgrading-a-runner-that-has-recipe-tables).

- **The catalog.** At start, and whenever the answer to a poll carries the
  header `shoephone-recipe-catalog: wanted` (the daemon has no catalog from
  this runner, because none was sent or its saved state was lost or could not
  be read, or has since been given a new recipe for it), the runner uploads
  what it can run to `POST /api/runner/recipes`:
  each recipe's name, description, parameter declarations, `timeout_minutes`
  and definition digest. No program path, environment name, secret reference
  or value is in it. The daemon lets agents ask only for a recipe its own
  runner has listed. A recipe whose program cannot be read at that moment
  is left out and logged. The
  daemon's answer names what it did not list and why (`not_configured`,
  `other_runner`, `timeout_too_long`: a `timeout_minutes` that is not below
  the daemon's claim lifetime) and what it expected and did not get; the
  runner logs each. A daemon that does not know the endpoint (it is older
  than this runner and answers 404) is carried on without: the runner logs
  that once and trust and apply go on as before. An upload the daemon
  refuses for another reason is not offered again until the runner restarts;
  one that could not be sent is tried again on the next pass. None of this
  can fail a pass of the loop.
- **Before the approver is asked.** The agent's parameters (`name=value`
  lines) are checked against this runner's own definition, never against the
  catalog: unknown, missing and repeated names, types, constraints, and a
  leading `-` are refused, each naming the parameter and never the value
  (`param_unknown`, `param_missing`, `param_duplicate`, `param_type`,
  `param_constraint`, `param_leading_dash`). An argument that would not be
  printable ASCII is refused `param_not_ascii`: the approver is shown
  printable ASCII only. A refusal ends the job `refused` with no cooldown,
  and nobody is asked. A recipe this runner does not have is refused
  `unknown_recipe`; a runner-side failure (a program that cannot be read, a
  user that does not exist) ends the job `plan_failed`. With no approver
  listed (see [Approver keys](#approver-keys)) every recipe job ends
  `plan_failed`, category `no_approver_keys`, here, so nobody is asked to
  approve what could not run. Otherwise the runner records the nonce it
  drew for this job (`nonce.json`) and
  submits the scope (the recipe's name, its definition digest, the digest of
  the rendered argument list and a nonce of its own) with what the approver
  reads: the description, the argument list and the names of the secrets the
  command receives (each secret reference in `env`, never a value). No
  secret is resolved yet and nothing has run. **A secret reference is
  therefore not private.** While a request waits for its verdict, the
  daemon's pending view shows the display to anyone who can reach the
  daemon, without a credential, so an agent can read which references a
  recipe uses. A reference is not a credential and resolves only on the
  runner; it is shown because it tells the approver which secret a run will
  use, which the environment variable's name does not. Do not put anything
  in a reference that must stay unseen.
- **After the approval.** The job is claimed, and then, in this order: the
  scope the claim returns must equal the one submitted, field for field
  (`scope_mismatch`); the approval that came with the claim must be a
  listed device's signature over that scope, and the runner's nonce is
  marked used (`approval_unverified`; see
  [Approver keys](#approver-keys)); the recipe's definition, with its program file as it
  is now, must still have the signed digest (`recipe_changed`); the pinned
  context (the sandbox program, the user's ids) must be unchanged
  (`context_changed`). Only then are the secrets resolved and the command
  run (see [Recipe runs](#recipe-runs)); the executor hashes the program
  once more as it copies the bytes it runs. Any of these failing ends the
  job `recipe_failed` with that category and nothing run.
- **The report.** `ran` with the exit status (0), the run time and the
  declared result fields; or `recipe_failed` with category `exit_status`
  (and the status), `timeout` or `signal`, and no field. Nothing the command
  printed is sent.
- **The journal.** `state_dir/recipes/<name>/jobs/<job>/journal.json`
  records the claim before it is sent, the start before the command runs,
  and the result with its report before `finish` is sent, as a project's
  journal does. One file per job, so two runs of one recipe never share
  one; the job's directory is removed when the daemon has its result.
- **An approval with nothing behind it.** If the runner restarted after the
  submit it has no arguments for the approval, so it claims the job and
  reports it `recipe_failed`, category `plan_lost`, with nothing run. If
  the answer to that claim is lost, the next pass asks the daemon what
  became of the job and settles it: failed as above when the claim arrived,
  claimed again when it did not, and the journal entry closed when the job
  ended some other way. No restart is needed.
- **A claim whose answer is lost.** The approval travels in the claim's
  answer and the daemon hands it out once. If that answer is lost the
  runner has nothing to check, so the job ends `recipe_failed`, category
  `approval_unverified`, with nothing run, and the request has to be made
  and approved again. The loop itself reports it, once the daemon says the
  job is claimed; no thread is started for it, so it does not count
  against `max_running_recipes`, however many such jobs the daemon names. (A trust or an apply whose claim answer is lost is
  still carried out, as before, only with the
  [Terraform check](#checking-terraform-approvals) off. With `required` it
  ends `apply_failed` / `approval_unverified` with nothing done, and is filed
  again.)
- **A kind that does not fit its name.** The runner does not trust the
  daemon to pair a job's kind with its name. An approved trust or apply
  whose project is one of this runner's recipes, or an approved recipe
  named after one of its projects, is logged, claimed and reported failed
  with nothing run (`plan_lost`), like any approval the runner has no plan
  for, and recorded by its kind from the claim to the result. (It used to
  be left unclaimed, and the daemon then handed it out on every poll until
  it lapsed, so the runner served nothing else meanwhile.) A new job of
  that sort is refused (`unknown_project` or `unknown_recipe`).

## Recipes that run from a source tree

A deploy builds and publishes what is in a repository. For that, a recipe
names where its source comes from:

```toml
[recipes.deploy-site.source]
remote = "https://git.example.internal/team/site.git"
branch = "main"
fetch_timeout_seconds = 60
```

Terms used here: the **tree** is the files of one commit, exported into
the job directory; the **tree digest** is the runner's own SHA-256 over
those files and directories, and is what the approver signs; the **review
user** is `review_user`, the unprivileged account that also reviews trust
archives; the **job directory** is `state_dir/jobs/<job>/`.

**What happens.** When a request for such a recipe is planned, after its
parameters have been checked, the runner fetches the head of `branch` from
`remote`, exports that commit's tree, and puts the tree digest in the
scope. The approver is shown the commit id and the commit's subject line.
On approval the runner hashes the tree again and runs the command in it.
The branch is not fetched again: a push after the request changes nothing
for that job. One approval, one commit, one run.

**What the approver signs, and what they are only shown.** The tree
digest is in the signed bytes. The commit id and the subject line are
not: they are what git on the runner reported, relayed by the daemon, and
the approve page shows them under "From the daemon, not covered by your
signature". The runner runs the tree it hashed whatever the daemon shows.

**The remote.** One of `https://host/path`, `file:///path`, or an absolute
path. Nothing else loads: not `http://` or `git://`, and not `ssh://` or
`user@host:path`, because the runner handles no key for a fetch and git's
ssh would use whatever SSH files `review_user` happens to have. A remote
that could carry a credential is refused at load and by `check-config`: a
user part (`https://token@host/...`, `https://user:password@host/...`), a
query (`?private_token=...`) or a fragment. The same characters are refused
in a local path too, so a path holding `@`, `?` or `#` does not load: rename
the directory or reach it through a path without them. A remote is an argument of a
command, which every local user can read, and is written to logs; the
refusal does not repeat it. **Private remotes are not supported.** The
runner resolves no credential for a fetch. Use a remote anyone on the
runner's network may read. The branch is 1 to 200 characters of
`[A-Za-z0-9._/-]`.

**A local remote must be owned by `review_user`.** git runs as that user
and refuses a repository another user owns ("detected dubious ownership"),
so a `file:///` or absolute-path remote that root or anyone else owns ends
every request `source_fetch_failed`. Seen on Linux with a repository owned
by root. Make `review_user` the owner of the repository's directory, or
serve it over `https`.

**Prefer an `https` remote.** A local repository owned by `review_user`
is owned by the runner's least trusted account: the one that unpacks and
reviews archives agents upload. Anything that can run as that user could
then change the branch a recipe is built from, and so what the next
request for it fetches. The approver is shown the commit and signs the
tree's digest, but nobody reads a tree on a phone. If you do use a local
remote, keep it where the runner's service cannot write (the shipped
unit's `ProtectSystem=strict` does that for every path outside
`state_dir` and `log_dir`) and where no other account can, and treat a
change to it as a deploy.

Every fetch is shallow (one commit), so git's object checks
(`fetch.fsckObjects`) see only that commit's objects, not the
repository's history.

These checks are stricter than what an earlier build accepted for a
`source` table, which it parsed and never used. Before starting a new
runner on a configuration that has one, run `check-config` with the new
binary.

**How git is run.** As `review_user`, never as root. In a new, empty
repository for each job (`<job dir>/fetch`), which is removed when the
export has ended; nothing git wrote is kept from one job to the next, and
there is no mirror to maintain or clear. With an environment of only what
the runner sets: no system, user or template configuration, no hooks, no
credential helper, no prompt, no submodules, and only the one transport
the remote needs. The program is the configuration's `git`, an absolute
path; it is never searched for. Everything a git command started is
killed when that command ends, and git gets its three standard streams
and no other open file. git never writes the tree: it writes an archive
to a pipe and the runner's root process unpacks it.

**Limits.** The fetch may take `fetch_timeout_seconds` (default 60, 1 to
220); then git and everything it started is killed and the request is
refused. The runner's loop does nothing else while it fetches: no poll, no
Terraform plan, no result sent. Recipes already running go on. The
longest one job can hold the loop is the fetch's limit plus 80 s for the
other steps: 140 s with the default, and 300 s (five minutes) with the
largest setting, which is why 220 is the largest. That is half the
daemon's default limit on planning (`plan_timeout_minutes`, 10); if you
lower that limit below ten minutes, lower `fetch_timeout_seconds` to
match. When a fetch returns, the runner reads the job's state and submits
nothing for a job the daemon has ended meanwhile. It does not look while
the fetch is running. A fetched pack may be 128 MiB; the tree may
hold 64 MiB in 10,000 files and directories, as a trust archive may.

**What a tree may hold.** Regular files and directories. A tree with a
symbolic link in it is refused whole. A submodule is an empty directory.
A Git LFS file is its pointer file. Every file is exported byte for byte
as it was committed: the repository's own `.gitattributes` cannot leave a
file out of the export (`export-ignore`), expand text in it
(`export-subst`), re-encode it, convert its line endings or pass it
through a filter. So a tree is not what `git archive` of that repository
would give you where those attributes are used.

**What the command gets.** Its working directory is the tree, at
`<job dir>/tree`, read-only: the files are root's, readable by the
recipe's `user` through its group, and the sandbox binds the directory
read-only. One directory is the command's to write: `<job dir>/work`,
which is `../work` from where it starts, empty at the start and removed
with the job. A build that writes into its own tree must copy the tree
there first. Give each recipe with a source a `user` of its own.

**Refusals.** Before anyone is asked, each ending the job `refused` with
only its category: `source_fetch_failed` (the remote, the branch, the
transport, a pack over the limit, or objects git's checks refuse),
`source_fetch_timeout`, `source_too_large`, `source_commit_unreadable`,
`source_export_failed`, `source_export_timeout`, `source_tree_refused`
(a symbolic link, or a file name with a control or invisible character),
`source_tree_too_large`, `source_unavailable` (git could not be started).
What git wrote to standard error is in the runner's own log, one line a
command, and nowhere else. After the claim: `source_tree_changed`, with
nothing run and no secret resolved.

**On disk, upgrading and going back.** Nothing is kept between jobs. The
tree, `work` and the fetch's repository are inside the job directory,
which is removed when the job is over and emptied at every start, as it
always was. There is nothing to migrate and nothing to clean up. A runner
with no recipe that has a `source` starts no git and makes no new
directory. An older runner refuses a configuration that has
`fetch_timeout_seconds` (it knows no such key) and gives a recipe with a
`source` no scope, so before going back take the `source` tables out.
A daemon older than this runner accepts the request but its approve page
does not sign a scope that pins a tree, so upgrade the daemon first.

**Verified on Linux, 2026-12-23** (`docs/evidence/M9.md`): as root, under
bubblewrap, git ran as `review_user` with nothing inherited and left no
child behind; the tree was root's with the recipe's user's group, readable
and not writable by the command; `../work` was writable; a fetch over
`https` ran and a remote that answered with a redirect was refused.

## Upgrading a runner that has recipe tables

Run `shoephone-runner check-config` with the new binary before restarting
the service. A configuration is refused whole when one recipe table does
not pass, and a runner that cannot load its configuration does not start,
so its Terraform projects stop being served too. This version refuses
recipe tables that an earlier one loaded: a description with a no-break
space or another invisible character, a literal argument or a secret
reference that is not printable ASCII, a reference over 256 characters, and
a `one_of` with more than 64 values. No released runner ran a recipe before
this version, so only a table written ahead of it is affected; the fix is
to edit the table.

**Before upgrading a runner that has recipe tables to the version that
checks approvals, add the `[approval]` and `[approvers.<handle>]` tables to
its configuration** (see [Approver keys](#approver-keys)), and upgrade the
daemon first. In order:

1. Upgrade the daemon. A daemon from before approvals were forwarded sends
   none with a claim, and a new runner then ends every recipe job
   `recipe_failed` / `approval_unverified` after the approver has already
   tapped.
2. At the daemon's console, `shoephoned devices --export-keys`; add the
   tables and `[approval]` to the runner's configuration.
3. `shoephone-runner check-config` with the new binary. With recipes and no
   approver it prints three lines starting `shoephone-runner: WARNING:` on
   stderr and `"warnings": ["no_approver_keys"]` with `--json`. It still
   exits 0, on purpose: that configuration serves Terraform correctly, and
   a nonzero status would block a deploy that only uses Terraform. Read
   stderr.
4. Restart the runner.

A runner upgraded without the tables does not run recipes unverified: it
starts, serves Terraform, and ends every recipe job `plan_failed` /
`no_approver_keys` before anyone is asked. That is a change from the
version before, which ran a recipe on the daemon's approval alone. Trust
and apply work in either upgrade order.

One more change of behavior: a recipe claim whose answer is lost on the way
back now runs nothing (see [Recipe jobs](#recipe-jobs)), where the version
before ran it once the daemon showed the job claimed.

### The version that runs several recipes at once

**Which builds may be deployed.** The version that runs several recipes
at once changed the loop every Terraform job goes through and was built
on a machine that cannot run the sandbox, so it and every later build
were held back until a verification on Linux. That verification passed on
2026-12-23 (`docs/evidence/M9.md`), and found one fault on the way: the
sandbox had no `/bin`, so a recipe whose program is a script starting
`#!/bin/sh` could not start. **A runner built from the recipe plan's last
milestone (M9) or later may be deployed. One built from M3 to M8 has that
fault and should not be deployed for recipes.** The daemon may be upgraded
at any time.

That verification used a stand-in program for Terraform, a software
security key as the approver, and one host for the daemon and the runner.
A real deployment, also on 2026-12-23, then showed the rest: a real
Terraform binary applied a plan with no changes, and recipes approved in
the iPhone app (0.5.0, the first version that handles them) ran with the
daemon and the runner on separate hosts. Still not shown: a physical
hardware key as the approver of a recipe, and a stop during a real
Terraform apply.

What changes for a runner that is upgraded to it:

- **On disk.** A recipe job's journal and nonce record move from one pair
  per recipe (`state_dir/recipes/<name>/journal.json` and `nonce.json`) to
  one pair per job (`state_dir/recipes/<name>/jobs/<job>/`), removed when
  the job is over. Nothing needs to be moved by hand: the new runner reads
  the older journal at start and reports a claim the older runner left
  open, and leaves the older files where they are. A project's files are
  written exactly as before.
- **A recipe request that was waiting for its approval across the
  upgrade** ends `recipe_failed` / `plan_lost` when it is approved, as
  after any restart.
- **Stopping.** The runner no longer dies on the first `SIGTERM`; it
  finishes an apply in progress and waits for running recipes (see
  [Recipe jobs](#recipe-jobs)). Since 2026-12-24 this holds for a runner
  with no recipe too; before, only a runner with a recipe waited, and one
  without was ended at once with its apply, whatever the unit said. So the
  stop that replaces an older Terraform-only runner still cuts an apply
  off: upgrade it when none is running. The service
  unit in `contrib/systemd/` is set for this: `KillMode=mixed`, so that
  systemd signals the runner alone and not the commands, and
  `TimeoutStopSec=15min`. Measured on Linux (2026-12-23): under the unit
  as it was before (the default `KillMode`, 30 s) a `systemctl stop` ended
  a running recipe `recipe_failed` / `signal` and cut off a running apply,
  which was reported `outcome_unknown`; with `KillMode=mixed` the recipe
  and the apply both finished and the stop took about 10 s. **This changes
  how a Terraform command is stopped too**: it no longer gets the signal,
  so a stop waits for the command in progress. Keep `TimeoutStopSec` longer than the longest recipe
  `timeout_minutes` and the longest apply you expect
  (`terraform_timeout_minutes` is a cap on one command, 60 in the
  example, so raise `TimeoutStopSec` if an apply can take longer than 15
  minutes); a stop, a restart or a reboot of the host can take that long.
  When it runs out everything left is killed, and an apply still running
  is reported `outcome_unknown` at the next start. To stop at once, send
  the second signal while the stop waits: `systemctl stop --no-block
  shoephone-runner`, then `systemctl kill --kill-whom=main
  shoephone-runner` (`--kill-who` before systemd 252). Measured with the
  shipped unit: the runner was gone about 3 s after the stop began, and
  the recipe that had been running was reported `outcome_unknown` at the
  next start.
  If you installed the unit before this version, it still has the old
  settings until you copy the new file and run `systemctl daemon-reload`.
- **Recipes now overlap, with no change to the configuration.** A runner
  that has recipe tables used to run one job at a time. After the upgrade
  it runs up to four approved recipes at once, and a recipe's command may
  run while a Terraform plan or apply is in progress. `max_running_recipes
  = 1` gives one recipe at a time again. Nothing puts a recipe back behind
  Terraform: a recipe that must not run during a Terraform step has to
  arrange that itself. The default of 4 is the operator's decision of
  2026-12-09 to allow several to run and matches the daemon's own default;
  no released runner ran recipes before this.
- **A new setting**, the top-level key `max_running_recipes` (default 4). A
  runner from before this version refuses a configuration that has it, as
  it refuses any unknown key.

## Going back to an older runner

**An older program does not start on a newer configuration.** Both the
runner and the daemon refuse a key they do not know, so take out what the
older build does not know before you start it. Seen on Linux (2026-12-23):
a runner and a daemon from before recipes each refused to start with the
recipe tables still in place (`unknown field`), and each started, with the
open window still open and the project's trust kept, once they were
removed.

A runner from before Terraform approvals were checked refuses
`terraform` under `[approval]`: remove that line, and know that it then takes
the daemon's word for a trust and an apply. With the check on, a daemon
taken back to before it hands over no approval, so every trust and apply
ends `approval_unverified`: turn the check off first if that is not wanted.
A trust an older runner installs carries no mark, so turning the check on
again asks for that project to be trusted once more.

- From the runner's configuration: every `[recipes.<name>]` table,
  `[approval]`, every `[approvers.<handle>]` table, and the top-level keys
  `max_running_recipes` and `git`.
- From the daemon's configuration, when the daemon goes back too: every
  `[recipes.<name>]` table and `max_running_recipes` under `[policy]`.

A build from partway through knows some of these (the steps below say
which); removing all of them is always safe, and it turns recipes off.

Do these first, in this order:

1. Stop the runner with one signal and let it finish: it waits for the
   recipes that are running and sends their results.
2. Read the runner's log for the stop. A line starting
   `shoephone-runner: WARNING:` there says either that recipe job records
   are still open, with the count, or that the records could not all be
   read, so that it could not check. The exit status is 0 either way.
   **No such line is not proof that nothing is open**; it only means the
   runner found nothing. Do the next step in any case.
3. Look at the directories yourself. Nothing is open when every
   `state_dir/recipes/<name>/jobs/` directory is empty or absent, and every
   `state_dir/recipes/<name>/journal.json` that exists says
   `"phase":"done"`. If a `jobs/` directory is not empty, or such a journal
   says anything else, start the same runner once more: it reports what is
   there at start and removes or closes it. A runner from before several
   recipes ran at once does not read `jobs/`, and a runner from before
   recipes does not read `state_dir/recipes/` at all. Either starts
   normally, but a recipe claim or result left open where it does not look
   is never reported, so the daemon records that job as `outcome_unknown`
   when its claim lifetime runs out (3 hours by default), and nobody is
   told sooner. That is all a rollback loses.
4. Remove every `[recipes.<name>]` table from the runner's configuration. A
   runner from before recipes refuses a configuration that has one, as it
   refuses any unknown key, and does not start. The same goes for the
   `[approval]` and `[approvers.<handle>]` tables and a runner from before
   approvals were checked. **Such a runner runs a recipe on the daemon's
   word alone**, so going back to it with recipe tables in place gives up
   the check; remove the recipe tables unless that is intended. Remove
   the top-level `max_running_recipes` too when going back to a runner
   from before several recipes ran at once: it refuses a key it does not
   know.

Nothing else on disk changed: a project's `journal.json`, `trusted.json` and
`applied.json` are written exactly as before, and `state_dir/recipes/` can be
left where it is. A recipe request filed after the older runner starts is
refused by it (`unknown_kind`) with no cooldown. The daemon keeps the last
catalog the runner sent, across its own restarts too, so it goes on accepting
such requests, and nothing runs, until the recipes are removed from its
`[recipes]` table.

## State

Under `state_dir/recipes/<name>/jobs/<job>/`, one directory per recipe job
that is submitted or claimed and not yet over, holding two files that
appear at different times. The directory is removed when the job is over:
its result delivered, or the job ended without being claimed. What is under
`jobs/` is what is still open.

- `nonce.json` appears once a scope has been submitted for the job,
  whether or not it is ever approved or claimed: `{ job, runner_nonce, used
  }`, the nonce the runner drew for that scope, written before the submit
  and marked `used` after the approval verified and before anything starts.
  An approval is acted on only for that job and that nonce, and only while
  `used` is false; once the directory is gone nothing can spend the nonce.
  Writing the record compares nothing with any earlier one: a job's record
  is its own.
  If the file cannot be written, the request ends `plan_failed` /
  `journal_unavailable`; if it cannot be read at the claim, the job ends
  `recipe_failed` / `journal_unavailable`. Nothing runs in either case, and
  no other job of the recipe is affected.
- `journal.json` appears once the job has been claimed, in the same form as
  a project's below, with `kind` `recipe`, `applying` meaning the command
  had started, and one more field while `reporting`: `run`, the report to
  send (`{ exit_status, duration_ms, fields }`).

A runner from before several recipes ran at once kept one of each per
recipe, directly in `state_dir/recipes/<name>/`. That `journal.json` is
still read at start; nothing new is written to either file, and both are
left where they are.

Under `state_dir/projects/<name>/`:

- `trusted/`: the unpacked trusted tree.
- `trusted.json`: `{ digest, schema, modes }`, `modes` holding the archive
  header mode of each file of the trusted tree, which the digest covers; and
  `verified: true` when it was installed after the
  [Terraform check](#checking-terraform-approvals), left out otherwise. A
  runner from before the mark reads past it.
- `applied.json`: `{ manifest, status }`, status `applied` or `uncertain`.
- `nonce.json` and `used-plans.json`: only with
  [Terraform approvals checked](#checking-terraform-approvals). The first is
  the nonce of the last trust submitted; the second lists the digest of
  every plan an approval was spent on, and only grows. Do not delete it.
- `journal.json`: `{ job, phase, result, kind, failure }`, phase `claimed`
  (written before the claim is sent; `kind` is `trust` or `apply`, or
  `recipe` in a recipe's own journal),
  `applying` (Terraform apply started), `reporting` (the `result` and
  `failure` to send in `finish`, not yet acknowledged) or `done`.
- `install.json`, `trusted.prev/`, `trusted.prev.json`: present only while a
  newly installed trust waits for the daemon to record it.
- `plans/<job>.tfplan`: root's copy of a job's saved plan, taken as soon as
  `terraform plan` writes it. That copy is what is hashed, shown, approved
  and applied (mounted read-only over the job directory's plan file), and
  it is deleted when the job ends.

Every write is atomic: a 0600 temp file, fsync, rename, fsync of the
directory.

## Terraform runs

Terraform runs as `terraform_user` inside bubblewrap, which sees only the
job directory (read-write), the Terraform binary, `plugin_dir`, `/usr`,
`/bin`, `/sbin`, `/lib` and `/lib64` as the host has them (a link into
`/usr` is made again as a link, a real directory is bound read-only), and `/etc/ssl`, `/etc/pki` and `/etc/resolv.conf` where
present (a missing `/etc/ssl` or `/etc/resolv.conf` is warned about at
startup). Its environment is only the project's values, `TF_IN_AUTOMATION`,
`TF_INPUT`, `HOME` (the job directory), an empty `TF_CLI_CONFIG_FILE` and
`TF_CLI_ARGS_init`. A command running longer than
`terraform_timeout_minutes` is killed, with category `terraform_timeout`.
Full output goes to `log_dir/<project>/<job>.log` (0600, directories 0700),
which only the operator reads; logs older than `log_days` are pruned at
startup.

**What leaves the runner about a failure.** For a failed `terraform init`
or `plan` (the job ends `plan_failed`), the runner also reports the
text of Terraform's errors, so the agent need not ask the operator to read
the log (decided 2026-12-21). Both run with `-json`, which `init` accepts
from Terraform 1.9 on; an older Terraform fails `init` with no text. A failed
`show` reports its category only: Terraform prints the errors of `show -json`
as plain text, which the runner does not read. Each diagnostic with severity `error` yields one
entry, `<address>: <summary>: <detail>` with empty parts left out. Every run
of white space becomes one space, every character outside printable ASCII
becomes `?`, and an entry over 400 characters is cut to end in `...` within
that limit. At most 8 entries are kept, empty and repeated ones dropped. File
names and code snippets are never copied. An error from a precondition,
postcondition, check, variable validation or function call keeps its address
and summary and loses its detail, because the configuration's author writes
or steers that text. A failed apply, and every recipe
job, report a category and addresses only. An entry is dropped whole,
before it is journaled or sent, when it holds a resolved secret's whole
value, or any one line of 8 or more characters of a secret that has
several lines (a PEM key, say), in plain form, with backslash escapes
(`\"`, `\\`, `\/`, `\'`, `\n`, `\r`, `\t`, `\uXXXX`) or percent-encoded.
Other encodings (base64, hex, other escapes) are not recognized. The accepted risk: a provider can echo a value inside an error message
that is not one of the runner's secrets, and a daemon with no `[callers]`
table serves job status without authentication, so such a value would be
readable there.

## Recipe runs

What the executor does for a claimed recipe job.

A recipe's command runs as the recipe's `user` inside the same bubblewrap
sandbox, which sees only the job directory (read-write), the program, `/usr`,
`/bin`, `/sbin`, `/lib` and `/lib64` as the host has them, and the same
`/etc` entries as Terraform. (A runner built before the Linux verification
of 2026-12-23 left `/bin` and `/sbin` out, so a program that is a script
starting `#!/bin/sh` could not start in its sandbox at all.) Nothing of
Terraform's is visible. The user is looked up when the command is launched;
one that resolves to uid 0 or gid 0 is refused (`recipe_user_root`), and one
that does not exist is refused (`recipe_user_unknown`).

For a recipe with a `source` the job directory itself is not bound: the
sandbox sees the source tree (read-only, and the working directory) and
the `work` directory beside it (read-write). See
[Recipes that run from a source tree](#recipes-that-run-from-a-source-tree).

- **The program.** The runner copies the program file once into a private
  file, hashing the bytes as it copies, and takes the definition digest with
  that hash. If it differs from the digest the approver signed, nothing runs
  (`recipe_changed`). The sandbox executes that copy, mounted read-only and
  executable at the program's own path, so a file replaced or rewritten after
  the check does not change what runs. This uses bubblewrap's `--perms`
  option. The runner asks bwrap for its version before each recipe and
  refuses the run (`sandbox_unavailable`) when it is older than 0.5;
  Terraform runs do not need the option and are not checked for it. A program larger than 512 MiB is refused.
  The copy covers the program file only: an interpreter it names, or a file
  it reads, comes from the sandbox's read-only system.
- **Arguments.** The rendered argument list, one element per argument. No
  shell.
- **Environment.** Exactly the recipe's `env` table, with each secret
  resolved by `secret_command` as for a project. There is no `PATH` and no
  `HOME`: a program that needs one declares it.
- **Working directory.** The job directory, which the command can write.
  For a recipe with a `source`: the source tree, `<job dir>/tree`, which
  the command can only read, with `<job dir>/work` (`../work`) the one
  directory it can write.
- **Standard streams.** Standard input is `/dev/null`, so a read returns end
  of file. Standard output and
  standard error go to `log_dir/<recipe>/<job>.log` (0600, directories 0700)
  and nowhere else. Nothing a command prints is reported to the daemon or the
  agent. The log keeps at most 8 MiB of one run's output; past that it gets
  one line, `== output truncated: the log limit of 8388608 bytes was
  reached; the rest was not kept`, and the rest is read and thrown away, so
  the command is neither stopped nor slowed. None of the output is kept in
  the runner's memory; at most 18 chunks of 64 KiB (about 1.2 MiB) are in
  transit at once: 16 waiting for the log and one in each of the two
  threads that read the command's streams. Terraform's log has no such
  limit, as before.
- **Result fields.** The command writes `name=value` lines to file
  descriptor 3. A line is reported only when the name is in the recipe's
  `result` table, the value is at most 256 characters with no control,
  invisible, blank look-alike or text-direction character (the daemon's own
  rule for a reported value, so a finish is never refused over one), the
  value matches the field's whole pattern (the
  pattern is anchored at both ends, as parameter patterns are), the value
  does not contain a resolved secret or any one line of one (8 or more
  characters, white space at its ends aside, also when backslash-escaped or
  percent-encoded),
  and no other line names the same field. More than 16 KiB or 64 lines on
  the descriptor drops every field, and so does a resolved secret of 8 or
  more characters anywhere in what was written. Fields are reported only when the command exits 0.
- **Timeout.** A command still running after `timeout_minutes` is killed with
  its whole process group and reported as `recipe_failed`, category
  `timeout`. A nonzero exit is `recipe_failed`, category `exit_status`, with
  the status. `timeout_minutes` has no upper bound here, and `check-config`
  cannot warn about one: the runner does not know the daemon's claim
  lifetime. The daemon does not list a recipe whose `timeout_minutes` is not
  below that lifetime, and says so in its answer to the catalog upload,
  which the runner logs.

## Builds

A deployed build must never enable the `test-hooks` feature. That feature
lets this repository's tests run Terraform without the sandbox, and a
`shoephone-runner` built with it refuses to start (exit 3) unless
`SHOEPHONE_RUNNER_ALLOW_TEST_HOOKS=1`, which only the integration tests set.
`cargo build --release` does not enable it.

## Exit codes

Bands follow the house contract: under 100 is portable.

- 0: success.
- 2: usage error.
- 3: config missing or invalid, an unreadable runner key or apply journal,
  a bad `review-worker` request, a recipe program `check-config` cannot
  read, or a `test-hooks` build started without the test variable.
- 30: a review or `diff-digest` was refused.
