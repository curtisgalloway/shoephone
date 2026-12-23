<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# shoephone

Phone-approved, short-lived SSH certificates for coding agents. The name is
from Get Smart: the approver is a phone, the agency is CONTROL, and the Chief
says yes or no.

## What this is

A two-tier access model for an agent that operates machines:

- **Safe tier:** a promptless, read-only account on each host, limited by
  sudoers on the host rather than by the client. Not in this repo; shoephone
  assumes it exists.
- **Dangerous tier:** an admin account reachable **only** with an SSH
  certificate from this daemon's CA. The agent requests one; a person approves
  on their phone by signing the enforced scope plus a single-use nonce; the
  daemon signs a short certificate bound to that host, that key, and the
  approved window.

| Piece | What it is |
|---|---|
| `shoephoned` | The daemon. Holds the SSH user CA and enforces the window, the per-host principal, the rate cap and the nonce. Runs on a host the agent cannot reach. |
| `shoephone` | The CLI an agent session runs. Requests, prints the match code, waits, and loads key and certificate into ssh-agent. |
| the approver | The iOS app in `shoephone-app`, or a hardware security key on the daemon's web approve page. Both speak WebAuthn. |

## Conventions

- **Rust**, edition 2024, clean under `cargo fmt` and
  `cargo clippy -- -D warnings`. Follow the official Rust style guide and API
  guidelines.
- **Apache 2.0.** Two-line SPDX header on every file, Markdown included. In a
  file with YAML frontmatter, the header goes after the frontmatter.
- **CLI contract.** Exit codes follow the bands in `src/exit.rs`: under 100 is
  portable, 100-124 belongs to this tool. `--skill` prints the root
  `SKILL.md`, compiled in with `include_str!` so it cannot drift. `--json` is
  one document on stdout; diagnostics go to stderr. Never prompt when stdin
  is not a TTY.
- **Tool-specific exit codes (100-124):** `100` plan failed (`plan_failed`),
  `101` apply failed (`apply_failed`), `102` outcome unknown
  (`outcome_unknown`: check the real state before anything else), `103`
  recipe failed (`recipe_failed`: an approved recipe run did not end with
  exit status 0). Every other outcome fits the portable bands (see
  `SKILL.md`). Record any new code here
  so the next session extends the list instead of renumbering.
- **Generic by construction.** No real hostnames, vault names, addresses or
  secrets in this repo, ever. The estate-specific deployment lives in the
  operator's private infrastructure repo.
- **American spellings.**

## Decisions

Settled with the operator on 2026-09-06, before the first line of daemon
code, and amended since. Change a decision here first, then in the code.

| Question | Decision |
|---|---|
| Approver binding | WebAuthn through `webauthn-rs` (scored 6.4, MPL-2.0, pulls in the `openssl` crate). The library picks its own random challenge, so the daemon binds it server-side: starting a ceremony snapshots the pending request's id, nonce and enforced scope, and only that snapshot reaches `Grants::approve` after the assertion verifies. First authenticator: a hardware security key on the web page. The iOS app is a second one, needing no daemon changes. No synced passkeys. |
| Windows and certificates | 60 min default window, 4 h maximum, 15 min certificates, 5 min pending timeout. Defaults live in `grant::Policy`. |
| Certificate signing | The `ssh-key` crate (default features off; ed25519, std, getrandom). CA key unencrypted in a root-only file. No `ssh-keygen` subprocess. A certificate carries one principal, the grant's serial, key id `shoephone:<host>:<serial>`, and only the `permit-pty` extension. |
| Rate cap | One pending request at a time. 6 accepted requests per rolling hour, counted per approver across every requester. |
| Decline cooldown | 5 min, doubling per consecutive strike, capped at 60 min. A timeout counts as a decline. Only an approval resets the strikes. See `Grants::cooldown_after`. |
| HTTP stack | axum on tokio, plain HTTP on a loopback or private address. A reverse proxy provides TLS. `rp_origin` must be exactly what the phone loads, over https. |
| Persistence | Enrolled devices on disk, root-only. The pending request, open windows, and the gate's slot, hourly count and cooldown are saved to `state.json` (0600, written whole after each change, after the ledger line for it) and restored at startup, so a restart or an idle stop does not close an approved window or forget a cooldown. `Grants::restore` keeps a window only if the ledger shows it approved and not killed, and a request only if the ledger shows it filed and undecided; either is dropped if its host's principal changed. A state file that fails to write is removed and the write is retried on every call and on the reaper's timer; one that fails to parse, or that the daemon cannot rewrite at startup, is ignored. All of these fall back to starting with nothing open. Known gap, accepted: if a kill's ledger line, the state write and the removal all fail, the disk then recovers, and the daemon restarts before a retry lands, the killed window is open again until its approved end. Terraform jobs, WebAuthn ceremonies in progress and the signed-certificate cache stay in memory; a restart drops them and frees a slot a job held. (Changed 2026-12-05: windows and counters used to live only in memory so that a restart failed closed. The operator gave that up so the daemon can run on a host that stops idle processes. Restarting the daemon is no longer an emergency stop; `kill` is.) |
| Notifications | Content-free push for every ledger event: request waiting, window opened, certificate issued, request declined, request timed out, window killed. This is the audit invariant below; `server::push_for` is an exhaustive match so a new event cannot skip it. (Changed 2026-09-25: declines, timeouts and issues used to stay silent, which broke that invariant.) Only a waiting request interrupts; on APNs the issued, declined and timed-out records are `passive`, and no record carries a collapse id, so one never replaces another on the phone. Two channels: an ntfy-style topic (`[notify]`) and APNs straight to the app (`[apns]`). Terraform trust and apply jobs, and recipe jobs, follow the same rule: every `JobEvent` maps to a push through `server::push_for_job` (exhaustive, no `_` arm), and only a waiting trust, apply or recipe interrupts (time-sensitive). A failed apply and an unknown outcome stay records (no collapse id) but are `active`, not passive, because they mean the real state needs checking. APNs priority follows the level: 10 for anything that makes a sound, 5 only for passive records, since a held priority-5 push often lands while the phone is unlocked and so never reaches a paired watch. Every APNs push carries `apns-expiration` (10 min for a waiting request, 24 h for a record) so APNs stores and retries it instead of relying on its unstated default. (Changed 2026-12-12 so alerts reliably reach the Apple Watch.) A change taken back by `audited_or_undo` is neither ledgered nor pushed. `shoephoned untrust` writes an `untrusted` ledger line but cannot push; the phone sees it in the ledger view. Never retried. Live Activities: the app registers each open window's activity token at `POST /api/push/activity` (same device-secret check as `push/register`; saved with the window in `state.json`, never ledgered), and `server::reap_activities` sends one APNs `liveactivity` `end` push when that window is gone, after any `with`/`audited_or_undo` call and from a 15 s timer for natural expiry; the push names no host or principal. The app badge counts only a pending request plus a waiting job, not open windows (the Live Activity shows those). Each device receives only the kinds it registered for. By default that includes opened windows, so an approval on one device is visible on the others. |
| Ledger | An append-only file on the daemon, which the app and the web page show as history. |
| CLI HTTP client | `ureq` with rustls and the platform verifier, so a private CA in the machine's trust store works. Blocking; the CLI has no async. |
| Session keys | One ed25519 keypair per host, unencrypted, mode 0600, in `$XDG_STATE_HOME/shoephone/hosts/<host>/` (default `~/.local/state/shoephone`). The certificate lands beside it as `-cert.pub`; both go into ssh-agent with `ssh-add -t` for the certificate's remaining life. |
| Test hook | The Cargo feature `test-hooks` adds `POST /api/test/approve`. Only the crate's dev-dependency on itself turns it on. A deployed build must not have it. |
| Test-hook start guard | A `shoephoned` or `shoephone-runner` built with `test-hooks` refuses to start (exit 3) unless `SHOEPHONED_ALLOW_TEST_HOOKS=1` or `SHOEPHONE_RUNNER_ALLOW_TEST_HOOKS=1` respectively. Only this repository's tests set them. In the runner, the same feature also compiles the no-sandbox Terraform path. |
| Terraform error text | Added 2026-12-21, relaxing the old rule that only resource addresses leave the runner about a Terraform failure (the operator's decision, after the agent had to ask the operator to read the runner's log for most failed plans). **The rule:** a `plan_failed` job of a `trust` or `apply` kind (the `init`, `plan` and `show` steps, before anyone is asked) carries `failure.errors`: for each Terraform diagnostic with severity `error`, `<address>: <summary>: <detail>` with empty parts left out, white space collapsed to single spaces, every character outside printable ASCII turned into `?`, at most 400 characters (a cut one ends in `...`), at most 8 entries, empty and repeated ones dropped. File names and snippets are never copied. The detail is left out, and only the address and summary kept, when the summary marks text the configuration's author wrote or can steer: a precondition, postcondition, check or variable validation (`error_message`), or a function's complaint about its arguments (`AUTHOR_WRITTEN_SUMMARIES` in `src/runner/plan.rs`); a configuration could otherwise put an encoded secret there, which the check for resolved secrets would not recognize. The constants and the cleaning live in `src/text.rs`; the runner cuts to them and the daemon refuses anything beyond them with a bad request. **Never** for a recipe job, a failed apply, a refusal or any other result: the daemon refuses `errors` there, and recipes keep the closed form (nothing a command printed is carried anywhere). An error whose text contains a resolved secret of 8 or more characters is left out whole, not masked: `categorize_masked` checks the text as Terraform wrote it, before it is cleaned and cut, and `Resolved::scrub` checks the cleaned entries again before the failure is journaled or sent. **Accepted risk:** a provider can echo a value inside an error message that is not one of the runner's resolved secrets; the list of author-written summaries is a list, so another Terraform error that repeats a value from the configuration can carry an encoded secret out, as a resource address already can, and only in a tree the operator has trusted (Terraform runs with secrets on no other); and the job status is served without authentication, so such text is readable by anyone who can reach the daemon. The field is left out of the wire form when empty, so an older daemon or runner is unaffected: an older daemon ignores it and shows none, an older runner never sends it. |
| Unauthenticated agent-side endpoints | `request`, poll, `issue`, `kill`, `decline`, `trust`, `apply`, `run`, `attest` and its poll, the recipe list (`GET /api/recipes`), and the job status (`GET /api/job/{id}`) take no credential; a job's archive, manifest and parameters text are capped in size and its status never carries a manifest value or a recipe parameter (a failed Terraform plan's bounded error text is the one exception, see "Terraform error text"). Requests are rate-capped; a certificate only ever goes to the approved public key, which is public anyway; a stranger's kill or decline fails closed and costs the requester a cooldown. Everything that opens a window needs the approver's key. Reaffirmed after the 2026-09-06 outside review: gating decline on the key would make the cheap answer expensive, and would protect only the requester from itself. |
| Kill also declines | `kill <host>` closes every window for the host and declines any request still pending for it, with the usual cooldown, so a tap a moment later cannot reopen what was just closed. From the 2026-09-06 review. |
| Two windows per host | Allowed: a second request for a host with an open window is a new approval. `issue` selects on host and key together, so each approved key gets its own window's certificate. |
| Enrollment | `shoephoned enroll --name <device>`, at the console, stores the SHA-256 of a one-time code in the root-only state dir and prints the code and a QR. The app or the web page consumes it within 10 minutes or 5 wrong guesses. The agent never sees the code. A name already enrolled is refused; `forget` works by handle, because a name identifies nobody. |
| Terraform plan approval | Design in `docs/superpowers/specs/2026-10-26-plan-approval-design.md`: `trust` and `apply` jobs, a runner that holds the credentials, and a phone approval bound to the displayed diff or plan. |
| Attest requests | Added 2026-12-10 for a message board that gates its admin actions. A service named in `[attest.<name>]` may file a statement (1 to 24 `key=value` lines and its own nonce) at `POST /api/attest`; the approver signs `shoephone-attest-v1` bytes (`crate::attest`, vectors in `tests/fixtures/attest-vectors.json`); `GET /api/attest/{id}` hands the assertion back to the requester for the service, which verifies it against the key `GET /api/status` lists under `approvers`. The daemon is a relay: it holds no approver key, so it cannot forge an attestation. Attest requests share the gate (one slot, hourly cap, cooldown), live in memory like jobs, and reuse the SSH request's push kinds (`request_waiting` and the rest), so the app's notification settings cover them. Ledger kinds `attest_requested`, `attest_approved`, `attest_declined`, `attest_timed_out`, with the service in `host`; the statement's fields are not ledgered. |
| Recipe jobs | Design in `docs/superpowers/specs/2026-12-07-recipe-job-design.md`; built in milestones, so this row says what the daemon does today. A third job kind beside `trust` and `apply`: one named command that a runner is configured to run. The daemon's `[recipes.<name>]` table gives each recipe's `runner` and whether runs may overlap (`parallel`); a recipe may not share a name with a project. Agent-side, unauthenticated like `trust` and `apply`: `POST /api/run` (recipe name, a parameters text of `name=value` lines capped at 16 KiB, a reason) and `GET /api/recipes`. Runner-side, signed like the other runner endpoints: `POST /api/runner/recipes` uploads the runner's catalog (names, descriptions, parameter declarations, definition digests, timeouts; no secret), kept in memory. A request is refused before it is queued unless the recipe is in the table and in its own runner's catalog (`recipe_unavailable` otherwise) with a timeout below `claim_ttl` (`recipe_timeout_too_long`). The daemon never reads the parameters: the runner checks them, and they are never ledgered, pushed or returned. What the approver reads is checked before it is shown: the arguments must hash to the signed digest, and every argument and secret name is printable ASCII only. A finished run reports an exit status, a duration and declared result fields in the job status, and a failure only its category with parameter names (a refusal) or an exit status (a failed run); nothing a command printed is carried anywhere, and the 2026-12-21 Terraform error text rule above never applies to a recipe. Ledger kinds `recipe_requested`, `recipe_started`, `recipe_waiting`, `recipe_ran`, `recipe_failed`, with the recipe's name in `host`; approval, refusal, decline, timeout and unknown outcome share the job kinds (`job_approved`, `plan_refused`, `job_declined`, `job_timed_out`, `outcome_unknown`). Push kinds `recipe_started`, `recipe_waiting` (the only one that interrupts), `recipe_ran` and `recipe_failed` (`active`, like a failed apply), plus the shared job kinds. Recipe jobs and catalogs live in memory like Terraform jobs. The runner's loop takes a recipe job like a trust or an apply: it checks the parameters against its own definition, submits the scope and the display, and after the claim compares the claimed scope with the submitted one and the recipe's definition digest (program file included) with the signed one before it resolves a secret or runs anything; it uploads its catalog at start and when a poll's answer asks, carries on when the daemon answers 404, and sends nothing with no `[recipes]` table. A claimed recipe runs on a worker thread of its own while the loop goes on polling, so several run at once and beside a trust or an apply, which stay on the loop's thread, one at a time (added 2026-12-14, M7; the operator's decision of 2026-12-09 to allow several to run). Only the polling thread talks to the daemon; a worker verifies the approval, spends the nonce, resolves the secrets and runs the command, and returns its outcome through its thread handle. The runner keeps its own limits whatever the daemon hands out: at most `max_running_recipes` at once (a top-level runner key, default 4) and never two runs of one recipe unless its own table says `parallel`; an approval over a limit is left unclaimed, not failed, and claimed when there is room. The loop assumes nothing about what a poll answers: every job it submitted is kept until the daemon says it is over, a job a worker is running or whose result is undelivered is never acted on again whatever the daemon hands out, and an approval whose kind does not fit its name is claimed and failed at once. A worker that panics is that job's failure only. A runner with recipes takes the first `SIGTERM` or `SIGINT` as "stop taking work and wait for running recipes"; a second ends it, and what was running is reported `outcome_unknown` at the next start. A recipe job's journal and nonce record are its own, in `state_dir/recipes/<name>/jobs/<job>/`, removed when the job is over; the one journal per recipe that an earlier runner kept in `state_dir/recipes/<name>/` is still read at start. **A runner built from M7 or later is not to be deployed until the Linux verification in M9 of the recipe plan has passed.** The character rules for recipe text live in `src/text.rs`, called by both the daemon and the runner, so the runner refuses at config load what the daemon would refuse to show. The web approve page shows a recipe (the name and the exact arguments, which it checks against the signed bytes, and, labeled as the daemon's word and not covered by the signature, the description and the secret names), applies the same character rules, keeps every space of an argument as written, and refuses to sign a scope that pins a source tree; a job kind it does not know is an unknown request that cannot be approved. The approver is shown each secret's reference as its name, so a reference is not private: the unauthenticated pending view carries it while a request waits (accepted; the alternative, the environment variable's name, is an open item for the operator in the plan's backlog). A recipe's log keeps at most 8 MiB of one run's output. The CLI has the agent-side verbs `run` and `recipes`. Not built yet: source trees. |
| Runner-side approval check | Added 2026-12-14 (recipe jobs, M5; the operator's decision of 2026-12-09). For a recipe job the runner does not act on the daemon's word alone: the daemon keeps the approver's assertion and the job's nonce with an approved recipe job (in memory, set only by a verified ceremony, never by the test hook) and hands them over once, in an optional `approval` member of the claim's answer; a trust's or an apply's answer is unchanged. The runner (`src/runner/approval.rs`) rebuilds the signed bytes from the scope it submitted and the runner nonce it drew, and checks the credential id and ES256 signature against the `[approvers.<handle>]` tables of its own configuration, the relying-party id and origins of its `[approval]` table, user presence, the backup flags (no synced passkeys, unless `allow_synced_credentials`), and the client data's type and challenge. It verifies directly with `ring`, already present through rustls, because `webauthn-rs` verifies only against ceremony state it made itself. User verification is not required and the signature counter is not used, as in the daemon's own policy for the first and because the runner sees only some approvals for the second; a replay is stopped by the runner nonce, recorded for its job in `state_dir/recipes/<name>/jobs/<job>/nonce.json` before the submit and spent once before anything starts (one record per job since M7, so every job's assertion is checked against that job's own scope and nonce, each nonce is spent once, and the age limit applies per job). Every failure ends the job `recipe_failed` / `approval_unverified` with nothing run, the reason only in the runner's log. Fail closed, with no switch: no approval with the claim (an older daemon, the test hook, a lost claim reply) runs nothing, and with no approver listed a recipe job ends `plan_failed` / `no_approver_keys` before anyone is asked. `shoephoned devices --export-keys`, at the daemon's console, prints the tables (credential ids and public keys, nothing else). The runner also puts its own age limit on an approval (`[approval] max_age_minutes`, default 15, measured from the submit on its monotonic clock and on its wall clock, either one refusing, so time spent suspended counts; a wall clock that went backwards refuses too), so a daemon cannot hold one and release it later; and the daemon refuses a recipe approval from a device with no ES256 key, which a runner could never list. **What this proves and what it does not:** it proves that a listed device signed these exact bytes for this job. It does not prove what the person was shown: the web approve page is served by the daemon, so a daemon under someone else's control can show one request while the key signs another, and one tap then runs a recipe of its choosing. An approver with its own display code that the daemon does not serve (the app, once it handles recipes) narrows that. The keys' own source is also the daemon's host: `--export-keys` reads the daemon's device file, so it is run at enrollment and each table is confirmed by one approval from the device (see `RUNNER.md`, "Approver keys"). Not covered: the same check for `trust` and `apply`. |
| Runner channel | The runner refuses a daemon URL that is not `https://`, unless the host is loopback, because it acts on what the daemon says. |
| Claimed-job lifetime | A claimed job the daemon never hears from lapses to `outcome_unknown` after `claim_ttl` (default 3 h, set with `[policy] claim_ttl_minutes`). The runner journals every claim and result and re-sends. |
| Root re-review | The runner's root process recomputes the trust review itself (diff digest and counts) and refuses `review_inconsistent` on a mismatch with the worker. This is why root parses archive content. |
| `trust` archive | The whole repository at `HEAD`, from the repo root, gzipped in the CLI. Tracked changes refuse with exit 3; a gzip over 16 MiB refuses with exit 30. Git runs with a cleared environment plus `PATH` and `HOME`. |
| Build status | Grant state machine, CA signing, HTTP surface with WebAuthn and ledger, the five CLI verbs plus `trust` and `apply`, the runner, and both push channels are done and tested. Deployment lives in the operator's infrastructure repo. |

## Security invariants

Do not relax these in code.

- The daemon treats every byte from the CLI as untrusted. The approver sees
  the daemon's enforced scope, never the request's prose.
- The approver's signature covers the enforced scope **and** the nonce. A
  signature over the nonce alone is rejected.
- No certificate outlives the approved window. Renewals inside the window go
  only to the public key that was approved.
- The rate cap is per CA and per approver, never keyed on anything the
  requester chooses. A decline costs a cooldown.
- The daemon never holds a credential to any host it signs for. Revocation is
  a kill switch that closes the window, so no new login works after one
  certificate lifetime. It does not end a session already open; that is a
  host-side limit.
- Terraform runs with credentials only at a project's one trusted revision,
  and only with a manifest that passed that revision's schema.
- An apply grant applies only the saved plan whose digest the approver
  signed, at most once.
- A recipe's command starts, and its secrets are resolved, only after the
  runner itself has verified the approver's assertion over the scope and
  runner nonce it submitted, against a device key in its own configuration,
  within the runner's own time limit. The daemon's word that a job is
  approved is not enough, and no configuration turns the check off. This
  proves which bytes a listed device signed. It does not prove what the
  person was shown: the web approve page is the daemon's, so do not rely on
  this check against a daemon that is trusted less than the runner until
  the approver is something the daemon does not serve.
- Nothing that can hold a credential is returned to the agent or written to
  the daemon's ledger. The one bounded exception is a failed Terraform plan's
  cleaned error text (Decisions, "Terraform error text"), which is dropped
  whole when it contains a resolved secret and never applies to a recipe or
  an apply.
- Every issuance, renewal, decline, and kill is reported to the approver's
  device. The daemon's own logs are not the audit trail.

## Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

CI runs the same steps, then runs the binary with stdout piped, stdin closed
and `NO_COLOR=1`, and asserts on exit codes. Those four conditions are an
agent's environment.
