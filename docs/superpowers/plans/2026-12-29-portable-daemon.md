<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# Portable daemon: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: use
> superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use
> checkbox (`- [ ]`) syntax for tracking.

**Goal:** the same approval rules run as a normal program and as a
Cloudflare Worker, and the daemon can safely face the internet.

**Architecture:** the rules, routes and page move into a core crate that
touches no file, clock, task or socket. It asks two interfaces for those:
`Storage` and `Host`. The existing programs implement them with files and
tokio; a new Worker crate implements them with a Durable Object.

**Tech stack:** Rust 2024, axum 0.8, `webauthn-rs` 0.6.3, `web-time` 1,
`worker` 0.10, `h2` 0.4, wrangler (Cloudflare's command-line tool) for the
local runtime. The app is Swift, in its own repository.

**Spec:** [portable daemon design](../specs/2026-12-29-portable-daemon-design.md),
approved by the operator for planning on 2026-12-29. Read it first; "design,
part N" below means its numbered parts.

## Terms

The design's Terms block applies. Also:

- **Milestone** (`P1` to `P7`): one pull request that ends in something
  testable. `P` because `M1` to `M9` are the recipe plan's.
- **Evidence file**: `docs/evidence/P<N>.md`, what was run and what the
  review found.
- **Blob**: one large saved item (an archive, a display text) kept outside
  `state.json`.
- **Test instance**: one throwaway Durable Object, used by one test.

## Global constraints

- No milestone changes what an existing deployment does until its operator
  changes the configuration. `main` is safe to deploy after each one.
- Old and new daemons, runners, CLIs and apps work together in any order,
  except where a new setting is turned on. Only optional members are added to
  the wire. Every `deny_unknown_fields` table stays strict.
- `state.json` stays at version 1. The previous daemon must start on what the
  new one wrote, and the new one on what the previous one wrote.
- Signed texts never change in place. A new form gets a new first line.
- The core contains no `std::fs`, `std::net`, `tokio`, `eprintln!`,
  `SystemTime::now` or `Instant::now` outside tests.
- Nothing is granted on a failed write, a missing ledger line, a missing
  signature or an unknown state.
- No real host names, addresses, account names or home paths in any file or
  commit message. SPDX header on every new file.
- Project checks, all passing before every commit:

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

From P1 on, add `cargo check -p shoephone-approver --target wasm32-unknown-unknown`.
From P5 on, add `scripts/test-worker.sh`.

## How each task is done

Every task below lists its files, its interfaces and its tests. The steps are
the same for each, so they are written once:

- [ ] Write the listed tests with the listed assertions.
- [ ] Run them and see them fail for the stated reason, not a compile slip in
      the test itself.
- [ ] Implement the listed interface.
- [ ] Run the project checks.
- [ ] Commit, naming files explicitly: `portable: P<N>.<task> — <title>`.

A milestone closes with `review-swarm --close` over the whole branch, its
fixes, the evidence file and the `AGENTS.md` rows it changes. P4, P5 and P6
also get `/security-review`. Pushes, merges and anything done in a Cloudflare
account need the operator's go-ahead.

## Review focus

What the design implies but would be easy to miss, most likely first. Each is
pinned by the test named here.

1. **A plan's display text is too large for one database row.** A runner may
   submit 8 MiB. It is saved as a blob in chunks, never inside `state.json`.
   → `a_large_display_survives_a_restart` (P2.1), run on the Worker in P5.
2. **A stop lands between the approval and the claim.** The job is still
   approved, and is handed out once. → `restart_between_every_step` (P2.4)
3. **A caller's clock is wrong.** The CLI says the clocks differ and by how
   much, not "unauthorized". → `a_wrong_clock_is_named` (P4.2)
4. **A Worker is deployed with a secret missing.** Every route answers 503 and
   the log names the secret. Nothing half-works.
   → `a_missing_secret_is_named` (P5.3)
5. **The phone and the web page are both open on one request.** The second
   approval is refused as already decided and opens nothing.
   → `second_approver_is_told_it_is_decided` (P4.4)

## Status

| ID | Outcome | Depends on | Status |
|----|---------|------------|--------|
| P1 | The core is its own crate, compiles for WebAssembly, and behaves as before | none | merged (2026-12-30) |
| P2 | A restart loses no request that is waiting or in progress | P1 | merged (2026-12-30) |
| P3 | One app update: sign-in, caller name, new `trust` text, key fingerprint | none (against stubs) | merged (2026-12-30); installed, and one approval made against the running daemon, the same day |
| P4 | Sign-in for callers, the app and the web page; device changes are announced | P2 | merged (2026-12-30) |
| P5 | The Worker, its administration, and measurements on Cloudflare | P4 | merged except P5.6, the measurements on Cloudflare, which wait for an account |
| P6 | The runner checks Terraform approvals itself | P2; P3 released before it is turned on | merged (2026-12-30) |
| P7 | The guides and the final security review | P5, P6 | P7.1: the VM and home guides are published; the Cloudflare guide is written and held until P5.6; P7.2 merged in [pull request 35](https://github.com/curtisgalloway/shoephone/pull/35) |

P3 is in another repository and P6 touches mostly runner files, so P3 can run
beside P1 and P2, and P6 beside P5.

## Design coverage

| Design | Where |
|---|---|
| G1 one copy of the rules | P1; P5.2 runs one suite on both |
| G2 free account, no domain | P5.6 measures it; P7.1 |
| G3 can face the internet | P4, P5.3, P7.2 |
| G4 upgrade in place and back | P1.3, P1.5, P2.4 |
| G5 no lost request | P2, P5.2 |
| Part 1 core, storage, library | P1, P5.1 |
| Part 2 saved work | P2 |
| Part 3 sign-in | P3.1, P4 |
| Part 4 Worker, administration, device announcements | P5; announcements P4.5 |
| Part 5 runner's own check | P3.2, P3.3, P6 |
| Part 6 guides | P7 |

---

## P1 — The core becomes its own crate

Branch `portable-p1`. No behavior changes. No test assertion is edited; only
import paths and the one constructor call change. Any other test edit needs a
line in the evidence file saying why.

### P1.1 Workspace and move

**Files:**
- Modify: `Cargo.toml` (workspace; `default-members = [".", "crates/approver"]`
  so plain `cargo test`, `clippy` and `build` cover both)
- Create: `crates/approver/{Cargo.toml,src/lib.rs}`, package
  `shoephone-approver`, same version through `workspace.package`
- Move with `git mv`: `src/{api,attest,ca,config,gate,grant,job,notify,runner_auth,scope,server,store,text,words}.rs`
- Create: `crates/approver/src/approver_key.rs`: `public_key_text` from
  `src/runner/approval.rs`, unchanged
- Move into the core: `MAX_PATH_CHARS` and `is_hostile_char` (to `text.rs`),
  `args_digest` (to `scope.rs`)
- Modify: `src/lib.rs`: `pub use shoephone_approver::{api, attest, ...}`, so
  every `shoephone::server::...` path keeps working

**Interfaces:** root feature `test-hooks` enables
`shoephone-approver/test-hooks`. The runner re-exports the moved helpers from
where they were. `assets/approve.html` stays where it is. The core takes its
version from its own `CARGO_PKG_VERSION`, not from `exit.rs`.

**Tests:** the whole existing suite, unedited. `tests/test_hooks_guard.rs`
still proves a normal build has no test route.

### P1.2 Clock, log and host

**Files:** create `crates/approver/src/host.rs`, `src/native.rs`; modify every
core module's time imports, `src/bin/shoephoned.rs`.

**Interfaces:**

```rust
// host.rs. web_time's types are std's own on a normal machine, so no
// signature or test changes there.
pub use web_time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub trait Host: Send + Sync {
    fn now(&self) -> SystemTime;
    fn monotonic(&self) -> Instant;
    /// One line for the operator: stderr, or the Worker's log.
    fn log(&self, line: &str);
    /// Send in the background. Never blocks, never fails the caller.
    fn deliver(&self, batch: Vec<PushRequest>);
}

pub struct Secrets { pub ca_key: String, pub apns_key: Option<String> }

impl Daemon {
    pub fn new(config: Config, secrets: Secrets, storage: Box<dyn Storage>,
               host: Arc<dyn Host>) -> Result<Self, String>;
}

// src/native.rs
pub fn daemon(config: Config) -> Result<Daemon, String>;
pub fn spawn_reaper(daemon: &Arc<Daemon>);
```

`Config::from_toml(&str)` stays in the core; `from_file` and reading secret
files move to `native.rs`. Randomness stays `ca::OsEntropy`: the `getrandom`
crate picks the platform's source in both builds.

**Tests:** `native::daemon` replaces `Daemon::new(config)` in the three test
harness calls. New: `a_config_parses_from_text`.

### P1.3 Storage

**Files:** split `store.rs`: types and pure functions stay in the core; the
file code moves to `src/file_storage.rs`. Create
`crates/approver/src/storage.rs`, `tests/storage_suite.rs`.

**Interfaces:** object-safe, one method per operation `Store` has today, all
returning `Result<_, String>`:

```rust
pub trait Storage: Send + Sync {
    fn load_state(&self) -> Result<Option<String>, String>;
    fn save_state(&self, json: &str) -> Result<(), String>;
    fn clear_state(&self) -> Result<(), String>;
    fn append_ledger(&self, entries: &[LedgerEntry]) -> Result<(), String>;
    fn read_ledger(&self, before: Option<u64>, limit: usize) -> Result<Vec<LedgerEntry>, String>;
    /// Facts about these ids only, so a Worker need not read its whole ledger.
    fn ledger_facts(&self, ids: &BTreeSet<u64>) -> Result<LedgerFacts, String>;
    fn update_trusted(&self, f: &mut dyn FnMut(&mut Vec<TrustRecord>) -> Result<(), String>) -> Result<(), String>;
    // and: next_id, devices, trusted, enroll code: load, save and clear as today
    /// Run `f`; keep all of its writes or none. Files run `f` directly.
    fn atomic(&self, f: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String>;
}
```

`FileStorage` keeps today's formats, modes, `fsync` and write order byte for
byte. `Daemon::with` returns `Result<T, Fail>`: always `Ok` on files, as
today.

**Tests:** `storage_suite::run(make: impl Fn() -> Box<dyn Storage>)`, called
for files and for an in-memory storage with `fail_next(op)`:
- `ledger_pages_backward`: 5 lines, limit 2 → seqs `[4,5]`, `[2,3]`, `[1]`, `[]`
- `facts_cover_only_the_asked_ids`
- `a_failed_update_leaves_trusted_unchanged`
- `files_written_by_the_last_release_load`: fixtures made by `f5b2a08`
- `a_kill_with_a_failing_disk_still_closes_the_window` (files' rule, today's)

### P1.4 Push

**Files:** `notify.rs` keeps wording, payloads and the signed token; sending
moves to `src/native_push.rs`.

**Interfaces:**

```rust
pub struct PushRequest { pub channel: Channel, pub url: String,
                         pub headers: Vec<(String, String)>, pub body: Vec<u8> }
pub enum Channel { Ntfy, Apns }
/// What to log about an answer; `None` when it was accepted.
pub fn outcome(channel: Channel, status: u16, body: &[u8]) -> Option<String>;
```

**Tests:** existing notify tests keep their assertions, now on `PushRequest`
where they checked a sent request. New: `an_apns_410_says_the_app_re_registers`.

### P1.5 The newer sign-in library

**Files:** `Cargo.toml` (`webauthn-rs = "0.6.3"`, `[patch.crates-io]`),
`third_party/webauthn-rs-core/` (published 0.6.3 plus the two clock lines, its
MPL-2.0 license text, and a `PATCH.md`), `scripts/check-vendored.sh`.

**Tests:**
- `devices_enrolled_under_0_5_load_and_write_back_the_same`: fixture
  `tests/fixtures/devices-0.5.5.json`, made with the software key
- `check-vendored.sh` downloads the published crate, checks it against the
  checksum recorded in `PATCH.md`, and fails if any file but `Cargo.toml`, `src/core.rs` and `src/interface.rs` differs, or
  if the diff is not the recorded one

The upstream pull request is prepared and shown to the operator; opening it
needs their go-ahead.

### P1.6 Keep the boundary

**Files:** `crates/approver/clippy.toml` (`disallowed-methods`,
`disallowed-types`, `disallowed-macros` for the list in Global constraints),
`.github/workflows/ci.yml` (WebAssembly check, vendored check), `AGENTS.md`
rows "HTTP stack" and "Approver binding", `README.md` build section.

**Test:** add `std::fs::read("x")` to a core module, see clippy fail, remove
it. Record the output in the evidence file.

**P1 is done when** the suite passes, the release build's `shoephoned` starts
on a copy of a state directory written by `f5b2a08`, and that older build
starts again on the same directory afterward.

---

## P2 — Save work in progress

Branch `portable-p2`.

### P2.1 Blobs

**Files:** `storage.rs`, `file_storage.rs`, `server.rs`.

**Interfaces:** `Storage` gains `save_blob(&self, name: &str, bytes: &[u8])`,
`load_blob(&self, name) -> Result<Option<Vec<u8>>, String>`, `remove_blob`,
`blob_names() -> Result<Vec<String>, String>`. Names are `archive-<job id>`
and `display-<job id>`; files are `state_dir/blobs/<name>`, directory 0700,
files 0600. `Inner::archives` goes; archives and displays are read from
storage when asked for. A blob is written before the state that names it, and
removed when `prune_jobs` drops its owner's need for it. At start, blobs no
restored job needs are removed.

**Tests:** in the storage suite: `a_blob_of_16_mib_round_trips`,
`a_blob_name_with_a_slash_is_refused`. In `tests/restart.rs`:
- `a_large_display_survives_a_restart`: an 8 MiB submit, restart, then
  `/api/pending` returns the same text
- `an_orphan_blob_is_removed_at_start`

### P2.2 Jobs and attests are restored by the ledger's word

**Files:** `job.rs`, `attest.rs`, `grant.rs` (`LedgerFacts`), `store.rs`,
`server.rs` (`SavedState`).

**Interfaces:**

```rust
impl Jobs {
    pub fn snapshot(&self) -> JobsSnapshot;
    /// Jobs the ledger does not back are dropped and returned for the log.
    pub fn restore(&mut self, s: JobsSnapshot, facts: &LedgerFacts) -> Vec<Dropped>;
}
impl Attests { /* the same pair */ }
```

| Saved as | Kept only if the ledger shows |
|---|---|
| queued, working, waiting | requested, and no verdict or end |
| approved | requested and approved, and no end |
| claimed | requested and approved, and no end |
| done | nothing needed: it can grant nothing |
| attest waiting | requested, and no verdict |
| attest approved | requested and approved |

A job is also dropped if its project or recipe now has another runner or none.
`Grants::restore` takes the gate's holder from all three kinds: a slot whose
holder was dropped is freed. `SavedState` gains `#[serde(default)]` fields:
`jobs`, `attests`, `meta`, `summaries`, `claimed`, `approvals`, `runs`,
`catalogs`. `Storage` errors while saving them follow `persist_state`'s rule.

**Tests:** one unit test per table row, both directions, plus
- `a_restored_job_holds_the_gate`: a new SSH request is `busy`
- `a_job_whose_ledger_line_is_missing_is_dropped_and_frees_the_gate`
- `a_state_file_edited_to_approved_grants_nothing`
- `a_project_moved_to_another_runner_drops_its_job`

### P2.3 A claim is saved before it is answered

**Files:** `server.rs` (`runner_claim`), `job.rs`.

**Interfaces:** `Jobs::unclaim(&mut self, id: u64) -> bool`, used only when the
save fails under the same lock. The reply is then `state_unavailable`, HTTP
503, and nothing is handed out.

**Tests:**
- `a_claim_that_cannot_be_saved_is_refused_and_can_be_retried`
- `a_claimed_job_is_never_handed_out_after_a_restart`: claim, restart, claim
  again → `already_claimed`; `finish` still records the result

### P2.4 Ceremonies, certificates, nonces, and the restart test

**Files:** `server.rs`, `runner_auth.rs`, `tests/restart.rs`,
`tests/common/mod.rs`.

**Interfaces:** `SavedState` gains `approve`, `enroll`, `certificates`,
`nonces`. `Verifier::saved(&self) -> Vec<SavedNonce>` and
`restore(&mut self, now, mono, Vec<SavedNonce>)`; `verify` takes
`keep: Keep`, where `Keep::Memory` is for `/api/runner/poll` and every GET and
`Keep::Saved` for the rest. A restored nonce is kept for a further 130 s.

`common::start_forgetful(config)` serves each request with a daemon built
fresh from the state directory. `SHOEPHONE_TEST_RESTART=1` makes
`start_config` use it.

**Tests:**
- `restart_between_every_step`: SSH grant with renew, trust, apply, recipe and
  attest, each from request to end
- `a_replayed_submit_is_refused_after_a_restart`
- `renew_after_a_restart_returns_the_same_certificate`
- `an_expired_ceremony_is_not_restored`
- `the_previous_release_starts_on_this_state`: checks out `f5b2a08` into a
  temporary worktree in CI's upgrade job, builds it, and runs both directions
- the HTTP suites `webauthn`, `loop`, `jobs`, `recipe_jobs` pass with
  `SHOEPHONE_TEST_RESTART=1` in CI

**P2 is done when** those pass and `AGENTS.md`'s "Persistence" row says what is
now saved, that saved jobs hold recipe parameters and Terraform variables, and
that a rollback leaves `state_dir/blobs/` to be removed by hand.

---

## P3 — One app update

Repository `shoephone-app`, branch `portable-daemon`. Tests use the stub
server the app's tests already have. Nothing here needs a new daemon.

### P3.1 Sign in on every request

**Files:** `Shoephone/DaemonClient.swift`, `ShoephoneTests/DaemonClientTests.swift`.

**Interfaces:** with an enrolled record, every request carries
`shoephone-device: <credential id, base64url>` and
`shoephone-device-secret: <the enrollment secret>`. Enrollment requests carry
neither. A 401 with code `reenroll_required` shows the existing enroll-again
message.

**Tests:** `everyRequestCarriesTheDeviceHeaders` over every method of
`DaemonClient`; `enrollmentCarriesNone`; `anOldDaemonStillWorks`.

### P3.2 The second `trust` text, and who is asking

**Files:** `JobScope.swift`, `JobVerifier.swift`, `JobContent.swift`, the three
approval views, `Fixtures/job-scope-vectors.json`.

**Interfaces:** `TrustScope.runnerNonce: String?`. When present, the text is
`shoephone-trust-v2`: the v1 lines, then `runner_nonce=<64 hex>`, then
`nonce=`. When absent it is v1, byte for byte. `caller: String?` on each
pending view is shown as "Signed in as", above and apart from what the
requester says about itself, which stays marked as unverified.

**Tests:** the shared vectors, both forms; `aBadRunnerNonceIsRefused`;
`aCallerNameIsShownApartFromTheRequester`.

### P3.3 The key's fingerprint, and new notices

**Files:** settings screen, `PasskeyStore.swift`, `NotificationSettings.swift`.

**Interfaces:** `fingerprint(point: Data) -> String`: SHA-256 of the 65-byte
public key, first 16 bytes, as eight groups of four lowercase hex digits
separated by spaces. Push kinds `device_added` and `device_removed`, always on.

**Tests:** `fingerprintMatchesTheSharedVector`, from
`tests/fixtures/approver-key-vectors.json`, which P6.3 also uses.

**P3 is done when** the app's tests pass and the operator has installed it and
approved one request against their existing daemon.

---

## P4 — Sign-in

Branch `portable-p4`. With no `[callers]` table, every reply is what it was.

### P4.1 One table of routes

**Files:** create `crates/approver/src/access.rs`; modify `server.rs`.

**Interfaces:**

```rust
pub enum Who { Open, Caller, Device, CallerOrDevice, CallerOrRunner, Runner }
pub struct Route { pub method: Method, pub path: &'static str, pub who: Who,
                   pub body_limit: usize, pub keep: Keep }
pub const ROUTES: &[Route];
/// Who signed the request; a handler reads it from the request's extensions.
pub enum Identity { Nobody, Caller(String), Device(String), Runner(String) }
```

The router is built from `ROUTES`, so a route cannot exist without an entry.
One middleware reads at most `body_limit` bytes, checks the sign-in and only
then lets a handler parse anything.

| Who | Routes |
|---|---|
| Open | `/`, `/api/enroll/*`, `/api/signin/*` |
| Caller | `status`, `request`, `request/{id}`, `issue`, `trust`, `apply`, `run`, `recipes`, `attest`, `attest/{id}` |
| CallerOrRunner | `job/{id}`; a runner sees only its own jobs |
| CallerOrDevice | `kill`, `decline` |
| Device | `pending`, `ledger`, `approve/*`, `push/*` |
| Runner | `runner/*`, always signed, as today |

**Tests:** `tests/access.rs`, driven by `ROUTES`:
- `with_no_callers_table_nothing_needs_sign_in`
- `every_route_refuses_nobody_the_wrong_kind_a_replay_and_a_stale_time`: each
  → 401, and the ledger and pending request are unchanged
- `an_oversized_unsigned_body_is_not_read`

### P4.2 Callers

**Files:** `config.rs`, `runner_auth.rs` (shared code becomes
`request_auth.rs`), `client.rs`, `src/bin/shoephone.rs`,
`src/runner/client.rs`, `SKILL.md`.

**Interfaces:**
- `[callers.<name>] public_key = "ssh-ed25519 ..."`; the name is a slug.
- Headers `shoephone-caller`, `-signature`, `-timestamp`, `-nonce`. Text's
  first line `shoephone-caller-v1`, SSHSIG namespace `shoephone-caller`,
  otherwise the runner's format, 60 s skew.
- `shoephone keygen --name <name>` writes
  `$XDG_STATE_HOME/shoephone/caller_ed25519`, mode 0600, refuses to overwrite,
  and prints the table to paste. The CLI signs whenever that file and
  `caller = "<name>"` in its config exist.
- A 401 `clock_skew` reply carries the daemon's time. All sign-in failures map
  to exit status `AuthNeedsHuman`.
- The runner signs `GET /api/job/{id}` with its own key.

**Tests:** `a_runner_signature_is_not_a_callers` and the reverse;
`a_wrong_clock_is_named`: message contains "clock" and the difference;
`doctor_reports_a_key_the_daemon_does_not_know`; `keygen_never_overwrites`;
`an_old_daemon_accepts_a_signing_cli_and_runner`.

### P4.3 The caller's name reaches the person and the ledger

**Files:** `grant.rs`, `job.rs`, `attest.rs`, `api.rs`, `store.rs`,
`assets/approve.html`.

**Interfaces:** optional `caller` on `Pending`, `Job`, `Attest`, the three
pending views, and `LedgerEntry` for requested, declined and killed lines. It
is never part of a signed text.

**Tests:** `the_verified_caller_is_shown_beside_the_claimed_requester`;
`a_ledger_line_without_a_caller_is_byte_identical_to_before`;
`the_page_shows_a_caller_as_text` (a name cannot inject markup).

### P4.4 The app and the web page

**Files:** create `crates/approver/src/signin.rs`; modify `server.rs`,
`assets/approve.html`, `tests/page.rs`.

**Interfaces:**
- App: the two P3.1 headers, checked with `check_push_secret`'s constant-time
  comparison. A device with no stored secret gets `reenroll_required`.
- Page: `POST /api/signin/start` returns a WebAuthn challenge and `sealed`:
  the ceremony state and its expiry with an HMAC-SHA256 under a random key
  kept in storage (`load_or_create_seal_key`). `POST /api/signin/finish`
  returns a cookie: 32 random bytes, `HttpOnly`, `SameSite=Strict`, `Path=/`,
  12 hours, `Secure` when `rp_origin` is https.
- The challenge is SHA-256 of `shoephone-signin-v1\nnonce=<64 hex>\n`, so it
  can never equal an approval's.
- `SavedState.sessions` holds the cookie's SHA-256, the credential id and the
  end time. `SavedState.signins` holds used sign-in nonces until they expire.
- Page requests need `content-type: application/json` and, when the browser
  sends `Origin`, one equal to `rp_origin`.
- With `[callers]` on, an enrollment code is 26 characters (130 random bits),
  and wrong guesses are not counted.

**Tests:**
- `a_sign_in_signature_approves_nothing` and `an_approval_signs_nobody_in`
- `one_sealed_sign_in_opens_one_session`; `an_edited_seal_is_refused`
- `forgetting_a_device_ends_its_sessions`; `a_session_survives_a_restart`
- `a_thousand_strangers_do_not_block_a_sign_in_or_an_enrollment`
- `second_approver_is_told_it_is_decided`
- `a_request_from_another_site_is_refused`

### P4.5 Announce device changes

**Files:** `store.rs`, `notify.rs`, `server.rs`, `src/bin/shoephoned.rs`.

**Interfaces:** ledger kinds and push kinds `device_added`, `device_removed`;
the ledger's `host` holds the device name. The push ignores each device's
chosen kinds and skips the device concerned. `forget` at the console writes
the ledger line and `Storage::queue_announcement(kind)`;
`take_announcements()` at the next start sends them.

**Tests:** `enrolling_tells_every_other_device`;
`forgetting_at_the_console_is_announced_at_the_next_start`, once only.

**P4 is done when** those pass, `AGENTS.md`'s "Unauthenticated agent-side
endpoints" and "Enrollment" rows are revised, and the evidence file lists the
order for turning it on: app, runner, CLI keys, then `[callers]`.

---

## P5 — The Worker

Branch `portable-p5`. Read the `cloudflare:durable-objects` and
`cloudflare:workers-best-practices` skills first.

### P5.1 Storage, host and entry

**Files:** create `crates/worker/{Cargo.toml,build.rs,wrangler.jsonc,src/{lib,storage,host,push,config}.rs}`.

**Interfaces:**
- `DurableStorage: Storage`. Tables: `docs(name PRIMARY KEY, json)`,
  `ledger(seq INTEGER PRIMARY KEY, id, kind, json)` with an index on `id`,
  `blobs(name, part, bytes)` in 1 MiB parts. `atomic` uses the runtime's
  synchronous transaction. All of one request's writes are inside one.
- `WorkerHost: Host`. `log` is the Worker's console; `deliver` keeps the
  object awake until sent. Apple: TLS socket and `h2`. ntfy: `fetch`.
- The object holds `RefCell<Option<Arc<Daemon>>>`. A failed commit empties it,
  so the next request starts from what was saved, and answers 503.
- Core: `Daemon::next_deadline(&self) -> Option<SystemTime>` (earliest of a
  window end with a Live Activity, a waiting timeout and a claim's end) and
  `Daemon::tick(&self)`. The alarm is set only when that time changes.
- The outer Worker answers 401 itself when a non-open route has no caller,
  device, runner or cookie header.

**Tests:** the storage suite from P1.3, inside the local runtime;
`a_failed_commit_undoes_the_ledger_line_too`; `a_kill_that_cannot_be_saved_says_so`;
`an_idle_object_has_no_alarm`.

### P5.2 One suite, two targets

**Files:** `tests/common/mod.rs`, create `scripts/test-worker.sh`, CI job
`worker`.

**Interfaces:** `common::Target { base: String }` with `restart()`,
`enroll_code(name)`, `ledger()` and `files() -> Option<&Path>`.
`SHOEPHONE_TEST_TARGET=worker` selects the local runtime. Built with
`test-hooks`, the outer Worker maps `/t/<instance>/...` to a test instance and
takes its configuration and keys from `POST /t/<instance>/setup`; without the
feature neither exists. `SHOEPHONE_TEST_RESTART=1` empties the object after
every request. A test that needs files calls `files()` and is reported as
skipped by name.

**Tests:** `webauthn`, `loop`, `jobs`, `recipe_jobs`, `restart`, `access`,
`runner_loop` and `runner_recipes` pass on the Worker, with and without
restarts. The evidence file lists every skipped test and why.
`the_release_worker_has_no_test_routes`.

### P5.3 Configuration and secrets

**Files:** `crates/worker/build.rs`, `src/config.rs`,
`src/bin/shoephoned.rs`.

**Interfaces:** the build reads the TOML file named by `SHOEPHONE_CONFIG` and
fails without it, or if it lies inside the repository. Worker secrets:
`CA_KEY`, `APNS_KEY`, `NTFY_TOKEN`, `ADMIN_TOKEN`. The build refuses `listen`,
`state_dir`, `ca_key`, `apns.key_file` and an ntfy token in the file, naming
the secret to use, and refuses a missing or empty `[callers]`.
`shoephoned init-ca --stdout` prints the private key on stdout and the
`TrustedUserCAKeys` line on stderr, and refuses when stdout is a terminal.

**Tests:** one per refused key; `a_missing_secret_is_named`;
`no_callers_does_not_build`; `init_ca_refuses_a_terminal`.

### P5.4 Administration

**Files:** create `crates/worker/src/admin.rs`, `src/remote.rs`; modify
`src/bin/shoephoned.rs`.

**Interfaces:** routes `/api/admin/{enroll,devices,forget,untrust}`, header
`authorization: Bearer <token>`. With no `ADMIN_TOKEN` they answer 404. A token
under 32 characters is refused at start. Comparison is constant-time over
SHA-256. `shoephoned remote --daemon <https url> [--token-file <file>]
(enroll --name <n> | devices [--export-keys] | forget ... | untrust <p>)`
reads the token from standard input without `--token-file`, needs no local
configuration file, and prints what the console verbs print, QR code included.
The core gains no administration route.

**Tests:** `no_token_no_routes`; `a_wrong_token_changes_nothing`;
`a_token_on_the_command_line_is_a_usage_error`; `enroll_forget_and_untrust_match_the_console`;
`the_normal_daemon_has_no_admin_routes`.

### P5.5 Archive limit and poll interval

**Files:** `server.rs`, `crates/worker/src/config.rs`,
`src/runner/{config,run}.rs`, the example runner configuration.

**Interfaces:** `Limits { max_archive_bytes: usize }` passed to `Daemon::new`;
16 MiB in the normal build; the Worker's value comes from P5.6 and starts at
4 MiB. Over it: `archive_too_large` before anyone is asked, as today. The
runner's configuration gains `poll_seconds`, default 2, allowed 1 to 30.

**Tests:** `an_archive_over_the_hosts_limit_is_refused_before_anyone_is_asked`;
`poll_seconds_out_of_range_is_refused`; the default is still 2.

### P5.6 Measure on Cloudflare

**Gate: the operator.** They create the account, log in, and approve each
deploy. The agent prepares the commands and never holds the account's
credentials. The measurements use a throwaway CA that no host trusts.

| Measure | Passes if |
|---|---|
| CPU of `approve/finish` and `issue`, 20 runs each | every run completes on the free plan |
| Largest archive | the limit is set to half of the largest that worked |
| A push to the phone | it arrives |
| One day with a runner polling every 5 s | the day's use stays under the free limits |
| One recipe and one Terraform job | both end as they do on the normal daemon |

If CPU does not fit, record it, and the guide says the paid plan is needed.
G2 is then not met, as the design's Risks table says.

**P5 is done when** both CI targets pass, the table is filled in, and the
throwaway deployment is deleted by the operator.

---

## P6 — The runner checks Terraform approvals

Branch `portable-p6`.

### P6.1 The second `trust` text

**Files:** `scope.rs`, `api.rs`, `assets/approve.html`,
`tests/fixtures/job-scope-vectors.json`.

**Interfaces:** `TrustScope.runner_nonce: Option<String>`, 64 lowercase hex.
`None` signs v1, byte for byte; `Some` signs v2 as in P3.2.

**Tests:** every existing vector unchanged; new v2 vectors, identical to the
app's file; the page signs both.

### P6.2 The runner requires a signature

**Files:** `src/runner/{config,approval,run,journal}.rs`, `server.rs`.

**Interfaces:**
- `[approval] terraform = "off" | "required"`, default `off`. `required` with
  no `[approvers]` refuses to start.
- `Approvers::verify(&self, scope: Signed<'_>, approval)`, where
  `Signed::{Recipe, Trust, Apply}` each give `bytes_to_sign`.
- The daemon keeps and hands out the approval for all three job kinds.
- With `required`: the runner draws a nonce for each `trust` and records it in
  the project's directory before submitting (`NonceRecord`); `spend` runs
  before anything is trusted. An `apply` is checked against the saved plan's
  own scope. `too_old` applies to both.
- With `required`, a job the daemon calls claimed when no claim reply arrived
  ends as `approval_unverified`, reported, with nothing run.

**Tests:** `tests/hostile_daemon.rs`, a stand-in daemon that lies:
- `no_signature_runs_nothing`, for trust and apply
- `yesterdays_trust_approval_is_refused`: same project, baseline and diff
- `another_jobs_apply_approval_is_refused`
- `a_lost_claim_reply_runs_nothing`
- `an_altered_but_valid_signature_cannot_be_spent_twice`: `(r, n−s)`
- `with_the_check_off_nothing_changes`, against the current daemon and runner

### P6.3 Fingerprints

**Files:** `approver_key.rs`, `store.rs` (`export_approver_keys`).

**Interfaces:** `fingerprint(point: &[u8; 65]) -> String`, as in P3.3, printed
as a comment above each exported table with "compare with the app".

**Tests:** the shared vector; `an_exported_table_with_its_comment_still_parses`.

**P6 is done when** those pass, the Linux root tests pass on the test host,
and `AGENTS.md`'s "Runner-side approval check" row covers Terraform.

---

## P7 — Guides and final review

Branch `portable-p7`.

### P7.1 Guides

**Files:** create `docs/hosting/{README,cloudflare,vm,home}.md`; modify
`README.md`, `docs/DESIGN.md` (glossary: core, host layer, caller, Durable
Object, blob), `SKILL.md`, and the skill's description of sign-in.

Each guide opens with who can take over the approver there (design, part 6),
then the steps, then how to check it works, back it up, and remove it. They
say in plain words:

- on the agent's own machine this is a record, not a barrier
- every host needs another way in before setup
- for other people a Cloudflare daemon is for SSH access only, because the
  phone app is not published
- a separate Cloudflare account, no tokens, no agent connector, no automatic
  deploys
- deleted jobs can be restored for 30 days by whoever holds the account

**Test:** a fresh agent with no other context follows the VM guide on a
throwaway Linux VM and the Cloudflare guide in the local runtime, from the
text alone. Every place it had to guess is fixed.

### P7.2 Security review

A review of the finished whole by a strong model that has not seen the work,
given the design's goals and "it has failed if" list, plus one other vendor's
model. Findings that let anyone gain access, approve, or read requests block
the guides. The rest are fixed or put in the backlog with a reason.

**P7 is done when** no blocking finding is open, the design's "Changes during
the build" section is written, backlog items B2, B4 and B35 are closed, B32 is
updated, and the operator has approved publishing the guides.

---

## Backlog

The one list of open obligations stays in the
[recipe plan](2026-12-09-recipe-jobs.md#backlog). New items are added there
with the next free number and the milestone that found them.
