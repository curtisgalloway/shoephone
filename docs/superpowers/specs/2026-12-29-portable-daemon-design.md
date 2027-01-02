<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# One approver, two builds: a normal program and a Cloudflare Worker

Status: approved by the operator for planning, 2026-12-29. All six parts are
built, though the Worker has never been deployed; what was built differently is in
[Changes during the build](#changes-during-the-build), which wins over the text
above it.
Decisions marked **(operator)** were made by the operator; **(proposed)**
marks the author's own calls, each open to change in review.

## Terms

- **Daemon** (`shoephoned`): the service that takes requests, shows them to
  the approver, checks the approver's signature and signs SSH certificates.
- **Approver**: the person's device, either the phone app or a hardware
  security key used on the daemon's web page.
- **Caller**: a program that asks for something: the `shoephone` command an
  agent runs, or another service that wants a statement signed.
- **Runner**: a separate Linux host that holds credentials and carries out
  approved Terraform changes and recipes (named commands).
- **CA key**: the private key that signs every certificate. Whoever holds it
  can log in to every host that trusts it.
- **Ledger**: the append-only record of every request and decision.
- **Worker**: a program Cloudflare runs on request, with no server to manage.
  It has no disk and may be stopped whenever it is idle.
- **Durable Object**: the part of a Worker that keeps state. There is one
  instance, handling one thing at a time, with its own small database.
- **Alarm**: a wake-up a Durable Object sets for itself.
- **Core**: the code both builds share. **Host layer**: the thin part that
  differs between them.

## Why

The operator wants a setup they can recommend to other people
**(operator)**, 2026-12: "I'm looking for a hosted solution I could recommend
to others who want to deploy it." And the shape of it, 2026-12-29: "we just
make the service generic enough to run anywhere, on Cloudflare, a Cloud VM,
or local machine."

Today the daemon needs a Linux machine that is always on, a reverse proxy,
and a network its callers can be trusted on. That suits its author's network
and few others.

## Goals

- **G1** The same approval rules run in both builds, from one copy of the
  code.
- **G2** A person with a free Cloudflare account, no domain and no server can
  run the approver.
- **G3** The daemon can face the internet: a stranger can neither read
  requests nor file, decline or cancel them.
- **G4** An existing deployment can upgrade in place, change no
  configuration, keep its enrolled devices, and go back to the old version.
- **G5** A Worker stopped at any moment loses no request that is waiting or
  in progress.

## Non-goals

- Moving the operator's own daemon to Cloudflare. It stays where it is.
- Running the runner on Cloudflare. It needs a real Linux host. It can poll a
  daemon anywhere.
- Several people or teams sharing one daemon. One deployment, one approver
  group, as today.
- A Fuchsia build, a container image, prebuilt release downloads, or
  publishing the phone app. The design does not block them.

**It has failed if** the security rules exist in two versions, if hosting it
gives an agent a new route to the CA key, or if the existing deployment has
to change to keep working.

## Approaches

| Approach | For | Against |
|---|---|---|
| **One codebase, two builds** | One copy of the security rules. Runs free on Cloudflare, and as a normal program anywhere else. | The code must be split into core and host layer first. |
| One container image everywhere | Almost no code change for a VM. | Cloudflare's container service is paid, and its disk is wiped on restart, so storage would have to change anyway. |
| A second version written for Cloudflare | Fits the platform naturally. | Every security rule exists twice and must be kept in step. |

**(operator)** 2026-12-29: one codebase, two builds.

## What the trial showed

A throwaway copy of the server was compiled for Workers and run in
Cloudflare's local test runtime.

| Question | Result |
|---|---|
| Does it compile and run? | Yes. About 1.7 MB compressed. |
| Does the whole ceremony work? | Yes: enrollment, a forged approval refused, a real one accepted, a certificate issued. The existing command-line client worked unchanged. |
| Does state survive a stop? | The enrolled device and the open window did. |
| Can it reach Apple's push service? | Yes, over HTTP/2 on a direct TLS connection. Apple refused the push only because no credentials were sent. The ordinary Worker `fetch` failed in the local runtime. |
| Do enrolled devices carry over? | A device enrolled by today's daemon loads in the newer sign-in library and is written back identically, and the reverse. Tested with one software key of the kind the phone uses. |

**Not tested:** a real Cloudflare deployment; a delivered push; Terraform and
recipe jobs; CPU use against the free plan's limit; alarms.

## Design

### 1. Split the code into a core and a host layer

```
shoephone/                  root package: shoephone, shoephoned, shoephone-runner
  crates/approver/          the core: rules, routes, pages, wire formats
  crates/worker/            the Cloudflare build
```

The root package keeps its name, its three programs and its build commands,
so existing install scripts keep working. `crates/worker` is left out of the
default build.

**The core** takes everything that decides or displays: `grant`, `gate`,
`job`, `attest`, `scope`, `api`, `runner_auth`, `text`, `words`, `ca`, the
routes and handlers of `server`, the approve page, configuration checking,
and the wording and headers of each push. A few helpers the daemon borrows
from `src/runner/` move there too.

The core never opens a file, starts a task, opens a connection or reads the
clock. It asks the host layer:

| Need | Normal program | Worker |
|---|---|---|
| Storage | Files in the state directory, exactly as today | The Durable Object's database |
| Clock | System clock, plus one that never jumps | The Worker's clock |
| Push delivery | `reqwest` and `ureq`, as today | A TLS connection for Apple, `fetch` for ntfy |
| Timer | Every 15 seconds, as today | An alarm at the next deadline only |
| Secrets | Root-only files | Worker secrets |
| Randomness | Operating system | The Worker runtime |

CI enforces the boundary: the core must compile for WebAssembly, and a lint
refuses direct use of files, clocks and tasks in it.

**Storage** is an interface with the operations `Store` has today, not a
general file system. The order of writes stays: ledger first, then the id
counter, then the state. On files, today's formats and guarantees do not
change. In the Durable Object, the writes of one call are committed together
or not at all, and the reply is held until they are. That closes the known
gap in `AGENTS.md` where a killed window could reopen after several disk
failures in a row. If the commit fails, the object restarts from its last
good state and the caller gets an error, never a success. One rule differs
as a result: today a kill holds in memory even when the disk refuses it, but
in the Worker a kill whose commit fails has not happened. The error says so,
and the person repeats it.

**The sign-in library** moves from `webauthn-rs` 0.5.5 to 0.6.3 in both
builds. 0.6 needs no OpenSSL, which is what lets it run in a Worker. Version
0.6.3 reads the system clock in two places, which stops a Worker. The fix is
two lines. It is offered upstream, and until a release has it the repository
carries a patched copy, with a check in CI that the copy differs from the
published version only there.

### 2. Save work in progress

Cloudflare removes an idle object from memory after about 10 seconds, and can
restart a busy one at any time. Today only SSH requests and windows are
saved. Both builds will save the rest:

| Saved | Notes |
|---|---|
| Terraform, recipe and attest jobs | Including the approver's signature waiting for the runner |
| A trust job's source archive | Stored separately, removed when the runner no longer needs it |
| A half-finished enrollment or approval | Dropped after 2 minutes, as today |
| Recipe results | Dropped with their job, as today |
| Each runner's recipe catalog | Replaced when the runner uploads a new one |
| Certificates already issued for an open window | So a repeated request gets the same one back, not a second one |
| Web page sessions | See part 3 |
| Used request nonces | Only for requests that change something |

- **A restart must never grant anything.** The rule that protects windows now
  covers jobs: an approved job is restored only if the ledger shows it
  approved and not finished. Anything that does not match is dropped.
- **No job is handed out twice.** A claim is refused unless "claimed" has been
  saved first. A claimed job can end only by the runner's report or as
  `outcome_unknown`.
- Saved jobs hold recipe parameters and Terraform variable files. Until now
  those were only in memory. They are stored as privately as `state.json` and
  removed with the job. On Cloudflare, whoever controls the account can
  restore the database to any point in the last 30 days, removed jobs
  included. The guide says so.
- `state.json` keeps its version number and gains optional fields. The
  previous daemon ignores them, so going back loses only jobs in progress,
  which is what any restart does today.
- Polls are signed but their nonces stay in memory. Saving them would exceed
  the free plan's daily write limit, and replaying one changes nothing the
  runner's next poll would not.

### 3. Sign-in for everyone who talks to the daemon

Today most routes take no credential, which `AGENTS.md` accepts for a private
network. On the internet, a stranger could read host names and reasons, use
up the hourly limit, or decline everything.

Sign-in turns on when the configuration has a `[callers]` table. Without one,
the normal program behaves as it does today. The Worker refuses to start
without one.

| Who | How it signs in | What it may do |
|---|---|---|
| Caller | Signs each request with its own ed25519 key, in the format the runner already uses, under a separate name so neither signature passes for the other | File, poll, renew, kill, decline, read status and job results |
| Phone app | Sends its credential id and the secret it was given at enrollment | Read what is waiting and the ledger, approve, decline, kill, register for push |
| Web page | One tap of the security key opens a 12-hour session, held in a cookie scripts cannot read | Same as the app, except push |
| Runner | As today, and it now also signs its job status check | As today |
| Nobody | | Load the empty page, start a sign-in, or enroll with a valid one-time code |

- Every caller may use every caller route. Limiting a caller to some routes
  is left for later: asking is all a caller can do, and approval still needs
  the person.
- `shoephone keygen` makes the caller's key and prints the table to paste.
  `shoephone doctor` checks it.
- **A stolen caller key can ask, read job results and cancel. It cannot
  approve.** A certificate still goes only to the session key that was
  approved.
- The caller's verified name is shown to the approver and written to the
  ledger, beside what the requester says about itself. That is how a person
  tells which key to remove.
- A web sign-in and an approval are separate ceremonies. A sign-in signature
  can never approve anything. Forgetting a device ends its web sessions.
- **Strangers cannot block a sign-in or an enrollment.** An unfinished sign-in
  is kept in the visitor's own browser, sealed by the daemon, so there is no
  shared slot to occupy. With sign-in on, the enrollment code is too long to
  guess, and wrong guesses no longer cancel it.
- The phone already holds its secret, so it does not enroll again. A device
  enrolled before those secrets existed must; the daemon already names such
  devices when it starts. The app needs an update to send the secret, and the
  updated app still works with an older daemon.
- A runner must be upgraded before sign-in is turned on, because today's
  runner reads job status without signing.

### 4. The Cloudflare build

A small outer Worker drops requests that carry no sign-in at all, except to
the open routes, and passes the rest to the one Durable Object. That object
runs the core.

- **Address.** The free `workers.dev` name works, so no domain is needed.
- **Configuration.** The same TOML file, compiled in at build time from a
  path outside the repository. Cloudflare's own variables are limited to
  5 KB. Keys that name a file or a listening address are refused with a
  message naming the Worker secret to use.
- **CA key.** Created once and piped straight into a Worker secret, never
  written to disk. Cloudflare does not show a secret again after it is set.
  Losing it means making a new one and updating every host.
- **Archive size.** A Worker has 128 MB of memory, and today's 16 MiB limit
  for a Terraform source archive may not fit once decoded. The Worker's limit
  is set by measurement, and a larger archive is refused before anyone is
  asked.
- **Polling.** The runner's poll interval becomes a setting. It is 2 seconds
  today, which is 43,200 requests a day against a free limit of 100,000. The
  guide recommends 5.

**Administration.** A Worker has no console, so enrolling and removing
devices needs a remote route. It exists only in the Worker build, and only
while an `ADMIN_TOKEN` secret is set. The operator sets it, enrolls, and
deletes it. `shoephoned remote` offers the console's verbs: `enroll`,
`devices` (with `--export-keys`), `forget`, `untrust`. It reads the token from
standard input or a file, never from the command line.

In both builds, adding or removing a device becomes a ledger line and a push
to every other enrolled device, whatever kinds it registered for. A new
approver is the most powerful change there is, and today it is silent. In the
normal build a device is removed while the daemon is stopped, so that push
goes out when it next starts.

### 5. The runner checks Terraform approvals itself

For recipes, the runner already verifies the approver's signature, so a
dishonest daemon cannot run one. For Terraform it still takes the daemon's
word. That is acceptable only while the daemon is as well protected as the
runner.

- `[approval] terraform = "required"` turns the check on. Off by default, so
  old and new versions keep working together. The hosting guide says to turn
  it on. The rest of this list applies when it is on.
- The daemon passes the approver's signature along with a `trust` or `apply`
  claim, as it does for a recipe. The runner rebuilds the signed text from
  what it submitted and checks it with the existing code and age limit.
- **An old approval cannot be used again.** For `trust`, the signed text gains
  a random number the runner drew for that job, as recipes already have, used
  once. This is a second version of the text, so the app and the page must
  learn it. `apply` needs no change: its text names one saved plan, which the
  runner applies at most once.
- **No signature, no run.** Today, when the reply to a claim is lost, the
  runner carries on with Terraform on the daemon's word. With the check on it
  stops, as a recipe does, and the person approves again.
- **The keys are checked by eye.** The runner's list of approver keys comes
  from the daemon, which could swap one. The app shows a short fingerprint of
  its own key and `--export-keys` prints the same, to compare before pasting.

**What this does not cover.**

- The web page is served by the daemon, so a dishonest daemon could show one
  thing and have the key sign another. A runner used with a hosted daemon
  should list only devices running the phone app. The phone app is not
  published today, so for other people a hosted daemon is for SSH access
  only. The guide says so plainly.
- A dishonest daemon can file jobs of its own. A plan runs with credentials
  before anyone is asked, though only on code that was already trusted.

### 6. Guides: Cloudflare, a VM, a machine at home

Each guide opens with who can take over the approver in that setup:

| Setup | Whoever has this controls the CA key | So |
|---|---|---|
| Cloudflare | The right to deploy to the account or edit its stored data | A separate account used for nothing else, with a hardware key for login, no API tokens, no agent connector, and no automatic deploys from a git repository. Deploy from a machine no agent uses. |
| Cloud VM | Root on the VM, or the provider's console or API | No provider credentials on any machine an agent uses. |
| Machine at home | Root on that machine | No agent account on it. |

**On the machine the agent itself uses, shoephone is a record, not a
barrier.** An agent that can become root there can read the key. The guide
says this first.

The VM and home guides use the existing systemd unit with Caddy, a web server
that gets its own certificate, in front.

## Testing

- **One suite, two targets.** The tests that talk to the daemon over HTTP run
  against both the normal program and the Worker in Cloudflare's local
  runtime. Tests that break files or disks stay with the normal program.
- **One storage suite** runs against both kinds of storage, and an in-memory
  one that fails on demand covers the failure rules.
- **Stops.** The Worker is restarted between every pair of steps in each
  flow. The flow must finish, or fail with nothing granted.
- **A dishonest daemon.** A stand-in daemon tries to make the runner act with
  no signature, an old one, one for another job, and a lost claim reply.
- **Sign-in.** Every route is tried with no sign-in, the wrong kind, a
  replayed one and a stale one. The route list comes from the router, so a
  new route cannot be missed.
- **Upgrade and rollback.** State written by the current release is loaded by
  the new one, and the reverse.
- **On real Cloudflare,** before the guide is published: CPU per approval,
  memory with the largest archive, a push delivered to a phone, one full day
  with a runner polling, and one recipe and one Terraform job.
- **A security review** of the finished whole, before anyone is told to host
  it.

## Order of work

Each step is useful alone and leaves `main` safe to deploy.

1. Core and host layer, and the newer sign-in library. No change in behavior.
2. Saving work in progress.
3. One app update for everything below: its sign-in, the verified caller name,
   the new `trust` text, and its key's fingerprint.
4. Sign-in, and announcing added and removed devices.
5. The Worker, its administration route, and the Cloudflare measurements.
6. The runner's Terraform check.
7. The guides, then the security review.

## Risks

| Risk | What happens then |
|---|---|
| An approval needs more CPU than the free plan's 10 ms. Cloudflare's pages give 10 ms for Workers and 30 seconds for Durable Objects, and do not say plainly which applies to an object on the free plan. | Measured first in step 5. If it does not fit, the guide asks for the paid plan, at least $5 a month, and G2 is not met. |
| A stranger floods the address and uses up the free daily requests. | Approvals stop until midnight UTC. Nothing is granted. Noted in the guide. |
| The move in step 1 breaks a security rule unnoticed. | It is a move, not a rewrite. The existing tests must pass with only import paths and the clock's type changed, and no assertion edited. |
| Cloudflare is down or closes the account. | No new approvals, as when the daemon is down today. Hosts need another way in, which the guide requires before setup. |

## Left to the builder

Names of types and modules; the database tables; how patched code is carried;
how the test suite selects its target; error code names within the existing
exit-code bands; the wording of new pushes; whether step 1 lands as one
change or several.

## Changes during the build

Each line is from the evidence file named. What is not listed was built as
described.

**Core and host layer** ([P1](../../evidence/P1.md))

- A security key that is newly enrolled is still offered only ES256 and RS256;
  the newer library would have offered more.
- Ceremony bodies must use URL-safe base64.
- A stored certificate the newer library cannot parse is dropped from the
  device's record, not the device.

**Saved work** ([P2](../../evidence/P2.md))

- An approval in progress is saved as what it is over, not as the library's
  state, which would hold the keys that may answer.
- An approved job or attest request is restored only if the approving device is
  still enrolled.
- A finish that does not verify leaves the approval open. Before, any finish
  used it up.
- A saved nonce ages from when it was first recorded.
- One daemon serves a state directory; a lock holds it.

**Sign-in** ([P4](../../evidence/P4.md))

- A sign-in in progress is sealed in the visitor's browser without the
  library's state.
- Caller nonces and runner nonces are separate caches.
- A sign-in does not need a working ledger, so that the page can still kill and
  decline. An approval does.
- At most 8 web sessions for each device.
- There is no sign-out, and no rate limit on the sign-in routes.

**The Worker** ([P5](../../evidence/P5.md))

- Its alarm also times out jobs and attest requests as they lapse.
- A failed step drops the daemon and answers `storage_failed`; earlier steps of
  the same call may have been kept. An unanswered call is `call_unanswered`.
- Sending queued pushes is not part of the call: a failure keeps the queue.
- `[access]` is refused. `NTFY_TOKEN` is optional.
- Archives are limited to 4 MiB until measured.
- The administration token must be 32 printable characters or more.
- **Not done:** nothing has been deployed, so none of the measurements "on real
  Cloudflare" exist, and the CPU risk below is open. No command restores the
  stored data to an earlier point, though Cloudflare allows it by code.

**The runner's Terraform check** ([P6](../../evidence/P6.md))

- The daemon passes the approval only to a runner that says it checks.
- With the check on, only a trust installed under it is built on; an earlier
  one must be made again.
- `check-config` and `run` compute each key's fingerprint on the runner, and
  the comparison is made there, not from `--export-keys`.
- A hardware key shows no fingerprint, so its table cannot be checked.

**The final review** ([P7](../../evidence/P7.md))

- No client of the daemon follows a redirect. With a caller key the CLI refuses
  plain http to another machine; without one it warns.
- "This machine" is one rule for every client: `localhost` or a loopback
  address. Plain http to it takes no proxy.
- A trust or an apply, apart from its reason, requester, caller and match code,
  and an attest card, are shown in printable ASCII.
- A new security key is asked for no credential protection policy, which one
  browser refused beside the daemon's user verification setting.
- An enrollment finishes only under the code its ceremony began with.
- An id never handed out is never stored or counted.
- A configuration's parse error gives a line and a kind, and quotes nothing.
- A failed push is logged without its address.
- The page shows a waiting attest request and can only decline it.
- The page writes the last verdict on a line of its own, outside the cards.
