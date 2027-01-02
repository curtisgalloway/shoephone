<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# P7.1 — Hosting guides: evidence

Design: [portable daemon design](../superpowers/specs/2026-12-29-portable-daemon-design.md), part 6.
Plan: [portable daemon](../superpowers/plans/2026-12-29-portable-daemon.md).

**Status: written, followed by two agents that knew only the text, and fixed.
The fixed text has been rerun in part by its author, not by a fresh reader.
The security review (P7.2) is recorded in [`P7.md`](P7.md), and its fixes are
merged.**

**The Cloudflare guide is not published yet.** The operator decided on 2027-01-02
to publish the VM and home guides first and hold that one until the Worker has
been measured on a real account (P5.6). What is said about it below is a record
of the work on the held text.

## What was written

`docs/hosting/` (the choice, a cloud VM, a machine at home), a Cloudflare guide
(held, see above), the
deployment section of `README.md`, glossary entries and two corrections in
`docs/DESIGN.md`, one phrase of `SKILL.md`, and "Changes during the build" in
the design. No code changed.

## Tried, on macOS

With the programs built from this branch, in temporary directories:

- `init-ca` with a missing and a present state directory, a second `init-ca`,
  `init-ca --stdout`.
- A daemon on a spare port with an empty `[callers]` table: the unsigned
  status answers 401, the page 200; `keygen`, `doctor` before and after the
  table is added, `enroll`, `devices`, `forget` while it runs (refused), a
  request (match code, then exit 12 when it timed out).
- The `Match User` block: `sshd -t` and `sshd -T` against a temporary
  configuration, not as root.
- The Worker: `worker-build`, also with no and with a caller-less
  configuration (each refused, the earlier build left in `build/`); `wrangler
  dev` with no secrets (503 `not_configured`), with a CA key that had lost its
  last newline (loads, as `wrangler secret put` trims it), with `CA_KEY` and
  `ADMIN_TOKEN`; `doctor`, `remote devices`, `remote enroll`, a wrong token, a
  request, and `remote` after the token was removed.

## Followed by strangers

Two agents, each told to use nothing but the guides and what they link to, on
four throwaway arm64 virtual machines on one Mac: Debian 13 as the VM, the
agent machine and the person's computer, Ubuntu 24.04 as the host. The page was
driven by headless Chromium 156 with virtual security keys. The source they
cloned was `main` at `db27ce6`.

**Enrollment failed in that browser** with the page as it was. Both went on by
removing `credentialProtectionPolicy` from the page's request inside the test
browser. Everything from enrollment on was run with that patch. The code has
since been changed (`944fb30`); see the rerun in a browser below.

### VM and home guides

| Part | Result |
|---|---|
| 1 to 5, 7, 9, 11, 12; all is well; replace CA; lost key; remove a caller | as written |
| 6 HTTPS (with the private CA of the home guide) | worked; a public certificate was not possible |
| 8 enroll two keys | failed; worked with the patch |
| 10 CLI and key | after a guess |
| Back up | worked; its check did not ask for the passphrase |
| Restore | after a guess |
| Update | daemon worked; CLI failed |
| Go back | worked, both builds the same version |
| Remove everything | ran; left keys behind |
| home: name, HTTPS, firewall | worked (name not needed) |

### Cloudflare guide, in the local runtime

| Part | Result |
|---|---|
| 1 account | not possible |
| 2 tools | failed; worked with two more packages |
| 3 CLI and key | after a guess |
| 4 configuration, 6 CA key | worked |
| 5 deploy | build and check worked; sign-in and deploy not possible |
| 7 enroll | worked with virtual keys and the patch |
| 8 first request | approved and certificate inspected; no host steps |
| Looking after it | all is well, lost key and update worked; removing the only caller failed; logs, rotate, roll back, restore and remove not run |
| Limits | not possible |

## Defects and fixes

V is the VM run's number, C the Cloudflare run's. All were accepted.

| | Defect | Fix |
|---|---|---|
| V1, C8 | Enrollment refused; the page speaks of a "failsafe host" | code, `944fb30`; the guides assume it |
| V2 | The CLI's update ran `git pull` outside the repository | one complete command |
| V3 | Restore left the old CA key in `.old` | a step deletes it, and so does removal |
| V4 | Restore on a new VM could not pass part 5 | install the unit without starting it |
| V5 | A new machine at home gets a new private CA | home guide says so and what to redo |
| V6 | Removal left `.previous`, Caddy's keys and the firewall rules | removed, with the home-folder copies |
| V7, C1 | A lost agent machine: no word on its open window; on a Worker the only caller cannot be removed | **End** on the page first; replacement key before the build |
| V8 | The backup check did not prove the passphrase | `--no-symkey-cache` |
| V9, V10 | The window, and what `disavow` leaves, not explained | said once in part 11 |
| V11, C6 | The agent machine was sent to the server's package list | its own commands; ssh-agent step included |
| V12 | The CLI says "phone" | part 11 says what it means |
| V13 | The leaked-key order was unclear | written out, in both guides |
| C2 | `worker-build` needs `pkg-config` and `libssl-dev` | added |
| C3 | The agent machine's file was appended unread (also in the VM guide) | read first, with what it must hold |
| C4 | Logs: no machine, no sign-in or sign-out | both given |
| C5 | Nothing kept the accounts and keys from agents | one section in the index, pointed to from each guide |
| C7 | SSH from the deploy machine not stated | stated |
| C9 | A lost key had no replacement step | added |
| C10 | No check that the token was gone; hints suggest a token file | a check; do not use a file |
| C11 | Wayland or X11 | how to tell |
| C12 | Words used before they were explained | added to Terms, and "runner" |
| C13 | `npm ci` warns | what `npm audit` shows; do not run its fix |

Also added: a PIN on each security key before enrolling. The library the daemon
uses refuses an approval without the PIN from a key that used one at
enrollment (`webauthn-rs-core`, `verify_credential_internal`).

Found by the author's second reading: the Cloudflare guide gave the normal
daemon's archive limit as 50 MiB; it is 16.

## Rerun by the author after the fixes

On the same machines, reset first, running the guides' blocks as text, with the
same browser patch:

- VM and home: parts 1 to 5, home HTTPS and firewall, 8 to 11, back up and its
  check, restore on a reset VM and over a used one, update, go back, CA
  replacement in the leaked order, lost key, lost agent machine, removal. No CA
  key or Caddy key was left.
- An approval with the virtual key's user verification turned off was refused
  by the browser; turned on, it went through.
- Cloudflare: the tool setup, parts 3 and 4, the build, the token's presence
  and removal against `wrangler dev`, the build with the only caller removed,
  and the removal of files.

Parts 6 (public certificate), 7 of the VM guide and 12 were not rerun; their
commands did not change.

## Rerun in a browser after the security fixes

Run during P7.2, at `944fb30` and again at `71fd6c6`, in an unpatched Chromium
156 on Linux with a virtual key ([`P7.md`](P7.md), "In a real browser"):
enrolled, signed in, approved, and `ssh` with the certificate ran as root
through sudo. An approval without user verification, from a key that had it, is
refused by the daemon itself. A key without a PIN is accepted.

The documents were then brought in line with the merged fixes. That text has not
been followed by anyone.

## Still run by nobody

- A public DNS name and certificate, a provider's firewall, a VPN.
- A real security key, PIN prompt or touch; the browser's passkey chooser.
- A phone, the phone app, a real ntfy server, a password manager.
- macOS as any of the machines; Wayland; the `/etc/hosts` naming route.
- Every step that needs a Cloudflare account, and the Limits table.
- An update or rollback between two versions.

## Found in the code, not changed

- `init-ca` whose key directory is missing says "No such file or directory
  ...; refusing to overwrite an existing CA". The second half is wrong.
- No command restores a Worker's stored data to an earlier point.

## Checks

| Check | Result |
|---|---|
| `cargo fmt --all --check` | exit 0 |
| `cargo clippy --all-targets -- -D warnings` | finished, exit 0 |
| `cargo test` | 997 passed, 0 failed, 24 ignored |
| `cargo build --release` | finished |
| wasm check of the core | finished (toolchain 1.99.1) |
| `scripts/check-vendored.sh` | matches |
| relative links in Markdown | 330 without the held guide, 345 with it; 0 broken (two were broken at first, in `P5.md` and the recipe plan, and are fixed) |

No code changed, so `scripts/test-worker.sh` was not run.

## Review

The security review's own review is in [P7.md](P7.md#review). The guides had one
of their own on 2026-12-30, by one reviewer reading them against the code: 10
findings, 1 high, 5 medium and 4 low, all fixed. There was no second judge; the
orchestrator checked each finding against the text and the code.

| # | Severity | Finding | What was done |
|---|---|---|---|
| 1 | high | Copying the command that sends the clipboard replaced the CA key on it, so the command itself was sent as `CA_KEY` | The step is run first and waits for the copy. It sends nothing unless the clipboard holds a whole private key |
| 2 | medium | Saving the public line first overwrote the only copy of the private key | The key goes into the note first |
| 3 | medium | Replacing the CA key left it on the clipboard during a tour of the hosts | It is copied from the note only when it is sent |
| 4 | medium | "Enroll the key again" after adding a PIN cannot work while the key is enrolled | Remove it first, with links to the steps |
| 5 | medium | Keeping an old backup let its check pass on the old file | The new backup replaces it, and the check shows its time |
| 6 | medium | The design called a tunnel safe, which holds only for the phone app | It says so, and what to use with a security key |
| 7 | low | A restore overwrote the configuration without a copy | It is set aside and compared |
| 8 | low | A second `init-ca` emptied the public key file without a word | The guide says so and refills it |
| 9 | low | The design claimed printable ASCII for the whole request | It names the fields outside the rule |
| 10 | low | The link count above was out of date | Counted again |

A recheck by another agent found all 10 fixed and one new low finding: removing
everything left `/etc/shoephone.old` behind. It is now removed too.

The sending step was run in bash and in zsh, with a stand-in for the clipboard
and for wrangler: a whole key arrived byte for byte, and the copied command was
refused. Replacing a backup and refilling the public key file were run on Debian.
