<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# shoephone

<a href="https://commons.wikimedia.org/wiki/File:DonAdams.jpg"><img src="assets/banner/shoe-phone.jpg" alt="Don Adams as Maxwell Smart, holding a shoe to his ear as a phone" title="Don Adams as Maxwell Smart, 1968. Public domain, via Wikimedia Commons." width="280" align="left" hspace="16" vspace="4"></a>

Phone-approved, short-lived SSH certificates for coding agents.

A coding agent that runs machines needs two kinds of access. Reading logs,
status and disk should be promptless, because a prompt on every command gets
approved without being read. Admin work should cost one deliberate approval,
made on a device the agent cannot touch. shoephone handles the admin half.

<br clear="left">

1. The agent runs `shoephone request web01 --reason "..."`. Its terminal
   prints a short match code.
2. The person's phone shows the same code, the host, the admin account and
   how long the access will last.
3. The person checks that the codes match and approves with Face ID. The
   phone signs exactly what it showed.
4. The daemon issues an SSH certificate that works only on `web01`, only for
   the key that asked, and only until the approved time runs out.

A decline or a timeout issues nothing.

The approver is the phone app or a hardware security key on the daemon's web
page. Where this file says the phone shows or approves something, the page does
too, except for [attest requests](#attest-approvals-for-other-services).

**Terms**

- **Agent:** a program such as Claude Code that runs shell commands for you,
  including `ssh`.
- **SSH certificate:** a public key signed by a certificate authority (CA).
  sshd accepts it in place of an `authorized_keys` entry.
- **Principal:** a name inside the certificate. Each host accepts only its
  own, which is how a certificate is limited to one host.
- **Window:** the span of time the person approved. Certificates are issued
  inside it and never outlive it.
- **Match code:** two words, such as `copper-turtle`, shown on both the terminal and the approver, so
  the person knows which request they are approving.
- **WebAuthn:** the web standard for signing a server's challenge with a key
  held on a device.

## Status

Deployed.

- **`shoephoned`**, the daemon, holds the CA, enforces every limit, enrolls
  approver devices, sends push notifications, and logs every outcome.
- **`shoephone`**, the CLI, requests, renews and ends access, and loads
  certificates into ssh-agent.
- **`shoephone-runner`**, a third binary, runs on a dedicated host that
  holds the credentials agents must not have. It runs Terraform, so an
  agent can apply a change after a phone approval, and it runs
  **recipes**: named commands from its own configuration, each run once
  per approval (both below). Recipes were verified on Linux on
  2026-12-23; [RUNNER.md](RUNNER.md) says which builds may be deployed
  and what that verification did not cover.
- **The approver** is the iOS app
  [shoephone-app](https://github.com/curtisgalloway/shoephone-app), with its
  key in the Secure Enclave behind Face ID, or a hardware security key on the
  daemon's web page. The app is not published, so anyone but its author
  uses the security key.

The daemon can also be built as a Cloudflare Worker. That build has run only
in Cloudflare's local runtime and has not been deployed.

Read [docs/DESIGN.md](docs/DESIGN.md) before deploying. shoephone protects
nothing if the agent can already read admin credentials from a vault, apply
changes from your infrastructure repository, or delete backups without a
credential.

## Using the CLI

```bash
export SHOEPHONE_DAEMON=https://approve.example.internal   # or ~/.config/shoephone/config.toml
shoephone doctor                # checks everything a request needs
shoephone request web01 --reason "rotate the TLS cert; needs a service restart"
ssh agent-admin@web01 sudo systemctl restart something
shoephone renew web01           # the next 15-minute certificate, no second approval
shoephone disavow web01         # end the window early
```

`request` prints the match code, waits for the verdict, and loads the
certificate into ssh-agent. `shoephone --skill` prints the full contract for
agents, including every exit code.

Give the daemon's final address, here and in the runner's configuration: no
client follows a redirect. With a caller key the CLI refuses plain `http://` to
another machine, and without one it warns. The runner takes plain `http://`
only to `localhost` or a loopback address.

## Terraform plan approval

An agent can prepare a Terraform change but usually cannot apply it, because
the credentials Terraform needs are kept from agents. `shoephone trust
<project>` uploads the project's code (a `git archive` of HEAD) and the
operator approves its full diff once. `shoephone apply
<project> --manifest FILE` then supplies data only, never code: the runner
plans at the trusted revision, and the approver shows the exact variable diff
and the resources to be created, changed or destroyed. One approval applies
that saved plan. The web page shows the diff, variables, addresses, warnings
and project name in printable ASCII, other characters as `\u` escapes, and a
tab only where it indents a diff line. The runner is the only place Terraform runs and the only holder
of credentials; the daemon holds none. See
[RUNNER.md](RUNNER.md), the
[design](docs/superpowers/specs/2026-10-26-plan-approval-design.md) and the
[deployment checklist](contrib/runner/README.md).

## Recipes: one named command, with its secrets, after one tap

Some work needs a secret an agent must never hold: deleting a DNS record
with the zone's token, starting a backup, publishing a site. A **recipe**
is one such command, written into the runner's configuration by the
operator: the program, its arguments, the secrets it receives and the
user it runs as. An agent picks a recipe by name and supplies values for
its declared **parameters**, each checked against a type and a pattern.
It never supplies the command, and no shell reads any part of it.

```bash
shoephone recipes                       # what may be asked for, with parameters
shoephone run dns-record-delete --param name=old-host --param type=A \
    --reason "the host was retired; remove its record"
```

The approver (the phone app, 0.5.0 or later, or the daemon's web approve
page with a hardware key) shows the recipe's name, the exact
arguments and which secrets the command will receive, and signs them. The
runner then checks that signature itself, against device keys in its own
configuration, before it resolves a secret or starts anything: the
daemon's word that a job was approved is not enough. One approval is one
run. The agent gets back the outcome, the exit status, the run time and
any **result fields** the recipe declares (each matched against a
pattern); nothing the command printed leaves the runner. A recipe may
also name a git remote and branch as its `source`: the runner fetches the
branch head when the request is made, the approver signs a digest of that
exact tree, and the command runs in it.

Several approved recipes may run at once, and beside one Terraform job.
Asking stays one at a time, so the approver never shows two questions.

Recipes do nothing until they are configured on both sides. On the
daemon, name each recipe and the runner that serves it:

```toml
[recipes.dns-record-delete]
runner = "runner-1"
parallel = false          # true lets two runs of this recipe overlap
```

On the runner, define it and list the approver devices; see
[RUNNER.md](RUNNER.md) ("Config", "Approver keys") and the
[example configuration](contrib/runner/shoephone-runner.toml.example).
Two things to know before configuring one:

- The runner's check proves which bytes an enrolled device signed. It
  does not prove what the person was shown, because the web approve page
  is served by the daemon. Do not configure recipes on a runner whose
  daemon is trusted less than the runner itself.
- Each secret's reference (the name the runner's secrets command is
  given, never the value) is shown to the approver and is readable from
  the daemon while a request waits. Do not put anything private in a
  reference.

The [design](docs/superpowers/specs/2026-12-07-recipe-job-design.md) has
the reasoning, and its last section lists where the build differs from it.

## Attest: approvals for other services

A service that gates its own admin actions (a message board, say) can ask
the person to approve on the same phone. The service builds a short
statement; `shoephone attest <service> --statement FILE --reason "..."`
shows it on the phone, and returns the signed assertion. The service checks
that assertion itself against the approver key listed by `GET /api/status`,
so the daemon is only a relay. Only the phone app can approve one: the web page
shows that it is waiting and can decline it. Each service must be listed in the
daemon's config:

```toml
[attest.board]
description = "Message board admin action"
```

## Deploying the daemon

**To set one up, follow a hosting guide.** [docs/hosting](docs/hosting/README.md)
helps you choose between a [cloud VM](docs/hosting/vm.md) and a
[machine at home](docs/hosting/home.md), and takes each from nothing to
a certificate used on a host. A guide for the Cloudflare Worker follows once that
build has been measured on a real account. Where the steps below once were, the guides have
them: build and install, the CA key, the service, TLS, the hosts' sshd and
turning sign-in on. This section keeps the reference.

Run `shoephoned` on a small machine outside the failure domain of the hosts
it signs for, with no agent account of any kind. Admin on that machine is for
humans only.

Four settings must be right:

- The state directory, the CA key and the config file are readable by root
  only. The config holds push tokens.
- The daemon serves plain HTTP on loopback. A reverse proxy in front provides
  TLS, which WebAuthn requires.
- `rp_origin` is the exact https origin the phone or browser loads, and
  `rp_id` is its hostname. If either is wrong, every enrollment and approval
  fails.
- The daemon and every host it signs for keep their clocks in sync (NTP is
  enough). A host whose clock runs slow accepts a certificate past the end of
  the approved window.

A configuration that does not parse is reported by line and kind, such as
`line 2: unknown field`, without the value or the name of the key at fault.

The default config path is `/etc/shoephone/shoephoned.toml`;
`--config <file>` overrides it. Never build a deployed daemon with
`--features test-hooks`.

### Configure

```toml
listen = "127.0.0.1:7391"          # only the reverse proxy connects
state_dir = "/var/lib/shoephone"   # root-only; the systemd unit creates it
ca_key = "/var/lib/shoephone/user_ca"
rp_id = "approve.example.internal"
rp_origin = "https://approve.example.internal"

[principals]                        # the hosts this daemon signs for
web01 = "agent-admin:web01"

[apns]                              # optional: push to the Shoephone app
key_file = "/etc/shoephone/apns.p8" # APNs auth key, root-only
key_id = "ABC123DEFG"
team_id = "TEAM000000"
topic = "xyz.curtisg.shoephone"     # the app's bundle id
sandbox = true                      # true for an app installed from Xcode

[notify]                            # optional: push to an ntfy-style topic
url = "https://ntfy.example.internal/shoephone"
token = "..."                       # if the topic is protected
click = "https://approve.example.internal"

[access]                            # optional: a Cloudflare Access service token
client_id = "....access"            # for a daemon behind a Cloudflare Tunnel;
client_secret_file = "/etc/shoephone/access.secret"
                                    # the enrollment QR carries it to the app
```

**Push.** Every event the daemon logs is also pushed, so the phone keeps an
audit trail the daemon cannot rewrite: a request is waiting, a window
opened, a certificate was issued, a request was declined or expired, a
window was killed. Each push is one fixed sentence; the app fetches details
when opened. Only a waiting request interrupts. On the app, issued,
declined and expired arrive silently in the notification list.

**Synced passkeys are refused,** at enrollment and at every approval. A
passkey synced through iCloud Keychain or 1Password also exists on the
computer the agent runs on. `allow_synced_credentials = true` admits them as
a stopgap, and the daemon lists each such device at startup.

**Limits.** A `[policy]` table overrides these defaults:

| Key | Default | Meaning |
|---|---|---|
| `default_window_minutes` | 60 | how long an approval lasts |
| `max_window_minutes` | 240 | the longest window a request may ask for |
| `cert_ttl_minutes` | 15 | lifetime of each certificate inside the window |
| `pending_ttl_minutes` | 5 | how long a request waits for a verdict |
| `base_cooldown_minutes` | 5 | wait after a decline or timeout; doubles on each repeat |
| `max_cooldown_minutes` | 60 | the cap on that doubling |
| `max_requests` | 6 | accepted requests in any `rate_window_minutes`, across all requesters (`max_requests_per_hour` until 2026-12-24; still read) |
| `rate_window_minutes` | 60 | the rolling period `max_requests` is counted over; at least 1 |
| `plan_timeout_minutes` | 10 | how long a Terraform job may sit queued or planning |
| `approval_ttl_minutes` | 5 | how long a planned job waits for a verdict |
| `max_plan_age_minutes` | 15 | the oldest a plan may be when it is approved or claimed |
| `claim_ttl_minutes` | 180 | how long a claimed job may go without a result before its outcome is recorded as unknown |
| `max_running_recipes` | 4 | how many approved recipes may be running at once; a request over it is refused `busy` before anyone is asked. Keep it no larger than the runner's own `max_running_recipes` |

### The CA key, the service and restarts

`shoephoned init-ca` writes the key at `ca_key`, mode 0600, and never
overwrites one; the folder it goes in must exist already. The
[systemd unit](contrib/systemd/shoephoned.service) runs as root but drops all
capabilities, keeps the filesystem read-only outside the state directory,
and filters system calls. A restart keeps enrolled devices, open windows,
pending requests, Terraform and recipe jobs, attest requests, approvals in
progress and any cooldown. A job or request is dropped if the audit ledger
does not back it, if its project or recipe has moved to another runner, or if
the device that approved it has been removed. To close a window, use
`shoephone disavow <host>`: stopping the daemon does not.

Saved jobs hold recipe parameters and Terraform variables, in `state.json`
and `blobs/` under the state directory; keep both as private as the CA key.
If you go back to a release that did not save jobs, delete `blobs/` by hand.

The phone or browser must trust the reverse proxy's certificate. A private CA
in its trust store is fine, and the CLI uses the machine's trust store, so
the same CA works there.

### Sign-in

Without a `[callers]` table, anyone who can reach the daemon can file a
request, read what is waiting and the history, and decline or kill. Keep such
a daemon on a private network. With the table, every request must show who
sent it: the CLI and the runner sign theirs, the phone app sends the secret it
got at enrollment, and the web page asks for one tap of the security key and
stays signed in for 12 hours. [Turning sign-in
on](docs/hosting/README.md#turning-sign-in-on) gives the order for a daemon
that already runs.

### Enroll the phone

At the daemon host's console, never in a session an agent can see:

```bash
shoephoned enroll --name phone
```

This prints a QR code and a one-time code, good for ten minutes or five wrong
guesses (with [sign-in](#sign-in) on, a longer
code whose wrong guesses are not counted). In the Shoephone app, scan the QR (or type the code) and pass Face
ID. For a hardware security key instead, open `rp_origin` in a browser, enter
the code, and tap the key.

A passkey made in Safari on an iPhone will not work: iOS makes only synced
passkeys. To add a second device, enroll again with a different name. By
default every enrolled device is notified when a window opens or is killed,
so an approval on one shows up on the others.

Each enrollment and removal is written to the history and pushed to the other
devices.

`shoephoned devices` lists enrolled devices; `shoephoned forget --id
<handle>` (or `--name <device>`) removes one, with the daemon stopped, and
the removal is announced when it next starts. Windows the device already
opened stay open until they end or are killed. For a Worker the same verbs
run over HTTPS as `shoephoned remote`.

### Trust the CA on each host

Each host in `[principals]` trusts the CA for one account only, and accepts
only its own principal, for example `agent-admin:web01`. A certificate for
another host is then refused, no static key can sit beside it, and no other
account trusts the CA. The steps are in
[the VM guide](docs/hosting/vm.md#9-the-host-trust-the-ca).

## Building

```bash
cargo build --release
target/release/shoephone --skill
```

The repository is three packages. `crates/approver` is the core: the daemon's
rules, routes, approve page, configuration checks and push wording. It touches
no file, clock, task or socket, and asks the program around it for those. The
root package is that program (`shoephoned`), the CLI and the runner.
`crates/worker` is the other host of the core, the Cloudflare Worker. A change
to the core must still compile for WebAssembly, so that the same rules can run
on a host that has no operating system:

```bash
cargo check -p shoephone-approver --target wasm32-unknown-unknown
```

`third_party/webauthn-rs-core` is an upstream library carried with a two-line
change, under its own license (MPL-2.0); see its `PATCH.md`.

## License

Apache 2.0. See [LICENSE](LICENSE).
