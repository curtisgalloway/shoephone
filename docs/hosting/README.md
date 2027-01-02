<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# Hosting the approver

This page helps you pick where to run the shoephone daemon. It also says what
is true in both places. Read it before you open a guide.

**Terms**

- **Agent:** a program such as Claude Code that runs shell commands for you,
  including `ssh`.
- **Daemon:** the shoephone service, `shoephoned`. It takes a request, waits
  for your approval, and then signs.
- **SSH certificate:** a public key signed by a certificate authority. An SSH
  server that trusts the authority lets its holder log in until it expires.
- **CA key:** the private key of that certificate authority. Whoever holds it
  can log in to every host that trusts it.
- **Approver:** what you say yes with.
- **Security key:** a small hardware device, such as a YubiKey, that you plug
  in and touch. It keeps a private key that cannot be copied off it.
- **WebAuthn:** the web standard that lets a web page ask a security key to
  sign something.
- **Host:** a machine you want the agent to administer.
- **Window:** the span of time you approved.

## First: the agent's own machine

**If the daemon runs on the machine the agent itself uses, shoephone is a
record and not a barrier.** An agent that can become root there can read the
CA key and sign whatever it likes. You would have a log of who asked, and no
protection. The same is true of a virtual machine that the agent can
administer. Run the daemon somewhere the agent has no account at all.

Read [../DESIGN.md](../DESIGN.md) too. shoephone protects nothing if the agent
can already reach admin rights some other way, for example with a password it
can read from a vault.

## Pick one

| | [Cloud VM](vm.md) | [Machine at home](home.md) |
|---|---|---|
| Who can take over the approver | Anyone with root on the VM, or with your provider's console or API | Anyone with root on that machine |
| What it costs | A small VM and a domain name | A machine that stays on |
| What it can approve, for you | SSH access | SSH access |
| What it needs | A Debian or Ubuntu VM, a public DNS name, ports 80 and 443 open | A Debian or Ubuntu machine, a name on your network, a private certificate installed on your devices, and a VPN to approve from away |

A **VPN** is an encrypted link that puts a device on your home network from
elsewhere.

Both also need two security keys and a computer that no agent uses.

**A third way is not ready.** The daemon can also be built as a Cloudflare
Worker, a program that Cloudflare runs for you, with no server of your own. That
build has run only in Cloudflare's local test runtime. Its guide will be added
once the build has been measured on a real account.

## Who approves

The daemon supports two approvers: an iPhone app, and a security key on the
daemon's own web page. **The iPhone app is not published.** For anyone but its
author, the approver is a security key on the web page.

**So use your daemon for SSH access only.** Do not use it to approve Terraform
jobs or recipes (the daemon's other two job kinds, which run commands with
stored credentials on a second machine, described in
[../../RUNNER.md](../../RUNNER.md)). The reason: the daemon serves the web
page. Whoever controls the daemon controls what you read before you touch the
key. The page could show one thing while your key signs another.

For the same reason, open the page only on a computer no agent uses.

One kind of request the page cannot approve: an attest request, where another
service asks you to sign a statement. The page shows that one is waiting and
lets you decline it. Approving it takes the phone app.

With no phone app, nothing pops up on your phone by itself. When the agent
asks, you open the page. To get a notification, set up `[notify]`, which sends
a fixed sentence to an [ntfy](https://ntfy.sh) topic (a named channel that
your phone subscribes to). Each guide has the step. It is also your only
record of approvals that is not on the daemon itself, so set it up.

## Before you start: another way in

Every host needs a way to get admin that does not use the approver. So does
the daemon's own machine. The approver can be down, or you can lose both keys.

Good ways: your provider's web console, your hypervisor's console, a keyboard
and screen, or an admin SSH key kept where no agent can read it.

Test it now, for each machine:

1. Log in that way, without shoephone.
2. Run this. It must print `uid=0(root)`.

```bash
sudo id
```

If you cannot do this for a host, do not add the host yet.

## Keep these from every agent

Whoever has one of these can get around the approver, so no agent, connector or
service account may be able to read it:

- the logins for your server provider and your DNS;
- the mailbox those logins send password resets to;
- the password manager, or the vault in it, that holds passphrases, backup
  codes or the CA key;
- every backup of the daemon.

## Two security keys

Enroll at least two security keys, and keep the second somewhere else. To
**enroll** a key is to tell the daemon that this key may approve. With one key,
losing it locks you out until you enroll a new one from the daemon's console.

**Set a PIN on each key before you enroll it.** From a key that had a PIN when it
enrolled, the daemon refuses every approval made without the PIN, so such a key
approves nothing for whoever finds or steals it. **Nothing makes you set one:** a
key enrolled without a PIN approves on a touch, for anyone who holds it. Set it
in your browser's security key settings or with the key maker's own tool.

If you add a PIN later, the daemon still accepts that key on a touch alone. Remove
the key and enroll it again, while your other key stays enrolled. [The VM
guide has the steps](vm.md#a-lost-security-key-or-a-lost-agent-machine), which
are the same at home.

## Turning sign-in on

**Sign-in** means that every request to the daemon must say who sent it. It is
on when the daemon's configuration has a `[callers]` table. A **caller** is a
program that asks for things, such as the `shoephone` command on the agent's
machine. Each signs its requests with its own key.

Both guides start a new daemon with sign-in on. Follow them and you need
nothing from this section.

For a daemon that already runs without it, use this order, so that nothing is
locked out on the way:

1. Update the daemon.
2. Update the phone app to 0.7.0 or later. A phone enrolled before the app
   kept a secret has to enroll again.
3. Update the runner (the second machine that runs Terraform and recipes, if
   you have one).
4. On every machine that runs the `shoephone` command: update it, run
   `shoephone keygen --name laptop` (use a different name on each machine), and
   add `caller = "laptop"` to `~/.config/shoephone/config.toml`.
5. Add each `[callers.laptop]` table that `keygen` printed to the daemon's
   configuration. Restart the daemon.

To turn it off again, remove `[callers]` and every table under it, and restart
the daemon. The other steps need no undoing.
