<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# The daemon on a cloud VM

This takes you from an empty Debian or Ubuntu VM to an SSH certificate used on
one host. Read [README.md](README.md) in this folder first.

**Who can take over the approver here:** anyone with root on the VM, or with
your provider's console or API. Keep no provider credentials on any machine an
agent uses. Give no agent an account on the VM.

**Terms**

- **Daemon:** the shoephone service, `shoephoned`, which you install on the VM.
- **CLI:** the `shoephone` command, which the agent runs.
- **CA key:** the private key that signs every certificate. Whoever holds it
  can log in to every host that trusts it.
- **SSH certificate:** a public key signed with the CA key, good for a short
  time.
- **Principal:** a name inside the certificate. Each host accepts only its own.
- **Caller:** a program that signs its requests to the daemon, here the CLI.
- **Security key:** a hardware device you plug in and touch to approve.
- **Enroll:** tell the daemon that a security key may approve.
- **Reverse proxy:** a web server that takes HTTPS connections and passes them
  to another program. Here it is [Caddy](https://caddyserver.com).
- **sshd:** the SSH server on a host.

## The four machines

| In this guide | What it is | Name used here |
|---|---|---|
| The VM | runs the daemon | `approve.example.internal` |
| The host | what the agent will administer (Debian or Ubuntu) | `web01` |
| The agent machine | where the agent runs (Linux or macOS) | `laptop` |
| Your computer | yours, with a browser and the security keys; no agent on it | not named |

## Names to replace

Replace these everywhere, and nothing else:

| Name | Replace with |
|---|---|
| `approve.example.internal` | the VM's public DNS name. A real public certificate cannot be had for a name ending in `.internal`, so yours will end differently |
| `web01` | the host's name, as your SSH client resolves it |
| `laptop` | the agent machine's name. It is also used as the caller's name |
| `agent-admin` | the admin account for the agent on the host (keeping this name is easiest) |
| `key-a`, `key-b` | names for your two security keys |
| `192.0.2.10` | leave it: it is a made-up address used only in a test command |

Run each block as your own account, which has `sudo`, on the machine the
heading names.

## You need

- A VM with Debian 12 or later, or Ubuntu 24.04 or later, and a public address.
- A DNS record (an `A` or `AAAA` record) that points
  `approve.example.internal` at it.
- A way into the VM and the host that does not use shoephone, tested as
  [README.md](README.md#before-you-start-another-way-in) says.
- Two security keys, each with a PIN
  ([why](README.md#two-security-keys)).
- The logins and passphrases kept
  [out of every agent's reach](README.md#keep-these-from-every-agent).
- SSH from your computer to the VM, the host and the agent machine.

## 1. The VM: account, packages and clock

1. Install the packages.

```bash
sudo apt update && sudo apt install -y build-essential curl git gnupg ufw caddy
```

2. Install Rust, the programming language the daemon is written in. Debian's
   own Rust is too old.

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"
```

3. Get the source code.

```bash
git clone https://github.com/curtisgalloway/shoephone.git "$HOME/shoephone"
```

**Check:** the clock must be synchronized. This prints `NTPSynchronized=yes`.

```bash
timedatectl show -p NTPSynchronized
```

If it says `no`, run `sudo apt install -y systemd-timesyncd`, wait a minute,
and check again. A host with a slow clock accepts a certificate after your
window has ended.

## 2. The VM: build and install

There are no release packages to download. You build the program.

1. Build it. This takes a few minutes.

```bash
cd "$HOME/shoephone" && cargo build --release --locked
```

2. Install it.

```bash
sudo install -m 0755 "$HOME/shoephone/target/release/shoephoned" /usr/local/bin/shoephoned
```

**If the build is killed** (`signal: 9`), the VM ran out of memory. Add swap,
or build on another machine with the same Linux release and processor type and
copy `target/release/shoephoned` over with `scp`.

Never add `--features test-hooks`. Such a build can approve with no security
key, and it refuses to start.

**Check:** this prints `shoephoned` and a version number.

```bash
shoephoned --version
```

## 3. The VM: configuration

1. Make the two private folders: one for the configuration, one for what the
   daemon stores.

```bash
sudo install -d -m 0700 /etc/shoephone /var/lib/shoephone
```

2. Write the configuration. `[callers]` is there and empty on purpose: the
   daemon faces the internet, so from its first start it takes only signed
   requests. You add the agent machine to it in part 9.

```bash
sudo tee /etc/shoephone/shoephoned.toml >/dev/null <<'EOF'
listen = "127.0.0.1:7391"
state_dir = "/var/lib/shoephone"
ca_key = "/var/lib/shoephone/user_ca"
rp_id = "approve.example.internal"
rp_origin = "https://approve.example.internal"

[principals]
web01 = "agent-admin:web01"

[callers]
EOF
sudo chmod 0600 /etc/shoephone/shoephoned.toml
```

What the lines mean:

- `listen`: only programs on the VM can connect. Caddy will be that program.
- `rp_origin`: the exact address your browser loads. `rp_id` is its host name
  alone. If either is wrong, no key can enroll or approve.
- `[principals]`: the hosts this daemon signs for. Add a line per host later.

The other settings are in the
[main README](../../README.md#configure).

## 4. The VM: make the CA key

1. Make the key. It prints the public half into a file in your home folder.

```bash
sudo shoephoned init-ca > "$HOME/shoephone_user_ca.pub"
```

**Check:** this prints one line that starts with `ssh-ed25519`.

```bash
cat "$HOME/shoephone_user_ca.pub"
```

**If it fails** with `No such file or directory` and `refusing to overwrite`,
the folder from part 3 step 1 is missing. If it says `File exists`, there is a
key already, and it is left alone, but the file in your home folder is now empty.
This fills it again from the key:

```bash
sudo ssh-keygen -y -f /var/lib/shoephone/user_ca > "$HOME/shoephone_user_ca.pub"
```

## 5. The VM: start the daemon

systemd is the program that starts services on Linux. A **unit** is its
description of one service.

1. Install the unit and start it.

```bash
sudo cp "$HOME/shoephone/contrib/systemd/shoephoned.service" /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now shoephoned
```

**Check:** this prints `active`.

```bash
systemctl is-active shoephoned
```

**Check:** this prints `"code":"unsigned"` and ends in `401`. That is the
right answer: the daemon is up and refuses a request that is not signed.

```bash
curl -sS -w ' %{http_code}\n' http://127.0.0.1:7391/api/status
```

**If it is not active,** read the reason:

```bash
sudo journalctl -u shoephoned -n 30 --no-pager
```

A mistake in the configuration shows as `parsing
/etc/shoephone/shoephoned.toml: line 2: unknown field`, followed by the fields
it could have been. You get the line and the kind of mistake, not the name of
the key or its value, so open the file at that line.

## 6. The VM: HTTPS with Caddy

Caddy gets a certificate for your name by itself. For that, ports 80 and 443
must be reachable from the internet. If your provider has its own firewall,
open both there.

1. Write Caddy's configuration. This replaces the whole file.

```bash
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
approve.example.internal {
    reverse_proxy 127.0.0.1:7391
}
EOF
sudo systemctl reload caddy
```

**Check, on your computer:** `"code":"unsigned"` and `401`, this time over
HTTPS.

```bash
curl -sS -w ' %{http_code}\n' https://approve.example.internal/api/status
```

**If it cannot connect or reports a certificate error,** wait a minute, then
check that the DNS record points at the VM and that ports 80 and 443 are open.
Caddy says why here, on the VM:

```bash
sudo journalctl -u caddy -n 50 --no-pager
```

## 7. The VM: firewall

Leave SSH, 80 and 443. Close the rest. If your SSH server listens on another
port than 22, allow that port first, or you lock yourself out.

```bash
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw --force enable
sudo ufw status
```

**Check:** keep this session open, open a new SSH session to the VM, and see
that it works. Then run the `curl` of part 6 again.

## 8. Enroll two security keys

Do this with no agent watching: your own SSH session to the VM, and a browser
on your computer.

1. On the VM, open an enrollment. It prints a square code for the phone app,
   which you ignore, and a long line of letters and digits. That line is the
   code. It works for 10 minutes.

```bash
sudo shoephoned enroll --name key-a
```

2. On your computer, open `https://approve.example.internal` in a browser.
3. Open **Enroll this security key** at the bottom of the page.
4. Type or paste the code.
5. Plug in the first security key. Press **Register key**, type the key's PIN
   and touch the key.
6. If the browser offers to save a passkey on the computer or a phone, choose
   the security key instead. A **passkey** that is synced between devices is
   refused.
7. On the VM, open a second enrollment.

```bash
sudo shoephoned enroll --name key-b
```

8. Repeat steps 3 to 5 with the second key.

**Check, on the VM:** two lines, `key-a` and `key-b`. `no push token
registered` is normal without the phone app.

```bash
sudo shoephoned devices
```

**Check, on your computer:** on the page press **Sign in with your security
key** and touch a key. The page then says `No request is waiting.`

**If it fails:**

| The page says | Do this |
|---|---|
| wrong code | Paste the code again, whole |
| the enrollment code expired | Run the `enroll` command again |
| a message about synced or backup-eligible | You used a passkey. Use a hardware key |
| already enrolled | Use the other key or the other name |

## 9. The host: trust the CA

The VM holds no credential to any host, so you carry the public key there
yourself.

1. On your computer, fetch the public key and copy it to the host.

```bash
scp approve.example.internal:shoephone_user_ca.pub .
scp shoephone_user_ca.pub web01:
```

2. On the host, make the admin account for the agent. It has no password. It
   may run anything with `sudo`.

```bash
sudo useradd --create-home --shell /bin/bash agent-admin
echo 'agent-admin ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/agent-admin
sudo chmod 0440 /etc/sudoers.d/agent-admin
sudo visudo -cf /etc/sudoers.d/agent-admin
```

3. On the host, put the public key and the host's principal in place.

```bash
sudo install -m 0644 "$HOME/shoephone_user_ca.pub" /etc/ssh/shoephone_user_ca.pub
sudo install -d -m 0755 /etc/ssh/principals
echo 'agent-admin:web01' | sudo tee /etc/ssh/principals/agent-admin
```

4. On the host, tell sshd. Run this block once only. Keep your session open.
   The `Match` lines apply to the one account: it can log in only with a
   certificate from your CA that names this host.

```bash
printf '\nMatch User agent-admin\n    TrustedUserCAKeys /etc/ssh/shoephone_user_ca.pub\n    AuthorizedPrincipalsFile /etc/ssh/principals/%%u\n    AuthorizedKeysFile none\n' | sudo tee -a /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh
```

**Check, on the host:** three lines, naming the CA file, the principals folder
and `none`.

```bash
sudo sshd -T -C user=agent-admin,host=web01,addr=192.0.2.10 | grep -i -E '^(trustedusercakeys|authorizedprincipalsfile|authorizedkeysfile) '
```

**Check, on the host:** `NTPSynchronized=yes`.

```bash
timedatectl show -p NTPSynchronized
```

**If `sshd -t` reports an error,** remove the lines you added at the end of
`/etc/ssh/sshd_config` before you close the session. If your configuration has
`AllowUsers` or `AllowGroups` lines, add `agent-admin` to them.

## 10. The agent machine: the CLI and its key

You may hand steps 1 to 4 and 7 to the agent: nothing in them is secret from
it. First install the tools on the agent machine. On Debian or Ubuntu:

```bash
sudo apt update && sudo apt install -y build-essential curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"
```

On macOS, run `xcode-select --install` in place of the first line.

1. Build and install the CLI.

```bash
git clone https://github.com/curtisgalloway/shoephone.git "$HOME/shoephone"
cd "$HOME/shoephone" && cargo build --release --locked --bin shoephone
mkdir -p "$HOME/.local/bin"
install -m 0755 "$HOME/shoephone/target/release/shoephone" "$HOME/.local/bin/shoephone"
```

2. Make the key that signs requests. The table it prints is public and goes to
   the daemon. The message about the order of updates is for daemons that
   already run; skip it.

```bash
"$HOME/.local/bin/shoephone" keygen --name laptop > "$HOME/laptop-caller.toml"
```

3. Point the CLI at the daemon. This replaces the file if you had one.

```bash
mkdir -p "$HOME/.config/shoephone"
printf 'daemon = "https://approve.example.internal"\ncaller = "laptop"\n' > "$HOME/.config/shoephone/config.toml"
```

Use the daemon's own `https://` address. The CLI follows no redirect, and with
a key it refuses plain `http://` to another machine.

4. Put `$HOME/.local/bin` on your `PATH` if `shoephone --version` is not
   found.
5. On your computer, carry the table to the VM.

```bash
scp laptop:laptop-caller.toml .
scp laptop-caller.toml approve.example.internal:
```

6. On the VM, read it. It comes from a machine the agent controls, and you are
   about to make it part of the approver's configuration.

```bash
cat "$HOME/laptop-caller.toml"
```

It must hold exactly two lines: `[callers.laptop]`, then
`public_key = "ssh-ed25519 ` followed by one run of letters, digits, `+`
and `/`, and a closing quote. **If there is anything else, stop.** A second caller, or a
table such as `[principals]` (the hosts the daemon signs for), would be
accepted and would give the agent more than you meant.

Then add it, once, and restart.

```bash
cat "$HOME/laptop-caller.toml" | sudo tee -a /etc/shoephone/shoephoned.toml >/dev/null
sudo systemctl restart shoephoned
systemctl is-active shoephoned
```

7. On the agent machine, make sure an ssh-agent is running. **ssh-agent** is
   the program that holds keys for `ssh`. This must print a path.

```bash
printenv SSH_AUTH_SOCK
```

If it prints nothing, run `eval "$(ssh-agent -s)"` in the shell the agent will
use.

**Check, on the agent machine:** it ends in `ready`.

```bash
shoephone doctor
```

| `doctor` says | Do this |
|---|---|
| `wrong_caller` | The table is not in the daemon's configuration, or the daemon was not restarted |
| `clock_skew` | Fix this machine's clock |
| daemon unreachable | Check the name and the `curl` of part 6 |
| no approver device is enrolled | Do part 8 |

## 11. The first request

You approve a **window**: a span of time, 60 minutes unless the request asks
for another with `--window 30`. Each certificate inside it lasts 15 minutes,
and `shoephone renew web01` gets the next one without asking you again. Where
the command says "phone", it means your approver: here the page and your key.

1. On the agent machine, ask.

```bash
shoephone request web01 --reason "first test of the approver"
```

It prints a **match code**, two words such as `copper-turtle`, and waits up to
5 minutes.

2. On your computer, open `https://approve.example.internal`. Sign in if asked.
3. Compare the two words with the terminal. Check the host and the end time.
4. Press **Approve**, type the PIN and touch your security key.

**Check:** the CLI says `approved: admin on web01 until the certificate
expires`.

5. Connect once by hand. `ssh` asks whether to trust the host's key. Compare
   the fingerprint with the output of
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the host before you
   answer `yes`.

```bash
ssh agent-admin@web01 sudo id
```

**Check:** it prints `uid=0(root)`.

6. End the window.

```bash
shoephone disavow web01
```

This also takes the certificate out of your ssh-agent. A copy made earlier
still works until it expires, at most 15 minutes (the message calls this its
TTL). To tell an agent how to use the CLI, have it run `shoephone --skill`.

**If `ssh` says `Permission denied (publickey)`,** read the host's reason:

```bash
sudo journalctl -u ssh -n 30 --no-pager
```

Check the principals file, the `Match` block and the clocks.

**If `ssh` says `Too many authentication failures`,** your agent holds many
keys. Name the right one:

```bash
ssh -o IdentitiesOnly=yes -i "$HOME/.local/state/shoephone/hosts/web01/session_ed25519" agent-admin@web01 sudo id
```

## 12. Notifications

Do this so that you hear about requests, and have a record off the VM.

1. Install the ntfy app on your phone. Subscribe to a topic with a name nobody
   can guess. Anyone who knows the name can read the notifications. They say
   what happened and nothing about which host.
2. On the VM, add the topic. Put your topic's address in place of
   `https://ntfy.example.internal/shoephone`.

```bash
sudo tee -a /etc/shoephone/shoephoned.toml >/dev/null <<'EOF'

[notify]
url = "https://ntfy.example.internal/shoephone"
click = "https://approve.example.internal"
EOF
sudo systemctl restart shoephoned
```

A protected topic also takes a line `token = "..."`.

**Check:** make another request (part 11). Your phone gets a notification.
Decline it on the page. A decline starts a 5 minute pause before the next
request.

# Looking after it

## Check that all is well

On the agent machine:

```bash
shoephone doctor
```

On the VM, `active` and then the recent log:

```bash
systemctl is-active shoephoned
sudo journalctl -u shoephoned -n 30 --no-pager
```

## Back up

The backup holds the CA key. Keep it and its passphrase
[out of every agent's reach](README.md#keep-these-from-every-agent).

1. On the VM, stop the daemon, pack and encrypt both folders, and start it
   again. `gpg` asks for a passphrase twice. Keep it in a password manager.

```bash
export GPG_TTY=$(tty)
sudo systemctl stop shoephoned
sudo tar -C / -czf - etc/shoephone var/lib/shoephone | gpg --symmetric --yes --output "$HOME/shoephone-backup.tar.gz.gpg"
sudo systemctl start shoephoned
```

It replaces an older backup in the same place.

**Check:** the date and time are from just now.

```bash
ls -l "$HOME/shoephone-backup.tar.gz.gpg"
```

2. On your computer, fetch it. This replaces an older one of the same name.

```bash
scp approve.example.internal:shoephone-backup.tar.gz.gpg .
```

**Check, on the VM:** type the passphrase from your password manager. It lists
files, among them `var/lib/shoephone/user_ca`.

```bash
export GPG_TTY=$(tty)
gpg --no-symkey-cache --decrypt "$HOME/shoephone-backup.tar.gz.gpg" | tar -tz
```

## Restore

A restore goes back in time. A security key you removed since the backup can
approve again. A window you ended since can be open again. A caller you
removed is back.

**On a new VM, first** do parts [1](#1-the-vm-account-packages-and-clock),
[2](#2-the-vm-build-and-install), [6](#6-the-vm-https-with-caddy) and
[7](#7-the-vm-firewall), point the DNS record at it, and install the service
without starting it. The check of part 6 cannot pass until the restore is done.

```bash
sudo cp "$HOME/shoephone/contrib/systemd/shoephoned.service" /etc/systemd/system/
sudo systemctl daemon-reload
```

1. On your computer, copy the backup to the VM.

```bash
scp shoephone-backup.tar.gz.gpg approve.example.internal:
```

2. On the VM, restore. What was there before is set aside.

```bash
export GPG_TTY=$(tty)
sudo systemctl stop shoephoned
sudo test -d /var/lib/shoephone && sudo mv /var/lib/shoephone /var/lib/shoephone.old
sudo test -d /etc/shoephone && sudo mv /etc/shoephone /etc/shoephone.old
gpg --decrypt "$HOME/shoephone-backup.tar.gz.gpg" | sudo tar -C / -xzpf -
sudo systemctl enable --now shoephoned
```

3. List the keys, and remove any you had removed before (see [A lost security
   key](#a-lost-security-key-or-a-lost-agent-machine)).

```bash
sudo shoephoned devices
```

4. The configuration is the old one too. If there was one here before, compare
   them: lines marked `<` are from before the restore, lines marked `>` came
   back with it.

```bash
sudo diff /etc/shoephone.old/shoephoned.toml /etc/shoephone/shoephoned.toml
```

   In `/etc/shoephone/shoephoned.toml`, delete each caller you had removed, and
   add what you had added since, then restart:

```bash
sudo systemctl restart shoephoned
```

5. On the agent machine, check that all is well and end any window that came
   back. `doctor` ends in `ready`. `disavow` says there is no window, with exit
   status 1, if none came back.

```bash
shoephone doctor
shoephone disavow web01
```

6. When all of that is right, delete what was set aside. It holds a CA key.

```bash
sudo rm -rf /var/lib/shoephone.old /etc/shoephone.old
```

## Update

Back up first. This keeps the old program.

```bash
cd "$HOME/shoephone"
sudo cp /usr/local/bin/shoephoned /usr/local/bin/shoephoned.previous
git pull --ff-only && cargo build --release --locked && sudo install -m 0755 target/release/shoephoned /usr/local/bin/shoephoned
sudo systemctl restart shoephoned
systemctl is-active shoephoned
```

Then update the CLI, on the agent machine:

```bash
cd "$HOME/shoephone" && git pull --ff-only && cargo build --release --locked --bin shoephone && install -m 0755 target/release/shoephone "$HOME/.local/bin/shoephone"
```

## Go back to the old version

```bash
sudo install -m 0755 /usr/local/bin/shoephoned.previous /usr/local/bin/shoephoned
sudo systemctl restart shoephoned
systemctl is-active shoephoned
```

**If it does not start,** read the log. An older program refuses a
configuration with a setting it does not know; remove that setting.

## Replace the CA key

Do this if the key may have leaked, or now and then.

1. On the VM, move the old key aside and make a new one. The running daemon
   still uses the old one until step 3.

```bash
sudo mv /var/lib/shoephone/user_ca /var/lib/shoephone/user_ca.old
sudo shoephoned init-ca > "$HOME/shoephone_user_ca.pub"
```

2. Carry the new public key to each host as in part 9 step 1. Then, on each
   host, add it beside the old one.

   **If the old key leaked,** do not add it. In place of the rest of step 2, do
   step 4, then step 3 with its check, then step 5.

```bash
cat "$HOME/shoephone_user_ca.pub" | sudo tee -a /etc/ssh/shoephone_user_ca.pub
```

3. On the VM, restart.

```bash
sudo systemctl restart shoephoned
```

**Check:** make a request and log in (part 11).

4. On each host, leave only the new key.

```bash
sudo install -m 0644 "$HOME/shoephone_user_ca.pub" /etc/ssh/shoephone_user_ca.pub
```

5. On the VM, delete the old key, and make a new backup.

```bash
sudo rm /var/lib/shoephone/user_ca.old
```

## A lost security key, or a lost agent machine

To remove a security key, on the VM:

```bash
sudo systemctl stop shoephoned
sudo shoephoned forget --name key-a
sudo systemctl start shoephoned
```

Windows that key already opened stay open. End them with
`shoephone disavow web01`. Then enroll a new key (part 8).

For a lost agent machine, first open the page, sign in, and press **End** on
each window. A certificate already on that machine works until it expires, at
most 15 minutes. Then remove its caller: delete the `[callers.laptop]` line and
the `public_key` line under it from `/etc/shoephone/shoephoned.toml`, keep the
`[callers]` line, and restart the daemon.

## Remove everything

Hosts first, so that nothing trusts a key you are about to delete. Before you
start, run `shoephone disavow web01` on the agent machine.

1. On each host:

```bash
sudo sed -i '/^Match User agent-admin$/,+3d' /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh
sudo rm /etc/ssh/principals/agent-admin /etc/ssh/shoephone_user_ca.pub /etc/sudoers.d/agent-admin
sudo userdel --remove agent-admin
```

2. On the VM, or delete the VM. This removes every copy of the CA key on it,
   Caddy's own keys, and the two ports you opened.

```bash
sudo systemctl disable --now shoephoned
sudo rm -f /etc/systemd/system/shoephoned.service /usr/local/bin/shoephoned /usr/local/bin/shoephoned.previous
sudo rm -rf /etc/shoephone /etc/shoephone.old /var/lib/shoephone /var/lib/shoephone.old
sudo systemctl daemon-reload
sudo apt purge -y caddy
sudo rm -rf /var/lib/caddy /etc/caddy
sudo ufw delete allow 80/tcp
sudo ufw delete allow 443/tcp
rm -rf "$HOME/shoephone" "$HOME/shoephone-backup.tar.gz.gpg" "$HOME/shoephone_user_ca.pub" "$HOME/laptop-caller.toml"
```

3. On your computer, delete every copy of the backup. Delete the DNS record and
   the ntfy subscription.

```bash
rm -f shoephone-backup.tar.gz.gpg shoephone_user_ca.pub laptop-caller.toml
```

4. On the agent machine:

```bash
rm "$HOME/.local/bin/shoephone" "$HOME/.config/shoephone/config.toml"
rm -r "$HOME/.local/state/shoephone"
rm -rf "$HOME/shoephone" "$HOME/laptop-caller.toml"
```
