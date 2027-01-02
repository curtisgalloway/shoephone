<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# The daemon on a machine at home

This guide is the [VM guide](vm.md) with a few differences. It lists only
those, and links to the steps that are the same. Read
[README.md](README.md) in this folder first.

**Who can take over the approver here:** anyone with root on that machine. Give
no agent an account on it. Do not use the machine the agent works on. Keep your
router's and DNS logins, and the backup's passphrase,
[out of every agent's reach](README.md#keep-these-from-every-agent).

**Terms**

- **Daemon:** the shoephone service, `shoephoned`.
- **Certificate authority (CA):** something that signs certificates. There are
  two here and they are not the same. The daemon's CA signs SSH logins. Caddy's
  private CA signs the web page's HTTPS certificate.
- **Trust store:** the list of certificate authorities a computer or browser
  believes.
- **Reverse proxy:** a web server that takes HTTPS connections and passes them
  to another program. Here it is [Caddy](https://caddyserver.com).
- **VPN:** an encrypted link that puts a device on your home network from
  elsewhere.
- **Tunnel service:** a company's service that makes a machine at home
  reachable from the internet through their servers.
- **Sign-in:** the daemon takes only requests that say who sent them.

## Names

The names are those of [vm.md](vm.md#names-to-replace), with these changes:

| Name | Replace with |
|---|---|
| `approve.example.internal` | the daemon machine's name on your network. A name under `.internal` is fine here. It must be a name, not an address |
| `192.0.2.10` | where this guide says so, the daemon machine's address on your network |

"The VM" in the VM guide is your machine at home.

## What differs

| Topic | Here |
|---|---|
| Name | only your network knows it |
| Certificate | from Caddy's private CA, which you install on your devices |
| Ports | nothing opened on your router |
| From away | over a VPN |

## Do this

1. Do VM guide parts [1](vm.md#1-the-vm-account-packages-and-clock),
   [2](vm.md#2-the-vm-build-and-install),
   [3](vm.md#3-the-vm-configuration),
   [4](vm.md#4-the-vm-make-the-ca-key) and
   [5](vm.md#5-the-vm-start-the-daemon), unchanged.
2. Give the machine its name, as below. This takes the place of the public DNS
   record.
3. Set up HTTPS as below. This takes the place of part 6.
4. Set the firewall as below. This takes the place of part 7.
5. Do VM guide parts [8](vm.md#8-enroll-two-security-keys),
   [9](vm.md#9-the-host-trust-the-ca),
   [10](vm.md#10-the-agent-machine-the-cli-and-its-key),
   [11](vm.md#11-the-first-request) and
   [12](vm.md#12-notifications), unchanged.
6. Use [Looking after it](vm.md#looking-after-it) for checks, backups, updates,
   key replacement and removal.

## The name

Best: add a DNS record on your router that points `approve.example.internal`
at the machine, and give the machine a fixed address there.

If your router cannot, run this on your computer, on the agent machine and on
any other device that will reach the daemon, with the machine's address in
place of `192.0.2.10`:

```bash
echo '192.0.2.10 approve.example.internal' | sudo tee -a /etc/hosts
```

## HTTPS with a private CA

A public certificate needs a name the internet can see, so Caddy makes its own
CA. You then tell your computer and the agent machine to believe it.

**Know what this means:** a device that trusts this CA believes any web site
certificate it signs. Whoever has root on the daemon machine can then pose as
any site to that device. That is one more reason to keep the machine closed.

1. On the daemon machine:

```bash
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
approve.example.internal {
    tls internal
    reverse_proxy 127.0.0.1:7391
}
EOF
sudo systemctl reload caddy
```

2. On the daemon machine, copy the CA's certificate, which is public, to your
   home folder.

```bash
sudo cp /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt "$HOME/caddy-root.crt"
sudo chown "$(id -un)" "$HOME/caddy-root.crt"
```

If the file is not there, find it with
`sudo find /var/lib/caddy -name root.crt`.

3. On your computer, fetch it and pass it to the agent machine.

```bash
scp approve.example.internal:caddy-root.crt .
scp caddy-root.crt laptop:
```

4. On each of the two that runs Debian or Ubuntu, in the folder that holds the
   file:

```bash
sudo cp caddy-root.crt /usr/local/share/ca-certificates/shoephone-caddy.crt
sudo update-ca-certificates
```

On each that runs macOS:

```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain caddy-root.crt
```

5. Some browsers, Firefox among them, and Chrome on Linux, keep their own trust
   store. In the browser on your computer, open its certificate settings and
   import `caddy-root.crt` as an authority for web sites. Then restart the
   browser.

**Check, on the agent machine:** `"code":"unsigned"` and `401`.

```bash
curl -sS -w ' %{http_code}\n' https://approve.example.internal/api/status
```

**Check, in the browser:** the page opens with no certificate warning. A
security key does not work on a page with a warning, so do not click past one.
Fix the trust store instead.

## Firewall

Leave SSH and 443. If your SSH server listens on another port than 22, allow
that port first.

```bash
sudo ufw allow OpenSSH
sudo ufw allow 443/tcp
sudo ufw --force enable
sudo ufw status
```

Do not forward any port from your router to this machine.

**Check:** open a new SSH session before you close this one.

## Approving from away

Join your home network with a VPN, such as WireGuard, then open the page as at
home. The name must resolve over the VPN. Setting the VPN up is not covered
here.

A tunnel service also works, and needs no VPN. It is the weaker choice. A
tunnel that ends HTTPS on the company's servers can read what passes and change
what the page shows you, which the daemon itself could also do. The VM guide's
rule then applies to the company too.

Notifications through ntfy need no VPN: the daemon sends them outward.

## Restoring onto a new machine

Follow [Restore](vm.md#restore), with this guide's name, HTTPS and firewall
steps where it says parts 6 and 7. The backup does not hold Caddy's private CA,
so the new machine makes a new one. Do HTTPS steps 1 to 5 again, and remove the
old CA from every trust store. Until then `shoephone doctor` says `not ready`,
with `invalid peer certificate`.

## Why sign-in stays on

The configuration from the VM guide has `[callers]`, so sign-in is on. Leave
it on, even though only your network can reach the daemon. Without it, anything
on your network, including the agent and any program on any device, can read
your history, file requests, use up the hourly limit, and decline or end what
you approved.

## Removing it

Follow [Remove everything](vm.md#remove-everything). Then delete the DNS record
or `/etc/hosts` line, and remove the Caddy CA from each trust store. On Debian
or Ubuntu:

```bash
sudo rm /usr/local/share/ca-certificates/shoephone-caddy.crt
sudo update-ca-certificates --fresh
```

On macOS, delete it in Keychain Access. In a browser, delete it in the
certificate settings.
