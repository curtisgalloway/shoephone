---
name: shoephone
description: Request a person-approved, short-lived SSH certificate for admin work on a host, renew it inside the approved window, end it early, and check why a request cannot succeed before making it. Also file Terraform trust and apply jobs, and ask for one run of a named, pre-approved command (a recipe) whose secrets the agent never sees, each for a person to approve. Use when an agent session needs escalation beyond its promptless read-only account, or when `shoephone` exits non-zero and you need to know what the code means.
---
<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# shoephone {{VERSION}}

`shoephone` gets you admin on one host, for a limited time, with a person's
approval. You already have a promptless read-only account for everyday work.
When a task needs more, this tool asks the daemon for an SSH certificate, a
person approves or declines, and on approval the certificate goes into your
ssh-agent. They do that in the phone app, or on the daemon's web page with a
security key. Either one will do, except for [attest
requests](#attest-a-service-asks-the-person-to-sign-a-statement).

Use it only when the task needs admin. A decline is a normal answer, not a
tool failure.

It also asks for narrower things than admin on a host, each approved the
same way: a Terraform change (`trust`, `apply`), or one run of a command the
operator set up ahead of time (`run`; see [Recipes](#recipes-one-run-of-a-named-command)).

## Invocation

```bash
shoephone [--json] [--daemon URL] <command>
shoephone doctor                     # check everything a request needs
shoephone request <host> --reason "..." [--context URL] [--window MINUTES]
shoephone renew <host>               # a fresh certificate inside the open window
shoephone disavow <host>             # end the window early; unload the key
shoephone status                     # list open windows and the job that has not finished
shoephone trust <project> --reason "..."
shoephone apply <project> --manifest FILE --reason "..." [--allow-destroy]
shoephone recipes                    # list the recipes that can be asked for now
shoephone run <recipe> [--param name=value ...] --reason "..."
shoephone attest <service> --statement FILE --reason "..."   # FILE may be -
shoephone keygen --name <name>       # make the key that signs requests
shoephone --skill                    # print this document
shoephone --version
```

The daemon address comes from `--daemon`, then `$SHOEPHONE_DAEMON`, then
`daemon = "https://..."` in `~/.config/shoephone/config.toml`. `doctor`
reports which one is in effect and whether it answers.

Give the daemon's final address: a redirect is not followed (exit 3, naming
where it points). With a caller key the CLI refuses plain `http://` to another
machine (exit 3); without one it warns on stderr and goes on. Plain http to
`localhost` or a loopback address is accepted.

**`--reason` is required** and is read by the person who decides.
In one or two sentences, say what the task is, why it needs admin on that
host, and roughly what you will run. It is kept in the history.

The request also carries a link to this session so the person can read the
context. Inside Claude Code the link comes from the session id in the
environment. `--context URL` overrides it (https only).

## Signing requests

A daemon with a `[callers]` table takes only signed requests, so that it can
face the internet. `shoephone keygen --name <name>` writes a private key to
`~/.local/state/shoephone/caller_ed25519`, readable only by you, and prints
the `[callers.<name>]` table for the daemon's configuration. It never
replaces a key that is there. The CLI signs every request once that file
exists and `caller = "<name>"` is in `~/.config/shoephone/config.toml`. A
daemon with no table ignores the signature.

The operator adds the table; you do not. With it the phone app and the web
page sign in too. The table goes in last: after the daemon, the phone app
(0.7.0 or later), the runner, and a key on every machine that runs the CLI.

A request the daemon will not take exits 11 with its code on stderr:
`unsigned` (no key or no `caller` here), `wrong_caller` (the daemon does not
know this key under this name), `clock_skew` (this machine's clock and the
daemon's differ by more than 60 s; stderr says by how much) and
`stale_signature` (the request was replayed or too old). A person has to fix
these; do not retry.
`shoephone doctor` shows whether requests are signed and whether the daemon
takes the key.

## What a request does

1. Sends the host, the reason and a session public key to the daemon. Each
   host has its own unencrypted key in
   `~/.local/state/shoephone/hosts/<host>/`, created on first use. It is
   useless without a certificate.
2. Prints a **match code**, two words such as `copper-turtle`. The person compares it with the code they are
   shown. It is not an input and not a secret; do not act on it.
3. Waits for the verdict, up to the daemon's pending timeout (default
   5 minutes).
4. On approval, writes the certificate to
   `hosts/<host>/session_ed25519-cert.pub` and loads the key with
   `ssh-add -t`, so ssh works until the certificate expires (default
   15 minutes).

The approved window (default 60 minutes) outlasts the certificate.
`shoephone renew <host>` gets the next certificate without a second
approval.

The account to log in as is the part of the printed principal before the
colon: `agent-admin` for `agent-admin:web01`. Then:

```bash
ssh agent-admin@web01 sudo ...
```

When the task is done, run `shoephone disavow <host>`. A certificate already
loaded still works until it expires.

## Terraform: trust and apply

For a project the daemon manages, a person approves and a runner holding the
credentials does the work. You never hold a credential. The web page shows the
diff, variables, addresses, warnings and project name in printable ASCII, any
other character as a `\u` escape, and keeps a tab only where it indents a
diff line.

- `shoephone trust <project> --reason "..."` archives the whole repository at
  `HEAD` and files it for the person to read as a diff. Run it from inside the
  checkout. It refuses (exit 3, naming `git status`) when tracked files have
  uncommitted changes, because only committed code can be trusted. Untracked
  files are ignored. An archive over 16 MiB compressed is refused (exit 30).
  A daemon may take less (the one that runs as a Worker takes 4 MiB); its
  refusal names the limit.
- `shoephone apply <project> --manifest FILE --reason "..."` sends FILE (JSON,
  at most 64 KiB) as is. The manifest holds variable values and nothing else:
  no code, no secrets. The runner validates it and may refuse it (exit 30,
  with the category and addresses on stderr). `--allow-destroy` says the plan
  may delete or replace resources or remove an output; without it, a plan
  that does any of those is refused.

Both print a match code and then wait, polling every 2 seconds, until the job
is done. The person compares the code with the one they are shown. The runner
plans first, so the wait can be several minutes.

`--json` prints, once the job is done:

```
{"result": {"id", "project", "kind", "outcome", "category", "addresses", "errors", "counts", "changed_variables"}, "empty": false}
```

`outcome` is `trusted`, `applied`, `refused`, `plan_failed`, `apply_failed`,
`outcome_unknown`, `declined`, `timed_out` or `killed`. `category` and
`addresses` describe a failure (`null` and `[]` otherwise). `errors` is `[]`
except for `plan_failed`, where it holds the text of Terraform's errors (at
most 8 entries of 400 printable ASCII characters each, cleaned by the runner;
on a terminal each is a `shoephone: error:` line on stderr). Read it to fix
the code or manifest; a provider may echo a value in an error, so do not
repeat it outside the task. A failed apply and a recipe carry no error text.
`counts`
(`create`, `update`, `replace`, `delete`) and `changed_variables` come from
the plan summary and are `null` when there is none. Manifest values are never
printed. `summary` is null for trust jobs; for an apply it appears once the
runner has planned.

A runner may be set to check the approval of a trust or an apply itself. If
it cannot, the job is `apply_failed` with category `approval_unverified`
(exit 101): nothing was trusted and nothing applied. Tell the person. Filing
again can help after a lost answer, an approval given too late, or a trust
that a second trust of the project superseded; otherwise the reason in the
runner's log decides. An apply `refused` with `no_trusted_revision` just
after the check was turned on means the project has to be trusted again.

`trust` sends what `git archive` produces. It honors `export-ignore` and
`export-subst` and archives submodules empty, so what is reviewed and run is
the archived form, and modules that live in submodules are absent.

## Recipes: one run of a named command

A recipe is one command the operator set up ahead of time on a runner (the
machine that holds the credentials): a fixed program, a fixed argument
template with named parameters, and the secrets the command needs. You pick
the recipe and give its parameters. You never write the command line, never
see a secret, and never get the command's output. A person approves each run
in the phone app or on the web page, where they read **the recipe's name and the exact arguments**
your parameters turned into.

**When to use a recipe, and when a window.** Look at `shoephone recipes`
first. If a recipe does the operation you need, use it: it is one approved
run of one known command, with credentials you never hold, and it is easy for
a person to judge. Ask for an SSH window (`request`) only when no recipe
fits, because admin on a host is the wider grant.

- `shoephone recipes` lists what can be asked for now: each recipe's name,
  its description, how long one run may take, and its parameters with their
  types and limits. It only reads; nobody is asked. With nothing listed it
  exits 1.
- `shoephone run <recipe> [--param name=value ...] --reason "..."` files one
  run. Give every declared parameter exactly once; there are no defaults and
  no positional parameters. `--param=name=value` is the same as
  `--param name=value`. The value is everything after the first `=`, may
  be empty, and may not hold a line break. A `string` must fit its `pattern`
  or be `one_of` the listed values, a `number` must fit `min`, `max` and
  `integer`, a `bool` is `true` or `false`. Every value must be printable
  ASCII, and one that starts with `-` is refused unless the parameter says
  `allow_leading_dash`.

`run` prints a match code and then waits, polling every 2 seconds, until the
job is done. The runner checks the parameters first. If one does not fit,
the job ends `refused` before anyone is asked and without a cooldown, and
the CLI names the parameter (exit 30). Otherwise the person compares the
code with the one they are shown and approves or declines. One approval is one run.

**Parameter values are never printed back.** Not in text, not in `--json`,
not in an error message: the CLI names the parameter, or its position when
it cannot tell the name from the value. Do the same in what you write. The
approver does read every value, as an argument, so do not pass anything the
approver should not see, and never pass a secret: a secret a recipe needs is
already on the runner.

On success the text output is `ran: <recipe>`, then one `name=value` line
per result field the recipe declares (for example the id of a record it
made). `--json` prints, once the job is done:

```
{"result": {"id", "recipe", "kind", "outcome", "category", "parameters", "exit_status", "duration_ms", "fields"}, "empty": false}
```

`kind` is `recipe`. `outcome` is `ran`, `recipe_failed`, `refused`,
`plan_failed`, `outcome_unknown`, `declined`, `timed_out` or `killed`.
`category` says why a job did not run to exit status 0 (`null` otherwise),
and `parameters` lists the names of the parameters a refusal is about (`[]`
otherwise). `exit_status` is the command's own status, `null` when it never
started or a signal ended it. `duration_ms` is `null` when nothing ran.
`fields` is an object of the declared result fields, `{}` unless the command
exited 0. What the command printed is not in the document and cannot be
asked for; it is in a log on the runner that only the operator reads.

`shoephone recipes --json` prints:

```
{"result": {"recipes": [{"name", "description", "params", "timeout_minutes", "parallel", "definition"}]}, "empty": false}
```

with each of `params` as
`{"name", "type", "pattern", "one_of", "max_len", "min", "max", "integer", "allow_leading_dash"}`.
`type` is `string`, `number` or `bool`; a limit that is not set is `null`.
`parallel` says whether a second run may be approved while one is running.
`definition` is a digest of the recipe's definition; it changes when the
operator changes the recipe. With nothing listed the document is
`{"result": null, "empty": true, "reason": "..."}`.

A recipe request that is waiting cannot be withdrawn from the CLI: the
person declines it, or it times out.

### What each recipe refusal and outcome exits with

A refusal when the request is filed names its code in parentheses on stderr;
nothing was queued, nobody was asked, and `--json` prints no document. The
others are a finished job's `outcome` and `category`.

| When | Code or outcome | Exit | Meaning | What to do |
|---|---|---|---|---|
| before filing | a missing `--reason` or recipe name, a `--param` that is not `name=value`, a name given twice, a line break in a value | 2 | usage; no request was sent | fix the argument stderr names |
| before filing | `params_too_large` | 30 | the parameters come to more than 16 KiB | shorten them |
| filing | `unknown_recipe` | 30 | the daemon has no recipe of that name | `shoephone recipes` |
| filing | `recipe_unavailable` | 3 | the recipe exists, and its runner has not listed it, so nothing can run it now | tell the person; right after the runner or the daemon has started, one retry a minute later is reasonable |
| filing | `recipe_timeout_too_long` | 3 | the recipe's time limit is longer than the daemon will wait | tell the person; the operator must change it |
| filing | 404 with no error document | 3 | the daemon is older than recipes, or the path is hidden | recipes cannot be used there; the other commands work |
| filing | `busy` | 20 | another request is waiting for a verdict | wait for it; a retry is free |
| filing | `cooldown`, `rate_capped` | 23 | the shared cooldown or rate cap; stderr says until when | come back after that time |
| filing | `reason_required`, `bad_request` | 30 | the daemon refused the body | fix the request |
| done | `refused`: `param_missing`, `param_unknown`, `param_duplicate`, `param_type`, `param_constraint`, `param_leading_dash`, `param_not_ascii` | 30 | a parameter does not fit the recipe; `parameters` and stderr name it. Nobody was asked; no cooldown | fix that parameter and file again |
| done | `refused`: `params_malformed`, `params_too_large`, `unknown_recipe`, `recipe_source_unsupported` | 30 | the runner cannot take the request as filed, or does not have that recipe | change the request, or tell the person |
| done | `plan_failed`, any category (`plan_timeout`: no runner took the request in time; `runner_stopping`: the runner was being restarted, so file it again in a few minutes) | 100 | the runner could not prepare the run. Nobody was asked; nothing ran | tell the person; the operator must fix it |
| done | `declined`, `timed_out`, `killed` | 12 | the person's answer | do not retry |
| done | `ran` | 0 | the command exited 0 | read `fields` |
| done | `recipe_failed`: `exit_status`, `timeout`, `signal` | 103 | the approved command started and exited nonzero, ran past its time limit, or was ended by a signal. What it did before that stays done | check the real state before filing again |
| done | `recipe_failed`, any other category (such as `recipe_changed`) | 103 | the run was approved and the runner stopped it before the command started. The approval is spent | file again if still needed; tell the person if it repeats |
| done | `outcome_unknown` | 102 | the runner cannot say whether the command ran | check the real state before anything else; do not retry |
| any | the daemon forgot the job, an unknown outcome, a 5xx | 22, or 102 once the job was approved | as for `trust` and `apply` | `shoephone status` first |

## Attest: a service asks the person to sign a statement

Some services gate their own admin actions on the person's approval and
check the signature themselves. Such a service gives you a statement:

```json
{"fields": [{"key": "action", "value": "admin_user_add"}, {"key": "user", "value": "helper"}],
 "service_nonce": "<the service's nonce>"}
```

`shoephone attest <service> --statement FILE --reason "..."` sends it to the
daemon (the service must be listed in the daemon's `[attest]` table), prints
the match code, and waits. The phone app shows every field and signs them; the
web page only shows that a request is waiting and can decline it, so this one
needs the app. On approval, `--json` prints:

```
{"state": "approved", "nonce": "<daemon nonce>", "assertion": {...}, "device": "<name>"}
```

Pass `nonce` and `assertion` to the service; it verifies them against the
approver key it pinned. Nothing else happens on approval. Declined or timed
out exits 12, as for `request`. The request shares the one-at-a-time slot,
the rate cap and the cooldown with SSH requests and jobs.

## Exit status

| Code | Meaning | What to do |
|---|---|---|
| 0 | success | continue |
| 1 | ran fine; the answer is empty (`disavow` with no window; `recipes` with none listed) | not an error; `set -e` will still abort, so use `\|\| true` |
| 2 | usage error | fix the argument named in stderr |
| 3 | missing precondition | configure what stderr names: daemon address, ssh-agent, state dir. For `run`/`recipes`: the daemon does not serve recipes, or no runner can run that one now (`recipe_unavailable`, `recipe_timeout_too_long`); tell the person |
| 4 | daemon unreachable | check DNS, route, TLS trust, and whether the daemon is up |
| 10 | certificate issued but not loaded into the agent | use `ssh -i <key>` as stderr says, or fix ssh-agent |
| 11 | a person must act (no open window; the request needs approval; the daemon will not take this machine's signature) | run `shoephone request <host>` if the task still needs admin; for a sign-in code see [Signing requests](#signing-requests) and tell the person |
| 12 | denied: declined, timed out, or the key does not match the window; for `trust`/`apply`/`run` also `killed` | do not retry; the person saw the request and chose |
| 20 | another request is pending | wait for it; a retry is free |
| 22 | the daemon answered with an error or nonsense, or the connection failed after the request may have been sent; outcome unknown; for `trust`/`apply`/`run` also an unknown result, no result after the CLI's 8 hour backstop, or the daemon forgot the job before it was ever approved (nothing ran) | run `shoephone status` before retrying |
| 23 | cooldown or rate cap; stderr says until when | come back after that time |
| 30 | permanent: unknown host, project or recipe, a malformed key, a manifest, archive or recipe parameter the runner or daemon refused | the request itself must change; stderr names the category |
| 100 | `plan_failed`: the Terraform plan failed; nothing was applied. For `run`: the runner could not prepare the run; nobody was asked and nothing ran | read the category and the `error:` lines on stderr, fix the code or manifest, then file again (`runner_stopping`: the runner was being restarted; nothing is wrong with the job, file it again in a few minutes); for `run`, tell the person |
| 101 | `apply_failed`: the apply started and failed; infrastructure may be partly changed. For `trust`, the runner could not install the change and the previous trust stands. With category `approval_unverified`, nothing ran at all | check the real state; do not blindly file the same apply again |
| 102 | `outcome_unknown`: the runner cannot say whether the apply took effect or the recipe's command ran, or the daemon no longer knows a job it had approved (it lost its saved state) | check the real state before anything else; do not retry |
| 103 | `recipe_failed`: a recipe's run was approved and did not end with exit status 0. The command exited nonzero, ran out of time or was ended by a signal, or the runner stopped the run before the command started; `category` says which | for a command that started, check the real state before filing again |

## Output

`--json` prints a single JSON document on stdout and nothing else.
Diagnostics, including the match code, always go to stderr. `--version`
honors `--json` (`{"version": "..."}`); `--skill` does not, because this
document is its output.

An empty result is marked in the payload
(`{"result": null, "empty": true, "reason": "..."}`), so a caller never needs
the exit status to learn the answer was empty. `trust`, `apply`, `run` and
`recipes` have their shapes in their own sections. `request` and `renew`
return:

```
{"result": {"host", "serial", "valid_before", "ends_at", "certificate", "key", "in_agent"}, "empty": false}
```

## Notes for an agent

- **Exit 12 is a verdict.** Do not retry a declined or timed-out request.
  Each one adds to a growing cooldown, and the rate cap is shared by every
  requester.
- **Exit 102 means check before anything else.** An apply that may or may not
  have happened must be read back from the infrastructure itself. Do not file
  another apply, and never retry it.
- **Never retry exit 12 on `trust` or `apply` either.** A declined or timed-out
  job is the person's answer, and it adds to the cooldown.
- **Never retry exit 12 on `run`,** for the same reason. Exit 30 on `run` is
  different: the runner refused a parameter before anyone was asked, so fix
  it and file again.
- **Prefer a recipe to a window.** When `shoephone recipes` lists the
  operation, ask for that, not for admin on the host. Say in `--reason` what
  the run is for; the person reads it beside the exact arguments.
- **Exit 103 is not a retry signal.** A command that started may have done
  part of its work. Read `category` and `exit_status`, check the real state,
  and only then decide.
- **Do not repeat a parameter value** in your own output when it came to you
  in confidence. The CLI never does.
- **A trust request is rare.** The person has to read a diff of the whole
  repository. File one only after the code change is committed and reviewed,
  and say in `--reason` what changed.
- **The manifest holds data only.** Variable values go in; code, scripts and
  secrets never do. To change what Terraform does, change the code and trust
  it.
- **One host per request.** A window covers one host and one key. Admin on a
  second host is a second request and a second approval.
- **Run `shoephone doctor` first** in a new environment. It reports the
  daemon, the enrolled approver devices, the hosts the daemon signs for, and
  whether ssh-agent is reachable. It exits 3 if anything is missing.
- **Show the match code to the person exactly as printed.** Never paraphrase
  it.
- **If ssh-agent refuses the key** (exit 10 with "agent refused operation" on
  every request; the 1Password agent does this), set `agent = false` in
  `~/.config/shoephone/config.toml`. The CLI then skips ssh-agent, exits 0,
  and leaves the certificate beside the host's session key. Point ssh at it
  in `~/.ssh/config`:

  ```
  Match user agent-admin
      IdentityFile ~/.local/state/shoephone/hosts/web01/session_ed25519
      IdentitiesOnly yes
      IdentityAgent none
  ```

  ssh finds the `-cert.pub` file next to the key on its own, so
  `ssh agent-admin@web01` needs no `-i`. For several hosts, add one
  `IdentityFile` line per host. ssh tries them in order, so keep the list
  short or sshd's `MaxAuthTries` runs out before the right one.
