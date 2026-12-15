<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# Notebook index

Updated: 2026-12-14T20:45-08:00

| Chapter | Span | Outcome | Key findings and dead ends |
|---|---|---|---|
| [M1](M1.md) | 2026-12-14T14:43-08:00 to 2026-12-14T14:56-08:00 | complete | The runner poll must hand out an approved job before a queued one, or the single-job runner discards an approved plan (dead end: queued first). Two recipes cannot both be approved and unclaimed. Attest requests share the gate but not `job.rs`. The `parallel` flag reaches the state machine from the daemon's recipe table. |
| [M2](M2.md) | 2026-12-14T17:37-08:00 to 2026-12-14T17:41-08:00 | complete | Recipe checks reuse the Terraform schema's code through visibility only. Lists, defaults and partial placeholders are out (dead end: treating some braces as literal). `Path::components` hides `.` segments, so path rules are checked on the text. A recipe with a `source` gets no scope until M8. The closing review was a self-review. |
| [M3](M3.md) | 2026-12-14T18:03-08:00 to 2026-12-14T18:33-08:00 | complete | The program runs from a private copy hashed as it is written, mounted by bwrap. Putting the result pipe on descriptor 3 can collide with the standard library's own pipe in the child; the runner holds 3 open to prevent it, and the first version of that hold did nothing (review F1; dead ends: a helper program, a result file, `dup2` onto 3). `run_streaming` is reused untouched and its kept text dropped. A secret anywhere on the result descriptor drops every field. The real sandbox path has never run. After the checkpoint, CI on Linux showed stray inheritable descriptors reaching the command; the child now flags everything above 3 close-on-exec. |
| [M4a](M4a.md) | 2026-12-14T18:23-08:00 to 2026-12-14T18:58-08:00 | complete | A recipe can be asked for only when its own runner has listed it in a catalog, which is what keeps a daemon safe beside a runner that does not know recipes. The catalog lives in memory and the daemon asks for it again with a poll response header (weighed: saving it on disk). The parameters stay `name=value` text. Events that carry no job kind keep their shared ledger and push names. Every new field on an existing message is left out when unset. M3's executor tests fail now and then as a subset, and did before this milestone. From the review: a recipe's arguments and secret names are printable ASCII only (an allowed set, not a refuse-list), a recipe failure has a closed form, and the page shows a kind it does not know as unknown. |
| [M4b](M4b.md) | 2026-12-14T19:03-08:00 to 2026-12-14T19:48-08:00 | complete | The executor tests that failed now and then were dying inside `fork` on macOS, in the C library's after-fork handler, when another thread was mid-setup in the notification library; the system's crash reports named it (dead ends: a "text file busy" race, a stray kill, a reused process id). A recipe's journal is under `state_dir/recipes/`, apart from every project's. A runner with no recipes uploads nothing at all. The page's copy of the character rules is checked against the Rust functions at every code point. One temporary change survived the tests (no "started" entry in the journal) until a test had the command read the journal itself. The page cannot tie a description or a secret name to the signed bytes, and now says so. From the review: the recipe orphan path had copied a gap from Terraform's (a claim journaled, its answer lost, nothing left to look again) and now settles it by asking the daemon; Terraform's keeps the gap (B23). A job's kind is no longer trusted to fit its name. |
| [M5](M5.md) | 2026-12-14T19:54-08:00 to 2026-12-14T20:45-08:00 | complete | The runner checks the approver's assertion itself, directly with `ring` (dead end: `webauthn-rs`, which verifies only against ceremony state it made). The runner nonce is recorded in a file of its own beside the journal, because a new journal phase would stop an older runner. A claim whose answer is lost now runs nothing. The check proves which bytes a listed device signed, not what the person read; the review had three documents say so. From the review: the runner's own age limit on an approval, on two clocks so a suspend does not hide the wait (dead end: a test hook that set the result instead of moving the clock); the export of keys is only as good as the daemon's host. |

## Threads

- **The runner assumes one job at a time.** Found in [M1](M1.md) through review finding F1; binds M7 (plan backlog B8).
- **What the executor owes the definition digest.** Found in [M2](M2.md) through review findings F2 and F3; binds M3 and M4 (plan backlog B9). [M3](M3.md) did its three parts; the check at claim is M4's.
- **What only a Linux run can show.** [M3](M3.md) built the recipe sandbox on a machine that cannot run it; binds M9 (plan backlog B15).
- **The runner assumes one job at a time, again.** [M3](M3.md) found the log directory race; binds M7 (plan backlog B13).
- **A recipe's output has no size cap.** Found by the review of [M3](M3.md) in code Terraform shares; binds M4 (plan backlog B16).
- **Tests that fail now and then.** Found in [M4a](M4a.md) in M3's executor tests; binds M4b (plan backlog B18; an earlier version of this line said B17). Cause found and fixed in [M4b](M4b.md).
- **What the approver app has not seen.** [M4a](M4a.md) added a job kind, four push kinds and five ledger kinds the app may meet; plan backlog B1.
- **What the signature does not cover.** [M4b](M4b.md): a recipe's description and secret names reach the approver unchecked; the page labels them. Plan backlog B22, the operator's decision.
- **A second test that fails now and then.** Found in [M4b](M4b.md) while measuring the first: a notify test's stand-in server. Plan backlog B21.
- **The orphan path's gap.** Fixed for recipes in [M4b](M4b.md); the Terraform copy is plan backlog B23, the operator's decision.
- **What the runner's check does not prove.** [M5](M5.md): the web approve page is the daemon's own, so the person can be shown something other than what the key signs. Plan backlog B32; it stands in front of a hosted daemon (B4).
- **One job per recipe on disk.** [M4b](M4b.md) gave a recipe one journal; [M5](M5.md) gave it one nonce record. Both must be keyed by job in M7 (plan backlog B8, B33).
