<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# Notebook index

Updated: 2026-12-14T14:56-08:00

| Chapter | Span | Outcome | Key findings and dead ends |
|---|---|---|---|
| [M1](M1.md) | 2026-12-14T14:43-08:00 to 2026-12-14T14:56-08:00 | complete | The runner poll must hand out an approved job before a queued one, or the single-job runner discards an approved plan (dead end: queued first). Two recipes cannot both be approved and unclaimed. Attest requests share the gate but not `job.rs`. The `parallel` flag reaches the state machine from the daemon's recipe table. |

## Threads

- **The runner assumes one job at a time.** Found in [M1](M1.md) through review finding F1; binds M7 (plan backlog B8).
