<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# A state directory written by f5b2a08

The files `shoephoned` at commit `f5b2a08` wrote, with made-up names: one
enrolled software key (`phone`), an open window on `web01`, a request waiting
for `web02`, a trust record for a project `net`, and an open enrollment code.
`tests/storage_suite.rs` checks that the current code still reads them. Do
not regenerate them from a newer build: that is what they guard against.

The request was filed at Unix time 1798656076, and the test sets the clock
there.
