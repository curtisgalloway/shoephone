<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# A carried copy of webauthn-rs-core 0.6.3

This directory is the published crate `webauthn-rs-core` 0.6.3, from
crates.io, with one change. The root `Cargo.toml` uses it in place of the
published crate through `[patch.crates-io]`.

- Upstream: <https://github.com/kanidm/webauthn-rs>
- SHA-256 of the .crate file: `3e2fc6468ea579afe16689604ef2122e7098ab69c5436e0089c024f06d0564e9`

## Why

The library reads `std::time::SystemTime::now()` when it finishes a
registration and when it checks a stored attestation against a list of
certificate authorities. On `wasm32-unknown-unknown` that call panics, so a
Cloudflare Worker could enroll no device. `web_time::SystemTime::now()` is
`std`'s own clock on a normal machine and the host's clock on WebAssembly.

## The changed lines

The whole difference from the published source is in
`third_party/webauthn-rs-core.patch`:

- `Cargo.toml`: one new dependency, `web-time = "1"`.
- `src/core.rs`, in `register_credential`:
- `src/interface.rs`, in `verify_attestation`:

  in each of the two, `let current_time = SystemTime::now();` becomes

  ```rust
  let current_time = SystemTime::UNIX_EPOCH
      + web_time::SystemTime::now()
          .duration_since(web_time::UNIX_EPOCH)
          .unwrap_or_default();
  ```

A clock set before 1970 reads as 1970 here, where it would have been passed
on as it was. Both uses are certificate validity checks, so such a clock
refuses a certificate either way.

Two files here are not part of the published crate: this one, and
`LICENSE.md`, the text of the license, which the published crate names in
its manifest and does not include. The tests in `src/` still call the old
clock; they are upstream's and this repository does not run them.

## License

This directory is under the Mozilla Public License 2.0 (`LICENSE.md`), as
upstream published it. The rest of the repository is Apache-2.0. The files
keep upstream's headers, and the repository's header is not added to them.

## Checking and removing it

`scripts/check-vendored.sh` downloads the published crate, checks it against
the checksum above and fails if this directory differs from it by anything
but the recorded patch. CI runs it.

The copy goes away once a release of upstream reads the clock this way:
delete this directory, the patch file, the script, its CI step and the
`[patch.crates-io]` table, and move to that release.
