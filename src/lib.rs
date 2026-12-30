// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! shoephone: phone-approved, short-lived SSH certificates for coding agents.
//!
//! The daemon's rules live in the `shoephone-approver` crate and are
//! re-exported here. The crate is shared by two binaries. `shoephone` is the grant CLI an agent
//! session runs to request escalation; `shoephoned` is the daemon on the
//! failsafe host that holds the SSH user CA, shows the approver the enforced
//! scope, verifies the approver's signature over that scope, and signs a
//! certificate. Everything security-relevant is server-side: the daemon
//! enforces the window, the per-host principal, the rate cap and the nonce,
//! and treats every byte the CLI sends as untrusted.

pub mod ca;
pub mod client;
pub mod console;
pub mod exit;
pub mod file_storage;
pub mod native;
pub mod native_push;
pub mod remote;
pub mod runner;
pub mod session;
pub mod store;

pub use shoephone_approver::{
    access, admin, api, attest, config, gate, grant, host, job, notify, request_auth, runner_auth,
    scope, server, signin, storage, text,
};
