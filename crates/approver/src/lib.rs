// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The core of `shoephoned`: what decides or displays.
//!
//! The rules, the routes, the approve page, the configuration checks and the
//! wording of each push live here, so that every build of the daemon runs one
//! copy of them.

pub mod access;
pub mod admin;
pub mod api;
pub mod approver_key;
pub mod attest;
pub mod ca;
pub mod config;
pub mod gate;
pub mod grant;
pub mod host;
pub mod job;
pub mod notify;
pub mod request_auth;
pub mod runner_auth;
pub mod scope;
pub mod server;
pub mod signin;
pub mod storage;
pub mod store;
pub mod text;
mod words;

/// The version the daemon reports.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
