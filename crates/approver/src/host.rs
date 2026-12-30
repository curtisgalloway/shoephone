// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What the core asks of the program it runs in: the clock and a log. The
//! core reads no clock and prints nothing of its own, so that one copy of
//! the rules runs wherever these can be provided.

use crate::notify::PushRequest;
pub use web_time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The program around the core.
pub trait Host: Send + Sync {
    /// The wall clock.
    fn now(&self) -> SystemTime;
    /// A clock that never jumps.
    fn monotonic(&self) -> Instant;
    /// One line for the operator: stderr, or the Worker's log.
    fn log(&self, line: &str);

    /// Send these pushes. Does not block when called inside the program's
    /// async runtime, and never fails the caller: what goes wrong, and what
    /// an implementation cannot send, is logged, and the push is not retried.
    fn deliver(&self, batch: Vec<PushRequest>);
}

/// The secrets the daemon holds, as the text of each. Where they are kept is
/// the program's business.
pub struct Secrets {
    /// The user CA private key, OpenSSH format, unencrypted.
    pub ca_key: String,
    /// The APNs `.p8` key, when `[apns]` is configured.
    pub apns_key: Option<String>,
}
