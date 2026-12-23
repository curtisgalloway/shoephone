// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Termination signals, for a runner that has recipes running on worker
//! threads and so has something to wait for when it is told to stop.
//!
//! The first `SIGTERM` or `SIGINT` only sets a flag: the loop sees it, stops
//! taking work and waits for the running recipes (see
//! [`crate::runner::run::Runner::drain`]). The second ends the process at
//! once, from the handler, whatever the loop's thread is doing: a recipe
//! still running then is found in its journal at the next start and
//! reported as an unknown outcome.
//!
//! A runner with no recipes never installs the handler, so a signal ends it
//! the way it always did.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many termination signals have arrived since [`install`].
static SEEN: AtomicUsize = AtomicUsize::new(0);

/// What the second signal writes before the process exits.
const SECOND: &[u8] = b"shoephone-runner: a second signal: exiting now; a recipe still running \
is reported as outcome_unknown at the next start\n";

extern "C" fn on_signal(signal: libc::c_int) {
    // Only async-signal-safe calls: an atomic, write and _exit.
    if SEEN.fetch_add(1, Ordering::SeqCst) >= 1 {
        // SAFETY: SECOND is a valid buffer of that length; write and _exit
        // are async-signal-safe, and _exit does not return.
        unsafe {
            libc::write(2, SECOND.as_ptr().cast(), SECOND.len());
            libc::_exit(128 + signal);
        }
    }
}

/// Takes over `SIGTERM` and `SIGINT` for this process. A command the runner
/// starts afterward is not affected: a handler does not survive `exec`.
pub fn install() {
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: sigaction is plain data, zeroed and then filled; the
        // handler is an `extern "C" fn(c_int)` that makes only
        // async-signal-safe calls. SA_RESTART keeps a system call on
        // another thread from failing with EINTR because of the signal.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
    }
}

/// True once a termination signal has arrived.
pub fn seen() -> bool {
    SEEN.load(Ordering::SeqCst) > 0
}
