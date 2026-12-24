// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Termination signals. Every runner handles them, whatever it has
//! configured: a Terraform apply cut off part way leaves real
//! infrastructure to be checked by hand.
//!
//! The first `SIGTERM` or `SIGINT` sets a flag and says so in the log. The
//! loop finishes the job step it is in, a Terraform apply included, then
//! sees the flag, stops taking work and waits for the running recipes (see
//! [`crate::runner::run::Runner::drain`]). The second ends the process at
//! once, from the handler, whatever the loop's thread is doing: an apply or
//! a recipe still running then is found in its journal at the next start
//! and reported as an unknown outcome.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many termination signals have arrived since [`install`].
static SEEN: AtomicUsize = AtomicUsize::new(0);

/// What the first signal writes, at once: the loop may be inside an apply
/// and say nothing itself for minutes.
const FIRST: &[u8] =
    b"shoephone-runner: told to stop: the job step in progress is finished first; \
a second signal exits at once\n";

/// What the second signal writes before the process exits.
const SECOND: &[u8] = b"shoephone-runner: a second signal: exiting now; an apply or a recipe \
still running is reported as outcome_unknown at the next start\n";

/// This thread's errno.
fn errno_location() -> *mut libc::c_int {
    // SAFETY: neither call has preconditions; both are plain address lookups.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::__errno_location()
    }
    // SAFETY: as above.
    #[cfg(not(target_os = "linux"))]
    unsafe {
        libc::__error()
    }
}

extern "C" fn on_signal(signal: libc::c_int) {
    // Only async-signal-safe calls: an atomic, write and _exit. `write` may
    // change errno, which the interrupted code may be about to read, so the
    // first signal puts it back.
    if SEEN.fetch_add(1, Ordering::SeqCst) == 0 {
        let errno = errno_location();
        // SAFETY: FIRST is a valid buffer of that length, write is
        // async-signal-safe, and errno_location points at this thread's own
        // errno.
        unsafe {
            let saved = *errno;
            libc::write(2, FIRST.as_ptr().cast(), FIRST.len());
            *errno = saved;
        }
    } else {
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
