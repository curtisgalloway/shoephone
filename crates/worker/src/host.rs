// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The clocks, the log and the pushes of a Worker.

use shoephone_approver::host::{Host, Instant, SystemTime};
use shoephone_approver::notify::PushRequest;
use worker::send::SendWrapper;
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::worker_sys::DurableObjectState;
use worker::{State, console_log};

/// The same JavaScript object under another handle.
pub fn again(state: &DurableObjectState) -> DurableObjectState {
    let object: &JsValue = state.as_ref();
    object.clone().unchecked_into()
}

pub struct WorkerHost {
    state: SendWrapper<DurableObjectState>,
    #[cfg(feature = "test-hooks")]
    ahead: crate::hooks::Ahead,
    #[cfg(feature = "test-hooks")]
    lines: crate::hooks::Lines,
    #[cfg(feature = "test-hooks")]
    pushed: crate::hooks::Pushed,
}

impl WorkerHost {
    pub fn new(
        state: DurableObjectState,
        #[cfg(feature = "test-hooks")] ahead: crate::hooks::Ahead,
        #[cfg(feature = "test-hooks")] lines: crate::hooks::Lines,
        #[cfg(feature = "test-hooks")] pushed: crate::hooks::Pushed,
    ) -> Self {
        Self {
            state: SendWrapper::new(state),
            #[cfg(feature = "test-hooks")]
            ahead,
            #[cfg(feature = "test-hooks")]
            lines,
            #[cfg(feature = "test-hooks")]
            pushed,
        }
    }
}

impl Host for WorkerHost {
    fn now(&self) -> SystemTime {
        let now = SystemTime::now();
        // A test moves the clock on rather than wait five minutes.
        #[cfg(feature = "test-hooks")]
        let now = now + self.ahead.by();
        now
    }

    /// A Worker has one clock. It stands still while code runs and moves on
    /// only across I/O, and this is no better than [`Host::now`]: a step in
    /// the runtime's clock moves both.
    fn monotonic(&self) -> Instant {
        Instant::now()
    }

    fn log(&self, line: &str) {
        #[cfg(feature = "test-hooks")]
        self.lines.add(line);
        console_log!("{line}");
    }

    fn deliver(&self, batch: Vec<PushRequest>) {
        #[cfg(feature = "test-hooks")]
        self.pushed.add(batch.len());
        // The object stays awake until they are sent.
        State::from(again(&self.state)).wait_until(crate::push::send(batch));
    }
}
