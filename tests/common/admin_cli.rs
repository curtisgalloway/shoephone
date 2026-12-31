// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Run `shoephoned` as an operator does, and hold on to what it says.

use std::io::Write as _;
use std::process::{Command, Stdio};

pub struct Ran {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// `shoephoned args`, with `stdin` on standard input.
pub fn shoephoned(args: &[&str], stdin: &str) -> Ran {
    let mut child = Command::new(env!("CARGO_BIN_EXE_shoephoned"))
        .args(args)
        .env("SHOEPHONED_ALLOW_TEST_HOOKS", "1")
        // There is no variable that takes the token.
        .env("ADMIN_TOKEN", "not-read-from-here")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may exit without reading.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let out = child.wait_with_output().unwrap();
    Ran {
        status: out.status.code().unwrap(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}
