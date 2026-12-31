// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What is meant for this machine never goes to a proxy from the
//! environment, from any of the three clients. The environment is one per
//! process, so the clients that are libraries run in a child of this test.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shoephone::client::Client;
use shoephone::runner::client::RunnerClient;

/// This machine, however it is written. Nothing listens on the port.
const HERE: [&str; 7] = [
    "127.0.0.1",
    "127.0.0.2",
    "[::1]",
    "localhost",
    "LOCALHOST",
    "127.1",
    "0x7f.0.0.1",
];
/// An address of documentation: not this machine, so the proxy is asked.
const AWAY: &str = "http://192.0.2.1:9";
const CHILD: &str = "SHOEPHONE_PROXY_TEST_CHILD";
const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

fn key() -> ssh_key::PrivateKey {
    ssh_key::PrivateKey::random(&mut ssh_key::rand_core::OsRng, ssh_key::Algorithm::Ed25519)
        .unwrap()
}

/// The library clients, in the child. A call to a loopback address nobody
/// configured may wait out its timeout, so none is waited for: a proxy is
/// connected to at once.
fn call_every_address() {
    for host in HERE {
        let base = format!("http://{host}:9");
        let runner = RunnerClient::new(&base, "r1", key()).expect(host);
        std::thread::spawn(move || runner.poll().map(drop));
        std::thread::spawn(move || Client::new(&base).status().map(drop));
    }
    // The control: without this the test would pass with no proxy in effect.
    let _ = Client::with_timeout(AWAY, Duration::from_secs(2)).status();
    std::thread::sleep(Duration::from_secs(2));
}

#[test]
fn a_proxy_from_the_environment_is_never_sent_what_is_for_this_machine() {
    if std::env::var_os(CHILD).is_some() {
        call_every_address();
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let mut sock = sock.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            log.lock()
                .unwrap()
                .push(head.lines().next().unwrap_or_default().to_owned());
            let _ =
                sock.write_all(b"HTTP/1.1 502 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let proxied = |mut command: Command| {
        for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
            command.env(name, &proxy);
        }
        for name in ["NO_PROXY", "no_proxy", "HTTPS_PROXY", "https_proxy"] {
            command.env_remove(name);
        }
        command
    };

    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args([
            "a_proxy_from_the_environment_is_never_sent_what_is_for_this_machine",
            "--exact",
            "--nocapture",
        ])
        .env(CHILD, "1");
    let ran = proxied(child).output().unwrap();
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stdout)
    );

    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, TOKEN).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let admins: Vec<_> = HERE
        .iter()
        .map(|host| {
            let mut admin = Command::new(env!("CARGO_BIN_EXE_shoephoned"));
            admin
                .args(["remote", "--daemon", &format!("http://{host}:9")])
                .arg("--token-file")
                .arg(&token)
                .arg("devices")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            proxied(admin).spawn().unwrap()
        })
        .collect();
    std::thread::sleep(Duration::from_secs(2));
    for mut admin in admins {
        let _ = admin.kill();
        let _ = admin.wait();
    }

    let seen = seen.lock().unwrap();
    assert!(
        !seen.is_empty() && seen.iter().all(|line| line.contains("192.0.2.1")),
        "{seen:#?}"
    );
}
