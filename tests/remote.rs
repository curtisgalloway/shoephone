// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephoned remote` against a server of the test's own, and the normal
//! daemon, which serves no administration.

#[path = "common/admin_cli.rs"]
mod admin_cli;
mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};

use admin_cli::{Ran, shoephoned};
use common::*;

const TOKEN: &str = "test-token-0123456789-0123456789-abcdef";

/// A server that answers every request with `reply` and keeps the head of
/// each, so that a test can see what was sent and whether anything was.
fn server(reply: String) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = seen.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let mut tcp = BufReader::new(tcp.unwrap());
            let (mut head, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                tcp.read_line(&mut line).unwrap();
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap();
                }
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                head.push_str(&line);
            }
            let mut body = vec![0; length];
            tcp.read_exact(&mut body).unwrap();
            kept.lock().unwrap().push(head);
            tcp.get_mut().write_all(reply.as_bytes()).unwrap();
        }
    });
    (url, seen)
}

fn http(status: &str, extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{extra}content-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    )
}

fn devices(url: &str, stdin: &str) -> Ran {
    shoephoned(&["remote", "--daemon", url, "devices"], stdin)
}

#[test]
fn a_token_on_the_command_line_is_a_usage_error() {
    let (url, seen) = server(http("200 OK", "", r#"{"devices":[]}"#));
    for args in [
        vec!["remote", "--daemon", &url, "--token", TOKEN, "devices"],
        vec!["remote", "--daemon", &url, "devices", TOKEN],
        vec!["remote", "--daemon", &url, TOKEN],
        vec!["remote", TOKEN, "devices", "--daemon", &url],
    ] {
        let ran = shoephoned(&args, TOKEN);
        assert_eq!(ran.status, 2, "{}", ran.stderr);
        assert!(!ran.stderr.contains(TOKEN), "{}", ran.stderr);
        assert!(ran.stdout.is_empty());
    }
    let joined = format!("--token={TOKEN}");
    let ran = shoephoned(&["remote", "--daemon", &url, &joined, "devices"], TOKEN);
    assert_eq!(ran.status, 2);
    assert!(!ran.stderr.contains(TOKEN), "{}", ran.stderr);
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn the_token_comes_from_standard_input_or_a_private_file() {
    let (url, seen) = server(http("200 OK", "", r#"{"devices":[]}"#));
    // The variable the helper sets is not a way in.
    let ran = devices(&url, "");
    assert_eq!(ran.status, 3, "{}", ran.stderr);
    assert!(seen.lock().unwrap().is_empty());

    let ran = devices(&url, &format!("{TOKEN}\n"));
    assert_eq!(ran.status, 1, "{}", ran.stderr);
    assert!(ran.stderr.contains("no enrolled devices"), "{}", ran.stderr);
    let head = seen.lock().unwrap().remove(0);
    assert!(head.starts_with("POST /api/admin/devices "), "{head}");
    assert!(head.contains(&format!("Bearer {TOKEN}")), "{head}");

    let file = scratch("remote-token").join("token");
    std::fs::write(&file, format!("{TOKEN}\n")).unwrap();
    let mode = |m| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(m)).unwrap();
    let file = file.to_str().unwrap().to_owned();
    let args = ["remote", "--daemon", &url, "--token-file", &file, "devices"];
    for open in [0o644, 0o640, 0o604] {
        mode(open);
        let ran = shoephoned(&args, "");
        assert_eq!(ran.status, 3, "{open:o}: {}", ran.stderr);
        assert!(ran.stderr.contains("chmod 600"), "{}", ran.stderr);
    }
    assert!(seen.lock().unwrap().is_empty());
    mode(0o600);
    assert_eq!(shoephoned(&args, "").status, 1);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn an_address_that_could_give_the_token_away_is_refused() {
    for url in [
        "http://approve.example",
        "ftp://approve.example",
        "https://user:hunter2@approve.example",
        "https://user@approve.example",
        "https://approve.example/path",
        "https://approve.example/?q=1",
        "https://approve.example/#f",
        "approve.example",
    ] {
        let ran = devices(url, TOKEN);
        assert_eq!(ran.status, 2, "{url}: {}", ran.stderr);
        assert!(!ran.stderr.contains("hunter2"), "{}", ran.stderr);
    }
    // Loopback by name, and a closing slash, are taken.
    let (url, seen) = server(http("200 OK", "", r#"{"devices":[]}"#));
    let url = format!("{}/", url.replace("127.0.0.1", "localhost"));
    assert_eq!(devices(&url, TOKEN).status, 1);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn a_redirect_is_not_followed() {
    let (elsewhere, followed) = server(http("200 OK", "", r#"{"devices":[]}"#));
    for status in ["302 Found", "307 Temporary Redirect"] {
        let location = format!("location: {elsewhere}/api/admin/devices\r\n");
        let (url, seen) = server(http(status, &location, ""));
        let ran = devices(&url, TOKEN);
        assert_ne!(ran.status, 1, "{status}: {}", ran.stderr);
        assert_ne!(ran.status, 0, "{status}: {}", ran.stderr);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
    assert!(followed.lock().unwrap().is_empty());
}

#[test]
fn a_server_that_echoes_the_token_does_not_get_it_printed() {
    let body = format!(r#"{{"code":"bad_admin_token","error":"no: {TOKEN}"}}"#);
    for reply in [
        http("401 Unauthorized", "", &body),
        http("500 Internal Server Error", "", TOKEN),
        http("200 OK", "", TOKEN),
    ] {
        let (url, _seen) = server(reply);
        let ran = devices(&url, TOKEN);
        assert!(!ran.stderr.contains(TOKEN), "{}", ran.stderr);
        assert!(ran.stderr.contains("***"), "{}", ran.stderr);
    }
}

#[test]
fn a_refusal_has_the_status_that_says_what_to_do() {
    let wrong = r#"{"code":"bad_admin_token","error":"the token is wrong"}"#;
    let (url, _seen) = server(http("401 Unauthorized", "", wrong));
    assert_eq!(devices(&url, TOKEN).status, 11);
    let (url, _seen) = server(http("404 Not Found", "", ""));
    let ran = devices(&url, TOKEN);
    assert_eq!(ran.status, 3, "{}", ran.stderr);
    assert!(ran.stderr.contains("ADMIN_TOKEN"), "{}", ran.stderr);
    let lost = r#"{"code":"call_unanswered","error":"not known"}"#;
    let (url, _seen) = server(http("503 Service Unavailable", "", lost));
    assert_eq!(devices(&url, TOKEN).status, 22);
}

#[test]
fn a_code_for_another_address_is_printed_with_a_warning() {
    let enroll = |origin: &str, url: &str| {
        shoephoned(
            &["remote", "--daemon", url, "enroll", "--name", "phone"],
            origin,
        )
    };
    let opened = |origin: &str| {
        format!(r#"{{"outcome":"opened","code":"ABCD-EFGH","rp_origin":"{origin}","minutes":10}}"#)
    };
    let (url, _seen) = server(http("200 OK", "", &opened("https://other.example")));
    let ran = enroll(TOKEN, &url);
    assert_eq!(ran.status, 0, "{}", ran.stderr);
    assert_eq!(ran.stdout, "ABCD-EFGH\n");
    assert!(ran.stderr.contains("warning"), "{}", ran.stderr);
    assert!(ran.stderr.contains("other.example"), "{}", ran.stderr);

    // The port is part of the origin, so the server's own is named.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let own = format!("http://127.0.0.1:{port}");
    let reply = http("200 OK", "", &opened(&own));
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut request = [0; 4096];
        let _ = tcp.read(&mut request).unwrap();
        tcp.write_all(reply.as_bytes()).unwrap();
    });
    let ran = enroll(TOKEN, &own);
    assert_eq!(ran.status, 0, "{}", ran.stderr);
    assert!(!ran.stderr.contains("warning"), "{}", ran.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_normal_daemon_has_no_admin_routes() {
    let dir = scratch("remote-normal");
    let (client, _daemon) = start(&dir).await;
    let base = client.base().to_owned();
    blocking(move || {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        for verb in ["enroll", "devices", "forget", "untrust"] {
            let reply = agent
                .post(format!("{base}/api/admin/{verb}"))
                .header("authorization", format!("Bearer {TOKEN}"))
                .send_json(serde_json::json!({ "name": "phone" }))
                .unwrap();
            assert_eq!(reply.status(), 404, "{verb}");
        }
        assert!(
            shoephone::access::ROUTES
                .iter()
                .all(|r| !r.path.contains("admin"))
        );
    })
    .await;
}
