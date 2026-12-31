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
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use admin_cli::{Ran, shoephoned};
use common::*;

/// As the daemon writes one.
const CODE: &str = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-23";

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
        format!(r#"{{"outcome":"opened","code":"{CODE}","rp_origin":"{origin}","minutes":10}}"#)
    };
    let (url, _seen) = server(http("200 OK", "", &opened("https://other.example")));
    let ran = enroll(TOKEN, &url);
    assert_eq!(ran.status, 0, "{}", ran.stderr);
    assert_eq!(ran.stdout, format!("{CODE}\n"));
    assert!(ran.stderr.contains("warning"), "{}", ran.stderr);
    assert!(ran.stderr.contains("other.example"), "{}", ran.stderr);

    // The port is part of the origin, so the server's own is named.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let own = format!("http://127.0.0.1:{port}");
    let reply = http("200 OK", "", &opened(&own));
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

// ---------------------------------------------------------------------
// The daemon asked may be under someone else's control.
// ---------------------------------------------------------------------

/// Sets the title, clears the screen, a C1 introducer and a direction
/// override: none may reach the terminal.
const HOSTILE: &str = "a\u{1b}]0;x\u{7}\u{1b}[2J\u{9b}31m\u{202e}\rz";

fn harmless(ran: &Ran) {
    for text in [&ran.stdout, &ran.stderr] {
        assert!(
            !text
                .chars()
                .any(|c| (c.is_control() && c != '\n' && c != '\t') || c == '\u{202e}'),
            "{text:?}"
        );
    }
}

/// `shoephoned remote <args>` against a daemon that answers `reply`.
fn answered(reply: serde_json::Value, args: &[&str]) -> Ran {
    let (url, _seen) = server(http("200 OK", "", &reply.to_string()));
    let mut all = vec!["remote", "--daemon", &url];
    all.extend(args);
    let ran = shoephoned(&all, TOKEN);
    harmless(&ran);
    ran
}

const ONE: &str = "0a1b2c3d";

fn line(handle: &str, name: &str) -> serde_json::Value {
    serde_json::json!({ "handle": handle, "name": name, "enrolled_at": 1, "push": "ok" })
}

#[test]
fn what_a_reply_says_of_devices_cannot_drive_the_terminal() {
    use serde_json::json;
    let listed = answered(json!({ "devices": [line(ONE, HOSTILE)] }), &["devices"]);
    assert_eq!(listed.status, 0, "{}", listed.stderr);
    assert!(
        listed.stdout.contains("a?]0;x??[2J?31m??z"),
        "{}",
        listed.stdout
    );
    for (reply, status) in [
        (
            json!({ "outcome": "removed", "name": HOSTILE, "remaining": 1 }),
            0,
        ),
        (
            json!({ "outcome": "ambiguous", "matches": [line(ONE, HOSTILE)] }),
            2,
        ),
        (
            json!({ "outcome": "no_match", "devices": [line(ONE, HOSTILE)] }),
            2,
        ),
    ] {
        let ran = answered(reply, &["forget", "--name", "phone"]);
        assert_eq!(ran.status, status, "{}", ran.stderr);
        assert!(ran.stderr.contains("a?]0;x"), "{}", ran.stderr);
    }
}

#[test]
fn a_digest_is_printed_harmlessly_in_text_and_in_json() {
    let record = serde_json::json!({ "record": {
        "project": HOSTILE, "digest": HOSTILE, "schema": "s", "job": 1, "at": 1,
    }});
    for args in [&["untrust", "web"][..], &["untrust", "web", "--json"]] {
        let ran = answered(record.clone(), args);
        assert_eq!(ran.status, 0, "{}", ran.stderr);
        assert!(ran.stdout.contains("a?]0;x"), "{}", ran.stdout);
    }
}

#[test]
fn a_refusal_cannot_drive_the_terminal() {
    let body = serde_json::json!({ "code": HOSTILE, "error": HOSTILE }).to_string();
    for reply in [
        http("500 Internal Server Error", "", &body),
        http("502 Bad Gateway", "", HOSTILE),
        http("200 OK", "", HOSTILE),
    ] {
        let (url, _seen) = server(reply);
        let ran = devices(&url, TOKEN);
        assert_eq!(ran.status, 22, "{}", ran.stderr);
        harmless(&ran);
    }
}

#[test]
fn a_code_that_is_not_one_is_refused() {
    let short = &CODE[..CODE.len() - 1];
    let lower = CODE.to_lowercase();
    let bare = CODE.replace('-', "");
    let confused = CODE.replace('A', "O");
    let hostile = format!("{CODE}\u{1b}[2J");
    for code in [short, &lower, &bare, &confused, &hostile, "ABCD-EFGH", ""] {
        let reply = serde_json::json!({
            "outcome": "opened", "code": code, "minutes": 10,
            "rp_origin": "https://approve.example",
        });
        let ran = answered(reply, &["enroll", "--name", "phone"]);
        assert_eq!(ran.status, 22, "{code:?}: {}", ran.stderr);
        assert!(ran.stdout.is_empty(), "{}", ran.stdout);
    }
}

#[test]
fn an_address_that_would_add_to_the_qr_code_is_refused() {
    for origin in [
        "https://approve.example&code=AAAA",
        "https://approve.example?x",
        "https://approve.example#x",
        "https://approve.example/path",
        "https://user@approve.example",
        "https://approve.example\u{1b}[2J",
        "https://approve example",
        "javascript:alert(1)",
    ] {
        let reply = serde_json::json!({
            "outcome": "opened", "code": CODE, "minutes": 10, "rp_origin": origin,
        });
        let ran = answered(reply, &["enroll", "--name", "phone"]);
        assert_eq!(ran.status, 22, "{origin:?}: {}", ran.stderr);
        assert!(ran.stdout.is_empty(), "{}", ran.stdout);
    }
}

#[test]
fn an_export_is_approver_tables_and_nothing_else() {
    let good = "# fingerprint, as the daemon states it: 0a1b 2c3d\n\
                [approvers.0a1b2c3d]\ncredential_id = \"AAAA\"\npublic_key = \"BB-_\"\n";
    let export = |tables: &str, skipped: &str| {
        serde_json::json!({
            "devices": [line(ONE, "phone")],
            "exported": { "tables": tables, "skipped": [skipped] },
        })
    };
    let args = ["devices", "--export-keys"];
    let two = format!("{good}\n{}", good.replace("0a1b2c3d]", "0a1b2c3d-2]"));
    for tables in [good, &two] {
        let ran = answered(export(tables, ONE), &args);
        assert_eq!(ran.status, 0, "{}", ran.stderr);
        assert_eq!(ran.stdout, tables);
    }
    for tables in [
        format!("{good}[approval]\nterraform = \"off\"\n"),
        format!("max_running_recipes = 9\n{good}"),
        format!("{good}allow_synced_credentials = true\n"),
        format!("{good}[approvers.0a1b2c3e]\ncredential_id = \"AAAA\"\n"),
        good.replace("0a1b2c3d]", "laptop]"),
        good.replace("0a1b2c3d]", "0A1B2C3D]"),
        good.replace("0a1b2c3d]", "0a1b2c3d-1]"),
        good.replace("0a1b2c3d]", "0a1b2c3d-02]"),
        good.replace("0a1b2c3d]", "0a1b2c3d-x]"),
        "approvers = { x = { credential_id = \"A\", public_key = \"B\" } }\n".to_owned(),
        good.replace("\"AAAA\"", "\"\"\"\nAAAA\"\"\""),
        good.replace('\n', "\r\n"),
        format!("{good}# \u{1b}[2J\n"),
        format!("{good}# \u{202e}\n"),
        "not toml [".to_owned(),
    ] {
        let ran = answered(export(&tables, ONE), &args);
        assert_eq!(ran.status, 22, "{tables:?}: {}", ran.stderr);
        assert!(ran.stdout.is_empty(), "{tables:?}: {}", ran.stdout);
    }
}

/// Exit 22, the reply refused, and not a byte on standard output.
fn refused(reply: serde_json::Value, args: &[&str]) {
    let ran = answered(reply.clone(), args);
    assert_eq!(ran.status, 22, "{reply}: {}", ran.stderr);
    assert!(ran.stdout.is_empty(), "{reply}: {}", ran.stdout);
    assert!(ran.stderr.contains("refused"), "{}", ran.stderr);
}

#[test]
fn an_export_is_answered_with_an_export_or_not_at_all() {
    use serde_json::json;
    // A listing whose text would be read as configuration.
    let listing = json!({ "devices": [line(ONE, "x\n[approval]\nterraform = \"off\"")] });
    refused(listing, &["devices", "--export-keys"]);
    refused(json!({ "devices": [] }), &["devices", "--export-keys"]);
    let unasked = json!({
        "devices": [line(ONE, "phone")],
        "exported": { "tables": "", "skipped": [] },
    });
    refused(unasked, &["devices"]);
}

#[test]
fn a_handle_that_is_not_one_is_refused() {
    use serde_json::json;
    let long = format!("{ONE}0");
    for handle in [
        HOSTILE,
        "",
        "0a1b2c3",
        &long,
        "0A1B2C3D",
        "0a1b2c3g",
        "0a1b2c3d-2",
    ] {
        let listed = json!({ "devices": [line(ONE, "a"), line(handle, "b")] });
        refused(listed, &["devices"]);
        let skipped = json!({
            "devices": [line(ONE, "a")],
            "exported": { "tables": "", "skipped": [ONE, handle] },
        });
        refused(skipped, &["devices", "--export-keys"]);
        let taken = json!({ "outcome": "taken", "handle": handle });
        refused(taken, &["enroll", "--name", "phone"]);
        let ambiguous = json!({ "outcome": "ambiguous", "matches": [line(handle, "a")] });
        refused(ambiguous, &["forget", "--name", "phone"]);
        let none = json!({ "outcome": "no_match", "devices": [line(handle, "a")] });
        refused(none, &["forget", "--name", "phone"]);
    }
}

// ---------------------------------------------------------------------
// What the command line itself could give away or get wrong.
// ---------------------------------------------------------------------

#[test]
fn a_proxy_is_not_told_the_token_of_a_daemon_on_this_machine() {
    let (url, seen) = server(http("200 OK", "", r#"{"devices":[]}"#));
    let (proxy, proxied) = server(http("200 OK", "", r#"{"devices":[]}"#));
    let mut child = Command::new(env!("CARGO_BIN_EXE_shoephoned"));
    child.args(["remote", "--daemon", &url, "devices"]);
    child.env("SHOEPHONED_ALLOW_TEST_HOOKS", "1");
    for name in ["ALL_PROXY", "HTTP_PROXY", "all_proxy", "http_proxy"] {
        child.env(name, &proxy);
    }
    child.env_remove("NO_PROXY").env_remove("no_proxy");
    let mut child = child
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(TOKEN.as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap();
    assert!(proxied.lock().unwrap().is_empty());
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn a_token_given_for_its_file_is_not_quoted_back() {
    let (url, seen) = server(http("200 OK", "", r#"{"devices":[]}"#));
    let ran = shoephoned(
        &["remote", "--daemon", &url, "--token-file", TOKEN, "devices"],
        "",
    );
    assert_eq!(ran.status, 3, "{}", ran.stderr);
    assert!(
        ran.stderr
            .contains("the file given to --token-file cannot be opened"),
        "{}",
        ran.stderr
    );
    assert!(!ran.stderr.contains(TOKEN), "{}", ran.stderr);
    // A file of that name that others can read.
    let dir = scratch("remote-token-name");
    let file = dir.join(TOKEN);
    std::fs::write(&file, TOKEN).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let file = file.to_str().unwrap();
    let ran = shoephoned(
        &["remote", "--daemon", &url, "--token-file", file, "devices"],
        "",
    );
    assert_eq!(ran.status, 3, "{}", ran.stderr);
    assert!(!ran.stderr.contains(TOKEN), "{}", ran.stderr);
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_flag_takes_no_value_from_beyond_another() {
    let (url, seen) = server(http("200 OK", "", r#"{"devices":[]}"#));
    for args in [
        ["remote", "enroll", "--name", "--daemon", &url, "x"],
        ["remote", "forget", "--id", "--daemon", &url, "x"],
        ["remote", "enroll", "--name", "--token-file", "f", "x"],
    ] {
        let ran = shoephoned(&args, TOKEN);
        assert_eq!(ran.status, 2, "{args:?}: {}", ran.stderr);
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_hint_can_be_run_as_printed() {
    let (url, _seen) = server(http("200 OK", "", r#"{"devices":[]}"#));
    let ran = devices(&url, TOKEN);
    let command = format!("`shoephoned remote --daemon {url} --token-file <file> enroll");
    assert!(ran.stderr.contains(&command), "{}", ran.stderr);
}

#[test]
fn init_ca_to_standard_output_takes_no_other_flag() {
    for more in [
        &["--json"][..],
        &["--export-keys"],
        &["--config", "/nonexistent"],
    ] {
        let mut args = vec!["init-ca", "--stdout"];
        args.extend(more);
        let ran = shoephoned(&args, "");
        assert_eq!(ran.status, 2, "{more:?}: {}", ran.stderr);
        assert!(ran.stdout.is_empty(), "{more:?}");
    }
}
