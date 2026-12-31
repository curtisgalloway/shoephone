// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What only the Durable Object does: it undoes a call that failed part way,
//! it keeps an alarm, and its storage does what every storage must. Run by
//! `scripts/test-worker.sh`, one test at a time: one of them crashes the
//! local runtime.

mod common;
#[path = "common/storage_cases.rs"]
mod storage_cases;

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use shoephone::api::RequestBody;
use shoephone::ca::{UserCa, UserCaFiles as _};
use shoephone::client::{Client, Error};
use shoephone::notify::NotifyConfig;

use common::*;

async fn started(name: &str) -> (PathBuf, Client) {
    let dir = scratch(&format!("object-{name}"));
    let (client, _daemon) = start(&dir).await;
    (dir, client)
}

fn ssh_request() -> RequestBody {
    RequestBody {
        host: "web01".into(),
        public_key: runner_key().public_key().to_openssh().unwrap(),
        requester: "test".into(),
        reason: "a test".into(),
        context: None,
        window_minutes: None,
    }
}

/// The code a call was refused with, or `ok`.
fn code<T>(outcome: Result<T, Error>) -> String {
    match outcome {
        Ok(_) => "ok".to_owned(),
        Err(Error::Daemon { reply, .. }) => reply.code,
        Err(e) => e.to_string(),
    }
}

/// Make statements of the object's database fail, or stop doing that.
fn fault(dir: &Path, fault: Value) {
    let body = serde_json::to_vec(&fault).unwrap();
    assert_eq!(hook(dir, "POST", "fault", Some(&body)).0, 200);
}

fn kinds(dir: &Path) -> Vec<String> {
    ledger_text(dir)
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["kind"].clone())
        .map(|k| k.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn a_failed_commit_undoes_the_ledger_line_too() {
    let (dir, client) = started("commit").await;
    blocking(move || {
        // The ledger is written before the state, in the same call.
        fault(&dir, json!({ "table": "docs", "name": "state" }));
        match client.request(&ssh_request()) {
            Err(Error::Daemon { reply, .. }) => {
                assert_eq!(reply.code, "storage_failed");
                // An earlier step of the call may have been kept.
                assert!(
                    !reply.error.contains("nothing changed")
                        && reply.error.contains("check before trying again"),
                    "{}",
                    reply.error
                );
            }
            other => panic!("{other:?}"),
        }
        fault(&dir, Value::Null);
        assert_eq!(kinds(&dir), [""; 0]);
        assert_eq!(code(client.request(&ssh_request())), "ok");
        assert_eq!(kinds(&dir), ["requested"]);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn a_panic_in_a_commit_undoes_it_too() {
    let (dir, client) = started("panic").await;
    blocking(move || {
        fault(
            &dir,
            json!({ "table": "docs", "name": "state", "panic": true }),
        );
        // The local runtime stops at a panic and starts again, so what this
        // call is answered with is the runtime's own.
        assert_ne!(code(client.request(&ssh_request())), "ok");
        assert_eq!(kinds(&dir), [""; 0]);
        assert_eq!(code(client.request(&ssh_request())), "ok");
        assert_eq!(kinds(&dir), ["requested"]);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn a_kill_that_cannot_be_saved_says_so() {
    let (dir, client) = started("kill").await;
    let base = client.base().to_owned();
    blocking(move || {
        let id = client.request(&ssh_request()).unwrap().id;
        let approved = ureq::post(format!("{base}/api/test/approve"))
            .send_json(json!({ "id": id }))
            .unwrap();
        assert_eq!(approved.status(), 200);
        fault(&dir, json!({ "table": "docs", "name": "state" }));
        assert_eq!(code(client.kill("web01")), "storage_failed");
        fault(&dir, Value::Null);
        // Nothing changed, as the reply says.
        assert_eq!(client.status().unwrap().windows.len(), 1);
        assert_eq!(kinds(&dir), ["requested", "approved"]);
        client.kill("web01").unwrap();
        assert!(client.status().unwrap().windows.is_empty());
    })
    .await;
}

/// Send `POST /api/request` in two halves, doing `between` while the daemon
/// waits for the second, and return the status and body of the answer.
fn slow_request(base: &str, between: impl FnOnce()) -> (u16, Value) {
    use std::io::{Read, Write};
    let body = serde_json::to_vec(&ssh_request()).unwrap();
    let (host, path) = base
        .strip_prefix("http://")
        .unwrap()
        .split_once('/')
        .unwrap();
    let mut tcp = std::net::TcpStream::connect(host).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let head = format!(
        "POST /{path}/api/request HTTP/1.1\r\nhost: {host}\r\ncontent-type: application/json\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let (first, rest) = body.split_at(body.len() / 2);
    tcp.write_all(head.as_bytes()).unwrap();
    tcp.write_all(first).unwrap();
    // Time for the object to have the call in hand.
    std::thread::sleep(std::time::Duration::from_secs(1));
    between();
    tcp.write_all(rest).unwrap();
    let mut reply = String::new();
    tcp.read_to_string(&mut reply).unwrap();
    let status = reply.split(' ').nth(1).unwrap().parse().unwrap();
    let json = reply
        .find('{')
        .map(|at| &reply[at..=reply.rfind('}').unwrap()]);
    (status, serde_json::from_str(json.unwrap()).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn a_retired_daemon_neither_writes_nor_answers() {
    // The daemon that serves the second request is held, so no restart before
    // each request: the slow one would hold up the other.
    let dir = scratch("object-retired");
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let config = test_config(&dir, &ca_key, None, &[], &[]);
    let (client, _daemon) = start_remembering(config).await;
    let base = client.base().to_owned();
    blocking(move || {
        let (status, reply) = slow_request(&base, || {
            assert_eq!(hook(&dir, "POST", "retire", None).0, 200);
            // A new daemon has taken its place before the body is whole.
            client.status().unwrap();
        });
        assert_eq!(
            (status, &reply["code"]),
            (503, &json!("call_unanswered")),
            "{reply}"
        );
        assert_eq!(kinds(&dir), [""; 0]);
        // Left alone, the same call is served.
        let (status, reply) = slow_request(&base, || {});
        assert_eq!(status, 200, "{reply}");
        assert_eq!(kinds(&dir), ["requested"]);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn a_call_the_object_does_not_answer_says_it_is_not_known() {
    let (dir, _client) = started("thrown").await;
    blocking(move || {
        let (status, reply) = hook(&dir, "POST", "throw", None);
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(
            (status, &reply["code"]),
            (503, &json!("call_unanswered")),
            "{reply}"
        );
        assert!(
            reply["error"].as_str().unwrap().contains("not known"),
            "{reply}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn an_idle_object_has_no_alarm() {
    let (dir, client) = started("alarm").await;
    blocking(move || {
        let alarm = || {
            let (status, body) = hook(&dir, "GET", "alarm", None);
            assert_eq!(status, 200);
            serde_json::from_slice::<Value>(&body).unwrap()["at"].as_u64()
        };
        assert_eq!(alarm(), None);
        client.status().unwrap();
        assert_eq!(alarm(), None);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        client.request(&ssh_request()).unwrap();
        let at = alarm().expect("a request times out");
        assert!(at.abs_diff(now + 300_000) < 10_000, "{at} from {now}");

        // Past the request's time, the alarm alone times it out.
        assert_eq!(hook(&dir, "POST", "advance", Some(b"301")).0, 200);
        assert_eq!(hook(&dir, "POST", "ring", None).0, 200);
        for _ in 0..50 {
            if kinds(&dir).len() == 2 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(kinds(&dir), ["requested", "timed_out"]);
        assert_eq!(alarm(), None);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn an_alarm_nothing_waits_for_is_taken_down() {
    let (dir, client) = started("alarm-gone").await;
    let base = client.base().to_owned();
    blocking(move || {
        let alarm = || {
            let (status, body) = hook(&dir, "GET", "alarm", None);
            assert_eq!(status, 200);
            serde_json::from_slice::<Value>(&body).unwrap()["at"].as_u64()
        };
        let id = client.request(&ssh_request()).unwrap().id;
        assert!(alarm().is_some());
        let approved = ureq::post(format!("{base}/api/test/approve"))
            .send_json(json!({ "id": id }))
            .unwrap();
        assert_eq!(approved.status(), 200);
        assert_eq!(alarm(), None);
    })
    .await;
}

/// The storage suite's cases, run against `DurableStorage` in the runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn the_storage_cases_hold_in_the_object() {
    let names = storage_cases::CASES.iter().map(|(name, _)| *name);
    let mut failed = Vec::new();
    let atomic = [
        "a_nested_transaction_is_undone_with_the_outer_one",
        "an_id_it_cannot_keep_undoes_the_whole_step",
    ];
    for name in names.chain(atomic) {
        let (dir, _client) = started(&format!("case-{name}")).await;
        let status = blocking(move || hook(&dir, "POST", &format!("case/{name}"), None).0).await;
        if status != 200 {
            failed.push(name);
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

// ---------------------------------------------------------------------
// A read the database refuses.
// ---------------------------------------------------------------------

/// An object whose daemon is held between requests, with sign-in off.
async fn held(name: &str) -> (PathBuf, Client) {
    let dir = scratch(&format!("object-{name}"));
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    // Somewhere to push to, so that a push is counted.
    let notify = NotifyConfig {
        url: "http://127.0.0.1:1/shoephone".into(),
        token: None,
        click: None,
    };
    let config = test_config(&dir, &ca_key, Some(notify), &[], &[]);
    let (client, _daemon) = start_remembering(config).await;
    (dir, client)
}

/// Refuse every read of the document `name` until the fault is taken back.
fn refuse_reads(dir: &Path, name: &str) {
    fault(dir, json!({ "table": "docs", "name": name, "read": true }));
}

/// Refuse the next read of the document `name`, and nothing after it.
fn refuse_one_read(dir: &Path, name: &str) {
    let read = json!({ "table": "docs", "name": name, "read": true, "once": true });
    fault(dir, read);
}

fn doc(dir: &Path, name: &str) -> Option<String> {
    let (status, body) = hook(dir, "GET", &format!("doc/{name}"), None);
    (status == 200).then(|| String::from_utf8(body).unwrap())
}

/// One administration call, and its status.
fn admin(base: &str, verb: &str, body: Value) -> u16 {
    let token = std::env::var("SHOEPHONE_TEST_ADMIN_TOKEN").expect("set by the script");
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let reply = agent
        .post(format!("{base}/api/admin/{verb}"))
        .header("authorization", format!("Bearer {token}"))
        .send_json(body)
        .unwrap();
    reply.status().as_u16()
}

/// An open window, saved.
fn window(base: &str, client: &Client) {
    let id = client.request(&ssh_request()).unwrap().id;
    let approved = ureq::post(format!("{base}/api/test/approve"))
        .send_json(json!({ "id": id }))
        .unwrap();
    assert_eq!(approved.status(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn a_refused_read_undoes_the_whole_call() {
    let (dir, client) = held("read-call").await;
    let base = client.base().to_owned();
    blocking(move || {
        window(&base, &client);
        let saved = saved_state(&dir).expect("a window is saved");
        // Saving reads what is there, to leave what has not changed.
        refuse_one_read(&dir, "state");
        assert_eq!(code(client.kill("web01")), "storage_failed");
        fault(&dir, Value::Null);
        assert_eq!(saved_state(&dir), Some(saved));
        assert_eq!(client.status().unwrap().windows.len(), 1);
        assert_eq!(kinds(&dir), ["requested", "approved"]);
        client.kill("web01").unwrap();
        assert!(client.status().unwrap().windows.is_empty());
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn a_refused_read_at_the_start_fails_the_start() {
    let (dir, client) = held("read-start").await;
    let base = client.base().to_owned();
    blocking(move || {
        window(&base, &client);
        let saved = saved_state(&dir).expect("a window is saved");
        assert_eq!(hook(&dir, "POST", "retire", None).0, 200);
        refuse_one_read(&dir, "state");
        assert_eq!(code(client.status()), "storage_failed");
        fault(&dir, Value::Null);
        assert_eq!(saved_state(&dir), Some(saved));
        assert_eq!(client.status().unwrap().windows.len(), 1);
    })
    .await;
}

// ---------------------------------------------------------------------
// The announcement queue, and what a start holds.
// ---------------------------------------------------------------------

/// A device and a change that waits to be announced.
fn a_device_and_a_queue(dir: &Path, base: &str, queue: &str) {
    softkey::enroll(dir, base, "phone");
    let put = hook(dir, "PUT", "doc/announcements", Some(queue.as_bytes()));
    assert_eq!(put.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn a_queue_that_cannot_be_read_is_left_alone() {
    let (dir, client) = held("queue-read").await;
    let base = client.base().to_owned();
    blocking(move || {
        let queue = r#"[{"id":5,"change":"device_added"}]"#;
        a_device_and_a_queue(&dir, &base, queue);
        refuse_reads(&dir, "announcements");
        assert_eq!(admin(&base, "forget", json!({ "target": "phone" })), 503);
        fault(&dir, Value::Null);
        assert_eq!(doc(&dir, "announcements").as_deref(), Some(queue));
        assert!(doc(&dir, "devices").unwrap().contains("phone"));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn a_queue_that_does_not_parse_is_replaced_and_that_is_said() {
    let (dir, client) = held("queue-parse").await;
    let base = client.base().to_owned();
    blocking(move || {
        a_device_and_a_queue(&dir, &base, "not a queue");
        assert_eq!(admin(&base, "forget", json!({ "target": "phone" })), 200);
        let (status, log) = hook(&dir, "GET", "log", None);
        assert_eq!(status, 200);
        let log = String::from_utf8(log).unwrap();
        assert!(log.contains("replacing the announcement queue"), "{log}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/test-worker.sh"]
async fn what_a_start_holds_is_sent_when_administration_starts_it() {
    let (dir, client) = held("held-admin").await;
    let base = client.base().to_owned();
    blocking(move || {
        let pushed = || {
            let (status, body) = hook(&dir, "GET", "pushed", None);
            assert_eq!(status, 200);
            serde_json::from_slice::<u64>(&body).unwrap()
        };
        client.request(&ssh_request()).unwrap();
        let before = pushed();
        assert_eq!(hook(&dir, "POST", "retire", None).0, 200);
        assert_eq!(hook(&dir, "POST", "advance", Some(b"301")).0, 200);
        assert_eq!(admin(&base, "enroll", json!({ "name": "phone" })), 200);
        assert_eq!(kinds(&dir), ["requested", "timed_out"]);
        assert_eq!(pushed(), before + 1);
        client.status().unwrap();
        assert_eq!(pushed(), before + 1);
    })
    .await;
}
