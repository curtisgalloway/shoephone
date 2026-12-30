// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What a host with no timer is told to wake for.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use shoephone::api::{RequestBody, TrustBody};
use shoephone::ca::UserCaFiles;
use shoephone::client::Client;
use shoephone::file_storage::FileStorage;
use shoephone::host::{Duration, Host, Instant, Secrets, SystemTime};
use shoephone::notify::PushRequest;
use shoephone::server::Daemon;

use common::*;

/// The system's clock, moved on by hand.
#[derive(Default)]
struct Moved(AtomicU64);

impl Host for Moved {
    fn now(&self) -> SystemTime {
        SystemTime::now() + Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> Instant {
        Instant::now()
    }
    fn log(&self, _line: &str) {}
    fn deliver(&self, _batch: Vec<PushRequest>) {}
}

#[tokio::test]
async fn an_idle_daemon_has_no_deadline_and_a_request_brings_one() {
    let dir = scratch("deadline");
    let ca_key = dir.join("user_ca");
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let config = test_config(&dir, &ca_key, None, &[], &[]);
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&ca_key).unwrap(),
        apns_key: None,
    };
    let host = Arc::new(Moved::default());
    let storage = Box::new(FileStorage::new(&dir));
    let daemon = Arc::new(Daemon::new(config, secrets, storage, host.clone()).unwrap());
    assert_eq!(daemon.next_deadline(), None);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = daemon.clone().router();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = Client::new(&format!("http://{addr}"));
    let public_key = runner_key().public_key().to_openssh().unwrap();
    let before = host.now();
    blocking(move || {
        client
            .request(&RequestBody {
                host: "web01".into(),
                public_key,
                requester: "a test".into(),
                reason: "a test".into(),
                context: None,
                window_minutes: None,
            })
            .unwrap()
    })
    .await;

    let due = daemon.next_deadline().expect("a request is pending");
    let ttl = Duration::from_secs(5 * 60);
    assert!(due >= before + ttl && due <= host.now() + ttl);
    daemon.tick().unwrap();
    assert_eq!(daemon.next_deadline(), Some(due), "not yet");

    host.0.store(5 * 60 + 1, Ordering::SeqCst);
    daemon.tick().unwrap();
    daemon.tick().unwrap();
    assert_eq!(daemon.next_deadline(), None);
    let ledger = std::fs::read_to_string(dir.join("ledger.jsonl")).unwrap();
    assert_eq!(ledger.matches("\"timed_out\"").count(), 1, "{ledger}");
}

/// A job waits on its runner for a while, and the daemon says for how long.
#[tokio::test]
async fn a_job_brings_a_deadline_too() {
    let dir = scratch("deadline-job");
    let ca_key = dir.join("user_ca");
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let runner = runner_key();
    let config = test_config(&dir, &ca_key, None, &[("net", "r1")], &[("r1", &runner)]);
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&ca_key).unwrap(),
        apns_key: None,
    };
    let storage = Box::new(FileStorage::new(&dir));
    let host = Arc::new(Moved::default());
    let daemon = Arc::new(Daemon::new(config, secrets, storage, host.clone()).unwrap());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = daemon.clone().router();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = Client::new(&format!("http://{addr}"));
    blocking(move || {
        client
            .trust(&TrustBody {
                project: "net".into(),
                archive: "dGFy".into(),
                reason: "a test".into(),
                requester: "a test".into(),
                context: None,
            })
            .unwrap()
    })
    .await;

    let due = daemon.next_deadline().expect("a job is waiting");
    host.0.store(
        due.duration_since(SystemTime::now()).unwrap().as_secs() + 2,
        Ordering::SeqCst,
    );
    daemon.tick().unwrap();
    assert_eq!(daemon.next_deadline(), None);
}
