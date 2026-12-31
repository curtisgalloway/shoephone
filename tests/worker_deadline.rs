// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What a host with no timer is told to wake for.

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use shoephone::api::{RequestBody, TrustBody};
use shoephone::ca::UserCaFiles;
use shoephone::client::Client;
use shoephone::config::Config;
use shoephone::file_storage::FileStorage;
use shoephone::host::{Duration, Host, Instant, Secrets, SystemTime};
use shoephone::notify::{ApnsConfig, PushRequest};
use shoephone::server::Daemon;
use shoephone::store::Announcement;

use common::softkey;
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
    let daemon = Arc::new(
        Daemon::new(
            config,
            secrets,
            storage,
            host.clone(),
            shoephone::access::Limits::default(),
        )
        .unwrap(),
    );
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
    let daemon = Arc::new(
        Daemon::new(
            config,
            secrets,
            storage,
            host.clone(),
            shoephone::access::Limits::default(),
        )
        .unwrap(),
    );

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

// ---------------------------------------------------------------------
// An alarm set for the deadline must not ring again at once.
// ---------------------------------------------------------------------

/// A clock that stands where it is put, so that a test can be exactly at a
/// deadline.
struct Frozen(Mutex<SystemTime>);

impl Host for Frozen {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
    fn monotonic(&self) -> Instant {
        Instant::now()
    }
    fn log(&self, _line: &str) {}
    fn deliver(&self, _batch: Vec<PushRequest>) {}
}

/// A throwaway APNs key, the one the push tests use.
const P8: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+oKoPfDu7DflZp9l\nfOKPyvzrLjlwKeVXUXXgQCY5nr2hRANCAAS5mnKOiUa2BySN8XGctQKpHZYocfQ/\nWsawjDiBH7HeZz2NDpnF/f3x2j2+VT0soQ250J0rZngMDhnfYg2YrC2H\n-----END PRIVATE KEY-----\n";

struct Still {
    dir: std::path::PathBuf,
    config: Config,
    host: Arc<Frozen>,
}

impl Still {
    /// With neither APNs nor ntfy unless `apns`.
    fn new(name: &str, apns: bool) -> Still {
        let dir = scratch(&format!("deadline-{name}"));
        let ca_key = dir.join("user_ca");
        shoephone::ca::UserCa::generate("test CA")
            .unwrap()
            .write_openssh_file(&ca_key)
            .unwrap();
        let mut config = test_config(&dir, &ca_key, None, &[], &[]);
        if apns {
            config.apns = Some(ApnsConfig {
                key_file: dir.join("apns.p8"),
                key_id: "K".into(),
                team_id: "T".into(),
                topic: "example.app".into(),
                sandbox: true,
            });
        }
        let host = Arc::new(Frozen(Mutex::new(SystemTime::now())));
        Still { dir, config, host }
    }

    /// A daemon on the state directory, as a start makes one.
    async fn start(&self) -> (Arc<Daemon>, String) {
        let secrets = Secrets {
            ca_key: std::fs::read_to_string(&self.config.ca_key).unwrap(),
            apns_key: self.config.apns.is_some().then(|| P8.to_owned()),
        };
        let storage = Box::new(FileStorage::new(&self.dir));
        let daemon = Daemon::new(
            self.config.clone(),
            secrets,
            storage,
            self.host.clone(),
            shoephone::access::Limits::default(),
        );
        let daemon = Arc::new(daemon.unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = daemon.clone().router();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (daemon, base)
    }

    fn put(&self, at: SystemTime) {
        *self.host.0.lock().unwrap() = at;
    }

    /// Go to each deadline in turn, exactly, and tick. None of them may still
    /// be due afterwards.
    fn settle(&self, daemon: &Daemon) {
        for _ in 0..10 {
            let Some(due) = daemon.next_deadline() else {
                return;
            };
            self.put(due.max(self.host.now()));
            daemon.tick().unwrap();
            let now = self.host.now();
            let next = daemon.next_deadline();
            assert!(next.is_none_or(|n| n > now), "{next:?} at {now:?}");
        }
        panic!("deadlines without end");
    }
}

async fn file_ssh(base: &str) -> u64 {
    let client = Client::new(base);
    let public_key = runner_key().public_key().to_openssh().unwrap();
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
            .id
    })
    .await
}

#[tokio::test]
async fn a_tick_at_a_requests_deadline_leaves_none_due() {
    let still = Still::new("ssh", false);
    let (daemon, base) = still.start().await;
    file_ssh(&base).await;
    assert!(daemon.next_deadline().is_some());
    still.settle(&daemon);
    assert_eq!(daemon.next_deadline(), None);
}

#[tokio::test]
async fn a_tick_at_the_end_of_a_window_ends_its_live_activity() {
    let still = Still::new("activity", true);
    let (daemon, base) = still.start().await;
    let (dir, at) = (still.dir.clone(), base.clone());
    let device = blocking(move || softkey::enroll(&dir, &at, "phone")).await;
    let id = file_ssh(&base).await;
    blocking(move || {
        ureq::post(format!("{base}/api/test/approve"))
            .send_json(serde_json::json!({ "id": id }))
            .unwrap();
        ureq::post(format!("{base}/api/push/activity"))
            .send_json(serde_json::json!({
                "credential_id": softkey::b64url(&device.key.cred_id),
                "secret": device.secret,
                "window_id": id,
                "token": "ab".repeat(32),
            }))
            .unwrap();
    })
    .await;
    let due = daemon.next_deadline().expect("an activity to end");
    assert!(due > still.host.now(), "{due:?}");
    still.settle(&daemon);
    assert_eq!(daemon.next_deadline(), None);
}

/// What a console leaves queued is due at once, and gone after one tick with
/// nothing at all to send with. A queue that cannot be emptied is an error,
/// which a host backs off from, not a deadline that is met at once for ever.
#[tokio::test]
async fn a_tick_sends_what_is_queued_or_says_that_it_could_not() {
    let still = Still::new("queued", false);
    let (daemon, _base) = still.start().await;
    let storage = FileStorage::new(&still.dir);
    storage
        .queue_announcement(Announcement::DeviceAdded)
        .unwrap();
    assert_eq!(daemon.next_deadline(), Some(still.host.now()));
    still.settle(&daemon);
    assert_eq!(daemon.next_deadline(), None);

    storage
        .queue_announcement(Announcement::DeviceRemoved)
        .unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |m| std::fs::set_permissions(&still.dir, std::fs::Permissions::from_mode(m));
    mode(0o500).unwrap();
    let ticked = daemon.tick();
    mode(0o700).unwrap();
    assert!(ticked.is_err(), "{ticked:?}");
    still.settle(&daemon);
}

/// A push a start holds, for a request that lapsed while nothing ran.
#[tokio::test]
async fn a_tick_sends_what_a_start_held() {
    let still = Still::new("held", false);
    let (_daemon, base) = still.start().await;
    file_ssh(&base).await;
    still.put(still.host.now() + Duration::from_secs(6 * 60));
    let (daemon, _base) = still.start().await;
    assert_eq!(daemon.next_deadline(), Some(still.host.now()));
    still.settle(&daemon);
    assert_eq!(daemon.next_deadline(), None);
}
