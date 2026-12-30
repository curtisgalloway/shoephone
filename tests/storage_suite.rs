// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What every [`Storage`] must do, run against the files of a normal program
//! and against a storage in memory, plus the check that the files an earlier
//! release wrote still load.

mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};

use shoephone::ca::{UserCa, UserCaFiles as _};
use shoephone::file_storage::FileStorage;
use shoephone::grant::LedgerFacts;
use shoephone::host::{Duration, Host, Instant, Secrets, SystemTime, UNIX_EPOCH};
use shoephone::native::NativeHost;
use shoephone::notify::PushRequest;
use shoephone::server::Daemon;
use shoephone::storage::{Storage, blob_name};
use shoephone::store::{Announcement, Device, EnrollCode, LedgerEntry, TrustRecord};

mod storage_suite {
    use super::*;

    pub fn run(make: impl Fn() -> Box<dyn Storage>) {
        ledger_pages_backward(make());
        facts_cover_only_the_asked_ids(make());
        a_failed_update_leaves_trusted_unchanged(make());
        a_kill_with_a_failing_disk_still_closes_the_window(make());
        a_blob_of_16_mib_round_trips(make());
        a_blob_name_with_a_slash_is_refused(make());
        the_seal_key_is_made_once(make());
        announcements_wait_until_they_are_dropped(make());
    }

    fn the_seal_key_is_made_once(storage: Box<dyn Storage>) {
        let key = storage.load_or_create_seal_key().unwrap();
        assert_eq!(storage.load_or_create_seal_key().unwrap(), key);
        assert_ne!(key, [0; 32]);
    }

    fn announcements_wait_until_they_are_dropped(storage: Box<dyn Storage>) {
        use Announcement::{DeviceAdded, DeviceRemoved};
        assert_eq!(storage.load_announcements().unwrap(), []);
        storage.queue_announcement(DeviceRemoved).unwrap();
        storage.queue_announcement(DeviceAdded).unwrap();
        assert_eq!(storage.load_announcements().unwrap().len(), 2);
        assert_eq!(
            storage.load_announcements().unwrap(),
            [DeviceRemoved, DeviceAdded]
        );
        storage.drop_announcements(1).unwrap();
        assert_eq!(storage.load_announcements().unwrap(), [DeviceAdded]);
        storage.drop_announcements(5).unwrap();
        assert_eq!(storage.load_announcements().unwrap(), []);
    }

    fn a_blob_of_16_mib_round_trips(storage: Box<dyn Storage>) {
        let bytes: Vec<u8> = (0..16 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(storage.load_blob("archive-7").unwrap(), None);
        storage.save_blob("archive-7", &bytes).unwrap();
        storage.save_blob("display-7", b"short").unwrap();
        assert!(storage.load_blob("archive-7").unwrap() == Some(bytes));
        storage.save_blob("display-7", b"replaced").unwrap();
        assert_eq!(
            storage.load_blob("display-7").unwrap().as_deref(),
            Some(&b"replaced"[..])
        );
        let mut names = storage.blob_names().unwrap();
        names.sort();
        assert_eq!(names, ["archive-7", "display-7"]);
        storage.remove_blob("archive-7").unwrap();
        storage.remove_blob("archive-7").unwrap();
        assert_eq!(storage.load_blob("archive-7").unwrap(), None);
        assert_eq!(storage.blob_names().unwrap(), ["display-7"]);
    }

    fn a_blob_name_with_a_slash_is_refused(storage: Box<dyn Storage>) {
        for name in ["a/b", "../state", "/etc", "..", "", "a.b"] {
            assert!(storage.save_blob(name, b"x").is_err(), "{name:?}");
            assert!(storage.load_blob(name).is_err(), "{name:?}");
            assert!(storage.remove_blob(name).is_err(), "{name:?}");
        }
        assert!(storage.blob_names().unwrap().is_empty());
    }

    fn line(kind: &str, id: u64) -> LedgerEntry {
        LedgerEntry {
            seq: None,
            at: 1_800_000_000 + id,
            kind: kind.into(),
            host: "web01".into(),
            id: Some(id),
            serial: None,
            until: None,
            reason: None,
            context: None,
            category: None,
            caller: None,
        }
    }

    fn ledger_pages_backward(storage: Box<dyn Storage>) {
        assert!(storage.read_ledger(None, 2).unwrap().is_empty());
        let lines: Vec<LedgerEntry> = (1..=5).map(|id| line("requested", id)).collect();
        storage.append_ledger(&lines).unwrap();
        let seqs = |before| -> Vec<u64> {
            let page = storage.read_ledger(before, 2).unwrap();
            page.iter().map(|e| e.seq.unwrap()).collect()
        };
        assert_eq!(seqs(None), [4, 5]);
        assert_eq!(seqs(Some(4)), [2, 3]);
        assert_eq!(seqs(Some(2)), [1]);
        assert!(seqs(Some(1)).is_empty());
    }

    fn facts_cover_only_the_asked_ids(storage: Box<dyn Storage>) {
        let kinds = ["requested", "approved", "declined", "timed_out", "killed"];
        let lines: Vec<LedgerEntry> = kinds
            .iter()
            .flat_map(|kind| [line(kind, 1), line(kind, 2)])
            .collect();
        storage.append_ledger(&lines).unwrap();
        let only_one = BTreeSet::from([1]);
        assert_eq!(
            storage.ledger_facts(&BTreeSet::from([1, 7])).unwrap(),
            LedgerFacts {
                requested: only_one.clone(),
                approved: only_one.clone(),
                ended: only_one.clone(),
                killed: only_one,
                ..LedgerFacts::default()
            }
        );
        assert_eq!(
            storage.ledger_facts(&BTreeSet::new()).unwrap(),
            LedgerFacts::default()
        );
    }

    fn a_failed_update_leaves_trusted_unchanged(storage: Box<dyn Storage>) {
        let record = TrustRecord {
            project: "net".into(),
            digest: "a".repeat(64),
            schema: "b".repeat(64),
            job: 3,
            at: 1_800_000_000,
        };
        storage
            .update_trusted(&mut |records| {
                records.push(record.clone());
                Ok(())
            })
            .unwrap();
        let err = storage
            .update_trusted(&mut |records| {
                records.clear();
                Err("no".into())
            })
            .unwrap_err();
        assert_eq!(err, "no");
        assert_eq!(storage.load_trusted().unwrap(), [record]);
    }

    /// The files' rule: a kill takes effect in memory whatever the disk does.
    fn a_kill_with_a_failing_disk_still_closes_the_window(storage: Box<dyn Storage>) {
        let dir = common::scratch("storage-kill");
        let ca_key = dir.join("user_ca");
        let ca = UserCa::generate("test CA").unwrap();
        ca.write_openssh_file(&ca_key).unwrap();
        let config = common::test_config(&dir, &ca_key, None, &[], &[]);
        let secrets = Secrets {
            ca_key: std::fs::read_to_string(&ca_key).unwrap(),
            apns_key: None,
        };
        let failing = Failing::default();
        let storage = Box::new(Faulty {
            inner: storage,
            failing: failing.clone(),
        });
        let host = Arc::new(NativeHost::new(&config).unwrap());
        let daemon = Arc::new(Daemon::new(config, secrets, storage, host).unwrap());

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let base = runtime.block_on(serve(daemon));
        let session = ca.public_key_line().unwrap();
        let session = session.trim();

        let (http, filed) = post(
            &base,
            "/api/request",
            serde_json::json!({
                "host": "web01",
                "public_key": session,
                "requester": "laptop",
                "reason": "deploy",
            }),
        );
        assert_eq!(http, 200, "{filed}");
        let (http, done) = post(
            &base,
            "/api/test/approve",
            serde_json::json!({ "id": filed["id"] }),
        );
        assert_eq!(http, 200, "{done}");
        assert_eq!(windows(&base), 1);

        for op in ["append_ledger", "save_state", "clear_state"] {
            failing.fail_next(op);
        }
        let (http, killed) = post(&base, "/api/kill", serde_json::json!({ "host": "web01" }));
        assert_eq!(http, 200, "{killed}");
        assert!(
            failing.all_taken(),
            "each of the three writes was tried and failed"
        );
        assert_eq!(windows(&base), 0);
        let (http, refused) = post(
            &base,
            "/api/issue",
            serde_json::json!({ "host": "web01", "public_key": session }),
        );
        assert_ne!(http, 200, "{refused}");
    }

    async fn serve(daemon: Arc<Daemon>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = daemon.router();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

fn post(base: &str, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let resp = agent()
        .post(format!("{base}{path}"))
        .send_json(body)
        .unwrap();
    let http = resp.status().as_u16();
    (http, resp.into_body().read_json().unwrap_or_default())
}

fn get(base: &str, path: &str) -> serde_json::Value {
    let resp = agent().get(format!("{base}{path}")).call().unwrap();
    resp.into_body().read_json().unwrap()
}

fn windows(base: &str) -> usize {
    get(base, "/api/status")["windows"]
        .as_array()
        .unwrap()
        .len()
}

/// Which operations are to fail the next time they are asked, and how many
/// times each.
#[derive(Clone, Default)]
struct Failing(Arc<Mutex<BTreeMap<&'static str, usize>>>);

impl Failing {
    fn fail_next(&self, op: &'static str) {
        *self.0.lock().unwrap().entry(op).or_default() += 1;
    }

    fn take(&self, op: &'static str) -> Result<(), String> {
        let mut pending = self.0.lock().unwrap();
        if let Some(left) = pending.get_mut(op) {
            *left -= 1;
            if *left == 0 {
                pending.remove(op);
            }
            return Err(format!("{op}: injected failure"));
        }
        Ok(())
    }

    fn all_taken(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }

    fn pending(&self) -> Vec<&'static str> {
        self.0.lock().unwrap().keys().copied().collect()
    }
}

/// A daemon over files in `dir` whose writes can be made to fail, with one
/// project, `net`. `before` sets up the failures of the start itself.
fn faulty_daemon(
    dir: &Path,
    before: &[&'static str],
) -> (tokio::runtime::Runtime, String, Failing) {
    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let key = common::runner_key();
    let config = common::test_config(dir, &ca_key, None, &[("net", "r1")], &[("r1", &key)]);
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&ca_key).unwrap(),
        apns_key: None,
    };
    let failing = Failing::default();
    for op in before {
        failing.fail_next(op);
    }
    let storage = Box::new(Faulty {
        inner: Box::new(FileStorage::new(dir)),
        failing: failing.clone(),
    });
    let host = Arc::new(NativeHost::new(&config).unwrap());
    let daemon = Arc::new(Daemon::new(config, secrets, storage, host).unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = daemon.router();
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    (runtime, base, failing)
}

/// `b"archive"` in base64.
const ARCHIVE_BASE64: &str = "YXJjaGl2ZQ==";

/// A trust with a blank reason is refused before its archive is written.
#[test]
fn a_refused_trust_writes_no_archive() {
    let dir = common::scratch("storage-refused-trust");
    let (_runtime, base, failing) = faulty_daemon(&dir, &[]);
    failing.fail_next("save_blob");
    failing.fail_next("remove_blob");
    let body = serde_json::json!({ "project": "net", "archive": ARCHIVE_BASE64, "reason": "  " });
    let (http, refused) = post(&base, "/api/trust", body);
    assert_eq!(http, 400, "{refused}");
    assert_eq!(failing.pending(), ["remove_blob", "save_blob"]);
    assert!(!dir.join("blobs").exists());
}

/// A blob left behind by a stop, and not yet removed, has the name the next
/// job's archive gets. Writing that archive takes it off the list to remove.
#[test]
fn a_blob_written_again_is_not_removed_as_a_dead_one() {
    let dir = common::scratch("storage-live-blob");
    FileStorage::new(&dir)
        .save_blob("archive-1", b"left behind")
        .unwrap();
    // The start and the check before the archive is decoded each try the
    // removal.
    let (_runtime, base, failing) = faulty_daemon(&dir, &["remove_blob", "remove_blob"]);
    let body =
        serde_json::json!({ "project": "net", "archive": ARCHIVE_BASE64, "reason": "deploy" });
    let (http, filed) = post(&base, "/api/trust", body);
    assert_eq!(
        (http, &filed["id"]),
        (200, &serde_json::json!(1)),
        "{filed}"
    );
    assert!(failing.all_taken(), "both removals were tried");
    assert_eq!(
        FileStorage::new(&dir)
            .load_blob("archive-1")
            .unwrap()
            .as_deref(),
        Some(&b"archive"[..])
    );
}

/// A storage whose writes can be made to fail.
struct Faulty {
    inner: Box<dyn Storage>,
    failing: Failing,
}

impl Storage for Faulty {
    fn load_state(&self) -> Result<Option<String>, String> {
        self.inner.load_state()
    }
    fn save_state(&self, json: &str) -> Result<(), String> {
        self.failing.take("save_state")?;
        self.inner.save_state(json)
    }
    fn clear_state(&self) -> Result<(), String> {
        self.failing.take("clear_state")?;
        self.inner.clear_state()
    }
    fn append_ledger(&self, entries: &[LedgerEntry]) -> Result<(), String> {
        self.failing.take("append_ledger")?;
        self.inner.append_ledger(entries)
    }
    fn read_ledger(&self, before: Option<u64>, limit: usize) -> Result<Vec<LedgerEntry>, String> {
        self.inner.read_ledger(before, limit)
    }
    fn ledger_facts(&self, ids: &BTreeSet<u64>) -> Result<LedgerFacts, String> {
        self.inner.ledger_facts(ids)
    }
    fn load_next_id(&self) -> Result<u64, String> {
        self.inner.load_next_id()
    }
    fn save_next_id(&self, next_id: u64) -> Result<(), String> {
        self.failing.take("save_next_id")?;
        self.inner.save_next_id(next_id)
    }
    fn load_devices(&self) -> Result<Vec<Device>, String> {
        self.inner.load_devices()
    }
    fn save_devices(&self, devices: &[Device]) -> Result<(), String> {
        self.failing.take("save_devices")?;
        self.inner.save_devices(devices)
    }
    fn load_trusted(&self) -> Result<Vec<TrustRecord>, String> {
        self.inner.load_trusted()
    }
    fn save_trusted(&self, records: &[TrustRecord]) -> Result<(), String> {
        self.failing.take("save_trusted")?;
        self.inner.save_trusted(records)
    }
    fn update_trusted(
        &self,
        f: &mut dyn FnMut(&mut Vec<TrustRecord>) -> Result<(), String>,
    ) -> Result<(), String> {
        self.failing.take("update_trusted")?;
        self.inner.update_trusted(f)
    }
    fn save_blob(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        self.failing.take("save_blob")?;
        self.inner.save_blob(name, bytes)
    }
    fn load_blob(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        self.inner.load_blob(name)
    }
    fn remove_blob(&self, name: &str) -> Result<(), String> {
        self.failing.take("remove_blob")?;
        self.inner.remove_blob(name)
    }
    fn blob_names(&self) -> Result<Vec<String>, String> {
        self.inner.blob_names()
    }
    fn load_enroll_code(&self) -> Result<Option<EnrollCode>, String> {
        self.inner.load_enroll_code()
    }
    fn save_enroll_code(&self, code: &EnrollCode) -> Result<(), String> {
        self.failing.take("save_enroll_code")?;
        self.inner.save_enroll_code(code)
    }
    fn clear_enroll_code(&self) -> Result<(), String> {
        self.failing.take("clear_enroll_code")?;
        self.inner.clear_enroll_code()
    }
    fn load_or_create_seal_key(&self) -> Result<[u8; 32], String> {
        self.inner.load_or_create_seal_key()
    }
    fn queue_announcement(&self, announcement: Announcement) -> Result<(), String> {
        self.failing.take("queue_announcement")?;
        self.inner.queue_announcement(announcement)
    }
    fn load_announcements(&self) -> Result<Vec<Announcement>, String> {
        self.inner.load_announcements()
    }
    fn drop_announcements(&self, count: usize) -> Result<(), String> {
        self.failing.take("drop_announcements")?;
        self.inner.drop_announcements(count)
    }
    fn atomic(&self, f: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String> {
        self.inner.atomic(f)
    }
}

/// A storage that keeps everything in memory.
#[derive(Default)]
struct Memory(Mutex<Kept>);

#[derive(Default)]
struct Kept {
    state: Option<String>,
    ledger: Vec<LedgerEntry>,
    next_id: Option<u64>,
    devices: Vec<Device>,
    trusted: Vec<TrustRecord>,
    code: Option<EnrollCode>,
    blobs: BTreeMap<String, Vec<u8>>,
    seal_key: Option<[u8; 32]>,
    announcements: Vec<Announcement>,
}

impl Memory {
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.0.lock().unwrap()
    }
}

impl Storage for Memory {
    fn load_state(&self) -> Result<Option<String>, String> {
        Ok(self.kept().state.clone())
    }
    fn save_state(&self, json: &str) -> Result<(), String> {
        self.kept().state = Some(json.to_owned());
        Ok(())
    }
    fn clear_state(&self) -> Result<(), String> {
        self.kept().state = None;
        Ok(())
    }
    fn append_ledger(&self, entries: &[LedgerEntry]) -> Result<(), String> {
        self.kept().ledger.extend_from_slice(entries);
        Ok(())
    }
    fn read_ledger(&self, before: Option<u64>, limit: usize) -> Result<Vec<LedgerEntry>, String> {
        let mut page = VecDeque::new();
        for (seq, entry) in (1..).zip(&self.kept().ledger) {
            if before.is_some_and(|before| seq >= before) {
                break;
            }
            let mut entry = entry.clone();
            entry.seq = Some(seq);
            page.push_back(entry);
            if page.len() > limit {
                page.pop_front();
            }
        }
        Ok(page.into())
    }
    fn ledger_facts(&self, ids: &BTreeSet<u64>) -> Result<LedgerFacts, String> {
        let mut facts = LedgerFacts::default();
        for entry in &self.kept().ledger {
            if entry.id.is_some_and(|id| ids.contains(&id)) {
                facts.record(entry);
            }
        }
        Ok(facts)
    }
    fn load_next_id(&self) -> Result<u64, String> {
        let kept = self.kept();
        let after_ledger = || kept.ledger.iter().filter_map(|e| e.id).max();
        Ok(kept
            .next_id
            .unwrap_or_else(|| after_ledger().map_or(1, |n| n + 1)))
    }
    fn save_next_id(&self, next_id: u64) -> Result<(), String> {
        self.kept().next_id = Some(next_id);
        Ok(())
    }
    fn load_devices(&self) -> Result<Vec<Device>, String> {
        Ok(self.kept().devices.clone())
    }
    fn save_devices(&self, devices: &[Device]) -> Result<(), String> {
        self.kept().devices = devices.to_vec();
        Ok(())
    }
    fn load_trusted(&self) -> Result<Vec<TrustRecord>, String> {
        Ok(self.kept().trusted.clone())
    }
    fn save_trusted(&self, records: &[TrustRecord]) -> Result<(), String> {
        self.kept().trusted = records.to_vec();
        Ok(())
    }
    fn update_trusted(
        &self,
        f: &mut dyn FnMut(&mut Vec<TrustRecord>) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut kept = self.kept();
        let mut next = kept.trusted.clone();
        f(&mut next)?;
        kept.trusted = next;
        Ok(())
    }
    fn save_blob(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let name = blob_name(name)?.to_owned();
        self.kept().blobs.insert(name, bytes.to_vec());
        Ok(())
    }
    fn load_blob(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(self.kept().blobs.get(blob_name(name)?).cloned())
    }
    fn remove_blob(&self, name: &str) -> Result<(), String> {
        self.kept().blobs.remove(blob_name(name)?);
        Ok(())
    }
    fn blob_names(&self) -> Result<Vec<String>, String> {
        Ok(self.kept().blobs.keys().cloned().collect())
    }
    fn load_enroll_code(&self) -> Result<Option<EnrollCode>, String> {
        Ok(self.kept().code.clone())
    }
    fn save_enroll_code(&self, code: &EnrollCode) -> Result<(), String> {
        self.kept().code = Some(code.clone());
        Ok(())
    }
    fn clear_enroll_code(&self) -> Result<(), String> {
        self.kept().code = None;
        Ok(())
    }
    fn load_or_create_seal_key(&self) -> Result<[u8; 32], String> {
        Ok(*self.kept().seal_key.get_or_insert([9; 32]))
    }
    fn queue_announcement(&self, announcement: Announcement) -> Result<(), String> {
        self.kept().announcements.push(announcement);
        Ok(())
    }
    fn load_announcements(&self) -> Result<Vec<Announcement>, String> {
        Ok(self.kept().announcements.clone())
    }
    fn drop_announcements(&self, count: usize) -> Result<(), String> {
        let mut kept = self.kept();
        let count = count.min(kept.announcements.len());
        kept.announcements.drain(..count);
        Ok(())
    }
    fn atomic(&self, f: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String> {
        f()
    }
}

#[test]
fn the_suite_passes_on_files() {
    storage_suite::run(|| {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = common::scratch(&format!("storage-files-{n}"));
        Box::new(FileStorage::new(&dir))
    });
}

#[test]
fn the_suite_passes_in_memory() {
    storage_suite::run(|| Box::<Memory>::default());
}

/// A host whose wall clock stands where the fixtures were written, so that
/// their request and window are still open, and whose log is kept.
struct Then(Arc<Mutex<Vec<String>>>);

impl Host for Then {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_798_656_077)
    }
    fn monotonic(&self) -> Instant {
        Instant::now()
    }
    fn log(&self, line: &str) {
        self.0.lock().unwrap().push(line.to_owned());
    }
    fn deliver(&self, _: Vec<PushRequest>) {}
}

#[test]
fn files_written_by_the_last_release_load() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/state-f5b2a08");
    let dir = common::scratch("storage-last-release");
    for file in [
        "devices.json",
        "enroll-code.json",
        "ledger.jsonl",
        "next_id",
        "state.json",
        "trusted.json",
    ] {
        std::fs::copy(fixtures.join(file), dir.join(file)).unwrap();
    }

    let files = FileStorage::new(&dir);
    assert_eq!(files.load_devices().unwrap()[0].name, "phone");
    assert_eq!(files.load_next_id().unwrap(), 4);
    assert_eq!(files.load_trusted().unwrap()[0].project, "net");
    assert_eq!(files.read_ledger(None, 50).unwrap().len(), 5);
    let code = files.load_enroll_code().unwrap().unwrap();
    assert_eq!((code.device_name.as_str(), code.failures), ("tablet", 1));
    assert!(files.load_state().unwrap().is_some());

    let ca_key = dir.join("user_ca");
    UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let mut config = common::test_config(&dir, &ca_key, None, &[], &[]);
    config
        .principals
        .insert("web02".into(), "agent-admin:web02".into());
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&ca_key).unwrap(),
        apns_key: None,
    };
    let log = Arc::new(Mutex::new(Vec::new()));
    let daemon = Daemon::new(
        config,
        secrets,
        Box::new(files.clone()),
        Arc::new(Then(log.clone())),
    )
    .unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        ["shoephoned: restored 1 open window(s) from saved state"]
    );
    assert_eq!(files.load_trusted().unwrap().len(), 1, "still trusted");

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Arc::new(daemon).router();
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    let status = get(&base, "/api/status");
    assert_eq!(status["devices"], serde_json::json!(["phone"]));
    assert_eq!(status["windows"][0]["host"], "web01", "{status}");
    let pending = get(&base, "/api/pending");
    assert_eq!(pending["pending"]["id"], 3, "{pending}");
    assert_eq!(pending["pending"]["host"], "web02", "{pending}");
}
