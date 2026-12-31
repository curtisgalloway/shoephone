// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Where a test's daemon runs: in this process, or, with
//! `SHOEPHONE_TEST_TARGET=worker`, as an object of its own in the local
//! runtime that `scripts/test-worker.sh` starts. What a test does to the
//! state directory goes through here, so that one body does both.

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use shoephone::client::Client;
use shoephone::config::Config;
use shoephone::file_storage::FileStorage;
use shoephone::grant::LedgerFacts;
use shoephone::server::Daemon;
use shoephone::storage::Storage;
use shoephone::store::{Announcement, Device, EnrollCode, LedgerEntry, Queued, TrustRecord};

pub fn on_worker() -> bool {
    std::env::var_os("SHOEPHONE_TEST_TARGET").is_some_and(|v| v == "worker")
}

/// True on the Worker, after saying which test is not run there and why.
/// The test script counts these lines.
// Not `eprintln!`: the test harness captures that, and the script counts these.
#[allow(clippy::explicit_write)]
pub fn skips_on_worker(why: &str) -> bool {
    if on_worker() {
        let test = std::thread::current();
        let name = test.name().unwrap_or("?");
        // Written so that the test harness does not capture it.
        // One write that starts its own line: the script counts these lines, and
        // another test may be in the middle of one.
        std::io::stderr()
            .write_all(format!("\nSKIP {name}: {why}\n").as_bytes())
            .unwrap();
    }
    on_worker()
}

/// A daemon a test started.
pub struct Running {
    config: Config,
    /// The one in this process; none on the Worker.
    daemon: Option<Arc<Daemon>>,
}

impl Running {
    pub(super) fn here(daemon: Arc<Daemon>) -> Self {
        Self {
            config: daemon.config().clone(),
            daemon: Some(daemon),
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The daemon itself, for a test that only runs in this process.
    pub fn daemon(&self) -> &Arc<Daemon> {
        self.daemon.as_ref().expect("a daemon in this process")
    }
}

/// Which object each state directory stands for.
static INSTANCES: Mutex<Option<HashMap<PathBuf, String>>> = Mutex::new(None);

/// The object for `dir`: the same until [`forget_instance`].
fn instance(dir: &Path) -> String {
    static MADE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut all = INSTANCES.lock().unwrap_or_else(PoisonError::into_inner);
    all.get_or_insert_default()
        .entry(dir.to_path_buf())
        .or_insert_with(|| {
            let name = dir.file_name().unwrap().to_string_lossy();
            let plain = |c: char| if c.is_ascii_alphanumeric() { c } else { '-' };
            let name: String = name.chars().map(plain).collect();
            let n = MADE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            format!("{name}-{}-{n}", std::process::id())
        })
        .clone()
}

pub fn forget_instance(dir: &Path) {
    let mut all = INSTANCES.lock().unwrap_or_else(PoisonError::into_inner);
    all.get_or_insert_default().remove(dir);
}

/// The base URL of the object that stands for `dir`.
pub fn object_url(dir: &Path) -> String {
    let worker = std::env::var("SHOEPHONE_TEST_WORKER")
        .expect("SHOEPHONE_TEST_WORKER, set by scripts/test-worker.sh");
    format!("{worker}/t/{}", instance(dir))
}

/// One request to a test route, sent from any thread.
pub fn hook(dir: &Path, method: &str, hook: &str, body: Option<&[u8]>) -> (u16, Vec<u8>) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let url = format!("{}/test/{hook}", object_url(dir));
    let reply = match method {
        "GET" => agent.get(&url).call(),
        "DELETE" => agent.delete(&url).call(),
        "PUT" => agent.put(&url).send(body.unwrap_or_default()),
        _ => agent.post(&url).send(body.unwrap_or_default()),
    };
    let reply = reply.unwrap_or_else(|e| panic!("{url}: {e}"));
    let status = reply.status().as_u16();
    let body = reply
        .into_body()
        .with_config()
        .limit(64 << 20)
        .read_to_vec();
    (status, body.unwrap())
}

fn expect_hook(dir: &Path, method: &str, name: &str, body: Option<&[u8]>) -> Vec<u8> {
    let (status, reply) = hook(dir, method, name, body);
    assert_eq!(status, 200, "{name}: {}", String::from_utf8_lossy(&reply));
    reply
}

/// Start, or start again, the object that stands for the state directory of
/// `config`.
pub(super) async fn start_instance(config: Config, restart: bool) -> (Client, Running) {
    let read = |path: &Path| std::fs::read_to_string(path).unwrap();
    let setup = serde_json::json!({
        "config": toml::to_string(&config).unwrap(),
        "ca_key": read(&config.ca_key),
        "apns_key": config.apns.as_ref().map(|a| read(&a.key_file)),
        "restart": restart,
    });
    let dir = config.state_dir.clone();
    let base = object_url(&dir);
    super::blocking(move || {
        let body = serde_json::to_vec(&setup).unwrap();
        expect_hook(&dir, "POST", "setup", Some(&body));
    })
    .await;
    let daemon = None;
    (Client::new(&base), Running { config, daemon })
}

/// What `dir`'s daemon keeps, for a test to read and to write as the console
/// would.
pub fn store(dir: &Path) -> Box<dyn Storage> {
    if on_worker() {
        Box::new(Object(dir.to_path_buf()))
    } else {
        Box::new(FileStorage::new(dir))
    }
}

/// The ledger, one JSON line each.
pub fn ledger_text(dir: &Path) -> String {
    if on_worker() {
        String::from_utf8(expect_hook(dir, "GET", "ledger", None)).unwrap()
    } else {
        std::fs::read_to_string(dir.join("ledger.jsonl")).unwrap_or_default()
    }
}

/// The saved state, or `None` when there is none.
pub fn saved_state(dir: &Path) -> Option<String> {
    if on_worker() {
        let (status, body) = hook(dir, "GET", "doc/state", None);
        (status == 200).then(|| String::from_utf8(body).unwrap())
    } else {
        std::fs::read_to_string(dir.join("state.json")).ok()
    }
}

pub fn write_saved_state(dir: &Path, json: &str) {
    if on_worker() {
        expect_hook(dir, "PUT", "doc/state", Some(json.as_bytes()));
    } else {
        std::fs::write(dir.join("state.json"), json).unwrap();
    }
}

pub fn remove_saved_state(dir: &Path) {
    if on_worker() {
        expect_hook(dir, "DELETE", "doc/state", None);
    } else {
        std::fs::remove_file(dir.join("state.json")).unwrap();
    }
}

/// Take the ledger's lines of `kind` out of it.
pub fn forget_ledger_lines(dir: &Path, kind: &str) {
    if on_worker() {
        let body = serde_json::to_vec(kind).unwrap();
        expect_hook(dir, "POST", "ledger_forget", Some(&body));
        return;
    }
    let kept: String = ledger_text(dir)
        .lines()
        .filter(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["kind"] != kind)
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(dir.join("ledger.jsonl"), kept).unwrap();
}

/// Put a blob where the daemon keeps them, as if it had left it there.
pub fn write_blob(dir: &Path, name: &str, bytes: &[u8]) {
    if on_worker() {
        expect_hook(dir, "PUT", &format!("blob/{name}"), Some(bytes));
    } else {
        std::fs::create_dir_all(dir.join("blobs")).unwrap();
        std::fs::write(dir.join("blobs").join(name), bytes).unwrap();
    }
}

/// The names of the blobs kept, or of the files where they are kept.
pub fn blob_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = if on_worker() {
        serde_json::from_slice(&expect_hook(dir, "GET", "blobs", None)).unwrap()
    } else {
        std::fs::read_dir(dir.join("blobs"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    };
    names.sort();
    names
}

/// A mark that changes when something is saved. The object counts the rows it
/// writes, the alarm's left out since a test that moves the clock moves the
/// alarm. On files it changes only when `state.json` is saved: each save is a
/// new file renamed into place.
pub fn write_mark(dir: &Path) -> u64 {
    if on_worker() {
        let meter = expect_hook(dir, "GET", "meter", None);
        let meter: serde_json::Value = serde_json::from_slice(&meter).unwrap();
        let rows = |name: &str| meter[name].as_u64().unwrap();
        rows("rows_written") - rows("alarm_rows")
    } else {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(dir.join("state.json")).unwrap().ino()
    }
}

/// `shoephoned untrust`, on whichever keeps `dir`'s trust.
pub fn untrust(dir: &Path, project: &str) -> Option<TrustRecord> {
    if !on_worker() {
        return FileStorage::new(dir).untrust(project).unwrap();
    }
    let object = Object(dir.to_path_buf());
    let mut records = object.load_trusted().unwrap();
    let at = records.iter().position(|r| r.project == project)?;
    let removed = records.remove(at);
    object.save_trusted(&records).unwrap();
    Some(removed)
}

/// `shoephoned forget` for the device of that name. On the Worker,
/// which has no console, it is only taken off the list.
pub fn forget_device_named(dir: &Path, name: &str) {
    if !on_worker() {
        let store = shoephone::store::Store::new(dir);
        let devices = store.load_devices().unwrap();
        let named: Vec<_> = devices.iter().filter(|d| d.name == name).collect();
        assert_eq!(named.len(), 1, "one device named {name}");
        store.forget_device(&named[0].handle()).unwrap().unwrap();
        return;
    }
    let store = store(dir);
    let mut devices = store.load_devices().unwrap();
    let before = devices.len();
    devices.retain(|d| d.name != name);
    assert_eq!(devices.len(), before - 1, "one device named {name}");
    store.save_devices(&devices).unwrap();
}

/// The enrolled devices as they are kept.
pub fn devices_text(dir: &Path) -> String {
    if on_worker() {
        String::from_utf8(expect_hook(dir, "GET", "doc/devices", None)).unwrap()
    } else {
        std::fs::read_to_string(dir.join("devices.json")).unwrap()
    }
}

pub fn write_devices_text(dir: &Path, json: &str) {
    if on_worker() {
        expect_hook(dir, "PUT", "doc/devices", Some(json.as_bytes()));
    } else {
        std::fs::write(dir.join("devices.json"), json).unwrap();
    }
}

/// The key sign-ins are sealed under, or `None` when none was made.
pub fn seal_key(dir: &Path) -> Option<Vec<u8>> {
    if on_worker() {
        let (status, body) = hook(dir, "GET", "doc/seal-key", None);
        (status == 200).then_some(body)
    } else {
        std::fs::read(dir.join("seal.key")).ok()
    }
}

/// The open enrollment code as it is kept, or `None` when there is none.
pub fn enroll_code(dir: &Path) -> Option<Vec<u8>> {
    if on_worker() {
        let (status, body) = hook(dir, "GET", "doc/enroll-code", None);
        (status == 200).then_some(body)
    } else {
        std::fs::read(dir.join("enroll-code.json")).ok()
    }
}

/// The object's database, as much of it as tests ask for. The rest of
/// [`Storage`] is run inside the runtime, by the storage cases.
struct Object(PathBuf);

impl Object {
    fn doc<T: serde::de::DeserializeOwned + Default>(&self, name: &str) -> Result<T, String> {
        match hook(&self.0, "GET", &format!("doc/{name}"), None) {
            (200, body) => serde_json::from_slice(&body).map_err(|e| e.to_string()),
            (404, _) => Ok(T::default()),
            (status, _) => Err(format!("{name}: HTTP {status}")),
        }
    }

    fn send(&self, method: &str, name: &str, value: &impl serde::Serialize) -> Result<(), String> {
        let body = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        expect_hook(&self.0, method, name, Some(&body));
        Ok(())
    }
}

/// Not asked of an object from outside it.
macro_rules! not_here {
    ($($name:ident($($arg:ty),*) -> $out:ty;)*) => {
        $(fn $name(&self, $(_: $arg),*) -> Result<$out, String> {
            unimplemented!(concat!(stringify!($name), " from outside the object"))
        })*
    };
}

impl Storage for Object {
    fn append_ledger(&self, entries: &[LedgerEntry]) -> Result<(), String> {
        self.send("POST", "ledger", &entries)
    }

    fn load_devices(&self) -> Result<Vec<Device>, String> {
        self.doc("devices")
    }

    fn load_trusted(&self) -> Result<Vec<TrustRecord>, String> {
        self.doc("trusted")
    }

    fn save_trusted(&self, records: &[TrustRecord]) -> Result<(), String> {
        self.send("PUT", "doc/trusted", &records)
    }

    fn save_devices(&self, devices: &[Device]) -> Result<(), String> {
        self.send("PUT", "doc/devices", &devices)
    }

    fn save_enroll_code(&self, code: &EnrollCode) -> Result<(), String> {
        self.send("POST", "enroll_code", code)
    }

    fn load_enroll_code(&self) -> Result<Option<EnrollCode>, String> {
        self.doc("enroll-code")
    }

    fn save_next_id(&self, next_id: u64) -> Result<(), String> {
        self.send("PUT", "doc/next_id", &next_id)
    }

    not_here! {
        load_state() -> Option<String>;
        save_state(&str) -> ();
        clear_state() -> ();
        read_ledger(Option<u64>, usize) -> Vec<LedgerEntry>;
        ledger_facts(&BTreeSet<u64>) -> LedgerFacts;
        load_next_id() -> u64;
        save_blob(&str, &[u8]) -> ();
        load_blob(&str) -> Option<Vec<u8>>;
        remove_blob(&str) -> ();
        blob_names() -> Vec<String>;
        clear_enroll_code() -> ();
        load_or_create_seal_key() -> [u8; 32];
        replace_seal_key() -> [u8; 32];
        queue_announcement(Announcement) -> ();
        load_announcements() -> Vec<Queued>;
        drop_announcements(&[u64]) -> ();
    }

    fn update_trusted(
        &self,
        _: &mut dyn FnMut(&mut Vec<TrustRecord>) -> Result<(), String>,
    ) -> Result<(), String> {
        unimplemented!("update_trusted from outside the object")
    }

    fn atomic(&self, _: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String> {
        unimplemented!("atomic from outside the object")
    }
}
