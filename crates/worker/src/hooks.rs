// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What a test build adds: an object for each test under `/t/<instance>/`,
//! set up by the test, and routes that let it see and break what a server
//! holds. None of this is in a build for use.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::{Body, to_bytes};
use futures_util::lock::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use shoephone_approver::config::Config;
use shoephone_approver::host::{Duration, Secrets};
use shoephone_approver::storage::Storage;
use shoephone_approver::store::{EnrollCode, LedgerEntry};
use worker::{Response, Result, console_log};

use crate::storage::{DurableStorage, Fault};
use crate::{Shoephone, Unready, not_configured, storage_cases, storage_failed};

/// The path as the daemon is to see it: without `/t/<instance>`.
pub fn served(path: &str) -> &str {
    match instance(path) {
        Some(name) => &path[3 + name.len()..],
        None => path,
    }
}

/// The instance a path names.
pub fn instance(path: &str) -> Option<&str> {
    let name = path.strip_prefix("/t/")?.split('/').next()?;
    (!name.is_empty()).then_some(name)
}

/// How far a test has moved the object's clock on.
#[derive(Clone, Default)]
pub struct Ahead(Arc<AtomicU64>);

impl Ahead {
    pub fn by(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

#[derive(Clone, Default)]
pub struct Lines(Arc<std::sync::Mutex<Vec<String>>>);

impl Lines {
    pub fn add(&self, line: &str) {
        self.0.lock().expect("log").push(line.to_owned());
    }

    fn lines(&self) -> Vec<String> {
        self.0.lock().expect("log").clone()
    }
}

#[derive(Clone, Default)]
pub struct Pushed(Arc<std::sync::atomic::AtomicUsize>);

impl Pushed {
    pub fn add(&self, more: usize) {
        self.0.fetch_add(more, Ordering::SeqCst);
    }

    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
pub struct Test {
    pub ahead: Ahead,
    /// What the daemon has logged.
    pub log: Lines,
    /// How many pushes it has asked to send.
    pub pushed: Pushed,
    /// Held over a request when each one is to get a daemon of its own.
    turn: Mutex<()>,
}

/// What a test says an instance is, kept in its database.
#[derive(Serialize, Deserialize)]
struct Setup {
    /// The core's configuration: parsed, and held to none of the checks.
    config: String,
    ca_key: String,
    #[serde(default)]
    apns_key: Option<String>,
    #[serde(default)]
    ntfy_token: Option<String>,
    /// Drop the daemon after every request.
    #[serde(default)]
    restart: bool,
}

const SETUP: &str = "test-setup";

fn error(e: impl std::fmt::Display) -> worker::Error {
    worker::Error::RustError(e.to_string())
}

impl Shoephone {
    fn database(&self) -> Result<DurableStorage> {
        DurableStorage::new(self.state.storage(), self.meter.clone()).map_err(error)
    }

    fn setup(&self, storage: &DurableStorage) -> Option<Setup> {
        let bytes = storage.kept(SETUP).ok()??;
        serde_json::from_slice(&bytes).ok()
    }

    pub(crate) fn settings(
        &self,
        storage: &DurableStorage,
    ) -> std::result::Result<(Config, Secrets), Unready> {
        let refused = |why: String| {
            console_log!("shoephoned: {why}");
            Unready::NotConfigured
        };
        let setup = self
            .setup(storage)
            .ok_or_else(|| refused("no setup".to_owned()))?;
        // Not checked, as the normal tests' daemons are not: some name a
        // runner there is none of.
        let mut config: Config =
            toml::from_str(&setup.config).map_err(|e| refused(e.to_string()))?;
        let secret = |name: &str| match name {
            "CA_KEY" => Some(setup.ca_key.clone()),
            "APNS_KEY" => setup.apns_key.clone(),
            "NTFY_TOKEN" => setup.ntfy_token.clone(),
            _ => None,
        };
        let secrets = crate::config::secrets(&mut config, secret)
            .map_err(|name| refused(format!("the secret {name} is missing or unusable")))?;
        Ok((config, secrets))
    }

    pub(crate) async fn hooked(&self, request: http::Request<Body>) -> Result<Response> {
        let path = request.uri().path().to_owned();
        if instance(&path).is_none() {
            return self.serve(request).await;
        }
        let rest = served(&path);
        if let Some(hook) = rest.strip_prefix("/test/") {
            let method = request.method().clone();
            let body = to_bytes(request.into_body(), 64 << 20)
                .await
                .map_err(error)?;
            return self.hook(method.as_str(), hook, &body).await;
        }
        // The daemon sees the path as it would be served, which is also what
        // a caller signed.
        let (mut parts, body) = request.into_parts();
        let mut uri = parts.uri.into_parts();
        let query = uri.path_and_query.as_ref().and_then(|p| p.query());
        let stripped = match query {
            Some(query) => format!("{rest}?{query}"),
            None => rest.to_owned(),
        };
        uri.path_and_query = Some(stripped.parse().map_err(error)?);
        parts.uri = http::Uri::from_parts(uri).map_err(error)?;
        let request = http::Request::from_parts(parts, body);
        let restart = self.setup(&self.database()?).is_some_and(|s| s.restart);
        if !restart {
            return self.serve(request).await;
        }
        let _turn = self.test.turn.lock().await;
        self.retire();
        let response = self.serve(request).await;
        self.retire();
        response
    }

    async fn hook(&self, method: &str, hook: &str, body: &[u8]) -> Result<Response> {
        fn read<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T> {
            serde_json::from_slice(body).map_err(error)
        }
        let done = || Response::from_json(&json!({}));
        match (method, hook) {
            ("POST", "setup") => {
                let setup: Setup = read(body)?;
                let json = serde_json::to_vec(&setup).map_err(error)?;
                self.database()?.keep(SETUP, &json).map_err(error)?;
                self.retire();
                match self.open() {
                    Ok(_) if setup.restart => {
                        self.retire();
                        done()
                    }
                    Ok(_) => done(),
                    Err(Unready::NotConfigured) => not_configured(),
                    Err(Unready::Storage) => storage_failed(),
                }
            }
            ("POST", "retire") => {
                self.retire();
                done()
            }
            // An object that fails a call without answering it.
            ("POST", "throw") => Err(error("a test made the object fail")),
            ("POST", "fault") => {
                self.meter.set_fault(read::<Option<Fault>>(body)?);
                done()
            }
            ("GET", "meter") => Response::from_json(&json!({
                "rows_written": self.meter.rows_written(),
                "alarm_rows": self.meter.alarm_rows(),
            })),
            ("GET", "alarm") => {
                let at = self.state.storage().get_alarm().await?;
                Response::from_json(&json!({ "at": at }))
            }
            ("POST", "advance") => {
                let seconds: u64 = read(body)?;
                self.test.ahead.0.fetch_add(seconds, Ordering::SeqCst);
                done()
            }
            // Have the runtime call the alarm handler now.
            ("POST", "ring") => {
                self.state.storage().set_alarm(0i64).await?;
                done()
            }
            // What the alarm does, now and to the end.
            ("POST", "tick") => {
                self.alarm().await?;
                done()
            }
            ("GET", "pushed") => Response::from_json(&self.test.pushed.count()),
            ("POST", "enroll_code") => {
                let code: EnrollCode = read(body)?;
                self.database()?.save_enroll_code(&code).map_err(error)?;
                done()
            }
            ("POST", "ledger") => {
                let entries: Vec<LedgerEntry> = read(body)?;
                self.database()?.append_ledger(&entries).map_err(error)?;
                done()
            }
            ("GET", "log") => {
                let lines = [self.test.log.lines(), self.meter.said()].concat();
                Response::from_json(&lines)
            }
            ("GET", "ledger") => {
                let mut lines = String::new();
                for mut entry in self
                    .database()?
                    .read_ledger(None, usize::MAX)
                    .map_err(error)?
                {
                    entry.seq = None;
                    lines.push_str(&serde_json::to_string(&entry).map_err(error)?);
                    lines.push('\n');
                }
                Response::ok(lines)
            }
            ("POST", case) if case.starts_with("case/") => {
                let name = &case["case/".len()..];
                run_case(&self.database()?, name).map_err(error)?;
                done()
            }
            ("POST", "ledger_forget") => {
                let kind: String = read(body)?;
                self.database()?.forget_lines(&kind).map_err(error)?;
                done()
            }
            ("GET", "blobs") => Response::from_json(&self.database()?.blob_names().map_err(error)?),
            ("PUT", blob) if blob.starts_with("blob/") => {
                let name = &blob["blob/".len()..];
                self.database()?.save_blob(name, body).map_err(error)?;
                done()
            }
            (method, doc) if doc.starts_with("doc/") => {
                let name = &doc["doc/".len()..];
                let storage = self.database()?;
                match method {
                    "GET" => match storage.kept(name).map_err(error)? {
                        Some(bytes) => Response::from_bytes(bytes),
                        None => Response::error("no such document", 404),
                    },
                    "PUT" => {
                        storage.keep(name, body).map_err(error)?;
                        done()
                    }
                    "DELETE" => {
                        storage.forget(name).map_err(error)?;
                        done()
                    }
                    _ => Response::error("no such hook", 404),
                }
            }
            _ => Response::error("no such hook", 404),
        }
    }
}

/// The cases only a storage with transactions can be asked.
const ATOMIC_CASES: &[(&str, storage_cases::Case)] = &[
    ("a_nested_transaction_is_undone_with_the_outer_one", nested),
    ("an_id_it_cannot_keep_undoes_the_whole_step", unkeepable_id),
];

/// An id the database would not give back the same is a refused statement:
/// the step is undone even by a caller that goes on past the error.
fn unkeepable_id(storage: Box<dyn Storage>) {
    let line =
        serde_json::json!({ "at": 1, "kind": "outcome_unknown", "host": "net", "id": 1u64 << 53 });
    let line: LedgerEntry = serde_json::from_value(line).unwrap();
    type Refused = fn(&dyn Storage, &LedgerEntry) -> bool;
    let refused: Refused =
        |storage, line| storage.append_ledger(std::slice::from_ref(line)).is_err();
    let done = storage.atomic(&mut || {
        storage.save_state("inside")?;
        assert!(refused(storage.as_ref(), &line));
        Ok(())
    });
    assert!(done.is_err());
    assert!(storage.load_state().is_err());
}

fn nested(storage: Box<dyn Storage>) {
    storage.save_state("before").unwrap();
    let failed = storage.atomic(&mut || {
        storage.atomic(&mut || storage.save_state("inside"))?;
        Err("the outer call fails".to_owned())
    });
    assert!(failed.is_err());
    // A new view: this one is broken now, and says so.
    assert!(storage.load_state().is_err());
}

fn run_case(storage: &DurableStorage, name: &str) -> std::result::Result<(), String> {
    let (_, case) = storage_cases::CASES
        .iter()
        .chain(ATOMIC_CASES)
        .find(|(n, _)| *n == name)
        .ok_or("no such case")?;
    // A failed assertion stops the object, and the test sees that.
    case(Box::new(storage.clone()));
    Ok(())
}
