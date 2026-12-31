// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The daemon as a normal program: the system's clocks, stderr, files and a
//! tokio runtime around the core.

use std::path::Path;
use std::sync::Arc;

use crate::access::Limits;
use crate::ca;
use crate::config::{AccessConfig, Config, Error};
use crate::file_storage::FileStorage;
use crate::host::{Host, Instant, Secrets, SystemTime};
use crate::native_push::Sender;
use crate::notify::PushRequest;
use crate::server::{Daemon, REAP_INTERVAL};

/// The host layer of a normal program.
pub struct NativeHost {
    sender: Sender,
}

impl NativeHost {
    pub fn new(config: &Config) -> Result<Self, String> {
        Ok(Self {
            sender: Sender::new(config.apns.is_some())?,
        })
    }
}

impl Host for NativeHost {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn monotonic(&self) -> Instant {
        Instant::now()
    }

    fn log(&self, line: &str) {
        eprintln!("{line}");
    }

    fn deliver(&self, batch: Vec<PushRequest>) {
        self.sender.deliver(batch);
    }
}

/// The daemon `config` describes, with its secrets read from their files.
pub fn daemon(config: Config) -> Result<Daemon, String> {
    let secrets = secrets(&config)?;
    let storage = Box::new(FileStorage::new(&config.state_dir));
    let host = Arc::new(NativeHost::new(&config)?);
    Daemon::new(config, secrets, storage, host, Limits::default())
}

fn secrets(config: &Config) -> Result<Secrets, String> {
    let ca_key = std::fs::read(&config.ca_key).map_err(|e| ca::Error::Io(e).to_string())?;
    let apns_key = match &config.apns {
        Some(apns) => Some(
            std::fs::read_to_string(&apns.key_file)
                .map_err(|e| format!("apns key_file {}: {e}", apns.key_file.display()))?,
        ),
        None => None,
    };
    Ok(Secrets {
        // Not UTF-8 is not a key, and fails as one.
        ca_key: String::from_utf8_lossy(&ca_key).into_owned(),
        apns_key,
    })
}

/// The configuration in the file at `path`, checked.
pub fn config_from_file(path: &Path) -> Result<Config, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    Config::from_toml(&text).map_err(|e| match e {
        Error::Parse(e) => format!("parsing {}: {e}", path.display()),
        Error::Invalid(why) => why,
    })
}

/// The service token secret of `[access]`, from the configuration or its file.
pub fn access_secret(access: &AccessConfig) -> Result<String, String> {
    match (&access.client_secret, &access.client_secret_file) {
        (Some(s), None) => Ok(s.clone()),
        (None, Some(path)) => std::fs::read_to_string(path)
            .map(|s| s.trim().to_owned())
            .map_err(|e| format!("access client_secret_file {}: {e}", path.display())),
        _ => Err("[access] needs exactly one of client_secret and client_secret_file".into()),
    }
}

/// Check for expired windows every [`REAP_INTERVAL`] for as long as the
/// runtime lives. Needs a tokio runtime.
pub fn spawn_reaper(daemon: &Arc<Daemon>) {
    let d = daemon.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(REAP_INTERVAL);
        loop {
            tick.tick().await;
            d.reap_expired();
        }
    });
}
