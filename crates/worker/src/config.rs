// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The Worker's configuration and secrets. The build (`build.rs`), the
//! running Worker and the tests use this one file.

use std::path::{Path, PathBuf};

use shoephone_approver::ca::UserCa;
use shoephone_approver::config::{Config, Error};
use shoephone_approver::host::Secrets;
use shoephone_approver::notify::Apns;

/// What stands where the core's configuration asks for a file. The Worker
/// opens none.
const NO_FILE: &str = "/nonexistent";

/// The configuration in `text`, held to the core's checks and to what a
/// Worker cannot have. No refusal quotes a line or a value of the text.
pub fn worker_config(text: &str) -> Result<Config, String> {
    let mut table: toml::Table = toml::from_str(text).map_err(|e| {
        let at = e.span().map_or(0, |span| span.start);
        let line = 1 + text.get(..at).map_or(0, |s| s.matches('\n').count());
        format!("the configuration does not parse at line {line}")
    })?;
    for (key, instead) in [
        ("listen", "a Worker has no listening address"),
        (
            "state_dir",
            "a Worker keeps its state in its Durable Object",
        ),
        ("ca_key", "set the Worker secret CA_KEY instead"),
        ("access", "a Worker takes no [access] table"),
    ] {
        if table.contains_key(key) {
            return Err(format!("remove {key}: {instead}"));
        }
    }
    let inner = |table: &toml::Table, of: &str, key: &str| {
        table
            .get(of)
            .and_then(|v| v.as_table())
            .is_some_and(|t| t.contains_key(key))
    };
    if inner(&table, "apns", "key_file") {
        return Err("remove apns.key_file: set the Worker secret APNS_KEY instead".into());
    }
    if inner(&table, "notify", "token") {
        return Err("remove notify.token: set the Worker secret NTFY_TOKEN instead".into());
    }
    table.insert("state_dir".into(), NO_FILE.into());
    table.insert("ca_key".into(), NO_FILE.into());
    if let Some(apns) = table.get_mut("apns").and_then(|v| v.as_table_mut()) {
        apns.insert("key_file".into(), NO_FILE.into());
    }
    let text = toml::to_string(&table).map_err(|e| e.to_string())?;
    let config = Config::from_toml(&text).map_err(|e| match e {
        Error::Parse(e) => unquoted(e.message()),
        Error::Invalid(why) => why,
    })?;
    if config.callers.as_ref().is_none_or(|c| c.is_empty()) {
        return Err("a Worker needs a [callers] table with at least one caller".into());
    }
    if !config.rp_origin.starts_with("https://") {
        return Err("rp_origin must be https".into());
    }
    Ok(config)
}

/// `message` without what it quotes from the file.
fn unquoted(message: &str) -> String {
    message
        .split('"')
        .enumerate()
        .map(|(i, part)| if i % 2 == 0 { part } else { "..." })
        .collect::<Vec<_>>()
        .join("\"")
}

/// `path` with its links resolved, refused if that is inside `repository`: a
/// configuration names hosts and people, and the repository is public.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))] // for build.rs
pub fn outside_repository(path: &Path, repository: &Path) -> Result<PathBuf, String> {
    let resolve = |p: &Path| {
        p.canonicalize()
            .map_err(|e| format!("{}: {e}", p.display()))
    };
    let (path, repository) = (resolve(path)?, resolve(repository)?);
    if path.starts_with(&repository) {
        return Err(format!(
            "{} is inside the repository; keep the configuration outside it",
            path.display()
        ));
    }
    Ok(path)
}

/// Whether the secrets in `now` pass, by `check`, which is not asked again
/// while they are the ones that passed last. They are compared, not only
/// remembered for the life of the isolate: a change of bindings alone may
/// leave an isolate running
/// (<https://developers.cloudflare.com/workers/runtime-apis/bindings/#making-changes-to-bindings>).
/// A refusal is not remembered.
#[cfg_attr(feature = "test-hooks", allow(dead_code))]
pub fn passed(
    last: &mut Option<Vec<Option<String>>>,
    now: Vec<Option<String>>,
    check: impl FnOnce() -> bool,
) -> bool {
    if last.as_ref() == Some(&now) {
        return true;
    }
    let ok = check();
    *last = ok.then_some(now);
    ok
}

/// The secrets `config` needs, from `get`. The NTFY token goes where the
/// configuration keeps it. The error is the name of the secret that is
/// missing or unusable, and nothing of its value.
pub fn secrets(
    config: &mut Config,
    get: impl Fn(&str) -> Option<String>,
) -> Result<Secrets, &'static str> {
    let ca_key = get("CA_KEY").ok_or("CA_KEY")?;
    UserCa::from_openssh(ca_key.as_bytes()).map_err(|_| "CA_KEY")?;
    let apns_key = match &config.apns {
        Some(apns) => {
            let pem = get("APNS_KEY").ok_or("APNS_KEY")?;
            Apns::new(apns.clone(), &pem).map_err(|_| "APNS_KEY")?;
            Some(pem)
        }
        None => None,
    };
    if let Some(notify) = &mut config.notify
        && let Some(token) = get("NTFY_TOKEN")
    {
        // A header's value, so a newline that came with a pipe is dropped.
        let token = token.trim();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("NTFY_TOKEN");
        }
        notify.token = Some(token.to_owned());
    }
    Ok(Secrets { ca_key, apns_key })
}
