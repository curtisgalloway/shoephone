// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephoned remote`: the administration verbs, asked of a daemon that
//! serves them (the Worker) instead of done to local files. The token that
//! proves the right to ask is read from standard input or a private file,
//! and is never printed.

use std::fs;
use std::io::{IsTerminal as _, Read as _};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use shoephone_approver::admin::Url;
use ureq::Agent;

use crate::client::{Error, agent_builder, decode};
use crate::exit::Status;

/// As the CLI's client has it.
const TIMEOUT: Duration = Duration::from_secs(15);

/// More than any token.
const TOKEN_LIMIT: u64 = 4096;

/// Why nothing was asked, and the exit status that says so.
pub type Refused = (Status, String);

/// `daemon` as the base address of one: https, or http to this machine, with
/// nothing after the host and port.
pub fn daemon_url(daemon: &str) -> Result<Url, Refused> {
    // Not quoted back: it may hold a password.
    let refuse = |why: &str| Err((Status::Usage, format!("--daemon {why}")));
    let Ok(url) = Url::parse(daemon) else {
        return refuse("is not a URL");
    };
    let local = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if !(url.scheme() == "https" || (url.scheme() == "http" && local)) {
        return refuse("must be an https:// URL (plain http:// only to this machine)");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return refuse("takes no user name or password");
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return refuse("is the daemon's address alone: no path, query or fragment");
    }
    Ok(url)
}

fn token_from(read: impl std::io::Read) -> Result<String, Refused> {
    let refuse = |why: &str| Err((Status::Precondition, why.to_owned()));
    let mut text = String::new();
    if read.take(TOKEN_LIMIT).read_to_string(&mut text).is_err() {
        return refuse("the token cannot be read as text");
    }
    let token = text.trim();
    if token.is_empty() {
        return refuse("the token is empty");
    }
    // Checked here so that no error from below can quote it.
    if !token.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return refuse("the token has characters that no header can carry");
    }
    Ok(token.to_owned())
}

/// The token in `file`, which only its owner may read, or else on standard
/// input, which may not be a terminal.
pub fn read_token(file: Option<&Path>) -> Result<String, Refused> {
    let Some(path) = file else {
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            return Err((
                Status::Usage,
                "the administration token is read from standard input: pipe it in, or use \
                 --token-file <file>"
                    .to_owned(),
            ));
        }
        return token_from(stdin.lock());
    };
    let failed = |e: std::io::Error| (Status::Precondition, format!("{}: {e}", path.display()));
    let file = fs::File::open(path).map_err(failed)?;
    if file.metadata().map_err(failed)?.permissions().mode() & 0o077 != 0 {
        return Err((
            Status::Precondition,
            format!(
                "{} can be read by others: chmod 600 it first",
                path.display()
            ),
        ));
    }
    token_from(file)
}

pub struct Remote {
    agent: Agent,
    url: Url,
    token: String,
}

impl Remote {
    pub fn new(url: Url, token: String) -> Self {
        // A redirect is an answer, and a refusal: the token goes where the
        // operator said and nowhere else.
        let config = agent_builder(TIMEOUT)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .build();
        Self {
            agent: config.into(),
            url,
            token,
        }
    }

    /// The daemon's address without the closing slash.
    pub fn base(&self) -> &str {
        self.url.as_str().trim_end_matches('/')
    }

    /// Whether `origin` is this daemon's.
    pub fn is_origin(&self, origin: &str) -> bool {
        Url::parse(origin).is_ok_and(|o| o.origin() == self.url.origin())
    }

    /// `POST /api/admin/<verb>`.
    pub fn call<T: DeserializeOwned>(&self, verb: &str, body: &impl Serialize) -> Result<T, Error> {
        let reply = self
            .agent
            .post(format!("{}/api/admin/{verb}", self.base()))
            .header("authorization", format!("Bearer {}", self.token))
            .send_json(body)
            .map_err(Error::from)
            .and_then(decode);
        reply.map_err(|e| self.without_token(e))
    }

    /// `error` with the token taken out of anything a server sent back.
    fn without_token(&self, error: Error) -> Error {
        let clean = |text: String| text.replace(&self.token, "***");
        match error {
            Error::Unreachable(e) => Error::Unreachable(clean(e)),
            Error::Ambiguous(e) => Error::Ambiguous(clean(e)),
            Error::Protocol(e) => Error::Protocol(clean(e)),
            Error::Daemon { http, mut reply } => {
                reply.code = clean(reply.code);
                reply.error = clean(reply.error);
                Error::Daemon { http, reply }
            }
        }
    }
}
