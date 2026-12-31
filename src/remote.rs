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
use shoephone_approver::admin::{
    self, DeviceLine, Devices, DevicesRequest, Enrollment, Exported, Forgotten, Untrusted, Url,
};
use shoephone_approver::store::TrustRecord;
use shoephone_approver::text::printable;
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
    // The argument is never quoted back: it may be the token, given where its
    // file was meant.
    let failed = |e: std::io::Error| {
        let why = format!("the file given to --token-file cannot be opened: {e}");
        (Status::Precondition, why)
    };
    let file = fs::File::open(path).map_err(failed)?;
    if file.metadata().map_err(failed)?.permissions().mode() & 0o077 != 0 {
        return Err((
            Status::Precondition,
            "the file given to --token-file can be read by others: chmod 600 it first".to_owned(),
        ));
    }
    token_from(file)
}

/// Makes a string from a server fit to print.
type Clean<'a> = &'a dyn Fn(&str) -> String;

/// A reply as the rest of the program may have it. Every string in it is
/// made clean here, or the reply is refused: the daemon that was asked may be
/// one under someone else's control, and the console's printing, which is
/// shared, trusts what it is given.
pub trait TakenIn: Sized {
    fn taken_in(self, clean: Clean) -> Result<Self, &'static str>;
}

impl TakenIn for Enrollment {
    fn taken_in(self, clean: Clean) -> Result<Self, &'static str> {
        Ok(match self {
            Enrollment::Taken { handle } => {
                if !is_handle(&handle) {
                    return Err(NOT_A_HANDLE);
                }
                Enrollment::Taken { handle }
            }
            // Both go into the text of the QR code, where a character
            // replaced would be a different code or address: refused.
            Enrollment::Opened {
                code,
                rp_origin,
                minutes,
            } => {
                if !admin::is_long_code(&code) {
                    return Err("that is not an enrollment code");
                }
                if clean(&rp_origin) != rp_origin || !is_plain_origin(&rp_origin) {
                    return Err("its rp_origin is not a web address alone");
                }
                Enrollment::Opened {
                    code,
                    rp_origin,
                    minutes,
                }
            }
        })
    }
}

/// An http or https address with nothing that could add to the QR code's
/// text.
fn is_plain_origin(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_graphic() && !b"&?#@".contains(&b))
        && Url::parse(text).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.path() == "/")
}

const NOT_A_HANDLE: &str = "that is not a device's handle";

/// Whether `text` is a handle as `Device::handle` makes one: eight
/// characters of lowercase hex.
fn is_handle(text: &str) -> bool {
    text.len() == 8 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `text` names an exported table: a handle, or one with the `-2`,
/// `-3` and so on that keeps two alike apart.
fn is_table_name(text: &str) -> bool {
    match text.split_once('-') {
        None => is_handle(text),
        Some((handle, n)) => {
            is_handle(handle)
                && n.parse::<u32>()
                    .is_ok_and(|parsed| parsed > 1 && parsed.to_string() == n)
        }
    }
}

fn all_cleaned(lines: Vec<DeviceLine>, clean: Clean) -> Result<Vec<DeviceLine>, &'static str> {
    lines
        .into_iter()
        .map(|line| {
            if !is_handle(&line.handle) {
                return Err(NOT_A_HANDLE);
            }
            Ok(DeviceLine {
                name: clean(&line.name),
                ..line
            })
        })
        .collect()
}

impl TakenIn for Devices {
    fn taken_in(self, clean: Clean) -> Result<Self, &'static str> {
        let exported = match self.exported {
            None => None,
            Some(Exported { tables, skipped }) => {
                // These are piped into a runner's configuration.
                if clean(&tables.replace('\n', " ")) != tables.replace('\n', " ")
                    || !are_approver_tables(&tables)
                {
                    return Err("its export is not [approvers] tables and nothing else");
                }
                if !skipped.iter().all(|h| is_handle(h)) {
                    return Err(NOT_A_HANDLE);
                }
                Some(Exported { tables, skipped })
            }
        };
        Ok(Devices {
            devices: all_cleaned(self.devices, clean)?,
            exported,
        })
    }
}

/// Whether `text` is `[approvers.<handle>]` tables, each with a
/// `credential_id` and a `public_key`, comments, and nothing else. Line by
/// line, so that no other way of writing TOML can mean something different
/// once the text is added to a file.
fn are_approver_tables(text: &str) -> bool {
    let word = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let line = |line: &str| {
        let header = line
            .strip_prefix("[approvers.")
            .and_then(|rest| rest.strip_suffix(']'));
        let value = ["credential_id = \"", "public_key = \""]
            .iter()
            .find_map(|key| line.strip_prefix(key)?.strip_suffix('"'));
        line.is_empty()
            || (line.starts_with('#') && line.bytes().all(|b| (b' '..=b'~').contains(&b)))
            || header.map_or_else(|| value.is_some_and(word), is_table_name)
    };
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return false;
    };
    text.split('\n').all(line)
        && table.iter().all(|(name, approvers)| {
            name == "approvers"
                && approvers.as_table().is_some_and(|all| {
                    all.values().all(|one| {
                        one.as_table().is_some_and(|one| {
                            one.contains_key("credential_id") && one.contains_key("public_key")
                        })
                    })
                })
        })
}

impl TakenIn for Forgotten {
    fn taken_in(self, clean: Clean) -> Result<Self, &'static str> {
        Ok(match self {
            Forgotten::Removed { name, remaining } => Forgotten::Removed {
                name: clean(&name),
                remaining,
            },
            Forgotten::Ambiguous { matches } => Forgotten::Ambiguous {
                matches: all_cleaned(matches, clean)?,
            },
            Forgotten::NoMatch { devices } => Forgotten::NoMatch {
                devices: all_cleaned(devices, clean)?,
            },
            Forgotten::Vanished => Forgotten::Vanished,
        })
    }
}

impl TakenIn for Untrusted {
    fn taken_in(self, clean: Clean) -> Result<Self, &'static str> {
        let record = self.record.map(|r| TrustRecord {
            project: clean(&r.project),
            digest: clean(&r.digest),
            schema: clean(&r.schema),
            ..r
        });
        Ok(Untrusted { record })
    }
}

fn refused(why: &str) -> Error {
    Error::Protocol(format!("the daemon's reply was refused: {why}"))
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
        let mut config = agent_builder(TIMEOUT)
            .max_redirects(0)
            .max_redirects_will_error(false);
        // Plain http is only ever this machine, and a proxy from the
        // environment would be sent the token in the clear.
        if url.scheme() == "http" {
            config = config.proxy(None);
        }
        Self {
            agent: config.build().into(),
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
    /// The devices, with the export if and only if it was asked for. What the
    /// operator pipes into a runner's configuration must never be the
    /// listing, whose text is the daemon's.
    pub fn devices(&self, export_keys: bool) -> Result<Devices, Error> {
        let reply: Devices = self.call("devices", &DevicesRequest { export_keys })?;
        if reply.exported.is_some() != export_keys {
            return Err(refused(if export_keys {
                "it has no export, which was asked for"
            } else {
                "it has an export, which was not asked for"
            }));
        }
        Ok(reply)
    }

    /// `POST /api/admin/<verb>`.
    pub fn call<T: DeserializeOwned + TakenIn>(
        &self,
        verb: &str,
        body: &impl Serialize,
    ) -> Result<T, Error> {
        let reply = self
            .agent
            .post(format!("{}/api/admin/{verb}", self.base()))
            .header("authorization", format!("Bearer {}", self.token))
            .send_json(body)
            .map_err(Error::from)
            .and_then(decode);
        reply
            .and_then(|reply: T| reply.taken_in(&|text| self.clean(text)).map_err(refused))
            .map_err(|e| self.without_token(e))
    }

    /// `text` from a server as it may go on the operator's terminal: without
    /// the token, and without anything that moves the cursor or hides what
    /// is beside it.
    fn clean(&self, text: &str) -> String {
        printable(&text.replace(&self.token, "***"))
    }

    /// `error` with anything a server sent back in it made [`Self::clean`].
    fn without_token(&self, error: Error) -> Error {
        let clean = |text: String| self.clean(&text);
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
