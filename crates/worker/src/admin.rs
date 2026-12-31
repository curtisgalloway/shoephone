// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Administration over the network: what the console verbs of the normal
//! program do, for whoever holds the `ADMIN_TOKEN` secret. The core's table
//! of routes names none of these paths.
//!
//! The outer Worker checks the token ([`front`]) before the object is woken.
//! The object checks nothing again: it is reachable only through the outer
//! Worker.

use axum::body::{Body, to_bytes};
use http::Method;
use serde::Serialize;
use serde::de::DeserializeOwned;
use shoephone_approver::admin;
use shoephone_approver::host::Host;
use shoephone_approver::storage::Storage;
use worker::{Env, Response, Result, console_log};

use crate::{Open, Shoephone, Unready, config, not_configured, refuse, storage_failed};

/// More than any of these requests needs.
const BODY_LIMIT: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Enroll,
    Devices,
    Forget,
    Untrust,
}

pub fn verb(path: &str) -> Option<Verb> {
    match path.strip_prefix("/api/admin/")? {
        "enroll" => Some(Verb::Enroll),
        "devices" => Some(Verb::Devices),
        "forget" => Some(Verb::Forget),
        "untrust" => Some(Verb::Untrust),
        _ => None,
    }
}

/// What the outer Worker answers to an administration path itself, or `None`
/// to pass the request on. With no `ADMIN_TOKEN` these paths are no different
/// from any other the daemon does not have. A wrong token changes, logs and
/// wakes nothing.
pub fn front(
    env: &Env,
    method: &Method,
    path: &str,
    headers: &http::HeaderMap,
) -> Option<Result<Response>> {
    let verb = verb(path)?;
    let token = match config::admin_token(|name| env.secret(name).ok().map(|s| s.to_string())) {
        Ok(Some(token)) => token,
        Ok(None) => {
            return shoephone_approver::access::turned_away(method, path, headers, &crate::LIMITS)
                .map(TryInto::try_into);
        }
        Err(name) => {
            console_log!("shoephoned: the Worker secret {name} is missing or unusable");
            return Some(not_configured());
        }
    };
    let given = headers.get(http::header::AUTHORIZATION);
    if !config::bearer_matches(&token, given.and_then(|v| v.to_str().ok())) {
        return Some(refuse(
            401,
            "bad_admin_token",
            "the administration token is missing or wrong",
        ));
    }
    if *method == Method::POST || (verb == Verb::Devices && *method == Method::GET) {
        return None;
    }
    Some(Response::empty().map(|r| r.with_status(405)))
}

/// The request's body, or the reply that says what is wrong with it. An empty
/// one is an empty object.
fn read<T: DeserializeOwned>(body: &[u8]) -> std::result::Result<T, Result<Response>> {
    let body = if body.is_empty() { b"{}" } else { body };
    serde_json::from_slice(body)
        .map_err(|_| refuse(400, "bad_request", "the request does not parse"))
}

fn json<T: Serialize>(reply: &T) -> std::result::Result<Vec<u8>, String> {
    serde_json::to_vec(reply).map_err(|e| e.to_string())
}

/// What a verb wrote, and whether it changed anything.
type Done = std::result::Result<(Vec<u8>, bool), String>;

/// `verb` on the storage of `open`, as one call of its transaction.
fn run(open: &Open, verb: Verb, body: &[u8]) -> std::result::Result<Done, Result<Response>> {
    let storage = &open.storage;
    let config = open.daemon.config();
    let now = open.host.now();
    Ok(match verb {
        Verb::Enroll => {
            let request: admin::EnrollRequest = read(body)?;
            let sign_in = config.callers.is_some();
            admin::enroll(storage, &request.name, sign_in, &config.rp_origin, now).and_then(|r| {
                let changed = matches!(r, admin::Enrollment::Opened { .. });
                Ok((json(&r)?, changed))
            })
        }
        Verb::Devices => {
            let request: admin::DevicesRequest = read(body)?;
            admin::devices(storage, request.export_keys).and_then(|r| Ok((json(&r)?, false)))
        }
        Verb::Forget => {
            let request: admin::ForgetRequest = read(body)?;
            admin::forget(storage, &request.target, now).and_then(|r| Ok((json(&r)?, r.changed())))
        }
        Verb::Untrust => {
            let request: admin::UntrustRequest = read(body)?;
            admin::untrust(storage, &request.project, now)
                .and_then(|r| Ok((json(&r)?, r.record.is_some())))
        }
    })
}

impl Shoephone {
    /// One transaction, then a new daemon in place of the one that held what
    /// was there before, so that the very next request sees the change.
    pub(crate) async fn administer(
        &self,
        verb: Verb,
        request: http::Request<Body>,
    ) -> Result<Response> {
        let Ok(body) = to_bytes(request.into_body(), BODY_LIMIT).await else {
            return refuse(413, "bad_request", "the request is too large");
        };
        // No await from here to the end of the transaction.
        let open = match self.open() {
            Ok(open) => open,
            Err(Unready::NotConfigured) => return not_configured(),
            Err(Unready::Storage) => return storage_failed(),
        };
        // A daemon this call started may hold what came due while nothing ran,
        // and a change retires it: send that first.
        if let Err(why) = open.daemon.tick() {
            console_log!("shoephoned: {why}");
        }
        if open.storage.broken() {
            self.retire();
            return storage_failed();
        }
        let mut done: Done = Err("the storage did not run the call".to_owned());
        let mut refused = None;
        let kept = open.storage.atomic(&mut || match run(&open, verb, &body) {
            Ok(Ok(out)) => {
                done = Ok(out);
                Ok(())
            }
            Ok(Err(why)) => Err(why),
            Err(reply) => {
                refused = Some(reply);
                Ok(())
            }
        });
        if let Some(reply) = refused {
            return reply;
        }
        let (reply, changed) = match kept.and(done) {
            Ok(done) => done,
            Err(why) => {
                console_log!("shoephoned: administration: {why}");
                self.retire();
                return storage_failed();
            }
        };
        // The change is kept whatever becomes of this: what waits to be
        // announced stays queued, and the next call starts a daemon.
        let open = if changed {
            self.retire();
            self.open().ok().inspect(|open| {
                if let Err(why) = open.daemon.tick() {
                    console_log!("shoephoned: {why}");
                }
            })
        } else {
            Some(open)
        };
        match open {
            Some(open) if !open.storage.broken() => self.schedule(&open).await,
            _ => self.retire(),
        }
        let mut response = Response::from_bytes(reply)?;
        response
            .headers_mut()
            .set("content-type", "application/json")?;
        Ok(response)
    }
}
