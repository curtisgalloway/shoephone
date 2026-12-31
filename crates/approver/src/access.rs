// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Who may use each route, in one table. The router is built from [`ROUTES`],
//! so a route cannot exist without saying who may use it and how much it may
//! be sent.
//!
//! [`sign_in`] runs before any handler. It reads at most the route's limit,
//! checks who is asking, and only then lets the request be parsed. A request
//! it refuses changes nothing that is saved, writes no ledger line and no log
//! line, and reads no body under the daemon's lock: whoever sends it has
//! shown no credential.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, FromRequestParts, Path, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::api::{MAX_ARCHIVE_BYTES, MAX_MANIFEST_BYTES, MAX_PARAMS_BYTES};
use crate::grant::Refusal;
use crate::host::UNIX_EPOCH;
use crate::request_auth::{Keep, Scheme};
use crate::server::{Daemon, Fail, runner_refusal, unsigned_runner};
use crate::signin::{self, DEVICE_HEADER, DEVICE_SECRET_HEADER};

/// Where the page signs in. Served only with sign-in on.
pub const SIGNIN_PATHS: &str = "/api/signin/";

/// Who may use a route once sign-in is on, that is with a `[callers]` table.
/// Without one only the runner's routes take a signature, as they always
/// have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    /// Anyone: the page, enrollment and sign-in, which carry their own
    /// proof.
    Open,
    Caller,
    /// The approver's phone or web page, signed in by the phone's two headers
    /// or the page's cookie.
    Device,
    CallerOrDevice,
    CallerOrRunner,
    /// A runner, signed whether sign-in is on or not.
    Runner,
}

/// One route.
#[derive(Debug, Clone)]
pub struct Route {
    pub method: Method,
    pub path: &'static str,
    pub who: Who,
    /// The most a request's body may be. A `GET`'s is never read.
    pub body_limit: usize,
    /// Whether a signed request's nonce outlives the process.
    pub keep: Keep,
}

/// Who signed the request; a handler reads it from the request's extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// Nothing was checked.
    Nobody,
    Caller(String),
    Device(String),
    Runner(String),
}

impl Identity {
    /// The caller's verified name, when a caller signed.
    pub fn caller(&self) -> Option<&str> {
        match self {
            Identity::Caller(name) => Some(name),
            _ => None,
        }
    }
}

/// What axum allows a body that says nothing else.
const BODY_LIMIT: usize = 2 * 1024 * 1024;

/// Request body limit for the routes that are anyone's: enrollment and
/// sign-in. What they take is a code, or one key's answer, whose largest
/// part is an attestation of a few KiB with its certificates.
const OPEN_BODY_LIMIT: usize = 64 * 1024;

/// Request body limit for `trust`: the archive's base64 form plus JSON.
const fn trust_body_limit(archive: usize) -> usize {
    archive / 3 * 4 + 4 * 1024 + 4
}

const TRUST_BODY_LIMIT: usize = trust_body_limit(MAX_ARCHIVE_BYTES);

/// What a host can take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The largest trust archive, after base64 decoding.
    pub max_archive_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_archive_bytes: MAX_ARCHIVE_BYTES,
        }
    }
}

impl Route {
    /// How much of a body this route takes on a host with `limits`: the
    /// table's `body_limit`, except where it carries an archive.
    pub fn body_limit_under(&self, limits: &Limits) -> usize {
        if self.path == ARCHIVE_PATH {
            trust_body_limit(limits.max_archive_bytes)
        } else {
            self.body_limit
        }
    }
}

/// The one route that is sent an archive.
const ARCHIVE_PATH: &str = "/api/trust";

/// The refusal of an archive over the host's limit, which it names.
pub(crate) fn archive_too_large(limits: &Limits) -> Fail {
    let bytes = limits.max_archive_bytes;
    let limit = if bytes.is_multiple_of(1 << 20) {
        format!("{} MiB", bytes >> 20)
    } else {
        format!("{bytes} bytes")
    };
    Fail::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "archive_too_large",
        format!("the archive is too large: the limit is {limit}"),
    )
}

/// What stands for the server's plain reply to a body over its limit, where
/// the host's limit is one a repository may well be over.
fn over_body_limit(route: &Route, limits: &Limits) -> Option<Response> {
    (route.path == ARCHIVE_PATH && *limits != Limits::default())
        .then(|| archive_too_large(limits).into_response())
}

/// Request body limit for `apply`: a manifest of 64 KiB can double in size
/// once JSON-escaped, so leave room for that and the other fields.
const APPLY_BODY_LIMIT: usize = MAX_MANIFEST_BYTES * 2 + 16 * 1024;

/// Request body limit for `run`: one byte of parameters text can take six
/// in JSON (a control character written `\u0001`), plus the other fields.
/// So a parameters text within [`MAX_PARAMS_BYTES`] is never refused for
/// how its sender escaped it.
const RUN_BODY_LIMIT: usize = MAX_PARAMS_BYTES * 6 + 16 * 1024;

/// Request body limit for a runner's catalog upload.
const CATALOG_BODY_LIMIT: usize = 1024 * 1024;

/// Request body limit for `submit`: a diff and a manifest in JSON.
const SUBMIT_BODY_LIMIT: usize = 8 * 1024 * 1024;

/// A `GET`, whose nonce a restart may forget (see [`Keep`]).
const fn get(path: &'static str, who: Who) -> Route {
    Route {
        method: Method::GET,
        path,
        who,
        body_limit: 0,
        keep: Keep::Memory,
    }
}

/// A `POST` that may change something.
const fn post(path: &'static str, who: Who, body_limit: usize) -> Route {
    Route {
        method: Method::POST,
        path,
        who,
        body_limit,
        keep: Keep::Saved,
    }
}

pub const ROUTES: &[Route] = &[
    get("/", Who::Open),
    get("/api/status", Who::Caller),
    post("/api/request", Who::Caller, BODY_LIMIT),
    get("/api/request/{id}", Who::Caller),
    post("/api/issue", Who::Caller, BODY_LIMIT),
    post("/api/trust", Who::Caller, TRUST_BODY_LIMIT),
    post("/api/apply", Who::Caller, APPLY_BODY_LIMIT),
    post("/api/run", Who::Caller, RUN_BODY_LIMIT),
    get("/api/recipes", Who::Caller),
    get("/api/job/{id}", Who::CallerOrRunner),
    post("/api/attest", Who::Caller, BODY_LIMIT),
    get("/api/attest/{id}", Who::Caller),
    // The poll is a runner's every few seconds, and would otherwise write
    // the state each time.
    Route {
        method: Method::POST,
        path: "/api/runner/poll",
        who: Who::Runner,
        body_limit: BODY_LIMIT,
        keep: Keep::Memory,
    },
    get("/api/runner/archive/{id}", Who::Runner),
    post("/api/runner/submit", Who::Runner, SUBMIT_BODY_LIMIT),
    post("/api/runner/recipes", Who::Runner, CATALOG_BODY_LIMIT),
    post("/api/runner/refuse", Who::Runner, BODY_LIMIT),
    post("/api/runner/claim", Who::Runner, BODY_LIMIT),
    post("/api/runner/finish", Who::Runner, BODY_LIMIT),
    post("/api/kill", Who::CallerOrDevice, BODY_LIMIT),
    get("/api/pending", Who::Device),
    post("/api/approve/start", Who::Device, BODY_LIMIT),
    post("/api/approve/finish", Who::Device, BODY_LIMIT),
    post("/api/decline", Who::CallerOrDevice, BODY_LIMIT),
    post("/api/enroll/start", Who::Open, OPEN_BODY_LIMIT),
    post("/api/enroll/finish", Who::Open, OPEN_BODY_LIMIT),
    // Registered only with sign-in on, and held to the page's own origin.
    post("/api/signin/start", Who::Open, OPEN_BODY_LIMIT),
    post("/api/signin/finish", Who::Open, OPEN_BODY_LIMIT),
    post("/api/push/register", Who::Device, BODY_LIMIT),
    post("/api/push/activity", Who::Device, BODY_LIMIT),
    get("/api/ledger", Who::Device),
    // The test hook stands in for the approver, so it is held to what the
    // approver's routes are.
    #[cfg(feature = "test-hooks")]
    post("/api/test/approve", Who::Device, BODY_LIMIT),
    #[cfg(feature = "test-hooks")]
    post("/api/test/approve_job", Who::Device, BODY_LIMIT),
];

/// The middleware on every route: who signed `request`, if the route and the
/// configuration ask, left in its extensions as an [`Identity`].
pub(crate) async fn sign_in(
    State((daemon, route)): State<(Arc<Daemon>, &'static Route)>,
    request: Request,
    next: Next,
) -> Response {
    match identify(&daemon, route, request).await {
        Ok(request) => next.run(request).await,
        Err(refused) => refused,
    }
}

/// The kinds of signer a request is checked as.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signs {
    Caller,
    Runner,
}

/// What a request's headers claim; nothing in it is verified.
struct Claim {
    name: String,
    signature: String,
    nonce: String,
    timestamp: u64,
}

fn claim(scheme: &Scheme, headers: &HeaderMap) -> Option<Claim> {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    Some(Claim {
        name: get(scheme.name_header)?.to_owned(),
        signature: get(scheme.signature_header)?.to_owned(),
        nonce: get(scheme.nonce_header)?.to_owned(),
        timestamp: get(scheme.timestamp_header)?.parse().ok()?,
    })
}

/// The runner routes whose signature names the job the body does. The poll
/// and the catalog upload are signed for no job, whatever their bodies hold.
const JOB_IN_BODY: &[&str] = &[
    "/api/runner/submit",
    "/api/runner/refuse",
    "/api/runner/claim",
    "/api/runner/finish",
];

/// The `id` a runner request body names, read before the signature is
/// checked only so the signed message can be rebuilt. Nothing else in the
/// body is looked at until the signature holds.
fn body_id(body: &[u8]) -> Option<u64> {
    #[derive(serde::Deserialize)]
    struct Peek {
        id: Option<u64>,
    }
    serde_json::from_slice::<Peek>(body).ok().and_then(|p| p.id)
}

fn unsigned(signs: Signs) -> Fail {
    match signs {
        Signs::Runner => unsigned_runner(),
        Signs::Caller => Fail::new(
            StatusCode::UNAUTHORIZED,
            "unsigned",
            "this daemon takes only signed requests; this one lacks a caller signature, timestamp or nonce",
        ),
    }
}

fn unknown(signs: Signs) -> Fail {
    match signs {
        Signs::Runner => runner_refusal(Refusal::WrongRunner),
        Signs::Caller => Fail::new(
            StatusCode::UNAUTHORIZED,
            "wrong_caller",
            "the request is not signed by a caller this daemon knows",
        ),
    }
}

fn replayed(signs: Signs) -> Fail {
    match signs {
        Signs::Runner => runner_refusal(Refusal::StaleSignature),
        Signs::Caller => Fail::new(
            StatusCode::UNAUTHORIZED,
            "stale_signature",
            "the request is stale or was replayed",
        ),
    }
}

fn carries_caller_headers(headers: &HeaderMap) -> bool {
    let caller = &crate::request_auth::CALLER;
    [
        caller.name_header,
        caller.signature_header,
        caller.nonce_header,
        caller.timestamp_header,
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
}

/// The device a request is from: by the phone's headers if it carries
/// either, else by the page's cookie. A wrong one is refused, not passed
/// over.
fn device(daemon: &Daemon, route: &Route, headers: &HeaderMap) -> Result<Identity, Fail> {
    let get = |name: &str| headers.get(name).map(|v| v.to_str().unwrap_or_default());
    let (id, secret) = (get(DEVICE_HEADER), get(DEVICE_SECRET_HEADER));
    if id.is_some() || secret.is_some() {
        return daemon.device_by_headers(id, secret).map(Identity::Device);
    }
    let secure = daemon.secure_cookie();
    let cookie = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| signin::cookie_in(v, secure));
    match cookie {
        Some(cookie) => {
            daemon.same_site(&route.method, headers)?;
            daemon.device_by_cookie(cookie).map(Identity::Device)
        }
        None => Err(nothing_sent(route.who)),
    }
}

/// What a route says, with sign-in on, to a request that carries no name,
/// device or cookie at all.
fn nothing_sent(who: Who) -> Fail {
    match who {
        Who::Device => Fail::new(
            StatusCode::UNAUTHORIZED,
            "signin_required",
            "sign in to use this",
        ),
        Who::Runner => unsigned(Signs::Runner),
        _ => unsigned(Signs::Caller),
    }
}

/// Whether `path` is one the table's `route` serves.
fn serves(route: &str, path: &str) -> bool {
    let (mut route, mut path) = (route.split('/'), path.split('/'));
    loop {
        match (route.next(), path.next()) {
            (None, None) => return true,
            (Some(r), Some(p)) if r.starts_with('{') && !p.is_empty() => {}
            (Some(r), Some(p)) if r == p => {}
            _ => return false,
        }
    }
}

/// Whether any header a signer or a signed-in approver sends is there.
fn sends_credentials(headers: &HeaderMap) -> bool {
    let runner = &crate::request_auth::RUNNER;
    carries_caller_headers(headers)
        || [
            runner.name_header,
            runner.signature_header,
            runner.nonce_header,
            runner.timestamp_header,
            DEVICE_HEADER,
            DEVICE_SECRET_HEADER,
            header::COOKIE.as_str(),
        ]
        .iter()
        .any(|name| headers.contains_key(*name))
}

/// The reply to a request that can be turned away from the table alone, for
/// a server that has to pay to wake the daemon (the Worker): no such path,
/// no such method on it, a route that asks who is there and a request that
/// says nothing, or a body declared larger than its route takes. It is the
/// reply the router gives with sign-in on, and this must only be used with
/// sign-in on. The one exception: the 413 for a declared length comes here
/// before any credential is checked, where the router says 401 to one that
/// does not hold. `None` passes the request on; nothing is verified here and
/// nothing is added to the request.
pub fn turned_away(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    limits: &Limits,
) -> Option<Response> {
    let mut routes = ROUTES.iter().filter(|r| serves(r.path, path)).peekable();
    if routes.peek().is_none() {
        return Some(StatusCode::NOT_FOUND.into_response());
    }
    let asked = if *method == Method::HEAD {
        &Method::GET
    } else {
        method
    };
    let allow = |r: &Route| {
        if r.method == Method::GET {
            "GET,HEAD"
        } else {
            "POST"
        }
    };
    let allowed: Vec<&str> = routes.clone().map(allow).collect();
    let Some(route) = routes.find(|r| r.method == *asked) else {
        let allow = [(header::ALLOW, allowed.join(","))];
        return Some((StatusCode::METHOD_NOT_ALLOWED, allow).into_response());
    };
    if route.who != Who::Open && !sends_credentials(headers) {
        return Some(nothing_sent(route.who).into_response());
    }
    // The sign-in paths judge where a request came from first, which takes
    // the daemon.
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if route.method == Method::POST
        && !route.path.starts_with(SIGNIN_PATHS)
        && declared.is_some_and(|n| n > route.body_limit_under(limits) as u64)
    {
        if let Some(reply) = over_body_limit(route, limits) {
            return Some(reply);
        }
        // As axum words it when the limit is met while reading.
        return Some(
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                "Failed to buffer the request body: length limit exceeded",
            )
                .into_response(),
        );
    }
    None
}

/// `request` with its [`Identity`], or the reply that refuses it.
#[allow(clippy::result_large_err)] // the error is the reply itself
async fn identify(
    daemon: &Daemon,
    route: &Route,
    mut request: Request,
) -> Result<Request, Response> {
    let on = daemon.signs_callers();
    if on && route.path.starts_with(SIGNIN_PATHS) {
        daemon
            .same_site(&route.method, request.headers())
            .map_err(IntoResponse::into_response)?;
    }
    if on && matches!(route.who, Who::Device | Who::CallerOrDevice) {
        let by_caller = carries_caller_headers(request.headers());
        match (route.who, by_caller) {
            (Who::CallerOrDevice, true) => {}
            (Who::Device, true) => return Err(unknown(Signs::Caller).into_response()),
            _ => {
                let identity = device(daemon, route, request.headers())
                    .map_err(IntoResponse::into_response)?;
                request.extensions_mut().insert(identity);
                return Ok(request);
            }
        }
    }
    let signs = match route.who {
        Who::Runner => Some(Signs::Runner),
        _ if !on => None,
        Who::Open => None,
        // With sign-in on, a Device request has been dealt with above.
        Who::Device | Who::Caller | Who::CallerOrDevice => Some(Signs::Caller),
        Who::CallerOrRunner
            if request
                .headers()
                .contains_key(crate::request_auth::RUNNER.name_header) =>
        {
            Some(Signs::Runner)
        }
        Who::CallerOrRunner => Some(Signs::Caller),
    };
    let Some(signs) = signs else {
        request.extensions_mut().insert(Identity::Nobody);
        return Ok(request);
    };
    let refuse = |fail: Fail| fail.into_response();
    let keys = daemon
        .signer_keys(signs)
        .ok_or_else(|| refuse(unsigned(signs)))?;
    let scheme = keys.scheme();
    let (mut parts, body) = request.into_parts();
    let claimed = claim(scheme, &parts.headers);
    // With sign-in on, what cannot be a signer's request is refused before
    // any of its body is read.
    if on {
        match &claimed {
            None => return Err(refuse(unsigned(signs))),
            Some(c) if !keys.knows(&c.name) => return Err(refuse(unknown(signs))),
            Some(_) => {}
        }
    }
    // A caller signs the path it sent, so its handler reads the id, once the
    // signature holds.
    let id = if signs == Signs::Runner && route.path.contains("{id}") {
        match Path::<u64>::from_request_parts(&mut parts, &()).await {
            Ok(Path(id)) => Some(id),
            Err(rejected) if !on => return Err(rejected.into_response()),
            Err(_) => return Err(refuse(unsigned(signs))),
        }
    } else {
        None
    };
    // Only a `POST` is sent a body; a `GET`'s signature is over an empty one.
    let (body, signed) = if route.method == Method::POST {
        let bytes = Bytes::from_request(Request::from_parts(parts.clone(), body), &())
            .await
            .map_err(|rejected| {
                let ours = (rejected.status() == StatusCode::PAYLOAD_TOO_LARGE)
                    .then(|| over_body_limit(route, daemon.limits()))
                    .flatten();
                ours.unwrap_or_else(|| rejected.into_response())
            })?;
        (Body::from(bytes.clone()), bytes)
    } else {
        (body, Bytes::new())
    };
    let c = claimed.ok_or_else(|| refuse(unsigned(signs)))?;
    // A runner signs the route's own path, and the job it names; a caller
    // signs what it sent.
    let (method, path, job) = match signs {
        Signs::Runner => {
            let path = match id {
                Some(id) => route.path.replace("{id}", &id.to_string()),
                None => route.path.to_owned(),
            };
            let named = || {
                JOB_IN_BODY
                    .contains(&route.path)
                    .then(|| body_id(&signed))
                    .flatten()
            };
            (route.method.as_str(), path, id.or_else(named))
        }
        Signs::Caller => (parts.method.as_str(), parts.uri.path().to_owned(), None),
    };
    let now = daemon.now();
    let parts_signed = (
        method,
        path.as_str(),
        &signed[..],
        job,
        c.timestamp,
        c.nonce.as_str(),
    );
    keys.check(now, &c.name, &c.signature, parts_signed)
        .map_err(|r| match (signs, r) {
            (Signs::Runner, r) => refuse(runner_refusal(r)),
            (Signs::Caller, Refusal::StaleSignature) => {
                let daemons = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                refuse(
                    Fail::new(
                        StatusCode::UNAUTHORIZED,
                        "clock_skew",
                        "the daemon's clock and the request's time differ by too much",
                    )
                    .at_time(daemons),
                )
            }
            (Signs::Caller, _) => refuse(unknown(signs)),
        })?;
    daemon
        .record_nonce(signs, &c.name, &c.nonce, route.keep)
        .map_err(refuse)?
        .map_err(|_| refuse(replayed(signs)))?;
    let identity = match signs {
        Signs::Caller => Identity::Caller(c.name),
        Signs::Runner => Identity::Runner(c.name),
    };
    let mut request = Request::from_parts(parts, body);
    request.extensions_mut().insert(identity);
    Ok(request)
}
