// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The daemon as a Cloudflare Worker: one Durable Object holds it, its SQLite
//! database holds what outlives it, and an alarm stands where the normal
//! program has a timer. The rules, the routes and the page are the core's.
#![cfg(target_arch = "wasm32")]

// A test build takes its configuration from the test.
mod admin;
#[cfg_attr(feature = "test-hooks", allow(dead_code))]
mod config;
#[cfg(feature = "test-hooks")]
mod hooks;
mod host;
mod parts;
mod push;
mod storage;
#[cfg(feature = "test-hooks")]
#[path = "../../../tests/common/storage_cases.rs"]
mod storage_cases;

use std::cell::RefCell;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use shoephone_approver::access::Limits;
use shoephone_approver::api::ErrorReply;
#[cfg(not(feature = "test-hooks"))]
use shoephone_approver::config::Config;
#[cfg(not(feature = "test-hooks"))]
use shoephone_approver::host::Secrets;
use shoephone_approver::host::{SystemTime, UNIX_EPOCH};
use shoephone_approver::server::Daemon;
use shoephone_approver::storage::Storage;
use tower::ServiceExt;
use worker::*;

use crate::host::WorkerHost;
use crate::storage::{DurableStorage, Meter};

/// The one object there is.
const OBJECT: &str = "one";

/// What this Worker takes of an archive: a repository's, which it holds
/// whole in memory. P5.6 sets the number.
const LIMITS: Limits = Limits {
    max_archive_bytes: 4 << 20,
};

/// The binding in `wrangler.jsonc`.
const BINDING: &str = "SHOEPHONE";

fn refuse(status: u16, code: &str, error: &str) -> Result<Response> {
    let body = ErrorReply {
        code: code.to_owned(),
        error: error.to_owned(),
        until: None,
        now: None,
    };
    Ok(Response::from_json(&body)?.with_status(status))
}

/// It says nothing of what is missing: the log does.
fn not_configured() -> Result<Response> {
    refuse(503, "not_configured", "this daemon is not configured")
}

/// For a call that may or may not have done what it asked.
fn unanswered() -> Result<Response> {
    refuse(
        503,
        "call_unanswered",
        "the daemon did not answer this call, so whether anything changed is not known; \
         check before trying again",
    )
}

fn storage_failed() -> Result<Response> {
    refuse(
        503,
        "storage_failed",
        "a change could not be saved, so this call was not completed; check before trying again",
    )
}

async fn forward(env: &Env, name: &str, request: Request) -> Result<Response> {
    let object = env
        .durable_object(BINDING)?
        .id_from_name(name)?
        .get_stub()?;
    // The object may have committed and then crashed, or the platform may
    // have cut the call.
    match object.fetch_with_request(request).await {
        Ok(response) => Ok(response),
        Err(e) => {
            console_log!("shoephoned: the object failed: {e}");
            unanswered()
        }
    }
}

/// The front door of a build for use: what the table alone can refuse does not
/// wake the object.
#[cfg(not(feature = "test-hooks"))]
#[event(fetch, respond_with_errors)]
pub async fn main(request: Request, env: Env, _context: Context) -> Result<Response> {
    if !configured(&env) {
        return not_configured();
    }
    let method = http::Method::from_bytes(request.method().to_string().as_bytes())
        .map_err(|e| Error::RustError(e.to_string()))?;
    let headers = http::HeaderMap::from(request.headers());
    if let Some(reply) = admin::front(&env, &method, &request.path(), &headers) {
        return reply;
    }
    if admin::verb(&request.path()).is_some() {
        return forward(&env, OBJECT, request).await;
    }
    match shoephone_approver::access::turned_away(&method, &request.path(), &headers, &LIMITS) {
        Some(reply) => reply.try_into(),
        None => forward(&env, OBJECT, request).await,
    }
}

/// A test build sends `/t/<instance>/...` to an object of that name. As the
/// programs' test builds do, it serves nothing unless its allow variable is
/// exactly `1`.
#[cfg(feature = "test-hooks")]
#[event(fetch, respond_with_errors)]
pub async fn main(request: Request, env: Env, _context: Context) -> Result<Response> {
    let allow = env.var("SHOEPHONE_ALLOW_TEST_HOOKS").ok();
    if allow.map(|v| v.to_string()).as_deref() != Some("1") {
        console_log!("shoephoned: a test build, and SHOEPHONE_ALLOW_TEST_HOOKS is not 1");
        return not_configured();
    }
    let path = request.path();
    let name = hooks::instance(&path).unwrap_or(OBJECT);
    let served = hooks::served(&path);
    let secret = |name: &str| env.secret(name).ok().map(|s| s.to_string());
    if config::admin_token(secret).is_err() {
        console_log!("shoephoned: the Worker secret ADMIN_TOKEN is unusable");
        return not_configured();
    }
    let method = http::Method::from_bytes(request.method().to_string().as_bytes())
        .map_err(|e| Error::RustError(e.to_string()))?;
    let headers = http::HeaderMap::from(request.headers());
    if let Some(reply) = admin::front(&env, &method, served, &headers) {
        return reply;
    }
    forward(&env, name, request).await
}

/// Whether [`settings`] would succeed, without parsing the configuration and
/// the keys for every request: the free plan allows each 10 ms of CPU.
#[cfg(not(feature = "test-hooks"))]
fn configured(env: &Env) -> bool {
    thread_local! {
        static LAST: RefCell<Option<Vec<Option<String>>>> = const { RefCell::new(None) };
    }
    let now = ["CA_KEY", "APNS_KEY", "NTFY_TOKEN", "ADMIN_TOKEN"]
        .map(|name| env.secret(name).ok().map(|s| s.to_string()))
        .to_vec();
    LAST.with_borrow_mut(|last| config::passed(last, now, || settings(env).is_ok()))
}

/// The embedded configuration and the Worker's secrets, or a log line naming
/// the secret that is missing or unusable.
#[cfg(not(feature = "test-hooks"))]
fn settings(env: &Env) -> std::result::Result<(Config, Secrets), ()> {
    const CONFIG: &str = include_str!(concat!(env!("OUT_DIR"), "/config.toml"));
    // The build ran these checks on this text.
    let mut config = config::worker_config(CONFIG).map_err(|why| {
        console_log!("shoephoned: {why}");
    })?;
    let secret = |name: &str| env.secret(name).ok().map(|s| s.to_string());
    let unusable = |name: &str| {
        console_log!("shoephoned: the Worker secret {name} is missing or unusable");
    };
    config::admin_token(secret).map_err(unusable)?;
    let secrets = config::secrets(&mut config, secret).map_err(unusable)?;
    Ok((config, secrets))
}

/// A daemon, the router over it and the storage both write through.
#[derive(Clone)]
struct Open {
    daemon: Arc<Daemon>,
    router: Router,
    storage: DurableStorage,
    host: Arc<WorkerHost>,
}

/// Why there is no daemon.
enum Unready {
    NotConfigured,
    Storage,
}

#[durable_object]
pub struct Shoephone {
    state: State,
    #[cfg_attr(feature = "test-hooks", allow(dead_code))]
    env: Env,
    meter: Meter,
    open: RefCell<Option<Open>>,
    #[cfg(feature = "test-hooks")]
    test: hooks::Test,
}

impl DurableObject for Shoephone {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            meter: Meter::default(),
            open: RefCell::default(),
            #[cfg(feature = "test-hooks")]
            test: hooks::Test::default(),
        }
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        let request: http::Request<worker::Body> = request.try_into()?;
        let request = request.map(Body::new);
        #[cfg(feature = "test-hooks")]
        return self.hooked(request).await;
        #[cfg(not(feature = "test-hooks"))]
        self.serve(request).await
    }

    /// The runtime runs this again if it fails, so it must be safe to run
    /// twice.
    async fn alarm(&self) -> Result<Response> {
        let failed = |why: &str| Error::RustError(why.to_owned());
        let open = self.open().map_err(|_| failed("there is no daemon"))?;
        let done = open.daemon.tick();
        if open.storage.broken() {
            self.retire();
            return Err(failed("a commit failed"));
        }
        done.map_err(Error::RustError)?;
        self.schedule(&open).await;
        Response::ok("")
    }
}

impl Shoephone {
    /// The daemon in hand, or a new one made from what the database holds.
    fn open(&self) -> std::result::Result<Open, Unready> {
        if let Some(open) = self.open.borrow().as_ref()
            && !open.storage.broken()
        {
            return Ok(open.clone());
        }
        self.retire();
        let failed = |why: String| {
            console_log!("shoephoned: {why}");
            Unready::Storage
        };
        let storage =
            DurableStorage::new(self.state.storage(), self.meter.clone()).map_err(failed)?;
        let (config, secrets) = self.settings(&storage)?;
        let host = Arc::new(WorkerHost::new(
            // For pushes to keep the object awake by.
            host::again(self.state.as_raw()),
            #[cfg(feature = "test-hooks")]
            self.test.ahead.clone(),
            #[cfg(feature = "test-hooks")]
            self.test.log.clone(),
            #[cfg(feature = "test-hooks")]
            self.test.pushed.clone(),
        ));
        // The whole start is one transaction: restore, sweeps and first save.
        let kept = host.clone();
        let mut input = Some((config, secrets, Box::new(storage.clone()), host));
        let mut made = None;
        storage
            .atomic(&mut || {
                let (config, secrets, kept, host) =
                    input.take().ok_or("the storage ran a call twice")?;
                let daemon =
                    Daemon::new(config, secrets, kept, host, LIMITS).map_err(|e| e.to_string())?;
                made = Some(Arc::new(daemon));
                Ok(())
            })
            .map_err(failed)?;
        let daemon = made.ok_or_else(|| failed("the daemon did not start".to_owned()))?;
        let open = Open {
            router: daemon.clone().router(),
            daemon,
            storage,
            host: kept,
        };
        self.open.replace(Some(open.clone()));
        Ok(open)
    }

    #[cfg(not(feature = "test-hooks"))]
    fn settings(
        &self,
        _storage: &DurableStorage,
    ) -> std::result::Result<(Config, Secrets), Unready> {
        settings(&self.env).map_err(|()| Unready::NotConfigured)
    }

    /// The one way to drop the daemon in hand. What a call still inside it
    /// reads or writes from now on is refused, and its answer is not sent.
    fn retire(&self) {
        if let Some(open) = self.open.take() {
            open.storage.retire();
        }
    }

    async fn serve(&self, request: http::Request<Body>) -> Result<Response> {
        if let Some(verb) = admin::verb(request.uri().path()) {
            return self.administer(verb, request).await;
        }
        let open = match self.open() {
            Ok(open) => open,
            Err(Unready::NotConfigured) => return not_configured(),
            Err(Unready::Storage) => return storage_failed(),
        };
        let response = open
            .router
            .clone()
            .oneshot(request)
            .await
            .unwrap_or_else(|never| match never {});
        // Nothing a daemon answers is to be believed once it has been
        // dropped, or once a commit of its has failed. No await comes between
        // that commit and here, so the one in hand is still this one.
        if open.storage.retired() {
            return unanswered();
        }
        if open.storage.broken() {
            self.retire();
            return storage_failed();
        }
        self.schedule(&open).await;
        response.try_into()
    }

    /// Set the alarm to the daemon's next deadline, or none, writing only when
    /// it changes. A failure is logged: what the request did is kept already.
    async fn schedule(&self, open: &Open) {
        #[cfg(feature = "test-hooks")]
        let back = self.test.ahead.by();
        #[cfg(not(feature = "test-hooks"))]
        let back = std::time::Duration::ZERO;
        let millis = |at: SystemTime| {
            let since = (at - back).duration_since(UNIX_EPOCH).unwrap_or_default();
            // Rounded up: an alarm a moment early finds nothing due.
            since.as_micros().div_ceil(1000) as i64
        };
        let wanted = open.daemon.next_deadline().map(millis);
        let storage = self.state.storage();
        let set = async {
            if storage.get_alarm().await? == wanted {
                return Ok(());
            }
            match wanted {
                Some(at) => {
                    let at = js_sys::Date::new(&(at as f64).into());
                    storage.set_alarm(ScheduledTime::new(at)).await?;
                    self.meter.set_alarm();
                    Ok(())
                }
                None => storage.delete_alarm().await,
            }
        };
        let set: Result<()> = set.await;
        if let Err(e) = set {
            console_log!("shoephoned: alarm: {e}");
        }
    }
}
