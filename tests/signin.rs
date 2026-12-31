// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! How the approver signs in once a `[callers]` table turns sign-in on: the
//! phone's two headers, and the page's cookie from one tap of a security key.
//! Every ceremony here is the daemon's own, driven by a software key.
//!
//! With `SHOEPHONE_TEST_RESTART=1` each request is served by a daemon built
//! fresh from the state directory.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use serde_json::{Value, json};
use shoephone::ca::UserCaFiles as _;
use shoephone::config::{CallerConfig, Config};
use shoephone::file_storage::FileStorage;
use shoephone::host::{Duration, Host, Instant, Secrets, SystemTime, UNIX_EPOCH};
use shoephone::notify::PushRequest;
use shoephone::request_auth::{CALLER, RUNNER, Scheme};
use shoephone::server::Daemon;
use shoephone::store::{EnrollCode, Store, sha256_hex};
use ssh_key::PrivateKey;

use common::softkey::SoftKey;
use common::*;

/// The system's clocks, set forward by as much as a test asks.
#[derive(Default)]
struct TestHost {
    ahead: AtomicU64,
    lines: Mutex<Vec<String>>,
    pushes: Mutex<Vec<PushRequest>>,
}

impl Host for TestHost {
    fn now(&self) -> SystemTime {
        SystemTime::now() + Duration::from_secs(self.ahead.load(Ordering::SeqCst))
    }

    fn monotonic(&self) -> Instant {
        Instant::now()
    }

    fn log(&self, line: &str) {
        self.lines.lock().unwrap().push(line.to_owned());
    }

    fn deliver(&self, batch: Vec<PushRequest>) {
        self.pushes.lock().unwrap().extend(batch);
    }
}

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A throwaway APNs key, the one the push tests use.
const P8: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+oKoPfDu7DflZp9l\nfOKPyvzrLjlwKeVXUXXgQCY5nr2hRANCAAS5mnKOiUa2BySN8XGctQKpHZYocfQ/\nWsawjDiBH7HeZz2NDpnF/f3x2j2+VT0soQ250J0rZngMDhnfYg2YrC2H\n-----END PRIVATE KEY-----\n";

fn daemon(config: &Config, host: &Arc<TestHost>) -> Arc<Daemon> {
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&config.ca_key).unwrap(),
        apns_key: config.apns.is_some().then(|| P8.to_owned()),
    };
    let storage = Box::new(FileStorage::new(&config.state_dir));
    Arc::new(
        Daemon::new(
            config.clone(),
            secrets,
            storage,
            host.clone(),
            shoephone::access::Limits::default(),
        )
        .unwrap(),
    )
}

fn build(config: &Config, host: &Arc<TestHost>) -> axum::Router {
    daemon(config, host).router()
}

/// Whether `SHOEPHONE_TEST_RESTART=1` asks for a daemon per request.
fn restarting() -> bool {
    std::env::var_os("SHOEPHONE_TEST_RESTART").is_some_and(|v| v == "1")
}

/// A daemon over `config` on a port of its own.
async fn serve(config: &Config, host: &Arc<TestHost>) -> String {
    if on_worker() {
        // The object stands for the state directory; `start_config` follows
        // `SHOEPHONE_TEST_RESTART` as this does.
        let (client, _daemon) = start_config(config.clone()).await;
        return client.base().to_owned();
    }
    let app = if restarting() {
        // As a first start would, so that what a start makes is there.
        drop(daemon(config, host));
        let (config, host) = (config.clone(), host.clone());
        let turn = Arc::new(tokio::sync::Mutex::new(()));
        axum::Router::new().fallback(move |request: axum::extract::Request| {
            let (config, host, turn) = (config.clone(), host.clone(), turn.clone());
            async move {
                let _turn = turn.lock().await;
                tower::ServiceExt::oneshot(build(&config, &host), request).await
            }
        })
    } else {
        build(config, host)
    };
    listen(app).await
}

async fn listen(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// A state directory, its configuration and the keys that configuration
/// names.
#[derive(Clone)]
struct Setup {
    dir: PathBuf,
    config: Config,
    agent: PrivateKey,
    runner: PrivateKey,
    host: Arc<TestHost>,
}

fn setup(name: &str, callers: bool) -> Setup {
    let dir = scratch(&format!("signin-{name}"));
    let ca_key = dir.join("user_ca");
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let (agent, runner) = (runner_key(), runner_key());
    let mut config = test_config(&dir, &ca_key, None, &[("net", "r1")], &[("r1", &runner)]);
    if callers {
        let public_key = agent.public_key().to_openssh().unwrap();
        config.callers = Some(BTreeMap::from([(
            "agent".to_owned(),
            CallerConfig { public_key },
        )]));
    }
    Setup {
        dir,
        config,
        agent,
        runner,
        host: Arc::default(),
    }
}

/// A reply.
struct Got {
    http: u16,
    body: Vec<u8>,
    cookie: Option<String>,
}

impl Got {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }

    fn ok(&self) -> Value {
        assert_eq!(self.http, 200, "{}", String::from_utf8_lossy(&self.body));
        self.json()
    }

    fn refusal(&self) -> (u16, String) {
        (
            self.http,
            self.json()["code"].as_str().unwrap_or_default().to_owned(),
        )
    }
}

fn refusal(http: u16, code: &str) -> (u16, String) {
    (http, code.to_owned())
}

type Headers = Vec<(String, String)>;

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

/// A `GET` with no `body`, else a `POST` of JSON unless `headers` say what
/// else it is.
fn send(base: &str, path: &str, headers: &Headers, body: Option<&[u8]>) -> Got {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(StdDuration::from_secs(30)))
        .build()
        .into();
    let url = format!("{base}{path}");
    let response = match body {
        None => {
            let mut request = agent.get(&url);
            for (k, v) in headers {
                request = request.header(k, v);
            }
            request.call().unwrap()
        }
        Some(body) => {
            let mut request = agent.post(&url);
            if !headers.iter().any(|(k, _)| k == "content-type") {
                request = request.header("content-type", "application/json");
            }
            for (k, v) in headers {
                request = request.header(k, v);
            }
            request.send(body).unwrap()
        }
    };
    let http = response.status().as_u16();
    let cookie = response
        .headers()
        .get("set-cookie")
        .map(|v| v.to_str().unwrap().to_owned());
    let body = response.into_body().read_to_vec().unwrap();
    Got { http, body, cookie }
}

fn get(base: &str, path: &str, headers: &Headers) -> Got {
    send(base, path, headers, None)
}

fn post(base: &str, path: &str, headers: &Headers, body: Value) -> Got {
    send(
        base,
        path,
        headers,
        Some(&serde_json::to_vec(&body).unwrap()),
    )
}

/// An enrolled device: its key, the handle the daemon gave it and its
/// secret.
struct Device {
    key: SoftKey,
    user_handle: String,
    secret: String,
}

const CODE: &str = "TESTCODE";

/// Write the code the console would have written.
fn open_enrollment(dir: &Path, name: &str) {
    common::store(dir)
        .save_enroll_code(&EnrollCode {
            sha256: sha256_hex(CODE),
            device_name: name.to_owned(),
            expires_at: unix() + 600,
            failures: 0,
        })
        .unwrap();
}

fn enroll(dir: &Path, base: &str, name: &str) -> Device {
    open_enrollment(dir, name);
    let none = Headers::new();
    let ccr = post(base, "/api/enroll/start", &none, json!({ "code": CODE })).ok();
    let key = SoftKey::new("localhost", "http://localhost");
    let challenge = ccr["publicKey"]["challenge"].as_str().unwrap().to_owned();
    let user_handle = ccr["publicKey"]["user"]["id"].as_str().unwrap().to_owned();
    let credential = key.register(&challenge, 0x45);
    let done = post(
        base,
        "/api/enroll/finish",
        &none,
        json!({ "code": CODE, "credential": credential }),
    )
    .ok();
    Device {
        key,
        user_handle,
        secret: done["push_secret"].as_str().unwrap().to_owned(),
    }
}

impl Device {
    fn id(&self) -> String {
        common::softkey::b64url(&self.key.cred_id)
    }

    /// The phone's two headers, by the names the app sends.
    fn headers(&self) -> Headers {
        vec![
            header("shoephone-device", &self.id()),
            header("shoephone-device-secret", &self.secret),
        ]
    }

    fn assert(&mut self, challenge: &str) -> Value {
        self.key.assert(challenge, 0x05, &self.user_handle)
    }

    /// The body `signin/finish` takes, for a sign-in just started.
    fn signing_in(&mut self, base: &str) -> Value {
        let started = post(base, "/api/signin/start", &Vec::new(), json!({})).ok();
        let challenge = started["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap()
            .to_owned();
        json!({ "sealed": started["sealed"], "credential": self.assert(&challenge) })
    }

    /// Sign in as the page does, and return the `Cookie` header's value.
    fn sign_in(&mut self, base: &str) -> String {
        let body = self.signing_in(base);
        let got = post(base, "/api/signin/finish", &Vec::new(), body);
        got.ok();
        let cookie = got.cookie.expect("a cookie");
        cookie.split(';').next().unwrap().to_owned()
    }
}

fn with_cookie(cookie: &str) -> Headers {
    vec![header("cookie", cookie)]
}

/// The headers of a request signed by `key` as `name`.
fn signed(
    scheme: &Scheme,
    name: &str,
    key: &PrivateKey,
    method: &str,
    path: &str,
    body: &[u8],
    job: Option<u64>,
) -> Headers {
    static NONCE: AtomicU64 = AtomicU64::new(1);
    let nonce = format!(
        "s{}-{}",
        std::process::id(),
        NONCE.fetch_add(1, Ordering::SeqCst)
    );
    let ts = unix();
    let message = scheme.canonical(method, path, body, job, ts, &nonce);
    vec![
        header(scheme.name_header, name),
        header(
            scheme.signature_header,
            &scheme.sign(key, &message).unwrap(),
        ),
        header(scheme.timestamp_header, &ts.to_string()),
        header(scheme.nonce_header, &nonce),
    ]
}

impl Setup {
    /// A `POST` signed by the caller.
    fn by_agent(&self, base: &str, path: &str, body: Value) -> Got {
        let body = serde_json::to_vec(&body).unwrap();
        let headers = signed(&CALLER, "agent", &self.agent, "POST", path, &body, None);
        send(base, path, &headers, Some(&body))
    }

    /// A `POST` signed by the runner.
    fn by_runner(&self, base: &str, path: &str, body: Value, job: Option<u64>) -> Got {
        let body = serde_json::to_vec(&body).unwrap();
        let headers = signed(&RUNNER, "r1", &self.runner, "POST", path, &body, job);
        send(base, path, &headers, Some(&body))
    }

    /// File an SSH request and return its id.
    fn file_request(&self, base: &str) -> u64 {
        let session_key = runner_key().public_key().to_openssh().unwrap();
        let filed = self.by_agent(
            base,
            "/api/request",
            json!({"host": "web01", "public_key": session_key, "requester": "box", "reason": "upgrade"}),
        );
        filed.ok()["id"].as_u64().unwrap()
    }

    fn ledger(&self) -> Vec<Value> {
        ledger_text(&self.dir)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn state(&self) -> Vec<u8> {
        saved_state(&self.dir).unwrap_or_default().into_bytes()
    }

    /// Set the daemon's clock `seconds` ahead, never back.
    fn set_ahead(&self, seconds: u64) {
        let before = self.host.ahead.swap(seconds, Ordering::SeqCst);
        if on_worker() {
            let by = (seconds - before).to_string();
            let (status, _) = hook(&self.dir, "POST", "advance", Some(by.as_bytes()));
            assert_eq!(status, 200);
        }
    }

    fn log_lines(&self) -> usize {
        if !on_worker() {
            return self.host.lines.lock().unwrap().len();
        }
        let (status, body) = hook(&self.dir, "GET", "log", None);
        assert_eq!(status, 200);
        serde_json::from_slice::<Vec<String>>(&body).unwrap().len()
    }

    fn saved(&self) -> Value {
        serde_json::from_slice(&self.state()).unwrap_or_default()
    }

    /// What a stranger must not be able to change. A daemon that starts for
    /// each request logs its start and saves how late it has seen the clock,
    /// so with that neither counts.
    fn everything(&self) -> (Vec<Value>, Vec<u8>, usize, Option<Vec<u8>>) {
        (
            self.ledger(),
            if restarting() {
                let mut saved = self.saved();
                forget_the_clock(&mut saved);
                serde_json::to_vec(&saved).unwrap()
            } else {
                self.state()
            },
            if restarting() { 0 } else { self.log_lines() },
            enroll_code(&self.dir),
        )
    }
}

fn forget_the_clock(saved: &mut Value) {
    match saved {
        Value::Object(members) => {
            members.remove("high_water");
            members.values_mut().for_each(forget_the_clock);
        }
        Value::Array(items) => items.iter_mut().for_each(forget_the_clock),
        _ => {}
    }
}

/// Start approving `id` and sign the daemon's challenge.
fn approval(base: &str, headers: &Headers, device: &mut Device, id: u64) -> Value {
    let rcr = post(base, "/api/approve/start", headers, json!({ "id": id })).ok();
    let challenge = rcr["publicKey"]["challenge"].as_str().unwrap().to_owned();
    json!({ "id": id, "credential": device.assert(&challenge) })
}

fn approve(base: &str, headers: &Headers, device: &mut Device, id: u64) {
    let body = approval(base, headers, device, id);
    let done = post(base, "/api/approve/finish", headers, body).ok();
    assert_eq!(done["approved"], json!(id));
}

/// Run `test` against a daemon over `s`, off the async threads.
async fn with_daemon(s: Setup, test: impl FnOnce(Setup, String) + Send + 'static) {
    let base = serve(&s.config, &s.host).await;
    blocking(move || test(s, base)).await;
}

/// [`with_daemon`] with one daemon whatever the environment says: for a test
/// that breaks the disk under it, which a daemon that starts then would
/// refuse to start on.
async fn with_one_daemon(s: Setup, test: impl FnOnce(Setup, String) + Send + 'static) {
    let base = if on_worker() {
        let (client, _daemon) = start_remembering(s.config.clone()).await;
        client.base().to_owned()
    } else {
        listen(build(&s.config, &s.host)).await
    };
    blocking(move || test(s, base)).await;
}

#[tokio::test]
async fn a_sign_in_signature_approves_nothing() {
    with_daemon(setup("signin-not-approval", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let id = s.file_request(&base);
        post(
            &base,
            "/api/approve/start",
            &phone.headers(),
            json!({ "id": id }),
        )
        .ok();
        let signed_in = phone.signing_in(&base);
        let got = post(
            &base,
            "/api/approve/finish",
            &phone.headers(),
            json!({ "id": id, "credential": signed_in["credential"] }),
        );
        assert_eq!(got.refusal(), refusal(403, "assertion_rejected"));
        assert!(!s.ledger().iter().any(|l| l["kind"] == "approved"));
    })
    .await;
}

#[tokio::test]
async fn an_approval_signs_nobody_in() {
    with_daemon(setup("approval-not-signin", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let id = s.file_request(&base);
        let approval = approval(&base, &phone.headers(), &mut phone, id);
        let started = post(&base, "/api/signin/start", &Vec::new(), json!({})).ok();
        let got = post(
            &base,
            "/api/signin/finish",
            &Vec::new(),
            json!({ "sealed": started["sealed"], "credential": approval["credential"] }),
        );
        assert_eq!(got.refusal(), refusal(403, "assertion_rejected"));
        assert_eq!(got.cookie, None);
        assert!(s.saved()["sessions"].is_null());
        // The approval it was made for is still in progress.
        post(&base, "/api/approve/finish", &phone.headers(), approval).ok();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_sealed_sign_in_opens_one_session() {
    with_daemon(setup("once", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let body = phone.signing_in(&base);
        let opened: Vec<u16> = std::thread::scope(|scope| {
            let tries: Vec<_> = (0..4)
                .map(|_| {
                    scope
                        .spawn(|| post(&base, "/api/signin/finish", &Vec::new(), body.clone()).http)
                })
                .collect();
            tries.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(
            opened.iter().filter(|&&h| h == 200).count(),
            1,
            "{opened:?}"
        );
        let again = post(&base, "/api/signin/finish", &Vec::new(), body);
        assert_eq!(again.refusal(), refusal(409, "signin_used"));
        assert_eq!(s.saved()["sessions"].as_array().unwrap().len(), 1);
        assert_eq!(s.saved()["signins"].as_array().unwrap().len(), 1);
    })
    .await;
}

#[tokio::test]
async fn an_edited_seal_is_refused() {
    with_daemon(setup("seal", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let body = phone.signing_in(&base);
        let sealed = body["sealed"].as_str().unwrap();
        let before = s.everything();
        let (claims, mac) = sealed.split_once('.').unwrap();
        for edited in [
            format!("{claims}.{}", "A".repeat(mac.len())),
            format!("{}.{mac}", &claims[4..]),
            claims.to_owned(),
            String::new(),
        ] {
            let mut body = body.clone();
            body["sealed"] = json!(edited);
            let got = post(&base, "/api/signin/finish", &Vec::new(), body);
            assert_eq!(got.refusal(), refusal(403, "bad_signin"), "{edited}");
        }
        assert_eq!(s.everything(), before);
        // Past its two minutes, the unedited one is over too.
        s.set_ahead(121);
        let late = post(&base, "/api/signin/finish", &Vec::new(), body);
        assert_eq!(late.refusal(), refusal(410, "signin_expired"));
    })
    .await;
}

#[tokio::test]
async fn the_cookie_is_kept_from_scripts_and_other_sites_and_lasts_twelve_hours() {
    with_daemon(setup("cookie", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let body = phone.signing_in(&base);
        let got = post(&base, "/api/signin/finish", &Vec::new(), body);
        let ends = got.ok()["ends_at"].as_u64().unwrap();
        assert!(ends.abs_diff(unix() + 43_200) < 30);
        let set = got.cookie.unwrap();
        let (pair, attributes) = set.split_once("; ").unwrap();
        assert!(pair.starts_with("shoephone-session="), "{set}");
        assert_eq!(
            attributes,
            "HttpOnly; SameSite=Strict; Path=/; Max-Age=43200"
        );
        // The cookie itself is not saved.
        let value = pair.split_once('=').unwrap().1;
        assert_eq!(value.len(), 43);
        assert!(!String::from_utf8_lossy(&s.state()).contains(value));

        let cookie = with_cookie(pair);
        get(&base, "/api/pending", &cookie).ok();
        get(&base, "/api/ledger", &cookie).ok();
        s.set_ahead(43_200 - 30);
        get(&base, "/api/pending", &cookie).ok();
        s.set_ahead(43_200 + 1);
        let late = get(&base, "/api/pending", &cookie);
        assert_eq!(late.refusal(), refusal(401, "session_ended"));
    })
    .await;
}

#[tokio::test]
async fn over_https_the_cookie_is_the_origins_own() {
    let mut s = setup("https", true);
    s.config.rp_origin = "https://localhost".into();
    with_daemon(s, |s, base| {
        open_enrollment(&s.dir, "phone");
        let none = Headers::new();
        let ccr = post(&base, "/api/enroll/start", &none, json!({ "code": CODE })).ok();
        let key = SoftKey::new("localhost", "https://localhost");
        let challenge = ccr["publicKey"]["challenge"].as_str().unwrap();
        let user_handle = ccr["publicKey"]["user"]["id"].as_str().unwrap().to_owned();
        let body = json!({ "code": CODE, "credential": key.register(challenge, 0x45) });
        post(&base, "/api/enroll/finish", &none, body).ok();
        let mut phone = Device {
            key,
            user_handle,
            secret: String::new(),
        };
        let body = phone.signing_in(&base);
        let set = post(&base, "/api/signin/finish", &none, body)
            .cookie
            .unwrap();
        assert!(set.starts_with("__Host-shoephone="), "{set}");
        assert!(set.ends_with("; Secure"), "{set}");
        let pair = set.split(';').next().unwrap();
        get(&base, "/api/pending", &with_cookie(pair)).ok();
        // The name without the prefix is not this daemon's cookie.
        let plain = pair.replace("__Host-shoephone=", "shoephone-session=");
        let got = get(&base, "/api/pending", &with_cookie(&plain));
        assert_eq!(got.refusal(), refusal(401, "signin_required"));
    })
    .await;
}

#[tokio::test]
async fn a_request_from_another_site_is_refused() {
    with_daemon(setup("other-site", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let cookie = phone.sign_in(&base);
        let id = s.file_request(&base);
        let body = phone.signing_in(&base);
        let before = s.everything();

        let origin = |o: &str| {
            let mut h = with_cookie(&cookie);
            h.push(header("origin", o));
            h
        };
        let mut plain = with_cookie(&cookie);
        plain.push(header("content-type", "text/plain"));
        for path in ["/api/pending", "/api/ledger"] {
            let got = get(&base, path, &origin("https://evil.example"));
            assert_eq!(got.refusal(), refusal(403, "bad_origin"), "{path}");
        }
        for (path, sent) in [
            ("/api/approve/start", json!({ "id": id })),
            ("/api/decline", json!({ "id": id })),
            ("/api/kill", json!({ "host": "web01" })),
        ] {
            for other in ["https://evil.example", "http://localhost:81", "null"] {
                let got = post(&base, path, &origin(other), sent.clone());
                assert_eq!(got.refusal(), refusal(403, "bad_origin"), "{path} {other}");
            }
            let got = post(&base, path, &plain, sent);
            assert_eq!(got.refusal(), refusal(415, "bad_content_type"), "{path}");
        }
        for path in ["/api/signin/start", "/api/signin/finish"] {
            let other = vec![header("origin", "https://evil.example")];
            let got = post(&base, path, &other, body.clone());
            assert_eq!(got.refusal(), refusal(403, "bad_origin"), "{path}");
            let form = vec![header("content-type", "application/x-www-form-urlencoded")];
            let got = post(&base, path, &form, body.clone());
            assert_eq!(got.refusal(), refusal(415, "bad_content_type"), "{path}");
        }
        assert_eq!(s.everything(), before);

        // The page's own origin is what the browser sends from the page.
        get(&base, "/api/pending", &origin("http://localhost")).ok();
        let own = vec![header("origin", "http://localhost")];
        post(&base, "/api/signin/finish", &own, body).ok();
        // The phone's headers cannot be set by another site's page.
        let mut headers = phone.headers();
        headers.push(header("origin", "https://evil.example"));
        get(&base, "/api/pending", &headers).ok();
    })
    .await;
}

#[tokio::test]
async fn a_wrong_or_missing_sign_in_is_refused_on_every_device_route() {
    with_daemon(setup("wrong", true), |s, base| {
        let phone = enroll(&s.dir, &base, "phone");
        let mut lost = enroll(&s.dir, &base, "lost");
        let cookie = lost.sign_in(&base);
        let before = s.everything();

        let wrong_secret = vec![
            header("shoephone-device", &phone.id()),
            header("shoephone-device-secret", &lost.secret),
        ];
        let unknown = vec![
            header("shoephone-device", "AAAAAAAAAAAAAAAAAAAAAA"),
            header("shoephone-device-secret", &phone.secret),
        ];
        let cases = [
            (Headers::new(), "signin_required"),
            (wrong_secret.clone(), "bad_secret"),
            (unknown, "reenroll_required"),
            (
                vec![header("shoephone-device", &phone.id())],
                "reenroll_required",
            ),
            (
                vec![header("shoephone-device-secret", &phone.secret)],
                "bad_secret",
            ),
            (with_cookie("shoephone-session=nonsense"), "session_ended"),
            // A wrong one is not passed over for a good one behind it.
            ([wrong_secret, with_cookie(&cookie)].concat(), "bad_secret"),
        ];
        for (headers, code) in &cases {
            for path in ["/api/pending", "/api/ledger"] {
                let got = get(&base, path, headers);
                assert_eq!(got.refusal(), refusal(401, code), "{path} {headers:?}");
            }
            for path in [
                "/api/approve/start",
                "/api/approve/finish",
                "/api/push/register",
                "/api/push/activity",
                "/api/decline",
                "/api/kill",
            ] {
                let got = post(&base, path, headers, json!({ "id": 1, "host": "web01" }));
                // With nothing at all, a caller's route asks for a signature.
                let code = if *code == "signin_required"
                    && (path == "/api/decline" || path == "/api/kill")
                {
                    "unsigned"
                } else {
                    code
                };
                assert_eq!(got.refusal(), refusal(401, code), "{path} {headers:?}");
            }
        }
        // A caller's signature that is wrong is not passed over either.
        let mut mixed = signed(
            &CALLER,
            "agent",
            &s.runner,
            "POST",
            "/api/kill",
            b"{}",
            None,
        );
        mixed.extend(phone.headers());
        let got = send(&base, "/api/kill", &mixed, Some(b"{}"));
        assert_eq!(got.refusal(), refusal(401, "wrong_caller"));
        assert_eq!(s.everything(), before);
    })
    .await;
}

#[tokio::test]
async fn a_device_with_no_stored_secret_has_to_enroll_again() {
    let s = setup("no-secret", true);
    let base = serve(&s.config, &s.host).await;
    let (mut s, mut phone) = blocking(move || {
        let phone = enroll(&s.dir, &base, "phone");
        (s, phone)
    })
    .await;
    // As a device enrolled before secrets were.
    let mut devices: Value = serde_json::from_str(&devices_text(&s.dir)).unwrap();
    let held = &mut devices.as_array_mut().unwrap()[0];
    held.as_object_mut().unwrap().remove("push_secret_sha256");
    write_devices_text(&s.dir, &devices.to_string());
    s.host = Arc::default();
    with_daemon(s, move |_, base| {
        let got = get(&base, "/api/pending", &phone.headers());
        assert_eq!(got.refusal(), refusal(401, "reenroll_required"));
        // Its key still signs in on the page.
        let cookie = phone.sign_in(&base);
        get(&base, "/api/pending", &with_cookie(&cookie)).ok();
    })
    .await;
}

#[tokio::test]
async fn forgetting_a_device_ends_its_sessions() {
    let s = setup("forget", true);
    let base = serve(&s.config, &s.host).await;
    let (s, phone, lost, cookies) = blocking(move || {
        let mut phone = enroll(&s.dir, &base, "phone");
        let mut lost = enroll(&s.dir, &base, "lost");
        let cookies = (phone.sign_in(&base), lost.sign_in(&base));
        (s, phone, lost, cookies)
    })
    .await;
    // At the console, with the daemon stopped.
    forget_device_named(&s.dir, "lost");
    with_daemon(s, move |s, base| {
        let got = get(&base, "/api/pending", &with_cookie(&cookies.1));
        assert_eq!(got.refusal(), refusal(401, "session_ended"));
        let got = get(&base, "/api/pending", &lost.headers());
        assert_eq!(got.refusal(), refusal(401, "reenroll_required"));
        get(&base, "/api/pending", &with_cookie(&cookies.0)).ok();
        get(&base, "/api/pending", &phone.headers()).ok();
        assert_eq!(s.saved()["sessions"].as_array().unwrap().len(), 1);
    })
    .await;
}

#[tokio::test]
async fn a_session_survives_a_restart_and_a_used_sign_in_stays_used() {
    let s = setup("restart", true);
    let base = serve(&s.config, &s.host).await;
    let (s, body, unused, cookie) = blocking(move || {
        let mut phone = enroll(&s.dir, &base, "phone");
        let body = phone.signing_in(&base);
        let unused = phone.signing_in(&base);
        let got = post(&base, "/api/signin/finish", &Vec::new(), body.clone());
        got.ok();
        let cookie = got.cookie.unwrap().split(';').next().unwrap().to_owned();
        (s, body, unused, cookie)
    })
    .await;
    with_daemon(s, move |_, base| {
        get(&base, "/api/pending", &with_cookie(&cookie)).ok();
        let replayed = post(&base, "/api/signin/finish", &Vec::new(), body);
        assert_eq!(replayed.refusal(), refusal(409, "signin_used"));
        assert_eq!(replayed.cookie, None);
        // One started before the restart can still be finished.
        post(&base, "/api/signin/finish", &Vec::new(), unused).ok();
    })
    .await;
}

#[tokio::test]
async fn a_sign_in_that_cannot_be_saved_opens_no_session() {
    if skips_on_worker("plants a directory among the state files") {
        return;
    }
    with_one_daemon(setup("unsaved", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let body = phone.signing_in(&base);
        // A directory where the state file goes: it cannot be written.
        let state = s.dir.join("state.json");
        let _ = std::fs::remove_file(&state);
        std::fs::create_dir(&state).unwrap();
        let got = post(&base, "/api/signin/finish", &Vec::new(), body);
        assert_eq!(got.refusal(), refusal(503, "state_unavailable"));
        assert_eq!(got.cookie, None);
        std::fs::remove_dir(&state).unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_thousand_strangers_do_not_block_a_sign_in_or_an_enrollment() {
    with_daemon(setup("strangers", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let id = s.file_request(&base);
        let approving = approval(&base, &phone.headers(), &mut phone, id);
        let signing_in = phone.signing_in(&base);
        open_enrollment(&s.dir, "second");
        let before = s.everything();
        assert!(before.3.is_some(), "the open code is read");

        let none = Headers::new();
        let mut forged = signing_in.clone();
        forged["sealed"] = json!("e30.AAAA");
        for n in 0..1000 {
            match n % 4 {
                0 => {
                    post(&base, "/api/signin/start", &none, json!({})).ok();
                }
                1 => {
                    let got = post(&base, "/api/signin/finish", &none, forged.clone());
                    assert_eq!(got.refusal(), refusal(403, "bad_signin"));
                }
                2 => {
                    let got = post(&base, "/api/enroll/start", &none, json!({"code": "WRONG"}));
                    assert_eq!(got.refusal(), refusal(403, "bad_enroll_code"));
                }
                _ => {
                    let got = post(&base, "/api/approve/start", &none, json!({ "id": id }));
                    assert_eq!(got.refusal(), refusal(401, "signin_required"));
                }
            }
        }
        let wrong = json!({"code": "WRONG", "credential": phone.key.register("AAAA", 0x45)});
        let got = post(&base, "/api/enroll/finish", &none, wrong);
        assert_eq!(got.refusal(), refusal(403, "bad_enroll_code"));
        assert_eq!(s.everything(), before);

        post(&base, "/api/approve/finish", &phone.headers(), approving).ok();
        post(&base, "/api/signin/finish", &none, signing_in).ok();
        post(&base, "/api/enroll/start", &none, json!({ "code": CODE })).ok();
    })
    .await;
}

#[tokio::test]
async fn an_ssh_request_is_approved_by_a_signed_in_page() {
    with_daemon(setup("page-approves", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let cookie = with_cookie(&phone.sign_in(&base));
        let id = s.file_request(&base);
        let seen = get(&base, "/api/pending", &cookie).ok();
        assert_eq!(seen["pending"]["id"], json!(id));
        approve(&base, &cookie, &mut phone, id);
        assert!(s.ledger().iter().any(|l| l["kind"] == "approved"));
    })
    .await;
}

#[tokio::test]
async fn second_approver_is_told_it_is_decided() {
    with_daemon(setup("second", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let mut key = enroll(&s.dir, &base, "key");
        let cookie = with_cookie(&key.sign_in(&base));
        let id = s.file_request(&base);
        // Both open the request, and both sign what they were shown.
        let by_phone = approval(&base, &phone.headers(), &mut phone, id);
        let by_page = approval(&base, &cookie, &mut key, id);
        post(&base, "/api/approve/finish", &phone.headers(), by_phone).ok();
        let got = post(&base, "/api/approve/finish", &cookie, by_page);
        assert_eq!(got.refusal(), refusal(409, "no_ceremony"));
        let got = post(&base, "/api/approve/start", &cookie, json!({ "id": id }));
        assert_eq!(got.refusal(), refusal(404, "no_such_request"));
        let approved = s
            .ledger()
            .iter()
            .filter(|l| l["kind"] == "approved")
            .count();
        assert_eq!(approved, 1);
    })
    .await;
}

#[tokio::test]
async fn a_devices_decline_and_kill_name_no_caller() {
    with_daemon(setup("decline", true), |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let cookie = with_cookie(&phone.sign_in(&base));
        let id = s.file_request(&base);
        approve(&base, &cookie, &mut phone, id);
        post(
            &base,
            "/api/kill",
            &phone.headers(),
            json!({ "host": "web01" }),
        )
        .ok();
        let id = s.file_request(&base);
        post(&base, "/api/decline", &cookie, json!({ "id": id })).ok();
        let ledger = s.ledger();
        for kind in ["killed", "declined"] {
            let line = ledger.iter().find(|l| l["kind"] == kind).unwrap();
            assert_eq!(line.get("caller"), None, "{line}");
        }
    })
    .await;
}

fn hex64(c: char) -> String {
    c.to_string().repeat(64)
}

/// Trust `net` at the revision and schema [`waiting_apply`] plans from.
fn trust_net(dir: &Path) {
    let record = shoephone::store::TrustRecord {
        project: "net".into(),
        digest: hex64('1'),
        schema: hex64('2'),
        job: SEEDED_JOB,
        at: 1,
    };
    common::store(dir).save_trusted(&[record]).unwrap();
    ledger_trust(dir, "net", SEEDED_JOB);
}

/// An apply filed by the caller and planned by the runner, waiting on the
/// approver.
fn waiting_apply(s: &Setup, base: &str) -> u64 {
    let filed = s.by_agent(
        base,
        "/api/apply",
        json!({"project": "net", "manifest": "{}", "reason": "apply", "requester": "box"}),
    );
    let id = filed.ok()["id"].as_u64().unwrap();
    assert_eq!(
        s.by_runner(base, "/api/runner/poll", json!({}), None).http,
        200
    );
    let manifest = r#"{"region":"us-east-1"}"#;
    let address_text = "create aws_s3_bucket.logs\n";
    let submitted = json!({
        "id": id,
        "scope": {
            "kind": "apply",
            "project": "net",
            "revision": hex64('1'),
            "schema": hex64('2'),
            "manifest": sha256_hex(manifest),
            "baseline_manifest": null,
            "baseline_status": "none",
            "plan": hex64('3'),
            "destructive": false,
            "counts": { "create": 1, "update": 0, "replace": 0, "delete": 0 },
            "addresses": sha256_hex(address_text),
        },
        "display": {
            "manifest": manifest,
            "baseline_manifest": null,
            "address_text": address_text,
        },
    });
    s.by_runner(base, "/api/runner/submit", submitted, Some(id))
        .ok();
    id
}

/// A job approved end to end with sign-in on: seen, signed for, and claimed
/// by its runner.
async fn a_job_is_approved_by(name: &str, page: bool) {
    let s = setup(name, true);
    trust_net(&s.dir);
    with_daemon(s, move |s, base| {
        let mut phone = enroll(&s.dir, &base, "phone");
        let headers = if page {
            with_cookie(&phone.sign_in(&base))
        } else {
            phone.headers()
        };
        let id = waiting_apply(&s, &base);
        let seen = get(&base, "/api/pending", &headers).ok();
        assert_eq!(seen["job"]["id"], json!(id));
        approve(&base, &headers, &mut phone, id);
        let claimed = s.by_runner(&base, "/api/runner/claim", json!({ "id": id }), Some(id));
        claimed.ok();
        assert!(s.ledger().iter().any(|l| l["kind"] == "job_approved"));
    })
    .await;
}

#[tokio::test]
async fn a_job_is_approved_by_a_signed_in_page() {
    a_job_is_approved_by("job-page", true).await;
}

#[tokio::test]
async fn a_job_is_approved_by_the_phones_headers() {
    a_job_is_approved_by("job-phone", false).await;
}

#[tokio::test]
async fn without_a_callers_table_there_is_no_sign_in_and_headers_are_ignored() {
    with_daemon(setup("off", false), |s, base| {
        for path in ["/api/signin/start", "/api/signin/finish"] {
            for got in [
                post(&base, path, &Vec::new(), json!({})),
                get(&base, path, &Vec::new()),
            ] {
                assert_eq!((got.http, got.body.len()), (404, 0), "{path}");
            }
        }
        let junk = vec![
            header("shoephone-device", "junk"),
            header("shoephone-device-secret", "junk"),
            header("cookie", "shoephone-session=junk"),
            header("origin", "https://evil.example"),
        ];
        get(&base, "/api/pending", &junk).ok();
        let got = post(&base, "/api/kill", &junk, json!({ "host": "web01" }));
        assert_eq!(got.refusal(), refusal(404, "no_window"));
        assert_eq!(seal_key(&s.dir), None);
    })
    .await;
}

#[tokio::test]
async fn the_seal_key_is_private() {
    if skips_on_worker("reads the mode of a state file") {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    with_daemon(setup("key", true), |s, _| {
        let file = std::fs::metadata(s.dir.join("seal.key")).unwrap();
        assert_eq!((file.len(), file.permissions().mode() & 0o777), (32, 0o600));
    })
    .await;
}

/// A setup whose daemon pushes to the app.
fn pushing(name: &str) -> Setup {
    let mut s = setup(name, false);
    s.config.apns = Some(shoephone::notify::ApnsConfig {
        key_file: s.dir.join("apns.p8"),
        key_id: "ABC123DEFG".into(),
        team_id: "TEAM000000".into(),
        topic: "example.app".into(),
        sandbox: true,
    });
    s
}

/// Register `token` for one kind of push only.
fn register(base: &str, device: &Device, token: &str) {
    let body = json!({
        "credential_id": device.id(),
        "secret": device.secret,
        "token": token,
        "kinds": ["request_waiting"],
    });
    post(base, "/api/push/register", &Vec::new(), body).ok();
}

/// What was pushed since the last look, as (device token, text).
fn pushed(host: &TestHost) -> Vec<(String, String)> {
    std::mem::take(&mut *host.pushes.lock().unwrap())
        .into_iter()
        .map(|p| {
            let token = p.url.rsplit('/').next().unwrap().to_owned();
            let body: Value = serde_json::from_slice(&p.body).unwrap();
            let text = body["aps"]["alert"]["body"].as_str().unwrap().to_owned();
            (token, text)
        })
        .collect()
}

fn push(token: &str, text: &str) -> (String, String) {
    (token.to_owned(), text.to_owned())
}

#[tokio::test]
async fn enrolling_tells_every_other_device() {
    if skips_on_worker("reads the pushes handed to the host") {
        return;
    }
    with_daemon(pushing("added"), |s, base| {
        let first = enroll(&s.dir, &base, "first");
        register(&base, &first, "aa");
        pushed(&s.host);
        let second = enroll(&s.dir, &base, "second");
        // Though it asked for waiting requests only.
        let told = push("aa", "An approver device was added.");
        assert_eq!(pushed(&s.host), [told]);
        register(&base, &second, "bb");
        enroll(&s.dir, &base, "third");
        let mut told: Vec<_> = pushed(&s.host).into_iter().map(|p| p.0).collect();
        told.sort();
        assert_eq!(told, ["aa", "bb"]);
        let added: Vec<Value> = s
            .ledger()
            .into_iter()
            .filter(|l| l["kind"] == "device_added")
            .map(|l| l["host"].clone())
            .collect();
        assert_eq!(added, ["first", "second", "third"]);
    })
    .await;
}

#[tokio::test]
async fn forgetting_at_the_console_is_announced_at_the_next_start() {
    if skips_on_worker("a console verb on the files") {
        return;
    }
    let s = pushing("removed");
    let base = serve(&s.config, &s.host).await;
    let s = blocking(move || {
        let kept = enroll(&s.dir, &base, "kept");
        register(&base, &kept, "aa");
        let lost = enroll(&s.dir, &base, "lost");
        register(&base, &lost, "bb");
        pushed(&s.host);
        s
    })
    .await;
    let store = Store::new(&s.dir);
    let devices = store.load_devices().unwrap();
    let handle = devices.iter().find(|d| d.name == "lost").unwrap().handle();
    store.forget_device(&handle).unwrap().unwrap();
    let line = s.ledger().pop().unwrap();
    assert_eq!(
        (&line["kind"], &line["host"]),
        (&json!("device_removed"), &json!("lost"))
    );

    // A daemon that stops before it has anything to send with loses nothing.
    drop(daemon(&s.config, &s.host));
    assert!(pushed(&s.host).is_empty());
    assert_eq!(store.load_announcements().unwrap().len(), 1);

    let next = daemon(&s.config, &s.host);
    next.reap_expired();
    let told = push("aa", "An approver device was removed.");
    assert_eq!(pushed(&s.host), [told]);
    next.reap_expired();
    daemon(&s.config, &s.host).reap_expired();
    assert!(pushed(&s.host).is_empty(), "once only");
    assert!(store.load_announcements().unwrap().is_empty());
}

#[tokio::test]
async fn a_device_the_ledger_cannot_show_is_not_enrolled() {
    if skips_on_worker("the ledger file cannot fail alone: one transaction") {
        return;
    }
    with_one_daemon(setup("no-ledger", false), |s, base| {
        open_enrollment(&s.dir, "phone");
        let none = Headers::new();
        let ccr = post(&base, "/api/enroll/start", &none, json!({ "code": CODE })).ok();
        let key = SoftKey::new("localhost", "http://localhost");
        let challenge = ccr["publicKey"]["challenge"].as_str().unwrap();
        let body = json!({ "code": CODE, "credential": key.register(challenge, 0x45) });
        let ledger = s.dir.join("ledger.jsonl");
        let _ = std::fs::remove_file(&ledger);
        std::fs::create_dir(&ledger).unwrap();
        let got = post(&base, "/api/enroll/finish", &none, body);
        assert_eq!(got.refusal(), refusal(503, "ledger_unavailable"));
        assert!(common::store(&s.dir).load_devices().unwrap().is_empty());
        std::fs::remove_dir(&ledger).unwrap();
    })
    .await;
}

/// Add `entry` to the saved list `list`, as a damaged file would hold it.
fn damage(dir: &Path, list: &str, entry: Value) {
    let mut saved: Value = serde_json::from_str(&saved_state(dir).unwrap()).unwrap();
    saved[list].as_array_mut().unwrap().push(entry);
    write_saved_state(dir, &saved.to_string());
}

#[tokio::test]
async fn a_saved_sign_in_that_cannot_be_read_costs_itself_and_every_older_seal() {
    let s = setup("damaged", true);
    trust_net(&s.dir);
    let base = serve(&s.config, &s.host).await;
    let (s, mut phone, cookie, used, unused, older, job) = blocking(move || {
        let mut phone = enroll(&s.dir, &base, "phone");
        let window = s.file_request(&base);
        approve(&base, &phone.headers(), &mut phone, window);
        let job = waiting_apply(&s, &base);
        // Declined, so that there is a cooldown to come back too.
        let body = json!({ "id": job });
        post(&base, "/api/decline", &phone.headers(), body).ok();
        // Signed after the approval, so that the key's counter is in order.
        let used = phone.signing_in(&base);
        let unused = phone.signing_in(&base);
        let older = phone.signing_in(&base);
        let got = post(&base, "/api/signin/finish", &Vec::new(), used.clone());
        got.ok();
        let cookie = got.cookie.unwrap().split(';').next().unwrap().to_owned();
        (s, phone, cookie, used, unused, older, job)
    })
    .await;
    let before = s.saved();
    assert!(!before["grants"].is_null());
    let key = seal_key(&s.dir).unwrap();

    // A session that cannot be read is dropped, and nothing else.
    damage(&s.dir, "sessions", json!({ "cookie_sha256": 1 }));
    let base = serve(&s.config, &s.host).await;
    let (s, cookie, unused) = blocking(move || {
        get(&base, "/api/pending", &with_cookie(&cookie)).ok();
        post(&base, "/api/signin/finish", &Vec::new(), unused.clone()).ok();
        (s, cookie, unused)
    })
    .await;
    assert_eq!(seal_key(&s.dir).unwrap(), key);

    // A used sign-in that cannot be read: no seal made before is taken.
    damage(&s.dir, "signins", json!({ "nonce": 5 }));
    let base = serve(&s.config, &s.host).await;
    let s = blocking(move || {
        get(&base, "/api/pending", &with_cookie(&cookie)).ok();
        for body in [used, unused, older] {
            let got = post(&base, "/api/signin/finish", &Vec::new(), body);
            assert_eq!(got.refusal(), refusal(403, "bad_signin"));
        }
        phone.sign_in(&base);
        let status = signed(&CALLER, "agent", &s.agent, "GET", "/api/status", b"", None);
        let status = get(&base, "/api/status", &status).ok();
        assert_eq!(status["windows"][0]["host"], "web01", "{status}");
        let path = format!("/api/job/{job}");
        let headers = signed(&CALLER, "agent", &s.agent, "GET", &path, b"", None);
        assert_eq!(get(&base, &path, &headers).ok()["id"], job);
        s
    })
    .await;
    assert_ne!(seal_key(&s.dir).unwrap(), key);
    let after = s.saved();
    assert_eq!(
        after["grants"]["gate"]["cooldown_until"],
        before["grants"]["gate"]["cooldown_until"]
    );
    assert!(
        !after["grants"]["gate"]["cooldown_until"].is_null(),
        "{after}"
    );
    let lines = if on_worker() {
        let (_, body) = blocking(move || hook(&s.dir, "GET", "log", None)).await;
        serde_json::from_slice(&body).unwrap()
    } else {
        s.host.lines.lock().unwrap().clone()
    };
    for what in ["a saved session", "a saved used sign-in"] {
        assert!(lines.iter().any(|l| l.contains(what)), "{what}: {lines:?}");
    }
}

#[tokio::test]
async fn a_synced_device_is_refused_once_the_configuration_stops_taking_them() {
    // Backup eligible, at registration and at every assertion after it.
    const BE: u8 = 0x08;
    let mut s = setup("synced", true);
    s.config.allow_synced_credentials = true;
    let base = serve(&s.config, &s.host).await;
    let (mut s, device, cookie) = blocking(move || {
        open_enrollment(&s.dir, "phone");
        let none = Headers::new();
        let ccr = post(&base, "/api/enroll/start", &none, json!({ "code": CODE })).ok();
        let key = SoftKey::new("localhost", "http://localhost");
        let challenge = ccr["publicKey"]["challenge"].as_str().unwrap();
        let user_handle = ccr["publicKey"]["user"]["id"].as_str().unwrap().to_owned();
        let body = json!({ "code": CODE, "credential": key.register(challenge, 0x45 | BE) });
        let done = post(&base, "/api/enroll/finish", &none, body).ok();
        let mut device = Device {
            key,
            user_handle,
            secret: done["push_secret"].as_str().unwrap().to_owned(),
        };
        let started = post(&base, "/api/signin/start", &none, json!({})).ok();
        let challenge = started["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap();
        let credential = device.key.assert(challenge, 0x05 | BE, &device.user_handle);
        let body = json!({ "sealed": started["sealed"], "credential": credential });
        let got = post(&base, "/api/signin/finish", &none, body);
        got.ok();
        let cookie = got.cookie.unwrap().split(';').next().unwrap().to_owned();
        get(&base, "/api/pending", &with_cookie(&cookie)).ok();
        get(&base, "/api/pending", &device.headers()).ok();
        (s, device, cookie)
    })
    .await;
    s.config.allow_synced_credentials = false;
    with_daemon(s, move |_, base| {
        for headers in [with_cookie(&cookie), device.headers()] {
            let got = get(&base, "/api/pending", &headers);
            assert_eq!(got.refusal(), refusal(403, "synced_credential"));
        }
    })
    .await;
}

#[tokio::test]
async fn the_page_cannot_be_framed() {
    for callers in [false, true] {
        with_daemon(setup("framed", callers), |_, base| {
            let page = ureq::get(format!("{base}/")).call().unwrap();
            let header = |name: &str| page.headers().get(name).map(|v| v.to_str().unwrap());
            assert_eq!(
                header("content-security-policy"),
                Some("frame-ancestors 'none'")
            );
            assert_eq!(header("x-frame-options"), Some("DENY"));
        })
        .await;
    }
}

#[tokio::test]
async fn enrollment_needs_no_lock_for_the_announcement_queue() {
    if skips_on_worker("plants a directory among the state files") {
        return;
    }
    with_daemon(setup("no-lock", false), |s, base| {
        // A lock file that cannot be opened, as where there is no lock.
        std::fs::create_dir(s.dir.join("announcements.lock")).unwrap();
        enroll(&s.dir, &base, "phone");
        assert_eq!(common::store(&s.dir).load_devices().unwrap().len(), 1);
    })
    .await;
}

/// Start a sign-in, do `to_state` to the saved state, start again and finish
/// it.
async fn finished_after(name: &str, to_state: fn(&Path)) -> (u16, String) {
    let s = setup(name, true);
    let base = serve(&s.config, &s.host).await;
    let (s, unused) = blocking(move || {
        let mut phone = enroll(&s.dir, &base, "phone");
        let unused = phone.signing_in(&base);
        (s, unused)
    })
    .await;
    let dir = s.dir.clone();
    blocking(move || to_state(&dir)).await;
    let base = serve(&s.config, &s.host).await;
    blocking(move || post(&base, "/api/signin/finish", &Vec::new(), unused).refusal()).await
}

#[tokio::test]
async fn a_seal_holds_over_a_restart_only_with_the_whole_saved_state() {
    let intact = finished_after("state-intact", |_| {}).await;
    assert_eq!(intact.0, 200, "{intact:?}");
    let missing = finished_after("state-missing", |dir| {
        remove_saved_state(dir);
    })
    .await;
    let unparsable = finished_after("state-unparsable", |dir| {
        write_saved_state(dir, "{\"version\": 1,");
    })
    .await;
    let version = finished_after("state-version", |dir| {
        let mut saved: Value = serde_json::from_str(&saved_state(dir).unwrap()).unwrap();
        saved["version"] = json!(999);
        write_saved_state(dir, &saved.to_string());
    })
    .await;
    for got in [missing, unparsable, version] {
        assert_eq!(got, refusal(403, "bad_signin"));
    }
}

#[tokio::test]
async fn a_first_start_leaves_what_the_next_one_keeps_the_seal_key_by() {
    let s = setup("first-start", true);
    let dir = s.dir.clone();
    let read = move || {
        let dir = dir.clone();
        blocking(move || seal_key(&dir).unwrap())
    };
    serve(&s.config, &s.host).await;
    let key = read().await;
    serve(&s.config, &s.host).await;
    assert_eq!(read().await, key);
}

#[test]
fn a_seal_key_that_cannot_be_replaced_stops_the_start() {
    if skips_on_worker("plants a directory among the state files") {
        return;
    }
    let s = setup("key-stuck", true);
    // No saved state, so the key is to be replaced, and cannot be.
    std::fs::create_dir(s.dir.join("seal.key")).unwrap();
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&s.config.ca_key).unwrap(),
        apns_key: None,
    };
    let storage = Box::new(FileStorage::new(&s.dir));
    let why = Daemon::new(
        s.config.clone(),
        secrets,
        storage,
        s.host.clone(),
        shoephone::access::Limits::default(),
    )
    .err()
    .expect("no start");
    assert!(why.contains("does not start"), "{why}");
}
