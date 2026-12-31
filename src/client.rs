// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The CLI's view of the daemon: blocking HTTP, typed replies, and the
//! translation of every failure into the exit-code vocabulary.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use serde::de::DeserializeOwned;
use ssh_key::PrivateKey;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig};

use crate::admin::Url;
use crate::api::*;
use crate::exit::Status;
use crate::request_auth::CALLER;
use crate::runner::client::{fresh_nonce, unix_now};
use crate::text::printable;

#[derive(Debug)]
pub enum Error {
    /// DNS, connect, TLS, or a resolve/connect timeout: the daemon was
    /// never reached, so nothing was done.
    Unreachable(String),
    /// The connection failed, or timed out, at a point after the request
    /// may already have left this process. The daemon may have acted on
    /// it; there is no way to tell from here.
    Ambiguous(String),
    /// The daemon answered with a refusal.
    Daemon { http: u16, reply: ErrorReply },
    /// The daemon answered something this client does not understand.
    Protocol(String),
    /// The daemon answered with a redirect, which no client of it follows.
    /// `to` is the scheme and host it named, and no more of the address.
    Redirected { http: u16, to: Option<String> },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unreachable(e) => write!(f, "daemon unreachable: {e}"),
            Error::Ambiguous(e) => write!(
                f,
                "the daemon may have acted on this request; the outcome is unknown: {e}; check `shoephone status` before retrying"
            ),
            // What the daemon wrote goes to a terminal: nothing in it may
            // move the cursor or hide what is beside it.
            Error::Daemon { reply, .. } => write!(
                f,
                "{} ({})",
                printable(&reply.error),
                printable(&reply.code)
            ),
            Error::Protocol(e) => {
                write!(f, "unexpected reply from daemon: {}", printable(e))
            }
            Error::Redirected { http, to } => {
                write!(f, "the daemon answered HTTP {http}, a redirect")?;
                if let Some(to) = to {
                    write!(f, " to {}", printable(to))?;
                }
                write!(f, ", which is not followed: use the daemon's final address")
            }
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// The exit status this failure deserves. The refusal codes are the
    /// daemon's `ErrorReply::code` strings.
    pub fn status(&self) -> Status {
        match self {
            Error::Unreachable(_) => Status::Unreachable,
            Error::Ambiguous(_) => Status::RetryUnknown,
            Error::Protocol(_) => Status::RetryUnknown,
            Error::Redirected { .. } => Status::Precondition,
            Error::Daemon { http, reply } => match reply.code.as_str() {
                "unknown_host"
                | "unknown_project"
                | "unknown_recipe"
                | "params_too_large"
                | "unknown_service"
                | "malformed_statement"
                | "bad_key"
                | "bad_archive"
                | "bad_request"
                | "archive_too_large"
                | "manifest_too_large"
                | "reason_required"
                | "no_trusted_revision"
                | "destroy_not_requested"
                | "inconsistent_scope"
                | "stale_baseline" => Status::Permanent,
                code if code.starts_with("manifest_") => Status::Permanent,
                // The daemon knows the recipe and nothing can run it now:
                // its runner has not listed it, or lists it with a timeout
                // the daemon will not wait for. Neither is the request's
                // fault. A timeout that is too long never clears by asking
                // again. An unlisted recipe clears only when its runner
                // uploads a catalog that names it, which after a daemon
                // restart happens by itself within about a minute.
                "recipe_unavailable" | "recipe_timeout_too_long" => Status::Precondition,
                "busy" => Status::RetryClean,
                "cooldown" | "rate_capped" => Status::RetryLater,
                "no_window" | "no_such_request" => Status::AuthNeedsHuman,
                // Sign-in: the key, the daemon's `[callers]` table or this
                // machine's clock needs a person.
                "unsigned" | "wrong_caller" | "stale_signature" | "clock_skew" => {
                    Status::AuthNeedsHuman
                }
                "key_mismatch" | "nonce_mismatch" | "scope_mismatch" => Status::AuthDenied,
                // `shoephoned remote`: the operator has to find the token.
                "bad_admin_token" => Status::AuthNeedsHuman,
                _ if *http >= 500 => Status::RetryUnknown,
                _ => Status::Permanent,
            },
        }
    }
}

impl Error {
    /// True when the daemon has no such route: a 404 whose body is not an
    /// error document. A refusal the daemon wrote itself (`unknown_host`,
    /// `no_such_job`) carries its own code and is not this.
    pub fn is_missing_route(&self) -> bool {
        matches!(self, Error::Daemon { http: 404, reply } if reply.code == "http_404")
    }
}

impl From<ureq::Error> for Error {
    fn from(e: ureq::Error) -> Self {
        match e {
            ureq::Error::HostNotFound
            | ureq::Error::ConnectionFailed
            | ureq::Error::Tls(_)
            | ureq::Error::Rustls(_) => Error::Unreachable(e.to_string()),
            // Resolve and Connect fire before this process has sent a
            // single byte of the request, so the daemon was never reached.
            // Every later phase -- sending the body, waiting on the
            // response, reading it back -- can time out after the daemon
            // already acted on the request.
            ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => {
                Error::Unreachable(e.to_string())
            }
            // A refused connection (nobody listening, or a firewall
            // rejecting outright) fails synchronously in the OS before any
            // request bytes exist to send; every other I/O error can
            // happen mid-request, after bytes are already on the wire.
            ureq::Error::Io(ref io) if io.kind() == std::io::ErrorKind::ConnectionRefused => {
                Error::Unreachable(e.to_string())
            }
            ureq::Error::Timeout(_) | ureq::Error::Io(_) => Error::Ambiguous(e.to_string()),
            other => Error::Protocol(other.to_string()),
        }
    }
}

/// Whether `host`, as a URL names it, is this machine: the word `localhost`
/// or a loopback address. Every rule about plain http asks this.
pub(crate) fn loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// `base` as the `url` crate reads it, which is what the rules judge, so that
/// what is connected to is the same host: `127.1` becomes `127.0.0.1`.
pub(crate) fn as_parsed(base: &str) -> String {
    let parsed = Url::parse(base).ok();
    match parsed.filter(|u| matches!(u.scheme(), "http" | "https")) {
        Some(url) => url.as_str().trim_end_matches('/').to_owned(),
        None => base.trim_end_matches('/').to_owned(),
    }
}

/// Whether `url` is plain http, and if so whether only to this machine.
pub fn plain_http(url: &str) -> Option<PlainHttp> {
    let Ok(parsed) = Url::parse(url) else {
        // Not readable here, so not to be taken for this machine.
        let plain = url.get(..7)?.eq_ignore_ascii_case("http://");
        return plain.then_some(PlainHttp::Elsewhere);
    };
    (parsed.scheme() == "http").then(|| {
        if parsed.host_str().is_some_and(loopback_host) {
            PlainHttp::ThisMachine
        } else {
            PlainHttp::Elsewhere
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlainHttp {
    ThisMachine,
    Elsewhere,
}

fn agent_config(timeout: Duration, base: &str) -> ureq::config::Config {
    agent_builder(timeout, base).build()
}

/// What every client of the daemon at `base` is built from. rustls with the
/// platform verifier, so a private CA in the machine's trust store works.
pub(crate) fn agent_builder(
    timeout: Duration,
    base: &str,
) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    // A redirect is an answer, and a refusal ([`decode`]): what is sent goes
    // where the operator said and nowhere else.
    let config = Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_global(Some(timeout))
        .tls_config(tls)
        .user_agent(concat!("shoephone/", env!("CARGO_PKG_VERSION")));
    // A proxy from the environment would be sent, in the clear, what was
    // meant to stay on this machine.
    if plain_http(base) == Some(PlainHttp::ThisMachine) {
        config.proxy(None)
    } else {
        config
    }
}

pub struct Client {
    agent: Agent,
    base: String,
    /// The caller's name and key, when requests are signed.
    signer: Option<(String, PrivateKey)>,
}

impl Client {
    pub fn new(base: &str) -> Self {
        Self::with_timeout(base, Duration::from_secs(15))
    }

    /// Like [`Client::new`], but with an explicit global timeout instead of
    /// the default 15 seconds. For tests that need a short one.
    pub fn with_timeout(base: &str, timeout: Duration) -> Self {
        let base = &as_parsed(base);
        Self {
            agent: agent_config(timeout, base).into(),
            base: base.to_owned(),
            signer: None,
        }
    }

    /// Sign every request as `caller` with `key`. A daemon that asks no
    /// caller to sign ignores it.
    pub fn signed_by(mut self, caller: &str, key: PrivateKey) -> Self {
        self.signer = Some((caller.to_owned(), key));
        self
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// The headers that sign one request.
    fn signature(
        key: &(String, PrivateKey),
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<[(&'static str, String); 4], Error> {
        let (caller, key) = key;
        let timestamp = unix_now();
        let nonce = fresh_nonce();
        let message = CALLER.canonical(method, path, body, None, timestamp, &nonce);
        let signature = CALLER
            .sign(key, &message)
            .map_err(|e| Error::Protocol(format!("signing the request: {e}")))?;
        Ok([
            (CALLER.name_header, caller.clone()),
            (CALLER.signature_header, signature),
            (CALLER.timestamp_header, timestamp.to_string()),
            (CALLER.nonce_header, nonce),
        ])
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, Error> {
        let mut req = self.agent.get(self.url(path));
        if let Some(signer) = &self.signer {
            for (k, v) in Self::signature(signer, "GET", path, b"")? {
                req = req.header(k, v);
            }
        }
        decode(req.call()?)
    }

    fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl serde::Serialize,
    ) -> Result<T, Error> {
        let req = self.agent.post(self.url(path));
        let Some(signer) = &self.signer else {
            return decode(req.send_json(body)?);
        };
        // The signature is over the bytes sent, so they are made once.
        let bytes = serde_json::to_vec(body).map_err(|e| Error::Protocol(e.to_string()))?;
        let mut req = req.header("content-type", "application/json");
        for (k, v) in Self::signature(signer, "POST", path, &bytes)? {
            req = req.header(k, v);
        }
        decode(req.send(&bytes[..])?)
    }

    pub fn status(&self) -> Result<StatusReply, Error> {
        self.get("/api/status")
    }

    pub fn request(&self, body: &RequestBody) -> Result<RequestReply, Error> {
        self.post("/api/request", body)
    }

    pub fn poll(&self, id: u64) -> Result<RequestState, Error> {
        self.get(&format!("/api/request/{id}"))
    }

    pub fn issue(&self, host: &str, public_key: &str) -> Result<IssueReply, Error> {
        self.post(
            "/api/issue",
            &IssueBody {
                host: host.to_owned(),
                public_key: public_key.to_owned(),
            },
        )
    }

    pub fn kill(&self, host: &str) -> Result<(), Error> {
        let _: serde_json::Value = self.post(
            "/api/kill",
            &KillBody {
                host: Some(host.to_owned()),
                project: None,
            },
        )?;
        Ok(())
    }

    pub fn trust(&self, body: &TrustBody) -> Result<JobReply, Error> {
        self.post("/api/trust", body)
    }

    pub fn apply(&self, body: &ApplyBody) -> Result<JobReply, Error> {
        self.post("/api/apply", body)
    }

    /// File a recipe request; see `POST /api/run`.
    pub fn run(&self, body: &RunBody) -> Result<JobReply, Error> {
        self.post("/api/run", body)
    }

    /// The recipes that can be asked for now; see `GET /api/recipes`.
    pub fn recipes(&self) -> Result<RecipesReply, Error> {
        self.get("/api/recipes")
    }

    pub fn attest(&self, body: &AttestBody) -> Result<AttestReply, Error> {
        self.post("/api/attest", body)
    }

    pub fn attest_poll(&self, id: u64) -> Result<AttestStatus, Error> {
        self.get(&format!("/api/attest/{id}"))
    }

    pub fn job(&self, id: u64) -> Result<JobStatus, Error> {
        self.get(&format!("/api/job/{id}"))
    }

    /// Stop a Terraform project's job; see `POST /api/kill`.
    pub fn kill_project(&self, project: &str) -> Result<(), Error> {
        let _: serde_json::Value = self.post(
            "/api/kill",
            &KillBody {
                host: None,
                project: Some(project.to_owned()),
            },
        )?;
        Ok(())
    }
}

pub(crate) fn decode<T: DeserializeOwned>(
    mut resp: ureq::http::Response<ureq::Body>,
) -> Result<T, Error> {
    let http = resp.status().as_u16();
    if resp.status().is_redirection() {
        let to = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .and_then(scheme_and_host);
        return Err(Error::Redirected { http, to });
    }
    let text = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| Error::Protocol(e.to_string()))?;
    if (200..300).contains(&http) {
        return serde_json::from_str(&text).map_err(|e| Error::Protocol(format!("{e}: {text}")));
    }
    let mut reply = serde_json::from_str::<ErrorReply>(&text).unwrap_or(ErrorReply {
        code: format!("http_{http}"),
        error: if text.trim().is_empty() {
            format!("HTTP {http}")
        } else {
            text.trim().to_owned()
        },
        until: None,
        now: None,
    });
    if reply.code == "clock_skew"
        && let Some(daemons) = reply.now
    {
        reply.error = clock_message(unix_now(), daemons);
    }
    Err(Error::Daemon { http, reply })
}

/// The scheme and host of an absolute address, without the user, port, path
/// or query it may carry. `None` for a relative one.
fn scheme_and_host(location: &str) -> Option<String> {
    let uri: ureq::http::Uri = location.parse().ok()?;
    Some(format!("{}://{}", uri.scheme_str()?, uri.host()?))
}

/// What a person is told when the daemon refuses a request's time.
fn clock_message(ours: u64, daemons: u64) -> String {
    let way = if ours < daemons { "behind" } else { "ahead of" };
    format!(
        "this machine's clock is {} s {way} the daemon's; set the clock and try again",
        ours.abs_diff(daemons)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::config::check_daemon_url;

    fn daemon(code: &str, http: u16) -> Error {
        Error::Daemon {
            http,
            reply: ErrorReply {
                code: code.into(),
                error: String::new(),
                until: None,
                now: None,
            },
        }
    }

    /// The runner, `shoephoned remote` and the CLI say the same of every
    /// way of writing an address.
    #[test]
    fn every_rule_about_plain_http_reads_an_address_alike() {
        for (host, here) in [
            ("127.0.0.1", true),
            ("127.0.0.2", true),
            ("127.1", true),
            ("0x7f.0.0.1", true),
            ("127.0.0.1.", true),
            ("[::1]", true),
            ("localhost", true),
            ("LocalHost", true),
            ("localhost.", false),
            ("[::ffff:127.0.0.1]", false),
            ("127.0.0.1.example.internal", false),
            ("0.0.0.0", false),
            ("10.0.0.1", false),
        ] {
            let url = format!("http://{host}:7391");
            let said = plain_http(&url) == Some(PlainHttp::ThisMachine);
            assert_eq!(said, here, "{url}");
            assert_eq!(check_daemon_url(&url).is_ok(), here, "{url}");
            assert_eq!(crate::remote::daemon_url(&url).is_ok(), here, "{url}");
        }
        assert_eq!(as_parsed("HTTP://127.1:9/"), "http://127.0.0.1:9");
        assert_eq!(plain_http("https://approve.example"), None);
        assert_eq!(plain_http("http://[nonsense"), Some(PlainHttp::Elsewhere));
    }

    #[test]
    fn sign_in_refusals_need_a_person() {
        for code in ["unsigned", "wrong_caller", "stale_signature", "clock_skew"] {
            assert_eq!(daemon(code, 401).status(), Status::AuthNeedsHuman, "{code}");
        }
    }

    #[test]
    fn a_clock_difference_says_which_way() {
        assert!(clock_message(100, 700).contains("600 s behind"));
        assert!(clock_message(700, 100).contains("600 s ahead of"));
    }

    #[test]
    fn job_refusals_are_permanent() {
        for code in [
            "unknown_project",
            "no_trusted_revision",
            "manifest_too_large",
            "manifest_type",
            "destroy_not_requested",
            "inconsistent_scope",
            "archive_too_large",
            "bad_archive",
            "stale_baseline",
        ] {
            assert_eq!(daemon(code, 400).status(), Status::Permanent, "{code}");
        }
    }

    #[test]
    fn recipe_refusals_map_to_the_documented_exit_codes() {
        for (code, http, want) in [
            ("unknown_recipe", 400, Status::Permanent),
            ("params_too_large", 413, Status::Permanent),
            ("reason_required", 400, Status::Permanent),
            ("recipe_unavailable", 409, Status::Precondition),
            ("recipe_timeout_too_long", 409, Status::Precondition),
            ("busy", 409, Status::RetryClean),
            ("cooldown", 429, Status::RetryLater),
            ("rate_capped", 429, Status::RetryLater),
        ] {
            assert_eq!(daemon(code, http).status(), want, "{code}");
        }
    }

    #[test]
    fn only_a_404_with_no_error_document_is_a_missing_route() {
        assert!(daemon("http_404", 404).is_missing_route());
        assert!(!daemon("no_such_job", 404).is_missing_route());
        assert!(!daemon("unknown_host", 404).is_missing_route());
        assert!(!daemon("http_502", 502).is_missing_route());
        assert!(!Error::Unreachable("x".into()).is_missing_route());
    }

    #[test]
    fn what_the_daemon_wrote_is_made_safe_before_it_is_shown() {
        let refusal = Error::Daemon {
            http: 400,
            reply: ErrorReply {
                code: "bad\u{1b}[2J".into(),
                error: "gone\u{1b}[1Aand\u{202e}back\nnext".into(),
                until: None,
                now: None,
            },
        };
        assert_eq!(refusal.to_string(), "gone?[1Aand?back?next (bad?[2J)");
        let nonsense = Error::Protocol("EOF: <html>\u{7}\r\n".into());
        assert_eq!(
            nonsense.to_string(),
            "unexpected reply from daemon: EOF: <html>???"
        );
        // Plain text is left as it was.
        let plain = daemon("busy", 409);
        assert_eq!(plain.to_string(), " (busy)");
    }

    #[test]
    fn the_agent_verifies_tls_with_the_platform_verifier() {
        let config = agent_config(Duration::from_secs(1), "https://approve.example");
        assert!(matches!(
            config.tls_config().root_certs(),
            RootCerts::PlatformVerifier
        ));
    }

    #[test]
    fn refusals_map_to_the_documented_exit_codes() {
        assert_eq!(daemon("busy", 409).status(), Status::RetryClean);
        assert_eq!(daemon("cooldown", 429).status(), Status::RetryLater);
        assert_eq!(daemon("rate_capped", 429).status(), Status::RetryLater);
        assert_eq!(daemon("unknown_host", 404).status(), Status::Permanent);
        assert_eq!(daemon("no_window", 404).status(), Status::AuthNeedsHuman);
        assert_eq!(daemon("key_mismatch", 403).status(), Status::AuthDenied);
        assert_eq!(
            daemon("bad_admin_token", 401).status(),
            Status::AuthNeedsHuman
        );
        assert_eq!(daemon("internal", 500).status(), Status::RetryUnknown);
        assert_eq!(daemon("http_502", 502).status(), Status::RetryUnknown);
        // The Worker's two: a call it did not answer may have changed things,
        // and a failed commit is not proof that the call did nothing.
        for code in ["call_unanswered", "storage_failed"] {
            assert_eq!(daemon(code, 503).status(), Status::RetryUnknown);
        }
        assert_eq!(Error::Unreachable("x".into()).status(), Status::Unreachable);
    }
}
