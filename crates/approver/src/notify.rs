// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The content-free push to the approver's phone: what it says and the HTTP
//! request that carries it. Sending is the host's work
//! ([`crate::host::Host::deliver`]).
//!
//! Every ledger event reaches the phone as a push: a request arriving, a
//! window opening, a certificate issued, a request declined or timed out,
//! a window killed, and every step of a Terraform trust or apply job. That is the design's audit rule -- the daemon's own
//! ledger is worthless once the daemon is compromised, but a push already
//! delivered stays on the phone. The payload is one fixed sentence and
//! never carries the host, the scope, or anything else from the request:
//! the phone fetches the state from the daemon. A forged or replayed push
//! at worst opens the page onto an empty list.

use crate::host::{Duration, SystemTime};
use std::path::PathBuf;
use std::sync::Mutex;

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "test-hooks", derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyConfig {
    /// The topic URL, e.g. `https://ntfy.example.internal/shoephone`.
    pub url: String,
    /// Bearer token for a protected topic. Optional.
    #[serde(default)]
    pub token: Option<String>,
    /// Where the notification takes the phone; normally `rp_origin`.
    #[serde(default)]
    pub click: Option<String>,
}

/// What the phone is told. Each variant is one fixed sentence; nothing
/// from the request or the grant is ever interpolated into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Push {
    /// A request is pending and the person should open the page.
    RequestWaiting,
    /// A window opened. Every enrolled device hears this, so an approval
    /// tapped on one device is visible on all of them.
    WindowOpened,
    /// A window was killed from the page.
    WindowKilled,
    /// A certificate was signed: the first one in a window, or a renewal.
    CertificateIssued,
    /// A pending request was declined, from the page or by a kill.
    RequestDeclined,
    /// A pending request expired with no answer.
    RequestTimedOut,
    /// A code change to a Terraform project is waiting to be trusted.
    TrustWaiting,
    /// A Terraform plan is waiting to be applied.
    ApplyWaiting,
    /// A code change was trusted.
    Trusted,
    /// A runner began reviewing a trust or planning an apply.
    PlanStarted,
    /// A trust, apply or recipe request ended without a scope for the
    /// approver.
    PlanRefused,
    /// A plan was applied.
    Applied,
    /// A claimed trust or apply failed part way.
    ApplyFailed,
    /// A claimed job may have run; the daemon cannot say how it ended.
    OutcomeUnknown,
    /// A trust, apply or recipe request was filed. Silent on purpose:
    /// nobody is asked until the plan or the command is ready, and
    /// `TrustWaiting`, `ApplyWaiting` or `RecipeWaiting` says so then.
    JobRequested,
    /// The approver approved a trust, an apply or a recipe.
    JobApproved,
    /// A trust or apply was cancelled from the page. (Nothing cancels a
    /// recipe request this way yet.)
    JobKilled,
    /// A runner began checking a recipe request.
    RecipeStarted,
    /// A recipe's command is waiting for the approver.
    RecipeWaiting,
    /// A recipe's command ran and exited 0.
    RecipeRan,
    /// A recipe's command ran and failed, or could not be started after it
    /// was approved.
    RecipeFailed,
    /// An approver device was enrolled. Every device is told, whatever
    /// kinds it asked for.
    DeviceAdded,
    /// An approver device was removed. Every device that remains is told,
    /// whatever kinds it asked for.
    DeviceRemoved,
}

impl Push {
    /// The name the app sees in the payload and sends back in its list of
    /// wanted kinds. Stable; the app maps it to its own wording.
    pub fn kind(self) -> &'static str {
        match self {
            Push::RequestWaiting => "request_waiting",
            Push::WindowOpened => "window_opened",
            Push::WindowKilled => "window_killed",
            Push::CertificateIssued => "certificate_issued",
            Push::RequestDeclined => "request_declined",
            Push::RequestTimedOut => "request_timed_out",
            Push::TrustWaiting => "trust_waiting",
            Push::ApplyWaiting => "apply_waiting",
            Push::Trusted => "trusted",
            Push::PlanStarted => "plan_started",
            Push::PlanRefused => "plan_refused",
            Push::Applied => "applied",
            Push::ApplyFailed => "apply_failed",
            Push::OutcomeUnknown => "outcome_unknown",
            Push::JobRequested => "job_requested",
            Push::JobApproved => "job_approved",
            Push::JobKilled => "job_killed",
            Push::RecipeStarted => "recipe_started",
            Push::RecipeWaiting => "recipe_waiting",
            Push::RecipeRan => "recipe_ran",
            Push::RecipeFailed => "recipe_failed",
            Push::DeviceAdded => "device_added",
            Push::DeviceRemoved => "device_removed",
        }
    }

    pub const ALL: [Push; 23] = [
        Push::RequestWaiting,
        Push::WindowOpened,
        Push::WindowKilled,
        Push::CertificateIssued,
        Push::RequestDeclined,
        Push::RequestTimedOut,
        Push::TrustWaiting,
        Push::ApplyWaiting,
        Push::Trusted,
        Push::PlanStarted,
        Push::PlanRefused,
        Push::Applied,
        Push::ApplyFailed,
        Push::OutcomeUnknown,
        Push::JobRequested,
        Push::JobApproved,
        Push::JobKilled,
        Push::RecipeStarted,
        Push::RecipeWaiting,
        Push::RecipeRan,
        Push::RecipeFailed,
        Push::DeviceAdded,
        Push::DeviceRemoved,
    ];

    /// Sent to a device whatever kinds it asked for: who may approve is not
    /// something to turn off.
    pub fn is_for_everyone(self) -> bool {
        matches!(self, Push::DeviceAdded | Push::DeviceRemoved)
    }

    /// The one sentence shown.
    pub fn body(self) -> &'static str {
        match self {
            Push::RequestWaiting => "A request is waiting for your approval.",
            Push::WindowOpened => "An authorization is now active.",
            Push::WindowKilled => "An authorization was terminated.",
            Push::CertificateIssued => "A certificate was issued.",
            Push::RequestDeclined => "A request was declined.",
            Push::RequestTimedOut => "A request expired without an answer.",
            Push::TrustWaiting => "A code change is waiting for your approval.",
            Push::ApplyWaiting => "A plan is waiting for your approval.",
            Push::Trusted => "A code change was trusted.",
            Push::PlanStarted => "Planning started.",
            Push::PlanRefused => "A request was refused.",
            Push::Applied => "A plan was applied.",
            Push::ApplyFailed => "A change failed part way.",
            Push::OutcomeUnknown => "A change ended with an unknown outcome.",
            Push::JobRequested => "A request was filed.",
            Push::JobApproved => "A request was approved.",
            Push::JobKilled => "A request was cancelled.",
            Push::RecipeStarted => "A command request is being checked.",
            Push::RecipeWaiting => "A command is waiting for your approval.",
            Push::RecipeRan => "A command ran.",
            Push::RecipeFailed => "A command failed.",
            Push::DeviceAdded => "An approver device was added.",
            Push::DeviceRemoved => "An approver device was removed.",
        }
    }

    /// Only a request, a code change, a plan or a command waiting on the
    /// person asks for them. Everything else is the audit record: it should
    /// land on the phone, not interrupt.
    fn is_record(self) -> bool {
        !matches!(
            self,
            Push::RequestWaiting | Push::TrustWaiting | Push::ApplyWaiting | Push::RecipeWaiting
        )
    }

    /// The ntfy topic's priority.
    pub fn priority(self) -> &'static str {
        if self.is_record() { "default" } else { "high" }
    }

    /// The APNs interruption level. A waiting request is time-sensitive so
    /// it breaks through a Focus. A window opening or closing is ordinary,
    /// and so are a failed apply and an unknown outcome: those are records,
    /// but they mean the real state needs checking, so they make a sound and
    /// reach a paired watch. The rest are passive: they go into the
    /// notification list without lighting the screen, and a passive
    /// notification never alerts on a watch.
    fn interruption_level(self) -> &'static str {
        match self {
            Push::RequestWaiting
            | Push::TrustWaiting
            | Push::ApplyWaiting
            | Push::RecipeWaiting => "time-sensitive",
            Push::WindowOpened
            | Push::WindowKilled
            | Push::JobApproved
            | Push::JobKilled
            | Push::ApplyFailed
            | Push::RecipeFailed
            | Push::OutcomeUnknown
            | Push::DeviceAdded
            | Push::DeviceRemoved => "active",
            Push::CertificateIssued
            | Push::RequestDeclined
            | Push::RequestTimedOut
            | Push::Trusted
            | Push::PlanStarted
            | Push::PlanRefused
            | Push::Applied
            | Push::RecipeStarted
            | Push::RecipeRan
            | Push::JobRequested => "passive",
        }
    }

    fn tags(self) -> &'static str {
        match self {
            Push::RequestWaiting => "phone",
            Push::WindowOpened => "unlock",
            Push::WindowKilled => "no_entry",
            Push::CertificateIssued => "key",
            Push::RequestDeclined => "x",
            Push::RequestTimedOut => "hourglass",
            Push::TrustWaiting => "lock",
            Push::ApplyWaiting => "construction",
            Push::Trusted => "white_check_mark",
            Push::PlanStarted => "gear",
            Push::PlanRefused => "stop_sign",
            Push::Applied => "tada",
            Push::ApplyFailed => "warning",
            Push::OutcomeUnknown => "question",
            Push::JobRequested => "inbox_tray",
            Push::JobApproved => "thumbsup",
            Push::JobKilled => "no_entry_sign",
            Push::RecipeStarted => "mag",
            Push::RecipeWaiting => "scroll",
            Push::RecipeRan => "checkered_flag",
            Push::RecipeFailed => "rotating_light",
            Push::DeviceAdded => "iphone",
            Push::DeviceRemoved => "no_mobile_phones",
        }
    }
}

/// A request for the host to send, as a POST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRequest {
    pub channel: Channel,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Which service a [`PushRequest`] is for, which decides how its answer is
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Ntfy,
    Apns,
}

impl PushRequest {
    /// The line to log about this request's answer, `None` when it was
    /// accepted. [`outcome`], naming what this request knows: that the token
    /// was a Live Activity's. Never the address, which can be a secret.
    pub fn outcome(&self, status: u16, body: &[u8]) -> Option<String> {
        let line = outcome(self.channel, status, body)?;
        let activity = self.channel == Channel::Apns
            && unregistered(status, body)
            && self.headers.iter().any(|(_, v)| v == "liveactivity");
        Some(if activity {
            "shoephoned: apns rejected a Live Activity token as unregistered; dropped".into()
        } else {
            line
        })
    }
}

/// What to log about an answer; `None` when it was accepted.
pub fn outcome(channel: Channel, status: u16, body: &[u8]) -> Option<String> {
    match channel {
        Channel::Ntfy => {
            (!(200..300).contains(&status)).then(|| format!("shoephoned: push: HTTP {status}"))
        }
        Channel::Apns if status == 200 => None,
        // Apple says the token is dead; the app registers a fresh one on its
        // next launch.
        Channel::Apns if unregistered(status, body) => Some(
            "shoephoned: apns rejected a device token as unregistered; the app re-registers on launch"
                .into(),
        ),
        // Apple's own words, which are a short reason. Nothing makes a server
        // keep them short, so the line does.
        Channel::Apns => Some(format!(
            "shoephoned: apns HTTP {status}: {}",
            String::from_utf8_lossy(body)
                .chars()
                .take(MAX_REPLY_CHARS)
                .collect::<String>()
        )),
    }
}

/// The most of a refusal's reply that goes into a log line.
const MAX_REPLY_CHARS: usize = 200;

fn unregistered(status: u16, body: &[u8]) -> bool {
    status == 410 || (status == 400 && String::from_utf8_lossy(body).contains("BadDeviceToken"))
}

/// The push to the configured ntfy topic.
#[derive(Debug, Clone)]
pub struct Notifier {
    config: NotifyConfig,
}

impl Notifier {
    pub fn new(config: NotifyConfig) -> Self {
        Self { config }
    }

    /// The request for one push. Failures to send it are reported, never
    /// retried: a missed push costs the person a glance at the page, and a
    /// request times out on its own.
    pub fn request(&self, push: Push) -> PushRequest {
        let mut headers = vec![
            header("Title", "shoephone"),
            header("Priority", push.priority()),
            header("Tags", push.tags()),
        ];
        if let Some(t) = &self.config.token {
            headers.push(header("Authorization", format!("Bearer {t}")));
        }
        if let Some(c) = &self.config.click {
            headers.push(header("Click", c));
        }
        PushRequest {
            channel: Channel::Ntfy,
            url: self.config.url.clone(),
            headers,
            body: push.body().as_bytes().to_vec(),
        }
    }
}

fn header(name: &str, value: impl Into<String>) -> (String, String) {
    (name.to_owned(), value.into())
}

/// APNs, spoken directly: one HTTP/2 POST per device token, authenticated
/// with an ES256 token minted from the developer account's `.p8` key. The
/// payload is content-free, like the topic push; the app fetches what is
/// pending when it opens. Delivery is best effort and the loop never
/// depends on it.
#[cfg_attr(feature = "test-hooks", derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApnsConfig {
    /// The `.p8` auth key from the developer portal, root-only on disk.
    pub key_file: PathBuf,
    /// The key's id, shown beside it in the portal.
    pub key_id: String,
    /// The developer team id.
    pub team_id: String,
    /// The app's bundle id.
    pub topic: String,
    /// Use the sandbox gateway. True for a development-signed app, which
    /// is what an app installed from Xcode is; false for App Store and
    /// TestFlight builds.
    #[serde(default)]
    pub sandbox: bool,
}

pub struct Apns {
    config: ApnsConfig,
    key: EncodingKey,
    /// The bearer token and when it was minted. Apple asks that one be
    /// reused for at least twenty minutes and refuses any older than an
    /// hour, so this is regenerated at fifty.
    bearer: Mutex<Option<(String, SystemTime)>>,
}

#[derive(Serialize)]
struct Claims {
    iss: String,
    iat: u64,
}

const BEARER_LIFETIME: Duration = Duration::from_secs(50 * 60);

/// How long APNs keeps retrying a push that asks for an answer. A little
/// over the default pending timeout of five minutes.
const WAITING_TTL: Duration = Duration::from_secs(10 * 60);

/// How long APNs keeps retrying a record.
const RECORD_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Seconds from the Unix epoch to 2001-01-01, Apple's reference date.
const APPLE_REFERENCE_DATE: i64 = 978_307_200;

impl Apns {
    /// `pem` is the text of `config.key_file`.
    pub fn new(config: ApnsConfig, pem: &str) -> Result<Self, String> {
        let key = EncodingKey::from_ec_pem(pem.as_bytes())
            .map_err(|e| format!("apns key_file {}: {e}", config.key_file.display()))?;
        Ok(Self {
            config,
            key,
            bearer: Mutex::new(None),
        })
    }

    pub fn gateway(&self) -> &'static str {
        if self.config.sandbox {
            "https://api.sandbox.push.apple.com"
        } else {
            "https://api.push.apple.com"
        }
    }

    pub fn topic(&self) -> &str {
        &self.config.topic
    }

    /// The JWT for the `authorization` header, minted or reused.
    pub fn bearer(&self, now: SystemTime) -> Result<String, String> {
        let mut cached = self.bearer.lock().expect("apns bearer lock");
        if let Some((token, minted)) = &*cached
            && now.duration_since(*minted).unwrap_or(Duration::MAX) < BEARER_LIFETIME
        {
            return Ok(token.clone());
        }
        let iat = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.config.key_id.clone());
        let claims = Claims {
            iss: self.config.team_id.clone(),
            iat,
        };
        let token = jsonwebtoken::encode(&header, &claims, &self.key)
            .map_err(|e| format!("apns jwt: {e}"))?;
        *cached = Some((token.clone(), now));
        Ok(token)
    }

    /// The notification body: a title, one sentence, a sound, and the badge
    /// count. Nothing about the request itself -- no host, no reason, no
    /// requester -- which is the property worth keeping; the count says only
    /// how many things are waiting on the person (a pending request, a
    /// waiting job), and the body already announces that there is one. Open
    /// windows do not count: the Live Activity shows those, and the badge is
    /// for what waits on the person. The interruption level is
    /// `Push::interruption_level`: passive records go into the notification
    /// list, where the record is kept, without lighting the screen, because
    /// a renewal every quarter hour must not become the noise that trains
    /// the person to stop looking.
    ///
    /// The badge is here rather than left to the app because the app only
    /// polls while it is in front: a push arriving at a closed app would set
    /// no badge at all, which is most of the time and most of the point.
    pub fn payload(push: Push, badge: u64) -> serde_json::Value {
        let level = push.interruption_level();
        serde_json::json!({
            "aps": {
                "alert": { "title": "shoephone", "body": push.body() },
                "sound": "default",
                "interruption-level": level,
                "badge": badge,
            },
            "shoephone": { "kind": push.kind() }
        })
    }

    /// `apns-priority`. Anything that should make a sound goes at 10, sent
    /// at once. Apple may hold a priority-5 push for power reasons and
    /// deliver it in a burst later; by then the phone is often unlocked,
    /// and an iPhone that is unlocked keeps the notification instead of
    /// passing it to the watch. Only passive records, which never alert,
    /// can wait.
    pub fn priority(push: Push) -> &'static str {
        if push.interruption_level() == "passive" {
            "5"
        } else {
            "10"
        }
    }

    /// `apns-expiration`, in Unix seconds. With a nonzero value APNs stores
    /// a push it cannot deliver at once (the phone asleep off Wi-Fi, in a
    /// dead spot) and retries until then; without the header, storage is
    /// left to Apple's unstated policy. A waiting request is worth
    /// delivering only while it can still be answered; a record is worth a
    /// day.
    pub fn expiration(push: Push, now: SystemTime) -> u64 {
        let ttl = if push.is_record() {
            RECORD_TTL
        } else {
            WAITING_TTL
        };
        now.duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            + ttl.as_secs()
    }

    pub fn collapse_id(push: Push) -> Option<&'static str> {
        (!push.is_record()).then(|| push.tags())
    }

    /// The body of the push that ends a Live Activity. It names no host and
    /// no principal, like every other push here; the activity's own
    /// attributes already live on the phone.
    ///
    /// `endsAt` is the window's end as seconds since 2001-01-01, not the Unix
    /// epoch: ActivityKit decodes `content-state` with `JSONDecoder`'s default
    /// date strategy, which reads a number as that reference date. `timestamp`
    /// and `dismissal-date` are Unix seconds, as APNs wants them.
    pub fn activity_end_payload(now: SystemTime, ends_at: SystemTime) -> serde_json::Value {
        let unix = |t: SystemTime| {
            t.duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64)
        };
        let now = unix(now);
        serde_json::json!({
            "aps": {
                "timestamp": now,
                "event": "end",
                "dismissal-date": now,
                "content-state": { "endsAt": unix(ends_at) - APPLE_REFERENCE_DATE },
            }
        })
    }

    /// The push that ends the Live Activity behind `token`, whose window
    /// ended at `ends_at`.
    pub fn activity_end_request(
        &self,
        token: &str,
        ends_at: SystemTime,
        now: SystemTime,
    ) -> Result<PushRequest, String> {
        self.end_activity_request_at(self.gateway(), token, ends_at, now)
    }

    /// [`Apns::activity_end_request`] to a gateway other than Apple's, for
    /// tests.
    pub fn end_activity_request_at(
        &self,
        gateway: &str,
        token: &str,
        ends_at: SystemTime,
        now: SystemTime,
    ) -> Result<PushRequest, String> {
        let headers = vec![
            header(
                "apns-topic",
                format!("{}.push-type.liveactivity", self.config.topic),
            ),
            header("apns-push-type", "liveactivity"),
            header("apns-priority", "10"),
        ];
        let body = Self::activity_end_payload(now, ends_at);
        self.to_device(gateway, token, now, headers, &body)
    }

    /// The push of one event to the device with `token`.
    pub fn request(
        &self,
        push: Push,
        token: &str,
        badge: u64,
        now: SystemTime,
    ) -> Result<PushRequest, String> {
        let mut headers = vec![
            header("apns-topic", &self.config.topic),
            header("apns-push-type", "alert"),
            header("apns-priority", Self::priority(push)),
            header("apns-expiration", Self::expiration(push, now).to_string()),
        ];
        // A collapse id makes the phone replace the previous notification of
        // the same id. Right for "a request is waiting", where only the
        // latest matters; wrong for a record, where the second issuance
        // replacing the first would erase exactly the history this exists
        // to keep.
        if let Some(id) = Self::collapse_id(push) {
            headers.push(header("apns-collapse-id", id));
        }
        let body = Self::payload(push, badge);
        self.to_device(self.gateway(), token, now, headers, &body)
    }

    /// One POST for one device token, authenticated as this developer.
    fn to_device(
        &self,
        gateway: &str,
        token: &str,
        now: SystemTime,
        mut headers: Vec<(String, String)>,
        body: &serde_json::Value,
    ) -> Result<PushRequest, String> {
        headers.insert(
            0,
            header("authorization", format!("Bearer {}", self.bearer(now)?)),
        );
        headers.push(header("content-type", "application/json"));
        Ok(PushRequest {
            channel: Channel::Apns,
            url: format!("{gateway}/3/device/{token}"),
            headers,
            body: serde_json::to_vec(body).map_err(|e| format!("apns: {e}"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_reply_to_a_refused_push_is_cut() {
        let body = "x".repeat(10_000);
        let line = outcome(Channel::Apns, 500, body.as_bytes()).unwrap();
        assert_eq!(
            line,
            format!("shoephoned: apns HTTP 500: {}", "x".repeat(MAX_REPLY_CHARS))
        );
    }

    /// The request's headers and body as one lowercase text, one header to a
    /// line.
    fn rendered(request: &PushRequest) -> String {
        let mut text = String::from("\r\n");
        for (name, value) in &request.headers {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        text.push_str("\r\n");
        text.push_str(&String::from_utf8_lossy(&request.body));
        text.to_ascii_lowercase()
    }

    #[test]
    fn every_push_is_fixed_text_with_the_headers_and_nothing_else() {
        for push in Push::ALL {
            let body = push.body();
            let n = Notifier::new(NotifyConfig {
                url: "http://127.0.0.1:1/shoephone".into(),
                token: Some("s3cret-token".into()),
                click: Some("https://approve.example.internal".into()),
            });
            let request = n.request(push);
            assert_eq!(request.channel, Channel::Ntfy);
            assert_eq!(request.url, "http://127.0.0.1:1/shoephone");
            assert_eq!(request.body, body.as_bytes());
            let lower = rendered(&request);
            assert!(lower.contains("\r\ntitle: shoephone\r\n"), "{lower}");
            assert!(
                lower.contains("\r\nauthorization: bearer s3cret-token\r\n"),
                "{lower}"
            );
            assert!(
                lower.contains("\r\nclick: https://approve.example.internal\r\n"),
                "{lower}"
            );
            assert!(
                lower.contains(&format!("\r\npriority: {}\r\n", push.priority())),
                "{lower}"
            );
            // The property that matters: no request detail ever rides along.
            for leak in ["web01", "agent-admin", "scope", "nonce", "serial"] {
                assert!(!lower.contains(leak), "{leak} in push: {lower}");
            }
        }
    }

    #[test]
    fn non_2xx_is_an_error() {
        let n = Notifier::new(NotifyConfig {
            url: "http://127.0.0.1:1/shoephone".into(),
            token: None,
            click: None,
        });
        let request = n.request(Push::RequestWaiting);
        assert!(request.outcome(403, b"").unwrap().contains("HTTP 403"));
        assert!(request.outcome(200, b"").is_none());
        assert!(request.outcome(204, b"").is_none());
    }

    #[test]
    fn an_apns_410_says_the_app_re_registers() {
        for (status, body) in [(410, ""), (400, r#"{"reason":"BadDeviceToken"}"#)] {
            let line = outcome(Channel::Apns, status, body.as_bytes()).unwrap();
            assert!(line.contains("the app re-registers"), "{line}");
        }
        assert_eq!(outcome(Channel::Apns, 200, b""), None);
        assert_eq!(
            outcome(Channel::Apns, 400, b"BadTopic").unwrap(),
            "shoephoned: apns HTTP 400: BadTopic"
        );
    }

    const TEST_P8: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+oKoPfDu7DflZp9l\nfOKPyvzrLjlwKeVXUXXgQCY5nr2hRANCAAS5mnKOiUa2BySN8XGctQKpHZYocfQ/\nWsawjDiBH7HeZz2NDpnF/f3x2j2+VT0soQ250J0rZngMDhnfYg2YrC2H\n-----END PRIVATE KEY-----\n";

    fn apns(dir: &std::path::Path) -> Apns {
        let config = ApnsConfig {
            key_file: dir.join("apns.p8"),
            key_id: "ABC123DEFG".into(),
            team_id: "TEAM000000".into(),
            topic: "example.app".into(),
            sandbox: true,
        };
        Apns::new(config, TEST_P8).unwrap()
    }

    fn b64url_json(part: &str) -> serde_json::Value {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn records_are_quiet_and_never_collapse_onto_each_other() {
        assert_eq!(
            Apns::collapse_id(Push::RequestWaiting),
            Some("phone"),
            "a newer waiting request should replace the stale one"
        );
        for push in Push::ALL.into_iter().filter(|p| p.is_record()) {
            assert_eq!(
                Apns::collapse_id(push),
                None,
                "{push:?} would overwrite the previous record on the phone"
            );
            assert_eq!(push.priority(), "default", "{push:?}");
        }
        for push in [
            Push::CertificateIssued,
            Push::RequestDeclined,
            Push::RequestTimedOut,
        ] {
            assert_eq!(
                Apns::payload(push, 0)["aps"]["interruption-level"],
                "passive",
                "{push:?}"
            );
        }
        let kinds: std::collections::BTreeSet<&str> = Push::ALL.iter().map(|p| p.kind()).collect();
        assert_eq!(kinds.len(), Push::ALL.len(), "kind names must be distinct");
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // a test's key file and clock
    fn bearer_is_es256_with_kid_and_iss_and_is_reused_for_fifty_minutes() {
        let dir = std::env::temp_dir().join(format!("shoephone-apns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = apns(&dir);
        let now = SystemTime::now();
        let first = a.bearer(now).unwrap();
        let parts: Vec<&str> = first.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header = b64url_json(parts[0]);
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "ABC123DEFG");
        let claims = b64url_json(parts[1]);
        assert_eq!(claims["iss"], "TEAM000000");
        assert!(claims["iat"].as_u64().unwrap() > 1_700_000_000);

        assert_eq!(a.bearer(now + Duration::from_secs(49 * 60)).unwrap(), first);
        assert_ne!(a.bearer(now + Duration::from_secs(51 * 60)).unwrap(), first);
        assert_eq!(a.gateway(), "https://api.sandbox.push.apple.com");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn payload_says_nothing_about_the_request_and_only_one_is_time_sensitive() {
        // Renamed from "content free". The payload was never free of
        // content -- it announces that a request is waiting -- and now
        // carries a count as well. The property actually worth holding is
        // narrower and is what this asserts: nothing identifying the
        // request. No host, no reason, no requester, no id.
        let p = Apns::payload(Push::RequestWaiting, 3);
        assert_eq!(p["aps"]["interruption-level"], "time-sensitive");
        assert_eq!(p["aps"]["alert"]["title"], "shoephone");
        assert!(p.to_string().contains("waiting"));
        assert_eq!(p["aps"]["badge"], 3);
        assert_eq!(
            Apns::payload(Push::WindowKilled, 0)["aps"]["interruption-level"],
            "active"
        );
        assert_eq!(
            Apns::payload(Push::WindowKilled, 0)["aps"]["badge"],
            0,
            "a badge of zero clears the icon rather than leaving a stale count"
        );
        let keys: Vec<&str> = p["aps"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["alert", "badge", "interruption-level", "sound"]);
        assert_eq!(p["shoephone"]["kind"], "request_waiting");
        assert_eq!(
            Apns::payload(Push::WindowKilled, 0)["shoephone"]["kind"],
            "window_killed"
        );

        // The whole payload, for every kind, must not name anything about
        // the request. This is the assertion the old name was gesturing at.
        for push in Push::ALL {
            let text = Apns::payload(push, 1).to_string();
            for forbidden in ["web01", "apps", "reason", "requester", "\"id\""] {
                assert!(
                    !text.contains(forbidden),
                    "payload for {push:?} leaked {forbidden}: {text}"
                );
            }
        }
    }
    #[test]
    #[allow(clippy::disallowed_methods)] // a test's key file
    fn the_activity_end_push_has_its_headers_and_a_2001_epoch_end_date() {
        let dir = std::env::temp_dir().join(format!("shoephone-apns-end-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = apns(&dir);
        let unix = |s| SystemTime::UNIX_EPOCH + Duration::from_secs(s);
        let request = a
            .end_activity_request_at(
                "http://127.0.0.1:1",
                "00ff",
                unix(1_800_003_600),
                unix(1_800_000_000),
            )
            .unwrap();
        assert_eq!(request.channel, Channel::Apns);
        assert_eq!(request.url, "http://127.0.0.1:1/3/device/00ff");
        assert_eq!(request.outcome(200, b""), None);
        let lower = rendered(&request);
        for header in [
            "apns-topic: example.app.push-type.liveactivity",
            "apns-push-type: liveactivity",
            "apns-priority: 10",
        ] {
            assert!(
                lower.contains(&format!("\r\n{header}\r\n")),
                "{header}: {lower}"
            );
        }
        assert!(lower.contains("\r\nauthorization: bearer "), "{lower}");
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "aps": {
                    "timestamp": 1_800_000_000,
                    "event": "end",
                    "dismissal-date": 1_800_000_000,
                    "content-state": { "endsAt": 821_696_400 },
                }
            }),
            "1_800_003_600 - 978_307_200 = 821_696_400"
        );
        for leak in ["web01", "agent-admin", "principal", "host"] {
            assert!(
                !String::from_utf8_lossy(&request.body).contains(leak),
                "{leak}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_waiting_job_pushes_interrupt() {
        let interrupting: Vec<Push> = Push::ALL.into_iter().filter(|p| !p.is_record()).collect();
        assert_eq!(
            interrupting,
            [
                Push::RequestWaiting,
                Push::TrustWaiting,
                Push::ApplyWaiting,
                Push::RecipeWaiting
            ]
        );
        for push in [Push::TrustWaiting, Push::ApplyWaiting, Push::RecipeWaiting] {
            assert_eq!(
                Apns::payload(push, 1)["aps"]["interruption-level"],
                "time-sensitive",
                "{push:?}"
            );
            assert_eq!(push.priority(), "high", "{push:?}");
            assert!(Apns::collapse_id(push).is_some(), "{push:?}");
        }
        for push in [
            Push::Trusted,
            Push::PlanStarted,
            Push::PlanRefused,
            Push::Applied,
            Push::JobRequested,
        ] {
            assert!(push.is_record(), "{push:?}");
            assert_eq!(
                Apns::payload(push, 0)["aps"]["interruption-level"],
                "passive",
                "{push:?}"
            );
        }
        // A failed apply or an unknown outcome is still a record (no
        // collapse id), but it means the real state needs checking, so it
        // makes a sound and reaches a watch.
        for push in [Push::ApplyFailed, Push::OutcomeUnknown] {
            assert!(push.is_record(), "{push:?}");
            assert_eq!(Apns::collapse_id(push), None, "{push:?}");
            assert_eq!(
                Apns::payload(push, 0)["aps"]["interruption-level"],
                "active",
                "{push:?}"
            );
        }
        assert_eq!(Push::TrustWaiting.kind(), "trust_waiting");
        assert_eq!(Push::ApplyWaiting.kind(), "apply_waiting");
        assert_eq!(Push::Trusted.kind(), "trusted");
        assert_eq!(Push::PlanStarted.kind(), "plan_started");
        assert_eq!(Push::PlanRefused.kind(), "plan_refused");
        assert_eq!(Push::Applied.kind(), "applied");
        assert_eq!(Push::ApplyFailed.kind(), "apply_failed");
        assert_eq!(Push::OutcomeUnknown.kind(), "outcome_unknown");
        assert_eq!(Push::JobRequested.kind(), "job_requested");
        assert_eq!(Push::JobApproved.kind(), "job_approved");
        assert_eq!(Push::JobKilled.kind(), "job_killed");
        // Trust and apply jobs share these, so none says "deploy".
        for (push, body) in [
            (Push::JobRequested, "A request was filed."),
            (Push::PlanStarted, "Planning started."),
            (Push::PlanRefused, "A request was refused."),
            (Push::JobApproved, "A request was approved."),
            (Push::JobKilled, "A request was cancelled."),
            (Push::ApplyFailed, "A change failed part way."),
            (
                Push::OutcomeUnknown,
                "A change ended with an unknown outcome.",
            ),
            (Push::ApplyWaiting, "A plan is waiting for your approval."),
            (Push::Applied, "A plan was applied."),
        ] {
            assert_eq!(push.body(), body, "{push:?}");
        }
        for push in Push::ALL {
            assert!(!push.body().contains("deploy"), "{push:?}");
        }
    }

    #[test]
    fn recipe_pushes_have_their_own_kinds_and_wording() {
        for (push, kind, body, level) in [
            (
                Push::RecipeStarted,
                "recipe_started",
                "A command request is being checked.",
                "passive",
            ),
            (
                Push::RecipeWaiting,
                "recipe_waiting",
                "A command is waiting for your approval.",
                "time-sensitive",
            ),
            (Push::RecipeRan, "recipe_ran", "A command ran.", "passive"),
            (
                Push::RecipeFailed,
                "recipe_failed",
                "A command failed.",
                "active",
            ),
        ] {
            assert_eq!(push.kind(), kind);
            assert_eq!(push.body(), body);
            assert_eq!(
                Apns::payload(push, 0)["aps"]["interruption-level"],
                level,
                "{push:?}"
            );
            // A recipe is not a Terraform plan and its push never says so.
            for word in ["plan", "Plan", "applied", "code change"] {
                assert!(!push.body().contains(word), "{push:?} says {word:?}");
            }
        }
        // Only the waiting one asks; the others are records.
        assert!(!Push::RecipeWaiting.is_record());
        assert_eq!(Apns::collapse_id(Push::RecipeWaiting), Some("scroll"));
        for push in [Push::RecipeStarted, Push::RecipeRan, Push::RecipeFailed] {
            assert!(push.is_record(), "{push:?}");
            assert_eq!(Apns::collapse_id(push), None, "{push:?}");
        }
        let tags: std::collections::BTreeSet<&str> = Push::ALL.iter().map(|p| p.tags()).collect();
        assert_eq!(tags.len(), Push::ALL.len(), "collapse ids must be distinct");
    }

    #[test]
    fn every_push_that_makes_a_sound_goes_at_priority_ten_and_expires() {
        // A priority-5 push may be held and delivered late, when the phone
        // is often unlocked and keeps it from the watch. Only a passive
        // record, which never alerts anyway, may wait.
        for push in Push::ALL {
            let level = Apns::payload(push, 0)["aps"]["interruption-level"].clone();
            let expected = if level == "passive" { "5" } else { "10" };
            assert_eq!(Apns::priority(push), expected, "{push:?} ({level})");
            assert_eq!(
                Apns::payload(push, 0)["aps"]["sound"],
                "default",
                "{push:?}"
            );
        }
        assert_eq!(Apns::priority(Push::RequestWaiting), "10");
        assert_eq!(Apns::priority(Push::WindowOpened), "10");
        assert_eq!(Apns::priority(Push::CertificateIssued), "5");

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert_eq!(
            Apns::expiration(Push::RequestWaiting, now),
            1_800_000_000 + 600,
            "a waiting request is retried only while it can be answered"
        );
        assert_eq!(
            Apns::expiration(Push::ApplyWaiting, now),
            1_800_000_000 + 600
        );
        assert_eq!(
            Apns::expiration(Push::CertificateIssued, now),
            1_800_000_000 + 86_400
        );
        for push in Push::ALL {
            assert!(Apns::expiration(push, now) > 1_800_000_000, "{push:?}");
        }
    }
}
