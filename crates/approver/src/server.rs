// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The daemon's HTTP surface: the CLI API, the approver API, and the page.
//!
//! Plain HTTP, meant to sit behind a TLS-terminating reverse proxy on the
//! failsafe host. Two audiences share one listener: the agent's machine
//! (request, poll, issue, kill) and the approver's phone (pending, approve,
//! decline, enroll, ledger). Who may use each route is the table in
//! [`crate::access`]. With no `[callers]` table nothing on the agent side is
//! authenticated, by design: requests are rate-capped, certificates are only
//! ever issued to the approved public key, and a kill or a decline from a
//! stranger fails closed (it costs the requester a cooldown and opens
//! nothing). With one, the agent side takes only signed requests.
//! Everything that opens a window goes through a WebAuthn assertion from
//! an enrolled security key.
//!
//! The challenge a WebAuthn ceremony asks the approver's device to sign is
//! not the library's own random value: `approve_start` overwrites it with
//! [`grant::bound_challenge`], SHA-256 of the pending request's
//! `Scope::bytes_to_sign`, so the assertion covers the scope and nonce the
//! approver is looking at. The approve page recomputes the same digest from
//! the fields it displayed and refuses to call `navigator.credentials.get`
//! on a mismatch, so a channel that shows the approver one scope and relays
//! a challenge bound to another is caught before a signature ever exists.
//! The daemon does not rely on that client-side check alone: it also
//! snapshots the pending request's id, nonce and enforced scope when the
//! ceremony starts, and only that snapshot is submitted to
//! [`Grants::approve`] when the assertion verifies. A request that changed
//! underneath the ceremony is rejected there too.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{MethodRouter, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use webauthn_rs::prelude::*;

use crate::VERSION;
use crate::access::{
    Identity, Limits, ROUTES, Route, SIGNIN_PATHS, Signs, archive_too_large, sign_in,
};
use crate::api::*;
use crate::attest::{AttestEvent, AttestScope, AttestState, Attests, AttestsSnapshot};
use crate::ca::{self, UserCa};
use crate::config::Config;
use crate::gate::Occupant;
use crate::grant::{self, Approval, Entropy, Event, Grants, Pending, Policy, Refusal, Scope};
use crate::host::{Duration, Host, Secrets, SystemTime};
use crate::job::{
    Dropped, Failure, Job, JobEvent, JobKind, JobResult, JobScope, JobState, Jobs, JobsSnapshot,
    TrustedRevision,
};
use crate::notify::{Apns, Notifier, Push};
use crate::request_auth::{Keep, Verifier};
use crate::scope::{self, Action, BaselineStatus, RecipeScope, TrustScope};
use crate::signin::{self, SealKey, Session, UsedSignin, ct_eq};
use crate::storage::Storage;
use crate::store::{self, Announcement, Device, EnrollCode, LedgerEntry, TrustRecord};
use crate::text::{
    MAX_FAILURE_ERROR_CHARS, MAX_FAILURE_ERRORS, MAX_PATH_CHARS, commit_id, is_hostile_char,
    plain_ascii, readable, subject,
};

/// Whether this build of the core serves the test hook. The daemon asks, so
/// that enabling the core's feature alone cannot slip past its start guard.
pub const TEST_HOOKS: bool = cfg!(feature = "test-hooks");

pub const PAGE: &str = include_str!("../../../assets/approve.html");

/// How long a started WebAuthn ceremony may take before it is dropped.
const CEREMONY_TTL: Duration = Duration::from_secs(120);

pub struct Daemon {
    config: Config,
    ca: UserCa,
    webauthn: Webauthn,
    storage: Box<dyn Storage>,
    host: Arc<dyn Host>,
    notifier: Option<Notifier>,
    apns: Option<Apns>,
    /// The runners' keys, to check a signature with no lock. It remembers no
    /// nonce: `Inner` does.
    runner_keys: Verifier,
    /// The callers' keys, the same way; `None` with no `[callers]` table,
    /// which is sign-in off.
    caller_keys: Option<Verifier>,
    /// What the host can take.
    limits: Limits,
    /// What seals a sign-in in progress; there when the page can sign in.
    seal: Option<SealKey>,
    /// Set once the announcement queue has failed to load and that is
    /// logged, so that the timer does not log it on every tick.
    queue_error_logged: AtomicBool,
    /// Announcements sent, by id: one the queue would not drop is not sent
    /// again by this process.
    announced: Mutex<HashSet<u64>>,
    inner: Mutex<Inner>,
}

struct Inner {
    grants: Grants,
    devices: Vec<Device>,
    approve: Option<ApproveCeremony>,
    enroll: Option<EnrollCeremony>,
    /// The caller that signed the call in hand, when it filed, declined or
    /// killed something, for the ledger lines of that.
    actor: Option<String>,
    /// Set once a ledger append has failed. Sticky for the life of the
    /// process: `audited` refuses every further call while this is set,
    /// because "restart with a writable ledger" is the only way back to a
    /// state where every audited outcome is known to be on disk.
    ledger_failed: Option<String>,
    /// The id/serial counter as last written to `Storage::save_next_id`, so
    /// `drain_and_append` only writes again when `grants.next_id()` has
    /// actually moved past it.
    persisted_next_id: u64,
    /// Pushes for what a start ledgered, sent with the next call's.
    held: Vec<Push>,
    /// Signed certificates already handed out, keyed by window id, so a
    /// window's silent re-request that `Grants::issue` says to reuse gets
    /// back the identical certificate string. See the `issue` handler.
    issued: HashMap<u64, CachedCertificate>,
    /// The push token of each open window's Live Activity, by window id.
    /// Saved with the windows, so a restart keeps both together.
    activities: HashMap<u64, ActivityToken>,
    /// Terraform trust and apply jobs, and recipe jobs.
    jobs: Jobs,
    /// The trust jobs whose decoded archive is kept for the runner to
    /// fetch, as the blob [`archive_blob`] names. Dropped once the job
    /// leaves `Queued` and `Working`.
    archives: BTreeSet<u64>,
    /// The jobs whose display text, what the approver reads to recompute a
    /// submitted scope's digests, is kept as the blob [`display_blob`]
    /// names, as the runner sent it. Dropped once the job leaves `Waiting`.
    /// The pending view is built from a `Waiting` job and reads this beside
    /// it, never from a blob alone.
    displays: BTreeSet<u64>,
    /// Blobs nothing needs any more, to remove once a state that says so has
    /// been saved.
    dead_blobs: BTreeSet<String>,
    /// What each submitted apply would do, by job id, for `GET /api/job`.
    /// Names and counts only. Kept after the job is done; dropped when the
    /// job itself is gone from `jobs`.
    summaries: HashMap<u64, SummaryView>,
    /// The trust scope of each claimed trust job, so `finish` can record
    /// what was trusted. Dropped when the job finishes.
    claimed: HashMap<u64, TrustScope>,
    /// The approver's assertion for each approved job whose runner checks
    /// it, by job id, with the job's nonce. Set only by a verified
    /// ceremony, handed out once with the claim, and dropped when the job
    /// is no longer approved. Saved with the job; never ledgered or pushed.
    /// It is not secret.
    approvals: HashMap<u64, ApprovalWire>,
    /// The applies whose runner said it checks the approval itself.
    checks_approval: BTreeSet<u64>,
    /// The id of the credential that approved each job not yet claimed and
    /// each approved attest request, as the verified assertion named it. A
    /// restart drops the approval if that device is no longer enrolled.
    approvers: HashMap<u64, CredentialID>,
    /// What each project currently trusts; mirrors `trusted.json`.
    trusted: BTreeMap<String, TrustRecord>,
    /// Remembers the runners' nonces.
    verifier: Verifier,
    /// Remembers the callers' nonces, apart, so that neither kind can fill
    /// the other's share or be taken for it.
    caller_nonces: Verifier,
    /// What the requester said about itself, sanitized, by job id.
    job_meta: HashMap<u64, JobMeta>,
    /// What each runner says it can run, by runner name, as it last
    /// uploaded it and already checked. Only entries for recipes the
    /// configuration gives that runner are kept.
    catalogs: BTreeMap<String, Vec<CatalogRecipe>>,
    /// The recipes the configuration gave each runner when it sent that
    /// catalog. One it has been given since is why to ask again (see
    /// [`CATALOG_HEADER`]) while what it sent stays listed.
    catalog_asked: BTreeMap<String, BTreeSet<String>>,
    /// What each finished recipe run reported, by job id, for
    /// `GET /api/job`: an exit status, a duration and the declared result
    /// fields. Never ledgered or pushed. Dropped with the job.
    runs: HashMap<u64, RunView>,
    /// Attest requests: the one waiting, and finished ones for a while so
    /// their requester can collect the result.
    attests: Attests,
    /// The state as last written to `state.json`, so it is written again
    /// only when it has changed. `None` until the first write, and after a
    /// failed one.
    saved: Option<SavedState>,
    /// The web page's sessions.
    sessions: Vec<Session>,
    /// The sign-ins that opened one, until their seals expire.
    signins: Vec<UsedSignin>,
}

#[cfg(test)]
impl Inner {
    /// An `Inner` around `grants` with everything else empty.
    fn for_test(grants: Grants) -> Self {
        Self {
            grants,
            devices: Vec::new(),
            approve: None,
            enroll: None,
            actor: None,
            ledger_failed: None,
            persisted_next_id: 0,
            held: Vec::new(),
            issued: HashMap::new(),
            activities: HashMap::new(),
            jobs: Jobs::new(BTreeMap::new()),
            archives: BTreeSet::new(),
            displays: BTreeSet::new(),
            dead_blobs: BTreeSet::new(),
            summaries: HashMap::new(),
            claimed: HashMap::new(),
            approvals: HashMap::new(),
            checks_approval: BTreeSet::new(),
            approvers: HashMap::new(),
            trusted: BTreeMap::new(),
            verifier: Verifier::new(BTreeMap::new()),
            caller_nonces: Verifier::callers(BTreeMap::new()),
            sessions: Vec::new(),
            signins: Vec::new(),
            job_meta: HashMap::new(),
            catalogs: BTreeMap::new(),
            catalog_asked: BTreeMap::new(),
            runs: HashMap::new(),
            attests: Attests::new(),
            saved: None,
        }
    }
}

/// SHA-256 of `bytes`, in lowercase hex.
fn sha256(bytes: &[u8]) -> String {
    scope::challenge_of(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The blob that holds trust job `id`'s archive.
fn archive_blob(id: u64) -> String {
    format!("archive-{id}")
}

/// The blob that holds job `id`'s display text.
fn display_blob(id: u64) -> String {
    format!("display-{id}")
}

/// The format of `state.json`. A file with any other number is ignored.
const STATE_VERSION: u32 = 1;

/// What the daemon saves so a restart loses no request: the grant state, the
/// Live Activity token of each window so its `end` push can still be sent,
/// the jobs and attest requests with what is kept beside them, the runners'
/// recipe catalogs, the WebAuthn ceremonies in progress, the certificates
/// that may be handed out again, and the nonces of recent signed calls.
///
/// Each job's entry in a map is a value of its own, read one by one at a
/// restart, so that one that cannot be read costs only that job. The file can
/// hold recipe parameters and Terraform variables.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SavedState {
    version: u32,
    grants: grant::Snapshot,
    #[serde(default)]
    activities: HashMap<u64, ActivityToken>,
    #[serde(default)]
    jobs: JobsSnapshot,
    #[serde(default)]
    attests: AttestsSnapshot,
    #[serde(default)]
    meta: Kept,
    #[serde(default)]
    summaries: Kept,
    #[serde(default)]
    claimed: Kept,
    #[serde(default)]
    approvals: Kept,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    checks_approval: BTreeSet<u64>,
    /// The credential id that approved each approved job or attest request.
    #[serde(default)]
    approvers: Kept,
    #[serde(default)]
    runs: Kept,
    #[serde(default)]
    catalogs: BTreeMap<String, Value>,
    #[serde(default)]
    approve: Option<Value>,
    #[serde(default)]
    enroll: Option<Value>,
    /// By window id. Certificates are public: without the session's private
    /// key one is no use.
    #[serde(default)]
    certificates: Kept,
    #[serde(default)]
    nonces: Vec<Value>,
    /// Left out when there is none, as before callers signed anything.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    caller_nonces: Vec<Value>,
    /// The web page's sessions, and the sign-ins that opened one, each left
    /// out when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sessions: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    signins: Vec<Value>,
}

/// The ledger lines of what a caller can do: file, decline and kill.
const BY_A_CALLER: &[&str] = &[
    "requested",
    "trust_requested",
    "apply_requested",
    "recipe_requested",
    "attest_requested",
    "declined",
    "job_declined",
    "attest_declined",
    "killed",
    "job_killed",
];

/// The nonces `verifier` holds that a restart must still refuse.
fn saved_nonces(verifier: &Verifier) -> Vec<Value> {
    verifier
        .saved()
        .iter()
        .map(|n| serde_json::to_value(n).unwrap_or_default())
        .collect()
}

/// A saved list, each entry as a value of its own, so that a restart reads
/// each on its own.
fn values<T: serde::Serialize>(of: &[T]) -> Vec<Value> {
    of.iter()
        // None of these fails to serialize; a null is dropped at a restart.
        .map(|v| serde_json::to_value(v).unwrap_or_default())
        .collect()
}

/// What is saved beside the jobs, by job id.
type Kept = BTreeMap<u64, Value>;

fn kept<'a, T: serde::Serialize + 'a>(of: impl IntoIterator<Item = (&'a u64, &'a T)>) -> Kept {
    of.into_iter()
        // None of these fails to serialize; a null is dropped at a restart.
        .map(|(&id, v)| (id, serde_json::to_value(v).unwrap_or_default()))
        .collect()
}

impl SavedState {
    fn of(inner: &Inner) -> Self {
        Self {
            version: STATE_VERSION,
            grants: inner.grants.snapshot(),
            activities: inner.activities.clone(),
            jobs: inner.jobs.snapshot(),
            attests: inner.attests.snapshot(),
            meta: kept(&inner.job_meta),
            summaries: kept(&inner.summaries),
            claimed: kept(&inner.claimed),
            approvals: kept(&inner.approvals),
            checks_approval: inner.checks_approval.clone(),
            approvers: kept(&inner.approvers),
            runs: kept(&inner.runs),
            catalogs: inner
                .catalogs
                .iter()
                .map(|(runner, recipes)| {
                    let saved = serde_json::json!({
                        "recipes": recipes,
                        "asked": inner.catalog_asked.get(runner),
                    });
                    (runner.clone(), saved)
                })
                .collect(),
            approve: inner
                .approve
                .as_ref()
                .map(|c| serde_json::to_value(&c.over).unwrap_or_default()),
            enroll: inner
                .enroll
                .as_ref()
                .map(|c| serde_json::to_value(c).unwrap_or_default()),
            certificates: kept(&inner.issued),
            nonces: saved_nonces(&inner.verifier),
            caller_nonces: saved_nonces(&inner.caller_nonces),
            sessions: values(&inner.sessions),
            signins: values(&inner.signins),
        }
    }

    fn same_state(&self, other: &SavedState) -> bool {
        self.grants.same_state(&other.grants)
            && self.activities == other.activities
            && self.jobs.same_state(&other.jobs)
            && self.attests.same_state(&other.attests)
            && self.meta == other.meta
            && self.summaries == other.summaries
            && self.claimed == other.claimed
            && self.approvals == other.approvals
            && self.checks_approval == other.checks_approval
            && self.approvers == other.approvers
            && self.runs == other.runs
            && self.sessions == other.sessions
            && self.signins == other.signins
            && self.catalogs == other.catalogs
            && self.approve == other.approve
            && self.enroll == other.enroll
            && self.certificates == other.certificates
            && self.nonces == other.nonces
            && self.caller_nonces == other.caller_nonces
    }

    /// The ids a restart asks the ledger about.
    fn ids(&self) -> BTreeSet<u64> {
        let mut ids = self.grants.ids();
        ids.extend(self.jobs.ids());
        ids.extend(self.attests.ids());
        ids
    }
}

/// The display-only fields of a job request, already sanitized.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct JobMeta {
    requester: String,
    context: Option<String>,
}

/// A signed certificate cached under its window's id. `Grants::issue`
/// tracks that a window's last certificate can be reused, but it has no
/// signature to hand back; this is where the daemon keeps the one it
/// already signed so a reuse does not need a fresh signing operation, and
/// so the caller gets back the exact same certificate string, not merely an
/// equivalent one.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CachedCertificate {
    certificate: String,
    serial: u64,
    valid_before: SystemTime,
    window_ends_at: SystemTime,
}

/// One window's Live Activity push token, with the window's end kept from
/// registration: the window is gone by the time the token is used.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ActivityToken {
    token: String,
    ends_at: SystemTime,
}

/// What an approval ceremony is over: the SSH request, job or attest request
/// that was waiting when it started. At most one of them exists.
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
enum CeremonyScope {
    Ssh(Scope),
    Job(JobScope),
    Attest(AttestScope),
}

impl CeremonyScope {
    /// The challenge the device signs for this scope and `nonce`, or `None`
    /// for a scope that cannot be signed.
    fn challenge(&self, nonce: &str) -> Option<[u8; 32]> {
        match self {
            CeremonyScope::Ssh(s) => Some(grant::bound_challenge(s, nonce)),
            CeremonyScope::Job(s) => s.bytes_to_sign(nonce).map(|b| scope::challenge_of(&b)),
            CeremonyScope::Attest(s) => s.challenge(nonce),
        }
    }
}

struct ApproveCeremony {
    /// The part that is saved.
    over: ApprovalOver,
    /// The library's state, made from `over` and the enrolled devices; it is
    /// made again after a restart and never read from a file.
    auth: SecurityKeyAuthentication,
}

/// What an approval ceremony is, apart from the library's state.
///
/// Changing a saved one gains nothing. The library's state, which names the
/// keys that may answer and the challenge they must sign, is not saved: it
/// is made again from the enrolled devices and from the challenge of this
/// `scope` and `nonce`. The finish then requires the same `id`, `nonce` and
/// `scope` of what is waiting. So an edited one either describes something
/// that is not waiting, and is refused, or asks for a signature over what
/// the phone already shows. A later `started` keeps it open longer, which
/// gives no one more than starting it again would.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct ApprovalOver {
    id: u64,
    nonce: String,
    scope: CeremonyScope,
    started: SystemTime,
}

/// An enrollment in progress. It is saved with the library's state, whose
/// challenge is random and can be made again from nothing else. A changed
/// one could move the challenge or widen the algorithms offered, but the
/// finish still needs the console code, which is enough to enroll a device
/// without changing anything.
#[derive(serde::Serialize, serde::Deserialize)]
struct EnrollCeremony {
    device_name: String,
    /// The console code it began with, by hash. It comes back only while
    /// that code is still the open one.
    code_sha256: String,
    reg: SecurityKeyRegistration,
    started: SystemTime,
}

/// A failed call: an HTTP status and an [`ErrorReply`].
#[derive(Debug)]
pub struct Fail(StatusCode, ErrorReply);

impl Fail {
    pub(crate) fn new(status: StatusCode, code: &str, error: impl Into<String>) -> Self {
        Fail(
            status,
            ErrorReply {
                code: code.to_owned(),
                error: error.into(),
                until: None,
                now: None,
            },
        )
    }

    /// With the daemon's Unix time, for a caller whose clock differs.
    pub(crate) fn at_time(mut self, now: u64) -> Self {
        self.1.now = Some(now);
        self
    }

    fn internal(error: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", error)
    }
}

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        (self.0, Json(self.1)).into_response()
    }
}

impl From<Refusal> for Fail {
    fn from(r: Refusal) -> Self {
        use StatusCode as S;
        let (status, code, until) = match &r {
            Refusal::UnknownHost => (S::NOT_FOUND, "unknown_host", None),
            Refusal::BadKey => (S::BAD_REQUEST, "bad_key", None),
            Refusal::NoReason => (S::BAD_REQUEST, "reason_required", None),
            Refusal::Busy => (S::CONFLICT, "busy", None),
            Refusal::Cooldown { until } => (S::TOO_MANY_REQUESTS, "cooldown", Some(*until)),
            Refusal::RateCapped { until } => (S::TOO_MANY_REQUESTS, "rate_capped", Some(*until)),
            Refusal::NoSuchRequest => (S::NOT_FOUND, "no_such_request", None),
            Refusal::NonceMismatch => (S::FORBIDDEN, "nonce_mismatch", None),
            Refusal::ScopeMismatch => (S::FORBIDDEN, "scope_mismatch", None),
            Refusal::NoWindow => (S::NOT_FOUND, "no_window", None),
            Refusal::KeyMismatch => (S::FORBIDDEN, "key_mismatch", None),
            Refusal::UnknownProject => (S::BAD_REQUEST, "unknown_project", None),
            Refusal::UnknownRecipe => (S::BAD_REQUEST, "unknown_recipe", None),
            Refusal::UnknownService => (S::BAD_REQUEST, "unknown_service", None),
            Refusal::MalformedStatement => (S::BAD_REQUEST, "malformed_statement", None),
            Refusal::ScopeFrozen => (S::CONFLICT, "scope_frozen", None),
            Refusal::AlreadyClaimed => (S::CONFLICT, "already_claimed", None),
            Refusal::WrongRunner => (S::FORBIDDEN, "wrong_runner", None),
            Refusal::Stale => (S::CONFLICT, "stale", None),
            Refusal::StaleSignature => (S::UNAUTHORIZED, "stale_signature", None),
            Refusal::StaleBaseline => (S::CONFLICT, "stale_baseline", None),
            Refusal::PlanTooOld => (S::CONFLICT, "plan_too_old", None),
            Refusal::Untrusted => (S::CONFLICT, "untrusted", None),
            Refusal::MalformedScope => (S::BAD_REQUEST, "malformed_scope", None),
        };
        Fail(
            status,
            ErrorReply {
                code: code.to_owned(),
                error: r.to_string(),
                until: until.map(store::unix),
                now: None,
            },
        )
    }
}

type Reply<T> = Result<Json<T>, Fail>;

impl Daemon {
    pub fn new(
        config: Config,
        secrets: Secrets,
        storage: Box<dyn Storage>,
        host: Arc<dyn Host>,
        limits: Limits,
    ) -> Result<Self, String> {
        let ca = UserCa::from_openssh(secrets.ca_key.as_bytes()).map_err(|e| e.to_string())?;
        let origin = Url::parse(&config.rp_origin).map_err(|e| format!("rp_origin: {e}"))?;
        let webauthn = WebauthnBuilder::new(&config.rp_id, &origin)
            .map_err(|e| format!("webauthn: {e}"))?
            .rp_name(&config.rp_name)
            .build()
            .map_err(|e| format!("webauthn: {e}"))?;
        let devices = storage.load_devices()?;
        for device in &devices {
            let cred = webauthn_rs::prelude::Credential::from(device.key.clone());
            if cred.backup_eligible || cred.backup_state {
                let verb = if config.allow_synced_credentials {
                    "accepted only because allow_synced_credentials is on"
                } else {
                    "will be refused at approval"
                };
                host.log(&format!(
                    "shoephoned: device {:?} is a synced credential (backup-eligible); {verb}",
                    device.name
                ));
            }
            if device.push_secret_sha256.is_none() {
                let cannot = if config.callers.is_some() {
                    "sign in with the phone app or register for notifications"
                } else {
                    "register for notifications"
                };
                host.log(&format!(
                    "shoephoned: device {:?} has no push secret; it cannot {cannot} until it enrolls again",
                    device.name
                ));
            }
        }
        let next_id = storage.load_next_id()?;
        let grants = Grants::new(config.policy(), config.principals.clone(), next_id);
        let saved = match storage.load_state()? {
            Some(json) => match serde_json::from_str::<SavedState>(&json) {
                Ok(state) => Some(state),
                Err(e) => {
                    // Where, and not what: the error can quote a value, and
                    // the file holds recipe parameters.
                    host.log(&format!(
                        "shoephoned: ignoring {}, starting with nothing open: it does not parse at line {}, column {}",
                        config.state_dir.join("state.json").display(),
                        e.line(),
                        e.column()
                    ));
                    None
                }
            },
            None => None,
        };
        let saved = match saved {
            // A saved state is honored only by a daemon that can still write
            // one. If the file cannot be rewritten now, a kill may not have
            // been recorded either (see `persist_state`), so nothing in it
            // is trusted and the daemon starts with nothing open.
            Some(state) if state.version == STATE_VERSION => {
                Self::rewritable(storage.as_ref(), host.as_ref(), &state).then_some(state)
            }
            Some(state) => {
                host.log(&format!(
                    "shoephoned: ignoring saved state of version {}; starting with nothing open",
                    state.version
                ));
                None
            }
            None => None,
        };
        let jobs = Jobs::new(
            config
                .projects
                .iter()
                .map(|(name, p)| (name.clone(), p.runner.clone()))
                .collect(),
        );
        let mut jobs = jobs;
        jobs.set_recipes(config.recipe_infos());
        let mut trusted = BTreeMap::new();
        for dropped in store::reconcile_trusted(storage.as_ref())? {
            host.log(&format!(
                "shoephoned: dropping trust for {:?} (job {}): no matching entry in the ledger",
                dropped.project, dropped.job
            ));
        }
        for record in storage.load_trusted()? {
            jobs.set_trusted(
                &record.project,
                Some(TrustedRevision {
                    digest: record.digest.clone(),
                    schema: record.schema.clone(),
                }),
            );
            trusted.insert(record.project.clone(), record);
        }
        let runner_keys = Verifier::new(config.runner_keys()?);
        let caller_keys = config.caller_keys()?.map(Verifier::callers);
        // The used sign-ins are known to be complete only from a saved state
        // that is taken up with every one of them read. Else a seal made
        // before this start could open a second session, so no seal made
        // before is taken: the key is replaced, or the daemon does not start.
        let complete = saved.as_ref().is_some_and(|s| {
            let readable = |v| <UsedSignin as serde::Deserialize>::deserialize(v).is_ok();
            s.signins.iter().all(readable)
        });
        let seal = match caller_keys {
            // Made here, so that no stranger's request is what writes it.
            Some(_) if complete => Some(SealKey(storage.load_or_create_seal_key()?)),
            Some(_) => Some(SealKey(storage.replace_seal_key().map_err(|e| {
                format!(
                    "the sign-in seal key cannot be replaced, so the daemon does not start: {e}"
                )
            })?)),
            None => None,
        };
        if seal.is_some() {
            host.log(
                "shoephoned: [callers] is set: callers and runners must sign their requests, and the phone app and the web page must sign in",
            );
        }
        let notifier = config.notify.clone().map(Notifier::new);
        let apns = match config.apns.clone() {
            Some(c) => {
                let pem = secrets
                    .apns_key
                    .as_deref()
                    .ok_or("apns is configured but no key was provided")?;
                let a = Apns::new(c, pem)?;
                host.log(&format!(
                    "shoephoned: APNs push through {} for topic {}",
                    a.gateway(),
                    a.topic()
                ));
                Some(a)
            }
            None => None,
        };
        let daemon = Self {
            config,
            ca,
            webauthn,
            storage,
            host,
            notifier,
            apns,
            runner_keys,
            caller_keys,
            limits,
            seal,
            queue_error_logged: AtomicBool::new(false),
            announced: Mutex::default(),
            inner: Mutex::new(Inner {
                grants,
                devices,
                approve: None,
                enroll: None,
                actor: None,
                ledger_failed: None,
                persisted_next_id: next_id,
                held: Vec::new(),
                issued: HashMap::new(),
                activities: HashMap::new(),
                jobs,
                archives: BTreeSet::new(),
                displays: BTreeSet::new(),
                dead_blobs: BTreeSet::new(),
                summaries: HashMap::new(),
                claimed: HashMap::new(),
                approvals: HashMap::new(),
                checks_approval: BTreeSet::new(),
                approvers: HashMap::new(),
                trusted,
                verifier: Verifier::new(BTreeMap::new()),
                caller_nonces: Verifier::callers(BTreeMap::new()),
                sessions: Vec::new(),
                signins: Vec::new(),
                job_meta: HashMap::new(),
                catalogs: BTreeMap::new(),
                catalog_asked: BTreeMap::new(),
                runs: HashMap::new(),
                attests: Attests::new(),
                saved: None,
            }),
        };
        daemon.settle_start(saved)?;
        Ok(daemon)
    }

    /// Restore `saved`, save the result, then remove the blobs no restored
    /// job needs.
    ///
    /// These are writes made outside [`Storage::atomic`], and a stop between
    /// any two is safe: the ledger is written first and the state is written
    /// whole, so a next start either reads the old one and decides the same
    /// again or reads the new one, and a blob it did not get to is still
    /// unneeded then.
    fn settle_start(&self, saved: Option<SavedState>) -> Result<(), String> {
        let mut inner = self.inner.lock().expect("daemon lock");
        let restored = saved.is_some();
        if let Some(state) = saved {
            self.restore(&mut inner, state)?;
        }
        let needed: HashSet<String> = inner
            .archives
            .iter()
            .map(|&id| archive_blob(id))
            .chain(inner.displays.iter().map(|&id| display_blob(id)))
            .collect();
        match self.storage.blob_names() {
            Ok(names) => inner
                .dead_blobs
                .extend(names.into_iter().filter(|n| !needed.contains(n))),
            Err(e) => self.host.log(&format!("shoephoned: blobs: {e}")),
        }
        // The ledger first, as after any call: restoring can time a request
        // out, and the state saved below no longer holds it. The pushes wait
        // for the next call, because a daemon is made before there is
        // anything to send them with.
        let now = self.host.now();
        let pushes = self.drain_and_append(&mut inner, now);
        inner.held = pushes;
        // With sign-in on, a state is written from the first start on: the
        // next one replaces the seal key if it finds none.
        if restored || !inner.dead_blobs.is_empty() || self.seal.is_some() {
            self.persist_state(&mut inner);
        }
        Ok(())
    }

    /// Bring back what `state` holds, as far as the ledger and the
    /// configuration stand behind it, and log what they do not.
    fn restore(&self, inner: &mut Inner, state: SavedState) -> Result<(), String> {
        let facts = self.storage.ledger_facts(&state.ids())?;
        let now = self.host.now();
        let mut dropped = inner.jobs.restore(state.jobs, &facts);
        dropped.extend(inner.attests.restore(state.attests, &facts));
        dropped.extend(inner.attests.keep_services(&self.config.attest_services()));

        inner.job_meta = self.read_kept("requester notes", state.meta);
        inner.summaries = self.read_kept("summary", state.summaries);
        inner.claimed = self.read_kept("claimed scope", state.claimed);
        inner.approvals = self.read_kept("approval", state.approvals);
        inner.checks_approval = state.checks_approval;
        inner.approvers = self.read_kept("approving device", state.approvers);
        inner.runs = self.read_kept("run report", state.runs);
        dropped.extend(self.restore_blobs(inner));
        // An approval stands only while the device that gave it is enrolled:
        // `forget` needs the daemon stopped, so this is where it takes
        // effect on what that device approved.
        let stands = |id: u64| {
            inner
                .approvers
                .get(&id)
                .is_some_and(|by| is_enrolled(&inner.devices, by))
        };
        let mut unapproved = inner.jobs.drop_approvals(stands);
        unapproved.extend(inner.attests.drop_approvals(stands));
        dropped.extend(unapproved);

        // The slot goes to what waits for a verdict, if it is what held it.
        let other = state.grants.gate.busy().filter(|&holder| match holder {
            Occupant::Ssh(_) => false,
            Occupant::Job(id) => inner.jobs.waits_in_slot(id),
            Occupant::Attest(id) => inner.attests.is_waiting(id),
        });
        for d in inner.grants.restore_beside(state.grants, &facts, other) {
            self.host.log(&format!("shoephoned: not restoring {d}"));
        }
        let holder = inner.grants.gate_mut().busy();
        dropped.extend(inner.jobs.drop_unslotted(holder));
        dropped.extend(inner.attests.drop_unslotted(holder));
        for d in &dropped {
            self.host.log(&format!("shoephoned: not restoring {d}"));
        }
        if let Some(used) = inner
            .jobs
            .all()
            .map(|j| j.id)
            .chain(inner.attests.ids())
            .max()
        {
            inner.grants.skip_ids(used);
        }
        inner.activities = state.activities;
        self.restore_catalogs(inner, state.catalogs);
        self.restore_certificates(inner, state.certificates);
        self.restore_ceremonies(inner, state.approve, state.enroll);
        let monotonic = self.host.monotonic();
        for (who, saved, cache) in [
            ("runner", state.nonces, &mut inner.verifier),
            ("caller", state.caller_nonces, &mut inner.caller_nonces),
        ] {
            let count = saved.len();
            let nonces: Vec<_> = saved
                .into_iter()
                .filter_map(|n| serde_json::from_value(n).ok())
                .collect();
            let unreadable = count - nonces.len();
            let gone = unreadable + cache.restore(now, monotonic, nonces);
            if gone > 0 {
                self.host.log(&format!(
                    "shoephoned: not restoring {gone} saved {who} nonce(s): too old or unreadable"
                ));
            }
        }
        // A session stands only while its device is enrolled.
        inner.sessions = self.read_each("session", state.sessions);
        let devices = &inner.devices;
        inner.sessions.retain(|s| is_enrolled(devices, &s.device));
        inner.signins = self.read_each("used sign-in", state.signins);
        // Drops what is kept beside a job that is no longer there.
        prune_jobs(inner, now);

        let open = inner.grants.windows(now).len();
        if open > 0 {
            self.host.log(&format!(
                "shoephoned: restored {open} open window(s) from saved state"
            ));
        }
        let (jobs, attests) = (inner.jobs.all().count(), inner.attests.ids().count());
        if jobs + attests > 0 {
            self.host.log(&format!(
                "shoephoned: restored {jobs} job(s) and {attests} attest request(s) from saved state"
            ));
        }
        Ok(())
    }

    /// One of the saved maps beside the jobs, without the entries that
    /// cannot be read.
    fn read_kept<T: serde::de::DeserializeOwned>(&self, what: &str, kept: Kept) -> HashMap<u64, T> {
        kept.into_iter()
            .filter_map(|(id, value)| match serde_json::from_value(value) {
                Ok(v) => Some((id, v)),
                Err(_) => {
                    self.host.log(&format!(
                        "shoephoned: job {id}: the saved {what} cannot be read; dropping it"
                    ));
                    None
                }
            })
            .collect()
    }

    /// The entries of a saved list, without the ones that cannot be read.
    fn read_each<T: serde::de::DeserializeOwned>(&self, what: &str, saved: Vec<Value>) -> Vec<T> {
        saved
            .into_iter()
            .filter_map(|value| {
                let read = serde_json::from_value(value).ok();
                if read.is_none() {
                    self.host.log(&format!(
                        "shoephoned: a saved {what} cannot be read; dropping it"
                    ));
                }
                read
            })
            .collect()
    }

    /// Take up the blobs the restored jobs need, and drop the jobs whose
    /// blob or claimed scope is missing or does not match them.
    fn restore_blobs(&self, inner: &mut Inner) -> Vec<Dropped> {
        let mut lacking = Vec::new();
        for job in inner.jobs.all() {
            let why = match (&job.state, &job.kind) {
                (
                    JobState::Queued | JobState::Working { .. },
                    JobKind::Trust { archive_sha256 },
                ) => {
                    let found = self.storage.load_blob(&archive_blob(job.id));
                    if matches!(&found, Ok(Some(b)) if sha256(b) == *archive_sha256) {
                        inner.archives.insert(job.id);
                        None
                    } else {
                        Some("its archive is missing or is not the one filed")
                    }
                }
                (JobState::Waiting { scope, .. }, _) => {
                    let backs = self.load_display(job.id).is_some_and(|display| {
                        check_consistency(&scope_to_wire(scope), &display).is_ok()
                    });
                    if backs {
                        inner.displays.insert(job.id);
                        None
                    } else {
                        Some("its display text is missing or does not back its scope")
                    }
                }
                (JobState::Claimed, JobKind::Trust { .. }) => {
                    let has_scope = inner
                        .claimed
                        .get(&job.id)
                        .is_some_and(|s| s.is_well_formed() && s.project == job.project);
                    (!has_scope).then_some("the scope it was claimed with is missing")
                }
                _ => None,
            };
            if let Some(why) = why {
                lacking.push(Dropped {
                    what: "job",
                    id: Some(job.id),
                    why,
                });
            }
        }
        for id in lacking.iter().filter_map(|d| d.id) {
            inner.jobs.discard(id);
        }
        lacking
    }

    /// Take up the saved certificates that this daemon's CA signed for the
    /// window they are saved under, as that window is now.
    fn restore_certificates(&self, inner: &mut Inner, saved: Kept) {
        let now = self.host.now();
        let windows = inner.grants.windows(now);
        for (id, value) in saved {
            let matching = serde_json::from_value::<CachedCertificate>(value)
                .ok()
                .filter(|c| {
                    windows
                        .iter()
                        .any(|w| w.id == id && self.certificate_fits(c, w))
                });
            match matching {
                Some(c) => {
                    inner.issued.insert(id, c);
                }
                None => self.host.log(&format!(
                    "shoephoned: not restoring the certificate of window {id}: it does not match an open window"
                )),
            }
        }
    }

    /// Whether `c` is the certificate last issued for `window`: this CA's
    /// signature over its key, principal, serial and times.
    fn certificate_fits(&self, c: &CachedCertificate, window: &grant::Window) -> bool {
        let Ok(cert) = ssh_key::Certificate::from_openssh(&c.certificate) else {
            return false;
        };
        let Ok(subject) = ssh_key::PublicKey::from_openssh(&window.scope.public_key) else {
            return false;
        };
        c.window_ends_at == window.scope.ends_at
            && window
                .last_issued
                .is_some_and(|l| l.serial == c.serial && l.valid_before == c.valid_before)
            && cert.serial() == c.serial
            && cert.valid_before() == store::unix(c.valid_before)
            && cert.public_key() == subject.key_data()
            && cert.valid_principals() == std::slice::from_ref(&window.scope.principal)
            && cert.key_id() == format!("shoephone:{}:{}", window.scope.host, c.serial)
            && cert
                .validate_at(cert.valid_after(), [&self.ca.fingerprint()])
                .is_ok()
    }

    /// Take up the ceremonies that have not expired.
    fn restore_ceremonies(&self, inner: &mut Inner, approve: Option<Value>, enroll: Option<Value>) {
        let now = self.host.now();
        let open = |started: SystemTime| started <= now && started + CEREMONY_TTL > now;
        let dropped = |what: &str, why: &str| {
            self.host.log(&format!(
                "shoephoned: not restoring the {what} in progress: {why}"
            ));
        };
        let approve = approve.and_then(|v| match serde_json::from_value::<ApprovalOver>(v) {
            Ok(over) if !open(over.started) => {
                dropped("approval", "it has expired");
                None
            }
            Ok(_) if inner.devices.is_empty() => {
                dropped("approval", "no device is enrolled");
                None
            }
            Ok(over) => Some(over),
            Err(_) => {
                dropped("approval", "it cannot be read");
                None
            }
        });
        if let Some(over) = approve {
            let started = over
                .scope
                .challenge(&over.nonce)
                .ok_or_else(|| "its scope cannot be signed".to_owned())
                .and_then(|bound| self.start_authentication(&inner.devices, &bound));
            match started {
                Ok((_, auth)) => inner.approve = Some(ApproveCeremony { over, auth }),
                Err(e) => dropped("approval", &e),
            }
        }
        inner.enroll = enroll.and_then(|v| match serde_json::from_value::<EnrollCeremony>(v) {
            Ok(c) if !open(c.started) => {
                dropped("enrollment", "it has expired");
                None
            }
            Ok(c)
                if matches!(
                    self.storage.load_enroll_code(),
                    Ok(Some(code)) if code.sha256 == c.code_sha256
                        && code.device_name == c.device_name
                        && code.expires_at > store::unix(now)
                ) =>
            {
                Some(c)
            }
            Ok(_) => {
                dropped("enrollment", "its console code is not the open one");
                None
            }
            Err(_) => {
                dropped("enrollment", "it cannot be read");
                None
            }
        });
    }

    /// Start the library's side of an approval: any enrolled device may
    /// answer, by signing `bound`.
    fn start_authentication(
        &self,
        devices: &[Device],
        bound: &[u8; 32],
    ) -> Result<(RequestChallengeResponse, SecurityKeyAuthentication), String> {
        let keys: Vec<SecurityKey> = devices.iter().map(|x| x.key.clone()).collect();
        let (challenge, auth) = self
            .webauthn
            .start_securitykey_authentication(&keys)
            .map_err(|e| format!("webauthn: {e}"))?;
        bind_challenge(challenge, auth, bound)
    }

    /// Take up each runner's catalog, holding it to what an upload is held
    /// to, under the configuration as it is now.
    fn restore_catalogs(&self, inner: &mut Inner, saved: BTreeMap<String, Value>) {
        for (runner, value) in saved {
            let configured = || {
                self.config
                    .recipes
                    .iter()
                    .filter(|(_, r)| r.runner == runner)
                    .map(|(name, _)| name)
            };
            if configured().next().is_none() {
                continue;
            }
            #[derive(serde::Deserialize)]
            struct SavedCatalog {
                recipes: Vec<CatalogRecipe>,
                asked: BTreeSet<String>,
            }
            let saved = serde_json::from_value::<SavedCatalog>(value)
                .ok()
                .map(|c| (CatalogBody { recipes: c.recipes }, c.asked))
                .filter(|(catalog, _)| check_catalog(catalog).is_ok());
            let Some((mut catalog, mut asked)) = saved else {
                self.host.log(&format!(
                    "shoephoned: the saved recipe catalog of runner {runner:?} cannot be used; asking again"
                ));
                continue;
            };
            catalog
                .recipes
                .retain(|r| configured().any(|name| *name == r.name));
            // Cut the same way, so that a recipe given back later counts as
            // added since the runner last sent its catalog.
            asked.retain(|a| configured().any(|name| name == a));
            inner.catalog_asked.insert(runner.clone(), asked);
            inner.catalogs.insert(runner, catalog.recipes);
        }
    }

    /// Remove the blobs in `dead_blobs`. Only [`Daemon::persist_state`] calls
    /// this, once the saved state no longer names them.
    fn remove_dead_blobs(&self, inner: &mut Inner) {
        inner
            .dead_blobs
            .retain(|name| match self.storage.remove_blob(name) {
                Ok(()) => false,
                Err(e) => {
                    self.host.log(&format!("shoephoned: blobs: {e}"));
                    true
                }
            });
    }

    /// Remove a blob written for a call that then changed nothing.
    fn discard_blob(&self, name: &str) {
        if let Err(e) = self.storage.remove_blob(name) {
            self.host.log(&format!("shoephoned: blobs: {e}"));
        }
    }

    fn save_blob(&self, inner: &mut Inner, name: &str, bytes: &[u8]) -> Result<(), Fail> {
        self.storage
            .save_blob(name, bytes)
            .map_err(|e| self.commit_failed(&e))?;
        // A blob a stop left behind can have this name, and still be waiting
        // to be removed. It is live now.
        inner.dead_blobs.remove(name);
        Ok(())
    }

    /// Job `id`'s display text, or `None`, with a log line, when it cannot
    /// be read.
    fn load_display(&self, id: u64) -> Option<DisplayWire> {
        let display = match self.storage.load_blob(&display_blob(id)) {
            // The parse error could quote the text, so it is not logged.
            Ok(Some(bytes)) => serde_json::from_slice(&bytes).map_err(|_| "it does not parse"),
            Ok(None) => Err("it is not there"),
            Err(_) => Err("it cannot be read"),
        };
        display
            .map_err(|why| {
                self.host
                    .log(&format!("shoephoned: job {id}: display text: {why}"));
            })
            .ok()
    }

    /// Whether `state`, just read from the state directory, can be written
    /// back to it.
    fn rewritable(storage: &dyn Storage, host: &dyn Host, state: &SavedState) -> bool {
        match Self::write_state(storage, state) {
            Ok(()) => true,
            Err(e) => {
                host.log(&format!(
                    "shoephoned: the saved state cannot be rewritten ({e}); starting with nothing open"
                ));
                false
            }
        }
    }

    fn write_state(storage: &dyn Storage, state: &SavedState) -> Result<(), String> {
        let json = serde_json::to_string(state).map_err(|e| e.to_string())?;
        storage.save_state(&json)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The runner the configuration gives `job` to.
    fn runner_for(&self, job: &Job) -> Option<&String> {
        match job.kind {
            JobKind::Recipe { .. } => self.config.recipes.get(&job.project).map(|r| &r.runner),
            _ => self.config.projects.get(&job.project).map(|p| &p.runner),
        }
    }

    pub(crate) fn now(&self) -> SystemTime {
        self.host.now()
    }

    /// Whether sign-in is on: whether there is a `[callers]` table.
    pub(crate) fn signs_callers(&self) -> bool {
        self.caller_keys.is_some()
    }

    /// The keys that requests of one kind are checked against.
    pub(crate) fn signer_keys(&self, signs: Signs) -> Option<&Verifier> {
        match signs {
            Signs::Runner => Some(&self.runner_keys),
            Signs::Caller => self.caller_keys.as_ref(),
        }
    }

    /// Remember the nonce of a request whose signature has verified. The
    /// outer error is a failed storage commit, and the inner that the nonce
    /// was already used. A state file that cannot be written does not refuse
    /// the request: the write is tried again later.
    pub(crate) fn record_nonce(
        &self,
        signs: Signs,
        name: &str,
        nonce: &str,
        keep: Keep,
    ) -> Result<Result<(), Refusal>, Fail> {
        self.with(|inner| {
            let cache = match signs {
                Signs::Runner => &mut inner.verifier,
                Signs::Caller => &mut inner.caller_nonces,
            };
            cache.record(self.host.now(), self.host.monotonic(), name, nonce, keep)
        })
    }

    pub fn device_names(&self) -> Vec<String> {
        self.inner
            .lock()
            .expect("daemon lock")
            .devices
            .iter()
            .map(|d| d.name.clone())
            .collect()
    }

    /// Run `f` under the lock, then flush any ledger events it produced.
    /// The append happens before the lock is released, so two concurrent
    /// callers' ledger writes land in the same order as their state
    /// transitions. A failed append is logged and recorded in
    /// `ledger_failed`, but `f`'s own result is returned regardless: `kill`
    /// and `decline` use `with`, and they must stay effective even when the
    /// disk backing the ledger is full.
    ///
    /// All of the call's writes are made inside [`Storage::atomic`]. The
    /// error is that commit failing, which cannot happen on files.
    fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> Result<T, Fail> {
        let mut inner = self.inner.lock().expect("daemon lock");
        let mut f = Some(f);
        let mut done = None;
        self.storage
            .atomic(&mut || {
                let f = f.take().ok_or("the storage ran a call twice")?;
                let out = f(&mut inner);
                let now = self.host.now();
                let mut pushes = std::mem::take(&mut inner.held);
                pushes.extend(self.drain_and_append(&mut inner, now));
                let targets = push_targets(&inner);
                let badge = badge_count(&mut inner, now);
                let reaped = reap_activities(&mut inner, now);
                prune_jobs(&mut inner, now);
                self.persist_state(&mut inner);
                done = Some((out, pushes, targets, badge, reaped));
                Ok(())
            })
            .map_err(|e| self.commit_failed(&e))?;
        drop(inner);
        let (out, pushes, targets, badge, reaped) =
            done.ok_or_else(|| self.commit_failed("the storage did not run the call"))?;
        self.dispatch_pushes(pushes, targets, badge);
        self.dispatch_activity_ends(reaped);
        Ok(out)
    }

    /// The storage did not keep a call's writes, so nothing is reported as
    /// done and no push is sent.
    fn commit_failed(&self, error: &str) -> Fail {
        self.host.log(&format!("shoephoned: storage: {error}"));
        Fail::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_unavailable",
            "a change could not be saved, so this call was not completed; check before trying again",
        )
    }

    /// Write the grant state to disk if it has changed since the last write,
    /// while still holding the lock. Called after the ledger append for the
    /// same change, so the file is never ahead of the ledger;
    /// [`Grants::restore`] makes a file that is behind it fail closed.
    ///
    /// A failed write is not an error to the caller: a kill must take
    /// effect in memory whatever the disk does. The stale file is removed
    /// instead, so the next start has nothing open or waiting, and every
    /// later call and the reaper's timer try the write again.
    ///
    /// If the removal fails too, an older file stays behind, and three
    /// things stand between it and a window that was killed since:
    ///
    /// - the ledger check at startup, when the kill's ledger line was
    ///   written;
    /// - the startup check that the file can be rewritten (`rewritable`),
    ///   when the disk is still refusing writes;
    /// - the retry on the timer, when the disk recovers while this process
    ///   is still running.
    ///
    /// What is left: the ledger line, this write and the removal all fail,
    /// the disk then recovers, and the daemon restarts before the next retry
    /// lands. In that case alone a killed window is open again after the
    /// restart, until its approved end.
    ///
    /// Returns whether the file now holds what is in memory.
    fn persist_state(&self, inner: &mut Inner) -> bool {
        let current = SavedState::of(inner);
        if inner
            .saved
            .as_ref()
            .is_some_and(|saved| saved.same_state(&current))
        {
            self.remove_dead_blobs(inner);
            return true;
        }
        match Self::write_state(self.storage.as_ref(), &current) {
            Ok(()) => {
                inner.saved = Some(current);
                self.remove_dead_blobs(inner);
                true
            }
            Err(e) => {
                self.host.log(&format!(
                    "shoephoned: saving state: {e}; a restart will close every open window and drop every job and request"
                ));
                inner.saved = None;
                if let Err(e) = self.storage.clear_state() {
                    self.host.log(&format!(
                        "shoephoned: {e}; a restart may load an older saved state"
                    ));
                }
                false
            }
        }
    }

    /// Expire what is due and end the Live Activities of windows that have
    /// gone. Expiry sends no request, so the server calls this on a timer.
    /// It is a call that does nothing of its own, so that what it expires is
    /// ledgered, pushed and saved as after any other, and a write that failed
    /// earlier is tried again.
    pub fn reap_expired(&self) {
        // A failed commit is logged where it fails.
        let _ = self.with(|_| ());
        self.announce();
    }

    /// When [`Daemon::tick`] next has something to do, for a host that
    /// sleeps in between and must be woken for it. A time that has passed
    /// means now. All of it:
    ///
    /// - a pending SSH request times out;
    /// - a window with a Live Activity ends, when there is an APNs sender to
    ///   end the activity with (a window with none ends by itself: every
    ///   read of it looks at the time);
    /// - a job times out, planning, waiting for the approver, approved and
    ///   unclaimed, or claimed (the claim's end);
    /// - an attestation waiting for the approver times out;
    /// - a device change waits to be announced;
    /// - a start recorded something whose push is still held.
    ///
    /// Nothing that is only retention: a finished job, a ceremony, a browser
    /// session and an approved attestation are each dropped by the next
    /// call that would see them.
    pub fn next_deadline(&self) -> Option<SystemTime> {
        let now = self.host.now();
        let policy = self.config.policy();
        let queued = self.storage.load_announcements();
        let inner = self.inner.lock().expect("daemon lock");
        let due = !inner.held.is_empty() || queued.is_ok_and(|q| !q.is_empty());
        let saved = inner.grants.snapshot();
        let ends = self.apns.as_ref().and_then(|_| {
            inner
                .activities
                .keys()
                .map(|id| {
                    let open = saved.windows.iter().find(|w| w.id == *id);
                    open.map_or(now, |w| w.scope.ends_at)
                })
                .min()
        });
        let pending = saved.pending.map(|p| p.created + policy.pending_ttl);
        [
            due.then_some(now),
            pending,
            ends,
            inner.jobs.next_deadline(),
            inner.attests.next_deadline(&policy),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Everything [`Daemon::next_deadline`] names that is due, for a host
    /// with no timer. More than [`Daemon::reap_expired`]: it times out jobs
    /// and attestations too, which a server that is always running leaves to
    /// the next request. Safe to run twice.
    ///
    /// An error means something that was due may still be: nothing was saved,
    /// or what was sent could not be taken off the queue. After a tick with
    /// no error the next deadline is later than now, so a host that sets an
    /// alarm for it is not woken again at once.
    pub fn tick(&self) -> Result<(), String> {
        let (now, policy) = (self.host.now(), self.config.policy());
        self.with(|inner| settle_lapsed(inner, now, &policy))
            .map_err(|_| "the storage did not keep what expired".to_owned())?;
        if !self.announce() {
            return Err("what was announced could not be taken off the queue".to_owned());
        }
        Ok(())
    }

    /// Ledger and queue the removal of a device whose enrollment was
    /// recorded and then failed.
    fn record_removal(&self, inner: &mut Inner, name: &str, now: SystemTime) {
        let change = Announcement::DeviceRemoved;
        let line = LedgerEntry::device_change(change, name, now);
        if let Err(e) = self.storage.append_ledger(&[line]) {
            self.host.log(&format!("shoephoned: ledger: {e}"));
            inner.ledger_failed = Some(e);
        }
        if let Err(e) = self.storage.queue_announcement(change) {
            self.host.log(&format!("shoephoned: announcements: {e}"));
        }
    }

    /// Send the device changes that wait to be announced: after an
    /// enrollment, and on the timer for those made at the console, where
    /// there is nothing to send with. Not at start, because a daemon is made
    /// before there is anything to send with. They
    /// are dropped only after the sender has them, so a stop between the two
    /// sends them again rather than not at all. False when the queue kept
    /// what should be gone from it.
    fn announce(&self) -> bool {
        // One run at a time, from the load to the drop: a second one would
        // find the first one's alerts not yet with the sender and drop them.
        // The daemon's own lock is not held while sending.
        let mut announced = self.announced.lock().expect("announced lock");
        let mut waiting = match self.storage.load_announcements() {
            Ok(waiting) => waiting,
            Err(e) => {
                if !self.queue_error_logged.swap(true, Ordering::Relaxed) {
                    self.host.log(&format!("shoephoned: announcements: {e}"));
                }
                // Nothing is due from a queue that cannot be read.
                return true;
            }
        };
        let sent: Vec<u64> = waiting.iter().map(|q| q.id).collect();
        if sent.is_empty() {
            return true;
        }
        waiting.retain(|q| announced.insert(q.id));
        let (targets, badge) = {
            let mut inner = self.inner.lock().expect("daemon lock");
            let now = self.host.now();
            (push_targets(&inner), badge_count(&mut inner, now))
        };
        let pushes = waiting.iter().map(|q| push_for_device(q.change));
        self.dispatch_pushes(pushes.collect(), targets, badge);
        // All of them, so that one a drop failed for is tried again.
        let dropped = self.storage.drop_announcements(&sent);
        if let Err(e) = &dropped
            && !waiting.is_empty()
        {
            self.host.log(&format!("shoephoned: announcements: {e}"));
        }
        dropped.is_ok()
    }

    /// Like [`Daemon::with`], but for calls that must refuse rather than
    /// grant anything once the ledger cannot be trusted: `request`, `issue`,
    /// `approve_finish`, and the `test-hooks` approval. If a previous call
    /// already found the ledger unwritable, this refuses immediately,
    /// without running `f` at all. Otherwise it runs `f` and appends its
    /// events under the same lock; if that append fails, the in-memory
    /// transition `f` made still stands (there is no undo), but the caller
    /// is told the same `ledger_unavailable` failure instead of `f`'s own
    /// result, so nothing further is granted on the strength of a decision
    /// this daemon cannot prove it recorded.
    fn audited<T>(&self, f: impl FnOnce(&mut Inner) -> Result<T, Fail>) -> Result<T, Fail> {
        self.audited_or_undo(|inner| f(inner).map(|t| (t, ())), |_, ()| ())
    }

    /// [`Daemon::audited`] for a change the caller can take back. `f` returns
    /// its result and whatever `undo` needs; if the ledger append then
    /// fails, `undo` runs under the same lock, before any other caller can
    /// see the change, and the caller is told `ledger_unavailable`. `undo`
    /// does not run when `f` itself failed, so `f` must not change state on
    /// an error path. When `undo` runs, the pushes for the call's events are
    /// discarded: the ledger holds no line for them and the change no longer
    /// stands, so the phone is not told.
    fn audited_or_undo<T, U>(
        &self,
        f: impl FnOnce(&mut Inner) -> Result<(T, U), Fail>,
        undo: impl FnOnce(&mut Inner, U),
    ) -> Result<T, Fail> {
        self.audited_and_saved(f, undo, false)
    }

    /// [`Daemon::audited_or_undo`], and with `must_save` for a change that
    /// may not be answered until it is saved: if the state cannot be
    /// written, `undo` runs under the same lock and the caller is told
    /// `state_unavailable`.
    fn audited_and_saved<T, U>(
        &self,
        f: impl FnOnce(&mut Inner) -> Result<(T, U), Fail>,
        undo: impl FnOnce(&mut Inner, U),
        must_save: bool,
    ) -> Result<T, Fail> {
        let mut inner = self.inner.lock().expect("daemon lock");
        if inner.ledger_failed.is_some() {
            return Err(Self::ledger_unavailable());
        }
        let (mut f, mut undo) = (Some(f), Some(undo));
        let mut done = None;
        self.storage
            .atomic(&mut || {
                let f = f.take().ok_or("the storage ran a call twice")?;
                let out = f(&mut inner);
                let now = self.host.now();
                let mut pushes = self.drain_and_append(&mut inner, now);
                let append_failed = inner.ledger_failed.is_some();
                let (mut out, mut taken) = match out {
                    Ok((_, taken)) if append_failed => {
                        if let Some(undo) = undo.take() {
                            undo(&mut inner, taken);
                        }
                        // The change was taken back and its ledger line was
                        // not written, so the phone must not be told it
                        // happened.
                        pushes.clear();
                        (Err(Self::ledger_unavailable()), None)
                    }
                    Ok((value, taken)) => (Ok(value), Some(taken)),
                    Err(e) => (Err(e), None),
                };
                pushes.splice(0..0, std::mem::take(&mut inner.held));
                let targets = push_targets(&inner);
                let badge = badge_count(&mut inner, now);
                let reaped = reap_activities(&mut inner, now);
                prune_jobs(&mut inner, now);
                if !self.persist_state(&mut inner)
                    && must_save
                    && let (Some(taken), Some(undo)) = (taken.take(), undo.take())
                {
                    undo(&mut inner, taken);
                    out = Err(Self::state_unavailable());
                }
                done = Some((
                    std::mem::replace(&mut out, Err(Self::state_unavailable())),
                    append_failed,
                    pushes,
                    targets,
                    badge,
                    reaped,
                ));
                Ok(())
            })
            .map_err(|e| self.commit_failed(&e))?;
        drop(inner);
        let (out, append_failed, pushes, targets, badge, reaped) =
            done.ok_or_else(|| self.commit_failed("the storage did not run the call"))?;
        self.dispatch_pushes(pushes, targets, badge);
        self.dispatch_activity_ends(reaped);
        if append_failed {
            return Err(Self::ledger_unavailable());
        }
        out
    }

    fn state_unavailable() -> Fail {
        Fail::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "state_unavailable",
            "the daemon could not save this, so nothing was handed out; try again",
        )
    }

    fn ledger_unavailable() -> Fail {
        Fail::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ledger_unavailable",
            "the audit ledger cannot be written; approvals and certificates are refused until the daemon restarts with a writable ledger",
        )
    }

    /// Drain this call's ledger events and append them, then persist the
    /// id/serial counter if it moved, all while still holding the lock. On
    /// either failure this logs and sets `ledger_failed`; it does not
    /// itself decide what the caller does about that. The counter is
    /// checked unconditionally, not only when there were events to append:
    /// it only ever advances alongside an event (`request` and a fresh
    /// `issue` each push one when they call `take_id`), so this never does
    /// avoidable work, but it also never assumes that pairing rather than
    /// re-deriving it, which is one fewer thing to keep in sync by hand.
    fn drain_and_append(&self, inner: &mut Inner, now: SystemTime) -> Vec<Push> {
        // Expire what is due at `now` first. The caller does the rest of its
        // work as of the same moment, so nothing after this queues an event
        // that the saved state would get ahead of.
        inner.grants.windows(now);
        let events = inner.grants.take_events();
        let job_events = inner.jobs.take_events();
        let attest_events = inner.attests.take_events();
        let actor = inner.actor.take();
        if !events.is_empty() || !job_events.is_empty() || !attest_events.is_empty() {
            let mut entries: Vec<LedgerEntry> = events
                .iter()
                .map(LedgerEntry::from)
                .chain(job_events.iter().map(LedgerEntry::from))
                .chain(attest_events.iter().map(LedgerEntry::from))
                .collect();
            for entry in &mut entries {
                if BY_A_CALLER.contains(&entry.kind.as_str()) {
                    entry.caller.clone_from(&actor);
                }
            }
            if let Err(e) = self.storage.append_ledger(&entries) {
                self.host.log(&format!("shoephoned: ledger: {e}"));
                inner.ledger_failed = Some(e);
            }
        }
        let next_id = inner.grants.next_id();
        if next_id != inner.persisted_next_id {
            match self.storage.save_next_id(next_id) {
                Ok(()) => inner.persisted_next_id = next_id,
                Err(e) => {
                    self.host.log(&format!("shoephoned: next_id: {e}"));
                    inner.ledger_failed = Some(e);
                }
            }
        }
        events
            .iter()
            .map(push_for)
            .chain(job_events.iter().map(push_for_job))
            .chain(attest_events.iter().map(push_for_attest))
            .collect()
    }

    /// Send the content-free pushes for this call's events. Always called
    /// after the lock is released, so that the host's delivery never runs
    /// while another caller is waiting on the daemon lock.
    fn dispatch_pushes(
        &self,
        pushes: Vec<Push>,
        targets: Vec<(String, Option<Vec<String>>)>,
        badge: u64,
    ) {
        if pushes.is_empty() {
            return;
        }
        let mut batch = Vec::new();
        if let Some(n) = &self.notifier {
            batch.extend(pushes.iter().map(|p| n.request(*p)));
        }
        if let Some(a) = &self.apns {
            for p in &pushes {
                for (t, kinds) in &targets {
                    if let Some(kinds) = kinds
                        && !p.is_for_everyone()
                        && !kinds.iter().any(|k| k == p.kind())
                    {
                        continue;
                    }
                    match a.request(*p, t, badge, self.host.now()) {
                        Ok(request) => batch.push(request),
                        Err(e) => self.host.log(&format!("shoephoned: {e}")),
                    }
                }
            }
        }
        if !batch.is_empty() {
            self.host.deliver(batch);
        }
    }

    /// Send one Live Activity `end` push per reaped token. Called after the
    /// lock is released, for the same reason as [`Daemon::dispatch_pushes`].
    fn dispatch_activity_ends(&self, reaped: Vec<ActivityToken>) {
        if reaped.is_empty() {
            return;
        }
        if let Some(a) = &self.apns {
            let now = self.host.now();
            let mut batch = Vec::new();
            for r in &reaped {
                match a.activity_end_request(&r.token, r.ends_at, now) {
                    Ok(request) => batch.push(request),
                    Err(e) => self.host.log(&format!("shoephoned: {e}")),
                }
            }
            if !batch.is_empty() {
                self.host.deliver(batch);
            }
        }
    }

    pub(crate) fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The router, one route for each entry of [`ROUTES`].
    pub fn router(self: Arc<Self>) -> Router {
        let mut router = Router::new();
        for route in ROUTES {
            // Without sign-in there is nothing to sign in to, and the path
            // answers as any other that does not exist.
            if route.path.starts_with(SIGNIN_PATHS) && self.seal.is_none() {
                continue;
            }
            let checked = middleware::from_fn_with_state((self.clone(), route), sign_in);
            let mut routed = handler(route).route_layer(checked);
            // Outside the sign-in, so that it reads under the same limit.
            if route.method == Method::POST {
                let limit = route.body_limit_under(&self.limits);
                routed = routed.route_layer(DefaultBodyLimit::max(limit));
            }
            router = router.route(route.path, routed);
        }
        router.with_state(self)
    }
}

/// The handler of `route`. A route in the table with no arm here stops the
/// daemon as it starts.
fn handler(route: &Route) -> MethodRouter<Arc<Daemon>> {
    match route.path {
        "/" => get(page),
        "/api/status" => get(status),
        "/api/request" => post(request),
        "/api/request/{id}" => get(poll),
        "/api/issue" => post(issue),
        "/api/trust" => post(trust),
        "/api/apply" => post(apply),
        "/api/run" => post(run),
        "/api/recipes" => get(recipes),
        "/api/job/{id}" => get(job),
        "/api/attest" => post(attest),
        "/api/attest/{id}" => get(attest_poll),
        "/api/runner/poll" => post(runner_poll),
        "/api/runner/archive/{id}" => get(runner_archive),
        "/api/runner/submit" => post(runner_submit),
        "/api/runner/recipes" => post(runner_recipes),
        "/api/runner/refuse" => post(runner_refuse),
        "/api/runner/claim" => post(runner_claim),
        "/api/runner/finish" => post(runner_finish),
        "/api/kill" => post(kill),
        "/api/pending" => get(pending),
        "/api/approve/start" => post(approve_start),
        "/api/approve/finish" => post(approve_finish),
        "/api/decline" => post(decline),
        "/api/enroll/start" => post(enroll_start),
        "/api/enroll/finish" => post(enroll_finish),
        "/api/push/register" => post(push_register),
        "/api/push/activity" => post(push_activity),
        "/api/ledger" => get(ledger),
        "/api/signin/start" => post(signin_start),
        "/api/signin/finish" => post(signin_finish),
        #[cfg(feature = "test-hooks")]
        "/api/test/approve" => post(test_approve),
        #[cfg(feature = "test-hooks")]
        "/api/test/approve_job" => post(test_approve_job),
        other => unreachable!("route {other} has no handler"),
    }
}

type App = State<Arc<Daemon>>;

/// How often the server looks for windows that expired on their own.
pub const REAP_INTERVAL: Duration = Duration::from_secs(15);

/// What the app icon should read: the things waiting on the person, a
/// pending request plus a waiting job. Open windows do not count; the Live
/// Activity shows those. Computed under the lock beside the targets, because
/// by the time the push is sent the lock is gone and the state may have
/// moved.
///
/// The daemon holds at most one pending request or waiting job, so this is
/// 0, 1 or 2.
fn badge_count(inner: &mut Inner, now: SystemTime) -> u64 {
    inner.grants.pending_count(now)
        + u64::from(inner.jobs.waiting(now).is_some())
        + u64::from(inner.attests.has_waiting())
}

/// Remove and return the Live Activity tokens whose window is no longer
/// open (killed, or expired as `Grants::tick` just dropped it). The caller
/// sends the `end` pushes after releasing the lock.
fn reap_activities(inner: &mut Inner, now: SystemTime) -> Vec<ActivityToken> {
    if inner.activities.is_empty() {
        return Vec::new();
    }
    let open: HashSet<u64> = inner.grants.windows(now).iter().map(|w| w.id).collect();
    let gone: Vec<u64> = inner
        .activities
        .keys()
        .filter(|id| !open.contains(id))
        .copied()
        .collect();
    gone.iter()
        .filter_map(|id| inner.activities.remove(id))
        .collect()
}

/// What the phone is told of a change to the enrolled devices.
fn push_for_device(change: Announcement) -> Push {
    match change {
        Announcement::DeviceAdded => Push::DeviceAdded,
        Announcement::DeviceRemoved => Push::DeviceRemoved,
    }
}

/// Every ledger event becomes a push; the device, not the daemon, keeps the
/// audit trail (DESIGN.md, custody rule 6). The match is exhaustive on
/// purpose, with no `_` arm: a new `Event` variant does not compile until
/// someone decides what the phone is told about it.
fn push_for(event: &Event) -> Push {
    match event {
        Event::Requested { .. } => Push::RequestWaiting,
        Event::Approved { .. } => Push::WindowOpened,
        Event::Issued { .. } => Push::CertificateIssued,
        Event::Declined { .. } => Push::RequestDeclined,
        Event::TimedOut { .. } => Push::RequestTimedOut,
        Event::Killed { .. } => Push::WindowKilled,
    }
}

/// Every job event becomes a push too, so the audit rule holds for
/// Terraform and recipe jobs as it does for SSH windows. Exhaustive for the
/// same reason as [`push_for`]. Only a `Waiting` job interrupts; a filed
/// request is a quiet record, because nobody is asked until a plan or a
/// command is ready. `kind` is `"trust"`, `"apply"` or `"recipe"`.
///
/// A recipe has its own pushes where the Terraform wording would be wrong
/// (started, waiting, ran, failed). The events that carry no kind (filed,
/// approved, refused, declined, timed out, killed, unknown outcome) share
/// one push across the job kinds, worded to fit all three.
fn push_for_job(event: &JobEvent) -> Push {
    match event {
        JobEvent::Requested { .. } => Push::JobRequested,
        JobEvent::Started { kind, .. } => match *kind {
            "trust" | "apply" => Push::PlanStarted,
            "recipe" => Push::RecipeStarted,
            other => {
                // `JobKind::name` returns only the three above.
                debug_assert!(false, "unknown job kind {other:?}");
                Push::PlanStarted
            }
        },
        JobEvent::Waiting { kind, .. } => match *kind {
            "trust" => Push::TrustWaiting,
            "apply" => Push::ApplyWaiting,
            "recipe" => Push::RecipeWaiting,
            other => {
                // `JobKind::name` returns only the three above.
                debug_assert!(false, "unknown job kind {other:?}");
                Push::ApplyWaiting
            }
        },
        JobEvent::Approved { .. } => Push::JobApproved,
        JobEvent::Refused { .. } => Push::PlanRefused,
        JobEvent::Applied { .. } => Push::Applied,
        JobEvent::Trusted { .. } => Push::Trusted,
        JobEvent::ApplyFailed { .. } => Push::ApplyFailed,
        JobEvent::Ran { .. } => Push::RecipeRan,
        JobEvent::RecipeFailed { .. } => Push::RecipeFailed,
        JobEvent::OutcomeUnknown { .. } | JobEvent::Unissued { .. } => Push::OutcomeUnknown,
        JobEvent::Declined { .. } => Push::RequestDeclined,
        JobEvent::TimedOut { .. } => Push::RequestTimedOut,
        JobEvent::Killed { .. } => Push::JobKilled,
    }
}

/// Every attest event becomes a push, for the same audit rule. Exhaustive,
/// with no `_` arm. An attest request reuses the SSH request's kinds, so the
/// app's notification settings cover it without a new choice: a waiting
/// statement interrupts like a waiting request.
fn push_for_attest(event: &AttestEvent) -> Push {
    match event {
        AttestEvent::Requested { .. } => Push::RequestWaiting,
        AttestEvent::Approved { .. } => Push::JobApproved,
        AttestEvent::Declined { .. } => Push::RequestDeclined,
        AttestEvent::TimedOut { .. } => Push::RequestTimedOut,
    }
}

/// What the access middleware asks of the daemon about a device or a page.
impl Daemon {
    /// Whether the phone's two headers name an enrolled device and hold its
    /// secret. Reads only; nothing is written or logged either way.
    pub(crate) fn device_by_headers(
        &self,
        id: Option<&str>,
        secret: Option<&str>,
    ) -> Result<String, Fail> {
        let refuse =
            |code: &str, why: &str| Fail::new(StatusCode::UNAUTHORIZED, code, why.to_owned());
        let reenroll = || refuse("reenroll_required", "this device has to be enrolled again");
        let (id, secret) = match (id, secret) {
            (Some(id), Some(secret)) => (id, secret),
            (Some(_), None) => return Err(reenroll()),
            (None, _) => return Err(refuse("bad_secret", "wrong device secret")),
        };
        let bytes = URL_SAFE_NO_PAD.decode(id).map_err(|_| reenroll())?;
        let inner = self.inner.lock().expect("daemon lock");
        let theirs = |device: &Device| {
            check_push_secret(device.push_secret_sha256.as_deref(), secret).map_err(
                |_| match device.push_secret_sha256 {
                    Some(_) => refuse("bad_secret", "wrong device secret"),
                    None => reenroll(),
                },
            )
        };
        self.usable_device(&inner.devices, &bytes, reenroll, theirs)?;
        Ok(id.to_owned())
    }

    /// The enrolled device with this credential id, once `proof` shows the
    /// request is from it. A synced credential enrolled while the
    /// configuration took them is refused once it no longer does.
    fn usable_device<'a>(
        &self,
        devices: &'a [Device],
        id: &[u8],
        unknown: impl FnOnce() -> Fail,
        proof: impl FnOnce(&Device) -> Result<(), Fail>,
    ) -> Result<&'a Device, Fail> {
        let device = devices
            .iter()
            .find(|d| AsRef::<[u8]>::as_ref(d.key.cred_id()) == id)
            .ok_or_else(unknown)?;
        proof(device)?;
        let cred = webauthn_rs::prelude::Credential::from(device.key.clone());
        refuse_synced(
            cred.backup_eligible,
            cred.backup_state,
            self.config.allow_synced_credentials,
        )?;
        Ok(device)
    }

    /// The device whose session `cookie` opens, while it is enrolled.
    pub(crate) fn device_by_cookie(&self, cookie: &str) -> Result<String, Fail> {
        let now = self.host.now();
        let inner = self.inner.lock().expect("daemon lock");
        let ended = || {
            Fail::new(
                StatusCode::UNAUTHORIZED,
                "session_ended",
                "the session has ended; sign in again",
            )
        };
        let session = signin::session(&inner.sessions, cookie, now).ok_or_else(ended)?;
        let id: &[u8] = session.device.as_ref();
        // The session is the proof: it was opened by the device's key.
        self.usable_device(&inner.devices, id, ended, |_| Ok(()))?;
        Ok(URL_SAFE_NO_PAD.encode(id))
    }

    /// Whether the page's cookie is a `__Host-` one, sent over https only.
    pub(crate) fn secure_cookie(&self) -> bool {
        self.config.rp_origin.starts_with("https://")
    }

    /// Refuse what another site's page could have made the browser send: a
    /// `POST` that is not JSON, or an `Origin` that is not the page's.
    pub(crate) fn same_site(&self, method: &Method, headers: &HeaderMap) -> Result<(), Fail> {
        let ours = Url::parse(&self.config.rp_origin)
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_default();
        if headers
            .get_all(header::ORIGIN)
            .iter()
            .any(|origin| origin.as_bytes() != ours.as_bytes())
        {
            return Err(Fail::new(
                StatusCode::FORBIDDEN,
                "bad_origin",
                "the request is from another site",
            ));
        }
        let json = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if *method == Method::POST && !json {
            return Err(Fail::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "bad_content_type",
                "the request must be application/json",
            ));
        }
        Ok(())
    }

    fn seal(&self) -> Result<&SealKey, Fail> {
        self.seal
            .as_ref()
            .ok_or_else(|| Fail::internal("there is no sign-in without [callers]"))
    }
}

/// Offer the page a challenge. It keeps nothing: what the finish needs comes
/// back in `sealed`.
async fn signin_start(State(d): App) -> Reply<serde_json::Value> {
    let now = d.host.now();
    let mut bytes = [0u8; 32];
    ca::OsEntropy.fill(&mut bytes);
    let nonce: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let devices = d.inner.lock().expect("daemon lock").devices.clone();
    if devices.is_empty() {
        return Err(Fail::new(
            StatusCode::PRECONDITION_FAILED,
            "no_devices",
            "no device is enrolled",
        ));
    }
    let (options, _) = d
        .start_authentication(&devices, &signin::challenge(&nonce))
        .map_err(Fail::internal)?;
    let sealed = d.seal()?.seal(&nonce, store::unix(now + CEREMONY_TTL));
    Ok(Json(
        serde_json::json!({ "options": options, "sealed": sealed }),
    ))
}

#[derive(serde::Deserialize)]
struct SigninFinish {
    sealed: String,
    credential: PublicKeyCredential,
}

/// Verify the key's signature over the sealed nonce and open a session.
/// Nothing is written until the signature has been verified.
async fn signin_finish(State(d): App, Json(body): Json<SigninFinish>) -> Result<Response, Fail> {
    let now = d.host.now();
    let sealed = d.seal()?.open(&body.sealed).ok_or_else(|| {
        Fail::new(
            StatusCode::FORBIDDEN,
            "bad_signin",
            "this sign-in was not started here; start again",
        )
    })?;
    if sealed.expires <= store::unix(now) {
        return Err(Fail::new(
            StatusCode::GONE,
            "signin_expired",
            "the sign-in took too long; start again",
        ));
    }
    let used = || {
        Fail::new(
            StatusCode::CONFLICT,
            "signin_used",
            "this sign-in was already used; start again",
        )
    };
    let devices = {
        let inner = d.inner.lock().expect("daemon lock");
        if inner.signins.iter().any(|s| s.nonce == sealed.nonce) {
            return Err(used());
        }
        inner.devices.clone()
    };
    let rejected = |why: String| Fail::new(StatusCode::FORBIDDEN, "assertion_rejected", why);
    let (_, auth) = d
        .start_authentication(&devices, &signin::challenge(&sealed.nonce))
        .map_err(rejected)?;
    let result = d
        .webauthn
        .finish_securitykey_authentication(&body.credential, &auth)
        .map_err(|e| rejected(e.to_string()))?;
    refuse_synced(
        result.backup_eligible(),
        result.backup_state(),
        d.config.allow_synced_credentials,
    )?;
    let mut bytes = [0u8; 32];
    ca::OsEntropy.fill(&mut bytes);
    let cookie = URL_SAFE_NO_PAD.encode(bytes);
    let ends = now + signin::SESSION_TTL;
    d.with(|inner| {
        // Again, under the lock that records it.
        inner.signins.retain(|s| store::unix(now) < s.expires);
        if inner.signins.iter().any(|s| s.nonce == sealed.nonce) {
            return Err(used());
        }
        if inner.signins.len() >= signin::MAX_SIGNINS {
            return Err(Fail::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_signins",
                "too many sign-ins at once; try again in a few minutes",
            ));
        }
        let device = inner
            .devices
            .iter_mut()
            .find(|x| x.key.cred_id() == result.cred_id())
            .ok_or_else(|| {
                Fail::new(
                    StatusCode::FORBIDDEN,
                    "unknown_device",
                    "credential is not enrolled",
                )
            })?;
        if device.key.update_credential(&result) == Some(true) {
            d.storage
                .save_devices(&inner.devices)
                .map_err(Fail::internal)?;
        }
        let before = inner.sessions.clone();
        inner.signins.push(UsedSignin {
            nonce: sealed.nonce.clone(),
            expires: sealed.expires,
        });
        signin::add_session(
            &mut inner.sessions,
            Session {
                cookie_sha256: store::sha256_hex(&cookie),
                device: result.cred_id().clone(),
                ends,
            },
        );
        // Nobody is signed in by a session that a restart would forget was
        // ever signed for.
        if !d.persist_state(inner) {
            inner.sessions = before;
            inner.signins.pop();
            return Err(Daemon::state_unavailable());
        }
        Ok(())
    })??;
    let cookie = signin::set_cookie(d.secure_cookie(), &cookie);
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({ "ends_at": store::unix(ends) })),
    )
        .into_response())
}

/// Each device's push token with the kinds it asked for; `None` means all.
fn push_targets(inner: &Inner) -> Vec<(String, Option<Vec<String>>)> {
    inner
        .devices
        .iter()
        .filter_map(|d| d.push_token.clone().map(|t| (t, d.push_kinds.clone())))
        .collect()
}

fn window_views(inner: &mut Inner, now: SystemTime) -> Vec<WindowView> {
    inner
        .grants
        .windows(now)
        .iter()
        .map(|w| WindowView {
            id: w.id,
            host: w.scope.host.clone(),
            ends_at: store::unix(w.scope.ends_at),
            fingerprint: ca::fingerprint(&w.scope.public_key)
                .map(|f| f.to_string())
                .unwrap_or_default(),
        })
        .collect()
}

fn pending_view(p: &Pending, ttl: Duration) -> PendingView {
    PendingView {
        caller: p.caller.clone(),
        id: p.id,
        host: p.scope.host.clone(),
        principal: p.scope.principal.clone(),
        public_key: p.scope.public_key.clone(),
        ends_at: store::unix(p.scope.ends_at),
        match_code: p.match_code.clone(),
        nonce: p.nonce.clone(),
        requester: p.requester.clone(),
        reason: p.reason.clone(),
        context: p.context.clone(),
        fingerprint: ca::fingerprint(&p.scope.public_key)
            .map(|f| f.to_string())
            .unwrap_or_default(),
        created: store::unix(p.created),
        expires: store::unix(p.created + ttl),
    }
}

/// Overwrite a freshly started WebAuthn authentication ceremony's random
/// challenge with `challenge`, so the assertion the approver signs covers
/// exactly [`grant::bound_challenge`] for the pending request, not whatever
/// the library generated on its own.
///
/// `webauthn-rs` has no setter for either the public options' challenge or
/// the one buried in `SecurityKeyAuthentication`'s private
/// `AuthenticationState`. The `danger-allow-state-serialisation` feature
/// exists so a caller can round-trip that state instead, which is what this
/// does: serialize it to JSON, replace the nested `ast.challenge` field with
/// the same base64url encoding the crate itself would have produced for
/// `challenge`, then deserialize back into the type
/// `finish_securitykey_authentication` expects.
fn bind_challenge(
    mut rcr: RequestChallengeResponse,
    auth: SecurityKeyAuthentication,
    challenge: &[u8; 32],
) -> Result<(RequestChallengeResponse, SecurityKeyAuthentication), String> {
    rcr.public_key.challenge = challenge.to_vec();

    // `AuthenticationState::challenge` is written as URL-safe, unpadded
    // base64 in a human-readable format like JSON, so this is the identical
    // string `ast.challenge` needs.
    let encoded = serde_json::Value::String(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge),
    );
    let mut value = serde_json::to_value(&auth)
        .map_err(|e| format!("serializing authentication state: {e}"))?;
    value
        .get_mut("ast")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| "authentication state JSON has no \"ast\" object".to_owned())?
        .insert("challenge".to_owned(), encoded);
    let auth = serde_json::from_value(value)
        .map_err(|e| format!("rebuilding authentication state: {e}"))?;

    Ok((rcr, auth))
}

/// The signature algorithms a new security key may use, the preferred first:
/// ES256, then RS256, as COSE numbers them. A recipe's approval, the key list
/// in `status` and `devices --export-keys` all need ES256, and an
/// authenticator takes the first algorithm in the list that it can do.
const ENROLL_ALGORITHMS: [(i64, COSEAlgorithm); 2] =
    [(-7, COSEAlgorithm::ES256), (-257, COSEAlgorithm::RS256)];

/// Narrow a freshly started registration to [`ENROLL_ALGORITHMS`], both in
/// what the browser is offered and in what the finish will accept.
///
/// `webauthn-rs` offers its own list and has no setter for it. Since 0.6 that
/// list is ES384, RS256, ES256, so a key that can do ES384 would enroll with
/// one, and the daemon could then use it for less than it should. The state
/// is rewritten through JSON, as [`bind_challenge`] does for a challenge.
fn bind_algorithms(
    mut ccr: CreationChallengeResponse,
    reg: SecurityKeyRegistration,
) -> Result<(CreationChallengeResponse, SecurityKeyRegistration), String> {
    let offered = std::mem::take(&mut ccr.public_key.pub_key_cred_params);
    ccr.public_key.pub_key_cred_params = ENROLL_ALGORITHMS
        .iter()
        .filter_map(|(cose, _)| offered.iter().find(|p| p.alg == *cose).cloned())
        .collect();
    // ES256 is one the library offers too; a release that dropped it would
    // otherwise leave a list that no app or key could enroll from.
    if ccr.public_key.pub_key_cred_params.len() != ENROLL_ALGORITHMS.len() {
        return Err("the library no longer offers ES256 and RS256".to_owned());
    }

    let accepted = serde_json::to_value(ENROLL_ALGORITHMS.map(|(_, algorithm)| algorithm))
        .map_err(|e| format!("encoding algorithms: {e}"))?;
    let mut value =
        serde_json::to_value(&reg).map_err(|e| format!("serializing registration state: {e}"))?;
    *value
        .pointer_mut("/rs/credential_algorithms")
        .ok_or_else(|| "registration state JSON has no algorithm list".to_owned())? = accepted;
    let reg =
        serde_json::from_value(value).map_err(|e| format!("rebuilding registration state: {e}"))?;

    Ok((ccr, reg))
}

/// Take the credential protection extension out of what a new security key
/// is asked for.
///
/// `webauthn-rs` asks for `userVerificationRequired` protection while asking
/// for user verification only as `preferred`, and Chromium refuses that pair
/// (`NotSupportedError`), so no key could enroll on the web page. `preferred`
/// stays: `required` would shut out keys without a PIN. Nothing relied on is
/// lost: the library refuses an approval without user verification from a key
/// that verified its holder when it enrolled.
fn without_cred_protect(mut ccr: CreationChallengeResponse) -> CreationChallengeResponse {
    if let Some(extensions) = ccr.public_key.extensions.as_mut() {
        extensions.cred_protect = None;
    }
    ccr
}

/// Times out whatever waits past its limit in the shared gate, jobs and
/// attest requests alike (an SSH request is settled by `Grants` itself).
/// Every handler that asks the gate for a place, or shows what holds it,
/// calls this first: a request whose requester has gone must not keep the
/// place taken for a request of another kind.
fn settle_lapsed(inner: &mut Inner, now: SystemTime, policy: &Policy) {
    inner.jobs.tick(now, inner.grants.gate_mut(), policy);
    inner.attests.tick(now, inner.grants.gate_mut(), policy);
}

/// The page, which no other page may frame: a frame laid over a signed-in
/// one could turn the approver's clicks into End or Decline.
async fn page() -> ([(header::HeaderName, &'static str); 2], Html<&'static str>) {
    let unframed = [
        (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
        (header::X_FRAME_OPTIONS, "DENY"),
    ];
    (unframed, Html(PAGE))
}

async fn status(State(d): App) -> Reply<StatusReply> {
    let now = d.host.now();
    let policy = d.config.policy();
    let (devices, windows, job, approvers) = d.with(|inner| {
        settle_lapsed(inner, now, &policy);
        (
            inner.devices.iter().map(|x| x.name.clone()).collect(),
            window_views(inner, now),
            inner
                .jobs
                .active(now)
                .map(|j| job_status(j, inner.summaries.get(&j.id), inner.runs.get(&j.id))),
            inner.devices.iter().filter_map(approver_key).collect(),
        )
    })?;
    Ok(Json(StatusReply {
        version: VERSION.to_owned(),
        hosts: d.config.principals.keys().cloned().collect(),
        devices,
        windows,
        ca_fingerprint: d.ca.fingerprint().to_string(),
        job,
        approvers,
    }))
}

async fn request(
    State(d): App,
    Extension(by): Extension<Identity>,
    Json(body): Json<RequestBody>,
) -> Reply<RequestReply> {
    let key = ca::canonical_public_key(&body.public_key)
        .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, "bad_key", e.to_string()))?;
    let wanted = body
        .window_minutes
        .map(|m| Duration::from_secs(m.saturating_mul(60)));
    let now = d.host.now();
    let policy = d.config.policy();
    let ttl = policy.pending_ttl;
    let p = d.audited(|inner| {
        settle_lapsed(inner, now, &policy);
        let mut entropy = ca::OsEntropy;
        let p = inner
            .grants
            .request(
                now,
                &mut entropy,
                &body.host,
                &key,
                &body.requester,
                &body.reason,
                body.context.as_deref(),
                wanted,
            )
            .map_err(Fail::from)?;
        if let Some(caller) = by.caller() {
            inner.grants.set_caller(p.id, caller);
            inner.actor = Some(caller.to_owned());
        }
        Ok(p)
    })?;
    Ok(Json(RequestReply {
        id: p.id,
        match_code: p.match_code,
        host: p.scope.host,
        principal: p.scope.principal,
        ends_at: store::unix(p.scope.ends_at),
        pending_ttl: ttl.as_secs(),
    }))
}

async fn poll(State(d): App, Path(id): Path<u64>) -> Reply<RequestState> {
    let now = d.host.now();
    let state = d.with(|inner| {
        if inner.grants.pending(now).is_some_and(|p| p.id == id) {
            return RequestState::Pending;
        }
        match inner.grants.windows(now).iter().find(|w| w.id == id) {
            Some(w) => RequestState::Approved {
                ends_at: store::unix(w.scope.ends_at),
            },
            None => RequestState::Gone,
        }
    })?;
    Ok(Json(state))
}

async fn issue(State(d): App, Json(body): Json<IssueBody>) -> Reply<IssueReply> {
    let key = ca::canonical_public_key(&body.public_key)
        .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, "bad_key", e.to_string()))?;
    let now = d.host.now();
    let (window_id, outcome) = d.audited(|inner| {
        let outcome = inner
            .grants
            .issue(now, &body.host, &key, false)
            .map_err(Fail::from)?;
        prune_issued_cache(inner, now);
        let window_id = window_id_for(inner, now, &body.host, &key, &outcome)?;
        Ok((window_id, outcome))
    })?;
    let cert = match outcome {
        grant::Issuance::Fresh(cert) => cert,
        grant::Issuance::Reuse { .. } => {
            if let Some(cached) = d.with(|inner| inner.issued.get(&window_id).cloned())? {
                return Ok(Json(IssueReply {
                    certificate: cached.certificate,
                    serial: cached.serial,
                    valid_before: store::unix(cached.valid_before),
                    ends_at: store::unix(cached.window_ends_at),
                }));
            }
            // `Grants::issue` said to reuse, but no certificate is cached
            // for that window. The cache is saved along with what `issue`
            // remembers, so this takes a saved certificate that was dropped
            // at a restart, or a stop between the two writes. Force a fresh
            // certificate rather than fail the call.
            d.audited(
                |inner| match inner.grants.issue(now, &body.host, &key, true) {
                    Ok(grant::Issuance::Fresh(cert)) => Ok(cert),
                    Ok(grant::Issuance::Reuse { .. }) => {
                        Err(Fail::internal("force_fresh unexpectedly returned a reuse"))
                    }
                    Err(e) => Err(Fail::from(e)),
                },
            )?
        }
    };
    let signed =
        d.ca.sign(&cert, &body.host)
            .and_then(|c| c.to_openssh().map_err(ca::Error::from))
            .map_err(|e| Fail::internal(e.to_string()))?;
    d.with(|inner| {
        inner.issued.insert(
            window_id,
            CachedCertificate {
                certificate: signed.clone(),
                serial: cert.serial,
                valid_before: cert.valid_before,
                window_ends_at: cert.window_ends_at,
            },
        );
    })?;
    Ok(Json(IssueReply {
        certificate: signed,
        serial: cert.serial,
        valid_before: store::unix(cert.valid_before),
        ends_at: store::unix(cert.window_ends_at),
    }))
}

/// The id of the window a [`grant::Issuance`] belongs to, needed to key the
/// certificate cache. `Reuse` already carries it; for `Fresh` it is
/// whichever window matches the certificate's host, key and
/// `window_ends_at` -- the same selection `Grants::issue` used internally
/// to mint it -- found here while still holding the lock the certificate
/// was minted under.
fn window_id_for(
    inner: &mut Inner,
    now: SystemTime,
    host: &str,
    public_key: &str,
    outcome: &grant::Issuance,
) -> Result<u64, Fail> {
    match outcome {
        grant::Issuance::Reuse { window_id, .. } => Ok(*window_id),
        grant::Issuance::Fresh(cert) => inner
            .grants
            .windows(now)
            .iter()
            .find(|w| {
                w.scope.host == host
                    && w.scope.public_key == public_key
                    && w.scope.ends_at == cert.window_ends_at
            })
            .map(|w| w.id)
            .ok_or_else(|| Fail::internal("issued certificate has no matching window")),
    }
}

/// Drop cached certificates for windows that have since closed, so the
/// cache does not grow across a long-running daemon's lifetime. Run on each
/// `issue` call and as part of [`prune_jobs`], so also from the reaper's
/// timer: it costs nothing when the window count is small.
fn prune_issued_cache(inner: &mut Inner, now: SystemTime) {
    let live: HashSet<u64> = inner.grants.windows(now).iter().map(|w| w.id).collect();
    inner.issued.retain(|id, _| live.contains(id));
}

async fn kill(
    State(d): App,
    Extension(by): Extension<Identity>,
    Json(body): Json<KillBody>,
) -> Reply<serde_json::Value> {
    let now = d.host.now();
    match (body.host, body.project) {
        (Some(host), None) => {
            d.with(|inner| {
                inner.actor = by.caller().map(str::to_owned);
                inner.grants.kill(now, &host)?;
                // A ceremony for the request that kill just declined is stale.
                if inner.grants.pending(now).is_none() {
                    inner.approve = None;
                }
                Ok::<_, Refusal>(())
            })??;
            Ok(Json(serde_json::json!({ "killed": host })))
        }
        (None, Some(project)) => {
            let policy = d.config.policy();
            d.with(|inner| {
                inner.actor = by.caller().map(str::to_owned);
                inner
                    .jobs
                    .kill(now, inner.grants.gate_mut(), &policy, &project)
            })??;
            Ok(Json(serde_json::json!({ "killed": project })))
        }
        _ => Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "kill takes exactly one of host or project",
        )),
    }
}

/// Keep a requester-supplied link only if it is a short https URL without
/// whitespace, as `Grants::request` does.
fn clean_context(context: Option<&str>) -> Option<String> {
    context
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| grant::printable(c, 512))
        .filter(|c| c.starts_with("https://") && !c.chars().any(char::is_whitespace))
}

fn too_large(code: &str, what: &str) -> Fail {
    Fail::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        code,
        format!("{what} is too large"),
    )
}

/// File a job and keep what goes beside it. `archive` is the decoded trust
/// archive, if any. The id is taken only once the job is accepted, so a
/// refusal does not burn one. `check` runs first, under the lock the job is
/// filed under; a refusal from it files nothing.
#[allow(clippy::too_many_arguments)]
fn file_job(
    d: &Daemon,
    project: &str,
    kind: JobKind,
    archive: Option<Vec<u8>>,
    reason: &str,
    requester: &str,
    context: Option<&str>,
    by: &Identity,
    check: impl FnOnce(&Inner, &Policy) -> Result<(), Fail>,
) -> Result<(Job, u64), Fail> {
    let now = d.host.now();
    let policy = d.config.policy();
    let meta = JobMeta {
        requester: grant::printable(requester, 64),
        context: clean_context(context),
    };
    d.audited(|inner| {
        // Under the same lock as the filing, so what `check` saw cannot
        // change before the job exists.
        check(inner, &policy)?;
        settle_lapsed(inner, now, &policy);
        prune_jobs(inner, now);
        // Nothing is written for a request that is going to be refused.
        inner.jobs.check_request(
            now,
            inner.grants.gate_mut(),
            &policy,
            project,
            &kind,
            reason,
        )?;
        let id = inner.grants.next_id();
        // The archive is on disk before the job that needs it exists.
        if let Some(bytes) = &archive {
            d.save_blob(inner, &archive_blob(id), bytes)?;
        }
        let mut entropy = ca::OsEntropy;
        let job = inner.jobs.request(
            now,
            inner.grants.gate_mut(),
            &policy,
            &mut entropy,
            id,
            project,
            kind,
            reason,
        )?;
        let taken = inner.grants.allocate_id();
        debug_assert_eq!(taken, id, "the id peeked is the id taken");
        if archive.is_some() {
            inner.archives.insert(id);
        }
        inner.job_meta.insert(id, meta);
        if let Some(caller) = by.caller() {
            inner.jobs.set_caller(id, caller);
            inner.actor = Some(caller.to_owned());
        }
        let expires = store::unix(job.created + policy.plan_timeout);
        Ok((job, expires))
    })
}

/// Whether `credential` belongs to an enrolled device. A build with
/// `test-hooks` approves with no device at all, and marks that with an empty
/// id, which no security key has.
fn is_enrolled(devices: &[Device], credential: &CredentialID) -> bool {
    if cfg!(feature = "test-hooks") && AsRef::<[u8]>::as_ref(credential).is_empty() {
        return true;
    }
    devices.iter().any(|d| d.key.cred_id() == credential)
}

/// Drop what the daemon keeps beside a job once the job has moved past the
/// stage that needs it: the archive once the job is neither `Queued` nor
/// `Working`, the display once it is not `Waiting`, the claimed trust scope
/// once it is not `Claimed`, the requester notes once it is over, and the
/// apply summary and the recipe run's report once the job itself is gone.
/// A cached certificate goes with its window, and a ceremony with its time.
fn prune_jobs(inner: &mut Inner, now: SystemTime) {
    prune_issued_cache(inner, now);
    inner
        .approve
        .take_if(|c| c.over.started + CEREMONY_TTL <= now);
    inner.enroll.take_if(|c| c.started + CEREMONY_TTL <= now);
    inner.sessions.retain(|s| now < s.ends);
    inner.signins.retain(|s| store::unix(now) < s.expires);
    let ids: HashSet<u64> = inner
        .archives
        .iter()
        .chain(inner.job_meta.keys())
        .chain(inner.displays.iter())
        .chain(inner.summaries.keys())
        .chain(inner.runs.keys())
        .chain(inner.claimed.keys())
        .chain(inner.approvals.keys())
        .chain(inner.checks_approval.iter())
        .chain(inner.approvers.keys())
        .copied()
        .collect();
    for id in ids {
        // (queued or working, waiting, claimed, over)
        let (early, waiting, claimed, over) = match inner.jobs.job(now, id).map(|j| &j.state) {
            None => (false, false, false, true),
            Some(JobState::Queued | JobState::Working { .. }) => (true, false, false, false),
            Some(JobState::Waiting { .. }) => (false, true, false, false),
            Some(JobState::Claimed) => (false, false, true, false),
            Some(JobState::Approved { .. }) => (false, false, false, false),
            Some(JobState::Done(_)) => (false, false, false, true),
        };
        if !early && inner.archives.remove(&id) {
            inner.dead_blobs.insert(archive_blob(id));
        }
        if !waiting && inner.displays.remove(&id) {
            inner.dead_blobs.insert(display_blob(id));
        }
        if !claimed {
            inner.claimed.remove(&id);
        }
        if !matches!(
            inner.jobs.job(now, id).map(|j| &j.state),
            Some(JobState::Approved { .. })
        ) {
            inner.approvals.remove(&id);
            if !inner.attests.is_approved(id) {
                inner.approvers.remove(&id);
            }
        }
        if over {
            inner.job_meta.remove(&id);
            inner.checks_approval.remove(&id);
        }
        if inner.jobs.job(now, id).is_none() {
            inner.summaries.remove(&id);
            inner.runs.remove(&id);
        }
    }
}

/// Names of the top-level manifest keys whose values differ between
/// `manifest` and `baseline` (absent counts as an empty object), sorted.
/// Names only: a value never leaves this function.
fn changed_variables(manifest: &str, baseline: Option<&str>) -> Vec<String> {
    let object = |text: &str| match serde_json::from_str::<serde_json::Value>(text) {
        Ok(serde_json::Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    let (new, old) = (object(manifest), baseline.map(object).unwrap_or_default());
    let names: std::collections::BTreeSet<&String> = new.keys().chain(old.keys()).collect();
    names
        .into_iter()
        .filter(|k| new.get(*k) != old.get(*k))
        .cloned()
        .collect()
}

/// The agent's view of a submitted apply, from the scope and display the
/// daemon has just checked against each other.
fn apply_summary(scope: &ApplyScopeWire, display: &DisplayWire) -> SummaryView {
    let lines: Vec<&str> = display
        .address_text
        .as_deref()
        .unwrap_or("")
        .lines()
        .collect();
    SummaryView {
        create: scope.counts.create,
        update: scope.counts.update,
        replace: scope.counts.replace,
        delete: scope.counts.delete,
        addresses: lines
            .iter()
            .take(MAX_SUMMARY_ADDRESSES)
            .map(|l| (*l).to_owned())
            .collect(),
        addresses_omitted: lines.len().saturating_sub(MAX_SUMMARY_ADDRESSES) as u32,
        variables: changed_variables(
            display.manifest.as_deref().unwrap_or("{}"),
            display.baseline_manifest.as_deref(),
        ),
        baseline_status: scope.baseline_status.clone(),
    }
}

/// Refuse a request the daemon would refuse anyway before spending any work
/// on its payload. Read-only; `file_job` still decides, under the lock.
fn precheck_job(d: &Daemon, project: &str) -> Result<(), Fail> {
    let (now, policy) = (d.host.now(), d.config.policy());
    d.audited(|inner| {
        // Settle anything that has timed out first, as `file_job` does, so a
        // lapsed job does not make this say `busy`.
        settle_lapsed(inner, now, &policy);
        prune_jobs(inner, now);
        inner
            .jobs
            .precheck(now, inner.grants.gate_mut(), &policy, project)
            .map_err(Fail::from)
    })
}

async fn trust(
    State(d): App,
    Extension(by): Extension<Identity>,
    Json(body): Json<TrustBody>,
) -> Reply<JobReply> {
    precheck_job(&d, &body.project)?;
    // Bound the work before doing any of it: base64 grows data by 4/3.
    let most = d.limits.max_archive_bytes;
    if body.archive.len() > most.div_ceil(3) * 4 {
        return Err(archive_too_large(&d.limits));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body.archive.as_bytes())
        .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, "bad_archive", e.to_string()))?;
    if bytes.len() > most {
        return Err(archive_too_large(&d.limits));
    }
    let digest = sha256(&bytes);
    let (job, expires) = file_job(
        &d,
        &body.project,
        JobKind::Trust {
            archive_sha256: digest,
        },
        Some(bytes),
        &body.reason,
        &body.requester,
        body.context.as_deref(),
        &by,
        |_, _| Ok(()),
    )?;
    Ok(Json(JobReply {
        id: job.id,
        match_code: job.match_code,
        expires,
    }))
}

async fn apply(
    State(d): App,
    Extension(by): Extension<Identity>,
    Json(body): Json<ApplyBody>,
) -> Reply<JobReply> {
    precheck_job(&d, &body.project)?;
    if body.manifest.len() > MAX_MANIFEST_BYTES {
        return Err(too_large("manifest_too_large", "the manifest"));
    }
    let (job, expires) = file_job(
        &d,
        &body.project,
        JobKind::Apply {
            manifest: body.manifest,
            allow_destroy: body.allow_destroy,
        },
        None,
        &body.reason,
        &body.requester,
        body.context.as_deref(),
        &by,
        |_, _| Ok(()),
    )?;
    Ok(Json(JobReply {
        id: job.id,
        match_code: job.match_code,
        expires,
    }))
}

/// The catalog entry for the recipe `name`, if it can be asked for now.
/// Refuses, in this order: a recipe the configuration does not list
/// (`unknown_recipe`); one its runner has not listed in a catalog since this
/// daemon started (`recipe_unavailable`), which is every recipe of a runner
/// that does not know recipes; and one whose timeout is not below the
/// claim lifetime (`recipe_timeout_too_long`), because the daemon would
/// report such a run `outcome_unknown` while it was still going.
fn recipe_entry<'a>(
    d: &Daemon,
    inner: &'a Inner,
    policy: &Policy,
    name: &str,
) -> Result<&'a CatalogRecipe, Fail> {
    let configured = d.config.recipes.get(name).ok_or(Refusal::UnknownRecipe)?;
    let entry = inner
        .catalogs
        .get(&configured.runner)
        .and_then(|catalog| catalog.iter().find(|r| r.name == name))
        .ok_or_else(|| {
            Fail::new(
                StatusCode::CONFLICT,
                "recipe_unavailable",
                "the recipe's runner has not listed it; nothing can run it now",
            )
        })?;
    if !timeout_fits(entry.timeout_minutes, policy) {
        return Err(Fail::new(
            StatusCode::CONFLICT,
            "recipe_timeout_too_long",
            "the recipe's timeout is not below the daemon's claim lifetime",
        ));
    }
    Ok(entry)
}

/// Whether a run of `timeout_minutes` ends before a claimed job lapses.
fn timeout_fits(timeout_minutes: u32, policy: &Policy) -> bool {
    Duration::from_secs(u64::from(timeout_minutes) * 60) < policy.claim_ttl
}

/// `POST /api/run`: ask for one run of a named recipe. Without a
/// `[callers]` table it is unauthenticated, like `trust` and `apply`: it
/// shares the gate, the body is bounded, and nothing runs without the
/// approver's signature. Refused before anything is queued, ledgered or
/// pushed: an unknown or unavailable recipe, then whatever admission and
/// the gate refuse, then an oversized parameters text. The daemon does not
/// read the parameters; the runner checks them.
async fn run(
    State(d): App,
    Extension(by): Extension<Identity>,
    Json(body): Json<RunBody>,
) -> Reply<JobReply> {
    let (now, policy) = (d.host.now(), d.config.policy());
    d.audited(|inner| {
        recipe_entry(&d, inner, &policy, &body.recipe)?;
        settle_lapsed(inner, now, &policy);
        prune_jobs(inner, now);
        inner
            .jobs
            .precheck_recipe(now, inner.grants.gate_mut(), &policy, &body.recipe)
            .map_err(Fail::from)
    })?;
    if body.params.len() > MAX_PARAMS_BYTES {
        return Err(too_large("params_too_large", "the parameters text"));
    }
    let recipe = body.recipe.clone();
    let (job, expires) = file_job(
        &d,
        &body.recipe,
        JobKind::Recipe {
            params: body.params,
        },
        None,
        &body.reason,
        &body.requester,
        body.context.as_deref(),
        &by,
        // Checked again where the job is filed: a catalog upload between
        // the check above and here may have unlisted the recipe.
        |inner, policy| recipe_entry(&d, inner, policy, &recipe).map(|_| ()),
    )?;
    Ok(Json(JobReply {
        id: job.id,
        match_code: job.match_code,
        expires,
    }))
}

/// `GET /api/recipes`: what an agent may ask for now. Read-only, and
/// without a `[callers]` table unauthenticated. Built from the
/// configuration and the runners' catalogs: names, descriptions, parameter
/// declarations, digests. A catalog has no field for a secret's name or
/// value, so none can appear here.
async fn recipes(State(d): App) -> Reply<RecipesReply> {
    let policy = d.config.policy();
    let recipes = d.with(|inner| {
        d.config
            .recipes
            .iter()
            .filter_map(|(name, configured)| {
                let entry = recipe_entry(&d, inner, &policy, name).ok()?;
                Some(RecipeView {
                    name: name.clone(),
                    description: entry.description.clone(),
                    params: entry.params.clone(),
                    definition: entry.definition.clone(),
                    timeout_minutes: entry.timeout_minutes,
                    parallel: configured.parallel,
                })
            })
            .collect()
    })?;
    Ok(Json(RecipesReply { recipes }))
}

fn result_name(r: &JobResult) -> &'static str {
    match r {
        JobResult::Trusted => "trusted",
        JobResult::Applied => "applied",
        JobResult::Refused(_) => "refused",
        JobResult::PlanFailed(_) => "plan_failed",
        JobResult::ApplyFailed(_) => "apply_failed",
        JobResult::Ran => "ran",
        JobResult::RecipeFailed(_) => "recipe_failed",
        JobResult::OutcomeUnknown => "outcome_unknown",
        JobResult::Declined => "declined",
        JobResult::TimedOut => "timed_out",
        JobResult::Killed => "killed",
    }
}

/// The agent's view of a job. It names the state and the result and nothing
/// else about the contents: no manifest, no archive, no recipe parameter.
/// `run` is a finished recipe run's report, which holds only what the
/// runner's filter let through.
fn job_status(job: &Job, summary: Option<&SummaryView>, run: Option<&RunView>) -> JobStatus {
    let (kind, state, result) = (
        match job.kind {
            JobKind::Trust { .. } => "trust",
            JobKind::Apply { .. } => "apply",
            JobKind::Recipe { .. } => "recipe",
        },
        match &job.state {
            JobState::Queued => "queued",
            JobState::Working { .. } => "working",
            JobState::Waiting { .. } => "waiting",
            JobState::Approved { .. } => "approved",
            JobState::Claimed => "claimed",
            JobState::Done(_) => "done",
        },
        match &job.state {
            JobState::Done(r) => Some(result_name(r).to_owned()),
            _ => None,
        },
    );
    JobStatus {
        id: job.id,
        project: job.project.clone(),
        kind: kind.to_owned(),
        state: state.to_owned(),
        result,
        failure: match &job.state {
            JobState::Done(
                JobResult::Refused(f)
                | JobResult::PlanFailed(f)
                | JobResult::ApplyFailed(f)
                | JobResult::RecipeFailed(f),
            ) => Some(failure_view(f)),
            _ => None,
        },
        summary: summary.cloned(),
        // Shown only for a recipe that ran to an end the runner reported.
        run: match &job.state {
            JobState::Done(JobResult::Ran | JobResult::RecipeFailed(_)) => run.cloned(),
            _ => None,
        },
    }
}

/// `GET /api/job/{id}`. With sign-in on, a runner that signed sees only its
/// own jobs.
async fn job(
    State(d): App,
    Extension(by): Extension<Identity>,
    Path(id): Path<u64>,
) -> Reply<JobStatus> {
    let now = d.host.now();
    let policy = d.config.policy();
    let status = d.with(|inner| {
        settle_lapsed(inner, now, &policy);
        inner
            .jobs
            .job(now, id)
            .filter(|j| match &by {
                Identity::Runner(name) => d.runner_for(j) == Some(name),
                _ => true,
            })
            .map(|j| job_status(j, inner.summaries.get(&j.id), inner.runs.get(&j.id)))
    })?;
    status
        .map(Json)
        .ok_or_else(|| Fail::new(StatusCode::NOT_FOUND, "no_such_job", "no job with that id"))
}

/// Whether the runner of this job checks the approval itself, so that the
/// assertion is kept for its claim: every recipe's does, a trust's that sent
/// its own nonce, and an apply's that said so.
fn runner_checks(scope: &JobScope, declared: bool) -> bool {
    match scope {
        JobScope::Recipe(_) => true,
        JobScope::Trust(t) => t.runner_nonce.is_some(),
        JobScope::Apply(_) => declared,
    }
}

/// A runner that verifies the approval itself checks ES256 signatures only,
/// so a device with any other kind of key can never be listed there. Its
/// approval of such a job is refused here, before the job becomes approved,
/// so the person is told on the page and the request keeps waiting for a
/// device that can approve it, where it would otherwise be approved here and
/// then always refused by the runner. Any enrolled device may approve what
/// no runner checks: an SSH window, an attest statement, and a trust or an
/// apply whose runner does not.
fn checked_needs_es256(scope: &JobScope, checked: bool, has_es256_key: bool) -> Result<(), Fail> {
    if !checked || has_es256_key {
        return Ok(());
    }
    let what = match scope {
        JobScope::Recipe(_) => "a recipe's runner",
        _ => "this project's runner",
    };
    Err(Fail::new(
        StatusCode::FORBIDDEN,
        "device_cannot_approve_recipes",
        format!(
            "this device's key is not ES256, the only kind {what} checks; \
             approve this request with another enrolled device"
        ),
    ))
}

/// The approver's assertion in the form a recipe's runner takes it: the
/// bytes the device sent, re-encoded, beside the job's nonce.
fn approval_wire(nonce: &str, credential: &PublicKeyCredential) -> ApprovalWire {
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    ApprovalWire {
        nonce: nonce.to_owned(),
        credential_id: b64(credential.raw_id.as_ref()),
        authenticator_data: b64(credential.response.authenticator_data.as_ref()),
        client_data_json: b64(credential.response.client_data_json.as_ref()),
        signature: b64(credential.response.signature.as_ref()),
    }
}

/// One enrolled device's public credential, for `status`. Only EC P-256
/// keys (ES256) are listed: that is what the app and hardware keys use, and
/// what a service verifying attestations expects.
fn approver_key(device: &Device) -> Option<ApproverKey> {
    let cred = webauthn_rs::prelude::Credential::from(device.key.clone());
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    match (&cred.cred.type_, &cred.cred.key) {
        (COSEAlgorithm::ES256, COSEKeyType::EC_EC2(ec)) if ec.curve == ECDSACurve::SECP256R1 => {
            Some(ApproverKey {
                name: device.name.clone(),
                credential_id: b64(cred.cred_id.as_ref()),
                alg: -7,
                jwk: serde_json::json!({
                    "kty": "EC",
                    "crv": "P-256",
                    "x": b64(ec.x.as_ref()),
                    "y": b64(ec.y.as_ref()),
                }),
            })
        }
        _ => None,
    }
}

/// `POST /api/attest`: an outside service's statement for the approver to
/// sign. Without a `[callers]` table it is unauthenticated, like `request`:
/// it is rate-capped by the shared gate, the service must be configured,
/// and nothing comes of it without the approver's signature, which the
/// service checks itself.
async fn attest(
    State(d): App,
    Extension(by): Extension<Identity>,
    Json(body): Json<AttestBody>,
) -> Reply<AttestReply> {
    let (now, policy) = (d.host.now(), d.config.policy());
    let services = d.config.attest_services();
    let scope = AttestScope {
        service: body.service,
        fields: body.fields.into_iter().map(|f| (f.key, f.value)).collect(),
        service_nonce: body.service_nonce,
    };
    let context = clean_context(body.context.as_deref());
    let a = d.audited(|inner| {
        settle_lapsed(inner, now, &policy);
        let id = inner.grants.next_id();
        let mut entropy = ca::OsEntropy;
        let a = inner.attests.request(
            now,
            inner.grants.gate_mut(),
            &policy,
            &mut entropy,
            &services,
            id,
            scope,
            &body.requester,
            &body.reason,
            context,
        )?;
        let taken = inner.grants.allocate_id();
        debug_assert_eq!(taken, id, "the id peeked is the id taken");
        if let Some(caller) = by.caller() {
            inner.attests.set_caller(id, caller);
            inner.actor = Some(caller.to_owned());
        }
        Ok(a)
    })?;
    Ok(Json(AttestReply {
        id: a.id,
        match_code: a.match_code,
        pending_ttl: policy.pending_ttl.as_secs(),
    }))
}

/// `GET /api/attest/{id}`: where an attest request stands, and once it is
/// approved, the assertion for the service.
async fn attest_poll(State(d): App, Path(id): Path<u64>) -> Reply<AttestStatus> {
    let (now, policy) = (d.host.now(), d.config.policy());
    let status =
        d.with(
            |inner| match inner.attests.get(now, inner.grants.gate_mut(), &policy, id) {
                None => AttestStatus::Gone,
                Some(a) => match &a.state {
                    AttestState::Waiting => AttestStatus::Pending,
                    AttestState::Approved { assertion, device } => AttestStatus::Approved {
                        nonce: a.nonce.clone(),
                        assertion: assertion.clone(),
                        device: device.clone(),
                    },
                    AttestState::Declined => AttestStatus::Declined,
                    AttestState::TimedOut => AttestStatus::TimedOut,
                },
            },
        )?;
    Ok(Json(status))
}

/// The approver's view of the attest request waiting on them.
fn attest_pending_view(
    d: &Daemon,
    inner: &mut Inner,
    now: SystemTime,
    policy: &Policy,
) -> Option<AttestPendingView> {
    let a = inner
        .attests
        .waiting(now, inner.grants.gate_mut(), policy)?
        .clone();
    Some(AttestPendingView {
        id: a.id,
        description: d
            .config
            .attest
            .get(&a.scope.service)
            .map(|s| s.description.clone())
            .unwrap_or_default(),
        service: a.scope.service,
        fields: a
            .scope
            .fields
            .into_iter()
            .map(|(key, value)| AttestField { key, value })
            .collect(),
        service_nonce: a.scope.service_nonce,
        nonce: a.nonce,
        match_code: a.match_code,
        requester: a.requester,
        caller: a.caller,
        reason: a.reason,
        context: a.context,
        created: store::unix(a.created),
        expires: store::unix(a.created + policy.pending_ttl),
    })
}

async fn pending(State(d): App) -> Reply<ApproverState> {
    let (now, policy) = (d.host.now(), d.config.policy());
    let ttl = policy.pending_ttl;
    let state = d.with(|inner| {
        settle_lapsed(inner, now, &policy);
        prune_jobs(inner, now);
        ApproverState {
            pending: inner.grants.pending(now).map(|p| pending_view(p, ttl)),
            job: job_pending_view(&d, inner, now, &policy),
            attest: attest_pending_view(&d, inner, now, &policy),
            enrolled: inner.devices.len(),
            windows: window_views(inner, now),
        }
    })?;
    Ok(Json(state))
}

/// The approver's view of the job waiting on them. Built from the job
/// itself, only while it is `Waiting`; the display text is read beside it
/// and a display blob without a waiting job shows nothing. A job whose
/// display text cannot be read is not shown: there would be nothing to
/// check the scope against.
fn job_pending_view(
    d: &Daemon,
    inner: &mut Inner,
    now: SystemTime,
    policy: &Policy,
) -> Option<JobPendingView> {
    let job = inner.jobs.waiting(now)?.clone();
    let JobState::Waiting {
        scope,
        nonce,
        since,
    } = &job.state
    else {
        return None;
    };
    let meta = inner.job_meta.get(&job.id);
    Some(JobPendingView {
        id: job.id,
        project: job.project.clone(),
        kind: match job.kind {
            JobKind::Trust { .. } => "trust",
            JobKind::Apply { .. } => "apply",
            JobKind::Recipe { .. } => "recipe",
        }
        .to_owned(),
        match_code: job.match_code.clone(),
        nonce: nonce.clone(),
        reason: job.reason.clone(),
        requester: meta.map(|m| m.requester.clone()).unwrap_or_default(),
        caller: job.caller.clone(),
        context: meta.and_then(|m| m.context.clone()),
        created: store::unix(job.created),
        expires: store::unix(*since + policy.approval_ttl),
        scope: scope_to_wire(scope),
        display: d.load_display(job.id)?,
    })
}

async fn approve_start(State(d): App, Json(body): Json<ById>) -> Reply<RequestChallengeResponse> {
    let (now, policy) = (d.host.now(), d.config.policy());
    d.with(|inner| {
        if inner.devices.is_empty() {
            return Err(Fail::new(
                StatusCode::PRECONDITION_FAILED,
                "no_devices",
                "no approver device is enrolled; run `shoephoned enroll` at the console",
            ));
        }
        settle_lapsed(inner, now, &policy);
        // At most one of an SSH request and a job is waiting, so whichever
        // has this id is the subject of the ceremony.
        let (nonce, scope) = match inner.grants.pending(now).filter(|p| p.id == body.id) {
            Some(p) => (p.nonce.clone(), CeremonyScope::Ssh(p.scope.clone())),
            None => match inner.jobs.waiting(now) {
                Some(Job {
                    id,
                    state: JobState::Waiting { scope, nonce, .. },
                    ..
                }) if *id == body.id => (nonce.clone(), CeremonyScope::Job(scope.clone())),
                _ => match inner
                    .attests
                    .waiting(now, inner.grants.gate_mut(), &policy)
                    .filter(|a| a.id == body.id)
                {
                    Some(a) => (a.nonce.clone(), CeremonyScope::Attest(a.scope.clone())),
                    None => return Err(Refusal::NoSuchRequest.into()),
                },
            },
        };
        // A ceremony already open over the same thing keeps its start while
        // at least half its time is left. This call takes no credential, and
        // without that every one of them would write the state.
        let started = inner
            .approve
            .as_ref()
            .map(|c| &c.over)
            .filter(|o| o.id == body.id && o.nonce == nonce && o.scope == scope)
            .filter(|o| now + CEREMONY_TTL / 2 <= o.started + CEREMONY_TTL)
            .map_or(now, |o| o.started);
        let over = ApprovalOver {
            id: body.id,
            nonce,
            scope,
            started,
        };
        let bound = over.scope.challenge(&over.nonce).ok_or_else(|| {
            Fail::new(
                StatusCode::CONFLICT,
                "malformed_scope",
                "the waiting scope is malformed and cannot be signed",
            )
        })?;
        let (challenge, auth) = d
            .start_authentication(&inner.devices, &bound)
            .map_err(Fail::internal)?;
        inner.approve = Some(ApproveCeremony { over, auth });
        Ok(Json(challenge))
    })?
}

async fn approve_finish(
    State(d): App,
    Json(body): Json<ApproveFinish<PublicKeyCredential>>,
) -> Reply<serde_json::Value> {
    let (now, policy) = (d.host.now(), d.config.policy());
    d.audited(|inner| {
        // Used up only once the assertion verifies: an unauthenticated call
        // with a wrong id or a bad assertion changes nothing.
        let ceremony = inner
            .approve
            .as_ref()
            .filter(|c| c.over.id == body.id && c.over.started + CEREMONY_TTL > now)
            .ok_or_else(|| {
                Fail::new(
                    StatusCode::CONFLICT,
                    "no_ceremony",
                    "no approval in progress for that request; start again",
                )
            })?;
        let result = d
            .webauthn
            .finish_securitykey_authentication(&body.credential, &ceremony.auth)
            .map_err(|e| Fail::new(StatusCode::FORBIDDEN, "assertion_rejected", e.to_string()))?;
        let over = ceremony.over.clone();
        inner.approve = None;
        // The flags are re-read on every assertion: a credential can turn
        // backup-eligible after enrollment (never the reverse), and a device
        // enrolled while the stopgap was on must stop working once it is off.
        refuse_synced(
            result.backup_eligible(),
            result.backup_state(),
            d.config.allow_synced_credentials,
        )?;
        let device = inner
            .devices
            .iter_mut()
            .find(|x| x.key.cred_id() == result.cred_id())
            .ok_or_else(|| {
                Fail::new(
                    StatusCode::FORBIDDEN,
                    "unknown_device",
                    "credential is not enrolled",
                )
            })?;
        let device_name = device.name.clone();
        // The id the assertion was verified against, not one the request
        // body names.
        let approver = result.cred_id().clone();
        let has_es256_key = device.es256_key().is_some();
        if device.key.update_credential(&result) == Some(true) {
            d.storage
                .save_devices(&inner.devices)
                .map_err(Fail::internal)?;
        }
        let ApprovalOver {
            id, nonce, scope, ..
        } = over;
        match scope {
            CeremonyScope::Ssh(scope) => {
                let approval = Approval { id, nonce, scope };
                let window = inner.grants.approve(now, &approval)?;
                Ok(Json(serde_json::json!({
                    "approved": window.id,
                    "host": window.scope.host,
                    "ends_at": store::unix(window.scope.ends_at),
                    "device": device_name,
                })))
            }
            CeremonyScope::Job(scope) => {
                // A trust is judged against the baseline now on disk, as the
                // runner endpoints do, so an `untrust` since the last look
                // counts.
                refresh_trusted(&d, inner)?;
                let checked = runner_checks(&scope, inner.checks_approval.contains(&id));
                checked_needs_es256(&scope, checked, has_es256_key)?;
                inner
                    .jobs
                    .approve(now, inner.grants.gate_mut(), &policy, id, &nonce, &scope)?;
                inner.approvers.insert(id, approver);
                // For a runner that checks the approval itself, the
                // assertion is kept exactly as the device sent it, with the
                // nonce that ends the signed bytes.
                if checked {
                    inner
                        .approvals
                        .insert(id, approval_wire(&nonce, &body.credential));
                }
                Ok(Json(serde_json::json!({
                    "approved": id,
                    "device": device_name,
                })))
            }
            CeremonyScope::Attest(scope) => {
                // The service checks this assertion itself, so it gets the
                // credential response exactly as the device sent it.
                let assertion = serde_json::to_value(&body.credential)
                    .map_err(|e| Fail::internal(format!("encoding assertion: {e}")))?;
                inner.attests.approve(
                    now,
                    inner.grants.gate_mut(),
                    &policy,
                    id,
                    &nonce,
                    &scope,
                    assertion,
                    &device_name,
                )?;
                inner.approvers.insert(id, approver);
                Ok(Json(serde_json::json!({
                    "approved": id,
                    "device": device_name,
                })))
            }
        }
    })
}

async fn decline(
    State(d): App,
    Extension(by): Extension<Identity>,
    Json(body): Json<ById>,
) -> Reply<serde_json::Value> {
    let (now, policy) = (d.host.now(), d.config.policy());
    d.with(|inner| {
        inner.actor = by.caller().map(str::to_owned);
        settle_lapsed(inner, now, &policy);
        let declined = if inner.jobs.waiting(now).is_some_and(|j| j.id == body.id) {
            inner
                .jobs
                .decline(now, inner.grants.gate_mut(), &policy, body.id)
        } else if inner.attests.is_waiting(body.id) {
            inner
                .attests
                .decline(now, inner.grants.gate_mut(), &policy, body.id)
        } else {
            inner.grants.decline(now, body.id)
        };
        // Only a decline that counted ends the ceremony. This call takes no
        // credential, so one for another id must change nothing.
        if declined.is_ok() {
            inner.approve = None;
        }
        declined
    })??;
    Ok(Json(serde_json::json!({ "declined": body.id })))
}

fn check_code(d: &Daemon, submitted: &str, now: SystemTime) -> Result<EnrollCode, Fail> {
    let mut code = d
        .storage
        .load_enroll_code()
        .map_err(Fail::internal)?
        .ok_or_else(|| {
            Fail::new(
                StatusCode::PRECONDITION_FAILED,
                "no_enroll_code",
                "no enrollment is open; run `shoephoned enroll` at the console",
            )
        })?;
    if code.expires_at <= store::unix(now) {
        // With sign-in on, a stranger's request writes nothing.
        if !d.signs_callers() {
            d.storage.clear_enroll_code().map_err(Fail::internal)?;
        }
        return Err(Fail::new(
            StatusCode::GONE,
            "enroll_expired",
            "the enrollment code expired",
        ));
    }
    let normalized: String = submitted
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if store::sha256_hex(&normalized) != code.sha256 && d.signs_callers() {
        // Too long to guess, so wrong guesses are not counted, and a
        // stranger's cannot close the enrollment.
        return Err(bad_enroll_code());
    }
    if store::sha256_hex(&normalized) != code.sha256 {
        code.failures += 1;
        if code.failures >= EnrollCode::MAX_FAILURES {
            d.storage.clear_enroll_code().map_err(Fail::internal)?;
        } else {
            d.storage.save_enroll_code(&code).map_err(Fail::internal)?;
        }
        return Err(bad_enroll_code());
    }
    Ok(code)
}

fn bad_enroll_code() -> Fail {
    Fail::new(StatusCode::FORBIDDEN, "bad_enroll_code", "wrong code")
}

async fn enroll_start(
    State(d): App,
    Json(body): Json<EnrollStart>,
) -> Reply<CreationChallengeResponse> {
    let now = d.host.now();
    // With sign-in on, a wrong code is turned away before the call that
    // saves and ledgers what has come due.
    if d.signs_callers() {
        check_code(&d, &body.code, now)?;
    }
    d.with(|inner| {
        // Under the lock: the failure counter is read-modify-write on disk,
        // and concurrent guesses must each cost a strike.
        let code = check_code(&d, &body.code, now)?;
        let exclude: Vec<CredentialID> = inner
            .devices
            .iter()
            .map(|x| x.key.cred_id().clone())
            .collect();
        let (challenge, reg) = d
            .webauthn
            .start_securitykey_registration(
                Uuid::new_v4(),
                &code.device_name,
                &code.device_name,
                Some(exclude),
                None,
                None,
            )
            .map_err(|e| Fail::internal(format!("webauthn: {e}")))?;
        let (challenge, reg) = bind_algorithms(challenge, reg).map_err(Fail::internal)?;
        inner.enroll = Some(EnrollCeremony {
            device_name: code.device_name,
            code_sha256: code.sha256,
            reg,
            started: now,
        });
        Ok(Json(without_cred_protect(challenge)))
    })?
}

/// Finish enrollment. After every check, in this order: queue the
/// announcement, write the ledger line, save the device list, clear the
/// code, and only then add the device to `inner.devices`. A stop or a
/// failure at any step can leave an enrollment recorded and announced that
/// did not happen, and never a device that neither shows. A failure after
/// the ledger line is followed by a removal, so that the record ends true,
/// unless the old device list cannot be written back: then no removal is
/// recorded and the `device_added` line stands.
async fn enroll_finish(
    State(d): App,
    Json(body): Json<EnrollFinish<RegisterPublicKeyCredential>>,
) -> Reply<serde_json::Value> {
    let now = d.host.now();
    if d.signs_callers() {
        check_code(&d, &body.code, now)?;
    }
    let reply = d.with(|inner| {
        let code = check_code(&d, &body.code, now)?;
        let none = || {
            Fail::new(
                StatusCode::CONFLICT,
                "no_ceremony",
                "no enrollment in progress; start again",
            )
        };
        // Another code's ceremony is left for its own code.
        if inner
            .enroll
            .as_ref()
            .is_some_and(|c| c.code_sha256 != code.sha256)
        {
            return Err(none());
        }
        let ceremony = inner
            .enroll
            .take()
            .filter(|c| c.started + CEREMONY_TTL > now)
            .ok_or_else(none)?;
        let key = d
            .webauthn
            .finish_securitykey_registration(&body.credential, &ceremony.reg)
            .map_err(|e| {
                Fail::new(
                    StatusCode::FORBIDDEN,
                    "registration_rejected",
                    e.to_string(),
                )
            })?;
        let cred = webauthn_rs::prelude::Credential::from(key.clone());
        refuse_synced(
            cred.backup_eligible,
            cred.backup_state,
            d.config.allow_synced_credentials,
        )?;
        // One name, one device. Enrolling over a name that is already taken
        // used to add a second device answering to it, which is how a
        // routine app reinstall left two approvers called the same thing and
        // no way to tell from the name which one still worked. Refuse here
        // rather than replace: the device holding that name may be the only
        // one that can approve, and removing it is a decision for whoever is
        // at the console, made with `shoephoned forget --id <handle>`.
        if inner.devices.iter().any(|x| x.name == ceremony.device_name) {
            return Err(Fail::new(
                StatusCode::CONFLICT,
                "name_taken",
                format!(
                    "a device named {:?} is already enrolled; remove it with `shoephoned forget` or enroll under another name",
                    ceremony.device_name
                ),
            ));
        }
        // A secret only the enrolling app ever sees, so `push/register`
        // later has something to authenticate against besides the
        // credential id, which `approve/start` hands to anyone who can
        // reach the daemon.
        let mut secret_bytes = [0u8; 32];
        ca::OsEntropy.fill(&mut secret_bytes);
        let secret: String = secret_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let mut devices = inner.devices.clone();
        devices.push(Device {
            name: ceremony.device_name.clone(),
            enrolled_at: store::unix(now),
            key,
            push_token: None,
            push_kinds: None,
            push_secret_sha256: Some(store::sha256_hex(&secret)),
        });
        let name = &ceremony.device_name;
        let change = Announcement::DeviceAdded;
        d.storage
            .queue_announcement(change)
            .map_err(Fail::internal)?;
        let line = LedgerEntry::device_change(change, name, now);
        if let Err(e) = d.storage.append_ledger(&[line]) {
            d.host.log(&format!("shoephoned: ledger: {e}"));
            inner.ledger_failed = Some(e);
            return Err(Daemon::ledger_unavailable());
        }
        // The device is enrolled only if the list is saved and the code
        // consumed. A save that failed may still have written, so either
        // failure writes the old list back.
        let written = d
            .storage
            .save_devices(&devices)
            .and_then(|()| d.storage.clear_enroll_code());
        if let Err(e) = written {
            // With the old list not written back the disk may still hold the
            // device, so the record of it stands: recorded and not enrolled
            // is the safe way to be wrong.
            match d.storage.save_devices(&inner.devices) {
                Ok(()) => d.record_removal(inner, name, now),
                Err(rollback) => d.host.log(&format!(
                    "shoephoned: enroll: {e}, and the device list could not be written back ({rollback}); the state directory may hold a device this daemon does not, until the next successful save"
                )),
            }
            return Err(Fail::internal(e));
        }
        inner.devices = devices;
        d.host.log(&format!("shoephoned: enrolled device {name:?}"));
        Ok(Json(serde_json::json!({
            "enrolled": ceremony.device_name,
            "push_secret": secret,
        })))
    });
    // From the queue, so that a stop before this loses nothing.
    d.announce();
    reply?
}

/// Refuse a credential the authenticator marks as backup-eligible or backed
/// up unless the config's stopgap is on. Both flags are checked: a provider
/// that syncs sets BE, and BS says a copy already exists elsewhere. A
/// device-bound authenticator (a hardware key, a Secure Enclave key that is
/// never exported) sets neither.
fn refuse_synced(backup_eligible: bool, backup_state: bool, allow: bool) -> Result<(), Fail> {
    if allow || !(backup_eligible || backup_state) {
        return Ok(());
    }
    Err(Fail::new(
        StatusCode::FORBIDDEN,
        "synced_credential",
        "this credential syncs to other devices; the approver must be a device-bound key",
    ))
}

/// The app hands over its APNs device token, bound to the credential it
/// enrolled with. This is authenticated, unlike the rest of the approver
/// API: the credential id alone is not a secret (`approve/start` discloses
/// every enrolled device's credential id to anyone who can reach the
/// daemon), so registering a push token also requires the per-device secret
/// minted at enrollment, which only the enrolling app ever saw. Without that
/// check a stranger who can reach the daemon could point another device's
/// notifications, including the request-waiting push that starts the
/// approval ceremony, at a token of their own choosing.
async fn push_register(State(d): App, Json(body): Json<PushRegister>) -> Reply<serde_json::Value> {
    let token = normalize_push_token(&body.token)?;
    let kinds = match body.kinds {
        None => None,
        Some(list) => {
            let known: Vec<&str> = Push::ALL.iter().map(|p| p.kind()).collect();
            if let Some(bad) = list.iter().find(|k| !known.contains(&k.as_str())) {
                return Err(Fail::new(
                    StatusCode::BAD_REQUEST,
                    "bad_kind",
                    format!("unknown push kind {bad:?}; known: {}", known.join(", ")),
                ));
            }
            Some(list)
        }
    };
    d.with(|inner| {
        let device = inner
            .devices
            .iter_mut()
            .find(|x| x.key.cred_id()[..] == body.credential_id[..])
            .ok_or_else(|| {
                Fail::new(
                    StatusCode::FORBIDDEN,
                    "unknown_device",
                    "credential is not enrolled",
                )
            })?;
        check_push_secret(device.push_secret_sha256.as_deref(), &body.secret)?;
        device.push_token = Some(token);
        device.push_kinds = kinds;
        let name = device.name.clone();
        d.storage
            .save_devices(&inner.devices)
            .map_err(Fail::internal)?;
        d.host.log(&format!(
            "shoephoned: push token registered for device {name:?}"
        ));
        Ok(Json(serde_json::json!({ "registered": name })))
    })?
}

/// A push token as lowercase hex, or `bad_token`.
fn normalize_push_token(raw: &str) -> Result<String, Fail> {
    let token = raw.to_ascii_lowercase();
    if token.is_empty() || token.len() > 200 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "bad_token",
            "token must be the device token as hex",
        ));
    }
    Ok(token)
}

/// The app hands over the push token of the Live Activity it started for an
/// open window, so the daemon can end it if the window closes while the app
/// is not running. Authenticated exactly like [`push_register`]. Not
/// persisted and not ledgered: windows live in memory, and the token is only
/// a way to take a card off the lock screen.
async fn push_activity(
    State(d): App,
    Json(body): Json<ActivityRegister>,
) -> Reply<serde_json::Value> {
    let token = normalize_push_token(&body.token)?;
    d.with(|inner| {
        let device = inner
            .devices
            .iter()
            .find(|x| x.key.cred_id()[..] == body.credential_id[..])
            .ok_or_else(|| {
                Fail::new(
                    StatusCode::FORBIDDEN,
                    "unknown_device",
                    "credential is not enrolled",
                )
            })?;
        check_push_secret(device.push_secret_sha256.as_deref(), &body.secret)?;
        let ends_at = inner
            .grants
            .windows(d.host.now())
            .iter()
            .find(|w| w.id == body.window_id)
            .map(|w| w.scope.ends_at)
            .ok_or_else(|| {
                Fail::new(
                    StatusCode::NOT_FOUND,
                    "unknown_window",
                    "no open window has that id",
                )
            })?;
        inner
            .activities
            .insert(body.window_id, ActivityToken { token, ends_at });
        Ok(Json(serde_json::json!({ "registered": body.window_id })))
    })?
}

/// Check a `push/register` secret against the hash stored at enrollment.
/// Takes the hash rather than a whole [`Device`] because a `Device` embeds a
/// real `SecurityKey` credential, which nothing outside a live WebAuthn
/// ceremony can construct, and this check has nothing to do with the
/// credential anyway.
fn check_push_secret(stored: Option<&str>, submitted: &str) -> Result<(), Fail> {
    let stored = stored.ok_or_else(|| {
        Fail::new(
            StatusCode::FORBIDDEN,
            "reenroll_required",
            "this device enrolled before push registration was authenticated; enroll it again",
        )
    })?;
    if ct_eq(store::sha256_hex(submitted).as_bytes(), stored.as_bytes()) {
        Ok(())
    } else {
        Err(Fail::new(
            StatusCode::FORBIDDEN,
            "bad_secret",
            "wrong device secret",
        ))
    }
}

async fn ledger(State(d): App, Query(q): Query<LedgerQuery>) -> Reply<Vec<LedgerEntry>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    d.storage
        .read_ledger(q.before, limit)
        .map(Json)
        .map_err(Fail::internal)
}

/// Test hook: approve the pending request with no ceremony at all. Only
/// compiled with the `test-hooks` feature, which integration tests enable
/// and deployed builds must not.
#[cfg(feature = "test-hooks")]
async fn test_approve(State(d): App, Json(body): Json<ById>) -> Reply<serde_json::Value> {
    let (now, policy) = (d.host.now(), d.config.policy());
    d.audited(|inner| {
        let Some(p) = inner
            .grants
            .pending(now)
            .filter(|p| p.id == body.id)
            .cloned()
        else {
            return approve_waiting_job(&d, inner, now, &policy, body.id);
        };
        let window = inner.grants.approve(
            now,
            &Approval {
                id: p.id,
                nonce: p.nonce,
                scope: p.scope,
            },
        )?;
        Ok(Json(serde_json::json!({ "approved": window.id })))
    })
}

// ---------------------------------------------------------------------
// Runner endpoints
// ---------------------------------------------------------------------

/// A runner refusal is a 401 whichever way the signature failed; the other
/// meanings of these refusals keep their statuses elsewhere.
pub(crate) fn runner_refusal(r: Refusal) -> Fail {
    match r {
        Refusal::WrongRunner => Fail::new(
            StatusCode::UNAUTHORIZED,
            "wrong_runner",
            "the request is not signed by a known runner",
        ),
        Refusal::StaleSignature => Fail::new(
            StatusCode::UNAUTHORIZED,
            "stale_signature",
            "the request is stale or was replayed",
        ),
        other => other.into(),
    }
}

pub(crate) fn unsigned_runner() -> Fail {
    Fail::new(
        StatusCode::UNAUTHORIZED,
        "unsigned",
        "the request lacks a runner signature, timestamp or nonce",
    )
}

/// The runner that signed, as [`crate::access`] found it.
fn runner_of(who: Identity) -> Result<String, Fail> {
    match who {
        Identity::Runner(name) => Ok(name),
        _ => Err(unsigned_runner()),
    }
}

fn parse_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Fail> {
    serde_json::from_slice(body)
        .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, "bad_request", e.to_string()))
}

fn bad_request(error: impl Into<String>) -> Fail {
    Fail::new(StatusCode::BAD_REQUEST, "bad_request", error)
}

fn inconsistent(error: impl Into<String>) -> Fail {
    Fail::new(StatusCode::BAD_REQUEST, "inconsistent_scope", error)
}

fn failure_from_view(v: FailureView) -> Result<Failure, Fail> {
    let category_ok = (1..=64).contains(&v.category.len())
        && v.category
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !category_ok {
        return Err(bad_request("failure category must match [a-z0-9_]{1,64}"));
    }
    if v.errors.len() > MAX_FAILURE_ERRORS
        || !v
            .errors
            .iter()
            .all(|e| !e.is_empty() && plain_ascii(e, MAX_FAILURE_ERROR_CHARS))
    {
        return Err(bad_request(format!(
            "failure errors are at most {MAX_FAILURE_ERRORS} texts of 1 to \
             {MAX_FAILURE_ERROR_CHARS} printable ASCII characters"
        )));
    }
    Ok(Failure {
        category: v.category,
        addresses: v
            .addresses
            .iter()
            .take(1000)
            .map(|a| grant::printable(a, 512))
            .collect(),
        detail: v.detail.map(|d| grant::printable(&d, 2048)),
        errors: v.errors,
    })
}

fn failure_view(f: &Failure) -> FailureView {
    FailureView {
        category: f.category.clone(),
        addresses: f.addresses.clone(),
        detail: f.detail.clone(),
        errors: f.errors.clone(),
    }
}

fn baseline_name(b: BaselineStatus) -> &'static str {
    match b {
        BaselineStatus::None => "none",
        BaselineStatus::Applied => "applied",
        BaselineStatus::Uncertain => "uncertain",
    }
}

fn scope_from_wire(w: JobScopeWire) -> Result<JobScope, Fail> {
    Ok(match w {
        JobScopeWire::Trust(t) => JobScope::Trust(t.to_scope()),
        JobScopeWire::Apply(a) => JobScope::Apply(a.to_scope().ok_or_else(|| {
            bad_request(format!("unknown baseline_status {:?}", a.baseline_status))
        })?),
        JobScopeWire::Recipe(r) => JobScope::Recipe(RecipeScope {
            recipe: r.recipe,
            definition: r.definition,
            args: r.args,
            tree: r.tree,
            runner_nonce: r.runner_nonce,
        }),
    })
}

/// The wire form of `s`.
fn scope_to_wire(s: &JobScope) -> JobScopeWire {
    match s {
        JobScope::Trust(t) => JobScopeWire::Trust(TrustScopeWire {
            project: t.project.clone(),
            baseline: t.baseline.clone(),
            candidate: t.candidate.clone(),
            diff: t.diff.clone(),
            schema: t.schema.clone(),
            policy_version: t.policy_version,
            files_changed: t.files_changed,
            lines_added: t.lines_added,
            lines_removed: t.lines_removed,
            schema_changed: t.schema_changed,
            runner_nonce: t.runner_nonce.clone(),
        }),
        JobScope::Apply(a) => JobScopeWire::Apply(ApplyScopeWire {
            project: a.project.clone(),
            revision: a.revision.clone(),
            schema: a.schema.clone(),
            manifest: a.manifest.clone(),
            baseline_manifest: a.baseline_manifest.clone(),
            baseline_status: baseline_name(a.baseline_status).to_owned(),
            plan: a.plan.clone(),
            destructive: a.destructive,
            counts: CountsWire {
                create: a.counts.create,
                update: a.counts.update,
                replace: a.counts.replace,
                delete: a.counts.delete,
            },
            addresses: a.addresses.clone(),
        }),
        JobScope::Recipe(r) => JobScopeWire::Recipe(RecipeScopeWire {
            recipe: r.recipe.clone(),
            definition: r.definition.clone(),
            args: r.args.clone(),
            tree: r.tree.clone(),
            runner_nonce: r.runner_nonce.clone(),
        }),
    }
}

/// Parse `"{action} {address}\n"` lines; `None` unless the text is exactly
/// what [`scope::address_text`] would write for the changes it names.
fn parse_address_text(text: &str) -> Option<Vec<(Action, String)>> {
    let mut changes = Vec::new();
    for line in text.split_terminator('\n') {
        let (action, address) = line.split_once(' ')?;
        let action = match action {
            "create" => Action::Create,
            "update" => Action::Update,
            "replace" => Action::Replace,
            "delete" => Action::Delete,
            _ => return None,
        };
        changes.push((action, address.to_owned()));
    }
    (scope::address_text(&changes).as_deref() == Some(text)).then_some(changes)
}

/// A JSON value that deserializes only when no object in it repeats a key.
/// `serde_json::Value` keeps the last duplicate, which would let the approve
/// page and the runner read different values.
struct NoDuplicateKeys;

impl<'de> serde::Deserialize<'de> for NoDuplicateKeys {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{MapAccess, SeqAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = NoDuplicateKeys;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON with no duplicate keys")
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(NoDuplicateKeys)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<NoDuplicateKeys>()?.is_some() {}
                Ok(NoDuplicateKeys)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key) {
                        return Err(serde::de::Error::custom("duplicate key"));
                    }
                    map.next_value::<NoDuplicateKeys>()?;
                }
                Ok(NoDuplicateKeys)
            }
        }
        d.deserialize_any(V)
    }
}

/// True when `text` parses as a JSON object with no duplicate key at any
/// level, which the approve page needs in order to list the variable changes.
fn is_json_object(text: &str) -> bool {
    matches!(
        serde_json::from_str::<serde_json::Value>(text),
        Ok(serde_json::Value::Object(_))
    ) && serde_json::from_str::<NoDuplicateKeys>(text).is_ok()
}

/// Check the reviewer warnings a trust display carries. They are shown to the
/// approver but signed over by nothing, so each field is held to the rules for
/// text the approver reads: a fixed kind, a clean path, a plain identifier.
fn check_warnings(warnings: &[WarningView], omitted: u32) -> Result<(), Fail> {
    if warnings.len() > MAX_WARNINGS {
        return Err(inconsistent("a trust display carries too many warnings"));
    }
    if omitted > 0 && warnings.len() != MAX_WARNINGS {
        return Err(inconsistent("warnings were omitted below the limit"));
    }
    for w in warnings {
        if !WARNING_KINDS.contains(&w.kind.as_str()) {
            return Err(inconsistent("a warning has an unknown kind"));
        }
        if w.file.is_empty()
            || w.file.chars().count() > MAX_PATH_CHARS
            || w.file.chars().any(is_hostile_char)
        {
            return Err(inconsistent("a warning has an unusable file name"));
        }
        let identifier = |v: &str| {
            let b = v.as_bytes();
            (1..=64).contains(&b.len())
                && (b[0].is_ascii_lowercase() || b[0] == b'_')
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        };
        let steers = w.kind == "schema_variable_steers";
        if steers != (w.variable.is_some() && w.into.is_some())
            || (!steers && (w.variable.is_some() || w.into.is_some()))
        {
            return Err(inconsistent("a warning has the wrong variable fields"));
        }
        if w.variable.as_deref().is_some_and(|v| !identifier(v)) {
            return Err(inconsistent("a warning has an unusable variable name"));
        }
        if w.into
            .as_deref()
            .is_some_and(|i| !WARNING_INTOS.contains(&i))
        {
            return Err(inconsistent("a warning reaches an unknown target"));
        }
    }
    Ok(())
}

/// Check every digest in a submitted scope against the text the approver
/// will read, and the counts and destructive flag against the addresses.
fn check_consistency(scope: &JobScopeWire, display: &DisplayWire) -> Result<(), Fail> {
    match scope {
        JobScopeWire::Trust(t) => {
            if display.manifest.is_some()
                || display.baseline_manifest.is_some()
                || display.address_text.is_some()
            {
                return Err(inconsistent("a trust display carries apply-only fields"));
            }
            if display.recipe.is_some() {
                return Err(inconsistent("a trust display carries recipe-only fields"));
            }
            check_warnings(&display.warnings, display.warnings_omitted)?;
            if display.external {
                if display.diff.is_some() {
                    return Err(inconsistent(
                        "an external trust display must not carry a diff",
                    ));
                }
                if display.verify_command.as_deref().is_none_or(str::is_empty) {
                    return Err(inconsistent(
                        "an external trust display needs a verify_command",
                    ));
                }
                return Ok(());
            }
            if display.verify_command.is_some() {
                return Err(inconsistent(
                    "a trust display with a diff must not carry a verify_command",
                ));
            }
            let diff = display
                .diff
                .as_deref()
                .ok_or_else(|| inconsistent("the display carries no diff"))?;
            if store::sha256_hex(diff) != t.diff {
                return Err(inconsistent("the diff digest does not match the display"));
            }
        }
        JobScopeWire::Apply(a) => {
            if display.diff.is_some()
                || display.external
                || display.verify_command.is_some()
                || !display.warnings.is_empty()
                || display.warnings_omitted != 0
            {
                return Err(inconsistent("an apply display carries trust-only fields"));
            }
            if display.recipe.is_some() {
                return Err(inconsistent("an apply display carries recipe-only fields"));
            }
            let manifest = display
                .manifest
                .as_deref()
                .ok_or_else(|| inconsistent("the display carries no manifest"))?;
            if store::sha256_hex(manifest) != a.manifest {
                return Err(inconsistent(
                    "the manifest digest does not match the display",
                ));
            }
            if !is_json_object(manifest) {
                return Err(inconsistent("the manifest is not a JSON object"));
            }
            match (&a.baseline_manifest, &display.baseline_manifest) {
                (None, None) => {}
                (Some(digest), Some(text)) if store::sha256_hex(text) == *digest => {
                    if !is_json_object(text) {
                        return Err(inconsistent("the baseline manifest is not a JSON object"));
                    }
                }
                _ => {
                    return Err(inconsistent(
                        "the baseline manifest digest does not match the display",
                    ));
                }
            }
            if (a.baseline_status == "none") != a.baseline_manifest.is_none() {
                return Err(inconsistent(
                    "the baseline status does not match the baseline manifest",
                ));
            }
            let text = display
                .address_text
                .as_deref()
                .ok_or_else(|| inconsistent("the display carries no address text"))?;
            if store::sha256_hex(text) != a.addresses {
                return Err(inconsistent(
                    "the address digest does not match the display",
                ));
            }
            let changes = parse_address_text(text)
                .ok_or_else(|| inconsistent("the address text is not well formed"))?;
            let count =
                |want: Action| changes.iter().filter(|(action, _)| *action == want).count() as u64;
            let counts = &a.counts;
            if count(Action::Create) != u64::from(counts.create)
                || count(Action::Update) != u64::from(counts.update)
                || count(Action::Replace) != u64::from(counts.replace)
                || count(Action::Delete) != u64::from(counts.delete)
            {
                return Err(inconsistent("the counts do not match the addresses"));
            }
            if a.destructive != (counts.delete > 0 || counts.replace > 0) {
                return Err(inconsistent(
                    "the destructive flag does not match the counts",
                ));
            }
        }
        JobScopeWire::Recipe(r) => {
            if display.diff.is_some()
                || display.external
                || display.verify_command.is_some()
                || !display.warnings.is_empty()
                || display.warnings_omitted != 0
                || display.manifest.is_some()
                || display.baseline_manifest.is_some()
                || display.address_text.is_some()
            {
                return Err(inconsistent(
                    "a recipe display carries trust-only or apply-only fields",
                ));
            }
            let shown = display
                .recipe
                .as_ref()
                .ok_or_else(|| inconsistent("the display carries no recipe"))?;
            check_recipe_display(shown)?;
            // A scope that pins a source tree comes with the commit to
            // show for it, and a commit is shown for no other scope.
            if r.tree.is_some() != shown.source.is_some() {
                return Err(inconsistent(
                    "a recipe display's source commit does not go with the scope's tree",
                ));
            }
            if scope::args_digest(&shown.args) != r.args {
                return Err(inconsistent(
                    "the arguments digest does not match the display",
                ));
            }
        }
    }
    Ok(())
}

/// Refuse error text on a failure that may not carry it. Only a Terraform
/// job's `plan_failed` does (decided 2026-12-21); a refusal, a failed
/// apply, a failed recipe and any recipe job keep the closed forms, so
/// nothing a command printed is carried anywhere.
fn check_no_errors(f: &Failure, what: &str) -> Result<(), Fail> {
    if f.errors.is_empty() {
        Ok(())
    } else {
        Err(bad_request(format!(
            "error text is carried only by a failed Terraform plan, not by {what}"
        )))
    }
}

/// Hold a recipe job's failure to a closed form before it is kept: without
/// a `[callers]` table `GET /api/job/{id}` serves it without
/// authentication, and nothing a command printed, and no parameter value,
/// may reach it, whatever the runner sent. A refusal before the approver
/// was asked (`ended` false) may name parameters, as the runner's own
/// checks do, and carries no detail. A failed run (`ended` true) names
/// nothing, and its detail is absent or an exit status in decimal.
fn check_recipe_failure(f: &Failure, ended: bool) -> Result<(), Fail> {
    check_no_errors(f, "a recipe job")?;
    if ended {
        if !f.addresses.is_empty() {
            return Err(bad_request("a failed recipe run names no addresses"));
        }
        let status = |d: &str| {
            let digits = d.strip_prefix('-').unwrap_or(d);
            (1..=11).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
        };
        if f.detail.as_deref().is_some_and(|d| !status(d)) {
            return Err(bad_request(
                "a failed recipe run's detail is an exit status or absent",
            ));
        }
    } else {
        if f.addresses.len() > 32 || !f.addresses.iter().all(|a| plain_name(a)) {
            return Err(bad_request(
                "a recipe refusal names only parameters, by plain name",
            ));
        }
        if f.detail.is_some() {
            return Err(bad_request("a recipe refusal carries no detail"));
        }
    }
    Ok(())
}

/// `^[a-z_][a-z0-9_]{0,63}$`: the runner's rule for a parameter or result
/// field name.
fn plain_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Check what the approver will read for a recipe. The arguments are tied to
/// the signed scope by their digest, so they cannot be cleaned up here; an
/// argument that is not printable ASCII is refused instead, and so is such
/// a secret name. The description is the operator's own text and may hold
/// other letters, but nothing [`crate::text::unseen`] lists.
fn check_recipe_display(shown: &RecipeDisplay) -> Result<(), Fail> {
    if !readable(&shown.description, 200) {
        return Err(inconsistent("a recipe display has an unusable description"));
    }
    if shown.args.len() > MAX_DISPLAY_ARGS {
        return Err(inconsistent("a recipe display carries too many arguments"));
    }
    if shown
        .args
        .iter()
        .any(|a| !plain_ascii(a, MAX_DISPLAY_ARG_BYTES))
    {
        return Err(inconsistent("a recipe display has an unusable argument"));
    }
    if shown.secrets.len() > MAX_DISPLAY_SECRETS {
        return Err(inconsistent(
            "a recipe display carries too many secret names",
        ));
    }
    if shown
        .secrets
        .iter()
        .any(|s| s.is_empty() || !plain_ascii(s, 256))
    {
        return Err(inconsistent("a recipe display has an unusable secret name"));
    }
    // The commit id and the subject line are a repository author's text,
    // relayed by the runner, and no digest ties them to the signed bytes:
    // hex of a fixed length and one readable line, or nothing.
    if let Some(source) = &shown.source
        && !(commit_id(&source.commit) && subject(&source.subject))
    {
        return Err(inconsistent(
            "a recipe display has an unusable source commit",
        ));
    }
    Ok(())
}

/// Make `records` what the daemon trusts, in memory and in `Jobs`. A project
/// with no record is trusted at nothing.
fn sync_trusted(d: &Daemon, inner: &mut Inner, records: Vec<TrustRecord>) {
    inner.trusted = records
        .into_iter()
        .map(|r| (r.project.clone(), r))
        .collect();
    for project in d.config.projects.keys() {
        let trusted = inner.trusted.get(project).map(|r| TrustedRevision {
            digest: r.digest.clone(),
            schema: r.schema.clone(),
        });
        inner.jobs.set_trusted(project, trusted);
    }
}

/// Read `trusted.json` again, so a `shoephoned untrust` run since the last
/// look takes effect without a restart. Fails closed: if the file cannot be
/// read, the caller is refused rather than served from a copy that may be
/// out of date.
fn refresh_trusted(d: &Daemon, inner: &mut Inner) -> Result<(), Fail> {
    let records = d.storage.load_trusted().map_err(|e| {
        d.host.log(&format!("shoephoned: trusted: {e}"));
        Fail::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "trust_unreadable",
            "the trust registry could not be read",
        )
    })?;
    sync_trusted(d, inner, records);
    Ok(())
}

fn runner_job(job: &Job, trusted: &BTreeMap<String, TrustRecord>) -> RunnerJob {
    let (kind, manifest, params, allow_destroy) = match &job.kind {
        JobKind::Trust { .. } => ("trust", None, None, false),
        JobKind::Apply {
            manifest,
            allow_destroy,
        } => ("apply", Some(manifest.clone()), None, *allow_destroy),
        JobKind::Recipe { params } => ("recipe", None, Some(params.clone()), false),
    };
    RunnerJob {
        id: job.id,
        project: job.project.clone(),
        kind: kind.to_owned(),
        state: match job.state {
            JobState::Approved { .. } => "approved",
            _ => "working",
        }
        .to_owned(),
        manifest,
        params,
        allow_destroy,
        // A recipe shares no name with a project, so this is `None` for one.
        trusted: trusted.get(&job.project).cloned(),
    }
}

/// The answer to a poll, and whether the daemon wants this runner's recipe
/// catalog: it has recipes configured for the runner and holds no catalog
/// from it. The header is never sent to a runner with no recipes
/// configured, and a runner that does not know it ignores it.
async fn runner_poll(
    State(d): App,
    Extension(who): Extension<Identity>,
) -> Result<(HeaderMap, Json<Option<RunnerJob>>), Fail> {
    let runner = runner_of(who)?;
    let (now, policy) = (d.host.now(), d.config.policy());
    d.audited(|inner| {
        refresh_trusted(&d, inner)?;
        settle_lapsed(inner, now, &policy);
        prune_jobs(inner, now);
        let job = inner.jobs.poll(now, inner.grants.gate_mut(), &runner);
        let mut out = HeaderMap::new();
        let serves_recipes = d.config.recipes.values().any(|r| r.runner == runner);
        let added = |asked: &BTreeSet<String>| {
            d.config
                .recipes
                .iter()
                .any(|(name, r)| r.runner == runner && !asked.contains(name))
        };
        if serves_recipes && inner.catalog_asked.get(&runner).is_none_or(added) {
            out.insert(
                CATALOG_HEADER,
                axum::http::HeaderValue::from_static(CATALOG_WANTED),
            );
        }
        Ok((out, Json(job.map(|j| runner_job(&j, &inner.trusted)))))
    })
}

/// Check a catalog a runner uploaded. Everything in it is shown to agents
/// by `GET /api/recipes`, so every text is held to one readable line and
/// every list is bounded. One bad entry refuses the whole upload: it means
/// the runner and the daemon disagree about the format.
fn check_catalog(catalog: &CatalogBody) -> Result<(), Fail> {
    let bad = |what: String| Fail::new(StatusCode::BAD_REQUEST, "bad_catalog", what);
    if catalog.recipes.len() > MAX_CATALOG_RECIPES {
        return Err(bad("the catalog carries too many recipes".into()));
    }
    let mut seen = HashSet::new();
    for r in &catalog.recipes {
        if !scope::slug(&r.name) {
            return Err(bad("a recipe has an unusable name".into()));
        }
        let name = &r.name;
        if !seen.insert(name.as_str()) {
            return Err(bad(format!("recipe {name} is listed twice")));
        }
        if !readable(&r.description, 200) {
            return Err(bad(format!("recipe {name}: unusable description")));
        }
        if r.definition.len() != 64
            || !r
                .definition
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(bad(format!("recipe {name}: definition is not a digest")));
        }
        if r.timeout_minutes == 0 {
            return Err(bad(format!("recipe {name}: timeout_minutes is zero")));
        }
        if r.params.len() > 32 {
            return Err(bad(format!("recipe {name}: too many parameters")));
        }
        let mut params = HashSet::new();
        for p in &r.params {
            if !plain_name(&p.name) || !params.insert(p.name.as_str()) {
                return Err(bad(format!("recipe {name}: unusable parameter name")));
            }
            if !matches!(p.ty.as_str(), "string" | "number" | "bool") {
                return Err(bad(format!("recipe {name}: unknown parameter type")));
            }
            let texts = p.pattern.iter().chain(p.one_of.iter().flatten());
            if p.one_of.as_ref().is_some_and(|o| o.len() > 64)
                || texts.into_iter().any(|t| !readable(t, 1024))
            {
                return Err(bad(format!("recipe {name}: unusable parameter constraint")));
            }
            if [p.min, p.max].iter().flatten().any(|n| !n.is_finite()) {
                return Err(bad(format!("recipe {name}: unusable parameter bound")));
            }
        }
    }
    Ok(())
}

/// `POST /api/runner/recipes`: a runner says what it can run. Signed like
/// every runner endpoint. The upload replaces what that runner sent before.
/// A runner speaks only for the recipes the configuration gives it: an
/// entry for any other name is not kept, so one runner cannot list, or
/// replace the listing of, another runner's recipe. The catalog is display
/// data and an availability signal; the runner still checks every request
/// against its own definition.
async fn runner_recipes(
    State(d): App,
    Extension(who): Extension<Identity>,
    body: Bytes,
) -> Reply<CatalogReply> {
    let runner = runner_of(who)?;
    let catalog: CatalogBody = parse_body(&body)?;
    check_catalog(&catalog)?;
    let policy = d.config.policy();
    let mut reply = CatalogReply {
        listed: Vec::new(),
        unlisted: Vec::new(),
        missing: Vec::new(),
    };
    let mut kept = Vec::new();
    for entry in catalog.recipes {
        let why = match d.config.recipes.get(&entry.name) {
            None => Some("not_configured"),
            Some(configured) if configured.runner != runner => Some("other_runner"),
            Some(_) if !timeout_fits(entry.timeout_minutes, &policy) => {
                d.host.log(&format!(
                    "shoephoned: not listing recipe {:?} from runner {runner:?}: its timeout of {} min is not below the claim lifetime of {} min",
                    entry.name,
                    entry.timeout_minutes,
                    policy.claim_ttl.as_secs() / 60
                ));
                Some("timeout_too_long")
            }
            Some(_) => None,
        };
        match why {
            Some(why) => reply.unlisted.push(CatalogUnlisted {
                name: entry.name.clone(),
                why: why.to_owned(),
            }),
            None => reply.listed.push(entry.name.clone()),
        }
        // An entry with too long a timeout is kept, so a request for it is
        // refused for that reason and not as merely unavailable.
        if !matches!(why, Some("not_configured" | "other_runner")) {
            kept.push(entry);
        }
    }
    reply.listed.sort();
    reply.unlisted.sort_by(|a, b| a.name.cmp(&b.name));
    reply.missing = d
        .config
        .recipes
        .iter()
        .filter(|(name, r)| r.runner == runner && !kept.iter().any(|k| &k.name == *name))
        .map(|(name, _)| name.clone())
        .collect();
    for name in &reply.missing {
        d.host.log(&format!(
            "shoephoned: runner {runner:?} did not list configured recipe {name:?}; requests for it are refused"
        ));
    }
    let asked = d
        .config
        .recipes
        .iter()
        .filter(|(_, r)| r.runner == runner)
        .map(|(name, _)| name.clone())
        .collect();
    d.with(|inner| {
        inner.catalog_asked.insert(runner.clone(), asked);
        inner.catalogs.insert(runner, kept);
    })?;
    Ok(Json(reply))
}

async fn runner_archive(
    State(d): App,
    Extension(who): Extension<Identity>,
    Path(id): Path<u64>,
) -> Result<Response, Fail> {
    let runner = runner_of(who)?;
    let (now, policy) = (d.host.now(), d.config.policy());
    let bytes = d.with(|inner| {
        settle_lapsed(inner, now, &policy);
        prune_jobs(inner, now);
        let working = inner
            .jobs
            .job(now, id)
            .is_some_and(|j| matches!(&j.state, JobState::Working { runner: r } if *r == runner));
        if working {
            d.storage.load_blob(&archive_blob(id))
        } else {
            Ok(None)
        }
    })?;
    let bytes = bytes.map_err(|e| d.commit_failed(&e))?;
    match bytes {
        Some(bytes) => Ok(([(header::CONTENT_TYPE, "application/gzip")], bytes).into_response()),
        None => Err(Fail::new(
            StatusCode::NOT_FOUND,
            "no_archive",
            "no archive is available for that job",
        )),
    }
}

async fn runner_submit(
    State(d): App,
    Extension(who): Extension<Identity>,
    body: Bytes,
) -> Reply<serde_json::Value> {
    let runner = runner_of(who)?;
    let req: SubmitBody = parse_body(&body)?;
    check_consistency(&req.scope, &req.display)?;
    let summary = match &req.scope {
        JobScopeWire::Apply(a) => Some(apply_summary(a, &req.display)),
        JobScopeWire::Trust(_) | JobScopeWire::Recipe(_) => None,
    };
    let scope = scope_from_wire(req.scope)?;
    if let Some(digest) = &req.replaces {
        let first_checked = matches!(
            &scope,
            JobScope::Trust(t) if t.baseline.is_none() && t.runner_nonce.is_some()
        );
        let hex = digest.len() == 64 && digest.bytes().all(|b| b"0123456789abcdef".contains(&b));
        if !first_checked || !hex {
            return Err(bad_request(
                "replaces goes only with a trust that names no baseline and carries a \
                 runner nonce",
            ));
        }
    }
    let now = d.host.now();
    d.audited(|inner| {
        // An apply is judged against the trust now on disk, so an
        // `untrust` since the plan started counts.
        refresh_trusted(&d, inner)?;
        // The display text is on disk before the job waits on it. Only a
        // submit that can be taken writes it, so a repeated one cannot
        // replace what the approver is reading.
        let working = matches!(
            inner.jobs.job(now, req.id).map(|j| &j.state),
            Some(JobState::Working { runner: r }) if *r == runner
        );
        let name = display_blob(req.id);
        if working {
            let text =
                serde_json::to_vec(&req.display).map_err(|e| Fail::internal(e.to_string()))?;
            d.save_blob(inner, &name, &text)?;
        }
        let mut entropy = ca::OsEntropy;
        inner
            .jobs
            .submit(
                now,
                inner.grants.gate_mut(),
                &runner,
                req.id,
                scope,
                &mut entropy,
            )
            .inspect_err(|_| {
                if working {
                    d.discard_blob(&name);
                }
            })?;
        inner.displays.insert(req.id);
        if let Some(digest) = req.replaces {
            inner.jobs.set_replaces(req.id, digest);
        }
        if req.checks_approval {
            inner.checks_approval.insert(req.id);
        }
        if let Some(summary) = summary {
            inner.summaries.insert(req.id, summary);
        }
        prune_jobs(inner, now);
        Ok(Json(serde_json::json!({})))
    })
}

async fn runner_refuse(
    State(d): App,
    Extension(who): Extension<Identity>,
    body: Bytes,
) -> Reply<serde_json::Value> {
    let runner = runner_of(who)?;
    let req: RefuseBody = parse_body(&body)?;
    let failure = failure_from_view(req.failure)?;
    let result = match req.result.as_str() {
        "refused" => {
            check_no_errors(&failure, "a refusal")?;
            JobResult::Refused(failure)
        }
        "plan_failed" => JobResult::PlanFailed(failure),
        other => return Err(bad_request(format!("unknown result {other:?}"))),
    };
    let now = d.host.now();
    d.with(|inner| {
        if inner
            .jobs
            .job(now, req.id)
            .is_some_and(|j| matches!(j.kind, JobKind::Recipe { .. }))
            && let JobResult::Refused(f) | JobResult::PlanFailed(f) = &result
        {
            check_recipe_failure(f, false)?;
        }
        inner
            .jobs
            .refuse(now, inner.grants.gate_mut(), &runner, req.id, result)?;
        prune_jobs(inner, now);
        Ok(Json(serde_json::json!({})))
    })?
}

async fn runner_claim(
    State(d): App,
    Extension(who): Extension<Identity>,
    body: Bytes,
) -> Reply<ClaimReply> {
    let runner = runner_of(who)?;
    let req: ById = parse_body(&body)?;
    let now = d.host.now();
    // The claim is saved before it is answered, so that a restart never
    // hands the job out again. A claim writes no ledger line, so one that
    // cannot be saved is taken back with nothing to contradict it: the job
    // stays approved in this process and a later write saves it. A restart
    // before then finds the state file removed, as after any failed write,
    // and the job gone. A stop after the save and before the reply leaves it
    // claimed and never handed out: that is the side to fail on.
    d.audited_and_saved(
        |inner| {
            refresh_trusted(&d, inner)?;
            let scope = inner.jobs.claim(now, &runner, req.id)?;
            if let JobScope::Trust(t) = &scope {
                inner.claimed.insert(req.id, t.clone());
            }
            // Handed out once, with the one claim; only a job whose
            // runner checks it has one.
            let approval = inner.approvals.remove(&req.id);
            let approver = inner.approvers.remove(&req.id);
            prune_jobs(inner, now);
            let reply = ClaimReply {
                scope: scope_to_wire(&scope),
                approval: approval.clone(),
            };
            Ok((Json(reply), (approval, approver)))
        },
        |inner, (approval, approver)| {
            inner.jobs.unclaim(req.id);
            inner.claimed.remove(&req.id);
            if let Some(approval) = approval {
                inner.approvals.insert(req.id, approval);
            }
            if let Some(approver) = approver {
                inner.approvers.insert(req.id, approver);
            }
        },
        true,
    )
}

async fn runner_finish(
    State(d): App,
    Extension(who): Extension<Identity>,
    body: Bytes,
) -> Reply<serde_json::Value> {
    let runner = runner_of(who)?;
    let req: FinishBody = parse_body(&body)?;
    let result = match (req.result.as_str(), req.failure.clone()) {
        ("trusted", _) => JobResult::Trusted,
        ("applied", _) => JobResult::Applied,
        ("outcome_unknown", _) => JobResult::OutcomeUnknown,
        ("apply_failed", Some(f)) => {
            let failure = failure_from_view(f)?;
            check_no_errors(&failure, "a failed apply")?;
            JobResult::ApplyFailed(failure)
        }
        ("apply_failed", None) => return Err(bad_request("apply_failed needs a failure")),
        ("ran", _) => JobResult::Ran,
        ("recipe_failed", Some(f)) => {
            let failure = failure_from_view(f)?;
            check_recipe_failure(&failure, true)?;
            JobResult::RecipeFailed(failure)
        }
        ("recipe_failed", None) => return Err(bad_request("recipe_failed needs a failure")),
        (other, _) => return Err(bad_request(format!("unknown result {other:?}"))),
    };
    check_run(&req)?;
    let now = d.host.now();
    // Only `trusted` goes through `audited`: it changes what a project may
    // apply from, so it is refused up front (`ledger_unavailable`, before
    // any state changes) once the ledger cannot be trusted, and if the
    // append of its own event fails the trust is taken back (see
    // `undo_trust`). Every other outcome stays on `with`, as `kill` and
    // `decline` do, so a job can always be ended and a runner can always say
    // what happened to an apply.
    if result == JobResult::Trusted {
        d.audited_or_undo(
            |inner| finish_trusted(&d, inner, now, &runner, &req),
            |inner, undo| {
                if let Some(undo) = undo {
                    undo_trust(&d, inner, undo);
                }
            },
        )
    } else {
        d.with(|inner| finish_other(&d, inner, now, &runner, &req, result))?
    }
}

/// Check the run report a finish carries, before anything changes. Without
/// a `[callers]` table `GET /api/job/{id}` serves it without
/// authentication, so the daemon holds it to the runner's own limits
/// whatever the runner sent: `ran` needs a report with exit status 0;
/// `recipe_failed` may carry one but no fields; no other result may carry
/// one at all. Each field name is a plain name and each value one readable
/// line.
fn check_run(req: &FinishBody) -> Result<(), Fail> {
    let Some(run) = &req.run else {
        return match req.result.as_str() {
            "ran" => Err(bad_request("ran needs a run report")),
            _ => Ok(()),
        };
    };
    match req.result.as_str() {
        "ran" if run.exit_status != Some(0) => {
            return Err(bad_request("ran needs exit status 0"));
        }
        "ran" => {}
        "recipe_failed" if !run.fields.is_empty() => {
            return Err(bad_request("a failed run reports no fields"));
        }
        "recipe_failed" if run.exit_status == Some(0) => {
            return Err(bad_request("a failed run did not exit 0"));
        }
        "recipe_failed" => {}
        _ => return Err(bad_request("only a recipe result carries a run report")),
    }
    if run.fields.len() > MAX_RUN_FIELDS {
        return Err(bad_request("the run report carries too many fields"));
    }
    if run
        .fields
        .iter()
        .any(|(name, value)| !plain_name(name) || !readable(value, MAX_RUN_VALUE_CHARS))
    {
        return Err(bad_request("the run report has an unusable field"));
    }
    Ok(())
}

fn finish_failure(e: Refusal) -> Fail {
    match e {
        Refusal::ScopeMismatch => Fail::new(
            StatusCode::BAD_REQUEST,
            "scope_mismatch",
            "that result does not fit this kind of job",
        ),
        other => other.into(),
    }
}

/// The project a finish names: the job's, or, for a job the daemon does not
/// know, the one the runner says.
fn finish_project(inner: &mut Inner, now: SystemTime, req: &FinishBody) -> Result<String, Fail> {
    match inner.jobs.job(now, req.id) {
        Some(job) => Ok(job.project.clone()),
        None => req.project.clone().ok_or_else(|| {
            Fail::new(
                StatusCode::BAD_REQUEST,
                "project_required",
                "the daemon does not know that job; say which project it belongs to",
            )
        }),
    }
}

fn finish_other(
    d: &Daemon,
    inner: &mut Inner,
    now: SystemTime,
    runner: &str,
    req: &FinishBody,
    result: JobResult,
) -> Reply<serde_json::Value> {
    let project = finish_project(inner, now, req)?;
    // An id at or above the counter was never handed out here: the daemon was
    // restored from before the job was filed, or the runner made it up. A
    // lost result is still written down and announced, without the id, so
    // that it ends no job to come and names nothing the storage cannot keep.
    // Anything else is refused, and the runner sends it again as unknown.
    if inner.jobs.job(now, req.id).is_none() && req.id >= inner.grants.next_id() {
        if result != JobResult::OutcomeUnknown {
            return Err(Refusal::NoSuchRequest.into());
        }
        inner
            .jobs
            .finish_unissued(now, runner, &project)
            .map_err(finish_failure)?;
        d.host.log(&format!(
            "shoephoned: {runner} reported job {} of {project}, an id never handed out here",
            req.id
        ));
        return Ok(Json(serde_json::json!({})));
    }
    inner
        .jobs
        .finish(now, runner, &project, req.id, result)
        .map_err(finish_failure)?;
    // `Jobs::finish` takes a recipe result only for a recipe job, so a run
    // report is never kept beside a trust or an apply. One for a job the
    // daemon no longer knows (only `outcome_unknown` is taken then, and
    // `check_run` allows it no report) is never kept either.
    if let Some(run) = &req.run
        && inner.jobs.job(now, req.id).is_some()
    {
        inner.runs.insert(req.id, run.clone());
    }
    inner.claimed.remove(&req.id);
    prune_jobs(inner, now);
    Ok(Json(serde_json::json!({})))
}

/// What it takes to put a trust back as it was.
struct TrustUndo {
    id: u64,
    record: TrustRecord,
    previous: Option<TrustRecord>,
    scope: TrustScope,
    meta: Option<JobMeta>,
}

/// Whether the trust this finish reports is already recorded: the
/// project's trust record names job `req.id` (and, while the daemon still
/// holds the claimed scope, its candidate), and the job is either done as
/// `Trusted` or unknown to this instance (it restarted after recording it).
/// Job ids are never reused, so the record identifies the job.
fn already_trusted(inner: &mut Inner, now: SystemTime, project: &str, req: &FinishBody) -> bool {
    let Some(record) = inner.trusted.get(project) else {
        return false;
    };
    if record.job != req.id {
        return false;
    }
    if let Some(scope) = inner.claimed.get(&req.id)
        && scope.candidate != record.digest
    {
        return false;
    }
    match inner.jobs.job(now, req.id) {
        None => true,
        Some(job) => {
            matches!(job.kind, JobKind::Trust { .. })
                && job.state == JobState::Done(JobResult::Trusted)
        }
    }
}

/// Record a trust. It goes on disk before the job is marked done, so a
/// failed write leaves the job Claimed and the runner can retry; the caller
/// takes it back with [`undo_trust`] if the ledger then cannot record it.
/// A retry of a trust already recorded (its reply was lost, or the daemon
/// restarted since) is accepted again with nothing changed and no ledger
/// line, so the runner commits instead of undoing what both sides hold.
fn finish_trusted(
    d: &Daemon,
    inner: &mut Inner,
    now: SystemTime,
    runner: &str,
    req: &FinishBody,
) -> Result<(Json<serde_json::Value>, Option<TrustUndo>), Fail> {
    refresh_trusted(d, inner)?;
    let project = finish_project(inner, now, req)?;
    if inner.jobs.runner_of(&project) == Some(runner) && already_trusted(inner, now, &project, req)
    {
        return Ok((Json(serde_json::json!({})), None));
    }
    // Check first that `Jobs::finish` will accept it.
    let (is_trust, claimed) = match inner.jobs.job(now, req.id) {
        Some(job) => (
            matches!(job.kind, JobKind::Trust { .. }),
            job.state == JobState::Claimed,
        ),
        None => return Err(Refusal::NoSuchRequest.into()),
    };
    if inner.jobs.runner_of(&project) != Some(runner) {
        return Err(Refusal::WrongRunner.into());
    }
    if !is_trust {
        return Err(finish_failure(Refusal::ScopeMismatch));
    }
    let scope = match inner.claimed.get(&req.id) {
        Some(scope) if claimed => scope.clone(),
        _ => return Err(Refusal::NoSuchRequest.into()),
    };
    let record = TrustRecord {
        project: project.clone(),
        digest: scope.candidate.clone(),
        schema: scope.schema.clone(),
        job: req.id,
        at: store::unix(now),
    };
    let expected = inner
        .jobs
        .replaces(req.id)
        .map(str::to_owned)
        .or_else(|| scope.baseline.clone());
    let mut previous = None;
    let mut stale = false;
    // A failed write deliberately does not set `ledger_failed`: that flag
    // is sticky until restart and would refuse the retry this ordering
    // exists to allow. Nothing was recorded anywhere, so no audit gap
    // opened; the job is still Claimed and the runner is told to retry.
    let mut records = Vec::new();
    let written = d.storage.update_trusted(&mut |on_disk| {
        previous = on_disk.iter().find(|r| r.project == project).cloned();
        // The trust may have changed (an `untrust`) since the claim; the
        // approver signed a change against the baseline in the scope.
        if previous.as_ref().map(|r| &r.digest) != expected.as_ref() {
            stale = true;
            records = on_disk.clone();
            return Ok(());
        }
        on_disk.retain(|r| r.project != project);
        on_disk.push(record.clone());
        on_disk.sort_by(|a, b| a.project.cmp(&b.project));
        records = on_disk.clone();
        Ok(())
    });
    written.map_err(|e| {
        d.host.log(&format!("shoephoned: trusted: {e}"));
        Fail::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "trust_save_failed",
            "the trust record could not be saved; the job is still claimed, retry",
        )
    })?;
    if stale {
        sync_trusted(d, inner, records);
        inner.jobs.refuse_claimed(now, req.id, "stale_baseline");
        inner.claimed.remove(&req.id);
        prune_jobs(inner, now);
        return Err(Refusal::StaleBaseline.into());
    }
    let undo = TrustUndo {
        id: req.id,
        record: record.clone(),
        previous,
        scope,
        meta: inner.job_meta.get(&req.id).cloned(),
    };
    if let Err(e) = inner
        .jobs
        .finish(now, runner, &project, req.id, JobResult::Trusted)
    {
        if !restore_trusted_file(d, &undo) {
            // Near-unreachable: the pre-checks above make `Jobs::finish`
            // accept this. If it fails anyway and the file cannot be put
            // back, an unaudited record is on disk. Trust nothing for the
            // project and refuse audited calls (including the reload in
            // `refresh_trusted`) until a restart, when reconcile drops it.
            inner.trusted.remove(&project);
            inner.jobs.set_trusted(&project, None);
            inner.ledger_failed = Some(format!(
                "trust for {project:?} could not be rolled back; restart to reconcile"
            ));
        }
        return Err(finish_failure(e));
    }
    inner.claimed.remove(&req.id);
    sync_trusted(d, inner, records);
    prune_jobs(inner, now);
    Ok((Json(serde_json::json!({})), Some(undo)))
}

/// Put the project's record in `trusted.json` back as it was, unless
/// something else (an `untrust`, a later trust) has changed it since.
fn restore_trusted_file(d: &Daemon, undo: &TrustUndo) -> bool {
    let project = &undo.record.project;
    let restored = d.storage.update_trusted(&mut |records| {
        if records.iter().find(|r| &r.project == project) != Some(&undo.record) {
            return Ok(());
        }
        records.retain(|r| &r.project != project);
        records.extend(undo.previous.clone());
        records.sort_by(|a, b| a.project.cmp(&b.project));
        Ok(())
    });
    if let Err(e) = restored {
        d.host
            .log(&format!("shoephoned: trusted: rolling back: {e}"));
        return false;
    }
    true
}

/// The ledger could not record a trust: take it back on disk and in memory,
/// and leave the job Claimed. The ledger is now marked failed, so the daemon
/// refuses further approvals until it restarts with a writable one.
fn undo_trust(d: &Daemon, inner: &mut Inner, undo: TrustUndo) {
    let restored = restore_trusted_file(d, &undo);
    inner.jobs.reopen_trusted(undo.id);
    inner.claimed.insert(undo.id, undo.scope);
    if let Some(meta) = undo.meta {
        inner.job_meta.insert(undo.id, meta);
    }
    let reloaded = if restored {
        d.storage.load_trusted().ok()
    } else {
        None
    };
    match reloaded {
        Some(records) => sync_trusted(d, inner, records),
        None => {
            // The file could not be put back, so the trust nobody can audit
            // may still be on disk (startup reconciliation drops it). Fail
            // closed for this project in the meantime.
            let project = undo.record.project;
            inner.trusted.remove(&project);
            inner.jobs.set_trusted(&project, None);
        }
    }
}

/// Approve job `id` the way a verified ceremony would, with no ceremony.
#[cfg(feature = "test-hooks")]
fn approve_waiting_job(
    d: &Daemon,
    inner: &mut Inner,
    now: SystemTime,
    policy: &Policy,
    id: u64,
) -> Result<Json<serde_json::Value>, Fail> {
    refresh_trusted(d, inner)?;
    let (nonce, scope) = match inner.jobs.job(now, id).map(|j| j.state.clone()) {
        Some(JobState::Waiting { scope, nonce, .. }) => (nonce, scope),
        _ => return Err(Refusal::NoSuchRequest.into()),
    };
    inner
        .jobs
        .approve(now, inner.grants.gate_mut(), policy, id, &nonce, &scope)?;
    // No device: see `is_enrolled`.
    inner
        .approvers
        .insert(id, CredentialID::from(Vec::<u8>::new()));
    Ok(Json(serde_json::json!({ "approved": id })))
}

/// Approves the job waiting on the approver, as the approver's device would.
/// Only compiled with `test-hooks`.
#[cfg(feature = "test-hooks")]
async fn test_approve_job(State(d): App, Json(body): Json<ById>) -> Reply<serde_json::Value> {
    let (now, policy) = (d.host.now(), d.config.policy());
    d.audited(|inner| approve_waiting_job(&d, inner, now, &policy, body.id))
}

#[cfg(test)]
mod tests {
    #[test]
    fn changed_variables_names_changed_added_and_removed_keys() {
        let new = r#"{"same":1,"changed":"b","added":true,"nested":{"x":1}}"#;
        let old = r#"{"same":1,"changed":"a","removed":2,"nested":{"x":2}}"#;
        assert_eq!(
            super::changed_variables(new, Some(old)),
            ["added", "changed", "nested", "removed"]
        );
        assert!(super::changed_variables(new, Some(new)).is_empty());
    }

    #[test]
    fn changed_variables_without_a_baseline_lists_every_key() {
        assert_eq!(
            super::changed_variables(r#"{"b":1,"a":"secret-value"}"#, None),
            ["a", "b"]
        );
        assert!(super::changed_variables("{}", None).is_empty());
    }

    use super::*;

    #[test]
    fn device_bound_credentials_pass() {
        assert!(refuse_synced(false, false, false).is_ok());
    }

    #[test]
    fn either_backup_flag_is_refused_by_default() {
        let be = refuse_synced(true, false, false).unwrap_err();
        assert_eq!(be.1.code, "synced_credential");
        assert!(refuse_synced(false, true, false).is_err());
        assert!(refuse_synced(true, true, false).is_err());
    }

    #[test]
    fn the_stopgap_admits_synced_credentials() {
        assert!(refuse_synced(true, true, true).is_ok());
    }

    #[test]
    fn push_registration_needs_the_right_secret() {
        let hash = store::sha256_hex("correct-secret");
        assert!(check_push_secret(Some(&hash), "correct-secret").is_ok());

        let wrong = check_push_secret(Some(&hash), "wrong-secret").unwrap_err();
        assert_eq!(wrong.1.code, "bad_secret");

        let missing = check_push_secret(None, "anything").unwrap_err();
        assert_eq!(missing.1.code, "reenroll_required");
    }

    fn test_grants() -> Grants {
        let mut principals = BTreeMap::new();
        principals.insert("web01".to_owned(), "agent-admin:web01".to_owned());
        Grants::new(Policy::default(), principals, 1)
    }

    struct Zeros;

    impl Entropy for Zeros {
        fn fill(&mut self, buf: &mut [u8]) {
            buf.fill(0);
        }
    }

    fn t(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + secs)
    }

    const TEST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampl session";

    fn file_request(g: &mut Grants, now: SystemTime) -> Pending {
        g.request(
            now, &mut Zeros, "web01", TEST_KEY, "laptop", "deploy", None, None,
        )
        .unwrap()
    }

    fn open_window(g: &mut Grants, now: SystemTime) -> grant::Window {
        let p = file_request(g, now);
        g.approve(
            now,
            &Approval {
                id: p.id,
                nonce: p.nonce.clone(),
                scope: p.scope.clone(),
            },
        )
        .unwrap()
    }

    fn inner_with(grants: Grants) -> Inner {
        Inner::for_test(grants)
    }

    fn register(inner: &mut Inner, w: &grant::Window, token: &str) {
        inner.activities.insert(
            w.id,
            ActivityToken {
                token: token.to_owned(),
                ends_at: w.scope.ends_at,
            },
        );
    }

    #[test]
    fn reap_returns_a_killed_windows_token_once() {
        let mut inner = inner_with(test_grants());
        let w = open_window(&mut inner.grants, t(0));
        register(&mut inner, &w, "aa");
        assert!(reap_activities(&mut inner, t(1)).is_empty(), "still open");
        inner.grants.kill(t(2), "web01").unwrap();
        let reaped = reap_activities(&mut inner, t(3));
        assert_eq!(
            reaped,
            [ActivityToken {
                token: "aa".into(),
                ends_at: w.scope.ends_at
            }]
        );
        assert!(inner.activities.is_empty());
        assert!(reap_activities(&mut inner, t(4)).is_empty(), "only once");
    }

    #[test]
    fn reap_returns_an_expired_windows_token_and_spares_an_open_ones() {
        let mut inner = inner_with(test_grants());
        let w = open_window(&mut inner.grants, t(0));
        register(&mut inner, &w, "aa");
        let late = w.scope.ends_at + Duration::from_secs(1);
        let w2 = open_window(&mut inner.grants, late);
        register(&mut inner, &w2, "bb");
        let reaped = reap_activities(&mut inner, late);
        assert_eq!(reaped.len(), 1, "{reaped:?}");
        assert_eq!(reaped[0].token, "aa");
        assert_eq!(reaped[0].ends_at, w.scope.ends_at);
        assert!(inner.activities.contains_key(&w2.id), "the open one stays");
    }

    #[test]
    fn badge_ignores_open_windows_and_counts_a_pending_request() {
        let mut inner = inner_with(test_grants());
        open_window(&mut inner.grants, t(0));
        assert_eq!(badge_count(&mut inner, t(1)), 0, "a window alone is 0");
        file_request(&mut inner.grants, t(2));
        assert_eq!(badge_count(&mut inner, t(3)), 1, "a pending request is 1");
    }

    #[test]
    fn push_for_job_is_exhaustive() {
        use crate::job::JobEvent as E;
        let at = SystemTime::UNIX_EPOCH;
        let (id, project) = (1, "net".to_owned());
        let cases = [
            (
                E::Requested {
                    id,
                    project: project.clone(),
                    kind: "trust",
                    reason: "r".into(),
                    at,
                },
                Push::JobRequested,
            ),
            (
                E::Requested {
                    id,
                    project: project.clone(),
                    kind: "apply",
                    reason: "r".into(),
                    at,
                },
                Push::JobRequested,
            ),
            (
                E::Started {
                    id,
                    project: project.clone(),
                    kind: "apply",
                    at,
                },
                Push::PlanStarted,
            ),
            (
                E::Waiting {
                    id,
                    project: project.clone(),
                    kind: "trust",
                    at,
                },
                Push::TrustWaiting,
            ),
            (
                E::Waiting {
                    id,
                    project: project.clone(),
                    kind: "apply",
                    at,
                },
                Push::ApplyWaiting,
            ),
            (
                E::Approved {
                    id,
                    project: project.clone(),
                    at,
                },
                Push::JobApproved,
            ),
            (
                E::Refused {
                    id,
                    project: project.clone(),
                    category: "plan_too_old".into(),
                    at,
                },
                Push::PlanRefused,
            ),
            (
                E::Applied {
                    id,
                    project: project.clone(),
                    at,
                },
                Push::Applied,
            ),
            (
                E::Trusted {
                    id,
                    project: project.clone(),
                    at,
                },
                Push::Trusted,
            ),
            (
                E::ApplyFailed {
                    id,
                    project: project.clone(),
                    at,
                },
                Push::ApplyFailed,
            ),
            (
                E::OutcomeUnknown {
                    id,
                    project: project.clone(),
                    at,
                },
                Push::OutcomeUnknown,
            ),
            (
                E::Unissued {
                    project: project.clone(),
                    at,
                },
                Push::OutcomeUnknown,
            ),
            (
                E::Declined {
                    id,
                    project: project.clone(),
                    at,
                },
                Push::RequestDeclined,
            ),
            (
                E::TimedOut {
                    id,
                    project: project.clone(),
                    at,
                },
                Push::RequestTimedOut,
            ),
            (
                E::Requested {
                    id,
                    project: project.clone(),
                    kind: "recipe",
                    reason: "r".into(),
                    at,
                },
                Push::JobRequested,
            ),
            (
                E::Started {
                    id,
                    project: project.clone(),
                    kind: "trust",
                    at,
                },
                Push::PlanStarted,
            ),
            (
                E::Started {
                    id,
                    project: project.clone(),
                    kind: "recipe",
                    at,
                },
                Push::RecipeStarted,
            ),
            (
                E::Waiting {
                    id,
                    project: project.clone(),
                    kind: "recipe",
                    at,
                },
                Push::RecipeWaiting,
            ),
            (
                E::Ran {
                    id,
                    project: project.clone(),
                    at,
                },
                Push::RecipeRan,
            ),
            (
                E::RecipeFailed {
                    id,
                    project: project.clone(),
                    at,
                },
                Push::RecipeFailed,
            ),
            (E::Killed { id, project, at }, Push::JobKilled),
        ];
        for (event, expected) in cases {
            assert_eq!(push_for_job(&event), expected, "{event:?}");
        }
    }

    fn recipe_shown(args: &[&str]) -> RecipeDisplay {
        RecipeDisplay {
            description: "Delete one DNS record in the example zone".into(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            secrets: vec!["dns-zone-token".into()],
            source: None,
        }
    }

    fn recipe_wire(args: &[String]) -> JobScopeWire {
        JobScopeWire::Recipe(RecipeScopeWire {
            recipe: "dns-record-delete".into(),
            definition: "d".repeat(64),
            args: crate::scope::args_digest(args),
            tree: None,
            runner_nonce: "e".repeat(64),
        })
    }

    #[test]
    fn a_recipe_display_must_back_the_signed_arguments_digest() {
        let shown = recipe_shown(&["--name", "old-host", "--type", "A"]);
        let scope = recipe_wire(&shown.args);
        let display = DisplayWire {
            recipe: Some(shown.clone()),
            ..DisplayWire::default()
        };
        check_consistency(&scope, &display).unwrap();

        // One argument changed, or one moved: the digest no longer matches.
        for args in [
            vec!["--name", "other-host", "--type", "A"],
            vec!["--name", "old-host", "--type"],
            vec!["--name", "old-host", "--type", "A", "--force"],
            vec!["--nameold-host", "--type", "A"],
        ] {
            let display = DisplayWire {
                recipe: Some(recipe_shown(&args)),
                ..DisplayWire::default()
            };
            let err = check_consistency(&scope, &display).unwrap_err();
            assert_eq!(err.1.code, "inconsistent_scope", "{args:?}");
        }

        // No recipe display at all, or one beside another kind's fields.
        let err = check_consistency(&scope, &DisplayWire::default()).unwrap_err();
        assert_eq!(err.1.code, "inconsistent_scope");
        for extra in [
            DisplayWire {
                diff: Some("+ x\n".into()),
                ..DisplayWire::default()
            },
            DisplayWire {
                manifest: Some("{}".into()),
                ..DisplayWire::default()
            },
            DisplayWire {
                external: true,
                ..DisplayWire::default()
            },
        ] {
            let display = DisplayWire {
                recipe: Some(shown.clone()),
                ..extra
            };
            assert!(check_consistency(&scope, &display).is_err());
        }
    }

    #[test]
    fn a_recipe_display_that_could_mislead_a_reader_is_refused() {
        let ok = recipe_shown(&["--name", "old-host"]);
        check_recipe_display(&ok).unwrap();
        check_recipe_display(&RecipeDisplay::default()).unwrap();

        let with = |f: &dyn Fn(&mut RecipeDisplay)| {
            let mut shown = ok.clone();
            f(&mut shown);
            check_recipe_display(&shown).is_err()
        };
        // A newline, a text-direction override and a zero-width space.
        for hostile in ["a\nb", "a\u{202e}b", "a\u{200b}b", "a\u{0}b"] {
            assert!(with(&|s| s.args.push(hostile.into())), "{hostile:?}");
            assert!(with(&|s| s.description = hostile.into()), "{hostile:?}");
            assert!(with(&|s| s.secrets.push(hostile.into())), "{hostile:?}");
        }
        assert!(with(&|s| s.secrets.push(String::new())));
        assert!(with(&|s| s.description = "x".repeat(201)));
        assert!(with(&|s| s
            .args
            .push("x".repeat(MAX_DISPLAY_ARG_BYTES + 1))));
        assert!(with(&|s| s.args = vec!["x".into(); MAX_DISPLAY_ARGS + 1]));
        assert!(with(
            &|s| s.secrets = vec!["x".into(); MAX_DISPLAY_SECRETS + 1]
        ));
        assert!(!with(&|s| s.args = vec!["x".into(); MAX_DISPLAY_ARGS]));
        // An empty argument is a real argument and is allowed.
        assert!(!with(&|s| s.args.push(String::new())));
    }

    #[test]
    fn a_source_commit_goes_with_a_pinned_tree_and_is_held_to_its_rules() {
        use crate::api::SourceDisplay;
        let shown = recipe_shown(&["--name", "old-host"]);
        let commit = || SourceDisplay {
            commit: "a1b2c3d4".repeat(5),
            subject: "Publish the December page".into(),
        };
        let pair = |tree: Option<String>, source: Option<SourceDisplay>| {
            let JobScopeWire::Recipe(mut scope) = recipe_wire(&shown.args) else {
                unreachable!()
            };
            scope.tree = tree;
            let display = DisplayWire {
                recipe: Some(RecipeDisplay {
                    source,
                    ..shown.clone()
                }),
                ..DisplayWire::default()
            };
            check_consistency(&JobScopeWire::Recipe(scope), &display)
        };
        let tree = || Some("c".repeat(64));
        // Both or neither. A recipe with no source is what it was.
        pair(None, None).unwrap();
        pair(tree(), Some(commit())).unwrap();
        // A pinned tree with nothing to show for it, and a commit shown for
        // a scope that pins nothing, are both refused.
        assert!(pair(tree(), None).is_err());
        assert!(pair(None, Some(commit())).is_err());
        // The commit id: lowercase hex, 40 or 64 characters, nothing else.
        let with_commit = |text: &str| {
            pair(
                tree(),
                Some(SourceDisplay {
                    commit: text.into(),
                    ..commit()
                }),
            )
        };
        with_commit(&"0f".repeat(32)).unwrap();
        for bad in [
            String::new(),
            "a".repeat(39),
            "a".repeat(41),
            "A".repeat(40),
            "g".repeat(40),
            format!("{}\n", "a".repeat(39)),
            format!("{}\u{202e}", "a".repeat(39)),
        ] {
            assert!(with_commit(&bad).is_err(), "{bad:?}");
        }
        // The subject: one readable line of at most 200 characters; empty
        // is a commit with no message.
        let with_subject = |text: &str| {
            pair(
                tree(),
                Some(SourceDisplay {
                    subject: text.into(),
                    ..commit()
                }),
            )
        };
        with_subject("").unwrap();
        with_subject(&"x".repeat(200)).unwrap();
        with_subject("Supprime un enregistrement, \u{e9}t\u{e9}").unwrap();
        for bad in [
            "x".repeat(201),
            "a\nb".into(),
            "a\u{202e}b".into(),
            "a\u{200b}b".into(),
            "a\u{a0}b".into(),
            "a\u{1b}[2Jb".into(),
        ] {
            assert!(with_subject(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_argument_or_secret_name_is_printable_ascii_only() {
        let ok = recipe_shown(&["--name", "old-host", "a b~!", ""]);
        check_recipe_display(&ok).unwrap();
        // Characters a reader cannot see or would take for a space, none of
        // them a control character: a no-break space, an invisible
        // operator, a deprecated format character, the Mongolian vowel
        // separator, the grapheme joiner, three blank letters, the braille
        // blank, an annotation anchor, an ideographic space. And a plain
        // accented letter: an argument has no need of one that outweighs
        // telling it from its look-alikes.
        for c in [
            '\u{a0}', '\u{2061}', '\u{206a}', '\u{180e}', '\u{34f}', '\u{115f}', '\u{3164}',
            '\u{ffa0}', '\u{2800}', '\u{fff9}', '\u{3000}', '\u{e9}', '\u{7f}',
        ] {
            let text = format!("old{c}host");
            let mut shown = ok.clone();
            shown.args.push(text.clone());
            assert!(check_recipe_display(&shown).is_err(), "argument {c:?}");
            let mut shown = ok.clone();
            shown.secrets.push(text.clone());
            assert!(check_recipe_display(&shown).is_err(), "secret {c:?}");
            // The description may hold a letter, and nothing unseen.
            let mut shown = ok.clone();
            shown.description = text;
            assert_eq!(
                check_recipe_display(&shown).is_ok(),
                c == '\u{e9}',
                "description {c:?}"
            );
        }
    }

    #[test]
    fn a_recipe_failure_is_held_to_a_closed_form() {
        let failure = |addresses: &[&str], detail: Option<&str>| Failure {
            category: "exit_status".into(),
            errors: Vec::new(),
            addresses: addresses.iter().map(|a| (*a).to_owned()).collect(),
            detail: detail.map(str::to_owned),
        };
        // A failed run: no addresses; an exit status or nothing.
        for detail in [None, Some("3"), Some("0"), Some("-1"), Some("2147483647")] {
            check_recipe_failure(&failure(&[], detail), true).unwrap();
        }
        for detail in [
            "error: token abc123 rejected",
            "3 ",
            "",
            "-",
            "+3",
            "0x3",
            "123456789012",
            "timeout",
        ] {
            assert!(
                check_recipe_failure(&failure(&[], Some(detail)), true).is_err(),
                "{detail:?}"
            );
        }
        assert!(check_recipe_failure(&failure(&["name"], None), true).is_err());
        // A refusal before the approver was asked: parameter names only.
        check_recipe_failure(&failure(&[], None), false).unwrap();
        check_recipe_failure(&failure(&["name", "record_type"], None), false).unwrap();
        for address in ["old-host.example", "Name", "a b", "", "9lives"] {
            assert!(
                check_recipe_failure(&failure(&[address], None), false).is_err(),
                "{address:?}"
            );
        }
        assert!(check_recipe_failure(&failure(&["name"], Some("3")), false).is_err());
        for ended in [false, true] {
            let mut with_text = failure(&[], None);
            with_text.errors = vec!["boom".into()];
            assert!(check_recipe_failure(&with_text, ended).is_err(), "{ended}");
        }
        assert!(check_recipe_failure(&failure(&["p"; 33], None), false).is_err());
        check_recipe_failure(&failure(&["p"; 32], None), false).unwrap();
    }

    #[test]
    fn a_trust_or_apply_display_may_not_carry_a_recipe() {
        let diff = "+ x\n";
        let trust = JobScopeWire::Trust(TrustScopeWire {
            project: "net".into(),
            baseline: None,
            candidate: "c".repeat(64),
            diff: store::sha256_hex(diff),
            schema: "5".repeat(64),
            policy_version: 1,
            files_changed: 1,
            lines_added: 1,
            lines_removed: 0,
            schema_changed: false,
            runner_nonce: None,
        });
        let display = DisplayWire {
            diff: Some(diff.into()),
            ..DisplayWire::default()
        };
        check_consistency(&trust, &display).unwrap();
        let display = DisplayWire {
            recipe: Some(recipe_shown(&[])),
            ..display
        };
        assert!(check_consistency(&trust, &display).is_err());
    }

    #[test]
    fn the_scope_wire_form_round_trips_a_recipe() {
        let scope = JobScope::Recipe(RecipeScope {
            recipe: "dns-record-delete".into(),
            definition: "d".repeat(64),
            args: "a".repeat(64),
            tree: None,
            runner_nonce: "e".repeat(64),
        });
        let wire = scope_to_wire(&scope);
        let text = serde_json::to_string(&wire).unwrap();
        assert!(text.starts_with("{\"kind\":\"recipe\","), "{text}");
        let back: JobScopeWire = serde_json::from_str(&text).unwrap();
        assert_eq!(scope_from_wire(back).unwrap(), scope);
    }

    #[test]
    fn a_job_whose_runner_checks_it_needs_a_device_with_an_es256_key() {
        let recipe = JobScope::Recipe(RecipeScope {
            recipe: "dns-record-delete".into(),
            definition: "d".repeat(64),
            args: "a".repeat(64),
            tree: None,
            runner_nonce: "e".repeat(64),
        });
        let trust = JobScope::Trust(TrustScope {
            project: "net".into(),
            baseline: None,
            candidate: "c".repeat(64),
            diff: "d".repeat(64),
            schema: "5".repeat(64),
            policy_version: 1,
            files_changed: 1,
            lines_added: 1,
            lines_removed: 0,
            schema_changed: false,
            runner_nonce: None,
        });
        assert!(runner_checks(&recipe, false));
        assert!(checked_needs_es256(&recipe, true, true).is_ok());
        let refused = checked_needs_es256(&recipe, true, false).unwrap_err();
        assert_eq!(refused.0, StatusCode::FORBIDDEN);
        assert_eq!(refused.1.code, "device_cannot_approve_recipes");
        assert!(refused.1.error.contains("another enrolled device"));
        // Any enrolled device may still approve a trust no runner checks.
        assert!(!runner_checks(&trust, false));
        assert!(checked_needs_es256(&trust, false, true).is_ok());
        assert!(checked_needs_es256(&trust, false, false).is_ok());
        // One whose runner sent its nonce is checked, as a recipe is.
        let JobScope::Trust(mut checked) = trust else {
            unreachable!()
        };
        checked.runner_nonce = Some("e".repeat(64));
        let checked = JobScope::Trust(checked);
        assert!(runner_checks(&checked, false));
        let refused = checked_needs_es256(&checked, true, false).unwrap_err();
        assert_eq!(refused.1.code, "device_cannot_approve_recipes");
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // a test may read the clock
    fn an_approval_is_dropped_once_its_job_is_no_longer_approved() {
        // An approval kept for a job the state machine no longer knows (it
        // lapsed, or was pruned) goes at the next housekeeping pass.
        let mut inner = inner_with(test_grants());
        inner.approvals.insert(
            7,
            ApprovalWire {
                nonce: "0".repeat(64),
                credential_id: "aWQ".into(),
                authenticator_data: "YXV0aA".into(),
                client_data_json: "e30".into(),
                signature: "c2ln".into(),
            },
        );
        prune_jobs(&mut inner, SystemTime::now());
        assert!(inner.approvals.is_empty());
    }

    #[test]
    fn a_claims_answer_is_the_scope_and_gains_only_an_approval() {
        let recipe = scope_to_wire(&JobScope::Recipe(RecipeScope {
            recipe: "dns-record-delete".into(),
            definition: "d".repeat(64),
            args: "a".repeat(64),
            tree: None,
            runner_nonce: "e".repeat(64),
        }));
        let trust = JobScopeWire::Trust(TrustScopeWire {
            project: "net".into(),
            baseline: None,
            candidate: "c".repeat(64),
            diff: "d".repeat(64),
            schema: "5".repeat(64),
            policy_version: 1,
            files_changed: 1,
            lines_added: 1,
            lines_removed: 0,
            schema_changed: false,
            runner_nonce: None,
        });
        // With no approval the answer is, byte for byte, the scope alone:
        // what a trust's and an apply's claim has always been.
        for scope in [&trust, &recipe] {
            let reply = ClaimReply {
                scope: scope.clone(),
                approval: None,
            };
            assert_eq!(
                serde_json::to_string(&reply).unwrap(),
                serde_json::to_string(scope).unwrap()
            );
        }
        // With one, the scope's members are where they were and one member
        // is added. A runner from before it reads the answer as a scope
        // (rollout rule 3), and this runner reads both.
        let approval = ApprovalWire {
            nonce: "0".repeat(64),
            credential_id: "aWQ".into(),
            authenticator_data: "YXV0aA".into(),
            client_data_json: "e30".into(),
            signature: "c2ln".into(),
        };
        let text = serde_json::to_string(&ClaimReply {
            scope: recipe.clone(),
            approval: Some(approval.clone()),
        })
        .unwrap();
        let scope_text = serde_json::to_string(&recipe).unwrap();
        assert!(text.starts_with(scope_text.trim_end_matches('}')), "{text}");
        let older: JobScopeWire = serde_json::from_str(&text).unwrap();
        assert_eq!(
            serde_json::to_string(&older).unwrap(),
            scope_text,
            "the older runner sees the scope it always saw"
        );
        let newer: ClaimReply = serde_json::from_str(&text).unwrap();
        assert_eq!(newer.approval, Some(approval.clone()));
        assert_eq!(serde_json::to_string(&newer.scope).unwrap(), scope_text);
        // The previous release parses these same two types, so a trust's
        // answer with an approval is read by it too.
        let text = serde_json::to_string(&ClaimReply {
            scope: trust.clone(),
            approval: Some(approval.clone()),
        })
        .unwrap();
        let older: JobScopeWire = serde_json::from_str(&text).unwrap();
        assert_eq!(
            serde_json::to_string(&older).unwrap(),
            serde_json::to_string(&trust).unwrap()
        );
        let previous: ClaimReply = serde_json::from_str(&text).unwrap();
        assert_eq!(previous.approval, Some(approval));
        // A daemon from before approvals sends the scope alone; this runner
        // reads that as no approval.
        let from_older: ClaimReply = serde_json::from_str(&scope_text).unwrap();
        assert_eq!(from_older.approval, None);
    }

    #[test]
    fn a_run_report_is_held_to_the_runners_limits() {
        let finish = |result: &str, run: Option<RunView>| FinishBody {
            id: 1,
            result: result.into(),
            failure: None,
            project: None,
            run,
        };
        let run = |status: Option<i32>, fields: &[(&str, &str)]| RunView {
            exit_status: status,
            duration_ms: 5,
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        };
        check_run(&finish(
            "ran",
            Some(run(Some(0), &[("snapshot", "0a1b2c3d")])),
        ))
        .unwrap();
        check_run(&finish("ran", Some(run(Some(0), &[])))).unwrap();
        check_run(&finish("recipe_failed", Some(run(Some(3), &[])))).unwrap();
        check_run(&finish("recipe_failed", Some(run(None, &[])))).unwrap();
        check_run(&finish("recipe_failed", None)).unwrap();
        check_run(&finish("applied", None)).unwrap();
        check_run(&finish("outcome_unknown", None)).unwrap();

        for bad in [
            finish("ran", None),
            finish("ran", Some(run(Some(1), &[]))),
            finish("ran", Some(run(None, &[]))),
            finish("recipe_failed", Some(run(Some(0), &[]))),
            finish("recipe_failed", Some(run(Some(2), &[("snapshot", "x")]))),
            finish("applied", Some(run(Some(0), &[]))),
            finish("trusted", Some(run(Some(0), &[]))),
            finish("outcome_unknown", Some(run(Some(0), &[]))),
            finish("ran", Some(run(Some(0), &[("Bad-Name", "x")]))),
            finish("ran", Some(run(Some(0), &[("", "x")]))),
            finish("ran", Some(run(Some(0), &[("snapshot", "a\nb")]))),
            finish("ran", Some(run(Some(0), &[("snapshot", "a\u{202e}b")]))),
            finish(
                "ran",
                Some(run(
                    Some(0),
                    &[("snapshot", &"x".repeat(MAX_RUN_VALUE_CHARS + 1))],
                )),
            ),
        ] {
            let err = check_run(&bad).unwrap_err();
            assert_eq!(err.1.code, "bad_request", "{bad:?}");
        }
        let many: Vec<(String, String)> = (0..=MAX_RUN_FIELDS)
            .map(|i| (format!("f{i}"), "x".to_owned()))
            .collect();
        let mut report = run(Some(0), &[]);
        report.fields = many.into_iter().collect();
        assert!(check_run(&finish("ran", Some(report))).is_err());
    }

    fn test_webauthn() -> Webauthn {
        let origin = Url::parse("http://localhost").expect("static URL");
        WebauthnBuilder::new("localhost", &origin)
            .expect("static rp_id/origin")
            .rp_name("test")
            .build()
            .expect("static config")
    }

    #[test]
    fn bind_challenge_overwrites_both_the_options_and_the_state() {
        let webauthn = test_webauthn();
        // An empty credential list is accepted: `start_securitykey_authentication`
        // only consults `creds.first()` when no policy override is given, and it
        // always supplies one.
        let keys: Vec<SecurityKey> = Vec::new();
        let (rcr, auth) = webauthn
            .start_securitykey_authentication(&keys)
            .expect("empty credential list is accepted");
        let challenge = [7u8; 32];

        let (rcr, auth) =
            bind_challenge(rcr, auth, &challenge).expect("bind_challenge over static input");

        assert_eq!(rcr.public_key.challenge, challenge.to_vec());

        // Re-serializing the returned state must show the same challenge, so
        // `finish_securitykey_authentication` (which reads it out of `auth`)
        // verifies an assertion against the bytes the options actually asked
        // the device to sign.
        let value = serde_json::to_value(&auth).expect("SecurityKeyAuthentication serializes");
        let seen = value["ast"]["challenge"]
            .as_str()
            .expect("ast.challenge is a string");
        // [7; 32] in URL-safe base64 without padding.
        assert_eq!(seen, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc");
    }

    #[test]
    fn a_new_key_is_offered_the_algorithms_it_was_before() {
        let (ccr, reg) = test_webauthn()
            .start_securitykey_registration(Uuid::new_v4(), "phone", "phone", None, None, None)
            .expect("registration starts");

        let (ccr, reg) = bind_algorithms(ccr, reg).expect("bind_algorithms over static input");

        // What a daemon built on webauthn-rs 0.5.5 sent, in its order.
        let value = serde_json::to_value(&ccr).expect("options serialize");
        assert_eq!(
            value["publicKey"]["pubKeyCredParams"],
            serde_json::json!([
                {"type": "public-key", "alg": -7},
                {"type": "public-key", "alg": -257},
            ])
        );
        // And the finish accepts no other.
        let value = serde_json::to_value(&reg).expect("SecurityKeyRegistration serializes");
        assert_eq!(
            value["rs"]["credential_algorithms"],
            serde_json::json!(["ES256", "RS256"])
        );
    }

    /// A browser with no user handle to give sends `null`, or nothing.
    #[test]
    fn an_assertion_without_a_user_handle_still_parses() {
        let mut wire = serde_json::json!({
            "id": "aWQ",
            "rawId": "aWQ",
            "type": "public-key",
            "response": {
                "authenticatorData": "YXV0aA",
                "clientDataJSON": "e30",
                "signature": "c2ln",
                "userHandle": null,
            },
            "extensions": {},
        });
        let parsed: PublicKeyCredential = serde_json::from_value(wire.clone()).expect("null");
        assert!(parsed.response.user_handle.is_none());
        wire["response"]
            .as_object_mut()
            .expect("an object")
            .remove("userHandle");
        let parsed: PublicKeyCredential = serde_json::from_value(wire).expect("absent");
        assert!(parsed.response.user_handle.is_none());
    }
}
