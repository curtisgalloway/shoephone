// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The wire types shared by `shoephoned` and `shoephone`. JSON over HTTP.
//!
//! Nothing here is trusted by the daemon: every field is validated against
//! policy and the principal table before it influences anything.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::scope::{ApplyScope, BaselineStatus, Counts, TrustScope};

/// `POST /api/request`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestBody {
    pub host: String,
    /// OpenSSH public key line for the session key.
    pub public_key: String,
    /// The requesting machine's name, display only.
    #[serde(default)]
    pub requester: String,
    /// Why admin is needed: the task, in a sentence the person can judge.
    /// Required; the daemon refuses an empty one. Display only, untrusted.
    #[serde(default)]
    pub reason: String,
    /// Where the person can read more: the agent session's URL. Optional;
    /// https only; display only, untrusted.
    #[serde(default)]
    pub context: Option<String>,
    /// Wanted window; clamped to policy.
    #[serde(default)]
    pub window_minutes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestReply {
    pub id: u64,
    pub match_code: String,
    pub host: String,
    pub principal: String,
    /// Unix seconds.
    pub ends_at: u64,
    /// How long the daemon will wait for a verdict, in seconds.
    pub pending_ttl: u64,
}

/// `GET /api/request/{id}`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum RequestState {
    Pending,
    Approved {
        ends_at: u64,
    },
    /// Declined, timed out, killed, or expired. The daemon does not say
    /// which; the person can see it on their device.
    Gone,
}

/// `POST /api/issue`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueBody {
    pub host: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueReply {
    /// The OpenSSH certificate line, for the `-cert.pub` file or the agent.
    pub certificate: String,
    pub serial: u64,
    pub valid_before: u64,
    /// When the window itself closes.
    pub ends_at: u64,
}

/// `POST /api/kill`
///
/// Exactly one of `host` (close SSH windows) or `project` (stop a Terraform
/// job) must be set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

/// `GET /api/status`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReply {
    pub version: String,
    pub hosts: Vec<String>,
    pub devices: Vec<String>,
    pub windows: Vec<WindowView>,
    pub ca_fingerprint: String,
    /// The Terraform job that has not finished, if any. At most one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<JobStatus>,
    /// The enrolled approvers' public keys, for a service that checks
    /// attestations itself and pins them. Public data.
    #[serde(default)]
    pub approvers: Vec<ApproverKey>,
}

/// One enrolled approver's public credential.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApproverKey {
    pub name: String,
    /// The WebAuthn credential id, unpadded base64url.
    pub credential_id: String,
    /// The COSE algorithm number (-7 for ES256).
    pub alg: i64,
    /// The public key as a JWK (`kty`, `crv`, `x`, `y` for an EC key).
    pub jwk: serde_json::Value,
}

/// One line of an attest statement.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestField {
    pub key: String,
    pub value: String,
}

/// `POST /api/attest`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestBody {
    /// A service named in the daemon's `[attest]` table.
    pub service: String,
    /// What the approver reads and signs, in order.
    pub fields: Vec<AttestField>,
    /// The service's own nonce for this statement.
    pub service_nonce: String,
    #[serde(default)]
    pub requester: String,
    /// Why, in a sentence the person can judge. Required.
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestReply {
    pub id: u64,
    pub match_code: String,
    /// How long the daemon will wait for a verdict, in seconds.
    pub pending_ttl: u64,
}

/// `GET /api/attest/{id}`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum AttestStatus {
    Pending,
    /// Signed. `nonce` is the daemon's nonce, the statement's last line;
    /// `assertion` is the approver's WebAuthn credential response
    /// (`id`, `rawId`, `type`, `response` with `clientDataJSON`,
    /// `authenticatorData` and `signature`), for the service to verify.
    Approved {
        nonce: String,
        assertion: serde_json::Value,
        device: String,
    },
    Declined,
    TimedOut,
    /// Unknown, or finished too long ago.
    Gone,
}

/// The approver's view of a waiting attest request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestPendingView {
    pub id: u64,
    pub service: String,
    /// The service's description from the daemon's configuration.
    pub description: String,
    pub fields: Vec<AttestField>,
    pub service_nonce: String,
    pub nonce: String,
    pub match_code: String,
    pub requester: String,
    /// The verified name of the caller that signed the request, apart from
    /// what `requester` claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub context: Option<String>,
    pub created: u64,
    pub expires: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowView {
    pub id: u64,
    pub host: String,
    pub ends_at: u64,
    pub fingerprint: String,
}

/// `GET /api/ledger` query parameters.
///
/// A client pages backward through history: call with no parameters for
/// the newest page, then repeat the call with `before` set to the smallest
/// `seq` it received in the previous page, until an empty page comes back.
/// `limit` defaults to 50 and is clamped to the range 1..=500.
#[derive(Debug, Clone, Deserialize)]
pub struct LedgerQuery {
    /// Return only entries with `seq` less than this.
    pub before: Option<u64>,
    /// At most this many entries.
    pub limit: Option<usize>,
}

/// Every error body. `code` is the machine-readable name; `until` is set
/// for cooldowns and the rate cap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorReply {
    pub code: String,
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    /// The daemon's time, on a `clock_skew` refusal alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<u64>,
}

/// `GET /api/pending`, the approver's view.
///
/// `public_key` and `nonce` are exposed deliberately, alongside the fields
/// already here: the approve page recomputes
/// `sha256(scope.bytes_to_sign(nonce))` from exactly what it displays and
/// checks it against the WebAuthn challenge before it will sign anything, so
/// it needs every field that goes into that computation, not just the ones
/// that are otherwise human-readable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingView {
    pub id: u64,
    pub host: String,
    pub principal: String,
    pub public_key: String,
    pub ends_at: u64,
    pub match_code: String,
    pub nonce: String,
    pub requester: String,
    /// The verified name of the caller that signed the request, apart from
    /// what `requester` claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub fingerprint: String,
    pub created: u64,
    pub expires: u64,
}

/// A trust, apply or recipe job waiting on the approver, inside
/// [`ApproverState`]. Built only from a job that is `Waiting`.
///
/// `nonce`, `scope` and `display` are exposed for the same reason as in
/// [`PendingView`]: the approve page recomputes the digests in `scope` from
/// `display`, then `sha256(scope.bytes_to_sign(nonce))`, and checks the
/// result against the WebAuthn challenge before it will sign anything.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobPendingView {
    pub id: u64,
    /// The project, or for a recipe job the recipe's name.
    pub project: String,
    /// `trust`, `apply` or `recipe`.
    pub kind: String,
    pub match_code: String,
    pub nonce: String,
    pub reason: String,
    pub requester: String,
    /// The verified name of the caller that signed the request, apart from
    /// what `requester` claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub created: u64,
    pub expires: u64,
    pub scope: JobScopeWire,
    pub display: DisplayWire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproverState {
    pub pending: Option<PendingView>,
    /// The Terraform job waiting on the approver, if any. At most one of
    /// `pending`, `job` and `attest` is set: they share the approver's one
    /// slot.
    #[serde(default)]
    pub job: Option<JobPendingView>,
    /// The attest request waiting on the approver, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attest: Option<AttestPendingView>,
    pub enrolled: usize,
    pub windows: Vec<WindowView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ById {
    pub id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollStart {
    pub code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollFinish<C> {
    pub code: String,
    pub credential: C,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveFinish<C> {
    pub id: u64,
    pub credential: C,
}

/// A credential id as a client sends it: base64url without padding, as in the
/// WebAuthn responses. Padding, the standard alphabet and a list of bytes are
/// read too, as `webauthn-rs` 0.5 read them, so no client that worked before
/// stops working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialId(pub Vec<u8>);

impl std::ops::Deref for CredentialId {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for CredentialId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for CredentialId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Text(String),
            Bytes(Vec<u8>),
        }

        match Wire::deserialize(deserializer)? {
            Wire::Bytes(bytes) => Ok(Self(bytes)),
            Wire::Text(text) => [URL_SAFE_NO_PAD, URL_SAFE, STANDARD, STANDARD_NO_PAD]
                .iter()
                .find_map(|engine| engine.decode(&text).ok())
                .map(Self)
                .ok_or_else(|| serde::de::Error::custom("not base64")),
        }
    }
}

/// `POST /api/push/register`: the app hands the daemon its APNs device
/// token, bound to the credential it enrolled with.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushRegister {
    /// Credential id, base64url on the wire, as in the WebAuthn responses.
    pub credential_id: CredentialId,
    /// The device token as hex.
    pub token: String,
    /// The per-device secret minted at enrollment, hex. Credential ids are
    /// public (`approve/start` discloses them to anyone who can reach the
    /// daemon), so this secret, known only to the app that enrolled, is what
    /// authenticates this call.
    pub secret: String,
    /// Which pushes to send, by kind name (`request_waiting`,
    /// `window_opened`, `window_killed`). Absent means all.
    #[serde(default)]
    pub kinds: Option<Vec<String>>,
}

/// `POST /api/push/activity`: the app hands over the push token of the Live
/// Activity it started for one open window, so the daemon can end it when the
/// window closes while the app is not running. Authenticated like
/// [`PushRegister`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityRegister {
    /// Credential id, base64url on the wire, as in [`PushRegister`].
    pub credential_id: CredentialId,
    /// The per-device secret minted at enrollment, hex.
    pub secret: String,
    /// The window's id: `windows[].id` in `/api/pending`.
    pub window_id: u64,
    /// The activity's push token as hex. It rotates; the latest wins.
    pub token: String,
}

/// Largest archive, after base64 decoding, that `POST /api/trust` accepts.
pub const MAX_ARCHIVE_BYTES: usize = 16 * 1024 * 1024;

/// Largest manifest, in bytes, that `POST /api/apply` accepts.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// `POST /api/trust`: ask the approver to trust a code change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustBody {
    pub project: String,
    /// Base64 of a gzip tar of the candidate code.
    pub archive: String,
    /// Why, in a sentence the person can judge. Required; display only.
    #[serde(default)]
    pub reason: String,
    /// The requesting machine's name, display only.
    #[serde(default)]
    pub requester: String,
    /// The agent session's URL. Optional; https only; display only.
    #[serde(default)]
    pub context: Option<String>,
}

/// `POST /api/apply`: ask the approver to apply a plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyBody {
    pub project: String,
    /// The agent's JSON manifest text, at most 64 KiB.
    pub manifest: String,
    #[serde(default)]
    pub allow_destroy: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub requester: String,
    #[serde(default)]
    pub context: Option<String>,
}

/// Largest parameters text, in bytes, that `POST /api/run` accepts. The
/// runner's own limit is the same number.
pub const MAX_PARAMS_BYTES: usize = 16 * 1024;

/// `POST /api/run`: ask the approver to let one named recipe run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunBody {
    /// A recipe in the daemon's `[recipes]` table.
    pub recipe: String,
    /// The parameter values: one `name=value` line each, at most
    /// [`MAX_PARAMS_BYTES`]. The daemon does not read it; the recipe's
    /// runner checks every value against its own definition. Never
    /// ledgered, pushed or returned.
    #[serde(default)]
    pub params: String,
    /// Why, in a sentence the person can judge. Required; display only.
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub requester: String,
    #[serde(default)]
    pub context: Option<String>,
}

/// One declared parameter of a recipe, as the runner's catalog describes it.
/// Display data: the runner checks values against its own definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParamView {
    pub name: String,
    /// `string`, `number` or `bool`.
    #[serde(rename = "type")]
    pub ty: String,
    /// A string: the pattern the whole value must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// A string: the allowed values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_of: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_len: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    /// A number: whether it must be whole.
    #[serde(default)]
    pub integer: bool,
    #[serde(default)]
    pub allow_leading_dash: bool,
}

/// One recipe in a runner's catalog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogRecipe {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// The definition digest, 64 lowercase hex characters.
    pub definition: String,
    /// How long one run may take. The daemon lists a recipe only when this
    /// is below its claim lifetime.
    pub timeout_minutes: u32,
    #[serde(default)]
    pub params: Vec<ParamView>,
}

/// Most recipes one catalog upload may carry.
pub const MAX_CATALOG_RECIPES: usize = 256;

/// `POST /api/runner/recipes`: everything the runner can run, replacing
/// what it sent before. A runner endpoint, signed like the others.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogBody {
    pub recipes: Vec<CatalogRecipe>,
}

/// A catalog entry the daemon did not list, and why: `not_configured` (no
/// `[recipes.<name>]` table names it), `other_runner` (the table names
/// another runner) or `timeout_too_long`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogUnlisted {
    pub name: String,
    pub why: String,
}

/// The reply to a catalog upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogReply {
    /// The recipes agents can now ask for, sorted.
    pub listed: Vec<String>,
    pub unlisted: Vec<CatalogUnlisted>,
    /// Recipes the daemon's configuration gives this runner that the
    /// catalog did not name, sorted. Requests for them are refused.
    pub missing: Vec<String>,
}

/// Response header on a runner's poll: present, with the value
/// [`CATALOG_WANTED`], while the daemon has recipes configured for that
/// runner and holds no catalog from it, or the configuration has given it a
/// recipe since it last sent one. A restart of the daemon keeps the catalog,
/// so a recipe the runner has stopped offering stays listed until it is
/// removed from the daemon's configuration.
pub const CATALOG_HEADER: &str = "shoephone-recipe-catalog";
pub const CATALOG_WANTED: &str = "wanted";

/// One recipe an agent may ask for, in `GET /api/recipes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecipeView {
    pub name: String,
    pub description: String,
    pub params: Vec<ParamView>,
    pub definition: String,
    pub timeout_minutes: u32,
    /// Whether a second run may be approved while one is running.
    pub parallel: bool,
}

/// `GET /api/recipes`: the recipes that can be asked for now, sorted by
/// name. A recipe the daemon configures but whose runner has not listed it
/// is absent. Names and declarations only; no secret name or value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecipesReply {
    pub recipes: Vec<RecipeView>,
}

/// Most result fields a recipe run may report, and the longest value.
pub const MAX_RUN_FIELDS: usize = 16;
pub const MAX_RUN_VALUE_CHARS: usize = 256;

/// What one recipe run reported: numbers and declared fields, never
/// anything the command printed.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RunView {
    /// The command's exit status; absent when a signal ended it or it was
    /// never started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<i32>,
    pub duration_ms: u64,
    /// Declared result fields that passed the runner's filter. Empty unless
    /// the command exited 0.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

/// The reply to `trust`, `apply` and `run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobReply {
    pub id: u64,
    pub match_code: String,
    /// Unix seconds: when the daemon gives up on a job that has not been
    /// planned.
    pub expires: u64,
}

/// `GET /api/job/{id}`. Never carries a manifest value, an archive, a
/// recipe's parameters or anything a command printed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobStatus {
    pub id: u64,
    /// The project, or for a recipe job the recipe's name.
    pub project: String,
    /// `trust`, `apply` or `recipe`.
    pub kind: String,
    /// `queued`, `working`, `waiting`, `approved`, `claimed` or `done`.
    pub state: String,
    /// Set when `state` is `done`: `trusted`, `applied`, `ran`, `refused`,
    /// `plan_failed`, `apply_failed`, `recipe_failed`, `outcome_unknown`,
    /// `declined`, `timed_out` or `killed`.
    #[serde(default)]
    pub result: Option<String>,
    #[serde(default)]
    pub failure: Option<FailureView>,
    #[serde(default)]
    pub summary: Option<SummaryView>,
    /// A recipe job that ran: the exit status, the run time and the
    /// declared result fields. Absent for every other job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<RunView>,
}

/// Why a job did not complete, in the runner's words.
///
/// For a recipe job the daemon takes a closed form only, because without a
/// `[callers]` table `GET /api/job/{id}` serves this without authentication,
/// and nothing a command printed, and no parameter value, may reach it. A
/// refusal before the approver was asked (`refused`, `plan_failed`) may name
/// parameters in `addresses`, each `^[a-z_][a-z0-9_]{0,63}$` and at most 32,
/// and carries no `detail`. A `recipe_failed` carries no `addresses`, and its `detail`
/// is absent or an exit status in decimal (`^-?[0-9]{1,11}$`).
///
/// `errors` is the one place Terraform's own words reach the agent, and
/// only for a Terraform job's `plan_failed` (decided 2026-12-21): at most
/// [`crate::text::MAX_FAILURE_ERRORS`] entries of 1 to
/// [`crate::text::MAX_FAILURE_ERROR_CHARS`] printable ASCII characters
/// each, the summary and detail of a Terraform error. The daemon refuses
/// it with any other result and on any recipe job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailureView {
    /// `[a-z0-9_]{1,64}`; the daemon refuses anything else.
    pub category: String,
    pub addresses: Vec<String>,
    /// Runner-vetted text only: `GET /api/job/{id}` serves it without
    /// authentication.
    #[serde(default)]
    pub detail: Option<String>,
    /// Bounded error text of a failed plan, as above. Left out when empty,
    /// so a peer that does not know the field never sees it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Most address lines a [`SummaryView`] carries.
pub const MAX_SUMMARY_ADDRESSES: usize = 500;

/// What a plan would do: counts, addresses and names, never values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SummaryView {
    pub create: u32,
    pub update: u32,
    pub replace: u32,
    pub delete: u32,
    /// Resource addresses, one line each; at most [`MAX_SUMMARY_ADDRESSES`].
    pub addresses: Vec<String>,
    /// How many address lines were cut to stay within that limit.
    #[serde(default)]
    pub addresses_omitted: u32,
    /// Names of the variables whose values changed.
    pub variables: Vec<String>,
    /// `none`, `applied` or `uncertain`.
    pub baseline_status: String,
}

/// The wire form of [`crate::scope::TrustScope`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustScopeWire {
    pub project: String,
    #[serde(default)]
    pub baseline: Option<String>,
    pub candidate: String,
    pub diff: String,
    pub schema: String,
    pub policy_version: u32,
    pub files_changed: u32,
    pub lines_added: u32,
    pub lines_removed: u32,
    pub schema_changed: bool,
    /// Sent only by a runner that checks the approval itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_nonce: Option<String>,
}

impl TrustScopeWire {
    /// The scope these fields name.
    pub fn to_scope(&self) -> TrustScope {
        TrustScope {
            project: self.project.clone(),
            baseline: self.baseline.clone(),
            candidate: self.candidate.clone(),
            diff: self.diff.clone(),
            schema: self.schema.clone(),
            policy_version: self.policy_version,
            files_changed: self.files_changed,
            lines_added: self.lines_added,
            lines_removed: self.lines_removed,
            schema_changed: self.schema_changed,
            runner_nonce: self.runner_nonce.clone(),
        }
    }
}

/// The four change counts of a plan.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct CountsWire {
    pub create: u32,
    pub update: u32,
    pub replace: u32,
    pub delete: u32,
}

/// The wire form of [`crate::scope::ApplyScope`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyScopeWire {
    pub project: String,
    pub revision: String,
    pub schema: String,
    pub manifest: String,
    #[serde(default)]
    pub baseline_manifest: Option<String>,
    /// `none`, `applied` or `uncertain`.
    pub baseline_status: String,
    pub plan: String,
    pub destructive: bool,
    pub counts: CountsWire,
    pub addresses: String,
}

impl ApplyScopeWire {
    /// The scope these fields name; `None` for a `baseline_status` that is
    /// not one of the three.
    pub fn to_scope(&self) -> Option<ApplyScope> {
        Some(ApplyScope {
            project: self.project.clone(),
            revision: self.revision.clone(),
            schema: self.schema.clone(),
            manifest: self.manifest.clone(),
            baseline_manifest: self.baseline_manifest.clone(),
            baseline_status: match self.baseline_status.as_str() {
                "none" => BaselineStatus::None,
                "applied" => BaselineStatus::Applied,
                "uncertain" => BaselineStatus::Uncertain,
                _ => return None,
            },
            plan: self.plan.clone(),
            destructive: self.destructive,
            counts: Counts {
                create: self.counts.create,
                update: self.counts.update,
                replace: self.counts.replace,
                delete: self.counts.delete,
            },
            addresses: self.addresses.clone(),
        })
    }
}

/// The wire form of [`crate::scope::RecipeScope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeScopeWire {
    pub recipe: String,
    pub definition: String,
    pub args: String,
    #[serde(default)]
    pub tree: Option<String>,
    pub runner_nonce: String,
}

/// The wire form of [`crate::job::JobScope`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JobScopeWire {
    Trust(TrustScopeWire),
    Apply(ApplyScopeWire),
    Recipe(RecipeScopeWire),
}

/// The approver's signed answer for one approved recipe job, as the daemon
/// kept it and hands it to the runner with the claim. Every field but
/// `nonce` is URL-safe base64 without padding, exactly the bytes the
/// approver's device sent. None of it is secret. The runner trusts none of
/// it: it rebuilds the signed bytes from its own copy of the scope, with
/// `nonce` as their last line, and checks the signature against a device key
/// in its own configuration (`shoephone::runner::approval`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalWire {
    /// The daemon's nonce for the job: the last line of the signed bytes.
    pub nonce: String,
    /// The id of the credential that signed.
    pub credential_id: String,
    /// The authenticator data: relying-party hash, flags and counter.
    pub authenticator_data: String,
    /// The client data JSON: type, challenge and origin.
    pub client_data_json: String,
    /// The ES256 signature over the authenticator data followed by the
    /// SHA-256 of the client data JSON.
    pub signature: String,
}

/// What `POST /api/runner/claim` answers: the scope that was approved and,
/// for a job a device approved whose runner checks the approval (every
/// recipe, and a trust or an apply that said so), the approval itself.
/// Otherwise `approval` is absent, and not written, so the answer is the
/// bytes it always was; a runner from before the field reads the scope and
/// ignores the rest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimReply {
    #[serde(flatten)]
    pub scope: JobScopeWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalWire>,
}

/// Most arguments a recipe display may carry, the longest one in bytes, and
/// the most secret names.
pub const MAX_DISPLAY_ARGS: usize = 64;
pub const MAX_DISPLAY_ARG_BYTES: usize = 4096;
pub const MAX_DISPLAY_SECRETS: usize = 64;

/// What the approver reads for a recipe. `args` is the rendered argument
/// list whose digest is the scope's `args`; the daemon checks that. The
/// description and the secret names are covered only through the
/// definition digest, which the approver cannot recompute, so the daemon
/// holds them to the rules for text a person reads. `source` (a commit id
/// and its subject line) is covered by nothing the approver signs.
///
/// Every argument and every secret name is printable ASCII only (U+0020 to
/// U+007E): no character the approver could fail to see, or read as a
/// space, gets through. The description may hold other letters, but no
/// control, format, blank or non-ASCII space character.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecipeDisplay {
    #[serde(default)]
    pub description: String,
    pub args: Vec<String>,
    /// Names of the secrets the command receives. Never a value.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// For a recipe that runs from a source tree: the commit whose tree
    /// the scope's `tree` digest pins. Present exactly when the scope has a
    /// `tree`; absent, and not written, otherwise, so a recipe with no
    /// source is on the wire what it was before source trees. A daemon
    /// from before this field ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceDisplay>,
}

/// The commit a recipe's source tree was exported from, as the runner's git
/// reported it. Display text: the signed scope holds the digest of the
/// exported tree, and neither of these. `commit` is lowercase hex, 40 or 64
/// characters ([`crate::text::commit_id`]); `subject` is one readable line
/// of at most [`crate::text::MAX_SUBJECT_CHARS`] characters
/// ([`crate::text::subject`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceDisplay {
    pub commit: String,
    #[serde(default)]
    pub subject: String,
}

/// What the approver needs in order to recompute the digests in a scope.
/// The daemon checks them before it accepts the scope.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DisplayWire {
    /// A trust: the diff text whose SHA-256 is the scope's `diff`.
    #[serde(default)]
    pub diff: Option<String>,
    /// A trust whose diff is too large to carry: the approver checks it
    /// outside the app with `verify_command`.
    #[serde(default)]
    pub external: bool,
    #[serde(default)]
    pub verify_command: Option<String>,
    /// An apply: the canonical manifest text.
    #[serde(default)]
    pub manifest: Option<String>,
    /// An apply: the baseline manifest text, if there is a baseline.
    #[serde(default)]
    pub baseline_manifest: Option<String>,
    /// An apply: one `"{action} {address}\n"` line per change.
    #[serde(default)]
    pub address_text: Option<String>,
    /// A trust: the runner's own review warnings, for the approver to read.
    /// They are not part of the signed scope and not in the ledger.
    #[serde(default)]
    pub warnings: Vec<WarningView>,
    /// A trust: how many warnings the runner cut to stay within
    /// [`MAX_WARNINGS`]. Non-zero only with exactly that many present.
    #[serde(default)]
    pub warnings_omitted: u32,
    /// A recipe: what the command is. Absent, and not written, for a trust
    /// or an apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<RecipeDisplay>,
}

/// One reviewer warning as the approver sees it. `kind` is one of
/// [`WARNING_KINDS`]; the daemon checks every field before it shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarningView {
    pub kind: String,
    pub file: String,
    pub line: u32,
    #[serde(default)]
    pub variable: Option<String>,
    #[serde(default)]
    pub into: Option<String>,
}

/// The fixed set of warning kinds a trust display may carry.
pub const WARNING_KINDS: [&str; 8] = [
    "provisioner",
    "external_data",
    "http_data",
    "import",
    "nonsensitive",
    "provider_function",
    "local_file_read",
    "schema_variable_steers",
];

/// What an agent-settable variable can reach, for `schema_variable_steers`.
pub const WARNING_INTOS: [&str; 5] = [
    "secret_selector",
    "file_path",
    "count",
    "for_each",
    "condition",
];

/// The most warnings a trust display may carry.
pub const MAX_WARNINGS: usize = 200;

/// What `POST /api/runner/poll` hands a runner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerJob {
    pub id: u64,
    /// The project, or for a recipe job the recipe's name.
    pub project: String,
    /// `trust`, `apply` or `recipe`. A runner that does not know a kind
    /// refuses the job.
    pub kind: String,
    /// `working` or `approved`.
    pub state: String,
    /// An apply: the agent's manifest text.
    #[serde(default)]
    pub manifest: Option<String>,
    /// A recipe: the agent's parameters text, `name=value` lines. Absent,
    /// and not written, for a trust or an apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<String>,
    pub allow_destroy: bool,
    /// The project's currently trusted candidate, if any.
    #[serde(default)]
    pub trusted: Option<crate::store::TrustRecord>,
}

/// `POST /api/runner/submit`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitBody {
    pub id: u64,
    pub scope: JobScopeWire,
    pub display: DisplayWire,
    /// Set on an apply by a runner that checks the approval itself, so
    /// that the daemon keeps it for the claim. A trust says so with its
    /// scope's `runner_nonce`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub checks_approval: bool,
    /// On a trust with no baseline from such a runner: the digest the
    /// daemon records, which the runner will not build on because it never
    /// checked an approval of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
}

/// `POST /api/runner/refuse`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefuseBody {
    pub id: u64,
    /// `refused` or `plan_failed`.
    pub result: String,
    pub failure: FailureView,
}

/// `POST /api/runner/finish`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinishBody {
    pub id: u64,
    /// `trusted`, `applied`, `apply_failed`, `ran`, `recipe_failed` or
    /// `outcome_unknown`.
    pub result: String,
    #[serde(default)]
    pub failure: Option<FailureView>,
    /// Needed only when the daemon no longer knows the job (it lost it, or
    /// dropped it at a restart), so an `outcome_unknown` can still be
    /// recorded. For a
    /// recipe job, the recipe's name.
    #[serde(default)]
    pub project: Option<String>,
    /// A recipe: required with `ran` (exit status 0), optional with
    /// `recipe_failed` (absent when nothing was started, and never with
    /// fields). Refused with any other result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<RunView>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The forms `webauthn-rs` 0.5's type read, and the one it wrote.
    #[test]
    fn a_credential_id_is_read_in_every_form_it_was_before() {
        let expected = CredentialId(vec![0xfb, 0xff]);
        for text in [
            r#""-_8""#,
            r#""-_8=""#,
            r#""+/8=""#,
            r#""+/8""#,
            "[251, 255]",
        ] {
            let read: CredentialId = serde_json::from_str(text).expect(text);
            assert_eq!(read, expected, "{text}");
        }
        assert!(serde_json::from_str::<CredentialId>(r#""not base64!""#).is_err());
        assert_eq!(serde_json::to_string(&expected).unwrap(), r#""-_8""#);
    }
}
