// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephoned` configuration, one TOML file, read once at startup.
//!
//! Everything here is estate-specific and lives on the failsafe host. The
//! principal table is the only place hosts are named; a request for a host
//! that is not in it is refused before anything else happens.

use crate::host::Duration;
use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use ssh_key::{Algorithm, PublicKey};

use crate::grant::Policy;
use crate::notify::{ApnsConfig, NotifyConfig};

// The Worker's test harness writes one back out as TOML.
#[cfg_attr(feature = "test-hooks", derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address the daemon listens on. Plain HTTP: put a TLS-terminating
    /// reverse proxy in front of it, because WebAuthn only works from a
    /// secure context and `rp_origin` below must match what the phone sees.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Root-only directory for enrolled devices, the enrollment code, and
    /// the ledger.
    pub state_dir: PathBuf,
    /// The user CA private key, unencrypted, root-only. Created by
    /// `shoephoned init-ca`.
    pub ca_key: PathBuf,
    /// WebAuthn relying-party id: the hostname the approve page is served
    /// from, without scheme or port.
    pub rp_id: String,
    /// The full origin the phone loads the page from, e.g.
    /// `https://approve.example.internal`.
    pub rp_origin: String,
    /// Shown on the security key's registration prompt.
    #[serde(default = "default_rp_name")]
    pub rp_name: String,
    /// host -> principal. A certificate for `host` carries exactly this
    /// principal, and the host's `AuthorizedPrincipalsFile` lists only it.
    pub principals: BTreeMap<String, String>,
    #[serde(default)]
    pub policy: PolicyConfig,
    /// Content-free push when a request arrives. Without it the person has
    /// to open the page on their own.
    #[serde(default)]
    pub notify: Option<NotifyConfig>,
    /// Accept credentials that an authenticator reports as backup-eligible
    /// (WebAuthn's BE flag), which is what every synced passkey provider
    /// sets. Off by default: a synced credential also exists on the machine
    /// the agent runs on, which is exactly what the approver must not be.
    /// On, it is a stopgap while a device-bound authenticator is on its way.
    #[serde(default)]
    pub allow_synced_credentials: bool,
    /// Push straight to the approver app through APNs. Content-free, like
    /// `[notify]`; the app fetches what is pending on open.
    #[serde(default)]
    pub apns: Option<ApnsConfig>,
    /// A Cloudflare Access service token that fronts the daemon when it is
    /// reached through a tunnel. The daemon never sends it anywhere; it only
    /// folds it into the enrollment QR so the app can present it. Root-only
    /// on disk like everything else here.
    #[serde(default)]
    pub access: Option<AccessConfig>,
    /// Terraform runners that may poll the daemon, by name. Each request a
    /// runner makes is signed with the key listed here.
    #[serde(default)]
    pub runners: BTreeMap<String, RunnerConfig>,
    /// The programs that may ask for things, by name, each with the key it
    /// signs its requests with. With this table, even an empty one, every
    /// route takes only what `access::ROUTES` names for it: a caller's or a
    /// runner's signature, a device's headers or cookie, or nothing for the
    /// page, enrollment and sign-in. Without it, as before, only the
    /// runners' routes ask for anything.
    #[serde(default)]
    pub callers: Option<BTreeMap<String, CallerConfig>>,
    /// Terraform projects, each served by exactly one configured runner.
    #[serde(default)]
    pub projects: BTreeMap<String, ProjectConfig>,
    /// Outside services that may ask the approver to sign a statement (see
    /// `crate::attest`), by name. A request for a service not listed here is
    /// refused before anyone is asked.
    #[serde(default)]
    pub attest: BTreeMap<String, AttestServiceConfig>,
    /// Recipes an agent may ask for, each served by exactly one configured
    /// runner. The definition stays on the runner; the daemon knows only
    /// the name, who serves it, and whether runs of it may overlap. A
    /// request for a recipe not listed here is refused before it is queued.
    #[serde(default)]
    pub recipes: BTreeMap<String, RecipeConfig>,
}

/// Why a configuration text was refused.
#[derive(Debug)]
pub enum Error {
    /// It is not the TOML this expects.
    Parse(ParseError),
    /// It parses and says something the daemon will not do.
    Invalid(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Parse(e) => e.fmt(f),
            Error::Invalid(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

/// What may be said of a configuration that does not parse: the line, and a
/// reason made only of text that cannot come from the file. `toml`'s own
/// `Display` shows the line itself, and a configuration can hold a secret.
#[derive(Debug)]
pub struct ParseError {
    pub line: Option<usize>,
    pub what: String,
}

impl std::error::Error for ParseError {}

impl ParseError {
    /// `error`, from parsing `text`.
    pub fn new(text: &str, error: &toml::de::Error) -> Self {
        let line = error
            .span()
            .and_then(|span| text.get(..span.start))
            .map(|before| 1 + before.matches('\n').count());
        Self {
            line,
            what: reason(error.message()),
        }
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        f.write_str(&self.what)
    }
}

/// What `message`, from `toml` or `serde`, can be trusted to say. A value or
/// a key in it can hold anything, the words and quotes of the message itself
/// included, so none is searched for: what is kept is only what is fixed.
/// The line says which key is meant.
fn reason(message: &str) -> String {
    // serde's kinds, which quote what the file holds and then, after the
    // last ", expected ", say what our own types would take.
    const KINDS: [(&str, &str); 5] = [
        ("invalid type: ", "invalid type"),
        ("invalid value: ", "invalid value"),
        ("invalid length ", "invalid length"),
        ("unknown variant `", "unknown variant"),
        ("unknown field `", "unknown field"),
    ];
    if let Some((_, kind)) = KINDS.iter().find(|(start, _)| message.starts_with(start)) {
        let none_to_expect = message.ends_with(", there are no variants")
            || message.ends_with(", there are no fields");
        return match message.rsplit_once(", expected ") {
            Some((_, expected)) if !none_to_expect => format!("{kind}, expected {expected}"),
            _ => (*kind).to_owned(),
        };
    }
    // Our own field's name.
    let name = message
        .strip_prefix("missing field `")
        .and_then(|rest| rest.strip_suffix('`'));
    if name.is_some_and(|name| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }) {
        return message.to_owned();
    }
    for kind in ["duplicate key", "duplicate field"] {
        if message.starts_with(kind) {
            return kind.to_owned();
        }
    }
    // A syntax error of `toml_parser`: a fixed description, then perhaps what
    // it expected, which is fixed too (its `Expected` holds `&'static str`).
    let description = message
        .split_once(", expected ")
        .map_or(message, |(description, _)| description);
    if FIXED.contains(&description) {
        return message.to_owned();
    }
    "not valid TOML".to_owned()
}

/// Every description `toml_parser` 1.1 writes, and the fixed messages of
/// `toml` 1.1, `toml_datetime` 1.1 and the standard library that a
/// configuration can draw. One a
/// later release words otherwise is reported as "not valid TOML".
const FIXED: [&str; 91] = [
    "`_` may only go between digits",
    "cannot recurse further; max recursion depth met",
    "carriage return must be followed by newline",
    "extra `=`",
    "extra assignment between key-value pairs",
    "extra comma in array",
    "extra comma in inline table",
    "integers with a radix cannot be signed",
    "invalid basic string",
    "invalid binary number",
    "invalid boolean",
    "invalid comment character",
    "invalid date-time",
    "invalid exponent",
    "invalid float",
    "invalid fraction",
    "invalid hexadecimal number",
    "invalid inline table element",
    "invalid integer number",
    "invalid key",
    "invalid key-value pair",
    "invalid literal string",
    "invalid mantissa",
    "invalid multi-line basic string",
    "invalid multi-line literal string",
    "invalid octal number",
    "invalid string",
    "invalid table",
    "invalid unquoted key",
    "invalid value",
    "key with no value",
    "keys cannot be multi-line basic strings",
    "keys cannot be multi-line literal strings",
    "missing array opening",
    "missing assignment between key-value pairs",
    "missing comma between array elements",
    "missing comma between key-value pairs",
    "missing comment start",
    "missing escaped value",
    "missing inline table opening",
    "missing key for inline table element",
    "missing opening quote",
    "missing table open",
    "missing value for key",
    "missing value",
    "radix must be lowercase",
    "redundant integer number prefix",
    "redundant numeric sign",
    "string values must be quoted",
    "too few unicode value digits",
    "unclosed array table",
    "unclosed array",
    "unclosed inline table",
    "unclosed table",
    "unexpected `=` in array",
    "unexpected content between comment and newline",
    "unexpected content",
    "unexpected key or value",
    "unexpected leading zero",
    "unexpected sign",
    "unquoted keys cannot be empty",
    "integer number overflowed",
    "floating-point number overflowed",
    "wanted string or table",
    "wanted exactly 1 element, found 0 elements",
    "wanted exactly 1 element, more than 1 element",
    "expected empty array",
    "expected empty table",
    "invalid socket address syntax",
    "invalid datetime",
    "cannot extend value of type array with a dotted key",
    "cannot extend value of type boolean with a dotted key",
    "cannot extend value of type datetime with a dotted key",
    "cannot extend value of type float with a dotted key",
    "cannot extend value of type inline table with a dotted key",
    "cannot extend value of type integer with a dotted key",
    "cannot extend value of type string with a dotted key",
    "cannot extend value of type table with a dotted key",
    "expected table, found array",
    "expected table, found boolean",
    "expected table, found datetime",
    "expected table, found float",
    "expected table, found integer",
    "expected table, found string",
    "expected table, found table",
    "expected table with exactly 1 entry, found empty table",
    "invalid date",
    "invalid time",
    "invalid offset",
    "recursion limit",
    "could not allocate for string",
];

/// One recipe, as the daemon knows it.
#[cfg_attr(feature = "test-hooks", derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeConfig {
    /// Name of an entry in `[runners]`.
    pub runner: String,
    /// Whether a second run may be approved while one is still running.
    /// Off by default. The runner's own definition has the same flag; the
    /// daemon's copy is what its admission rules use.
    #[serde(default)]
    pub parallel: bool,
}

/// One service that may file attest requests.
#[cfg_attr(feature = "test-hooks", derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestServiceConfig {
    /// One line the approver reads above the statement, such as
    /// "Message board admin action".
    pub description: String,
}

/// One runner's identity.
#[cfg_attr(feature = "test-hooks", derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerConfig {
    /// `ssh-ed25519 AAAA...`, the public half of the runner's signing key.
    pub public_key: String,
}

/// One caller's identity.
#[cfg_attr(feature = "test-hooks", derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerConfig {
    /// `ssh-ed25519 AAAA...`, the public half of the caller's signing key.
    pub public_key: String,
}

/// One Terraform project.
#[cfg_attr(feature = "test-hooks", derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// Name of an entry in `[runners]`.
    pub runner: String,
}

/// The two headers Cloudflare Access expects from a service token:
/// `CF-Access-Client-Id` and `CF-Access-Client-Secret`.
#[cfg_attr(feature = "test-hooks", derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessConfig {
    pub client_id: String,
    /// The secret inline, or in a root-only file so the config itself can
    /// be kept in a repository. Exactly one of the two.
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub client_secret_file: Option<PathBuf>,
}

/// Overrides for [`Policy`], in minutes. Anything omitted keeps the default.
#[cfg_attr(feature = "test-hooks", derive(serde::Serialize))]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub default_window_minutes: Option<u64>,
    pub max_window_minutes: Option<u64>,
    pub cert_ttl_minutes: Option<u64>,
    pub pending_ttl_minutes: Option<u64>,
    /// `max_requests_per_hour` is its name from before the period could be set.
    #[serde(alias = "max_requests_per_hour")]
    pub max_requests: Option<usize>,
    pub rate_window_minutes: Option<u64>,
    pub base_cooldown_minutes: Option<u64>,
    pub max_cooldown_minutes: Option<u64>,
    pub plan_timeout_minutes: Option<u64>,
    pub approval_ttl_minutes: Option<u64>,
    pub max_plan_age_minutes: Option<u64>,
    pub claim_ttl_minutes: Option<u64>,
    pub max_running_recipes: Option<usize>,
}

fn default_listen() -> String {
    "127.0.0.1:7391".to_owned()
}

fn default_rp_name() -> String {
    "shoephone".to_owned()
}

impl Config {
    /// The configuration in `text`, checked.
    pub fn from_toml(text: &str) -> Result<Self, Error> {
        let config: Config =
            toml::from_str(text).map_err(|e| Error::Parse(ParseError::new(text, &e)))?;
        config.validate().map_err(Error::Invalid)?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if self.principals.is_empty() {
            return Err("principals table is empty; the daemon would sign for no host".into());
        }
        for (host, principal) in &self.principals {
            for (what, value) in [("host", host), ("principal", principal)] {
                if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    return Err(format!("{what} {value:?} contains whitespace or is empty"));
                }
            }
        }
        // A certificate for a host carries exactly that host's principal
        // (see `AGENTS.md`'s per-host principals decision), and sshd's
        // `AuthorizedPrincipalsFile` on each host lists only its own. Two
        // hosts sharing a principal would make a certificate issued for one
        // of them valid on the other too, which is exactly the estate-wide
        // principal design this repo rejected.
        let mut first_host_for: BTreeMap<&str, &str> = BTreeMap::new();
        for (host, principal) in &self.principals {
            if let Some(other_host) = first_host_for.get(principal.as_str()) {
                return Err(format!(
                    "principal {principal:?} is shared by hosts {other_host:?} and {host:?}; \
                     one host per principal"
                ));
            }
            first_host_for.insert(principal.as_str(), host.as_str());
        }
        if self.rp_id.contains('/') || self.rp_id.contains(':') {
            return Err(format!("rp_id {:?} must be a bare hostname", self.rp_id));
        }
        if !self.rp_origin.starts_with("https://")
            && !self.rp_origin.starts_with("http://localhost")
        {
            return Err(format!(
                "rp_origin {:?} must be https (WebAuthn requires a secure context)",
                self.rp_origin
            ));
        }
        // Counted over no time at all, no number of requests is too many.
        if self.policy.rate_window_minutes == Some(0) {
            return Err("[policy] rate_window_minutes must be at least 1".into());
        }
        if self.policy.max_running_recipes == Some(0) {
            return Err("[policy] max_running_recipes must be at least 1".into());
        }
        if let Some(a) = &self.access
            && a.client_secret.is_some() == a.client_secret_file.is_some()
        {
            return Err(
                "[access] needs exactly one of client_secret and client_secret_file".into(),
            );
        }
        for (name, project) in &self.projects {
            if !self.runners.contains_key(&project.runner) {
                return Err(format!(
                    "project {name:?} names unknown runner {:?}",
                    project.runner
                ));
            }
        }
        for (name, recipe) in &self.recipes {
            if !crate::scope::slug(name) {
                return Err(format!(
                    "recipe {name:?} must be 1 to 64 of A-Z a-z 0-9 . _ -"
                ));
            }
            if !self.runners.contains_key(&recipe.runner) {
                return Err(format!(
                    "recipe {name:?} names unknown runner {:?}",
                    recipe.runner
                ));
            }
            // Ledger lines carry one name field for both, and the runner
            // refuses the same clash in its own configuration.
            if self.projects.contains_key(name) {
                return Err(format!(
                    "recipe {name:?} has the same name as a project; rename one"
                ));
            }
        }
        for (name, service) in &self.attest {
            if !crate::scope::slug(name) {
                return Err(format!(
                    "attest service {name:?} must be 1 to 64 of A-Z a-z 0-9 . _ -"
                ));
            }
            if !crate::scope::clean(&service.description) || service.description.len() > 200 {
                return Err(format!(
                    "attest service {name:?}: description must be one line of at most 200 bytes"
                ));
            }
        }
        self.runner_keys()?;
        self.caller_keys()?;
        let policy = self.policy();
        if policy.cert_ttl > policy.max_window || policy.default_window > policy.max_window {
            return Err("policy: cert_ttl and default_window must not exceed max_window".into());
        }
        Ok(())
    }

    /// The runners' public keys, parsed. Each must be an ed25519 key and
    /// each runner name must be non-empty without whitespace.
    pub fn runner_keys(&self) -> Result<BTreeMap<String, PublicKey>, String> {
        let mut keys = BTreeMap::new();
        for (name, runner) in &self.runners {
            if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(format!(
                    "runner name {name:?} contains whitespace or is empty"
                ));
            }
            let key = PublicKey::from_openssh(runner.public_key.trim())
                .map_err(|e| format!("runner {name:?} public_key: {e}"))?;
            if key.algorithm() != Algorithm::Ed25519 {
                return Err(format!("runner {name:?} public_key must be ssh-ed25519"));
            }
            keys.insert(name.clone(), key);
        }
        Ok(keys)
    }

    /// The callers' public keys, parsed, or `None` with no `[callers]`
    /// table. Each must be an ed25519 key that no other caller and no runner
    /// has, and each name a slug.
    pub fn caller_keys(&self) -> Result<Option<BTreeMap<String, PublicKey>>, String> {
        let Some(callers) = &self.callers else {
            return Ok(None);
        };
        let runners = self.runner_keys()?;
        let mut keys: BTreeMap<String, PublicKey> = BTreeMap::new();
        for (name, caller) in callers {
            if !crate::scope::slug(name) {
                return Err(format!(
                    "caller {name:?} must be 1 to 64 of A-Z a-z 0-9 . _ -"
                ));
            }
            let key = PublicKey::from_openssh(caller.public_key.trim())
                .map_err(|e| format!("caller {name:?} public_key: {e}"))?;
            if key.algorithm() != Algorithm::Ed25519 {
                return Err(format!("caller {name:?} public_key must be ssh-ed25519"));
            }
            // By the key itself: the comment beside it names nothing.
            let same = |other: &PublicKey| other.key_data() == key.key_data();
            if let Some((other, _)) = keys.iter().find(|(_, k)| same(k)) {
                return Err(format!(
                    "callers {other:?} and {name:?} have the same public_key; one key per caller"
                ));
            }
            if let Some((runner, _)) = runners.iter().find(|(_, k)| same(k)) {
                return Err(format!(
                    "caller {name:?} has the public_key of runner {runner:?}; a key is one or the other"
                ));
            }
            keys.insert(name.clone(), key);
        }
        Ok(Some(keys))
    }

    /// The configured recipes in the form [`crate::job::Jobs::set_recipes`]
    /// takes.
    pub fn recipe_infos(&self) -> BTreeMap<String, crate::job::RecipeInfo> {
        self.recipes
            .iter()
            .map(|(name, r)| {
                (
                    name.clone(),
                    crate::job::RecipeInfo {
                        runner: r.runner.clone(),
                        parallel: r.parallel,
                    },
                )
            })
            .collect()
    }

    /// The names of the configured attest services.
    pub fn attest_services(&self) -> std::collections::BTreeSet<String> {
        self.attest.keys().cloned().collect()
    }

    pub fn policy(&self) -> Policy {
        let d = Policy::default();
        let mins = |m: Option<u64>, fallback: Duration| {
            m.map(|m| Duration::from_secs(m * 60)).unwrap_or(fallback)
        };
        let p = &self.policy;
        Policy {
            default_window: mins(p.default_window_minutes, d.default_window),
            max_window: mins(p.max_window_minutes, d.max_window),
            cert_ttl: mins(p.cert_ttl_minutes, d.cert_ttl),
            pending_ttl: mins(p.pending_ttl_minutes, d.pending_ttl),
            max_requests: p.max_requests.unwrap_or(d.max_requests),
            rate_window: mins(p.rate_window_minutes, d.rate_window),
            base_cooldown: mins(p.base_cooldown_minutes, d.base_cooldown),
            max_cooldown: mins(p.max_cooldown_minutes, d.max_cooldown),
            plan_timeout: mins(p.plan_timeout_minutes, d.plan_timeout),
            approval_ttl: mins(p.approval_ttl_minutes, d.approval_ttl),
            max_plan_age: mins(p.max_plan_age_minutes, d.max_plan_age),
            claim_ttl: mins(p.claim_ttl_minutes, d.claim_ttl),
            max_running_recipes: p.max_running_recipes.unwrap_or(d.max_running_recipes),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rate_cap_and_its_period_can_be_set_and_the_period_is_not_zero() {
        let policy = |more: &str| {
            let text = format!("{MINIMAL}\n[policy]\n{more}\n");
            let c: Config = toml::from_str(&text).map_err(|e| e.to_string())?;
            c.validate()?;
            let p = c.policy();
            Ok::<_, String>((p.max_requests, p.rate_window.as_secs() / 60))
        };
        assert_eq!(policy(""), Ok((6, 60)));
        assert_eq!(policy("rate_window_minutes = 30"), Ok((6, 30)));
        assert_eq!(
            policy("max_requests = 4\nrate_window_minutes = 10"),
            Ok((4, 10))
        );
        assert_eq!(policy("max_requests_per_hour = 3"), Ok((3, 60)), "old name");
        assert!(policy("rate_window_minutes = 0").is_err());
        assert!(policy("max_requests = 4\nmax_requests_per_hour = 3").is_err());
    }

    const MINIMAL: &str = r#"
state_dir = "/var/lib/shoephone"
ca_key = "/var/lib/shoephone/user_ca"
rp_id = "approve.example.internal"
rp_origin = "https://approve.example.internal"

[principals]
web01 = "agent-admin:web01"
"#;

    #[test]
    fn a_config_parses_from_text() {
        let c = Config::from_toml(MINIMAL).unwrap();
        assert_eq!(c.principals["web01"], "agent-admin:web01");
        assert!(matches!(
            Config::from_toml("surprise = 1"),
            Err(Error::Parse(_))
        ));
        let bad = MINIMAL.replace("https://", "http://");
        let err = Config::from_toml(&bad).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{err}");
        assert!(err.to_string().contains("https"), "{err}");
    }

    #[test]
    fn minimal_config_parses_with_defaults() {
        let c: Config = toml::from_str(MINIMAL).unwrap();
        c.validate().unwrap();
        assert_eq!(c.listen, "127.0.0.1:7391");
        assert_eq!(c.policy(), Policy::default());
    }

    #[test]
    fn overrides_and_validation() {
        let text =
            format!("{MINIMAL}\n[policy]\nmax_window_minutes = 120\ncert_ttl_minutes = 10\n");
        let c: Config = toml::from_str(&text).unwrap();
        c.validate().unwrap();
        assert_eq!(c.policy().max_window, Duration::from_secs(7200));
        assert_eq!(c.policy().cert_ttl, Duration::from_secs(600));

        let text = format!("{MINIMAL}\n[policy]\nclaim_ttl_minutes = 240\n");
        let c: Config = toml::from_str(&text).unwrap();
        assert_eq!(c.policy().claim_ttl, Duration::from_secs(4 * 3600));

        assert_eq!(c.policy().max_running_recipes, 4, "the default");
        let text = format!("{MINIMAL}\n[policy]\nmax_running_recipes = 2\n");
        let c: Config = toml::from_str(&text).unwrap();
        c.validate().unwrap();
        assert_eq!(c.policy().max_running_recipes, 2);
        let text = format!("{MINIMAL}\n[policy]\nmax_running_recipes = 0\n");
        let c: Config = toml::from_str(&text).unwrap();
        assert!(c.validate().unwrap_err().contains("max_running_recipes"));

        let bad = MINIMAL.replace("https://", "http://");
        let c: Config = toml::from_str(&bad).unwrap();
        assert!(c.validate().unwrap_err().contains("https"));

        let bad = MINIMAL.replace("agent-admin:web01", "agent admin");
        let c: Config = toml::from_str(&bad).unwrap();
        assert!(c.validate().unwrap_err().contains("whitespace"));

        assert!(toml::from_str::<Config>(&format!("{MINIMAL}\nsurprise = 1\n")).is_err());
    }

    #[test]
    fn two_hosts_cannot_share_a_principal() {
        let text = MINIMAL.replace(
            "web01 = \"agent-admin:web01\"",
            "web01 = \"agent-admin:web01\"\ncode = \"agent-admin:web01\"",
        );
        let c: Config = toml::from_str(&text).unwrap();
        let err = c.validate().unwrap_err();
        assert_eq!(
            err,
            "principal \"agent-admin:web01\" is shared by hosts \"code\" and \"web01\"; \
             one host per principal"
        );
    }

    #[test]
    fn config_refuses_project_with_unknown_runner() {
        let key = ssh_key::PrivateKey::random(
            &mut ssh_key::rand_core::OsRng,
            ssh_key::Algorithm::Ed25519,
        )
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap();
        let ok = format!(
            "{MINIMAL}\n[runners.r1]\npublic_key = \"{key}\"\n\n[projects.net]\nrunner = \"r1\"\n"
        );
        let c: Config = toml::from_str(&ok).unwrap();
        c.validate().unwrap();
        assert_eq!(c.runner_keys().unwrap().len(), 1);

        let bad = ok.replace("runner = \"r1\"", "runner = \"r2\"");
        let c: Config = toml::from_str(&bad).unwrap();
        let err = c.validate().unwrap_err();
        assert!(err.contains("unknown runner"), "{err}");

        let bad_key = ok.replace(&key, "ssh-ed25519 notbase64");
        let c: Config = toml::from_str(&bad_key).unwrap();
        assert!(c.validate().unwrap_err().contains("public_key"));

        let extra = format!("{ok}\nsurprise = 1\n");
        assert!(toml::from_str::<Config>(&extra).is_err());
        let extra = ok.replace("runner = \"r1\"", "runner = \"r1\"\nsurprise = 1");
        assert!(toml::from_str::<Config>(&extra).is_err());
    }

    #[test]
    fn recipes_are_checked_like_projects() {
        let key = ssh_key::PrivateKey::random(
            &mut ssh_key::rand_core::OsRng,
            ssh_key::Algorithm::Ed25519,
        )
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap();
        let base = format!("{MINIMAL}\n[runners.r1]\npublic_key = \"{key}\"\n");
        let c: Config = toml::from_str(&base).unwrap();
        c.validate().unwrap();
        assert!(c.recipes.is_empty(), "no table, no recipes");
        assert!(c.recipe_infos().is_empty());

        let ok = format!(
            "{base}\n[recipes.dns-record-delete]\nrunner = \"r1\"\n\n\
             [recipes.backup-snapshot]\nrunner = \"r1\"\nparallel = true\n"
        );
        let c: Config = toml::from_str(&ok).unwrap();
        c.validate().unwrap();
        let infos = c.recipe_infos();
        assert_eq!(infos["dns-record-delete"].runner, "r1");
        assert!(!infos["dns-record-delete"].parallel, "off by default");
        assert!(infos["backup-snapshot"].parallel);

        let bad = ok.replace("runner = \"r1\"\nparallel", "runner = \"r2\"\nparallel");
        let c: Config = toml::from_str(&bad).unwrap();
        let err = c.validate().unwrap_err();
        assert!(err.contains("unknown runner"), "{err}");

        let bad = format!("{base}\n[recipes.\"a b\"]\nrunner = \"r1\"\n");
        let c: Config = toml::from_str(&bad).unwrap();
        let err = c.validate().unwrap_err();
        assert!(err.contains("recipe \"a b\""), "{err}");

        let clash =
            format!("{base}\n[projects.net]\nrunner = \"r1\"\n\n[recipes.net]\nrunner = \"r1\"\n");
        let c: Config = toml::from_str(&clash).unwrap();
        let err = c.validate().unwrap_err();
        assert!(err.contains("same name as a project"), "{err}");

        let extra = format!("{ok}surprise = 1\n");
        assert!(toml::from_str::<Config>(&extra).is_err());
    }

    #[test]
    fn attest_services_are_checked() {
        let ok = format!("{MINIMAL}\n[attest.board]\ndescription = \"Board admin action\"\n");
        let c: Config = toml::from_str(&ok).unwrap();
        c.validate().unwrap();
        assert!(c.attest_services().contains("board"));

        let bad = format!("{MINIMAL}\n[attest.\"a b\"]\ndescription = \"x\"\n");
        let c: Config = toml::from_str(&bad).unwrap();
        assert!(c.validate().unwrap_err().contains("attest service"));

        let bad = format!("{MINIMAL}\n[attest.board]\ndescription = \"\"\n");
        let c: Config = toml::from_str(&bad).unwrap();
        assert!(c.validate().unwrap_err().contains("description"));

        let extra = format!("{ok}surprise = 1\n");
        assert!(toml::from_str::<Config>(&extra).is_err());
    }
}
