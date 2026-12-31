// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The runner's config file.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::runner::approval::Approvers;
use crate::runner::recipe::Recipe;

fn default_log_days() -> u32 {
    30
}

fn default_terraform_timeout_minutes() -> u32 {
    60
}

fn default_schema_file() -> String {
    "shoephone-schema.toml".to_string()
}

fn default_recipe_timeout_minutes() -> u32 {
    10
}

fn default_approval_max_age_minutes() -> u32 {
    15
}

fn default_fetch_timeout_seconds() -> u32 {
    60
}

fn default_git() -> PathBuf {
    PathBuf::from("/usr/bin/git")
}

fn default_poll_seconds() -> u32 {
    2
}

fn default_max_running_recipes() -> u32 {
    4
}

/// Where a value comes from: written in the config, or resolved at run time
/// by `secret_command`. This holds config values and secret *references*,
/// never a resolved secret; resolved values live elsewhere (Task 15).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Value(String),
    Secret(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// Path of the Terraform root module inside the project's tree.
    pub path: String,
    pub terraform_version: String,
    #[serde(default)]
    pub backend_config: BTreeMap<String, Source>,
    #[serde(default)]
    pub env: BTreeMap<String, Source>,
    /// Runner-supplied variables. These must not overlap the project's
    /// schema; that is checked at trust time, once a schema exists.
    #[serde(default)]
    pub variables: BTreeMap<String, Source>,
    #[serde(default = "default_schema_file")]
    pub schema_file: String,
}

/// One declared parameter of a recipe. The types and constraints are the
/// Terraform schema's (`src/runner/schema.rs`), without lists: a parameter
/// fills exactly one argument.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamConfig {
    /// `string`, `number` or `bool`.
    #[serde(rename = "type")]
    pub ty: String,
    /// For a string: a pattern the whole value must match.
    pub pattern: Option<String>,
    /// For a string: the allowed values. Exactly one of `pattern` and
    /// `one_of` is required.
    pub one_of: Option<Vec<String>>,
    pub max_len: Option<usize>,
    pub min: Option<toml::Value>,
    pub max: Option<toml::Value>,
    pub integer: Option<bool>,
    /// Let a value start with `-`. Off by default, so a value cannot be
    /// read as an option by the recipe's program.
    #[serde(default)]
    pub allow_leading_dash: bool,
}

/// One declared result field: the pattern a returned value must match.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultConfig {
    pub pattern: String,
}

/// Where a recipe's source tree comes from: the head of one branch of one
/// git remote, fetched when a request is prepared (see
/// `crate::runner::exec::fetch_source`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeSourceConfig {
    pub remote: String,
    pub branch: String,
    /// How long the fetch of the branch head may take, in seconds, before
    /// it is killed and the request refused. The runner's loop does nothing
    /// else while it fetches, so the most allowed is what keeps one fetch
    /// and export within five minutes in all. Default 60; 1 to 220.
    #[serde(default = "default_fetch_timeout_seconds")]
    pub fetch_timeout_seconds: u32,
}

/// One `[recipes.<name>]` table: a command the runner may run by name.
/// [`crate::runner::recipe::Recipe::new`] checks it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeConfig {
    /// Shown to the approver.
    pub description: String,
    /// Absolute path of the executable.
    pub program: String,
    /// The argument list. An element is either literal text or exactly
    /// `{name}`, which one parameter's value replaces whole.
    #[serde(default)]
    pub args: Vec<String>,
    /// The unprivileged user the command runs as.
    pub user: String,
    #[serde(default = "default_recipe_timeout_minutes")]
    pub timeout_minutes: u32,
    /// Whether two runs of this recipe may overlap.
    #[serde(default)]
    pub parallel: bool,
    #[serde(default)]
    pub params: BTreeMap<String, ParamConfig>,
    #[serde(default)]
    pub env: BTreeMap<String, Source>,
    #[serde(default)]
    pub result: BTreeMap<String, ResultConfig>,
    pub source: Option<RecipeSourceConfig>,
}

/// The `[approval]` table: what an approver's signature must say besides
/// the scope. Both values are the daemon's own (`rp_id` and `rp_origin` in
/// its configuration), copied here by the operator; the runner never asks
/// the daemon for them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalConfig {
    /// The WebAuthn relying-party id the devices are enrolled for.
    pub rp_id: String,
    /// The origins an approval may be made at, each exactly as the
    /// approver's browser or app reports it: a scheme and a host, no
    /// trailing slash.
    pub origins: Vec<String>,
    /// Accept a credential whose backup flags say it may be synced between
    /// devices. Off by default, as it is in the daemon.
    #[serde(default)]
    pub allow_synced_credentials: bool,
    /// How long after the runner submitted a scope an approval of it is
    /// still acted on. The runner measures this itself, from the submit to
    /// the claim's answer, on its own monotonic clock and its wall clock,
    /// either one refusing; a wall clock that reads earlier than it did at
    /// the submit refuses too. It does not depend on the daemon's timeouts.
    /// Default 15; 0 is refused.
    #[serde(default = "default_approval_max_age_minutes")]
    pub max_age_minutes: u32,
    /// Whether a trust or an apply also needs a signature this runner can
    /// check for itself. Off by default.
    #[serde(default)]
    pub terraform: TerraformCheck,
}

/// `[approval] terraform`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TerraformCheck {
    /// The daemon's word that a trust or an apply was approved is taken.
    #[default]
    Off,
    /// Nothing is trusted and nothing applied without an approval from a
    /// device in `[approvers]`, checked here.
    Required,
}

/// One `[approvers.<handle>]` table: a device whose approval of a recipe
/// this runner accepts. `shoephoned devices --export-keys` prints these.
/// Neither value is secret.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverConfig {
    /// The WebAuthn credential id, URL-safe base64 without padding.
    pub credential_id: String,
    /// The device's ES256 public key: the uncompressed P-256 point,
    /// URL-safe base64 without padding.
    pub public_key: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerConfig {
    pub name: String,
    pub daemon: String,
    pub key: PathBuf,
    pub state_dir: PathBuf,
    pub log_dir: PathBuf,
    #[serde(default = "default_log_days")]
    pub log_days: u32,
    pub terraform: PathBuf,
    pub plugin_dir: PathBuf,
    pub bwrap: PathBuf,
    /// The git program, absolute. Started only to fetch the source of a
    /// recipe that has one, as `review_user`. Default `/usr/bin/git`.
    #[serde(default = "default_git")]
    pub git: PathBuf,
    pub review_user: String,
    pub terraform_user: String,
    /// Run with each reference appended as its last argument; the resolved
    /// value is its stdout, trimmed.
    pub secret_command: Vec<String>,
    /// Names of runner environment variables passed through to
    /// `secret_command`. It otherwise gets only `PATH=/usr/bin:/bin`.
    #[serde(default)]
    pub secret_env: Vec<String>,
    /// How long one Terraform command may run before its process tree is
    /// killed (`terraform_timeout`).
    #[serde(default = "default_terraform_timeout_minutes")]
    pub terraform_timeout_minutes: u32,
    /// How many approved recipes this runner runs at once, whatever the
    /// daemon hands it. An approval over the limit is left unclaimed until
    /// a running recipe ends. The runner's own limit: it matches the
    /// default of the daemon's `[policy] max_running_recipes` and does not
    /// depend on it. Default 4; 0 is refused. Read only when a recipe is
    /// claimed.
    #[serde(default = "default_max_running_recipes")]
    pub max_running_recipes: u32,
    /// How often the daemon is polled while all is well, 1 to 30. Default 2.
    /// It is the longest an approval waits to be noticed; a longer one asks
    /// less of a daemon that pays for each request.
    #[serde(default = "default_poll_seconds")]
    pub poll_seconds: u32,
    #[serde(default)]
    pub projects: BTreeMap<String, ProjectConfig>,
    /// The commands this runner may run by name. With none, the runner
    /// behaves as it did before recipes existed.
    #[serde(default)]
    pub recipes: BTreeMap<String, RecipeConfig>,
    /// What an approval of a recipe must say. Needed once any approver is
    /// listed.
    #[serde(default)]
    pub approval: Option<ApprovalConfig>,
    /// The devices whose approval of a recipe this runner accepts. With
    /// none, every recipe is refused; a trust or an apply needs none.
    #[serde(default)]
    pub approvers: BTreeMap<String, ApproverConfig>,
}

/// True for `^[A-Za-z0-9._-]{1,64}$`.
pub(super) fn valid_project_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A relative path with no `..` and no root or prefix.
fn relative_and_contained(path: &str) -> bool {
    !path.is_empty()
        && Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// Like `relative_and_contained`, and the last component names a file or
/// directory, so `.` and `./` are refused.
fn names_a_child(path: &str) -> bool {
    relative_and_contained(path)
        && matches!(
            Path::new(path).components().next_back(),
            Some(Component::Normal(_))
        )
}

/// The runner acts on what the daemon answers, so the channel must be
/// authenticated: `https://`, or plain `http://` only to a loopback host
/// (`127.0.0.1`, `::1`, `localhost`), which never leaves the machine.
pub fn check_daemon_url(url: &str) -> Result<(), String> {
    let refuse = || {
        Err(format!(
            "daemon {url:?} must be an https:// URL (plain http:// only to 127.0.0.1, ::1 or localhost)"
        ))
    };
    let (scheme, rest) = match url.split_once("://") {
        Some(parts) => parts,
        None => return refuse(),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return refuse();
    }
    match scheme {
        "https" => Ok(()),
        "http" => {
            let host = if let Some(v6) = authority.strip_prefix('[') {
                match v6.split_once(']') {
                    Some((host, port)) if port.is_empty() || port.starts_with(':') => host,
                    _ => return refuse(),
                }
            } else {
                match authority.split_once(':') {
                    Some((host, _port)) => host,
                    None => authority,
                }
            };
            if matches!(host, "127.0.0.1" | "::1" | "localhost") {
                Ok(())
            } else {
                refuse()
            }
        }
        _ => refuse(),
    }
}

impl RunnerConfig {
    /// Whether a trust or an apply needs a signature this runner checks.
    pub fn checks_terraform(&self) -> bool {
        self.approval
            .as_ref()
            .is_some_and(|a| a.terraform == TerraformCheck::Required)
    }

    /// Read and validate the config. This checks only what the file itself
    /// contains. The overlap between a project's `variables` and its schema
    /// is checked at trust time, because no schema exists until then.
    pub fn from_file(path: &Path) -> Result<RunnerConfig, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let cfg: RunnerConfig =
            toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), String> {
        check_daemon_url(&self.daemon)?;
        if self.secret_command.is_empty() || self.secret_command[0].is_empty() {
            return Err("secret_command must not be empty".to_string());
        }
        if self.terraform_timeout_minutes == 0 {
            return Err("terraform_timeout_minutes must be at least 1".to_string());
        }
        // Never looked up on a search path: the program that is started is
        // the one named here.
        let git = self.git.to_str().unwrap_or("");
        if !git.starts_with('/') || git.split('/').skip(1).any(|s| matches!(s, "" | "." | "..")) {
            return Err(format!(
                "git {:?} must be an absolute path with no empty, '.' or '..' segment",
                self.git
            ));
        }
        if !(1..=30).contains(&self.poll_seconds) {
            return Err("poll_seconds must be from 1 to 30".to_string());
        }
        if self.max_running_recipes == 0 {
            return Err("max_running_recipes must be at least 1".to_string());
        }
        for (name, p) in &self.projects {
            if !valid_project_name(name) {
                return Err(format!(
                    "project name {name:?} must match ^[A-Za-z0-9._-]{{1,64}}$"
                ));
            }
            if !relative_and_contained(&p.path) {
                return Err(format!(
                    "project {name}: path {:?} must be relative with no '..'",
                    p.path
                ));
            }
            if !names_a_child(&p.schema_file) {
                return Err(format!(
                    "project {name}: schema_file {:?} must be relative with no '..'",
                    p.schema_file
                ));
            }
        }
        for (name, r) in &self.recipes {
            Recipe::new(name, r)?;
            // A recipe's log directory is named after it, as a project's is.
            if self.projects.contains_key(name) {
                return Err(format!(
                    "recipe {name}: a project has the same name; give the recipe another"
                ));
            }
        }
        for handle in self.approvers.keys() {
            if !valid_project_name(handle) {
                return Err(format!(
                    "approver name {handle:?} must match ^[A-Za-z0-9._-]{{1,64}}$"
                ));
            }
        }
        let approvers = Approvers::from_config(self.approval.as_ref(), &self.approvers)?;
        if self.checks_terraform() && approvers.is_empty() {
            return Err(
                "approval: terraform = \"required\" needs at least one [approvers] table, \
                 as `shoephoned devices --export-keys` prints them"
                    .to_string(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shipped example as it was before recipes: Terraform only. The
    /// shipped file itself, recipes included, is loaded by
    /// `tests/runner_check_config.rs`, which also holds the two in step.
    const EXAMPLE: &str = include_str!("../../tests/fixtures/runner-terraform-only.toml");

    fn parse(text: &str) -> Result<RunnerConfig, String> {
        let cfg: RunnerConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn config_parses_example() {
        let dir = std::env::temp_dir().join(format!("sp-runner-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("r.toml");
        std::fs::write(&file, EXAMPLE).unwrap();
        let cfg = RunnerConfig::from_file(&file).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(cfg.name, "runner-1");
        assert_eq!(cfg.log_days, 30);
        assert_eq!(cfg.terraform_timeout_minutes, 60);
        assert_eq!(cfg.secret_command.len(), 2);
        let p = &cfg.projects["example"];
        assert_eq!(p.schema_file, "shoephone-schema.toml");
        assert_eq!(
            p.variables["api_key"],
            Source::Secret("vault/item/api-key".to_string())
        );
        assert_eq!(
            p.variables["region"],
            Source::Value("example-region-1".to_string())
        );
    }

    /// The design's example recipe, with invented names.
    const RECIPE: &str = r#"
[recipes.dns-record-delete]
description = "Delete one DNS record in the example zone"
program = "/usr/local/lib/shoephone-recipes/dns-record-delete"
args = ["--name", "{name}", "--type", "{type}"]
user = "recipe-dns"
timeout_minutes = 2

[recipes.dns-record-delete.params]
name = { type = "string", pattern = "^[a-z0-9-]{1,40}$" }
type = { type = "string", one_of = ["A", "AAAA", "CNAME", "TXT"] }

[recipes.dns-record-delete.env]
DNS_TOKEN = { secret = "dns-zone-token" }

[recipes.dns-record-delete.result]
record_id = { pattern = "^[0-9a-f]{8}$" }
"#;

    fn with_recipe() -> String {
        format!("{EXAMPLE}{RECIPE}")
    }

    #[test]
    fn config_without_recipes_loads_as_before() {
        // The Terraform-only fixture is an existing-style config: no
        // `[recipes]`.
        assert!(!EXAMPLE.contains("recipes"));
        let cfg = parse(EXAMPLE).unwrap();
        assert!(cfg.recipes.is_empty());
        assert_eq!(cfg.name, "runner-1");
        assert_eq!(cfg.daemon, "https://approve.example.internal");
        assert_eq!(cfg.review_user, "shoephone-review");
        assert_eq!(cfg.terraform_user, "shoephone-terraform");
        assert_eq!(cfg.terraform_timeout_minutes, 60);
        assert_eq!(cfg.projects.keys().collect::<Vec<_>>(), ["example"]);
        let p = &cfg.projects["example"];
        assert_eq!(p.path, "infra/example");
        assert_eq!(p.env.len(), 1);
        assert_eq!(p.backend_config.len(), 2);
        assert_eq!(p.variables.len(), 2);
        // An empty table is the same as none.
        let cfg = parse(&format!("{EXAMPLE}\n[recipes]\n")).unwrap();
        assert!(cfg.recipes.is_empty());
    }

    #[test]
    fn config_parses_a_recipe_beside_the_projects() {
        let cfg = parse(&with_recipe()).unwrap();
        assert_eq!(cfg.projects.len(), 1);
        let r = &cfg.recipes["dns-record-delete"];
        assert_eq!(
            r.program,
            "/usr/local/lib/shoephone-recipes/dns-record-delete"
        );
        assert_eq!(r.args.len(), 4);
        assert_eq!(r.user, "recipe-dns");
        assert_eq!(r.timeout_minutes, 2);
        assert!(!r.parallel);
        assert_eq!(r.params.len(), 2);
        assert_eq!(r.env["DNS_TOKEN"], Source::Secret("dns-zone-token".into()));
        assert_eq!(r.result["record_id"].pattern, "^[0-9a-f]{8}$");
        assert!(r.source.is_none());
        let sourced = format!(
            "{}\n[recipes.dns-record-delete.source]\nremote = \"https://git.example.internal/site.git\"\nbranch = \"main\"\n",
            with_recipe()
        );
        let cfg = parse(&sourced).unwrap();
        let source = cfg.recipes["dns-record-delete"].source.as_ref().unwrap();
        assert_eq!(source.branch, "main");
    }

    #[test]
    fn config_refuses_each_bad_recipe_at_load() {
        let cases = [
            // A relative program.
            (
                "/usr/local/lib/shoephone-recipes/dns-record-delete",
                "bin/dns-record-delete",
                "program",
            ),
            // A placeholder naming no parameter.
            (
                "\"{type}\"]",
                "\"{type}\", \"{zone}\"]",
                "names no parameter",
            ),
            // A parameter never used.
            (", \"--type\", \"{type}\"]", "]", "never used"),
            // An env name on the reserved list.
            ("DNS_TOKEN =", "HOME =", "reserved"),
            ("DNS_TOKEN =", "TF_VAR_token =", "reserved"),
            ("DNS_TOKEN =", "LD_PRELOAD =", "reserved"),
            // A user that is root.
            ("recipe-dns", "root", "root"),
            // And the rest of the definition is checked too.
            (
                "\"--name\", \"{name}\"",
                "\"--name={name}\"",
                "whole argument",
            ),
            (
                "timeout_minutes = 2",
                "timeout_minutes = 0",
                "timeout_minutes",
            ),
            ("^[a-z0-9-]{1,40}$", "(", "pattern does not compile"),
        ];
        for (from, to, expected) in cases {
            let text = with_recipe();
            assert!(text.contains(from), "{from}");
            let e = parse(&text.replace(from, to)).unwrap_err();
            assert!(
                e.contains(expected) && e.contains("dns-record-delete"),
                "{e} should mention {expected} and the recipe"
            );
        }
        // A recipe may not take a project's name: they would share a log
        // directory.
        let bad = with_recipe().replace("recipes.dns-record-delete", "recipes.example");
        let e = parse(&bad).unwrap_err();
        assert!(
            e.contains("recipe example") && e.contains("project has the same name"),
            "{e}"
        );
        let bad = with_recipe().replace("recipes.dns-record-delete", "recipes.\"a/b\"");
        assert!(parse(&bad).unwrap_err().contains("recipe name"));
        let bad = with_recipe().replace(
            "user = \"recipe-dns\"",
            "user = \"recipe-dns\"\nshell = true",
        );
        assert!(parse(&bad).unwrap_err().contains("shell"));
    }

    /// A public key for the examples here: the P-256 base point, whose
    /// private key is 1. A well-known constant, on the curve, nobody's key.
    const EXAMPLE_KEY: &str =
        "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";

    /// The two tables M5 adds.
    fn with_approver() -> String {
        format!(
            "{EXAMPLE}\n[approval]\nrp_id = \"approve.example.internal\"\n\
             origins = [\"https://approve.example.internal\"]\n\n\
             [approvers.1a2b3c4d]\ncredential_id = \"AQIDBAUGBwg\"\n\
             public_key = \"{EXAMPLE_KEY}\"\n"
        )
    }

    #[test]
    fn config_without_approvers_loads_as_before() {
        let cfg = parse(EXAMPLE).unwrap();
        assert!(cfg.approval.is_none());
        assert!(cfg.approvers.is_empty());
        // Recipes with no approver still load: the runner starts, serves
        // Terraform, and refuses every recipe.
        let cfg = parse(&with_recipe()).unwrap();
        assert_eq!(cfg.recipes.len(), 1);
        assert!(cfg.approvers.is_empty());
    }

    #[test]
    fn poll_seconds_out_of_range_is_refused() {
        for seconds in [1, 30] {
            let set = format!("poll_seconds = {seconds}\n{}", with_approver());
            assert_eq!(parse(&set).unwrap().poll_seconds, seconds);
        }
        for seconds in ["0", "31", "-1", "2.5"] {
            let set = format!("poll_seconds = {seconds}\n{}", with_approver());
            let refused = parse(&set).unwrap_err();
            assert!(refused.contains("poll_seconds"), "{seconds}: {refused}");
        }
    }

    #[test]
    fn config_parses_the_approval_and_approver_tables() {
        let cfg = parse(&with_approver()).unwrap();
        let approval = cfg.approval.unwrap();
        assert_eq!(approval.rp_id, "approve.example.internal");
        assert_eq!(approval.origins, ["https://approve.example.internal"]);
        assert!(!approval.allow_synced_credentials);
        assert_eq!(approval.max_age_minutes, 15, "the default");
        let longer = with_approver().replace("[approval]", "[approval]\nmax_age_minutes = 30");
        assert_eq!(
            parse(&longer).unwrap().approval.unwrap().max_age_minutes,
            30
        );
        assert_eq!(cfg.approvers["1a2b3c4d"].credential_id, "AQIDBAUGBwg");
        // The limit on running recipes is the runner's own, at the top
        // level beside its other limits.
        assert_eq!(cfg.max_running_recipes, 4, "the default");
        assert_eq!(cfg.poll_seconds, 2, "the default");
        let fewer = format!("max_running_recipes = 2\n{}", with_approver());
        assert_eq!(parse(&fewer).unwrap().max_running_recipes, 2);
        let none = format!("max_running_recipes = 0\n{}", with_approver());
        let refused = parse(&none).unwrap_err();
        assert!(refused.contains("max_running_recipes"), "{refused}");
        // Under `[approval]`, where it first was, it is an unknown key.
        let misplaced =
            with_approver().replace("[approval]", "[approval]\nmax_running_recipes = 2");
        assert!(parse(&misplaced).is_err());
    }

    #[test]
    fn a_required_terraform_check_needs_an_approver() {
        let off = parse(&with_approver()).unwrap();
        assert!(!off.checks_terraform(), "off by default");
        let required =
            with_approver().replace("[approval]", "[approval]\nterraform = \"required\"");
        assert!(parse(&required).unwrap().checks_terraform());
        let none = &required[..required.find("[approvers.").unwrap()];
        let refused = parse(none).unwrap_err();
        assert!(
            refused.contains("needs at least one [approvers]"),
            "{refused}"
        );
        let unknown = with_approver().replace("[approval]", "[approval]\nterraform = \"on\"");
        assert!(parse(&unknown).is_err());
    }

    #[test]
    fn config_refuses_each_bad_approval_or_approver_at_load() {
        let good = with_approver();
        parse(&good).unwrap();
        for (what, bad) in [
            (
                "approvers with no [approval]",
                good.replace("[approval]", "[approvers.other]")
                    .replace("rp_id = \"approve.example.internal\"\n", "")
                    .replace(
                        "origins = [\"https://approve.example.internal\"]",
                        "credential_id = \"AQID\"\npublic_key = \"x\"",
                    ),
            ),
            (
                "no age limit",
                good.replace("[approval]", "[approval]\nmax_age_minutes = 0"),
            ),
            (
                "an empty rp_id",
                good.replace("rp_id = \"approve.example.internal\"", "rp_id = \"\""),
            ),
            (
                "no origin",
                good.replace("[\"https://approve.example.internal\"]", "[]"),
            ),
            (
                "an origin with a trailing slash",
                good.replace("internal\"]", "internal/\"]"),
            ),
            (
                "an unknown member of [approval]",
                good.replace(
                    "[approvers.1a2b3c4d]",
                    "verify = false\n[approvers.1a2b3c4d]",
                ),
            ),
            (
                "an unknown member of an approver",
                format!("{good}name = \"phone\"\n"),
            ),
            (
                "a public key of the wrong length",
                good.replace(EXAMPLE_KEY, &EXAMPLE_KEY[..86]),
            ),
            (
                "a public key that is not an uncompressed point",
                good.replace("public_key = \"B", "public_key = \"A"),
            ),
            (
                "a public key with one character mistyped, so off the curve",
                good.replace("BGsX0f", "BGsX0g"),
            ),
            (
                "a credential id that is not base64url",
                good.replace("AQIDBAUGBwg", "AQID+AUG/wg="),
            ),
            (
                "a table name that is not a plain name",
                good.replace("[approvers.1a2b3c4d]", "[approvers.\"a b\"]"),
            ),
        ] {
            assert!(parse(&bad).is_err(), "accepted {what}");
        }
    }

    #[test]
    fn git_is_an_absolute_path_with_a_default() {
        let cfg = parse(EXAMPLE).unwrap();
        assert_eq!(cfg.git, PathBuf::from("/usr/bin/git"), "the default");
        let with = |git: &str| parse(&format!("git = {git:?}\n{EXAMPLE}"));
        assert_eq!(
            with("/opt/example/bin/git").unwrap().git,
            PathBuf::from("/opt/example/bin/git")
        );
        // Never a name to be searched for, and never a path with a step
        // back in it.
        for bad in [
            "git",
            "bin/git",
            "",
            "/usr/../bin/git",
            "/usr//git",
            "/usr/./git",
        ] {
            assert!(with(bad).unwrap_err().contains("git"), "{bad:?}");
        }
    }

    #[test]
    fn config_refuses_unknown_field() {
        let bad = EXAMPLE.replace("log_days = 30", "log_days = 30\nsurprise = 1");
        assert!(parse(&bad).unwrap_err().contains("surprise"));
        let bad = EXAMPLE.replace("terraform_version", "terraform_versio");
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn config_refuses_a_daemon_url_without_tls() {
        for bad in [
            "http://approve.example.internal",
            "http://10.0.0.1:7391",
            "http://127.0.0.1.example.internal",
            "http://localhost@evil.example",
            "http://[::2]:80",
            "ftp://approve.example.internal",
            "approve.example.internal",
            "https://",
        ] {
            let text = EXAMPLE.replace("https://approve.example.internal", bad);
            assert!(
                parse(&text).unwrap_err().contains("https://"),
                "{bad} must be refused"
            );
        }
        for good in [
            "https://approve.example.internal",
            "https://approve.example.internal:8443/base",
            "http://127.0.0.1:7391",
            "http://localhost:7391",
            "http://[::1]:7391",
        ] {
            let text = EXAMPLE.replace("https://approve.example.internal", good);
            assert!(parse(&text).is_ok(), "{good} must be accepted");
        }
    }

    #[test]
    fn config_refuses_dot_project_names_and_dot_schema_file() {
        for name in [".", ".."] {
            let bad = EXAMPLE.replace("[projects.example]", &format!("[projects.\"{name}\"]"));
            assert!(parse(&bad).is_err(), "{name}");
        }
        let bad = EXAMPLE.replace("shoephone-schema.toml", ".");
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn config_refuses_bad_names_paths_and_empty_secret_command() {
        let bad = EXAMPLE.replace("[projects.example]", "[projects.\"a/b\"]");
        assert!(parse(&bad).is_err());
        let bad = EXAMPLE.replace("infra/example", "../escape");
        assert!(parse(&bad).is_err());
        let bad = EXAMPLE.replace("infra/example", "/abs");
        assert!(parse(&bad).is_err());
        let bad = EXAMPLE.replace(
            "secret_command = [\"/usr/local/bin/secret-tool\", \"read\"]",
            "secret_command = []",
        );
        assert!(parse(&bad).unwrap_err().contains("secret_command"));
    }
}
