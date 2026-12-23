// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Recipes: named commands the runner may run for an agent.
//!
//! A recipe is a `[recipes.<name>]` table in the runner's config. An agent
//! names one and supplies parameter values; it never supplies the command.
//! This module checks a definition at load ([`Recipe::new`]), checks an
//! agent's values against it and renders the argument list
//! ([`Recipe::render`]), and computes the two digests an approver signs: the
//! definition digest ([`Recipe::definition_digest`]) and the arguments digest
//! ([`args_digest`]). [`Recipe::prepare`] puts them in a
//! [`RecipeScope`]. Nothing here runs a command or resolves a secret.
//!
//! The parameter values are hostile text from an agent. Refusals name
//! parameters, never values, and carry no detail, because a refusal is shown
//! to the agent unauthenticated.
//!
//! No shell is involved anywhere. An argument template element is either
//! literal text or exactly `{name}`, and a value replaces that element
//! whole, so a value can neither add an argument nor change another one.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use ssh_key::rand_core::{OsRng, RngCore};
use ssh_key::sha2::{Digest, Sha256};

use crate::api::{CatalogRecipe, MAX_DISPLAY_ARG_BYTES, ParamView};
use crate::job::Failure;
use crate::runner::config::{ParamConfig, RecipeConfig, Source, valid_project_name};
use crate::runner::exec::{
    MAX_SOURCE_STALL, fetch_timeout_ok, hash_reader, max_fetch_timeout_seconds, open_regular,
    recipe_env_name_allowed, source_branch_ok, source_transport,
};
use crate::runner::schema::{self, Kind, RawVariable, Val};
use crate::scope::{RecipeScope, clean};
use crate::text::{plain_ascii, readable};

/// Largest parameters text accepted, checked before parsing.
pub const MAX_PARAMS_BYTES: usize = 16 * 1024;
/// Most parameters a recipe may declare, and so the most a request may give.
pub const MAX_PARAMS: usize = 32;
const MAX_ARGS: usize = 64;
const MAX_ENV: usize = 64;
const MAX_RESULT_FIELDS: usize = 16;
const MAX_DESCRIPTION_CHARS: usize = 200;
const MAX_TEXT_CHARS: usize = 1024;
/// Longest secret reference, in bytes: the daemon's limit on a secret name
/// it shows the approver.
const MAX_SECRET_NAME_BYTES: usize = 256;
/// Most values a string parameter's `one_of` may list: the daemon's limit on
/// a catalog entry.
const MAX_CHOICES: usize = 64;
/// Longest text read as a number. A safe number never needs more.
const MAX_NUMBER_CHARS: usize = 32;

const ARGS_HEADER: &[u8] = b"shoephone-recipe-args-v1\n";
const DEFINITION_HEADER: &str = "shoephone-recipe-definition-v1\n";

fn fail(category: &str, name: &str) -> Failure {
    Failure {
        category: category.to_string(),
        addresses: if name.is_empty() {
            Vec::new()
        } else {
            vec![name.to_string()]
        },
        detail: None,
        errors: Vec::new(),
    }
}

/// One element of the argument template.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Arg {
    Literal(String),
    /// Replaced whole by the named parameter's value.
    Param(String),
}

/// A declared parameter, ready to check values.
#[derive(Debug, Clone)]
struct Param {
    kind: Kind,
    allow_leading_dash: bool,
    declared: DeclaredParam,
}

/// A parameter declaration as the definition digest covers it: what the
/// config says, with the defaults filled in.
#[derive(Debug, Clone, Serialize)]
struct DeclaredParam {
    #[serde(rename = "type")]
    ty: String,
    pattern: Option<String>,
    one_of: Option<Vec<String>>,
    max_len: Option<usize>,
    min: Option<f64>,
    max: Option<f64>,
    integer: bool,
    allow_leading_dash: bool,
}

/// An `env` entry as the definition digest covers it. A secret is covered by
/// its reference, never by its value: nothing here resolves one.
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum DeclaredSource<'a> {
    Value(&'a str),
    Secret(&'a str),
}

#[derive(Serialize)]
struct DeclaredTree<'a> {
    remote: &'a str,
    branch: &'a str,
}

/// The canonical definition. Field order is fixed by this struct and every
/// map is sorted by key, so equal definitions serialize to equal bytes.
#[derive(Serialize)]
struct Definition<'a> {
    recipe: &'a str,
    description: &'a str,
    program: &'a str,
    program_sha256: &'a str,
    args: &'a [String],
    user: &'a str,
    timeout_minutes: u32,
    parallel: bool,
    params: BTreeMap<&'a str, &'a DeclaredParam>,
    env: BTreeMap<&'a str, DeclaredSource<'a>>,
    result: &'a BTreeMap<String, String>,
    source: Option<DeclaredTree<'a>>,
}

/// A recipe's source tree: a git remote and a branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeSource {
    pub remote: String,
    pub branch: String,
}

/// A checked recipe definition.
#[derive(Debug, Clone)]
pub struct Recipe {
    name: String,
    description: String,
    program: String,
    user: String,
    timeout_minutes: u32,
    parallel: bool,
    env: BTreeMap<String, Source>,
    /// Result field names and the pattern each value must match.
    result: BTreeMap<String, String>,
    source: Option<RecipeSource>,
    /// How long a fetch of the source may take. Not part of the definition
    /// the approver signs: it changes how long the runner waits, not what
    /// runs.
    fetch_timeout_seconds: u32,
    /// The argument template as written, which the definition digest covers.
    template: Vec<String>,
    args: Vec<Arg>,
    params: BTreeMap<String, Param>,
}

/// A recipe request ready for the approver: the scope to sign and the
/// rendered argument list it commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub scope: RecipeScope,
    pub args: Vec<String>,
}

/// An absolute path that names a file, with no empty, `.` or `..` segment.
/// The text is checked as written, so `/a/./b` and `//a` are refused too.
fn absolute_and_plain(path: &str) -> bool {
    let mut segments = path.split('/');
    segments.next() == Some("")
        && segments.clone().count() >= 1
        && segments.all(|s| !s.is_empty() && s != "." && s != "..")
}

/// `^[a-z_][a-z0-9_-]{0,31}$`: a system user name. A number is refused, so
/// `0` cannot stand in for root.
fn user_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'_'))
        && name.len() <= 32
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Non-empty display-safe text of bounded length.
fn text_ok(s: &str, max_chars: usize) -> bool {
    clean(s) && s.chars().count() <= max_chars
}

fn build_param(recipe: &str, name: &str, raw: &ParamConfig) -> Result<Param, String> {
    let bad = |why: &str| format!("recipe {recipe}: parameter {name}: {why}");
    if !schema::is_valid_name(name) {
        return Err(format!(
            "recipe {recipe}: parameter name {name:?} must match ^[a-z_][a-z0-9_]{{0,63}}$"
        ));
    }
    if !matches!(raw.ty.as_str(), "string" | "number" | "bool") {
        return Err(bad("type must be string, number or bool"));
    }
    // The daemon shows a parameter's pattern and choices to agents and holds
    // them to these rules; one that broke them would have the daemon refuse
    // this runner's whole catalog.
    let shown = raw.pattern.iter().chain(raw.one_of.iter().flatten());
    if raw.one_of.as_ref().is_some_and(|o| o.len() > MAX_CHOICES)
        || shown.into_iter().any(|t| !readable(t, MAX_TEXT_CHARS))
    {
        return Err(bad(
            "pattern and one_of hold at most 64 choices, each one line of at most 1024 \
             characters with no control, invisible or blank look-alike character",
        ));
    }
    let variable = schema::build_variable(
        name,
        &RawVariable {
            ty: raw.ty.clone(),
            pattern: raw.pattern.clone(),
            choices: raw.one_of.clone(),
            item_pattern: None,
            item_choices: None,
            max_len: raw.max_len,
            max_items: None,
            min: raw.min.clone(),
            max: raw.max.clone(),
            integer: raw.integer,
            default: None,
        },
    )
    .map_err(|f| bad(f.detail.as_deref().unwrap_or("is not valid")))?;
    let mut declared = DeclaredParam {
        ty: raw.ty.clone(),
        pattern: raw.pattern.clone(),
        one_of: raw.one_of.clone(),
        max_len: None,
        min: None,
        max: None,
        integer: false,
        allow_leading_dash: raw.allow_leading_dash,
    };
    match &variable.kind {
        Kind::Str { max_len, .. } => declared.max_len = Some(*max_len),
        Kind::Number { min, max, integer } => {
            declared.min = *min;
            declared.max = *max;
            declared.integer = *integer;
        }
        Kind::Bool => {}
        Kind::List { .. } => return Err(bad("type must be string, number or bool")),
    }
    Ok(Param {
        kind: variable.kind,
        allow_leading_dash: raw.allow_leading_dash,
        declared,
    })
}

impl Param {
    /// Checks one value and returns the argument it becomes.
    fn argument(&self, name: &str, text: &str) -> Result<String, Failure> {
        let wrong_type = || fail("param_type", name);
        let (value, rendered) = match &self.kind {
            Kind::Str { .. } => (Val::Str(text.to_string()), text.to_string()),
            Kind::Bool => match text {
                "true" => (Val::Bool(true), text.to_string()),
                "false" => (Val::Bool(false), text.to_string()),
                _ => return Err(wrong_type()),
            },
            Kind::Number { .. } => {
                let numeric = !text.is_empty()
                    && text.len() <= MAX_NUMBER_CHARS
                    && text.bytes().all(|b| {
                        b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E')
                    });
                if !numeric {
                    return Err(wrong_type());
                }
                let value = serde_json::from_str::<Val>(text)
                    .map(schema::normalize)
                    .map_err(|_| wrong_type())?;
                if !matches!(value, Val::Int(_) | Val::UInt(_) | Val::Float(_)) {
                    return Err(wrong_type());
                }
                // Equal numbers become equal arguments: `1.0` and `1e0`
                // both render as `1`.
                let mut rendered = String::new();
                schema::render(&value, &mut rendered);
                (value, rendered)
            }
            Kind::List { .. } => return Err(wrong_type()),
        };
        schema::check(name, &self.kind, &value).map_err(|f| {
            let category = if f.category == "manifest_type" {
                "param_type"
            } else {
                "param_constraint"
            };
            fail(category, name)
        })?;
        if rendered.starts_with('-') && !self.allow_leading_dash {
            return Err(fail("param_leading_dash", name));
        }
        // The approver reads every argument, and the daemon refuses a
        // display with anything but printable ASCII in one. Refused here,
        // by name, so the agent learns which parameter it was.
        if !rendered.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(fail("param_not_ascii", name));
        }
        if !plain_ascii(&rendered, MAX_DISPLAY_ARG_BYTES) {
            return Err(fail("param_constraint", name));
        }
        Ok(rendered)
    }
}

/// Reads one template element. `{name}` alone is a placeholder; any other
/// brace is refused, so a placeholder can never be part of an argument.
fn template_arg(recipe: &str, element: &str) -> Result<Arg, String> {
    if !element.contains(['{', '}']) {
        if !text_ok(element, MAX_TEXT_CHARS) || !plain_ascii(element, MAX_DISPLAY_ARG_BYTES) {
            return Err(format!(
                "recipe {recipe}: an argument is empty, too long or holds a character that is \
                 not printable ASCII"
            ));
        }
        return Ok(Arg::Literal(element.to_string()));
    }
    match element
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
    {
        Some(name) if schema::is_valid_name(name) => Ok(Arg::Param(name.to_string())),
        _ => Err(format!(
            "recipe {recipe}: argument {element:?}: a placeholder must be the whole argument, \
             written {{name}}"
        )),
    }
}

impl Recipe {
    /// Checks one `[recipes.<name>]` table. The error is for the operator
    /// at the runner's console.
    pub fn new(name: &str, raw: &RecipeConfig) -> Result<Recipe, String> {
        if !valid_project_name(name) {
            return Err(format!(
                "recipe name {name:?} must match ^[A-Za-z0-9._-]{{1,64}}$"
            ));
        }
        // The daemon's own rule for a description (`crate::text::readable`),
        // applied here first: it would otherwise refuse this runner's whole
        // catalog, and every scope submitted for this recipe.
        if !text_ok(&raw.description, MAX_DESCRIPTION_CHARS)
            || !readable(&raw.description, MAX_DESCRIPTION_CHARS)
        {
            return Err(format!(
                "recipe {name}: description must be 1 to {MAX_DESCRIPTION_CHARS} characters \
                 with no control, invisible or blank look-alike character (a no-break space \
                 and a variation selector are two)"
            ));
        }
        if !absolute_and_plain(&raw.program) || !text_ok(&raw.program, MAX_TEXT_CHARS) {
            return Err(format!(
                "recipe {name}: program {:?} must be an absolute path with no empty, '.' or '..' \
                 segment",
                raw.program
            ));
        }
        if raw.user == "root" || !user_name(&raw.user) {
            return Err(format!(
                "recipe {name}: user {:?} must name an unprivileged user, not root",
                raw.user
            ));
        }
        if raw.timeout_minutes == 0 {
            return Err(format!("recipe {name}: timeout_minutes must be at least 1"));
        }
        if raw.params.len() > MAX_PARAMS {
            return Err(format!(
                "recipe {name}: at most {MAX_PARAMS} parameters are allowed"
            ));
        }
        let mut params = BTreeMap::new();
        for (param, declared) in &raw.params {
            params.insert(param.clone(), build_param(name, param, declared)?);
        }
        if raw.args.len() > MAX_ARGS {
            return Err(format!(
                "recipe {name}: at most {MAX_ARGS} arguments are allowed"
            ));
        }
        let mut args = Vec::new();
        for element in &raw.args {
            let arg = template_arg(name, element)?;
            if let Arg::Param(param) = &arg
                && !params.contains_key(param)
            {
                return Err(format!(
                    "recipe {name}: placeholder {{{param}}} names no parameter"
                ));
            }
            args.push(arg);
        }
        if let Some(unused) = params
            .keys()
            .find(|p| !args.iter().any(|a| matches!(a, Arg::Param(n) if n == *p)))
        {
            return Err(format!(
                "recipe {name}: parameter {unused} is never used in args"
            ));
        }
        if raw.env.len() > MAX_ENV {
            return Err(format!(
                "recipe {name}: at most {MAX_ENV} env entries are allowed"
            ));
        }
        for (var, source) in &raw.env {
            if !recipe_env_name_allowed(var) {
                return Err(format!(
                    "recipe {name}: env name {var:?} is reserved or not an identifier"
                ));
            }
            let ok = match source {
                Source::Value(v) => !v.contains('\0'),
                // The approver is shown the reference as the secret's name.
                Source::Secret(reference) => {
                    text_ok(reference, MAX_TEXT_CHARS)
                        && plain_ascii(reference, MAX_SECRET_NAME_BYTES)
                }
            };
            if !ok {
                return Err(format!(
                    "recipe {name}: env {var} has an unusable value (a secret reference is at \
                     most {MAX_SECRET_NAME_BYTES} characters of printable ASCII)"
                ));
            }
        }
        if raw.result.len() > MAX_RESULT_FIELDS {
            return Err(format!(
                "recipe {name}: at most {MAX_RESULT_FIELDS} result fields are allowed"
            ));
        }
        let mut result = BTreeMap::new();
        for (field, declared) in &raw.result {
            if !schema::is_valid_name(field) {
                return Err(format!(
                    "recipe {name}: result name {field:?} must match ^[a-z_][a-z0-9_]{{0,63}}$"
                ));
            }
            schema::compile(field, &declared.pattern)
                .map_err(|_| format!("recipe {name}: result {field}: pattern does not compile"))?;
            result.insert(field.clone(), declared.pattern.clone());
        }
        let source = match &raw.source {
            None => None,
            Some(s) => {
                if !text_ok(&s.remote, MAX_TEXT_CHARS)
                    || !text_ok(&s.branch, MAX_TEXT_CHARS)
                    || s.remote.starts_with('-')
                    || s.branch.starts_with('-')
                {
                    return Err(format!(
                        "recipe {name}: source needs a remote and a branch, neither starting \
                         with '-'"
                    ));
                }
                if source_transport(&s.remote).is_none() {
                    return Err(format!(
                        "recipe {name}: source remote must be https://host/path, file:///path or \
                         an absolute path, with no user, password, query or fragment in it"
                    ));
                }
                if !source_branch_ok(&s.branch) {
                    return Err(format!(
                        "recipe {name}: source branch must be 1 to 200 characters of \
                         [A-Za-z0-9._/-] that name one branch"
                    ));
                }
                if !fetch_timeout_ok(s.fetch_timeout_seconds) {
                    return Err(format!(
                        "recipe {name}: source fetch_timeout_seconds must be 1 to {}: the \
                         runner's loop waits for a fetch, and must not wait longer than {} s \
                         in all",
                        max_fetch_timeout_seconds(),
                        MAX_SOURCE_STALL.as_secs()
                    ));
                }
                Some(RecipeSource {
                    remote: s.remote.clone(),
                    branch: s.branch.clone(),
                })
            }
        };
        Ok(Recipe {
            name: name.to_string(),
            description: raw.description.clone(),
            program: raw.program.clone(),
            user: raw.user.clone(),
            timeout_minutes: raw.timeout_minutes,
            parallel: raw.parallel,
            env: raw.env.clone(),
            result,
            source,
            fetch_timeout_seconds: raw.source.as_ref().map_or(0, |s| s.fetch_timeout_seconds),
            template: raw.args.clone(),
            args,
            params,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The text the approver is shown beside the name.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Absolute path of the executable.
    pub fn program(&self) -> &Path {
        Path::new(&self.program)
    }

    /// The unprivileged user the command runs as.
    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn timeout_minutes(&self) -> u32 {
        self.timeout_minutes
    }

    /// Whether two runs of this recipe may overlap.
    pub fn parallel(&self) -> bool {
        self.parallel
    }

    /// The environment the command receives: config values and secret
    /// references, none resolved.
    pub fn env(&self) -> &BTreeMap<String, Source> {
        &self.env
    }

    /// Result field names and the pattern each returned value must match.
    pub fn result(&self) -> &BTreeMap<String, String> {
        &self.result
    }

    pub fn source(&self) -> Option<&RecipeSource> {
        self.source.as_ref()
    }

    /// How long a fetch of this recipe's source may take. Zero for a recipe
    /// with no source.
    pub fn fetch_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.fetch_timeout_seconds))
    }

    /// The declared parameter names, sorted.
    pub fn param_names(&self) -> impl Iterator<Item = &str> {
        self.params.keys().map(String::as_str)
    }

    /// The names of the secrets the command receives, as the approver is
    /// shown them: each distinct secret reference in `env`, sorted. Never a
    /// value; nothing here resolves one.
    pub fn secret_names(&self) -> Vec<String> {
        let names: std::collections::BTreeSet<&str> = self
            .env
            .values()
            .filter_map(|source| match source {
                Source::Secret(reference) => Some(reference.as_str()),
                Source::Value(_) => None,
            })
            .collect();
        names.into_iter().map(str::to_string).collect()
    }

    /// This recipe as the runner's catalog describes it to the daemon: the
    /// name, the description, the parameter declarations, the timeout and
    /// the definition digest as it is now. No program path, no environment,
    /// no secret reference. Fails as [`Recipe::definition_digest`] does.
    pub fn catalog_entry(&self) -> Result<CatalogRecipe, Failure> {
        Ok(CatalogRecipe {
            name: self.name.clone(),
            description: self.description.clone(),
            definition: self.definition_digest()?,
            timeout_minutes: self.timeout_minutes,
            params: self
                .params
                .iter()
                .map(|(name, p)| ParamView {
                    name: name.clone(),
                    ty: p.declared.ty.clone(),
                    pattern: p.declared.pattern.clone(),
                    one_of: p.declared.one_of.clone(),
                    max_len: p.declared.max_len.map(|n| n as u64),
                    min: p.declared.min,
                    max: p.declared.max,
                    integer: p.declared.integer,
                    allow_leading_dash: p.declared.allow_leading_dash,
                })
                .collect(),
        })
    }

    /// Checks the agent's `(name, value)` pairs against the declarations
    /// and returns the argument list. Every declared parameter must be given
    /// exactly once and nothing else may be given.
    ///
    /// Refusal categories: `param_unknown`, `param_duplicate`,
    /// `param_missing`, `param_type`, `param_constraint`,
    /// `param_leading_dash` and `param_not_ascii` (an argument the approver
    /// could not be shown safely). Each names the parameter and never the
    /// value.
    pub fn render(&self, given: &[(String, String)]) -> Result<Vec<String>, Failure> {
        let mut values: BTreeMap<&str, &str> = BTreeMap::new();
        for (name, value) in given {
            if !self.params.contains_key(name) {
                // Only a well-formed name is repeated to the agent.
                let shown = if schema::is_valid_name(name) {
                    name.as_str()
                } else {
                    ""
                };
                return Err(fail("param_unknown", shown));
            }
            if values.insert(name.as_str(), value.as_str()).is_some() {
                return Err(fail("param_duplicate", name));
            }
        }
        let mut arguments: BTreeMap<&str, String> = BTreeMap::new();
        for (name, param) in &self.params {
            let text = values
                .get(name.as_str())
                .ok_or_else(|| fail("param_missing", name))?;
            arguments.insert(name, param.argument(name, text)?);
        }
        Ok(self
            .args
            .iter()
            .map(|arg| match arg {
                Arg::Literal(text) => text.clone(),
                Arg::Param(name) => arguments[name.as_str()].clone(),
            })
            .collect())
    }

    /// The canonical text of this definition, given the program file's
    /// SHA-256: a version line, then one line of JSON with a fixed field
    /// order and sorted maps.
    fn definition_text(&self, program_sha256: &str) -> String {
        let definition = Definition {
            recipe: &self.name,
            description: &self.description,
            program: &self.program,
            program_sha256,
            args: &self.template,
            user: &self.user,
            timeout_minutes: self.timeout_minutes,
            parallel: self.parallel,
            params: self
                .params
                .iter()
                .map(|(name, p)| (name.as_str(), &p.declared))
                .collect(),
            env: self
                .env
                .iter()
                .map(|(name, source)| {
                    let declared = match source {
                        Source::Value(v) => DeclaredSource::Value(v),
                        Source::Secret(r) => DeclaredSource::Secret(r),
                    };
                    (name.as_str(), declared)
                })
                .collect(),
            result: &self.result,
            source: self.source.as_ref().map(|s| DeclaredTree {
                remote: &s.remote,
                branch: &s.branch,
            }),
        };
        let json = serde_json::to_string(&definition).expect("a definition serializes");
        format!("{DEFINITION_HEADER}{json}\n")
    }

    /// The SHA-256 of the canonical definition, which includes the SHA-256
    /// of the program file as it is now. Any change to what the recipe is,
    /// or to the program's contents, changes it. Refuses
    /// `recipe_program_unreadable` when the program is not a readable
    /// regular file.
    pub fn definition_digest(&self) -> Result<String, Failure> {
        let program = open_regular(Path::new(&self.program), true)
            .and_then(hash_reader)
            .map_err(|_| fail("recipe_program_unreadable", ""))?;
        Ok(self.definition_digest_for(&program))
    }

    /// The definition digest this recipe has when its program file hashes to
    /// `program_sha256`. The executor uses it with the hash of the bytes it
    /// is about to run, so the digest it compares is of those bytes and not
    /// of whatever the path names a moment later.
    pub(crate) fn definition_digest_for(&self, program_sha256: &str) -> String {
        sha256_hex(self.definition_text(program_sha256).as_bytes())
    }

    /// Checks the agent's values and builds the scope the approver signs
    /// for a recipe with no source, with `runner_nonce` as the runner's own
    /// nonce (see [`fresh_runner_nonce`]). A recipe that has a source is
    /// refused `recipe_tree_missing`: its scope is built by
    /// [`Recipe::prepare_at`], with the digest of the tree that was
    /// fetched for this request.
    pub fn prepare(
        &self,
        given: &[(String, String)],
        runner_nonce: String,
    ) -> Result<Prepared, Failure> {
        self.prepare_at(given, runner_nonce, None)
    }

    /// [`Recipe::prepare`] with the source tree pinned: `tree` is the
    /// digest of the tree exported for this request, and goes into the
    /// scope. The two must agree, whichever way they differ: a recipe with
    /// a source never gets a scope that says `tree=none`
    /// (`recipe_tree_missing`), and a recipe without one never gets a scope
    /// that pins a tree nothing fetched (`recipe_tree_unexpected`).
    pub fn prepare_at(
        &self,
        given: &[(String, String)],
        runner_nonce: String,
        tree: Option<String>,
    ) -> Result<Prepared, Failure> {
        match (&self.source, &tree) {
            (Some(_), None) => return Err(fail("recipe_tree_missing", "")),
            (None, Some(_)) => return Err(fail("recipe_tree_unexpected", "")),
            _ => {}
        }
        let args = self.render(given)?;
        let scope = RecipeScope {
            recipe: self.name.clone(),
            definition: self.definition_digest()?,
            args: args_digest(&args),
            tree,
            runner_nonce,
        };
        if !scope.is_well_formed() {
            return Err(fail("recipe_scope_malformed", ""));
        }
        Ok(Prepared { scope, args })
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The SHA-256 of a rendered argument list. The hashed text is the line
/// `shoephone-recipe-args-v1`, then one line per argument:
/// `<length in bytes>:<argument>` and a newline. The length makes the text
/// unambiguous, so an argument that contains a newline cannot produce the
/// text of two arguments.
pub fn args_digest(args: &[String]) -> String {
    let mut hash = Sha256::new();
    hash.update(ARGS_HEADER);
    for arg in args {
        hash.update(format!("{}:", arg.len()).as_bytes());
        hash.update(arg.as_bytes());
        hash.update(b"\n");
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// 256 random bits as hex: the runner's own nonce for one recipe scope.
pub fn fresh_runner_nonce() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Splits a parameters text into `(name, value)` pairs: one `name=value`
/// per line, split at the first `=`, in the order given, duplicates kept
/// for [`Recipe::render`] to refuse. An empty text is no parameters.
/// Refuses `params_too_large` and `params_malformed`.
pub fn parse_params(text: &str) -> Result<Vec<(String, String)>, Failure> {
    if text.len() > MAX_PARAMS_BYTES {
        return Err(fail("params_too_large", ""));
    }
    let text = text.strip_suffix('\n').unwrap_or(text);
    let mut out = Vec::new();
    if text.is_empty() {
        return Ok(out);
    }
    for line in text.split('\n') {
        if out.len() == MAX_PARAMS {
            return Err(fail("params_too_large", ""));
        }
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| fail("params_malformed", ""))?;
        out.push((name.to_string(), value.to_string()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The design's example recipe, with invented names.
    const DNS: &str = r#"
description = "Delete one DNS record in the example zone"
program = "/usr/local/lib/shoephone-recipes/dns-record-delete"
args = ["--name", "{name}", "--type", "{type}"]
user = "recipe-dns"
timeout_minutes = 2

[params]
name = { type = "string", pattern = "^[a-z0-9-]{1,40}$" }
type = { type = "string", one_of = ["A", "AAAA", "CNAME", "TXT"] }

[env]
DNS_TOKEN = { secret = "dns-zone-token" }
"#;

    fn config(text: &str) -> RecipeConfig {
        toml::from_str(text).unwrap()
    }

    fn recipe(text: &str) -> Recipe {
        Recipe::new("dns-record-delete", &config(text)).unwrap()
    }

    fn refused(text: &str) -> String {
        Recipe::new("r", &config(text)).unwrap_err()
    }

    fn pairs(given: &[(&str, &str)]) -> Vec<(String, String)> {
        given
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    fn category(r: &Recipe, given: &[(&str, &str)]) -> String {
        r.render(&pairs(given)).unwrap_err().category
    }

    /// A recipe with one parameter of each type, and `free` taking any text.
    const TYPES: &str = r#"
description = "Every parameter type"
program = "/opt/example/tool"
args = ["{free}", "--count", "{count}", "{flag}", "{ratio}"]
user = "recipe-example"

[params]
free = { type = "string", pattern = ".*", allow_leading_dash = true }
count = { type = "number", integer = true, min = 1, max = 10 }
flag = { type = "bool" }
ratio = { type = "number", allow_leading_dash = true }
"#;

    const TYPES_OK: [(&str, &str); 4] = [
        ("free", "x"),
        ("count", "3"),
        ("flag", "true"),
        ("ratio", "0.5"),
    ];

    fn with(name: &str, value: &'static str) -> Vec<(&'static str, &'static str)> {
        TYPES_OK
            .iter()
            .map(|(n, v)| if *n == name { (*n, value) } else { (*n, *v) })
            .collect()
    }

    #[test]
    fn the_example_recipe_renders_its_arguments() {
        let r = recipe(DNS);
        assert_eq!(r.name(), "dns-record-delete");
        assert_eq!(r.user(), "recipe-dns");
        assert_eq!(r.timeout_minutes(), 2);
        assert!(!r.parallel());
        assert_eq!(r.param_names().collect::<Vec<_>>(), ["name", "type"]);
        assert_eq!(
            r.env()["DNS_TOKEN"],
            Source::Secret("dns-zone-token".to_string())
        );
        let args = r
            .render(&pairs(&[("type", "TXT"), ("name", "old-host")]))
            .unwrap();
        assert_eq!(args, ["--name", "old-host", "--type", "TXT"]);
    }

    #[test]
    fn a_recipe_with_no_parameters_is_allowed() {
        let r = recipe(
            "description = \"Prune\"\nprogram = \"/opt/example/prune\"\nuser = \"recipe-example\"\n",
        );
        assert_eq!(r.timeout_minutes(), 10, "the default");
        assert_eq!(r.render(&[]).unwrap(), Vec::<String>::new());
        assert_eq!(category(&r, &[("x", "1")]), "param_unknown");
    }

    #[test]
    fn each_parameter_refusal_has_its_own_category() {
        let r = recipe(DNS);
        let ok = [("name", "old-host"), ("type", "A")];
        assert!(r.render(&pairs(&ok)).is_ok());

        let constraint = category(&r, &[("name", "Not Allowed"), ("type", "A")]);
        let choice = category(&r, &[("name", "old-host"), ("type", "MX")]);
        let unknown = category(&r, &[("name", "old-host"), ("type", "A"), ("extra", "1")]);
        let duplicate = category(&r, &[("name", "a"), ("type", "A"), ("name", "b")]);
        let missing = category(&r, &[("name", "old-host")]);
        // `-` is inside the pattern, so only the leading-dash rule refuses.
        let dash = category(&r, &[("name", "-rf"), ("type", "A")]);

        assert_eq!(constraint, "param_constraint");
        assert_eq!(choice, "param_constraint");
        assert_eq!(unknown, "param_unknown");
        assert_eq!(duplicate, "param_duplicate");
        assert_eq!(missing, "param_missing");
        assert_eq!(dash, "param_leading_dash");
        let distinct: BTreeSet<_> = [constraint, unknown, duplicate, missing, dash].into();
        assert_eq!(distinct.len(), 5);
    }

    #[test]
    fn a_duplicate_is_refused_even_when_both_values_are_equal() {
        let r = recipe(DNS);
        assert_eq!(
            category(&r, &[("name", "a"), ("name", "a"), ("type", "A")]),
            "param_duplicate"
        );
    }

    #[test]
    fn refusals_name_the_parameter_and_never_the_value() {
        let r = recipe(DNS);
        let f = r
            .render(&pairs(&[("name", "SECRET VALUE"), ("type", "A")]))
            .unwrap_err();
        assert_eq!(f.addresses, ["name"]);
        assert_eq!(f.detail, None);
        assert!(!format!("{f:?}").contains("SECRET"));
        // A name that is not well formed is not repeated either.
        let f = r
            .render(&pairs(&[("SECRET NAME", "x"), ("type", "A")]))
            .unwrap_err();
        assert_eq!(f.category, "param_unknown");
        assert!(f.addresses.is_empty());
        let f = r.render(&pairs(&[("zzz", "x")])).unwrap_err();
        assert_eq!(f.addresses, ["zzz"]);
    }

    #[test]
    fn a_leading_dash_needs_the_parameter_to_allow_it() {
        let r = recipe(TYPES);
        assert_eq!(
            r.render(&pairs(&with("free", "--force"))).unwrap()[0],
            "--force"
        );
        assert_eq!(r.render(&pairs(&with("ratio", "-2.5"))).unwrap()[4], "-2.5");
        let strict = TYPES.replace(", allow_leading_dash = true", "");
        let r = recipe(&strict);
        assert_eq!(category(&r, &with("free", "--force")), "param_leading_dash");
        assert_eq!(category(&r, &with("free", "-")), "param_leading_dash");
        assert_eq!(category(&r, &with("ratio", "-2.5")), "param_leading_dash");
        assert_eq!(category(&r, &with("ratio", "-0.5")), "param_leading_dash");
        // Not a leading dash.
        assert!(r.render(&pairs(&with("free", "a-b"))).is_ok());
    }

    #[test]
    fn numbers_and_bools_are_checked_and_rendered_canonically() {
        let r = recipe(TYPES);
        assert_eq!(
            r.render(&pairs(&TYPES_OK)).unwrap(),
            ["x", "--count", "3", "true", "0.5"]
        );
        for (text, rendered) in [("3", "3"), ("3.0", "3"), ("3e0", "3"), ("30e-1", "3")] {
            assert_eq!(r.render(&pairs(&with("count", text))).unwrap()[2], rendered);
        }
        for bad in ["0", "11", "2.5"] {
            assert_eq!(
                category(&r, &with("count", bad)),
                "param_constraint",
                "{bad}"
            );
        }
        for bad in [
            "", "three", " 3", "3 ", "+3", "0x3", "03", "true", "\"3\"", "[3]", "1e999", "NaN",
            "3\n", "3,4",
        ] {
            assert_eq!(category(&r, &with("count", bad)), "param_type", "{bad:?}");
        }
        let long = "1".repeat(40);
        assert_eq!(
            r.render(&pairs(&[
                ("free", "x"),
                ("count", &long),
                ("flag", "true"),
                ("ratio", "1")
            ]))
            .unwrap_err()
            .category,
            "param_type"
        );
        for bad in ["", "True", "1", "yes", "true "] {
            assert_eq!(category(&r, &with("flag", bad)), "param_type", "{bad:?}");
        }
        assert_eq!(
            r.render(&pairs(&with("flag", "false"))).unwrap()[3],
            "false"
        );
    }

    #[test]
    fn control_and_bidirectional_characters_are_refused() {
        let r = recipe(TYPES);
        for bad in [
            "a\nb",
            "a\rb",
            "a\tb",
            "a\u{0}b",
            "a\u{1b}[31m",
            "a\u{7f}b",
            "a\u{85}b",
            "a\u{200b}b",
            "a\u{200e}b",
            "a\u{2028}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{feff}b",
        ] {
            let given = pairs(&[
                ("free", bad),
                ("count", "3"),
                ("flag", "true"),
                ("ratio", "1"),
            ]);
            assert_eq!(
                r.render(&given).unwrap_err().category,
                "param_constraint",
                "{bad:?}"
            );
        }
        let long = "a".repeat(257);
        let given = pairs(&[
            ("free", &long),
            ("count", "3"),
            ("flag", "true"),
            ("ratio", "1"),
        ]);
        assert_eq!(r.render(&given).unwrap_err().category, "param_constraint");
    }

    #[test]
    fn an_argument_that_is_not_printable_ascii_is_refused_by_name() {
        // The daemon refuses a display with such an argument, so the runner
        // refuses the value first, with a category of its own that names
        // the parameter and never the value.
        let r = recipe(TYPES);
        for bad in [
            "caf\u{e9}",
            "a\u{a0}b",
            "\u{3b1}\u{3b2}",
            "\u{4e2d}\u{6587}",
            "\u{1f600}",
        ] {
            let f = r.render(&pairs(&with("free", bad))).unwrap_err();
            assert_eq!(f.category, "param_not_ascii", "{bad:?}");
            assert_eq!(f.addresses, ["free"], "{bad:?}");
            assert_eq!(f.detail, None);
        }
        // Every printable ASCII character is allowed.
        let all: String = (0x20u8..=0x7e).map(char::from).collect();
        let args = r.render(&pairs(&with("free", "PLACEHOLDER"))).unwrap();
        assert_eq!(args[0], "PLACEHOLDER");
        let given = pairs(&[
            ("free", &all),
            ("count", "3"),
            ("flag", "true"),
            ("ratio", "0.5"),
        ]);
        assert_eq!(r.render(&given).unwrap()[0], all);
    }

    /// A recipe with no parameters, environment or result fields.
    const PLAIN: &str = "description = \"A test recipe\"\nprogram = \"/opt/example/tool\"\n\
                         args = []\nuser = \"recipe-example\"\n";

    #[test]
    fn a_definition_the_daemon_would_refuse_is_refused_at_load() {
        // The daemon's rule for a description: nothing a reader cannot see.
        // A no-break space and a variation selector pass the older rule
        // (`clean`) and would have had the daemon refuse the whole catalog.
        for bad in [
            "Delete\u{a0}one record",
            "Rotate logs\u{fe0f}",
            "a\u{3000}b",
            "a\u{2800}b",
        ] {
            let text = PLAIN.replace("A test recipe", bad);
            assert!(
                refused(&text).contains("description"),
                "{bad:?}: {}",
                refused(&text)
            );
        }
        // Other letters are still allowed in a description.
        Recipe::new(
            "r",
            &config(&PLAIN.replace("A test recipe", "Supprime un enregistrement \u{e9}")),
        )
        .unwrap();
        // A literal argument and a secret reference are shown to the
        // approver, who is shown printable ASCII only.
        let text = PLAIN.replace("args = []", "args = [\"--caf\u{e9}\"]");
        assert!(
            refused(&text).contains("printable ASCII"),
            "{}",
            refused(&text)
        );
        let text = format!("{PLAIN}[env]\nTOKEN = {{ secret = \"cl\u{e9}\" }}\n");
        assert!(
            refused(&text).contains("secret reference"),
            "{}",
            refused(&text)
        );
        let text = format!(
            "{PLAIN}[env]\nTOKEN = {{ secret = \"{}\" }}\n",
            "k".repeat(257)
        );
        assert!(
            refused(&text).contains("secret reference"),
            "{}",
            refused(&text)
        );
        Recipe::new(
            "r",
            &config(&format!(
                "{PLAIN}[env]\nTOKEN = {{ secret = \"{}\" }}\n",
                "k".repeat(256)
            )),
        )
        .unwrap();
        // A pattern or a choice the catalog could not carry.
        let param = |decl: &str| {
            PLAIN.replace("args = []", "args = [\"{p}\"]") + &format!("[params]\np = {decl}\n")
        };
        Recipe::new(
            "r",
            &config(&param("{ type = \"string\", one_of = [\"a\", \"b\"] }")),
        )
        .unwrap();
        let many: Vec<String> = (0..65).map(|i| format!("\"c{i}\"")).collect();
        let text = param(&format!(
            "{{ type = \"string\", one_of = [{}] }}",
            many.join(", ")
        ));
        assert!(refused(&text).contains("64 choices"), "{}", refused(&text));
        let text = param("{ type = \"string\", one_of = [\"a\u{200b}b\"] }");
        assert!(refused(&text).contains("64 choices"), "{}", refused(&text));
        let text = param("{ type = \"string\", pattern = \"^a\u{a0}b$\" }");
        assert!(refused(&text).contains("64 choices"), "{}", refused(&text));
    }

    #[test]
    fn the_catalog_entry_describes_the_recipe_and_holds_no_secret() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("tool");
        std::fs::write(&program, b"#!/bin/sh\n").unwrap();
        let text = DNS.replace(
            "/usr/local/lib/shoephone-recipes/dns-record-delete",
            &program.display().to_string(),
        );
        let r = recipe(&text);
        let entry = r.catalog_entry().unwrap();
        assert_eq!(entry.name, "dns-record-delete");
        assert_eq!(
            entry.description,
            "Delete one DNS record in the example zone"
        );
        assert_eq!(entry.definition, r.definition_digest().unwrap());
        assert_eq!(entry.timeout_minutes, 2);
        let json = serde_json::to_value(&entry.params).unwrap();
        assert_eq!(
            json,
            serde_json::json!([
                { "name": "name", "type": "string", "pattern": "^[a-z0-9-]{1,40}$",
                  "max_len": 256, "integer": false, "allow_leading_dash": false },
                { "name": "type", "type": "string", "one_of": ["A", "AAAA", "CNAME", "TXT"],
                  "max_len": 256, "integer": false, "allow_leading_dash": false },
            ])
        );
        // No program path, no environment name, no secret reference.
        let whole = serde_json::to_string(&entry).unwrap();
        for absent in ["tool", "DNS_TOKEN", "dns-zone-token", "recipe-dns"] {
            assert!(!whole.contains(absent), "{absent} in {whole}");
        }
        // The approver is shown the secret's name, once, sorted.
        assert_eq!(r.secret_names(), ["dns-zone-token"]);
        let two = recipe(&format!(
            "{text}SECOND = {{ secret = \"dns-zone-token\" }}\nPLAIN = {{ value = \"v\" }}\nA = {{ secret = \"a-key\" }}\n"
        ));
        assert_eq!(two.secret_names(), ["a-key", "dns-zone-token"]);
        // A program that cannot be read has no entry.
        std::fs::remove_file(&program).unwrap();
        assert_eq!(
            r.catalog_entry().unwrap_err().category,
            "recipe_program_unreadable"
        );
    }

    #[test]
    fn no_value_adds_an_argument_or_changes_another() {
        let r = recipe(TYPES);
        let base = r.render(&pairs(&TYPES_OK)).unwrap();
        for hostile in [
            "a b",
            "a --force",
            "a; rm -rf /",
            "$(id)",
            "`id`",
            "a' 'b",
            "a\" \"b",
            "{count}",
            "{flag} {ratio}",
            "a,b",
            "*",
            "",
            "--count",
            "\\",
            "%s%n",
        ] {
            let args = r.render(&pairs(&with("free", hostile))).unwrap();
            assert_eq!(args.len(), base.len(), "{hostile:?}");
            assert_eq!(args[0], hostile, "the value is one argument, untouched");
            assert_eq!(args[1..], base[1..], "{hostile:?} changed another argument");
        }
    }

    #[test]
    fn a_parameter_may_fill_two_arguments_and_literals_stay_literal() {
        let r = recipe(
            r#"
description = "Copy"
program = "/opt/example/copy"
args = ["{id}", "--to", "{id}", "literal"]
user = "recipe-example"
[params]
id = { type = "string", pattern = "[a-z]+" }
"#,
        );
        assert_eq!(
            r.render(&pairs(&[("id", "abc")])).unwrap(),
            ["abc", "--to", "abc", "literal"]
        );
    }

    // --- load-time refusals -------------------------------------------

    const BASE: &str = r#"
description = "Example"
program = "/opt/example/tool"
args = ["--id", "{id}"]
user = "recipe-example"
[params]
id = { type = "string", pattern = "[a-z]+" }
[env]
TOKEN = { secret = "example-token" }
[result]
snapshot = { pattern = "^[0-9a-f]{8}$" }
"#;

    #[test]
    fn the_base_definition_loads() {
        let r = recipe(BASE);
        assert_eq!(r.result()["snapshot"], "^[0-9a-f]{8}$");
        assert_eq!(r.source(), None);
        assert_eq!(r.description(), "Example");
        assert_eq!(r.program(), Path::new("/opt/example/tool"));
    }

    #[test]
    fn a_relative_or_indirect_program_is_refused() {
        for bad in [
            "tool",
            "./tool",
            "bin/tool",
            "../tool",
            "/opt/../bin/tool",
            "/opt/example/",
            "/opt/example/.",
            "/opt/./tool",
            "/./tool",
            "//opt/example/tool",
            "/opt//tool",
            "/",
            "",
            "~/tool",
        ] {
            let text = BASE.replace("/opt/example/tool", bad);
            assert!(refused(&text).contains("program"), "{bad:?}");
        }
    }

    #[test]
    fn a_placeholder_naming_no_parameter_is_refused() {
        let text = BASE.replace("\"{id}\"", "\"{id}\", \"{other}\"");
        assert!(refused(&text).contains("names no parameter"));
    }

    #[test]
    fn a_parameter_never_used_is_refused() {
        let text = BASE.replace("args = [\"--id\", \"{id}\"]", "args = [\"--id\"]");
        assert!(refused(&text).contains("never used"));
        let text = BASE.replace("args = [\"--id\", \"{id}\"]\n", "");
        assert!(refused(&text).contains("never used"));
    }

    #[test]
    fn a_placeholder_inside_an_argument_is_refused() {
        for bad in [
            "--id={id}",
            "{id}x",
            "x{id}",
            "{id}{id}",
            "{ id }",
            "{}",
            "{",
            "}",
            "{ID}",
            "{{id}}",
            "a{b",
        ] {
            let text = BASE.replace("\"{id}\"", &format!("\"{{id}}\", \"{bad}\""));
            assert!(refused(&text).contains("whole argument"), "{bad:?}");
        }
    }

    #[test]
    fn a_reserved_env_name_is_refused() {
        for bad in [
            "HOME",
            "TF_VAR_x",
            "TF_LOG",
            "TF_CLI_ARGS_plan",
            "TF_DATA_DIR",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "SHOEPHONE_RESULT_FD",
        ] {
            let text = BASE.replace("TOKEN =", &format!("{bad} ="));
            assert!(refused(&text).contains("reserved"), "{bad}");
        }
        for bad in ["\"A-B\"", "\"1A\"", "\"A B\"", "\"\""] {
            let text = BASE.replace("TOKEN =", &format!("{bad} ="));
            assert!(refused(&text).contains("env name"), "{bad}");
        }
        let text = BASE.replace("example-token", "");
        assert!(refused(&text).contains("unusable"));
        // Plain values and ordinary names are fine.
        let text = BASE.replace(
            "TOKEN = { secret = \"example-token\" }",
            "PATH = { value = \"/usr/bin:/bin\" }\nMY_TOKEN = { secret = \"example-token\" }",
        );
        assert!(Recipe::new("r", &config(&text)).is_ok());
    }

    #[test]
    fn a_root_user_is_refused() {
        for bad in ["root", "0", "", "Root", "a b", "user:group", "-u", "#0"] {
            let text = BASE.replace("recipe-example", bad);
            assert!(refused(&text).contains("user"), "{bad:?}");
        }
    }

    #[test]
    fn other_bad_definitions_are_refused() {
        let cases = [
            (BASE.replace("\"Example\"", "\"\""), "description"),
            (BASE.replace("\"Example\"", "\"a\\nb\""), "description"),
            (BASE.replace("\"Example\"", "\"a\\u202eb\""), "description"),
            (
                BASE.replace("user =", "timeout_minutes = 0\nuser ="),
                "timeout_minutes",
            ),
            (BASE.replace("\"--id\"", "\"\""), "argument"),
            (BASE.replace("\"--id\"", "\"a\\nb\""), "argument"),
            (BASE.replace("[a-z]+", "("), "pattern does not compile"),
            (
                BASE.replace("pattern = \"[a-z]+\"", "max_len = 3"),
                "exactly one",
            ),
            (
                BASE.replace(
                    "{ type = \"string\", pattern = \"[a-z]+\" }",
                    "{ type = \"list_of_strings\", pattern = \"a\" }",
                ),
                "string, number or bool",
            ),
            (
                BASE.replace(
                    "\"string\", pattern = \"[a-z]+\"",
                    "\"number\", min = 5, max = 1",
                ),
                "min is greater",
            ),
            (
                BASE.replace(
                    "\"string\", pattern = \"[a-z]+\"",
                    "\"bool\", integer = true",
                ),
                "does not apply",
            ),
            (BASE.replace("^[0-9a-f]{8}$", "("), "result snapshot"),
            (BASE.replace("snapshot =", "\"Bad-Name\" ="), "result name"),
        ];
        for (text, expected) in cases {
            let e = refused(&text);
            assert!(e.contains(expected), "{e} should mention {expected}");
        }
        let text = BASE.replace("id = {", "\"Id\" = {");
        assert!(refused(&text).contains("parameter name"));
        for bad in ["", ".", "..", "a/b", "a b"] {
            assert!(
                Recipe::new(bad, &config(BASE))
                    .unwrap_err()
                    .contains("name"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn unknown_keys_are_refused_by_the_parser() {
        for bad in [
            BASE.replace("user =", "shell = \"/bin/sh\"\nuser ="),
            BASE.replace(
                "pattern = \"[a-z]+\" }",
                "pattern = \"[a-z]+\", default = \"a\" }",
            ),
            BASE.replace(
                "pattern = \"[a-z]+\" }",
                "pattern = \"[a-z]+\", choices = [\"a\"] }",
            ),
            BASE.replace(
                "{ pattern = \"^[0-9a-f]{8}$\" }",
                "{ pattern = \"a\", secret = true }",
            ),
            BASE.replace("{ secret = \"example-token\" }", "{ param = \"id\" }"),
        ] {
            assert!(toml::from_str::<RecipeConfig>(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_source_is_parsed_and_checked_and_its_scope_needs_the_fetched_tree() {
        let text = format!(
            "{BASE}\n[source]\nremote = \"https://git.example.internal/site.git\"\nbranch = \"main\"\n"
        );
        let r = recipe(&text);
        assert_eq!(
            r.source(),
            Some(&RecipeSource {
                remote: "https://git.example.internal/site.git".into(),
                branch: "main".into(),
            })
        );
        assert_eq!(r.fetch_timeout(), std::time::Duration::from_secs(60));
        // B10: a recipe with a source gets a scope, and only with the
        // digest of a fetched tree in it. It can never be signed with
        // `tree=none`.
        let f = r
            .prepare(&pairs(&[("id", "abc")]), fresh_runner_nonce())
            .unwrap_err();
        assert_eq!(f.category, "recipe_tree_missing");
        for (from, to) in [
            ("\"main\"", "\"\""),
            ("\"main\"", "\"--upload-pack=x\""),
            (
                "\"https://git.example.internal/site.git\"",
                "\"-oProxyCommand=x\"",
            ),
            ("\"main\"", "\"a\\nb\""),
        ] {
            assert!(refused(&text.replace(from, to)).contains("source"), "{to}");
        }
        assert!(toml::from_str::<RecipeConfig>(&text.replace("branch =", "tag =")).is_err());
    }

    // --- digests ------------------------------------------------------

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn the_arguments_digest_matches_a_fixed_vector() {
        // Computed outside this code, from the text
        // "shoephone-recipe-args-v1\n6:--name\n8:old-host\n6:--type\n3:TXT\n".
        assert_eq!(
            args_digest(&strings(&["--name", "old-host", "--type", "TXT"])),
            "31e507c5fd6bb42ac3e6955f0f033b41c809059d00cd9a88e19026e2b40d3d72"
        );
        // "shoephone-recipe-args-v1\n": no arguments.
        assert_eq!(
            args_digest(&[]),
            "c495a658902c202b52d9cc71d6cdd533842fa77f68d4e15c0015324956df9c9a"
        );
        // Lengths are in bytes: "caf\u{e9}" is 5.
        assert_eq!(
            args_digest(&strings(&["caf\u{e9}"])),
            "5d1b0727bfb56191698da5bcc08d56ecdbf8e41b3a0a1dbc4c6ee8e30af206dd"
        );
    }

    #[test]
    fn different_argument_lists_never_share_a_digest() {
        let lists: Vec<Vec<&str>> = vec![
            vec![],
            vec![""],
            vec!["", ""],
            vec!["a"],
            vec!["a", "b"],
            vec!["b", "a"],
            vec!["ab"],
            vec!["a b"],
            vec!["a\nb"],
            vec!["a\n", "b"],
            vec!["a", "\nb"],
            vec!["a\n1:b"],
            vec!["a\n1:b\n"],
            vec!["a", "b\n"],
            vec!["a", "b", ""],
            vec!["\n"],
            vec!["\n", ""],
            vec!["", "\n"],
            vec!["1:a"],
            vec!["1:a\n1:b"],
            vec!["a\n", "1:b"],
            vec!["3:a\nb"],
            vec!["a:"],
            vec![":a"],
            vec!["10:aaaaaaaaaa"],
            vec!["aaaaaaaaaa"],
            vec!["shoephone-recipe-args-v1"],
        ];
        let mut seen: BTreeMap<String, &Vec<&str>> = BTreeMap::new();
        for list in &lists {
            let digest = args_digest(&strings(list));
            assert_eq!(digest.len(), 64);
            if let Some(other) = seen.insert(digest, list) {
                panic!("{list:?} and {other:?} share a digest");
            }
        }
    }

    /// A recipe whose program is a real file, so the digest can be computed.
    fn on_disk(dir: &Path, text: &str) -> Recipe {
        let program = dir.join("tool");
        if !program.exists() {
            std::fs::write(&program, b"#!/bin/sh\nexit 0\n").unwrap();
        }
        let text = text.replace("/opt/example/tool", program.to_str().unwrap());
        Recipe::new("example", &config(&text)).unwrap()
    }

    const FULL: &str = r#"
description = "Example"
program = "/opt/example/tool"
args = ["--id", "{id}", "--n", "{n}"]
user = "recipe-example"
timeout_minutes = 5
parallel = false
[params]
id = { type = "string", pattern = "[a-z]+", max_len = 20 }
n = { type = "number", min = 1, max = 9, integer = true }
[env]
TOKEN = { secret = "example-token" }
REGION = { value = "example-region-1" }
[result]
snapshot = { pattern = "^[0-9a-f]{8}$" }
"#;

    #[test]
    fn every_covered_part_of_a_definition_changes_its_digest() {
        let dir = tempfile::tempdir().unwrap();
        let base = on_disk(dir.path(), FULL).definition_digest().unwrap();
        assert_eq!(base.len(), 64);
        assert_eq!(
            on_disk(dir.path(), FULL).definition_digest().unwrap(),
            base,
            "the digest is stable"
        );
        let changes = [
            ("\"Example\"", "\"Example.\""),
            (
                "\"--id\", \"{id}\", \"--n\", \"{n}\"",
                "\"--n\", \"{n}\", \"--id\", \"{id}\"",
            ),
            ("\"--id\"", "\"--ID\""),
            ("\"--n\", \"{n}\"", "\"--n\", \"{n}\", \"--force\""),
            ("recipe-example", "recipe-other"),
            ("timeout_minutes = 5", "timeout_minutes = 6"),
            ("parallel = false", "parallel = true"),
            ("[a-z]+", "[a-z0-9]+"),
            ("max_len = 20", "max_len = 21"),
            ("max_len = 20", "max_len = 20, allow_leading_dash = true"),
            ("pattern = \"[a-z]+\"", "one_of = [\"a\"]"),
            ("min = 1", "min = 2"),
            ("max = 9", "max = 8"),
            ("integer = true", "integer = false"),
            (
                "type = \"number\", min = 1, max = 9, integer = true",
                "type = \"bool\"",
            ),
            ("example-token", "other-token"),
            ("TOKEN =", "OTHER_TOKEN ="),
            (
                "{ secret = \"example-token\" }",
                "{ value = \"example-token\" }",
            ),
            ("example-region-1", "example-region-2"),
            ("REGION = { value = \"example-region-1\" }\n", ""),
            ("^[0-9a-f]{8}$", "^[0-9a-f]{9}$"),
            ("snapshot =", "snapshot_id ="),
            ("[result]\nsnapshot = { pattern = \"^[0-9a-f]{8}$\" }\n", ""),
        ];
        let mut seen = BTreeSet::from([base.clone()]);
        for (from, to) in changes {
            assert!(FULL.contains(from), "{from}");
            let changed = on_disk(dir.path(), &FULL.replace(from, to))
                .definition_digest()
                .unwrap();
            assert!(
                seen.insert(changed),
                "changing {from:?} to {to:?} went unnoticed"
            );
        }
        // The parameter's name, the recipe's name, the program's path and a
        // source.
        let renamed = FULL.replace("{id}", "{key}").replace("id = {", "key = {");
        assert!(seen.insert(on_disk(dir.path(), &renamed).definition_digest().unwrap()));
        let program = dir.path().join("tool");
        let text = FULL.replace("/opt/example/tool", program.to_str().unwrap());
        let other_name = Recipe::new("example-2", &config(&text)).unwrap();
        assert!(seen.insert(other_name.definition_digest().unwrap()));
        let copy = dir.path().join("tool-copy");
        std::fs::copy(&program, &copy).unwrap();
        let moved = FULL.replace("/opt/example/tool", copy.to_str().unwrap());
        let moved = Recipe::new("example", &config(&moved)).unwrap();
        assert!(seen.insert(moved.definition_digest().unwrap()));
        let sourced = format!(
            "{FULL}[source]\nremote = \"https://git.example.internal/a.git\"\nbranch = \"main\"\n"
        );
        assert!(seen.insert(on_disk(dir.path(), &sourced).definition_digest().unwrap()));
        let rebranched = sourced.replace("\"main\"", "\"release\"");
        assert!(
            seen.insert(
                on_disk(dir.path(), &rebranched)
                    .definition_digest()
                    .unwrap()
            )
        );
    }

    #[test]
    fn an_equal_definition_written_differently_keeps_its_digest() {
        let dir = tempfile::tempdir().unwrap();
        let base = on_disk(dir.path(), FULL).definition_digest().unwrap();
        // Defaults written out, tables reordered, numbers as floats.
        let same = r#"
user = "recipe-example"
program = "/opt/example/tool"
description = "Example"
timeout_minutes = 5
args = ["--id", "{id}", "--n", "{n}"]
[result]
snapshot = { pattern = "^[0-9a-f]{8}$" }
[env]
REGION = { value = "example-region-1" }
TOKEN = { secret = "example-token" }
[params]
n = { integer = true, max = 9.0, min = 1.0, type = "number", allow_leading_dash = false }
id = { max_len = 20, pattern = "[a-z]+", type = "string" }
"#;
        assert_eq!(on_disk(dir.path(), same).definition_digest().unwrap(), base);
    }

    #[test]
    fn the_program_files_contents_change_the_definition_digest() {
        let dir = tempfile::tempdir().unwrap();
        let r = on_disk(dir.path(), FULL);
        let before = r.definition_digest().unwrap();
        std::fs::write(dir.path().join("tool"), b"#!/bin/sh\nexit 1\n").unwrap();
        let after = r.definition_digest().unwrap();
        assert_ne!(before, after);
        std::fs::write(dir.path().join("tool"), b"#!/bin/sh\nexit 0\n").unwrap();
        assert_eq!(r.definition_digest().unwrap(), before);
    }

    #[test]
    fn a_missing_or_irregular_program_has_no_digest() {
        let dir = tempfile::tempdir().unwrap();
        let r = on_disk(dir.path(), FULL);
        std::fs::remove_file(dir.path().join("tool")).unwrap();
        let f = r.definition_digest().unwrap_err();
        assert_eq!(f.category, "recipe_program_unreadable");
        assert!(f.addresses.is_empty() && f.detail.is_none());
        std::fs::create_dir(dir.path().join("tool")).unwrap();
        assert_eq!(
            r.definition_digest().unwrap_err().category,
            "recipe_program_unreadable"
        );
        let f = r
            .prepare(&pairs(&[("id", "abc"), ("n", "2")]), fresh_runner_nonce())
            .unwrap_err();
        assert_eq!(f.category, "recipe_program_unreadable");
    }

    #[test]
    fn the_canonical_definition_is_versioned_and_holds_no_secret_value() {
        let text = recipe(FULL).definition_text(&"0".repeat(64));
        let (header, json) = text.split_once('\n').unwrap();
        assert_eq!(header, "shoephone-recipe-definition-v1");
        assert!(text.ends_with("}\n"));
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(v["recipe"], "dns-record-delete");
        assert_eq!(v["program_sha256"], "0".repeat(64));
        assert_eq!(v["env"]["TOKEN"]["secret"], "example-token");
        assert_eq!(v["env"]["REGION"]["value"], "example-region-1");
        assert_eq!(v["params"]["id"]["max_len"], 20);
        assert_eq!(v["params"]["n"]["integer"], true);
        assert_eq!(v["source"], serde_json::Value::Null);
        assert!(json.starts_with("{\"recipe\":\"dns-record-delete\",\"description\":"));
    }

    // --- the scope ----------------------------------------------------

    #[test]
    fn a_scope_pins_a_tree_exactly_when_the_recipe_has_a_source() {
        let dir = tempfile::tempdir().unwrap();
        let sourced = format!(
            "{FULL}[source]\nremote = \"https://git.example.internal/a.git\"\nbranch = \"main\"\n"
        );
        let with = on_disk(dir.path(), &sourced);
        let without = on_disk(dir.path(), FULL);
        let given = pairs(&[("id", "abc"), ("n", "2")]);
        let tree = "c".repeat(64);
        let nonce = fresh_runner_nonce;
        // A source and its tree: the digest is in the scope and so in the
        // signed bytes.
        let p = with
            .prepare_at(&given, nonce(), Some(tree.clone()))
            .unwrap();
        assert_eq!(p.scope.tree.as_deref(), Some(tree.as_str()));
        let bytes = p.scope.bytes_to_sign("n1").unwrap();
        assert!(
            String::from_utf8_lossy(&bytes).contains(&format!("\ntree={tree}\n")),
            "the tree is signed"
        );
        // Neither mismatch gets a scope, whichever way it is asked.
        let category = |r: &Recipe, tree: Option<String>| {
            r.prepare_at(&given, nonce(), tree).unwrap_err().category
        };
        assert_eq!(category(&with, None), "recipe_tree_missing");
        assert_eq!(
            with.prepare(&given, nonce()).unwrap_err().category,
            "recipe_tree_missing"
        );
        assert_eq!(category(&without, Some(tree)), "recipe_tree_unexpected");
        assert_eq!(
            without
                .prepare_at(&given, nonce(), None)
                .unwrap()
                .scope
                .tree,
            None
        );
        // A tree that is not a digest is not a well-formed scope.
        assert_eq!(
            category(&with, Some("none".into())),
            "recipe_scope_malformed"
        );
        // The fetch's time limit is not part of what is signed.
        let slower = sourced.replace(
            "branch = \"main\"",
            "branch = \"main\"\nfetch_timeout_seconds = 200",
        );
        let slower = on_disk(dir.path(), &slower);
        assert_eq!(slower.fetch_timeout(), std::time::Duration::from_secs(200));
        assert_eq!(
            slower.definition_digest().unwrap(),
            with.definition_digest().unwrap()
        );
    }

    #[test]
    fn a_source_remote_branch_and_time_limit_are_checked_at_load() {
        let text = |remote: &str, more: &str| {
            format!("{BASE}\n[source]\nremote = {remote:?}\nbranch = \"main\"\n{more}")
        };
        for ok in [
            "https://git.example.internal/site.git",
            "file:///srv/git/site.git",
            "/srv/git/site.git",
        ] {
            assert!(recipe(&text(ok, "")).source().is_some(), "{ok}");
        }
        // A remote that carries a credential is refused, and the message
        // does not repeat it: this text goes to a console and into logs.
        for bad in [
            "https://deploy:example-token-value@git.example.internal/site.git",
            "https://example-token-value@git.example.internal/site.git",
            "ssh://git:example-token-value@git.example.internal/site.git",
            "https://git.example.internal/site.git?private_token=example-token-value",
            "https://git.example.internal/site.git#example-token-value",
        ] {
            let message = refused(&text(bad, ""));
            assert!(message.contains("source remote"), "{message}");
            assert!(!message.contains("example-token-value"), "{message}");
        }
        for bad in [
            "http://git.example.internal/site.git",
            "git://git.example.internal/site.git",
            // No key is handled for a fetch, so no ssh remote loads.
            "ssh://git@git.example.internal/site.git",
            "git@git.example.internal:team/site.git",
            "ext::sh -c 'touch x'",
            "relative/site.git",
        ] {
            assert!(refused(&text(bad, "")).contains("source remote"), "{bad}");
        }
        let ok = "https://git.example.internal/site.git";
        for branch in ["main:refs/heads/x", "a b", "refs/*", "a..b"] {
            let message = refused(&text(ok, "").replace("\"main\"", &format!("{branch:?}")));
            assert!(message.contains("source branch"), "{message}");
        }
        // One fetch and export may hold the loop five minutes in all, which
        // leaves 220 s for the fetch itself.
        assert_eq!(max_fetch_timeout_seconds(), 220);
        for seconds in ["0", "221", "600"] {
            let message = refused(&text(ok, &format!("fetch_timeout_seconds = {seconds}\n")));
            assert!(message.contains("fetch_timeout_seconds"), "{message}");
        }
        for seconds in ["1", "220"] {
            recipe(&text(ok, &format!("fetch_timeout_seconds = {seconds}\n")));
        }
    }

    #[test]
    fn prepare_builds_a_well_formed_scope_bound_to_the_values() {
        let dir = tempfile::tempdir().unwrap();
        let r = on_disk(dir.path(), FULL);
        let nonce = fresh_runner_nonce();
        let given = pairs(&[("id", "abc"), ("n", "2")]);
        let p = r.prepare(&given, nonce.clone()).unwrap();
        assert_eq!(p.args, ["--id", "abc", "--n", "2"]);
        assert!(p.scope.is_well_formed());
        assert_eq!(p.scope.recipe, "example");
        assert_eq!(p.scope.definition, r.definition_digest().unwrap());
        assert_eq!(p.scope.args, args_digest(&p.args));
        assert_eq!(p.scope.tree, None);
        assert_eq!(p.scope.runner_nonce, nonce);
        assert!(p.scope.bytes_to_sign("n1").is_some());

        // The same request again gives the same scope; another value, or a
        // changed program, gives another.
        assert_eq!(r.prepare(&given, nonce.clone()).unwrap(), p);
        let other = r
            .prepare(&pairs(&[("id", "abd"), ("n", "2")]), nonce.clone())
            .unwrap();
        assert_ne!(other.scope.args, p.scope.args);
        assert_eq!(other.scope.definition, p.scope.definition);
        std::fs::write(dir.path().join("tool"), b"changed").unwrap();
        let changed = r.prepare(&given, nonce.clone()).unwrap();
        assert_ne!(changed.scope.definition, p.scope.definition);
        assert_eq!(changed.scope.args, p.scope.args);

        // A bad value is refused before the program is read.
        std::fs::remove_file(dir.path().join("tool")).unwrap();
        let f = r
            .prepare(&pairs(&[("id", "ABC"), ("n", "2")]), nonce.clone())
            .unwrap_err();
        assert_eq!(f.category, "param_constraint");
        // A runner nonce of the wrong shape gets no scope.
        std::fs::write(dir.path().join("tool"), b"x").unwrap();
        let f = r.prepare(&given, "short".into()).unwrap_err();
        assert_eq!(f.category, "recipe_scope_malformed");
    }

    #[test]
    fn runner_nonces_are_256_bits_of_hex_and_differ() {
        let a = fresh_runner_nonce();
        let b = fresh_runner_nonce();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(a, b);
    }

    // --- the parameters text ------------------------------------------

    #[test]
    fn parameters_text_is_one_pair_per_line() {
        assert_eq!(parse_params("").unwrap(), []);
        assert_eq!(parse_params("\n").unwrap(), []);
        assert_eq!(
            parse_params("name=old-host\ntype=A").unwrap(),
            pairs(&[("name", "old-host"), ("type", "A")])
        );
        assert_eq!(
            parse_params("a=b=c\nempty=\n").unwrap(),
            pairs(&[("a", "b=c"), ("empty", "")])
        );
        // Duplicates survive parsing, so `render` can refuse them.
        let given = parse_params("name=a\nname=b\ntype=A").unwrap();
        assert_eq!(
            recipe(DNS).render(&given).unwrap_err().category,
            "param_duplicate"
        );
        // A carriage return stays in the value and fails its constraint.
        let given = parse_params("name=a\r\ntype=A\r\n").unwrap();
        assert_eq!(
            recipe(DNS).render(&given).unwrap_err().category,
            "param_constraint"
        );
        for bad in ["name", "a=b\n\nc=d", "a=b\n\n", "\na=b", "=\nx"] {
            assert_eq!(
                parse_params(bad).unwrap_err().category,
                "params_malformed",
                "{bad:?}"
            );
        }
        let big = format!("a={}", "x".repeat(MAX_PARAMS_BYTES));
        assert_eq!(parse_params(&big).unwrap_err().category, "params_too_large");
        let many = "a=b\n".repeat(MAX_PARAMS + 1);
        assert_eq!(
            parse_params(&many).unwrap_err().category,
            "params_too_large"
        );
        assert_eq!(
            parse_params(&"a=b\n".repeat(MAX_PARAMS)).unwrap().len(),
            MAX_PARAMS
        );
    }
}
