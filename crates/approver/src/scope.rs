// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The scopes an approver signs for Terraform trust and apply grants.
//!
//! Same discipline as [`crate::grant::Scope`]: the bytes are versioned and
//! line-oriented, the approver's device signs the SHA-256 of them (see
//! [`challenge_of`]), and the nonce is the last line so a signature over a
//! scope cannot be replayed under another nonce. `bytes_to_sign` returns
//! `None` unless `is_well_formed` holds, in release builds too: the project is
//! an ASCII slug, digests are exactly 64 lowercase hex characters (`none`
//! stands for an absent one), and free text such as an address (see
//! [`address_text`]) is non-empty with no control, line-separator or
//! bidirectional-control character, so no field can forge another line or
//! disguise what the approver reads. The shared vectors in
//! `tests/fixtures/job-scope-vectors.json` pin these formats for the app.

use std::fmt::Write as _;

/// SHA-256 of `bytes`: the WebAuthn challenge for a scope's signed bytes.
pub fn challenge_of(bytes: &[u8]) -> [u8; 32] {
    use ssh_key::sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// True for free text safe to put on a line the approver reads: non-empty,
/// with no control character, Unicode line or paragraph separator, NEL, or
/// bidirectional mark, embedding, override or isolate.
pub fn clean(s: &str) -> bool {
    !s.is_empty()
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{85}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
}

/// `^[A-Za-z0-9._-]{1,64}$`, ASCII only.
pub fn slug(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn opt_digest(s: &Option<String>) -> bool {
    s.as_deref().is_none_or(digest)
}

/// What the approver trusts when they approve a Terraform code change.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TrustScope {
    pub project: String,
    /// Digest of the previously trusted candidate, if any.
    pub baseline: Option<String>,
    pub candidate: String,
    pub diff: String,
    pub schema: String,
    pub policy_version: u32,
    pub files_changed: u32,
    pub lines_added: u32,
    pub lines_removed: u32,
    pub schema_changed: bool,
    /// The runner's own nonce, from a runner that checks the approval
    /// itself. With it the signed bytes are `shoephone-trust-v2`; without
    /// it they are `shoephone-trust-v1`, byte for byte as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_nonce: Option<String>,
}

impl TrustScope {
    /// True when every field is safe to put on a line of the signed bytes:
    /// the project is an ASCII slug (`[A-Za-z0-9._-]`, 1 to 64 characters) and
    /// every digest is exactly 64 lowercase hex characters. Without this, a
    /// field holding a newline could forge another line and two scopes would
    /// sign alike.
    pub fn is_well_formed(&self) -> bool {
        slug(&self.project)
            && opt_digest(&self.baseline)
            && digest(&self.candidate)
            && digest(&self.diff)
            && digest(&self.schema)
            && opt_digest(&self.runner_nonce)
    }

    /// The exact bytes the approver's device signs, ending in the nonce, or
    /// `None` if the scope is not [well formed](Self::is_well_formed).
    pub fn bytes_to_sign(&self, nonce: &str) -> Option<Vec<u8>> {
        if !self.is_well_formed() {
            return None;
        }
        let version = if self.runner_nonce.is_some() { 2 } else { 1 };
        let runner_nonce = self
            .runner_nonce
            .as_ref()
            .map(|n| format!("runner_nonce={n}\n"))
            .unwrap_or_default();
        Some(
            format!(
                "shoephone-trust-v{version}\nproject={}\nbaseline={}\ncandidate={}\ndiff={}\n\
             schema={}\npolicy={}\nfiles={}\nadded={}\nremoved={}\n\
             schema_changed={}\n{runner_nonce}nonce={}\n",
                self.project,
                self.baseline.as_deref().unwrap_or("none"),
                self.candidate,
                self.diff,
                self.schema,
                self.policy_version,
                self.files_changed,
                self.lines_added,
                self.lines_removed,
                u8::from(self.schema_changed),
                nonce,
            )
            .into_bytes(),
        )
    }
}

/// What the approver permits when they approve a recipe run.
///
/// `args` is the digest of the rendered argument list and `tree` the digest of
/// the pinned source tree, or `None` for a recipe that has none.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecipeScope {
    pub recipe: String,
    pub definition: String,
    pub args: String,
    pub tree: Option<String>,
    /// The runner's own nonce, so the runner can tell its scope from another.
    pub runner_nonce: String,
}

impl RecipeScope {
    /// True when every field is safe to put on a line of the signed bytes:
    /// the recipe name is an ASCII slug like a project name and every digest,
    /// the runner nonce included, is exactly 64 lowercase hex characters.
    pub fn is_well_formed(&self) -> bool {
        slug(&self.recipe)
            && digest(&self.definition)
            && digest(&self.args)
            && opt_digest(&self.tree)
            && digest(&self.runner_nonce)
    }

    /// The exact bytes the approver's device signs, ending in the daemon's
    /// nonce, or `None` if the scope is not [well formed](Self::is_well_formed).
    pub fn bytes_to_sign(&self, nonce: &str) -> Option<Vec<u8>> {
        if !self.is_well_formed() {
            return None;
        }
        Some(
            format!(
                "shoephone-recipe-v1\nrecipe={}\ndefinition={}\nargs={}\ntree={}\n\
             runner_nonce={}\nnonce={}\n",
                self.recipe,
                self.definition,
                self.args,
                self.tree.as_deref().unwrap_or("none"),
                self.runner_nonce,
                nonce,
            )
            .into_bytes(),
        )
    }
}

/// Whether the previously applied state is known to match the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum BaselineStatus {
    None,
    Applied,
    Uncertain,
}

impl BaselineStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Applied => "applied",
            Self::Uncertain => "uncertain",
        }
    }
}

/// Planned changes by kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Counts {
    pub create: u32,
    pub update: u32,
    pub replace: u32,
    pub delete: u32,
}

/// What the approver permits when they approve a Terraform apply.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ApplyScope {
    pub project: String,
    pub revision: String,
    pub schema: String,
    pub manifest: String,
    pub baseline_manifest: Option<String>,
    pub baseline_status: BaselineStatus,
    pub plan: String,
    pub destructive: bool,
    pub counts: Counts,
    /// Digest of [`address_text`].
    pub addresses: String,
}

impl ApplyScope {
    /// True when every field is safe to put on a line of the signed bytes;
    /// see [`TrustScope::is_well_formed`].
    pub fn is_well_formed(&self) -> bool {
        slug(&self.project)
            && digest(&self.revision)
            && digest(&self.schema)
            && digest(&self.manifest)
            && opt_digest(&self.baseline_manifest)
            && digest(&self.plan)
            && digest(&self.addresses)
    }

    /// The exact bytes the approver's device signs, ending in the nonce, or
    /// `None` if the scope is not [well formed](Self::is_well_formed).
    pub fn bytes_to_sign(&self, nonce: &str) -> Option<Vec<u8>> {
        if !self.is_well_formed() {
            return None;
        }
        Some(
            format!(
                "shoephone-apply-v1\nproject={}\nrevision={}\nschema={}\nmanifest={}\n\
             baseline_manifest={}\nbaseline_status={}\nplan={}\ndestructive={}\n\
             create={}\nupdate={}\nreplace={}\ndelete={}\naddresses={}\nnonce={}\n",
                self.project,
                self.revision,
                self.schema,
                self.manifest,
                self.baseline_manifest.as_deref().unwrap_or("none"),
                self.baseline_status.as_str(),
                self.plan,
                u8::from(self.destructive),
                self.counts.create,
                self.counts.update,
                self.counts.replace,
                self.counts.delete,
                self.addresses,
                nonce,
            )
            .into_bytes(),
        )
    }
}

/// One planned change's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Create,
    Update,
    Replace,
    Delete,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Replace => "replace",
            Self::Delete => "delete",
        }
    }
}

/// One `"{action} {address}\n"` line per change, in the order given. `None`
/// if any address is empty or contains a control character, a Unicode line
/// separator or a bidirectional control character, since it could then forge
/// a line of the text or disguise it.
pub fn address_text(changes: &[(Action, String)]) -> Option<String> {
    let mut out = String::new();
    for (action, address) in changes {
        if !clean(address) {
            return None;
        }
        let _ = writeln!(out, "{} {}", action.as_str(), address);
    }
    Some(out)
}

const ARGS_HEADER: &[u8] = b"shoephone-recipe-args-v1\n";

/// The SHA-256 of a rendered argument list. The hashed text is the line
/// `shoephone-recipe-args-v1`, then one line per argument:
/// `<length in bytes>:<argument>` and a newline. The length makes the text
/// unambiguous, so an argument that contains a newline cannot produce the
/// text of two arguments.
pub fn args_digest(args: &[String]) -> String {
    use ssh_key::sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(ARGS_HEADER);
    for arg in args {
        hash.update(format!("{}:", arg.len()).as_bytes());
        hash.update(arg.as_bytes());
        hash.update(b"\n");
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_text_is_one_line_per_change() {
        let text = address_text(&[
            (Action::Create, "a.b".into()),
            (Action::Replace, "c.d[0]".into()),
            (Action::Delete, "e.f".into()),
            (Action::Update, "g.h".into()),
        ]);
        assert_eq!(
            text.as_deref(),
            Some("create a.b\nreplace c.d[0]\ndelete e.f\nupdate g.h\n")
        );
        assert_eq!(address_text(&[]).as_deref(), Some(""));
    }

    #[test]
    fn address_with_newline_is_refused() {
        assert_eq!(
            address_text(&[(Action::Create, "a.b\nupdate x".into())]),
            None
        );
        assert_eq!(address_text(&[(Action::Create, String::new())]), None);
    }

    fn trust() -> TrustScope {
        TrustScope {
            project: "p".into(),
            baseline: None,
            candidate: "a".repeat(64),
            diff: "b".repeat(64),
            schema: "c".repeat(64),
            policy_version: 1,
            files_changed: 1,
            lines_added: 1,
            lines_removed: 0,
            schema_changed: false,
            runner_nonce: None,
        }
    }

    #[test]
    fn scope_with_newline_in_project_is_not_well_formed() {
        assert!(trust().is_well_formed());
        let mut t = trust();
        t.project = "x\nbaseline=none".into();
        assert!(!t.is_well_formed());
        t.project = String::new();
        assert!(!t.is_well_formed());
    }

    fn apply() -> ApplyScope {
        ApplyScope {
            project: "p".into(),
            revision: "a".repeat(64),
            schema: "b".repeat(64),
            manifest: "c".repeat(64),
            baseline_manifest: None,
            baseline_status: BaselineStatus::None,
            plan: "d".repeat(64),
            destructive: false,
            counts: Counts {
                create: 0,
                update: 0,
                replace: 0,
                delete: 0,
            },
            addresses: "e".repeat(64),
        }
    }

    #[test]
    fn malformed_scope_has_no_bytes_to_sign() {
        assert!(trust().bytes_to_sign("n").is_some());
        assert!(apply().bytes_to_sign("n").is_some());
        let mut t = trust();
        t.candidate = "abc".into();
        assert_eq!(t.bytes_to_sign("n"), None);
        let mut a = apply();
        a.project = "x\nrevision=y".into();
        assert_eq!(a.bytes_to_sign("n"), None);
    }

    #[test]
    fn project_outside_slug_charset_is_not_well_formed() {
        for bad in ["a b", "a=b", "a/b", "caf\u{e9}", &"a".repeat(65)] {
            let mut t = trust();
            t.project = bad.into();
            assert!(!t.is_well_formed(), "trust accepted {bad:?}");
            let mut a = apply();
            a.project = bad.into();
            assert!(!a.is_well_formed(), "apply accepted {bad:?}");
        }
        for good in ["p", "infra-web", "a.b_c-1", &"a".repeat(64)] {
            let mut t = trust();
            t.project = good.into();
            assert!(t.is_well_formed(), "trust refused {good:?}");
        }
    }

    fn recipe() -> RecipeScope {
        RecipeScope {
            recipe: "rotate-logs".into(),
            definition: "a".repeat(64),
            args: "b".repeat(64),
            tree: None,
            runner_nonce: "c".repeat(64),
        }
    }

    #[test]
    fn recipe_bytes_have_the_fields_in_order_with_the_nonce_last() {
        let mut scope = recipe();
        let expected = |tree: &str| {
            format!(
                "shoephone-recipe-v1\nrecipe=rotate-logs\ndefinition={}\nargs={}\n\
                 tree={tree}\nrunner_nonce={}\nnonce=n1\n",
                "a".repeat(64),
                "b".repeat(64),
                "c".repeat(64),
            )
            .into_bytes()
        };
        assert_eq!(scope.bytes_to_sign("n1"), Some(expected("none")));
        scope.tree = Some("d".repeat(64));
        assert_eq!(scope.bytes_to_sign("n1"), Some(expected(&"d".repeat(64))));
    }

    #[test]
    fn recipe_name_follows_the_project_slug_rule() {
        for bad in [
            "",
            "a b",
            "a=b",
            "a/b",
            "a\nargs=x",
            "caf\u{e9}",
            &"a".repeat(65),
        ] {
            let mut s = recipe();
            s.recipe = bad.into();
            assert!(!s.is_well_formed(), "accepted {bad:?}");
            assert_eq!(s.bytes_to_sign("n"), None);
        }
        for good in ["r", "rotate-logs", "a.b_c-1", &"a".repeat(64)] {
            let mut s = recipe();
            s.recipe = good.into();
            assert!(s.is_well_formed(), "refused {good:?}");
        }
    }

    #[test]
    fn recipe_digests_must_be_64_lowercase_hex() {
        for field in 0..4 {
            for bad in ["", "abc", &"A".repeat(64), &"g".repeat(64), &"a".repeat(65)] {
                let mut s = recipe();
                match field {
                    0 => s.definition = bad.into(),
                    1 => s.args = bad.into(),
                    2 => s.tree = Some(bad.into()),
                    _ => s.runner_nonce = bad.into(),
                }
                assert_eq!(s.bytes_to_sign("n"), None, "field {field} accepted {bad:?}");
            }
        }
        let mut s = recipe();
        s.tree = Some("none".into());
        assert_eq!(
            s.bytes_to_sign("n"),
            None,
            "the literal is written by None only"
        );
    }

    #[test]
    fn address_with_unicode_line_separator_is_refused() {
        assert_eq!(
            address_text(&[(Action::Create, "a.b\u{2028}update x".into())]),
            None
        );
        assert_eq!(
            address_text(&[(Action::Create, "a.b\u{85}update x".into())]),
            None
        );
    }

    #[test]
    fn address_with_bidi_override_is_refused() {
        for c in ['\u{202e}', '\u{200e}', '\u{2066}', '\u{2069}'] {
            assert_eq!(
                address_text(&[(Action::Create, format!("a.b{c}x"))]),
                None,
                "{c:?}"
            );
        }
    }

    #[test]
    fn scope_with_short_digest_is_not_well_formed() {
        let mut t = trust();
        t.candidate = "abc".into();
        assert!(!t.is_well_formed());
        let mut t = trust();
        t.baseline = Some("A".repeat(64));
        assert!(!t.is_well_formed());
    }
}
