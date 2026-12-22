// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Reads `terraform show -json <planfile>` into the change list the approver
//! signs, and turns `terraform -json` diagnostic streams into failure
//! categories. Diagnostic text can carry credentials, so a [`Failure`] gets
//! resource addresses and, for a failed plan only, each error's cleaned and
//! bounded text (see [`categorize`]).

use crate::job::Failure;
use crate::scope::{Action, Counts};
use crate::text::{MAX_FAILURE_ERRORS, clean_error};

/// The longest resource address the runner accepts.
const MAX_ADDRESS_CHARS: usize = 512;
/// The most addresses a failure carries.
const MAX_FAILURE_ADDRESSES: usize = 50;

/// The single source for the scope's counts, destructive flag and address
/// text. A `Summary` that exists has valid address text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub counts: Counts,
    pub changes: Vec<(Action, String)>,
    pub destructive: bool,
}

impl Summary {
    /// The signed address text for the changes.
    pub fn address_text(&self) -> Option<String> {
        crate::scope::address_text(&self.changes)
    }
}

/// Which Terraform step a diagnostic stream came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Init,
    Plan,
    Apply,
}

fn refuse(category: &str) -> Failure {
    Failure {
        category: category.to_string(),
        addresses: Vec::new(),
        detail: None,
        errors: Vec::new(),
    }
}

/// Maps a Terraform action list. `Ok(None)` is a change to skip; an
/// unrecognized list is an error, never a silent skip.
fn map_actions(value: Option<&serde_json::Value>) -> Result<Option<Action>, Failure> {
    let list: Vec<&str> = value
        .and_then(|v| v.as_array())
        .map(|a| a.iter().map(|x| x.as_str().unwrap_or("")).collect())
        .ok_or_else(|| refuse("plan_unknown_action"))?;
    match list.as_slice() {
        ["create"] => Ok(Some(Action::Create)),
        ["update"] => Ok(Some(Action::Update)),
        ["delete"] => Ok(Some(Action::Delete)),
        ["delete", "create"] | ["create", "delete"] => Ok(Some(Action::Replace)),
        ["no-op"] | ["read"] => Ok(None),
        _ => Err(refuse("plan_unknown_action")),
    }
}

fn rank(action: Action) -> u8 {
    match action {
        Action::Delete => 0,
        Action::Replace => 1,
        Action::Create => 2,
        Action::Update => 3,
    }
}

/// Reads `terraform show -json` output into the change list. Resource
/// changes and non-no-op output changes both count. A resource being
/// imported (`plan_import_refused`) or moved from another address
/// (`plan_move_refused`) refuses the plan (Ruling 35).
pub fn summarize(show_json: &str) -> Result<Summary, Failure> {
    let root: serde_json::Value =
        serde_json::from_str(show_json).map_err(|_| refuse("plan_unreadable"))?;
    let mut changes: Vec<(Action, String)> = Vec::new();
    if let Some(list) = root.get("resource_changes").filter(|v| !v.is_null()) {
        let list = list.as_array().ok_or_else(|| refuse("plan_unreadable"))?;
        for rc in list {
            // The signed format has no word for an import or a move, so
            // either would change state unseen; refuse before a no-op skip.
            if rc
                .get("change")
                .and_then(|c| c.get("importing"))
                .is_some_and(|v| !v.is_null())
            {
                return Err(refuse("plan_import_refused"));
            }
            if rc.get("previous_address").is_some_and(|v| !v.is_null()) {
                return Err(refuse("plan_move_refused"));
            }
            let Some(action) = map_actions(rc.get("change").and_then(|c| c.get("actions")))? else {
                continue;
            };
            let address = rc
                .get("address")
                .and_then(|a| a.as_str())
                .ok_or_else(|| refuse("plan_address_refused"))?;
            if address.chars().count() > MAX_ADDRESS_CHARS {
                return Err(refuse("plan_address_refused"));
            }
            changes.push((action, address.to_string()));
        }
    }
    if let Some(outputs) = root.get("output_changes").filter(|v| !v.is_null()) {
        let outputs = outputs
            .as_object()
            .ok_or_else(|| refuse("plan_unreadable"))?;
        for (name, oc) in outputs {
            let Some(action) = map_actions(oc.get("actions"))? else {
                continue;
            };
            let address = format!("output.{name}");
            if address.chars().count() > MAX_ADDRESS_CHARS {
                return Err(refuse("plan_address_refused"));
            }
            changes.push((action, address));
        }
    }
    changes.sort_by(|a, b| (rank(a.0), &a.1).cmp(&(rank(b.0), &b.1)));
    if crate::scope::address_text(&changes).is_none() {
        return Err(refuse("plan_address_refused"));
    }
    let mut counts = Counts {
        create: 0,
        update: 0,
        replace: 0,
        delete: 0,
    };
    for (action, _) in &changes {
        match action {
            Action::Create => counts.create += 1,
            Action::Update => counts.update += 1,
            Action::Replace => counts.replace += 1,
            Action::Delete => counts.delete += 1,
        }
    }
    let destructive = counts.delete > 0 || counts.replace > 0;
    Ok(Summary {
        counts,
        changes,
        destructive,
    })
}

/// Parts of a Terraform summary that mark an error whose detail the
/// configuration's author wrote or can steer: the `error_message` of a
/// precondition, postcondition, check or variable validation, and a
/// function's complaint about its arguments. Compared in lower case.
const AUTHOR_WRITTEN_SUMMARIES: [&str; 6] = [
    "condition failed",
    "assertion failed",
    "invalid value for",
    "function call",
    "function argument",
    "error message",
];

/// True when an error with this summary has a detail the configuration's
/// author wrote or can steer (see [`AUTHOR_WRITTEN_SUMMARIES`]). Such a
/// detail never leaves the runner: a configuration could put an encoded
/// secret in it, which the check for resolved secrets would not recognize.
fn author_written(summary: &str) -> bool {
    let lower = summary.to_ascii_lowercase();
    AUTHOR_WRITTEN_SUMMARIES.iter().any(|m| lower.contains(m))
}

/// Turns a `terraform -json` diagnostic stream into a failure. Each
/// diagnostic's `address` is kept. For `Init` and `Plan`, which end the job
/// `plan_failed` before anyone is asked to approve, each diagnostic with
/// severity `error` also yields one text, `<address>: <summary>: <detail>`
/// with empty parts left out, cleaned by [`crate::text::clean_error`], at
/// most [`MAX_FAILURE_ERRORS`] of them with empty and repeated ones dropped
/// (decided 2026-12-21, so the agent need not ask the operator to read the
/// runner's log). `Apply` never carries text. No file name or snippet is
/// copied, and the detail is left out when the summary says the
/// configuration's author wrote it (see [`author_written`]). The text can echo a value a provider put in its message, so the
/// caller must pass the failure through `Resolved::scrub`.
#[cfg(test)]
pub fn categorize(diagnostics_jsonl: &str, phase: Phase) -> Failure {
    categorize_masked(diagnostics_jsonl, phase, &|_| false)
}

/// [`categorize`] for the runner: an error whose text `reveals` a resolved
/// secret is left out. The check runs on the text as Terraform wrote it,
/// before it is cleaned and cut, so a secret that the cut would split, or
/// whose white space the cleaning would change, still drops its error.
pub fn categorize_masked(
    diagnostics_jsonl: &str,
    phase: Phase,
    reveals: &dyn Fn(&str) -> bool,
) -> Failure {
    let mut addresses = std::collections::BTreeSet::new();
    let mut errors: Vec<String> = Vec::new();
    for line in diagnostics_jsonl.lines() {
        let Ok(serde_json::Value::Object(obj)) = serde_json::from_str(line) else {
            continue;
        };
        let diagnostic = obj.get("diagnostic");
        let field = |name: &str| {
            diagnostic
                .and_then(|d| d.get(name))
                .and_then(|a| a.as_str())
        };
        let address = field("address");
        if let Some(a) = address
            && a.chars().count() <= MAX_ADDRESS_CHARS
            && crate::scope::address_text(&[(Action::Create, a.to_string())]).is_some()
        {
            addresses.insert(a.to_string());
        }
        if phase != Phase::Apply
            && field("severity") == Some("error")
            && errors.len() < MAX_FAILURE_ERRORS
        {
            let summary = field("summary");
            let detail = field("detail").filter(|_| !summary.is_some_and(author_written));
            let parts: Vec<&str> = [address, summary, detail]
                .into_iter()
                .flatten()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            let raw = parts.join(": ");
            let text = clean_error(&raw);
            if !text.is_empty() && !reveals(&raw) && !errors.contains(&text) {
                errors.push(text);
            }
        }
    }
    let category = match phase {
        Phase::Init => "init_failed",
        Phase::Plan => "plan_failed",
        Phase::Apply => "apply_failed",
    };
    Failure {
        category: category.to_string(),
        addresses: addresses.into_iter().take(MAX_FAILURE_ADDRESSES).collect(),
        detail: None,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLACE: &str = include_str!("../../tests/fixtures/plan/replace.json");
    const MIXED: &str = include_str!("../../tests/fixtures/plan/mixed.json");
    const CREATE_ONLY: &str = include_str!("../../tests/fixtures/plan/create_only.json");
    const UNKNOWN: &str = include_str!("../../tests/fixtures/plan/unknown_action.json");
    const DIAGS: &str = include_str!("../../tests/fixtures/plan/diagnostics.jsonl");

    #[test]
    fn replace_in_either_order_counts_as_replace() {
        let s = summarize(REPLACE).unwrap();
        assert_eq!(s.counts.replace, 2);
        assert_eq!(s.counts.create + s.counts.delete + s.counts.update, 0);
        assert!(s.changes.iter().all(|(a, _)| *a == Action::Replace));
    }

    #[test]
    fn no_op_and_read_are_skipped() {
        let s = summarize(MIXED).unwrap();
        assert!(s.changes.iter().all(|(_, a)| a != "null_resource.n"));
        assert!(s.changes.iter().all(|(_, a)| !a.starts_with("data.")));
        assert!(s.changes.iter().all(|(_, a)| a != "output.o2"));
    }

    #[test]
    fn changes_are_ordered_and_outputs_included() {
        let s = summarize(MIXED).unwrap();
        let want: Vec<(Action, String)> = vec![
            (Action::Delete, "null_resource.d".into()),
            (Action::Replace, "null_resource.a".into()),
            (Action::Create, "null_resource.c".into()),
            (Action::Update, "null_resource.u".into()),
            (Action::Update, "output.o1".into()),
        ];
        assert_eq!(s.changes, want);
        assert_eq!(s.counts.update, 2);
        assert_eq!(
            s.address_text().unwrap(),
            "delete null_resource.d\nreplace null_resource.a\ncreate null_resource.c\nupdate null_resource.u\nupdate output.o1\n"
        );
    }

    #[test]
    fn destructive_set_by_delete_or_replace() {
        assert!(summarize(MIXED).unwrap().destructive);
        assert!(summarize(REPLACE).unwrap().destructive);
        assert!(!summarize(CREATE_ONLY).unwrap().destructive);
        let del = r#"{"resource_changes":[{"address":"a.b","change":{"actions":["delete"]}}]}"#;
        assert!(summarize(del).unwrap().destructive);
    }

    #[test]
    fn unknown_action_refuses() {
        let f = summarize(UNKNOWN).unwrap_err();
        assert_eq!(f.category, "plan_unknown_action");
        let f =
            summarize(r#"{"resource_changes":[{"address":"a.b","change":{"actions":["frob"]}}]}"#)
                .unwrap_err();
        assert_eq!(f.category, "plan_unknown_action");
    }

    #[test]
    fn forbidden_or_long_address_refuses() {
        for addr in ["a.b\\nc", "a\\u202eb", "", &"x".repeat(513)] {
            let json = format!(
                r#"{{"resource_changes":[{{"address":"{addr}","change":{{"actions":["create"]}}}}]}}"#
            );
            let f = summarize(&json).unwrap_err();
            assert_eq!(f.category, "plan_address_refused", "{addr:?}");
        }
        let ok = "x".repeat(512);
        let json = format!(
            r#"{{"resource_changes":[{{"address":"{ok}","change":{{"actions":["create"]}}}}]}}"#
        );
        assert!(summarize(&json).unwrap().address_text().is_some());
    }

    #[test]
    fn malformed_json_refuses() {
        assert_eq!(summarize("nope").unwrap_err().category, "plan_unreadable");
        assert_eq!(summarize("{}").unwrap().changes.len(), 0);
    }

    #[test]
    fn categorize_keeps_address_and_error_text_but_no_file_names() {
        let f = categorize(DIAGS, Phase::Plan);
        assert_eq!(f.category, "plan_failed");
        assert_eq!(
            f.addresses,
            vec![
                "module.net.aws_x.b[\"k\"]".to_string(),
                "null_resource.a".to_string()
            ]
        );
        assert_eq!(f.detail, None);
        assert_eq!(
            f.errors,
            vec![
                "module.net.aws_x.b[\"k\"]: bad LEAKME: token LEAKME".to_string(),
                "null_resource.a: x: LEAKME".to_string(),
                "null_resource.a: x".to_string(),
                "no address LEAKME".to_string(),
            ]
        );
        let dbg = format!("{f:?}");
        assert!(!dbg.contains("main.tf"));
        assert!(!dbg.contains("/home/"));
    }

    fn diag(severity: &str, summary: &str, detail: &str) -> String {
        serde_json::json!({
            "type": "diagnostic",
            "diagnostic": {"severity": severity, "summary": summary, "detail": detail}
        })
        .to_string()
            + "\n"
    }

    #[test]
    fn init_and_plan_carry_errors_but_apply_does_not() {
        let d = diag("error", "boom", "bad");
        assert_eq!(categorize(&d, Phase::Init).errors, ["boom: bad"]);
        assert_eq!(categorize(&d, Phase::Plan).errors, ["boom: bad"]);
        let f = categorize(&d, Phase::Apply);
        assert_eq!(f.category, "apply_failed");
        assert!(f.errors.is_empty());
    }

    #[test]
    fn a_secret_is_checked_before_the_text_is_cleaned_and_cut() {
        let secret = "s3cr3t\nvalue-0123456789";
        let reveals = |t: &str| t.contains(secret);
        let split = diag("error", "boom", &format!("{}{secret}", "x".repeat(385)));
        let f = categorize_masked(&split, Phase::Plan, &reveals);
        assert!(f.errors.is_empty(), "{:?}", f.errors);
        let plain = diag("error", "boom", "nothing to hide");
        let f = categorize_masked(&plain, Phase::Plan, &reveals);
        assert_eq!(f.errors, ["boom: nothing to hide"]);
    }

    #[test]
    fn a_detail_the_configuration_wrote_is_left_out() {
        for summary in [
            "Resource precondition failed",
            "Resource postcondition failed",
            "Module output value precondition failed",
            "Check block assertion failed",
            "Invalid value for variable",
            "Error in function call",
            "Invalid function argument",
            "Invalid error message",
        ] {
            let d = diag("error", summary, "c2VjcmV0LXZhbHVl");
            assert_eq!(categorize(&d, Phase::Plan).errors, [summary], "{summary}");
        }
        let provider = diag("error", "Unable to read item", "the vault was not found");
        assert_eq!(
            categorize(&provider, Phase::Plan).errors,
            ["Unable to read item: the vault was not found"]
        );
    }

    #[test]
    fn warnings_are_not_copied() {
        let d = diag("warning", "careful", "") + &diag("error", "boom", "");
        assert_eq!(categorize(&d, Phase::Plan).errors, ["boom"]);
        assert!(
            categorize(&diag("warning", "w", "d"), Phase::Plan)
                .errors
                .is_empty()
        );
    }

    #[test]
    fn error_text_is_cleaned() {
        let d = diag(
            "error",
            "line one\nline\ttwo\r\n",
            "bidi \u{202e}gnp and caf\u{e9} \u{1b}[31mred",
        );
        assert_eq!(
            categorize(&d, Phase::Plan).errors,
            ["line one line two: bidi ?gnp and caf? ?[31mred"]
        );
    }

    #[test]
    fn a_long_detail_is_cut_within_the_limit() {
        let d = diag("error", "boom", &"x".repeat(2000));
        let errors = categorize(&d, Phase::Plan).errors;
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].len(), 400);
        assert!(errors[0].starts_with("boom: xxx"));
        assert!(errors[0].ends_with("..."));
    }

    #[test]
    fn at_most_eight_distinct_non_empty_errors_are_kept() {
        let many: String = (0..20)
            .map(|i| diag("error", &format!("e{i}"), ""))
            .collect();
        let errors = categorize(&many, Phase::Plan).errors;
        assert_eq!(errors.len(), 8);
        assert_eq!(errors[0], "e0");
        assert_eq!(errors[7], "e7");
        let repeats = diag("error", "same", "")
            + &diag("error", "same", "")
            + &diag("error", "", "")
            + &diag("error", " \n", "  ")
            + &diag("error", "other", "");
        assert_eq!(categorize(&repeats, Phase::Plan).errors, ["same", "other"]);
    }

    #[test]
    fn categorize_phases_and_cap() {
        assert_eq!(categorize("", Phase::Init).category, "init_failed");
        assert_eq!(categorize("", Phase::Apply).category, "apply_failed");
        assert!(categorize("", Phase::Apply).addresses.is_empty());
        let many: String = (0..80)
            .map(|i| format!("{{\"diagnostic\":{{\"address\":\"r.a{i:02}\"}}}}\n"))
            .collect();
        assert_eq!(categorize(&many, Phase::Apply).addresses.len(), 50);
    }

    #[test]
    fn categorize_drops_forbidden_addresses() {
        let d = concat!(
            "{\"diagnostic\":{\"address\":\"a.b\\nc\"}}\n",
            "{\"diagnostic\":{\"address\":\"a\\u202eb\"}}\n",
            "{\"diagnostic\":{\"address\":\"\"}}\n",
            "{\"diagnostic\":{\"address\":\"ok.x\"}}\n"
        );
        assert_eq!(
            categorize(d, Phase::Plan).addresses,
            vec!["ok.x".to_string()]
        );
    }

    #[test]
    fn duplicate_address_pair_is_kept_in_stable_order() {
        let j = r#"{"resource_changes":[
{"address":"a.b","change":{"actions":["create"]}},
{"address":"a.b","change":{"actions":["delete"]}}]}"#;
        let s = summarize(j).unwrap();
        assert_eq!(s.counts.create, 1);
        assert_eq!(s.counts.delete, 1);
        assert_eq!(
            s.changes,
            vec![
                (Action::Delete, "a.b".to_string()),
                (Action::Create, "a.b".to_string())
            ]
        );
    }

    #[test]
    fn data_mode_with_write_action_is_counted() {
        let j = r#"{"resource_changes":[
{"address":"data.x.y","mode":"data","change":{"actions":["delete"]}}]}"#;
        let s = summarize(j).unwrap();
        assert_eq!(s.counts.delete, 1);
        assert!(s.destructive);
    }

    #[test]
    fn null_lists_are_absent() {
        let s = summarize(r#"{"resource_changes":null,"output_changes":null}"#).unwrap();
        assert!(s.changes.is_empty());
    }

    #[test]
    fn an_import_refuses_even_as_a_no_op() {
        for actions in [r#"["no-op"]"#, r#"["create"]"#, r#"["update"]"#] {
            let j = format!(
                r#"{{"resource_changes":[{{"address":"a.b","change":{{"actions":{actions},"importing":{{"id":"i-123"}}}}}}]}}"#
            );
            assert_eq!(
                summarize(&j).unwrap_err().category,
                "plan_import_refused",
                "{actions}"
            );
        }
        let not_importing = r#"{"resource_changes":[{"address":"a.b","change":{"actions":["create"],"importing":null}}]}"#;
        assert_eq!(summarize(not_importing).unwrap().counts.create, 1);
    }

    #[test]
    fn a_moved_resource_refuses_even_as_a_no_op() {
        for actions in [r#"["no-op"]"#, r#"["update"]"#] {
            let j = format!(
                r#"{{"resource_changes":[{{"address":"a.new","previous_address":"a.old","change":{{"actions":{actions}}}}}]}}"#
            );
            assert_eq!(
                summarize(&j).unwrap_err().category,
                "plan_move_refused",
                "{actions}"
            );
        }
    }

    #[test]
    fn output_name_with_newline_refuses() {
        let j = r#"{"output_changes":{"a\nb":{"actions":["create"]}}}"#;
        assert_eq!(summarize(j).unwrap_err().category, "plan_address_refused");
    }
}
