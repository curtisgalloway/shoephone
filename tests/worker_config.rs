// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What the Worker's build refuses in a configuration, and what the Worker
//! refuses to start with. The code is the Worker crate's own file, which its
//! `build.rs` and its start both use.

mod common;

#[path = "../crates/worker/src/config.rs"]
mod config;

use std::path::Path;

use config::{admin_token, bearer_matches, outside_repository, passed, secrets, worker_config};
use shoephone::ca::UserCa;

fn caller_key() -> String {
    common::runner_key().public_key().to_openssh().unwrap()
}

fn good() -> String {
    format!(
        r#"rp_id = "approve.example.internal"
rp_origin = "https://approve.example.internal"

[principals]
web01 = "agent-admin:web01"

[callers.laptop]
public_key = "{}"
"#,
        caller_key()
    )
}

const APNS: &str = r#"
[apns]
key_id = "ABC123DEFG"
team_id = "TEAM000000"
topic = "example.app"
"#;

const TEST_P8: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+oKoPfDu7DflZp9l\nfOKPyvzrLjlwKeVXUXXgQCY5nr2hRANCAAS5mnKOiUa2BySN8XGctQKpHZYocfQ/\nWsawjDiBH7HeZz2NDpnF/f3x2j2+VT0soQ250J0rZngMDhnfYg2YrC2H\n-----END PRIVATE KEY-----\n";

fn ca_key() -> String {
    let ca = UserCa::generate("test CA").unwrap();
    ca.private_key_text().unwrap().to_string()
}

#[test]
fn a_good_configuration_is_taken() {
    let c = worker_config(&good()).unwrap();
    assert_eq!(c.rp_id, "approve.example.internal");
    let with_apns = worker_config(&format!("{}{APNS}", good())).unwrap();
    assert!(with_apns.apns.is_some());
}

fn refused(text: &str, names: &[&str]) {
    let why = worker_config(text).unwrap_err();
    for name in names {
        assert!(why.contains(name), "{name:?} not in {why:?}");
    }
}

/// `line` among the top-level keys.
fn top(line: &str) -> String {
    format!("{line}\n{}", good())
}

#[test]
fn a_listening_address_is_refused() {
    refused(&top("listen = \"127.0.0.1:1\""), &["listen"]);
}

#[test]
fn a_state_directory_is_refused() {
    refused(&top("state_dir = \"/var/lib/x\""), &["state_dir"]);
}

#[test]
fn a_ca_key_file_is_refused_naming_the_secret() {
    refused(&top("ca_key = \"/var/lib/x\""), &["ca_key", "CA_KEY"]);
}

#[test]
fn an_apns_key_file_is_refused_naming_the_secret() {
    let text = format!("{}{APNS}key_file = \"/etc/apns.p8\"\n", good());
    refused(&text, &["apns.key_file", "APNS_KEY"]);
}

#[test]
fn an_ntfy_token_is_refused_naming_the_secret_and_not_the_token() {
    let text = format!(
        "{}[notify]\nurl = \"https://ntfy.example.internal/t\"\ntoken = \"hunter2\"\n",
        good()
    );
    refused(&text, &["notify.token", "NTFY_TOKEN"]);
    assert!(!worker_config(&text).unwrap_err().contains("hunter2"));
}

#[test]
fn an_access_table_is_refused() {
    let text = format!(
        "{}[access]\nclient_id = \"a\"\nclient_secret = \"hunter2\"\n",
        good()
    );
    refused(&text, &["access"]);
    assert!(!worker_config(&text).unwrap_err().contains("hunter2"));
}

#[test]
fn no_callers_does_not_build() {
    let text = good();
    let (without, _) = text.split_once("[callers.laptop]").unwrap();
    refused(without, &["callers"]);
    refused(&format!("{without}[callers]\n"), &["callers"]);
}

#[test]
fn an_origin_that_is_not_https_is_refused() {
    let text = good().replace("https://approve.example.internal", "http://localhost");
    refused(&text, &["rp_origin", "https"]);
}

#[test]
fn the_cores_own_checks_run() {
    let text = good().replace("agent-admin:web01", "agent admin");
    refused(&text, &["whitespace"]);
    // The key is named by its line: a key can be anything, a secret included.
    refused(&top("surprise = 1"), &["line 1: unknown field"]);
}

#[test]
fn a_refusal_does_not_quote_the_file() {
    let text = top("this is not toml hunter2");
    let why = worker_config(&text).unwrap_err();
    assert!(why.contains("line 1"), "{why}");
    assert!(!why.contains("hunter2"), "{why}");
    let why = worker_config(&top("allow_synced_credentials = \"hunter2\"")).unwrap_err();
    assert!(!why.contains("hunter2"), "{why}");
}

#[test]
fn a_file_inside_the_repository_is_refused_after_resolving_links() {
    let repo = common::scratch("worker-config-repo");
    let elsewhere = common::scratch("worker-config-elsewhere");
    let inside = repo.join("config.toml");
    std::fs::write(&inside, good()).unwrap();
    let outside = elsewhere.join("config.toml");
    std::fs::write(&outside, good()).unwrap();
    assert!(outside_repository(&outside, &repo).is_ok());
    let why = outside_repository(&inside, &repo).unwrap_err();
    assert!(why.contains("inside the repository"), "{why}");
    let link = elsewhere.join("link.toml");
    std::os::unix::fs::symlink(&inside, &link).unwrap();
    assert!(outside_repository(&link, &repo).is_err());
    assert!(outside_repository(Path::new("/nonexistent.toml"), &repo).is_err());
}

#[test]
fn a_missing_secret_is_named() {
    let config = || worker_config(&format!("{}{APNS}", good())).unwrap();
    let ca = ca_key();
    let name = |ca: Option<&str>, apns: Option<&str>, ntfy: Option<&str>| {
        let get = |name: &str| {
            match name {
                "CA_KEY" => ca,
                "APNS_KEY" => apns,
                "NTFY_TOKEN" => ntfy,
                _ => None,
            }
            .map(str::to_owned)
        };
        secrets(&mut config(), get).err()
    };
    assert_eq!(name(Some(&ca), Some(TEST_P8), None), None);
    assert_eq!(name(None, Some(TEST_P8), None), Some("CA_KEY"));
    assert_eq!(name(Some("hunter2"), Some(TEST_P8), None), Some("CA_KEY"));
    assert_eq!(name(Some(&ca), None, None), Some("APNS_KEY"));
    assert_eq!(name(Some(&ca), Some("hunter2"), None), Some("APNS_KEY"));
}

#[test]
fn the_ntfy_token_comes_from_the_secret_and_must_be_usable() {
    let text = format!(
        "{}[notify]\nurl = \"https://ntfy.example.internal/t\"\n",
        good()
    );
    let ca = ca_key();
    let with = |ntfy: Option<&'static str>| {
        let mut config = worker_config(&text).unwrap();
        let get = |name: &str| match name {
            "CA_KEY" => Some(ca.clone()),
            "NTFY_TOKEN" => ntfy.map(str::to_owned),
            _ => None,
        };
        secrets(&mut config, get).map(|_| config.notify.unwrap().token)
    };
    assert_eq!(with(None), Ok(None), "a topic may need none");
    assert_eq!(with(Some("tk_abc\n")), Ok(Some("tk_abc".to_owned())));
    assert_eq!(with(Some("two words")), Err("NTFY_TOKEN"));
    assert_eq!(with(Some("")), Err("NTFY_TOKEN"));
}

/// The secrets are parsed once, and again only when they are not the ones
/// that passed.
#[test]
fn what_passed_is_not_checked_again_until_it_changes() {
    let (mut last, mut checks) = (None, 0);
    let mut ask = |secret: Option<&str>, ok: bool| {
        passed(&mut last, vec![secret.map(str::to_owned)], || {
            checks += 1;
            ok
        })
    };
    assert!(!ask(None, false));
    assert!(!ask(None, false), "a refusal is not remembered");
    assert!(ask(Some("one"), true));
    assert!(ask(Some("one"), false), "kept");
    assert!(!ask(Some("two"), false), "a new secret is checked");
    assert!(ask(Some("one"), true));
    assert_eq!(checks, 5);
}

#[test]
fn the_admin_token_is_long_and_printable_or_refused() {
    let ask = |token: Option<String>| admin_token(|_| token.clone());
    assert_eq!(ask(None), Ok(None));
    let good = "k".repeat(32);
    assert_eq!(ask(Some(good.clone())), Ok(Some(good.clone())));
    assert_eq!(
        ask(Some(format!("{good} {good}"))).map(|t| t.is_some()),
        Ok(true)
    );
    for bad in [
        "k".repeat(31),
        String::new(),
        format!("{good}\n"),
        format!("{good}\t"),
        format!(" {good}"),
        format!("{good} "),
        format!("{good}\u{e9}"),
    ] {
        assert_eq!(ask(Some(bad.clone())), Err("ADMIN_TOKEN"), "{bad:?}");
    }
}

#[test]
fn only_the_token_itself_after_bearer_matches() {
    let token = "k".repeat(32);
    assert!(bearer_matches(&token, Some(&format!("Bearer {token}"))));
    for header in [
        None,
        Some(token.clone()),
        Some(format!("bearer{token}")),
        Some("Bearer ".to_owned()),
        Some(format!("Bearer {token}k")),
        Some(format!("Bearer {}", &token[1..])),
        Some(format!("Basic {token}")),
    ] {
        assert!(!bearer_matches(&token, header.as_deref()), "{header:?}");
    }
}

/// A configuration that does not parse is reported by line and reason, with
/// nothing from the file, by all three programs (final security review, S7):
/// the line at fault may hold a secret.
#[test]
fn a_parse_error_names_the_line_and_quotes_nothing() {
    let dir = common::scratch("parse-errors");
    let file = dir.join("config.toml");
    let check = |who: &str, why: String, line: usize| {
        assert!(why.contains(&format!("line {line}: ")), "{who}: {why}");
        for secret in ["hunter2", "424242"] {
            assert!(!why.contains(secret), "{who}: {why}");
        }
    };
    let at_line_3 = |bad: &str, good: &str| format!("# one\n# two\n{bad}\n{good}");
    let runner = include_str!("fixtures/runner-terraform-only.toml");
    // Not TOML, a string for a boolean or a number, one with a quote in it,
    // and a number for a string.
    for (daemon_line, runner_line) in [
        ("rp_name = hunter2", "name = hunter2"),
        (
            "allow_synced_credentials = \"hunter2\"",
            "log_days = \"hunter2\"",
        ),
        (
            "allow_synced_credentials = \"a\\\"hunter2\"",
            "log_days = \"a\\\"hunter2\"",
        ),
        ("rp_name = 424242", "git = 424242"),
    ] {
        let text = at_line_3(daemon_line, &good());
        check("worker", worker_config(&text).unwrap_err(), 3);
        std::fs::write(&file, &text).unwrap();
        check(
            "daemon",
            shoephone::native::config_from_file(&file).unwrap_err(),
            3,
        );
        let key = runner_line.split(' ').next().unwrap();
        let rest: String = runner
            .lines()
            .filter(|l| !l.starts_with(&format!("{key} =")))
            .map(|l| format!("{l}\n"))
            .collect();
        std::fs::write(&file, at_line_3(runner_line, &rest)).unwrap();
        let why = shoephone::runner::config::RunnerConfig::from_file(&file).unwrap_err();
        check("runner", why, 3);
    }
    // A word that is none of those allowed.
    let text = format!("{runner}\n[approval]\nterraform = \"hunter2\"\n");
    std::fs::write(&file, &text).unwrap();
    let why = shoephone::runner::config::RunnerConfig::from_file(&file).unwrap_err();
    check("runner", why, runner.lines().count() + 3);
}

/// The same of a value or a key made to look like the parser's own words,
/// wherever either can stand: neither `Display` nor `Debug` holds it.
#[test]
fn a_parse_error_holds_nothing_from_the_file_however_it_is_written() {
    const MARK: &str = "zq9mark";
    // As TOML writes them inside a basic string.
    let values = [
        "zq9mark",
        "x`zq9mark",
        "x` zq9mark",
        "x\\\"zq9mark",
        "x\\\\zq9mark",
        "x, expected `zq9mark",
        "x`, expected `zq9mark`, expected zq9mark",
    ];
    // `@` is where the value or key goes.
    let either = [
        "rp_name = @zq",
        "rp_name = \"@",
        "\"@\" = 1",
        "\"@\" = 1\n\"@\" = 2",
        "[\"@\"]\n[\"@\"]",
        "[table.\"@\"]\n[table.\"@\"]",
        "a = { \"@\" = 1, \"@\" = 2 }",
        "\"@\"",
        "rp_name = \"ok\" \"@\"",
        "rp_name = [\"@\" \"@\"]",
        "rp_name = { \"@\" }",
    ];
    let daemon = [
        "allow_synced_credentials = \"@\"",
        "listen = \"@\"",
        "rp_name = { \"@\" = 1 }",
        "principals = \"@\"",
        "[policy]\nmax_requests = \"@\"",
    ];
    let runner = [
        "[approval]\nterraform = \"@\"",
        "[approval]\nterraform = { \"@\" = 1 }",
        "[approval]\nmax_age_minutes = \"@\"",
        "[projects.zz.variables]\nk = \"@\"",
        "[projects.zz.variables]\nk = { \"@\" = \"x\" }",
        "[projects.zz.variables]\nk = { value = \"x\", \"@\" = \"y\" }",
        "[projects.zz.variables]\nk = { value = [\"@\"] }",
    ];
    let dir = common::scratch("parse-errors-marked");
    let file = dir.join("config.toml");
    let example = include_str!("fixtures/runner-terraform-only.toml");
    let clean = |shape: &str, who: &str, said: String| {
        assert!(!said.contains(MARK), "{who}: {shape:?}: {said}");
    };
    let mut refused = 0;
    for value in values {
        let numbers = [format!("name = 424242\n# {value}")];
        for shape in either.iter().chain(&daemon) {
            let shape = shape.replace('@', value);
            let text = format!("{shape}\n{}", good());
            let read = shoephone::config::Config::from_toml(&text);
            if let Err(e @ shoephone::config::Error::Parse(_)) = read {
                refused += 1;
                clean(&shape, "daemon", format!("{e} {e:?}"));
            }
            if let Err(why) = worker_config(&text)
                && why.contains("does not parse")
            {
                clean(&shape, "worker", why);
            }
        }
        for shape in either
            .iter()
            .chain(&runner)
            .map(|s| s.to_string())
            .chain(numbers)
        {
            let shape = shape.replace('@', value);
            // A top-level key goes first and a table last.
            let text = if shape.starts_with('[') {
                format!("{example}\n{shape}\n")
            } else {
                format!("{shape}\n{example}")
            };
            std::fs::write(&file, text).unwrap();
            // What parsed and was refused by a rule of its own is not a parse
            // error.
            if let Err(why) = shoephone::runner::config::RunnerConfig::from_file(&file)
                && why.contains("line ")
            {
                refused += 1;
                clean(&shape, "runner", why);
            }
        }
    }
    assert!(refused > 150, "{refused}");
}

/// The fixed words of the locked `toml`'s less common refusals are kept, one
/// of each kind: an operator is told what is wrong, not only where.
#[test]
fn a_parse_error_keeps_each_fixed_reason() {
    let daemon = [
        ("a = {}\n[a.b]", "of type inline table with a dotted key"),
        ("a = 1\na.b = 2", "of type integer with a dotted key"),
        ("a = \"\"\na.b = 2", "of type string with a dotted key"),
        ("a = 1.5\na.b = 2", "of type float with a dotted key"),
        ("a = true\na.b = 2", "of type boolean with a dotted key"),
        (
            "a = 2026-01-01\na.b = 2",
            "of type datetime with a dotted key",
        ),
        ("a = []\na.b = 2", "of type array with a dotted key"),
        ("a = 2026-13-01", "invalid date"),
        ("a = 25:00:00", "invalid time"),
        ("a = 2026-01-01T00:00:00+9:00", "invalid offset"),
        (&format!("{}b = 1", "a.".repeat(200)), "recursion limit"),
    ];
    for (shape, want) in daemon {
        let why = match shoephone::config::Config::from_toml(&format!("{shape}\n{}", good())) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("{shape} parsed"),
        };
        assert!(why.contains(want), "{shape:?}: {why}");
    }
    let runner = [
        ("{ off = 5 }", "expected table, found integer"),
        ("{ off = \"\" }", "expected table, found string"),
        ("{ off = { x = 1 } }", "expected empty table"),
        ("{ off = [1] }", "expected empty array"),
        ("{}", "wanted exactly 1 element, found 0 elements"),
    ];
    let dir = common::scratch("parse-errors-fixed");
    let file = dir.join("config.toml");
    let example = include_str!("fixtures/runner-terraform-only.toml");
    for (value, want) in runner {
        let text = format!("{example}\n[approval]\nterraform = {value}\n");
        std::fs::write(&file, text).unwrap();
        let why = shoephone::runner::config::RunnerConfig::from_file(&file).unwrap_err();
        assert!(why.contains(want), "{value}: {why}");
    }
}
