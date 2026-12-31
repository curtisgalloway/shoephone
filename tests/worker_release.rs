// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The Worker as it would be deployed, in the local runtime. Only
//! `scripts/test-worker.sh` can run these: it builds that Worker and names
//! it in `SHOEPHONE_TEST_WORKER`.

mod common;

use shoephone::access::{ROUTES, Who};
use shoephone::api::TrustBody;
use shoephone::client::{Client, Error};
use ssh_key::PrivateKey;

fn worker() -> String {
    std::env::var("SHOEPHONE_TEST_WORKER").expect("set by scripts/test-worker.sh")
}

fn call(method: &str, path: &str) -> (u16, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let url = format!("{}{path}", worker());
    let reply = match method {
        "GET" => agent.get(&url).call(),
        _ => agent.post(&url).content_type("application/json").send("{}"),
    };
    let reply = reply.unwrap();
    let status = reply.status().as_u16();
    (status, reply.into_body().read_to_string().unwrap())
}

#[test]
#[ignore = "run by scripts/test-worker.sh"]
fn the_release_worker_without_its_secret_answers_nothing() {
    let others = ["/nothing", "/t/x/test/setup"].map(|p| ("GET", p.to_owned()));
    let routes = ROUTES
        .iter()
        .map(|r| (r.method.as_str(), r.path.replace("{id}", "1")));
    for (method, path) in routes.chain(others) {
        let (status, body) = call(method, &path);
        assert_eq!(status, 503, "{method} {path}: {body}");
        let code: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(code["code"], "not_configured", "{path}");
        assert!(!body.contains("CA_KEY"), "{body}");
    }
}

#[test]
#[ignore = "run by scripts/test-worker.sh"]
fn a_test_worker_without_its_allowance_answers_nothing() {
    // A test route that answers any test build.
    for path in ["/", "/t/x/test/meter"] {
        let (status, body) = call("GET", path);
        assert_eq!(status, 503, "{path}: {body}");
        assert!(body.contains("not_configured"), "{path}: {body}");
    }
}

#[test]
#[ignore = "run by scripts/test-worker.sh"]
fn the_release_worker_has_no_test_routes() {
    for (method, path) in [
        ("POST", "/t/x/test/setup"),
        ("GET", "/t/x/test/ledger"),
        ("GET", "/t/x/api/status"),
        ("POST", "/api/test/approve"),
        ("POST", "/api/test/approve_job"),
    ] {
        let (status, body) = call(method, path);
        assert_eq!(status, 404, "{method} {path}: {body}");
    }
}

#[test]
#[ignore = "run by scripts/test-worker.sh"]
fn the_release_worker_serves_its_routes_with_sign_in_on() {
    assert_eq!(call("GET", "/").0, 200);
    // This test binary's table has the test routes; the Worker's does not.
    let guarded = ROUTES
        .iter()
        .filter(|r| r.who != Who::Open && !r.path.starts_with("/api/test/"));
    for route in guarded {
        let (status, body) = call(route.method.as_str(), &route.path.replace("{id}", "1"));
        assert_eq!(status, 401, "{}: {body}", route.path);
    }
    let key = std::env::var("SHOEPHONE_TEST_CALLER_KEY").unwrap();
    let key = PrivateKey::read_openssh_file(key.as_ref()).unwrap();
    let status = Client::new(&worker())
        .signed_by("laptop", key)
        .status()
        .unwrap();
    assert_eq!(status.hosts, ["web01"]);
}

/// The administration paths, and one that is not there for comparison.
const ADMIN: [&str; 4] = [
    "/api/admin/enroll",
    "/api/admin/devices",
    "/api/admin/forget",
    "/api/admin/untrust",
];

/// `method path`, with `authorization` if there is one: the status and body.
fn bearer(method: &str, path: &str, authorization: Option<&str>) -> (u16, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let url = format!("{}{path}", worker());
    let reply = if method == "GET" {
        let mut call = agent.get(&url);
        if let Some(a) = authorization {
            call = call.header("authorization", a);
        }
        call.call()
    } else {
        let mut call = agent.post(&url).content_type("application/json");
        if let Some(a) = authorization {
            call = call.header("authorization", a);
        }
        call.send(r#"{"name":"phone","target":"phone","project":"web"}"#)
    };
    let reply = reply.unwrap();
    let status = reply.status().as_u16();
    (status, reply.into_body().read_to_string().unwrap())
}

fn token() -> String {
    std::env::var("SHOEPHONE_TEST_ADMIN_TOKEN").expect("set by scripts/test-worker.sh")
}

#[test]
#[ignore = "run by scripts/test-worker.sh"]
fn the_release_worker_without_an_admin_token_has_no_admin_routes() {
    let ours = format!("Bearer {}", token());
    for method in ["GET", "POST"] {
        let unknown = bearer(method, "/api/nothing", Some(&ours));
        assert_eq!(unknown.0, 404);
        for path in ADMIN {
            assert_eq!(
                bearer(method, path, Some(&ours)),
                unknown,
                "{method} {path}"
            );
        }
    }
}

#[test]
#[ignore = "run by scripts/test-worker.sh"]
fn an_admin_token_opens_the_admin_routes_and_nothing_else_does() {
    let ours = format!("Bearer {}", token());
    let wrong = format!("Bearer {}x", token());
    for path in ADMIN {
        for given in [None, Some(wrong.as_str()), Some(token().as_str())] {
            let (status, body) = bearer("POST", path, given);
            assert_eq!(status, 401, "{path}: {body}");
            assert!(body.contains("bad_admin_token"), "{body}");
        }
    }
    assert_eq!(bearer("GET", "/api/admin/forget", Some(&ours)).0, 405);
    let (status, body) = bearer("GET", "/api/admin/devices", Some(&ours));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, r#"{"devices":[]}"#);
    let (status, body) = bearer("POST", "/api/admin/forget", Some(&ours));
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("no_match"), "{body}");
}

#[test]
#[ignore = "run by scripts/test-worker.sh"]
fn a_short_admin_token_configures_nothing() {
    for path in ["/", "/api/status", "/api/admin/devices"] {
        let (status, body) = bearer("GET", path, None);
        assert_eq!(status, 503, "{path}: {body}");
        assert!(body.contains("not_configured"), "{path}: {body}");
        assert!(!body.contains("ADMIN_TOKEN"), "{body}");
    }
}

/// Over what the Worker reads of a body, the CLI is still told why: the
/// reply comes from the outer Worker while the body is on its way.
#[test]
#[ignore = "run by scripts/test-worker.sh"]
fn the_release_worker_names_its_limit_to_an_archive_far_over_it() {
    let key = std::env::var("SHOEPHONE_TEST_CALLER_KEY").unwrap();
    let key = PrivateKey::read_openssh_file(key.as_ref()).unwrap();
    let client = Client::new(&worker()).signed_by("laptop", key);
    for mib in [6, 16] {
        let refused = client.trust(&TrustBody {
            project: "web".into(),
            archive: "A".repeat((mib << 20) / 3 * 4),
            requester: "a test".into(),
            reason: "a test".into(),
            context: None,
        });
        match refused {
            Err(Error::Daemon { http, reply }) => {
                assert_eq!((http, reply.code.as_str()), (413, "archive_too_large"));
                assert!(reply.error.contains("4 MiB"), "{}", reply.error);
            }
            other => panic!("{mib} MiB: {other:?}"),
        }
    }
}
