// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The Worker as it would be deployed, in the local runtime. Only
//! `scripts/test-worker.sh` can run these: it builds that Worker and names
//! it in `SHOEPHONE_TEST_WORKER`.

mod common;

use shoephone::access::{ROUTES, Who};
use shoephone::client::Client;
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
