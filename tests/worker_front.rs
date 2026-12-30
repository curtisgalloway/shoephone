// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What the Worker's front door turns away without waking the object: every
//! such reply is the one the daemon's own router gives.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use shoephone::access::{ROUTES, Route, Who, turned_away};
use shoephone::ca::UserCaFiles;
use shoephone::config::CallerConfig;
use shoephone::request_auth::{CALLER, RUNNER};
use shoephone::server::Daemon;
use tower::ServiceExt;

use common::*;

fn daemon(name: &str) -> Arc<Daemon> {
    let dir = scratch(&format!("front-{name}"));
    let ca_key = dir.join("user_ca");
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let mut config = test_config(&dir, &ca_key, None, &[], &[]);
    let public_key = runner_key().public_key().to_openssh().unwrap();
    config.callers = Some(BTreeMap::from([(
        "agent".to_owned(),
        CallerConfig { public_key },
    )]));
    Arc::new(shoephone::native::daemon(config).unwrap())
}

#[derive(Debug, PartialEq)]
struct Reply {
    status: StatusCode,
    allow: Option<String>,
    body: String,
}

async fn read(response: axum::response::Response) -> Reply {
    let status = response.status();
    let allow = response
        .headers()
        .get(header::ALLOW)
        .map(|v| v.to_str().unwrap().to_owned());
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    Reply {
        status,
        allow,
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

async fn from_daemon(
    d: &Arc<Daemon>,
    method: &Method,
    path: &str,
    h: &HeaderMap,
    n: usize,
) -> Reply {
    let mut request = Request::builder().method(method).uri(path);
    *request.headers_mut().unwrap() = h.clone();
    let request = request.body(Body::from(vec![b' '; n])).unwrap();
    read(d.clone().router().oneshot(request).await.unwrap()).await
}

/// `route`'s path with its id filled in.
fn path_of(route: &Route) -> String {
    route.path.replace("{id}", "7")
}

#[tokio::test]
async fn every_route_turns_away_an_empty_request_as_the_daemon_does() {
    let d = daemon("bare");
    let json = HeaderMap::from_iter([(header::CONTENT_TYPE, "application/json".parse().unwrap())]);
    let mut refused = 0;
    for route in ROUTES {
        let path = path_of(route);
        let front = turned_away(&route.method, &path, &json);
        if route.who == Who::Open {
            assert!(front.is_none(), "{path}");
            continue;
        }
        let front = read(front.expect(route.path)).await;
        assert_eq!(front.status, StatusCode::UNAUTHORIZED, "{path}");
        let behind = from_daemon(&d, &route.method, &path, &json, 0).await;
        assert_eq!(front, behind, "{path}");
        refused += 1;
    }
    assert!(refused > 25, "{refused}");
}

#[tokio::test]
async fn a_path_or_method_that_is_no_route_is_answered_as_the_daemon_does() {
    let d = daemon("noroute");
    let none = HeaderMap::new();
    let mut cases: Vec<(Method, String)> = [
        "/nothing",
        "/api",
        "/api/",
        "/api/status/",
        "//api/status",
        "/api/request/",
        "/api/request/1/2",
        "/api/runner",
    ]
    .iter()
    .map(|p| (Method::GET, (*p).to_owned()))
    .collect();
    for route in ROUTES {
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ] {
            if method != route.method {
                cases.push((method, path_of(route)));
            }
        }
    }
    for (method, path) in cases {
        let front = read(turned_away(&method, &path, &none).expect(&path)).await;
        let behind = from_daemon(&d, &method, &path, &none, 0).await;
        assert_eq!(front, behind, "{method} {path}");
    }
}

#[tokio::test]
async fn a_request_that_says_who_it_is_is_passed_on() {
    let names = [
        CALLER.name_header,
        CALLER.signature_header,
        CALLER.nonce_header,
        CALLER.timestamp_header,
        RUNNER.name_header,
        RUNNER.signature_header,
        RUNNER.nonce_header,
        RUNNER.timestamp_header,
        shoephone::signin::DEVICE_HEADER,
        shoephone::signin::DEVICE_SECRET_HEADER,
        "cookie",
    ];
    for name in names {
        let headers = HeaderMap::from_iter([(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            "x".parse().unwrap(),
        )]);
        for route in ROUTES {
            let front = turned_away(&route.method, &path_of(route), &headers);
            assert!(front.is_none(), "{name} {}", route.path);
        }
        assert!(turned_away(&Method::HEAD, "/api/status", &headers).is_none());
    }
}

#[tokio::test]
async fn a_body_declared_over_its_routes_limit_is_refused_early() {
    let d = daemon("large");
    let route = ROUTES
        .iter()
        .find(|r| r.path == "/api/enroll/start")
        .unwrap();
    let declare = |n: usize| {
        HeaderMap::from_iter([
            (header::CONTENT_TYPE, "application/json".parse().unwrap()),
            (header::CONTENT_LENGTH, n.into()),
        ])
    };
    let over = route.body_limit + 1;
    let front = turned_away(&route.method, route.path, &declare(over)).unwrap();
    let front = read(front).await;
    assert_eq!(front.status, StatusCode::PAYLOAD_TOO_LARGE);
    let behind = from_daemon(&d, &route.method, route.path, &declare(over), over).await;
    assert_eq!(front, behind);
    assert!(turned_away(&route.method, route.path, &declare(route.body_limit)).is_none());
    // The sign-in paths judge where a request came from first.
    assert!(turned_away(&route.method, "/api/signin/start", &declare(1 << 30)).is_none());
    // Who is there is asked first.
    let status = turned_away(&Method::POST, "/api/request", &declare(1 << 30)).unwrap();
    assert_eq!(status.status(), StatusCode::UNAUTHORIZED);
}
