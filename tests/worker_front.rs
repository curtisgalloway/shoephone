// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What the Worker's front door turns away without waking the object: every
//! such reply is the one the daemon's own router gives.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine as _;
use shoephone::access::{Limits, ROUTES, Route, SIGNIN_PATHS, Who, turned_away};
use shoephone::api::TrustBody;
use shoephone::ca::UserCaFiles;
use shoephone::client::{Client, Error};
use shoephone::config::CallerConfig;
use shoephone::file_storage::FileStorage;
use shoephone::host::{Host, Instant, Secrets, SystemTime};
use shoephone::notify::PushRequest;
use shoephone::request_auth::{CALLER, RUNNER};
use shoephone::server::Daemon;
use ssh_key::rand_core::OsRng;
use ssh_key::{Algorithm, PrivateKey};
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
        let front = turned_away(&route.method, &path, &json, &Limits::default());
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
        let front =
            read(turned_away(&method, &path, &none, &Limits::default()).expect(&path)).await;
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
            let front = turned_away(&route.method, &path_of(route), &headers, &Limits::default());
            assert!(front.is_none(), "{name} {}", route.path);
        }
        assert!(turned_away(&Method::HEAD, "/api/status", &headers, &Limits::default()).is_none());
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
    let front = turned_away(
        &route.method,
        route.path,
        &declare(over),
        &Limits::default(),
    )
    .unwrap();
    let front = read(front).await;
    assert_eq!(front.status, StatusCode::PAYLOAD_TOO_LARGE);
    let behind = from_daemon(&d, &route.method, route.path, &declare(over), over).await;
    assert_eq!(front, behind);
    assert!(
        turned_away(
            &route.method,
            route.path,
            &declare(route.body_limit),
            &Limits::default()
        )
        .is_none()
    );
    // The sign-in paths judge where a request came from first.
    assert!(
        turned_away(
            &route.method,
            "/api/signin/start",
            &declare(1 << 30),
            &Limits::default()
        )
        .is_none()
    );
    // Who is there is asked first.
    let status = turned_away(
        &Method::POST,
        "/api/request",
        &declare(1 << 30),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(status.status(), StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------
// A host that takes less of an archive than the normal program does.
// ---------------------------------------------------------------------

struct Quiet;

impl Host for Quiet {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
    fn monotonic(&self) -> Instant {
        Instant::now()
    }
    fn log(&self, _line: &str) {}
    fn deliver(&self, _batch: Vec<PushRequest>) {}
}

/// A daemon with sign-in on, a project `web` and `limits`, on a port of its
/// own: its directory, the daemon and its address.
async fn limited(name: &str, limits: Limits) -> (PathBuf, Arc<Daemon>, String) {
    let dir = scratch(&format!("limits-{name}"));
    let ca_key = dir.join("user_ca");
    shoephone::ca::UserCa::generate("test CA")
        .unwrap()
        .write_openssh_file(&ca_key)
        .unwrap();
    let key = runner_key();
    let runners = [("runner-a", &key)];
    let mut config = test_config(&dir, &ca_key, None, &[("web", "runner-a")], &runners);
    let public_key = caller().public_key().to_openssh().unwrap();
    config.callers = Some(BTreeMap::from([(
        "agent".to_owned(),
        CallerConfig { public_key },
    )]));
    let secrets = Secrets {
        ca_key: std::fs::read_to_string(&ca_key).unwrap(),
        apns_key: None,
    };
    let storage = Box::new(FileStorage::new(&dir));
    let daemon = Daemon::new(config, secrets, storage, Arc::new(Quiet), limits);
    let daemon = Arc::new(daemon.unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = daemon.clone().router();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (dir, daemon, base)
}

/// One key for the whole test run.
fn caller() -> PrivateKey {
    static KEY: LazyLock<PrivateKey> =
        LazyLock::new(|| PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap());
    KEY.clone()
}

/// File a trust whose archive is `bytes` long, and say how it went.
async fn trust(base: &str, project: &str, bytes: usize) -> Result<(), (String, String)> {
    let client = Client::new(base).signed_by("agent", caller());
    let body = TrustBody {
        project: project.into(),
        archive: base64::engine::general_purpose::STANDARD.encode(vec![0; bytes]),
        requester: "a test".into(),
        reason: "a test".into(),
        context: None,
    };
    blocking(move || match client.trust(&body) {
        Ok(_) => Ok(()),
        Err(Error::Daemon { http, reply }) => {
            assert_eq!(http, 413, "{reply:?}");
            Err((reply.code, reply.error))
        }
        Err(e) => panic!("{e}"),
    })
    .await
}

#[tokio::test]
async fn an_archive_over_the_hosts_limit_is_refused_before_anyone_is_asked() {
    let small = Limits {
        max_archive_bytes: 1 << 20,
    };
    let (dir, daemon, base) = limited("small", small).await;
    let refusal = (
        "archive_too_large".to_owned(),
        "the archive is too large: the limit is 1 MiB".to_owned(),
    );
    // Just over, which the handler refuses, and over the body's limit, which
    // the middleware does.
    for bytes in [(1 << 20) + 1, (1 << 20) + 8192] {
        assert_eq!(
            trust(&base, "web", bytes).await,
            Err(refusal.clone()),
            "{bytes}"
        );
    }
    // Over the body's limit the handler is never reached, which would have
    // refused this project first.
    let unread = trust(&base, "nothing", (1 << 20) + 8192).await;
    assert_eq!(unread, Err(refusal.clone()));
    assert_eq!(ledger_text(&dir), "");
    assert_eq!(daemon.next_deadline(), None);
    assert_eq!(trust(&base, "web", 1 << 20).await, Ok(()));

    // The front door and the router refuse a body declared too large alike.
    let route = ROUTES.iter().find(|r| r.path == "/api/trust").unwrap();
    let over = route.body_limit_under(&small) + 1;
    assert!(over < route.body_limit / 8, "{over}");
    let signed = HeaderMap::from_iter([
        (header::CONTENT_TYPE, "application/json".parse().unwrap()),
        (header::CONTENT_LENGTH, over.into()),
        (
            header::HeaderName::from_static(CALLER.name_header),
            "agent".parse().unwrap(),
        ),
    ]);
    let front = turned_away(&route.method, route.path, &signed, &small).unwrap();
    let front = read(front).await;
    assert_eq!(front.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(front.body.contains(&refusal.1), "{}", front.body);
    let behind = from_daemon(&daemon, &route.method, route.path, &signed, over).await;
    // The front says 413 by the declared length alone; the router judges the
    // signature, here half of one, before it looks at any body.
    assert_eq!(behind.status, StatusCode::UNAUTHORIZED);
}

/// What the normal daemon takes is what it took, on every route.
#[test]
fn the_normal_limits_are_the_table_s() {
    for route in ROUTES {
        assert_eq!(route.body_limit_under(&Limits::default()), route.body_limit);
    }
    let trust = ROUTES.iter().find(|r| r.path == "/api/trust").unwrap();
    assert_eq!(trust.body_limit, 16 * 1024 * 1024 / 3 * 4 + 4 * 1024 + 4);
}

/// Enrollment and sign-in are anyone's, so they are sent no more than they
/// could use: 64 KiB, several times the largest attestation.
#[tokio::test]
async fn an_open_route_takes_64_kib() {
    let d = daemon("open");
    let open: Vec<_> = ROUTES.iter().filter(|r| r.who == Who::Open).collect();
    let open: Vec<_> = open.iter().filter(|r| r.method == Method::POST).collect();
    assert_eq!(open.len(), 4);
    for route in open {
        assert_eq!(route.body_limit, 64 << 10, "{}", route.path);
        let over = route.body_limit + 1;
        let headers = HeaderMap::from_iter([
            (header::CONTENT_TYPE, "application/json".parse().unwrap()),
            (header::CONTENT_LENGTH, over.into()),
            (header::ORIGIN, "http://localhost".parse().unwrap()),
        ]);
        let behind = from_daemon(&d, &route.method, route.path, &headers, over).await;
        // The one that takes no body reads none, whatever is declared.
        if route.path != "/api/signin/start" {
            assert_eq!(
                behind.status,
                StatusCode::PAYLOAD_TOO_LARGE,
                "{}",
                route.path
            );
        }
        let front = turned_away(&route.method, route.path, &headers, &Limits::default());
        // The sign-in paths judge where a request came from first, so the
        // front leaves them to the daemon.
        if route.path.starts_with(SIGNIN_PATHS) {
            assert!(front.is_none(), "{}", route.path);
        } else {
            assert_eq!(read(front.expect(route.path)).await, behind);
        }
    }
}
