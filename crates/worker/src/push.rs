// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Sending what the core asks to have sent: ntfy with `fetch`, APNs over a
//! TLS socket, because `fetch` does not speak HTTP/2 to it. A push that fails
//! is logged without its token or content, and not tried again.

use std::future::Future;
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::{Either, join_all, select};
use h2::client::SendRequest;
use shoephone_approver::notify::{Channel, PushRequest, outcome};
use worker::{Delay, Fetch, Method, Request, RequestInit, SecureTransport, Socket, console_log};

/// What one push, or one connection, is given.
const PATIENCE: Duration = Duration::from_secs(10);

async fn in_time<T>(work: impl Future<Output = Option<T>>) -> Option<T> {
    match select(pin!(work), pin!(Delay::from(PATIENCE))).await {
        Either::Left((done, _)) => done,
        Either::Right(_) => None,
    }
}

pub async fn send(batch: Vec<PushRequest>) {
    let (ntfy, apns): (Vec<_>, Vec<_>) =
        batch.into_iter().partition(|r| r.channel == Channel::Ntfy);
    let topic = async {
        for request in &ntfy {
            match in_time(send_ntfy(request)).await {
                Some(status) => {
                    // Not `request.outcome`, which names the topic.
                    if let Some(line) = outcome(request.channel, status, b"") {
                        console_log!("{line}");
                    }
                }
                None => console_log!("shoephoned: push: not delivered"),
            }
        }
    };
    futures_util::future::join(topic, send_apns(apns)).await;
}

async fn send_ntfy(request: &PushRequest) -> Option<u16> {
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_body(Some(js_sys::Uint8Array::from(&request.body[..]).into()));
    let mut built = Request::new_with_init(&request.url, &init).ok()?;
    let headers = built.headers_mut().ok()?;
    for (name, value) in &request.headers {
        headers.set(name, value).ok()?;
    }
    let reply = Fetch::Request(built).send().await.ok()?;
    Some(reply.status_code())
}

/// One connection for each of Apple's hosts, and the pushes on it at once.
async fn send_apns(mut batch: Vec<PushRequest>) {
    while let Some(first) = batch.first() {
        let Some(host) = host_of(&first.url).map(str::to_owned) else {
            console_log!("shoephoned: apns: a push names no host");
            batch.remove(0);
            continue;
        };
        let (these, rest): (Vec<_>, Vec<_>) = batch
            .into_iter()
            .partition(|r| host_of(&r.url) == Some(host.as_str()));
        batch = rest;
        let Some(connection) = in_time(connect(&host)).await else {
            console_log!(
                "shoephoned: apns: no connection; {} push(es) dropped",
                these.len()
            );
            continue;
        };
        join_all(these.iter().map(|request| {
            let connection = connection.clone();
            async move {
                match in_time(one(connection, request)).await {
                    Some((status, body)) => {
                        if let Some(line) = request.outcome(status, &body) {
                            console_log!("{line}");
                        }
                    }
                    None => console_log!("shoephoned: apns: a push was not delivered"),
                }
            }
        }))
        .await;
    }
}

fn host_of(url: &str) -> Option<&str> {
    url.strip_prefix("https://")?.split('/').next()
}

async fn connect(host: &str) -> Option<SendRequest<Bytes>> {
    let socket = Socket::builder()
        .secure_transport(SecureTransport::On)
        .connect(host, 443)
        .ok()?;
    socket.opened().await.ok()?;
    let (send, connection) = h2::client::handshake(socket).await.ok()?;
    wasm_bindgen_futures::spawn_local(async move {
        // What goes wrong on it is seen by the pushes.
        let _ = connection.await;
    });
    Some(send)
}

async fn one(connection: SendRequest<Bytes>, push: &PushRequest) -> Option<(u16, Vec<u8>)> {
    let mut request = http::Request::post(push.url.as_str());
    for (name, value) in &push.headers {
        let mut value = http::HeaderValue::from_str(value).ok()?;
        // Kept out of HTTP/2's header compression table.
        value.set_sensitive(name == "authorization");
        request = request.header(name.as_str(), value);
    }
    let mut connection = connection.ready().await.ok()?;
    let (response, mut stream) = connection
        .send_request(request.body(()).ok()?, false)
        .ok()?;
    stream
        .send_data(Bytes::copy_from_slice(&push.body), true)
        .ok()?;
    let response = response.await.ok()?;
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let mut answer = Vec::new();
    while let Some(part) = body.data().await {
        let part = part.ok()?;
        let _ = body.flow_control().release_capacity(part.len());
        answer.extend_from_slice(&part);
    }
    Some((status, answer))
}
