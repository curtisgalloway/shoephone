// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Sending what the core asks to have sent: ntfy over HTTP/1.1, APNs over
//! HTTP/2.

use crate::host::Duration;
use crate::notify::{Channel, PushRequest};

/// The HTTP clients of a normal program.
pub struct Sender {
    agent: ureq::Agent,
    /// Built only when APNs is configured.
    apns: Option<reqwest::Client>,
}

impl Sender {
    pub fn new(apns: bool) -> Result<Self, String> {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .into();
        let apns = apns.then(apns_client).transpose()?;
        Ok(Self { agent, apns })
    }

    /// Send without blocking a caller inside the runtime: the topic's pushes
    /// one after another on a blocking thread, and APNs' one after another on
    /// a task. Outside a runtime the topic's are sent on the caller's thread
    /// and APNs' are dropped. Failures are logged, never retried.
    pub fn deliver(&self, batch: Vec<PushRequest>) {
        let (ntfy, apns): (Vec<_>, Vec<_>) =
            batch.into_iter().partition(|r| r.channel == Channel::Ntfy);
        if !ntfy.is_empty() {
            let agent = self.agent.clone();
            let send = move || {
                for request in ntfy {
                    if let Err(line) = send_ntfy(&agent, &request) {
                        eprintln!("{line}");
                    }
                }
            };
            match tokio::runtime::Handle::try_current() {
                Ok(h) => {
                    h.spawn_blocking(send);
                }
                Err(_) => send(),
            }
        }
        // APNs is async and needs the runtime.
        if !apns.is_empty()
            && let Some(client) = &self.apns
        {
            let Ok(h) = tokio::runtime::Handle::try_current() else {
                eprintln!(
                    "shoephoned: apns: no async runtime to send on; {} push(es) dropped",
                    apns.len()
                );
                return;
            };
            let client = client.clone();
            h.spawn(async move {
                for request in apns {
                    if let Err(line) = send_apns(&client, request).await {
                        eprintln!("{line}");
                    }
                }
            });
        }
    }
}

fn apns_client() -> Result<reqwest::Client, String> {
    // reqwest is built without a crypto provider so that it shares ring with
    // ureq instead of dragging in a second one; someone has to say so once
    // per process, and "already installed" is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("apns client: {e}"))
}

/// Send one push to the topic. The error is the line to log.
fn send_ntfy(agent: &ureq::Agent, request: &PushRequest) -> Result<(), String> {
    let mut req = agent.post(&request.url);
    for (name, value) in &request.headers {
        req = req.header(name, value);
    }
    let resp = req
        .send(&request.body[..])
        .map_err(|e| format!("shoephoned: push: {}", without_url(&e)))?;
    match request.outcome(resp.status().as_u16(), b"") {
        None => Ok(()),
        Some(line) => Err(line),
    }
}

/// `e` with no part of the address or of the reply in it. Only what is known
/// to hold neither is passed on: a redirect ureq cannot read is printed with
/// its whole `Location`, and a TLS or I/O error can name the host.
fn without_url(e: &ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(status) => format!("HTTP {status}"),
        ureq::Error::Io(e) => format!("io: {}", e.kind()),
        ureq::Error::Timeout(which) => format!("timeout: {which}"),
        ureq::Error::HostNotFound => "host not found".into(),
        ureq::Error::ConnectionFailed => "connection failed".into(),
        ureq::Error::TooManyRedirects => "too many redirects".into(),
        ureq::Error::Protocol(_) => "protocol error".into(),
        ureq::Error::BadUri(_) => "bad uri".into(),
        ureq::Error::RequireHttpsOnly(_) => "configured for https only".into(),
        ureq::Error::ConnectProxyFailed(_) => "CONNECT proxy failed".into(),
        _ => "could not be sent".into(),
    }
}

/// Send one push to APNs. The error is the line to log.
async fn send_apns(client: &reqwest::Client, request: PushRequest) -> Result<(), String> {
    let failed = |e: &dyn std::fmt::Display| format!("shoephoned: apns: {e}");
    let mut req = client.post(&request.url);
    for (name, value) in &request.headers {
        let mut value = reqwest::header::HeaderValue::from_str(value).map_err(|e| failed(&e))?;
        // Kept out of HTTP/2's header compression table, and out of Debug.
        value.set_sensitive(name == "authorization");
        req = req.header(name, value);
    }
    let resp = req
        .body(request.body.clone())
        .send()
        .await
        .map_err(|e| failed(&e.without_url()))?;
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    match request.outcome(status, body.as_bytes()) {
        None => Ok(()),
        Some(line) => Err(line),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::SystemTime;

    use super::*;
    use crate::notify::{Apns, ApnsConfig, Notifier, NotifyConfig, Push};

    const TEST_P8: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+oKoPfDu7DflZp9l\nfOKPyvzrLjlwKeVXUXXgQCY5nr2hRANCAAS5mnKOiUa2BySN8XGctQKpHZYocfQ/\nWsawjDiBH7HeZz2NDpnF/f3x2j2+VT0soQ250J0rZngMDhnfYg2YrC2H\n-----END PRIVATE KEY-----\n";

    /// Accept one connection, answer with `status`, and hand back the raw
    /// request.
    fn receive_one(listener: TcpListener, status: &'static str) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = sock.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw);
                if let Some(head_end) = text.find("\r\n\r\n") {
                    let len = text
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .map(str::to_owned)
                        })
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if raw.len() >= head_end + 4 + len {
                        break;
                    }
                }
            }
            write!(
                sock,
                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            String::from_utf8_lossy(&raw).into_owned()
        })
    }

    fn listen() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    fn topic(port: u16) -> Notifier {
        Notifier::new(NotifyConfig {
            url: format!("http://127.0.0.1:{port}/shoephone"),
            token: Some("s3cret-token".into()),
            click: Some("https://approve.example.internal".into()),
        })
    }

    #[test]
    fn a_topic_push_reaches_the_wire_as_the_core_built_it() {
        let sender = Sender::new(false).unwrap();
        let (listener, port) = listen();
        let receiver = receive_one(listener, "200 OK");
        send_ntfy(&sender.agent, &topic(port).request(Push::RequestWaiting)).unwrap();
        let raw = receiver.join().unwrap();
        assert!(raw.starts_with("POST /shoephone HTTP/1.1\r\n"), "{raw}");
        assert!(raw.ends_with(Push::RequestWaiting.body()), "{raw}");
        let lower = raw.to_ascii_lowercase();
        for header in [
            "title: shoephone",
            "priority: high",
            "tags: phone",
            "authorization: bearer s3cret-token",
            "click: https://approve.example.internal",
        ] {
            assert!(
                lower.contains(&format!("\r\n{header}\r\n")),
                "{header}: {raw}"
            );
        }
    }

    #[test]
    fn non_2xx_is_an_error_and_a_closed_port_is_an_error() {
        let sender = Sender::new(false).unwrap();
        let (listener, port) = listen();
        let receiver = receive_one(listener, "403 Forbidden");
        let request = topic(port).request(Push::RequestWaiting);
        assert!(
            send_ntfy(&sender.agent, &request)
                .unwrap_err()
                .contains("HTTP 403")
        );
        receiver.join().unwrap();

        let (listener, port) = listen();
        drop(listener);
        let request = topic(port).request(Push::WindowOpened);
        assert!(send_ntfy(&sender.agent, &request).is_err());
    }

    /// A topic's address can be its password, and APNs' ends in the device
    /// token: no failure names either (final security review, S5).
    #[test]
    fn a_failure_never_names_the_address() {
        let sender = Sender::new(false).unwrap();
        let topic = |url: String| {
            Notifier::new(NotifyConfig {
                url,
                token: None,
                click: None,
            })
            .request(Push::RequestWaiting)
        };
        let (listener, port) = listen();
        let receiver = receive_one(listener, "403 Forbidden");
        let (closed, gone) = listen();
        drop(closed);
        // A redirect ureq cannot read is printed with its whole `Location`.
        let (echoing, echo) = listen();
        let echoer = receive_one(echoing, "302 Found\r\nLocation: /s3cret-topic-\u{e9}");
        for url in [
            format!("http://127.0.0.1:{echo}/s3cret-topic"),
            format!("http://127.0.0.1:{port}/s3cret-topic"),
            format!("http://127.0.0.1:{gone}/s3cret-topic"),
            "s3cret-topic".to_owned(),
            "http://s3cret-topic .invalid/".to_owned(),
        ] {
            let line = send_ntfy(&sender.agent, &topic(url)).unwrap_err();
            assert!(line.starts_with("shoephoned: push"), "{line}");
            assert!(!line.contains("s3cret"), "{line}");
        }
        receiver.join().unwrap();
        echoer.join().unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = apns_client().unwrap();
        for url in [
            format!("http://127.0.0.1:{gone}/3/device/0badc0ffee"),
            "0badc0ffee".to_owned(),
        ] {
            let request = PushRequest {
                channel: Channel::Apns,
                url,
                headers: Vec::new(),
                body: Vec::new(),
            };
            let line = rt.block_on(send_apns(&client, request)).unwrap_err();
            assert!(line.starts_with("shoephoned: apns"), "{line}");
            assert!(!line.contains("0badc0ffee"), "{line}");
        }
    }

    #[test]
    fn an_apns_push_reaches_the_wire_as_the_core_built_it() {
        let apns = Apns::new(
            ApnsConfig {
                key_file: "apns.p8".into(),
                key_id: "ABC123DEFG".into(),
                team_id: "TEAM000000".into(),
                topic: "example.app".into(),
                sandbox: true,
            },
            TEST_P8,
        )
        .unwrap();
        let (listener, port) = listen();
        let receiver = receive_one(listener, "200 OK");
        let at = |s| SystemTime::UNIX_EPOCH + Duration::from_secs(s);
        let request = apns
            .end_activity_request_at(
                &format!("http://127.0.0.1:{port}"),
                "00ff",
                at(1_800_003_600),
                at(1_800_000_000),
            )
            .unwrap();
        let body = request.body.clone();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = apns_client().unwrap();
        rt.block_on(send_apns(&client, request)).unwrap();
        let raw = receiver.join().unwrap();
        assert!(raw.starts_with("POST /3/device/00ff HTTP/1.1\r\n"), "{raw}");
        let lower = raw.to_ascii_lowercase();
        for header in [
            "apns-topic: example.app.push-type.liveactivity",
            "apns-push-type: liveactivity",
            "apns-priority: 10",
            "content-type: application/json",
        ] {
            assert!(
                lower.contains(&format!("\r\n{header}\r\n")),
                "{header}: {raw}"
            );
        }
        assert!(lower.contains("\r\nauthorization: bearer "), "{raw}");
        assert!(raw.as_bytes().ends_with(&body), "{raw}");
    }
}
