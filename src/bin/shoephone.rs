// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephone` — the grant CLI an agent session runs.
//!
//! Every path returns a [`Status`] rather than calling `process::exit`, so
//! the exit contract stays visible in the signatures. `--json` puts one
//! document on stdout and everything else on stderr.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::json;
use shoephone::api::{
    ApplyBody, AttestBody, AttestField, AttestStatus, JobReply, JobStatus, MAX_ARCHIVE_BYTES,
    MAX_MANIFEST_BYTES, MAX_PARAMS_BYTES, ParamView, RequestBody, RequestState, RunBody, TrustBody,
};
use shoephone::client::{Client, Error, PlainHttp, plain_http};
use shoephone::exit::{SKILL, Status, VERSION};
use shoephone::scope::slug;
use shoephone::session::Session;
use shoephone::text::printable;
use ssh_key::rand_core::OsRng;
use ssh_key::{Algorithm, LineEnding, PrivateKey};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--skill") {
        print!("{}", SKILL.replace("{{VERSION}}", VERSION));
        return Status::Ok.into();
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        if args.iter().any(|a| a == "--json") {
            println!("{}", json!({ "version": VERSION }));
        } else {
            println!("shoephone {VERSION}");
        }
        return Status::Ok.into();
    }
    run(&args).into()
}

struct Opts {
    json: bool,
    daemon: Option<String>,
    window: Option<u64>,
    reason: Option<String>,
    context: Option<String>,
    manifest: Option<String>,
    statement: Option<String>,
    allow_destroy: bool,
    /// `keygen`'s `--name`.
    name: Option<String>,
    /// Each `--param` as given, `name=value`. A value may be something the
    /// agent should not echo, so nothing here is ever printed.
    params: Vec<String>,
    positional: Vec<String>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut opts = Opts {
        json: false,
        daemon: None,
        window: None,
        reason: None,
        context: None,
        manifest: None,
        statement: None,
        allow_destroy: false,
        name: None,
        params: Vec::new(),
        positional: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => opts.json = true,
            "--daemon" => opts.daemon = Some(it.next().ok_or("--daemon needs a URL")?.clone()),
            "--context" => {
                let v = it.next().ok_or("--context needs a URL")?;
                opts.context = Some(v.clone());
            }
            "--allow-destroy" => opts.allow_destroy = true,
            "--name" => {
                let v = it.next().ok_or("--name needs a caller name")?;
                opts.name = Some(v.clone());
            }
            "--manifest" => {
                let v = it.next().ok_or("--manifest needs a file")?;
                opts.manifest = Some(v.clone());
            }
            "--statement" => {
                let v = it
                    .next()
                    .ok_or("--statement needs a file, or - for stdin")?;
                opts.statement = Some(v.clone());
            }
            "--param" => {
                let v = it.next().ok_or("--param needs name=value")?;
                opts.params.push(v.clone());
            }
            "--reason" => {
                let v = it.next().ok_or("--reason needs text")?;
                opts.reason = Some(v.clone());
            }
            "--window" => {
                let v = it.next().ok_or("--window needs minutes")?;
                opts.window = Some(
                    v.parse()
                        .map_err(|_| format!("--window {v:?}: not a number"))?,
                );
            }
            // `--param=name=value` is `--param name=value`.
            s if s.starts_with("--param=") => opts.params.push(s["--param=".len()..].to_owned()),
            // Only the flag's name is repeated: what follows an `=` may be
            // a value the caller must not see echoed.
            s if s.starts_with("--") => {
                let name = s.split_once('=').map_or(s, |(name, _)| name);
                return Err(format!("unknown flag {}", printable(name)));
            }
            _ => opts.positional.push(a.clone()),
        }
    }
    Ok(opts)
}

/// `$XDG_CONFIG_HOME/shoephone/config.toml` (default `~/.config`), parsed;
/// `None` when it is absent or unreadable.
fn config_file() -> Option<toml::Table> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config"))
        })?;
    let text = std::fs::read_to_string(base.join("shoephone/config.toml")).ok()?;
    text.parse().ok()
}

/// `--daemon`, else `$SHOEPHONE_DAEMON`, else `daemon = "..."` in the
/// config file.
fn daemon_url(opts: &Opts) -> Option<String> {
    if let Some(d) = &opts.daemon {
        return Some(d.clone());
    }
    if let Ok(d) = std::env::var("SHOEPHONE_DAEMON")
        && !d.is_empty()
    {
        return Some(d);
    }
    config_file()?.get("daemon")?.as_str().map(str::to_owned)
}

/// `agent = false` in the config file turns off ssh-agent entirely: the
/// certificate is only written beside the session key, where ssh finds it
/// through an `IdentityFile` line. For machines whose agent refuses keys
/// it did not create (the 1Password agent does). Default true.
fn use_agent() -> bool {
    config_file()
        .and_then(|t| t.get("agent")?.as_bool())
        .unwrap_or(true)
}

fn run(args: &[String]) -> Status {
    let opts = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("shoephone: {e}; try --skill");
            return Status::Usage;
        }
    };
    let verb = opts.positional.first().map(String::as_str);
    let host = opts.positional.get(1).map(String::as_str);
    match (verb, host) {
        (Some("doctor"), _) => doctor(&opts),
        (Some("keygen"), None) => keygen(&opts),
        (Some("keygen"), Some(_)) => keygen_usage(),
        (Some("status"), _) => status(&opts),
        (Some("request"), Some(h)) => request(&opts, h),
        (Some("renew"), Some(h)) => renew(&opts, h),
        (Some("disavow"), Some(h)) => disavow(&opts, h),
        (Some("trust"), Some(p)) => trust(&opts, p),
        (Some("apply"), Some(p)) => apply(&opts, p),
        (Some("run"), Some(r)) => run_recipe(&opts, r),
        (Some("run"), None) => {
            eprintln!("shoephone: run needs a recipe; `shoephone recipes` lists them; try --skill");
            Status::Usage
        }
        (Some("recipes"), _) => recipes(&opts),
        (Some("attest"), Some(svc)) => attest(&opts, svc),
        (Some("attest"), None) => {
            eprintln!("shoephone: attest needs a service; try --skill");
            Status::Usage
        }
        (Some("request" | "renew" | "disavow"), None) => {
            eprintln!(
                "shoephone: {} needs a host; try --skill",
                verb.unwrap_or_default()
            );
            Status::Usage
        }
        (Some("trust" | "apply"), None) => {
            eprintln!(
                "shoephone: {} needs a project; try --skill",
                verb.unwrap_or_default()
            );
            Status::Usage
        }
        (Some(v), _) => {
            eprintln!("shoephone: unknown command `{v}`; try --skill");
            Status::Usage
        }
        (None, _) => {
            eprintln!("shoephone: a command is required; try --skill");
            Status::Usage
        }
    }
}

/// Where `keygen` puts the key that signs requests to the daemon.
fn caller_key_path() -> Result<PathBuf, String> {
    Ok(Session::default_dir()?.join("caller_ed25519"))
}

/// `caller = "..."` in the config file.
fn configured_caller() -> Option<String> {
    config_file()?.get("caller")?.as_str().map(str::to_owned)
}

/// The caller's name from the config file, and the key to sign with: both, or
/// requests go unsigned. A key that is there and cannot be used is an error,
/// not a reason to send unsigned.
fn caller_key() -> Result<Option<(String, PrivateKey)>, String> {
    let Some(name) = configured_caller() else {
        return Ok(None);
    };
    let path = caller_key_path()?;
    if !path
        .try_exists()
        .map_err(|e| format!("{}: {e}", path.display()))?
    {
        return Ok(None);
    }
    // The parser's own message is left out: it is about a private key.
    let key = PrivateKey::read_openssh_file(&path)
        .map_err(|_| format!("{}: not a readable OpenSSH private key", path.display()))?;
    if key.is_encrypted() {
        return Err(format!(
            "{}: the key is encrypted, and the CLI cannot ask for a passphrase",
            path.display()
        ));
    }
    Ok(Some((name, key)))
}

/// A client for `url` that signs when this machine has a key to sign with.
///
/// Plain http to another machine is refused to a signer: whoever reads a
/// signed request can send it again. Without a key it is warned about and
/// done, since deployments on a private network are set up that way.
fn client_for(url: &str) -> Result<Client, String> {
    let client = Client::new(url);
    let key = caller_key()?;
    if plain_http(url) == Some(PlainHttp::Elsewhere) {
        if key.is_some() {
            return Err(
                "signed requests are not sent over plain http:// to another machine; give the daemon's https:// address"
                    .to_owned(),
            );
        }
        eprintln!(
            "shoephone: warning: the connection to the daemon is not encrypted (plain http:// to another machine)"
        );
    }
    Ok(match key {
        Some((name, key)) => client.signed_by(&name, key),
        None => client,
    })
}

/// Write `key` to `path`, which must not exist, readable by its owner alone
/// from the moment it is there.
fn write_new_key(path: &Path, key: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let written = file
        .write_all(key.as_bytes())
        .and_then(|()| file.sync_all());
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

/// What `keygen` without a usable `--name` says.
fn keygen_usage() -> Status {
    eprintln!(
        "shoephone: keygen needs --name, 1 to 64 letters, digits, dots, underscores or hyphens; try --skill"
    );
    Status::Usage
}

/// `keygen`: make the key this machine signs with, and print the daemon's
/// table for it. The private half goes to the file and nowhere else.
fn keygen(opts: &Opts) -> Status {
    let Some(name) = opts.name.as_deref().filter(|n| slug(n)) else {
        return keygen_usage();
    };
    let path = match caller_key_path() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("shoephone: {e}");
            return Status::Precondition;
        }
    };
    let made = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).and_then(|key| {
        Ok((
            key.public_key().to_openssh()?,
            key.to_openssh(LineEnding::LF)?,
        ))
    });
    let (public_key, private_key) = match made {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("shoephone: making a key: {e}");
            return Status::Precondition;
        }
    };
    if let Err(e) = write_new_key(&path, &private_key) {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            eprintln!(
                "shoephone: {} already exists and is not overwritten",
                path.display()
            );
        } else {
            eprintln!("shoephone: {}: {e}", path.display());
        }
        return Status::Precondition;
    }
    // A dot in a bare TOML key would make a table inside a table.
    let key = if name.contains('.') {
        format!("\"{name}\"")
    } else {
        name.to_owned()
    };
    let table = format!("[callers.{key}]\npublic_key = \"{public_key}\"\n");
    eprintln!("shoephone: wrote {}", path.display());
    eprintln!(
        "shoephone: to sign with it, add caller = \"{name}\" to ~/.config/shoephone/config.toml"
    );
    eprintln!(
        "shoephone: the table below is for the daemon's configuration. Add it last, after the daemon is updated and then, in order: the phone app (0.7.0 or later), the runner, and a key on every machine that runs this CLI. From then on every request must be signed"
    );
    if opts.json {
        println!(
            "{}",
            json!({
                "result": {
                    "name": name,
                    "public_key": public_key,
                    "key": path.display().to_string(),
                    "table": table,
                },
                "empty": false,
            })
        );
    } else {
        print!("{table}");
    }
    Status::Ok
}

fn need_client(opts: &Opts) -> Result<Client, Status> {
    match daemon_url(opts) {
        Some(url) => client_for(&url).map_err(|e| {
            eprintln!("shoephone: {e}");
            Status::Precondition
        }),
        None => {
            eprintln!(
                "shoephone: no daemon configured; pass --daemon, set SHOEPHONE_DAEMON, or write daemon = \"https://...\" in ~/.config/shoephone/config.toml"
            );
            Err(Status::Precondition)
        }
    }
}

/// The session for one host: its own keypair and certificate, so approving
/// or disavowing this host never touches another host's.
fn need_session(host: &str) -> Result<Session, Status> {
    let dir = match Session::default_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("shoephone: {e}");
            return Err(Status::Precondition);
        }
    };
    match Session::for_host(dir, host) {
        Ok(s) => Ok(s),
        Err(e) => {
            eprintln!("shoephone: {e}");
            Err(Status::Usage)
        }
    }
}

fn fail(e: &Error) -> Status {
    eprintln!("shoephone: {e}");
    if let Error::Daemon { reply, .. } = e
        && let Some(until) = reply.until
    {
        eprintln!("shoephone: try again in {}", in_minutes(until));
    }
    e.status()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn in_minutes(unix: u64) -> String {
    let secs = unix.saturating_sub(now_unix());
    if secs < 90 {
        format!("{secs} s")
    } else {
        format!("{} min", secs.div_ceil(60))
    }
}

/// The link the phone shows for "open the session": `--context`, else the
/// Claude Code session this process runs in, which the harness names in
/// `CLAUDE_CODE_BRIDGE_SESSION_ID` and serves at claude.ai/code/<id>.
fn session_link() -> Option<String> {
    let id = std::env::var("CLAUDE_CODE_BRIDGE_SESSION_ID").ok()?;
    let id = id.trim();
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(format!("https://claude.ai/code/{id}"))
}

fn requester() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        })
        .unwrap_or_default()
}

fn hostname_ok(host: &str) -> bool {
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

fn doctor(opts: &Opts) -> Status {
    let mut problems = Vec::new();
    let mut notes = Vec::new();
    let daemon = daemon_url(opts);
    match &daemon {
        Some(url) => notes.push(format!("daemon: {url}")),
        None => problems.push(
            "no daemon configured (--daemon, SHOEPHONE_DAEMON, or ~/.config/shoephone/config.toml)"
                .to_owned(),
        ),
    }
    // The daemon refused this machine's signature, or wants one.
    let mut refused = false;
    let signer = caller_key();
    match &signer {
        Ok(Some((name, _))) => notes.push(format!("signing requests as {name}")),
        Ok(None) => {
            let path = caller_key_path().ok();
            match (configured_caller(), path) {
                (Some(name), Some(path)) => problems.push(format!(
                    "requests are not signed: caller = {name:?} is configured and {} is not there",
                    path.display()
                )),
                (None, Some(path)) if path.exists() => notes.push(format!(
                    "requests are not signed: {} is there and no caller = \"...\" is configured",
                    path.display()
                )),
                _ => {}
            }
        }
        Err(e) => problems.push(e.clone()),
    }
    let mut hosts = Vec::new();
    let client = daemon.as_deref().and_then(|url| match client_for(url) {
        Ok(client) => Some(client),
        Err(e) => {
            // A key that cannot be used was listed above.
            if signer.is_ok() {
                problems.push(e);
            }
            None
        }
    });
    if let Some(client) = client {
        match client.status() {
            Ok(s) => {
                notes.push(format!(
                    "daemon reachable: shoephoned {}, CA {}",
                    s.version, s.ca_fingerprint
                ));
                if s.devices.is_empty() {
                    problems.push("no approver device is enrolled; nothing can be approved".into());
                } else {
                    notes.push(format!("approver devices: {}", s.devices.join(", ")));
                }
                if s.hosts.is_empty() {
                    problems.push("daemon signs for no hosts".into());
                } else {
                    notes.push(format!("hosts: {}", s.hosts.join(", ")));
                }
                for w in &s.windows {
                    notes.push(format!(
                        "open window: admin on {} for {}",
                        w.host,
                        in_minutes(w.ends_at)
                    ));
                }
                hosts = s.hosts;
            }
            Err(e) => {
                refused = matches!(e.status(), Status::AuthNeedsHuman);
                problems.push(e.to_string());
            }
        }
    }
    if use_agent() {
        match Session::agent_reachable() {
            Ok(()) => notes.push("ssh-agent reachable".into()),
            Err(e) => problems.push(e),
        }
    } else {
        notes.push(
            "ssh-agent not used (agent = false); ssh reads the certificate beside the session key"
                .into(),
        );
    }
    match Session::default_dir() {
        Ok(dir) => {
            let hosts_dir = dir.join("hosts");
            if let Ok(entries) = std::fs::read_dir(&hosts_dir) {
                let mut names: Vec<String> = entries
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().is_dir())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect();
                names.sort();
                for name in names {
                    let key_path = hosts_dir.join(&name).join("session_ed25519");
                    if key_path.exists() {
                        notes.push(format!("session key for {name}: {}", key_path.display()));
                    }
                }
            }
            let legacy = dir.join("session_ed25519");
            if legacy.exists() {
                notes.push(format!(
                    "legacy shared session key at {} is no longer used; delete it when no host still relies on it",
                    legacy.display()
                ));
            }
        }
        Err(e) => problems.push(e),
    }
    let ok = problems.is_empty();
    if opts.json {
        println!(
            "{}",
            json!({ "ok": ok, "problems": problems, "notes": notes, "hosts": hosts })
        );
    } else {
        for n in &notes {
            eprintln!("ok: {n}");
        }
        for p in &problems {
            eprintln!("problem: {p}");
        }
        println!(
            "shoephone {VERSION}: {}",
            if ok {
                "ready"
            } else {
                "not ready; see problems above"
            }
        );
    }
    if ok {
        Status::Ok
    } else if refused {
        Status::AuthNeedsHuman
    } else {
        Status::Precondition
    }
}

fn status(opts: &Opts) -> Status {
    let client = match need_client(opts) {
        Ok(c) => c,
        Err(s) => return s,
    };
    match client.status() {
        Ok(s) => {
            if opts.json {
                println!("{}", serde_json::to_string(&s).unwrap_or_default());
            } else {
                if s.windows.is_empty() && s.job.is_none() {
                    println!("no open windows");
                }
                for w in &s.windows {
                    println!(
                        "admin on {} for {} (key {})",
                        w.host,
                        in_minutes(w.ends_at),
                        w.fingerprint
                    );
                }
                if let Some(j) = &s.job {
                    println!(
                        "active job #{}: {} {} ({})",
                        j.id, j.kind, j.project, j.state
                    );
                }
            }
            Status::Ok
        }
        Err(e) => fail(&e),
    }
}

fn request(opts: &Opts, host: &str) -> Status {
    if !hostname_ok(host) {
        eprintln!("shoephone: {host:?} is not a hostname");
        return Status::Usage;
    }
    let Some(reason) = opts
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    else {
        eprintln!(
            "shoephone: --reason is required: say what the task is and why it needs admin; the person reads it before approving"
        );
        return Status::Usage;
    };
    let client = match need_client(opts) {
        Ok(c) => c,
        Err(s) => return s,
    };
    let session = match need_session(host) {
        Ok(s) => s,
        Err(s) => return s,
    };
    let public_key = match session.public_key() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("shoephone: {e}");
            return Status::Precondition;
        }
    };
    let reply = match client.request(&RequestBody {
        host: host.to_owned(),
        public_key: public_key.clone(),
        requester: requester(),
        reason: reason.to_owned(),
        context: opts.context.clone().or_else(session_link),
        window_minutes: opts.window,
    }) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    eprintln!(
        "shoephone: requested admin on {} as {} for {}",
        reply.host,
        reply.principal,
        in_minutes(reply.ends_at)
    );
    eprintln!(
        "shoephone: match code {}  <- the person compares this with what their phone or the web page shows",
        printable(&reply.match_code)
    );
    if !opts.json {
        println!("match code: {}", printable(&reply.match_code));
    }
    eprintln!(
        "shoephone: waiting for a verdict (up to {} min)",
        reply.pending_ttl.div_ceil(60)
    );

    let deadline = Instant::now() + Duration::from_secs(reply.pending_ttl + 30);
    let ends_at = loop {
        std::thread::sleep(Duration::from_secs(2));
        match client.poll(reply.id) {
            Ok(RequestState::Pending) => {}
            Ok(RequestState::Approved { ends_at }) => break ends_at,
            Ok(RequestState::Gone) => {
                eprintln!("shoephone: not approved (declined or timed out); do not retry");
                if opts.json {
                    println!(
                        "{}",
                        json!({ "result": null, "empty": true, "reason": "not approved" })
                    );
                }
                return Status::AuthDenied;
            }
            Err(e) => return fail(&e),
        }
        if Instant::now() > deadline {
            eprintln!("shoephone: no verdict before the request expired; do not retry");
            if opts.json {
                println!(
                    "{}",
                    json!({ "result": null, "empty": true, "reason": "timed out" })
                );
            }
            return Status::AuthDenied;
        }
    };
    let _ = ends_at;
    load(opts, &client, &session, host, &public_key, "approved")
}

/// The statement file `attest` reads: what the service wants signed.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    fields: Vec<AttestField>,
    service_nonce: String,
}

/// `shoephone attest <service> --statement FILE --reason "..."`: ask the
/// approver to sign a service's statement, wait, and print the signed
/// assertion for the service to check. Nothing is loaded or run here.
fn attest(opts: &Opts, service: &str) -> Status {
    let Some(reason) = opts
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    else {
        eprintln!("shoephone: --reason is required: say what is being approved and why");
        return Status::Usage;
    };
    let Some(path) = opts.statement.as_deref() else {
        eprintln!("shoephone: --statement FILE is required (- reads stdin)");
        return Status::Usage;
    };
    let text = if path == "-" {
        let mut t = String::new();
        match std::io::Read::read_to_string(
            &mut std::io::Read::take(std::io::stdin(), 64 * 1024),
            &mut t,
        ) {
            Ok(_) => t,
            Err(e) => {
                eprintln!("shoephone: reading the statement from stdin: {e}");
                return Status::Usage;
            }
        }
    } else {
        match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("shoephone: {path}: {e}");
                return Status::Usage;
            }
        }
    };
    let statement: Statement = match serde_json::from_str(&text) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "shoephone: the statement is not {{\"fields\": [...], \"service_nonce\": \"...\"}}: {e}"
            );
            return Status::Usage;
        }
    };
    let client = match need_client(opts) {
        Ok(c) => c,
        Err(s) => return s,
    };
    let reply = match client.attest(&AttestBody {
        service: service.to_owned(),
        fields: statement.fields,
        service_nonce: statement.service_nonce,
        requester: requester(),
        reason: reason.to_owned(),
        context: opts.context.clone().or_else(session_link),
    }) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    eprintln!(
        "shoephone: match code {}  <- the person compares this with their phone",
        printable(&reply.match_code)
    );
    if !opts.json {
        println!("match code: {}", printable(&reply.match_code));
    }
    eprintln!(
        "shoephone: waiting for a verdict (up to {} min)",
        reply.pending_ttl.div_ceil(60)
    );
    let deadline = Instant::now() + Duration::from_secs(reply.pending_ttl + 30);
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let ended = match client.attest_poll(reply.id) {
            Ok(AttestStatus::Pending) => None,
            Ok(approved @ AttestStatus::Approved { .. }) => {
                eprintln!("shoephone: approved");
                if opts.json {
                    println!("{}", json!(approved));
                } else {
                    println!("approved");
                }
                return Status::Ok;
            }
            Ok(AttestStatus::Declined) => Some("declined"),
            Ok(AttestStatus::TimedOut) => Some("timed out"),
            Ok(AttestStatus::Gone) => Some("gone"),
            Err(e) => return fail(&e),
        };
        let ended = ended.or_else(|| (Instant::now() > deadline).then_some("timed out"));
        if let Some(why) = ended {
            eprintln!("shoephone: not approved ({why}); do not retry");
            if opts.json {
                println!(
                    "{}",
                    json!({ "result": null, "empty": true, "reason": format!("not approved: {why}") })
                );
            }
            return Status::AuthDenied;
        }
    }
}

fn renew(opts: &Opts, host: &str) -> Status {
    if !hostname_ok(host) {
        eprintln!("shoephone: {host:?} is not a hostname");
        return Status::Usage;
    }
    let client = match need_client(opts) {
        Ok(c) => c,
        Err(s) => return s,
    };
    let session = match need_session(host) {
        Ok(s) => s,
        Err(s) => return s,
    };
    let public_key = match session.public_key() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("shoephone: {e}");
            return Status::Precondition;
        }
    };
    load(opts, &client, &session, host, &public_key, "renewed")
}

/// Issue a certificate inside an open window and load it into the agent.
fn load(
    opts: &Opts,
    client: &Client,
    session: &Session,
    host: &str,
    public_key: &str,
    what: &str,
) -> Status {
    let issued = match client.issue(host, public_key) {
        Ok(i) => i,
        Err(e) => {
            if let Error::Daemon { reply, .. } = &e
                && reply.code == "no_window"
            {
                eprintln!("shoephone: no open window for {host}; run `shoephone request {host}`");
            }
            return fail(&e);
        }
    };
    // Unload the previous certificate first; a second ssh-add would leave it
    // in the agent as a separate identity until it expired.
    let agent_wanted = use_agent();
    if agent_wanted {
        session.remove_from_agent();
    }
    if let Err(e) = session.write_certificate(&issued.certificate) {
        eprintln!("shoephone: {e}");
        return Status::Precondition;
    }
    let lifetime = issued.valid_before.saturating_sub(now_unix());
    let loaded = if agent_wanted {
        session.add_to_agent(lifetime)
    } else {
        Ok(())
    };
    if let Err(e) = &loaded {
        eprintln!("shoephone: {e}");
        eprintln!(
            "shoephone: certificate is at {} for `ssh -i {}`",
            session.cert_path().display(),
            session.key_path().display()
        );
    }
    if !agent_wanted {
        eprintln!(
            "shoephone: certificate is at {}; ssh finds it beside the session key (agent = false)",
            session.cert_path().display()
        );
    }
    eprintln!(
        "shoephone: {what}: admin on {host}, certificate #{} good for {}, window closes in {}",
        issued.serial,
        in_minutes(issued.valid_before),
        in_minutes(issued.ends_at)
    );
    if opts.json {
        println!(
            "{}",
            json!({
                "result": {
                    "host": host,
                    "serial": issued.serial,
                    "valid_before": issued.valid_before,
                    "ends_at": issued.ends_at,
                    "certificate": session.cert_path(),
                    "key": session.key_path(),
                    "in_agent": agent_wanted && loaded.is_ok(),
                },
                "empty": false,
            })
        );
    } else {
        println!(
            "{what}: admin on {host} until the certificate expires in {}; renew with `shoephone renew {host}`",
            in_minutes(issued.valid_before)
        );
    }
    if loaded.is_ok() {
        Status::Ok
    } else {
        Status::AuthRemediable
    }
}

fn disavow(opts: &Opts, host: &str) -> Status {
    if !hostname_ok(host) {
        eprintln!("shoephone: {host:?} is not a hostname");
        return Status::Usage;
    }
    let client = match need_client(opts) {
        Ok(c) => c,
        Err(s) => return s,
    };
    if let Ok(session) = need_session(host) {
        if use_agent() {
            session.remove_from_agent();
        }
        session.remove_certificate();
    }
    match client.kill(host) {
        Ok(()) => {
            if use_agent() {
                eprintln!(
                    "shoephone: window on {host} closed; the loaded certificate expires within one TTL"
                );
            } else {
                eprintln!("shoephone: window on {host} closed; the certificate file is removed");
            }
            if opts.json {
                println!(
                    "{}",
                    json!({ "result": { "host": host, "killed": true }, "empty": false })
                );
            } else {
                println!("disavowed: {host}");
            }
            Status::Ok
        }
        Err(Error::Daemon { reply, .. }) if reply.code == "no_window" => {
            eprintln!("shoephone: no open window for {host}; nothing to close");
            if opts.json {
                println!(
                    "{}",
                    json!({ "result": null, "empty": true, "reason": "no open window" })
                );
            }
            Status::Empty
        }
        Err(e) => fail(&e),
    }
}

fn project_ok(project: &str) -> bool {
    !project.is_empty()
        && project
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

/// The `--reason` text, or the usage error the caller returns.
fn need_reason(opts: &Opts) -> Result<String, Status> {
    match opts
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        Some(r) => Ok(r.to_owned()),
        None => {
            eprintln!(
                "shoephone: --reason is required: say what the change is and why; the person reads it before approving"
            );
            Err(Status::Usage)
        }
    }
}

/// A git command with a cleared environment (plus `PATH` and `HOME`), run
/// directly and never through a shell.
fn git_command(args: &[&str]) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null());
    for var in ["PATH", "HOME"] {
        if let Some(v) = std::env::var_os(var) {
            cmd.env(var, v);
        }
    }
    cmd
}

/// Run git and return its stdout, or the reason it failed.
fn git(args: &[&str]) -> Result<Vec<u8>, String> {
    let out = git_command(args)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

/// The whole repository at `HEAD`, from the repo root, as a gzip tar.
/// `git archive` is streamed through the encoder, and the run stops as soon
/// as the compressed output passes the upload limit.
fn repo_archive() -> Result<Vec<u8>, (Status, String)> {
    let top = git(&["rev-parse", "--show-toplevel"]).map_err(|e| {
        (
            Status::Precondition,
            format!("run this inside the Terraform repository's git checkout: {e}"),
        )
    })?;
    let top = String::from_utf8_lossy(&top).trim().to_owned();
    let dirty = git(&["-C", &top, "status", "--porcelain", "--untracked-files=no"])
        .map_err(|e| (Status::Precondition, format!("git status failed: {e}")))?;
    if !dirty.is_empty() {
        return Err((
            Status::Precondition,
            "tracked files have uncommitted changes (see `git status`); commit or stash them, because only HEAD is trusted".to_owned(),
        ));
    }
    let broken =
        |what: &str, e: &dyn std::fmt::Display| (Status::Precondition, format!("{what}: {e}"));
    let mut child = git_command(&["-C", &top, "archive", "--format=tar", "HEAD"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| broken("cannot run git", &e))?;
    let mut tar = child
        .stdout
        .take()
        .ok_or_else(|| broken("git archive", &"no stdout"))?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut tar, &mut buf)
            .map_err(|e| broken("cannot read git archive", &e))?;
        if n == 0 {
            break;
        }
        std::io::Write::write_all(&mut gz, &buf[..n])
            .map_err(|e| broken("cannot compress the archive", &e))?;
        if gz.get_ref().len() > MAX_ARCHIVE_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return Err((
                Status::Permanent,
                format!(
                    "archive_too_large: the compressed repository is over {} MiB, the limit",
                    MAX_ARCHIVE_BYTES >> 20
                ),
            ));
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| broken("git archive", &e))?;
    if !out.status.success() {
        return Err(broken(
            "git archive failed",
            &String::from_utf8_lossy(&out.stderr).trim(),
        ));
    }
    let gz = gz
        .finish()
        .map_err(|e| broken("cannot compress the archive", &e))?;
    if gz.len() > MAX_ARCHIVE_BYTES {
        return Err((
            Status::Permanent,
            format!(
                "archive_too_large: the compressed repository is over {} MiB, the limit",
                MAX_ARCHIVE_BYTES >> 20
            ),
        ));
    }
    Ok(gz)
}

fn trust(opts: &Opts, project: &str) -> Status {
    if !project_ok(project) {
        eprintln!("shoephone: {project:?} is not a project name");
        return Status::Usage;
    }
    let reason = match need_reason(opts) {
        Ok(r) => r,
        Err(s) => return s,
    };
    let client = match need_client(opts) {
        Ok(c) => c,
        Err(s) => return s,
    };
    let archive = match repo_archive() {
        Ok(a) => a,
        Err((status, msg)) => {
            eprintln!("shoephone: {msg}");
            return status;
        }
    };
    let reply = match client.trust(&TrustBody {
        project: project.to_owned(),
        archive: base64::engine::general_purpose::STANDARD.encode(&archive),
        reason,
        requester: requester(),
        context: opts.context.clone().or_else(session_link),
    }) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    wait_for_job(opts, &client, &reply, "trust")
}

fn apply(opts: &Opts, project: &str) -> Status {
    if !project_ok(project) {
        eprintln!("shoephone: {project:?} is not a project name");
        return Status::Usage;
    }
    let reason = match need_reason(opts) {
        Ok(r) => r,
        Err(s) => return s,
    };
    let Some(path) = opts.manifest.as_deref() else {
        eprintln!("shoephone: --manifest FILE is required: the JSON file of variable values");
        return Status::Usage;
    };
    let manifest = match std::fs::read(path) {
        Ok(b) if b.len() > MAX_MANIFEST_BYTES => {
            eprintln!(
                "shoephone: {path}: manifest_too_large: {} bytes; the limit is {MAX_MANIFEST_BYTES}",
                b.len()
            );
            return Status::Permanent;
        }
        Ok(b) => match String::from_utf8(b) {
            Ok(t) => t,
            Err(_) => {
                eprintln!("shoephone: {path}: not UTF-8 text");
                return Status::Permanent;
            }
        },
        Err(e) => {
            eprintln!("shoephone: cannot read manifest {path}: {e}");
            return Status::Precondition;
        }
    };
    let client = match need_client(opts) {
        Ok(c) => c,
        Err(s) => return s,
    };
    let reply = match client.apply(&ApplyBody {
        project: project.to_owned(),
        manifest,
        allow_destroy: opts.allow_destroy,
        reason,
        requester: requester(),
        context: opts.context.clone().or_else(session_link),
    }) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    wait_for_job(opts, &client, &reply, "apply")
}

/// Poll a filed job until it is done, then report and map the outcome.
fn wait_for_job(opts: &Opts, client: &Client, reply: &JobReply, kind: &str) -> Status {
    eprintln!(
        "shoephone: match code {}  <- the person compares this with what their phone or the web page shows",
        printable(&reply.match_code)
    );
    if !opts.json {
        println!("match code: {}", printable(&reply.match_code));
    }
    if kind == "recipe" {
        eprintln!(
            "shoephone: waiting for the recipe (the runner checks the parameters first, then the person decides)"
        );
    } else {
        eprintln!(
            "shoephone: waiting for the {kind} (the runner plans first, then the person decides)"
        );
    }
    // The daemon settles every state on its own clock, so this is only a
    // backstop against a poll loop that never ends.
    let deadline = Instant::now() + Duration::from_secs(8 * 3600);
    let mut hinted = false;
    let mut failures = 0;
    // Whether the job got far enough that something may have run: an
    // approval the runner may have claimed, or a claim.
    let mut may_have_run = false;
    let done = loop {
        match client.job(reply.id) {
            Ok(job) => {
                failures = 0;
                if job.state == "done" {
                    break job;
                }
                if matches!(job.state.as_str(), "approved" | "claimed") {
                    may_have_run = true;
                }
                if job.state == "waiting" && !hinted {
                    hinted = true;
                    if kind == "trust" {
                        eprintln!(
                            "shoephone: approve in the phone app or on the web page: trust this code"
                        );
                    } else if kind == "recipe" {
                        eprintln!(
                            "shoephone: approve this command in the phone app or on the web page; both show the recipe's name and its exact arguments"
                        );
                    } else {
                        eprintln!(
                            "shoephone: approve this apply in the phone app or on the web page"
                        );
                    }
                }
            }
            Err(Error::Daemon {
                http: 404,
                reply: r,
            }) if r.code == "no_such_job" => {
                if !may_have_run {
                    // Never approved here, so nothing ran on its strength.
                    eprintln!(
                        "shoephone: the daemon no longer knows job {} (it restarted before the job was approved); nothing ran. Check `shoephone status`, then file it again",
                        reply.id
                    );
                    return Status::RetryUnknown;
                }
                eprintln!(
                    "shoephone: the daemon no longer knows job {}; its outcome is unknown. Check the real state before anything else",
                    reply.id
                );
                return Status::OutcomeUnknown;
            }
            // A poll only reads, so a few failed ones are not the end.
            Err(Error::Unreachable(_) | Error::Ambiguous(_)) if failures < 5 => failures += 1,
            Err(e) => return fail(&e),
        }
        if Instant::now() > deadline {
            eprintln!(
                "shoephone: no result after 8 hours; check `shoephone status` before retrying"
            );
            return Status::RetryUnknown;
        }
        std::thread::sleep(Duration::from_secs(2));
    };
    if kind == "recipe" {
        report_recipe(opts, &done)
    } else {
        report_job(opts, &done)
    }
}

fn report_job(opts: &Opts, job: &JobStatus) -> Status {
    let outcome = job.result.as_deref().unwrap_or("unknown");
    let (category, addresses, errors) = match &job.failure {
        Some(f) => (
            Some(f.category.as_str()),
            f.addresses.as_slice(),
            f.errors.as_slice(),
        ),
        None => (None, &[][..], &[][..]),
    };
    if let Some(f) = &job.failure {
        eprintln!(
            "shoephone: {outcome}: {}{}",
            f.category,
            f.detail
                .as_deref()
                .map(|d| format!(" ({d})"))
                .unwrap_or_default()
        );
        for a in &f.addresses {
            eprintln!("shoephone:   {a}");
        }
        for e in &f.errors {
            eprintln!("shoephone: error: {}", printable(e));
        }
    }
    let status = match outcome {
        "trusted" | "applied" => Status::Ok,
        "declined" | "timed_out" => {
            eprintln!("shoephone: {outcome}; do not retry");
            Status::AuthDenied
        }
        "killed" => {
            eprintln!("shoephone: the job was killed; do not retry");
            Status::AuthDenied
        }
        "refused" => Status::Permanent,
        "plan_failed" => Status::PlanFailed,
        "apply_failed" if job.kind == "trust" => {
            eprintln!(
                "shoephone: the code change was not trusted: the runner could not install it. The previous trust stands"
            );
            Status::ApplyFailed
        }
        "apply_failed" => {
            eprintln!("shoephone: the apply failed part way; check the real state before retrying");
            Status::ApplyFailed
        }
        "outcome_unknown" if job.kind == "trust" => {
            eprintln!(
                "shoephone: the daemon cannot say whether the code change was trusted. Check `shoephone status` before anything else; do not retry"
            );
            Status::OutcomeUnknown
        }
        "outcome_unknown" => {
            eprintln!(
                "shoephone: the runner cannot say whether the apply took effect. Check the real state before anything else; do not retry"
            );
            Status::OutcomeUnknown
        }
        other => {
            eprintln!("shoephone: unexpected result {other:?}; check `shoephone status`");
            Status::RetryUnknown
        }
    };
    if opts.json {
        let counts = job.summary.as_ref().map(|s| {
            json!({
                "create": s.create,
                "update": s.update,
                "replace": s.replace,
                "delete": s.delete,
            })
        });
        println!(
            "{}",
            json!({
                "result": {
                    "id": job.id,
                    "project": job.project,
                    "kind": job.kind,
                    "outcome": outcome,
                    "category": category,
                    "addresses": addresses,
                    "errors": errors,
                    "counts": counts,
                    "changed_variables": job.summary.as_ref().map(|s| &s.variables),
                },
                "empty": false,
            })
        );
    } else if status == Status::Ok {
        println!("{outcome}: {}", job.project);
    }
    status
}

/// A parameter's name as the runner takes it: a lowercase letter or `_`,
/// then lowercase letters, digits or `_`, at most 64 characters.
fn param_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z' | '_'))
        && name.len() <= 64
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'))
}

/// The parameters text `POST /api/run` carries: one `name=value` line per
/// `--param`, in the order given. A message from here names a parameter or
/// its position and never repeats a value, or anything that might be one.
fn params_text(params: &[String]) -> Result<String, (Status, String)> {
    let usage = |msg: String| (Status::Usage, msg);
    let mut seen = std::collections::BTreeSet::new();
    let mut text = String::new();
    for (i, param) in params.iter().enumerate() {
        let n = i + 1;
        let Some((name, value)) = param.split_once('=') else {
            return Err(usage(format!(
                "--param number {n} is not name=value (it is not repeated here, because it may hold a value)"
            )));
        };
        if !param_name_ok(name) {
            return Err(usage(format!(
                "--param number {n}: what comes before `=` is not a parameter name (a lowercase letter or _, then lowercase letters, digits or _; `shoephone recipes` lists the names)"
            )));
        }
        if value.contains('\n') {
            return Err(usage(format!(
                "--param {name}: the value holds a line break, which a parameter cannot carry"
            )));
        }
        if !seen.insert(name) {
            return Err(usage(format!("--param {name} is given more than once")));
        }
        text.push_str(name);
        text.push('=');
        text.push_str(value);
        text.push('\n');
    }
    if text.len() > MAX_PARAMS_BYTES {
        return Err((
            Status::Permanent,
            format!(
                "params_too_large: the parameters come to {} bytes; the limit is {MAX_PARAMS_BYTES}",
                text.len()
            ),
        ));
    }
    Ok(text)
}

/// What to say when the daemon has no route for recipes at all.
fn no_recipe_route(client: &Client, path: &str) -> Status {
    eprintln!(
        "shoephone: the daemon at {} does not serve recipes: it answered 404 for {path}, so it is older than this CLI or something in front of it hides the path. Nothing was filed. Recipes cannot be used until the daemon is upgraded; the other commands work as before",
        client.base()
    );
    Status::Precondition
}

/// `shoephone run <recipe> [--param name=value ...] --reason "..."`: ask
/// the approver to let one named, pre-configured command run once, wait,
/// and report the outcome with the recipe's declared result fields. The
/// CLI never sees what the command printed, and never prints a parameter
/// value back.
fn run_recipe(opts: &Opts, recipe: &str) -> Status {
    if opts.positional.len() > 2 {
        eprintln!(
            "shoephone: run takes one recipe name; pass each parameter as --param name=value"
        );
        return Status::Usage;
    }
    if !project_ok(recipe) || recipe.len() > 64 {
        eprintln!(
            "shoephone: the recipe name is not a name (letters, digits, `-`, `.` and `_`, at most 64); `shoephone recipes` lists them"
        );
        return Status::Usage;
    }
    let Some(reason) = opts
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    else {
        eprintln!(
            "shoephone: --reason is required: say what the task is and why it needs this recipe; the person reads it before approving"
        );
        return Status::Usage;
    };
    let params = match params_text(&opts.params) {
        Ok(p) => p,
        Err((status, msg)) => {
            eprintln!("shoephone: {msg}");
            return status;
        }
    };
    let client = match need_client(opts) {
        Ok(c) => c,
        Err(s) => return s,
    };
    let reply = match client.run(&RunBody {
        recipe: recipe.to_owned(),
        params,
        reason: reason.to_owned(),
        requester: requester(),
        context: opts.context.clone().or_else(session_link),
    }) {
        Ok(r) => r,
        Err(e) if e.is_missing_route() => return no_recipe_route(&client, "/api/run"),
        Err(e) => {
            if let Error::Daemon { reply, .. } = &e {
                match reply.code.as_str() {
                    "unknown_recipe" => eprintln!(
                        "shoephone: the daemon has no recipe of that name; `shoephone recipes` lists what can be asked for"
                    ),
                    "recipe_unavailable" | "recipe_timeout_too_long" => eprintln!(
                        "shoephone: nothing was filed and nobody was asked. This is the operator's to fix; right after a daemon restart `recipe_unavailable` clears by itself within about a minute"
                    ),
                    _ => {}
                }
            }
            return fail(&e);
        }
    };
    wait_for_job(opts, &client, &reply, "recipe")
}

/// Report a finished recipe job. Everything printed comes from the job
/// status, which holds no parameter value and nothing the command printed.
fn report_recipe(opts: &Opts, job: &JobStatus) -> Status {
    let outcome = job.result.as_deref().unwrap_or("unknown");
    let category = job.failure.as_ref().map(|f| printable(&f.category));
    // On a refusal the runner names the parameters that did not fit.
    let parameters: Vec<&str> = job
        .failure
        .iter()
        .flat_map(|f| f.addresses.iter())
        .map(String::as_str)
        .filter(|a| param_name_ok(a))
        .collect();
    let exit_status = job.run.as_ref().and_then(|r| r.exit_status).or_else(|| {
        let f = job.failure.as_ref()?;
        (f.category == "exit_status")
            .then(|| f.detail.as_deref()?.parse::<i32>().ok())
            .flatten()
    });
    let duration_ms = job.run.as_ref().map(|r| r.duration_ms);
    let no_fields = std::collections::BTreeMap::new();
    let fields = job.run.as_ref().map(|r| &r.fields).unwrap_or(&no_fields);

    if let Some(c) = &category {
        eprintln!("shoephone: {}: {c}", printable(outcome));
    }
    for p in &parameters {
        eprintln!("shoephone:   parameter {p}");
    }
    let status = match outcome {
        _ if job.kind != "recipe" => {
            eprintln!(
                "shoephone: the daemon answered with a {} job where a recipe was filed; check `shoephone status`",
                printable(&job.kind)
            );
            Status::RetryUnknown
        }
        "ran" => Status::Ok,
        "recipe_failed" => {
            match category.as_deref() {
                Some("exit_status") => eprintln!(
                    "shoephone: the command ran and exited {}; what it did before failing stays done. Check the real state before filing it again",
                    exit_status.map_or_else(|| "nonzero".to_owned(), |c| c.to_string())
                ),
                Some("timeout") => eprintln!(
                    "shoephone: the command ran past the recipe's time limit and was stopped; what it did before that stays done. Check the real state before filing it again"
                ),
                Some("signal") => eprintln!(
                    "shoephone: the command was ended by a signal; what it did before that stays done. Check the real state before filing it again"
                ),
                _ => eprintln!(
                    "shoephone: the approved run did not complete; the runner reports this category when it stops a run before the command starts. The approval is spent; file it again if it is still needed"
                ),
            }
            Status::RecipeFailed
        }
        "declined" | "timed_out" => {
            eprintln!("shoephone: {outcome}; do not retry");
            Status::AuthDenied
        }
        "killed" => {
            eprintln!("shoephone: the job was killed; do not retry");
            Status::AuthDenied
        }
        "refused" => {
            eprintln!(
                "shoephone: the runner refused the request before anyone was asked; nothing ran and no cooldown applies. Change what the category names, then file it again"
            );
            Status::Permanent
        }
        "plan_failed" if category.as_deref() == Some("runner_stopping") => {
            eprintln!(
                "shoephone: the runner was being restarted; nobody was asked and nothing ran. File it again in a few minutes"
            );
            Status::PlanFailed
        }
        "plan_failed" => {
            eprintln!(
                "shoephone: the runner could not prepare the run; nobody was asked and nothing ran. This is the operator's to fix"
            );
            Status::PlanFailed
        }
        "outcome_unknown" => {
            eprintln!(
                "shoephone: the runner cannot say whether the command ran. Check the real state before anything else; do not retry"
            );
            Status::OutcomeUnknown
        }
        other => {
            eprintln!("shoephone: unexpected result {other:?}; check `shoephone status`");
            Status::RetryUnknown
        }
    };
    if opts.json {
        println!(
            "{}",
            json!({
                "result": {
                    "id": job.id,
                    "recipe": job.project,
                    "kind": job.kind,
                    "outcome": outcome,
                    "category": category,
                    "parameters": parameters,
                    "exit_status": exit_status,
                    "duration_ms": duration_ms,
                    "fields": fields,
                },
                "empty": false,
            })
        );
    } else if status == Status::Ok {
        println!("ran: {}", printable(&job.project));
        for (name, value) in fields {
            println!("{}={}", printable(name), printable(value));
        }
    }
    status
}

/// One declared parameter as a line of `shoephone recipes`.
fn param_line(p: &ParamView) -> String {
    let mut what = match p.ty.as_str() {
        "bool" => "true or false".to_owned(),
        "number" if p.integer => "a whole number".to_owned(),
        other => format!("a {}", printable(other)),
    };
    if let Some(choices) = &p.one_of {
        let list: Vec<String> = choices.iter().map(|c| printable(c)).collect();
        what = format!("one of: {}", list.join(", "));
    }
    if let Some(pattern) = &p.pattern {
        what.push_str(&format!(" matching {}", printable(pattern)));
    }
    if let Some(max_len) = p.max_len {
        what.push_str(&format!(", at most {max_len} characters"));
    }
    match (p.min, p.max) {
        (Some(min), Some(max)) => what.push_str(&format!(", {min} to {max}")),
        (Some(min), None) => what.push_str(&format!(", at least {min}")),
        (None, Some(max)) => what.push_str(&format!(", at most {max}")),
        (None, None) => {}
    }
    if p.allow_leading_dash {
        what.push_str(", may start with -");
    }
    format!("  --param {}=<{what}>", printable(&p.name))
}

/// `shoephone recipes`: what can be asked for now, with each recipe's
/// description and declared parameters. Read-only; nobody is asked.
fn recipes(opts: &Opts) -> Status {
    let client = match need_client(opts) {
        Ok(c) => c,
        Err(s) => return s,
    };
    let listed = match client.recipes() {
        Ok(r) => r.recipes,
        Err(e) if e.is_missing_route() => return no_recipe_route(&client, "/api/recipes"),
        Err(e) => return fail(&e),
    };
    if listed.is_empty() {
        let reason = "no recipe can be asked for now";
        eprintln!(
            "shoephone: {reason}: the daemon has none configured, or no runner has listed one"
        );
        if opts.json {
            println!(
                "{}",
                json!({ "result": null, "empty": true, "reason": reason })
            );
        }
        return Status::Empty;
    }
    if opts.json {
        let recipes: Vec<serde_json::Value> = listed
            .iter()
            .map(|r| {
                let params: Vec<serde_json::Value> = r
                    .params
                    .iter()
                    .map(|p| {
                        json!({
                            "name": p.name,
                            "type": p.ty,
                            "pattern": p.pattern,
                            "one_of": p.one_of,
                            "max_len": p.max_len,
                            "min": p.min,
                            "max": p.max,
                            "integer": p.integer,
                            "allow_leading_dash": p.allow_leading_dash,
                        })
                    })
                    .collect();
                json!({
                    "name": r.name,
                    "description": r.description,
                    "params": params,
                    "timeout_minutes": r.timeout_minutes,
                    "parallel": r.parallel,
                    "definition": r.definition,
                })
            })
            .collect();
        println!(
            "{}",
            json!({ "result": { "recipes": recipes }, "empty": false })
        );
    } else {
        for r in &listed {
            println!(
                "{}: {} (up to {} min)",
                printable(&r.name),
                printable(&r.description),
                r.timeout_minutes
            );
            for p in &r.params {
                println!("{}", param_line(p));
            }
        }
    }
    Status::Ok
}
