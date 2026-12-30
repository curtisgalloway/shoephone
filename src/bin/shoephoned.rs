// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephoned` — the grant daemon on the failsafe host.
//!
//! Three verbs, all reading `--config <file>` (default
//! `/etc/shoephone/shoephoned.toml`):
//!
//! - `serve`: hold the user CA and answer the CLI and the approve page.
//! - `init-ca`: create the CA key file named in the config and print the
//!   public line for every host's `TrustedUserCAKeys`. With `--stdout`, for a
//!   daemon that keeps its key as a secret elsewhere: the private key on
//!   standard output, never to a terminal, and the public line on standard
//!   error. That reads no config.
//! - `enroll --name <device>`: mint a one-time code for the approve page's
//!   enrollment form. Human-only: it runs at this host's console.
//! - `devices`: list the enrolled approvers. With `--export-keys`, print
//!   their public keys instead, as the `[approvers.<handle>]` tables a
//!   runner's configuration takes: credential ids and public keys, and
//!   nothing else. Console-only like `enroll`: it reads the root-only device
//!   file. Nothing it prints is secret.
//! - `forget --name <device>` or `--id <handle>`: remove one. Human-only and
//!   console-only for the same reason as `enroll`, and it refuses to run
//!   while the daemon holds the device list in memory. Names are not
//!   unique, so an ambiguous one is refused rather than resolved.
//! - `untrust <project> [--json]`: drop the project's trusted candidate, so
//!   the next trust job starts from no baseline. Console-only. Works while
//!   the daemon runs; it notices on its next runner poll. Exits 0 when a
//!   record was removed and 1 when there was nothing to remove.

use std::io::{IsTerminal as _, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use shoephone::ca::{OsEntropy, UserCa, UserCaFiles as _};
use shoephone::config::Config;
use shoephone::exit::{Status, VERSION};
use shoephone::file_storage::{FileStorage, LockError};
use shoephone::grant::Entropy;
use shoephone::native;
use shoephone::server;
use shoephone::store::{self, EnrollCode, Store};

/// Set only by this repository's tests.
const ALLOW_TEST_HOOKS: &str = "SHOEPHONED_ALLOW_TEST_HOOKS";

/// A build with `test-hooks` serves `POST /api/test/approve`, which opens
/// a window with no security key, so it refuses to start unless a test
/// says otherwise.
fn test_hooks_refusal() -> Option<Status> {
    let allowed = std::env::var_os(ALLOW_TEST_HOOKS).is_some_and(|v| v == "1");
    if (cfg!(feature = "test-hooks") || server::TEST_HOOKS) && !allowed {
        eprintln!(
            "shoephoned: this build has the test-hooks feature, which serves an approval \
             endpoint needing no security key; refusing to start. Build without --features \
             test-hooks."
        );
        return Some(Status::Precondition);
    }
    None
}

fn main() -> ExitCode {
    if let Some(status) = test_hooks_refusal() {
        return status.into();
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("shoephoned {VERSION}");
        return Status::Ok.into();
    }
    run(&args).into()
}

/// Where the deployed daemon keeps its config; `--config` overrides it.
const DEFAULT_CONFIG: &str = "/etc/shoephone/shoephoned.toml";

fn usage() -> Status {
    eprintln!(
        "usage: shoephoned [--config <file>] (serve | init-ca [--stdout] | enroll --name <device>\n                                          | devices [--export-keys] | forget (--name <device> | --id <handle>)\n                                          | untrust <project> [--json])\n       shoephoned --version\n\n--config defaults to /etc/shoephone/shoephoned.toml"
    );
    Status::Usage
}

/// The parsed command line. Flags take the next token as their value only
/// when it is not itself a flag, so `--name --config x` is a usage error
/// rather than a device named `--config`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    config: Option<String>,
    name: Option<String>,
    id: Option<String>,
    verb: Option<String>,
    /// The verb's positional argument (`untrust <project>`).
    arg: Option<String>,
    json: bool,
    /// `devices --export-keys`.
    export_keys: bool,
    /// `init-ca --stdout`.
    stdout: bool,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" | "--name" | "--id" => {
                let value = it
                    .next()
                    .filter(|v| !v.starts_with("--"))
                    .ok_or_else(|| format!("{a} needs a value"))?;
                let slot = match a.as_str() {
                    "--config" => &mut out.config,
                    "--name" => &mut out.name,
                    _ => &mut out.id,
                };
                if slot.is_some() {
                    return Err(format!("{a} given twice"));
                }
                *slot = Some(value.clone());
            }
            "--json" => out.json = true,
            "--export-keys" => out.export_keys = true,
            "--stdout" => out.stdout = true,
            flag if flag.starts_with("--") => return Err(format!("unknown flag {flag}")),
            verb if out.verb.is_none() => out.verb = Some(verb.to_owned()),
            arg if out.verb.as_deref() == Some("untrust") && out.arg.is_none() => {
                out.arg = Some(arg.to_owned())
            }
            extra => return Err(format!("unexpected argument {extra:?}")),
        }
    }
    Ok(out)
}

fn run(args: &[String]) -> Status {
    let parsed = match parse(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("shoephoned: {e}");
            return usage();
        }
    };
    // A missing verb is a usage error before anything else: the default
    // config path must not turn `shoephoned` alone into "config not found".
    if parsed.verb.is_none() {
        return usage();
    }
    if parsed.stdout {
        if parsed.verb.as_deref() != Some("init-ca") || parsed.name.is_some() || parsed.id.is_some()
        {
            return usage();
        }
        let out = std::io::stdout();
        return init_ca_stdout(out.is_terminal(), &mut out.lock(), &mut std::io::stderr());
    }
    let config_path = parsed.config.unwrap_or_else(|| DEFAULT_CONFIG.to_owned());
    let config = match native::config_from_file(&PathBuf::from(config_path)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("shoephoned: {e}");
            return Status::Precondition;
        }
    };
    if parsed.json && parsed.verb.as_deref() != Some("untrust") {
        return usage();
    }
    if parsed.export_keys && parsed.verb.as_deref() != Some("devices") {
        return usage();
    }
    match (parsed.verb.as_deref(), parsed.name, parsed.id) {
        (Some("untrust"), None, None) => match parsed.arg {
            Some(project) => untrust(&config, &project, parsed.json),
            None => usage(),
        },
        (Some("serve"), None, None) => serve(config),
        (Some("init-ca"), None, None) => init_ca(&config.ca_key),
        (Some("enroll"), Some(name), None) => enroll(&config, &name),
        (Some("devices"), None, None) if parsed.export_keys => export_keys(&config),
        (Some("devices"), None, None) => devices(&config),
        (Some("forget"), Some(target), None) | (Some("forget"), None, Some(target)) => {
            forget(&config, &target)
        }
        _ => usage(),
    }
}

fn init_ca(path: &Path) -> Status {
    // No exists() check: write_openssh_file creates the file with
    // create_new, so an existing file or a planted symlink fails the open
    // instead of being truncated.
    let ca = match UserCa::generate("shoephone user CA") {
        Ok(ca) => ca,
        Err(e) => {
            eprintln!("shoephoned: {e}");
            return Status::Permanent;
        }
    };
    if let Err(e) = ca.write_openssh_file(path) {
        eprintln!("shoephoned: {e}; refusing to overwrite an existing CA");
        return Status::Precondition;
    }
    match ca.public_key_line() {
        Ok(line) => {
            eprintln!(
                "shoephoned: wrote {} (mode 0600); it must be owned by root",
                path.display()
            );
            eprintln!("shoephoned: TrustedUserCAKeys line for every host follows on stdout");
            println!("{line}");
            Status::Ok
        }
        Err(e) => {
            eprintln!("shoephoned: {e}");
            Status::Permanent
        }
    }
}

/// `init-ca --stdout`: the key goes down a pipe, to whatever keeps it, and is
/// written nowhere else.
fn init_ca_stdout(terminal: bool, out: &mut dyn Write, note: &mut dyn Write) -> Status {
    if terminal {
        let _ = writeln!(
            note,
            "shoephoned: standard output is a terminal; pipe the private key into what keeps it"
        );
        return Status::Precondition;
    }
    let written = UserCa::generate("shoephone user CA").and_then(|ca| {
        let line = ca.public_key_line()?;
        Ok((ca.private_key_text()?, line))
    });
    let (key, line) = match written {
        Ok(written) => written,
        Err(e) => {
            let _ = writeln!(note, "shoephoned: {e}");
            return Status::Permanent;
        }
    };
    if let Err(e) = out.write_all(key.as_bytes()).and_then(|()| out.flush()) {
        let _ = writeln!(note, "shoephoned: writing the key: {e}");
        return Status::Permanent;
    }
    let _ = writeln!(
        note,
        "shoephoned: TrustedUserCAKeys line for every host:\n{line}"
    );
    Status::Ok
}

/// Whether something is already listening where the daemon would.
///
/// `serve` loads `devices.json` once at startup and keeps the list in
/// memory, writing the whole list back whenever it changes. So a removal
/// made on disk underneath a running daemon is not merely late — it is
/// undone by the daemon's next save, which knows nothing about it. The next
/// `push/register` would resurrect the device we just removed, and nothing
/// would report it. Refusing to run is the only honest option.
fn daemon_is_listening(listen: &str) -> bool {
    let Ok(addrs) = listen.to_socket_addrs() else {
        return false;
    };
    addrs
        .into_iter()
        .any(|a| TcpStream::connect_timeout(&a, Duration::from_millis(500)).is_ok())
}

fn devices(config: &Config) -> Status {
    let store = Store::new(&config.state_dir);
    let devices = match store.load_devices() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("shoephoned: {e}");
            return Status::Precondition;
        }
    };
    if devices.is_empty() {
        eprintln!("shoephoned: no enrolled devices; `shoephoned enroll --name <device>`");
        return Status::Empty;
    }
    for d in &devices {
        // Say which devices cannot be pushed to, because that is the
        // difference an operator is usually looking for: a device enrolled
        // before per-device push secrets existed is refused at
        // push/register and silently receives nothing.
        let push = match (&d.push_token, &d.push_secret_sha256) {
            (Some(_), Some(_)) => "push ok",
            (Some(_), None) => "push token but no secret: re-enroll for notifications",
            (None, _) => "no push token registered",
        };
        // Epoch seconds, as the daemon stores them, plus an age: which
        // enrollment is the stale one is the question this list answers.
        let age = store::unix(SystemTime::now()).saturating_sub(d.enrolled_at) / 86_400;
        // The handle first: it is the only field guaranteed to identify one
        // device, and it is what `forget --id` takes.
        println!(
            "{}\t{}\t{}\t{age}d ago\t{}",
            d.handle(),
            d.name,
            d.enrolled_at,
            push
        );
    }
    Status::Ok
}

/// `devices --export-keys`: the enrolled devices' public keys on stdout, as
/// the tables a runner's configuration takes. Stdout holds only those
/// tables; anything said about a device goes to stderr.
fn export_keys(config: &Config) -> Status {
    let devices = match Store::new(&config.state_dir).load_devices() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("shoephoned: {e}");
            return Status::Precondition;
        }
    };
    if devices.is_empty() {
        eprintln!("shoephoned: no enrolled devices; `shoephoned enroll --name <device>`");
        return Status::Empty;
    }
    let (text, skipped) = store::export_approver_keys(&devices);
    for handle in &skipped {
        eprintln!(
            "shoephoned: device {handle} is left out: its key is not ES256, which is the only \
             kind a runner checks"
        );
    }
    if text.is_empty() {
        return Status::Empty;
    }
    print!("{text}");
    Status::Ok
}

/// Remove an enrolled approver.
///
/// There is no remote form of this and there should not be: the approver is
/// the root of the whole model, so the ability to remove one must not be
/// reachable by anything the approver authorizes. Same custody as `enroll`.
fn forget(config: &Config, target: &str) -> Status {
    if daemon_is_listening(&config.listen) {
        eprintln!(
            "shoephoned: something is listening on {}, so shoephoned is probably running.",
            config.listen
        );
        eprintln!(
            "shoephoned: it holds the device list in memory and would write this removal back out. Stop it first:"
        );
        eprintln!("shoephoned:     systemctl stop shoephoned");
        return Status::Precondition;
    }
    let store = Store::new(&config.state_dir);
    let matches = match store.match_devices(target) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("shoephoned: {e}");
            return Status::Precondition;
        }
    };
    // Names are not unique and the ambiguous case is the common one: a
    // replacement enrolled under the name it replaces. Resolving it by
    // picking one, or by removing both, would take the working device at the
    // moment this tool is reached for. So it refuses and shows the handles.
    if matches.len() > 1 {
        eprintln!(
            "shoephoned: {target:?} matches {} devices; name it by handle instead:",
            matches.len()
        );
        for d in &matches {
            let age = (store::unix(SystemTime::now()).saturating_sub(d.enrolled_at)) / 86_400;
            eprintln!(
                "shoephoned:     --id {}   ({}, enrolled {age}d ago)",
                d.handle(),
                d.name
            );
        }
        return Status::Usage;
    }
    let Some(found) = matches.first() else {
        eprintln!("shoephoned: no enrolled device matching {target:?}");
        if let Ok(d) = store.load_devices() {
            for x in &d {
                eprintln!("shoephoned:     {} {}", x.handle(), x.name);
            }
        }
        return Status::Usage;
    };
    let name = found.name.clone();
    let remaining = match store.forget_device(&found.handle()) {
        Ok(Some(n)) => n,
        Ok(None) => {
            eprintln!("shoephoned: {target:?} vanished between the lookup and the removal");
            return Status::Precondition;
        }
        Err(e) => {
            eprintln!("shoephoned: {e}");
            return Status::Precondition;
        }
    };
    eprintln!(
        "shoephoned: removed {name:?}; {remaining} device(s) remain. Its key can no longer approve anything."
    );
    eprintln!(
        "shoephoned: windows the device already opened stay open until they end or are killed."
    );
    if remaining > 0 {
        eprintln!("shoephoned: the other devices are told when the daemon starts.");
    }
    if remaining == 0 {
        // Recoverable, but only from this console, so say so plainly rather
        // than refusing: an operator removing a lost phone may have no other
        // device to keep.
        eprintln!(
            "shoephoned: NO APPROVERS REMAIN. Nothing can be approved until you run `shoephoned enroll --name <device>` here."
        );
    }
    eprintln!("shoephoned: start the daemon again: systemctl start shoephoned");
    Status::Ok
}

/// Drop a project's trusted candidate.
///
/// Console-only, like `forget`, but safe with the daemon running: the write
/// takes the same lock the daemon takes, and the daemon reads `trusted.json`
/// again on its next runner poll and trust approval.
///
/// The removal is ledgered as an `untrusted` line ([`Store::untrust`]). The
/// console has no push channel, so the phone learns of it from the ledger
/// view, not from a notification.
fn untrust(config: &Config, project: &str, json: bool) -> Status {
    let store = Store::new(&config.state_dir);
    match store.untrust(project) {
        Ok(Some(record)) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "project": record.project,
                        "removed": true,
                        "digest": record.digest,
                    })
                );
            } else {
                println!("{}", record.digest);
            }
            eprintln!(
                "shoephoned: {project:?} is no longer trusted; the next trust job starts from no baseline."
            );
            Status::Ok
        }
        Ok(None) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "project": project, "removed": false })
                );
            }
            eprintln!("shoephoned: {project:?} has no trust record; nothing to remove");
            Status::Empty
        }
        Err(e) => {
            eprintln!("shoephoned: {e}");
            Status::Precondition
        }
    }
}

fn enroll(config: &Config, name: &str) -> Status {
    let store = Store::new(&config.state_dir);
    // Fail here rather than after someone has walked to their phone, scanned
    // the code and passed Face ID. The daemon refuses the same name again at
    // enroll_finish, which is the check that counts -- this one only saves
    // the trip.
    match store.load_devices() {
        Ok(devices) => {
            if let Some(taken) = devices.iter().find(|d| d.name == name) {
                eprintln!("shoephoned: a device named {name:?} is already enrolled");
                eprintln!(
                    "shoephoned: remove it with `shoephoned forget --id {}`, or choose another name",
                    taken.handle()
                );
                return Status::Usage;
            }
        }
        Err(e) => {
            eprintln!("shoephoned: {e}");
            return Status::Precondition;
        }
    }
    let raw = enroll_code(config.callers.is_some());
    let code = EnrollCode {
        sha256: store::sha256_hex(&raw),
        device_name: name.to_owned(),
        expires_at: store::unix(SystemTime::now()) + EnrollCode::TTL_SECS,
        failures: 0,
    };
    if let Err(e) = store.save_enroll_code(&code) {
        eprintln!("shoephoned: {e}");
        return Status::Precondition;
    }
    let pretty = grouped(&raw);
    eprintln!(
        "shoephoned: enrollment for {name:?} is open for {} minutes; scan this with the Shoephone app, or enter the code",
        EnrollCode::TTL_SECS / 60
    );
    // The QR carries the daemon's origin too, so a fresh app configures
    // itself from the scan. It goes to stderr with the chatter; stdout
    // stays the bare code for anything that captures it.
    let mut payload = format!(
        "shoephone://enroll?daemon={}&code={}",
        config.rp_origin, pretty
    );
    if let Some(access) = &config.access {
        match native::access_secret(access) {
            Ok(secret) => payload.push_str(&format!("&id={}&secret={secret}", access.client_id)),
            Err(e) => {
                eprintln!("shoephoned: {e}");
                return Status::Precondition;
            }
        }
    }
    match qr_text(&payload) {
        Some(qr) => eprintln!("\n{qr}"),
        None => eprintln!("shoephoned: (QR code too large to render)"),
    }
    println!("{pretty}");
    Status::Ok
}

/// A new enrollment code. With sign-in on it is 130 random bits, too long to
/// guess, so that wrong guesses need not be counted and a stranger's cannot
/// cancel it; without, it is the 40 bits that five guesses are allowed at.
/// No letter or digit that reads as another is used, and the daemon takes
/// either case.
fn enroll_code(sign_in: bool) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut buf = vec![0u8; if sign_in { 26 } else { 8 }];
    OsEntropy.fill(&mut buf);
    buf.iter()
        .map(|b| ALPHABET[(b & 31) as usize] as char)
        .collect()
}

/// `code` in groups of four, as it is read out and typed in.
fn grouped(code: &str) -> String {
    code.as_bytes()
        .chunks(4)
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join("-")
}

/// A QR code as terminal text, two modules per character row using half
/// blocks, with a two-module quiet zone. Low error correction: a terminal
/// renders every module perfectly, and the smaller code scans faster. Light modules are drawn, dark
/// ones are left to the background, which is the right way round on the
/// dark terminals a console usually has; phone scanners read either.
fn qr_text(payload: &str) -> Option<String> {
    let qr = qrcodegen::QrCode::encode_text(payload, qrcodegen::QrCodeEcc::Low).ok()?;
    let size = qr.size();
    const QUIET: i32 = 2;
    let light = |x: i32, y: i32| !qr.get_module(x, y);
    let mut out = String::new();
    let mut y = -QUIET;
    while y < size + QUIET {
        for x in -QUIET..size + QUIET {
            let top = light(x, y);
            let bottom = light(x, y + 1);
            out.push(match (top, bottom) {
                (true, true) => '\u{2588}',
                (true, false) => '\u{2580}',
                (false, true) => '\u{2584}',
                (false, false) => ' ',
            });
        }
        out.push('\n');
        y += 2;
    }
    Some(out)
}

fn serve(config: Config) -> Status {
    // Taken before anything in the state directory is read or written, and
    // held while this process serves.
    let files = FileStorage::new(&config.state_dir);
    let _lock = match files.lock() {
        Ok(lock) => {
            if let Err(e) = files.remove_temp_files() {
                eprintln!("shoephoned: {e}");
            }
            Some(lock)
        }
        Err(LockError::Held) => {
            eprintln!(
                "shoephoned: another daemon holds {}; nothing was changed",
                config.state_dir.display()
            );
            return Status::Precondition;
        }
        Err(LockError::Unavailable(e)) => {
            eprintln!("shoephoned: {e}; going on without the lock");
            None
        }
    };
    let daemon = match native::daemon(config) {
        Ok(d) => Arc::new(d),
        Err(e) => {
            eprintln!("shoephoned: {e}");
            return Status::Precondition;
        }
    };
    let listen = daemon.config().listen.clone();
    let devices = daemon.device_names();
    let hosts: Vec<&String> = daemon.config().principals.keys().collect();
    eprintln!(
        "shoephoned {VERSION}: {} host(s), {} enrolled device(s), listening on {listen}",
        hosts.len(),
        devices.len()
    );
    if devices.is_empty() {
        eprintln!("shoephoned: nothing can be approved until a device is enrolled");
    }
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("shoephoned: runtime: {e}");
            return Status::Permanent;
        }
    };
    rt.block_on(async move {
        let listener = match tokio::net::TcpListener::bind(&listen).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("shoephoned: bind {listen}: {e}");
                return Status::Precondition;
            }
        };
        native::spawn_reaper(&daemon);
        let app = daemon.router();
        let shutdown = async {
            let ctrl_c = tokio::signal::ctrl_c();
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                match signal(SignalKind::terminate()) {
                    Ok(mut term) => tokio::select! {
                        _ = ctrl_c => {}
                        _ = term.recv() => {}
                    },
                    Err(_) => {
                        let _ = ctrl_c.await;
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = ctrl_c.await;
            }
            eprintln!("shoephoned: shutting down; open windows and waiting requests are saved, and stay as they are");
        };
        match axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await
        {
            Ok(()) => Status::Ok,
            Err(e) => {
                eprintln!("shoephoned: serve: {e}");
                Status::RetryUnknown
            }
        }
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn init_ca_refuses_a_terminal() {
        let (mut out, mut note) = (Vec::new(), Vec::new());
        let status = super::init_ca_stdout(true, &mut out, &mut note);
        assert_eq!(status, super::Status::Precondition);
        assert!(out.is_empty(), "no key to a terminal");
        assert!(String::from_utf8(note).unwrap().contains("terminal"));
    }

    #[test]
    fn init_ca_puts_the_key_on_one_stream_and_its_line_on_the_other() {
        let (mut out, mut note) = (Vec::new(), Vec::new());
        let status = super::init_ca_stdout(false, &mut out, &mut note);
        assert_eq!(status, super::Status::Ok);
        let ca = super::UserCa::from_openssh(&out).unwrap();
        let note = String::from_utf8(note).unwrap();
        assert!(note.contains(&ca.public_key_line().unwrap()), "{note}");
        assert!(!note.contains("PRIVATE"), "{note}");
    }

    #[test]
    fn a_code_is_long_only_with_sign_in_on() {
        assert_eq!(super::enroll_code(false).len(), 8);
        let long = super::enroll_code(true);
        assert_eq!(long.len(), 26);
        assert!(
            long.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        );
        assert_eq!(super::grouped("ABCDEFGH"), "ABCD-EFGH");
        assert_eq!(super::grouped(&long).len(), 32);
    }

    #[test]
    fn qr_text_has_a_quiet_zone_and_the_finder_pattern() {
        let text =
            qr_text("shoephone://enroll?daemon=https://approve.example&code=ABCD-EFGH").unwrap();
        let rows: Vec<&str> = text.lines().collect();
        // Quiet zone: the first row is two module rows of light, i.e. all full blocks.
        assert!(rows[0].chars().all(|c| c == '\u{2588}'), "{:?}", rows[0]);
        // Row 1 starts with quiet zone, then the finder pattern's top edge: a
        // dark 7-wide bar whose top half is dark and bottom half is dark too,
        // except the row pairs straddle it; just check the first module column
        // after the quiet zone is not light in both halves.
        let second: Vec<char> = rows[1].chars().collect();
        assert_eq!(second[0], '\u{2588}');
        assert_ne!(second[2], '\u{2588}');
        assert!(rows.len() > 10);
    }

    use super::*;

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn export_keys_is_a_flag_of_devices() {
        let p = parse(&argv("--config x devices --export-keys")).unwrap();
        assert_eq!(p.verb.as_deref(), Some("devices"));
        assert!(p.export_keys);
        assert!(!parse(&argv("devices")).unwrap().export_keys);
        assert!(parse(&argv("devices --export-keys=x")).is_err());
    }

    #[test]
    fn flags_take_values_that_are_not_flags() {
        let p = parse(&argv("--config /etc/x.toml enroll --name phone")).unwrap();
        assert_eq!(p.config.as_deref(), Some("/etc/x.toml"));
        assert_eq!(p.verb.as_deref(), Some("enroll"));
        assert_eq!(p.name.as_deref(), Some("phone"));

        let p = parse(&argv("--config x --name laptop enroll")).unwrap();
        assert_eq!(
            p.verb.as_deref(),
            Some("enroll"),
            "a flag value is not the verb"
        );

        let p = parse(&argv("--config enroll enroll")).unwrap();
        assert_eq!(p.config.as_deref(), Some("enroll"));
        assert_eq!(p.verb.as_deref(), Some("enroll"));

        assert!(
            parse(&argv("enroll --name --config x")).is_err(),
            "a flag is not a value"
        );
        assert!(parse(&argv("--config x serve extra")).is_err());
        assert!(parse(&argv("--config x --bogus serve")).is_err());
        assert!(parse(&argv("--config x --config y serve")).is_err());
    }

    #[test]
    fn untrust_takes_a_project_and_json() {
        let p = parse(&argv("--config x untrust web --json")).unwrap();
        assert_eq!(p.verb.as_deref(), Some("untrust"));
        assert_eq!(p.arg.as_deref(), Some("web"));
        assert!(p.json);
        assert!(parse(&argv("untrust web extra")).is_err());
    }
}
