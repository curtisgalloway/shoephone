// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! `shoephoned` — the grant daemon on the failsafe host.
//!
//! These verbs read `--config <file>` (default
//! `/etc/shoephone/shoephoned.toml`), except where one says otherwise. On the
//! normal daemon those about devices and trust run only at its own console;
//! a daemon that runs as a Worker has no console, and `remote` asks it for
//! them.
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
//!   nothing else. Like `enroll` here, it reads the root-only device
//!   file. Nothing it prints is secret.
//! - `forget --name <device>` or `--id <handle>`: remove one. Human-only,
//!   for the same reason as `enroll`, and it refuses to run
//!   while the daemon holds the device list in memory. Names are not
//!   unique, so an ambiguous one is refused rather than resolved.
//! - `untrust <project> [--json]`: drop the project's trusted candidate, so
//!   the next trust job starts from no baseline. Works while
//!   the daemon runs; it notices on its next runner poll. Exits 0 when a
//!   record was removed and 1 when there was nothing to remove.
//! - `remote --daemon <https url> [--token-file <file>] <verb ...>`: `enroll`,
//!   `devices`, `forget` or `untrust`, done by a Worker for whoever holds its
//!   `ADMIN_TOKEN`. It reads no configuration.

use std::io::{IsTerminal as _, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use shoephone::admin::{self, Enrollment, Forgotten};
use shoephone::ca::{UserCa, UserCaFiles as _};
use shoephone::client::Error;
use shoephone::config::Config;
use shoephone::console;
use shoephone::exit::{Status, VERSION};
use shoephone::file_storage::{FileStorage, LockError};
use shoephone::native;
use shoephone::remote::{self, Remote};
use shoephone::server;
use shoephone::store::Store;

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
    if args.first().is_some_and(|a| a == "remote") {
        return remote_verbs(&args[1..]).into();
    }
    run(&args).into()
}

/// Where the deployed daemon keeps its config; `--config` overrides it.
const DEFAULT_CONFIG: &str = "/etc/shoephone/shoephoned.toml";

fn usage() -> Status {
    eprintln!(
        "usage: shoephoned [--config <file>] (serve | init-ca [--stdout] | enroll --name <device>\n                                          | devices [--export-keys] | forget (--name <device> | --id <handle>)\n                                          | untrust <project> [--json])\n       shoephoned remote --daemon <https url> [--token-file <file>]\n                                          (enroll --name <device> | devices [--export-keys]\n                                          | forget (--name <device> | --id <handle>)\n                                          | untrust <project> [--json])\n       shoephoned --version\n\n--config defaults to /etc/shoephone/shoephoned.toml"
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
        let flags = parsed.name.is_some()
            || parsed.id.is_some()
            || parsed.config.is_some()
            || parsed.json
            || parsed.export_keys;
        if parsed.verb.as_deref() != Some("init-ca") || flags {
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
        (Some("devices"), None, None) => devices(&config, parsed.export_keys),
        (Some("forget"), Some(target), None) | (Some("forget"), None, Some(target)) => {
            forget(&config, &target)
        }
        _ => usage(),
    }
}

/// What follows `remote`: the two flags of the connection, and a verb with
/// its own, read as at the console.
#[derive(Debug, PartialEq, Eq)]
struct RemoteArgs {
    daemon: String,
    token_file: Option<PathBuf>,
    verb: Args,
}

/// Nothing is quoted back: a token pasted onto the command line by mistake
/// must not reach a terminal or a log.
fn parse_remote(args: &[String]) -> Result<RemoteArgs, &'static str> {
    const WRONG: &str = "`remote` does not take those arguments; the token is read from \
                         standard input or --token-file, never from the command line";
    let (mut daemon, mut token_file, mut rest) = (None, None, Vec::new());
    let mut it = args.iter();
    // One pass, so that a flag's value is the argument right after it, and
    // never one from beyond a flag taken out here.
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "--daemon" => Some(&mut daemon),
            "--token-file" => Some(&mut token_file),
            "--config" | "--name" | "--id" => None,
            _ => {
                rest.push(a.clone());
                continue;
            }
        };
        let value = it.next().filter(|v| !v.starts_with("--")).ok_or(WRONG)?;
        let Some(slot) = slot else {
            rest.extend([a.clone(), value.clone()]);
            continue;
        };
        if slot.replace(value.clone()).is_some() {
            return Err(WRONG);
        }
    }
    let verb = parse(&rest).map_err(|_| WRONG)?;
    if verb.config.is_some() || verb.stdout {
        return Err(WRONG);
    }
    Ok(RemoteArgs {
        daemon: daemon.ok_or("`remote` needs --daemon <https url>")?,
        token_file: token_file.map(PathBuf::from),
        verb,
    })
}

/// The one administration call a command line asks for.
enum Ask {
    Enroll(String),
    Devices(bool),
    Forget(String),
    Untrust(String),
}

fn ask(args: &Args) -> Option<Ask> {
    let verb = args.verb.as_deref()?;
    if (args.json && verb != "untrust") || (args.export_keys && verb != "devices") {
        return None;
    }
    match (verb, &args.name, &args.id) {
        ("enroll", Some(name), None) => Some(Ask::Enroll(name.clone())),
        ("devices", None, None) => Some(Ask::Devices(args.export_keys)),
        ("forget", Some(target), None) | ("forget", None, Some(target)) => {
            Some(Ask::Forget(target.clone()))
        }
        ("untrust", None, None) => args.arg.clone().map(Ask::Untrust),
        _ => None,
    }
}

/// The console's verbs, done by a daemon elsewhere. It needs no local
/// configuration.
fn remote_verbs(args: &[String]) -> Status {
    let parsed = match parse_remote(args) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("shoephoned: {e}");
            return usage();
        }
    };
    let Some(ask) = ask(&parsed.verb) else {
        return usage();
    };
    let remote = remote::daemon_url(&parsed.daemon).and_then(|url| {
        let token = remote::read_token(parsed.token_file.as_deref())?;
        Ok(Remote::new(url, token))
    });
    let remote = match remote {
        Ok(remote) => remote,
        Err((status, why)) => {
            eprintln!("shoephoned: {why}");
            return status;
        }
    };
    // As a hint prints it, to be run with the file's name filled in.
    let program = format!(
        "shoephoned remote --daemon {} --token-file <file>",
        remote.base()
    );
    let done = match ask {
        Ask::Enroll(name) => {
            let request = admin::EnrollRequest { name: name.clone() };
            remote.call("enroll", &request).map(|reply| {
                if let Enrollment::Opened { rp_origin, .. } = &reply
                    && !remote.is_origin(rp_origin)
                {
                    eprintln!(
                        "shoephoned: warning: the code is for {:?}, which is not the address \
                         given to --daemon; check that it is the daemon you meant",
                        shoephone::text::printable(rp_origin)
                    );
                }
                console::enrollment(&program, &name, &reply, "")
            })
        }
        Ask::Devices(export_keys) => remote
            .devices(export_keys)
            .map(|reply| console::devices(&program, &reply)),
        Ask::Forget(target) => {
            let request = admin::ForgetRequest {
                target: target.clone(),
            };
            remote
                .call("forget", &request)
                .map(|reply| console::forgotten(&program, &target, &reply))
        }
        Ask::Untrust(project) => {
            let request = admin::UntrustRequest {
                project: project.clone(),
            };
            remote
                .call("untrust", &request)
                .map(|reply| console::untrusted(&project, parsed.verb.json, &reply))
        }
    };
    done.unwrap_or_else(|e| {
        if e.is_missing_route() {
            eprintln!(
                "shoephoned: that daemon serves no administration; set the Worker secret \
                 ADMIN_TOKEN"
            );
            return Status::Precondition;
        }
        match &e {
            // The CLI's wording points at a command that does not serve here.
            Error::Ambiguous(why) => eprintln!(
                "shoephoned: the daemon may have acted on this; the outcome is unknown: {why}; \
                 run `{program} devices` before trying again"
            ),
            _ => eprintln!("shoephoned: {e}"),
        }
        e.status()
    })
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

fn devices(config: &Config, export_keys: bool) -> Status {
    match admin::devices(&Store::new(&config.state_dir), export_keys) {
        Ok(reply) => console::devices("shoephoned", &reply),
        Err(e) => failed(&e),
    }
}

fn failed(why: &str) -> Status {
    eprintln!("shoephoned: {why}");
    Status::Precondition
}

/// Remove an enrolled approver.
///
/// The approver is the root of the whole model, so the ability to remove one
/// must not be reachable by anything the approver authorizes: the console, or
/// the Worker's `ADMIN_TOKEN`, which only the operator holds. Same custody as
/// `enroll`.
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
    let reply = match admin::forget(&store, target, SystemTime::now()) {
        Ok(reply) => reply,
        Err(e) => return failed(&e),
    };
    let status = console::forgotten("shoephoned", target, &reply);
    if let Forgotten::Removed { remaining, .. } = reply {
        if remaining > 0 {
            eprintln!("shoephoned: the other devices are told when the daemon starts.");
        }
        eprintln!("shoephoned: start the daemon again: systemctl start shoephoned");
    }
    status
}

/// Drop a project's trusted candidate.
///
/// Console-only for the normal daemon, like `forget`, but safe with the daemon
/// running: the write takes the same lock the daemon takes, and the daemon
/// reads `trusted.json` again on its next runner poll and trust approval.
///
/// The removal is ledgered as an `untrusted` line ([`admin::untrust`]). The
/// console has no push channel, so the phone learns of it from the ledger
/// view, not from a notification.
fn untrust(config: &Config, project: &str, json: bool) -> Status {
    match admin::untrust(&Store::new(&config.state_dir), project, SystemTime::now()) {
        Ok(reply) => console::untrusted(project, json, &reply),
        Err(e) => failed(&e),
    }
}

fn enroll(config: &Config, name: &str) -> Status {
    let reply = match admin::enroll(
        &Store::new(&config.state_dir),
        name,
        config.callers.is_some(),
        &config.rp_origin,
        SystemTime::now(),
    ) {
        Ok(reply) => reply,
        Err(e) => return failed(&e),
    };
    let mut extra = String::new();
    if let (Some(access), Enrollment::Opened { .. }) = (&config.access, &reply) {
        match native::access_secret(access) {
            Ok(secret) => extra = format!("&id={}&secret={secret}", access.client_id),
            Err(e) => return failed(&e.to_string()),
        }
    }
    console::enrollment("shoephoned", name, &reply, &extra)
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
