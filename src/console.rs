// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What `shoephoned`'s administration verbs print, at the console and from
//! `shoephoned remote`. `program` is how the reader runs the same program,
//! for the hints that name another verb.

use std::time::SystemTime;

use crate::exit::Status;
use crate::store;
use shoephone_approver::admin::{DeviceLine, Devices, Enrollment, Forgotten, PushState, Untrusted};

/// Days since `at`, which the daemon stores as epoch seconds: which
/// enrollment is the stale one is the question a list of devices answers.
fn age(at: u64) -> u64 {
    store::unix(SystemTime::now()).saturating_sub(at) / 86_400
}

/// `extra` goes at the end of the QR code's address, for a daemon behind an
/// access proxy.
pub fn enrollment(program: &str, name: &str, reply: &Enrollment, extra: &str) -> Status {
    let (code, rp_origin, minutes) = match reply {
        Enrollment::Taken { handle } => {
            eprintln!("shoephoned: a device named {name:?} is already enrolled");
            eprintln!(
                "shoephoned: remove it with `{program} forget --id {handle}`, or choose another name"
            );
            return Status::Usage;
        }
        Enrollment::Opened {
            code,
            rp_origin,
            minutes,
        } => (code, rp_origin, minutes),
    };
    eprintln!(
        "shoephoned: enrollment for {name:?} is open for {minutes} minutes; scan this with the Shoephone app, or enter the code"
    );
    // The QR carries the daemon's origin too, so a fresh app configures
    // itself from the scan. It goes to stderr with the chatter; stdout
    // stays the bare code for anything that captures it.
    let payload = format!("shoephone://enroll?daemon={rp_origin}&code={code}{extra}");
    match qr_text(&payload) {
        Some(qr) => eprintln!("\n{qr}"),
        None => eprintln!("shoephoned: (QR code too large to render)"),
    }
    println!("{code}");
    Status::Ok
}

fn none_enrolled(program: &str) -> Status {
    eprintln!("shoephoned: no enrolled devices; `{program} enroll --name <device>`");
    Status::Empty
}

/// The list, or with `--export-keys` the tables a runner's configuration
/// takes, which are then all that stdout holds.
pub fn devices(program: &str, reply: &Devices) -> Status {
    if reply.devices.is_empty() {
        return none_enrolled(program);
    }
    if let Some(exported) = &reply.exported {
        for handle in &exported.skipped {
            eprintln!(
                "shoephoned: device {handle} is left out: its key is not ES256, which is the only \
                 kind a runner checks"
            );
        }
        if exported.tables.is_empty() {
            return Status::Empty;
        }
        print!("{}", exported.tables);
        return Status::Ok;
    }
    for d in &reply.devices {
        // Say which devices cannot be pushed to, because that is the
        // difference an operator is usually looking for: a device enrolled
        // before per-device push secrets existed is refused at
        // push/register and silently receives nothing.
        let push = match d.push {
            PushState::Ok => "push ok",
            PushState::NoSecret => "push token but no secret: re-enroll for notifications",
            PushState::NoToken => "no push token registered",
        };
        // The handle first: it is the only field guaranteed to identify one
        // device, and it is what `forget --id` takes.
        println!(
            "{}\t{}\t{}\t{}d ago\t{}",
            d.handle,
            d.name,
            d.enrolled_at,
            age(d.enrolled_at),
            push
        );
    }
    Status::Ok
}

/// Everything about a removal that is the same wherever it is made; the
/// console adds what a stopped daemon needs.
pub fn forgotten(program: &str, target: &str, reply: &Forgotten) -> Status {
    match reply {
        Forgotten::Removed { name, remaining } => {
            eprintln!(
                "shoephoned: removed {name:?}; {remaining} device(s) remain. Its key can no longer approve anything."
            );
            eprintln!(
                "shoephoned: windows the device already opened stay open until they end or are killed."
            );
            if *remaining == 0 {
                // Recoverable, but only by an operator, so say so plainly
                // rather than refusing: one removing a lost phone may have no
                // other device to keep.
                eprintln!(
                    "shoephoned: NO APPROVERS REMAIN. Nothing can be approved until you run `{program} enroll --name <device>` here."
                );
            }
            Status::Ok
        }
        Forgotten::Ambiguous { matches } => {
            eprintln!(
                "shoephoned: {target:?} matches {} devices; name it by handle instead:",
                matches.len()
            );
            for DeviceLine {
                handle,
                name,
                enrolled_at,
                ..
            } in matches
            {
                eprintln!(
                    "shoephoned:     --id {handle}   ({name}, enrolled {}d ago)",
                    age(*enrolled_at)
                );
            }
            Status::Usage
        }
        Forgotten::NoMatch { devices } => {
            eprintln!("shoephoned: no enrolled device matching {target:?}");
            for d in devices {
                eprintln!("shoephoned:     {} {}", d.handle, d.name);
            }
            Status::Usage
        }
        Forgotten::Vanished => {
            eprintln!("shoephoned: {target:?} vanished between the lookup and the removal");
            Status::Precondition
        }
    }
}

pub fn untrusted(project: &str, json: bool, reply: &Untrusted) -> Status {
    match &reply.record {
        Some(record) => {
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
        None => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "project": project, "removed": false })
                );
            }
            eprintln!("shoephoned: {project:?} has no trust record; nothing to remove");
            Status::Empty
        }
    }
}

/// A QR code as terminal text, two modules per character row using half
/// blocks, with a two-module quiet zone. Low error correction: a terminal
/// renders every module perfectly, and the smaller code scans faster. Light
/// modules are drawn, dark ones are left to the background, which is the right
/// way round on the dark terminals a console usually has; phone scanners read
/// either.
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
