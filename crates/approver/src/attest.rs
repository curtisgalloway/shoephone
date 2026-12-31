// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Attest requests: an outside service asks the approver to sign a short
//! statement, and checks the signature itself.
//!
//! An attest request carries no SSH key and runs nothing. A service the
//! daemon's configuration names (for example a message board that gates its
//! admin actions) builds a statement: its own name, up to
//! [`MAX_FIELDS`] `key=value` lines describing the action, and a nonce of its
//! own. The approver's device shows every line, signs the SHA-256 of the
//! statement plus the daemon's nonce, and the daemon hands the signed
//! assertion back to the requester, which passes it to the service. The
//! service rebuilds the statement from its own copy and verifies the
//! assertion against the approver key it pinned. The daemon is a relay: it
//! can refuse or lose an attestation, but never forge one, because it holds
//! no approver key.
//!
//! Same shape as [`crate::job`]: a pure state machine with no I/O and no
//! clock of its own. An attest request holds the gate's one slot from filing
//! until its verdict, so the approver is never asked two questions at once,
//! and it counts against the rate cap like any other request. A decline or
//! a timeout costs the usual cooldown.

use crate::host::{Duration, SystemTime, UNIX_EPOCH};
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gate::{Gate, Occupant};
use crate::grant::{
    Entropy, LedgerFacts, Policy, Refusal, constant_time_eq, hex_nonce, match_code, printable,
};
use crate::job::Dropped;
use crate::scope::{challenge_of, clean, slug};

/// The first line of every attest statement.
pub const VERSION_LINE: &str = "shoephone-attest-v1";
/// Most `key=value` lines a statement may carry.
pub const MAX_FIELDS: usize = 24;
/// Longest value, in bytes.
pub const MAX_VALUE_BYTES: usize = 512;
/// Keys the statement's own lines use, which a field may not repeat.
const RESERVED: [&str; 3] = ["service", "service_nonce", "nonce"];
/// How long a finished request stays readable by its requester.
pub const RESULT_TTL: Duration = Duration::from_secs(10 * 60);
/// Most finished requests kept for polling, oldest dropped first.
const MAX_FINISHED: usize = 32;

/// The statement an approver signs, minus the daemon's nonce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestScope {
    /// The configured service the statement is for.
    pub service: String,
    /// The service's description of the action, in its order.
    pub fields: Vec<(String, String)>,
    /// The service's own nonce, so it can tell a fresh statement from a
    /// replayed one without trusting the daemon.
    pub service_nonce: String,
}

/// `^[a-z][a-z0-9_]{0,31}$`
fn field_key(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// `^[A-Za-z0-9_-]{16,128}$`: hex or unpadded base64url.
fn service_nonce(s: &str) -> bool {
    (16..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl AttestScope {
    /// True when every line is safe to show and sign: the service is a slug,
    /// there are 1 to [`MAX_FIELDS`] fields with distinct lowercase keys that
    /// are not the statement's own, every value is clean one-line text of at
    /// most [`MAX_VALUE_BYTES`], and the service nonce is 16 to 128 base64url
    /// or hex characters.
    pub fn is_well_formed(&self) -> bool {
        let mut seen = BTreeSet::new();
        slug(&self.service)
            && (1..=MAX_FIELDS).contains(&self.fields.len())
            && self.fields.iter().all(|(k, v)| {
                field_key(k)
                    && !RESERVED.contains(&k.as_str())
                    && seen.insert(k.as_str())
                    && clean(v)
                    && v.len() <= MAX_VALUE_BYTES
            })
            && service_nonce(&self.service_nonce)
    }

    /// The exact bytes the approver signs, with the daemon's nonce last.
    /// `None` unless [`AttestScope::is_well_formed`] holds.
    ///
    /// ```text
    /// shoephone-attest-v1
    /// service=<service>
    /// <key>=<value>          (one line per field, in order)
    /// service_nonce=<service nonce>
    /// nonce=<daemon nonce>
    /// ```
    pub fn bytes_to_sign(&self, nonce: &str) -> Option<Vec<u8>> {
        if !self.is_well_formed() {
            return None;
        }
        let mut s = format!("{VERSION_LINE}\nservice={}\n", self.service);
        for (k, v) in &self.fields {
            s.push_str(k);
            s.push('=');
            s.push_str(v);
            s.push('\n');
        }
        s.push_str(&format!(
            "service_nonce={}\nnonce={nonce}\n",
            self.service_nonce
        ));
        Some(s.into_bytes())
    }

    /// SHA-256 of [`AttestScope::bytes_to_sign`]: the WebAuthn challenge.
    pub fn challenge(&self, nonce: &str) -> Option<[u8; 32]> {
        self.bytes_to_sign(nonce).map(|b| challenge_of(&b))
    }
}

/// Where an attest request stands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AttestState {
    /// Shown to the approver; holds the gate's slot.
    Waiting,
    /// Signed. `assertion` is the approver's WebAuthn credential response,
    /// as the device sent it; `device` is the enrolled device's name.
    Approved {
        assertion: serde_json::Value,
        device: String,
    },
    Declined,
    TimedOut,
}

impl AttestState {
    pub fn name(&self) -> &'static str {
        match self {
            AttestState::Waiting => "pending",
            AttestState::Approved { .. } => "approved",
            AttestState::Declined => "declined",
            AttestState::TimedOut => "timed_out",
        }
    }
}

/// One attest request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Attest {
    pub id: u64,
    pub scope: AttestScope,
    /// The daemon's nonce, the last line of the signed statement.
    pub nonce: String,
    pub match_code: String,
    pub requester: String,
    pub reason: String,
    pub context: Option<String>,
    pub created: SystemTime,
    pub state: AttestState,
    /// When it left `Waiting`.
    pub ended: Option<SystemTime>,
    /// The caller that signed the request, verified by the daemon; `None`
    /// when nothing signed it. Never part of a signed text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
}

/// What happened, for the ledger and the pushes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestEvent {
    Requested {
        id: u64,
        service: String,
        reason: String,
        context: Option<String>,
        at: SystemTime,
    },
    Approved {
        id: u64,
        service: String,
        at: SystemTime,
    },
    Declined {
        id: u64,
        service: String,
        at: SystemTime,
    },
    TimedOut {
        id: u64,
        service: String,
        at: SystemTime,
    },
}

/// Every attest request in the form that outlives the process, each as a
/// value of its own, so that one that cannot be read is dropped without the
/// others.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttestsSnapshot {
    #[serde(default)]
    pub attests: Vec<Value>,
    /// The latest time the instance had seen.
    #[serde(default = "epoch")]
    pub high_water: SystemTime,
}

fn epoch() -> SystemTime {
    UNIX_EPOCH
}

impl Default for AttestsSnapshot {
    fn default() -> Self {
        AttestsSnapshot {
            attests: Vec::new(),
            high_water: UNIX_EPOCH,
        }
    }
}

impl AttestsSnapshot {
    /// Whether `other` holds the same requests. The high-water mark moves on
    /// every call and is not by itself a reason to write.
    pub fn same_state(&self, other: &AttestsSnapshot) -> bool {
        self.attests == other.attests
    }

    /// The ids [`Attests::restore`] asks the ledger about.
    pub fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.attests.iter().filter_map(|a| a.get("id")?.as_u64())
    }
}

/// Whether the ledger shows what `a`'s state claims.
fn backed(a: &Attest, ledger: &LedgerFacts) -> bool {
    let filed = ledger.attest_requested.get(&a.id) == Some(&a.scope.service);
    let approved = ledger.attest_approved.contains(&a.id);
    match a.state {
        AttestState::Waiting => filed && !approved && !ledger.attest_ended.contains(&a.id),
        AttestState::Approved { .. } => filed && approved,
        AttestState::Declined | AttestState::TimedOut => true,
    }
}

/// Every attest request the daemon remembers: at most one waiting, and the
/// finished ones for [`RESULT_TTL`].
#[derive(Debug)]
pub struct Attests {
    all: BTreeMap<u64, Attest>,
    events: Vec<AttestEvent>,
    /// The latest time seen. Every `now` is raised to it, as
    /// [`crate::job::Jobs`] does, so a clock that steps backward cannot
    /// lengthen a request's life.
    high_water: SystemTime,
}

impl Default for Attests {
    fn default() -> Self {
        Attests {
            all: BTreeMap::new(),
            events: Vec::new(),
            high_water: UNIX_EPOCH,
        }
    }
}

impl Attests {
    pub fn new() -> Self {
        Self::default()
    }

    /// What [`Attests::restore`] needs to bring the requests back.
    pub fn snapshot(&self) -> AttestsSnapshot {
        AttestsSnapshot {
            attests: self
                .all
                .values()
                // Nothing in a request fails to serialize; a null is
                // dropped at the next start.
                .map(|a| serde_json::to_value(a).unwrap_or_default())
                .collect(),
            high_water: self.high_water,
        }
    }

    /// Take up where a snapshot left off, keeping only what the audit ledger
    /// stands behind: a waiting request was filed for its service and has no
    /// verdict, an approved one was filed and approved. A declined or timed
    /// out one hands out nothing and needs no line. Call it once, on a fresh
    /// instance. It returns what it left out.
    pub fn restore(&mut self, snapshot: AttestsSnapshot, ledger: &LedgerFacts) -> Vec<Dropped> {
        self.high_water = self.high_water.max(snapshot.high_water);
        let mut dropped = Vec::new();
        for value in snapshot.attests {
            let id = value.get("id").and_then(Value::as_u64);
            let why = match serde_json::from_value::<Attest>(value) {
                Err(_) => "it cannot be read",
                Ok(a) if self.all.contains_key(&a.id) => "its id is saved twice",
                Ok(a) if !a.scope.is_well_formed() => "its statement cannot be signed",
                Ok(a) if !backed(&a, ledger) => "the ledger does not back it",
                Ok(a) => {
                    self.all.insert(a.id, a);
                    continue;
                }
            };
            dropped.push(Dropped {
                what: "attest request",
                id,
                why,
            });
        }
        dropped
    }

    /// Drop the requests for a service the configuration no longer names.
    pub fn keep_services(&mut self, services: &BTreeSet<String>) -> Vec<Dropped> {
        self.drop_unless("its service is no longer configured", |a| {
            services.contains(&a.scope.service)
        })
    }

    /// Drop the approved requests that `stands` does not hold for.
    pub fn drop_approvals(&mut self, stands: impl Fn(u64) -> bool) -> Vec<Dropped> {
        self.drop_unless("the device that approved it is not enrolled", |a| {
            !matches!(a.state, AttestState::Approved { .. }) || stands(a.id)
        })
    }

    /// [`Jobs::drop_unslotted`](crate::job::Jobs::drop_unslotted) for a
    /// waiting request.
    pub fn drop_unslotted(&mut self, holder: Option<Occupant>) -> Vec<Dropped> {
        self.drop_unless("it does not hold the slot it waits in", |a| {
            a.state != AttestState::Waiting || holder == Some(Occupant::Attest(a.id))
        })
    }

    fn drop_unless(&mut self, why: &'static str, keep: impl Fn(&Attest) -> bool) -> Vec<Dropped> {
        let mut dropped = Vec::new();
        self.all.retain(|&id, a| {
            let kept = keep(a);
            if !kept {
                dropped.push(Dropped {
                    what: "attest request",
                    id: Some(id),
                    why,
                });
            }
            kept
        });
        dropped
    }

    /// The ids of the requests held.
    pub fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.all.keys().copied()
    }

    /// Note the verified caller of request `id`.
    pub fn set_caller(&mut self, id: u64, caller: &str) {
        if let Some(a) = self.all.get_mut(&id) {
            a.caller = Some(caller.to_owned());
        }
    }

    /// File a request under `id` (the daemon's shared id counter; the caller
    /// takes it only on success). `services` is the configured list. Refuses
    /// an unknown service, a malformed statement or an empty reason before
    /// the gate is asked, so none of those costs the cap.
    #[allow(clippy::too_many_arguments)]
    pub fn request(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        policy: &Policy,
        entropy: &mut dyn Entropy,
        services: &BTreeSet<String>,
        id: u64,
        scope: AttestScope,
        requester: &str,
        reason: &str,
        context: Option<String>,
    ) -> Result<Attest, Refusal> {
        let now = self.tick(now, gate, policy);
        if !services.contains(&scope.service) {
            return Err(Refusal::UnknownService);
        }
        if !scope.is_well_formed() {
            return Err(Refusal::MalformedStatement);
        }
        let reason = printable(reason.trim(), 200);
        if reason.is_empty() {
            return Err(Refusal::NoReason);
        }
        gate.admit(now, policy, Occupant::Attest(id))?;
        let attest = Attest {
            id,
            nonce: hex_nonce(entropy),
            match_code: match_code(entropy),
            requester: printable(requester, 64),
            reason: reason.clone(),
            context: context.clone(),
            created: now,
            state: AttestState::Waiting,
            ended: None,
            scope,
            caller: None,
        };
        self.events.push(AttestEvent::Requested {
            id,
            service: attest.scope.service.clone(),
            reason,
            context,
            at: now,
        });
        self.all.insert(id, attest.clone());
        Ok(attest)
    }

    /// The request waiting on the approver, if any.
    pub fn waiting(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        policy: &Policy,
    ) -> Option<&Attest> {
        self.tick(now, gate, policy);
        self.all.values().find(|a| a.state == AttestState::Waiting)
    }

    /// A request by id, waiting or finished.
    pub fn get(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        policy: &Policy,
        id: u64,
    ) -> Option<&Attest> {
        self.tick(now, gate, policy);
        self.all.get(&id)
    }

    /// Record a verified approval. The caller has checked the assertion
    /// against the challenge of `scope` and `nonce`; this checks that they
    /// are the waiting request's.
    #[allow(clippy::too_many_arguments)]
    pub fn approve(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        policy: &Policy,
        id: u64,
        nonce: &str,
        scope: &AttestScope,
        assertion: serde_json::Value,
        device: &str,
    ) -> Result<(), Refusal> {
        let now = self.tick(now, gate, policy);
        let a = self
            .all
            .get_mut(&id)
            .filter(|a| a.state == AttestState::Waiting)
            .ok_or(Refusal::NoSuchRequest)?;
        if !constant_time_eq(a.nonce.as_bytes(), nonce.as_bytes()) {
            return Err(Refusal::NonceMismatch);
        }
        if a.scope != *scope {
            return Err(Refusal::ScopeMismatch);
        }
        a.state = AttestState::Approved {
            assertion,
            device: device.to_owned(),
        };
        a.ended = Some(now);
        gate.release(Occupant::Attest(id));
        gate.approved();
        self.events.push(AttestEvent::Approved {
            id,
            service: a.scope.service.clone(),
            at: now,
        });
        Ok(())
    }

    /// Decline the waiting request with this id. A cooldown starts.
    pub fn decline(
        &mut self,
        now: SystemTime,
        gate: &mut Gate,
        policy: &Policy,
        id: u64,
    ) -> Result<(), Refusal> {
        let now = self.tick(now, gate, policy);
        let a = self
            .all
            .get_mut(&id)
            .filter(|a| a.state == AttestState::Waiting)
            .ok_or(Refusal::NoSuchRequest)?;
        a.state = AttestState::Declined;
        a.ended = Some(now);
        gate.release(Occupant::Attest(id));
        gate.strike_at(now, policy);
        self.events.push(AttestEvent::Declined {
            id,
            service: a.scope.service.clone(),
            at: now,
        });
        Ok(())
    }

    /// Whether any request is waiting, expired or not (for the badge; the
    /// next tick times out an expired one).
    pub fn has_waiting(&self) -> bool {
        self.all.values().any(|a| a.state == AttestState::Waiting)
    }

    /// Whether a request with this id is waiting.
    pub fn is_waiting(&self, id: u64) -> bool {
        self.all
            .get(&id)
            .is_some_and(|a| a.state == AttestState::Waiting)
    }

    /// Whether `id` is approved and still held for its requester.
    pub fn is_approved(&self, id: u64) -> bool {
        self.all
            .get(&id)
            .is_some_and(|a| matches!(a.state, AttestState::Approved { .. }))
    }

    /// When [`Attests::tick`] next has a request to time out.
    pub fn next_deadline(&self, policy: &Policy) -> Option<SystemTime> {
        self.all
            .values()
            .filter(|a| a.state == AttestState::Waiting)
            .map(|a| a.created + policy.pending_ttl)
            .min()
    }

    /// Time out a waiting request past `pending_ttl` (counted as a decline,
    /// as of the moment it expired) and forget finished ones past
    /// [`RESULT_TTL`] or beyond [`MAX_FINISHED`].
    /// Returns the time it acted as of, which is never earlier than one it
    /// has seen.
    pub fn tick(&mut self, now: SystemTime, gate: &mut Gate, policy: &Policy) -> SystemTime {
        let now = now.max(self.high_water);
        self.high_water = now;
        for a in self.all.values_mut() {
            let expiry = a.created + policy.pending_ttl;
            if a.state == AttestState::Waiting && expiry <= now {
                a.state = AttestState::TimedOut;
                a.ended = Some(expiry);
                gate.release(Occupant::Attest(a.id));
                gate.strike_at(expiry, policy);
                self.events.push(AttestEvent::TimedOut {
                    id: a.id,
                    service: a.scope.service.clone(),
                    at: expiry,
                });
            }
        }
        self.all
            .retain(|_, a| a.ended.is_none_or(|e| e + RESULT_TTL > now));
        let finished: Vec<u64> = self
            .all
            .values()
            .filter(|a| a.ended.is_some())
            .map(|a| a.id)
            .collect();
        if finished.len() > MAX_FINISHED {
            for id in &finished[..finished.len() - MAX_FINISHED] {
                self.all.remove(id);
            }
        }
        now
    }

    /// The events since the last call, oldest first.
    pub fn take_events(&mut self) -> Vec<AttestEvent> {
        std::mem::take(&mut self.events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    struct Counter(u8);
    impl Entropy for Counter {
        fn fill(&mut self, buf: &mut [u8]) {
            for b in buf {
                self.0 = self.0.wrapping_add(1);
                *b = self.0;
            }
        }
    }

    fn t(s: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000 + s)
    }

    fn scope() -> AttestScope {
        AttestScope {
            service: "board".into(),
            fields: vec![
                ("action".into(), "admin_user_add".into()),
                ("user".into(), "helper".into()),
            ],
            service_nonce: "abcdefghijklmnop_-0123".into(),
        }
    }

    fn services() -> BTreeSet<String> {
        ["board".to_owned()].into()
    }

    /// As for jobs: a tick at the deadline leaves none that is due.
    #[test]
    fn a_tick_at_the_deadline_leaves_no_deadline_due() {
        let (mut a, mut gate, p) = (Attests::new(), Gate::new(), Policy::default());
        file(&mut a, &mut gate, &p, 1, t(0)).unwrap();
        let due = a.next_deadline(&p).expect("one waiting");
        a.tick(due, &mut gate, &p);
        assert_eq!(a.next_deadline(&p), None);
    }

    fn file(
        a: &mut Attests,
        gate: &mut Gate,
        p: &Policy,
        id: u64,
        now: SystemTime,
    ) -> Result<Attest, Refusal> {
        a.request(
            now,
            gate,
            p,
            &mut Counter(0),
            &services(),
            id,
            scope(),
            "mac",
            "add a helper",
            None,
        )
    }

    #[test]
    fn statement_bytes_are_line_per_field_nonce_last() {
        let bytes = scope().bytes_to_sign("ff00").unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "shoephone-attest-v1\nservice=board\naction=admin_user_add\nuser=helper\nservice_nonce=abcdefghijklmnop_-0123\nnonce=ff00\n"
        );
    }

    #[test]
    fn malformed_statements_have_no_bytes() {
        let bad = |f: &dyn Fn(&mut AttestScope)| {
            let mut s = scope();
            f(&mut s);
            assert!(s.bytes_to_sign("00").is_none(), "{s:?}");
        };
        bad(&|s| s.service = "bad service".into());
        bad(&|s| s.fields.clear());
        bad(&|s| s.fields[0].0 = "Action".into());
        bad(&|s| s.fields[0].0 = "nonce".into());
        bad(&|s| s.fields[0].0 = "service_nonce".into());
        bad(&|s| s.fields[1].0 = "action".into());
        bad(&|s| s.fields[0].1 = "two\nlines".into());
        bad(&|s| s.fields[0].1 = "bidi\u{202e}".into());
        bad(&|s| s.fields[0].1 = String::new());
        bad(&|s| s.fields[0].1 = "x".repeat(MAX_VALUE_BYTES + 1));
        bad(&|s| s.service_nonce = "short".into());
        bad(&|s| s.service_nonce = "has spaces in it!!".into());
        bad(&|s| {
            s.fields = (0..=MAX_FIELDS)
                .map(|i| (format!("k{i}"), "v".into()))
                .collect();
        });
    }

    #[test]
    fn approve_releases_the_gate_and_keeps_the_assertion() {
        let p = Policy::default();
        let mut gate = Gate::new();
        let mut a = Attests::new();
        let req = file(&mut a, &mut gate, &p, 7, t(0)).unwrap();
        assert_eq!(gate.busy(), Some(Occupant::Attest(7)));
        assert_eq!(file(&mut a, &mut gate, &p, 8, t(1)), Err(Refusal::Busy));
        let assertion = serde_json::json!({"id": "x"});
        a.approve(
            t(2),
            &mut gate,
            &p,
            7,
            &req.nonce,
            &req.scope,
            assertion.clone(),
            "phone",
        )
        .unwrap();
        assert_eq!(gate.busy(), None);
        let got = a.get(t(3), &mut gate, &p, 7).unwrap();
        assert_eq!(
            got.state,
            AttestState::Approved {
                assertion,
                device: "phone".into()
            }
        );
        let kinds: Vec<_> = a
            .take_events()
            .into_iter()
            .map(|e| matches!(e, AttestEvent::Approved { .. }))
            .collect();
        assert_eq!(kinds, vec![false, true]);
    }

    #[test]
    fn approve_checks_nonce_and_scope() {
        let p = Policy::default();
        let mut gate = Gate::new();
        let mut a = Attests::new();
        let req = file(&mut a, &mut gate, &p, 1, t(0)).unwrap();
        let v = serde_json::Value::Null;
        assert_eq!(
            a.approve(t(1), &mut gate, &p, 1, "wrong", &req.scope, v.clone(), "d"),
            Err(Refusal::NonceMismatch)
        );
        let mut other = req.scope.clone();
        other.fields[1].1 = "someone-else".into();
        assert_eq!(
            a.approve(t(1), &mut gate, &p, 1, &req.nonce, &other, v.clone(), "d"),
            Err(Refusal::ScopeMismatch)
        );
        assert_eq!(
            a.approve(t(1), &mut gate, &p, 2, &req.nonce, &req.scope, v, "d"),
            Err(Refusal::NoSuchRequest)
        );
        assert!(a.is_waiting(1));
    }

    #[test]
    fn unknown_service_and_bad_statement_are_refused_before_the_gate() {
        let p = Policy::default();
        let mut gate = Gate::new();
        let mut a = Attests::new();
        let mut s = scope();
        s.service = "other".into();
        assert_eq!(
            a.request(
                t(0),
                &mut gate,
                &p,
                &mut Counter(0),
                &services(),
                1,
                s,
                "m",
                "r",
                None
            ),
            Err(Refusal::UnknownService)
        );
        let mut s = scope();
        s.fields.clear();
        assert_eq!(
            a.request(
                t(0),
                &mut gate,
                &p,
                &mut Counter(0),
                &services(),
                1,
                s,
                "m",
                "r",
                None
            ),
            Err(Refusal::MalformedStatement)
        );
        assert_eq!(
            a.request(
                t(0),
                &mut gate,
                &p,
                &mut Counter(0),
                &services(),
                1,
                scope(),
                "m",
                "  ",
                None
            ),
            Err(Refusal::NoReason)
        );
        assert_eq!(gate.busy(), None);
        assert!(gate.check(t(0), &p).is_ok());
    }

    #[test]
    fn decline_and_timeout_cost_a_cooldown() {
        let p = Policy::default();
        let mut gate = Gate::new();
        let mut a = Attests::new();
        file(&mut a, &mut gate, &p, 1, t(0)).unwrap();
        a.decline(t(1), &mut gate, &p, 1).unwrap();
        assert_eq!(
            a.get(t(1), &mut gate, &p, 1).unwrap().state,
            AttestState::Declined
        );
        assert!(matches!(
            gate.check(t(2), &p),
            Err(Refusal::Cooldown { .. })
        ));

        let mut gate = Gate::new();
        let mut a = Attests::new();
        file(&mut a, &mut gate, &p, 1, t(0)).unwrap();
        let late = t(p.pending_ttl.as_secs() + 1);
        assert!(a.waiting(late, &mut gate, &p).is_none());
        assert_eq!(
            a.get(late, &mut gate, &p, 1).unwrap().state,
            AttestState::TimedOut
        );
        assert_eq!(gate.busy(), None);
        assert!(matches!(
            gate.check(late, &p),
            Err(Refusal::Cooldown { .. })
        ));
    }

    #[test]
    fn finished_requests_are_forgotten_after_the_result_ttl() {
        let p = Policy::default();
        let mut gate = Gate::new();
        let mut a = Attests::new();
        file(&mut a, &mut gate, &p, 1, t(0)).unwrap();
        a.decline(t(1), &mut gate, &p, 1).unwrap();
        assert!(
            a.get(t(1) + RESULT_TTL - Duration::from_secs(1), &mut gate, &p, 1)
                .is_some()
        );
        assert!(a.get(t(1) + RESULT_TTL, &mut gate, &p, 1).is_none());
    }

    mod restore {
        use super::*;

        fn facts(events: &[AttestEvent]) -> LedgerFacts {
            let mut facts = LedgerFacts::default();
            for event in events {
                facts.record(&crate::store::LedgerEntry::from(event));
            }
            facts
        }

        /// A request under id 7, approved or still waiting.
        fn filed(approve: bool) -> (Attests, Vec<AttestEvent>) {
            let (mut attests, mut gate, policy) = (Attests::new(), Gate::new(), Policy::default());
            let services = BTreeSet::from(["board".to_owned()]);
            let scope = AttestScope {
                service: "board".into(),
                fields: vec![("action".into(), "delete".into())],
                service_nonce: "0123456789abcdef".into(),
            };
            let a = attests
                .request(
                    t(0),
                    &mut gate,
                    &policy,
                    &mut Counter(0),
                    &services,
                    7,
                    scope,
                    "laptop",
                    "tidy up",
                    None,
                )
                .unwrap();
            if approve {
                attests
                    .approve(
                        t(1),
                        &mut gate,
                        &policy,
                        7,
                        &a.nonce,
                        &a.scope,
                        serde_json::json!({ "id": "x" }),
                        "phone",
                    )
                    .unwrap();
            }
            let events = attests.take_events();
            (attests, events)
        }

        fn restored(before: &Attests, facts: &LedgerFacts) -> (Attests, Vec<Dropped>) {
            let text = serde_json::to_string(&before.snapshot()).unwrap();
            let mut after = Attests::new();
            let dropped = after.restore(serde_json::from_str(&text).unwrap(), facts);
            (after, dropped)
        }

        fn held(a: &Attests) -> Option<&Attest> {
            a.all.get(&7)
        }

        /// A clock set back across a restart reads as the latest time seen.
        #[test]
        fn a_clock_set_back_reads_as_the_latest_time_seen() {
            let (mut before, events) = filed(false);
            let (mut gate, policy) = (Gate::new(), Policy::default());
            before.tick(t(200), &mut gate, &policy);
            let (mut after, _) = restored(&before, &facts(&events));
            let nonce = held(&after).unwrap().nonce.clone();
            let scope = held(&after).unwrap().scope.clone();
            after
                .approve(
                    t(10),
                    &mut gate,
                    &policy,
                    7,
                    &nonce,
                    &scope,
                    serde_json::json!({ "id": "x" }),
                    "phone",
                )
                .unwrap();
            assert_eq!(held(&after).unwrap().ended, Some(t(200)));
        }

        #[test]
        fn waiting() {
            let (before, events) = filed(false);
            let (after, dropped) = restored(&before, &facts(&events));
            assert_eq!(dropped, []);
            assert_eq!(held(&after), held(&before));

            let mut verdict = facts(&events);
            verdict.attest_approved.insert(7);
            let mut ended = facts(&events);
            ended.attest_ended.insert(7);
            for wrong in [LedgerFacts::default(), verdict, ended] {
                let (after, dropped) = restored(&before, &wrong);
                assert_eq!(dropped.len(), 1, "{wrong:?}");
                assert_eq!(held(&after), None);
            }
        }

        #[test]
        fn approved() {
            let (before, events) = filed(true);
            let (after, dropped) = restored(&before, &facts(&events));
            assert_eq!(dropped, []);
            assert_eq!(held(&after), held(&before));

            let mut unapproved = facts(&events);
            unapproved.attest_approved.clear();
            let mut unfiled = facts(&events);
            unfiled.attest_requested.clear();
            for wrong in [unapproved, unfiled] {
                let (after, dropped) = restored(&before, &wrong);
                assert_eq!(dropped.len(), 1, "{wrong:?}");
                assert_eq!(held(&after), None);
            }
        }
    }
}
