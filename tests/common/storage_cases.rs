// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What every [`Storage`] must do that can be asked of it alone. The storage
//! suite runs these on files and in memory, and the Worker's test build runs
//! them on its Durable Object, so this names the core and nothing else.

use std::collections::BTreeSet;

use shoephone_approver::grant::LedgerFacts;
use shoephone_approver::storage::Storage;
use shoephone_approver::store::{Announcement, LedgerEntry, TrustRecord};

/// One behavior, asked of an empty storage.
pub type Case = fn(Box<dyn Storage>);

pub const CASES: &[(&str, Case)] = &[
    ("ledger_pages_backward", ledger_pages_backward),
    (
        "facts_cover_only_the_asked_ids",
        facts_cover_only_the_asked_ids,
    ),
    (
        "a_failed_update_leaves_trusted_unchanged",
        a_failed_update_leaves_trusted_unchanged,
    ),
    ("a_blob_of_16_mib_round_trips", a_blob_of_16_mib_round_trips),
    (
        "a_blob_name_with_a_slash_is_refused",
        a_blob_name_with_a_slash_is_refused,
    ),
    ("the_seal_key_is_made_once", the_seal_key_is_made_once),
    (
        "announcements_wait_until_they_are_dropped",
        announcements_wait_until_they_are_dropped,
    ),
];

fn the_seal_key_is_made_once(storage: Box<dyn Storage>) {
    let key = storage.load_or_create_seal_key().unwrap();
    assert_eq!(storage.load_or_create_seal_key().unwrap(), key);
    assert_ne!(key, [0; 32]);
}

fn announcements_wait_until_they_are_dropped(storage: Box<dyn Storage>) {
    use Announcement::{DeviceAdded, DeviceRemoved};
    let changes = || {
        let waiting = storage.load_announcements().unwrap();
        waiting.iter().map(|q| q.change).collect::<Vec<_>>()
    };
    assert_eq!(changes(), []);
    storage.queue_announcement(DeviceRemoved).unwrap();
    let sent: Vec<u64> = vec![storage.load_announcements().unwrap()[0].id];
    // Queued while the first was being sent.
    storage.queue_announcement(DeviceAdded).unwrap();
    assert_eq!(changes(), [DeviceRemoved, DeviceAdded]);
    // Twice, as two senders of the same one would.
    storage.drop_announcements(&sent).unwrap();
    storage.drop_announcements(&sent).unwrap();
    assert_eq!(changes(), [DeviceAdded]);
}

fn a_blob_of_16_mib_round_trips(storage: Box<dyn Storage>) {
    let bytes: Vec<u8> = (0..16 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(storage.load_blob("archive-7").unwrap(), None);
    storage.save_blob("archive-7", &bytes).unwrap();
    storage.save_blob("display-7", b"short").unwrap();
    assert!(storage.load_blob("archive-7").unwrap() == Some(bytes));
    storage.save_blob("display-7", b"replaced").unwrap();
    assert_eq!(
        storage.load_blob("display-7").unwrap().as_deref(),
        Some(&b"replaced"[..])
    );
    let mut names = storage.blob_names().unwrap();
    names.sort();
    assert_eq!(names, ["archive-7", "display-7"]);
    storage.remove_blob("archive-7").unwrap();
    storage.remove_blob("archive-7").unwrap();
    assert_eq!(storage.load_blob("archive-7").unwrap(), None);
    assert_eq!(storage.blob_names().unwrap(), ["display-7"]);
}

fn a_blob_name_with_a_slash_is_refused(storage: Box<dyn Storage>) {
    for name in ["a/b", "../state", "/etc", "..", "", "a.b"] {
        assert!(storage.save_blob(name, b"x").is_err(), "{name:?}");
        assert!(storage.load_blob(name).is_err(), "{name:?}");
        assert!(storage.remove_blob(name).is_err(), "{name:?}");
    }
    assert!(storage.blob_names().unwrap().is_empty());
}

fn line(kind: &str, id: u64) -> LedgerEntry {
    LedgerEntry {
        seq: None,
        at: 1_800_000_000 + id,
        kind: kind.into(),
        host: "web01".into(),
        id: Some(id),
        serial: None,
        until: None,
        reason: None,
        context: None,
        category: None,
        caller: None,
    }
}

fn ledger_pages_backward(storage: Box<dyn Storage>) {
    assert!(storage.read_ledger(None, 2).unwrap().is_empty());
    let lines: Vec<LedgerEntry> = (1..=5).map(|id| line("requested", id)).collect();
    storage.append_ledger(&lines).unwrap();
    let seqs = |before| -> Vec<u64> {
        let page = storage.read_ledger(before, 2).unwrap();
        page.iter().map(|e| e.seq.unwrap()).collect()
    };
    assert_eq!(seqs(None), [4, 5]);
    assert_eq!(seqs(Some(4)), [2, 3]);
    assert_eq!(seqs(Some(2)), [1]);
    assert!(seqs(Some(1)).is_empty());
}

fn facts_cover_only_the_asked_ids(storage: Box<dyn Storage>) {
    let kinds = ["requested", "approved", "declined", "timed_out", "killed"];
    let lines: Vec<LedgerEntry> = kinds
        .iter()
        .flat_map(|kind| [line(kind, 1), line(kind, 2)])
        .collect();
    storage.append_ledger(&lines).unwrap();
    let only_one = BTreeSet::from([1]);
    assert_eq!(
        storage.ledger_facts(&BTreeSet::from([1, 7])).unwrap(),
        LedgerFacts {
            requested: only_one.clone(),
            approved: only_one.clone(),
            ended: only_one.clone(),
            killed: only_one,
            ..LedgerFacts::default()
        }
    );
    assert_eq!(
        storage.ledger_facts(&BTreeSet::new()).unwrap(),
        LedgerFacts::default()
    );
}

fn a_failed_update_leaves_trusted_unchanged(storage: Box<dyn Storage>) {
    let record = TrustRecord {
        project: "net".into(),
        digest: "a".repeat(64),
        schema: "b".repeat(64),
        job: 3,
        at: 1_800_000_000,
    };
    storage
        .update_trusted(&mut |records| {
            records.push(record.clone());
            Ok(())
        })
        .unwrap();
    let err = storage
        .update_trusted(&mut |records| {
            records.clear();
            Err("no".into())
        })
        .unwrap_err();
    assert_eq!(err, "no");
    assert_eq!(storage.load_trusted().unwrap(), [record]);
}
