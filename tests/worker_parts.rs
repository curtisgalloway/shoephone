// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! How the Worker splits what it keeps into rows, and keeps ids exact. The
//! code is the Worker crate's own file.

#[path = "../crates/worker/src/parts.rs"]
mod parts;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use parts::{PART_BYTES, Parts, exact, from_sql, load, remove, save};

#[derive(Default)]
struct Memory {
    rows: RefCell<BTreeMap<(String, u32), Vec<u8>>>,
    writes: Cell<usize>,
}

impl Parts for Memory {
    fn part(&self, name: &str, part: u32) -> Result<Option<Vec<u8>>, String> {
        Ok(self.rows.borrow().get(&(name.to_owned(), part)).cloned())
    }
    fn put(&self, name: &str, part: u32, bytes: &[u8]) -> Result<(), String> {
        assert!(bytes.len() <= PART_BYTES);
        self.writes.set(self.writes.get() + 1);
        self.rows
            .borrow_mut()
            .insert((name.to_owned(), part), bytes.to_vec());
        Ok(())
    }
    fn truncate(&self, name: &str, from: u32) -> Result<(), String> {
        self.rows
            .borrow_mut()
            .retain(|(n, p), _| n != name || *p < from);
        Ok(())
    }
}

fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn what_is_saved_is_loaded_at_every_length() {
    let store = Memory::default();
    for len in [3 * PART_BYTES + 1, PART_BYTES, PART_BYTES + 1, 5, 0] {
        save(&store, "doc", &bytes(len)).unwrap();
        assert!(load(&store, "doc").unwrap() == Some(bytes(len)), "{len}");
        let rows = store.rows.borrow().len();
        assert_eq!(rows, len.div_ceil(PART_BYTES).max(1), "{len}");
    }
    assert_eq!(load(&store, "other").unwrap(), None);
    remove(&store, "doc").unwrap();
    assert_eq!(load(&store, "doc").unwrap(), None);
}

#[test]
fn a_part_that_did_not_change_is_not_written_again() {
    let store = Memory::default();
    let mut data = bytes(3 * PART_BYTES);
    save(&store, "doc", &data).unwrap();
    assert_eq!(store.writes.replace(0), 3);
    save(&store, "doc", &data).unwrap();
    assert_eq!(store.writes.replace(0), 0);
    data[PART_BYTES + 7] ^= 1;
    save(&store, "doc", &data).unwrap();
    assert_eq!(store.writes.replace(0), 1);
    data.push(0);
    save(&store, "doc", &data).unwrap();
    assert_eq!(store.writes.replace(0), 1);
}

#[test]
fn an_id_is_exact_or_refused() {
    let max = (1u64 << 53) - 1;
    for id in [0, 1, 4_000_000_000, max] {
        assert_eq!(from_sql(exact(id).unwrap()).unwrap(), id);
    }
    assert!(exact(max + 1).is_err());
    assert!(exact(u64::MAX).is_err());
    for bad in [-1.0, 1.5, f64::NAN, f64::INFINITY, (max + 1) as f64] {
        assert!(from_sql(bad).is_err(), "{bad}");
    }
}
