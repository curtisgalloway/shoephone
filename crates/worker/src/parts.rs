// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Everything the Worker keeps but the ledger is bytes under a name, split
//! into rows: a row may not exceed 2 MB, and the state can.

/// The most one row holds.
pub const PART_BYTES: usize = 1 << 20;

/// The largest integer JavaScript, and so the database's answers, keeps
/// exactly.
const MAX_EXACT: u64 = (1 << 53) - 1;

/// `id` as the number the database is given, or a refusal if it would not
/// come back the same.
pub fn exact(id: u64) -> Result<f64, String> {
    if id <= MAX_EXACT {
        Ok(id as f64)
    } else {
        Err(format!("id {id} is too large to keep exactly"))
    }
}

/// An id the database answered with.
pub fn from_sql(value: f64) -> Result<u64, String> {
    if value >= 0.0 && value <= MAX_EXACT as f64 && value.fract() == 0.0 {
        Ok(value as u64)
    } else {
        Err(format!("the database answered {value} for an id"))
    }
}

/// The rows: parts of a name, numbered from 0 without a gap.
pub trait Parts {
    fn part(&self, name: &str, part: u32) -> Result<Option<Vec<u8>>, String>;
    fn put(&self, name: &str, part: u32, bytes: &[u8]) -> Result<(), String>;
    /// Remove part `from` of `name` and every one after it.
    fn truncate(&self, name: &str, from: u32) -> Result<(), String>;
}

/// Keep `bytes` under `name`. A part that holds the same bytes already is
/// left alone: rows written are what the free plan counts. No bytes are one
/// empty part, so that they differ from nothing.
pub fn save(rows: &impl Parts, name: &str, bytes: &[u8]) -> Result<(), String> {
    let mut chunks: Vec<&[u8]> = bytes.chunks(PART_BYTES).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let mut part = 0;
    for chunk in chunks {
        if rows.part(name, part)?.as_deref() != Some(chunk) {
            rows.put(name, part, chunk)?;
        }
        part += 1;
    }
    // Looked for first, so that nothing is deleted on the usual path.
    if rows.part(name, part)?.is_some() {
        rows.truncate(name, part)?;
    }
    Ok(())
}

pub fn load(rows: &impl Parts, name: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(mut bytes) = rows.part(name, 0)? else {
        return Ok(None);
    };
    for part in 1.. {
        match rows.part(name, part)? {
            Some(more) => bytes.extend(more),
            None => break,
        }
    }
    Ok(Some(bytes))
}

pub fn remove(rows: &impl Parts, name: &str) -> Result<(), String> {
    rows.truncate(name, 0)
}
