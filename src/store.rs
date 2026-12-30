// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What survives a restart: its forms ([`shoephone_approver::store`]) and,
//! as [`Store`], the files a normal program keeps it in.

pub use crate::file_storage::FileStorage as Store;
pub use shoephone_approver::store::*;
