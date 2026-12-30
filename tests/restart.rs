// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! What a restarted daemon takes up again, and what it does not. A restart
//! here is a second daemon started on the first one's state directory.

mod common;

use common::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_orphan_blob_is_removed_at_start() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("restart-orphan");
    let (_client, _d) = start_projects(&dir, &[("net", "r1")]).await;
    let blobs = dir.join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(blobs.join("display-999"), "left behind").unwrap();
    std::fs::write(blobs.join("archive-998.tmp.123"), "half written").unwrap();

    let (_client, _d) = start_reusing(&dir).await;
    let left: Vec<_> = std::fs::read_dir(&blobs).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
}
