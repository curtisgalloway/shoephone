// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Giving a directory to an unprivileged user without ever naming a file
//! by a path that user could change.
//!
//! [`super::hand_over`] walks by path: it changes a directory's owner and
//! then goes into it by name. From that moment the new owner can replace an
//! entry with a symbolic link, and a root process that follows the name
//! changes the owner of whatever the link points at. [`give`] holds a
//! descriptor for every directory it is in, opens each child directory
//! through its parent's descriptor with `O_NOFOLLOW`, changes each entry
//! through the descriptor of the directory that holds it, and changes a
//! directory only after everything inside it, the top one last. The new
//! owner cannot enter any of it while root is still walking, and a link
//! planted beforehand is given away as a link, never followed.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::refuse;
use crate::job::Failure;

const OPEN_DIR: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

fn last_error<T>() -> io::Result<T> {
    Err(io::Error::last_os_error())
}

/// Sets this thread's error number to zero.
fn clear_errno() {
    // SAFETY: each returns the address of this thread's own error number,
    // which is valid to write.
    unsafe {
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        {
            *libc::__error() = 0;
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
        {
            *libc::__errno_location() = 0;
        }
    }
}

/// The names in the directory `dir` is open on, without `.` and `..`. An
/// error part way through is an error, never a shorter list.
fn names(dir: RawFd) -> io::Result<Vec<CString>> {
    // SAFETY: dup returns a new descriptor or -1.
    let copy = unsafe { libc::fcntl(dir, libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return last_error();
    }
    // SAFETY: copy is a directory descriptor owned here; fdopendir takes
    // it over on success.
    let stream = unsafe { libc::fdopendir(copy) };
    if stream.is_null() {
        let e = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so copy is still ours to close.
        unsafe { libc::close(copy) };
        return Err(e);
    }
    let mut out = Vec::new();
    let mut failed = None;
    loop {
        // A null answer is the end of the directory or an error, and only
        // the error number tells them apart, so it is cleared first.
        clear_errno();
        // SAFETY: stream is a valid directory stream until closedir below;
        // readdir returns a pointer valid until the next call on it.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let e = io::Error::last_os_error();
            if e.raw_os_error().is_some_and(|n| n != 0) {
                failed = Some(e);
            }
            break;
        }
        // SAFETY: d_name is a NUL-terminated string inside the entry.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            out.push(name.to_owned());
        }
    }
    // SAFETY: stream came from fdopendir and is closed once.
    unsafe { libc::closedir(stream) };
    // A directory that could not be read to its end is not one whose
    // entries are all known: the walk stops, before anything above it
    // changes owner.
    match failed {
        Some(e) => Err(e),
        None => Ok(out),
    }
}

/// Gives everything inside the directory `dir` is open on to `uid`/`gid`,
/// deepest first. Refuses anything that is not a regular file, a directory
/// or a symbolic link.
fn give_inside(dir: RawFd, uid: u32, gid: u32) -> io::Result<()> {
    for name in names(dir)? {
        // SAFETY: stat is plain data that fstatat fills.
        let mut meta: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: dir is open, name is NUL-terminated, meta is writable.
        if unsafe { libc::fstatat(dir, name.as_ptr(), &mut meta, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            return last_error();
        }
        match meta.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                // Not followed if it has become a link since: the open
                // fails, and so does the walk.
                // SAFETY: as above; the result is a new descriptor or -1.
                let fd = unsafe { libc::openat(dir, name.as_ptr(), OPEN_DIR) };
                if fd < 0 {
                    return last_error();
                }
                // SAFETY: fd was just opened and is owned only here.
                let child = unsafe { OwnedFd::from_raw_fd(fd) };
                give_inside(child.as_raw_fd(), uid, gid)?;
                // SAFETY: fchown on a descriptor this function holds.
                if unsafe { libc::fchown(child.as_raw_fd(), uid, gid) } != 0 {
                    return last_error();
                }
            }
            libc::S_IFREG | libc::S_IFLNK => {
                // The entry itself, through the directory that holds it. A
                // link is changed as a link.
                // SAFETY: dir is open and name is NUL-terminated.
                let rc = unsafe {
                    libc::fchownat(dir, name.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW)
                };
                if rc != 0 {
                    return last_error();
                }
            }
            _ => return Err(io::Error::other("not a file, a directory or a link")),
        }
    }
    Ok(())
}

/// Gives `dir` and everything under it to `owner`, the directory itself
/// last. Nothing to do when `owner` is `None` (the tests' run without the
/// sandbox). `dir` must be a directory, not a link to one. On any error the
/// walk stops where it is and the top directory is not given away.
pub fn give(dir: &Path, owner: Option<(u32, u32)>) -> Result<(), Failure> {
    let Some((uid, gid)) = owner else {
        return Ok(());
    };
    let walk = || -> io::Result<()> {
        let path = CString::new(dir.as_os_str().as_bytes()).map_err(io::Error::other)?;
        // SAFETY: path is NUL-terminated; the result is a new descriptor
        // or -1.
        let fd = unsafe { libc::open(path.as_ptr(), OPEN_DIR) };
        if fd < 0 {
            return last_error();
        }
        // SAFETY: fd was just opened and is owned only here.
        let top = unsafe { OwnedFd::from_raw_fd(fd) };
        give_inside(top.as_raw_fd(), uid, gid)?;
        // SAFETY: fchown on a descriptor this function holds.
        if unsafe { libc::fchown(top.as_raw_fd(), uid, gid) } != 0 {
            return last_error();
        }
        Ok(())
    };
    walk().map_err(|_| refuse("job_dir_unavailable"))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    /// This process's own uid, and a group it belongs to that is not the
    /// group new files get here, if it has one: an unprivileged process may
    /// give its own files to such a group, which is the one change of
    /// ownership a test can make and see without being root.
    fn other_group(probe: &Path) -> Option<(u32, u32)> {
        let now = std::fs::metadata(probe).unwrap().gid();
        let mut groups = vec![0 as libc::gid_t; 256];
        // SAFETY: the buffer holds as many entries as the count says.
        let n = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
        groups.truncate(usize::try_from(n).ok()?);
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        groups.into_iter().find(|g| *g != now).map(|g| (uid, g))
    }

    fn gid(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().gid()
    }

    #[test]
    fn a_link_at_any_level_is_given_as_a_link_and_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let Some((uid, group)) = other_group(dir.path()) else {
            eprintln!("skipped: this user has one group, so no change of owner can be seen");
            return;
        };
        let before = gid(dir.path());
        // Outside what is given: a file and a directory with a file.
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(outside.join("d")).unwrap();
        std::fs::write(outside.join("f"), b"x").unwrap();
        std::fs::write(outside.join("d/inner"), b"x").unwrap();
        // What is given, with a link to each planted at the top, one level
        // down and two levels down.
        let top = dir.path().join("top");
        std::fs::create_dir_all(top.join("a/b")).unwrap();
        std::fs::write(top.join("a/b/file"), b"x").unwrap();
        let levels = [top.clone(), top.join("a"), top.join("a/b")];
        for level in &levels {
            std::os::unix::fs::symlink(outside.join("f"), level.join("to-file")).unwrap();
            std::os::unix::fs::symlink(outside.join("d"), level.join("to-dir")).unwrap();
            std::os::unix::fs::symlink("/nonexistent/x", level.join("dangling")).unwrap();
        }
        give(&top, Some((uid, group))).unwrap();
        // Everything inside changed hands, the links as links.
        for p in [
            top.clone(),
            top.join("a"),
            top.join("a/b"),
            top.join("a/b/file"),
        ] {
            assert_eq!(gid(&p), group, "{}", p.display());
        }
        for level in &levels {
            for link in ["to-file", "to-dir", "dangling"] {
                assert_eq!(gid(&level.join(link)), group);
            }
        }
        // Nothing a link pointed at did.
        for p in [
            outside.clone(),
            outside.join("f"),
            outside.join("d"),
            outside.join("d/inner"),
        ] {
            assert_eq!(
                gid(&p),
                before,
                "{} was reached through a link",
                p.display()
            );
        }
    }

    #[test]
    fn a_link_where_the_directory_should_be_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("f"), b"x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        // SAFETY: these read the process's own ids.
        let me = unsafe { (libc::getuid(), libc::getgid()) };
        assert_eq!(
            give(&link, Some(me)).unwrap_err().category,
            "job_dir_unavailable"
        );
        assert_eq!(
            give(&dir.path().join("absent"), Some(me))
                .unwrap_err()
                .category,
            "job_dir_unavailable"
        );
        give(&real, Some(me)).unwrap();
        give(&link, None).unwrap();
    }

    #[test]
    fn anything_but_a_file_a_directory_or_a_link_stops_the_walk_before_the_top_changes() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path().join("top");
        std::fs::create_dir_all(top.join("sub")).unwrap();
        let fifo = CString::new(top.join("sub/pipe").as_os_str().as_bytes()).unwrap();
        // SAFETY: the path is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let before = gid(&top);
        let owner = other_group(dir.path()).unwrap_or_else(|| {
            // SAFETY: these read the process's own ids.
            unsafe { (libc::getuid(), libc::getgid()) }
        });
        assert_eq!(
            give(&top, Some(owner)).unwrap_err().category,
            "job_dir_unavailable"
        );
        assert_eq!(gid(&top), before, "the top directory was not given away");
        assert_eq!(gid(&top.join("sub")), before);
    }
}
