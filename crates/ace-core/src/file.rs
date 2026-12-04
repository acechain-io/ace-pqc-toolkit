// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

//! Writing artifacts, possibly as root in a directory that a service account
//! owns. The directory is opened once and every step is relative to that
//! handle and never follows a symlink, so swapping names cannot redirect the
//! write or the ownership change to a file elsewhere.

use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Larger than any PEM artifact, and a bound on what a swapped path can feed us.
const MAX_ARTIFACT_FILE: u64 = 4096;

pub fn read_artifact(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(MAX_ARTIFACT_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ARTIFACT_FILE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not an artifact: too large"));
    }
    Ok(bytes)
}

/// Creates `path` with mode 0600. Fails if anything already exists there.
pub fn create_artifact(path: &Path, contents: &[u8]) -> io::Result<()> {
    let (dir, name) = open_parent(path)?;
    let file = create_at(&dir, &name)?;
    finish(&dir, &name, (&file).write_all(contents).and_then(|()| file.sync_all()))?;
    dir.sync_all()
}

/// Atomically creates or replaces `path`. An existing file must be a regular
/// file, not a symlink, and keeps its owner and permission bits.
pub fn replace_artifact(path: &Path, contents: &[u8]) -> io::Result<()> {
    let (dir, name) = open_parent(path)?;
    let old = stat_at(&dir, &name)?;
    if old.is_some_and(|old| old.st_mode & libc::S_IFMT != libc::S_IFREG) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    let mut tmp = b".".to_vec();
    tmp.extend_from_slice(name.as_bytes());
    tmp.extend_from_slice(format!(".{}.tmp", std::process::id()).as_bytes());
    let tmp = CString::new(tmp)?;

    let file = create_at(&dir, &tmp)?;
    let written = (|| {
        if let Some(old) = old {
            let fd = file.as_raw_fd();
            let mut new: libc::stat = unsafe { std::mem::zeroed() };
            check(unsafe { libc::fstat(fd, &mut new) })?;
            if (old.st_uid, old.st_gid) != (new.st_uid, new.st_gid) {
                check(unsafe { libc::fchown(fd, old.st_uid, old.st_gid) })?;
            }
            check(unsafe { libc::fchmod(fd, old.st_mode & 0o777) })?;
        }
        (&file).write_all(contents)?;
        file.sync_all()?;
        let fd = dir.as_raw_fd();
        check(unsafe { libc::renameat(fd, tmp.as_ptr(), fd, name.as_ptr()) })
    })();
    finish(&dir, &tmp, written)?;
    // Too late to fail as if nothing happened: only the new credential works.
    dir.sync_all().map_err(|err| {
        io::Error::other(format!(
            "the file WAS replaced, keep the new credential; syncing its directory failed: {err}"
        ))
    })
}

fn open_parent(path: &Path) -> io::Result<(File, CString)> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(parent.unwrap_or(Path::new(".")))?;
    Ok((dir, CString::new(name.as_bytes())?))
}

fn create_at(dir: &File, name: &CStr) -> io::Result<File> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mode: libc::c_uint = 0o600;
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, mode) };
    check(fd)?;
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn stat_at(dir: &File, name: &CStr) -> io::Result<Option<libc::stat>> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW)
    };
    match check(rc) {
        Ok(()) => Ok(Some(stat)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Removes the file this call created if writing it failed.
fn finish(dir: &File, name: &CStr, result: io::Result<()>) -> io::Result<()> {
    if result.is_err() {
        unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
    }
    result
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ace-file-{name}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn oversized_files_are_not_read_whole() {
        assert!(read_artifact(Path::new("/dev/zero")).is_err());
    }

    #[test]
    fn create_never_overwrites() {
        let dir = scratch("create");
        let path = dir.join("id.sa");
        create_artifact(&path, b"one").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let err = create_artifact(&path, b"two").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), b"one");

        symlink(dir.join("absent"), dir.join("dangling")).unwrap();
        assert!(create_artifact(&dir.join("dangling"), b"x").is_err());
        assert!(!dir.join("absent").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn replace_keeps_the_mode_and_leaves_no_temporary_file() {
        let dir = scratch("replace");
        let path = dir.join("id.sa");
        replace_artifact(&path, b"one").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        replace_artifact(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn replace_refuses_symlinks_and_leaves_their_targets_alone() {
        let dir = scratch("symlink");
        fs::write(dir.join("victim"), b"victim").unwrap();
        symlink(dir.join("victim"), dir.join("id.sa")).unwrap();
        assert!(replace_artifact(&dir.join("id.sa"), b"new").is_err());
        assert_eq!(fs::read(dir.join("victim")).unwrap(), b"victim");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }
}
