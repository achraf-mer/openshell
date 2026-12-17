// SPDX-License-Identifier: Apache-2.0

//! Confined lookups inside the separate workload root using `openat2(RESOLVE_IN_ROOT)`.

#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

const RESOLVE_IN_ROOT: u64 = 0x10;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Open `guest_path` confined to `root` via `openat2(RESOLVE_IN_ROOT)`.
pub fn open_in_root(root: &Path, guest_path: &Path, flags: i32) -> io::Result<OwnedFd> {
    let root_dir = File::open(root)?;
    let relative = guest_path.strip_prefix("/").unwrap_or(guest_path);
    let target = if relative.as_os_str().is_empty() {
        CString::new(".").expect("static dot")
    } else {
        CString::new(relative.as_os_str().as_bytes())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
    };
    let how = OpenHow {
        flags: u64::try_from(flags | libc::O_CLOEXEC).unwrap_or(0),
        mode: 0,
        resolve: RESOLVE_IN_ROOT,
    };
    // SAFETY: `root_dir` is a valid open directory fd, `target` is NUL-terminated,
    // and `how` matches Linux's `struct open_how`.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_dir.as_raw_fd(),
            target.as_ptr(),
            &raw const how,
            size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh open descriptor owned from here.
    #[allow(clippy::cast_possible_truncation)]
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Resolve a workload path to its pinned `O_PATH` descriptor and `(st_dev, st_ino)` confined to `root`.
pub fn open_stat_in_root(root: &Path, guest_path: &Path) -> io::Result<(OwnedFd, u64, u64)> {
    let fd = open_in_root(root, guest_path, libc::O_PATH)?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    let (dev, ino) = (meta.dev(), meta.ino());
    Ok((file.into(), dev, ino))
}

/// Resolve a workload path to its `(st_dev, st_ino)` confined to `root`.
pub fn stat_in_root(root: &Path, guest_path: &Path) -> io::Result<(u64, u64)> {
    let (_fd, dev, ino) = open_stat_in_root(root, guest_path)?;
    Ok((dev, ino))
}

/// Read a bounded file inside `root` confined with `RESOLVE_IN_ROOT`.
///
/// Fails with `InvalidData` if the file contains more than `max_bytes` bytes.
pub fn read_to_string_in_root(
    root: &Path,
    guest_path: &Path,
    max_bytes: usize,
) -> io::Result<String> {
    use std::io::Read as _;
    let fd = open_in_root(root, guest_path, libc::O_RDONLY)?;
    let file = File::from(fd);
    let mut out = String::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_string(&mut out)?;
    if out.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds {max_bytes}-byte limit"),
        ));
    }
    Ok(out)
}

/// Check whether `guest_path` is an executable regular file inside `root`.
pub fn is_executable_in_root(root: &Path, guest_path: &Path) -> bool {
    let Ok(fd) = open_in_root(root, guest_path, libc::O_PATH) else {
        return false;
    };
    let file = File::from(fd);
    let Ok(meta) = file.metadata() else {
        return false;
    };
    meta.is_file() && (meta.mode() & 0o111) != 0
}

/// Failure when resolving a `filesystem_policy` path inside `root`.
#[derive(Debug)]
pub enum PolicyPathError {
    /// A symlink was encountered beneath a directory the workload can modify.
    UnsafeSymlink,
    /// Underlying OS error (e.g., `NotFound`, `PermissionDenied`, `ELOOP`).
    Io(io::Error),
}

impl From<io::Error> for PolicyPathError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rustix::io::Errno> for PolicyPathError {
    fn from(errno: rustix::io::Errno) -> Self {
        Self::Io(io::Error::from(errno))
    }
}

fn normal_components(path: &Path) -> VecDeque<OsString> {
    let mut out = VecDeque::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push_back(part.to_os_string()),
            Component::ParentDir => {
                out.pop_back();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    out
}

/// Guest root can modify any non-root-owned directory and anything beneath a
/// read-write policy path; the BPF LSM denies writes everywhere else.
fn dir_writable_by_workload(
    fd: &OwnedFd,
    current_guest_path: &Path,
    rw_prefixes: &[PathBuf],
) -> Result<bool, PolicyPathError> {
    let stat = rustix::fs::fstat(fd)?;
    Ok(stat.st_uid != 0
        || rw_prefixes
            .iter()
            .any(|prefix| current_guest_path.starts_with(prefix)))
}

/// Resolve a `filesystem_policy` path confined to `root`, returning its pinned
/// `O_PATH` descriptor, `(st_dev, st_ino)`, and symlink-free guest path.
///
/// Follows symlinks only beneath directories the workload cannot modify
/// (preserving immutable image aliases like `/bin -> usr/bin`) while rejecting
/// any symlink beneath a workload-modifiable directory with
/// [`PolicyPathError::UnsafeSymlink`].
pub fn open_policy_path_in_root(
    root: &Path,
    guest_path: &Path,
    rw_prefixes: &[PathBuf],
) -> Result<(OwnedFd, u64, u64, PathBuf), PolicyPathError> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open, openat, readlinkat};

    if !guest_path.is_absolute() {
        return Err(PolicyPathError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "filesystem policy paths must be absolute",
        )));
    }
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root_flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::DIRECTORY;
    let root_fd = open(root, root_flags, Mode::empty())?;
    let mut directory = open(root, root_flags, Mode::empty())?;
    let mut current_guest = PathBuf::from("/");
    let mut mutable_ancestor = dir_writable_by_workload(&directory, &current_guest, rw_prefixes)?;
    let mut pending = normal_components(guest_path);
    let mut symlinks = 0_u32;

    while let Some(component) = pending.pop_front() {
        let fd = openat(&directory, &component, flags, Mode::empty())?;
        let stat = fstat(&fd)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Symlink => {
                if mutable_ancestor {
                    return Err(PolicyPathError::UnsafeSymlink);
                }
                symlinks += 1;
                if symlinks > 40 {
                    return Err(rustix::io::Errno::LOOP.into());
                }
                let target = PathBuf::from(OsString::from_vec(
                    readlinkat(&fd, "", Vec::new())?.into_bytes(),
                ));
                if target.is_absolute() {
                    directory = openat(&root_fd, ".", flags | OFlags::DIRECTORY, Mode::empty())?;
                    current_guest = PathBuf::from("/");
                    mutable_ancestor |=
                        dir_writable_by_workload(&directory, &current_guest, rw_prefixes)?;
                }
                let mut target_components = normal_components(&target);
                target_components.append(&mut pending);
                pending = target_components;
            }
            FileType::Directory => {
                current_guest.push(&component);
                mutable_ancestor |= dir_writable_by_workload(&fd, &current_guest, rw_prefixes)?;
                directory = fd;
            }
            _ if pending.is_empty() => {
                current_guest.push(&component);
                #[allow(clippy::useless_conversion)]
                return Ok((
                    fd,
                    u64::from(stat.st_dev),
                    u64::from(stat.st_ino),
                    current_guest,
                ));
            }
            _ => return Err(rustix::io::Errno::NOTDIR.into()),
        }
    }

    let stat = fstat(&directory)?;
    #[allow(clippy::useless_conversion)]
    Ok((
        directory,
        u64::from(stat.st_dev),
        u64::from(stat.st_ino),
        current_guest,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_policy_path_in_root_rejects_mutable_symlinks_and_allows_immutable_aliases() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("usr/bin")).unwrap();
        std::os::unix::fs::symlink("usr/bin", root.path().join("bin")).unwrap();
        let sandbox_dir = root.path().join("sandbox");
        std::fs::create_dir_all(&sandbox_dir).unwrap();
        std::os::unix::fs::symlink("/usr/bin", sandbox_dir.join("leaf")).unwrap();
        std::os::unix::fs::symlink("/usr", sandbox_dir.join("parent")).unwrap();
        let rw = vec![PathBuf::from("/sandbox")];
        let root_owned = nix::unistd::geteuid().is_root();

        if root_owned {
            let (_, _, _, resolved) = open_policy_path_in_root(root.path(), Path::new("/bin"), &rw)
                .expect("root-owned /bin alias should resolve");
            assert_eq!(resolved, Path::new("/usr/bin"));
        }
        for path in ["/sandbox/leaf", "/sandbox/parent/leaf"] {
            let err = open_policy_path_in_root(root.path(), Path::new(path), &rw).unwrap_err();
            assert!(matches!(err, PolicyPathError::UnsafeSymlink), "{path}");
        }
    }
}
