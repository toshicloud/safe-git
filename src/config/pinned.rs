//! Pinned `O_NOFOLLOW` directory and file helpers built on `toshi-dirfd`.
//!
//! Eliminates `symlink_metadata()` -> `canonicalize()` -> `read_to_string()`
//! TOCTOU races by pinning directories via `toshi-dirfd` (`O_DIRECTORY |
//! O_NOFOLLOW | O_CLOEXEC`), reading files via `open_file_nofollow` + `fstat`
//! on the same descriptor, and resolving canonical paths from the pinned fd.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Error, ErrorKind, Read as _};
use std::os::fd::{OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};

use toshi_dirfd::{DirFd, FileKind, FileStat};

/// Pin `path` as a real directory without following a symlink at its final component.
pub(super) fn open_dir_nofollow(path: &Path) -> io::Result<(DirFd, FileStat)> {
    let dir = toshi_dirfd::open_nofollow(path)?;
    let stat = dir.fstat()?;
    if stat.kind != FileKind::Dir {
        return Err(Error::new(ErrorKind::NotADirectory, "not a directory"));
    }
    Ok((dir, stat))
}

/// Pin a starting directory, allowing symlinks on the starting root itself
/// (for example `/tmp` -> `/private/tmp` on macOS).
pub(super) fn open_root_follow(path: &Path) -> io::Result<(DirFd, FileStat)> {
    let dir = toshi_dirfd::open_root_at(path)?;
    let stat = dir.fstat()?;
    if stat.kind != FileKind::Dir {
        return Err(Error::new(ErrorKind::NotADirectory, "not a directory"));
    }
    Ok((dir, stat))
}

/// Open a direct child directory beneath `parent` without following symlinks.
pub(super) fn open_dir_child_nofollow(
    parent: &DirFd,
    name: &OsStr,
) -> io::Result<(DirFd, FileStat)> {
    let dir = parent.open_dir_nofollow(name)?;
    let stat = dir.fstat()?;
    if stat.kind != FileKind::Dir {
        return Err(Error::new(ErrorKind::NotADirectory, "not a directory"));
    }
    Ok((dir, stat))
}

/// Walk a relative directory path component-by-component from `base_fd` (whose
/// canonical symlink-free path is `base_canon`) without following any symlink.
///
/// `Component::Normal` steps use `DirFd::open_dir_nofollow` so a `symlink/..`
/// sequence fails immediately with `ELOOP` before `..` is processed.
pub(super) fn open_dir_rel_nofollow(
    base_fd: &DirFd,
    base_canon: &Path,
    rel: &Path,
) -> io::Result<(DirFd, FileStat, PathBuf)> {
    let mut cur = base_fd.try_clone()?;
    let mut cur_path = base_canon.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur_path.pop() || cur_path.as_os_str().is_empty() {
                    cur_path = PathBuf::from("/");
                }
                let next = toshi_dirfd::open_path_nofollow(&cur_path)?;
                cur = next;
            }
            Component::Normal(seg) => {
                let next = cur.open_dir_nofollow(seg)?;
                cur = next;
                cur_path.push(seg);
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "expected relative path",
                ));
            }
        }
    }
    let stat = cur.fstat()?;
    if stat.kind != FileKind::Dir {
        return Err(Error::new(ErrorKind::NotADirectory, "not a directory"));
    }
    Ok((cur, stat, cur_path))
}

/// Pin a target directory path (absolute or relative to `base_fd` / `base_canon`)
/// without following symlinks.
pub(super) fn open_target_dir_nofollow(
    base_fd: &DirFd,
    base_canon: &Path,
    target: &Path,
) -> io::Result<(DirFd, FileStat)> {
    if target.is_absolute() {
        let root = toshi_dirfd::open_root()?;
        let rel = target.strip_prefix("/").unwrap_or(target);
        let (dir, stat, _) = open_dir_rel_nofollow(&root, Path::new("/"), rel)?;
        Ok((dir, stat))
    } else {
        let (dir, stat, _) = open_dir_rel_nofollow(base_fd, base_canon, target)?;
        Ok((dir, stat))
    }
}

/// Verify an already-opened descriptor is a regular file within `max_bytes`
/// and read its contents from that same pinned descriptor.
pub(super) fn read_regular_file_fd(
    fd: OwnedFd,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, FileStat)> {
    let stat = toshi_dirfd::fstat(&fd)?;
    if stat.kind != FileKind::File {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "target is not a regular file",
        ));
    }
    if stat.size > max_bytes as u64 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("config exceeds {max_bytes} bytes"),
        ));
    }
    let mut buf = Vec::new();
    let file = File::from(fd);
    file.take((max_bytes as u64) + 1).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("config exceeds {max_bytes} bytes"),
        ));
    }
    Ok((buf, stat))
}

/// Open a regular file directly beneath `parent` with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`
/// (via `toshi-dirfd`) and read up to `max_bytes` from that same pinned descriptor.
pub(super) fn read_regular_file_at(
    parent: &DirFd,
    name: &OsStr,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, FileStat)> {
    let fd = parent.open_file_nofollow(name)?;
    read_regular_file_fd(fd, max_bytes)
}

/// Resolve the canonical absolute path of an already-pinned directory descriptor
/// without introducing a TOCTOU window.
pub(super) fn fd_canonical_path(
    fd: RawFd,
    stat: &FileStat,
    fallback: &Path,
) -> io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        #[allow(unsafe_code)]
        // SAFETY: `statfs` writes into a zero-initialized `libc::statfs` for a valid NUL-terminated literal.
        let (rc, f_type) = unsafe {
            let mut st: libc::statfs = std::mem::zeroed();
            let rc = libc::statfs(c"/proc".as_ptr(), &mut st);
            (rc, st.f_type)
        };
        #[allow(clippy::unnecessary_cast)]
        if rc == 0 && (f_type as i64) == (libc::PROC_SUPER_MAGIC as i64) {
            let target = std::fs::read_link(format!("/proc/self/fd/{fd}"))?;
            if target.is_absolute()
                && !target
                    .as_os_str()
                    .as_encoded_bytes()
                    .ends_with(b" (deleted)")
            {
                return Ok(target);
            }
            return Err(Error::new(
                ErrorKind::NotFound,
                "pinned directory was moved or unlinked",
            ));
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{CStr, OsString};
        use std::os::unix::ffi::OsStringExt as _;

        let mut buf = [0u8; libc::PATH_MAX as usize];
        #[allow(unsafe_code)]
        // SAFETY: `fd` is a valid open directory descriptor and `buf` has size `PATH_MAX` as required by `F_GETPATH`.
        let rc = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
        if rc >= 0
            && let Ok(name) = CStr::from_bytes_until_nul(&buf)
        {
            let path = PathBuf::from(OsString::from_vec(name.to_bytes().to_vec()));
            if path.is_absolute() {
                return Ok(path);
            }
        }
    }
    let _ = fd;
    let canon = fallback.canonicalize()?;
    let (_, re_stat) = open_dir_nofollow(&canon)?;
    if re_stat.dev != stat.dev || re_stat.ino != stat.ino {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "directory identity changed during canonicalization",
        ));
    }
    Ok(canon)
}

/// Whether `err` represents a symlink refusal (`ELOOP`) or non-directory component (`ENOTDIR`).
pub(super) fn is_symlink_or_not_dir(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR))
}
