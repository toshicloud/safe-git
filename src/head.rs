//! Pure-Rust `O_NOFOLLOW` `HEAD` and reference reader built on `toshi-dirfd`.

use std::io;
use std::path::Path;

use toshi_dirfd::DirFd;

use crate::config::discover_repo_layout;

/// Maximum bytes read from `HEAD` or a loose ref file.
const HEAD_BYTES: usize = 256;

/// Maximum bytes read from `packed-refs`.
const PACKED_REFS_BYTES: usize = 16 * 1024 * 1024;

/// Maximum symbolic ref indirection depth.
const MAX_SYMREF_DEPTH: usize = 8;

/// Resolve `HEAD` for the repository containing `root` without spawning `git`
/// or following symlinks on git metadata files.
///
/// Returns a validated 40-character SHA-1 or 64-character SHA-256 hex object ID,
/// or `None` if `root` is not inside a valid repository, `HEAD` is unborn, or
/// any metadata file is a symlink, non-regular, malformed, or oversized.
pub fn read_head(root: &Path) -> Option<String> {
    let (_, git_dir, common_dir) = discover_repo_layout(root)?;
    let git_fd = toshi_dirfd::open_nofollow(&git_dir).ok()?;
    let common_fd = if common_dir == git_dir {
        git_fd.try_clone().ok()?
    } else {
        toshi_dirfd::open_nofollow(&common_dir).ok()?
    };

    let mut bytes = read_ref_beneath(&git_fd, Path::new("HEAD"), HEAD_BYTES).ok()?;
    for _ in 0..MAX_SYMREF_DEPTH {
        if let Some(id) = is_valid_oid(bytes.trim_ascii()) {
            return Some(id);
        }
        let target = std::str::from_utf8(bytes.trim_ascii())
            .ok()?
            .strip_prefix("ref: ")?;
        if !is_safe_ref_name(target) {
            return None;
        }
        let target_path = Path::new(target);
        let mut loose = read_ref_beneath(&git_fd, target_path, HEAD_BYTES);
        if git_dir != common_dir && matches!(&loose, Err(e) if e.kind() == io::ErrorKind::NotFound)
        {
            loose = read_ref_beneath(&common_fd, target_path, HEAD_BYTES);
        }
        match loose {
            Ok(data) => bytes = data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let packed =
                    read_ref_beneath(&common_fd, Path::new("packed-refs"), PACKED_REFS_BYTES)
                        .ok()?;
                return lookup_packed_ref(&packed, target);
            }
            Err(_) => return None,
        }
    }
    is_valid_oid(bytes.trim_ascii())
}

/// Validate a 40-hex (SHA-1) or 64-hex (SHA-256) git object ID.
pub fn is_valid_oid(bytes: &[u8]) -> Option<String> {
    if !matches!(bytes.len(), 40 | 64) || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

fn is_safe_ref_name(target: &str) -> bool {
    target.starts_with("refs/")
        && !target.contains("..")
        && !target.contains(['\0', '\\', '\n', '\r'])
        && target
            .split('/')
            .all(|part| !part.is_empty() && part != ".")
}

fn lookup_packed_ref(packed: &[u8], target: &str) -> Option<String> {
    for line in packed.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if matches!(line.first(), Some(b'#' | b'^') | None) {
            continue;
        }
        let mut fields = line.splitn(2, |&b| b == b' ');
        let id = fields.next()?;
        if fields.next() == Some(target.as_bytes()) {
            return is_valid_oid(id);
        }
    }
    None
}

fn read_ref_beneath(root: &DirFd, rel: &Path, limit: usize) -> io::Result<Vec<u8>> {
    root.read_file_capped(rel, limit as u64)
}
