//! Pure-Rust read-only parser and symlink-safe inspector for repository git
//! configuration files (`.git/config`, `config.worktree`, safe includes, and
//! `.gitmodules`).
//!
//! All directory and file opens go through `toshi-dirfd` with `O_NOFOLLOW` so
//! symlink swaps, FIFOs, oversized configs, and include escapes fail closed.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Component, Path, PathBuf};

use toshi_dirfd::{DirFd, FileKind};

mod pinned;
use pinned::{
    fd_canonical_path, is_symlink_or_not_dir, open_dir_child_nofollow, open_dir_nofollow,
    open_dir_rel_nofollow, open_root_follow, open_target_dir_nofollow, read_regular_file_at,
    read_regular_file_fd,
};

/// Maximum depth for nested `include.path` and `includeIf.*.path` directives.
const MAX_INCLUDE_DEPTH: usize = 10;

/// Maximum bytes read from any single config file to bound untrusted input.
const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// Dynamic subsections discovered across a repository's local config and includes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredConfig {
    /// Filter driver names from `[filter "<drv>"]`.
    pub filters: BTreeSet<String>,
    /// Submodule names from `[submodule "<name>"]` (config or `.gitmodules`).
    pub submodules: BTreeSet<String>,
    /// Diff driver names from `[diff "<drv>"]`.
    pub diffs: BTreeSet<String>,
    /// Merge driver names from `[merge "<drv>"]`.
    pub merges: BTreeSet<String>,
    /// Include paths or layouts rejected (symlink, escape, non-regular, or depth limit).
    pub rejected_includes: Vec<String>,
}

impl DiscoveredConfig {
    /// Dynamic `(key, value)` overrides neutralizing every discovered filter,
    /// submodule, diff, and merge driver.
    pub fn dynamic_overrides(&self) -> Vec<(String, String)> {
        let mut pairs = Vec::new();
        for drv in &self.filters {
            if is_safe_config_subsection(drv) {
                pairs.push((format!("filter.{drv}.clean"), String::new()));
                pairs.push((format!("filter.{drv}.smudge"), String::new()));
                pairs.push((format!("filter.{drv}.process"), String::new()));
                pairs.push((format!("filter.{drv}.required"), "false".to_owned()));
            }
        }
        for name in &self.submodules {
            if is_safe_config_subsection(name) {
                pairs.push((format!("submodule.{name}.update"), "none".to_owned()));
            }
        }
        for drv in &self.diffs {
            if is_safe_config_subsection(drv) {
                pairs.push((format!("diff.{drv}.command"), String::new()));
                pairs.push((format!("diff.{drv}.textconv"), String::new()));
            }
        }
        for drv in &self.merges {
            if is_safe_config_subsection(drv) {
                pairs.push((format!("merge.{drv}.driver"), String::new()));
            }
        }
        pairs
    }
}

fn is_safe_config_subsection(name: &str) -> bool {
    !name.is_empty() && !name.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
}

/// Pure-Rust discovery of `(work_root, git_dir, common_dir)` starting from `dir`,
/// without spawning `git`. Fails closed if `.git`, `gitdir:`, or `commondir` is
/// a symlink, non-regular, unreadable, or malformed.
fn discover_repo_layout_checked(dir: &Path) -> Result<Option<(PathBuf, PathBuf, PathBuf)>, String> {
    let (mut cur_fd, mut cur_stat) = match open_root_follow(dir) {
        Ok(pair) => pair,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "cannot resolve repository path {}: {err}",
                dir.display()
            ));
        }
    };
    let mut cur_path = fd_canonical_path(cur_fd.as_raw_fd(), &cur_stat, dir)
        .map_err(|err| format!("cannot resolve repository path {}: {err}", dir.display()))?;

    let dot_git_name = OsStr::new(".git");
    loop {
        let dot_git = cur_path.join(".git");
        match open_dir_child_nofollow(&cur_fd, dot_git_name) {
            Ok((dot_git_fd, stat)) => {
                let git_dir =
                    fd_canonical_path(dot_git_fd.as_raw_fd(), &stat, &dot_git).map_err(|err| {
                        format!("unresolvable .git directory {}: {err}", dot_git.display())
                    })?;
                let common_dir = resolve_common_dir_checked(&dot_git_fd, &git_dir)?
                    .unwrap_or_else(|| git_dir.clone());
                return Ok(Some((cur_path, git_dir, common_dir)));
            }
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(format!("symlink .git refused: {}", dot_git.display()));
            }
            Err(err) if err.raw_os_error() == Some(libc::ENOTDIR) => {
                let file_fd = cur_fd.open_file_nofollow(dot_git_name).map_err(|e| {
                    if e.raw_os_error() == Some(libc::ELOOP) {
                        format!("symlink .git refused: {}", dot_git.display())
                    } else {
                        format!("uninspectable .git at {}: {e}", dot_git.display())
                    }
                })?;
                let (bytes, _) = read_regular_file_fd(file_fd, MAX_CONFIG_BYTES).map_err(|e| {
                    format!(
                        "unreadable or non-regular .git at {}: {e}",
                        dot_git.display()
                    )
                })?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| format!("non-UTF-8 .git pointer: {}", dot_git.display()))?;
                let gitdir_raw = parse_gitdir_pointer(&text)
                    .ok_or_else(|| format!("malformed .git pointer: {}", dot_git.display()))?;
                let resolved = resolve_relative(&cur_path, Path::new(&gitdir_raw));
                let (git_dir_fd, git_dir_stat) =
                    open_target_dir_nofollow(&cur_fd, &cur_path, Path::new(&gitdir_raw)).map_err(
                        |e| {
                            if is_symlink_or_not_dir(&e) {
                                format!(
                                    "symlink or non-directory gitdir target refused: {}",
                                    resolved.display()
                                )
                            } else {
                                format!("uninspectable gitdir target {}: {e}", resolved.display())
                            }
                        },
                    )?;
                let git_dir = fd_canonical_path(git_dir_fd.as_raw_fd(), &git_dir_stat, &resolved)
                    .map_err(|e| {
                    format!("unresolvable gitdir target {}: {e}", resolved.display())
                })?;
                let common_dir = resolve_common_dir_checked(&git_dir_fd, &git_dir)?
                    .unwrap_or_else(|| git_dir.clone());
                return Ok(Some((cur_path, git_dir, common_dir)));
            }
            Err(err) => {
                return Err(format!(
                    "uninspectable .git at {}: {err}",
                    dot_git.display()
                ));
            }
        }

        let Some(next_path) = cur_path.parent().map(Path::to_path_buf) else {
            break;
        };
        if next_path == cur_path {
            break;
        }
        let (parent_fd, parent_stat) = match open_dir_nofollow(&next_path) {
            Ok(pair) => pair,
            Err(_) => break,
        };
        if parent_stat.dev == cur_stat.dev && parent_stat.ino == cur_stat.ino {
            break;
        }
        cur_fd = parent_fd;
        cur_stat = parent_stat;
        cur_path = next_path;
    }
    Ok(None)
}

/// Pure-Rust discovery of `(work_root, git_dir, common_dir)` starting from `dir`,
/// without spawning `git`.
///
/// Returns `None` if `dir` is outside any git repository or if its metadata
/// layout is rejected (symlinked `.git`, non-regular pointer, etc.).
pub fn discover_repo_layout(dir: &Path) -> Option<(PathBuf, PathBuf, PathBuf)> {
    discover_repo_layout_checked(dir).ok().flatten()
}

/// Parse the `gitdir: <path>` line of a `.git` file, rejecting control characters
/// and trailing CR.
pub fn parse_gitdir_pointer(text: &str) -> Option<String> {
    let first_line = text.split('\n').next()?;
    if first_line.ends_with('\r') {
        return None;
    }
    let target = first_line.strip_prefix("gitdir:")?.trim();
    if target.is_empty() || target.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(target.to_owned())
}

fn resolve_common_dir_checked(
    git_dir_fd: &DirFd,
    git_dir: &Path,
) -> Result<Option<PathBuf>, String> {
    let commondir_file = git_dir.join("commondir");
    let bytes = match read_regular_file_at(git_dir_fd, OsStr::new("commondir"), MAX_CONFIG_BYTES) {
        Ok((bytes, _)) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err)
            if err.raw_os_error() == Some(libc::ELOOP)
                || err.kind() == io::ErrorKind::InvalidData =>
        {
            return Err(format!(
                "symlink or non-regular commondir refused: {}",
                commondir_file.display()
            ));
        }
        Err(err) => {
            return Err(format!(
                "unreadable commondir {}: {err}",
                commondir_file.display()
            ));
        }
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("non-UTF-8 commondir: {}", commondir_file.display()))?;
    let line = text.trim_end_matches('\n');
    if line.ends_with('\r') || line.is_empty() || line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("malformed commondir: {}", commondir_file.display()));
    }
    let resolved = resolve_relative(git_dir, Path::new(line));
    let (common_fd, common_stat) = open_target_dir_nofollow(git_dir_fd, git_dir, Path::new(line))
        .map_err(|err| {
        if is_symlink_or_not_dir(&err) {
            format!(
                "symlink or non-directory commondir target refused: {}",
                resolved.display()
            )
        } else {
            format!(
                "uninspectable commondir target {}: {err}",
                resolved.display()
            )
        }
    })?;
    fd_canonical_path(common_fd.as_raw_fd(), &common_stat, &resolved)
        .map(Some)
        .map_err(|err| {
            format!(
                "unresolvable commondir target {}: {err}",
                resolved.display()
            )
        })
}

fn resolve_relative(base: &Path, target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    }
}

/// Inspect a repository starting at `dir` (read-only, pure Rust) and enumerate
/// dynamic config subsections across `.git/config`, `config.worktree`, safe
/// includes, and `.gitmodules`.
///
/// Any rejected layout (such as a symlinked `.git`) is recorded in
/// [`DiscoveredConfig::rejected_includes`] so callers fail closed.
pub fn inspect_dir(dir: &Path) -> DiscoveredConfig {
    match discover_repo_layout_checked(dir) {
        Ok(Some((work_root, git_dir, common_dir))) => {
            inspect_layout(&work_root, &git_dir, &common_dir)
        }
        Ok(None) => DiscoveredConfig::default(),
        Err(reason) => DiscoveredConfig {
            rejected_includes: vec![reason],
            ..DiscoveredConfig::default()
        },
    }
}

struct PinnedBoundary {
    root: PathBuf,
    fd: DirFd,
}

fn pin_boundary(
    boundaries: &mut Vec<PinnedBoundary>,
    path: &Path,
    label: &str,
    out: &mut DiscoveredConfig,
) -> Option<usize> {
    let (fd, stat) = match open_dir_nofollow(path) {
        Ok(pair) => pair,
        Err(err) => {
            out.rejected_includes
                .push(format!("uninspectable {label} {}: {err}", path.display()));
            return None;
        }
    };
    let canon = match fd_canonical_path(fd.as_raw_fd(), &stat, path) {
        Ok(canon) => canon,
        Err(err) => {
            out.rejected_includes
                .push(format!("unresolvable {label} {}: {err}", path.display()));
            return None;
        }
    };
    if let Some(pos) = boundaries.iter().position(|b| b.root == canon) {
        return Some(pos);
    }
    let idx = boundaries.len();
    boundaries.push(PinnedBoundary { root: canon, fd });
    Some(idx)
}

/// Inspect a known repository layout `(work_root, git_dir, common_dir)` using
/// pinned `toshi-dirfd` directory descriptors.
pub fn inspect_layout(work_root: &Path, git_dir: &Path, common_dir: &Path) -> DiscoveredConfig {
    let mut out = DiscoveredConfig::default();
    let mut visited: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut boundaries = Vec::new();
    let work_root_idx = pin_boundary(&mut boundaries, work_root, "worktree root", &mut out);
    let _git_dir_idx = pin_boundary(&mut boundaries, git_dir, "git dir", &mut out);
    let _common_dir_idx = pin_boundary(&mut boundaries, common_dir, "git common dir", &mut out);

    inspect_file(
        &common_dir.join("config"),
        &boundaries,
        0,
        &mut visited,
        &mut out,
    );
    inspect_file(
        &common_dir.join("config.worktree"),
        &boundaries,
        0,
        &mut visited,
        &mut out,
    );

    if git_dir != common_dir {
        inspect_file(
            &git_dir.join("config"),
            &boundaries,
            0,
            &mut visited,
            &mut out,
        );
        inspect_file(
            &git_dir.join("config.worktree"),
            &boundaries,
            0,
            &mut visited,
            &mut out,
        );
    }

    let gitmodules = work_root.join(".gitmodules");
    if let Some(idx) = work_root_idx {
        match read_regular_file_at(
            &boundaries[idx].fd,
            OsStr::new(".gitmodules"),
            MAX_CONFIG_BYTES,
        ) {
            Ok((bytes, _)) => {
                let text = String::from_utf8_lossy(&bytes);
                parse_config_text(&text, &mut out);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err)
                if err.raw_os_error() == Some(libc::ELOOP)
                    || err.kind() == io::ErrorKind::InvalidData =>
            {
                out.rejected_includes.push(format!(
                    "symlink or non-regular .gitmodules refused: {}",
                    gitmodules.display()
                ));
            }
            Err(err) => {
                out.rejected_includes.push(format!(
                    "unreadable .gitmodules {}: {err}",
                    gitmodules.display()
                ));
            }
        }
    }

    out
}

/// Validate `.gitmodules` in `work_root` for trailing CR or control-character smuggling.
///
/// Uses pinned `O_NOFOLLOW` descriptor opens via `toshi-dirfd` so swapped symlinks
/// and non-directory roots fail closed. Returns `Ok(())` only when `.gitmodules`
/// is absent or clean under the pinned `work_root` descriptor.
pub fn check_gitmodules(work_root: &Path) -> Result<(), String> {
    let (root_fd, _) = open_dir_nofollow(work_root).map_err(|err| {
        if is_symlink_or_not_dir(&err) {
            format!(
                "worktree root {} must be a real directory, not a symlink",
                work_root.display()
            )
        } else {
            format!(
                "failed to open worktree root {}: {err}",
                work_root.display()
            )
        }
    })?;
    let file_fd = match root_fd.open_file_nofollow(OsStr::new(".gitmodules")) {
        Ok(fd) => fd,
        Err(err) => {
            return match err.raw_os_error() {
                Some(libc::ENOENT) => Ok(()),
                Some(libc::ELOOP) => Err(".gitmodules must not be a symlink".to_owned()),
                _ => Err(format!("failed to open .gitmodules: {err}")),
            };
        }
    };
    let stat =
        toshi_dirfd::fstat(&file_fd).map_err(|e| format!("failed to stat .gitmodules: {e}"))?;
    if stat.kind != FileKind::File {
        return Err(".gitmodules must be a regular file".to_owned());
    }
    let (bytes, _) = read_regular_file_fd(file_fd, MAX_CONFIG_BYTES)
        .map_err(|e| format!("failed to read .gitmodules: {e}"))?;
    let text = String::from_utf8_lossy(&bytes);
    for (idx, raw_line) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.contains('\r') || line.contains('\0') {
            return Err(format!(
                ".gitmodules line {line_no} contains a carriage return or NUL byte"
            ));
        }
        let trimmed = line.trim();
        if let Some((key, val)) = split_key_value(trimmed) {
            let key_lower = key.to_ascii_lowercase();
            if matches!(key_lower.as_str(), "path" | "url" | "update") {
                let unquoted = unquote_value(val);
                if unquoted.contains('\r') || unquoted.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(format!(
                        ".gitmodules line {line_no} has a control character or trailing CR in {key_lower}"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn inspect_file(
    file_path: &Path,
    boundaries: &[PinnedBoundary],
    depth: usize,
    visited: &mut BTreeSet<(u64, u64)>,
    out: &mut DiscoveredConfig,
) {
    if depth > MAX_INCLUDE_DEPTH {
        out.rejected_includes
            .push(format!("depth limit exceeded: {}", file_path.display()));
        return;
    }
    let normalized = normalize_lexical(file_path);
    let Some((boundary, rel)) = boundaries.iter().find_map(|b| {
        normalized
            .strip_prefix(&b.root)
            .ok()
            .filter(|r| !r.as_os_str().is_empty())
            .map(|r| (b, r))
    }) else {
        out.rejected_includes
            .push(format!("escape refused: {}", file_path.display()));
        return;
    };
    let Some(file_name) = rel.file_name() else {
        out.rejected_includes.push(format!(
            "non-regular config refused: {}",
            file_path.display()
        ));
        return;
    };
    let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
    let (parent_fd, parent_stat, parent_path) =
        match open_dir_rel_nofollow(&boundary.fd, &boundary.root, parent_rel) {
            Ok(triple) => triple,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return,
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                out.rejected_includes.push(format!(
                    "symlink component refused: {}",
                    file_path.display()
                ));
                return;
            }
            Err(err) => {
                out.rejected_includes.push(format!(
                    "uninspectable config {}: {err}",
                    file_path.display()
                ));
                return;
            }
        };
    let file_fd = match parent_fd.open_file_nofollow(file_name) {
        Ok(fd) => fd,
        Err(err) => match err.raw_os_error() {
            Some(libc::ENOENT) => return,
            Some(libc::ELOOP) => {
                out.rejected_includes
                    .push(format!("symlink refused: {}", file_path.display()));
                return;
            }
            _ => {
                out.rejected_includes.push(format!(
                    "uninspectable config {}: {err}",
                    file_path.display()
                ));
                return;
            }
        },
    };
    let stat = match toshi_dirfd::fstat(&file_fd) {
        Ok(stat) => stat,
        Err(err) => {
            out.rejected_includes.push(format!(
                "uninspectable config {}: {err}",
                file_path.display()
            ));
            return;
        }
    };
    if stat.kind != FileKind::File {
        out.rejected_includes.push(format!(
            "non-regular config refused: {}",
            file_path.display()
        ));
        return;
    }
    if stat.size > MAX_CONFIG_BYTES as u64 {
        out.rejected_includes.push(format!(
            "config exceeds {MAX_CONFIG_BYTES} bytes: {}",
            file_path.display()
        ));
        return;
    }
    if !visited.insert((stat.dev, stat.ino)) {
        return;
    }
    let bytes = match read_regular_file_fd(file_fd, MAX_CONFIG_BYTES) {
        Ok((bytes, _)) => bytes,
        Err(err) => {
            out.rejected_includes
                .push(format!("unreadable config {}: {err}", file_path.display()));
            return;
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let includes = parse_config_text(&text, out);
    let base_dir =
        fd_canonical_path(parent_fd.as_raw_fd(), &parent_stat, &parent_path).unwrap_or(parent_path);
    for include_raw in includes {
        if include_raw.contains('\0')
            || include_raw.starts_with('~')
            || include_raw.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            out.rejected_includes
                .push(format!("unsafe include path: {include_raw}"));
            continue;
        }
        let candidate = resolve_relative(&base_dir, Path::new(&include_raw));
        inspect_file(&candidate, boundaries, depth + 1, visited, out);
    }
}

/// Parse git config text, populating `out`'s dynamic subsections and returning
/// all `include.path` and `includeIf.*.path` targets found.
pub fn parse_config_text(text: &str, out: &mut DiscoveredConfig) -> Vec<String> {
    let mut includes = Vec::new();
    let mut current_section: Option<(String, Option<String>)> = None;

    for raw_line in join_continuation_lines(text) {
        let line = strip_comment(&raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = parse_section_header(line) {
            match (header.0.as_str(), header.1.as_deref()) {
                ("filter", Some(sub)) if !sub.is_empty() => {
                    out.filters.insert(sub.to_owned());
                }
                ("submodule", Some(sub)) if !sub.is_empty() => {
                    out.submodules.insert(sub.to_owned());
                }
                ("diff", Some(sub)) if !sub.is_empty() => {
                    out.diffs.insert(sub.to_owned());
                }
                ("merge", Some(sub)) if !sub.is_empty() => {
                    out.merges.insert(sub.to_owned());
                }
                _ => {}
            }
            current_section = Some(header);
            continue;
        }
        let Some((sec, _)) = &current_section else {
            continue;
        };
        if let Some((key, val)) = split_key_value(line) {
            let key_lower = key.to_ascii_lowercase();
            if (sec == "include" || sec == "includeif") && key_lower == "path" {
                let target = unquote_value(val);
                if !target.is_empty() {
                    includes.push(target);
                }
            }
        }
    }
    includes
}

fn join_continuation_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut buf = String::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(without_slash) = line.strip_suffix('\\') {
            let trailing = line.bytes().rev().take_while(|&b| b == b'\\').count();
            if trailing % 2 == 1 {
                buf.push_str(without_slash);
                continue;
            }
        }
        buf.push_str(line);
        lines.push(std::mem::take(&mut buf));
    }
    if !buf.is_empty() {
        lines.push(buf);
    }
    lines
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' | ';' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_section_header(line: &str) -> Option<(String, Option<String>)> {
    let inner = line.strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.is_empty() {
        return None;
    }
    if let Some(quote_start) = inner.find('"') {
        let section = inner[..quote_start].trim().to_ascii_lowercase();
        if section.is_empty() {
            return None;
        }
        let rest = &inner[quote_start + 1..];
        let mut sub = String::new();
        let mut escaped = false;
        let mut closed = false;
        for ch in rest.chars() {
            if escaped {
                sub.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                closed = true;
                break;
            } else {
                sub.push(ch);
            }
        }
        if !closed {
            return None;
        }
        return Some((section, Some(sub)));
    }
    if let Some((sec, sub)) = inner.split_once('.') {
        let section = sec.trim().to_ascii_lowercase();
        let subsection = sub.trim().to_ascii_lowercase();
        if !section.is_empty() && !subsection.is_empty() {
            return Some((section, Some(subsection)));
        }
    }
    Some((inner.to_ascii_lowercase(), None))
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let (key, val) = line.split_once('=')?;
    let key = key.trim();
    if key.is_empty() {
        return None;
    }
    Some((key, val.trim()))
}

fn unquote_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    let mut escaped = false;
    for ch in val.chars() {
        if escaped {
            match ch {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'b' => out.push('\u{0008}'),
                other => out.push(other),
            }
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => {}
            other => out.push(other),
        }
    }
    out
}
