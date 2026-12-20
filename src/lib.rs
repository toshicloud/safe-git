//! `toshi-safe-git`: hardened `git` subprocess execution, environment hygiene,
//! and symlink-safe `.git/config`, `.gitmodules`, and `HEAD` inspection for
//! untrusted repositories.
//!
//! All file and directory descriptor operations delegate to `toshi-dirfd`;
//! the only `unsafe` blocks in this crate are `libc::kill(-pgid, SIGKILL)` for
//! terminating a timed-out or cancelled child process group (created safely via
//! `CommandExt::process_group(0)`) and optional `fcntl(F_GETPATH)` / `statfs`
//! canonicalization helpers on macOS/Linux.

#![deny(unsafe_code)]

pub mod config;
pub mod head;
pub mod overrides;
pub mod runner;

pub use config::{
    DiscoveredConfig, check_gitmodules, discover_repo_layout, inspect_dir, inspect_layout,
    parse_config_text, parse_gitdir_pointer,
};
pub use head::{is_valid_oid, read_head};
pub use overrides::{
    HARDENED_ENV, HARDENED_STATIC, HOOKS_READ_OVERRIDES, HardeningOptions, REDIRECT_ENV, REQUIRED,
    apply_hardened_env, config_args, config_env, merge_overrides, parse_overrides, require_keys,
    reset_git_config, resolve_git_in_path, set_config_pairs, static_overrides, strip_redirect_env,
};
pub use runner::{
    BoundedOutput, RunLimits, SafeGitError, disabled_filter_overrides, hardened_command,
    run_git_bounded, run_git_bounded_raw,
};
