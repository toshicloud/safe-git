//! Hardened git command construction and bounded, cancellable execution.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::config;
use crate::overrides::{
    HardeningOptions, apply_hardened_env, config_args, config_env, merge_overrides,
    reset_git_config, strip_redirect_env,
};

/// Maximum bytes read from `git config --get-regexp` when enumerating filters.
const FILTER_CONFIG_BYTES: usize = 64 * 1024;

/// Errors returned by [`hardened_command`], [`run_git_bounded_raw`],
/// [`run_git_bounded`], and [`disabled_filter_overrides`].
#[derive(Debug)]
pub enum SafeGitError {
    /// No trusted `git` binary was found.
    GitNotFound,
    /// `git_bin` or `cwd` was empty, contained NUL bytes, or was not a directory.
    InvalidPath(String),
    /// A config override key or value failed validation.
    InvalidConfig(String),
    /// Pure-Rust repository config inspection rejected the layout or an include.
    ConfigRejected(Vec<String>),
    /// Spawning or communicating with `git` failed.
    Io(io::Error),
    /// The process exceeded [`RunLimits::timeout`] and its process group was killed.
    Timeout,
    /// The caller's cancellation callback returned `true` and the process group was killed.
    Cancelled,
    /// `git` exited with a non-zero status code.
    NonZeroExit { status: ExitStatus, stderr: Vec<u8> },
}

impl fmt::Display for SafeGitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GitNotFound => f.write_str("trusted git binary not found"),
            Self::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid git config override: {msg}"),
            Self::ConfigRejected(reasons) => {
                write!(f, "repository config rejected: {}", reasons.join("; "))
            }
            Self::Io(err) => write!(f, "git I/O error: {err}"),
            Self::Timeout => f.write_str("git command timed out"),
            Self::Cancelled => f.write_str("git command cancelled"),
            Self::NonZeroExit { status, stderr } => {
                let text = String::from_utf8_lossy(stderr);
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    write!(f, "git exited with status {status}")
                } else {
                    write!(f, "git exited with status {status}: {trimmed}")
                }
            }
        }
    }
}

impl std::error::Error for SafeGitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for SafeGitError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Execution limits enforced by [`run_git_bounded_raw`] and [`run_git_bounded`].
#[derive(Clone, Debug)]
pub struct RunLimits {
    /// Maximum wall-clock duration before killing the process group.
    pub timeout: Duration,
    /// Maximum bytes captured from stdout before stopping the process group.
    pub max_stdout_bytes: usize,
    /// Maximum bytes captured from stderr (additional stderr is discarded).
    pub max_stderr_bytes: usize,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            max_stdout_bytes: 16 * 1024 * 1024,
            max_stderr_bytes: 64 * 1024,
        }
    }
}

/// Output captured by [`run_git_bounded_raw`] and [`run_git_bounded`].
#[derive(Clone, Debug)]
pub struct BoundedOutput {
    /// Exit status of `git`, or `None` when stopped early at `max_stdout_bytes`.
    pub status: Option<ExitStatus>,
    /// Captured stdout bytes (up to [`RunLimits::max_stdout_bytes`]).
    pub stdout: Vec<u8>,
    /// Captured stderr bytes (up to [`RunLimits::max_stderr_bytes`]).
    pub stderr: Vec<u8>,
    /// `true` when stdout exceeded [`RunLimits::max_stdout_bytes`].
    pub truncated: bool,
}

/// Construct a hardened `git` [`Command`] rooted at `cwd`.
///
/// The command:
/// - Places `git` in its own process group (`process_group(0)`).
/// - Strips all 20 [`crate::REDIRECT_ENV`] variables.
/// - Applies [`crate::HARDENED_ENV`] (respecting `opts.keep_global_config`).
/// - Optionally inspects `.git/config`, `config.worktree`, safe includes, and
///   `.gitmodules` via `toshi-dirfd`, failing closed with
///   [`SafeGitError::ConfigRejected`] on any unsafe layout or include.
/// - Injects static + dynamic + extra overrides both as `-c key=value` args
///   and via `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` / `GIT_CONFIG_COUNT`.
/// - Optionally passes `--no-replace-objects` before `-C <cwd>` and `args`.
pub fn hardened_command<I, S>(
    git_bin: &Path,
    cwd: &Path,
    args: I,
    opts: &HardeningOptions,
) -> Result<Command, SafeGitError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let git_bytes = git_bin.as_os_str().as_encoded_bytes();
    if git_bytes.is_empty() || git_bytes.contains(&0) {
        return Err(SafeGitError::InvalidPath(
            "git binary path is empty or contains NUL".to_owned(),
        ));
    }
    let cwd_bytes = cwd.as_os_str().as_encoded_bytes();
    if cwd_bytes.is_empty() || cwd_bytes.contains(&0) || !cwd.is_dir() {
        return Err(SafeGitError::InvalidPath(format!(
            "working directory does not exist or is invalid: {}",
            cwd.display()
        )));
    }

    let mut pairs = opts.static_pairs();
    if opts.inspect_repo_config {
        let discovered = config::inspect_dir(cwd);
        if !discovered.rejected_includes.is_empty() {
            return Err(SafeGitError::ConfigRejected(discovered.rejected_includes));
        }
        pairs = merge_overrides(&pairs, &discovered.dynamic_overrides());
    }
    if !opts.extra_overrides.is_empty() {
        pairs = merge_overrides(&pairs, &opts.extra_overrides);
    }

    let mut cmd = Command::new(git_bin);
    cmd.process_group(0);
    cmd.current_dir(cwd);
    strip_redirect_env(&mut cmd);
    apply_hardened_env(&mut cmd, opts.keep_global_config);

    if opts.inherit_config_env {
        let inherited = std::env::var_os("GIT_CONFIG_COUNT");
        let env_pairs =
            config_env(inherited.as_deref(), &pairs).map_err(SafeGitError::InvalidConfig)?;
        for (k, v) in env_pairs {
            cmd.env(k, v);
        }
    } else {
        reset_git_config(&mut cmd, std::env::vars_os().map(|(k, _)| k), &pairs)
            .map_err(SafeGitError::InvalidConfig)?;
    }

    cmd.args(config_args(&pairs));
    if opts.no_replace_objects {
        cmd.arg("--no-replace-objects");
    }
    cmd.arg("-C").arg(cwd);
    cmd.args(args);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(cmd)
}

/// Spawn `cmd` and read stdout/stderr within `limits`, polling `is_cancelled`.
///
/// On timeout, cancellation, or stdout truncation, kills the entire child
/// process group with `SIGKILL` (via `kill(-pgid, SIGKILL)`).
/// Non-zero exit codes are returned as `Ok(BoundedOutput { status: Some(..), .. })`;
/// use [`run_git_bounded`] to treat non-zero exits as [`SafeGitError::NonZeroExit`].
pub fn run_git_bounded_raw(
    mut cmd: Command,
    limits: &RunLimits,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<BoundedOutput, SafeGitError> {
    if is_cancelled() {
        return Err(SafeGitError::Cancelled);
    }
    let deadline = Instant::now() + limits.timeout;
    let mut child = cmd.spawn()?;
    let stdout = child.stdout.take().expect("git stdout is piped");
    let stderr = child.stderr.take().expect("git stderr is piped");

    let stdout_capped = Arc::new(AtomicBool::new(false));
    let cap_flag = Arc::clone(&stdout_capped);
    let max_out = limits.max_stdout_bytes;
    let max_err = limits.max_stderr_bytes;

    let out_reader = thread::spawn(move || read_capped(stdout, max_out, Some(&cap_flag)));
    let err_reader = thread::spawn(move || read_capped(stderr, max_err, None));

    let poll_interval = Duration::from_millis(5);
    loop {
        if is_cancelled() {
            terminate(&mut child);
            let _ = out_reader.join();
            let _ = err_reader.join();
            return Err(SafeGitError::Cancelled);
        }
        if stdout_capped.load(Ordering::Acquire) {
            terminate(&mut child);
            let (stdout, _) = out_reader.join().unwrap_or_default();
            let (stderr, _) = err_reader.join().unwrap_or_default();
            return Ok(BoundedOutput {
                status: None,
                stdout,
                stderr,
                truncated: true,
            });
        }
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            terminate(&mut child);
            let _ = out_reader.join();
            let _ = err_reader.join();
            return Err(SafeGitError::Timeout);
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                let (stdout, truncated) = out_reader.join().unwrap_or_default();
                let (stderr, _) = err_reader.join().unwrap_or_default();
                return Ok(BoundedOutput {
                    status: if truncated { None } else { Some(status) },
                    stdout,
                    stderr,
                    truncated,
                });
            }
            Ok(None) => {
                thread::sleep(left.min(poll_interval));
            }
            Err(err) => {
                terminate(&mut child);
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(SafeGitError::Io(err));
            }
        }
    }
}

/// Spawn `cmd` and enforce `limits`, `is_cancelled`, and a zero exit status.
pub fn run_git_bounded(
    cmd: Command,
    limits: &RunLimits,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<BoundedOutput, SafeGitError> {
    let out = run_git_bounded_raw(cmd, limits, is_cancelled)?;
    if let Some(status) = out.status
        && !status.success()
    {
        return Err(SafeGitError::NonZeroExit {
            status,
            stderr: out.stderr,
        });
    }
    Ok(out)
}

/// Query configured `filter.*.{clean,smudge,process}` keys via hardened `git
/// config` and return `(key, value)` pairs neutralizing each driver.
///
/// Fails closed if output exceeds 64 KiB or `git config` exits with an
/// unexpected status.
pub fn disabled_filter_overrides(
    git_bin: &Path,
    repo_root: &Path,
    timeout: Duration,
) -> Result<Vec<(String, String)>, SafeGitError> {
    let opts = HardeningOptions {
        inspect_repo_config: false,
        ..HardeningOptions::default()
    };
    let args = [
        "config",
        "--includes",
        "--null",
        "--name-only",
        "--get-regexp",
        "^filter\\..*\\.(clean|smudge|process)$",
    ];
    let cmd = hardened_command(git_bin, repo_root, args, &opts)?;
    let limits = RunLimits {
        timeout,
        max_stdout_bytes: FILTER_CONFIG_BYTES,
        max_stderr_bytes: 4 * 1024,
    };
    let out = run_git_bounded_raw(cmd, &limits, &|| false)?;
    if out.truncated {
        return Err(SafeGitError::ConfigRejected(vec![
            "filter config enumeration exceeded 64 KiB limit".to_owned(),
        ]));
    }
    let Some(status) = out.status else {
        return Err(SafeGitError::ConfigRejected(vec![
            "filter config enumeration did not exit cleanly".to_owned(),
        ]));
    };
    match status.code() {
        Some(0) => {}
        Some(1) => return Ok(Vec::new()),
        _ => {
            return Err(SafeGitError::NonZeroExit {
                status,
                stderr: out.stderr,
            });
        }
    }
    let text = std::str::from_utf8(&out.stdout)
        .map_err(|_| SafeGitError::InvalidConfig("non-UTF-8 filter config output".to_owned()))?;
    let mut overrides = Vec::new();
    let mut bases: Vec<&str> = Vec::new();
    for key in text.split('\0') {
        if key.is_empty() {
            continue;
        }
        let Some((base, _)) = key.rsplit_once('.') else {
            return Err(SafeGitError::InvalidConfig(format!(
                "malformed filter config key: {key:?}"
            )));
        };
        overrides.push((key.to_owned(), String::new()));
        if !bases.contains(&base) {
            bases.push(base);
            overrides.push((format!("{base}.required"), "false".to_owned()));
        }
    }
    Ok(overrides)
}

fn read_capped<R: io::Read>(
    mut reader: R,
    limit: usize,
    capped_flag: Option<&AtomicBool>,
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < limit {
                    let keep = (limit - out.len()).min(n);
                    out.extend_from_slice(&buf[..keep]);
                    if keep < n {
                        truncated = true;
                        if let Some(flag) = capped_flag {
                            flag.store(true, Ordering::Release);
                            break;
                        }
                    }
                } else {
                    truncated = true;
                    if let Some(flag) = capped_flag {
                        flag.store(true, Ordering::Release);
                        break;
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

fn terminate(child: &mut Child) {
    if let Ok(pgid) = libc::pid_t::try_from(child.id())
        && pgid > 0
    {
        #[allow(unsafe_code)]
        // SAFETY: `process_group(0)` made this unreaped child the leader of its own process group.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}
