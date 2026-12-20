//! Static git config overrides, environment sanitization, and safe `PATH` lookup.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Keys no hardened server-side git call may leave to repository configuration.
pub const REQUIRED: [&str; 2] = ["core.hooksPath", "core.fsmonitor"];

/// Complete union of static hardened git config overrides (23 keys).
///
/// Key protections:
/// - `core.hooksPath=/dev/null` and `core.fsmonitor=false` disable hooks and fsmonitor daemons.
/// - `safe.bareRepository=explicit` prevents discovery of nested bare repositories (CVE-2026-45033).
/// - `protocol.allow=never`, `protocol.file.allow=never`, `protocol.ext.allow=never`, and
///   `transfer.bundleURI=false` disable external/local/bundle transports.
/// - `gpg.program=/bin/false`, `core.sshCommand=/bin/false`, `core.editor=/bin/false`,
///   `core.pager=cat`, `diff.external=`, `credential.helper=`, and `core.alternateRefsCommand=`
///   block external program invocation.
/// - `core.attributesFile=/dev/null` and `attr.tree=` prevent attribute-driven filters/textconv.
/// - `core.protectHFS=true` and `core.protectNTFS=true` block filesystem path confusion.
/// - `submodule.recurse=false`, `diff.submodule=short`, and `status.submoduleSummary=false`
///   prevent implicit submodule traversal.
/// - `core.quotePath=false` and `log.showSignature=false` keep output deterministic and safe.
pub const HARDENED_STATIC: [(&str, &str); 23] = [
    ("core.hooksPath", "/dev/null"),
    ("core.fsmonitor", "false"),
    ("safe.bareRepository", "explicit"),
    ("core.pager", "cat"),
    ("protocol.allow", "never"),
    ("protocol.file.allow", "never"),
    ("protocol.ext.allow", "never"),
    ("diff.external", ""),
    ("credential.helper", ""),
    ("gpg.program", "/bin/false"),
    ("core.sshCommand", "/bin/false"),
    ("core.attributesFile", "/dev/null"),
    ("attr.tree", ""),
    ("submodule.recurse", "false"),
    ("diff.submodule", "short"),
    ("status.submoduleSummary", "false"),
    ("transfer.bundleURI", "false"),
    ("core.alternateRefsCommand", ""),
    ("core.protectHFS", "true"),
    ("core.protectNTFS", "true"),
    ("core.editor", "/bin/false"),
    ("core.quotePath", "false"),
    ("log.showSignature", "false"),
];

/// Hardened overrides for callers that intentionally read `core.hooksPath` (22 keys).
///
/// Identical to [`HARDENED_STATIC`] except `core.hooksPath` is left unset so
/// `git config --path --get core.hooksPath` can report the configured value.
pub const HOOKS_READ_OVERRIDES: [(&str, &str); 22] = [
    ("core.fsmonitor", "false"),
    ("safe.bareRepository", "explicit"),
    ("core.pager", "cat"),
    ("protocol.allow", "never"),
    ("protocol.file.allow", "never"),
    ("protocol.ext.allow", "never"),
    ("diff.external", ""),
    ("credential.helper", ""),
    ("gpg.program", "/bin/false"),
    ("core.sshCommand", "/bin/false"),
    ("core.attributesFile", "/dev/null"),
    ("attr.tree", ""),
    ("submodule.recurse", "false"),
    ("diff.submodule", "short"),
    ("status.submoduleSummary", "false"),
    ("transfer.bundleURI", "false"),
    ("core.alternateRefsCommand", ""),
    ("core.protectHFS", "true"),
    ("core.protectNTFS", "true"),
    ("core.editor", "/bin/false"),
    ("core.quotePath", "false"),
    ("log.showSignature", "false"),
];

/// Environment variables that redirect git to another repository, work tree,
/// index, config source, or external helper program (20 variables).
pub const REDIRECT_ENV: [&str; 20] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_EXEC_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_TEXTCONV",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_SUPER_PREFIX",
];

/// Environment variables explicitly set on every hardened git invocation.
pub const HARDENED_ENV: [(&str, &str); 8] = [
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_ATTR_NOSYSTEM", "1"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_NO_LAZY_FETCH", "1"),
    ("GIT_LFS_SKIP_SMUDGE", "1"),
    ("GIT_TEMPLATE_DIR", ""),
    ("GIT_ASKPASS", "/bin/false"),
];

/// Options controlling how [`crate::hardened_command`] configures a git process.
#[derive(Clone, Debug)]
pub struct HardeningOptions {
    /// When `true` (default), includes `core.hooksPath=/dev/null`.
    /// Set to `false` only when reading `core.hooksPath` itself.
    pub suppress_hooks_path: bool,
    /// When `true`, preserves inherited `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*`
    /// pairs and appends hardened overrides after the inherited `GIT_CONFIG_COUNT`.
    /// When `false` (default), strips inherited `GIT_CONFIG_KEY_*` / `VALUE_*`
    /// and writes overrides starting at index `0`.
    pub inherit_config_env: bool,
    /// When `true`, omits `GIT_CONFIG_GLOBAL=/dev/null` so global user config
    /// (`HOME`/`XDG_CONFIG_HOME`) remains readable (still sets `GIT_CONFIG_NOSYSTEM=1`).
    pub keep_global_config: bool,
    /// When `true` (default), inspects `.git/config`, `config.worktree`, safe
    /// includes, and `.gitmodules` via `toshi-dirfd` and appends dynamic overrides,
    /// failing closed if any layout or include is rejected.
    pub inspect_repo_config: bool,
    /// When `true` (default), passes `--no-replace-objects` before the subcommand.
    pub no_replace_objects: bool,
    /// Additional caller-supplied `(key, value)` overrides appended after static
    /// and dynamic overrides.
    pub extra_overrides: Vec<(String, String)>,
}

impl Default for HardeningOptions {
    fn default() -> Self {
        Self {
            suppress_hooks_path: true,
            inherit_config_env: false,
            keep_global_config: false,
            inspect_repo_config: true,
            no_replace_objects: true,
            extra_overrides: Vec::new(),
        }
    }
}

impl HardeningOptions {
    /// Preset for callers that need to read `core.hooksPath` while keeping all
    /// other hardening overrides active.
    pub fn hooks_read() -> Self {
        Self {
            suppress_hooks_path: false,
            inherit_config_env: true,
            keep_global_config: true,
            inspect_repo_config: false,
            no_replace_objects: true,
            extra_overrides: Vec::new(),
        }
    }

    /// Return the static override list matching `self.suppress_hooks_path`.
    pub fn static_pairs(&self) -> Vec<(String, String)> {
        static_overrides(self.suppress_hooks_path)
    }
}

/// Return [`HARDENED_STATIC`] when `suppress_hooks_path` is `true`, or
/// [`HOOKS_READ_OVERRIDES`] when `false`.
pub fn static_overrides(suppress_hooks_path: bool) -> Vec<(String, String)> {
    let slice: &[(&str, &str)] = if suppress_hooks_path {
        &HARDENED_STATIC
    } else {
        &HOOKS_READ_OVERRIDES
    };
    slice
        .iter()
        .map(|&(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// Append `extra` pairs onto `base`, skipping exact duplicate `(key, value)` entries.
pub fn merge_overrides(
    base: &[(String, String)],
    extra: &[(String, String)],
) -> Vec<(String, String)> {
    let mut out = base.to_vec();
    for pair in extra {
        if !out.iter().any(|(k, v)| k == &pair.0 && v == &pair.1) {
            out.push(pair.clone());
        }
    }
    out
}

/// Verify every key in [`REQUIRED`] is present in `pairs`.
pub fn require_keys(pairs: &[(String, String)]) -> Result<(), String> {
    for &required in &REQUIRED {
        if !pairs
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(required))
        {
            return Err(format!("missing required git override: {required}"));
        }
    }
    Ok(())
}

/// Parse newline-separated `key=value` override definitions, rejecting control
/// characters in keys and enforcing [`REQUIRED`].
///
/// Blank lines and lines starting with `#` are ignored.
pub fn parse_overrides(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut pairs = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!(
                "invalid git override on line {}: expected key=value",
                idx + 1
            ));
        };
        let key = key.trim();
        validate_override_key(key)?;
        if value.contains('\0') {
            return Err(format!(
                "invalid git override value on line {}: contains NUL",
                idx + 1
            ));
        }
        pairs.push((key.to_owned(), value.to_owned()));
    }
    require_keys(&pairs)?;
    Ok(pairs)
}

pub(crate) fn validate_override_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.contains(['\0', '\n', '\r', '=']) {
        return Err(format!("invalid git config key: {key:?}"));
    }
    Ok(())
}

/// Format `pairs` as `-c key=value` arguments to place ahead of the git subcommand.
///
/// Passing `-c` covers git versions older than 2.31 (which ignore `GIT_CONFIG_COUNT`)
/// and outranks inherited `GIT_CONFIG_PARAMETERS`.
pub fn config_args(pairs: &[(String, String)]) -> Vec<String> {
    pairs
        .iter()
        .flat_map(|(k, v)| ["-c".to_owned(), format!("{k}={v}")])
        .collect()
}

/// Build `GIT_CONFIG_KEY_<n>`, `GIT_CONFIG_VALUE_<n>`, and `GIT_CONFIG_COUNT`
/// entries appending `pairs` after an optional inherited `GIT_CONFIG_COUNT`.
///
/// An unparseable inherited count is ignored (treated as `0`).
pub fn config_env(
    inherited_count: Option<&OsStr>,
    pairs: &[(String, String)],
) -> Result<Vec<(String, String)>, String> {
    let start = inherited_count
        .and_then(OsStr::to_str)
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut env = Vec::with_capacity(pairs.len() * 2 + 1);
    for (offset, (key, value)) in pairs.iter().enumerate() {
        validate_override_key(key)?;
        if value.contains('\0') {
            return Err(format!("git config value for {key:?} contains NUL"));
        }
        let idx = start
            .checked_add(offset)
            .ok_or_else(|| "GIT_CONFIG_COUNT overflow".to_owned())?;
        env.push((format!("GIT_CONFIG_KEY_{idx}"), key.clone()));
        env.push((format!("GIT_CONFIG_VALUE_{idx}"), value.clone()));
    }
    let total = start
        .checked_add(pairs.len())
        .ok_or_else(|| "GIT_CONFIG_COUNT overflow".to_owned())?;
    env.push(("GIT_CONFIG_COUNT".to_owned(), total.to_string()));
    Ok(env)
}

/// Write `pairs` onto `cmd` starting at `GIT_CONFIG_KEY_<index>` and update
/// `GIT_CONFIG_COUNT`. Returns the new total count.
pub fn set_config_pairs<K, V>(
    cmd: &mut Command,
    mut index: usize,
    pairs: impl IntoIterator<Item = (K, V)>,
) -> Result<usize, String>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    for (key, value) in pairs {
        let key = key.as_ref();
        let value = value.as_ref();
        validate_override_key(key)?;
        if value.contains('\0') {
            return Err(format!("git config value for {key:?} contains NUL"));
        }
        cmd.env(format!("GIT_CONFIG_KEY_{index}"), key);
        cmd.env(format!("GIT_CONFIG_VALUE_{index}"), value);
        index = index
            .checked_add(1)
            .ok_or_else(|| "GIT_CONFIG_COUNT overflow".to_owned())?;
    }
    cmd.env("GIT_CONFIG_COUNT", index.to_string());
    Ok(index)
}

/// Remove inherited `GIT_CONFIG_KEY_*` and `GIT_CONFIG_VALUE_*` variables from
/// `cmd` and install `pairs` starting at index `0`.
pub fn reset_git_config(
    cmd: &mut Command,
    inherited_keys: impl Iterator<Item = OsString>,
    pairs: &[(String, String)],
) -> Result<usize, String> {
    for key in inherited_keys {
        let bytes = key.as_encoded_bytes();
        if bytes.starts_with(b"GIT_CONFIG_KEY_") || bytes.starts_with(b"GIT_CONFIG_VALUE_") {
            cmd.env_remove(key);
        }
    }
    cmd.env_remove("GIT_CONFIG_COUNT");
    set_config_pairs(cmd, 0, pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
}

/// Remove all [`REDIRECT_ENV`] variables from `cmd`.
pub fn strip_redirect_env(cmd: &mut Command) {
    for name in REDIRECT_ENV {
        cmd.env_remove(name);
    }
}

/// Apply [`HARDENED_ENV`] to `cmd`. When `keep_global_config` is `true`,
/// `GIT_CONFIG_GLOBAL=/dev/null` is skipped so user-level global config remains
/// visible (while system config stays disabled).
pub fn apply_hardened_env(cmd: &mut Command, keep_global_config: bool) {
    for (name, value) in HARDENED_ENV {
        if keep_global_config && name == "GIT_CONFIG_GLOBAL" {
            continue;
        }
        cmd.env(name, value);
    }
}

/// Resolve an executable `git` binary from `path`, accepting strictly absolute,
/// non-world-writable (or sticky-bit-protected) directory entries.
///
/// Relative entries (such as `.` or empty segments) and untrusted world-writable
/// directories without the sticky bit are skipped to prevent PATH hijacking.
pub fn resolve_git_in_path(path: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path?)
        .filter(|dir| is_trusted_path_dir(dir))
        .map(|dir| dir.join("git"))
        .find(|candidate| {
            !candidate.as_os_str().as_encoded_bytes().contains(&0)
                && candidate
                    .metadata()
                    .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

fn is_trusted_path_dir(dir: &Path) -> bool {
    if !dir.is_absolute() || dir.as_os_str().as_encoded_bytes().contains(&0) {
        return false;
    }
    let Ok(meta) = dir.metadata() else {
        return false;
    };
    if !meta.is_dir() {
        return false;
    }
    let mode = meta.permissions().mode();
    // Reject world-writable directories that lack the sticky bit.
    (mode & 0o002) == 0 || (mode & 0o1000) != 0
}
