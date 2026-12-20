# toshi-safe-git

Hardened `git` subprocess execution, environment hygiene, and symlink-safe
`.git/config`, `.gitmodules`, and `HEAD` inspection for untrusted repositories.

Zero `serde`, zero `tokio`, zero runtime framework dependencies. File and
directory descriptor operations are delegated to
[`toshi-dirfd`](https://github.com/toshicloud/dirfd).

## Threat Model

Invoking `git` inside an untrusted checkout can execute attacker-controlled code
even for nominally read-only subcommands such as `status`, `diff`, `log`, or
`config`:

- **Repository config hooks & helpers:** `core.fsmonitor`, `core.hooksPath`,
  `core.sshCommand`, `core.editor`, `core.pager`, `diff.external`,
  `gpg.program`, `credential.helper`, `core.alternateRefsCommand`, and
  `attr.tree` / `core.attributesFile`.
- **Nested bare repository discovery (CVE-2026-45033):** `safe.bareRepository=explicit`
  prevents `git` from discovering a bare repository nested inside a working tree
  and honoring its config.
- **Protocol & bundle execution:** `protocol.allow=never`,
  `protocol.file.allow=never`, `protocol.ext.allow=never`, and
  `transfer.bundleURI=false`.
- **Dynamic config drivers & includes:** `[filter "<drv>"]` (`clean`, `smudge`,
  `process`, `required`), `[submodule "<name>"]` (`update=none`),
  `[diff "<drv>"]` (`command`, `textconv`), and `[merge "<drv>"]` (`driver`),
  discovered read-only before spawning `git` without trusting symlinks or
  escaping repository boundaries.
- **Environment redirection & PATH hijacking:** Strips 20 `GIT_*` redirect
  variables (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_INDEX_FILE`,
  `GIT_CONFIG`, `GIT_CONFIG_PARAMETERS`, `GIT_EXEC_PATH`, `GIT_SSH`,
  `GIT_SSH_COMMAND`, `GIT_PROXY_COMMAND`, `GIT_EXTERNAL_DIFF`, `GIT_TEXTCONV`,
  `GIT_PAGER`, `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_SUPER_PREFIX`, etc.),
  resets or safely appends `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` /
  `GIT_CONFIG_COUNT`, and resolves `git` exclusively from absolute, non-world-writable
  (or sticky) `PATH` entries.
- **Runaway child processes:** Spawns in a dedicated process group
  (`process_group(0)`), enforces bounded stdout/stderr caps and wall-clock
  timeouts with `killpg(..., SIGKILL)`, and supports cooperative cancellation.
- **Symlink & TOCTOU metadata races:** All `.git`, `commondir`, `config`,
  `config.worktree`, includes, `.gitmodules`, and `HEAD`/ref reads use
  `O_NOFOLLOW` descriptor opens via `toshi-dirfd` and fail closed on symlinks,
  FIFOs, oversized files, or out-of-boundary escapes.

## Key Modules

- **`overrides`**: `HARDENED_STATIC` (23 static overrides),
  `HOOKS_READ_OVERRIDES` (22 overrides leaving `core.hooksPath` readable),
  `REQUIRED`, `REDIRECT_ENV` (20 stripped vars), `HARDENED_ENV` (8 vars),
  `HardeningOptions`, `parse_overrides`, `config_args`, `config_env`,
  `set_config_pairs`, `reset_git_config`, and `resolve_git_in_path`.
- **`runner`**: `hardened_command`, `run_git_bounded_raw`, `run_git_bounded`,
  `disabled_filter_overrides`, `RunLimits`, `BoundedOutput`, and `SafeGitError`.
- **`config`**: Pure-Rust `O_NOFOLLOW` `.git/config` and `.gitmodules`
  inspection (`discover_repo_layout`, `parse_gitdir_pointer`, `inspect_dir`,
  `inspect_layout`, `check_gitmodules`, `parse_config_text`, `DiscoveredConfig`).
- **`head`**: Pure-Rust `O_NOFOLLOW` `read_head(root)` resolving direct,
  symbolic (up to 8 hops), loose, and `packed-refs` object IDs.

## Example

```no_run
use std::path::Path;
use toshi_safe_git::{
    HardeningOptions, RunLimits, hardened_command, resolve_git_in_path, run_git_bounded,
};

let git = resolve_git_in_path(std::env::var_os("PATH").as_deref())
    .expect("trusted git binary on PATH");
let repo = Path::new("/path/to/repo");
let cmd = hardened_command(&git, repo, ["status", "--short"], &HardeningOptions::default())?;
let out = run_git_bounded(cmd, &RunLimits::default(), &|| false)?;
println!("{}", String::from_utf8_lossy(&out.stdout));
# Ok::<(), toshi_safe_git::SafeGitError>(())
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.