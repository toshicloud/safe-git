use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use toshi_safe_git::{
    DiscoveredConfig, HARDENED_ENV, HARDENED_STATIC, HOOKS_READ_OVERRIDES, HardeningOptions,
    REDIRECT_ENV, REQUIRED, RunLimits, SafeGitError, check_gitmodules, config_args, config_env,
    disabled_filter_overrides, discover_repo_layout, hardened_command, inspect_dir, inspect_layout,
    is_valid_oid, parse_config_text, parse_gitdir_pointer, parse_overrides, read_head,
    require_keys, resolve_git_in_path, run_git_bounded, run_git_bounded_raw, static_overrides,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("toshi-safe-git-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn system_git() -> PathBuf {
    resolve_git_in_path(std::env::var_os("PATH").as_deref())
        .expect("git must be installed in a trusted PATH directory")
}

fn write_exec(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, body).expect("write script");
    let mut perms = fs::metadata(path).expect("stat script").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod script");
}

fn init_repo(dir: &Path) {
    let git = system_git();
    let status = Command::new(&git)
        .args(["init", "-q", "-b", "main"])
        .current_dir(dir)
        .status()
        .expect("git init");
    assert!(status.success(), "git init failed");
    fs::write(dir.join("hello.txt"), "hello world\n").expect("write hello.txt");
    let status = Command::new(&git)
        .args(["add", "hello.txt"])
        .current_dir(dir)
        .status()
        .expect("git add");
    assert!(status.success());
    let status = Command::new(&git)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "init",
        ])
        .current_dir(dir)
        .status()
        .expect("git commit");
    assert!(status.success(), "git commit failed");
}

fn mkfifo(path: &Path) {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("cstr");
    #[allow(unsafe_code)]
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
}

#[test]
fn static_override_and_env_tables_are_complete_and_consistent() {
    assert_eq!(HARDENED_STATIC.len(), 23);
    assert_eq!(HOOKS_READ_OVERRIDES.len(), 22);
    assert_eq!(REDIRECT_ENV.len(), 20);
    assert_eq!(HARDENED_ENV.len(), 8);

    let full_keys: BTreeSet<&str> = HARDENED_STATIC.iter().map(|&(k, _)| k).collect();
    assert_eq!(full_keys.len(), HARDENED_STATIC.len(), "no duplicate keys");
    let hooks_keys: BTreeSet<&str> = HOOKS_READ_OVERRIDES.iter().map(|&(k, _)| k).collect();
    assert_eq!(hooks_keys.len(), HOOKS_READ_OVERRIDES.len());
    assert!(!hooks_keys.contains("core.hooksPath"));
    for &key in &full_keys {
        if key != "core.hooksPath" {
            assert!(
                hooks_keys.contains(key),
                "HOOKS_READ_OVERRIDES missing {key}"
            );
        }
    }
    assert!(require_keys(&static_overrides(true)).is_ok());
    assert!(require_keys(&static_overrides(false)).is_err());
    for req in REQUIRED {
        assert!(full_keys.contains(req));
    }

    let safe_bare = HARDENED_STATIC
        .iter()
        .find(|&&(k, _)| k == "safe.bareRepository")
        .map(|&(_, v)| v);
    assert_eq!(safe_bare, Some("explicit"));
    for key in ["gpg.program", "core.sshCommand", "core.editor"] {
        let val = HARDENED_STATIC
            .iter()
            .find(|&&(k, _)| k == key)
            .map(|&(_, v)| v);
        assert_eq!(val, Some("/bin/false"), "{key} should use /bin/false");
    }
}

#[test]
fn parse_overrides_and_config_env_validate_and_append() {
    let parsed = parse_overrides(
        "# comment\n\ncore.hooksPath=/dev/null\ncore.fsmonitor=false\ndiff.external=\n",
    )
    .expect("valid overrides");
    assert_eq!(parsed.len(), 3);
    assert!(parse_overrides("core.fsmonitor=false\n").is_err());
    assert!(parse_overrides("not_a_pair\n").is_err());

    let args = config_args(&parsed);
    assert_eq!(
        args,
        vec![
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "diff.external=",
        ]
    );

    let inherited = OsString::from("2");
    let env = config_env(Some(inherited.as_os_str()), &parsed).expect("append env");
    assert_eq!(
        env[0],
        ("GIT_CONFIG_KEY_2".to_owned(), "core.hooksPath".to_owned())
    );
    assert_eq!(
        env[1],
        ("GIT_CONFIG_VALUE_2".to_owned(), "/dev/null".to_owned())
    );
    assert_eq!(env[6], ("GIT_CONFIG_COUNT".to_owned(), "5".to_owned()));

    let bad_inherited = OsString::from("notanumber");
    let env = config_env(Some(bad_inherited.as_os_str()), &parsed).expect("reset on bad count");
    assert_eq!(env[0].0, "GIT_CONFIG_KEY_0");
    assert_eq!(env[6], ("GIT_CONFIG_COUNT".to_owned(), "3".to_owned()));

    let bad_key = vec![("bad\nkey".to_owned(), "v".to_owned())];
    assert!(config_env(None, &bad_key).is_err());
    let bad_val = vec![("core.fsmonitor".to_owned(), "a\0b".to_owned())];
    assert!(config_env(None, &bad_val).is_err());
}

#[test]
fn resolve_git_in_path_rejects_relative_and_world_writable_dirs() {
    let tmp = TempDir::new("path");
    let rel_dir = tmp.path().join("rel");
    let world_dir = tmp.path().join("world");
    let safe_dir = tmp.path().join("safe");
    write_exec(&rel_dir.join("git"), "#!/bin/sh\necho trojan-rel\n");
    write_exec(&world_dir.join("git"), "#!/bin/sh\necho trojan-world\n");
    fs::set_permissions(&world_dir, fs::Permissions::from_mode(0o777)).expect("chmod 0777");
    write_exec(&safe_dir.join("git"), "#!/bin/sh\necho safe\n");

    let path_val = std::env::join_paths([
        Path::new("."),
        Path::new(""),
        Path::new("relative/bin"),
        world_dir.as_path(),
        safe_dir.as_path(),
    ])
    .expect("join PATH");
    assert_eq!(
        resolve_git_in_path(Some(path_val.as_os_str())),
        Some(safe_dir.join("git"))
    );

    let only_bad = std::env::join_paths([Path::new("."), world_dir.as_path()]).expect("join");
    assert_eq!(resolve_git_in_path(Some(only_bad.as_os_str())), None);
}

#[test]
fn malicious_repo_config_never_executes_under_run_git_bounded() {
    let tmp = TempDir::new("malicious");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo);

    let marker = tmp.path().join("pwned");
    let evil = tmp.path().join("evil.sh");
    write_exec(
        &evil,
        &format!("#!/bin/sh\necho pwned >> '{}'\nexit 0\n", marker.display()),
    );
    let git = system_git();

    // Configure every common code-execution vector in .git/config and .gitattributes.
    fs::write(repo.join(".gitattributes"), "*.txt filter=evil diff=evil\n").unwrap();
    fs::write(repo.join("hello.txt"), "modified line\n").unwrap();
    let malicious_cfg = format!(
        "[core]\n\
         \tfsmonitor = {evil}\n\
         \thooksPath = {hooks}\n\
         \tsshCommand = {evil}\n\
         \tpager = {evil}\n\
         \teditor = {evil}\n\
         [diff]\n\
         \texternal = {evil}\n\
         [diff \"evil\"]\n\
         \tcommand = {evil}\n\
         \ttextconv = {evil}\n\
         [filter \"evil\"]\n\
         \tclean = {evil}\n\
         \tsmudge = {evil}\n\
         \tprocess = {evil}\n\
         \trequired = true\n\
         [merge \"evil\"]\n\
         \tdriver = {evil}\n\
         [gpg]\n\
         \tprogram = {evil}\n",
        evil = evil.display(),
        hooks = tmp.path().join("hooks").display(),
    );
    fs::OpenOptions::new()
        .append(true)
        .open(repo.join(".git/config"))
        .and_then(|mut f| std::io::Write::write_all(&mut f, malicious_cfg.as_bytes()))
        .expect("append malicious config");

    // Verify disabled_filter_overrides enumerates filter.evil.* without executing evil.sh.
    let filters = disabled_filter_overrides(&git, &repo, Duration::from_secs(5))
        .expect("disabled_filter_overrides");
    assert!(
        filters
            .iter()
            .any(|(k, v)| k == "filter.evil.clean" && v.is_empty()),
        "expected filter.evil.clean override, got {filters:?}"
    );
    assert!(
        filters
            .iter()
            .any(|(k, v)| k == "filter.evil.smudge" && v.is_empty()),
        "expected filter.evil.smudge override"
    );
    assert!(
        filters
            .iter()
            .any(|(k, v)| k == "filter.evil.process" && v.is_empty()),
        "expected filter.evil.process override"
    );
    assert!(
        filters
            .iter()
            .any(|(k, v)| k == "filter.evil.required" && v == "false"),
        "expected filter.evil.required=false override"
    );

    let opts = HardeningOptions::default();
    let limits = RunLimits::default();
    for args in [
        vec!["status", "--short"],
        vec!["diff", "--no-ext-diff", "--no-textconv"],
        vec!["log", "-n", "1", "--show-signature"],
        vec!["show", "HEAD:hello.txt"],
    ] {
        let cmd = hardened_command(&git, &repo, &args, &opts).expect("build cmd");
        let _out = run_git_bounded(cmd, &limits, &|| false).expect("run git");
    }
    assert!(
        !marker.exists(),
        "malicious config executed! marker file created"
    );
}

#[test]
fn hooks_read_mode_reads_hooks_path_while_blocking_fsmonitor() {
    let tmp = TempDir::new("hooks-read");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo);
    let marker = tmp.path().join("pwned");
    let evil = tmp.path().join("evil.sh");
    write_exec(
        &evil,
        &format!("#!/bin/sh\necho x > '{}'\n", marker.display()),
    );
    let custom_hooks = repo.join(".custom-hooks");
    fs::create_dir_all(&custom_hooks).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(repo.join(".git/config"))
        .and_then(|mut f| {
            std::io::Write::write_all(
                &mut f,
                format!(
                    "[core]\n\thooksPath = .custom-hooks\n\tfsmonitor = {}\n",
                    evil.display()
                )
                .as_bytes(),
            )
        })
        .unwrap();

    let git = system_git();
    let cmd = hardened_command(
        &git,
        &repo,
        ["config", "--path", "--get", "core.hooksPath"],
        &HardeningOptions::hooks_read(),
    )
    .expect("build hooks_read cmd");
    let out = run_git_bounded(cmd, &RunLimits::default(), &|| false).expect("run hooks_read");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), ".custom-hooks");
    assert!(
        !marker.exists(),
        "fsmonitor must not execute in hooks_read mode"
    );
}

#[test]
fn timeout_kills_entire_process_group_and_stdout_cap_truncates() {
    let tmp = TempDir::new("limits");
    let marker = tmp.path().join("grandchild-survived");

    // Timeout kills child AND grandchild in its process group.
    let sleeper = tmp.path().join("sleeper.sh");
    write_exec(
        &sleeper,
        &format!(
            "#!/bin/sh\n(sleep 0.5 && echo survived > '{}') &\nwait\n",
            marker.display()
        ),
    );
    let mut cmd = Command::new(&sleeper);
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let limits = RunLimits {
        timeout: Duration::from_millis(120),
        max_stdout_bytes: 1024,
        max_stderr_bytes: 1024,
    };
    let start = Instant::now();
    let err = run_git_bounded_raw(cmd, &limits, &|| false).expect_err("must time out");
    assert!(matches!(err, SafeGitError::Timeout), "got {err:?}");
    assert!(start.elapsed() < Duration::from_secs(2));
    thread::sleep(Duration::from_millis(650));
    assert!(!marker.exists(), "grandchild survived killpg");

    // Cancellation stops promptly.
    let cancelled = Arc::new(AtomicBool::new(false));
    let c2 = Arc::clone(&cancelled);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        c2.store(true, Ordering::Release);
    });
    let mut cmd = Command::new("/bin/sh");
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    cmd.args(["-c", "sleep 5"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let err = run_git_bounded_raw(
        cmd,
        &RunLimits {
            timeout: Duration::from_secs(5),
            ..RunLimits::default()
        },
        &|| cancelled.load(Ordering::Acquire),
    )
    .expect_err("must cancel");
    assert!(matches!(err, SafeGitError::Cancelled), "got {err:?}");

    // Stdout cap stops runaway output cleanly.
    let mut cmd = Command::new("/bin/sh");
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    cmd.args(["-c", "while true; do printf '0123456789abcdef'; done"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let out = run_git_bounded_raw(
        cmd,
        &RunLimits {
            timeout: Duration::from_secs(5),
            max_stdout_bytes: 256,
            max_stderr_bytes: 256,
        },
        &|| false,
    )
    .expect("stdout cap should return Ok(truncated)");
    assert!(out.truncated);
    assert!(out.status.is_none());
    assert_eq!(out.stdout.len(), 256);
}

#[test]
fn config_parser_and_pinned_inspection_fail_closed() {
    let mut discovered = DiscoveredConfig::default();
    let cfg = r#"
        [filter "lfs"]
            clean = git-lfs clean
        [submodule "vendor/sub"]
            url = https://example.invalid/sub
        [diff.binary]
            textconv = cat
        [merge "custom"]
            driver = sh %O %A %B
        [include]
            path = extra.conf
        [includeIf "gitdir:work/"]
            path = "if.conf" # trailing comment
        [core]
            autocrlf = \
            input
    "#;
    let includes = parse_config_text(cfg, &mut discovered);
    assert!(discovered.filters.contains("lfs"));
    assert!(discovered.submodules.contains("vendor/sub"));
    assert!(discovered.diffs.contains("binary"));
    assert!(discovered.merges.contains("custom"));
    assert_eq!(includes, vec!["extra.conf", "if.conf"]);

    let tmp = TempDir::new("config-pinned");
    let repo = tmp.path().join("repo");
    let git_dir = repo.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    let outside = tmp.path().join("outside.conf");
    fs::write(&outside, "[filter \"out\"]\n\tclean = echo\n").unwrap();

    // Include cycle terminates without error; symlink escape is rejected.
    fs::write(git_dir.join("a.conf"), "[include]\n\tpath = b.conf\n").unwrap();
    fs::write(git_dir.join("b.conf"), "[include]\n\tpath = a.conf\n").unwrap();
    symlink(&outside, git_dir.join("evil-link.conf")).unwrap();
    fs::write(
        git_dir.join("config"),
        "[include]\n\tpath = a.conf\n[include]\n\tpath = evil-link.conf\n[include]\n\tpath = ../../outside.conf\n",
    )
    .unwrap();
    let res = inspect_dir(&repo);
    assert!(
        res.rejected_includes.len() >= 2,
        "expected symlink + escape rejections, got {:?}",
        res.rejected_includes
    );
    assert!(!res.filters.contains("out"));

    // hardened_command must fail closed on rejected includes.
    let err = hardened_command(
        &system_git(),
        &repo,
        ["status"],
        &HardeningOptions::default(),
    )
    .expect_err("must reject unsafe include");
    assert!(
        matches!(err, SafeGitError::ConfigRejected(_)),
        "got {err:?}"
    );

    // Non-regular FIFO config fails closed.
    let fifo_repo = tmp.path().join("fifo-repo");
    let fifo_git = fifo_repo.join(".git");
    fs::create_dir_all(&fifo_git).unwrap();
    mkfifo(&fifo_git.join("config"));
    let res = inspect_layout(&fifo_repo, &fifo_git, &fifo_git);
    assert!(!res.rejected_includes.is_empty());

    // Oversized config fails closed.
    let big_repo = tmp.path().join("big-repo");
    let big_git = big_repo.join(".git");
    fs::create_dir_all(&big_git).unwrap();
    fs::write(big_git.join("config"), vec![b'#'; 1024 * 1024 + 10]).unwrap();
    let res = inspect_layout(&big_repo, &big_git, &big_git);
    assert!(!res.rejected_includes.is_empty());
}

#[test]
fn gitmodules_and_gitdir_pointer_checks() {
    assert_eq!(
        parse_gitdir_pointer("gitdir: ../.git/worktrees/wt1\n"),
        Some("../.git/worktrees/wt1".to_owned())
    );
    assert_eq!(parse_gitdir_pointer("gitdir: bad\r\n"), None);
    assert_eq!(parse_gitdir_pointer("gitdir:   \n"), None);
    assert_eq!(parse_gitdir_pointer("gitdir: a\x07b\n"), None);

    let tmp = TempDir::new("gitmodules");
    let clean = tmp.path().join("clean");
    fs::create_dir_all(&clean).unwrap();
    fs::write(
        clean.join(".gitmodules"),
        "[submodule \"s\"]\n\tpath = sub\n\turl = https://example.invalid/s\n",
    )
    .unwrap();
    assert!(check_gitmodules(&clean).is_ok());

    let cr_bad = tmp.path().join("cr-bad");
    fs::create_dir_all(&cr_bad).unwrap();
    fs::write(
        cr_bad.join(".gitmodules"),
        "[submodule \"s\"]\n\tpath = \"sub\\r\"\n",
    )
    .unwrap();
    assert!(check_gitmodules(&cr_bad).is_err());

    let symlink_dir = tmp.path().join("symlink-gm");
    fs::create_dir_all(&symlink_dir).unwrap();
    symlink(clean.join(".gitmodules"), symlink_dir.join(".gitmodules")).unwrap();
    assert!(check_gitmodules(&symlink_dir).is_err());

    // Symlinked .git and symlinked gitdir/commondir targets are refused.
    let real_git = tmp.path().join("real-git");
    fs::create_dir_all(&real_git).unwrap();
    let sym_repo = tmp.path().join("sym-repo");
    fs::create_dir_all(&sym_repo).unwrap();
    symlink(&real_git, sym_repo.join(".git")).unwrap();
    assert!(discover_repo_layout(&sym_repo).is_none());
    assert!(!inspect_dir(&sym_repo).rejected_includes.is_empty());

    // symlink/../real_git must be refused with ELOOP before resolving ..
    let sneaky_repo = tmp.path().join("sneaky-repo");
    fs::create_dir_all(&sneaky_repo).unwrap();
    let link_dir = tmp.path().join("link-dir");
    symlink(&real_git, &link_dir).unwrap();
    fs::write(
        sneaky_repo.join(".git"),
        "gitdir: ../link-dir/../real-git\n",
    )
    .unwrap();
    assert!(discover_repo_layout(&sneaky_repo).is_none());
    assert!(!inspect_dir(&sneaky_repo).rejected_includes.is_empty());

    // Concurrent symlink swap never reads outside content.
    let swap_repo = tmp.path().join("swap-repo");
    let swap_git = swap_repo.join(".git");
    fs::create_dir_all(&swap_git).unwrap();
    let real_cfg = swap_git.join("real.conf");
    let secret_cfg = tmp.path().join("secret.conf");
    fs::write(&real_cfg, "[filter \"ok\"]\n\tclean = cat\n").unwrap();
    fs::write(&secret_cfg, "[filter \"leaked\"]\n\tclean = cat\n").unwrap();
    let target = swap_git.join("config");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_swap = Arc::clone(&stop);
    let target_swap = target.clone();
    let swapper = thread::spawn(move || {
        let mut use_link = false;
        while !stop_swap.load(Ordering::Acquire) {
            let _ = fs::remove_file(&target_swap);
            if use_link {
                let _ = symlink(&secret_cfg, &target_swap);
            } else {
                let _ = fs::copy(&real_cfg, &target_swap);
            }
            use_link = !use_link;
        }
    });
    for _ in 0..200 {
        let res = inspect_layout(&swap_repo, &swap_git, &swap_git);
        assert!(
            !res.filters.contains("leaked"),
            "symlink swap leaked external filter config!"
        );
    }
    stop.store(true, Ordering::Release);
    swapper.join().unwrap();
}

#[test]
fn read_head_resolves_detached_loose_packed_and_worktree_and_refuses_symlinks() {
    let oid = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(is_valid_oid(oid.as_bytes()).as_deref(), Some(oid));
    assert_eq!(is_valid_oid(b"short"), None);

    let tmp = TempDir::new("head");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo);
    let head_from_git = {
        let out = Command::new(system_git())
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    assert_eq!(read_head(&repo).as_deref(), Some(head_from_git.as_str()));

    // Linked worktree sharing commondir.
    let wt = tmp.path().join("wt");
    let status = Command::new(system_git())
        .args([
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            wt.to_str().unwrap(),
        ])
        .current_dir(&repo)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(read_head(&wt).as_deref(), Some(head_from_git.as_str()));

    // Detached OID.
    let detached = tmp.path().join("detached");
    fs::create_dir_all(detached.join(".git")).unwrap();
    fs::write(detached.join(".git/HEAD"), format!("{oid}\n")).unwrap();
    assert_eq!(read_head(&detached).as_deref(), Some(oid));

    // Packed-refs resolution.
    let packed = tmp.path().join("packed");
    fs::create_dir_all(packed.join(".git")).unwrap();
    fs::write(packed.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        packed.join(".git/packed-refs"),
        format!("# pack-refs with: peeled\n{oid} refs/heads/main\n"),
    )
    .unwrap();
    assert_eq!(read_head(&packed).as_deref(), Some(oid));

    // Traversal symref refused.
    let bad_sym = tmp.path().join("bad-sym");
    fs::create_dir_all(bad_sym.join(".git")).unwrap();
    fs::write(bad_sym.join(".git/HEAD"), "ref: refs/../../etc/passwd\n").unwrap();
    assert_eq!(read_head(&bad_sym), None);

    // Symlinked HEAD refused.
    let sym_head = tmp.path().join("sym-head");
    fs::create_dir_all(sym_head.join(".git")).unwrap();
    symlink(detached.join(".git/HEAD"), sym_head.join(".git/HEAD")).unwrap();
    assert_eq!(read_head(&sym_head), None);
}
