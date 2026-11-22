//! Manual git sync (ADR-0002, spec stories 31–35): thin wrappers around
//! the user's own git binary, executed in the data directory. viper
//! implements NO git logic beyond running the exact commands behind the
//! extension buttons — no auto-commit/pull/push, no merge handling, no
//! conflict detection. Raw exit code + stdout/stderr are returned
//! verbatim; divergence, conflicts, and rejected pushes are the user's
//! to resolve.
//!
//! Git is entirely optional (spec story 31): every function here is only
//! reached through an explicit `git-*` request; the vault never touches
//! git on its own.

use std::ffi::{OsStr, OsString};
use std::path::Path;

/// Environment variable overriding the git binary. Test-only knob, same
/// accepted boundary as [`crate::daemon::KDF_PROFILE_ENV`]: anyone able
/// to set the core's environment is already inside the threat model
/// (same-UID, DESIGN.md §13).
pub const GIT_BIN_ENV: &str = "VIPER_GIT_BIN";

/// The git binary to run: [`GIT_BIN_ENV`] if set, else `git` from PATH.
pub fn configured_git_bin() -> OsString {
    std::env::var_os(GIT_BIN_ENV).unwrap_or_else(|| OsString::from("git"))
}

/// The `.gitignore` every viper data-directory repo gets (spec stories
/// 26/43, DESIGN.md §8 安全状态本地化): everything except `vault.json` is
/// per-device security state that must NEVER be committed or synced —
/// the pairing registry, the audit log, both identity key files, the
/// writer flock, write-protocol tmp files, and the local recovery copy
/// (`vault.json.bak` is a per-device fallback for iron rule 1, DESIGN.md
/// §6.2/§6.3; it is a snapshot of local disk state, not sync payload).
pub const GITIGNORE_CONTENT: &str = "\
# viper data directory: only vault.json is synced. Everything below is
# per-device security state (DESIGN.md §8, spec story 43) or local
# write-protocol machinery (DESIGN.md §6.2) — never commit it.
clients.json
audit.log
cli.identity
shim.identity
vault.lock
*.tmp
vault.json.bak
";

/// Materialize the default `.gitignore` when absent. An existing file is
/// never touched: the user owns their repo (ADR-0002 — viper implements
/// no git logic of its own beyond the button commands).
fn ensure_gitignore(dir: &Path) -> std::io::Result<()> {
    let path = dir.join(".gitignore");
    if !path.exists() {
        std::fs::write(path, GITIGNORE_CONTENT)?;
    }
    Ok(())
}

/// Raw result of one (logical) git operation, surfaced verbatim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitOutput {
    /// The command line as shown to the user (display form).
    pub command: String,
    /// Process exit code; -1 when terminated by a signal.
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// `git init -b main` (spec story 32: single main branch, ADR-0002),
/// then the per-device-state `.gitignore` ([`GITIGNORE_CONTENT`]) so the
/// very first commit already excludes the local security files.
pub fn init(bin: &OsStr, dir: &Path) -> std::io::Result<GitOutput> {
    let out = run(bin, dir, &["init", "-b", "main"])?;
    if out.exit_code == 0 {
        ensure_gitignore(dir)?;
    }
    Ok(out)
}

/// `git remote add origin <remote>` (settings-page remote address).
pub fn set_remote(bin: &OsStr, dir: &Path, remote: &str) -> std::io::Result<GitOutput> {
    run(bin, dir, &["remote", "add", "origin", remote])
}

/// Commit the working tree with the user's message: `git add -A` (so
/// new files are included) followed by `git commit -m <message>`. When
/// the add fails, the commit is not attempted. The `.gitignore` is
/// materialized first so repos initialized before it existed (or by
/// hand) never commit per-device security state either.
pub fn commit(bin: &OsStr, dir: &Path, message: &str) -> std::io::Result<GitOutput> {
    ensure_gitignore(dir)?;
    let add = run(bin, dir, &["add", "-A"])?;
    if add.exit_code != 0 {
        return Ok(add);
    }
    let commit = run(bin, dir, &["commit", "-m", message])?;
    Ok(GitOutput {
        command: format!("git add -A && git commit -m {message}"),
        exit_code: commit.exit_code,
        stdout: add.stdout + &commit.stdout,
        stderr: add.stderr + &commit.stderr,
    })
}

/// `git pull` pass-through.
pub fn pull(bin: &OsStr, dir: &Path) -> std::io::Result<GitOutput> {
    run(bin, dir, &["pull"])
}

/// `git push` pass-through.
pub fn push(bin: &OsStr, dir: &Path) -> std::io::Result<GitOutput> {
    run(bin, dir, &["push"])
}

/// `git fetch` pass-through — the ONLY network git operation the core
/// may run without a button press (ADR-0002 修正：manage UI 打开时可执行
/// 一次只读 fetch)。It updates remote-tracking refs only: no working-tree
/// change, no merge, no commit. Still returned verbatim like every other
/// git run.
pub fn fetch(bin: &OsStr, dir: &Path) -> std::io::Result<GitOutput> {
    run(bin, dir, &["fetch"])
}

/// Full git state driving the wui three-button UI (commit / push /
/// pull): everything the color logic needs, computed LOCALLY (porcelain
/// status + rev-list counts — no network).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncStatus {
    /// The data directory is a git repo.
    pub initialized: bool,
    /// `[remote "origin"]` has a url (from the on-disk git config).
    pub remote_configured: bool,
    /// `git status --porcelain` is non-empty: uncommitted changes
    /// (untracked files included, e.g. vault.json before the first
    /// commit).
    pub dirty: bool,
    /// Commits on HEAD not on `origin/main` (push candidates).
    pub ahead: u32,
    /// Commits on `origin/main` not on HEAD (pull candidates).
    pub behind: u32,
}

/// Compute the [`SyncStatus`]. Initialization and the remote are read
/// from the filesystem like [`status`] (works with git uninstalled and
/// without spawning anything when there is no repo — story 31);
/// dirty/ahead/behind need the git binary once a repo exists.
///
/// Counts are taken against `origin/main`, not `@{upstream}`: viper's
/// own buttons run bare `git push` (no `-u`), so an upstream is usually
/// not configured; ADR-0002 mandates the single `main` branch. When the
/// ref does not exist yet (fresh repo, never fetched) the counts are
/// `(0, 0)` — the buttons fall back to their in-sync color.
pub fn sync_status(bin: &OsStr, dir: &Path) -> std::io::Result<SyncStatus> {
    let (initialized, remote) = status(dir);
    if !initialized {
        return Ok(SyncStatus {
            initialized: false,
            remote_configured: false,
            dirty: false,
            ahead: 0,
            behind: 0,
        });
    }
    let porcelain = run(bin, dir, &["status", "--porcelain"])?;
    let dirty = !porcelain.stdout.trim().is_empty();
    let (ahead, behind) = match run(
        bin,
        dir,
        &["rev-list", "--left-right", "--count", "origin/main...HEAD"],
    )? {
        out if out.exit_code == 0 => parse_ahead_behind(&out.stdout),
        _ => (0, 0),
    };
    Ok(SyncStatus {
        initialized: true,
        remote_configured: remote.is_some(),
        dirty,
        ahead,
        behind,
    })
}

/// Parse `git rev-list --left-right --count origin/main...HEAD` output:
/// `"<behind>\t<ahead>"` (left = only on origin/main, right = only on
/// HEAD). Unparseable output is `(0, 0)` — viper never interprets git
/// output beyond this count pair.
fn parse_ahead_behind(stdout: &str) -> (u32, u32) {
    let mut parts = stdout.split_whitespace();
    let behind = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let ahead = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (ahead, behind)
}

/// Git state driving the settings UI grey logic (spec story 33):
/// `(repo_initialized, configured_origin_url)`.
///
/// Deliberately filesystem-based, not a `git` invocation: the status
/// query must work even when git is not installed (story 31 — the vault
/// is fully functional without git), and the popup polls it.
///
/// `.git` is only ever a directory here: ADR-0002 mandates a single
/// main branch with no worktrees, so the worktree-style `.git` pointer
/// file is not a case viper supports.
pub fn status(dir: &Path) -> (bool, Option<String>) {
    let dotgit = dir.join(".git");
    if !dotgit.is_dir() {
        return (false, None);
    }
    (true, read_origin_url(&dotgit.join("config")))
}

/// Extract `url` of `[remote "origin"]` from a git config file.
/// Minimal INI scan — git config files written by `git remote add` are
/// plain; anything weirder simply reports "no remote" (the user can
/// still run git by hand; nothing breaks).
fn read_origin_url(config: &Path) -> Option<String> {
    let text = std::fs::read_to_string(config).ok()?;
    let mut in_origin = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_origin = line == "[remote \"origin\"]";
            continue;
        }
        if in_origin {
            if let Some(value) = line.strip_prefix("url") {
                let value = value.trim_start();
                if let Some(value) = value.strip_prefix('=') {
                    return Some(value.trim().to_string());
                }
            }
        }
    }
    None
}

fn run(bin: &OsStr, dir: &Path, args: &[&str]) -> std::io::Result<GitOutput> {
    let output = spawn(bin, dir, args)?;
    Ok(GitOutput {
        command: std::iter::once("git")
            .chain(args.iter().copied())
            .collect::<Vec<_>>()
            .join(" "),
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// Spawn with a bounded retry on `ETXTBSY`: overlay filesystems can
/// transiently refuse to exec a binary that was just written (e.g. a
/// freshly updated shim or a test fixture). Anything else fails
/// immediately.
fn spawn(bin: &OsStr, dir: &Path, args: &[&str]) -> std::io::Result<std::process::Output> {
    let mut attempt = 0;
    loop {
        match std::process::Command::new(bin)
            .args(args)
            .current_dir(dir)
            .output()
        {
            Err(e)
                if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 20 =>
            {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    /// Write a mock git script that logs its argv (one invocation per
    /// line) to `<dir>/argv.log` and exits 0, plus a variant controlled
    /// by `MOCK_GIT_FAIL_ON` (first argument match → exit 1).
    fn mock_git(dir: &Path, fail_on: Option<&str>) -> OsString {
        let fail = match fail_on {
            Some(arg) => format!(
                "if [ \"$1\" = \"{arg}\" ]; then echo \"mock failure\" >&2; exit 1; fi\n"
            ),
            None => String::new(),
        };
        let script = dir.join("mock-git.sh");
        // Write to a sibling name, then rename: exec'ing a file that was
        // just written can transiently fail with ETXTBSY on overlay
        // filesystems.
        let tmp = dir.join("mock-git.tmp");
        std::fs::write(
            &tmp,
            format!(
                "#!/bin/sh\necho \"$@\" >> \"{}\"\n{fail}echo mock-stdout\nexit 0\n",
                dir.join("argv.log").display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::rename(&tmp, &script).unwrap();
        script.into_os_string()
    }

    fn argv_log(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("argv.log"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.to_string())
            .collect()
    }

    #[test]
    fn init_runs_git_init_dash_b_main() {
        let dir = tempfile::tempdir().unwrap();
        let bin = mock_git(dir.path(), None);
        let out = init(OsStr::new(&bin), dir.path()).unwrap();
        assert_eq!(argv_log(dir.path()), ["init -b main"]);
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, "mock-stdout\n");
        // The per-device .gitignore is a filesystem side effect, present
        // even when the git binary is mocked away.
        let gitignore = std::fs::read_to_string(dir.path().join(".gitignore")).unwrap();
        assert!(gitignore.contains("clients.json"));
    }

    #[test]
    fn set_remote_runs_git_remote_add_origin() {
        let dir = tempfile::tempdir().unwrap();
        let bin = mock_git(dir.path(), None);
        set_remote(OsStr::new(&bin), dir.path(), "git@gitea.local:me/vault.git").unwrap();
        assert_eq!(argv_log(dir.path()), ["remote add origin git@gitea.local:me/vault.git"]);
    }

    #[test]
    fn commit_stages_everything_then_commits_the_user_message() {
        let dir = tempfile::tempdir().unwrap();
        let bin = mock_git(dir.path(), None);
        let out = commit(OsStr::new(&bin), dir.path(), "add gmail entry").unwrap();
        assert_eq!(argv_log(dir.path()), ["add -A", "commit -m add gmail entry"]);
        assert_eq!(out.command, "git add -A && git commit -m add gmail entry");
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn commit_does_not_commit_when_add_fails() {
        let dir = tempfile::tempdir().unwrap();
        let bin = mock_git(dir.path(), Some("add"));
        let out = commit(OsStr::new(&bin), dir.path(), "msg").unwrap();
        assert_eq!(argv_log(dir.path()), ["add -A"]);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.stderr, "mock failure\n");
    }

    #[test]
    fn pull_and_push_are_bare_pass_throughs() {
        let dir = tempfile::tempdir().unwrap();
        let bin = mock_git(dir.path(), None);
        pull(OsStr::new(&bin), dir.path()).unwrap();
        push(OsStr::new(&bin), dir.path()).unwrap();
        assert_eq!(argv_log(dir.path()), ["pull", "push"]);
    }

    #[test]
    fn missing_git_binary_is_an_io_error_not_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        let result = init(OsStr::new("/nonexistent/git"), dir.path());
        assert!(result.is_err());
    }

    /// Write a mock git script with a custom body (argv still logged,
    /// one invocation per line, to `<dir>/argv.log`).
    fn mock_git_script(dir: &Path, body: &str) -> OsString {
        let script = dir.join("mock-git.sh");
        let tmp = dir.join("mock-git.tmp");
        std::fs::write(
            &tmp,
            format!("#!/bin/sh\necho \"$@\" >> \"{}\"\n{body}", dir.join("argv.log").display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::rename(&tmp, &script).unwrap();
        script.into_os_string()
    }

    #[test]
    fn fetch_is_a_bare_read_only_pass_through() {
        let dir = tempfile::tempdir().unwrap();
        let bin = mock_git(dir.path(), None);
        let out = fetch(OsStr::new(&bin), dir.path()).unwrap();
        // Read-only (ADR-0002 修正：manage UI 打开时唯一允许的自动网络
        // 操作) — exactly `git fetch`, no merge/pull side effects.
        assert_eq!(argv_log(dir.path()), ["fetch"]);
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn sync_status_uninitialized_without_dotgit_never_invokes_git() {
        let dir = tempfile::tempdir().unwrap();
        let bin = mock_git(dir.path(), None);
        let s = sync_status(OsStr::new(&bin), dir.path()).unwrap();
        assert_eq!(
            s,
            SyncStatus {
                initialized: false,
                remote_configured: false,
                dirty: false,
                ahead: 0,
                behind: 0,
            }
        );
        // No repo → the git binary is never spawned (git optional, story 31).
        assert_eq!(argv_log(dir.path()), Vec::<String>::new());
    }

    #[test]
    fn sync_status_reports_dirty_and_ahead_behind_counts() {
        let dir = tempfile::tempdir().unwrap();
        let dotgit = dir.path().join(".git");
        std::fs::create_dir(&dotgit).unwrap();
        std::fs::write(
            dotgit.join("config"),
            "[remote \"origin\"]\n\turl = git@gitea.local:me/vault.git\n",
        )
        .unwrap();
        let bin = mock_git_script(
            dir.path(),
            "if [ \"$1\" = \"status\" ]; then echo ' M vault.json'; exit 0; fi\n\
             if [ \"$1\" = \"rev-list\" ]; then printf '2\\t3\\n'; exit 0; fi\n\
             exit 0\n",
        );
        let s = sync_status(OsStr::new(&bin), dir.path()).unwrap();
        assert_eq!(
            s,
            SyncStatus {
                initialized: true,
                remote_configured: true,
                dirty: true,
                ahead: 3,
                behind: 2,
            }
        );
        assert_eq!(
            argv_log(dir.path()),
            ["status --porcelain", "rev-list --left-right --count origin/main...HEAD"]
        );
    }

    #[test]
    fn sync_status_clean_tree_and_no_upstream_ref_yields_zero_counts() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(&dir.path().join(".git")).unwrap();
        let bin = mock_git_script(
            dir.path(),
            "if [ \"$1\" = \"status\" ]; then exit 0; fi\n\
             if [ \"$1\" = \"rev-list\" ]; then echo 'fatal: bad revision' >&2; exit 128; fi\n\
             exit 0\n",
        );
        let s = sync_status(OsStr::new(&bin), dir.path()).unwrap();
        assert_eq!(
            s,
            SyncStatus {
                initialized: true,
                remote_configured: false,
                dirty: false,
                ahead: 0,
                behind: 0,
            }
        );
    }

    /// Real-git sync-status math: commit ahead of a fetched origin/main
    /// is ahead=1; a modified vault.json is dirty; a committed tree is
    /// clean.
    #[test]
    fn sync_status_with_real_git_counts_against_origin_main() {
        let bin = OsStr::new("git");
        let probe = tempfile::tempdir().unwrap();
        if run(bin, probe.path(), &["--version"]).is_err() {
            eprintln!("git not installed; skipping real-git test");
            return;
        }
        // A bare "remote" with one commit on main.
        let remote = tempfile::tempdir().unwrap();
        let seed = tempfile::tempdir().unwrap();
        for (d, args) in [
            (remote.path(), &["init", "--bare", "-b", "main"][..]),
            (seed.path(), &["init", "-b", "main"][..]),
            (seed.path(), &["config", "user.name", "viper test"][..]),
            (seed.path(), &["config", "user.email", "viper@test"][..]),
        ] {
            assert_eq!(run(bin, d, args).unwrap().exit_code, 0);
        }
        std::fs::write(seed.path().join("vault.json"), "{}\n").unwrap();
        assert_eq!(run(bin, seed.path(), &["add", "-A"]).unwrap().exit_code, 0);
        assert_eq!(run(bin, seed.path(), &["commit", "-m", "init"]).unwrap().exit_code, 0);
        assert_eq!(
            run(bin, seed.path(), &["push", remote.path().to_str().unwrap(), "main"])
                .unwrap()
                .exit_code,
            0
        );

        // The data directory: a clone of that remote.
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            run(bin, dir.path(), &["clone", remote.path().to_str().unwrap(), "."])
                .unwrap()
                .exit_code,
            0
        );
        for args in [
            &["config", "user.name", "viper test"][..],
            &["config", "user.email", "viper@test"][..],
        ] {
            assert_eq!(run(bin, dir.path(), args).unwrap().exit_code, 0);
        }

        // In sync + clean.
        let s = sync_status(bin, dir.path()).unwrap();
        assert_eq!(
            s,
            SyncStatus { initialized: true, remote_configured: true, dirty: false, ahead: 0, behind: 0 }
        );

        // Local commit → ahead=1; then a dirty tree.
        std::fs::write(dir.path().join("vault.json"), "{\"v\":2}\n").unwrap();
        let s = sync_status(bin, dir.path()).unwrap();
        assert!(s.dirty);
        assert_eq!((s.ahead, s.behind), (0, 0));
        assert_eq!(commit(bin, dir.path(), "snap").unwrap().exit_code, 0);
        let s = sync_status(bin, dir.path()).unwrap();
        assert_eq!(
            s,
            SyncStatus { initialized: true, remote_configured: true, dirty: false, ahead: 1, behind: 0 }
        );

        // A fetch after the remote moved → behind=1.
        std::fs::write(seed.path().join("vault.json"), "{\"v\":3}\n").unwrap();
        assert_eq!(run(bin, seed.path(), &["add", "-A"]).unwrap().exit_code, 0);
        assert_eq!(run(bin, seed.path(), &["commit", "-m", "remote move"]).unwrap().exit_code, 0);
        assert_eq!(
            run(bin, seed.path(), &["push", remote.path().to_str().unwrap(), "main"])
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(fetch(bin, dir.path()).unwrap().exit_code, 0);
        let s = sync_status(bin, dir.path()).unwrap();
        assert_eq!((s.ahead, s.behind), (1, 1));
    }

    #[test]
    fn status_reports_uninitialized_without_dotgit() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(status(dir.path()), (false, None));
    }

    #[test]
    fn status_reads_origin_url_from_config() {
        let dir = tempfile::tempdir().unwrap();
        let dotgit = dir.path().join(".git");
        std::fs::create_dir(&dotgit).unwrap();
        std::fs::write(
            dotgit.join("config"),
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@gitea.local:me/vault.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n",
        )
        .unwrap();
        assert_eq!(
            status(dir.path()),
            (true, Some("git@gitea.local:me/vault.git".to_string()))
        );
    }

    #[test]
    fn status_reports_no_remote_when_config_has_none() {
        let dir = tempfile::tempdir().unwrap();
        let dotgit = dir.path().join(".git");
        std::fs::create_dir(&dotgit).unwrap();
        std::fs::write(dotgit.join("config"), "[core]\n\tbare = false\n").unwrap();
        assert_eq!(status(dir.path()), (true, None));
    }

    /// Spec stories 26/43 + DESIGN.md §8: `git init` leaves a `.gitignore`
    /// that excludes ALL per-device security state — `git add -A` then
    /// stages nothing but `vault.json` and the `.gitignore` itself.
    #[test]
    fn init_writes_gitignore_excluding_per_device_state() {
        let dir = tempfile::tempdir().unwrap();
        let bin = OsStr::new("git");
        if run(bin, dir.path(), &["--version"]).is_err() {
            eprintln!("git not installed; skipping real-git test");
            return;
        }
        let out = init(bin, dir.path()).unwrap();
        assert_eq!(out.exit_code, 0, "{}", out.stderr);

        let gitignore = std::fs::read_to_string(dir.path().join(".gitignore")).unwrap();
        for excluded in [
            "clients.json",
            "audit.log",
            "cli.identity",
            "shim.identity",
            "vault.lock",
            "*.tmp",
            "vault.json.bak",
        ] {
            assert!(
                gitignore.lines().any(|l| l.trim() == excluded),
                ".gitignore must exclude {excluded}:\n{gitignore}"
            );
        }

        // Populate every kind of per-device file, then stage everything.
        for file in [
            "vault.json",
            "clients.json",
            "audit.log",
            "cli.identity",
            "shim.identity",
            "vault.lock",
            "vault.json.bak",
            ".vault.json.1.tmp",
            ".clients.json.1.tmp",
        ] {
            std::fs::write(dir.path().join(file), "x").unwrap();
        }
        for args in [
            &["config", "user.name", "viper test"][..],
            &["config", "user.email", "viper@test"][..],
        ] {
            assert_eq!(run(bin, dir.path(), args).unwrap().exit_code, 0);
        }
        let out = commit(bin, dir.path(), "snapshot").unwrap();
        assert_eq!(out.exit_code, 0, "{}", out.stderr);
        // Nothing but vault.json + .gitignore was ever staged/committed.
        let tracked = run(bin, dir.path(), &["ls-files"]).unwrap();
        let mut tracked: Vec<&str> = tracked.stdout.lines().collect();
        tracked.sort_unstable();
        assert_eq!(tracked, [".gitignore", "vault.json"]);
        // …and the working tree is clean afterwards (ignored files stay put).
        let status = run(bin, dir.path(), &["status", "--porcelain"]).unwrap();
        assert_eq!(status.stdout.trim(), "", "{}", status.stdout);
    }

    /// Repos initialized BEFORE the .gitignore fix (or by hand): the commit
    /// path materializes the `.gitignore` too, so per-device state still
    /// never lands in git.
    #[test]
    fn commit_ensures_gitignore_for_preexisting_repos() {
        let dir = tempfile::tempdir().unwrap();
        let bin = OsStr::new("git");
        if run(bin, dir.path(), &["--version"]).is_err() {
            eprintln!("git not installed; skipping real-git test");
            return;
        }
        // A repo created without viper's init (no .gitignore).
        assert_eq!(run(bin, dir.path(), &["init", "-b", "main"]).unwrap().exit_code, 0);
        for args in [
            &["config", "user.name", "viper test"][..],
            &["config", "user.email", "viper@test"][..],
        ] {
            assert_eq!(run(bin, dir.path(), args).unwrap().exit_code, 0);
        }
        assert!(!dir.path().join(".gitignore").exists());
        std::fs::write(dir.path().join("vault.json"), "{}\n").unwrap();
        std::fs::write(dir.path().join("clients.json"), "{}\n").unwrap();
        std::fs::write(dir.path().join("audit.log"), "x\n").unwrap();

        let out = commit(bin, dir.path(), "fixup").unwrap();
        assert_eq!(out.exit_code, 0, "{}", out.stderr);
        let tracked = run(bin, dir.path(), &["ls-files"]).unwrap();
        let mut tracked: Vec<&str> = tracked.stdout.lines().collect();
        tracked.sort_unstable();
        assert_eq!(tracked, [".gitignore", "vault.json"]);
    }

    /// A user-edited `.gitignore` is never overwritten: init/commit only
    /// materialize the default when the file is absent.
    #[test]
    fn existing_gitignore_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let bin = OsStr::new("git");
        if run(bin, dir.path(), &["--version"]).is_err() {
            eprintln!("git not installed; skipping real-git test");
            return;
        }
        std::fs::write(dir.path().join(".gitignore"), "# user rules\n").unwrap();
        let out = init(bin, dir.path()).unwrap();
        assert_eq!(out.exit_code, 0, "{}", out.stderr);
        assert_eq!(
            std::fs::read_to_string(dir.path().join(".gitignore")).unwrap(),
            "# user rules\n"
        );
    }

    /// Real-git happy path (spec §Testing Decisions): init creates a
    /// `main` branch; commit records the user's message.
    #[test]
    fn real_git_init_and_commit_happy_path() {
        let dir = tempfile::tempdir().unwrap();
        let bin = OsStr::new("git");
        if run(bin, dir.path(), &["--version"]).is_err() {
            eprintln!("git not installed; skipping real-git test");
            return;
        }
        let out = init(bin, dir.path()).unwrap();
        assert_eq!(out.exit_code, 0, "{}", out.stderr);
        assert_eq!(status(dir.path()).0, true);
        std::fs::write(dir.path().join("vault.json"), "{}\n").unwrap();
        // Local identity (the repo, not the global config — tests must
        // not depend on the developer's ~/.gitconfig).
        for args in [
            &["config", "user.name", "viper test"][..],
            &["config", "user.email", "viper@test"][..],
        ] {
            assert_eq!(run(bin, dir.path(), args).unwrap().exit_code, 0);
        }
        let out = commit(bin, dir.path(), "initial vault").unwrap();
        assert_eq!(out.exit_code, 0, "{}", out.stderr);
        let log = run(bin, dir.path(), &["log", "--format=%s", "-1"]).unwrap();
        assert_eq!(log.stdout.trim(), "initial vault");
        let branch = run(bin, dir.path(), &["branch", "--show-current"]).unwrap();
        assert_eq!(branch.stdout.trim(), "main");
    }
}
