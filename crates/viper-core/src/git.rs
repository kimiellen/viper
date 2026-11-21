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

/// `git init -b main` (spec story 32: single main branch, ADR-0002).
pub fn init(bin: &OsStr, dir: &Path) -> std::io::Result<GitOutput> {
    run(bin, dir, &["init", "-b", "main"])
}

/// `git remote add origin <remote>` (settings-page remote address).
pub fn set_remote(bin: &OsStr, dir: &Path, remote: &str) -> std::io::Result<GitOutput> {
    run(bin, dir, &["remote", "add", "origin", remote])
}

/// Commit the working tree with the user's message: `git add -A` (so
/// new files are included) followed by `git commit -m <message>`. When
/// the add fails, the commit is not attempted.
pub fn commit(bin: &OsStr, dir: &Path, message: &str) -> std::io::Result<GitOutput> {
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

/// Git state driving the settings UI grey logic (spec story 33):
/// `(repo_initialized, configured_origin_url)`.
///
/// Deliberately filesystem-based, not a `git` invocation: the status
/// query must work even when git is not installed (story 31 — the vault
/// is fully functional without git), and the popup polls it.
pub fn status(dir: &Path) -> (bool, Option<String>) {
    let dotgit = dir.join(".git");
    let config = if dotgit.is_dir() {
        dotgit.join("config")
    } else if dotgit.is_file() {
        // Worktree-style `.git` file: `gitdir: <path>`.
        let Ok(pointer) = std::fs::read_to_string(&dotgit) else {
            return (true, None);
        };
        let Some(path) = pointer.trim().strip_prefix("gitdir:") else {
            return (true, None);
        };
        let path = path.trim();
        let gitdir = if Path::new(path).is_absolute() {
            Path::new(path).to_path_buf()
        } else {
            dir.join(path)
        };
        gitdir.join("config")
    } else {
        return (false, None);
    };
    (true, read_origin_url(&config))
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
