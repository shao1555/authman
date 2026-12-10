//! `--verify` must release the child's stdout when it returns, even if a
//! grandchild still holds the pipe open. A long-running Helper App calls it
//! repeatedly, so a leaked reader (thread + file descriptor) per call adds up.
//!
//! This is its own test binary because it counts the process's open file
//! descriptors, which other tests running in parallel would disturb.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use authman_core::{Authman, Env, StatusOptions, providers};

fn open_fds() -> usize {
    let dir = if cfg!(target_os = "linux") { "/proc/self/fd" } else { "/dev/fd" };
    fs::read_dir(dir).unwrap().count()
}

#[test]
fn verify_releases_stdout_when_it_returns() {
    let home = tempfile::tempdir().unwrap();
    let bin = home.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    let npm = bin.join("npm");
    // Prints a name, then leaves a background process holding stdout open.
    fs::write(&npm, "#!/bin/sh\necho alice\n/bin/sleep 30 &\nexit 0\n").unwrap();
    fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
    let app = Authman::with(Env::for_home(home.path()).with_path(vec![bin]), providers::builtin());

    let before = open_fds();
    for _ in 0..3 {
        let start = Instant::now();
        let reports = app.status(StatusOptions { verify: true });
        assert!(start.elapsed() < Duration::from_secs(5), "took {:?}", start.elapsed());
        assert_eq!(reports.iter().find(|r| r.id == "npm").unwrap().verified, Some(true));
    }
    assert_eq!(open_fds(), before, "stdout pipes were left open after status() returned");
}
