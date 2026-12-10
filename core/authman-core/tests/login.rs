//! Remembered logins and login commands (ADR 0005).

use std::fs;
use std::path::Path;

use authman_core::{Authman, Env, StatusOptions, providers};

fn write(home: &Path, rel: &str, content: &str) {
    let p = home.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

fn app(home: &Path) -> Authman {
    Authman::with(Env::for_home(home), providers::builtin())
}

fn populate(home: &Path) {
    write(
        home,
        ".aws/config",
        "[sso-session corp]\nsso_start_url = https://corp.awsapps.com/start\n\
         [profile dev]\nsso_session = corp\n\
         [profile prod]\nsso_start_url = https://corp.awsapps.com/start\n\
         [profile other]\nsso_start_url = https://other.awsapps.com/start\n\
         [profile static]\nregion = us-east-1\n",
    );
    write(
        home,
        ".aws/sso/cache/a.json",
        r#"{"startUrl":"https://corp.awsapps.com/start","accessToken":"SECRET","expiresAt":"2030-01-01T00:00:00Z"}"#,
    );
    write(home, ".config/gh/hosts.yml", "github.com:\n    user: octocat\n");
    write(
        home,
        ".config/configstore/firebase-tools.json",
        r#"{"user":{"email":"alice@example.com"},"tokens":{"refresh_token":"SECRET"}}"#,
    );
}

fn seen(app: &Authman) {
    app.remember(&app.status(StatusOptions::default())).unwrap();
}

#[test]
fn remembers_targets_after_logout_without_account_names() {
    let home = tempfile::tempdir().unwrap();
    populate(home.path());
    let app = app(home.path());
    seen(&app);

    // Logged out: the session files are gone, the list stays.
    fs::remove_dir_all(home.path().join(".aws/sso")).unwrap();
    fs::remove_file(home.path().join(".config/gh/hosts.yml")).unwrap();
    seen(&app);

    let known = app.known_logins().unwrap();
    let get = |id: &str| known.iter().find(|k| k.id == id).unwrap_or_else(|| panic!("{id} not remembered"));
    assert_eq!(get("aws").targets, ["dev", "prod"]);
    assert_eq!(get("aws").target_kind, "Profile");
    assert_eq!(get("gh").targets, ["github.com"]);
    assert!(get("firebase").targets.is_empty());
    assert!(!known.iter().any(|k| k.id == "az"), "never seen");

    let path = app.known_logins_path();
    let text = fs::read_to_string(&path).unwrap();
    for leaked in ["octocat", "alice@example.com", "SECRET", "corp.awsapps.com"] {
        assert!(!text.contains(leaked), "{leaked} written to {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    }

    assert_eq!(app.login_command("aws", Some("dev")).unwrap().to_string(), "aws sso login --profile dev");
    assert_eq!(app.login_command("aws", None).unwrap().to_string(), "aws sso login");
    assert_eq!(app.login_command("gh", Some("github.com")).unwrap().to_string(), "gh auth login --hostname github.com");
    assert_eq!(app.login_command("firebase", None).unwrap().to_string(), "firebase login");
}

#[test]
fn login_command_accepts_only_remembered_targets() {
    let home = tempfile::tempdir().unwrap();
    populate(home.path());
    let app = app(home.path());
    seen(&app);

    assert!(app.login_command("aws", Some("other")).is_err(), "configured but never seen");
    assert!(app.login_command("aws", Some("--debug")).is_err());
    assert!(app.login_command("az", None).is_err(), "provider never seen");
    assert!(app.login_command("nope", None).is_err());

    // A tampered file: unsafe targets are dropped on load, never run.
    write(
        home.path(),
        app.known_logins_path().strip_prefix(home.path()).unwrap().to_str().unwrap(),
        r#"{"version":1,"providers":{"aws":{"targets":["dev","x; rm -rf ~","-p"]}}}"#,
    );
    assert_eq!(app.known_logins().unwrap()[0].targets, ["dev"]);
    assert!(app.login_command("aws", Some("x; rm -rf ~")).is_err());
}

#[test]
fn forget_removes_a_target_or_a_provider() {
    let home = tempfile::tempdir().unwrap();
    populate(home.path());
    let app = app(home.path());
    seen(&app);
    // Logged out first: a live session would be remembered again.
    fs::remove_dir_all(home.path().join(".aws/sso")).unwrap();
    fs::remove_file(home.path().join(".config/gh/hosts.yml")).unwrap();

    assert!(app.forget("aws", Some("prod")).unwrap());
    assert!(!app.forget("aws", Some("prod")).unwrap());
    assert!(app.forget("gh", None).unwrap());
    let known = app.known_logins().unwrap();
    assert_eq!(known.iter().find(|k| k.id == "aws").unwrap().targets, ["dev"]);
    assert!(!known.iter().any(|k| k.id == "gh"));
}

#[test]
fn nothing_is_written_until_a_login_is_seen() {
    let home = tempfile::tempdir().unwrap();
    let app = app(home.path());
    seen(&app);
    assert!(!app.known_logins_path().exists());
    assert!(app.known_logins().unwrap().is_empty());
}

/// Review #2-1: the helper and the CLI can update the list at the same time.
/// Every update is a locked load–modify–save, so none is lost.
#[test]
fn concurrent_updates_are_not_lost() {
    let state = tempfile::tempdir().unwrap();
    let fixtures: [(&str, &str, &str); 5] = [
        ("gh", ".config/gh/hosts.yml", "github.com:\n    user: octocat\n"),
        ("terraform", ".terraform.d/credentials.tfrc.json", r#"{"credentials":{"app.terraform.io":{}}}"#),
        ("docker", ".docker/config.json", r#"{"auths":{"ghcr.io":{}}}"#),
        ("npm", ".npmrc", "//registry.npmjs.org/:_authToken=abc\n"),
        (
            "firebase",
            ".config/configstore/firebase-tools.json",
            r#"{"user":{"email":"a@example.com"},"tokens":{"refresh_token":"x"}}"#,
        ),
    ];
    let homes: Vec<_> = fixtures
        .iter()
        .map(|(_, rel, content)| {
            let home = tempfile::tempdir().unwrap();
            write(home.path(), rel, content);
            home
        })
        .collect();
    let state_dir = state.path().to_str().unwrap().to_string();
    for round in 0..20 {
        let file = state.path().join("known-logins.json");
        let _ = fs::remove_file(&file);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(homes.len()));
        std::thread::scope(|s| {
            for home in &homes {
                let (barrier, state_dir) = (barrier.clone(), state_dir.clone());
                s.spawn(move || {
                    let env = Env::for_home(home.path()).with_var("AUTHMAN_STATE_DIR", &state_dir);
                    let app = Authman::with(env, providers::builtin());
                    let reports = app.status(StatusOptions::default());
                    barrier.wait();
                    app.remember(&reports).unwrap();
                });
            }
        });
        let env = Env::for_home(homes[0].path()).with_var("AUTHMAN_STATE_DIR", &state_dir);
        let known = Authman::with(env, providers::builtin()).known_logins().unwrap();
        let ids: Vec<&str> = known.iter().map(|k| k.id.as_str()).collect();
        for (id, _, _) in &fixtures {
            assert!(ids.contains(id), "round {round}: {id} lost, have {ids:?}");
        }
    }
}

/// Review #2-4: a file from a newer authman is never overwritten.
#[test]
fn newer_format_is_left_untouched() {
    let home = tempfile::tempdir().unwrap();
    populate(home.path());
    let app = app(home.path());
    let path = app.known_logins_path();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let newer = r#"{"version":2,"providers":{"az":{"targets":[],"extra":true}}}"#;
    fs::write(&path, newer).unwrap();

    let err = app.remember(&app.status(StatusOptions::default())).unwrap_err();
    assert!(err.contains("newer"), "{err}");
    assert!(app.forget("az", None).is_err());
    assert!(app.known_logins().is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), newer);
}

/// Review #2-3: Forget on an expired session sticks. Only live sessions are
/// remembered, so the expired one is not added back on the next refresh;
/// a new login is.
#[test]
fn forget_on_an_expired_session_sticks() {
    let home = tempfile::tempdir().unwrap();
    write(home.path(), ".aws/config", "[profile dev]\nsso_start_url = https://corp.awsapps.com/start\n");
    let token = |expires: &str| {
        format!(r#"{{"startUrl":"https://corp.awsapps.com/start","accessToken":"x","expiresAt":"{expires}"}}"#)
    };
    write(home.path(), ".aws/sso/cache/a.json", &token("2030-01-01T00:00:00Z"));
    let app = app(home.path());
    seen(&app);

    write(home.path(), ".aws/sso/cache/a.json", &token("2020-01-01T00:00:00Z"));
    seen(&app);
    assert_eq!(app.known_logins().unwrap()[0].targets, ["dev"], "kept after expiry");

    app.forget("aws", None).unwrap();
    seen(&app);
    assert!(app.known_logins().unwrap().is_empty(), "expired session added back");

    write(home.path(), ".aws/sso/cache/a.json", &token("2030-01-01T00:00:00Z"));
    seen(&app);
    assert_eq!(app.known_logins().unwrap()[0].targets, ["dev"], "a new login is remembered");
}

/// The review's case: `--verify` reports npm expired (the registry rejects
/// the token) while the token is still in `.npmrc`, so a passive scan sees a
/// live session. Forget would be undone by the next scan, so it is refused
/// until the user logs out, and `known_logins` says so for the menu.
#[cfg(unix)]
#[test]
fn forget_is_refused_while_a_session_would_be_remembered_again() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().unwrap();
    write(home.path(), ".npmrc", "//registry.npmjs.org/:_authToken=npm_SECRET\n");
    let bin = home.path().join("bin");
    write(&bin, "npm", "#!/bin/sh\nexit 1\n");
    fs::set_permissions(bin.join("npm"), fs::Permissions::from_mode(0o755)).unwrap();
    let app = Authman::with(Env::for_home(home.path()).with_path(vec![bin]), providers::builtin());

    let reports = app.status(StatusOptions { verify: true });
    let npm = reports.iter().find(|r| r.id == "npm").unwrap();
    assert_eq!(npm.status, authman_core::Status::Expired);
    assert!(npm.sessions.iter().all(|s| !s.expired), "only Verify says expired");
    app.remember(&reports).unwrap();

    let known = app.known_logins().unwrap();
    assert_eq!(known[0].signed_in, Some(true));
    assert_eq!(known[0].signed_in_targets, ["https://registry.npmjs.org/"]);

    let err = app.forget("npm", None).unwrap_err();
    assert!(err.contains("log out first"), "{err}");
    let err = app.forget("npm", Some("https://registry.npmjs.org/")).unwrap_err();
    assert!(err.contains("log out first"), "{err}");
    seen(&app);
    assert_eq!(app.known_logins().unwrap()[0].targets, ["https://registry.npmjs.org/"]);

    // Logged out: the token is gone, so Forget sticks.
    write(home.path(), ".npmrc", "");
    let known = app.known_logins().unwrap();
    assert_eq!(known[0].signed_in, Some(false));
    assert!(known[0].signed_in_targets.is_empty());
    assert!(app.forget("npm", None).unwrap());
    seen(&app);
    assert!(app.known_logins().unwrap().is_empty(), "added back after Forget");
}

/// Review: a credential file that cannot be parsed is not a logout. Forget is
/// refused and the entry kept, and the listing says the state is unknown.
#[test]
fn forget_is_refused_when_the_credentials_cannot_be_read() {
    let home = tempfile::tempdir().unwrap();
    let creds = ".terraform.d/credentials.tfrc.json";
    write(home.path(), creds, r#"{"credentials":{"app.terraform.io":{"token":"SECRET"}}}"#);
    let app = app(home.path());
    seen(&app);
    assert_eq!(app.known_logins().unwrap()[0].targets, ["app.terraform.io"]);

    write(home.path(), creds, "{ not json");
    let known = app.known_logins().unwrap();
    assert_eq!(known[0].signed_in, None, "unknown, not logged out");
    for target in [None, Some("app.terraform.io")] {
        let err = app.forget("terraform", target).unwrap_err();
        assert!(err.contains("cannot tell whether"), "{err}");
        assert!(!err.contains("SECRET"), "{err}");
    }
    assert_eq!(app.known_logins().unwrap()[0].targets, ["app.terraform.io"], "entry kept");

    // An actual logout: the file is gone, so Forget succeeds and sticks.
    fs::remove_file(home.path().join(creds)).unwrap();
    assert_eq!(app.known_logins().unwrap()[0].signed_in, Some(false));
    assert!(app.forget("terraform", None).unwrap());
    seen(&app);
    assert!(app.known_logins().unwrap().is_empty());
}
