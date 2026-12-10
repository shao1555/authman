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
