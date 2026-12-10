//! Passive detection against a fake home directory (ADR 0002), and the
//! guarantee that secret values never reach any output (ADR 0003).

use std::fs;
use std::path::Path;

use authman_core::{Authman, Env, ProviderReport, Status, StatusOptions, providers};
use chrono::{TimeZone, Utc};

/// Every token-like field in the fixtures holds this value.
const SECRET: &str = "SECRET_SENTINEL_d0n7_l34k";

fn write(home: &Path, rel: &str, content: &str) {
    let p = home.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content.replace("{S}", SECRET)).unwrap();
}

fn populate(home: &Path) {
    // aws: one live SSO token, one client registration (ignored), one expired role cache.
    write(
        home,
        ".aws/config",
        "[sso-session corp]\nsso_start_url = https://corp.awsapps.com/start\nsso_region = ap-northeast-1\n",
    );
    write(home, ".aws/credentials", "[legacy]\naws_access_key_id = AKIA{S}\naws_secret_access_key = {S}\n");
    write(
        home,
        ".aws/sso/cache/a.json",
        r#"{"startUrl":"https://corp.awsapps.com/start","region":"ap-northeast-1","accessToken":"{S}","expiresAt":"2030-01-01T00:00:00Z","clientSecret":"{S}"}"#,
    );
    write(home, ".aws/sso/cache/b.json", r#"{"clientId":"x","clientSecret":"{S}","expiresAt":"2030-01-01T00:00:00Z"}"#);
    write(
        home,
        ".aws/cli/cache/c.json",
        r#"{"Credentials":{"AccessKeyId":"{S}","SecretAccessKey":"{S}","SessionToken":"{S}","Expiration":"2020-01-01T00:00:00Z","AccountId":"123456789012"},"ProviderType":"sso"}"#,
    );

    // az (with a UTF-8 BOM, as az writes it)
    write(
        home,
        ".azure/azureProfile.json",
        "\u{feff}{\"subscriptions\":[{\"name\":\"Prod\",\"isDefault\":true,\"user\":{\"name\":\"alice@example.com\",\"type\":\"user\"}}]}",
    );
    write(
        home,
        ".azure/msal_token_cache.json",
        r#"{"Account":{"k":{"username":"alice@example.com","realm":"t"}},"RefreshToken":{"r":{"secret":"{S}"}},"AccessToken":{"a":{"secret":"{S}"}}}"#,
    );

    // gh: token stored in the file (insecure storage)
    write(
        home,
        ".config/gh/hosts.yml",
        "github.com:\n    users:\n        octocat:\n            oauth_token: {S}\n    oauth_token: {S}\n    user: octocat\n",
    );

    // terraform
    write(home, ".terraform.d/credentials.tfrc.json", r#"{"credentials":{"app.terraform.io":{"token":"{S}"}}}"#);

    // docker: inline auth without a credential store
    write(home, ".docker/config.json", r#"{"auths":{"ghcr.io":{"auth":"{S}"}}}"#);

    // firebase
    write(
        home,
        ".config/configstore/firebase-tools.json",
        r#"{"user":{"email":"alice@example.com"},"tokens":{"access_token":"{S}","refresh_token":"{S}","expires_at":1000}}"#,
    );

    // wrangler: expired access token, no refresh token
    let wrangler = if cfg!(target_os = "macos") {
        "Library/Preferences/.wrangler/config/default.toml"
    } else {
        ".config/.wrangler/config/default.toml"
    };
    write(home, wrangler, "oauth_token = \"{S}\"\nexpiration_time = \"2020-01-01T00:00:00.000Z\"\n");

    // stripe: one setting, one expired profile
    write(
        home,
        ".config/stripe/config.toml",
        "color = \"auto\"\n[default]\ndisplay_name = \"Acme\"\ntest_mode_api_key = \"{S}\"\ntest_mode_key_expires_at = \"2020-01-01\"\n",
    );

    // npm: one literal token, one env reference
    write(
        home,
        ".npmrc",
        "//registry.npmjs.org/:_authToken={S}\n//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}\n",
    );

    // gcloud
    let gdir = home.join(".config/gcloud");
    fs::create_dir_all(&gdir).unwrap();
    let conn = rusqlite::Connection::open(gdir.join("credentials.db")).unwrap();
    conn.execute_batch("CREATE TABLE credentials (account_id TEXT PRIMARY KEY, value BLOB);").unwrap();
    conn.execute("INSERT INTO credentials VALUES ('alice@example.com', ?1)", [SECRET]).unwrap();
    drop(conn);
    write(
        home,
        ".config/gcloud/application_default_credentials.json",
        r#"{"type":"authorized_user","account":"","client_secret":"{S}","refresh_token":"{S}"}"#,
    );
}

fn app(home: &Path) -> Authman {
    let env = Env::for_home(home).with_now(Utc.with_ymd_and_hms(2026, 12, 10, 0, 0, 0).unwrap());
    Authman::with(env, providers::builtin())
}

fn by_id<'a>(reports: &'a [ProviderReport], id: &str) -> &'a ProviderReport {
    reports.iter().find(|r| r.id == id).unwrap()
}

#[test]
fn detects_sessions_from_fixtures() {
    let home = tempfile::tempdir().unwrap();
    populate(home.path());
    let reports = app(home.path()).status(StatusOptions::default());

    let expect = [
        ("aws", Status::Active),
        ("az", Status::Active),
        ("gcloud", Status::Active),
        ("gcloud-adc", Status::Active),
        ("terraform", Status::Active),
        ("gh", Status::Active),
        ("docker", Status::Active),
        ("firebase", Status::Active),
        ("wrangler", Status::Expired),
        ("stripe", Status::Expired),
        ("npm", Status::Active),
    ];
    for (id, status) in expect {
        let r = by_id(&reports, id);
        assert_eq!(r.status, status, "{id}: {r:?}");
        assert!(!r.installed, "{id} should not be found on an empty PATH");
    }

    let aws = by_id(&reports, "aws");
    assert_eq!(aws.sessions.len(), 2, "client registration file must be skipped");
    assert_eq!(aws.sessions[0].scope.as_deref(), Some("corp"));
    assert!(aws.sessions[1].expired);
    assert!(aws.notes.iter().any(|n| n.contains("[legacy]")));

    assert_eq!(by_id(&reports, "az").sessions[0].scope.as_deref(), Some("Prod"));
    assert_eq!(by_id(&reports, "gh").sessions[0].account.as_deref(), Some("octocat"));
    assert_eq!(by_id(&reports, "gcloud").sessions[0].account.as_deref(), Some("alice@example.com"));
    assert_eq!(by_id(&reports, "stripe").sessions[0].account.as_deref(), Some("Acme"));
    let npm = by_id(&reports, "npm");
    assert_eq!(npm.sessions.len(), 1);
    assert_eq!(npm.notes.len(), 1);
}

#[test]
fn empty_home_is_not_installed() {
    let home = tempfile::tempdir().unwrap();
    for r in app(home.path()).status(StatusOptions::default()) {
        assert_eq!(r.status, Status::NotInstalled, "{}", r.id);
    }
}

#[test]
fn corrupt_file_is_unknown_without_leaking() {
    let home = tempfile::tempdir().unwrap();
    // A TOML parser error would normally quote this line.
    write(home.path(), ".config/stripe/config.toml", "[default\ntest_mode_api_key = \"{S}\n");
    let reports = app(home.path()).status(StatusOptions::default());
    let stripe = by_id(&reports, "stripe");
    assert_eq!(stripe.status, Status::Unknown);
    assert!(!format!("{stripe:?}").contains(SECRET));
}

#[test]
fn secrets_never_reach_output() {
    let home = tempfile::tempdir().unwrap();
    populate(home.path());
    let app = app(home.path());

    let reports = app.status(StatusOptions::default());
    let plans = app.plan_logout(&[]).unwrap();
    for text in [
        serde_json::to_string(&reports).unwrap(),
        format!("{reports:?}"),
        serde_json::to_string(&plans).unwrap(),
        format!("{plans:?}"),
    ] {
        assert!(!text.contains(SECRET), "secret leaked: {text}");
    }
}

#[test]
fn logout_plan_without_binaries_is_blocked_and_keeps_config() {
    let home = tempfile::tempdir().unwrap();
    populate(home.path());
    let plans = app(home.path()).plan_logout(&[]).unwrap();

    let aws = plans.iter().find(|p| p.id == "aws").unwrap();
    assert_eq!(aws.blocked.as_deref(), Some("`aws` is not on PATH; only --force-local can clean up"));

    // Review: a session on disk with the CLI missing must say so, not claim
    // there is no session. npm's .npmrc is configuration, so no files.
    let npm = plans.iter().find(|p| p.id == "npm").unwrap();
    assert!(npm.local_files.is_empty());
    assert_eq!(
        npm.blocked.as_deref(),
        Some("`npm` is not on PATH, and authman has no token files it may delete for this provider")
    );
    assert!(aws.local_files.iter().all(|f| f.to_string_lossy().contains("/cache/")));

    // Configuration files are never deletion targets (ADR 0002, section 3).
    for p in &plans {
        for f in &p.local_files {
            let name = f.file_name().unwrap().to_string_lossy();
            assert!(
                !["config", "credentials", "config.json", ".npmrc", "config.toml"].contains(&name.as_ref()),
                "{}",
                f.display()
            );
        }
    }
}

#[test]
fn force_local_deletes_token_files_only() {
    let home = tempfile::tempdir().unwrap();
    populate(home.path());
    let app = app(home.path());
    let plans = app.plan_logout(&["aws".into(), "gcloud".into()]).unwrap();
    let results = app.execute_logout(&plans, authman_core::LogoutOptions { force_local: true });

    for r in &results {
        assert!(r.steps.is_empty(), "blocked plans must not run commands");
        assert_eq!(r.remaining, Status::NotInstalled, "{}: {r:?}", r.id);
    }
    assert!(home.path().join(".aws/config").exists());
    assert!(home.path().join(".aws/credentials").exists());
    assert!(!home.path().join(".config/gcloud/credentials.db").exists());
}

#[test]
fn unknown_status_plan_gives_the_detection_error() {
    let home = tempfile::tempdir().unwrap();
    write(home.path(), ".docker/config.json", "{ not json");
    let plans = app(home.path()).plan_logout(&["docker".into()]).unwrap();
    let blocked = plans[0].blocked.as_deref().unwrap();
    assert!(blocked.starts_with("status could not be determined: unrecognized format"), "{blocked}");
}

#[test]
fn unknown_provider_is_rejected() {
    let home = tempfile::tempdir().unwrap();
    assert!(app(home.path()).plan_logout(&["nope".into()]).is_err());
}

/// Write an executable script.
#[cfg(unix)]
fn script(dir: &Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    fs::write(&p, body).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Review #3: a CLI found through an extra PATH directory must also see that
/// directory, e.g. Homebrew's `npm` with an `#!/usr/bin/env node` shebang.
#[cfg(unix)]
#[test]
fn child_processes_get_the_search_path() {
    let home = tempfile::tempdir().unwrap();
    write(home.path(), ".config/gh/hosts.yml", "github.com:\n    user: octocat\n");
    let (cli_dir, interp_dir) = (home.path().join("cli"), home.path().join("interp"));
    script(&cli_dir, "gh", "#!/usr/bin/env authman-test-interp\n");
    script(&interp_dir, "authman-test-interp", "#!/bin/sh\nexit 0\n");

    let env = Env::for_home(home.path()).with_path(vec![cli_dir, interp_dir]);
    let app = Authman::with(env, providers::builtin());
    let plans = app.plan_logout(&["gh".into()]).unwrap();
    let results = app.execute_logout(&plans, authman_core::LogoutOptions::default());
    let step = &results[0].steps[0];
    assert!(step.success, "{step:?}");
}

/// A background process that inherits stdout must not stall `--verify`
/// until it exits.
#[cfg(unix)]
#[test]
fn verify_does_not_wait_for_grandchildren() {
    let home = tempfile::tempdir().unwrap();
    let bin = home.path().join("bin");
    script(&bin, "npm", "#!/bin/sh\necho alice\n/bin/sleep 10 &\nexit 0\n");
    let app = Authman::with(Env::for_home(home.path()).with_path(vec![bin]), providers::builtin());

    let start = std::time::Instant::now();
    let reports = app.status(StatusOptions { verify: true });
    assert!(start.elapsed() < std::time::Duration::from_secs(5), "took {:?}", start.elapsed());
    assert_eq!(by_id(&reports, "npm").verified, Some(true));
}

/// Review #5: a provider without a session in local files (e.g. one only
/// `--verify` sees, backed by an environment variable) plans nothing and
/// its logout is never reported as a success.
#[test]
fn logout_without_local_session_is_not_success() {
    let home = tempfile::tempdir().unwrap();
    write(home.path(), ".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n");
    let app = app(home.path());

    let plans = app.plan_logout(&["npm".into()]).unwrap();
    assert_eq!(plans.len(), 1);
    assert!(plans[0].commands.is_empty() && plans[0].local_files.is_empty());
    assert_eq!(plans[0].blocked.as_deref(), Some(authman_core::engine::NO_SESSION));

    let results = app.execute_logout(&plans, authman_core::LogoutOptions { force_local: true });
    assert!(!results[0].success());
    assert_eq!(results[0].skipped.as_deref(), Some(authman_core::engine::NO_SESSION));
}

/// CLIs run in a fresh, writable working directory that is removed
/// afterwards, not in authman's own. The Helper App's working directory is
/// `/`, where firebase-tools fails to create `firebase-debug.log` and exits
/// before logging out.
#[cfg(unix)]
#[test]
fn commands_run_in_a_private_scratch_directory() {
    let home = tempfile::tempdir().unwrap();
    write(home.path(), ".config/configstore/firebase-tools.json", r#"{"user":{"email":"a@example.com"}}"#);
    let bin = home.path().join("bin");
    let record = home.path().join("cwd.txt");
    script(
        &bin,
        "firebase",
        &format!("#!/bin/sh\necho debug > firebase-debug.log || exit 1\npwd -P > '{}'\nexit 0\n", record.display()),
    );
    let app = Authman::with(Env::for_home(home.path()).with_path(vec![bin]), providers::builtin());
    let plans = app.plan_logout(&["firebase".into()]).unwrap();
    let results = app.execute_logout(&plans, authman_core::LogoutOptions::default());
    assert!(results[0].steps[0].success, "{:?}", results[0].steps);

    let cwd = std::path::PathBuf::from(fs::read_to_string(&record).unwrap().trim());
    assert_ne!(cwd, std::env::current_dir().unwrap().canonicalize().unwrap());
    assert!(!cwd.exists(), "{} was not removed", cwd.display());
}

/// Review #2-2: a relative `PATH` entry still works after commands moved to
/// a scratch directory, for the CLI and for what it runs.
#[cfg(unix)]
#[test]
fn relative_path_entries_survive_the_scratch_directory() {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("relpath-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (bin, interp) = (base.join("bin"), base.join("interp"));
    script(&bin, "npm", "#!/usr/bin/env authman-test-interp\n");
    script(&interp, "authman-test-interp", "#!/bin/sh\necho alice\n");

    let cwd = std::env::current_dir().unwrap();
    let relative = |p: &Path| {
        let common = cwd.ancestors().find(|a| p.starts_with(a)).unwrap();
        let ups = cwd.strip_prefix(common).unwrap().components().count();
        std::iter::repeat_n(Path::new(".."), ups).collect::<std::path::PathBuf>().join(p.strip_prefix(common).unwrap())
    };
    let home = tempfile::tempdir().unwrap();
    let env = Env::for_home(home.path()).with_path(vec![relative(&bin), relative(&interp)]);
    let reports = Authman::with(env, providers::builtin()).status(StatusOptions { verify: true });
    let npm = by_id(&reports, "npm");
    let _ = fs::remove_dir_all(&base);
    assert_eq!(npm.verified, Some(true), "{:?}", npm.notes);
}
