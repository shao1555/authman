//! `authman`: list and log out of CLI login sessions.

use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;

use authman_core::{Authman, LogoutOptions, LogoutPlan, LogoutResult, ProviderReport, Status, StatusOptions};
use clap::{Args, Parser, Subcommand};

mod table;

#[derive(Parser)]
#[command(name = "authman", version, about = "List and log out of CLI login sessions (aws, az, gcloud, gh, ...)")]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show which CLIs have login sessions (default).
    Status(StatusArgs),
    /// Log out with each CLI's official logout command.
    Logout(LogoutArgs),
    /// Log in again with the official command, in this terminal. Without
    /// arguments, list the logins authman has seen.
    Login(LoginArgs),
    /// Find credentials other programs can read without asking you. Without
    /// options, run every audit available. Values are never read.
    Audit(AuditArgs),
    /// List the supported providers.
    Providers {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Default)]
struct StatusArgs {
    /// Print JSON.
    #[arg(long)]
    json: bool,
    /// Also run each CLI's official status command (slower, may use the network).
    #[arg(long)]
    verify: bool,
    /// Include providers that are not installed.
    #[arg(long, short)]
    all: bool,
}

#[derive(Args)]
struct LogoutArgs {
    /// Provider ids (see `authman providers`).
    #[arg(conflicts_with = "all", required_unless_present = "all")]
    providers: Vec<String>,
    /// Every provider that has a session.
    #[arg(long)]
    all: bool,
    /// Show what would run or be deleted, and do nothing.
    #[arg(long, short = 'n')]
    dry_run: bool,
    /// If a session remains after the official command, delete its token files.
    #[arg(long)]
    force_local: bool,
    /// Do not ask for confirmation.
    #[arg(long, short)]
    yes: bool,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct AuditArgs {
    /// Keychain items any process can read without a prompt (macOS).
    #[arg(long)]
    keychain: bool,
    /// Credential files any process can read (not implemented yet).
    #[arg(long)]
    file: bool,
    /// Credentials in environment variables and configuration (not implemented yet).
    #[arg(long)]
    env: bool,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct LoginArgs {
    /// Provider id (see `authman login` for the ones authman has seen).
    provider: Option<String>,
    /// Profile, host or registry, as listed by `authman login`.
    target: Option<String>,
    /// Print the command and do nothing.
    #[arg(long, short = 'n')]
    dry_run: bool,
    /// Remove the provider (or only the target) from the list instead.
    #[arg(long, conflicts_with = "dry_run")]
    forget: bool,
    /// Print JSON (list only).
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let app = Authman::new();
    match cli.command.unwrap_or(Cmd::Status(StatusArgs::default())) {
        Cmd::Status(a) => status(&app, &a),
        Cmd::Logout(a) => logout(&app, &a),
        Cmd::Login(a) => login(&app, &a),
        Cmd::Audit(a) => audit(&a),
        Cmd::Providers { json } => providers(&app, json),
    }
}

fn status(app: &Authman, a: &StatusArgs) -> ExitCode {
    let reports = app.status(StatusOptions { verify: a.verify });
    if let Err(e) = app.remember(&reports) {
        eprintln!("warning: could not update the list of seen logins: {e}");
    }
    if a.json {
        print_json(&reports);
        return ExitCode::SUCCESS;
    }
    let shown: Vec<&ProviderReport> = reports.iter().filter(|r| a.all || r.status != Status::NotInstalled).collect();
    print!("{}", table::status_table(&shown));
    let active = reports.iter().filter(|r| r.status == Status::Active).count();
    let expired = reports.iter().filter(|r| r.status == Status::Expired).count();
    println!();
    println!("{active} active, {expired} expired. Run `authman logout --all --dry-run` to see what logout would do.");
    ExitCode::SUCCESS
}

fn logout(app: &Authman, a: &LogoutArgs) -> ExitCode {
    let ids = if a.all { Vec::new() } else { a.providers.clone() };
    let plans = match app.plan_logout(&ids) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    if plans.is_empty() {
        if a.json {
            print_json(&Vec::<LogoutResult>::new());
        } else {
            println!("Nothing to log out.");
        }
        return ExitCode::SUCCESS;
    }

    if a.dry_run {
        if a.json {
            print_json(&plans);
        } else {
            print_plans(&plans, a.force_local);
            println!("\n(dry run: nothing was changed)");
        }
        return ExitCode::SUCCESS;
    }

    if !a.yes {
        if !std::io::stdin().is_terminal() {
            eprintln!("error: refusing to log out without confirmation; pass --yes");
            return ExitCode::from(2);
        }
        print_plans(&plans, a.force_local);
        eprint!("\nProceed? [y/N] ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        let _ = std::io::stdin().lock().read_line(&mut line);
        if !matches!(line.trim(), "y" | "Y" | "yes") {
            eprintln!("Aborted.");
            return ExitCode::from(1);
        }
    }

    let results = app.execute_logout(&plans, LogoutOptions { force_local: a.force_local });
    if a.json {
        print_json(&results);
    } else {
        print_results(&results, a.force_local);
    }
    if results.iter().all(LogoutResult::success) { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

fn login(app: &Authman, a: &LoginArgs) -> ExitCode {
    let Some(id) = &a.provider else {
        let known = match app.known_logins() {
            Ok(k) => k,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };
        if a.json {
            print_json(&known);
        } else if known.is_empty() {
            println!("authman has not seen any login yet. Logins appear here after `authman status` finds them.");
        } else {
            for k in &known {
                println!("{:<12} {}", k.id, k.name);
                for t in &k.targets {
                    println!("  {} {t}", k.target_kind.to_lowercase());
                }
            }
            println!("\nRun `authman login <provider> [target]` to log in again.");
        }
        return ExitCode::SUCCESS;
    };

    let target = a.target.as_deref();
    if a.forget {
        return match app.forget(id, target) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => {
                eprintln!("error: not in the list");
                ExitCode::from(1)
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        };
    }
    let cmd = match app.login_command(id, target) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    if a.dry_run {
        println!("{cmd}");
        return ExitCode::SUCCESS;
    }
    eprintln!("running: {cmd}");
    match app.run_interactive(&cmd) {
        Ok(Some(0)) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(code.and_then(|c| u8::try_from(c).ok()).filter(|c| *c != 0).unwrap_or(1)),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn audit(a: &AuditArgs) -> ExitCode {
    let planned: Vec<&str> =
        [(a.file, "--file"), (a.env, "--env")].into_iter().filter_map(|(on, flag)| on.then_some(flag)).collect();
    if !planned.is_empty() {
        eprintln!("error: `authman audit {}` is not implemented yet", planned.join(" "));
        return ExitCode::from(2);
    }
    // No option: every audit that is implemented.
    let keychain = a.keychain || !(a.file || a.env);
    let mut report = serde_json::Map::new();
    if keychain {
        match authman_core::keychain::audit() {
            Ok(k) if a.json => {
                report.insert("keychain".into(), serde_json::to_value(&k).expect("serializable"));
            }
            Ok(k) => print!("{}", table::keychain(&k)),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        }
    }
    if a.json {
        print_json(&report);
    }
    ExitCode::SUCCESS
}

fn providers(app: &Authman, json: bool) -> ExitCode {
    let list: Vec<serde_json::Value> =
        app.providers().map(|p| serde_json::json!({ "id": p.id(), "name": p.name(), "binary": p.binary() })).collect();
    if json {
        print_json(&list);
    } else {
        for p in app.providers() {
            println!("{:<12} {:<40} ({})", p.id(), p.name(), p.binary());
        }
    }
    ExitCode::SUCCESS
}

fn print_plans(plans: &[LogoutPlan], force_local: bool) {
    for p in plans {
        println!("{} ({})", p.id, p.name);
        if let Some(b) = &p.blocked {
            println!("  ! {b}");
        } else {
            for c in &p.commands {
                println!("  run     {c}");
            }
        }
        if p.local_files.is_empty() {
            if force_local {
                println!("  (no token files to delete)");
            }
        } else {
            let verb = if force_local { "delete  " } else { "keep    " };
            for f in &p.local_files {
                println!("  {verb}{}", f.display());
            }
            if !force_local {
                println!("  (files are deleted only with --force-local, if a session remains)");
            }
        }
    }
}

fn print_results(results: &[LogoutResult], force_local: bool) {
    for r in results {
        let mark = if r.success() { "ok" } else { "!!" };
        println!("{mark} {} -> {}", r.id, r.remaining);
        for s in &r.steps {
            let outcome = match (&s.error, s.exit_code) {
                (Some(e), _) => e.clone(),
                (None, Some(c)) => format!("exit {c}"),
                (None, None) => "killed by signal".into(),
            };
            println!("   {} {} ({outcome})", if s.success { "✓" } else { "✗" }, s.command);
        }
        for f in &r.deleted_files {
            println!("   deleted {}", f.display());
        }
        for e in &r.delete_errors {
            println!("   failed to delete {e}");
        }
        if let Some(reason) = &r.skipped {
            println!("   nothing was done: {reason}");
        } else if !r.success() && !force_local {
            println!("   a session remains; retry with --force-local to delete its token files");
        }
    }
}

fn print_json<T: serde::Serialize + ?Sized>(v: &T) {
    println!("{}", serde_json::to_string_pretty(v).expect("serializable"));
}
