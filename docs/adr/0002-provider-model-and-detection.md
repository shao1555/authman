# ADR 0002: Provider model, passive-first detection, and official-command-first logout

Date: 2026-12-10 / Status: Accepted

## Context

- CLIs that hold login sessions span cloud (`aws`, `az`, `gcloud`), IaC (`terraform`), Git / packages (`gh`, `docker`, `npm`), SaaS (`stripe`, `firebase`, `wrangler`), AI CLIs and more.
- Each CLI stores credentials in its own place and format (a config directory under home, XDG config, the OS keychain, SQLite, ...).
- If a resident menu bar app checks status periodically by launching every CLI in the background each time, it becomes heavy and depends on the network.
- On the other hand, for some CLIs simply deleting local files at logout does not revoke the token on the server. And deleting profile configuration files breaks the user's environment.

## Decision

### 1. Provider status model

Each provider returns one of these statuses.

| Status | Meaning |
|---|---|
| `Active` | A valid login session exists (with metadata such as account name, profile and expiry) |
| `Expired` | Caches or tokens remain, but local checks show they have expired |
| `LoggedOut` | The CLI is installed but there is no login session |
| `NotInstalled` | Neither the CLI nor its credential files were found |
| `Unknown` | Cannot be determined (insufficient permissions, unknown format, ...; a reason is attached) |

### 2. Detection: passive first, online verification with `--verify`

- **Normal mode (default)**: read the presence, timestamps and expiry of token / cache files and known metadata directly from Rust (fast, works offline, no side effects).
- **Strict mode (`--verify`)**: run each CLI's official status command (e.g. `gh auth status`, `az account show`, `gcloud auth list`) to check validity.
- **`--verify` only uses status commands that do not print tokens**: commands that may print a token to stdout (e.g. `gcloud auth application-default print-access-token`, `az account get-access-token`, `stripe config --list`) are not used, even if their output would be discarded (ADR 0003). Commands whose result cannot be trusted (those that exit 0 even when logged out, or that only check the default profile) are not used either. Providers without a safe and reliable status command return only the passive detection result, even with `--verify`. In v0.1 these four have a status command:

| Provider | Status command | Logged in when |
|---|---|---|
| `az` | `az account show --output none` | exit code 0 |
| `gcloud` | `gcloud auth list --filter=status:ACTIVE --format=value(account)` | exit code 0 and non-empty output |
| `gh` | `gh auth status` | exit code 0 |
| `npm` | `npm whoami` (default registry only) | exit code 0 and non-empty output |

  Status commands run with a timeout. Their stdout is drained without being kept, and reading stops at most 2 seconds after the command exits, even if a background process it started still holds the pipe. On Unix the pipe is closed before the call returns, so nothing (thread or file descriptor) outlives it; this matters for the long-running Helper App. The non-Unix fallback reads on a separate thread, which can outlive the call while such a background process holds the pipe; it reports output as soon as it sees the first non-whitespace byte, so the result does not depend on when the pipe closes.

  These have none: `aws` (`aws sts get-caller-identity` only checks the default profile), `gcloud-adc` and `stripe` (their only commands print tokens), `firebase` and `wrangler` (exit 0 even when logged out), `terraform` and `docker` (no status command).

### 2.1 Credentials passed in environment variables are only shown

- When `AWS_ACCESS_KEY_ID`, `GH_TOKEN`, `GITHUB_TOKEN`, `GOOGLE_APPLICATION_CREDENTIALS`, `CLOUDFLARE_API_TOKEN`, `STRIPE_API_KEY` or similar are set, only the **variable name** is shown as a note (`notes`). The value is not read.
- They are not counted as sessions and do not affect the status (`Active`, etc.). They are not logout targets either: environment variables are set outside authman's child processes (in shell configuration and the like), and authman cannot remove them.
- Static access keys in `~/.aws/credentials` are treated the same way: only the names of profiles that have keys are shown as a note (the file is configuration and is not deleted; see 3).

### 2.2 ADC is a separate provider, `gcloud-adc`

- `gcloud` user credentials (`credentials.db`) and Application Default Credentials (`application_default_credentials.json`) are shown as separate providers, `gcloud` and `gcloud-adc`.
- Reason: they are stored in different places and have different logout commands (`gcloud auth revoke --all` and `gcloud auth application-default revoke`), and there are times you want to log out of only one (e.g. keep ADC for a local app and log out of the CLI only). The CLI itself (`gcloud`) is shared, so both use the `gcloud` binary to decide whether they are installed.

### 3. Logout: official command first, then confirm nothing remains

- **Default behavior**: run the official logout command each CLI provides (e.g. `gcloud auth revoke --all`, `az logout`, `aws sso logout`, `terraform logout`, `gh auth logout`).
- **For `az`, also run `az account clear` after `az logout`**: after running `az logout --username <user>` for each account, `az account clear` also removes the subscription list in `azureProfile.json`. With `az logout` alone, subscriptions of accounts whose tokens are gone remain, and the user still looks logged in to `az account list` and other tools. `az account clear` removes only the subscription cache and tokens; settings such as `~/.azure/config` are kept.
- **Commands run in a private, empty working directory**: every status and logout command runs in a new directory under the temporary directory (mode `0700`), removed when the command returns. The Helper App's own working directory is `/`, where a CLI that writes a log next to itself fails (firebase-tools exits on `firebase-debug.log` before logging out), and running in a project directory could let its settings (`.npmrc`, `.firebaserc`) change what the command does. Commands also get the search path as `PATH` (ADR 0004). Relative entries in that path are resolved against authman's own working directory when the environment is built, so they still point to the same place from the scratch directory. The interactive `authman login` is the exception: it runs where the user is.
- **Configuration files are never deleted**: configuration and profile settings such as `~/.aws/config` and `~/.gitconfig` are out of scope; only **login sessions, tokens and caches** are handled.
- **Dry run**: `authman logout --all --dry-run` shows in advance what would be run and deleted.
- **A logout that did nothing is not a success**: when a provider has no session in its local files, its plan has no commands and no files and says why. The result is reported as skipped, with the reason, never as a successful logout.
- **Offline / fallback**: if an official command fails (network error, etc.), files are not deleted automatically; the failure is reported as an error, and local caches are deleted only with an explicit option (e.g. `--force-local`).

### 4. Hybrid of built-in and custom definitions

- Major, widely used CLIs are built into `authman-core` as Rust implementations of the `Provider` trait.
  - **v0.1 initial targets**: `aws` (SSO), `az`, `gcloud`, `gcloud-adc` (see 2.2), `terraform`, `gh`, `docker`, `firebase`, `wrangler`, `stripe`, `npm`
- To support users' in-house CLIs and new AI CLIs, declarative custom provider definitions can be placed in `~/.config/authman/providers/*.toml` (v0.2 or later).

## Alternatives not taken

- **Detect only by running external CLI commands**: launching 10 CLIs every time takes seconds, and the startup cost of Python / Node CLIs makes resident monitoring heavy.
- **Log out only by deleting files**: server-side token revocation does not happen, and CLIs that store credentials in the keychain cannot be handled.
- **Implement everything as YAML/TOML definitions**: complex formats such as SQLite (`gcloud`'s `credentials.db`, etc.), the MSAL cache (`az`) and OS keychain lookups cannot be handled, so built-in providers are written in Rust.
- **Fold ADC into the `gcloud` provider**: the list would be shorter, but user credentials and ADC could no longer be logged out of separately (2.2).
- **Make credentials in environment variables a logout target too**: authman cannot change the environment of the shell or parent process, so reporting "logged out" while they remain usable would be misleading (2.1).
- **Use status commands that print tokens for `--verify`, discarding their output**: we want to avoid child process output carrying tokens through memory and pipes at all (2, ADR 0003).

## Consequences

- The menu bar app can refresh every provider's status in tens of milliseconds.
- Each provider can have test fixtures (a fake home directory), so unit tests need no real accounts.
- Supporting a new CLI takes one file (one provider implementation), which makes OSS contributions easy to accept.

## Open questions

- How far keychain-dependent tools such as `git-credential-manager` and `docker-credential-osxkeychain` can be detected passively without triggering the macOS keychain access prompt (needs investigation).
- `--verify` for `aws`: how to check each SSO session (e.g. run `aws sts get-caller-identity` once per profile).
