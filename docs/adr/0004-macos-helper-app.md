# ADR 0004: macOS Helper App: SwiftUI MenuBarExtra, built with XcodeGen from a Rust xcframework

Date: 2026-12-10 / Status: Accepted

## Context

- ADR 0001 decides that the first Helper App is a SwiftUI menu bar app on macOS that calls `authman-core` through `uniffi` (`authman-ffi`).
- The app needs an Xcode project to produce a proper `.app` bundle (Info.plist with `LSUIElement`, code signing, launch at login). A hand-maintained `.xcodeproj` is a large generated file that conflicts on every change and is hard to review in an OSS repository.
- The Rust side has to reach Swift as a static library plus generated Swift code and a C header, rebuilt whenever `authman-core` changes.
- Apps launched from Finder or at login do not inherit the shell's `PATH`; they get `/usr/bin:/bin:/usr/sbin:/sbin`. Most target CLIs live elsewhere (Homebrew, mise, the Google Cloud SDK installer, npm globals), so without help every provider looks "not installed" and logout is blocked.

## Decision

### Build

- **The Xcode project is generated with XcodeGen** from `apps/macos/project.yml`. The XcodeGen version is pinned in `mise.toml`. The generated `AuthmanHelper.xcodeproj` is not committed.
- **`apps/macos/scripts/build-core.sh`** builds `authman-ffi` as a static library, generates the Swift bindings with the crate's own `uniffi-bindgen`, and packages the library and header as `Generated/AuthmanFFI.xcframework`. `Generated/` is not committed. The Rust build uses the app's deployment target (`MACOSX_DEPLOYMENT_TARGET`, macOS 14.0).
- **mise tasks drive the whole build**: `macos:core` → `macos:project` → `macos:build` → `macos:run`. A fresh clone builds with `mise run macos:build` and nothing else installed by hand except Xcode.
- **arm64 only for now**. A universal build (adding `x86_64-apple-darwin`) waits until there is a distribution channel (see Open questions).
- **App settings**: macOS 14+ (for `@Observable`), Swift 6 language mode, `LSUIElement` (no Dock icon), App Sandbox off (ADR 0001), Hardened Runtime on, ad-hoc signing for local builds. Bundle identifier `io.github.shao1555.authman`.

### Runtime

- **The `PATH` used to find CLIs is the user's login-shell `PATH`, resolved once at startup**: the app runs `$SHELL -ilc` (interactive, so tools activated in `.zshrc`, such as mise, are included), with stdin closed and a 5-second timeout. It reads `PATH` from between markers, so anything else the shell's startup files print is ignored. Stdout is read while the shell runs, and reading stops at the closing marker or the deadline, never waiting for EOF: a background process started by a startup file can inherit the pipe and hold it open after the shell exits. These directories are appended to the search path through `AuthmanClient::new(extra_path)` (`Env::with_extra_path`), and `authman-core` passes the same search path to every CLI it runs as `PATH`, so a CLI's own dependencies resolve too (e.g. Homebrew's `npm` and its `#!/usr/bin/env node` shebang). Common install locations (`/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/share/mise/shims`, `~/google-cloud-sdk/bin`, ...) are appended as a fallback when the shell fails.
- **Refresh**: passive detection runs at startup, every 60 seconds, and whenever the menu opens. It only reads local files (a few milliseconds; ADR 0002), so this costs nothing noticeable. `--verify` runs only when the user presses "Verify".
- **Logout always shows the plan first, and runs exactly that plan**: before logging out (one provider or all), the app shows the official commands that will run, the same plan as `authman logout --dry-run`, and asks for confirmation. The plan is held in a `LogoutRequest` (ADR 0001), and the confirmed request is what runs. If a session remains afterwards, the app prepares a new request and shows it as a separate confirmation: the official commands that run again, and each token file that `--force-local` would delete. Nothing is logged out without a click (ADR 0003).
- **Nothing to log out is not a success**: a provider can look logged in only through Verify, e.g. `npm whoami` with a token from an environment variable, which passive detection deliberately skips (ADR 0002, 2.1). Its plan has no commands and no files. The app then explains that the credential is managed elsewhere and runs nothing, and `authman-core` never reports a logout that ran nothing as a success.
- **Every provider the app cannot act on is explained, with its own reason**: whenever a logout plan cannot run, the dialog shows the reason `authman-core` gives (no session in local files, the CLI missing from `PATH` with no token files to delete, or a status that could not be determined) rather than a generic message. "Log Out All" plans only sessions found in local files, so any provider listed in the menu but missing from that plan is planned by id only to get its reason; that request is never executed. When nothing can run, the app shows the reasons instead of a confirmation.
- **Log in again (ADR 0005)**: providers authman has seen, that are installed and not active, are listed under "Log in again". "Log In" opens the official login command in iTerm2 or Terminal, chosen in the settings menu.
- **Calls into Rust run off the main actor**: every `AuthmanClient` method blocks (logout runs child processes), so the app calls them in detached tasks.
- **Menu bar label**: a key icon with the number of providers whose status is `Active`. Expired sessions are listed in the menu but not counted.
- **Launch at login** is an opt-in toggle using `SMAppService.mainApp`.

| Target | Access path | Record |
|---|---|---|
| The user's shell startup files | Run once via `$SHELL -ilc` at app start, only to read `PATH` | Only `PATH` is kept; other output and stderr are discarded |
| CLI credential files, logout commands | Through `authman-core` only (ADR 0003) | Same as ADR 0003; the app shows only what `AuthmanClient` returns |

## Alternatives not taken

- **Commit a hand-maintained `.xcodeproj`**: noisy diffs and merge conflicts for every file added; XcodeGen's YAML is short and reviewable.
- **Swift Package Manager executable without an Xcode project**: simpler to build, but a bare executable is not an `.app` bundle, so Info.plist keys (`LSUIElement`), signing and `SMAppService` need extra packaging scripts that reimplement what Xcode does.
- **Tuist**: more capable than XcodeGen, but heavier than a single-target app needs.
- **Only hard-coded install locations for `PATH`**: misses per-user setups (custom prefixes, asdf, nvm, version managers configured in `.zshrc`). Kept as the fallback only.
- **A login (non-interactive) shell, `-lc`**: avoids running `.zshrc`, but mise and similar tools are usually activated there, so their CLIs would be missed.
- **Building the Rust library from an Xcode build phase**: Xcode's script sandbox and environment do not see mise's toolchain without extra setup; the mise tasks build Rust first instead.

## Consequences

- Contributors need Xcode and mise; `mise run macos:build` does the rest.
- The menu bar app and the CLI always agree, because both call the same `authman-core` code with the same rules.
- Running the user's interactive shell at startup can be slow (heavy `.zshrc`); the 5-second timeout bounds it, and the fallback directories still apply.

## Open questions

- **Distribution**: Developer ID signing, notarization, a universal binary, and how to ship (Homebrew Cask, DMG on GitHub Releases). See also ADR 0001.
- **Re-resolving `PATH`** when the user installs a CLI while the app is running (currently requires restarting the app).
- **Reminders** before sleep or screen lock ("still logged in to N services"): see ADR 0003.
