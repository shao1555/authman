# ADR 0001: Monorepo with a Rust core (uniffi) + CLI, and native Helper Apps per OS

Date: 2026-12-10 / Status: Accepted

## Context

- More and more services — `az`, `gcloud`, `aws`, `terraform`, `gh` and others — log in through the browser from a CLI and keep the session locally.
- At the end of the day, or before taking a laptop out, we want to see at a glance which CLIs still hold a login session and log out of all of them at once.
- We want a CLI that is quick to run from the terminal, and also a Helper App resident in the menu bar / system tray so that lingering logins are noticed in daily use.
- A resident app should use little memory and start cheaply; we do not want to ship Chromium, Electron or a WebView.
- It will be published as OSS (MIT license), starting on macOS, with a structure that can extend to Windows and Linux.

## Decision

- **One monorepo** holds the shared Rust core, the CLI, and the native Helper App for each OS.
- **All logic lives in Rust (`core/`)**: provider definitions, session detection, logout execution, configuration loading and output data types are shared across OSes.
- **Helper Apps use `uniffi`**. `authman-core` is bound to Swift (macOS) and C# (Windows, via `uniffi-bindgen-cs`) with `uniffi`; Linux (Rust + GTK4) links it directly without bindings.
- **The `uniffi` bindings live in a separate crate, `authman-ffi`**. `authman-core` has no `uniffi` dependency, and its types stay plain Rust; `authman-ffi` mirrors them as `uniffi::Record` / `uniffi::Enum` types with FFI-friendly fields (paths as strings, times as `SystemTime`) and exposes one object, `AuthmanClient`. `authman-ffi` also carries the `uniffi-bindgen` binary behind its `bindgen` feature.
- **Logout plans stay inside Rust**: `AuthmanClient::prepare_logout(ids)` returns an opaque `LogoutRequest` object. The caller can read its plans to show them, and passes the same object to `execute_logout(request, force_local)`. `LogoutRequest` has no foreign constructor, so the commands to run and the files to delete always come from `authman-core`, never from the caller (ADR 0003). And exactly the plan the user confirmed runs: a session signed in after the confirmation opened is not added.
- **Helper Apps are thin, built with each OS's standard UI toolkit**. No Chromium, Electron or WebView.
- **The license is MIT**.

### Directory layout

```text
authman/
├── core/                      # Rust workspace
│   ├── Cargo.toml
│   ├── authman-core/          # provider abstraction, detection / logout engine, config, types (no uniffi dependency)
│   ├── authman-cli/           # the `authman` binary (human-readable output + `--json`)
│   └── authman-ffi/           # uniffi bindings of authman-core for the Helper Apps
├── apps/
│   ├── macos/                 # SwiftUI (`MenuBarExtra`) menu bar Helper App (via uniffi; first to be built)
│   ├── windows/               # (planned) C# + WinUI 3 / tray Helper App (via uniffi-bindgen-cs)
│   └── linux/                 # (planned) Rust + GTK4 + libadwaita Helper App (links authman-core directly)
├── docs/
│   └── adr/                   # Architecture Decision Records
├── mise.toml                  # pinned tool versions (Rust, etc.)
├── LICENSE                    # MIT
└── README.md
```

### Implementation order

1. `core/authman-core` + `core/authman-cli` (make the CLI useful on its own)
2. `apps/macos` (generate `uniffi` bindings, menu bar residency, session count badge, list view, per-provider / bulk logout)
3. `apps/linux` / `apps/windows` (depending on demand and capacity)

## Alternatives not taken

- **Put the `uniffi` derive macros on `authman-core` itself**: no mirror types to maintain, but every CLI build would compile `uniffi`, and the core types would be shaped by FFI constraints (no `PathBuf`, no `chrono`).
- **The Helper App calls `authman --json` as a subprocess**: lighter to start with, but it costs a child process on every periodic check, and bundling the binary and resolving its path for a standalone Helper App distribution is awkward, so we chose `uniffi`. (The CLI's `--json` output remains available for scripting.)
- **Electron / Tauri**: too large a footprint for a resident utility, and we do not want a Chromium / WebView dependency.
- **macOS only, entirely in Swift**: fastest to build, but it raises the bar for using the CLI on its own, for expanding to Linux / Windows, and for OSS contributions (especially new providers).
- **Separate repositories for the CLI and the Helper Apps**: keeping types, `uniffi` bindings and release versions in sync would cost too much, so everything stays in one monorepo.

## Consequences

- The `authman` CLI can be distributed on its own via Homebrew / `cargo install` / GitHub Releases, which serves users who do not install a Helper App.
- The macOS Helper App needs to run other CLIs and access `~/.aws`, `~/.azure` and so on, so App Sandbox is disabled (distribution via Homebrew Cask / DMG).
- A change to a public type in `authman-core` needs the matching change in `authman-ffi`'s mirror types. Removing or renaming a field, or adding a `Status` variant, breaks the `From` conversions at compile time; a new field is not caught and must be mirrored by hand.
- Building the CLI (`cargo install`, Homebrew) does not compile `uniffi` or its proc macros.
- A pull request adding a provider only touches `core/authman-core` (or a custom definition), and the change reaches the CLI and every OS's Helper App.

## Open questions

- **Notarization of macOS builds**: when to add Developer ID signing and notarization to CI.
