# ADR 0003: Security policy and credential handling

Date: 2026-12-10 / Status: Accepted

## Context

- `authman` touches credential files and session data for many cloud and SaaS services on the user's local machine.
- A "tool that cleans up sessions for security" defeats its own purpose if it leaks tokens into logs or makes unintended network connections.
- To earn users' trust as OSS, the design must make clear — and guarantee — what it reads, what it does not read, and that it sends nothing anywhere.

## Decision

- **Secret values are never output or retained**: the **raw values** of access tokens, refresh tokens, API keys and private keys never appear, under any circumstances, in standard output, JSON output, error messages, logs, or the Helper App UI.
- **Only metadata is handled**: what may be shown or output is limited to the provider name, status (`Active`, etc.), account identifiers (e-mail address or user name), tenant / profile names, expiry, and the paths of the files read.
- **No telemetry or network connections of its own**: `authman` itself sends no telemetry, makes no auto-update connections and calls no external APIs. The only network traffic is what each CLI's official command does when run by `--verify`, `logout` or `login` (ADR 0005).
- **The scope of reading and deleting is explicit**:

| Target | Access path | Record / output |
|---|---|---|
| Each CLI's local credential files / caches | Read by `authman-core` to determine status (metadata extraction only) | Token values are discarded immediately, even in memory, and never appear in logs, JSON or the UI |
| OS keychain / Credential Manager | Through the official CLI commands, or an existence check only | Secret values are not retrieved, as a rule |
| Keychain items' access control (ADR 0009) | Read through the Security framework by `authman audit --keychain`: trusted applications and partitions, never `kSecReturnData` | Service, account, trusted tools and keychain path only |
| Each CLI's official `logout` / `revoke` commands | Run by `authman` as child processes (only when `logout` is explicitly run) | Only the command run, its exit code and success are recorded (raw output is suppressed by default, as stdout may contain tokens) |
| `known-logins.json` (ADR 0005) | Written by `authman-core` when a login is seen; mode `0600` | Provider ids and login targets (profile, host, registry) only: no account names, URLs of SSO portals or tokens |
| File deletion with `--force-local` | Only with the explicit option, limited to the token files the provider defines | Only the paths of the deleted files are shown (can be checked in advance with `--dry-run`) |

## Alternatives not taken

- **Stashing and restoring tokens in an authman vault (temporary lock / unlock)**: convenient, but it would turn `authman` itself into a high-value secret store and greatly widen the attack surface. It also overlaps with existing secret managers such as 1Password, so it is out of scope for v1.
- **Automatic forced logout in the background (without confirmation)**: it risks unintentionally breaking a deploy or build in progress, so automatic execution is disabled by default (notification reminders may be considered later).

## Consequences

- In `authman-core`'s type design, public types (`Session`, `ProviderReport`, etc.) have no field that could hold a token string at all, which prevents leaks structurally.
- This is the baseline for security reviews and for writing the OSS `SECURITY.md`.

## Open questions

- Whether the Helper App should have a reminder that notifies "you are still logged in to N services" before macOS sleeps or when the screen locks.
- Review and test rules to make sure debug logging (`RUST_LOG=debug`, etc.) never dumps file contents.
