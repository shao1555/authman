# ADR 0006: Lock CLI credentials while they are not in use

Date: 2026-12-10 / Status: Proposed

## Context

- **Logging out (ADR 0002) is safe but costly.** Every morning the user logs in again, through browsers, device codes and MFA. So people stay logged in all day, and often for weeks.
- **The main threat is code running as the user.** The OS treats every process of a user alike. Code from the following sources runs as the user:
  - npm `postinstall` scripts and other supply-chain code
  - editor extensions
  - AI coding agents driven by prompt injection
  - malware
- **That code can read credentials in place.** The credentials sit as plaintext files or in Keychain items that `/usr/bin/security` reads without asking: `~/.aws`, `~/.azure`, `~/.config/gcloud`, `~/.codex/auth.json`, the `gh:github.com` and `Claude Code-credentials` items. Such code can steal the credentials. It can also use them through the official CLIs (`gh`, `docker push`, `codex -p "…"`, or an MCP server reached through an AI CLI) without stealing anything.
- **Platform protections do not cover these CLIs.**
  - Sandbox containers and data-protection Keychain items need an app identity. CLIs installed with pip, npm or Homebrew have none.
  - Many Keychain items trust a general-purpose tool, so any process can read them. On the author's Mac (macOS 27.2):
    - `gh` and Claude Code items trust `/usr/bin/security`.
    - `ksm` items trust the Homebrew Python interpreter.
    - Microsoft Graph PowerShell items trust `pwsh`.
- **What was checked on macOS 27.2 before writing this:**
  - **Keychain round trip:** a `gh` Keychain item was moved into an encrypted file and restored. The value and ACL came back identical, and no prompt appeared on the way out.
  - **Secure Enclave key in an unsigned binary:** an ad-hoc signed binary can create and use a Secure Enclave key. One Touch ID approval covers several key operations, and the dialog shows a reason the app supplies.
  - **Lid closed:** with the MacBook lid closed and no Touch ID, the login password works instead.
- ADR 0003 rejected an authman vault for v1: it would make authman a high-value secret store. This ADR revisits that, for the reasons above and because of how the vault is keyed (ADR 0008). The encrypted vault is useless without this Mac's Secure Enclave and the user's presence.

## Decision

- **A provider can be locked**: its credentials are moved out of the places the CLI reads them, into an encrypted vault. While locked, the provider looks logged out to its CLI and to any other program. Nothing is revoked, so unlocking puts the user back where they were, with no new login.
  - ADR 0007 defines how each provider's credentials are moved out and back. ADR 0008 defines the vault key.
- **Locking needs no confirmation, unlocking needs the user**:
  - Locking encrypts to a public key, so it can happen at any time without a prompt, including automatically.
  - Unlocking needs the Secure Enclave key, which needs Touch ID or the login password (ADR 0008).
- **Unlock one provider at a time, lock all at once**:
  - Menu: each provider has Lock or Unlock. "Lock All" at the top locks every unlocked provider with no prompt.
  - Unlocking several providers in one action asks once.
  - CLI:
    - `authman lock <provider>…`
    - `authman lock --all`
    - `authman unlock <provider>… [--for <duration>]`: the Helper App asks for approval. Available once the Helper App and the CLI can check each other's signature (ADR 0008).
- **Automatic locking**: the Helper App locks every provider:
  - when the screen locks or the Mac sleeps
  - when the Helper App starts (the state after a reboot or crash is locked)
  - when an unlock's duration (`--for`, or the default from settings) runs out

  Without the Helper App, the CLI locks expired unlocks the next time it runs.
- **A new status, `Locked`**: a provider whose vault exists is reported as `Locked`, with the time it was locked. Detection does not read the vault.
  - The Helper App offers Unlock for it, not "Log in again" (ADR 0005).
  - Forget is refused for a locked provider, as for one still logged in.
- **No credential is ever lost by locking or unlocking**:
  - **Lock:** in this order:
    1. Write the vault through a temporary file, with `fsync` and rename, mode `0600` in a `0700` directory.
    2. Check that it is a complete age file for the expected recipient.
    3. Only then remove the originals.

    If removing an original fails, the provider is reported as partly locked, and Unlock restores it.
  - **Unlock:** in this order:
    1. Decrypt in memory.
    2. Restore every item.
    3. Delete the vault only after all items are back.

    A cancelled or failed authentication changes nothing.
- **A login made while locked wins**: the user may log in again while a provider is locked. If the original location then holds a live session (ADR 0002 detection), unlocking keeps the new session and discards the vault's copy of that item. If it holds nothing usable, the vault's copy is restored. Example of nothing usable: an empty database that the CLI recreated.
- **Logging out a locked provider unlocks it first**, so that the official logout command can revoke the token on the server. Deleting only the vault is offered separately as "Discard", which says that nothing is revoked.
- **What locking does not protect** (to be stated in the README):
  - Credentials that were copied before the lock.
  - Processes that already hold a token in memory, for example a running CLI session.
  - Anything while the provider is unlocked.
  - Credentials authman does not manage (ADR 0007).

  Locking also never revokes anything.

| Target | Access path | Record / output |
|---|---|---|
| Credentials being locked or unlocked | Read and written by `authman-core` (files, entries) or through `security` and credential helpers (ADR 0007). Held in memory only for the operation, then zeroed | Values never appear in output, logs or the UI (ADR 0003). The vault holds them only encrypted |
| Vault files (`vault/<provider>.age`) | Written on lock; decrypted on unlock by the Helper App after user presence (ADR 0008) | Encrypted payload. Outside the encryption: the provider id, the key generation and the lock time only |
| Item names inside the vault (paths, Keychain service and account) | Encrypted with the values | Not visible while locked, so no account names are stored in plaintext (ADR 0005) |

## Alternatives not taken

- **Logging out and in again (ADR 0002, ADR 0005)**: stays available and is the only option that revokes tokens. It is too costly to do every time the user steps away.
- **Blocking execution of the CLIs (Endpoint Security)**:
  - It does not stop programs that read the files directly; boto3 reads `~/.aws` without the `aws` binary.
  - It cannot stop general-purpose tools such as `security` and Python.
  - It needs an entitlement Apple grants to security vendors.
- **Serving credential files from a FIFO**: CLIs replace their files through a temporary file and rename, use SQLite, and hang when no one is writing to the FIFO.
- **A virtual file system (FSKit, macFUSE)**: it would keep plaintext off the disk even while unlocked. But it is much more work, and it does not stop the official CLI from being run either. It is left for later.
- **Relying on a separate keychain file locked with its own password**: CLIs do not search it, and unlocking needs a typed password, not Touch ID.

## Consequences

- **ADR 0003 is rewritten when this is accepted:**
  - The vault alternative is removed.
  - authman may hold secret values in memory during lock and unlock, never output them, and store them only encrypted.
  - The vault files are added to its table.
- **ADR 0002:** gains the `Locked` status.
- **ADR 0005:** locked providers are not offered for login.
- **The Helper App** watches screen-lock and sleep notifications and runs unlock timers.
- **Locking is macOS-first.** The core keeps the key behind an interface (ADR 0008), so that other platforms can add their own.

## Open questions

- The default unlock duration: until the screen locks, or a fixed time such as 8 hours.
- Whether to refuse locking while a CLI has the files open, for example gcloud's SQLite database during a command, or to retry later.
- Whether to show a notification when something tries to use a locked provider. authman cannot see this without a virtual file system.
