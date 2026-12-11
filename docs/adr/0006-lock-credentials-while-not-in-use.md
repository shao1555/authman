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
- **What a same-user attacker can already do** sets the bar. Code running as the user can read, replace or delete the credential files and the Keychain items that trust `security` directly. It can also run the official CLIs. Locking cannot take that away while a provider is unlocked. What locking adds, and what authman must never undo, is:
  - While locked, nothing usable is left where the CLIs look.
  - authman never writes outside the places its provider definitions name.
  - authman never reports a provider as locked while usable credentials remain.
  - authman never discards a credential through its own failure, a crash, or tampered state it can detect.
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
    - `authman lock <provider>…`: the CLI locks only with a recipient it can verify (ADR 0008).
    - `authman lock --all`
    - `authman unlock <provider>… [--for <duration>]`: the Helper App asks for approval. Available once the Helper App and the CLI can check each other's signature (ADR 0008).
- **Automatic locking**: the Helper App locks every provider:
  - when the screen locks or the Mac sleeps
  - when the Helper App starts (the state after a reboot or crash is locked)
  - when an unlock's duration (`--for`, or the default from settings) runs out

  Without the Helper App, the CLI locks expired unlocks the next time it runs.
- **New statuses, `Locked` and `Partly locked`**: a provider is `Locked` only when its vault is committed and detection confirms that none of its credentials remain in place. If a vault exists and credentials remain (a lock interrupted after the vault was written, or items that cannot be moved, see ADR 0007), it is `Partly locked`, and the next lock finishes the job. Detection does not read the vault.
  - The Helper App offers Unlock for it, not "Log in again" (ADR 0005).
  - Forget is refused for a locked provider, as for one still logged in.
- **No credential is ever lost by locking or unlocking**:
  - **One operation per provider at a time.** Lock, unlock and discard take an exclusive lock on `vault/<provider>.lock`, whether they run in the CLI or the Helper App. Each step is recorded in a journal, `vault/<provider>.state`, written atomically before the step runs. The steps are `locking`, `vault-committed`, `locked`, `unlocking` and `restored`.
  - **A provider's vault is a set of segments, never rewritten.** Each lock writes a new segment, `vault/<provider>/<sequence>.age`, holding only what that lock took. A committed segment is never replaced or rewritten. It is deleted only when every record in it has been restored, or replaced by a newer copy of the same merge unit that has been restored. Appending needs only the public key, so a lock never needs the decryption key to keep earlier items.
  - **Every segment is committed to before anything is removed** (ADR 0008): its hash, provider, key generation and operation id go into protected state, and unlock and recovery refuse a segment that is not there.
  - **Lock:** in this order:
    1. Check the recipient and its generation against the enrolled key (ADR 0008). On a mismatch, stop and leave everything in place.
    2. Take a consistent snapshot of every item (ADR 0007). Defer the lock if that is not possible, for example while a CLI is writing its database.
    3. Write a new segment through a temporary file, with `fsync` and rename, mode `0600` in a `0700` directory, and record its commitment (ADR 0008). Journal: `vault-committed`.
    4. Remove each original, but only after confirming that it is unchanged since the snapshot. If it changed (a token refresh, a new login), leave it in place, and let the retry snapshot it into another new segment (step 2). Earlier segments stay as they are, so items already removed are never dropped.
    5. Confirm by detection that nothing usable remains. Journal: `locked`.
  - **Recovery:** an operation found in an intermediate step (after a crash, or an earlier failure) is finished or reported, never assumed.
    - `vault-committed` with originals still present is `Partly locked`, and the next lock resumes at step 4. An original that changed since its segment was written is locked into a new segment.
    - `unlocking` resumes the restore from the vault, which still exists.
  - **Unlock:** in this order:
    1. Authenticate for the named providers (Touch ID or the login password), then decrypt every committed segment in memory, oldest first. A newer segment's copy of a merge unit replaces an older one.
    2. Verify the payload: each segment's commitment, the destination list's signature, each record's slot, and the account in each record (ADR 0008).
    3. If there are new destinations or accounts, ask the user to confirm them in authman's own window, which lists them. Nothing is written before this answer. Cancelling here keeps every segment, and the provider stays locked.
    4. Restore every approved item to its destination, merging with anything written while locked (next point). Each restore is verified (for Keychain items, the ACL read-back in ADR 0007).
    5. Journal: `restored`, only when every approved item is back and verified.
    6. Delete segments only once all their records are restored or replaced. Records the user did not approve, and records whose restore failed verification, stay in the vault, and the provider is `Partly locked`.

    A cancelled or failed authentication changes nothing.
  - **Acceptance tests:**
    - Interrupt a lock after the vault rename and after each removal, then run `status` and lock again. Expect `Partly locked`, then `Locked`, with no credential lost.
    - Lock A and B, remove A, change B, crash, then lock again and unlock. Expect A and the changed B both back.
    - Start a gcloud write just as a lock checks for open files and renames the database. Expect the committed update to be either in the vault or in the new database, never lost.
    - Restore a Keychain item whose ACL read-back differs. Expect the item removed again, the record kept, and `Partly locked`.
    - Interrupt an unlock after each restore. Expect the next unlock to finish it.
- **Logins made while locked are merged, per account**: the user may log in again while a provider is locked.
  - Each store has a merge unit, defined in ADR 0007: a file, an account's row, a cache entry, a host, or a Keychain item.
  - On unlock, a unit that exists in both places keeps the new one; a unit only in the vault is restored. Example: gcloud accounts A and B in the vault, and C logged in while locked, gives A, B and C.
  - A store with no safe merge (for example a file format authman cannot parse) is a conflict. The vault is kept, nothing in place is overwritten, and the user chooses: keep the new login and discard the vault's copy, or replace it.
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
| Vault segments (`vault/<provider>/<sequence>.age`) and their journals, commitments and signed destination lists | Written on lock; decrypted on unlock by the Helper App after user presence (ADR 0008) | Encrypted payload. Outside the encryption: the provider id, the key generation, the lock time, the journal step, and the signed destination list (ADR 0008), which names paths and Keychain services, not values |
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
- How long to keep retrying a deferred lock, and how to tell the user that a provider could not be locked yet.
- Whether to show a notification when something tries to use a locked provider. authman cannot see this without a virtual file system.
