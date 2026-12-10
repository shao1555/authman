# ADR 0008: Vault key in the Secure Enclave, unlocked with Touch ID or the login password

Date: 2026-12-10 / Status: Proposed

## Context

- Locking (ADR 0006) must work without the user and at any time; unlocking must need the user. The key has to be one that copying files cannot steal.
- **What was checked on macOS 27.2 (MacBook, Apple silicon):**
  - **An ad-hoc signed binary with no Team ID can use the Secure Enclave.** It can create a CryptoKit Secure Enclave P-256 key-agreement key with the access control `privateKeyUsage` + `userPresence`, keep it as its `dataRepresentation`, and use it later. No entitlement is needed.
  - **The dialog shows the caller's reason.** It reads "<app> で次の操作を実行しようとしています: <reason>", using the `localizedReason` of the `LAContext` passed in.
  - **One approval covers many operations.** One authenticated `LAContext` covered several key operations, also when the key was reloaded from its data. A new `LAContext` asks again.
  - **Cancel is clean.** It fails with `LAError.userCancel` (-2), and nothing is decrypted.
  - **The password works when Touch ID cannot.** With the lid closed and no Touch ID keyboard, the login password works instead of Touch ID.
- **Why not use age-plugin-se as is:** age-plugin-se works, but its dialog always says "age-plugin-se を認証する必要があります", and it asks once per file because each decryption is a new process.
- **The key data is not tied to authman.** Any process of the same user that reads it can ask the Secure Enclave to use it. That shows the same kind of dialog, with any app name and reason it chooses. Without the user's approval it still gets nothing.
- **A Team ID would bind the key to authman.** A Developer ID with a Team ID would let the key live in the Keychain under an access group that only authman can use. The project may move to the author's employer, whose Team ID would sign it. That is not decided yet.

## Decision

- **Vault format**: one [age](https://age-encryption.org) v1 file per provider, encrypted to the vault key's public key. `authman-core` encrypts, so the CLI can lock without the Helper App. The payload is authman's own record of the items (ADR 0007), assembled in memory and zeroed after use.
- **The vault key**:
  - It is a Secure Enclave P-256 key-agreement key, created by the Helper App on first use.
  - Access control: `privateKeyUsage` + `userPresence`, which means Touch ID or the login password, and an Apple Watch where macOS allows it.
  - Never biometry only: users who work with the lid closed would be locked out.
- **The public key** (the age recipient) is stored in the state directory (ADR 0005). Locking needs only this.
- **Only the Helper App decrypts**:
  - It asks once per user action, with an `LAContext` whose reason names the providers, for example "Unlock AWS CLI and GitHub CLI".
  - It uses that context for every vault in the action, then invalidates it.
  - It never keeps an authenticated context for later.
- **`authman unlock` in the CLI asks the Helper App** through a local channel only the user can reach. The Helper App shows the dialog. Without the Helper App running, the CLI says that unlocking needs it. The CLI never receives a secret: the Helper App writes the credentials back itself.
- **Both ends check each other's code signature, by Team ID**:
  - The Helper App accepts a request only from a client signed with authman's Team ID. On macOS this is an XPC connection with a code-signing requirement (`anchor apple generic and certificate leaf[subject.OU] = "<TeamID>"`), checked against the client's audit token, never its PID or path.
  - The CLI talks only to a Helper App that meets the same requirement, so a fake Helper App cannot collect requests.
  - Windows (later): the named-pipe server gets the client's process, opens a handle to it, and checks the Authenticode signer of its image. The pipe is restricted to the user.
  - This stops other programs from speaking the protocol, and stops a fake Helper App. It does not stop a program from running the genuine, signed CLI. That case is left to the dialog, which therefore says where the request came from (next point).
  - Stage 1 (ad-hoc signing) has no Team ID to check. Until stage 2, unlocking is offered only from the menu, and the CLI can lock but not unlock.
- **The dialog says where a CLI request came from**: the Helper App follows the client's parent processes up to the app the user sees, and puts it in the reason. Example: "Unlock AWS CLI, requested from iTerm2". A request from an unexpected place (`node`, `python`, an editor) is easier to notice and cancel.
- **Dialogs come only right after the user asks**:
  - The app never prompts on its own (not at start, not on a timer).
  - The README tells users to cancel any authman-looking dialog they did not just ask for. This is the defence against the look-alike dialogs described above until the key is bound to authman.
- **Key storage in two stages, with key generations**:
  1. **Now (ad-hoc signing):** the key's `dataRepresentation` is stored in the state directory, mode `0600`. It is useless on another Mac and useless here without the user's approval. It can be used to show look-alike dialogs.
  2. **Once a Team ID is decided (Developer ID signing and notarization):** the key moves to the data-protection Keychain under the access group `<TeamID>.<bundle id>`, so only signed authman can use it, and no other process can even show its dialog.
  - **Generations:** every vault records the generation of the key it was encrypted to. On the first unlock with a new key, authman re-encrypts the vaults it opens to the new key and deletes the old key once no vault uses it.
  - **Team ID and bundle ID:** changing either later (for example from a personal to a company Team ID) is the same migration. The Keychain binding should be introduced only after the signing identity is settled.
- **A lost key is not recovered**:
  - Ways to lose it: a new Mac, an erased Secure Enclave, a deleted key file.
  - Then the vaults are reported as unreadable and can be discarded; the user logs in again. ADR 0007 keeps credentials that cannot be obtained again behind an opt-in for this reason.
  - authman keeps no backup key.

| Target | Access path | Record / output |
|---|---|---|
| Vault key (private) | Inside the Secure Enclave; never leaves it. Used by the Helper App after user presence | Never exported. Stage 1: an encrypted reference in the state directory. Stage 2: a Keychain item bound to authman's access group |
| Vault key (public) | Read by `authman-core` to lock | Not secret |
| `LAContext` approvals | One per user action, invalidated after it | The reason shown names the providers and, for CLI requests, the app the request came from |
| CLI ↔ Helper App channel | XPC, both ends checked by Team ID code-signing requirement (stage 2) | Requests carry provider ids only; no secret ever goes to the CLI |

## Alternatives not taken

- **age-plugin-se**:
  - Its dialog cannot say what is being unlocked.
  - It asks once per vault.
  - Its key data is likewise not tied to the caller.

  Keeping the age file format leaves the option of reading vaults with standard tools.
- **A key stored in a normal Keychain item, or a password-derived key**: the first can be read the same ways as the credentials it protects (ADR 0006). The second needs a typed password on every unlock and can be guessed offline.
- **YubiKey or other hardware tokens**: they protect well, but they must be plugged in. They may be added later as another key, since the vault format allows several recipients.
- **Touch ID only (`biometryAny`)**: it fails with the lid closed.

## Consequences

- The Helper App gains a Secure Enclave key module (CryptoKit, LocalAuthentication) and a local IPC endpoint for the CLI.
- `authman-core` gains age encryption and an interface for the key: encrypt to a recipient, and ask for a payload to be decrypted. This lets other platforms add their own keys later.
- **Distribution:**
  - Stage 2 needs Developer ID signing, notarization and probably a new bundle ID (today `io.github.shao1555.authman`).
  - Changing the bundle ID resets the app's Automation permission and its login item.

## Open questions

- **Which age recipient type to use.**
  - age-plugin-se's `piv-p256` stanza, or the P-256 tag recipients built into age 1.3.
  - Whether `authman-core` can produce them with an existing Rust crate.
  - Whether stage-1 vaults can be opened with `age` and age-plugin-se for recovery.
- **How the signed CLI is distributed:** a CLI built from source by Homebrew or Cargo has no Team ID and would be refused. Options:
  - Ship the signed CLI inside the app bundle and link it onto `PATH`.
  - Use a Homebrew cask with a notarized binary.
- **Apple Watch approval:** whether `userPresence` includes it, or whether the `companion` flag must be added. This is not tested yet.
- **Windows:**
  - The key: Windows Hello, or a TPM key with a user-presence policy.
  - The Authenticode check on the named pipe.
  - The race between reading the client's process id and checking it.
- **Linux:**
  - There is no platform code-signing identity. The best available check is `SO_PEERCRED` (same user), plus an executable owned by root that the user cannot write.
  - A same-user process may still be able to trace (`ptrace`) the CLI, depending on Yama.
  - There is no standard user-presence prompt for a TPM key.
  - Undecided.
