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

- **Vault format**: one [age](https://age-encryption.org) v1 file per provider, encrypted to the vault key's public key. `authman-core` encrypts, so the CLI can lock without the Helper App. The payload is authman's own record of the items: each record names a slot of the provider definition, never a path (ADR 0007). It is assembled in memory and zeroed after use.
- **The vault key**:
  - It is a Secure Enclave P-256 key-agreement key, created by the Helper App on first use.
  - Access control: `privateKeyUsage` + `userPresence`, which means Touch ID or the login password, and an Apple Watch where macOS allows it.
  - Never biometry only: users who work with the lid closed would be locked out.
- **The public key** (the age recipient) is stored in the state directory (ADR 0005). Locking needs only this.
- **The recipient is verified before anything is removed**:
  - At enrollment the Helper App creates the vault key and a second Secure Enclave key for signing (P-256, `privateKeyUsage` + `userPresence`). It writes an enrollment record: the recipient, the key generation and the signing public key, signed with the signing key.
  - Before a lock removes anything (ADR 0006), `authman-core` checks that the recipient it is about to use matches the enrollment record, that the record's signature is valid, and that the generation is the current one. If not, the lock stops before the vault is written, and the provider stays as it was.
  - The CLI locks only with a recipient it can verify this way. It never locks to a recipient given on the command line or found in a file other than the enrollment record.
  - After writing a vault, `authman-core` checks that its header names that recipient before removing the originals.
- **The enrollment is anchored in protected state, not in itself** (stage 2):
  - A signed record that carries its own verification key proves nothing. The trust anchor is a data-protection Keychain item in authman's access group (`<TeamID>.<bundle id>`), holding the signing public key, the recipient and the current key generation. Only binaries signed with authman's Team ID and listed in that group can read or change it, the standalone CLI included.
  - Every destructive locker (the CLI and the Helper App) reads the anchor before step 1 of a lock (ADR 0006), and checks the enrollment record against it. If the anchor is missing, unreadable, or disagrees, the lock stops and the originals stay in place.
  - The generation only moves forward. A record, list or segment from an older generation, even one validly signed, is refused unless it is a segment waiting to be re-encrypted (below).
  - Acceptance tests replace the whole enrollment record with a validly self-signed one, and roll it back to an older, legitimately signed generation. Both must stop the lock with nothing removed.
- **Every segment is committed to before originals are removed**:
  - A signed destination list authorizes slots, not contents. Without more, the ciphertext for an approved slot could be swapped, and for opaque tokens (npm, Terraform) the account check below cannot tell.
  - Each lock therefore records a commitment for its segment: the SHA-256 of the exact ciphertext, the provider, the key generation and the operation id. It goes into a ledger in the same protected Keychain item as the anchor, before any original is removed (ADR 0006, step 3).
  - Locking runs without the user, so the commitment cannot need user presence. The trusted component is the signed authman binary: the ledger is protected by the access group, not by a signature that needs Touch ID.
  - Unlock and recovery decrypt only segments whose hash, provider and generation match the ledger. Any other segment is reported and left alone.
  - Stage 1 has no protected place for the ledger. It lives in the state directory, which a same-user attacker can rewrite; this is part of the stage-1 limit below.
- **A signed destination list pins where a vault may write**:
  - Per provider, a list of the slots (ADR 0007) that its vault may restore to, signed with the signing key.
  - It is signed at the first lock of a provider (the first escrow), which therefore asks for approval once. A later lock that finds a slot not on the list (a new account, a new SSO cache file name pattern, a new registry) does not prompt: the record goes into the vault marked unapproved.
  - On unlock, records whose slot is on the signed list are restored. Unapproved records are shown for confirmation after decryption (next point), and restored only if the user approves; approving re-signs the list with the same authentication. A rejected record stays in the vault, and the provider is `Partly locked`.
- **Unlocking has two steps when something is new**, because new destinations and accounts are known only after decrypting:
  1. The system dialog authenticates for the named providers ("Unlock GitHub CLI"). Its text is fixed before decryption.
  2. If the decrypted records hold a new destination or a new account, authman shows its own window listing them ("New account: GitHub CLI, <login> on github.com"), and asks to restore or keep them locked. Nothing is written until the user answers. Cancelling keeps every segment.
  - The `LAContext` from step 1 stays valid until step 2 is answered, so approving needs no second Touch ID, and is invalidated afterwards.
  - Unlock refuses a vault whose list signature is invalid, and says so.
- **The account inside a record is checked at unlock**:
  - The destination list cannot say where the content came from. A same-user attacker could lock their own credentials in place of the user's, so that after unlock the user works in the attacker's account.
  - authman already reads the account and host from credential files without using them (ADR 0002). At unlock, the Helper App applies the same detection to the decrypted records, before writing them back. It never runs the CLI (`gh auth status`, `aws sts get-caller-identity`), which would use the token over the network.
  - Accounts seen before are on a signed list of known accounts per provider, kept as keyed hashes: an HMAC with a key derived from the vault key, so the list does not name accounts in plaintext (ADR 0005), and it can be checked only after the user's approval.
  - An account seen for the first time is shown in the confirmation window, like an unapproved destination. Approving adds it to the list.
  - **Limit:** the tokens of `npm`, `docker` and `terraform` do not name the account in the file. For them only the host or registry can be checked.
  - **Later: a managed allowlist.** An administrator can deliver the accounts allowed per provider through a managed preference (a configuration profile on macOS, an ADMX policy on Windows), for example an AWS SSO start URL or account id, an Entra tenant, a gcloud domain (`@example.com`) or a GitHub host. A record outside the list is not restored, or is restored with a warning, as the policy says. The same check can report in `status`, outside locking, when the machine is logged in to an account outside the policy.
- **Only the Helper App decrypts**:
  - It asks once per user action, with an `LAContext` whose reason names the providers, for example "Unlock AWS CLI and GitHub CLI".
  - It uses that context for every vault in the action, then invalidates it.
  - It never keeps an authenticated context for later.
- **`authman unlock` in the CLI asks the Helper App** through a local channel only the user can reach. The Helper App shows the dialog. Without the Helper App running, the CLI says that unlocking needs it. The CLI never receives a secret: the Helper App writes the credentials back itself.
- **Both ends check each other's code signature, by Team ID and identifier, per role**:
  - A Team ID alone is not enough: the same team may sign other programs, and any of them could then speak the protocol. Each role has its own requirement: the Team ID, plus the signing identifier of that program.
    - **CLI** (`anchor apple generic and certificate leaf[subject.OU] = "<TeamID>" and identifier "<cli identifier>"`): may ask to lock, to unlock (which still shows the dialog), and for status.
    - **Agent** (later, for example a DEX or MDM agent of the same team): may ask only for safe actions, such as lock and log out, and for status without secrets. It can never ask to unlock.
    - Any other program, including other programs signed by the same team, is refused.
  - The Helper App checks the requirement against the client's audit token, never its PID or path.
  - The CLI talks only to a Helper App that meets the Helper App's own requirement (Team ID and its bundle identifier), so a fake Helper App cannot collect requests.
  - An acceptance test runs a program signed by the same Team ID with another identifier, and checks that it is refused.
  - Windows (later): the named-pipe server gets the client's process, opens a handle to it, and checks the Authenticode signer and the image name of each role. The pipe is restricted to the user.
  - This stops other programs from speaking the protocol, and stops a fake Helper App. It does not stop a program from running the genuine, signed CLI. That case is left to the dialog, which therefore says where the request came from (next point).
  - Stage 1 (ad-hoc signing) has no Team ID to check. Until stage 2, unlocking is offered only from the menu, and the CLI can lock but not unlock.
- **The dialog says where a CLI request came from**: the Helper App follows the client's parent processes up to the app the user sees, and puts it in the reason. Example: "Unlock AWS CLI, requested from iTerm2". A request from an unexpected place (`node`, `python`, an editor) is easier to notice and cancel.
- **Dialogs come only right after the user asks**:
  - The app never prompts on its own (not at start, not on a timer).
  - The README tells users to cancel any authman-looking dialog they did not just ask for. This is the defence against the look-alike dialogs described above until the key is bound to authman.
- **Key storage in two stages, with key generations**:
  1. **Now (ad-hoc signing):** the key's `dataRepresentation` is stored in the state directory, mode `0600`. It is useless on another Mac and useless here without the user's approval. It can be used to show look-alike dialogs.
     - **Limit of stage 1:** the enrollment record, the commitment ledger, the signing key and the vault key all live in the state directory, which the user (and so a same-user attacker) can write. An attacker can replace them all with their own, and authman would lock to the attacker's key, or accept a swapped segment. The checks above stop mistakes and stale state, not this. Stage 2 fixes it with the anchor and ledger in authman's access group.
  2. **Once a Team ID is decided (Developer ID signing and notarization):** the key moves to the data-protection Keychain under the access group `<TeamID>.<bundle id>`, so only signed authman can use it, and no other process can even show its dialog.
  - **Generations:** every vault records the generation of the key it was encrypted to. On the first unlock with a new key, authman re-encrypts the segments it opens to the new key, records new commitments for them and deletes the old key once no vault uses it.
  - **Team ID and bundle ID:** changing either later (for example from a personal to a company Team ID) is the same migration. The Keychain binding should be introduced only after the signing identity is settled.
- **A lost key is not recovered**:
  - Ways to lose it: a new Mac, an erased Secure Enclave, a deleted key file.
  - Then the vaults are reported as unreadable and can be discarded; the user logs in again. ADR 0007 keeps credentials that cannot be obtained again behind an opt-in for this reason.
  - authman keeps no backup key.

| Target | Access path | Record / output |
|---|---|---|
| Vault key (private) | Inside the Secure Enclave; never leaves it. Used by the Helper App after user presence | Never exported. Stage 1: an encrypted reference in the state directory. Stage 2: a Keychain item bound to authman's access group |
| Vault key (public) | Read by `authman-core` to lock | Not secret |
| Signing key (private) | Inside the Secure Enclave, like the vault key. Used after user presence to sign the enrollment record, destination lists and known-account lists | Never exported |
| Enrollment record, destination lists | Read by `authman-core` before every lock; written by the Helper App after approval | Recipient, generation, slots. No secrets |
| Known-account lists | Read and written by the Helper App at unlock | Keyed hashes of accounts, never names |
| Anchor and commitment ledger (stage 2) | A data-protection Keychain item in authman's access group; read before every lock and unlock, written on enrollment and on each lock | Signing public key, recipient, generation, and per segment: hash, provider, generation, operation id. No secrets |
| `LAContext` approvals | One per user action, invalidated after it, including the confirmation of new destinations and accounts | The reason shown names the providers and, for CLI requests, the app the request came from. New destinations and accounts are listed in authman's own window after decryption |
| CLI ↔ Helper App channel | XPC, both ends checked by a per-role code-signing requirement: Team ID and identifier (stage 2) | Requests carry provider ids only; no secret ever goes to the CLI |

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
- **Which managed preference keys** the allowlist uses, and whether a record outside it is skipped or restored with a warning by default.
- **How to show a new account** in a dialog whose text macOS limits, when there are many.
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
