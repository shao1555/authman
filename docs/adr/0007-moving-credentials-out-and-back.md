# ADR 0007: How each provider's credentials are moved out and back

Date: 2026-12-10 / Status: Proposed

## Context

- Locking (ADR 0006) must make a provider look logged out to its CLI and leave nothing usable in place. Unlocking must give back exactly what was there.
- CLIs keep credentials in three kinds of places:
  - **Files that hold only credentials:** `~/.aws/sso/cache/*.json`, gcloud's `credentials.db`, `~/.codex/auth.json`.
  - **Entries inside files that also hold settings:** the `_authToken` lines in `.npmrc`, the API keys in Stripe's `config.toml`.
  - **Keychain items:** `gh`, Claude Code, Copilot CLI, Git Credential Manager.
- Providers already define the token files that `--force-local` may delete (ADR 0002). These are the same files locking moves.
- On macOS, `~/.azure` and `~/.Azure` are the same directory, because the file system ignores case. The Azure CLI and Az PowerShell both write there.
- **A Keychain round trip works without prompts:** this was checked with the real `gh` items on macOS 27.2.
  - `security find-generic-password -w` reads an item whose ACL trusts `security` without a prompt.
  - `security delete-generic-password` removes it.
  - `security -i` recreates it with the value given on standard input, not in the arguments.
  - The recreated item had the same value and the same ACL: it trusts `/usr/bin/security`, in partition `apple-tool:`.
  - An item with no account needs `-a ""`.

## Decision

- **Destinations come only from the provider definition**, which is part of the signed authman binary.
  - A vault record names a slot of the definition (for example `aws/sso-cache/<file name>` or `gh/keychain/<host>/<account>`), never a path.
  - On unlock, the destination is rebuilt from the slot. A record with an unknown slot, a name that would leave its directory (`/`, `..`), or a provider other than the vault's is rejected before anything is written.
  - The destinations a vault may use are also pinned by a signed list (ADR 0008).
- **Every item is snapshotted consistently, and removed only if unchanged**:
  - A file is read once into memory, and its size, modification time, inode and hash are recorded.
  - Just before removal, authman renames the original aside and checks that it still matches. If it differs (a token refresh, a new login), it is put back, and the lock takes a new snapshot or is deferred (ADR 0006).
  - **SQLite** databases (gcloud) are never copied file by file. Observing that nobody writes is not enough, because a writer can open or commit between the last check and the removal. authman excludes writers for the whole interval instead:
    1. Open the database and take SQLite's write lock (`BEGIN IMMEDIATE`; `BEGIN EXCLUSIVE` in rollback-journal mode). No other process can commit until authman releases it. If the lock cannot be taken within a short time, defer.
    2. While holding it, rename the database and its `-wal`, `-shm` and `-journal` files into authman's private directory. A process that opens the path from now on gets a new, empty database, which counts as a login made while locked.
    3. Still holding it, check that no other process has the renamed files open. Only processes that opened them before step 2 can, and none can start now. If one has, rename them back (or, if a new database already exists at the path, keep them aside and report `Partly locked`), release, and defer.
    4. Copy the database with SQLite's backup API on the same connection, write the segment (ADR 0006), release, and delete the renamed files.

    A writer therefore either commits before step 1, and its update is in the snapshot, or it is shut out until the files are gone from the path. If the platform cannot report open files reliably, destructive locking of SQLite stores is deferred while any process of that CLI runs.
- **Three ways to move credentials, chosen per provider:**
  - **Files**: the provider lists files and directories. Locking moves their contents into the vault and removes them; unlocking writes them back through a temporary file and rename, with their original mode.
    - Directories are archived whole.
    - A SQLite database moves as one consistent snapshot (above). Its `-journal` and `-wal` files are removed with it.
    - Paths are listed one by one, never a whole configuration directory. This keeps Az PowerShell's files in `~/.Azure` untouched.
  - **Entries**: the provider names the keys that hold secrets in a file that also holds settings.
    - Locking removes those entries and rewrites the file through a temporary file and rename; everything else stays as it was.
    - Unlocking adds back each entry whose key is not in the file. An entry whose key is present now came from a login made while locked, and it wins (ADR 0006). The merge unit is the entry.
    - The formats are `.npmrc`-style lines, TOML keys and JSON keys.
  - **Keychain items**: the provider names items by service, and by account when the account is fixed.
    - Locking reads each item with `security find-generic-password -w` and deletes it.
    - Unlocking recreates it through `security -i`, so the value never appears in a command line. The same label, account and kind are set.
    - **Only one ACL shape is supported**, because only that shape can be recreated exactly:
      - decryption is trusted to `/usr/bin/security` and nothing else;
      - encryption is open to any application;
      - the partition list is exactly `apple-tool:`;
      - the ACL entries carry no other applications or authorizations.

      This is the shape `security add-generic-password` creates; `gh` and Claude Code items have it. authman reads the ACL without values, as `authman audit --keychain` does (ADR 0009, #4).
    - **Any other shape stays in place.** The provider is reported `Partly locked`, naming the items. Examples: an item that trusts a specific binary (Copilot CLI, Codex), or one with extra trusted applications.
    - After recreating an item, authman reads its ACL back and compares it with the original. **A mismatch is contained, not accepted**:
      - authman deletes the item it just created, so no credential stays in place with a different (possibly broader) access list;
      - its record stays in the vault, the journal does not reach `restored`, and no segment holding it is deleted;
      - the provider is reported `Partly locked`, with the item and the restore marked incomplete.

      If the item cannot be deleted either, authman says so at once, naming the item, and keeps the record.
  - **A credential helper's own protocol** (`get`, `store`, `erase`): used where the item belongs to a helper.
    - Docker's `credsStore` and `credHelpers`.
    - Git Credential Manager.
- **The first providers:**

| Provider | Way | What moves | Merge unit on unlock (ADR 0006) |
|---|---|---|---|
| `aws` | Files | `~/.aws/sso/cache/*.json`, `~/.aws/cli/cache/*.json`, `~/.aws/credentials` (static keys). `~/.aws/config` stays | A cache file; a profile section of `credentials` |
| `az` | Files | `msal_token_cache.json` / `.bin`, `msal_http_cache.bin`, `service_principal_entries.json` / `.bin`, `azureProfile.json` (so `az account show` also says logged out) | An entry of the MSAL cache (account, refresh token, access token, ID token); a subscription in `azureProfile.json`; a service principal. The encrypted `.bin` forms (Windows) cannot be merged: conflict |
| `gcloud` | Files | `credentials.db`, `access_tokens.db` (with journals), `legacy_credentials/` | An account: its rows in both databases and its `legacy_credentials` directory |
| `gcloud-adc` | Files | `application_default_credentials.json` | The file |
| `firebase` | Files | `configstore/firebase-tools.json` | The file (one account) |
| `terraform` | Files | `credentials.tfrc.json` | A host |
| `wrangler` | Files | the OAuth config file | The file (one account) |
| `npm` | Entries | `_authToken`, `_auth` and `_password` lines in `~/.npmrc` (`${VAR}` references stay) | An entry |
| `stripe` | Entries | API-key entries in `config.toml` | A profile's entry |
| `gh` | Keychain items | `gh:<host>` items (one per account, one with no account), if they have the supported ACL shape. If `gh` stores tokens in `hosts.yml` instead, that file's `oauth_token` entries | An item (host and account) |
| `docker` | Credential helper | Each registry in `config.json`, through its helper. Inline `auths.*.auth` entries are moved as entries | A registry |

  A unit that exists both in the vault and in place keeps the one in place (a login made while locked). A store authman cannot parse is a conflict, and the vault is kept.

- **Credentials that cannot be obtained again by logging in** are locked only after the user opts in per provider. An example is a service principal secret saved by `az login --service-principal`. If the vault key is lost (ADR 0008), these are gone.
- **Out of scope:**
  - **PowerShell logins** (Microsoft Graph PowerShell, Az PowerShell, Exchange Online). Their tokens live in the PowerShell process or in Keychain items trusting `pwsh`, and there is no official way to export and import them.
  - **SSH keys**: tools such as Secretive already keep them in the Secure Enclave and ask on each use.
  - **Secret managers with their own lock**: 1Password CLI, HashiCorp Vault, Keeper `ksm`.
  - **Secrets written into other programs' configuration**, such as API keys in an MCP server's `env`.

## Alternatives not taken

- **Using each CLI's export and import commands** (`gh auth token` and `gh auth login --with-token`): few CLIs have them, and they behave differently. The Keychain path works the same for every item that trusts `security`.
- **Hiding whole configuration directories**: simpler, but it would also hide settings and unrelated tools' files (Az PowerShell in `~/.Azure`). And anything the CLI writes while locked would be lost on unlock.
- **Restoring Keychain items with the Security framework from the Helper App**: the recreated item would trust the Helper App instead of `security`. `gh` and Claude Code, which read through `security`, would then get a prompt.

## Consequences

- **The provider trait** gains a lock description: the way, the paths or entries or items, and whether the credential can be obtained again.
- **Code that rewrites settings files** (`.npmrc`, `config.toml`, JSON) must keep everything it does not remove byte for byte. Each format needs tests for this.
- **Candidates once they have detection providers:**
  - Codex CLI: `~/.codex/auth.json`. Its `Codex MCP Credentials` items trust the `codex` binary, an unsupported ACL shape.
  - Gemini CLI: `~/.gemini/oauth_creds.json`, `mcp-oauth-tokens.json`.
  - Claude Code: the `Claude Code-credentials*` items, which trust `security`.
  - Copilot CLI: its Keychain item trusts the `copilot` binary, an unsupported ACL shape, so a supported way is needed first.
  - Git Credential Manager, `~/.git-credentials`.
  - mcp-remote: `~/.mcp-auth`.

## Open questions

- How `security -w` shows values that are not printable text (it appears to print hex), and how to restore them exactly.
- Whether to warn in `status` about Keychain items any process can read, and about plaintext secrets in MCP configuration, even when they are not locked.
