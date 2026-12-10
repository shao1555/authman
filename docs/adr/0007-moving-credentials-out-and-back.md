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

- **Three ways to move credentials, chosen per provider:**
  - **Files**: the provider lists files and directories. Locking moves their contents into the vault and removes them; unlocking writes them back through a temporary file and rename, with their original mode.
    - Directories are archived whole.
    - A SQLite database moves together with its `-journal` and `-wal` files.
    - Paths are listed one by one, never a whole configuration directory. This keeps Az PowerShell's files in `~/.Azure` untouched.
  - **Entries**: the provider names the keys that hold secrets in a file that also holds settings.
    - Locking removes those entries and rewrites the file through a temporary file and rename; everything else stays as it was.
    - Unlocking adds back each entry whose key is not in the file. An entry whose key is present now came from a login made while locked, and it wins (ADR 0006).
    - The formats are `.npmrc`-style lines, TOML keys and JSON keys.
  - **Keychain items**: the provider names items by service, and by account when the account is fixed.
    - Locking reads each item with `security find-generic-password -w` and deletes it.
    - Unlocking recreates it through `security -i`, so the value never appears in a command line. The same label, account and kind are set.
    - Only items whose ACL trusts `/usr/bin/security` use this path. authman checks the ACL first (`security dump-keychain -a`, which reads no values).
    - An item trusting a specific binary (Copilot CLI, Codex) is read through that binary's own interface where it has one, and recreated with `-T` for that binary. Otherwise it is not locked, and the status says why.
  - **A credential helper's own protocol** (`get`, `store`, `erase`): used where the item belongs to a helper.
    - Docker's `credsStore` and `credHelpers`.
    - Git Credential Manager.
- **The first providers:**

| Provider | Way | What moves |
|---|---|---|
| `aws` | Files | `~/.aws/sso/cache/*.json`, `~/.aws/cli/cache/*.json`, `~/.aws/credentials` (static keys). `~/.aws/config` stays |
| `az` | Files | `msal_token_cache.json` / `.bin`, `msal_http_cache.bin`, `service_principal_entries.json` / `.bin`, `azureProfile.json` (so `az account show` also says logged out) |
| `gcloud` | Files | `credentials.db`, `access_tokens.db` (with journals), `legacy_credentials/` |
| `gcloud-adc` | Files | `application_default_credentials.json` |
| `firebase` | Files | `configstore/firebase-tools.json` |
| `terraform` | Files | `credentials.tfrc.json` |
| `wrangler` | Files | the OAuth config file |
| `npm` | Entries | `_authToken`, `_auth` and `_password` lines in `~/.npmrc` (`${VAR}` references stay) |
| `stripe` | Entries | API-key entries in `config.toml` |
| `gh` | Keychain items | `gh:<host>` items (one per account, one with no account). If `gh` stores tokens in `hosts.yml` instead, that file's `oauth_token` entries |
| `docker` | Credential helper | Each registry in `config.json`, through its helper. Inline `auths.*.auth` entries are moved as entries |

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
  - Codex CLI: `~/.codex/auth.json`, plus the `Codex MCP Credentials` items.
  - Gemini CLI: `~/.gemini/oauth_creds.json`, `mcp-oauth-tokens.json`.
  - Claude Code: the `Claude Code-credentials*` items, which trust `security`.
  - Copilot CLI.
  - Git Credential Manager, `~/.git-credentials`.
  - mcp-remote: `~/.mcp-auth`.

## Open questions

- Whether `security dump-keychain -a` is fast enough to run on every lock, or whether the ACL check should be cached.
- How `security -w` shows values that are not printable text (it appears to print hex), and how to restore them exactly.
- Whether to warn in `status` about Keychain items any process can read, and about plaintext secrets in MCP configuration, even when they are not locked.
