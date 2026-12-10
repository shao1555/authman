# ADR 0009: Report Keychain items any process can read

Date: 2026-12-10 / Status: Accepted

## Context

- Users trust the Keychain, but an item is only as private as its access control.
- On macOS, each item of a file-based keychain has a list of applications that may decrypt it without a prompt, plus a partition list (Team IDs, `cdhash:`, `apple:`, `apple-tool:`).
- **CLIs often store items through a general-purpose tool**, either `/usr/bin/security` or an interpreter's keyring library. Then the item trusts that tool, and any process of the user can run the tool and read the item silently: `security find-generic-password -w`, or a Python one-liner.
- A survey of one developer Mac (macOS 27.2) found:
  - 431 password items in the login keychain. 397 are bound to specific apps.
  - 17 can be read by any process:

| Trusted tool | Items |
|---|---|
| `security` | `gh:github.com` (2), the Claude Code credentials (5 items), `gemini` |
| Homebrew `Python.app` | `KSM-cli` (4) |
| `pwsh` | Microsoft Graph PowerShell token caches (4) |
| `node` | VS Code server's GitHub authentication (1) |

  - Others are bound to a credential helper (`git-credential-manager`, `git-credential-osxkeychain`), which hands the value to any process that asks.
- **Reading access control is cheap and reads no values.** `security dump-keychain -a` takes about 50 seconds, because it validates the code signature of every trusted application. Reading the same data through the Security framework takes about half a second.

## Decision

- **`authman audit` finds credentials other programs can read without asking the user.** Each kind of audit has an option; without options, every implemented audit runs.
  - `--keychain`: Keychain items (this ADR).
  - `--file` and `--env` are reserved for audits of credential files and of credentials in environment variables and configuration. Until they exist, asking for them is an error (exit status 2).
  - JSON output has one key per audit (`{"keychain": …}`), so later audits add keys.
- **`authman audit --keychain` lists the Keychain password items that other programs can read without a prompt**, grouped by why:
  - **General-purpose tool**: a trusted application is `/usr/bin/security`, an interpreter or a shell. Interpreters and shells are matched by file name: Python, `Python.app`, `pwsh`, `node`, `bun`, `deno`, `ruby`, `perl`, `php`, `osascript`, `bash`, `zsh`, `sh`, `java`, `dotnet`.
  - **Any application**: the item allows any application, and no partition keeps other programs out. The partition list is empty or includes `apple-tool:`. A `teamid:`, `cdhash:` or `apple:` partition alone limits "any application" to those programs, so such items are not listed.
  - **Credential helper**: a trusted application is a `git-credential-*` or `docker-credential-*` helper.
  - Output: a summary line, then service, account, the tools, and the keychain file; or JSON with full paths (`--json`).
- **Only access control is read**:
  - `authman-core` lists generic and internet password items with `SecItemCopyMatching`, asking for references and attributes only (`kSecReturnRef`, `kSecReturnAttributes`), never `kSecReturnData`.
  - It reads each item's ACL with `SecKeychainItemCopyAccess`, `SecAccessCopyACLList`, `SecACLCopyContents` and `SecTrustedApplicationCopyData`.
  - The partition list is the hex-encoded property list in the partition entry's description.
  - The public `KeychainItem` type has no field that could hold a value.
- **Scope**:
  - The keychain search list: the login keychain, the System keychain, and any others the user added.
  - Data-protection items (iCloud Keychain, Passwords) are not listed. They are bound to their apps' access groups, and the output says so.
- **macOS only**: on other platforms the Keychain audit says so and exits with status 2.

| Target | Access path | Record / output |
|---|---|---|
| Keychain items' access control (trusted applications, partitions) | Read by `authman-core` through the Security framework, on `authman audit` only | Service, account, the trusted tools' paths, the keychain path. Values are never requested |

## Alternatives not taken

- **Parsing `security dump-keychain -a`**: needs no native code, but takes about 50 seconds. Its output also carries every attribute, including generic attributes and comments that an app may use for its own data.
- **Running the audit as part of `status`**: `status` stays a fast, file-only check of providers. The audit is a separate, explicit command.
- **Warning about every item that trusts an unsigned or user-writable binary**: such an item is bound to one program, and replacing that program is a different attack. This is left for later.

## Consequences

- `authman-core` depends on `core-foundation` on macOS, and declares the Security functions it calls. The ACL functions are deprecated, but they are the only way to read the access control of file-based keychain items.
- ADR 0003 lists the access-control read.
- The audit is a building block for locking (proposed ADR 0007 moves out items that trust `security`) and for reporting device state to management tools.

## Open questions

- Whether the Helper App should show the count and a warning.
- What `--file` checks exactly, for example plaintext token files and `~/.netrc`.
- What `--env` checks. Environment variables are inherited by every child process, end up in logs, and any process of the same user can read another's with `ps -E`. On the author's Mac, an MCP server's environment was readable this way. It held the API token resolved by `ksm exec`, and session tokens inherited from the agent that started it.
  - Candidates:
    - the current shell's environment
    - literal `export`s in shell startup files and `.envrc`
    - secrets in shell history
    - literal values in MCP server configuration (`env`)
    - running processes of the user whose environment holds secret-looking variables
  - Output: names and locations (`file:line`), never values.
  - Checking running processes means reading other processes' values into memory to classify them. ADR 0003 allows this (nothing is output), but it is what an attacker does, so it must be stated.
- How `--env` avoids false positives. Names alone mislead: a Firebase web API key is public by design, but `…_FIREBASE_API_KEY` looks like a secret. Ideas:
  - Rank names with public prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`) lower.
  - Report the kind of value from its shape without showing it: `ghp_`, `AKIA`, `sk-ant-`, `AIza`. A Google API key (`AIza`) may be public, but it works for every API enabled in its project unless the key is restricted, so the report says to check its restrictions.
  - Let the user keep a list of names to ignore.
- Whether to list items whose trusted application lives in a user-writable location (for example, under Homebrew) as a weaker kind of exposure.
- Windows Credential Manager has no per-application access control. What an equivalent report would show there.
