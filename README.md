# authman

Many CLIs — `aws`, `az`, `gcloud`, `gh`, `terraform` and more — log you in through the browser and keep the session on your machine.
authman works across all of them: it **shows where you are still logged in, and logs you out in one go**.

- Status checks only read local files (offline, no side effects, a few milliseconds). `--verify` also asks each CLI's official status command.
- Logout runs each CLI's **official logout command**, then checks that nothing is left behind.
- Token and key values never appear anywhere: not in the table, the JSON, or logs ([ADR 0003](docs/adr/0003-security-and-credential-handling.md)).
- Configuration files such as `~/.aws/config` are never deleted.
- authman remembers which logins it has seen (provider, profile / host / registry; no account names) so you can log in again later ([ADR 0005](docs/adr/0005-log-in-again.md)).

## Usage

```sh
authman                           # = authman status: providers that are installed
authman status --all              # include providers that are not installed
authman status --verify           # also run the official status commands (slower, uses the network)
authman status --json

authman logout --all --dry-run    # only show what would run
authman logout gh gcloud          # log out of the given providers, after confirmation
authman logout --all --yes        # no confirmation
authman logout aws --force-local  # if a session remains after the official command, delete its token cache files
authman login                     # list the logins authman has seen (profiles, hosts, registries)
authman login aws dev             # log in again: runs `aws sso login --profile dev` here

authman audit                     # credentials other programs can read without asking you
authman audit --keychain          # macOS: only Keychain items

authman providers                 # supported providers
```

`authman audit --keychain` lists Keychain password items that other programs can read without asking you.
They trust `/usr/bin/security`, an interpreter such as Python or `node`, or a credential helper that hands them out.
Only each item's access control is read, never its value ([ADR 0009](docs/adr/0009-keychain-items-any-process-can-read.md)).

## macOS menu bar app

`apps/macos` is a menu bar app built on the same core ([ADR 0004](docs/adr/0004-macos-helper-app.md)).
It shows a key icon with the number of active sessions, lists each provider's sessions and expiry,
and logs out of one provider or all of them, showing the official commands before anything runs.
Providers it has seen logged in stay in the menu after logout, with their AWS profiles, hosts or registries;
"Log In" opens the official login command in iTerm2 or Terminal ([ADR 0005](docs/adr/0005-log-in-again.md)).

```sh
mise run macos:run   # build the Rust core, generate the Xcode project, build, and launch
```

Requires Xcode and macOS 14 or later (Apple silicon for now). There is no signed release yet.

## Supported providers (v0.1)

| id | Reads | Logout | `--verify` | Deleted by `--force-local` |
|---|---|---|---|---|
| `aws` | `~/.aws/sso/cache`, `~/.aws/cli/cache` | `aws sso logout` | - | those caches |
| `az` | `~/.azure/msal_token_cache.json`, `azureProfile.json` | `az logout --username …`, `az account clear` | `az account show` | MSAL caches, `azureProfile.json` |
| `gcloud` | `~/.config/gcloud/credentials.db` (`account_id` column only) | `gcloud auth revoke --all` | `gcloud auth list` | `credentials.db`, `access_tokens.db`, `legacy_credentials/` |
| `gcloud-adc` | `application_default_credentials.json` | `gcloud auth application-default revoke` | - | that file |
| `terraform` | `~/.terraform.d/credentials.tfrc.json` | `terraform logout <host>` | - | that file |
| `gh` | `~/.config/gh/hosts.yml` | `gh auth logout --hostname … --user …` | `gh auth status` | `hosts.yml` |
| `docker` | `auths` in `~/.docker/config.json` | `docker logout <registry>` | - | nothing (it is a configuration file) |
| `firebase` | `~/.config/configstore/firebase-tools.json` | `firebase logout` | - | nothing (shared with settings) |
| `wrangler` | `.wrangler/config/default.toml` | `wrangler logout` | - | that file |
| `stripe` | `~/.config/stripe/config.toml` | `stripe logout --all` | - | nothing (shared with settings) |
| `npm` | `_authToken` lines in `~/.npmrc` | `npm logout --registry …` | `npm whoami` | nothing (it is a configuration file) |

Credentials passed in environment variables (`AWS_ACCESS_KEY_ID`, `GH_TOKEN`, …) and static keys in `~/.aws/credentials` are only shown as notes; authman does not manage them.

## Development

```sh
mise install                     # the Rust version is pinned in mise.toml
mise run check                   # lint (fmt --check + clippy) and tests; run before committing
mise run test                    # checks every provider against a fake home directory
mise run status                  # = authman status
mise run dry-run                 # = authman logout --all --dry-run
mise run authman status --verify # run authman with any arguments
mise run macos:build             # build the macOS app (Rust core + XcodeGen + xcodebuild)
mise tasks                       # list the tasks
```

To add a provider, add one file implementing the `Provider` trait under `core/authman-core/src/providers/`,
register it in `providers::builtin()`, and add a fixture to `tests/fixtures.rs`.
Structs that read token files must not hold token values: use `serde::de::IgnoredAny` to check only whether a field is present.

Design decisions are recorded in [docs/adr](docs/adr).

## License

MIT
