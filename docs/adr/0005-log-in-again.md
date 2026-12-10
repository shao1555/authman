# ADR 0005: Log in again to providers authman has seen

Date: 2026-12-10 / Status: Accepted

## Context

- authman is used to log out at the end of the day. The next morning the user logs in to the same CLIs again, often to the same AWS profiles and GitHub hosts, and has to remember each command and its arguments.
- Once logged out, most CLIs leave nothing that says a login existed: `gh` removes the host from `hosts.yml`, `npm` removes the token line, `wrangler` deletes its config. AWS keeps its profiles in `~/.aws/config`, but a profile in the config is not necessarily one the user uses.
- Logins are interactive. They open a browser, show a device code, or prompt for a username or a confirmation. A menu bar app cannot answer prompts from a background process.
- Until now authman wrote nothing to disk (ADR 0003).

## Decision

- **authman remembers which logins it has seen**: whenever `status` finds a live (not expired) session in local files, `authman-core` records the provider id and its login targets in `known-logins.json`. Only passive detection counts; a login seen only by `--verify` (ADR 0002, 2.1) is not recorded, because authman cannot log in to an externally managed credential either. Expired sessions are not recorded: they are not a new login, and an expired token can linger in a cache, so a target forgotten while it lingers would otherwise come back on the next refresh.
  - The CLI records on `authman status`; the Helper App records on every refresh.
  - The file is written only when something new is seen, atomically (through a temporary file of the writer's own), with mode `0600` in a `0700` directory.
  - Every change (remember, forget) is one load–modify–save under an exclusive lock on `known-logins.lock`, so the Helper App and the CLI running at the same time never lose each other's updates. Reads take no lock; the rename makes each write atomic.
  - The file has a format version. A file in another version is an error, never replaced: an older authman running next to a newer one must not erase its history.
  - Failing to read or update the file never hides the status. The CLI prints a warning; the Helper App shows the error in the menu, so the user knows their logins are not being remembered before logging out.
  - Location: `$AUTHMAN_STATE_DIR`, or `~/Library/Application Support/authman` on macOS, or `$XDG_STATE_HOME/authman` (`~/.local/state/authman`) elsewhere.
- **Login targets, never account names**: a target is what the official login command takes to choose where to log in. Account names (e-mail addresses, user names) are not stored, and neither are start URLs or tokens.

| Provider | Target | Login command |
|---|---|---|
| `aws` | Profiles that use the SSO session's start URL (directly or through `sso_session`) | `aws sso login --profile <profile>` |
| `gh` | Host | `gh auth login --hostname <host>` |
| `terraform` | Host | `terraform login <host>` |
| `docker` | Registry | `docker login <registry>` |
| `npm` | Registry | `npm login --registry <registry>` |
| `stripe` | Project | `stripe login --project-name <project>` |
| `az`, `gcloud`, `gcloud-adc`, `firebase`, `wrangler` | none | `az login`, `gcloud auth login`, `gcloud auth application-default login`, `firebase login`, `wrangler login` |

  Every provider can also log in with no target (the CLI's default). AWS role-credential caches have no login and add no target.
- **Entries stay until the user removes them**: a logout does not remove anything from the list; that is the point. `authman login <provider> [target] --forget` and "Forget" in the app remove an entry. Forget is refused while the local files still hold a live session for that provider (or that target), because the next `status` would record it again; `--verify` can report such a provider as expired when the server rejects the token, but the file still looks like a live login. The user logs out first. `known_logins` reports these as `signed_in` and `signed_in_targets`, and the app does not offer Forget for them. When the local files cannot be read (a detection error), authman cannot tell whether the provider is still logged in: Forget is refused and the entry kept, and `signed_in` is null (unknown) rather than false.
- **`authman-core` builds every login command, and accepts only remembered targets**: `login_command(id, target)` refuses a provider that was never seen and a target that is not in the list. Targets must look like a profile name, host name or registry URL (ASCII letters, digits and `._-@+:/=~`, starting with a letter or digit, at most 200 characters), so a target can never become an option or shell syntax. Invalid targets in the file are dropped when it is read, so editing the file cannot inject a command. Arguments are shell-quoted as in `--dry-run`.
- **Logins run in a terminal the user can see**:
  - CLI: `authman login <provider> [target]` runs the command attached to the current terminal, with no timeout. `authman login` lists what authman has seen; `-n` prints the command only.
  - Helper App: "Log In" opens a new window in iTerm2 or Terminal and types the command into the user's shell, followed by `&& exit`, so it runs with the user's own `PATH`. When the login succeeds the shell exits and the window closes; when it fails the window stays open to show the error. iTerm2 closes a window whose shell exited by default; Terminal closes it only if the profile's "When the shell exits" setting allows it. The app uses AppleScript, which needs the Apple Events entitlement (hardened runtime) and the user's one-time Automation permission. The terminal is chosen in the app's settings; the default is iTerm2 when installed, otherwise Terminal.
- **The Helper App offers a login for providers that were seen, are installed, and are not active now** ("Log in again"). A provider with targets shows a menu of them ("Profile: dev"); one without targets shows a single "Log In" button.

## Alternatives not taken

- **Listing every AWS profile from `~/.aws/config`**: needs no state, but offers profiles the user has never used on this machine, and it only works for AWS.
- **Running the login in the background and showing the device code in the app**: every CLI prompts differently (`gh` asks questions, `docker` and `terraform` read from the terminal), and reading a CLI's output conflicts with ADR 0003, which treats it as possibly containing tokens.
- **Opening a `.command` file**: needs no Automation permission, but leaves a script on disk and gives no control over which terminal app opens it.
- **Storing account names to show "log in as alice@example.com"**: helpful, but it keeps personal data on disk after the user logged out, and the login commands do not need it.

## Consequences

- authman now writes one small file. ADR 0003 lists it.
- A login opened from the app is not tracked: the app sees the new session on its next refresh (at most 60 seconds, or when the menu opens).
- Opening a terminal needs the Automation permission the first time. If the user declines, the app explains where to allow it.

## Open questions

- Other terminals (Ghostty, WezTerm, Warp) and how to open them without AppleScript.
- Whether to forget entries automatically, e.g. an AWS profile that was removed from `~/.aws/config`.
