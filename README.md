Built for my own use, provided as-is; issues welcome, pull requests not accepted.

# outbound-guard

[![Project Status: WIP – Initial development is in progress, but there has not yet been a stable, usable release suitable for the public.](https://www.repostatus.org/badges/latest/wip.svg)](https://www.repostatus.org/#wip)

A git pre-push hook that refuses private paths, internal markers, private identities and secrets leaving a
private workspace. Version 0.1.0.

## Why

Secret scanners answer one question: *is there a credential in this push?* When most of your work happens
next to private material (notes folders, internal tools, an automation that commits for you), a push can leak
things that are not credentials at all:

- a code comment pointing at `../notes/design-rules.md`, a file that exists on your machine and nowhere else;
- a home-directory path, an internal hostname or a project code name;
- a commit authored by a bot or agent identity, or carrying the session trailer your automation adds;
- a `.gitleaks.toml` committed into someone else's repository just to get a push past your own scanner.

outbound-guard runs on every push from the machine, judges only the commits that are really leaving, and
refuses the push when any of those appear. It fails closed: if it cannot decide, the push does not happen.

## What it checks

On the outgoing commits (see *Which commits* below):

| # | Check | Refuses |
|---|---|---|
| 0 | Secrets | anything gitleaks finds, always with the guard's own gitleaks config. A repository's `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` comments are ignored, so a repository cannot switch the scan off. |
| 1 | Tool files | a *new* file matching `tool_files` (by default `.gitleaks.toml` and `.gitleaksignore`; add `CLAUDE.md`, `.claude/`, `.cursor/`...). Editing a file the repository already has is fine. |
| 2 | Markers | an added line or commit message matching one of your regexes (home paths, internal hosts, code names), or containing a private token: the name of any file matched by a glob you give (record ids kept one file each). Tokens are never printed. |
| 3 | Local pointers | a relative path in an added line that is **not** in the pushed tree but **does** exist near the repo inside a workspace root, in a git repo with no remote. One rule covers `notes/`, `docs-private/`, `scripts/` and whatever else you call your folders, with no list to maintain. Third-party clones (they have a remote) and ignored files (`node_modules/`, build output) do not count. |
| 4 | Private identities | an author, committer or annotated-tag tagger whose email ends in a configured suffix or matches a configured pattern, or a configured trailer (`Session: ...`) in a commit message, merges included. No exception file passes this check. |

**Which commits.** Commits on no remote at all, plus *your* commits that the destination does not have yet
("yours" = this repo's `user.email`, the global one, the addresses in the config, and the authors of the commits
on no remote). A teammate's published history never blocks you; your own commit is judged even if it already
sits on another remote (a private fork) or the destination is a bare URL.

**Exceptions** live on your machine, inside the repository's own `.git/` folder, never in the repository:
`.git/info/outbound-allow` (one regex per line, matched against a finding) and `.git/info/gitleaksignore`
(gitleaks fingerprints). Every push that uses one is logged and passed to your report command.

**Integrity.** The config file and the gitleaks config gate every push, so if they sit in a git work tree, an
uncommitted edit to either refuses every push, and the first push after a committed change is reported. Add more
files (the guard itself, say) under `[integrity] watch`.

## Install

Needs git, Python 3.11+ and [gitleaks](https://github.com/gitleaks/gitleaks) 8.19 or later (the `gitleaks git` command) on
`PATH`. The hook uses `readlink -f` (macOS 12.3 or later).

```sh
git clone https://github.com/ryansgao/outbound-guard.git ~/.local/share/outbound-guard
mkdir -p ~/.githooks
ln -s ~/.local/share/outbound-guard/pre-push ~/.githooks/pre-push
git config --global core.hooksPath ~/.githooks

mkdir -p ~/.config/outbound-guard
cp ~/.local/share/outbound-guard/examples/config.toml ~/.local/share/outbound-guard/examples/gitleaks.toml \
   ~/.config/outbound-guard/
$EDITOR ~/.config/outbound-guard/config.toml
```

A global `core.hooksPath` replaces every repository's own `.git/hooks` folder. A repository that sets its own
`core.hooksPath` (husky and similar) skips the global hook: run
`~/.local/share/outbound-guard/outbound_guard.py --wrap-hooks <repo>` once to
put the guard in front of its hooks from a machine-local folder (no tracked file changes), and
`outbound_guard.py --audit` to list repositories whose pushes would skip the guard.

`--no-verify` skips every pre-push hook, this one included. That is a git property; if agents or scripts push
from your machine, refuse `--no-verify` and `-c core.hooksPath=` in whatever wraps their shell.

## Configure

The config is a TOML file: `--config PATH`, else `~/.config/outbound-guard/config.toml`. There is no
environment-variable override on purpose: it would be an off switch any process could flip for one push. To pin
a config, write a hook that passes `--config`. Without any config the guard runs the secret scan (gitleaks' default
rules) and the default tool-file check only.

A stricter policy for some pushes (releases of public repositories, say) is a second file that includes the
everyday one and adds rules; pass it with `--config` where those pushes are checked.

[`examples/config.toml`](examples/config.toml) documents every key:

| Section | Keys |
|---|---|
| (top level) | `include`: config files read first, this one on top (tables merge, lists add up) |
| `identities` | `ours`, `ours_files` (addresses kept out of the config), `private_email_suffixes`, `private_email_patterns`, `private_trailers` |
| `paths` | `workspace_roots`: where local pointers are looked for |
| `markers` | `rules`: a list of `{ regex, label }`; `token_globs`: a list of `{ glob, label, min_length }` |
| `tool_files` | `regex` |
| `secrets` | `gitleaks` (binary), `config` (gitleaks config; default [`gitleaks-default.toml`](gitleaks-default.toml)), `enabled` |
| `report` | `log`, `state`, `command` (run with a kind and a detail appended), `hint` (extra text under every refusal) |
| `integrity` | `watch`, `watch_config`, `watch_gitleaks_config` |
| `audit` | `roots`, `skip_dirs` |

## Usage

Paths are relative to the clone (`~/.local/share/outbound-guard/` above).

```
outbound_guard.py [--config PATH] [REMOTE URL]       pre-push mode (git's refs on stdin); what the hook runs
outbound_guard.py [--config PATH] --range REPO REVS  scan a revision range, no secret scan (exit 1 = findings)
outbound_guard.py [--config PATH] --audit            repos with a remote whose push path skips the guard
outbound_guard.py [--config PATH] --wrap-hooks REPO  put the guard in front of a repo's own hooks folder
outbound_guard.py --version
```

Exit codes: 0 clean, 1 findings (push refused), 2 guard error (push refused).

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Real pushes from throwaway repositories into throwaway bare remotes, through the real hook, in a temporary
folder with their own global git config. The secret-scan tests are skipped when gitleaks is not installed
(`OUTBOUND_GUARD_REQUIRE_GITLEAKS=1` makes that a failure).

## Prior art, and what this adds

| Tool | What it does | Where it stops |
|---|---|---|
| [gitleaks](https://github.com/gitleaks/gitleaks) | regex + entropy secret scanner; pre-commit hook, CI | credentials only; it loads a repository's own `.gitleaks.toml`, so the scanned repository can allowlist itself |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | secret scanner that can verify a found key against its service | credentials only |
| [git-secrets](https://github.com/awslabs/git-secrets) | pre-commit hook with custom prohibited regexes | patterns only; installed per repository (or through a git template); checks each commit as it is made, not what leaves |
| [detect-secrets](https://github.com/Yelp/detect-secrets), [ggshield](https://github.com/GitGuardian/ggshield), [Talisman](https://github.com/thoughtworks/talisman) | secret scanning with baselines (detect-secrets), a hosted service (ggshield), or file-name and pattern checks before a push (Talisman) | credentials and fixed patterns |
| GitHub push protection | server-side secret blocking | credentials only, after the push has left your machine, GitHub only |

outbound-guard uses gitleaks for check 0 and adds:

- **what is leaving, not what is committed**: commits are selected by destination, so your private fork,
  a teammate's history and a bare URL are each judged correctly;
- **local pointers**: references to files that exist on your machine and not in the push, found without a list;
- **private identities and trailers** of bots and agents, with no exception route;
- **a scan the repository cannot switch off** (its in-repo scanner config is inert) and exceptions kept on the
  machine, each one logged and reported;
- **fail closed** throughout, including when the scanner itself cannot run.

## Licence

MIT, see [LICENSE](LICENSE).
