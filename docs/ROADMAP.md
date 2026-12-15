# Roadmap

Read this first when coming back to the project. The design and the reasons behind it are in
[DESIGN.md](DESIGN.md). Update this file in the same commit as the work it describes.

Last updated: 2026-12-15.

## Where things stand

- **Version:** 0.1.0, not yet tagged.
- **State:** project scaffolded; no features yet. Design questions open (below).
- **Tests:** passing, 100% branch coverage. All hooks clean.
- **Next action:** the first item under "Next up".

## Done

- [x] Project: uv, hatch, ruff, ty, rumdl, taplo, pre-commit, pytest with branch coverage,
      CI on Linux and macOS, tag releases, Dependabot
- [x] Agent skill config in `docs/agents/`: GitHub issues on `dcode/sops-keyring` as the
      tracker (with `gh api` equivalents for cloud sessions), triage labels, domain docs

## Confirm against the real thing

Behavior that has automated tests but has never run against the real service, data or
environment. Give the exact command to run, and tick each one when it is checked.

- [ ] Nothing yet.

## Next up

Rough order. Each item is one pull request or one focused commit.

1. Spike: probe the `sops` CLI for what the backend needs (decrypt to stdout, encrypt from
   stdin with `--filename-override` so `.sops.yaml` rules apply, `sops set`/`sops unset`,
   exit codes for "no key", "file missing" and "MAC mismatch") with an age key, and record
   the findings in DESIGN.md. Script under `scripts/`, commit prefix `spike:`.
2. Decide the open questions below (design interview in progress), record the answers in
   DESIGN.md, and publish the spec as a GitHub issue labeled `ready-for-agent`.
3. `SopsKeyring` backend: `get_password`, `set_password`, `delete_password` against a
   `Sops` protocol (the seam), with an in-process fake for tests; register the
   `keyring.backends` entry point.
4. Subprocess adapter for the real `sops` binary, mapping its failures onto the package's
   errors; integration tests with a throwaway age key, skipped when `sops` is not on `PATH`.
5. Configuration: file path and backend priority from `keyringrc.cfg` properties and
   environment variables.

## Later

Ideas with enough shape to keep, not yet scheduled. Move an item to "Next up" when it is
ready to start, and record any design decision in DESIGN.md.

## Open questions

Decisions waiting on information or on the owner. Remove an entry once it is answered, and
record the answer where it belongs (DESIGN.md or the code).

- **Talking to sops:** shell out to the `sops` binary (supports every key source, needs sops
  installed) or a Python reimplementation (no binary, but would have to support each key
  source itself)? The binary is the likely answer.
- **File layout:** one file for all secrets, or one file per service? Format: YAML or JSON,
  and how service and username nest (`service: {username: password}`)?
- **Where the file lives:** default path (e.g. `~/.config/sops-keyring/secrets.yaml`), and
  how a user overrides it.
- **Priority:** what `priority` the backend reports. Too high and it shadows the OS keychain
  for everyone who installs it; too low and it is never picked without explicit config.
- **Sync API vs async convention:** `keyring`'s backend API is synchronous, so the sops calls
  will be blocking subprocess calls. Is an async core with a sync shim worth it?
- **Credentials:** support `get_credential` with a username-less lookup?
- **Concurrency:** lock the file during read-modify-write so two processes cannot lose an
  update.
