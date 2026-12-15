# Roadmap

Read this first when coming back to the project. The design and the reasons behind it are in
[DESIGN.md](DESIGN.md). Update this file in the same commit as the work it describes.

Last updated: 2026-12-15.

## Where things stand

- **Version:** 0.1.0, not yet tagged.
- **State:** project scaffolded; design settled in DESIGN.md; no features yet.
- **Tests:** passing, 100% branch coverage. All hooks clean.
- **Next action:** the first item under "Next up".

## Done

- [x] Project: uv, hatch, ruff, ty, rumdl, taplo, pre-commit, pytest with branch coverage,
      CI on Linux and macOS, tag releases, Dependabot
- [x] Agent skill config in `docs/agents/`: GitHub issues on `dcode/sops-keyring` as the
      tracker (with `gh api` equivalents for cloud sessions), triage labels, domain docs
- [x] Design interview; spec in DESIGN.md and published as
      [dcode/sops-keyring#2](https://github.com/dcode/sops-keyring/issues/2)

## Confirm against the real thing

Behavior that has automated tests but has never run against the real service, data or
environment. Give the exact command to run, and tick each one when it is checked.

- [ ] Nothing yet.

## Next up

Rough order. Each item is one pull request or one focused commit. The design and every
decision referred to here are in [DESIGN.md](DESIGN.md).

1. Spike: probe the `sops` CLI with an age key for what decisions 7, 8 and 14 rely on:
   `encrypt` from stdin with `--filename-override` (does `.sops.yaml` apply?),
   `set --value-stdin` (atomic write? creates a missing service?), `unset --idempotent`, and
   the exit codes for missing file, wrong key, tampered MAC and no creation rule. Set the
   minimum sops version. Script under `scripts/`, commit prefix `spike:`, findings into
   DESIGN.md "Further Notes".
2. Errors and the `Sops` protocol with its in-process fake (decision 11, seam 1).
3. Backend over the fake: get, set, delete, `get_credential`, path and priority resolution,
   write locking; `keyring.testing.backend.BackendBasicTests` passing; `keyring.backends`
   entry point.
4. Subprocess adapter for the real `sops`, version check, exit-code mapping; adapter tests
   with a throwaway age key (seam 2); CI installs `sops` and `age` on Linux and macOS.
5. README: selecting the backend, `.sops.yaml` setup, environment variables, the
   plaintext-names tradeoff.

## Later

Ideas with enough shape to keep, not yet scheduled. Move an item to "Next up" when it is
ready to start, and record any design decision in DESIGN.md.

- A `sops-keyring list` command (or similar) to show services and usernames.
- A `sops-keyring init` command that writes a `.sops.yaml` creation rule for a given key
  beside the store (decision 16).
- A "root key path" setting, to keep the passwords inside an existing sops file.
- A short-lived cache of the decrypted store, if one sops process per call is too slow.
- Windows support with a cross-platform lock.

## Open questions

Decisions waiting on information or on the owner. Remove an entry once it is answered, and
record the answer where it belongs (DESIGN.md or the code).

- None. The design interview settled the questions; answers are DESIGN.md decisions 1-16.
