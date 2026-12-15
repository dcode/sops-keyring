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
- [x] Spec broken into six tickets, #3-#8, with blocking links

## Confirm against the real thing

Behavior that has automated tests but has never run against the real service, data or
environment. Give the exact command to run, and tick each one when it is checked.

- [ ] Nothing yet.

## Next up

Each item is one GitHub issue, a sub-issue of the spec
[dcode/sops-keyring#2](https://github.com/dcode/sops-keyring/issues/2), with its acceptance
criteria and native "blocked by" links. Decision numbers refer to [DESIGN.md](DESIGN.md).
Items 1 and 2 can start now.

1. [#3](https://github.com/dcode/sops-keyring/issues/3) Spike: probe the sops command line
   (settles decisions 8 and 14). Blocked by: none.
2. [#4](https://github.com/dcode/sops-keyring/issues/4) Read a stored password end to end
   (tracer bullet: backend, entry point, fake, adapter, CI with sops and age). Blocked by:
   none.
3. [#5](https://github.com/dcode/sops-keyring/issues/5) Set a password in an existing store.
   Blocked by: #3, #4.
4. [#6](https://github.com/dcode/sops-keyring/issues/6) Create the store on the first write.
   Blocked by: #3, #5.
5. [#7](https://github.com/dcode/sops-keyring/issues/7) Delete a password. Blocked by: #5.
6. [#8](https://github.com/dcode/sops-keyring/issues/8) Credentials without a username, and
   `keyring`'s conformance suite. Blocked by: #4, #6, #7.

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
