# Roadmap

Read this first when coming back to the project. The design and the reasons behind it are in
[DESIGN.md](DESIGN.md). Update this file in the same commit as the work it describes.

Last updated: 2026-12-15.

## Where things stand

- **Version:** 0.1.0, not yet tagged.
- **State:** reading (#4), setting (#5) and deleting (#7) work end to end: `keyring get`,
  `keyring set` and `keyring del`. The first `keyring set` creates the store with the keys
  of the user's `.sops.yaml` creation rule or recipient variable (#6).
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
- [x] [#3](https://github.com/dcode/sops-keyring/issues/3) Spike: probed sops 3.13.3 with
      `scripts/probe_sops.py` (rerun: `python scripts/probe_sops.py`). Writes run `sops set`
      / `sops unset` on a copy renamed into place, since both rewrite the store in place
      (decision 8); names containing `[` are percent-encoded (decision 17); minimum sops 3.11.0 (decision
      14); exit-code mapping corrected (100 store missing, 25 integrity; 111 and 52 never
      returned). Findings in DESIGN.md, "Further Notes"
- [x] [#4](https://github.com/dcode/sops-keyring/issues/4) Read a stored password end to
      end: `sops_keyring.backend.SopsKeyring` with its `keyring.backends` entry point,
      `priority` (decision 3), store path and format (decisions 4 and 6), the `Sops`
      protocol (`decrypt` only) with an in-process fake in `tests/fakes.py`, the subprocess
      adapter in `sops_keyring.sops` with the spike's exit codes, and CI that installs sops
      3.13.3 and age 1.4.0 (checksum-pinned) on Linux and both from Homebrew on macOS
- [x] [#5](https://github.com/dcode/sops-keyring/issues/5) Set a password in an existing
      store: `set_password` and `Sops.set_value`, which runs `sops set --value-stdin` on a
      copy renamed over the store (decision 8), under an `fcntl` lock on `<store>.lock`
      (decision 9); names percent-encoded for `%` and `[` on write and read (decision 17);
      write failures are `PasswordSetError` (decision 11); the sops version (3.11.0 or
      newer) is checked once per process (decision 14). Concurrent `keyring set` processes
      against the real sops all land
- [x] [#7](https://github.com/dcode/sops-keyring/issues/7) Delete a password:
      `delete_password` and `Sops.unset_value`, which runs `sops unset --idempotent` on a
      copy renamed over the store (decision 8). Under the write lock it decrypts the store
      to check the entry exists, then unsets the username, or the whole service when that
      was its last username (decisions 8 and 9). A missing username, service or store, and
      any sops failure, raise `DeleteError`, a `PasswordDeleteError` (decision 11)
- [x] [#6](https://github.com/dcode/sops-keyring/issues/6) Create the store on the first
      write: `Sops.create` runs `sops encrypt --input-type json --filename-override <store
      name>` from the store's directory with the document on stdin, and renames the output
      into place (decisions 7 and 16); `set_password` creates the store's directory (0700)
      and, under the write lock, creates the store when `sops set` finds none (decision 9).
      Works with a `.sops.yaml` beside the store or in a parent (also through a symbolic
      link), with `SOPS_AGE_RECIPIENTS`, and with `SOPS_CONFIG`; a `.sops.yaml` in the
      caller's directory is never used. No creation rule is a `ConfigError` that names the
      store, the directory sops searched from, and both fixes. Concurrent first `keyring set`
      processes against the real sops all land

## Confirm against the real thing

Behavior that has automated tests but has never run against the real service, data or
environment. Give the exact command to run, and tick each one when it is checked.

- [x] The CI test job's sops and age install steps, and the adapter tests on macOS with
      Homebrew's sops and age. Checked on 2026-12-15 on
      [dcode/sops-keyring#9](https://github.com/dcode/sops-keyring/pull/9) at `5d40d65`: both
      test jobs installed sops 3.13.3 and age and ran all 84 tests, none skipped, at 100%
      branch coverage.

## Next up

Each item is one GitHub issue, a sub-issue of the spec
[dcode/sops-keyring#2](https://github.com/dcode/sops-keyring/issues/2), with its acceptance
criteria and native "blocked by" links. Decision numbers refer to [DESIGN.md](DESIGN.md).
Item 1 can start now: #4, #6 and #7, which it waited on, are done.

1. [#8](https://github.com/dcode/sops-keyring/issues/8) Credentials without a username, and
   `keyring`'s conformance suite. Blocked by: #4, #6, #7 (all done). It adds the function that decodes
   stored names (decision 17), needed when `get_credential` lists a service's usernames.
   In progress: names are now also encoded for control characters (decision 17), as the
   conformance suite found that sops's YAML output loses a name that starts with a tab and
   holds a newline. `get_credential` works with and without a username (decision 10), and
   decodes the username it reads from the store; `keyring get --mode creds <service>` prints
   it. Left: the conformance suite at both seams, and the key sources to confirm.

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

- Does the owner accept the spike's change to decision 8 (`sops set` / `sops unset` on a
  copy renamed into place instead of the decrypt-and-encrypt fallback) and the corrected
  exit-code mapping? Raised on [#2](https://github.com/dcode/sops-keyring/issues/2). Names
  containing `[` are settled: percent-encoded (decision 17).
