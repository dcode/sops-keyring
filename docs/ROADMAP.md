# Roadmap

Read this first when coming back to the project. The design and the reasons behind it are in
[DESIGN.md](DESIGN.md). Update this file in the same commit as the work it describes.

Last updated: 2026-12-16.

## Where things stand

- **Version:** 0.1.0, not yet tagged.
- **State:** version 1 of the spec is built. Reading (#4), setting (#5) and deleting (#7)
  work end to end: `keyring get`, `keyring set` and `keyring del`. The first `keyring set`
  creates the store with the keys of the user's `.sops.yaml` creation rule or recipient
  variable (#6). `get_credential` works with and without a username, and the backend passes
  `keyring`'s own conformance suite over the fake and over the real sops (#8).
- **Tests:** passing, 100% branch coverage. All hooks clean.
- **Next action:** set up PyPI trusted publishing (the first item under "Next up"), then
  tag 0.1.0. Confirming the key sources other than age and PGP can happen before or after.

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
- [x] [#8](https://github.com/dcode/sops-keyring/issues/8) Credentials without a username,
      and `keyring`'s conformance suite: `get_credential(service, None)` returns the
      service's only entry, or the first in file order, with its username decoded from the
      store (decisions 10 and 17); `keyring get --mode creds <service>` prints it.
      `keyring.testing.backend.BackendBasicTests` runs in `tests/test_conformance.py` over the
      fake and over the real sops with a throwaway age key (skipped without sops or age). It
      found that sops's YAML output loses a name that starts with a tab and holds a newline,
      so names now also encode the ASCII control characters as `%XX` (decision 17)
- [x] Code review fixes (standards and spec review of #3-#8 against the spec, #2): names
      are escaped only when sops cannot hold them (`[`, a control character, or a leading
      `%%`), so a store made by hand with `%` in its names (`https://h/a%20b`,
      `bob%40example.com`) reads, changes, deletes and round-trips through
      `get_credential` as written (decision 17 rewritten). A set refuses a service whose
      value is not a map instead of replacing it or crashing sops (decision 8), and a sops
      crash (exit 2) never shows its Go stack trace. The design's exit-code mapping now
      matches the code: exit 2 is a generic error, never "store missing", and a test pins
      that a `set` that exits 2 never creates a store. Every module-level constant is
      annotated, read-only parameters take `Mapping`, and each `Raises:` section names
      every error. The name codec is its own module, `sops_keyring.names`, and set and
      delete share one helper that wraps their failures
- [x] Release workflow publishes to PyPI with trusted publishing before creating the GitHub
      release (decision 18); package metadata (keywords, classifiers, project links) for the
      PyPI page; README "Installing" and "Releasing" updated. `actionlint` and
      `twine check --strict` pass; the workflow has not run yet (see below)

## Confirm against the real thing

Behavior that has automated tests but has never run against the real service, data or
environment. Give the exact command to run, and tick each one when it is checked.

- [x] The CI test job's sops and age install steps, and the adapter tests on macOS with
      Homebrew's sops and age. Checked on 2026-12-15 on
      [dcode/sops-keyring#9](https://github.com/dcode/sops-keyring/pull/9) at `5d40d65`: both
      test jobs installed sops 3.13.3 and age and ran all 84 tests, none skipped, at 100%
      branch coverage.

### Key sources other than age

The tests use age only, and nothing in CI contacts a KMS or Vault. For each key source
below, make a throwaway store whose `.sops.yaml` names that source, then run the round trip.
Run everything from a checkout of this repository, in one shell, so `uv run keyring` finds
the backend. Start each with a fresh directory for the store:

```bash
store="$(mktemp -d)"
```

Then, after the source's own setup, the round trip is the same for every source. It should
print the password, then the key the store names (a fingerprint, ARN, resource ID, vault
URL, or Vault address and key name), then exit status 1 for the deleted entry:

```bash
export PYTHON_KEYRING_BACKEND=sops_keyring.backend.SopsKeyring KEYRING_PROPERTY_PATH="$store/secrets.sops.yaml"
echo 'pä ss wörd' | uv run keyring set example.com alice
uv run keyring get example.com alice
grep -E '^ +(- )?(fp|arn|resource_id|vault_url|vault_address|key_name):' "$store/secrets.sops.yaml"
uv run keyring del example.com alice
uv run keyring get example.com alice; echo "exit $?"
```

- [x] **PGP**, with a throwaway GnuPG home and a key without a passphrase. Checked on
      2026-12-15 in a cloud container with gpg 2.4.4 and sops 3.13.3: the round trip
      printed the password, the key's fingerprint from the store, and exit 1.

  ```bash
  export GNUPGHOME="$(mktemp -d)"
  gpg --batch --passphrase '' \
    --quick-generate-key 'sops-keyring test <test@example.com>' default default never
  fp="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr/ {print $10; exit}')"
  printf 'creation_rules:\n  - pgp: %s\n' "$fp" > "$store/.sops.yaml"
  ```

  Afterwards: `gpgconf --kill gpg-agent; rm -rf "$GNUPGHOME"`.

- [ ] **PGP with a passphrase**, on a desktop, to see that sops's pinentry prompt reaches
      the person and that `KEYRING_PROPERTY_TIMEOUT` (60 seconds by default) cuts off a
      prompt left unanswered. The setup above without `--passphrase ''` (gpg asks for one),
      then the round trip; once more with `KEYRING_PROPERTY_TIMEOUT=5` after
      `gpgconf --kill gpg-agent`, leaving the prompt unanswered: `keyring get` should fail
      after 5 seconds naming `KEYRING_PROPERTY_TIMEOUT`.

- [ ] **AWS KMS**, with a profile allowed to create, use and schedule the deletion of keys.

  ```bash
  export AWS_PROFILE=<profile>
  arn="$(aws kms create-key --description sops-keyring-test --query KeyMetadata.Arn --output text)"
  printf 'creation_rules:\n  - kms: %s\n' "$arn" > "$store/.sops.yaml"
  ```

  Afterwards: `aws kms schedule-key-deletion --key-id "$arn" --pending-window-in-days 7`.

- [ ] **GCP KMS**, in a project with the Cloud KMS API enabled, after
      `gcloud auth application-default login`.

  ```bash
  gcloud kms keyrings create sops-keyring-test --location global
  gcloud kms keys create store --keyring sops-keyring-test --location global --purpose encryption
  key="projects/$(gcloud config get-value project)/locations/global/keyRings/sops-keyring-test/cryptoKeys/store"
  printf 'creation_rules:\n  - gcp_kms: %s\n' "$key" > "$store/.sops.yaml"
  ```

  Afterwards (key rings cannot be deleted):

  ```bash
  gcloud kms keys versions destroy 1 --key store --keyring sops-keyring-test --location global
  ```

- [ ] **Azure Key Vault**, after `az login`, with an existing vault where you may create
      keys and use them to wrap and unwrap.

  ```bash
  kid="$(az keyvault key create --vault-name <vault> --name sops-keyring-test \
    --kty RSA --size 2048 --query key.kid --output tsv)"
  printf 'creation_rules:\n  - azure_keyvault: %s\n' "$kid" > "$store/.sops.yaml"
  ```

  Afterwards: `az keyvault key delete --vault-name <vault> --name sops-keyring-test`.

- [ ] **HashiCorp Vault**, with a throwaway dev server (no account needed; the `vault`
      program only).

  ```bash
  vault server -dev -dev-root-token-id=root > /dev/null &
  export VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root
  sleep 2 && vault secrets enable transit && vault write -f transit/keys/sops-keyring-test
  printf 'creation_rules:\n  - hc_vault_transit_uri: %s\n' \
    "$VAULT_ADDR/v1/transit/keys/sops-keyring-test" > "$store/.sops.yaml"
  ```

  Afterwards: `kill %1` (the dev server keeps nothing).

- [ ] The release workflow's PyPI job, on the first tagged release. Check: after the one-time
      setup under "Next up", run `hatch version` to confirm 0.1.0, then
      `git tag v0.1.0 && git push origin v0.1.0`, and read the "Publish to PyPI" and
      "Publish GitHub release" jobs; <https://pypi.org/project/sops-keyring/> should show
      0.1.0 with its attestations.

## Next up

Each item is one GitHub issue, a sub-issue of the spec
[dcode/sops-keyring#2](https://github.com/dcode/sops-keyring/issues/2), with its acceptance
criteria and native "blocked by" links. Decision numbers refer to [DESIGN.md](DESIGN.md).
Every ticket of the spec is done; nothing is queued.

1. **One-time PyPI setup (owner).** On PyPI, add a pending trusted publisher: project
   `sops-keyring`, owner `dcode`, repository `sops-keyring`, workflow `release.yml`,
   environment `pypi`. In the GitHub repository settings, create the `pypi` environment
   (optionally with required reviewers and limited to `v*` tags). Details in README,
   "Releasing".
2. Tag 0.1.0 and confirm the PyPI job (see "Confirm against the real thing").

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

- None. The owner accepted the spike's changes to decision 8 and the exit-code mapping on
  2026-12-15.
