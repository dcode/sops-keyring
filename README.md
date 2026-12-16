# sops-keyring

A `keyring` backend that keeps passwords in one [sops](https://github.com/getsops/sops)-encrypted
file, the **store**. Any key source sops supports (age, PGP, AWS KMS, GCP KMS, Azure Key Vault,
HashiCorp Vault) protects it; the backend runs the `sops` program and never handles keys itself.

**Status:** reading, storing and deleting work (`keyring get`, `keyring set`,
`keyring del`, and the matching `keyring` functions, `get_credential` included), and the
first `keyring set` creates the store. The backend passes `keyring`'s own conformance suite
(`keyring.testing.backend.BackendBasicTests`) against the real sops. Linux and macOS only.

## Requirements

- Python 3.14 or newer.
- The [`sops`](https://github.com/getsops/sops) program, version 3.11.0 or newer, on
  `PATH` or named by `KEYRING_PROPERTY_SOPS`, and whatever key source your store uses (for
  example
  [age](https://github.com/FiloSottile/age)).

## Installing

Install the package into the same environment as `keyring` and the programs that use it:

```bash
pip install sops-keyring
```

To use it from the `keyring` command line installed as a uv tool:

```bash
uv tool install keyring --with sops-keyring
```

Releases are published to [PyPI](https://pypi.org/project/sops-keyring/) and as
[GitHub releases](https://github.com/dcode/sops-keyring/releases).

## The store

The store maps each service to its usernames, and each username to its password:

```yaml
example.com:
  alice: correct horse battery staple
  bob: hunter2
pypi.org:
  __token__: <your-pypi-token>
```

It is YAML when its name ends in `.yaml` or `.yml`, and JSON when it ends in `.json`; any
other name is a configuration error. Every password must be a string.

**Service names and usernames are visible in the store.** sops encrypts values, not map
keys, so anyone who can read the file (or its git history) sees which services and
usernames it holds, but not the passwords.

**Names that sops cannot hold are escaped.** sops cannot address a name containing `[`,
and loses some names made of control characters, so a name holding `[` or an ASCII control
character is stored as `%%` followed by the name with each `%`, `[` and control character
written as `%` and two uppercase hex digits (a tab is `%09`, a newline `%0A`). A service
named `https://[::1]:8080` appears in the store as `"%%https://%5B::1]:8080"`. Every other
name is stored exactly as given, `%` included: `https://example.com/a%20b` and
`bob%40example.com` read the same in the store as in `keyring`. A name that itself starts
with `%%` is escaped too, so when you edit the store by hand, start a name with `%%` only
to write an escaped one, and quote it in YAML. A stored username that starts with `%%` but
is not escaped this way cannot be reached through `keyring`; `keyring get --mode creds`
reports it as a store format error.

The store is `$XDG_CONFIG_HOME/sops-keyring/secrets.sops.yaml`, or
`~/.config/sops-keyring/secrets.sops.yaml` when `XDG_CONFIG_HOME` is not set.

### Creating the store

The first `keyring set` creates the store, and its directory (readable by you only), with
`sops encrypt`. The backend passes sops no keys of its own: sops takes them from a
`.sops.yaml` creation rule, exactly as it would on the command line. The plaintext reaches
sops on stdin and is never written to disk.

The simplest setup is a `.sops.yaml` beside the store. For an age key:

```bash
mkdir -p ~/.config/sops-keyring
```

```bash
printf 'creation_rules:\n  - age: %s\n' "$(age-keygen -y ~/.config/sops/age/keys.txt)" > ~/.config/sops-keyring/.sops.yaml
```

which writes:

```yaml
creation_rules:
  - age: age1...your public key...
```

A rule may name PGP fingerprints, KMS keys or Vault paths instead, and may carry a
`path_regex`, matched against the store's path from the directory of the `.sops.yaml`.

The backend runs every sops command from the store's directory, so sops looks for
`.sops.yaml` there and then in each parent (such as your dotfiles repository, or
`~/.sops.yaml`); a `.sops.yaml` in whatever project calls `keyring` is never used.
`SOPS_CONFIG` still names a config file elsewhere.

Without a `.sops.yaml`, set a recipient variable for the first write instead:

```bash
SOPS_AGE_RECIPIENTS="$(age-keygen -y ~/.config/sops/age/keys.txt)" keyring set example.com alice
```

(`SOPS_PGP_FP`, `SOPS_KMS_ARN`, `SOPS_GCP_KMS_IDS`, `SOPS_AZURE_KEYVAULT_URLS` and
`SOPS_VAULT_URIS` work the same way.) Only creation needs a rule or a variable: later writes
keep the keys listed in the store itself. When sops finds neither, `keyring set` fails with
a `ConfigError` that names the store and the directory sops searched from, and creates
nothing.

To make the store by hand instead, run `sops edit secrets.sops.yaml` from its directory.

## Selecting the backend

Installing the package changes nothing: the backend's priority is 0, which keeps it out of
`keyring`'s automatic choice. Select it for one shell:

```bash
export PYTHON_KEYRING_BACKEND=sops_keyring.backend.SopsKeyring
```

or for every program, in `keyringrc.cfg` (`keyring diagnose` prints where that file lives):

```ini
[backend]
default-keyring = sops_keyring.backend.SopsKeyring
```

Then any tool built on `keyring` reads from and writes to the store:

```bash
keyring set example.com alice
```

```bash
keyring get example.com alice
```

`keyring set` adds a service or username, or replaces a password, and leaves every other
entry (and its ciphertext) as it was. The password reaches sops on stdin, never on a
command line. Each write runs `sops set` on an encrypted copy beside the store and renames
it over the store, so a reader never sees a half-written file; while it runs, it holds a
lock on `<store>.lock` (for example `secrets.sops.yaml.lock`), so programs writing at once
take turns and none of their changes is lost. The lock file stays beside the store: add it
to `.gitignore` if the store lives in a repository.

```bash
keyring del example.com alice
```

`keyring del` removes the entry, and the service too when that was its last username, so
the store keeps no empty services. Like `keyring set`, it runs `sops unset` on a copy
renamed over the store, under the same lock, and leaves every other ciphertext as it was.
Deleting an entry that is not there fails with `DeleteError`.

`keyring get` prints nothing (and exits 1) when the store has no such service or username.

Without a username, `keyring get --mode creds example.com` (or
`keyring.get_credential("example.com", None)` in Python) gives the service's username and
password: its only username, or the first in the store's order when it has several.
`keyring --list-backends` lists the backend as `sops_keyring.backend.SopsKeyring` with its
priority; it is missing from the list when `sops` cannot be found.

To have `keyring` ask the store alongside your OS keychain without selecting it, set
`SOPS_KEYRING_PRIORITY` above 0. The OS keychains report about 5: a lower value makes the
store a fallback, a higher one makes it take every write.

## Settings

All are environment variables. `KEYRING_PROPERTY_*` is `keyring`'s own mechanism for
backend settings.

| Variable | Default | Meaning |
|---|---|---|
| `KEYRING_PROPERTY_PATH` | `$XDG_CONFIG_HOME/sops-keyring/secrets.sops.yaml`, else under `~/.config` | The store. `~` is expanded; a relative path is taken from the working directory. |
| `KEYRING_PROPERTY_SOPS` | `sops` on `PATH` | The sops program. |
| `KEYRING_PROPERTY_TIMEOUT` | `60` | Seconds each sops call may take. Raise it if decryption waits on a PGP passphrase or a hardware key. |
| `SOPS_KEYRING_PRIORITY` | `0` | The backend's priority in `keyring`. Must be a number. |

sops runs with your full environment, so it finds your keys exactly as it does on the
command line (`SOPS_AGE_KEY_FILE`, `AWS_PROFILE`, Vault and GPG settings, and so on).

## Errors

Every error is a `sops_keyring.errors.SopsKeyringError` and also the matching `keyring`
error, so code written for any backend handles it:

- No key can decrypt the store: `LockedError`, a `keyring.errors.KeyringLocked`.
- The store fails sops's integrity check (tampered or corrupted): `IntegrityError`.
- A password could not be stored: `WriteError`, a `keyring.errors.PasswordSetError`, whose
  message gives sops's reason.
- A password could not be deleted, or there was none (no such service, username or store):
  `DeleteError`, a `keyring.errors.PasswordDeleteError`.
- A bad setting, a `sops` older than 3.11.0, no creation rule for a store that does not
  exist yet, or a store whose layout is wrong: `ConfigError` or `StoreFormatError`.

All of them are a `keyring.errors.KeyringError`. No message contains a password.

## Design and roadmap

[docs/DESIGN.md](docs/DESIGN.md) records the design: the problem, the decisions made and the
reasons for them. [docs/ROADMAP.md](docs/ROADMAP.md) tracks what is done, what still needs
checking, and what comes next.

## Development

Install the git hooks once after cloning:

```bash
uv run pre-commit install
```

The hooks lint and format Python (ruff), Markdown (rumdl) and TOML (taplo), and type-check
with ty. The tests that run the real `sops` need `sops` and `age` (with `age-keygen`) on
`PATH`; without them they are skipped and coverage falls short of 100%. To run everything by
hand:

```bash
uv run pre-commit run --all-files
```

```bash
uv run pytest
```

### Continuous integration

GitHub Actions runs on every pull request and on every push to `main`:

| Job | What it does |
|---|---|
| Lint, format and type-check | All pre-commit hooks: ruff, rumdl, taplo and ty |
| Test | Installs `sops` and `age` (checksum-pinned release binaries on Linux, Homebrew on macOS), then runs the test suite with the coverage threshold, on Linux and macOS |
| Build | Builds the sdist and wheel, installs the wheel into a clean environment, and uploads both as an artifact |

Dependabot opens weekly pull requests for GitHub Actions and Python dependency updates.

### Releasing

1. Bump the version: `hatch version minor` (or `patch`, `major`), then commit.

2. Tag that commit with the same version, prefixed with `v`, and push the tag:

   ```bash
   git tag v0.2.0 && git push origin v0.2.0
   ```

The release workflow checks that the tag matches `__version__`, runs the full CI suite,
publishes the sdist and wheel that CI built to PyPI, and then publishes a GitHub release with
the same files attached and generated release notes. The GitHub release is created only after
the PyPI upload succeeds. PyPI never accepts the same version twice, so a failed release
needs a new version number.

PyPI publishing uses [trusted publishing](https://docs.pypi.org/trusted-publishers/): PyPI
accepts a short-lived token from this repository's release workflow, and no API token is
stored anywhere. Set it up once, before the first release:

1. On PyPI, add a trusted publisher (before the project exists, as a "pending publisher" under
   your account's publishing settings) with: PyPI project name `sops-keyring`, owner `dcode`,
   repository `sops-keyring`, workflow `release.yml`, environment `pypi`.
2. In the GitHub repository settings, create an environment named `pypi`. Optionally add
   required reviewers to it, so every PyPI upload waits for an approval, and limit it to `v*`
   tags.

### With hatch

The same checks are available as [hatch](https://hatch.pypa.io/) commands, which manage their
own environments:

| Command | What it runs |
|---|---|
| `hatch test` | The test suite with branch coverage and the 100% threshold |
| `hatch test -k name --no-cov` | A subset of tests, without the coverage threshold |
| `hatch fmt` | ruff lint (with fixes) and format, using this project's settings |
| `hatch fmt --check` | The same, reporting only |
| `hatch run types` | ty type check |
| `hatch run hooks` | Every pre-commit hook on all files |
| `hatch run check` | Hooks, then tests |
| `hatch build` | Build the sdist and wheel into `dist/` |

Tool settings live in `pyproject.toml`, except taplo's, which it only reads from
`.taplo.toml`.
