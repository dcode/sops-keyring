# sops-keyring: design

The design record: the problem, the decisions made and the reasons for them. What is done and
what comes next is tracked in [ROADMAP.md](ROADMAP.md).

## Problem Statement

Python programs and tools built on the [`keyring`](https://pypi.org/project/keyring/) module
store their credentials in an OS keychain (macOS Keychain, Windows Credential Locker, Secret
Service). That works on one desktop, but not for secrets that must follow a user across
machines, live in a dotfiles or infrastructure repository, run on a headless host with no
keychain daemon, or be shared with a team under review. Teams that already manage secrets
with [sops](https://github.com/getsops/sops) have no way to point `keyring` at those files.

Constraints:

- The backend must implement the `keyring` backend interface, so that existing callers
  (`keyring.get_password(...)`, the `keyring` CLI, tools such as `twine` or `poetry`) work
  unchanged once it is selected.
- It must work with every key source sops supports (age, PGP, AWS KMS, GCP KMS, Azure Key
  Vault, HashiCorp Vault) without code per source: sops and its `.sops.yaml` creation rules
  decide which keys encrypt a file.
- Plaintext secrets must never be written to disk, and never appear in a process listing.

## Solution

`sops-keyring` is a `keyring` backend that keeps passwords in one sops-encrypted file (the
**store**), shaped as `service → username → password`. Every operation runs the `sops`
program: reads decrypt the store, writes ask sops to change one entry in place, and the first
write creates the store with `sops encrypt`, so `.sops.yaml` creation rules choose the keys.
The backend never handles key material and needs no code per key source.

Installing the package changes nothing on its own: the backend reports priority 0, which
keeps it out of `keyring`'s default chain. A user opts in the usual way
(`PYTHON_KEYRING_BACKEND` or `default-keyring` in `keyringrc.cfg`), or raises the priority
with `SOPS_KEYRING_PRIORITY` to put it into the chain. The store defaults to
`$XDG_CONFIG_HOME/sops-keyring/secrets.sops.yaml` (`~/.config/...` when unset), which suits a
dotfiles repository, and `KEYRING_PROPERTY_PATH` points it elsewhere.

## User Stories

### Selecting the backend

1. As a developer who manages secrets with sops, I want to select `sops-keyring` as my
   `keyring` backend, so that every tool built on `keyring` reads its credentials from my
   sops-encrypted store.
2. As a user of tools such as `twine`, `poetry` or `pip`'s keyring support, I want them to
   work unchanged with this backend, so that I do not have to reconfigure each tool.
3. As someone who installs a package that depends on `sops-keyring`, I want my existing
   keychain behavior to stay exactly as it was, so that no program starts running sops or
   prompting for a PGP passphrase without my say-so.
4. As a user who wants sops-backed secrets as a fallback, I want to raise the backend's
   priority with `SOPS_KEYRING_PRIORITY`, so that `keyring`'s chain asks the store after (or
   before) the OS keychain.
5. As a user without `sops` installed, I want `keyring` to skip this backend quietly, so that
   my programs keep working with the other backends.
6. As a user on a headless server with no keychain daemon, I want a working `keyring`
   backend, so that tools that store credentials can run there.
7. As a user, I want `keyring --list-backends` to show this backend with a clear name, so
   that I can confirm it is installed and see its priority.

### Storing and reading passwords

8. As a user, I want `keyring set <service> <username>` to store the password encrypted in
   my sops store, so that the password never sits on disk in plain text.
9. As a user, I want `keyring get <service> <username>` to return the stored password, so
   that programs can authenticate without prompting me.
10. As a program, I want a lookup for an entry that does not exist to return nothing, so that
    I can fall back to prompting the user.
11. As a user, I want setting an existing entry to replace its password, so that rotating a
    credential is one command.
12. As a user, I want passwords with whitespace, punctuation and non-ASCII characters to come
    back byte for byte, so that no password is mangled.
13. As a user, I want an empty password and an empty username to be stored and returned like
    any other value, so that the backend behaves like the other `keyring` backends.
14. As a user, I want several usernames under one service, so that I can keep credentials for
    more than one account on the same host.
15. As a program calling `get_credential(service, None)`, I want the service's username and
    password when it has one entry, and the first entry in file order when it has several, so
    that I can log in without knowing the username in advance.
16. As a user, I want `keyring del <service> <username>` to remove the entry, and the service
    too when it was the last username, so that the store does not fill with empty entries.
17. As a program, I want deleting an entry that does not exist to raise `keyring`'s
    `PasswordDeleteError`, so that I can tell it apart from a successful delete.
18. As a user who pulls a changed store from git, I want the next lookup to see the change,
    so that I never get a stale password.

### Keys and the store file

19. As a user of age, PGP, AWS KMS, GCP KMS, Azure Key Vault or HashiCorp Vault, I want my
    existing sops setup to protect the store, so that I do not manage a second set of keys.
20. As a user, I want the first write to create the store using my `.sops.yaml` creation
    rules, so that the right recipients can decrypt it from the start.
21. As a user without a matching creation rule, I want the first write to fail with a message
    that says so, so that I know to add a rule to `.sops.yaml`.
22. As a dotfiles user, I want the store in `~/.config/sops-keyring/` by default (or under
    `$XDG_CONFIG_HOME`), so that my dotfiles manager can track it.
23. As a user, I want to point the backend at another file with `KEYRING_PROPERTY_PATH`, so
    that I can keep separate stores per project or machine.
24. As a user who prefers JSON, I want a store ending in `.json` to be read and written as
    JSON, so that I can pick the format by the file name.
25. As a user who names the store `.env` or `.ini`, I want a clear error, so that I learn
    those formats cannot hold the nested layout.
26. As a team member reviewing a change to the store in git, I want to see which service and
    username changed, so that the review is meaningful; I accept that sops leaves those names
    unencrypted.
27. As a user whose decryption needs a person (a PGP passphrase, a hardware key), I want a
    generous timeout I can change with `KEYRING_PROPERTY_TIMEOUT`, so that slow prompts are
    not cut off.
28. As a user with sops outside `PATH`, I want to name the program with
    `KEYRING_PROPERTY_SOPS`, so that the backend finds it.
29. As a user, I want sops to see my environment (`SOPS_AGE_KEY_FILE`, `AWS_PROFILE`, Vault
    and GPG settings), so that it finds my keys the same way it does on the command line.

### Safety and failures

30. As a user, I want a password passed to sops on stdin, never on the command line, so that
    other users on the machine cannot read it from the process list.
31. As a user running two programs that write at once, I want both writes to land, so that no
    update is silently lost.
32. As a user whose keys are unavailable, I want `keyring`'s `KeyringLocked` error with a
    plain message, so that I know to unlock or provide the key.
33. As a user whose store fails sops's integrity check, I want a clear error and no password,
    so that I never use a tampered or corrupted value.
34. As a user whose write fails, I want `keyring`'s `PasswordSetError` with the reason, so
    that I know the password was not saved.
35. As a user who hand-edited the store and left a number, list or map where a password
    belongs, I want an error naming the service and username, so that I can fix it instead of
    receiving a wrong password.
36. As a user with a sops release older than the backend needs, I want a clear error on first
    use naming the minimum version, so that I know to upgrade.
37. As any user, I want no error message or log line to contain a password, so that secrets
    do not leak into terminals, logs or bug reports.
38. As a user of any program that imports `keyring`, I want the import to start no process,
    so that the backend costs nothing until it is used.

### Maintaining the project

39. As a maintainer, I want the backend's behavior tested against an in-process fake of sops,
    so that the suite is fast and needs no keys or network.
40. As a maintainer, I want the real sops adapter tested in CI on Linux and macOS with a
    throwaway age key, so that changes in sops's command line or exit codes are caught.
41. As a contributor without sops or age installed, I want the adapter tests skipped with a
    clear reason, so that the rest of the suite still runs.

## Implementation Decisions

### Overall shape

- **Backend.** A `keyring` backend class implements `get_password`, `set_password`,
  `delete_password` and `get_credential`, and reports `priority`. It holds the store's
  rules: the layout, path resolution, validation of values, write locking and the mapping
  onto `keyring`'s errors. How names are written in the store (decision 17) is a module of
  its own, `sops_keyring.names`. It talks to sops only through the seam below.
- **The seam: a `Sops` protocol.** Four operations on a store path: decrypt the whole
  document (`decrypt`, #4); set one value at a key path, with the value on stdin
  (`set_value`, #5); unset one key path, succeeding if it is already gone (`unset_value`,
  #7); and create a new store from a document on stdin (`create`, #6). Tests substitute an
  in-process fake; production uses the subprocess adapter. The key path the backend passes
  is already escaped (decision 17); the adapter refuses a key containing `[` rather than let
  sops address a different path.
- **Subprocess adapter.** Runs the `sops` program with a fixed argument list (never a
  shell), the full inherited environment, secrets on stdin, and a timeout. It maps sops's
  exit codes onto the package's errors, as measured by the spike (#3) on sops 3.13.3: 100 to
  "store missing"; 128 (no key could decrypt the data key) to locked; 51 (MAC wrong or
  missing) and 25 (a value fails to decrypt) to an integrity error; exit 1 whose message
  says "no matching creation rules" or "config file not found" to "no creation rule";
  anything else, 2 included, to a generic sops error. Only `decrypt` exits 100 for a missing
  file. `set` and `unset` exit 2 for one, but 2 is also what sops exits with when it crashes
  (a Go panic), so it is never read as "store missing": that would let `set_password` create
  a new store over one that exists (a test pins this; corrected after the code review, as
  this paragraph used to say 2 meant missing). Instead, `decrypt`, `set` and `unset` check
  that the store exists before running sops, and report a missing store themselves; the
  store's directory must exist anyway to be sops's working directory (decision 16), and exit
  100 still covers a store removed in between. The first draft named 2, 111 and 52, but
  `decrypt` reports a missing file as 100 and 3.13.3 never returns 111 or 52. sops's
  messages name keys, not values, with two exceptions the spike found: exit 25 quotes a
  plaintext value a person added by hand, and a store that is not valid YAML or JSON (exit
  1) quotes the offending text, whichever command read it; and a crash (exit 2) prints a Go
  stack trace. The adapter therefore writes its own message, naming the store and the exit
  code, for exits 1, 2 and 25, and passes sops's message through for the others, except from
  `create`, whose input is all plaintext: there it withholds sops's message for every exit
  (for example, `encrypt` reports input it cannot parse with exit 2 and quotes it). On first
  use in a process (by any operation, read or write) it runs `sops --version
  --disable-version-check` and checks the first line against the minimum; a pass is
  remembered per program for the life of the process, and output it cannot parse (or a
  failed run, as from a sops too old to know the flag) is a configuration error that names
  the minimum, like a version that is too old. `decrypt` asks sops for JSON (`--output-type
  json`) whatever the store's format, so the standard library parses it and the package
  needs no YAML library; sops keeps the file's order.
- **Registration.** A `keyring.backends` entry point makes `keyring` load the backend.

### Decisions

1. **Run the `sops` program; do not reimplement sops.** The program supports every key
   source, and following its releases costs nothing. A Python reimplementation would need
   code and credentials handling per key source.
2. **Synchronous, not async.** `keyring`'s interface is synchronous. An async core would
   need `asyncio.run()` inside each call, which fails when the caller already runs an event
   loop. This is a deliberate exception to the project's async-for-I/O convention.
3. **Priority 0 by default; opt in to use it.** The backend raises `RuntimeError` from
   `priority` (so `keyring` skips it) when `sops` cannot be found or the platform is not
   POSIX. Otherwise it reports `SOPS_KEYRING_PRIORITY` (default 0; a value that is not a
   number also raises `RuntimeError`). `keyring`'s default chain includes only backends
   above 0, and asks them in priority order on every lookup, so any positive default would
   make unrelated programs run sops (and possibly prompt for a passphrase) whenever the OS
   keychain misses. Above about 5 the backend would also take every write. `priority` only
   looks up the program on `PATH`; it never starts a process.
4. **One store, `service → username → password`.** The store's format follows its extension:
   `.yaml`/`.yml` or `.json`. Other extensions are rejected with a configuration error,
   because dotenv and ini cannot nest. The extension is matched case-sensitively, as sops
   matches it to pick the format (`.YAML` would be read as binary). A value that is not a
   string is an error naming the service and username, and so is a service whose value is
   not a map. The store belongs to the backend entirely.
5. **Service and username are visible in the store.** sops encrypts values, not map keys.
   This is normal for sops, keeps diffs reviewable and allows listing; it is documented in
   the README. Hashing the names was rejected: it costs readability and listing for little.
6. **Store location.** `KEYRING_PROPERTY_PATH` (set through `keyring`'s own property
   mechanism), else `$XDG_CONFIG_HOME/sops-keyring/secrets.sops.yaml`, else
   `~/.config/sops-keyring/secrets.sops.yaml`, on Linux and macOS alike. A relative
   `KEYRING_PROPERTY_PATH` is taken from the caller's working directory and `~` in it is
   expanded; an empty or relative `XDG_CONFIG_HOME` is ignored, as the XDG base directory
   spec says.
7. **Creating the store.** The first `set_password` against a missing store creates it with
   `sops encrypt --filename-override <store>`, reading the document from stdin, so
   `.sops.yaml` creation rules choose the keys. The encrypted output goes to a temporary
   file in the same directory and is renamed into place. No rule matching is a configuration
   error. The backend passes no key options of its own. Where sops looks for `.sops.yaml` is
   decision 16. As built in #6: `set_password` first creates the store's directory (mode
   0700, for that directory only; parents get the usual mode), then, under the write lock,
   decrypts the store (decision 8) and creates it only when that reports it missing, with
   the one new entry; so two first writes take turns (decision 9). The adapter runs `sops
   encrypt --input-type json --filename-override <store name>`: the name alone, not the
   absolute path, since sops joins a relative name to its working directory (the store's, as
   found by the kernel, with symbolic links resolved) and matches a rule's `path_regex`
   against the path from the config's directory. An absolute path through a symbolic link (a
   `~/.config` linked into a dotfiles repository) fails that match, and a `path_regex` rule
   then never applies; measured on 3.13.3. sops writes the encrypted store to stdout; the
   adapter writes it to a file named like decision 8's copy (mode 0600, so the store is
   readable by its owner only), flushes it and renames it over the store, removing it in
   every case. "No creation rule" is told from other exit-1 failures by sops's message (`no
   matching creation rules` or `config file not found, or has no creation rules`); the error
   the user sees is the adapter's own, naming the store, the directory sops searched upward
   from, and both fixes. A store created by hand between the failed decrypt and the rename
   is replaced; writers that use the lock cannot race this way.
8. **Writes go through sops, on a copy renamed into place** (accepted by the owner on
   2026-12-15, after the spike). Setting uses
   `sops set --value-stdin`; deleting uses `sops unset --idempotent`, followed by unsetting
   the service when its last username is gone (sops leaves an empty `service: {}` map
   otherwise). sops does the decrypt, change and re-encrypt, so plaintext never exists
   outside the sops process. The spike (#3) found that `sops set` and `sops unset` rewrite
   the file in place (truncate and write, same inode), so they are not atomic: a reader can
   see a short file and a crash leaves a broken store. So, under the write lock, the backend
   copies the store to a temporary file in the same directory whose name ends in the store's
   extension (sops picks the format from it), keeping the store's permission bits, runs
   `sops set` or `sops unset` on the copy, and renames the copy over the store; on failure
   it removes the copy. `sops set` adds a missing service as well as a missing username.
   The value on stdin is JSON: the backend sends `json.dumps(password)`, since raw text
   fails (exit 7) and unquoted digits would be stored as a number. The documented fallback
   (decrypt, change in memory, `sops encrypt` from stdin) was rejected: it draws a new data
   key and the keys from `.sops.yaml` on every write, so every ciphertext in the store
   changes (unreviewable diffs, against story 26), every write needs a matching creation
   rule (against decision 16, where only creation does), and keys added later with
   `sops updatekeys` are dropped. `sops set` on a copy keeps the store's own keys and the
   ciphertext of every value it does not touch. **Limit found by the spike:** sops's key
   path parser splits on `[` with no escaping, so a service or username containing `[`
   cannot be addressed (exit 7), and a name such as `x"]["y` would address a different
   path. Decision 17 handles such names by escaping them in the store. As built in #5: the
   copy is named `.<store name>.<random><store extension>`, is flushed to disk before the
   rename, and is removed in every case. **A set checks the service first** (changed after
   the code review): under the write lock it decrypts the store and refuses, with the
   `StoreFormatError` a read raises, a service whose value is not a map, then runs
   `sops set`; so a set costs two sops processes. Without the check, `sops set` silently
   replaced a service a person hand-edited into a string or number with a map holding the
   new entry, losing what was there, and crashed (a Go panic, exit 2, with a stack trace)
   on a list. A delete already reported such a service, so set and delete now agree with
   reads (decision 4). The adapter also never passes on what sops prints when it crashes:
   for exit 2, from any command, it writes its own message naming the store and the exit
   code. As built in #7: a delete decrypts the store
   under the lock to check that the entry exists (decision 9), so it costs two sops
   processes. When the entry is its service's last username, it unsets the service alone
   instead of the username and then the service: one `sops unset`, one rename, and no moment
   when the store holds `service: {}`. A delete removes an entry whatever its value, so a
   number or map a person left where a password belongs can be deleted; a service that is
   not a map is reported, as a read reports it.
9. **Write locking.** Every write holds an exclusive `fcntl.flock` on a lock file beside the
   store for its whole read-change-write, including the existence check before a delete.
   Reads do not lock. POSIX only, which matches decision 13. The lock file is
   `<store name>.lock` (for example `secrets.sops.yaml.lock`), created with mode 0600 and
   never removed, since removing it would let a waiting writer and a new one lock different
   files. It is empty; the README says to keep it out of git. A store whose directory does
   not exist is reported as a missing store; `set_password` creates the directory before it
   locks (decision 7), so only a delete meets this. The lock waits as long as the other writer
   takes, which is bounded by that writer's sops timeout (decision 15).
10. **`get_credential`.** With a username, it returns that entry or nothing. Without one, it
    returns the service's entry when there is exactly one, and the first in file order when
    there are several, matching the OS keychain backends.
    As built in #8: the first in file order is the first username in the decrypted
    document, since sops decrypts a YAML or JSON store keeping its order and Python's `dict`
    keeps it too. A service with no usernames (a hand-edited `service: {}`) and a store that
    does not exist yet give nothing, as a missing service does. A first password that is not
    a string is the same `StoreFormatError` as for `get_password`; the backend does not skip
    to a later username, since a store with that error needs fixing either way.
11. **Errors.** One base, `SopsKeyringError`, with a subclass per failure a caller can act
    on, each also subclassing the matching `keyring` error so existing callers catch it:
    keys unavailable → `KeyringLocked`; a failed write → `PasswordSetError`; deleting a
    missing entry → `PasswordDeleteError`; configuration (bad extension, no creation rule,
    sops missing or too old, invalid priority) and integrity failures → `KeyringError`. A
    missing entry on read returns `None`, as `keyring` expects, and so does a read from a
    store that does not exist yet (it holds no entries). `priority`'s failures (not POSIX,
    sops not found, invalid priority) raise `UnavailableError`, a configuration error that
    is also a `RuntimeError`, which is what `keyring` needs to skip the backend. A store
    without the layout of decision 4 raises `StoreFormatError` (a `KeyringError`). No
    message contains a value from the store. A write that fails in sops (keys unavailable,
    integrity, anything else) or cannot create the store's directory raises `WriteError` (a `PasswordSetError`)
    whose message names the service, the username and sops's reason, with sops's error as
    its `__cause__`, so a caller of `set_password` needs to catch only `PasswordSetError`. So
    does a service that is not a map, which a set refuses rather than replace (decision 8),
    with the `StoreFormatError` as its `__cause__`.
    Configuration errors, including a sops that is too old, are not wrapped: they are not a
    failure of this write but of the setup, and stay `ConfigError` (settled in #5); so does
    the missing creation rule of a first write (#6).
    Deleting follows the same rule (settled in #7): a missing username, a missing service, a
    missing store, a service that is not a map, and any failure in sops raise `DeleteError`
    (a `PasswordDeleteError`) naming the service and username, with the underlying error,
    if any, as its `__cause__`, so a caller of `delete_password` needs to catch only
    `PasswordDeleteError`; configuration errors stay `ConfigError`.
12. **No cache.** Every call runs sops, so a store changed by `git pull` or another process is
    seen immediately and decrypted values do not linger. The cost is a sops process per
    call; a cache can come later if that proves too slow.
13. **Linux and macOS only.** That is what CI tests and what `fcntl` supports. Windows is out
    of scope for version 1.
14. **Minimum sops version: 3.11.0.** Set by the spike (#3) from the features decisions 7
    and 8 rely on: `set --value-stdin` arrived in 3.11.0, the latest of them (the rest are in
    "Further Notes"). Checked once per process on first use with
    `sops --version --disable-version-check`, never during `priority`.
15. **Timeout and program path.** Each sops call has a timeout of 60 seconds by default,
    because a PGP or hardware-key prompt may be waiting on a person;
    `KEYRING_PROPERTY_TIMEOUT` changes it. `KEYRING_PROPERTY_SOPS` names the program (default
    `sops`, found on `PATH`).
16. **sops runs from the store's directory.** sops looks for `.sops.yaml` starting from its
    working directory and moving up through the parents, not from the file it encrypts. The
    backend runs inside whatever program calls `keyring`, from wherever that program is, so
    every sops call sets its working directory to the store's directory. The search then
    starts at the store (its folder, a dotfiles repository root, `~/.sops.yaml`) and a
    `.sops.yaml` in the caller's project can never choose the keys for the user's store.
    `SOPS_CONFIG` and the recipient variables (`SOPS_AGE_RECIPIENTS`, `SOPS_PGP_FP`,
    `SOPS_KMS_ARN` and the rest) keep working through the inherited environment. Creating the
    store is what needs this most, since an existing store lists its keys in its own
    metadata; but `sops decrypt` also reads `.sops.yaml` from its working directory and fails
    (exit 1) on one that does not parse, so this also keeps a broken `.sops.yaml` in the
    caller's project from breaking reads (found while building #4). There
    is no `init` command in version 1; the README shows a minimal `.sops.yaml` and the
    recipient-variable alternative, and the "no creation rule" error names the store, says
    where sops searched and suggests both.
17. **Only names sops cannot hold are escaped in the store** (rewritten on 2026-12-15 after
    the code review; the owner chose "escape only odd names"). sops's key paths cannot
    address a name containing `[` (decision 8), yet `keyring`'s own conformance suite uses
    service names and usernames with every punctuation character. And sops (3.13.3, through
    its YAML library) writes a key that starts with a tab and holds a newline as `null`, so
    the entry is lost and the store no longer decrypts (exit 25), as the suite's whitespace
    names found in #8. So a service name or username is stored exactly as given unless it
    contains `[` or an ASCII control character (U+0000 to U+001F, U+007F), or starts with
    `%%`. Only those names are stored escaped: `%%`, then the name with each `%`, `[` and
    control character written as `%` and two uppercase hex digits (`%25`, `%5B`, `%09`,
    `%0A`), every other character as is. `https://[::1]:8080` is stored as
    `%%https://%5B::1]:8080`. Escaping a name that starts with `%%` keeps the marker
    unambiguous. Reading a stored name: one that starts with `%%` loses the marker and has
    its escapes decoded; any other is the name itself. The two are exact inverses for every
    name `keyring` can pass, which a test checks for every name of up to four characters
    drawn from `%`, `[`, a tab and three letters. A read looks up the stored form of the
    name it was given, so it finds exactly the names a write stores; `get_credential`
    without a username decodes the username it reads from the store.
    Ordinary names, including URLs and addresses holding `%` such as `https://h/a%20b` or
    `bob%40example.com`, appear in the store exactly as given, so a store made by hand reads,
    changes and deletes as written and diffs stay readable (decision 5). The first scheme
    escaped every `%` (as `%25`) and decoded only its own escapes, and the review found it
    broke such stores: `get_password("https://h/a%20b", ...)` missed the hand-written entry,
    a `set` added a second service `https://h/a%2520b`, and `get_credential` returned a
    username (`bob%40corp`) that then could not be read or deleted. Rejecting names holding
    `[` (the spike's first proposal) was dropped because the backend would not be fully
    `keyring`-compatible; a list-of-entries layout was rejected because it hides which entry
    a diff changed. Escaped names keep `[`, control characters and NUL (which cannot appear
    in a command line) out of sops's key path; a space and every non-ASCII character are
    stored as given. YAML needs a name that starts with `%` quoted; sops quotes the ones it
    writes, and the README tells anyone editing the store by hand.
    **Limitation: a hand-written name that starts with `%%` but is not escaped.** No name a
    caller gives is stored that way (`stored_name` would escape its `%%`), so such an entry
    cannot be reached through `keyring`: reads, writes and deletes of other names are
    unaffected and never touch it, and a `set` of the same text stores a separate, escaped
    entry beside it. Only `get_credential` without a username can meet it, when it is the
    service's first username; that raises `StoreFormatError` naming the stored username and
    the service, as a first password that is not a string does (decision 10), rather than
    return a username that cannot be looked up. The person renames it in the store.
18. **Releases publish to PyPI with trusted publishing** (decided on 2026-12-16). A `v*` tag
    that matches `__version__` runs CI, then uploads the sdist and wheel that CI built to
    PyPI with `pypa/gh-action-pypi-publish`, then creates the GitHub release with the same
    files. Trusted publishing (an OIDC token from the release workflow and its `pypi`
    environment) means no PyPI token is stored in the repository or its secrets, and the
    upload carries PEP 740 attestations. The GitHub release waits for PyPI because a PyPI
    upload cannot be replaced: a release exists on GitHub only for a version that is on
    PyPI. The trusted publisher and the `pypi` environment are set up once by the owner
    (README, "Releasing").

### Tooling and code style

- Python 3.14+, uv for environments, hatchling build with the version read from
  `__version__`.
- Async for all I/O except where an interface forces otherwise (see decision 2),
  Google-style docstrings, strict annotations throughout (`X | None`, never `Optional`;
  built-in generics such as `list[]`).
- ruff (lint and format, line length 100, including the `S` security and `PT` pytest
  rules), ty (type check, warnings are errors), rumdl
  (Markdown), taplo (TOML), all through pre-commit. Settings live in `pyproject.toml`, except
  taplo's, which live in `.taplo.toml`.
- pytest with branch coverage held at 100%. hatch scripts: `hatch test`,
  `hatch fmt`, `hatch run types`, `hatch run hooks`, `hatch run check`, `hatch build`.
- American English everywhere. Conventional-commit messages.
- GitHub Actions: pre-commit job, test job on Linux and macOS, build job that installs the
  wheel into a clean environment. A `v*` tag publishes to PyPI and then a GitHub release
  after checking that the tag matches `__version__` (decision 18). Dependabot runs weekly
  for Actions and Python.

## Testing Decisions

- A good test drives the backend through what a caller sees: the four `keyring` methods,
  `priority`, the returned values, the error types and their messages. It never inspects
  private state or the exact calls made to the fake.
- **Seam 1, the backend over the fake.** Nearly all behavior is tested here: the layout,
  `get_credential` ordering, empty usernames and passwords, deleting the last username,
  values that are not strings, path and priority resolution from the environment, error
  mapping, and locking (two writers in separate processes or threads, both writes land).
  The fake keeps documents in memory and can be told to fail the way sops fails.
- **Seam 2, the adapter against real sops.** With a throwaway age key and a `.sops.yaml` in
  a temporary directory, these tests cover the exact command lines, the exit-code mapping
  (missing file, wrong key, tampered MAC, no creation rule), the version check, that no
  plaintext file appears, and an end-to-end round trip. They are skipped with a reason when
  `sops` or `age` is not installed. What sops cannot be made to do on cue (an exit code
  such as 100 for a store removed mid-call, a call that hangs) and how the adapter runs the
  program (working directory, inherited environment, arguments, timeout) are tested with a
  small shell script standing in for sops, named through `KEYRING_PROPERTY_SOPS`; those
  tests need neither sops nor age.
- **End to end.** A few tests run the real `keyring` command (`python -m keyring`) in a
  fresh interpreter with `PYTHON_KEYRING_BACKEND` set, against a store made with the real
  sops: `keyring get`, a missing entry, and `--list-backends`, which also proves the entry
  point is installed.
- **Prior art.** `keyring` ships `keyring.testing.backend.BackendBasicTests`, a conformance
  suite for backends. It runs against the backend at both seams; it is the one place where
  tests use a class, because the suite is written that way. The project's own tests are
  plain functions, mirroring the source modules. As built in #8: `tests/test_conformance.py` holds
  one subclass per seam, over the fake and over the real sops with a throwaway age key and a
  `.sops.yaml` beside the store (skipped without sops or age). A module-level autouse
  fixture points `KEYRING_PROPERTY_PATH` at a fresh directory: pytest sets it up before the
  suite's own class fixture creates the backend, and tears it down (with the age key's
  environment) only after the suite deletes what it stored. The suite's names are random,
  so it found the control-character loss of decision 17 only in some runs; fixed tests at
  both seams now pin it.
- CI installs `sops` and `age` (pinned release binaries on Linux, Homebrew on macOS), so the
  adapter tests always run there and branch coverage stays at 100%. The README tells
  contributors to install both to reach full coverage locally.
- Nothing contacts a real KMS or Vault. Key sources other than age are listed in ROADMAP.md
  under "Confirm against the real thing", with the command to run.

## Out of Scope

What this project deliberately does not do, each with the reason.

- **Windows.** No `fcntl`, and CI does not test it. Revisit with a cross-platform lock.
- **Sharing a sops file with other data** (passwords under a key inside an existing secrets
  file). The store belongs to the backend; a "root key path" setting can come later.
- **A command-line tool of our own** (`init`, `list`). The `keyring` CLI already covers get,
  set and delete. Listing is under "Later" in ROADMAP.md.
- **Caching decrypted stores.** See decision 12.
- **Choosing keys.** The backend passes no key options to sops; `.sops.yaml` and the store's
  own metadata decide.

## Further Notes

- `keyring` facts behind decision 3 (version 25.7): when more than one backend is viable, the
  default is the chainer backend (priority 10), which wraps every backend above priority 0,
  sorted highest first. Reads try each until one returns a password; writes and deletes go
  to the first. The OS keychains report 4.8 to 5.1. Backend properties come from
  `KEYRING_PROPERTY_*` environment variables; `keyringrc.cfg` only picks the backend.
- sops facts behind decisions 7, 8 and 11 (version 3.13.3): `set --value-stdin` and
  `--value-file` keep values out of process listings; `unset --idempotent` succeeds on a
  missing key; `encrypt` and `decrypt` take `--filename-override` for stdin input. Exit
  codes: 2 cannot read input, 51 MAC mismatch, 52 MAC not found, 91 invalid key path,
  111 no encryption key found, 128 could not retrieve key.
- sops facts behind decision 16: the config lookup starts at the working directory and walks
  up to 100 parents; `--config` or `SOPS_CONFIG` replaces the search. A creation rule's
  `path_regex` is matched against the file's path relative to the config file's directory,
  and a rule without `path_regex` matches every file.
- The exit codes above are the ones sops 3.13.3 defines (`cmd/sops/codes/codes.go`); the
  spike below records which ones it actually returns.

### Spike: the sops command line (#3)

Measured on sops 3.13.3 with age keys, by `scripts/probe_sops.py`. Rerun it with
`python scripts/probe_sops.py` (needs only `sops` and `age-keygen`; everything stays in a
temporary directory with its own `HOME` and `SOPS_AGE_KEY_FILE`). It prints each behavior
next to the 3.13.3 result and exits 1 when any differs, so it also checks a new sops release.

- **`sops encrypt` from stdin with `--filename-override` applies the creation rule**, and
  the rule comes from the `.sops.yaml` found from the working directory: run from the
  store's directory it used the store's rule; run from a caller's directory holding a
  catch-all rule for another key, it used the caller's rule and key. This confirms decision
  16. A rule in a parent directory matches with `path_regex` relative to that directory
  (`^sub/secrets\.sops\.yaml$`). Without `--filename-override` stdin input fails with exit
  8. No matching rule: exit 1, `error loading config: no matching creation rules found`. No
  `.sops.yaml` and no recipient variables: exit 1, `config file not found, or has no
  creation rules, and no keys provided through command line options`.

- **`sops set --value-stdin` is not atomic.** It decrypts, changes the tree, then
  `os.Create`s the file (truncate) and writes it; the inode stays the same. It adds a
  missing service as well as a missing username, keeps the ciphertext of every value it
  does not change, and needs no matching creation rule (a `.sops.yaml` that fails to parse
  still fails it). stdin is parsed as JSON: raw text exits 7 (`Value for --set is not valid
  JSON`), `123` is stored as a number, `"123"` as a string; whitespace, quotes, newlines,
  non-ASCII, an empty password and an empty username round-trip. Run on a copy whose name
  ends in `.yaml` (or with `--input-type`/`--output-type`) it works the same, and the copy
  renamed over the store decrypts; a copy ending in `.tmp` is parsed as JSON and fails.
  Re-encrypting the decrypted document with `sops encrypt` instead changes every
  ciphertext. Setting below an existing string replaces it with a map without complaint,
  and setting the root path (`""`) panics with exit 2.

- **Key paths** (`["service"]["username"]`) are parsed by splitting on `[`, then stripping
  one quote from each end of each part, with no escaping. A name containing `[` fails with
  exit 7 (`Invalid set index format`); `]` and `"` inside a name are kept, but a name such
  as `x"]["y` addresses `x`, then `y`. `svc.alice` style paths exit 7 for `set`/`unset` and
  91 for `decrypt --extract`.

- **`sops unset --idempotent` succeeds (exit 0)** on a missing username and on a missing
  service. Without `--idempotent` both exit 1 with `Key not found: <name>`. Unsetting the
  last username leaves `service: {}`; unsetting `["service"]` then removes it, and the
  store decrypts to `{}`. It writes in place, like `set`.

- **Failures** (`decrypt` unless noted):

  | Failure | Exit | Message (first line) |
  |---|---|---|
  | Store missing | 100 | `Error: cannot operate on non-existent file "<path>"` |
  | Store missing, `set`/`unset` | 2 | `Error reading file: open <path>: no such file or directory` |
  | Wrong age key, or key file missing | 128 | `Failed to get the data key required to decrypt the SOPS file.` |
  | MAC tampered | 51 | `Cannot decrypt MAC: Could not decrypt with AES_GCM: ...` |
  | MAC removed | 51 | `MAC mismatch. File has no MAC, computed <hex>` |
  | A value's ciphertext tampered | 25 | `Error decrypting tree: ... Could not decrypt value: ...` |
  | A plaintext value added by hand | 25 | `... Input string <text> does not match sops' data format` |
  | Store not valid YAML | 1 | `yaml: unmarshal errors:`, then a line quoting the text |
  | No matching creation rule (`encrypt`) | 1 | `error loading config: no matching creation rules found` |
  | No `.sops.yaml` at all (`encrypt`) | 1 | `config file not found, or has no creation rules, ...` |
  | Invalid key path, `set`/`unset` | 7 | `Invalid set index format` / `Invalid unset index format` |
  | Invalid key path, `decrypt --extract` | 91 | `error parsing --extract path: ...` |
  | Missing key, `decrypt --extract` | 1 | `error truncating tree: component ['<name>'] not found` |

  Exit 111 (no encryption key found) and 52 (MAC not found) are defined but no code path in
  3.13.3 returns them. Exit 2 is ambiguous: a Go panic also exits 2. The messages for a
  hand-added plaintext value (25) and for a store that does not parse (1) quote the text,
  so the adapter must not pass them through (decision 11).

- **Version check.** `sops --version` contacts GitHub and prints warnings on stderr when it
  cannot. `sops --version --disable-version-check` prints only `sops 3.13.3` on stdout, exit
  0 (flag since 3.8.0; `SOPS_DISABLE_VERSION_CHECK=true` works since 3.10.0).

- **Releases that introduced each feature** (sops `CHANGELOG.md` and `cmd/sops/main.go` at
  each tag):

  | Feature | Release |
  |---|---|
  | `--version --disable-version-check` | 3.8.0 |
  | `encrypt`, `decrypt`, `set` subcommands; `--filename-override` | 3.9.0 |
  | `unset`, with `--idempotent` | 3.9.0 |
  | `encrypt`/`decrypt` read stdin without a device path | 3.10.0 |
  | `set --idempotent` (not needed) | 3.10.0 |
  | `set --value-stdin` | 3.11.0 |

  The minimum is therefore 3.11.0 (decision 14).
