"""The seam between the backend and the sops program.

The backend talks to sops only through the `Sops` protocol. `SubprocessSops` runs the real
program; tests substitute an in-process fake.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Protocol

from sops_keyring.errors import (
    ConfigError,
    IntegrityError,
    LockedError,
    SopsError,
    SopsKeyringError,
    StoreMissingError,
)

DEFAULT_PROGRAM: str = "sops"
"""The sops program, looked up on `PATH`, when `KEYRING_PROPERTY_SOPS` is not set."""

DEFAULT_TIMEOUT: float = 60.0
"""Seconds each sops call may take: generous, as a passphrase prompt may wait on a person."""

# Exit codes measured on sops 3.13.3 by the spike (#3); see DESIGN.md, "Spike: the sops command
# line". 111 and 52 are defined by sops but no code path returns them.
MISSING_EXIT_CODE: int = 100
"""`decrypt` of a file that does not exist."""

LOCKED_EXIT_CODES: frozenset[int] = frozenset({128})
"""No key could decrypt the store's data key."""

INTEGRITY_EXIT_CODES: frozenset[int] = frozenset({25, 51})
"""51: the MAC is wrong or missing. 25: a value fails to decrypt (tampered, renamed, or added
by hand in plain text)."""

MINIMUM_VERSION: tuple[int, int, int] = (3, 11, 0)
"""The oldest sops with every feature the adapter uses: `set --value-stdin` arrived in 3.11.0."""

VERSION_PATTERN: re.Pattern[str] = re.compile(r"sops (\d+)\.(\d+)\.(\d+)")
"""The first line of `sops --version`, such as `sops 3.13.3 (latest)`."""

_checked_programs: set[str] = set()
"""The programs whose version passed the check in this process, so it runs once each."""

CRASH_EXIT_CODE: int = 2
"""sops crashed (a Go panic, which prints a stack trace) or could not read its input file.

sops 3.13.3 panics with this code when `set` or `unset` meets a list where the key path
expects a map, and `encrypt` uses it for input it cannot parse.
"""

QUOTING_EXIT_CODES: frozenset[int] = frozenset({1, 25})
"""Exits whose sops message can quote plaintext from the store, so it is never shown.

25 quotes a plaintext value added by hand; 1 quotes the text of a store that does not parse.
"""


class Sops(Protocol):
    """The operations the backend needs from sops, each on one store file."""

    def decrypt(self, store: Path) -> dict[str, object]:
        """Decrypt the whole store.

        Args:
            store: The absolute path of the store.

        Returns:
            The decrypted document.

        Raises:
            ConfigError: The sops program cannot be run, or is older than 3.11.0.
            StoreMissingError: The store does not exist.
            LockedError: None of the store's keys is available.
            IntegrityError: The store failed sops's integrity check.
            SopsError: sops failed for another reason.
        """
        ...

    def set_value(self, store: Path, keys: Sequence[str], value: str) -> None:
        """Set the string at a key path in the store, adding any missing maps on the way.

        The value reaches sops on stdin, never on its command line.

        Args:
            store: The absolute path of the store, which must exist.
            keys: The key path, outermost first, such as `[service, username]`. No key may
                contain `[`: sops cannot address it.
            value: The string to store.

        Raises:
            ConfigError: The sops program cannot be run, or is older than 3.11.0.
            StoreMissingError: The store does not exist.
            LockedError: None of the store's keys is available.
            IntegrityError: The store failed sops's integrity check.
            SopsError: sops failed for another reason; the store is unchanged.
        """
        ...

    def unset_value(self, store: Path, keys: Sequence[str]) -> None:
        """Remove the key path from the store, and everything under it, if it is there.

        Succeeds when the key path is already gone. A map emptied by the removal stays in the
        store, as `sops unset` leaves it.

        Args:
            store: The absolute path of the store, which must exist.
            keys: The key path, outermost first, such as `[service, username]`. No key may
                contain `[`: sops cannot address it.

        Raises:
            ConfigError: The sops program cannot be run, or is older than 3.11.0.
            StoreMissingError: The store does not exist.
            LockedError: None of the store's keys is available.
            IntegrityError: The store failed sops's integrity check.
            SopsError: sops failed for another reason; the store is unchanged.
        """
        ...

    def create(self, store: Path, document: Mapping[str, object]) -> None:
        """Create the store, encrypting `document` with the keys sops's configuration names.

        The document reaches sops on stdin; no plaintext is written to disk. sops chooses the
        keys from the `.sops.yaml` creation rules found from the store's directory, or from
        `SOPS_CONFIG` or a recipient variable such as `SOPS_AGE_RECIPIENTS`.

        Args:
            store: The absolute path of the store, whose directory must exist. The backend
                calls this only when the store does not exist yet.
            document: The plaintext document, such as `{service: {username: password}}`.

        Raises:
            ConfigError: sops found no creation rule for the store, or the sops program
                cannot be run, or is older than 3.11.0.
            StoreMissingError: The store's directory does not exist.
            SopsError: sops failed for another reason; no store was created.
        """
        ...


@contextmanager
def _replacement(store: Path) -> Generator[Path]:
    """Yield a new file beside the store that replaces the store if the block succeeds.

    The file is named `.<store name>.<random><store extension>` (sops picks the format from
    the extension), is readable by its owner only until written otherwise, is flushed to disk
    before one rename puts it in place, and is removed whatever happens. A reader therefore
    sees the old store or the new one, never a partial file.

    Args:
        store: The absolute path of the store, whose directory must exist.

    Raises:
        OSError: The file cannot be made, flushed or renamed.
    """
    descriptor, name = tempfile.mkstemp(
        prefix=f".{store.name}.", suffix=store.suffix, dir=store.parent
    )
    os.close(descriptor)
    path = Path(name)
    try:
        yield path
        with path.open("rb") as written:
            os.fsync(written.fileno())
        path.replace(store)
    finally:
        path.unlink(missing_ok=True)


class SubprocessSops:
    """Runs the sops program.

    Every call runs the program directly (never through a shell) with a fixed argument list,
    the inherited environment, and the store's directory as its working directory, so that
    sops looks for `.sops.yaml` beside the store rather than wherever the caller is.
    """

    def __init__(self, program: str = DEFAULT_PROGRAM, timeout: float = DEFAULT_TIMEOUT) -> None:
        """Configure how sops runs.

        Args:
            program: The sops program: a path, or a name looked up on `PATH`.
            timeout: Seconds to wait for each sops call before giving up.
        """
        self._program = program
        self._timeout = timeout

    def decrypt(self, store: Path) -> dict[str, object]:
        """Decrypt the whole store. See `Sops.decrypt`."""
        self._prepare(store)
        # JSON output whatever the store's format, so the standard library can parse it.
        return json.loads(self._run(store, "decrypt", "--output-type", "json", str(store)))

    def set_value(self, store: Path, keys: Sequence[str], value: str) -> None:
        """Set the string at a key path in the store. See `Sops.set_value`.

        Runs `sops set --value-stdin` through `_change`.

        Raises:
            ValueError: A key contains `[`, which sops would split into a different path.
        """
        # sops parses stdin as JSON: raw text fails, and bare digits would become a number.
        self._change(store, keys, "set", "--value-stdin", stdin=json.dumps(value).encode())

    def unset_value(self, store: Path, keys: Sequence[str]) -> None:
        """Remove a key path from the store if it is there. See `Sops.unset_value`.

        Runs `sops unset --idempotent` through `_change`.

        Raises:
            ValueError: A key contains `[`, which sops would split into a different path.
        """
        self._change(store, keys, "unset", "--idempotent")

    def _change(
        self, store: Path, keys: Sequence[str], *command: str, stdin: bytes | None = None
    ) -> None:
        """Run a sops command that changes the store at a key path, on a copy of the store.

        `sops set` and `sops unset` rewrite a file in place, so the command runs on a copy
        beside the store, which then replaces the store in one rename: a reader sees the old
        store or the new one, never a partial file, and a failure leaves the store as it was
        (decision 8). The copy is encrypted like the store, and is removed whatever happens.

        Args:
            store: The absolute path of the store, which must exist.
            keys: The key path, outermost first.
            *command: The sops subcommand and its options, which come before the file.
            stdin: What to write to sops's standard input.

        Raises:
            ValueError: A key contains `[`, which sops would split into a different path.
            ConfigError: The sops program cannot be run, or is older than 3.11.0.
            StoreMissingError: The store does not exist.
            LockedError: None of the store's keys is available.
            IntegrityError: The store failed sops's integrity check.
            SopsError: The store cannot be copied, or sops failed for another reason.
        """
        if any("[" in key for key in keys):
            raise ValueError("sops cannot address a key containing '['")
        self._prepare(store)
        with _replacement(store) as copy:
            try:
                shutil.copyfile(store, copy)
                shutil.copymode(store, copy)
            except OSError as error:
                raise SopsError(f"cannot copy the store {store}: {error.strerror}") from None
            index = "".join(f'["{key}"]' for key in keys)
            self._run(store, *command, str(copy), index, stdin=stdin, action="change")

    def create(self, store: Path, document: Mapping[str, object]) -> None:
        """Create the store from `document`. See `Sops.create`.

        `sops encrypt` reads the document as JSON on stdin and takes the store's name from
        `--filename-override`, which picks the output format and the creation rule (decision
        7). It gets the name alone, not the absolute path: sops runs in the store's directory
        and matches a rule's `path_regex` against the path from the `.sops.yaml` it found,
        which fails when the store's path runs through a symbolic link. The encrypted output
        replaces the store through a file beside it, readable by its owner only.

        Raises:
            ConfigError: sops found no creation rule, or cannot be run, or is too old.
            StoreMissingError: The store's directory does not exist.
            SopsError: sops failed for another reason, or the store cannot be written.
        """
        if not store.parent.is_dir():
            raise StoreMissingError(f"the directory {store.parent} of the store does not exist")
        self._check_version(store)
        encrypted = self._run(
            store,
            "encrypt",
            "--input-type",
            "json",
            "--filename-override",
            store.name,
            stdin=json.dumps(document).encode(),
            action="create",
            withhold=True,
        )
        try:
            with _replacement(store) as written:
                written.write_bytes(encrypted)
        except OSError as error:
            raise SopsError(f"cannot write the store {store}: {error.strerror}") from None

    def _prepare(self, store: Path) -> None:
        """Check, before sops reads or changes the store, that it exists and sops is new enough.

        The store's directory becomes sops's working directory, so it must exist; checking
        the store itself gives one clear error for both. sops's own exit 100 still covers a
        store removed in between.

        Args:
            store: The absolute path of the store.

        Raises:
            StoreMissingError: The store does not exist.
            ConfigError: sops is too old, its version cannot be told, or it cannot be run.
            SopsError: sops did not answer in time.
        """
        if not store.exists():
            raise StoreMissingError(f"the store {store} does not exist")
        self._check_version(store)

    def _check_version(self, store: Path) -> None:
        """Check, once per process for each program, that sops is new enough (decision 14).

        Args:
            store: The store about to be used; its directory is sops's working directory.

        Raises:
            ConfigError: sops is older than `MINIMUM_VERSION`, its version cannot be told, or
                it cannot be run.
            SopsError: sops did not answer in time.
        """
        if self._program in _checked_programs:
            return
        minimum = ".".join(map(str, MINIMUM_VERSION))
        # Without --disable-version-check, sops asks GitHub for the latest release.
        result = self._execute(store, "--version", "--disable-version-check")
        first_line = result.stdout.decode(errors="replace").partition("\n")[0].strip()
        found = VERSION_PATTERN.match(first_line)
        if result.returncode != 0 or found is None:
            raise ConfigError(
                f"cannot tell which version the sops program {self._program!r} is; "
                f"sops-keyring needs sops {minimum} or newer"
            )
        if tuple(int(part) for part in found.groups()) < MINIMUM_VERSION:
            raise ConfigError(
                f"the sops program {self._program!r} is {found.group(0)}; "
                f"sops-keyring needs sops {minimum} or newer"
            )
        _checked_programs.add(self._program)

    def _run(
        self,
        store: Path,
        *arguments: str,
        stdin: bytes | None = None,
        action: str = "read",
        withhold: bool = False,
    ) -> bytes:
        """Run sops on `store` and return what it printed.

        Args:
            store: The store the command works on; its directory is sops's working directory.
            *arguments: The arguments after the program name.
            stdin: What to write to sops's standard input; by default sops inherits it.
            action: What sops was doing to the store, for the message of a generic failure.
            withhold: Whether to withhold sops's message whatever the exit code, as when its
                input is plaintext it could quote.

        Raises:
            ConfigError: The program cannot be run.
            SopsError: sops did not finish in time, or failed.
            LockedError: See `LOCKED_EXIT_CODES`.
            IntegrityError: See `INTEGRITY_EXIT_CODES`.
        """
        result = self._execute(store, *arguments, stdin=stdin)
        if result.returncode != 0:
            raise _error_for(result.returncode, result.stderr, store, action, withhold=withhold)
        return result.stdout

    def _execute(
        self, store: Path, *arguments: str, stdin: bytes | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        """Run sops in the store's directory and return how it ended.

        Args:
            store: The store the command works on; its directory is sops's working directory.
            *arguments: The arguments after the program name.
            stdin: What to write to sops's standard input; by default sops inherits it.

        Raises:
            ConfigError: The program cannot be run.
            SopsError: sops did not finish in time.
        """
        try:
            result = subprocess.run(  # noqa: S603 - fixed argument list, no shell
                [self._program, *arguments],
                input=stdin,
                cwd=store.parent,
                capture_output=True,
                timeout=self._timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise SopsError(
                f"sops did not finish within {self._timeout:g} seconds on the store {store}; "
                "raise KEYRING_PROPERTY_TIMEOUT if it waits for a passphrase or hardware key"
            ) from None
        except OSError as error:
            raise ConfigError(
                f"cannot run the sops program {self._program!r}: {error.strerror}; "
                "set KEYRING_PROPERTY_SOPS to its path"
            ) from None
        return result


NO_CREATION_RULE_MESSAGES: tuple[bytes, ...] = (
    b"no matching creation rules",
    b"config file not found, or has no creation rules",
)
"""What sops 3.13.3 says, with exit 1, when no creation rule gives `encrypt` its keys."""


def _error_for(
    code: int, stderr: bytes, store: Path, action: str, *, withhold: bool = False
) -> SopsKeyringError:
    """Map a failed sops run onto this package's errors.

    sops's own message names files and keys, so it is passed on, except for the exits in
    `QUOTING_EXIT_CODES`, where it can quote a value from the store, for a crash, where it is
    a stack trace, and whenever `withhold` is set.
    """
    if code == 1 and any(message in stderr for message in NO_CREATION_RULE_MESSAGES):
        return ConfigError(
            f"sops found no creation rule for the store {store}: it searched for .sops.yaml "
            f"upward from {store.parent} (or read SOPS_CONFIG, if set) and found no rule "
            "matching the store, nor a recipient variable. Put a .sops.yaml beside the store, "
            f"in {store.parent}, with a creation rule naming your key, or set a recipient "
            "variable such as SOPS_AGE_RECIPIENTS"
        )
    if code == CRASH_EXIT_CODE:
        said = (
            f"(exit code {code}; sops crashed or could not read its input, and its message "
            "is withheld)"
        )
    elif withhold or code in QUOTING_EXIT_CODES:
        said = f"(exit code {code}; sops's message is withheld as it can quote the store)"
    else:
        said = f"(exit code {code}). sops said: {stderr.decode(errors='replace').strip()}"
    if code == MISSING_EXIT_CODE:
        return StoreMissingError(f"the store {store} does not exist {said}")
    if code in LOCKED_EXIT_CODES:
        return LockedError(
            f"cannot decrypt the store {store}: none of its keys is available {said}"
        )
    if code in INTEGRITY_EXIT_CODES:
        return IntegrityError(
            f"the store {store} failed sops's integrity check, so none of it was used {said}"
        )
    return SopsError(f"sops could not {action} the store {store} {said}")
