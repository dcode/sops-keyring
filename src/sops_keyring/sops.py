"""The seam between the backend and the sops program.

The backend talks to sops only through the `Sops` protocol. `SubprocessSops` runs the real
program; tests substitute an in-process fake.
"""

import json
import re
import subprocess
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

# Exit codes measured on sops 3.13.3 by the spike (#3); see DESIGN.md, "Spike: the sops command
# line". 111 and 52 are defined by sops but no code path returns them.
MISSING_EXIT_CODE = 100
"""`decrypt` of a file that does not exist."""

LOCKED_EXIT_CODES: frozenset[int] = frozenset({128})
"""No key could decrypt the store's data key."""

INTEGRITY_EXIT_CODES: frozenset[int] = frozenset({25, 51})
"""51: the MAC is wrong or missing. 25: a value fails to decrypt (tampered, renamed, or added
by hand in plain text)."""

MINIMUM_VERSION: tuple[int, int, int] = (3, 11, 0)
"""The oldest sops with every feature the adapter uses: `set --value-stdin` arrived in 3.11.0."""

VERSION_PATTERN = re.compile(r"sops (\d+)\.(\d+)\.(\d+)")
"""The first line of `sops --version`, such as `sops 3.13.3 (latest)`."""

_checked_programs: set[str] = set()
"""The programs whose version passed the check in this process, so it runs once each."""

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
            StoreMissingError: The store does not exist.
            LockedError: None of the store's keys is available.
            IntegrityError: The store failed sops's integrity check.
            SopsError: sops failed for another reason.
        """
        ...


class SubprocessSops:
    """Runs the sops program.

    Every call runs the program directly (never through a shell) with a fixed argument list,
    the inherited environment, and the store's directory as its working directory, so that
    sops looks for `.sops.yaml` beside the store rather than wherever the caller is.
    """

    def __init__(self, program: str = "sops", timeout: float = 60.0) -> None:
        """Configure how sops runs.

        Args:
            program: The sops program: a path, or a name looked up on `PATH`.
            timeout: Seconds to wait for each sops call before giving up.
        """
        self._program = program
        self._timeout = timeout

    def decrypt(self, store: Path) -> dict[str, object]:
        """Decrypt the whole store. See `Sops.decrypt`."""
        # The store's directory becomes sops's working directory, so it must exist; checking
        # the store itself here gives one clear error for both. sops's own exit 100 still
        # covers a store removed in between.
        if not store.exists():
            raise StoreMissingError(f"the store {store} does not exist")
        self._check_version(store)
        # JSON output whatever the store's format, so the standard library can parse it.
        return json.loads(self._run(store, "decrypt", "--output-type", "json", str(store)))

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

    def _run(self, store: Path, *arguments: str) -> bytes:
        """Run sops on `store` and return what it printed.

        Args:
            store: The store the command works on; its directory is sops's working directory.
            *arguments: The arguments after the program name.

        Raises:
            ConfigError: The program cannot be run.
            SopsError: sops did not finish in time, or failed.
            LockedError: See `LOCKED_EXIT_CODES`.
            IntegrityError: See `INTEGRITY_EXIT_CODES`.
        """
        result = self._execute(store, *arguments)
        if result.returncode != 0:
            raise _error_for(result.returncode, result.stderr, store)
        return result.stdout

    def _execute(self, store: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
        """Run sops in the store's directory and return how it ended.

        Args:
            store: The store the command works on; its directory is sops's working directory.
            *arguments: The arguments after the program name.

        Raises:
            ConfigError: The program cannot be run.
            SopsError: sops did not finish in time.
        """
        try:
            result = subprocess.run(  # noqa: S603 - fixed argument list, no shell
                [self._program, *arguments],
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


def _error_for(code: int, stderr: bytes, store: Path) -> SopsKeyringError:
    """Map a failed sops run onto this package's errors.

    sops's own message names files and keys, so it is passed on, except for the exits in
    `QUOTING_EXIT_CODES`, where it can quote a value from the store.
    """
    if code in QUOTING_EXIT_CODES:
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
    return SopsError(f"sops could not read the store {store} {said}")
