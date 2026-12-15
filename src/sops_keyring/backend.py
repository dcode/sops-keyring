"""The `keyring` backend that keeps passwords in a sops-encrypted store.

Select it with `PYTHON_KEYRING_BACKEND=sops_keyring.backend.SopsKeyring`.
"""

import fcntl
import math
import os
import shutil
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import override

from keyring.backend import KeyringBackend
from keyring.compat import properties
from keyring.credentials import Credential, SimpleCredential

from sops_keyring.errors import (
    ConfigError,
    DeleteError,
    SopsKeyringError,
    StoreFormatError,
    StoreMissingError,
    UnavailableError,
    WriteError,
)
from sops_keyring.names import MARKER, StoredName, given_name, stored_name
from sops_keyring.sops import DEFAULT_PROGRAM, DEFAULT_TIMEOUT, Sops, SubprocessSops

STORE_SUFFIXES: frozenset[str] = frozenset({".yaml", ".yml", ".json"})
"""The store extensions sops reads as YAML or JSON, the formats that can nest."""

PRIORITY_VARIABLE: str = "SOPS_KEYRING_PRIORITY"
"""The environment variable that sets the backend's priority."""


def parse_number(value: str | float) -> float:
    """Return `value` as a finite number, or NaN when it is not one.

    Args:
        value: A number, or the text of one.

    Returns:
        The number, or NaN for a value that is not a finite number (including "nan" and
        "inf").
    """
    try:
        number = float(value)
    except ValueError:
        return math.nan
    return number if math.isfinite(number) else math.nan


def password_of(
    entries: Mapping[StoredName, object], stored: StoredName, service: str, store: Path
) -> str:
    """Return the password a service's map holds for a username, checking that it is text.

    Args:
        entries: The service's map of stored usernames to passwords.
        stored: The username as the store holds it; it must be in `entries`.
        service: The service name, as a caller gave it, for the error message.
        store: The store's path, for the error message.

    Returns:
        The password.

    Raises:
        StoreFormatError: The password is not a string.
    """
    password = entries[stored]
    if not isinstance(password, str):
        raise StoreFormatError(
            f"the password for service {service!r}, username {given_name(stored)!r} in the "
            f"store {store} is not a string"
        )
    return password


def entries_of(
    document: Mapping[StoredName, object], service: str, store: Path
) -> dict[StoredName, object] | None:
    """Return the entries a decrypted store holds for a service: usernames and passwords.

    Args:
        document: The decrypted store.
        service: The service name, as a caller gave it.
        store: The store's path, for the error message.

    Returns:
        The service's map of stored usernames to passwords, or `None` when the store has no
        such service.

    Raises:
        StoreFormatError: The service is not a map.
    """
    # Looking up the stored form of each name decodes the store's names (decision 17).
    if stored_name(service) not in document:
        return None
    entries = document[stored_name(service)]
    if not isinstance(entries, dict):
        raise StoreFormatError(
            f"service {service!r} in the store {store} is not a map of usernames to passwords"
        )
    return entries


def default_store() -> Path:
    """Return the store's default path, following the XDG base directory spec.

    Returns:
        `$XDG_CONFIG_HOME/sops-keyring/secrets.sops.yaml`, or the same under `~/.config` when
        `XDG_CONFIG_HOME` is unset, empty or relative.
    """
    config_home = os.environ.get("XDG_CONFIG_HOME", "")
    # The spec says to ignore a relative value, as well as an empty one.
    base = Path(config_home) if os.path.isabs(config_home) else Path.home() / ".config"
    return base / "sops-keyring" / "secrets.sops.yaml"


def entry_name(service: str, username: str) -> str:
    """Return how messages name an entry: its service and username, as a caller gave them."""
    return f"service {service!r}, username {username!r}"


@contextmanager
def failing_as(error: type[WriteError] | type[DeleteError], failure: str) -> Generator[None]:
    """Raise every failure of a write as the error its caller expects (decision 11).

    Configuration errors, and `error` itself, pass through unchanged: they are not a failure
    of this write. Any other `SopsKeyringError` becomes `error`, with a message that starts
    with `failure` and the failure as its `__cause__`.

    Args:
        error: `WriteError` for a set, `DeleteError` for a delete.
        failure: What could not be done, such as "cannot store the password for ...".

    Raises:
        WriteError: The block failed, when `error` is `WriteError`.
        DeleteError: The block failed, when `error` is `DeleteError`.
        ConfigError: The block raised it.
    """
    try:
        yield
    except ConfigError:
        raise
    except SopsKeyringError as cause:
        if isinstance(cause, error):
            raise
        raise error(f"{failure}: {cause}") from cause


@contextmanager
def write_lock(store: Path) -> Generator[None]:
    """Hold an exclusive lock on the store's lock file, `<store>.lock` beside it.

    Every write holds it for its whole read-change-write, so concurrent writers in any
    process take turns instead of losing each other's changes. The lock file stays behind:
    removing it would let two writers lock different files.

    Args:
        store: The absolute path of the store.

    Raises:
        StoreMissingError: The store's directory does not exist.
        WriteError: The lock file cannot be opened.
    """
    lock = store.with_name(f"{store.name}.lock")
    try:
        descriptor = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    except FileNotFoundError:
        raise StoreMissingError(f"the store {store} does not exist") from None
    except OSError as error:
        raise WriteError(f"cannot open the lock file {lock}: {error.strerror}") from None
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        # Closing the file releases the lock.
        os.close(descriptor)


class SopsKeyring(KeyringBackend):
    """A `keyring` backend whose store is one sops-encrypted file.

    The store maps each service to its usernames, and each username to its password.

    `keyring` sets the attributes below from `KEYRING_PROPERTY_<NAME>` environment variables
    (`KEYRING_PROPERTY_PATH` and so on), so they arrive as text.

    Attributes:
        path: The store's path; by default `secrets.sops.yaml` under
            `$XDG_CONFIG_HOME/sops-keyring` or `~/.config/sops-keyring`.
        sops: The sops program: a path, or a name looked up on `PATH`.
        timeout: Seconds each sops call may take.
    """

    path: str | None = None
    sops: str = DEFAULT_PROGRAM
    timeout: str | float = DEFAULT_TIMEOUT

    def __init__(self, runner: Sops | None = None) -> None:
        """Create the backend.

        Args:
            runner: How to run sops. By default, the `sops` program as the attributes say.
        """
        super().__init__()
        self._runner = runner

    @properties.classproperty
    def priority(cls) -> float:
        """How `keyring` ranks this backend: 0 unless `SOPS_KEYRING_PRIORITY` says otherwise.

        At 0 the backend stays out of `keyring`'s default chain; it is used only when selected.
        This looks the program up on `PATH` and never starts a process.

        Raises:
            UnavailableError: The platform is not POSIX, sops cannot be found, or
                `SOPS_KEYRING_PRIORITY` is not a number. `keyring` then skips the backend.
        """
        if os.name != "posix":
            raise UnavailableError("sops-keyring runs only on Linux and macOS")
        # Instance properties are not set yet here, so read the variable keyring would use.
        program = os.environ.get("KEYRING_PROPERTY_SOPS", DEFAULT_PROGRAM)
        if shutil.which(program) is None:
            raise UnavailableError(f"the sops program {program!r} was not found")
        text = os.environ.get(PRIORITY_VARIABLE, "0")
        priority = parse_number(text)
        if math.isnan(priority):
            raise UnavailableError(f"{PRIORITY_VARIABLE} must be a number, not {text!r}")
        return priority

    @override
    def get_password(self, service: str, username: str) -> str | None:
        """Return the password stored for `username` under `service`.

        Args:
            service: The service name.
            username: The username.

        Returns:
            The password, or `None` when the store has no such entry.

        Raises:
            ConfigError: The store's extension is not one sops reads as YAML or JSON, the
                timeout is not a positive number, or sops cannot be run or is too old.
            StoreFormatError: The service is not a map, or the password is not a string.
            LockedError: None of the store's keys is available (a `KeyringLocked`).
            IntegrityError: The store failed sops's integrity check.
            SopsError: sops failed for another reason, or did not finish in time.
        """
        store = self._store()
        entries = self._read_entries(store, service)
        if entries is None or stored_name(username) not in entries:
            return None
        return password_of(entries, stored_name(username), service, store)

    @override
    def get_credential(self, service: str, username: str | None) -> Credential | None:
        """Return a username and password stored under `service`.

        Args:
            service: The service name.
            username: The username, or `None` for the service's only username, or its first
                in the store's order when it has several (decision 10).

        Returns:
            The credential, or `None` when the store has no such entry, no such service, or
            the service has no usernames.

        Raises:
            ConfigError: The store's extension is not one sops reads as YAML or JSON, the
                timeout is not a positive number, or sops cannot be run or is too old.
            StoreFormatError: The service is not a map, the password is not a string, or
                the username read from the store starts with `%%` but is not escaped.
            LockedError: None of the store's keys is available (a `KeyringLocked`).
            IntegrityError: The store failed sops's integrity check.
            SopsError: sops failed for another reason, or did not finish in time.
        """
        if username is not None:
            password = self.get_password(service, username)
            return None if password is None else SimpleCredential(username, password)
        store = self._store()
        entries = self._read_entries(store, service)
        if not entries:
            return None
        # dict keeps the order sops decrypted the store in, which is the file's order.
        stored = next(iter(entries))
        try:
            username = given_name(stored)
        except ValueError:
            raise StoreFormatError(
                f"the username {stored!r} of service {service!r} in the store {store} starts "
                f"with {MARKER!r}, which marks an escaped name, but is not one, so no name "
                "given to keyring can reach it; rename it in the store"
            ) from None
        return SimpleCredential(username, password_of(entries, stored, service, store))

    def _read_entries(self, store: Path, service: str) -> dict[StoredName, object] | None:
        """Decrypt the store and return the usernames it holds for a service.

        Args:
            store: The store's absolute path.
            service: The service name, as a caller gave it.

        Returns:
            The service's map of stored usernames to passwords, or `None` when the store or
            the service does not exist.

        Raises:
            ConfigError: The timeout is not a positive number, or sops cannot be run or is
                too old.
            StoreFormatError: The service is not a map.
            LockedError: None of the store's keys is available (a `KeyringLocked`).
            IntegrityError: The store failed sops's integrity check.
            SopsError: sops failed for another reason, or did not finish in time.
        """
        try:
            document = self._sops().decrypt(store)
        except StoreMissingError:
            return None
        return entries_of(document, service, store)

    def _sops(self) -> Sops:
        """Return the runner given at creation, or one for the sops program.

        Raises:
            ConfigError: The timeout is not a positive number.
        """
        if self._runner is not None:
            return self._runner
        timeout = parse_number(self.timeout)
        if not timeout > 0:
            raise ConfigError(
                "KEYRING_PROPERTY_TIMEOUT must be a positive number of seconds, "
                f"not {self.timeout!r}"
            )
        return SubprocessSops(program=self.sops, timeout=timeout)

    def _store(self) -> Path:
        """Return the store's absolute path, checking that sops can hold the layout in it.

        Raises:
            ConfigError: The store's extension is not one of `STORE_SUFFIXES`.
        """
        store = Path(self.path).expanduser().absolute() if self.path else default_store()
        if store.suffix not in STORE_SUFFIXES:
            raise ConfigError(
                f"the store {store} must end in .yaml, .yml or .json: sops cannot keep "
                "services, usernames and passwords in other formats"
            )
        return store

    @override
    def set_password(self, service: str, username: str, password: str) -> None:
        """Store `password` for `username` under `service`, replacing any password there.

        The first write creates the store, and its directory, with the keys named by the
        `.sops.yaml` creation rule sops finds from the store's directory, or by a recipient
        variable (decisions 7 and 16). A service whose value is not a map, as a person may
        leave it, is reported rather than replaced (decision 8).

        Args:
            service: The service name.
            username: The username.
            password: The password.

        Raises:
            ConfigError: The store's extension is not one sops reads as YAML or JSON, the
                timeout is not a positive number, sops cannot be run or is too old, or sops
                found no creation rule for a store that does not exist yet.
            WriteError: The service is not a map, sops could not read, change or create the
                store, or its directory cannot be created (a `PasswordSetError`). The error
                behind it, if any, is its `__cause__`.
        """
        store = self._store()
        runner = self._sops()
        failure = f"cannot store the password for {entry_name(service, username)}"
        with failing_as(WriteError, failure):
            try:
                # Only the directory the store goes in is private; parents get the usual mode.
                store.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            except OSError as error:
                raise WriteError(
                    f"{failure}: cannot create the directory {store.parent}: {error.strerror}"
                ) from None
            keys = (stored_name(service), stored_name(username))
            # The lock covers creation too, so two first writes cannot both create the store.
            with write_lock(store):
                try:
                    document = runner.decrypt(store)
                except StoreMissingError:
                    runner.create(store, {keys[0]: {keys[1]: password}})
                else:
                    # `sops set` would replace a service that is not a map, or crash on a list.
                    entries_of(document, service, store)
                    runner.set_value(store, keys, password)

    @override
    def delete_password(self, service: str, username: str) -> None:
        """Delete the password stored for `username` under `service`.

        Deleting the service's last username deletes the service too, so the store keeps no
        empty maps. The check that the entry exists and its removal hold the write lock
        together, so no other write can come between them.

        Args:
            service: The service name.
            username: The username.

        Raises:
            ConfigError: The store's extension is not one sops reads as YAML or JSON, the
                timeout is not a positive number, or sops cannot be run or is too old.
            DeleteError: The store has no such entry, the service is not a map, the store
                does not exist, or sops could not read or change it (a
                `PasswordDeleteError`). The error behind it, if any, is its `__cause__`.
        """
        store = self._store()
        runner = self._sops()
        failure = f"cannot delete the password for {entry_name(service, username)}"
        with failing_as(DeleteError, failure):
            try:
                with write_lock(store):
                    entries = entries_of(runner.decrypt(store), service, store)
                    if entries is None or stored_name(username) not in entries:
                        raise DeleteError(f"{failure}: no such entry")
                    if len(entries) == 1:
                        # sops would leave the service as an empty map; one run removes it.
                        runner.unset_value(store, (stored_name(service),))
                    else:
                        runner.unset_value(store, (stored_name(service), stored_name(username)))
            except StoreMissingError:
                raise DeleteError(f"{failure}: the store {store} does not exist") from None
