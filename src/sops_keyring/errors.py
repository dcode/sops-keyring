"""Exception types raised on purpose by this package.

Each error carries a plain-language message that is safe to show to a user. Messages name
stores, services and usernames, never a value from the store.

Every error is a `SopsKeyringError`. Each one a caller can act on also subclasses the
matching `keyring` error, so code written for any `keyring` backend catches it unchanged.
"""

from keyring.errors import KeyringError, KeyringLocked, PasswordDeleteError, PasswordSetError


class SopsKeyringError(Exception):
    """Base class for every error this package raises on purpose."""


class ConfigError(SopsKeyringError, KeyringError):
    """The configuration is missing or invalid."""


class UnavailableError(ConfigError, RuntimeError):
    """The backend cannot run here, so `keyring` must skip it.

    `keyring` treats a `RuntimeError` from a backend's `priority` as "not viable".
    """


class StoreMissingError(SopsKeyringError, KeyringError):
    """The store does not exist yet."""


class StoreFormatError(SopsKeyringError, KeyringError):
    """The store does not have the `service → username → password` layout."""


class LockedError(SopsKeyringError, KeyringLocked):
    """sops cannot decrypt the store because none of its keys is available."""


class IntegrityError(SopsKeyringError, KeyringError):
    """The store failed sops's integrity check, so nothing in it can be trusted."""


class SopsError(SopsKeyringError, KeyringError):
    """sops failed for another reason, or did not finish in time."""


class WriteError(SopsKeyringError, PasswordSetError):
    """A password could not be stored."""


class DeleteError(SopsKeyringError, PasswordDeleteError):
    """A password could not be deleted, or there was none to delete."""
