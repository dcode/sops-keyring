"""An in-process fake of the sops program, for testing the backend without sops or keys."""

import copy
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from sops_keyring.errors import SopsKeyringError, StoreMissingError


class FakeSops:
    """Keeps decrypted stores in memory, keyed by their path.

    Attributes:
        documents: The plaintext document of each store that exists.
        failure: When set, every operation raises it, the way sops would fail.
        write_delay: Seconds each write waits between reading the store and writing it back,
            as sops does between decrypting and re-encrypting, so that unlocked concurrent
            writes lose updates.
    """

    def __init__(self, documents: Mapping[Path, dict[str, object]] | None = None) -> None:
        """Start with the given stores, or none."""
        self.documents: dict[Path, dict[str, object]] = dict(documents or {})
        self.failure: SopsKeyringError | None = None
        self.write_delay = 0.0

    def decrypt(self, store: Path) -> dict[str, object]:
        """Return a copy of the store's document, as sops would decrypt it."""
        if self.failure is not None:
            raise self.failure
        if store not in self.documents:
            raise StoreMissingError(f"the store {store} does not exist")
        return copy.deepcopy(self.documents[store])

    def set_value(self, store: Path, keys: Sequence[str], value: str) -> None:
        """Set the string at a key path, replacing anything in the way, as `sops set` does."""
        if self.failure is not None:
            raise self.failure
        if store not in self.documents:
            raise StoreMissingError(f"the store {store} does not exist")
        document = copy.deepcopy(self.documents[store])
        node = document
        for key in keys[:-1]:
            child = node.get(key)
            if not isinstance(child, dict):
                child = node[key] = {}
            node = child
        node[keys[-1]] = value
        time.sleep(self.write_delay)
        self.documents[store] = document

    def unset_value(self, store: Path, keys: Sequence[str]) -> None:
        """Remove a key path if it is there, leaving an emptied map behind, as `sops unset` does."""
        if self.failure is not None:
            raise self.failure
        if store not in self.documents:
            raise StoreMissingError(f"the store {store} does not exist")
        document = copy.deepcopy(self.documents[store])
        node: object = document
        for key in keys[:-1]:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict):
            node.pop(keys[-1], None)
        time.sleep(self.write_delay)
        self.documents[store] = document
