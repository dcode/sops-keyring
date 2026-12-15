"""An in-process fake of the sops program, for testing the backend without sops or keys."""

import copy
from collections.abc import Mapping
from pathlib import Path

from sops_keyring.errors import SopsKeyringError, StoreMissingError


class FakeSops:
    """Keeps decrypted stores in memory, keyed by their path.

    Attributes:
        documents: The plaintext document of each store that exists.
        failure: When set, every operation raises it, the way sops would fail.
    """

    def __init__(self, documents: Mapping[Path, dict[str, object]] | None = None) -> None:
        """Start with the given stores, or none."""
        self.documents: dict[Path, dict[str, object]] = dict(documents or {})
        self.failure: SopsKeyringError | None = None

    def decrypt(self, store: Path) -> dict[str, object]:
        """Return a copy of the store's document, as sops would decrypt it."""
        if self.failure is not None:
            raise self.failure
        if store not in self.documents:
            raise StoreMissingError(f"the store {store} does not exist")
        return copy.deepcopy(self.documents[store])
