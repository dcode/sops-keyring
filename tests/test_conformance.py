"""`keyring`'s own conformance suite, run against the backend at both seams.

`BackendBasicTests` is a pytest class, so this is the one place where tests use classes.
"""

from pathlib import Path

import pytest
from keyring.testing.backend import BackendBasicTests

from sops_keyring.backend import SopsKeyring
from tests.conftest import requires_sops
from tests.fakes import FakeSops


@pytest.fixture(autouse=True)
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point every backend the suite creates at a store in a fresh directory.

    A module fixture is set up before the suite's own class fixture, which creates the
    backend, and is torn down after the suite deletes what it stored, so the environment
    (the age key, for the real sops) lasts until then.
    """
    path = tmp_path / "store" / "secrets.sops.yaml"
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", str(path))
    return path


class TestOverTheFake(BackendBasicTests):
    """The suite against the backend over an in-process fake of sops."""

    def init_keyring(self) -> SopsKeyring:
        return SopsKeyring(FakeSops())


@requires_sops
@pytest.mark.usefixtures("store_dir")
class TestOverTheRealSops(BackendBasicTests):
    """The suite against the backend running the real sops, with a throwaway age key.

    `store_dir` gives the store's directory a `.sops.yaml` naming that key, so the first
    write creates the store.
    """

    def init_keyring(self) -> SopsKeyring:
        return SopsKeyring()
