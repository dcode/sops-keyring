"""Fixtures shared by the tests that run the real sops program."""

import json
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

SOPS = shutil.which("sops")
AGE_KEYGEN = shutil.which("age-keygen")

requires_sops = pytest.mark.skipif(
    SOPS is None or AGE_KEYGEN is None,
    reason="needs the sops and age programs (age-keygen) on PATH; install both for full coverage",
)
"""Marks a test that runs the real sops program with a throwaway age key."""

type MakeStore = Callable[[Path, dict[str, object]], Path]


def make_age_key(path: Path) -> str:
    """Write a new age identity to `path` and return its public key."""
    assert AGE_KEYGEN is not None
    subprocess.run(  # noqa: S603 - fixed argument list, test setup only
        [AGE_KEYGEN, "-o", str(path)], check=True, capture_output=True
    )
    public = subprocess.run(  # noqa: S603 - fixed argument list, test setup only
        [AGE_KEYGEN, "-y", str(path)], check=True, capture_output=True, text=True
    )
    return public.stdout.strip()


@pytest.fixture
def age_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Create a throwaway age key, point sops at it, and return its public key.

    Every other way sops could find a key is cleared, so no test touches the user's own keys.
    """
    for variable in ("SOPS_AGE_KEY", "SOPS_AGE_KEY_CMD", "SOPS_AGE_SSH_PRIVATE_KEY_FILE"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.delenv("SOPS_CONFIG", raising=False)
    key = tmp_path / "keys" / "age.txt"
    key.parent.mkdir()
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", str(key))
    return make_age_key(key)


@pytest.fixture
def store_dir(tmp_path: Path, age_key: str) -> Path:
    """Return a directory whose `.sops.yaml` encrypts every file in it for the throwaway key."""
    directory = tmp_path / "store"
    directory.mkdir()
    (directory / ".sops.yaml").write_text(f"creation_rules:\n  - age: {age_key}\n")
    return directory


@pytest.fixture
def make_store() -> MakeStore:
    """Return a function that encrypts a document into a new store with the real sops."""

    def make(store: Path, document: dict[str, object]) -> Path:
        assert SOPS is not None
        encrypted = subprocess.run(  # noqa: S603 - fixed argument list, test setup only
            [SOPS, "encrypt", "--filename-override", str(store)],
            input=json.dumps(document).encode(),
            cwd=store.parent,
            check=True,
            capture_output=True,
        )
        store.write_bytes(encrypted.stdout)
        return store

    return make
