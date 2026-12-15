"""Fixtures shared by the tests that run the real sops program."""

import json
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

SOPS: str | None = shutil.which("sops")
AGE_KEYGEN: str | None = shutil.which("age-keygen")

requires_sops: pytest.MarkDecorator = pytest.mark.skipif(
    SOPS is None or AGE_KEYGEN is None,
    reason="needs the sops and age programs (age-keygen) on PATH; install both for full coverage",
)
"""Marks a test that runs the real sops program with a throwaway age key."""

type MakeStore = Callable[[Path, dict[str, object]], Path]

ANSWER_VERSION: str = 'if [ "$1" = --version ]; then echo "sops 3.13.3"; exit 0; fi'
"""Shell that answers the adapter's version check the way sops 3.13.3 does."""


def write_program(path: Path, script: str, *, answer_version: bool = True) -> Path:
    """Write an executable shell script that stands in for sops.

    Args:
        path: Where to write it.
        script: The shell commands to run.
        answer_version: Whether to answer `--version` as sops 3.13.3 before running `script`,
            so that the adapter's version check passes.
    """
    preamble = f"{ANSWER_VERSION}\n" if answer_version else ""
    path.write_text(f"#!/bin/sh\n{preamble}{script}\n")
    path.chmod(0o755)
    return path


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

    Every other way sops could find a key or a recipient is cleared, so no test touches the
    user's own keys or configuration.
    """
    for variable in ("SOPS_AGE_KEY", "SOPS_AGE_KEY_CMD", "SOPS_AGE_SSH_PRIVATE_KEY_FILE"):
        monkeypatch.delenv(variable, raising=False)
    # Nor may a recipient variable from the caller's environment choose the keys.
    for variable in (
        "SOPS_CONFIG",
        "SOPS_AGE_RECIPIENTS",
        "SOPS_PGP_FP",
        "SOPS_KMS_ARN",
        "SOPS_GCP_KMS_IDS",
        "SOPS_AZURE_KEYVAULT_URLS",
        "SOPS_VAULT_URIS",
    ):
        monkeypatch.delenv(variable, raising=False)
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
