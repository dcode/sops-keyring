"""The backend as a user meets it: through the `keyring` command, with the real sops."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import MakeStore, requires_sops

BACKEND = "sops_keyring.backend.SopsKeyring"


def run_keyring(
    *arguments: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Run the `keyring` command in a fresh interpreter, as a user would."""
    return subprocess.run(  # noqa: S603 - fixed argument list, the test's own interpreter
        [sys.executable, "-m", "keyring", *arguments],
        capture_output=True,
        text=True,
        env=env if env is not None else dict(os.environ),
        check=False,
        timeout=60,
    )


@pytest.fixture
def selected(store_dir: Path, make_store: MakeStore, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Select the backend and point it at a store holding one password."""
    store = make_store(store_dir / "secrets.sops.yaml", {"example.com": {"alice": "pä ss wörd"}})
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", BACKEND)
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", str(store))
    return store


@requires_sops
def test_keyring_get_prints_the_stored_password(
    selected: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    result = run_keyring("get", "example.com", "alice")

    assert (result.returncode, result.stdout, result.stderr) == (0, "pä ss wörd\n", "")


@requires_sops
@pytest.mark.parametrize(
    ("service", "username"), [("example.org", "alice"), ("example.com", "bob")]
)
def test_keyring_get_prints_nothing_for_a_missing_entry(
    selected: Path, service: str, username: str
) -> None:
    result = run_keyring("get", service, username)

    assert (result.returncode, result.stdout) == (1, "")


@requires_sops
def test_keyring_lists_the_backend_with_its_priority(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOPS_KEYRING_PRIORITY", "0.5")

    result = run_keyring("--list-backends")

    assert f"{BACKEND} (priority: 0.5)" in result.stdout.splitlines()


def test_keyring_skips_the_backend_without_sops(tmp_path: Path) -> None:
    env = dict(os.environ, KEYRING_PROPERTY_SOPS=str(tmp_path / "no-sops"))

    result = run_keyring("--list-backends", env=env)

    assert result.returncode == 0
    assert BACKEND not in result.stdout
