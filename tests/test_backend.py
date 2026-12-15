import os
import subprocess
from pathlib import Path

import pytest
from keyring.errors import KeyringError, KeyringLocked, PasswordSetError

from sops_keyring.backend import SopsKeyring
from sops_keyring.errors import (
    ConfigError,
    IntegrityError,
    LockedError,
    SopsError,
    SopsKeyringError,
)
from tests.conftest import write_program
from tests.fakes import FakeSops


@pytest.fixture
def program(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Make KEYRING_PROPERTY_SOPS name an executable, so priority finds sops."""
    path = tmp_path / "bin" / "sops"
    path.parent.mkdir()
    path.write_text("#!/bin/sh\nexit 1\n")
    path.chmod(0o755)
    monkeypatch.setenv("KEYRING_PROPERTY_SOPS", str(path))
    monkeypatch.delenv("SOPS_KEYRING_PRIORITY", raising=False)
    return path


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "secrets.sops.yaml"
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", str(path))
    return path


def test_get_password_returns_the_stored_password(store: Path) -> None:
    fake = FakeSops({store: {"example.com": {"alice": "s3cret"}}})

    assert SopsKeyring(fake).get_password("example.com", "alice") == "s3cret"


@pytest.mark.parametrize(
    ("service", "username"),
    [("example.org", "alice"), ("example.com", "bob"), ("alice", "example.com")],
)
def test_get_password_returns_none_for_a_missing_entry(
    store: Path, service: str, username: str
) -> None:
    fake = FakeSops({store: {"example.com": {"alice": "s3cret"}}})

    assert SopsKeyring(fake).get_password(service, username) is None


def test_get_password_returns_none_when_the_store_does_not_exist(store: Path) -> None:
    assert SopsKeyring(FakeSops()).get_password("example.com", "alice") is None


@pytest.mark.parametrize("value", [1234, 12.5, True, None, ["hunter2"], {"hunter2": "x"}])
def test_get_password_rejects_a_value_that_is_not_a_string(store: Path, value: object) -> None:
    fake = FakeSops({store: {"example.com": {"alice": value}}})

    with pytest.raises(SopsKeyringError) as raised:
        SopsKeyring(fake).get_password("example.com", "alice")

    assert isinstance(raised.value, KeyringError)
    message = str(raised.value)
    assert "'example.com'" in message
    assert "'alice'" in message
    assert "hunter2" not in message
    assert "1234" not in message


@pytest.mark.parametrize("entries", ["hunter2", ["alice"], None])
def test_get_password_rejects_a_service_that_is_not_a_map(store: Path, entries: object) -> None:
    fake = FakeSops({store: {"example.com": entries}})

    with pytest.raises(SopsKeyringError, match=r"service 'example\.com'") as raised:
        SopsKeyring(fake).get_password("example.com", "alice")

    assert isinstance(raised.value, KeyringError)
    assert "hunter2" not in str(raised.value)


DOCUMENT: dict[str, object] = {"example.com": {"alice": "s3cret"}}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("KEYRING_PROPERTY_PATH", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    return home


def test_store_defaults_to_xdg_config_home(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    fake = FakeSops({tmp_path / "xdg" / "sops-keyring" / "secrets.sops.yaml": DOCUMENT})

    assert SopsKeyring(fake).get_password("example.com", "alice") == "s3cret"


@pytest.mark.parametrize("xdg_config_home", [None, "", "relative/config"])
def test_store_defaults_to_dot_config_without_a_usable_xdg_config_home(
    home: Path, monkeypatch: pytest.MonkeyPatch, xdg_config_home: str | None
) -> None:
    if xdg_config_home is not None:
        monkeypatch.setenv("XDG_CONFIG_HOME", xdg_config_home)
    fake = FakeSops({home / ".config" / "sops-keyring" / "secrets.sops.yaml": DOCUMENT})

    assert SopsKeyring(fake).get_password("example.com", "alice") == "s3cret"


def test_store_path_property_wins_over_xdg_config_home(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", str(tmp_path / "elsewhere.json"))
    fake = FakeSops({tmp_path / "elsewhere.json": DOCUMENT})

    assert SopsKeyring(fake).get_password("example.com", "alice") == "s3cret"


def test_store_path_property_may_be_relative_to_the_working_directory(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", "stores/secrets.yaml")
    fake = FakeSops({tmp_path / "stores" / "secrets.yaml": DOCUMENT})

    assert SopsKeyring(fake).get_password("example.com", "alice") == "s3cret"


def test_store_path_property_expands_the_home_directory(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", "~/secrets.yaml")
    fake = FakeSops({home / "secrets.yaml": DOCUMENT})

    assert SopsKeyring(fake).get_password("example.com", "alice") == "s3cret"


@pytest.mark.parametrize("name", ["secrets.yaml", "secrets.sops.yml", "secrets.json"])
def test_yaml_and_json_stores_are_accepted(tmp_path: Path, name: str) -> None:
    fake = FakeSops({tmp_path / name: DOCUMENT})

    keyring = SopsKeyring(fake).with_properties(path=str(tmp_path / name))

    assert keyring.get_password("example.com", "alice") == "s3cret"


@pytest.mark.parametrize("name", ["secrets.env", "secrets.ini", "secrets", "secrets.YAML"])
def test_other_store_extensions_are_a_configuration_error(tmp_path: Path, name: str) -> None:
    fake = FakeSops({tmp_path / name: DOCUMENT})
    keyring = SopsKeyring(fake).with_properties(path=str(tmp_path / name))

    with pytest.raises(ConfigError, match=r"must end in \.yaml, \.yml or \.json") as raised:
        keyring.get_password("example.com", "alice")

    assert isinstance(raised.value, KeyringError)
    assert name in str(raised.value)


@pytest.mark.parametrize(
    ("failure", "keyring_error"),
    [
        (LockedError("no key can decrypt the store"), KeyringLocked),
        (IntegrityError("the store failed its integrity check"), KeyringError),
        (SopsError("sops exited with code 1"), KeyringError),
    ],
)
def test_get_password_raises_when_sops_cannot_read_the_store(
    store: Path, failure: SopsKeyringError, keyring_error: type[KeyringError]
) -> None:
    fake = FakeSops({store: DOCUMENT})
    fake.failure = failure

    with pytest.raises(keyring_error) as raised:
        SopsKeyring(fake).get_password("example.com", "alice")

    assert raised.value is failure


def test_set_password_is_not_supported_yet(store: Path) -> None:
    with pytest.raises(PasswordSetError, match="cannot store passwords yet"):
        SopsKeyring(FakeSops()).set_password("example.com", "alice", "s3cret")


def test_priority_is_zero_by_default(program: Path) -> None:
    assert SopsKeyring.priority == 0


@pytest.mark.parametrize(("value", "priority"), [("3", 3), ("-1", -1), (" 4.5 ", 4.5)])
def test_priority_comes_from_the_environment(
    program: Path, monkeypatch: pytest.MonkeyPatch, value: str, priority: float
) -> None:
    monkeypatch.setenv("SOPS_KEYRING_PRIORITY", value)

    assert SopsKeyring.priority == priority


@pytest.mark.parametrize("value", ["high", "", "nan", "inf"])
def test_priority_that_is_not_a_number_makes_the_backend_unavailable(
    program: Path, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("SOPS_KEYRING_PRIORITY", value)

    with pytest.raises(RuntimeError, match="SOPS_KEYRING_PRIORITY must be a number") as raised:
        _ = SopsKeyring.priority

    assert isinstance(raised.value, KeyringError)
    assert not SopsKeyring.viable


def test_priority_finds_sops_on_path(program: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEYRING_PROPERTY_SOPS")
    monkeypatch.setenv("PATH", str(program.parent))

    assert SopsKeyring.priority == 0


@pytest.mark.parametrize("name", ["sops", "/nonexistent/sops"])
def test_priority_makes_the_backend_unavailable_without_sops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("KEYRING_PROPERTY_SOPS", name)

    with pytest.raises(RuntimeError, match="was not found"):
        _ = SopsKeyring.priority

    assert not SopsKeyring.viable


def test_priority_makes_the_backend_unavailable_off_posix(
    program: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "name", "nt")

    with pytest.raises(RuntimeError, match="Linux and macOS"):
        _ = SopsKeyring.priority


def test_priority_starts_no_process(program: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("priority started a process")

    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(os, "posix_spawn", refuse)

    assert SopsKeyring.priority == 0


def test_sops_property_names_the_program_run_in_the_stores_directory(
    store: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = write_program(
        tmp_path / "fake-sops", 'printf \'{"example.com": {"alice": "%s"}}\' "$(pwd -P)"'
    )
    monkeypatch.setenv("KEYRING_PROPERTY_SOPS", str(program))
    store.touch()

    assert SopsKeyring().get_password("example.com", "alice") == str(tmp_path.resolve())


def test_timeout_property_limits_each_sops_call(
    store: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = write_program(tmp_path / "slow-sops", "exec sleep 5")
    monkeypatch.setenv("KEYRING_PROPERTY_SOPS", str(program))
    monkeypatch.setenv("KEYRING_PROPERTY_TIMEOUT", "0.2")
    store.touch()

    with pytest.raises(SopsError, match=r"within 0\.2 seconds"):
        SopsKeyring().get_password("example.com", "alice")


@pytest.mark.parametrize("timeout", ["soon", "0", "-5", "inf"])
def test_timeout_property_must_be_a_positive_number(
    store: Path, monkeypatch: pytest.MonkeyPatch, timeout: str
) -> None:
    monkeypatch.setenv("KEYRING_PROPERTY_TIMEOUT", timeout)

    with pytest.raises(ConfigError, match="KEYRING_PROPERTY_TIMEOUT must be a positive number"):
        SopsKeyring().get_password("example.com", "alice")


def test_a_sops_older_than_3_11_is_a_configuration_error(
    store: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = write_program(tmp_path / "old-sops", 'echo "sops 3.10.2"', answer_version=False)
    monkeypatch.setenv("KEYRING_PROPERTY_SOPS", str(program))
    store.touch()

    with pytest.raises(ConfigError, match=r"needs sops 3\.11\.0 or newer"):
        SopsKeyring().get_password("example.com", "alice")
