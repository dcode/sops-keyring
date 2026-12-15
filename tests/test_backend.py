import itertools
import os
import stat
import string
import subprocess
import threading
from pathlib import Path

import pytest
from keyring.errors import KeyringError, KeyringLocked, PasswordDeleteError, PasswordSetError

from sops_keyring.backend import SopsKeyring
from sops_keyring.errors import (
    ConfigError,
    IntegrityError,
    LockedError,
    SopsError,
    SopsKeyringError,
    StoreFormatError,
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


HARD_PASSWORD: str = " pä ss;\t$(word) \"'\n "  # noqa: S105 - a test value, not a credential


@pytest.mark.parametrize(
    ("service", "username", "password"),
    [
        ("example.org", "carol", "new service"),
        ("example.com", "bob", "second username"),
        ("example.com", "alice", "replaced"),
        ("example.com", "dave", HARD_PASSWORD),
        ("example.com", "erin", ""),
        # keyring warns that an empty username is deprecated, but stores it all the same.
        pytest.param(
            "example.com",
            "",
            "empty username",
            marks=pytest.mark.filterwarnings("ignore:Empty username:DeprecationWarning"),
        ),
        ("example.com", "frank", "1234"),
    ],
)
def test_set_password_round_trips_through_get_password(
    store: Path, service: str, username: str, password: str
) -> None:
    keyring = SopsKeyring(FakeSops({store: {"example.com": {"alice": "s3cret"}}}))

    keyring.set_password(service, username, password)

    assert keyring.get_password(service, username) == password


def test_set_password_keeps_the_other_entries(store: Path) -> None:
    keyring = SopsKeyring(FakeSops({store: {"example.com": {"alice": "s3cret"}}}))

    keyring.set_password("example.com", "bob", "hunter2")
    keyring.set_password("example.org", "alice", "other")

    assert keyring.get_password("example.com", "alice") == "s3cret"
    assert keyring.get_password("example.com", "bob") == "hunter2"


@pytest.mark.parametrize(
    "name",
    [
        "https://[::1]:8080",
        "100%",
        "%5B",
        "%25",
        "%09",
        'x"]["y',
        string.whitespace + string.punctuation,
        "".join(map(chr, [*range(0x20), 0x7F])),
    ],
)
def test_set_password_round_trips_any_name(store: Path, name: str) -> None:
    keyring = SopsKeyring(FakeSops({store: {}}))

    keyring.set_password(name, name, "s3cret")

    assert keyring.get_password(name, name) == "s3cret"
    assert keyring.get_password(name, name + "x") is None


def test_set_password_stores_ordinary_names_as_given_and_escapes_only_odd_ones(
    store: Path,
) -> None:
    fake = FakeSops({store: {}})
    keyring = SopsKeyring(fake)

    keyring.set_password("https://[::1]:8080/a]b", "100%5B", "one")
    keyring.set_password("https://h/a%20b", "bob%40corp", "two")
    keyring.set_password("\tline\none\x00\x1f\x7f", "pä ss \u2028\x85~ 50%", "three")
    keyring.set_password("%%", "%%5B", "four")

    assert fake.documents[store] == {
        "%%https://%5B::1]:8080/a]b": {"100%5B": "one"},
        "https://h/a%20b": {"bob%40corp": "two"},
        "%%%09line%0Aone%00%1F%7F": {"pä ss \u2028\x85~ 50%": "three"},
        "%%%25%25": {"%%%25%255B": "four"},
    }


def test_get_password_decodes_escaped_names_in_the_store(store: Path) -> None:
    fake = FakeSops({store: {"%%https://%5B::1]:8080": {"%%100%25 %5B": "s3cret"}}})

    assert SopsKeyring(fake).get_password("https://[::1]:8080", "100% [") == "s3cret"


@pytest.mark.parametrize(
    ("service", "username"),
    [("https://h/a%20b", "alice"), ("s2", "bob%40corp"), ("100%25", "%5B"), ("50%", "%")],
)
def test_hand_written_names_holding_percent_are_read_set_and_deleted_as_written(
    store: Path, service: str, username: str
) -> None:
    fake = FakeSops({store: {service: {username: "old"}}})
    keyring = SopsKeyring(fake)

    assert keyring.get_password(service, username) == "old"
    keyring.set_password(service, username, "new")
    assert fake.documents[store] == {service: {username: "new"}}
    keyring.delete_password(service, username)
    assert fake.documents[store] == {}


def test_a_hand_written_username_from_get_credential_can_be_looked_up_and_deleted(
    store: Path,
) -> None:
    fake = FakeSops({store: {"s2": {"bob%40corp": "s3cret"}}})
    keyring = SopsKeyring(fake)

    credential = keyring.get_credential("s2", None)

    assert credential is not None
    assert credential.username == "bob%40corp"
    assert keyring.get_password("s2", credential.username) == "s3cret"
    keyring.delete_password("s2", credential.username)
    assert fake.documents[store] == {}


NAME_ALPHABET: str = "%[a5B\t"
"""Characters whose mixes reach every case of the name codec: the marker, escapes and text."""


@pytest.mark.filterwarnings("ignore:Empty username:DeprecationWarning")
def test_every_short_name_round_trips_as_service_and_username(store: Path) -> None:
    names = [
        "".join(letters)
        for length in range(5)
        for letters in itertools.product(NAME_ALPHABET, repeat=length)
    ]
    keyring = SopsKeyring(FakeSops())

    for name in names:
        keyring.set_password(name, name, f"password of {name!r}")

    for name in names:
        credential = keyring.get_credential(name, None)
        assert credential is not None
        assert (credential.username, credential.password) == (name, f"password of {name!r}")


@pytest.mark.parametrize("entries", ["handwritten-note", 1234, ["alice"], None])
def test_set_password_refuses_to_replace_a_service_that_is_not_a_map(
    store: Path, entries: object
) -> None:
    fake = FakeSops({store: {"example.com": entries, "example.org": {"bob": "two"}}})

    with pytest.raises(PasswordSetError, match=r"service 'example\.com'") as raised:
        SopsKeyring(fake).set_password("example.com", "alice", "hunter2")

    assert isinstance(raised.value.__cause__, StoreFormatError)
    assert "not a map" in str(raised.value)
    assert "handwritten-note" not in str(raised.value)
    assert "hunter2" not in str(raised.value)
    assert fake.documents[store] == {"example.com": entries, "example.org": {"bob": "two"}}


def test_concurrent_writers_all_land(store: Path) -> None:
    fake = FakeSops({store: {}})
    fake.write_delay = 0.05
    usernames = [f"user{number}" for number in range(4)]
    writers = [
        threading.Thread(
            target=SopsKeyring(fake).set_password, args=("example.com", username, username)
        )
        for username in usernames
    ]

    for writer in writers:
        writer.start()
    for writer in writers:
        writer.join()

    keyring = SopsKeyring(fake)
    assert [keyring.get_password("example.com", username) for username in usernames] == usernames


@pytest.mark.parametrize(
    "failure",
    [
        LockedError("no key can decrypt the store"),
        IntegrityError("the store failed its integrity check"),
        SopsError("sops exited with code 1"),
    ],
)
def test_set_password_raises_a_password_set_error_when_sops_fails(
    store: Path, failure: SopsKeyringError
) -> None:
    fake = FakeSops({store: DOCUMENT})
    fake.failure = failure

    with pytest.raises(PasswordSetError) as raised:
        SopsKeyring(fake).set_password("example.com", "alice", "hunter2")

    assert isinstance(raised.value, SopsKeyringError)
    assert raised.value.__cause__ is failure
    message = str(raised.value)
    assert "'example.com'" in message
    assert "'alice'" in message
    assert str(failure) in message
    assert "hunter2" not in message


@pytest.mark.parametrize("relative", ["secrets.yaml", "missing/dirs/secrets.yaml"])
def test_set_password_creates_a_missing_store_and_its_directory(
    tmp_path: Path, relative: str
) -> None:
    store = tmp_path / relative
    fake = FakeSops()
    keyring = SopsKeyring(fake).with_properties(path=str(store))

    keyring.set_password("https://[::1]:8080", "100%", "hunter2")

    assert keyring.get_password("https://[::1]:8080", "100%") == "hunter2"
    assert fake.documents == {store: {"%%https://%5B::1]:8080": {"100%": "hunter2"}}}
    assert store.parent.is_dir()


def test_set_password_creates_the_stores_directory_for_the_owner_only(tmp_path: Path) -> None:
    store = tmp_path / "sops-keyring" / "secrets.yaml"
    keyring = SopsKeyring(FakeSops()).with_properties(path=str(store))

    keyring.set_password("example.com", "alice", "hunter2")

    assert stat.S_IMODE(store.parent.stat().st_mode) == 0o700


def test_set_password_reports_a_directory_it_cannot_create(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("in the way\n")
    store = tmp_path / "file" / "secrets.yaml"
    keyring = SopsKeyring(FakeSops()).with_properties(path=str(store))

    with pytest.raises(PasswordSetError, match="cannot create the directory") as raised:
        keyring.set_password("example.com", "alice", "hunter2")

    assert isinstance(raised.value, SopsKeyringError)
    assert str(store.parent) in str(raised.value)
    assert "hunter2" not in str(raised.value)


def test_set_password_raises_a_missing_creation_rule_unchanged(store: Path) -> None:
    fake = FakeSops()
    fake.creation_failure = ConfigError("sops found no creation rule for the store")

    with pytest.raises(ConfigError, match="no creation rule") as raised:
        SopsKeyring(fake).set_password("example.com", "alice", "hunter2")

    assert raised.value is fake.creation_failure
    assert fake.documents == {}


def test_set_password_raises_a_password_set_error_when_creation_fails(store: Path) -> None:
    fake = FakeSops()
    fake.creation_failure = SopsError("sops did not finish within 60 seconds")

    with pytest.raises(PasswordSetError, match="did not finish") as raised:
        SopsKeyring(fake).set_password("example.com", "alice", "hunter2")

    assert raised.value.__cause__ is fake.creation_failure
    assert "'example.com'" in str(raised.value)
    assert "hunter2" not in str(raised.value)


def test_concurrent_first_writers_all_land(store: Path) -> None:
    fake = FakeSops()
    fake.write_delay = 0.05
    usernames = [f"user{number}" for number in range(4)]
    writers = [
        threading.Thread(
            target=SopsKeyring(fake).set_password, args=("example.com", username, username)
        )
        for username in usernames
    ]

    for writer in writers:
        writer.start()
    for writer in writers:
        writer.join()

    keyring = SopsKeyring(fake)
    assert [keyring.get_password("example.com", username) for username in usernames] == usernames


def test_set_password_reports_a_lock_file_it_cannot_open(store: Path) -> None:
    lock = store.with_name(f"{store.name}.lock")
    lock.mkdir()

    with pytest.raises(PasswordSetError, match="cannot open the lock file") as raised:
        SopsKeyring(FakeSops({store: DOCUMENT})).set_password("example.com", "alice", "hunter2")

    assert str(lock) in str(raised.value)


def test_set_password_raises_a_configuration_error_unchanged(store: Path) -> None:
    fake = FakeSops({store: DOCUMENT})
    fake.failure = ConfigError("sops 3.10.0 is too old")

    with pytest.raises(ConfigError, match="too old"):
        SopsKeyring(fake).set_password("example.com", "alice", "hunter2")


def test_set_password_never_creates_the_store_when_sops_set_exits_2(
    store: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exit 2 is also a crash of sops, so it must never read as a missing store."""
    calls = tmp_path / "calls"
    program = write_program(
        tmp_path / "fake-sops",
        f'echo "$1" >> "{calls}"\n'
        'case "$1" in\n'
        "  decrypt) echo '{}' ;;\n"
        "  set) echo 'panic: interface conversion' >&2; exit 2 ;;\n"
        "  *) echo replaced ;;\n"
        "esac",
    )
    monkeypatch.setenv("KEYRING_PROPERTY_SOPS", str(program))
    store.write_text("before\n")

    with pytest.raises(PasswordSetError, match="exit code 2"):
        SopsKeyring().set_password("example.com", "alice", "hunter2")

    assert calls.read_text().splitlines() == ["decrypt", "set"]
    assert store.read_text() == "before\n"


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
        SopsKeyring().set_password("example.com", "alice", "hunter2")
    with pytest.raises(ConfigError, match=r"needs sops 3\.11\.0 or newer"):
        SopsKeyring().get_password("example.com", "alice")


def test_delete_password_leaves_the_other_usernames_readable(store: Path) -> None:
    keyring = SopsKeyring(FakeSops({store: {"example.com": {"alice": "one", "bob": "two"}}}))

    keyring.delete_password("example.com", "alice")

    assert keyring.get_password("example.com", "alice") is None
    assert keyring.get_password("example.com", "bob") == "two"


def test_delete_password_of_the_last_username_removes_the_service(store: Path) -> None:
    fake = FakeSops({store: {"example.com": {"alice": "one"}, "example.org": {"bob": "two"}}})

    SopsKeyring(fake).delete_password("example.com", "alice")

    assert fake.documents[store] == {"example.org": {"bob": "two"}}


@pytest.mark.parametrize(
    ("service", "username"),
    [("example.com", "bob"), ("example.org", "alice"), ("alice", "example.com")],
)
def test_delete_password_of_a_missing_entry_is_an_error(
    store: Path, service: str, username: str
) -> None:
    fake = FakeSops({store: {"example.com": {"alice": "s3cret"}}})

    with pytest.raises(PasswordDeleteError, match="no such entry") as raised:
        SopsKeyring(fake).delete_password(service, username)

    assert isinstance(raised.value, SopsKeyringError)
    assert f"service {service!r}, username {username!r}" in str(raised.value)
    assert "s3cret" not in str(raised.value)
    assert fake.documents[store] == {"example.com": {"alice": "s3cret"}}


@pytest.mark.parametrize("relative", ["secrets.yaml", "missing-dir/secrets.yaml"])
def test_delete_password_from_a_missing_store_is_an_error(tmp_path: Path, relative: str) -> None:
    keyring = SopsKeyring(FakeSops()).with_properties(path=str(tmp_path / relative))

    with pytest.raises(PasswordDeleteError, match="does not exist") as raised:
        keyring.delete_password("example.com", "alice")

    assert isinstance(raised.value, SopsKeyringError)
    assert str(tmp_path / relative) in str(raised.value)


@pytest.mark.parametrize("name", ["https://[::1]:8080", "100%", "%5B", string.punctuation])
def test_delete_password_finds_any_name(store: Path, name: str) -> None:
    keyring = SopsKeyring(FakeSops({store: {}}))
    keyring.set_password(name, name, "s3cret")
    keyring.set_password(name, "other", "kept")

    keyring.delete_password(name, name)

    assert keyring.get_password(name, name) is None
    assert keyring.get_password(name, "other") == "kept"


@pytest.mark.filterwarnings("ignore:Empty username:DeprecationWarning")
def test_delete_password_of_an_empty_username(store: Path) -> None:
    fake = FakeSops({store: {"example.com": {"": "one", "alice": "two"}}})

    SopsKeyring(fake).delete_password("example.com", "")

    assert fake.documents[store] == {"example.com": {"alice": "two"}}


@pytest.mark.parametrize("value", [1234, None, ["hunter2"], {"x": "y"}])
def test_delete_password_removes_a_value_that_is_not_a_string(store: Path, value: object) -> None:
    fake = FakeSops({store: {"example.com": {"alice": value, "bob": "two"}}})

    SopsKeyring(fake).delete_password("example.com", "alice")

    assert fake.documents[store] == {"example.com": {"bob": "two"}}


@pytest.mark.parametrize("entries", ["hunter2", ["alice"], None])
def test_delete_password_from_a_service_that_is_not_a_map_is_an_error(
    store: Path, entries: object
) -> None:
    fake = FakeSops({store: {"example.com": entries}})

    with pytest.raises(PasswordDeleteError, match=r"service 'example\.com'") as raised:
        SopsKeyring(fake).delete_password("example.com", "alice")

    assert isinstance(raised.value.__cause__, StoreFormatError)
    assert "hunter2" not in str(raised.value)
    assert fake.documents[store] == {"example.com": entries}


@pytest.mark.parametrize(
    "failure",
    [
        LockedError("no key can decrypt the store"),
        IntegrityError("the store failed its integrity check"),
        SopsError("sops exited with code 1"),
    ],
)
def test_delete_password_raises_a_password_delete_error_when_sops_fails(
    store: Path, failure: SopsKeyringError
) -> None:
    fake = FakeSops({store: DOCUMENT})
    fake.failure = failure

    with pytest.raises(PasswordDeleteError) as raised:
        SopsKeyring(fake).delete_password("example.com", "alice")

    assert isinstance(raised.value, SopsKeyringError)
    assert raised.value.__cause__ is failure
    message = str(raised.value)
    assert "service 'example.com', username 'alice'" in message
    assert str(failure) in message


def test_delete_password_raises_a_configuration_error_unchanged(store: Path) -> None:
    fake = FakeSops({store: DOCUMENT})
    fake.failure = ConfigError("sops 3.10.0 is too old")

    with pytest.raises(ConfigError, match="too old"):
        SopsKeyring(fake).delete_password("example.com", "alice")


def test_delete_password_reports_a_lock_file_it_cannot_open(store: Path) -> None:
    lock = store.with_name(f"{store.name}.lock")
    lock.mkdir()

    with pytest.raises(PasswordDeleteError, match="cannot open the lock file") as raised:
        SopsKeyring(FakeSops({store: DOCUMENT})).delete_password("example.com", "alice")

    assert str(lock) in str(raised.value)


def test_concurrent_deletes_and_sets_all_land(store: Path) -> None:
    """Each delete checks and removes under the lock, so none undoes another write.

    Without the lock, deletes that each see another username left would leave an empty
    service, and a delete that sees the last username would remove one set meanwhile.
    """
    old = [f"old{number}" for number in range(4)]
    new = [f"new{number}" for number in range(4)]
    fake = FakeSops({store: {"example.com": {username: username for username in old}}})
    fake.write_delay = 0.05
    writers = [
        threading.Thread(target=SopsKeyring(fake).delete_password, args=("example.com", name))
        for name in old
    ] + [
        threading.Thread(target=SopsKeyring(fake).set_password, args=("example.com", name, name))
        for name in new
    ]

    for writer in writers:
        writer.start()
    for writer in writers:
        writer.join()

    assert fake.documents[store] == {"example.com": {username: username for username in new}}


def test_concurrent_deletes_of_every_username_remove_the_service(store: Path) -> None:
    usernames = [f"user{number}" for number in range(4)]
    fake = FakeSops({store: {"example.com": {name: name for name in usernames}, "other": {}}})
    fake.write_delay = 0.05
    writers = [
        threading.Thread(target=SopsKeyring(fake).delete_password, args=("example.com", name))
        for name in usernames
    ]

    for writer in writers:
        writer.start()
    for writer in writers:
        writer.join()

    assert fake.documents[store] == {"other": {}}


def test_get_credential_without_a_username_returns_the_services_only_entry(store: Path) -> None:
    fake = FakeSops({store: {"example.com": {"alice": "s3cret"}, "example.org": {"bob": "x"}}})

    credential = SopsKeyring(fake).get_credential("example.com", None)

    assert credential is not None
    assert (credential.username, credential.password) == ("alice", "s3cret")


def test_get_credential_without_a_username_returns_the_first_entry_in_file_order(
    store: Path,
) -> None:
    fake = FakeSops({store: {"example.com": {"carol": "one", "alice": "two", "bob": "three"}}})

    credential = SopsKeyring(fake).get_credential("example.com", None)

    assert credential is not None
    assert (credential.username, credential.password) == ("carol", "one")


@pytest.mark.parametrize("username", ["bob", ""])
def test_get_credential_with_a_username_returns_that_entry(store: Path, username: str) -> None:
    fake = FakeSops({store: {"example.com": {"alice": "one", username: "two"}}})

    credential = SopsKeyring(fake).get_credential("example.com", username)

    assert credential is not None
    assert (credential.username, credential.password) == (username, "two")


@pytest.mark.parametrize(
    ("service", "username"),
    [
        ("example.com", "bob"),
        ("example.org", "alice"),
        ("example.org", None),
        ("empty.example.com", None),
        ("empty.example.com", "alice"),
    ],
)
def test_get_credential_returns_none_for_a_missing_entry(
    store: Path, service: str, username: str | None
) -> None:
    fake = FakeSops({store: {"example.com": {"alice": "s3cret"}, "empty.example.com": {}}})

    assert SopsKeyring(fake).get_credential(service, username) is None


@pytest.mark.parametrize("username", ["alice", None])
def test_get_credential_returns_none_when_the_store_does_not_exist(
    store: Path, username: str | None
) -> None:
    assert SopsKeyring(FakeSops()).get_credential("example.com", username) is None


@pytest.mark.parametrize(
    ("stored", "username"),
    [
        ("%%100%25 %5B", "100% ["),
        ("%%%5B::1]", "[::1]"),
        ("%%%25%255B", "%%5B"),
        ("%%%25%5B%09%0A%00%1F%7F", "%[\t\n\x00\x1f\x7f"),
        ("alice@example.com", "alice@example.com"),
        # A name that does not start with the marker is used as written, `%` and all.
        ("50% off %5b %41 %2 %25", "50% off %5b %41 %2 %25"),
        ("bob%40corp", "bob%40corp"),
    ],
)
def test_get_credential_without_a_username_decodes_the_stored_username(
    store: Path, stored: str, username: str
) -> None:
    fake = FakeSops({store: {"%%https://%5B::1]:8080": {stored: "s3cret"}}})

    credential = SopsKeyring(fake).get_credential("https://[::1]:8080", None)

    assert credential is not None
    assert (credential.username, credential.password) == (username, "s3cret")


@pytest.mark.parametrize("username", ["[x]%", None])
def test_get_credential_returns_what_set_password_stored(store: Path, username: str | None) -> None:
    keyring = SopsKeyring(FakeSops())
    keyring.set_password("[svc]\t%", "[x]%", "s3cret")

    credential = keyring.get_credential("[svc]\t%", username)

    assert credential is not None
    assert (credential.username, credential.password) == ("[x]%", "s3cret")


@pytest.mark.parametrize("value", [1234, None, ["hunter2"], {"hunter2": "x"}])
@pytest.mark.parametrize("username", ["100% [", None])
def test_get_credential_rejects_a_value_that_is_not_a_string(
    store: Path, value: object, username: str | None
) -> None:
    fake = FakeSops({store: {"example.com": {"%%100%25 %5B": value, "bob": "s3cret"}}})

    with pytest.raises(StoreFormatError) as raised:
        SopsKeyring(fake).get_credential("example.com", username)

    message = str(raised.value)
    assert "service 'example.com', username '100% ['" in message
    assert "hunter2" not in message
    assert "1234" not in message


@pytest.mark.parametrize("username", ["alice", None])
def test_get_credential_rejects_a_service_that_is_not_a_map(
    store: Path, username: str | None
) -> None:
    fake = FakeSops({store: {"example.com": "hunter2"}})

    with pytest.raises(StoreFormatError, match=r"service 'example\.com'") as raised:
        SopsKeyring(fake).get_credential("example.com", username)

    assert "hunter2" not in str(raised.value)


@pytest.mark.parametrize("stored", ["%%", "%%alice", "%%%41", "%%%5b", "%%%2", "%%a%25b"])
def test_get_credential_rejects_a_marked_username_that_is_not_an_encoding(
    store: Path, stored: str
) -> None:
    fake = FakeSops({store: {"example.com": {stored: "hunter2", "bob": "two"}}})

    with pytest.raises(StoreFormatError) as raised:
        SopsKeyring(fake).get_credential("example.com", None)

    message = str(raised.value)
    assert f"username {stored!r} of service 'example.com'" in message
    assert "starts with '%%'" in message
    assert "hunter2" not in message


def test_a_marked_name_that_is_not_an_encoding_hides_no_other_entry(store: Path) -> None:
    fake = FakeSops({store: {"%%alice": {"%%bob": "one"}, "alice": {"bob": "two"}}})
    keyring = SopsKeyring(fake)

    assert keyring.get_password("alice", "bob") == "two"
    assert keyring.get_password("%%alice", "%%bob") is None
    keyring.set_password("%%alice", "%%bob", "three")
    assert fake.documents[store] == {
        "%%alice": {"%%bob": "one"},
        "alice": {"bob": "two"},
        "%%%25%25alice": {"%%%25%25bob": "three"},
    }
