"""The backend as a user meets it: through the `keyring` command, with the real sops."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import MakeStore, requires_sops

BACKEND: str = "sops_keyring.backend.SopsKeyring"


def run_keyring(
    *arguments: str, env: dict[str, str] | None = None, stdin: str | None = None
) -> subprocess.CompletedProcess[str]:
    """Run the `keyring` command in a fresh interpreter, as a user would."""
    return subprocess.run(  # noqa: S603 - fixed argument list, the test's own interpreter
        [sys.executable, "-m", "keyring", *arguments],
        input=stdin,
        capture_output=True,
        text=True,
        env=env if env is not None else dict(os.environ),
        check=False,
        timeout=60,
    )


def start_keyring(*arguments: str, stdin: str) -> subprocess.Popen[str]:
    """Start the `keyring` command in a fresh interpreter, give it `stdin`, and not wait."""
    process = subprocess.Popen(  # noqa: S603 - fixed argument list, the test's own interpreter
        [sys.executable, "-m", "keyring", *arguments],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.stdin is not None
    process.stdin.write(stdin)
    process.stdin.close()
    return process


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
@pytest.mark.parametrize(
    ("service", "username"),
    [
        ("example.com", "alice"),
        ("example.com", "bob"),
        ("https://[::1]:8080", "100%"),
        # sops writes a YAML key that starts with a tab and holds a newline as `null`.
        ("\tservice\nname", "\tuser\nname"),
    ],
)
def test_keyring_set_stores_a_password_keyring_get_returns(
    selected: Path, service: str, username: str
) -> None:
    result = run_keyring("set", service, username, stdin="nëw pass word\n")

    assert (result.returncode, result.stderr) == (0, "")
    assert run_keyring("get", service, username).stdout == "nëw pass word\n"
    assert run_keyring("get", "example.com", "alice").returncode == 0


@requires_sops
def test_keyring_set_from_programs_writing_at_once_all_land(selected: Path) -> None:
    usernames = [f"user{number}" for number in range(4)]

    writers = [
        start_keyring("set", "example.org", username, stdin=f"{username} password\n")
        for username in usernames
    ]
    outputs = [writer.communicate(timeout=60) for writer in writers]

    assert [writer.returncode for writer in writers] == [0] * len(usernames), outputs
    for username in usernames:
        assert run_keyring("get", "example.org", username).stdout == f"{username} password\n"
    assert run_keyring("get", "example.com", "alice").returncode == 0
    # Nothing is left beside the store but the lock file: no copy, no plaintext.
    assert sorted(path.name for path in selected.parent.iterdir()) == [
        ".sops.yaml",
        selected.name,
        f"{selected.name}.lock",
    ]


@requires_sops
def test_keyring_set_creates_a_missing_store_and_its_directory(
    store_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = store_dir / "new" / "secrets.sops.yaml"
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", BACKEND)
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", str(store))
    monkeypatch.chdir(tmp_path)

    result = run_keyring("set", "example.com", "alice", stdin="hunter2\n")

    assert (result.returncode, result.stderr) == (0, "")
    assert run_keyring("get", "example.com", "alice").stdout == "hunter2\n"
    assert "hunter2" not in store.read_text()
    assert sorted(path.name for path in store.parent.iterdir()) == [
        store.name,
        f"{store.name}.lock",
    ]


@requires_sops
def test_keyring_set_from_programs_creating_the_store_at_once_all_land(
    store_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = store_dir / "secrets.sops.yaml"
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", BACKEND)
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", str(store))
    usernames = [f"user{number}" for number in range(4)]

    writers = [
        start_keyring("set", "example.org", username, stdin=f"{username} password\n")
        for username in usernames
    ]
    outputs = [writer.communicate(timeout=60) for writer in writers]

    assert [writer.returncode for writer in writers] == [0] * len(usernames), outputs
    for username in usernames:
        assert run_keyring("get", "example.org", username).stdout == f"{username} password\n"
    assert sorted(path.name for path in store_dir.iterdir()) == [
        ".sops.yaml",
        store.name,
        f"{store.name}.lock",
    ]


@requires_sops
def test_keyring_set_without_a_creation_rule_says_how_to_add_one(
    age_key: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = tmp_path / "bare" / "secrets.sops.yaml"
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", BACKEND)
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", str(store))

    result = run_keyring("set", "example.com", "alice", stdin="hunter2\n")

    assert result.returncode != 0
    assert f"no creation rule for the store {store}" in result.stderr
    assert "SOPS_AGE_RECIPIENTS" in result.stderr
    assert "hunter2" not in result.stderr
    # Only the lock file is left: no store, no copy, no plaintext.
    assert [path.name for path in store.parent.iterdir()] == [f"{store.name}.lock"]


@requires_sops
def test_keyring_get_without_a_username_prints_the_first_entry_in_file_order(
    store_dir: Path, make_store: MakeStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(
        store_dir / "secrets.sops.yaml",
        {"%%https://%5B::1]": {"%%%5Bcarol] 100%25": "first", "alice": "second"}},
    )
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", BACKEND)
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", str(store))

    found = run_keyring("get", "--mode", "creds", "https://[::1]")
    missing = run_keyring("get", "--mode", "creds", "example.org")

    assert (found.returncode, found.stdout, found.stderr) == (0, "[carol] 100%\nfirst\n", "")
    assert (missing.returncode, missing.stdout) == (1, "")


@requires_sops
def test_keyring_reads_changes_and_deletes_names_holding_percent_as_written_by_hand(
    store_dir: Path, make_store: MakeStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(
        store_dir / "secrets.sops.yaml",
        {"https://h/a%20b": {"alice": "one"}, "s2": {"bob%40corp": "two"}},
    )
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", BACKEND)
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", str(store))

    found = run_keyring("get", "https://h/a%20b", "alice")
    credential = run_keyring("get", "--mode", "creds", "s2")
    changed = run_keyring("set", "https://h/a%20b", "alice", stdin="three\n")
    deleted = run_keyring("del", "s2", "bob%40corp")

    assert (found.returncode, found.stdout) == (0, "one\n")
    assert (credential.returncode, credential.stdout) == (0, "bob%40corp\ntwo\n")
    assert [(result.returncode, result.stderr) for result in (changed, deleted)] == [(0, "")] * 2
    assert run_keyring("get", "https://h/a%20b", "alice").stdout == "three\n"
    assert run_keyring("get", "s2", "bob%40corp").returncode == 1
    text = store.read_text()
    assert "https://h/a%20b:" in text
    assert "%25" not in text
    assert "s2:" not in text


@requires_sops
@pytest.mark.parametrize("entries", ["handwritten-note", ["alice"]])
def test_keyring_set_refuses_to_replace_a_service_that_is_not_a_map(
    store_dir: Path, make_store: MakeStore, monkeypatch: pytest.MonkeyPatch, entries: object
) -> None:
    store = make_store(store_dir / "secrets.sops.yaml", {"example.com": entries})
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", BACKEND)
    monkeypatch.setenv("KEYRING_PROPERTY_PATH", str(store))
    before = store.read_bytes()

    result = run_keyring("set", "example.com", "alice", stdin="hunter2\n")

    assert result.returncode != 0
    assert "WriteError" in result.stderr
    assert "service 'example.com'" in result.stderr
    assert "not a map" in result.stderr
    assert "goroutine" not in result.stderr
    assert "hunter2" not in result.stderr
    assert store.read_bytes() == before


@requires_sops
def test_keyring_del_removes_the_entry_and_its_emptied_service(selected: Path) -> None:
    run_keyring("set", "example.com", "bob", stdin="two\n")

    first = run_keyring("del", "example.com", "alice")
    second = run_keyring("del", "example.com", "bob")

    assert [(result.returncode, result.stderr) for result in (first, second)] == [(0, "")] * 2
    assert run_keyring("get", "example.com", "alice").returncode == 1
    assert run_keyring("get", "example.com", "bob").returncode == 1
    assert "example.com" not in selected.read_text()


@requires_sops
@pytest.mark.parametrize(
    ("service", "username"), [("example.com", "bob"), ("example.org", "alice")]
)
def test_keyring_del_of_a_missing_entry_fails_and_says_why(
    selected: Path, service: str, username: str
) -> None:
    before = selected.read_bytes()

    result = run_keyring("del", service, username)

    assert result.returncode != 0
    assert "DeleteError" in result.stderr
    assert "no such entry" in result.stderr
    assert selected.read_bytes() == before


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
