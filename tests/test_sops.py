import re
from collections.abc import Callable
from pathlib import Path

import pytest
from keyring.errors import KeyringError, KeyringLocked

from sops_keyring.errors import (
    ConfigError,
    IntegrityError,
    LockedError,
    SopsError,
    SopsKeyringError,
    StoreMissingError,
)
from sops_keyring.sops import SubprocessSops
from tests.conftest import MakeStore, make_age_key, requires_sops, write_program

PASSWORD = "pä ss;\t$(word) \"'"  # noqa: S105 - a test value, not a credential
DOCUMENT: dict[str, object] = {
    "example.com": {"alice": PASSWORD, "": "empty username", "bob": ""},
    "example.org": {"carol": "three"},
}


@requires_sops
@pytest.mark.parametrize("name", ["secrets.sops.yaml", "secrets.yml", "secrets.json"])
def test_decrypt_returns_the_document_in_file_order(
    store_dir: Path, make_store: MakeStore, name: str
) -> None:
    store = make_store(store_dir / name, DOCUMENT)

    document = SubprocessSops().decrypt(store)

    assert document == DOCUMENT
    assert list(document) == ["example.com", "example.org"]
    entries = document["example.com"]
    assert isinstance(entries, dict)
    assert list(entries) == ["alice", "", "bob"]


@requires_sops
def test_decrypt_ignores_a_sops_config_in_the_callers_directory(
    tmp_path: Path, store_dir: Path, make_store: MakeStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(store_dir / "secrets.sops.yaml", DOCUMENT)
    caller = tmp_path / "caller"
    caller.mkdir()
    # sops reads .sops.yaml from its working directory even to decrypt, and fails on this one.
    (caller / ".sops.yaml").write_text("creation_rules: [not valid yaml\n")
    monkeypatch.chdir(caller)

    assert SubprocessSops().decrypt(store) == DOCUMENT


@requires_sops
def test_decrypt_handles_a_store_path_with_shell_characters(
    tmp_path: Path, store_dir: Path, make_store: MakeStore
) -> None:
    directory = store_dir / "a dir; $(echo x) 'q'"
    directory.mkdir()
    store = make_store(directory / "it's secrets.yaml", DOCUMENT)

    assert SubprocessSops().decrypt(store) == DOCUMENT


@pytest.mark.parametrize("relative", ["missing.yaml", "missing-dir/missing.yaml"])
def test_decrypt_reports_a_missing_store(tmp_path: Path, relative: str) -> None:
    with pytest.raises(StoreMissingError, match="does not exist"):
        SubprocessSops(program="/nonexistent/sops").decrypt(tmp_path / relative)


@requires_sops
def test_decrypt_without_the_key_is_locked(
    tmp_path: Path, store_dir: Path, make_store: MakeStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(store_dir / "secrets.sops.yaml", DOCUMENT)
    other = tmp_path / "keys" / "other.txt"
    make_age_key(other)
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", str(other))

    with pytest.raises(LockedError, match="none of its keys") as raised:
        SubprocessSops().decrypt(store)

    assert isinstance(raised.value, KeyringLocked)
    assert PASSWORD not in str(raised.value)


def drop_mac(text: str) -> str:
    return re.sub(r"\n    mac: [^\n]*", "", text)


def swap_first_entries(text: str) -> str:
    lines = text.splitlines(keepends=True)
    lines[1], lines[2] = lines[2], lines[1]
    return "".join(lines)


def rename_a_username(text: str) -> str:
    return text.replace("\n    alice:", "\n    alicia:", 1)


def add_a_plaintext_value(text: str) -> str:
    return text.replace("\nsops:", "\n    dave: hunter2\nsops:", 1)


@requires_sops
@pytest.mark.parametrize("tamper", [drop_mac, swap_first_entries, rename_a_username])
def test_decrypt_of_a_tampered_store_fails_the_integrity_check(
    store_dir: Path, make_store: MakeStore, tamper: Callable[[str], str]
) -> None:
    store = make_store(store_dir / "secrets.sops.yaml", DOCUMENT)
    store.write_text(tamper(store.read_text()))

    with pytest.raises(IntegrityError, match="integrity check") as raised:
        SubprocessSops().decrypt(store)

    assert isinstance(raised.value, KeyringError)
    assert PASSWORD not in str(raised.value)


@requires_sops
def test_decrypt_never_repeats_a_plaintext_value_sops_quotes(
    store_dir: Path, make_store: MakeStore
) -> None:
    store = make_store(store_dir / "secrets.sops.yaml", {"example.org": {"carol": "three"}})
    store.write_text(add_a_plaintext_value(store.read_text()))

    with pytest.raises(IntegrityError, match="exit code 25") as raised:
        SubprocessSops().decrypt(store)

    assert "hunter2" not in str(raised.value)


@requires_sops
@pytest.mark.parametrize(
    "content",
    [
        "example.com:\n  alice: hunter2\n",  # not encrypted by sops
        "example.com: [hunter2\n",  # not valid YAML
        "- hunter2\n- {alice: [1, 2]}\n",  # not a map
    ],
)
def test_decrypt_of_a_file_sops_cannot_read_never_repeats_its_text(
    store_dir: Path, content: str
) -> None:
    store = store_dir / "secrets.yaml"
    store.write_text(content)

    with pytest.raises(SopsError, match="exit code 1") as raised:
        SubprocessSops().decrypt(store)

    assert isinstance(raised.value, KeyringError)
    assert str(store) in str(raised.value)
    assert "hunter2" not in str(raised.value)


@pytest.mark.parametrize(
    ("code", "error"),
    [(100, StoreMissingError), (128, LockedError), (51, IntegrityError), (3, SopsError)],
)
def test_decrypt_maps_each_exit_code(
    tmp_path: Path, code: int, error: type[SopsKeyringError]
) -> None:
    """Stands in for sops to reach codes real sops cannot be made to return on cue.

    sops 3.13.3 exits 100 for a store deleted between the check and the run.
    """
    program = write_program(tmp_path / "fake-sops", f"echo 'sops says why' >&2; exit {code}")
    store = tmp_path / "secrets.yaml"
    store.touch()

    with pytest.raises(error):
        SubprocessSops(program=str(program)).decrypt(store)


@pytest.mark.parametrize("code", [3, 51, 128])
def test_decrypt_passes_on_what_sops_said_for_other_failures(tmp_path: Path, code: int) -> None:
    program = write_program(tmp_path / "fake-sops", f"echo 'sops says why' >&2; exit {code}")
    store = tmp_path / "secrets.yaml"
    store.touch()

    with pytest.raises(SopsKeyringError, match="sops said: sops says why"):
        SubprocessSops(program=str(program)).decrypt(store)


def test_decrypt_runs_the_program_with_the_inherited_environment_in_the_stores_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = write_program(
        tmp_path / "fake-sops",
        'printf \'{"cwd": "%s", "variable": "%s", "arguments": "%s"}\' '
        '"$(pwd -P)" "$SOPS_KEYRING_TEST" "$*"',
    )
    directory = tmp_path / "store"
    directory.mkdir()
    store = directory / "secrets.yaml"
    store.touch()
    monkeypatch.setenv("SOPS_KEYRING_TEST", "inherited")

    document = SubprocessSops(program=str(program)).decrypt(store)

    assert document == {
        "cwd": str(directory.resolve()),
        "variable": "inherited",
        "arguments": f"decrypt --output-type json {store}",
    }


def test_decrypt_gives_up_after_the_timeout(tmp_path: Path) -> None:
    program = write_program(tmp_path / "slow-sops", "exec sleep 5")
    store = tmp_path / "secrets.yaml"
    store.touch()

    with pytest.raises(SopsError, match=r"did not finish within 0\.2 seconds"):
        SubprocessSops(program=str(program), timeout=0.2).decrypt(store)


@pytest.mark.parametrize("make_program", ["missing", "not executable"])
def test_decrypt_reports_a_program_that_cannot_run(tmp_path: Path, make_program: str) -> None:
    program = tmp_path / "sops"
    if make_program == "not executable":
        program.write_text("#!/bin/sh\n")
    store = tmp_path / "secrets.yaml"
    store.touch()

    with pytest.raises(ConfigError, match=r"cannot run the sops program") as raised:
        SubprocessSops(program=str(program)).decrypt(store)

    assert str(program) in str(raised.value)


def version_program(path: Path, answer: str) -> Path:
    """Stand in for a sops that answers `--version` with `answer` and decrypts to `{}`."""
    return write_program(
        path,
        f'echo "$*" >> "{path}.calls"\nif [ "$1" = --version ]; then {answer}; fi\necho "{{}}"',
        answer_version=False,
    )


@pytest.mark.parametrize(
    "answer",
    ['echo "sops 3.10.2 (latest)"; exit 0', 'echo "sops 2.0.0"; exit 0'],
)
def test_first_use_rejects_a_sops_older_than_3_11(tmp_path: Path, answer: str) -> None:
    program = version_program(tmp_path / "old-sops", answer)
    store = tmp_path / "secrets.yaml"
    store.touch()

    with pytest.raises(ConfigError, match=r"needs sops 3\.11\.0 or newer") as raised:
        SubprocessSops(program=str(program)).decrypt(store)

    assert isinstance(raised.value, KeyringError)
    assert str(program) in str(raised.value)
    assert "sops 3.10.2" in str(raised.value) or "sops 2.0.0" in str(raised.value)


@pytest.mark.parametrize(
    "answer",
    [
        "echo 'flag provided but not defined: -disable-version-check' >&2; exit 1",
        'echo "something else"; exit 0',
        "exit 0",
    ],
)
def test_first_use_rejects_a_sops_whose_version_cannot_be_told(tmp_path: Path, answer: str) -> None:
    program = version_program(tmp_path / "odd-sops", answer)
    store = tmp_path / "secrets.yaml"
    store.touch()

    with pytest.raises(ConfigError, match=r"cannot tell .* needs sops 3\.11\.0 or newer"):
        SubprocessSops(program=str(program)).decrypt(store)


@pytest.mark.parametrize(
    "answer",
    ['echo "sops 3.11.0"; exit 0', 'echo "sops 3.13.3 (latest)"; exit 0', 'echo "sops 4.0.1"'],
)
def test_the_version_is_checked_once_per_process(tmp_path: Path, answer: str) -> None:
    program = version_program(tmp_path / "new-sops", answer)
    store = tmp_path / "secrets.yaml"
    store.touch()

    SubprocessSops(program=str(program)).decrypt(store)
    SubprocessSops(program=str(program)).decrypt(store)

    calls = Path(f"{program}.calls").read_text().splitlines()
    assert calls.count("--version --disable-version-check") == 1
    assert len(calls) == 3
