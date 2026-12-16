import json
import os
import re
import stat
import string
from collections.abc import Callable, Sequence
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

PASSWORD: str = "pä ss;\t$(word) \"'"  # noqa: S105 - a test value, not a credential
DOCUMENT: dict[str, object] = {
    "example.com": {"alice": PASSWORD, "": "empty username", "bob": ""},
    "example.org": {"carol": "three"},
}

type Write = Callable[[SubprocessSops, Path, Sequence[str]], None]


def set_new(sops: SubprocessSops, store: Path, keys: Sequence[str]) -> None:
    sops.set_value(store, keys, "new")


def unset(sops: SubprocessSops, store: Path, keys: Sequence[str]) -> None:
    sops.unset_value(store, keys)


each_write: pytest.MarkDecorator = pytest.mark.parametrize(
    "write", [set_new, unset], ids=["set", "unset"]
)
"""Runs a test once for each operation that changes the store through a copy."""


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


@requires_sops
@pytest.mark.parametrize("name", ["secrets.sops.yaml", "secrets.yml", "secrets.json"])
def test_set_value_adds_and_replaces_values(
    store_dir: Path, make_store: MakeStore, name: str
) -> None:
    store = make_store(store_dir / name, {"example.com": {"alice": "old"}})
    sops = SubprocessSops()

    sops.set_value(store, ("example.com", "alice"), PASSWORD)
    sops.set_value(store, ("example.com", ""), "")
    sops.set_value(store, ("new service", "1234"), "1234")

    assert sops.decrypt(store) == {
        "example.com": {"alice": PASSWORD, "": ""},
        "new service": {"1234": "1234"},
    }


@requires_sops
def test_set_value_addresses_names_with_every_character_but_open_bracket(
    store_dir: Path, make_store: MakeStore
) -> None:
    store = make_store(store_dir / "secrets.sops.yaml", {})
    names = [
        string.whitespace + string.punctuation.replace("[", ""),
        'x"]"y',
        "pä ss",
        "null",
        "1",
        "~",
    ]
    sops = SubprocessSops()

    for name in names:
        sops.set_value(store, (name, name), name)

    assert sops.decrypt(store) == {name: {name: name} for name in names}


def test_set_value_sends_the_value_on_stdin_only(tmp_path: Path) -> None:
    record = tmp_path / "record"
    program = write_program(
        tmp_path / "fake-sops",
        f'printf "%s\\n" "$@" > "{record}.arguments"; cat > "{record}.stdin"',
    )
    store = tmp_path / "secrets.yaml"
    store.touch()

    SubprocessSops(program=str(program)).set_value(store, ("example.com", "alice"), PASSWORD)

    arguments = Path(f"{record}.arguments").read_text().splitlines()
    assert arguments[:2] == ["set", "--value-stdin"]
    assert arguments[-1] == '["example.com"]["alice"]'
    assert all(PASSWORD not in argument for argument in arguments)
    assert Path(f"{record}.stdin").read_text() == json.dumps(PASSWORD)


@requires_sops
@each_write
def test_writes_replace_the_store_in_one_rename(
    store_dir: Path, make_store: MakeStore, write: Write
) -> None:
    store = make_store(store_dir / "secrets.sops.yaml", DOCUMENT)
    store.chmod(0o640)
    before = store.read_bytes()

    with store.open("rb") as reader:
        write(SubprocessSops(), store, ("example.com", "alice"))

        # A reader that opened the store before the write still sees the whole old store.
        assert reader.read() == before
        assert os.fstat(reader.fileno()).st_ino != store.stat().st_ino
    assert stat.S_IMODE(store.stat().st_mode) == 0o640
    assert sorted(path.name for path in store_dir.iterdir()) == [".sops.yaml", store.name]


@requires_sops
def test_set_value_keeps_the_ciphertext_of_every_other_value(
    store_dir: Path, make_store: MakeStore
) -> None:
    store = make_store(store_dir / "secrets.json", DOCUMENT)
    before = json.loads(store.read_text())

    SubprocessSops().set_value(store, ("example.com", "alice"), "new")

    after = json.loads(store.read_text())
    assert after["example.com"]["alice"] != before["example.com"]["alice"]
    assert after["example.com"]["bob"] == before["example.com"]["bob"]
    assert after["example.org"] == before["example.org"]


@requires_sops
@each_write
def test_writes_without_the_key_are_locked_and_change_nothing(
    tmp_path: Path,
    store_dir: Path,
    make_store: MakeStore,
    monkeypatch: pytest.MonkeyPatch,
    write: Write,
) -> None:
    store = make_store(store_dir / "secrets.sops.yaml", DOCUMENT)
    before = store.read_bytes()
    other = tmp_path / "keys" / "other.txt"
    make_age_key(other)
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", str(other))

    with pytest.raises(LockedError, match="none of its keys") as raised:
        write(SubprocessSops(), store, ("example.com", "alice"))

    assert PASSWORD not in str(raised.value)
    assert store.read_bytes() == before
    assert sorted(path.name for path in store_dir.iterdir()) == [".sops.yaml", store.name]


@each_write
def test_write_failure_withholds_sops_message_and_leaves_no_copy(
    tmp_path: Path, write: Write
) -> None:
    program = write_program(tmp_path / "fake-sops", "echo 'quotes the store' >&2; exit 1")
    directory = tmp_path / "store"
    directory.mkdir()
    store = directory / "secrets.yaml"
    store.write_text("before\n")

    with pytest.raises(SopsError, match="could not change the store") as raised:
        write(SubprocessSops(program=str(program)), store, ("example.com", "alice"))

    assert "quotes the store" not in str(raised.value)
    assert store.read_text() == "before\n"
    assert [path.name for path in directory.iterdir()] == [store.name]


@requires_sops
def test_set_value_through_a_list_never_shows_the_stack_trace_of_sops_crashing(
    store_dir: Path, make_store: MakeStore
) -> None:
    store = make_store(store_dir / "secrets.sops.yaml", {"example.com": ["hunter2"]})
    before = store.read_bytes()

    with pytest.raises(SopsError, match="exit code 2") as raised:
        SubprocessSops().set_value(store, ("example.com", "alice"), "new")

    message = str(raised.value)
    assert "crashed" in message
    assert "goroutine" not in message
    assert "panic" not in message
    assert store.read_bytes() == before
    assert sorted(path.name for path in store_dir.iterdir()) == [".sops.yaml", store.name]


PANIC: str = "echo 'panic: interface conversion' >&2; echo 'goroutine 1 [running]:' >&2; exit 2"
"""Shell that fails the way sops does when it crashes: a Go stack trace and exit code 2."""


@pytest.mark.parametrize(
    "operation",
    [
        lambda sops, store: sops.decrypt(store),
        lambda sops, store: sops.set_value(store, ("example.com", "alice"), "new"),
        lambda sops, store: sops.unset_value(store, ("example.com", "alice")),
    ],
    ids=["decrypt", "set", "unset"],
)
def test_a_crash_of_sops_is_reported_without_its_stack_trace(
    tmp_path: Path, operation: Callable[[SubprocessSops, Path], object]
) -> None:
    program = write_program(tmp_path / "fake-sops", PANIC)
    store = tmp_path / "secrets.yaml"
    store.write_text("before\n")

    with pytest.raises(SopsError, match="exit code 2") as raised:
        operation(SubprocessSops(program=str(program)), store)

    message = str(raised.value)
    assert str(store) in message
    assert "crashed" in message
    assert "goroutine" not in message
    assert "panic" not in message


@each_write
@pytest.mark.parametrize("relative", ["missing.yaml", "missing-dir/missing.yaml"])
def test_writes_report_a_missing_store(tmp_path: Path, relative: str, write: Write) -> None:
    with pytest.raises(StoreMissingError, match="does not exist"):
        write(SubprocessSops(program="/nonexistent/sops"), tmp_path / relative, ("example.com",))


@each_write
def test_writes_report_a_store_they_cannot_copy(tmp_path: Path, write: Write) -> None:
    program = write_program(tmp_path / "fake-sops", "exit 0")
    directory = tmp_path / "store"
    directory.mkdir()
    store = directory / "secrets.yaml"
    store.mkdir()

    with pytest.raises(SopsError, match="cannot copy the store") as raised:
        write(SubprocessSops(program=str(program)), store, ("example.com", "alice"))

    assert str(store) in str(raised.value)
    assert [path.name for path in directory.iterdir()] == [store.name]


def version_program(path: Path, answer: str) -> Path:
    """Stand in for a sops that answers `--version` with `answer` and decrypts to `{}`."""
    return write_program(
        path,
        f'echo "$*" >> "{path}.calls"\nif [ "$1" = --version ]; then {answer}; fi\necho "{{}}"',
        answer_version=False,
    )


def run_each_operation(program: Path, store: Path) -> None:
    sops = SubprocessSops(program=str(program))
    sops.decrypt(store)
    sops.set_value(store, ("example.com", "alice"), "new")
    sops.unset_value(store, ("example.com", "alice"))
    sops.create(store, {"example.com": {"alice": "new"}})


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
    with pytest.raises(ConfigError, match=r"needs sops 3\.11\.0 or newer"):
        SubprocessSops(program=str(program)).set_value(store, ("example.com", "alice"), "new")
    with pytest.raises(ConfigError, match=r"needs sops 3\.11\.0 or newer"):
        SubprocessSops(program=str(program)).unset_value(store, ("example.com", "alice"))
    with pytest.raises(ConfigError, match=r"needs sops 3\.11\.0 or newer"):
        SubprocessSops(program=str(program)).create(store, {})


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

    run_each_operation(program, store)
    run_each_operation(program, store)

    calls = Path(f"{program}.calls").read_text().splitlines()
    assert calls.count("--version --disable-version-check") == 1
    assert len(calls) == 9


@each_write
@pytest.mark.parametrize("keys", [("a[b", "alice"), ("example.com", "[")])
def test_writes_refuse_a_key_sops_cannot_address(
    tmp_path: Path, keys: tuple[str, str], write: Write
) -> None:
    program = write_program(tmp_path / "fake-sops", "exit 0")
    store = tmp_path / "secrets.yaml"
    store.write_text("before\n")

    with pytest.raises(ValueError, match=r"cannot address a key containing '\['"):
        write(SubprocessSops(program=str(program)), store, keys)

    assert [path.name for path in tmp_path.iterdir()] == sorted(["fake-sops", store.name])


@requires_sops
@pytest.mark.parametrize("name", ["secrets.sops.yaml", "secrets.json"])
def test_unset_value_removes_a_username_or_a_service(
    store_dir: Path, make_store: MakeStore, name: str
) -> None:
    store = make_store(store_dir / name, DOCUMENT)
    sops = SubprocessSops()

    sops.unset_value(store, ("example.com", "alice"))
    sops.unset_value(store, ("example.com", ""))
    sops.unset_value(store, ("example.org",))

    assert sops.decrypt(store) == {"example.com": {"bob": ""}}


@requires_sops
def test_unset_value_of_the_last_username_leaves_an_empty_service(
    store_dir: Path, make_store: MakeStore
) -> None:
    store = make_store(store_dir / "secrets.sops.yaml", DOCUMENT)
    sops = SubprocessSops()

    sops.unset_value(store, ("example.org", "carol"))

    assert sops.decrypt(store)["example.org"] == {}


@requires_sops
@pytest.mark.parametrize("keys", [("example.com", "dave"), ("example.net", "alice"), ("x",)])
def test_unset_value_of_a_missing_key_succeeds_and_changes_no_value(
    store_dir: Path, make_store: MakeStore, keys: tuple[str, ...]
) -> None:
    store = make_store(store_dir / "secrets.json", DOCUMENT)
    before = json.loads(store.read_text())

    SubprocessSops().unset_value(store, keys)

    after = json.loads(store.read_text())
    assert {key: after[key] for key in DOCUMENT} == {key: before[key] for key in DOCUMENT}
    assert SubprocessSops().decrypt(store) == DOCUMENT


@requires_sops
def test_unset_value_keeps_the_ciphertext_of_every_other_value(
    store_dir: Path, make_store: MakeStore
) -> None:
    store = make_store(store_dir / "secrets.json", DOCUMENT)
    before = json.loads(store.read_text())

    SubprocessSops().unset_value(store, ("example.com", "alice"))

    after = json.loads(store.read_text())
    assert "alice" not in after["example.com"]
    assert after["example.com"]["bob"] == before["example.com"]["bob"]
    assert after["example.org"] == before["example.org"]


@requires_sops
def test_unset_value_addresses_names_with_every_character_but_open_bracket(
    store_dir: Path, make_store: MakeStore
) -> None:
    name = string.whitespace + string.punctuation.replace("[", "")
    store = make_store(store_dir / "secrets.sops.yaml", {name: {name: "one", "x": "two"}})

    SubprocessSops().unset_value(store, (name, name))

    assert SubprocessSops().decrypt(store) == {name: {"x": "two"}}


def test_unset_value_runs_sops_unset_idempotent_on_a_copy(tmp_path: Path) -> None:
    record = tmp_path / "record"
    program = write_program(
        tmp_path / "fake-sops",
        f'printf "%s\\n" "$@" > "{record}"; cat "$3" > "{record}.copy"; echo changed > "$3"',
    )
    directory = tmp_path / "store"
    directory.mkdir()
    store = directory / "secrets.yaml"
    store.write_text("before\n")

    SubprocessSops(program=str(program)).unset_value(store, ("example.com", "alice"))

    arguments = record.read_text().splitlines()
    assert arguments[:2] == ["unset", "--idempotent"]
    assert Path(arguments[2]).parent == directory
    assert arguments[2].endswith(".yaml")
    assert arguments[3:] == ['["example.com"]["alice"]']
    assert Path(f"{record}.copy").read_text() == "before\n"
    assert store.read_text() == "changed\n"
    assert [path.name for path in directory.iterdir()] == [store.name]


@requires_sops
@pytest.mark.parametrize("name", ["secrets.sops.yaml", "secrets.yml", "secrets.json"])
def test_create_makes_a_store_the_creation_rules_key_decrypts(store_dir: Path, name: str) -> None:
    store = store_dir / name
    sops = SubprocessSops()

    sops.create(store, DOCUMENT)

    assert sops.decrypt(store) == DOCUMENT
    assert stat.S_IMODE(store.stat().st_mode) == 0o600
    assert PASSWORD not in store.read_text()
    assert sorted(path.name for path in store_dir.iterdir()) == [".sops.yaml", name]


@requires_sops
def test_create_writes_the_format_the_stores_extension_names(store_dir: Path) -> None:
    sops = SubprocessSops()

    sops.create(store_dir / "secrets.yaml", DOCUMENT)
    sops.create(store_dir / "secrets.json", DOCUMENT)

    assert (store_dir / "secrets.yaml").read_text().startswith("example.com:\n")
    assert list(json.loads((store_dir / "secrets.json").read_text())) == [
        "example.com",
        "example.org",
        "sops",
    ]


@requires_sops
def test_create_uses_a_recipient_variable_without_a_sops_config(
    tmp_path: Path, age_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOPS_AGE_RECIPIENTS", age_key)
    store = tmp_path / "store" / "secrets.yaml"
    store.parent.mkdir()
    sops = SubprocessSops()

    sops.create(store, DOCUMENT)

    assert sops.decrypt(store) == DOCUMENT


@requires_sops
def test_create_uses_the_config_sops_config_names(
    tmp_path: Path, age_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "elsewhere" / "sops.yaml"
    config.parent.mkdir()
    config.write_text(f"creation_rules:\n  - age: {age_key}\n")
    monkeypatch.setenv("SOPS_CONFIG", str(config))
    store = tmp_path / "store" / "secrets.yaml"
    store.parent.mkdir()
    sops = SubprocessSops()

    sops.create(store, DOCUMENT)

    assert sops.decrypt(store) == DOCUMENT


@requires_sops
def test_create_never_uses_a_sops_config_in_the_callers_directory(
    tmp_path: Path, store_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    decoy = make_age_key(tmp_path / "keys" / "decoy.txt")
    caller = tmp_path / "caller"
    caller.mkdir()
    (caller / ".sops.yaml").write_text(f"creation_rules:\n  - age: {decoy}\n")
    monkeypatch.chdir(caller)
    store = store_dir / "secrets.yaml"
    sops = SubprocessSops()

    sops.create(store, DOCUMENT)

    assert decoy not in store.read_text()
    assert sops.decrypt(store) == DOCUMENT


@requires_sops
def test_create_matches_a_rule_in_a_parent_through_a_symlinked_directory(
    tmp_path: Path, age_key: str
) -> None:
    """sops matches `path_regex` against the store's path from the config's directory."""
    real = tmp_path / "dotfiles"
    (real / "sops-keyring").mkdir(parents=True)
    rule = r"^sops-keyring/secrets\.sops\.yaml$"
    (real / ".sops.yaml").write_text(
        f"creation_rules:\n  - path_regex: {rule}\n    age: {age_key}\n"
    )
    (tmp_path / "config").symlink_to(real)
    store = tmp_path / "config" / "sops-keyring" / "secrets.sops.yaml"
    sops = SubprocessSops()

    sops.create(store, DOCUMENT)

    assert sops.decrypt(store) == DOCUMENT


@requires_sops
@pytest.mark.parametrize(
    "config", [None, "creation_rules:\n  - path_regex: ^other\\.yaml$\n    age: {key}\n"]
)
def test_create_without_a_creation_rule_is_a_configuration_error_that_says_what_to_do(
    tmp_path: Path, age_key: str, config: str | None
) -> None:
    directory = tmp_path / "store"
    directory.mkdir()
    if config is not None:
        (directory / ".sops.yaml").write_text(config.format(key=age_key))
    before = sorted(directory.iterdir())
    store = directory / "secrets.yaml"

    with pytest.raises(ConfigError) as raised:
        SubprocessSops().create(store, {"example.com": {"alice": "hunter2"}})

    assert isinstance(raised.value, KeyringError)
    message = str(raised.value)
    assert f"no creation rule for the store {store}" in message
    assert f"upward from {directory}" in message
    assert f".sops.yaml beside the store, in {directory}" in message
    assert "SOPS_AGE_RECIPIENTS" in message
    assert "hunter2" not in message
    assert sorted(directory.iterdir()) == before


def test_create_sends_the_document_on_stdin_only(tmp_path: Path) -> None:
    record = tmp_path / "record"
    program = write_program(
        tmp_path / "fake-sops",
        f'printf "%s\\n" "$@" > "{record}.arguments"; cat > "{record}.stdin"; echo encrypted',
    )
    directory = tmp_path / "store"
    directory.mkdir()
    store = directory / "secrets.yaml"

    SubprocessSops(program=str(program)).create(store, DOCUMENT)

    arguments = Path(f"{record}.arguments").read_text().splitlines()
    # The name alone: the working directory is the store's, and sops matches path_regex on it.
    assert arguments == ["encrypt", "--input-type", "json", "--filename-override", store.name]
    assert json.loads(Path(f"{record}.stdin").read_text()) == DOCUMENT
    assert store.read_text() == "encrypted\n"
    assert [path.name for path in directory.iterdir()] == [store.name]


@pytest.mark.parametrize("code", [1, 3])
def test_create_failure_withholds_sops_message_and_leaves_no_file(
    tmp_path: Path, code: int
) -> None:
    program = write_program(tmp_path / "fake-sops", f"echo 'quotes hunter2' >&2; exit {code}")
    directory = tmp_path / "store"
    directory.mkdir()
    store = directory / "secrets.yaml"

    with pytest.raises(SopsError, match="could not create the store") as raised:
        SubprocessSops(program=str(program)).create(store, {"example.com": {"alice": "hunter2"}})

    assert "hunter2" not in str(raised.value)
    assert list(directory.iterdir()) == []


def test_create_reports_a_store_it_cannot_write(tmp_path: Path) -> None:
    program = write_program(tmp_path / "fake-sops", "echo encrypted")
    directory = tmp_path / "store"
    store = directory / "secrets.yaml"
    (store / "in the way").mkdir(parents=True)

    with pytest.raises(SopsError, match="cannot write the store") as raised:
        SubprocessSops(program=str(program)).create(store, DOCUMENT)

    assert str(store) in str(raised.value)
    assert [path.name for path in directory.iterdir()] == [store.name]


def test_create_reports_a_missing_directory(tmp_path: Path) -> None:
    store = tmp_path / "missing-dir" / "secrets.yaml"

    with pytest.raises(StoreMissingError, match="does not exist") as raised:
        SubprocessSops(program="/nonexistent/sops").create(store, DOCUMENT)

    assert str(store.parent) in str(raised.value)
