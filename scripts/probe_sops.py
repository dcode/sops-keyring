"""Probe the real sops command line for the behaviors the design relies on (spike, issue #3).

Run it with only `sops`, `age-keygen` and Python installed:

    python scripts/probe_sops.py

Everything happens in a temporary directory with throwaway age keys. The script sets `HOME`,
`XDG_CONFIG_HOME`, `GNUPGHOME` and `SOPS_AGE_KEY_FILE` into that directory and drops every other
`SOPS_*` variable, so it never reads the user's real keys or sops configuration.

Each check prints what sops did next to what sops 3.13.3 did when the spike ran. The exit status
is 1 when any check differs, so rerunning it against another sops release shows what changed.
Findings are recorded in `docs/DESIGN.md`, "Further Notes".
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TIMEOUT = 60
"""Seconds to wait for one sops or age-keygen process."""

STORE_RULE = r"secrets\.sops\.(yaml|json)$"
"""The creation rule's `path_regex` in the store's directory."""


@dataclass(frozen=True)
class Result:
    """The outcome of one process.

    Attributes:
        code: The exit status.
        stdout: Standard output, decoded as UTF-8.
        stderr: Standard error, decoded as UTF-8.
    """

    code: int
    stdout: str
    stderr: str

    @property
    def message(self) -> str:
        """The first non-empty line of standard error, or an empty string."""
        return next((line for line in self.stderr.splitlines() if line.strip()), "")


class Probe:
    """Runs sops in an isolated temporary directory and compares results with 3.13.3."""

    def __init__(self, sops: str, keygen: str, root: Path) -> None:
        """Create the keys, directories and configs the checks share.

        Args:
            sops: Absolute path of the sops program.
            keygen: Absolute path of the age-keygen program.
            root: An empty temporary directory that holds everything.
        """
        self.sops = sops
        self.root = root
        self.mismatches = 0
        home = root / "home"
        home.mkdir()
        self.key = root / "store-key.txt"
        self.other_key = root / "other-key.txt"
        self.store_recipient = self._keygen(keygen, self.key)
        self.other_recipient = self._keygen(keygen, self.other_key)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("SOPS_")}
        self.env |= {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "GNUPGHOME": str(home / ".gnupg"),
            "SOPS_AGE_KEY_FILE": str(self.key),
            "SOPS_DISABLE_VERSION_CHECK": "true",
        }
        self.store_dir = root / "store"
        self.caller_dir = root / "caller"
        self.bare_dir = root / "bare"
        for directory in (self.store_dir, self.caller_dir, self.bare_dir):
            directory.mkdir()
        self._rule(self.store_dir, STORE_RULE, self.store_recipient)
        self._rule(self.caller_dir, ".*", self.other_recipient)

    @staticmethod
    def _keygen(keygen: str, path: Path) -> str:
        """Write a new age identity to `path` and return its recipient."""
        subprocess.run(  # noqa: S603 - fixed argument list, no shell
            [keygen, "-o", str(path)], check=True, capture_output=True, timeout=TIMEOUT
        )
        match = re.search(r"age1[0-9a-z]+", path.read_text())
        if match is None:
            raise RuntimeError(f"no recipient in {path}")
        return match.group()

    @staticmethod
    def _rule(directory: Path, path_regex: str, recipient: str) -> None:
        """Write a `.sops.yaml` with one age creation rule into `directory`."""
        (directory / ".sops.yaml").write_text(
            f"creation_rules:\n  - path_regex: '{path_regex}'\n    age: {recipient}\n"
        )

    def run(
        self, *args: str, cwd: Path, stdin: str = "", env: dict[str, str] | None = None
    ) -> Result:
        """Run sops with `args` and return what it did.

        Args:
            *args: Arguments after the program name.
            cwd: The working directory.
            stdin: Text written to standard input.
            env: Variables that replace the probe's environment for this call.

        Returns:
            The exit status and output.
        """
        done = subprocess.run(  # noqa: S603 - fixed argument list, no shell
            [self.sops, *args],
            cwd=cwd,
            input=stdin.encode(),
            capture_output=True,
            env=self.env | (env or {}),
            timeout=TIMEOUT,
            check=False,
        )
        return Result(done.returncode, done.stdout.decode(), done.stderr.decode())

    def check(self, label: str, observed: object, expected: object) -> None:
        """Print one observation and count it when it differs from 3.13.3.

        Args:
            label: What was observed.
            observed: The value seen now.
            expected: The value sops 3.13.3 gave.
        """
        ok = observed == expected
        self.mismatches += not ok
        mark = "ok      " if ok else "MISMATCH"
        print(f"  [{mark}] {label}: {observed!r}" + ("" if ok else f" (3.13.3: {expected!r})"))

    def create(self, path: Path, document: object) -> None:
        """Encrypt `document` from stdin into `path`, running from the store's directory."""
        done = self.run(
            "encrypt",
            "--filename-override",
            str(path),
            cwd=self.store_dir,
            stdin=json.dumps(document),
        )
        if done.code != 0:
            raise RuntimeError(done.stderr)
        path.write_text(done.stdout)

    def decrypt(self, path: Path) -> dict[str, Any]:
        """Return the decrypted document at `path`, parsed from sops's JSON output."""
        done = self.run("decrypt", "--output-type", "json", str(path), cwd=self.store_dir)
        if done.code != 0:
            raise RuntimeError(done.stderr)
        return json.loads(done.stdout)

    def set(self, path: Path, index: str, value: str) -> Result:
        """Run `sops set --value-stdin` on `path`, with `value` on stdin."""
        return self.run("set", "--value-stdin", str(path), index, cwd=path.parent, stdin=value)

    def unset(self, path: Path, index: str, *, idempotent: bool = True) -> Result:
        """Run `sops unset` on `path`, with `--idempotent` unless told otherwise."""
        flags = ["--idempotent"] if idempotent else []
        return self.run("unset", *flags, str(path), index, cwd=path.parent)

    def recipients(self, encrypted: str) -> list[str]:
        """Return the age recipients named in an encrypted YAML or JSON document."""
        return re.findall(r"age1[0-9a-z]+", encrypted)

    def version(self) -> None:
        """Report the sops version and the quiet way to ask for it."""
        print("sops version")
        done = self.run("--version", "--disable-version-check", cwd=self.root)
        self.check("first line", done.stdout.splitlines()[0], "sops 3.13.3")
        self.check("exit code", done.code, 0)
        self.check("anything on stderr", bool(done.stderr.strip()), False)

    def encrypt_from_stdin(self) -> None:
        """Question 1: `sops encrypt` from stdin applies the creation rule of the cwd."""
        print("Q1 encrypt from stdin with --filename-override (decisions 7, 16)")
        store = self.store_dir / "secrets.sops.yaml"
        from_store = self.run(
            "encrypt", "--filename-override", str(store), cwd=self.store_dir, stdin="{}"
        )
        self.check("cwd=store dir: exit code", from_store.code, 0)
        self.check(
            "cwd=store dir: uses the store's rule",
            self.recipients(from_store.stdout),
            [self.store_recipient],
        )
        from_caller = self.run(
            "encrypt", "--filename-override", str(store), cwd=self.caller_dir, stdin="{}"
        )
        self.check(
            "cwd=caller dir: uses the caller's rule instead",
            self.recipients(from_caller.stdout),
            [self.other_recipient],
        )
        anchored_root = self.root / "anchored"
        (anchored_root / "sub").mkdir(parents=True)
        self._rule(anchored_root, "^sub/secrets\\.sops\\.yaml$", self.store_recipient)
        anchored = self.run(
            "encrypt",
            "--filename-override",
            str(anchored_root / "sub" / "secrets.sops.yaml"),
            cwd=anchored_root / "sub",
            stdin="{}",
        )
        self.check("rule in a parent dir, path_regex relative to it: exit code", anchored.code, 0)
        no_rule = self.run(
            "encrypt",
            "--filename-override",
            str(self.store_dir / "other.yaml"),
            cwd=self.store_dir,
            stdin="{}",
        )
        self.check("no matching rule: exit code", no_rule.code, 1)
        self.check(
            "no matching rule: message",
            no_rule.message,
            "error loading config: no matching creation rules found",
        )
        no_config = self.run(
            "encrypt",
            "--filename-override",
            str(self.bare_dir / "secrets.sops.yaml"),
            cwd=self.bare_dir,
            stdin="{}",
        )
        self.check("no .sops.yaml anywhere: exit code", no_config.code, 1)
        self.check(
            "no .sops.yaml anywhere: message",
            no_config.message,
            "config file not found, or has no creation rules, and no keys provided "
            "through command line options",
        )
        no_override = self.run("encrypt", cwd=self.store_dir, stdin="{}")
        self.check("stdin without --filename-override: exit code", no_override.code, 8)

    def set_value(self) -> None:
        """Question 2: how `sops set --value-stdin` writes, and what it can address."""
        print("Q2 sops set --value-stdin (decision 8)")
        store = self.store_dir / "secrets.sops.yaml"
        self.create(store, {"svc": {"alice": "old"}})
        before = store.read_text()
        inode = store.stat().st_ino
        done = self.set(store, '["svc"]["bob"]', json.dumps("pw"))
        self.check("add a username: exit code", done.code, 0)
        self.check("same inode after the write (rewritten in place)", store.stat().st_ino, inode)
        alice = re.compile(r"^ +alice: .*$", re.MULTILINE)
        self.check(
            "untouched value keeps its ciphertext",
            alice.findall(store.read_text()) == alice.findall(before),
            True,
        )
        done = self.set(store, '["new"]["carol"]', json.dumps("pw"))
        self.check("add a service that does not exist: exit code", done.code, 0)
        self.check(
            "document after both writes",
            self.decrypt(store),
            {"svc": {"alice": "old", "bob": "pw"}, "new": {"carol": "pw"}},
        )
        raw = self.set(store, '["svc"]["dave"]', "pw")
        self.check("raw (not JSON) value on stdin: exit code", raw.code, 7)
        self.check("raw value: message", raw.message, "Value for --set is not valid JSON")
        self.set(store, '["svc"]["num"]', "123")
        self.set(store, '["svc"]["str"]', json.dumps("123"))
        self.set(store, '["svc"]["hard"]', json.dumps(' line\n "é" \t\\ '))
        self.set(store, '["svc"][""]', json.dumps(""))
        svc = self.decrypt(store)["svc"]
        self.check("unquoted 123 becomes a number", svc["num"], 123)
        self.check("JSON string stays a string", svc["str"], "123")
        self.check("whitespace, quotes, non-ASCII round-trip", svc["hard"], ' line\n "é" \t\\ ')
        self.check("empty username and empty password", svc[""], "")
        bracket = self.set(store, '["https://[::1]:8080"]["u"]', json.dumps("pw"))
        self.check("name containing '[': exit code", bracket.code, 7)
        self.set(store, '["svc"]["x"]["y"]', json.dumps("pw"))
        self.check(
            "username 'x\"][\"y' is read as two path components",
            self.decrypt(store)["svc"]["x"],
            {"y": "pw"},
        )
        self.set(store, '["svc"]["alice"]["deeper"]', json.dumps("pw"))
        self.check(
            "set below a string replaces it with a map",
            self.decrypt(store)["svc"]["alice"],
            {"deeper": "pw"},
        )
        root = self.set(store, "", json.dumps({"svc": {}}))
        self.check("set at the root path: exit code (Go panic)", root.code, 2)
        self.set_on_copy()

    def set_on_copy(self) -> None:
        """Check the atomic alternative: `sops set` on a copy, then rename it into place."""
        store = self.store_dir / "copy.secrets.sops.yaml"
        self.create(store, {"svc": {"alice": "old"}})
        copy = self.store_dir / ".copy.secrets.sops.yaml.tmp123.yaml"
        shutil.copyfile(store, copy)
        done = self.set(copy, '["svc"]["bob"]', json.dumps("pw"))
        self.check("set on a copy with the same suffix: exit code", done.code, 0)
        alice = re.compile(r"^ +alice: .*$", re.MULTILINE)
        before = alice.findall(store.read_text())
        self.check(
            "copy keeps untouched ciphertext", alice.findall(copy.read_text()) == before, True
        )
        copy.replace(store)
        self.check(
            "copy renamed into place decrypts with the new value",
            self.decrypt(store),
            {"svc": {"alice": "old", "bob": "pw"}},
        )
        reencrypted = self.store_dir / "reencrypted.secrets.sops.yaml"
        self.create(reencrypted, self.decrypt(store))
        self.check(
            "fallback (decrypt, sops encrypt) keeps untouched ciphertext",
            alice.findall(reencrypted.read_text()) == before,
            False,
        )
        odd = self.store_dir / ".copy.tmp"
        shutil.copyfile(store, odd)
        done = self.set(odd, '["svc"]["carol"]', json.dumps("pw"))
        self.check("copy with an unknown suffix: exit code (parsed as JSON)", done.code, 1)
        typed = self.run(
            "set",
            "--input-type",
            "yaml",
            "--output-type",
            "yaml",
            "--value-stdin",
            str(odd),
            '["svc"]["carol"]',
            cwd=self.store_dir,
            stdin=json.dumps("pw"),
        )
        self.check("copy with an unknown suffix and --input-type: exit code", typed.code, 0)
        bare = self.bare_dir / "secrets.sops.yaml"
        shutil.copyfile(store, bare)
        done = self.set(bare, '["svc"]["dave"]', json.dumps("pw"))
        self.check("set needs no .sops.yaml (existing store): exit code", done.code, 0)

    def unset_value(self) -> None:
        """Question 3: `sops unset --idempotent` on missing usernames and services."""
        print("Q3 sops unset --idempotent (decision 8)")
        store = self.store_dir / "unset.secrets.sops.yaml"
        self.create(store, {"svc": {"alice": "pw"}})
        self.check("missing username: exit code", self.unset(store, '["svc"]["nobody"]').code, 0)
        self.check("missing service: exit code", self.unset(store, '["none"]["nobody"]').code, 0)
        strict = self.unset(store, '["svc"]["nobody"]', idempotent=False)
        self.check("missing username without --idempotent: exit code", strict.code, 1)
        self.check(
            "missing username without --idempotent: message",
            strict.message,
            "Key not found: nobody",
        )
        self.check("last username: exit code", self.unset(store, '["svc"]["alice"]').code, 0)
        self.check("last username leaves an empty service map", self.decrypt(store), {"svc": {}})
        self.check("unset the service: exit code", self.unset(store, '["svc"]').code, 0)
        self.check("document is then empty", self.decrypt(store), {})
        bracket = self.unset(store, '["a[b"]')
        self.check("name containing '[': exit code", bracket.code, 7)

    def failures(self) -> None:
        """Question 4: the exit code and message of each failure the adapter maps."""
        print("Q4 failures (adapter's exit-code mapping)")
        missing = self.store_dir / "missing.secrets.sops.yaml"
        decrypt = self.run("decrypt", str(missing), cwd=self.store_dir)
        self.check("store missing, decrypt: exit code", decrypt.code, 100)
        self.check(
            "store missing, decrypt: message starts",
            decrypt.message.split(" file ")[0],
            "Error: cannot operate on non-existent",
        )
        self.check("store missing, set: exit code", self.set(missing, '["a"]["b"]', '"x"').code, 2)
        self.check("store missing, unset: exit code", self.unset(missing, '["a"]["b"]').code, 2)
        store = self.store_dir / "fail.secrets.sops.json"
        self.create(store, {"svc": {"alice": "pw"}})
        for label, key_file in (
            ("wrong key", self.other_key),
            ("key file missing", self.root / "absent.txt"),
        ):
            done = self.run(
                "decrypt", str(store), cwd=self.store_dir, env={"SOPS_AGE_KEY_FILE": str(key_file)}
            )
            self.check(f"{label}: exit code", done.code, 128)
            self.check(
                f"{label}: message",
                done.message,
                "Failed to get the data key required to decrypt the SOPS file.",
            )
        document = json.loads(store.read_text())
        for label, change, code in (
            ("tampered MAC", lambda d: d["sops"].__setitem__("mac", flip(d["sops"]["mac"])), 51),
            ("MAC removed", lambda d: d["sops"].pop("mac"), 51),
            (
                "tampered value",
                lambda d: d["svc"].__setitem__("alice", flip(d["svc"]["alice"])),
                25,
            ),
            ("plaintext value added", lambda d: d["svc"].__setitem__("bob", "plain"), 25),
        ):
            tampered = json.loads(json.dumps(document))
            change(tampered)
            store.write_text(json.dumps(tampered))
            done = self.run("decrypt", str(store), cwd=self.store_dir)
            self.check(f"{label}: exit code", done.code, code)
            print(f"           message: {done.message[:90]}")
        store.write_text(json.dumps(document))
        garbage = self.store_dir / "garbage.secrets.sops.yaml"
        garbage.write_text("not-a-map\n")
        parse = self.run("decrypt", str(garbage), cwd=self.store_dir)
        self.check("store not valid YAML: exit code", parse.code, 1)
        self.check(
            "store not valid YAML: stderr quotes the text", "not-a-map" in parse.stderr, True
        )
        extract = self.run("decrypt", "--extract", "svc.alice", str(store), cwd=self.store_dir)
        self.check("invalid --extract path: exit code", extract.code, 91)
        absent = self.run("decrypt", "--extract", '["nope"]', str(store), cwd=self.store_dir)
        self.check("--extract of a missing key: exit code", absent.code, 1)
        self.check("invalid set index: exit code", self.set(store, "svc.alice", '"x"').code, 7)
        self.check("invalid unset index: exit code", self.unset(store, "svc.alice").code, 7)

    def flags(self) -> None:
        """Question 5: the flags the design uses exist in this binary's help."""
        print("Q5 flags present (release that added each: docs/DESIGN.md)")
        for command, flag in (
            ("encrypt", "--filename-override"),
            ("decrypt", "--filename-override"),
            ("set", "--value-stdin"),
            ("set", "--idempotent"),
            ("unset", "--idempotent"),
        ):
            done = self.run(command, "--help", cwd=self.root)
            self.check(f"sops {command} {flag}", flag in done.stdout, True)
        done = self.run("--help", cwd=self.root)
        self.check("sops --disable-version-check", "--disable-version-check" in done.stdout, True)


def flip(encrypted: str) -> str:
    """Change the first character of the ciphertext in a sops `ENC[...]` value."""
    head, _, tail = encrypted.partition("data:")
    return f"{head}data:{'B' if tail[0] == 'A' else 'A'}{tail[1:]}"


def main() -> int:
    """Run every probe and return the process exit status."""
    sops = shutil.which("sops")
    keygen = shutil.which("age-keygen")
    if sops is None or keygen is None:
        print("needs sops and age-keygen on PATH", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="probe-sops-") as root:
        probe = Probe(sops, keygen, Path(root))
        probe.version()
        probe.encrypt_from_stdin()
        probe.set_value()
        probe.unset_value()
        probe.failures()
        probe.flags()
    print(f"{probe.mismatches} difference(s) from sops 3.13.3")
    return 1 if probe.mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
