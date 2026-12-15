"""How service names and usernames are written in the store (decision 17).

sops cannot address a key containing `[`, and its YAML output loses some keys made of
control characters, so only names holding one, or starting with the `%%` marker, are
escaped; every other name is stored exactly as given.
"""

import re

type StoredName = str
"""A service name or username as the store holds it, which differs from the name a caller
gives only when the name is escaped."""

MARKER: str = "%%"
"""What a stored name starts with when it is escaped (decision 17)."""

UNADDRESSABLE_CHARACTER: re.Pattern[str] = re.compile(r"[\[\x00-\x1f\x7f]")
"""Matches a character sops cannot address or keep in a name; a name holding one is escaped."""

CHARACTER_TO_ESCAPE: re.Pattern[str] = re.compile(r"[%\[\x00-\x1f\x7f]")
"""Matches a character an escaped name holds as `%XX`."""

ESCAPE_SEQUENCE: re.Pattern[str] = re.compile(r"%(25|5B|[01][0-9A-F]|7F)")
"""Matches an escape `stored_name` writes, with the character's hex code as its group."""


def stored_name(name: str) -> StoredName:
    """Return a service name or username as the store holds it (decision 17).

    sops cannot address a key containing `[`, and its YAML output loses some keys made of
    control characters (one that starts with a tab and holds a newline becomes `null`). So a
    name holding `[` or an ASCII control character is stored escaped: `%%`, then the name
    with each `%`, `[` and control character written as `%` and two uppercase hex digits. A
    name that starts with `%%` is escaped too, so that it cannot be taken for an escaped one.
    Every other name, `%` and all, is stored exactly as given.

    Args:
        name: The service name or username a caller gave.

    Returns:
        The name as the store holds it.
    """
    if not name.startswith(MARKER) and UNADDRESSABLE_CHARACTER.search(name) is None:
        return name
    return MARKER + CHARACTER_TO_ESCAPE.sub(lambda found: f"%{ord(found.group()):02X}", name)


def given_name(stored: StoredName) -> str:
    """Return the name a caller gave for a service name or username the store holds.

    Undoes `stored_name`: a stored name that starts with `%%` loses it and has its escapes
    decoded; any other stored name is the name itself (decision 17).

    Args:
        stored: The name as the store holds it.

    Returns:
        The name a caller gives to reach the entry.

    Raises:
        ValueError: `stored` starts with `%%` but is not what `stored_name` writes for any
            name, as when a person wrote it by hand; no name a caller gives can reach it.
    """
    if not stored.startswith(MARKER):
        return stored
    name = ESCAPE_SEQUENCE.sub(
        lambda found: chr(int(found.group(1), 16)), stored.removeprefix(MARKER)
    )
    if stored_name(name) != stored:
        raise ValueError(f"the stored name {stored!r} starts with {MARKER!r} but is not escaped")
    return name
