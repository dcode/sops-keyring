import re

import pytest

import sops_keyring
from sops_keyring.errors import ConfigError, SopsKeyringError


def test_version_is_semver() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", sops_keyring.__version__)


def test_errors_share_one_base() -> None:
    with pytest.raises(SopsKeyringError, match="bad setting"):
        raise ConfigError("bad setting")
