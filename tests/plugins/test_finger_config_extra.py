"""Brief: Coverage gap tests for the finger example plugin config validators.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib

import pytest
from pydantic import ValidationError


def test_finger_config_validators_reject_bad_values() -> None:
    """Brief: FingerConfig rejects blank domains and unknown policies.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValidationError for both validator failure paths.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.examples.finger")

    with pytest.raises(ValidationError):
        mod.FingerConfig(domain="   ")

    with pytest.raises(ValidationError):
        mod.FingerConfig(domain="example.com", policy="maybe")


def test_finger_is_user_allowed_cached_empty_username() -> None:
    """Brief: _is_user_allowed_cached denies blank usernames.

    Inputs:
      - None.

    Outputs:
      - None; asserts False for an empty username under an allow policy.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.examples.finger")
    assert mod._is_user_allowed_cached("", "allow", (), ()) is False
