"""Regression tests for audit A6: SECRET_FIELD_KEYS coverage of real
backend/plugin secret names (keycloak client_secret, unifi api_key,
passphrase / auth_token / cookie_secret).

SECRET_FIELD_KEYS is the single source of truth for opaque-meta stripping and
display redaction; these names must be in it and stripped from opaque meta.
"""

from __future__ import annotations

from foghorn.plugins.secrets.base import (
    SECRET_FIELD_KEYS,
    entry_keys_for_log,
    nonsecret_entry_meta,
)

AUDIT_NAMES = (
    "client_secret",
    "api_key",
    "passphrase",
    "auth_token",
    "cookie_secret",
)


def test_audit_secret_names_are_in_secret_field_keys() -> None:
    """Brief: Every audited secret-bearing name is enumerated.

    Inputs:
      - None.

    Outputs:
      - None; asserts membership in SECRET_FIELD_KEYS.
    """
    for name in AUDIT_NAMES:
        assert name in SECRET_FIELD_KEYS


def test_nonsecret_entry_meta_strips_audit_names() -> None:
    """Brief: Opaque meta drops the audited secret fields and keeps benign ones.

    Inputs:
      - None.

    Outputs:
      - None; asserts stripped keys absent, benign keys present, and no secret
        values leak into the meta mapping.
    """
    entry = {
        "id": "unifi-1",
        "type": "token",
        "api_key": "s3cret-api",
        "client_secret": "s3cret-client",
        "passphrase": "s3cret-pass",
        "auth_token": "s3cret-auth",
        "cookie_secret": "s3cret-cookie",
        "note": "benign",
    }
    meta = nonsecret_entry_meta(entry)
    for name in AUDIT_NAMES:
        assert name not in meta
    assert meta.get("note") == "benign"
    joined = " ".join(str(v) for v in meta.values())
    for name in AUDIT_NAMES:
        assert "s3cret" not in joined


def test_entry_keys_for_log_lists_names_only() -> None:
    """Brief: Bad-entry logging exposes key names, never values.

    Inputs:
      - None.

    Outputs:
      - None; asserts only key names are returned.
    """
    entry = {"client_secret": "s3cret", "api_key": "s3cret2", "comment": "x"}
    keys = entry_keys_for_log(entry)
    assert keys == sorted(entry)
    assert "s3cret" not in " ".join(keys)
