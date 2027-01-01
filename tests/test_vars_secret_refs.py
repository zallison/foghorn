"""Brief: Tests for secrets consumer refs in the top-level vars section.

Inputs:
  - None; uses inline secrets backends and validate_config helpers.

Outputs:
  - None; pytest assertions cover resolve-before-expand behavior.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from foghorn.config.config_schema import (
    _contains_secret_ref,
    _looks_like_secret_ref,
    _normalize_variables_for_validation,
    validate_config,
)


def _base_cfg(**overrides: Any) -> dict[str, Any]:
    """Brief: Minimal config skeleton for vars expansion tests.

    Inputs:
      - overrides: Top-level keys merged into the skeleton.

    Outputs:
      - dict config mapping suitable for validate_config/skip schema.
    """

    cfg: dict[str, Any] = {
        "upstreams": {"endpoints": [{"host": "127.0.0.1", "port": 53}]},
        "server": {
            "listen": {
                "udp": {"enabled": True, "host": "127.0.0.1", "port": 5353},
            }
        },
    }
    cfg.update(overrides)
    return cfg


def test_looks_like_secret_ref_accepts_bare_and_wrapper_forms() -> None:
    """Brief: Secret-ref detector accepts bare and wrapper consumer refs.

    Inputs:
      - None.

    Outputs:
      - None; asserts true/false cases for _looks_like_secret_ref.
    """

    assert _looks_like_secret_ref({"id": "json", "key": "mysql-user"})
    assert _looks_like_secret_ref({"backend": "json", "key": "mysql-user"})
    assert _looks_like_secret_ref({"secret": {"id": "json", "key": "mysql-user"}})
    assert _looks_like_secret_ref(
        {"from_secret": {"id": "json", "key": "mysql-user"}, "comment": "x"}
    )
    assert _looks_like_secret_ref({"id": "json", "key": "mysql-stats", "field": "username"})
    assert not _looks_like_secret_ref("plain")
    assert not _looks_like_secret_ref({"host": "db", "port": 3306})
    assert not _looks_like_secret_ref({"id": "only-backend"})
    assert not _looks_like_secret_ref({"key": "only-key"})


def test_contains_secret_ref_walks_nested_trees() -> None:
    """Brief: Nested secret refs inside vars values are detected.

    Inputs:
      - None.

    Outputs:
      - None; asserts recursive detection.
    """

    assert _contains_secret_ref({"id": "json", "key": "k"})
    assert _contains_secret_ref({"nested": {"id": "json", "key": "k"}})
    assert _contains_secret_ref([1, {"id": "json", "key": "k"}])
    assert not _contains_secret_ref({"nested": {"a": 1}})


def test_vars_secret_refs_resolve_via_inline_backend() -> None:
    """Brief: vars secret refs expand into ${VAR} sites before schema checks.

    Inputs:
      - None.

    Outputs:
      - None; asserts MYSQL_USER/PASSWORD become plain strings in logging config.
    """

    cfg = _base_cfg(
        vars={
            "MYSQL_USER": {"id": "local", "key": "db-user"},
            "MYSQL_PASSWORD": {"secret": {"id": "local", "key": "db-pass"}},
            "LOG_LEVEL": "info",
        },
        secrets={
            "backends": [
                {
                    "id": "local",
                    "module": "inline",
                    "config": {
                        "entries": [
                            {"id": "db-user", "type": "token", "token": "foghorn"},
                            {
                                "id": "db-pass",
                                "type": "token",
                                "token": "s3cret-value",
                            },
                        ]
                    },
                }
            ]
        },
        logging={
            "python": {"level": "${LOG_LEVEL}"},
            "backends": [
                {
                    "id": "stats-mysql",
                    "backend": "mysql",
                    "config": {
                        "host": "databases.zaa",
                        "user": "${MYSQL_USER}",
                        "password": "${MYSQL_PASSWORD}",
                        "database": "foghorn_stats",
                    },
                }
            ],
        },
    )

    validate_config(copy.deepcopy(cfg), skip_schema_validation=True, unknown_keys="ignore")
    # validate_config mutates; re-run on original via normalize helper for clarity
    working = copy.deepcopy(cfg)
    _normalize_variables_for_validation(
        working,
        whole_node_injection_allowlist=set(working["vars"].keys()),
    )

    assert "vars" not in working
    backend = working["logging"]["backends"][0]["config"]
    assert backend["user"] == "foghorn"
    assert backend["password"] == "s3cret-value"
    assert working["logging"]["python"]["level"] == "info"


def test_vars_credentials_field_selects_username_and_password() -> None:
    """Brief: field= on a vars secret ref picks credentials attributes.

    Inputs:
      - One type=credentials catalog entry backing MYSQL_USER and MYSQL_PASSWORD.

    Outputs:
      - logging.backends[].config.user/password expand via ${VAR} to the
        selected username/password fields.
    """

    cfg = _base_cfg(
        vars={
            "MYSQL_USER": {
                "id": "local",
                "key": "mysql-stats",
                "field": "username",
            },
            "MYSQL_PASSWORD": {
                "id": "local",
                "key": "mysql-stats",
                "field": "password",
            },
        },
        secrets={
            "backends": [
                {
                    "id": "local",
                    "module": "inline",
                    "config": {
                        "entries": [
                            {
                                "id": "mysql-stats",
                                "type": "credentials",
                                "username": "foghorn",
                                "password": "s3cret-value",
                            }
                        ]
                    },
                }
            ]
        },
        logging={
            "backends": [
                {
                    "id": "stats-mysql",
                    "backend": "mysql",
                    "config": {
                        "user": "${MYSQL_USER}",
                        "password": "${MYSQL_PASSWORD}",
                    },
                }
            ],
        },
    )

    working = copy.deepcopy(cfg)
    _normalize_variables_for_validation(
        working,
        whole_node_injection_allowlist=set(working["vars"].keys()),
    )
    backend = working["logging"]["backends"][0]["config"]
    assert backend["user"] == "foghorn"
    assert backend["password"] == "s3cret-value"


def test_vars_secret_refs_without_secrets_backends_fail() -> None:
    """Brief: Secret refs in vars require a loadable secrets backend.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError when secrets.backends is missing.
    """

    cfg = _base_cfg(
        vars={"TOKEN": {"id": "missing", "key": "x"}},
    )
    with pytest.raises(ValueError, match="secret refs"):
        _normalize_variables_for_validation(
            cfg,
            whole_node_injection_allowlist={"TOKEN"},
        )


def test_vars_secret_refs_unknown_key_fail() -> None:
    """Brief: Unresolvable secret key raises a path-qualified error.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError names vars.TOKEN.
    """

    cfg = _base_cfg(
        vars={"TOKEN": {"id": "local", "key": "no-such-entry"}},
        secrets={
            "backends": [
                {
                    "id": "local",
                    "module": "inline",
                    "config": {
                        "entries": [
                            {"id": "other", "type": "token", "token": "x"},
                        ]
                    },
                }
            ]
        },
    )
    with pytest.raises(ValueError, match="vars.TOKEN"):
        _normalize_variables_for_validation(
            cfg,
            whole_node_injection_allowlist={"TOKEN"},
        )


def test_plain_vars_still_expand_without_secrets() -> None:
    """Brief: Existing plain ${VAR} expansion is unchanged when no secret refs.

    Inputs:
      - None.

    Outputs:
      - None; asserts string interpolation without secrets backends.
    """

    cfg = _base_cfg(
        vars={"DOMAIN": "zaa", "HOST": "dns.${DOMAIN}"},
        server={
            "listen": {
                "udp": {"enabled": True, "host": "127.0.0.1", "port": 5353},
            },
            "resolver": {"search": {"domain": "${DOMAIN}"}},
        },
        logging={"python": {"level": "debug", "file": "/tmp/${HOST}.log"}},
    )
    _normalize_variables_for_validation(
        cfg,
        whole_node_injection_allowlist=set(cfg["vars"].keys()),
    )
    assert cfg["server"]["resolver"]["search"]["domain"] == "zaa"
    assert cfg["logging"]["python"]["file"] == "/tmp/dns.zaa.log"


def test_lowercase_vars_secret_refs_are_not_string_resolved() -> None:
    """Brief: Lowercase vars anchors keep structured secret refs for TLS consumers.

    Inputs:
      - None.

    Outputs:
      - None; asserts ALL_CAPS refs become strings while lowercase tls_cert stays a mapping.
    """

    cfg = _base_cfg(
        vars={
            "ADMIN_PASSWORD": {"id": "local", "key": "admin-password"},
            "tls_cert": {"id": "local", "key": "admin-password"},
        },
        secrets={
            "backends": [
                {
                    "id": "local",
                    "module": "inline",
                    "config": {
                        "entries": [
                            {
                                "id": "admin-password",
                                "type": "token",
                                "token": "hunter2",
                            },
                        ]
                    },
                }
            ]
        },
        server={
            "listen": {
                "udp": {"enabled": True, "host": "*********", "port": 5353},
            },
            "http": {
                "auth": {
                    "mode": "basic",
                    "username": "admin",
                    "password": "${ADMIN_PASSWORD}",
                },
                "cert_secret": "$tls_cert",
            },
        },
    )
    working = copy.deepcopy(cfg)
    _normalize_variables_for_validation(
        working,
        whole_node_injection_allowlist=set(working["vars"].keys()),
    )
    assert working["server"]["http"]["auth"]["password"] == "hunter2"
    # Lowercase tls_cert is not string-resolved; whole-node injection keeps the ref mapping.
    assert working["server"]["http"]["cert_secret"] == {
        "id": "local",
        "key": "admin-password",
    }
