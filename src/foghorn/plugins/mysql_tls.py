"""Shared TLS configuration helpers for MySQL/MariaDB backends.

Inputs:
  - The nested ``tls`` configuration block used by the MySQL/MariaDB cache
    backend (``foghorn.plugins.cache.backends.mysql_ttl``) and the
    MySQL/MariaDB statistics backend (``foghorn.plugins.querylog.mysql_mariadb``).
    Supported keys:
      - ca_file (str): Path to a PEM-encoded CA bundle used to verify the
        server certificate. ``~`` is expanded and the path is resolved to an
        absolute path (mariadb requires absolute paths for all TLS files).
      - cert_file (str): Optional client certificate path (PEM). Must be
        provided together with key_file.
      - key_file (str): Optional client private key path (PEM). Must be
        provided together with cert_file.
      - verify (bool): Verify the server certificate (default: true, matching
        the upstream ``tls`` convention; both drivers default to not
        verifying, so the flag is passed explicitly).

Outputs:
  - Parsed TLS mappings with absolute, existence-checked paths and a
    normalized ``verify`` flag, or None when no ``tls`` block is configured.
  - Driver ``connect`` kwargs translated from a parsed TLS mapping.

Notes:
  - Both supported drivers accept the same keyword names, so one mapping
    covers mariadb (Connector/Python) and mysql-connector-python:
      ca_file   -> ssl_ca
      cert_file -> ssl_cert
      key_file  -> ssl_key
      verify    -> ssl_verify_cert
  - mysql-connector-python's ``ssl_verify_identity`` is deliberately never
    set: hostname verification against self-signed local certificates would
    break working setups. It can still be passed via ``connect_kwargs``.
  - mysql-connector-python requires ssl_cert/ssl_key both or neither; the
    parse step enforces that for both drivers with a clearer error.
  - No ``tls`` block means no TLS kwargs are passed and the driver default
    behavior is preserved exactly.
  - Explicit ``tls`` fields take precedence over ``connect_kwargs``.
"""

from __future__ import annotations

import logging
import os
from typing import Any

_TLS_PATH_FIELDS: tuple[str, ...] = ("ca_file", "cert_file", "key_file")
_TLS_OPTION_KEYS: frozenset[str] = frozenset(
    {"ca_file", "cert_file", "key_file", "verify"}
)


def _resolve_tls_path(raw: object, *, field: str, location: str) -> str:
    """Brief: Validate and absolutize one TLS file path from the config block.

    Inputs:
      - raw: Candidate value for ca_file/cert_file/key_file.
      - field: Config field name used in error messages.
      - location: Config location prefix used in error messages.

    Outputs:
      - str: Absolute path with ``~`` expanded and existence checked.

    Raises:
      - ValueError: When the value is not a non-empty string or the file is
        missing, not a regular file, or not readable.
    """

    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(
            f"{location}: tls.{field} must be a non-empty file path string, "
            f"got {type(raw).__name__}"
        )

    path = os.path.abspath(os.path.expanduser(raw.strip()))
    if not os.path.exists(path):
        raise ValueError(f"{location}: tls.{field} file {path!r} does not exist")
    if not os.path.isfile(path):
        raise ValueError(f"{location}: tls.{field} file {path!r} is not a regular file")
    try:
        with open(path, "rb"):
            pass
    except OSError as exc:
        raise ValueError(
            f"{location}: tls.{field} file {path!r} is not readable: {exc}"
        ) from exc

    return path


def parse_tls_block(raw: object, *, location: str) -> dict[str, Any] | None:
    """Brief: Validate and normalize the nested ``tls`` configuration block.

    Inputs:
      - raw: Raw ``tls`` value from config (mapping, or None when absent).
      - location: Config location string used in error messages (for example
        "server.cache.config.tls").

    Outputs:
      - dict | None: Mapping with keys ca_file/cert_file/key_file (absolute
        paths or absent) and verify (bool), or None when raw is None.

    Raises:
      - ValueError: When the block is not a mapping, contains unknown keys,
        is empty, has a non-boolean verify, provides only one of cert_file/
        key_file, or names a missing/unreadable file.
    """

    if raw is None:
        return None

    if not isinstance(raw, dict):
        raise ValueError(
            f"{location}: tls must be a mapping with optional keys "
            "ca_file, cert_file, key_file, verify"
        )

    unknown = sorted(str(key) for key in raw if key not in _TLS_OPTION_KEYS)
    if unknown:
        raise ValueError(
            f"{location}: unknown tls option(s): {', '.join(unknown)}; "
            "allowed keys are ca_file, cert_file, key_file, verify"
        )

    if not raw:
        raise ValueError(
            f"{location}: tls block is empty; set at least one of ca_file, "
            "cert_file, key_file, or verify (or remove the tls block)"
        )

    verify_raw = raw.get("verify", True)
    if not isinstance(verify_raw, bool):
        raise ValueError(
            f"{location}: tls.verify must be true or false, "
            f"got {type(verify_raw).__name__}"
        )

    tls: dict[str, Any] = {"verify": verify_raw}
    for field in _TLS_PATH_FIELDS:
        value = raw.get(field)
        if value is None:
            continue
        tls[field] = _resolve_tls_path(value, field=field, location=location)

    if bool(tls.get("cert_file")) != bool(tls.get("key_file")):
        raise ValueError(
            f"{location}: tls.cert_file and tls.key_file must be set together "
            "(client certificate authentication requires both certificate and key)"
        )

    return tls


def build_tls_connect_kwargs(tls: dict[str, Any] | None) -> dict[str, Any]:
    """Brief: Translate a parsed TLS block into driver ``connect`` kwargs.

    Inputs:
      - tls: Parsed TLS mapping from parse_tls_block, or None.

    Outputs:
      - dict: Driver kwargs (ssl_ca/ssl_cert/ssl_key when configured and
        ssl_verify_cert always when a TLS block is present). Empty dict when
        tls is None so no-tls behavior is unchanged.

    Notes:
      - Both supported drivers use these keyword names; absolute paths
        satisfy mariadb's requirement for all TLS files.
      - ssl_verify_cert is set explicitly because both drivers default it
        to False. ssl_verify_identity (mysql-connector-python only) is never
        set here.
    """

    if not tls:
        return {}

    kwargs: dict[str, Any] = {
        "ssl_verify_cert": bool(tls.get("verify", True)),
    }
    if tls.get("ca_file"):
        kwargs["ssl_ca"] = tls["ca_file"]
    if tls.get("cert_file"):
        kwargs["ssl_cert"] = tls["cert_file"]
    if tls.get("key_file"):
        kwargs["ssl_key"] = tls["key_file"]
    return kwargs


def describe_tls_state(tls: dict[str, Any] | None) -> str:
    """Brief: Summarize a parsed TLS block for startup logging.

    Inputs:
      - tls: Parsed TLS mapping from parse_tls_block, or None.

    Outputs:
      - str: Human-readable summary naming CA, client cert, and verify state.
        Never includes secret values.
    """

    if not tls:
        return "TLS disabled"

    parts: list[str] = []
    if tls.get("ca_file"):
        parts.append(f"CA={tls['ca_file']}")
    if tls.get("cert_file"):
        parts.append(f"client cert={tls['cert_file']}")
    parts.append(f"verify={str(bool(tls.get('verify', True))).lower()}")
    return ", ".join(parts)


def log_connection_tls_status(
    logger_obj: logging.Logger,
    backend_label: str,
    tls: dict[str, Any] | None,
) -> None:
    """Brief: Log TLS status once a MySQL/MariaDB connection is established.

    Inputs:
      - logger_obj: Module logger of the calling backend.
      - backend_label: Human-readable backend label for the message.
      - tls: Parsed TLS mapping from parse_tls_block, or None.

    Outputs:
      - None; logs INFO when TLS is enabled and WARN when it is not.
        Secret values are never logged.
    """

    if tls:
        logger_obj.info(
            "%s connected with TLS enabled (%s)",
            backend_label,
            describe_tls_state(tls),
        )
        return

    logger_obj.warning(
        "%s connected without TLS; add a tls block (ca_file, cert_file, "
        "key_file, verify) to encrypt connections",
        backend_label,
    )
