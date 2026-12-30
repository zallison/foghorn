"""Shared TLS configuration helpers for PostgreSQL backends.

Brief:
  Remote PostgreSQL backends (cache and stats/query-log) connect over the
  network where encryption matters. This module parses the nested ``tls``
  configuration block shared with the MySQL/MariaDB helpers (same option
  keys and fail-closed rules) and translates it into the libpq-style keyword
  arguments accepted by both supported drivers (psycopg and psycopg2).

Inputs:
  - The nested ``tls`` configuration block used by the PostgreSQL cache
    backend (``foghorn.plugins.cache.backends.postgres_ttl``), the
    PostgreSQL statistics backend (``foghorn.plugins.querylog.postgresql``),
    and the PostgreSQL cache plugin (``foghorn.plugins.cache.postgres_cache``).
    Supported keys:
      - ca_file (str): Path to a PEM-encoded CA bundle used to verify the
        server certificate. ``~`` is expanded and the path is resolved to an
        absolute path.
      - cert_file (str): Optional client certificate path (PEM). Must be
        provided together with key_file.
      - key_file (str): Optional client private key path (PEM). Must be
        provided together with cert_file.
      - verify (bool): Verify the server certificate (default: true).
      - verify_identity (bool): Opt-in hostname verification (default: false).
      - allow_insecure (bool): When true, plaintext (no TLS kwargs) is
        permitted. When false/absent, TLS is required.

Outputs:
  - parse_tls_block validates and normalizes the block (absolute paths,
    typed flags), raising ValueError with the config location for mistakes.
  - build_tls_connect_kwargs maps a parsed block to driver connect kwargs:
      ca_file        -> sslrootcert
      cert_file      -> sslcert
      key_file       -> sslkey
      verify         -> sslmode (verify-ca when true, require when false)
      verify_identity -> sslmode=verify-full (when true)
  - describe_tls_state summarizes a block for startup logging (no secrets).
  - log_connection_tls_status logs INFO when TLS is enabled and WARN when
    plaintext is used via allow_insecure.

Notes:
  - TLS is required by default. Operators must set ``tls.allow_insecure: true``
    to permit plaintext connections.
  - Both supported drivers accept these libpq-style keywords in connect();
    sslmode controls verification level, so no separate verify flag is sent.
  - Explicit ``tls`` fields take precedence over ``connect_kwargs``.
  - The option keys and validation rules intentionally mirror
    ``foghorn.plugins.mysql_tls`` so operators configure both families alike;
    the driver mapping differs because PostgreSQL uses sslmode instead of
    boolean verify kwargs.
"""

from __future__ import annotations

import logging
import os
from typing import Any

_TLS_PATH_FIELDS: tuple[str, ...] = ("ca_file", "cert_file", "key_file")
_TLS_OPTION_KEYS: frozenset[str] = frozenset(
    {
        "ca_file",
        "cert_file",
        "key_file",
        "verify",
        "verify_identity",
        "allow_insecure",
    }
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


def parse_tls_block(raw: object, *, location: str) -> dict[str, Any]:
    """Brief: Validate and normalize the nested ``tls`` configuration block.

    Inputs:
      - raw: Raw ``tls`` value from config (required mapping).
      - location: Config location string used in error messages (for example
        "server.cache.config.tls").

    Outputs:
      - dict: Mapping with keys ca_file/cert_file/key_file (absolute paths or
        absent), verify, verify_identity, and allow_insecure.

    Raises:
      - ValueError: When tls is missing, not a mapping, contains unknown keys,
        is empty without allow_insecure, has non-bool flags, provides only one
        of cert_file/key_file, or names a missing/unreadable file.

    Notes:
      - TLS is required unless ``allow_insecure: true``. A missing tls block
        always fails closed.
    """

    if raw is None:
        raise ValueError(
            f"{location}: tls is required; set tls.allow_insecure: true to allow "
            "plaintext connections, or configure ca_file/cert_file/key_file/verify"
        )

    if not isinstance(raw, dict):
        raise ValueError(
            f"{location}: tls must be a mapping with optional keys "
            "ca_file, cert_file, key_file, verify, verify_identity, allow_insecure"
        )

    unknown = sorted(str(key) for key in raw if key not in _TLS_OPTION_KEYS)
    if unknown:
        raise ValueError(
            f"{location}: unknown tls option(s): {', '.join(unknown)}; "
            "allowed keys are ca_file, cert_file, key_file, verify, "
            "verify_identity, allow_insecure"
        )

    allow_insecure_raw = raw.get("allow_insecure", False)
    if not isinstance(allow_insecure_raw, bool):
        raise ValueError(
            f"{location}: tls.allow_insecure must be true or false, "
            f"got {type(allow_insecure_raw).__name__}"
        )

    if not raw:
        raise ValueError(
            f"{location}: tls block is empty; set allow_insecure: true or at "
            "least one of ca_file, cert_file, key_file, verify, verify_identity"
        )

    verify_raw = raw.get("verify", True)
    if not isinstance(verify_raw, bool):
        raise ValueError(
            f"{location}: tls.verify must be true or false, "
            f"got {type(verify_raw).__name__}"
        )
    verify_identity_raw = raw.get("verify_identity", False)
    if not isinstance(verify_identity_raw, bool):
        raise ValueError(
            f"{location}: tls.verify_identity must be true or false, "
            f"got {type(verify_identity_raw).__name__}"
        )

    tls: dict[str, Any] = {
        "verify": verify_raw,
        "verify_identity": verify_identity_raw,
        "allow_insecure": bool(allow_insecure_raw),
    }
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
      - dict: Driver kwargs (sslmode, sslrootcert/sslcert/sslkey when TLS is
        active). Empty dict when plaintext is explicitly allowed via
        allow_insecure and no TLS material is configured.

    Notes:
      - sslmode carries the verification level: verify-ca (verify), verify-full
        (verify + hostname), or require (no verification). Both psycopg and
        psycopg2 accept these libpq-style keywords in connect().
      - sslrootcert/sslcert/sslkey are only set when the matching file is
        configured; without sslrootcert libpq falls back to the system trust
        store.
    """

    if not tls:
        return {}

    has_material = any(tls.get(field) for field in _TLS_PATH_FIELDS)
    if bool(tls.get("allow_insecure")) and not has_material:
        # Explicit plaintext opt-out with no cert/CA material.
        return {}

    if bool(tls.get("verify_identity", False)):
        sslmode = "verify-full"
    elif bool(tls.get("verify", True)):
        sslmode = "verify-ca"
    else:
        sslmode = "require"
    kwargs: dict[str, Any] = {"sslmode": sslmode}

    if tls.get("ca_file") and not bool(tls.get("verify_identity", False)):
        logging.getLogger(__name__).warning(
            "%s: tls.ca_file is set but tls.verify_identity is false; "
            "hostname is not verified against the certificate",
            "postgres_tls",
        )
    if tls.get("ca_file"):
        kwargs["sslrootcert"] = tls["ca_file"]
    if tls.get("cert_file"):
        kwargs["sslcert"] = tls["cert_file"]
    if tls.get("key_file"):
        kwargs["sslkey"] = tls["key_file"]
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
    if bool(tls.get("allow_insecure")) and not any(
        tls.get(field) for field in _TLS_PATH_FIELDS
    ):
        return "TLS disabled (allow_insecure=true)"

    parts: list[str] = []
    if tls.get("ca_file"):
        parts.append(f"CA={tls['ca_file']}")
    if tls.get("cert_file"):
        parts.append(f"client cert={tls['cert_file']}")
    parts.append(f"verify={str(bool(tls.get('verify', True))).lower()}")
    if bool(tls.get("verify_identity")):
        parts.append("verify_identity=true")
    if bool(tls.get("allow_insecure")):
        parts.append("allow_insecure=true")
    return ", ".join(parts)


def log_connection_tls_status(
    logger_obj: logging.Logger,
    tls: dict[str, Any] | None,
) -> None:
    """Brief: Log TLS status once a PostgreSQL connection is established.

    Inputs:
      - logger_obj: Module logger of the calling backend. The logger name
        already identifies the backend, so messages omit a label.
      - tls: Parsed TLS mapping from parse_tls_block, or None.

    Outputs:
      - None; logs INFO when TLS is enabled and WARN when plaintext is used.
        Secret values are never logged.
    """

    kwargs = build_tls_connect_kwargs(tls)
    if kwargs:
        logger_obj.info(
            "connected with TLS enabled (%s)",
            describe_tls_state(tls),
        )
        return

    if tls and bool(tls.get("allow_insecure")):
        logger_obj.warning(
            "connected without TLS; allowed because tls.allow_insecure is true"
        )
        return

    logger_obj.warning(
        "connected without TLS; add a tls block for encryption "
        "(ca_file, cert_file, key_file, verify) or set tls.allow_insecure: true"
    )
