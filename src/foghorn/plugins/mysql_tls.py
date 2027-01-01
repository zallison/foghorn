"""Shared TLS configuration helpers for MySQL/MariaDB backends.

Inputs:
  - The nested ``tls`` configuration block used by the MySQL/MariaDB cache
    backend (``foghorn.plugins.cache.backends.mysql_ttl``), the
    MySQL/MariaDB statistics backend (``foghorn.plugins.querylog.mysql_mariadb``),
    and the MySQL/MariaDB secrets backend. Supported keys:
      - ca_file (str): Path to a PEM-encoded CA bundle used to verify the
        server certificate. ``~`` is expanded and the path is resolved to an
        absolute path (mariadb requires absolute paths for all TLS files).
      - cert_file (str): Optional client certificate path (PEM). Must be
        provided together with key_file.
      - key_file (str): Optional client private key path (PEM). Must be
        provided together with cert_file.
      - verify (bool): Verify the server certificate (default: true).
      - verify_identity (bool): Verify the server certificate hostname
        (default: true, following verify; ignored with a warning when verify
        is false).
      - allow_insecure (bool): When true, plaintext (no TLS kwargs) is
        permitted. When false/absent, TLS is required.

Outputs:
  - Parsed TLS mappings with absolute, existence-checked paths and normalized
    flags. A missing ``tls`` block raises (fail closed). File contents are
    validated as PEM at parse time.
  - Driver ``connect`` kwargs translated from a parsed TLS mapping.

Notes:
  - Both supported drivers accept the same keyword names, so one mapping
    covers mariadb (Connector/Python) and mysql-connector-python:
      ca_file   -> ssl_ca
      cert_file -> ssl_cert
      key_file  -> ssl_key
      verify    -> ssl_verify_cert
      verify_identity -> ssl_verify_identity (when true and the driver
        supports it; the mariadb driver has no such keyword, so Foghorn warns
        and skips it instead of failing at connect time)
  - TLS is required by default. Operators must set ``tls.allow_insecure: true``
    to permit plaintext connections.
  - mysql-connector-python requires ssl_cert/ssl_key both or neither; the
    parse step enforces that for both drivers with a clearer error.
  - PEM contents are validated at parse time: ca_file via
    ``ssl.load_verify_locations`` and the cert/key pair via
    ``ssl.load_cert_chain``. Invalid or mismatched material raises ValueError;
    passphrase-encrypted keys fail the same way (drivers cannot prompt).
  - Explicit ``tls`` fields take precedence over ``connect_kwargs``.
  - tls_name is not a supported option: both MySQL drivers verify the connect
    host and cannot override the verification hostname, so setting tls_name
    fails at startup with a clear error. The PostgreSQL backend supports
    tls_name (libpq host/hostaddr split).
"""

from __future__ import annotations

import logging
import os
import ssl
from typing import Any

from foghorn.plugins.db_drivers import mysql_driver_supports_verify_identity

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
        raise ValueError(f"{location}: tls.{field} file {path!r} is not readable: {exc}") from exc

    return path


def _validate_tls_material(tls: dict[str, Any], *, location: str) -> None:
    """Brief: Verify PEM content of the configured TLS files.

    Inputs:
      - tls: Parsed TLS mapping with resolved absolute paths.
      - location: Config location prefix used in error messages.

    Outputs:
      - None.

    Raises:
      - ValueError: When ca_file is not a parseable PEM certificate bundle, or
        when cert_file/key_file do not form a loadable client certificate pair.
        Mismatched keys and passphrase-encrypted keys fail the same way (the
        drivers cannot prompt for a passphrase either).

    Notes:
      - Error messages name the field and path; key material is never included.
    """

    ca_file = tls.get("ca_file")
    if ca_file:
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=str(ca_file))
        except (ssl.SSLError, ValueError, OSError) as exc:
            raise ValueError(
                f"{location}: tls.ca_file file {ca_file!r} is not a valid PEM "
                f"certificate bundle: {exc}"
            ) from exc

    cert_file = tls.get("cert_file")
    key_file = tls.get("key_file")
    if cert_file and key_file:
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(
                certfile=str(cert_file), keyfile=str(key_file)
            )
        except (ssl.SSLError, ValueError, OSError) as exc:
            raise ValueError(
                f"{location}: tls.cert_file/tls.key_file do not form a valid "
                f"PEM client certificate pair: {exc}"
            ) from exc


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
        of cert_file/key_file, names a missing/unreadable file, or names file
        content that is not valid PEM material.

    Notes:
      - TLS is required unless ``allow_insecure: true``. A missing tls block
        always fails closed.
      - ``verify_identity`` defaults to the value of ``verify``: an explicit
        ``verify_identity: true`` together with ``verify: false`` is ignored
        with a warning (neither driver can express hostname checking without
        certificate verification).
      - File contents are validated as PEM (ca_file bundle and client
        cert/key pair) so bad material fails at startup, not at connect time.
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

    if "tls_name" in raw:
        raise ValueError(
            f"{location}: tls.tls_name is not supported by MySQL/MariaDB "
            "backends: both drivers verify the connect host and cannot "
            "override the verification hostname. Remove tls_name, or use the "
            "PostgreSQL backend, which supports tls_name via libpq "
            "host/hostaddr."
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
            f"{location}: tls.verify must be true or false, " f"got {type(verify_raw).__name__}"
        )
    verify_identity_raw = raw.get("verify_identity", None)
    if verify_identity_raw is not None and not isinstance(verify_identity_raw, bool):
        raise ValueError(
            f"{location}: tls.verify_identity must be true or false, "
            f"got {type(verify_identity_raw).__name__}"
        )

    if verify_identity_raw is None:
        # Default: hostname verification follows certificate verification.
        verify_identity = bool(verify_raw)
    else:
        verify_identity = bool(verify_identity_raw)
        if verify_identity and not verify_raw:
            # Hostname checking without certificate verification is not a
            # state mysql-connector-python accepts (check_hostname without
            # verify raises), so the request is ignored with a warning.
            logging.getLogger(__name__).warning(
                "%s: tls.verify_identity is ignored because tls.verify is false",
                location,
            )
            verify_identity = False

    tls: dict[str, Any] = {
        "verify": verify_raw,
        "verify_identity": verify_identity,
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

    _validate_tls_material(tls, location=location)

    if tls.get("ca_file") and bool(tls.get("verify", True)) and not verify_identity:
        logging.getLogger(__name__).warning(
            "%s: tls.ca_file is set but tls.verify_identity is false; "
            "hostname is not verified against the certificate",
            location,
        )

    return tls


def build_tls_connect_kwargs(
    tls: dict[str, Any] | None, *, driver_mod: object | None = None
) -> dict[str, Any]:
    """Brief: Translate a parsed TLS block into driver ``connect`` kwargs.

    Inputs:
      - tls: Parsed TLS mapping from parse_tls_block, or None.
      - driver_mod: Optional selected driver module. When given and the driver
        cannot honor tls.verify_identity (mariadb), the keyword is skipped
        with a warning instead of raising TypeError at connect time.

    Outputs:
      - dict: Driver kwargs (ssl_ca/ssl_cert/ssl_key/ssl_verify_cert and
        ssl_verify_identity when TLS is active). Empty dict when plaintext is
        explicitly allowed via allow_insecure and no TLS material is
        configured.

    Notes:
      - Both supported drivers use these keyword names, except
        ssl_verify_identity: the mariadb (Connector/Python) driver rejects it.
      - ssl_verify_cert is set explicitly because both drivers default it
        to False.
      - Absolute paths satisfy mariadb's requirement for all TLS files.
    """

    if not tls:
        return {}

    has_material = any(tls.get(field) for field in _TLS_PATH_FIELDS)
    if bool(tls.get("allow_insecure")) and not has_material:
        # Explicit plaintext opt-out with no cert/CA material.
        return {}

    kwargs: dict[str, Any] = {
        "ssl_verify_cert": bool(tls.get("verify", True)),
    }
    if bool(tls.get("verify_identity", False)):
        if driver_mod is None or mysql_driver_supports_verify_identity(driver_mod):
            kwargs["ssl_verify_identity"] = True
        else:
            logging.getLogger(__name__).warning(
                "tls.verify_identity is enabled but the %s driver does not "
                "support hostname verification",
                getattr(driver_mod, "__name__", "configured"),
            )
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
    if bool(tls.get("allow_insecure")) and not any(tls.get(field) for field in _TLS_PATH_FIELDS):
        return "TLS disabled (allow_insecure=true)"

    parts: list[str] = []
    if tls.get("ca_file"):
        parts.append("ca_file")
    if tls.get("cert_file"):
        parts.append("cert_file")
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
    """Brief: Log TLS status once a MySQL/MariaDB connection is established.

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
        logger_obj.warning("connected without TLS; allowed because tls.allow_insecure is true")
        return

    logger_obj.warning(
        "connected without TLS; add a tls block for encryption "
        "(ca_file, cert_file, key_file, verify) or set tls.allow_insecure: true"
    )
