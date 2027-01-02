"""MySQL/MariaDB TLS configuration helpers.

Brief:
  Thin family adapter over the standard client TLS block parser
  (``foghorn.plugins.client_tls``), shared with the PostgreSQL and UniFi
  backends. Parsing, validation, secrets-ref expansion and combined-PEM
  completion live in the shared module; this module keeps the
  MySQL/MariaDB specifics: the fail-closed policy, the tls_name rejection,
  and the driver ``connect`` keyword translation for mariadb
  (Connector/Python) and mysql-connector-python.

Inputs:
  - The nested ``tls`` configuration block used by the MySQL/MariaDB cache
    backend (``foghorn.plugins.cache.backends.mysql_ttl``), the
    MySQL/MariaDB statistics backend (``foghorn.plugins.querylog.mysql_mariadb``),
    and the MySQL/MariaDB secrets backend. Supported keys:
      - ca_file / cert_file / key_file (str): PEM file paths. ``~`` is
        expanded and paths are resolved to absolute (mariadb requires
        absolute paths for all TLS files). cert_file may be a single
        combined PEM (certificate + private key), completing key_file.
      - ca_secret / cert_secret / key_secret: secrets refs {id|backend, key}
        expanded through the active secrets router. Exception: the secrets
        backend's own tls block is parsed while the router is still loading,
        so refs there fail closed — use direct paths for that block.
      - verify (bool): Verify the server certificate (default: true).
      - verify_identity (bool): Verify the server certificate hostname
        (default: true, following verify; ignored with a warning when verify
        is false).
      - allow_insecure (bool): When true, plaintext (no TLS kwargs) is
        permitted. When false/absent, TLS is required.

Outputs:
  - parse_tls_block: normalized mapping with absolute, existence-checked
    paths, typed flags and a completed cert/key pair, or ValueError naming
    the config location. File contents are validated as PEM at parse time.
  - build_tls_connect_kwargs: driver ``connect`` kwargs translated from a
    parsed mapping.
  - describe_tls_state / log_connection_tls_status: startup logging helpers.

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
    parse step enforces that for both drivers with a clearer error (a
    combined PEM cert_file satisfies both sides).
  - Explicit ``tls`` fields take precedence over ``connect_kwargs``.
  - tls_name is not a supported option: both MySQL drivers verify the connect
    host and cannot override the verification hostname, so setting tls_name
    fails at startup with a clear error — checked before the unknown-key
    check, so an explicit ``tls_name:`` (YAML null) is rejected too. The
    PostgreSQL backend supports tls_name (libpq host/hostaddr split).
"""

from __future__ import annotations

import logging
from typing import Any

from foghorn.plugins.client_tls import (
    CA_WARN_HOSTNAME,
    IDENTITY_ONE_WAY,
    TLS_PATH_FIELDS,
    ClientTlsPolicy,
    parse_client_tls_block,
)
from foghorn.plugins.client_tls import describe_tls_state as _describe_tls_state
from foghorn.plugins.client_tls import log_connection_tls_status as _log_connection_tls_status
from foghorn.plugins.db_drivers import mysql_driver_supports_verify_identity

logger = logging.getLogger(__name__)

# MySQL/MariaDB family policy: allow_insecure accepted, tls_name rejected
# (pre-checked in parse_tls_block below), block required, no empty block,
# one-way identity conflicts, ca_file hostname advisory.
_POLICY = ClientTlsPolicy(
    allow_insecure=True,
    allow_tls_name=False,
    require_block=True,
    allow_empty_block=False,
    identity_mode=IDENTITY_ONE_WAY,
    ca_warning=CA_WARN_HOSTNAME,
    logger=logger,
)

_TLS_NAME_UNSUPPORTED = (
    "tls.tls_name is not supported by MySQL/MariaDB backends: both drivers "
    "verify the connect host and cannot override the verification hostname. "
    "Remove tls_name, or use the PostgreSQL backend, which supports tls_name "
    "via libpq host/hostaddr."
)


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
        of cert_file/key_file (unless a combined PEM completes the pair),
        names a missing/unreadable file, has secrets refs that do not resolve,
        or names file content that is not valid PEM material.

    Notes:
      - TLS is required unless ``allow_insecure: true``. A missing tls block
        always fails closed.
      - ``tls_name`` is rejected here with the family-specific unsupported
        message before the shared parser's unknown-key check.
      - Delegates parsing/validation to ``foghorn.plugins.client_tls`` with
        the MySQL/MariaDB family policy; see that module for the shared rules
        (secrets refs, combined PEM, PEM content validation).
    """

    if isinstance(raw, dict) and "tls_name" in raw:
        raise ValueError(f"{location}: {_TLS_NAME_UNSUPPORTED}")
    return parse_client_tls_block(raw, location=location, policy=_POLICY)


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
      - A combined PEM cert pair passes the same path as ssl_cert and ssl_key;
        both drivers accept that form.
    """

    if not tls:
        return {}

    has_material = any(tls.get(field) for field in TLS_PATH_FIELDS)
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
            logger.warning(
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
    """Brief: Summarize a parsed MySQL/MariaDB TLS block for startup logging.

    Inputs:
      - tls: Parsed TLS mapping from parse_tls_block, or None.

    Outputs:
      - str: Human-readable summary naming CA, client cert, and verify state.
        Never includes secret values.
    """

    return _describe_tls_state(tls)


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

    _log_connection_tls_status(logger_obj, tls)
