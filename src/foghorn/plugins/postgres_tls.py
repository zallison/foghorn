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
      - verify_identity (bool): Verify the server certificate hostname
        (default: true, following verify; ignored with a warning when verify
        is false).
      - tls_name (str): Optional hostname to verify the server certificate
        against (and send as SNI) instead of the connect host. Honored only
        when verify_identity is true; libpq verifies against tls_name while
        hostaddr pins the TCP destination to the connect host resolved to an
        IP literal.
      - allow_insecure (bool): When true, plaintext (no TLS kwargs) is
        permitted. When false/absent, TLS is required.

Outputs:
  - parse_tls_block validates and normalizes the block (absolute paths,
    typed flags, PEM content), raising ValueError with the config location
    for mistakes.
  - build_tls_connect_kwargs maps a parsed block to driver connect kwargs:
      ca_file        -> sslrootcert
      cert_file      -> sslcert
      key_file       -> sslkey
      verify         -> sslmode (verify-ca when true, require when false)
      verify_identity -> sslmode=verify-full (when true)
      tls_name       -> host, with hostaddr=connect host resolved to an IP
                        (when verify_identity is true and a connect host is
                        supplied)
  - describe_tls_state summarizes a block for startup logging (no secrets).
  - log_connection_tls_status logs INFO when TLS is enabled and WARN when
    plaintext is used via allow_insecure.

Notes:
  - TLS is required by default. Operators must set ``tls.allow_insecure: true``
    to permit plaintext connections.
  - Both supported drivers accept these libpq-style keywords in connect();
    sslmode controls verification level, so no separate verify flag is sent.
  - PEM contents are validated at parse time: ca_file via
    ``ssl.load_verify_locations`` and the cert/key pair via
    ``ssl.load_cert_chain``. Invalid or mismatched material raises ValueError;
    passphrase-encrypted keys fail the same way (drivers cannot prompt).
  - tls_name uses libpq's host/hostaddr split: host carries the hostname to
    verify (and the SNI name), hostaddr pins the TCP destination to the
    connect host resolved to an IP literal — libpq rejects hostnames in
    hostaddr, so the connect host is resolved when the split is applied.
  - Explicit ``tls`` fields take precedence over ``connect_kwargs``.
  - The option keys and validation rules intentionally mirror
    ``foghorn.plugins.mysql_tls`` so operators configure both families alike;
    the driver mapping differs because PostgreSQL uses sslmode instead of
    boolean verify kwargs.
"""

from __future__ import annotations

import logging
import os
import socket
import ssl
from typing import Any

_TLS_PATH_FIELDS: tuple[str, ...] = ("ca_file", "cert_file", "key_file")
_TLS_OPTION_KEYS: frozenset[str] = frozenset(
    {
        "ca_file",
        "cert_file",
        "key_file",
        "verify",
        "verify_identity",
        "tls_name",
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
        absent), verify, verify_identity, tls_name (when set), and
        allow_insecure.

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
        with a warning (libpq sslmode cannot express hostname checking
        without certificate verification).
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
            "ca_file, cert_file, key_file, verify, verify_identity, tls_name, "
            "allow_insecure"
        )

    unknown = sorted(str(key) for key in raw if key not in _TLS_OPTION_KEYS)
    if unknown:
        raise ValueError(
            f"{location}: unknown tls option(s): {', '.join(unknown)}; "
            "allowed keys are ca_file, cert_file, key_file, verify, "
            "verify_identity, tls_name, allow_insecure"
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
            # libpq sslmode cannot express hostname checking without
            # certificate verification (verify-full verifies the CA), so the
            # request is ignored with a warning.
            logging.getLogger(__name__).warning(
                "%s: tls.verify_identity is ignored because tls.verify is false",
                location,
            )
            verify_identity = False

    tls_name_raw = raw.get("tls_name")
    tls_name: str | None = None
    if tls_name_raw is not None:
        if not isinstance(tls_name_raw, str):
            raise ValueError(
                f"{location}: tls.tls_name must be a hostname string, got "
                f"{type(tls_name_raw).__name__}"
            )
        tls_name = tls_name_raw.strip()
        if not tls_name:
            raise ValueError(f"{location}: tls.tls_name must be a non-empty hostname")

    tls: dict[str, Any] = {
        "verify": verify_raw,
        "verify_identity": verify_identity,
        "allow_insecure": bool(allow_insecure_raw),
    }
    if tls_name is not None:
        tls["tls_name"] = tls_name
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

    if tls_name is not None and not verify_identity:
        logging.getLogger(__name__).warning(
            "%s: tls.tls_name is set but hostname verification is disabled "
            "(tls.verify_identity is false); tls_name has no effect",
            location,
        )

    return tls


def _resolve_connect_host_addr(host: str) -> str:
    """Brief: Resolve a connect host to an IP literal for libpq hostaddr.

    Inputs:
      - host: The configured connection host (hostname or IP literal).

    Outputs:
      - str: A numeric IP address suitable for libpq hostaddr.

    Raises:
      - ValueError: When the host does not resolve to any address.

    Notes:
      - libpq's hostaddr only accepts IP literals, so a hostname connect
        target must be resolved before it can pin the TCP destination while
        tls_name supplies the verified hostname. The first resolved address
        is used.
    """

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(
            f"tls.tls_name requires the connect host {host!r} to resolve to "
            f"an IP address for libpq hostaddr: {exc}"
        ) from exc
    if not infos:
        raise ValueError(
            f"tls.tls_name requires the connect host {host!r} to resolve to "
            "an IP address for libpq hostaddr; it resolved to no addresses"
        )
    # sockaddr's host component is textual for the inet families getaddrinfo
    # returns; str() keeps the return type honest for mypy's sockaddr union.
    return str(infos[0][4][0])


def build_tls_connect_kwargs(
    tls: dict[str, Any] | None, *, connect_host: str | None = None
) -> dict[str, Any]:
    """Brief: Translate a parsed TLS block into driver ``connect`` kwargs.

    Inputs:
      - tls: Parsed TLS mapping from parse_tls_block, or None.
      - connect_host: Optional configured connection host. When tls_name is
        set and hostname verification is active, libpq verifies against
        tls_name while hostaddr pins the TCP destination to connect_host
        (resolved to an IP literal).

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
      - When tls_name is set and verify_identity is active, host is set to
        tls_name and hostaddr to the connect host resolved to an IP, so libpq
        dials the configured server but verifies the certificate against
        tls_name.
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

    if tls.get("ca_file"):
        kwargs["sslrootcert"] = tls["ca_file"]
    if tls.get("cert_file"):
        kwargs["sslcert"] = tls["cert_file"]
    if tls.get("key_file"):
        kwargs["sslkey"] = tls["key_file"]

    tls_name = tls.get("tls_name")
    if tls_name and bool(tls.get("verify_identity", False)) and connect_host:
        # Verify the certificate against tls_name (sent as the SNI name) while
        # hostaddr pins the TCP destination to the configured connect host.
        kwargs["host"] = tls_name
        kwargs["hostaddr"] = _resolve_connect_host_addr(connect_host)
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
    if tls.get("tls_name"):
        parts.append(f"tls_name={tls['tls_name']}")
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
        logger_obj.warning("connected without TLS; allowed because tls.allow_insecure is true")
        return

    logger_obj.warning(
        "connected without TLS; add a tls block for encryption "
        "(ca_file, cert_file, key_file, verify) or set tls.allow_insecure: true"
    )
