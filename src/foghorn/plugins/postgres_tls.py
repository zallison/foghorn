"""PostgreSQL TLS configuration helpers.

Brief:
  Thin family adapter over the standard client TLS block parser
  (``foghorn.plugins.client_tls``), shared with the MySQL/MariaDB and UniFi
  backends. Parsing, validation, secrets-ref expansion and combined-PEM
  completion live in the shared module; this module keeps the PostgreSQL
  specifics: the libpq-style keyword translation (psycopg and psycopg2) and
  the tls_name host/hostaddr split.

Inputs:
  - The nested ``tls`` configuration block used by the PostgreSQL cache
    backend (``foghorn.plugins.cache.backends.postgres_ttl``), the
    PostgreSQL statistics backend (``foghorn.plugins.querylog.postgresql``),
    and the PostgreSQL cache plugin (``foghorn.plugins.cache.postgres_cache``).
    Supported keys:
      - ca_file / cert_file / key_file (str): PEM file paths. ``~`` is
        expanded and paths are resolved to absolute. cert_file may be a
        single combined PEM (certificate + private key), completing key_file.
      - ca_secret / cert_secret / key_secret: secrets refs {id|backend, key}
        expanded through the active secrets router.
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
  - parse_tls_block: normalized mapping (absolute paths, typed flags, PEM
    content validated), raising ValueError with the config location for
    mistakes.
  - build_tls_connect_kwargs: driver connect kwargs:
      ca_file        -> sslrootcert
      cert_file      -> sslcert
      key_file       -> sslkey
      verify         -> sslmode (verify-ca when true, require when false)
      verify_identity -> sslmode=verify-full (when true)
      tls_name       -> host, with hostaddr=connect host resolved to an IP
                        (when verify_identity is true and a connect host is
                        supplied)
  - describe_tls_state / log_connection_tls_status: startup logging helpers.

Notes:
  - TLS is required by default. Operators must set ``tls.allow_insecure: true``
    to permit plaintext connections.
  - Both supported drivers accept these libpq-style keywords in connect();
    sslmode controls verification level, so no separate verify flag is sent.
  - tls_name uses libpq's host/hostaddr split: host carries the hostname to
    verify (and the SNI name), hostaddr pins the TCP destination to the
    connect host resolved to an IP literal — libpq rejects hostnames in
    hostaddr, so the connect host is resolved when the split is applied.
  - Explicit ``tls`` fields take precedence over ``connect_kwargs``.
"""

from __future__ import annotations

import logging
import socket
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

logger = logging.getLogger(__name__)

# PostgreSQL family policy: allow_insecure and tls_name accepted, block
# required, no empty block, one-way identity conflicts, ca_file hostname
# advisory.
_POLICY = ClientTlsPolicy(
    allow_insecure=True,
    allow_tls_name=True,
    require_block=True,
    allow_empty_block=False,
    identity_mode=IDENTITY_ONE_WAY,
    ca_warning=CA_WARN_HOSTNAME,
    logger=logger,
)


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
        of cert_file/key_file (unless a combined PEM completes the pair),
        names a missing/unreadable file, has secrets refs that do not resolve,
        or names file content that is not valid PEM material.

    Notes:
      - TLS is required unless ``allow_insecure: true``. A missing tls block
        always fails closed.
      - ``verify_identity`` defaults to the value of ``verify``: an explicit
        ``verify_identity: true`` together with ``verify: false`` is ignored
        with a warning (libpq sslmode cannot express hostname checking
        without certificate verification).
      - Delegates parsing/validation to ``foghorn.plugins.client_tls`` with
        the PostgreSQL family policy; see that module for the shared rules
        (secrets refs, combined PEM, PEM content validation).
    """

    return parse_client_tls_block(raw, location=location, policy=_POLICY)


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
      - A combined PEM cert pair passes the same path as sslcert and sslkey;
        libpq accepts that form.
    """

    if not tls:
        return {}

    has_material = any(tls.get(field) for field in TLS_PATH_FIELDS)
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
    """Brief: Summarize a parsed PostgreSQL TLS block for startup logging.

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
    """Brief: Log TLS status once a PostgreSQL connection is established.

    Inputs:
      - logger_obj: Module logger of the calling backend. The logger name
        already identifies the backend, so messages omit a label.
      - tls: Parsed TLS mapping from parse_tls_block, or None.

    Outputs:
      - None; logs INFO when TLS is enabled and WARN when plaintext is used.
        Secret values are never logged.
    """

    _log_connection_tls_status(logger_obj, tls)
