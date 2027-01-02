"""Shared helpers for plaintext remote-connection warnings.

Brief:
  Remote storage backends (cache and stats/query-log) connect without TLS or
  other encryption when their configuration lacks encryption knobs. This
  module provides the shared warning wording and small detection heuristics so
  every backend reports plaintext connections consistently. Local backends
  (file, sqlite, in-memory) never call these helpers.

Inputs:
  - logger: The backend module's logger.
  - label: Human-readable backend description for the warning message.
  - detail: Optional clause naming the missing or insufficient option.

Outputs:
  - warn_plaintext_connection logs one WARNING record.
  - note_plaintext_target applies the plaintext posture for one connection
    target: loopback targets warn, non-loopback targets raise unless an
    explicit allow_insecure acknowledgment is set (then an ERROR is logged).
  - postgres_plaintext_reason / mongo_plaintext_reason return None when the
    connection requests encryption, or a short reason string when it does not.
  - mongo_uri_hosts extracts seed-list host literals from a MongoDB URI.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from typing import Any

from foghorn.utils.ip_networks import is_loopback_host

# URI options that enable TLS in a MongoDB connection string.
_MONGO_TLS_URI_RE = re.compile(r"(?:^|[&?])(?:tls|ssl)=true", re.IGNORECASE)


def warn_plaintext_connection(
    logger: logging.Logger,
    label: str,
    detail: str | None = None,
) -> None:
    """Brief: Log one warning for an unencrypted backend connection.

    Inputs:
      - logger: The backend module's logger (its name identifies the backend).
      - label: Human-readable backend description, e.g. "Redis cache backend".
      - detail: Optional clause naming the missing encryption option.

    Outputs:
      - None; logs a single WARNING record. Secret values are never included.
    """

    suffix = f" ({detail})" if detail else ""
    logger.warning(
        "%s connects without TLS or other encryption%s; enable encryption "
        "for this backend to protect data in flight",
        label,
        suffix,
    )


def _strip_target_port(target_part: str) -> str:
    """Brief: Remove a trailing :port from one target literal.

    Inputs:
      - target_part: One comma-separated target, e.g. "127.0.0.1:6379",
        "[::1]:27017" or a bare "::1".

    Outputs:
      - str: The host literal only. Bracketed IPv6 keeps its bracketed form;
        a bare multi-colon literal (IPv6 without a port) is returned as-is;
        "host:digits" drops the port.
    """
    text = target_part.strip()
    if text.startswith("["):
        end = text.find("]")
        if end != -1:
            return text[1:end]
        return text
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        if port.isdigit():
            return host
    return text


def _target_is_loopback(target: str) -> bool:
    """Brief: Classify a possibly-multi-target plaintext posture literal.

    Inputs:
      - target: Comma-separated seed list or a single host/host:port target.

    Outputs:
      - bool: True only when every listed target is loopback; an empty or
        unparseable target is non-loopback (fail closed).
    """
    parts = [seg.strip() for seg in target.split(",") if seg.strip()]
    if not parts:
        return False
    return all(is_loopback_host(_strip_target_port(part)) for part in parts)


def note_plaintext_target(
    logger: logging.Logger,
    label: str,
    target: str,
    reason: str,
    *,
    allow_insecure: bool = False,
) -> None:
    """Brief: Apply the fail-closed plaintext posture for one backend target.

    Inputs:
      - logger: The backend module's logger (its name identifies the backend).
      - label: Human-readable backend description, e.g. "Redis cache backend".
      - target: Host, host:port, or a comma-separated seed list the
        connection would target. Loopback classification uses
        foghorn.utils.ip_networks.is_loopback_host per target (port stripped);
        a seed list is loopback only when every seed is loopback.
      - reason: Short clause naming the missing or insufficient encryption
        option, for the log/raise message.
      - allow_insecure: Entry-level acknowledgment that plaintext to a
        non-loopback target is deliberate.

    Outputs:
      - None. Loopback targets log a single WARNING (local exposure is a
        weaker concern). Non-loopback targets raise ValueError unless
        allow_insecure is set; when acknowledged, an ERROR is logged because
        data in flight crosses the network unencrypted.

    Raises:
      - ValueError: A non-loopback plaintext target without allow_insecure.
        Startup aborts on this, mirroring the MySQL/Postgres tls-block posture.
    """

    if _target_is_loopback(target):
        warn_plaintext_connection(logger, label, reason)
        return
    if not allow_insecure:
        raise ValueError(
            f"{label} would connect in plaintext to non-loopback {target} "
            f"({reason}); enable encryption for this backend, or set "
            "allow_insecure: true on the entry to acknowledge plaintext"
        )
    logger.error(
        "%s connects in plaintext to non-loopback %s (%s); acknowledged via "
        "allow_insecure — data in flight is unencrypted",
        label,
        target,
        reason,
    )


def postgres_plaintext_reason(connect_kwargs: Mapping[str, Any]) -> str | None:
    """Brief: Decide whether psycopg connect kwargs request encryption.

    Inputs:
      - connect_kwargs: Keyword arguments for the postgres driver connect().

    Outputs:
      - None when TLS/encryption is requested, else a short reason string.

    Notes:
      - Any ssl* option other than sslmode=disable counts as encryption
        (psycopg defaults to sslmode=prefer, which encrypts when the server
        supports it). sslmode=disable, or no ssl options at all, is plaintext.
    """

    ssl_items = {
        str(key).lower(): value
        for key, value in connect_kwargs.items()
        if str(key).lower().startswith("ssl")
    }
    if not ssl_items:
        return "no ssl* connect options configured"
    if (
        len(ssl_items) == 1
        and "sslmode" in ssl_items
        and str(ssl_items["sslmode"]).strip().lower() == "disable"
    ):
        return "connect_kwargs has sslmode=disable"
    return None


def mongo_plaintext_reason(
    uri: str | None,
    connect_kwargs: Mapping[str, Any] | None = None,
) -> str | None:
    """Brief: Decide whether a MongoDB connection requests encryption.

    Inputs:
      - uri: Optional MongoDB connection URI (may be None).
      - connect_kwargs: Optional MongoClient keyword arguments.

    Outputs:
      - None when TLS/encryption is requested, else a short reason string.

    Notes:
      - pymongo enables TLS via any tls*/ssl* option in connect_kwargs or via
        tls=true / ssl=true in the URI; pymongo defaults are unencrypted.
    """

    if connect_kwargs:
        for key in connect_kwargs:
            if str(key).lower().startswith(("tls", "ssl")):
                return None
    if uri and _MONGO_TLS_URI_RE.search(uri):
        return None
    return "no tls/ssl option configured"


def mongo_uri_hosts(uri: object) -> list[str]:
    """Brief: Extract seed-list hosts from a MongoDB connection URI.

    Inputs:
      - uri: MongoDB connection URI (may be None, blank, or scheme-less).

    Outputs:
      - list[str]: Host literals from the authority seed list, in order;
        empty when the URI carries no hosts.

    Notes:
      - Understands ``mongodb://`` / ``mongodb+srv://`` URIs of the form
        ``[user:pass@]host[:port][,host[:port]...][/database][?options]``
        and bare ``host[:port]`` values; bracketed IPv6 literals are
        unbracketed. Loopback classification of the returned hosts is the
        caller's job (see foghorn.utils.ip_networks.is_loopback_host).
    """
    text = str(uri or "").strip()
    if not text:
        return []
    scheme_sep = text.find("://")
    rest = text[scheme_sep + 3 :] if scheme_sep >= 0 else text
    # The authority ends at the first '/' (path); userinfo ends at the last
    # '@' inside the authority (passwords may contain '@' when percent-
    # encoded, but the last '@' before the host list is the delimiter).
    authority = rest.split("/", 1)[0]
    at = authority.rfind("@")
    if at >= 0:
        authority = authority[at + 1 :]
    hosts: list[str] = []
    for seed in authority.split(","):
        seed = seed.strip()
        if not seed:
            continue
        if seed.startswith("["):
            close = seed.find("]")
            host = seed[1:close] if close > 0 else seed[1:]
        else:
            host = seed.split(":", 1)[0]
        host = host.strip()
        if host:
            hosts.append(host)
    return hosts
