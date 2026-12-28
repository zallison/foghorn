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
  - postgres_plaintext_reason / mongo_plaintext_reason return None when the
    connection requests encryption, or a short reason string when it does not.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from typing import Any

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
