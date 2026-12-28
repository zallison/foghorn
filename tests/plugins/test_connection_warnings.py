"""Brief: Unit tests for foghorn.plugins.connection_warnings helpers.

Inputs:
  - None (pure functions plus caplog).

Outputs:
  - None; assertions cover the reason heuristics and warning wording.
"""

from __future__ import annotations

import logging

from foghorn.plugins.connection_warnings import (
    mongo_plaintext_reason,
    postgres_plaintext_reason,
    warn_plaintext_connection,
)


def test_postgres_no_ssl_options_is_plaintext() -> None:
    """Brief: Empty or ssl-free connect kwargs classify as plaintext.

    Inputs:
      - Empty and ssl-free mappings.

    Outputs:
      - None; asserts a reason string is returned.
    """

    assert postgres_plaintext_reason({}) == "no ssl* connect options configured"
    assert postgres_plaintext_reason({"host": "db", "port": 5432}) is not None


def test_postgres_sslmode_disable_is_plaintext() -> None:
    """Brief: sslmode=disable alone is plaintext (case-insensitive).

    Inputs:
      - {'sslmode': 'disable'} and an upper-case spelling.

    Outputs:
      - None; asserts the disable reason string.
    """

    assert postgres_plaintext_reason({"sslmode": "disable"}) == "connect_kwargs has sslmode=disable"
    assert postgres_plaintext_reason({"SSLMode": "DISABLE"}) == "connect_kwargs has sslmode=disable"


def test_postgres_other_ssl_options_are_encrypted() -> None:
    """Brief: Any ssl* option other than disable counts as encryption.

    Inputs:
      - prefer/require modes, ssl_ca, and disable combined with ssl_ca.

    Outputs:
      - None; asserts None (encrypted) for each.
    """

    assert postgres_plaintext_reason({"sslmode": "prefer"}) is None
    assert postgres_plaintext_reason({"sslmode": "require"}) is None
    assert postgres_plaintext_reason({"ssl_ca": "/etc/ca.pem"}) is None
    assert postgres_plaintext_reason({"sslmode": "disable", "ssl_ca": "/etc/ca.pem"}) is None


def test_mongo_no_options_is_plaintext() -> None:
    """Brief: Missing uri and plain mongodb:// uris are plaintext.

    Inputs:
      - None, plain and path-bearing uris.

    Outputs:
      - None; asserts a reason string is returned.
    """

    assert mongo_plaintext_reason(None) is not None
    assert mongo_plaintext_reason("mongodb://localhost:27017") is not None
    assert mongo_plaintext_reason("mongodb://localhost:27017/admin") is not None


def test_mongo_uri_tls_options_are_encrypted() -> None:
    """Brief: tls=true or ssl=true uri options count as encryption.

    Inputs:
      - Query options in various uri spellings, plus a tls=false decoy.

    Outputs:
      - None; asserts None (encrypted) for true options and a reason for
        tls=false.
    """

    assert mongo_plaintext_reason("mongodb://localhost:27017/?tls=true") is None
    assert mongo_plaintext_reason("mongodb+srv://host/?ssl=true") is None
    assert mongo_plaintext_reason("mongodb://localhost/?retryWrites=true&tls=true") is None
    assert mongo_plaintext_reason("mongodb://localhost/?tls=false") is not None


def test_mongo_connect_kwargs_tls_options_are_encrypted() -> None:
    """Brief: tls*/ssl kwargs count as encryption; unrelated kwargs do not.

    Inputs:
      - tls, tlsInsecure, ssl_certfile and an unrelated replicaSet kwarg.

    Outputs:
      - None; asserts None (encrypted) for tls/ssl kwargs and a reason for
        unrelated ones.
    """

    assert mongo_plaintext_reason("mongodb://localhost", {"tls": True}) is None
    assert mongo_plaintext_reason("mongodb://localhost", {"tlsInsecure": False}) is None
    assert mongo_plaintext_reason(None, {"ssl_certfile": "c.pem"}) is None
    assert mongo_plaintext_reason("mongodb://localhost", {"replicaSet": "rs0"}) is not None


def test_warn_plaintext_connection_logs_one_warning(caplog) -> None:
    """Brief: The helper logs one warning carrying label and detail.

    Inputs:
      - A test logger, a backend label and a detail clause.

    Outputs:
      - None; asserts exactly one WARNING record with all three parts.
    """

    logger = logging.getLogger("test.connection_warnings")
    with caplog.at_level(logging.WARNING, logger=logger.name):
        warn_plaintext_connection(logger, "Redis cache backend", "no TLS options configured")
    records = [r for r in caplog.records if r.name == logger.name]
    assert len(records) == 1
    message = records[0].getMessage()
    assert "Redis cache backend" in message
    assert "without TLS" in message
    assert "no TLS options configured" in message
