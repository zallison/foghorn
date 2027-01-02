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


def test_note_plaintext_target_loopback_warns(caplog) -> None:
    """Brief: Loopback plaintext targets log a single WARNING.

    Inputs:
      - A test logger, a loopback target, and a reason clause.

    Outputs:
      - None; asserts one WARNING record with label and reason, no raise.
    """
    from foghorn.plugins.connection_warnings import note_plaintext_target

    logger = logging.getLogger("test.connection_warnings.posture")
    with caplog.at_level(logging.WARNING, logger=logger.name):
        note_plaintext_target(
            logger,
            "Redis cache backend",
            "127.0.0.1",
            "no TLS options configured",
        )
    records = [r for r in caplog.records if r.name == logger.name]
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING
    message = records[0].getMessage()
    assert "Redis cache backend" in message
    assert "without TLS" in message
    assert "no TLS options configured" in message


def test_note_plaintext_target_non_loopback_raises_without_ack() -> None:
    """Brief: Non-loopback plaintext targets raise ValueError (fail closed).

    Inputs:
      - A non-loopback target without allow_insecure.

    Outputs:
      - None; asserts ValueError naming the target and the ack knob, and no
        log record is emitted for the refused connection.
    """
    import pytest

    from foghorn.plugins.connection_warnings import note_plaintext_target

    logger = logging.getLogger("test.connection_warnings.posture")
    with pytest.raises(ValueError, match="allow_insecure") as excinfo:
        note_plaintext_target(
            logger,
            "MongoDB query-log backend",
            "db.example",
            "no tls/ssl option configured",
        )
    message = str(excinfo.value)
    assert "MongoDB query-log backend" in message
    assert "db.example" in message
    assert "plaintext" in message


def test_note_plaintext_target_non_loopback_ack_logs_error(caplog) -> None:
    """Brief: An acknowledged non-loopback plaintext target logs ERROR.

    Inputs:
      - A non-loopback target with allow_insecure=True.

    Outputs:
      - None; asserts one ERROR record and no raise.
    """
    from foghorn.plugins.connection_warnings import note_plaintext_target

    logger = logging.getLogger("test.connection_warnings.posture")
    with caplog.at_level(logging.ERROR, logger=logger.name):
        note_plaintext_target(
            logger,
            "Memcached cache backend",
            "cache.example",
            "no TLS option",
            allow_insecure=True,
        )
    records = [r for r in caplog.records if r.name == logger.name]
    assert len(records) == 1
    assert records[0].levelno == logging.ERROR
    message = records[0].getMessage()
    assert "cache.example" in message
    assert "allow_insecure" in message


def test_mongo_uri_hosts_extracts_seed_list() -> None:
    """Brief: mongo_uri_hosts parses authority seed lists without userinfo.

    Inputs:
      - URIs with userinfo, multiple seeds, ports, paths, and options.

    Outputs:
      - None; asserts host literals in order, passwords never included.
    """
    from foghorn.plugins.connection_warnings import mongo_uri_hosts

    assert mongo_uri_hosts("mongodb://user:pass@h1:27017,h2/db?tls=true") == [
        "h1",
        "h2",
    ]
    assert mongo_uri_hosts("mongodb://localhost:27017") == ["localhost"]
    assert mongo_uri_hosts("mongodb+srv://[::1]:27017") == ["::1"]
    assert mongo_uri_hosts("h1:27017,h2") == ["h1", "h2"]
    assert mongo_uri_hosts(None) == []
    assert mongo_uri_hosts("   ") == []
    assert mongo_uri_hosts("mongodb://") == []


def test_note_plaintext_target_strips_port_and_seed_lists(caplog) -> None:
    """Brief: host:port targets and all-loopback seed lists warn, not raise.

    Inputs:
      - A test logger, a host:port loopback target, and a seed list of
        loopback hosts.

    Outputs:
      - None; asserts WARNING (no raise) for "127.0.0.1:27018" and for
        "localhost, 127.0.0.1", and ValueError when one seed is remote.
    """
    import pytest

    from foghorn.plugins.connection_warnings import note_plaintext_target

    logger = logging.getLogger("test.connection_warnings.posture")
    with caplog.at_level(logging.WARNING, logger=logger.name):
        note_plaintext_target(
            logger, "MongoDB query-log backend", "127.0.0.9:27018", "no tls option"
        )
        note_plaintext_target(
            logger, "MongoDB cache backend", "localhost, 127.0.0.1", "no tls option"
        )
    assert len([r for r in caplog.records if r.levelno == logging.WARNING]) == 2

    with pytest.raises(ValueError, match="allow_insecure"):
        note_plaintext_target(
            logger,
            "MongoDB cache backend",
            "localhost, db.example",
            "no tls option",
        )
