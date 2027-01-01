"""Brief: Unit tests for the shared SQL reconnect helpers.

Inputs:
  - None.

Outputs:
  - None (pytest assertions).

Notes:
  - Covers the detection predicates (MySQL errno, PostgreSQL SQLSTATE,
    SQLite lock), the rate-limited OutageWarner, and the bounded
    reconnect_connection loop with an injected sleep so no test delays.
"""

from __future__ import annotations

from typing import Any, List

from foghorn.plugins.sql_reconnect import (
    OutageWarner,
    is_connection_lost_error,
    is_mysql_connection_lost,
    is_mysql_packet_too_large,
    is_postgres_connection_lost,
    is_transient_sqlite_lock_error,
    reconnect_connection,
)


class _ErrnoError(Exception):
    """Brief: Driver exception carrying an integer errno."""

    def __init__(self, errno: int, msg: str = "driver error") -> None:
        super().__init__(msg)
        self.errno = errno


class _SqlstateError(Exception):
    """Brief: Driver exception carrying a SQLSTATE string."""

    def __init__(self, sqlstate: str, msg: str = "driver error") -> None:
        super().__init__(msg)
        self.sqlstate = sqlstate


class _NamedError(Exception):
    """Brief: Driver exception whose class name matches a fallback name."""


_NamedError.__name__ = "InterfaceError"


# ---------------------------------------------------------------------------
# is_connection_lost_error (generic)
# ---------------------------------------------------------------------------


def test_connection_lost_matches_errno() -> None:
    assert is_connection_lost_error(_ErrnoError(2006), errnos={2006}) is True
    assert is_connection_lost_error(_ErrnoError(1062), errnos={2006}) is False


def test_connection_lost_matches_message_fragment() -> None:
    exc = Exception("MySQL server has gone away")
    assert is_connection_lost_error(exc, messages={"server has gone away"}) is True
    assert (
        is_connection_lost_error(Exception("dup key"), messages={"server has gone away"}) is False
    )


def test_connection_lost_matches_error_name_last() -> None:
    exc = _NamedError("boom")
    assert is_connection_lost_error(exc, error_names={"InterfaceError"}) is True
    assert is_connection_lost_error(Exception("boom"), error_names={"InterfaceError"}) is False


def test_connection_lost_errno_checked_before_message() -> None:
    # errno matches even when the message does not.
    exc = _ErrnoError(2006, "opaque")
    assert is_connection_lost_error(exc, errnos={2006}, messages={"server has gone away"}) is True


# ---------------------------------------------------------------------------
# MySQL predicates
# ---------------------------------------------------------------------------


def test_mysql_connection_lost_errnos() -> None:
    for errno in (2002, 2003, 2006, 2013):
        assert is_mysql_connection_lost(_ErrnoError(errno)) is True
    assert is_mysql_connection_lost(_ErrnoError(1062)) is False


def test_mysql_connection_lost_message() -> None:
    assert is_mysql_connection_lost(Exception("Lost connection to MySQL server")) is True
    assert is_mysql_connection_lost(Exception("Broken pipe")) is True


def test_mysql_packet_too_large() -> None:
    assert is_mysql_packet_too_large(_ErrnoError(1153)) is True
    assert (
        is_mysql_packet_too_large(Exception("Got a packet bigger than max_allowed_packet")) is True
    )
    assert is_mysql_packet_too_large(_ErrnoError(2006)) is False


# ---------------------------------------------------------------------------
# PostgreSQL predicates
# ---------------------------------------------------------------------------


def test_postgres_connection_lost_sqlstate() -> None:
    for state in ("08001", "08003", "08S01", "57P01", "57P02", "57P03"):
        assert is_postgres_connection_lost(_SqlstateError(state)) is True
    # Class 42 (syntax/error) is not a connection loss.
    assert is_postgres_connection_lost(_SqlstateError("42P01")) is False


def test_postgres_connection_lost_message() -> None:
    assert (
        is_postgres_connection_lost(Exception("server closed the connection unexpectedly")) is True
    )
    assert is_postgres_connection_lost(Exception("the database system is starting up")) is True


# ---------------------------------------------------------------------------
# SQLite lock predicate
# ---------------------------------------------------------------------------


def test_sqlite_lock_detection() -> None:
    assert is_transient_sqlite_lock_error(Exception("database is locked")) is True
    assert is_transient_sqlite_lock_error(Exception("database table is locked")) is True
    assert is_transient_sqlite_lock_error(Exception("no such table: counts")) is False
    assert (
        is_transient_sqlite_lock_error(Exception("attempt to write a readonly database")) is False
    )


# ---------------------------------------------------------------------------
# OutageWarner
# ---------------------------------------------------------------------------


class _RecordingLogger:
    """Brief: Logger stub that records emitted records."""

    def __init__(self) -> None:
        self.records: List[tuple] = []

    def log(self, level: int, message: str, *args: Any) -> None:
        self.records.append((level, message % args if args else message))


def test_outage_warner_logs_once_per_interval() -> None:
    logger = _RecordingLogger()
    warner = OutageWarner(logger, interval=30.0)  # type: ignore[arg-type]
    warner.warn("conn_lost", "down")
    warner.warn("conn_lost", "down")
    warner.warn("conn_lost", "down")
    assert len(logger.records) == 1


def test_outage_warner_distinct_keys_independent() -> None:
    logger = _RecordingLogger()
    warner = OutageWarner(logger, interval=30.0)  # type: ignore[arg-type]
    warner.warn("conn_lost", "down")
    warner.warn("flush_failed", "flush down")
    assert len(logger.records) == 2


def test_outage_warner_reset_allows_again() -> None:
    logger = _RecordingLogger()
    warner = OutageWarner(logger, interval=30.0)  # type: ignore[arg-type]
    warner.warn("conn_lost", "down")
    warner.reset()
    warner.warn("conn_lost", "down")
    assert len(logger.records) == 2


# ---------------------------------------------------------------------------
# reconnect_connection
# ---------------------------------------------------------------------------


class _CloseableConn:
    """Brief: Connection stub recording close()."""

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


def test_reconnect_returns_fresh_connection() -> None:
    old = _CloseableConn()
    fresh = object()
    sleeps: List[float] = []
    result = reconnect_connection(old, lambda: fresh, sleep=sleeps.append)
    assert result is fresh
    assert old.closed is True
    assert sleeps == []  # no backoff when the first attempt succeeds


def test_reconnect_retries_with_bounded_backoff() -> None:
    old = _CloseableConn()
    attempts = {"n": 0}

    def _connect() -> Any:
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise RuntimeError("down")
        return object()

    sleeps: List[float] = []
    result = reconnect_connection(
        old,
        _connect,
        max_attempts=3,
        backoff_base=0.1,
        backoff_cap=0.5,
        sleep=sleeps.append,
    )
    assert result is not None
    assert attempts["n"] == 3
    assert sleeps == [0.1, 0.2]  # base * 2^(attempt-1), capped


def test_reconnect_returns_none_after_max_attempts() -> None:
    old = _CloseableConn()
    sleeps: List[float] = []
    result = reconnect_connection(
        old,
        lambda: (_ for _ in ()).throw(RuntimeError("down")),
        max_attempts=2,
        backoff_base=0.1,
        backoff_cap=0.5,
        sleep=sleeps.append,
    )
    assert result is None
    assert old.closed is True
    assert sleeps == [0.1]  # one backoff between the two attempts


def test_reconnect_backoff_is_capped() -> None:
    old = _CloseableConn()
    sleeps: List[float] = []
    reconnect_connection(
        old,
        lambda: (_ for _ in ()).throw(RuntimeError("down")),
        max_attempts=5,
        backoff_base=0.1,
        backoff_cap=0.25,
        sleep=sleeps.append,
    )
    # 0.1, 0.2, 0.25 (capped), 0.25 (capped)
    assert sleeps == [0.1, 0.2, 0.25, 0.25]
