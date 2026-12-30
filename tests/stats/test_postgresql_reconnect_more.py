"""Brief: Reconnection tests for PostgresStatsStore using a fake psycopg driver.

Inputs:
  - None.

Outputs:
  - None (pytest assertions).

Notes:
  - Covers recovery from connection loss (SQLSTATE class 08) on the batched
    flush path, the synchronous write path, read-only admin methods and the
    health probe; a persistent outage must retain pending writes, log the
    connection loss once per episode at debug and trip the reconnect cooldown.
    PostgreSQL has no MySQL-style packet-size limit, so there is no
    split-in-half path here.
"""

from __future__ import annotations

import logging
import sys
import time
import types
from typing import Any, Dict, List, Optional, Tuple

import pytest

from foghorn.plugins.querylog.postgresql import PostgresStatsStore

# Current query_log columns reported by the fake information_schema lookup;
# mirrors CREATE TABLE query_log in foghorn.plugins.querylog.postgresql.
_QUERY_LOG_COLUMNS: Tuple[str, ...] = (
    "id",
    "ts",
    "client_ip",
    "name",
    "qtype",
    "upstream_id",
    "rcode",
    "status",
    "error",
    "first",
    "result_json",
    "latency_ms",
    "server_id",
    "listener_id",
    "protocol",
)


class _PgLostError(Exception):
    """Brief: Driver error carrying a PostgreSQL connection-loss SQLSTATE."""

    def __init__(
        self,
        sqlstate: str = "08003",
        msg: str = "The connection server is gone",
    ) -> None:
        super().__init__(msg)
        self.sqlstate = sqlstate


class _FakeCursor:
    """Brief: Minimal in-memory cursor emulating the Postgres SQL subset used here.

    Inputs:
      - conn: owning _FakeConn instance.

    Outputs:
      - Cursor with execute(), fetchone() and row iteration.
    """

    def __init__(self, conn: "_FakeConn") -> None:
        self._conn = conn
        self._rows: List[Tuple[Any, ...]] = []
        self._idx = 0

    def execute(self, sql: str, params: Optional[Tuple[Any, ...]] = None) -> None:
        """Brief: Execute the SQL subset, raising scripted errors first.

        Inputs:
          - sql: SQL statement text.
          - params: optional parameter tuple.

        Outputs:
          - None; the internal row buffer is updated for fetch/iteration.
        """
        conn = self._conn
        if conn.scripted_errors:
            raise conn.scripted_errors.pop(0)

        if params is None:
            params = []
        else:
            params = list(params)
        s = sql.strip().lower()

        if s.startswith("create table") or s.startswith("create index"):
            return

        if "information_schema.columns" in s:
            self._rows = [(col,) for col in conn.query_log_columns]
            return

        if s.startswith("insert into counts"):
            scope, key, value = params[:3]
            value_i = int(value)
            # Changes are staged and only applied on commit(), so a rolled-back
            # batch leaves no partial writes behind.
            committed = int(conn.counts.get((scope, key), 0))
            staged = int(conn._staged.get((scope, key), 0))
            if "counts.value + excluded.value" in s:
                conn._staged[(scope, key)] = committed + staged + value_i
            else:
                conn._staged[(scope, key)] = value_i
            return

        if s.startswith("delete from counts"):
            conn._staged.clear()
            conn.counts.clear()
            return

        if s.startswith("select 1 from counts"):
            self._rows = [(1,)] if (conn.counts or conn.force_has_counts) else []
            return

        if s.startswith("select scope, key, value from counts"):
            merged: Dict[Tuple[str, str], int] = dict(conn.counts)
            for k, v in conn._staged.items():
                merged[k] = v
            self._rows = [(scope, key, value) for (scope, key), value in merged.items()]
            return

        if s.startswith("select 1 from query_log"):
            self._rows = [(1,)] if conn.query_log_rows > 0 else []
            return

        if s.startswith("insert into query_log"):
            conn.query_log_rows += 1
            return

    def fetchone(self) -> Optional[Tuple[Any, ...]]:
        """Brief: Return the next buffered row, if any."""
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def __iter__(self):  # noqa: D401
        """Iterate buffered rows."""
        return iter(self._rows)


class _FakeConn:
    """Brief: In-memory connection with scripted error injection.

    Inputs:
      - kwargs: connection keyword arguments (recorded for assertions).

    Outputs:
      - Connection with cursor(), commit(), rollback() and close().
    """

    query_log_columns: Tuple[str, ...] = _QUERY_LOG_COLUMNS
    # When True, "SELECT 1 FROM counts" reports a row even with no counts;
    # tests set this so a read retried on a fresh connection still finds data.
    force_has_counts: bool = False

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = dict(kwargs)
        self.closed = False
        self.commit_calls = 0
        self.rollback_calls = 0
        self.counts: Dict[Tuple[str, str], int] = {}
        # Count changes staged in the current transaction; applied on commit,
        # discarded on rollback (mirrors a real DB's transactional writes).
        self._staged: Dict[Tuple[str, str], int] = {}
        self.query_log_rows = 0
        # Exceptions raised (in order) by the next execute() calls.
        self.scripted_errors: List[BaseException] = []

    def cursor(self) -> _FakeCursor:
        """Brief: Return a new cursor bound to this connection."""
        return _FakeCursor(self)

    def commit(self) -> None:
        """Brief: Apply staged counts, count the commit."""
        self.commit_calls += 1
        self.counts.update(self._staged)
        self._staged.clear()

    def rollback(self) -> None:
        """Brief: Discard staged counts, count the rollback."""
        self.rollback_calls += 1
        self._staged.clear()

    def close(self) -> None:
        """Brief: Mark the connection closed."""
        self.closed = True


class _FakeDriver:
    """Brief: Fake psycopg driver whose connect() can fail a bounded number of times.

    Inputs:
      - None.

    Outputs:
      - Module-like object with connect(**kwargs).
    """

    def __init__(self) -> None:
        self.connect_calls = 0
        # Number of upcoming connect() calls that fail with a connection loss.
        self.fail_count = 0
        self.conns: List[_FakeConn] = []

    def connect(self, **kwargs: Any) -> _FakeConn:
        """Brief: Return a fresh fake connection, or fail while fail_count > 0."""
        self.connect_calls += 1
        if self.fail_count > 0:
            self.fail_count -= 1
            raise _PgLostError("08006", "other connection end")
        conn = _FakeConn(**kwargs)
        self.conns.append(conn)
        return conn


@pytest.fixture
def driver(monkeypatch: pytest.MonkeyPatch) -> _FakeDriver:
    """Brief: Install a fake psycopg module backed by _FakeDriver.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - The _FakeDriver instance installed as psycopg.connect.
    """
    fake = _FakeDriver()
    driver_mod = types.ModuleType("psycopg")
    driver_mod.connect = fake.connect  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "psycopg", driver_mod)
    return fake


def _make_backend(fake_driver: _FakeDriver, **kwargs: Any) -> PostgresStatsStore:
    """Brief: Construct PostgresStatsStore against the fake driver.

    Inputs:
      - fake_driver: fixture installing the fake driver module.
      - **kwargs: extra constructor kwargs (batching, async_logging, ...).

    Outputs:
      - PostgresStatsStore instance with an in-memory _FakeConn.
    """
    base: Dict[str, Any] = {
        "host": "127.0.0.42",
        "port": 55432,
        "user": "user",
        "password": "pw",
        "database": "db",
        "connect_kwargs": {"sslmode": "require"},
        "tls": {"allow_insecure": True},
        "async_logging": False,
    }
    base.update(kwargs)
    return PostgresStatsStore(**base)


def test_batched_flush_reconnects_on_lost_and_commits(driver: _FakeDriver) -> None:
    """Brief: A batched flush that hits SQLSTATE 08003 reconnects and replays the batch.

    Inputs:
      - driver: fake driver fixture; the first reconnect attempt fails, the
        second succeeds.

    Outputs:
      - None; asserts both queued ops land on the fresh connection.
    """
    backend = _make_backend(driver, batch_writes=True, batch_max_size=2)
    conn1 = driver.conns[0]
    # Arm failures after construction: the first reconnect attempt fails,
    # the second succeeds.
    driver.fail_count = 1
    conn1.scripted_errors = [_PgLostError("08003")]

    backend.increment_count("totals", "queries", 1)
    backend.increment_count("totals", "queries", 2)

    # Constructor + 2 reconnect attempts (first failed, second succeeded).
    assert driver.connect_calls == 3
    conn2 = driver.conns[1]
    assert conn1.closed is True
    assert conn2.counts == {("totals", "queries"): 3}
    assert conn2.commit_calls == 1
    assert backend._pending_ops == []  # type: ignore[attr-defined]


def test_sync_write_reconnects_on_lost(driver: _FakeDriver) -> None:
    """Brief: A synchronous write that hits SQLSTATE 08S01 reconnects and retries.

    Inputs:
      - driver: fake driver fixture; reconnect succeeds on the first attempt.

    Outputs:
      - None; asserts the increment landed on the fresh connection.
    """
    backend = _make_backend(driver)
    conn1 = driver.conns[0]
    conn1.scripted_errors = [_PgLostError("08S01", "Connection done in an unexpected manner")]

    backend.increment_count("totals", "queries", 5)

    assert driver.connect_calls == 2
    conn2 = driver.conns[1]
    assert conn2.counts == {("totals", "queries"): 5}
    assert backend._pending_ops == []  # type: ignore[attr-defined]


def test_persistent_outage_retains_pending_and_logs_once_at_debug(
    driver: _FakeDriver, caplog: pytest.LogCaptureFixture
) -> None:
    """Brief: A persistent outage retains queued writes and logs the loss once at debug.

    Inputs:
      - driver: fake driver whose reconnect attempts always fail.
      - caplog: log capture fixture.

    Outputs:
      - None; asserts pending retention, the reconnect cooldown and a single
        rate-limited debug record across repeated failed flush attempts.
    """
    backend = _make_backend(driver, batch_writes=True, batch_max_size=2)
    conn1 = driver.conns[0]
    # Arm failures after construction: every reconnect attempt fails.
    driver.fail_count = 100
    conn1.scripted_errors = [_PgLostError("08003")]

    with caplog.at_level(logging.DEBUG, logger="foghorn.plugins.querylog.postgresql"):
        backend.increment_count("totals", "queries", 1)
        backend.increment_count("totals", "queries", 2)

        # The flush failed and reconnected failed: connection is None, the
        # two ops are retained, and a cooldown is armed.
        assert backend._conn is None  # type: ignore[attr-defined]
        assert len(backend._pending_ops) == 2  # type: ignore[attr-defined]
        assert backend._conn_down_until > time.time()  # type: ignore[attr-defined]
        lost_once = [r for r in caplog.records if "connection lost" in r.getMessage()]
        assert len(lost_once) == 1
        assert lost_once[0].levelno == logging.DEBUG

        # While the cooldown is armed, further writes queue without paying
        # reconnect backoff: no new connect attempts.
        connect_calls_before = driver.connect_calls
        backend.increment_count("totals", "queries", 3)
        backend.increment_count("totals", "queries", 4)
        assert driver.connect_calls == connect_calls_before
        assert len(backend._pending_ops) == 4  # type: ignore[attr-defined]

        # After the cooldown expires the next write retries the reconnect
        # (three bounded attempts) and still fails; writes stay retained and
        # the outage message is not repeated within its interval.
        backend._conn_down_until = 0.0  # type: ignore[attr-defined]
        backend.increment_count("totals", "queries", 5)
        assert driver.connect_calls == connect_calls_before + 3
        assert len(backend._pending_ops) == 5  # type: ignore[attr-defined]
        lost_after = [r for r in caplog.records if "connection lost" in r.getMessage()]
        assert len(lost_after) == 1


def test_health_check_reconnects_after_loss(driver: _FakeDriver) -> None:
    """Brief: health_check re-establishes the connection after a lost probe.

    Inputs:
      - driver: fake driver fixture; reconnect succeeds on the first attempt.

    Outputs:
      - None; asserts the probe returns True on the fresh connection.
    """
    backend = _make_backend(driver)
    conn1 = driver.conns[0]
    conn1.scripted_errors = [_PgLostError("08003")]

    assert backend.health_check() is True
    assert driver.connect_calls == 2
    assert backend._conn is driver.conns[1]  # type: ignore[attr-defined]


def test_read_path_reconnects_once(driver: _FakeDriver, monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A decorated read method reconnects and retries exactly once.

    Inputs:
      - driver: fake driver fixture; reconnect succeeds on the first attempt.
      - monkeypatch: used so the fresh connection still reports counts.

    Outputs:
      - None; asserts has_counts returns the post-reconnect result.
    """
    monkeypatch.setattr(_FakeConn, "force_has_counts", True)
    backend = _make_backend(driver)
    backend.increment_count("totals", "queries", 1)
    conn1 = driver.conns[0]
    conn1.scripted_errors = [_PgLostError("08003")]

    assert backend.has_counts() is True
    assert driver.connect_calls == 2


def test_read_path_reraises_when_reconnect_fails(driver: _FakeDriver) -> None:
    """Brief: A read method re-raises the connection loss when reconnect fails.

    Inputs:
      - driver: fake driver fixture whose reconnect attempts always fail.

    Outputs:
      - None; asserts the original connection-lost error propagates.
    """
    backend = _make_backend(driver)
    conn1 = driver.conns[0]
    # Arm failures after construction: every reconnect attempt fails.
    driver.fail_count = 100
    conn1.scripted_errors = [_PgLostError("08003")]

    with pytest.raises(_PgLostError):
        backend.has_counts()
