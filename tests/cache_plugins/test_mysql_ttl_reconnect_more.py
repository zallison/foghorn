"""Brief: Reconnection tests for the MySQLTTLCache backend using a fake driver.

Inputs:
  - None.

Outputs:
  - None (pytest assertions).

Notes:
  - The cache backends run operations immediately (no batch queue), so the
    recovery pattern is reconnect-and-retry-once via a decorator, with a
    pre-check that raises RuntimeError while the connection is known down.
    Covers get/set/purge/validate_connection recovery, the outage warning,
    and the fail-closed behaviour during a persistent outage.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional, Tuple

import pytest

import foghorn.plugins.cache.backends.mysql_ttl as mysql_mod
from foghorn.plugins.cache.safe_codec import RAW_BYTES_FLAG


class _ConnLostError(Exception):
    """Brief: Driver error carrying a MySQL connection-loss errno."""

    def __init__(
        self,
        errno: int = 2006,
        msg: str = "Lost connection to MySQL server during query",
    ) -> None:
        super().__init__(msg)
        self.errno = errno


class _FakeCursor:
    """Brief: Minimal cursor recording executes and returning queued rows.

    Inputs:
      - conn: owning _FakeConn instance.

    Outputs:
      - Cursor with execute(), fetchone(), fetchall() and rowcount.
    """

    def __init__(self, conn: "_FakeConn") -> None:
        self._conn = conn

    def execute(self, sql: str, params: tuple = ()) -> None:
        """Brief: Record the statement on the connection, raising scripted errors first."""
        self._conn.executes.append((sql, tuple(params)))
        if self._conn.scripted_errors:
            raise self._conn.scripted_errors.pop(0)

    def fetchone(self) -> Optional[tuple]:
        """Brief: Pop the next queued row, if any."""
        if self._conn.rows:
            return self._conn.rows.pop(0)
        return None

    def fetchall(self) -> List[tuple]:
        """Brief: Return all queued rows and clear them."""
        rows = list(self._conn.rows)
        self._conn.rows.clear()
        return rows

    @property
    def rowcount(self) -> int:
        """Brief: The owning connection's rowcount (settable by tests)."""
        return self._conn.rowcount


class _FakeConn:
    """Brief: In-memory connection with scripted error injection.

    Inputs:
      - None.

    Outputs:
      - Connection with cursor(), commit() and close().
    """

    def __init__(self) -> None:
        self.closed = False
        self.commit_calls = 0
        self.rowcount = 0
        self.executes: List[Tuple[str, tuple]] = []
        # Exceptions raised (in order) by the next execute() calls.
        self.scripted_errors: List[BaseException] = []
        # Rows returned by fetchone()/fetchall() on this connection.
        self.rows: List[tuple] = []

    def cursor(self) -> _FakeCursor:
        """Brief: Return a new cursor bound to this connection."""
        return _FakeCursor(self)

    def commit(self) -> None:
        """Brief: Count commits."""
        self.commit_calls += 1

    def close(self) -> None:
        """Brief: Mark the connection closed."""
        self.closed = True


class _FakeDriver:
    """Brief: Fake driver whose connect() can fail a bounded number of times.

    Inputs:
      - None.

    Outputs:
      - Driver object with connect(**kwargs).
    """

    def __init__(self) -> None:
        self.connect_calls = 0
        # Number of upcoming connect() calls that fail with a connection loss.
        self.fail_count = 0
        self.conns: List[_FakeConn] = []
        # Rows preloaded onto every fresh connection (so a reconnected cache
        # read can find data without the test racing the new connection).
        self.default_rows: List[tuple] = []

    def connect(self, **kwargs: Any) -> _FakeConn:
        """Brief: Return a fresh fake connection, or fail while fail_count > 0."""
        self.connect_calls += 1
        if self.fail_count > 0:
            self.fail_count -= 1
            raise _ConnLostError(2003, "Can't connect to MySQL server on 'db' (111)")
        conn = _FakeConn()
        conn.rows = list(self.default_rows)
        self.conns.append(conn)
        return conn


@pytest.fixture
def driver(monkeypatch: pytest.MonkeyPatch) -> _FakeDriver:
    """Brief: Patch the backend's driver import with a _FakeDriver.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - The _FakeDriver instance the backend will connect through.
    """
    fake = _FakeDriver()
    monkeypatch.setattr(
        mysql_mod, "import_mysql_driver", lambda **_kwargs: (fake, "format")
    )
    return fake


def _make_cache(fake_driver: _FakeDriver, **kwargs: Any) -> mysql_mod.MySQLTTLCache:
    """Brief: Construct a MySQLTTLCache bound to the fake driver.

    Inputs:
      - fake_driver: fixture patching the backend's driver import.
      - **kwargs: extra constructor kwargs.

    Outputs:
      - MySQLTTLCache instance with an in-memory _FakeConn.
    """
    base: Dict[str, Any] = {
        "host": "h",
        "port": 3306,
        "user": "u",
        "password": "p",
        "database": "db",
        "namespace": "ttl_cache",
        # Plaintext reconnect tests; the hardened backend requires an explicit
        # tls block (allow_insecure permits plaintext with no cert material).
        "tls": {"allow_insecure": True},
        "connect_kwargs": {"autocommit": True},
    }
    base.update(kwargs)
    return mysql_mod.MySQLTTLCache(**base)


def test_get_reconnects_and_returns_hit(driver: _FakeDriver) -> None:
    """Brief: A cache get that hits a lost connection reconnects and returns the hit.

    Inputs:
      - driver: fake driver fixture; reconnect succeeds and the fresh connection
        holds a valid (unexpired) row.

    Outputs:
      - None; asserts the decoded value is returned as a hit on the new conn.
    """
    driver.default_rows = [(b"wire", RAW_BYTES_FLAG, time.time() + 60)]
    cache = _make_cache(driver)
    conn1 = driver.conns[0]
    conn1.scripted_errors = [_ConnLostError(2006)]

    value = cache.get(("example.com", 1))

    assert value == b"wire"
    assert cache.cache_hits == 1
    assert driver.connect_calls == 2
    assert conn1.closed is True


def test_set_reconnects_and_commits_on_fresh_conn(driver: _FakeDriver) -> None:
    """Brief: A cache set that hits a lost connection reconnects and commits.

    Inputs:
      - driver: fake driver fixture; reconnect succeeds on the first attempt.

    Outputs:
      - None; asserts the upsert ran on the fresh connection and committed.
    """
    cache = _make_cache(driver)
    conn1 = driver.conns[0]
    conn1.scripted_errors = [_ConnLostError(2013, "Lost connection to MySQL server")]

    cache.set(("example.com", 1), 60, b"val")

    assert driver.connect_calls == 2
    conn2 = driver.conns[1]
    joined = "\n".join(sql for (sql, _p) in conn2.executes)
    assert "INSERT INTO ttl_cache" in joined
    assert conn2.commit_calls >= 1


def test_purge_reconnects_on_lost(driver: _FakeDriver) -> None:
    """Brief: A cache purge that hits a lost connection reconnects and deletes.

    Inputs:
      - driver: fake driver fixture; reconnect succeeds on the first attempt.

    Outputs:
      - None; asserts the DELETE ran on the fresh connection.
    """
    cache = _make_cache(driver)
    conn1 = driver.conns[0]
    conn1.scripted_errors = [_ConnLostError(2006)]

    cache.purge()

    assert driver.connect_calls == 2
    conn2 = driver.conns[1]
    joined = "\n".join(sql for (sql, _p) in conn2.executes)
    assert "DELETE FROM ttl_cache" in joined


def test_validate_connection_recovers_after_loss(driver: _FakeDriver) -> None:
    """Brief: validate_connection re-establishes the connection after a lost probe.

    Inputs:
      - driver: fake driver fixture; reconnect succeeds on the first attempt.

    Outputs:
      - None; asserts the probe returns True on the fresh connection.
    """
    cache = _make_cache(driver)
    conn1 = driver.conns[0]
    conn1.scripted_errors = [_ConnLostError(2006)]

    assert cache.validate_connection() is True
    assert driver.connect_calls == 2
    assert cache._conn is driver.conns[1]  # type: ignore[attr-defined]


def test_persistent_outage_raises_and_warns_once(
    driver: _FakeDriver, caplog: pytest.LogCaptureFixture
) -> None:
    """Brief: A persistent outage raises on the cache op and warns once per episode.

    Inputs:
      - driver: fake driver whose reconnect attempts always fail.
      - caplog: log capture fixture.

    Outputs:
      - None; asserts the first op re-raises the connection loss, a second op
        within the cooldown fails closed with RuntimeError, and the outage is
        warned once.
    """
    cache = _make_cache(driver)
    conn1 = driver.conns[0]
    # Arm failures after construction: every reconnect attempt fails.
    driver.fail_count = 100
    conn1.scripted_errors = [_ConnLostError(2006)]

    with caplog.at_level(
        logging.WARNING, logger="foghorn.plugins.cache.backends.mysql_ttl"
    ):
        # First op: connection loss triggers a reconnect that fails, so the
        # original error propagates.
        with pytest.raises(_ConnLostError):
            cache.get(("example.com", 1))

        warnings_once = [
            r for r in caplog.records if "connection lost" in r.getMessage()
        ]
        assert len(warnings_once) == 1

        # The failed reconnect armed the cooldown and left _conn None; a second
        # op fails closed with RuntimeError without paying reconnect backoff.
        connect_calls_after_first = driver.connect_calls
        with pytest.raises(RuntimeError):
            cache.get(("example.com", 1))
        assert driver.connect_calls == connect_calls_after_first
        assert cache._conn is None  # type: ignore[attr-defined]
