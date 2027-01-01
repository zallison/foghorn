"""
Brief: Tests for MySqlStatsStore using a fake MySQL/MariaDB driver.

Inputs:
  - None

Outputs:
  - None (pytest assertions)
"""

from __future__ import annotations

import logging
import sys
import types
from typing import Any, Dict, List, Optional, Tuple

import pytest

from foghorn.plugins.db_drivers import (
    import_mysql_driver,
    mysql_driver_order_from_config,
    normalize_mysql_driver_fallbacks,
    normalize_mysql_driver_name,
)
from foghorn.plugins.querylog.base import BaseStatsStore
from foghorn.plugins.querylog.common import QueryLogSchemaError
from foghorn.plugins.querylog.mysql_mariadb import (
    MySqlStatsStore,
    _retry_log_level,
)
from tests.helpers.tls_fixtures import write_tls_material

# Current query_log columns reported by the fake information_schema lookup;
# mirrors CREATE TABLE query_log in foghorn.plugins.querylog.mysql_mariadb.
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


class _FakeCursor:
    """Brief: Minimal in-memory cursor emulating the subset of SQL we use in tests.

    Inputs:
      - conn: owning _FakeConn instance.

    Outputs:
      - Cursor with execute(), fetchone(), and iteration over result rows.
    """

    def __init__(self, conn: "_FakeConn") -> None:
        self._conn = conn
        self._rows: List[Tuple[Any, ...]] = []
        self._idx = 0
        self._gen = 0

    def execute(self, sql: str, params: Tuple[Any, ...] | List[Any] | None = None) -> None:
        """Brief: Execute a subset of SQL statements against in-memory state.

        Inputs:
          - sql: SQL statement string.
          - params: optional parameters tuple/list.

        Outputs:
          - None; internal row buffer is updated for fetch/iteration.
        """
        if params is None:
            params = []
        else:
            params = list(params)

        # Bump the generation so any in-flight iteration on this cursor
        # stops, mirroring the real mariadb/mysql drivers (re-executing
        # replaces the result set of a cursor being iterated).
        self._gen += 1
        self._rows = []
        self._idx = 0
        # Backtick-quoted identifiers (e.g. `key`, reserved in MySQL/MariaDB)
        # must not defeat the prefix matchers below.
        s = sql.strip().lower().replace("`", "")

        # Schema creation is a no-op for the fake backend.
        if s.startswith("create table"):
            return

        # Live schema detection for the backend's fail-closed column check:
        # the fake database is fresh, so every current column is present;
        # tests override _FakeConn.query_log_columns to simulate a stale
        # pre-migration table.
        if "information_schema.columns" in s:
            self._rows = [(col,) for col in self._conn.query_log_columns]
            return

        # Counts table operations.
        if s.startswith("insert into counts"):
            scope, key, value = params[:3]
            value_i = int(value)
            if "value + values(value)" in s:
                # increment_count path
                old = int(self._conn.counts.get((scope, key), 0))
                self._conn.counts[(scope, key)] = old + value_i
            else:
                # set_count path
                self._conn.counts[(scope, key)] = value_i
            return

        if s.startswith("select 1 from counts"):
            self._rows = [(1,)] if self._conn.counts else []
            return

        if s.startswith("select scope, key, value from counts"):
            self._rows = [(scope, key, value) for (scope, key), value in self._conn.counts.items()]
            return

        # Query-log presence checks.
        if s.startswith("select 1 from query_log"):
            self._rows = [(1,)] if self._conn.query_log_rows > 0 else []
            return

        if "count(1) from query_log" in s:
            # Used by select_query_log for total row count.
            rows = self._conn.select_rows or []
            self._rows = [(len(rows),)]
            return

        # Query-log inserts.
        if s.startswith("insert into query_log"):
            self._conn.query_log_rows += 1
            return

        # Query-log selection for list view.
        if s.startswith("select id, ts, client_ip, name, qtype, upstream_id"):
            self._rows = list(self._conn.select_rows or [])
            return

        # Aggregate query-log buckets (no group_by).
        if "group by bucket order by bucket" in s:
            self._rows = list(self._conn.aggregate_rows_nogroup or [])
            return

        # Latency sample fetch for per-bucket percentiles (dense path).
        if "latency_ms is not null" in s:
            self._rows = list(self._conn.latency_sample_rows or [])
            return

        # Aggregate query-log buckets with group_by.
        if "group by bucket, group_value order by bucket" in s:
            self._rows = list(self._conn.aggregate_rows_group or [])
            return

        # Rebuild query_log scan.
        if s.startswith(
            "select client_ip, name, qtype, upstream_id, rcode, status, error, result_json from query_log"  # noqa: E501
        ):
            self._rows = list(self._conn.rebuild_rows or [])
            return

    def fetchone(self) -> Optional[Tuple[Any, ...]]:
        """Brief: Return the next row from the internal buffer, if any.

        Inputs:
          - None.

        Outputs:
          - Next row tuple or None when exhausted.
        """
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def __iter__(self):  # noqa: D401
        """Iterate buffered rows with real-driver invalidation semantics.

        Unlike a snapshot iterator, this reads the live buffer and stops
        when ``execute()`` is called again on the same cursor mid-iteration,
        exactly like the mariadb/mysql drivers. A snapshot iterator hides
        cursor-reuse bugs (e.g. re-executing while dense aggregate rows are
        still being consumed silently truncated later buckets).
        """

        gen = self._gen
        while self._gen == gen and self._idx < len(self._rows):
            row = self._rows[self._idx]
            self._idx += 1
            yield row


class _FakeConn:
    """Brief: In-memory connection object backing MySqlStatsStore tests.

    Inputs:
      - kwargs: connection keyword arguments (recorded for assertions).

    Outputs:
      - Connection with cursor(), commit(), and close() methods.
    """

    # Columns the fake information_schema lookup reports for query_log;
    # monkeypatch per-test to simulate a stale, pre-migration schema.
    query_log_columns: Tuple[str, ...] = _QUERY_LOG_COLUMNS

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = dict(kwargs)
        self.closed = False
        self.commit_calls = 0
        self.counts: Dict[tuple[str, str], int] = {}
        self.query_log_rows: int = 0
        self.select_rows: List[Tuple[Any, ...]] | None = None
        self.aggregate_rows_nogroup: List[Tuple[Any, ...]] | None = None
        self.aggregate_rows_group: List[Tuple[int, Optional[str], int]] | None = None
        self.latency_sample_rows: List[Tuple[Any, ...]] | None = None
        self.rebuild_rows: List[Tuple[Any, ...]] | None = None

    def cursor(self) -> _FakeCursor:
        """Brief: Return a new _FakeCursor bound to this connection.

        Inputs:
          - None.

        Outputs:
          - _FakeCursor instance.
        """
        return _FakeCursor(self)

    def commit(self) -> None:
        """Brief: Commit is a no-op for the in-memory fake connection.

        Inputs:
          - None.

        Outputs:
          - None.
        """
        self.commit_calls += 1
        return None

    def rollback(self) -> None:
        """Brief: Count rollbacks made by the backend.

        Inputs:
          - None.

        Outputs:
          - None.
        """
        self.rollback_calls = int(getattr(self, "rollback_calls", 0)) + 1

    def close(self) -> None:
        """Brief: Mark the connection as closed.

        Inputs:
          - None.

        Outputs:
          - None.
        """
        self.closed = True


@pytest.fixture
def fake_mysql_driver(monkeypatch: pytest.MonkeyPatch):
    """Brief: Install a fake mysql.connector module that returns _FakeConn objects.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - types.ModuleType for mysql.connector; installed into sys.modules.
    """

    # The backend defaults to preferring mariadb when available. Many test
    # environments have a real mariadb package installed, so ensure we don't
    # accidentally connect to a real DB unless the test explicitly installs a
    # fake mariadb module.
    import builtins

    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):  # type: ignore[no-untyped-def]
        if name == "mariadb":
            mod = sys.modules.get("mariadb")
            if mod is not None and getattr(mod, "__file__", None) is None:
                return real_import(name, globals, locals, fromlist, level)
            raise ModuleNotFoundError(name)
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    driver_mod = types.ModuleType("mysql.connector")

    def _connect(**kwargs: Any) -> _FakeConn:
        return _FakeConn(**kwargs)

    driver_mod.connect = _connect  # type: ignore[attr-defined]

    mysql_pkg = types.ModuleType("mysql")
    mysql_pkg.connector = driver_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "mysql", mysql_pkg)
    monkeypatch.setitem(sys.modules, "mysql.connector", driver_mod)
    return driver_mod


@pytest.fixture
def fake_mariadb_driver(monkeypatch: pytest.MonkeyPatch):
    """Brief: Install a fake mariadb module that returns _FakeConn objects.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - types.ModuleType for mariadb; installed into sys.modules.
    """

    driver_mod = types.ModuleType("mariadb")

    def _connect(**kwargs: Any) -> _FakeConn:
        return _FakeConn(**kwargs)

    driver_mod.connect = _connect  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "mariadb", driver_mod)
    return driver_mod


def _make_backend(**kwargs: Any) -> MySqlStatsStore:
    """Brief: Helper to construct a backend with standard connection params.

    Inputs:
      - **kwargs: Extra constructor kwargs forwarded to MySqlStatsStore.

    Outputs:
      - MySqlStatsStore instance with an in-memory _FakeConn.
    """

    base = {
        "host": "127.0.0.42",
        "port": 3307,
        "user": "user",
        "password": "pw",
        "database": "db",
        "connect_kwargs": {"ssl": True},
        "async_logging": False,
        "tls": {"allow_insecure": True},
    }
    base.update(kwargs)
    return MySqlStatsStore(**base)


def test_constructor_builds_connection_kwargs(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: Constructor passes expected connection kwargs to the driver.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts host/port/database/user/password/connect_kwargs wiring.
    """

    backend = _make_backend()
    conn = backend._conn  # type: ignore[attr-defined]
    assert isinstance(conn, _FakeConn)
    assert conn.kwargs["host"] == "127.0.0.42"
    assert conn.kwargs["port"] == 3307
    assert conn.kwargs["database"] == "db"
    assert conn.kwargs["user"] == "user"
    assert conn.kwargs["password"] == "pw"
    assert conn.kwargs["ssl"] is True


def test_constructor_defaults_to_async_logging(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: Constructor enables async logging by default for SQL write decoupling.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts async logging default is enabled.
    """

    backend = MySqlStatsStore(
        host="**********",
        port=3307,
        user="user",
        password="pw",
        database="db",
        connect_kwargs={"ssl": True},
        tls={"allow_insecure": True},
    )
    assert backend._async_logging is True


def test_stale_schema_fails_closed_naming_missing_column(
    fake_mysql_driver, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """Brief: A pre-schema database fails closed instead of auto-ALTERing.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts QueryLogSchemaError names the missing column and the
        offline migration script when the live schema predates the upgrade.
    """

    stale = tuple(col for col in _QUERY_LOG_COLUMNS if col != "server_id")
    monkeypatch.setattr(_FakeConn, "query_log_columns", stale)

    with pytest.raises(QueryLogSchemaError) as excinfo:
        _make_backend()

    message = str(excinfo.value)
    assert "server_id" in message
    assert "mysql" in message
    assert "migrate_query_log_mysql.py" in message


def test_retention_default_prune_cadence_is_consistent(
    fake_mysql_driver,
) -> None:  # type: ignore[no-untyped-def]
    """Brief: MySQL backend applies shared default prune cadence for record/byte retention.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts default prune cadence parity with other querylog backends.
    """

    backend = _make_backend(retention_max_records=10)
    assert backend._query_log_retention_prune_interval_seconds is None  # type: ignore[attr-defined]
    assert backend._query_log_retention_prune_every_n_inserts == int(  # type: ignore[attr-defined]
        BaseStatsStore.DEFAULT_RETENTION_PRUNE_EVERY_N_INSERTS
    )


def test_driver_defaults_to_mariadb_when_available(
    fake_mysql_driver, fake_mariadb_driver
) -> None:  # type: ignore[no-untyped-def]
    """Brief: When both drivers are importable, default selection prefers mariadb."""

    backend = _make_backend()
    assert backend._driver is fake_mariadb_driver  # type: ignore[attr-defined]
    assert backend._placeholder == "?"  # type: ignore[attr-defined]


def test_driver_can_be_forced_to_mysql_connector(
    fake_mysql_driver, fake_mariadb_driver
) -> None:  # type: ignore[no-untyped-def]
    """Brief: Explicit driver config overrides the default preference."""

    backend = _make_backend(driver="mysql-connector-python")
    assert backend._driver is fake_mysql_driver  # type: ignore[attr-defined]
    assert backend._placeholder == "%s"  # type: ignore[attr-defined]


def test_driver_can_be_forced_to_mysql_alias(
    fake_mysql_driver, fake_mariadb_driver
) -> None:  # type: ignore[no-untyped-def]
    """Brief: The 'mysql' driver alias selects mysql-connector-python."""

    backend = _make_backend(driver="mysql")
    assert backend._driver is fake_mysql_driver  # type: ignore[attr-defined]
    assert backend._placeholder == "%s"  # type: ignore[attr-defined]


def test_driver_name_normalization_edges() -> None:
    """Brief: Driver-name normalization handles aliases, auto, and invalid input.

    Inputs:
      - None.

    Outputs:
      - None; asserts canonicalization and validation errors.
    """

    assert normalize_mysql_driver_name(None) is None
    assert normalize_mysql_driver_name(" auto ") is None
    assert normalize_mysql_driver_name("maria_db") == "mariadb"
    assert normalize_mysql_driver_name("mysql.connector") == "mysql-connector-python"
    assert normalize_mysql_driver_name("connector") == "mysql-connector-python"
    assert normalize_mysql_driver_name(123) is None

    with pytest.raises(ValueError):
        normalize_mysql_driver_name("unknown-driver")


def test_driver_fallback_normalization_edges() -> None:
    """Brief: Driver fallback normalization handles strings, lists, and disables.

    Inputs:
      - None.

    Outputs:
      - None; asserts canonical fallback parsing behaviour.
    """

    assert normalize_mysql_driver_fallbacks(None) is None
    assert normalize_mysql_driver_fallbacks("auto") is None
    assert normalize_mysql_driver_fallbacks("none") == []
    assert normalize_mysql_driver_fallbacks("mysql") == ["mysql-connector-python"]
    assert normalize_mysql_driver_fallbacks(["mariadb", None, "mysql"]) == [
        "mariadb",
        "mysql-connector-python",
    ]
    assert normalize_mysql_driver_fallbacks(42) is None


def test_driver_order_computation_edges() -> None:
    """Brief: Driver-order helper applies explicit preference and deduplication.

    Inputs:
      - None.

    Outputs:
      - None; asserts order for auto/default and explicit fallback policies.
    """

    assert mysql_driver_order_from_config() == ["mariadb", "mysql-connector-python"]
    assert mysql_driver_order_from_config(driver_fallback="none") == ["mariadb"]
    assert mysql_driver_order_from_config(driver="mysql") == [
        "mysql-connector-python",
        "mariadb",
    ]
    assert mysql_driver_order_from_config(
        driver="mysql",
        driver_fallback=["mysql", "mariadb", "mysql"],
    ) == ["mysql-connector-python", "mariadb"]


def test_import_driver_raises_when_none_available(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Driver import helper raises RuntimeError when imports fail.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts RuntimeError from import exhaustion.
    """

    import builtins

    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):  # type: ignore[no-untyped-def]
        if name in {"mariadb", "mysql.connector"}:
            raise ImportError(name)
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    with pytest.raises(RuntimeError):
        import_mysql_driver(
            driver="auto",
            driver_fallback="none",
            consumer_name="MySqlStatsStore",
        )


def test_health_check_true_and_false(fake_mysql_driver, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Brief: health_check returns True on success and False when cursor() fails.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts both True and False branches.
    """
    backend = _make_backend()
    assert backend.health_check() is True

    class BoomConn:
        def cursor(self) -> Any:  # noqa: D401
            """Always raise to simulate a connection failure."""

            raise RuntimeError("boom")

    backend._conn = BoomConn()  # type: ignore[assignment]
    assert backend.health_check() is False


def test_close_closes_connection(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: close() calls the underlying connection's close() method.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts the fake connection is marked closed.
    """
    backend = _make_backend()
    conn = backend._conn  # type: ignore[attr-defined]
    assert conn.closed is False
    backend.close()
    assert conn.closed is True


def test_counts_increment_set_export_and_has_counts(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: counts helpers manipulate the in-memory counts mapping.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts increment_count, set_count, has_counts, export_counts.
    """
    backend = _make_backend()
    conn: _FakeConn = backend._conn  # type: ignore[assignment]

    # Initially no rows.
    assert backend.has_counts() is False

    backend.increment_count("totals", "a", 2)
    backend.increment_count("totals", "a", 3)
    backend.set_count("totals", "b", 7)

    assert backend.has_counts() is True

    exported = backend.export_counts()
    assert exported["totals"]["a"] == 5
    assert exported["totals"]["b"] == 7

    # Underlying in-memory mapping should match.
    assert conn.counts[("totals", "a")] == 5
    assert conn.counts[("totals", "b")] == 7


def test_query_log_presence_and_selection(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: insert_query_log, has_query_log, and select_query_log cooperate.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts total count and JSON decoding behaviour.
    """
    backend = _make_backend()
    conn: _FakeConn = backend._conn  # type: ignore[assignment]

    # No rows yet.
    assert backend.has_query_log() is False

    # Simulate that we have at least one row when insert_query_log is used.
    backend.insert_query_log(
        ts=1.0,
        client_ip="1.2.3.4",
        name="example.com",
        qtype="A",
        upstream_id="up1",
        rcode="NOERROR",
        status="ok",
        error=None,
        first="1.2.3.4",
        result_json="{}",
    )
    assert backend.has_query_log() is True

    # Provide explicit rows for select_query_log to iterate.
    conn.select_rows = [
        # Well-formed JSON dict.
        (
            1,
            10.0,
            "1.2.3.4",
            "example.com",
            "A",
            "up1",
            "NOERROR",
            "ok",
            None,
            "1.2.3.4",
            '{"dnssec_status": "dnssec_secure"}',
            12.5,
            "srv-a",
            "127.0.0.1:53",
            "udp",
        ),
        # Non-dict JSON value.
        (
            2,
            11.0,
            "5.6.7.8",
            "other.example",
            "AAAA",
            None,
            None,
            None,
            None,
            None,
            "[1, 2, 3]",
            None,
            None,
            None,
            None,
        ),
        # Invalid JSON -> empty result dict.
        (
            3,
            12.0,
            "9.9.9.9",
            "bad.json",
            "TXT",
            None,
            None,
            None,
            None,
            None,
            "not-json",
            None,
            None,
            None,
            None,
        ),
    ]

    res = backend.select_query_log(page=1, page_size=10)
    assert res["total"] == 3
    assert res["page"] == 1
    assert res["page_size"] == 10
    assert res["total_pages"] == 1
    assert len(res["items"]) == 3

    first = res["items"][0]
    assert first["id"] == 1
    assert first["result"]["dnssec_status"] == "dnssec_secure"
    assert first["server_id"] == "srv-a"
    assert first["listener_id"] == "127.0.0.1:53"
    assert first["protocol"] == "udp"

    second = res["items"][1]
    assert second["id"] == 2
    assert second["result"]["value"] == [1, 2, 3]

    third = res["items"][2]
    assert third["id"] == 3
    assert third["result"] == {}


def test_aggregate_query_log_counts_early_and_dense(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: aggregate_query_log_counts handles early return and dense buckets.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts early-return branch and zero-filled dense buckets.
    """
    backend = _make_backend()

    # Early return when interval is invalid or window is empty.
    res_bad = backend.aggregate_query_log_counts(
        start_ts=1.0,
        end_ts=1.0,
        interval_seconds=0,
    )
    assert res_bad["items"] == []

    # Non-grouped path with precomputed bucket rows.
    conn: _FakeConn = backend._conn  # type: ignore[assignment]
    conn.aggregate_rows_nogroup = [
        (0, 2, 15.0, 40.0),  # bucket 0: count 2, avg 15 ms, max 40 ms
        (2, 1, None, None),  # bucket 2: count 1, no latency recorded
    ]

    res = backend.aggregate_query_log_counts(
        start_ts=0.0,
        end_ts=30.0,
        interval_seconds=10,
    )
    items = res["items"]
    # Expect three buckets [0,10), [10,20), [20,30).
    assert [i["bucket"] for i in items] == [0, 1, 2]
    counts = {i["bucket"]: i["count"] for i in items}
    assert counts[0] == 2
    assert counts[1] == 0
    assert counts[2] == 1
    avg = {i["bucket"]: i["avg_latency_ms"] for i in items}
    mx = {i["bucket"]: i["max_latency_ms"] for i in items}
    assert avg[0] == 15.0
    assert mx[0] == 40.0
    assert avg[1] is None
    assert avg[2] is None


def test_aggregate_query_log_counts_percentiles(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: dense buckets carry nearest-rank percentiles from fetched samples.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts p50/p90/p99 computed from raw latency samples.
    """
    backend = _make_backend()
    conn: _FakeConn = backend._conn  # type: ignore[assignment]
    conn.aggregate_rows_nogroup = [(0, 5, 30.0, 50.0)]
    # Five samples 10..50 ms: nearest ranks are 3rd (p50), 5th (p90), 5th (p99).
    conn.latency_sample_rows = [
        (0, 10.0),
        (0, 20.0),
        (0, 30.0),
        (0, 40.0),
        (0, 50.0),
    ]

    res = backend.aggregate_query_log_counts(start_ts=0.0, end_ts=10.0, interval_seconds=10)
    item = res["items"][0]
    assert item["p50_ms"] == 30.0
    assert item["p90_ms"] == 50.0
    assert item["p99_ms"] == 50.0


def test_aggregate_query_log_counts_dense_buckets_not_truncated(
    fake_mysql_driver,
) -> None:  # type: ignore[no-untyped-def]
    """Brief: Every dense bucket keeps its count and percentiles together.

    Regression test for the admin "Query throughput" chart reading zero:
    the percentile sample fetch re-executed on the same cursor while the
    dense-bucket rows were still being iterated, which silently truncated
    every bucket after the first to zero. The faithful fake cursor stops an
    in-flight iteration when execute() is called again, like the real
    mariadb/mysql drivers, so this fails against the truncated behavior.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts all dense buckets survive with counts and percentiles.
    """
    backend = _make_backend()
    conn: _FakeConn = backend._conn  # type: ignore[assignment]

    # Four 30-minute buckets inside a 24h window (bucket 44..47 of 48),
    # mirroring a busy live store where the chart used to show only the
    # oldest bucket and zero everywhere else.
    conn.aggregate_rows_nogroup = [
        (44, 326, 30.0, 362.0),
        (45, 1457, 35.0, 867.0),
        (46, 628, 15.0, 154.0),
        (47, 1638, 14.0, 296.0),
    ]
    # Three ascending samples per bucket: nearest ranks are 2nd (p50),
    # 3rd (p90) and 3rd (p99).
    conn.latency_sample_rows = [
        (44, 10.0),
        (44, 20.0),
        (44, 30.0),
        (45, 11.0),
        (45, 22.0),
        (45, 33.0),
        (46, 12.0),
        (46, 24.0),
        (46, 36.0),
        (47, 13.0),
        (47, 26.0),
        (47, 39.0),
    ]

    start = 44 * 1800
    end = start + 48 * 1800
    res = backend.aggregate_query_log_counts(start_ts=start, end_ts=end, interval_seconds=1800)
    items = res["items"]
    assert len(items) == 48

    by_bucket = {i["bucket"]: i for i in items}
    for b, count in ((44, 326), (45, 1457), (46, 628), (47, 1638)):
        item = by_bucket[b]
        assert item["count"] == count, f"bucket {b} truncated"
        assert item["p50_ms"] is not None
        assert item["p90_ms"] is not None
        assert item["p99_ms"] is not None

    # Exact nearest-rank values for the first two buckets.
    assert by_bucket[44]["p50_ms"] == 20.0
    assert by_bucket[44]["p90_ms"] == 30.0
    assert by_bucket[45]["p50_ms"] == 22.0
    assert by_bucket[45]["p90_ms"] == 33.0
    assert by_bucket[45]["avg_latency_ms"] == 35.0
    assert by_bucket[45]["max_latency_ms"] == 867.0

    # Buckets without rows stay zero-filled.
    assert by_bucket[0]["count"] == 0
    assert by_bucket[20]["count"] == 0


def test_aggregate_query_log_counts_percentiles_omitted_past_cap(
    fake_mysql_driver, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    """Brief: percentiles are omitted when the sample fetch exceeds the cap.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts percentile fields stay None past the sample cap while
        avg/max still come from the dense SQL.
    """
    import foghorn.plugins.querylog.mysql_mariadb as mysql_mod

    monkeypatch.setattr(mysql_mod, "MAX_QUERY_LOG_LATENCY_SAMPLES", 3)
    backend = _make_backend()
    conn: _FakeConn = backend._conn  # type: ignore[assignment]
    conn.aggregate_rows_nogroup = [(0, 2, 10.0, 20.0)]
    # Cap + 1 rows fetched -> truncation detected -> percentiles omitted.
    conn.latency_sample_rows = [(0, float(i)) for i in range(4)]

    res = backend.aggregate_query_log_counts(start_ts=0.0, end_ts=10.0, interval_seconds=10)
    item = res["items"][0]
    assert item["p50_ms"] is None
    assert item["p90_ms"] is None
    assert item["p99_ms"] is None
    assert item["avg_latency_ms"] == 10.0
    assert item["max_latency_ms"] == 20.0


def test_aggregate_query_log_counts_group_by(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: aggregate_query_log_counts supports grouped aggregations.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts grouped items shape and labels.
    """
    backend = _make_backend()
    conn: _FakeConn = backend._conn  # type: ignore[assignment]
    conn.aggregate_rows_group = [
        (0, "A", 2),
        (0, "AAAA", 1),
        (1, "A", 3),
    ]

    res = backend.aggregate_query_log_counts(
        start_ts=0.0,
        end_ts=20.0,
        interval_seconds=10,
        group_by="qtype",
    )

    items = res["items"]
    # Preserve group_by label and group values from fake rows.
    assert {i["group"] for i in items} == {"A", "AAAA"}
    assert all(i["group_by"] == "qtype" for i in items)


def test_rebuild_counts_from_query_log(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: rebuild_counts_from_query_log aggregates from query_log rows.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts several key counters are populated.
    """
    backend = _make_backend()
    conn: _FakeConn = backend._conn  # type: ignore[assignment]

    conn.rebuild_rows = [
        (
            "1.2.3.4",  # client_ip
            "www.example.com",  # name
            "A",  # qtype
            "up1",  # upstream_id
            "NOERROR",  # rcode
            "cache_hit",  # status
            None,  # error
            '{"dnssec_status": "dnssec_secure"}',  # result_json
        )
    ]

    backend.rebuild_counts_from_query_log(logger_obj=None)
    counts = backend.export_counts()

    # Totals
    assert counts["totals"]["total_queries"] == 1
    assert counts["totals"]["cache_hits"] == 1
    # Qtypes and clients
    assert counts["qtypes"]["A"] == 1
    assert counts["clients"]["1.2.3.4"] == 1
    # Domains and subdomains
    assert counts["domains"]["example.com"] == 1
    assert counts["sub_domains"]["www.example.com"] == 1
    # Upstreams
    assert any(k.startswith("up1|") for k in counts["upstreams"].keys())
    # DNSSEC
    assert counts["totals"]["dnssec_secure"] == 1


def test_rebuild_counts_if_needed_branches(fake_mysql_driver, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Brief: rebuild_counts_if_needed respects force_rebuild and table state.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts that helper calls are gated correctly.
    """
    backend = _make_backend()

    calls: Dict[str, int] = {"rebuild": 0}

    def fake_rebuild(logger_obj=None) -> None:  # type: ignore[no-untyped-def]
        calls["rebuild"] += 1

    monkeypatch.setattr(backend, "rebuild_counts_from_query_log", fake_rebuild)

    # Case 1: no query_log rows -> no rebuild regardless of force flag.
    monkeypatch.setattr(backend, "has_counts", lambda: False)
    monkeypatch.setattr(backend, "has_query_log", lambda: False)
    backend.rebuild_counts_if_needed(force_rebuild=False, logger_obj=None)
    backend.rebuild_counts_if_needed(force_rebuild=True, logger_obj=None)
    assert calls["rebuild"] == 0

    # Case 2: counts present, query_log present, no force -> no rebuild.
    monkeypatch.setattr(backend, "has_counts", lambda: True)
    monkeypatch.setattr(backend, "has_query_log", lambda: True)
    backend.rebuild_counts_if_needed(force_rebuild=False, logger_obj=None)
    assert calls["rebuild"] == 0

    # Case 3: counts present, query_log present, force -> rebuild once.
    backend.rebuild_counts_if_needed(force_rebuild=True, logger_obj=None)
    assert calls["rebuild"] == 1

    # Case 4: counts empty, query_log present, no force -> rebuild again.
    monkeypatch.setattr(backend, "has_counts", lambda: False)
    backend.rebuild_counts_if_needed(force_rebuild=False, logger_obj=None)
    assert calls["rebuild"] == 2


def test_batch_writes_flush_on_read_paths(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: Batched count writes flush when read paths are invoked.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts write commit is deferred until a read flushes the batch.
    """

    backend = _make_backend(
        batch_writes=True,
        batch_max_size=100,
        batch_time_sec=9999.0,
    )
    conn: _FakeConn = backend._conn  # type: ignore[assignment]
    baseline_commits = int(conn.commit_calls)

    backend.increment_count("totals", "batched", 1)
    assert conn.commit_calls == baseline_commits

    exported = backend.export_counts()
    assert conn.commit_calls == (baseline_commits + 1)
    assert exported["totals"]["batched"] == 1


def test_batch_flush_retries_record_changed_error(
    fake_mysql_driver, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """Brief: Batched flush retries MariaDB error 1020 then succeeds.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts pending ops flush after a retriable conflict.
    """

    backend = _make_backend(
        batch_writes=True,
        batch_max_size=100,
        batch_time_sec=9999.0,
    )
    conn: _FakeConn = backend._conn  # type: ignore[assignment]
    backend.increment_count("totals", "queries", 1)
    assert len(backend._pending_ops) == 1

    real_cursor = conn.cursor
    attempts = {"n": 0}

    class _ConflictCursor:
        def execute(self, sql: str, params: Any = None) -> None:
            attempts["n"] += 1
            if attempts["n"] == 1:
                err = Exception(
                    "Record has changed since last read in table 'counts'; "
                    "try restarting transaction"
                )
                err.errno = 1020  # type: ignore[attr-defined]
                raise err
            return real_cursor().execute(sql, params)

    monkeypatch.setattr(conn, "cursor", lambda: _ConflictCursor())
    monkeypatch.setattr("foghorn.plugins.querylog.mysql_mariadb.time.sleep", lambda _s: None)

    backend._flush_pending_writes()
    assert backend._pending_ops == []
    assert attempts["n"] >= 2
    assert conn.counts[("totals", "queries")] == 1
    assert int(getattr(conn, "rollback_calls", 0)) >= 1


@pytest.mark.parametrize(
    ("attempt", "max_attempts", "expected"),
    [
        (1, 5, logging.DEBUG),
        (2, 5, logging.INFO),
        (3, 5, logging.WARNING),
        (4, 5, logging.WARNING),
        (5, 5, logging.ERROR),
        (1, 1, logging.ERROR),
        (7, 5, logging.ERROR),
    ],
)
def test_retry_log_level_mapping(attempt: int, max_attempts: int, expected: int) -> None:
    """Brief: Retry attempt numbers map to escalating conflict log levels.

    Inputs:
      - attempt/max_attempts: parametrized 1-based attempt and total attempts.
      - expected: the logging level constant the helper must return.

    Outputs:
      - None; asserts the boundary mapping (first, second, middle, final,
        single-attempt and out-of-range cases).
    """

    assert _retry_log_level(attempt, max_attempts) == expected


def test_batch_flush_conflict_log_escalates(
    fake_mysql_driver, caplog, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """Brief: Batched flush conflict logs escalate across retry attempts.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.
      - caplog: pytest caplog fixture.
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts the conflict message is logged at DEBUG, INFO,
        WARNING, WARNING then ERROR across the five retry attempts, and
        that a failed flush leaves the batch queued.
    """

    backend = _make_backend(
        batch_writes=True,
        batch_max_size=100,
        batch_time_sec=9999.0,
    )
    conn: _FakeConn = backend._conn  # type: ignore[assignment]
    backend.increment_count("totals", "queries", 1)
    assert len(backend._pending_ops) == 1

    attempts = {"n": 0}

    class _DeadlockCursor:
        def execute(self, sql: str, params: Any = None) -> None:
            attempts["n"] += 1
            err = Exception("Deadlock found when trying to get lock; try restarting transaction")
            err.errno = 1213  # type: ignore[attr-defined]
            raise err

    monkeypatch.setattr(conn, "cursor", lambda: _DeadlockCursor())
    monkeypatch.setattr("foghorn.plugins.querylog.mysql_mariadb.time.sleep", lambda _s: None)

    caplog.set_level(logging.DEBUG, logger="foghorn.plugins.querylog.mysql_mariadb")

    backend._flush_pending_writes()

    levels = [
        record.levelno
        for record in caplog.records
        if "batched flush conflict" in record.getMessage()
    ]
    assert levels == [
        logging.DEBUG,
        logging.INFO,
        logging.WARNING,
        logging.WARNING,
        logging.ERROR,
    ]
    assert attempts["n"] == 5
    # A failed flush leaves the batch queued for the next trigger.
    assert len(backend._pending_ops) == 1


def test_batch_writes_defer_retention_until_flush(
    fake_mysql_driver, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """Brief: Query-log retention runs once after a batched flush.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts retention is not evaluated at enqueue time.
    """

    backend = _make_backend(
        batch_writes=True,
        batch_max_size=100,
        batch_time_sec=9999.0,
    )
    retention_calls: List[str] = []
    monkeypatch.setattr(
        backend,
        "_apply_query_log_retention",
        lambda: retention_calls.append("called"),
    )

    backend.insert_query_log(
        ts=1.0,
        client_ip="203.0.113.1",
        name="example.org",
        qtype="A",
        upstream_id="up1",
        rcode="NOERROR",
        status="ok",
        error=None,
        first="1.2.3.4",
        result_json="{}",
    )
    assert retention_calls == []

    assert backend.has_query_log() is True
    assert retention_calls == ["called"]


def test_prune_query_log_to_max_records_branches(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: max-record pruning handles invalid cap, empty cutoff, and deletion.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts branch behavior for key pruning paths.
    """

    backend = _make_backend()
    assert backend._prune_query_log_to_max_records(0) is False

    class _Cursor:
        def __init__(
            self,
            *,
            fetchone_value: Optional[Tuple[Any, ...]] = None,
            rowcount: int = 0,
        ) -> None:
            self._fetchone_value = fetchone_value
            self.rowcount = rowcount

        def execute(self, _sql: str, _params: Tuple[Any, ...]) -> None:
            return None

        def fetchone(self) -> Optional[Tuple[Any, ...]]:
            return self._fetchone_value

    class _Conn:
        def __init__(self, cursors: List[_Cursor]) -> None:
            self._cursors = list(cursors)

        def cursor(self) -> _Cursor:
            return self._cursors.pop(0)

    backend._conn = _Conn([_Cursor(fetchone_value=None)])  # type: ignore[assignment]
    assert backend._prune_query_log_to_max_records(5) is False

    backend._conn = _Conn(  # type: ignore[assignment]
        [
            _Cursor(fetchone_value=(100.0, 7)),
            _Cursor(rowcount=2),
        ]
    )
    assert backend._prune_query_log_to_max_records(5) is True


def test_prune_query_log_to_max_bytes_branches(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: max-bytes pruning exits early and deletes oldest rows iteratively.

    Inputs:
      - fake_mysql_driver: fixture installing fake driver.

    Outputs:
      - None; asserts early return and changed=True iteration path.
    """

    backend = _make_backend()
    assert backend._prune_query_log_to_max_bytes(0) is False

    class _AggCursor:
        def __init__(self, row: Optional[Tuple[Any, ...]]) -> None:
            self._row = row

        def execute(
            self,
            _sql: str,
            _params: Optional[Tuple[Any, ...]] = None,
        ) -> None:
            return None

        def fetchone(self) -> Optional[Tuple[Any, ...]]:
            return self._row

    class _DeleteCursor:
        def __init__(self, rowcount: int) -> None:
            self.rowcount = rowcount

        def execute(self, _sql: str, _params: Tuple[Any, ...]) -> None:
            return None

    class _Conn:
        def __init__(self, cursors: List[Any]) -> None:
            self._cursors = list(cursors)

        def cursor(self) -> Any:
            return self._cursors.pop(0)

    backend._conn = _Conn(  # type: ignore[assignment]
        [
            _AggCursor((200, 10)),
            _DeleteCursor(3),
            _AggCursor((80, 7)),
        ]
    )
    assert backend._prune_query_log_to_max_bytes(100) is True


def _tls_files(tmp_path) -> dict:
    """Brief: Create real-PEM TLS files and return them as a tls config block.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - dict: tls block with ca_file/cert_file/key_file paths. Contents are
        real, parseable PEM material (the backend validates contents at
        parse time).
    """
    return write_tls_material(tmp_path)


def test_constructor_tls_kwargs_mariadb_driver(
    fake_mysql_driver, fake_mariadb_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: tls block maps to ssl_* kwargs for the mariadb driver.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - fake_mariadb_driver: fixture installing fake mariadb driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts default mariadb driver receives ssl_ca/ssl_cert/ssl_key
        and explicit ssl_verify_cert.
    """
    files = _tls_files(tmp_path)
    backend = _make_backend(tls=dict(files), connect_kwargs=None)
    conn = backend._conn  # type: ignore[attr-defined]
    assert isinstance(conn, _FakeConn)
    assert backend._driver is fake_mariadb_driver  # type: ignore[attr-defined]
    assert conn.kwargs["ssl_ca"] == files["ca_file"]
    assert conn.kwargs["ssl_cert"] == files["cert_file"]
    assert conn.kwargs["ssl_key"] == files["key_file"]
    assert conn.kwargs["ssl_verify_cert"] is True
    # verify_identity defaults to true, but the mariadb driver has no
    # ssl_verify_identity keyword, so Foghorn skips it with a warning.
    assert "ssl_verify_identity" not in conn.kwargs


def test_constructor_tls_kwargs_mysql_connector_driver(
    fake_mysql_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: tls block maps to ssl_* kwargs for mysql-connector-python.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts the connector driver receives the same ssl_* kwargs and
        that ssl_verify_identity defaults on for the capable driver.
    """
    files = _tls_files(tmp_path)
    backend = _make_backend(tls=dict(files), connect_kwargs=None, driver="mysql-connector-python")
    conn = backend._conn  # type: ignore[attr-defined]
    assert isinstance(conn, _FakeConn)
    assert backend._driver is fake_mysql_driver  # type: ignore[attr-defined]
    assert conn.kwargs["ssl_ca"] == files["ca_file"]
    assert conn.kwargs["ssl_cert"] == files["cert_file"]
    assert conn.kwargs["ssl_key"] == files["key_file"]
    assert conn.kwargs["ssl_verify_cert"] is True
    # verify_identity defaults to true; the connector driver accepts it.
    assert conn.kwargs["ssl_verify_identity"] is True


def test_constructor_tls_verify_identity_skipped_for_mariadb_driver(
    fake_mysql_driver, fake_mariadb_driver, tmp_path, caplog
) -> None:  # type: ignore[no-untyped-def]
    """Brief: verify_identity is skipped for the mariadb driver with a warning.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - fake_mariadb_driver: fixture installing fake mariadb driver.
      - tmp_path: pytest temporary directory fixture.
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts ssl_verify_identity is omitted (the mariadb driver has
        no such keyword) and a capability warning logs instead.
    """
    files = _tls_files(tmp_path)
    files["verify_identity"] = True
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.mysql_tls"):
        backend = _make_backend(tls=files, connect_kwargs=None)
    conn = backend._conn  # type: ignore[attr-defined]
    assert isinstance(conn, _FakeConn)
    assert backend._driver is fake_mariadb_driver  # type: ignore[attr-defined]
    assert "ssl_verify_identity" not in conn.kwargs
    assert conn.kwargs["ssl_verify_cert"] is True
    assert any(
        r.levelno == logging.WARNING and "does not support hostname verification" in r.getMessage()
        for r in caplog.records
    )


def test_constructor_tls_verify_identity_opt_in_mysql_connector_driver(
    fake_mysql_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: verify_identity=true maps to ssl_verify_identity for the connector.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ssl_verify_identity=True reaches the connect kwargs.
    """
    files = _tls_files(tmp_path)
    files["verify_identity"] = True
    backend = _make_backend(tls=files, connect_kwargs=None, driver="mysql-connector-python")
    conn = backend._conn  # type: ignore[attr-defined]
    assert isinstance(conn, _FakeConn)
    assert backend._driver is fake_mysql_driver  # type: ignore[attr-defined]
    assert conn.kwargs["ssl_verify_identity"] is True


def test_constructor_tls_verify_false_maps_explicitly(
    fake_mysql_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: verify=false maps to ssl_verify_cert=False explicitly.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts the false flag is passed through rather than defaulted.
    """
    files = _tls_files(tmp_path)
    files["verify"] = False
    backend = _make_backend(tls=files, connect_kwargs=None)
    conn = backend._conn  # type: ignore[attr-defined]
    assert conn.kwargs["ssl_verify_cert"] is False
    assert conn.kwargs["ssl_ca"] == files["ca_file"]


def test_constructor_tls_takes_precedence_over_connect_kwargs(
    fake_mysql_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: explicit tls fields win over conflicting connect_kwargs.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts tls ssl_ca overrides a connect_kwargs ssl_ca value.
    """
    files = _tls_files(tmp_path)
    backend = _make_backend(tls=files, connect_kwargs={"ssl_ca": "ignored.pem", "autocommit": True})
    conn = backend._conn  # type: ignore[attr-defined]
    assert conn.kwargs["ssl_ca"] == files["ca_file"]
    assert conn.kwargs["autocommit"] is True


def test_constructor_tls_missing_file_raises(
    fake_mysql_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: a missing ca_file raises ValueError naming the tls field.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts the load-time error mentions tls.ca_file.
    """
    missing = str(tmp_path / "nope.pem")
    with pytest.raises(ValueError, match=r"tls\.ca_file"):
        _make_backend(tls={"ca_file": missing}, connect_kwargs=None)


def test_constructor_tls_cert_without_key_raises(
    fake_mysql_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: cert_file without key_file raises a clear XOR error.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts the error requires cert_file and key_file together.
    """
    files = _tls_files(tmp_path)
    del files["key_file"]
    with pytest.raises(ValueError, match=r"cert_file.*key_file"):
        _make_backend(tls=files, connect_kwargs=None)


def test_constructor_tls_allow_insecure_with_material_keeps_ssl_kwargs(
    fake_mysql_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: allow_insecure alongside TLS material still passes ssl kwargs.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts configured material wins over the plaintext opt-out.
    """
    files = _tls_files(tmp_path)
    files["allow_insecure"] = True
    backend = _make_backend(tls=files, connect_kwargs=None)
    conn = backend._conn  # type: ignore[attr-defined]
    assert isinstance(conn, _FakeConn)
    assert conn.kwargs["ssl_ca"] == files["ca_file"]
    assert conn.kwargs["ssl_cert"] == files["cert_file"]
    assert conn.kwargs["ssl_key"] == files["key_file"]
    assert conn.kwargs["ssl_verify_cert"] is True


def test_constructor_tls_empty_block_raises(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: An empty tls block is a config mistake and raises.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.

    Outputs:
      - None; asserts ValueError.
    """
    with pytest.raises(ValueError, match="tls block is empty"):
        _make_backend(tls={}, connect_kwargs=None)


def test_constructor_tls_unknown_option_raises(
    fake_mysql_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: Unknown tls keys raise instead of being silently dropped.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError naming the unknown option.
    """
    files = _tls_files(tmp_path)
    files["server_name"] = "db.example"
    with pytest.raises(ValueError, match="unknown tls option"):
        _make_backend(tls=files, connect_kwargs=None)


def test_constructor_tls_non_mapping_raises(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: A non-mapping tls value raises with the allowed keys named.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.

    Outputs:
      - None; asserts ValueError.
    """
    with pytest.raises(ValueError, match="tls must be a mapping"):
        _make_backend(tls="yes", connect_kwargs=None)


def test_constructor_tls_verify_non_bool_raises(
    fake_mysql_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: A non-boolean verify raises instead of coercing silently.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError.
    """
    files = _tls_files(tmp_path)
    files["verify"] = "true"
    with pytest.raises(ValueError, match=r"tls\.verify must be true or false"):
        _make_backend(tls=files, connect_kwargs=None)


def test_constructor_without_tls_passes_no_ssl_kwargs(
    fake_mysql_driver,
) -> None:  # type: ignore[no-untyped-def]
    """Brief: no tls block passes no TLS kwargs (behavior unchanged).

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.

    Outputs:
      - None; asserts no ssl_* keys are present in connect kwargs.
    """
    backend = _make_backend(tls={"allow_insecure": True}, connect_kwargs=None)
    conn = backend._conn  # type: ignore[attr-defined]
    assert not any(key.startswith("ssl_") for key in conn.kwargs)


def test_constructor_logs_info_when_tls_enabled(
    fake_mysql_driver, tmp_path, caplog
) -> None:  # type: ignore[no-untyped-def]
    """Brief: INFO is logged after connect when TLS is enabled.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts the INFO record names CA, client cert, and verify state.
    """
    files = _tls_files(tmp_path)
    with caplog.at_level(logging.INFO, logger="foghorn.plugins.querylog.mysql_mariadb"):
        _make_backend(tls=files, connect_kwargs=None)

    info_records = [r for r in caplog.records if r.levelno == logging.INFO]
    assert any(
        "TLS enabled" in r.getMessage()
        and "ca_file" in r.getMessage()
        and "cert_file" in r.getMessage()
        and "verify=true" in r.getMessage()
        for r in info_records
    )


def test_constructor_logs_warn_without_tls(
    fake_mysql_driver, caplog
) -> None:  # type: ignore[no-untyped-def]
    """Brief: WARN is logged when tls.allow_insecure permits plaintext.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts a WARN record mentioning without TLS + allow_insecure.
    """
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.querylog.mysql_mariadb"):
        _make_backend(tls={"allow_insecure": True}, connect_kwargs=None)

    assert any(
        r.levelno == logging.WARNING
        and "without TLS" in r.getMessage()
        and "allow_insecure" in r.getMessage()
        for r in caplog.records
    )


def test_constructor_missing_tls_raises(fake_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: Missing tls block fails closed.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.

    Outputs:
      - None; asserts ValueError.
    """
    with pytest.raises(ValueError, match="tls is required"):
        MySqlStatsStore(
            host="**********",
            port=3307,
            user="user",
            password="pw",
            database="db",
            async_logging=False,
        )


def test_backend_config_tls_survives_signature_filter(
    fake_mysql_driver, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """Brief: a tls block in backend config survives _build_backend_from_config.

    Inputs:
      - fake_mysql_driver: fixture installing fake connector driver.
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts the constructed backend's connection kwargs carry the
        ssl_* values, proving the signature filter did not drop 'tls'.
    """
    from foghorn.plugins.querylog import _build_backend_from_config
    from foghorn.plugins.querylog.base import StatsStoreBackendConfig

    files = _tls_files(tmp_path)
    cfg = StatsStoreBackendConfig(
        name="primary-mysql",
        backend="mysql",
        config={
            "host": "127.0.0.42",
            "port": 3307,
            "user": "user",
            "password": "pw",
            "database": "db",
            "tls": dict(files),
        },
    )
    backend = _build_backend_from_config(cfg)
    conn = backend._conn  # type: ignore[attr-defined]
    assert isinstance(conn, _FakeConn)
    assert conn.kwargs["ssl_ca"] == files["ca_file"]
    assert conn.kwargs["ssl_cert"] == files["cert_file"]
    assert conn.kwargs["ssl_key"] == files["key_file"]
    assert conn.kwargs["ssl_verify_cert"] is True
