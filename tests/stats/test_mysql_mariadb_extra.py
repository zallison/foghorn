"""
Brief: Coverage gap tests for the MySQL/MariaDB query-log backend.

Inputs:
  - None

Outputs:
  - None (pytest assertions)
"""

from __future__ import annotations

import builtins
import sys
import time
import types
from typing import Any

import pytest

from foghorn.plugins.querylog.mysql_mariadb import MySqlStatsStore


class _GapCursor:
    """Brief: In-memory cursor covering the SQL subset used by gap tests.

    Inputs:
      - conn: owning _GapConn instance.

    Outputs:
      - Cursor with execute(), fetchone(), iteration and a rowcount attribute.
    """

    def __init__(self, conn: _GapConn) -> None:
        self._conn = conn
        self._rows: list[tuple[Any, ...]] = []
        self._idx = 0
        self.rowcount = 0

    def execute(
        self, sql: str, params: tuple[Any, ...] | list[Any] | None = None
    ) -> None:
        """Brief: Route the statement to the matching fake handler.

        Inputs:
          - sql: SQL statement text.
          - params: optional bind parameters.

        Outputs:
          - None; row buffer and rowcount are updated for fetch/iteration.
        """

        if params is None:
            params = []
        else:
            params = list(params)

        self._rows = []
        self._idx = 0
        self.rowcount = 0
        s = " ".join(sql.split()).lower()
        self._conn.executed.append((s, tuple(params)))

        if s.startswith("create table"):
            return

        if s.startswith("insert into counts"):
            scope, key, value = params[:3]
            if "value + values(value)" in s:
                old = int(self._conn.counts.get((scope, key), 0))
                self._conn.counts[(scope, key)] = old + int(value)
            else:
                self._conn.counts[(scope, key)] = int(value)
            return

        if s.startswith("select 1 from counts"):
            self._rows = [(1,)] if self._conn.counts else []
            return

        if s.startswith("select scope, key, value from counts"):
            self._rows = [
                (scope, key, value) for (scope, key), value in self._conn.counts.items()
            ]
            return

        if s.startswith("insert into query_log"):
            self._conn.query_log_rows += 1
            return

        if s.startswith("select 1 from query_log"):
            self._rows = [(1,)] if self._conn.query_log_rows > 0 else []
            return

        if "octet_length" in s:
            self._rows = [(self._conn.total_bytes, self._conn.total_rows)]
            return

        if "count(1) from query_log" in s:
            self._rows = [(self._conn.count_value,)]
            return

        if s.startswith("select ts, id from query_log"):
            self._rows = [self._conn.cutoff_row] if self._conn.cutoff_row else []
            return

        if s.startswith("delete from query_log"):
            self.rowcount = self._conn.next_delete_rowcount()
            return

        if s.startswith("optimize table"):
            self._conn.optimize_calls += 1
            return

        if s.startswith("select id, ts, client_ip, name, qtype, upstream_id"):
            self._rows = list(self._conn.select_rows)
            return

        if "group by bucket, group_value order by bucket" in s:
            self._rows = list(self._conn.aggregate_rows_group)
            return

        if "group by bucket order by bucket" in s:
            self._rows = list(self._conn.aggregate_rows_nogroup)
            return

        if s.startswith("select 1"):
            self._rows = [(1,)]
            return

    def fetchone(self) -> tuple[Any, ...] | None:
        """Brief: Return the next buffered row, if any.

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

    def __iter__(self):
        """Iterate over buffered rows for ``for row in cursor`` usages."""

        return iter(self._rows)


class _GapConn:
    """Brief: In-memory connection with scripted result state for gap tests.

    Inputs:
      - kwargs: connection keyword arguments (recorded for assertions).

    Outputs:
      - Connection with cursor(), commit(), close() and result scripting.
    """

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = dict(kwargs)
        self.closed = False
        self.commit_calls = 0
        self.counts: dict[tuple[str, str], int] = {}
        self.query_log_rows: int = 0
        self.executed: list[tuple[str, tuple[Any, ...]]] = []
        self.count_value: int = 0
        self.cutoff_row: tuple[float, int] | None = None
        self.total_bytes: int = 0
        self.total_rows: int = 0
        self.select_rows: list[tuple[Any, ...]] = []
        self.aggregate_rows_group: list[tuple[Any, str | None, Any]] = []
        self.aggregate_rows_nogroup: list[tuple[Any, Any]] = []
        self.optimize_calls: int = 0
        self._delete_rowcounts: list[int] = []

    def cursor(self) -> _GapCursor:
        """Brief: Return a new cursor bound to this connection.

        Inputs:
          - None.

        Outputs:
          - _GapCursor instance.
        """

        return _GapCursor(self)

    def commit(self) -> None:
        """Brief: Count commits made by the backend.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        self.commit_calls += 1

    def close(self) -> None:
        """Brief: Mark the connection as closed.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        self.closed = True

    def next_delete_rowcount(self) -> int:
        """Brief: Pop the next scripted DELETE rowcount, else zero.

        Inputs:
          - None.

        Outputs:
          - Integer rowcount for the next DELETE statement.
        """

        if self._delete_rowcounts:
            return self._delete_rowcounts.pop(0)
        return 0


@pytest.fixture
def gap_mysql_driver(monkeypatch: pytest.MonkeyPatch):
    """Brief: Install a fake mysql.connector returning _GapConn objects.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - types.ModuleType for mysql.connector installed into sys.modules.
    """

    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):  # type: ignore[no-untyped-def]
        if name == "mariadb":
            raise ModuleNotFoundError(name)
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    driver_mod = types.ModuleType("mysql.connector")

    def _connect(**kwargs: Any) -> _GapConn:
        return _GapConn(**kwargs)

    driver_mod.connect = _connect  # type: ignore[attr-defined]

    mysql_pkg = types.ModuleType("mysql")
    mysql_pkg.connector = driver_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "mysql", mysql_pkg)
    monkeypatch.setitem(sys.modules, "mysql.connector", driver_mod)
    return driver_mod


def _make_backend(**kwargs: Any) -> MySqlStatsStore:
    """Brief: Construct a backend with standard params over the fake driver.

    Inputs:
      - **kwargs: extra constructor kwargs forwarded to MySqlStatsStore.

    Outputs:
      - MySqlStatsStore instance backed by an in-memory _GapConn.
    """

    base: dict[str, Any] = {
        "host": "127.0.0.42",
        "port": 3307,
        "user": "user",
        "password": "pw",
        "database": "db",
        "async_logging": False,
    }
    base.update(kwargs)
    return MySqlStatsStore(**base)


def test_constructor_max_logging_queue_fallback(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: An unusable max_logging_queue falls back to the default.

    Inputs:
      - gap_mysql_driver: fake driver fixture.

    Outputs:
      - None; asserts the internal queue size is the default 16384.
    """

    plugin = _make_backend(max_logging_queue="not-an-int")
    assert plugin._max_logging_queue == 16384


def test_batch_flush_branches(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: Batching flushes at thresholds and no-ops when idle.

    Inputs:
      - gap_mysql_driver: fake driver fixture.

    Outputs:
      - None; asserts disabled/idle/threshold flush behaviour.
    """

    off = _make_backend(batch_writes=False)
    off._maybe_flush_locked()
    assert not any(s.startswith("insert") for (s, _p) in off._conn.executed)

    on = _make_backend(batch_writes=True, batch_max_size=100)
    on._maybe_flush_locked()
    assert not any(s.startswith("insert") for (s, _p) in on._conn.executed)
    on._flush_locked()

    tight = _make_backend(batch_writes=True, batch_max_size=1)
    tight.increment_count("totals", "queries", 1)
    assert tight._conn.counts[("totals", "queries")] == 1


def test_validate_connection_delegates_to_health_check(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: validate_connection returns the health_check result.

    Inputs:
      - gap_mysql_driver: fake driver fixture.

    Outputs:
      - None; asserts True for the reachable fake backend.
    """

    plugin = _make_backend()
    assert plugin.validate_connection() is True


def test_async_logging_fallback_paths(monkeypatch, gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: Async counters and query log rows fall back when queued.

    Inputs:
      - monkeypatch: disables the BaseStatsStore worker.
      - gap_mysql_driver: fake driver fixture.

    Outputs:
      - None; asserts synchronous SQL executed for both async entry points.
    """

    plugin = _make_backend(async_logging=True)

    def _boom() -> None:
        raise RuntimeError("worker disabled")

    monkeypatch.setattr(plugin, "_ensure_worker", _boom)

    plugin.increment_count("totals", "queries", 2)
    plugin.insert_query_log(
        1.5,
        "10.0.0.1",
        "example.",
        "A",
        None,
        "NOERROR",
        "ok",
        None,
        "1.2.3.4",
        "{}",
    )
    assert plugin._conn.counts[("totals", "queries")] == 2
    assert plugin._conn.query_log_rows == 1


def test_apply_query_log_retention_prunes_all_limits(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: Retention prunes by age, records, bytes and optimizes after.

    Inputs:
      - gap_mysql_driver: fake driver fixture with scripted results.

    Outputs:
      - None; asserts each prune statement ran and OPTIMIZE TABLE executed.
    """

    plugin = _make_backend(
        retention_days=1.0,
        retention_max_records=5,
        retention_max_bytes=1000,
        retention_prune_every_n_inserts=1,
        retention_optimize_on_prune=True,
    )
    conn = plugin._conn
    conn.cutoff_row = (100.0, 7)
    conn.total_bytes = 5000
    conn.total_rows = 10
    conn._delete_rowcounts = [2, 1, 3]

    plugin._apply_query_log_retention()

    statements = [s for (s, _p) in conn.executed]
    assert any("delete from query_log where ts <" in s for s in statements)
    assert any("order by ts desc, id desc limit 1 offset" in s for s in statements)
    assert any("octet_length" in s for s in statements)
    assert conn.optimize_calls == 1
    assert conn.commit_calls >= 2


def test_apply_query_log_retention_optimize_disabled(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: Retention without optimize_on_prune skips OPTIMIZE TABLE.

    Inputs:
      - gap_mysql_driver: fake driver fixture with one scripted delete.

    Outputs:
      - None; asserts a changed prune still skips table optimization.
    """

    plugin = _make_backend(
        retention_max_records=5,
        retention_prune_every_n_inserts=1,
        retention_optimize_on_prune=False,
    )
    plugin._conn.cutoff_row = (100.0, 7)
    plugin._conn._delete_rowcounts = [1]

    plugin._apply_query_log_retention()
    assert plugin._conn.optimize_calls == 0


def test_maybe_optimize_interval_gate(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: Optimize respects the interval gate and bad timestamps.

    Inputs:
      - gap_mysql_driver: fake driver fixture.

    Outputs:
      - None; asserts gating on recent, stale and unparsable timestamps.
    """

    plugin = _make_backend(
        retention_optimize_on_prune=True,
        retention_optimize_interval_seconds=3600.0,
    )
    now = time.time()

    plugin._retention_last_optimize_ts = now
    plugin._maybe_optimize_query_log_table(now_ts=now)
    assert plugin._conn.optimize_calls == 0

    plugin._retention_last_optimize_ts = now - 7200.0
    plugin._maybe_optimize_query_log_table(now_ts=now)
    assert plugin._conn.optimize_calls == 1

    other = _make_backend(
        retention_optimize_on_prune=True,
        retention_optimize_interval_seconds=3600.0,
    )
    other._retention_last_optimize_ts = "not-a-number"
    other._maybe_optimize_query_log_table(now_ts=now)
    assert other._conn.optimize_calls == 1


def test_supports_query_log_clear(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: The MySQL backend always advertises filtered clears.

    Inputs:
      - gap_mysql_driver: fake driver fixture.

    Outputs:
      - None; asserts supports_query_log_clear() is True.
    """

    plugin = _make_backend()
    assert plugin.supports_query_log_clear() is True


def test_append_optional_text_filter_branches() -> None:
    """Brief: The text filter helper skips absent and blank values.

    Inputs:
      - None; direct static-method calls with varied raw filters.

    Outputs:
      - None; asserts where/params/normalized updates per branch.
    """

    helper = MySqlStatsStore._append_optional_text_filter
    where: list[str] = []
    params: list[Any] = []
    normalized: dict[str, Any] = {}

    helper(
        {},
        "qname",
        where=where,
        params=params,
        normalized=normalized,
        clause="name = %s",
        normalizer=str.strip,
    )
    assert where == [] and params == [] and normalized == {}

    helper(
        {"qname": "   "},
        "qname",
        where=where,
        params=params,
        normalized=normalized,
        clause="name = %s",
        normalizer=str.strip,
    )
    assert where == [] and params == []

    helper(
        {"qname": " Example. "},
        "qname",
        where=where,
        params=params,
        normalized=normalized,
        clause="name = %s",
        normalizer=str.strip,
    )
    assert where == ["name = %s"]
    assert params == ["Example."]
    assert normalized["qname"] == "Example."


def test_clear_query_log_filters_and_dry_run(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: clear_query_log builds filters, deletes matches and honours dry runs.

    Inputs:
      - gap_mysql_driver: fake driver fixture with scripted counts.

    Outputs:
      - None; asserts matched/deleted counts and normalized filters.
    """

    plugin = _make_backend()
    conn = plugin._conn
    conn.count_value = 3
    conn._delete_rowcounts = [3]

    result = plugin.clear_query_log(
        filters={
            "before_ts": 1234.5,
            "client_ip": "10.0.0.1",
            "qname": "Example.",
            "qtype": "a",
            "rcode": "noerror",
            "status": "OK",
        }
    )
    assert result["matched"] == 3
    assert result["deleted"] == 3
    assert result["dry_run"] is False
    assert result["filters"]["qtype"] == "A"
    assert result["filters"]["rcode"] == "NOERROR"
    assert result["filters"]["status"] == "ok"

    conn._delete_rowcounts = []
    dry = plugin.clear_query_log(filters={"client_ip": "10.0.0.1"}, dry_run=True)
    assert dry["matched"] == 3
    assert dry["deleted"] == 0
    assert dry["dry_run"] is True

    conn.count_value = 0
    empty = plugin.clear_query_log()
    assert empty["matched"] == 0
    assert empty["deleted"] == 0
    assert empty["filters"] == {}


def test_select_query_log_all_filters(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: select_query_log applies every filter and parses result JSON.

    Inputs:
      - gap_mysql_driver: fake driver fixture with one scripted row.

    Outputs:
      - None; asserts pagination metadata and item fields.
    """

    plugin = _make_backend()
    conn = plugin._conn
    conn.count_value = 1
    conn.select_rows = [
        (
            1,
            100.0,
            "10.0.0.1",
            "example.",
            "A",
            "8.8.8.8:53",
            "NOERROR",
            "ok",
            None,
            "1.2.3.4",
            '{"source": "cache", "ede_code": 3}',
        )
    ]

    result = plugin.select_query_log(
        client_ip="10.0.0.1",
        qtype="a",
        qname="example.",
        rcode="noerror",
        status="ok",
        source="cache",
        ede_code="3",
        start_ts=0.0,
        end_ts=200.0,
        page=1,
        page_size=10,
    )
    assert result["total"] == 1
    assert result["items"][0]["qname"] == "example."
    assert result["items"][0]["result"] == {"source": "cache", "ede_code": 3}

    conn.count_value = 0
    plugin.select_query_log(ede_code="not-a-number")
    plugin.select_query_log(ede_code="-1")


def test_aggregate_query_log_counts_filters_and_bad_rows(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: Aggregation applies filters and skips unparsable bucket rows.

    Inputs:
      - gap_mysql_driver: fake driver fixture with one bad row per query.

    Outputs:
      - None; asserts grouped and ungrouped results omit bad rows.
    """

    plugin = _make_backend()
    conn = plugin._conn
    conn.aggregate_rows_group = [(0.0, "10.0.0.1", 5), ("bad", "10.0.0.2", 9)]

    grouped = plugin.aggregate_query_log_counts(
        0.0,
        3600.0,
        60,
        client_ip="10.0.0.1",
        qtype="a",
        qname="example.",
        rcode="noerror",
        group_by="client_ip",
    )
    assert len(grouped["items"]) == 1
    assert grouped["items"][0]["group"] == "10.0.0.1"
    assert grouped["items"][0]["count"] == 5

    conn.aggregate_rows_nogroup = [("bad", 5), (0.0, 3)]
    nogroup = plugin.aggregate_query_log_counts(0.0, 3600.0, 60)
    counts = {item["bucket"]: item["count"] for item in nogroup["items"]}
    assert len(counts) == 60
    assert counts[0] == 3
    assert counts[1] == 0


def test_aggregate_query_log_counts_bucket_limit_rejected(gap_mysql_driver) -> None:  # type: ignore[no-untyped-def]
    """Brief: An oversized bucket window is rejected with empty items.

    Inputs:
      - gap_mysql_driver: fake driver fixture.

    Outputs:
      - None; asserts empty items for a window beyond the bucket cap.
    """

    plugin = _make_backend()
    result = plugin.aggregate_query_log_counts(0.0, 30000.0, 1)
    assert result["items"] == []
