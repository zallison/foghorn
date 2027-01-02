"""Brief: Guard coverage for /api/v1/query_log/top and admin query_log/compact.

The top endpoint must degrade to a disabled payload (like the plugin activity
route) when the attached store lacks the top-list methods, instead of raising
AttributeError -> HTTP 500. The compact endpoint must gate on the sqlite
capability (``_conn``/``_lock`` with a sqlite3-style ``execute``) instead of
the legacy class name, so the production SqliteStatsStore backend works.

Inputs:
  - None

Outputs:
  - None (pytest assertions)
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from foghorn.plugins.querylog import MultiStatsStore
from foghorn.plugins.querylog.sqlite import SqliteStatsStore
from foghorn.servers.webserver import RingBuffer, create_app
from foghorn.servers.webserver.admin_logic import (
    AdminLogicHttpError,
    execute_query_log_compact,
)
from foghorn.stats import StatsCollector
from tests.helpers.webserver_test_cfg import normalize_web_cfg_layout

_COMPACT_SQLITE_ONLY_DETAIL = "query_log compact is supported only for sqlite backend"


def _sqlite_store(tmp_path: Path, *, db_name: str = "stats.db", **kwargs: Any) -> SqliteStatsStore:
    """Brief: Build a fresh plugin sqlite stats store for one test.

    Inputs:
      - tmp_path: pytest temporary directory.
      - db_name: Database file name inside tmp_path (keeps tests isolated
        when a test builds more than one store).
      - kwargs: Extra SqliteStatsStore constructor options.

    Outputs:
      - SqliteStatsStore backed by a temp database file.

    Notes:
      - insert_query_log runs through the daemon background worker; callers
        must drain with _drain() before reading, and never close() straight
        after insert (the close would race the draining worker).
    """
    return SqliteStatsStore(db_path=str(tmp_path / db_name), **kwargs)


def _drain(store: SqliteStatsStore) -> None:
    """Brief: Wait until every queued insert has been written.

    Inputs:
      - store: SqliteStatsStore with queued insert operations.

    Outputs:
      - None once the op queue reports all tasks done.
    """
    q = getattr(store, "_op_queue", None)
    if q is not None:
        q.join()


def _row(store: SqliteStatsStore, **overrides: Any) -> None:
    """Brief: Insert one query-log row with defaults and overrides.

    Inputs:
      - store: SqliteStatsStore under test.
      - overrides: Query-log fields to override (name, status, latency_ms, ts).

    Outputs:
      - None
    """
    fields: dict[str, Any] = {
        "ts": time.time(),
        "client_ip": "192.168.88.30",
        "name": "example.com",
        "qtype": "A",
        "upstream_id": None,
        "rcode": "NOERROR",
        "status": "ok",
        "error": None,
        "first": None,
        "result_json": "{}",
        "latency_ms": 1.0,
    }
    fields.update(overrides)
    store.insert_query_log(**fields)


def _client_with_store(store: Any) -> TestClient:
    """Brief: Build a test client with a StatsCollector bound to one store.

    Inputs:
      - store: Stats backend instance (real or stub) to attach to the app.

    Outputs:
      - TestClient for an app whose stats_collector._store is the given store.
    """
    collector = StatsCollector(stats_store=store)
    app = create_app(
        stats=collector,
        config=normalize_web_cfg_layout({"webserver": {"enabled": True}}),
        log_buffer=RingBuffer(),
    )
    return TestClient(app, base_url="http://127.0.0.1")


def test_top_route_disabled_when_store_lacks_top_methods(tmp_path: Path) -> None:
    """Brief: Top endpoint degrades to disabled for stores without top methods.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None; asserts 200 + status=disabled for MultiStatsStore and a bare
        legacy-like stub instead of AttributeError -> HTTP 500.
    """

    store = _sqlite_store(tmp_path)
    multi = MultiStatsStore([store])
    client = _client_with_store(multi)

    resp = client.get("/api/v1/query_log/top", params={"kind": "blocked", "limit": 5})
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "disabled"
    assert data["kind"] == "blocked"
    assert data["limit"] == 5
    assert data["items"] == []
    assert data["server_time"]

    resp_slow = client.get("/api/v1/query_log/top", params={"kind": "slowest"})
    assert resp_slow.status_code == 200
    slow_data = resp_slow.json()
    assert slow_data["status"] == "disabled"
    assert slow_data["kind"] == "slowest"
    assert slow_data["items"] == []

    # A bare legacy-like store without any top methods degrades the same way.
    class _LegacyLikeStore:
        """Store shape without top-list methods (legacy stats store)."""

    client2 = _client_with_store(_LegacyLikeStore())
    resp2 = client2.get("/api/v1/query_log/top", params={"kind": "blocked"})
    assert resp2.status_code == 200
    assert resp2.json()["status"] == "disabled"
    assert resp2.json()["items"] == []


def test_top_route_disabled_when_no_store() -> None:
    """Brief: Top endpoint stays disabled when no stats collector is attached.

    Inputs:
      - None; app created with stats=None.

    Outputs:
      - None; asserts the existing disabled payload shape is unchanged and
        that invalid kind still fails validation with 400.
    """

    app = create_app(
        stats=None,
        config=normalize_web_cfg_layout({"webserver": {"enabled": True}}),
        log_buffer=RingBuffer(),
    )
    client = TestClient(app, base_url="http://127.0.0.1")

    resp = client.get("/api/v1/query_log/top", params={"kind": "blocked"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "disabled"
    assert data["kind"] == "blocked"
    assert data["limit"] == 25
    assert data["items"] == []

    resp_bad_kind = client.get("/api/v1/query_log/top", params={"kind": "bogus"})
    assert resp_bad_kind.status_code == 400


def test_top_route_returns_payload_for_sqlite_store(tmp_path: Path) -> None:
    """Brief: Top endpoint still serves the production sqlite backend.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None; asserts blocked/slowest items are returned for SqliteStatsStore,
        proving the capability guard does not over-reject capable stores.
    """

    store = _sqlite_store(tmp_path)
    _row(store, name="ads.example", status="deny_pre")
    _row(store, name="ads.example", status="deny_pre")
    slow_ts = time.time()
    _row(
        store,
        name="slow.example",
        status="error",
        rcode="NXDOMAIN",
        latency_ms=250.0,
        ts=slow_ts,
    )
    _drain(store)

    client = _client_with_store(store)

    resp = client.get("/api/v1/query_log/top", params={"kind": "blocked", "limit": 5})
    assert resp.status_code == 200
    data = resp.json()
    assert "status" not in data
    assert data["kind"] == "blocked"
    assert data["items"] == [{"name": "ads.example", "count": 2}]

    resp2 = client.get("/api/v1/query_log/top", params={"kind": "slowest", "limit": 5})
    assert resp2.status_code == 200
    data2 = resp2.json()
    assert data2["kind"] == "slowest"
    # The slowest list returns every row with recorded latency, ordered by
    # latency descending, so the 250ms row leads the two 1ms rows.
    items = data2["items"]
    assert len(items) == 3
    assert items[0]["qname"] == "slow.example"
    assert items[0]["latency_ms"] == 250.0
    assert items[0]["ts"] == slow_ts
    assert items[0]["timestamp"]
    assert [it["latency_ms"] for it in items] == [250.0, 1.0, 1.0]


def test_compact_accepts_real_sqlite_store(tmp_path: Path) -> None:
    """Brief: Compact works against the production SqliteStatsStore backend.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None; asserts dry-run and vacuum payloads for a batched store whose
        pending rows are flushed by the compact operation (regression: the old
        class-name gate always 400'd SqliteStatsStore).
    """

    store = _sqlite_store(tmp_path, batch_writes=True)
    for index in range(3):
        _row(store, name=f"row{index}.example", status="deny_pre")
    _drain(store)

    dry = execute_query_log_compact(store=store, mode="vacuum", dry_run=True)
    assert dry["status"] == "ok"
    assert dry["mode"] == "vacuum"
    assert dry["dry_run"] is True
    # The compact flushes pending batched writes before counting rows.
    assert dry["before_rows"] == 3
    assert dry["after_rows"] == 3

    real = execute_query_log_compact(store=store, mode="vacuum", dry_run=False)
    assert real["status"] == "ok"
    assert real["dry_run"] is False
    assert real["before_rows"] == 3
    assert real["after_rows"] == 3

    store.close()


def test_compact_route_ok_for_real_sqlite_store(tmp_path: Path) -> None:
    """Brief: POST /api/v1/admin/query_log/compact succeeds on sqlite backend.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None; asserts 200 + ok payload end-to-end through the admin route.
    """

    store = _sqlite_store(tmp_path)
    _row(store, name="a.example", status="deny_pre")
    _drain(store)

    client = _client_with_store(store)
    resp = client.post(
        "/api/v1/admin/query_log/compact",
        json={"mode": "vacuum", "dry_run": True},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["mode"] == "vacuum"
    assert data["dry_run"] is True
    assert data["before_rows"] == 1
    assert data["after_rows"] == 1


def test_compact_route_rejects_unsupported_store(tmp_path: Path) -> None:
    """Brief: Compact route keeps the 400 for genuinely unsupported backends.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None; asserts MultiStatsStore still gets 400 with the sqlite-only
        detail (existing error behavior preserved).
    """

    store = _sqlite_store(tmp_path, db_name="multi.db")
    client = _client_with_store(MultiStatsStore([store]))
    resp = client.post(
        "/api/v1/admin/query_log/compact",
        json={"mode": "vacuum", "dry_run": True},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"] == _COMPACT_SQLITE_ONLY_DETAIL


def test_compact_guard_rejects_unsupported_stores(tmp_path: Path) -> None:
    """Brief: Logic-level guards keep existing statuses for bad stores.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None; asserts 404 (no store), 400 (non-sqlite shapes and bad mode)
        and 500 (dropped sqlite connection) are preserved.
    """

    with pytest.raises(AdminLogicHttpError) as no_store:
        execute_query_log_compact(store=None, mode="vacuum", dry_run=True)
    assert no_store.value.status_code == 404

    with pytest.raises(AdminLogicHttpError) as bare:
        execute_query_log_compact(store=object(), mode="vacuum", dry_run=True)
    assert bare.value.status_code == 400
    assert bare.value.detail == _COMPACT_SQLITE_ONLY_DETAIL

    class _PgLikeStore:
        """Store whose connection lacks sqlite3-style execute()."""

        def __init__(self) -> None:
            self._conn = object()
            self._lock = threading.RLock()

    with pytest.raises(AdminLogicHttpError) as pg_like:
        execute_query_log_compact(store=_PgLikeStore(), mode="vacuum", dry_run=True)
    assert pg_like.value.status_code == 400
    assert pg_like.value.detail == _COMPACT_SQLITE_ONLY_DETAIL

    multi = MultiStatsStore([_sqlite_store(tmp_path, db_name="multi_guard.db")])
    with pytest.raises(AdminLogicHttpError) as multi_err:
        execute_query_log_compact(store=multi, mode="vacuum", dry_run=True)
    assert multi_err.value.status_code == 400
    assert multi_err.value.detail == _COMPACT_SQLITE_ONLY_DETAIL

    class _DroppedConnStore:
        """Sqlite-shaped store whose connection was dropped (None)."""

        def __init__(self) -> None:
            self._conn = None
            self._lock = threading.RLock()

    with pytest.raises(AdminLogicHttpError) as dropped:
        execute_query_log_compact(store=_DroppedConnStore(), mode="vacuum", dry_run=True)
    assert dropped.value.status_code == 500

    # Invalid mode still 400s before the backend gate is reached.
    with pytest.raises(AdminLogicHttpError) as bad_mode:
        execute_query_log_compact(
            store=_sqlite_store(tmp_path, db_name="mode.db"),
            mode="rebuild",
            dry_run=True,
        )
    assert bad_mode.value.status_code == 400
