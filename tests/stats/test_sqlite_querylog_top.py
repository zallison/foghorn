"""Brief: Tests for the query-log top-list store methods (sqlite backend).

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from foghorn.plugins.querylog.sqlite import SqliteStatsStore
from foghorn.servers.webserver.request_models import QueryLogTopParams


def _store(tmp_path: Path) -> SqliteStatsStore:
    """Brief: Build a fresh sqlite store for one test.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - SqliteStatsStore backed by a temp database file.

    Notes:
      - The store is never closed: insert_query_log runs through the daemon
        background worker, and closing races that worker (see the plugin
        activity tests for the same pattern).
    """
    return SqliteStatsStore(db_path=str(tmp_path / "stats.db"))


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
    fields: dict = {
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


def test_top_blocked_groups_orders_and_filters_statuses(tmp_path: Path) -> None:
    """Brief: Blocked names group, order by count and skip non-block statuses.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None
    """

    store = _store(tmp_path)
    _row(store, name="ads.example", status="deny_pre")
    _row(store, name="ads.example", status="deny_pre")
    _row(store, name="tracker.test", status="local_blocked")
    _row(store, name="troll.example", status="drop")
    _row(store, name="gate.example", status="refuse_any")
    _row(store, name="ok.example", status="ok")
    _row(store, name="cached.example", status="cache_hit")
    _row(store, name="over.example", status="override_pre")
    _drain(store)
    items = store.top_blocked_query_log(limit=10)["items"]
    assert [it["name"] for it in items] == [
        "ads.example",
        "gate.example",
        "tracker.test",
        "troll.example",
    ]
    assert items[0]["count"] == 2


def test_top_blocked_window_and_limit(tmp_path: Path) -> None:
    """Brief: Blocked top list honors the window bounds and the limit.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None
    """

    store = _store(tmp_path)
    now = time.time()
    _row(store, name="old.example", status="deny_pre", ts=now - 86400)
    _row(store, name="new.example", status="deny_pre", ts=now)
    _drain(store)
    res = store.top_blocked_query_log(start_ts=now - 3600, end_ts=now + 60, limit=1)
    assert [it["name"] for it in res["items"]] == ["new.example"]


def test_top_slow_orders_and_skips_missing_latency(tmp_path: Path) -> None:
    """Brief: Slowest queries sort by latency and exclude rows without it.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None
    """

    store = _store(tmp_path)
    _row(store, name="fast.example", latency_ms=1.5)
    _row(store, name="slow.example", latency_ms=950.25)
    _row(store, name="mid.example", latency_ms=42.0)
    _row(store, name="nolat.example", latency_ms=None)
    _drain(store)
    items = store.top_slow_query_log(limit=10)["items"]
    assert [it["name"] for it in items] == [
        "slow.example",
        "mid.example",
        "fast.example",
    ]
    assert items[0]["latency_ms"] == 950.25
    assert items[0]["qtype"] == "A"
    assert "server_id" in items[0]


def test_top_slow_window(tmp_path: Path) -> None:
    """Brief: Slowest query list honors the window bounds.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None
    """

    store = _store(tmp_path)
    now = time.time()
    _row(store, name="old.example", latency_ms=500.0, ts=now - 86400)
    _row(store, name="new.example", latency_ms=900.0, ts=now)
    _drain(store)
    res = store.top_slow_query_log(start_ts=now - 3600, end_ts=now + 60)
    assert [it["name"] for it in res["items"]] == ["new.example"]


def test_top_params_validate_kind_and_window() -> None:
    """Brief: QueryLogTopParams rejects unknown kinds and inverted windows.

    Inputs:
      - None

    Outputs:
      - None
    """

    params = QueryLogTopParams(kind="blocked", limit=10)
    assert params.kind == "blocked"
    assert params.limit == 10
    assert params.start is None
    with pytest.raises(ValueError):
        QueryLogTopParams(kind="nope")
    with pytest.raises(ValueError):
        QueryLogTopParams(kind="slowest", start="2026-12-17T00:00:00Z", end="2026-12-01T00:00:00Z")
