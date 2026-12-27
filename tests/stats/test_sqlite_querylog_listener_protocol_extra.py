"""Brief: Tests for listener_id/protocol in the sqlite query-log backend.

Covers schema columns, insert/select round-trip (including the top-level
``source`` key), the listener_id/protocol filters, and aggregate group_by.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from foghorn.plugins.querylog.sqlite import SqliteStatsStore

# Deterministic ordering base; rows are 10 s apart inside one bucket window.
BASE = 1700000000.0


def _insert(
    store: SqliteStatsStore,
    ts: float,
    client_ip: str,
    name: str,
    listener_id: str,
    protocol: str,
    source: str,
) -> None:
    """Brief: Insert one query-log row with listener identity and source.

    Inputs:
      - store: SqliteStatsStore under test.
      - ts/client_ip/name: Row coordinates.
      - listener_id/protocol: Listener bind address and transport name.
      - source: result.source label stored inside result_json.

    Outputs:
      - None.
    """

    store.insert_query_log(
        ts=ts,
        client_ip=client_ip,
        name=name,
        qtype="A",
        upstream_id=None,
        rcode="NOERROR",
        status="ok",
        error=None,
        first=None,
        result_json=json.dumps(
            {
                "source": source,
                "listener": protocol,
                "listener_id": listener_id,
                "protocol": protocol,
            }
        ),
        latency_ms=1.0,
        listener_id=listener_id,
        protocol=protocol,
    )


def _rows(store: SqliteStatsStore) -> None:
    """Brief: Insert the canonical four-row fixture set.

    Inputs:
      - store: SqliteStatsStore under test.

    Outputs:
      - None; inserts udp/udp/doh/tcp rows across two listeners.
    """

    _insert(store, BASE, "192.0.2.1", "a.example", "127.0.0.1:53", "udp", "upstream")
    _insert(
        store, BASE + 10, "192.0.2.2", "b.example", "127.0.0.1:8153", "doh", "cache"
    )
    _insert(
        store,
        BASE + 20,
        "192.0.2.3",
        "c.example",
        "127.0.0.1:5353",
        "tcp",
        "pre_plugin",
    )
    _insert(
        store, BASE + 30, "192.0.2.4", "d.example", "127.0.0.1:53", "udp", "upstream"
    )


def test_schema_has_listener_id_and_protocol(tmp_path: Path) -> None:
    """Brief: Fresh databases create query_log with the new columns.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts both columns exist on a brand-new store.
    """

    store = SqliteStatsStore(db_path=str(tmp_path / "stats.db"))
    try:
        conn = sqlite3.connect(tmp_path / "stats.db")
        try:
            cols = [str(row[1]) for row in conn.execute("PRAGMA table_info(query_log)")]
        finally:
            conn.close()
    finally:
        store.close()

    assert "listener_id" in cols
    assert "protocol" in cols


def test_select_returns_listener_protocol_and_source_keys(tmp_path: Path) -> None:
    """Brief: select_query_log exposes listener_id/protocol/source top-level.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts every item carries the three keys with the stored values.
    """

    store = SqliteStatsStore(db_path=str(tmp_path / "stats.db"))
    try:
        _rows(store)
        time.sleep(0.8)  # let the async worker drain

        res = store.select_query_log(page=1, page_size=10)
        assert res.total == 4
        for item in res.items:
            assert "listener_id" in item
            assert "protocol" in item
            assert "source" in item

        protos = sorted(item["protocol"] for item in res.items)
        assert protos == ["doh", "tcp", "udp", "udp"]
        sources = sorted(item["source"] for item in res.items)
        assert sources == ["cache", "pre_plugin", "upstream", "upstream"]
    finally:
        store.close()


def test_select_filters_by_protocol_case_insensitively(tmp_path: Path) -> None:
    """Brief: the protocol filter matches stored rows regardless of case.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts udp and UDP both select the two udp rows.
    """

    store = SqliteStatsStore(db_path=str(tmp_path / "stats.db"))
    try:
        _rows(store)
        time.sleep(0.8)

        lower = store.select_query_log(protocol="udp", page=1, page_size=10)
        assert lower.total == 2
        assert all(item["protocol"] == "udp" for item in lower.items)

        upper = store.select_query_log(protocol="UDP", page=1, page_size=10)
        assert upper.total == 2
    finally:
        store.close()


def test_select_filters_by_listener_id_exact(tmp_path: Path) -> None:
    """Brief: the listener_id filter matches the exact host:port value.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts a single doh row matches and a combined filter works.
    """

    store = SqliteStatsStore(db_path=str(tmp_path / "stats.db"))
    try:
        _rows(store)
        time.sleep(0.8)

        doh = store.select_query_log(listener_id="127.0.0.1:8153", page=1, page_size=10)
        assert doh.total == 1
        assert doh.items[0]["protocol"] == "doh"

        combo = store.select_query_log(
            protocol="udp", listener_id="127.0.0.1:53", page=1, page_size=10
        )
        assert combo.total == 2
    finally:
        store.close()


def test_aggregate_group_by_protocol_and_listener(tmp_path: Path) -> None:
    """Brief: aggregate supports group_by on protocol and listener_id.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts grouped counts and a filtered grouped aggregate.
    """

    store = SqliteStatsStore(db_path=str(tmp_path / "stats.db"))
    try:
        _rows(store)
        time.sleep(0.8)

        agg = store.aggregate_query_log_counts(
            start_ts=BASE - 1,
            end_ts=BASE + 100,
            interval_seconds=3600,
            group_by="protocol",
        )
        grouped: dict[str, Any] = {}
        for item in agg.items:
            grouped[str(item.get("group"))] = item.get("count")
        assert grouped == {"udp": 2, "doh": 1, "tcp": 1}

        agg_listener = store.aggregate_query_log_counts(
            start_ts=BASE - 1,
            end_ts=BASE + 100,
            interval_seconds=3600,
            protocol="udp",
            group_by="listener_id",
        )
        grouped_listener = {}
        for item in agg_listener.items:
            grouped_listener[str(item.get("group"))] = item.get("count")
        assert grouped_listener == {"127.0.0.1:53": 2}
    finally:
        store.close()


def test_aggregate_filters_by_listener_id(tmp_path: Path) -> None:
    """Brief: dense aggregate honors the listener_id filter.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts only the doh listener's row is counted.
    """

    store = SqliteStatsStore(db_path=str(tmp_path / "stats.db"))
    try:
        _rows(store)
        time.sleep(0.8)

        agg = store.aggregate_query_log_counts(
            start_ts=BASE - 1,
            end_ts=BASE + 100,
            interval_seconds=3600,
            listener_id="127.0.0.1:8153",
        )
        total_count = sum(int(item.get("count", 0)) for item in agg.items)
        assert total_count == 1
    finally:
        store.close()
