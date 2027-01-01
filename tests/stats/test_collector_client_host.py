"""Brief: Tests for StatsCollector client-host stamping in the query log.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import time
from typing import Any, Dict, List

from foghorn.stats import StatsCollector


class _CaptureStore:
    """Brief: Minimal stats store capturing insert_query_log kwargs.

    Inputs (constructor):
      - None

    Outputs:
      - _CaptureStore instance recording each insert_query_log call.
    """

    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []

    def insert_query_log(self, **kwargs: Any) -> None:
        self.calls.append(kwargs)


def _record(collector: StatsCollector, client_ip: str = "192.168.88.30") -> None:
    """Brief: Record one query through the collector.

    Inputs:
      - collector: StatsCollector under test.
      - client_ip: Client IP for the query.

    Outputs:
      - None
    """

    collector.record_query_result(
        client_ip=client_ip,
        qname="lemur.zaa",
        qtype="A",
        rcode="NOERROR",
        upstream_id=None,
        status="ok",
        error=None,
        first=None,
        result={},
    )


def test_provider_stamps_client_host() -> None:
    """Brief: The client_host_provider result is stamped on the row.

    Inputs:
      - None

    Outputs:
      - Asserts insert_query_log receives client_host="lemur.zaa".
    """

    store = _CaptureStore()
    collector = StatsCollector(
        stats_store=store,
        client_host_provider=lambda ip: ("lemur.zaa" if ip == "192.168.88.30" else None),
    )
    _record(collector)

    assert len(store.calls) == 1
    assert store.calls[0]["client_host"] == "lemur.zaa"


def test_resolve_client_hosts_false_disables_stamping() -> None:
    """Brief: resolve_client_hosts=False skips the provider entirely.

    Inputs:
      - None

    Outputs:
      - Asserts the provider is never called and client_host stays None.
    """

    store = _CaptureStore()
    calls: List[str] = []

    def _provider(ip: str):
        calls.append(ip)
        return "lemur.zaa"

    collector = StatsCollector(
        stats_store=store,
        client_host_provider=_provider,
        resolve_client_hosts=False,
    )
    _record(collector)

    assert calls == []
    assert len(store.calls) == 1
    assert store.calls[0]["client_host"] is None


def test_provider_exception_does_not_block_logging() -> None:
    """Brief: A raising provider still logs the row with client_host=None.

    Inputs:
      - None

    Outputs:
      - Asserts the row persists and the failure is swallowed.
    """

    store = _CaptureStore()

    def _boom(ip: str):
        raise RuntimeError("lookup exploded")

    collector = StatsCollector(stats_store=store, client_host_provider=_boom)
    _record(collector)

    assert len(store.calls) == 1
    assert store.calls[0]["client_host"] is None


def test_no_provider_leaves_client_host_none() -> None:
    """Brief: Without a provider, client_host is None (backward compatible).

    Inputs:
      - None

    Outputs:
      - Asserts the row persists with client_host=None.
    """

    store = _CaptureStore()
    collector = StatsCollector(stats_store=store)
    _record(collector)

    assert len(store.calls) == 1
    assert store.calls[0]["client_host"] is None


def test_provider_blank_results_normalize_to_none() -> None:
    """Brief: Whitespace-only provider results normalize to None.

    Inputs:
      - None

    Outputs:
      - Asserts blank/whitespace hostnames are stored as None while padded
        hostnames are stripped.
    """

    store = _CaptureStore()
    host = ["   "]
    collector = StatsCollector(
        stats_store=store,
        client_host_provider=lambda ip: host.pop(0),
    )
    _record(collector)
    assert len(store.calls) == 1
    assert store.calls[0]["client_host"] is None

    store.calls.clear()
    host.append("  lemur.zaa  ")
    _record(collector)
    assert len(store.calls) == 1
    assert store.calls[0]["client_host"] == "lemur.zaa"


def test_collector_stamp_end_to_end_sqlite(tmp_path) -> None:
    """Brief: Stamped hostnames persist through the sqlite backend.

    Inputs:
      - tmp_path: fresh sqlite stats database.

    Outputs:
      - Asserts a stored row carries client_host and a second row (unknown
        IP) stores NULL.
    """

    from foghorn.plugins.querylog.sqlite import SqliteStatsStore

    db_path = tmp_path / "stats.db"
    store = SqliteStatsStore(db_path=str(db_path), batch_writes=False)
    collector = StatsCollector(
        stats_store=store,
        client_host_provider=lambda ip: ("lemur.zaa" if ip == "192.168.88.30" else None),
    )
    _record(collector)
    _record(collector, client_ip="192.168.88.99")

    time.sleep(0.8)
    store.close()

    import sqlite3

    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute("SELECT client_ip, client_host FROM query_log ORDER BY id").fetchall()
    finally:
        conn.close()

    assert len(rows) == 2
    assert rows[0] == ("192.168.88.30", "lemur.zaa")
    assert rows[1] == ("192.168.88.99", None)
