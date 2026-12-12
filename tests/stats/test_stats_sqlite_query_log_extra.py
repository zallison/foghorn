"""Brief: Additional coverage tests for StatsSQLiteStore query-log paths.

Inputs:
  - None directly; in-memory SQLite stores and helper inserts only.

Outputs:
  - None; assertions on selection limits, filters, batching and aggregation.
"""

from __future__ import annotations

import time
from typing import Any

from foghorn.stats import StatsSQLiteStore


def _insert(store: StatsSQLiteStore, *, ts: float, **fields: Any) -> None:
    """Brief: Insert one query_log row with sensible defaults.

    Inputs:
      - store: Target SQLite store.
      - ts: Unix timestamp for the row.
      - fields: Optional column overrides (name, qtype, rcode, ...).

    Outputs:
      - None.
    """

    store.insert_query_log(
        ts=ts,
        client_ip=fields.get("client_ip", "192.0.2.10"),
        name=fields.get("name", "example.com"),
        qtype=fields.get("qtype", "A"),
        upstream_id=None,
        rcode=fields.get("rcode", "NOERROR"),
        status=fields.get("status", "ok"),
        error=None,
        first=None,
        result_json=fields.get("result_json", "{}"),
    )


def test_select_caps_page_size_at_hard_upper_bound() -> None:
    """Brief: Oversized page_size requests are clamped to 1000.

    Inputs:
      - Empty store; page_size=5000.

    Outputs:
      - None; assertion that the returned page_size is 1000.
    """

    store = StatsSQLiteStore(":memory:")
    result = store.select_query_log(page_size=5000)
    assert result["page_size"] == 1000


def test_select_negative_ede_code_matches_nothing() -> None:
    """Brief: A negative ede_code filter can never match a row.

    Inputs:
      - Store with one row; ede_code="-1".

    Outputs:
      - None; assertion that total is 0.
    """

    store = StatsSQLiteStore(":memory:")
    _insert(store, ts=time.time())
    result = store.select_query_log(ede_code="-1")
    assert result["total"] == 0
    assert result["items"] == []


def test_select_wraps_non_dict_and_invalid_json_results() -> None:
    """Brief: Non-dict and malformed result payloads are normalized.

    Inputs:
      - Two rows: one JSON list, one unparseable string.

    Outputs:
      - None; assertions on the normalized result payloads.
    """

    store = StatsSQLiteStore(":memory:")
    _insert(store, ts=time.time(), result_json="[1, 2]")
    _insert(store, ts=time.time(), result_json="not-json{")
    result = store.select_query_log()
    payloads = [item["result"] for item in result["items"]]
    assert {"value": [1, 2]} in payloads
    assert {} in payloads


def test_batched_select_flushes_pending_before_read() -> None:
    """Brief: Batched mode flushes queued writes before a select.

    Inputs:
      - Batch store with one queued insert (below flush thresholds).

    Outputs:
      - None; assertions on pending-op drain and visible total.
    """

    store = StatsSQLiteStore(":memory:", batch_writes=True)
    _insert(store, ts=time.time())
    assert len(store._pending_ops) == 1
    result = store.select_query_log()
    assert result["total"] == 1
    assert store._pending_ops == []


def test_aggregate_applies_every_filter() -> None:
    """Brief: Aggregate counts honour client/qtype/qname/rcode filters.

    Inputs:
      - Two rows; filters matching only the first.

    Outputs:
      - None; assertion that exactly one row is counted.
    """

    store = StatsSQLiteStore(":memory:")
    now = time.time()
    _insert(store, ts=now, client_ip="192.0.2.10", name="example.com")
    _insert(
        store,
        ts=now,
        client_ip="198.51.100.7",
        name="test.org",
        qtype="AAAA",
        rcode="NXDOMAIN",
    )
    result = store.aggregate_query_log_counts(
        start_ts=now - 10,
        end_ts=now + 10,
        interval_seconds=10,
        client_ip="192.0.2.10",
        qtype="a",
        qname="example.com",
        rcode="noerror",
    )
    assert sum(item["count"] for item in result["items"]) == 1


def test_aggregate_batched_flushes_pending_before_read() -> None:
    """Brief: Batched mode flushes queued writes before an aggregate.

    Inputs:
      - Batch store with one queued insert.

    Outputs:
      - None; assertion that the queued row is counted.
    """

    store = StatsSQLiteStore(":memory:", batch_writes=True)
    now = time.time()
    _insert(store, ts=now)
    assert len(store._pending_ops) == 1
    result = store.aggregate_query_log_counts(
        start_ts=now - 5, end_ts=now + 5, interval_seconds=5
    )
    assert sum(item["count"] for item in result["items"]) == 1
    assert store._pending_ops == []


def test_aggregate_group_by_qtype_returns_sparse_items() -> None:
    """Brief: Grouped aggregation emits one sparse item per group bucket.

    Inputs:
      - Two rows with different qtypes in one bucket; group_by="qtype".

    Outputs:
      - None; assertions on item count and group labels.
    """

    store = StatsSQLiteStore(":memory:")
    now = time.time()
    _insert(store, ts=now, qtype="A")
    _insert(store, ts=now + 1, qtype="AAAA")
    result = store.aggregate_query_log_counts(
        start_ts=now - 5, end_ts=now + 5, interval_seconds=5, group_by="qtype"
    )
    items = result["items"]
    assert len(items) == 2
    labels = {item["group"] for item in items}
    assert labels == {"A", "AAAA"}
    assert all(item["group_by"] == "qtype" for item in items)


def test_aggregate_rejects_oversized_bucket_window() -> None:
    """Brief: Windows beyond the bucket cap are rejected with empty items.

    Inputs:
      - Empty store; 1e9-second window with 1-second interval.

    Outputs:
      - None; assertion that items is empty.
    """

    store = StatsSQLiteStore(":memory:")
    result = store.aggregate_query_log_counts(
        start_ts=0.0, end_ts=1_000_000_000.0, interval_seconds=1
    )
    assert result["items"] == []
