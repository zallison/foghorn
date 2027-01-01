"""Tests for the ported SqliteStatsStore.plugin_query_activity.

Mirrors tests/stats/test_sqlite_plugin_activity.py (legacy store) against
the runtime SQLite backend under foghorn.plugins.querylog, so the default
``backend: sqlite`` configuration charts filter activity instead of
reporting ``status: disabled``.

Inputs:
  - None (pytest fixtures: tmp_path).

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

import json
import time
from typing import Any

from foghorn.plugins.querylog.sqlite import SqliteStatsStore

# Aligned to a 3600 s bucket so series buckets line up with the window.
BASE = 1699999200.0


def _store(tmp_path: Any) -> SqliteStatsStore:
    return SqliteStatsStore(db_path=str(tmp_path / "activity.db"))


def _drain(store: SqliteStatsStore) -> None:
    """Wait until the async insert worker has consumed every queued row.

    BaseStatsStore.insert_query_log always enqueues; assertions that read
    immediately would race the worker thread.
    """
    q = getattr(store, "_op_queue", None)
    if q is None:
        return
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if q.qsize() == 0:
            time.sleep(0.05)
            if q.qsize() == 0:
                return
        time.sleep(0.01)


def _insert(
    store: SqliteStatsStore,
    ts: float,
    name: str,
    plugin: str | None = None,
    result_json: str | None = None,
) -> None:
    if result_json is None:
        result = {"source": plugin or "upstream"}
        if plugin:
            result["plugin"] = plugin
        result_json = json.dumps(result)
    store.insert_query_log(
        ts=ts,
        client_ip="192.168.88.218",
        name=name,
        qtype="A",
        upstream_id=None,
        rcode="NXDOMAIN" if plugin else "NOERROR",
        status="deny_pre" if plugin else "ok",
        error=None,
        first=None,
        result_json=result_json,
        latency_ms=1.0,
    )


def test_plugin_activity_buckets_totals_and_top(tmp_path: Any) -> None:
    """Buckets, window/all-time totals and top domains from attributed rows."""
    store = _store(tmp_path)
    _insert(store, BASE + 100, "evil.example.com", plugin="malware_and_ads")
    _insert(store, BASE + 200, "other.bad", plugin="malware_and_ads")
    _insert(store, BASE + 3700, "evil.example.com", plugin="malware_and_ads")
    _insert(store, BASE + 7200, "evil.example.com", plugin="malware_and_ads")
    _insert(store, BASE + 50, "good.example.com")
    _insert(store, BASE + 3800, "good.example.com")
    _drain(store)

    res = store.plugin_query_activity("malware_and_ads", BASE, BASE + 21600, 3600, 10)

    assert res["window"] == {
        "start_ts": BASE,
        "end_ts": BASE + 21600,
        "bucket_seconds": 3600,
    }
    assert res["blocks"] == {"window": 4, "all_time": 4}
    assert res["queries"]["window"] == 6
    assert len(res["series"]) == 6
    assert res["series"][0] == {"t": BASE, "blocks": 2, "queries": 3}
    assert res["series"][1] == {"t": BASE + 3600, "blocks": 1, "queries": 2}
    assert res["series"][2] == {"t": BASE + 7200, "blocks": 1, "queries": 1}
    assert res["series"][5] == {"t": BASE + 18000, "blocks": 0, "queries": 0}
    assert res["top_domains"] == [
        {"name": "evil.example.com", "count": 3},
        {"name": "other.bad", "count": 1},
    ]


def test_plugin_activity_case_and_spacing(tmp_path: Any) -> None:
    """Attribution is case-insensitive and matches spaced JSON forms."""
    store = _store(tmp_path)
    _insert(store, BASE + 10, "a.example.com", result_json='{"source": "malware_and_ads"}')
    _insert(store, BASE + 20, "b.example.com", result_json='{"plugin":"malware_and_ads"}')
    _drain(store)

    res = store.plugin_query_activity("Malware_And_Ads", BASE, BASE + 3600, 3600, 10)

    assert res["blocks"]["window"] == 2
    assert res["top_domains"][0]["name"] == "a.example.com"


def test_plugin_activity_like_metacharacters(tmp_path: Any) -> None:
    """Underscores in plugin names are escaped, not treated as LIKE wildcards."""
    store = _store(tmp_path)
    _insert(store, BASE + 10, "x.example.com", result_json='{"source":"my_plug"}')
    _insert(store, BASE + 20, "y.example.com", result_json='{"source":"myXplug"}')
    _drain(store)

    res = store.plugin_query_activity("my_plug", BASE, BASE + 3600, 3600, 10)

    assert res["blocks"]["window"] == 1
    assert res["top_domains"][0]["name"] == "x.example.com"


def test_plugin_activity_bad_window_returns_empty(tmp_path: Any) -> None:
    """Degenerate windows and bucket sizes yield the empty shape, no rows."""
    store = _store(tmp_path)
    _insert(store, BASE + 10, "evil.example.com", plugin="malware_and_ads")

    for args in (
        (BASE, BASE - 100, 3600),
        (BASE, BASE + 3600, 0),
        (BASE, BASE + 3600, -5),
    ):
        res = store.plugin_query_activity("malware_and_ads", *args, 10)
        assert res["blocks"] == {"window": 0, "all_time": 0}
        assert res["series"] == []
        assert res["top_domains"] == []

    res = store.plugin_query_activity("", BASE, BASE + 3600, 3600, 10)
    assert res["blocks"]["all_time"] == 0


def test_plugin_activity_out_of_window_not_counted(tmp_path: Any) -> None:
    """Rows outside the window contribute neither blocks nor the series."""
    store = _store(tmp_path)
    _insert(store, BASE - 100, "old.example.com", plugin="malware_and_ads")
    _insert(store, BASE + 21600 + 10, "future.example.com", plugin="malware_and_ads")
    _insert(store, BASE + 100, "in.example.com", plugin="malware_and_ads")
    _drain(store)

    res = store.plugin_query_activity("malware_and_ads", BASE, BASE + 21600, 3600, 10)

    assert res["blocks"]["window"] == 1
    assert res["blocks"]["all_time"] == 3
    assert res["queries"]["window"] == 1
    assert [d["name"] for d in res["top_domains"]] == ["in.example.com"]
