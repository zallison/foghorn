"""Brief: Additional coverage tests for StatsCollector snapshot export.

Inputs:
  - None directly; uses a fake async-queue store object and temp state.

Outputs:
  - None; assertions on queue metrics and dropped-unique snapshot totals.
"""

from __future__ import annotations

from foghorn.stats.collector.collector import StatsCollector


class _FakeQueueStore:
    """Brief: Store stub exposing async queue metrics.

    Inputs:
      - None.

    Outputs:
      - None; get_async_queue_metrics returns a canned metrics dict.
    """

    def get_async_queue_metrics(self) -> dict:
        return {
            "drops_total": 5,
            "size": 10,
            "capacity": 100,
            "pct_full": 0.1,
        }


def test_snapshot_surfaces_queue_metrics() -> None:
    """Brief: Snapshot copies async queue metrics into totals.

    Inputs:
      - Collector with a fake store providing queue metrics.

    Outputs:
      - None; assertions on drops/size/capacity/pct totals.
    """

    collector = StatsCollector(track_uniques=True)
    collector._store = _FakeQueueStore()
    snap = collector.snapshot(reset=False)
    assert snap.totals["logging_queue_drops"] == 5
    assert snap.totals["logging_queue_size"] == 10
    assert snap.totals["logging_queue_capacity"] == 100
    assert snap.totals["logging_queue_pct"] == 0.1


def test_snapshot_reports_dropped_uniques() -> None:
    """Brief: Snapshot reports dropped unique client/domain counters.

    Inputs:
      - Collector with uniques tracked and non-zero dropped counters.

    Outputs:
      - None; assertions on the dropped-unique totals.
    """

    collector = StatsCollector(track_uniques=True)
    collector._unique_clients.add("192.0.2.10")
    collector._unique_domains.add("example.com")
    collector._unique_clients_dropped = 2
    collector._unique_domains_dropped = 3
    snap = collector.snapshot(reset=False)
    assert snap.totals["unique_clients_dropped"] == 2
    assert snap.totals["unique_domains_dropped"] == 3
    assert snap.uniques == {"clients": 1, "domains": 1}
