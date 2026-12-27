"""Integration tests for statistics collection in the resolver pipeline."""

from unittest.mock import patch

from dnslib import QTYPE, DNSRecord

from foghorn.plugins.cache.in_memory_ttl import InMemoryTTLCache
from foghorn.plugins.resolve import base as plugin_base
from foghorn.servers.server import resolve_query_bytes
from foghorn.stats import StatsCollector


def test_stats_collected_on_query(set_runtime_snapshot):
    """Verify stats are collected when resolving a query."""
    # Create a stats collector
    collector = StatsCollector(track_latency=True)

    plugin_base.DNS_CACHE = InMemoryTTLCache()  # Clear cache
    set_runtime_snapshot(
        stats_collector=collector,
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
        plugins=[],
        resolver_mode="forward",
        forward_local=False,
    )

    # Create a DNS query
    query = DNSRecord.question("example.com", "A")
    query_wire = query.pack()

    # Mock upstream response
    response = query.reply()
    response_wire = response.pack()

    with patch(
        "foghorn.servers.server.send_query_with_failover",
        return_value=(response_wire, {"host": "8.8.8.8", "port": 53}, "ok"),
    ):
        resolve_query_bytes(query_wire, "192.0.2.1")

    # Verify stats were collected
    snapshot = collector.snapshot()

    assert (
        snapshot.totals["total_queries"] >= 1
    ), "Should have recorded at least 1 query"
    assert "A" in snapshot.qtypes, "Should have recorded query type"
    assert (
        snapshot.totals.get("cache_misses", 0) >= 1
    ), "Should have recorded cache miss"

    # Verify latency was recorded
    if snapshot.latency_stats:
        assert snapshot.latency_stats["count"] >= 1, "Should have recorded latency"

    # Verify upstream statistics were populated for the configured upstream.
    assert snapshot.upstreams is not None
    assert "8.8.8.8:53" in snapshot.upstreams
    assert snapshot.upstream_rcodes is not None
    # At least one NOERROR from the single upstream should be recorded.
    assert snapshot.upstream_rcodes["8.8.8.8:53"]["NOERROR"] >= 1


def test_stats_cache_hit(set_runtime_snapshot):
    """Verify cache hits are recorded."""
    collector = StatsCollector()
    plugin_base.DNS_CACHE = InMemoryTTLCache()  # Clear cache
    set_runtime_snapshot(
        stats_collector=collector,
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
        plugins=[],
        resolver_mode="forward",
        forward_local=False,
    )

    # Pre-populate cache
    query = DNSRecord.question("cached.example.com", "A")
    response = query.reply()
    response_wire = response.pack()
    cache_key = ("cached.example.com", QTYPE.A)
    plugin_base.DNS_CACHE.set(cache_key, 300, response_wire)

    resolve_query_bytes(query.pack(), "192.0.2.1")

    # Verify cache hit was recorded
    snapshot = collector.snapshot()
    assert snapshot.totals.get("cache_hits", 0) >= 1, "Should have recorded cache hit"


def test_stats_disabled_no_overhead(set_runtime_snapshot):
    """Verify no errors when stats collector is None."""
    plugin_base.DNS_CACHE = InMemoryTTLCache()  # Clear cache
    set_runtime_snapshot(
        stats_collector=None,
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
        plugins=[],
        resolver_mode="forward",
        forward_local=False,
    )

    query = DNSRecord.question("example.com", "A")
    response = query.reply()
    response_wire = response.pack()

    with patch(
        "foghorn.servers.server.send_query_with_failover",
        return_value=(response_wire, {"host": "8.8.8.8", "port": 53}, "ok"),
    ):
        # Should complete without errors even with no stats collector
        resolve_query_bytes(query.pack(), "192.0.2.1")
