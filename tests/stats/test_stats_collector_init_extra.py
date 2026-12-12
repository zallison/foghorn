"""Brief: Additional coverage tests for StatsCollector init/normalization helpers.

Inputs:
  - None directly; plain constructors and static helper calls only.

Outputs:
  - None; assertions on config fallbacks, unique-cap drops, ignore filters
    and dedupe-cache pruning.
"""

from __future__ import annotations

import math
import time

import pytest

from foghorn.stats.collector.collector import StatsCollector
from foghorn.stats.collector.init import _parse_client_ip_for_ignore

DEFAULTS = 50000


def test_parse_client_ip_for_ignore_rejects_garbage() -> None:
    """Brief: Invalid client IP strings raise ValueError.

    Inputs:
      - A non-IP string.

    Outputs:
      - None; assertion that ValueError is raised.
    """

    with pytest.raises(ValueError, match="invalid client ip"):
        _parse_client_ip_for_ignore("not-an-ip")


def test_init_bad_numeric_configs_fall_back_to_defaults() -> None:
    """Brief: Non-integer store/unique caps fall back to 50000.

    Inputs:
      - Garbage values for every max_unique_* and max_store_* knob.

    Outputs:
      - None; assertions on the defaulted attributes.
    """

    collector = StatsCollector(
        max_unique_clients="abc",
        max_unique_domains=None,
        max_store_clients="x",
        max_store_domains=[],
        max_store_subdomains={},
        max_store_qtype_qnames="bad",
    )
    assert collector.max_unique_clients == DEFAULTS
    assert collector.max_unique_domains == DEFAULTS
    assert collector.max_store_clients == DEFAULTS
    assert collector.max_store_domains == DEFAULTS
    assert collector.max_store_subdomains == DEFAULTS
    assert collector.max_store_qtype_qnames == DEFAULTS


def test_allow_store_key_locked_empty_and_unlimited() -> None:
    """Brief: Empty keys are rejected; limit 0 admits anything.

    Inputs:
      - Empty key with a cap; real key with limit 0.

    Outputs:
      - None; assertions on the boolean outcomes.
    """

    collector = StatsCollector()
    seen: set[str] = set()
    assert (
        collector._allow_store_key_locked(
            scope="clients",
            key="",
            seen=seen,
            limit=10,
            dropped_attr="_store_clients_dropped",
            warned_attr="_store_clients_limit_warned",
            label="clients",
        )
        is False
    )
    assert (
        collector._allow_store_key_locked(
            scope="clients",
            key="anything",
            seen=seen,
            limit=0,
            dropped_attr="_store_clients_dropped",
            warned_attr="_store_clients_limit_warned",
            label="clients",
        )
        is True
    )


def test_track_unique_client_caps_and_guards() -> None:
    """Brief: Unique-client tracking enforces caps and guards empties.

    Inputs:
      - Cap of 1; two distinct IPs, an empty value, and a disabled collector.

    Outputs:
      - None; assertions on the dropped counter and warning state.
    """

    collector = StatsCollector(track_uniques=True, max_unique_clients=1)
    collector._track_unique_client_locked("192.0.2.10")
    collector._track_unique_client_locked("192.0.2.11")
    assert collector._unique_clients == {"192.0.2.10"}
    assert collector._unique_clients_dropped == 1
    assert collector._unique_clients_limit_warned is True
    collector._track_unique_client_locked("")
    assert collector._unique_clients_dropped == 1

    disabled = StatsCollector(track_uniques=False)
    disabled._track_unique_client_locked("192.0.2.10")
    assert disabled._unique_clients_dropped == 0


def test_track_unique_domain_caps_and_guards() -> None:
    """Brief: Unique-domain tracking enforces caps and guards empties.

    Inputs:
      - Cap of 1; two distinct domains, an empty value, disabled collector.

    Outputs:
      - None; assertions on the dropped counter and warning state.
    """

    collector = StatsCollector(track_uniques=True, max_unique_domains=1)
    collector._track_unique_domain_locked("example.com")
    collector._track_unique_domain_locked("test.com")
    assert collector._unique_domains == {"example.com"}
    assert collector._unique_domains_dropped == 1
    assert collector._unique_domains_limit_warned is True
    collector._track_unique_domain_locked("")
    assert collector._unique_domains_dropped == 1

    disabled = StatsCollector(track_uniques=False)
    disabled._track_unique_domain_locked("example.com")
    assert disabled._unique_domains_dropped == 0


def test_client_is_ignored_locked_parse_error_returns_false() -> None:
    """Brief: An unparseable client IP never matches ignore filters.

    Inputs:
      - Ignore filter with one CIDR; garbage client IP.

    Outputs:
      - None; assertion that the gate returns False.
    """

    collector = StatsCollector()
    collector.set_ignore_filters(clients=["10.0.0.0/8"])
    assert collector._client_is_ignored_locked("not-an-ip") is False


def test_qname_is_ignored_locked_edge_cases() -> None:
    """Brief: Empty qnames never match; suffix mode matches subdomains.

    Inputs:
      - Empty qname; suffix-mode ignore set with one domain.

    Outputs:
      - None; assertions on False/True outcomes.
    """

    collector = StatsCollector()
    assert collector._qname_is_ignored_locked("") is False
    collector.set_ignore_filters(subdomains=["example.com"], subdomains_as_suffix=True)
    assert collector._qname_is_ignored_locked("www.example.com") is True
    assert collector._qname_is_ignored_locked("other.org") is False


def test_set_ignore_filters_records_suffix_flags() -> None:
    """Brief: Explicit suffix flags update the stored settings.

    Inputs:
      - domains_as_suffix=True, subdomains_as_suffix=False.

    Outputs:
      - None; assertions on both stored booleans.
    """

    collector = StatsCollector()
    collector.set_ignore_filters(
        domains=["example.com"],
        domains_as_suffix=True,
        subdomains_as_suffix=False,
    )
    assert collector._ignore_domains_as_suffix is True
    assert collector._ignore_subdomains_as_suffix is False


def test_normalize_query_log_sample_rate_edges() -> None:
    """Brief: Garbage and non-finite sample rates normalize to 1.0.

    Inputs:
      - "abc" and NaN.

    Outputs:
      - None; assertions on the normalized values.
    """

    assert StatsCollector._normalize_query_log_sample_rate("abc") == 1.0
    assert StatsCollector._normalize_query_log_sample_rate(math.nan) == 1.0
    assert StatsCollector._normalize_query_log_sample_rate(math.inf) == 1.0


def test_normalize_dedupe_window_garbage_returns_zero() -> None:
    """Brief: An unparseable dedupe window disables dedupe.

    Inputs:
      - "abc".

    Outputs:
      - None; assertion that the window is 0.0.
    """

    assert StatsCollector._normalize_query_log_dedupe_window_seconds("abc") == 0.0


def test_normalize_dedupe_max_entries_edges() -> None:
    """Brief: Garbage and non-positive entry caps default to 50000.

    Inputs:
      - "abc", 0 and -5.

    Outputs:
      - None; assertions on the normalized values.
    """

    assert StatsCollector._normalize_query_log_dedupe_max_entries("abc") == DEFAULTS
    assert StatsCollector._normalize_query_log_dedupe_max_entries(0) == DEFAULTS
    assert StatsCollector._normalize_query_log_dedupe_max_entries(-5) == DEFAULTS


def test_prune_query_log_dedupe_cache_all_paths() -> None:
    """Brief: Pruning handles empty, stale-only and overflow caches.

    Inputs:
      - Three cache states: empty, stale entries, and overflow beyond cap.

    Outputs:
      - None; assertions on remaining cache contents.
    """

    collector = StatsCollector()

    # Empty cache: early return.
    collector._query_log_recent_seen = {}
    collector._prune_query_log_dedupe_cache_locked(now_ts=time.time())
    assert collector._query_log_recent_seen == {}

    # Stale entries pruned; remaining cache fits under the cap (early return).
    now = time.time()
    collector._query_log_dedupe_window_seconds = 60.0
    collector._query_log_dedupe_max_entries = 5
    collector._query_log_recent_seen = {
        "old1": now - 120,
        "old2": now - 120,
        "fresh1": now - 10,
    }
    collector._prune_query_log_dedupe_cache_locked(now_ts=now)
    assert collector._query_log_recent_seen == {"fresh1": now - 10}

    # Overflow: oldest entries beyond the cap are evicted.
    collector._query_log_dedupe_max_entries = 2
    collector._query_log_recent_seen = {
        "a": now - 30,
        "b": now - 20,
        "c": now - 10,
    }
    collector._prune_query_log_dedupe_cache_locked(now_ts=now)
    assert set(collector._query_log_recent_seen) == {"b", "c"}


def test_should_persist_row_prunes_on_counter_mod_128() -> None:
    """Brief: The dedupe counter crossing a multiple of 128 triggers pruning.

    Inputs:
      - Dedupe window set; seen counter pre-seeded at 127.

    Outputs:
      - None; assertion that the row is persisted and pruning ran.
    """

    collector = StatsCollector()
    collector._query_log_dedupe_window_seconds = 60.0
    collector._query_log_dedupe_seen = 127
    persisted = collector._should_persist_query_log_row_locked(
        ts=time.time(),
        client_ip="192.0.2.10",
        qname="example.com",
        qtype="A",
        upstream_id=None,
        rcode=None,
        status=None,
        error=None,
        first=None,
    )
    assert persisted is True
    assert collector._query_log_dedupe_seen == 128
    assert len(collector._query_log_recent_seen) == 1
