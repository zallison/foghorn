"""Brief: data_root containment tests for sqlite-backed stores and plugins.

Inputs:
  - tmp_path-based server.data_root overrides via foghorn.utils.safe_paths.

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

import os

import pytest

from foghorn.utils import safe_paths


@pytest.fixture
def data_root(tmp_path):
    """Brief: Set server.data_root to a temp dir and restore it afterwards.

    Inputs:
      - tmp_path: pytest temp directory fixture.

    Outputs:
      - str: The data_root directory path; prior value restored after the test.
    """
    previous = safe_paths.get_data_root()
    root = str(tmp_path / "var")
    os.makedirs(root, exist_ok=True)
    safe_paths.set_data_root(root)
    yield root
    safe_paths.set_data_root(previous)


def test_stats_sqlite_store_escape_path_raises(data_root) -> None:
    """Brief: Stats store rejects a db_path escaping data_root at construction.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the stats SQLite db_path.
    """
    from foghorn.stats.sqlite_store.core import _StatsSQLiteStoreCore

    with pytest.raises(ValueError, match="stats SQLite db_path"):
        _StatsSQLiteStoreCore("/etc/evil.db")


def test_stats_sqlite_store_inside_root_resolves(data_root) -> None:
    """Brief: Stats store accepts a db_path under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the resolved path is stored on the instance.
    """
    from foghorn.stats.sqlite_store.core import _StatsSQLiteStoreCore

    db = os.path.join(data_root, "stats.db")
    store = _StatsSQLiteStoreCore(db)
    try:
        assert store._db_path == db
    finally:
        store.close()


def test_stats_sqlite_store_memory_sentinel_skips_containment(data_root) -> None:
    """Brief: ':memory:' is exempt from containment even when data_root is set.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the sentinel path is left untouched.
    """
    from foghorn.stats.sqlite_store.core import _StatsSQLiteStoreCore

    store = _StatsSQLiteStoreCore(":memory:")
    try:
        assert store._db_path == ":memory:"
    finally:
        store.close()


def test_stats_sqlite_store_legacy_behavior_without_data_root(tmp_path) -> None:
    """Brief: With data_root unset, out-of-root paths keep legacy behavior.

    Inputs:
      - tmp_path fixture.

    Outputs:
      - None: asserts construction succeeds and the path is used as given.
    """
    from foghorn.stats.sqlite_store.core import _StatsSQLiteStoreCore

    previous = safe_paths.get_data_root()
    safe_paths.set_data_root(None)
    try:
        db = str(tmp_path / "legacy.db")
        store = _StatsSQLiteStoreCore(db)
        try:
            assert store._db_path == db
        finally:
            store.close()
    finally:
        safe_paths.set_data_root(previous)


def test_querylog_sqlite_store_escape_path_raises(data_root) -> None:
    """Brief: Query-log store rejects a db_path escaping data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the query log SQLite db_path.
    """
    from foghorn.plugins.querylog.sqlite import SqliteStatsStore

    with pytest.raises(ValueError, match="query log SQLite db_path"):
        SqliteStatsStore("/etc/evil.db")


def test_querylog_sqlite_store_inside_root_resolves(data_root) -> None:
    """Brief: Query-log store accepts a db_path under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the resolved path is stored on the instance.
    """
    from foghorn.plugins.querylog.sqlite import SqliteStatsStore

    db = os.path.join(data_root, "querylog.db")
    store = SqliteStatsStore(db)
    try:
        assert store._db_path == db
    finally:
        store.close()


def test_sqlite_ttl_cache_escape_path_raises(data_root) -> None:
    """Brief: SQLite TTL cache rejects a db_path escaping data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the SQLite cache db_path.
    """
    from foghorn.plugins.cache.backends.sqlite_ttl import SQLite3TTLCache

    with pytest.raises(ValueError, match="SQLite cache db_path"):
        SQLite3TTLCache("/etc/evil.db")


def test_sqlite_ttl_cache_inside_root_resolves(data_root) -> None:
    """Brief: SQLite TTL cache accepts a db_path under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the resolved path is stored on the instance.
    """
    from foghorn.plugins.cache.backends.sqlite_ttl import SQLite3TTLCache

    db = os.path.join(data_root, "cache.db")
    cache = SQLite3TTLCache(db)
    try:
        assert cache.db_path == db
    finally:
        cache.close()


def test_sqlite_ttl_cache_memory_sentinel_skips_containment(data_root) -> None:
    """Brief: ':memory:' TTL cache is exempt from containment.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the sentinel path is left untouched.
    """
    from foghorn.plugins.cache.backends.sqlite_ttl import SQLite3TTLCache

    cache = SQLite3TTLCache(":memory:")
    try:
        assert cache.db_path == ":memory:"
    finally:
        cache.close()


def test_rate_limit_plugin_escape_path_raises(data_root) -> None:
    """Brief: RateLimit rejects a db_path escaping data_root during setup.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the RateLimit db_path.
    """
    from foghorn.plugins.resolve.rate_limit import RateLimit

    plugin = RateLimit(db_path="/etc/evil.db")
    with pytest.raises(ValueError, match="RateLimit db_path"):
        plugin.setup()


def test_rate_limit_plugin_inside_root_resolves(data_root) -> None:
    """Brief: RateLimit accepts a db_path under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts setup() stores the resolved db_path.
    """
    from foghorn.plugins.resolve.rate_limit import RateLimit

    db = os.path.join(data_root, "rate_limit.db")
    plugin = RateLimit(db_path=db)
    plugin.setup()
    try:
        assert plugin.db_path == db
    finally:
        conn = getattr(plugin, "_conn", None)
        if conn is not None:
            conn.close()


def test_rate_limit_plugin_memory_sentinel_skips_containment(data_root) -> None:
    """Brief: RateLimit ':memory:' db_path is exempt from containment.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the sentinel path survives setup().
    """
    from foghorn.plugins.resolve.rate_limit import RateLimit

    plugin = RateLimit(db_path=":memory:")
    plugin.setup()
    try:
        assert plugin.db_path == ":memory:"
    finally:
        conn = getattr(plugin, "_conn", None)
        if conn is not None:
            conn.close()


def test_ssh_keys_escape_path_raises(data_root) -> None:
    """Brief: SshKeys rejects a db_path escaping data_root during setup.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the SshKeys db_path.
    """
    from foghorn.plugins.resolve.ssh_keys import SshKeys

    plugin = SshKeys(db_path="/etc/evil.db", db_path_allowlist=[])
    with pytest.raises(ValueError, match="SshKeys db_path"):
        plugin.setup()


def test_ssh_keys_inside_root_resolves(data_root) -> None:
    """Brief: SshKeys accepts a db_path under data_root and the allowlist.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts setup() stores the resolved db_path.
    """
    from foghorn.plugins.resolve.ssh_keys import SshKeys

    db = os.path.join(data_root, "ssh_keys.db")
    plugin = SshKeys(db_path=db, db_path_allowlist=[data_root])
    plugin.setup()
    try:
        assert plugin._db_path == db
    finally:
        conn = getattr(plugin, "_conn", None)
        if conn is not None:
            conn.close()


def test_greylist_escape_path_raises(data_root) -> None:
    """Brief: Greylist rejects a db_path escaping data_root at start.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the Greylist db_path.
    """
    from foghorn.plugins.resolve.examples.greylist import GreylistExample

    plugin = GreylistExample(db_path="/etc/evil.db")
    with pytest.raises(ValueError, match="Greylist db_path"):
        plugin.start()


def test_greylist_inside_root_resolves(data_root) -> None:
    """Brief: Greylist accepts a db_path under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts start() stores the resolved db_path.
    """
    from contextlib import closing

    from foghorn.plugins.resolve.examples.greylist import GreylistExample

    db = os.path.join(data_root, "greylist.db")
    plugin = GreylistExample(db_path=db)
    plugin.start()
    try:
        assert plugin.db_path == db
    finally:
        closing(plugin.conn)


def test_greylist_memory_sentinel_skips_containment(data_root) -> None:
    """Brief: Greylist ':memory:' db_path is exempt from containment.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the sentinel path survives start().
    """
    from contextlib import closing

    from foghorn.plugins.resolve.examples.greylist import GreylistExample

    plugin = GreylistExample(db_path=":memory:")
    plugin.start()
    try:
        assert plugin.db_path == ":memory:"
    finally:
        closing(plugin.conn)


def test_new_domain_filter_escape_path_raises(data_root) -> None:
    """Brief: NewDomainFilter rejects a whois_db_path escaping data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the NewDomainFilter whois_db_path.
    """
    from foghorn.plugins.resolve.examples.new_domain_filter import (
        NewDomainFilterExample,
    )

    plugin = NewDomainFilterExample(whois_db_path="/etc/evil.db")
    with pytest.raises(ValueError, match="NewDomainFilter whois_db_path"):
        plugin.setup()


def test_new_domain_filter_inside_root_resolves(data_root) -> None:
    """Brief: NewDomainFilter accepts a whois_db_path under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts setup() stores the resolved whois_db_path.
    """
    from foghorn.plugins.resolve.examples.new_domain_filter import (
        NewDomainFilterExample,
    )

    db = os.path.join(data_root, "whois_cache.db")
    plugin = NewDomainFilterExample(whois_db_path=db)
    plugin.setup()
    try:
        assert plugin.whois_db_path == db
    finally:
        conn = getattr(plugin, "_conn", None)
        if conn is not None:
            conn.close()


def test_zone_records_escape_path_raises(data_root) -> None:
    """Brief: ZoneRecords rejects a file_paths entry escaping data_root at setup.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the ZoneRecords zone file path.
    """
    from foghorn.plugins.resolve.zone_records import ZoneRecords

    plugin = ZoneRecords(file_paths=["/etc/evil.zonerecords"])
    with pytest.raises(ValueError, match="ZoneRecords zone file path"):
        plugin.setup()


def test_zone_records_bind_escape_path_raises(data_root) -> None:
    """Brief: ZoneRecords rejects a bind_paths entry escaping data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the ZoneRecords zone file path.
    """
    from foghorn.plugins.resolve.zone_records import helpers

    with pytest.raises(ValueError, match="ZoneRecords zone file path"):
        helpers.normalize_bind_paths(["../outside.zone"])


def test_zone_records_relative_path_joins_data_root(data_root) -> None:
    """Brief: A relative file_paths entry is joined under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the normalized path lives under data_root.
    """
    from foghorn.plugins.resolve.zone_records import helpers

    out = helpers.normalize_paths(["zones/zaa.zonerecords"], None)
    assert out == [os.path.join(data_root, "zones", "zaa.zonerecords")]


def test_zone_records_inside_root_resolves(data_root) -> None:
    """Brief: ZoneRecords accepts a relative file path under data_root and loads it.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts setup() normalizes under data_root and loads records.
    """
    from foghorn.plugins.resolve.zone_records import ZoneRecords

    zone_dir = os.path.join(data_root, "zones")
    os.makedirs(zone_dir, exist_ok=True)
    records_file = os.path.join(zone_dir, "zaa.zonerecords")
    with open(records_file, "w", encoding="utf-8") as handle:
        handle.write("host.zaa|A|300|192.0.2.10\n")

    plugin = ZoneRecords(
        file_paths=["zones/zaa.zonerecords"],
        watchdog_enabled=False,
        watchdog_poll_interval_seconds=0.0,
    )
    try:
        plugin.setup()
        assert plugin.file_paths == [records_file]
        assert plugin.records
    finally:
        plugin.close()
