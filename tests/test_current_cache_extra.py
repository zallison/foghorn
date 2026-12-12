"""Brief: Gap-coverage tests for foghorn.utils.current_cache fallback branches.

Inputs:
  - None

Outputs:
  - None; covers import-failure fallbacks, journal/maxsize coercion edges, and
    makedirs failure handling in get_current_namespaced_cache.
"""

from __future__ import annotations

import os
import sys
import types
from typing import Any

import pytest

import foghorn.utils.current_cache as current_cache_module
from foghorn.plugins.cache.backends.foghorn_ttl import FoghornTTLCache
from foghorn.plugins.cache.in_memory_ttl import InMemoryTTLCache
from foghorn.plugins.cache.sqlite_cache import SQLite3Cache
from foghorn.utils.current_cache import TTLCacheAdapter, get_current_namespaced_cache


class _RecordingSQLite3TTLCache:
    """Brief: Test double that records constructor arguments without touching disk.

    Inputs:
      - db_path: Database path string.
      - namespace: Logical namespace/table name.
      - journal_mode: Journal mode string.
      - create_dir: Whether directory creation was requested.
      - maxsize: Optional capacity bound.

    Outputs:
      - _RecordingSQLite3TTLCache instance.
    """

    def __init__(
        self,
        db_path: str,
        *,
        namespace: str,
        journal_mode: str,
        create_dir: bool,
        maxsize: int | None = None,
    ) -> None:
        self.db_path = db_path
        self.namespace = namespace
        self.journal_mode = journal_mode
        self.create_dir = create_dir
        self.maxsize = maxsize


class _FakeSQLite3Cache(SQLite3Cache):
    """Brief: SQLite3Cache subclass that skips real database setup.

    Inputs:
      - db_path: Database path to expose.
      - journal_mode_attr: Value (or raiser) for the inner cache journal_mode.
      - maxsize_attr: Value exposed as inner-cache maxsize (None when absent).

    Outputs:
      - _FakeSQLite3Cache instance suitable for isinstance checks.
    """

    def __init__(
        self,
        db_path: str,
        *,
        journal_mode_attr: Any = "TRUNCATE",
        maxsize_attr: Any = None,
        positive_budget_attr: Any = None,
    ) -> None:
        self.db_path = db_path
        self.positive_budget = positive_budget_attr
        self.max_size = None
        self._cache = _InnerCacheStub(
            journal_mode_attr=journal_mode_attr, maxsize_attr=maxsize_attr
        )


class _InnerCacheStub:
    """Brief: Inner cache stub exposing optional journal_mode/maxsize attributes.

    Inputs:
      - journal_mode_attr: journal_mode value, or an exception instance to raise.
      - maxsize_attr: maxsize value, or None to omit the attribute entirely.

    Outputs:
      - _InnerCacheStub instance.
    """

    def __init__(
        self, *, journal_mode_attr: Any = "WAL", maxsize_attr: Any = None
    ) -> None:
        self._journal_mode_attr = journal_mode_attr
        if maxsize_attr is not None:
            self.maxsize = maxsize_attr

    @property
    def journal_mode(self) -> str:
        if isinstance(self._journal_mode_attr, Exception):
            raise self._journal_mode_attr
        return str(self._journal_mode_attr)


@pytest.fixture()
def _recorder(monkeypatch: pytest.MonkeyPatch) -> list:
    """Brief: Patch SQLite3TTLCache in current_cache with a recording double.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture.

    Outputs:
      - list: Captured constructor kwargs dicts.
    """

    captured: list[dict[str, Any]] = []

    def _factory(db_path: str, **kwargs: Any) -> _RecordingSQLite3TTLCache:
        captured.append({"db_path": db_path, **kwargs})
        return _RecordingSQLite3TTLCache(db_path, **kwargs)

    monkeypatch.setattr(current_cache_module, "SQLite3TTLCache", _factory)
    return captured


def test_namespaced_cache_none_plugin_reads_global_dns_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Omitted plugin with a working import reads resolve.base.DNS_CACHE.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture used to pin DNS_CACHE to None.

    Outputs:
      - None; asserts the getattr line runs and the fallback cache is returned.
    """

    import foghorn.plugins.resolve.base as plugin_base

    monkeypatch.setattr(plugin_base, "DNS_CACHE", None, raising=False)

    adapter = get_current_namespaced_cache(namespace="ns-global")

    assert isinstance(adapter, TTLCacheAdapter)
    backend = adapter._backend  # type: ignore[attr-defined]
    assert isinstance(backend, FoghornTTLCache)
    assert backend.namespace == "ns-global"


def test_namespaced_cache_none_plugin_with_failed_import_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Omitted plugin plus failing resolve.base import yields in-memory fallback.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture used to break the lazy import.

    Outputs:
      - None; asserts the except branch sets cache_plugin=None and the final
        FoghornTTLCache fallback is returned.
    """

    monkeypatch.setitem(sys.modules, "foghorn.plugins.resolve", None)

    adapter = get_current_namespaced_cache(namespace="ns-no-plugin")

    assert isinstance(adapter, TTLCacheAdapter)
    backend = adapter._backend  # type: ignore[attr-defined]
    assert isinstance(backend, FoghornTTLCache)
    assert backend.namespace == "ns-no-plugin"


def test_namespaced_cache_sqlite_journal_mode_raises_uses_wal(
    _recorder: list, tmp_path
) -> None:
    """Brief: A raising journal_mode property falls back to WAL and mirrors maxsize.

    Inputs:
      - _recorder: Fixture capturing SQLite3TTLCache constructor kwargs.
      - tmp_path: Pytest temporary directory fixture.

    Outputs:
      - None; asserts journal_mode='WAL' and positive_budget-derived maxsize.
    """

    db_path = str(tmp_path / "sub" / "cache.sqlite3")
    plugin = _FakeSQLite3Cache(
        db_path,
        journal_mode_attr=RuntimeError("journal boom"),
        positive_budget_attr=4242,
    )

    adapter = get_current_namespaced_cache(namespace="ns-journal", cache_plugin=plugin)

    assert isinstance(adapter, TTLCacheAdapter)
    assert isinstance(adapter._backend, _RecordingSQLite3TTLCache)  # type: ignore[attr-defined]
    assert _recorder[-1]["journal_mode"] == "WAL"
    assert _recorder[-1]["maxsize"] == 4242


def test_namespaced_cache_sqlite_inner_maxsize_used(_recorder: list, tmp_path) -> None:
    """Brief: Inner-cache maxsize wins over positive_budget when present.

    Inputs:
      - _recorder: Fixture capturing SQLite3TTLCache constructor kwargs.
      - tmp_path: Pytest temporary directory fixture.

    Outputs:
      - None; asserts the inner maxsize value is forwarded to the TTL cache.
    """

    db_path = str(tmp_path / "cache2.sqlite3")
    plugin = _FakeSQLite3Cache(
        db_path,
        journal_mode_attr="WAL",
        maxsize_attr=111,
        positive_budget_attr=222,
    )

    get_current_namespaced_cache(namespace="ns-maxsize", cache_plugin=plugin)

    assert _recorder[-1]["maxsize"] == 111


def test_namespaced_cache_sqlite_uncoercible_maxsize_becomes_none(
    _recorder: list, tmp_path
) -> None:
    """Brief: A non-int-castable maxsize candidate falls back to None (unbounded).

    Inputs:
      - _recorder: Fixture capturing SQLite3TTLCache constructor kwargs.
      - tmp_path: Pytest temporary directory fixture.

    Outputs:
      - None; asserts the int() failure branch leaves maxsize=None.
    """

    db_path = str(tmp_path / "cache3.sqlite3")
    plugin = _FakeSQLite3Cache(
        db_path,
        journal_mode_attr="WAL",
        positive_budget_attr="not-an-int",
    )

    get_current_namespaced_cache(namespace="ns-badmax", cache_plugin=plugin)

    assert _recorder[-1]["maxsize"] is None


def test_namespaced_cache_sqlite_makedirs_failure_is_tolerated(
    _recorder: list, monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """Brief: os.makedirs failures during directory setup are swallowed.

    Inputs:
      - _recorder: Fixture capturing SQLite3TTLCache constructor kwargs.
      - monkeypatch: Pytest monkeypatch fixture used to break makedirs.
      - tmp_path: Pytest temporary directory fixture.

    Outputs:
      - None; asserts the adapter is still built despite the makedirs error.
    """

    fake_os = types.SimpleNamespace(
        path=os.path,
        makedirs=lambda *a, **k: (_ for _ in ()).throw(OSError("nope")),
    )
    monkeypatch.setattr(current_cache_module, "os", fake_os)

    db_path = str(tmp_path / "missing_dir" / "cache.sqlite3")
    plugin = _FakeSQLite3Cache(db_path, journal_mode_attr="WAL")

    adapter = get_current_namespaced_cache(namespace="ns-makedirs", cache_plugin=plugin)

    assert isinstance(adapter, TTLCacheAdapter)
    assert _recorder[-1]["db_path"] == db_path


def test_namespaced_cache_sqlite_import_failure_falls_back_in_memory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A failing sqlite_cache import falls through to the in-memory path.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture used to break the sqlite import.

    Outputs:
      - None; asserts the except-pass branch and eventual in-memory/fallback result.
    """

    monkeypatch.setitem(sys.modules, "foghorn.plugins.cache.sqlite_cache", None)

    plugin = InMemoryTTLCache()
    adapter = get_current_namespaced_cache(namespace="ns-nosqlite", cache_plugin=plugin)

    assert isinstance(adapter, TTLCacheAdapter)
    # In-memory plugin path should still produce a usable namespaced backend.
    backend = adapter._backend  # type: ignore[attr-defined]
    assert isinstance(backend, FoghornTTLCache)


def test_namespaced_cache_in_memory_import_failure_wraps_plugin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A failing in_memory_ttl import skips the shared-store path.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture used to break the in-memory import.

    Outputs:
      - None; asserts the except-pass branch and CachePlugin wrapping still work.
    """

    monkeypatch.setitem(sys.modules, "foghorn.plugins.cache.in_memory_ttl", None)

    plugin = InMemoryTTLCache()
    adapter = get_current_namespaced_cache(namespace="ns-nomem", cache_plugin=plugin)

    assert isinstance(adapter, TTLCacheAdapter)
    # Falls through to the generic CachePlugin wrap.
    assert adapter._backend is plugin  # type: ignore[attr-defined]


def test_namespaced_cache_base_import_failure_returns_fresh_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A failing cache.base import skips plugin wrapping and builds fresh cache.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture used to break the base import.

    Outputs:
      - None; asserts the final FoghornTTLCache fallback after the CachePlugin
        except-pass branch.
    """

    monkeypatch.setitem(sys.modules, "foghorn.plugins.cache.base", None)

    adapter = get_current_namespaced_cache(namespace="ns-nobase", cache_plugin=object())

    assert isinstance(adapter, TTLCacheAdapter)
    backend = adapter._backend  # type: ignore[attr-defined]
    assert isinstance(backend, FoghornTTLCache)
    assert backend.namespace == "ns-nobase"
