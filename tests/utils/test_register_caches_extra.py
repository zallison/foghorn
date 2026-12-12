"""Brief: Additional coverage tests for cachetools backend switching helpers.

Inputs:
  - None directly; hand-built registry entries and stub proxies only.

Outputs:
  - None; assertions on entry metadata, rebuilt cache types and proxy targets.
"""

from __future__ import annotations

import functools
from types import SimpleNamespace
from typing import Any

from cachetools import LRUCache, TTLCache

from foghorn.utils.register_caches import (
    _apply_lru_override_for_entry,
    _switch_cachetools_backend_for_entry,
)


def _plus_one(x: int) -> int:
    return x + 1


def _make_entry(
    cache_ref: Any,
    *,
    maxsize: Any = None,
    ttl: Any = None,
    cache_kwargs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Brief: Build a registry entry shaped like registered_cached output.

    Inputs:
      - cache_ref: Cache object stored in the entry.
      - maxsize: Logical maxsize metadata (may be None).
      - ttl: TTL metadata (may be None).
      - cache_kwargs: Decorator kwargs dict (defaults to empty).

    Outputs:
      - dict: Entry with _orig_func, _cache_proxy and _cache_ref set.
    """

    return {
        "_orig_func": _plus_one,
        "_cache_proxy": SimpleNamespace(target=None),
        "_cache_ref": cache_ref,
        "backend": "lru_cache",
        "maxsize": maxsize,
        "ttl": ttl,
        "cache_kwargs": cache_kwargs or {},
    }


def _switch(entry: dict[str, Any], new_backend: str, **overrides: Any) -> None:
    """Brief: Call the backend switch helper with sensible defaults.

    Inputs:
      - entry: Registry entry to mutate.
      - new_backend: Target backend label.
      - overrides: maxsize_val / ttl_val overrides.

    Outputs:
      - None.
    """

    _switch_cachetools_backend_for_entry(
        entry=entry,
        module="foghorn.test",
        name="_plus_one",
        old_backend="lru_cache",
        new_backend=new_backend,
        maxsize_val=overrides.get("maxsize_val"),
        ttl_val=overrides.get("ttl_val"),
    )


def test_switch_backend_rejects_incomplete_entries() -> None:
    """Brief: Entries without func/proxy/cache refs are left untouched.

    Inputs:
      - Entry missing _orig_func, _cache_proxy and _cache_ref.

    Outputs:
      - None; assertion that no backend metadata was written.
    """

    entry: dict[str, Any] = {}
    _switch(entry, "ttlcache")
    assert "backend" not in entry


def test_switch_to_ttlcache_with_explicit_overrides() -> None:
    """Brief: ttlcache target rebuilds with maxsize and ttl overrides.

    Inputs:
      - LRU-backed entry; maxsize_val=16, ttl_val=45.

    Outputs:
      - None; assertions on entry metadata and cache type.
    """

    entry = _make_entry(LRUCache(maxsize=4))
    _switch(entry, "ttlcache", maxsize_val=16, ttl_val=45)
    assert entry["backend"] == "ttlcache"
    assert entry["maxsize"] == 16
    assert entry["ttl"] == 45
    assert isinstance(entry["_cache_ref"], TTLCache)
    assert entry["_cache_ref"].maxsize == 16
    assert callable(entry["_cache_proxy"].target)


def test_switch_to_lfu_cache_uses_entry_maxsize() -> None:
    """Brief: lfu_cache target derives maxsize from registry metadata.

    Inputs:
      - LRU-backed entry with maxsize=8 metadata, no overrides.

    Outputs:
      - None; assertion that entry maxsize is preserved.
    """

    entry = _make_entry(LRUCache(maxsize=4), maxsize=8)
    _switch(entry, "lfu_cache")
    assert entry["backend"] == "lfu_cache"
    assert entry["maxsize"] == 8
    assert entry["ttl"] is None


def test_switch_to_rr_cache_reads_cache_maxsize() -> None:
    """Brief: rr_cache target falls back to the live cache maxsize.

    Inputs:
      - LRUCache(maxsize=3) reference, no metadata or override.

    Outputs:
      - None; assertion that entry maxsize equals 3.
    """

    entry = _make_entry(LRUCache(maxsize=3))
    _switch(entry, "rr_cache")
    assert entry["backend"] == "rr_cache"
    assert entry["maxsize"] == 3


def test_switch_to_fifo_cache_keeps_entry_ttl_metadata() -> None:
    """Brief: fifo_cache target ignores TTL metadata (no TTL concept).

    Inputs:
      - TTLCache reference with ttl=20 metadata.

    Outputs:
      - None; assertion that ttl metadata is untouched.
    """

    entry = _make_entry(TTLCache(maxsize=2, ttl=90), ttl=20)
    _switch(entry, "fifo_cache")
    assert entry["backend"] == "fifo_cache"
    assert entry["maxsize"] == 2
    assert entry["ttl"] == 20


def test_switch_to_lru_cache_rebuilds_mapping() -> None:
    """Brief: lru_cache target rebuilds with derived maxsize.

    Inputs:
      - LRUCache(maxsize=2) reference, no overrides.

    Outputs:
      - None; assertion on backend label.
    """

    entry = _make_entry(LRUCache(maxsize=2))
    _switch(entry, "lru_cache")
    assert entry["backend"] == "lru_cache"
    assert isinstance(entry["_cache_ref"], LRUCache)


def test_switch_ttlcache_uses_entry_ttl_metadata() -> None:
    """Brief: ttlcache target derives TTL from registry ttl metadata.

    Inputs:
      - LRU-backed entry with ttl=30 metadata, ttl_val=None.

    Outputs:
      - None; assertion that entry ttl equals 30.
    """

    entry = _make_entry(LRUCache(maxsize=2), ttl=30)
    _switch(entry, "ttlcache")
    assert entry["backend"] == "ttlcache"
    assert entry["ttl"] == 30


def test_switch_unknown_backend_is_a_noop() -> None:
    """Brief: Unknown backend labels leave the entry unchanged.

    Inputs:
      - LRU-backed entry; new_backend="bogus".

    Outputs:
      - None; assertions that backend and cache ref are untouched.
    """

    entry = _make_entry(LRUCache(maxsize=2))
    ref_before = entry["_cache_ref"]
    _switch(entry, "bogus")
    assert entry["backend"] == "lru_cache"
    assert entry["_cache_ref"] is ref_before


def test_switch_ttlcache_reads_ttl_from_cache_object() -> None:
    """Brief: ttlcache target derives TTL from the cache's ttl attribute.

    Inputs:
      - TTLCache(maxsize=5, ttl=60) reference, ttl_val=None.

    Outputs:
      - None; assertion that entry ttl equals 60.
    """

    entry = _make_entry(TTLCache(maxsize=5, ttl=60))
    _switch(entry, "ttlcache")
    assert entry["backend"] == "ttlcache"
    assert entry["ttl"] == 60
    assert entry["maxsize"] == 5


def test_switch_falls_back_to_default_maxsize() -> None:
    """Brief: Entries without any maxsize source get the 1024 default.

    Inputs:
      - Plain object cache reference exposing no maxsize attribute.

    Outputs:
      - None; assertion that entry maxsize is 1024.
    """

    entry = _make_entry(object())
    _switch(entry, "lfu_cache")
    assert entry["maxsize"] == 1024


def test_switch_preserves_custom_key_function() -> None:
    """Brief: A decorator key function survives the backend rebuild.

    Inputs:
      - Entry whose cache_kwargs carries a callable key function.

    Outputs:
      - None; assertion that the rebuilt proxy still computes results.
    """

    entry = _make_entry(LRUCache(maxsize=4), cache_kwargs={"key": lambda *a, **k: a})
    _switch(entry, "lfu_cache", maxsize_val=4)
    target = entry["_cache_proxy"].target
    assert callable(target)
    assert target(1) == 2


def test_lru_override_syncs_metadata_when_maxsize_unchanged() -> None:
    """Brief: Same-maxsize lru override only syncs registry metadata.

    Inputs:
      - Real functools.lru_cache wrapper with maxsize=8; override 8.

    Outputs:
      - None; assertion that entry maxsize is recorded.
    """

    wrapper = functools.lru_cache(maxsize=8)(_plus_one)
    entry: dict[str, Any] = {
        "_lru_proxy": SimpleNamespace(),
        "_lru_wrapper_ref": wrapper,
    }
    _apply_lru_override_for_entry(
        entry=entry,
        maxsize_val=8,
        ttl_val=None,
        module="foghorn.test",
        name="_plus_one",
    )
    assert entry["maxsize"] == 8
