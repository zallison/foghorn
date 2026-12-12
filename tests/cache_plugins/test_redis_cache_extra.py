"""Brief: Coverage gap tests for foghorn.plugins.cache.redis_cache edge paths.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

from typing import Any

import pytest

from foghorn.plugins.cache import redis_cache as redis_cache_mod


def _fake_redis_module(client: Any) -> object:
    """Brief: Build a module-like object whose Redis returns the fake client.

    Inputs:
      - client: the shared fake client instance to hand back.

    Outputs:
      - Object with a Redis attribute callable returning client.
    """

    return type(
        "FakeRedisModule", (), {"Redis": staticmethod(lambda *a, **k: client)}
    )()


class _BaseFakeClient:
    """Brief: In-memory Redis stand-in with pluggable failure hooks.

    Inputs:
      - None.

    Outputs:
      - Instance tracking hash fields, TTLs, and injected failures.
    """

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.store: dict[str, dict[str, Any]] = {}
        self.ttls: dict[str, int] = {}
        self.deleted: list[str] = []
        self.fail_delete: bool = False
        self.fail_pttl: bool = False
        self.fail_pipeline: bool = False

    def ping(self) -> bool:
        return True

    def hmget(self, key: str, *fields: str) -> list[Any | None]:
        mapping = self.store.get(key)
        if mapping is None:
            return [None for _ in fields]
        return [mapping.get(field) for field in fields]

    def hset(self, key: str, mapping: dict[str, Any]) -> None:
        self.store.setdefault(key, {}).update(mapping)

    def expire(self, key: str, ttl: int) -> None:
        self.ttls[key] = int(ttl)

    def pttl(self, key: str) -> int:
        if self.fail_pttl:
            raise RuntimeError("pttl boom")
        if key not in self.store:
            return -2
        ttl = self.ttls.get(key)
        if ttl is None:
            return -1
        return int(ttl * 1000)

    def delete(self, key: str) -> None:
        if self.fail_delete:
            raise RuntimeError("delete boom")
        self.deleted.append(key)
        self.store.pop(key, None)
        self.ttls.pop(key, None)

    def pipeline(self, transaction: bool = True) -> _FakePipe:
        _ = transaction
        if self.fail_pipeline:
            raise RuntimeError("pipeline boom")
        return _FakePipe(self)


class _FakePipe:
    """Brief: Pipeline stand-in queueing hset+expire on execute.

    Inputs:
      - client: parent fake client.

    Outputs:
      - None.
    """

    def __init__(self, client: _BaseFakeClient) -> None:
        self._client = client
        self._ops: list[tuple[str, tuple[Any, ...]]] = []

    def hset(self, key: str, mapping: dict[str, Any]) -> _FakePipe:
        self._ops.append(("hset", (key, mapping)))
        return self

    def expire(self, key: str, ttl: int) -> _FakePipe:
        self._ops.append(("expire", (key, int(ttl))))
        return self

    def execute(self) -> list[Any]:
        return [getattr(self._client, name)(*args) for name, args in self._ops]


def _make_plugin(monkeypatch: pytest.MonkeyPatch, **config: Any):
    """Brief: Build a RedisCache wired to a fresh _BaseFakeClient.

    Inputs:
      - monkeypatch: patches redis_cache._import_redis.
      - **config: forwarded RedisCache config.

    Outputs:
      - (plugin, client) tuple.
    """

    client = _BaseFakeClient()
    monkeypatch.setattr(
        redis_cache_mod,
        "_import_redis",
        lambda: _fake_redis_module(client),
    )
    plugin = redis_cache_mod.RedisCache(**config)
    return plugin, client


def test_decode_value_unsupported_flag_raises() -> None:
    """Brief: _decode_value rejects unknown encoding flags.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError for a flag outside RAW/SAFE.
    """

    with pytest.raises(ValueError, match="Unsupported cache payload encoding"):
        redis_cache_mod._decode_value(b"payload", 7)


def test_init_bad_port_and_db_fall_back_to_defaults(monkeypatch) -> None:
    """Brief: Unparsable port/db config falls back to 6379 and 0.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts the fake client received default port and db.
    """

    client = _BaseFakeClient()
    calls: dict[str, Any] = {}

    def _redis_ctor(*args: Any, **kwargs: Any) -> Any:
        calls.update(kwargs)
        return client

    monkeypatch.setattr(
        redis_cache_mod,
        "_import_redis",
        lambda: type("FakeRedisModule", (), {"Redis": staticmethod(_redis_ctor)})(),
    )
    redis_cache_mod.RedisCache(port="not-a-port", db="nope")
    assert calls["port"] == 6379
    assert calls["db"] == 0


def test_validate_connection_success(monkeypatch) -> None:
    """Brief: validate_connection returns True when PING succeeds.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts True for a reachable fake client.
    """

    plugin, _client = _make_plugin(monkeypatch)
    assert plugin.validate_connection() is True


def test_get_returns_none_when_fields_missing(monkeypatch) -> None:
    """Brief: get() returns None when the stored hash lacks value fields.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts None for an empty store.
    """

    plugin, _client = _make_plugin(monkeypatch)
    assert plugin.get(("example.com.", 1)) is None


def test_get_corrupted_entry_deleted_and_miss(monkeypatch) -> None:
    """Brief: get() deletes and misses on payloads that fail to decode.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts the entry is deleted and None is returned.
    """

    plugin, client = _make_plugin(monkeypatch)
    key = ("example.com.", 1)
    redis_key = plugin._redis_key(key)
    client.store[redis_key] = {"v": b"junk", "p": 99}

    assert plugin.get(key) is None
    assert redis_key in client.deleted


def test_get_corrupted_entry_delete_failure_swallowed(monkeypatch) -> None:
    """Brief: get() tolerates delete failures on corrupted entries.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts None is still returned when delete raises.
    """

    plugin, client = _make_plugin(monkeypatch)
    key = ("example.com.", 1)
    redis_key = plugin._redis_key(key)
    client.store[redis_key] = {"v": b"junk", "p": 99}
    client.fail_delete = True

    assert plugin.get(key) is None


def test_get_with_meta_missing_fields(monkeypatch) -> None:
    """Brief: get_with_meta returns all-None triple for empty entries.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts (None, None, None) for a miss.
    """

    plugin, _client = _make_plugin(monkeypatch)
    assert plugin.get_with_meta(("example.com.", 1)) == (None, None, None)


def test_get_with_meta_bad_ttl_and_pttl_paths(monkeypatch) -> None:
    """Brief: get_with_meta survives unparsable TTL, immortal and failing PTTL.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts decoded value with None metadata for each edge.
    """

    plugin, client = _make_plugin(monkeypatch)
    key = ("example.com.", 1)
    redis_key = plugin._redis_key(key)

    # Unparsable original TTL + no expiry (pttl == -1) -> treated as miss
    # and the immortal entry is deleted.
    client.store[redis_key] = {"v": b"wire", "p": 0, "ttl": "abc"}
    # No TTL recorded -> pttl reports -1 (immortal entry).
    assert plugin.get_with_meta(key) == (None, None, None)
    assert redis_key in client.deleted

    # Immortal-entry delete failure is swallowed; still a miss.
    client.store[redis_key] = {"v": b"wire", "p": 0}
    client.fail_delete = True
    assert plugin.get_with_meta(key) == (None, None, None)
    client.fail_delete = False

    # PTTL failure leaves seconds_remaining None but still decodes value.
    client.store[redis_key] = {"v": b"wire", "p": 0, "ttl": 30}
    client.ttls[redis_key] = 30
    client.fail_pttl = True
    value, remaining, ttl_original = plugin.get_with_meta(key)
    assert value == b"wire"
    assert remaining is None
    assert ttl_original == 30
    client.fail_pttl = False


def test_get_with_meta_undecodable_payload(monkeypatch) -> None:
    """Brief: get_with_meta returns all-None when payload decoding fails.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts (None, None, None) for a corrupt payload.
    """

    plugin, client = _make_plugin(monkeypatch)
    key = ("example.com.", 1)
    redis_key = plugin._redis_key(key)
    client.store[redis_key] = {"v": b"junk", "p": 99, "ttl": 10}
    client.ttls[redis_key] = 10

    assert plugin.get_with_meta(key) == (None, None, None)


def test_set_zero_ttl_stores_nothing(monkeypatch) -> None:
    """Brief: set() with a non-positive TTL is a no-op.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts the store stays empty.
    """

    plugin, client = _make_plugin(monkeypatch)
    plugin.set(("example.com.", 1), 0, b"wire")
    assert client.store == {}


def test_set_pipeline_failure_deletes_and_reraises(monkeypatch) -> None:
    """Brief: set() cleans up and re-raises when the pipeline fails.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts RuntimeError propagates and delete was attempted.
    """

    plugin, client = _make_plugin(monkeypatch)
    client.fail_pipeline = True

    with pytest.raises(RuntimeError, match="pipeline boom"):
        plugin.set(("example.com.", 1), 30, b"wire")
    assert plugin._redis_key(("example.com.", 1)) in client.deleted


def test_set_pipeline_failure_delete_error_swallowed(monkeypatch) -> None:
    """Brief: set() swallows cleanup failures while re-raising the pipeline error.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts the original RuntimeError still propagates.
    """

    plugin, client = _make_plugin(monkeypatch)
    client.fail_pipeline = True
    client.fail_delete = True

    with pytest.raises(RuntimeError, match="pipeline boom"):
        plugin.set(("example.com.", 1), 30, b"wire")


def test_purge_returns_zero(monkeypatch) -> None:
    """Brief: purge() reports zero since Redis expires keys itself.

    Inputs:
      - monkeypatch: patches _import_redis.

    Outputs:
      - None; asserts the best-effort purge returns 0.
    """

    plugin, _client = _make_plugin(monkeypatch)
    assert plugin.purge() == 0
