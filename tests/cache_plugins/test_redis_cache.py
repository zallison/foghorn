"""Brief: Unit tests for the Redis/Valkey cache plugin.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import logging
import sys
from typing import Any

import pytest

from foghorn.plugins.cache import redis_cache as redis_cache_mod
from foghorn.plugins.cache.registry import get_cache_plugin_class, load_cache_plugin


class _FakePipeline:
    """Brief: Minimal Redis pipeline stand-in for FakeRedisClient tests.

    Inputs:
      - client: Parent FakeRedisClient.

    Outputs:
      - Queues hset/expire and applies them on execute().
    """

    def __init__(self, client: FakeRedisClient) -> None:
        self._client = client
        self._ops: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    def hset(self, key: str, mapping: dict[str, Any]) -> _FakePipeline:
        self._ops.append(("hset", (key,), {"mapping": mapping}))
        return self

    def expire(self, key: str, ttl: int) -> _FakePipeline:
        self._ops.append(("expire", (key, int(ttl)), {}))
        return self

    def execute(self) -> list[Any]:
        out: list[Any] = []
        for name, args, kwargs in self._ops:
            out.append(getattr(self._client, name)(*args, **kwargs))
        self._ops.clear()
        return out


class FakeRedisClient:
    """Brief: Minimal in-memory Redis client substitute for tests.

    Inputs:
      - host: Redis host string.
      - port: Redis port number.
      - db: Redis database index.
      - username: Optional username.
      - password: Optional password.
      - socket_timeout: Optional socket timeout seconds.
      - socket_connect_timeout: Optional connect timeout seconds.
      - decode_responses: Flag indicating response decoding mode (ignored).

    Outputs:
      - FakeRedisClient instance that tracks hash fields, TTLs, and deletes
        entries in a simple in-memory dictionary.
    """

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 6379,
        db: int = 0,
        username: str | None = None,
        password: str | None = None,
        socket_timeout: float | None = None,
        socket_connect_timeout: float | None = None,
        decode_responses: bool | None = None,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.db = int(db)
        self.username = username
        self.password = password
        self.socket_timeout = socket_timeout
        self.socket_connect_timeout = socket_connect_timeout
        self.decode_responses = decode_responses
        self.store: dict[str, dict[str, Any]] = {}
        self.ttls: dict[str, int] = {}
        self.from_url_calls: list[str] = []

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        decode_responses: bool | None = None,
        socket_timeout: float | None = None,
        socket_connect_timeout: float | None = None,
    ) -> FakeRedisClient:
        """Brief: Construct a fake client via the from_url path.

        Inputs:
          - url: Redis connection URL.
          - decode_responses: Decode flag (ignored).
          - socket_timeout: Optional timeout seconds.
          - socket_connect_timeout: Optional connect timeout seconds.

        Outputs:
          - FakeRedisClient instance with url recorded in from_url_calls.
        """

        client = cls(
            host="from_url",
            port=0,
            db=0,
            username=None,
            password=None,
            socket_timeout=socket_timeout,
            socket_connect_timeout=socket_connect_timeout,
            decode_responses=decode_responses,
        )
        client.from_url_calls.append(url)
        return client

    def hmget(self, key: str, *fields: str) -> list[Any | None]:
        """Brief: Return stored hash fields for key.

        Inputs:
          - key: Redis key string.
          - *fields: Hash field names.

        Outputs:
          - list[Any | None]: Values for each requested field or None.
        """

        mapping = self.store.get(key)
        if mapping is None:
            return [None for _ in fields]
        return [mapping.get(field) for field in fields]

    def hset(self, key: str, mapping: dict[str, Any]) -> None:
        """Brief: Set hash fields for a key.

        Inputs:
          - key: Redis key string.
          - mapping: Field-to-value mapping.

        Outputs:
          - None.
        """

        current = self.store.setdefault(key, {})
        current.update(mapping)

    def expire(self, key: str, ttl: int) -> None:
        """Brief: Record a TTL in seconds for a key.

        Inputs:
          - key: Redis key string.
          - ttl: Expiry in seconds.

        Outputs:
          - None.
        """

        self.ttls[key] = int(ttl)

    def pipeline(self, transaction: bool = True) -> _FakePipeline:
        """Brief: Return a minimal pipeline that applies hset+expire atomically.

        Inputs:
          - transaction: Ignored; kept for API compatibility.

        Outputs:
          - _FakePipeline bound to this client.
        """

        _ = transaction
        return _FakePipeline(self)

    def pttl(self, key: str) -> int:
        """Brief: Return the remaining TTL in milliseconds.

        Inputs:
          - key: Redis key string.

        Outputs:
          - int: TTL in milliseconds or -2/-1 for missing/no TTL.
        """

        if key not in self.store:
            return -2
        ttl = self.ttls.get(key)
        if ttl is None:
            return -1
        return int(ttl * 1000)

    def delete(self, key: str) -> None:
        """Brief: Remove a key and its TTL metadata.

        Inputs:
          - key: Redis key string.

        Outputs:
          - None.
        """

        self.store.pop(key, None)
        self.ttls.pop(key, None)


def _fake_redis_module() -> object:
    """Brief: Build a minimal module-like object exposing FakeRedisClient.

    Inputs:
      - None.

    Outputs:
      - Object with a Redis attribute pointing to FakeRedisClient.
    """

    return type("FakeRedisModule", (), {"Redis": FakeRedisClient})()


def test_registry_resolves_redis_alias_to_plugin_class() -> None:
    """Brief: Cache plugin registry exposes the redis/valkey cache plugin aliases.

    Inputs:
      - None

    Outputs:
      - None; asserts alias resolution returns the expected class.
    """

    cls = get_cache_plugin_class("redis")
    assert cls.__name__ == "RedisCache"

    cls2 = get_cache_plugin_class("valkey")
    assert cls2 is cls


def test_load_cache_plugin_redis_raises_helpful_error_when_dependency_missing(
    monkeypatch,
) -> None:
    """Brief: Instantiating the redis cache plugin errors clearly when redis is missing.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts ImportError message contains install hint.
    """

    # Simulate that `redis` is not installed.
    monkeypatch.delitem(sys.modules, "redis", raising=False)

    # Force importlib.import_module('redis') to fail.
    import importlib

    real_import = importlib.import_module

    def _fake_import(name: str, package=None):  # type: ignore[no-untyped-def]
        if name == "redis":
            raise ModuleNotFoundError("No module named redis")
        return real_import(name, package=package)

    monkeypatch.setattr(importlib, "import_module", _fake_import)

    with pytest.raises(ImportError) as excinfo:
        _ = load_cache_plugin({"module": "redis", "config": {"url": "redis://localhost:6379/0"}})

    msg = str(excinfo.value).lower()
    assert "pip install redis" in msg


def test_encode_decode_roundtrip_bytes_and_safe_serialized() -> None:
    """Brief: Helper encode/decode functions support bytes and safe serialized objects.

    Inputs:
      - None.

    Outputs:
      - None; asserts flags and round-trips for bytes and dict objects.
    """

    raw = b"wire-bytes"
    payload, is_pickle = redis_cache_mod._encode_value(raw)
    assert payload == raw
    assert is_pickle == 0
    assert redis_cache_mod._decode_value(payload, is_pickle) == raw

    obj = {"name": "example.com", "qtype": 1}
    payload2, is_pickle2 = redis_cache_mod._encode_value(obj)
    assert is_pickle2 == 2
    assert redis_cache_mod._decode_value(payload2, is_pickle2) == obj


def test_redis_cache_uses_fake_redis_from_url_for_url_config(monkeypatch) -> None:
    """Brief: RedisCache initializes client via Redis.from_url when url is provided.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts FakeRedisClient.from_url was used with the configured URL.
    """

    monkeypatch.setattr(redis_cache_mod, "_import_redis", lambda: _fake_redis_module())

    url = "redis://localhost:6379/0"
    plugin = redis_cache_mod.RedisCache(url=url, namespace="foghorn:test:")
    client = plugin._client
    assert isinstance(client, FakeRedisClient)
    assert client.from_url_calls == [url]

    key = ("example.com", 1)
    expected_key = f"{plugin.namespace}{redis_cache_mod._stable_digest_for_key(key)}"
    assert plugin._redis_key(key) == expected_key


def test_redis_cache_roundtrip_bytes_and_metadata_with_fake_client(monkeypatch) -> None:
    """Brief: RedisCache set/get round-trip bytes and expose TTL metadata.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts set(), get(), and get_with_meta() cooperate with fake client.
    """

    monkeypatch.setattr(redis_cache_mod, "_import_redis", lambda: _fake_redis_module())

    plugin = redis_cache_mod.RedisCache(
        host="127.0.0.1",
        port=1234,
        db="1",
        username="user",
        password="secret",
        namespace="foghorn:test:",
        min_cache_ttl=-5,
    )

    # min_cache_ttl should be clamped to a non-negative integer.
    assert plugin.min_cache_ttl == 0

    key = ("example.com", 1)
    plugin.set(key, 2, b"wire-bytes")

    client = plugin._client
    assert isinstance(client, FakeRedisClient)

    redis_key = plugin._redis_key(key)
    assert client.store[redis_key]["v"] == b"wire-bytes"
    assert client.store[redis_key]["ttl"] == 2
    assert client.ttls[redis_key] == 2

    # get() should return the stored bytes.
    assert plugin.get(key) == b"wire-bytes"

    # get_with_meta() should return the value, remaining seconds, and original TTL.
    value, remaining, ttl_original = plugin.get_with_meta(key)
    assert value == b"wire-bytes"
    assert ttl_original == 2
    assert remaining is not None and remaining == pytest.approx(2.0)


def test_redis_cache_uses_default_namespace_and_min_cache_ttl_floor(
    monkeypatch,
) -> None:
    """Brief: RedisCache normalizes namespace and min_cache_ttl config.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts empty/whitespace namespace falls back to default and TTL is non-negative.
    """

    monkeypatch.setattr(redis_cache_mod, "_import_redis", lambda: _fake_redis_module())

    plugin = redis_cache_mod.RedisCache(namespace="   ", min_cache_ttl=-10)
    assert plugin.namespace == "foghorn:dns_cache:"
    assert plugin.min_cache_ttl == 0


def test_redis_cache_warns_for_plain_redis_url(monkeypatch, caplog) -> None:
    """Brief: A redis:// url logs a plaintext-connection warning.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts a 'without TLS' warning is logged.
    """

    monkeypatch.setattr(redis_cache_mod, "_import_redis", lambda: _fake_redis_module())
    with caplog.at_level(logging.WARNING, logger=redis_cache_mod.logger.name):
        redis_cache_mod.RedisCache(url="redis://localhost:6379/0")
    assert any(
        r.levelno == logging.WARNING and "without TLS" in r.getMessage() for r in caplog.records
    )


def test_redis_cache_no_warning_for_rediss_url(monkeypatch, caplog) -> None:
    """Brief: A rediss:// (TLS) url does not warn.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts no 'without TLS' warning is logged.
    """

    monkeypatch.setattr(redis_cache_mod, "_import_redis", lambda: _fake_redis_module())
    with caplog.at_level(logging.WARNING, logger=redis_cache_mod.logger.name):
        redis_cache_mod.RedisCache(url="rediss://localhost:6379/0")
    assert not any(
        r.levelno == logging.WARNING and "without TLS" in r.getMessage() for r in caplog.records
    )


def test_redis_cache_no_warning_for_unix_url(monkeypatch, caplog) -> None:
    """Brief: A unix:// socket url is local and does not warn.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts no 'without TLS' warning is logged.
    """

    monkeypatch.setattr(redis_cache_mod, "_import_redis", lambda: _fake_redis_module())
    with caplog.at_level(logging.WARNING, logger=redis_cache_mod.logger.name):
        redis_cache_mod.RedisCache(url="unix:///var/run/redis.sock")
    assert not any(
        r.levelno == logging.WARNING and "without TLS" in r.getMessage() for r in caplog.records
    )


def test_redis_cache_warns_for_host_port_config(monkeypatch, caplog) -> None:
    """Brief: The host/port form has no TLS option and warns.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts a 'without TLS' warning is logged.
    """

    monkeypatch.setattr(redis_cache_mod, "_import_redis", lambda: _fake_redis_module())
    with caplog.at_level(logging.WARNING, logger=redis_cache_mod.logger.name):
        redis_cache_mod.RedisCache(host="localhost", port=6379)
    assert any(
        r.levelno == logging.WARNING and "without TLS" in r.getMessage() for r in caplog.records
    )


def test_redis_cache_raises_for_non_loopback_plaintext(monkeypatch) -> None:
    """Brief: Plaintext Redis configs targeting non-loopback hosts fail closed.

    Inputs:
      - monkeypatch: installs the fake redis module.

    Outputs:
      - None; asserts ValueError for a redis:// url and for host/port mode,
        naming allow_insecure as the acknowledgment knob.
    """
    import pytest

    monkeypatch.setattr(redis_cache_mod, "_import_redis", lambda: _fake_redis_module())

    with pytest.raises(ValueError, match="allow_insecure"):
        redis_cache_mod.RedisCache(url="redis://cache.example:6379/0")
    with pytest.raises(ValueError, match="allow_insecure"):
        redis_cache_mod.RedisCache(host="cache.example", port=6379)


def test_redis_cache_allow_insecure_ack_logs_error(monkeypatch, caplog) -> None:
    """Brief: Entry-level allow_insecure admits non-loopback plaintext Redis.

    Inputs:
      - monkeypatch: installs the fake redis module; caplog captures records.

    Outputs:
      - None; asserts an ERROR record for the url and host/port forms and
        that construction succeeds.
    """

    monkeypatch.setattr(redis_cache_mod, "_import_redis", lambda: _fake_redis_module())

    with caplog.at_level(logging.ERROR, logger=redis_cache_mod.logger.name):
        redis_cache_mod.RedisCache(url="redis://cache.example:6379/0", allow_insecure=True)
        redis_cache_mod.RedisCache(host="cache.example", port=6379, allow_insecure="true")
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 2
    assert all("cache.example" in r.getMessage() for r in errors)
    assert all("allow_insecure" in r.getMessage() for r in errors)
