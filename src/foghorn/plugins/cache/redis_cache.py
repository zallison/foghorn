from __future__ import annotations

import hashlib
import importlib
import logging
import pickle
from typing import Any
from urllib.parse import urlparse

from foghorn.plugins.connection_warnings import note_plaintext_target
from foghorn.utils.type_coercion import as_bool, as_int

from .base import CachePlugin, cache_aliases
from .safe_codec import (
    RAW_BYTES_FLAG,
    SAFE_SERIALIZED_FLAG,
    safe_deserialize,
    safe_serialize,
)

logger = logging.getLogger(__name__)


def _import_redis() -> Any:
    """Brief: Import the optional `redis` dependency.

    Inputs:
      - None.

    Outputs:
      - redis module.

    Notes:
      - This is intentionally lazy so that importing foghorn.cache_plugins works
        even when `redis` is not installed.
    """

    try:
        return importlib.import_module("redis")
    except Exception as exc:  # pragma: no cover
        raise ImportError(
            "RedisCache requires the optional 'redis' dependency. "
            "Install it with: pip install redis"
        ) from exc


def _stable_digest_for_key(key: tuple[str, int]) -> str:
    """Brief: Create a stable digest for a CachePlugin key.

    Inputs:
      - key: Tuple[str, int] cache key (qname, qtype).

    Outputs:
      - str: Hex digest suitable for embedding in a Redis key.

    Notes:
      - We hash a pickle of the key to avoid ambiguities with string joining.
    """

    payload = pickle.dumps(key, protocol=pickle.HIGHEST_PROTOCOL)
    return hashlib.sha256(payload).hexdigest()


def _encode_value(value: Any) -> tuple[bytes, int]:
    """Brief: Encode a cache value for Redis storage.

    Inputs:
      - value: Any Python object.

    Outputs:
      - (payload, encoding_flag):
          - payload: bytes to store.
          - encoding_flag: RAW_BYTES_FLAG (0) for raw bytes-like values;
            SAFE_SERIALIZED_FLAG (2) for safe_serialize JSON payloads.
    """

    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value), RAW_BYTES_FLAG
    return safe_serialize(value), SAFE_SERIALIZED_FLAG


def _decode_value(payload: bytes, is_pickle: int) -> Any:
    """Brief: Decode a stored Redis payload.

    Inputs:
      - payload: Stored bytes.
      - is_pickle: Encoding flag (legacy name). RAW_BYTES_FLAG (0) returns
        raw bytes; SAFE_SERIALIZED_FLAG (2) runs safe_deserialize. Other
        values raise ValueError.

    Outputs:
      - Any: Decoded object.
    """

    if int(is_pickle) == RAW_BYTES_FLAG:
        return bytes(payload)
    if int(is_pickle) == SAFE_SERIALIZED_FLAG:
        return safe_deserialize(payload)
    raise ValueError("Unsupported cache payload encoding flag")


@cache_aliases("redis", "valkey")
class RedisCache(CachePlugin):
    """Redis/Valkey-backed DNS cache plugin.

    Brief:
      CachePlugin implementation backed by Redis-compatible servers (including
      Valkey). Values are stored in a Redis hash per key, along with the
      original TTL so get_with_meta() can report seconds_remaining and TTL.

    Inputs:
      - **config:
          - url (str): Redis URL. A 'rediss://' scheme enables TLS; 'redis://'
            connects in plaintext and logs a warning. When provided, it takes
            precedence over host/port/db.
          - host (str): Redis host (default '127.0.0.1').
          - port (int): Redis port (default 6379).
          - db (int): Redis DB index (default 0).
          - username (str|None): Optional Redis username.
          - password (str|None): Optional Redis password.
          - socket_timeout (float|None): Optional socket timeout seconds.
          - namespace (str): Namespace prefix for Redis keys (default 'foghorn:dns_cache:').
          - min_cache_ttl (int): Optional cache TTL floor used by resolver.
          - allow_insecure (bool): Acknowledge plaintext connections to
            non-loopback hosts (default False). Without it, a plaintext
            'redis://' URL or host/port config targeting a non-loopback host
            raises at startup (fail closed).

    Outputs:
      - RedisCache instance.

    Notes:
      - The host/port form has no TLS option; use a 'rediss://' url for
        encrypted connections. Plaintext configs targeting loopback hosts log
        a warning; plaintext configs targeting non-loopback hosts fail closed
        unless 'allow_insecure: true' is set (then an ERROR is logged).

    Example:
      cache:
        module: redis
        config:
          url: rediss://localhost:6379/0
          namespace: foghorn:dns_cache:
    """

    def __init__(self, **config: object) -> None:
        """Brief: Initialize the Redis/Valkey cache plugin.

        Inputs:
          - **config: See class docstring.

        Outputs:
          - None.
        """

        self.min_cache_ttl: int = max(0, as_int(config.get("min_cache_ttl", 0)) or 0)

        namespace = config.get("namespace", "foghorn:dns_cache:")
        if not isinstance(namespace, str) or not namespace.strip():
            namespace = "foghorn:dns_cache:"
        self.namespace: str = str(namespace)

        redis = _import_redis()

        allow_insecure = as_bool(config.get("allow_insecure"), default=False)

        url = config.get("url")
        if isinstance(url, str) and url.strip():
            url_stripped = url.strip()
            scheme = url_stripped.lower().split(":", 1)[0]
            if scheme not in ("rediss", "unix"):
                target = urlparse(url_stripped).hostname or url_stripped
                note_plaintext_target(
                    logger,
                    "Redis cache backend",
                    target,
                    "url is not a rediss:// TLS URL (unix:// sockets are local)",
                    allow_insecure=allow_insecure,
                )
            # Default finite timeouts prevent thread-pool exhaustion on a hung peer.
            sock_timeout = config.get("socket_timeout")
            if sock_timeout is None:
                sock_timeout = 5.0
            connect_timeout = config.get("socket_connect_timeout")
            if connect_timeout is None:
                connect_timeout = 5.0
            self._client = redis.Redis.from_url(
                url_stripped,
                decode_responses=False,
                socket_timeout=sock_timeout,
                socket_connect_timeout=connect_timeout,
            )
            return

        host = str(config.get("host", "127.0.0.1") or "127.0.0.1")
        port = as_int(config.get("port", 6379)) or 6379
        db = as_int(config.get("db", 0)) or 0

        # The host/port form has no TLS option; plaintext to a non-loopback
        # host fails closed unless the entry acknowledges it.
        note_plaintext_target(
            logger,
            "Redis cache backend",
            host,
            "no TLS options configured (host/port mode has no TLS; use a "
            "rediss:// url for encryption)",
            allow_insecure=allow_insecure,
        )

        username = config.get("username")
        password = config.get("password")

        sock_timeout = config.get("socket_timeout")
        if sock_timeout is None:
            sock_timeout = 5.0
        connect_timeout = config.get("socket_connect_timeout")
        if connect_timeout is None:
            connect_timeout = 5.0
        self._client = redis.Redis(
            host=host,
            port=port,
            db=db,
            username=str(username) if isinstance(username, str) and username else None,
            password=str(password) if isinstance(password, str) and password else None,
            socket_timeout=sock_timeout,
            socket_connect_timeout=connect_timeout,
            decode_responses=False,
        )

    def validate_connection(self) -> bool:
        """Brief: Return True when the configured cache backend is reachable.

        Inputs:
          - None.

        Outputs:
          - bool: True when a Redis PING round-trip succeeds, else False.
        """

        try:
            self._client.ping()
            return True
        except Exception as exc:  # pragma: no cover - defensive probe failure path
            logger.debug("redis cache probe failed: %s", exc, exc_info=True)
            return False

    def _redis_key(self, key: tuple[str, int]) -> str:
        """Brief: Map a CachePlugin key to a Redis key.

        Inputs:
          - key: Tuple[str, int] cache key (qname, qtype).

        Outputs:
          - str: Redis key.
        """

        return f"{self.namespace}{_stable_digest_for_key(key)}"

    def get(self, key: tuple[str, int]) -> Any | None:
        """Brief: Lookup a cached entry.

        Inputs:
          - key: Tuple[str, int] cache key (qname, qtype).

        Outputs:
          - Any | None: Cached value if present; otherwise None.
        """

        redis_key = self._redis_key(key)
        value_blob, is_pickle = self._client.hmget(redis_key, "v", "p")
        if value_blob is None or is_pickle is None:
            return None
        try:
            return _decode_value(bytes(value_blob), int(is_pickle))
        except Exception as exc:
            # Corrupted entry: treat as miss and best-effort delete.
            logger.debug("redis cache entry decode failed: %s", exc, exc_info=True)
            try:
                self._client.delete(redis_key)
            except Exception as exc:
                logger.debug("redis cleanup delete failed: %s", exc, exc_info=True)
            return None

    def get_with_meta(self, key: tuple[str, int]) -> tuple[Any | None, float | None, int | None]:
        """Brief: Lookup a cached entry and return metadata.

        Inputs:
          - key: Tuple[str, int] cache key (qname, qtype).

        Outputs:
          - (value_or_None, seconds_remaining_or_None, original_ttl_or_None)

        Notes:
          - seconds_remaining is derived from Redis PTTL (millisecond precision).
          - original_ttl is stored alongside the value at set() time.
        """

        redis_key = self._redis_key(key)
        value_blob, is_pickle, ttl_blob = self._client.hmget(redis_key, "v", "p", "ttl")
        if value_blob is None or is_pickle is None:
            return None, None, None

        ttl_original: int | None = None
        if ttl_blob is not None:
            try:
                ttl_original = int(ttl_blob)
            except Exception as exc:
                logger.debug("redis cache TTL parse failed: %s", exc, exc_info=True)
                ttl_original = None

        seconds_remaining: float | None = None
        try:
            ms = int(self._client.pttl(redis_key))
            # -2: key does not exist, -1: no expiry.
            if ms == -1:
                # Immortal entry (e.g. failed expire): treat as miss and delete.
                try:
                    self._client.delete(redis_key)
                except Exception as exc:
                    logger.debug("redis cleanup delete failed: %s", exc, exc_info=True)
                return None, None, None
            if ms >= 0:
                seconds_remaining = float(ms) / 1000.0
        except Exception as exc:
            logger.debug("redis cache TTL derivation failed: %s", exc, exc_info=True)
            seconds_remaining = None

        try:
            value = _decode_value(bytes(value_blob), int(is_pickle))
        except Exception as exc:
            logger.debug("redis cache entry decode failed: %s", exc, exc_info=True)
            return None, None, None

        return value, seconds_remaining, ttl_original

    def set(self, key: tuple[str, int], ttl: int, value: Any) -> None:
        """Brief: Store a value under key with a TTL.

        Inputs:
          - key: Tuple[str, int] cache key (qname, qtype).
          - ttl: int time-to-live in seconds.
          - value: Cached value.

        Outputs:
          - None.
        """

        ttl_int = max(0, int(ttl))
        if ttl_int <= 0:
            return

        redis_key = self._redis_key(key)
        payload, is_pickle = _encode_value(value)

        # Store value+metadata and TTL atomically so a crash between hset and
        # expire cannot leave a permanent no-TTL cache entry.
        try:
            pipe = self._client.pipeline(transaction=True)
            pipe.hset(
                redis_key,
                mapping={
                    "v": payload,
                    "p": int(is_pickle),
                    "ttl": int(ttl_int),
                },
            )
            pipe.expire(redis_key, int(ttl_int))
            pipe.execute()
        except Exception:
            try:
                self._client.delete(redis_key)
            except Exception as exc:
                logger.debug("redis cleanup delete failed: %s", exc, exc_info=True)
            raise

    def purge(self) -> int:
        """Brief: Purge expired entries.

        Inputs:
          - None.

        Outputs:
          - int: Number of entries removed (best-effort).

        Notes:
          - Redis/Valkey automatically remove expired keys.
          - This method returns 0 and does not scan the keyspace.
        """

        return 0
