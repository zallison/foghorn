from __future__ import annotations

import hashlib
import importlib
import logging
import pickle
import time
from typing import Any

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


def _import_pymemcache() -> Any:
    """Brief: Import the optional `pymemcache` dependency.

    Inputs:
      - None.

    Outputs:
      - pymemcache.client.base module.

    Notes:
      - This is intentionally lazy so that importing foghorn.cache_plugins works
        even when `pymemcache` is not installed.
    """

    try:
        return importlib.import_module("pymemcache.client.base")
    except Exception as exc:  # pragma: nocover - optional dependency import guard
        raise ImportError(
            "MemcachedCache requires the optional 'pymemcache' dependency. "
            "Install it with: pip install pymemcache"
        ) from exc


def _stable_digest_for_key(key: tuple[str, int]) -> str:
    """Brief: Create a stable digest for a CachePlugin key.

    Inputs:
      - key: Tuple[str, int] cache key (qname, qtype).

    Outputs:
      - str: Hex digest suitable for embedding in a Memcached key.

    Notes:
      - We hash a pickle of the key to avoid ambiguities with string joining.
    """

    payload = pickle.dumps(key, protocol=pickle.HIGHEST_PROTOCOL)
    return hashlib.sha256(payload).hexdigest()


def _encode_value(value: Any) -> tuple[bytes, int]:
    """Brief: Encode a cache value for Memcached storage.

    Inputs:
      - value: Any Python object.

    Outputs:
      - (payload, encoding_flag):
          - payload: bytes to store.
          - encoding_flag: RAW_BYTES_FLAG for bytes-like input, otherwise
            SAFE_SERIALIZED_FLAG.
    """

    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value), RAW_BYTES_FLAG
    return safe_serialize(value), SAFE_SERIALIZED_FLAG


def _decode_value(payload: bytes, is_pickle: int) -> Any:
    """Brief: Decode a stored Memcached payload.

    Inputs:
      - payload: Stored bytes.
      - is_pickle: Encoding flag (RAW_BYTES_FLAG or SAFE_SERIALIZED_FLAG).

    Outputs:
      - Any: Decoded object.
    """

    if int(is_pickle) == RAW_BYTES_FLAG:
        return bytes(payload)
    if int(is_pickle) == SAFE_SERIALIZED_FLAG:
        return safe_deserialize(payload)
    raise ValueError("Unsupported cache payload encoding flag")


@cache_aliases("memcached", "memcache")
class MemcachedCache(CachePlugin):
    """Memcached-backed DNS cache plugin.

    Brief:
      CachePlugin implementation backed by Memcached using `pymemcache`. Values
      are stored as a small envelope that includes the original TTL and
      creation time so get_with_meta() can report seconds_remaining.

    Inputs:
      - **config:
          - host (str): Memcached host (default '127.0.0.1').
          - port (int): Memcached port (default 11211).
          - namespace (str): Namespace prefix for keys (default 'foghorn:dns_cache:').
          - connect_timeout (float|None): Optional connect timeout seconds.
          - timeout (float|None): Optional operation timeout seconds.
          - min_cache_ttl (int): Optional cache TTL floor used by the resolver.
          - allow_insecure (bool): Acknowledge plaintext connections to
            non-loopback hosts (default False). Memcached has no TLS option,
            so a non-loopback host raises unless this is true (then an ERROR
            is logged); loopback hosts log a WARNING. Wrap remote memcached
            in stunnel/VPN or prefer a TLS-capable backend (redis rediss://).

    Outputs:
      - MemcachedCache instance.

    Example:
      cache:
        module: memcached
        config:
          host: 127.0.0.1
          port: 11211
          namespace: foghorn:dns_cache:
    """

    def __init__(self, **config: object) -> None:
        """Brief: Initialize the Memcached cache plugin.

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

        host = str(config.get("host", "127.0.0.1") or "127.0.0.1")
        port = as_int(config.get("port", 11211)) or 11211

        # pymemcache has no TLS support, so every memcached connection is
        # plaintext; non-loopback targets fail closed unless acknowledged.
        note_plaintext_target(
            logger,
            "Memcached cache backend",
            host,
            "foghorn has no TLS option for memcached yet (pymemcache cannot "
            "encrypt; wrap remote memcached in stunnel/VPN or use a TLS "
            "capable backend)",
            allow_insecure=as_bool(config.get("allow_insecure"), default=False),
        )

        connect_timeout = config.get("connect_timeout")
        if connect_timeout is None:
            connect_timeout = 5.0
        timeout = config.get("timeout")
        if timeout is None:
            timeout = 5.0

        mem_mod = _import_pymemcache()
        self._client = mem_mod.Client(
            (host, port),
            connect_timeout=connect_timeout,
            timeout=timeout,
        )

    def validate_connection(self) -> bool:
        """Brief: Return True when the configured cache backend is reachable.

        Inputs:
          - None.

        Outputs:
          - bool: True when a Memcached version round-trip succeeds, else False.
        """

        try:
            self._client.version()
            return True
        except Exception as exc:  # pragma: no cover - defensive probe failure path
            logger.debug("memcached version probe failed: %s", exc, exc_info=True)
            return False

    def _mem_key(self, key: tuple[str, int]) -> str:
        """Brief: Map a CachePlugin key to a Memcached key.

        Inputs:
          - key: Tuple[str, int] cache key (qname, qtype).

        Outputs:
          - str: Memcached key.
        """

        return f"{self.namespace}{_stable_digest_for_key(key)}"

    def get(self, key: tuple[str, int]) -> Any | None:
        """Brief: Lookup a cached entry.

        Inputs:
          - key: Tuple[str, int] cache key (qname, qtype).

        Outputs:
          - Any | None: Cached value if present; otherwise None.
        """

        value, _seconds_remaining, _ttl = self.get_with_meta(key)
        return value

    def get_with_meta(self, key: tuple[str, int]) -> tuple[Any | None, float | None, int | None]:
        """Brief: Lookup a cached entry and return metadata.

        Inputs:
          - key: Tuple[str, int] cache key (qname, qtype).

        Outputs:
          - (value_or_None, seconds_remaining_or_None, original_ttl_or_None)

        Notes:
          - seconds_remaining is derived from creation time plus TTL, not from a
            server-side TTL query, because Memcached does not expose that.
        """

        mem_key = self._mem_key(key)
        try:
            blob = self._client.get(mem_key)
        except Exception as exc:
            logger.debug("memcached cache get failed: %s", exc, exc_info=True)
            return None, None, None

        if not blob:
            return None, None, None

        try:
            envelope = safe_deserialize(bytes(blob))
        except Exception as exc:
            # Corrupted entry: treat as miss and best-effort delete.
            logger.debug("memcached cache entry decode failed: %s", exc, exc_info=True)
            try:
                self._client.delete(mem_key)
            except Exception as exc:  # pragma: nocover - best-effort cleanup path
                logger.debug("memcached cleanup delete failed: %s", exc, exc_info=True)
            return None, None, None

        payload = envelope.get("v")
        is_pickle = envelope.get("p", 1)
        ttl_original_raw = envelope.get("ttl")
        created_at_raw = envelope.get("created_at")

        ttl_original: int | None = None
        try:
            if ttl_original_raw is not None:
                ttl_original = int(ttl_original_raw)
        except Exception as exc:
            logger.debug("memcached cache TTL parse failed: %s", exc, exc_info=True)
            ttl_original = None

        seconds_remaining: float | None = None
        try:
            if ttl_original is not None and created_at_raw is not None:
                created_at = float(created_at_raw)
                now = time.time()
                delta = (created_at + float(ttl_original)) - now
                if delta <= 0:
                    # Treat as expired and best-effort delete.
                    try:
                        self._client.delete(mem_key)
                    except Exception as exc:  # pragma: nocover - best-effort cleanup path
                        logger.debug("memcached cleanup delete failed: %s", exc, exc_info=True)
                    return None, None, None
                seconds_remaining = float(delta)
        except Exception as exc:
            logger.debug("memcached cache TTL derivation failed: %s", exc, exc_info=True)
            seconds_remaining = None

        if payload is None:
            return None, seconds_remaining, ttl_original

        try:
            value = _decode_value(bytes(payload), int(is_pickle))
        except Exception as exc:
            logger.debug("memcached cache entry decode failed: %s", exc, exc_info=True)
            try:
                self._client.delete(mem_key)
            except Exception as exc:  # pragma: nocover - best-effort cleanup path
                logger.debug("memcached cleanup delete failed: %s", exc, exc_info=True)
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

        Notes:
          - ttl values less than or equal to zero are treated as no-op writes.
        """

        ttl_int = max(0, int(ttl))
        if ttl_int <= 0:
            return

        mem_key = self._mem_key(key)
        payload, is_pickle = _encode_value(value)

        envelope = {
            "v": payload,
            "p": int(is_pickle),
            "ttl": int(ttl_int),
            "created_at": float(time.time()),
        }

        try:
            blob = safe_serialize(envelope)
            self._client.set(mem_key, blob, expire=ttl_int)
        except Exception as exc:
            # Best-effort only; failures are treated as cache miss.
            logger.debug("memcached cache set failed: %s", exc, exc_info=True)
            return

    def purge(self) -> int:
        """Brief: Purge expired entries.

        Inputs:
          - None.

        Outputs:
          - int: Number of entries removed (best-effort).

        Notes:
          - Memcached automatically evicts expired keys. This method returns 0
            and does not scan the keyspace.
        """

        return 0
