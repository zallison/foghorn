from __future__ import annotations

"""MongoDB-backed implementation of the BaseStatsStore interface.

Inputs:
  - Constructed via a configuration mapping passed through StatsStoreBackendConfig
    with backend-specific fields such as uri, host, port, username, password,
    and database.

Outputs:
  - Concrete backend instance that can be passed to StatsCollector and
    StatsReporter for persistent statistics and query-log storage using MongoDB
    instead of SQLite.

Notes:
  - This backend intentionally mirrors the logical schema and behaviour of the
    SqliteStatsStore so callers remain backend-agnostic.
  - The underlying DB driver (pymongo) is imported lazily so that Foghorn does
    not require it unless this backend is used.
"""

import json
import logging
import re
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from foghorn.plugins.connection_warnings import (
    mongo_plaintext_reason,
    mongo_uri_hosts,
    note_plaintext_target,
)
from foghorn.plugins.db_drivers import import_mongo_driver
from foghorn.plugins.sql_safety import PROTOCOL_FILTER_GROUPS
from foghorn.security_limits import (
    MAX_QUERY_LOG_AGG_GROUPED_RESULTS,
    enforce_query_log_aggregate_bucket_limit,
)
from foghorn.utils.type_coercion import as_bool

from .base import BaseStatsStore, QueryLogAggregateResult, QueryLogSelectResult
from .common import normalize_domain as _normalize_domain

logger = logging.getLogger(__name__)


def _protocol_filter(protocol_s: str) -> dict[str, Any]:
    """Brief: Build the Mongo filter matching a normalized protocol value.

    Inputs:
      - protocol_s: Lowercased protocol filter text. The aliases "secure"
        (dot+doh) and "insecure" (udp+tcp) match any member of their group;
        any other value matches exactly one stored protocol name.

    Outputs:
      - Dict: Case-insensitively anchored $regex filter, mirroring the SQL
        backends' LOWER(protocol) comparison so mixed-case stored values
        cannot silently miss.
    """

    group = PROTOCOL_FILTER_GROUPS.get(protocol_s)
    if group is not None:
        pattern = "^(" + "|".join(re.escape(p) for p in group) + ")$"
    else:
        pattern = "^" + re.escape(protocol_s) + "$"
    return {"$regex": pattern, "$options": "i"}


class MongoStatsStore(BaseStatsStore):
    """MongoDB-backed persistent statistics and query-log backend.

    This backend stores the same logical ``counts`` and ``query_log`` data as
    the SQLite implementation, but in MongoDB collections.

    Inputs (constructor):
        uri: Optional MongoDB connection URI.
        host: Database host (default "127.0.0.1").
        port: Database port (default 27017).
        username: Optional username for authentication.
        password: Optional password for authentication.
        database: Database name (default "foghorn_stats").
        connect_kwargs: Optional mapping of additional keyword arguments passed
            through to MongoClient (for example, tls, replicaSet).
        allow_insecure: Acknowledge plaintext connections to non-loopback
            hosts (default False). Enable TLS with 'tls=true' in the uri or a
            tls*/ssl* connect_kwarg; without it, a non-loopback plaintext
            target raises (fail closed), or logs an ERROR when acknowledged
            here. Loopback plaintext targets log a WARNING.
        async_logging: When True, enqueue writes on the BaseStatsStore worker
            queue.
        max_logging_queue: Maximum queued operations when async logging is on.
        batch_writes: Whether to batch query-log writes via ``insert_many``.
        batch_time_sec: Max age of pending query-log batch before flush.
        batch_max_size: Max pending query-log docs before forced flush.
        retention_max_records: Optional cap on retained query-log documents.
        retention_days: Optional age limit (in days) for query-log documents.
        retention_max_bytes: Optional estimated byte cap for query-log docs.
        retention_prune_interval_seconds: Optional prune interval gate.
        retention_prune_every_n_inserts: Optional prune cadence by insert count.
        retention_native_ttl: Whether to create a MongoDB TTL index on ts_dt.

    Outputs:
        Initialized MongoStatsStore instance with ensured collections/indexes.
    """

    # Aliases used by the stats backend registry.
    aliases = ("mongo", "mongodb")

    def __init__(
        self,
        uri: str | None = None,
        host: str = "127.0.0.1",
        port: int = 27017,
        username: str | None = None,
        password: str | None = None,
        database: str = "foghorn_stats",
        connect_kwargs: dict[str, Any] | None = None,
        allow_insecure: bool = False,
        async_logging: bool = False,
        max_logging_queue: int = 16384,
        batch_writes: bool = False,
        batch_time_sec: float = 15.0,
        batch_max_size: int = 1000,
        retention_max_records: int | None = None,
        retention_days: float | None = None,
        retention_max_bytes: int | None = None,
        retention_prune_interval_seconds: float | None = None,
        retention_prune_every_n_inserts: int | None = None,
        retention_native_ttl: bool = True,
        **_: Any,
    ) -> None:
        mongo_mod = import_mongo_driver()
        connect_kwargs = dict(connect_kwargs or {})

        # Fail closed on plaintext to non-loopback hosts unless acknowledged,
        # before any connection is opened.
        plaintext_reason = mongo_plaintext_reason(uri, connect_kwargs)
        if plaintext_reason:
            if uri:
                hosts = mongo_uri_hosts(uri)
                target = ", ".join(hosts) or "<unparseable uri>"
            else:
                target = f"{host}:{port}"
            note_plaintext_target(
                logger,
                "MongoDB query-log backend",
                target,
                plaintext_reason,
                allow_insecure=as_bool(allow_insecure),
            )

        if uri:
            self._client = mongo_mod.MongoClient(uri, **connect_kwargs)
        else:
            kwargs: dict[str, Any] = {
                "host": host,
                "port": int(port),
            }
            if username is not None:
                kwargs["username"] = username
            if password is not None:
                kwargs["password"] = password
            kwargs.update(connect_kwargs)
            self._client = mongo_mod.MongoClient(**kwargs)

        # Use synchronous logging by default for Mongo stats backend.
        self._async_logging = bool(async_logging)
        # BaseStatsStore worker queue capacity
        try:
            self._max_logging_queue = int(max_logging_queue)
        except Exception:
            logger.warning("invalid max_logging_queue; falling back to 16384", exc_info=True)
            self._max_logging_queue = 16384
        self._batch_writes = bool(batch_writes)
        self._batch_time_sec = float(batch_time_sec)
        self._batch_max_size = int(batch_max_size)
        self._batch_lock = threading.RLock()
        self._pending_query_log_docs: list[dict[str, Any]] = []
        self._pending_query_log_retention = False
        self._last_flush = time.time()
        self._query_log_retention_max_records = BaseStatsStore._normalize_retention_max_records(
            retention_max_records
        )
        self._query_log_retention_days = BaseStatsStore._normalize_retention_days(retention_days)
        self._query_log_retention_max_bytes = BaseStatsStore._normalize_retention_max_bytes(
            retention_max_bytes
        )
        self._query_log_retention_prune_interval_seconds = (
            BaseStatsStore._normalize_retention_prune_interval_seconds(
                retention_prune_interval_seconds
            )
        )
        normalized_prune_every_n_inserts = (
            BaseStatsStore._normalize_retention_prune_every_n_inserts(
                retention_prune_every_n_inserts
            )
        )
        (
            self._query_log_retention_prune_interval_seconds,
            self._query_log_retention_prune_every_n_inserts,
        ) = BaseStatsStore._normalize_retention_prune_cadence_defaults(
            retention_max_records=self._query_log_retention_max_records,
            retention_max_bytes=self._query_log_retention_max_bytes,
            retention_prune_interval_seconds=self._query_log_retention_prune_interval_seconds,
            retention_prune_every_n_inserts=normalized_prune_every_n_inserts,
        )
        self._query_log_retention_seen_inserts = 0
        self._query_log_retention_last_prune_ts = 0.0
        self._retention_native_ttl = bool(retention_native_ttl)

        self._db = self._client[database]
        self._counts = self._db["counts"]
        self._query_log = self._db["query_log"]

        self._ensure_indexes()

    # ------------------------------------------------------------------
    # Schema and connection helpers
    # ------------------------------------------------------------------
    def _ensure_indexes(self) -> None:
        """Ensure indexes exist on counts and query_log collections.

        Inputs:
            None.

        Outputs:
            None; creates indexes if they do not already exist.
        """

        try:
            # Unique composite key for counts documents.
            self._counts.create_index([("scope", 1), ("key", 1)], unique=True)

            # Query-log indexes mirroring SQLite/SQL backends.
            self._query_log.create_index([("ts", 1)], name="idx_query_log_ts")
            self._query_log.create_index([("name", 1), ("ts", 1)], name="idx_query_log_name_ts")
            self._query_log.create_index(
                [("client_ip", 1), ("ts", 1)], name="idx_query_log_client_ts"
            )
            self._query_log.create_index(
                [("upstream_id", 1), ("ts", 1)], name="idx_query_log_upstream_ts"
            )
            if self._retention_native_ttl and self._query_log_retention_days is not None:
                ttl_seconds = max(
                    1,
                    int(float(self._query_log_retention_days) * 86400.0),
                )
                self._query_log.create_index(
                    [("ts_dt", 1)],
                    name="idx_query_log_ts_ttl",
                    expireAfterSeconds=int(ttl_seconds),
                )
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("_ensure_indexes error: %s", exc, exc_info=True)  # noqa: G201

    # ------------------------------------------------------------------
    # Health and lifecycle
    # ------------------------------------------------------------------
    def _flush_pending_query_log_docs(self) -> None:
        """Flush buffered query-log documents when batching is enabled.

        Inputs:
            None.

        Outputs:
            None.
        """

        if not self._batch_writes:
            return
        with self._batch_lock:
            self._flush_pending_query_log_docs_locked()

    def _flush_pending_writes_if_needed(self) -> None:
        """Flush batched query-log documents so subsequent reads are consistent.

        Inputs:
            None.

        Outputs:
            None.
        """

        self._flush_pending_query_log_docs()

    def _maybe_flush_pending_query_log_docs_locked(self) -> None:
        """Flush buffered query-log docs when size/time thresholds are met.

        Inputs:
            None. Caller must hold ``self._batch_lock``.

        Outputs:
            None.
        """

        if not self._batch_writes:
            return
        docs_len = len(self._pending_query_log_docs)
        if docs_len == 0:
            return

        now = time.time()
        age = now - self._last_flush
        if docs_len >= self._batch_max_size or age >= self._batch_time_sec:
            self._flush_pending_query_log_docs_locked()

    def _flush_pending_query_log_docs_locked(self) -> None:
        """Flush buffered query-log docs via ``insert_many``.

        Inputs:
            None. Caller must hold ``self._batch_lock``.

        Outputs:
            None.
        """

        if not self._pending_query_log_docs:
            return

        docs = list(self._pending_query_log_docs)
        run_retention = bool(self._pending_query_log_retention)

        try:
            self._query_log.insert_many(docs)
            self._pending_query_log_docs.clear()
            self._pending_query_log_retention = False
            self._last_flush = time.time()
        except Exception as exc:  # pragma: no cover - defensive
            logger.error(  # noqa: G201
                "batched query_log flush failed: %s",
                exc,
                exc_info=True,
            )
            # Best-effort behavior: drop uncertain partial batches to avoid
            # duplicate retries.
            self._pending_query_log_docs.clear()
            self._pending_query_log_retention = False
            self._last_flush = time.time()
            return

        if run_retention:
            self._apply_query_log_retention()

    def health_check(self) -> bool:
        """Return True when the underlying MongoDB store is usable.

        Inputs:
            None.

        Outputs:
            bool: True when a trivial connectivity probe succeeds, else False.
        """

        try:
            # Use a cheap ping command against the admin database.
            self._client.admin.command("ping")
            return True
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("mongodb ping probe failed: %s", exc, exc_info=True)
            return False

    def validate_connection(self) -> bool:
        """Brief: Return True when the configured backend is reachable.

        Inputs:
          - None.

        Outputs:
          - bool: Result of the driver-level connectivity probe.
        """

        return self.health_check()

    def close(self) -> None:
        """Close the underlying MongoDB client.

        Inputs:
            None.

        Outputs:
            None; client is closed if open.
        """

        try:
            self._flush_pending_query_log_docs()
            client = getattr(self, "_client", None)
            if client is not None:  # pragma: nocover - _client is normally present
                client.close()
        except Exception:  # pragma: no cover - defensive
            logger.exception("Error while closing client")

    # ------------------------------------------------------------------
    # Counter API
    # ------------------------------------------------------------------
    def _increment_count(self, scope: str, key: str, delta: int = 1) -> None:
        """Increment an aggregate counter in the counts collection.

        Inputs:
            scope: Logical scope (e.g. "totals").
            key: Counter key within the scope.
            delta: Increment value (may be negative).

        Outputs:
            None.
        """

        try:
            self._counts.update_one(
                {"scope": scope, "key": key},
                {"$inc": {"value": int(delta)}},
                upsert=True,
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("increment_count error: %s", exc, exc_info=True)  # noqa: G201

    def set_count(self, scope: str, key: str, value: int) -> None:
        """Set an aggregate counter in the counts collection.

        Inputs:
            scope: Logical scope.
            key: Counter key within the scope.
            value: New integer value to set.

        Outputs:
            None.
        """

        try:
            self._counts.update_one(
                {"scope": scope, "key": key},
                {"$set": {"value": int(value)}},
                upsert=True,
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("set_count error: %s", exc, exc_info=True)  # noqa: G201

    def has_counts(self) -> bool:
        """Return True if the counts collection contains at least one document.

        Inputs:
            None.

        Outputs:
            bool indicating whether counts has documents.
        """

        try:
            return self._counts.find_one({}, {"_id": 1}) is not None
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("has_counts error: %s", exc, exc_info=True)  # noqa: G201
            return False

    def export_counts(self) -> dict[str, dict[str, int]]:
        """Export all aggregate counters from the counts collection.

        Inputs:
            None.

        Outputs:
            Mapping of scope -> {key -> value} for all documents in counts.
        """

        result: dict[str, dict[str, int]] = {}
        try:
            for doc in self._counts.find({}, {"_id": 0, "scope": 1, "key": 1, "value": 1}):
                scope = str(doc.get("scope", ""))
                key = str(doc.get("key", ""))
                scope_map = result.setdefault(scope, {})
                try:
                    scope_map[key] = int(doc.get("value", 0))
                except (TypeError, ValueError):  # pragma: no cover - defensive
                    continue
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("export_counts error: %s", exc, exc_info=True)  # noqa: G201
        return result

    # ------------------------------------------------------------------
    # Query-log API
    # ------------------------------------------------------------------
    def _insert_query_log(
        self,
        ts: float,
        client_ip: str,
        name: str,
        qtype: str,
        upstream_id: str | None,
        rcode: str | None,
        status: str | None,
        error: str | None,
        first: str | None,
        result_json: str,
        latency_ms: float | None = None,
        client_host: str | None = None,
        listener_id: str | None = None,
        protocol: str | None = None,
    ) -> None:
        """Append a DNS query entry to the query_log collection.

        Inputs:
            ts: Unix timestamp (float seconds).
            client_ip: Client IP address string.
            name: Normalized query name.
            qtype: Query type string.
            upstream_id: Optional upstream identifier.
            rcode: Optional DNS response code.
            status: Optional high-level status string.
            error: Optional error summary.
            first: Optional first answer value.
            result_json: JSON-encoded result payload.
            latency_ms: Optional end-to-end latency in milliseconds (stored
                as null when the caller has no timing).
            client_host: Optional hostname hint for client_ip (accepted for
            signature parity; not persisted by this backend).
            listener_id: Optional listener bind address ("host:port"); stored
                as null when the listener identity is unknown.
            protocol: Optional listener/transport name ("udp"/"tcp"/"dot"/"doh");
                stored as null when the transport is unknown.


        Outputs:
            None.
        """

        try:
            doc = {
                "ts": float(ts),
                "ts_dt": datetime.fromtimestamp(float(ts), tz=UTC),
                "client_ip": client_ip,
                "name": name,
                "qtype": qtype,
                "upstream_id": upstream_id,
                "rcode": rcode,
                "status": status,
                "error": error,
                "first": first,
                "result_json": result_json,
                "latency_ms": float(latency_ms) if latency_ms is not None else None,
                "listener_id": listener_id if listener_id else None,
                "protocol": protocol if protocol else None,
            }
            if not self._batch_writes:
                self._query_log.insert_one(doc)
                self._apply_query_log_retention()
                return

            with self._batch_lock:
                self._pending_query_log_docs.append(doc)
                self._pending_query_log_retention = True
                self._maybe_flush_pending_query_log_docs_locked()
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("insert_query_log error: %s", exc, exc_info=True)  # noqa: G201

    def _apply_query_log_retention(self) -> None:
        """Brief: Enforce configured query-log retention limits.

        Inputs:
            None.

        Outputs:
            None; removes old rows and/or over-limit rows when retention is
            configured.
        """

        cutoff_ts = BaseStatsStore._retention_cutoff_ts(
            self._query_log_retention_days,
            now_ts=time.time(),
        )
        max_records = self._query_log_retention_max_records
        max_bytes = self._query_log_retention_max_bytes

        if cutoff_ts is None and max_records is None and max_bytes is None:
            return
        if not self._should_run_query_log_retention_prune(now_ts=time.time()):
            return

        try:
            if cutoff_ts is not None:
                self._query_log.delete_many({"ts": {"$lt": float(cutoff_ts)}})

            if max_records is not None:
                self._prune_query_log_to_max_records(int(max_records))

            if max_bytes is not None:
                keep_ids_by_size: list[object] = []
                retained_bytes = 0
                cursor = self._query_log.find(
                    {},
                    {
                        "_id": 1,
                        "client_ip": 1,
                        "name": 1,
                        "qtype": 1,
                        "upstream_id": 1,
                        "rcode": 1,
                        "status": 1,
                        "error": 1,
                        "first": 1,
                        "result_json": 1,
                    },
                ).sort([("ts", -1), ("_id", -1)])
                for doc in cursor:
                    doc_id = doc.get("_id")
                    if doc_id is None:  # pragma: nocover - Mongo documents include _id
                        continue

                    doc_bytes = self._estimate_query_log_doc_bytes(doc)
                    if keep_ids_by_size and (retained_bytes + doc_bytes) > int(max_bytes):
                        break
                    keep_ids_by_size.append(doc_id)
                    retained_bytes += int(doc_bytes)

                if keep_ids_by_size:
                    self._query_log.delete_many({"_id": {"$nin": keep_ids_by_size}})
                else:
                    self._query_log.delete_many({})
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("retention prune failed: %s", exc, exc_info=True)  # noqa: G201

    def _prune_query_log_to_max_records(self, max_records: int) -> None:
        """Brief: Remove oldest docs beyond a max-record retention boundary.

        Inputs:
            max_records: Maximum documents to retain in query_log.

        Outputs:
            None.
        """

        if max_records <= 0:
            return

        cutoff_cursor = (
            self._query_log.find({}, {"_id": 1, "ts": 1})
            .sort([("ts", -1), ("_id", -1)])
            .skip(int(max_records))
            .limit(1)
        )
        cutoff_doc = next(iter(cutoff_cursor), None)
        if not isinstance(cutoff_doc, dict):  # pragma: nocover - defensive
            return

        cutoff_ts_raw = cutoff_doc.get("ts")
        cutoff_id = cutoff_doc.get("_id")
        if cutoff_ts_raw is None or cutoff_id is None:  # pragma: nocover - defensive
            return

        cutoff_ts = float(cutoff_ts_raw)
        self._query_log.delete_many(
            {
                "$or": [
                    {"ts": {"$lt": cutoff_ts}},
                    {"ts": cutoff_ts, "_id": {"$lte": cutoff_id}},
                ]
            }
        )

    @staticmethod
    def _estimate_query_log_doc_bytes(doc: dict[str, Any]) -> int:
        """Brief: Estimate storage bytes for a query_log document.

        Inputs:
            doc: Mongo query_log document.

        Outputs:
            int: Approximate encoded byte size used for retention capping.
        """

        total = 64
        for key in (
            "client_ip",
            "name",
            "qtype",
            "upstream_id",
            "rcode",
            "status",
            "error",
            "first",
            "result_json",
        ):
            value = doc.get(key)
            if value is None:
                continue
            if isinstance(value, str):
                total += len(value.encode("utf-8"))
            else:
                total += len(str(value).encode("utf-8"))
        return int(total)

    def has_query_log(self) -> bool:
        """Return True if the query_log collection contains at least one document.

        Inputs:
            None.

        Outputs:
            bool indicating whether query_log has documents.
        """

        self._flush_pending_query_log_docs()
        try:
            return self._query_log.find_one({}, {"_id": 1}) is not None
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("has_query_log error: %s", exc, exc_info=True)  # noqa: G201
            return False

    def supports_query_log_clear(self) -> bool:
        """Brief: Return True because MongoDB backend supports filtered clears.

        Inputs:
            None.

        Outputs:
            bool: Always True.
        """

        return True

    @staticmethod
    def _append_optional_text_filter(
        raw_filters: dict[str, Any],
        key: str,
        *,
        filters: dict[str, Any],
        normalized: dict[str, Any],
        field: str,
        normalizer: Callable[[str], str],
        case_insensitive_exact: bool = False,
        normalized_value_normalizer: Callable[[str], str] | None = None,
    ) -> None:
        """Brief: Add a normalized optional text filter to Mongo query fragments.

        Inputs:
            raw_filters: Raw filter mapping provided by the caller.
            key: Filter key to inspect in ``raw_filters``.
            filters: Mutable Mongo query filter document.
            normalized: Mutable normalized-filter output mapping.
            field: Mongo document field name to match.
            normalizer: Callable applied to stripped filter text.
            case_insensitive_exact: When True, use anchored case-insensitive regex.
            normalized_value_normalizer: Optional callable to normalize reported
                value stored in ``normalized``.

        Outputs:
            None.
        """

        raw_value = raw_filters.get(key)
        if raw_value is None:
            return
        value_text = str(raw_value).strip()
        if not value_text:
            return
        value = normalizer(value_text)
        if case_insensitive_exact:
            filters[field] = {"$regex": f"^{re.escape(value)}$", "$options": "i"}
        else:
            filters[field] = value
        if normalized_value_normalizer is not None:
            normalized[key] = normalized_value_normalizer(value)
        else:
            normalized[key] = value

    def clear_query_log(
        self,
        *,
        filters: dict[str, Any] | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Brief: Delete query-log rows matching optional filters.

        Inputs:
            filters: Optional filter mapping supporting before_ts, client_ip,
                qname, qtype, rcode, status, listener_id, and protocol (the
                "secure"/"insecure" aliases expand to their transport groups).
            dry_run: When True, only return match counts.

        Outputs:
            Dict with keys matched/deleted/dry_run/filters.
        """

        raw = dict(filters or {})
        normalized = BaseStatsStore._normalize_query_log_clear_filters(
            raw,
            qname_normalizer=_normalize_domain,
        )
        filters = {}
        if "before_ts" in normalized:
            filters["ts"] = {"$lt": float(normalized["before_ts"])}
        if "client_ip" in normalized:
            filters["client_ip"] = normalized["client_ip"]
        if "qname" in normalized:
            qname = str(normalized["qname"])
            filters["name"] = {
                "$regex": f"(^|\\.){re.escape(qname)}$",
                "$options": "i",
            }
        if "qtype" in normalized:
            filters["qtype"] = normalized["qtype"]
        if "rcode" in normalized:
            filters["rcode"] = normalized["rcode"]
        if "status" in normalized:
            filters["status"] = {
                "$regex": f"^{re.escape(str(normalized['status']))}$",
                "$options": "i",
            }
        if "listener_id" in normalized:
            filters["listener_id"] = normalized["listener_id"]
        if "protocol" in normalized:
            filters["protocol"] = _protocol_filter(str(normalized["protocol"]))

        self._flush_pending_query_log_docs()
        matched = int(self._query_log.count_documents(filters))
        deleted = 0
        if not dry_run and matched > 0:
            deleted_res = self._query_log.delete_many(filters)
            deleted = int(getattr(deleted_res, "deleted_count", 0) or 0)
        return {
            "matched": int(matched),
            "deleted": int(0 if dry_run else deleted),
            "dry_run": bool(dry_run),
            "filters": normalized,
        }

    def select_query_log(  # type: ignore[override]
        self,
        client_ip: str | None = None,
        qtype: str | None = None,
        qname: str | None = None,
        rcode: str | None = None,
        status: str | None = None,
        source: str | None = None,
        ede_code: str | None = None,
        listener_id: str | None = None,
        protocol: str | None = None,
        upstream: str | None = None,
        start_ts: float | None = None,
        end_ts: float | None = None,
        page: int = 1,
        page_size: int = 100,
    ) -> QueryLogSelectResult:
        """Select query_log documents with basic filtering and pagination.

        Inputs:
            client_ip: Optional client IP filter.
            qtype: Optional qtype filter.
            qname: Optional domain filter (name and subdomains).
            rcode: Optional rcode filter.
            status: Optional status filter.
            source: Optional result.source filter.
            ede_code: Optional result.ede_code filter.
            listener_id: Optional exact listener bind address ("host:port") filter.
            protocol: Optional transport name ("udp"/"tcp"/"dot"/"doh") filter,
                matched case-insensitively.
            upstream: Optional upstream identifier filter, matched
                case-insensitively against the stored upstream_id.
            start_ts: Optional inclusive start timestamp.
            end_ts: Optional exclusive end timestamp.
            page: 1-based page index.
            page_size: Max rows per page.

        Outputs:
            Dictionary with total, page, page_size, total_pages, and items.
        """

        normalized_args = BaseStatsStore._normalize_query_log_select_args(
            client_ip=client_ip,
            qtype=qtype,
            qname=qname,
            rcode=rcode,
            status=status,
            source=source,
            ede_code=ede_code,
            listener_id=listener_id,
            protocol=protocol,
            upstream=upstream,
            start_ts=start_ts,
            end_ts=end_ts,
            page=page,
            page_size=page_size,
            qname_normalizer=_normalize_domain,
        )
        page_i = int(normalized_args["page"])
        page_size_i = int(normalized_args["page_size"])

        filters: dict[str, Any] = {}
        client_ip_s = normalized_args["client_ip"]
        qtype_s = normalized_args["qtype"]
        qname_s = normalized_args["qname"]
        rcode_s = normalized_args["rcode"]
        status_s = normalized_args["status"]
        status_raw = (
            str(status).strip()
            if status is not None
            else (str(status_s).strip() if status_s is not None else "")
        )
        source_s = normalized_args["source"]
        listener_id_s = normalized_args["listener_id"]
        protocol_s = normalized_args["protocol"]
        upstream_s = normalized_args["upstream"]
        start_ts_f = normalized_args["start_ts"]
        end_ts_f = normalized_args["end_ts"]
        ede_code_i = normalized_args["ede_code"]
        ede_code_invalid = bool(normalized_args["ede_code_invalid"])
        has_ede_code_filter = bool(normalized_args["has_ede_code_filter"])
        if client_ip_s:
            filters["client_ip"] = client_ip_s
        if qtype_s:
            filters["qtype"] = qtype_s
        if qname_s:
            # Suffix match (name + subdomains), matching the clear path.
            filters["name"] = {
                "$regex": f"(^|\\.){re.escape(qname_s)}$",
                "$options": "i",
            }
        if rcode_s:
            filters["rcode"] = rcode_s
        if status_s:
            pattern_value = status_raw if status_raw else str(status_s)
            filters["status"] = {
                "$regex": f"^{re.escape(pattern_value)}$",
                "$options": "i",
            }
        if listener_id_s:
            filters["listener_id"] = listener_id_s
        if protocol_s:
            filters["protocol"] = _protocol_filter(protocol_s)
        if upstream_s:
            # Match case-insensitively against the stored upstream_id, matching
            # the SQL backends' LOWER(upstream_id) comparison.
            filters["upstream_id"] = {
                "$regex": f"^{re.escape(upstream_s)}$",
                "$options": "i",
            }
        source_or: list[dict[str, Any]] | None = None
        if source_s:
            compact = re.escape(f'"source":"{source_s}"')
            spaced = re.escape(f'"source": "{source_s}"')
            source_or = [
                {"result_json": {"$regex": compact, "$options": "i"}},
                {"result_json": {"$regex": spaced, "$options": "i"}},
            ]
        ede_or: list[dict[str, Any]] | None = None
        if has_ede_code_filter:
            if ede_code_invalid:
                filters["_id"] = {"$exists": False}
            else:
                ede_code_txt = str(ede_code_i)
                ede_or = [
                    {
                        "result_json": {
                            "$regex": re.escape(f'"ede_code":{ede_code_txt},'),
                            "$options": "i",
                        }
                    },
                    {
                        "result_json": {
                            "$regex": re.escape(f'"ede_code":{ede_code_txt}' + "}"),
                            "$options": "i",
                        }
                    },
                    {
                        "result_json": {
                            "$regex": re.escape(f'"ede_code":"{ede_code_txt}"'),
                            "$options": "i",
                        }
                    },
                    {
                        "result_json": {
                            "$regex": re.escape(f'"ede_code": {ede_code_txt}' + "}"),
                            "$options": "i",
                        }
                    },
                    {
                        "result_json": {
                            "$regex": re.escape(f'"ede_code":"{ede_code_txt}"'),
                            "$options": "i",
                        }
                    },
                    {
                        "result_json": {
                            "$regex": re.escape(f'"ede_code": "{ede_code_txt}"'),
                            "$options": "i",
                        }
                    },
                ]
        if source_or and ede_or:
            filters["$and"] = [{"$or": source_or}, {"$or": ede_or}]
        elif source_or:
            filters["$or"] = source_or
        elif ede_or:
            filters["$or"] = ede_or
        if start_ts_f is not None or end_ts_f is not None:
            ts_cond: dict[str, Any] = {}
            if start_ts_f is not None:
                ts_cond["$gte"] = start_ts_f
            if end_ts_f is not None:
                ts_cond["$lt"] = end_ts_f
            filters["ts"] = ts_cond
        self._flush_pending_query_log_docs()

        try:
            total = int(self._query_log.count_documents(filters))
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("select_query_log count error: %s", exc, exc_info=True)  # noqa: G201
            total = 0

        offset = (page_i - 1) * page_size_i
        items: list[dict[str, Any]] = []
        try:
            cursor = (
                self._query_log.find(filters)
                .sort([("ts", -1), ("_id", -1)])
                .skip(offset)
                .limit(page_size_i)
            )
            for doc in cursor:
                try:
                    raw_json = doc.get("result_json") or "{}"
                    result_obj = json.loads(raw_json)
                    if not isinstance(result_obj, dict):
                        result_obj = {"value": result_obj}
                except Exception as exc:
                    logger.debug(
                        "select_query_log result_json parse failed: %s",
                        exc,
                        exc_info=True,
                    )
                    result_obj = {}

                source_val = result_obj.get("source")
                if source_val is not None and not isinstance(source_val, str):
                    source_val = str(source_val)

                items.append(
                    {
                        "id": str(doc.get("_id")),
                        "ts": float(doc.get("ts", 0.0)),
                        "client_ip": str(doc.get("client_ip", "")),
                        "qname": str(doc.get("name", "")),
                        "qtype": str(doc.get("qtype", "")),
                        "upstream_id": (
                            str(doc.get("upstream_id"))
                            if doc.get("upstream_id") is not None
                            else None
                        ),
                        "rcode": (str(doc.get("rcode")) if doc.get("rcode") is not None else None),
                        "status": (
                            str(doc.get("status")) if doc.get("status") is not None else None
                        ),
                        "error": (str(doc.get("error")) if doc.get("error") is not None else None),
                        "first": (str(doc.get("first")) if doc.get("first") is not None else None),
                        "result": result_obj,
                        "listener_id": (
                            str(doc.get("listener_id"))
                            if doc.get("listener_id") is not None
                            else None
                        ),
                        "protocol": (
                            str(doc.get("protocol")) if doc.get("protocol") is not None else None
                        ),
                        "source": (source_val if isinstance(source_val, str) else None),
                    }
                )
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("select_query_log rows error: %s", exc, exc_info=True)  # noqa: G201

        total_pages = (total + page_size_i - 1) // page_size_i if page_size_i > 0 else 0
        return QueryLogSelectResult(
            total=total,
            page=page_i,
            page_size=page_size_i,
            total_pages=total_pages,
            items=items,
        )

    def aggregate_query_log_counts(
        self,
        start_ts: float,
        end_ts: float,
        interval_seconds: int,
        client_ip: str | None = None,
        qtype: str | None = None,
        qname: str | None = None,
        rcode: str | None = None,
        listener_id: str | None = None,
        protocol: str | None = None,
        group_by: str | None = None,
    ) -> QueryLogAggregateResult:
        """Aggregate query_log counts into fixed time buckets.

        Inputs:
            start_ts: Inclusive start timestamp.
            end_ts: Exclusive end timestamp.
            interval_seconds: Bucket size in seconds.
            client_ip: Optional client IP filter.
            qtype: Optional qtype filter.
            qname: Optional domain filter (name and subdomains).
            rcode: Optional rcode filter.
            listener_id: Optional exact listener bind address ("host:port") filter.
            protocol: Optional transport name ("udp"/"tcp"/"dot"/"doh") filter,
                matched case-insensitively.
            group_by: Optional grouping dimension (client_ip/qtype/qname/rcode/
                listener_id/protocol).

        Outputs:
            Mapping with window metadata and aggregated bucket counts.
        """

        start_f, end_f, interval_i = BaseStatsStore._normalize_interval_args(
            start_ts, end_ts, interval_seconds
        )
        if interval_i <= 0 or end_f <= start_f:
            return QueryLogAggregateResult(
                start_ts=start_f,
                end_ts=end_f,
                interval_seconds=interval_i,
                items=[],
            )

        filters: dict[str, Any] = {"ts": {"$gte": start_f, "$lt": end_f}}
        if client_ip:
            filters["client_ip"] = client_ip.strip()
        if qtype:
            filters["qtype"] = qtype.strip().upper()
        if qname:
            # Suffix match (name + subdomains), matching the select/clear paths.
            qname_s = BaseStatsStore._normalize_qname_filter(
                qname, qname_normalizer=_normalize_domain
            )
            if qname_s:
                filters["name"] = {
                    "$regex": f"(^|\\.){re.escape(qname_s)}$",
                    "$options": "i",
                }
        if rcode:
            filters["rcode"] = rcode.strip().upper()
        if listener_id:
            filters["listener_id"] = listener_id.strip()
        if protocol:
            filters["protocol"] = _protocol_filter(protocol.strip().lower())

        group_col = None
        group_label = None
        if group_by:
            gb = str(group_by).strip().lower()
            mapping = {
                "client_ip": "client_ip",
                "qtype": "qtype",
                "qname": "name",
                "rcode": "rcode",
                "listener_id": "listener_id",
                "protocol": "protocol",
            }
            if gb in mapping:
                group_col = mapping[gb]
                group_label = gb
        self._flush_pending_query_log_docs()

        rows: list[tuple[int, str | None, int]] = []
        try:
            if group_col:
                pipeline = [
                    {"$match": filters},
                    {
                        "$project": {
                            "bucket": {
                                "$floor": {
                                    "$divide": [
                                        {"$subtract": ["$ts", float(start_f)]},
                                        float(interval_i),
                                    ]
                                }
                            },
                            "group_value": f"${group_col}",
                        }
                    },
                    {
                        "$group": {
                            "_id": {
                                "bucket": "$bucket",
                                "group_value": "$group_value",
                            },
                            "c": {"$sum": 1},
                        }
                    },
                    {"$sort": {"_id.bucket": 1}},
                    {"$limit": int(MAX_QUERY_LOG_AGG_GROUPED_RESULTS) + 1},
                ]
                for doc in self._query_log.aggregate(pipeline):
                    try:
                        bucket = int(doc["_id"]["bucket"])
                        c_i = int(doc.get("c", 0))
                    except Exception as exc:
                        logger.debug(
                            "aggregate_query_log_counts row parse failed: %s",
                            exc,
                            exc_info=True,
                        )
                        continue
                    group_value = doc["_id"].get("group_value")
                    rows.append(
                        (
                            bucket,
                            str(group_value) if group_value is not None else None,
                            c_i,
                        )
                    )
            else:
                pipeline = [
                    {"$match": filters},
                    {
                        "$project": {
                            "bucket": {
                                "$floor": {
                                    "$divide": [
                                        {"$subtract": ["$ts", float(start_f)]},
                                        float(interval_i),
                                    ]
                                }
                            }
                        }
                    },
                    {"$group": {"_id": "$bucket", "c": {"$sum": 1}}},
                    {"$sort": {"_id": 1}},
                ]
                for doc in self._query_log.aggregate(pipeline):
                    try:
                        bucket = int(doc["_id"])
                        c_i = int(doc.get("c", 0))
                    except Exception as exc:
                        logger.debug(
                            "aggregate_query_log_counts row parse failed: %s",
                            exc,
                            exc_info=True,
                        )
                        continue
                    rows.append((bucket, None, c_i))
        except Exception as exc:  # pragma: no cover - defensive
            logger.error(  # noqa: G201
                "aggregate_query_log_counts error: %s",
                exc,
                exc_info=True,
            )
            rows = []

        if not group_col:
            try:
                num = enforce_query_log_aggregate_bucket_limit(start_f, end_f, interval_i)
            except ValueError as exc:
                logger.warning("aggregate_query_log_counts rejected: %s", exc)
                return QueryLogAggregateResult(
                    start_ts=start_f,
                    end_ts=end_f,
                    interval_seconds=interval_i,
                    items=[],
                )
            by_bucket = {b: c for (b, _g, c) in rows}
            items: list[dict[str, Any]] = []
            for b in range(num):
                b_start = start_f + (b * interval_i)
                b_end = min(end_f, b_start + interval_i)
                items.append(
                    {
                        "bucket": b,
                        "bucket_start_ts": b_start,
                        "bucket_end_ts": b_end,
                        "count": int(by_bucket.get(b, 0)),
                    }
                )
            return QueryLogAggregateResult(
                start_ts=start_f,
                end_ts=end_f,
                interval_seconds=interval_i,
                items=items,
            )

        items2: list[dict[str, Any]] = []
        for b, g, c in rows:
            b_start = start_f + (b * interval_i)
            b_end = min(end_f, b_start + interval_i)
            items2.append(
                {
                    "bucket": int(b),
                    "bucket_start_ts": b_start,
                    "bucket_end_ts": b_end,
                    "group_by": group_label,
                    "group": g,
                    "count": int(c),
                }
            )

        return QueryLogAggregateResult(
            start_ts=start_f,
            end_ts=end_f,
            interval_seconds=interval_i,
            items=items2,
        )

    # ------------------------------------------------------------------
    # Count rebuild helpers
    # ------------------------------------------------------------------
    def _clear_counts_for_rebuild(self) -> None:
        """Clear counts collection before shared rebuild flow runs.

        Inputs:
            None.

        Outputs:
            None.
        """

        self._counts.delete_many({})

    def _iter_query_log_for_rebuild(self) -> list[dict[str, Any]]:
        """Return query-log rows consumed by shared BaseStatsStore rebuild logic.

        Inputs:
            None.

        Outputs:
            List of row mappings with count-rebuild fields.
        """

        rows: list[dict[str, Any]] = []
        cursor = self._query_log.find(
            {},
            {
                "client_ip": 1,
                "name": 1,
                "qtype": 1,
                "upstream_id": 1,
                "rcode": 1,
                "status": 1,
                "error": 1,
                "result_json": 1,
            },
        )
        for doc in cursor:
            if not isinstance(doc, dict):
                continue
            rows.append(
                {
                    "client_ip": doc.get("client_ip"),
                    "name": doc.get("name"),
                    "qtype": doc.get("qtype"),
                    "upstream_id": doc.get("upstream_id"),
                    "rcode": doc.get("rcode"),
                    "status": doc.get("status"),
                    "result_json": doc.get("result_json"),
                }
            )
        return rows

    def rebuild_counts_from_query_log(
        self,
        logger_obj: logging.Logger | None = None,
    ) -> None:
        """Rebuild counts by aggregating over all documents in query_log.

        Inputs:
            logger_obj: Optional logger used for warnings and errors.

        Outputs:
            None; counts collection is cleared and recomputed from query_log.
        """

        super().rebuild_counts_from_query_log(logger_obj=logger_obj)

    def rebuild_counts_if_needed(
        self,
        force_rebuild: bool = False,
        logger_obj: logging.Logger | None = None,
    ) -> None:
        """Conditionally rebuild counts based on current DB state and flags.

        Inputs:
            force_rebuild: When True, always rebuild when query_log has rows.
            logger_obj: Optional logger used for informational messages.

        Outputs:
            None.
        """

        super().rebuild_counts_if_needed(force_rebuild=force_rebuild, logger_obj=logger_obj)
