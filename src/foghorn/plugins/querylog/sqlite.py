"""SQLite-backed implementation of the BaseStatsStore interface.

Inputs:
  - Constructed via the statistics.persistence configuration fields
    (db_path, batch_writes, batch_time_sec, batch_max_size), typically
    through load_stats_store_backend().

Outputs:
  - Concrete backend instance that can be passed to StatsCollector and
    StatsReporter for persistent statistics and query-log storage.
"""

from __future__ import annotations

import json
import logging
import math
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from foghorn.plugins.querylog.base import (
    BaseStatsStore,
    QueryLogAggregateResult,
    QueryLogSelectResult,
)
from foghorn.plugins.querylog.common import (
    BLOCKED_QUERY_STATUSES,
    SQLITE_QUERY_LOG_MIGRATION_SCRIPT,
    ensure_query_log_columns,
)
from foghorn.plugins.querylog.common import normalize_domain as _normalize_domain
from foghorn.plugins.querylog.sql_common import iter_query_log_for_rebuild
from foghorn.plugins.sql_reconnect import is_transient_sqlite_lock_error
from foghorn.plugins.sql_safety import (
    QueryLogWhereBuilder,
    build_query_log_aggregate_where,
    build_query_log_clear_where,
    build_query_log_select_where,
    embed_validated_identifier,
    like_escape,
    resolve_query_log_group_column,
    sql_concat,
    sql_with_where,
)
from foghorn.security_limits import (
    MAX_QUERY_LOG_AGG_GROUPED_RESULTS,
    enforce_query_log_aggregate_bucket_limit,
)

logger = logging.getLogger(__name__)

# Columns the current query_log schema requires beyond the pre-upgrade
# baseline. Existing databases missing any of them fail closed at startup
# until the offline migration script runs; fresh installs create the full
# schema and are unaffected.
QUERY_LOG_REQUIRED_COLUMNS: tuple[str, ...] = (
    "latency_ms",
    "client_host",
    "server_id",
    "listener_id",
    "protocol",
)

# SQLite is embedded, so there is no server connection to lose. The only
# transient failure worth retrying is lock contention ("database is locked"),
# which a brief another-process write can cause. Bounded retry with short
# backoff keeps a transient lock from wedging the store; pending writes are
# retained on failure so a later flush retries them.
_SQLITE_LOCK_RETRY_ATTEMPTS = 5
_SQLITE_LOCK_BACKOFF_BASE = 0.02
_SQLITE_LOCK_BACKOFF_CAP = 0.2


class SqliteStatsStore(BaseStatsStore):
    """SQLite-backed persistent statistics and query-log backend."""

    # Aliases used by the stats backend registry. The default alias derived from
    # the class name is "sqlite", but we also accept "sqlite3" for convenience.
    aliases = ("sqlite", "sqlite3")

    # Default configuration values used by the generic loader when db_path or
    # batching knobs are omitted from statistics.persistence.
    default_config = {
        "db_path": "./config/var/stats.db",
        "batch_writes": True,
        "batch_time_sec": 15.0,
        "batch_max_size": 1000,
    }

    def __init__(
        self,
        db_path: str,
        batch_writes: bool = False,
        batch_time_sec: float = 15.0,
        batch_max_size: int = 1000,
        async_logging: bool = False,
        max_logging_queue: int = 16384,
        retention_max_records: Optional[int] = None,
        retention_days: Optional[float] = None,
        retention_max_bytes: Optional[int] = None,
        retention_prune_interval_seconds: Optional[float] = None,
        retention_prune_every_n_inserts: Optional[int] = None,
        retention_vacuum_on_prune: bool = False,
        retention_vacuum_interval_seconds: Optional[float] = None,
        sqlite_auto_vacuum: Optional[str] = None,
        server_id: Optional[str] = None,
        **_: Any,
    ) -> None:
        """Initialize SQLite backend and ensure schema exists.

        Inputs:
            db_path: Path to SQLite database file.
            batch_writes: If True, queue writes and flush periodically.
            batch_time_sec: Max age of a batch before flush when batching.
            batch_max_size: Max queued operations before forced flush.
            server_id: Stable identifier of the answering Foghorn instance,
                stamped on every query-log row (defaults to the host name).

        Outputs:
            None.
        """

        self._db_path = db_path
        self._sqlite_auto_vacuum = self._normalize_sqlite_auto_vacuum(sqlite_auto_vacuum)
        self._server_id = BaseStatsStore._resolve_server_id(server_id)
        self._conn = self._init_connection()

        # Logging/queuing behaviour
        self._async_logging = bool(async_logging)
        # BaseStatsStore worker queue capacity
        try:
            self._max_logging_queue = int(max_logging_queue)
        except Exception:
            self._max_logging_queue = 16384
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
        self._retention_vacuum_on_prune = bool(retention_vacuum_on_prune)
        self._retention_vacuum_interval_seconds = (
            BaseStatsStore._normalize_retention_prune_interval_seconds(
                retention_vacuum_interval_seconds
            )
        )
        self._retention_last_vacuum_ts = 0.0

        # Batching configuration
        self._batch_writes = bool(batch_writes)
        self._batch_time_sec = float(batch_time_sec)
        self._batch_max_size = int(batch_max_size)

        # Internal state for batching and thread-safety
        self._lock = threading.RLock()
        self._pending_ops: List[Tuple[str, Tuple[Any, ...]]] = []
        self._last_flush: float = time.time()

    @staticmethod
    def _normalize_sqlite_auto_vacuum(raw: object) -> int | None:
        """Brief: Normalize sqlite auto_vacuum mode configuration.

        Inputs:
            raw: Raw mode string/number from backend config.

        Outputs:
            int | None: SQLite PRAGMA auto_vacuum mode:
                - 0 (none), 1 (full), or 2 (incremental)
                Returns None when the value is missing or invalid.
        """

        if raw is None:
            return None

        if isinstance(raw, str):
            text = raw.strip().lower()
            mapping = {
                "none": 0,
                "off": 0,
                "0": 0,
                "full": 1,
                "on": 1,
                "1": 1,
                "incremental": 2,
                "2": 2,
            }
            return mapping.get(text)

        try:
            value = int(raw)  # type: ignore[call-overload]
        except Exception:
            return None

        if value in {0, 1, 2}:
            return int(value)
        return None

    def _init_connection(self) -> sqlite3.Connection:
        """Create SQLite connection and ensure schema exists.

        Fresh databases get the full current schema. An existing query_log
        table missing required columns raises QueryLogSchemaError naming them
        and pointing at the offline migration script; the connection is never
        auto-ALTERed.

        Inputs:
            None; uses self._db_path.

        Outputs:
            sqlite3.Connection: Open connection with schema ensured.

        Raises:
            QueryLogSchemaError: When an existing database predates the
                current query_log schema.
        """

        if self._db_path != ":memory:":
            try:
                from foghorn.utils.safe_paths import (
                    enforce_data_root_path,
                    get_data_root,
                )
            except ImportError:  # pragma: no cover - safe_paths ships with foghorn
                pass
            else:
                if get_data_root() is not None:
                    self._db_path = enforce_data_root_path(
                        self._db_path, kind="query log SQLite db_path"
                    )

        dir_path = os.path.dirname(self._db_path)
        if dir_path:
            os.makedirs(dir_path, exist_ok=True)

        db_path = self._db_path
        try:
            # When using the default on-disk path and the directory is not
            # writable (e.g. created by another user), fall back to an
            # in-memory database so statistics persistence does not prevent
            # the process from starting.
            default_db_path = SqliteStatsStore.default_config.get("db_path")
            if (
                isinstance(default_db_path, str)
                and os.path.abspath(os.path.expanduser(str(db_path)))
                == os.path.abspath(os.path.expanduser(str(default_db_path)))
                and dir_path
                and not os.access(dir_path, os.W_OK | os.X_OK)
            ):
                db_path = ":memory:"
        except Exception:  # pragma: no cover - defensive permission check
            pass

        conn = sqlite3.connect(db_path, check_same_thread=False)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except Exception:  # pragma: no cover - environment specific
            pass
        try:
            auto_vacuum_mode = getattr(self, "_sqlite_auto_vacuum", None)
            if auto_vacuum_mode is not None:
                conn.execute(f"PRAGMA auto_vacuum={int(auto_vacuum_mode)}")
                # Apply auto_vacuum mode change immediately when possible.
                conn.execute("VACUUM")
        except Exception:  # pragma: no cover - environment specific
            logger.debug(
                "failed to apply auto_vacuum mode",
                exc_info=True,
            )

        # Aggregate counters table
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS counts (
                scope TEXT NOT NULL,
                key   TEXT NOT NULL,
                value INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (scope, key)
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_counts_scope_key_value
            ON counts(scope, key, value)
            """
        )

        # Raw DNS query log (append-only at the code level)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS query_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                ts           REAL NOT NULL,
                client_ip    TEXT NOT NULL,
                name         TEXT NOT NULL,
                qtype        TEXT NOT NULL,
                upstream_id  TEXT,
                rcode        TEXT,
                status       TEXT,
                error        TEXT,
                first        TEXT,
                result_json  TEXT NOT NULL,
                latency_ms   REAL,
                client_host  TEXT,
                server_id    TEXT,
                listener_id  TEXT,
                protocol     TEXT
            )
            """
        )
        # Fail closed on databases that predate the current query_log schema:
        # missing columns mean the offline migration script must add them
        # before this backend can start. Fresh installs take the CREATE TABLE
        # above (full schema) and are unaffected; a failed init never alters
        # the database.
        cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(query_log)").fetchall()}
        ensure_query_log_columns(
            backend="sqlite",
            required=QUERY_LOG_REQUIRED_COLUMNS,
            present=cols,
            migration_script=SQLITE_QUERY_LOG_MIGRATION_SCRIPT,
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_query_log_ts
            ON query_log(ts)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_query_log_name_ts
            ON query_log(name, ts)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_query_log_client_ts
            ON query_log(client_ip, ts)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_query_log_upstream_ts
            ON query_log(upstream_id, ts)
            """
        )

        conn.commit()
        return conn

    def health_check(self) -> bool:
        """Brief: Return whether the SQLite backend connection is currently usable.

        Inputs:
            None.

        Outputs:
            bool: True when a trivial query succeeds, otherwise False.
        """

        try:
            with self._lock:
                cur = self._conn.cursor()
                cur.execute("SELECT 1")
                cur.fetchone()
            return True
        except Exception:
            return False

    def validate_connection(self) -> bool:
        """Brief: Return True when the configured backend is reachable.

        Inputs:
          - None.

        Outputs:
          - bool: Result of the driver-level connectivity probe.
        """

        return self.health_check()

    def _execute(self, sql: str, params: Tuple[Any, ...]) -> None:
        """Brief: Execute one SQL statement immediately or queue it for batch flush.

        Inputs:
            sql: SQL statement with positional placeholders.
            params: Tuple of bound SQL parameters.

        Outputs:
            None.
        """

        if not self._batch_writes:
            for attempt in range(1, _SQLITE_LOCK_RETRY_ATTEMPTS + 1):
                try:
                    with self._conn:
                        self._conn.execute(sql, params)
                    return
                except Exception as exc:
                    # Transient lock contention is retried with bounded
                    # backoff; any other failure is logged and dropped so one
                    # bad write cannot wedge the store.
                    if (
                        is_transient_sqlite_lock_error(exc)
                        and attempt < _SQLITE_LOCK_RETRY_ATTEMPTS
                    ):
                        time.sleep(
                            min(
                                _SQLITE_LOCK_BACKOFF_BASE * (2 ** (attempt - 1)),
                                _SQLITE_LOCK_BACKOFF_CAP,
                            )
                        )
                        continue
                    logger.error("execute error: %s", exc, exc_info=True)
                    return
            return

        # Batched mode
        with self._lock:
            self._pending_ops.append((sql, params))
            self._maybe_flush_locked()

    def _maybe_flush_locked(self) -> None:
        """Flush pending batched operations if thresholds are exceeded."""
        if not self._batch_writes:  # pragma: nocover - helper is used by batched paths
            return

        now = time.time()
        ops_len = len(self._pending_ops)
        if ops_len == 0:
            return  # pragma: no cover - trivial early-exit guard

        age = now - self._last_flush
        if ops_len >= self._batch_max_size or age >= self._batch_time_sec:
            self._flush_locked()

    def _flush_locked(self) -> None:
        """Flush all pending operations in a single transaction.

        Notes:
            SQLite is embedded, so there is no server connection to lose and
            no reconnect path. The only transient failure worth retrying is
            lock contention ("database is locked"), retried with bounded
            backoff. On failure the pending ops are retained for a later
            flush, so a transient lock does not wedge the store.
        """

        if not self._pending_ops:
            return
        for attempt in range(1, _SQLITE_LOCK_RETRY_ATTEMPTS + 1):
            try:
                with self._conn:  # type: ignore[attr-defined]
                    cur = self._conn.cursor()  # type: ignore[attr-defined]
                    for sql, params in self._pending_ops:
                        cur.execute(sql, params)
                self._pending_ops.clear()
                self._last_flush = time.time()
                return
            except Exception as exc:
                if is_transient_sqlite_lock_error(exc) and attempt < _SQLITE_LOCK_RETRY_ATTEMPTS:
                    time.sleep(
                        min(
                            _SQLITE_LOCK_BACKOFF_BASE * (2 ** (attempt - 1)),
                            _SQLITE_LOCK_BACKOFF_CAP,
                        )
                    )
                    continue
                logger.error("flush error: %s", exc, exc_info=True)
                return

    # ------------------------------------------------------------------
    # Public API: counters and query log
    # ------------------------------------------------------------------
    def _increment_count(self, scope: str, key: str, delta: int = 1) -> None:
        """Increment an aggregate counter in the counts table."""

        try:
            sql = (
                "INSERT INTO counts (scope, key, value) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(scope, key) DO UPDATE SET value = counts.value + excluded.value"
            )
            self._execute(sql, (scope, key, int(delta)))
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("increment_count error: %s", exc, exc_info=True)

    def set_count(self, scope: str, key: str, value: int) -> None:
        """Set an aggregate counter in the counts table."""

        try:
            sql = (
                "INSERT INTO counts (scope, key, value) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(scope, key) DO UPDATE SET value = excluded.value"
            )
            self._execute(sql, (scope, key, int(value)))
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("set_count error: %s", exc, exc_info=True)

    def _insert_query_log(
        self,
        ts: float,
        client_ip: str,
        name: str,
        qtype: str,
        upstream_id: Optional[str],
        rcode: Optional[str],
        status: Optional[str],
        error: Optional[str],
        first: Optional[str],
        result_json: str,
        latency_ms: Optional[float] = None,
        client_host: Optional[str] = None,
        listener_id: Optional[str] = None,
        protocol: Optional[str] = None,
    ) -> None:
        """Brief: Append one DNS query-log row and apply retention policy checks.

        Inputs:
            ts: Query timestamp (Unix seconds).
            client_ip: Client source IP string.
            name: Queried domain name.
            qtype: DNS record type string.
            upstream_id: Upstream identifier when present.
            rcode: DNS response code when present.
            status: Query processing/cache status string.
            error: Optional error text.
            first: Optional first-answer string.
            result_json: JSON payload string persisted with the row.
            latency_ms: Optional end-to-end latency in milliseconds (NULL when
                the caller has no timing).
            client_host: Optional hostname hint for client_ip (NULL when no
            plugin inventory knows one).
            listener_id: Optional listener bind address ("host:port"; NULL when
                the listener identity is unknown).
            protocol: Optional listener/transport name ("udp"/"tcp"/"dot"/"doh";
                NULL when the transport is unknown).

        Outputs:
            None.
        """

        try:
            sql = (
                "INSERT INTO query_log (ts, client_ip, name, qtype, upstream_id, rcode, "
                "status, error, first, result_json, latency_ms, client_host, server_id, "
                "listener_id, protocol) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            )
            params: Tuple[Any, ...] = (
                float(ts),
                client_ip,
                name,
                qtype,
                upstream_id,
                rcode,
                status,
                error,
                first,
                result_json,
                float(latency_ms) if latency_ms is not None else None,
                client_host if client_host else None,
                self._server_id,
                listener_id if listener_id else None,
                protocol if protocol else None,
            )
            self._execute(sql, params)
            self._apply_query_log_retention()
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("insert_query_log error: %s", exc, exc_info=True)

    def _apply_query_log_retention(self) -> None:
        """Brief: Enforce configured query-log retention limits.

        Inputs:
            None.

        Outputs:
            None; applies age, record-count, and optional byte-cap pruning.
        """
        now_ts = time.time()

        cutoff_ts = BaseStatsStore._retention_cutoff_ts(
            self._query_log_retention_days,
            now_ts=now_ts,
        )
        max_records = self._query_log_retention_max_records
        max_bytes = self._query_log_retention_max_bytes

        if cutoff_ts is None and max_records is None and max_bytes is None:
            return
        if not self._should_run_query_log_retention_prune(now_ts=now_ts):
            return

        try:
            changed = False
            with self._lock:
                # Retention needs to operate on committed rows. Flush any pending
                # batched writes first so prune decisions see current state.
                if self._batch_writes:
                    self._flush_locked()

                with self._conn:
                    if cutoff_ts is not None:
                        cur = self._conn.execute(
                            "DELETE FROM query_log WHERE ts < ?",
                            (float(cutoff_ts),),
                        )
                        changed = changed or bool(getattr(cur, "rowcount", 0))

                    if max_records is not None:
                        changed = (
                            self._prune_query_log_to_max_records_locked(int(max_records)) or changed
                        )

                if max_bytes is not None:
                    changed = self._prune_query_log_to_max_bytes_locked(int(max_bytes)) or changed

                if changed:
                    self._maybe_run_retention_vacuum_locked(now_ts=now_ts)
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("retention prune failed: %s", exc, exc_info=True)

    def _prune_query_log_to_max_records_locked(self, max_records: int) -> bool:
        """Brief: Remove oldest rows beyond a max-record retention boundary.

        Inputs:
            max_records: Maximum rows to retain in query_log.

        Outputs:
            bool: True when one or more rows were deleted.
        """

        if max_records <= 0:  # pragma: nocover - invalid cap already normalized out
            return False

        cutoff_row = self._conn.execute(
            ("SELECT ts, id FROM query_log " "ORDER BY ts DESC, id DESC LIMIT 1 OFFSET ?"),
            (int(max_records),),
        ).fetchone()
        if cutoff_row is None:
            return False

        cutoff_ts = float(cutoff_row[0])
        cutoff_id = int(cutoff_row[1])
        cur = self._conn.execute(
            ("DELETE FROM query_log " "WHERE ts < ? OR (ts = ? AND id <= ?)"),
            (cutoff_ts, cutoff_ts, cutoff_id),
        )
        return bool(getattr(cur, "rowcount", 0))

    def _prune_query_log_to_max_bytes_locked(self, max_bytes: int) -> bool:
        """Brief: Remove oldest query-log rows until estimated bytes fit a cap.

        Inputs:
            max_bytes: Maximum estimated bytes to retain in query_log.

        Outputs:
            bool: True when one or more rows were deleted.
        """

        if max_bytes <= 0:  # pragma: nocover - invalid cap already normalized out
            return False

        changed = False
        max_passes = 32
        for _ in range(max_passes):
            row = self._conn.execute(
                """
                SELECT
                    COALESCE(
                        SUM(
                            LENGTH(client_ip)
                            + LENGTH(name)
                            + LENGTH(qtype)
                            + LENGTH(COALESCE(upstream_id, ''))
                            + LENGTH(COALESCE(rcode, ''))
                            + LENGTH(COALESCE(status, ''))
                            + LENGTH(COALESCE(error, ''))
                            + LENGTH(COALESCE(first, ''))
                            + LENGTH(result_json)
                            + 64
                        ),
                        0
                    ),
                    COUNT(1)
                FROM query_log
                """
            ).fetchone()
            total_bytes = int(row[0] or 0) if row else 0
            total_rows = int(row[1] or 0) if row else 0
            if total_bytes <= max_bytes or total_rows <= 0:
                break

            over = max(1, total_bytes - int(max_bytes))
            ratio = float(over) / float(max(total_bytes, 1))
            rows_to_delete = max(1, min(total_rows, int(math.ceil(ratio * total_rows))))
            with self._conn:
                cur = self._conn.execute(
                    "DELETE FROM query_log WHERE id IN (SELECT id FROM query_log ORDER BY ts ASC, id ASC LIMIT ?)",
                    (int(rows_to_delete),),
                )
            if not bool(
                getattr(cur, "rowcount", 0)
            ):  # pragma: nocover - guarded delete should remove rows unless concurrent external mutation occurs
                break
            changed = True

        return changed

    def _maybe_run_retention_vacuum_locked(self, *, now_ts: float) -> None:
        """Brief: Run optional SQLite vacuum maintenance after retention prune.

        Inputs:
            now_ts: Current Unix timestamp used for interval gating.

        Outputs:
            None.
        """

        if not self._retention_vacuum_on_prune:
            return

        interval = self._retention_vacuum_interval_seconds
        if interval is not None:
            try:
                last = float(getattr(self, "_retention_last_vacuum_ts", 0.0) or 0.0)
            except Exception:
                last = 0.0
            if last > 0.0 and (float(now_ts) - last) < float(interval):
                return

        try:
            if getattr(self, "_sqlite_auto_vacuum", None) == 2:
                self._conn.execute("PRAGMA incremental_vacuum")
            else:
                self._conn.execute("VACUUM")
            self._retention_last_vacuum_ts = float(now_ts)
        except Exception:  # pragma: no cover - defensive
            logger.exception("retention vacuum failed")

    def select_query_log(
        self,
        client_ip: Optional[str] = None,
        qtype: Optional[str] = None,
        qname: Optional[str] = None,
        rcode: Optional[str] = None,
        status: Optional[str] = None,
        source: Optional[str] = None,
        ede_code: Optional[str] = None,
        listener_id: Optional[str] = None,
        protocol: Optional[str] = None,
        upstream: Optional[str] = None,
        min_latency_ms: Optional[float] = None,
        max_latency_ms: Optional[float] = None,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        page: int = 1,
        page_size: int = 100,
    ) -> QueryLogSelectResult:
        """Brief: Query raw query-log rows with filters and paginated ordering.

        Inputs:
            client_ip: Optional exact client IP filter.
            qtype: Optional DNS qtype filter (case-insensitive input).
            qname: Optional domain filter; matches exact name and subdomains.
            rcode: Optional DNS rcode filter (case-insensitive input).
            status: Optional normalized status filter.
            source: Optional source filter matched from result_json text.
            ede_code: Optional EDE code filter from result_json.
            listener_id: Optional exact listener bind address ("host:port") filter.
            protocol: Optional transport name ("udp"/"tcp"/"dot"/"doh") filter,
                matched case-insensitively; the "secure" (dot+doh) and
                "insecure" (udp+tcp) aliases expand to their transport groups.
            upstream: Optional upstream identifier filter, matched
                case-insensitively against the stored upstream_id.
            min_latency_ms: Optional inclusive lower bound for per-query
                latency (milliseconds); rows without recorded latency (NULL)
                never match when a bound is set.
            max_latency_ms: Optional inclusive upper bound for per-query
                latency (milliseconds); same NULL semantics as min_latency_ms.
            start_ts: Optional inclusive lower timestamp bound.
            end_ts: Optional exclusive upper timestamp bound.
            page: 1-based page number.
            page_size: Maximum items per page.

        Outputs:
            QueryLogSelectResult: Pagination metadata and list of normalized row items.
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
            min_latency_ms=min_latency_ms,
            max_latency_ms=max_latency_ms,
            start_ts=start_ts,
            end_ts=end_ts,
            page=page,
            page_size=page_size,
            qname_normalizer=_normalize_domain,
            clamp_non_positive_page_size_to_one=True,
        )
        page_i = int(normalized_args["page"])
        page_size_i = int(normalized_args["page_size"])

        where_sql, params = build_query_log_select_where(
            placeholder="?",
            # Escaped subdomain match (audit #17/#32): %/_ in the name are
            # literal; see QnameMode in sql_safety for the per-backend modes.
            qname_mode="subdomain_escaped",
            client_ip=normalized_args["client_ip"],
            qtype=normalized_args["qtype"],
            qname=normalized_args["qname"],
            rcode=normalized_args["rcode"],
            status=normalized_args["status"],
            source=normalized_args["source"],
            ede_code=normalized_args["ede_code"],
            ede_code_invalid=bool(normalized_args["ede_code_invalid"]),
            has_ede_code_filter=bool(normalized_args["has_ede_code_filter"]),
            listener_id=normalized_args["listener_id"],
            protocol=normalized_args["protocol"],
            upstream=normalized_args["upstream"],
            min_latency_ms=normalized_args["min_latency_ms"],
            max_latency_ms=normalized_args["max_latency_ms"],
            start_ts=normalized_args["start_ts"],
            end_ts=normalized_args["end_ts"],
        )

        # Reads should include any queued batched ops.
        if self._batch_writes:
            with self._lock:
                self._flush_locked()

        total = 0
        try:
            # where_sql from QueryLogWhereBuilder (allowlisted clauses + bound params)
            cur = self._conn.execute(
                sql_with_where("SELECT COUNT(1) FROM query_log", where_sql),
                tuple(params),
            )  # type: ignore[attr-defined]
            row = cur.fetchone()
            total = int(row[0]) if row else 0
        except Exception as exc:  # pragma: no cover - defensive
            logger.error(
                "select_query_log count error: %s",
                exc,
                exc_info=True,
            )
            total = 0

        offset = (page_i - 1) * page_size_i
        items: List[Dict[str, Any]] = []
        try:
            sql = sql_concat(
                "SELECT id, ts, client_ip, name, qtype, upstream_id, rcode, status, "
                "error, first, result_json, latency_ms, client_host, server_id, "
                "listener_id, protocol "
                "FROM query_log",
                where_sql,
                " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
            )
            cur2 = self._conn.execute(
                sql, tuple(params + [page_size_i, offset])
            )  # type: ignore[attr-defined]
            for (
                row_id,
                ts,
                client_ip_row,
                name,
                qtype_row,
                upstream_id,
                rcode_row,
                status_row,
                error_row,
                first_row,
                result_json,
                latency_ms_row,
                client_host_row,
                server_id_row,
                listener_id_row,
                protocol_row,
            ) in cur2:
                try:
                    result_obj = json.loads(result_json or "{}")
                    if not isinstance(result_obj, dict):
                        result_obj = {"value": result_obj}
                except Exception:
                    result_obj = {}

                # Surface result_json keys that the admin UI reads as
                # top-level item fields. source is set by the stats observer on
                # every record path; listener_id/protocol come from dedicated
                # columns and are mirrored here for payload uniformity.
                source_val = result_obj.get("source")
                if source_val is not None and not isinstance(source_val, str):
                    source_val = str(source_val)

                items.append(
                    {
                        "id": int(row_id),
                        "ts": float(ts),
                        "client_ip": str(client_ip_row),
                        "qname": str(name),
                        "qtype": str(qtype_row),
                        "upstream_id": (str(upstream_id) if upstream_id is not None else None),
                        "rcode": str(rcode_row) if rcode_row is not None else None,
                        "status": str(status_row) if status_row is not None else None,
                        "error": str(error_row) if error_row is not None else None,
                        "first": str(first_row) if first_row is not None else None,
                        "result": result_obj,
                        "latency_ms": (
                            round(float(latency_ms_row), 3) if latency_ms_row is not None else None
                        ),
                        "client_host": (
                            str(client_host_row) if client_host_row is not None else None
                        ),
                        "server_id": (str(server_id_row) if server_id_row is not None else None),
                        "listener_id": (
                            str(listener_id_row) if listener_id_row is not None else None
                        ),
                        "protocol": (str(protocol_row) if protocol_row is not None else None),
                        "source": (source_val if isinstance(source_val, str) else None),
                    }
                )
        except Exception as exc:  # pragma: no cover - defensive
            logger.error(
                "select_query_log rows error: %s",
                exc,
                exc_info=True,
            )

        total_pages = 0
        if page_size_i > 0:
            total_pages = (total + page_size_i - 1) // page_size_i
        else:  # pragma: nocover - page_size_i is clamped to >= 1 above
            total_pages = 0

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
        client_ip: Optional[str] = None,
        qtype: Optional[str] = None,
        qname: Optional[str] = None,
        rcode: Optional[str] = None,
        listener_id: Optional[str] = None,
        protocol: Optional[str] = None,
        group_by: Optional[str] = None,
    ) -> QueryLogAggregateResult:
        """Brief: Aggregate query-log counts into fixed-width time buckets.

        Inputs:
            start_ts: Inclusive start timestamp.
            end_ts: Exclusive end timestamp.
            interval_seconds: Bucket width in seconds.
            client_ip: Optional exact client IP filter.
            qtype: Optional exact qtype filter.
            qname: Optional domain/subdomain filter.
            rcode: Optional exact rcode filter.
            listener_id: Optional exact listener bind address ("host:port") filter.
            protocol: Optional transport name ("udp"/"tcp"/"dot"/"doh") filter,
                matched case-insensitively; the "secure" (dot+doh) and
                "insecure" (udp+tcp) aliases expand to their transport groups.
            group_by: Optional grouping dimension; returns sparse grouped rows.

        Outputs:
            Dict[str, Any]: Bucketed counts (dense single-series or sparse grouped).
                Dense items carry avg/max latency plus nearest-rank p50/p90/p99
                percentiles (p50_ms/p90_ms/p99_ms) when latency samples exist;
                all are None for buckets without samples.
        """

        try:
            start_f = float(start_ts)
            end_f = float(end_ts)
        except (TypeError, ValueError):
            start_f = 0.0
            end_f = 0.0

        try:
            interval_i = int(interval_seconds)
        except (TypeError, ValueError):
            interval_i = 0

        if interval_i <= 0 or end_f <= start_f:
            return QueryLogAggregateResult(
                start_ts=start_f,
                end_ts=end_f,
                interval_seconds=interval_i,
                items=[],
            )

        client_ip_s = str(client_ip).strip() if client_ip is not None else None
        qtype_s = str(qtype).strip().upper() if qtype is not None else None
        rcode_s = str(rcode).strip().upper() if rcode is not None else None
        qname_s = BaseStatsStore._normalize_qname_filter(qname, qname_normalizer=_normalize_domain)
        listener_id_s = str(listener_id).strip() if listener_id is not None else None
        protocol_s = str(protocol).strip().lower() if protocol is not None else None

        where_sql, params = build_query_log_aggregate_where(
            placeholder="?",
            # Escaped subdomain match (audit #17/#32): %/_ in the name are
            # literal; see QnameMode in sql_safety for the per-backend modes.
            qname_mode="subdomain_escaped",
            start_ts=start_f,
            end_ts=end_f,
            client_ip=client_ip_s or None,
            qtype=qtype_s or None,
            qname=qname_s,
            rcode=rcode_s or None,
            listener_id=listener_id_s or None,
            protocol=protocol_s or None,
        )

        group_col, group_label = resolve_query_log_group_column(group_by)

        # Reads should include any queued batched ops.
        if self._batch_writes:
            with self._lock:
                self._flush_locked()

        rows: List[Tuple[int, Optional[str], int]] = []
        # Dense (single-series) rows carry per-bucket latency summaries:
        # (bucket, count, avg_latency_ms, max_latency_ms). Percentiles are
        # computed by a separate window-function query into pct_by_bucket.
        lat_rows: List[Tuple[int, int, Optional[float], Optional[float]]] = []
        pct_by_bucket: Dict[int, Tuple[Optional[float], Optional[float], Optional[float]]] = {}
        try:
            if group_col:
                # where_sql/group_col from QueryLogWhereBuilder + identifier allowlist
                sql = sql_concat(
                    "SELECT CAST(((ts - ?) / ?) AS INTEGER) AS bucket, ",
                    embed_validated_identifier("", group_col, " AS group_value, "),
                    "COUNT(1) AS c FROM query_log",
                    where_sql,
                    " GROUP BY bucket, group_value ORDER BY bucket ASC LIMIT ?",
                )
                cur = self._conn.execute(
                    sql,
                    tuple(
                        [start_f, interval_i]
                        + params
                        + [int(MAX_QUERY_LOG_AGG_GROUPED_RESULTS) + 1]
                    ),
                )  # type: ignore[attr-defined]
                for bucket, group_value, c in cur:
                    try:
                        b_i = int(bucket)
                    except Exception:  # pragma: nocover - SQLite CAST yields integer-like bucket
                        continue
                    try:
                        c_i = int(c)
                    except Exception:  # pragma: nocover - SQLite COUNT yields integer-like values
                        c_i = 0
                    rows.append(
                        (
                            b_i,
                            str(group_value) if group_value is not None else None,
                            c_i,
                        )
                    )
            else:
                sql = sql_concat(
                    "SELECT CAST(((ts - ?) / ?) AS INTEGER) AS bucket, COUNT(1) AS c, "
                    "AVG(latency_ms) AS avg_latency_ms, MAX(latency_ms) AS max_latency_ms "
                    "FROM query_log",
                    where_sql,
                    " GROUP BY bucket ORDER BY bucket ASC",
                )
                cur = self._conn.execute(
                    sql, tuple([start_f, interval_i] + params)
                )  # type: ignore[attr-defined]
                for bucket, c, avg_ms, max_ms in cur:
                    try:
                        b_i = int(bucket)
                    except Exception:  # pragma: nocover - SQLite CAST yields integer-like bucket
                        continue
                    try:
                        c_i = int(c)
                    except Exception:  # pragma: nocover - SQLite COUNT yields integer-like values
                        c_i = 0
                    try:
                        avg_f = float(avg_ms) if avg_ms is not None else None
                    except (TypeError, ValueError):
                        avg_f = None
                    try:
                        max_f = float(max_ms) if max_ms is not None else None
                    except (TypeError, ValueError):
                        max_f = None
                    lat_rows.append((b_i, c_i, avg_f, max_f))

                # Per-bucket percentiles: SQLite has no percentile aggregate, so
                # rank each bucket's samples with window functions and take the
                # nearest-rank value (rank ceil(p * n)) server-side. NULL-latency
                # rows never participate; buckets without samples stay absent.
                try:
                    # build_query_log_aggregate_where always emits a WHERE
                    # clause (ts_ge/ts_lt are unconditional), so appending
                    # " AND ..." below is safe; the guard makes that invariant
                    # explicit instead of assuming it (audit #30).
                    if not where_sql:
                        raise ValueError("percentile query requires a non-empty WHERE clause")
                    pct_sql = sql_concat(
                        "SELECT bucket, "
                        "MIN(CASE WHEN rn * 2 >= n THEN latency_ms END) AS p50_ms, "
                        "MIN(CASE WHEN rn * 10 >= n * 9 THEN latency_ms END) AS p90_ms, "
                        "MIN(CASE WHEN rn * 100 >= n * 99 THEN latency_ms END) AS p99_ms "
                        "FROM ("
                        "SELECT b.bucket AS bucket, b.latency_ms AS latency_ms, "
                        "ROW_NUMBER() OVER (PARTITION BY b.bucket ORDER BY b.latency_ms) AS rn, "
                        "COUNT(*) OVER (PARTITION BY b.bucket) AS n "
                        "FROM ("
                        "SELECT CAST(((ts - ?) / ?) AS INTEGER) AS bucket, latency_ms "
                        "FROM query_log",
                        where_sql,
                        " AND latency_ms IS NOT NULL" ") AS b" ") " "GROUP BY bucket",
                    )
                    pct_cur = self._conn.execute(
                        pct_sql,
                        tuple([start_f, interval_i] + params),
                    )
                    for b_i, p50, p90, p99 in pct_cur:
                        try:
                            b_key = int(b_i)
                            p50_f = float(p50) if p50 is not None else None
                            p90_f = float(p90) if p90 is not None else None
                            p99_f = float(p99) if p99 is not None else None
                        except (TypeError, ValueError):
                            continue
                        pct_by_bucket[b_key] = (p50_f, p90_f, p99_f)
                except Exception as exc:  # pragma: no cover - defensive
                    logger.warning(
                        "aggregate_query_log_counts percentile query failed: %s",
                        exc,
                    )
                    pct_by_bucket = {}
        except Exception as exc:  # pragma: no cover - defensive
            logger.error(
                "aggregate_query_log_counts error: %s",
                exc,
                exc_info=True,
            )
            rows = []
            lat_rows = []

        # Dense fill for the common single-series case.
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

            by_bucket = {b: (c, avg, mx) for (b, c, avg, mx) in lat_rows}
            items: List[Dict[str, Any]] = []
            for b in range(num):
                b_start = start_f + (b * interval_i)
                b_end = min(end_f, b_start + interval_i)
                count, avg_ms, max_ms = by_bucket.get(b, (0, None, None))
                p50, p90, p99 = pct_by_bucket.get(b, (None, None, None))
                items.append(
                    {
                        "bucket": b,
                        "bucket_start_ts": b_start,
                        "bucket_end_ts": b_end,
                        "count": int(count),
                        "avg_latency_ms": (round(avg_ms, 3) if avg_ms is not None else None),
                        "max_latency_ms": (round(max_ms, 3) if max_ms is not None else None),
                        "p50_ms": (round(p50, 3) if p50 is not None else None),
                        "p90_ms": (round(p90, 3) if p90 is not None else None),
                        "p99_ms": (round(p99, 3) if p99 is not None else None),
                    }
                )
            return QueryLogAggregateResult(
                start_ts=start_f,
                end_ts=end_f,
                interval_seconds=interval_i,
                items=items,
            )

        # Sparse grouped results.
        items2: List[Dict[str, Any]] = []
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
    # Plugin activity
    # ------------------------------------------------------------------
    def plugin_query_activity(
        self,
        plugin_name: str,
        start_ts: float,
        end_ts: float,
        bucket_seconds: int,
        top_n: int = 10,
    ) -> Dict[str, Any]:
        """Brief: Per-plugin block activity from the raw query log.

        Inputs:
            plugin_name: Plugin name/label that result_json rows are
                attributed to (matched case-insensitively against the
                "source"/"plugin" keys of result_json).
            start_ts: Inclusive window start (Unix seconds).
            end_ts: Exclusive window end (Unix seconds).
            bucket_seconds: Bucket width in seconds (must be > 0).
            top_n: How many top blocked names to return (clamped 1-50).

        Outputs:
            Dict with keys window, blocks {window, all_time}, queries
            {window}, series (dense buckets across the window, each
            {t, blocks, queries}) and top_domains [{name, count}]. Same
            shape as the MySQL/MariaDB backend implementation.

        Notes:
            Attribution mirrors the resolve-pipeline telemetry: a row counts
            toward the plugin when result_json carries "source" or "plugin"
            equal to the plugin name. Rows without result_json never match.
        """
        empty: Dict[str, Any] = {
            "window": {
                "start_ts": float(start_ts) if start_ts is not None else 0.0,
                "end_ts": float(end_ts) if end_ts is not None else 0.0,
                "bucket_seconds": (int(bucket_seconds) if bucket_seconds is not None else 0),
            },
            "blocks": {"window": 0, "all_time": 0},
            "queries": {"window": 0},
            "series": [],
            "top_domains": [],
        }
        try:
            start_f = float(start_ts)
            end_f = float(end_ts)
            bs_i = int(bucket_seconds)
            top_i = max(1, min(int(top_n), 50))
        except (TypeError, ValueError):
            return empty
        if bs_i <= 0 or end_f <= start_f:
            return empty

        name_s = str(plugin_name).strip().lower()
        if not name_s:
            return empty
        name_esc = like_escape(name_s)
        attrib = (
            "("
            "LOWER(result_json) LIKE ? ESCAPE '\\' OR "
            "LOWER(result_json) LIKE ? ESCAPE '\\' OR "
            "LOWER(result_json) LIKE ? ESCAPE '\\' OR "
            "LOWER(result_json) LIKE ? ESCAPE '\\'"
            ")"
        )
        attrib_params: List[Any] = [
            f'%"source":"{name_esc}"%',
            f'%"source": "{name_esc}"%',
            f'%"plugin":"{name_esc}"%',
            f'%"plugin": "{name_esc}"%',
        ]

        try:
            # Reads should include any queued batched ops.
            self._flush_pending_writes_if_needed()

            def _bucket_counts(sql: str, params: List[Any]) -> Dict[int, int]:
                cur = self._conn.execute(sql, params)
                out: Dict[int, int] = {}
                for bucket_i, n in cur.fetchall():
                    out[int(bucket_i)] = int(n)
                return out

            blk_rows = _bucket_counts(
                "SELECT CAST(ts / ? AS INTEGER), COUNT(*) FROM query_log "
                "WHERE ts >= ? AND ts < ? AND " + attrib + " GROUP BY 1",
                [bs_i, start_f, end_f] + attrib_params,
            )
            qry_rows = _bucket_counts(
                "SELECT CAST(ts / ? AS INTEGER), COUNT(*) FROM query_log "
                "WHERE ts >= ? AND ts < ? GROUP BY 1",
                [bs_i, start_f, end_f],
            )

            cur = self._conn.execute(
                "SELECT name, COUNT(*) FROM query_log "
                "WHERE ts >= ? AND ts < ? AND " + attrib + " "
                "GROUP BY name ORDER BY 2 DESC, name ASC LIMIT ?",
                [start_f, end_f] + attrib_params + [top_i],
            )
            top_domains = [{"name": str(r[0]), "count": int(r[1])} for r in cur.fetchall()]

            cur = self._conn.execute(
                "SELECT COUNT(*) FROM query_log WHERE " + attrib, attrib_params
            )
            row = cur.fetchone()
            all_time = int(row[0]) if row else 0

            k_start = int(start_f // bs_i)
            k_end = int(end_f // bs_i)
            # The end bound is exclusive: drop the bucket that starts at
            # (or beyond) end_ts. Integer comparison avoids float epsilon
            # issues at large timestamps.
            if k_end * bs_i >= end_f:
                k_end -= 1
            if k_end < k_start:
                k_end = k_start
            series: List[Dict[str, Any]] = []
            blocks_window = 0
            queries_window = 0
            for k in range(k_start, k_end + 1):
                b = int(blk_rows.get(k, 0))
                q = int(qry_rows.get(k, 0))
                blocks_window += b
                queries_window += q
                series.append({"t": k * bs_i, "blocks": b, "queries": q})

            return {
                "window": {
                    "start_ts": start_f,
                    "end_ts": end_f,
                    "bucket_seconds": bs_i,
                },
                "blocks": {"window": blocks_window, "all_time": all_time},
                "queries": {"window": queries_window},
                "series": series,
                "top_domains": top_domains,
            }
        except Exception as exc:
            logger.warning("plugin_query_activity failed: %s", exc, exc_info=True)
            return empty

    def top_blocked_query_log(
        self,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        limit: int = 25,
    ) -> Dict[str, Any]:
        """Brief: Top blocked names from the raw query log.

        Inputs:
            start_ts: Optional inclusive window start (Unix seconds).
            end_ts: Optional exclusive window end (Unix seconds).
            limit: How many names to return (clamped 1-100).

        Outputs:
            Dict with key items: {name, count} pairs for names whose logged
            rows carry a blocked status (BLOCKED_QUERY_STATUSES), ordered by
            count descending then name ascending.
        """
        try:
            limit_i = max(1, min(int(limit), 100))
        except (TypeError, ValueError):
            limit_i = 25
        wb = QueryLogWhereBuilder("?")
        wb.add_status_in(BLOCKED_QUERY_STATUSES)
        if start_ts is not None:
            wb.add("ts_ge", float(start_ts))
        if end_ts is not None:
            wb.add("ts_lt", float(end_ts))
        where_sql, params = wb.as_pair()
        try:
            # Reads should include any queued batched ops.
            self._flush_pending_writes_if_needed()
            cur = self._conn.execute(
                sql_concat(
                    "SELECT name, COUNT(*) FROM query_log",
                    where_sql,
                    " GROUP BY name ORDER BY 2 DESC, name ASC LIMIT ?",
                ),
                params + [limit_i],
            )
            items = [{"name": str(r[0]), "count": int(r[1])} for r in cur.fetchall()]
        except Exception as exc:
            logger.warning("top_blocked_query_log failed: %s", exc, exc_info=True)
            return {"items": []}
        return {"items": items}

    def top_slow_query_log(
        self,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        limit: int = 25,
    ) -> Dict[str, Any]:
        """Brief: Slowest recorded queries from the raw query log.

        Inputs:
            start_ts: Optional inclusive window start (Unix seconds).
            end_ts: Optional exclusive window end (Unix seconds).
            limit: How many rows to return (clamped 1-100).

        Outputs:
            Dict with key items: row dicts ({ts, name, qtype, client_ip,
            rcode, status, server_id, latency_ms}) ordered by latency_ms
            descending then ts descending. Rows without recorded latency are
            never included.
        """
        try:
            limit_i = max(1, min(int(limit), 100))
        except (TypeError, ValueError):
            limit_i = 25
        wb = QueryLogWhereBuilder("?")
        wb.add("latency_ms_not_null")
        if start_ts is not None:
            wb.add("ts_ge", float(start_ts))
        if end_ts is not None:
            wb.add("ts_lt", float(end_ts))
        where_sql, params = wb.as_pair()
        try:
            # Reads should include any queued batched ops.
            self._flush_pending_writes_if_needed()
            cur = self._conn.execute(
                sql_concat(
                    "SELECT ts, name, qtype, client_ip, rcode, status, "
                    "server_id, latency_ms FROM query_log",
                    where_sql,
                    " ORDER BY latency_ms DESC, ts DESC LIMIT ?",
                ),
                params + [limit_i],
            )
            items = [
                {
                    "ts": float(r[0]) if r[0] is not None else 0.0,
                    "name": str(r[1] or ""),
                    "qtype": str(r[2] or ""),
                    "client_ip": str(r[3] or ""),
                    "rcode": str(r[4] or ""),
                    "status": str(r[5] or ""),
                    "server_id": r[6],
                    "latency_ms": float(r[7]) if r[7] is not None else None,
                }
                for r in cur.fetchall()
            ]
        except Exception as exc:
            logger.warning("top_slow_query_log failed: %s", exc, exc_info=True)
            return {"items": []}
        return {"items": items}

    # ------------------------------------------------------------------
    # Rebuild and inspection helpers
    # ------------------------------------------------------------------
    def _flush_pending_writes_if_needed(self) -> None:
        """Flush batched SQLite writes so subsequent reads are consistent.

        Inputs:
            None.

        Outputs:
            None.
        """

        if self._batch_writes:
            with self._lock:
                self._flush_locked()

    def _clear_counts_for_rebuild(self) -> None:
        """Clear counts table before shared rebuild flow runs.

        Inputs:
            None.

        Outputs:
            None.
        """

        with self._conn:
            self._conn.execute("DELETE FROM counts")

    def _iter_query_log_for_rebuild(self) -> List[Dict[str, Any]]:
        """Return query-log rows consumed by shared BaseStatsStore rebuild logic.

        Inputs:
            None.

        Outputs:
            List of row mappings with count-rebuild fields.
        """

        return iter_query_log_for_rebuild(self._conn)

    def has_counts(self) -> bool:
        """Return True if the counts table contains at least one row."""

        try:
            # Reads should include any queued batched ops.
            if self._batch_writes:
                with self._lock:
                    self._flush_locked()
            cur = self._conn.execute("SELECT 1 FROM counts LIMIT 1")  # type: ignore[attr-defined]
            return cur.fetchone() is not None
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("has_counts error: %s", exc, exc_info=True)
            return False

    def export_counts(self) -> Dict[str, Dict[str, int]]:
        """Brief: Export all aggregate counters from the counts table.

        Inputs:
            None.

        Outputs:
            Dict[str, Dict[str, int]]: Mapping of scope -> key -> integer value.
            Rows with non-integer values are skipped defensively.
        """

        result: Dict[str, Dict[str, int]] = {}
        try:
            # Reads should include any queued batched ops.
            if self._batch_writes:
                with self._lock:
                    self._flush_locked()
            cur = self._conn.cursor()  # type: ignore[attr-defined]
            cur.execute("SELECT scope, key, value FROM counts")
            for scope, key, value in cur:
                scope_map = result.setdefault(str(scope), {})
                try:
                    scope_map[str(key)] = int(value)
                except (TypeError, ValueError):
                    # Skip rows with non-integer values defensively.
                    continue
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("export_counts error: %s", exc, exc_info=True)
        return result

    def has_query_log(self) -> bool:
        """Return True if the query_log table contains at least one row."""

        try:
            # Reads should include any queued batched ops.
            if self._batch_writes:
                with self._lock:
                    self._flush_locked()
            cur = self._conn.execute("SELECT 1 FROM query_log LIMIT 1")  # type: ignore[attr-defined]
            return cur.fetchone() is not None
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("has_query_log error: %s", exc, exc_info=True)
            return False

    def supports_query_log_clear(self) -> bool:
        """Brief: Return True because SQLite backend supports filtered clears.

        Inputs:
            None.

        Outputs:
            bool: Always True.
        """

        return True

    def clear_query_log(
        self,
        *,
        filters: Optional[Dict[str, Any]] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Brief: Delete query-log rows matching optional filters.

        Inputs:
            filters: Optional filter mapping supporting keys:
              - before_ts (float-like): delete rows where ts < before_ts
              - client_ip (str): exact client_ip match
              - qname (str): exact or subdomain name match
              - qtype (str): case-insensitive qtype equality
              - rcode (str): case-insensitive rcode equality
              - status (str): case-insensitive status equality
              - listener_id (str): exact listener bind address match
              - protocol (str): case-insensitive transport equality; the
                "secure"/"insecure" aliases expand to their transport groups
            dry_run: When True, only return match counts.

        Outputs:
            Dict with keys matched/deleted/dry_run/filters.
        """

        raw = dict(filters or {})
        normalized = BaseStatsStore._normalize_query_log_clear_filters(
            raw,
            qname_normalizer=_normalize_domain,
        )
        where_sql, params = build_query_log_clear_where(
            normalized,
            placeholder="?",
            # Escaped subdomain match (audit #17): %/_ in the name are
            # literal, not LIKE wildcards.
            qname_mode="subdomain_escaped",
        )

        if self._batch_writes:
            with self._lock:
                self._flush_locked()

        try:
            # where_sql from QueryLogWhereBuilder (allowlisted clauses + bound params)
            cur = self._conn.execute(
                sql_with_where("SELECT COUNT(1) FROM query_log", where_sql),
                tuple(params),
            )
            row = cur.fetchone()
            matched = int(row[0]) if row else 0
        except Exception as exc:
            raise RuntimeError(f"failed to count query_log rows: {exc}") from exc

        deleted = 0
        if not dry_run and matched > 0:
            try:
                with self._conn:
                    cur_del = self._conn.execute(
                        sql_with_where("DELETE FROM query_log", where_sql),
                        tuple(params),
                    )
                deleted = int(getattr(cur_del, "rowcount", 0) or 0)
            except Exception as exc:
                raise RuntimeError(f"failed to delete query_log rows: {exc}") from exc

        return {
            "matched": int(matched),
            "deleted": int(0 if dry_run else deleted),
            "dry_run": bool(dry_run),
            "filters": normalized,
        }

    def rebuild_counts_from_query_log(self, logger_obj: Optional[logging.Logger] = None) -> None:
        """Brief: Recompute aggregate counters by scanning all query_log rows.

        Inputs:
            logger_obj: Optional logger to receive progress/error messages.

        Outputs:
            None.
        """
        super().rebuild_counts_from_query_log(logger_obj=logger_obj)

    def rebuild_counts_if_needed(
        self, force_rebuild: bool = False, logger_obj: Optional[logging.Logger] = None
    ) -> None:
        """Conditionally rebuild counts table based on current DB state and flags."""
        super().rebuild_counts_if_needed(force_rebuild=force_rebuild, logger_obj=logger_obj)

    def close(self) -> None:
        """Close the underlying SQLite connection, flushing any pending writes."""

        # Drain async worker first so inserts cannot race a closed connection.
        try:
            self._drain_op_queue(timeout_seconds=5.0)
        except Exception:  # pragma: no cover - defensive
            logger.debug("SQLite querylog op-queue drain failed", exc_info=True)

        try:
            if self._batch_writes:
                with self._lock:
                    self._flush_locked()
            conn = getattr(self, "_conn", None)
            if conn is not None:
                conn.close()
        except Exception:  # pragma: no cover - defensive
            logger.exception("Error while closing connection")
