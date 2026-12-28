from __future__ import annotations

"""PostgreSQL-backed implementation of the BaseStatsStore interface.

Inputs:
  - Constructed via a configuration mapping passed through StatsStoreBackendConfig
    with backend-specific fields such as host, port, user, password, and
    database, plus a required nested ``tls`` block (see
    foghorn.plugins.postgres_tls for the options and driver mapping).

Outputs:
  - Concrete backend instance that can be passed to StatsCollector and
    StatsReporter for persistent statistics and query-log storage using a
    PostgreSQL database instead of SQLite.

Notes:
  - This backend intentionally mirrors the logical schema and behaviour of the
    SqliteStatsStore so callers remain backend-agnostic.
  - The underlying DB driver (psycopg or psycopg2) is imported lazily so that
    Foghorn does not require it unless this backend is used.
"""

import json
import logging
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from foghorn.plugins.db_drivers import import_postgres_driver
from foghorn.plugins.postgres_tls import (
    build_tls_connect_kwargs,
    log_connection_tls_status,
    parse_tls_block,
)
from foghorn.plugins.sql_reconnect import (
    OutageWarner,
    is_connection_lost_error,
    reconnect_connection,
)
from foghorn.plugins.sql_safety import (
    QueryLogWhereBuilder,
    build_query_log_aggregate_where,
    build_query_log_clear_where,
    build_query_log_select_where,
    embed_validated_identifier,
    resolve_query_log_group_column,
    sql_concat,
    sql_with_where,
)
from foghorn.security_limits import (
    MAX_QUERY_LOG_AGG_GROUPED_RESULTS,
    enforce_query_log_aggregate_bucket_limit,
)
from foghorn.utils import dns_names

from .base import BaseStatsStore, QueryLogAggregateResult, QueryLogSelectResult
from .common import (
    BLOCKED_QUERY_STATUSES,
    ensure_query_log_columns,
)
from .sql_common import SqlStatsStoreBase, _reconnects_on_loss

logger = logging.getLogger(__name__)

# Columns the current query_log schema requires beyond the pre-upgrade
# baseline (client_host is accepted for signature parity but not persisted by
# this backend). Existing databases missing any of them fail closed at
# startup until the offline migration script runs; fresh installs create the
# full schema and are unaffected.
QUERY_LOG_REQUIRED_COLUMNS: tuple[str, ...] = (
    "latency_ms",
    "server_id",
    "listener_id",
    "protocol",
)

# Offline migration script for this backend's query_log schema.
QUERY_LOG_MIGRATION_SCRIPT = "scripts/migrate_query_log_postgresql.py"

# PostgreSQL reports connection loss via SQLSTATE, not MySQL errno: class 08
# (connection exception: 08000/08001/08003/08006/08S01) and 57P0 (operator
# intervention: 57P01 admin_shutdown, 57P02 crash_shutdown, 57P03
# cannot_connect_now). Message matching covers drivers that omit sqlstate.
_PG_CONNECTION_LOST_SQLSTATE_PREFIXES = ("08", "57P0")
_PG_CONNECTION_LOST_MESSAGES = (
    "server closed the connection",
    "connection done",
    "the connection server is gone",
    "could not connect to server",
    "the database system is starting up",
    "could not receive data from server",
)
# Driver-level fallback: psycopg and psycopg2 both raise these for
# interface/connection faults. Checked last, after sqlstate and message.
_PG_CONNECTION_LOST_ERROR_NAMES = ("InterfaceError", "OperationalError")

# Bounded reconnect for a lost connection: short exponential backoff so a brief
# server restart recovers without hammering it.
_FLUSH_MAX_ATTEMPTS = 5
_RECONNECT_MAX_ATTEMPTS = 3
_RECONNECT_BACKOFF_BASE = 0.1
_RECONNECT_BACKOFF_CAP = 0.5
# Circuit-breaker cooldown after a failed reconnect: while the connection is
# known down, skip further reconnect/flush attempts for this long so queued
# writes do not each block on reconnect backoff during a persistent outage.
_RECONNECT_COOLDOWN = 5.0


def _is_postgres_connection_lost(exc: BaseException) -> bool:
    """Brief: True for PostgreSQL connection-loss errors.

    Inputs:
        exc: Exception raised by the DB driver (psycopg or psycopg2).

    Outputs:
        bool: True when the connection is gone and should be re-established.
    """

    return is_connection_lost_error(
        exc,
        messages=_PG_CONNECTION_LOST_MESSAGES,
        error_names=_PG_CONNECTION_LOST_ERROR_NAMES,
        sqlstate_prefixes=_PG_CONNECTION_LOST_SQLSTATE_PREFIXES,
    )


class PostgresStatsStore(SqlStatsStoreBase):
    """PostgreSQL-backed persistent statistics and query-log backend.

    # Aliases used by the stats backend registry.
    aliases = ("postgres", "postgresql", "pg")

    This backend stores the same logical ``counts`` and ``query_log`` tables as
    the SQLite implementation, but in a PostgreSQL database.

    Inputs (constructor):
        host: Database host (default "127.0.0.1").
        port: Database port (default 5432).
        user: Database username.
        password: Database password.
        database: Database name.
        connect_kwargs: Optional mapping of additional keyword arguments passed
            through to the underlying driver's ``connect`` function
            (for example, sslmode, options).
        tls: Required nested TLS block (see foghorn.plugins.postgres_tls);
            allow_insecure: true permits plaintext. Explicit tls fields take
            precedence over connect_kwargs.
        async_logging: When True, enqueue counter/log operations on the
            BaseStatsStore worker queue.
        max_logging_queue: Maximum queued operations when async logging is on.
        retention_max_records: Optional cap on retained query_log rows.
        retention_days: Optional age limit (in days) for query_log rows.
        retention_max_bytes: Optional estimated byte cap for query_log rows.
        retention_prune_interval_seconds: Optional prune interval gate.
        retention_prune_every_n_inserts: Optional prune cadence by insert count.
        retention_vacuum_on_prune: Whether to run VACUUM ANALYZE after pruning.
        retention_vacuum_interval_seconds: Optional interval gate for vacuum.

    Outputs:
        Initialized PostgresStatsStore instance with ensured schema.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5432,
        user: Optional[str] = None,
        password: Optional[str] = None,
        database: str = "foghorn_stats",
        server_id: Optional[str] = None,
        connect_kwargs: Optional[Dict[str, Any]] = None,
        tls: Optional[Dict[str, Any]] = None,
        async_logging: bool = True,
        max_logging_queue: int = 16384,
        batch_writes: bool = False,
        batch_time_sec: float = 15.0,
        batch_max_size: int = 1000,
        retention_max_records: Optional[int] = None,
        retention_days: Optional[float] = None,
        retention_max_bytes: Optional[int] = None,
        retention_prune_interval_seconds: Optional[float] = None,
        retention_prune_every_n_inserts: Optional[int] = None,
        retention_vacuum_on_prune: bool = False,
        retention_vacuum_interval_seconds: Optional[float] = None,
        **_: Any,
    ) -> None:
        tls_cfg = parse_tls_block(tls, location="logging.backends[].config.tls")

        driver = import_postgres_driver(consumer_name="PostgresStatsStore")

        kwargs: Dict[str, Any] = {
            "host": host,
            "port": int(port),
            "database": database,
        }
        if user is not None:
            kwargs["user"] = user
        if password is not None:
            kwargs["password"] = password
        if connect_kwargs:
            kwargs.update(dict(connect_kwargs))
        # Explicit tls fields take precedence over connect_kwargs.
        kwargs.update(build_tls_connect_kwargs(tls_cfg))

        self._driver = driver
        self._connect_kwargs = dict(kwargs)
        self._outage = OutageWarner(logger)
        self._server_id = BaseStatsStore._resolve_server_id(server_id)
        self._conn = driver.connect(**kwargs)
        log_connection_tls_status(logger, tls_cfg)

        # Use async logging by default for SQL stats backends.
        self._async_logging = bool(async_logging)
        # BaseStatsStore worker queue capacity
        try:
            self._max_logging_queue = int(max_logging_queue)
        except Exception:
            self._max_logging_queue = 16384
        self._batch_writes = bool(batch_writes)
        self._batch_time_sec = float(batch_time_sec)
        self._batch_max_size = int(batch_max_size)
        self._lock = threading.RLock()
        self._pending_ops: List[Tuple[str, Tuple[Any, ...]]] = []
        self._pending_retention = False
        self._last_flush = time.time()
        self._conn_down_until = 0.0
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

        self._ensure_schema()

    # ------------------------------------------------------------------
    # Schema and connection helpers
    # ------------------------------------------------------------------
    def _ensure_schema(self) -> None:
        """Ensure counts and query_log tables and indexes exist.

        Fresh databases get the full current schema. An existing query_log
        table missing required columns raises QueryLogSchemaError naming them
        and pointing at the offline migration script; existing databases are
        never auto-ALTERed.

        Inputs:
            None.

        Outputs:
            None; creates tables/indexes if they do not already exist.

        Raises:
            QueryLogSchemaError: When an existing database predates the
                current query_log schema.
        """

        conn = self._conn
        cur = conn.cursor()

        # counts table mirrors the SQLite schema: primary key on (scope, key).
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS counts (
                scope TEXT NOT NULL,
                key   TEXT NOT NULL,
                value BIGINT NOT NULL DEFAULT 1,
                PRIMARY KEY (scope, key)
            )
            """
        )

        # query_log table mirrors the SQLite schema closely.
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS query_log (
                id           BIGSERIAL PRIMARY KEY,
                ts           DOUBLE PRECISION NOT NULL,
                client_ip    TEXT NOT NULL,
                name         TEXT NOT NULL,
                qtype        TEXT NOT NULL,
                upstream_id  TEXT NULL,
                rcode        TEXT NULL,
                status       TEXT NULL,
                error        TEXT NULL,
                first        TEXT NULL,
                result_json  TEXT NOT NULL,
                latency_ms   DOUBLE PRECISION NULL,
                server_id    TEXT NULL,
                listener_id  TEXT NULL,
                protocol     TEXT NULL
            )
            """
        )
        # Fail closed on databases that predate the current query_log schema:
        # the CREATE TABLE above only creates fresh tables; stale tables must
        # be migrated offline via QUERY_LOG_MIGRATION_SCRIPT before startup.
        cur.execute(
            "SELECT column_name FROM information_schema.columns " "WHERE table_name = 'query_log'"
        )
        present = {str(row[0]) for row in cur}
        ensure_query_log_columns(
            backend="postgres",
            required=QUERY_LOG_REQUIRED_COLUMNS,
            present=present,
            migration_script=QUERY_LOG_MIGRATION_SCRIPT,
        )
        cur.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_query_log_ts
            ON query_log(ts)
            """
        )
        cur.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_query_log_name_ts
            ON query_log(name, ts)
            """
        )
        cur.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_query_log_client_ts
            ON query_log(client_ip, ts)
            """
        )
        cur.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_query_log_upstream_ts
            ON query_log(upstream_id, ts)
            """
        )

        conn.commit()

    def _reconnect(self) -> bool:
        """Brief: Re-establish the DB connection after a loss.

        Inputs:
            None. Uses the saved driver and connect kwargs.

        Outputs:
            bool: True when a fresh connection was established, False otherwise.

        Notes:
            Rate-limited to one message per outage episode; the warner is reset
            on success so a later outage logs again. A failed reconnect arms a
            short cooldown so queued writes do not each block on reconnect
            backoff during a persistent outage. On total failure the connection
            is left as None and queued writes are retained for a later attempt.
        """

        # Circuit breaker: while in cooldown after a failed reconnect, do not
        # hammer the server; report failure and let the caller retain work.
        if self._conn is None and time.time() < self._conn_down_until:
            return False

        self._outage.warn(
            "conn_lost",
            "connection lost; reconnecting (queued writes " "retained until recovery)",
            level=logging.DEBUG,
        )
        new_conn = reconnect_connection(
            self._conn,
            lambda: self._driver.connect(**self._connect_kwargs),
            max_attempts=_RECONNECT_MAX_ATTEMPTS,
            backoff_base=_RECONNECT_BACKOFF_BASE,
            backoff_cap=_RECONNECT_BACKOFF_CAP,
        )
        if new_conn is not None:
            self._conn = new_conn
            self._outage.reset()
            self._conn_down_until = 0.0
            return True
        self._conn = None
        self._conn_down_until = time.time() + _RECONNECT_COOLDOWN
        return False

    # ------------------------------------------------------------------
    # Health and lifecycle
    # ------------------------------------------------------------------
    def _execute(
        self,
        sql: str,
        params: Tuple[Any, ...],
        *,
        mark_query_log_retention: bool = False,
    ) -> None:
        """Execute SQL immediately or queue it for a batched flush.

        Inputs:
            sql: SQL statement text.
            params: SQL parameters tuple.
            mark_query_log_retention: When True, retention prune is evaluated
                once after the current batched flush succeeds.

        Outputs:
            None.
        """

        if not self._batch_writes:
            last_exc: Optional[BaseException] = None
            for attempt in range(1, _FLUSH_MAX_ATTEMPTS + 1):
                try:
                    if self._conn is None and not self._reconnect():
                        raise RuntimeError("connection unavailable after reconnect")
                    self._rollback_quiet()
                    cur = self._conn.cursor()
                    cur.execute(sql, params)
                    self._conn.commit()
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    self._rollback_quiet()
                    # Connection loss is checked first: a dead socket
                    # reconnects and the statement is retried on a fresh
                    # connection; any other failure is re-raised.
                    if _is_postgres_connection_lost(exc) and self._reconnect():
                        continue
                    raise
            if last_exc is not None:  # pragma: no cover - loop always breaks or raises
                raise last_exc
            if mark_query_log_retention:
                self._apply_query_log_retention()
            return

        with self._lock:
            self._pending_ops.append((sql, params))
            if mark_query_log_retention:
                self._pending_retention = True
            self._maybe_flush_locked()

    def _flush_locked(self) -> None:
        """Flush all pending SQL operations in a single commit.

        On a lost connection the batch is retried on a fresh connection, bounded
        by ``_FLUSH_MAX_ATTEMPTS``. Always rolls back before retry so the
        connection is not left in an aborted transaction. Successfully committed
        ops are removed from the pending queue as they flush, so a partial
        failure retains only the remainder for a later flush. Connection-loss
        failures are rate-limited to one warning per outage episode instead of
        one error per queued write.

        Inputs:
            None. Caller must hold ``self._lock``.

        Outputs:
            None.
        """

        if not self._pending_ops:
            return

        run_retention = bool(self._pending_retention)
        self._flush_ops_locked(list(self._pending_ops))
        if not self._pending_ops:
            self._pending_retention = False
            self._last_flush = time.time()
            if run_retention:
                self._apply_query_log_retention()

    def _flush_ops_locked(self, ops: List[Tuple[str, Tuple[Any, ...]]]) -> bool:
        """Brief: Commit one batch of ops, reconnecting on connection loss.

        Inputs:
            ops: SQL statements to execute and commit as a single batch.

        Outputs:
            bool: True when every op committed, False otherwise. On False, any
            subset that committed was already removed from ``self._pending_ops``;
            the remainder stays queued for a later flush.

        Notes:
            Caller must hold ``self._lock``. A lost connection is checked first
            so a dead socket reconnects and the whole batch is retried on a
            fresh connection. PostgreSQL has no MySQL-style packet-size limit,
            so there is no split-in-half path here.
        """

        if not ops:
            return True

        last_exc: Optional[BaseException] = None
        for attempt in range(1, _FLUSH_MAX_ATTEMPTS + 1):
            try:
                if self._conn is None and not self._reconnect():
                    return False
                self._rollback_quiet()
                cur = self._conn.cursor()
                for sql, params in ops:
                    cur.execute(sql, params)
                self._conn.commit()
                self._remove_ops_locked(ops)
                return True
            except Exception as exc:
                self._rollback_quiet()
                last_exc = exc
                if _is_postgres_connection_lost(exc):
                    if self._reconnect():
                        continue
                    return False
                logger.error(
                    "batched flush failed: %s",
                    exc,
                    exc_info=True,
                )
                return False

        logger.error(  # pragma: no cover - defensive; loop always returns
            "batched flush failed: %s",
            last_exc,
            exc_info=True,
        )
        return False

    # ------------------------------------------------------------------
    # Counter API
    # ------------------------------------------------------------------
    def _increment_count(self, scope: str, key: str, delta: int = 1) -> None:
        """Increment an aggregate counter in the counts table.

        Inputs:
            scope: Logical scope (e.g. "totals").
            key: Counter key within the scope.
            delta: Increment value (may be negative).

        Outputs:
            None.
        """

        sql = (
            "INSERT INTO counts(scope, key, value) VALUES(%s, %s, %s) "
            "ON CONFLICT (scope, key) DO UPDATE SET value = counts.value + EXCLUDED.value"
        )
        self._execute(sql, (scope, key, int(delta)))

    def set_count(self, scope: str, key: str, value: int) -> None:
        """Set an aggregate counter in the counts table.

        Inputs:
            scope: Logical scope.
            key: Counter key within the scope.
            value: New integer value to set.

        Outputs:
            None.
        """

        sql = (
            "INSERT INTO counts(scope, key, value) VALUES(%s, %s, %s) "
            "ON CONFLICT (scope, key) DO UPDATE SET value = EXCLUDED.value"
        )
        self._execute(sql, (scope, key, int(value)))

    @_reconnects_on_loss
    def export_counts(self) -> Dict[str, Dict[str, int]]:
        """Export all aggregate counters from the counts table.

        Inputs:
            None.

        Outputs:
            Mapping of scope -> {key -> value} for all rows in counts.
        """

        result: Dict[str, Dict[str, int]] = {}
        self._flush_pending_writes()
        cur = self._conn.cursor()
        cur.execute("SELECT scope, key, value FROM counts")
        for scope, key, value in cur:
            scope_map = result.setdefault(str(scope), {})
            try:
                scope_map[str(key)] = int(value)
            except (TypeError, ValueError):  # pragma: no cover - defensive
                continue
        return result

    # ------------------------------------------------------------------
    # Query-log API
    # ------------------------------------------------------------------
    def _maybe_vacuum_query_log_table(self, *, now_ts: float) -> None:
        """Brief: Run optional PostgreSQL VACUUM after retention pruning.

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

        conn = self._conn
        old_autocommit: object = None
        autocommit_supported = hasattr(conn, "autocommit")
        try:
            if autocommit_supported:
                old_autocommit = getattr(conn, "autocommit")
                setattr(conn, "autocommit", True)
            cur = conn.cursor()
            cur.execute("VACUUM ANALYZE query_log")
            self._retention_last_vacuum_ts = float(now_ts)
        except Exception:  # pragma: no cover - defensive
            logger.exception("vacuum failed")
        finally:
            if autocommit_supported:
                try:
                    setattr(conn, "autocommit", old_autocommit)
                except Exception:  # pragma: nocover - best-effort autocommit restore
                    pass

    def clear_query_log(
        self,
        *,
        filters: Optional[Dict[str, Any]] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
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
            qname_normalizer=dns_names.normalize_name,
        )
        where_sql, params = build_query_log_clear_where(
            normalized,
            placeholder="%s",
            # Escaped subdomain match (audit #17): %/_ in the name are
            # literal, not LIKE wildcards.
            qname_mode="subdomain_escaped",
        )

        self._flush_pending_writes()
        cur = self._conn.cursor()
        # where_sql from QueryLogWhereBuilder (allowlisted clauses + bound params)
        cur.execute(
            sql_with_where("SELECT COUNT(1) FROM query_log", where_sql),
            tuple(params),
        )
        row = cur.fetchone()
        matched = int(row[0]) if row else 0

        deleted = 0
        if not dry_run and matched > 0:
            cur_del = self._conn.cursor()
            cur_del.execute(
                sql_with_where("DELETE FROM query_log", where_sql),
                tuple(params),
            )
            self._conn.commit()
            deleted = int(getattr(cur_del, "rowcount", 0) or 0)

        return {
            "matched": int(matched),
            "deleted": int(0 if dry_run else deleted),
            "dry_run": bool(dry_run),
            "filters": normalized,
        }

    @_reconnects_on_loss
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
        """Select query_log rows with basic filtering and pagination.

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
                matched case-insensitively; the "secure" (dot+doh) and
                "insecure" (udp+tcp) aliases expand to their transport groups.
            upstream: Optional upstream identifier filter, matched
                case-insensitively against the stored upstream_id.
            min_latency_ms: Optional inclusive lower bound for per-query
                latency (milliseconds); rows without recorded latency (NULL)
                never match when a bound is set.
            max_latency_ms: Optional inclusive upper bound for per-query
                latency (milliseconds); same NULL semantics as min_latency_ms.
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
            min_latency_ms=min_latency_ms,
            max_latency_ms=max_latency_ms,
            start_ts=start_ts,
            end_ts=end_ts,
            page=page,
            page_size=page_size,
            qname_normalizer=dns_names.normalize_name,
        )
        page_i = int(normalized_args["page"])
        page_size_i = int(normalized_args["page_size"])

        where_sql, params = build_query_log_select_where(
            placeholder="%s",
            # Escaped subdomain match (audit #17/#32): name + subdomains,
            # matching the clear path and SQLite; see QnameMode in sql_safety.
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

        self._flush_pending_writes()
        cur = self._conn.cursor()
        # where_sql from QueryLogWhereBuilder (allowlisted clauses + bound params)
        cur.execute(
            sql_with_where("SELECT COUNT(1) FROM query_log", where_sql),
            tuple(params),
        )
        row = cur.fetchone()
        total = int(row[0]) if row else 0

        offset = (page_i - 1) * page_size_i
        sql = sql_concat(
            "SELECT id, ts, client_ip, name, qtype, upstream_id, rcode, status, "
            "error, first, result_json, latency_ms, server_id, listener_id, protocol "
            "FROM query_log",
            where_sql,
            " ORDER BY ts DESC, id DESC LIMIT %s OFFSET %s",
        )
        cur2 = self._conn.cursor()
        cur2.execute(sql, tuple(params + [page_size_i, offset]))

        items: List[Dict[str, Any]] = []
        for (
            row_id,
            ts,
            client_ip_row,
            name_row,
            qtype_row,
            upstream_id,
            rcode_row,
            status_row,
            error_row,
            first_row,
            result_json,
            latency_ms_row,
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

            source_val = result_obj.get("source")
            if source_val is not None and not isinstance(source_val, str):
                source_val = str(source_val)

            items.append(
                {
                    "id": int(row_id),
                    "ts": float(ts),
                    "client_ip": str(client_ip_row),
                    "qname": str(name_row),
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
                    "server_id": (str(server_id_row) if server_id_row is not None else None),
                    "listener_id": (
                        str(listener_id_row) if listener_id_row is not None else None
                    ),
                    "protocol": (str(protocol_row) if protocol_row is not None else None),
                    "source": (source_val if isinstance(source_val, str) else None),
                }
            )

        total_pages = (total + page_size_i - 1) // page_size_i if page_size_i > 0 else 0
        return QueryLogSelectResult(
            total=total,
            page=page_i,
            page_size=page_size_i,
            total_pages=total_pages,
            items=items,
        )

    @_reconnects_on_loss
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
                matched case-insensitively; the "secure" (dot+doh) and
                "insecure" (udp+tcp) aliases expand to their transport groups.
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

        client_ip_s = client_ip.strip() if client_ip else None
        qtype_s = qtype.strip().upper() if qtype else None
        rcode_s = rcode.strip().upper() if rcode else None
        qname_s = BaseStatsStore._normalize_qname_filter(
            qname, qname_normalizer=dns_names.normalize_name
        )
        listener_id_s = listener_id.strip() if listener_id else None
        protocol_s = protocol.strip().lower() if protocol else None

        where_sql, params = build_query_log_aggregate_where(
            placeholder="%s",
            # Escaped subdomain match (audit #17/#32): name + subdomains,
            # matching the select path and SQLite; see QnameMode in sql_safety.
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

        self._flush_pending_writes()
        cur = self._conn.cursor()
        rows: List[Tuple[int, Optional[str], int]] = []
        # Dense (single-series) rows carry per-bucket latency summaries:
        # (bucket, count, avg_latency_ms, max_latency_ms, p50_ms, p90_ms, p99_ms).
        lat_rows: List[
            Tuple[
                int,
                int,
                Optional[float],
                Optional[float],
                Optional[float],
                Optional[float],
                Optional[float],
            ]
        ] = []
        if group_col:
            # where_sql/group_col from QueryLogWhereBuilder + identifier allowlist
            sql = sql_concat(
                "SELECT FLOOR((ts - %s) / %s)::BIGINT AS bucket, ",
                embed_validated_identifier("", group_col, " AS group_value, COUNT(1) AS c "),
                "FROM query_log",
                where_sql,
                " GROUP BY bucket, group_value ORDER BY bucket ASC LIMIT %s",
            )
            cur.execute(
                sql,
                tuple(
                    [start_f, interval_i] + params + [int(MAX_QUERY_LOG_AGG_GROUPED_RESULTS) + 1]
                ),
            )
            for bucket, group_value, c in cur:
                try:
                    b_i = int(bucket)
                    c_i = int(c)
                except Exception:
                    continue
                rows.append((b_i, str(group_value) if group_value is not None else None, c_i))
        else:
            sql = sql_concat(
                "SELECT FLOOR((ts - %s) / %s)::BIGINT AS bucket, COUNT(1) AS c, "
                "AVG(latency_ms) AS avg_latency_ms, MAX(latency_ms) AS max_latency_ms, "
                "percentile_disc(0.5) WITHIN GROUP (ORDER BY latency_ms) AS p50_ms, "
                "percentile_disc(0.9) WITHIN GROUP (ORDER BY latency_ms) AS p90_ms, "
                "percentile_disc(0.99) WITHIN GROUP (ORDER BY latency_ms) AS p99_ms "
                "FROM query_log",
                where_sql,
                " GROUP BY bucket ORDER BY bucket ASC",
            )
            cur.execute(sql, tuple([start_f, interval_i] + params))
            for bucket, c, avg_ms, max_ms, p50_ms, p90_ms, p99_ms in cur:
                try:
                    b_i = int(bucket)
                    c_i = int(c)
                except Exception:
                    continue
                try:
                    avg_f = float(avg_ms) if avg_ms is not None else None
                except (TypeError, ValueError):
                    avg_f = None
                try:
                    max_f = float(max_ms) if max_ms is not None else None
                except (TypeError, ValueError):
                    max_f = None
                try:
                    p50_f = float(p50_ms) if p50_ms is not None else None
                    p90_f = float(p90_ms) if p90_ms is not None else None
                    p99_f = float(p99_ms) if p99_ms is not None else None
                except (TypeError, ValueError):
                    p50_f = p90_f = p99_f = None
                lat_rows.append((b_i, c_i, avg_f, max_f, p50_f, p90_f, p99_f))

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
            by_bucket = {
                b: (c, avg, mx, p50, p90, p99) for (b, c, avg, mx, p50, p90, p99) in lat_rows
            }
            items: List[Dict[str, Any]] = []
            for b in range(num):
                b_start = start_f + (b * interval_i)
                b_end = min(end_f, b_start + interval_i)
                count, avg_ms, max_ms, p50, p90, p99 = by_bucket.get(
                    b, (0, None, None, None, None, None)
                )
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

    @_reconnects_on_loss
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
        wb = QueryLogWhereBuilder("%s")
        wb.add_status_in(BLOCKED_QUERY_STATUSES)
        if start_ts is not None:
            wb.add("ts_ge", float(start_ts))
        if end_ts is not None:
            wb.add("ts_lt", float(end_ts))
        where_sql, params = wb.as_pair()
        self._flush_pending_writes()
        cur = self._conn.cursor()
        cur.execute(
            sql_concat(
                "SELECT name, COUNT(1) AS c FROM query_log",
                where_sql,
                " GROUP BY name ORDER BY c DESC, name ASC LIMIT %s",
            ),
            tuple(params + [limit_i]),
        )
        items = [{"name": str(r[0]), "count": int(r[1])} for r in cur]
        return {"items": items}

    @_reconnects_on_loss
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
        wb = QueryLogWhereBuilder("%s")
        wb.add("latency_ms_not_null")
        if start_ts is not None:
            wb.add("ts_ge", float(start_ts))
        if end_ts is not None:
            wb.add("ts_lt", float(end_ts))
        where_sql, params = wb.as_pair()
        self._flush_pending_writes()
        cur = self._conn.cursor()
        cur.execute(
            sql_concat(
                "SELECT ts, name, qtype, client_ip, rcode, status, "
                "server_id, latency_ms FROM query_log",
                where_sql,
                " ORDER BY latency_ms DESC, ts DESC LIMIT %s",
            ),
            tuple(params + [limit_i]),
        )
        items: List[Dict[str, Any]] = []
        for (
            ts_row,
            name_row,
            qtype_row,
            client_row,
            rcode_row,
            status_row,
            server_row,
            latency_row,
        ) in cur:
            items.append(
                {
                    "ts": float(ts_row) if ts_row is not None else 0.0,
                    "name": str(name_row or ""),
                    "qtype": str(qtype_row or ""),
                    "client_ip": str(client_row or ""),
                    "rcode": str(rcode_row or ""),
                    "status": str(status_row or ""),
                    "server_id": server_row,
                    "latency_ms": (float(latency_row) if latency_row is not None else None),
                }
            )
        return {"items": items}

    # ------------------------------------------------------------------
    # Dialect hooks (sql_common.SqlStatsStoreBase)
    # ------------------------------------------------------------------

    def _is_connection_lost(self, exc: BaseException) -> bool:
        """Brief: True for PostgreSQL connection-loss errors.

        Inputs:
            exc: Exception raised by the DB driver (psycopg or psycopg2).

        Outputs:
            bool: True when the connection is gone and should be re-established.
        """

        return _is_postgres_connection_lost(exc)

    def _prune_doomed_ids_sql(self, limit: int) -> str:
        """Brief: PostgreSQL DELETE statement for the oldest N query_log rows.

        Inputs:
            limit: Number of oldest rows to delete (passed as the statement
            parameter; the SQL itself only embeds the placeholder).

        Outputs:
            str: DELETE with one placeholder for the row limit.
        """

        return (
            "WITH doomed AS ("
            "SELECT id FROM query_log ORDER BY ts ASC, id ASC LIMIT %s"
            ") "
            "DELETE FROM query_log q USING doomed d WHERE q.id = d.id"
        )

    def _post_prune_maintenance(self, *, now_ts: float) -> None:
        """Brief: Run optional PostgreSQL VACUUM after retention pruning.

        Inputs:
            now_ts: Current Unix timestamp used for interval gating.

        Outputs:
            None.
        """

        self._maybe_vacuum_query_log_table(now_ts=now_ts)
