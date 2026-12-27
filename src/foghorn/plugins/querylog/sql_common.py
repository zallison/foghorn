"""Shared SQL helpers for the MySQL/MariaDB and PostgreSQL stats stores.

Inputs:
  - None; this module is imported by ``mysql_mariadb`` and ``postgresql``.

Outputs:
  - ``SqlStatsStoreBase``: shared concrete implementation of the row-storage,
    retention/prune, batched-write and rebuild plumbing that both SQL
    backends previously duplicated byte-for-byte.
  - ``iter_query_log_for_rebuild``: the shared rebuild SELECT, also used by
    the SQLite backend (which keeps its own sync/lock model).

Notes:
  - Genuine dialect deltas stay in the backend modules and are reached
    through the small hooks below:
      - ``_placeholder``: parameter marker. Class default ``%s``; the MySQL
        backend overrides the instance attribute per driver (``?`` or
        ``%s``), PostgreSQL always uses ``%s``.
      - ``_is_connection_lost``: driver-specific connection-loss detection.
      - ``_prune_doomed_ids_sql``: dialect-specific "delete oldest N rows".
      - ``_post_prune_maintenance``: OPTIMIZE TABLE vs VACUUM ANALYZE.
  - Generated SQL and DDL must stay byte-identical to the pre-refactor
    backends; do not "improve" statements here without re-capturing the
    golden DDL/SQL comparison.
"""

from __future__ import annotations

import functools
import logging
import math
import time
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple

from .base import BaseStatsStore

logger = logging.getLogger(__name__)


def iter_query_log_for_rebuild(conn: Any) -> List[Dict[str, Any]]:
    """Brief: Return query-log rows consumed by shared BaseStatsStore rebuild logic.

    Inputs:
      - conn: A DB-API connection with ``cursor()``.

    Outputs:
      - List of row mappings with count-rebuild fields.
    """

    cur = conn.cursor()
    cur.execute(
        "SELECT client_ip, name, qtype, upstream_id, rcode, status, error, result_json "
        "FROM query_log"
    )
    rows: List[Dict[str, Any]] = []
    for (
        client_ip,
        name,
        qtype,
        upstream_id,
        rcode,
        status,
        _error,
        result_json,
    ) in cur:
        rows.append(
            {
                "client_ip": client_ip,
                "name": name,
                "qtype": qtype,
                "upstream_id": upstream_id,
                "rcode": rcode,
                "status": status,
                "result_json": result_json,
            }
        )
    return rows


def _reconnects_on_loss(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Brief: Decorate a read-only method to reconnect once on connection loss.

    Inputs:
      - fn: The bound method (receives ``self`` as its first argument).

    Outputs:
      - A wrapper that runs ``fn``; on a connection-lost error it reconnects
        and retries ``fn`` exactly once, then re-raises any further failure
        unchanged. Connection-loss detection is delegated to the instance's
        ``_is_connection_lost`` hook.

    Notes:
      - Intended for read-only admin queries. Write paths handle reconnect
        inside ``_execute``/``_flush_locked`` and must not use this
        decorator, because replaying a write could duplicate side effects.
    """

    @functools.wraps(fn)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            return fn(self, *args, **kwargs)
        except Exception as exc:
            if not self._is_connection_lost(exc):
                raise
            if not self._reconnect():
                raise
            return fn(self, *args, **kwargs)

    return wrapper


class SqlStatsStoreBase(BaseStatsStore):
    """Shared concrete behavior for the MySQL/MariaDB and PostgreSQL stores.

    Notes:
      - Subclasses provide ``__init__`` (connection + batching setup),
        ``_ensure_schema`` (dialect DDL), ``_execute`` (write path with
        driver-specific retry logic) and the dialect-specific counts SQL.
      - Dialect deltas are reached through the hooks defined below; they
        must not change the generated SQL/DDL of the existing backends.
    """

    # Parameter marker for generated statements. The MySQL backend replaces
    # this instance attribute in ``__init__`` (``?`` or ``%s`` per driver);
    # PostgreSQL always uses the class default.
    _placeholder: str = "%s"

    # Members supplied by the concrete subclasses' ``__init__`` (connection,
    # batching and retention state) and their dialect-specific write/flush
    # hooks. Declared for type-checking only; nothing here exists at runtime.
    if TYPE_CHECKING:
        _conn: Any
        _conn_down_until: float
        _pending_ops: List[Tuple[str, Tuple[Any, ...]]]
        _batch_writes: bool
        _lock: Any
        _last_flush: float
        _batch_max_size: int
        _batch_time_sec: float
        _server_id: str
        _query_log_retention_days: Optional[float]
        _query_log_retention_max_records: Optional[int]
        _query_log_retention_max_bytes: Optional[int]

        def _flush_locked(self) -> None: ...
        def _reconnect(self) -> bool: ...
        def _execute(
            self,
            sql: str,
            params: Tuple[Any, ...],
            *,
            mark_query_log_retention: bool = False,
        ) -> None: ...
        def _increment_count(self, scope: str, key: str, delta: int = 1) -> None: ...

    # --- dialect hooks -------------------------------------------------

    def _is_connection_lost(self, exc: BaseException) -> bool:
        """Brief: True when ``exc`` means the DB connection is gone.

        Inputs:
          - exc: Exception raised by the DB driver.

        Outputs:
          - bool: True when the connection should be re-established.
        """

        raise NotImplementedError("_is_connection_lost() must be implemented by a subclass")

    def _prune_doomed_ids_sql(self, limit: int) -> str:
        """Brief: SQL deleting the oldest ``limit`` query_log rows.

        Inputs:
          - limit: Number of oldest rows to delete.

        Outputs:
          - str: DELETE statement with exactly one parameter marker.
        """

        raise NotImplementedError("_prune_doomed_ids_sql() must be implemented by a subclass")

    def _post_prune_maintenance(self, *, now_ts: float) -> None:
        """Brief: Run optional post-prune table maintenance (OPTIMIZE/VACUUM).

        Inputs:
          - now_ts: Current Unix timestamp used for interval gating.

        Outputs:
          - None.
        """

        raise NotImplementedError("_post_prune_maintenance() must be implemented by a subclass")

    # --- connection plumbing -------------------------------------------

    def _rollback_quiet(self) -> None:
        """Brief: Best-effort rollback to clear aborted or leftover transactions.

        Inputs:
            None.

        Outputs:
            None; connection is rolled back when the driver supports it.
        """

        conn = getattr(self, "_conn", None)
        if conn is None:
            return
        try:
            conn.rollback()
        except Exception:  # pragma: no cover - defensive
            pass

    def _remove_ops_locked(self, ops: List[Tuple[str, Tuple[Any, ...]]]) -> None:
        """Brief: Remove committed ops from the pending queue.

        Inputs:
            ops: The ops that were committed successfully.

        Outputs:
            None. Caller must hold ``self._lock``.
        """

        for op in ops:
            try:
                self._pending_ops.remove(op)
            except ValueError:  # pragma: no cover - defensive
                pass

    def _flush_pending_writes(self) -> None:
        """Flush pending batched operations, if batching is enabled.

        Inputs:
            None.

        Outputs:
            None.
        """

        if not self._batch_writes:
            return
        with self._lock:
            self._flush_locked()

    def _flush_pending_writes_if_needed(self) -> None:
        """Flush batched SQL writes so subsequent reads are consistent.

        Inputs:
            None.

        Outputs:
            None.
        """

        self._flush_pending_writes()

    def _maybe_flush_locked(self) -> None:
        """Flush queued SQL operations when batch thresholds are reached.

        Inputs:
            None. Caller must hold ``self._lock``.

        Outputs:
            None.
        """

        if not self._batch_writes:
            return
        ops_len = len(self._pending_ops)
        if ops_len == 0:
            return

        # Circuit breaker: while the connection is known down and still in
        # cooldown, skip the flush entirely so queued writes do not each pay a
        # reconnect attempt (and a large pending-list copy) during an outage.
        if self._conn is None and time.time() < self._conn_down_until:
            return

        now = time.time()
        age = now - self._last_flush
        if ops_len >= self._batch_max_size or age >= self._batch_time_sec:
            self._flush_locked()

    def validate_connection(self) -> bool:
        """Brief: Return True when the configured backend is reachable.

        Inputs:
          - None.

        Outputs:
          - bool: Result of the driver-level connectivity probe.
        """

        return self.health_check()

    def health_check(self) -> bool:
        """Return True when the underlying SQL store is usable.

        Inputs:
            None.

        Outputs:
            bool: True when a trivial connectivity probe succeeds, else False.

        Notes:
            On a connection-lost probe failure the connection is re-established
            once and re-probed, so a brief outage does not wedge the health
            endpoint or the startup validation path.
        """

        try:
            conn = self._conn
            if conn is None and not self._reconnect():
                return False
            cur = conn.cursor()
            cur.execute("SELECT 1")
            cur.fetchone()
            return True
        except Exception as exc:
            if self._is_connection_lost(exc) and self._reconnect():
                try:
                    cur = self._conn.cursor()
                    cur.execute("SELECT 1")
                    cur.fetchone()
                    return True
                except Exception:  # pragma: no cover - defensive
                    return False
            return False

    def close(self) -> None:
        """Close the underlying connection.

        Inputs:
            None.

        Outputs:
            None; connection is closed if open.
        """

        try:
            self._flush_pending_writes()
            conn = getattr(self, "_conn", None)
            if conn is not None:
                conn.close()
        except Exception:  # pragma: no cover - defensive
            logger.exception("Error while closing %s connection", type(self).__name__)

    # --- counts / query-log existence probes ---------------------------

    @_reconnects_on_loss
    def has_counts(self) -> bool:
        """Return True if the counts table contains at least one row.

        Inputs:
            None.

        Outputs:
            bool indicating whether counts has rows.
        """

        self._flush_pending_writes()
        cur = self._conn.cursor()
        cur.execute("SELECT 1 FROM counts LIMIT 1")
        return cur.fetchone() is not None

    @_reconnects_on_loss
    def has_query_log(self) -> bool:
        """Return True if the query_log table contains at least one row.

        Inputs:
            None.

        Outputs:
            bool indicating whether query_log has rows.
        """

        self._flush_pending_writes()
        cur = self._conn.cursor()
        cur.execute("SELECT 1 FROM query_log LIMIT 1")
        return cur.fetchone() is not None

    def supports_query_log_clear(self) -> bool:
        """Brief: Return True because the SQL backends support filtered clears.

        Inputs:
            None.

        Outputs:
            bool: True.
        """

        return True

    # --- write dispatch (sync vs async worker) --------------------------

    def increment_count(self, scope: str, key: str, delta: int = 1) -> None:
        """Dispatch aggregate counter increments synchronously or via worker.

        Inputs:
            scope: Logical scope (e.g. "totals").
            key: Counter key within the scope.
            delta: Increment value (may be negative).

        Outputs:
            None; increments immediately when async_logging is False, otherwise
            enqueues the operation on the BaseStatsStore worker queue.
        """

        if getattr(self, "_async_logging", False):
            super().increment_count(scope, key, delta)
        else:
            self._increment_count(scope, key, delta)

    def insert_query_log(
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
        """Dispatch a DNS query entry synchronously or via async worker.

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
            latency_ms: Optional end-to-end latency in milliseconds.
            client_host: Optional hostname hint for client_ip (accepted for
            signature parity; not persisted by this backend).
            listener_id: Optional listener bind address ("host:port").
            protocol: Optional listener/transport name ("udp"/"tcp"/"dot"/"doh").


        Outputs:
            None; appends immediately when async_logging is False, otherwise
            enqueues the operation on the BaseStatsStore worker queue.
        """

        if getattr(self, "_async_logging", False):
            super().insert_query_log(
                ts,
                client_ip,
                name,
                qtype,
                upstream_id,
                rcode,
                status,
                error,
                first,
                result_json,
                latency_ms,
                client_host,
                listener_id,
                protocol,
            )
        else:
            self._insert_query_log(
                ts,
                client_ip,
                name,
                qtype,
                upstream_id,
                rcode,
                status,
                error,
                first,
                result_json,
                latency_ms,
                client_host,
                listener_id,
                protocol,
            )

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
        """Append a DNS query entry to the query_log table.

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
            latency_ms: Optional end-to-end latency in milliseconds (NULL when
                the caller has no timing).
            client_host: Optional hostname hint for client_ip (accepted for
            signature parity; not persisted by this backend).
            listener_id: Optional listener bind address ("host:port"; NULL when
                the listener identity is unknown).
            protocol: Optional listener/transport name ("udp"/"tcp"/"dot"/"doh";
                NULL when the transport is unknown).


        Outputs:
            None.
        """

        ph = self._placeholder
        sql = (
            "INSERT INTO query_log (ts, client_ip, name, qtype, upstream_id, rcode, "  # noqa: S608 - placeholder token validated in __init__
            "status, error, first, result_json, latency_ms, server_id, listener_id, protocol) "
            f"VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph})"  # noqa: S608 - placeholder token validated in __init__
        )
        self._execute(
            sql,
            (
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
                self._server_id,
                listener_id if listener_id else None,
                protocol if protocol else None,
            ),
            mark_query_log_retention=True,
        )

    # --- rebuild + retention -------------------------------------------

    def _iter_query_log_for_rebuild(self) -> List[Dict[str, Any]]:
        """Return query-log rows consumed by shared BaseStatsStore rebuild logic.

        Inputs:
            None.

        Outputs:
            List of row mappings with count-rebuild fields.
        """

        return iter_query_log_for_rebuild(self._conn)

    def _clear_counts_for_rebuild(self) -> None:
        """Clear counts table before shared rebuild flow runs.

        Inputs:
            None.

        Outputs:
            None.
        """

        cur = self._conn.cursor()
        cur.execute("DELETE FROM counts")
        self._conn.commit()

    def _prune_query_log_to_max_records(self, max_records: int) -> bool:
        """Brief: Remove oldest rows beyond a max-record retention boundary.

        Inputs:
            max_records: Maximum rows to retain in query_log.

        Outputs:
            bool: True when one or more rows were deleted.
        """

        if max_records <= 0:  # pragma: nocover - invalid cap already normalized out
            return False

        ph = self._placeholder
        cur_cutoff = self._conn.cursor()
        cutoff_sql = f"SELECT ts, id FROM query_log ORDER BY ts DESC, id DESC LIMIT 1 OFFSET {ph}"  # noqa: S608 - placeholder token validated in __init__
        cur_cutoff.execute(
            cutoff_sql,
            (int(max_records),),
        )
        cutoff_row = cur_cutoff.fetchone()
        if cutoff_row is None:
            return False

        cutoff_ts = float(cutoff_row[0])
        cutoff_id = int(cutoff_row[1])
        cur = self._conn.cursor()
        delete_sql = f"DELETE FROM query_log WHERE ts < {ph} OR (ts = {ph} AND id <= {ph})"  # noqa: S608 - placeholder token validated in __init__
        cur.execute(
            delete_sql,
            (cutoff_ts, cutoff_ts, cutoff_id),
        )
        return bool(getattr(cur, "rowcount", 0))

    def _prune_query_log_to_max_bytes(self, max_bytes: int) -> bool:
        """Brief: Remove oldest rows until estimated query_log bytes fit a cap.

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
            cur = self._conn.cursor()
            cur.execute(
                """
                SELECT
                    COALESCE(
                        SUM(
                            OCTET_LENGTH(client_ip)
                            + OCTET_LENGTH(name)
                            + OCTET_LENGTH(qtype)
                            + OCTET_LENGTH(COALESCE(upstream_id, ''))
                            + OCTET_LENGTH(COALESCE(rcode, ''))
                            + OCTET_LENGTH(COALESCE(status, ''))
                            + OCTET_LENGTH(COALESCE(error, ''))
                            + OCTET_LENGTH(COALESCE(first, ''))
                            + OCTET_LENGTH(result_json)
                            + 64
                        ),
                        0
                    ),
                    COUNT(1)
                FROM query_log
                """
            )
            row = cur.fetchone()
            total_bytes = int(row[0] or 0) if row else 0
            total_rows = int(row[1] or 0) if row else 0
            if total_bytes <= max_bytes or total_rows <= 0:
                break

            over = max(1, total_bytes - int(max_bytes))
            ratio = float(over) / float(max(total_bytes, 1))
            rows_to_delete = max(1, min(total_rows, int(math.ceil(ratio * total_rows))))

            cur_del = self._conn.cursor()
            cur_del.execute(
                self._prune_doomed_ids_sql(int(rows_to_delete)),
                (int(rows_to_delete),),
            )
            if not bool(getattr(cur_del, "rowcount", 0)):
                break
            changed = True

        return changed

    def _apply_query_log_retention(self) -> None:
        """Brief: Enforce configured query-log retention limits.

        Inputs:
            None.

        Outputs:
            None; applies any configured retention limits by age, max-records,
            and/or estimated total bytes, then optionally runs post-prune
            maintenance (optimize/vacuum) when pruning changed table contents.
        """

        cutoff_ts = BaseStatsStore._retention_cutoff_ts(
            self._query_log_retention_days,
            now_ts=time.time(),
        )
        max_records = self._query_log_retention_max_records
        max_bytes = self._query_log_retention_max_bytes
        now_ts = time.time()
        if cutoff_ts is None and max_records is None and max_bytes is None:
            return
        if not self._should_run_query_log_retention_prune(now_ts=now_ts):
            return

        ph = self._placeholder
        cur = self._conn.cursor()

        try:
            changed = False
            if cutoff_ts is not None:
                cur.execute(
                    f"DELETE FROM query_log WHERE ts < {ph}",  # noqa: S608 - placeholder token validated in __init__
                    (float(cutoff_ts),),
                )
                changed = changed or bool(getattr(cur, "rowcount", 0))

            if max_records is not None:
                changed = self._prune_query_log_to_max_records(int(max_records)) or changed

            if max_bytes is not None:
                changed = self._prune_query_log_to_max_bytes(int(max_bytes)) or changed

            self._conn.commit()
            if changed:
                self._post_prune_maintenance(now_ts=now_ts)
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("%s retention prune failed: %s", type(self).__name__, exc, exc_info=True)
