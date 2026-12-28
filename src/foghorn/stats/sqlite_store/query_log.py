from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from foghorn.plugins.querylog.base import BaseStatsStore
from foghorn.plugins.sql_safety import (
    build_query_log_aggregate_where,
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
from foghorn.utils import dns_names

logger = logging.getLogger("foghorn.stats")


class _QueryLogUtils:
    if TYPE_CHECKING:
        # Provided by _StatsSQLiteStoreCore through multiple inheritance:
        # the SQLite connection and the batching lock/flush helpers.
        _conn: Any
        _lock: Any
        _batch_writes: bool

        def _flush_locked(self) -> None: ...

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
    ) -> Dict[str, Any]:
        """Select query_log rows with basic filtering and pagination.

        Brief:
            Returns rows from the SQLite-backed query_log table, filtered by
            client_ip, qtype, qname, and rcode, and paginated by (page, page_size).

        Inputs:
            client_ip: Optional client IP filter (exact match).
            qtype: Optional qtype filter (case-insensitive; stored values are typically uppercase).
            qname: Optional qname filter (case-insensitive; compared against normalized stored name).
            rcode: Optional rcode filter (case-insensitive; stored values are typically uppercase).
            status: Optional status filter (case-insensitive exact match).
            source: Optional result.source filter (case-insensitive match against result_json).
            ede_code: Optional EDE info-code filter. Matches result_json.ede_code.
            listener_id: Optional listener bind address ("host:port") filter.
                Accepted for signature parity with the plugin querylog
                backends; this compatibility shim does not persist the field,
                so the filter is ignored.
            protocol: Optional transport name ("udp"/"tcp"/"dot"/"doh") filter.
                Accepted for signature parity; not persisted, so ignored.
            upstream: Optional upstream identifier filter, matched
                case-insensitively against the stored upstream_id.
            min_latency_ms: Optional inclusive lower bound for per-query latency
                (milliseconds). Rows without recorded latency (NULL) never match
                when a latency bound is set.
            max_latency_ms: Optional inclusive upper bound for per-query latency
                (milliseconds); same NULL semantics as min_latency_ms.
            start_ts: Optional inclusive start timestamp (Unix seconds).
            end_ts: Optional exclusive end timestamp (Unix seconds).
            page: 1-based page number (defaults to 1).
            page_size: Max rows per page (defaults to 100).

        Outputs:
            Dict with keys:
              - total: total matching row count
              - page: current page (1-based)
              - page_size: page size
              - total_pages: total pages
              - items: list[dict] of query_log rows; each row carries
                "latency_ms" (float or None when the server recorded no timing)

        Notes:
            - Results are ordered newest-first by (ts DESC, id DESC).
            - result_json is decoded into a dict under the 'result' key.
        """

        # listener_id / protocol are intentionally unused: this compatibility
        # shim does not persist them (see insert_query_log); accept and drop.
        _ = listener_id, protocol

        # Defensive normalization
        try:
            page_i = int(page)
        except (TypeError, ValueError):
            page_i = 1
        if page_i < 1:
            page_i = 1

        try:
            page_size_i = int(page_size)
        except (TypeError, ValueError):
            page_size_i = 100
        if page_size_i < 1:
            page_size_i = 1
        # Hard upper bound to avoid unbounded memory/latency from one request.
        if page_size_i > 1000:
            page_size_i = 1000

        client_ip_s = str(client_ip).strip() if client_ip is not None else None
        if client_ip_s == "":
            client_ip_s = None
        qtype_s = str(qtype).strip().upper() if qtype is not None else None
        if qtype_s == "":
            qtype_s = None
        rcode_s = str(rcode).strip().upper() if rcode is not None else None
        if rcode_s == "":
            rcode_s = None
        status_s = str(status).strip().lower() if status is not None else None
        if status_s == "":
            status_s = None
        source_s = str(source).strip().lower() if source is not None else None
        if source_s == "":
            source_s = None
        upstream_s = str(upstream).strip() if upstream is not None else None
        if upstream_s == "":
            upstream_s = None
        ede_code_s = str(ede_code).strip() if ede_code is not None else None
        # Shared with the querylog backends (audit #29): one implementation.
        min_latency_f = BaseStatsStore._normalize_latency_bound(min_latency_ms)
        max_latency_f = BaseStatsStore._normalize_latency_bound(max_latency_ms)
        qname_s = BaseStatsStore._normalize_qname_filter(
            qname, qname_normalizer=dns_names.normalize_name
        )

        ede_code_i = None
        ede_code_invalid = False
        has_ede_code_filter = bool(ede_code_s)
        if has_ede_code_filter:
            try:
                ede_code_i = int(ede_code_s)  # type: ignore[arg-type]
            except Exception:
                ede_code_invalid = True
            else:
                if ede_code_i < 0:
                    ede_code_invalid = True

        where_sql, params = build_query_log_select_where(
            placeholder="?",
            # Escaped subdomain match (audit #17/#32): %/_ in the name are
            # literal; see QnameMode in sql_safety for the per-backend modes.
            qname_mode="subdomain_escaped",
            client_ip=client_ip_s,
            qtype=qtype_s,
            qname=qname_s,
            rcode=rcode_s,
            status=status_s,
            source=source_s,
            ede_code=ede_code_i,
            ede_code_invalid=ede_code_invalid,
            has_ede_code_filter=has_ede_code_filter,
            upstream=upstream_s,
            min_latency_ms=min_latency_f,
            max_latency_ms=max_latency_f,
            start_ts=float(start_ts) if isinstance(start_ts, (int, float)) else None,
            end_ts=float(end_ts) if isinstance(end_ts, (int, float)) else None,
        )

        # Reads should include any queued batched ops.
        if self._batch_writes:
            with self._lock:
                self._flush_locked()

        total = 0
        try:
            cur = self._conn.execute(
                sql_with_where("SELECT COUNT(1) FROM query_log", where_sql),
                tuple(params),
            )
            row = cur.fetchone()
            total = int(row[0]) if row else 0
        except Exception as exc:  # pragma: no cover
            logger.error("StatsSQLiteStore select_query_log count error: %s", exc, exc_info=True)
            total = 0

        offset = (page_i - 1) * page_size_i
        items: List[Dict[str, Any]] = []
        try:
            sql = sql_concat(
                "SELECT id, ts, client_ip, name, qtype, upstream_id, rcode, status, "
                "error, first, result_json, latency_ms "
                "FROM query_log",
                where_sql,
                " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
            )
            cur2 = self._conn.execute(sql, tuple(params + [page_size_i, offset]))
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
            ) in cur2:
                try:
                    result_obj = json.loads(result_json or "{}")
                    if not isinstance(result_obj, dict):
                        result_obj = {"value": result_obj}
                except Exception:
                    result_obj = {}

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
                        "latency_ms": (
                            float(latency_ms_row) if latency_ms_row is not None else None
                        ),
                        "result": result_obj,
                    }
                )
        except Exception as exc:  # pragma: no cover
            logger.error("StatsSQLiteStore select_query_log rows error: %s", exc, exc_info=True)

        total_pages = 0
        if page_size_i > 0:
            total_pages = (total + page_size_i - 1) // page_size_i

        return {
            "total": total,
            "page": page_i,
            "page_size": page_size_i,
            "total_pages": total_pages,
            "items": items,
        }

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
    ) -> Dict[str, Any]:
        """Aggregate query_log counts into fixed time buckets.

        Brief:
            Produces counts over the query_log table grouped by a fixed interval
            (bucket width) between start_ts and end_ts.

        Inputs:
            start_ts: Inclusive start timestamp (Unix seconds).
            end_ts: Exclusive end timestamp (Unix seconds).
            interval_seconds: Bucket size in seconds (must be > 0).
            client_ip: Optional client IP filter (exact match).
            qtype: Optional qtype filter (case-insensitive).
            qname: Optional qname filter (case-insensitive).
            rcode: Optional rcode filter (case-insensitive).
            listener_id: Optional listener bind address ("host:port") filter.
                Accepted for signature parity with the plugin querylog
                backends; this compatibility shim does not persist the field,
                so the filter is ignored.
            protocol: Optional transport name ("udp"/"tcp"/"dot"/"doh") filter.
                Accepted for signature parity; not persisted, so ignored.
            group_by: Optional grouping dimension; one of
                {'client_ip', 'qtype', 'qname', 'rcode'}. When provided, results
                are returned as sparse rows keyed by (bucket_start_ts, group).

        Outputs:
            Dict with keys:
              - start_ts: float
              - end_ts: float
              - interval_seconds: int
              - items: list of bucket results; dense items carry avg/max
                latency plus nearest-rank p50/p90/p99 percentiles
                (p50_ms/p90_ms/p99_ms), None for buckets without samples.

        Notes:
            - When group_by is None, this returns a dense list that includes zero
              counts for buckets with no matching rows.
            - When group_by is set, this returns sparse rows (no zero-fill).
        """

        # listener_id / protocol are intentionally unused: this compatibility
        # shim does not persist them (see insert_query_log); accept and drop.
        _ = listener_id, protocol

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
            return {
                "start_ts": start_f,
                "end_ts": end_f,
                "interval_seconds": interval_i,
                "items": [],
            }

        client_ip_s = str(client_ip).strip() if client_ip is not None else None
        qtype_s = str(qtype).strip().upper() if qtype is not None else None
        rcode_s = str(rcode).strip().upper() if rcode is not None else None
        qname_s = BaseStatsStore._normalize_qname_filter(
            qname, qname_normalizer=dns_names.normalize_name
        )

        where_sql, params = build_query_log_aggregate_where(
            placeholder="?",
            # Escaped subdomain match (audit #17/#32): %/_ in the name are
            # literal; matches the select path above and the SQLite backend.
            qname_mode="subdomain_escaped",
            start_ts=start_f,
            end_ts=end_f,
            client_ip=client_ip_s or None,
            qtype=qtype_s or None,
            qname=qname_s,
            rcode=rcode_s or None,
        )

        group_col, group_label = resolve_query_log_group_column(group_by)

        # Reads should include any queued batched ops.
        if self._batch_writes:
            with self._lock:
                self._flush_locked()

        rows: List[Tuple[int, Optional[str], int]] = []
        # Dense (single-series) rows carry per-bucket latency summaries:
        # (bucket, count, avg_latency_ms, max_latency_ms). Percentiles are
        # computed by a window-function query into pct_by_bucket.
        lat_rows: List[Tuple[int, int, Optional[float], Optional[float]]] = []
        pct_by_bucket: Dict[int, Tuple[Optional[float], Optional[float], Optional[float]]] = {}
        try:
            if group_col:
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
                )
                for bucket, group_value, c in cur:
                    try:
                        b_i = int(bucket)
                    except Exception:
                        continue
                    try:
                        c_i = int(c)
                    except Exception:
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
                cur = self._conn.execute(sql, tuple([start_f, interval_i] + params))
                for bucket, c, avg_ms, max_ms in cur:
                    try:
                        b_i = int(bucket)
                    except Exception:
                        continue
                    try:
                        c_i = int(c)
                    except Exception:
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

                # Per-bucket percentiles: SQLite has no percentile aggregate,
                # so rank each bucket's samples with window functions and take
                # the nearest-rank value (rank ceil(p * n)) server-side.
                # NULL-latency rows never participate.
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
                except Exception:  # pragma: no cover - defensive
                    pct_by_bucket = {}
        except Exception as exc:  # pragma: no cover
            logger.error(
                "StatsSQLiteStore aggregate_query_log_counts error: %s",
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
                logger.warning("StatsSQLiteStore aggregate_query_log_counts rejected: %s", exc)
                return {
                    "start_ts": start_f,
                    "end_ts": end_f,
                    "interval_seconds": interval_i,
                    "items": [],
                }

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
            return {
                "start_ts": start_f,
                "end_ts": end_f,
                "interval_seconds": interval_i,
                "items": items,
            }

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

        return {
            "start_ts": start_f,
            "end_ts": end_f,
            "interval_seconds": interval_i,
            "items": items2,
        }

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
            {t, blocks, queries}) and top_domains [{name, count}].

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
            if self._batch_writes:
                with self._lock:
                    self._flush_locked()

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
