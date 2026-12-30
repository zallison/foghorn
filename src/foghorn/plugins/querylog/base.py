"""Abstract base classes for persistent statistics and query-log backends.

This module defines:

- StatsStoreBackendConfig: Pydantic model describing a single backend
  configuration entry (backend identifier plus backend-specific config).
- BaseStatsStore: Abstract interface mirroring the public API of
  StatsSQLiteStore for use by multiple storage backends (SQLite, MariaDB/MySQL,
  MongoDB, Redis, etc.).

Concrete backends must subclass BaseStatsStore and implement all
methods. The semantics of methods are defined to match the existing
StatsSQLiteStore behavior so callers (StatsCollector, webserver, helper
scripts) can remain backend-agnostic.
"""

from __future__ import annotations

import json
import logging
import math
import queue
import socket
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field


class _QueryLogResultMapping(BaseModel):
    """Mapping-protocol compatibility for the query-log result models.

    Backends used to return plain dicts and existing consumers read them with
    mapping access (``get``/``[]``/``in``), so the result models keep that
    surface: the declared fields are exposed through ``get``, ``__getitem__``,
    ``keys`` and ``__contains__``. Iteration and ``dict()`` follow pydantic
    (field/value pairs). There is no ``items()`` method because the ``items``
    field shadows any same-named method, and no caller invokes one.
    """

    def get(self, key: str, default: Any = None) -> Any:
        if key in type(self).model_fields:
            return getattr(self, key)
        return default

    def __getitem__(self, key: str) -> Any:
        if key in type(self).model_fields:
            return getattr(self, key)
        raise KeyError(key)

    def keys(self) -> List[str]:
        return list(type(self).model_fields)

    def __contains__(self, key: object) -> bool:
        return key in type(self).model_fields


class QueryLogSelectResult(_QueryLogResultMapping):
    """Result of a query-log selection with filtering and pagination."""

    total: int
    page: int
    page_size: int
    total_pages: int
    items: List[Dict[str, Any]]


class QueryLogAggregateResult(_QueryLogResultMapping):
    """Result of a query-log aggregation into time buckets."""

    start_ts: float
    end_ts: float
    interval_seconds: int
    items: List[Dict[str, Any]]


class StatsStoreBackendConfig(BaseModel):
    """Brief: Typed configuration model for a single statistics/query-log backend.

    Inputs (constructor fields):
      - name: Optional logical instance name used to distinguish multiple
        backends of the same type (for example, "primary", "analytics"). When
        omitted, this field remains None (any default selection behavior is
        handled by higher-level loader logic).
      - backend: String identifier for the backend implementation. This may be
        a short alias (for example, "sqlite", "mysql", "redis", "mongo") or a
        fully-qualified dotted import path to a concrete backend class.
      - config: Free-form mapping of backend-specific configuration options.
        Concrete backends are responsible for validating and using these
        values (for example, db_path or batch_writes for SQLite).

    Outputs:
      - StatsStoreBackendConfig instance with normalized types.
    """

    name: Optional[str] = Field(
        default=None,
        description=(
            "Logical instance name used for selection when multiple backends "
            "of the same type are configured."
        ),
    )
    backend: str = Field(..., description="Backend alias or dotted import path")
    config: Dict[str, Any] = Field(
        default_factory=dict,
        description="Backend-specific configuration options",
    )

    model_config = ConfigDict(extra="allow")


class BaseStatsStore:
    """Brief: Base class for persistent statistics and query-log backends.

    Implementations are responsible for:
      - Maintaining aggregate counters in a logical "counts" store.
      - Providing an append-only query log with filter and aggregation helpers.
      - Exposing lightweight health checks and lifecycle management.

    Inputs (constructor):
      - **config: Arbitrary configuration mapping specific to the backend.
        Callers typically construct a concrete backend from a
        StatsStoreBackendConfig instance, but this base class does not impose
        a fixed schema.

    Outputs:
      - Initialized backend instance when implemented by a subclass.

    Notes:
      - All public methods intentionally mirror the StatsSQLiteStore API in
        src/foghorn/stats.py so that existing callers remain compatible when
        the concrete backend is swapped.
      - The base class provides a lightweight background worker thread and
        in-memory queue for high-volume write paths (increment_count and
        insert_query_log). Subclasses should implement the private
        ``_increment_count`` and ``_insert_query_log`` helpers; callers keep
        using the public methods and need not be aware of the queue.
    """

    def __init__(self, **config: object) -> None:  # pragma: no cover - interface only
        """Brief: Initialize the backend with a generic configuration mapping.

        Inputs:
          - **config: Backend-specific configuration options.

        Outputs:
          - None in the base class; subclasses should perform any setup
            required to become usable.
        """

        raise NotImplementedError("BaseStatsStore.__init__ must be implemented")

    # ------------------------------------------------------------------
    # Internal async worker for write-heavy operations
    # ------------------------------------------------------------------
    def _ensure_worker(self) -> None:
        """Brief: Start the background worker thread on first use.

        Inputs:
          - None.

        Outputs:
          - None; ensures ``self._op_queue`` and the worker thread exist.

        Notes:
          - The queue is intentionally bounded by ``max_logging_queue`` to avoid
            unbounded memory growth under sustained write pressure.
          - When ``max_logging_queue`` is <= 0, the queue is treated as
            unbounded (stdlib queue maxsize=0 semantics).
        """

        if getattr(self, "_op_queue", None) is not None:
            return

        # Default queue capacity when backends do not override it.
        max_q = 1024 * 64  # 64k
        try:
            max_q_obj = getattr(self, "_max_logging_queue", None)
            if max_q_obj is None:
                max_q_obj = getattr(self, "max_logging_queue", None)
            if max_q_obj is not None:
                max_q = int(max_q_obj)
        except Exception:
            max_q = 1024 * 64

        # maxsize=0 in queue.Queue means unbounded.
        maxsize = max(0, int(max_q))

        q: "queue.Queue[tuple[str, tuple[Any, ...], dict[str, Any]]]" = queue.Queue(maxsize=maxsize)
        self._op_queue = q
        # When True, enqueue paths drop rather than blocking or writing after close.
        self._op_queue_closed: bool = False

        # Queue pressure warnings and drop counters are best-effort and must not
        # affect backend correctness.
        self._op_queue_warn_last_ts: dict[int, float] = {}
        self._op_queue_warn_last_bucket: int | None = None
        self._op_queue_drops_total: int = 0
        self._op_queue_drops_by_op: dict[str, int] = {}
        self._op_queue_drops_by_reason: dict[str, int] = {}

        worker = threading.Thread(
            target=self._worker_loop,
            name=f"{self.__class__.__name__}Worker",
            daemon=True,
        )
        self._op_worker = worker
        worker.start()

    def _worker_loop(self) -> None:
        """Brief: Background loop that consumes and executes queued operations.

        Inputs:
          - None; runs until a sentinel (empty op_name) is received or an
            unrecoverable queue error occurs.

        Outputs:
          - None; logs and continues on per-operation failures.
        """

        log = logging.getLogger(__name__)
        q = getattr(self, "_op_queue", None)
        if q is None:
            return

        while True:
            try:
                op_name, args, kwargs = q.get()
            except Exception:
                # Unexpected queue error; bail out to avoid a tight error loop.
                break

            try:
                if not op_name:
                    # Sentinel received: stop the worker.
                    break

                handler = getattr(self, f"_{op_name}", None)
                if callable(handler):
                    handler(*args, **kwargs)
                else:
                    log.debug("BaseStatsStore: unknown op_name %r discarded", op_name)
            except Exception:
                # Ensure one failing backend or handler does not kill logging.
                log.exception("BaseStatsStore worker failed while handling %r", op_name)
            finally:
                try:
                    q.task_done()
                except Exception:
                    # Defensive: task_done must not raise.
                    pass

    def _queue_pressure_bucket(self, *, size: int, capacity: int) -> tuple[int, float, float]:
        """Brief: Classify queue pressure into a bucket with a reminder interval.

        Inputs:
          - size: Current queue length.
          - capacity: Queue capacity (maxsize), must be > 0.

        Outputs:
          - (bucket_pct, pct_full, reminder_seconds)

        Buckets:
          - <25  -> bucket 0, remind 60m
          - 25%  -> bucket 25, remind 30m
          - 50%  -> bucket 50, remind 15m
          - 75%  -> bucket 75, remind 10m
          - 90%  -> bucket 90, remind 4m
          - 100% -> bucket 100, remind 60s
        """

        cap = max(1, int(capacity))
        sz = max(0, int(size))
        pct = (float(sz) / float(cap)) * 100.0

        if pct >= 100.0:
            return 100, pct, 60.0
        if pct >= 90.0:
            return 90, pct, 240.0
        if pct >= 75.0:
            return 75, pct, 600.0
        if pct >= 50.0:
            return 50, pct, 900.0
        if pct >= 25.0:
            return 25, pct, 1800.0
        return 0, pct, 3600.0

    def _maybe_warn_queue_pressure(self) -> None:
        """Brief: Emit tiered queue-pressure warnings with rate limiting.

        Inputs:
          - None.

        Outputs:
          - None; logs best-effort.

        Notes:
          - This is called on the enqueue hot path and must remain lightweight.
          - Warnings are rate-limited by bucket and also emitted immediately when
            transitioning between buckets.
          - Nothing is emitted below 10% full; the message logs at debug under
            25% and at warning from 25% up.
        """

        q = getattr(self, "_op_queue", None)
        if q is None:
            return

        try:
            cap = int(getattr(q, "maxsize", 0) or 0)
            if cap <= 0:
                return
            size = int(q.qsize())
        except Exception:
            return

        bucket, pct_full, remind_s = self._queue_pressure_bucket(size=size, capacity=cap)
        # Keep low-volume noise out of logs; only emit pressure logs once the
        # queue is over 10% full.
        if pct_full <= 10.0:
            return
        now = time.time()

        try:
            last_bucket = getattr(self, "_op_queue_warn_last_bucket", None)
        except Exception:
            last_bucket = None

        # Emit immediately on bucket changes.
        bucket_changed = last_bucket != bucket

        last_ts = 0.0
        try:
            last_ts = float((getattr(self, "_op_queue_warn_last_ts", {}) or {}).get(bucket, 0.0))
        except Exception:
            last_ts = 0.0

        due = (now - last_ts) >= float(remind_s)
        if not bucket_changed and not due:
            return

        try:
            getattr(self, "_op_queue_warn_last_ts", {})[bucket] = now
            self._op_queue_warn_last_bucket = bucket
        except Exception:
            pass

        try:
            drops = int(getattr(self, "_op_queue_drops_total", 0) or 0)
        except Exception:
            drops = 0
        full_drops = 0
        low_priority_drops = 0
        try:
            by_reason = getattr(self, "_op_queue_drops_by_reason", {}) or {}
            if isinstance(by_reason, dict):
                full_drops = int(by_reason.get("full", 0) or 0)
                low_priority_drops = int(by_reason.get("low_priority", 0) or 0)
        except Exception:
            full_drops = 0
            low_priority_drops = 0

        msg = (
            "Querylog async queue pressure: %d/%d (%.1f%%), bucket=%d%%, "
            "drops=%d (full=%d, low_priority=%d)"
        ) % (
            size,
            cap,
            pct_full,
            bucket,
            drops,
            full_drops,
            low_priority_drops,
        )

        log = logging.getLogger(__name__)
        if bucket >= 25:
            log.warning(msg)
        else:
            log.debug(msg)

    def _record_queue_drop(self, op_name: str, reason: str = "full") -> None:
        """Brief: Increment best-effort counters for a dropped queue operation.

        Inputs:
          - op_name: Operation name (e.g. 'insert_query_log').
          - reason: Drop-reason key (for example, 'full' or 'low_priority').

        Outputs:
          - None.
        """

        try:
            self._op_queue_drops_total = int(getattr(self, "_op_queue_drops_total", 0) or 0) + 1
        except Exception:
            return

        try:
            by_op = getattr(self, "_op_queue_drops_by_op", None)
            if isinstance(by_op, dict):
                by_op[op_name] = int(by_op.get(op_name, 0) or 0) + 1
        except Exception:
            pass

        try:
            reason_key = str(reason or "unknown").strip().lower() or "unknown"
        except Exception:
            reason_key = "unknown"
        try:
            by_reason = getattr(self, "_op_queue_drops_by_reason", None)
            if by_reason is None:
                by_reason = {}
                self._op_queue_drops_by_reason = by_reason
            if isinstance(by_reason, dict):
                by_reason[reason_key] = int(by_reason.get(reason_key, 0) or 0) + 1
        except Exception:
            pass

    @staticmethod
    def _is_low_priority_query_log_row(*, rcode: object, status: object) -> bool:
        """Brief: Return True when a query-log row is low-priority under pressure.

        Inputs:
          - rcode: Query-log rcode value.
          - status: Query-log status value.

        Outputs:
          - bool: True for REFUSED responses or drop-style statuses.
        """

        try:
            rcode_s = str(rcode or "").strip().upper()
        except Exception:
            rcode_s = ""
        if rcode_s == "REFUSED":
            return True

        try:
            status_s = str(status or "").strip().lower()
        except Exception:
            status_s = ""
        return status_s in {"drop", "dropped"}

    def _should_shed_low_priority_query_log(
        self,
        *,
        rcode: object,
        status: object,
    ) -> bool:
        """Brief: Decide whether to shed a low-priority query-log row pre-enqueue.

        Inputs:
          - rcode: Query-log rcode value.
          - status: Query-log status value.

        Outputs:
          - bool: True when queue is bounded, >=25% full, and row is low-priority.
        """

        q = getattr(self, "_op_queue", None)
        if q is None:
            return False

        try:
            cap = int(getattr(q, "maxsize", 0) or 0)
            if cap <= 0:
                return False
            size = int(q.qsize())
        except Exception:
            return False

        pct_full = (float(size) / float(max(1, cap))) * 100.0
        if pct_full < 25.0:
            return False
        return self._is_low_priority_query_log_row(rcode=rcode, status=status)

    def record_suppressed_query_log_drop_candidate(
        self,
        *,
        rcode: object,
        status: object,
    ) -> bool:
        """Brief: Account for a suppressed low-priority query-log row under pressure.

        Inputs:
          - rcode: Candidate query-log rcode value.
          - status: Candidate query-log status value.

        Outputs:
          - bool: True when the row qualifies as low-priority and queue pressure
            indicates it would be shed (bounded queue at >=25% full).
        """

        try:
            should_count = self._should_shed_low_priority_query_log(
                rcode=rcode,
                status=status,
            )
        except Exception:
            should_count = False
        if not should_count:
            return False

        self._record_queue_drop("insert_query_log", reason="low_priority")
        try:
            q = getattr(self, "_op_queue", None)
            size = int(q.qsize()) if q is not None else 0
            cap = int(getattr(q, "maxsize", 0) or 0) if q is not None else 0
            logging.getLogger(__name__).debug(
                "Counted suppressed query-log row as low_priority drop "
                "(rcode=%s status=%s queue=%d/%d)",
                str(rcode),
                str(status),
                size,
                cap,
            )
        except Exception:
            pass
        self._maybe_warn_queue_pressure()
        return True

    def get_async_queue_metrics(self) -> Dict[str, object]:
        """Brief: Return best-effort metrics for the async worker queue.

        Inputs:
          - None.

        Outputs:
          - dict with keys:
              - capacity: int | None queue capacity (None when unbounded)
              - size: int current queue size (0 when uninitialized)
              - pct_full: float | None percent full (None when unbounded)
              - drops_total: int best-effort dropped op count
              - drops_by_op: dict[str,int] best-effort drops per op
              - drops_by_reason: dict[str,int] best-effort drops per reason
        """

        q = getattr(self, "_op_queue", None)
        cap: int | None = None
        size = 0
        pct_full: float | None = None

        if q is not None:
            try:
                maxsize = int(getattr(q, "maxsize", 0) or 0)
                if maxsize > 0:
                    cap = maxsize
                    size = int(q.qsize())
                    pct_full = (float(size) / float(maxsize)) * 100.0
                else:
                    # Unbounded queue.
                    cap = None
                    size = int(q.qsize())
                    pct_full = None
            except Exception:
                cap = None
                size = 0
                pct_full = None

        drops_total = int(getattr(self, "_op_queue_drops_total", 0) or 0)
        drops_by_op_raw = getattr(self, "_op_queue_drops_by_op", {}) or {}
        drops_by_op: dict[str, int] = {}
        if isinstance(drops_by_op_raw, dict):
            for k, v in drops_by_op_raw.items():
                if not k:
                    continue
                try:
                    drops_by_op[str(k)] = int(v)
                except Exception:
                    continue
        drops_by_reason_raw = getattr(self, "_op_queue_drops_by_reason", {}) or {}
        drops_by_reason: dict[str, int] = {}
        if isinstance(drops_by_reason_raw, dict):
            for k, v in drops_by_reason_raw.items():
                if not k:
                    continue
                try:
                    drops_by_reason[str(k)] = int(v)
                except Exception:
                    continue

        return {
            "capacity": cap,
            "size": int(size),
            "pct_full": pct_full,
            "drops_total": drops_total,
            "drops_by_op": drops_by_op,
            "drops_by_reason": drops_by_reason,
        }

    # ------------------------------------------------------------------
    # Health and lifecycle
    # ------------------------------------------------------------------
    def health_check(self) -> bool:  # pragma: no cover - interface only
        """Brief: Return True when the underlying backend is usable.

        Inputs:
          - None.

        Outputs:
          - bool: True when a trivial health probe succeeds, else False.
        """

        raise NotImplementedError("health_check() must be implemented by a subclass")

    def validate_connection(self) -> bool:  # pragma: no cover - interface only
        """Brief: Return True when the configured backend is reachable.

        Inputs:
          - None.

        Outputs:
          - bool: True when a driver-level connectivity probe succeeds, else False.

        Notes:
          - Called at startup as a pre-flight check before listeners start.
            Implementations must use the backend driver (for example a ping
            or SELECT 1) and return False instead of raising when the service
            is unreachable.
        """

        raise NotImplementedError("validate_connection() must be implemented by a subclass")

    def _drain_op_queue(self, *, timeout_seconds: float = 5.0) -> None:
        """Brief: Stop accepting ops, signal the worker, and wait up to timeout.

        Inputs:
          - timeout_seconds: Maximum seconds to wait for queue drain/join.

        Outputs:
          - None; never blocks forever. Sets ``_op_queue_closed`` so later
            inserts drop instead of racing a closed backend.
        """

        self._op_queue_closed = True
        q = getattr(self, "_op_queue", None)
        if q is None:
            return
        try:
            # Non-blocking sentinel; if the queue is full, skip — worker will
            # exit when the process ends, and closed flag drops new work.
            q.put_nowait(("", (), {}))  # type: ignore[arg-type]
        except Exception:
            try:
                q.put(("", (), {}), timeout=0.1)  # type: ignore[arg-type]
            except Exception:
                return

        deadline = time.time() + max(0.0, float(timeout_seconds))
        worker = getattr(self, "_op_worker", None)
        # Prefer joining the worker with a remaining timeout so we never hang
        # forever on q.join() when a backend write is stuck.
        if worker is not None and hasattr(worker, "join"):
            remaining = max(0.0, deadline - time.time())
            try:
                worker.join(timeout=remaining)
            except Exception:
                return
            return
        # Fallback: bounded q.join via remaining deadline (poll unfinished_tasks).
        while time.time() < deadline:
            try:
                unfinished = int(getattr(q, "unfinished_tasks", 0) or 0)
            except Exception:
                break
            if unfinished <= 0:
                break
            time.sleep(0.05)

    def close(self) -> None:  # pragma: no cover - interface only
        """Brief: Close the backend and release any associated resources.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        raise NotImplementedError("close() must be implemented by a subclass")

    # ------------------------------------------------------------------
    # Counter API: aggregate counts table
    # ------------------------------------------------------------------
    def increment_count(self, scope: str, key: str, delta: int = 1) -> None:
        """Brief: Enqueue an aggregate counter increment for async processing.

        Inputs:
          - scope: Logical scope name (for example, "totals", "domains").
          - key: Counter key within the scope.
          - delta: Increment value (may be negative for decrements).

        Outputs:
          - None; returns after queuing the operation. The worker thread will
            later call ``_increment_count`` on this instance. When the queue
            cannot be used, falls back to calling ``_increment_count``
            synchronously when available.
        """

        try:
            if bool(getattr(self, "_op_queue_closed", False)):
                self._record_queue_drop("increment_count", reason="closed")
                return
            self._ensure_worker()
            q = getattr(self, "_op_queue", None)
            if q is None:
                raise RuntimeError("op queue not initialized")

            try:
                q.put_nowait(("increment_count", (scope, key, delta), {}))
            except queue.Full:
                # Drop on full queue; this is explicitly allowed so query
                # processing is never delayed by logging backpressure.
                self._record_queue_drop("increment_count", reason="full")
                self._maybe_warn_queue_pressure()
                return

            self._maybe_warn_queue_pressure()
        except Exception:
            handler = getattr(self, "_increment_count", None)
            if callable(handler):
                handler(scope, key, delta)
            else:
                raise NotImplementedError("_increment_count() must be implemented by a subclass")

    def set_count(
        self, scope: str, key: str, value: int
    ) -> None:  # pragma: no cover - interface only
        """Brief: Set an aggregate counter to an exact value in the counts store.

        Inputs:
          - scope: Logical scope name.
          - key: Counter key within the scope.
          - value: New integer value to assign.

        Outputs:
          - None.
        """

        raise NotImplementedError("set_count() must be implemented by a subclass")

    def has_counts(self) -> bool:  # pragma: no cover - interface only
        """Brief: Return True if the counts store contains at least one row.

        Inputs:
          - None.

        Outputs:
          - bool: True when counts has rows, False otherwise.
        """

        raise NotImplementedError("has_counts() must be implemented by a subclass")

    def export_counts(
        self,
    ) -> Dict[str, Dict[str, int]]:  # pragma: no cover - interface only
        """Brief: Export all aggregate counters from the counts store.

        Inputs:
          - None.

        Outputs:
          - Dict[str, Dict[str, int]] mapping scope -> {key -> value}.
        """

        raise NotImplementedError("export_counts() must be implemented by a subclass")

    def _flush_pending_writes_if_needed(self) -> None:
        """Brief: Flush backend-local batched writes before read-consistent flows.

        Inputs:
          - None.

        Outputs:
          - None.

        Notes:
          - Default implementation is a no-op for backends without local write
            batching.
        """

        return

    def _clear_counts_for_rebuild(self) -> None:  # pragma: no cover - interface only
        """Brief: Clear aggregate counters before a full rebuild.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        raise NotImplementedError("_clear_counts_for_rebuild() must be implemented")

    def _iter_query_log_for_rebuild(
        self,
    ) -> Iterable[Dict[str, Any]]:  # pragma: no cover - interface only
        """Brief: Yield query-log rows used to recompute aggregate counters.

        Inputs:
          - None.

        Outputs:
          - Iterable[Dict[str, Any]] where each row may include:
              client_ip, name, qtype, upstream_id, rcode, status, result_json.
        """

        raise NotImplementedError("_iter_query_log_for_rebuild() must be implemented")

    def _rebuild_counts_from_rows(
        self,
        rows: Iterable[Dict[str, Any]],
        *,
        logger_obj: Optional[logging.Logger] = None,
    ) -> None:
        """Brief: Recompute aggregate counters from normalized query-log rows.

        Inputs:
          - rows: Iterable of query-log row mappings.
          - logger_obj: Optional logger used for warnings/errors.

        Outputs:
          - None.
        """

        from .common import is_subdomain, normalize_domain

        log = logger_obj or logging.getLogger(__name__)
        try:
            for row in rows:
                client_ip = row.get("client_ip")
                name = row.get("name")
                qtype = row.get("qtype")
                upstream_id = row.get("upstream_id")
                rcode = row.get("rcode")
                status = row.get("status")
                result_json = row.get("result_json")

                domain = normalize_domain(str(name or ""))
                parts = domain.split(".") if domain else []
                base = ".".join(parts[-2:]) if len(parts) >= 2 else domain

                self.increment_count("totals", "total_queries", 1)

                if status == "cache_hit":
                    self.increment_count("totals", "cache_hits", 1)
                elif status in ("deny_pre", "override_pre"):
                    self.increment_count("totals", "cache_" + str(status), 1)
                    self.increment_count("totals", "cache_null", 1)
                else:
                    self.increment_count("totals", "cache_misses", 1)

                if base:
                    if status == "cache_hit":
                        self.increment_count("cache_hit_domains", base, 1)
                    elif status not in ("deny_pre", "override_pre"):
                        self.increment_count("cache_miss_domains", base, 1)

                if domain and base and is_subdomain(domain):
                    if status == "cache_hit":
                        self.increment_count("cache_hit_subdomains", domain, 1)
                    elif status not in ("deny_pre", "override_pre"):
                        self.increment_count("cache_miss_subdomains", domain, 1)

                if qtype:
                    self.increment_count("qtypes", str(qtype), 1)

                if client_ip:
                    self.increment_count("clients", str(client_ip), 1)

                if domain:
                    if is_subdomain(domain):
                        self.increment_count("sub_domains", domain, 1)
                    if base:
                        self.increment_count("domains", base, 1)

                if domain and qtype:
                    qkey = f"{qtype}|{domain}"
                    self.increment_count("qtype_qnames", qkey, 1)

                if rcode:
                    self.increment_count("rcodes", str(rcode), 1)
                    if base:
                        rkey = f"{rcode}|{base}"
                        self.increment_count("rcode_domains", rkey, 1)
                    if domain and base and is_subdomain(domain):
                        sub_rkey = f"{rcode}|{domain}"
                        self.increment_count("rcode_subdomains", sub_rkey, 1)

                if upstream_id:
                    outcome = "success"
                    if rcode != "NOERROR" or (status and status not in ("ok", "cache_hit")):
                        outcome = str(status or "error")

                    rcode_key = str(rcode or "UNKNOWN")
                    key = f"{upstream_id}|{outcome}|{rcode_key}"
                    self.increment_count("upstreams", key, 1)

                    if qtype:
                        qt_key = f"{upstream_id}|{qtype}"
                        self.increment_count("upstream_qtypes", qt_key, 1)

                if result_json:
                    try:
                        payload = json.loads(str(result_json))
                        dnssec_status = payload.get("dnssec_status")
                    except Exception:
                        dnssec_status = None

                    if dnssec_status in {
                        "dnssec_secure",
                        "dnssec_zone_secure",
                        "dnssec_unsigned",
                        "dnssec_bogus",
                        "dnssec_indeterminate",
                    }:
                        self.increment_count("totals", str(dnssec_status), 1)
        except Exception as exc:
            log.error(
                "Error while rebuilding counts from query_log: %s",
                exc,
                exc_info=True,
            )

    def rebuild_counts_from_query_log(
        self,
        logger_obj: Optional[logging.Logger] = None,
    ) -> None:
        """Brief: Rebuild counts by aggregating over all rows in the query log.

        Inputs:
          - logger_obj: Optional logger to use for warnings/errors.

        Outputs:
          - None.

        Notes:
          - Implementations should clear existing counts before recomputing to
            ensure a consistent view derived solely from the current query log.
        """

        log = logger_obj or logging.getLogger(__name__)
        log.warning("Rebuilding statistics counts from query_log; this may take a while")

        self._flush_pending_writes_if_needed()
        self._clear_counts_for_rebuild()
        rows = self._iter_query_log_for_rebuild()
        self._rebuild_counts_from_rows(rows, logger_obj=log)
        self._flush_pending_writes_if_needed()

    def rebuild_counts_if_needed(
        self,
        force_rebuild: bool = False,
        logger_obj: Optional[logging.Logger] = None,
    ) -> None:
        """Brief: Conditionally rebuild counts based on backend state and flags.

        Inputs:
          - force_rebuild: When True, always rebuild counts when the query log
            has rows, even if counts is already populated.
          - logger_obj: Optional logger used for informational and warning
            messages.

        Outputs:
          - None.
        """

        log = logger_obj or logging.getLogger(__name__)
        has_counts = self.has_counts()
        has_log = self.has_query_log()

        if not has_log:
            if force_rebuild:
                log.warning(
                    "Force rebuild requested but query_log is empty; skipping rebuild",
                )
            return

        if has_counts and not force_rebuild:
            return

        if has_counts and force_rebuild:
            log.warning(
                "Force rebuild requested: discarding existing counts and rebuilding from query_log",
            )
        elif not has_counts:
            log.warning(
                "Counts store is empty but query_log has rows; rebuilding counts from query_log",
            )

        self.rebuild_counts_from_query_log(logger_obj=log)

    # ------------------------------------------------------------------
    # Query-log API: append-only DNS query log
    # ------------------------------------------------------------------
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
        """Brief: Enqueue a DNS query entry for async logging.

        Inputs:
          - ts: Unix timestamp (float seconds) with at least millisecond
            precision.
          - client_ip: Client IP address.
          - name: Normalized query name.
          - qtype: Query type string (for example, "A").
          - upstream_id: Optional upstream identifier (for example,
            "8.8.8.8:53").
          - rcode: Optional DNS response code ("NOERROR", "NXDOMAIN", etc.).
          - status: Optional high-level status ("ok", "timeout", "cache_hit", ...).
          - error: Optional error message summary.
          - first: Optional first answer record representation.
          - result_json: Structured result payload as JSON text.
          - latency_ms: Optional per-query end-to-end latency in milliseconds;
            None when the caller has no timing (backends may omit the field).
          - client_host: Optional hostname hint for client_ip (e.g. a
            PTR-derived name); None when no plugin inventory knows one.
          - listener_id: Optional listener bind address ("host:port") that
            received the query; None when the listener identity is unknown.
          - protocol: Optional listener/transport name ("udp", "tcp", "dot",
            "doh"); None when the transport is unknown.

        Outputs:
          - None; returns after queuing the operation. The worker thread will
            later call ``_insert_query_log`` on this instance. When the queue
            cannot be used, falls back to calling ``_insert_query_log``
            synchronously when available. Low-priority rows may be shed when
            the queue is near capacity.
        """

        try:
            if bool(getattr(self, "_op_queue_closed", False)):
                self._record_queue_drop("insert_query_log", reason="closed")
                return
            self._ensure_worker()
            q = getattr(self, "_op_queue", None)
            if q is None:
                raise RuntimeError("op queue not initialized")
            if self._should_shed_low_priority_query_log(rcode=rcode, status=status):
                self._record_queue_drop("insert_query_log", reason="low_priority")
                self._maybe_warn_queue_pressure()
                return

            try:
                q.put_nowait(
                    (
                        "insert_query_log",
                        (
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
                        ),
                        {},
                    )
                )
            except queue.Full:
                self._record_queue_drop("insert_query_log", reason="full")
                self._maybe_warn_queue_pressure()
                return

            self._maybe_warn_queue_pressure()
        except Exception:
            handler = getattr(self, "_insert_query_log", None)
            if callable(handler):
                handler(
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
                raise NotImplementedError("_insert_query_log() must be implemented by a subclass")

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
    ) -> QueryLogSelectResult:  # pragma: no cover - interface only
        """Brief: Select query-log rows with basic filtering and pagination.

        Inputs:
          - client_ip: Optional client IP filter (exact match).
          - qtype: Optional qtype filter (typically case-insensitive).
          - qname: Optional qname filter (typically normalized before storage).
          - rcode: Optional rcode filter (case-insensitive).
          - status: Optional high-level status filter (case-insensitive).
          - source: Optional result.source filter (case-insensitive).
          - ede_code: Optional result.ede_code filter.
          - listener_id: Optional exact listener bind address ("host:port") filter.
          - protocol: Optional transport name ("udp"/"tcp"/"dot"/"doh") filter,
            matched case-insensitively; the "secure" (dot+doh) and "insecure"
            (udp+tcp) aliases expand to their transport groups.
          - upstream: Optional upstream identifier filter, matched
            case-insensitively against the stored upstream_id.
          - min_latency_ms: Optional inclusive lower bound for per-query latency
            (milliseconds); rows without recorded latency never match when set.
          - max_latency_ms: Optional inclusive upper bound for per-query latency
            (milliseconds); same NULL semantics as min_latency_ms.
          - start_ts: Optional inclusive start timestamp (Unix seconds).
          - end_ts: Optional exclusive end timestamp (Unix seconds).
          - page: 1-based page number.
          - page_size: Max rows per page.

        Outputs:
          - QueryLogSelectResult carrying:
            - total: total matching row count (int).
            - page: current page (int).
            - page_size: page size (int).
            - total_pages: total pages (int).
            - items: list[dict] of query-log row representations.
        """

        raise NotImplementedError("select_query_log() must be implemented by a subclass")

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
    ) -> QueryLogAggregateResult:  # pragma: no cover - interface only
        """Brief: Aggregate query-log counts into fixed time buckets.

        Inputs:
          - start_ts: Inclusive start timestamp (Unix seconds).
          - end_ts: Exclusive end timestamp (Unix seconds).
          - interval_seconds: Bucket size in seconds (must be > 0).
          - client_ip: Optional client IP filter (exact match).
          - qtype: Optional qtype filter (case-insensitive).
          - qname: Optional domain filter (name and subdomains,
            case-insensitive).
          - rcode: Optional rcode filter (case-insensitive).
          - listener_id: Optional exact listener bind address ("host:port") filter.
          - protocol: Optional transport name ("udp"/"tcp"/"dot"/"doh") filter,
            matched case-insensitively; the "secure" (dot+doh) and "insecure"
            (udp+tcp) aliases expand to their transport groups.
          - group_by: Optional grouping dimension (for example,
            "client_ip", "qtype", "qname", "rcode", "listener_id", "protocol").

        Outputs:
          - QueryLogAggregateResult carrying:
            - start_ts: float
            - end_ts: float
            - interval_seconds: int
            - items: list of bucket results (dense or sparse depending on
              group_by semantics). Dense (single-series) items carry
              "count" plus optional "avg_latency_ms"/"max_latency_ms" when
              the backend records per-query latency.
        """

        raise NotImplementedError("aggregate_query_log_counts() must be implemented by a subclass")

    def has_query_log(self) -> bool:  # pragma: no cover - interface only
        """Brief: Return True if the query-log store contains at least one row.

        Inputs:
          - None.

        Outputs:
          - bool: True when query_log has rows, False otherwise.
        """

        raise NotImplementedError("has_query_log() must be implemented by a subclass")

    def supports_query_log_clear(self) -> bool:
        """Brief: Return True when this backend supports administrative row clears.

        Inputs:
          - None.

        Outputs:
          - bool: Clear capability flag.
        """

        return False

    def clear_query_log(
        self,
        *,
        filters: Optional[Dict[str, Any]] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Brief: Delete query-log rows matching optional filters.

        Inputs:
          - filters: Optional filter mapping (backend-defined subset).
          - dry_run: When True, only return matched row count.

        Outputs:
          - Dict with keys:
              - matched: Number of rows matching the filter.
              - deleted: Number of deleted rows (0 for dry_run).
              - dry_run: Effective dry-run flag.
              - filters: Normalized filter mapping.
        """

        raise NotImplementedError("clear_query_log() is not implemented by this backend")

    # ------------------------------------------------------------------
    # Optional shared helpers for backends
    # ------------------------------------------------------------------
    @staticmethod
    def _normalize_page_args(
        page: object,
        page_size: object,
        *,
        default_page: int = 1,
        default_page_size: int = 100,
        max_page_size: int = 1000,
    ) -> Tuple[int, int]:
        """Brief: Normalize pagination arguments to sane integer bounds.

        Inputs:
          - page: Raw page value (int-like or other).
          - page_size: Raw page_size value (int-like or other).
          - default_page: Fallback page when parsing fails.
          - default_page_size: Fallback page_size when parsing fails.
          - max_page_size: Upper bound for page_size.

        Outputs:
          - (page_i, page_size_i): Normalized positive integers.
        """

        try:
            page_i = int(page)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            page_i = default_page
        if page_i < 1:
            page_i = default_page

        try:
            page_size_i = int(page_size)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            page_size_i = default_page_size
        if page_size_i < 1:
            page_size_i = default_page_size
        if page_size_i > max_page_size:
            page_size_i = max_page_size

        return page_i, page_size_i

    @staticmethod
    def _normalize_interval_args(
        start_ts: object,
        end_ts: object,
        interval_seconds: object,
    ) -> Tuple[float, float, int]:
        """Brief: Normalize time-window and interval arguments for aggregations.

        Inputs:
          - start_ts: Inclusive start timestamp (float-like).
          - end_ts: Exclusive end timestamp (float-like).
          - interval_seconds: Bucket size in seconds (int-like).

        Outputs:
          - (start_f, end_f, interval_i): Normalized window and interval.
        """

        try:
            start_f = float(start_ts)  # type: ignore[arg-type]
            end_f = float(end_ts)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            start_f = 0.0
            end_f = 0.0

        try:
            interval_i = int(interval_seconds)  # type: ignore[call-overload]
        except (TypeError, ValueError):
            interval_i = 0

        return start_f, end_f, interval_i

    @staticmethod
    def _normalize_qname_filter(
        qname: object,
        *,
        qname_normalizer: Callable[[str], str],
    ) -> Optional[str]:
        """Brief: Normalize a query-log qname filter, accepting ".suffix".

        The ".suffix" spelling advertised by the admin UI is an alias for
        the bare name: one leading dot is stripped before normalization.
        The filter matches the domain and its subdomains on every backend,
        so ".example.com" and "example.com" are the same filter.

        Inputs:
          - qname: Raw filter value (None or string-like).
          - qname_normalizer: Callable used to normalize the name text.

        Outputs:
          - Normalized qname string, or None when the filter is empty.
        """
        if qname is None:
            return None
        text = str(qname).strip().removeprefix(".")
        if not text:
            return None
        return qname_normalizer(text)

    @staticmethod
    def _normalize_query_log_clear_filters(
        raw_filters: Dict[str, Any],
        *,
        qname_normalizer: Callable[[str], str],
    ) -> Dict[str, Any]:
        """Brief: Normalize common clear_query_log filter inputs.

        Inputs:
          - raw_filters: Raw filter mapping from API/UI input.
          - qname_normalizer: Callable used to normalize qname text.

        Outputs:
          - Dict[str, Any]: Normalized subset with optional keys:
              before_ts, client_ip, qname, qtype, rcode, status, listener_id,
              protocol.

        Raises:
          - ValueError: When before_ts is provided but not float-coercible.
        """

        normalized: Dict[str, Any] = {}

        before_ts_raw = raw_filters.get("before_ts")
        if before_ts_raw is not None and str(before_ts_raw).strip():
            try:
                normalized["before_ts"] = float(before_ts_raw)
            except Exception as exc:
                raise ValueError(f"invalid before_ts filter: {exc}") from exc

        client_ip_raw = raw_filters.get("client_ip")
        if client_ip_raw is not None:
            client_ip = str(client_ip_raw).strip()
            if client_ip:
                normalized["client_ip"] = client_ip

        qname_s = BaseStatsStore._normalize_qname_filter(
            raw_filters.get("qname"), qname_normalizer=qname_normalizer
        )
        if qname_s is not None:
            normalized["qname"] = qname_s

        qtype_raw = raw_filters.get("qtype")
        if qtype_raw is not None:
            qtype = str(qtype_raw).strip().upper()
            if qtype:
                normalized["qtype"] = qtype

        rcode_raw = raw_filters.get("rcode")
        if rcode_raw is not None:
            rcode = str(rcode_raw).strip().upper()
            if rcode:
                normalized["rcode"] = rcode

        status_raw = raw_filters.get("status")
        if status_raw is not None:
            status = str(status_raw).strip().lower()
            if status:
                normalized["status"] = status

        listener_id_raw = raw_filters.get("listener_id")
        if listener_id_raw is not None:
            listener_id = str(listener_id_raw).strip()
            if listener_id:
                normalized["listener_id"] = listener_id

        protocol_raw = raw_filters.get("protocol")
        if protocol_raw is not None:
            protocol = str(protocol_raw).strip().lower()
            if protocol:
                normalized["protocol"] = protocol

        return normalized

    @staticmethod
    def _normalize_latency_bound(value: object) -> Optional[float]:
        """Brief: Coerce a latency filter bound to a non-negative float.

        Inputs:
          - value: Raw bound (number, numeric string, or None).

        Outputs:
          - float when the value coerces to a non-negative number, else None.
            Filter maps arriving from JSON carry strings, so coercion is
            defensive; negative or unparseable bounds are dropped.
        """
        if value is None:
            return None
        try:
            f = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
        return f if f >= 0 else None

    @staticmethod
    def _resolve_server_id(server_id: object) -> str:
        """Brief: Resolve the identity stamped on every query-log row.

        Inputs:
          - server_id: Configured server identifier (string, number, or None).

        Outputs:
          - Non-empty string: the stripped configured value when provided,
            else ``socket.gethostname()`` (or ``"unknown"`` when the platform
            reports no host name). Backends call this once at construction so
            every inserted row carries the answering front-end's identity.
        """
        if server_id is not None:
            text = str(server_id).strip()
            if text:
                return text
        return socket.gethostname() or "unknown"

    @staticmethod
    def _normalize_query_log_select_args(
        *,
        client_ip: Optional[str],
        qtype: Optional[str],
        qname: Optional[str],
        rcode: Optional[str],
        status: Optional[str],
        source: Optional[str],
        ede_code: Optional[str],
        listener_id: Optional[str] = None,
        protocol: Optional[str] = None,
        upstream: Optional[str] = None,
        min_latency_ms: Optional[float] = None,
        max_latency_ms: Optional[float] = None,
        start_ts: Optional[float],
        end_ts: Optional[float],
        page: object,
        page_size: object,
        qname_normalizer: Callable[[str], str],
        clamp_non_positive_page_size_to_one: bool = False,
    ) -> Dict[str, Any]:
        """Brief: Normalize common select_query_log arguments.

        Inputs:
          - client_ip/qtype/qname/rcode/status/source/ede_code: Raw filter values.
          - listener_id: Optional exact listener bind address ("host:port") filter.
          - protocol: Optional transport name ("udp"/"tcp"/"dot"/"doh") filter,
            lowercased for case-insensitive matching; the "secure"/"insecure"
            aliases expand to their transport groups downstream in the WHERE
            builders.
          - upstream: Optional upstream identifier filter (stripped; matched
            case-insensitively against the stored upstream_id by callers).
          - min_latency_ms/max_latency_ms: Optional inclusive per-query latency
            bounds in milliseconds (float-like or numeric strings).
          - start_ts/end_ts: Optional float-like time bounds.
          - page/page_size: Pagination arguments.
          - qname_normalizer: Callable used to normalize qname text.
          - clamp_non_positive_page_size_to_one: When True, preserves callers
            that treat page_size <= 0 as 1.

        Outputs:
          - Dict[str, Any]: Normalized values and pagination metadata with keys:
              page, page_size, client_ip, qtype, qname, rcode, status, source,
              listener_id, protocol, upstream, min_latency_ms, max_latency_ms,
              start_ts, end_ts, has_ede_code_filter, ede_code, ede_code_invalid.
        """

        page_i, page_size_i = BaseStatsStore._normalize_page_args(page, page_size)
        if clamp_non_positive_page_size_to_one:
            try:
                if int(page_size) < 1:  # type: ignore[call-overload]
                    page_size_i = 1
            except (TypeError, ValueError):
                pass

        client_ip_s = str(client_ip).strip() if client_ip is not None else None
        if client_ip_s == "":
            client_ip_s = None

        qtype_s = str(qtype).strip().upper() if qtype is not None else None
        if qtype_s == "":
            qtype_s = None

        qname_s = BaseStatsStore._normalize_qname_filter(qname, qname_normalizer=qname_normalizer)

        rcode_s = str(rcode).strip().upper() if rcode is not None else None
        if rcode_s == "":
            rcode_s = None

        status_s = str(status).strip().lower() if status is not None else None
        if status_s == "":
            status_s = None

        source_s = str(source).strip().lower() if source is not None else None
        if source_s == "":
            source_s = None

        listener_id_s = str(listener_id).strip() if listener_id is not None else None
        if listener_id_s == "":
            listener_id_s = None

        protocol_s = str(protocol).strip().lower() if protocol is not None else None
        if protocol_s == "":
            protocol_s = None

        upstream_s = str(upstream).strip() if upstream is not None else None
        if upstream_s == "":
            upstream_s = None

        start_ts_f = float(start_ts) if isinstance(start_ts, (int, float)) else None
        end_ts_f = float(end_ts) if isinstance(end_ts, (int, float)) else None

        min_latency_f = BaseStatsStore._normalize_latency_bound(min_latency_ms)
        max_latency_f = BaseStatsStore._normalize_latency_bound(max_latency_ms)

        has_ede_code_filter = ede_code is not None and str(ede_code).strip() != ""
        ede_code_i: int | None = None
        ede_code_invalid = False
        if has_ede_code_filter:
            try:
                ede_code_i = int(str(ede_code).strip())
                if ede_code_i < 0:
                    ede_code_invalid = True
            except Exception:
                ede_code_invalid = True

        return {
            "page": page_i,
            "page_size": page_size_i,
            "client_ip": client_ip_s,
            "qtype": qtype_s,
            "qname": qname_s,
            "rcode": rcode_s,
            "status": status_s,
            "source": source_s,
            "listener_id": listener_id_s,
            "protocol": protocol_s,
            "upstream": upstream_s,
            "min_latency_ms": min_latency_f,
            "max_latency_ms": max_latency_f,
            "start_ts": start_ts_f,
            "end_ts": end_ts_f,
            "has_ede_code_filter": bool(has_ede_code_filter),
            "ede_code": ede_code_i,
            "ede_code_invalid": bool(ede_code_invalid),
        }

    @staticmethod
    def _normalize_retention_number(raw: object, *, as_int: bool = False) -> int | float | None:
        """Brief: Normalize a positive retention number setting.

        Inputs:
          - raw: Raw configured value; None means the setting is unset.
          - as_int: When True coerce to int, otherwise coerce to float.

        Outputs:
          - int | float | None: The positive value when valid; None when
            unset, non-numeric, non-finite, or not greater than zero.
        """

        if raw is None:
            return None

        try:
            if as_int:
                value = int(raw)  # type: ignore[call-overload]
            else:
                value = float(raw)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None

        if value <= 0:
            return None
        if not as_int and not math.isfinite(value):
            return None
        return value

    @staticmethod
    def _normalize_retention_max_records(raw: object) -> int | None:
        """Brief: Normalize a max-records retention setting.

        Inputs:
          - raw: Raw configured max-records value.

        Outputs:
          - int | None: Positive integer max-records limit when valid, else None.
        """

        parsed = BaseStatsStore._normalize_retention_number(raw, as_int=True)
        return int(parsed) if parsed is not None else None

    @staticmethod
    def _normalize_retention_prune_cadence_defaults(
        *,
        retention_max_records: int | None,
        retention_max_bytes: int | None,
        retention_prune_interval_seconds: float | None,
        retention_prune_every_n_inserts: int | None,
    ) -> tuple[float | None, int | None]:
        """Brief: Apply shared default prune cadence rules for retention policies.

        Inputs:
          - retention_max_records: Normalized max-records retention limit.
          - retention_max_bytes: Normalized max-bytes retention limit.
          - retention_prune_interval_seconds: Normalized prune interval seconds.
          - retention_prune_every_n_inserts: Normalized prune cadence by inserts.

        Outputs:
          - tuple[float | None, int | None]: Effective
            (retention_prune_interval_seconds, retention_prune_every_n_inserts)
            after shared defaulting rules are applied.

        Notes:
          - When record/byte retention is enabled without an explicit prune
            interval or insert cadence, defaults cadence to
            DEFAULT_RETENTION_PRUNE_EVERY_N_INSERTS to avoid expensive prune
            checks on every single insert.
        """

        effective_interval = retention_prune_interval_seconds
        effective_every_n = retention_prune_every_n_inserts
        if (
            effective_interval is None
            and effective_every_n is None
            and (retention_max_records is not None or retention_max_bytes is not None)
        ):
            effective_every_n = BaseStatsStore.DEFAULT_RETENTION_PRUNE_EVERY_N_INSERTS
        return effective_interval, effective_every_n

    @staticmethod
    def _normalize_retention_days(raw: object) -> float | None:
        """Brief: Normalize a day-based retention setting.

        Inputs:
          - raw: Raw configured retention window in days.

        Outputs:
          - float | None: Positive finite days value when valid, else None.
        """

        parsed = BaseStatsStore._normalize_retention_number(raw)
        return float(parsed) if parsed is not None else None

    @staticmethod
    def _normalize_retention_max_bytes(raw: object) -> int | None:
        """Brief: Normalize a max-bytes retention setting.

        Inputs:
          - raw: Raw configured max-bytes value.

        Outputs:
          - int | None: Positive integer byte limit when valid, else None.
        """

        parsed = BaseStatsStore._normalize_retention_number(raw, as_int=True)
        return int(parsed) if parsed is not None else None

    @staticmethod
    def _normalize_retention_prune_interval_seconds(raw: object) -> float | None:
        """Brief: Normalize a retention prune interval setting.

        Inputs:
          - raw: Raw configured prune interval in seconds.

        Outputs:
          - float | None: Positive finite seconds value when valid, else None.
        """

        parsed = BaseStatsStore._normalize_retention_number(raw)
        return float(parsed) if parsed is not None else None

    DEFAULT_RETENTION_PRUNE_EVERY_N_INSERTS = 256

    @staticmethod
    def _normalize_retention_prune_every_n_inserts(raw: object) -> int | None:
        """Brief: Normalize a retention prune cadence in inserted rows.

        Inputs:
          - raw: Raw configured insertion cadence value.

        Outputs:
          - int | None: Positive integer cadence when valid, else None.
        """

        parsed = BaseStatsStore._normalize_retention_number(raw, as_int=True)
        return int(parsed) if parsed is not None else None

    def _should_run_query_log_retention_prune(
        self,
        *,
        now_ts: float | None = None,
    ) -> bool:
        """Brief: Return True when a configured retention prune should execute now.

        Inputs:
          - now_ts: Optional current Unix timestamp override.

        Outputs:
          - bool: True when retention is configured and cadence checks pass.

        Notes:
          - Uses backend attributes when present:
            - _query_log_retention_max_records / _query_log_retention_days
            - _query_log_retention_max_bytes
            - _query_log_retention_prune_every_n_inserts
            - _query_log_retention_prune_interval_seconds
          - Maintains best-effort runtime counters:
            - _query_log_retention_seen_inserts
            - _query_log_retention_last_prune_ts
        """

        max_records = getattr(self, "_query_log_retention_max_records", None)
        retention_days = getattr(self, "_query_log_retention_days", None)
        max_bytes = getattr(self, "_query_log_retention_max_bytes", None)
        if max_records is None and retention_days is None and max_bytes is None:
            return False

        if now_ts is None:
            now_ts = time.time()
        now_f = float(now_ts)

        try:
            insert_count = int(getattr(self, "_query_log_retention_seen_inserts", 0) or 0) + 1
        except Exception:
            insert_count = 1
        self._query_log_retention_seen_inserts = int(insert_count)

        every_n = getattr(self, "_query_log_retention_prune_every_n_inserts", None)
        if every_n is not None:
            try:
                every_n_i = int(every_n)
            except Exception:
                every_n_i = 1
            if every_n_i > 1 and (insert_count % every_n_i) != 0:
                return False

        interval = getattr(self, "_query_log_retention_prune_interval_seconds", None)
        if interval is not None:
            try:
                interval_f = float(interval)
            except Exception:
                interval_f = 0.0
            if interval_f > 0.0:
                try:
                    last_prune = float(
                        getattr(self, "_query_log_retention_last_prune_ts", 0.0) or 0.0
                    )
                except Exception:
                    last_prune = 0.0
                if last_prune > 0.0 and (now_f - last_prune) < interval_f:
                    return False

        self._query_log_retention_last_prune_ts = now_f
        return True

    @staticmethod
    def _retention_cutoff_ts(
        retention_days: float | None,
        *,
        now_ts: float | None = None,
    ) -> float | None:
        """Brief: Compute an absolute cutoff timestamp from a days-based policy.

        Inputs:
          - retention_days: Positive number of days to retain, or None.
          - now_ts: Optional current Unix timestamp override.

        Outputs:
          - float | None: Inclusive cutoff timestamp (keep records >= cutoff),
            or None when no day-based retention is configured.
        """

        if retention_days is None:
            return None

        if now_ts is None:
            now_ts = time.time()
        return float(now_ts) - (float(retention_days) * 86400.0)
