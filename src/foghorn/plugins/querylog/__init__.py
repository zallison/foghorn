from __future__ import annotations

"""Query-log and statistics backend abstraction layer.

Inputs:
  - None directly; this package is imported by code that needs a backend
    interface or configuration model for persistent statistics and query logs.

Outputs:
  - Exposes the base backend interface and configuration model used by
    concrete implementations (for example, SQLite, MariaDB/MySQL, MongoDB,
    Redis) to plug into the statistics subsystem.
"""

import logging
from typing import Any, List, Optional

from .base import (
    BaseStatsStore,
    QueryLogAggregateResult,
    QueryLogSelectResult,
    StatsStoreBackendConfig,
)
from .registry import get_stats_backend_class

__all__ = [
    "BaseStatsStore",
    "StatsStoreBackendConfig",
    "load_stats_store_backend",
]


class MultiStatsStore(BaseStatsStore):
    """Brief: Aggregate backend that fans out writes and reads from the primary.

    Inputs (constructor):
      - backends: Non-empty list of concrete BaseStatsStore instances.

    Outputs:
      - MultiStatsStore instance that:
        - Delegates all read operations (select/export/aggregate/health) to the
          first backend in the list (the primary).
        - Fans out write operations (increment/set/insert/rebuild/close) to all
          backends and continues on per-backend errors.
        - Uses BaseStatsStore's async queue/worker for insert_query_log; keeps
          increment_count synchronous for deterministic write visibility.
    """

    def __init__(self, backends: List[BaseStatsStore], **_: Any) -> None:
        """Brief: Initialize MultiStatsStore with a fan-out backend list.

        Inputs:
          - backends: Non-empty list of concrete BaseStatsStore instances.

        Outputs:
          - None; stores the backend list for subsequent fan-out.
        """

        if not backends:
            raise ValueError("MultiStatsStore requires at least one backend")

        self._backends = list(backends)

        # Derive an effective queue capacity for BaseStatsStore async operations.
        # When multiple backends specify a capacity, prefer the smallest value
        # (stricter wins) to avoid unbounded memory growth.
        effective_max: int | None = None
        for b in self._backends:
            raw = None
            try:
                raw = getattr(b, "_max_logging_queue", None)
                if raw is None:
                    raw = getattr(b, "max_logging_queue", None)
            except (
                Exception
            ):  # pragma: nocover - defensive for non-standard backend attribute access
                raw = None
            if raw is None:
                continue
            try:
                v = int(raw)
            except Exception:
                continue
            if effective_max is None:
                effective_max = v
            else:
                effective_max = min(effective_max, v)

        if effective_max is not None:
            try:
                self._max_logging_queue = int(effective_max)
            except Exception:  # pragma: nocover - effective_max is already normalized to int
                self._max_logging_queue = 16384

    def _log_backend_error(self, op: str, backend: BaseStatsStore, exc: BaseException) -> None:
        """Brief: Log a per-backend fan-out failure without aborting siblings.

        Inputs:
          - op: Short operation name (for example, "insert_query_log").
          - backend: Backend instance that raised.
          - exc: Exception raised by the backend call.

        Outputs:
          - None; emits a warning with exception info.
        """

        logging.getLogger(__name__).warning(
            "MultiStatsStore %s failed on backend %s: %s",
            op,
            type(backend).__name__,
            exc,
            exc_info=True,
        )

    # Health and lifecycle -------------------------------------------------
    def health_check(self) -> bool:
        """Brief: Return True when the primary backend reports healthy.

        Inputs:
          - None.

        Outputs:
          - bool from the primary backend's health_check, or True when absent.
        """

        primary = self._backends[0]
        fn = getattr(primary, "health_check", None)
        return bool(fn()) if callable(fn) else True

    def validate_connection(self) -> bool:
        """Brief: Return True when the primary backend is reachable.

        Inputs:
          - None.

        Outputs:
          - bool: True when the primary backend's validate_connection (or
            health_check fallback) succeeds. Secondary backends are also
            probed; failures there are logged as warnings and do not make
            this method return False.

        Notes:
          - Startup treats a False result as fatal. Secondaries are best-effort
            fan-out targets, so an offline secondary must not abort startup.
        """

        log = logging.getLogger(__name__)
        primary_ok = True

        for index, backend in enumerate(self._backends):
            name = type(backend).__name__
            role = "primary" if index == 0 else f"secondary[{index}]"
            try:
                fn = getattr(backend, "validate_connection", None)
                if callable(fn):
                    reachable = bool(fn())
                else:
                    health_fn = getattr(backend, "health_check", None)
                    reachable = bool(health_fn()) if callable(health_fn) else True
            except Exception as exc:
                if index == 0:
                    # Primary failures are fatal via the False return; the
                    # caller logs CRITICAL. Avoid a redundant WARNING here.
                    primary_ok = False
                else:
                    log.warning(
                        "MultiStatsStore %s backend %s is unreachable during pre-flight: %s",
                        role,
                        name,
                        exc,
                        exc_info=True,
                    )
                continue

            if reachable:
                continue

            if index == 0:
                primary_ok = False
            else:
                log.warning(
                    "MultiStatsStore %s backend %s is unreachable during pre-flight; continuing",
                    role,
                    name,
                )

        return primary_ok

    def close(self) -> None:
        """Brief: Flush any queued operations and close all underlying backends.

        Inputs:
          - None.

        Outputs:
          - None; waits for the BaseStatsStore worker queue (if present) to
            drain before closing individual backends. Per-backend close
            failures are ignored.
        """

        # Bounded drain: never hang forever on q.join() if a backend write is stuck.
        try:
            self._drain_op_queue(timeout_seconds=5.0)
        except Exception:  # pragma: nocover - defensive
            pass

        for backend in self._backends:
            try:
                backend.close()
            except Exception as exc:
                # Best-effort close: log and continue so remaining backends shut down.
                self._log_backend_error("close", backend, exc)

    # Counter API ----------------------------------------------------------
    def _increment_count(self, scope: str, key: str, delta: int = 1) -> None:
        """Brief: Fan out increment_count calls to all backends.

        Inputs:
          - scope: Logical counter scope (for example, "totals").
          - key: Counter key within the scope.
          - delta: Increment amount (may be negative).

        Outputs:
          - None; per-backend errors are logged and skipped.
        """

        for backend in self._backends:
            try:
                backend.increment_count(scope, key, delta)
            except Exception as exc:
                self._log_backend_error("increment_count", backend, exc)

    def increment_count(self, scope: str, key: str, delta: int = 1) -> None:
        """Brief: Synchronously fan out an increment_count to all backends.

        Inputs:
          - scope: Logical counter scope.
          - key: Counter key within the scope.
          - delta: Increment amount (may be negative).

        Outputs:
          - None; delegates directly to ``_increment_count`` so that writes are
            observed immediately by underlying backends and tests.
        """

        self._increment_count(scope, key, delta)

    def set_count(self, scope: str, key: str, value: int) -> None:
        """Brief: Fan out set_count calls to all backends.

        Inputs:
          - scope: Logical counter scope.
          - key: Counter key within the scope.
          - value: Absolute counter value to assign.

        Outputs:
          - None; per-backend errors are logged and skipped.
        """
        for backend in self._backends:
            try:
                backend.set_count(scope, key, value)
            except Exception as exc:
                self._log_backend_error("set_count", backend, exc)

    def has_counts(self) -> bool:
        """Brief: Return whether the primary backend has persisted counters.

        Inputs:
          - None.

        Outputs:
          - bool from the primary backend's has_counts.
        """
        primary = self._backends[0]
        return primary.has_counts()

    def export_counts(self) -> dict[str, dict[str, int]]:
        """Brief: Export counters from the primary backend.

        Inputs:
          - None.

        Outputs:
          - Nested counter mapping returned by the primary backend.
        """
        primary = self._backends[0]
        return primary.export_counts()

    def rebuild_counts_from_query_log(self, logger_obj: Optional["logging.Logger"] = None) -> None:  # type: ignore[name-defined]
        """Brief: Fan out forced count rebuilds to all backends.

        Inputs:
          - logger_obj: Optional logger used by backend implementations.

        Outputs:
          - None; per-backend errors are logged and skipped.
        """
        for backend in self._backends:
            try:
                backend.rebuild_counts_from_query_log(logger_obj=logger_obj)
            except Exception as exc:
                self._log_backend_error("rebuild_counts_from_query_log", backend, exc)

    def rebuild_counts_if_needed(
        self,
        force_rebuild: bool = False,
        logger_obj: Optional["logging.Logger"] = None,  # type: ignore[name-defined]
    ) -> None:
        """Brief: Fan out conditional count rebuild checks to all backends.

        Inputs:
          - force_rebuild: Force rebuild regardless of backend heuristics.
          - logger_obj: Optional logger used by backend implementations.

        Outputs:
          - None; per-backend errors are logged and skipped.
        """
        for backend in self._backends:
            try:
                backend.rebuild_counts_if_needed(force_rebuild=force_rebuild, logger_obj=logger_obj)
            except Exception as exc:
                self._log_backend_error("rebuild_counts_if_needed", backend, exc)

    # Query-log API --------------------------------------------------------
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
        """Brief: Fan out insert_query_log calls to all backends.

        Inputs:
          - ts: Unix timestamp (float seconds).
          - client_ip: Client IP address string.
          - name: Normalized query name.
          - qtype: Query type (for example, "A").
          - upstream_id: Optional upstream identifier.
          - rcode: Optional DNS response code.
          - status: Optional high-level status string.
          - error: Optional error summary.
          - first: Optional first answer.
          - result_json: JSON-encoded result payload.
          - latency_ms: Optional end-to-end latency in milliseconds.
          - client_host: Optional hostname hint for client_ip; None when
            unknown.
          - listener_id: Optional listener bind address ("host:port").
          - protocol: Optional listener/transport name ("udp"/"tcp"/"dot"/"doh").

        Outputs:
          - None; per-backend errors are logged and skipped.
        """

        for backend in self._backends:
            try:
                backend.insert_query_log(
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
            except Exception as exc:
                self._log_backend_error("insert_query_log", backend, exc)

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
        """Brief: Enqueue an insert_query_log operation via BaseStatsStore.

        Inputs:
          - ts: Unix timestamp (float seconds).
          - client_ip: Client IP address string.
          - name: Normalized query name.
          - qtype: Query type (for example, "A").
          - upstream_id: Optional upstream identifier.
          - rcode: Optional DNS response code.
          - status: Optional high-level status string.
          - error: Optional error summary.
          - first: Optional first answer.
          - result_json: JSON-encoded result payload.
          - latency_ms: Optional end-to-end latency in milliseconds.
          - client_host: Optional hostname hint for client_ip; None when
            unknown.
          - listener_id: Optional listener bind address ("host:port").
          - protocol: Optional listener/transport name ("udp"/"tcp"/"dot"/"doh").

        Outputs:
          - None; see BaseStatsStore.insert_query_log for details.
        """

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
        """Brief: Query rows from the primary backend only.

        Inputs:
          - Filter, time-range, and paging fields forwarded to primary.

        Outputs:
          - Paginated result mapping returned by the primary backend.
        """
        primary = self._backends[0]
        return primary.select_query_log(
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
        """Brief: Aggregate query-log counts using the primary backend.

        Inputs:
          - Time-range and grouping filters forwarded to primary.

        Outputs:
          - Aggregation payload returned by the primary backend.
        """
        primary = self._backends[0]
        return primary.aggregate_query_log_counts(
            start_ts=start_ts,
            end_ts=end_ts,
            interval_seconds=interval_seconds,
            client_ip=client_ip,
            qtype=qtype,
            qname=qname,
            rcode=rcode,
            listener_id=listener_id,
            protocol=protocol,
            group_by=group_by,
        )

    def has_query_log(self) -> bool:
        """Brief: Return whether the primary backend stores query-log rows.

        Inputs:
          - None.

        Outputs:
          - bool from the primary backend's has_query_log.
        """
        primary = self._backends[0]
        return primary.has_query_log()

    def supports_query_log_clear(self) -> bool:
        """Brief: Return whether query-log clear is supported by primary backend.

        Inputs:
          - None.

        Outputs:
          - bool capability flag.
        """

        primary = self._backends[0]
        supports_fn = getattr(primary, "supports_query_log_clear", None)
        if not callable(supports_fn):
            return False
        try:
            return bool(supports_fn())
        except Exception:
            return False

    def clear_query_log(
        self,
        *,
        filters: Optional[dict[str, Any]] = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Brief: Clear query-log rows through the primary backend.

        Inputs:
          - filters: Optional clear filter mapping.
          - dry_run: When True, only return matched row count.

        Outputs:
          - Backend-provided clear result payload.
        """

        primary = self._backends[0]
        return primary.clear_query_log(filters=filters, dry_run=dry_run)


def _normalize_backend_name(raw: str) -> str:
    """Brief: Normalize a backend identifier or instance name.

    Inputs:
      - raw: Raw string from configuration.

    Outputs:
      - Lowercased, trimmed name with dashes converted to underscores.
    """

    return raw.strip().lower().replace("-", "_")


def _resolve_backend_credential_fields(conf: dict[str, object]) -> dict[str, object]:
    """Brief: Expand secrets refs in backend credential fields.

    Inputs:
      - conf: Backend config mapping (may contain plain strings or
        ``{id|backend, key}`` secret refs for credential fields).

    Outputs:
      - Shallow copy with ``user`` / ``username`` / ``password`` / ``token``
        resolved to strings when they were secret refs. Also accepts
        ``user_secret`` / ``password_secret`` aliases that populate ``user`` /
        ``password`` when the plain keys are unset.

    Notes:
      - Prefer field order is consumer-key aware so one type=credentials
        catalog entry can back both ``user`` and ``password`` via the same
        ``{id, key}`` ref (username vs password field selection).
    """

    out: dict[str, object] = dict(conf)
    try:
        from foghorn.plugins.secrets.resolve import resolve_secret_string
    except Exception:  # pragma: no cover - secrets package always present in-tree
        return out

    # Alias form used elsewhere in Foghorn (password_secret / user_secret).
    if "user" not in out and out.get("user_secret") is not None:
        out["user"] = out.get("user_secret")
    if "password" not in out and out.get("password_secret") is not None:
        out["password"] = out.get("password_secret")

    for key in ("user", "username", "password", "token"):
        if key not in out:
            continue
        raw = out[key]
        if not isinstance(raw, dict):
            continue
        if not (("id" in raw or "backend" in raw) and "key" in raw):
            continue
        prefer = (
            ("username", "token", "secret", "name")
            if key in {"user", "username"}
            else (
                ("password", "secret", "token")
                if key == "password"
                else ("token", "secret", "password")
            )
        )
        resolved = resolve_secret_string(raw, prefer=prefer)
        if resolved is not None:
            out[key] = resolved
    return out


def _build_backend_from_config(cfg: StatsStoreBackendConfig) -> BaseStatsStore:
    """Brief: Construct a concrete backend from a StatsStoreBackendConfig.

    Inputs:
      - cfg: Parsed backend configuration model.

    Outputs:
      - Concrete BaseStatsStore instance.

    Notes:
      - Supports short backend aliases ("sqlite", "mysql", "mariadb").
      - Credential fields may be plain strings or secrets refs
        ``{id|backend, key}`` (resolved before construction).
      - Additional backends can be wired in later via this helper.
    """

    backend_name = _normalize_backend_name(cfg.backend) if cfg.backend else "sqlite"
    conf = _resolve_backend_credential_fields(dict(cfg.config or {}))

    # Resolve the concrete backend class via the registry, allowing backends to
    # advertise their own aliases.
    backend_cls = get_stats_backend_class(backend_name)

    # Merge any backend-provided default configuration with the user config,
    # giving precedence to values from cfg.config.
    default_conf = getattr(backend_cls, "default_config", {}) or {}
    merged: dict[str, object] = dict(default_conf)
    merged.update(conf)

    # Filter to keyword arguments actually accepted by the backend __init__ so
    # that legacy keys such as "enabled" or "force_rebuild" do not leak into
    # constructors that do not expect them.
    import inspect

    sig = inspect.signature(backend_cls.__init__)
    valid_keys = {
        name
        for name, param in sig.parameters.items()
        if name not in {"self", "args", "kwargs", "*args", "**kwargs"}
        and param.kind
        in {
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        }
    }
    filtered = {k: v for k, v in merged.items() if k in valid_keys}

    backend = backend_cls(**filtered)

    # Derive a stable logical instance name for the backend. When cfg.name is
    # not provided, fall back to the normalized backend alias so that
    # primary_backend can still match by type (for example, "sqlite", "mysql").
    instance_name = _normalize_backend_name(cfg.name) if cfg.name else backend_name

    # Attach a logical name attribute for later selection in MultiStatsStore.
    setattr(backend, "name", instance_name)
    return backend


def load_stats_store_backend(
    persistence_cfg: Optional[dict[str, Any]],
) -> Optional[BaseStatsStore]:
    """Brief: Construct the configured statistics/query-log backend(s).

    Inputs:
      - persistence_cfg: Optional mapping derived from the
        ``statistics.persistence`` configuration block. When None or not a
        mapping, this function returns None.

    Outputs:
      - Backend instance implementing the BaseStatsStore interface, or
        None when persistence is disabled or misconfigured. When multiple
        backends are configured, returns a MultiStatsStore that writes to
        all backends and reads from the effective primary backend (first
        configured backend unless primary_backend selects another one).

    Raises:
      - RuntimeError: When the effective primary backend fails to construct.
        Startup must abort rather than silently degrade; secondary backend
        failures warn and continue instead.
    """

    if not isinstance(persistence_cfg, dict):
        return None

    backends_cfg = persistence_cfg.get("backends")
    primary_name = (
        _normalize_backend_name(str(persistence_cfg.get("primary_backend", "")))
        if persistence_cfg.get("primary_backend")
        else ""
    )
    backends: List[BaseStatsStore] = []
    log = logging.getLogger(__name__)

    if isinstance(backends_cfg, list) and backends_cfg:
        # Determine the effective primary before construction: the entry whose
        # instance name (name/id) or backend alias matches the primary_backend
        # hint, else the first entry. Mirrors the labels the post-loop
        # reordering matches against. Its construction failure is fatal; other
        # entries are secondary fan-out targets and only warn (matching
        # MultiStatsStore.validate_connection's documented semantics).
        primary_index = 0
        if primary_name:
            for idx, entry in enumerate(backends_cfg):
                if not isinstance(entry, dict):
                    continue
                raw_name = entry.get("name") or entry.get("id")
                if isinstance(raw_name, str) and raw_name:
                    entry_label = _normalize_backend_name(raw_name)
                else:
                    entry_label = _normalize_backend_name(str(entry.get("backend", "sqlite")))
                if entry_label == primary_name:
                    primary_index = idx
                    break

        for index, entry in enumerate(backends_cfg):
            if not isinstance(entry, dict):
                continue
            backend_name = str(entry.get("backend", "sqlite"))
            cfg = (
                entry.get("config")
                if isinstance(entry.get("config"), dict)
                else {k: v for k, v in entry.items() if k not in {"backend", "name", "id"}}
            )
            # Prefer an explicit logical instance name when provided so that
            # primary_backend can reference either a backend alias or a
            # per-backend id (for example, "local-log"). Accept both "name"
            # and "id" fields to keep the shape aligned with logging.backends.
            instance_name = entry.get("name") or entry.get("id")
            model = StatsStoreBackendConfig(
                name=instance_name,
                backend=backend_name,
                config=cfg or {},
            )
            label = (
                str(instance_name).strip()
                if isinstance(instance_name, str) and instance_name.strip()
                else backend_name
            )
            try:
                backends.append(_build_backend_from_config(model))
            except Exception as exc:
                if index == primary_index:
                    # The effective primary failed: abort startup rather than
                    # silently degrading to the remaining secondary backends.
                    log.error(
                        "Primary stats backend %s failed to initialize: %s",
                        label,
                        exc,
                        exc_info=True,
                    )
                    raise RuntimeError(
                        f"primary stats backend {label} failed to initialize: {exc}"
                    ) from exc
                log.warning(
                    "Secondary stats backend %s failed to initialize; continuing without it: %s",
                    label,
                    exc,
                    exc_info=True,
                )

        if not backends:
            return None
        if len(backends) == 1:
            return backends[0]

        # When a primary_backend hint is present, prefer the matching backend as
        # the primary without requiring the configuration list to be reordered.
        if primary_name:
            for idx, b in enumerate(backends):
                name = getattr(b, "name", None)
                cls_name = b.__class__.__name__.lower()
                if (isinstance(name, str) and name == primary_name) or cls_name == primary_name:
                    if idx != 0:
                        backends = [b] + backends[:idx] + backends[idx + 1 :]
                    break

        return MultiStatsStore(backends)

    # Legacy single-backend configuration; treat persistence_cfg itself as the
    # SQLite backend config so existing configs continue to work.
    legacy_name = None
    if isinstance(
        persistence_cfg, dict
    ):  # pragma: nocover - guarded above; persistence_cfg is always dict here
        legacy_name = persistence_cfg.get("name") or persistence_cfg.get("id")
    legacy_model = StatsStoreBackendConfig(
        name=legacy_name,
        backend="sqlite",
        config=persistence_cfg or {},
    )
    return _build_backend_from_config(legacy_model)
