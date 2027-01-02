"""Admin HTTP server for Foghorn (statistics, config, logs, health).

This module provides a small FastAPI application and helpers to run it in a
background thread alongside the main DNS listeners.

All handlers return JSON data structures (never raw JSON strings) and are
backed by the in-process StatsCollector and current configuration dict.
"""

from __future__ import annotations

import copy
import dataclasses
import http.server
import importlib.metadata as importlib_metadata
import ipaddress
import json
import logging
import mimetypes
import os
import re
import shutil
import signal
import socket
import sqlite3
import sys
import threading
import time
import urllib.parse
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml
from cachetools import TTLCache
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    Response,
)
from pydantic import BaseModel
from starlette.datastructures import Headers
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Receive, Scope, Send

from foghorn.utils.exception_logging import warn_suppressed_exception
from foghorn.utils.register_caches import registered_cached, registered_lru_cache
from foghorn.utils.token_handoff import resolve_token_file_path

# psutil is an optional dependency. stats_helpers.get_system_info() consults
# foghorn.servers.webserver.psutil so tests can monkeypatch it.
try:  # pragma: no cover - optional dependency
    import psutil  # type: ignore
except ImportError:  # pragma: no cover - environment dependent
    psutil = None  # type: ignore[assignment]

from . import config_helpers as _config_helpers
from . import stats_helpers as _stats_helpers
from .admin_state import AdminRuntimeState
from .api_request_audit import ApiRequestAuditLogger
from .config_helpers import (
    _get_config_raw_json,
    _get_config_raw_text,
    _get_redact_keys,
    _get_sanitized_config_yaml_cached,
    _get_web_cfg,
    _parse_utc_datetime,
    _redact_yaml_text_preserving_layout,
    _split_yaml_value_and_comment,
    _ts_to_utc_iso,
    sanitize_config,
)
from .http_helpers import (
    _AUDIT_BODY_CAPTURE_MAX_BYTES,
    _AUDIT_BODY_OMITTED_ATTR,
    AuthFailureLimiter,
    _build_auth_dependency,
    _is_admin_body_content_type,
    _json_safe,
    ensure_web_auth_token,
    resolve_www_root,
    validate_web_auth_config,
)
from .logging_utils import (
    RingBuffer,
    _Suppress2xxAccessFilter,
    install_uvicorn_2xx_suppression,
)
from .meta_helpers import (
    _GITHUB_URL,
    FOGHORN_VERSION,
    _get_about_payload,
    _get_package_build_info,
)
from .rate_limit_helpers import _collect_rate_limit_stats

# Helper modules split out from this monolithic implementation; we import and
# re-export their symbols so that tests and callers can continue to access them
# via ``foghorn.servers.webserver``.
from .runtime import (
    RuntimeState,
    _expected_listeners_from_config,
    _ListenerRuntime,
    _thread_is_alive,
    evaluate_readiness,
)
from .stats_helpers import (
    _build_stats_payload_from_snapshot,
    _build_traffic_payload_from_snapshot,
    _find_rate_limit_db_paths_from_config,
    _get_stats_snapshot_cached,
    _read_proc_meminfo,
    _trim_top_fields,
    _utc_now_iso,
    get_system_info,
)
from .types_and_buffers import LogEntry, WebServerHandle

# Re-export stats snapshot cache internals so tests can configure and inspect
# them via foghorn.servers.webserver.
_STATS_SNAPSHOT_CACHE_TTL_SECONDS = _stats_helpers._STATS_SNAPSHOT_CACHE_TTL_SECONDS
_STATS_SNAPSHOT_CACHE_LOCK = _stats_helpers._STATS_SNAPSHOT_CACHE_LOCK
_last_stats_snapshots = _stats_helpers._last_stats_snapshots

# Re-export system info cache TTL for tests that tune and assert on it. The
# canonical value still lives in stats_helpers; get_system_info() reads the
# value from this module when available.
_SYSTEM_INFO_CACHE_TTL_SECONDS = _stats_helpers._SYSTEM_INFO_CACHE_TTL_SECONDS

from ...plugins.resolve.base import AdminPageSpec
from ...security_limits import (
    RequestBodyTooLargeError,
    maybe_parse_content_length,
    read_async_body_with_limit,
)
from ...stats import StatsCollector, StatsSnapshot, get_process_uptime_seconds
from .routes_core import (
    _register_admin_routes,
    _register_config_routes,
    _register_core_routes,
    _register_plugin_routes,
    _register_query_log_routes,
)
from .routes_static import _register_static_routes
from .routes_stats import _register_stats_routes

logger = logging.getLogger("foghorn.webserver")

# Short-lived cache for RateLimit statistics derived from its SQLite
# profile database(s). This keeps /api/v1/ratelimit lightweight even when
# rate_profiles contains many entries.
_RATE_LIMIT_CACHE_TTL_SECONDS = 5.0
_RATE_LIMIT_CACHE_LOCK = threading.Lock()
_last_rate_limit_snapshot: dict[str, Any] | None = None
_last_rate_limit_snapshot_ts: float = 0.0

# Forwarders for the config YAML cache so tests can continue to access and
# tweak the cache state via foghorn.servers.webserver, while the canonical
# implementation lives in config_helpers.
_CONFIG_TEXT_CACHE_TTL_SECONDS = _config_helpers._CONFIG_TEXT_CACHE_TTL_SECONDS
_CONFIG_TEXT_CACHE_LOCK = _config_helpers._CONFIG_TEXT_CACHE_LOCK
_CONFIG_TEXT_CACHE = _config_helpers._CONFIG_TEXT_CACHE
_last_config_text_key = _config_helpers._last_config_text_key
_last_config_text = _config_helpers._last_config_text
_last_config_text_ts = _config_helpers._last_config_text_ts

# System-info registered cache + legacy mirrors for tests.
_SYSTEM_INFO_CACHE = _stats_helpers._SYSTEM_INFO_CACHE
_last_system_info = _stats_helpers._last_system_info
_last_system_info_ts = _stats_helpers._last_system_info_ts
_STATS_SNAPSHOT_CACHE = _stats_helpers._STATS_SNAPSHOT_CACHE

# State-changing HTTP methods guarded by the same-origin mutation check.
# Every non-GET admin route is a mutation endpoint (the static catch-all is
# GET-only), so this set covers the whole admin mutation surface.
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _derive_allowed_hosts(bind_host: Any) -> list[str]:
    """Brief: Build the Host-header allowlist from the configured bind host.

    Inputs:
      - bind_host: ``server.http.host`` value (bare hostname/IP literal, or
        None/empty for wildcard binds).

    Outputs:
      - List[str]: Sorted hostnames/IP literals accepted in the Host header.

    Notes:
      - Loopback names (localhost/127.0.0.1/::1, bare and bracketed) are
        always allowed so local probes and port-forwarded access keep working.
      - A concrete bind host is allowed verbatim (lowercased); a bare IPv6
        literal also gets its bracketed Host-header form (``Host: [::1]:port``).
      - Wildcard binds (0.0.0.0/::/*/empty) have no single address, so the
        machine's own hostname and its resolved addresses are allowed instead.
        Resolution failure logs a warning and falls back to loopback-only;
        startup never aborts over Host derivation.
    """

    allowed = {"localhost", "127.0.0.1", "::1", "[::1]"}
    host = str(bind_host or "").strip().lower().removesuffix(".")
    if host in {"", "0.0.0.0", "::", "*", "[]", "[::]"}:
        machine_name = ""
        try:
            machine_name = str(socket.gethostname()).strip()
        except OSError as exc:
            logger.warning(
                "server.http.host=%r binds all interfaces but the machine "
                "hostname could not be read (%s); only loopback Host values "
                "are accepted",
                bind_host,
                exc,
            )
        if machine_name:
            allowed.add(machine_name)
            try:
                for info in socket.getaddrinfo(machine_name, None):
                    allowed.add(str(info[4][0]))
            except (OSError, UnicodeError) as exc:
                logger.warning(
                    "server.http.host=%r binds all interfaces but the machine "
                    "hostname %r could not be resolved (%s); only loopback "
                    "Host values are accepted",
                    bind_host,
                    machine_name,
                    exc,
                )
        return sorted(allowed)
    allowed.add(host)
    if ":" in host and not host.startswith("["):
        # Bare IPv6 literal: Host headers carry the bracketed form.
        allowed.add(f"[{host}]")
    return sorted(allowed)


def _normalize_allowed_host_entries(raw: Any) -> list[str]:
    """Brief: Normalize ``server.http.allowed_hosts`` for Host-header matching.

    Inputs:
      - raw: configured value (``None``, or a list of strings).

    Outputs:
      - List[str]: Sorted, deduplicated exact Host-header values — lowercased
        hostnames/IP literals with trailing dots stripped; bare IPv6 literals
        also yield their bracketed Host-header form (``Host: [::1]:port``).

    Raises:
      - TypeError: When ``raw`` is not a list or an entry is not a string.
      - ValueError: When an entry is empty, carries a ``*`` wildcard, or embeds
        a port. starlette compares port-stripped hosts, so ported entries
        would silently never match.

    Notes:
      - Bracketed IPv6 entries (``[::1]``) are unwrapped to the bare literal and
        re-emitted in both forms, mirroring ``_derive_allowed_hosts``.
      - Wildcards are rejected outright: the allowlist exists to kill DNS
        rebinding, and operator-chosen exact names cannot be attacker-set.
    """

    if raw is None:
        return []
    if isinstance(raw, str) or not isinstance(raw, (list, tuple)):
        raise TypeError(
            "server.http.allowed_hosts must be a list of hostnames/IP literals, "
            f"got {type(raw).__name__}"
        )

    entries: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise TypeError(
                f"server.http.allowed_hosts entries must be strings, got {type(item).__name__}"
            )
        entry = item.strip().lower().removesuffix(".")
        if not entry:
            raise ValueError("server.http.allowed_hosts entries must be non-empty")
        if "*" in entry:
            raise ValueError(
                "server.http.allowed_hosts does not accept wildcard patterns; "
                "list exact hostnames/IP literals"
            )
        if entry.startswith("[") and entry.endswith("]"):
            entry = entry[1:-1]
        if ":" in entry:
            try:
                ipaddress.IPv6Address(entry)
            except ValueError:
                raise ValueError(
                    f"server.http.allowed_hosts entry {item!r} embeds a port or "
                    "is malformed; list bare hostnames/IP literals only"
                )
            entries.append(entry)
            entries.append(f"[{entry}]")
            continue
        entries.append(entry)
    return sorted(set(entries))


def _origin_matches_host(origin: str, host_header: str) -> bool:
    """Brief: Whether an Origin header value matches the request's Host header.

    Inputs:
      - origin: Raw Origin header value (e.g. ``http://127.0.0.1:5380``).
      - host_header: Raw Host header value (Host-validated elsewhere).

    Outputs:
      - bool: True when the Origin's host:port equals the Host header's
        host:port (case-insensitive, default ports normalized away); False
        for unparseable Origins (``null``, malformed) or an empty Host header.

    Notes:
      - The scheme is deliberately not compared: TLS-terminated deployments
        forward the public scheme while the listener itself speaks HTTP.
      - IPv6 hosts are compared bracket-free on both sides.
    """

    try:
        parsed_origin = urllib.parse.urlparse(str(origin).strip())
        origin_host = (parsed_origin.hostname or "").lower()
        origin_port = parsed_origin.port
    except ValueError:
        return False
    if not origin_host:
        return False

    host_text = str(host_header or "").strip().lower()
    if not host_text:
        return False
    host_part, sep, port_part = host_text.rpartition(":")
    if not sep:
        host_part, port_part = host_text, ""
    if host_part.startswith("[") and host_part.endswith("]"):
        host_part = host_part[1:-1]
    if port_part:
        try:
            host_port = int(port_part)
        except ValueError:
            return False
    else:
        host_port = None

    default_port = {"http": 80, "https": 443}.get(parsed_origin.scheme.lower())
    if origin_port == default_port:
        origin_port = None
    if host_port == default_port:
        host_port = None
    return origin_host == host_part and origin_port == host_port


class _SameOriginMutationMiddleware:
    """ASGI middleware rejecting cross-origin state-changing requests.

    Audit HIGH-3 remedy 3: browsers always attach an Origin header to
    cross-site POST/PUT/PATCH/DELETE, and a non-matching Origin means the
    mutation was initiated from another site (classic CSRF against cached
    basic-auth credentials). Same-origin requests and non-browser clients
    (no Origin header) pass through to normal auth. DNS rebinding keeps
    Origin == Host (both attacker-controlled) and is rejected by the
    TrustedHost middleware instead. Plain ASGI (no BaseHTTPMiddleware) so
    the request body stream passes through untouched for the audit
    middleware's body capture.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method", "") not in _STATE_CHANGING_METHODS:
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        origin = headers.get("origin")
        if origin and not _origin_matches_host(origin, headers.get("host", "")):
            # Return the 403 directly: raising from middleware would surface
            # as a 500 through the stack.
            await PlainTextResponse("cross-origin request rejected", status_code=403)(
                scope, receive, send
            )
            return
        await self.app(scope, receive, send)


def create_app(
    stats: StatsCollector | None,
    config: dict[str, Any],
    log_buffer: RingBuffer | None = None,
    config_path: str | None = None,
    runtime_state: RuntimeState | None = None,
    plugins: list[object] | None = None,
) -> FastAPI:
    """Create and configure FastAPI app exposing Foghorn admin endpoints.

    Inputs:
      - stats: Optional StatsCollector instance used by the DNS server.
      - config: Current configuration dictionary loaded from YAML.
      - log_buffer: Optional RingBuffer for recent log-like entries.
      - config_path: Optional filesystem path to the active YAML config file.

    Outputs:
      - Configured FastAPI application instance exposing health, stats,
        traffic, config, logs, and configuration management endpoints.

    Example:
      >>> from foghorn.stats import StatsCollector
      >>> collector = StatsCollector()
      >>> app = create_app(collector, {"webserver": {"enabled": True}}, config_path="config.yaml")
    """

    web_cfg = _config_helpers._get_web_cfg(config)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        """FastAPI lifespan context that installs the 2xx access-log suppression filter.

        Inputs:
          - app: FastAPI application instance.

        Outputs:
          - Async context manager that runs install_uvicorn_2xx_suppression() on startup
            and yields control back to FastAPI for normal request handling.
        """

        install_uvicorn_2xx_suppression()
        yield

    enable_api = bool(web_cfg.get("enable_api", False))
    enable_admin = bool(web_cfg.get("enable_admin", False))
    enable_schema = bool(web_cfg.get("enable_schema", False))
    enable_docs = bool(web_cfg.get("enable_docs", False))

    # FastAPI only supports Swagger UI when OpenAPI is enabled.
    docs_url = "/docs" if enable_docs and enable_schema else None
    openapi_url = "/openapi.json" if enable_schema else None

    app = FastAPI(
        title="Foghorn Admin HTTP API",
        lifespan=lifespan,
        docs_url=docs_url,
        redoc_url=None,
        openapi_url=openapi_url,
    )

    # Allow configuration to tune the system info cache TTL used by
    # get_system_info(), while keeping a conservative default.
    global _CONFIG_TEXT_CACHE_TTL_SECONDS, _SYSTEM_INFO_CACHE_TTL_SECONDS

    # Optional tuning for system metrics cache TTL.
    ttl_raw = web_cfg.get("system_info_ttl_seconds")
    if isinstance(ttl_raw, (int, float)) and ttl_raw > 0:
        _SYSTEM_INFO_CACHE_TTL_SECONDS = float(ttl_raw)
        _stats_helpers._SYSTEM_INFO_CACHE_TTL_SECONDS = float(ttl_raw)
        try:
            _stats_helpers._SYSTEM_INFO_CACHE.ttl = max(0, int(ttl_raw))  # type: ignore[misc]
        except Exception:  # pragma: no cover - defensive ttl apply  # noqa: BLE001
            warn_suppressed_exception(
                "best-effort operation failed in servers/webserver/core.py:create_app",
                logger=logger,
            )

    # Optional tuning for how often StatsCollector.snapshot() is recomputed.
    stats_ttl_raw = web_cfg.get("stats_snapshot_ttl_seconds")
    if isinstance(stats_ttl_raw, (int, float)) and stats_ttl_raw > 0:
        _stats_helpers._STATS_SNAPSHOT_CACHE_TTL_SECONDS = float(stats_ttl_raw)
        try:
            _stats_helpers._STATS_SNAPSHOT_CACHE.ttl = max(0, int(stats_ttl_raw))  # type: ignore[misc]
        except Exception:  # pragma: no cover - defensive ttl apply  # noqa: BLE001
            warn_suppressed_exception(
                "best-effort operation failed in servers/webserver/core.py:create_app",
                logger=logger,
            )

    # Optional tuning for how often sanitized YAML text is recomputed for /config.
    cfg_ttl_raw = web_cfg.get("config_cache_ttl_seconds")
    if isinstance(cfg_ttl_raw, (int, float)) and cfg_ttl_raw > 0:
        _CONFIG_TEXT_CACHE_TTL_SECONDS = float(cfg_ttl_raw)
        _config_helpers._CONFIG_TEXT_CACHE_TTL_SECONDS = float(cfg_ttl_raw)
        try:
            _config_helpers._CONFIG_TEXT_CACHE.ttl = max(0, int(cfg_ttl_raw))  # type: ignore[misc]
        except Exception:  # pragma: no cover - defensive ttl apply  # noqa: BLE001
            warn_suppressed_exception(
                "best-effort operation failed in servers/webserver/core.py:create_app",
                logger=logger,
            )

    # Optional control over how heavy the system metrics collection is.
    detail_raw = str(web_cfg.get("system_metrics_detail", "full")).lower()
    if detail_raw in {"full", "basic"}:
        _stats_helpers._SYSTEM_INFO_DETAIL_MODE = detail_raw

    # Derived paths for optional static assets
    www_root = resolve_www_root(config)

    # Attach shared state
    app.state.stats_collector = stats
    app.state.config = config
    app.state.config_path = config_path
    app.state.log_buffer = log_buffer or RingBuffer(
        capacity=int(web_cfg.get("logs", {}).get("buffer_size", 500))
    )
    app.state.www_root = www_root
    app.state.debug_stats_timings = bool(web_cfg.get("debug_timings", False))
    app.state.runtime_state = runtime_state
    # Expose loaded plugin instances so plugin-aware endpoints (such as
    # DockerHosts UI helpers) can look up instances by their configured name.
    app.state.plugins = list(plugins or [])
    app.state.admin_runtime = AdminRuntimeState()
    app.state.api_request_audit_logger = ApiRequestAuditLogger.from_web_cfg(
        web_cfg, config_path=config_path
    )

    # Best-effort: register the webserver as enabled. The thread/handle liveness
    # is tracked by foghorn.main when runtime_state is provided.
    if runtime_state is not None:
        runtime_state.set_listener("webserver", enabled=True, thread=None)

    # Host-header validation (audit HIGH-3 remedy 1): reject Host values that
    # are not the configured bind host, a loopback name, or an explicitly
    # configured server.http.allowed_hosts entry. This kills DNS rebinding
    # outright — a rebinding page sends Host=<attacker domain>, which is absent
    # from the allowlist. The operator-supplied list only ever contains names
    # the operator trusts, so it cannot be attacker-chosen.
    allowed_hosts = _derive_allowed_hosts(web_cfg.get("host", "127.0.0.1"))
    configured_hosts = _normalize_allowed_host_entries(web_cfg.get("allowed_hosts"))
    if configured_hosts:
        allowed_hosts = sorted(set(allowed_hosts) | set(configured_hosts))
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=allowed_hosts,
        www_redirect=False,
    )

    # CORS configuration. Fail closed: an enabled CORS policy must list
    # explicit origins, and the wildcard origin is only acceptable on a
    # loopback admin bind.
    cors_cfg = web_cfg.get("cors") or {}
    if cors_cfg.get("enabled"):
        cors_allowlist = cors_cfg.get("allowlist")
        if isinstance(cors_allowlist, str):
            cors_allowlist_values = [cors_allowlist]
        elif isinstance(cors_allowlist, list):
            cors_allowlist_values = [str(v) for v in cors_allowlist]
        else:
            cors_allowlist_values = []
        if not cors_allowlist_values:
            raise ValueError(
                "server.http.cors.enabled=true requires a non-empty "
                "server.http.cors.allowlist of explicit origins"
            )
        if "*" in cors_allowlist_values:
            bind_host = str(web_cfg.get("host", "127.0.0.1"))
            if not _is_loopback_bind_host(bind_host):
                raise ValueError(
                    "server.http.cors.allowlist=['*'] is only allowed on a "
                    f"loopback admin bind (current host={bind_host!r}); "
                    "restrict server.http.cors.allowlist for non-loopback servers"
                )
        allow_origins = cors_allowlist_values
        allow_methods = ["GET", "POST", "OPTIONS"]
        allow_headers = ["*"]
        app.add_middleware(
            CORSMiddleware,
            allow_origins=allow_origins,
            allow_credentials=False,
            allow_methods=allow_methods,
            allow_headers=allow_headers,
        )

    # Same-origin check for state-changing mutations (audit HIGH-3 remedy 3).
    # Added after CORS so the resulting stack (outermost first) is
    # audit -> CSRF -> CORS -> TrustedHost: the audit middleware still logs
    # both Host rejections (400) and CSRF rejections (403).
    app.add_middleware(_SameOriginMutationMiddleware)

    # Fail closed on ambiguous auth before wiring dependencies.
    validate_web_auth_config(web_cfg)

    # When auth.mode=token and no token is configured, generate one and hand it
    # off via the owner-only token file (the ``foghorn token`` CLI prints it).
    ensure_web_auth_token(
        web_cfg,
        token_file=resolve_token_file_path(config_path),
    )

    # One shared pre-auth failure limiter (M2) across both auth dependencies:
    # a single per-IP bucket prevents an attacker from resetting the failure
    # count by switching between base-API and admin endpoints.
    auth_failure_limiter = AuthFailureLimiter()
    auth_dep = _build_auth_dependency(web_cfg, failure_limiter=auth_failure_limiter)
    admin_auth_dep = _build_auth_dependency(
        web_cfg, default_mode="token", failure_limiter=auth_failure_limiter
    )

    # Register route groups via helper functions to keep create_app concise.
    if enable_api:
        _register_core_routes(app)
        _register_stats_routes(app, auth_dep, FOGHORN_VERSION)
        _register_config_routes(
            app,
            auth_dep,
            admin_auth_dep=admin_auth_dep,
            enable_admin=enable_admin,
        )
        _register_query_log_routes(app, auth_dep)
        if enable_admin:
            _register_admin_routes(app, admin_auth_dep)
        _register_plugin_routes(app, auth_dep)

    @app.middleware("http")
    async def _api_request_audit_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        """Brief: Persist redacted API request audit rows into append-only SQLite.

        Inputs:
          - request: FastAPI request object.
          - call_next: Downstream request dispatcher.

        Outputs:
          - Response from downstream handler.
        """

        audit_logger = getattr(app.state, "api_request_audit_logger", None)
        if not isinstance(audit_logger, ApiRequestAuditLogger) or not audit_logger.enabled:
            return await call_next(request)

        started_ts = time.time()
        status_code: int | None = None
        error_text: str | None = None
        body_obj: Any | None = None

        method = str(getattr(request, "method", "") or "")
        path = str(getattr(request.url, "path", "") or "")
        query_obj = dict(request.query_params.multi_items())
        headers_obj = {k: v for k, v in request.headers.items()}

        if method in {"POST", "PUT", "PATCH"}:
            try:
                content_type = request.headers.get("content-type")
                content_length = maybe_parse_content_length(request.headers.get("content-length"))
                max_body_bytes = _AUDIT_BODY_CAPTURE_MAX_BYTES
                # Capture exactly the media types the body readers accept
                # (audit HIGH-3 remedy 4 alignment): shared allowlist, no
                # drift between what is captured and what is honored.
                if _is_admin_body_content_type(content_type):
                    if content_length > max_body_bytes:
                        body_obj = {
                            "_omitted_too_large": True,
                            "max_bytes": int(max_body_bytes),
                        }
                    else:
                        try:
                            raw_body = await read_async_body_with_limit(
                                request.stream(),
                                max_bytes=max_body_bytes,
                            )
                            request._body = raw_body
                        except RequestBodyTooLargeError:
                            # Stream consumed but body omitted: set the sentinel
                            # on the shared ASGI scope (Request instances are
                            # rebuilt per hop, so attributes do not propagate)
                            # so downstream readers return 413 instead of
                            # failing on the exhausted stream.
                            request.scope[_AUDIT_BODY_OMITTED_ATTR] = True
                            body_obj = {
                                "_omitted_too_large": True,
                                "max_bytes": int(max_body_bytes),
                            }
                        else:
                            if raw_body:
                                try:
                                    body_obj = json.loads(raw_body.decode("utf-8"))
                                except ValueError:
                                    body_obj = {
                                        "_non_json_body": True,
                                        "length": len(raw_body),
                                    }
            except Exception as exc:  # noqa: BLE001
                logger.debug("admin audit body capture unavailable: %s", exc)
                body_obj = {"_unavailable": True}

        try:
            response = await call_next(request)
            status_code = int(getattr(response, "status_code", 0) or 0)
            return response
        except Exception as exc:
            status_code = 500
            error_text = str(exc)
            raise
        finally:
            duration_ms = float((time.time() - started_ts) * 1000.0)
            client_ip = request.client.host if request.client else None
            audit_logger.log_event(
                method=method,
                path=path,
                query=query_obj,
                headers=headers_obj,
                body=body_obj,
                status_code=status_code,
                duration_ms=duration_ms,
                client_ip=client_ip,
                error_text=error_text,
            )

    _register_static_routes(app, web_cfg, www_root, auth_dep)

    return app


# Import server management functions from extracted modules. The threaded
# admin fallback (_AdminHTTPServer/_start_admin_server_threaded) has been
# removed; only the uvicorn-based entry points remain.
from .server_management import (
    _is_loopback_bind_host,
    start_webserver,
)
