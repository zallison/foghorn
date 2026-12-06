"""Server management for Foghorn admin webserver.

This module contains server startup and management functions including:
- _AdminHTTPServer: ThreadingHTTPServer subclass with shared state
- _start_admin_server_threaded: Start threaded fallback server
- start_webserver: Main entry point that chooses uvicorn or threaded mode
"""

from __future__ import annotations

import http.server
import inspect
import ipaddress
import logging
import os
import socket
import ssl
import threading
from foghorn.utils.exception_logging import warn_suppressed_exception

# Forward declaration for create_app - actual import happens in start_webserver
# to avoid circular dependency
from typing import TYPE_CHECKING, Any, Dict, Optional

from ...stats import StatsCollector
from .admin_state import AdminRuntimeState
from .api_request_audit import ApiRequestAuditLogger
from .config_helpers import _get_web_cfg
from .http_helpers import (
    ensure_web_auth_basic_password,
    ensure_web_auth_token,
    validate_web_auth_config,
)
from .logging_utils import RingBuffer
from .runtime import RuntimeState
from .threaded_handlers import _ThreadedAdminRequestHandler
from .tls_certs import (
    ensure_admin_tls_files,
    format_missing_tls_files_message,
    is_missing_tls_file_error,
    resolve_admin_tls_files,
)
from .types_and_buffers import WebServerHandle

if TYPE_CHECKING:
    from fastapi import FastAPI


logger = logging.getLogger("foghorn.webserver")


def _is_loopback_bind_host(host: str) -> bool:
    """Brief: Return whether an admin bind host is loopback-local.

    Inputs:
      - host: Listener host string from server.http.host.

    Outputs:
      - bool: True when host is loopback-only (localhost/127.0.0.0/8/::1).
    """

    normalized = str(host or "").strip().lower()
    if normalized in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        # Non-IP hosts are treated as non-loopback to keep security warnings
        # conservative for named interfaces or DNS hostnames.
        return False


def _get_soft_nofile_limit() -> int | None:
    """Brief: Return the process soft nofile limit when available.

    Inputs:
      - None.

    Outputs:
      - int | None: Positive RLIMIT_NOFILE soft limit, else None when unavailable.
    """

    try:
        import resource  # Unix-only; imported lazily for portability.

        soft_limit, _hard_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft_limit in (None, resource.RLIM_INFINITY):
            return None
        soft = int(soft_limit)
        if soft <= 0:
            return None
        return soft
    except Exception:
        return None


def _derive_uvicorn_limit_concurrency(web_cfg: dict[str, Any]) -> int:
    """Brief: Derive a safe uvicorn concurrency cap for admin HTTP.

    Inputs:
      - web_cfg: server.http configuration mapping.

    Outputs:
      - int: Positive concurrency cap used for uvicorn limit_concurrency.
    """

    # Optional explicit override when provided by callers.
    raw_override = web_cfg.get("limit_concurrency")
    if raw_override is not None:
        try:
            override = int(raw_override)
            if override > 0:
                return override
        except Exception:
            warn_suppressed_exception(
                "best-effort operation failed in servers/webserver/server_management.py:_derive_uvicorn_limit_concurrency",
                logger=logger,
            )

    # Keep a conservative default under small fd limits (for example, 1024).
    soft_nofile = _get_soft_nofile_limit()
    if soft_nofile is None:
        return 256
    return max(64, min(512, int(soft_nofile) // 2))


# Backward-compatible aliases for tests that import private helpers.
_resolve_admin_tls_files = resolve_admin_tls_files


def _build_uvicorn_config(
    *,
    uvicorn_module: Any,
    app: FastAPI,
    host: str,
    port: int,
    web_cfg: dict[str, Any],
    ssl_cert: str | None = None,
    ssl_key: str | None = None,
) -> Any:
    """Brief: Build uvicorn.Config with optional hardening and TLS args.

    Inputs:
      - uvicorn_module: Imported uvicorn module exposing Config.
      - app: FastAPI application instance.
      - host: Listen host.
      - port: Listen port.
      - web_cfg: server.http configuration mapping.
      - ssl_cert: Optional TLS certificate path.
      - ssl_key: Optional TLS private key path.

    Outputs:
      - uvicorn.Config instance.
    """

    config_kwargs: dict[str, Any] = {
        "app": app,
        "host": host,
        "port": port,
        "log_level": "warning",
    }
    if ssl_cert and ssl_key:
        config_kwargs["ssl_certfile"] = ssl_cert
        config_kwargs["ssl_keyfile"] = ssl_key

    try:
        params = inspect.signature(uvicorn_module.Config).parameters
    except Exception:
        params = {}

    limit_concurrency = _derive_uvicorn_limit_concurrency(web_cfg)
    backlog = max(64, min(2048, int(limit_concurrency)))

    if "limit_concurrency" in params:
        config_kwargs["limit_concurrency"] = int(limit_concurrency)
    if "backlog" in params:
        config_kwargs["backlog"] = int(backlog)
    if "timeout_keep_alive" in params:
        config_kwargs["timeout_keep_alive"] = 5

    logger.debug(
        "Admin webserver uvicorn limits: limit_concurrency=%s backlog=%s soft_nofile=%s tls=%s",
        (
            config_kwargs.get("limit_concurrency")
            if "limit_concurrency" in config_kwargs
            else "default"
        ),
        config_kwargs.get("backlog", "default"),
        _get_soft_nofile_limit(),
        bool(ssl_cert and ssl_key),
    )

    return uvicorn_module.Config(**config_kwargs)


class _AdminHTTPServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer carrying shared admin state (stats, config, logs).

    Inputs (constructor):
      - server_address: (host, port) tuple
      - RequestHandlerClass: handler class (typically _ThreadedAdminRequestHandler)
      - stats: Optional StatsCollector
      - config: Configuration dict loaded from YAML
      - log_buffer: Optional RingBuffer instance

    Outputs:
      - Initialized HTTP server suitable for use with serve_forever().

    Example:
      >>> # internal use by _start_admin_server_threaded()
    """

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[http.server.BaseHTTPRequestHandler],
        stats: StatsCollector | None,
        config: dict[str, Any],
        log_buffer: RingBuffer | None,
        config_path: str | None = None,
        runtime_state: RuntimeState | None = None,
        plugins: list[object] | None = None,
    ) -> None:
        """Initialize admin HTTP server with shared state and host metadata.

        Inputs:
          - server_address: (host, port) tuple for the HTTP server bind.
          - RequestHandlerClass: Request handler type.
          - stats: Optional StatsCollector instance.
          - config: Loaded configuration mapping.
          - log_buffer: Optional RingBuffer for recent log entries.
          - config_path: Optional path to the active YAML config file.

        Outputs:
          - None. The instance exposes attributes used by request handlers,
            including cached hostname/ip values that are stable for the
            lifetime of the process.
        """

        super().__init__(server_address, RequestHandlerClass)
        self.stats = stats
        self.config = config
        self.log_buffer = log_buffer
        self.config_path = config_path
        self.runtime_state = runtime_state
        # Preserve the plugin list so threaded handlers can look up plugin
        # instances by name when serving plugin-specific pages or APIs.
        self.plugins = list(plugins or [])
        self.admin_runtime = AdminRuntimeState()
        self.api_request_audit_logger = ApiRequestAuditLogger.from_web_cfg(
            _get_web_cfg(config), config_path=config_path
        )

        if runtime_state is not None:
            runtime_state.set_listener("webserver", enabled=True, thread=None)

        # Cache hostname and IP once; they are stable for the process lifetime
        # and may be relatively expensive to resolve repeatedly in hot paths
        # such as /stats.
        try:
            self.hostname = socket.gethostname()
        except Exception:  # pragma: no cover - environment specific
            self.hostname = "unknown-host"
        try:
            self.host_ip = socket.gethostbyname(self.hostname)
        except Exception:  # pragma: no cover - environment specific
            self.host_ip = "0.0.0.0"


def _start_admin_server_threaded(
    stats: StatsCollector | None,
    config: dict[str, Any],
    log_buffer: RingBuffer | None,
    config_path: str | None = None,
    runtime_state: RuntimeState | None = None,
    plugins: list[object] | None = None,
) -> (
    WebServerHandle | None
):  # pragma: no cover - environment-dependent threaded fallback; exercised via start_webserver tests
    """Brief: Start threaded admin HTTP server without using asyncio.

    Inputs:
      - stats: Optional StatsCollector
      - config: Full configuration dict
      - log_buffer: Optional RingBuffer for log entries

    Outputs:
      - WebServerHandle if server started successfully, else None.

    Example:
      >>> handle = _start_admin_server_threaded(
      ...     None,
      ...     {"server": {"http": {"enabled": True}}},
      ...     None,
      ... )
    """

    if isinstance(config, dict):
        server_cfg = config.get("server") or {}
        web_cfg = server_cfg.get("http") or {}
    else:
        web_cfg = {}
    if not web_cfg.get("enabled"):
        return None

    host = str(web_cfg.get("host", "127.0.0.1"))
    port = int(web_cfg.get("port", 5380))

    try:
        cert_file, key_file = ensure_admin_tls_files(
            web_cfg if isinstance(web_cfg, dict) else {},
            host=host,
            config_path=config_path,
        )
    except (ValueError, RuntimeError) as exc:
        logger.error("Invalid admin TLS configuration: %s", exc)
        return None

    try:
        httpd = _AdminHTTPServer(
            (host, port),
            _ThreadedAdminRequestHandler,
            stats=stats,
            config=config,
            log_buffer=log_buffer,
            config_path=config_path,
            runtime_state=runtime_state,
            plugins=plugins,
        )
    except (
        OSError
    ) as exc:  # pragma: no cover - binding failures are environment-specific
        logger.error(
            "Failed to bind threaded admin webserver on %s:%d: %s", host, port, exc
        )
        return None

    if cert_file and key_file:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(certfile=cert_file, keyfile=key_file)
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        except Exception as exc:  # pragma: no cover - TLS misconfig
            if is_missing_tls_file_error(exc):
                logger.error(
                    "%s",
                    format_missing_tls_files_message(
                        location="server.http",
                        cert_file=cert_file,
                        key_file=key_file,
                        detail=str(exc),
                    ),
                )
            else:
                logger.error(
                    "Failed to configure TLS for threaded admin webserver: %s", exc
                )
            try:
                httpd.server_close()
            except Exception:
                warn_suppressed_exception(
                    "best-effort operation failed in servers/webserver/server_management.py:_start_admin_server_threaded",
                    logger=logger,
                )
            return None

    def _serve() -> None:
        try:
            httpd.serve_forever()
        except (
            Exception
        ):  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
            logger.exception("Unhandled exception in threaded admin webserver")
        finally:
            try:
                httpd.server_close()
            except (
                Exception
            ):  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
                warn_suppressed_exception(
                    "best-effort operation failed in servers/webserver/server_management.py:_start_admin_server_threaded._serve",
                    logger=logger,
                )

    thread = threading.Thread(
        target=_serve,
        name="foghorn-webserver-threaded",
        daemon=True,
    )
    thread.start()
    scheme = "https" if cert_file and key_file else "http"
    logger.info("Started threaded admin webserver on %s://%s:%d", scheme, host, port)
    return WebServerHandle(thread, server=httpd)


def start_webserver(
    stats: StatsCollector | None,
    config: dict[str, Any],
    log_buffer: RingBuffer | None = None,
    config_path: str | None = None,
    runtime_state: RuntimeState | None = None,
    plugins: list[object] | None = None,
) -> WebServerHandle | None:
    """Start admin HTTP server, preferring uvicorn and falling back to threaded HTTP."""

    if isinstance(config, dict):
        # Only accept webserver enable/host/port configuration from the
        # v2-style server-level ``server.http`` block. Root-level ``http`` and
        # ``webserver`` blocks are intentionally ignored.
        server_cfg = config.get("server") or {}
        web_cfg = server_cfg.get("http") or {}
    else:
        web_cfg = {}

    # Treat presence of a webserver block as enabled by default so that
    # configurations that declare webserver: {} behave as "on" unless
    # explicitly disabled with enabled: false.
    has_web_cfg = bool(web_cfg)
    raw_enabled = web_cfg.get("enabled") if isinstance(web_cfg, dict) else None
    enabled = bool(raw_enabled) if raw_enabled is not None else has_web_cfg
    if not enabled:
        return None

    allow_threaded_fallback = bool(web_cfg.get("allow_threaded_fallback", True))
    host = str(web_cfg.get("host", "127.0.0.1"))
    port = int(web_cfg.get("port", 5380))
    try:
        cert_file, key_file = ensure_admin_tls_files(
            web_cfg if isinstance(web_cfg, dict) else {},
            host=host,
            config_path=config_path,
        )
    except (ValueError, RuntimeError) as exc:
        # ensure_admin_tls_files already emits the unified one-line message for
        # missing/incomplete TLS material; log it as-is (no traceback, no prefix).
        logger.error("%s", exc)
        return None
    tls_enabled = bool(cert_file and key_file)
    if tls_enabled and not (
        os.path.isfile(str(cert_file)) and os.path.isfile(str(key_file))
    ):
        # Defensive: never hand missing paths to uvicorn (it raises a noisy
        # FileNotFoundError traceback in the background thread).
        logger.error(
            "%s",
            format_missing_tls_files_message(
                location="server.http",
                cert_file=cert_file,
                key_file=key_file,
                detail="TLS files disappeared after configuration resolve",
            ),
        )
        return None

    # Fail closed on ambiguous auth (mode=basic plus a token) before generating
    # tokens or binding sockets.
    try:
        validate_web_auth_config(web_cfg if isinstance(web_cfg, dict) else {})
    except ValueError as exc:
        logger.error("%s", exc)
        raise

    # When auth.mode=token and token is missing, generate a temporary token and
    # log it so operators can still access the admin API. For mode=basic, resolve
    # password_secret into password before the fail-closed bind checks.
    ensure_web_auth_token(web_cfg)
    ensure_web_auth_basic_password(web_cfg)

    # Warn when the API is enabled without effective authentication.
    auth_cfg = web_cfg.get("auth") or {}
    if not isinstance(auth_cfg, dict):
        auth_cfg = {}
    auth_mode = str(auth_cfg.get("mode", "token")).strip().lower()
    auth_token = auth_cfg.get("token")
    api_enabled = bool(web_cfg.get("enable_api", False))
    admin_enabled = bool(web_cfg.get("enable_admin", False))
    basic_username = str(auth_cfg.get("username") or "").strip()
    # After ensure_web_auth_basic_password, password is set when password_secret
    # resolved; unresolved refs fail closed as missing credentials.
    basic_password = str(auth_cfg.get("password") or "").strip()
    api_auth_missing = (
        auth_mode in {"", "none"}
        or (auth_mode == "token" and not str(auth_token or "").strip())
        or (auth_mode == "basic" and (not basic_username or not basic_password))
    )
    bind_is_loopback = _is_loopback_bind_host(host)
    schema_enabled = bool(web_cfg.get("enable_schema", False))
    docs_enabled = bool(web_cfg.get("enable_docs", False))
    cors_cfg = web_cfg.get("cors") if isinstance(web_cfg, dict) else None
    if not isinstance(cors_cfg, dict):
        cors_cfg = {}
    cors_enabled = bool(cors_cfg.get("enabled", False))
    cors_allowlist = cors_cfg.get("allowlist")
    if isinstance(cors_allowlist, str):
        cors_allowlist_values = [cors_allowlist]
    elif isinstance(cors_allowlist, list):
        cors_allowlist_values = [str(v) for v in cors_allowlist]
    else:
        cors_allowlist_values = []
    cors_has_wildcard = "*" in cors_allowlist_values
    cors_allow_credentials = bool(cors_cfg.get("allow_credentials", False))
    if admin_enabled and not api_enabled:
        logger.warning(
            "server.http.enable_admin=true has no effect while enable_api=false; "
            "admin control-plane routes are not registered without the API surface"
        )
    if api_enabled and api_auth_missing:
        logger.warning(
            "Foghorn API is enabled but authentication is not configured; "
            "set server.http.auth (mode=token with a token, or mode=basic with "
            "username/password) to protect admin endpoints"
        )
    # Fail closed: non-loopback admin API without effective auth is refused even
    # when TLS (including self-signed) is enabled. TLS is not authentication.
    if not bind_is_loopback and api_enabled and api_auth_missing:
        logger.error(
            "Refusing to start admin webserver on non-loopback host %s: "
            "enable_api=true requires authentication "
            "(server.http.auth.mode=token with a configured token, or "
            "mode=basic with username/password). "
            "TLS alone is not sufficient.",
            host,
        )
        return None
    if not bind_is_loopback and not tls_enabled:
        logger.warning(
            "Foghorn admin webserver is bound to %s over plaintext HTTP; set server.http.cert_file/key_file, use a TLS-terminating reverse proxy, or restrict server.http.host to loopback",
            host,
        )

    if not bind_is_loopback and schema_enabled and api_enabled:
        logger.warning(
            "Foghorn OpenAPI schema is exposed on a non-loopback admin bind; disable server.http.enable_schema unless needed",
        )

    if not bind_is_loopback and docs_enabled and schema_enabled and api_enabled:
        logger.warning(
            "Foghorn Swagger docs are exposed on a non-loopback admin bind; disable server.http.enable_docs unless needed",
        )
    if (
        not bind_is_loopback
        and cors_enabled
        and (cors_has_wildcard or cors_allow_credentials)
    ):
        logger.warning(
            "Foghorn CORS is permissive on a non-loopback admin bind (allowlist=%s allow_credentials=%s); restrict origins for production",
            cors_allowlist_values or ["*"],
            cors_allow_credentials,
        )

    # Warn if unauthenticated and binding to all interfaces.
    if auth_mode == "none" and host in ("0.0.0.0", "::"):
        logger.warning(
            "Foghorn webserver is bound to %s without authentication; consider using auth.mode or restricting host",
            host,
        )

    # Best-effort: generate a config diagram PNG for the active config when
    # possible. This is intentionally non-fatal (e.g., dot missing).
    if config_path:
        try:
            from ...utils.config_diagram import ensure_config_diagram_png

            ok, detail, png_path = ensure_config_diagram_png(config_path=config_path)
            if ok:
                logger.debug("Config diagram: %s (%s)", png_path, detail)
            else:
                logger.warning("Config diagram not generated: %s", detail)
        except Exception:  # pragma: no cover - defensive
            logger.exception("Config diagram generation failed")

    foghorn_cfg = (config.get("foghorn") or {}) if isinstance(config, dict) else {}
    use_asyncio = bool(foghorn_cfg.get("use_asyncio", True))

    # Helper: call the threaded fallback in a way that remains compatible with
    # legacy tests that monkeypatch _start_admin_server_threaded() with a
    # simplified signature. When the real implementation is present, we pass
    # plugins/runtime_state so that threaded and uvicorn paths see the same
    # plugin instances.
    def _call_threaded(
        *,
        stats_obj: StatsCollector | None,
        cfg_obj: dict[str, Any],
        buf_obj: RingBuffer | None,
        cfg_path_obj: str | None,
        rt_state: RuntimeState | None,
        plugins_obj: list[object] | None,
    ) -> WebServerHandle | None:
        try:
            import inspect as _inspect  # local import to avoid module-level cost
            import sys

            # Look up the function dynamically to support monkeypatching.
            # Tests may patch foghorn.servers.webserver._start_admin_server_threaded.
            core_mod = sys.modules.get("foghorn.servers.webserver.core")
            if core_mod and hasattr(core_mod, "_start_admin_server_threaded"):
                fn = core_mod._start_admin_server_threaded
            else:
                fn = _start_admin_server_threaded

            sig = _inspect.signature(fn)
            params = sig.parameters
            kwargs: dict[str, Any] = {}
            if "config_path" in params:
                kwargs["config_path"] = cfg_path_obj
            if rt_state is not None and "runtime_state" in params:
                kwargs["runtime_state"] = rt_state
            if "plugins" in params:
                kwargs["plugins"] = plugins_obj
            return fn(stats_obj, cfg_obj, buf_obj, **kwargs)
        except Exception:
            # Best-effort fallback: use the original minimal calling convention.
            # Look up dynamically again for the fallback path.
            import sys

            core_mod = sys.modules.get("foghorn.servers.webserver.core")
            if core_mod and hasattr(core_mod, "_start_admin_server_threaded"):
                fn = core_mod._start_admin_server_threaded
            else:
                fn = _start_admin_server_threaded
            return fn(
                stats_obj,
                cfg_obj,
                buf_obj,
                config_path=cfg_path_obj,
            )

    # Detect restricted environments where asyncio cannot create its self-pipe
    # and skip uvicorn entirely in that case, or when explicitly disabled via
    # foghorn.use_asyncio.
    can_use_asyncio = use_asyncio
    if can_use_asyncio:
        try:  # pragma: no cover - difficult to exercise PermissionError in CI
            import asyncio

            loop = asyncio.new_event_loop()
            loop.close()

        except PermissionError as exc:  # pragma: no cover - best effort
            logger.warning(
                "Asyncio loop creation failed for admin webserver: %s falling back to threaded HTTP server.",
                exc,
            )
            # Always disable asyncio path on PermissionError, regardless of whether
            # we are running inside a container. This mirrors the DoH server logic
            # and ensures we reliably use the threaded fallback when self-pipe
            # creation is not permitted.
            can_use_asyncio = False
            container_path = "/.dockerenv"
            if os.path.exists(container_path):
                logger.warning(
                    "Possible container permission issues. Update, check seccomp settings, or run with --privileged "
                )
                logger.warning(
                    "Now enjoy this exception and wait for the threaded server to start: \n"
                )
        except Exception:
            can_use_asyncio = use_asyncio

    if not can_use_asyncio:
        if not allow_threaded_fallback:
            logger.warning(
                "Admin webserver threaded fallback is disabled (allow_threaded_fallback=false). "
                "Refusing to start admin webserver without uvicorn/FastAPI."
            )
            return None
        logger.warning(
            "Starting admin webserver using threaded stdlib HTTP fallback. This mode lacks full DoS/DDoS hardening and is not recommended for production."
        )
        if not bind_is_loopback:
            logger.warning(
                "Admin webserver threaded fallback is serving on a non-loopback host (%s); use uvicorn/FastAPI or restrict bind host",
                host,
            )
        handle = _call_threaded(
            stats_obj=stats,
            cfg_obj=config,
            buf_obj=log_buffer,
            cfg_path_obj=config_path,
            rt_state=runtime_state,
            plugins_obj=plugins,
        )
        if runtime_state is not None and handle is not None:
            runtime_state.set_listener("webserver", enabled=True, thread=handle)
        return handle

    try:
        import uvicorn
    except Exception as exc:  # pragma: no cover - missing optional dependency
        if not allow_threaded_fallback:
            logger.warning(
                "webserver.enabled=true but uvicorn is not available (%s) and threaded fallback is disabled (allow_threaded_fallback=false)",
                exc,
            )
            return None
        logger.warning(
            "webserver.enabled=true but uvicorn is not available (%s); starting threaded stdlib HTTP fallback (not recommended for production)",
            exc,
        )
        if not bind_is_loopback:
            logger.warning(
                "Admin webserver threaded fallback is serving on a non-loopback host (%s); use uvicorn/FastAPI or restrict bind host",
                host,
            )
        handle = _call_threaded(
            stats_obj=stats,
            cfg_obj=config,
            buf_obj=log_buffer,
            cfg_path_obj=config_path,
            rt_state=runtime_state,
            plugins_obj=plugins,
        )
        if runtime_state is not None and handle is not None:
            runtime_state.set_listener("webserver", enabled=True, thread=handle)
        return handle

    # Import create_app lazily to avoid circular dependency
    from .core import create_app

    app = create_app(
        stats,
        config,
        log_buffer,
        config_path=config_path,
        runtime_state=runtime_state,
        plugins=plugins,
    )

    config_uvicorn = _build_uvicorn_config(
        uvicorn_module=uvicorn,
        app=app,
        host=host,
        port=port,
        web_cfg=web_cfg,
        ssl_cert=cert_file,
        ssl_key=key_file,
    )
    server = uvicorn.Server(config_uvicorn)

    def _runner() -> None:
        try:
            server.run()
        except (
            PermissionError
        ) as exc:  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
            logger.error(
                "Webserver disabled: PermissionError while creating asyncio self-pipe/socketpair: %s; "
                "this usually indicates a restricted container or seccomp profile.",
                exc,
            )
        except (
            Exception
        ) as exc:  # pragma: no cover - defensive background-thread failures
            if is_missing_tls_file_error(exc):
                # Keep this operator-facing and one line; avoid a full traceback dump.
                logger.error(
                    "%s",
                    format_missing_tls_files_message(
                        location="server.http",
                        cert_file=cert_file,
                        key_file=key_file,
                        detail=str(exc),
                    ),
                )
            else:
                logger.exception("Unhandled exception in webserver thread")

    thread = threading.Thread(target=_runner, name="foghorn-webserver", daemon=True)
    thread.start()

    if runtime_state is not None:
        runtime_state.set_listener("webserver", enabled=True, thread=thread)

    scheme = "https" if tls_enabled else "http"
    logger.info("Started Foghorn admin ui/api on %s://%s:%d", scheme, host, port)
    return WebServerHandle(thread)
