"""Server management for Foghorn admin webserver.

This module contains the uvicorn-based admin webserver startup path
(start_webserver). The threaded stdlib HTTP fallback
(_AdminHTTPServer/_start_admin_server_threaded) has been removed; the admin
API is served exclusively via uvicorn/FastAPI.
"""

from __future__ import annotations

import inspect
import ipaddress
import logging
import os
import threading
from collections.abc import Mapping

# Forward declaration for create_app - actual import happens in start_webserver
# to avoid circular dependency
from typing import TYPE_CHECKING, Any

from foghorn.utils.exception_logging import warn_suppressed_exception
from foghorn.utils.token_handoff import resolve_token_file_path

from ...stats import StatsCollector
from .http_helpers import (
    basic_auth_credentials_configured,
    ensure_web_auth_token,
    validate_web_auth_config,
)
from .logging_utils import RingBuffer
from .runtime import RuntimeState
from .tls_certs import (
    ensure_admin_tls_files,
    format_missing_tls_files_message,
    is_missing_tls_file_error,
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
    except OSError:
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
        except (TypeError, ValueError):
            warn_suppressed_exception(
                "best-effort operation failed in servers/webserver/server_management.py:_derive_uvicorn_limit_concurrency",
                logger=logger,
            )

    # Keep a conservative default under small fd limits (for example, 1024).
    soft_nofile = _get_soft_nofile_limit()
    if soft_nofile is None:
        return 256
    return max(64, min(512, int(soft_nofile) // 2))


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
        params: Mapping[str, inspect.Parameter] = inspect.signature(
            uvicorn_module.Config
        ).parameters
    except (TypeError, ValueError):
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


def start_webserver(
    stats: StatsCollector | None,
    config: dict[str, Any],
    log_buffer: RingBuffer | None = None,
    config_path: str | None = None,
    runtime_state: RuntimeState | None = None,
    plugins: list[object] | None = None,
) -> WebServerHandle | None:
    """Start the uvicorn-based admin webserver (asyncio only).

    Notes:
      - uvicorn/FastAPI are hard requirements: missing dependencies raise so
        the caller fails startup with a clear operator message. There is no
        threaded fallback.
    """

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
    if tls_enabled and not (os.path.isfile(str(cert_file)) and os.path.isfile(str(key_file))):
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
    # hand it off via the owner-only token file so ``foghorn token`` can print it.
    ensure_web_auth_token(
        web_cfg,
        token_file=resolve_token_file_path(config_path),
    )

    # Warn when the API is enabled without effective authentication.
    auth_cfg = web_cfg.get("auth") or {}
    if not isinstance(auth_cfg, dict):
        auth_cfg = {}
    auth_mode = str(auth_cfg.get("mode", "token")).strip().lower()
    auth_token = auth_cfg.get("token")
    api_enabled = bool(web_cfg.get("enable_api", False))
    admin_enabled = bool(web_cfg.get("enable_admin", False))
    api_auth_missing = (
        auth_mode in {"", "none"}
        or (auth_mode == "token" and not str(auth_token or "").strip())
        or (auth_mode == "basic" and not basic_auth_credentials_configured(auth_cfg))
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
            "username and password or password_secret) to protect admin endpoints"
        )
    # Fail closed: non-loopback admin API without effective auth is refused even
    # when TLS (including self-signed) is enabled. TLS is not authentication.
    if not bind_is_loopback and api_enabled and api_auth_missing:
        logger.error(
            "Refusing to start admin webserver on non-loopback host %s: "
            "enable_api=true requires authentication "
            "(server.http.auth.mode=token with a configured token, or "
            "mode=basic with username and password or password_secret). "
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
    if not bind_is_loopback and cors_enabled and (cors_has_wildcard or cors_allow_credentials):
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

    # Fail fast when asyncio cannot create its self-pipe (e.g., restricted
    # containers or seccomp profiles); threaded admin servers have been removed.
    try:
        import asyncio

        loop = asyncio.new_event_loop()
        loop.close()
    except PermissionError as exc:
        raise RuntimeError(
            "Asyncio loop creation failed for the admin webserver; Foghorn requires "
            f"asyncio and no longer supports threaded admin servers ({exc})"
        ) from exc

    import uvicorn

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
        except Exception as exc:  # pragma: no cover - defensive background-thread failures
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
