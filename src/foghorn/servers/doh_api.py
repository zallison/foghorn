import inspect
import logging
import os
import threading
from collections.abc import Callable, Mapping
from typing import Any

from foghorn.security_limits import (
    RequestBodyTooLargeError,
    read_async_body_with_limit,
)

from . import doh_logic as _logic

logger = logging.getLogger("foghorn.doh_api")

_DNS_CT = "application/dns-message"


def _get_soft_nofile_limit() -> int | None:
    """Brief: Return process soft nofile limit when available.

    Inputs:
      - None.

    Outputs:
      - int | None: Positive RLIMIT_NOFILE soft limit, otherwise None.
    """

    try:
        import resource

        soft_limit, _hard_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft_limit in (None, resource.RLIM_INFINITY):
            return None
        soft_i = int(soft_limit)
        if soft_i <= 0:
            return None
        return soft_i
    except Exception as exc:
        logger.debug("soft nofile limit probe failed: %s", exc, exc_info=True)
        return None


def _derive_doh_uvicorn_limit_concurrency() -> int:
    """Brief: Derive a conservative uvicorn concurrency cap for DoH server.

    Inputs:
      - None.

    Outputs:
      - int: Positive concurrency cap.
    """

    soft_nofile = _get_soft_nofile_limit()
    if soft_nofile is None:
        return 256
    return max(64, min(1024, int(soft_nofile) // 2))


def _derive_doh_resolver_pool_size() -> int:
    """Brief: Derive a conservative cap on concurrent DoH resolver offloads.

    Inputs:
      - None.

    Outputs:
      - int: Positive bound on concurrent resolver calls run off the event
        loop.

    Notes:
      - Mirrors foghorn.servers.executors sizing: resolver work mixes network
        I/O (upstream queries) with plugin logic, so a modest fixed bound is
        safer under overload than scaling with CPU count.
    """

    try:
        cpu = int(os.cpu_count() or 1)
    except Exception as exc:
        logger.debug("cpu count probe failed: %s", exc, exc_info=True)
        cpu = 1
    return max(4, min(32, cpu * 4))


class _BoundedResolverOffload:
    """Brief: Admission control for DoH resolver offload threads.

    Inputs (constructor):
      - max_concurrent: maximum number of concurrent resolver calls.

    Outputs:
      - _BoundedResolverOffload with try_acquire()/release()/inflight slot
        accounting.

    Notes:
      - try_acquire() is non-blocking: it returns False when the pool is
        saturated so callers can shed load (HTTP 503) instead of queueing
        unboundedly.
      - Thread-safe; the counter is shared by every DoH request task.
    """

    def __init__(self, max_concurrent: int) -> None:
        self._max_concurrent = max(1, int(max_concurrent))
        self._lock = threading.Lock()
        self._inflight = 0

    @property
    def max_concurrent(self) -> int:
        """Brief: Positive concurrency bound for the offload pool."""
        return self._max_concurrent

    @property
    def inflight(self) -> int:
        """Brief: Current number of reserved resolver slots."""
        with self._lock:
            return self._inflight

    def try_acquire(self) -> bool:
        """Brief: Reserve a resolver slot; False when the pool is saturated.

        Inputs:
          - None.

        Outputs:
          - bool: True when a slot was reserved, False at saturation.
        """
        with self._lock:
            if self._inflight >= self._max_concurrent:
                return False
            self._inflight += 1
            return True

    def release(self) -> None:
        """Brief: Free a previously reserved resolver slot.

        Inputs:
          - None.

        Outputs:
          - None.
        """
        with self._lock:
            self._inflight = max(0, self._inflight - 1)


def _call_resolver_sync(
    resolver: Callable[[bytes, str], bytes], query: bytes, client_ip: str
) -> bytes:
    """Brief: Invoke the resolver with keyword args for thread offloading.

    Inputs:
      - resolver: Callable (query_bytes, client_ip) -> response_bytes.
      - query: DNS request wire bytes.
      - client_ip: Source IP string.

    Outputs:
      - bytes: Resolver response (empty when the resolver drops/timeouts).

    Notes:
      - Thin wrapper so anyio.to_thread.run_sync can pass positional args;
        doh_logic.call_resolver takes keyword arguments.
    """
    return _logic.call_resolver(resolver, query=query, client_ip=client_ip)


def _build_doh_uvicorn_config(
    *,
    uvicorn_module: Any,
    app: Any,
    host: str,
    port: int,
    ssl_cert: str | None,
    ssl_key: str | None,
) -> Any:
    """Brief: Build uvicorn.Config for DoH with transport hardening knobs.

    Inputs:
      - uvicorn_module: Imported uvicorn module exposing Config.
      - app: FastAPI app instance.
      - host: Listen host.
      - port: Listen port.
      - ssl_cert: Optional TLS cert path.
      - ssl_key: Optional TLS key path.

    Outputs:
      - uvicorn.Config instance.
    """

    config_kwargs: dict[str, Any] = {
        "app": app,
        "host": host,
        "port": port,
        "log_level": "warning",
        "ssl_certfile": ssl_cert,
        "ssl_keyfile": ssl_key,
    }
    params: Mapping[str, inspect.Parameter]
    try:
        params = inspect.signature(uvicorn_module.Config).parameters
    except Exception as exc:
        logger.debug("uvicorn Config signature probe failed: %s", exc, exc_info=True)
        params = {}

    limit_concurrency = _derive_doh_uvicorn_limit_concurrency()
    backlog = max(64, min(2048, int(limit_concurrency)))

    if "limit_concurrency" in params:
        config_kwargs["limit_concurrency"] = int(limit_concurrency)
    if "backlog" in params:
        config_kwargs["backlog"] = int(backlog)
    if "timeout_keep_alive" in params:
        config_kwargs["timeout_keep_alive"] = 5

    logger.info(
        "DoH uvicorn limits: limit_concurrency=%s backlog=%s timeout_keep_alive=%s soft_nofile=%s",
        config_kwargs.get("limit_concurrency", "default"),
        config_kwargs.get("backlog", "default"),
        config_kwargs.get("timeout_keep_alive", "default"),
        _get_soft_nofile_limit(),
    )
    return uvicorn_module.Config(**config_kwargs)


def _b64url_decode_nopad(s: str) -> bytes:
    """Brief: Decode base64url without padding.

    Inputs:
      - s: base64url string without '='

    Outputs:
      - bytes: decoded binary

    Example:
      >>> _b64url_decode_nopad('AQI')
      b'\x01\x02'
    """

    # Preserve existing error semantics for tests that assert ValueError.
    if not isinstance(s, str):
        raise ValueError("input must be str")  # noqa: TRY004
    return _logic.b64url_decode_nopad(s)


def create_doh_app(
    resolver: Callable[[bytes, str], bytes],
) -> Any:
    """
    Brief: Create FastAPI app implementing RFC 8484 DoH endpoints.

    Inputs:
    - resolver: callable (query_bytes, client_ip) -> response_bytes

    Outputs:
    - FastAPI application that serves /dns-query via GET and POST.

    Example:
      >>> def _echo(q: bytes, ip: str) -> bytes: return q
      >>> app = create_doh_app(_echo)
    """

    try:
        from fastapi import FastAPI, HTTPException, Request, Response, status
    except Exception as exc:  # pragma: no cover
        raise RuntimeError(
            "FastAPI is required for the DoH server. Install fastapi or disable server.listen.doh."
        ) from exc

    # anyio ships with starlette (a hard fastapi dependency); it provides the
    # bounded thread offload below so resolver work never runs on the event loop.
    try:
        import anyio
    except Exception as exc:  # pragma: no cover - defensive: fastapi implies anyio
        raise RuntimeError(
            "anyio is required for the DoH server. Install fastapi or disable server.listen.doh."
        ) from exc

    # Docs/OpenAPI are off by default; production DoH should not expose schema UI.
    app = FastAPI(
        title="Foghorn DoH",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    # The synchronous resolver must not run on the event loop: a cache-miss
    # query would stall every other DoH request. Offload it to a bounded
    # worker pool and shed load with 503 when the pool is saturated instead
    # of queueing unboundedly.
    pool = _BoundedResolverOffload(_derive_doh_resolver_pool_size())
    resolver_limiter = anyio.CapacityLimiter(pool.max_concurrent)
    app.state.doh_resolver_pool = pool
    logger.info(
        "DoH resolver offload pool: max_concurrent=%d soft_nofile=%s",
        pool.max_concurrent,
        _get_soft_nofile_limit(),
    )

    @app.get("/dns-query")
    async def doh_get(request: Request) -> Response:
        """
        Brief: Handle GET /dns-query?dns=<base64url>.

        Inputs:
        - request: FastAPI Request

        Outputs:
        - Response with application/dns-message body on success.
        """
        from foghorn.security_limits import MAX_DOH_QUERY_PARAM_BYTES

        dns_param = request.query_params.get("dns")
        try:
            qbytes = _logic.parse_doh_get_dns_param(
                dns_param,
                decoder=_b64url_decode_nopad,
                max_decoded_bytes=int(MAX_DOH_QUERY_PARAM_BYTES),
            )
        except _logic.DohLogicError as exc:
            raise HTTPException(status_code=int(getattr(exc, "status_code", 400) or 400))
        # Resolve using the provided resolver, offloaded to a bounded worker
        # pool so the event loop stays responsive under cache misses. Saturation
        # sheds load with 503 instead of queueing unboundedly.
        client_ip = request.client.host if request.client else "0.0.0.0"
        if not pool.try_acquire():
            logger.debug("DoH resolver pool saturated; shedding GET with 503")
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE)
        try:
            resp = await anyio.to_thread.run_sync(
                _call_resolver_sync,
                resolver,
                qbytes,
                client_ip,
                limiter=resolver_limiter,
            )
        except Exception:
            logger.exception("resolver raised")
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST)
        finally:
            pool.release()
        # Interpret an empty response as an explicit drop/timeout request from
        # the shared resolver. For DoH we surface this as an HTTP 504 so that
        # callers can distinguish it from protocol errors while still getting a
        # well-formed HTTP response.
        if not resp:
            raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT)
        return Response(content=resp, media_type=_DNS_CT, headers={"Connection": "close"})

    @app.post("/dns-query")
    async def doh_post(request: Request) -> Response:
        """
        Brief: Handle POST /dns-query with Content-Type: application/dns-message.

        Inputs:
        - request: FastAPI Request

        Outputs:
        - Response with application/dns-message body on success.
        """
        from foghorn.security_limits import MAX_DOH_DNS_MESSAGE_BYTES

        ctype = request.headers.get("content-type", "")
        try:
            _logic.validate_doh_post_content_type(ctype, dns_ct=_DNS_CT)
        except _logic.DohLogicError:
            raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE)

        try:
            content_length = request.headers.get("content-length")
            if content_length is not None and int(content_length) > int(MAX_DOH_DNS_MESSAGE_BYTES):
                raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
        except ValueError:
            # Invalid content-length; treat as bad request.
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST)

        try:
            body = await read_async_body_with_limit(
                request.stream(),
                max_bytes=int(MAX_DOH_DNS_MESSAGE_BYTES),
            )
        except RequestBodyTooLargeError:
            raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
        if len(body) > int(MAX_DOH_DNS_MESSAGE_BYTES):
            raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
        # Same bounded offload as doh_get: resolver work never runs on the
        # event loop, and saturation sheds load with 503 instead of queueing.
        client_ip = request.client.host if request.client else "0.0.0.0"
        if not pool.try_acquire():
            logger.debug("DoH resolver pool saturated; shedding POST with 503")
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE)
        try:
            resp = await anyio.to_thread.run_sync(
                _call_resolver_sync,
                resolver,
                body,
                client_ip,
                limiter=resolver_limiter,
            )
        except Exception:
            logger.exception("resolver raised")
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST)
        finally:
            pool.release()
        # Empty response -> explicit drop/timeout from resolver; return HTTP
        # 504 so DoH clients can treat this as a timeout-equivalent condition.
        if not resp:
            raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT)
        return Response(content=resp, media_type=_DNS_CT, headers={"Connection": "close"})

    return app


class DoHServerHandle:
    """Brief: Handle for a background DoH server thread.

    Inputs (constructor):
    - thread: Thread object running the HTTP/uvicorn server loop.
    - server: Optional server instance with shutdown/server_close methods.

    Outputs:
    - DoHServerHandle with is_running() and stop().

    Example:
      >>> # typically created by start_doh_server()
    """

    def __init__(self, thread: threading.Thread, server: Any | None = None) -> None:
        self._thread = thread
        self._server = server

    def is_running(self) -> bool:
        """Brief: Return True if thread is alive.

        Inputs: None
        Outputs: bool
        """
        return self._thread.is_alive()

    def stop(self, timeout: float = 5.0) -> None:
        """Brief: Best-effort stop; shuts down server if possible and waits for thread.

        Inputs:
        - timeout: seconds to wait
        Outputs: None
        """
        try:
            if self._server is not None:
                try:
                    # Graceful shutdown for threaded HTTP servers.
                    shutdown = getattr(self._server, "shutdown", None)
                    if callable(shutdown):
                        shutdown()
                    close = getattr(self._server, "server_close", None)
                    if callable(close):
                        close()
                except Exception:
                    logger.exception("Error while shutting down DoH server instance")
            self._thread.join(timeout=timeout)
        except Exception:
            logger.exception("Error while stopping DoH thread")


def start_doh_server(
    host: str,
    port: int,
    resolver: Callable[[bytes, str], bytes],
    *,
    cert_file: str | None = None,
    key_file: str | None = None,
) -> DoHServerHandle:
    """Brief: Start the uvicorn-based DoH server (asyncio only).

    Inputs:
    - host: listen address
    - port: listen port
    - resolver: callable (query_bytes, client_ip) -> response_bytes
    - cert_file: optional TLS certificate path
    - key_file: optional TLS key path

    Outputs:
    - DoHServerHandle for the running uvicorn server.

    Notes:
    - uvicorn/FastAPI are hard requirements: missing dependencies or a broken
      asyncio runtime raise so the caller fails startup with a clear operator
      message. There is no threaded fallback.
    - Without cert_file/key_file the listener serves plaintext HTTP and logs
      a startup warning; configure TLS material for DNS-over-HTTPS.

    Example:
      >>> handle = start_doh_server('127.0.0.1', 8153, lambda q, ip: q)
    """
    # Fail fast when asyncio cannot create its self-pipe (e.g., restricted
    # containers or seccomp profiles); threaded DoH servers have been removed.
    try:
        import asyncio

        loop = asyncio.new_event_loop()
        loop.close()
    except PermissionError as exc:
        raise RuntimeError(
            "Asyncio loop creation failed for DoH; Foghorn requires asyncio and no "
            f"longer supports threaded DoH servers ({exc})"
        ) from exc

    import uvicorn

    app = create_doh_app(resolver)

    ssl_cert = cert_file or None
    ssl_key = key_file or None
    if not ssl_cert or not ssl_key:
        # "DoH" without TLS material is plaintext HTTP; never let that be
        # silent (F-MEDIUM-9). main.py adds a second warning for non-loopback
        # binds; this one is unconditional so loopback binds are not silent.
        logger.warning(
            "DoH listener %s:%d has no TLS certificate/key configured; serving "
            "plaintext HTTP — DNS queries and responses cross the network "
            "unencrypted. Configure cert_file/key_file for DNS-over-HTTPS; "
            "plaintext is only acceptable on a loopback bind",
            host,
            port,
        )

    config = _build_doh_uvicorn_config(
        uvicorn_module=uvicorn,
        app=app,
        host=host,
        port=port,
        ssl_cert=ssl_cert,
        ssl_key=ssl_key,
    )
    server = uvicorn.Server(config)

    import threading as _threading

    def _runner() -> None:
        try:
            server.run()
        except (
            Exception
        ):  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
            logger.exception("Unhandled exception in DoH server thread")

    thread = _threading.Thread(target=_runner, name="foghorn-doh", daemon=True)
    thread.start()
    logger.info("Started DoH server on %s:%d", host, port)
    return DoHServerHandle(thread)
