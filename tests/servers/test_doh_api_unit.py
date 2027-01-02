"""
Brief: Unit tests for internal behaviors of foghorn.api.doh_api.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import base64
from typing import Any

import pytest

try:  # FastAPI is an optional dependency; skip these tests if unavailable.
    from fastapi.testclient import TestClient
except ModuleNotFoundError:  # pragma: no cover - environment-dependent optional dependency
    TestClient = None
    pytest.skip(
        "fastapi not installed; skipping DoH FastAPI unit tests",
        allow_module_level=True,
    )

from dnslib import DNSRecord

from foghorn.servers import doh_api


def test_b64url_decode_nopad_non_str_raises_valueerror() -> None:
    """Brief: Ensure _b64url_decode_nopad rejects non-str input.

    Inputs:
      - None

    Outputs:
      - Raises ValueError when input is not a str.
    """

    with pytest.raises(ValueError):
        doh_api._b64url_decode_nopad(b"not-a-string")  # type: ignore[arg-type]


def test_create_doh_app_defaults_hide_docs_and_openapi() -> None:
    """Brief: Default create_doh_app does not expose docs/OpenAPI/ReDoc routes.

    Inputs:
      - None

    Outputs:
      - None; asserts /docs, /redoc, and /openapi.json return 404.
    """

    app = doh_api.create_doh_app(lambda q, ip: q)
    client = TestClient(app)

    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_doh_get_bad_base64_returns_400(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: GET /dns-query returns 400 when base64 decode fails.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - Response status 400 from FastAPI doh_get handler.
    """

    def boom_decode(s: str) -> bytes:  # pragma: no cover - exercised via handler
        raise ValueError("bad b64")

    monkeypatch.setattr(doh_api, "_b64url_decode_nopad", boom_decode)

    app = doh_api.create_doh_app(lambda q, ip: q)
    client = TestClient(app)

    resp = client.get("/dns-query", params={"dns": "ignored"})
    assert resp.status_code == 400


def test_doh_get_resolver_exception_returns_400() -> None:
    """Brief: GET /dns-query returns 400 when resolver raises.

    Inputs:
      - None

    Outputs:
      - Response status 400 from FastAPI doh_get handler.
    """

    def bad_resolver(q: bytes, client_ip: str) -> bytes:  # pragma: no cover - exercised via handler
        raise RuntimeError("resolver boom")

    app = doh_api.create_doh_app(bad_resolver)
    client = TestClient(app)

    query = b"\x01\x02test"
    s = base64.urlsafe_b64encode(query).decode("ascii").rstrip("=")
    resp = client.get("/dns-query", params={"dns": s})
    assert resp.status_code == 400


def test_doh_post_resolver_exception_returns_400() -> None:
    """Brief: POST /dns-query returns 400 when resolver raises.

    Inputs:
      - None

    Outputs:
      - Response status 400 from FastAPI doh_post handler.
    """

    def bad_resolver(q: bytes, client_ip: str) -> bytes:  # pragma: no cover - exercised via handler
        raise RuntimeError("resolver boom")

    app = doh_api.create_doh_app(bad_resolver)
    client = TestClient(app)

    resp = client.post(
        "/dns-query",
        data=b"\x00\x01body",
        headers={"Content-Type": "application/dns-message"},
    )
    assert resp.status_code == 400


def test_doh_get_oversized_param_returns_413(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: FastAPI DoH GET returns 413 when dns param decodes over limit.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts HTTP 413.

    Notes:
      - We avoid constructing a huge query string (which httpx may reject) by
        monkeypatching the base64 decoder to return an oversized decoded payload.
    """

    from foghorn.security_limits import MAX_DOH_QUERY_PARAM_BYTES

    def fake_decode(_s: str) -> bytes:
        return b"x" * (int(MAX_DOH_QUERY_PARAM_BYTES) + 1)

    monkeypatch.setattr(doh_api, "_b64url_decode_nopad", fake_decode)

    app = doh_api.create_doh_app(lambda q, ip: q)
    client = TestClient(app)

    resp = client.get("/dns-query", params={"dns": "small"})
    assert resp.status_code == 413


def test_doh_post_oversized_body_returns_413() -> None:
    """Brief: FastAPI DoH POST returns 413 when body exceeds MAX_DOH_DNS_MESSAGE_BYTES.

    Inputs:
      - None.

    Outputs:
      - None; asserts HTTP 413.
    """

    from foghorn.security_limits import MAX_DOH_DNS_MESSAGE_BYTES

    app = doh_api.create_doh_app(lambda q, ip: q)
    client = TestClient(app)

    body = b"x" * (int(MAX_DOH_DNS_MESSAGE_BYTES) + 1)
    resp = client.post(
        "/dns-query",
        data=body,
        headers={"Content-Type": "application/dns-message"},
    )
    assert resp.status_code == 413


def test_doh_post_uses_streaming_reader_not_request_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: DoH POST must not call Request.body() while parsing dns-message payloads.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts /dns-query POST still succeeds when Request.body() is disabled.
    """

    from starlette.requests import Request as StarletteRequest

    async def _boom_body(_self) -> bytes:  # pragma: no cover - invoked on regressions
        raise AssertionError("request.body() should not be called in DoH POST parser")

    monkeypatch.setattr(StarletteRequest, "body", _boom_body)

    app = doh_api.create_doh_app(lambda q, ip: b"\x90\x91")
    client = TestClient(app)

    # Body must be a parseable DNS question so shared query validation passes;
    # this test only asserts the transport path avoids Request.body().
    body = bytes(DNSRecord.question("example.com", "A").pack())
    resp = client.post(
        "/dns-query",
        content=body,
        headers={"Content-Type": "application/dns-message"},
    )
    assert resp.status_code == 200
    assert resp.content == b"\x90\x91"


def test_doh_get_non_doh_path_returns_404() -> None:
    """Brief: FastAPI DoH app returns 404 for non-DoH GET paths.

    Inputs:
      - None

    Outputs:
      - Response status 404 from FastAPI routing.
    """

    app = doh_api.create_doh_app(lambda q, ip: q)
    client = TestClient(app)

    assert client.get("/other").status_code == 404


def test_doh_get_missing_dns_param_returns_400() -> None:
    """Brief: GET /dns-query without a dns parameter returns 400.

    Inputs:
      - None

    Outputs:
      - Response status 400 from FastAPI doh_get handler.
    """

    app = doh_api.create_doh_app(lambda q, ip: q)
    client = TestClient(app)

    assert client.get("/dns-query").status_code == 400


def test_doh_post_non_doh_path_returns_404() -> None:
    """Brief: FastAPI DoH app returns 404 for non-DoH POST paths.

    Inputs:
      - None

    Outputs:
      - Response status 404 from FastAPI routing.
    """

    app = doh_api.create_doh_app(lambda q, ip: q)
    client = TestClient(app)

    assert client.post("/other", content=b"").status_code == 404


def test_doh_post_wrong_content_type_returns_415() -> None:
    """Brief: POST /dns-query with a wrong Content-Type returns 415.

    Inputs:
      - None

    Outputs:
      - Response status 415 from FastAPI doh_post handler.
    """

    app = doh_api.create_doh_app(lambda q, ip: q)
    client = TestClient(app)

    resp = client.post(
        "/dns-query",
        data=b"\x00\x01body",
        headers={"Content-Type": "application/json"},
    )
    assert resp.status_code == 415


def test_doh_post_empty_resolver_response_returns_504() -> None:
    """Brief: POST /dns-query maps an empty resolver response to 504.

    Inputs:
      - Resolver returns b"" for the POST path.

    Outputs:
      - Response status 504 from FastAPI doh_post handler.
    """

    app = doh_api.create_doh_app(lambda q, ip: b"")
    client = TestClient(app)

    resp = client.post(
        "/dns-query",
        data=bytes(DNSRecord.question("example.com", "A").pack()),
        headers={"Content-Type": "application/dns-message"},
    )
    assert resp.status_code == 504


def test_doh_server_handle_stop_logs_on_server_shutdown_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: DoHServerHandle.stop logs when underlying server shutdown raises.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - logger.exception called for server shutdown error, and join still occurs.
    """

    class DummyThread:
        def is_alive(self) -> bool:
            return True

        def join(self, timeout: float | None = None) -> None:
            return

    class BadServer:
        def shutdown(self) -> None:
            raise RuntimeError("shutdown boom")

        def server_close(self) -> None:
            return

    original_logger = doh_api.logger

    class DummyLogger:
        def __init__(self) -> None:
            self.exceptions: list[str] = []

        def exception(self, msg: str, *args: Any) -> None:
            self.exceptions.append(msg)

        def info(self, msg: str, *args: Any) -> None:  # pragma: no cover - not used here
            return

    dummy_logger = DummyLogger()
    doh_api.logger = dummy_logger
    try:
        handle = doh_api.DoHServerHandle(DummyThread(), server=BadServer())
        handle.stop(timeout=0.1)
    finally:
        doh_api.logger = original_logger

    assert any(
        "Error while shutting down DoH server instance" in m for m in dummy_logger.exceptions
    )


def test_doh_server_handle_stop_logs_on_thread_join_error() -> None:
    """Brief: DoHServerHandle.stop logs when thread.join raises.

    Inputs:
      - None

    Outputs:
      - logger.exception called for thread stopping error.
    """

    class BadThread:
        def is_alive(self) -> bool:
            return True

        def join(self, timeout: float | None = None) -> None:
            raise RuntimeError("join boom")

    original_logger = doh_api.logger

    class DummyLogger:
        def __init__(self) -> None:
            self.exceptions: list[str] = []

        def exception(self, msg: str, *args: Any) -> None:
            self.exceptions.append(msg)

        def info(self, msg: str, *args: Any) -> None:  # pragma: no cover - not used here
            return

    dummy_logger = DummyLogger()
    doh_api.logger = dummy_logger
    try:
        handle = doh_api.DoHServerHandle(BadThread(), server=None)
        handle.stop(timeout=0.1)
    finally:
        doh_api.logger = original_logger

    assert any("Error while stopping DoH thread" in m for m in dummy_logger.exceptions)


def test_start_doh_server_generic_asyncio_error_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: start_doh_server propagates non-PermissionError asyncio failures.

    Inputs:
      - monkeypatch: forces asyncio.new_event_loop() to raise RuntimeError.

    Outputs:
      - start_doh_server raises RuntimeError; there is no threaded fallback.
    """

    import asyncio

    def boom_new_event_loop() -> asyncio.AbstractEventLoop:  # type: ignore[override]
        raise RuntimeError("boom")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_event_loop)

    def echo_resolver(q: bytes, client_ip: str) -> bytes:  # pragma: no cover - exercised via server
        return q

    with pytest.raises(RuntimeError, match="boom"):
        doh_api.start_doh_server("127.0.0.1", 0, echo_resolver)


def test_start_doh_server_permission_error_raises_runtime_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: start_doh_server raises RuntimeError when asyncio cannot start.

    Inputs:
      - monkeypatch: forces asyncio.new_event_loop() to raise PermissionError.

    Outputs:
      - RuntimeError; threaded DoH fallback is removed, so startup hard-fails.
    """

    import asyncio

    def boom_new_event_loop() -> asyncio.AbstractEventLoop:  # type: ignore[override]
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_event_loop)

    def echo_resolver(q: bytes, client_ip: str) -> bytes:
        return q

    with pytest.raises(RuntimeError, match="no longer supports threaded"):
        doh_api.start_doh_server("127.0.0.1", 0, echo_resolver)


def test_build_doh_uvicorn_config_applies_hardening_defaults() -> None:
    """Brief: DoH uvicorn config builder sets explicit concurrency/backlog/keepalive.

    Inputs:
      - None.

    Outputs:
      - None; asserts hardening fields are present and sane.
    """

    class DummyConfig:
        def __init__(
            self,
            app: Any,
            host: str,
            port: int,
            log_level: str,
            ssl_certfile: str | None = None,
            ssl_keyfile: str | None = None,
            limit_concurrency: int | None = None,
            backlog: int | None = None,
            timeout_keep_alive: int | None = None,
        ) -> None:
            self.kwargs = {
                "app": app,
                "host": host,
                "port": port,
                "log_level": log_level,
                "ssl_certfile": ssl_certfile,
                "ssl_keyfile": ssl_keyfile,
                "limit_concurrency": limit_concurrency,
                "backlog": backlog,
                "timeout_keep_alive": timeout_keep_alive,
            }

    dummy_uvicorn = type("DummyUvicorn", (), {"Config": DummyConfig})
    built = doh_api._build_doh_uvicorn_config(
        uvicorn_module=dummy_uvicorn,
        app=object(),
        host="127.0.0.1",
        port=8053,
        ssl_cert=None,
        ssl_key=None,
    )
    assert isinstance(built, DummyConfig)
    assert int(built.kwargs["limit_concurrency"] or 0) >= 64
    assert int(built.kwargs["backlog"] or 0) >= 64
    assert int(built.kwargs["timeout_keep_alive"] or 0) == 5


def _install_fake_uvicorn(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Replace uvicorn/app-build plumbing with inert fakes.

    Inputs:
      - monkeypatch: injects a fake uvicorn module and neutralizes app/config
        builders so start_doh_server runs without binding a port.

    Outputs:
      - None.
    """
    import sys
    import types

    class _FakeServer:
        def __init__(self, config: object) -> None:
            self.config = config

        def run(self) -> None:
            return None

    monkeypatch.setitem(
        sys.modules,
        "uvicorn",
        types.SimpleNamespace(Server=_FakeServer),
    )
    monkeypatch.setattr(doh_api, "create_doh_app", lambda resolver: object())
    monkeypatch.setattr(doh_api, "_build_doh_uvicorn_config", lambda **kwargs: object())


def test_start_doh_server_warns_without_tls_certs(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    """Brief: A certless DoH listener warns it serves plaintext HTTP.

    Inputs:
      - monkeypatch: inert uvicorn/app plumbing; caplog captures records.

    Outputs:
      - None; asserts an unconditional WARNING (loopback included) naming
        plaintext HTTP and the cert_file/key_file remedy.
    """
    import logging

    _install_fake_uvicorn(monkeypatch)

    with caplog.at_level(logging.WARNING, logger=doh_api.logger.name):
        handle = doh_api.start_doh_server("127.0.0.1", 0, lambda q, ip: q)
    handle.stop(timeout=0.1)
    messages = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("plaintext HTTP" in m and "cert_file" in m for m in messages)


def test_start_doh_server_silent_with_tls_certs(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    """Brief: A DoH listener with TLS material logs no plaintext warning.

    Inputs:
      - monkeypatch: inert uvicorn/app plumbing; caplog captures records.

    Outputs:
      - None; asserts no 'plaintext HTTP' warning when certs are configured.
    """
    import logging

    _install_fake_uvicorn(monkeypatch)

    with caplog.at_level(logging.WARNING, logger=doh_api.logger.name):
        handle = doh_api.start_doh_server(
            "127.0.0.1",
            0,
            lambda q, ip: q,
            cert_file="/tmp/doh-cert.pem",
            key_file="/tmp/doh-key.pem",
        )
    handle.stop(timeout=0.1)
    assert not any("plaintext HTTP" in r.getMessage() for r in caplog.records)
