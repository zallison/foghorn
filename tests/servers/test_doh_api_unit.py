"""
Brief: Unit tests for internal behaviors of foghorn.api.doh_api.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import base64
import subprocess
from io import BytesIO
from typing import Any

import pytest

try:  # FastAPI is an optional dependency; skip these tests if unavailable.
    from fastapi.testclient import TestClient
except (
    ModuleNotFoundError
):  # pragma: no cover - environment-dependent optional dependency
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


def test_threaded_doh_docs_and_openapi_paths_return_404() -> None:
    """Brief: Threaded DoH handler does not serve docs/OpenAPI paths.

    Inputs:
      - None

    Outputs:
      - None; asserts /docs and /openapi.json yield 404 via _send_empty.
    """

    for path in ("/docs", "/openapi.json", "/docs/oauth2-redirect", "/redoc"):
        handler = doh_api._ThreadedDoHRequestHandler.__new__(
            doh_api._ThreadedDoHRequestHandler
        )
        handler.path = path  # type: ignore[assignment]
        called: list[int] = []

        def fake_send_empty(status: int, _called: list[int] = called) -> None:
            _called.append(status)

        handler._send_empty = fake_send_empty  # type: ignore[assignment]
        handler.do_GET()
        assert called == [404], path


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

    def bad_resolver(
        q: bytes, client_ip: str
    ) -> bytes:  # pragma: no cover - exercised via handler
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

    def bad_resolver(
        q: bytes, client_ip: str
    ) -> bytes:  # pragma: no cover - exercised via handler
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


def test_threaded_client_ip_fallback_to_default() -> None:
    """Brief: _ThreadedDoHRequestHandler._client_ip falls back to 0.0.0.0.

    Inputs:
      - None

    Outputs:
      - Returns "0.0.0.0" when client_address is missing or not a tuple.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )
    handler.client_address = None  # type: ignore[assignment]
    assert handler._client_ip() == "0.0.0.0"


def test_threaded_send_empty_delegates_to_send_bytes() -> None:
    """Brief: _send_empty uses _send_bytes with expected arguments.

    Inputs:
      - None

    Outputs:
      - _send_bytes called with status, empty body, and text/plain content-type.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )
    captured: dict[str, Any] = {}

    def fake_send_bytes(status: int, body: bytes, ctype: str) -> None:
        captured["args"] = (status, body, ctype)

    handler._send_bytes = fake_send_bytes  # type: ignore[assignment]

    handler._send_empty(418)
    assert captured["args"] == (418, b"", "text/plain; charset=utf-8")


def test_threaded_get_non_doh_path_404() -> None:
    """Brief: do_GET sends 404 when path is not /dns-query.

    Inputs:
      - None

    Outputs:
      - _send_empty called with 404.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )
    handler.path = "/not-dns"  # type: ignore[assignment]
    called: list[int] = []

    def fake_send_empty(status: int) -> None:
        called.append(status)

    handler._send_empty = fake_send_empty  # type: ignore[assignment]

    handler.do_GET()
    assert called == [404]


def test_threaded_get_missing_dns_param_400() -> None:
    """Brief: do_GET sends 400 when dns query param is missing.

    Inputs:
      - None

    Outputs:
      - _send_empty called with 400.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )
    handler.path = "/dns-query?foo=bar"  # type: ignore[assignment]
    called: list[int] = []

    def fake_send_empty(status: int) -> None:
        called.append(status)

    handler._send_empty = fake_send_empty  # type: ignore[assignment]

    handler.do_GET()
    assert called == [400]


def test_threaded_get_bad_base64_400(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: do_GET sends 400 when base64 decoding fails.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - _send_empty called with 400.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )
    handler.path = "/dns-query?dns=ignored"  # type: ignore[assignment]

    def boom_decode(s: str) -> bytes:  # pragma: no cover - exercised via handler
        raise ValueError("bad b64")

    monkeypatch.setattr(doh_api, "_b64url_decode_nopad", boom_decode)

    called: list[int] = []

    def fake_send_empty(status: int) -> None:
        called.append(status)

    handler._send_empty = fake_send_empty  # type: ignore[assignment]

    handler.do_GET()
    assert called == [400]


def test_threaded_get_resolver_exception_400() -> None:
    """Brief: do_GET sends 400 when resolver raises.

    Inputs:
      - None

    Outputs:
      - _send_empty called with 400.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )

    query = bytes(DNSRecord.question("example.com", "A").pack())
    s = base64.urlsafe_b64encode(query).decode("ascii").rstrip("=")
    handler.path = f"/dns-query?dns={s}"  # type: ignore[assignment]

    def fake_client_ip() -> str:
        return "127.0.0.1"

    def bad_resolver(
        q: bytes, client_ip: str
    ) -> bytes:  # pragma: no cover - exercised via handler
        raise RuntimeError("resolver boom")

    called: list[int] = []

    def fake_send_empty(status: int) -> None:
        called.append(status)

    handler._client_ip = fake_client_ip  # type: ignore[assignment]
    handler._send_empty = fake_send_empty  # type: ignore[assignment]
    handler.resolver = bad_resolver  # type: ignore[assignment]

    handler.do_GET()
    assert called == [400]


def test_threaded_post_non_doh_path_404() -> None:
    """Brief: do_POST sends 404 when path is not /dns-query.

    Inputs:
      - None

    Outputs:
      - _send_empty called with 404.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )
    handler.path = "/other"  # type: ignore[assignment]
    called: list[int] = []

    def fake_send_empty(status: int) -> None:
        called.append(status)

    handler._send_empty = fake_send_empty  # type: ignore[assignment]

    handler.do_POST()
    assert called == [404]


def test_threaded_post_wrong_content_type_415() -> None:
    """Brief: do_POST sends 415 when Content-Type is not application/dns-message.

    Inputs:
      - None

    Outputs:
      - _send_empty called with 415.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )
    handler.path = "/dns-query"  # type: ignore[assignment]
    handler.headers = {"Content-Type": "text/plain"}  # type: ignore[assignment]
    called: list[int] = []

    def fake_send_empty(status: int) -> None:
        called.append(status)

    handler._send_empty = fake_send_empty  # type: ignore[assignment]

    handler.do_POST()
    assert called == [415]


def test_threaded_post_content_length_valueerror_uses_zero_and_rejects() -> None:
    """Brief: do_POST treats invalid Content-Length as 0 then rejects empty body.

    Inputs:
      - None

    Outputs:
      - HTTP 400 from shared query validation (empty body is unparseable DNS).
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )
    handler.path = "/dns-query"  # type: ignore[assignment]
    handler.headers = {
        "Content-Type": "application/dns-message",
        "Content-Length": "not-an-int",
    }  # type: ignore[assignment]
    handler.rfile = BytesIO(b"ignored-body")  # type: ignore[assignment]

    def fake_client_ip() -> str:
        return "127.0.0.1"

    called: list[int] = []
    seen_resolver: dict[str, Any] = {}

    def fake_send_empty(status: int) -> None:
        called.append(status)

    def good_resolver(
        body: bytes, client_ip: str
    ) -> bytes:  # pragma: no cover - must not run
        seen_resolver["args"] = (body, client_ip)
        return b"ok"

    handler._client_ip = fake_client_ip  # type: ignore[assignment]
    handler._send_empty = fake_send_empty  # type: ignore[assignment]
    handler.resolver = good_resolver  # type: ignore[assignment]

    handler.do_POST()

    assert seen_resolver == {}
    assert called == [400]


def test_threaded_post_resolver_exception_400() -> None:
    """Brief: do_POST sends 400 when resolver raises.

    Inputs:
      - None

    Outputs:
      - _send_empty called with 400.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )
    handler.path = "/dns-query"  # type: ignore[assignment]
    handler.headers = {
        "Content-Type": "application/dns-message",
        "Content-Length": "0",
    }  # type: ignore[assignment]
    handler.rfile = BytesIO(b"")  # type: ignore[assignment]

    def fake_client_ip() -> str:
        return "127.0.0.1"

    def bad_resolver(
        body: bytes, client_ip: str
    ) -> bytes:  # pragma: no cover - exercised via handler
        raise RuntimeError("resolver boom")

    called: list[int] = []

    def fake_send_empty(status: int) -> None:
        called.append(status)

    handler._client_ip = fake_client_ip  # type: ignore[assignment]
    handler._send_empty = fake_send_empty  # type: ignore[assignment]
    handler.resolver = bad_resolver  # type: ignore[assignment]

    handler.do_POST()
    assert called == [400]


def test_threaded_log_message_handles_bad_format() -> None:
    """Brief: log_message falls back to raw format string if formatting fails.

    Inputs:
      - None

    Outputs:
      - Logger.info called with original format string when % formatting fails.
    """

    original_logger = doh_api.logger

    class DummyLogger:
        def __init__(self) -> None:
            self.records: list[tuple[str, tuple[Any, ...]]] = []

        def info(self, fmt: str, *args: Any) -> None:
            self.records.append((fmt, args))

    dummy = DummyLogger()
    doh_api.logger = dummy
    try:
        handler = doh_api._ThreadedDoHRequestHandler.__new__(
            doh_api._ThreadedDoHRequestHandler
        )
        handler.log_message("%s %s", "only-one-arg")
    finally:
        doh_api.logger = original_logger

    assert dummy.records
    fmt, args = dummy.records[0]
    assert fmt == "DoH HTTP: %s"
    assert args[0] == "%s %s"


def test_threaded_get_empty_resolver_response_504() -> None:
    """Brief: do_GET sends 504 when resolver returns an empty response.

    Inputs:
      - None

    Outputs:
      - _send_empty called with 504.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )

    query = bytes(DNSRecord.question("example.com", "A").pack())
    s = base64.urlsafe_b64encode(query).decode("ascii").rstrip("=")
    handler.path = f"/dns-query?dns={s}"  # type: ignore[assignment]

    def fake_client_ip() -> str:
        return "127.0.0.1"

    def empty_resolver(
        q: bytes, client_ip: str
    ) -> bytes:  # pragma: no cover - exercised via handler
        return b""

    called: list[int] = []

    def fake_send_empty(status: int) -> None:
        called.append(status)

    handler._client_ip = fake_client_ip  # type: ignore[assignment]
    handler._send_empty = fake_send_empty  # type: ignore[assignment]
    handler.resolver = empty_resolver  # type: ignore[assignment]

    handler.do_GET()
    assert called == [504]


def test_threaded_post_empty_resolver_response_504() -> None:
    """Brief: do_POST sends 504 when resolver returns an empty response.

    Inputs:
      - None

    Outputs:
      - _send_empty called with 504.
    """

    handler = doh_api._ThreadedDoHRequestHandler.__new__(
        doh_api._ThreadedDoHRequestHandler
    )
    body = bytes(DNSRecord.question("example.com", "A").pack())
    handler.path = "/dns-query"  # type: ignore[assignment]
    handler.headers = {
        "Content-Type": "application/dns-message",
        "Content-Length": str(len(body)),
    }  # type: ignore[assignment]
    handler.rfile = BytesIO(body)  # type: ignore[assignment]

    def fake_client_ip() -> str:
        return "127.0.0.1"

    def empty_resolver(
        body: bytes, client_ip: str
    ) -> bytes:  # pragma: no cover - exercised via handler
        return b""

    called: list[int] = []

    def fake_send_empty(status: int) -> None:
        called.append(status)

    handler._client_ip = fake_client_ip  # type: ignore[assignment]
    handler._send_empty = fake_send_empty  # type: ignore[assignment]
    handler.resolver = empty_resolver  # type: ignore[assignment]

    handler.do_POST()
    assert called == [504]


@pytest.fixture(scope="module")
def selfsigned(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, str]:
    """Brief: Create a short-lived self-signed certificate/key pair for TLS tests.

    Inputs:
      - tmp_path_factory: pytest fixture to create temporary paths.

    Outputs:
      - Tuple of (cert_path, key_path) as strings.
    """

    tmp = tmp_path_factory.mktemp("doh_api_tls")
    cert = tmp / "cert.pem"
    key = tmp / "key.pem"
    try:
        subprocess.check_call(
            [
                "openssl",
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-subj",
                "/CN=localhost",
                "-days",
                "1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pytest.skip("openssl not available for doh_api TLS tests")

    return str(cert), str(key)


def test_start_doh_server_threaded_with_tls(selfsigned: tuple[str, str]) -> None:
    """Brief: _start_doh_server_threaded configures TLS and returns running handle.

    Inputs:
      - selfsigned: (cert_path, key_path) fixture for TLS.

    Outputs:
      - DoHServerHandle with a live thread that can be stopped.
    """

    cert_path, key_path = selfsigned

    def echo_resolver(
        q: bytes, client_ip: str
    ) -> bytes:  # pragma: no cover - exercised via server
        return q

    handle = doh_api._start_doh_server_threaded(
        host="127.0.0.1",
        port=0,
        resolver=echo_resolver,
        cert_file=cert_path,
        key_file=key_path,
    )
    assert handle is not None
    assert isinstance(handle, doh_api.DoHServerHandle)
    assert handle.is_running()
    handle.stop(timeout=0.5)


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

        def info(
            self, msg: str, *args: Any
        ) -> None:  # pragma: no cover - not used here
            return

    dummy_logger = DummyLogger()
    doh_api.logger = dummy_logger
    try:
        handle = doh_api.DoHServerHandle(DummyThread(), server=BadServer())
        handle.stop(timeout=0.1)
    finally:
        doh_api.logger = original_logger

    assert any(
        "Error while shutting down DoH server instance" in m
        for m in dummy_logger.exceptions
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

        def info(
            self, msg: str, *args: Any
        ) -> None:  # pragma: no cover - not used here
            return

    dummy_logger = DummyLogger()
    doh_api.logger = dummy_logger
    try:
        handle = doh_api.DoHServerHandle(BadThread(), server=None)
        handle.stop(timeout=0.1)
    finally:
        doh_api.logger = original_logger

    assert any("Error while stopping DoH thread" in m for m in dummy_logger.exceptions)


def test_start_doh_server_handles_generic_asyncio_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: start_doh_server handles generic asyncio exceptions and still attempts startup.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - start_doh_server returns a handle or None without raising.
    """

    import asyncio

    def boom_new_event_loop() -> asyncio.AbstractEventLoop:  # type: ignore[override]
        raise RuntimeError("boom")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_event_loop)

    def echo_resolver(
        q: bytes, client_ip: str
    ) -> bytes:  # pragma: no cover - exercised via server
        return q

    handle = doh_api.start_doh_server("127.0.0.1", 0, echo_resolver)

    # Depending on environment this may choose uvicorn or fall back to threaded HTTP.
    if isinstance(handle, doh_api.DoHServerHandle):
        handle.stop(timeout=0.5)


def test_start_doh_server_disables_threaded_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: start_doh_server returns None when threaded fallback is disabled.

    Inputs:
      - monkeypatch: forces asyncio.new_event_loop() to raise PermissionError.

    Outputs:
      - None; asserts the starter returns None when allow_threaded_fallback=false.
    """

    import asyncio

    def boom_new_event_loop() -> asyncio.AbstractEventLoop:  # type: ignore[override]
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_event_loop)

    def echo_resolver(q: bytes, client_ip: str) -> bytes:
        return q

    handle = doh_api.start_doh_server(
        "127.0.0.1",
        0,
        echo_resolver,
        allow_threaded_fallback=False,
    )

    assert handle is None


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
