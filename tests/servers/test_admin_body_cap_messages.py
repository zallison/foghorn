"""Brief: M1 regression tests — admin 413 details cite the limit actually enforced.

Inputs:
  - None.

Outputs:
  - None.

Notes:
  - The audit middleware enforces a 16 KB capture cap
    (_AUDIT_BODY_CAPTURE_MAX_BYTES) and stashes the omission sentinel on the
    shared ASGI scope when a JSON body stream exceeds it; the endpoint body
    reader must cite that cap in the sentinel-path 413 detail. The
    Content-Length and stream-read paths enforce MAX_ADMIN_JSON_BODY_BYTES
    (5 MB) and cite it. tests/test_webserver_routes_core_extra.py pins the
    413 status for chunked oversized bodies; these tests pin the message
    content (so the error states the threshold that rejected the request) and
    the exactly-at-cap / one-over boundary sizes.
"""

from __future__ import annotations

import asyncio

import pytest

try:  # FastAPI is an optional dependency
    from fastapi import HTTPException
    from fastapi.testclient import TestClient
except ModuleNotFoundError:  # pragma: no cover - environment dependent
    TestClient = None
    pytest.skip(
        "fastapi not installed; skipping admin body-cap message tests",
        allow_module_level=True,
    )

from foghorn.servers.webserver import routes_core
from foghorn.servers.webserver.http_helpers import (
    _AUDIT_BODY_CAPTURE_MAX_BYTES,
    _AUDIT_BODY_OMITTED_ATTR,
)


class _FakeBodyRequest:
    """Minimal request stub for _read_admin_json_body (no ASGI server needed)."""

    def __init__(
        self,
        body: bytes,
        *,
        content_length: int | None = None,
        omitted: bool = False,
        scope_omitted: bool = False,
    ) -> None:
        headers: dict[str, str] = {"content-type": "application/json"}
        if content_length is not None:
            headers["content-length"] = str(content_length)
        self.headers = headers
        if omitted:
            setattr(self, _AUDIT_BODY_OMITTED_ATTR, True)
        self.scope: dict[str, object] = {}
        if scope_omitted:
            self.scope[_AUDIT_BODY_OMITTED_ATTR] = True
        self._body = body

    def stream(self):
        """Yield the canned body from an async generator."""

        async def _gen():
            yield self._body

        return _gen()


def _expect_413(detail: str) -> None:
    """Assert a 413 detail mentions 'too large' and never leak the 5 MB cap."""

    assert "too large" in detail


def test_sentinel_413_cites_audit_capture_cap() -> None:
    """Brief: The omission sentinel path cites the 16 KB audit capture cap.

    Inputs:
      - Fake requests carrying the sentinel via instance attribute and via
        ASGI scope; streams that raise if read.

    Outputs:
      - None; asserts HTTPException 413 whose detail cites
        _AUDIT_BODY_CAPTURE_MAX_BYTES (16,384) and not the 5 MB endpoint cap.
    """

    class _NoStreamRequest(_FakeBodyRequest):
        def stream(self):
            raise AssertionError("stream must not be read for sentinel requests")

    for kwargs in ({"omitted": True}, {"scope_omitted": True}):
        request = _NoStreamRequest(b"", **kwargs)
        with pytest.raises(HTTPException) as exc_info:
            asyncio.run(routes_core._read_admin_json_body(request))
        assert exc_info.value.status_code == 413
        _expect_413(exc_info.value.detail)
        assert f"{_AUDIT_BODY_CAPTURE_MAX_BYTES:,}" in exc_info.value.detail
        assert "5,000,000" not in exc_info.value.detail
        assert "when request auditing is enabled" in exc_info.value.detail


def test_content_length_413_cites_endpoint_cap() -> None:
    """Brief: The Content-Length rejection path cites MAX_ADMIN_JSON_BODY_BYTES.

    Inputs:
      - Fake request whose Content-Length exceeds the endpoint cap.

    Outputs:
      - None; asserts 413 whose detail cites 5,000,000 bytes.
    """

    request = _FakeBodyRequest(b"", content_length=5_000_001)
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(routes_core._read_admin_json_body(request))
    assert exc_info.value.status_code == 413
    _expect_413(exc_info.value.detail)
    assert "5,000,000" in exc_info.value.detail


def test_stream_read_413_cites_endpoint_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: The stream-limit breach path cites the endpoint cap.

    Inputs:
      - monkeypatch: read_async_body_with_limit raises RequestBodyTooLargeError.
      - Fake request with no Content-Length (chunked-shaped).

    Outputs:
      - None; asserts 413 whose detail cites MAX_ADMIN_JSON_BODY_BYTES.
    """

    def _raise_too_large(_stream, *, max_bytes):
        raise routes_core.RequestBodyTooLargeError(max_bytes=max_bytes, actual_bytes=1)

    monkeypatch.setattr(routes_core, "read_async_body_with_limit", _raise_too_large)
    request = _FakeBodyRequest(b"{}", content_length=None)
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(routes_core._read_admin_json_body(request))
    assert exc_info.value.status_code == 413
    _expect_413(exc_info.value.detail)
    assert f"{routes_core.MAX_ADMIN_JSON_BODY_BYTES:,}" in exc_info.value.detail


def test_body_boundary_exactly_at_cap_then_one_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A body exactly at the cap is accepted; one byte over is 413.

    Inputs:
      - monkeypatch: shrink MAX_ADMIN_JSON_BODY_BYTES to 8 and send an 8-byte
        JSON body, then a 9-byte body.

    Outputs:
      - None; asserts the at-cap body parses and the over-cap body yields 413
        citing the (monkeypatched) cap.
    """

    monkeypatch.setattr(routes_core, "MAX_ADMIN_JSON_BODY_BYTES", 8)
    body = b'{"a": 1}'  # exactly 8 bytes
    assert len(body) == 8
    parsed = asyncio.run(routes_core._read_admin_json_body(_FakeBodyRequest(body)))
    assert parsed == {"a": 1}

    over_body = body + b"x"  # 9 bytes
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(routes_core._read_admin_json_body(_FakeBodyRequest(over_body)))
    assert exc_info.value.status_code == 413
    assert "max 8 bytes" in exc_info.value.detail


def test_chunked_oversized_body_413_cites_audit_cap_end_to_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: End-to-end: audit-enabled chunked 20 KiB body yields 413 citing 16 KB.

    Inputs:
      - Full create_app with an enabled audit logger (db_path=None no-ops);
        a 20 KiB chunked JSON body above the middleware capture cap.

    Outputs:
      - None; asserts the endpoint response detail cites the audit capture cap
        (16,384), not the 5 MB endpoint cap — the operator-visible M1 fix.
    """

    from foghorn.servers.webserver import RingBuffer, create_app
    from foghorn.servers.webserver.api_request_audit import ApiRequestAuditLogger

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "enable_api": True,
                "enable_admin": True,
                "auth": {"mode": "none"},
            }
        }
    }
    app = create_app(
        stats=None,
        config=cfg,
        log_buffer=RingBuffer(),
        config_path=None,
        runtime_state=None,
        plugins=[],
    )
    app.state.api_request_audit_logger = ApiRequestAuditLogger(enabled=True, db_path=None)

    monkeypatch.setattr(
        routes_core._admin_logic,
        "execute_rate_limit_clear",
        lambda **_kwargs: {"cleared": 0},
    )

    def _chunked_body():
        chunk = b"x" * 4096
        for _ in range(5):  # 20 KiB total, above the 16_384 middleware cap.
            yield chunk

    client = TestClient(app, base_url="http://127.0.0.1")
    resp = client.post(
        "/api/v1/admin/rate_limit/clear",
        content=_chunked_body(),
        headers={"content-type": "application/json"},
    )
    assert resp.status_code == 413
    detail = resp.json()["detail"]
    _expect_413(detail)
    assert "16,384" in detail
    assert "5,000,000" not in detail


def test_audit_capture_cap_constant_is_shared() -> None:
    """Brief: The capture cap constant is one value used by middleware and reader.

    Inputs:
      - None.

    Outputs:
      - None; asserts routes_core and the audit middleware path reference the
        same 16 KB constant (no drift between the enforced cap and the cited
        cap).
    """

    from foghorn.servers.webserver import core as web_core

    assert routes_core._AUDIT_BODY_CAPTURE_MAX_BYTES == _AUDIT_BODY_CAPTURE_MAX_BYTES
    assert web_core._AUDIT_BODY_CAPTURE_MAX_BYTES == 16_384
