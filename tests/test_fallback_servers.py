"""Tests for threaded fallback DoH and admin webserver implementations.

Inputs:
  - monkeypatch/pytest fixtures, real TCP sockets via http.client.

Outputs:
  - Coverage of fallback paths in start_doh_server() and start_webserver().
"""

from __future__ import annotations

import asyncio
import base64
import http.client
import json
import sys
import time
import types
from typing import Any

import pytest
from dnslib import DNSRecord

# API / index.html / stats
# DNS-over-HTTP(s) - Provide cert and key to enable HTTPS, otherwise use an ssl terminator
from foghorn.servers import doh_api as doh_mod
from foghorn.servers import webserver as web_mod
from foghorn.servers.doh_api import DoHServerHandle, start_doh_server
from foghorn.servers.webserver import (
    RingBuffer,
    WebServerHandle,
    create_app,
    start_webserver,
)
from foghorn.stats import StatsCollector, StatsSQLiteStore

pytestmark = pytest.mark.slow


from datetime import UTC

from tests.helpers.webserver_test_cfg import (
    normalize_web_cfg_layout as _normalize_web_cfg_layout,
)

_create_app = create_app
_start_webserver = start_webserver


def create_app(*args, **kwargs):  # type: ignore[no-redef]
    """Brief: Test wrapper that opts into historical HTTP feature gates."""

    if "config" in kwargs:
        kwargs["config"] = _normalize_web_cfg_layout(kwargs.get("config"))
    elif args:
        # create_app(stats, config, ...)
        args = list(args)
        if len(args) >= 2:
            args[1] = _normalize_web_cfg_layout(args[1])
        args = tuple(args)
    return _create_app(*args, **kwargs)


def start_webserver(*args, **kwargs):  # type: ignore[no-redef]
    """Brief: Test wrapper that opts into historical HTTP feature gates."""

    if "config" in kwargs:
        kwargs["config"] = _normalize_web_cfg_layout(kwargs.get("config"))
    return _start_webserver(*args, **kwargs)


def _encode_dns(q: bytes) -> str:
    """Brief: Return base64url-without-padding encoding of q.

    Inputs:
      - q: bytes payload to encode.

    Outputs:
      - str: URL-safe base64 encoding without trailing '='.

    Example:
      >>> _encode_dns(b"\x01\x02")
      'AQI'
    """

    return base64.urlsafe_b64encode(q).decode("ascii").rstrip("=")


def test_doh_fallback_threaded_server_roundtrip(monkeypatch: Any) -> None:
    """Brief: When asyncio loop creation fails, start_doh_server uses threaded HTTP.

    Inputs:
      - monkeypatch: used to force asyncio.new_event_loop() to raise PermissionError.

    Outputs:
      - Asserts that DoH threaded fallback serves GET/POST /dns-query correctly.
    """

    # Force asyncio.new_event_loop() to raise PermissionError so the DoH starter
    # chooses the threaded HTTP fallback instead of uvicorn.
    def boom_new_loop(*_a: Any, **_kw: Any) -> asyncio.AbstractEventLoop:
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_loop, raising=True)

    def echo_resolver(q: bytes, client_ip: str) -> bytes:
        # Simple echo resolver used for roundtrip tests.
        return q

    handle = start_doh_server("127.0.0.1", 0, echo_resolver)
    assert isinstance(handle, DoHServerHandle)

    # Discover actual bound port from the underlying HTTP server.
    server = handle._server  # type: ignore[attr-defined]
    assert server is not None
    host, port = server.server_address

    # Give the server a brief moment to start accepting connections.
    time.sleep(0.05)

    # Docs/OpenAPI are off by default on DoH (parity with secure admin defaults).
    conn0 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn0.request("GET", "/openapi.json")
        resp0 = conn0.getresponse()
        resp0.read()
        assert resp0.status == 404
    finally:
        conn0.close()

    conn0b = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn0b.request("GET", "/docs")
        resp0b = conn0b.getresponse()
        resp0b.read()
        assert resp0b.status == 404
    finally:
        conn0b.close()

    # Test POST /dns-query (must be a parseable DNS message; DoH validates before resolve).
    conn = http.client.HTTPConnection(host, port, timeout=1)
    try:
        body = bytes(DNSRecord.question("example.com", "A").pack())
        conn.request(
            "POST",
            "/dns-query",
            body=body,
            headers={"Content-Type": "application/dns-message"},
        )
        resp = conn.getresponse()
        data = resp.read()
        assert resp.status == 200
        assert data == body
    finally:
        conn.close()

    # Test GET /dns-query?dns=...
    conn2 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        q = bytes(DNSRecord.question("example.org", "AAAA").pack())
        s = _encode_dns(q)
        conn2.request("GET", f"/dns-query?dns={s}")
        resp2 = conn2.getresponse()
        data2 = resp2.read()
        assert resp2.status == 200
        assert data2 == q
    finally:
        conn2.close()

    handle.stop()


def test_admin_webserver_auth_parity_fastapi_and_threaded(monkeypatch: Any) -> None:
    """Brief: FastAPI and threaded admin /stats auth must match for token-mode cases.

    Inputs:
      - monkeypatch: used to force threaded fallback by breaking asyncio loop creation.

    Outputs:
      - Asserts status code, detail/status payload fields, and WWW-Authenticate
        header are identical across FastAPI and threaded handlers for the same
        request headers.
    """

    try:
        from fastapi.testclient import TestClient
    except ModuleNotFoundError:
        pytest.skip("fastapi not installed; skipping auth parity test")

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 0,
                "auth": {"mode": "token", "token": "secret-token"},
            }
        },
    }

    app = create_app(stats=None, config=cfg, log_buffer=RingBuffer())
    client = TestClient(app)

    cases: list[dict[str, Any]] = [
        {"headers": {}},
        {"headers": {"Authorization": "Bearer wrong-token"}},
        {"headers": {"X-API-Key": "wrong-token"}},
        {"headers": {"Authorization": "Bearer secret-token"}},
        {"headers": {"X-API-Key": "secret-token"}},
    ]

    fastapi_expected: list[dict[str, Any]] = []
    for case in cases:
        headers = case["headers"]
        response = client.get("/stats", headers=headers)
        payload = response.json()
        fastapi_expected.append(
            {
                "headers": headers,
                "status_code": response.status_code,
                "detail": payload.get("detail"),
                "status": payload.get("status"),
                "www_authenticate": response.headers.get("www-authenticate"),
            }
        )

    def boom_new_loop(*_a: Any, **_kw: Any) -> asyncio.AbstractEventLoop:
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_loop, raising=True)

    handle = start_webserver(stats=None, config=cfg, log_buffer=RingBuffer())
    assert isinstance(handle, WebServerHandle)

    server = handle._server  # type: ignore[attr-defined]
    assert server is not None
    host, port = server.server_address

    time.sleep(0.05)

    try:
        for expected in fastapi_expected:
            conn = http.client.HTTPConnection(host, port, timeout=1)
            try:
                conn.request("GET", "/stats", headers=expected["headers"])
                response = conn.getresponse()
                body = response.read()
                payload = json.loads(body.decode("utf-8"))
                assert response.status == expected["status_code"]
                assert payload.get("detail") == expected["detail"]
                assert payload.get("status") == expected["status"]
                assert (response.getheader("WWW-Authenticate") or "").lower() == (
                    expected["www_authenticate"] or ""
                ).lower()
            finally:
                conn.close()
    finally:
        handle.stop()


def test_admin_webserver_missing_token_parity_fastapi_and_threaded(
    monkeypatch: Any,
) -> None:
    """Brief: FastAPI and threaded /stats must both return 500 when token mode lacks token.

    Inputs:
      - monkeypatch: used to force threaded fallback by breaking asyncio loop creation.

    Outputs:
      - Asserts status and detail fields are identical across FastAPI and
        threaded implementations for auth.mode=token without auth.token.
    """

    try:
        from fastapi.testclient import TestClient
    except ModuleNotFoundError:
        pytest.skip("fastapi not installed; skipping auth parity test")

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 0,
                "auth": {"mode": "token"},
            }
        },
    }

    app = create_app(stats=None, config=cfg, log_buffer=RingBuffer())
    client = TestClient(app)
    fastapi_response = client.get("/stats")
    fastapi_payload = fastapi_response.json()

    def boom_new_loop(*_a: Any, **_kw: Any) -> asyncio.AbstractEventLoop:
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_loop, raising=True)

    handle = start_webserver(stats=None, config=cfg, log_buffer=RingBuffer())
    assert isinstance(handle, WebServerHandle)
    server = handle._server  # type: ignore[attr-defined]
    assert server is not None
    host, port = server.server_address

    time.sleep(0.05)

    try:
        conn = http.client.HTTPConnection(host, port, timeout=1)
        try:
            conn.request("GET", "/stats")
            threaded_response = conn.getresponse()
            body = threaded_response.read()
            threaded_payload = json.loads(body.decode("utf-8"))
            assert threaded_response.status == fastapi_response.status_code
            assert threaded_payload.get("detail") == fastapi_payload.get("detail")
            assert (threaded_response.getheader("WWW-Authenticate") or "").lower() == (
                fastapi_response.headers.get("www-authenticate") or ""
            ).lower()
        finally:
            conn.close()
    finally:
        handle.stop()


def test_admin_fallback_disabled_returns_none(monkeypatch: Any, tmp_path) -> None:
    """Brief: start_webserver returns None when threaded fallback is disabled.

    Inputs:
      - monkeypatch: forces asyncio.new_event_loop() to raise PermissionError.
      - tmp_path: temp directory for a minimal www_root.

    Outputs:
      - None; asserts start_webserver returns None.
    """

    def boom_new_loop(*_a: Any, **_kw: Any) -> asyncio.AbstractEventLoop:
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_loop, raising=True)

    www_root = tmp_path / "html"
    www_root.mkdir()
    (www_root / "index.html").write_text("ok", encoding="utf-8")

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 0,
                "www_root": str(www_root),
                "allow_threaded_fallback": False,
            }
        }
    }

    handle = start_webserver(stats=None, config=cfg, log_buffer=None)
    assert handle is None


def test_admin_fallback_logs_with_limit_and_static_files(
    monkeypatch: Any, tmp_path
) -> None:
    """Brief: Threaded admin HTTP /logs handles limit and serves static files with path protection.

    Inputs:
      - monkeypatch: forces asyncio.new_event_loop() to raise PermissionError.
      - tmp_path: pytest temp directory for creating html assets.

    Outputs:
      - Asserts that /logs respects the limit query parameter.
      - Asserts that GET /style.css serves a static file from html/.
      - Asserts that path traversal attempts (/../secret.txt) return 404.
    """

    def boom_new_loop(*_a: Any, **_kw: Any) -> asyncio.AbstractEventLoop:
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_loop, raising=True)

    # Create a temporary html directory with a static asset.
    www_root = tmp_path / "html"
    www_root.mkdir()
    asset = www_root / "style.css"
    asset.write_text("body { color: red; }", encoding="utf-8")

    # Create an index.html file for testing / and /index.html.
    index_file = www_root / "index.html"
    index_file.write_text("<html><body>Admin UI</body></html>", encoding="utf-8")

    # Pre-populate a RingBuffer with some log-like entries.
    buf = RingBuffer(capacity=5)
    buf.push({"msg": "entry1"})
    buf.push({"msg": "entry2"})
    buf.push({"msg": "entry3"})

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 0,
                "www_root": str(www_root),
            }
        }
    }

    handle = start_webserver(stats=None, config=cfg, log_buffer=buf)
    assert isinstance(handle, WebServerHandle)

    server = handle._server  # type: ignore[attr-defined]
    assert server is not None
    host, port = server.server_address

    time.sleep(0.05)

    # Test /openapi.json and /docs exist in threaded mode when FastAPI is installed.
    try:
        import fastapi  # noqa: F401

        fastapi_available = True
    except ModuleNotFoundError:
        fastapi_available = False

    if fastapi_available:
        conn_docs = http.client.HTTPConnection(host, port, timeout=1)
        try:
            conn_docs.request("GET", "/openapi.json")
            resp_docs = conn_docs.getresponse()
            body_docs = resp_docs.read()
            assert resp_docs.status == 200
            schema = json.loads(body_docs.decode("utf-8"))
            paths = schema.get("paths") or {}
            assert "/api/v1/health" in paths
            assert "/api/v1/admin/status" in paths
            assert "/api/v1/admin/config/verify" in paths
            assert "/api/v1/admin/config/diff" in paths
            assert "/api/v1/admin/config/lint" in paths
            assert "/api/v1/admin/query_log/clear" in paths
            assert "/api/v1/admin/query_log/export" in paths
            assert "/api/v1/admin/query_log/compact" in paths
            assert "/api/v1/admin/rate_limit/clear" in paths
            assert "/api/v1/admin/rate_limit/hot_keys" in paths
            assert "/api/v1/admin/rate_limit/reset_counters" in paths
            assert "/api/v1/admin/records/{target}/apply" in paths
            assert "/api/v1/admin/records/{target}/list" in paths
            assert "/api/v1/admin/records/{target}/purge_expired" in paths
            assert "/api/v1/admin/restart/status" in paths
            assert "/api/v1/admin/tasks" in paths
            assert "/api/v1/admin/version/compat" in paths
            assert "/api/v1/admin/diag/runtime-snapshot" in paths
            assert "/health" not in paths
        finally:
            conn_docs.close()

        conn_docs2 = http.client.HTTPConnection(host, port, timeout=1)
        try:
            conn_docs2.request("GET", "/docs")
            resp_docs2 = conn_docs2.getresponse()
            body_docs2 = resp_docs2.read()
            assert resp_docs2.status == 200
            assert b"Swagger UI" in body_docs2 or b"SwaggerUIBundle" in body_docs2
        finally:
            conn_docs2.close()

    # Test /logs with a limit query parameter.
    conn = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn.request("GET", "/logs?limit=2")
        resp = conn.getresponse()
        body = resp.read()
        assert resp.status == 200
        data = json.loads(body.decode("utf-8"))
        # Buffer has 3 items; limit=2 should return the newest 2.
        entries = data["entries"]
        assert len(entries) == 2
        assert entries[0]["msg"] == "entry2"
        assert entries[1]["msg"] == "entry3"
    finally:
        conn.close()

    # Test /logs with an invalid limit query parameter (should fall back to 100).
    conn2 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn2.request("GET", "/logs?limit=not-a-number")
        resp2 = conn2.getresponse()
        body2 = resp2.read()
        assert resp2.status == 200
        data2 = json.loads(body2.decode("utf-8"))
        # Should return all 3 entries (fallback to limit=100).
        assert len(data2["entries"]) == 3
    finally:
        conn2.close()

    # Test static file serving: GET /style.css.
    conn3 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn3.request("GET", "/style.css")
        resp3 = conn3.getresponse()
        body3 = resp3.read()
        assert resp3.status == 200
        assert b"body { color: red; }" == body3
    finally:
        conn3.close()

    # Test path traversal protection: GET /../secret.txt should return 404.
    conn4 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn4.request("GET", "/../secret.txt")
        resp4 = conn4.getresponse()
        resp4.read()
        assert resp4.status == 404
    finally:
        conn4.close()

    # Test GET / and /index.html serve the index file.
    for path in ["/", "/index.html"]:
        conn5 = http.client.HTTPConnection(host, port, timeout=1)
        try:
            conn5.request("GET", path)
            resp5 = conn5.getresponse()
            body5 = resp5.read()
            assert resp5.status == 200
            assert b"<html><body>Admin UI</body></html>" == body5
        finally:
            conn5.close()

    handle.stop()


def test_admin_fallback_query_log_and_aggregate(monkeypatch: Any, tmp_path) -> None:
    """Brief: Threaded admin HTTP exposes /api/v1/query_log and /api/v1/query_log/aggregate.

    Inputs:
      - monkeypatch forcing asyncio.new_event_loop() to raise PermissionError (threaded fallback).
      - tmp_path used for a temporary stats SQLite database.

    Outputs:
      - /api/v1/query_log returns paginated query_log rows.
      - /api/v1/query_log/aggregate returns dense bucket counts.
    """

    def boom_new_loop(*_a: Any, **_kw: Any) -> asyncio.AbstractEventLoop:
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_loop, raising=True)

    store = StatsSQLiteStore(str(tmp_path / "stats.db"))
    collector = StatsCollector(stats_store=store)

    # Insert two rows in a known window.
    from datetime import datetime

    start_dt = datetime(2025, 12, 10, 1, 0, 0, tzinfo=UTC)
    collector.record_query_result(
        client_ip="192.0.2.1",
        qname="example.com",
        qtype="A",
        rcode="REFUSED",
        upstream_id=None,
        status="error",
        error=None,
        first=None,
        result={"source": "server"},
        ts=start_dt.timestamp() + 60,
    )
    collector.record_query_result(
        client_ip="192.0.2.1",
        qname="example.com",
        qtype="A",
        rcode="REFUSED",
        upstream_id=None,
        status="error",
        error=None,
        first=None,
        result={"source": "server"},
        ts=start_dt.timestamp() + 16 * 60,
    )

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 0,
            }
        }
    }

    handle = start_webserver(stats=collector, config=cfg, log_buffer=RingBuffer())
    assert isinstance(handle, WebServerHandle)

    server = handle._server  # type: ignore[attr-defined]
    assert server is not None
    host, port = server.server_address

    time.sleep(0.05)

    # Query log list
    conn = http.client.HTTPConnection(host, port, timeout=2)
    try:
        conn.request("GET", "/api/v1/query_log?page=1&page_size=1")
        resp = conn.getresponse()
        body = resp.read()
        assert resp.status == 200
        data = json.loads(body.decode("utf-8"))
        assert data["total"] == 2
        assert len(data["items"]) == 1
    finally:
        conn.close()

    # Aggregate: 15-minute buckets over 1 hour
    conn2 = http.client.HTTPConnection(host, port, timeout=2)
    try:
        qs = (
            "/api/v1/query_log/aggregate"
            "?rcode=REFUSED"
            "&interval=15"
            "&interval_units=minutes"
            "&start=2025-12-10%2001:00:00"
            "&end=2025-12-10%2002:00:00"
        )
        conn2.request("GET", qs)
        resp2 = conn2.getresponse()
        body2 = resp2.read()
        assert resp2.status == 200
        data2 = json.loads(body2.decode("utf-8"))
        items = data2["items"]
        assert len(items) == 4
        counts = [it["count"] for it in items]
        assert counts == [1, 1, 0, 0]
    finally:
        conn2.close()

    handle.stop()


def test_admin_fallback_config_raw_and_save(monkeypatch: Any, tmp_path) -> None:
    """Brief: Threaded admin HTTP /config/raw and /config/save read/write YAML config.

    Inputs:
      - monkeypatch: forces asyncio.new_event_loop() to raise PermissionError.
      - tmp_path: pytest temp directory for creating a config file.

    Outputs:
      - Asserts that /config/raw returns the raw YAML text and parsed config.
      - Asserts that POST /config/save overwrites the config file and returns success.
    """

    def boom_new_loop(*_a: Any, **_kw: Any) -> asyncio.AbstractEventLoop:
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_loop, raising=True)

    # Prevent config-save from sending a real SIGUSR1 to the pytest process.
    kill_calls: dict[str, tuple[int, int] | None] = {"args": None}

    def fake_kill(pid: int, sig: int) -> None:
        kill_calls["args"] = (pid, sig)

    monkeypatch.setattr(web_mod.os, "kill", fake_kill)

    # Create a temporary config file.
    cfg_path = tmp_path / "config.yaml"

    # Use a schema-valid v2 config so /config/save can parse + validate it.
    initial_yaml = (
        "upstreams:\n"
        "  endpoints:\n"
        "  - host: 8.8.8.8\n"
        "server:\n"
        "  listen: {}\n"
    )
    cfg_path.write_text(initial_yaml, encoding="utf-8")

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 0,
            }
        }
    }

    handle = start_webserver(
        stats=None, config=cfg, log_buffer=RingBuffer(), config_path=str(cfg_path)
    )
    assert isinstance(handle, WebServerHandle)

    server = handle._server  # type: ignore[attr-defined]
    assert server is not None
    host, port = server.server_address

    time.sleep(0.05)

    # Test GET /config/raw.json endpoints return the on-disk YAML and parsed config.
    for path in [
        "/config/raw.json",
        "/api/v1/config/raw.json",
    ]:
        conn = http.client.HTTPConnection(host, port, timeout=1)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read()
            assert resp.status == 200
            data = json.loads(body.decode("utf-8"))
            assert data["raw_yaml"] == initial_yaml
            assert data["config"]["upstreams"]["endpoints"][0]["host"] == "8.8.8.8"
        finally:
            conn.close()

    # Raw YAML endpoints.
    for path in [
        "/config/raw",
        "/api/v1/config/raw",
    ]:
        conn_y = http.client.HTTPConnection(host, port, timeout=1)
        try:
            conn_y.request("GET", path)
            resp_y = conn_y.getresponse()
            body_y = resp_y.read()
            assert resp_y.status == 200
            assert body_y.decode("utf-8") == initial_yaml
        finally:
            conn_y.close()

    # Test POST /config/save overwrites the config file.
    new_cfg = {
        "upstreams": {"endpoints": [{"host": "9.9.9.9"}]},
        "server": {"listen": {}},
    }
    import yaml

    new_yaml = yaml.safe_dump(new_cfg)
    conn2 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        body_data = json.dumps({"raw_yaml": new_yaml}).encode("utf-8")
        conn2.request(
            "POST",
            "/config/save",
            body=body_data,
            headers={"Content-Type": "application/json"},
        )
        resp2 = conn2.getresponse()
        body2 = resp2.read()
        assert resp2.status == 200
        data2 = json.loads(body2.decode("utf-8"))
        assert data2["status"] == "ok"
        assert "backed_up_to" in data2
    finally:
        conn2.close()

    # Verify the config file on disk was updated.
    on_disk = cfg_path.read_text(encoding="utf-8")
    # The threaded handler uses yaml.safe_dump, so the output will be valid YAML.
    import yaml

    reloaded = yaml.safe_load(on_disk)
    assert reloaded["upstreams"]["endpoints"][0]["host"] == "9.9.9.9"
    assert isinstance(reloaded.get("server", {}).get("listen"), dict)

    handle.stop()


def test_admin_webserver_fallback_runtime_state_is_updated(monkeypatch: Any) -> None:
    """Brief: start_webserver(threaded) should update runtime_state with webserver handle.

    Inputs:
      - monkeypatch: forces asyncio.new_event_loop() to raise PermissionError.

    Outputs:
      - runtime_state snapshot includes a webserver listener entry.
    """

    def boom_new_loop(*_a: Any, **_kw: Any) -> asyncio.AbstractEventLoop:
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_loop, raising=True)

    state = web_mod.RuntimeState(startup_complete=True)

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 0,
            }
        }
    }

    handle = start_webserver(
        stats=None,
        config=cfg,
        log_buffer=RingBuffer(),
        runtime_state=state,
    )
    assert isinstance(handle, WebServerHandle)

    snap = state.snapshot()
    assert "webserver" in snap["listeners"]

    handle.stop()


def test_admin_fallback_query_log_validation_errors(monkeypatch: Any) -> None:
    """Brief: Threaded query_log endpoints should handle invalid query params.

    Inputs:
      - Threaded admin server forced via asyncio.new_event_loop PermissionError.
      - Requests with malformed paging and datetime query params.

    Outputs:
      - Returns 400 for invalid page/page_size, start/end, and missing fields.
      - Returns 200 for valid page params and disabled store responses.
    """

    def boom_new_loop(*_a: Any, **_kw: Any) -> asyncio.AbstractEventLoop:
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_loop, raising=True)

    class DummyStore:
        def select_query_log(self, **_kw):
            # Include a non-dict item to exercise the "else" append path in the handler.
            return {"items": ["x"], "total": 0, "total_pages": 0}

        def aggregate_query_log_counts(self, **_kw):
            return {"items": []}

    class DummyStats:
        def __init__(self) -> None:
            self._store = DummyStore()

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 0,
                "auth": {"mode": "token", "token": "secret-token"},
            }
        },
    }

    handle = start_webserver(stats=DummyStats(), config=cfg, log_buffer=RingBuffer())
    assert isinstance(handle, WebServerHandle)

    server = handle._server  # type: ignore[attr-defined]
    assert server is not None
    host, port = server.server_address
    time.sleep(0.05)

    # No auth header should be unauthorized (covers early return).
    conn0 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn0.request("GET", "/api/v1/query_log?page=1&page_size=1")
        resp0 = conn0.getresponse()
        resp0.read()
        assert resp0.status == 401
    finally:
        conn0.close()

    # Valid page/page_size returns 200 and exercises the store path.
    conn1 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn1.request(
            "GET",
            "/api/v1/query_log?page=1&page_size=100",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp1 = conn1.getresponse()
        body1 = resp1.read()
        assert resp1.status == 200
        data1 = json.loads(body1.decode("utf-8"))
        assert data1["page"] == 1
        assert data1["page_size"] == 100
    finally:
        conn1.close()

    # Non-integer page/page_size are rejected (shared request models).
    conn1a = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn1a.request(
            "GET",
            "/api/v1/query_log?page=bad&page_size=bad",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp1a = conn1a.getresponse()
        body1a = resp1a.read()
        assert resp1a.status == 400
        data1a = json.loads(body1a.decode("utf-8"))
        assert "page" in data1a.get("detail", "")
    finally:
        conn1a.close()

    # page < 1 and page_size out of range are rejected.
    conn1b = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn1b.request(
            "GET",
            "/api/v1/query_log?page=0&page_size=0",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp1b = conn1b.getresponse()
        body1b = resp1b.read()
        assert resp1b.status == 400
        data1b = json.loads(body1b.decode("utf-8"))
        assert "page" in data1b.get("detail", "")
    finally:
        conn1b.close()

    conn1c = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn1c.request(
            "GET",
            "/api/v1/query_log?page=1&page_size=2001",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp1c = conn1c.getresponse()
        body1c = resp1c.read()
        assert resp1c.status == 400
        data1c = json.loads(body1c.decode("utf-8"))
        assert "page_size" in data1c.get("detail", "")
    finally:
        conn1c.close()

    # Invalid start datetime yields 400.
    conn2 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn2.request(
            "GET",
            "/api/v1/query_log?start=bad",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp2 = conn2.getresponse()
        body2 = resp2.read()
        assert resp2.status == 400
        data2 = json.loads(body2.decode("utf-8"))
        detail2 = data2.get("detail", "")
        assert "start" in detail2
        assert "invalid datetime" in detail2
    finally:
        conn2.close()

    # Invalid end datetime yields 400.
    conn2b = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn2b.request(
            "GET",
            "/api/v1/query_log?end=bad",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp2b = conn2b.getresponse()
        body2b = resp2b.read()
        assert resp2b.status == 400
        data2b = json.loads(body2b.decode("utf-8"))
        detail2b = data2b.get("detail", "")
        assert "end" in detail2b
        assert "invalid datetime" in detail2b
    finally:
        conn2b.close()

    # Disabled response when server has no stats/store.
    orig_stats = server.stats
    server.stats = None
    conn2c = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn2c.request(
            "GET",
            "/api/v1/query_log?page=1&page_size=1",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp2c = conn2c.getresponse()
        body2c = resp2c.read()
        assert resp2c.status == 200
        data2c = json.loads(body2c.decode("utf-8"))
        assert data2c["status"] == "disabled"
    finally:
        conn2c.close()

    # Restore stats/store for aggregate validation cases.
    server.stats = orig_stats

    # Aggregate without auth should be unauthorized.
    conn2d = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn2d.request(
            "GET",
            "/api/v1/query_log/aggregate?interval=15&interval_units=minutes&start=2025-12-10%2001:00:00&end=2025-12-10%2002:00:00",
        )
        resp2d = conn2d.getresponse()
        resp2d.read()
        assert resp2d.status == 401
    finally:
        conn2d.close()

    # Aggregate: missing start/end yields 400.
    conn3 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn3.request(
            "GET",
            "/api/v1/query_log/aggregate?interval=15&interval_units=minutes",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp3 = conn3.getresponse()
        body3 = resp3.read()
        assert resp3.status == 400
        data3 = json.loads(body3.decode("utf-8"))
        assert "start and end are required" in data3.get("detail", "")
    finally:
        conn3.close()

    # Aggregate: invalid start/end datetime yields 400.
    conn3b = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn3b.request(
            "GET",
            "/api/v1/query_log/aggregate?interval=15&interval_units=minutes&start=bad&end=2025-12-10%2002:00:00",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp3b = conn3b.getresponse()
        resp3b.read()
        assert resp3b.status == 400
    finally:
        conn3b.close()

    # Aggregate: invalid interval yields 400.
    conn3c = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn3c.request(
            "GET",
            "/api/v1/query_log/aggregate?interval=bad&interval_units=minutes&start=2025-12-10%2001:00:00&end=2025-12-10%2002:00:00",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp3c = conn3c.getresponse()
        resp3c.read()
        assert resp3c.status == 400
    finally:
        conn3c.close()

    # Aggregate: interval <= 0 yields 400.
    conn3d = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn3d.request(
            "GET",
            "/api/v1/query_log/aggregate?interval=0&interval_units=minutes&start=2025-12-10%2001:00:00&end=2025-12-10%2002:00:00",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp3d = conn3d.getresponse()
        resp3d.read()
        assert resp3d.status == 400
    finally:
        conn3d.close()

    # Disabled response when server has no stats/store.
    orig_stats2 = server.stats
    server.stats = None
    conn3e = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn3e.request(
            "GET",
            "/api/v1/query_log/aggregate?interval=15&interval_units=minutes&start=2025-12-10%2001:00:00&end=2025-12-10%2002:00:00",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp3e = conn3e.getresponse()
        body3e = resp3e.read()
        assert resp3e.status == 200
        data3e = json.loads(body3e.decode("utf-8"))
        assert data3e["status"] == "disabled"
    finally:
        conn3e.close()
        server.stats = orig_stats2

    # Aggregate: invalid units yields 400.
    conn4 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn4.request(
            "GET",
            "/api/v1/query_log/aggregate?interval=15&interval_units=weeks&start=2025-12-10%2001:00:00&end=2025-12-10%2002:00:00",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp4 = conn4.getresponse()
        body4 = resp4.read()
        assert resp4.status == 400
        data4 = json.loads(body4.decode("utf-8"))
        assert "interval_units must be" in data4.get("detail", "")
    finally:
        conn4.close()

    handle.stop()


def test_admin_prefers_uvicorn_when_asyncio_ok(monkeypatch: Any) -> None:
    """Brief: When asyncio loop creation succeeds, admin webserver uses uvicorn.

    Inputs:
      - monkeypatch: used to track asyncio.new_event_loop and block threaded fallback.

    Outputs:
      - Asserts that start_webserver() prefers uvicorn backend and does not
        call the threaded admin fallback when asyncio is available.
    """

    orig_new_loop = asyncio.new_event_loop
    calls = {"count": 0}

    def tracking_new_loop(*a: Any, **kw: Any) -> asyncio.AbstractEventLoop:
        calls["count"] += 1
        loop = orig_new_loop(*a, **kw)
        return loop

    monkeypatch.setattr(asyncio, "new_event_loop", tracking_new_loop, raising=True)

    used_fallback = {"used": False}

    def fail_admin_threaded(*_a: Any, **_kw: Any) -> None:
        used_fallback["used"] = True
        raise AssertionError(
            "threaded admin fallback should not be used when asyncio works"
        )

    monkeypatch.setattr(
        web_mod, "_start_admin_server_threaded", fail_admin_threaded, raising=True
    )

    class DummyConfig:
        def __init__(self, *a: Any, **kw: Any) -> None:
            self.args = a
            self.kwargs = kw

    class DummyServer:
        def __init__(self, config: Any) -> None:
            self.config = config

        def run(self) -> None:
            return None

    dummy_uvicorn = types.SimpleNamespace(Config=DummyConfig, Server=DummyServer)
    monkeypatch.setitem(sys.modules, "uvicorn", dummy_uvicorn)

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 8053,
            }
        }
    }

    handle = start_webserver(stats=None, config=cfg, log_buffer=RingBuffer())
    assert isinstance(handle, WebServerHandle)
    # uvicorn path attaches no underlying HTTP server instance.
    assert getattr(handle, "_server", None) is None
    assert calls["count"] >= 1
    assert used_fallback["used"] is False
    handle.stop()


def test_admin_uvicorn_sets_runtime_state_listener(monkeypatch: Any) -> None:
    """Brief: uvicorn path should update runtime_state with the webserver thread.

    Inputs:
      - Dummy uvicorn module.
      - runtime_state passed to start_webserver().

    Outputs:
      - runtime_state snapshot contains a webserver listener entry.
    """

    calls: dict[str, object] = {}

    class DummyConfig:
        def __init__(self, *a: Any, **kw: Any) -> None:
            self.args = a
            self.kwargs = kw

    class DummyServer:
        def __init__(self, config: Any) -> None:
            self.config = config

        def run(self) -> None:
            # Keep the thread alive briefly.
            time.sleep(0.05)
            calls["ran"] = True

    dummy_uvicorn = types.SimpleNamespace(Config=DummyConfig, Server=DummyServer)
    monkeypatch.setitem(sys.modules, "uvicorn", dummy_uvicorn)

    state = web_mod.RuntimeState(startup_complete=True)

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 8053,
            }
        }
    }

    handle = start_webserver(
        stats=None,
        config=cfg,
        log_buffer=RingBuffer(),
        runtime_state=state,
    )
    assert isinstance(handle, WebServerHandle)

    time.sleep(0.01)
    snap = state.snapshot()
    assert "webserver" in snap["listeners"]

    handle.stop()
    assert calls.get("ran") is True


def test_doh_prefers_uvicorn_when_asyncio_ok(monkeypatch: Any) -> None:
    """Brief: When asyncio loop creation succeeds, DoH uses uvicorn backend.

    Inputs:
      - monkeypatch: used to track asyncio.new_event_loop and block threaded fallback.

    Outputs:
      - Asserts that start_doh_server() does not call the threaded fallback and
        returns a DoHServerHandle with no attached HTTP server (uvicorn path).
    """

    # Track that asyncio.new_event_loop() is exercised without failing.
    orig_new_loop = asyncio.new_event_loop
    calls = {"count": 0}

    def tracking_new_loop(*a: Any, **kw: Any) -> asyncio.AbstractEventLoop:
        calls["count"] += 1
        loop = orig_new_loop(*a, **kw)
        return loop

    monkeypatch.setattr(asyncio, "new_event_loop", tracking_new_loop, raising=True)

    # Ensure the threaded fallback is NOT used.
    used_fallback = {"used": False}

    def fail_threaded_start(*_a: Any, **_kw: Any) -> None:
        used_fallback["used"] = True
        raise AssertionError(
            "threaded DoH fallback should not be used when asyncio works"
        )

    monkeypatch.setattr(
        doh_mod, "_start_doh_server_threaded", fail_threaded_start, raising=True
    )

    # Provide a dummy uvicorn implementation that does not touch real sockets.
    class DummyConfig:
        def __init__(self, *a: Any, **kw: Any) -> None:
            self.args = a
            self.kwargs = kw

    class DummyServer:
        def __init__(self, config: Any) -> None:
            self.config = config

        def run(self) -> None:
            # No-op run; real network I/O is not required for this test.
            return None

    dummy_uvicorn = types.SimpleNamespace(Config=DummyConfig, Server=DummyServer)
    monkeypatch.setitem(sys.modules, "uvicorn", dummy_uvicorn)

    # Call the public entrypoint; it should use uvicorn path.
    def echo_resolver(q: bytes, client_ip: str) -> bytes:
        return q

    handle = start_doh_server("127.0.0.1", 8053, echo_resolver)
    assert isinstance(handle, DoHServerHandle)
    # uvicorn path does not attach an HTTP server instance.
    assert getattr(handle, "_server", None) is None
    assert calls["count"] >= 1
    assert used_fallback["used"] is False

    handle.stop()


def test_admin_webserver_fallback_health_and_auth(monkeypatch: Any) -> None:
    """Brief: When asyncio loop creation fails, start_webserver uses threaded admin HTTP.

    Inputs:
      - monkeypatch: forces asyncio.new_event_loop() to raise PermissionError.

    Outputs:
      - Asserts that /health is reachable without auth and /stats enforces token auth.
    """

    def boom_new_loop(*_a: Any, **_kw: Any) -> asyncio.AbstractEventLoop:
        raise PermissionError("no self-pipe")

    monkeypatch.setattr(asyncio, "new_event_loop", boom_new_loop, raising=True)

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 0,
                "auth": {"mode": "token", "token": "secret-token"},
            }
        },
    }

    handle = start_webserver(stats=None, config=cfg, log_buffer=RingBuffer())
    assert isinstance(handle, WebServerHandle)

    server = handle._server  # type: ignore[attr-defined]
    assert server is not None
    host, port = server.server_address

    time.sleep(0.05)

    # /health should be reachable without authentication.
    conn = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn.request("GET", "/health")
        resp = conn.getresponse()
        body = resp.read()
        assert resp.status == 200
        data = json.loads(body.decode("utf-8"))
        assert data["status"] == "ok"
    finally:
        conn.close()

    # /stats without token should be unauthorized.
    conn2 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn2.request("GET", "/stats")
        resp2 = conn2.getresponse()
        resp2.read()
        assert resp2.status == 401
        assert "bearer" in (resp2.getheader("WWW-Authenticate") or "").lower()
    finally:
        conn2.close()

    # /stats with valid bearer token should return JSON with status disabled (no collector).
    conn3 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn3.request(
            "GET",
            "/stats",
            headers={"Authorization": "Bearer secret-token"},
        )
        resp3 = conn3.getresponse()
        body3 = resp3.read()
        assert resp3.status == 200
        data3 = json.loads(body3.decode("utf-8"))
        assert data3["status"] == "disabled"
    finally:
        conn3.close()

    # /stats with X-API-Key should also authorize.
    conn4 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn4.request(
            "GET",
            "/stats",
            headers={"X-API-Key": "secret-token"},
        )
        resp4 = conn4.getresponse()
        body4 = resp4.read()
        assert resp4.status == 200
        data4 = json.loads(body4.decode("utf-8"))
        assert data4["status"] == "disabled"
    finally:
        conn4.close()

    # /about should be reachable without auth.
    conn5 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn5.request("GET", "/about")
        resp5 = conn5.getresponse()
        body5 = resp5.read()
        assert resp5.status == 200
        data5 = json.loads(body5.decode("utf-8"))
        assert "version" in data5
        assert "server_time" in data5
    finally:
        conn5.close()

    # /ready should reflect not-ready state (threaded fallback has no runtime_state wiring here).
    conn6 = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn6.request("GET", "/ready")
        resp6 = conn6.getresponse()
        body6 = resp6.read()
        assert resp6.status in (200, 503)
        data6 = json.loads(body6.decode("utf-8"))
        assert "ready" in data6
        assert "not_ready" in data6
    finally:
        conn6.close()

    handle.stop()
