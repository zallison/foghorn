"""Brief: Coverage gap tests for foghorn.servers.webserver.routes_core.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import types
from typing import ClassVar

import pytest

try:  # FastAPI is an optional dependency
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
except ModuleNotFoundError:  # pragma: no cover - environment dependent
    TestClient = None
    pytest.skip("fastapi not installed; skipping routes_core gap tests", allow_module_level=True)

from foghorn.servers.webserver import routes_core


def _core_app() -> FastAPI:
    """Brief: Build a bare FastAPI app with only the core routes registered.

    Inputs:
      - None.

    Outputs:
      - FastAPI application exposing /health, /about and /ready.
    """

    app = FastAPI()
    routes_core._register_core_routes(app)
    return app


def test_core_routes_health_about_ready() -> None:
    """Brief: Core health/about/ready endpoints respond with expected shapes.

    Inputs:
      - None; uses a bare app with core routes registered.

    Outputs:
      - None; asserts JSON payloads and alias routes.
    """

    client = TestClient(_core_app(), base_url="http://127.0.0.1")

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert isinstance(health.json(), dict)

    alias = client.get("/health")
    assert alias.status_code == 200

    about = client.get("/api/v1/about")
    assert about.status_code == 200
    assert isinstance(about.json(), dict)

    about_alias = client.get("/about")
    assert about_alias.status_code == 200

    ready = client.get("/api/v1/ready")
    assert ready.status_code in (200, 503)
    assert isinstance(ready.json(), dict)

    ready_alias = client.get("/ready")
    assert ready_alias.status_code == ready.status_code


class _FakeRateService:
    """Always-allow admin rate limit service for tests."""

    def evaluate(self, **_kwargs):
        return types.SimpleNamespace(allowed=True, to_headers=dict)


def _admin_app(monkeypatch: pytest.MonkeyPatch, runtime_state) -> TestClient:
    """Brief: Build an app with admin routes plus neutralized dependencies.

    Inputs:
      - monkeypatch: Patches the rate-limit service factory, audit sink and
        runtime-state accessor.
      - runtime_state: Object returned by the patched runtime-state accessor.

    Outputs:
      - TestClient bound to the admin-routes app.
    """

    app = FastAPI()
    routes_core._register_admin_routes(app, lambda: None)
    monkeypatch.setattr(
        routes_core._admin_rate_limit,
        "get_admin_rate_limit_service",
        lambda **_kwargs: _FakeRateService(),
    )
    monkeypatch.setattr(
        routes_core._admin_logic,
        "get_admin_runtime_state",
        lambda _state: runtime_state,
    )
    monkeypatch.setattr(routes_core._admin_logic, "add_admin_audit_event", lambda *a, **k: None)
    return TestClient(app, base_url="http://127.0.0.1")


def test_admin_audit_lists_and_filters_events(monkeypatch) -> None:
    """Brief: admin_audit returns list items, filters and swallows failures.

    Inputs:
      - monkeypatch: Neutralizes rate limiting, audit sink and runtime state.
      - runtime_state fake with list_audit_events.

    Outputs:
      - None; asserts items/count and empty fallback on exception.
    """

    calls: list[dict] = []

    def _list(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return [
                {"action": "a", "target": "t"},
                "not-a-dict",
                {"action": "b", "target": "u"},
            ]
        raise RuntimeError("boom")

    runtime_state = types.SimpleNamespace(list_audit_events=_list)
    client = _admin_app(monkeypatch, runtime_state)

    resp = client.get("/api/v1/admin/audit", params={"limit": 5, "action": "a"})
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["status"] == "ok"
    assert payload["count"] == 2
    assert [item["action"] for item in payload["items"]] == ["a", "b"]
    assert calls[0] == {"limit": 5, "action": "a"}

    resp2 = client.get("/api/v1/admin/audit")
    assert resp2.status_code == 200
    assert resp2.json()["items"] == []
    assert resp2.json()["count"] == 0


def test_admin_audit_clear_counts_and_swallows(monkeypatch) -> None:
    """Brief: admin_audit_clear reports removed count and survives failures.

    Inputs:
      - monkeypatch: Neutralized dependencies; fake clear_audit_events.

    Outputs:
      - None; asserts removed counts for success and raising variants.
    """

    def _clear_ok():
        return 3

    client = _admin_app(monkeypatch, types.SimpleNamespace(clear_audit_events=_clear_ok))
    resp = client.post("/api/v1/admin/audit/clear")
    assert resp.status_code == 200
    assert resp.json()["removed"] == 3

    def _clear_boom():
        raise RuntimeError("nope")

    client2 = _admin_app(monkeypatch, types.SimpleNamespace(clear_audit_events=_clear_boom))
    resp2 = client2.post("/api/v1/admin/audit/clear")
    assert resp2.status_code == 200
    assert resp2.json()["removed"] == 0


def test_admin_config_verify_happy_and_error_paths(monkeypatch) -> None:
    """Brief: admin_config_verify covers success, set_last failure and errors.

    Inputs:
      - monkeypatch: Patches build_config_verify_payload for each variant.

    Outputs:
      - None; asserts payload passthrough and mapped HTTP errors.
    """

    seen: list[dict] = []

    def _build_ok(**kwargs):
        seen.append(kwargs)
        return {"ok": True, "path": "/etc/foghorn.yaml"}

    monkeypatch.setattr(routes_core._admin_logic, "build_config_verify_payload", _build_ok)

    recorded: list[dict] = []
    runtime_state = types.SimpleNamespace(
        set_last_config_verify=lambda payload: recorded.append(dict(payload))
    )
    client = _admin_app(monkeypatch, runtime_state)
    resp = client.post("/api/v1/admin/config/verify", json={"raw_yaml": "webserver: {}"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert "server_time" in body
    assert recorded == [{"ok": True, "path": "/etc/foghorn.yaml"}]
    assert seen[0]["raw_yaml"] == "webserver: {}"

    # set_last raising is best-effort and must not fail the request.
    def _set_last_boom(_payload):
        raise RuntimeError("state gone")

    client2 = _admin_app(monkeypatch, types.SimpleNamespace(set_last_config_verify=_set_last_boom))
    resp2 = client2.post("/api/v1/admin/config/verify", json={})
    assert resp2.status_code == 200

    # AdminLogicHttpError maps to the payload status code.
    def _build_err(**_kwargs):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=400, detail="bad yaml")

    monkeypatch.setattr(routes_core._admin_logic, "build_config_verify_payload", _build_err)
    client3 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp3 = client3.post("/api/v1/admin/config/verify", json={})
    assert resp3.status_code == 400
    assert resp3.json()["detail"] == "bad yaml"


def _config_app(*, enable_admin: bool = False) -> FastAPI:
    """Brief: Build a bare FastAPI app with config routes registered.

    Inputs:
      - enable_admin: Register control-plane mutation endpoints (save/reload/restart).

    Outputs:
      - FastAPI application exposing the /api/v1/config endpoints.
    """

    app = FastAPI()
    routes_core._register_config_routes(app, lambda: None, enable_admin=enable_admin)
    return app


def test_config_schema_error_branch(monkeypatch) -> None:
    """Brief: Config schema endpoint maps logic errors to HTTP exceptions.

    Inputs:
      - monkeypatch: build_config_schema_result returns an error detail.

    Outputs:
      - None; asserts HTTP 500 with the mapped detail.
    """

    monkeypatch.setattr(
        routes_core._endpoint_services,
        "build_config_schema_result",
        lambda **_kwargs: (500, None, "schema unreadable"),
    )
    client = TestClient(_config_app(), base_url="http://127.0.0.1")
    resp = client.get("/api/v1/config/schema")
    assert resp.status_code == 500
    assert resp.json()["detail"] == "schema unreadable"


def test_admin_json_body_branches(monkeypatch) -> None:
    """Brief: _read_admin_json_body enforces size limits and JSON shape.

    Inputs:
      - monkeypatch: Shrinks the body limit and fakes stream errors.

    Outputs:
      - None; asserts 413/400 responses and the empty-body passthrough.
    """

    from foghorn.servers.webserver import routes_core as rc

    async def _fake_body(payload: bytes):
        """Return a canned body from the faked stream reader."""

        return payload

    async def _fake_empty(_stream, *, max_bytes):
        """Return an empty body for the no-payload case."""

        return b""

    runtime_state = types.SimpleNamespace()
    client = _admin_app(monkeypatch, runtime_state)

    # Content-length above the limit.
    monkeypatch.setattr(rc, "MAX_ADMIN_JSON_BODY_BYTES", 1)
    resp = client.post(
        "/api/v1/admin/rate_limit/clear",
        content=b"{}",
        headers={"content-type": "application/json"},
    )
    assert resp.status_code == 413
    assert "too large" in resp.json()["detail"]

    # Stream-level limit breach.
    monkeypatch.setattr(rc, "maybe_parse_content_length", lambda _value: 0)

    def _raise_too_large(_stream, *, max_bytes):
        raise rc.RequestBodyTooLargeError(max_bytes=1, actual_bytes=2)

    monkeypatch.setattr(rc, "read_async_body_with_limit", _raise_too_large)
    resp2 = client.post("/api/v1/admin/rate_limit/clear", json={"a": 1})
    assert resp2.status_code == 413

    # Invalid JSON and non-object JSON.
    monkeypatch.setattr(
        rc,
        "read_async_body_with_limit",
        lambda _s, *, max_bytes: _fake_body(b"{not-json"),
    )
    resp3 = client.post(
        "/api/v1/admin/rate_limit/clear",
        content=b"{not-json",
        headers={"content-type": "application/json"},
    )
    assert resp3.status_code == 400
    assert resp3.json()["detail"] == "invalid JSON body"

    monkeypatch.setattr(
        rc, "read_async_body_with_limit", lambda _s, *, max_bytes: _fake_body(b"[1,2]")
    )
    resp4 = client.post(
        "/api/v1/admin/rate_limit/clear",
        content=b"[1,2]",
        headers={"content-type": "application/json"},
    )
    assert resp4.status_code == 400
    assert resp4.json()["detail"] == "request body must be a JSON object"

    # Empty body yields {} and the route proceeds normally.
    monkeypatch.setattr(rc, "read_async_body_with_limit", _fake_empty)
    monkeypatch.setattr(
        rc._admin_logic,
        "execute_rate_limit_clear",
        lambda **_kwargs: {"cleared": 0},
    )
    resp5 = client.post(
        "/api/v1/admin/rate_limit/clear",
        headers={"content-type": "application/json"},
    )
    assert resp5.status_code == 200
    assert resp5.json()["cleared"] == 0


def test_read_admin_json_body_sentinel_returns_413() -> None:
    """Brief: The audit-omission sentinel short-circuits the body reader with 413.

    Inputs:
      - Fake requests carrying the omission sentinel (instance attribute and
        ASGI scope variants) and streams that raise if read.

    Outputs:
      - None; asserts HTTPException 413 before any stream is touched.
    """

    import asyncio

    from fastapi import HTTPException

    from foghorn.servers.webserver import routes_core as rc

    class _SentinelRequest:
        # JSON content type: the audit middleware only stashes the omission
        # sentinel for accepted body media types.
        headers: ClassVar[dict[str, str]] = {"content-type": "application/json"}
        _audit_body_omitted_too_large = True

        def stream(self):
            raise AssertionError("stream must not be read for sentinel requests")

    class _ScopeSentinelRequest:
        headers: ClassVar[dict[str, str]] = {"content-type": "application/json"}
        scope: ClassVar[dict[str, object]] = {"_audit_body_omitted_too_large": True}

        def stream(self):
            raise AssertionError("stream must not be read for sentinel requests")

    for fake in (_SentinelRequest(), _ScopeSentinelRequest()):
        with pytest.raises(HTTPException) as exc_info:
            asyncio.run(rc._read_admin_json_body(fake))
        assert exc_info.value.status_code == 413
        assert "too large" in exc_info.value.detail


def test_admin_body_omitted_attr_shared_across_modules() -> None:
    """Brief: The omission sentinel name is one shared constant across modules.

    Inputs:
      - None.

    Outputs:
      - None; asserts http_helpers, core and routes_core reference the same
        attribute name used by the audit middleware and the body readers.
    """

    from foghorn.servers.webserver import core as web_core
    from foghorn.servers.webserver import http_helpers
    from foghorn.servers.webserver import routes_core as rc

    assert web_core._AUDIT_BODY_OMITTED_ATTR == http_helpers._AUDIT_BODY_OMITTED_ATTR
    assert rc._AUDIT_BODY_OMITTED_ATTR == http_helpers._AUDIT_BODY_OMITTED_ATTR
    assert http_helpers._AUDIT_BODY_OMITTED_ATTR == "_audit_body_omitted_too_large"


def test_restart_endpoint_clamps_delay_seconds(monkeypatch) -> None:
    """Brief: /api/v1/restart clamps delay_seconds into [0, 300].

    Inputs:
      - monkeypatch: Fake allow rate-limit service and signal capture.
      - Bodies with oversized, negative, NaN, inf and in-range delays.

    Outputs:
      - None; asserts captured delays are clamped and NaN/inf fall back to 1.0.
    """

    captured: list[float] = []
    monkeypatch.setattr(
        routes_core,
        "_schedule_process_signal",
        lambda sig, delay_seconds: captured.append(float(delay_seconds)),
    )
    monkeypatch.setattr(
        routes_core._admin_rate_limit,
        "get_admin_rate_limit_service",
        lambda **_kwargs: _FakeRateService(),
    )

    client = TestClient(_config_app(enable_admin=True), base_url="http://127.0.0.1")

    resp = client.post("/api/v1/restart", json={"delay_seconds": 10000})
    assert resp.status_code == 200
    assert captured[-1] == 300.0

    resp = client.post("/api/v1/restart", json={"delay_seconds": -5})
    assert resp.status_code == 200
    assert captured[-1] == 0.0

    # NaN/Infinity literals: Python's json.loads accepts them; the clamp must
    # fall both back to the default. (httpx refuses to serialize them, so send
    # the raw body.)
    resp = client.post(
        "/api/v1/restart",
        content=b'{"delay_seconds": NaN}',
        headers={"content-type": "application/json"},
    )
    assert resp.status_code == 200
    assert captured[-1] == 1.0

    resp = client.post(
        "/api/v1/restart",
        content=b'{"delay_seconds": Infinity}',
        headers={"content-type": "application/json"},
    )
    assert resp.status_code == 200
    assert captured[-1] == 1.0

    resp = client.post("/api/v1/restart", json={"delay_seconds": 2.5})
    assert resp.status_code == 200
    assert captured[-1] == 2.5


def test_audit_middleware_sentinel_yields_413_on_chunked_oversized_body(
    monkeypatch,
) -> None:
    """Brief: Chunked oversized JSON bodies yield 413 via the omission sentinel.

    Inputs:
      - Full create_app (enable_admin) with an enabled audit logger whose
        db_path is None (log_event no-ops).
      - A 20KB chunked JSON body: no Content-Length, above the middleware's
        16KB capture cap, so the stream is consumed but not stashed.

    Outputs:
      - None; asserts the endpoint reader returns 413 from the sentinel instead
        of proceeding on the exhausted stream (audit #47).
    """

    from foghorn.servers.webserver import RingBuffer, create_app
    from foghorn.servers.webserver.api_request_audit import ApiRequestAuditLogger
    from tests.helpers.webserver_test_cfg import normalize_web_cfg_layout

    cfg = normalize_web_cfg_layout(
        {
            "webserver": {
                "enabled": True,
                "auth": {"mode": "none"},
                "enable_admin": True,
            },
            "server": {"http": {"enabled": True, "auth": {"mode": "none"}}},
        }
    )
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
    assert "too large" in resp.json()["detail"]


def test_admin_config_verify_rejects_non_string_raw_yaml(monkeypatch) -> None:
    """Brief: raw_yaml must be a string or the request is rejected.

    Inputs:
      - monkeypatch: Neutralized admin dependencies.

    Outputs:
      - None; asserts HTTP 400 for a non-string raw_yaml.
    """

    client = _admin_app(monkeypatch, types.SimpleNamespace())
    resp = client.post("/api/v1/admin/config/verify", json={"raw_yaml": 42})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "raw_yaml must be a string"


def test_admin_query_log_clear_branches(monkeypatch) -> None:
    """Brief: query_log/clear handles default filters, bad filters and errors.

    Inputs:
      - monkeypatch: execute_query_log_clear fakes per variant.

    Outputs:
      - None; asserts 200/400 responses and payload passthrough.
    """

    calls: list[dict] = []

    def _clear_ok(**kwargs):
        calls.append(kwargs)
        return {"matched": 2, "deleted": 0, "dry_run": True}

    monkeypatch.setattr(routes_core._admin_logic, "execute_query_log_clear", _clear_ok)
    client = _admin_app(monkeypatch, types.SimpleNamespace())

    resp = client.post("/api/v1/admin/query_log/clear", json={})
    assert resp.status_code == 200
    body = resp.json()
    assert body["matched"] == 2
    assert body["dry_run"] is True
    assert "server_time" in body
    assert calls[-1]["filters"] == {}

    resp2 = client.post("/api/v1/admin/query_log/clear", json={"filters": "nope"})
    assert resp2.status_code == 400
    assert resp2.json()["detail"] == "filters must be an object"

    def _clear_err(**_kwargs):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=400, detail="store gone")

    monkeypatch.setattr(routes_core._admin_logic, "execute_query_log_clear", _clear_err)
    client3 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp3 = client3.post("/api/v1/admin/query_log/clear", json={"filters": {}})
    assert resp3.status_code == 400
    assert resp3.json()["detail"] == "store gone"


def test_admin_rate_limit_keys_and_clear_branches(monkeypatch) -> None:
    """Brief: rate_limit keys/clear validate inputs and map logic errors.

    Inputs:
      - monkeypatch: execute_rate_limit_* fakes per variant.

    Outputs:
      - None; asserts 400 responses for bad bodies and mapped errors.
    """

    def _keys_err(**_kwargs):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=404, detail="no plugins")

    monkeypatch.setattr(routes_core._admin_logic, "execute_rate_limit_keys_list", _keys_err)
    client = _admin_app(monkeypatch, types.SimpleNamespace())
    resp = client.get("/api/v1/admin/rate_limit/keys")
    assert resp.status_code == 404
    assert resp.json()["detail"] == "no plugins"

    def _clear_ok(**_kwargs):
        return {"cleared": 1}

    monkeypatch.setattr(routes_core._admin_logic, "execute_rate_limit_clear", _clear_ok)
    resp2 = client.post("/api/v1/admin/rate_limit/clear", json={"key": 42})
    assert resp2.status_code == 400
    assert resp2.json()["detail"] == "key must be a string"

    resp3 = client.post("/api/v1/admin/rate_limit/clear", json={"plugin": 7})
    assert resp3.status_code == 400
    assert resp3.json()["detail"] == "plugin must be a string"

    def _clear_err(**_kwargs):
        raise routes_core._admin_logic.AdminLogicHttpError(
            status_code=400, detail="nothing to clear"
        )

    monkeypatch.setattr(routes_core._admin_logic, "execute_rate_limit_clear", _clear_err)
    client4 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp4 = client4.post("/api/v1/admin/rate_limit/clear", json={})
    assert resp4.status_code == 400
    assert resp4.json()["detail"] == "nothing to clear"

    def _clear_ok2(**_kwargs):
        return {"cleared": 2}

    monkeypatch.setattr(routes_core._admin_logic, "execute_rate_limit_clear", _clear_ok2)
    client5 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp5 = client5.post("/api/v1/admin/rate_limit/clear", json={"include_global": True})
    assert resp5.status_code == 200
    assert resp5.json()["cleared"] == 2
    assert "server_time" in resp5.json()


def test_admin_records_validate_apply_delete_paths(monkeypatch) -> None:
    """Brief: Records validate/apply/delete routes cover success and errors.

    Inputs:
      - monkeypatch: execute_records_* fakes plus neutralized dependencies.

    Outputs:
      - None; asserts 200/400/404/409 responses and payload passthrough.
    """

    monkeypatch.setattr(
        routes_core._admin_logic, "execute_records_validate", lambda **_kw: {"ok": True}
    )
    client = _admin_app(monkeypatch, types.SimpleNamespace())
    resp = client.post("/api/v1/admin/records/zone/validate", json={"plugin": "zone_records"})
    assert resp.status_code == 200
    assert "server_time" in resp.json()

    resp_np = client.post("/api/v1/admin/records/zone/validate", json={})
    assert resp_np.status_code == 400
    assert resp_np.json()["detail"] == "plugin is required"

    def _v_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=400, detail="bad target")

    monkeypatch.setattr(routes_core._admin_logic, "execute_records_validate", _v_err)
    client2 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp2 = client2.post("/api/v1/admin/records/zone/validate", json={"plugin": "zone_records"})
    assert resp2.status_code == 400
    assert resp2.json()["detail"] == "bad target"

    monkeypatch.setattr(
        routes_core._admin_logic,
        "execute_records_apply",
        lambda **_kw: {"applied": 1},
    )
    client3 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp3 = client3.post(
        "/api/v1/admin/records/zone/apply",
        json={"plugin": "zone_records", "persist": True},
    )
    assert resp3.status_code == 200
    assert resp3.json()["applied"] == 1

    def _a_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=409, detail="conflict")

    monkeypatch.setattr(routes_core._admin_logic, "execute_records_apply", _a_err)
    client4 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp4 = client4.post("/api/v1/admin/records/zone/apply", json={"plugin": "zone_records"})
    assert resp4.status_code == 409

    monkeypatch.setattr(
        routes_core._admin_logic,
        "execute_records_delete",
        lambda **_kw: {"deleted": 2},
    )
    client5 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp5 = client5.post("/api/v1/admin/records/zone/delete", json={"plugin": "zone_records"})
    assert resp5.status_code == 200
    assert resp5.json()["deleted"] == 2
    assert "server_time" in resp5.json()

    def _d_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=404, detail="no zone")

    monkeypatch.setattr(routes_core._admin_logic, "execute_records_delete", _d_err)
    client6 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp6 = client6.post("/api/v1/admin/records/zone/delete", json={"plugin": "zone_records"})
    assert resp6.status_code == 404


def test_admin_restart_status_and_tasks(monkeypatch) -> None:
    """Brief: Restart status and tasks endpoints return built payloads.

    Inputs:
      - monkeypatch: _endpoint_services result builders faked per endpoint.

    Outputs:
      - None; asserts 200 responses and payload contents.
    """

    monkeypatch.setattr(
        routes_core._endpoint_services,
        "build_admin_restart_status_result",
        lambda **_kw: (200, {"ok": True}),
    )
    monkeypatch.setattr(
        routes_core._endpoint_services,
        "build_admin_tasks_result",
        lambda **_kw: (200, {"tasks": [], "count": 0}),
    )
    client = _admin_app(monkeypatch, types.SimpleNamespace())
    resp = client.get("/api/v1/admin/restart/status")
    assert resp.status_code == 200
    assert resp.json()["ok"] is True
    resp2 = client.get("/api/v1/admin/tasks", params={"limit": 10})
    assert resp2.status_code == 200
    assert resp2.json()["tasks"] == []


def test_admin_config_diff_and_lint(monkeypatch) -> None:
    """Brief: Config diff/lint routes cover success and mapped errors.

    Inputs:
      - monkeypatch: build_config_diff_payload/build_config_lint_payload fakes.

    Outputs:
      - None; asserts 200 with server_time and mapped 400/500 errors.
    """

    monkeypatch.setattr(
        routes_core._admin_logic,
        "build_config_diff_payload",
        lambda **_kw: {"diff": "same"},
    )
    client = _admin_app(monkeypatch, types.SimpleNamespace())
    resp = client.post("/api/v1/admin/config/diff", json={})
    assert resp.status_code == 200
    assert "server_time" in resp.json()

    def _diff_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=400, detail="bad yaml")

    monkeypatch.setattr(routes_core._admin_logic, "build_config_diff_payload", _diff_err)
    client2 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp2 = client2.post("/api/v1/admin/config/diff", json={"raw_yaml": "webserver: {"})
    assert resp2.status_code == 400
    assert resp2.json()["detail"] == "bad yaml"

    monkeypatch.setattr(
        routes_core._admin_logic,
        "build_config_lint_payload",
        lambda **_kw: {"lint": "ok"},
    )
    client3 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp3 = client3.post("/api/v1/admin/config/lint", json={"raw_yaml": "webserver: {}"})
    assert resp3.status_code == 200

    def _lint_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=500, detail="lint failed")

    monkeypatch.setattr(routes_core._admin_logic, "build_config_lint_payload", _lint_err)
    client4 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp4 = client4.post("/api/v1/admin/config/lint", json={})
    assert resp4.status_code == 500


def test_admin_query_log_export_and_compact(monkeypatch) -> None:
    """Brief: Query-log export/compact validate inputs and map errors.

    Inputs:
      - monkeypatch: execute_query_log_export/compact fakes per variant.

    Outputs:
      - None; asserts 200/400/500 responses and filter/limit validation.
    """

    monkeypatch.setattr(
        routes_core._admin_logic,
        "execute_query_log_export",
        lambda **_kw: {"rows": 1},
    )
    client = _admin_app(monkeypatch, types.SimpleNamespace())
    resp = client.post("/api/v1/admin/query_log/export", json={})
    assert resp.status_code == 200
    assert "server_time" in resp.json()

    resp_bad = client.post("/api/v1/admin/query_log/export", json={"filters": "x"})
    assert resp_bad.status_code == 400
    assert resp_bad.json()["detail"] == "filters must be an object"

    resp_lim = client.post("/api/v1/admin/query_log/export", json={"limit": -1})
    assert resp_lim.status_code == 400
    assert resp_lim.json()["detail"] == "limit must be > 0"

    # Non-numeric limit is a 400 (no 500 from an unguarded int() coercion).
    resp_str_lim = client.post("/api/v1/admin/query_log/export", json={"limit": "abc"})
    assert resp_str_lim.status_code == 400
    assert resp_str_lim.json()["detail"] == "limit must be an integer"

    def _exp_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=500, detail="export failed")

    monkeypatch.setattr(routes_core._admin_logic, "execute_query_log_export", _exp_err)
    client2 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp2 = client2.post(
        "/api/v1/admin/query_log/export",
        json={"filters": {}, "limit": 10, "format": "json"},
    )
    assert resp2.status_code == 500

    monkeypatch.setattr(
        routes_core._admin_logic,
        "execute_query_log_compact",
        lambda **_kw: {"mode": "vacuum", "dry_run": True},
    )
    client3 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp3 = client3.post("/api/v1/admin/query_log/compact", json={})
    assert resp3.status_code == 200

    def _comp_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=400, detail="compact failed")

    monkeypatch.setattr(routes_core._admin_logic, "execute_query_log_compact", _comp_err)
    client4 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp4 = client4.post(
        "/api/v1/admin/query_log/compact", json={"mode": "rebuild", "dry_run": False}
    )
    assert resp4.status_code == 400


def test_admin_rate_limit_hot_keys_and_reset_counters(monkeypatch) -> None:
    """Brief: Hot-keys and reset-counter routes validate plugin input.

    Inputs:
      - monkeypatch: execute_rate_limit_hot_keys/reset_counters fakes.

    Outputs:
      - None; asserts 200/400/404 responses and plugin type checks.
    """

    monkeypatch.setattr(
        routes_core._admin_logic,
        "execute_rate_limit_hot_keys",
        lambda **_kw: {"keys": []},
    )
    client = _admin_app(monkeypatch, types.SimpleNamespace())
    resp = client.get("/api/v1/admin/rate_limit/hot_keys")
    assert resp.status_code == 200

    def _hk_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=404, detail="no plugin")

    monkeypatch.setattr(routes_core._admin_logic, "execute_rate_limit_hot_keys", _hk_err)
    client2 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp2 = client2.get("/api/v1/admin/rate_limit/hot_keys", params={"plugin": "x", "limit": 500})
    assert resp2.status_code == 404

    monkeypatch.setattr(
        routes_core._admin_logic,
        "execute_rate_limit_reset_counters",
        lambda **_kw: {"reset": 1},
    )
    client3 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp3 = client3.post(
        "/api/v1/admin/rate_limit/reset_counters",
        json={"plugin": " x ", "include_global": True},
    )
    assert resp3.status_code == 200

    resp_bad = client3.post("/api/v1/admin/rate_limit/reset_counters", json={"plugin": 42})
    assert resp_bad.status_code == 400
    assert resp_bad.json()["detail"] == "plugin must be a string"

    def _rc_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=400, detail="reset failed")

    monkeypatch.setattr(routes_core._admin_logic, "execute_rate_limit_reset_counters", _rc_err)
    client4 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp4 = client4.post("/api/v1/admin/rate_limit/reset_counters", json={})
    assert resp4.status_code == 400


def test_admin_records_list_and_purge_expired(monkeypatch) -> None:
    """Brief: Records list/purge routes cover success and mapped errors.

    Inputs:
      - monkeypatch: execute_records_list/purge_expired fakes per variant.

    Outputs:
      - None; asserts 200 with server_time and mapped 400/404 errors.
    """

    monkeypatch.setattr(
        routes_core._admin_logic,
        "execute_records_list",
        lambda **_kw: {"records": []},
    )
    client = _admin_app(monkeypatch, types.SimpleNamespace())
    resp = client.post("/api/v1/admin/records/zone/list", json={"plugin": "zone_records"})
    assert resp.status_code == 200
    assert "server_time" in resp.json()

    def _list_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=404, detail="no zone")

    monkeypatch.setattr(routes_core._admin_logic, "execute_records_list", _list_err)
    client2 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp2 = client2.post("/api/v1/admin/records/zone/list", json={"plugin": "zone_records"})
    assert resp2.status_code == 404

    monkeypatch.setattr(
        routes_core._admin_logic,
        "execute_records_purge_expired",
        lambda **_kw: {"purged": 0},
    )
    client3 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp3 = client3.post(
        "/api/v1/admin/records/zone/purge_expired", json={"plugin": "zone_records"}
    )
    assert resp3.status_code == 200

    def _purge_err(**_kw):
        raise routes_core._admin_logic.AdminLogicHttpError(status_code=400, detail="purge failed")

    monkeypatch.setattr(routes_core._admin_logic, "execute_records_purge_expired", _purge_err)
    client4 = _admin_app(monkeypatch, types.SimpleNamespace())
    resp4 = client4.post(
        "/api/v1/admin/records/zone/purge_expired", json={"plugin": "zone_records"}
    )
    assert resp4.status_code == 400


def test_admin_version_compat_and_diag_snapshot(monkeypatch) -> None:
    """Brief: Version-compat and diag snapshot endpoints return payloads.

    Inputs:
      - monkeypatch: _endpoint_services result builders faked per endpoint.

    Outputs:
      - None; asserts 200 responses and payload contents.
    """

    monkeypatch.setattr(
        routes_core._endpoint_services,
        "build_admin_version_compat_result",
        lambda **_kw: (200, {"compat": "ok"}),
    )
    monkeypatch.setattr(
        routes_core._endpoint_services,
        "build_admin_diag_runtime_snapshot_result",
        lambda **_kw: (200, {"snapshot": {}}),
    )
    client = _admin_app(monkeypatch, types.SimpleNamespace())
    resp = client.get("/api/v1/admin/version/compat")
    assert resp.status_code == 200
    assert resp.json()["compat"] == "ok"
    resp2 = client.get("/api/v1/admin/diag/runtime-snapshot")
    assert resp2.status_code == 200
    assert "snapshot" in resp2.json()
