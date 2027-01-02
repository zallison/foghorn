"""Brief: Tests for GET /api/v1/plugins/available (addable plugin types).

Inputs:
  - None

Outputs:
  - None (pytest assertions)
"""

from __future__ import annotations

from typing import Any

import pytest

try:  # FastAPI is an optional dependency
    from fastapi.testclient import TestClient
except ModuleNotFoundError:  # pragma: no cover - environment dependent
    TestClient = None
    pytest.skip(
        "fastapi not installed; skipping plugin-types route tests",
        allow_module_level=True,
    )

from foghorn.plugins.resolve.base import BasePlugin
from foghorn.servers.webserver import create_app
from foghorn.servers.webserver.admin_logic import (
    AdminLogicHttpError,
    collect_plugin_types,
)


def _cfg(*, auth: dict[str, Any] | None = None) -> dict[str, Any]:
    """Brief: Build a minimal webserver config with feature gates on.

    Inputs:
      - auth: Optional webserver.auth mapping (e.g. {"mode": "none"}).

    Outputs:
      - Config dict usable with create_app.
    """
    http: dict[str, Any] = {
        "enabled": True,
        "host": "127.0.0.1",
        "port": 0,
        "index": True,
        "enable_api": True,
        "enable_admin": True,
        "enable_schema": True,
        "enable_docs": True,
    }
    if auth is not None:
        http["auth"] = auth
    return {"server": {"http": http}}


def _client(*, auth: dict[str, Any] | None = None) -> TestClient:
    app = create_app(
        stats=None,
        config=_cfg(auth=auth),
        log_buffer=None,
        config_path=None,
        runtime_state=None,
        plugins=[],
    )
    return TestClient(app, base_url="http://127.0.0.1")


class FakeA(BasePlugin):
    """Brief: First line of fake plugin A."""

    @classmethod
    def get_config_model(cls) -> Any:
        return object()


class FakeB(BasePlugin):
    @classmethod
    def get_config_model(cls) -> Any:
        return None


def test_collect_plugin_types_dedupes_aliases_and_sorts() -> None:
    """Brief: Unit-test dedupe, sorting, description and model flag."""
    registry = {
        "fake_a": FakeA,
        "fake_a_alt": FakeA,  # duplicate class under a second alias
        "fake_b": FakeB,
        "not_a_class": "nope",  # must be skipped
    }
    entries = collect_plugin_types(discover=lambda: registry)
    assert [entry["type"] for entry in entries] == ["fake_a", "fake_b"]
    a = entries[0]
    assert a["name"] == "FakeA"
    assert a["aliases"] == ["fake_a", "fake_a_alt"]
    assert a["description"] == "First line of fake plugin A."
    assert a["has_config_model"] is True
    assert entries[1]["has_config_model"] is False
    assert entries[1]["aliases"] == ["fake_b"]


def test_collect_plugin_types_strips_brief_marker_and_truncates() -> None:
    """Brief: Description cleaning: Brief: marker stripped, 300-char cap."""
    long_text = "x" * 400

    class _Doc(BasePlugin):
        __doc__ = "Brief: " + long_text  # type: ignore[assignment]

        @classmethod
        def get_config_model(cls) -> Any:
            return None

    entries = collect_plugin_types(discover=lambda: {"doc": _Doc})
    assert entries[0]["description"] == "x" * 300


def test_collect_plugin_types_empty_registry() -> None:
    assert collect_plugin_types(discover=dict) == []
    assert collect_plugin_types(discover=lambda: None) == []


def test_collect_plugin_types_defensive_on_broken_class() -> None:
    """Brief: A class whose get_config_model() raises still yields an entry."""

    class _Broken(BasePlugin):
        @classmethod
        def get_config_model(cls) -> Any:
            raise RuntimeError("boom")

    entries = collect_plugin_types(discover=lambda: {"broken": _Broken})
    assert len(entries) == 1
    assert entries[0]["type"] == "_Broken"
    assert entries[0]["has_config_model"] is False


def test_collect_plugin_types_discovery_failure_raises_500() -> None:
    def _boom() -> Any:
        raise RuntimeError("discovery exploded")

    with pytest.raises(AdminLogicHttpError) as excinfo:
        collect_plugin_types(discover=_boom)
    assert excinfo.value.status_code == 500
    assert "discovery exploded" in excinfo.value.detail


def test_route_lists_available_plugin_types() -> None:
    """Brief: Happy path against the real discovery registry."""
    client = _client(auth={"mode": "none"})
    resp = client.get("/api/v1/plugins/available")
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body.get("server_time"), str)
    plugins = body["plugins"]
    assert isinstance(plugins, list) and plugins
    types = [entry["type"] for entry in plugins]
    assert types == sorted(types)
    assert len(types) == len(set(types))  # one entry per class
    for entry in plugins:
        assert set(entry) == {
            "type",
            "name",
            "module",
            "description",
            "aliases",
            "has_config_model",
        }
    by_type = {entry["type"]: entry for entry in plugins}
    assert "filter" in by_type
    assert by_type["filter"]["has_config_model"] is True
    assert "rate_limit" in by_type


def test_route_requires_auth_when_token_configured() -> None:
    client = _client(auth={"mode": "token", "token": "sekret"})
    assert client.get("/api/v1/plugins/available").status_code == 401
    ok = client.get(
        "/api/v1/plugins/available",
        headers={"Authorization": "Bearer sekret"},
    )
    assert ok.status_code == 200
    assert ok.json()["plugins"]


def test_route_empty_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("foghorn.servers.webserver.admin_logic.discover_plugins", dict)
    client = _client(auth={"mode": "none"})
    resp = client.get("/api/v1/plugins/available")
    assert resp.status_code == 200
    assert resp.json()["plugins"] == []


def test_route_discovery_failure_returns_500(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom() -> Any:
        raise RuntimeError("discovery exploded")

    monkeypatch.setattr("foghorn.servers.webserver.admin_logic.discover_plugins", _boom)
    client = _client(auth={"mode": "none"})
    resp = client.get("/api/v1/plugins/available")
    assert resp.status_code == 500
    assert "discovery exploded" in resp.json()["detail"]
