"""Brief: Coverage gap tests for admin handlers in threaded_handlers.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import types
from typing import Any

import foghorn.servers.webserver as web_mod
from foghorn.servers.webserver import threaded_handlers as th_mod


def _make_handler(monkeypatch, **server_attrs: Any):
    """Build a synthetic admin handler with captured send/audit calls."""

    h = web_mod._ThreadedAdminRequestHandler.__new__(
        web_mod._ThreadedAdminRequestHandler
    )
    base: dict[str, Any] = {
        "plugins": [],
        "stats": None,
        "config": {},
        "config_path": None,
    }
    base.update(server_attrs)
    h.server = types.SimpleNamespace(**base)
    h.headers = {}

    sent: list[tuple[int, dict[str, Any]]] = []
    audits: list[dict[str, Any]] = []
    monkeypatch.setattr(
        h,
        "_send_json",
        lambda code, payload, headers=None: sent.append((int(code), dict(payload))),
    )
    monkeypatch.setattr(h, "_admin_audit", lambda **kwargs: audits.append(dict(kwargs)))
    monkeypatch.setattr(h, "_admin_runtime_state", lambda: object())
    return h, sent, audits


def _gate(monkeypatch, h, ok: bool) -> None:
    monkeypatch.setattr(h, "_require_admin_action", lambda *, action: ok)


# ---------------------------------------------------------------------------
# _require_admin_action / auth+rate gates
# ---------------------------------------------------------------------------


def test_require_admin_action_denied_by_auth(monkeypatch) -> None:
    """Brief: _require_admin_action returns False when auth fails.

    Inputs:
      - monkeypatch: auth returns False.

    Outputs:
      - None; asserts False without consulting the rate limiter.
    """

    h, _sent, _audits = _make_handler(monkeypatch)
    monkeypatch.setattr(h, "_require_auth", lambda: False)

    def _boom(**kwargs):
        raise AssertionError("rate limiter must not run")

    monkeypatch.setattr(h, "_enforce_admin_rate_limit", _boom)
    assert h._require_admin_action(action="admin.x") is False


def test_admin_capabilities_early_returns(monkeypatch) -> None:
    """Brief: _handle_admin_capabilities returns on auth/rate-limit failure.

    Inputs:
      - monkeypatch: auth False, then rate limit False.

    Outputs:
      - None; asserts no response sent on either gate failure.
    """

    h, sent, _audits = _make_handler(monkeypatch)

    monkeypatch.setattr(h, "_require_auth", lambda: False)
    h._handle_admin_capabilities()
    assert sent == []

    monkeypatch.setattr(h, "_require_auth", lambda: True)
    monkeypatch.setattr(h, "_enforce_admin_rate_limit", lambda **k: False)
    h._handle_admin_capabilities()
    assert sent == []


def test_admin_audit_early_returns_and_list_failure(monkeypatch) -> None:
    """Brief: _handle_admin_audit gates and swallows list failures.

    Inputs:
      - monkeypatch: auth/rate gates, then a runtime state whose
        list_audit_events raises.

    Outputs:
      - None; asserts gate returns and empty items on exception.
    """

    h, sent, _audits = _make_handler(monkeypatch)

    monkeypatch.setattr(h, "_require_auth", lambda: False)
    h._handle_admin_audit({})
    assert sent == []

    monkeypatch.setattr(h, "_require_auth", lambda: True)
    monkeypatch.setattr(h, "_enforce_admin_rate_limit", lambda **k: False)
    h._handle_admin_audit({})
    assert sent == []

    class _BadState:
        @staticmethod
        def list_audit_events(**kwargs):
            raise RuntimeError("audit store down")

    monkeypatch.setattr(h, "_admin_runtime_state", lambda: _BadState())
    monkeypatch.setattr(h, "_enforce_admin_rate_limit", lambda **k: True)
    h._handle_admin_audit({"limit": ["5"]})
    assert sent[-1][0] == 200
    assert sent[-1][1]["items"] == []
    assert sent[-1][1]["count"] == 0


def test_admin_audit_clear_paths(monkeypatch) -> None:
    """Brief: _handle_admin_audit_clear covers gates, success and failures.

    Inputs:
      - monkeypatch: gates, then runtime states with/without clear_audit_events.

    Outputs:
      - None; asserts removed counts and swallowed exceptions.
    """

    h, sent, audits = _make_handler(monkeypatch)

    monkeypatch.setattr(h, "_require_auth", lambda: False)
    h._handle_admin_audit_clear()
    assert sent == []

    monkeypatch.setattr(h, "_require_auth", lambda: True)
    monkeypatch.setattr(h, "_enforce_admin_rate_limit", lambda **k: False)
    h._handle_admin_audit_clear()
    assert sent == []

    # No clear function -> removed stays 0.
    monkeypatch.setattr(h, "_enforce_admin_rate_limit", lambda **k: True)
    monkeypatch.setattr(h, "_admin_runtime_state", lambda: object())
    h._handle_admin_audit_clear()
    assert sent[-1][1]["removed"] == 0
    assert audits[-1]["details"]["removed"] == 0

    # Clear function returns a count.
    class _State:
        @staticmethod
        def clear_audit_events():
            return 7

    monkeypatch.setattr(h, "_admin_runtime_state", lambda: _State())
    h._handle_admin_audit_clear()
    assert sent[-1][1]["removed"] == 7

    # Clear function raises -> removed falls back to 0.
    class _BadState:
        @staticmethod
        def clear_audit_events():
            raise RuntimeError("nope")

    monkeypatch.setattr(h, "_admin_runtime_state", lambda: _BadState())
    h._handle_admin_audit_clear()
    assert sent[-1][1]["removed"] == 0


# ---------------------------------------------------------------------------
# Delegation handlers (restart status, tasks, config diff/lint, exports)
# ---------------------------------------------------------------------------


def test_admin_restart_status_gates_and_success(monkeypatch) -> None:
    """Brief: _handle_admin_restart_status honors the gate and delegates.

    Inputs:
      - monkeypatch: gate toggles and stubbed endpoint service.

    Outputs:
      - None; asserts silence when gated and 200 payload otherwise.
    """

    h, sent, _audits = _make_handler(monkeypatch)
    _gate(monkeypatch, h, False)
    h._handle_admin_restart_status()
    assert sent == []

    calls: list[dict[str, Any]] = []

    def _fake_result(**kwargs):
        calls.append(kwargs)
        return 200, {"ok": True}

    monkeypatch.setattr(
        th_mod._endpoint_services,
        "build_admin_restart_status_result",
        _fake_result,
    )
    _gate(monkeypatch, h, True)
    h._handle_admin_restart_status()
    assert sent[-1] == (200, {"ok": True})
    assert calls[0]["runtime_state"] is not None


def test_admin_tasks_clamps_limit_and_delegates(monkeypatch) -> None:
    """Brief: _handle_admin_tasks clamps limit and forwards filters.

    Inputs:
      - monkeypatch: gate True and stubbed endpoint service.

    Outputs:
      - None; asserts limit clamped to 500 and payload returned.
    """

    h, sent, _audits = _make_handler(monkeypatch)
    calls: list[dict[str, Any]] = []

    def _fake_result(**kwargs):
        calls.append(kwargs)
        return 200, {"tasks": []}

    monkeypatch.setattr(
        th_mod._endpoint_services, "build_admin_tasks_result", _fake_result
    )
    _gate(monkeypatch, h, True)

    h._handle_admin_tasks({"limit": ["9999"], "task_type": ["t"], "status": ["s"]})
    assert calls[0]["limit"] == 500
    assert calls[0]["task_type"] == "t"
    assert calls[0]["status"] == "s"
    assert sent[-1] == (200, {"tasks": []})

    h._handle_admin_tasks({"limit": ["0"]})
    assert calls[1]["limit"] == 1


def test_admin_config_diff_branches(monkeypatch) -> None:
    """Brief: _handle_admin_config_diff validates input and maps errors.

    Inputs:
      - monkeypatch: gate True; diff payload builder variants.

    Outputs:
      - None; asserts 400 on bad raw_yaml, success payload and error mapping.
    """

    h, sent, _audits = _make_handler(monkeypatch)
    _gate(monkeypatch, h, True)

    h._handle_admin_config_diff({"raw_yaml": 123})
    assert sent[-1][0] == 400
    assert sent[-1][1]["detail"] == "raw_yaml must be a string"

    def _ok_builder(**kwargs):
        return {"diff": kwargs["raw_yaml"]}

    monkeypatch.setattr(th_mod._admin_logic, "build_config_diff_payload", _ok_builder)
    h._handle_admin_config_diff({"raw_yaml": "a: 1"})
    assert sent[-1][0] == 200
    assert sent[-1][1]["diff"] == "a: 1"
    assert "server_time" in sent[-1][1]

    h._handle_admin_config_diff({})
    assert sent[-1][1]["diff"] is None

    def _boom_builder(**kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(400, "bad yaml")

    monkeypatch.setattr(th_mod._admin_logic, "build_config_diff_payload", _boom_builder)
    h._handle_admin_config_diff({"raw_yaml": "%%%"})
    assert sent[-1][0] == 400
    assert sent[-1][1]["detail"] == "bad yaml"


def test_admin_config_lint_branches(monkeypatch) -> None:
    """Brief: _handle_admin_config_lint validates input and maps errors.

    Inputs:
      - monkeypatch: gate True; lint payload builder variants.

    Outputs:
      - None; asserts 400 on bad raw_yaml, success payload and error mapping.
    """

    h, sent, _audits = _make_handler(monkeypatch)
    _gate(monkeypatch, h, True)

    h._handle_admin_config_lint({"raw_yaml": ["x"]})
    assert sent[-1][0] == 400

    monkeypatch.setattr(
        th_mod._admin_logic,
        "build_config_lint_payload",
        lambda **kwargs: {"lint": kwargs["raw_yaml"]},
    )
    h._handle_admin_config_lint({"raw_yaml": "a: 1"})
    assert sent[-1][1]["lint"] == "a: 1"

    def _boom_builder(**kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(422, "lint failed")

    monkeypatch.setattr(th_mod._admin_logic, "build_config_lint_payload", _boom_builder)
    h._handle_admin_config_lint({"raw_yaml": "%%%"})
    assert sent[-1][0] == 422


def _store_handler(monkeypatch, store: Any):
    """Return a handler whose server exposes stats with the given store."""

    class _Collector:
        def __init__(self, store):
            self._store = store

    h, sent, audits = _make_handler(monkeypatch, stats=_Collector(store))
    _gate(monkeypatch, h, True)
    monkeypatch.setattr(h, "_require_auth", lambda: True)
    monkeypatch.setattr(h, "_enforce_admin_rate_limit", lambda **k: True)
    return h, sent, audits


def test_admin_query_log_export_branches(monkeypatch) -> None:
    """Brief: _handle_admin_query_log_export validates and maps errors.

    Inputs:
      - monkeypatch: store-backed server; export executor variants.

    Outputs:
      - None; asserts 400 branches, success payload and error mapping.
    """

    h, sent, _audits = _store_handler(monkeypatch, store=object())

    h._handle_admin_query_log_export({"filters": []})
    assert sent[-1][1]["detail"] == "filters must be an object"

    h._handle_admin_query_log_export({"filters": {}, "limit": "-5"})
    assert sent[-1][1]["detail"] == "limit must be > 0"

    def _ok_export(**kwargs):
        return {"exported": kwargs["limit"], "fmt": kwargs["export_format"]}

    monkeypatch.setattr(th_mod._admin_logic, "execute_query_log_export", _ok_export)
    h._handle_admin_query_log_export({"filters": {"qname": "x"}, "limit": 10})
    assert sent[-1][0] == 200
    assert sent[-1][1]["exported"] == 10
    assert "server_time" in sent[-1][1]

    def _boom_export(**kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(500, "store gone")

    monkeypatch.setattr(th_mod._admin_logic, "execute_query_log_export", _boom_export)
    h._handle_admin_query_log_export({})
    assert sent[-1][0] == 500
    assert sent[-1][1]["detail"] == "store gone"


def test_admin_query_log_compact_branches(monkeypatch) -> None:
    """Brief: _handle_admin_query_log_compact delegates and maps errors.

    Inputs:
      - monkeypatch: store-backed server; compact executor variants.

    Outputs:
      - None; asserts success payload and error mapping.
    """

    h, sent, _audits = _store_handler(monkeypatch, store=object())

    def _ok_compact(**kwargs):
        return {"mode": kwargs["mode"], "dry_run": kwargs["dry_run"]}

    monkeypatch.setattr(th_mod._admin_logic, "execute_query_log_compact", _ok_compact)
    h._handle_admin_query_log_compact({"mode": "analyze", "dry_run": False})
    assert sent[-1][0] == 200
    assert sent[-1][1]["mode"] == "analyze"
    assert sent[-1][1]["dry_run"] is False
    assert "server_time" in sent[-1][1]

    def _boom_compact(**kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(409, "busy")

    monkeypatch.setattr(th_mod._admin_logic, "execute_query_log_compact", _boom_compact)
    h._handle_admin_query_log_compact({})
    assert sent[-1][0] == 409


def test_admin_rate_limit_hot_keys_branches(monkeypatch) -> None:
    """Brief: _handle_admin_rate_limit_hot_keys delegates and maps errors.

    Inputs:
      - monkeypatch: gate True; hot-keys executor variants.

    Outputs:
      - None; asserts success payload and error mapping.
    """

    h, sent, _audits = _make_handler(monkeypatch, plugins=["p1"])
    _gate(monkeypatch, h, True)

    def _ok_hot(**kwargs):
        return {"keys": [], "plugins": kwargs["plugins"]}

    monkeypatch.setattr(th_mod._admin_logic, "execute_rate_limit_hot_keys", _ok_hot)
    h._handle_admin_rate_limit_hot_keys({"plugin": ["p1"], "limit": ["999"]})
    assert sent[-1][0] == 200
    assert sent[-1][1]["plugins"] == ["p1"]

    def _boom_hot(**kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(404, "unknown plugin")

    monkeypatch.setattr(th_mod._admin_logic, "execute_rate_limit_hot_keys", _boom_hot)
    h._handle_admin_rate_limit_hot_keys({})
    assert sent[-1][0] == 404


def test_admin_rate_limit_reset_counters_branches(monkeypatch) -> None:
    """Brief: _handle_admin_rate_limit_reset_counters validates and delegates.

    Inputs:
      - monkeypatch: gate True; reset executor variants.

    Outputs:
      - None; asserts 400 on bad plugin, success and error mapping.
    """

    h, sent, _audits = _make_handler(monkeypatch, plugins=["p1"])
    _gate(monkeypatch, h, True)

    h._handle_admin_rate_limit_reset_counters({"plugin": 5})
    assert sent[-1][1]["detail"] == "plugin must be a string"

    def _ok_reset(**kwargs):
        return {"reset": kwargs["plugin_name"]}

    monkeypatch.setattr(
        th_mod._admin_logic,
        "execute_rate_limit_reset_counters",
        _ok_reset,
    )
    h._handle_admin_rate_limit_reset_counters(
        {"plugin": " p1 ", "include_global": True}
    )
    assert sent[-1][1]["reset"] == "p1"

    def _boom_reset(**kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(500, "boom")

    monkeypatch.setattr(
        th_mod._admin_logic,
        "execute_rate_limit_reset_counters",
        _boom_reset,
    )
    h._handle_admin_rate_limit_reset_counters({})
    assert sent[-1][0] == 500


def test_admin_version_compat_and_diag_snapshot(monkeypatch) -> None:
    """Brief: version-compat and diag snapshot handlers delegate results.

    Inputs:
      - monkeypatch: gate True; stubbed endpoint services.

    Outputs:
      - None; asserts both handlers return the service status/payload.
    """

    h, sent, _audits = _make_handler(monkeypatch, plugins=["p1"], stats=object())
    _gate(monkeypatch, h, True)

    monkeypatch.setattr(
        th_mod._endpoint_services,
        "build_admin_version_compat_result",
        lambda **kwargs: (200, {"compat": kwargs["plugins"]}),
    )
    h._handle_admin_version_compat()
    assert sent[-1] == (200, {"compat": ["p1"]})

    monkeypatch.setattr(
        th_mod._endpoint_services,
        "build_admin_diag_runtime_snapshot_result",
        lambda **kwargs: (201, {"snap": True}),
    )
    h._handle_admin_diag_runtime_snapshot()
    assert sent[-1] == (201, {"snap": True})


# ---------------------------------------------------------------------------
# Gate-based handlers with their own auth/rate checks
# ---------------------------------------------------------------------------


def _open_handler(monkeypatch, **server_attrs: Any):
    """Handler with auth + rate limit open and sends/audits captured."""

    h, sent, audits = _make_handler(monkeypatch, **server_attrs)
    monkeypatch.setattr(h, "_require_auth", lambda: True)
    monkeypatch.setattr(h, "_enforce_admin_rate_limit", lambda **k: True)
    return h, sent, audits


def test_admin_config_verify_branches(monkeypatch) -> None:
    """Brief: _handle_admin_config_verify covers gates, 400, errors and edges.

    Inputs:
      - monkeypatch: verify builder variants and runtime state.

    Outputs:
      - None; asserts 400 on bad raw_yaml, audit+send on logic error, and
        swallowed set_last_config_verify failures.
    """

    h, sent, audits = _open_handler(monkeypatch)

    # Gate failures.
    monkeypatch.setattr(h, "_require_auth", lambda: False)
    h._handle_admin_config_verify({})
    assert sent == []
    monkeypatch.setattr(h, "_require_auth", lambda: True)
    monkeypatch.setattr(h, "_enforce_admin_rate_limit", lambda **k: False)
    h._handle_admin_config_verify({})
    assert sent == []
    monkeypatch.setattr(h, "_enforce_admin_rate_limit", lambda **k: True)

    # Bad raw_yaml type.
    h._handle_admin_config_verify({"raw_yaml": 7})
    assert sent[-1][0] == 400
    assert sent[-1][1]["detail"] == "raw_yaml must be a string"

    # Logic error -> audit false + error send.
    def _boom_builder(**kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(400, "invalid config")

    monkeypatch.setattr(
        th_mod._admin_logic, "build_config_verify_payload", _boom_builder
    )
    h._handle_admin_config_verify({"raw_yaml": "%%%"})
    assert sent[-1][0] == 400
    assert audits[-1]["ok"] is False

    # Success with set_last_config_verify raising -> suppressed warning.
    class _BadSetState:
        @staticmethod
        def set_last_config_verify(payload):
            raise RuntimeError("cannot persist")

    monkeypatch.setattr(
        th_mod._admin_logic,
        "build_config_verify_payload",
        lambda **kwargs: {"valid": True, "path": "/tmp/x"},
    )
    monkeypatch.setattr(h, "_admin_runtime_state", lambda: _BadSetState())
    h._handle_admin_config_verify({"raw_yaml": "a: 1"})
    assert sent[-1][0] == 200
    assert audits[-1]["ok"] is True

    # Success with no set_last_config_verify at all.
    monkeypatch.setattr(h, "_admin_runtime_state", lambda: object())
    h._handle_admin_config_verify({})
    assert sent[-1][0] == 200


def test_admin_query_log_clear_branches(monkeypatch) -> None:
    """Brief: _handle_admin_query_log_clear validates filters and maps errors.

    Inputs:
      - monkeypatch: store-backed server; clear executor variants.

    Outputs:
      - None; asserts 400 branches, error audit and success payload.
    """

    h, sent, audits = _store_handler(monkeypatch, store=object())

    h._handle_admin_query_log_clear({"filters": []})
    assert sent[-1][1]["detail"] == "filters must be an object"

    def _ok_clear(**kwargs):
        return {"matched": 3, "deleted": 0, "dry_run": kwargs["dry_run"]}

    monkeypatch.setattr(th_mod._admin_logic, "execute_query_log_clear", _ok_clear)
    h._handle_admin_query_log_clear({"filters": {}, "dry_run": True})
    assert sent[-1][0] == 200
    assert audits[-1]["ok"] is True
    assert audits[-1]["details"]["matched"] == 3

    def _boom_clear(**kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(503, "locked")

    monkeypatch.setattr(th_mod._admin_logic, "execute_query_log_clear", _boom_clear)
    h._handle_admin_query_log_clear({})
    assert sent[-1][0] == 503
    assert audits[-1]["ok"] is False


def test_admin_rate_limit_keys_branches(monkeypatch) -> None:
    """Brief: _handle_admin_rate_limit_keys delegates and maps errors.

    Inputs:
      - monkeypatch: keys executor variants.

    Outputs:
      - None; asserts success payload and error audit/send.
    """

    h, sent, audits = _open_handler(monkeypatch, plugins=["p1"])

    def _ok_keys(**kwargs):
        return {"items": [], "page": kwargs["page"]}

    monkeypatch.setattr(th_mod._admin_logic, "execute_rate_limit_keys_list", _ok_keys)
    h._handle_admin_rate_limit_keys({"page": ["0"], "page_size": ["9999"]})
    assert sent[-1][0] == 200
    assert sent[-1][1]["page"] == 1  # clamped to >= 1

    def _boom_keys(**kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(404, "no plugin")

    monkeypatch.setattr(th_mod._admin_logic, "execute_rate_limit_keys_list", _boom_keys)
    h._handle_admin_rate_limit_keys({"plugin": ["p1"]})
    assert sent[-1][0] == 404
    assert audits[-1]["ok"] is False


def test_admin_rate_limit_clear_branches(monkeypatch) -> None:
    """Brief: _handle_admin_rate_limit_clear validates types and maps errors.

    Inputs:
      - monkeypatch: clear executor variants.

    Outputs:
      - None; asserts 400s for non-string plugin/key and error mapping.
    """

    h, sent, audits = _open_handler(monkeypatch, plugins=["p1"])

    h._handle_admin_rate_limit_clear({"plugin": 5})
    assert sent[-1][1]["detail"] == "plugin must be a string"

    h._handle_admin_rate_limit_clear({"plugin": "p1", "key": 9})
    assert sent[-1][1]["detail"] == "key must be a string"

    def _ok_clear(**kwargs):
        return {"cleared": kwargs["key"]}

    monkeypatch.setattr(th_mod._admin_logic, "execute_rate_limit_clear", _ok_clear)
    h._handle_admin_rate_limit_clear({"plugin": "p1", "key": "k1"})
    assert sent[-1][0] == 200
    assert audits[-1]["ok"] is True

    def _boom_clear(**kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(500, "boom")

    monkeypatch.setattr(th_mod._admin_logic, "execute_rate_limit_clear", _boom_clear)
    h._handle_admin_rate_limit_clear({})
    assert sent[-1][0] == 500
    assert audits[-1]["ok"] is False


def test_query_log_aggregate_maps_logic_error(monkeypatch) -> None:
    """Brief: _handle_query_log_aggregate maps builder errors to HTTP codes.

    Inputs:
      - monkeypatch: valid request params and a raising aggregate builder.

    Outputs:
      - None; asserts the error status/detail from AdminLogicHttpError.
    """

    h, sent, _audits = _store_handler(monkeypatch, store=object())
    monkeypatch.setattr(h, "_require_auth", lambda: True)

    def _boom_agg(*args, **kwargs):
        raise th_mod._admin_logic.AdminLogicHttpError(422, "bad range")

    monkeypatch.setattr(
        th_mod._admin_logic,
        "build_query_log_aggregate_payload",
        _boom_agg,
    )

    h._handle_query_log_aggregate(
        {
            "start": ["2026-01-01T00:00:00Z"],
            "end": ["2026-01-02T00:00:00Z"],
            "interval": ["3600"],
            "interval_units": ["seconds"],
        }
    )
    assert sent[-1][0] == 422
    assert sent[-1][1]["detail"] == "bad range"
