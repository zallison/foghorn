"""Comprehensive tests for runtime_config module.

Brief:
  Test all non-trivial branches and edge cases in runtime_config.py.
  Focus on ensure reload/restart logic, plugin lifecycle, and configuration
  validation work correctly.

Inputs:
  - runtime_config module functions

Outputs:
  - Assertions covering branches, corner cases, and error conditions
"""

from __future__ import annotations

import threading
import time
from dataclasses import replace

import pytest

import foghorn.runtime_config as runtime_config_mod
from foghorn.runtime_config import (
    _build_snapshot,
    _default_snapshot,
    _effective_cfg_for_reload_only,
    _restart_required_reasons,
    _swap_snapshot,
    analyze_config_change,
    clear_runtime,
    get_runtime_snapshot,
    initialize_runtime,
    load_config_from_disk,
    parse_upstream_health_config,
    reload_from_config,
    reload_from_disk,
    resolve_axfr_tsig_keys,
    resolve_server_feature_flags,
)


def test_parse_upstream_health_config_empty_inputs() -> None:
    """Empty or non-dict inputs return defaults."""
    result = parse_upstream_health_config(None)
    assert result.max_serv_fail == 3
    assert result.unknown_after_seconds == 300.0


def test_parse_upstream_health_config_health_not_dict() -> None:
    """health key that is not a dict falls back to defaults."""
    result = parse_upstream_health_config({"health": "not a dict"})
    assert result.max_serv_fail == 3


def test_parse_upstream_health_config_unknown_profile() -> None:
    """Unknown profile name raises ValueError."""
    with pytest.raises(ValueError, match="Unknown upstreams\\.health\\.profile"):
        parse_upstream_health_config({"health": {"profile": "unknown_profile"}})


def test_parse_upstream_health_config_explicit_keys_override_profile() -> None:
    """Explicit config keys override profile presets."""
    cfg = {"health": {"profile": "aggressive", "max_serv_fail": 10}}
    result = parse_upstream_health_config(cfg)
    assert result.max_serv_fail == 10


def test_parse_upstream_health_config_probe_floor_enforced() -> None:
    """probe_min_percent never goes below 0.5."""
    cfg = {"health": {"probe_min_percent": 0.1, "probe_max_percent": 1.0}}
    result = parse_upstream_health_config(cfg)
    assert result.probe_min_percent == 0.5


def test_parse_upstream_health_config_min_gt_max_swapped() -> None:
    """When probe_min > probe_max, values are swapped."""
    cfg = {"health": {"probe_min_percent": 10.0, "probe_max_percent": 5.0}}
    result = parse_upstream_health_config(cfg)
    assert result.probe_min_percent == 5.0
    assert result.probe_max_percent == 10.0


def test_parse_upstream_health_config_clamp_invalid_floats() -> None:
    """Invalid numeric values fall back to defaults."""
    cfg = {"health": {"probe_percent": "invalid", "max_serv_fail": "not a number"}}
    result = parse_upstream_health_config(cfg)
    assert result.probe_percent == 1.0
    assert result.max_serv_fail == 3


def test_parse_upstream_health_config_clamp_bounds() -> None:
    """Extreme values are clamped to configured bounds."""
    cfg = {"health": {"probe_percent": 150.0, "unknown_after_seconds": 100000.0}}
    result = parse_upstream_health_config(cfg)
    assert 0.0 <= result.probe_percent <= 100.0
    assert 0.0 <= result.unknown_after_seconds <= 86400.0


def test_parse_upstream_health_config_max_recheck_alias_and_bounds() -> None:
    """max_recheck supports alias input and enforces configured bounds."""
    alias_cfg = {"health": {"max_recheck_seconds": 42}}
    alias_result = parse_upstream_health_config(alias_cfg)
    assert alias_result.max_recheck == 42.0

    clamp_cfg = {"health": {"max_recheck": 100000.0}}
    clamp_result = parse_upstream_health_config(clamp_cfg)
    assert clamp_result.max_recheck == 86400.0


def test_initialize_runtime_basic() -> None:
    """Initialize runtime with snapshot and config path."""
    clear_runtime()
    snap = _default_snapshot()
    initialize_runtime(
        snapshot=snap,
        config_path="/tmp/test.yaml",
        cli_vars=[],
        unknown_keys_policy="warn",
    )
    result = get_runtime_snapshot()
    assert result.generation == snap.generation


def test_initialize_runtime_default_unknown_keys_policy_is_error() -> None:
    """Default initialize_runtime unknown-keys policy is strict (error).

    Inputs:
      - None.

    Outputs:
      - None; asserts _UNKNOWN_KEYS_POLICY defaults to 'error'.
    """
    clear_runtime()
    snap = _default_snapshot()
    initialize_runtime(snapshot=snap, config_path="/tmp/test.yaml")
    assert runtime_config_mod._UNKNOWN_KEYS_POLICY == "error"


def test_clear_runtime() -> None:
    """clear_runtime resets module state."""
    clear_runtime()
    snap = _default_snapshot()
    initialize_runtime(snapshot=snap, config_path="/tmp/test.yaml")
    assert get_runtime_snapshot().generation == 0
    clear_runtime()
    assert get_runtime_snapshot().generation == 0


def test_get_runtime_snapshot_uninitialized() -> None:
    """Return default snapshot when not initialized."""
    clear_runtime()
    result = get_runtime_snapshot()
    assert result.generation == 0
    assert result.cfg == {}


def test_load_config_from_disk_config_path_not_configured() -> None:
    """Raise error when config_path not set."""
    clear_runtime()
    with pytest.raises(ValueError, match="config_path not configured"):
        load_config_from_disk()


def test_analyze_config_change_identical() -> None:
    """No change when configs are identical."""
    cfg = {"server": {"resolver": {"mode": "forward"}}}
    result = analyze_config_change(cfg, current_cfg=cfg)
    assert result["changed"] is False
    assert result["restart_required"] is False


def test_analyze_config_change_different_no_restart() -> None:
    """Different config without listener/http changes."""
    current = {"server": {"resolver": {"mode": "forward"}}}
    desired = {"server": {"resolver": {"mode": "recursive"}}}
    result = analyze_config_change(desired, current_cfg=current)
    assert result["changed"] is True
    assert result["restart_required"] is False


def test_analyze_config_change_listen_changed() -> None:
    """server.listen changes require restart."""
    current = {"server": {"listen": {"udp": {"port": 53}}}}
    desired = {"server": {"listen": {"udp": {"port": 5353}}}}
    result = analyze_config_change(desired, current_cfg=current)
    assert result["restart_required"] is True


def test_reload_from_disk_config_path_not_set() -> None:
    """Return error when config_path not configured."""
    clear_runtime()
    result = reload_from_disk()
    assert result.ok is False
    assert "config_path not configured" in result.error


def test_reload_from_config_building_snapshot_fails() -> None:
    """Return error when _build_snapshot fails."""
    clear_runtime()
    snap = _default_snapshot()
    initialize_runtime(snapshot=snap, config_path="/tmp/test.yaml")
    bad_cfg = {"server": "not a dict"}
    result = reload_from_config(bad_cfg)
    assert result.ok is False


def test_reload_from_config_no_restart_needed() -> None:
    """Apply changes when no restart required."""
    clear_runtime()
    snap = _default_snapshot()
    initialize_runtime(snapshot=snap, config_path="/tmp/test.yaml")
    cfg = {"server": {"resolver": {"mode": "recursive"}}}
    result = reload_from_config(cfg)
    assert result.ok is True
    assert result.restart_required is False


class _ShutdownSpyPlugin:
    """Record shutdown invocations for runtime reaper tests."""

    def __init__(self) -> None:
        self.shutdown_calls = 0
        self.shutdown_event = threading.Event()

    def shutdown(self) -> None:
        self.shutdown_calls += 1
        self.shutdown_event.set()


def test_swap_snapshot_reaps_old_plugins_after_grace_without_extra_reload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single reload eventually reaps queued old plugins after grace."""
    clear_runtime()
    monkeypatch.setattr(runtime_config_mod, "_PLUGIN_SHUTDOWN_GRACE_SECONDS", 0.05)

    old_plugin = _ShutdownSpyPlugin()
    old_snapshot = replace(_default_snapshot(), plugins=[old_plugin], generation=1)
    initialize_runtime(snapshot=old_snapshot, config_path="/tmp/test.yaml")

    _swap_snapshot(replace(_default_snapshot(), generation=2))

    assert old_plugin.shutdown_event.wait(timeout=1.5)
    assert old_plugin.shutdown_calls == 1
    with runtime_config_mod._OLD_PLUGINS_LOCK:
        assert runtime_config_mod._OLD_PLUGINS == []
    clear_runtime()


def test_swap_snapshot_reaps_multiple_old_plugin_generations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Multiple queued generations are drained and each plugin is shut down once."""
    clear_runtime()
    monkeypatch.setattr(runtime_config_mod, "_PLUGIN_SHUTDOWN_GRACE_SECONDS", 0.05)

    plugin_gen1 = _ShutdownSpyPlugin()
    plugin_gen2 = _ShutdownSpyPlugin()

    initialize_runtime(
        snapshot=replace(_default_snapshot(), plugins=[plugin_gen1], generation=1),
        config_path="/tmp/test.yaml",
    )
    _swap_snapshot(replace(_default_snapshot(), plugins=[plugin_gen2], generation=2))
    _swap_snapshot(replace(_default_snapshot(), generation=3))

    assert plugin_gen1.shutdown_event.wait(timeout=1.5)
    assert plugin_gen2.shutdown_event.wait(timeout=1.5)
    assert plugin_gen1.shutdown_calls == 1
    assert plugin_gen2.shutdown_calls == 1
    with runtime_config_mod._OLD_PLUGINS_LOCK:
        assert runtime_config_mod._OLD_PLUGINS == []
    clear_runtime()


def test_swap_snapshot_atomic() -> None:
    """Snapshot swap is atomic under lock."""
    clear_runtime()
    snap = _default_snapshot()
    initialize_runtime(snapshot=snap, config_path="/tmp/test.yaml")

    snap2 = _default_snapshot()
    _swap_snapshot(snap2)

    results = []

    def read_and_check():
        for _ in range(100):
            r = get_runtime_snapshot()
            results.append(r.generation)

    for _ in range(5):
        threading.Thread(target=read_and_check).start()

    time.sleep(0.1)
    for gen in results:
        assert gen in (0, snap2.generation)


def test_build_snapshot_server_not_dict() -> None:
    """Non-dict server config raises ValueError."""
    with pytest.raises(ValueError, match="server.*must be a mapping"):
        _build_snapshot({"server": "not a dict"}, stats_collector=None, generation=0)


def test_build_snapshot_resolver_not_dict() -> None:
    """Non-dict resolver config raises ValueError."""
    with pytest.raises(ValueError, match="resolver.*must be a mapping"):
        _build_snapshot(
            {"server": {"resolver": "not a dict"}},
            stats_collector=None,
            generation=0,
        )


def test_build_snapshot_resolver_mode_defaults() -> None:
    """Apply default values for resolver config."""
    cfg = {"server": {"resolver": {"mode": "recursive"}, "upstreams": []}}
    snap = _build_snapshot(cfg, stats_collector=None, generation=0)
    assert snap.resolver_mode == "recursive"
    assert snap.recursive_max_depth == 12


def test_build_snapshot_invalid_numeric_values() -> None:
    """Invalid numeric config values fall back to defaults."""
    cfg = {
        "server": {
            "resolver": {
                "mode": "recursive",
                "timeout_ms": "not a number",
                "max_depth": "not a number",
            },
            "upstreams": [],
        }
    }
    snap = _build_snapshot(cfg, stats_collector=None, generation=0)
    assert snap.recursive_timeout_ms == 2000
    assert snap.recursive_max_depth == 12


def test_build_snapshot_recursive_mode_no_upstreams() -> None:
    """In recursive mode, no upstreams needed."""
    cfg = {"server": {"resolver": {"mode": "recursive"}}}
    snap = _build_snapshot(cfg, stats_collector=None, generation=0)
    assert len(snap.upstream_addrs) == 0


def test_build_snapshot_max_concurrent_clamp() -> None:
    """max_concurrent is clamped to at least 1."""
    cfg = {
        "server": {
            "resolver": {"mode": "recursive"},
            "upstreams": {"endpoints": [], "max_concurrent": 0},
        }
    }
    snap = _build_snapshot(cfg, stats_collector=None, generation=0)
    assert snap.upstream_max_concurrent == 1


def test_build_snapshot_edns_udp_payload_clamp() -> None:
    """edns_udp_payload clamped to at least 512."""
    cfg = {
        "server": {
            "resolver": {"mode": "recursive"},
            "upstreams": {"endpoints": []},
            "dnssec": {"udp_payload_size": 100},
        }
    }
    snap = _build_snapshot(cfg, stats_collector=None, generation=0)
    assert snap.edns_udp_payload == 512


def test_build_snapshot_udp_max_response_bytes_clamp() -> None:
    """udp_max_response_bytes clamped to non-negative."""
    cfg = {
        "server": {
            "resolver": {"mode": "recursive"},
            "upstreams": {"endpoints": []},
            "listen": {"udp": {"max_response_bytes": -100}},
        }
    }
    snap = _build_snapshot(cfg, stats_collector=None, generation=0)
    assert snap.udp_max_response_bytes is not None
    assert snap.udp_max_response_bytes >= 0


def test_build_snapshot_axfr_allow_clients_strings() -> None:
    """allow_clients converted to strings, falsy values filtered."""
    cfg = {
        "server": {
            "resolver": {"mode": "recursive"},
            "upstreams": {"endpoints": []},
            "axfr": {"allow_clients": ["1.2.3.4", "", None, 5]},
        }
    }
    snap = _build_snapshot(cfg, stats_collector=None, generation=0)
    assert snap.axfr_allow_clients == ["1.2.3.4", "5"]


def test_resolve_axfr_tsig_keys_combines_new_legacy_and_file_sources(
    tmp_path,
) -> None:
    """server.axfr TSIG resolution merges tsig.keys, legacy tsig_keys, and key_sources."""

    source_file = tmp_path / "axfr-tsig-source.yaml"
    source_file.write_text(
        "keys:\n"
        "  - name: file.example.\n"
        "    algorithm: hmac-sha512\n"
        "    secret: c291cmNl\n",
        encoding="utf-8",
    )

    axfr_cfg = {
        "tsig": {
            "keys": [
                {"name": "new.example.", "algorithm": "hmac-sha256", "secret": "bmV3"},
            ],
            "key_sources": [{"type": "file", "path": str(source_file)}],
        },
        "tsig_keys": [
            {
                "name": "legacy.example.",
                "algorithm": "HMAC-SHA1",
                "secret": "bGVnYWN5",
            }
        ],
    }

    resolved = runtime_config_mod.resolve_axfr_tsig_keys(axfr_cfg)
    assert [entry["name"] for entry in resolved] == [
        "new.example.",
        "legacy.example.",
        "file.example.",
    ]
    assert [entry["algorithm"] for entry in resolved] == [
        "hmac-sha256",
        "hmac-sha1",
        "hmac-sha512",
    ]


def test_build_snapshot_axfr_tsig_key_sources_are_resolved(tmp_path) -> None:
    """_build_snapshot resolves server.axfr.tsig.key_sources via shared resolver."""

    source_file = tmp_path / "axfr-tsig-build-snapshot.yaml"
    source_file.write_text(
        "keys:\n"
        "  - name: source-only.example.\n"
        "    algorithm: hmac-sha256\n"
        "    secret: c291cmNlLW9ubHk=\n",
        encoding="utf-8",
    )

    cfg = {
        "server": {
            "resolver": {"mode": "recursive"},
            "axfr": {
                "require_tsig": True,
                "tsig": {
                    "key_sources": [{"type": "file", "path": str(source_file)}],
                },
            },
        }
    }
    snap = _build_snapshot(cfg, stats_collector=None, generation=4)
    assert snap.axfr_require_tsig is True
    assert snap.axfr_tsig_keys == [
        {
            "name": "source-only.example.",
            "algorithm": "hmac-sha256",
            "secret": "c291cmNlLW9ubHk=",
        }
    ]


def test_resolve_axfr_tsig_keys_inherits_feature_keys_when_axfr_empty() -> None:
    """server.axfr with no keys inherits server.features.tsig keys."""

    feature_keys = [
        {"name": "shared.example.", "secret": "c2hhcmVk", "algorithm": "hmac-sha256"},
    ]
    expected = [
        {"name": "shared.example.", "secret": "c2hhcmVk", "algorithm": "hmac-sha256"},
    ]
    assert runtime_config_mod.resolve_axfr_tsig_keys({}, feature_keys=feature_keys) == (
        expected
    )
    assert (
        runtime_config_mod.resolve_axfr_tsig_keys(
            {"tsig": {}, "tsig_keys": []}, feature_keys=feature_keys
        )
        == expected
    )
    # No feature keys and no axfr keys stays empty.
    assert runtime_config_mod.resolve_axfr_tsig_keys({}, feature_keys=[]) == []


def test_resolve_axfr_tsig_keys_axfr_keys_win_over_feature_keys() -> None:
    """AXFR-level keys are not merged with inherited feature keys."""

    axfr_cfg = {
        "tsig": {
            "keys": [{"name": "axfr.example.", "secret": "YXhmcg=="}],
        },
    }
    feature_keys = [
        {
            "name": "feature.example.",
            "secret": "ZmVhdHVyZQ==",
            "algorithm": "hmac-sha256",
        },
    ]
    resolved = runtime_config_mod.resolve_axfr_tsig_keys(
        axfr_cfg, feature_keys=feature_keys
    )
    assert [entry["name"] for entry in resolved] == ["axfr.example."]


def test_build_snapshot_axfr_tsig_inherits_feature_keys() -> None:
    """_build_snapshot inherits server.features.tsig keys into AXFR when unset."""

    cfg = {
        "server": {
            "resolver": {"mode": "recursive"},
            "features": {
                "tsig": {
                    "enabled": True,
                    "keys": [
                        {
                            "name": "shared.example.",
                            "secret": "c2hhcmVk",
                            "algorithm": "hmac-sha256",
                        }
                    ],
                },
            },
            "axfr": {"enabled": True, "require_tsig": True},
        }
    }
    snap = _build_snapshot(cfg, stats_collector=None, generation=1)
    assert snap.axfr_require_tsig is True
    assert snap.axfr_tsig_keys == [
        {
            "name": "shared.example.",
            "algorithm": "hmac-sha256",
            "secret": "c2hhcmVk",
        }
    ]
    # Feature TSIG flags stay untouched by the inheritance.
    assert snap.tsig_keys == [
        {
            "name": "shared.example.",
            "secret": "c2hhcmVk",
            "algorithm": "hmac-sha256",
        }
    ]


def test_build_snapshot_axfr_tsig_axfr_keys_win_over_feature_keys() -> None:
    """Snapshot keeps AXFR-level keys when both axfr and features define keys."""

    cfg = {
        "server": {
            "resolver": {"mode": "recursive"},
            "features": {
                "tsig": {
                    "keys": [
                        {
                            "name": "shared.example.",
                            "secret": "c2hhcmVk",
                            "algorithm": "hmac-sha256",
                        }
                    ],
                },
            },
            "axfr": {
                "enabled": True,
                "require_tsig": True,
                "tsig": {
                    "keys": [
                        {
                            "name": "axfr-only.example.",
                            "algorithm": "hmac-sha512",
                            "secret": "YXhmcg==",
                        }
                    ],
                },
            },
        }
    }
    snap = _build_snapshot(cfg, stats_collector=None, generation=2)
    assert [entry["name"] for entry in snap.axfr_tsig_keys] == ["axfr-only.example."]
    # Inheritance did not alter the feature-level key list.
    assert [entry["name"] for entry in snap.tsig_keys] == ["shared.example."]


def test_restart_required_reasons_listen_change() -> None:
    """Detect server.listen changes."""
    old = {"server": {"listen": {"udp": {"port": 53}}}}
    new = {"server": {"listen": {"udp": {"port": 5353}}}}
    reasons = _restart_required_reasons(old, new)
    assert len(reasons) == 1


def test_restart_required_reasons_http_change() -> None:
    """Detect server.http changes."""
    old = {"server": {"http": {"enabled": False}}}
    new = {"server": {"http": {"enabled": True}}}
    reasons = _restart_required_reasons(old, new)
    assert len(reasons) == 1


def test_restart_required_reasons_server_not_dict() -> None:
    """Non-dict server values treated as empty dict."""
    old = {"server": "not a dict"}
    new = {"server": "also not a dict"}
    reasons = _restart_required_reasons(old, new)
    assert len(reasons) == 0


def test_effective_cfg_for_reload_only_listen_preserved() -> None:
    """Preserve old server.listen in reload_only mode."""
    old = {"server": {"listen": {"udp": {"port": 53}}}}
    new = {"server": {"listen": {"udp": {"port": 5353}}}}
    eff = _effective_cfg_for_reload_only(old, new)
    assert eff["server"]["listen"] == old["server"]["listen"]


def test_effective_cfg_for_reload_only_other_values_from_new() -> None:
    """Non-listener/http values come from new config."""
    old = {"server": {"listen": {"udp": {"port": 53}}}, "other": "old"}
    new = {"server": {"listen": {"udp": {"port": 5353}}}, "other": "new"}
    eff = _effective_cfg_for_reload_only(old, new)
    assert eff["other"] == "new"


def test_default_snapshot_safe_defaults() -> None:
    """Default snapshot has conservative defaults."""
    snap = _default_snapshot()
    assert snap.resolver_mode == "forward"
    assert snap.timeout_ms == 2000


def test_empty_config_snapshot() -> None:
    """Handle completely empty config."""
    cfg = {
        "server": {"resolver": {"mode": "recursive"}, "upstreams": {"endpoints": []}}
    }
    snap = _build_snapshot(cfg, stats_collector=None, generation=0)
    assert snap.resolver_mode == "recursive"


def test_build_snapshot_passes_context_to_setup_runner(monkeypatch) -> None:
    """_build_snapshot forwards resolver/upstream context to run_setup_plugins."""

    captured: dict[str, object] = {}

    def _record_setup(plugins, **kwargs):  # type: ignore[no-untyped-def]
        captured["plugins"] = list(plugins)
        captured.update(kwargs)

    monkeypatch.setattr(runtime_config_mod, "run_setup_plugins", _record_setup)
    monkeypatch.setattr(runtime_config_mod, "load_plugins", lambda _specs: [])

    cfg = {
        "server": {
            "resolver": {"mode": "forward", "timeout_ms": 2450},
        },
        "upstreams": {
            "strategy": "failover",
            "max_concurrent": 5,
            "endpoints": [{"host": "8.8.8.8", "port": 53}],
        },
    }

    snap = _build_snapshot(cfg, stats_collector=None, generation=3)

    assert captured["plugins"] == []
    assert captured["upstreams"] == snap.upstream_addrs
    assert captured["upstream_backups"] == snap.upstream_backup_addrs
    assert captured["timeout_ms"] == snap.timeout_ms
    assert captured["resolver_mode"] == snap.resolver_mode
    assert captured["upstream_max_concurrent"] == snap.upstream_max_concurrent


def test_build_snapshot_clamps_max_depth() -> None:
    """Brief: Reload snapshot clamps resolver.max_depth to 1..32 with default 12.

    Inputs:
      - configs with low/high/default max_depth.

    Outputs:
      - None; asserts clamp and default behavior.
    """

    low = _build_snapshot(
        {"server": {"resolver": {"mode": "recursive", "max_depth": 0}}},
        stats_collector=None,
        generation=0,
    )
    assert low.recursive_max_depth == 1

    high = _build_snapshot(
        {"server": {"resolver": {"mode": "recursive", "max_depth": 64}}},
        stats_collector=None,
        generation=0,
    )
    assert high.recursive_max_depth == 32

    default = _build_snapshot(
        {"server": {"resolver": {"mode": "recursive"}}},
        stats_collector=None,
        generation=0,
    )
    assert default.recursive_max_depth == 12


def test_build_snapshot_configured_cache_load_failure_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Configured cache that fails to load aborts snapshot build.

    Inputs:
      - monkeypatch making load_cache_plugin raise.

    Outputs:
      - None; asserts RuntimeError (no silent cache_plugin=None).
    """

    import foghorn.plugins.cache.registry as cache_registry

    def boom(_cfg):
        raise RuntimeError("cannot reach redis")

    monkeypatch.setattr(cache_registry, "load_cache_plugin", boom)

    cfg = {
        "server": {
            "resolver": {"mode": "recursive"},
            "cache": {"module": "redis", "config": {"url": "redis://127.0.0.1:1"}},
        }
    }
    with pytest.raises(RuntimeError, match="cache backend unavailable"):
        _build_snapshot(cfg, stats_collector=None, generation=0)


def test_build_snapshot_configured_cache_validate_failure_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Configured cache with failing validate_connection aborts reload.

    Inputs:
      - monkeypatch load_cache_plugin returning an unreachable stub.

    Outputs:
      - None; asserts RuntimeError naming unreachable cache.
    """

    import foghorn.plugins.cache.registry as cache_registry

    class _UnreachableCache:
        min_cache_ttl = 0

        def validate_connection(self) -> bool:
            return False

    monkeypatch.setattr(
        cache_registry, "load_cache_plugin", lambda _cfg: _UnreachableCache()
    )

    cfg = {
        "server": {
            "resolver": {"mode": "recursive"},
            "cache": {"module": "redis"},
        }
    }
    with pytest.raises(RuntimeError, match="unreachable during reload"):
        _build_snapshot(cfg, stats_collector=None, generation=0)


def test_reload_from_config_fails_when_configured_cache_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: reload_from_config returns ok=False when cache validate fails.

    Inputs:
      - initialized runtime and unreachable cache stub.

    Outputs:
      - None; asserts ReloadResult.ok is False and generation unchanged.
    """

    import foghorn.plugins.cache.registry as cache_registry

    class _UnreachableCache:
        min_cache_ttl = 0

        def validate_connection(self) -> bool:
            return False

    clear_runtime()
    initialize_runtime(snapshot=_default_snapshot(), config_path="/tmp/test.yaml")
    before = get_runtime_snapshot().generation

    monkeypatch.setattr(
        cache_registry, "load_cache_plugin", lambda _cfg: _UnreachableCache()
    )

    result = reload_from_config(
        {
            "server": {
                "resolver": {"mode": "recursive"},
                "cache": {"module": "redis"},
            }
        }
    )
    assert result.ok is False
    assert "unreachable" in str(result.error or "")
    assert get_runtime_snapshot().generation == before
    clear_runtime()


def test_resolve_server_feature_flags_scalar_bool_coercion() -> None:
    """Brief: Bool coercion covers int, string and junk values.

    Inputs:
      - None; feature flags given as ints, truthy/falsy strings and junk.

    Outputs:
      - None; asserts canonical booleans for each coercion branch.
    """

    flags = resolve_server_feature_flags(
        {
            "features": {
                "enable_ede": 1,
                "forward_local": "true",
                "refuse_any": "OFF",
            }
        }
    )
    assert flags["enable_ede"] is True
    assert flags["forward_local"] is True
    assert flags["refuse_any"] is False

    flags2 = resolve_server_feature_flags({"features": {"enable_ede": "banana"}})
    assert flags2["enable_ede"] is False

    flags3 = resolve_server_feature_flags(
        {"features": {"cookies": {"lifetime_seconds": 0.0}}}
    )
    assert flags3["cookies_lifetime_seconds"] == 1

    flags4 = resolve_server_feature_flags(
        {"features": {"cookies": {"lifetime_seconds": object()}}}
    )
    assert flags4["cookies_lifetime_seconds"] == 86400


def test_resolve_server_feature_flags_ecs_listener_shapes() -> None:
    """Brief: ECS trusted listeners cover str, list and junk shapes.

    Inputs:
      - None; trusted_listeners as a string, a list with aliases/blank/junk
        tokens, and a non-list non-str value.

    Outputs:
      - None; asserts expanded and deduplicated listener tokens.
    """

    flags = resolve_server_feature_flags(
        {"features": {"ecs": {"trusted_listeners": " SECURE "}}}
    )
    assert flags["ecs_trusted_listeners"] == ["dot", "doh"]

    flags2 = resolve_server_feature_flags(
        {"features": {"ecs": {"trusted_listeners": [" unsecure ", "", "udp", "bogus"]}}}
    )
    assert flags2["ecs_trusted_listeners"] == ["udp", "tcp"]

    flags3 = resolve_server_feature_flags(
        {"features": {"ecs": {"trusted_listeners": 42}}}
    )
    assert flags3["ecs_trusted_listeners"] == []


def test_resolve_server_feature_flags_ecs_cidr_shapes() -> None:
    """Brief: ECS trusted CIDRs cover str, list and junk shapes.

    Inputs:
      - None; trusted_client_cidrs as a string, a list with blank/junk/valid
        entries, and a non-list non-str value.

    Outputs:
      - None; asserts normalized CIDR text and dropped invalid entries.
    """

    flags = resolve_server_feature_flags(
        {"features": {"ecs": {"trusted_client_cidrs": " 10.0.0.0/8 "}}}
    )
    assert flags["ecs_trusted_client_cidrs"] == ["10.0.0.0/8"]

    flags2 = resolve_server_feature_flags(
        {
            "features": {
                "ecs": {"trusted_client_cidrs": ["", "not-a-cidr", "192.168.1.0/24"]}
            }
        }
    )
    assert flags2["ecs_trusted_client_cidrs"] == ["192.168.1.0/24"]

    flags3 = resolve_server_feature_flags(
        {"features": {"ecs": {"trusted_client_cidrs": 7}}}
    )
    assert flags3["ecs_trusted_client_cidrs"] == []


def test_resolve_server_feature_flags_cookie_mode() -> None:
    """Brief: Cookie mode maps require variants and falls back to learn.

    Inputs:
      - None; cookie mode strings including require variants and junk.

    Outputs:
      - None; asserts require_udp mapping and learn fallback.
    """

    flags = resolve_server_feature_flags(
        {"features": {"cookies": {"mode": "REQUIRE-UDP"}}}
    )
    assert flags["cookies_mode"] == "require_udp"

    flags2 = resolve_server_feature_flags({"features": {"cookies": {"mode": "weird"}}})
    assert flags2["cookies_mode"] == "learn"


def test_resolve_server_feature_flags_tsig_shapes(monkeypatch) -> None:
    """Brief: TSIG feature flags cover modes, keys and list shapes.

    Inputs:
      - monkeypatch: Resolves raw key entries so non-dict and incomplete
        entries reach the runtime_config-side skip branches.

    Outputs:
      - None; asserts tsig mode/keys/allow_clients/listeners normalization.
    """

    from foghorn.plugins.resolve.zone_records import update_helpers

    raw_entries = [
        {"name": "k1", "secret": "s1"},
        "not-a-dict",
        {"name": "", "secret": "s"},
        {"name": "k2", "secret": "s2", "algorithm": "HMAC-SHA512"},
    ]
    monkeypatch.setattr(
        update_helpers,
        "resolve_tsig_key_configs",
        lambda _cfg, **_kw: list(raw_entries),
    )

    flags = resolve_server_feature_flags(
        {
            "features": {
                "tsig": {
                    "mode": "REQUIRED",
                    "keys": [],
                    "allow_clients": "10.0.0.1",
                    "listeners": ["secure", "", "udp"],
                }
            }
        }
    )
    assert flags["tsig_mode"] == "require"
    assert flags["tsig_keys"] == [
        {"name": "k1", "secret": "s1", "algorithm": "hmac-sha256"},
        {"name": "k2", "secret": "s2", "algorithm": "hmac-sha512"},
    ]
    assert flags["tsig_allow_clients"] == ["10.0.0.1"]
    assert flags["tsig_listeners"] == ["dot", "doh", "udp"]

    monkeypatch.setattr(
        update_helpers, "resolve_tsig_key_configs", lambda _cfg, **_kw: []
    )
    flags2 = resolve_server_feature_flags(
        {
            "features": {
                "tsig": {
                    "mode": "pass-through",
                    "allow_clients": 5,
                    "listeners": 6,
                }
            }
        }
    )
    assert flags2["tsig_mode"] == "passthrough"
    assert flags2["tsig_allow_clients"] == []
    assert flags2["tsig_listeners"] == []


def test_resolve_axfr_tsig_keys_shapes(monkeypatch) -> None:
    """Brief: AXFR TSIG resolution covers non-dict input and bad entries.

    Inputs:
      - monkeypatch: Returns raw resolved entries including non-dict and
        incomplete dicts to reach the skip branches.

    Outputs:
      - None; asserts empty result for bad input and inherited feature keys.
    """

    assert resolve_axfr_tsig_keys(None) == []
    assert resolve_axfr_tsig_keys("not-a-dict") == []

    from foghorn.plugins.resolve.zone_records import update_helpers

    monkeypatch.setattr(
        update_helpers,
        "resolve_tsig_key_configs",
        lambda _cfg, **_kw: ["junk", {"name": "a", "secret": ""}],
    )
    assert resolve_axfr_tsig_keys({"tsig": {"keys": []}}) == []

    inherited = resolve_axfr_tsig_keys(
        {},
        feature_keys=[
            "junk",
            {"name": "", "secret": "s"},
            {"name": "k", "secret": "v"},
        ],
    )
    assert inherited == [{"name": "k", "secret": "v", "algorithm": "hmac-sha256"}]


def test_analyze_config_change_without_current_cfg(monkeypatch) -> None:
    """Brief: analyze_config_change falls back to the active snapshot.

    Inputs:
      - monkeypatch: Exploding snapshot getter to reach the exception fallback.

    Outputs:
      - None; asserts changed=True against the default snapshot and the
        empty-cfg fallback when the snapshot getter raises.
    """

    clear_runtime()
    result = analyze_config_change({"server": {"listen": [{"udp": "127.0.0.1:5353"}]}})
    assert result["changed"] is True

    def _boom() -> object:
        raise RuntimeError("no snapshot")

    monkeypatch.setattr(runtime_config_mod, "get_runtime_snapshot", _boom)
    result2 = analyze_config_change({"a": 1})
    assert result2["changed"] is True
    clear_runtime()


def test_reload_from_disk_parse_failure(monkeypatch) -> None:
    """Brief: reload_from_disk maps parse failures to a failed result.

    Inputs:
      - monkeypatch: parse_config_file that always raises.

    Outputs:
      - None; asserts ok=False with the parse-failure error message.
    """

    def _boom(*_args, **_kwargs):
        raise ValueError("bad config")

    monkeypatch.setattr(runtime_config_mod, "parse_config_file", _boom)
    initialize_runtime(snapshot=_default_snapshot(), config_path="/tmp/any-config.yaml")
    result = reload_from_disk()
    assert result.ok is False
    assert "failed to parse/validate config" in str(result.error or "")
    clear_runtime()


def test_clear_runtime_tolerates_data_root_failure(monkeypatch) -> None:
    """Brief: clear_runtime survives a failing set_data_root.

    Inputs:
      - monkeypatch: set_data_root that always raises.

    Outputs:
      - None; asserts no exception escapes and state is cleared.
    """

    import foghorn.utils.safe_paths as safe_paths_mod

    def _boom(_value: object) -> None:
        raise RuntimeError("data root locked")

    monkeypatch.setattr(safe_paths_mod, "set_data_root", _boom)
    clear_runtime()
    assert runtime_config_mod._ACTIVE is None
