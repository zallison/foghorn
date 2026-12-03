"""
Brief: Additional coverage tests for foghorn.main helpers and error paths.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from unittest.mock import mock_open, patch

import pytest

import foghorn.main as main_mod

# ---------------------------------------------------------------------------
# _env_first
# ---------------------------------------------------------------------------


def test_env_first_returns_first_non_empty(monkeypatch):
    monkeypatch.setenv("FOGHORN_TEST_A", "")
    monkeypatch.setenv("FOGHORN_TEST_B", "value-b")
    monkeypatch.setenv("FOGHORN_TEST_C", "value-c")
    assert (
        main_mod._env_first("FOGHORN_TEST_A", "FOGHORN_TEST_B", "FOGHORN_TEST_C")
        == "value-b"
    )


def test_env_first_returns_none_when_unset(monkeypatch):
    monkeypatch.delenv("FOGHORN_TEST_MISSING", raising=False)
    assert main_mod._env_first("FOGHORN_TEST_MISSING") is None


# ---------------------------------------------------------------------------
# _format_bytes
# ---------------------------------------------------------------------------


def test_format_bytes_units():
    assert main_mod._format_bytes(0) == "0B"
    assert main_mod._format_bytes(512) == "512B"
    assert main_mod._format_bytes(1024) == "1.0KiB"
    assert main_mod._format_bytes(1536) == "1.5KiB"
    assert main_mod._format_bytes(1024 * 1024) == "1.0MiB"
    assert main_mod._format_bytes(1024 * 1024 * 1024) == "1.0GiB"
    assert main_mod._format_bytes(1024 * 1024 * 1024 * 1024) == "1.0TiB"
    assert main_mod._format_bytes(-5) == "0B"


# ---------------------------------------------------------------------------
# _get_file_size_bytes
# ---------------------------------------------------------------------------


def test_get_file_size_bytes_existing(tmp_path):
    p = tmp_path / "f.txt"
    p.write_bytes(b"x" * 42)
    assert main_mod._get_file_size_bytes(str(p)) == 42


def test_get_file_size_bytes_missing(tmp_path):
    assert main_mod._get_file_size_bytes(str(tmp_path / "nope")) is None


# ---------------------------------------------------------------------------
# _detect_docker_container_id
# ---------------------------------------------------------------------------


def test_detect_docker_container_id_hostname_match(monkeypatch):
    monkeypatch.setenv("HOSTNAME", "a" * 64)
    assert main_mod._detect_docker_container_id() == "a" * 64


def test_detect_docker_container_id_no_dockerenv(monkeypatch):
    monkeypatch.delenv("HOSTNAME", raising=False)
    monkeypatch.setattr(os.path, "exists", lambda p: False)
    assert main_mod._detect_docker_container_id() is None


def test_detect_docker_container_id_mountinfo_fallback(monkeypatch, tmp_path):
    monkeypatch.delenv("HOSTNAME", raising=False)
    monkeypatch.setattr(os.path, "exists", lambda p: p == "/.dockerenv")
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text(
        "1 2 0:1 / / rw,relatime - overlay /docker/containers/"
        + "b" * 64
        + "/overlay\n"
    )
    real_open = open

    def fake_open(path, *a, **kw):
        if path == "/proc/self/mountinfo":
            return real_open(mountinfo, *a, **kw)
        return real_open(path, *a, **kw)

    monkeypatch.setattr("builtins.open", fake_open)
    assert main_mod._detect_docker_container_id() == "b" * 64


def test_detect_docker_container_id_cgroup_fallback(monkeypatch, tmp_path):
    monkeypatch.delenv("HOSTNAME", raising=False)
    monkeypatch.setattr(os.path, "exists", lambda p: p == "/.dockerenv")
    cgroup = tmp_path / "cgroup"
    cgroup.write_text("12:memory:/docker/" + "c" * 64 + "\n")
    real_open = open

    def fake_open(path, *a, **kw):
        if path == "/proc/self/mountinfo":
            raise OSError("no mountinfo")
        if path == "/proc/self/cgroup":
            return real_open(cgroup, *a, **kw)
        return real_open(path, *a, **kw)

    monkeypatch.setattr("builtins.open", fake_open)
    assert main_mod._detect_docker_container_id() == "c" * 64


# ---------------------------------------------------------------------------
# _log_startup_banner
# ---------------------------------------------------------------------------


def test_log_startup_banner_with_real_config(tmp_path, caplog):
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text("listen:\n  host: 127.0.0.1\n")
    logger = logging.getLogger("foghorn.main")
    with caplog.at_level("INFO", logger="foghorn.main"):
        main_mod._log_startup_banner(logger, config_path=str(cfg))
    messages = [r.getMessage() for r in caplog.records]
    assert any("Starting Foghorn" in m for m in messages)
    assert any("config_sha256=" in m for m in messages)


def test_log_startup_banner_missing_config(caplog):
    logger = logging.getLogger("foghorn.main")
    with caplog.at_level("INFO", logger="foghorn.main"):
        main_mod._log_startup_banner(logger, config_path="/nonexistent/cfg.yaml")
    messages = [r.getMessage() for r in caplog.records]
    assert any("config_sha256=unknown" in m for m in messages)


def test_log_startup_banner_with_container_and_build_id(tmp_path, monkeypatch, caplog):
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text("x: 1\n")
    monkeypatch.setenv("HOSTNAME", "d" * 64)
    monkeypatch.setenv("FOGHORN_GIT_SHA", "abc123")
    monkeypatch.setenv("FOGHORN_BUILD_ID", "build-42")
    logger = logging.getLogger("foghorn.main")
    with caplog.at_level("INFO", logger="foghorn.main"):
        main_mod._log_startup_banner(logger, config_path=str(cfg))
    messages = [r.getMessage() for r in caplog.records]
    assert any("container_id=" in m for m in messages)
    assert any("image_or_build_id=build-42" in m for m in messages)
    assert any("git_sha=abc123" in m for m in messages)


# ---------------------------------------------------------------------------
# _is_non_loopback_bind_host
# ---------------------------------------------------------------------------


def test_is_non_loopback_bind_host():
    assert main_mod._is_non_loopback_bind_host("localhost") is False
    assert main_mod._is_non_loopback_bind_host("127.0.0.1") is False
    assert main_mod._is_non_loopback_bind_host("::1") is False
    assert main_mod._is_non_loopback_bind_host("0.0.0.0") is True
    assert main_mod._is_non_loopback_bind_host("192.168.1.10") is True
    assert main_mod._is_non_loopback_bind_host("example.com") is True
    assert main_mod._is_non_loopback_bind_host("") is True
    assert main_mod._is_non_loopback_bind_host(None) is True


# ---------------------------------------------------------------------------
# _log_startup_security_warnings
# ---------------------------------------------------------------------------


def test_security_warnings_axfr_overly_broad(caplog):
    logger = logging.getLogger("foghorn.main")
    with caplog.at_level("WARNING", logger="foghorn.main"):
        main_mod._log_startup_security_warnings(
            logger=logger,
            cfg={},
            resolver_mode="forward",
            upstreams=[],
            doh_cfg={},
            axfr_enabled=True,
            axfr_allow_clients=["0.0.0.0/0"],
        )
    messages = [r.getMessage() for r in caplog.records]
    assert any("overly broad" in m for m in messages)


def test_security_warnings_tsig_require_non_loopback_udp(caplog):
    logger = logging.getLogger("foghorn.main")
    with caplog.at_level("WARNING", logger="foghorn.main"):
        main_mod._log_startup_security_warnings(
            logger=logger,
            cfg={},
            resolver_mode="forward",
            upstreams=[],
            doh_cfg={},
            axfr_enabled=False,
            axfr_allow_clients=[],
            tsig_enabled=True,
            tsig_mode="require",
            tsig_keys=[{"name": "k", "secret": "s"}],
            tsig_allow_clients=[],
            udp_cfg={"enabled": True, "host": "0.0.0.0"},
        )
    messages = [r.getMessage() for r in caplog.records]
    assert any("NOTAUTH" in m for m in messages)


def test_security_warnings_tsig_enabled_without_keys(caplog):
    logger = logging.getLogger("foghorn.main")
    with caplog.at_level("WARNING", logger="foghorn.main"):
        main_mod._log_startup_security_warnings(
            logger=logger,
            cfg={},
            resolver_mode="forward",
            upstreams=[],
            doh_cfg={},
            axfr_enabled=False,
            axfr_allow_clients=[],
            tsig_enabled=True,
            tsig_mode="require",
            tsig_keys=[],
            tsig_allow_clients=["10.0.0.0/8"],
            udp_cfg={"enabled": True, "host": "127.0.0.1"},
        )
    messages = [r.getMessage() for r in caplog.records]
    assert any("no TSIG keys resolved" in m for m in messages)


def test_security_warnings_doh_with_tls_no_warning(caplog):
    logger = logging.getLogger("foghorn.main")
    with caplog.at_level("WARNING", logger="foghorn.main"):
        main_mod._log_startup_security_warnings(
            logger=logger,
            cfg={},
            resolver_mode="forward",
            upstreams=[],
            doh_cfg={
                "enabled": True,
                "host": "0.0.0.0",
                "cert_file": "c.pem",
                "key_file": "k.pem",
            },
            axfr_enabled=False,
            axfr_allow_clients=[],
        )
    messages = [r.getMessage() for r in caplog.records]
    assert not any("DoH listener is enabled" in m for m in messages)


def test_security_warnings_skips_non_dict_upstreams_and_plugins(caplog):
    logger = logging.getLogger("foghorn.main")
    cfg = {
        "plugins": [
            "not-a-dict",
            {"type": "acl"},  # missing config
            {"type": "other", "config": {"default": "allow"}},
            {"type": "acl", "config": {"default": "deny"}},
        ]
    }
    upstreams = ["not-a-dict", {"host": "1.1.1.1", "transport": "dot"}]  # missing tls
    with caplog.at_level("WARNING", logger="foghorn.main"):
        main_mod._log_startup_security_warnings(
            logger=logger,
            cfg=cfg,
            resolver_mode="forward",
            upstreams=upstreams,
            doh_cfg={},
            axfr_enabled=False,
            axfr_allow_clients=[],
        )
    messages = [r.getMessage() for r in caplog.records]
    assert not any("ACL plugin" in m for m in messages)
    assert not any("tls.verify=false" in m for m in messages)


# ---------------------------------------------------------------------------
# _build_effective_persistence_cfg
# ---------------------------------------------------------------------------


def test_build_effective_persistence_cfg_no_logging_block():
    assert main_mod._build_effective_persistence_cfg(cfg={}, stats_cfg={}) == {}


def test_build_effective_persistence_cfg_empty_backends():
    assert (
        main_mod._build_effective_persistence_cfg(
            cfg={"logging": {"backends": []}}, stats_cfg={}
        )
        == {}
    )


def test_build_effective_persistence_cfg_flattened_layout_and_retention():
    cfg = {
        "logging": {
            "async": False,
            "max_logging_queue": 100,
            "query_log_retention": {"max_records": 10, "days": 2, "max_bytes": 1024},
            "backends": [
                "not-a-dict",
                {"id": "b1"},  # missing backend
                {"id": "b2", "backend": "sqlite", "path": "/tmp/x.db"},
                {"name": "b3", "backend": "sqlite", "config": {"path": "/tmp/y.db"}},
            ],
        }
    }
    stats_cfg = {"source_backend": "b2"}
    eff = main_mod._build_effective_persistence_cfg(cfg=cfg, stats_cfg=stats_cfg)
    assert eff["primary_backend"] == "b2"
    backends = eff["backends"]
    assert len(backends) == 2
    b2 = backends[0]
    assert b2["backend"] == "sqlite"
    assert b2["name"] == "b2"
    assert b2["config"]["path"] == "/tmp/x.db"
    assert b2["config"]["async_logging"] is False
    assert b2["config"]["max_logging_queue"] == 100
    assert b2["config"]["retention_max_records"] == 10
    assert b2["config"]["retention_days"] == 2
    assert b2["config"]["retention_max_bytes"] == 1024
    b3 = backends[1]
    assert b3["name"] == "b3"
    assert b3["config"]["path"] == "/tmp/y.db"


def test_build_effective_persistence_cfg_legacy_retention_keys():
    cfg = {
        "logging": {
            "query_log_retention_max_records": 5,
            "query_log_retention_days": 3,
            "query_log_retention_max_bytes": 2048,
            "query_log_retention_prune_interval_seconds": 60,
            "query_log_retention_prune_every_n_inserts": 100,
            "backends": [{"backend": "sqlite", "config": {}}],
        }
    }
    eff = main_mod._build_effective_persistence_cfg(cfg=cfg, stats_cfg={})
    conf = eff["backends"][0]["config"]
    assert conf["retention_max_records"] == 5
    assert conf["retention_days"] == 3
    assert conf["retention_max_bytes"] == 2048
    assert conf["retention_prune_interval_seconds"] == 60
    assert conf["retention_prune_every_n_inserts"] == 100


# ---------------------------------------------------------------------------
# _is_truthy_env
# ---------------------------------------------------------------------------


def test_is_truthy_env():
    assert main_mod._is_truthy_env(None) is False
    assert main_mod._is_truthy_env("1") is True
    assert main_mod._is_truthy_env("true") is True
    assert main_mod._is_truthy_env("yes") is True
    assert main_mod._is_truthy_env("on") is True
    assert main_mod._is_truthy_env("t") is True
    assert main_mod._is_truthy_env("y") is True
    assert main_mod._is_truthy_env("0") is False
    assert main_mod._is_truthy_env("false") is False
    assert main_mod._is_truthy_env("") is False


# ---------------------------------------------------------------------------
# _validate_backend_connections
# ---------------------------------------------------------------------------


def test_validate_backend_connections_all_none():
    logger = logging.getLogger("foghorn.main")
    assert (
        main_mod._validate_backend_connections(
            logger=logger, cache_plugin=None, stats_persistence_store=None
        )
        is True
    )


def test_validate_backend_connections_validator_raises():
    logger = logging.getLogger("foghorn.main")

    class Bad:
        def validate_connection(self):
            raise RuntimeError("boom")

    assert (
        main_mod._validate_backend_connections(
            logger=logger, cache_plugin=Bad(), stats_persistence_store=None
        )
        is False
    )


def test_validate_backend_connections_unreachable():
    logger = logging.getLogger("foghorn.main")

    class Unreachable:
        def validate_connection(self):
            return False

    assert (
        main_mod._validate_backend_connections(
            logger=logger, cache_plugin=None, stats_persistence_store=Unreachable()
        )
        is False
    )


def test_validate_backend_connections_ok_and_no_validator():
    logger = logging.getLogger("foghorn.main")

    class Good:
        def validate_connection(self):
            return True

    class NoValidator:
        pass

    assert (
        main_mod._validate_backend_connections(
            logger=logger, cache_plugin=Good(), stats_persistence_store=NoValidator()
        )
        is True
    )


# ---------------------------------------------------------------------------
# _initialize_statistics_subsystem
# ---------------------------------------------------------------------------


def _args_ns(**kw):
    return argparse.Namespace(
        rebuild=kw.get("rebuild", False), var=[], config_extras="error"
    )


def test_initialize_statistics_subsystem_disabled():
    logger = logging.getLogger("foghorn.main")
    collector, reporter, store = main_mod._initialize_statistics_subsystem(
        cfg={"stats": {"enabled": False}},
        logging_cfg={},
        args=_args_ns(),
        logger=logger,
    )
    assert collector is None
    assert reporter is None
    assert store is None


def test_initialize_statistics_subsystem_non_dict_stats_cfg():
    logger = logging.getLogger("foghorn.main")
    collector, reporter, store = main_mod._initialize_statistics_subsystem(
        cfg={"stats": "not-a-dict"},
        logging_cfg={},
        args=_args_ns(),
        logger=logger,
    )
    # stats_cfg falls back to {} -> enabled by default -> collector created
    assert collector is not None


def test_initialize_statistics_subsystem_sampling_disabled_and_force_rebuild_env(
    monkeypatch,
):
    monkeypatch.setenv("FOGHORN_FORCE_REBUILD", "true")
    logger = logging.getLogger("foghorn.main")
    captured = {}

    class DummyCollector:
        def __init__(self, **kw):
            captured["kwargs"] = kw

        def warm_load_from_store(self):
            pass

    class DummyReporter:
        def __init__(
            self,
            collector,
            interval_seconds,
            reset_on_log,
            log_level,
            persistence_store=None,
        ):
            self.interval_seconds = interval_seconds

        def start(self):
            pass

    monkeypatch.setattr(main_mod, "StatsCollector", DummyCollector)
    monkeypatch.setattr(main_mod, "StatsReporter", DummyReporter)

    collector, reporter, store = main_mod._initialize_statistics_subsystem(
        cfg={"stats": {"enabled": True}},
        logging_cfg={"query_log_sampling": {"enabled": False, "rate": 0.5}},
        args=_args_ns(),
        logger=logger,
    )
    assert captured["kwargs"]["query_log_sample_rate"] == 0.5


def test_initialize_statistics_subsystem_persistence_failure_raises(monkeypatch):
    logger = logging.getLogger("foghorn.main")

    def boom(_cfg):
        raise RuntimeError("backend down")

    monkeypatch.setattr(main_mod, "load_stats_store_backend", boom)

    cfg = {
        "stats": {"enabled": True, "source_backend": "b1"},
        "logging": {"backends": [{"id": "b1", "backend": "sqlite", "config": {}}]},
    }
    with pytest.raises(main_mod.BackendUnavailableError):
        main_mod._initialize_statistics_subsystem(
            cfg=cfg, logging_cfg={}, args=_args_ns(), logger=logger
        )


def test_initialize_statistics_subsystem_rebuild_failure_swallowed(monkeypatch):
    logger = logging.getLogger("foghorn.main")

    class DummyStore:
        def rebuild_counts_if_needed(self, force_rebuild=False, logger_obj=None):
            raise RuntimeError("rebuild failed")

    class DummyCollector:
        def __init__(self, **kw):
            pass

        def warm_load_from_store(self):
            raise RuntimeError("warm load failed")

    class DummyReporter:
        def __init__(
            self,
            collector,
            interval_seconds,
            reset_on_log,
            log_level,
            persistence_store=None,
        ):
            self.interval_seconds = interval_seconds

        def start(self):
            pass

    monkeypatch.setattr(main_mod, "load_stats_store_backend", lambda _cfg: DummyStore())
    monkeypatch.setattr(main_mod, "StatsCollector", DummyCollector)
    monkeypatch.setattr(main_mod, "StatsReporter", DummyReporter)

    cfg = {
        "stats": {"enabled": True},
        "logging": {"backends": [{"backend": "sqlite", "config": {}}]},
    }
    collector, reporter, store = main_mod._initialize_statistics_subsystem(
        cfg=cfg, logging_cfg={}, args=_args_ns(), logger=logger
    )
    assert store is not None
    assert collector is not None


# ---------------------------------------------------------------------------
# _initialize_runtime_snapshot
# ---------------------------------------------------------------------------


def _snapshot_kwargs(**overrides):
    base = dict(
        logger=logging.getLogger("foghorn.main"),
        cfg={},
        plugins=[],
        upstreams=[],
        upstream_backups=[],
        upstream_health=None,
        timeout_ms=2000,
        upstream_strategy="failover",
        upstream_max_concurrent=1,
        resolver_mode="forward",
        recursive_max_depth=10,
        recursive_timeout_ms=2000,
        recursive_per_try_timeout_ms=1000,
        dnssec_mode="ignore",
        dnssec_validation="upstream_ad",
        edns_payload=4096,
        enable_ede=False,
        forward_local=False,
        refuse_any=False,
        cookies_enabled=True,
        cookies_mode="learn",
        cookies_secret=None,
        cookies_secret_old=None,
        cookies_lifetime_seconds=86400,
        tsig_enabled=False,
        tsig_mode="optional",
        tsig_keys=[],
        tsig_max_fudge_seconds=300,
        tsig_allow_clients=[],
        tsig_listeners=[],
        ecs_enabled=False,
        ecs_forward_inbound=False,
        ecs_synthesize_from_client_ip=False,
        ecs_source_prefix_v4=24,
        ecs_source_prefix_v6=64,
        ecs_scope_prefix_v4=24,
        ecs_scope_prefix_v6=64,
        ecs_trusted_listeners=[],
        ecs_trusted_client_cidrs=[],
        ecs_use_for_plugin_targeting=False,
        search_domain="",
        qualify_single_label=True,
        qualify_non_proper_tld=False,
        non_proper_tld_mode="suffix",
        min_cache_ttl=0,
        stats_collector=None,
        cache_plugin=None,
        udp_cfg={"max_response_bytes": "not-a-number"},
        axfr_enabled=False,
        axfr_allow_clients=[],
        axfr_max_zone_rrs=None,
        axfr_max_concurrent_transfers=1,
        axfr_rate_limit_per_client_per_second=1.0,
        axfr_rate_limit_burst=1.0,
        axfr_max_transfer_rate_bytes_per_second=None,
        axfr_message_max_bytes=4096,
        axfr_require_tsig=False,
        axfr_tsig_keys=[],
        cfg_path="/tmp/cfg.yaml",
        args=_args_ns(),
    )
    base.update(overrides)
    return base


def test_initialize_runtime_snapshot_clamps_edns_and_bad_udp_max(monkeypatch):
    captured = {}

    class DummySnapshot:
        def __init__(self, **kw):
            captured.update(kw)

    monkeypatch.setattr(main_mod, "RuntimeSnapshot", DummySnapshot)
    monkeypatch.setattr(main_mod, "initialize_runtime", lambda **kw: None)

    main_mod._initialize_runtime_snapshot(**_snapshot_kwargs(edns_payload=99999))
    assert captured["edns_udp_payload"] == 4096
    assert captured["udp_max_response_bytes"] is None


def test_initialize_runtime_snapshot_exception_reraises(monkeypatch):
    def boom(**kw):
        raise RuntimeError("snapshot failed")

    monkeypatch.setattr(main_mod, "RuntimeSnapshot", boom)
    with pytest.raises(RuntimeError):
        main_mod._initialize_runtime_snapshot(**_snapshot_kwargs())


# ---------------------------------------------------------------------------
# _configure_dnssec_validation_resolver
# ---------------------------------------------------------------------------


def test_configure_dnssec_validation_resolver_value_error(monkeypatch):
    def boom(**kw):
        raise ValueError("bad trust anchor")

    import foghorn.dnssec.dnssec_validate as dv

    monkeypatch.setattr(dv, "apply_dnssec_validation_runtime", boom)
    logger = logging.getLogger("foghorn.main")
    assert (
        main_mod._configure_dnssec_validation_resolver(
            logger=logger,
            dnssec_mode="validate",
            dnssec_validation="local",
            resolver_mode="forward",
            upstreams=[],
            server_cfg={},
        )
        is False
    )


def test_configure_dnssec_validation_resolver_missing_deps_validate_local(monkeypatch):
    def boom(**kw):
        raise ImportError("no dnspython")

    import foghorn.dnssec.dnssec_validate as dv

    monkeypatch.setattr(dv, "apply_dnssec_validation_runtime", boom)
    logger = logging.getLogger("foghorn.main")
    assert (
        main_mod._configure_dnssec_validation_resolver(
            logger=logger,
            dnssec_mode="validate",
            dnssec_validation="local",
            resolver_mode="forward",
            upstreams=[],
            server_cfg={},
        )
        is False
    )


def test_configure_dnssec_validation_resolver_optional_path(monkeypatch):
    def boom(**kw):
        raise ImportError("no dnspython")

    import foghorn.dnssec.dnssec_validate as dv

    monkeypatch.setattr(dv, "apply_dnssec_validation_runtime", boom)
    logger = logging.getLogger("foghorn.main")
    assert (
        main_mod._configure_dnssec_validation_resolver(
            logger=logger,
            dnssec_mode="ignore",
            dnssec_validation="upstream_ad",
            resolver_mode="forward",
            upstreams=[],
            server_cfg={},
        )
        is True
    )


# ---------------------------------------------------------------------------
# _normalize_legacy_cli_argv
# ---------------------------------------------------------------------------


def test_normalize_legacy_cli_argv_rewrites_config():
    assert main_mod._normalize_legacy_cli_argv(
        ["--config", "cfg.yaml", "--verbose"]
    ) == ["serve", "cfg.yaml", "--verbose"]


def test_normalize_legacy_cli_argv_config_equals():
    assert main_mod._normalize_legacy_cli_argv(["--config=cfg.yaml"]) == [
        "serve",
        "cfg.yaml",
    ]


def test_normalize_legacy_cli_argv_action_unchanged():
    assert main_mod._normalize_legacy_cli_argv(["status", "--config", "cfg.yaml"]) == [
        "status",
        "--config",
        "cfg.yaml",
    ]


def test_normalize_legacy_cli_argv_no_config_unchanged():
    assert main_mod._normalize_legacy_cli_argv(["--verbose"]) == ["--verbose"]


def test_normalize_legacy_cli_argv_none_rewrites_sys_argv(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["foghorn", "--config", "cfg.yaml"])
    result = main_mod._normalize_legacy_cli_argv(None)
    assert result is None
    assert sys.argv == ["foghorn", "serve", "cfg.yaml"]


# ---------------------------------------------------------------------------
# _install_signal_handler
# ---------------------------------------------------------------------------


def test_install_signal_handler_success(caplog):
    logger = logging.getLogger("foghorn.main")
    with caplog.at_level("DEBUG", logger="foghorn.main"):
        main_mod._install_signal_handler(
            sig=signal.SIGUSR1,
            handler=lambda *a: None,
            logger=logger,
            success_log="installed",
            failure_log="failed",
        )
    assert any("installed" in r.getMessage() for r in caplog.records)


def test_install_signal_handler_failure(monkeypatch, caplog):
    def boom(sig, handler):
        raise OSError("not supported")

    monkeypatch.setattr(signal, "signal", boom)
    logger = logging.getLogger("foghorn.main")
    with caplog.at_level("WARNING", logger="foghorn.main"):
        main_mod._install_signal_handler(
            sig=signal.SIGUSR1,
            handler=lambda *a: None,
            logger=logger,
            success_log="installed",
            failure_log="could not install",
        )
    assert any("could not install" in r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------------------
# start_doh_server / start_webserver wrappers
# ---------------------------------------------------------------------------


def test_start_doh_server_wrapper(monkeypatch):
    from foghorn.servers import doh_api

    captured = {}

    def fake_start(host, port, resolve_bytes, **kw):
        captured["host"] = host
        captured["port"] = port
        captured["kw"] = kw
        return "handle"

    monkeypatch.setattr(doh_api, "start_doh_server", fake_start)
    result = main_mod.start_doh_server(
        "127.0.0.1",
        8153,
        lambda b, ip: b,
        cert_file="c",
        key_file="k",
        use_asyncio=False,
        allow_threaded_fallback=False,
    )
    assert result == "handle"
    assert captured["host"] == "127.0.0.1"
    assert captured["kw"]["use_asyncio"] is False


def test_start_webserver_wrapper(monkeypatch):
    import foghorn.servers.webserver as webserver_mod

    captured = {}

    def fake_start(stats_collector, cfg, **kw):
        captured["stats_collector"] = stats_collector
        captured["cfg"] = cfg
        captured["kw"] = kw
        return "web-handle"

    monkeypatch.setattr(webserver_mod, "start_webserver", fake_start)
    result = main_mod.start_webserver(
        "collector",
        {"a": 1},
        log_buffer="buf",
        config_path="/tmp/c.yaml",
        runtime_state="rs",
        plugins=["p"],
    )
    assert result == "web-handle"
    assert captured["kw"]["log_buffer"] == "buf"
    assert captured["kw"]["plugins"] == ["p"]


# ---------------------------------------------------------------------------
# main() error paths
# ---------------------------------------------------------------------------


def _base_yaml():
    return (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )


def _patch_common(monkeypatch):
    monkeypatch.setattr(main_mod, "init_logging", lambda cfg: None)
    monkeypatch.setattr(main_mod, "start_webserver", lambda *a, **k: None)

    from foghorn.servers import udp_asyncio_server as udp_mod

    class DummyThread:
        def is_alive(self) -> bool:
            return False

        def join(self, timeout=None) -> None:
            return

    class DummyHandle:
        def __init__(self):
            self.thread = DummyThread()

        def stop(self):
            pass

    monkeypatch.setattr(
        udp_mod, "start_udp_asyncio_threaded", lambda *a, **k: DummyHandle()
    )


def test_main_config_parse_error_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    def boom(*a, **kw):
        raise ValueError("bad config")

    monkeypatch.setattr(main_mod, "parse_config_file", boom)
    with patch("builtins.open", mock_open(read_data="")):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_init_logging_error_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    def boom(cfg):
        raise ValueError("bad logging")

    monkeypatch.setattr(main_mod, "init_logging", boom)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_cache_backend_unavailable_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    def boom(**kw):
        raise main_mod.BackendUnavailableError("cache", "down")

    monkeypatch.setattr(main_mod, "_load_cache_plugin_from_cfg", boom)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_secrets_failure_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    import foghorn.plugins.secrets as secrets_mod

    def boom(_cfg):
        raise RuntimeError("secrets down")

    monkeypatch.setattr(secrets_mod, "load_secrets_router", boom)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_rate_limit_required_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    from foghorn.config.rate_limit_check import RateLimitRequiredError

    def boom(**kw):
        raise RateLimitRequiredError("rate limit required")

    monkeypatch.setattr(
        "foghorn.config.rate_limit_check.check_rate_limit_plugin_config", boom
    )
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_plugin_setup_failure_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    def boom(*a, **kw):
        raise RuntimeError("setup failed")

    monkeypatch.setattr(main_mod, "run_setup_plugins", boom)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_stats_init_failure_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    def boom(**kw):
        raise main_mod.BackendUnavailableError("stats_store", "down")

    monkeypatch.setattr(main_mod, "_initialize_statistics_subsystem", boom)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_backend_validation_failure_returns_1(monkeypatch):
    _patch_common(monkeypatch)
    monkeypatch.setattr(main_mod, "_validate_backend_connections", lambda **kw: False)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_runtime_snapshot_failure_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    def boom(**kw):
        raise RuntimeError("snapshot failed")

    monkeypatch.setattr(main_mod, "_initialize_runtime_snapshot", boom)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_dnssec_validation_failure_returns_1(monkeypatch):
    _patch_common(monkeypatch)
    monkeypatch.setattr(
        main_mod, "_configure_dnssec_validation_resolver", lambda **kw: False
    )
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_udp_asyncio_permission_error_no_fallback_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    from foghorn.servers import udp_asyncio_server as udp_mod

    def boom(*a, **kw):
        raise PermissionError("denied")

    monkeypatch.setattr(udp_mod, "start_udp_asyncio_threaded", boom)
    monkeypatch.setattr(main_mod, "_start_asyncio_server", lambda *a, **k: None)

    yaml_data = _base_yaml().replace(
        "use_asyncio: true\n",
        "use_asyncio: true\n      exit_on_asyncio_failure: true\n",
        1,
    )
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_udp_asyncio_generic_exception_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    from foghorn.servers import udp_asyncio_server as udp_mod

    def boom(*a, **kw):
        raise RuntimeError("udp boom")

    monkeypatch.setattr(udp_mod, "start_udp_asyncio_threaded", boom)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_threaded_udp_non_loopback_refused(monkeypatch):
    _patch_common(monkeypatch)

    from foghorn.servers import udp_asyncio_server as udp_mod

    def boom(*a, **kw):
        raise PermissionError("denied")

    monkeypatch.setattr(udp_mod, "start_udp_asyncio_threaded", boom)

    yaml_data = (
        _base_yaml()
        .replace("host: 127.0.0.1\n", "host: 0.0.0.0\n", 1)
        .replace("use_asyncio: true\n", "use_asyncio: false\n", 1)
    )
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_doh_tls_consistency_error_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "    doh:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 8153\n"
        "      cert_file: /tmp/c.pem\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )

    from foghorn.servers.webserver import tls_certs

    def boom(*a, **kw):
        raise ValueError("cert without key")

    monkeypatch.setattr(tls_certs, "enforce_tls_enable_consistency", boom)
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_doh_start_exception_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "    doh:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 8153\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )

    def boom(*a, **kw):
        raise RuntimeError("doh boom")

    monkeypatch.setattr(main_mod, "start_doh_server", boom)
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_doh_returns_none_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "    doh:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 8153\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )

    monkeypatch.setattr(main_mod, "start_doh_server", lambda *a, **k: None)
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_webserver_exception_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    def boom(*a, **kw):
        raise RuntimeError("web boom")

    monkeypatch.setattr(main_mod, "start_webserver", boom)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "  http:\n"
        "    enabled: true\n"
        "    host: 127.0.0.1\n"
        "    port: 8080\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_webserver_returns_none_returns_1(monkeypatch):
    _patch_common(monkeypatch)
    monkeypatch.setattr(main_mod, "start_webserver", lambda *a, **k: None)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "  http:\n"
        "    enabled: true\n"
        "    host: 127.0.0.1\n"
        "    port: 8080\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_data_root_exception_continues(monkeypatch):
    _patch_common(monkeypatch)

    import foghorn.runtime_config as rc_mod

    def boom(*a, **kw):
        raise RuntimeError("data root boom")

    monkeypatch.setattr(rc_mod, "apply_data_root_from_config", boom)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_pid_file_oserror_continues(monkeypatch, tmp_path):
    _patch_common(monkeypatch)

    def boom(*a, **kw):
        raise OSError("pid boom")

    monkeypatch.setattr(main_mod, "write_pid_file", boom)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_dot_tls_error_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "    dot:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 853\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )

    from foghorn.servers.webserver import tls_certs

    def boom(*a, **kw):
        raise ValueError("missing cert")

    monkeypatch.setattr(tls_certs, "ensure_admin_tls_files", boom)
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_tcp_threaded_non_loopback_refused(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: false\n"
        "    tcp:\n"
        "      enabled: true\n"
        "      host: 0.0.0.0\n"
        "      port: 5355\n"
        "      use_asyncio: false\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: false\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


# ---------------------------------------------------------------------------
# Additional main() paths
# ---------------------------------------------------------------------------


def test_main_non_serve_action_dispatched(monkeypatch):
    _patch_common(monkeypatch)
    monkeypatch.setattr(main_mod, "dispatch_non_serve_action", lambda args: 7)
    with patch("builtins.open", mock_open(read_data="")):
        rc = main_mod.main(["status"])
    assert rc == 7


def test_main_secrets_router_loaded(monkeypatch):
    _patch_common(monkeypatch)

    import foghorn.plugins.secrets as secrets_mod

    class FakeRouter:
        backend_ids = ["b1", "b2"]

    monkeypatch.setattr(secrets_mod, "load_secrets_router", lambda _cfg: FakeRouter())
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_setup_dns_providers_path(monkeypatch):
    _patch_common(monkeypatch)

    class DnsProvider:
        setup_provides_dns = True

        def __init__(self, **kw):
            pass

        def post_setup(self):
            return None

    monkeypatch.setattr(main_mod, "load_plugins", lambda specs: [DnsProvider()])
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_udp_max_inflight_parse_errors(monkeypatch):
    _patch_common(monkeypatch)

    real_build = main_mod._build_listener_configs

    def fake_build(*, server_cfg):
        listen_cfg, udp_cfg, tcp_cfg, dot_cfg, doh_cfg, default_host, default_port = (
            real_build(server_cfg=server_cfg)
        )
        udp_cfg = dict(udp_cfg)
        udp_cfg["max_inflight"] = "not-a-number"
        udp_cfg["max_inflight_per_ip"] = "not-a-number"
        udp_cfg["max_query_bytes"] = "not-a-number"
        udp_cfg["max_inflight_by_cidr"] = "not-a-list"
        return (
            listen_cfg,
            udp_cfg,
            tcp_cfg,
            dot_cfg,
            doh_cfg,
            default_host,
            default_port,
        )

    monkeypatch.setattr(main_mod, "_build_listener_configs", fake_build)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_recursive_mode_upstream_info(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = _base_yaml().replace("mode: forward\n", "mode: recursive\n", 1)
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_no_udp_listener(monkeypatch):
    _patch_common(monkeypatch)
    monkeypatch.setattr(main_mod, "_run_keepalive_loop", lambda **kw: 0)

    yaml_data = _base_yaml().replace(
        "enabled: true\n      host: 127.0.0.1\n      port: 5354\n",
        "enabled: false\n",
        1,
    )
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_tcp_asyncio_path(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: false\n"
        "    tcp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5355\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )

    import foghorn.main_lifecycle_helpers as lifecycle

    class DummyThread:
        def is_alive(self) -> bool:
            return False

        def join(self, timeout=None) -> None:
            return

    monkeypatch.setattr(
        lifecycle, "_start_asyncio_server", lambda *a, **k: DummyThread()
    )
    monkeypatch.setattr(
        main_mod, "_start_asyncio_server", lambda *a, **k: DummyThread()
    )
    monkeypatch.setattr(main_mod, "_run_keepalive_loop", lambda **kw: 0)

    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_dot_missing_cert_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "    dot:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 853\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )

    from foghorn.servers.webserver import tls_certs

    monkeypatch.setattr(
        tls_certs, "ensure_admin_tls_files", lambda *a, **kw: (None, None)
    )
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_doh_materialize_exception_continues(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "    doh:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 8153\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )

    import foghorn.plugins.secrets.resolve as secrets_resolve

    def boom(*a, **kw):
        raise RuntimeError("materialize boom")

    monkeypatch.setattr(secrets_resolve, "materialize_tls_paths", boom)
    monkeypatch.setattr(main_mod, "start_doh_server", lambda *a, **k: object())
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_doh_threaded_fallback_warning(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "    doh:\n"
        "      enabled: true\n"
        "      host: 0.0.0.0\n"
        "      port: 8153\n"
        "      allow_threaded_fallback: true\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )

    monkeypatch.setattr(main_mod, "start_doh_server", lambda *a, **k: object())
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_doh_import_error_returns_1(monkeypatch):
    _patch_common(monkeypatch)

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "    doh:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 8153\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )

    def boom(*a, **kw):
        raise ImportError("no fastapi")

    monkeypatch.setattr(main_mod, "start_doh_server", boom)
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1


def test_main_webserver_success_sets_listener(monkeypatch):
    _patch_common(monkeypatch)

    class DummyWebHandle:
        def stop(self):
            pass

    monkeypatch.setattr(main_mod, "start_webserver", lambda *a, **k: DummyWebHandle())

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "      use_asyncio: true\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        "  http:\n"
        "    enabled: true\n"
        "    host: 127.0.0.1\n"
        "    port: 8080\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_remove_pid_file_exception_continues(monkeypatch):
    _patch_common(monkeypatch)

    def boom(*a, **kw):
        raise OSError("pid boom")

    monkeypatch.setattr(main_mod, "remove_pid_file", boom)
    with patch("builtins.open", mock_open(read_data=_base_yaml())):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_normalize_legacy_cli_argv_sys_argv_rewrite_exception(monkeypatch):
    class BadArgv:
        def __getitem__(self, item):
            raise RuntimeError("argv boom")

    monkeypatch.setattr(sys, "argv", BadArgv())
    result = main_mod._normalize_legacy_cli_argv(None)
    assert result is None


def test_build_effective_persistence_cfg_non_dict_logging_block():
    assert (
        main_mod._build_effective_persistence_cfg(
            cfg={"logging": "not-a-dict"}, stats_cfg={}
        )
        == {}
    )


def test_build_effective_persistence_cfg_no_backends_after_filter():
    assert (
        main_mod._build_effective_persistence_cfg(
            cfg={"logging": {"backends": ["not-a-dict", {"id": "x"}]}}, stats_cfg={}
        )
        == {}
    )


def test_build_effective_persistence_cfg_no_primary_backend():
    eff = main_mod._build_effective_persistence_cfg(
        cfg={"logging": {"backends": [{"backend": "sqlite", "config": {}}]}},
        stats_cfg={},
    )
    assert "primary_backend" not in eff


# ---------------------------------------------------------------------------
# SIGUSR1/SIGUSR2 handler paths
# ---------------------------------------------------------------------------


def _run_main_with_usr_signal(
    monkeypatch,
    caplog,
    *,
    sig_label,
    yaml_data,
    plugins,
    reload_res=None,
    collector=None,
    stats_enabled=True,
    reset_flag=True,
    snap_gen=1,
    snap_plugins=None,
    reload_exc=None,
):
    import signal as _signal
    import time

    import foghorn.runtime_config as runtime_config_mod

    captured = {"SIGUSR1": None, "SIGUSR2": None}

    def fake_signal(sig, handler):
        if sig == _signal.SIGUSR1:
            captured["SIGUSR1"] = handler
        elif sig == _signal.SIGUSR2:
            captured["SIGUSR2"] = handler

    class DummyAliveThread:
        def is_alive(self) -> bool:
            return True

        def join(self, timeout=None) -> None:
            return None

    class DummyUDPHandle:
        def __init__(self) -> None:
            self.thread = DummyAliveThread()

        def stop(self) -> None:
            return None

    from foghorn.servers import udp_asyncio_server as udp_asyncio_mod

    called = {"sent": False}

    def _sleep_once(_sec: float) -> None:
        handler = captured.get(sig_label)
        assert handler is not None, f"missing handler for {sig_label}"
        if not called["sent"]:
            called["sent"] = True
            handler(None, None)
            return
        raise KeyboardInterrupt

    monkeypatch.setattr(main_mod, "load_plugins", lambda specs: plugins)
    monkeypatch.setattr(
        udp_asyncio_mod,
        "start_udp_asyncio_threaded",
        lambda *_a, **_kw: DummyUDPHandle(),
    )
    monkeypatch.setattr(main_mod, "init_logging", lambda cfg: None)
    monkeypatch.setattr(main_mod, "start_webserver", lambda *a, **k: None)
    monkeypatch.setattr(main_mod.signal, "signal", fake_signal)
    monkeypatch.setattr(time, "sleep", _sleep_once)

    if reload_exc is not None:

        def boom(**_kw):
            raise reload_exc

        monkeypatch.setattr(runtime_config_mod, "reload_from_disk", boom)
    elif reload_res is not None:
        monkeypatch.setattr(
            runtime_config_mod,
            "reload_from_disk",
            lambda **_kw: reload_res,
        )

    # Stub get_runtime_snapshot for SIGUSR1 plugin refresh
    class FakeSnap:
        def __init__(self):
            self.generation = snap_gen
            self.plugins = snap_plugins
            self.cfg = {
                "stats": {
                    "enabled": stats_enabled,
                    "sigusr1_resets_stats": reset_flag,
                    "sigusr2_resets_stats": reset_flag,
                }
            }

    monkeypatch.setattr(runtime_config_mod, "get_runtime_snapshot", lambda: FakeSnap())

    if collector is not None:
        monkeypatch.setattr(main_mod, "StatsCollector", lambda **kw: collector)

    with patch("builtins.open", mock_open(read_data=yaml_data)):
        caplog.set_level(logging.INFO)
        rc = main_mod.main(["--config", "cfg.yaml"])
    return rc


def _usr_yaml(stats_enabled=True, reset_flag=True):
    return (
        "upstreams:\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "    use_asyncio: true\n"
        f"stats:\n  enabled: {str(stats_enabled).lower()}\n  sigusr1_resets_stats: {str(reset_flag).lower()}\n  sigusr2_resets_stats: {str(reset_flag).lower()}\n"
    )


def test_sigusr1_reload_restart_required_warning(monkeypatch, caplog):
    from foghorn.runtime_config import ReloadResult

    class DummyPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr(self, sig_label):
            self.seen.append(sig_label)

        def post_setup(self):
            return None

    plugins = [DummyPlugin()]
    rc = _run_main_with_usr_signal(
        monkeypatch,
        caplog,
        sig_label="SIGUSR1",
        yaml_data=_usr_yaml(),
        plugins=plugins,
        reload_res=ReloadResult(
            ok=True,
            generation=2,
            restart_required=True,
            restart_reasons=["listeners"],
            error=None,
        ),
    )
    assert rc == 0
    assert any("restart-required" in r.getMessage() for r in caplog.records)


def test_sigusr1_reload_failure_error(monkeypatch, caplog):
    from foghorn.runtime_config import ReloadResult

    class DummyPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr(self, sig_label):
            self.seen.append(sig_label)

        def post_setup(self):
            return None

    plugins = [DummyPlugin()]
    rc = _run_main_with_usr_signal(
        monkeypatch,
        caplog,
        sig_label="SIGUSR1",
        yaml_data=_usr_yaml(),
        plugins=plugins,
        reload_res=ReloadResult(
            ok=False,
            generation=0,
            restart_required=False,
            restart_reasons=[],
            error="bad config",
        ),
    )
    assert rc == 0
    assert any("configuration reload failed" in r.getMessage() for r in caplog.records)


def test_sigusr1_reload_exception_error(monkeypatch, caplog):
    class DummyPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr(self, sig_label):
            self.seen.append(sig_label)

        def post_setup(self):
            return None

    plugins = [DummyPlugin()]
    rc = _run_main_with_usr_signal(
        monkeypatch,
        caplog,
        sig_label="SIGUSR1",
        yaml_data=_usr_yaml(),
        plugins=plugins,
        reload_exc=RuntimeError("reload boom"),
    )
    assert rc == 0
    assert any(
        "unexpected error during config reload" in r.getMessage()
        for r in caplog.records
    )


def test_sigusr1_stats_reset_skipped_when_disabled(monkeypatch, caplog):
    class DummyPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr(self, sig_label):
            self.seen.append(sig_label)

        def post_setup(self):
            return None

    plugins = [DummyPlugin()]
    rc = _run_main_with_usr_signal(
        monkeypatch,
        caplog,
        sig_label="SIGUSR1",
        yaml_data=_usr_yaml(stats_enabled=False, reset_flag=False),
        plugins=plugins,
        reload_res=None,
        stats_enabled=False,
        reset_flag=False,
    )
    assert rc == 0
    assert any("statistics reset skipped" in r.getMessage() for r in caplog.records)


def test_sigusr1_stats_reset_no_collector(monkeypatch, caplog):
    class DummyPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr(self, sig_label):
            self.seen.append(sig_label)

        def post_setup(self):
            return None

    plugins = [DummyPlugin()]

    # Force stats_collector to None by patching _initialize_statistics_subsystem
    monkeypatch.setattr(
        main_mod,
        "_initialize_statistics_subsystem",
        lambda **kw: (None, None, None),
    )

    rc = _run_main_with_usr_signal(
        monkeypatch,
        caplog,
        sig_label="SIGUSR1",
        yaml_data=_usr_yaml(stats_enabled=True, reset_flag=True),
        plugins=plugins,
        reload_res=None,
        collector=None,
        stats_enabled=True,
        reset_flag=True,
    )
    assert rc == 0
    assert any(
        "no statistics collector active" in r.getMessage() for r in caplog.records
    )


def test_sigusr1_snap_gen_zero_skips_plugin_refresh(monkeypatch, caplog):
    class DummyPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr(self, sig_label):
            self.seen.append(sig_label)

        def post_setup(self):
            return None

    plugins = [DummyPlugin()]
    rc = _run_main_with_usr_signal(
        monkeypatch,
        caplog,
        sig_label="SIGUSR1",
        yaml_data=_usr_yaml(),
        plugins=plugins,
        reload_res=None,
        snap_gen=0,
        snap_plugins=["should-not-replace"],
    )
    assert rc == 0


def test_sigusr1_snap_plugins_none_skips_refresh(monkeypatch, caplog):
    class DummyPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr(self, sig_label):
            self.seen.append(sig_label)

        def post_setup(self):
            return None

    plugins = [DummyPlugin()]
    rc = _run_main_with_usr_signal(
        monkeypatch,
        caplog,
        sig_label="SIGUSR1",
        yaml_data=_usr_yaml(),
        plugins=plugins,
        reload_res=None,
        snap_gen=1,
        snap_plugins=None,
    )
    assert rc == 0


def test_sigusr2_legacy_handle_sigusr2_hook(monkeypatch, caplog):
    import signal as _signal

    class LegacyPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr2(self):
            self.seen.append("SIGUSR2")

        def post_setup(self):
            return None

    plugins = [LegacyPlugin()]

    captured = {"handler": None}

    def fake_signal(sig, handler):
        if sig == _signal.SIGUSR2:
            captured["handler"] = handler

    import time

    class DummyAliveThread:
        def is_alive(self) -> bool:
            return True

        def join(self, timeout=None) -> None:
            return None

    class DummyUDPHandle:
        def __init__(self) -> None:
            self.thread = DummyAliveThread()

        def stop(self) -> None:
            return None

    from foghorn.servers import udp_asyncio_server as udp_asyncio_mod

    called = {"sent": False}

    def _sleep_once(_sec: float) -> None:
        assert captured["handler"] is not None
        if not called["sent"]:
            called["sent"] = True
            captured["handler"](None, None)
            return
        raise KeyboardInterrupt

    monkeypatch.setattr(main_mod, "load_plugins", lambda specs: plugins)
    monkeypatch.setattr(
        udp_asyncio_mod,
        "start_udp_asyncio_threaded",
        lambda *_a, **_kw: DummyUDPHandle(),
    )
    monkeypatch.setattr(main_mod, "init_logging", lambda cfg: None)
    monkeypatch.setattr(main_mod, "start_webserver", lambda *a, **k: None)
    monkeypatch.setattr(main_mod.signal, "signal", fake_signal)
    monkeypatch.setattr(time, "sleep", _sleep_once)

    with patch("builtins.open", mock_open(read_data=_usr_yaml(stats_enabled=False))):
        caplog.set_level(logging.INFO)
        rc = main_mod.main(["--config", "cfg.yaml"])

    assert rc == 0
    assert plugins[0].seen == ["SIGUSR2"]


def test_sigusr2_plugin_handler_error_continues(monkeypatch, caplog):
    import signal as _signal

    class BadPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr(self, sig_label):
            raise RuntimeError("plugin boom")

        def post_setup(self):
            return None

    class GoodPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr(self, sig_label):
            self.seen.append(sig_label)

        def post_setup(self):
            return None

    plugins = [BadPlugin(), GoodPlugin()]

    captured = {"handler": None}

    def fake_signal(sig, handler):
        if sig == _signal.SIGUSR2:
            captured["handler"] = handler

    import time

    class DummyAliveThread:
        def is_alive(self) -> bool:
            return True

        def join(self, timeout=None) -> None:
            return None

    class DummyUDPHandle:
        def __init__(self) -> None:
            self.thread = DummyAliveThread()

        def stop(self) -> None:
            return None

    from foghorn.servers import udp_asyncio_server as udp_asyncio_mod

    called = {"sent": False}

    def _sleep_once(_sec: float) -> None:
        assert captured["handler"] is not None
        if not called["sent"]:
            called["sent"] = True
            captured["handler"](None, None)
            return
        raise KeyboardInterrupt

    monkeypatch.setattr(main_mod, "load_plugins", lambda specs: plugins)
    monkeypatch.setattr(
        udp_asyncio_mod,
        "start_udp_asyncio_threaded",
        lambda *_a, **_kw: DummyUDPHandle(),
    )
    monkeypatch.setattr(main_mod, "init_logging", lambda cfg: None)
    monkeypatch.setattr(main_mod, "start_webserver", lambda *a, **k: None)
    monkeypatch.setattr(main_mod.signal, "signal", fake_signal)
    monkeypatch.setattr(time, "sleep", _sleep_once)

    with patch("builtins.open", mock_open(read_data=_usr_yaml(stats_enabled=False))):
        caplog.set_level(logging.INFO)
        rc = main_mod.main(["--config", "cfg.yaml"])

    assert rc == 0
    assert plugins[1].seen == ["SIGUSR2"]
    assert any("handler error" in r.getMessage() for r in caplog.records)


def test_sigusr1_stats_reset_error_continues(monkeypatch, caplog):
    import signal as _signal

    class BadCollector:
        def __init__(self, **kw):
            pass

        def warm_load_from_store(self):
            pass

        def snapshot(self, reset=False):
            raise RuntimeError("reset boom")

    class DummyPlugin:
        def __init__(self):
            self.seen = []

        def handle_sigusr(self, sig_label):
            self.seen.append(sig_label)

        def post_setup(self):
            return None

    plugins = [DummyPlugin()]

    captured = {"handler": None}

    def fake_signal(sig, handler):
        if sig == _signal.SIGUSR1:
            captured["handler"] = handler

    import time

    class DummyAliveThread:
        def is_alive(self) -> bool:
            return True

        def join(self, timeout=None) -> None:
            return None

    class DummyUDPHandle:
        def __init__(self) -> None:
            self.thread = DummyAliveThread()

        def stop(self) -> None:
            return None

    from foghorn.servers import udp_asyncio_server as udp_asyncio_mod

    called = {"sent": False}

    def _sleep_once(_sec: float) -> None:
        assert captured["handler"] is not None
        if not called["sent"]:
            called["sent"] = True
            captured["handler"](None, None)
            return
        raise KeyboardInterrupt

    monkeypatch.setattr(main_mod, "load_plugins", lambda specs: plugins)
    monkeypatch.setattr(
        udp_asyncio_mod,
        "start_udp_asyncio_threaded",
        lambda *_a, **_kw: DummyUDPHandle(),
    )
    monkeypatch.setattr(main_mod, "StatsCollector", lambda **kw: BadCollector())
    monkeypatch.setattr(main_mod, "init_logging", lambda cfg: None)
    monkeypatch.setattr(main_mod, "start_webserver", lambda *a, **k: None)
    monkeypatch.setattr(main_mod.signal, "signal", fake_signal)
    monkeypatch.setattr(time, "sleep", _sleep_once)

    import foghorn.runtime_config as runtime_config_mod
    from foghorn.runtime_config import ReloadResult

    monkeypatch.setattr(
        runtime_config_mod,
        "reload_from_disk",
        lambda **_kw: ReloadResult(
            ok=True,
            generation=1,
            restart_required=False,
            restart_reasons=[],
            error=None,
        ),
    )

    class FakeSnap:
        generation = 1
        plugins = None
        cfg = {"stats": {"enabled": True, "sigusr1_resets_stats": True}}

    monkeypatch.setattr(runtime_config_mod, "get_runtime_snapshot", lambda: FakeSnap())

    with patch(
        "builtins.open",
        mock_open(read_data=_usr_yaml(stats_enabled=True, reset_flag=True)),
    ):
        caplog.set_level(logging.INFO)
        rc = main_mod.main(["--config", "cfg.yaml"])

    assert rc == 0
    assert any(
        "error during statistics reset" in r.getMessage() for r in caplog.records
    )
    assert plugins[0].seen == ["SIGUSR1"]
