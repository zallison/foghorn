"""
Brief: Ensure main() applies listener defaults safely and starts TCP when enabled.

Inputs:
  - None

Outputs:
  - None
"""

import asyncio
from unittest.mock import mock_open, patch

import foghorn.main as main_mod
import foghorn.main_config_helpers as main_cfg_helpers


def test_main_tcp_listener_uses_default_bind_host_and_starts(monkeypatch):
    """
    Brief: Enabling listen.tcp should not reference undefined 'host' and should call serve_tcp.

    Inputs:
      - monkeypatch: patches init_logging, threading and importlib so the
        asyncio TCP listener thread is faked

    Outputs:
      - None: Asserts main() returns 0 without NameError and the TCP
        listener thread was started once
    """
    # Config: UDP disabled (avoid starting a real UDP listener), TCP enabled
    # using v2 server/upstreams layout.
    yaml_data = (
        "upstreams:\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: false\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "    tcp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
    )

    called = {"tcp_start": 0}

    class DummyThread:
        def __init__(self, target=None, name=None, daemon=None):
            self._target = target
            self.name = name
            self.daemon = daemon

        def start(self):
            # Count TCP start attempts by thread name
            if self.name == "foghorn-tcp":
                called["tcp_start"] += 1
            # Do not actually run the target

        def is_alive(self) -> bool:
            return False

        def join(self, timeout=None):
            return

    import threading as real_threading

    class _FakeThreadingModule:
        """Test helper: module-like shim that overrides Thread but proxies others."""

        def __init__(self, real_module, thread_cls):  # type: ignore[no-untyped-def]
            self._real = real_module
            self.Thread = thread_cls

        def __getattr__(self, name):  # type: ignore[no-untyped-def]
            return getattr(self._real, name)

    fake_threading = _FakeThreadingModule(real_threading, DummyThread)

    monkeypatch.setattr(main_mod, "init_logging", lambda cfg: None)
    monkeypatch.setattr(main_mod, "threading", fake_threading)

    # main._start_asyncio_server imports threading dynamically via importlib so
    # tests can override it. Patch importlib.import_module('threading') to return
    # our shim without mutating sys.modules.
    import importlib

    real_import_module = importlib.import_module

    def _fake_import_module(name, package=None):  # type: ignore[no-untyped-def]
        if name == "threading":
            return fake_threading
        return real_import_module(name, package=package)

    monkeypatch.setattr(importlib, "import_module", _fake_import_module)

    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "x.yaml"])

    assert rc == 0
    assert called["tcp_start"] == 1


def test_listen_dns_populates_udp_and_tcp(monkeypatch):
    """Brief: server.listen.dns host/port default listener bind values.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts the asyncio UDP listener and TCP listener receive the
        dns.host/port values when listener blocks omit host/port overrides.
    """

    yaml_data = (
        "upstreams:\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "server:\n"
        "  listen:\n"
        "    dns:\n"
        "      host: 0.0.0.0\n"
        "      port: 5300\n"
        "    tcp:\n"
        "      enabled: true\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
    )

    udp_info = {"host": None, "port": None}

    class DummyThread:
        def is_alive(self) -> bool:
            return False

        def join(self, timeout=None):
            return None

    class DummyHandle:
        def __init__(self) -> None:
            self.thread = DummyThread()

        def stop(self) -> None:
            return None

    def fake_udp_start(host, port, resolver, **kwargs):
        udp_info["host"] = host
        udp_info["port"] = port
        return DummyHandle()

    tcp_calls = {"count": 0, "host": None, "port": None}

    def fake_serve_tcp(host, port, resolver, **kwargs):
        # Accept extra listener limit kwargs (max_connections, etc.) from main.
        tcp_calls["count"] += 1
        tcp_calls["host"] = host
        tcp_calls["port"] = port
        # Return an immediately-completing awaitable so the inline runner exits.
        return asyncio.sleep(0)

    class DummyThread2:
        def __init__(self, target=None, name=None, daemon=None):
            self._target = target
            self.name = name
            self.daemon = daemon
            self._alive = False

        def start(self):
            self._alive = True
            if self._target is not None:
                self._target()
            self._alive = False

        def is_alive(self):  # pragma: no cover - trivial getter
            return self._alive

        def join(self, timeout=None):  # pragma: no cover - no-op for tests
            return

    import threading as real_threading

    class _FakeThreadingModule:
        """Test helper: module-like shim that overrides Thread but proxies others."""

        def __init__(self, real_module, thread_cls):  # type: ignore[no-untyped-def]
            self._real = real_module
            self.Thread = thread_cls

        def __getattr__(self, name):  # type: ignore[no-untyped-def]
            return getattr(self._real, name)

    fake_threading = _FakeThreadingModule(real_threading, DummyThread2)

    from foghorn.servers import tcp_server as tcp_server_mod
    from foghorn.servers import udp_asyncio_server as udp_asyncio_mod

    monkeypatch.setattr(udp_asyncio_mod, "start_udp_asyncio_threaded", fake_udp_start)
    monkeypatch.setattr(tcp_server_mod, "serve_tcp", fake_serve_tcp)
    monkeypatch.setattr(main_mod, "init_logging", lambda cfg: None)
    monkeypatch.setattr(main_mod, "start_webserver", lambda *a, **k: None)
    monkeypatch.setattr(main_mod, "threading", fake_threading)

    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "dns.yaml"])

    assert rc == 0
    assert udp_info["host"] == "0.0.0.0"
    assert udp_info["port"] == 5300
    assert tcp_calls["count"] == 1
    assert tcp_calls["host"] == "0.0.0.0"
    assert tcp_calls["port"] == 5300


def test_build_listener_configs_overload_response_backward_compatible_defaults() -> None:
    """Brief: Listener overload_response defaults stay backward-compatible without global override.

    Inputs:
      - server_cfg with listener blocks but no global overload_response.

    Outputs:
      - None; asserts UDP defaults to servfail and TCP/DoT/DoH default to drop.
    """

    server_cfg = {"listen": {"udp": {}, "tcp": {}, "dot": {}, "doh": {}}}

    _listen, udp_cfg, tcp_cfg, dot_cfg, doh_cfg, _host, _port = (
        main_cfg_helpers._build_listener_configs(server_cfg=server_cfg)
    )

    assert udp_cfg["overload_response"] == "servfail"
    assert tcp_cfg["overload_response"] == "drop"
    assert dot_cfg["overload_response"] == "drop"
    assert doh_cfg["overload_response"] == "drop"


def test_build_listener_configs_overload_response_global_and_per_listener_override() -> None:
    """Brief: Global overload_response applies to all listeners unless a listener override is set.

    Inputs:
      - server_cfg with global overload_response and selected listener overrides.

    Outputs:
      - None; asserts expected precedence and invalid override normalization fallback.
    """

    server_cfg = {
        "listen": {
            "overload_response": "refused",
            "udp": {"enabled": True},
            "tcp": {"enabled": True, "overload_response": "drop"},
            "dot": {"enabled": True, "overload_response": "invalid-value"},
            "doh": {"enabled": True},
        }
    }

    _listen, udp_cfg, tcp_cfg, dot_cfg, doh_cfg, _host, _port = (
        main_cfg_helpers._build_listener_configs(server_cfg=server_cfg)
    )

    assert udp_cfg["overload_response"] == "refused"
    assert tcp_cfg["overload_response"] == "drop"
    # Invalid per-listener values normalize back to the effective default.
    assert dot_cfg["overload_response"] == "refused"
    assert doh_cfg["overload_response"] == "refused"
