"""
Brief: Ensure DoT listener startup is fatal with an error log when cert/key are missing.

Inputs:
  - None

Outputs:
  - None
"""

import logging
from unittest.mock import mock_open, patch

import foghorn.main as main_mod


def test_main_dot_missing_cert_logs_error(monkeypatch, caplog):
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
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "    dot:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 8853\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
    )

    from foghorn.servers import udp_asyncio_server as udp_asyncio_mod

    class DummyThread:
        def is_alive(self) -> bool:
            return False

        def join(self, timeout=None) -> None:  # noqa: ARG002
            return None

    class DummyHandle:
        def __init__(self) -> None:
            self.thread = DummyThread()

        def stop(self) -> None:
            return None

    monkeypatch.setattr(
        udp_asyncio_mod,
        "start_udp_asyncio_threaded",
        lambda *a, **k: DummyHandle(),
    )
    monkeypatch.setattr(main_mod, "init_logging", lambda cfg: None)
    monkeypatch.setattr(main_mod, "start_webserver", lambda *a, **k: None)

    with patch("builtins.open", mock_open(read_data=yaml_data)):
        with caplog.at_level(logging.ERROR, logger="foghorn.main"):
            rc = main_mod.main(["--config", "x.yaml"])
            assert rc == 1
            # ensure_admin_tls_files formats missing cert/key uniformly for DoT.
            assert any(
                "TLS certificate/key not found" in r.message
                and "server.listen.dot" in r.message
                for r in caplog.records
            )
