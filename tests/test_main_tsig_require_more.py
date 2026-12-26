"""Fail-closed startup tests for require-mode QUERY TSIG (audit #13)."""

from __future__ import annotations

from unittest.mock import mock_open, patch

import pytest

import foghorn.main as main_mod

# ---------------------------------------------------------------------------
# _check_tsig_require_keys unit tests
# ---------------------------------------------------------------------------


def test_check_tsig_require_keys_raises_without_keys() -> None:
    """Brief: require mode with zero keys raises the fail-closed error."""

    with pytest.raises(main_mod.TsigRequireNoKeysError) as excinfo:
        main_mod._check_tsig_require_keys(
            tsig_enabled=True, tsig_mode="require", tsig_keys=[]
        )
    message = str(excinfo.value)
    assert "mode=require" in message
    assert "server.features.tsig" in message


def test_check_tsig_require_keys_ok_with_keys() -> None:
    """Brief: require mode with resolved keys proceeds without raising."""

    main_mod._check_tsig_require_keys(
        tsig_enabled=True,
        tsig_mode="require",
        tsig_keys=[{"name": "k.example.", "secret": "s", "algorithm": "hmac-sha256"}],
    )


def test_check_tsig_require_keys_none_keys_treated_as_empty() -> None:
    """Brief: tsig_keys=None behaves like an empty list under require mode."""

    with pytest.raises(main_mod.TsigRequireNoKeysError):
        main_mod._check_tsig_require_keys(
            tsig_enabled=True, tsig_mode="require", tsig_keys=None
        )


def test_check_tsig_require_keys_mode_is_case_and_space_tolerant() -> None:
    """Brief: mode matching lowercases and strips surrounding whitespace."""

    with pytest.raises(main_mod.TsigRequireNoKeysError):
        main_mod._check_tsig_require_keys(
            tsig_enabled=True, tsig_mode="  REQUIRE  ", tsig_keys=[]
        )


def test_check_tsig_require_keys_optional_unaffected() -> None:
    """Brief: optional mode with zero keys keeps warning-only behavior."""

    main_mod._check_tsig_require_keys(
        tsig_enabled=True, tsig_mode="optional", tsig_keys=[]
    )


def test_check_tsig_require_keys_passthrough_unaffected() -> None:
    """Brief: passthrough mode with zero keys is not fatal."""

    main_mod._check_tsig_require_keys(
        tsig_enabled=True, tsig_mode="passthrough", tsig_keys=[]
    )


def test_check_tsig_require_keys_disabled_unaffected() -> None:
    """Brief: TSIG disabled makes require-mode key state irrelevant."""

    main_mod._check_tsig_require_keys(
        tsig_enabled=False, tsig_mode="require", tsig_keys=[]
    )


def test_startup_warning_still_emitted_for_optional_without_keys(caplog) -> None:
    """Brief: warn-to-abort split — optional mode keeps the startup warning.

    Inputs:
      - caplog fixture.

    Outputs:
      - None; asserts _log_startup_security_warnings still warns (without
        raising) when TSIG is optional with zero keys, while require mode is
        handled by _check_tsig_require_keys at startup.
    """

    logger = main_mod.logging.getLogger("foghorn.main")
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
            tsig_mode="optional",
            tsig_keys=[],
            tsig_allow_clients=[],
            udp_cfg={"enabled": True, "host": "127.0.0.1"},
        )
    assert any("no TSIG keys resolved" in r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------------------
# main() integration tests
# ---------------------------------------------------------------------------


def _base_yaml(tsig_block: str = "") -> str:
    return (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        f"{tsig_block}"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 2000\n"
        "upstreams:\n"
        "  strategy: failover\n"
        "  max_concurrent: 1\n"
        "  endpoints:\n"
        "    - host: 1.1.1.1\n"
        "      port: 53\n"
        "plugins: []\n"
    )


def _patch_common(monkeypatch) -> None:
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


def test_main_require_tsig_without_keys_aborts(monkeypatch, caplog) -> None:
    """Brief: main() aborts startup when require-mode TSIG has zero keys."""

    _patch_common(monkeypatch)

    yaml_data = _base_yaml(
        "  features:\n" "    tsig:\n" "      enabled: true\n" "      mode: require\n"
    )
    with (
        caplog.at_level("CRITICAL", logger="foghorn.main"),
        patch("builtins.open", mock_open(read_data=yaml_data)),
    ):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 1
    assert any("Startup aborted" in r.getMessage() for r in caplog.records)


def test_main_require_tsig_with_keys_proceeds(monkeypatch) -> None:
    """Brief: main() proceeds when require-mode TSIG has resolved keys."""

    _patch_common(monkeypatch)
    monkeypatch.setattr(main_mod, "_run_keepalive_loop", lambda **kw: 0)

    yaml_data = _base_yaml(
        "  features:\n"
        "    tsig:\n"
        "      enabled: true\n"
        "      mode: require\n"
        "      keys:\n"
        "        - name: k.example.\n"
        "          secret: secret123\n"
        "          algorithm: hmac-sha256\n"
    )
    with patch("builtins.open", mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0


def test_main_optional_tsig_without_keys_warns_and_proceeds(
    monkeypatch, caplog
) -> None:
    """Brief: optional mode without keys warns but startup proceeds."""

    _patch_common(monkeypatch)
    monkeypatch.setattr(main_mod, "_run_keepalive_loop", lambda **kw: 0)

    yaml_data = _base_yaml(
        "  features:\n" "    tsig:\n" "      enabled: true\n" "      mode: optional\n"
    )
    with (
        caplog.at_level("WARNING", logger="foghorn.main"),
        patch("builtins.open", mock_open(read_data=yaml_data)),
    ):
        rc = main_mod.main(["--config", "cfg.yaml"])
    assert rc == 0
    assert any("no TSIG keys resolved" in r.getMessage() for r in caplog.records)
