"""Brief: Additional coverage tests for main config helper parsing.

Inputs:
  - None (plain dicts, a fake logger via caplog; no CLI or sockets).

Outputs:
  - None (assertions on normalized resolver settings and error paths).
"""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

from foghorn.main_config_helpers import _get_min_cache_ttl, _parse_resolver_cfg


def _logger() -> logging.Logger:
    """Brief: Quiet logger for resolver parsing tests.

    Inputs:
      - None.

    Outputs:
      - logging.Logger: A named logger.
    """

    return logging.getLogger("test.main_config_helpers")


def test_parse_resolver_cfg_rejects_non_mapping() -> None:
    """Brief: A non-dict resolver block raises ValueError.

    Inputs:
      - server_cfg with resolver="forward" (a string).

    Outputs:
      - None (assertion that ValueError is raised).
    """

    with pytest.raises(ValueError, match="must be a mapping"):
        _parse_resolver_cfg(
            cfg={},
            server_cfg={"resolver": "forward"},
            logger=_logger(),
        )


def test_parse_resolver_cfg_none_mode_maps_to_master(caplog) -> None:
    """Brief: Deprecated mode "none" normalizes to "master" with a warning.

    Inputs:
      - server_cfg with resolver.mode="none".

    Outputs:
      - None (assertions on the normalized mode and logged warning).
    """

    with caplog.at_level(logging.WARNING):
        _cfg, mode, _depth, _timeout, _per_try = _parse_resolver_cfg(
            cfg={},
            server_cfg={"resolver": {"mode": "none"}},
            logger=_logger(),
        )
    assert mode == "master"
    assert "none" in caplog.text


def test_parse_resolver_cfg_rejects_unknown_mode() -> None:
    """Brief: An unrecognized resolver mode raises ValueError.

    Inputs:
      - server_cfg with resolver.mode="bogus".

    Outputs:
      - None (assertion that ValueError is raised).
    """

    with pytest.raises(ValueError, match="must be one of"):
        _parse_resolver_cfg(
            cfg={},
            server_cfg={"resolver": {"mode": "bogus"}},
            logger=_logger(),
        )


def test_parse_resolver_cfg_garbage_ints_fall_back_to_defaults() -> None:
    """Brief: Non-integer depth/timeout values fall back to defaults.

    Inputs:
      - max_depth="abc", timeout_ms="bad", per_try_timeout_ms="nope".

    Outputs:
      - None (assertions on default depth/timeout values).
    """

    _cfg, mode, depth, timeout, per_try = _parse_resolver_cfg(
        cfg={},
        server_cfg={
            "resolver": {
                "mode": "recursive",
                "max_depth": "abc",
                "timeout_ms": "bad",
                "per_try_timeout_ms": "nope",
            }
        },
        logger=_logger(),
    )
    assert mode == "recursive"
    assert depth == 12
    assert timeout == 2000
    assert per_try == 2000


def test_parse_resolver_cfg_clamps_depth_bounds(caplog) -> None:
    """Brief: Out-of-range max_depth is clamped into [1, 32].

    Inputs:
      - max_depth=0 (low) and max_depth=100 (high).

    Outputs:
      - None (assertions on clamped values and warnings).
    """

    with caplog.at_level(logging.WARNING):
        _cfg, _mode, low, _t, _p = _parse_resolver_cfg(
            cfg={},
            server_cfg={"resolver": {"max_depth": 0}},
            logger=_logger(),
        )
        _cfg2, _mode2, high, _t2, _p2 = _parse_resolver_cfg(
            cfg={},
            server_cfg={"resolver": {"max_depth": 100}},
            logger=_logger(),
        )
    assert low == 1
    assert high == 32
    assert caplog.text.count("max_depth") >= 2


def test_get_min_cache_ttl_swallows_property_errors() -> None:
    """Brief: A plugin raising on min_cache_ttl yields 0.

    Inputs:
      - Plugin whose min_cache_ttl property raises.

    Outputs:
      - None (assertion that the floor is 0).
    """

    class _RaisingPlugin:
        @property
        def min_cache_ttl(self):
            raise ValueError("boom")

    assert _get_min_cache_ttl(_RaisingPlugin()) == 0
    assert _get_min_cache_ttl(None) == 0
    assert _get_min_cache_ttl(SimpleNamespace(min_cache_ttl=30)) == 30
    assert _get_min_cache_ttl(SimpleNamespace(min_cache_ttl=-5)) == 0
