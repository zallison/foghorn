"""Brief: data_root containment tests for webserver audit and dashboard paths.

Inputs:
  - tmp_path-based server.data_root overrides via foghorn.utils.safe_paths.

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

import os
import sqlite3

import pytest

import foghorn.servers.webserver as web_mod
from foghorn.servers.webserver import api_request_audit as ara
from foghorn.servers.webserver import rate_limit_helpers as helpers
from foghorn.utils import safe_paths


@pytest.fixture
def data_root(tmp_path):
    """Brief: Set server.data_root to a temp dir and restore it afterwards.

    Inputs:
      - tmp_path: pytest temp directory fixture.

    Outputs:
      - str: The data_root directory path; prior value restored after the test.
    """
    previous = safe_paths.get_data_root()
    root = str(tmp_path / "var")
    os.makedirs(root, exist_ok=True)
    safe_paths.set_data_root(root)
    yield root
    safe_paths.set_data_root(previous)


def _reset_rate_limit_cache() -> None:
    """Brief: Reset the webserver rate-limit snapshot cache for determinism.

    Inputs:
      - None.

    Outputs:
      - None.
    """
    with web_mod._RATE_LIMIT_CACHE_LOCK:
        web_mod._last_rate_limit_snapshot = None
        web_mod._last_rate_limit_snapshot_ts = 0.0


def test_audit_db_path_escape_raises(data_root) -> None:
    """Brief: Explicit audit db_path escaping data_root fails closed.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the API audit db_path.
    """
    cfg = {"api_request_audit": {"db_path": "/etc/audit.sqlite3"}}
    with pytest.raises(ValueError, match="API audit db_path"):
        ara._resolve_db_path(cfg, None)


def test_audit_db_path_inside_root_resolves(data_root) -> None:
    """Brief: Explicit audit db_path under data_root resolves normally.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the returned path is contained.
    """
    db = os.path.join(data_root, "audit.sqlite3")
    cfg = {"api_request_audit": {"db_path": db}}
    resolved = ara._resolve_db_path(cfg, None)
    assert str(resolved) == db


def test_audit_default_db_path_next_to_config(data_root) -> None:
    """Brief: Default audit db_path sits next to the config file, contained.

    Inputs:
      - data_root fixture; config_path under data_root.

    Outputs:
      - None: asserts the default path resolves under data_root.
    """
    config_path = os.path.join(data_root, "foghorn.yaml")
    resolved = ara._resolve_db_path({}, config_path)
    assert str(resolved) == os.path.join(data_root, "api-request-audit.sqlite3")


def test_audit_default_db_path_outside_root_raises(data_root) -> None:
    """Brief: Default audit db_path outside data_root fails closed.

    Inputs:
      - data_root fixture; config_path outside data_root.

    Outputs:
      - None: asserts ValueError naming the API audit db_path.
    """
    with pytest.raises(ValueError, match="API audit db_path"):
        ara._resolve_db_path({}, "/etc/foghorn.yaml")


def test_audit_db_path_without_config_path_is_none(data_root) -> None:
    """Brief: With no config_path the default audit path cannot be derived.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts None is returned instead of a guessed path.
    """
    assert ara._resolve_db_path({}, None) is None


def test_audit_db_path_legacy_without_data_root(tmp_path) -> None:
    """Brief: With data_root unset, out-of-root audit paths keep legacy behavior.

    Inputs:
      - tmp_path fixture.

    Outputs:
      - None: asserts no containment error for an explicit path.
    """
    previous = safe_paths.get_data_root()
    safe_paths.set_data_root(None)
    try:
        db = str(tmp_path / "audit.sqlite3")
        cfg = {"api_request_audit": {"db_path": db}}
        resolved = ara._resolve_db_path(cfg, None)
        assert str(resolved) == db
    finally:
        safe_paths.set_data_root(previous)


def test_dashboard_skips_db_path_outside_data_root(data_root, caplog) -> None:
    """Brief: Dashboard collection skips an escaping db_path with a warning.

    Inputs:
      - data_root fixture; config pointing a RateLimit db outside data_root.

    Outputs:
      - None: asserts no raise, empty databases list, and a skip warning.
    """
    _reset_rate_limit_cache()
    cfg = {
        "plugins": [
            {"module": "rate_limit", "config": {"db_path": "/etc/evil-rate.db"}}
        ]
    }
    with caplog.at_level("WARNING", logger="foghorn.servers.webserver"):
        data = helpers._collect_rate_limit_stats(cfg)

    assert data["databases"] == []
    messages = [record.getMessage() for record in caplog.records]
    assert any("skipping db_path" in m for m in messages)


def test_dashboard_includes_db_path_inside_data_root(data_root) -> None:
    """Brief: Dashboard collection includes a contained db_path under data_root.

    Inputs:
      - data_root fixture; sqlite RateLimit db created under data_root.

    Outputs:
      - None: asserts the summary reports the contained db_path.
    """
    db = os.path.join(data_root, "rate_limit.db")
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE rate_profiles ("
            "key TEXT, avg_rps REAL, max_rps REAL, samples INTEGER, "
            "last_update INTEGER)"
        )
        conn.execute(
            "INSERT INTO rate_profiles (key, avg_rps, max_rps, samples, last_update) "
            "VALUES (?, ?, ?, ?, ?)",
            ("client1", 40.0, 60.0, 12, 0),
        )
        conn.commit()

    _reset_rate_limit_cache()
    cfg = {
        "plugins": [
            {"module": "rate_limit", "config": {"db_path": db}}
        ]
    }
    data = helpers._collect_rate_limit_stats(cfg)

    assert len(data["databases"]) == 1
    assert data["databases"][0]["db_path"] == db


def test_dashboard_legacy_without_data_root(tmp_path, caplog) -> None:
    """Brief: With data_root unset the dashboard never raises for any path.

    Inputs:
      - tmp_path fixture; config pointing a RateLimit db at a missing path.

    Outputs:
      - None: asserts empty databases and no skip warning.
    """
    previous = safe_paths.get_data_root()
    safe_paths.set_data_root(None)
    try:
        _reset_rate_limit_cache()
        cfg = {
            "plugins": [
                {
                    "module": "rate_limit",
                    "config": {"db_path": str(tmp_path / "missing.db")},
                }
            ]
        }
        with caplog.at_level("WARNING", logger="foghorn.servers.webserver"):
            data = helpers._collect_rate_limit_stats(cfg)

        assert data["databases"] == []
        messages = [record.getMessage() for record in caplog.records]
        assert not any("skipping db_path" in m for m in messages)
    finally:
        safe_paths.set_data_root(previous)
        _reset_rate_limit_cache()
