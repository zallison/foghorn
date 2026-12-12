"""Brief: Coverage gap tests for zone_records axfr_dnssec helper functions.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib
import time


def _mod():
    return importlib.import_module("foghorn.plugins.resolve.zone_records.axfr_dnssec")


def test_should_reload_axfr_zone_force_and_zero_minimum() -> None:
    """Brief: should_reload_axfr_zone honors force_reload and zero minimums.

    Inputs:
      - None.

    Outputs:
      - None; asserts True for forced reloads and zero minimum reload times.
    """

    mod = _mod()
    assert mod.should_reload_axfr_zone(
        "example.com.", {"minimum_reload_time": 3600}, {}, force_reload=True
    )
    assert mod.should_reload_axfr_zone("example.com.", {"minimum_reload_time": 0}, {})


def test_should_reload_axfr_zone_metadata_timing() -> None:
    """Brief: should_reload_axfr_zone compares last loaded/notified times.

    Inputs:
      - None.

    Outputs:
      - None; asserts reload when elapsed time passes the minimum, and no
        reload when it has not.
    """

    mod = _mod()
    now = time.time()
    zone_cfg = {"minimum_reload_time": 3600}

    metadata = {"example.com.": {"last_loaded": now - 7200}}
    assert mod.should_reload_axfr_zone("example.com.", zone_cfg, metadata)

    metadata = {"example.com.": {"last_notify": now - 7200}}
    assert mod.should_reload_axfr_zone("example.com.", zone_cfg, metadata)

    metadata = {"example.com.": {"last_loaded": now, "last_notify": now}}
    assert not mod.should_reload_axfr_zone("example.com.", zone_cfg, metadata)

    # Missing metadata defaults to epoch zero -> always eligible.
    assert mod.should_reload_axfr_zone("example.com.", zone_cfg, {})


def test_compute_axfr_failure_backoff_seconds_shapes() -> None:
    """Brief: _compute_axfr_failure_backoff_seconds handles disabled and clamped cases.

    Inputs:
      - None.

    Outputs:
      - None; asserts zero for non-positive inputs and exponential clamping.
    """

    mod = _mod()
    assert mod._compute_axfr_failure_backoff_seconds(0, 5.0, 100.0) == 0.0
    assert mod._compute_axfr_failure_backoff_seconds(-2, 5.0, 100.0) == 0.0
    assert mod._compute_axfr_failure_backoff_seconds(2, 0.0, 100.0) == 0.0
    assert mod._compute_axfr_failure_backoff_seconds(3, 2.0, 100.0) == 8.0
    assert mod._compute_axfr_failure_backoff_seconds(10, 2.0, 5.0) == 5.0


def test_should_attempt_axfr_zone_force_and_retry_cap(monkeypatch) -> None:
    """Brief: should_attempt_axfr_zone honors force_reload and max retries.

    Inputs:
      - monkeypatch: silences the retry-cap warning log.

    Outputs:
      - None; asserts forced attempts and capped-failure skips.
    """

    mod = _mod()
    assert mod.should_attempt_axfr_zone(
        "example.com.", {"minimum_reload_time": 3600}, {}, force_reload=True
    )

    # Reload timing blocks the attempt.
    now = time.time()
    metadata = {"example.com.": {"last_loaded": now}}
    assert not mod.should_attempt_axfr_zone(
        "example.com.", {"minimum_reload_time": 3600}, metadata
    )

    # Retry cap reached.
    metadata = {
        "example.com.": {
            "failure_count": 3,
            "last_loaded": 0,
        }
    }
    assert not mod.should_attempt_axfr_zone(
        "example.com.",
        {"minimum_reload_time": 0, "max_retries_per_zone": 2},
        metadata,
    )

    # Unparsable retry cap falls back to 0 (no cap).
    metadata = {"example.com.": {"failure_count": 9, "last_loaded": 0}}
    assert mod.should_attempt_axfr_zone(
        "example.com.",
        {"minimum_reload_time": 0, "max_retries_per_zone": "abc"},
        metadata,
    )


def test_should_attempt_axfr_zone_backoff_windows(monkeypatch) -> None:
    """Brief: should_attempt_axfr_zone applies failure backoff windows.

    Inputs:
      - monkeypatch: unused placeholder for log capture.

    Outputs:
      - None; asserts unparsable backoff settings, first-failure pass, and
        backoff-remaining skip.
    """

    mod = _mod()
    now = time.time()

    # Unparsable backoff values fall back to 0 -> attempt allowed.
    assert mod.should_attempt_axfr_zone(
        "example.com.",
        {
            "minimum_reload_time": 0,
            "failure_backoff_initial_seconds": "abc",
            "failure_backoff_max_seconds": None,
        },
        {"example.com.": {"failure_count": 2, "last_loaded": 0}},
    )

    # Backoff configured but no prior failure -> attempt allowed.
    assert mod.should_attempt_axfr_zone(
        "example.com.",
        {
            "minimum_reload_time": 0,
            "failure_backoff_initial_seconds": 1.0,
        },
        {"example.com.": {"failure_count": 2, "last_loaded": 0}},
    )

    # Backoff window still open -> skip.
    assert not mod.should_attempt_axfr_zone(
        "example.com.",
        {
            "minimum_reload_time": 0,
            "failure_backoff_initial_seconds": 3600.0,
        },
        {
            "example.com.": {
                "failure_count": 1,
                "last_loaded": 0,
                "last_failure": now,
            }
        },
    )

    # Backoff window elapsed -> attempt allowed.
    assert mod.should_attempt_axfr_zone(
        "example.com.",
        {
            "minimum_reload_time": 0,
            "failure_backoff_initial_seconds": 1.0,
        },
        {
            "example.com.": {
                "failure_count": 1,
                "last_loaded": 0,
                "last_failure": now - 3600,
            }
        },
    )


def test_classify_upstream_host_literal_addresses() -> None:
    """Brief: _classify_upstream_host classifies literal public/non-public IPs.

    Inputs:
      - None.

    Outputs:
      - None; asserts the literal-address branch for both classes.
    """

    mod = _mod()
    assert mod._classify_upstream_host("8.8.8.8") == (True, False, ["8.8.8.8"])
    assert mod._classify_upstream_host("127.0.0.1") == (False, True, ["127.0.0.1"])


def test_classify_upstream_host_resolution_failure() -> None:
    """Brief: _classify_upstream_host returns empty triples when lookup fails.

    Inputs:
      - None.

    Outputs:
      - None; asserts (False, False, []) for unresolvable hosts.
    """

    mod = _mod()
    assert mod._classify_upstream_host("invalid..host..") == (False, False, [])


def test_classify_upstream_host_resolved_loop(monkeypatch) -> None:
    """Brief: _classify_upstream_host walks resolved addresses, skipping junk.

    Inputs:
      - monkeypatch: returns a mixed fake getaddrinfo result table.

    Outputs:
      - None; asserts empty sockaddrs and non-IP entries are skipped while
        public and private addresses are both detected.
    """

    mod = _mod()
    infos = [
        (2, 1, 6, "", ()),  # empty sockaddr -> skipped
        (2, 1, 6, "", ("garbage", 0)),  # non-IP -> skipped
        (2, 1, 6, "", ("8.8.8.8", 0)),  # public
        (2, 1, 6, "", ("10.0.0.1", 0)),  # non-public
    ]
    monkeypatch.setattr(mod.socket, "getaddrinfo", lambda host, port: infos)

    assert mod._classify_upstream_host("ns.example.com") == (
        True,
        True,
        ["8.8.8.8", "10.0.0.1"],
    )
