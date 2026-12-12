"""Brief: Coverage gap tests for foghorn.plugins.resolve.zone_records __init__.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib
import threading
import time
import types

import pytest

zr = importlib.import_module("foghorn.plugins.resolve.zone_records")


@pytest.fixture(autouse=True)
def _clear_notify_bg_state():
    """Brief: Reset module-level NOTIFY background state around each test.

    Inputs:
      - None.

    Outputs:
      - None; clears inflight set and state dict before and after.
    """

    zr._NOTIFY_REFRESH_INFLIGHT.clear()
    zr._NOTIFY_REFRESH_STATE.clear()
    yield
    zr._NOTIFY_REFRESH_INFLIGHT.clear()
    zr._NOTIFY_REFRESH_STATE.clear()


class _FakeTimer:
    """Brief: Capture threading.Timer instances without waiting.

    Inputs:
      - delay: Requested delay seconds.
      - fn: Callback to fire later.

    Outputs:
      - Instances recorded on ``instances`` for manual firing.
    """

    instances: list[_FakeTimer] = []

    def __init__(self, delay: float, fn) -> None:
        self.delay = float(delay)
        self.fn = fn
        self.daemon = None
        self.started = False
        _FakeTimer.instances.append(self)

    def start(self) -> None:
        self.started = True

    def fire(self) -> None:
        self.fn()


def _install_fake_timer(monkeypatch) -> list[_FakeTimer]:
    _FakeTimer.instances = []
    monkeypatch.setattr(zr.threading, "Timer", _FakeTimer)
    return _FakeTimer.instances


def _make_axfr_plugin(zone: str = "example.", loads: list | None = None):
    """Brief: Build a plugin-like object carrying AXFR zone config.

    Inputs:
      - zone: Zone apex for the fake AXFR config entry.
      - loads: Optional list appended to when the fake loader runs.

    Outputs:
      - SimpleNamespace plugin with _axfr_zones and loader hooks.
    """

    def _loader() -> None:
        if loads is not None:
            loads.append(zone)

    return types.SimpleNamespace(
        _axfr_zones=[{"zone": zone}],
        _axfr_loaded_once=True,
        _load_records=_loader,
    )


def _install_runtime_plugins(monkeypatch, plugins: list) -> None:
    """Brief: Point get_runtime_snapshot at a fixed plugin list.

    Inputs:
      - monkeypatch: fixture.
      - plugins: Plugins returned by the snapshot.

    Outputs:
      - None.
    """

    from foghorn import runtime_config

    monkeypatch.setattr(
        runtime_config,
        "get_runtime_snapshot",
        lambda: types.SimpleNamespace(plugins=list(plugins)),
    )


def _install_bg_submit(monkeypatch, result=True):
    """Brief: Replace server._bg_submit with a capturing fake.

    Inputs:
      - monkeypatch: fixture.
      - result: Value returned by the fake submit call.

    Outputs:
      - None; captured (key, fn) pairs land on ``submitted``.
    """

    import foghorn.servers.server as server_mod

    submitted: list[tuple[object, object]] = []

    def _submit(key, fn):
        submitted.append((key, fn))
        return result

    monkeypatch.setattr(server_mod, "_bg_submit", _submit)
    return submitted


# ---------------------------------------------------------------------------
# _schedule_notify_axfr_refresh
# ---------------------------------------------------------------------------


def test_notify_axfr_refresh_empty_zone_returns() -> None:
    """Brief: Empty zone names short-circuit before any plugin work.

    Inputs:
      - zone_name: Empty string.

    Outputs:
      - None; asserts immediate return without touching module state.
    """

    zr._schedule_notify_axfr_refresh("", {"host": "1.2.3.4"})
    assert zr._NOTIFY_REFRESH_INFLIGHT == set()
    assert zr._NOTIFY_REFRESH_STATE == {}


def test_notify_axfr_refresh_no_plugins(monkeypatch) -> None:
    """Brief: Missing or empty runtime plugin lists stop scheduling.

    Inputs:
      - monkeypatch: snapshot with empty plugins, then a raising snapshot.

    Outputs:
      - None; asserts nothing scheduled in either case.
    """

    _install_runtime_plugins(monkeypatch, [])
    zr._schedule_notify_axfr_refresh("example.", {"host": "1.2.3.4"})
    assert zr._NOTIFY_REFRESH_STATE == {}

    from foghorn import runtime_config

    def _boom():
        raise RuntimeError("snapshot gone")

    monkeypatch.setattr(runtime_config, "get_runtime_snapshot", _boom)
    zr._schedule_notify_axfr_refresh("example.", {"host": "1.2.3.4"})
    assert zr._NOTIFY_REFRESH_STATE == {}


def test_notify_axfr_refresh_unmatched_zone_skipped(monkeypatch) -> None:
    """Brief: Plugins without the NOTIFY zone are skipped.

    Inputs:
      - monkeypatch: plugin configured for a different zone.

    Outputs:
      - None; asserts no state entries created for the queried zone.
    """

    plugin = _make_axfr_plugin(zone="other.")
    _install_runtime_plugins(monkeypatch, [plugin])
    _install_bg_submit(monkeypatch)
    zr._schedule_notify_axfr_refresh("example.", {"host": "1.2.3.4"})
    assert zr._NOTIFY_REFRESH_STATE == {}


def test_notify_axfr_refresh_immediate_path(monkeypatch) -> None:
    """Brief: First NOTIFY for a zone runs the worker inline via submit.

    Inputs:
      - monkeypatch: matching plugin, capturing submit, cooldown helper.

    Outputs:
      - None; asserts worker ran, inflight cleared, no timer scheduled.
    """

    loads: list = []
    plugin = _make_axfr_plugin(zone="example.", loads=loads)
    _install_runtime_plugins(monkeypatch, [plugin])
    submitted = _install_bg_submit(monkeypatch)
    monkeypatch.setattr(zr, "_get_zone_notify_min_refresh_seconds", lambda p, z: 60.0)
    timers = _install_fake_timer(monkeypatch)

    zr._schedule_notify_axfr_refresh("EXAMPLE.", {"host": "1.2.3.4"})

    assert len(submitted) == 1
    key, fn = submitted[0]
    assert key == f"{id(plugin)}:example"
    fn()
    assert loads == ["example."]
    assert plugin._axfr_loaded_once is False
    assert key not in zr._NOTIFY_REFRESH_INFLIGHT
    assert timers == []
    assert zr._NOTIFY_REFRESH_STATE[key]["pending"] is False


def test_notify_axfr_refresh_submit_failure_discards_inflight(monkeypatch) -> None:
    """Brief: A False submit result clears inflight and logs a warning.

    Inputs:
      - monkeypatch: submit fake returning False.

    Outputs:
      - None; asserts inflight emptied and warning captured.
    """

    plugin = _make_axfr_plugin(zone="example.")
    _install_runtime_plugins(monkeypatch, [plugin])
    _install_bg_submit(monkeypatch, result=False)
    monkeypatch.setattr(zr, "_get_zone_notify_min_refresh_seconds", lambda p, z: 0.0)

    import logging

    records: list[logging.LogRecord] = []
    handler = logging.Handler()
    handler.emit = records.append
    logger = logging.getLogger("foghorn.plugins.resolve.zone_records")
    logger.addHandler(handler)
    try:
        zr._schedule_notify_axfr_refresh("example.", {"host": "1.2.3.4"})
    finally:
        logger.removeHandler(handler)

    key = f"{id(plugin)}:example"
    assert key not in zr._NOTIFY_REFRESH_INFLIGHT
    assert any("Failed to schedule AXFR refresh" in r.getMessage() for r in records)


def test_notify_axfr_refresh_inflight_marks_pending(monkeypatch) -> None:
    """Brief: An in-flight zone defers instead of submitting again.

    Inputs:
      - monkeypatch: zone_key pre-seeded into the inflight set.

    Outputs:
      - None; asserts pending flag set and no submit occurred.
    """

    plugin = _make_axfr_plugin(zone="example.")
    _install_runtime_plugins(monkeypatch, [plugin])
    submitted = _install_bg_submit(monkeypatch)
    key = f"{id(plugin)}:example"
    zr._NOTIFY_REFRESH_INFLIGHT.add(key)

    zr._schedule_notify_axfr_refresh("example.", {"host": "1.2.3.4"})

    assert submitted == []
    assert zr._NOTIFY_REFRESH_STATE[key]["pending"] is True


def test_notify_axfr_refresh_cooldown_defers_to_timer(monkeypatch) -> None:
    """Brief: Cooldown windows schedule one coalesced timer refresh.

    Inputs:
      - monkeypatch: state pre-set with a future next_allowed_at; fake Timer.

    Outputs:
      - None; asserts a timer was scheduled and firing it runs the worker.
    """

    loads: list = []
    plugin = _make_axfr_plugin(zone="example.", loads=loads)
    _install_runtime_plugins(monkeypatch, [plugin])
    submitted = _install_bg_submit(monkeypatch)
    monkeypatch.setattr(zr, "_get_zone_notify_min_refresh_seconds", lambda p, z: 30.0)
    timers = _install_fake_timer(monkeypatch)

    key = f"{id(plugin)}:example"
    zr._NOTIFY_REFRESH_STATE[key] = {"next_allowed_at": time.time() + 30.0}

    zr._schedule_notify_axfr_refresh("example.", {"host": "1.2.3.4"})

    assert submitted == []
    assert len(timers) == 1
    assert timers[0].started is True
    assert zr._NOTIFY_REFRESH_STATE[key]["timer"] is timers[0]

    timers[0].fire()
    assert zr._NOTIFY_REFRESH_STATE[key]["timer"] is None
    assert len(submitted) == 1
    submitted[0][1]()
    assert loads == ["example."]
    assert key not in zr._NOTIFY_REFRESH_INFLIGHT


def test_notify_axfr_refresh_timer_fire_when_inflight(monkeypatch) -> None:
    """Brief: A timer firing during an in-flight refresh only marks pending.

    Inputs:
      - monkeypatch: zone_key re-added to inflight before the timer fires.

    Outputs:
      - None; asserts pending flag and no worker submission.
    """

    plugin = _make_axfr_plugin(zone="example.")
    _install_runtime_plugins(monkeypatch, [plugin])
    submitted = _install_bg_submit(monkeypatch)
    timers = _install_fake_timer(monkeypatch)

    key = f"{id(plugin)}:example"
    zr._NOTIFY_REFRESH_STATE[key] = {"next_allowed_at": time.time() + 5.0}
    zr._schedule_notify_axfr_refresh("example.", {"host": "1.2.3.4"})
    assert len(timers) == 1

    zr._NOTIFY_REFRESH_INFLIGHT.add(key)
    timers[0].fire()

    assert submitted == []
    assert zr._NOTIFY_REFRESH_STATE[key]["pending"] is True
    assert key in zr._NOTIFY_REFRESH_INFLIGHT


def test_notify_axfr_refresh_coalesced_pending_reschedules(monkeypatch) -> None:
    """Brief: Pending work found at worker exit schedules the next timer.

    Inputs:
      - monkeypatch: cooldown path, then pending flag set before firing.

    Outputs:
      - None; asserts a second timer is created for the deferred refresh.
    """

    plugin = _make_axfr_plugin(zone="example.")
    _install_runtime_plugins(monkeypatch, [plugin])
    submitted = _install_bg_submit(monkeypatch)
    monkeypatch.setattr(zr, "_get_zone_notify_min_refresh_seconds", lambda p, z: 15.0)
    timers = _install_fake_timer(monkeypatch)

    key = f"{id(plugin)}:example"
    zr._NOTIFY_REFRESH_STATE[key] = {"next_allowed_at": time.time() + 1.0}
    zr._schedule_notify_axfr_refresh("example.", {"host": "1.2.3.4"})
    assert len(timers) == 1

    timers[0].fire()
    assert len(submitted) == 1
    # Mark pending while the worker has not run yet.
    zr._NOTIFY_REFRESH_STATE[key]["pending"] = True
    submitted[0][1]()

    assert len(timers) == 2
    assert zr._NOTIFY_REFRESH_STATE[key]["pending"] is False


def test_notify_axfr_refresh_inline_pending_reschedules(monkeypatch) -> None:
    """Brief: Pending work found at inline worker exit schedules a timer.

    Inputs:
      - monkeypatch: immediate path; pending set before invoking worker.

    Outputs:
      - None; asserts the deferred timer replaces the inline run.
    """

    plugin = _make_axfr_plugin(zone="example.")
    _install_runtime_plugins(monkeypatch, [plugin])
    submitted = _install_bg_submit(monkeypatch)
    timers = _install_fake_timer(monkeypatch)

    key = f"{id(plugin)}:example"
    zr._schedule_notify_axfr_refresh("example.", {"host": "1.2.3.4"})
    assert len(submitted) == 1

    zr._NOTIFY_REFRESH_STATE[key]["pending"] = True
    submitted[0][1]()

    assert len(timers) == 1
    assert key not in zr._NOTIFY_REFRESH_INFLIGHT
    assert zr._NOTIFY_REFRESH_STATE[key]["pending"] is False


def test_notify_axfr_refresh_fallback_submit_spawns_thread(monkeypatch) -> None:
    """Brief: Without _bg_submit a daemon thread runs the refresh.

    Inputs:
      - monkeypatch: server._bg_submit removed from the server module.

    Outputs:
      - None; asserts the loader eventually ran on a background thread.
    """

    import foghorn.servers.server as server_mod

    loads: list = []
    done = threading.Event()
    plugin = _make_axfr_plugin(zone="example.", loads=loads)

    def _loader_event() -> None:
        loads.append("example.")
        done.set()

    plugin._load_records = _loader_event
    _install_runtime_plugins(monkeypatch, [plugin])
    monkeypatch.setattr(server_mod, "_bg_submit", None)
    monkeypatch.setattr(zr, "_get_zone_notify_min_refresh_seconds", lambda p, z: 0.0)
    _install_fake_timer(monkeypatch)

    zr._schedule_notify_axfr_refresh("example.", {"host": "1.2.3.4"})

    assert done.wait(timeout=5) is True
    key = f"{id(plugin)}:example"
    deadline = time.time() + 5
    while key in zr._NOTIFY_REFRESH_INFLIGHT and time.time() < deadline:
        time.sleep(0.01)
    assert key not in zr._NOTIFY_REFRESH_INFLIGHT


# ---------------------------------------------------------------------------
# get_http_snapshot
# ---------------------------------------------------------------------------


def _make_snapshot_plugin(tmp_path, *, with_lock: bool = False):
    """Brief: Build a ZoneRecords instance primed for snapshot assertions.

    Inputs:
      - tmp_path: Fixture directory for the zone file and journal state.
      - with_lock: When True, attach an RLock to exercise the locked branch.

    Outputs:
      - ZoneRecords plugin with records, SOA and inline record fixtures.
    """

    zone_file = tmp_path / "zone.txt"
    zone_file.write_text(
        "\n".join(
            [
                "# just a comment",
                "badline",
                "|A|300|10.0.0.9",
                "host.example.|A|300|10.0.0.1",
                "host.example.|1|300|10.0.0.2",
                "host.example.|BOGUS|300|10.0.0.3",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    plugin = zr.ZoneRecords()
    plugin.file_paths = [str(tmp_path / "missing.zone"), str(zone_file)]
    plugin._inline_records = ["inl.example.|AAAA|300|::1"]
    plugin.records = {
        ("host.example", 1): (300, ["10.0.0.1"], []),
        ("other.org", 28): (60, ["::1"], []),
    }
    plugin._name_index = {"host.example": 1, "other.org": 1}
    plugin._zone_soa = {
        "example": (
            300,
            ["ns1.example.", "admin.example.", "1", "7200", "60", "900", "60"],
        )
    }
    plugin._zone_suffix_index = None
    if with_lock:
        plugin._records_lock = threading.RLock()
    else:
        plugin._records_lock = None
    return plugin


def test_get_http_snapshot_unlocked_with_sources(tmp_path) -> None:
    """Brief: Snapshot without a lock still reports zones, rows and sources.

    Inputs:
      - tmp_path: Zone file with pipe records plus an unreadable path.

    Outputs:
      - None; asserts summary counts, source attribution and qtype names.
    """

    plugin = _make_snapshot_plugin(tmp_path)
    result = plugin.get_http_snapshot()

    assert result["summary"]["zones"] == 1
    assert result["summary"]["rrsets"] == 2
    assert result["summary"]["records"] == 2
    assert result["summary"]["owners"] == 2
    assert "dns_update" not in result["summary"]

    zones = result["zones"]
    assert zones == [
        {
            "zone": "example",
            "soa_ttl": 300,
            "soa_values": [
                "ns1.example.",
                "admin.example.",
                "1",
                "7200",
                "60",
                "900",
                "60",
            ],
        }
    ]

    rows = result["records"]
    by_owner = {row["owner"]: row for row in rows}
    assert set(by_owner) == {"host.example", "other.org"}
    host_rows = [row for row in rows if row["owner"] == "host.example"]
    assert all(row["zone"] == "example" for row in host_rows)
    a_rows = [row for row in host_rows if row["qtype"] == "A"]
    assert len(a_rows) == 1
    assert a_rows[0]["sources"] == [str(tmp_path / "zone.txt")], a_rows[0]["sources"]
    out_row = by_owner["other.org"]
    assert out_row["zone"] is None
    assert out_row["sources"] == []


def test_get_http_snapshot_locked_and_dns_update(tmp_path, monkeypatch) -> None:
    """Brief: Locked snapshot includes DNS UPDATE persistence state.

    Inputs:
      - tmp_path: Fixture dir; journal state dir under it.
      - monkeypatch: load_manifest fake returning a manifest object.

    Outputs:
      - None; asserts dns_update summary with per-zone journal metadata.
    """

    from foghorn.plugins.resolve.zone_records import journal

    plugin = _make_snapshot_plugin(tmp_path, with_lock=True)
    plugin._dns_update_config = {
        "persistence": {"enabled": True},
        "zones": [
            {"zone": "example."},
            "not-a-dict",
            {"no-zone-key": 1},
            {"zone": "other."},
        ],
    }
    plugin._dns_update_journal_state_dir = str(tmp_path)
    plugin._dynamic_last_seq_by_zone = {"example": 7}
    plugin._dns_update_replay_duration_seconds = 1.5
    plugin._dns_update_replay_entries = 4
    plugin._dns_update_compact_count = 2
    plugin._dns_update_rate_limit_hits = 1
    plugin._dns_update_notify_sent = 3
    plugin._dns_update_notify_failed = 0

    seen: list[dict] = []

    def _fake_load_manifest(**kwargs):
        seen.append(kwargs)
        return types.SimpleNamespace(journal_bytes=42, snapshot_seq=3)

    monkeypatch.setattr(journal, "load_manifest", _fake_load_manifest)

    result = plugin.get_http_snapshot()
    dns_update = result["summary"]["dns_update"]
    assert dns_update["replay_duration_seconds"] == 1.5
    assert dns_update["replay_entries"] == 4
    assert dns_update["compactions"] == 2
    assert dns_update["zones"]["example"]["last_seq"] == 7
    assert dns_update["zones"]["example"]["journal_bytes"] == 42
    assert dns_update["zones"]["example"]["snapshot_seq"] == 3
    assert dns_update["zones"]["other"]["last_seq"] == 0
    assert dns_update["zones"]["other"]["journal_bytes"] == 42
    assert {call["zone_apex"] for call in seen} == {"example", "other"}


def test_get_http_snapshot_manifest_failure(tmp_path, monkeypatch) -> None:
    """Brief: A raising load_manifest leaves zone state without journal fields.

    Inputs:
      - tmp_path: Fixture dir with persistence enabled.
      - monkeypatch: load_manifest fake that raises.

    Outputs:
      - None; asserts last_seq present and journal keys absent.
    """

    from foghorn.plugins.resolve.zone_records import journal

    plugin = _make_snapshot_plugin(tmp_path)
    plugin._dns_update_config = {
        "persistence": {"enabled": True},
        "zones": [{"zone": "example."}],
    }
    plugin._dns_update_journal_state_dir = str(tmp_path)

    def _boom(**kwargs):
        raise RuntimeError("manifest gone")

    monkeypatch.setattr(journal, "load_manifest", _boom)

    result = plugin.get_http_snapshot()
    zone_state = result["summary"]["dns_update"]["zones"]["example"]
    assert zone_state["last_seq"] == 0
    assert "journal_bytes" not in zone_state


# ---------------------------------------------------------------------------
# Admin helpers
# ---------------------------------------------------------------------------


def test_admin_parse_qtype_variants(monkeypatch) -> None:
    """Brief: _admin_parse_qtype handles ints, names, digits and errors.

    Inputs:
      - monkeypatch: Fake QTYPE with a non-int attribute.

    Outputs:
      - None; asserts parsed codes and ValueErrors for bad input.
    """

    assert zr.ZoneRecords._admin_parse_qtype(5) == 5
    assert zr.ZoneRecords._admin_parse_qtype("A") == 1
    assert zr.ZoneRecords._admin_parse_qtype("28") == 28

    with pytest.raises(ValueError, match="qtype is required"):
        zr.ZoneRecords._admin_parse_qtype("")

    with pytest.raises(ValueError, match="invalid qtype"):
        zr.ZoneRecords._admin_parse_qtype("NOT-A-TYPE")

    class _FakeQType:
        TEXT = "not-an-int"

    monkeypatch.setattr(zr, "QTYPE", _FakeQType)
    with pytest.raises(ValueError, match="invalid qtype"):
        zr.ZoneRecords._admin_parse_qtype("TEXT")


def test_admin_find_update_zone_cfg_branches() -> None:
    """Brief: _admin_find_update_zone_cfg filters malformed entries and matches.

    Inputs:
      - None; builds instances with varied _dns_update_config values.

    Outputs:
      - None; asserts None for bad configs and dict match for valid owners.
    """

    plugin = zr.ZoneRecords()

    plugin._dns_update_config = "not-a-dict"
    assert plugin._admin_find_update_zone_cfg("host.example") is None

    plugin._dns_update_config = {"zones": "not-a-list"}
    assert plugin._admin_find_update_zone_cfg("host.example") is None

    plugin._dns_update_config = {
        "zones": [
            "not-a-dict",
            {"no-zone": 1},
            {"zone": "example."},
        ]
    }
    assert plugin._admin_find_update_zone_cfg("host.example") == {"zone": "example."}
    assert plugin._admin_find_update_zone_cfg("other.org") is None


def test_admin_validate_record_mutation_policies(monkeypatch) -> None:
    """Brief: admin_validate_record_mutation enforces owner/value policies.

    Inputs:
      - monkeypatch: update_processor authorization helpers.

    Outputs:
      - None; asserts validation errors and allowed/blocked outcomes.
    """

    from foghorn.plugins.resolve.zone_records import update_processor

    plugin = zr.ZoneRecords()

    with pytest.raises(ValueError, match="owner is required"):
        plugin.admin_validate_record_mutation(owner="", qtype="A", value="1.2.3.4")

    with pytest.raises(ValueError, match="ttl must be >= 0"):
        plugin.admin_validate_record_mutation(
            owner="host.example", qtype="A", value="1.2.3.4", ttl=-1
        )

    plugin._dns_update_config = None
    result = plugin.admin_validate_record_mutation(
        owner="HOST.example.", qtype="A", value="1.2.3.4"
    )
    assert result["allowed"] is True
    assert result["owner"] == "host.example"
    assert result["qtype"] == 1

    plugin._dns_update_config = {"zones": [{"zone": "example."}]}
    monkeypatch.setattr(
        update_processor, "verify_name_authorization", lambda *a, **k: False
    )
    result = plugin.admin_validate_record_mutation(
        owner="host.example", qtype="A", value="1.2.3.4"
    )
    assert result["allowed"] is False
    assert "owner blocked" in result["reason"]

    monkeypatch.setattr(
        update_processor, "verify_name_authorization", lambda *a, **k: True
    )
    monkeypatch.setattr(
        update_processor, "verify_value_authorization", lambda *a, **k: False
    )
    result = plugin.admin_validate_record_mutation(
        owner="host.example", qtype="A", value="1.2.3.4"
    )
    assert result["allowed"] is False
    assert "value blocked" in result["reason"]

    monkeypatch.setattr(
        update_processor, "verify_value_authorization", lambda *a, **k: True
    )
    result = plugin.admin_validate_record_mutation(
        owner="host.example", qtype="A", value="1.2.3.4"
    )
    assert result["allowed"] is True


def test_admin_optional_journal_writer_branches(tmp_path, monkeypatch) -> None:
    """Brief: _admin_optional_journal_writer resolves state dirs or bails.

    Inputs:
      - tmp_path: Fixture dir; monkeypatched JournalWriter and state dir.

    Outputs:
      - None; asserts writer creation, fallbacks and error swallowing.
    """

    from foghorn.plugins.resolve.zone_records import journal

    plugin = zr.ZoneRecords()

    assert plugin._admin_optional_journal_writer("") is None

    plugin._dns_update_config = None
    assert plugin._admin_optional_journal_writer("example.") is None

    plugin._dns_update_config = {"persistence": {"enabled": False}}
    assert plugin._admin_optional_journal_writer("example.") is None

    plugin._dns_update_config = {"persistence": {"enabled": True}}
    plugin._dns_update_journal_state_dir = None
    # get_runtime_state_dir is absent from runtime_config, so the import
    # raises and the writer bails out with None.
    assert plugin._admin_optional_journal_writer("example.") is None

    class _FakeWriter:
        def __init__(self, zone_apex, base_dir):
            self.zone_apex = zone_apex
            self.base_dir = base_dir

    monkeypatch.setattr(journal, "JournalWriter", _FakeWriter)

    plugin._dns_update_config = {
        "persistence": {"enabled": True, "state_dir": str(tmp_path)}
    }
    writer = plugin._admin_optional_journal_writer("example.")
    assert writer.base_dir == str(tmp_path)

    def _boom_writer(**kwargs):
        raise RuntimeError("no journal")

    monkeypatch.setattr(journal, "JournalWriter", _boom_writer)
    assert plugin._admin_optional_journal_writer("example.") is None
