"""Brief: Coverage gap tests for foghorn.plugins.resolve.zone_records.notify.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib
import threading

notify = importlib.import_module("foghorn.plugins.resolve.zone_records.notify")


class _DummyPlugin:
    """Brief: Minimal plugin-like object for notify helper tests.

    Inputs:
      - None.

    Outputs:
      - Object with notify-related attributes.
    """

    def __init__(self) -> None:
        self._axfr_notify_lock = threading.RLock()
        self._axfr_notify_static_targets: list[dict] = []
        self._axfr_notify_allow_private_targets = False
        self._axfr_notify_min_interval_seconds = 1.0
        self._axfr_notify_rate_limit_per_target_per_minute = 60
        self._axfr_notify_send_history: dict[str, list[float]] = {}
        self._axfr_notify_last_sent: dict[str, float] = {}
        self._axfr_notify_target_allowlist = None
        self._axfr_notify_target_allowlist_hosts: set[str] = set()
        self._axfr_notify_target_allowlist_networks: list[object] = []


def test_target_key_bad_port_and_transport(monkeypatch) -> None:
    """Brief: _target_key falls back for unparsable port and unknown transport.

    Inputs:
      - None.

    Outputs:
      - None; asserts port 53 and tcp defaults for malformed target fields.
    """

    key = notify._target_key(
        {"host": "NS1.Example.", "port": "abc", "transport": "udp"}
    )
    assert key == "ns1.example.:53/tcp"


def test_local_listener_endpoints_snapshot_failure(monkeypatch) -> None:
    """Brief: _get_local_dns_listener_endpoints survives snapshot import failure.

    Inputs:
      - monkeypatch: makes get_runtime_snapshot raise.

    Outputs:
      - None; asserts an empty endpoint set is returned.
    """

    import foghorn.runtime_config as runtime_config_mod

    def _boom():
        raise RuntimeError("no snapshot")

    monkeypatch.setattr(runtime_config_mod, "get_runtime_snapshot", _boom)
    assert notify._get_local_dns_listener_endpoints() == set()


def test_local_listener_endpoints_parses_listen_config(monkeypatch) -> None:
    """Brief: _get_local_dns_listener_endpoints reads enabled listeners.

    Inputs:
      - monkeypatch: injects a fake runtime snapshot with listen config.

    Outputs:
      - None; asserts wildcard and specific bind IPs and bad-port fallback.
    """

    from types import SimpleNamespace

    import foghorn.runtime_config as runtime_config_mod

    cfg = {
        "server": {
            "listen": {
                "udp": {"enabled": True, "port": 53},
                "tcp": {"enabled": True, "port": "bad"},
                "dot": {"enabled": True, "port": 853, "bind_ip": "192.0.2.7"},
                "https": {"enabled": True, "port": 443},  # ignored proto
            }
        }
    }
    monkeypatch.setattr(
        runtime_config_mod,
        "get_runtime_snapshot",
        lambda: SimpleNamespace(cfg=cfg),
    )

    endpoints = notify._get_local_dns_listener_endpoints()
    assert ("0.0.0.0", 53) in endpoints
    assert ("::", 53) in endpoints
    assert ("0.0.0.0", 53) in endpoints  # tcp bad port -> 53
    assert ("192.0.2.7", 853) in endpoints
    assert all(port != 443 for (_ip, port) in endpoints)


def test_local_listener_endpoints_non_dict_listen(monkeypatch) -> None:
    """Brief: _get_local_dns_listener_endpoints returns empty for junk config.

    Inputs:
      - monkeypatch: injects a snapshot whose listen value is not a mapping.

    Outputs:
      - None; asserts an empty set.
    """

    from types import SimpleNamespace

    import foghorn.runtime_config as runtime_config_mod

    monkeypatch.setattr(
        runtime_config_mod,
        "get_runtime_snapshot",
        lambda: SimpleNamespace(cfg={"server": {"listen": "nope"}}),
    )
    assert notify._get_local_dns_listener_endpoints() == set()


def test_resolve_target_ips_blank_and_cache_hit() -> None:
    """Brief: _resolve_target_ips handles blank input and cached resolutions.

    Inputs:
      - None.

    Outputs:
      - None; asserts empty set for blank host and cached set reuse.
    """

    assert notify._resolve_target_ips("") == set()

    key = "gap-cache-hit.example."
    import time

    with notify._RESOLVE_CACHE_LOCK:
        notify._RESOLVE_CACHE[key] = (time.monotonic() + 300.0, {"203.0.113.9"})
    try:
        assert notify._resolve_target_ips(key) == {"203.0.113.9"}
    finally:
        with notify._RESOLVE_CACHE_LOCK:
            notify._RESOLVE_CACHE.pop(key, None)


def test_resolve_target_ips_dns_failure_and_loop(monkeypatch) -> None:
    """Brief: _resolve_target_ips returns empty on lookup failure and skips junk.

    Inputs:
      - monkeypatch: stubs socket.getaddrinfo success and failure tables.

    Outputs:
      - None; asserts empty set on failure and parsed IPs otherwise.
    """

    def _fail(host, port, family, socktype):
        raise OSError("lookup down")

    monkeypatch.setattr(notify.socket, "getaddrinfo", _fail)
    key = "gap-fail.example."
    with notify._RESOLVE_CACHE_LOCK:
        notify._RESOLVE_CACHE.pop(key, None)
    assert notify._resolve_target_ips(key) == set()

    infos = [
        (2, 1, 6, "", ("junk", 0)),  # info[4][0] not an IP -> parse_ip None
        (2, 1, 6, "", (None, 0)),  # info[4][0] None -> exception -> continue
    ]
    monkeypatch.setattr(notify.socket, "getaddrinfo", lambda *a, **k: infos)
    result = notify._resolve_target_ips("gap-loop.example.")
    assert result == set()
    with notify._RESOLVE_CACHE_LOCK:
        notify._RESOLVE_CACHE.pop("gap-loop.example.", None)


def test_get_local_interface_ips_failure(monkeypatch) -> None:
    """Brief: _get_local_interface_ips returns empty when lookup fails.

    Inputs:
      - monkeypatch: makes getaddrinfo raise.

    Outputs:
      - None; asserts an empty set.
    """

    def _fail(*args, **kwargs):
        raise OSError("no hostname")

    monkeypatch.setattr(notify.socket, "getaddrinfo", _fail)
    assert notify._get_local_interface_ips() == set()


def test_get_local_interface_ips_skips_malformed(monkeypatch) -> None:
    """Brief: _get_local_interface_ips skips entries that fail parsing.

    Inputs:
      - monkeypatch: returns malformed sockaddr entries.

    Outputs:
      - None; asserts an empty set after the exception-continue branch.
    """

    infos = [(2, 1, 6, "", (None, 0)), (2, 1, 6, "", ("junk", 0))]
    monkeypatch.setattr(notify.socket, "getaddrinfo", lambda *a, **k: infos)
    assert notify._get_local_interface_ips() == set()


def test_is_local_notify_target_bad_port_and_blank_host(monkeypatch) -> None:
    """Brief: _is_local_notify_target handles bad ports and blank hosts.

    Inputs:
      - monkeypatch: stubs listener endpoint lookup.

    Outputs:
      - None; asserts False for blank host despite bad port config.
    """

    monkeypatch.setattr(
        notify, "_get_local_dns_listener_endpoints", lambda: {("0.0.0.0", 53)}
    )
    assert notify._is_local_notify_target({"host": "", "port": "abc"}) is False


def test_is_local_notify_target_wildcard_endpoint_match(monkeypatch) -> None:
    """Brief: _is_local_notify_target matches any-port wildcard listeners.

    Inputs:
      - monkeypatch: stubs endpoint, interface and resolution helpers.

    Outputs:
      - None; asserts True when a wildcard listener port matches.
    """

    monkeypatch.setattr(
        notify, "_get_local_dns_listener_endpoints", lambda: {("0.0.0.0", 53)}
    )
    monkeypatch.setattr(notify, "_get_local_interface_ips", lambda: set())
    monkeypatch.setattr(notify, "_resolve_target_ips", lambda host: {"203.0.113.5"})
    assert notify._is_local_notify_target({"host": "ns1.example.", "port": 53}) is True


def test_target_has_disallowed_ip_edge_shapes(monkeypatch) -> None:
    """Brief: _target_has_disallowed_ip covers blank, unresolved and junk IPs.

    Inputs:
      - monkeypatch: stubs resolution with empty and unparseable results.

    Outputs:
      - None; asserts True for each blocked shape.
    """

    assert notify._target_has_disallowed_ip({"host": ""}) is True

    monkeypatch.setattr(notify, "_resolve_target_ips", lambda host: set())
    assert notify._target_has_disallowed_ip({"host": "ns1.example."}) is True

    monkeypatch.setattr(notify, "_resolve_target_ips", lambda host: {"not-an-ip"})
    assert notify._target_has_disallowed_ip({"host": "ns1.example."}) is True

    monkeypatch.setattr(notify, "_resolve_target_ips", lambda host: {"127.0.0.1"})
    assert notify._target_has_disallowed_ip({"host": "ns1.example."}) is True


def test_target_is_allowlisted_malformed_state(monkeypatch) -> None:
    """Brief: _target_is_allowlisted coerces junk state and handles edges.

    Inputs:
      - monkeypatch: stubs resolution helpers.

    Outputs:
      - None; asserts False for blank host, empty resolution and junk IPs.
    """

    plugin = _DummyPlugin()
    plugin._axfr_notify_target_allowlist = ["203.0.113.0/24"]
    plugin._axfr_notify_target_allowlist_hosts = "not-a-set"
    plugin._axfr_notify_target_allowlist_networks = "not-a-list"

    assert notify._target_is_allowlisted(plugin, {"host": ""}) is False

    monkeypatch.setattr(notify, "_resolve_target_ips", lambda host: set())
    assert notify._target_is_allowlisted(plugin, {"host": "ns1.example."}) is False

    monkeypatch.setattr(notify, "_resolve_target_ips", lambda host: {"junk"})
    assert notify._target_is_allowlisted(plugin, {"host": "ns1.example."}) is False


def test_should_send_notify_resets_non_dict_state() -> None:
    """Brief: _should_send_notify recreates history/last_sent when not dicts.

    Inputs:
      - None.

    Outputs:
      - None; asserts True on first send and dict state is restored.
    """

    plugin = _DummyPlugin()
    plugin._axfr_notify_lock = None  # forces the lock-creation branch
    plugin._axfr_notify_send_history = "not-a-dict"
    plugin._axfr_notify_last_sent = "not-a-dict"

    assert notify._should_send_notify(plugin, {"host": "192.0.2.1", "port": 53}) is True
    assert isinstance(plugin._axfr_notify_send_history, dict)
    assert isinstance(plugin._axfr_notify_last_sent, dict)


def test_send_notify_to_target_dot_transport_and_success_note(monkeypatch) -> None:
    """Brief: send_notify_to_target supports dot transport and logs recovery.

    Inputs:
      - monkeypatch: stubs dot_query and condition logging.

    Outputs:
      - None; asserts dot_query called and note_condition_ok invoked.
    """

    dot_calls: list[tuple] = []

    def fake_dot(*args, **kwargs):
        dot_calls.append((args, kwargs))

    monkeypatch.setattr(notify, "dot_query", fake_dot)

    notes: list[tuple] = []
    monkeypatch.setattr(
        notify.condition_log,
        "note_condition_ok",
        lambda plugin, key, fmt, *args: notes.append((key, fmt, args)),
    )

    plugin = _DummyPlugin()
    notify.send_notify_to_target(
        "example.com",
        {"host": "ns1.example.", "port": 853, "transport": "dot", "verify": True},
        plugin=plugin,
    )

    assert len(dot_calls) == 1
    assert notes and notes[0][0].startswith("notify-send:")


def test_send_notify_for_zones_skips_blank_apex(monkeypatch) -> None:
    """Brief: send_notify_for_zones continues on blank normalized apexes.

    Inputs:
      - monkeypatch: records any attempted sends.

    Outputs:
      - None; asserts no send for a blank apex even with targets configured.
    """

    plugin = _DummyPlugin()
    plugin._axfr_notify_static_targets = [{"host": "192.0.2.1", "port": 53}]

    calls: list[tuple] = []
    monkeypatch.setattr(
        notify,
        "send_notify_to_target",
        lambda *a, **k: calls.append(a),
    )

    notify.send_notify_for_zones(plugin, ["", "   "])
    assert calls == []


def test_schedule_delayed_notify_immediate_path(monkeypatch) -> None:
    """Brief: schedule_delayed_notify sends inline for non-positive delays.

    Inputs:
      - monkeypatch: stubs send_notify_to_target.

    Outputs:
      - None; asserts the immediate send and no timer creation.
    """

    sends: list[tuple] = []
    monkeypatch.setattr(
        notify,
        "send_notify_to_target",
        lambda z, t, **k: sends.append((z, t)),
    )

    timers: list = []

    class NoTimer:
        def __init__(self, *a, **k):
            timers.append(self)

        def start(self):
            pass

    monkeypatch.setattr(notify.threading, "Timer", NoTimer)

    notify.schedule_delayed_notify("example.com", {"host": "192.0.2.1"}, 0.0)
    notify.schedule_delayed_notify("example.com", {"host": "192.0.2.1"}, -1.0)

    assert len(sends) == 2
    assert timers == []


def test_schedule_delayed_notify_cancel_failure_swallowed(monkeypatch) -> None:
    """Brief: schedule_delayed_notify tolerates cancel() failures on re-schedule.

    Inputs:
      - monkeypatch: installs a timer whose cancel() raises.

    Outputs:
      - None; asserts the second timer still starts.
    """

    created: list = []

    class BadCancelTimer:
        def __init__(self, delay, cb):
            self.delay = delay
            self.cb = cb
            self.daemon = False
            self.started = False
            created.append(self)

        def start(self):
            self.started = True

        def cancel(self):
            raise RuntimeError("cancel boom")

    monkeypatch.setattr(notify.threading, "Timer", BadCancelTimer)

    target = {"host": "192.0.2.1", "port": 53}
    notify.schedule_delayed_notify("example.com", target, 0.5)
    notify.schedule_delayed_notify("example.com", target, 0.5)

    assert len(created) == 2
    assert created[1].started is True
    with notify._PENDING_NOTIFY_TIMERS_LOCK:
        notify._PENDING_NOTIFY_TIMERS.pop(
            ("example.com", notify._target_key(target)), None
        )
