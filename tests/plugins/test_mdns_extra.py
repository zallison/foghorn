"""Brief: Coverage gap tests for foghorn.plugins.resolve.mdns.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import time

from foghorn.plugins.resolve.mdns import (
    MdnsBridge,
    _ServiceState,
    _SrvValue,
)


def _make_plugin() -> MdnsBridge:
    plugin = MdnsBridge(network_enabled=False, ttl=120, domain=".mdns")
    plugin.setup()
    return plugin


# ---------------------------------------------------------------------------
# _update_service_state
# ---------------------------------------------------------------------------


def test_update_service_state_blank_instance_returns() -> None:
    """Brief: _update_service_state ignores blank instance names.

    Inputs:
      - None.

    Outputs:
      - None; asserts no state is recorded for a blank name.
    """

    plugin = _make_plugin()
    plugin._update_service_state("", "up", "host.mdns.")
    plugin._update_service_state("...", "up", "host.mdns.")
    assert plugin._service_state == {}


def test_update_service_state_datetime_failure(monkeypatch) -> None:
    """Brief: _update_service_state tolerates timestamp generation failure.

    Inputs:
      - monkeypatch: makes datetime.now raise inside the module.

    Outputs:
      - None; asserts state is recorded with an empty timestamp.
    """

    import foghorn.plugins.resolve.mdns as mdns_mod

    class _BoomDateTime:
        @staticmethod
        def now(tz):
            raise RuntimeError("clock exploded")

    monkeypatch.setattr(mdns_mod, "datetime", _BoomDateTime)

    plugin = _make_plugin()
    plugin._update_service_state("svc._http._tcp.mdns", "up", "host.mdns.")

    state = plugin._service_state["svc._http._tcp.mdns"]
    assert state.last_seen == ""
    assert state.up_since == ""


def test_update_service_state_down_preserves_up_since() -> None:
    """Brief: _update_service_state keeps up_since when a service goes down.

    Inputs:
      - None.

    Outputs:
      - None; asserts the down branch preserves the prior up_since and host.
    """

    plugin = _make_plugin()
    owner = "svc._http._tcp.mdns"
    plugin._update_service_state(owner, "up", "host.mdns.")
    first = plugin._service_state[owner]

    plugin._update_service_state(owner, "down", None)
    second = plugin._service_state[owner]

    assert second.status == "down"
    assert second.up_since == first.up_since
    assert second.host == "host.mdns"  # preserved when host is None


# ---------------------------------------------------------------------------
# _register_canonical_instance / _touch_owner
# ---------------------------------------------------------------------------


def test_register_canonical_instance_blank_inputs() -> None:
    """Brief: _register_canonical_instance ignores blank arguments.

    Inputs:
      - None.

    Outputs:
      - None; asserts nothing is recorded for blank canonical/raw names.
    """

    plugin = _make_plugin()
    plugin._register_canonical_instance("", "raw.mdns")
    plugin._register_canonical_instance("canon.mdns", "")
    assert plugin._canonical_instance_raw == {}


def test_register_canonical_instance_collision_and_repeat() -> None:
    """Brief: _register_canonical_instance logs collisions and re-registers.

    Inputs:
      - None.

    Outputs:
      - None; asserts first registration stores, a differing repeat warns
        without overwriting, and an identical repeat re-stores.
    """

    plugin = _make_plugin()
    plugin._register_canonical_instance("canon.mdns", "first.mdns")
    assert plugin._canonical_instance_raw["canon.mdns"] == "first.mdns"

    # Differing raw name for the same canonical owner -> collision warning
    # path; the stored value must not change.
    plugin._register_canonical_instance("canon.mdns", "second.mdns")
    assert plugin._canonical_instance_raw["canon.mdns"] == "first.mdns"

    # Same raw name as stored -> else branch re-stores.
    plugin._register_canonical_instance("canon.mdns", "first.mdns")
    assert plugin._canonical_instance_raw["canon.mdns"] == "first.mdns"
    assert "canon.mdns" in plugin._last_seen_owner


def test_touch_owner_blank_and_time_failure(monkeypatch) -> None:
    """Brief: _touch_owner skips blank owners and clock failures.

    Inputs:
      - monkeypatch: makes time.time raise inside the module.

    Outputs:
      - None; asserts no timestamp recorded in either failure mode.
    """

    import foghorn.plugins.resolve.mdns as mdns_mod

    plugin = _make_plugin()
    plugin._touch_owner("")
    assert plugin._last_seen_owner == {}

    class _BoomTime:
        @staticmethod
        def time():
            raise RuntimeError("no clock")

        @staticmethod
        def monotonic():
            return time.monotonic()

    monkeypatch.setattr(mdns_mod, "time", _BoomTime)
    plugin._touch_owner("owner.mdns")
    assert "owner.mdns" not in plugin._last_seen_owner


# ---------------------------------------------------------------------------
# _prune_cache
# ---------------------------------------------------------------------------


def test_prune_cache_disabled_when_no_bounds() -> None:
    """Brief: _prune_cache returns early when TTL and max entries are off.

    Inputs:
      - None.

    Outputs:
      - None; asserts owners survive with no bounds configured.
    """

    plugin = _make_plugin()
    plugin._cache_ttl_seconds = 0
    plugin._cache_max_entries = 0
    plugin._last_seen_owner["old.mdns"] = 1.0
    plugin._srv["old.mdns"] = _SrvValue(0, 0, 80, "host.mdns.")

    plugin._prune_cache()
    assert "old.mdns" in plugin._last_seen_owner
    assert "old.mdns" in plugin._srv


def test_prune_cache_time_failure(monkeypatch) -> None:
    """Brief: _prune_cache returns early when the clock fails.

    Inputs:
      - monkeypatch: makes time.time raise inside the module.

    Outputs:
      - None; asserts nothing is evicted.
    """

    import foghorn.plugins.resolve.mdns as mdns_mod

    plugin = _make_plugin()
    plugin._cache_ttl_seconds = 10
    plugin._last_seen_owner["old.mdns"] = 1.0

    class _BoomTime:
        @staticmethod
        def time():
            raise RuntimeError("no clock")

    monkeypatch.setattr(mdns_mod, "time", _BoomTime)
    plugin._prune_cache()
    assert "old.mdns" in plugin._last_seen_owner


def test_prune_cache_ttl_evicts_and_cleans_ptr() -> None:
    """Brief: _prune_cache drops TTL-expired and unparseable owners everywhere.

    Inputs:
      - None.

    Outputs:
      - None; asserts stale owners are removed from all caches and PTR target
        sets, and emptied target sets are dropped.
    """

    plugin = _make_plugin()
    now = time.time()
    plugin._cache_ttl_seconds = 10
    plugin._cache_max_entries = 0
    plugin._cache_prune_interval_seconds = 0

    plugin._last_seen_owner["stale.mdns"] = now - 100.0
    plugin._last_seen_owner["junk.mdns"] = "not-a-float"
    plugin._last_seen_owner["fresh.mdns"] = now

    for owner in ("stale.mdns", "junk.mdns", "fresh.mdns"):
        plugin._srv[owner] = _SrvValue(0, 0, 80, f"{owner[:-5]}host.mdns.")
        plugin._txt[owner] = ["x"]
        plugin._a[owner] = ["203.0.113.1"]
        plugin._aaaa[owner] = ["2001:db8::1"]
        plugin._service_state[owner] = _ServiceState("up", "", "h", "")
        plugin._canonical_instance_raw[owner] = owner
        plugin._ptr[owner] = set()

    # PTR sets referencing dropped owners.
    plugin._ptr["survivor.mdns"] = {"stale.mdns", "keep.mdns"}
    plugin._ptr["all-gone.mdns"] = {"stale.mdns"}
    plugin._ptr["empty.mdns"] = set()

    plugin._prune_cache()

    for owner in ("stale.mdns", "junk.mdns"):
        assert owner not in plugin._last_seen_owner
        assert owner not in plugin._srv
        assert owner not in plugin._txt
        assert owner not in plugin._a
        assert owner not in plugin._aaaa
        assert owner not in plugin._service_state
        assert owner not in plugin._canonical_instance_raw
        assert owner not in plugin._ptr

    assert "fresh.mdns" in plugin._last_seen_owner
    assert plugin._ptr["survivor.mdns"] == {"keep.mdns"}
    assert "all-gone.mdns" not in plugin._ptr  # emptied -> dropped
    assert "empty.mdns" in plugin._ptr  # empty set skipped by the loop


def test_prune_cache_max_entries_evicts_oldest() -> None:
    """Brief: _prune_cache evicts oldest owners beyond the entry cap.

    Inputs:
      - None.

    Outputs:
      - None; asserts only the newest entry survives the cap.
    """

    plugin = _make_plugin()
    plugin._cache_ttl_seconds = 0
    plugin._cache_max_entries = 1
    plugin._cache_prune_interval_seconds = 0

    plugin._last_seen_owner["old1.mdns"] = 1.0
    plugin._last_seen_owner["old2.mdns"] = 2.0
    plugin._last_seen_owner["new.mdns"] = 3.0
    plugin._srv["old1.mdns"] = _SrvValue(0, 0, 80, "h.mdns.")

    plugin._prune_cache()

    assert "new.mdns" in plugin._last_seen_owner
    assert "old1.mdns" not in plugin._last_seen_owner
    assert "old2.mdns" not in plugin._last_seen_owner
    assert "old1.mdns" not in plugin._srv


# ---------------------------------------------------------------------------
# _enumerate_service_types_for_suffix
# ---------------------------------------------------------------------------


class _BadStr:
    """Brief: Dict key whose __str__ raises, to exercise defensive parsing.

    Inputs:
      - None.

    Outputs:
      - Hashable object that fails str() conversion.
    """

    def __hash__(self) -> int:
        return 0xBAD5733

    def __str__(self) -> str:
        raise RuntimeError("no str for you")


def test_enumerate_service_types_handles_junk_suffix() -> None:
    """Brief: _enumerate_service_types_for_suffix normalizes and rejects junk.

    Inputs:
      - None.

    Outputs:
      - None; asserts empty set for blank suffix and set built otherwise.
    """

    plugin = _make_plugin()

    assert plugin._enumerate_service_types_for_suffix("") == set()
    assert plugin._enumerate_service_types_for_suffix(None) == set()

    # suffix whose str() raises -> defensive empty-suffix path.
    assert plugin._enumerate_service_types_for_suffix(_BadStr()) == set()

    plugin._srv["inst._printer._tcp.mdns"] = _SrvValue(0, 0, 9100, "p.mdns.")
    # Owner that reduces to an empty base after suffix strip.
    plugin._srv[".mdns"] = _SrvValue(0, 0, 53, "p.mdns.")
    result = plugin._enumerate_service_types_for_suffix("mdns")  # no leading dot
    assert result == {"_printer._tcp.mdns"}


def test_enumerate_service_types_skips_malformed_owners() -> None:
    """Brief: _enumerate_service_types_for_suffix skips every malformed owner.

    Inputs:
      - None.

    Outputs:
      - None; asserts only well-formed instance names yield service types.
    """

    plugin = _make_plugin()

    plugin._srv[_BadStr()] = _SrvValue(0, 0, 80, "h.mdns.")  # str() raises
    plugin._srv["inst._http._tcp.other."] = _SrvValue(
        0, 0, 80, "h.mdns."
    )  # wrong suffix
    plugin._srv["_http._tcp.mdns"] = _SrvValue(0, 0, 80, "h.mdns.")  # only 2 labels
    plugin._srv["inst._http._tcp..mdns"] = _SrvValue(
        0, 0, 80, "h.mdns."
    )  # trailing-dot base, still valid
    plugin._srv["inst._http.xyz.mdns"] = _SrvValue(0, 0, 80, "h.mdns.")  # bad proto
    plugin._srv["inst.foo._udp.mdns"] = _SrvValue(
        0, 0, 53, "h.mdns."
    )  # bad service label
    plugin._srv["inst._ldap._tcp.mdns"] = _SrvValue(0, 0, 389, "h.mdns.")  # valid

    result = plugin._enumerate_service_types_for_suffix(".mdns")
    assert result == {"_ldap._tcp.mdns", "_http._tcp.mdns"}


# ---------------------------------------------------------------------------
# _format_uptime_human
# ---------------------------------------------------------------------------


def test_format_uptime_human_includes_days() -> None:
    """Brief: _format_uptime_human renders day components.

    Inputs:
      - None.

    Outputs:
      - None; asserts expected human-readable durations.
    """

    plugin = _make_plugin()
    assert plugin._format_uptime_human(90061) == "1d 1h 1m 1s"
    assert plugin._format_uptime_human(86400) == "1d"
    assert plugin._format_uptime_human(3661) == "1h 1m 1s"
    assert plugin._format_uptime_human(0) == "0s"
    assert plugin._format_uptime_human(-5) == "0s"


# ---------------------------------------------------------------------------
# get_http_snapshot
# ---------------------------------------------------------------------------


def _seed_snapshot_plugin(plugin: MdnsBridge) -> None:
    """Seed SRV/A/AAAA/state caches for snapshot tests."""

    with plugin._lock:
        plugin._srv["web._http._tcp.mdns"] = _SrvValue(0, 0, 8080, "webhost.mdns.")
        plugin._srv["secure._http._tcp.mdns"] = _SrvValue(0, 0, 443, "webhost.mdns.")
        plugin._srv["hss._https._tcp.mdns"] = _SrvValue(0, 0, 8443, "webhost.mdns.")
        plugin._srv["hss2._https._tcp.mdns"] = _SrvValue(0, 0, 443, "webhost.mdns.")
        plugin._srv["share._smb._tcp.mdns"] = _SrvValue(0, 0, 1445, "filehost.mdns.")
        plugin._srv["share2._microsoft-ds._tcp.mdns"] = _SrvValue(
            0, 0, 445, "filehost.mdns."
        )
        plugin._srv["blank._http._tcp.mdns"] = _SrvValue(0, 0, 80, "")
        plugin._srv["mismatch._http._tcp.mdns"] = _SrvValue(0, 0, 80, "other.example.")
        plugin._srv["printer._ipp._tcp.mdns"] = _SrvValue(0, 0, 515, "filehost.mdns.")
        plugin._srv["ftp._ftp._tcp.mdns"] = _SrvValue(0, 0, 21, "filehost.mdns.")

        plugin._a["webhost.mdns."] = ["203.0.113.10"]
        plugin._aaaa["webhost.mdns."] = ["2001:db8::10"]
        plugin._a["filehost.mdns."] = ["203.0.113.20"]

        now_iso = "2026-12-10T12:00:00+00:00"
        plugin._service_state["web._http._tcp.mdns"] = _ServiceState(
            "up", now_iso, "webhost.mdns", now_iso
        )
        # Down service with Z-suffixed timestamp and a naive timestamp.
        plugin._service_state["share._smb._tcp.mdns"] = _ServiceState(
            "down", "2026-12-09T08:30:00Z", "filehost.mdns", ""
        )
        plugin._service_state["share2._microsoft-ds._tcp.mdns"] = _ServiceState(
            "down", "2026-12-09T08:30:00", "filehost.mdns", ""
        )
        # Up service with unparseable last_seen and a future up_since (clamp).
        plugin._service_state["hss._https._tcp.mdns"] = _ServiceState(
            "up", "not-a-date", "webhost.mdns", "2099-01-01T00:00:00+00:00"
        )
        # Up service with naive up_since -> subtraction raises -> swallowed.
        plugin._service_state["hss2._https._tcp.mdns"] = _ServiceState(
            "up", "2026-12-10T12:00:00", "webhost.mdns", "2026-12-10T11:00:00"
        )


def test_get_http_snapshot_urls_states_and_uptime() -> None:
    """Brief: get_http_snapshot builds URLs, states and uptime fields.

    Inputs:
      - None.

    Outputs:
      - None; asserts per-service URL schemes, down lists, uptime values and
        last_seen rendering.
    """

    plugin = _make_plugin()
    _seed_snapshot_plugin(plugin)

    snap = plugin.get_http_snapshot()
    services = {rec["instance"]: rec for rec in snap["services"]}
    downs = {rec["instance"]: rec for rec in snap["down_services"]}

    # HTTP with explicit port -> http://host:port/
    assert services["web._http._tcp.mdns"]["instance_html"].startswith("<a href=")
    # HTTP on 443 -> https://host/
    assert "https://" in services["secure._http._tcp.mdns"]["instance_html"]
    # HTTPS with custom port -> https://host:8443/
    assert (
        "https://webhost.mdns:8443/"
        in services["hss._https._tcp.mdns"]["instance_html"]
    )
    # HTTPS on 443 -> bare https://host/
    assert "https://webhost.mdns/" in services["hss2._https._tcp.mdns"]["instance_html"]
    # SMB with custom port -> smb://host:1445/
    assert "smb://filehost.mdns:1445/" in downs["share._smb._tcp.mdns"]["instance_html"]
    # SMB on 445 -> bare smb://host/
    assert (
        "smb://filehost.mdns/"
        in downs["share2._microsoft-ds._tcp.mdns"]["instance_html"]
    )

    # Blank target -> no URL, plain rendered name.
    blank = services["blank._http._tcp.mdns"]
    assert "<a href=" not in blank["instance_html"]
    assert "<strong>" in blank["instance_html"]

    # Host outside the serving suffix is dropped.
    mismatch = services["mismatch._http._tcp.mdns"]
    assert mismatch["ipv4"] == []
    assert "<a href=" not in mismatch["instance_html"]

    # Unknown service scheme -> no URL (falls through _build_url).
    ftp = services["ftp._ftp._tcp.mdns"]
    assert "<a href=" not in ftp["instance_html"]
    assert "<strong>ftp</strong>" in ftp["instance_html"]

    # Uptime for the up service with valid up_since.
    web = services["web._http._tcp.mdns"]
    assert isinstance(web["uptime"], int)
    assert isinstance(web["uptime_human"], str)

    # Future up_since clamps to zero; unparseable last_seen kept raw.
    hss = services["hss._https._tcp.mdns"]
    assert hss["uptime"] == 0
    assert hss["_lastSeenRaw"] == "not-a-date"

    # Naive up_since raises during subtraction -> uptime swallowed.
    hss2 = services["hss2._https._tcp.mdns"]
    assert "uptime" not in hss2

    # Down services report no addresses and formatted last_seen.
    assert downs["share._smb._tcp.mdns"]["ipv4"] == []
    assert downs["share._smb._tcp.mdns"]["ipv6"] == []
    assert downs["share._smb._tcp.mdns"]["last_seen"] != "2026-12-09T08:30:00Z"
    # Z-normalized and naive timestamps both render as local time strings.
    assert len(downs["share2._microsoft-ds._tcp.mdns"]["last_seen"]) == 19

    assert snap["summary"]["total_services"] == len(snap["services"]) + len(
        snap["down_services"]
    )


def test_get_http_snapshot_single_label_and_open_suffixes() -> None:
    """Brief: get_http_snapshot handles empty suffix allowlists and one label.

    Inputs:
      - None.

    Outputs:
      - None; asserts owners match with no suffix filter and single-label
        instances render without a dotted tail.
    """

    plugin = _make_plugin()
    with plugin._lock:
        plugin._dns_domains = {""}  # empty allowed_suffixes
        plugin._srv["solo"] = _SrvValue(0, 0, 80, "")

    snap = plugin.get_http_snapshot()
    instances = [rec["instance"] for rec in snap["services"]]
    assert "solo" in instances
    rec = snap["services"][instances.index("solo")]
    assert rec["instance_html"] == "<strong>solo</strong>"
