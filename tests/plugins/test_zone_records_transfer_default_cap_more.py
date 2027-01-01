"""Brief: Tests for the default AXFR RR cap and mid-stream enforcement in
foghorn.plugins.resolve.zone_records.transfer (audit finding #60).

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import pytest
from dnslib import QTYPE, RCODE, RR, DNSRecord

from foghorn.plugins.resolve.zone_records import transfer


def _make_soa(zone: str) -> RR:
    """Brief: Build a single SOA RR for tests.

    Inputs:
      - zone: Zone apex owner name.

    Outputs:
      - SOA RR instance.
    """
    return RR.fromZone(f"{zone}. 300 IN SOA ns1.{zone}. hostmaster.{zone}. 1 3600 600 604800 300")[
        0
    ]


def _make_a(owner: str, ip: str) -> RR:
    """Brief: Build a single A RR for tests.

    Inputs:
      - owner: Owner name.
      - ip: IPv4 value.

    Outputs:
      - A RR instance.
    """
    return RR.fromZone(f"{owner}. 300 IN A {ip}")[0]


def _axfr_query(zone: str) -> DNSRecord:
    """Brief: Build an AXFR query for the zone.

    Inputs:
      - zone: Zone apex (with or without trailing dot).

    Outputs:
      - Parsed DNSRecord AXFR query.
    """
    return DNSRecord.question((zone.rstrip(".") + "."), qtype="AXFR")


class _StaticZonePlugin:
    """Brief: Fake transfer plugin exporting a fixed RR list.

    Inputs:
      - zone: Zone apex this plugin is authoritative for.
      - rrs: RR list returned on every exporter call.

    Outputs:
      - None
    """

    def __init__(self, zone: str, rrs: list[RR]) -> None:
        self._zone = zone
        self._rrs = rrs
        self.calls = 0

    def iter_zone_rrs_for_transfer(self, zone_apex: str, client_ip: str | None = None):
        self.calls += 1
        if zone_apex.rstrip(".").lower() != self._zone.rstrip(".").lower():
            return None
        return list(self._rrs)


class _GrowOnLatePassPlugin:
    """Brief: Fake plugin exporting a small zone early and a larger one late.

    Inputs:
      - zone: Zone apex.
      - early_rrs: RRs returned for the first calls (authority probe and
        counting pass).
      - late_rrs: RRs returned for later calls (streaming pass), simulating
        a reload that races the transfer.

    Outputs:
      - None
    """

    def __init__(self, zone: str, early_rrs: list[RR], late_rrs: list[RR]) -> None:
        self._zone = zone
        self._early = early_rrs
        self._late = late_rrs
        self.calls = 0

    def iter_zone_rrs_for_transfer(self, zone_apex: str, client_ip: str | None = None):
        self.calls += 1
        if zone_apex.rstrip(".").lower() != self._zone.rstrip(".").lower():
            return None
        # Call 1 is the authority probe, call 2 the counting pass, call 3+
        # the streaming pass; grow the zone between passes.
        return list(self._early if self.calls <= 2 else self._late)


def test_get_axfr_policy_default_cap_when_unset(
    set_runtime_snapshot,
) -> None:
    """Brief: Unset snapshot cap falls back to the module default.

    Inputs:
      - set_runtime_snapshot fixture.

    Outputs:
      - Asserts the policy cap equals _DEFAULT_AXFR_MAX_ZONE_RRS.
    """
    set_runtime_snapshot(axfr_enabled=True, axfr_allow_clients=["127.0.0.0/8"])
    policy = transfer._get_axfr_policy()
    assert policy["max_zone_rrs"] == transfer._DEFAULT_AXFR_MAX_ZONE_RRS


def test_get_axfr_policy_explicit_cap_wins(set_runtime_snapshot) -> None:
    """Brief: An explicit snapshot cap is used as-is.

    Inputs:
      - set_runtime_snapshot fixture.

    Outputs:
      - Asserts the policy cap equals the configured value.
    """
    set_runtime_snapshot(axfr_max_zone_rrs=7)
    policy = transfer._get_axfr_policy()
    assert policy["max_zone_rrs"] == 7


def test_get_axfr_policy_fallback_cap_when_snapshot_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: The exception fallback also carries the default cap.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - Asserts the fallback policy cap equals _DEFAULT_AXFR_MAX_ZONE_RRS.
    """
    import foghorn.runtime_config as runtime_config

    def _raise() -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(runtime_config, "get_runtime_snapshot", _raise)
    policy = transfer._get_axfr_policy()
    assert policy["max_zone_rrs"] == transfer._DEFAULT_AXFR_MAX_ZONE_RRS


def test_iter_axfr_messages_refuses_zone_over_cap_via_snapshot(
    set_runtime_snapshot,
) -> None:
    """Brief: A zone larger than the cap is refused before streaming.

    Inputs:
      - set_runtime_snapshot fixture.

    Outputs:
      - Asserts the single REFUSED response for an over-cap zone.
    """
    zone = "example.com"
    rrs = [_make_soa(zone)] + [_make_a(zone, f"192.0.2.{i}") for i in range(10, 15)]
    plugin = _StaticZonePlugin(zone, rrs)
    set_runtime_snapshot(
        plugins=[plugin],
        axfr_enabled=True,
        axfr_allow_clients=["127.0.0.0/8"],
        axfr_max_zone_rrs=3,
    )
    req = _axfr_query(zone)
    wires = list(transfer.iter_axfr_messages(req, client_ip="127.0.0.1"))
    assert wires
    resp = DNSRecord.parse(wires[0])
    assert resp.header.rcode == RCODE.REFUSED


def test_iter_axfr_messages_zone_exactly_at_cap_transfers_completely(
    set_runtime_snapshot,
) -> None:
    """Brief: A zone of exactly the cap size transfers with a closing SOA.

    Inputs:
      - set_runtime_snapshot fixture.

    Outputs:
      - Asserts a complete (non-REFUSED) stream with the closing SOA present.
    """
    zone = "example.com"
    rrs = [_make_soa(zone), _make_a(zone, "192.0.2.10"), _make_a(zone, "192.0.2.11")]
    plugin = _StaticZonePlugin(zone, rrs)
    set_runtime_snapshot(
        plugins=[plugin],
        axfr_enabled=True,
        axfr_allow_clients=["127.0.0.0/8"],
        axfr_max_zone_rrs=3,
    )
    req = _axfr_query(zone)
    wires = list(transfer.iter_axfr_messages(req, client_ip="127.0.0.1"))
    assert wires
    resp = DNSRecord.parse(wires[-1])
    assert resp.header.rcode != RCODE.REFUSED
    answer_rrs = resp.rr
    # Primary SOA + two A records + closing SOA all fit in one message.
    assert sum(1 for rr in answer_rrs if rr.rtype == QTYPE.SOA) == 2
    assert sum(1 for rr in answer_rrs if rr.rtype == QTYPE.A) == 2


def test_iter_axfr_messages_mid_stream_growth_truncates_without_closing_soa(
    set_runtime_snapshot,
) -> None:
    """Brief: A zone growing between passes truncates before the closing SOA.

    Inputs:
      - set_runtime_snapshot fixture.

    Outputs:
      - Asserts the client receives no complete transfer: with small messages
        nothing is flushed before the mid-stream cap hit, so the stream is
        empty and the transfer is detectably incomplete (no closing SOA).
    """
    zone = "example.com"
    early = [_make_soa(zone), _make_a(zone, "192.0.2.10")]
    late = early + [_make_a(zone, f"192.0.2.{i}") for i in range(11, 16)]
    plugin = _GrowOnLatePassPlugin(zone, early, late)
    set_runtime_snapshot(
        plugins=[plugin],
        axfr_enabled=True,
        axfr_allow_clients=["127.0.0.0/8"],
        axfr_max_zone_rrs=3,
    )
    req = _axfr_query(zone)
    wires = list(transfer.iter_axfr_messages(req, client_ip="127.0.0.1"))
    assert wires == []
