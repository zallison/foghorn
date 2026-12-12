"""Brief: Gap-coverage tests for foghorn.plugins.resolve.dns_rebinding branches.

Inputs:
  - None

Outputs:
  - None; covers config normalization edges, targeting exclusions, parse
    failures, and non-A/AAAA answer filtering.
"""

from __future__ import annotations

import ipaddress

from dnslib import AAAA, QTYPE, RR, A, DNSRecord

import foghorn.plugins.resolve.dns_rebinding as dns_rebinding_module
from foghorn.plugins.resolve.base import PluginContext, PluginDecision
from foghorn.plugins.resolve.dns_rebinding import DnsRebinding


def _mk_response(answers: list[tuple[int, object]], qtype: str = "A") -> bytes:
    """Brief: Build a packed DNS response carrying the given answer records.

    Inputs:
      - answers: List of (rtype, rdata) tuples for answer records.
      - qtype: Question qtype mnemonic used to build the reply.

    Outputs:
      - bytes: Packed DNS response wire payload.
    """

    query = DNSRecord.question("www.example.com", qtype)
    response = query.reply()
    for rtype, rdata in answers:
        response.add_answer(RR("www.example.com", rtype, rdata=rdata, ttl=60))
    return response.pack()


def test_setup_invalid_allowlist_mode_defaults_to_suffix(caplog) -> None:
    """Brief: An unrecognized allowlist_mode logs a warning and falls back to suffix.

    Inputs:
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the invalid-mode branch normalizes to 'suffix'.
    """

    plugin = DnsRebinding(allowlist_mode="bogus-mode")

    with caplog.at_level("WARNING", logger=dns_rebinding_module.logger.name):
        plugin.setup()

    assert plugin._allowlist_mode == "suffix"
    assert any("invalid allowlist_mode" in rec.getMessage() for rec in caplog.records)


def test_setup_allowlist_domains_as_string_is_normalized() -> None:
    """Brief: A bare-string allowlist_domains value is treated as a single domain.

    Inputs:
      - None.

    Outputs:
      - None; asserts the str branch yields a one-element normalized list.
    """

    plugin = DnsRebinding(allowlist_domains="Example.COM.")
    plugin.setup()

    assert plugin._allowlist_domains == ["example.com"]


def test_setup_allowlist_domains_wrong_type_yields_empty_list() -> None:
    """Brief: A non-list, non-string allowlist_domains value normalizes to [].

    Inputs:
      - None.

    Outputs:
      - None; asserts the unsupported-type branch returns no domains.
    """

    plugin = DnsRebinding(allowlist_domains=12345)
    plugin.setup()

    assert plugin._allowlist_domains == []


def test_setup_private_cidrs_as_string_parses_single_network() -> None:
    """Brief: A bare-string private_cidrs value is parsed as one CIDR.

    Inputs:
      - None.

    Outputs:
      - None; asserts the str branch produces exactly the parsed network.
    """

    plugin = DnsRebinding(private_cidrs="10.0.0.0/8")
    plugin.setup()

    assert plugin._private_networks == [ipaddress.ip_network("10.0.0.0/8")]


def test_setup_private_cidrs_wrong_type_uses_defaults(caplog) -> None:
    """Brief: An unsupported private_cidrs type warns and falls back to defaults.

    Inputs:
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the default CIDR list is used after the warning.
    """

    plugin = DnsRebinding(private_cidrs=999)

    with caplog.at_level("WARNING", logger=dns_rebinding_module.logger.name):
        plugin.setup()

    assert ipaddress.ip_network("192.168.0.0/16") in plugin._private_networks
    assert any("invalid private_cidrs" in rec.getMessage() for rec in caplog.records)


def test_setup_private_cidrs_skips_blank_and_invalid_entries(caplog) -> None:
    """Brief: Blank and malformed CIDR entries are skipped with warnings.

    Inputs:
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts valid entries survive and invalid ones are dropped.
    """

    plugin = DnsRebinding(
        private_cidrs=["", "   ", "not-a-cidr", "172.16.0.0/12", "8.8.8.0/24"]
    )

    with caplog.at_level("WARNING", logger=dns_rebinding_module.logger.name):
        plugin.setup()

    nets = plugin._private_networks
    assert ipaddress.ip_network("172.16.0.0/12") in nets
    assert ipaddress.ip_network("8.8.8.0/24") in nets
    assert len(nets) == 2
    assert any(
        "skipping invalid private_cidrs entry" in rec.getMessage()
        for rec in caplog.records
    )


def test_setup_private_cidrs_all_invalid_uses_defaults() -> None:
    """Brief: When every CIDR entry is invalid, the default private ranges apply.

    Inputs:
      - None.

    Outputs:
      - None; asserts the empty-result fallback restores default networks.
    """

    plugin = DnsRebinding(private_cidrs=["garbage", "also-garbage"])
    plugin.setup()

    assert ipaddress.ip_network("fc00::/7") in plugin._private_networks
    assert ipaddress.ip_network("10.0.0.0/8") in plugin._private_networks


def test_is_allowlisted_empty_qname_returns_false() -> None:
    """Brief: An empty query name never matches the allowlist.

    Inputs:
      - None.

    Outputs:
      - None; asserts the empty-normalized-name guard returns False.
    """

    plugin = DnsRebinding(allowlist_domains=["example.com"])
    plugin.setup()

    assert plugin._is_allowlisted("") is False
    assert plugin._is_allowlisted(".") is False


def test_post_resolve_returns_none_when_qtype_not_targeted() -> None:
    """Brief: A qtype outside targets.qtypes short-circuits to None.

    Inputs:
      - None.

    Outputs:
      - None; asserts the targets_qtype exclusion branch returns None.
    """

    plugin = DnsRebinding(targets={"qtypes": "AAAA"})
    plugin.setup()
    ctx = PluginContext(client_ip="192.0.2.10")
    wire = _mk_response([(QTYPE.A, A("192.168.1.1"))])

    decision = plugin.post_resolve("www.example.com", QTYPE.A, wire, ctx)

    assert decision is None


def test_post_resolve_parse_failure_skips(caplog) -> None:
    """Brief: Unparseable response wire logs a warning and skips.

    Inputs:
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the DNSRecord.parse failure branch returns a skip decision.
    """

    plugin = DnsRebinding()
    plugin.setup()
    ctx = PluginContext(client_ip="192.0.2.10")

    with caplog.at_level("WARNING", logger=dns_rebinding_module.logger.name):
        decision = plugin.post_resolve("www.example.com", QTYPE.A, b"", ctx)

    assert isinstance(decision, PluginDecision)
    assert decision.action == "skip"
    assert any("failed parsing response" in rec.getMessage() for rec in caplog.records)


def test_post_resolve_skips_non_address_records() -> None:
    """Brief: Answer records that are not A/AAAA are ignored entirely.

    Inputs:
      - None.

    Outputs:
      - None; asserts a TXT-only response yields a skip decision.
    """

    from dnslib import TXT

    plugin = DnsRebinding()
    plugin.setup()
    ctx = PluginContext(client_ip="192.0.2.10")
    wire = _mk_response([(QTYPE.TXT, TXT("hello"))], qtype="TXT")

    decision = plugin.post_resolve("www.example.com", QTYPE.TXT, wire, ctx)

    assert isinstance(decision, PluginDecision)
    assert decision.action == "skip"


def test_post_resolve_unparsable_rdata_is_skipped(monkeypatch) -> None:
    """Brief: Address records whose rdata fails ip_address parsing are skipped.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture used to force parse failures.

    Outputs:
      - None; asserts the ValueError branch continues and yields a skip.
    """

    plugin = DnsRebinding()
    plugin.setup()
    ctx = PluginContext(client_ip="192.0.2.10")
    wire = _mk_response([(QTYPE.AAAA, AAAA("fd00::10"))])

    def _boom(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        raise ValueError("not an address")

    monkeypatch.setattr(dns_rebinding_module.ipaddress, "ip_address", _boom)

    decision = plugin.post_resolve("www.example.com", QTYPE.AAAA, wire, ctx)

    assert isinstance(decision, PluginDecision)
    assert decision.action == "skip"


def test_post_resolve_mixed_records_denies_on_private_hit() -> None:
    """Brief: A response mixing CNAME and private A records still denies.

    Inputs:
      - None.

    Outputs:
      - None; asserts non-address records are skipped while the private hit
        still triggers a deny.
    """

    from dnslib import CNAME

    plugin = DnsRebinding()
    plugin.setup()
    ctx = PluginContext(client_ip="192.0.2.10")
    wire = _mk_response(
        [(QTYPE.CNAME, CNAME("cdn.example.net.")), (QTYPE.A, A("10.1.2.3"))]
    )

    decision = plugin.post_resolve("www.example.com", QTYPE.A, wire, ctx)

    assert isinstance(decision, PluginDecision)
    assert decision.action == "deny"
