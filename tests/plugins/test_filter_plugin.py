"""
Brief: Tests for foghorn.plugins.filter.Filter covering domain and IP branches.

Inputs:
  - None

Outputs:
  - None
"""

import ipaddress
from contextlib import closing

import pytest
from dnslib import AAAA, QTYPE, RCODE, RR, TXT, A, DNSRecord

from foghorn.plugins.cache.in_memory_ttl import InMemoryTTLCache
from foghorn.plugins.resolve.base import PluginContext, PluginDecision
from foghorn.plugins.resolve.filter import Filter, FilterConfig


def _mk_query(name="example.com", qtype="A"):
    q = DNSRecord.question(name, qtype)
    return q, q.pack()


def _mk_response_with_ips(name, records):
    """
    Brief: Build a DNS response with given (rtype, ip, ttl) tuples.

    Inputs:
      - name: domain string
      - records: list of tuples (rtype_str, ip_str, ttl)

    Outputs:
      - bytes: packed DNS response
    """
    q = DNSRecord.question(name, "A")
    r = q.reply()
    for rtype, ip, ttl in records:
        if rtype == "A":
            r.add_answer(RR(name, QTYPE.A, rdata=A(ip), ttl=ttl))
        else:
            r.add_answer(RR(name, QTYPE.AAAA, rdata=AAAA(ip), ttl=ttl))
    return r.pack()


def test_pre_resolve_block_exact_and_cache(tmp_path):
    """
    Brief: Blocked domain denies and subsequent cached lookup denies fast.

    Inputs:
      - blocked_domains: ['Blocked.COM.']

    Outputs:
      - None: Asserts deny and cached deny across mixed-case and trailing-dot variants.
    """
    db = tmp_path / "bl.db"
    p = Filter(db_path=str(db), blocked_domains=["Blocked.COM."], default="allow")
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    with closing(p.conn):
        # First call denies and populates cache
        dec1 = p.pre_resolve("Blocked.Com.", QTYPE.A, b"", ctx)
        assert isinstance(dec1, PluginDecision) and dec1.action == "deny"

        # Second call hits cache (normalized key)
        dec2 = p.pre_resolve("blocked.com", QTYPE.A, b"", ctx)
        assert isinstance(dec2, PluginDecision) and dec2.action == "deny"


def test_pre_resolve_deny_response_refused(tmp_path):
    """
    Brief: deny_response='refused' builds REFUSED override for blocked pre-resolve domain.

    Inputs:
      - blocked_domains: ['blocked.com']
      - deny_response: 'refused'

    Outputs:
      - None: Asserts override decision and REFUSED rcode.
    """
    db = tmp_path / "bl.db"
    p = Filter(
        db_path=str(db),
        blocked_domains=["blocked.com"],
        default="allow",
        deny_response="refused",
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")
    q, wire = _mk_query("blocked.com", "A")

    with closing(p.conn):
        dec = p.pre_resolve("blocked.com", QTYPE.A, wire, ctx)
        assert isinstance(dec, PluginDecision)
        assert dec.action == "override"
        assert dec.response is not None
        reply = DNSRecord.parse(dec.response)
        assert reply.header.rcode == RCODE.REFUSED


def test_pre_resolve_deny_response_ip_override(tmp_path):
    """
    Brief: deny_response='ip' returns synthetic A answer pointing at configured IP.

    Inputs:
      - blocked_domains: ['blocked.com']
      - deny_response: 'ip'
      - deny_response_ip4: '192.0.2.55'

    Outputs:
      - None: Asserts override with A answer equal to deny_response_ip4.
    """
    db = tmp_path / "bl.db"
    p = Filter(
        db_path=str(db),
        blocked_domains=["blocked.com"],
        default="allow",
        deny_response="ip",
        deny_response_ip4="192.0.2.55",
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")
    q, wire = _mk_query("blocked.com", "A")

    with closing(p.conn):
        dec = p.pre_resolve("blocked.com", QTYPE.A, wire, ctx)
        assert isinstance(dec, PluginDecision)
        assert dec.action == "override"
        assert dec.response is not None
        reply = DNSRecord.parse(dec.response)
        assert reply.header.rcode == RCODE.NOERROR
        assert reply.rr
        assert str(reply.rr[0].rdata) == "192.0.2.55"


def test_pre_resolve_deny_response_ip_default_sinkhole(tmp_path):
    """Brief: deny_response='ip' with no deny IPs defaults both families to sinkhole addresses.

    Inputs:
      - blocked_domains: ['blocked.com']
      - deny_response: 'ip' (no deny_response_ip4 / deny_response_ip6 configured)

    Outputs:
      - None: Asserts A denies to 0.0.0.0 and AAAA to '::'.
    """
    db = tmp_path / "bl_ipmode_defaults.db"
    p = Filter(
        db_path=str(db),
        blocked_domains=["blocked.com"],
        default="allow",
        deny_response="ip",
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")
    qa, wa = _mk_query("blocked.com", "A")
    q6, w6 = _mk_query("blocked.com", "AAAA")

    with closing(p.conn):
        dec_a = p.pre_resolve("blocked.com", QTYPE.A, wa, ctx)
        assert isinstance(dec_a, PluginDecision)
        assert dec_a.action == "override"
        assert str(DNSRecord.parse(dec_a.response).rr[0].rdata) == "0.0.0.0"

        dec_6 = p.pre_resolve("blocked.com", QTYPE.AAAA, w6, ctx)
        assert isinstance(dec_6, PluginDecision)
        assert dec_6.action == "override"
        assert str(DNSRecord.parse(dec_6.response).rr[0].rdata) == "::"


def test_pre_resolve_deny_response_ip_partial_config_defaults(tmp_path):
    """Brief: deny_response='ip' defaults only the family that was left unconfigured.

    Inputs:
      - blocked_domains: ['blocked.com']
      - deny_response: 'ip'
      - First instance: deny_response_ip4 set, deny_response_ip6 omitted.
      - Second instance: deny_response_ip6 set, deny_response_ip4 omitted.

    Outputs:
      - None: Asserts explicit values are kept and the missing family uses the sinkhole default.
    """
    ctx = PluginContext(client_ip="1.2.3.4")
    qa, wa = _mk_query("blocked.com", "A")
    q6, w6 = _mk_query("blocked.com", "AAAA")

    db = tmp_path / "bl_ipmode_partial_v4.db"
    p = Filter(
        db_path=str(db),
        blocked_domains=["blocked.com"],
        default="allow",
        deny_response="ip",
        deny_response_ip4="192.0.2.55",
    )
    p.setup()
    with closing(p.conn):
        dec_a = p.pre_resolve("blocked.com", QTYPE.A, wa, ctx)
        assert dec_a.action == "override"
        assert str(DNSRecord.parse(dec_a.response).rr[0].rdata) == "192.0.2.55"
        dec_6 = p.pre_resolve("blocked.com", QTYPE.AAAA, w6, ctx)
        assert dec_6.action == "override"
        assert str(DNSRecord.parse(dec_6.response).rr[0].rdata) == "::"

    db6 = tmp_path / "bl_ipmode_partial_v6.db"
    p6 = Filter(
        db_path=str(db6),
        blocked_domains=["blocked.com"],
        default="allow",
        deny_response="ip",
        deny_response_ip6="2001:db8::55",
    )
    p6.setup()
    with closing(p6.conn):
        dec_a = p6.pre_resolve("blocked.com", QTYPE.A, wa, ctx)
        assert dec_a.action == "override"
        assert str(DNSRecord.parse(dec_a.response).rr[0].rdata) == "0.0.0.0"
        dec_6 = p6.pre_resolve("blocked.com", QTYPE.AAAA, w6, ctx)
        assert dec_6.action == "override"
        assert str(DNSRecord.parse(dec_6.response).rr[0].rdata) == "2001:db8::55"


def test_pre_resolve_deny_response_non_ip_mode_has_no_ip_defaults(tmp_path):
    """Brief: non-ip deny_response modes leave deny_response_ip4/ip6 unset.

    Inputs:
      - deny_response: 'refused' (not 'ip')

    Outputs:
      - None: Asserts the sinkhole defaults are not applied outside ip mode.
    """
    db = tmp_path / "bl_ipmode_scope.db"
    p = Filter(
        db_path=str(db),
        blocked_domains=["blocked.com"],
        default="allow",
        deny_response="refused",
    )
    p.setup()
    assert p.deny_response_ip4 is None
    assert p.deny_response_ip6 is None


def test_pre_resolve_deny_response_drop(tmp_path):
    """Brief: deny_response='drop' returns PluginDecision(action='drop').

    Inputs:
      - blocked_domains: ['blocked.com']
      - deny_response: 'drop'

    Outputs:
      - None: Asserts drop decision.
    """
    db = tmp_path / "bl_drop.db"
    p = Filter(
        db_path=str(db),
        blocked_domains=["blocked.com"],
        default="allow",
        deny_response="drop",
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    with closing(p.conn):
        dec = p.pre_resolve("blocked.com", QTYPE.A, b"", ctx)
        assert isinstance(dec, PluginDecision)
        assert dec.action == "drop"


def test_pre_resolve_qtype_allowlist_denies_unlisted_qtypes(tmp_path):
    """Brief: allow_qtypes denies qtypes not explicitly allowed.

    Inputs:
      - allow_qtypes: ["A"]
      - deny_response: "refused"

    Outputs:
      - None: Asserts MX is denied with REFUSED and A is allowed to proceed.
    """
    db = tmp_path / "bl_qtypes_allow.db"
    p = Filter(
        db_path=str(db),
        default="allow",
        allow_qtypes=["A"],
        deny_response="refused",
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    q_mx, wire_mx = _mk_query("ok.com", "MX")

    with closing(p.conn):
        dec_mx = p.pre_resolve("ok.com", QTYPE.MX, wire_mx, ctx)
        assert isinstance(dec_mx, PluginDecision)
        assert dec_mx.action == "override"
        reply = DNSRecord.parse(dec_mx.response)
        assert reply.header.rcode == RCODE.REFUSED

        dec_a = p.pre_resolve("ok.com", QTYPE.A, b"", ctx)
        assert isinstance(dec_a, PluginDecision)
        assert dec_a.action == "skip"


def test_pre_resolve_qtype_denylist_takes_precedence(tmp_path):
    """Brief: deny_qtypes overrides allow_qtypes for conflicting entries.

    Inputs:
      - allow_qtypes: ["A", "MX"]
      - deny_qtypes: ["MX"]

    Outputs:
      - None: Asserts MX is denied and A is allowed.
    """
    db = tmp_path / "bl_qtypes_deny.db"
    p = Filter(
        db_path=str(db),
        default="allow",
        allow_qtypes=["A", "MX"],
        deny_qtypes=["MX"],
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")
    q_mx, wire_mx = _mk_query("ok.com", "MX")

    with closing(p.conn):
        dec_mx = p.pre_resolve("ok.com", QTYPE.MX, wire_mx, ctx)
        assert isinstance(dec_mx, PluginDecision)
        assert dec_mx.action == "deny"

        dec_a = p.pre_resolve("ok.com", QTYPE.A, b"", ctx)
        assert isinstance(dec_a, PluginDecision)
        assert dec_a.action == "skip"


def test_empty_blocked_keyword_does_not_match_all(tmp_path):
    """Brief: Blank blocked_keywords entries are ignored (would otherwise match all).

    Inputs:
      - blocked_keywords: ['', '  ', 'bad']

    Outputs:
      - None: Asserts only real keyword matches deny.
    """
    db = tmp_path / "bl_kw.db"
    p = Filter(
        db_path=str(db),
        default="allow",
        blocked_keywords=["", "  ", "bad"],
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    with closing(p.conn):
        assert "" not in p.blocked_keywords
        assert p.pre_resolve("good.com", QTYPE.A, b"", ctx).action == "skip"
        assert p.pre_resolve("verybad.com", QTYPE.A, b"", ctx).action == "deny"


def test_is_pattern_safe_rejects_quantified_alternation(tmp_path):
    """Brief: _is_pattern_safe rejects common ReDoS alternation shapes.

    Inputs:
      - Patterns such as '(a|aa)+' and backreferences.

    Outputs:
      - None: Asserts unsafe patterns are rejected and a simple pattern compiles.
    """
    assert Filter._is_pattern_safe("(a|aa)+") is False
    assert Filter._is_pattern_safe(r"(foo|bar){2,}") is False
    assert Filter._is_pattern_safe(r"(a+)\\1") is False
    assert Filter._is_pattern_safe(r"^ads\\.") is True

    db = tmp_path / "bl_pat.db"
    p = Filter(
        db_path=str(db),
        default="allow",
        blocked_patterns=["(a|aa)+", r"^ads\\."],
    )
    p.setup()
    with closing(p.conn):
        assert len(p.blocked_patterns) == 1
        assert p.blocked_patterns[0].pattern == r"^ads\\."


def test_pre_resolve_allow_keyword_and_pattern(tmp_path, caplog):
    """
    Brief: Allowed domain passes; keyword and regex pattern rules deny.

    Inputs:
      - blocked_keywords: ['bad']
      - blocked_patterns: ['.*\\.ads\\..*'] and an invalid '('

    Outputs:
      - None: Asserts allow for good.com, deny for verybad.com and x.ads.y
    """
    db = tmp_path / "bl.db"
    # Include an invalid regex to exercise compile error path (logged)
    p = Filter(
        db_path=str(db),
        default="allow",
        blocked_keywords=["bad"],
        blocked_patterns=["(", "ads."],
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    with closing(p.conn):
        dec_good = p.pre_resolve("good.com", QTYPE.A, b"", ctx)
        assert isinstance(dec_good, PluginDecision)
        assert dec_good.action == "skip"
        assert p.pre_resolve("verybad.com", QTYPE.A, b"", ctx).action == "deny"
        assert p.pre_resolve("x.ads.example", QTYPE.A, b"", ctx).action == "deny"


def test_load_list_from_file_and_is_allowed_and_errors(tmp_path):
    """
    Brief: load_list_from_file populates DB; invalid mode and missing file raise.

    Inputs:
      - allow file with a domain

    Outputs:
      - None: Asserts is_allowed True/False and exceptions
    """
    db = tmp_path / "bl.db"
    p = Filter(db_path=str(db), default="deny")
    p.setup()

    with closing(p.conn):
        # Write an allowlist file
        f = tmp_path / "allow.txt"
        f.write_text("# comment\n\nallow.com\n")
        p.load_list_from_file(str(f), mode="allow")
        assert p.is_allowed("allow.com") is True

        # Insert deny and verify
        p._db_insert_domain("deny.com", "config", "deny")
        assert p.is_allowed("deny.com") is False

        # Invalid mode
        with pytest.raises(ValueError):
            p.load_list_from_file(str(f), mode="INVALID")

        # Missing file
        with pytest.raises(FileNotFoundError):
            p.load_list_from_file(str(tmp_path / "missing.txt"), mode="deny")


def test_post_resolve_deny_overrides_remove_and_replace_paths(tmp_path):
    """
    Brief: Deny action takes precedence over replace; remove-only results in NXDOMAIN; replace modifies IP.

    Inputs:
      - blocked_ips: deny 1.2.3.4, remove 5.6.7.0/24, replace 9.9.9.9->127.0.0.1

    Outputs:
      - None: Asserts deny, NXDOMAIN, and override behaviors
    """
    db = tmp_path / "bl.db"
    p = Filter(
        db_path=str(db),
        blocked_ips=[
            {"ip": "1.2.3.4", "action": "deny"},
            {"ip": "5.6.7.0/24", "action": "remove"},
            {"ip": "9.9.9.9", "action": "replace", "replace_with": "127.0.0.1"},
        ],
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    with closing(p.conn):
        # Deny path (presence of a deny IP causes overall deny)
        resp = _mk_response_with_ips("ex.com", [("A", "1.2.3.4", 60), ("A", "9.9.9.9", 60)])
        dec = p.post_resolve("ex.com", QTYPE.A, resp, ctx)
        assert isinstance(dec, PluginDecision) and dec.action == "deny"

        # Remove-only path (all removed -> NXDOMAIN)
        resp2 = _mk_response_with_ips("ex.com", [("A", "5.6.7.8", 60)])
        dec2 = p.post_resolve("ex.com", QTYPE.A, resp2, ctx)
        assert isinstance(dec2, PluginDecision) and dec2.action == "deny"

        # Replace success path
        resp3 = _mk_response_with_ips("ex.com", [("A", "9.9.9.9", 60)])
        dec3 = p.post_resolve("ex.com", QTYPE.A, resp3, ctx)
        assert dec3.action == "override"
        mod = DNSRecord.parse(dec3.response)
        assert str(mod.rr[0].rdata) == "127.0.0.1"


def test_post_resolve_deny_response_servfail_for_blocked_ip(tmp_path):
    """
    Brief: deny_response='servfail' maps IP-level deny to a SERVFAIL override.

    Inputs:
      - blocked_ips: [{"ip": "1.2.3.4", "action": "deny"}]
      - deny_response: 'servfail'

    Outputs:
      - None: Asserts override response with SERVFAIL rcode.
    """
    db = tmp_path / "bl.db"
    p = Filter(
        db_path=str(db),
        blocked_ips=[{"ip": "1.2.3.4", "action": "deny"}],
        deny_response="servfail",
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    with closing(p.conn):
        resp = _mk_response_with_ips("ex.com", [("A", "1.2.3.4", 60)])
        dec = p.post_resolve("ex.com", QTYPE.A, resp, ctx)
        assert isinstance(dec, PluginDecision)
        assert dec.action == "override"
        assert dec.response is not None
        reply = DNSRecord.parse(dec.response)
        assert reply.header.rcode == RCODE.SERVFAIL


def test_post_resolve_replace_version_mismatch_and_invalid_runtime(tmp_path):
    """
    Brief: Replace with version mismatch removes the blocked RR; invalid replacement keeps record.

    Inputs:
      - blocked_ips: replace IPv6->IPv4 mismatch and a manual invalid replacement entry

    Outputs:
      - None: Asserts mismatch removes answer (deny when sole RR); invalid replace skips
    """
    db = tmp_path / "bl.db"
    ipv6 = "2001:db8::1"
    ipv4_repl = "192.0.2.1"
    p = Filter(
        db_path=str(db),
        blocked_ips=[{"ip": ipv6, "action": "replace", "replace_with": ipv4_repl}],
    )
    p.setup()
    ctx = PluginContext(client_ip="192.0.2.10")

    with closing(p.conn):
        # Version mismatch path: fail closed by removing the blocked address.
        resp = _mk_response_with_ips("ex6.com", [("AAAA", ipv6, 60)])
        dec = p.post_resolve("ex6.com", QTYPE.AAAA, resp, ctx)
        assert isinstance(dec, PluginDecision) and dec.action == "deny"

        # Invalid replacement runtime by patching config after init
        p.blocked_ips[ipaddress.ip_address("192.0.2.8")] = {
            "action": "replace",
            "replace_with": "bad!",
        }
        resp2 = _mk_response_with_ips("ex.com", [("A", "192.0.2.8", 60)])
        dec2 = p.post_resolve("ex.com", QTYPE.A, resp2, ctx)
        # Invalid replacement at runtime leads to no change and records_changed remains False => skip
        assert isinstance(dec2, PluginDecision)
        assert dec2.action == "skip"


def test_post_resolve_non_a_aaaa_and_parse_error(tmp_path):
    """
    Brief: Non-A/AAAA qtype returns None; parse error returns deterministic deny.

    Inputs:
      - qtype: MX for None; bad wire to force parse error

    Outputs:
      - None: Asserts None and deterministic deny decision.
    """
    db = tmp_path / "bl.db"
    p = Filter(db_path=str(db), blocked_ips=["1.2.3.4"], default="allow")
    plugin = p
    plugin.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    with closing(plugin.conn):
        # Non A/AAAA simply returns
        res = plugin.post_resolve("ex.com", QTYPE.MX, b"", ctx)
        assert res is None

        # Parse error returns deterministic deny action
        dec = plugin.post_resolve("ex.com", QTYPE.A, b"not-dns", ctx)
        assert dec.action == "deny"


def test_add_to_cache_and_get_ip_action(tmp_path):
    """
    Brief: add_to_cache normalizes keys and _get_ip_action finds exact and network matches.

    Inputs:
      - key: string and tuple

    Outputs:
      - None: Asserts cache bytes and actions returned
    """
    db = tmp_path / "bl.db"
    p = Filter(db_path=str(db))
    plugin = p
    plugin.setup()

    with closing(plugin.conn):
        # Cache allow and deny decisions using different key forms
        plugin.add_to_cache("Example.COM.", True)
        assert plugin._domain_cache.get(("example.com", 0)) == b"1"
        plugin.add_to_cache(("test.com", 0), False)
        assert plugin._domain_cache.get(("test.com", 0)) == b"0"

        # _get_ip_action checks exact then networks
        plugin.blocked_ips[ipaddress.ip_address("1.2.3.4")] = {"action": "deny"}
        plugin.blocked_networks[ipaddress.ip_network("10.0.0.0/8")] = {"action": "remove"}
        plugin._rebuild_blocked_network_index()
        assert plugin._get_ip_action(ipaddress.ip_address("1.2.3.4"))["action"] == "deny"
        assert plugin._get_ip_action(ipaddress.ip_address("10.1.2.3"))["action"] == "remove"
        # Non-matching IP returns None
        assert plugin._get_ip_action(ipaddress.ip_address("192.0.2.1")) is None


def test_init_files_and_invalid_ips_and_actions(tmp_path):
    """
    Brief: Initialization loads allow/block files and handles invalid IP configs.

    Inputs:
      - allowed_domains_files, blocked_domains_files, blocked_ips entries with invalid formats/actions

    Outputs:
      - None: Asserts is_allowed for files and deny default on unknown action
    """
    allowf = tmp_path / "allow.txt"
    blockf = tmp_path / "block.txt"
    allowf.write_text("fromfile-allow.com\n")
    blockf.write_text("fromfile-block.com\n")

    p = Filter(
        db_path=str(tmp_path / "bl.db"),
        default="allow",
        allowed_domains_files=[str(allowf)],
        blocked_domains_files=[str(blockf)],
        blocked_ips=[
            123,  # invalid entry format
            {"ip": "1.1.1.1", "action": "UNKNOWN"},  # defaults to deny
            {"ip": "not-an-ip"},  # invalid ip
            {
                "ip": "10.0.0.0/8",
                "action": "replace",
                "replace_with": "127.0.0.1",
            },  # network replace
            {"ip": "2.2.2.2", "action": "replace"},  # missing replace_with
            {
                "ip": "3.3.3.3",
                "action": "replace",
                "replace_with": "bad",
            },  # invalid replacement
        ],
    )
    plugin = p
    plugin.setup()

    with closing(plugin.conn):
        assert plugin.is_allowed("fromfile-allow.com") is True
        # Default allow overridden by explicit deny entry from block file
        assert plugin.is_allowed("fromfile-block.com") is False

        # Unknown action defaults to deny
        ctx = PluginContext(client_ip="1.2.3.4")
        resp = _mk_response_with_ips("x.com", [("A", "1.1.1.1", 60)])
        dec = plugin.post_resolve("x.com", QTYPE.A, resp, ctx)
        assert isinstance(dec, PluginDecision) and dec.action == "deny"


def test_post_resolve_aaaa_replace_and_mixed_records(tmp_path):
    """
    Brief: AAAA replacement works and non-A/AAAA records are preserved.

    Inputs:
      - blocked_ips: replace IPv6 with IPv6

    Outputs:
      - None: Asserts override with AAAA changed and TXT present
    """
    p = Filter(
        db_path=str(tmp_path / "bl.db"),
        blocked_ips=[{"ip": "2001:db8::2", "action": "replace", "replace_with": "2001:db8::3"}],
    )
    plugin = p
    plugin.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    # Build response with AAAA and a TXT record
    q = DNSRecord.question("mix.com", "AAAA")
    r = q.reply()
    r.add_answer(RR("mix.com", QTYPE.AAAA, rdata=AAAA("2001:db8::2"), ttl=60))
    r.add_answer(RR("mix.com", QTYPE.TXT, rdata=TXT("hello"), ttl=60))

    with closing(plugin.conn):
        dec = plugin.post_resolve("mix.com", QTYPE.AAAA, r.pack(), ctx)
        assert dec.action == "override"
        mod = DNSRecord.parse(dec.response)
        # First answer replaced
        assert str(mod.rr[0].rdata) == "2001:db8::3"
        # Second record (TXT) preserved
        assert mod.rr[1].rtype == QTYPE.TXT


def test_post_resolve_none_when_no_rules(tmp_path):
    """
    Brief: Returns None when no IP rules configured.

    Inputs:
      - none

    Outputs:
      - None: Asserts None decision
    """
    p = Filter(db_path=str(tmp_path / "bl.db"))
    plugin = p
    plugin.setup()
    ctx = PluginContext(client_ip="1.2.3.4")
    resp = _mk_response_with_ips("ex.com", [("A", "8.8.8.8", 60)])

    with closing(plugin.conn):
        dec = plugin.post_resolve("ex.com", QTYPE.A, resp, ctx)
        assert isinstance(dec, PluginDecision)
        assert dec.action == "skip"


def test_add_to_cache_error_logs(tmp_path, monkeypatch, caplog):
    """
    Brief: add_to_cache logs a warning when cache set raises.

    Inputs:
      - monkeypatch: patch FoghornTTLCache.set to raise

    Outputs:
      - None: Asserts warning logged
    """
    p = Filter(db_path=str(tmp_path / "bl.db"))
    plugin = p
    plugin.setup()
    caplog.set_level("WARNING")

    def boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(plugin._domain_cache, "set", boom)

    with closing(plugin.conn):
        plugin.add_to_cache("x.com", True)
        assert any("exception adding to cache" in r.getMessage() for r in caplog.records)


def test_pre_resolve_cached_allow_returns_none(tmp_path):
    """
    Brief: Cached allow decision is respected.

    Inputs:
      - Cache contains (domain, 0): b"1"

    Outputs:
      - None: Asserts pre_resolve returns None
    """
    p = Filter(db_path=str(tmp_path / "bl.db"), default="deny")
    plugin = p
    plugin.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    with closing(plugin.conn):
        plugin.add_to_cache(("cached.com", 0), True)
        dec = plugin.pre_resolve("cached.com", QTYPE.A, b"", ctx)
        assert isinstance(dec, PluginDecision)
        assert dec.action == "skip"


def test_post_resolve_pack_failure_returns_deny(tmp_path, monkeypatch):
    """
    Brief: If packing modified response fails, plugin returns deny.

    Inputs:
      - monkeypatch: make DNSRecord.pack raise

    Outputs:
      - None: Asserts deny decision
    """
    plugin = Filter(
        db_path=str(tmp_path / "bl.db"),
        blocked_ips=[{"ip": "9.9.9.9", "action": "replace", "replace_with": "127.0.0.1"}],
    )
    plugin.setup()
    ctx = PluginContext(client_ip="1.2.3.4")
    resp = _mk_response_with_ips("ex.com", [("A", "9.9.9.9", 60)])

    # Force DNSRecord.pack to raise when called
    original_pack = DNSRecord.pack

    def raise_pack(self):
        raise RuntimeError("pack-fail")

    monkeypatch.setattr(DNSRecord, "pack", raise_pack)

    with closing(plugin.conn):
        dec = plugin.post_resolve("ex.com", QTYPE.A, resp, ctx)
        assert isinstance(dec, PluginDecision) and dec.action == "deny"

    # Restore pack to avoid side-effects
    monkeypatch.setattr(DNSRecord, "pack", original_pack)


def test_post_resolve_unknown_action_runtime_returns_none(tmp_path):
    """Brief: Unknown action at runtime results in keeping record and no changes.

    Inputs:
      - blocked_ips: patched with unsupported action.

    Outputs:
      - None: Asserts decision is None.
    """
    p = Filter(db_path=str(tmp_path / "bl.db"))
    plugin = p
    plugin.setup()
    # Patch with a rule that uses an unknown action (bypassing init normalization)
    import ipaddress as _ip

    plugin.blocked_ips[_ip.ip_address("11.22.33.44")] = {"action": "weird"}
    ctx = PluginContext(client_ip="1.2.3.4")
    resp = _mk_response_with_ips("ex.com", [("A", "11.22.33.44", 60)])

    with closing(plugin.conn):
        dec = plugin.post_resolve("ex.com", QTYPE.A, resp, ctx)
        assert isinstance(dec, PluginDecision)
        assert dec.action == "skip"


def test_post_resolve_unmatched_and_non_ip_records(tmp_path):
    """Brief: IPs without rules and malformed A records are preserved without changes.

    Inputs:
      - tmp_path: temporary directory.

    Outputs:
      - None: Asserts post_resolve returns None while exercising 404–406 paths.
    """

    db = tmp_path / "bl.db"
    plugin = Filter(db_path=str(db), blocked_ips=["1.2.3.4"])
    plugin.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    with closing(plugin.conn):
        # Case 1: A record for an IP with no configured action exercises the
        # "no action_config" branch, appending to modified_records without changes.
        resp1 = _mk_response_with_ips("ex.com", [("A", "8.8.8.8", 60)])
        dec1 = plugin.post_resolve("ex.com", QTYPE.A, resp1, ctx)
        assert isinstance(dec1, PluginDecision)
        assert dec1.action == "skip"

        # Case 2: Malformed A record rdata that cannot be parsed as an IP exercises
        # the ValueError handler and keeps the record.
        q = DNSRecord.question("weird.com", "A")
        r = q.reply()
        r.add_answer(RR("weird.com", QTYPE.A, rdata=TXT("not-an-ip"), ttl=60))
        dec2 = plugin.post_resolve("weird.com", QTYPE.A, r.pack(), ctx)
        assert isinstance(dec2, PluginDecision)
        assert dec2.action == "skip"


def test_glob_expansion_for_allowed_and_blocked_domain_files(tmp_path):
    """
    Brief: Glob patterns in allowed_domains_files and blocked_domains_files are expanded to load multiple files.

    Inputs:
      - allowed_domains_files: glob pattern matching multiple files
      - blocked_domains_files: glob pattern matching multiple files

    Outputs:
      - None: Asserts domains from expanded files are correctly allowed/denied
    """
    # Create directories and files
    allow_dir = tmp_path / "allows"
    allow_dir.mkdir()
    block_dir = tmp_path / "blocks"
    block_dir.mkdir()

    # Create allow files
    (allow_dir / "allow1.txt").write_text("allow1.com\n")
    (allow_dir / "allow2.txt").write_text("allow2.com\n")

    # Create block files
    (block_dir / "block1.txt").write_text("block1.com\n")
    (block_dir / "block2.txt").write_text("block2.com\n")

    p = Filter(
        db_path=str(tmp_path / "bl.db"),
        default="deny",
        allowed_domains_files=[str(allow_dir / "*.txt")],
        blocked_domains_files=[str(block_dir / "*.txt")],
    )
    plugin = p
    plugin.setup()

    with closing(plugin.conn):
        # Check that domains from allow files are allowed
        assert plugin.is_allowed("allow1.com") is True
        assert plugin.is_allowed("allow2.com") is True

        # Check that domains from block files are denied
        assert plugin.is_allowed("block1.com") is False
        assert plugin.is_allowed("block2.com") is False

        # Check default deny for unknown domains
        assert plugin.is_allowed("unknown.com") is False


def test_legacy_file_keys_are_ignored_when_new_keys_used(tmp_path):
    """Brief: Legacy blocklist_files/allowlist_files keys are ignored when new *_domains_files are present.

    Inputs:
      - tmp_path: temporary directory.

    Outputs:
      - None: Asserts that invalid legacy file paths do not affect behavior when
        allowed_domains_files/blocked_domains_files are configured.
    """
    allowf = tmp_path / "allow-legacy.txt"
    blockf = tmp_path / "block-legacy.txt"
    allowf.write_text("allow-legacy.com\n")
    blockf.write_text("block-legacy.com\n")

    # blocklist_files / allowlist_files are not part of the public schema
    # anymore; when passed directly to the plugin they should be ignored
    # entirely rather than causing migration errors or file lookups.
    p = Filter(
        db_path=str(tmp_path / "bl_legacy_ignored.db"),
        # Deliberately bogus legacy paths: if these were ever used, FileNotFoundError
        # would be raised by _expand_globs.
        blocklist_files=["./definitely/missing-block.txt"],
        allowlist_files=["./definitely/missing-allow.txt"],
        # New-style configuration actually used for loading.
        allowed_domains_files=[str(allowf)],
        blocked_domains_files=[str(blockf)],
        default="deny",
    )
    plugin = p
    plugin.setup()

    with closing(plugin.conn):
        assert plugin.is_allowed("allow-legacy.com") is True
        assert plugin.is_allowed("block-legacy.com") is False


def test_multiple_filter_instances_use_isolated_dbs_by_default(tmp_path):
    """Brief: Instances do not share state when using per-instance cache overrides.

    Inputs:
      - tmp_path: temporary directory (unused, kept for symmetry with other tests).

    Outputs:
      - None: Asserts that two Filter instances block only their own domains.
    """
    # First plugin blocks p1-block.com only.
    p1 = Filter(
        default="allow",
        blocked_domains=["p1-block.com"],
        cache=InMemoryTTLCache(),
    )
    p1.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    # Second plugin blocks p2-block.com only.
    p2 = Filter(
        default="allow",
        blocked_domains=["p2-block.com"],
        cache=InMemoryTTLCache(),
    )
    p2.setup()

    # p1 sees its own blocked domain but not p2's.
    dec1 = p1.pre_resolve("p1-block.com", QTYPE.A, b"", ctx)
    assert isinstance(dec1, PluginDecision)
    assert dec1.action == "deny"
    assert p1.pre_resolve("p2-block.com", QTYPE.A, b"", ctx).action == "skip"

    # p2 sees its own blocked domain but not p1's.
    dec2 = p2.pre_resolve("p2-block.com", QTYPE.A, b"", ctx)
    assert isinstance(dec2, PluginDecision)
    assert dec2.action == "deny"
    assert p2.pre_resolve("p1-block.com", QTYPE.A, b"", ctx).action == "skip"


def test_multiple_filter_instances_do_not_leak_pre_resolve_cache_decisions(tmp_path):
    """Brief: Shared cache backend does not leak allow decisions across Filter instances.

    Inputs:
      - Shared in-memory cache passed to both filter instances.
      - PTR query from the targeted Plex client IP.

    Outputs:
      - None: Asserts plex_ptr denies regardless of whether malware_and_ads runs first.
    """
    shared_cache = InMemoryTTLCache()

    malware_and_ads = Filter(
        name="malware_and_ads",
        db_path=str(tmp_path / "malware_and_ads.db"),
        default="allow",
        cache=shared_cache,
    )
    malware_and_ads.setup()

    plex_ptr = Filter(
        name="plex_ptr",
        db_path=str(tmp_path / "plex_ptr.db"),
        default="deny",
        cache=shared_cache,
        targets={"ips": ["192.168.88.135"], "qtypes": ["PTR"]},
    )
    plex_ptr.setup()

    ctx = PluginContext(client_ip="192.168.88.135")
    ptr_name = "135.88.168.192.in-addr.arpa"

    with closing(malware_and_ads.conn), closing(plex_ptr.conn):
        # Baseline: plex_ptr first should deny.
        baseline_decision = plex_ptr.pre_resolve(ptr_name, QTYPE.PTR, b"", ctx)
        assert isinstance(baseline_decision, PluginDecision)
        assert baseline_decision.action == "deny"

        # Regression case: malware_and_ads runs first and allows the query.
        allow_decision = malware_and_ads.pre_resolve(ptr_name, QTYPE.PTR, b"", ctx)
        assert isinstance(allow_decision, PluginDecision)
        assert allow_decision.action == "skip"

        # plex_ptr must still deny after the earlier allow from malware_and_ads.
        post_allow_decision = plex_ptr.pre_resolve(ptr_name, QTYPE.PTR, b"", ctx)
        assert isinstance(post_allow_decision, PluginDecision)
        assert post_allow_decision.action == "deny"


def test_get_config_model_returns_filter_config():
    """Brief: get_config_model returns the FilterConfig model class.

    Inputs:
      - None

    Outputs:
      - None: Asserts returned model is FilterConfig.
    """
    assert Filter.get_config_model() is FilterConfig


def test_setup_invalid_deny_response_defaults_to_nxdomain(tmp_path, caplog):
    """Brief: Unknown deny_response during setup falls back to 'nxdomain'.

    Inputs:
      - tmp_path/caplog fixtures.

    Outputs:
      - None: Asserts deny_response is normalized and warning logged.
    """
    db = tmp_path / "bl_invalid.db"
    p = Filter(db_path=str(db), deny_response="WEIRD", blocked_domains=["blocked.com"])
    caplog.set_level("WARNING")
    p.setup()

    with closing(p.conn):
        assert p.deny_response == "nxdomain"
        assert any("unknown deny_response" in r.getMessage() for r in caplog.records)


def test_inline_allowlist_inserted_via_setup(tmp_path):
    """Brief: Inline allowed_domains entries are inserted into the DB.

    Inputs:
      - tmp_path fixture.

    Outputs:
      - None: Asserts is_allowed honors inline allowed_domains.
    """
    db = tmp_path / "bl_allow_inline.db"
    p = Filter(db_path=str(db), default="deny", allowed_domains=["inline-allow.com"])
    p.setup()

    with closing(p.conn):
        assert p.is_allowed("inline-allow.com") is True
        assert p.is_allowed("unknown-inline.com") is False


def test_pre_and_post_resolve_skip_when_not_target(tmp_path, monkeypatch):
    """Brief: pre_resolve and post_resolve short-circuit when targets() is False.

    Inputs:
      - tmp_path/monkeypatch fixtures.

    Outputs:
      - None: Asserts both hooks return None when not targeting the client.
    """
    db = tmp_path / "bl_targets.db"
    p = Filter(db_path=str(db), blocked_domains=["blocked.com"], blocked_ips=["1.2.3.4"])
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")
    monkeypatch.setattr(p, "targets", lambda _ctx: False)

    resp = _mk_response_with_ips("ex.com", [("A", "1.2.3.4", 60)])

    with closing(p.conn):
        assert p.pre_resolve("blocked.com", QTYPE.A, b"", ctx) is None
        assert p.post_resolve("ex.com", QTYPE.A, resp, ctx) is None


def test_pre_resolve_deny_response_servfail_and_noerror_empty(tmp_path):
    """Brief: deny_response 'servfail' and 'noerror_empty' build correct overrides.

    Inputs:
      - tmp_path fixture.

    Outputs:
      - None: Asserts rcode values and empty answers for noerror_empty.
    """
    db1 = tmp_path / "bl_servfail.db"
    p1 = Filter(
        db_path=str(db1),
        blocked_domains=["blocked.com"],
        default="allow",
        deny_response="servfail",
    )
    p1.setup()
    ctx = PluginContext(client_ip="1.2.3.4")
    q1, wire1 = _mk_query("blocked.com", "A")

    with closing(p1.conn):
        dec1 = p1.pre_resolve("blocked.com", QTYPE.A, wire1, ctx)
        assert isinstance(dec1, PluginDecision)
        assert dec1.action == "override"
        reply1 = DNSRecord.parse(dec1.response)
        assert reply1.header.rcode == RCODE.SERVFAIL

    db2 = tmp_path / "bl_noerror.db"
    p2 = Filter(
        db_path=str(db2),
        blocked_domains=["blocked.com"],
        default="allow",
        deny_response="noerror_empty",
    )
    p2.setup()
    q2, wire2 = _mk_query("blocked.com", "A")

    with closing(p2.conn):
        dec2 = p2.pre_resolve("blocked.com", QTYPE.A, wire2, ctx)
        assert isinstance(dec2, PluginDecision)
        assert dec2.action == "override"
        reply2 = DNSRecord.parse(dec2.response)
        assert reply2.header.rcode == RCODE.NOERROR
        assert not reply2.rr


def test_pre_resolve_ip_mode_for_aaaa_and_other_qtypes(tmp_path):
    """Brief: deny_response='ip' supports AAAA answers and fallback for other qtypes.

    Inputs:
      - tmp_path fixture.

    Outputs:
      - None: Asserts AAAA override and fallback deny mode for non-A/AAAA qtypes.
    """
    db = tmp_path / "bl_ipmode.db"
    p = Filter(
        db_path=str(db),
        blocked_domains=["blocked.com"],
        default="allow",
        ttl=123,
        deny_response="ip",
        deny_response_ip4="192.0.2.55",
        deny_response_ip6="2001:db8::55",
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    q6, wire6 = _mk_query("blocked.com", "AAAA")
    qtxt, wiretxt = _mk_query("blocked.com", "TXT")

    with closing(p.conn):
        dec6 = p.pre_resolve("blocked.com", QTYPE.AAAA, wire6, ctx)
        assert isinstance(dec6, PluginDecision)
        assert dec6.action == "override"
        rep6 = DNSRecord.parse(dec6.response)
        aaaa_rrs = [rr for rr in rep6.rr if rr.rtype == QTYPE.AAAA]
        assert aaaa_rrs
        assert aaaa_rrs[0].ttl == 123
        assert str(aaaa_rrs[0].rdata) == "2001:db8::55"

        dec_txt = p.pre_resolve("blocked.com", QTYPE.TXT, wiretxt, ctx)
        assert isinstance(dec_txt, PluginDecision)
        assert dec_txt.action == "deny"


def test_pre_resolve_rejects_unsafe_regex_patterns(tmp_path):
    """Brief: Unsafe blocked_patterns are rejected during setup.

    Inputs:
      - blocked_patterns containing catastrophic-style regex.
    Outputs:
      - None: Asserts unsafe pattern is skipped while safe pattern still applies.
    """
    db = tmp_path / "bl_unsafe_regex.db"
    p = Filter(
        db_path=str(db),
        default="allow",
        blocked_patterns=["(a+)+$", "^safe\\."],
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")

    with closing(p.conn):
        assert p.pre_resolve("safe.example", QTYPE.A, b"", ctx).action == "deny"
        assert p.pre_resolve("aaaa.example", QTYPE.A, b"", ctx).action == "skip"


def test_is_allowed_uses_single_query_and_respects_suffix_priority(tmp_path, monkeypatch):
    """Brief: is_allowed uses one DB query while preserving most-specific suffix semantics.

    Inputs:
      - allow for example.com; deny for sub.example.com.
    Outputs:
      - None: Asserts one SQL round-trip and most-specific match behavior.
    """
    db = tmp_path / "bl_is_allowed.db"
    p = Filter(db_path=str(db), default="deny")
    p.setup()

    with closing(p.conn):
        p._db_insert_domain("example.com", "config", "allow")
        p._db_insert_domain("sub.example.com", "config", "deny")
        p.conn.commit()

        execute_calls = {"count": 0}
        original_conn = p.conn

        class _ConnWrapper:
            def __init__(self, inner):
                self._inner = inner

            def execute(self, *args, **kwargs):
                execute_calls["count"] += 1
                return self._inner.execute(*args, **kwargs)

        monkeypatch.setattr(p, "conn", _ConnWrapper(original_conn))

        assert p.is_allowed("sub.example.com") is False
        assert execute_calls["count"] == 1


def test_build_deny_decision_pre_unknown_mode_defaults_to_deny(tmp_path):
    """Brief: _build_deny_decision_pre falls back to deny for unknown modes.

    Inputs:
      - tmp_path fixture.

    Outputs:
      - None: Asserts PluginDecision(action='deny').
    """
    db = tmp_path / "bl_unknown_pre.db"
    p = Filter(db_path=str(db))
    p.setup()
    p.deny_response = "weird-mode"
    ctx = PluginContext(client_ip="1.2.3.4")
    q, wire = _mk_query("ex.com", "A")

    with closing(p.conn):
        dec = p._build_deny_decision_pre("ex.com", QTYPE.A, wire, ctx)
        assert isinstance(dec, PluginDecision)
        assert dec.action == "deny"


def test_post_resolve_deny_response_refused_and_noerror_empty(tmp_path):
    """Brief: deny_response 'refused' and 'noerror_empty' map to correct post-resolve rcodes.

    Inputs:
      - tmp_path fixture.

    Outputs:
      - None: Asserts REFUSED and NOERROR/empty answers.
    """
    db1 = tmp_path / "bl_post_refused.db"
    p1 = Filter(
        db_path=str(db1),
        blocked_ips=[{"ip": "1.2.3.4", "action": "deny"}],
        deny_response="refused",
    )
    p1.setup()
    ctx = PluginContext(client_ip="1.2.3.4")
    resp = _mk_response_with_ips("ex.com", [("A", "1.2.3.4", 60)])

    with closing(p1.conn):
        dec1 = p1.post_resolve("ex.com", QTYPE.A, resp, ctx)
        assert isinstance(dec1, PluginDecision)
        assert dec1.action == "override"
        rep1 = DNSRecord.parse(dec1.response)
        assert rep1.header.rcode == RCODE.REFUSED

    db2 = tmp_path / "bl_post_noerror.db"
    p2 = Filter(
        db_path=str(db2),
        blocked_ips=[{"ip": "1.2.3.4", "action": "deny"}],
        deny_response="noerror_empty",
    )
    p2.setup()

    with closing(p2.conn):
        dec2 = p2.post_resolve("ex.com", QTYPE.A, resp, ctx)
        assert isinstance(dec2, PluginDecision)
        assert dec2.action == "override"
        rep2 = DNSRecord.parse(dec2.response)
        assert rep2.header.rcode == RCODE.NOERROR
        assert not rep2.rr


def test_post_resolve_deny_response_drop(tmp_path):
    """Brief: deny_response='drop' returns PluginDecision(action='drop') post-resolve.

    Inputs:
      - blocked_ips: [{'ip': '1.2.3.4', 'action': 'deny'}]
      - deny_response: 'drop'

    Outputs:
      - None: Asserts drop decision.
    """
    db = tmp_path / "bl_post_drop.db"
    p = Filter(
        db_path=str(db),
        blocked_ips=[{"ip": "1.2.3.4", "action": "deny"}],
        deny_response="drop",
    )
    p.setup()
    ctx = PluginContext(client_ip="1.2.3.4")
    resp = _mk_response_with_ips("ex.com", [("A", "1.2.3.4", 60)])

    with closing(p.conn):
        dec = p.post_resolve("ex.com", QTYPE.A, resp, ctx)
        assert isinstance(dec, PluginDecision)
        assert dec.action == "drop"


def test_build_deny_decision_post_unknown_mode_defaults_to_deny(tmp_path):
    """Brief: _build_deny_decision_post falls back to deny for unknown modes.

    Inputs:
      - tmp_path fixture.

    Outputs:
      - None: Asserts PluginDecision(action='deny').
    """
    db = tmp_path / "bl_unknown_post.db"
    p = Filter(
        db_path=str(db),
        blocked_ips=[{"ip": "1.2.3.4", "action": "deny"}],
        deny_response="refused",
    )
    p.setup()
    p.deny_response = "unknown-post"
    ctx = PluginContext(client_ip="1.2.3.4")
    resp = _mk_response_with_ips("ex.com", [("A", "1.2.3.4", 60)])

    with closing(p.conn):
        dec = p.post_resolve("ex.com", QTYPE.A, resp, ctx)
        assert isinstance(dec, PluginDecision)
        assert dec.action == "deny"


def test_filter_admin_ui_descriptor_and_snapshot(tmp_path):
    """
    Brief: Descriptor and snapshot expose the admin summary for Filter.

    Inputs:
      - None

    Outputs:
      - None: Asserts descriptor keys and snapshot summary counts.
    """
    db = tmp_path / "bl_admin.db"
    p = Filter(
        db_path=str(db),
        default="allow",
        deny_response="refused",
        ttl=120,
        timezone="Europe/Warsaw",
        blocked_domains=["bad.example"],
        allowed_domains=["good.example"],
        blocked_patterns=[r"\.ads\."],
        blocked_keywords=["malware"],
        blocked_ips=["192.0.2.1", "198.51.100.0/24"],
    )
    p.setup()
    p.name = "malware_and_ads"

    pages = p.get_admin_pages()
    assert len(pages) == 1
    assert pages[0].slug == "filter"
    assert pages[0].title == "Filter"
    assert pages[0].kind == "filter"

    descriptor = p.get_admin_ui_descriptor()
    assert descriptor["name"] == "malware_and_ads"
    assert descriptor["kind"] == "filter"
    assert descriptor["title"] == "Filter (malware_and_ads)"
    assert descriptor["order"] == 78
    assert descriptor["endpoints"]["snapshot"] == "/api/v1/plugins/malware_and_ads/snapshot"
    sections = descriptor["layout"]["sections"]
    assert sections[0]["id"] == "summary"
    assert sections[0]["type"] == "kv"
    assert sections[0]["path"] == "summary"

    snapshot = p.get_http_snapshot()
    summary = snapshot["summary"]
    assert summary["default"] == "allow"
    assert summary["deny_response"] == "refused"
    assert summary["ttl"] == 120
    assert summary["timezone"] == "Europe/Warsaw"
    assert summary["blocked_domains"] == 1
    assert summary["allowed_domains"] == 1
    assert summary["blocked_patterns"] == 1
    assert summary["blocked_keywords"] == 1
    assert summary["blocked_ips"] == 1
    assert summary["blocked_networks"] == 1
    assert summary["time_rules"] == 0

    with closing(p.conn):
        pass
