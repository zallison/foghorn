"""
Brief: Exercises EDNS ensure logic for the shared runtime state and core
resolver paths.

Inputs:
  - None

Outputs:
  - None
"""

from dnslib import QTYPE, DNSRecord

import foghorn.servers.server as srv_mod
from foghorn.plugins.resolve import base as plugin_base
from foghorn.servers.dns_runtime_state import DNSRuntimeState
from foghorn.servers.server import resolve_query_bytes


def test_resolve_passthrough_dnssec_mode_does_not_crash(monkeypatch, set_runtime_snapshot):
    # Ensure dnssec_mode=passthrough does not crash the resolver pipeline even
    # when the upstream reply carries no EDNS/DNSSEC records.
    q = DNSRecord.question("example.com", "A")
    ok = q.reply().pack()

    def fake_send(
        req, upstreams, timeout_ms, qname, qtype, max_concurrent=None, on_attempt_result=None
    ):
        return ok, {"host": "1.1.1.1", "port": 53}, "ok"

    monkeypatch.setattr(srv_mod, "send_query_with_failover", fake_send)

    # Ensure at least one upstream so the pipeline does not SERVFAIL early
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        dnssec_mode="passthrough",
        edns_udp_payload=1232,
    )

    # Execute; should not crash even if EDNS handling misbehaves internally
    resp = resolve_query_bytes(q.pack(), "127.0.0.1")
    assert resp


def test_ensure_edns_does_not_add_opt_when_missing():
    """Brief: _ensure_edns does not add OPT when the client omits EDNS.

    Inputs:
      - None

    Outputs:
      - None; asserts no OPT is added without client EDNS.
    """

    class _Shim:
        cache = plugin_base.DNS_CACHE
        min_cache_ttl = 60
        dnssec_mode = "ignore"
        edns_udp_payload = 1600

        def _ensure_edns(self, req):
            return DNSRuntimeState._ensure_edns(self, req)

    # Case 1: dnssec_mode=ignore -> no OPT added
    q1 = DNSRecord.question("opt-add-ignore.example", "A")
    s1 = _Shim()
    s1.dnssec_mode = "ignore"
    assert not q1.ar
    s1._ensure_edns(q1)
    opts = [rr for rr in (q1.ar or []) if rr.rtype == QTYPE.OPT]
    assert len(opts) == 0

    # Case 2: dnssec_mode=validate -> still no OPT added
    q2 = DNSRecord.question("opt-add-validate.example", "A")
    s2 = _Shim()
    s2.dnssec_mode = "validate"
    s2._ensure_edns(q2)
    opts2 = [rr for rr in (q2.ar or []) if rr.rtype == QTYPE.OPT]
    assert len(opts2) == 0


def test_ensure_edns_respects_client_payload_and_clamps_to_server_max():
    """Brief: _ensure_edns mirrors client UDP payload, clamped by edns_udp_payload.

    Inputs:
      - None

    Outputs:
      - None; asserts resulting OPT rclass is min(client_payload, server_max).
    """

    class _Shim:
        cache = plugin_base.DNS_CACHE
        min_cache_ttl = 60
        dnssec_mode = "ignore"
        edns_udp_payload = 1600

        def _ensure_edns(self, req):
            return DNSRuntimeState._ensure_edns(self, req)

    from dnslib import EDNS0 as _EDNS0

    # Client advertises a larger payload than server_max; we should clamp.
    q = DNSRecord.question("opt-clamp.example", "A")
    q.add_ar(_EDNS0(udp_len=4096))

    s = _Shim()
    s._ensure_edns(q)
    opts = [rr for rr in (q.ar or []) if rr.rtype == QTYPE.OPT]
    assert len(opts) == 1
    opt = opts[0]
    assert int(opt.rclass) == s.edns_udp_payload
    # DO bit remains cleared in ignore mode.
    assert (int(getattr(opt, "ttl", 0)) & 0x8000) == 0
