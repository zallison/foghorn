"""
Brief: Additional unit tests for foghorn.servers.server helper functions/branches.

Inputs:
  - None

Outputs:
  - None
"""

from dnslib import QTYPE, DNSRecord

import foghorn.servers.server as server_mod
from foghorn.servers.server_response_utils import compute_effective_ttl
from foghorn.servers.udp_server import _set_response_id


def test_compute_effective_ttl_exception_returns_floor():
    """
    Brief: Passing a non-DNSRecord object falls back to min_cache_ttl.

    Inputs:
      - resp: object missing attributes

    Outputs:
      - None: Asserts floor returned
    """

    class Bad:
        pass

    assert compute_effective_ttl(Bad(), 42) == 42


def test_set_response_id_exception_returns_original():
    """
    Brief: Non-bytes input triggers exception and returns original value.

    Inputs:
      - wire: None

    Outputs:
      - None: Asserts original (None) returned
    """
    assert _set_response_id(None, 1) is None


def test_send_query_with_failover_parse_exception_then_ok(monkeypatch):
    """Brief: Parse error on one upstream triggers failover to the next.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None.

    Notes:
      - This test uses a real dnslib DNSRecord so response validation (TXID and
        question echo) is exercised.
    """

    q = DNSRecord.question("parse-failover.example", "A")
    good_wire = q.reply().pack()

    calls = {"n": 0}

    def fake_udp_query(host, port, query_bytes, timeout_ms=0):  # noqa: ARG001
        calls["n"] += 1
        if calls["n"] == 1:
            return b"not-a-dns-packet"
        return good_wire

    import foghorn.servers.transports.udp as udp_mod

    monkeypatch.setattr(udp_mod, "udp_query", fake_udp_query)

    resp, used, reason = server_mod.send_query_with_failover(
        q,
        upstreams=[
            {"host": "bad", "port": 53, "transport": "udp"},
            {"host": "ok", "port": 53, "transport": "udp"},
        ],
        timeout_ms=100,
        qname="parse-failover.example",
        qtype=QTYPE.A,
    )

    assert reason == "ok"
    assert used is not None and used.get("host") == "ok"
    assert resp == good_wire
