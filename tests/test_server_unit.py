"""
Brief: Focused unit tests for foghorn.servers.server helpers to ensure coverage.

Inputs:
  - None

Outputs:
  - None
"""

import threading
from dnslib import QTYPE, RCODE, RR, A, DNSRecord

import foghorn.servers.server as srv_mod
from foghorn.plugins.cache.in_memory_ttl import InMemoryTTLCache
from foghorn.plugins.resolve import base as plugin_base
from foghorn.servers.server import resolve_query_bytes, send_query_with_failover
from foghorn.servers.server_response_utils import compute_effective_ttl
from foghorn.servers.udp_server import _set_response_id


def test_set_response_id_rewrites_first_two_bytes():
    """
    Brief: _set_response_id replaces the first two bytes with the request ID.

    Inputs:
      - wire: bytes of DNS response
      - req_id: integer ID to set

    Outputs:
      - None: Asserts bytes[0:2] equal to req_id
    """
    wire = b"\x12\x34restofpacket"
    out = _set_response_id(wire, 0xBEEF)
    assert out[:2] == bytes([0xBE, 0xEF])
    assert out[2:] == b"restofpacket"


def test_set_response_id_short_wire_returns_unchanged():
    """
    Brief: _set_response_id returns original when wire shorter than 2 bytes.

    Inputs:
      - wire: one-byte bytes object

    Outputs:
      - None: Asserts same object content
    """
    wire = b"\x00"
    out = _set_response_id(wire, 0x1234)
    assert out == wire


def test_compute_effective_ttl_noerror_with_answers_uses_min_floor():
    """
    Brief: compute_effective_ttl applies min floor across answers.

    Inputs:
      - resp: DNSRecord with two answers of TTL 30 and 120
      - min_cache_ttl: 60

    Outputs:
      - None: Asserts effective ttl = max(min(answer.ttl), floor)
    """
    q = DNSRecord.question("example.com", "A")
    resp = q.reply()
    resp.add_answer(RR("example.com", QTYPE.A, rdata=A("1.2.3.4"), ttl=30))
    resp.add_answer(RR("example.com", QTYPE.A, rdata=A("2.3.4.5"), ttl=120))
    ttl = compute_effective_ttl(resp, 60)
    assert ttl == 60


def test_compute_effective_ttl_non_noerror_or_no_answers_returns_floor():
    """
    Brief: compute_effective_ttl returns floor for NXDOMAIN or no answers.

    Inputs:
      - resp: DNSRecord with NXDOMAIN

    Outputs:
      - None: Asserts floor returned
    """
    q = DNSRecord.question("example.com", "A")
    resp = q.reply()
    resp.header.rcode = RCODE.NXDOMAIN
    assert compute_effective_ttl(resp, 50) == 50


def test_send_query_with_failover_parsing_and_servfail_failover(monkeypatch):
    """Brief: Failover skips SERVFAIL and parse errors, succeeds on next upstream.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None.

    Notes:
      - Uses real dnslib packets so response validation (TXID/question echo)
        is exercised.
    """

    qname = "example.com"
    q = DNSRecord.question(qname, "A")

    servfail = q.reply()
    servfail.header.rcode = RCODE.SERVFAIL
    servfail_wire = servfail.pack()

    ok = q.reply()
    ok.header.rcode = RCODE.NOERROR
    ok_wire = ok.pack()

    calls = {"n": 0}

    def fake_udp_query(host, port, query_bytes, timeout_ms=0):  # noqa: ARG001
        calls["n"] += 1
        if host == "bad":
            return servfail_wire
        if host == "good":
            return ok_wire
        return b"not-a-dns-packet"

    import foghorn.servers.transports.udp as udp_mod

    monkeypatch.setattr(udp_mod, "udp_query", fake_udp_query)

    resp, used, reason = send_query_with_failover(
        q,
        upstreams=[
            {"host": "bad", "port": 53, "transport": "udp"},
            {"host": "good", "port": 53, "transport": "udp"},
        ],
        timeout_ms=1000,
        qname=qname,
        qtype=QTYPE.A,
    )

    assert reason == "ok"
    assert used == {"host": "good", "port": 53, "transport": "udp"}
    assert resp == ok_wire


def test_send_query_with_failover_all_failed(monkeypatch):
    """
    Brief: send_query_with_failover returns all_failed when all attempts fail.

    Inputs:
      - upstreams: two servers raising exceptions

    Outputs:
      - None: Asserts all_failed with None response
    """

    class DummyQuery:
        def send(self, host, port, timeout=None):
            raise RuntimeError("boom")

    # Make parse raise to simulate malformed bytes (not reached here but keep consistent)
    def fake_parse(wire):
        raise ValueError("bad packet")

    monkeypatch.setattr("foghorn.servers.server.DNSRecord.parse", fake_parse)

    resp, used, reason = send_query_with_failover(
        DummyQuery(),
        upstreams=[{"host": "u1", "port": 53}, {"host": "u2", "port": 53}],
        timeout_ms=500,
        qname="ex",
        qtype=QTYPE.A,
    )

    assert resp is None and used is None and reason == "all_failed"


def test_send_query_with_failover_no_upstreams():
    """
    Brief: send_query_with_failover returns no_upstreams when list is empty.

    Inputs:
      - upstreams: empty list

    Outputs:
      - None: Asserts (None, None, 'no_upstreams')
    """
    q = DNSRecord.question("example.com", "A")
    resp, used, reason = send_query_with_failover(
        q, upstreams=[], timeout_ms=100, qname="x", qtype=1
    )
    assert resp is None and used is None and reason == "no_upstreams"


def test_send_query_with_failover_concurrent_path_uses_first_success(monkeypatch):
    """Brief: max_concurrent>1 returns first successful upstream.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None.

    Notes:
      - Uses real dnslib packets so response validation remains enabled.
    """

    qname = "example.com"
    q = DNSRecord.question(qname, "A")
    ok_wire = q.reply().pack()

    def fake_udp_query(host, port, query_bytes, timeout_ms=0):  # noqa: ARG001
        if host == "bad":
            return b"not-a-dns-packet"
        return ok_wire

    import foghorn.servers.transports.udp as udp_mod

    monkeypatch.setattr(udp_mod, "udp_query", fake_udp_query)

    resp, used, reason = send_query_with_failover(
        q,
        upstreams=[
            {"host": "bad", "port": 53, "transport": "udp"},
            {"host": "good", "port": 53, "transport": "udp"},
        ],
        timeout_ms=100,
        qname=qname,
        qtype=QTYPE.A,
        max_concurrent=2,
    )

    assert reason == "ok"
    assert used is not None and used.get("host") == "good"
    assert resp == ok_wire


def test_send_query_with_failover_concurrent_path_limits_scheduling_window():
    """Brief: concurrent failover keeps a bounded in-flight window.

    Inputs:
      - Four upstreams with max_concurrent=2 and immediate success on first upstream.

    Outputs:
      - None: Asserts later upstreams are not attempted when an early success is available.
    """

    attempted_hosts: list[str] = []
    slow_fail_gate = threading.Event()
    success_wire = DNSRecord.question("example.com", "A").reply().pack()

    class DummyQuery:
        def send(self, host, port, timeout=None):
            attempted_hosts.append(host)
            if host == "u1":
                return success_wire
            if host == "u2":
                slow_fail_gate.wait(0.1)
                raise RuntimeError("u2 failed")
            raise RuntimeError(f"unexpected upstream attempt: {host}")

    resp, used, reason = send_query_with_failover(
        DummyQuery(),
        upstreams=[
            {"host": "u1", "port": 53},
            {"host": "u2", "port": 53},
            {"host": "u3", "port": 53},
            {"host": "u4", "port": 53},
        ],
        timeout_ms=100,
        qname="example.com",
        qtype=QTYPE.A,
        max_concurrent=2,
    )

    assert resp == success_wire
    assert used == {"host": "u1", "port": 53}
    assert reason == "ok"
    assert "u1" in attempted_hosts
    assert "u3" not in attempted_hosts
    assert "u4" not in attempted_hosts


def test_pipeline_caches_with_effective_ttl_floor(monkeypatch, set_runtime_snapshot):
    """
    Brief: The pipeline caches a successful reply using the min_cache_ttl floor.

    Inputs:
      - monkeypatch: capture DNS_CACHE.set and force a low-TTL upstream reply
      - set_runtime_snapshot: min_cache_ttl higher than the RR TTL

    Outputs:
      - None: Asserts cache.set is called with TTL equal to the floor.
    """

    q = DNSRecord.question("example.com", "A")
    resp = q.reply()
    resp.add_answer(RR("example.com", QTYPE.A, rdata=A("1.2.3.4"), ttl=30))
    resp.add_answer(RR("example.com", QTYPE.A, rdata=A("2.3.4.5"), ttl=120))
    wire = resp.pack()

    cache_calls = {"ttl": None, "key": None}

    def fake_set(self, key, ttl, data):
        cache_calls["ttl"] = ttl
        cache_calls["key"] = key

    # Patch at the class level so the assertion is stable even if another test
    # swaps out plugin_base.DNS_CACHE concurrently.
    monkeypatch.setattr(InMemoryTTLCache, "set", fake_set)
    plugin_base.DNS_CACHE = InMemoryTTLCache()

    # Force the upstream to return our low-TTL reply.
    monkeypatch.setattr(
        srv_mod,
        "send_query_with_failover",
        lambda *a, **kw: (wire, {"host": "1.1.1.1", "port": 53}, "ok"),
    )

    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        min_cache_ttl=60,
    )

    resolve_query_bytes(q.pack(), "127.0.0.1")

    assert cache_calls["ttl"] == 60
    assert cache_calls["key"] == ("example.com", QTYPE.A)


def test_pipeline_never_caches_servfail(monkeypatch, set_runtime_snapshot):
    """
    Brief: SERVFAIL responses are never stored in the DNS cache.

    Inputs:
      - monkeypatch: capture DNS_CACHE.set and force all upstreams to fail

    Outputs:
      - None: Asserts cache.set is never called.
    """

    q = DNSRecord.question("example.com", "A")

    cache_calls = {"called": False}

    def fake_set(self, key, ttl, data):
        cache_calls["called"] = True

    # Patch at the class level so the assertion is stable even if another test
    # swaps out plugin_base.DNS_CACHE concurrently.
    monkeypatch.setattr(InMemoryTTLCache, "set", fake_set)
    plugin_base.DNS_CACHE = InMemoryTTLCache()

    # Force complete upstream failure -> synthesized SERVFAIL.
    monkeypatch.setattr(
        srv_mod,
        "send_query_with_failover",
        lambda *a, **kw: (None, None, "all_failed"),
    )

    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        min_cache_ttl=60,
    )

    resolve_query_bytes(q.pack(), "127.0.0.1")

    assert cache_calls["called"] is False
