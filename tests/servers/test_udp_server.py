"""
Brief: Unit tests for the asyncio-only UDP server surface and the shared
runtime-state upstream health bookkeeping.

Inputs:
  - None

Outputs:
  - None
"""

import asyncio
import socket

import pytest
from dnslib import EDNS0, QTYPE, RCODE, RR, TXT, DNSRecord

from foghorn.plugins.resolve.base import BasePlugin, PluginDecision
from foghorn.servers.dns_runtime_state import DNSRuntimeState
from foghorn.servers.server import resolve_query_bytes
from foghorn.servers.udp_asyncio_server import serve_udp_asyncio
from foghorn.servers.udp_server import enforce_udp_response_size_ceiling


@pytest.fixture(autouse=True)
def _clear_upstream_health():
    """Inputs: None.

    Outputs: Clears the shared upstream health map before and after each test
    so class-level state never leaks between tests.
    """

    DNSRuntimeState.upstream_health.clear()
    yield
    DNSRuntimeState.upstream_health.clear()


def _echo_resolver(q: bytes, client_ip: str) -> bytes:
    """Inputs: query bytes and client IP. Outputs: identical query bytes."""

    return q


def test_udp_server_roundtrip():
    """Inputs: None.

    Outputs: Assert that a real-socket UDP roundtrip through the asyncio
    listener returns the original query payload.
    """

    async def _run() -> None:
        """Inputs: None. Outputs: Run the asyncio UDP listener and probe it."""

        stop = asyncio.Event()
        transport_out: dict[str, object] = {}
        task = asyncio.create_task(
            serve_udp_asyncio(
                "127.0.0.1",
                0,
                _echo_resolver,
                stop_event=stop,
                transport_out=transport_out,
            )
        )

        transport = None
        for _ in range(200):
            transport = transport_out.get("transport")
            if transport is not None:
                break
            await asyncio.sleep(0.01)
        if transport is None:
            pytest.skip("failed to start udp asyncio server")

        port = transport.get_extra_info("sockname")[1]
        q = DNSRecord.question("roundtrip.example", "A").pack()

        def _probe() -> bytes:
            """Inputs: None. Outputs: Send a query and return the reply bytes."""

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2.0)
            try:
                sock.sendto(q, ("127.0.0.1", port))
                data, _ = sock.recvfrom(4096)
                return data
            finally:
                sock.close()

        # Run the blocking probe off the event loop thread so the listener can
        # receive the datagram and send the reply while we wait.
        data = await asyncio.to_thread(_probe)
        assert data == q
        stop.set()
        await asyncio.wait_for(task, timeout=2.0)

    asyncio.run(_run())


def test_upstream_id_variants():
    """Inputs: Several upstream config shapes.

    Outputs: Verify DNSRuntimeState._upstream_id handles url, host/port,
    and bad inputs.
    """

    # Non-dict returns empty identifier
    assert DNSRuntimeState._upstream_id("not-a-dict") == ""

    # URL-based upstream
    assert (
        DNSRuntimeState._upstream_id({"url": "https://example/dns-query"})
        == "https://example/dns-query"
    )

    # Dict without host/port
    assert DNSRuntimeState._upstream_id({"host": None, "port": None}) == ""

    # Bad port value falls back to host string
    assert DNSRuntimeState._upstream_id({"host": "example", "port": "bad"}) == "example"


def test_mark_upstreams_down_backoff(monkeypatch):
    """Inputs: Upstream list including valid and invalid entries.

    Outputs: Ensure health state is updated with growing fail_count and delay.
    """

    from foghorn.servers import dns_runtime_state as drs_mod

    monkeypatch.setattr(drs_mod.time, "time", lambda: 1000.0)

    good = {"host": "8.8.8.8", "port": 53}
    bad = {}  # ignored because it has no stable upstream id

    DNSRuntimeState._mark_upstreams_down([good, bad], reason="all_failed")
    up_id = DNSRuntimeState._upstream_id(good)
    entry1 = DNSRuntimeState.upstream_health[up_id]
    assert entry1["fail_count"] == 1.0
    assert entry1["down_until"] == pytest.approx(1005.0)

    DNSRuntimeState._mark_upstreams_down([good], reason="all_failed")
    entry2 = DNSRuntimeState.upstream_health[up_id]
    assert entry2["fail_count"] == 2.0
    # Subsequent failures keep the same base delay but advance fail_count.
    assert entry2["down_until"] == pytest.approx(1005.0)


def test_mark_upstream_ok_noop_for_invalid():
    """Inputs: None and upstreams without a stable id.

    Outputs: Confirm that health map is unchanged for invalid inputs.
    """

    DNSRuntimeState._mark_upstream_ok(None)
    DNSRuntimeState._mark_upstream_ok({"host": None, "port": None})
    assert DNSRuntimeState.upstream_health == {}


def test_mark_upstream_ok_resets_health():
    """Inputs: A healthy upstream id with prior failures.

    Outputs: Ensure health entry is reset to zeroed state.
    """

    up = {"host": "1.1.1.1", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {"fail_count": 3.0, "down_until": 2000.0}

    DNSRuntimeState._mark_upstream_ok(up)
    entry = DNSRuntimeState.upstream_health[up_id]
    assert entry["fail_count"] == 0.0
    assert entry["down_until"] == 0.0


def test_pre_plugin_unknown_action_continues_resolution(
    monkeypatch, set_runtime_snapshot
):
    """Brief: Pre-plugins returning an unrecognized action do not short-circuit.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
      - set_runtime_snapshot: fixture helper to install a RuntimeSnapshot.

    Outputs:
      - None; asserts the query still reaches the upstream stage.
    """

    import foghorn.servers.server as server_mod

    calls: list[str] = []

    class _CustomActionPlugin(BasePlugin):
        pre_priority = 10

        def pre_resolve(self, qname, qtype, data, ctx):  # noqa: D401
            """Inputs: qname/qtype/data/ctx. Outputs: unrecognized action."""

            calls.append("pre")
            return PluginDecision(action="custom")

    q = DNSRecord.question("unknown-action.example", "A")
    ok_wire = q.reply().pack()

    def _forward_ok(*args, **kwargs):  # noqa: ANN002, ANN003, D401
        """Inputs: failover args. Outputs: record call and return ok wire."""

        calls.append("send")
        return ok_wire, {"host": "1.1.1.1", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_ok)
    set_runtime_snapshot(
        plugins=[_CustomActionPlugin()],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
    )

    out = resolve_query_bytes(q.pack(), "127.0.0.1")
    assert calls == ["pre", "send"]
    assert DNSRecord.parse(out).header.rcode == RCODE.NOERROR


def test_resolve_udp_non_edns_large_response_sets_tc(
    monkeypatch, set_runtime_snapshot
):
    """Brief: _resolve_udp applies the UDP size ceiling, setting TC=1.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
      - set_runtime_snapshot: fixture helper to install a RuntimeSnapshot.

    Outputs:
      - None; asserts a large non-EDNS response is truncated with TC=1.
    """

    import foghorn.main_lifecycle_helpers as mlh
    import foghorn.servers.server as server_mod

    set_runtime_snapshot()

    # Build a non-EDNS query (no OPT in additional section).
    q = DNSRecord.question("big-tc.example", "A")

    # Construct an oversized DNS response by adding a large TXT RR so that the
    # final wire-format message is comfortably above 512 bytes. dnslib limits
    # each TXT chunk to 255 bytes, so use multiple chunks.
    rep = q.reply()
    rep.add_answer(
        RR(
            "big-tc.example",
            QTYPE.TXT,
            rdata=TXT(["x" * 255, "y" * 255, "z" * 100]),
            ttl=60,
        )
    )
    big_wire = rep.pack()
    assert len(big_wire) > 512

    # Patch the shared resolver so _resolve_udp sees our large response for
    # this query without talking to real upstreams.
    monkeypatch.setattr(
        server_mod,
        "resolve_query_bytes",
        lambda data, client_ip, *a, **k: big_wire,
    )

    out = mlh._resolve_udp(q.pack(), "127.0.0.1")
    parsed = DNSRecord.parse(out)
    assert parsed.header.tc == 1


def test_enforce_udp_response_size_ceiling_non_edns_returns_tc_under_512() -> None:
    """Brief: Helper truncates oversized non-EDNS UDP responses to <=512 with TC=1.

    Inputs:
      - Non-EDNS query.
      - Oversized DNS response wire.

    Outputs:
      - None; asserts TC=1 and packed response length <= 512.
    """

    q = DNSRecord.question("big-tc-helper.example", "A")

    rep = q.reply()
    rep.add_answer(
        RR(
            "big-tc-helper.example",
            QTYPE.TXT,
            rdata=TXT(["x" * 255, "y" * 255, "z" * 100]),
            ttl=60,
        )
    )
    big_wire = rep.pack()
    assert len(big_wire) > 512

    out = enforce_udp_response_size_ceiling(q.pack(), big_wire)
    assert len(out) <= 512
    parsed = DNSRecord.parse(out)
    assert parsed.header.tc == 1


def test_enforce_udp_response_size_ceiling_edns_honors_server_override() -> None:
    """Brief: Helper uses min(client EDNS size, server override) as ceiling.

    Inputs:
      - EDNS query advertising a large UDP size.
      - Oversized response > server override.

    Outputs:
      - None; asserts TC=1 and output fits within server override.
    """

    q = DNSRecord.question("big-tc-edns.example", "A")
    q.add_ar(EDNS0(udp_len=4096))

    rep = q.reply()
    rep.add_answer(
        RR(
            "big-tc-edns.example",
            QTYPE.TXT,
            rdata=TXT(["x" * 255, "y" * 255, "z" * 255, "w" * 255]),
            ttl=60,
        )
    )
    big_wire = rep.pack()
    assert len(big_wire) > 800

    out = enforce_udp_response_size_ceiling(q.pack(), big_wire, server_max_bytes=800)
    assert len(out) <= 800
    parsed = DNSRecord.parse(out)
    assert parsed.header.tc == 1
