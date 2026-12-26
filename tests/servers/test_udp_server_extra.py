"""Brief: Additional coverage tests for UDP server best-effort helpers.

Inputs:
  - None directly; dnslib records, stubs and monkeypatched helpers only.

Outputs:
  - None; assertions on truncation and best-effort fallback behavior.
"""

from __future__ import annotations

from dnslib import DNSRecord

from foghorn.servers import udp_server


def test_best_effort_echo_client_edns_swallows_errors(monkeypatch) -> None:
    """Brief: EDNS echo helper never propagates helper failures.

    Inputs:
      - Monkeypatched _echo_client_edns that raises.

    Outputs:
      - None; assertion that the call returns without raising.
    """

    def boom(req: DNSRecord, resp: DNSRecord) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr("foghorn.servers.server._echo_client_edns", boom)
    req = DNSRecord.question("example.com", "A")
    resp = req.reply()
    udp_server._best_effort_echo_client_edns(req, resp)


def test_best_effort_clear_additional_sets_empty_ar() -> None:
    """Brief: Additional-section clear empties the ar list.

    Inputs:
      - Ordinary DNSRecord reply.

    Outputs:
      - None; assertion that ar is empty afterwards.
    """

    resp = DNSRecord.question("example.com", "A").reply()
    udp_server._best_effort_clear_additional(resp)
    assert resp.ar == []


def test_best_effort_clear_additional_swallows_assignment_errors() -> None:
    """Brief: A frozen ar attribute never breaks the helper.

    Inputs:
      - Object whose ar setter raises.

    Outputs:
      - None; assertion that the call returns without raising.
    """

    class Frozen:
        @property
        def ar(self) -> list:
            return []

        @ar.setter
        def ar(self, value: list) -> None:
            raise RuntimeError("frozen")

    udp_server._best_effort_clear_additional(Frozen())


def test_pack_minimal_tc_header_tolerates_garbage_inputs() -> None:
    """Brief: Garbage id/rcode fall back to 0 and SERVFAIL.

    Inputs:
      - Non-integer req_id and rcode strings.

    Outputs:
      - None; assertions on the 12-byte header contents.
    """

    wire = udp_server._pack_minimal_tc_header(req_id="abc", rcode="xyz")
    assert len(wire) == 12
    assert wire[0] == 0
    flags = int.from_bytes(wire[2:4], "big")
    assert flags & 0x8000  # QR
    assert flags & 0x0200  # TC
    assert flags & 0x0002  # SERVFAIL rcode


def test_enforce_ceiling_empty_response_passes_through() -> None:
    """Brief: An empty response wire is returned unchanged.

    Inputs:
      - Valid request wire; empty response bytes.

    Outputs:
      - None; assertion that the empty wire comes back.
    """

    req = DNSRecord.question("example.com", "A")
    out = udp_server.enforce_udp_response_size_ceiling(
        req.pack(), b"", server_max_bytes=1232
    )
    assert out == b""


def test_enforce_ceiling_non_bytes_response_passes_through() -> None:
    """Brief: A non-bytes-convertible response is returned unchanged.

    Inputs:
      - Truthy object that cannot be converted to bytes.

    Outputs:
      - None; assertion that the same object is returned.
    """

    class NoBytes:
        def __bool__(self) -> bool:
            return True

    req = DNSRecord.question("example.com", "A")
    sentinel = NoBytes()
    out = udp_server.enforce_udp_response_size_ceiling(
        req.pack(), sentinel, server_max_bytes=1232
    )
    assert out is sentinel


def test_enforce_ceiling_bad_server_max_falls_back() -> None:
    """Brief: An unparseable server ceiling falls back to 1232.

    Inputs:
      - Small response; server_max_bytes="abc".

    Outputs:
      - None; assertion that the response passes through unchanged.
    """

    req = DNSRecord.question("example.com", "A")
    resp = req.reply()
    out = udp_server.enforce_udp_response_size_ceiling(
        req.pack(), resp.pack(), server_max_bytes="abc"
    )
    assert out == resp.pack()


def test_enforce_ceiling_none_max_falls_back_when_snapshot_fails(
    monkeypatch,
) -> None:
    """Brief: Snapshot failure while resolving the default ceiling uses 1232.

    Inputs:
      - Monkeypatched get_runtime_snapshot that raises; small response.

    Outputs:
      - None; assertion that the response passes through unchanged.
    """

    def boom() -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr("foghorn.runtime_config.get_runtime_snapshot", boom)
    req = DNSRecord.question("example.com", "A")
    resp = req.reply()
    out = udp_server.enforce_udp_response_size_ceiling(
        req.pack(), resp.pack(), server_max_bytes=None
    )
    assert out == resp.pack()


def test_enforce_ceiling_truncated_response_gets_tc_header() -> None:
    """Brief: An oversized unparseable response degrades to a TC header.

    Inputs:
      - Truncated (unparseable) response wire; tiny 10-byte ceiling.

    Outputs:
      - None; assertions on the 12-byte minimal header flags.
    """

    req = DNSRecord.question("example.com", "A")
    truncated = req.pack()[:-2]
    out = udp_server.enforce_udp_response_size_ceiling(
        req.pack(), truncated, server_max_bytes=10
    )
    assert len(out) == 12
    flags = int.from_bytes(out[2:4], "big")
    assert flags & 0x8000  # QR
    assert flags & 0x0200  # TC
