"""Brief: Additional coverage tests for the AXFR transport TSIG paths.

Inputs:
  - None (fake sockets and monkeypatched connection helpers; no real network).

Outputs:
  - None (assertions on TSIG query building and transfer guard branches).
"""

from __future__ import annotations

import base64

import pytest

import foghorn.servers.transports.axfr as axfr_mod

_TSIG_SECRET = base64.b32encode(b"s3cret-test-key").decode("ascii")


class _EofSocket:
    """Brief: Fake socket that reports EOF on the first read.

    Inputs:
      - None; records sendall payloads and close state.

    Outputs:
      - recv() returns b"" immediately; sendall()/close() are no-ops.
    """

    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.closed = False

    def settimeout(self, timeout: float) -> None:
        """Inputs: timeout seconds. Outputs: ignored."""

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, n: int) -> bytes:
        return b""

    def close(self) -> None:
        self.closed = True


def test_build_tsig_query_wire_requires_name_and_secret() -> None:
    """Brief: TSIG config without name or secret raises AXFRError.

    Inputs:
      - tsig: {"name": "key"} (no secret), then {}.

    Outputs:
      - None (pytest.raises on AXFRError for each).
    """

    with pytest.raises(axfr_mod.AXFRError, match="requires 'name' and 'secret'"):
        axfr_mod._build_tsig_query_wire("example.org.", {"name": "key"})
    with pytest.raises(axfr_mod.AXFRError, match="requires 'name' and 'secret'"):
        axfr_mod._build_tsig_query_wire("example.org.", {})


def test_build_tsig_query_wire_signs_valid_config() -> None:
    """Brief: A valid TSIG config yields wire bytes and a dnspython query.

    Inputs:
      - zone_qname: "example.org."; tsig: name/secret/algorithm.

    Outputs:
      - None (assertions on the wire bytes and query object).
    """

    wire, query = axfr_mod._build_tsig_query_wire(
        "example.org.",
        {"name": "key", "secret": _TSIG_SECRET, "algorithm": "hmac-sha256"},
    )
    assert isinstance(wire, bytes) and wire
    assert query is not None


def test_axfr_transfer_with_tsig_uses_signed_query(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A tsig dict builds the signed query and sends it over TCP.

    Inputs:
      - tsig config with name/secret; create_connection patched to a fake
        EOF socket.

    Outputs:
      - None (assertions that the transfer fails with 'missing TSIG' after
        sending a length-prefixed frame built from the TSIG query).
    """

    fake = _EofSocket()
    monkeypatch.setattr(
        axfr_mod.socket,
        "create_connection",
        lambda addr, timeout=None: fake,
    )
    with pytest.raises(axfr_mod.AXFRError, match="missing TSIG"):
        axfr_mod.axfr_transfer(
            "198.51.100.1",
            53,
            "example.org.",
            tsig={"name": "key", "secret": _TSIG_SECRET},
        )
    assert len(fake.sent) == 1
    # Frame is 2-byte big-endian length prefix + signed query payload.
    frame = fake.sent[0]
    length = int.from_bytes(frame[:2], "big")
    assert length == len(frame) - 2


def test_recv_exact_stops_at_eof() -> None:
    """Brief: _recv_exact returns partial data when the peer closes early.

    Inputs:
      - sock double returning b"ab" then b""; n: 10.

    Outputs:
      - None (assertions on the accumulated bytes).
    """

    class _ShortSocket:
        def __init__(self) -> None:
            self.chunks = [b"ab", b""]

        def recv(self, n: int) -> bytes:
            return self.chunks.pop(0)

    assert axfr_mod._recv_exact(_ShortSocket(), 10) == b"ab"
