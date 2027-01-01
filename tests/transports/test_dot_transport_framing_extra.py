"""
Brief: Response-frame validation tests for foghorn.servers.transports.dot
(audit finding #59). Uses fake sockets/contexts so no TLS stub is required.

Inputs:
  - None

Outputs:
  - None
"""

import pytest

from foghorn.servers.transports import dot


class _FakeRawSocket:
    """Brief: Minimal raw socket double for dot_query tests.

    Inputs:
      - None

    Outputs:
      - None
    """

    def __init__(self) -> None:
        self.closed = False

    def setsockopt(self, level: int, name: int, value: int) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class _FakeTLSSocket:
    """Brief: Minimal TLS socket double recording sends and timeouts.

    Inputs:
      - None

    Outputs:
      - None
    """

    def __init__(self) -> None:
        self.timeout_s: float | None = None
        self.payloads: list[bytes] = []
        self.closed = False

    def settimeout(self, timeout_s: float) -> None:
        self.timeout_s = timeout_s

    def sendall(self, payload: bytes) -> None:
        self.payloads.append(payload)

    def close(self) -> None:
        self.closed = True


class _FakeContext:
    """Brief: Minimal SSL context double wrapping into a fixed TLS socket.

    Inputs:
      - tls_socket: Socket returned by wrap_socket.

    Outputs:
      - None
    """

    def __init__(self, tls_socket: _FakeTLSSocket) -> None:
        self._tls_socket = tls_socket

    def wrap_socket(self, raw_sock: object, server_hostname=None) -> _FakeTLSSocket:
        return self._tls_socket


@pytest.mark.parametrize("frame_len", [0, 1, 11])
def test_dot_conn_send_rejects_short_response_frames(monkeypatch, frame_len):
    """Brief: _DotConn.send rejects frames below the DNS header size.

    Inputs:
      - monkeypatch fixture.
      - frame_len: Response frame length to advertise (0, 1 or 11).

    Outputs:
      - Asserts DoTError is raised for every short frame length.
    """
    conn = dot._DotConn("127.0.0.1", 853, object(), None, False, None)
    tls_sock = _FakeTLSSocket()
    conn._tls = tls_sock
    monkeypatch.setattr(
        dot,
        "_recv_exact",
        lambda *_args, **_kwargs: frame_len.to_bytes(2, "big"),
    )
    with pytest.raises(dot.DoTError, match=f"invalid response frame length {frame_len}"):
        conn.send(b"\x12\x34query", 400)


@pytest.mark.parametrize("frame_len", [0, 11])
def test_dot_query_rejects_short_response_frames(monkeypatch, frame_len):
    """Brief: dot_query rejects zero-length or short response frames.

    Inputs:
      - monkeypatch fixture.
      - frame_len: Response frame length to advertise (0 or 11).

    Outputs:
      - Asserts DoTError is raised before any body is read.
    """
    raw_sock = _FakeRawSocket()
    tls_sock = _FakeTLSSocket()
    ctx = _FakeContext(tls_sock)
    monkeypatch.setattr(dot.socket, "create_connection", lambda *_args, **_kwargs: raw_sock)
    monkeypatch.setattr(dot, "_build_ssl_context", lambda *_args, **_kwargs: ctx)
    monkeypatch.setattr(
        dot,
        "_recv_exact",
        lambda *_args, **_kwargs: frame_len.to_bytes(2, "big"),
    )
    with pytest.raises(dot.DoTError, match=f"invalid response frame length {frame_len}"):
        dot.dot_query(
            "127.0.0.1",
            853,
            b"\x12\x34query",
            verify=False,
            connect_timeout_ms=250,
            read_timeout_ms=350,
        )


def test_dot_query_accepts_minimum_valid_frame(monkeypatch):
    """Brief: A 12-byte response frame is accepted and returned.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - Asserts the 12-byte body round-trips (boundary of the new check).
    """
    raw_sock = _FakeRawSocket()
    tls_sock = _FakeTLSSocket()
    ctx = _FakeContext(tls_sock)
    monkeypatch.setattr(dot.socket, "create_connection", lambda *_args, **_kwargs: raw_sock)
    monkeypatch.setattr(dot, "_build_ssl_context", lambda *_args, **_kwargs: ctx)
    recv_values = [b"\x00\x0c", b"K" * 12]
    monkeypatch.setattr(dot, "_recv_exact", lambda *_args, **_kwargs: recv_values.pop(0))
    response = dot.dot_query(
        "127.0.0.1",
        853,
        b"\x12\x34query",
        verify=False,
        connect_timeout_ms=250,
        read_timeout_ms=350,
    )
    assert response == b"K" * 12
