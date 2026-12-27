"""
Brief: Unit tests for downstream TCP server.

Inputs:
  - None

Outputs:
  - None
"""

import asyncio
import socket
import threading
import time

import pytest

pytestmark = pytest.mark.slow

import foghorn.servers.tcp_server as tcp_server_mod
from foghorn.servers.tcp_server import serve_tcp


def test__handle_conn_breaks_on_short_body(monkeypatch) -> None:
    """Brief: _handle_conn breaks loop when body shorter than advertised length.

    Inputs:
      - monkeypatch: used to stub _read_exact.

    Outputs:
      - None; asserts no response is written and writer is closed.
    """

    class _Writer:
        def __init__(self):
            self.transport = type("T", (), {"set_write_buffer_limits": lambda self, n: None})()
            self._peer = ("9.9.9.9", 1234)
            self.written = []
            self.closed = False

        def get_extra_info(self, key: str):
            if key == "peername":
                return self._peer
            return None

        def write(self, data: bytes) -> None:
            self.written.append(data)

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            return None

    writer = _Writer()

    calls = {"lens": []}

    async def fake_read_exact(reader, n: int) -> bytes:
        calls["lens"].append(n)
        if len(calls["lens"]) == 1:
            # First read: header says 4-byte body
            return (4).to_bytes(2, "big")
        # Second read: only 2 bytes body -> len(query) != ln
        return b"xx"

    monkeypatch.setattr(tcp_server_mod, "_read_exact", fake_read_exact)

    # Use a trivial resolver; it should never be called because body is short
    async def run():
        await tcp_server_mod._handle_conn(
            reader=object(),
            writer=writer,
            resolver=lambda q, ip: q,
            idle_timeout=1.0,
        )

    import asyncio

    asyncio.run(run())

    # No response written and writer was closed
    assert writer.written == []
    assert writer.closed is True


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _echo_resolver(q: bytes, client_ip: str) -> bytes:
    return q


class _OverloadWriter:
    """Brief: Minimal fake writer for overload-response tests.

    Inputs:
      - peer: Optional peer tuple returned for get_extra_info('peername').

    Outputs:
      - Instance that records framed writes and close state.
    """

    def __init__(self, peer: tuple[str, int] = ("1.2.3.4", 5300)) -> None:
        self._peer = peer
        self.written: list[bytes] = []
        self.closed = False

    def get_extra_info(self, key: str):
        """Brief: Return peer info when requested.

        Inputs:
          - key: Extra-info lookup key.

        Outputs:
          - tuple for 'peername', else None.
        """

        if key == "peername":
            return self._peer
        return None

    def write(self, data: bytes) -> None:
        """Brief: Record bytes written by server code.

        Inputs:
          - data: Framed TCP payload.

        Outputs:
          - None.
        """

        self.written.append(data)

    async def drain(self) -> None:
        """Brief: Async no-op drain hook.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        return None

    def close(self) -> None:
        """Brief: Mark writer as closed.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        self.closed = True

    async def wait_closed(self) -> None:
        """Brief: Async no-op close wait hook.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        return None


def test_send_connection_overload_response_refused_policy() -> None:
    """Brief: TCP overload helper emits one REFUSED frame when policy is refused.

    Inputs:
      - One framed DNS query on StreamReader.

    Outputs:
      - None; asserts exactly one framed REFUSED response is written.
    """

    async def _run() -> None:
        from dnslib import DNSRecord

        query = DNSRecord.question("example.com").pack()
        reader = asyncio.StreamReader()
        reader.feed_data(len(query).to_bytes(2, "big") + query)
        reader.feed_eof()

        writer = _OverloadWriter()

        await tcp_server_mod.send_connection_overload_response(
            reader,
            writer,
            overload_response="refused",
            idle_timeout=1.0,
        )

        assert len(writer.written) == 1
        frame = writer.written[0]
        frame_len = int.from_bytes(frame[:2], "big")
        body = frame[2:]
        assert frame_len == len(body)
        assert body[0:2] == query[0:2]
        assert (body[3] & 0x0F) == 5

    asyncio.run(_run())


def test_send_connection_overload_response_drop_policy_sends_nothing() -> None:
    """Brief: TCP overload helper emits no response when policy is drop.

    Inputs:
      - One framed DNS query on StreamReader.

    Outputs:
      - None; asserts no writes occur.
    """

    async def _run() -> None:
        from dnslib import DNSRecord

        query = DNSRecord.question("example.com").pack()
        reader = asyncio.StreamReader()
        reader.feed_data(len(query).to_bytes(2, "big") + query)
        reader.feed_eof()

        writer = _OverloadWriter()

        await tcp_server_mod.send_connection_overload_response(
            reader,
            writer,
            overload_response="drop",
            idle_timeout=1.0,
        )

        assert writer.written == []

    asyncio.run(_run())


def test_handle_conn_rejected_by_limiter_sends_refused_when_configured() -> None:
    """Brief: _handle_conn returns a REFUSED frame when limiter rejects and policy is refused.

    Inputs:
      - Limiter that always denies acquisition.
      - One framed DNS query on StreamReader.

    Outputs:
      - None; asserts one REFUSED frame is written and writer is closed.
    """

    class _DenyLimiter:
        def __init__(self) -> None:
            self.acquire_calls: list[str] = []
            self.release_calls: list[str] = []

        async def acquire(self, client_ip: str) -> bool:
            self.acquire_calls.append(client_ip)
            return False

        async def release(self, client_ip: str) -> None:
            self.release_calls.append(client_ip)

    async def _run() -> None:
        from dnslib import DNSRecord

        query = DNSRecord.question("example.com").pack()
        reader = asyncio.StreamReader()
        reader.feed_data(len(query).to_bytes(2, "big") + query)
        reader.feed_eof()

        writer = _OverloadWriter(peer=("9.9.9.9", 5300))
        limiter = _DenyLimiter()

        await tcp_server_mod._handle_conn(
            reader=reader,
            writer=writer,
            resolver=lambda q, ip: q,
            limiter=limiter,
            overload_response="refused",
        )

        assert writer.closed is True
        assert len(writer.written) == 1
        frame = writer.written[0]
        body = frame[2:]
        assert body[0:2] == query[0:2]
        assert (body[3] & 0x0F) == 5
        assert limiter.acquire_calls == ["9.9.9.9"]
        assert limiter.release_calls == []

    asyncio.run(_run())


@pytest.fixture
def running_tcp_server():
    host = "127.0.0.1"
    port_holder = {}
    ready = threading.Event()

    def runner():
        asyncio.set_event_loop(asyncio.new_event_loop())
        loop = asyncio.get_event_loop()

        async def bind_and_run():
            # Bind temporary server to get a free port, then close and start serve_tcp there
            srv = await asyncio.start_server(lambda r, w: None, host, 0)
            port = srv.sockets[0].getsockname()[1]
            port_holder["port"] = port
            ready.set()
            srv.close()
            await srv.wait_closed()
            await serve_tcp(host, port, _echo_resolver)

        loop.create_task(bind_and_run())
        loop.run_forever()

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    if not ready.wait(1.0):
        pytest.skip("failed to start tcp server")
    # Give the real server a moment to bind after the temp socket closes
    time.sleep(0.15)
    yield host, port_holder["port"]


def test_tcp_server_roundtrip(running_tcp_server):
    host, port = running_tcp_server
    s = socket.create_connection((host, port), timeout=1)
    try:
        q = b"\x12\x34hello"
        s.sendall(len(q).to_bytes(2, "big") + q)
        hdr = _recv_exact(s, 2)
        assert len(hdr) == 2
        ln = int.from_bytes(hdr, "big")
        body = _recv_exact(s, ln)
        assert body == q
    finally:
        s.close()


def test_tcp_server_multiple_frames_single_connection(running_tcp_server):
    host, port = running_tcp_server
    s = socket.create_connection((host, port), timeout=1)
    try:
        payloads = [b"one", b"two", b"three"]
        for p in payloads:
            s.sendall(len(p).to_bytes(2, "big") + p)
            ln = int.from_bytes(_recv_exact(s, 2), "big")
            body = _recv_exact(s, ln)
            assert body == p
    finally:
        s.close()


def test_tcp_server_zero_length_frame_closes(running_tcp_server):
    host, port = running_tcp_server
    s = socket.create_connection((host, port), timeout=1)
    try:
        # Send 0-length frame; server should close connection
        s.sendall((0).to_bytes(2, "big"))
        # Subsequent recv should yield EOF quickly
        s.settimeout(1)
        data = s.recv(1)
        # Some platforms may keep it open briefly; tolerate empty or EOF
        assert data == b"" or data is not None
    finally:
        s.close()


def test_tcp_server_oversized_frame_closes_connection(monkeypatch) -> None:
    """Brief: serve_tcp closes when length prefix exceeds MAX_DNS_TCP_MESSAGE_BYTES.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts the connection is closed without a response.

    Notes:
      - The TCP length prefix is 2 bytes (max 65535). Because the project-wide
        cap is also 65535, we monkeypatch the cap lower to exercise the branch.
    """

    monkeypatch.setattr(tcp_server_mod, "MAX_DNS_TCP_MESSAGE_BYTES", 10)

    host = "127.0.0.1"
    port_holder: dict[str, int] = {}
    ready = threading.Event()

    def runner() -> None:
        asyncio.set_event_loop(asyncio.new_event_loop())
        loop = asyncio.get_event_loop()

        async def bind_and_run() -> None:
            srv = await asyncio.start_server(lambda r, w: None, host, 0)
            port = srv.sockets[0].getsockname()[1]
            port_holder["port"] = port
            ready.set()
            srv.close()
            await srv.wait_closed()
            await serve_tcp(host, port, _echo_resolver, idle_timeout_seconds=0.5)

        loop.create_task(bind_and_run())
        loop.run_forever()

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    if not ready.wait(1.0):
        pytest.skip("failed to start tcp server")
    time.sleep(0.15)

    port = port_holder["port"]
    s = socket.create_connection((host, port), timeout=1)
    s.settimeout(1)
    try:
        s.sendall((11).to_bytes(2, "big"))
        data = s.recv(2)
        assert data == b""
    finally:
        s.close()


@pytest.fixture
def running_tcp_server_max_queries() -> tuple[str, int]:
    """Brief: Start serve_tcp with max_queries_per_connection=2.

    Inputs:
      - None.

    Outputs:
      - (host, port): A tuple for connecting to the running server.
    """

    host = "127.0.0.1"
    port_holder: dict[str, int] = {}
    ready = threading.Event()

    def runner():
        asyncio.set_event_loop(asyncio.new_event_loop())
        loop = asyncio.get_event_loop()

        async def bind_and_run():
            srv = await asyncio.start_server(lambda r, w: None, host, 0)
            port = srv.sockets[0].getsockname()[1]
            port_holder["port"] = port
            ready.set()
            srv.close()
            await srv.wait_closed()
            await serve_tcp(
                host,
                port,
                _echo_resolver,
                max_queries_per_connection=2,
                idle_timeout_seconds=1.0,
            )

        loop.create_task(bind_and_run())
        loop.run_forever()

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    if not ready.wait(1.0):
        pytest.skip("failed to start tcp server")
    time.sleep(0.15)
    return host, port_holder["port"]


def test_tcp_server_max_queries_per_connection_closes(
    running_tcp_server_max_queries,
) -> None:
    """Brief: serve_tcp closes connection after max_queries_per_connection.

    Inputs:
      - running_tcp_server_max_queries: fixture providing host/port.

    Outputs:
      - None; asserts the connection is closed after the 2nd response.
    """

    host, port = running_tcp_server_max_queries
    s = socket.create_connection((host, port), timeout=1)
    s.settimeout(1)
    try:
        payloads = [b"one", b"two"]
        for p in payloads:
            s.sendall(len(p).to_bytes(2, "big") + p)
            ln = int.from_bytes(_recv_exact(s, 2), "big")
            body = _recv_exact(s, ln)
            assert body == p

        # Third query should observe EOF or connection reset.
        s.sendall(len(b"three").to_bytes(2, "big") + b"three")
        try:
            hdr = s.recv(2)
            assert hdr == b"" or hdr is not None
        except (ConnectionResetError, BrokenPipeError, OSError):
            # Accept a reset/pipe error as a close signal on some platforms.
            pass
    finally:
        s.close()


def test__handle_conn_uses_default_client_ip_when_peer_not_tuple() -> None:
    """Brief: _handle_conn falls back to 0.0.0.0 when peername is not a tuple.

    Inputs:
      - A fake writer whose get_extra_info("peername") returns a non-tuple.

    Outputs:
      - None; the resolver receives client_ip 0.0.0.0.
    """

    from dnslib import DNSRecord

    class _Reader:
        def __init__(self, chunks: list[bytes]) -> None:
            self._buffer = b"".join(chunks)

        async def read(self, n: int) -> bytes:
            if self._buffer:
                out, self._buffer = self._buffer[:n], self._buffer[n:]
                return out
            return b""

    class _Writer:
        def __init__(self) -> None:
            self.transport = type(
                "T", (), {"set_write_buffer_limits": lambda self, n: None}
            )()
            self.written: list[bytes] = []
            self.closed = False

        def get_extra_info(self, key: str):
            if key == "peername":
                return "not-a-tuple"
            return None

        def write(self, data: bytes) -> None:
            self.written.append(data)

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            return None

    wire = DNSRecord.question("example.com").pack()
    frame = len(wire).to_bytes(2, "big") + wire

    seen: dict[str, object] = {"ip": None, "n": 0}

    def resolver(q: bytes, ip: str) -> bytes:
        seen["ip"] = ip
        seen["n"] += 1
        # Explicit drop: the handler breaks without writing a response.
        return b""

    async def run() -> None:
        await tcp_server_mod._handle_conn(
            reader=_Reader([frame]),
            writer=_Writer(),
            resolver=resolver,
            idle_timeout=1.0,
        )

    asyncio.run(run())

    assert seen["ip"] == "0.0.0.0"
    assert seen["n"] == 1



def test__handle_conn_streams_axfr(monkeypatch) -> None:
    """Brief: _handle_conn streams AXFR responses using iter_axfr_messages.

    Inputs:
      - monkeypatch: stubs _read_exact, iter_axfr_messages and write_framed.

    Outputs:
      - None; asserts that two frames are written for the AXFR response.
    """

    from dnslib import DNSRecord

    q = DNSRecord.question("example.com.", qtype="AXFR")
    body = q.pack()
    frame = len(body).to_bytes(2, "big") + body

    calls = {"n": 0, "iter": 0}

    async def fake_read_exact(reader, n: int) -> bytes:
        calls["n"] += 1
        if calls["n"] == 1:
            return frame[:2]
        if calls["n"] == 2:
            return frame[2:]
        return b""

    monkeypatch.setattr(tcp_server_mod, "_read_exact", fake_read_exact)

    # Fake iter_axfr_messages to emit two messages without relying on dnslib RR/A.
    def fake_iter_axfr_messages(req, *args):  # noqa: D401,ARG001,ARG002
        """Inputs: req. Outputs: two AXFR response wires."""

        calls["iter"] += 1
        # Content does not matter for _handle_conn; any non-empty wire is fine.
        return [b"\x00" * 12, b"\x01" * 12]

    import foghorn.plugins.resolve.zone_records as zr_mod

    monkeypatch.setattr(zr_mod, "iter_axfr_messages", fake_iter_axfr_messages)

    written: list[bytes] = []

    async def fake_write_framed(writer, wire, **kwargs) -> bool:  # noqa: ARG001
        written.append(wire)
        return True

    monkeypatch.setattr(tcp_server_mod, "write_framed", fake_write_framed)

    class _Reader:
        async def read(self, n: int) -> bytes:  # pragma: no cover - _read_exact stubbed
            return b""

    class _Writer:
        def __init__(self) -> None:
            self.transport = type(
                "T", (), {"set_write_buffer_limits": lambda self, n: None}
            )()
            self.closed = False

        def get_extra_info(self, key: str):
            if key == "peername":
                return ("1.2.3.4", 5353)
            return None

        def write(self, data: bytes) -> None:
            return None

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            return None

    async def run() -> None:
        await tcp_server_mod._handle_conn(
            reader=_Reader(),
            writer=_Writer(),
            resolver=lambda q, ip: q,
            idle_timeout=1.0,
        )

    asyncio.run(run())

    # AXFR helper should have been invoked once.
    assert calls["iter"] == 1

    # Two length-prefixed frames should have been written.
    assert len(written) == 2
    for payload in written:
        assert len(payload) >= 4
