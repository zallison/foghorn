"""Brief: Additional coverage tests for the asyncio TCP server paths.

Inputs:
  - None (fake asyncio streams and monkeypatched helpers; no real sockets).

Outputs:
  - None (assertions on limiter bookkeeping, overload guards and handler
    disconnect branches).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from dnslib import DNSRecord

import foghorn.servers.tcp_server as tcp_server_mod


class _FakeWriter:
    """Brief: Minimal fake asyncio StreamWriter.

    Inputs:
      - peer: Optional peer tuple for get_extra_info('peername').

    Outputs:
      - Instance recording close state with a no-op transport.
    """

    def __init__(self, peer=("1.2.3.4", 5300)) -> None:
        self._peer = peer
        self.closed = False
        self.transport = SimpleNamespace(set_write_buffer_limits=lambda n: None)

    def get_extra_info(self, key: str):
        """Inputs: key. Outputs: peer tuple for 'peername', else None."""

        return self._peer if key == "peername" else None

    def close(self) -> None:
        """Inputs: None. Outputs: marks the writer closed."""

        self.closed = True

    async def wait_closed(self) -> None:
        """Inputs: None. Outputs: None."""

        return None


class _CloseBoomWriter(_FakeWriter):
    """Brief: Fake writer whose close() raises.

    Inputs:
      - peer: Optional peer tuple.

    Outputs:
      - close() raises RuntimeError (exercises the close-failure guard).
    """

    def close(self) -> None:
        raise RuntimeError("close boom")


class _ABoomLock:
    """Brief: Async lock stand-in whose __aenter__ raises.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    async def __aenter__(self):
        raise RuntimeError("lock boom")

    async def __aexit__(self, *args) -> bool:
        return False


class _BoomSem:
    """Brief: Semaphore stand-in whose release() raises.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    async def acquire(self, blocking: bool = True) -> bool:
        return True

    def release(self) -> None:
        raise RuntimeError("sem boom")


class _DenyLimiter:
    """Brief: Limiter that always denies acquisition.

    Inputs:
      - None.

    Outputs:
      - acquire() returns False; release() is a no-op.
    """

    async def acquire(self, client_ip: str) -> bool:
        return False

    async def release(self, client_ip: str) -> None:
        return None


class _ReleaseBoomLimiter:
    """Brief: Limiter whose release() raises.

    Inputs:
      - None.

    Outputs:
      - acquire() returns True; release() raises RuntimeError.
    """

    async def acquire(self, client_ip: str) -> bool:
        return True

    async def release(self, client_ip: str) -> None:
        raise RuntimeError("release boom")


def _fed_queryReader(query: bytes) -> asyncio.StreamReader:
    """Brief: StreamReader pre-loaded with one framed DNS query.

    Inputs:
      - query: DNS wire bytes.

    Outputs:
      - asyncio.StreamReader with the framed query and EOF.
    """

    reader = asyncio.StreamReader()
    reader.feed_data(len(query).to_bytes(2, "big") + query)
    reader.feed_eof()
    return reader


def test_conn_limiter_per_ip_cap_rejects_second_connection() -> None:
    """Brief: The per-IP cap rejects the second concurrent connection.

    Inputs:
      - max_per_ip=1; two acquires from the same client_ip.

    Outputs:
      - None (assertions on the True/False results and per-IP bookkeeping).
    """

    async def _run() -> None:
        limiter = tcp_server_mod._ConnLimiter(max_connections=5, max_per_ip=1)
        assert await limiter.acquire("1.2.3.4") is True
        assert await limiter.acquire("1.2.3.4") is False
        assert limiter._per_ip == {"1.2.3.4": 1}

    asyncio.run(_run())


def test_conn_limiter_release_decrements_and_pops() -> None:
    """Brief: release decrements the per-IP count and pops at zero.

    Inputs:
      - max_per_ip=2; two acquires then two releases.

    Outputs:
      - None (assertions on the decrement and pop branches).
    """

    async def _run() -> None:
        limiter = tcp_server_mod._ConnLimiter(max_connections=5, max_per_ip=2)
        assert await limiter.acquire("1.2.3.4") is True
        assert await limiter.acquire("1.2.3.4") is True
        await limiter.release("1.2.3.4")
        assert limiter._per_ip == {"1.2.3.4": 1}
        await limiter.release("1.2.3.4")
        assert "1.2.3.4" not in limiter._per_ip

    asyncio.run(_run())


def test_conn_limiter_acquire_lock_failure_returns_false() -> None:
    """Brief: A raising lock makes acquire fail closed and log the sem leak.

    Inputs:
      - _ABoomLock and _BoomSem installed on the limiter.

    Outputs:
      - None (assertions that acquire returns False).
    """

    async def _run() -> None:
        limiter = tcp_server_mod._ConnLimiter(max_connections=2, max_per_ip=2)
        limiter._lock = _ABoomLock()  # type: ignore[assignment]
        limiter._sem = _BoomSem()  # type: ignore[assignment]
        assert await limiter.acquire("1.2.3.4") is False

    asyncio.run(_run())


def test_conn_limiter_release_sem_failure_is_logged() -> None:
    """Brief: release tolerates a raising semaphore release.

    Inputs:
      - One acquire, then _BoomSem installed before release.

    Outputs:
      - None (assertions that release does not raise).
    """

    async def _run() -> None:
        limiter = tcp_server_mod._ConnLimiter(max_connections=2, max_per_ip=2)
        assert await limiter.acquire("1.2.3.4") is True
        limiter._sem = _BoomSem()  # type: ignore[assignment]
        await limiter.release("1.2.3.4")

    asyncio.run(_run())


def test_overload_response_short_header_returns() -> None:
    """Brief: A one-byte header aborts the overload response.

    Inputs:
      - Reader fed a single byte; policy refused.

    Outputs:
      - None (assertions that nothing is written).
    """

    async def _run() -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x00")
        reader.feed_eof()
        writer = _FakeWriter()
        await tcp_server_mod._send_connection_overload_response(
            reader, writer, overload_response="refused", idle_timeout=1.0
        )
        assert writer.closed is False

    asyncio.run(_run())


def test_overload_response_zero_length_frame_returns() -> None:
    """Brief: A zero-length frame length aborts the overload response.

    Inputs:
      - Reader fed a 2-byte zero header; policy refused.

    Outputs:
      - None (assertions that nothing is written).
    """

    async def _run() -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x00\x00")
        reader.feed_eof()
        writer = _FakeWriter()
        await tcp_server_mod._send_connection_overload_response(
            reader, writer, overload_response="refused", idle_timeout=1.0
        )
        assert writer.closed is False

    asyncio.run(_run())


def test_overload_response_short_query_returns() -> None:
    """Brief: A truncated query body aborts the overload response.

    Inputs:
      - Header declares 10 bytes but only 3 are fed; policy refused.

    Outputs:
      - None (assertions that nothing is written).
    """

    async def _run() -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x00\x0a" + b"abc")
        reader.feed_eof()
        writer = _FakeWriter()
        await tcp_server_mod._send_connection_overload_response(
            reader, writer, overload_response="refused", idle_timeout=1.0
        )
        assert writer.closed is False

    asyncio.run(_run())


def test_overload_response_read_failure_returns() -> None:
    """Brief: A raising reader aborts the overload response silently.

    Inputs:
      - Reader whose read() raises; policy refused.

    Outputs:
      - None (assertions that nothing is written and no error escapes).
    """

    class _BoomReader:
        async def read(self, n: int) -> bytes:
            raise RuntimeError("read boom")

    async def _run() -> None:
        writer = _FakeWriter()
        await tcp_server_mod._send_connection_overload_response(
            _BoomReader(),  # type: ignore[arg-type]
            writer,
            overload_response="refused",
            idle_timeout=1.0,
        )
        assert writer.closed is False

    asyncio.run(_run())


def test_handle_conn_empty_resolver_response_breaks() -> None:
    """Brief: An empty resolver response stops the connection loop.

    Inputs:
      - One framed query; resolver returns b"".

    Outputs:
      - None (assertions that the writer is closed without a response).
    """

    async def _run() -> None:
        query = DNSRecord.question("example.com").pack()
        reader = _fed_queryReader(query)
        writer = _FakeWriter()
        await tcp_server_mod._handle_conn(
            reader, writer, lambda q, ip: b"", idle_timeout=1.0
        )
        assert writer.closed is True

    asyncio.run(_run())


def test_handle_conn_write_failure_breaks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A failed framed write stops the connection loop.

    Inputs:
      - One framed query; write_framed patched to return False.

    Outputs:
      - None (assertions that the loop breaks after the failed write).
    """

    async def _fake_write(writer, wire, **kwargs) -> bool:
        return False

    monkeypatch.setattr(tcp_server_mod, "write_framed", _fake_write)

    async def _run() -> None:
        query = DNSRecord.question("example.com").pack()
        reader = _fed_queryReader(query)
        writer = _FakeWriter()
        await tcp_server_mod._handle_conn(
            reader, writer, lambda q, ip: b"resp", idle_timeout=1.0
        )
        assert writer.closed is True

    asyncio.run(_run())


def test_handle_conn_limiter_release_failure_is_logged() -> None:
    """Brief: A raising limiter release is logged, not propagated.

    Inputs:
      - One framed query; limiter.release raises.

    Outputs:
      - None (assertions that the handler completes and closes the writer).
    """

    async def _fake_write(writer, wire, **kwargs) -> bool:
        return True

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(tcp_server_mod, "write_framed", _fake_write)

    async def _run() -> None:
        query = DNSRecord.question("example.com").pack()
        reader = _fed_queryReader(query)
        writer = _FakeWriter()
        await tcp_server_mod._handle_conn(
            reader,
            writer,
            lambda q, ip: b"resp",
            idle_timeout=1.0,
            limiter=_ReleaseBoomLimiter(),
        )
        assert writer.closed is True

    try:
        asyncio.run(_run())
    finally:
        monkeypatch.undo()


def test_handle_conn_overload_writer_close_failure_is_logged() -> None:
    """Brief: A raising writer.close after overload reject is logged.

    Inputs:
      - Deny limiter; writer.close raises; EOF reader.

    Outputs:
      - None (assertions that the handler completes without raising).
    """

    async def _run() -> None:
        reader = asyncio.StreamReader()
        reader.feed_eof()
        writer = _CloseBoomWriter()
        await tcp_server_mod._handle_conn(
            reader,
            writer,
            lambda q, ip: b"",
            idle_timeout=1.0,
            limiter=_DenyLimiter(),
            overload_response="refused",
        )

    asyncio.run(_run())
