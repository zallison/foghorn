"""Brief: Coverage gap tests for foghorn.servers.tcp_server limiter and handler.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import asyncio
from typing import Any

from dnslib import DNSRecord

import foghorn.servers.tcp_server as tcp_server_mod


def _query_frame(name: str = "example.com") -> bytes:
    wire = DNSRecord.question(name).pack()
    return len(wire).to_bytes(2, "big") + wire


class _FakeReader:
    """Brief: StreamReader stand-in that replays canned bytes.

    Inputs:
      - chunks: list of bytes returned by successive read() calls.

    Outputs:
      - None.
    """

    def __init__(self, chunks: list[bytes]) -> None:
        self._buffer = b"".join(chunks)

    async def read(self, n: int) -> bytes:
        if self._buffer:
            out, self._buffer = self._buffer[:n], self._buffer[n:]
            return out
        return b""


class _FakeWriter:
    """Brief: StreamWriter stand-in that records framed writes.

    Inputs:
      - peer: value returned by get_extra_info("peername").

    Outputs:
      - None.
    """

    def __init__(self, peer: Any = ("1.2.3.4", 5353)) -> None:
        self.transport = type("T", (), {"set_write_buffer_limits": lambda self, n: None})()
        self._peer = peer
        self.written: list[bytes] = []
        self.closed = False

    def get_extra_info(self, key: str) -> Any:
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


class _BoomALock:
    """Brief: Async lock stand-in whose __aenter__ raises.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    async def __aenter__(self) -> Any:
        raise RuntimeError("lock boom")

    async def __aexit__(self, *args: object) -> bool:
        return False


class _BoomSem:
    """Brief: Semaphore stand-in whose release() raises.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    def release(self) -> None:
        raise RuntimeError("sem boom")


def test_limiter_release_decrements_per_ip_count() -> None:
    """Brief: _ConnLimiter.release decrements then pops per-IP counts.

    Inputs:
      - None.

    Outputs:
      - None; asserts the decrement branch and the pop-on-zero branch.
    """

    async def run() -> None:
        limiter = tcp_server_mod._ConnLimiter(max_connections=5, max_per_ip=3)
        assert await limiter.acquire("1.2.3.4") is True
        assert await limiter.acquire("1.2.3.4") is True

        await limiter.release("1.2.3.4")
        assert limiter._per_ip == {"1.2.3.4": 1}

        await limiter.release("1.2.3.4")
        assert "1.2.3.4" not in limiter._per_ip

    asyncio.run(run())


def test_limiter_acquire_body_failure_returns_false() -> None:
    """Brief: _ConnLimiter.acquire fails closed when bookkeeping raises.

    Inputs:
      - None.

    Outputs:
      - None; asserts False is returned when the lock raises.
    """

    async def run() -> None:
        limiter = tcp_server_mod._ConnLimiter(max_connections=2, max_per_ip=2)
        limiter._lock = _BoomALock()  # type: ignore[assignment]
        assert await limiter.acquire("1.2.3.4") is False

    asyncio.run(run())


def test_limiter_release_sem_failure_is_logged() -> None:
    """Brief: _ConnLimiter.release tolerates semaphore release failures.

    Inputs:
      - None.

    Outputs:
      - None; asserts release() does not raise when the semaphore fails.
    """

    async def run() -> None:
        limiter = tcp_server_mod._ConnLimiter(max_connections=2, max_per_ip=2)
        assert await limiter.acquire("1.2.3.4") is True
        limiter._sem = _BoomSem()  # type: ignore[assignment]
        await limiter.release("1.2.3.4")

    asyncio.run(run())


def test__handle_conn_empty_resolver_response_breaks(monkeypatch) -> None:
    """Brief: _handle_conn breaks when the resolver returns an empty response.

    Inputs:
      - monkeypatch: resolver returns b"".

    Outputs:
      - None; asserts the resolver ran once and nothing was written.
    """

    called = {"n": 0}

    def resolver(q: bytes, ip: str) -> bytes:
        called["n"] += 1
        return b""

    reader = _FakeReader([_query_frame()])
    writer = _FakeWriter()

    async def run() -> None:
        await tcp_server_mod._handle_conn(
            reader=reader,
            writer=writer,
            resolver=resolver,
            idle_timeout=1.0,
        )

    asyncio.run(run())

    assert called["n"] == 1
    assert writer.written == []
    assert writer.closed is True


def test__handle_conn_framed_write_failure_breaks(monkeypatch) -> None:
    """Brief: _handle_conn stops the loop when a framed write fails.

    Inputs:
      - monkeypatch: forces write_framed to return False.

    Outputs:
      - None; asserts the resolver ran once and the loop stopped.
    """

    called = {"n": 0}

    def resolver(q: bytes, ip: str) -> bytes:
        called["n"] += 1
        return b"resp"

    async def fake_write_framed(*args: Any, **kwargs: Any) -> bool:
        return False

    monkeypatch.setattr(tcp_server_mod, "write_framed", fake_write_framed)

    reader = _FakeReader([_query_frame()])
    writer = _FakeWriter()

    async def run() -> None:
        await tcp_server_mod._handle_conn(
            reader=reader,
            writer=writer,
            resolver=resolver,
            idle_timeout=1.0,
        )

    asyncio.run(run())

    assert called["n"] == 1


def test__handle_conn_limiter_release_failure_is_logged(monkeypatch) -> None:
    """Brief: _handle_conn tolerates limiter release failures in the finally block.

    Inputs:
      - monkeypatch: installs a limiter whose release() raises.

    Outputs:
      - None; asserts the handler completes without raising.
    """

    class _FakeLimiter:
        async def acquire(self, ip: str) -> bool:
            return True

        async def release(self, ip: str) -> None:
            raise RuntimeError("release boom")

    reader = _FakeReader([_query_frame()])
    writer = _FakeWriter()

    async def run() -> None:
        await tcp_server_mod._handle_conn(
            reader=reader,
            writer=writer,
            resolver=lambda q, ip: b"",
            idle_timeout=1.0,
            limiter=_FakeLimiter(),  # type: ignore[arg-type]
        )

    asyncio.run(run())
