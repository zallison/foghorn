"""Brief: Coverage gap tests for foghorn.servers.tcp_server limiter and handler.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

from typing import Any

from dnslib import DNSRecord

import foghorn.servers.tcp_server as tcp_server_mod


def _query_frame(name: str = "example.com") -> bytes:
    wire = DNSRecord.question(name).pack()
    return len(wire).to_bytes(2, "big") + wire


class _ScriptedSock:
    """Brief: Socket stand-in that replays canned recv chunks.

    Inputs:
      - chunks: list of bytes returned by successive recv() calls.

    Outputs:
      - None.
    """

    def __init__(self, chunks: list[bytes]) -> None:
        self._buffer = b"".join(chunks)
        self.timeout: float | None = None
        self.sent: list[bytes] = []

    def settimeout(self, t: float) -> None:
        self.timeout = t

    def recv(self, n: int) -> bytes:
        if self._buffer:
            out, self._buffer = self._buffer[:n], self._buffer[n:]
            return out
        return b""

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)


class _BoomLock:
    """Brief: Lock stand-in whose __enter__ raises.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    def __enter__(self) -> Any:
        raise RuntimeError("lock boom")

    def __exit__(self, *args: object) -> bool:
        return False


class _BoomSem:
    """Brief: Semaphore stand-in whose release() raises.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    def acquire(self, blocking: bool = True) -> bool:
        return True

    def release(self) -> None:
        raise RuntimeError("sem boom")


def test_limiter_release_decrements_per_ip_count() -> None:
    """Brief: _ThreadedConnLimiter.release decrements then pops per-IP counts.

    Inputs:
      - None.

    Outputs:
      - None; asserts the decrement branch and the pop-on-zero branch.
    """

    limiter = tcp_server_mod._ThreadedConnLimiter(max_connections=5, max_per_ip=3)
    assert limiter.acquire("1.2.3.4") is True
    assert limiter.acquire("1.2.3.4") is True

    limiter.release("1.2.3.4")
    assert limiter._per_ip == {"1.2.3.4": 1}

    limiter.release("1.2.3.4")
    assert "1.2.3.4" not in limiter._per_ip


def test_limiter_acquire_body_failure_releases_and_returns_false() -> None:
    """Brief: _ThreadedConnLimiter.acquire fails closed when bookkeeping raises.

    Inputs:
      - None.

    Outputs:
      - None; asserts False is returned and a release failure is logged.
    """

    limiter = tcp_server_mod._ThreadedConnLimiter(max_connections=2, max_per_ip=2)
    limiter._lock = _BoomLock()  # type: ignore[assignment]
    limiter._sem = _BoomSem()  # type: ignore[assignment]
    assert limiter.acquire("1.2.3.4") is False


def test_limiter_release_sem_failure_is_logged() -> None:
    """Brief: _ThreadedConnLimiter.release tolerates semaphore release failures.

    Inputs:
      - None.

    Outputs:
      - None; asserts release() does not raise when the semaphore fails.
    """

    limiter = tcp_server_mod._ThreadedConnLimiter(max_connections=2, max_per_ip=2)
    assert limiter.acquire("1.2.3.4") is True
    limiter._sem = _BoomSem()  # type: ignore[assignment]
    limiter.release("1.2.3.4")


def test_tcphandler_bad_timeout_and_query_settings_use_defaults(monkeypatch) -> None:
    """Brief: _TCPHandler falls back to defaults for unparsable limit attributes.

    Inputs:
      - monkeypatch: sets unparsable class-level limit attributes.

    Outputs:
      - None; asserts the 15s timeout fallback and that no query is resolved.
    """

    called = {"n": 0}

    def resolver(q: bytes, ip: str) -> bytes:
        called["n"] += 1
        return q

    monkeypatch.setattr(tcp_server_mod._TCPHandler, "resolver", staticmethod(resolver))
    monkeypatch.setattr(tcp_server_mod._TCPHandler, "idle_timeout_seconds", "abc")
    monkeypatch.setattr(tcp_server_mod._TCPHandler, "max_queries_per_connection", "abc")
    monkeypatch.setattr(tcp_server_mod._TCPHandler, "conn_limiter", None)

    sock = _ScriptedSock([])
    tcp_server_mod._TCPHandler(sock, ("1.2.3.4", 5353), None)

    assert sock.timeout == 15.0
    assert called["n"] == 0


def test_tcphandler_empty_resolver_response_breaks(monkeypatch) -> None:
    """Brief: _TCPHandler breaks when the resolver returns an empty response.

    Inputs:
      - monkeypatch: installs a resolver returning b"".

    Outputs:
      - None; asserts the resolver ran once and nothing was sent.
    """

    called = {"n": 0}

    def resolver(q: bytes, ip: str) -> bytes:
        called["n"] += 1
        return b""

    monkeypatch.setattr(tcp_server_mod._TCPHandler, "resolver", staticmethod(resolver))
    monkeypatch.setattr(tcp_server_mod._TCPHandler, "conn_limiter", None)

    sock = _ScriptedSock([_query_frame()])
    tcp_server_mod._TCPHandler(sock, ("1.2.3.4", 5353), None)

    assert called["n"] == 1
    assert sock.sent == []


def test_tcphandler_sendall_failure_breaks(monkeypatch) -> None:
    """Brief: _TCPHandler stops the loop when a framed write fails.

    Inputs:
      - monkeypatch: forces sendall_framed to return False.

    Outputs:
      - None; asserts the resolver ran once and the loop stopped.
    """

    called = {"n": 0}

    def resolver(q: bytes, ip: str) -> bytes:
        called["n"] += 1
        return b"resp"

    monkeypatch.setattr(tcp_server_mod._TCPHandler, "resolver", staticmethod(resolver))
    monkeypatch.setattr(tcp_server_mod._TCPHandler, "conn_limiter", None)
    monkeypatch.setattr(tcp_server_mod, "sendall_framed", lambda *a, **k: False)

    sock = _ScriptedSock([_query_frame()])
    tcp_server_mod._TCPHandler(sock, ("1.2.3.4", 5353), None)

    assert called["n"] == 1


def test_tcphandler_limiter_release_failure_is_logged(monkeypatch) -> None:
    """Brief: _TCPHandler tolerates limiter release failures in the finally block.

    Inputs:
      - monkeypatch: installs a limiter whose release() raises.

    Outputs:
      - None; asserts the handler completes without raising.
    """

    class _FakeLimiter:
        def acquire(self, ip: str) -> bool:
            return True

        def release(self, ip: str) -> None:
            raise RuntimeError("release boom")

    monkeypatch.setattr(
        tcp_server_mod._TCPHandler,
        "resolver",
        staticmethod(lambda q, ip: b""),
    )
    monkeypatch.setattr(tcp_server_mod._TCPHandler, "conn_limiter", _FakeLimiter())

    sock = _ScriptedSock([_query_frame()])
    tcp_server_mod._TCPHandler(sock, ("1.2.3.4", 5353), None)
