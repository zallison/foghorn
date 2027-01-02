from __future__ import annotations

"""Asyncio-based DNS-over-UDP server.

Brief:
  Implements a UDP listener using asyncio DatagramProtocol. This is intended to
  be the default UDP listener path, with ThreadingUDPServer retained only as a
  fallback for restricted environments.

Inputs:
  - host/port: UDP bind address
  - resolver: callable (query_bytes, client_ip) -> response_bytes
  - max_inflight / max_inflight_per_ip: bounds on concurrent in-flight queries

Outputs:
  - serve_udp_asyncio(): coroutine that runs forever
"""

import asyncio
import ipaddress
import logging
import threading
from concurrent.futures import Executor
from typing import Any, Callable

from foghorn.servers.overload_response import (
    build_overload_dns_response,
    normalize_overload_response,
)
from foghorn.servers.udp_send import sendto_safe
from foghorn.utils import ip_networks
from foghorn.utils.exception_logging import warn_suppressed_exception

logger = logging.getLogger("foghorn.udp_asyncio")

# RFC 1035 DNS header is 12 bytes.
_DNS_HEADER_BYTES = 12

# Default cap for UDP query payloads. This is intentionally conservative and is
# meant as a DoS guardrail rather than a protocol limit.
DEFAULT_MAX_UDP_QUERY_BYTES = 4096


def _make_overloaded_response(query_wire: bytes) -> bytes | None:
    """Brief: Build a minimal SERVFAIL response for overload shedding.

    Inputs:
      - query_wire: Wire-format DNS query bytes.

    Outputs:
      - bytes | None: A minimal SERVFAIL response (with matching TXID) when
        query_wire contains a transaction ID; otherwise None.

    Notes:
      - This function is used in hot overload paths. It intentionally avoids
        dnslib parsing and constructs only the 12-byte DNS header response.
      - The response sets:
          - QR=1 (response)
          - OPCODE=0
          - AA=0, TC=0, RD=0
          - RA=0, Z=0
          - RCODE=SERVFAIL (2)
          - QDCOUNT=1, ANCOUNT=NSCOUNT=ARCOUNT=0
    """

    return build_overload_dns_response(query_wire, "servfail")


class _UDPProtocol(asyncio.DatagramProtocol):
    """Brief: DatagramProtocol that runs the resolver with in-flight limits.

    Inputs:
      - resolver: callable mapping (query_bytes, client_ip) -> response_bytes
      - executor: optional executor to run resolver in
      - max_inflight: global cap on in-flight resolver calls
      - max_inflight_per_ip: per-source-IP cap on in-flight resolver calls
      - max_inflight_by_cidr: optional list of CIDR bucket limits.

    Outputs:
      - Async UDP handling via datagram_received.
    """

    def __init__(
        self,
        resolver: Callable[[bytes, str], bytes],
        *,
        executor: Executor | None,
        max_inflight: int,
        max_inflight_per_ip: int,
        max_query_bytes: int,
        overload_response: str = "servfail",
        max_inflight_by_cidr: list[dict[str, object]] | None = None,
    ) -> None:
        """Brief: Initialize protocol state.

        Inputs:
          - resolver: Callable (query_bytes, client_ip) -> response_bytes.
          - executor: Optional executor for running the resolver.
          - max_inflight: Global cap on concurrent resolver calls (min 1).
          - max_inflight_per_ip: Per-client cap on concurrent resolver calls (min 1).
          - max_query_bytes: Max UDP payload bytes accepted for a DNS query.
          - overload_response: Overload handling policy ('servfail'|'refused'|'drop').
          - max_inflight_by_cidr: Optional list of dicts with keys:
              - cidr: CIDR string
              - max_inflight: positive integer limit for this CIDR bucket

        Outputs:
          - None; initializes counters and optional CIDR bucket rules.
        """
        self._resolver = resolver
        self._executor = executor
        self._max_inflight = max(1, int(max_inflight))
        self._max_inflight_per_ip = max(1, int(max_inflight_per_ip))
        self._max_query_bytes = max(_DNS_HEADER_BYTES, int(max_query_bytes))
        self._overload_response = normalize_overload_response(overload_response)

        # Optional CIDR bucket limits: partitioned IPv4/IPv6 lists of
        # (network, max_inflight, prefixlen).
        self._cidr_rules_v4: list[tuple[ipaddress.IPv4Network, int, int]] = []
        self._cidr_rules_v6: list[tuple[ipaddress.IPv6Network, int, int]] = []
        if max_inflight_by_cidr:
            for entry in max_inflight_by_cidr:
                if not isinstance(entry, dict):
                    continue
                cidr = entry.get("cidr")
                limit = entry.get("max_inflight")
                if not cidr or limit is None:
                    continue
                net = ip_networks.parse_network(cidr, strict=False)
                if net is None:
                    continue
                try:
                    lim_i = int(limit)  # type: ignore[call-overload]
                except Exception:
                    continue
                if lim_i < 1:
                    continue

                try:
                    prefixlen = int(getattr(net, "prefixlen", 0) or 0)
                except Exception:
                    prefixlen = 0

                if isinstance(net, ipaddress.IPv4Network):
                    self._cidr_rules_v4.append((net, lim_i, prefixlen))
                elif isinstance(net, ipaddress.IPv6Network):
                    self._cidr_rules_v6.append((net, lim_i, prefixlen))

        # Prefer most-specific matches (largest prefixlen) earlier.
        self._cidr_rules_v4.sort(key=lambda x: x[2], reverse=True)
        self._cidr_rules_v6.sort(key=lambda x: x[2], reverse=True)

        self._inflight_total = 0
        self._inflight_per_ip: dict[str, int] = {}
        self._inflight_per_cidr: dict[str, int] = {}

        # Duck-typed on purpose: Python 3.11's selector datagram transport is
        # not an asyncio.DatagramTransport subclass (the ABC mixin landed in
        # 3.12), so this is not always that ABC type. sendto_safe only needs
        # the sendto capability, which every supported version provides.
        self._transport: Any = None

    def _sendto_safe(self, data: bytes, addr: tuple[Any, ...]) -> bool:
        """Brief: Delegate to shared sendto_safe for this protocol transport.

        Inputs:
          - data: Wire bytes to send.
          - addr: Destination address tuple (ip, port) from asyncio.

        Outputs:
          - bool: True when send completed without error; False otherwise.
        """
        return sendto_safe(self._transport, data, addr, log=logger)

    def connection_made(self, transport: asyncio.BaseTransport) -> None:  # noqa: D401
        """Brief: Record the datagram transport.

        Inputs:
          - transport: asyncio transport instance provided by the event loop.

        Outputs:
          - None; stores the transport when it supports ``sendto``.

        Notes:
          - Duck-type on ``sendto`` rather than ``isinstance(transport,
            asyncio.DatagramTransport)``: Python 3.11's selector datagram
            transport does not subclass that ABC (the mixin landed in 3.12), so
            an isinstance check would wrongly drop the transport on 3.11 and
            every reply would be silently discarded. ``sendto`` is the capability
            ``sendto_safe`` actually needs, and every supported version provides
            it.
        """

        if hasattr(transport, "sendto"):
            self._transport = transport

    def connection_lost(self, exc: Exception | None) -> None:  # noqa: D401
        """Brief: Drop the transport reference.

        Inputs:
          - exc: Optional exception (unused).

        Outputs:
          - None; clears the stored transport reference.
        """

        self._transport = None

    def _select_cidr_bucket(self, client_ip: str) -> tuple[str | None, int | None]:
        """Brief: Pick the most-specific matching CIDR bucket for client_ip.

        Inputs:
          - client_ip: Source IP string.

        Outputs:
          - (bucket_key, limit) where bucket_key is a stable string for
            bookkeeping (e.g. '10.0.0.0/8'). Returns (None, None) when no CIDR
            rules match.

        Notes:
          - "Most-specific wins": the matching rule with the largest prefixlen
            is chosen.
          - When multiple rules share the same prefixlen, the smallest
            max_inflight is chosen (stricter within equal specificity).

        Example:
          - Rules:
              - 10.0.0.0/8 => 5
              - 10.1.0.0/16 => 100
            For 10.1.2.3, the /16 rule is chosen and the limit is 100.
        """

        if not self._cidr_rules_v4 and not self._cidr_rules_v6:
            return None, None

        addr = ip_networks.parse_ip(client_ip)
        if addr is None:
            return None, None

        if isinstance(addr, ipaddress.IPv4Address):
            rules: (
                list[tuple[ipaddress.IPv4Network, int, int]]
                | list[tuple[ipaddress.IPv6Network, int, int]]
            ) = self._cidr_rules_v4
        else:
            rules = self._cidr_rules_v6

        if not rules:
            return None, None

        best_net = None
        best_limit: int | None = None
        best_prefix = -1

        for net, limit, prefix in rules:
            try:
                if addr not in net:
                    continue
            except Exception:
                continue

            if prefix > best_prefix:
                best_prefix = prefix
                best_limit = int(limit)
                best_net = net
            elif prefix == best_prefix:
                if best_limit is None or int(limit) < int(best_limit):
                    best_limit = int(limit)
                    best_net = net

        if best_net is None or best_limit is None:
            return None, None
        return str(best_net), int(best_limit)

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:  # noqa: D401
        """Brief: Handle one UDP datagram.

        Inputs:
          - data: Raw UDP payload bytes (DNS message).
          - addr: Address tuple provided by asyncio (ip, port).

        Outputs:
          - None; schedules background resolver work or sheds load with SERVFAIL.
        """

        if len(data) < _DNS_HEADER_BYTES or len(data) > self._max_query_bytes:
            # Drop invalid/oversized packets silently (no response) to avoid
            # amplification and wasted work on attack traffic.
            return

        client_ip = addr[0] if isinstance(addr, tuple) and addr else "0.0.0.0"

        # All callbacks run on the event loop thread, so we can update counters
        # synchronously without additional locking.
        cur_ip = int(self._inflight_per_ip.get(client_ip, 0) or 0)

        bucket_key, bucket_limit = self._select_cidr_bucket(client_ip)
        cur_bucket = 0
        if bucket_key is not None and bucket_limit is not None:
            cur_bucket = int(self._inflight_per_cidr.get(bucket_key, 0) or 0)

        if self._inflight_total >= self._max_inflight:
            limited = True
        elif cur_ip >= self._max_inflight_per_ip:
            limited = True
        elif (
            bucket_key is not None and bucket_limit is not None and cur_bucket >= int(bucket_limit)
        ):
            limited = True
        else:
            limited = False

        if limited:
            resp = build_overload_dns_response(data, self._overload_response)
            if resp:
                self._sendto_safe(resp, addr)
            return

        self._inflight_total += 1
        self._inflight_per_ip[client_ip] = cur_ip + 1
        if bucket_key is not None and bucket_limit is not None:
            self._inflight_per_cidr[bucket_key] = cur_bucket + 1

        loop = asyncio.get_running_loop()
        loop.create_task(self._handle_one(data, addr, client_ip, bucket_key))

    async def _handle_one(
        self, data: bytes, addr: tuple[Any, ...], client_ip: str, bucket_key: str | None
    ) -> None:
        """Brief: Resolve a single datagram and reply (best-effort).

        Inputs:
          - data: DNS query wire bytes.
          - addr: UDP client address tuple.
          - client_ip: Normalized client IP string.
          - bucket_key: Optional CIDR bucket key for inflight accounting.

        Outputs:
          - None; sends a UDP response when available.

        Notes:
          - Errors are swallowed to avoid killing the datagram protocol.
          - Inflight counters are decremented in a finally block.
        """
        try:
            loop = asyncio.get_running_loop()
            resp: bytes | None = await loop.run_in_executor(
                self._executor, self._resolver, data, client_ip
            )
            if resp:
                self._sendto_safe(resp, addr)
        except Exception as _exc:
            # Defensive: do not crash the protocol on resolver failures.
            # Send failures are handled inside _sendto_safe and must not
            # reach this path (avoids logging them as resolver errors or
            # attempting a useless fallback SERVFAIL).
            logger.debug("Resolver error for %s: %s", client_ip, _exc, exc_info=True)
            resp = _make_overloaded_response(data)
            if resp:
                self._sendto_safe(resp, addr)
        finally:
            try:
                self._inflight_total = max(0, int(self._inflight_total) - 1)
                cur = int(self._inflight_per_ip.get(client_ip, 0) or 0)
                if cur <= 1:
                    self._inflight_per_ip.pop(client_ip, None)
                else:
                    self._inflight_per_ip[client_ip] = cur - 1

                if bucket_key:
                    cur_b = int(self._inflight_per_cidr.get(bucket_key, 0) or 0)
                    if cur_b <= 1:
                        self._inflight_per_cidr.pop(bucket_key, None)
                    else:
                        self._inflight_per_cidr[bucket_key] = cur_b - 1

                # Defensive recovery: if counter bookkeeping ever drifts and the
                # dict grows unexpectedly, reset it rather than leaking memory.
                if len(self._inflight_per_ip) > (self._max_inflight * 2):
                    logger.warning(
                        "inflight_per_ip size %d exceeds safety cap; clearing",
                        len(self._inflight_per_ip),
                    )
                    self._inflight_per_ip.clear()
            except Exception:  # pragma: nocover - defensive: counter bookkeeping should not raise
                # If counters drift due to an unexpected exception, keep going.
                warn_suppressed_exception(
                    "best-effort operation failed in servers/udp_asyncio_server.py:_UDPProtocol._handle_one",
                    logger=logger,
                )


async def serve_udp_asyncio(
    host: str,
    port: int,
    resolver: Callable[[bytes, str], bytes],
    *,
    max_inflight: int = 1024,
    max_inflight_per_ip: int = 64,
    max_query_bytes: int = DEFAULT_MAX_UDP_QUERY_BYTES,
    overload_response: str = "servfail",
    max_inflight_by_cidr: list[dict[str, object]] | None = None,
    executor: Executor | None = None,
    stop_event: asyncio.Event | None = None,
    started: threading.Event | None = None,
    transport_out: dict[str, object] | None = None,
    bound_addr_out: dict[str, object] | None = None,
) -> None:
    """Brief: Serve DNS-over-UDP using asyncio.

    Inputs:
      - host: Bind address.
      - port: Bind port.
      - resolver: Callable (query_bytes, client_ip) -> response_bytes.
      - max_inflight: Global cap on concurrent in-flight resolver calls.
      - max_inflight_per_ip: Per-client-IP cap on in-flight resolver calls.
      - max_query_bytes: Max UDP payload bytes accepted for a DNS query.
      - overload_response: Overload handling policy ('servfail'|'refused'|'drop').
      - max_inflight_by_cidr: Optional list of CIDR bucket limits.
      - executor: Optional executor used to run the synchronous resolver.
      - stop_event: Optional asyncio.Event used to request shutdown.
      - started: Optional threading.Event set after the UDP socket is bound.
      - transport_out: Optional dict used to expose the underlying transport.
      - bound_addr_out: Optional dict used to expose the actually-bound socket
        address as ``{"bound": (host, port)}`` from ``getsockname()``. Wildcard
        binds report the wildcard ('0.0.0.0'/'::'), so callers can compare real
        bind state against upstream IPs (see foghorn.config.os_upstreams).

    Outputs:
      - None (runs forever until stop_event is set or the event loop is stopped).
    """

    loop = asyncio.get_running_loop()
    transport, _protocol = await loop.create_datagram_endpoint(
        lambda: _UDPProtocol(
            resolver,
            executor=executor,
            max_inflight=max_inflight,
            max_inflight_per_ip=max_inflight_per_ip,
            max_query_bytes=max_query_bytes,
            overload_response=overload_response,
            max_inflight_by_cidr=max_inflight_by_cidr,
        ),
        local_addr=(host, int(port)),
    )

    if transport_out is not None:
        try:
            transport_out["transport"] = transport
        except Exception:  # pragma: nocover - defensive: transport_out may be a hostile mapping
            warn_suppressed_exception(
                "best-effort operation failed in servers/udp_asyncio_server.py:serve_udp_asyncio",
                logger=logger,
            )

    # Capture the real bind state on the listener thread (the transport lives
    # there); best-effort so a transport without get_extra_info cannot kill the
    # listener. Callers treat a missing entry as "bind state unavailable".
    if bound_addr_out is not None:
        try:
            sockname = transport.get_extra_info("sockname")
            if isinstance(sockname, tuple) and len(sockname) >= 2:
                bound_addr_out["bound"] = (str(sockname[0]), int(sockname[1]))
        except Exception:  # pragma: nocover - defensive: sockname read should not raise
            warn_suppressed_exception(
                "best-effort operation failed in servers/udp_asyncio_server.py:serve_udp_asyncio",
                logger=logger,
            )

    if started is not None:
        try:
            started.set()
        except Exception:  # pragma: nocover - defensive: threading.Event.set should not raise
            warn_suppressed_exception(
                "best-effort operation failed in servers/udp_asyncio_server.py:serve_udp_asyncio",
                logger=logger,
            )

    try:
        if stop_event is None:
            await asyncio.Future()
        else:
            await stop_event.wait()
    finally:
        try:
            transport.close()
        except Exception:  # pragma: nocover - defensive: transport.close() should not raise
            warn_suppressed_exception(
                "best-effort operation failed in servers/udp_asyncio_server.py:serve_udp_asyncio",
                logger=logger,
            )


class UDPAsyncioServerHandle:
    """Brief: Threaded handle for an asyncio-based UDP DNS listener.

    Inputs:
      - host/port/resolver/max_inflight/max_inflight_per_ip/executor: passed to serve_udp_asyncio.

    Outputs:
      - UDPAsyncioServerHandle with stop() and thread access.

    Notes:
      - This exists so foghorn.main can treat UDP like other listeners while still
        being able to stop the server during coordinated shutdown.
      - ``bound_address`` exposes the actually-bound socket address captured
        from ``getsockname()`` on the listener thread (None when unavailable),
        so startup can compare real bind state against upstream IPs.
    """

    def __init__(
        self,
        *,
        thread: threading.Thread,
        loop: asyncio.AbstractEventLoop | None,
        stop_event: asyncio.Event | None,
        transport_holder: dict[str, object],
        bound_holder: dict[str, object] | None = None,
    ) -> None:
        """Brief: Create a handle to a threaded asyncio UDP listener.

        Inputs:
          - thread: Listener thread.
          - loop: Event loop running on the listener thread (or None).
          - stop_event: asyncio.Event used to request shutdown (or None).
          - transport_holder: Mapping that may contain the underlying transport.
          - bound_holder: Mapping that may contain the "bound" (host, port)
            tuple captured via getsockname() (or None for stub/test handles).

        Outputs:
          - None; stores references for stop() and inspection.
        """
        self.thread = thread
        self._loop = loop
        self._stop_event = stop_event
        self._transport_holder = transport_holder
        self._bound_holder = bound_holder

    @property
    def bound_address(self) -> tuple[str, int] | None:
        """Brief: Return the actually-bound socket address, or None.

        Inputs:
          - None.

        Outputs:
          - tuple[str, int] | None: ``(host, port)`` from getsockname() when
            the listener captured its bind state; None when unavailable (e.g.
            stubbed threads or transports without sockname support). Callers
            fall back to config-derived identities in that case.
        """

        holder = self._bound_holder
        if not isinstance(holder, dict):
            return None
        value = holder.get("bound")
        if (
            isinstance(value, tuple)
            and len(value) == 2
            and isinstance(value[0], str)
            and isinstance(value[1], int)
        ):
            return value[0], value[1]
        return None

    def stop(self) -> None:
        """Brief: Request graceful shutdown of the asyncio UDP listener.

        Inputs:
          - None

        Outputs:
          - None; schedules stop_event on the server thread.
        """

        if self._loop is None or self._stop_event is None:
            return
        try:
            self._loop.call_soon_threadsafe(self._stop_event.set)
        except Exception:
            return


def start_udp_asyncio_threaded(
    host: str,
    port: int,
    resolver: Callable[[bytes, str], bytes],
    *,
    max_inflight: int = 1024,
    max_inflight_per_ip: int = 64,
    max_query_bytes: int = DEFAULT_MAX_UDP_QUERY_BYTES,
    overload_response: str = "servfail",
    max_inflight_by_cidr: list[dict[str, object]] | None = None,
    executor: Executor | None = None,
    startup_timeout_s: float = 2.0,
    thread_name: str = "foghorn-udp",
) -> UDPAsyncioServerHandle:
    """Brief: Start an asyncio UDP DNS server on a dedicated daemon thread.

    Inputs:
      - host: Bind address.
      - port: Bind port.
      - resolver: Callable (query_bytes, client_ip) -> response_bytes.
      - max_inflight: Global cap on in-flight resolver calls.
      - max_inflight_per_ip: Per-client-IP cap on in-flight resolver calls.
      - max_query_bytes: Max UDP payload bytes accepted for a DNS query.
      - overload_response: Overload handling policy ('servfail'|'refused'|'drop').
      - max_inflight_by_cidr: Optional list of CIDR bucket limits.
      - executor: Optional executor used to run resolver.
      - startup_timeout_s: Max seconds to wait for the socket bind to complete.
      - thread_name: Name assigned to the listener thread.

    Outputs:
      - UDPAsyncioServerHandle: Handle used to stop the listener.

    Raises:
      - PermissionError / OSError / Exception: When binding or event loop creation
        fails. Exceptions are surfaced synchronously after waiting for startup.
    """

    started = threading.Event()
    transport_holder: dict[str, object] = {}
    bound_holder: dict[str, object] = {}
    state: dict[str, object] = {"exc": None, "loop": None, "stop": None}

    def _runner() -> None:
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            stop_event = asyncio.Event()
            state["loop"] = loop
            state["stop"] = stop_event
            loop.run_until_complete(
                serve_udp_asyncio(
                    host,
                    int(port),
                    resolver,
                    max_inflight=max_inflight,
                    max_inflight_per_ip=max_inflight_per_ip,
                    max_query_bytes=max_query_bytes,
                    overload_response=overload_response,
                    max_inflight_by_cidr=max_inflight_by_cidr,
                    executor=executor,
                    stop_event=stop_event,
                    started=started,
                    transport_out=transport_holder,
                    bound_addr_out=bound_holder,
                )
            )
        except Exception as exc:
            state["exc"] = exc
            try:
                started.set()
            except Exception:  # pragma: nocover - defensive: threading.Event.set should not raise
                warn_suppressed_exception(
                    "best-effort operation failed in servers/udp_asyncio_server.py:start_udp_asyncio_threaded._runner",
                    logger=logger,
                )
        finally:
            try:
                loop = state.get("loop")  # type: ignore[assignment]
                if isinstance(loop, asyncio.AbstractEventLoop):
                    loop.close()
            except (
                Exception
            ):  # pragma: nocover - defensive: loop close may fail in unusual interpreter shutdown cases
                warn_suppressed_exception(
                    "best-effort operation failed in servers/udp_asyncio_server.py:start_udp_asyncio_threaded._runner",
                    logger=logger,
                )

    t = threading.Thread(target=_runner, name=str(thread_name), daemon=True)
    t.start()

    # Wait for the bind to complete (or fail) so callers can decide on fallbacks.
    try:
        started.wait(timeout=float(startup_timeout_s))
    except Exception:  # pragma: nocover - defensive: threading.Event.wait should not raise
        warn_suppressed_exception(
            "best-effort operation failed in servers/udp_asyncio_server.py:start_udp_asyncio_threaded",
            logger=logger,
        )

    if not started.is_set():
        logger.warning(
            "UDP listener on %s:%d did not signal startup within %.1fs",
            host,
            int(port),
            float(startup_timeout_s),
        )

    exc = state.get("exc")
    if isinstance(exc, BaseException):
        raise exc

    loop = state.get("loop")
    stop_event = state.get("stop")

    # If the thread was started with a test stub that does not execute the
    # target, the loop/stop_event will not be populated. Treat this as a
    # best-effort start rather than failing hard so unit tests can stub
    # Thread.start() without binding real sockets.
    if not isinstance(loop, asyncio.AbstractEventLoop) or not isinstance(stop_event, asyncio.Event):
        loop = None
        stop_event = None

    return UDPAsyncioServerHandle(
        thread=t,
        loop=loop,
        stop_event=stop_event,
        transport_holder=transport_holder,
        bound_holder=bound_holder,
    )
