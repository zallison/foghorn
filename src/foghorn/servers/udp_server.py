"""Shared UDP wire helpers.

This module hosts the UDP response size-ceiling enforcement and small wire
helpers shared by the asyncio UDP listener and the resolver pipeline. The
threaded UDP listener fallback (ThreadingUDPServer/DNSUDPHandler/serve_udp)
has been removed; UDP is served exclusively via asyncio
(foghorn.servers.udp_asyncio_server).
"""

import logging

from dnslib import RCODE, DNSRecord

from .edns_utils import client_udp_payload_limit

logger = logging.getLogger("foghorn.server")


def _best_effort_echo_client_edns(req: DNSRecord, resp: DNSRecord) -> None:
    """Brief: Echo client EDNS OPT onto a response; ignore helper failures.

    Inputs:
      - req: Parsed client request.
      - resp: Response record mutated in place.

    Outputs:
      - None. Import or helper failures leave ``resp`` unchanged.
    """
    try:
        from .server_response_utils import _echo_client_edns

        _echo_client_edns(req, resp)
    except Exception:
        return


def _best_effort_clear_additional(record: DNSRecord) -> None:
    """Brief: Clear the additional section when shrinking a truncated reply.

    Inputs:
      - record: DNSRecord whose ``ar`` list should be emptied.

    Outputs:
      - None. Assignment failures leave the record unchanged.
    """
    try:
        record.ar = []
    except Exception:
        return


def _client_udp_payload_limit(req: DNSRecord) -> int:
    """Brief: Determine the client-advertised UDP response size limit.

    Inputs:
      - req: Parsed DNSRecord request.

    Outputs:
      - int: Client UDP payload limit in bytes. Returns 512 when the client did
        not advertise EDNS(0) support.

    Notes:
      - For EDNS(0) requests, this returns the advertised UDP payload size from
        the OPT RR (rclass), clamped to >= 512.
    """

    return client_udp_payload_limit(req)


def _pack_minimal_tc_header(*, req_id: int, rcode: int, rd: bool = True) -> bytes:
    """Brief: Build a minimal DNS response header with TC=1.

    Inputs:
      - req_id: DNS transaction id.
      - rcode: Integer response code (0-15).
      - rd: Whether to set the RD bit.

    Outputs:
      - bytes: 12-byte DNS header.

    Notes:
      - Used only as a last-resort when dnslib packing cannot produce a response
        under a configured size ceiling.
    """

    try:
        rid = int(req_id) & 0xFFFF
    except Exception:
        rid = 0

    try:
        rc = int(rcode) & 0xF
    except Exception:
        rc = int(RCODE.SERVFAIL) & 0xF

    flags = 0x8000  # QR=1
    flags |= 0x0200  # TC=1
    flags |= 0x0080  # RA=1
    if rd:
        flags |= 0x0100
    flags |= rc

    # QD/AN/NS/AR all zero.
    return (
        int(rid).to_bytes(2, "big")
        + int(flags).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
        + (0).to_bytes(2, "big")
    )


def enforce_udp_response_size_ceiling(
    query_wire: bytes,
    response_wire: bytes,
    *,
    server_max_bytes: int | None = None,
) -> bytes:
    """Brief: Enforce a UDP response size ceiling; signal truncation with TC=1.

    Inputs:
      - query_wire: Wire-format DNS request bytes.
      - response_wire: Wire-format DNS response bytes.
      - server_max_bytes: Optional explicit server-side UDP ceiling override. When
        None, this uses the active RuntimeSnapshot.edns_udp_payload as the server-side
        ceiling.

    Outputs:
      - bytes: Response bytes. When the original response exceeds the effective
        ceiling, a smaller response is synthesized with TC=1 so the client can
        retry over TCP.

    Effective ceiling:
      - client_limit: client EDNS UDP payload size when present; otherwise 512.
      - server_limit: server_max_bytes when set; otherwise RuntimeSnapshot.edns_udp_payload.
      - effective = min(client_limit, server_limit)

    Notes:
      - This helper is designed for use on UDP listener hot paths and is best-effort.
      - When packing a dnslib DNSRecord cannot fit under the ceiling (for example,
        due to extreme configuration), a minimal 12-byte header-only response is
        returned when possible.
    """

    if not response_wire:
        return response_wire

    try:
        resp_bytes = bytes(response_wire)
    except Exception:
        return response_wire

    # Parse request to determine client limit and to construct truncated replies.
    try:
        req = DNSRecord.parse(query_wire)
    except Exception:
        return resp_bytes

    client_limit = _client_udp_payload_limit(req)

    if server_max_bytes is None:
        try:
            from foghorn.runtime_config import get_runtime_snapshot

            server_max_bytes = int(get_runtime_snapshot().edns_udp_payload or 1232)
        except Exception:
            server_max_bytes = 1232

    try:
        server_limit = max(0, int(server_max_bytes))
    except Exception:
        server_limit = 1232

    effective = min(client_limit, server_limit) if server_limit > 0 else client_limit

    if effective <= 0:
        return resp_bytes

    if len(resp_bytes) <= effective:
        return resp_bytes

    # Determine rcode from the oversized response when possible.
    rcode = int(RCODE.SERVFAIL)
    try:
        parsed_resp = DNSRecord.parse(resp_bytes)
        rcode = int(getattr(parsed_resp.header, "rcode", int(RCODE.SERVFAIL)))
    except Exception:
        rcode = int(RCODE.SERVFAIL)

    # Build a minimal response based on the request.
    try:
        r = req.reply()
        r.header.rcode = rcode
        r.header.tc = 1

        # Echo client EDNS OPT when possible so EDNS-capable clients can still
        # see a consistent EDNS envelope.
        _best_effort_echo_client_edns(req, r)

        out = r.pack()
        if len(out) <= effective:
            return _set_response_id(out, req.header.id)

        # If OPT makes the response too large, retry without additional records.
        _best_effort_clear_additional(r)

        out2 = r.pack()
        if len(out2) <= effective:
            return _set_response_id(out2, req.header.id)

        # Last resort: header-only truncated response.
        rd_flag = bool(getattr(req.header, "rd", 1))
        return _pack_minimal_tc_header(req_id=req.header.id, rcode=rcode, rd=rd_flag)
    except Exception:
        # Do not risk returning invalid bytes; keep the original response.
        return resp_bytes


def _set_response_id(wire: bytes, req_id: int) -> bytes:
    """Ensure the response DNS ID matches the request ID.

    Inputs:
      - wire: bytes-like DNS response (bytes, bytearray, or memoryview)
      - req_id: int request ID to set in the first two bytes
    Outputs:
      - bytes: response with corrected ID

    This helper delegates to the shared implementation in
    foghorn.servers.server_response_utils so that ID-rewrite behaviour is
    consistent across UDP and non-UDP paths.
    """
    from .server_response_utils import _set_response_id as _shared_set_response_id

    return _shared_set_response_id(wire, req_id)
