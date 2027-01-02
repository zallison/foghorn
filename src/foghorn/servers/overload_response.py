from __future__ import annotations

"""Helpers for transport overload response policy handling.

Brief:
  Provides shared normalization and DNS wire-building helpers used by listener
  overload/limit paths (UDP/TCP/DoT) so behavior is consistent across
  transports.

Inputs:
  - Raw policy values from config (e.g. "servfail", "refused", "drop").
  - Original DNS query wire bytes (for TXID preservation).

Outputs:
  - Normalized overload policy strings.
  - Minimal DNS response wire bytes for SERVFAIL/REFUSED, or None for drop.
"""

import asyncio
import logging
from typing import Final

from foghorn.security_limits import MAX_DNS_TCP_MESSAGE_BYTES
from foghorn.servers.tcp_framed_write import write_framed

logger = logging.getLogger("foghorn.servers.overload_response")


OVERLOAD_RESPONSE_SERVFAIL: Final[str] = "servfail"
OVERLOAD_RESPONSE_REFUSED: Final[str] = "refused"
OVERLOAD_RESPONSE_DROP: Final[str] = "drop"

ALLOWED_OVERLOAD_RESPONSES: Final[frozenset[str]] = frozenset(
    {
        OVERLOAD_RESPONSE_SERVFAIL,
        OVERLOAD_RESPONSE_REFUSED,
        OVERLOAD_RESPONSE_DROP,
    }
)


def normalize_overload_response(value: object, *, default: str = OVERLOAD_RESPONSE_SERVFAIL) -> str:
    """Brief: Normalize overload policy to one of servfail/refused/drop.

    Inputs:
      - value: Candidate policy value from config.
      - default: Fallback policy when value is missing/invalid.

    Outputs:
      - str: One of 'servfail', 'refused', or 'drop'.
    """

    default_norm = str(default or OVERLOAD_RESPONSE_SERVFAIL).strip().lower()
    if default_norm not in ALLOWED_OVERLOAD_RESPONSES:
        default_norm = OVERLOAD_RESPONSE_SERVFAIL

    candidate = str(value or "").strip().lower()
    if candidate in ALLOWED_OVERLOAD_RESPONSES:
        return candidate
    return default_norm


def _build_minimal_dns_overload_header(query_wire: bytes, *, rcode: int) -> bytes | None:
    """Brief: Build a minimal 12-byte DNS response header for overload handling.

    Inputs:
      - query_wire: Original DNS query wire bytes.
      - rcode: DNS RCODE integer (e.g. 2=SERVFAIL, 5=REFUSED).

    Outputs:
      - bytes | None: Minimal DNS response header with matching TXID, or None
        when query_wire is too short to carry a transaction ID.
    """

    if len(query_wire) < 2:
        return None

    txid = query_wire[0:2]
    flags_hi = 0x80
    flags_lo = int(rcode) & 0x0F
    return (
        txid + bytes((flags_hi, flags_lo)) + b"\x00\x01" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00"
    )


def build_overload_dns_response(query_wire: bytes, overload_response: str) -> bytes | None:
    """Brief: Build policy-selected DNS overload response wire bytes.

    Inputs:
      - query_wire: Original DNS query wire bytes.
      - overload_response: Policy string ('servfail'|'refused'|'drop').

    Outputs:
      - bytes | None:
        - SERVFAIL minimal response when policy is servfail.
        - REFUSED minimal response when policy is refused.
        - None when policy is drop.
    """

    policy = normalize_overload_response(overload_response)
    if policy == OVERLOAD_RESPONSE_DROP:
        return None
    if policy == OVERLOAD_RESPONSE_REFUSED:
        return _build_minimal_dns_overload_header(query_wire, rcode=5)
    return _build_minimal_dns_overload_header(query_wire, rcode=2)


async def _read_exact(reader: asyncio.StreamReader, n: int) -> bytes:
    """
    Read exactly n bytes from an asyncio StreamReader.

    Inputs:
      - reader: asyncio.StreamReader
      - n: Number of bytes to read
    Outputs:
      - bytes: Exactly n bytes unless EOF occurs early.

    Example:
      >>> await _read_exact(reader, 2)
    """
    data = b""
    while len(data) < n:
        chunk = await reader.read(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


async def send_connection_overload_response(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    overload_response: str,
    idle_timeout: float,
) -> None:
    """Brief: Attempt to send one framed DNS overload response.

    Inputs:
      - reader/writer: asyncio stream objects for the rejected connection.
      - overload_response: Policy ('servfail'|'refused'|'drop').
      - idle_timeout: Idle timeout used to bound best-effort reads.

    Outputs:
      - None; writes at most one framed DNS response when policy permits.
    """

    policy = normalize_overload_response(overload_response, default=OVERLOAD_RESPONSE_DROP)
    if policy == OVERLOAD_RESPONSE_DROP:
        return

    timeout = min(1.0, max(0.05, float(idle_timeout or 0.0)))
    try:
        hdr = await asyncio.wait_for(_read_exact(reader, 2), timeout=timeout)
        if len(hdr) != 2:
            return
        ln = int.from_bytes(hdr, byteorder="big")
        if ln <= 0 or ln > int(MAX_DNS_TCP_MESSAGE_BYTES):
            return

        query = await asyncio.wait_for(_read_exact(reader, ln), timeout=timeout)
        if len(query) != ln:
            return

        response = build_overload_dns_response(query, policy)
        if not response:
            return

        await write_framed(writer, response, log=logger)
    except Exception:
        return
