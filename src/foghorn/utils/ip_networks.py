"""Brief: Shared IP parsing and CIDR membership helpers.

Inputs/Outputs:
  - Parsing helpers for IP addresses and networks.
  - Membership helpers for CIDR allow/deny lists.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable

from foghorn.utils.register_caches import registered_lru_cache

logger = logging.getLogger(__name__)


@registered_lru_cache(maxsize=4096)
def parse_ip(
    value: object,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Brief: Parse a candidate value into an ipaddress address object.

    Inputs:
      - value: Candidate IP value; coerced with ``str(value).strip()``.

    Outputs:
      - IPv4Address/IPv6Address instance, or None when coercion/parsing fails.

    Example:
      >>> str(parse_ip("192.0.2.1"))
      '192.0.2.1'
    """
    try:
        return ipaddress.ip_address(str(value).strip())
    except Exception as exc:
        logger.debug("unparseable IP value: %s", exc, exc_info=True)
        return None


def is_loopback_host(host: object) -> bool:
    """Brief: Return True when a host value names the local loopback.

    Inputs:
      - host: Hostname or IP literal from configuration (bind hosts, backend
        hosts, URL hostnames); coerced with ``str(value).strip().lower()``.

    Outputs:
      - bool: True for ``localhost`` and loopback IP literals (127.0.0.0/8,
        ::1); False for anything else.

    Notes:
      - Conservative classification: other hostnames, blank values, and
        unparseable text are treated as non-loopback, so plaintext-posture
        checks fail closed for remote targets.
    """
    text = str(host or "").strip().lower()
    if not text:
        return False
    if text == "localhost":
        return True
    addr = parse_ip(text)
    return bool(addr is not None and addr.is_loopback)


@registered_lru_cache(maxsize=4096)
def parse_network(
    value: object,
    *,
    strict: bool = False,
) -> ipaddress._BaseNetwork | None:
    """Brief: Parse a CIDR or IP string into an ipaddress network.

    Inputs:
      - value: Candidate CIDR or IP value; coerced with ``str(value).strip()``.
      - strict: Passed to ip_network when CIDR is provided (default False).

    Outputs:
      - IPv4Network/IPv6Network instance, or None when coercion/parsing fails.

    Notes:
      - IP literals without a slash are converted to a single-host network.
      - None/blank values return None.
    """
    if value is None:
        return None
    try:
        text = str(value).strip()
    except Exception as exc:
        logger.debug("unconvertible network value: %s", exc, exc_info=True)
        return None
    if not text:
        return None
    try:
        if "/" in text:
            return ipaddress.ip_network(text, strict=strict)
        addr = ipaddress.ip_address(text)
        return ipaddress.ip_network(addr)
    except Exception as exc:
        logger.debug("unparseable network value: %s", exc, exc_info=True)
        return None


@registered_lru_cache(maxsize=131072)
def _ip_in_network(
    ip: ipaddress._BaseAddress,
    network: ipaddress._BaseNetwork,
) -> bool:
    """Brief: Cached IP membership check for one parsed network.

    Inputs:
      - ip: IPv4Address or IPv6Address instance.
      - network: Parsed IPv4Network or IPv6Network.

    Outputs:
      - bool: True when the IP is contained in the network.

    Notes:
      - Returns False when membership checks raise unexpectedly.
    """
    try:
        return ip in network
    except Exception as exc:  # pragma: no cover - defensive for malformed non-network inputs
        logger.debug("IP membership check failed: %s", exc, exc_info=True)
        return False


def ip_in_any_network(
    ip: ipaddress._BaseAddress,
    networks: Iterable[ipaddress._BaseNetwork] | None,
) -> bool:
    """Brief: Return True if *ip* is contained in any network.

    Inputs:
      - ip: IPv4Address or IPv6Address instance.
      - networks: Iterable of ipaddress network objects (or None).

    Outputs:
      - bool: True when ip is in any network.
    """
    for net in networks or []:
        if _ip_in_network(ip, net):
            return True
    return False


def ip_string_in_cidrs(ip_str: str, cidrs: Iterable[str] | None) -> bool:
    """Brief: Check whether an IP string is in any CIDR entry.

    Inputs:
      - ip_str: IP address string.
      - cidrs: Iterable of CIDR strings (or None).

    Outputs:
      - bool: True when the IP is contained in any CIDR.

    Notes:
      - Invalid CIDR entries are skipped.
    """
    ip_obj = parse_ip(ip_str)
    if ip_obj is None:
        return False
    for cidr in cidrs or []:
        net = parse_network(cidr, strict=False)
        if net is None:
            continue
        if _ip_in_network(ip_obj, net):
            return True
    return False
