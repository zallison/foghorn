"""Brief: Additional coverage tests for the UDP transport host resolution.

Inputs:
  - None (socket helpers are monkeypatched; no real DNS or network I/O).

Outputs:
  - None (assertions on _resolve_ipv4_host branches).
"""

from __future__ import annotations

import socket

import pytest

import foghorn.servers.transports.udp as udp_mod


def _inet_aton_raises(value: str) -> bytes:
    """Brief: Stand-in for socket.inet_aton that always fails.

    Inputs:
      - value: Any host string (ignored).

    Outputs:
      - None (raises OSError, mirroring a non-IPv4 literal).
    """

    raise OSError(f"illegal IP address string: {value}")


def test_resolve_ipv4_host_returns_literal_fast_path() -> None:
    """Brief: An IPv4 literal is returned unchanged without getaddrinfo.

    Inputs:
      - host: "198.51.100.7".

    Outputs:
      - None (assertions on the returned address).
    """

    assert udp_mod._resolve_ipv4_host("198.51.100.7") == "198.51.100.7"


def test_resolve_ipv4_host_resolves_hostname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A hostname falls through to getaddrinfo and yields IPv4.

    Inputs:
      - host: "resolver.example"; inet_aton and getaddrinfo patched.

    Outputs:
      - None (assertions on the resolved dotted-quad string).
    """

    monkeypatch.setattr(udp_mod.socket, "inet_aton", _inet_aton_raises)
    monkeypatch.setattr(
        udp_mod.socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_DGRAM, 6, "", ("93.184.216.34", 0))
        ],
    )
    assert udp_mod._resolve_ipv4_host("resolver.example") == "93.184.216.34"


def test_resolve_ipv4_host_raises_when_no_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Empty getaddrinfo results raise OSError naming the host.

    Inputs:
      - host: "missing.invalid"; getaddrinfo patched to return [].

    Outputs:
      - None (pytest.raises on OSError).
    """

    monkeypatch.setattr(udp_mod.socket, "inet_aton", _inet_aton_raises)
    monkeypatch.setattr(udp_mod.socket, "getaddrinfo", lambda *a, **k: [])
    with pytest.raises(OSError, match="Failed to resolve host"):
        udp_mod._resolve_ipv4_host("missing.invalid")


def test_udp_query_wraps_resolution_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Resolution errors surface as UDPError from udp_query.

    Inputs:
      - host: "missing.invalid"; getaddrinfo patched to return [].

    Outputs:
      - None (pytest.raises on UDPError).
    """

    monkeypatch.setattr(udp_mod.socket, "inet_aton", _inet_aton_raises)
    monkeypatch.setattr(udp_mod.socket, "getaddrinfo", lambda *a, **k: [])
    with pytest.raises(udp_mod.UDPError, match="UDP error"):
        udp_mod.udp_query("missing.invalid", 53, b"\x00\x01")
