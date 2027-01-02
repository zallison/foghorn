"""Listener bind-address identity registry for query-log attribution.

Brief:
    Tracks the effective ``host:port`` bind address of each inbound DNS
    listener (udp/tcp/dot/doh) so the shared resolve pipeline can stamp a
    ``listener_id`` onto every recorded query-log row. The registry is
    populated once at listener startup in ``foghorn.main`` and only read on
    the resolve hot path; listener bind settings cannot change without a
    restart, so the values are stable for the process lifetime.

Inputs:
    - None; module-level thread-safe mappings.

Outputs:
    - ``set_listener_bind_address`` / ``get_listener_bind_address`` /
      ``clear_listener_bind_addresses`` used by main startup and the resolve
      pipeline.
    - ``set_listener_bound_socket`` / ``get_listener_bound_socket`` /
      ``clear_listener_bound_sockets`` record the *actually bound* socket
      address (from ``getsockname()``) after a listener binds, so the
      upstream self-loop check can compare real bind state instead of
      config-derived identities (used by ``foghorn.config.os_upstreams``).

Note:
    The resolve pipeline builds ``request_result_meta`` twice — once in
    ``_resolve_core`` and again when the ECS enrichment stage
    (``server_resolve_enrich._apply_ecs_processing``) rebuilds it. Listener
    identity must be threaded through both (via ``ResolutionContext.listener_id``)
    or the enrichment rebuild silently drops the stamp.
"""

from __future__ import annotations

import threading
from typing import Dict, Optional, Tuple

_BIND_ADDRESS_LOCK = threading.Lock()
_BIND_ADDRESSES: Dict[str, str] = {}

_BOUND_SOCKET_LOCK = threading.Lock()
_BOUND_SOCKETS: Dict[str, Tuple[str, int]] = {}


def set_listener_bind_address(protocol: str, host: str, port: int) -> None:
    """Brief: Record the effective bind address for a listener protocol.

    Inputs:
        - protocol: Logical listener/transport identifier ("udp", "tcp",
          "dot", or "doh").
        - host: Effective bind host after config defaults are applied.
        - port: Effective bind port after config defaults are applied.

    Outputs:
        - None. The mapping entry is stored as ``"host:port"`` and overwrites
          any prior value for the same protocol.
    """

    key = str(protocol or "").strip()
    if not key:
        return
    host_text = str(host or "").strip()
    port_text = str(port).strip()
    if not host_text or not port_text:
        return
    with _BIND_ADDRESS_LOCK:
        _BIND_ADDRESSES[key] = f"{host_text}:{port_text}"


def get_listener_bind_address(protocol: str) -> Optional[str]:
    """Brief: Return the recorded bind address for a listener protocol.

    Inputs:
        - protocol: Logical listener/transport identifier.

    Outputs:
        - str | None: ``"host:port`` when recorded, else None. Callers treat
          None as "listener identity unavailable" and store an empty value.
    """

    key = str(protocol or "").strip()
    if not key:
        return None
    with _BIND_ADDRESS_LOCK:
        return _BIND_ADDRESSES.get(key)


def clear_listener_bind_addresses() -> None:
    """Brief: Drop every recorded listener bind and bound-socket address.

    Inputs:
        - None.

    Outputs:
        - None. Used between ``main()`` invocations in tests so a prior run's
          listeners do not leak identity into a later run. Also clears the
          actually-bound socket registry (same per-run scoping).
    """

    with _BIND_ADDRESS_LOCK:
        _BIND_ADDRESSES.clear()
    clear_listener_bound_sockets()


def set_listener_bound_socket(protocol: str, host: str, port: int) -> None:
    """Brief: Record the actually-bound socket address for a listener protocol.

    Inputs:
        - protocol: Logical listener/transport identifier ("udp", "tcp",
          "dot", or "doh").
        - host: Bind address reported by ``getsockname()`` after the socket
          bound (an IP literal or a wildcard such as '0.0.0.0'/'::').
        - port: Bound port reported by ``getsockname()``.

    Outputs:
        - None. The mapping entry is stored as ``(host, port)`` and
          overwrites any prior value for the same protocol.

    Notes:
        - Unlike ``set_listener_bind_address`` (config-derived identity used
          for query-log attribution), this reflects the kernel's real bind
          state and is consumed by the upstream self-loop check
          (``foghorn.config.os_upstreams``) at startup and on reload.
    """

    key = str(protocol or "").strip()
    if not key:
        return
    host_text = str(host or "").strip()
    if not host_text:
        return
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return
    with _BOUND_SOCKET_LOCK:
        _BOUND_SOCKETS[key] = (host_text, port_int)


def get_listener_bound_socket(protocol: str) -> Optional[Tuple[str, int]]:
    """Brief: Return the actually-bound socket address for a listener protocol.

    Inputs:
        - protocol: Logical listener/transport identifier.

    Outputs:
        - tuple[str, int] | None: ``(host, port)`` when recorded, else None.
          Callers treat None as "actual bind state unavailable" and fall back
          to config-derived identities.
    """

    key = str(protocol or "").strip()
    if not key:
        return None
    with _BOUND_SOCKET_LOCK:
        return _BOUND_SOCKETS.get(key)


def clear_listener_bound_sockets() -> None:
    """Brief: Drop every recorded actually-bound socket address.

    Inputs:
        - None.

    Outputs:
        - None. Used between ``main()`` invocations in tests so a prior run's
          bound sockets do not leak into a later run's loop checks.
    """

    with _BOUND_SOCKET_LOCK:
        _BOUND_SOCKETS.clear()
