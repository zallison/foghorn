"""OS DNS resolver discovery and self-loop guard for upstreams.use_os_upstreams.

Brief:
  Shared discovery of the DNS resolvers configured on this host (Linux/BSD
  ``/etc/resolv.conf``, macOS ``scutil --dns``, Windows IP Helper), used by
  ``foghorn init`` seeding and by ``upstreams.use_os_upstreams``. Also
  provides the static loop check that rejects discovered upstreams which
  would send UDP/53 queries back to a Foghorn UDP listener, plus the
  post-bind tightening that compares the *actually bound* UDP socket address
  (``getsockname()``) against the discovered upstream IPs once the listener
  has bound.

Inputs:
  - Resolv.conf-style files, ``scutil --dns`` output, Windows IP Helper API,
    the parsed Foghorn config mapping (for the loop checks), and the bound
    socket address captured at listener startup.

Outputs:
  - Ordered, unique lists of nameserver hosts; loop-check errors.

Notes:
  - Discovery is best-effort: unreadable sources yield no entries.
  - ``include_loopback`` keeps loopback resolvers (e.g. systemd-resolved
    127.0.0.53) for ``use_os_upstreams``; ``foghorn init`` seeding skips
    them to avoid writing a config that forwards to a local stub.
  - The pre-bind static check derives listener identities from
    ``server.listen`` (best-effort hostname resolution and interface
    enumeration). The post-bind check uses the real bind state recorded in
    ``foghorn.servers.listener_identity`` and answers wildcard coverage with
    a per-upstream kernel probe, which is exact for the upstreams at hand.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import platform
import re
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

from foghorn.utils.type_coercion import as_bool

logger = logging.getLogger(__name__)

# Upstreams discovered from the OS are plain DNS resolvers: UDP port 53.
OS_UPSTREAM_PORT = 53

# Bound discovery inputs: resolv.conf-style files are tiny; anything larger
# is anomalous and gets truncated (with a warning) instead of read whole.
MAX_RESOLV_CONF_BYTES = 64 * 1024

# Cap on the number of discovered upstreams (resolv.conf is usually <=3).
MAX_UPSTREAM_SERVERS = 32

_RESOLV_CONF_PATHS = (
    "/etc/resolv.conf",
    "/var/run/resolv.conf",
    "/run/systemd/resolve/resolv.conf",
)

# Example scutil line: "  nameserver[0] : 8.8.8.8"
_SCUTIL_NAMESERVER_RE = re.compile(r"nameserver\[\d+\]\s*:\s*(\S+)", re.IGNORECASE)


def is_loopback_nameserver(host: str) -> bool:
    """Brief: Return True when host is a loopback address or 'localhost'.

    Inputs:
      - host: Nameserver host string (IP or name).

    Outputs:
      - bool: True for loopback IPs (e.g. 127.0.0.1, 127.0.0.53, ::1) and
        the names 'localhost'/'localhost.'.
    """

    try:
        return bool(ipaddress.ip_address(str(host).strip()).is_loopback)
    except ValueError:
        return str(host).strip().lower() in {"localhost", "localhost."}


def normalize_nameserver_host(raw: object, *, include_loopback: bool = False) -> str | None:
    """Brief: Normalize a nameserver token from OS config.

    Inputs:
      - raw: Raw nameserver string (may include zone id or brackets).
      - include_loopback: When False, loopback names are dropped.

    Outputs:
      - str | None: Clean host, or None when empty/invalid/loopback.
    """

    host = str(raw or "").strip()
    if not host:
        return None
    # Drop IPv6 zone id (fe80::1%eth0) and brackets ([2001:db8::1]).
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    if "%" in host:
        host = host.split("%", 1)[0].strip()
    if not host:
        return None
    if not include_loopback and is_loopback_nameserver(host):
        return None
    return host


def _read_text_bounded(path: str | Path, max_bytes: int) -> str | None:
    """Brief: Read a text file with a byte cap.

    Inputs:
      - path: File to read.
      - max_bytes: Maximum number of characters to read.

    Outputs:
      - str | None: File text (truncated with a warning past the cap), or
        None when the file cannot be read.
    """

    try:
        with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(max_bytes + 1)
    except OSError:
        return None
    if len(text) > max_bytes:
        logger.warning(
            "%s exceeds %d bytes; truncating DNS discovery to the first %d bytes",
            path,
            max_bytes,
            max_bytes,
        )
        text = text[:max_bytes]
    return text


def nameservers_from_resolv_conf(
    path: str | Path,
    *,
    include_loopback: bool = False,
) -> list[str]:
    """Brief: Parse nameserver entries from a resolv.conf-style file.

    Inputs:
      - path: Filesystem path to resolv.conf.
      - include_loopback: When True, keep loopback nameservers.

    Outputs:
      - list[str]: Ordered unique nameserver hosts (or [] when unreadable).
    """

    text = _read_text_bounded(path, MAX_RESOLV_CONF_BYTES)
    if text is None:
        return []

    found: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        parts = stripped.split()
        if len(parts) < 2 or parts[0].lower() != "nameserver":
            continue
        host = normalize_nameserver_host(parts[1], include_loopback=include_loopback)
        if host is None or host in seen:
            continue
        seen.add(host)
        found.append(host)
    return found


def nameservers_from_macos_scutil(*, include_loopback: bool = False) -> list[str]:
    """Brief: Read DNS servers from macOS `scutil --dns`.

    Inputs:
      - include_loopback: When True, keep loopback nameservers.

    Outputs:
      - list[str]: Ordered unique nameserver hosts (or [] off-Darwin/on error).
    """

    if platform.system() != "Darwin":
        return []
    try:
        completed = subprocess.run(
            ["scutil", "--dns"],
            check=False,
            capture_output=True,
            text=True,
            timeout=3.0,
        )
    except OSError:
        return []
    except Exception:
        # Includes subprocess.TimeoutExpired without requiring the name at import time.
        return []
    if completed.returncode != 0 or not completed.stdout:
        return []

    found: list[str] = []
    seen: set[str] = set()
    for match in _SCUTIL_NAMESERVER_RE.finditer(completed.stdout):
        host = normalize_nameserver_host(match.group(1), include_loopback=include_loopback)
        if host is None or host in seen:
            continue
        seen.add(host)
        found.append(host)
    return found


def nameservers_from_windows(*, include_loopback: bool = False) -> list[str]:
    """Brief: Read DNS servers from Windows IP helper FIXED_INFO.

    Inputs:
      - include_loopback: When True, keep loopback nameservers.

    Outputs:
      - list[str]: Ordered unique nameserver hosts (or [] off-Windows/on error).
    """

    if platform.system() != "Windows" and sys.platform != "win32":
        return []
    try:
        import ctypes
        from ctypes import (  # type: ignore[attr-defined]
            POINTER,
            Structure,
            byref,
            c_char,
            c_ulong,
            sizeof,
            windll,
        )
    except Exception:
        return []

    class IP_ADDR_STRING(Structure):
        pass

    IP_ADDR_STRING._fields_ = [
        ("Next", POINTER(IP_ADDR_STRING)),
        ("IpAddress", c_char * 16),
        ("IpMask", c_char * 16),
        ("Context", c_ulong),
    ]

    class FIXED_INFO_W(Structure):
        _fields_ = [
            ("HostName", c_char * 132),
            ("DomainName", c_char * 132),
            ("CurrentDnsServer", POINTER(IP_ADDR_STRING)),
            ("DnsServerList", IP_ADDR_STRING),
            ("NodeType", c_ulong),
            ("ScopeId", c_char * 260),
            ("EnableRouting", c_ulong),
            ("EnableProxy", c_ulong),
            ("EnableDns", c_ulong),
        ]

    try:
        iphlpapi = windll.iphlpapi
        buflen = c_ulong(sizeof(FIXED_INFO_W))
        buf = ctypes.create_string_buffer(buflen.value)
        ret = iphlpapi.GetNetworkParams(buf, byref(buflen))
        if ret == 111:  # ERROR_BUFFER_OVERFLOW
            buf = ctypes.create_string_buffer(buflen.value)
            ret = iphlpapi.GetNetworkParams(buf, byref(buflen))
        if ret != 0:
            return []
        info = ctypes.cast(buf, POINTER(FIXED_INFO_W)).contents
        found: list[str] = []
        seen: set[str] = set()
        node = ctypes.pointer(info.DnsServerList)
        while node:
            raw = node.contents.IpAddress
            try:
                text = raw.value.decode("ascii", errors="ignore").strip("\x00").strip()
            except Exception:
                text = ""
            host = normalize_nameserver_host(text, include_loopback=include_loopback)
            if host is not None and host not in seen:
                seen.add(host)
                found.append(host)
            nxt = node.contents.Next
            if not nxt:
                break
            node = nxt
        return found
    except Exception:
        logger.debug("Windows DNS server discovery failed", exc_info=True)
        return []


def discover_os_upstreams(*, include_loopback: bool = True) -> list[str]:
    """Brief: Discover configured system DNS nameservers for this host.

    Inputs:
      - include_loopback: When True, keep loopback resolvers (used by
        upstreams.use_os_upstreams); seeding configs passes False.

    Outputs:
      - list[str]: Ordered unique nameserver hosts, capped at
        MAX_UPSTREAM_SERVERS (possibly empty when nothing is configured).

    Notes:
      - Linux/BSD: /etc/resolv.conf (+ common alternate paths).
      - macOS: scutil --dns, then resolv.conf.
      - Windows: IP Helper GetNetworkParams DNS server list.
    """

    found: list[str] = []
    seen: set[str] = set()

    def _extend(hosts: list[str]) -> None:
        for host in hosts:
            if host in seen:
                continue
            seen.add(host)
            found.append(host)

    system = platform.system()
    if system == "Darwin":
        _extend(nameservers_from_macos_scutil(include_loopback=include_loopback))
    if system == "Windows" or sys.platform == "win32":
        _extend(nameservers_from_windows(include_loopback=include_loopback))

    if os.name == "posix":
        for path in _RESOLV_CONF_PATHS:
            _extend(nameservers_from_resolv_conf(path, include_loopback=include_loopback))
            if found:
                break

    if len(found) > MAX_UPSTREAM_SERVERS:
        logger.warning(
            "OS DNS discovery found %d resolvers; using only the first %d",
            len(found),
            MAX_UPSTREAM_SERVERS,
        )
        found = found[:MAX_UPSTREAM_SERVERS]
    return found


def _resolve_listen_addresses(host: str) -> set[str]:
    """Brief: Expand a listen host to canonical IP strings (best-effort).

    Inputs:
      - host: Configured listen host (IP literal, 'localhost', or hostname).

    Outputs:
      - set[str]: Canonical IP strings the host covers; empty when the host
        cannot be resolved best-effort. Wildcards stay literal ('0.0.0.0'/
        '::') and are handled by _address_covers.
    """

    text = host.strip()
    if not text:
        return set()
    try:
        return {str(ipaddress.ip_address(text))}
    except ValueError:
        pass
    if text.rstrip(".").lower() == "localhost":
        return {"127.0.0.1", "::1"}
    try:
        infos = socket.getaddrinfo(text, None)
    except OSError:
        logger.debug("os_upstreams: could not resolve listen host %r", host)
        return set()
    addrs: set[str] = set()
    for info in infos:
        candidate = str(info[4][0]).split("%", 1)[0]
        try:
            addrs.add(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue
    return addrs


def _udp_listener_identities(cfg: dict[str, Any]) -> list[tuple[str, int, set[str]]]:
    """Brief: Derive enabled UDP listener (host, port, addresses) from config.

    Inputs:
      - cfg: Parsed root configuration mapping.

    Outputs:
      - list[tuple[str, int, set[str]]]: One entry per enabled UDP listener,
        mirroring the listener defaults in main_config_helpers
        (_build_listener_configs): listen.dns.host defaults to 127.0.0.1,
        listen.dns.port to 5335, and udp defaults to enabled.

    Notes:
      - Only UDP listeners can receive UDP/53 upstream queries, so TCP/DoT/
        DoH sections are intentionally ignored here.
    """

    server_cfg = cfg.get("server")
    if not isinstance(server_cfg, dict):
        server_cfg = {}
    listen_cfg = server_cfg.get("listen")
    if not isinstance(listen_cfg, dict):
        listen_cfg = {}
    dns_cfg = listen_cfg.get("dns")
    if not isinstance(dns_cfg, dict):
        dns_cfg = {}

    default_host = str(dns_cfg.get("host", "127.0.0.1") or "127.0.0.1").strip() or "127.0.0.1"
    try:
        default_port = int(dns_cfg.get("port", 5335))
    except (TypeError, ValueError):
        default_port = 5335

    udp_section = listen_cfg.get("udp")
    if isinstance(udp_section, dict):
        enabled = bool(udp_section.get("enabled", True))
        raw_host = udp_section.get("host") or default_host
        raw_port = udp_section.get("port")
    else:
        enabled = True
        raw_host = default_host
        raw_port = None

    if not enabled:
        return []

    try:
        port = int(raw_port) if raw_port is not None else int(default_port or 5335)
    except (TypeError, ValueError):
        port = int(default_port or 5335)

    host = str(raw_host).strip()
    return [(host, port, _resolve_listen_addresses(host))]


def _local_interface_addresses() -> set[str]:
    """Brief: Best-effort set of this host's local IP addresses.

    Inputs:
      - None.

    Outputs:
      - set[str]: Canonical local IPv4/IPv6 strings — the kernel-selected
        source address for primary outbound probes plus hostname resolution.

    Notes:
      - The UDP connect trick sends no packets; it only asks the kernel which
        local address would source a connection. Missing routes/networks and
        unresolvable hostnames simply yield fewer entries.
    """

    addrs: set[str] = set()
    for probe, family in (
        ("8.8.8.8", socket.AF_INET),
        ("2001:4860:4860::8888", socket.AF_INET6),
    ):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect((probe, OS_UPSTREAM_PORT))
                local = str(ipaddress.ip_address(sock.getsockname()[0]))
        except (OSError, ValueError):
            continue
        addrs.add(local)
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None)
    except OSError:
        infos = []
    for info in infos:
        candidate = str(info[4][0]).split("%", 1)[0]
        try:
            addrs.add(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue
    return addrs


def _is_local_upstream(target: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Brief: Return True when target is a local address of this host.

    Inputs:
      - target: Discovered upstream IP.

    Outputs:
      - bool: True when the kernel would source packets to target from target
        itself (target belongs to this host); False for remote addresses or
        when the kernel cannot route best-effort.

    Notes:
      - Uses the UDP connect trick: connecting a datagram socket sends no
        packets; ``getsockname()`` then reveals the source address the kernel
        would pick. When that source equals the target, the destination is
        local and a wildcard UDP listener would receive queries for it. This
        answers the exact upstream at hand, unlike enumerating interface
        addresses which can miss addresses without a route to the probe.
    """

    if target.is_unspecified:
        return False  # 0.0.0.0/:: are not real resolvers; never treat as local.
    family = socket.AF_INET if target.version == 4 else socket.AF_INET6
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect((str(target), OS_UPSTREAM_PORT))
            source = str(ipaddress.ip_address(sock.getsockname()[0]))
    except (OSError, ValueError):
        return False
    return source == str(target)


def _address_covers(
    listener_addr: str,
    target: ipaddress.IPv4Address | ipaddress.IPv6Address,
    local_addrs: set[str] | None = None,
    *,
    probe_local: bool = False,
    probe_cache: dict[str, bool] | None = None,
) -> bool:
    """Brief: Return True when a listener address receives queries for target.

    Inputs:
      - listener_addr: Canonical listener IP ('0.0.0.0'/'::' are wildcards).
      - target: Discovered upstream IP.
      - local_addrs: Best-effort local interface addresses for wildcard binds
        (None when unknown; loopback is always covered regardless).
      - probe_local: When True, decide wildcard non-loopback coverage with the
        per-upstream kernel probe (``_is_local_upstream``) instead of the
        ``local_addrs`` enumeration. Used by post-bind checks, where the
        bound socket is known and each upstream gets an exact answer.
      - probe_cache: Optional dict caching probe results per target string so
        multiple listeners do not re-probe the same upstream.

    Outputs:
      - bool: True when a socket bound to listener_addr would accept packets
        destined for target. Exact binds match their own address; wildcard
        binds cover loopback plus local addresses of their family (remote
        upstreams are never covered).
    """

    if listener_addr not in ("0.0.0.0", "::"):
        return listener_addr == str(target)
    if target.version != (4 if listener_addr == "0.0.0.0" else 6):
        return False
    if target.is_loopback:
        return True
    if probe_local:
        if probe_cache is None:
            return _is_local_upstream(target)
        key = str(target)
        if key not in probe_cache:
            probe_cache[key] = _is_local_upstream(target)
        return probe_cache[key]
    return local_addrs is not None and str(target) in local_addrs


def _loop_error(raw_host: object, listen_host: str) -> ValueError:
    """Brief: Build the self-loop ValueError shared by all loop checks.

    Inputs:
      - raw_host: Discovered upstream host token (for the message).
      - listen_host: The UDP listener host the upstream points at.

    Outputs:
      - ValueError: Message telling the operator queries would loop back
        into Foghorn and how to break the loop.
    """

    return ValueError(
        f"upstreams.use_os_upstreams: discovered upstream {raw_host} points at "
        f"Foghorn's own UDP listener {listen_host}:{OS_UPSTREAM_PORT}; "
        "queries would loop back into Foghorn. Change the OS resolver or "
        "Foghorn's listen host/port."
    )


def _raise_on_looping_hosts(
    upstream_hosts: list[str],
    listeners: list[tuple[str, set[str]]],
    *,
    actual_bind: bool,
) -> None:
    """Brief: Raise when any upstream would loop into a UDP/53 listener.

    Inputs:
      - upstream_hosts: Discovered upstream IP literals (canonical strings).
      - listeners: (listen_host, canonical addresses) per UDP/53 listener;
        an empty list means no listener can receive the queries.
      - actual_bind: When True, identities come from the actually-bound socket
        (getsockname) and wildcard coverage uses the per-upstream kernel
        probe; otherwise use best-effort local-interface enumeration.

    Outputs:
      - None when no upstream overlaps an enabled UDP/53 listener.

    Raises:
      - ValueError: When an upstream address is served by this instance's own
        UDP/53 listener (exact IP match, 'localhost', hostname resolution,
        or wildcard bind), i.e. queries would loop back into Foghorn.
    """

    if not listeners:
        return

    # Enumeration is only needed for the pre-bind wildcard case; probe-based
    # checks answer per upstream instead.
    local_addrs: set[str] | None = None
    probe_cache: dict[str, bool] = {}
    for raw_host in upstream_hosts:
        try:
            target = ipaddress.ip_address(str(raw_host).strip())
        except ValueError:
            continue  # Callers validate IPs; defensive skip for non-IP tokens.
        for listen_host, addrs in listeners:
            if actual_bind:
                covered = any(
                    _address_covers(addr, target, probe_local=True, probe_cache=probe_cache)
                    for addr in addrs
                )
            else:
                if local_addrs is None and any(a in {"0.0.0.0", "::"} for a in addrs):
                    local_addrs = _local_interface_addresses()
                covered = any(_address_covers(addr, target, local_addrs) for addr in addrs)
            if covered:
                raise _loop_error(raw_host, listen_host)


def _recorded_udp_bind() -> tuple[str, int] | None:
    """Brief: Actually-bound UDP socket address recorded at startup, or None.

    Inputs:
      - None.

    Outputs:
      - tuple[str, int] | None: (host, port) from getsockname() when the UDP
        listener recorded its real bind state; None when unavailable (e.g.
        config parsing before bind, or stubbed listeners in tests).

    Notes:
      - Imported lazily so the config layer does not depend on the servers
        package at import time.
    """

    from foghorn.servers.listener_identity import get_listener_bound_socket

    return get_listener_bound_socket("udp")


def validate_no_self_loop(upstream_hosts: list[str], cfg: dict[str, Any]) -> None:
    """Brief: Reject upstreams that would query Foghorn's own UDP listener.

    Inputs:
      - upstream_hosts: Discovered upstream IP literals (canonical strings).
      - cfg: Parsed root configuration mapping (read server.listen).

    Outputs:
      - None when no upstream overlaps an enabled UDP listener on port 53.

    Raises:
      - ValueError: When an upstream address is served by this instance's own
        UDP/53 listener (exact IP match, 'localhost', hostname resolution,
        or wildcard bind), i.e. queries would loop back into Foghorn.

    Notes:
      - When the process has recorded the UDP listener's actually-bound socket
        address (getsockname, set right after bind), that real bind state takes
        precedence over config-derived identities — this is what reload-time
        checks use, since listeners are not re-bound on reload and a reloaded
        listen section would otherwise be checked against the wrong socket.
        Otherwise identities are derived from server.listen (best-effort).
      - Static check only: indirect loops (e.g. a local stub resolver that
        forwards back to Foghorn) cannot be detected from configuration and
        are surfaced at runtime as upstream failures/timeouts.
    """

    bound_udp = _recorded_udp_bind()
    if bound_udp is not None:
        bound_host, bound_port = bound_udp
        listeners: list[tuple[str, set[str]]] = []
        if bound_port == OS_UPSTREAM_PORT:
            listeners.append((bound_host, _resolve_listen_addresses(bound_host)))
        _raise_on_looping_hosts(upstream_hosts, listeners, actual_bind=True)
        return

    listeners = [
        (listen_host, addrs)
        for listen_host, port, addrs in _udp_listener_identities(cfg)
        if port == OS_UPSTREAM_PORT
    ]
    _raise_on_looping_hosts(upstream_hosts, listeners, actual_bind=False)


def validate_bound_no_self_loop(
    upstream_hosts: list[str], bound_host: str, bound_port: int
) -> None:
    """Brief: Post-bind check comparing the real UDP bind against upstreams.

    Inputs:
      - upstream_hosts: Discovered upstream IP literals (canonical strings).
      - bound_host: Bind address reported by getsockname() after the UDP
        listener bound ('0.0.0.0'/'::' stay wildcards; exact binds are the
        address the kernel actually assigned).
      - bound_port: Bound port reported by getsockname().

    Outputs:
      - None when no upstream overlaps the bound UDP/53 socket.

    Raises:
      - ValueError: When an upstream would loop back into the bound listener,
        with the same message shape as the static check.

    Notes:
      - Only UDP listeners on port 53 can receive UDP/53 upstream queries, so
        a bound port other than 53 never loops and returns immediately.
        Wildcard binds cover loopback deterministically and decide non-loopback
        targets with the per-upstream kernel probe, tightening the
        best-effort interface enumeration used before bind.
    """

    try:
        port = int(bound_port)
    except (TypeError, ValueError):
        return
    if port != OS_UPSTREAM_PORT:
        return
    listeners = [(str(bound_host).strip(), _resolve_listen_addresses(str(bound_host)))]
    _raise_on_looping_hosts(upstream_hosts, listeners, actual_bind=True)


def _udp_upstream_hosts(upstreams: object) -> list[str]:
    """Brief: Extract UDP/53 upstream host strings from normalized upstreams.

    Inputs:
      - upstreams: Normalized upstream list (entries may be dicts or junk).

    Outputs:
      - list[str]: Hosts of entries on UDP port 53, in order; [] for junk.
    """

    hosts: list[str] = []
    if not isinstance(upstreams, list):
        return hosts
    for entry in upstreams:
        if not isinstance(entry, dict):
            continue
        try:
            port = int(entry.get("port", OS_UPSTREAM_PORT))
        except (TypeError, ValueError):
            continue
        if port != OS_UPSTREAM_PORT:
            continue
        transport = str(entry.get("transport", "udp") or "udp").strip().lower()
        if transport != "udp":
            continue
        host = str(entry.get("host") or "").strip()
        if host:
            hosts.append(host)
    return hosts


def check_bound_upstreams_no_loop(
    *,
    cfg: dict[str, Any],
    upstreams: list[dict[str, Any]],
    bound_host: str,
    bound_port: int,
) -> None:
    """Brief: Post-bind self-loop tightening for upstreams.use_os_upstreams.

    Inputs:
      - cfg: Parsed root configuration mapping (read upstreams.use_os_upstreams).
      - upstreams: Normalized upstream list from config normalization.
      - bound_host: Actually-bound UDP socket host from getsockname().
      - bound_port: Actually-bound UDP socket port from getsockname().

    Outputs:
      - None when use_os_upstreams is inactive or no upstream loops.

    Raises:
      - ValueError: When a discovered upstream would loop back into the bound
        UDP/53 listener (same message shape as the static check).

    Notes:
      - Scoped to the use_os_upstreams path only: explicitly configured
        endpoints keep their pre-bind behavior unchanged. No-op when the flag
        is absent/false or the bound port is not 53.
    """

    upstream_block = cfg.get("upstreams") if isinstance(cfg, dict) else None
    if not isinstance(upstream_block, dict):
        return
    if not as_bool(upstream_block.get("use_os_upstreams"), default=False):
        return
    hosts = _udp_upstream_hosts(upstreams)
    if not hosts:
        return
    validate_bound_no_self_loop(hosts, bound_host, bound_port)
