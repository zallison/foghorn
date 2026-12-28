"""Plugin lifecycle helpers used during startup, reload, and shutdown.

Brief:
  Foghorn supports optional plugin lifecycle hooks.
  - ``setup``: Plugins that override ``BasePlugin.setup`` are treated as
    setup-aware and executed by phase in ascending ``setup_priority`` order.
  - ``shutdown``: Objects with a callable ``shutdown()`` method can be
    invoked best-effort during process teardown.

Inputs:
  - list[object]: lifecycle objects (resolver plugins, cache plugins, stats backends)

Outputs:
  - None

Notes:
  - This module exists so startup logic and config reload logic can share the
    same implementation without importing the main entrypoint.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
from types import TracebackType
from typing import Any, Dict, List, Optional, Sequence, Tuple

from dnslib import QTYPE, DNSRecord

from .resolve.base import BasePlugin, PluginContext

# Thread-local depth so plugin-first DNS cannot recurse into itself when a
# provider or upstream path triggers another getaddrinfo (e.g. upstream host).
_plugin_dns_tls = threading.local()
_plugin_dns_runtime_lock = threading.RLock()
_plugin_dns_runtime: dict[str, Any] | None = None
_plugin_dns_runtime_orig: dict[str, Any] | None = None


def _is_setup_plugin(plugin: BasePlugin) -> bool:
    """Brief: Determine whether a plugin overrides BasePlugin.setup.

    Inputs:
      - plugin: BasePlugin instance.

    Outputs:
      - bool: True when plugin defines its own setup() implementation.

    Example:
      >>> from foghorn.plugins.resolve.base import BasePlugin
      >>> class P(BasePlugin):
      ...     def setup(self):
      ...         pass
      >>> p = P()
      >>> _is_setup_plugin(p)
      True
    """

    try:
        return plugin.__class__.setup is not BasePlugin.setup
    except Exception:
        return False


def _setup_priority_for(plugin: BasePlugin) -> int:
    """Brief: Parse setup priority with safe fallback.

    Inputs:
      - plugin: BasePlugin instance.

    Outputs:
      - int: Setup priority, defaulting to 100 for malformed values.
    """

    try:
        return int(getattr(plugin, "setup_priority", 100))
    except Exception:
        return 100


def _setup_abort_on_failure(plugin: BasePlugin) -> bool:
    """Brief: Resolve setup abort behavior from plugin config.

    Inputs:
      - plugin: BasePlugin instance.

    Outputs:
      - bool: True when setup failure should abort startup/reload.
    """

    cfg = getattr(plugin, "config", {}) or {}
    return bool(cfg.get("abort_on_failure", True))


def _setup_dns_fallback_to_system(plugin: BasePlugin) -> bool:
    """Brief: Resolve setup-time DNS fallback policy for setup consumers.

    Inputs:
      - plugin: BasePlugin instance.

    Outputs:
      - bool: True when misses should fall back to system DNS.

    Notes:
      - Config key: ``setup_dns_fallback_to_system`` (default True).
    """

    cfg = getattr(plugin, "config", {}) or {}
    if "setup_dns_fallback_to_system" not in cfg:
        return True

    raw = cfg.get("setup_dns_fallback_to_system")
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return bool(raw)
    if isinstance(raw, str):
        text = raw.strip().lower()
        if text in {"1", "true", "yes", "on"}:
            return True
        if text in {"0", "false", "no", "off"}:
            return False
    return True


def _extract_rr_addresses(response_wire: bytes, qtype: int) -> List[str]:
    """Brief: Extract A/AAAA addresses from DNS wire response bytes.

    Inputs:
      - response_wire: Packed DNS response bytes.
      - qtype: Desired qtype (QTYPE.A or QTYPE.AAAA).

    Outputs:
      - list[str]: Parsed addresses matching qtype.
    """

    out: List[str] = []
    try:
        msg = DNSRecord.parse(response_wire)
    except Exception:
        return out

    for rr in list(getattr(msg, "rr", []) or []):
        if int(getattr(rr, "rtype", -1)) != int(qtype):
            continue
        text = str(getattr(rr, "rdata", "")).strip()
        if not text:
            continue
        try:
            ip_obj = ipaddress.ip_address(text)
        except ValueError:
            continue
        if qtype == QTYPE.A and ip_obj.version != 4:
            continue
        if qtype == QTYPE.AAAA and ip_obj.version != 6:
            continue
        out.append(str(ip_obj))
    return out


def _plugin_dns_busy() -> bool:
    """Brief: True when this thread is already inside plugin-first DNS resolve.

    Inputs:
      - None.

    Outputs:
      - bool.
    """

    return int(getattr(_plugin_dns_tls, "depth", 0) or 0) > 0


def _plugin_dns_push() -> None:
    """Brief: Enter a plugin-first DNS resolve frame on this thread.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    _plugin_dns_tls.depth = int(getattr(_plugin_dns_tls, "depth", 0) or 0) + 1


def _plugin_dns_pop() -> None:
    """Brief: Leave a plugin-first DNS resolve frame on this thread.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    depth = int(getattr(_plugin_dns_tls, "depth", 0) or 0) - 1
    _plugin_dns_tls.depth = depth if depth > 0 else 0


def _dns_providers_from_plugins(plugins: Sequence[object] | None) -> List[BasePlugin]:
    """Brief: Collect plugins that publish local DNS during setup/runtime.

    Inputs:
      - plugins: Loaded plugin instances.

    Outputs:
      - list[BasePlugin] with setup_provides_dns=True (order preserved).
    """

    out: List[BasePlugin] = []
    for plugin in plugins or []:
        if not bool(getattr(plugin, "setup_provides_dns", False)):
            continue
        if isinstance(plugin, BasePlugin):
            out.append(plugin)
            continue
        # Duck-typed providers (tests / lightweight stubs).
        if hasattr(plugin, "pre_resolve"):
            out.append(plugin)  # type: ignore[arg-type]
    return out


def install_plugin_dns_runtime(
    *,
    providers: Sequence[BasePlugin] | None = None,
    plugins: Sequence[object] | None = None,
    upstreams: Sequence[Dict] | None = None,
    timeout_ms: int = 2000,
    resolver_mode: str = "forward",
    upstream_max_concurrent: int = 1,
    fallback_to_system: bool = True,
    logger_obj: logging.Logger | None = None,
) -> None:
    """Brief: Install process-wide plugin-first DNS for outbound lookups.

    Inputs:
      - providers: Explicit DNS provider plugins (preferred).
      - plugins: Full plugin list; used to derive providers when providers is None.
      - upstreams: Forward-mode upstream endpoint mappings.
      - timeout_ms / resolver_mode / upstream_max_concurrent: Upstream knobs.
      - fallback_to_system: Fall back to libc DNS when plugins/upstreams miss.
      - logger_obj: Optional logger (defaults to foghorn.main.setup).

    Outputs:
      - None. Patches socket.getaddrinfo/gethostbyname/gethostbyname_ex so HTTP
        clients (and other outbound resolves) try Foghorn DNS providers before
        the system resolver. Safe to call repeatedly to refresh providers after
        reload; pair with uninstall_plugin_dns_runtime() on shutdown.

    Notes:
      - Resolution order: providers -> configured upstreams (forward mode) ->
        optional system fallback.
      - A per-thread recursion guard prevents re-entry when upstream or provider
        code triggers another name lookup.
    """

    logger = logger_obj or logging.getLogger("foghorn.main.setup")
    provider_list = (
        list(providers) if providers is not None else _dns_providers_from_plugins(plugins)
    )
    params = {
        "providers": provider_list,
        "upstreams": list(upstreams or []),
        "timeout_ms": int(timeout_ms),
        "resolver_mode": str(resolver_mode or "forward").lower(),
        "upstream_max_concurrent": max(1, int(upstream_max_concurrent or 1)),
        "fallback_to_system": bool(fallback_to_system),
        "logger": logger,
    }

    global _plugin_dns_runtime, _plugin_dns_runtime_orig
    with _plugin_dns_runtime_lock:
        _plugin_dns_runtime = params
        if _plugin_dns_runtime_orig is not None:
            logger.debug(
                "Updated plugin-first DNS runtime (providers=%d)",
                len(provider_list),
            )
            return

        # Capture true libc resolvers before any temporary setup context is active.
        _plugin_dns_runtime_orig = {
            "getaddrinfo": socket.getaddrinfo,
            "gethostbyname": socket.gethostbyname,
            "gethostbyname_ex": socket.gethostbyname_ex,
        }
        socket.getaddrinfo = _runtime_patched_getaddrinfo  # type: ignore[assignment]
        socket.gethostbyname = _runtime_patched_gethostbyname  # type: ignore[assignment]
        socket.gethostbyname_ex = _runtime_patched_gethostbyname_ex  # type: ignore[assignment]
        logger.info(
            "Installed plugin-first DNS for outbound lookups (providers=%d, fallback_to_system=%s)",
            len(provider_list),
            bool(fallback_to_system),
        )


def uninstall_plugin_dns_runtime(
    *,
    logger_obj: logging.Logger | None = None,
) -> None:
    """Brief: Remove process-wide plugin-first DNS socket patches.

    Inputs:
      - logger_obj: Optional logger.

    Outputs:
      - None. Restores original socket DNS functions when installed.
    """

    global _plugin_dns_runtime, _plugin_dns_runtime_orig
    logger = logger_obj or logging.getLogger("foghorn.main.setup")
    with _plugin_dns_runtime_lock:
        orig = _plugin_dns_runtime_orig
        _plugin_dns_runtime = None
        _plugin_dns_runtime_orig = None
        if orig is None:
            return
        socket.getaddrinfo = orig["getaddrinfo"]
        socket.gethostbyname = orig["gethostbyname"]
        socket.gethostbyname_ex = orig["gethostbyname_ex"]
        logger.info("Uninstalled plugin-first DNS runtime")


def _runtime_resolver_context() -> "_SetupDNSResolverContext | None":
    """Brief: Build a resolver helper bound to the installed runtime params.

    Inputs:
      - None (reads module runtime state).

    Outputs:
      - _SetupDNSResolverContext using runtime params, or None when not installed.
    """

    with _plugin_dns_runtime_lock:
        params = _plugin_dns_runtime
        orig = _plugin_dns_runtime_orig
        if not params or not orig:
            return None
        ctx = _SetupDNSResolverContext(
            providers=list(params.get("providers") or []),
            upstreams=list(params.get("upstreams") or []),
            timeout_ms=int(params.get("timeout_ms") or 2000),
            resolver_mode=str(params.get("resolver_mode") or "forward"),
            upstream_max_concurrent=int(params.get("upstream_max_concurrent") or 1),
            fallback_to_system=bool(params.get("fallback_to_system", True)),
            logger_obj=params.get("logger") or logging.getLogger("foghorn.main.setup"),
        )
        # Prefer true system originals so fallback never re-enters our patch.
        ctx._orig_getaddrinfo = orig["getaddrinfo"]
        ctx._orig_gethostbyname = orig["gethostbyname"]
        ctx._orig_gethostbyname_ex = orig["gethostbyname_ex"]
        return ctx


def _runtime_patched_getaddrinfo(
    host: Optional[str],
    port: str | int | None,
    family: int = 0,
    type: int = 0,
    proto: int = 0,
    flags: int = 0,
) -> List[Tuple]:
    """Brief: Process-wide getaddrinfo: plugins, then upstreams, then system."""

    orig = None
    with _plugin_dns_runtime_lock:
        if _plugin_dns_runtime_orig is not None:
            orig = _plugin_dns_runtime_orig["getaddrinfo"]
    if orig is None:
        return socket.getaddrinfo(host, port, family, type, proto, flags)

    if host is None or _plugin_dns_busy():
        return orig(host, port, family, type, proto, flags)

    host_text = str(host)
    try:
        ipaddress.ip_address(host_text)
        return orig(host_text, port, family, type, proto, flags)
    except Exception:
        pass

    ctx = _runtime_resolver_context()
    if ctx is None:
        return orig(host_text, port, family, type, proto, flags)

    _plugin_dns_push()
    try:
        synthetic = ctx._as_getaddrinfo(host_text, port, family, type, proto, flags)
        if synthetic:
            return synthetic
        if ctx.fallback_to_system:
            return orig(host_text, port, family, type, proto, flags)
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    finally:
        _plugin_dns_pop()


def _runtime_patched_gethostbyname(host: str) -> str:
    """Brief: Process-wide gethostbyname using plugin-first DNS."""

    orig = None
    with _plugin_dns_runtime_lock:
        if _plugin_dns_runtime_orig is not None:
            orig = _plugin_dns_runtime_orig["gethostbyname"]
    if orig is None:
        return socket.gethostbyname(host)

    host_text = str(host or "")
    if _plugin_dns_busy():
        return orig(host_text)
    try:
        ipaddress.ip_address(host_text)
        return orig(host_text)
    except Exception:
        pass

    ctx = _runtime_resolver_context()
    if ctx is None:
        return orig(host_text)

    _plugin_dns_push()
    try:
        ips = ctx._resolve_for_family(host_text, socket.AF_INET)
        if ips:
            return ips[0]
        if ctx.fallback_to_system:
            return orig(host_text)
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    finally:
        _plugin_dns_pop()


def _runtime_patched_gethostbyname_ex(
    host: str,
) -> Tuple[str, List[str], List[str]]:
    """Brief: Process-wide gethostbyname_ex using plugin-first DNS."""

    orig = None
    with _plugin_dns_runtime_lock:
        if _plugin_dns_runtime_orig is not None:
            orig = _plugin_dns_runtime_orig["gethostbyname_ex"]
    if orig is None:
        return socket.gethostbyname_ex(host)

    host_text = str(host or "")
    if _plugin_dns_busy():
        return orig(host_text)
    try:
        ipaddress.ip_address(host_text)
        return orig(host_text)
    except Exception:
        pass

    ctx = _runtime_resolver_context()
    if ctx is None:
        return orig(host_text)

    _plugin_dns_push()
    try:
        ips = ctx._resolve_for_family(host_text, socket.AF_INET)
        if ips:
            return (host_text, [], ips)
        if ctx.fallback_to_system:
            return orig(host_text)
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    finally:
        _plugin_dns_pop()


class _SetupDNSResolverContext:
    """Brief: Temporarily patch socket DNS lookups during setup().

    Inputs:
      - providers: Setup-ready plugins marked setup_provides_dns=True.
      - upstreams: Effective forwarder endpoints (primary + backup).
      - timeout_ms: Upstream timeout budget.
      - resolver_mode: Effective resolver mode.
      - upstream_max_concurrent: Upstream parallelism cap.
      - fallback_to_system: Whether to fallback to system resolver on misses.
      - logger_obj: Logger for debug diagnostics.

    Outputs:
      - Context manager that patches getaddrinfo/gethostbyname/gethostbyname_ex.

    Notes:
      - Prefer install_plugin_dns_runtime() after setup so HTTP clients keep
        plugin-first resolution for reload loops and other outbound traffic.
    """

    def __init__(
        self,
        *,
        providers: Sequence[BasePlugin],
        upstreams: Sequence[Dict],
        timeout_ms: int,
        resolver_mode: str,
        upstream_max_concurrent: int,
        fallback_to_system: bool,
        logger_obj: logging.Logger,
    ) -> None:
        self.providers = list(providers or [])
        self.upstreams = list(upstreams or [])
        self.timeout_ms = int(timeout_ms)
        self.resolver_mode = str(resolver_mode or "forward").lower()
        self.upstream_max_concurrent = max(1, int(upstream_max_concurrent or 1))
        self.fallback_to_system = bool(fallback_to_system)
        self.logger = logger_obj

        self._orig_getaddrinfo = socket.getaddrinfo
        self._orig_gethostbyname = socket.gethostbyname
        self._orig_gethostbyname_ex = socket.gethostbyname_ex

    def _resolve_with_providers(self, host: str, family: int) -> List[str]:
        """Brief: Resolve A/AAAA using setup-ready provider plugins.

        Inputs:
          - host: Hostname (no trailing dot required).
          - family: socket.AF_INET or socket.AF_INET6.

        Outputs:
          - list[str]: Address candidates from provider plugin overrides.
        """

        if family not in (socket.AF_INET, socket.AF_INET6):
            return []
        qtype = QTYPE.A if family == socket.AF_INET else QTYPE.AAAA
        qtype_name = "A" if qtype == QTYPE.A else "AAAA"
        host_norm = str(host or "").strip().rstrip(".")
        if not host_norm:
            return []

        try:
            req_wire = DNSRecord.question(host_norm, qtype_name).pack()
        except Exception:
            return []

        # Use a concrete listener label to maximize compatibility with plugins
        # that restrict execution by listener. Loopback client_ip avoids ACL
        # plugins treating internal lookups as untrusted WAN clients.
        ctx = PluginContext(
            client_ip=".".join(("127", "0", "0", "1")), listener="udp", secure=False
        )
        ctx.qname = host_norm

        out: List[str] = []
        for provider in self.providers:
            try:
                decision = provider.pre_resolve(host_norm, int(qtype), req_wire, ctx)
            except Exception:
                self.logger.debug(
                    "Setup DNS provider %s pre_resolve failed",
                    provider.__class__.__name__,
                    exc_info=True,
                )
                continue
            if decision is None:
                continue
            if str(getattr(decision, "action", "")).lower() != "override":
                continue
            response_wire = getattr(decision, "response", None)
            if not isinstance(response_wire, (bytes, bytearray)):
                continue
            out.extend(_extract_rr_addresses(bytes(response_wire), int(qtype)))

        # Deduplicate while preserving order.
        deduped: List[str] = []
        seen: set[str] = set()
        for ip_text in out:
            if ip_text in seen:
                continue
            seen.add(ip_text)
            deduped.append(ip_text)
        return deduped

    def _resolve_with_upstreams(self, host: str, family: int) -> List[str]:
        """Brief: Resolve A/AAAA directly against configured upstreams.

        Inputs:
          - host: Hostname.
          - family: socket.AF_INET or socket.AF_INET6.

        Outputs:
          - list[str]: Address candidates from upstreams.
        """

        if self.resolver_mode != "forward":
            return []
        if not self.upstreams:
            return []
        if family not in (socket.AF_INET, socket.AF_INET6):
            return []

        qtype = QTYPE.A if family == socket.AF_INET else QTYPE.AAAA
        qtype_name = "A" if qtype == QTYPE.A else "AAAA"
        host_norm = str(host or "").strip().rstrip(".")
        if not host_norm:
            return []

        try:
            query = DNSRecord.question(host_norm, qtype_name)
        except Exception:
            return []

        try:
            from foghorn.servers.server import send_query_with_failover
        except Exception:
            return []

        try:
            response_wire, _upstream, _reason = send_query_with_failover(
                query,
                list(self.upstreams or []),
                int(self.timeout_ms),
                host_norm,
                int(qtype),
                max_concurrent=int(self.upstream_max_concurrent),
            )
        except Exception:
            self.logger.debug("Setup DNS upstream query failed", exc_info=True)
            return []

        if not response_wire:
            return []
        return _extract_rr_addresses(response_wire, int(qtype))

    def _resolve_for_family(self, host: str, family: int) -> List[str]:
        """Brief: Resolve one host for one address family.

        Inputs:
          - host: Hostname.
          - family: socket.AF_INET or socket.AF_INET6.

        Outputs:
          - list[str]: Address candidates.
        """

        provider_ips = self._resolve_with_providers(host, family)
        if provider_ips:
            return provider_ips

        upstream_ips = self._resolve_with_upstreams(host, family)
        if upstream_ips:
            return upstream_ips

        return []

    def _as_getaddrinfo(
        self,
        host: str,
        port: str | int | None,
        family: int,
        type: int,
        proto: int,
        flags: int,
    ) -> List[Tuple]:
        """Brief: Convert resolved addresses into getaddrinfo tuples.

        Inputs:
          - host: Original host string.
          - port/family/type/proto/flags: getaddrinfo arguments.

        Outputs:
          - list[tuple]: getaddrinfo-compatible result tuples.
        """

        families: List[int] = []
        if family in (0, socket.AF_UNSPEC):
            families = [socket.AF_INET, socket.AF_INET6]
        elif family in (socket.AF_INET, socket.AF_INET6):
            families = [family]

        ips: List[str] = []
        for fam in families:
            ips.extend(self._resolve_for_family(host, fam))
        if not ips:
            return []

        out: List[Tuple] = []
        seen: set[Tuple] = set()
        for ip_text in ips:
            try:
                resolved = self._orig_getaddrinfo(
                    ip_text,
                    port,
                    family if family not in (0, socket.AF_UNSPEC) else 0,
                    type,
                    proto,
                    flags | getattr(socket, "AI_NUMERICHOST", 0),
                )
            except Exception:
                continue
            for item in resolved:
                if item in seen:
                    continue
                seen.add(item)
                out.append(item)
        return out

    def __enter__(self) -> "_SetupDNSResolverContext":
        """Brief: Install patched socket DNS functions.

        Inputs:
          - None.

        Outputs:
          - _SetupDNSResolverContext self.
        """

        def _patched_getaddrinfo(
            host: Optional[str],
            port: str | int | None,
            family: int = 0,
            type: int = 0,
            proto: int = 0,
            flags: int = 0,
        ) -> List[Tuple]:
            if host is None or _plugin_dns_busy():
                return self._orig_getaddrinfo(host, port, family, type, proto, flags)
            host_text = str(host)
            try:
                ipaddress.ip_address(host_text)
                return self._orig_getaddrinfo(host_text, port, family, type, proto, flags)
            except Exception:
                pass

            _plugin_dns_push()
            try:
                synthetic = self._as_getaddrinfo(
                    host_text,
                    port,
                    family,
                    type,
                    proto,
                    flags,
                )
                if synthetic:
                    return synthetic
                if self.fallback_to_system:
                    return self._orig_getaddrinfo(host_text, port, family, type, proto, flags)
                raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
            finally:
                _plugin_dns_pop()

        def _patched_gethostbyname(host: Optional[str]) -> str:
            host_text = str(host or "")
            if _plugin_dns_busy():
                return self._orig_gethostbyname(host_text)
            try:
                ipaddress.ip_address(host_text)
                return self._orig_gethostbyname(host_text)
            except Exception:
                pass
            _plugin_dns_push()
            try:
                ips = self._resolve_for_family(host_text, socket.AF_INET)
                if ips:
                    return ips[0]
                if self.fallback_to_system:
                    return self._orig_gethostbyname(host_text)
                raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
            finally:
                _plugin_dns_pop()

        def _patched_gethostbyname_ex(
            host: Optional[str],
        ) -> Tuple[str, List[str], List[str]]:
            host_text = str(host or "")
            if _plugin_dns_busy():
                return self._orig_gethostbyname_ex(host_text)
            try:
                ipaddress.ip_address(host_text)
                return self._orig_gethostbyname_ex(host_text)
            except Exception:
                pass
            _plugin_dns_push()
            try:
                ips = self._resolve_for_family(host_text, socket.AF_INET)
                if ips:
                    return (host_text, [], ips)
                if self.fallback_to_system:
                    return self._orig_gethostbyname_ex(host_text)
                raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
            finally:
                _plugin_dns_pop()

        socket.getaddrinfo = _patched_getaddrinfo  # type: ignore[assignment]
        socket.gethostbyname = _patched_gethostbyname
        socket.gethostbyname_ex = _patched_gethostbyname_ex
        return self

    def __exit__(
        self,
        exc_type: Optional[type[BaseException]],
        exc: Optional[BaseException],
        tb: Optional[TracebackType],
    ) -> None:
        """Brief: Restore original socket DNS functions.

        Inputs:
          - exc_type/exc/tb: Context manager exception triplet.

        Outputs:
          - None.
        """

        socket.getaddrinfo = self._orig_getaddrinfo
        socket.gethostbyname = self._orig_gethostbyname
        socket.gethostbyname_ex = self._orig_gethostbyname_ex


def run_setup_plugins(
    plugins: List[BasePlugin],
    *,
    upstreams: Optional[List[Dict]] = None,
    upstream_backups: Optional[List[Dict]] = None,
    timeout_ms: int = 2000,
    resolver_mode: str = "forward",
    upstream_max_concurrent: int = 1,
) -> None:
    """Brief: Run setup() hooks with provider-first setup-time DNS orchestration.

    Inputs:
      - plugins: List[BasePlugin] instances, typically from load_plugins().
      - upstreams: Primary upstream endpoint mappings.
      - upstream_backups: Backup upstream endpoint mappings.
      - timeout_ms: Upstream timeout budget in milliseconds.
      - resolver_mode: Effective resolver mode.
      - upstream_max_concurrent: Max concurrent upstream attempts.

    Outputs:
      - None; raises RuntimeError if a setup plugin with abort_on_failure=True fails.

    Notes:
      - Setup-aware plugins are executed in two phases:
        1) providers (`setup_provides_dns=True`)
        2) regular setup plugins
      - Within each phase, setup_priority controls ordering.
      - Setup consumers (`setup_requires_dns=True`) run under a temporary socket
        DNS context:
          providers -> configured upstreams (forward mode) -> optional system fallback.
    """

    logger = logging.getLogger("foghorn.main.setup")

    setup_entries: List[Tuple[int, BasePlugin]] = []
    for p in plugins or []:
        if not _is_setup_plugin(p):
            continue
        setup_entries.append((_setup_priority_for(p), p))

    setup_entries.sort(key=lambda item: item[0])

    provider_entries: List[Tuple[int, BasePlugin]] = [
        (prio, p) for prio, p in setup_entries if bool(getattr(p, "setup_provides_dns", False))
    ]
    regular_entries: List[Tuple[int, BasePlugin]] = [
        (prio, p) for prio, p in setup_entries if not bool(getattr(p, "setup_provides_dns", False))
    ]

    providers_ready: List[BasePlugin] = []
    all_upstreams: List[Dict] = list(upstreams or []) + list(upstream_backups or [])
    # Track plugins that completed setup successfully so a later abort can
    # shut them down and avoid leaking threads/FDs across retries.
    setup_completed: List[BasePlugin] = []

    for phase_name, phase_entries in (
        ("provider", provider_entries),
        ("regular", regular_entries),
    ):
        for prio, plugin in phase_entries:
            abort_on_failure = _setup_abort_on_failure(plugin)
            requires_dns = bool(getattr(plugin, "setup_requires_dns", False))
            fallback_to_system = _setup_dns_fallback_to_system(plugin)
            name = plugin.__class__.__name__

            logger.debug(
                "Running setup for plugin %s (phase=%s, setup_priority=%d, abort_on_failure=%s, requires_dns=%s)",
                name,
                phase_name,
                prio,
                abort_on_failure,
                requires_dns,
            )
            try:
                if requires_dns:
                    with _SetupDNSResolverContext(
                        providers=providers_ready,
                        upstreams=all_upstreams,
                        timeout_ms=int(timeout_ms),
                        resolver_mode=str(resolver_mode or "forward"),
                        upstream_max_concurrent=max(1, int(upstream_max_concurrent or 1)),
                        fallback_to_system=bool(fallback_to_system),
                        logger_obj=logger,
                    ):
                        plugin.setup()
                else:
                    plugin.setup()
            except Exception as e:
                # Keep the error line clean; the full traceback is logged at debug
                # so normal logs stay readable and the stack is still available.
                logger.error("Setup for plugin %s failed: %s", name, e)
                logger.debug("Setup traceback for plugin %s", name, exc_info=True)
                if abort_on_failure:
                    # Tear down already-set-up plugins before raising so a
                    # repeated failed startup cannot exhaust resources.
                    for done in reversed(setup_completed):
                        shutdown = getattr(done, "shutdown", None)
                        if not callable(shutdown):
                            continue
                        try:
                            shutdown()
                        except Exception:
                            logger.warning(
                                "Shutdown of already-set-up plugin %s failed during setup abort",
                                done.__class__.__name__,
                                exc_info=True,
                            )
                    raise RuntimeError(f"Setup for plugin {name} failed") from e
                logger.warning(
                    "Continuing startup despite setup failure in plugin %s because abort_on_failure is False",
                    name,
                )
                continue

            setup_completed.append(plugin)
            if bool(getattr(plugin, "setup_provides_dns", False)):
                providers_ready.append(plugin)

            if requires_dns:
                logger.debug(
                    "Setup DNS for plugin %s used providers=%d fallback_to_system=%s",
                    name,
                    len(providers_ready),
                    bool(fallback_to_system),
                )

    # Notify plugins that the setup phase is complete. This runs after both
    # provider and regular setup phases, so plugins can start background tasks
    # that should not execute during setup().
    finished_order: List[BasePlugin] = [p for _, p in provider_entries] + [
        p for _, p in regular_entries
    ]
    seen_ids = {id(p) for p in finished_order}
    for plugin in plugins or []:
        if id(plugin) in seen_ids:
            continue
        seen_ids.add(id(plugin))
        finished_order.append(plugin)

    for plugin in finished_order:
        abort_on_failure = _setup_abort_on_failure(plugin)
        name = plugin.__class__.__name__
        try:
            plugin.post_setup()
        except Exception as e:
            logger.error("post_setup for plugin %s failed: %s", name, e, exc_info=True)
            if abort_on_failure:
                raise RuntimeError(f"post_setup for plugin {name} failed") from e
            logger.warning(
                "Continuing startup despite post_setup failure in plugin %s because abort_on_failure is False",
                name,
            )


def run_shutdown_plugins(plugins: List[object]) -> None:
    """Brief: Run shutdown() on lifecycle objects that expose a callable hook.

    Inputs:
      - plugins: List of objects. Any item with a callable shutdown() is invoked
        once in input order. Duplicate object references are ignored.

    Outputs:
      - None. Errors are logged and processing continues (best effort).

    Notes:
      - This helper is intentionally generic so it can be used for resolver
        plugins, cache plugins, and query-log/statistics backends.
      - shutdown() failures must never abort process teardown.
    """

    logger = logging.getLogger("foghorn.main.shutdown")
    seen: set[int] = set()

    for plugin in plugins or []:
        if plugin is None:
            continue

        obj_id = id(plugin)
        if obj_id in seen:
            continue
        seen.add(obj_id)

        shutdown = getattr(plugin, "shutdown", None)
        if not callable(shutdown):
            continue

        name = getattr(plugin, "name", None) or plugin.__class__.__name__
        logger.info("Running shutdown for plugin %s", name)
        try:
            shutdown()
        except Exception as e:
            logger.error("Shutdown for plugin %s failed: %s", name, e, exc_info=True)
