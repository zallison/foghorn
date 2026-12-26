from __future__ import annotations

import argparse
import ipaddress
import logging
import re
from typing import TYPE_CHECKING

from foghorn.utils.exception_logging import warn_suppressed_exception
from foghorn.utils.register_caches import apply_decorated_cache_overrides

from .config.config_parser import (
    normalize_upstream_backup_config,
    normalize_upstream_config,
)
from .servers.overload_response import normalize_overload_response
from .servers.runtime_state import RuntimeState

if TYPE_CHECKING:
    from .runtime_config import UpstreamHealthConfig


class BackendUnavailableError(RuntimeError):
    """Raised at startup when a configured backend cannot be reached.

    Brief:
      Carries the logical backend label (for example "cache" or
      "stats_store") and a detail string so main() can log a CRITICAL
      message naming the backend and abort startup with a non-zero exit
      code.

    Inputs:
      - backend: Logical backend label.
      - detail: Optional underlying error description.

    Outputs:
      - BackendUnavailableError instance whose str() names the backend.
    """

    def __init__(self, backend: str, detail: str = "") -> None:
        self.backend = backend
        self.detail = detail
        message = f"backend '{backend}' is unavailable"
        if detail:
            message += f": {detail}"
        super().__init__(message)


def _add_config_path_arguments(
    action_parser: argparse.ArgumentParser,
    *,
    positional: bool = True,
) -> None:
    """Brief: Attach `-c/--config` and optional positional config path args.

    Inputs:
      - action_parser: Per-action (or nested subcommand) argparse parser.
      - positional: When True, also accept a bare config path argument.

    Outputs:
      - None. Mutates action_parser in place.

    Notes:
      - Positional lands on `config_positional`; flag on `config_opt`.
      - Defaults use SUPPRESS so nested parent/leaf parsers do not wipe values
        set on the other level.
      - Call resolve_cli_config_path() after parse_args() to set `args.config`.
      - Explicit `--config` avoids argparse abbreviating it to `--config-extras`.
    """

    action_parser.add_argument(
        "-c",
        "--config",
        dest="config_opt",
        default=argparse.SUPPRESS,
        metavar="PATH",
        help="Path to YAML config (default: config.yaml)",
    )
    if positional:
        action_parser.add_argument(
            "config_positional",
            nargs="?",
            default=argparse.SUPPRESS,
            metavar="config",
            help="Path to YAML config (default: config.yaml)",
        )


def resolve_cli_config_path(args: argparse.Namespace) -> str:
    """Brief: Resolve effective config path from flag and/or positional.

    Inputs:
      - args: Parsed argparse namespace (may have config_opt / config_positional).

    Outputs:
      - str: Effective config path. Also sets args.config for callers.

    Precedence:
      1. positional config path (e.g. `foghorn status foo.yaml`)
      2. `-c/--config PATH`
      3. default `config.yaml`
    """

    positional = getattr(args, "config_positional", None)
    optional = getattr(args, "config_opt", None)
    existing = getattr(args, "config", None)

    def _clean(value: object | None) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    path = _clean(positional) or _clean(optional) or _clean(existing) or "config.yaml"
    args.config = path
    return path


def _build_main_arg_parser() -> argparse.ArgumentParser:
    """Brief: Build the command-based CLI parser used by main().

    Inputs:
      - None.

    Outputs:
      - argparse.ArgumentParser: Parser for
        `foghorn <action> [config] [subcommand]` with shared flags
        (-v/--var, --rebuild, --config-extras, --skip-schema-validation)
        and per-action `-c/--config` or positional config path.

    Actions:
      - serve, init, status, config (validate|show), service (install|uninstall),
        reload, token.

    Config path forms (all equivalent):
      - foghorn status foo.yaml
      - foghorn status --config foo.yaml
      - foghorn config validate foo.yaml
      - foghorn config validate --config foo.yaml
    """

    parent_parser = argparse.ArgumentParser(add_help=False)
    parent_parser.add_argument(
        "-v",
        "--var",
        action="append",
        default=[],
        help=(
            "Set a configuration variable (KEY=YAML). May be provided multiple times; "
            "CLI overrides environment overrides config file variables."
        ),
    )
    parent_parser.add_argument(
        "--rebuild",
        action="store_true",
        help=(
            "Rebuild statistics counts from the persistent query_log on startup "
            "(overrides existing counts when present)."
        ),
    )
    parent_parser.add_argument(
        "--config-extras",
        dest="config_extras",
        choices=["ignore", "warn", "error"],
        default="error",
        help=(
            "Policy for unknown config keys not described by the JSON Schema: "
            "ignore, warn, or error (default)."
        ),
    )
    parent_parser.add_argument(
        "--skip-schema-validation",
        dest="skip_schema_validation",
        action="store_true",
        help=(
            "Skip JSON Schema validation of the configuration. This is unsafe and "
            "should only be used for debugging or in environments where the schema "
            "file cannot be shipped."
        ),
    )

    parser = argparse.ArgumentParser(
        description=("Foghorn DNS server CLI. Usage: foghorn <action> [options] [config]"),
        # Avoid `--config` being treated as an abbreviation of `--config-extras`
        # on parsers that do not define an explicit --config flag.
        allow_abbrev=False,
    )
    subparsers = parser.add_subparsers(dest="action", help="Action to perform", required=True)

    # serve / init / status / reload: shared flags + config path forms
    serve_parser = subparsers.add_parser(
        "serve", parents=[parent_parser], help="Start the DNS server"
    )
    _add_config_path_arguments(serve_parser)

    init_parser = subparsers.add_parser(
        "init",
        parents=[parent_parser],
        help="Initialize Foghorn directory structure",
    )
    _add_config_path_arguments(init_parser)

    status_parser = subparsers.add_parser(
        "status", parents=[parent_parser], help="Check Foghorn health status"
    )
    _add_config_path_arguments(status_parser)

    reload_parser = subparsers.add_parser(
        "reload", parents=[parent_parser], help="Reload configuration via signal"
    )
    _add_config_path_arguments(reload_parser)

    token_parser = subparsers.add_parser(
        "token",
        parents=[parent_parser],
        help="Print the auto-generated admin token of the running server",
    )
    _add_config_path_arguments(token_parser)

    # config validate|show:
    # - `-c/--config` on parent and leaf (SUPPRESS defaults so values stick)
    # - positional only on leaf so `config validate foo.yaml` works.
    #   Optional positional before nested subcommands steals the subcommand
    #   token in argparse, so it is intentionally omitted on the parent.
    config_parser = subparsers.add_parser(
        "config", parents=[parent_parser], help="Manage Foghorn configuration"
    )
    _add_config_path_arguments(config_parser, positional=False)
    config_subparsers = config_parser.add_subparsers(dest="subcommand", help="Config subcommand")
    for name, help_text in (
        ("validate", "Validate config schema"),
        ("show", "Show interpolated config"),
    ):
        leaf = config_subparsers.add_parser(name, parents=[parent_parser], help=help_text)
        _add_config_path_arguments(leaf, positional=True)

    # service install|uninstall (same nesting pattern as config)
    service_parser = subparsers.add_parser(
        "service", parents=[parent_parser], help="Manage Foghorn systemd service"
    )
    _add_config_path_arguments(service_parser, positional=False)
    service_subparsers = service_parser.add_subparsers(dest="subcommand", help="Service subcommand")
    for name, help_text in (
        ("install", "Install Foghorn as a systemd service"),
        (
            "uninstall",
            "Remove the systemd unit file and stop the service",
        ),
    ):
        leaf = service_subparsers.add_parser(name, parents=[parent_parser], help=help_text)
        _add_config_path_arguments(leaf, positional=True)

    return parser


def _extract_server_and_logging_cfg(
    cfg: dict,
) -> tuple[dict, dict, dict]:
    """Brief: Extract validated server/logging config blocks.

    Inputs:
      - cfg: Parsed root configuration mapping.

    Outputs:
      - tuple[dict, dict, dict]: (server_cfg, logging_cfg, python_logging_cfg).
    """

    server_cfg = cfg.get("server") or {}
    if not isinstance(server_cfg, dict):
        raise ValueError("config.server must be a mapping when present")

    logging_cfg = cfg.get("logging") or {}
    if not isinstance(logging_cfg, dict):
        raise ValueError("config.logging must be a mapping when present")

    # New layout: Python logging configuration lives under logging.python.
    # Only this shape is supported; legacy root-level logging keys are no
    # longer interpreted.
    python_logging_cfg = logging_cfg.get("python") or {}
    if not isinstance(python_logging_cfg, dict):
        python_logging_cfg = {}

    return server_cfg, logging_cfg, python_logging_cfg


def _apply_cache_overrides_from_config(
    *,
    logger: logging.Logger,
    server_cfg: dict,
) -> None:
    """Brief: Apply decorated cache overrides from config, best effort.

    Inputs:
      - logger: Logger for debug output on failure.
      - server_cfg: Parsed server config mapping.

    Outputs:
      - None.
    """

    try:
        cache_block = server_cfg.get("cache") if isinstance(server_cfg, dict) else None
        raw_overrides = []
        if isinstance(cache_block, dict):
            candidate = cache_block.get("func_caches")
            if isinstance(candidate, list):
                raw_overrides = [o for o in candidate if isinstance(o, dict)]
        apply_decorated_cache_overrides(raw_overrides)
    except (
        Exception
    ):  # pragma: no cover - defensive: cache override failures must not block startup
        logger.debug("Failed to apply decorated cache overrides from config", exc_info=True)


def _merge_listen_subsection(
    *,
    listen_cfg: dict,
    key: str,
    defaults: dict,
) -> dict:
    """Brief: Merge a listen subsection over defaults when present.

    Inputs:
      - listen_cfg: Parsed server.listen mapping.
      - key: Subsection key (e.g., udp/tcp/dot/doh).
      - defaults: Default values for this listener section.

    Outputs:
      - dict: Merged subsection.
    """

    section = listen_cfg.get(key, {}) or {}
    out = {**defaults, **section} if isinstance(section, dict) else defaults
    return out


def _resolve_listener_overload_response(
    *,
    section_cfg: dict,
    default: str,
) -> str:
    """Brief: Resolve a listener overload_response with safe normalization.

    Inputs:
      - section_cfg: Listener subsection mapping (udp/tcp/dot/doh).
      - default: Effective default policy for this listener.

    Outputs:
      - str: Normalized overload policy ('servfail'|'refused'|'drop').
    """

    return normalize_overload_response(section_cfg.get("overload_response"), default=default)


def _build_listener_configs(
    *,
    server_cfg: dict,
) -> tuple[dict, dict, dict, dict, dict, str, int]:
    """Brief: Normalize listener config with defaults.

    Inputs:
      - server_cfg: Parsed server config mapping.

    Outputs:
      - tuple: (listen_cfg, udp_cfg, tcp_cfg, dot_cfg, doh_cfg, default_host, default_port).
    """

    # Normalize listen configuration.
    listen_cfg = server_cfg.get("listen") or {}
    if not isinstance(listen_cfg, dict):
        listen_cfg = {}

    dns_cfg = listen_cfg.get("dns")
    if not isinstance(dns_cfg, dict):
        dns_cfg = {}

    # Listener defaults are sourced from listen.dns when present; otherwise they fall
    # back to hard-coded defaults.
    raw_host = dns_cfg.get("host", "127.0.0.1")
    raw_port = dns_cfg.get("port", 5335)

    default_host = str(raw_host).strip()
    if not default_host:
        raise ValueError("config.server.listen.dns.host must be a non-empty string")

    # Best-effort validation: accept IP literals or plausible hostnames.
    try:
        ipaddress.ip_address(default_host)
    except Exception:
        hostname_re = re.compile(
            r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
        )
        if hostname_re.match(default_host) is None:
            raise ValueError(
                f"config.server.listen.dns.host must be a valid IP or hostname, got: {default_host!r}"
            )

    try:
        default_port = int(raw_port)
    except (TypeError, ValueError):
        default_port = 5335

    global_overload_configured = "overload_response" in listen_cfg
    global_overload_response = normalize_overload_response(
        listen_cfg.get("overload_response"),
        default="servfail",
    )
    if global_overload_configured:
        udp_overload_default = global_overload_response
        tcp_overload_default = global_overload_response
        dot_overload_default = global_overload_response
        doh_overload_default = global_overload_response
    else:
        # Backward-compatible transport defaults when no global override is set.
        udp_overload_default = "servfail"
        tcp_overload_default = "drop"
        dot_overload_default = "drop"
        doh_overload_default = "drop"

    udp_section = listen_cfg.get("udp")
    if isinstance(udp_section, dict):
        udp_default_enabled = bool(udp_section.get("enabled", True))
    else:
        udp_default_enabled = True

    udp_cfg = _merge_listen_subsection(
        listen_cfg=listen_cfg,
        key="udp",
        defaults={
            "enabled": udp_default_enabled,
            "host": default_host,
            "port": default_port or 5335,
        },
    )
    udp_cfg["overload_response"] = _resolve_listener_overload_response(
        section_cfg=udp_cfg,
        default=udp_overload_default,
    )

    tcp_section = listen_cfg.get("tcp")
    if isinstance(tcp_section, dict):
        tcp_default_enabled = bool(tcp_section.get("enabled", True))
    else:
        tcp_default_enabled = False

    tcp_cfg = _merge_listen_subsection(
        listen_cfg=listen_cfg,
        key="tcp",
        defaults={
            "enabled": tcp_default_enabled,
            "host": default_host,
            "port": default_port or 5335,
        },
    )
    tcp_cfg["overload_response"] = _resolve_listener_overload_response(
        section_cfg=tcp_cfg,
        default=tcp_overload_default,
    )

    dot_section = listen_cfg.get("dot")
    if isinstance(dot_section, dict):
        dot_default_enabled = bool(dot_section.get("enabled", True))
    else:
        dot_default_enabled = False
    dot_cfg = _merge_listen_subsection(
        listen_cfg=listen_cfg,
        key="dot",
        defaults={"enabled": dot_default_enabled, "host": default_host, "port": 853},
    )
    dot_cfg["overload_response"] = _resolve_listener_overload_response(
        section_cfg=dot_cfg,
        default=dot_overload_default,
    )

    doh_section = listen_cfg.get("doh")
    if isinstance(doh_section, dict):
        doh_default_enabled = bool(doh_section.get("enabled", True))
    else:
        doh_default_enabled = False
    doh_cfg = _merge_listen_subsection(
        listen_cfg=listen_cfg,
        key="doh",
        defaults={"enabled": doh_default_enabled, "host": default_host, "port": 1443},
    )
    doh_cfg["overload_response"] = _resolve_listener_overload_response(
        section_cfg=doh_cfg,
        default=doh_overload_default,
    )

    return listen_cfg, udp_cfg, tcp_cfg, dot_cfg, doh_cfg, default_host, default_port


def _seed_listener_runtime_state(
    *,
    runtime_state: RuntimeState,
    udp_cfg: dict,
    tcp_cfg: dict,
    dot_cfg: dict,
    doh_cfg: dict,
) -> None:
    """Brief: Seed readiness state for DNS listeners.

    Inputs:
      - runtime_state: Shared runtime readiness state.
      - udp_cfg: UDP listener config.
      - tcp_cfg: TCP listener config.
      - dot_cfg: DoT listener config.
      - doh_cfg: DoH listener config.

    Outputs:
      - None.
    """

    runtime_state.set_listener("udp", enabled=bool(udp_cfg.get("enabled", True)), thread=None)
    runtime_state.set_listener("tcp", enabled=bool(tcp_cfg.get("enabled", False)), thread=None)
    runtime_state.set_listener("dot", enabled=bool(dot_cfg.get("enabled", False)), thread=None)
    runtime_state.set_listener("doh", enabled=bool(doh_cfg.get("enabled", False)), thread=None)


def _parse_resolver_cfg(
    *,
    cfg: dict,
    server_cfg: dict,
    logger: logging.Logger,
) -> tuple[dict, str, int, int, int]:
    """Brief: Normalize resolver mode and timeout/depth settings.

    Inputs:
      - cfg: Parsed root configuration mapping.
      - server_cfg: Parsed server config mapping.
      - logger: Logger for warnings on deprecated/unsafe values.

    Outputs:
      - tuple: (resolver_cfg, resolver_mode, recursive_max_depth, recursive_timeout_ms, recursive_per_try_timeout_ms).
    """

    # Resolver configuration (forward vs recursive) with conservative defaults.
    resolver_cfg = server_cfg.get("resolver") or cfg.get("resolver") or {}
    if not isinstance(resolver_cfg, dict):
        raise ValueError("config.server.resolver must be a mapping when present")

    resolver_mode = str(resolver_cfg.get("mode", "forward")).lower().strip()

    allowed_modes = {"forward", "recursive", "master"}
    if resolver_mode not in allowed_modes:
        if resolver_mode == "none":
            raise ValueError(
                'config.server.resolver.mode "none" was renamed to "master"; '
                'use "master" instead'
            )
        raise ValueError(
            f"config.server.resolver.mode must be one of {sorted(allowed_modes)}, got: {resolver_mode!r}"
        )

    try:
        recursive_max_depth = int(resolver_cfg.get("max_depth", 12))
    except (TypeError, ValueError):
        recursive_max_depth = 12

    if recursive_max_depth < 1:
        logger.warning(
            "resolver.max_depth must be >= 1; clamping %s -> 1",
            recursive_max_depth,
        )
        recursive_max_depth = 1

    max_safe_depth = 32
    if recursive_max_depth > max_safe_depth:
        logger.warning(
            "resolver.max_depth too high; clamping %s -> %s",
            recursive_max_depth,
            max_safe_depth,
        )
        recursive_max_depth = max_safe_depth
    try:
        recursive_timeout_ms = int(resolver_cfg.get("timeout_ms", 2000))
    except (TypeError, ValueError):
        recursive_timeout_ms = 2000
    try:
        recursive_per_try_timeout_ms = int(
            resolver_cfg.get("per_try_timeout_ms", recursive_timeout_ms)
        )
    except (TypeError, ValueError):
        recursive_per_try_timeout_ms = recursive_timeout_ms

    return (
        resolver_cfg,
        resolver_mode,
        recursive_max_depth,
        recursive_timeout_ms,
        recursive_per_try_timeout_ms,
    )


def _normalize_upstreams_for_mode(
    *,
    cfg: dict,
    resolver_mode: str,
    recursive_timeout_ms: int,
    logger: logging.Logger,
) -> tuple[list, list, int]:
    """Brief: Normalize upstream and timeout settings by resolver mode.

    Inputs:
      - cfg: Parsed root configuration mapping.
      - resolver_mode: Effective resolver mode.
      - recursive_timeout_ms: Recursive timeout fallback.
      - logger: Logger for warnings on malformed backup upstream config.

    Outputs:
      - tuple[list, list, int]: (upstreams, upstream_backups, timeout_ms).
    """

    # Normalize upstream configuration only in forwarder mode.
    if resolver_mode == "forward":
        upstreams, timeout_ms = normalize_upstream_config(cfg)
        try:
            upstream_backups = normalize_upstream_backup_config(cfg)
        except Exception as exc:
            logger.warning(
                "Failed to parse upstream backup config, backups disabled: %s",
                exc,
            )
            upstream_backups = []
    else:
        upstreams = []
        upstream_backups = []
        timeout_ms = recursive_timeout_ms

    return upstreams, upstream_backups, timeout_ms


def _configure_resolver_executor(
    *,
    limits_cfg: dict,
    logger: logging.Logger,
) -> None:
    """Brief: Configure shared resolver ThreadPoolExecutor from limits config.

    Inputs:
      - limits_cfg: server.limits mapping.
      - logger: Logger for best-effort failure diagnostics.

    Outputs:
      - None.
    """

    try:
        from .servers.executors import configure_resolver_executor

        raw_workers = limits_cfg.get("resolver_executor_workers")
        try:
            resolver_workers = int(raw_workers) if raw_workers is not None else None
        except Exception:
            logger.warning(
                "Invalid resolver_executor_workers=%r; using default None",
                raw_workers,
            )
            resolver_workers = None

        configure_resolver_executor(max_workers=resolver_workers)
    except Exception:
        logger.warning("Failed to configure resolver executor", exc_info=True)


def _load_cache_plugin_from_cfg(
    *,
    server_cfg: dict,
    logger: logging.Logger,
) -> object | None:
    """Brief: Load the configured cache plugin from server.cache.

    Inputs:
      - server_cfg: Parsed server config mapping.
      - logger: Logger for warning output on failure.

    Outputs:
      - object | None: Cache plugin instance or None on failure.
    """
    # Cache plugin selection.
    #
    # Brief:
    #   Cache is configured at server.cache so operators can swap
    #   implementations without changing the resolver pipeline.
    #
    # Inputs:
    #   - server.cache: null | mapping
    #
    # Outputs:
    #   - cache_plugin: CachePlugin instance
    #
    # Notes:
    #   When a cache is explicitly configured but cannot be loaded (for
    #   example an unreachable database or an unknown module), this raises
    #   BackendUnavailableError so startup aborts instead of silently
    #   running without the configured cache.
    cache_cfg_configured = False
    try:
        from foghorn.plugins.cache.registry import load_cache_plugin

        cache_cfg = None
        if isinstance(server_cfg, dict):
            cache_cfg = server_cfg.get("cache")
        cache_cfg_configured = cache_cfg is not None
        cache_plugin = load_cache_plugin(cache_cfg)
    except Exception as exc:
        if cache_cfg_configured:
            raise BackendUnavailableError("cache", str(exc)) from exc
        logger.warning("Failed to load cache plugin, running without cache: %s", exc)
        cache_plugin = None
    return cache_plugin


def _install_cache_plugin_global(
    *,
    cache_plugin: object | None,
    logger: logging.Logger,
) -> None:
    """Brief: Install cache plugin into global resolver cache slot, best effort.

    Inputs:
      - cache_plugin: Cache plugin instance or None.
      - logger: Logger for warning output on failure.

    Outputs:
      - None.
    """

    # Install the configured cache plugin globally so all transports (UDP/TCP/DoT/DoH)
    # share it, even when no UDP listener is started.
    if cache_plugin is not None:
        try:
            from foghorn.plugins.resolve import base as plugin_base

            plugin_base.DNS_CACHE = cache_plugin  # type: ignore[assignment]
        except Exception as exc:
            logger.warning("Failed to install cache plugin globally: %s", exc)


def _get_min_cache_ttl(cache_plugin: object | None) -> int:
    """Brief: Read non-negative cache TTL floor from plugin.

    Inputs:
      - cache_plugin: Cache plugin instance or None.

    Outputs:
      - int: Non-negative min_cache_ttl value.
    """

    # Cache TTL floor (applied to cache expiry, not the on-wire DNS TTL) is now
    # configured via the cache plugin.
    min_cache_ttl = 0
    if cache_plugin is not None:
        try:
            min_cache_ttl = int(getattr(cache_plugin, "min_cache_ttl", 0) or 0)
        except Exception:
            warn_suppressed_exception("Invalid min_cache_ttl on cache plugin; using 0")
            min_cache_ttl = 0
    min_cache_ttl = max(0, min_cache_ttl)
    return min_cache_ttl


def _parse_upstream_selection_cfg(
    *,
    cfg: dict,
) -> tuple[dict, str, UpstreamHealthConfig, int]:
    """Brief: Parse upstream strategy and concurrency controls.

    Inputs:
      - cfg: Parsed root configuration mapping.

    Outputs:
      - tuple[dict, str, UpstreamHealthConfig, int]:
        (upstream_cfg, strategy, health_config, max_concurrent).

    Raises:
      - ValueError: When config.upstreams is present but not a mapping.
    """

    from foghorn.runtime_config import parse_upstream_health_config

    upstream_cfg = cfg.get("upstreams") or {}
    if not isinstance(upstream_cfg, dict):
        raise ValueError("config.upstreams must be a mapping when present")
    upstream_strategy = str(upstream_cfg.get("strategy", "failover")).lower()
    upstream_health = parse_upstream_health_config(upstream_cfg)
    upstream_max_concurrent = int(upstream_cfg.get("max_concurrent", 1) or 1)
    upstream_max_concurrent = max(upstream_max_concurrent, 1)
    return upstream_cfg, upstream_strategy, upstream_health, upstream_max_concurrent


def _parse_axfr_settings(
    *,
    server_cfg: dict,
    tsig_keys: list,
) -> tuple[
    bool,
    list[str],
    int | None,
    int,
    float,
    float,
    int | None,
    int,
    bool,
    list,
]:
    """Brief: Parse AXFR/IXFR transfer policy settings.

    Inputs:
      - server_cfg: Parsed server config mapping.
      - tsig_keys: Feature-level TSIG keys used for AXFR key inheritance.

    Outputs:
      - tuple of AXFR settings:
        (enabled, allow_clients, max_zone_rrs, max_concurrent_transfers,
         rate_limit_per_client_per_second, rate_limit_burst,
         max_transfer_rate_bytes_per_second, message_max_bytes,
         require_tsig, tsig_keys).
    """

    from foghorn.runtime_config import resolve_axfr_tsig_keys

    axfr_cfg = server_cfg.get("axfr") or {}
    if not isinstance(axfr_cfg, dict):
        axfr_cfg = {}
    axfr_enabled = bool(axfr_cfg.get("enabled", False))
    axfr_allow_clients = axfr_cfg.get("allow_clients") or []
    if not isinstance(axfr_allow_clients, list):
        axfr_allow_clients = []
    axfr_allow_clients = [str(x) for x in axfr_allow_clients if x]
    try:
        raw_axfr_max_zone_rrs = axfr_cfg.get("max_zone_rrs")
        axfr_max_zone_rrs = (
            int(raw_axfr_max_zone_rrs)
            if raw_axfr_max_zone_rrs is not None and str(raw_axfr_max_zone_rrs).strip() != ""
            else None
        )
    except Exception:
        warn_suppressed_exception("Invalid axfr.max_zone_rrs; using default None")
        axfr_max_zone_rrs = None
    if axfr_max_zone_rrs is not None and axfr_max_zone_rrs <= 0:
        axfr_max_zone_rrs = None
    try:
        axfr_max_concurrent_transfers = int(axfr_cfg.get("max_concurrent_transfers", 4))
    except Exception:
        warn_suppressed_exception("Invalid axfr.max_concurrent_transfers; using default 4")
        axfr_max_concurrent_transfers = 4
    axfr_max_concurrent_transfers = max(1, int(axfr_max_concurrent_transfers))
    try:
        axfr_rate_limit_per_client_per_second = float(
            axfr_cfg.get("rate_limit_per_client_per_second", 0.0)
        )
    except Exception:
        warn_suppressed_exception(
            "Invalid axfr.rate_limit_per_client_per_second; using default 0.0"
        )
        axfr_rate_limit_per_client_per_second = 0.0
    axfr_rate_limit_per_client_per_second = max(0.0, float(axfr_rate_limit_per_client_per_second))
    try:
        axfr_rate_limit_burst = float(axfr_cfg.get("rate_limit_burst", 2.0))
    except Exception:
        warn_suppressed_exception("Invalid axfr.rate_limit_burst; using default 2.0")
        axfr_rate_limit_burst = 2.0
    axfr_rate_limit_burst = max(1.0, float(axfr_rate_limit_burst))
    try:
        raw_axfr_max_transfer_rate = axfr_cfg.get("max_transfer_rate_bytes_per_second")
        axfr_max_transfer_rate_bytes_per_second = (
            int(raw_axfr_max_transfer_rate)
            if raw_axfr_max_transfer_rate is not None
            and str(raw_axfr_max_transfer_rate).strip() != ""
            else None
        )
    except Exception:
        warn_suppressed_exception(
            "Invalid axfr.max_transfer_rate_bytes_per_second; using default None"
        )
        axfr_max_transfer_rate_bytes_per_second = None
    if (
        axfr_max_transfer_rate_bytes_per_second is not None
        and axfr_max_transfer_rate_bytes_per_second <= 0
    ):
        axfr_max_transfer_rate_bytes_per_second = None
    try:
        axfr_message_max_bytes = int(axfr_cfg.get("message_max_bytes", 64000))
    except Exception:
        warn_suppressed_exception("Invalid axfr.message_max_bytes; using default 64000")
        axfr_message_max_bytes = 64000
    axfr_message_max_bytes = max(512, min(65535, int(axfr_message_max_bytes)))
    axfr_require_tsig = bool(axfr_cfg.get("require_tsig", False))
    # AXFR inherits server.features.tsig keys when its own block has none.
    axfr_tsig_keys = resolve_axfr_tsig_keys(axfr_cfg, feature_keys=tsig_keys)
    return (
        axfr_enabled,
        axfr_allow_clients,
        axfr_max_zone_rrs,
        axfr_max_concurrent_transfers,
        axfr_rate_limit_per_client_per_second,
        axfr_rate_limit_burst,
        axfr_max_transfer_rate_bytes_per_second,
        axfr_message_max_bytes,
        axfr_require_tsig,
        axfr_tsig_keys,
    )


def _configure_bg_executor_from_limits(
    *,
    limits_cfg: dict,
    logger: logging.Logger,
) -> None:
    """Brief: Configure bounded background executor from server.limits.

    Inputs:
      - limits_cfg: server.limits mapping.
      - logger: Logger for best-effort failure diagnostics.

    Outputs:
      - None.
    """

    try:
        from .servers.bg_executor import configure_bg_executor

        raw_workers = limits_cfg.get("bg_executor_workers")
        raw_pending = limits_cfg.get("bg_executor_max_pending")
        try:
            bg_workers = int(raw_workers) if raw_workers is not None else None
        except Exception:
            logger.warning(
                "Invalid bg_executor_workers=%r; using default None",
                raw_workers,
            )
            bg_workers = None
        try:
            bg_pending = int(raw_pending) if raw_pending is not None else None
        except Exception:
            logger.warning(
                "Invalid bg_executor_max_pending=%r; using default None",
                raw_pending,
            )
            bg_pending = None
        configure_bg_executor(max_workers=bg_workers, max_pending=bg_pending)
    except Exception:
        logger.warning("Failed to configure background executor", exc_info=True)


def _parse_dnssec_settings(
    *,
    server_cfg: dict,
) -> tuple[str, int, str]:
    """Brief: Parse DNSSEC mode/payload/validation settings.

    Inputs:
      - server_cfg: Parsed server config mapping.

    Outputs:
      - tuple[str, int, str]: (dnssec_mode, edns_payload, dnssec_validation).
    """

    dnssec_cfg = server_cfg.get("dnssec") or {}
    if not isinstance(dnssec_cfg, dict):
        dnssec_cfg = {}
    dnssec_mode = str(dnssec_cfg.get("mode", "ignore")).lower()
    edns_payload = int(dnssec_cfg.get("udp_payload_size", 1232))
    dnssec_validation = str(dnssec_cfg.get("validation", "upstream_ad")).lower()
    return dnssec_mode, edns_payload, dnssec_validation


def _parse_search_domain_settings(
    *,
    resolver_cfg: dict,
) -> tuple[str, bool, object, str]:
    """Brief: Parse resolver search-domain qualification settings.

    Inputs:
      - resolver_cfg: Parsed resolver config mapping.

    Outputs:
      - tuple[str, bool, object, str]:
        (search_domain, qualify_single_label, qualify_non_proper_tld,
         non_proper_tld_mode).
    """

    search_cfg = resolver_cfg.get("search") or {}
    if not isinstance(search_cfg, dict):
        search_cfg = {}
    search_domain = str(search_cfg.get("domain", "") or "").strip().rstrip(".")
    qualify_single_label = bool(search_cfg.get("qualify_single_label", True))
    raw_npt = search_cfg.get("qualify_non_proper_tld", False)
    if isinstance(raw_npt, list):
        qualify_non_proper_tld: object = [
            str(e).strip().rstrip(".") for e in raw_npt if str(e).strip()
        ]
    elif isinstance(raw_npt, str):
        s = raw_npt.strip().lower()
        qualify_non_proper_tld = True if s in ("true", "yes", "1") else False
    else:
        qualify_non_proper_tld = bool(raw_npt)
    raw_tld_mode = search_cfg.get("non_proper_tld_mode", "suffix")
    non_proper_tld_mode = str(raw_tld_mode or "suffix").strip().lower()
    if non_proper_tld_mode not in {"suffix", "exact"}:
        non_proper_tld_mode = "suffix"
    return (
        search_domain,
        qualify_single_label,
        qualify_non_proper_tld,
        non_proper_tld_mode,
    )


def _resolve_web_config(
    *,
    server_cfg: dict,
) -> tuple[dict, bool]:
    """Brief: Resolve admin webserver config and enabled flag.

    Inputs:
      - server_cfg: Parsed server config mapping.

    Outputs:
      - tuple[dict, bool]: (web_cfg, web_enabled).
    """

    # Webserver config lives at server.http.
    server_http = None
    if isinstance(server_cfg, dict):
        server_http = server_cfg.get("http")

    if server_http is not None:
        web_cfg = server_http
    else:
        web_cfg = {}
    if not isinstance(web_cfg, dict):
        web_cfg = {}
    # If a http block exists, default enabled to True unless explicitly disabled
    # with enabled: false. This mirrors the listener expectations and
    # start_webserver() behaviour.
    has_web_cfg = bool(web_cfg)
    raw_web_enabled = web_cfg.get("enabled") if isinstance(web_cfg, dict) else None
    web_enabled = bool(raw_web_enabled) if raw_web_enabled is not None else has_web_cfg
    return web_cfg, web_enabled
