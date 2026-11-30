"""Rate limit plugin configuration checker.

Brief:
  This module provides configuration validation to warn operators when exposed
  listeners lack rate limiting protection. It detects deployments that bind
  to non-loopback addresses without a rate_limit plugin configured for
  pre_resolve hooks.

Inputs:
  - List of loaded plugins
  - Parsed configuration mapping

Outputs:
  - Logs warning with recommended configuration if both conditions are true.
  - Raises RateLimitRequiredError when server.require_rate_limit is enabled
    and both conditions are true.
"""

from __future__ import annotations

import logging
from typing import Any

from ..plugins.resolve.base import BasePlugin


class RateLimitRequiredError(RuntimeError):
    """Raised when exposed listeners lack rate limiting and enforcement is on."""


def _is_rate_limit_plugin(p: BasePlugin) -> bool:
    """Brief: Return True if plugin looks like a rate limiter with pre_resolve wired."""
    if not getattr(p, "enabled", True):
        return False
    # Must actually override pre_resolve (BasePlugin.pre_resolve is a no-op).
    if type(p).pre_resolve is BasePlugin.pre_resolve:
        return False
    name = str(getattr(p, "name", "") or "").lower()
    class_name = type(p).__name__.lower()
    aliases = {str(a).lower() for a in type(p).get_aliases()}
    rate_aliases = {"rate", "rate_limit", "ratelimit"}
    if name in rate_aliases or aliases & rate_aliases:
        return True
    return "rate" in class_name or "ratelimit" in class_name


def check_rate_limit_plugin_config(
    plugins: list[BasePlugin],
    cfg: dict[str, Any],
) -> None:
    """Brief: Warn (or raise) if exposed listeners lack rate limiting plugin.

    Inputs:
      - plugins: List of loaded plugin instances.
      - cfg: Parsed configuration mapping.

    Outputs:
      - None (logs warning if conditions are met).

    Raises:
      - RateLimitRequiredError: when server.require_rate_limit is true and
        exposed listeners lack a rate limiting plugin.

    Notes:
      - Checks if any listener (udp/tcp/dot/doh) is bound to a non-loopback address.
      - Checks if a rate_limit plugin is configured as pre_resolve.
      - Logs a warning with recommended configuration if both conditions are true.
    """
    logger = logging.getLogger("foghorn.config.plugins")

    # Check for rate limiting plugins
    has_rate_limit = any(_is_rate_limit_plugin(p) for p in plugins)

    if has_rate_limit:
        return

    # Check if any listener is exposed (not bound to 127.0.0.1 or ::1)
    server_cfg = cfg.get("server")
    if not isinstance(server_cfg, dict):
        return

    require_rate_limit = bool(server_cfg.get("require_rate_limit", False))

    listen_cfg = server_cfg.get("listen") or {}
    if not isinstance(listen_cfg, dict):
        return

    exposed = False
    dns_cfg = listen_cfg.get("dns") or {}
    if not isinstance(dns_cfg, dict):
        dns_cfg = {}
    default_host = dns_cfg.get("host") or "127.0.0.1"

    # Helper to check if a host is exposed
    def _is_exposed(host: str | None) -> bool:
        if not host:
            return False
        h = str(host).strip()
        return h not in {"127.0.0.1", "::1", "localhost"}

    # Check default host first
    if _is_exposed(default_host):
        exposed = True

    # Check per-listener overrides
    if not exposed:
        for listener_type in ["udp", "tcp", "dot", "doh"]:
            listener_cfg = listen_cfg.get(listener_type) or {}
            if isinstance(listener_cfg, dict):
                host = listener_cfg.get("host") or default_host
                if _is_exposed(host):
                    exposed = True
                    break

    if not exposed:
        return

    message = (
        "No rate limiting plugin (rate/rate_limit) configured with non-loopback listeners. "
        "For exposed deployments, consider adding a rate limit plugin for DoS protection. "
        "Recommended minimal configuration:\n"
        "  plugins:\n"
        "    - type: rate\n"
        "      id: rate_limit\n"
        "      hooks:\n"
        "        pre_resolve: 10\n"
        "This uses sensible defaults: 50 RPS minimum, 5000 RPS global max, "
        "learning-based enforcement with 3x burst factor, and PSL-aware base domain keys. "
        "Rate-limited queries return REFUSED by default (configurable to NXDOMAIN, SERVFAIL, etc)."
    )

    if require_rate_limit:
        raise RateLimitRequiredError(message)

    logger.warning(message)
