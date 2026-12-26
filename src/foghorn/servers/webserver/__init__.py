"""Public exports for the Foghorn admin HTTP server.

The admin server is split across focused submodules (core, config_helpers,
stats_helpers, runtime, ...). This package declares the names that callers
and tests reach through ``foghorn.servers.webserver`` so the surface is
explicit instead of being copied dynamically from :mod:`.core`.
"""

from __future__ import annotations

from ...plugins.resolve.base import AdminPageSpec

from .config_helpers import (
    _CONFIG_TEXT_CACHE_LOCK,
    _CONFIG_TEXT_CACHE_TTL_SECONDS,
    _get_redact_keys,
    _get_sanitized_config_yaml_cached,
    _get_web_cfg,
    _last_config_text,
    _last_config_text_key,
    _last_config_text_ts,
    _parse_utc_datetime,
    _redact_yaml_text_preserving_layout,
    _split_yaml_value_and_comment,
    _ts_to_utc_iso,
    sanitize_config,
)
from .core import (
    _RATE_LIMIT_CACHE_LOCK,
    _RATE_LIMIT_CACHE_TTL_SECONDS,
    _last_rate_limit_snapshot,
    _last_rate_limit_snapshot_ts,
    create_app,
)
from .http_helpers import _json_safe, resolve_www_root
from .logging_utils import (
    RingBuffer,
    _Suppress2xxAccessFilter,
    install_uvicorn_2xx_suppression,
)
from .meta_helpers import _get_package_build_info
from .rate_limit_helpers import _collect_rate_limit_stats
from .runtime import (
    RuntimeState,
    _expected_listeners_from_config,
    _thread_is_alive,
    evaluate_readiness,
)
from .server_management import start_webserver
from .stats_helpers import (
    _STATS_SNAPSHOT_CACHE_LOCK,
    _STATS_SNAPSHOT_CACHE_TTL_SECONDS,
    _build_stats_payload_from_snapshot,
    _build_traffic_payload_from_snapshot,
    _find_rate_limit_db_paths_from_config,
    _last_stats_snapshots,
    _read_proc_meminfo,
    _trim_top_fields,
    _utc_now_iso,
    get_system_info,
)
from .types_and_buffers import WebServerHandle

__all__ = [
    "AdminPageSpec",
    "RingBuffer",
    "RuntimeState",
    "WebServerHandle",
    "create_app",
    "evaluate_readiness",
    "get_system_info",
    "install_uvicorn_2xx_suppression",
    "resolve_www_root",
    "sanitize_config",
    "start_webserver",
    "_CONFIG_TEXT_CACHE_LOCK",
    "_CONFIG_TEXT_CACHE_TTL_SECONDS",
    "_RATE_LIMIT_CACHE_LOCK",
    "_RATE_LIMIT_CACHE_TTL_SECONDS",
    "_STATS_SNAPSHOT_CACHE_LOCK",
    "_STATS_SNAPSHOT_CACHE_TTL_SECONDS",
    "_Suppress2xxAccessFilter",
    "_build_stats_payload_from_snapshot",
    "_build_traffic_payload_from_snapshot",
    "_collect_rate_limit_stats",
    "_expected_listeners_from_config",
    "_find_rate_limit_db_paths_from_config",
    "_get_package_build_info",
    "_get_redact_keys",
    "_get_sanitized_config_yaml_cached",
    "_get_web_cfg",
    "_json_safe",
    "_last_config_text",
    "_last_config_text_key",
    "_last_config_text_ts",
    "_last_rate_limit_snapshot",
    "_last_rate_limit_snapshot_ts",
    "_last_stats_snapshots",
    "_parse_utc_datetime",
    "_read_proc_meminfo",
    "_redact_yaml_text_preserving_layout",
    "_split_yaml_value_and_comment",
    "_thread_is_alive",
    "_trim_top_fields",
    "_ts_to_utc_iso",
    "_utc_now_iso",
]
