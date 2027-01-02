from __future__ import annotations

import contextlib
import math
import os
import sqlite3
import time
from typing import Any

from foghorn.config.plugin_profiles import resolve_plugin_profile

from .stats_helpers import (
    _find_rate_limit_db_paths_from_config,
    _is_rate_limit_plugin_entry,
)
from .stats_helpers import logger as _stats_logger

# Reuse the existing webserver logger name for consistency
logger = _stats_logger
_GLOBAL_RPS_DB_KEY = "global"
_GLOBAL_RPS_LEGACY_DB_KEY = "__global__"
_GLOBAL_RPS_API_KEY = "global"
_INVARIANT_WARN_TTL_SECONDS = 60.0
# Keys are stable path|field fingerprints; the per-key timestamp bounds cache
# growth and suppresses repeat warnings for the same invariant within the TTL.
_invariant_warn_cache: dict[str, float] = {}


def _should_emit_invariant_warning(cache_key: str, now_ts: float) -> bool:
    """Brief: Return True when an invariant warning should be emitted now.

    Inputs:
      - cache_key: Stable warning fingerprint key.
      - now_ts: Current epoch seconds.

    Outputs:
      - bool: True when warning should be logged, False when suppressed by TTL.
    """

    try:
        last_ts = float(_invariant_warn_cache.get(cache_key, 0.0) or 0.0)
    except (TypeError, ValueError):
        last_ts = 0.0
    if float(now_ts) - float(last_ts) < float(_INVARIANT_WARN_TTL_SECONDS):
        return False
    _invariant_warn_cache[cache_key] = float(now_ts)
    return True


def _resolve_rate_limit_effective_config(entry: dict[str, Any]) -> dict[str, Any]:
    """Brief: Return profile-resolved RateLimit config for a plugin entry.

    Inputs:
      - entry: Plugin entry mapping from the loaded configuration.

    Outputs:
      - dict: Effective config after merging profile values with explicit keys.

    Notes:
      - Explicit config values always override profile values.
      - Unknown profiles are handled by resolve_plugin_profile fallback logic.
    """

    cfg_obj = entry.get("config") or {}
    explicit_cfg: dict[str, Any] = cfg_obj if isinstance(cfg_obj, dict) else {}
    profile_name = str(explicit_cfg.get("profile", "") or "").strip()
    if not profile_name:
        return dict(explicit_cfg)

    try:
        return resolve_plugin_profile(
            plugin_type="rate_limit",
            profile_name=profile_name,
            explicit_cfg=dict(explicit_cfg),
            profiles_files=[],
            abort_on_failure=bool(explicit_cfg.get("abort_on_failure", False)),
        )
    except Exception:
        logger.warning(
            "webserver: failed to resolve rate_limit profile=%r for stats helper",
            profile_name,
            exc_info=True,
        )
        return dict(explicit_cfg)


def _coerce_nonnegative_int(value: Any, default: int = 0) -> int:
    """Brief: Coerce a value into a non-negative integer.

    Inputs:
      - value: Any value expected to represent an integer.
      - default: Fallback value used when coercion fails.

    Outputs:
      - int: Non-negative integer value.
    """

    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return int(default)
    return max(0, int(parsed))


def _coerce_nonnegative_float(value: Any, default: float = 0.0) -> float:
    """Brief: Coerce a value into a non-negative float.

    Inputs:
      - value: Any value expected to represent a float.
      - default: Fallback value used when coercion fails.

    Outputs:
      - float: Non-negative float value.
    """

    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return float(default)
    return max(0.0, float(parsed))


def _find_rate_limit_db_lookback_seconds_from_config(
    config: dict[str, Any] | None,
) -> dict[str, int]:
    """Brief: Map each RateLimit db_path to its configured lookback seconds.

    Inputs:
      - config: Full configuration mapping loaded from YAML (or None).

    Outputs:
      - Dict[str, int]: Mapping of db_path -> lookback seconds, where lookback
        uses stats_window_seconds when set, otherwise stats_log_interval_seconds.
        Profile-derived values are applied before extraction.
    """

    out: dict[str, int] = {}
    if not isinstance(config, dict):
        return out

    plugins_cfg = config.get("plugins") or []
    if not isinstance(plugins_cfg, list):
        return out

    for entry in plugins_cfg:
        if not isinstance(entry, dict):
            continue
        if not _is_rate_limit_plugin_entry(entry):
            continue
        cfg = _resolve_rate_limit_effective_config(entry)
        db_path = cfg.get("db_path")
        if db_path is None:
            db_path = entry.get("db_path")
        if not db_path:
            continue
        stats_window_seconds = _coerce_nonnegative_int(
            cfg.get("stats_window_seconds"),
            default=0,
        )
        stats_log_interval_seconds = _coerce_nonnegative_int(
            cfg.get("stats_log_interval_seconds"),
            default=0,
        )
        lookback_seconds = (
            stats_window_seconds if stats_window_seconds > 0 else stats_log_interval_seconds
        )
        out[str(db_path)] = int(lookback_seconds)
    return out


def _find_rate_limit_db_limit_settings_from_config(
    config: dict[str, Any] | None,
) -> dict[str, dict[str, float | int]]:
    """Brief: Map each RateLimit db_path to configured limit-related settings.

    Inputs:
      - config: Full configuration mapping loaded from YAML (or None).

    Outputs:
      - Dict[str, Dict[str, float | int]] keyed by db_path with fields:
          * window_seconds
          * warmup_windows
          * warmup_max_rps
          * burst_factor
          * burst_windows
          * min_enforce_rps
          * min_burst_threshold
          * max_enforce_rps
          * global_max_rps
          * limit_recalc_windows
        Profile-derived values are applied before extraction.
    """

    out: dict[str, dict[str, float | int]] = {}
    if not isinstance(config, dict):
        return out

    plugins_cfg = config.get("plugins") or []
    if not isinstance(plugins_cfg, list):
        return out

    for entry in plugins_cfg:
        if not isinstance(entry, dict):
            continue
        if not _is_rate_limit_plugin_entry(entry):
            continue
        cfg = _resolve_rate_limit_effective_config(entry)
        db_path = cfg.get("db_path")
        if db_path is None:
            db_path = entry.get("db_path")
        if not db_path:
            continue
        min_enforce_rps = _coerce_nonnegative_float(
            cfg.get("min_enforce_rps"),
            default=50.0,
        )
        out[str(db_path)] = {
            "window_seconds": max(
                1,
                _coerce_nonnegative_int(
                    cfg.get("window_seconds"),
                    default=10,
                ),
            ),
            "warmup_windows": _coerce_nonnegative_int(
                cfg.get("warmup_windows"),
                default=6,
            ),
            "warmup_max_rps": _coerce_nonnegative_float(
                cfg.get("warmup_max_rps"),
                default=0.0,
            ),
            "burst_factor": max(
                1.0,
                _coerce_nonnegative_float(cfg.get("burst_factor"), default=3.0),
            ),
            "burst_windows": _coerce_nonnegative_int(
                cfg.get("burst_windows"),
                default=6,
            ),
            "min_enforce_rps": float(min_enforce_rps),
            "min_burst_threshold": _coerce_nonnegative_float(
                cfg.get("min_burst_threshold"),
                default=float(min_enforce_rps),
            ),
            "max_enforce_rps": _coerce_nonnegative_float(
                cfg.get("max_enforce_rps"),
                default=5000.0,
            ),
            "global_max_rps": _coerce_nonnegative_float(
                cfg.get("global_max_rps"),
                default=0.0,
            ),
            "limit_recalc_windows": _coerce_nonnegative_int(
                cfg.get("limit_recalc_windows"),
                default=10,
            ),
        }
    return out


def _compute_current_limit_rps(
    *,
    avg_rps: float,
    samples: int,
    current_rps: float,
    limit_settings: dict[str, float | int] | None,
    profile_key: str | None = None,
    burst_count: int | None = None,
    recalculated_thresholds: tuple[float, float] | None = None,
) -> tuple[float | None, str, float | None, bool]:
    """Brief: Compute the current enforcement limit for a single rate bucket.

    Inputs:
      - avg_rps: Learned average RPS for the bucket.
      - samples: Number of completed windows observed for the bucket.
      - current_rps: Current in-progress window RPS for this bucket.
      - limit_settings: Parsed config settings for this db_path.
      - profile_key: Optional profile key name used to detect special buckets.
      - burst_count: Optional burst-window counter for this profile key.
      - recalculated_thresholds: Optional tuple of
        (burst_allowed_rps, baseline_allowed_rps) from plugin runtime cadence.

    Outputs:
      - Tuple[float|None, str, float|None, bool]:
          * current_limit_rps: Active numeric limit when enforceable, else None.
          * current_limit_source: Origin label describing how limit was derived.
          * burst_threshold_rps: Burst threshold after applying min_burst_threshold
            floor and max_enforce_rps cap.
          * enforcement_active: True when current_rps exceeds the active limit
            (or the hard max_enforce_rps cap in below-min-enforce mode).

    Notes:
      - During warmup, warmup_max_rps is used when configured (>0).
      - Without warmup_max_rps during warmup, the bucket is still learning.
      - After warmup, this mirrors the plugin pre_resolve() threshold selection.
    """

    settings = limit_settings or {}
    warmup_windows = _coerce_nonnegative_int(settings.get("warmup_windows"), default=6)
    warmup_max_rps = _coerce_nonnegative_float(
        settings.get("warmup_max_rps"),
        default=0.0,
    )
    burst_factor = max(
        1.0,
        _coerce_nonnegative_float(settings.get("burst_factor"), default=3.0),
    )
    burst_windows = _coerce_nonnegative_int(settings.get("burst_windows"), default=6)
    min_enforce_rps = _coerce_nonnegative_float(
        settings.get("min_enforce_rps"),
        default=50.0,
    )
    min_burst_threshold = _coerce_nonnegative_float(
        settings.get("min_burst_threshold"),
        default=float(min_enforce_rps),
    )
    max_enforce_rps = _coerce_nonnegative_float(
        settings.get("max_enforce_rps"),
        default=5000.0,
    )
    global_max_rps = _coerce_nonnegative_float(
        settings.get("global_max_rps"),
        default=0.0,
    )
    key_text = str(profile_key or "")
    if key_text in {
        _GLOBAL_RPS_DB_KEY,
        _GLOBAL_RPS_API_KEY,
        _GLOBAL_RPS_LEGACY_DB_KEY,
    }:
        if global_max_rps <= 0.0:
            return None, "global_disabled", None, False
        limit = float(global_max_rps)
        return limit, "global_max_rps", None, float(current_rps) > float(limit)

    burst_threshold_rps = max(
        float(avg_rps) * float(burst_factor),
        float(min_burst_threshold),
    )
    if max_enforce_rps > 0.0:
        burst_threshold_rps = min(float(burst_threshold_rps), float(max_enforce_rps))

    if int(samples) < int(warmup_windows):
        if warmup_max_rps <= 0.0:
            return None, "warmup_learning", burst_threshold_rps, False
        limit = float(warmup_max_rps)
        if max_enforce_rps > 0.0:
            limit = min(float(limit), float(max_enforce_rps))
        return (
            float(limit),
            "warmup_max_rps",
            burst_threshold_rps,
            float(current_rps) > float(limit),
        )

    if float(avg_rps) < float(min_enforce_rps):
        # Below the minimum enforcement threshold: the plugin allows all
        # traffic through unless it exceeds the absolute hard cap
        # (max_enforce_rps).  Display this as "not actively enforcing" so
        # the UI does not misleadingly show max_enforce_rps as a live limit.
        if max_enforce_rps <= 0.0:
            return None, "below_min_enforce_rps", burst_threshold_rps, False
        return (
            None,
            "below_min_enforce_rps",
            burst_threshold_rps,
            float(current_rps) > float(max_enforce_rps),
        )

    if isinstance(recalculated_thresholds, tuple) and len(recalculated_thresholds) == 2:
        try:
            burst_allowed_rps = float(recalculated_thresholds[0])
            baseline_allowed_rps = float(recalculated_thresholds[1])
        except (TypeError, ValueError):
            burst_allowed_rps = float(burst_threshold_rps)
            baseline_allowed_rps = float(avg_rps)
    else:
        burst_allowed_rps = float(burst_threshold_rps)
        baseline_allowed_rps = float(avg_rps)
    if max_enforce_rps > 0.0:
        burst_allowed_rps = min(float(burst_allowed_rps), float(max_enforce_rps))
        baseline_allowed_rps = min(
            float(baseline_allowed_rps),
            float(max_enforce_rps),
        )

    if int(burst_windows) > 0 and burst_count is not None:
        if int(burst_count) >= int(burst_windows):
            allowed_rps = float(baseline_allowed_rps)
            source = "baseline_after_burst_windows"
        else:
            allowed_rps = float(burst_allowed_rps)
            source = "burst_threshold"
    else:
        allowed_rps = float(burst_allowed_rps)
        source = "burst_threshold"
    return (
        float(allowed_rps),
        source,
        burst_threshold_rps,
        float(current_rps) > float(allowed_rps),
    )


def _find_rate_limit_current_rps_readers(
    plugins: list[object] | None,
) -> dict[str, Any]:
    """Brief: Build db_path -> current-window RPS reader mappings.

    Inputs:
      - plugins: Optional loaded plugin instances from runtime state.

    Outputs:
      - Dict[str, Any]: Mapping of db_path variants to callables compatible with
        _get_current_window_rps(profile_key).

    Notes:
      - Includes both raw and absolute db_path keys for robust matching.
      - Non-RateLimit plugins (or plugins without the helper) are ignored.
    """

    readers: dict[str, Any] = {}
    if not isinstance(plugins, list):
        return readers

    for plugin in plugins:
        if plugin is None:
            continue
        reader = getattr(plugin, "_get_current_window_rps", None)
        if not callable(reader):
            continue
        db_path = str(getattr(plugin, "db_path", "") or "").strip()
        if not db_path:
            continue
        readers[db_path] = reader
        try:
            readers[os.path.abspath(db_path)] = reader
        except Exception as exc:  # noqa: BLE001
            # abspath can fail in exotic runtimes; keep the raw db key.
            logger.debug("webserver: rate-limit db abspath failed for %s: %s", db_path, exc)
            continue
    return readers


def _find_rate_limit_recalculated_allowed_rps_readers(
    plugins: list[object] | None,
) -> dict[str, Any]:
    """Brief: Build db_path -> recalculated-threshold reader mappings.

    Inputs:
      - plugins: Optional loaded plugin instances from runtime state.

    Outputs:
      - Dict[str, Any]: Mapping of db_path variants to callables compatible with
        _get_recalculated_allowed_rps(profile_key, avg_rps, samples).
    """

    readers: dict[str, Any] = {}
    if not isinstance(plugins, list):
        return readers

    for plugin in plugins:
        if plugin is None:
            continue
        reader = getattr(plugin, "_get_recalculated_allowed_rps", None)
        if not callable(reader):
            continue
        db_path = str(getattr(plugin, "db_path", "") or "").strip()
        if not db_path:
            continue
        readers[db_path] = reader
        try:
            readers[os.path.abspath(db_path)] = reader
        except Exception as exc:  # noqa: BLE001
            # abspath can fail in exotic runtimes; keep the raw db key.
            logger.debug("webserver: rate-limit db abspath failed for %s: %s", db_path, exc)
            continue
    return readers


def _find_rate_limit_current_rps_snapshot_readers(
    plugins: list[object] | None,
) -> dict[str, Any]:
    """Brief: Build db_path -> current-window key snapshot reader mappings.

    Inputs:
      - plugins: Optional loaded plugin instances from runtime state.

    Outputs:
      - Dict[str, Any]: Mapping of db_path variants to callables compatible with
        _get_current_window_rps_snapshot().
    """

    readers: dict[str, Any] = {}
    if not isinstance(plugins, list):
        return readers

    for plugin in plugins:
        if plugin is None:
            continue
        reader = getattr(plugin, "_get_current_window_rps_snapshot", None)
        if not callable(reader):
            continue
        db_path = str(getattr(plugin, "db_path", "") or "").strip()
        if not db_path:
            continue
        readers[db_path] = reader
        try:
            readers[os.path.abspath(db_path)] = reader
        except Exception as exc:  # noqa: BLE001
            # abspath can fail in exotic runtimes; keep the raw db key.
            logger.debug("webserver: rate-limit db abspath failed for %s: %s", db_path, exc)
            continue
    return readers


def _find_rate_limit_burst_count_readers(
    plugins: list[object] | None,
) -> dict[str, Any]:
    """Brief: Build db_path -> burst-count reader mappings.

    Inputs:
      - plugins: Optional loaded plugin instances from runtime state.

    Outputs:
      - Dict[str, Any]: Mapping of db_path variants to callables compatible with
        _get_burst_count(profile_key).
    """

    readers: dict[str, Any] = {}
    if not isinstance(plugins, list):
        return readers

    for plugin in plugins:
        if plugin is None:
            continue
        reader = getattr(plugin, "_get_burst_count", None)
        if not callable(reader):
            continue
        db_path = str(getattr(plugin, "db_path", "") or "").strip()
        if not db_path:
            continue
        readers[db_path] = reader
        try:
            readers[os.path.abspath(db_path)] = reader
        except Exception as exc:  # noqa: BLE001
            # abspath can fail in exotic runtimes; keep the raw db key.
            logger.debug("webserver: rate-limit db abspath failed for %s: %s", db_path, exc)
            continue
    return readers


def _resolve_rate_limit_reader_for_db_path(
    readers: dict[str, Any],
    db_path: str,
) -> Any:
    """Brief: Resolve a db_path-keyed plugin reader with resilient path matching.

    Inputs:
      - readers: Mapping keyed by plugin db_path variants.
      - db_path: Configured db_path to resolve against readers.

    Outputs:
      - Reader callable when exactly one unambiguous match is found.
      - None when no match (or multiple ambiguous fallback matches) exists.

    Notes:
      - Performs exact matching first.
      - Falls back to suffix matching for relative plugin paths when process cwd
        differs from the cwd used to produce the configured db_path.
    """

    if not isinstance(readers, dict) or not readers:
        return None

    path_text = str(db_path or "").strip()
    if not path_text:
        return None

    reader = readers.get(path_text)
    if reader is not None:
        return reader

    try:
        path_abs = os.path.abspath(path_text)
    except Exception:  # noqa: BLE001
        path_abs = path_text

    reader = readers.get(path_abs)
    if reader is not None:
        return reader

    try:
        path_norm = os.path.normpath(path_text)
    except (ValueError, OSError):
        path_norm = path_text
    path_suffix = str(path_norm).replace("\\", "/").lstrip("/")

    if not path_suffix:
        return None

    fallback_matches: dict[int, Any] = {}
    for candidate_key, candidate_reader in readers.items():
        candidate_text = str(candidate_key or "").strip()
        if not candidate_text:
            continue
        try:
            candidate_norm = os.path.normpath(candidate_text)
        except (ValueError, OSError):
            candidate_norm = candidate_text
        candidate_suffix = str(candidate_norm).replace("\\", "/")
        while candidate_suffix.startswith("./"):
            candidate_suffix = candidate_suffix[2:]
        while candidate_suffix.startswith("../"):
            candidate_suffix = candidate_suffix[3:]
        candidate_suffix = candidate_suffix.lstrip("/")
        if not candidate_suffix:
            continue
        if path_suffix == candidate_suffix or path_suffix.endswith(f"/{candidate_suffix}"):
            fallback_matches[id(candidate_reader)] = candidate_reader

    if len(fallback_matches) == 1:
        return next(iter(fallback_matches.values()))
    return None


def _compute_per_key_rolling_averages(
    conn: Any,
    key: str,
    now_ts: float,
    window_seconds: int = 10,
) -> tuple[float, float, float]:
    """Brief: Compute 1m, 5m, 10m rolling-average RPS for a single profile key.

    Inputs:
      - conn: sqlite3 connection to rate-limit DB.
      - key: Profile key string.
      - now_ts: Current epoch seconds.
      - window_seconds: Rate-limit window size used to infer expected window
        counts for zero-filled averages.

    Outputs:
      - tuple[float, float, float]: (avg_rps_1m, avg_rps_5m, avg_rps_10m).
        Returns 0.0 for any window with no data.

    Notes:
      - Averages are zero-filled across expected completed windows in each
        lookback interval so silent periods decay naturally.
    """

    try:
        window_s = int(window_seconds)
        if window_s <= 0:
            window_s = 10
        cur = conn.cursor()
        now_i = int(now_ts)
        cutoff_1m = int(now_i - 60)
        cutoff_5m = int(now_i - 300)
        cutoff_10m = int(now_i - 600)
        expected_1m = max(1, math.ceil(60.0 / float(window_s)))
        expected_5m = max(1, math.ceil(300.0 / float(window_s)))
        expected_10m = max(1, math.ceil(600.0 / float(window_s)))

        # Single query to fetch all samples for all three windows in one pass.
        cur.execute(
            "SELECT last_update, rps FROM rate_profile_windows WHERE key = ? AND last_update >= ?",
            (str(key), int(cutoff_10m)),
        )
        rows = cur.fetchall()

        sum_1m = 0.0
        sum_5m = 0.0
        sum_10m = 0.0
        for ts, rps in rows:
            try:
                ts_i = int(ts)
                rps_f = float(rps)
            except (TypeError, ValueError):
                continue
            if ts_i >= cutoff_10m:
                sum_10m += rps_f
            if ts_i >= cutoff_5m:
                sum_5m += rps_f
            if ts_i >= cutoff_1m:
                sum_1m += rps_f

        avg_1m = float(sum_1m) / float(expected_1m)
        avg_5m = float(sum_5m) / float(expected_5m)
        avg_10m = float(sum_10m) / float(expected_10m)

        return float(avg_1m), float(avg_5m), float(avg_10m)
    except Exception:  # noqa: BLE001
        return 0.0, 0.0, 0.0


def _collect_rate_limit_stats(
    config: dict[str, Any] | None,
    plugins: list[object] | None = None,
) -> dict[str, Any]:
    """Brief: Collect per-key RateLimit statistics from sqlite3 profiles.

    Inputs:
      - config: Full configuration mapping loaded from YAML (or None).
      - plugins: Optional loaded plugin instances used to enrich profiles with
        live current-window RPS values.

    Outputs:
      - Dict with keys:
          * databases: list of per-db summaries including db_path, total_profiles,
            max_avg_rps, max_max_rps, and a limited list of individual profiles.
    """

    import foghorn.servers.webserver as web_core

    now = time.time()
    with web_core._RATE_LIMIT_CACHE_LOCK:  # type: ignore[attr-defined]
        if (
            web_core._last_rate_limit_snapshot is not None  # type: ignore[attr-defined]
            and now - web_core._last_rate_limit_snapshot_ts  # type: ignore[attr-defined]
            < web_core._RATE_LIMIT_CACHE_TTL_SECONDS  # type: ignore[attr-defined]
        ):
            return dict(web_core._last_rate_limit_snapshot)  # type: ignore[attr-defined]

    db_paths = _find_rate_limit_db_paths_from_config(config)
    db_lookbacks = _find_rate_limit_db_lookback_seconds_from_config(config)
    db_limit_settings = _find_rate_limit_db_limit_settings_from_config(config)
    db_current_rps_readers = _find_rate_limit_current_rps_readers(plugins)
    db_current_rps_snapshot_readers = _find_rate_limit_current_rps_snapshot_readers(plugins)
    db_burst_count_readers = _find_rate_limit_burst_count_readers(plugins)
    db_recalculated_allowed_rps_readers = _find_rate_limit_recalculated_allowed_rps_readers(plugins)
    db_paths = sorted(
        {
            *(str(path) for path in db_paths if path),
            *(str(path) for path in db_lookbacks if path),
            *(str(path) for path in db_limit_settings if path),
        }
    )
    summaries: list[dict[str, Any]] = []

    # Heuristic fallback: if no explicit db_path is configured but the default
    # RateLimit db exists, include it.
    default_db = "./config/var/dbs/rate_limit.db"
    if not db_paths and os.path.exists(default_db):  # pragma: no cover
        db_paths.append(default_db)

    for path in db_paths:
        try:
            from foghorn.utils.safe_paths import enforce_data_root_path, get_data_root
        except ImportError:  # pragma: no cover - safe_paths ships with foghorn
            pass
        else:
            if get_data_root() is not None:
                try:
                    path = enforce_data_root_path(path, kind="rate limit dashboard db_path")
                except ValueError as exc:
                    logger.warning(
                        "RateLimit dashboard: skipping db_path %s outside " "data_root: %s",
                        path,
                        exc,
                    )
                    continue
        lookback_seconds = _coerce_nonnegative_int(db_lookbacks.get(path), default=0)
        limit_settings = db_limit_settings.get(path, {})
        window_seconds = _coerce_nonnegative_int(
            limit_settings.get("window_seconds"),
            default=10,
        )
        if window_seconds <= 0:
            window_seconds = 10
        current_rps_reader = _resolve_rate_limit_reader_for_db_path(
            db_current_rps_readers,
            path,
        )
        current_rps_snapshot_reader = _resolve_rate_limit_reader_for_db_path(
            db_current_rps_snapshot_readers,
            path,
        )
        burst_count_reader = _resolve_rate_limit_reader_for_db_path(
            db_burst_count_readers,
            path,
        )
        recalculated_allowed_rps_reader = _resolve_rate_limit_reader_for_db_path(
            db_recalculated_allowed_rps_readers,
            path,
        )
        current_window_rps_by_key: dict[str, float] = {}
        if callable(current_rps_snapshot_reader):
            try:
                current_window_payload = current_rps_snapshot_reader()
            except Exception:  # noqa: BLE001
                current_window_payload = {}
            if isinstance(current_window_payload, dict):
                for raw_key, raw_rps in current_window_payload.items():
                    key_text = str(raw_key)
                    if not key_text:
                        continue
                    key_norm = (
                        _GLOBAL_RPS_DB_KEY
                        if key_text
                        in {
                            _GLOBAL_RPS_DB_KEY,
                            _GLOBAL_RPS_API_KEY,
                            _GLOBAL_RPS_LEGACY_DB_KEY,
                        }
                        else key_text
                    )
                    current_window_rps_by_key[key_norm] = _coerce_nonnegative_float(
                        raw_rps,
                        default=0.0,
                    )
        window_by_key: dict[str, tuple[float, float]] = {}
        try:
            if not os.path.exists(path):
                continue
            with contextlib.closing(sqlite3.connect(path)) as conn:
                cur = conn.cursor()
                cur.execute(
                    "SELECT key, avg_rps, max_rps, samples, last_update "
                    "FROM rate_profiles ORDER BY avg_rps DESC LIMIT 200"
                )
                rows = cur.fetchall()
                has_global_row = any(
                    str(row[0])
                    in {
                        _GLOBAL_RPS_DB_KEY,
                        _GLOBAL_RPS_API_KEY,
                        _GLOBAL_RPS_LEGACY_DB_KEY,
                    }
                    for row in rows
                )
                if not has_global_row:
                    cur.execute(
                        "SELECT key, avg_rps, max_rps, samples, last_update "
                        "FROM rate_profiles WHERE key IN (?, ?, ?) "
                        "ORDER BY last_update DESC LIMIT 1",
                        (
                            _GLOBAL_RPS_DB_KEY,
                            _GLOBAL_RPS_API_KEY,
                            _GLOBAL_RPS_LEGACY_DB_KEY,
                        ),
                    )
                    global_row = cur.fetchone()
                    if global_row is not None:
                        rows.append(global_row)
                if lookback_seconds > 0:
                    cutoff = int(now) - int(lookback_seconds)
                    try:
                        cur.execute(
                            "SELECT key, AVG(rps), MAX(rps) "
                            "FROM rate_profile_windows "
                            "WHERE last_update >= ? "
                            "GROUP BY key",
                            (int(cutoff),),
                        )
                        for window_key, avg_rps, max_rps in cur.fetchall():
                            key_text = str(window_key)
                            try:
                                avg_val = float(avg_rps or 0.0)
                            except (TypeError, ValueError):
                                avg_val = 0.0
                            try:
                                max_val = float(max_rps or 0.0)
                            except (TypeError, ValueError):
                                max_val = 0.0
                            window_by_key[key_text] = (avg_val, max_val)
                    except Exception:  # noqa: BLE001
                        window_by_key = {}
        except Exception:  # pragma: no cover - defensive / I/O specific
            logger.debug(
                "webserver: failed to collect rate_limit stats from %s",
                path,
                exc_info=True,
            )
            continue

        if not rows and not current_window_rps_by_key:
            summaries.append(
                {
                    "db_path": path,
                    "total_profiles": 0,
                    "max_avg_rps": 0.0,
                    "max_max_rps": 0.0,
                    "lookback_seconds": int(lookback_seconds),
                    "profiles": [],
                }
            )
            continue

        # Normalize global profile aliases to one deterministic row so API
        # output cannot depend on sqlite ordering by avg_rps.
        canonical_global_row: tuple[Any, Any, Any, Any, Any] | None = None
        normalized_rows: list[tuple[Any, Any, Any, Any, Any]] = []
        for row in rows:
            key_text = str(row[0])
            if key_text in {
                _GLOBAL_RPS_DB_KEY,
                _GLOBAL_RPS_API_KEY,
                _GLOBAL_RPS_LEGACY_DB_KEY,
            }:
                if canonical_global_row is None:
                    canonical_global_row = row
                    continue
                current_key_text = str(canonical_global_row[0])
                try:
                    existing_last_update = int(canonical_global_row[4] or 0)
                except (TypeError, ValueError):
                    existing_last_update = 0
                try:
                    new_last_update = int(row[4] or 0)
                except (TypeError, ValueError):
                    new_last_update = 0
                if new_last_update > existing_last_update:
                    canonical_global_row = row
                    continue
                if new_last_update < existing_last_update:
                    continue
                # Tie-break identical timestamps by preferring canonical key text.
                if current_key_text != _GLOBAL_RPS_DB_KEY and key_text == _GLOBAL_RPS_DB_KEY:
                    canonical_global_row = row
                continue
            normalized_rows.append(row)
        if canonical_global_row is not None:
            normalized_rows.append(canonical_global_row)

        profiles: list[dict[str, Any]] = []
        profile_keys_seen: set[str] = set()
        max_avg = 0.0
        max_max = 0.0
        max_window_avg = 0.0
        max_window_max = 0.0
        max_current_limit = 0.0
        max_current_rps = 0.0
        max_burst_threshold = 0.0
        for key, avg_rps, max_rps, samples, last_update in normalized_rows:
            key_text = str(key)
            display_key = (
                _GLOBAL_RPS_API_KEY
                if key_text
                in {
                    _GLOBAL_RPS_DB_KEY,
                    _GLOBAL_RPS_API_KEY,
                    _GLOBAL_RPS_LEGACY_DB_KEY,
                }
                else key_text
            )
            profile_keys_seen.add(str(display_key))
            try:
                avg_val = float(avg_rps)
            except (TypeError, ValueError):
                avg_val = 0.0
            try:
                max_val = float(max_rps)
            except (TypeError, ValueError):
                max_val = 0.0
            try:
                samples_val = int(samples)
            except (TypeError, ValueError):
                samples_val = 0
            try:
                last_val = int(last_update)
            except (TypeError, ValueError):
                last_val = 0

            max_avg = max(max_avg, avg_val)
            max_max = max(max_max, max_val)
            window_vals = window_by_key.get(key_text)
            if window_vals is None:
                if lookback_seconds > 0:
                    window_avg_val = 0.0
                    window_max_val = 0.0
                else:
                    window_avg_val = avg_val
                    window_max_val = max_val
            else:
                window_avg_val = float(window_vals[0] or 0.0)
                window_max_val = float(window_vals[1] or 0.0)
            current_rps_lookup_key = (
                _GLOBAL_RPS_DB_KEY
                if key_text
                in {
                    _GLOBAL_RPS_DB_KEY,
                    _GLOBAL_RPS_API_KEY,
                    _GLOBAL_RPS_LEGACY_DB_KEY,
                }
                else key_text
            )
            if callable(current_rps_reader):
                try:
                    current_rps = _coerce_nonnegative_float(
                        current_rps_reader(current_rps_lookup_key),
                        default=0.0,
                    )
                except Exception:  # noqa: BLE001
                    current_rps = 0.0
            else:
                current_rps = 0.0
            if callable(burst_count_reader):
                try:
                    burst_count = _coerce_nonnegative_int(
                        burst_count_reader(current_rps_lookup_key),
                        default=0,
                    )
                except Exception:  # noqa: BLE001
                    burst_count = None
            else:
                burst_count = None
            if callable(recalculated_allowed_rps_reader):
                try:
                    recalculated_thresholds = recalculated_allowed_rps_reader(
                        str(current_rps_lookup_key),
                        float(avg_val),
                        int(samples_val),
                    )
                    if not (
                        isinstance(recalculated_thresholds, tuple)
                        and len(recalculated_thresholds) == 2
                    ):
                        recalculated_thresholds = None
                except Exception:  # noqa: BLE001
                    recalculated_thresholds = None
            else:
                recalculated_thresholds = None
            (
                current_limit_rps,
                current_limit_source,
                burst_threshold_rps,
                enforcement_active,
            ) = _compute_current_limit_rps(
                avg_rps=avg_val,
                samples=samples_val,
                current_rps=float(current_rps),
                limit_settings=limit_settings,
                profile_key=key_text,
                burst_count=burst_count,
                recalculated_thresholds=recalculated_thresholds,
            )
            max_window_avg = max(max_window_avg, float(window_avg_val))
            max_window_max = max(max_window_max, float(window_max_val))
            if current_limit_rps is not None:
                max_current_limit = max(max_current_limit, float(current_limit_rps))
            max_current_rps = max(max_current_rps, float(current_rps))
            if burst_threshold_rps is not None:
                max_burst_threshold = max(
                    max_burst_threshold,
                    float(burst_threshold_rps),
                )
            # Compute per-key rolling averages for 1m/5m/10m windows.
            avg_rps_1m, avg_rps_5m, avg_rps_10m = _compute_per_key_rolling_averages(
                conn,
                str(key_text),
                float(now),
                window_seconds=window_seconds,
            )
            profiles.append(
                {
                    "key": str(display_key),
                    "rps_limit": (
                        float(current_limit_rps) if current_limit_rps is not None else None
                    ),
                    "avg_rps": avg_val,
                    "avg_rps_overall": avg_val,
                    "max_rps": max_val,
                    "max_rps_overall": max_val,
                    "window_avg_rps": float(window_avg_val),
                    "avg_rps_interval": float(window_avg_val),
                    "window_max_rps": float(window_max_val),
                    "max_rps_interval": float(window_max_val),
                    "current_limit_rps": (
                        float(current_limit_rps) if current_limit_rps is not None else None
                    ),
                    "burst_threshold_rps": (
                        float(burst_threshold_rps) if burst_threshold_rps is not None else None
                    ),
                    "enforcement_active": bool(enforcement_active),
                    "current_rps": float(current_rps),
                    "current_limit_source": str(current_limit_source),
                    "avg_rps_1m": float(avg_rps_1m),
                    "avg_rps_5m": float(avg_rps_5m),
                    "avg_rps_10m": float(avg_rps_10m),
                    "samples": samples_val,
                    "last_update": last_val,
                }
            )
        # Include active keys from the current in-progress window even when
        # they do not yet have a persisted rate_profiles row.
        for key_text, current_rps in current_window_rps_by_key.items():
            display_key = (
                _GLOBAL_RPS_API_KEY
                if key_text
                in {
                    _GLOBAL_RPS_DB_KEY,
                    _GLOBAL_RPS_API_KEY,
                    _GLOBAL_RPS_LEGACY_DB_KEY,
                }
                else key_text
            )
            if str(display_key) in profile_keys_seen:
                continue

            burst_count = None
            if callable(burst_count_reader):
                try:
                    burst_count = _coerce_nonnegative_int(
                        burst_count_reader(str(key_text)),
                        default=0,
                    )
                except Exception:  # noqa: BLE001
                    burst_count = None
            if callable(recalculated_allowed_rps_reader):
                try:
                    recalculated_thresholds = recalculated_allowed_rps_reader(
                        str(key_text),
                        0.0,
                        0,
                    )
                    if not (
                        isinstance(recalculated_thresholds, tuple)
                        and len(recalculated_thresholds) == 2
                    ):
                        recalculated_thresholds = None
                except Exception:  # noqa: BLE001
                    recalculated_thresholds = None
            else:
                recalculated_thresholds = None
            (
                current_limit_rps,
                current_limit_source,
                burst_threshold_rps,
                enforcement_active,
            ) = _compute_current_limit_rps(
                avg_rps=0.0,
                samples=0,
                current_rps=float(current_rps),
                limit_settings=limit_settings,
                profile_key=str(key_text),
                burst_count=burst_count,
                recalculated_thresholds=recalculated_thresholds,
            )

            if current_limit_rps is not None:
                max_current_limit = max(max_current_limit, float(current_limit_rps))
            max_current_rps = max(max_current_rps, float(current_rps))
            if burst_threshold_rps is not None:
                max_burst_threshold = max(
                    max_burst_threshold,
                    float(burst_threshold_rps),
                )

            # Compute rolling averages for snapshot-only keys.
            avg_rps_1m, avg_rps_5m, avg_rps_10m = _compute_per_key_rolling_averages(
                conn,
                str(key_text),
                float(now),
                window_seconds=window_seconds,
            )
            profiles.append(
                {
                    "key": str(display_key),
                    "rps_limit": (
                        float(current_limit_rps) if current_limit_rps is not None else None
                    ),
                    "avg_rps": 0.0,
                    "avg_rps_overall": 0.0,
                    "max_rps": 0.0,
                    "max_rps_overall": 0.0,
                    "window_avg_rps": 0.0,
                    "avg_rps_interval": 0.0,
                    "window_max_rps": 0.0,
                    "max_rps_interval": 0.0,
                    "current_limit_rps": (
                        float(current_limit_rps) if current_limit_rps is not None else None
                    ),
                    "burst_threshold_rps": (
                        float(burst_threshold_rps) if burst_threshold_rps is not None else None
                    ),
                    "enforcement_active": bool(enforcement_active),
                    "current_rps": float(current_rps),
                    "current_limit_source": str(current_limit_source),
                    "avg_rps_1m": float(avg_rps_1m),
                    "avg_rps_5m": float(avg_rps_5m),
                    "avg_rps_10m": float(avg_rps_10m),
                    "samples": 0,
                    "last_update": None,
                }
            )
        global_profile = None
        non_global_profiles: list[dict[str, Any]] = []
        for profile in profiles:
            key_name = str(profile.get("key", ""))
            if key_name == _GLOBAL_RPS_API_KEY and global_profile is None:
                global_profile = profile
            elif key_name != _GLOBAL_RPS_API_KEY:
                non_global_profiles.append(profile)

        if global_profile is not None and non_global_profiles:
            now_for_warn = float(time.time())
            max_non_global_samples = -1
            max_non_global_samples_key = ""
            for profile in non_global_profiles:
                profile_samples = int(profile.get("samples", 0) or 0)
                if profile_samples > max_non_global_samples:
                    max_non_global_samples = profile_samples
                    max_non_global_samples_key = str(profile.get("key", ""))
            global_samples = int(global_profile.get("samples", 0) or 0)
            if global_samples < max_non_global_samples:
                # A one-sample skew is expected occasionally because global/key
                # profile rows are updated in separate commits.
                if int(max_non_global_samples - global_samples) > 1:
                    warn_key = f"{path}|samples"
                    if _should_emit_invariant_warning(warn_key, now_for_warn):
                        logger.warning(
                            "rate_limit invariant violated db_path=%s field=samples global=%s global_key=%s max_key_value=%s max_key_name=%s global_last_update=%s key_last_update=%s; normalizing global samples",
                            path,
                            global_samples,
                            str(global_profile.get("key", "")),
                            max_non_global_samples,
                            max_non_global_samples_key,
                            str(global_profile.get("last_update", "")),
                            str(
                                next(
                                    (
                                        p.get("last_update", "")
                                        for p in non_global_profiles
                                        if str(p.get("key", "")) == max_non_global_samples_key
                                    ),
                                    "",
                                )
                            ),
                        )
                global_profile["samples"] = int(max_non_global_samples)

            invariant_metrics = (
                ("current_rps", "current_rps"),
                ("max_rps", "max_rps_overall"),
                ("window_max_rps", "max_rps_interval"),
            )
            for canonical_metric, alias_metric in invariant_metrics:
                fresh_non_global_profiles = non_global_profiles
                if int(lookback_seconds) > 0:
                    try:
                        global_last_update = int(global_profile.get("last_update", 0) or 0)
                    except (TypeError, ValueError):
                        global_last_update = 0
                    if global_last_update > 0:
                        cutoff_last_update = int(global_last_update) - int(lookback_seconds)
                        fresh_non_global_profiles = [
                            p
                            for p in non_global_profiles
                            if int(p.get("last_update", 0) or 0) >= int(cutoff_last_update)
                        ]
                if not fresh_non_global_profiles:
                    continue
                max_non_global_value = 0.0
                max_non_global_key = ""
                for profile in fresh_non_global_profiles:
                    candidate = _coerce_nonnegative_float(
                        profile.get(canonical_metric), default=0.0
                    )
                    if candidate > max_non_global_value:
                        max_non_global_value = float(candidate)
                        max_non_global_key = str(profile.get("key", ""))
                global_value = _coerce_nonnegative_float(
                    global_profile.get(canonical_metric),
                    default=0.0,
                )
                if global_value >= max_non_global_value:
                    continue
                warn_key = f"{path}|{canonical_metric}"
                if _should_emit_invariant_warning(warn_key, now_for_warn):
                    logger.warning(
                        "rate_limit invariant violated db_path=%s field=%s global=%.4f global_key=%s max_key_value=%.4f max_key_name=%s global_last_update=%s key_last_update=%s; normalizing global value",
                        path,
                        canonical_metric,
                        global_value,
                        str(global_profile.get("key", "")),
                        max_non_global_value,
                        max_non_global_key,
                        str(global_profile.get("last_update", "")),
                        str(
                            next(
                                (
                                    p.get("last_update", "")
                                    for p in fresh_non_global_profiles
                                    if str(p.get("key", "")) == max_non_global_key
                                ),
                                "",
                            )
                        ),
                    )
                global_profile[canonical_metric] = float(max_non_global_value)
                if alias_metric != canonical_metric:
                    global_profile[alias_metric] = float(max_non_global_value)
        elif global_profile is None and non_global_profiles:
            logger.warning(
                "rate_limit invariant violated db_path=%s field=global_profile missing while %d key profiles exist",
                path,
                len(non_global_profiles),
            )

        summaries.append(
            {
                "db_path": path,
                "total_profiles": len(profiles),
                "max_avg_rps": max_avg,
                "max_max_rps": max_max,
                "max_window_avg_rps": max_window_avg,
                "max_window_max_rps": max_window_max,
                "max_current_limit_rps": max_current_limit,
                "max_current_rps": max_current_rps,
                "max_burst_threshold_rps": max_burst_threshold,
                "lookback_seconds": int(lookback_seconds),
                "profiles": profiles,
            }
        )

    payload: dict[str, Any] = {"databases": summaries}
    import foghorn.servers.webserver as web_core

    with web_core._RATE_LIMIT_CACHE_LOCK:  # type: ignore[attr-defined]
        web_core._last_rate_limit_snapshot = dict(payload)  # type: ignore[attr-defined]
        web_core._last_rate_limit_snapshot_ts = time.time()  # type: ignore[attr-defined]
    return payload
