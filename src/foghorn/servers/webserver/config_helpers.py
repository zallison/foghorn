"""Configuration and YAML redaction helpers for the admin webserver.

This module contains helpers for working with the Foghorn configuration
mapping, including extracting the webserver subsection, computing redact-keys,
performing layout-preserving YAML redaction, and basic time/serialization
utilities.

The functions here were originally implemented in
:mod:`foghorn.servers.webserver.core` and are re-exported from there so that
existing imports via :mod:`foghorn.servers.webserver` continue to work.
"""

from __future__ import annotations

import copy
import re
import threading
import time
from datetime import UTC, datetime, timezone
from typing import Any, Final

import yaml
from cachetools import TTLCache

from foghorn.utils.exception_logging import warn_suppressed_exception
from foghorn.utils.register_caches import (
    registered_cached,
    registered_lru_cache,
    set_cachetools_ttl,
)

# Short-lived cache for sanitized YAML configuration text returned by /config.
# The underlying on-disk config rarely changes, so a small TTL avoids repeated
# disk I/O and redaction work under frequent polling.
_CONFIG_TEXT_CACHE_TTL_SECONDS = 2.0
_CONFIG_TEXT_CACHE: TTLCache[tuple, str] = TTLCache(
    maxsize=8, ttl=int(_CONFIG_TEXT_CACHE_TTL_SECONDS)
)
_CONFIG_TEXT_CACHE_LOCK = threading.Lock()
# Legacy mirrors for tests that inspect foghorn.servers.webserver cache state.
_last_config_text_key: tuple[str, tuple[str, ...]] | None = None
_last_config_text: str | None = None
_last_config_text_ts: float = 0.0

# Precompiled regexes for lightweight YAML redaction that preserves layout/comments.
_YAML_KEY_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^(\s*)([^:\s][^:]*)\s*:(.*)$")
# List item that is itself a mapping entry, e.g. "  - suffix: example.com".
_YAML_LIST_KEY_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^(\s*)-\s*([^:\s][^:]*)\s*:(.*)$")
_YAML_LIST_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^(\s*)-\s*(.*)$")


# Regex matching secret-like key names (case-insensitive). Used to redact
# keys that are not explicitly listed in redact_keys, e.g. cert_pem, key_pem,
# private_key_pem, api_key, auth_token, cookie_secret. Both /config endpoints
# consult this predicate (the JSON path via sanitize_config, the YAML path via
# _redact_yaml_text_preserving_layout) so they never disagree on what is hidden.
_SENSITIVE_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|[-_])(?:pass(?:word|phrase)?|passwd|secret|token|api[-_]?key|authorization|cookie|session|credential|private[-_]?key|pem)(?:s)?(?:[-_]|$)|(?:^|[-_])key(?:[-_]|$)",
    re.IGNORECASE,
)
# Keys that look key-like but are not secrets; never redact these.
_SENSITIVE_KEY_ALLOWLIST: Final[set] = {
    "public_key",
    "public_key_pem",
    "key_sources",
    "key_file",
    "cert_file",
    "keyname",
    "key_tag",
    "key_type",
    "keyword",
    "sort_key",
    "key_id",
    "keys_dir",
    "ssh_keys",
    "tsig_keys",
    "tsig_key_name",
    "keyalgorithm",
    "dnskey",
    "ssl_keyfile",
    "udp_keying",
    "redact_keys",
    "__schema_validation_config_var_keys",
    "cookies",
    "api_key_id",
}

# Key-name fragments that denote URL/DSN-bearing fields whose scalar value may
# embed userinfo credentials ("scheme://user:pass@host"). Redaction is value-
# aware: only values that actually carry userinfo are hidden, so plain display
# URLs (DoH upstreams, cache endpoints — required, non-secret fields per
# config/models/upstreams.py) keep their value (audit finding #22, Gap B).
# Mirrors the admin-UI table heuristic in plugins/resolve/admin_ui.py.
_CREDENTIAL_URL_KEY_FRAGMENTS: Final[tuple[str, ...]] = ("dsn", "url")
_URL_USERINFO_RE: Final[re.Pattern[str]] = re.compile(r"://[^/@\s]+@", re.IGNORECASE)


def is_sensitive_key(key: Any) -> bool:
    """Brief: Return True when a key name implies a secret value.

    Inputs:
      - key: Candidate dictionary key.

    Outputs:
      - bool: True when the key matches the sensitive-key regex and is not
        in the allowlist of non-secret key-like names.
    """

    text = str(key or "").strip()
    if not text:
        return False
    if text.lower() in _SENSITIVE_KEY_ALLOWLIST:
        return False
    return bool(_SENSITIVE_KEY_RE.search(text))


def _is_credential_url_key(key: Any) -> bool:
    """Brief: Return True when a key name denotes a URL/DSN-bearing field.

    Inputs:
      - key: Candidate dictionary key.

    Outputs:
      - bool: True when the key contains a credential-URL fragment
        (``dsn``/``url``). Matching is by fragment so endpoint-style names
        (``base_url``, ``endpoint_url``, ``doH_url``) are covered too.
    """

    text = str(key or "").strip().lower()
    return any(fragment in text for fragment in _CREDENTIAL_URL_KEY_FRAGMENTS)


def _value_embeds_url_credentials(value: Any) -> bool:
    """Brief: Return True when a scalar value embeds URL userinfo credentials.

    Inputs:
      - value: Candidate scalar value (any type).

    Outputs:
      - bool: True when a string value carries ``scheme://user[:pass]@``
        userinfo. Non-string values never count as credential URLs.
    """

    return isinstance(value, str) and bool(_URL_USERINFO_RE.search(value))


def _get_web_cfg(config: dict[str, Any] | None) -> dict[str, Any]:
    """Return the admin HTTP/webserver config subsection from a full config mapping.

    Inputs:
      - config: Full configuration mapping loaded from YAML (or None).

    Outputs:
      - dict: Effective web configuration mapping.

    Notes:
      - Web config is read only from ``config['server']['http']``.
      - Centralizing this avoids drift between FastAPI and threaded HTTP paths.
    """

    if not isinstance(config, dict):
        return {}

    server_cfg = config.get("server") or {}
    if not isinstance(server_cfg, dict):
        return {}
    http_cfg = server_cfg.get("http")
    return http_cfg if isinstance(http_cfg, dict) else {}


def _get_redact_keys(config: dict[str, Any] | None) -> list[str]:
    """Determine which config keys should be redacted for /config endpoints.

    Inputs:
      - config: Full configuration mapping loaded from YAML (or None).

    Outputs:
      - List of key names that should have their values redacted.

    Notes:
      - Reads keys from ``server.http.redact_keys``.
      - If unset, falls back to a small default list of sensitive names
        ("token", "password", "secret").
    """

    web_cfg = _get_web_cfg(config)
    keys = web_cfg.get("redact_keys")

    if not keys:
        keys = ["token", "password", "secret"]

    if isinstance(keys, (list, tuple)):
        return [str(k) for k in keys]
    return [str(keys)]


def sanitize_config(cfg: dict[str, Any], redact_keys: list[str] | None = None) -> dict[str, Any]:
    """Return a deep-copied, sanitized configuration with sensitive values redacted.

    Inputs:
      - cfg: Original configuration dictionary.
      - redact_keys: Optional list of key names to redact at any nesting level.

    Outputs:
      - New dict with sensitive values replaced by ``"***"``.

    Notes:
      - A key is redacted when it exactly matches an entry in ``redact_keys``
        or when it matches the sensitive-key regex (see ``is_sensitive_key``),
        except for allowlisted non-secret key-like names. Secret-bearing field
        names (e.g. ``value``/``username``) inside a secrets-backend block are
        covered because the ``secrets`` key itself matches the predicate and
        the whole block is masked. URL/DSN-bearing keys (``dsn``/``url``
        fragments) are additionally redacted when their string value embeds
        userinfo credentials (``scheme://user:pass@host``); plain display URLs
        stay visible (audit finding #22, Gap B).

    Example::

      cfg = {"server": {"http": {"auth": {"token": "secret"}}}}
      clean = sanitize_config(cfg, ["token"])
      assert clean["server"]["http"]["auth"]["token"] == "***"
    """

    if not isinstance(cfg, dict):
        return {}
    redacted = copy.deepcopy(cfg)
    if not redact_keys:
        return redacted

    targets = {str(k) for k in redact_keys}

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in list(node.items()):
                key_text = str(key)
                # Redact exact-match targets, keys matching the shared
                # sensitive-key predicate, and URL/DSN-bearing keys whose
                # value embeds userinfo credentials (audit finding #22,
                # Gap B: credential URLs are value-checked, plain display
                # URLs stay visible).
                if (
                    key_text in targets
                    or is_sensitive_key(key_text)
                    or (_is_credential_url_key(key_text) and _value_embeds_url_credentials(value))
                ):
                    node[key] = "***"
                else:
                    _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(redacted)
    return redacted


def _sanitized_config_yaml_cache_key(
    cfg: dict[str, Any], cfg_path: str | None, redact_keys: list[str] | None
) -> tuple:
    """Brief: Build cache key for sanitized YAML config text.

    Inputs:
      - cfg: In-memory configuration mapping (unused; path/redact drive the key).
      - cfg_path: Optional filesystem path to the active YAML config file.
      - redact_keys: List of key names whose values should be redacted.

    Outputs:
      - tuple cache key of (cfg_path, sorted redact keys).
    """

    _ = cfg
    return (str(cfg_path or ""), tuple(sorted(str(k) for k in (redact_keys or []))))


def _sync_config_text_cache_ttl() -> float:
    """Brief: Apply module/core TTL setting onto the registered config TTLCache.

    Inputs:
      - None.

    Outputs:
      - Effective TTL seconds.
    """

    ttl = float(_CONFIG_TEXT_CACHE_TTL_SECONDS)
    try:
        import foghorn.servers.webserver.core as web_core

        ttl = float(getattr(web_core, "_CONFIG_TEXT_CACHE_TTL_SECONDS", ttl))
    except (ImportError, TypeError, ValueError):
        ttl = float(_CONFIG_TEXT_CACHE_TTL_SECONDS)
    try:
        set_cachetools_ttl(_CONFIG_TEXT_CACHE, max(0, int(ttl)))
    except Exception:  # pragma: no cover - defensive ttl sync  # noqa: BLE001
        warn_suppressed_exception(
            "best-effort operation failed in servers/webserver/config_helpers.py:_sync_config_text_cache_ttl",
            logger_name="foghorn.servers.webserver.config_helpers",
        )
    return max(0.0, float(ttl))


@registered_cached(cache=_CONFIG_TEXT_CACHE, key=_sanitized_config_yaml_cache_key)
def _build_sanitized_config_yaml(
    cfg: dict[str, Any], cfg_path: str | None, redact_keys: list[str] | None
) -> str:
    """Brief: Compute sanitized configuration YAML text (cache miss path).

    Inputs:
      - cfg: In-memory configuration mapping.
      - cfg_path: Optional filesystem path to the active YAML config file.
      - redact_keys: List of key names whose values should be redacted.

    Outputs:
      - YAML string with sensitive values redacted.
    """

    if cfg_path:
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                raw_text = f.read()
            return _redact_yaml_text_preserving_layout(raw_text, redact_keys or [])
        except OSError:  # pragma: no cover - I/O specific
            clean = sanitize_config(cfg, redact_keys=redact_keys or [])
            try:
                return yaml.safe_dump(clean, sort_keys=False)  # type: ignore[arg-type]
            except (yaml.YAMLError, TypeError):
                return ""
    clean = sanitize_config(cfg, redact_keys=redact_keys or [])
    try:
        return yaml.safe_dump(clean, sort_keys=False)  # type: ignore[arg-type]
    except (
        yaml.YAMLError,
        TypeError,
    ):  # pragma: no cover - defensive: error-handling or log-only path that is not worth dedicated tests
        return ""


def _get_sanitized_config_yaml_cached(
    cfg: dict[str, Any], cfg_path: str | None, redact_keys: list[str] | None
) -> str:
    """Return sanitized configuration YAML text with a short-lived cache.

    Inputs:
      - cfg: In-memory configuration mapping.
      - cfg_path: Optional filesystem path to the active YAML config file.
      - redact_keys: List of key names whose values should be redacted.

    Outputs:
      - YAML string with sensitive values redacted.

    Notes:
      - Backed by a registered TTLCache. Legacy ``_last_config_text*`` mirrors
        remain for tests that clear/inspect cache state via webserver module.
    """

    global _last_config_text_key, _last_config_text, _last_config_text_ts

    _ = _sync_config_text_cache_ttl()
    key = _sanitized_config_yaml_cache_key(cfg, cfg_path, redact_keys)

    web_core = None
    try:
        import foghorn.servers.webserver.core as web_core_mod

        web_core = web_core_mod
    except ImportError:
        web_core = None

    # Tests reset foghorn.servers.webserver._last_config_text* to force a cold
    # cache. When those mirrors are cleared, drop the registered entry too.
    legacy_text = _last_config_text
    if web_core is not None:
        legacy_text = getattr(web_core, "_last_config_text", legacy_text)
    if legacy_text is None:
        try:
            _CONFIG_TEXT_CACHE.pop(key, None)  # type: ignore[arg-type]
        except Exception:  # pragma: no cover - defensive pop  # noqa: BLE001
            warn_suppressed_exception(
                "best-effort operation failed in servers/webserver/config_helpers.py:_get_sanitized_config_yaml_cached",
                logger_name="foghorn.servers.webserver.config_helpers",
            )

    body = _build_sanitized_config_yaml(cfg, cfg_path, redact_keys)
    now_ts = time.time()

    with _CONFIG_TEXT_CACHE_LOCK:
        _last_config_text_key = key
        _last_config_text = body
        _last_config_text_ts = now_ts

    if web_core is not None:
        try:
            # setattr: mirror writes target module-namespace attributes that
            # mypy does not model as assignable on a module-typed variable.
            setattr(web_core, "_last_config_text_key", key)  # noqa: B010
            setattr(web_core, "_last_config_text", body)  # noqa: B010
            setattr(web_core, "_last_config_text_ts", now_ts)  # noqa: B010
        except Exception:  # pragma: no cover - defensive mirror sync  # noqa: BLE001
            warn_suppressed_exception(
                "best-effort operation failed in servers/webserver/config_helpers.py:_get_sanitized_config_yaml_cached",
                logger_name="foghorn.servers.webserver.config_helpers",
            )
    return body


def _split_yaml_value_and_comment(rest: str) -> tuple[str, str]:
    """Split the portion of a YAML line after ':' or '-' into value and comment.

    Inputs:
      - rest: Substring after the ':' or '-' token, including any value and
        comment.

    Outputs:
      - Tuple ``(value, comment_suffix)`` where ``comment_suffix`` includes
        leading ``" #"`` when a comment is present, otherwise an empty string.
    """

    if "#" not in rest:
        return rest.rstrip(), ""
    before, comment = rest.split("#", 1)
    return before.rstrip(), " #" + comment


def _redact_yaml_text_preserving_layout(raw_yaml: str, redact_keys: list[str] | None) -> str:
    """Redact sensitive keys in raw YAML text while preserving comments/spacing.

    Inputs:
      - raw_yaml: Original YAML document text as read from disk.
      - redact_keys: List of key names whose values and all nested subkeys
        should be redacted.

    Outputs:
      - New YAML text with the same overall layout and comments, but with
        matching keys and any keys/subkeys within their block replaced by
        ``"***"`` for scalar values only. Mapping (dict) and sequence (list)
        values are left intact at the key line, with nested scalars redacted
        within their block where possible.

    Notes:
      - This is a best-effort textual transformation intended for human-facing
        display (e.g., the admin UI). It is not a full YAML parser and may not
        handle all edge cases, but it preserves common constructs well.
      - A key is redacted when it exactly matches ``redact_keys`` or when it
        matches the shared sensitive-key predicate (``is_sensitive_key``) used
        by ``sanitize_config``, so the YAML and JSON /config endpoints never
        disagree on which keys are hidden (audit finding #22, Gap A). This
        also masks whole secrets-backend blocks (the ``secrets`` key matches
        the predicate), covering secret-bearing field names like ``value`` /
        ``username`` / ``user`` inside secrets entries (Gap B).
      - URL/DSN-bearing keys (``dsn``/``url`` fragments) are redacted only
        when their inline scalar value embeds userinfo credentials
        (``scheme://user:pass@host``); plain display URLs keep their value so
        the admin UI can still show resolver/cache targets (Gap B scoping).
      - Some callers may accidentally pass in YAML text that has been
        "double-escaped" such that literal ``"\\n"`` sequences appear in the
        content instead of real newlines (for example, when YAML is embedded
        inside JSON or logs). To keep the behavior predictable for these
        callers, we heuristically treat ``"\\n"`` sequences as real newlines
        before applying layout-preserving redaction.
    """

    if not raw_yaml or not redact_keys:
        return raw_yaml

    # Heuristic: collapse literal "\\n" sequences into real newlines so that
    # YAML constructed via double-escaping (e.g. "line1\\nline2") is treated
    # like on-disk multi-line YAML. This is a best-effort transformation for
    # admin display only and does not affect the underlying configuration.
    text = raw_yaml.replace("\\n", "\n") if "\\n" in raw_yaml else raw_yaml

    targets = {str(k) for k in redact_keys}
    lines = text.splitlines(keepends=False)
    out_lines: list[str] = []

    def _is_container_like(val: str) -> bool:
        """Best-effort check if an inline YAML value denotes a list or dict."""

        v = (val or "").lstrip()
        return v.startswith(("[", "{"))

    # Track a single active redaction block keyed by its indentation level.
    in_block = False
    block_indent: int | None = None

    for line in lines:
        stripped = line.lstrip(" ")
        indent_len = len(line) - len(stripped)

        # Empty or whitespace-only lines are passed through unchanged.
        if not stripped:
            out_lines.append(line)
            continue

        # If we are currently inside a redaction block and encounter a line that
        # is not more indented than the block, treat it as leaving the block
        # *before* processing the line below.
        if in_block and block_indent is not None and indent_len <= block_indent:
            in_block = False
            block_indent = None

        # Handle standard mapping key lines ("key: value").
        m_key = _YAML_KEY_LINE_RE.match(line)
        if m_key:
            indent, key, rest = m_key.groups()
            key_clean = key.strip()

            # Redaction targets: the exact-match redact_keys plus any key
            # matching the shared sensitive-key predicate, so this textual
            # path redacts the same key set as sanitize_config (Gap A).
            is_target = key_clean in targets or is_sensitive_key(key_clean)

            # Starting a new redaction block when the key itself is a target.
            if is_target:
                # Determine the inline value (if any), excluding any trailing comment
                value_part, comment_part = _split_yaml_value_and_comment(rest)
                value_trim = value_part.strip()

                # Enter a block only when the key introduces a nested block
                # (i.e., nothing after ':' once comments are stripped).
                if not value_trim:
                    in_block = True
                    block_indent = indent_len
                    # Nothing to replace on this line; leave it as-is (no '***').
                    out_lines.append(line)
                    continue

                # If the inline value is a list/dict, do not replace with '***'.
                if _is_container_like(value_trim):
                    out_lines.append(line)
                    continue

                # Scalar inline value -> redact. Quote the placeholder so the
                # resulting YAML remains parseable (unquoted "***" is treated
                # as an alias token by YAML parsers).
                new_line = f"{indent}{key_clean}: '***'{comment_part}"
                out_lines.append(new_line)
                continue

            # Redact any keys nested under an active redaction block.
            if in_block:
                value_part, comment_part = _split_yaml_value_and_comment(rest)
                value_trim = value_part.strip()
                # Only redact scalars; when no inline value or container, keep as-is.
                if value_trim and not _is_container_like(value_trim):
                    new_line = f"{indent}{key_clean}: '***'{comment_part}"
                    out_lines.append(new_line)
                    continue
                # Keep original line if not a scalar inline value.
                out_lines.append(line)
                continue

            # URL/DSN-bearing keys: redact only when the inline scalar value
            # embeds userinfo credentials (scheme://user:pass@host). Plain
            # display URLs keep their value (Gap B scoping: blanket redaction
            # would hide required non-secret fields such as DoH upstream URLs).
            if _is_credential_url_key(key_clean):
                value_part, comment_part = _split_yaml_value_and_comment(rest)
                value_trim = value_part.strip()
                if (
                    value_trim
                    and not _is_container_like(value_trim)
                    and _URL_USERINFO_RE.search(value_trim)
                ):
                    new_line = f"{indent}{key_clean}: '***'{comment_part}"
                    out_lines.append(new_line)
                    continue
                out_lines.append(line)
                continue

        # Handle list items; a list item can be either "- value" or
        # "- key: value" (mapping entry inside a list).
        m_list_key = _YAML_LIST_KEY_LINE_RE.match(line)
        if m_list_key:
            indent, key, rest = m_list_key.groups()
            key_clean = key.strip()
            is_target = key_clean in targets or is_sensitive_key(key_clean)

            # If the key for this list-mapping entry is sensitive, redact it and
            # treat it as part of any active block.
            if is_target or in_block:
                value_part, comment_part = _split_yaml_value_and_comment(rest)
                value_trim = value_part.strip()

                # Enter block only when this list item starts a nested block.
                if is_target and not in_block and not value_trim:
                    in_block = True
                    block_indent = indent_len
                    out_lines.append(line)  # nothing to replace on this header line
                    continue

                # If inline value is a list/dict or absent, keep the line.
                if not value_trim or _is_container_like(value_trim):
                    out_lines.append(line)
                    continue

                # Scalar inline value -> redact.
                new_line = f"{indent}- {key_clean}: '***'{comment_part}"
                out_lines.append(new_line)
                continue

            # URL/DSN-bearing keys in list items: redact only embedded userinfo
            # (same scoping as mapping lines above).
            if _is_credential_url_key(key_clean):
                value_part, comment_part = _split_yaml_value_and_comment(rest)
                value_trim = value_part.strip()
                if (
                    value_trim
                    and not _is_container_like(value_trim)
                    and _URL_USERINFO_RE.search(value_trim)
                ):
                    new_line = f"{indent}- {key_clean}: '***'{comment_part}"
                    out_lines.append(new_line)
                    continue
                out_lines.append(line)
                continue

        # Redact simple list items nested under any redacted block ("- value").
        # This handles the case where a list of scalars lives under a previously
        # redacted mapping key; in practice this is a rare layout and the
        # mapping/list-key redaction above already covers the common cases.
        if in_block:  # pragma: no cover - low-value edge case for scalar-only lists
            m_list = _YAML_LIST_LINE_RE.match(line)
            if m_list:
                indent, rest = m_list.groups()
                value_part, comment_part = _split_yaml_value_and_comment(rest)
                value_trim = value_part.strip()
                # Only redact scalars; keep container or empty-as-header lines.
                if value_trim and not _is_container_like(value_trim):
                    new_line = f"{indent}- '***'{comment_part}"
                    out_lines.append(new_line)
                    continue
                out_lines.append(line)
                continue

        # Default: emit the original line unchanged.
        out_lines.append(line)

    redacted = "\n".join(out_lines)
    # Preserve a trailing newline if the original had one.
    if raw_yaml.endswith("\n") and not redacted.endswith("\n"):
        redacted += "\n"
    return redacted


def _get_config_raw_text(cfg_path: str) -> str:
    """Read and return the raw config YAML text from disk.

    Inputs:
      - cfg_path: Filesystem path to the YAML configuration file.

    Outputs:
      - Raw YAML text.
    """

    with open(cfg_path, "r", encoding="utf-8") as f:
        return f.read()


def _get_config_raw_json(cfg_path: str) -> dict[str, Any]:
    """Read the on-disk YAML config and return both parsed mapping and raw text.

    Inputs:
      - cfg_path: Filesystem path to the YAML configuration file.

    Outputs:
      - Dict with keys: ``config`` (parsed mapping) and ``raw_yaml`` (exact
        text).
    """

    raw_text = _get_config_raw_text(cfg_path)
    raw_cfg = yaml.safe_load(raw_text) or {}
    return {"config": raw_cfg, "raw_yaml": raw_text}


def _ts_to_utc_iso(ts: float) -> str:
    """Convert a Unix timestamp (seconds) to an ISO8601 UTC string.

    Inputs:
      - ts: Unix timestamp in seconds.

    Outputs:
      - ISO8601 string in UTC (``"...Z"`` suffix).
    """

    try:
        dt = datetime.fromtimestamp(float(ts), tz=UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        dt = datetime.fromtimestamp(0.0, tz=UTC)
    return dt.isoformat().replace("+00:00", "Z")


@registered_lru_cache(maxsize=1024)
def _parse_utc_datetime_cached(value: str, datetime_token: int) -> datetime:
    """Brief: Cached helper for _parse_utc_datetime.

    Inputs:
      - value: Datetime string.
      - datetime_token: Integer token included in the cache key so that tests
        which monkeypatch the module-level ``datetime`` do not accidentally hit
        a stale cached parse.

    Outputs:
      - timezone-aware :class:`datetime` in UTC.
    """
    # datetime_token is intentionally unused except as part of the cache key.
    _ = int(datetime_token)

    raw = str(value or "").strip()
    if not raw:
        raise ValueError("empty datetime")

    # ISO8601 (support trailing Z)
    iso = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        dt = None  # type: ignore[assignment]

    if dt is None:
        # Common non-ISO format used in config/UI
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
            try:
                dt = datetime.strptime(raw, fmt)
                break
            except (TypeError, ValueError):
                dt = None  # type: ignore[assignment]

    if dt is None:
        raise ValueError(f"invalid datetime: {raw}")

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt


def _parse_utc_datetime(value: str) -> datetime:
    """Parse a datetime string into an aware UTC :class:`datetime`.

    Brief:
      Accepts either ISO-8601-like strings (including a trailing ``"Z"``) or
      a simple space-separated format ``"YYYY-MM-DD HH:MM:SS"`` (optionally with
      fractional seconds).

    Inputs:
      - value: Datetime string.

    Outputs:
      - timezone-aware :class:`datetime` in UTC.

    Raises:
      - ValueError when parsing fails.
    """

    # Include the identity of the module-level datetime binding in the cache key
    # so that tests which monkeypatch `datetime` do not observe stale cache hits.
    return _parse_utc_datetime_cached(value, id(datetime))
