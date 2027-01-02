"""Configuration parsing and normalization helpers for Foghorn.

Brief:
  This module contains the configuration-parsing utilities that are used by the
  CLI entrypoint. It centralizes:
    - reading YAML config files
    - merging variables from config/env/CLI
    - JSON Schema validation (including variable expansion performed by
      validate_config)
    - normalization helpers for upstreams
    - loading plugins from config plugin specs

Inputs:
  - YAML config dicts and paths

Outputs:
  - Normalized config dicts and constructed plugin instances
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import ssl
from typing import Any
from urllib.parse import urlparse

import yaml

from ..plugins.cache.registry import load_cache_plugin
from ..plugins.resolve.base import BasePlugin
from ..plugins.resolve.registry import discover_plugins, get_plugin_class
from ..utils.type_coercion import as_bool
from .config_schema import validate_config
from .os_upstreams import OS_UPSTREAM_PORT, discover_os_upstreams, validate_no_self_loop
from .plugin_profiles import resolve_plugin_profile

_UPSTREAM_URL_SCHEME_TO_TRANSPORT = {
    "udp": "udp",
    "tcp": "tcp",
    "dot": "dot",
    "doh": "doh",
    "http": "doh",
    "https": "doh",
}


# A real YAML anchor/alias node marker: '&' or '*' followed by a word-like
# name at a token boundary. Wildcard patterns ("*.example.com") and URL
# query separators ("?a=1&b=2") never match: the '.' or '=' right after the
# marker fails the name pattern or the trailing boundary.
_YAML_ANCHOR_ALIAS_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:&|\*)([A-Za-z0-9_-]+)(?![A-Za-z0-9_.=-])")


def _reject_excessive_yaml_aliases(text: str, *, max_aliases: int = 100) -> None:
    """Brief: Reject YAML with too many anchor/alias markers (billion-laughs).

    Inputs:
      - text: Raw YAML text.
      - max_aliases: Maximum allowed combined '&' anchors and '*' aliases.

    Outputs:
      - None.

    Raises:
      - ValueError when the threshold is exceeded.

    Notes:
      - Only word-like marker tokens count (``&name`` / ``*name``); wildcard
        domains and URL query strings must not trip the check.
    """

    # Cheap pre-scan before safe_load. Exact parse still validates structure;
    # this only blocks pathological expansion inputs.
    count = len(_YAML_ANCHOR_ALIAS_RE.findall(text))
    if count > int(max_aliases):
        raise ValueError(
            f"YAML anchor/alias count exceeds safety limit ({max_aliases}); "
            "refusing to parse (possible billion-laughs expansion)"
        )


def _is_var_key(key: str) -> bool:
    """Brief: Validate whether a string is a supported variable key name.

    Inputs:
      - key: Candidate variable name.

    Outputs:
      - bool: True when the name matches [A-Za-z_][A-Za-z0-9_]*.
    """

    if not key:
        return False

    # Keep in sync with config_schema variable name rules.
    import re as _re

    return bool(_re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key))


def _is_interpolation_var_key(key: str) -> bool:
    """Brief: Check whether a variable key should participate in interpolation.

    Inputs:
      - key: Candidate variable name.

    Outputs:
      - bool: True when key is a valid identifier and has no lowercase letters.
    """

    return _is_var_key(key) and key.upper() == key


def _parse_yaml_value(text: str, *, name: str | None = None) -> Any:
    """Brief: Parse a CLI/environment variable value as YAML.

    Inputs:
      - text: String containing YAML scalar/list/dict.
      - name: Optional variable name used in the parse-failure warning. The
        value itself is never logged (it may carry a secret).

    Outputs:
      - Any: Parsed value (falls back to original string on parse errors).

    Notes:
      - A parse failure logs a warning naming only the variable and keeps the
        raw string, so an operator can see why a YAML value did not take
        effect (security audit #56).
    """

    try:
        _reject_excessive_yaml_aliases(text)
        return yaml.safe_load(text)
    except Exception as exc:
        if isinstance(exc, ValueError) and "YAML anchor" in str(exc):
            raise
        if name:
            logging.getLogger("foghorn.config.variables").warning(
                "Config variable %s is not valid YAML; using the raw string value",
                name,
            )
        return text


def parse_config_variables(
    cfg: dict[str, Any],
    *,
    cli_vars: list[str] | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Brief: Merge config/environment/CLI variables into cfg['variables'].

    Inputs:
      - cfg: Parsed YAML configuration mapping (mutated in-place).
      - cli_vars: Optional list of CLI `KEY=YAML` assignments.
      - environ: Optional environment mapping (defaults to os.environ).

    Outputs:
      - dict: The merged variables mapping stored back onto cfg['variables'] and
        cfg['vars'] (for internal normalization helpers).

    Precedence:
      - CLI (-v/--var) overrides environment overrides config-file variables.

    Notes:
      - Accepts both top-level 'variables' (preferred) and legacy 'vars'. When
        both are present, 'variables' wins.
      - Keys must match [A-Za-z_][A-Za-z0-9_]*.
      - Keys from config-file 'variables'/'vars' that are not ALL_CAPS are
        ignored for interpolation (reserved for YAML anchors).
      - Values are parsed as YAML so list/dict/int/bool values can be provided.

    Example:
      >>> cfg = {'variables': {'TTL': 100}}
      >>> parse_config_variables(cfg, cli_vars=['TTL=300'])['TTL']
      300
    """

    # Prefer the public "variables" key but continue to support the legacy
    # internal "vars" key for backward compatibility.
    variables_base = cfg.get("variables")
    vars_base = cfg.get("vars") if "variables" not in cfg else None

    if variables_base is not None:
        if not isinstance(variables_base, dict):
            raise ValueError("config.variables must be a mapping when present")
        merged = {
            k: v
            for k, v in variables_base.items()
            if isinstance(k, str) and _is_interpolation_var_key(k)
        }
    elif vars_base is not None:
        if not isinstance(vars_base, dict):
            raise ValueError("config.vars must be a mapping when present")
        merged = {
            k: v
            for k, v in vars_base.items()
            if isinstance(k, str) and _is_interpolation_var_key(k)
        }
    else:
        merged = {}

    # Track which variable keys were sourced from the config file. This is used
    # by config_schema normalization to restrict whole-node injection to
    # config-authored variables only (environment variables are interpolation-only).
    cfg["__schema_validation_config_var_keys"] = sorted(str(k) for k in merged.keys())

    env = environ or dict(os.environ)
    for k, v in env.items():
        if not isinstance(k, str):
            continue
        if not _is_var_key(k):
            continue
        merged[k] = _parse_yaml_value(str(v), name=k)

    for assignment in cli_vars or []:
        if "=" not in assignment:
            raise ValueError("Invalid -v/--var value (expected KEY=YAML), got: %r" % assignment)
        k, raw = assignment.split("=", 1)
        k = str(k).strip()
        if not _is_var_key(k):
            raise ValueError("Invalid variable name %r (must match [A-Za-z_][A-Za-z0-9_]*)" % k)
        merged[k] = _parse_yaml_value(raw, name=k)

    # Store on both keys so that downstream helpers which look at cfg['vars']
    # continue to work while callers see the public 'variables' mapping.
    cfg["variables"] = merged
    cfg["vars"] = merged
    return merged


def _resolve_abort_on_fail_flag(container: dict[str, Any], *, default: bool) -> bool:
    """Brief: Resolve abort behavior from a config mapping.

    Inputs:
      - container: Mapping that may include abort_on_fail or abort_on_failure.
      - default: Fallback when no explicit abort flag is present.

    Outputs:
      - bool: Effective abort behavior.

    Notes:
      - Supports both 'abort_on_fail' and 'abort_on_failure'; when both are
        present, 'abort_on_fail' takes precedence.
    """

    if "abort_on_fail" in container:
        return as_bool(container.get("abort_on_fail"), default=default)
    if "abort_on_failure" in container:
        return as_bool(container.get("abort_on_failure"), default=default)
    return bool(default)


def _iter_tls_ca_file_checks(
    cfg: dict[str, Any],
) -> list[tuple[str, str, bool]]:
    """Brief: Collect TLS ca_file validation checks from upstream config.

    Inputs:
      - cfg: Parsed configuration mapping.

    Outputs:
      - list[tuple[str, str, bool]] where each item is:
        - ca_file path string
        - human-readable config location
        - effective abort_on_fail behavior
    """
    checks: list[tuple[str, str, bool]] = []
    upstream_cfg = cfg.get("upstreams")
    if not isinstance(upstream_cfg, dict):
        return checks

    def _collect_from_endpoints(raw: object, path_prefix: str) -> None:
        if not isinstance(raw, list):
            return
        for idx, endpoint in enumerate(raw):
            if not isinstance(endpoint, dict):
                continue
            tls_cfg = endpoint.get("tls")
            if not isinstance(tls_cfg, dict):
                continue
            raw_ca_file = tls_cfg.get("ca_file")
            if raw_ca_file is None:
                continue
            ca_file = str(raw_ca_file).strip()
            if not ca_file:
                continue

            endpoint_abort = _resolve_abort_on_fail_flag(endpoint, default=True)
            tls_abort = _resolve_abort_on_fail_flag(tls_cfg, default=endpoint_abort)
            checks.append(
                (
                    ca_file,
                    f"{path_prefix}[{idx}].tls.ca_file",
                    tls_abort,
                )
            )

    _collect_from_endpoints(upstream_cfg.get("endpoints"), "upstreams.endpoints")

    backup_cfg = upstream_cfg.get("backup")
    if isinstance(backup_cfg, dict):
        _collect_from_endpoints(
            backup_cfg.get("endpoints"),
            "upstreams.backup.endpoints",
        )

    return checks


def _validate_tls_ca_file(ca_file: str, *, location: str) -> None:
    """Brief: Validate a TLS CA bundle path for existence, readability, and format.

    Inputs:
      - ca_file: Filesystem path to CA bundle file.
      - location: Config key path used in error messages.

    Outputs:
      - None.

    Raises:
      - ValueError: When the CA bundle path is missing, unreadable, or invalid.
    """
    if not os.path.exists(ca_file):
        raise ValueError(
            f"{location}: CA file {ca_file!r} does not exist",
        )
    if not os.path.isfile(ca_file):
        raise ValueError(
            f"{location}: CA file {ca_file!r} is not a regular file",
        )
    try:
        with open(ca_file, "rb"):
            pass
    except OSError as exc:
        raise ValueError(
            f"{location}: CA file {ca_file!r} is not readable: {exc}",
        ) from exc

    try:
        ssl.create_default_context(cafile=ca_file)
    except (ssl.SSLError, OSError, ValueError) as exc:
        raise ValueError(
            f"{location}: CA file {ca_file!r} is not a valid TLS CA bundle: {exc}",
        ) from exc


def _validate_tls_ca_files(cfg: dict[str, Any]) -> None:
    """Brief: Validate all configured TLS CA bundle paths.

    Inputs:
      - cfg: Parsed and schema-validated configuration mapping.

    Outputs:
      - None.

    Notes:
      - For each TLS ca_file, failures are fatal by default.
      - When abort_on_fail/abort_on_failure is explicitly false on the endpoint
        or tls block, failures are logged and startup continues.
    """
    logger = logging.getLogger("foghorn.config.config_parser")

    for ca_file, location, abort_on_fail in _iter_tls_ca_file_checks(cfg):
        try:
            _validate_tls_ca_file(ca_file, location=location)
        except ValueError as exc:
            if abort_on_fail:
                raise
            logger.warning(
                "%s (continuing because abort_on_fail/abort_on_failure is false)",
                exc,
            )


def _validate_http_auth_config(cfg: dict[str, Any]) -> None:
    """Brief: Fail closed on unclear server.http.auth combinations.

    Inputs:
      - cfg: Parsed configuration mapping.

    Outputs:
      - None when auth is absent or coherent.

    Raises:
      - ValueError: when mode=basic is set together with a non-empty token.
    """

    server_cfg = cfg.get("server") if isinstance(cfg, dict) else None
    if not isinstance(server_cfg, dict):
        return
    web_cfg = server_cfg.get("http")
    if not isinstance(web_cfg, dict):
        return
    # Local import avoids a hard dependency cycle with servers.webserver at module load.
    from foghorn.servers.webserver.http_helpers import validate_web_auth_config

    validate_web_auth_config(web_cfg)


def _format_yaml_load_error(config_path: str, exc: yaml.YAMLError) -> str:
    """Brief: Build a concise operator-facing message for YAML load failures.

    Inputs:
      - config_path: Path to the config file being parsed.
      - exc: PyYAML error raised by safe_load.

    Outputs:
      - str: Short error suitable for CLI print.

    Notes:
      - Emphasizes undefined anchors/aliases and source marks when available.
    """

    mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
    location = config_path
    if mark is not None:
        try:
            line = int(getattr(mark, "line", 0)) + 1
            col = int(getattr(mark, "column", 0)) + 1
            location = f"{config_path}:{line}:{col}"
        except Exception:
            location = config_path

    problem = str(getattr(exc, "problem", "") or "").strip()
    context = str(getattr(exc, "context", "") or "").strip()
    detail = problem or str(exc).strip() or exc.__class__.__name__

    if "undefined alias" in detail.lower():
        alias = detail
        if "'" in detail:
            try:
                alias = detail.split("'", 2)[1]
            except Exception:
                alias = detail
        msg = (
            f"YAML error in {location}: undefined alias *{alias}. "
            f"Define it with &{alias} in this file (anchors do not span files)."
        )
        if context:
            msg = f"{msg} ({context})"
        return msg

    if context and context not in detail:
        return f"YAML error in {location}: {detail} ({context})"
    return f"YAML error in {location}: {detail}"


def parse_config_file(
    config_path: str,
    *,
    cli_vars: list[str] | None = None,
    unknown_keys: str = "error",
    skip_schema_validation: bool = False,
) -> dict[str, Any]:
    """Brief: Read, variable-merge, and schema-validate a v2 YAML config file.

    Inputs:
      - config_path: Path to the YAML configuration file.
      - cli_vars: Optional list of CLI `KEY=YAML` assignments (from -v/--var).
      - unknown_keys: Policy for unknown config keys not described by the
        JSON Schema ("ignore", "warn", or "error"). See
        ``foghorn.config.config_schema.validate_config`` for semantics.
      - skip_schema_validation: When true, bypass JSON Schema validation.

    Outputs:
      - dict: Parsed configuration mapping (mutated by validate_config).

    Raises:
      - ValueError: When the file cannot be read, YAML is invalid (including
        undefined anchors/aliases), schema validation fails, or variables are
        invalid.

    Notes:
      - validate_config() performs normalization steps, including variable
        expansion, and may remove cfg['vars'] after expansion.
      - The JSON Schema document enforces the v2 root layout
        (vars/server/upstreams/logging/stats/http/plugins); legacy root keys are
        not part of the accepted schema anymore.
    """

    try:
        with open(config_path, "r", encoding="utf-8") as f:
            raw_text = f.read()
        _reject_excessive_yaml_aliases(raw_text)
        cfg: dict[str, Any] = yaml.safe_load(raw_text) or {}
    except FileNotFoundError as exc:
        raise ValueError(f"Configuration file not found: {config_path}") from exc
    except OSError as exc:
        raise ValueError(f"Cannot read configuration file {config_path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ValueError(_format_yaml_load_error(config_path, exc)) from exc

    if not isinstance(cfg, dict):
        raise ValueError("Configuration root must be a mapping")

    # Expand and validate variables, then run JSON Schema validation.
    parse_config_variables(cfg, cli_vars=list(cli_vars or []))
    validate_config(
        cfg,
        config_path=config_path,
        unknown_keys=unknown_keys,
        skip_schema_validation=bool(skip_schema_validation),
    )
    _validate_tls_ca_files(cfg)
    _validate_http_auth_config(cfg)

    return cfg


def _normalize_url_form_upstream_entry(
    endpoint: dict[str, Any],
) -> dict[str, str | int | dict] | None:
    """Brief: Normalize one URL-form upstream entry into runtime endpoint shape.

    Inputs:
      - endpoint: Raw upstream endpoint mapping.

    Outputs:
      - dict when endpoint contains URL-form upstream input, else None.

    Raises:
      - ValueError: When URL form is invalid or conflicts with explicit fields.
    """

    raw_url = endpoint.get("url")
    if raw_url is None:
        return None
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("upstream url must be a non-empty string")

    url_text = str(raw_url).strip()
    parsed = urlparse(url_text)
    scheme = str(parsed.scheme or "").strip().lower()
    if not scheme:
        raise ValueError("upstream url must include a URL scheme")
    if scheme not in _UPSTREAM_URL_SCHEME_TO_TRANSPORT:
        supported = ", ".join(sorted(_UPSTREAM_URL_SCHEME_TO_TRANSPORT.keys()))
        raise ValueError(f"unsupported upstream url scheme {scheme!r}; supported: {supported}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("upstream url must not include userinfo credentials")
    if not str(parsed.hostname or "").strip():
        raise ValueError("upstream url must include a hostname")

    expected_transport = _UPSTREAM_URL_SCHEME_TO_TRANSPORT[scheme]
    explicit_transport = endpoint.get("transport")
    if explicit_transport is not None:
        explicit_text = str(explicit_transport).strip().lower()
        if explicit_text != expected_transport:
            raise ValueError(
                f"upstream transport {explicit_transport!r} conflicts with "
                + f"url scheme {scheme!r}"
            )

    if expected_transport == "doh":
        canonical_url = parsed._replace(scheme="https").geturl() if scheme == "doh" else url_text
        for disallowed_key in ("host", "port"):
            if disallowed_key in endpoint:
                raise ValueError(f"url-form DoH upstream must not set {disallowed_key!r}")
        rec: dict[str, str | int | dict] = {
            "transport": "doh",
            "url": canonical_url,
        }
        if "id" in endpoint and str(endpoint.get("id", "")).strip():
            rec["id"] = str(endpoint.get("id")).strip()
        if "method" in endpoint:
            rec["method"] = str(endpoint.get("method"))
        if "headers" in endpoint and isinstance(endpoint["headers"], dict):
            rec["headers"] = endpoint["headers"]
        if "tls" in endpoint and isinstance(endpoint["tls"], dict):
            rec["tls"] = endpoint["tls"]
        if "tsig" in endpoint and isinstance(endpoint["tsig"], dict):
            rec["tsig"] = endpoint["tsig"]
        return rec

    for disallowed_key in ("host", "port"):
        if disallowed_key in endpoint:
            raise ValueError(f"url-form upstream must not set {disallowed_key!r} explicitly")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError(
            f"url-form upstream with scheme {scheme!r} must not include path, "
            + "query, or fragment"
        )
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"upstream url has invalid port: {exc}") from exc
    if parsed_port is None:
        parsed_port = 853 if expected_transport == "dot" else 53
    if parsed_port < 1 or parsed_port > 65535:
        raise ValueError("upstream url port must be within 1..65535")

    rec2: dict[str, str | int | dict] = {
        "host": str(parsed.hostname).strip(),
        "port": int(parsed_port),
        "transport": expected_transport,
    }
    if "id" in endpoint and str(endpoint.get("id", "")).strip():
        rec2["id"] = str(endpoint.get("id")).strip()
    if "tls" in endpoint and isinstance(endpoint["tls"], dict):
        rec2["tls"] = endpoint["tls"]
    if "pool" in endpoint and isinstance(endpoint["pool"], dict):
        rec2["pool"] = endpoint["pool"]
    if "tsig" in endpoint and isinstance(endpoint["tsig"], dict):
        rec2["tsig"] = endpoint["tsig"]
    return rec2


def _normalize_upstream_endpoints_list(
    upstream_raw: list[Any],
) -> list[dict[str, str | int | dict]]:
    """Brief: Normalize a raw upstream endpoints list.

    Inputs:
      - upstream_raw: List of upstream endpoint mappings.

    Outputs:
      - list[dict]: Normalized upstream endpoint mappings compatible with
        foghorn.servers.server.send_query_with_failover.

    Raises:
      - ValueError: When items are not mappings or required fields are missing.

    Notes:
      - This helper is shared by normalize_upstream_config() and
        normalize_upstream_backup_config() so that the 'endpoints' and
        'upstreams.backup.endpoints' blocks share identical parsing rules.
    """

    upstreams: list[dict[str, str | int | dict]] = []
    for u in upstream_raw:
        if not isinstance(u, dict):
            raise ValueError("each upstream entry must be a mapping")
        normalized_url_form = _normalize_url_form_upstream_entry(u)
        if normalized_url_form is not None:
            upstreams.append(normalized_url_form)
            continue

        transport = str(u.get("transport", "udp")).strip().lower()

        if transport == "doh":
            rec: dict[str, str | int | dict] = {
                "transport": "doh",
                "url": str(u["url"]),
            }
            if "id" in u and str(u.get("id", "")).strip():
                rec["id"] = str(u.get("id")).strip()
            if "method" in u:
                rec["method"] = str(u.get("method"))
            if "headers" in u and isinstance(u["headers"], dict):
                rec["headers"] = u["headers"]
            if "tls" in u and isinstance(u["tls"], dict):
                rec["tls"] = u["tls"]
            if "tsig" in u and isinstance(u["tsig"], dict):
                rec["tsig"] = u["tsig"]
            upstreams.append(rec)
            continue

        if "host" not in u:
            raise ValueError("each upstream entry must include 'host'")

        default_port = 853 if transport == "dot" else 53
        raw_port = u.get("port")
        if raw_port is None or (isinstance(raw_port, str) and not raw_port.strip()):
            raw_port = default_port
        rec2: dict[str, str | int | dict] = {
            "host": str(u["host"]),
            "port": int(raw_port),
        }
        if "id" in u and str(u.get("id", "")).strip():
            rec2["id"] = str(u.get("id")).strip()
        if "transport" in u:
            rec2["transport"] = transport
        if "tls" in u and isinstance(u["tls"], dict):
            rec2["tls"] = u["tls"]
        if "pool" in u and isinstance(u["pool"], dict):
            rec2["pool"] = u["pool"]
        if "tsig" in u and isinstance(u["tsig"], dict):
            rec2["tsig"] = u["tsig"]
        upstreams.append(rec2)

    return upstreams


def _backup_endpoints_present(backup_raw: object) -> bool:
    """Brief: Return True when a backup block carries any endpoint.

    Inputs:
      - backup_raw: Raw upstreams.backup value (None, mapping, or junk).

    Outputs:
      - bool: True when backup endpoints exist or the block is malformed.

    Notes:
      - Treats None, {}, {'endpoints': None} and {'endpoints': []} as empty so
        the backup placeholder injected by config_dump stays acceptable under
        upstreams.use_os_upstreams.
    """

    if backup_raw is None:
        return False
    if not isinstance(backup_raw, dict):
        return True
    endpoints = backup_raw.get("endpoints")
    if endpoints is None:
        return False
    if isinstance(endpoints, list):
        return bool(endpoints)
    return True


def _normalize_os_upstream_endpoints(
    upstream_block: dict[str, Any],
    endpoints_raw: object,
    cfg: dict[str, Any],
) -> list[dict[str, str | int | dict]]:
    """Brief: Build UDP/53 upstreams from OS resolver discovery.

    Inputs:
      - upstream_block: Raw upstreams mapping (checked for backup endpoints).
      - endpoints_raw: Raw upstreams.endpoints value (must be absent/empty).
      - cfg: Full parsed config (read by the self-loop check).

    Outputs:
      - list[dict]: {'host': ip, 'port': 53, 'transport': 'udp'} per resolver.

    Raises:
      - ValueError: When endpoints/backup are combined with use_os_upstreams,
        when no usable resolver is discovered, or when a discovered upstream
        would loop back into Foghorn's own UDP listener.
    """

    if endpoints_raw is not None:
        if not isinstance(endpoints_raw, list):
            raise ValueError("config.upstreams.endpoints must be a list")
        if endpoints_raw:
            raise ValueError(
                "upstreams.use_os_upstreams cannot be combined with upstreams.endpoints"
            )
    if _backup_endpoints_present(upstream_block.get("backup")):
        raise ValueError(
            "upstreams.use_os_upstreams cannot be combined with upstreams.backup"
        )

    discovered = discover_os_upstreams(include_loopback=True)
    hosts: list[str] = []
    seen: set[str] = set()
    for raw_host in discovered:
        try:
            canonical = str(ipaddress.ip_address(str(raw_host).strip()))
        except ValueError:
            logging.getLogger("foghorn.config.config_parser").warning(
                "upstreams.use_os_upstreams: skipping non-IP OS nameserver %r",
                raw_host,
            )
            continue
        if canonical in seen:
            continue
        seen.add(canonical)
        hosts.append(canonical)

    if not hosts:
        raise ValueError(
            "upstreams.use_os_upstreams found no usable OS DNS resolvers; "
            "configure upstreams.endpoints instead"
        )

    validate_no_self_loop(hosts, cfg)
    return [
        {"host": host, "port": OS_UPSTREAM_PORT, "transport": "udp"} for host in hosts
    ]


def normalize_upstream_config(
    cfg: dict[str, Any],
) -> tuple[list[dict[str, str | int | dict]], int]:
    """Brief: Normalize upstream configuration to endpoints + timeout.

    Inputs:
      - cfg: dict containing parsed YAML with v2 layout:

            upstreams:
              strategy: failover|round_robin|random
              max_concurrent: int
              endpoints: [...]          # or use_os_upstreams: true
              use_os_upstreams: bool    # OS resolvers as UDP/53 upstreams

            server:
              resolver:
                timeout_ms: int

    Outputs:
      - (upstreams, timeout_ms):
        - upstreams: list[dict] with keys like {'host': str, 'port': int} or DoH
          metadata (transport/url/method/headers/tls). With use_os_upstreams,
          one {'host': ip, 'port': 53, 'transport': 'udp'} entry per discovered
          OS resolver.
        - timeout_ms: int timeout in milliseconds applied per upstream attempt.

    Raises:
      - ValueError: For invalid types or missing required fields.
    """

    upstream_block = cfg.get("upstreams")
    if not isinstance(upstream_block, dict):
        raise ValueError("config.upstreams must be a mapping with an 'endpoints' list")

    use_os_upstreams = as_bool(upstream_block.get("use_os_upstreams"), default=False)
    endpoints_raw = upstream_block.get("endpoints")

    if use_os_upstreams:
        upstreams = _normalize_os_upstream_endpoints(upstream_block, endpoints_raw, cfg)
    else:
        if endpoints_raw is None:
            raise ValueError(
                "config.upstreams must include an 'endpoints' list or set "
                "'use_os_upstreams: true'"
            )
        if not isinstance(endpoints_raw, list):
            raise ValueError("config.upstreams.endpoints must be a list")

        upstreams = _normalize_upstream_endpoints_list(endpoints_raw)

    timeout_ms = 2000
    server_cfg = cfg.get("server") or {}
    if not isinstance(server_cfg, dict):
        raise ValueError("config.server must be a mapping when present")

    resolver_cfg = server_cfg.get("resolver") or {}
    if not isinstance(resolver_cfg, dict):
        raise ValueError("config.server.resolver must be a mapping when present")
    try:
        timeout_ms = int(resolver_cfg.get("timeout_ms", timeout_ms))
    except (TypeError, ValueError):
        timeout_ms = 2000

    return upstreams, timeout_ms


def normalize_upstream_backup_config(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Brief: Normalize upstreams.backup.endpoints to a list of upstream dicts.

    Inputs:
      - cfg: Parsed configuration mapping.

    Outputs:
      - list[dict]: Normalized backup upstream endpoints.

    Notes:
      - This is a v2-only helper. When upstreams.backup.endpoints is missing,
        returns an empty list.
      - Backup endpoints are normalized using the same parsing rules as primary
        upstream endpoints. When upstreams.use_os_upstreams is true, any
        backup endpoints are rejected (ValueError).

    Example:
      >>> cfg = {'upstreams': {'endpoints': [{'host': '1.1.1.1'}], 'backup': {'endpoints': [{'host': '8.8.8.8'}]}}}
      >>> normalize_upstream_backup_config(cfg)[0]['host']
      '8.8.8.8'
    """

    upstream_cfg = cfg.get("upstreams")
    if not isinstance(upstream_cfg, dict):
        return []

    backup_cfg = upstream_cfg.get("backup")
    if backup_cfg is None:
        return []
    if not isinstance(backup_cfg, dict):
        raise ValueError("config.upstreams.backup must be a mapping when present")

    raw = backup_cfg.get("endpoints")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("config.upstreams.backup.endpoints must be a list when present")

    if raw and as_bool(upstream_cfg.get("use_os_upstreams"), default=False):
        raise ValueError(
            "upstreams.use_os_upstreams cannot be combined with upstreams.backup"
        )

    return [dict(x) for x in _normalize_upstream_endpoints_list(raw)]


def _validate_plugin_config(plugin_cls: type[BasePlugin], config: dict | None) -> dict:
    """Brief: Validate and normalize plugin configuration via optional schema hooks.

    Inputs:
      - plugin_cls: Plugin class (subclass of BasePlugin).
      - config: Raw config mapping for this plugin (may be None).

    Outputs:
      - dict: Validated/normalized config mapping to be passed into plugin_cls.

    Notes:
      - The optional "logging" sub-config is treated as a BasePlugin-level option
        and preserved verbatim across validation so that per-plugin logging
        continues to work even when plugins use typed config models.
      - Config keys listed in BasePlugin.BASE_CONFIG_KEYS that the plugin's model
        does not declare are likewise passed through verbatim, so strict models
        don't reject BasePlugin-level targeting config.
    """

    # Preserve a shallow copy so we can safely pop meta-keys like "logging"
    # without mutating the caller's dictionary.
    base_cfg: dict = dict(config or {})

    # "logging" is consumed by BasePlugin to configure a per-plugin logger.
    # It is intentionally excluded from plugin-specific validation and
    # re-attached to the validated mapping before returning.
    logging_cfg = base_cfg.pop("logging", None)

    cfg = base_cfg

    get_model = getattr(plugin_cls, "get_config_model", None)
    if callable(get_model):  # pragma: no cover
        model_cls = get_model()
        if model_cls is None:
            validated: dict = cfg
        else:
            # BasePlugin consumes some config keys for every plugin (see
            # BasePlugin.BASE_CONFIG_KEYS); strict typed models that don't
            # declare them would reject BasePlugin-level config. Pop the
            # undeclared base keys and re-attach them after validation,
            # the same treatment "logging" gets above.
            base_keys = frozenset(getattr(plugin_cls, "BASE_CONFIG_KEYS", frozenset()))
            declared = set(getattr(model_cls, "model_fields", None) or {})
            passthrough = {k: cfg.pop(k) for k in base_keys if k in cfg and k not in declared}
            try:
                model_instance = model_cls(**cfg)
            except Exception as exc:  # pragma: no cover
                raise ValueError(
                    f"Invalid configuration for plugin {plugin_cls.__name__}: {exc}"
                ) from exc

            validated = cfg
            for attr in ("dict", "model_dump"):
                method = getattr(model_instance, attr, None)
                if callable(method):
                    try:
                        validated = dict(method())
                        break
                    except Exception:  # pragma: no cover
                        continue
            else:  # pragma: no cover
                try:
                    validated = dict(model_instance)
                except Exception:
                    validated = cfg

            if passthrough:
                validated.update(passthrough)

        if logging_cfg is not None and "logging" not in validated:
            validated["logging"] = logging_cfg
        return validated

    get_schema = getattr(plugin_cls, "get_config_schema", None)
    if callable(get_schema):  # pragma: no cover
        schema = get_schema()
        if schema is None:
            validated_schema_cfg = cfg
        else:
            try:
                from jsonschema import validate as _js_validate  # type: ignore

                _js_validate(instance=cfg, schema=schema)
                validated_schema_cfg = cfg
            except Exception as exc:
                raise ValueError(
                    f"Invalid configuration for plugin {plugin_cls.__name__}: {exc}"
                ) from exc

        if logging_cfg is not None and "logging" not in validated_schema_cfg:
            validated_schema_cfg["logging"] = logging_cfg
        return validated_schema_cfg

    if logging_cfg is not None and "logging" not in cfg:
        cfg["logging"] = logging_cfg
    return cfg


def _derive_plugin_instance_name(
    *,
    plugin_cls: type[BasePlugin],
    module_path: str,
    explicit_name: object | None,
    used_names: set[str],
) -> str:
    """Brief: Compute a stable, unique plugin instance name with auto-suffixing.

    Inputs:
      - plugin_cls: Resolved BasePlugin subclass.
      - module_path: Original module/alias text from the configuration.
      - explicit_name: Optional explicit name from the config entry.
      - used_names: Set of names already assigned to earlier plugin instances.

    Outputs:
      - str: Unique instance name. When explicit_name is non-empty and not
        already present in used_names, it is used as-is. When explicit_name is
        omitted or empty, a base name is derived from the plugin's aliases,
        falling back to the final segment of module_path, and a numeric suffix
        ("2", "3", ...) is appended when needed to avoid collisions.
    """

    # Honor explicit names exactly but keep collisions strict for operator
    # supplied values so configuration mistakes are surfaced early.
    if explicit_name is not None:
        base = str(explicit_name).strip()
        if not base:
            raise ValueError("plugins[]: explicit 'name' must not be empty when provided")
        if base in used_names:
            raise ValueError(
                "Duplicate plugin name '%s'. Each plugin must have a unique name; "
                "set a different 'name' value in plugins[] to disambiguate." % base
            )
        used_names.add(base)
        return base

    # Derived name path: prefer first declared alias, then module basename,
    # then the plugin class name. This keeps defaults stable even if call
    # ordering changes.
    try:
        raw_aliases = list(getattr(plugin_cls, "get_aliases", list)())
    except Exception:
        raw_aliases = []

    aliases = [str(a or "").strip() for a in raw_aliases if str(a or "").strip()]

    # Heuristic: prefer aliases without hyphens/underscores when available so
    # that plugins like DockerHosts default to a short, friendly name such as
    # "docker" instead of "docker-hosts".
    root: str
    if aliases:
        simple_candidates = [a for a in aliases if "-" not in a and "_" not in a]
        if simple_candidates:
            root = simple_candidates[0]
        else:
            root = aliases[0]
    else:
        # Fall back to the last segment of the module path, then the class name.
        module_tail = str(module_path or "").strip().split(".")[-1]
        root = module_tail or getattr(plugin_cls, "__name__", "plugin")

    if not root:
        root = getattr(plugin_cls, "__name__", "plugin")

    # Normalize to a simple, human-friendly identifier.
    base_name = str(root).strip()

    # If unused, take it as-is; otherwise append a numeric suffix starting at 2.
    if base_name not in used_names:
        used_names.add(base_name)
        return base_name

    idx = 2
    while True:
        candidate = f"{base_name}{idx}"
        if candidate not in used_names:
            used_names.add(candidate)
            return candidate
        idx += 1


# Security-critical plugins: modules whose failure to import removes a security
# protection (access control, DNS-rebinding protection, rate limiting) from a
# running server. The fail-closed default for these plugins is to abort startup
# when they cannot be imported (security audit #57); operators can still opt
# out explicitly with abort_on_failure=false, which skips with a loud warning.
# Maps module path -> config-visible aliases (as declared via @plugin_aliases)
# so both alias and dotted-path references are recognized.
_SECURITY_CRITICAL_PLUGINS: dict[str, tuple[str, ...]] = {
    "foghorn.plugins.resolve.access_control": ("acl", "access_control"),
    "foghorn.plugins.resolve.dns_rebinding": (
        "dns_rebinding",
        "no_rebinding",
        "rebinding",
    ),
    "foghorn.plugins.resolve.rate_limit": ("rate_limit", "ratelimit", "rate"),
}


def _is_security_critical_plugin(module_path: object) -> bool:
    """Brief: True when module_path references a security-critical plugin.

    Inputs:
      - module_path: plugins[] type value: a dotted module path (optionally
        with a trailing class name) or a plugin alias.

    Outputs:
      - bool: True for the security-critical modules above (including their
        declared aliases), False otherwise.
    """

    text = str(module_path or "").strip()
    if not text:
        return False
    for modname in _SECURITY_CRITICAL_PLUGINS:
        if text == modname or text.startswith(modname + "."):
            return True
    alias_key = text.lower().replace("-", "_")
    for aliases in _SECURITY_CRITICAL_PLUGINS.values():
        if alias_key in aliases:
            return True
    return False


def load_plugins(plugin_specs: list[dict]) -> list[BasePlugin]:
    """Brief: Load and initialize plugins from config plugin specifications.

    Inputs:
      - plugin_specs: List of plugin specs. Each item is either:
        - str: a dotted module path or short alias, or
        - dict: plugin entry mapping with v2 keys:
            - type: plugin type/alias (maps to discover_plugins/get_plugin_class)
            - id/name: optional identifier for the plugin instance
            - config: plugin-specific configuration mapping
            - enabled: bool (default True). When false, the plugin is skipped.
            - comment: optional human-only string (ignored)
            - hooks.pre_resolve / hooks.post_resolve / hooks.setup:
              per-hook priorities as int or {priority: int}
            - hooks.priority: shorthand setting all three hook priorities

    Outputs:
      - list[BasePlugin]: Initialized plugin instances.

    Notes:
      - `Comment` is rejected; use `comment`.
      - Each plugin instance must have a unique name. When a config entry omits
        `name` and `id`, a name derived from the plugin's primary alias (or
        module basename) is used and a numeric suffix ("2", "3", ...) is
        appended when needed to avoid collisions.
      - Import failures skip the plugin by default, but security-critical
        plugins (see _SECURITY_CRITICAL_PLUGINS) fail closed: their import
        failure aborts startup unless the plugin config explicitly sets
        abort_on_failure=false.
    """

    alias_registry = discover_plugins()
    plugins: list[BasePlugin] = []
    seen_names: set[str] = set()

    for spec in plugin_specs or []:
        module_path: str | None
        plugin_name: object | None
        raw_config: dict[str, Any]

        spec_enabled: object | None = None

        # Hooks shorthands (preferred):
        # - hooks.pre_resolve: <int> or {priority: <int>}
        # - hooks.post_resolve: <int> or {priority: <int>}
        # - hooks.priority: <int> sets pre/post/setup priorities
        hooks_priority: object | None = None
        hooks_pre: object | None = None
        hooks_post: object | None = None
        hooks_setup: object | None = None

        if isinstance(spec, str):
            module_path = spec
            plugin_name = None
            raw_config = {}
        elif isinstance(spec, dict):
            if "module" in spec:
                raise ValueError("plugins[]: 'module' is no longer supported; use 'type'")

            module_path = spec.get("type")
            # Prefer explicit "name" when provided; otherwise fall back to the
            # v2 "id" field so operator-assigned instance IDs become the
            # human-visible plugin names.
            plugin_name = spec.get("name") or spec.get("id")

            # Hooks are the preferred way to set per-hook priorities.
            hooks_obj = spec.get("hooks")
            if isinstance(hooks_obj, dict):
                hooks_priority = hooks_obj.get("priority")

                pre_obj = hooks_obj.get("pre_resolve")
                if isinstance(pre_obj, dict):
                    hooks_pre = pre_obj.get("priority")
                elif pre_obj is not None:
                    hooks_pre = pre_obj

                post_obj = hooks_obj.get("post_resolve")
                if isinstance(post_obj, dict):
                    hooks_post = post_obj.get("priority")
                elif post_obj is not None:
                    hooks_post = post_obj

                setup_obj = hooks_obj.get("setup")
                if isinstance(setup_obj, dict):
                    hooks_setup = setup_obj.get("priority")
                elif setup_obj is not None:
                    hooks_setup = setup_obj

            for legacy_key in (
                "priority",
                "pre_priority",
                "post_priority",
                "setup_priority",
            ):
                if legacy_key in spec:
                    raise ValueError(
                        f"plugins[]: '{legacy_key}' is no longer supported; use hooks.* priorities"
                    )
            spec_enabled = spec.get("enabled")

            if "Comment" in spec:
                raise ValueError("plugins[]: use 'comment' (lowercase) rather than 'Comment'")
            _ = spec.get("comment")

            cfg_obj = spec.get("config", {})
            raw_config = cfg_obj if isinstance(cfg_obj, dict) else {}
        else:
            continue

        if not module_path:
            continue

        cfg_enabled = raw_config.get("enabled")
        for legacy_key in (
            "priority",
            "pre_priority",
            "post_priority",
            "setup_priority",
        ):
            if legacy_key in raw_config:
                raise ValueError(
                    f"plugins[].config: '{legacy_key}' is no longer supported; use hooks.* priorities"
                )
        if "Comment" in raw_config:
            raise ValueError("plugins[].config: use 'comment' (lowercase) rather than 'Comment'")
        _ = raw_config.get("comment")

        enabled_obj = cfg_enabled if cfg_enabled is not None else spec_enabled
        if enabled_obj is None:
            enabled_obj = True
        if not bool(enabled_obj):
            continue

        # Hooks are encouraged as the default priority mechanism.
        pre_priority: object | None = None
        post_priority: object | None = None
        setup_priority: object | None = None

        # 1) Hook-specific priorities (preferred; take precedence).
        if hooks_priority is not None:
            pre_priority = hooks_priority
            post_priority = hooks_priority
            setup_priority = hooks_priority
        if hooks_pre is not None:
            pre_priority = hooks_pre
        if hooks_post is not None:
            post_priority = hooks_post
        if hooks_setup is not None:
            setup_priority = hooks_setup

        plugin_specific_config = dict(raw_config)

        # Resolve plugin class eagerly so we can derive a stable, human-friendly
        # instance name when the config omits "name". The effective instance
        # name is used for logging, statistics, and HTTP routing.
        #
        # In minimal/headless builds, optional plugin dependencies may be absent.
        # Ordinary plugins skip on import failure unless the plugin config
        # explicitly sets abort_on_failure=true; security-critical plugins fail
        # closed instead (their default is abort_on_failure=true) so a security
        # protection can never vanish silently (security audit #57).
        security_critical = _is_security_critical_plugin(module_path)
        import_abort_on_failure = bool(raw_config.get("abort_on_failure", security_critical))
        try:
            plugin_cls = get_plugin_class(module_path, alias_registry)
        except Exception as exc:
            log = logging.getLogger("foghorn.config.plugins")
            if import_abort_on_failure:
                if security_critical:
                    raise RuntimeError(
                        f"Failed to load security-critical plugin {module_path!r} "
                        "(import failure is fatal by default for security plugins; "
                        f"set abort_on_failure=false to skip): {exc}"
                    ) from exc
                raise RuntimeError(
                    f"Failed to load plugin {module_path!r} with abort_on_failure=true: {exc}"
                ) from exc
            if security_critical:
                log.warning(
                    "Skipping SECURITY-CRITICAL plugin %s because it could not be "
                    "imported (%s). The security protections it provides (access "
                    "control, DNS-rebinding protection, rate limiting) will be "
                    "ABSENT. Set abort_on_failure=true to make this fatal.",
                    module_path,
                    exc,
                )
            else:
                log.warning(
                    "Skipping plugin %s because it could not be imported (%s). "
                    "Set abort_on_failure=true to make this fatal.",
                    module_path,
                    exc,
                )
            continue

        effective_name = _derive_plugin_instance_name(
            plugin_cls=plugin_cls,
            module_path=module_path,
            explicit_name=plugin_name,
            used_names=seen_names,
        )

        # Optional profile presets (e.g., config.profile: "lan") are merged
        # before typed config validation so model defaults do not mask profile
        # values. Explicit config keys still override profile values.
        profile_name = str(plugin_specific_config.get("profile", "") or "").strip()
        if profile_name:
            try:
                plugin_aliases = list(getattr(plugin_cls, "get_aliases", list)())
            except Exception:
                plugin_aliases = []
            profile_plugin_type = ""
            for alias in plugin_aliases:
                alias_text = str(alias or "").strip()
                if alias_text:
                    profile_plugin_type = alias_text
                    break
            if not profile_plugin_type:
                profile_plugin_type = (
                    str(getattr(plugin_cls, "__module__", "") or "").split(".")[-1].strip()
                )
            if not profile_plugin_type:
                profile_plugin_type = str(module_path)
            plugin_specific_config = resolve_plugin_profile(
                plugin_type=profile_plugin_type,
                profile_name=profile_name,
                explicit_cfg=plugin_specific_config,
                profiles_files=[],
                abort_on_failure=bool(plugin_specific_config.get("abort_on_failure", False)),
            )

        # Per-plugin cache selection.
        cache_cfg = plugin_specific_config.pop("cache", None)

        for k in (
            "enabled",
            "comment",
        ):
            plugin_specific_config.pop(k, None)

        validated_config = _validate_plugin_config(plugin_cls, plugin_specific_config)

        # Resolve cache instance and inject into plugin configuration.
        try:
            from foghorn.plugins.resolve import base as plugin_base

            global_cache = getattr(plugin_base, "DNS_CACHE", None)
        except Exception:  # pragma: nocover defensive: import failure falls back to no global cache
            global_cache = None

        cache_instance = global_cache
        if cache_cfg is not None:
            try:
                cache_instance = load_cache_plugin(cache_cfg)
            except Exception as exc:
                raise ValueError(
                    f"Invalid cache configuration for plugin {module_path}: {exc}"
                ) from exc

        if cache_instance is not None:
            validated_config["cache"] = cache_instance

        if pre_priority is not None:
            validated_config["pre_priority"] = pre_priority
        if post_priority is not None:
            validated_config["post_priority"] = post_priority
        if setup_priority is not None:
            validated_config["setup_priority"] = setup_priority

        # Always pass the effective instance name into the plugin constructor so
        # BasePlugin.name is stable and unique, even when config omits name.
        plugin = plugin_cls(name=effective_name, **validated_config)
        plugins.append(plugin)

    return plugins
