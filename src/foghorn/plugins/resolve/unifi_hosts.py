"""UnifiHosts plugin: resolve client/device hostnames via UniFi Network API.

Brief:
  - Polls one or more UniFi Network Integration API endpoints (local console or
    Site Manager cloud connector) and builds in-memory A/AAAA/PTR (+ optional
    TXT) maps from connected clients and adopted devices.
  - Auth is X-API-KEY only (no legacy cookie/CSRF session API).
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import os
import re
import ssl
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

from pydantic import BaseModel, ConfigDict, Field, model_validator

from foghorn.plugins.resolve.base import (
    AdminPageSpec,
    plugin_aliases,
)
from foghorn.plugins.resolve.hosts_common import (
    DynamicHostsPlugin,
    apply_address_limit,
    build_hosts_admin_descriptor,
    discovery_owner,
    get_sni_session,
    hosts_admin_page_base_title,
    ip_passes_cidr_filters,
    is_valid_dns_hostname,
    normalize_publishable_hostname,
    normalize_suffix,
    note_insecure_tls,
    parse_cidr_list,
    parse_str_list,
    resolve_plugin_tls_path,
    sanitize_txt_chunk,
)
from foghorn.utils import condition_logging as condition_log
from foghorn.utils.type_coercion import as_int, as_list

logger = logging.getLogger(__name__)

# Strip characters that UniFi free-text names often include (MAC tails, etc.).
_NON_DNS_RE = re.compile(r"[^a-z0-9._-]+")
_MULTI_DOT_RE = re.compile(r"\.{2,}")
_MAC_RE = re.compile(r"[^0-9a-f]", re.IGNORECASE)
# Trailing full/partial MAC: 2–6 colon/dash octets, or bare 12-hex; optional parens.
_TRAILING_MAC_RE = re.compile(
    r"(?:\s*\(\s*|[\s._-]+)"
    r"(?:(?:[0-9a-f]{1,2}[:\-]){1,5}[0-9a-f]{1,2}|[0-9a-f]{12})"
    r"\s*\)?\s*$",
    re.IGNORECASE,
)
# Entire name is only a MAC (full with separators or 12 hex).
_PURE_MAC_RE = re.compile(
    r"^(?:(?:[0-9a-f]{1,2}[:\-]){5}[0-9a-f]{1,2}|[0-9a-f]{12})$",
    re.IGNORECASE,
)

_INTEGRATION_SUFFIX = "/proxy/network/integration"

# Nested ``tls`` block option keys for endpoints: the same standard shape as
# the MySQL/PostgreSQL backend tls blocks (foghorn.plugins.mysql_tls /
# postgres_tls). ``allow_insecure`` is deliberately not part of this block:
# ``verify: false`` is UniFi's explicit insecure opt-in (encryption stays on,
# certificate checking is skipped).
_TLS_OPTION_KEYS: frozenset[str] = frozenset(
    {
        "verify",
        "ca_file",
        "cert_file",
        "key_file",
        "verify_identity",
        "tls_name",
    }
)
_TLS_PATH_FIELDS: tuple[str, ...] = ("ca_file", "cert_file", "key_file")

# Endpoint-level flat TLS knobs from before the nested tls block. They are
# removed; an endpoint config still carrying any of them fails closed with a
# clear pointer to the block (a silent ignore would flip verify back on).
_LEGACY_TLS_KEYS: frozenset[str] = frozenset(
    {
        "verify_tls",
        "tls_verify",
        "tls_ca",
        "ca_cert",
        "tls_server_name",
        "tls_name",
        "server_name",
    }
)


def _resolve_tls_file(raw: object, *, field: str, location: str) -> str:
    """Brief: Validate and resolve one TLS file path from an endpoint tls block.

    Inputs:
      - raw: Candidate value for ca_file/cert_file/key_file.
      - field: Config field name used in error messages.
      - location: Endpoint label prefix used in error messages.

    Outputs:
      - str: Resolved path with existence and readability checked.

    Raises:
      - ValueError: When the value is not a non-empty string, or the file is
        missing, not a regular file, or not readable.
    """

    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(
            f"{location}: tls.{field} must be a non-empty file path string, "
            f"got {type(raw).__name__}"
        )
    path = resolve_plugin_tls_path(raw.strip())
    if not os.path.exists(path):
        raise ValueError(f"{location}: tls.{field} file {path!r} does not exist")
    if not os.path.isfile(path):
        raise ValueError(f"{location}: tls.{field} file {path!r} is not a regular file")
    try:
        with open(path, "rb"):
            pass
    except OSError as exc:
        raise ValueError(f"{location}: tls.{field} file {path!r} is not readable: {exc}") from exc
    return path


def _validate_tls_material(tls: dict[str, Any], *, location: str) -> None:
    """Brief: Verify PEM content of the configured endpoint TLS files.

    Inputs:
      - tls: Parsed tls mapping with resolved paths.
      - location: Endpoint label prefix used in error messages.

    Outputs:
      - None.

    Raises:
      - ValueError: When ca_file is not a parseable PEM certificate bundle, or
        cert_file/key_file do not form a loadable client certificate pair.
        Mismatched keys and passphrase-encrypted keys fail the same way (the
        client cannot prompt for a passphrase either).
    """

    ca_file = tls.get("ca_file")
    if ca_file:
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=str(ca_file))
        except (ssl.SSLError, ValueError, OSError) as exc:
            raise ValueError(
                f"{location}: tls.ca_file file {ca_file!r} is not a valid PEM "
                f"certificate bundle: {exc}"
            ) from exc

    cert_file = tls.get("cert_file")
    key_file = tls.get("key_file")
    if cert_file and key_file:
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(
                certfile=str(cert_file), keyfile=str(key_file)
            )
        except (ssl.SSLError, ValueError, OSError) as exc:
            raise ValueError(
                f"{location}: tls.cert_file/tls.key_file do not form a valid "
                f"PEM client certificate pair: {exc}"
            ) from exc


def _parse_endpoint_tls(raw: object, *, location: str) -> dict[str, Any]:
    """Brief: Validate and normalize the nested ``tls`` block of one endpoint.

    Inputs:
      - raw: Raw ``tls`` mapping from the endpoint config (the only TLS
        mechanism; legacy flat knobs are rejected by the caller).
      - location: Endpoint label prefix used in error and warning messages.

    Outputs:
      - dict: Mapping with verify, verify_identity, tls_name (when set), and
        ca_file/cert_file/key_file (resolved paths or absent).

    Raises:
      - ValueError: When tls is not a mapping, contains unknown keys, has
        non-bool flags, provides only one of cert_file/key_file, names a
        missing/unreadable file, or names content that is not valid PEM.

    Notes:
      - ``verify_identity`` defaults to the value of ``verify``. The HTTP
        client verifies the certificate and its hostname in one step, so an
        explicit ``verify_identity`` that contradicts ``verify`` is ignored
        with a warning in either direction.
      - ``tls_name`` is the hostname to verify the certificate against (and
        send as SNI) instead of the connect host; honored only when
        ``verify_identity`` is true.
      - PEM contents are validated at parse time so bad material fails at
        startup, not at first request.
    """

    if not isinstance(raw, dict):
        raise ValueError(
            f"{location}: tls must be a mapping with optional keys "
            "verify, ca_file, cert_file, key_file, verify_identity, tls_name"
        )

    unknown = sorted(str(key) for key in raw if key not in _TLS_OPTION_KEYS)
    if unknown:
        raise ValueError(
            f"{location}: unknown tls option(s): {', '.join(unknown)}; "
            "allowed keys are verify, ca_file, cert_file, key_file, "
            "verify_identity, tls_name"
        )

    verify_raw = raw.get("verify", True)
    if not isinstance(verify_raw, bool):
        raise ValueError(
            f"{location}: tls.verify must be true or false, got {type(verify_raw).__name__}"
        )
    verify_identity_raw = raw.get("verify_identity", None)
    if verify_identity_raw is not None and not isinstance(verify_identity_raw, bool):
        raise ValueError(
            f"{location}: tls.verify_identity must be true or false, "
            f"got {type(verify_identity_raw).__name__}"
        )

    if verify_identity_raw is None:
        # Default: hostname verification follows certificate verification.
        verify_identity = bool(verify_raw)
    else:
        verify_identity = bool(verify_identity_raw)
        if verify_identity and not verify_raw:
            logger.warning(
                "%s: tls.verify_identity is ignored because tls.verify is false "
                "(no certificate checking happens when verification is off)",
                location,
            )
            verify_identity = False
        elif not verify_identity and verify_raw:
            # requests verifies the CA and the certificate hostname in a
            # single step; there is no CA-only mode, so hostname checking
            # stays enabled.
            logger.warning(
                "%s: tls.verify_identity is false but tls.verify is true; the "
                "HTTP client always verifies the certificate hostname, so "
                "hostname verification stays enabled",
                location,
            )

    tls_name_raw = raw.get("tls_name")
    tls_name: str | None = None
    if tls_name_raw is not None:
        if not isinstance(tls_name_raw, str):
            raise ValueError(
                f"{location}: tls.tls_name must be a hostname string, got "
                f"{type(tls_name_raw).__name__}"
            )
        tls_name = tls_name_raw.strip()
        if not tls_name:
            raise ValueError(f"{location}: tls.tls_name must be a non-empty hostname")

    tls: dict[str, Any] = {"verify": verify_raw, "verify_identity": verify_identity}
    if tls_name is not None:
        tls["tls_name"] = tls_name
    for field in _TLS_PATH_FIELDS:
        value = raw.get(field)
        if value is None:
            continue
        tls[field] = _resolve_tls_file(value, field=field, location=location)

    if bool(tls.get("cert_file")) != bool(tls.get("key_file")):
        raise ValueError(
            f"{location}: tls.cert_file and tls.key_file must be set together "
            "(client certificate authentication requires both certificate and key)"
        )

    _validate_tls_material(tls, location=location)

    if tls.get("ca_file") and not verify_raw:
        logger.warning(
            "%s: tls.ca_file is set but tls.verify is false; the CA bundle is "
            "unused because certificate verification is disabled",
            location,
        )
    if tls_name is not None and not verify_identity:
        logger.warning(
            "%s: tls.tls_name is set but hostname verification is disabled "
            "(tls.verify_identity is false); tls_name has no effect",
            location,
        )

    return tls


class UnifiEndpointTlsConfig(BaseModel):
    """Brief: Nested standard TLS block for one UniFi endpoint.

    Inputs:
      - verify / ca_file / cert_file / key_file / verify_identity / tls_name.

    Outputs:
      - UnifiEndpointTlsConfig model (strict: unknown keys are rejected).
    """

    model_config = ConfigDict(extra="forbid")

    verify: bool = Field(
        default=True,
        description="Verify the console TLS certificate; false disables checking.",
    )
    ca_file: str | None = Field(default=None, description="Optional CA bundle path used to verify.")
    cert_file: str | None = Field(
        default=None, description="Optional mTLS client certificate path."
    )
    key_file: str | None = Field(default=None, description="Optional mTLS client key path.")
    verify_identity: bool | None = Field(
        default=None,
        description="Hostname-verification toggle; defaults to verify.",
    )
    tls_name: str | None = Field(
        default=None,
        description="Hostname the certificate is verified against (sent as SNI).",
    )


class UnifiEndpointConfig(BaseModel):
    """Brief: Per-endpoint UniFi Network Integration API settings.

    Inputs:
      - url: Console origin (https://udm.lan) or full integration base URL.
      - api_key: Integration / Site Manager API key (string or secret ref);
        token / token_secret are accepted aliases.
      - console_id: Optional; when set with a bare api.ui.com host, builds the
        cloud connector path.
      - tls: Optional nested standard TLS block (UnifiEndpointTlsConfig) — the
        only TLS mechanism; strict, unknown keys are rejected. When unset,
        certificates are verified against the connect host (default). The
        legacy flat knobs (verify_tls, tls_verify, tls_ca, ca_cert,
        tls_server_name, tls_name, server_name) are removed and fail closed.
      - use_ipv4 / use_ipv6: Optional host IP overrides for all published names.
      - ttl / suffix / reload_interval_second: Per-endpoint overrides.
      - site_ids: Optional site UUID allowlist for this endpoint.

    Outputs:
      - UnifiEndpointConfig instance (strict: unknown keys are rejected).
    """

    model_config = ConfigDict(extra="forbid")

    url: str
    api_key: str | dict[str, object] | None = None
    token: str | dict[str, object] | None = None
    token_secret: str | dict[str, object] | None = None
    console_id: str | None = None
    tls: UnifiEndpointTlsConfig | None = None
    use_ipv4: str | None = None
    use_ipv6: str | None = None
    ttl: int | None = Field(default=None, ge=0)
    suffix: str | None = None
    reload_interval_second: float | None = Field(default=None, ge=0)
    site_ids: list[str] = Field(default_factory=list)
    id: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _reject_legacy_tls_knobs(cls, data: Any) -> Any:
        """Brief: Fail closed on removed legacy flat TLS knobs.

        Inputs:
          - data: Raw endpoint mapping (or other value).
        Outputs:
          - The mapping unchanged, or raises when a legacy knob is present.

        Raises:
          - ValueError: When the endpoint still carries a removed legacy flat
            TLS knob (verify_tls, tls_verify, tls_ca, ca_cert, tls_server_name,
            tls_name, server_name). A nested ``tls.tls_name`` is not affected.
        """

        if isinstance(data, dict):
            legacy = sorted(str(key) for key in data if key in _LEGACY_TLS_KEYS)
            if legacy:
                raise ValueError(
                    f"legacy TLS knobs are removed ({', '.join(legacy)}); use the "
                    "nested tls block (verify, ca_file, cert_file, key_file, "
                    "verify_identity, tls_name)"
                )
        return data


class UnifiHostsConfig(BaseModel):
    """Brief: Typed configuration for UnifiHosts.

    Inputs:
      - endpoints: UniFi API endpoints (failover order).
      - ttl / reload_interval_second: Defaults for answers and polling.
      - include_clients / include_devices: Resource kinds to publish (bool shortcuts).
      - include_kinds / exclude_kinds: client/device kind filters (overrides bools when set).
      - include_types / exclude_types: Client connection types (wired, wireless, vpn, …).
      - device_states / include_states / exclude_states: Device (and optional client) state filters.
      - site_ids / site_names / exclude_site_*: Site filters after listing sites.
      - include_names / exclude_names: DHCP/display name globs (case-insensitive).
      - include_macs / exclude_macs: MAC allow/block (colon-insensitive).
      - include_networks / exclude_networks: Network name or id filters.
      - include_vlans / exclude_vlans: VLAN id filters (matched via networks inventory).
      - filter: Optional server-side Integration filter DSL string.
      - publish_mac: Publish host-<mac> aliases when true.
      - strip_mac_suffix: Drop trailing full/partial MAC tails from names (default True).
      - include_cidrs / exclude_cidrs / address_limit: Address filters.
      - discovery / expose_txt_in_additional / suffix: Shared DynamicHosts options.

    Outputs:
      - UnifiHostsConfig instance.
    """

    endpoints: list[UnifiEndpointConfig] = Field(default_factory=list)
    ttl: int = Field(default=60, ge=0)
    reload_interval_second: float = Field(default=120.0, ge=0)
    include_clients: bool = True
    include_devices: bool = True
    include_kinds: list[str] = Field(default_factory=list)
    exclude_kinds: list[str] = Field(default_factory=list)
    include_types: list[str] = Field(default_factory=list)
    exclude_types: list[str] = Field(default_factory=list)
    device_states: list[str] = Field(default_factory=lambda: ["ONLINE"])
    include_states: list[str] = Field(default_factory=list)
    exclude_states: list[str] = Field(default_factory=list)
    site_ids: list[str] = Field(default_factory=list)
    site_names: list[str] = Field(default_factory=list)
    exclude_site_ids: list[str] = Field(default_factory=list)
    exclude_site_names: list[str] = Field(default_factory=list)
    include_names: list[str] = Field(default_factory=list)
    exclude_names: list[str] = Field(default_factory=list)
    include_macs: list[str] = Field(default_factory=list)
    exclude_macs: list[str] = Field(default_factory=list)
    include_networks: list[str] = Field(default_factory=list)
    exclude_networks: list[str] = Field(default_factory=list)
    include_vlans: list[str | int] = Field(default_factory=list)
    exclude_vlans: list[str | int] = Field(default_factory=list)
    filter: str | None = None
    publish_mac: bool = False
    strip_mac_suffix: bool = True
    include_cidrs: list[str] = Field(default_factory=list)
    exclude_cidrs: list[str] = Field(default_factory=list)
    address_limit: int = Field(default=0, ge=0)
    discovery: bool = False
    expose_txt_in_additional: bool = False
    suffix: str | None = None

    model_config = ConfigDict(extra="allow")


def normalize_integration_base_url(
    url: str,
    *,
    console_id: str | None = None,
) -> str:
    """Brief: Normalize a console or integration URL to the Integration API root.

    Inputs:
      - url: Bare origin (https://udm.lan), partial path, or full integration root.
      - console_id: Optional Site Manager console id when url is api.ui.com.

    Outputs:
      - Base URL ending at .../proxy/network/integration (no trailing slash,
        no /v1). Paths under /v1 are appended by the client.

    Example:
      normalize_integration_base_url("https://udm.lan")
        -> "https://udm.lan/proxy/network/integration"
      normalize_integration_base_url(
          "https://api.ui.com", console_id="ABC"
        ) -> "https://api.ui.com/v1/connector/consoles/ABC/proxy/network/integration"
    """

    text = str(url or "").strip()
    if not text:
        return ""
    if not text.startswith(("http://", "https://")):
        text = "https://" + text
    parsed = urlparse(text)
    path = (parsed.path or "").rstrip("/")

    # Already a full integration root (with or without /v1).
    if "/proxy/network/integration" in path:
        # Drop trailing /v1 so client can join v1/... consistently.
        path = path.removesuffix("/v1")
        base = urlunparse((parsed.scheme, parsed.netloc, path.rstrip("/"), "", "", ""))
        return base.rstrip("/")

    # Cloud Site Manager host + console_id → connector path.
    host = (parsed.netloc or "").lower()
    cid = str(console_id or "").strip()
    if cid and ("api.ui.com" in host or host.endswith("ui.com")):
        path = f"/v1/connector/consoles/{cid}{_INTEGRATION_SUFFIX}"
        base = urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))
        return base.rstrip("/")

    # Bare console origin (or other path): append integration mount.
    path = (path or "") + _INTEGRATION_SUFFIX
    # Collapse accidental double slashes in path only.
    while "//" in path:
        path = path.replace("//", "/")
    base = urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))
    return base.rstrip("/")


def strip_trailing_mac_suffix(raw: object) -> str:
    """Brief: Remove trailing full/partial MAC-like suffixes from a UniFi name.

    Inputs:
      - raw: Free-text client/device name (may end with MAC octets).

    Outputs:
      - Name with trailing MAC tails removed; may be empty when the whole
        name was a MAC. Non-MAC trailing tokens (e.g. room-101) are kept.

    Example:
      strip_trailing_mac_suffix("Ryan's Laptop 00:FF") -> "Ryan's Laptop"
      strip_trailing_mac_suffix("Cam (aa:bb:cc:dd:ee:ff)") -> "Cam"
      strip_trailing_mac_suffix("nas-aabbccddeeff") -> "nas"
    """

    text = str(raw or "").strip()
    if not text:
        return ""
    if _PURE_MAC_RE.match(text):
        return ""
    # Loop so nested/repeated tails (e.g. name + partial + full) collapse.
    for _ in range(4):
        updated = _TRAILING_MAC_RE.sub("", text).strip(" 	.-_")
        if updated == text:
            break
        text = updated
        if not text or _PURE_MAC_RE.match(text):
            return ""
    return text.strip()


def sanitize_unifi_name(raw: object, *, strip_mac_suffix: bool = True) -> str:
    """Brief: Turn a UniFi free-text name into a publishable DNS hostname.

    Inputs:
      - raw: Client/device name from the API (may include spaces, MAC tails).
      - strip_mac_suffix: When True (default), drop trailing full/partial MAC
        suffixes before sanitizing.

    Outputs:
      - Normalized hostname suitable for is_valid_dns_hostname, or "".

    Example:
      sanitize_unifi_name("Ryan's Laptop 00:FF") -> "ryan-s-laptop"
      sanitize_unifi_name("Ryan's Laptop 00:FF", strip_mac_suffix=False)
        -> "ryan-s-laptop-00-ff"
    """

    text = str(raw or "").strip()
    if strip_mac_suffix:
        text = strip_trailing_mac_suffix(text)
    text = text.lower()
    if not text:
        return ""
    # Prefer shared normalizer first (underscore → hyphen, strip dots).
    candidate = normalize_publishable_hostname(text)
    if candidate and is_valid_dns_hostname(candidate):
        return candidate
    # Aggressive cleanup for free-text UniFi labels.
    cleaned = _NON_DNS_RE.sub("-", text)
    cleaned = cleaned.replace("_", "-")
    cleaned = _MULTI_DOT_RE.sub(".", cleaned)
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    cleaned = cleaned.strip(".-")
    candidate = normalize_publishable_hostname(cleaned)
    if candidate and is_valid_dns_hostname(candidate):
        return candidate
    # Last resort: first label only after cleanup.
    first = cleaned.split(".", 1)[0].strip("-")
    if first and is_valid_dns_hostname(first):
        return first
    return ""


def mac_to_host_alias(mac: object) -> str:
    """Brief: Build a host-<hex> alias from a MAC address.

    Inputs:
      - mac: MAC string (colon/dash/plain).

    Outputs:
      - \"host-<12 hex chars>\" or \"\" when MAC is unusable.
    """

    hex_only = _MAC_RE.sub("", str(mac or "")).lower()
    if len(hex_only) < 12:
        return ""
    hex_only = hex_only[:12]
    if any(c not in "0123456789abcdef" for c in hex_only):
        return ""
    return f"host-{hex_only}"


def normalize_mac_key(mac: object) -> str:
    """Brief: Normalize a MAC to lowercase hex-only for comparisons.

    Inputs:
      - mac: MAC string with optional separators.
    Outputs:
      - Hex-only lowercase string (may be empty).
    """

    return _MAC_RE.sub("", str(mac or "")).lower()


def glob_list_match(value: str, patterns: list[str]) -> bool:
    """Brief: Case-insensitive fnmatch any-of against patterns.

    Inputs:
      - value: Candidate string.
      - patterns: Glob patterns (already lowercased preferred).
    Outputs:
      - True when patterns empty is NOT implied — caller checks emptiness.
        Returns True if any pattern matches value.
    """

    text = str(value or "").strip().lower()
    for pat in patterns:
        p = str(pat or "").strip().lower()
        if not p:
            continue
        if fnmatch.fnmatchcase(text, p):
            return True
    return False


class _UnifiClient:
    """Brief: Thin UniFi Network Integration API client (X-API-KEY).

    Inputs:
      - base_url, api_key, TLS settings from endpoint config.
      - label: Optional operator-facing label (endpoint id) for the
        insecure-TLS notice; falls back to base_url when unset.

    Outputs:
      - JSON helpers via get_json() / list_paginated().
    """

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        verify: bool | str,
        tls_server_name: str | None = None,
        cert: tuple[str, str] | None = None,
        timeout: float = 15.0,
        page_limit: int = 200,
        label: str | None = None,
    ) -> None:
        root = str(base_url or "").rstrip("/") + "/"
        self.base_url = root
        self.api_key = str(api_key or "").strip()
        self.verify = verify
        self.timeout = timeout
        self.page_limit = max(1, min(200, int(page_limit)))
        sni = str(tls_server_name or "").strip() or None
        self.tls_server_name = sni
        self.cert = cert
        self._session = get_sni_session(sni)
        self._session.verify = verify
        if verify is False:
            # Prefer configured endpoint id over the API URL (k8s parity).
            note_insecure_tls(label or self.base_url, log=logger)

    def close(self) -> None:
        """Brief: Close the underlying HTTP session.

        Inputs:
          - None.
        Outputs:
          - None.
        """

        try:
            self._session.close()
        except Exception:
            return

    def get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """Brief: GET an Integration API path and return parsed JSON.

        Inputs:
          - path: Absolute or relative path (e.g. ``v1/sites`` or ``/v1/sites``).
          - params: Optional query parameters.

        Outputs:
          - Parsed JSON body (dict/list/scalar).

        Raises:
          - requests.HTTPError on non-2xx responses.
          - RuntimeError when api_key is missing.
        """

        if not self.api_key:
            raise RuntimeError("UniFi endpoint needs api_key")
        path = str(path or "").lstrip("/")
        if not path.startswith("v1/") and path != "v1":
            path = f"v1/{path}"
        url = urljoin(self.base_url, path)
        headers = {
            "X-API-KEY": self.api_key,
            "Accept": "application/json",
        }
        resp = self._session.get(
            url,
            params=params,
            headers=headers,
            verify=self.verify,
            cert=self.cert,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        if not resp.content:
            return None
        return resp.json()

    def list_paginated(
        self,
        path: str,
        *,
        extra_params: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Brief: Fetch all pages from a list endpoint (offset/limit).

        Inputs:
          - path: List path under the API (e.g. ``sites/{id}/clients``).
          - extra_params: Optional extra query params (e.g. filter).

        Outputs:
          - Flat list of item dicts from successive ``data`` arrays.
        """

        out: list[dict[str, Any]] = []
        offset = 0
        while True:
            params: dict[str, Any] = {
                "offset": offset,
                "limit": self.page_limit,
            }
            if extra_params:
                params.update(extra_params)
            body = self.get_json(path, params=params)
            if not isinstance(body, dict):
                # Some builds may return a bare list.
                if isinstance(body, list):
                    for item in body:
                        if isinstance(item, dict):
                            out.append(item)
                break
            data = body.get("data")
            if not isinstance(data, list):
                data = []
            for item in data:
                if isinstance(item, dict):
                    out.append(item)
            total = body.get("totalCount")
            count = body.get("count", len(data))
            try:
                total_i = int(total) if total is not None else None
            except (TypeError, ValueError):
                total_i = None
            try:
                count_i = int(count)
            except (TypeError, ValueError):
                count_i = len(data)
            offset += max(count_i, 0)
            if not data:
                break
            if total_i is not None and offset >= total_i:
                break
            if count_i < self.page_limit:
                break
            # Safety: avoid infinite loops on broken totalCount.
            if offset > 100_000:
                logger.warning("pagination safety stop at offset=%s for %s", offset, path)
                break
        return out


@plugin_aliases("unifi_hosts", "unifi-hosts", "unifi", "ubiquiti")
class UnifiHosts(DynamicHostsPlugin):
    """Resolve UniFi Network client and device names via the Integration API.

    Brief:
      - setup() connects to configured endpoints, loads site/client/device
        inventory, and builds forward/reverse maps with a background refresher.
      - pre_resolve() answers matching A/AAAA/PTR/TXT queries.
    """

    setup_provides_dns = True
    setup_requires_dns = True
    _condition_rewarn_interval_seconds = 3600.0

    @classmethod
    def get_config_model(cls) -> type[UnifiHostsConfig]:
        """Brief: Return the Pydantic config model for this plugin.

        Inputs:
          - None.
        Outputs:
          - UnifiHostsConfig class.
        """

        return UnifiHostsConfig

    def _reload_maps(self) -> None:
        """Brief: Reload maps from UniFi (DynamicHostsPlugin poller hook).

        Inputs:
          - None.
        Outputs:
          - None.
        """

        self._reload_from_unifi()

    def _accept_ip(self, ip_text: str) -> bool:
        """Brief: Apply usable-IP + include/exclude CIDR filters.

        Inputs:
          - ip_text: Address string.
        Outputs:
          - True when the address should be published.
        """

        return ip_passes_cidr_filters(
            ip_text,
            include_cidrs=getattr(self, "_include_cidrs", None),
            exclude_cidrs=getattr(self, "_exclude_cidrs", None),
        )

    def setup(self) -> None:
        """Brief: Initialize UnifiHosts and build the initial inventory mapping.

        Inputs:
          - Plugin config keys (endpoints, ttl, suffix, filters, …).
        Outputs:
          - None; populates maps and starts the poller when interval > 0.
        """

        ttl_cfg = as_int(self.config.get("ttl", 60))
        self._init_dynamic_hosts_state(default_ttl=60 if ttl_cfg is None else ttl_cfg)
        self._suffix = normalize_suffix(self.config.get("suffix"))
        self._discovery = bool(self.config.get("discovery", False))
        self._expose_txt_in_additional = bool(self.config.get("expose_txt_in_additional", False))
        self._include_clients = bool(self.config.get("include_clients", True))
        self._include_devices = bool(self.config.get("include_devices", True))
        self._publish_mac = bool(self.config.get("publish_mac", False))
        self._strip_mac_suffix = bool(self.config.get("strip_mac_suffix", True))
        self._api_filter = str(self.config.get("filter") or "").strip() or None
        self._include_cidrs = parse_cidr_list(
            self.config.get("include_cidrs"), option_name="include_cidrs"
        )
        self._exclude_cidrs = parse_cidr_list(
            self.config.get("exclude_cidrs"), option_name="exclude_cidrs"
        )
        address_limit_raw = as_int(self.config.get("address_limit", 0))
        if address_limit_raw is None:
            logger.warning(
                "invalid address_limit %r; using 0 (unlimited)",
                self.config.get("address_limit"),
            )
            self._address_limit = 0
        else:
            self._address_limit = max(0, address_limit_raw)

        self._include_kinds = {k for k in parse_str_list(self.config.get("include_kinds")) if k}
        self._exclude_kinds = {k for k in parse_str_list(self.config.get("exclude_kinds")) if k}
        self._include_types = parse_str_list(self.config.get("include_types"))
        self._exclude_types = parse_str_list(self.config.get("exclude_types"))

        # States: include_states wins over legacy device_states when set.
        raw_inc_states = self.config.get("include_states")
        if raw_inc_states is None or raw_inc_states == []:
            raw_states = self.config.get("device_states")
            if raw_states is None:
                state_items = ["ONLINE"]
            elif isinstance(raw_states, str):
                state_items = [raw_states]
            elif isinstance(raw_states, list):
                state_items = [str(x) for x in raw_states]
            else:
                state_items = [str(raw_states)]
            self._include_states = [s.strip().upper() for s in state_items if str(s).strip()] or [
                "ONLINE"
            ]
        else:
            self._include_states = [
                s.upper() for s in parse_str_list(raw_inc_states, lower=False) if s
            ]
        self._exclude_states = {
            s.upper() for s in parse_str_list(self.config.get("exclude_states"), lower=False) if s
        }

        self._site_ids = {
            str(x).strip()
            for x in as_list(self.config.get("site_ids"), "site_ids")
            if str(x).strip()
        }
        self._site_names = {
            str(x).strip().lower()
            for x in as_list(self.config.get("site_names"), "site_names")
            if str(x).strip()
        }
        self._exclude_site_ids = {
            str(x).strip()
            for x in as_list(self.config.get("exclude_site_ids"), "exclude_site_ids")
            if str(x).strip()
        }
        self._exclude_site_names = {
            str(x).strip().lower()
            for x in as_list(self.config.get("exclude_site_names"), "exclude_site_names")
            if str(x).strip()
        }
        self._include_names = parse_str_list(self.config.get("include_names"), lower=False)
        self._exclude_names = parse_str_list(self.config.get("exclude_names"), lower=False)
        self._include_macs = {
            normalize_mac_key(x)
            for x in as_list(self.config.get("include_macs"), "include_macs")
            if normalize_mac_key(x)
        }
        self._exclude_macs = {
            normalize_mac_key(x)
            for x in as_list(self.config.get("exclude_macs"), "exclude_macs")
            if normalize_mac_key(x)
        }
        self._include_networks = parse_str_list(self.config.get("include_networks"), lower=False)
        self._exclude_networks = parse_str_list(self.config.get("exclude_networks"), lower=False)
        self._include_vlans = {
            str(x).strip()
            for x in as_list(self.config.get("include_vlans"), "include_vlans")
            if str(x).strip() != ""
        }
        self._exclude_vlans = {
            str(x).strip()
            for x in as_list(self.config.get("exclude_vlans"), "exclude_vlans")
            if str(x).strip() != ""
        }
        # Need network inventory when VLAN/network filters are configured.
        self._need_networks = bool(
            self._include_networks
            or self._exclude_networks
            or self._include_vlans
            or self._exclude_vlans
        )

        self._endpoints = self._parse_endpoints(self.config.get("endpoints") or [])
        self._hosts_meta: list[dict[str, object]] = []
        self._clients: dict[str, _UnifiClient] = {}
        if self._endpoints:
            logger.info(
                "configured %d endpoint(s); inventory via first healthy console",
                len(self._endpoints),
            )
        else:
            logger.warning("no usable endpoints configured; plugin will stay empty")

        positive = [
            float(ep["interval"]) for ep in self._endpoints if float(ep["interval"]) > 0  # type: ignore[arg-type]
        ]
        if positive:
            self._reload_interval = min(positive)
        else:
            try:
                self._reload_interval = float(
                    self.config.get("reload_interval_second", 120.0) or 0.0  # type: ignore[arg-type]
                )
            except (TypeError, ValueError):
                self._reload_interval = 120.0
            if self._reload_interval < 0:
                self._reload_interval = 0.0

        logger.info("reload interval %.1fs", float(self._reload_interval))
        self._reload_from_unifi()
        self._start_reload_loop(thread_name="UnifiHostsPoller")

    def _parse_endpoints(self, raw_endpoints: object) -> list[dict[str, object]]:
        """Brief: Normalize endpoints list from plugin config.

        Inputs:
          - raw_endpoints: Config endpoints value (usually a list).
        Outputs:
          - List of normalized endpoint dicts (may be empty).
        """

        endpoints_cfg: list[dict[str, object]] = []
        for raw_item in as_list(raw_endpoints):
            if not isinstance(raw_item, dict):
                logger.warning("ignoring non-mapping endpoint %r", raw_item)
                continue
            item = raw_item
            # Legacy flat TLS knobs are removed; an endpoint still carrying
            # any of them fails closed (a silent ignore would flip
            # verification back on or silently unpin the CA).
            legacy = sorted(str(key) for key in item if key in _LEGACY_TLS_KEYS)
            if legacy:
                raise ValueError(
                    f"endpoint {item.get('url')!r}: legacy TLS knobs are removed "
                    f"({', '.join(legacy)}); use the nested tls block "
                    "(verify, ca_file, cert_file, key_file, verify_identity, "
                    "tls_name)"
                )
            url_raw = str(item.get("url") or "").strip()
            if not url_raw:
                logger.warning("endpoint missing url; skipping %r", item)
                continue

            console_id = str(item.get("console_id") or "").strip() or None
            base_url = normalize_integration_base_url(url_raw, console_id=console_id)
            if not base_url:
                logger.warning("endpoint url empty after normalize; skipping %r", item)
                continue

            api_key_raw = item.get("api_key")
            if api_key_raw is None:
                # Allow common aliases.
                api_key_raw = item.get("token") or item.get("token_secret")
            if isinstance(api_key_raw, dict):
                try:
                    from foghorn.plugins.secrets.resolve import resolve_secret_string

                    api_key = resolve_secret_string(
                        api_key_raw, prefer=("token", "secret", "api_key", "key")
                    )
                except Exception:
                    api_key = None
            else:
                api_key = (str(api_key_raw).strip() if api_key_raw is not None else None) or None
            if not api_key:
                logger.warning("endpoint %s needs api_key", base_url)
                continue

            if "reload_interval_second" in item and item.get("reload_interval_second") is not None:
                interval_raw = item.get("reload_interval_second")
            else:
                interval_raw = self.config.get("reload_interval_second", 120.0)
            try:
                interval = float(interval_raw)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                interval = float(
                    self.config.get("reload_interval_second", 120.0) or 120.0  # type: ignore[arg-type]
                )
            if interval < 0:
                interval = 0.0

            host_ipv4 = None
            host_ipv6 = None
            raw_v4 = item.get("use_ipv4")
            if raw_v4:
                try:
                    ip_obj = ipaddress.ip_address(str(raw_v4))
                    if ip_obj.version == 4:
                        host_ipv4 = str(ip_obj)
                    else:
                        logger.warning("use_ipv4=%r is not IPv4", raw_v4)
                except ValueError:
                    logger.warning("invalid use_ipv4 %r", raw_v4)
            raw_v6 = item.get("use_ipv6")
            if raw_v6:
                try:
                    ip_obj = ipaddress.ip_address(str(raw_v6))
                    if ip_obj.version == 6:
                        host_ipv6 = str(ip_obj)
                    else:
                        logger.warning("use_ipv6=%r is not IPv6", raw_v6)
                except ValueError:
                    logger.warning("invalid use_ipv6 %r", raw_v6)

            ttl_override = None
            ttl_raw = item.get("ttl")
            if ttl_raw is not None:
                try:
                    ttl_val = int(ttl_raw)
                    ttl_override = ttl_val if ttl_val >= 0 else None
                except (TypeError, ValueError):
                    logger.warning("invalid ttl %r for %s", ttl_raw, base_url)

            # The nested tls block is the only TLS mechanism (legacy flat
            # knobs are rejected above). Errors raise so bad TLS material
            # fails startup (respecting the plugin's abort_on_failure), not
            # first request.
            tls_raw = item.get("tls")
            tls_block: dict[str, Any] | None = None
            if tls_raw is not None:
                if not isinstance(tls_raw, dict):
                    raise ValueError(
                        f"endpoint {base_url}: tls must be a mapping with "
                        "optional keys verify, ca_file, cert_file, key_file, "
                        "verify_identity, tls_name"
                    )
                tls_block = _parse_endpoint_tls(tls_raw, location=f"endpoint {base_url}")

            verify: bool | str
            cert_pair: tuple[str, str] | None = None
            tls_server_name: str | None = None
            if tls_block is not None:
                if not tls_block["verify"]:
                    verify = False
                elif tls_block.get("ca_file"):
                    verify = tls_block["ca_file"]
                else:
                    verify = True
                tls_server_name = tls_block.get("tls_name")
                if tls_block.get("cert_file"):
                    cert_pair = (
                        str(tls_block["cert_file"]),
                        str(tls_block["key_file"]),
                    )
            else:
                # No tls block: verify the certificate against the connect
                # host (default).
                verify = True
            ep_suffix = normalize_suffix(item.get("suffix")) if item.get("suffix") else ""
            ep_id = str(item.get("id") or "").strip() or None
            ep_site_ids = [str(x).strip() for x in (item.get("site_ids") or []) if str(x).strip()]

            endpoints_cfg.append(
                {
                    "id": ep_id,
                    "url": base_url,
                    "api_key": api_key,
                    "verify": verify,
                    "tls_server_name": tls_server_name,
                    "cert": cert_pair,
                    "interval": interval,
                    "host_ipv4": host_ipv4,
                    "host_ipv6": host_ipv6,
                    "ttl": ttl_override,
                    "suffix": ep_suffix,
                    "site_ids": ep_site_ids,
                }
            )
        return endpoints_cfg

    def _get_client(self, endpoint: dict[str, object]) -> _UnifiClient | None:
        """Brief: Return or create an API client for an endpoint.

        Inputs:
          - endpoint: Normalized endpoint mapping.
        Outputs:
          - _UnifiClient or None on failure.
        """

        label = str(endpoint.get("id") or endpoint.get("url") or "")
        client = self._clients.get(label)
        if client is not None:
            return client
        try:
            client = _UnifiClient(
                base_url=str(endpoint["url"]),
                api_key=str(endpoint["api_key"]),
                verify=endpoint["verify"],  # type: ignore[arg-type]
                tls_server_name=endpoint.get("tls_server_name"),  # type: ignore[arg-type]
                cert=endpoint.get("cert"),  # type: ignore[arg-type]
                label=label,
            )
        except Exception as exc:
            condition_log.note_condition_failure(
                self,
                f"endpoint:{endpoint.get('url')}",
                "failed to create client for %s: %s",
                label,
                exc,
            )
            return None
        self._clients[label] = client
        logger.info("using endpoint %s", label)
        return client

    def _endpoint_label(self, endpoint: dict[str, object]) -> str:
        """Brief: Compact display label for an endpoint.

        Inputs:
          - endpoint: Normalized endpoint mapping.
        Outputs:
          - id when set, else URL host/path tail.
        """

        eid = str(endpoint.get("id") or "").strip()
        if eid:
            return eid
        return str(endpoint.get("url") or "")

    def _split_ip(self, ip_text: str) -> tuple[list[str], list[str]]:
        """Brief: Classify one address string into v4/v6 lists after filters.

        Inputs:
          - ip_text: Address from UniFi ipAddress field.
        Outputs:
          - (ipv4_list, ipv6_list); empty when rejected.
        """

        text = str(ip_text or "").strip()
        if not text or not self._accept_ip(text):
            return [], []
        try:
            ip_obj = ipaddress.ip_address(text)
        except ValueError:
            return [], []
        if ip_obj.version == 4:
            return [text], []
        return [], [text]

    def _names_for_row(
        self,
        *,
        name: str,
        mac: str,
        suffix: str,
    ) -> tuple[str, list[str]]:
        """Brief: Build canonical + alias published DNS names for one row.

        Inputs:
          - name: Sanitized primary hostname (may be empty).
          - mac: Raw MAC for optional host- alias.
          - suffix: Effective DNS suffix (may be empty).

        Outputs:
          - (canonical, names_for_mapping). Empty names when nothing publishable.
        """

        bases: list[str] = []
        strip_mac = bool(getattr(self, "_strip_mac_suffix", True))
        primary = sanitize_unifi_name(name, strip_mac_suffix=strip_mac) if name else ""
        if primary:
            bases.append(primary)
        if self._publish_mac:
            mac_alias = mac_to_host_alias(mac)
            if mac_alias and mac_alias not in bases:
                bases.append(mac_alias)
        if not bases:
            # Recover via MAC when name was unusable and publish_mac is off —
            # still skip unless publish_mac (plan: never bare UUID; MAC only when
            # enabled). Exception: if name empty and publish_mac true, mac already
            # added. Nothing left.
            return "", []

        if suffix:
            names = [f"{b}.{suffix}" for b in bases]
        else:
            names = list(bases)
        # Validate full hostnames after suffix.
        valid = [n for n in names if is_valid_dns_hostname(n)]
        if not valid:
            return "", []
        return valid[0], valid

    def _kind_allowed(self, kind: str) -> bool:
        """Brief: Whether resource kind client/device may be published.

        Inputs:
          - kind: "client" or "device".
        Outputs:
          - True when kind passes include/exclude_kinds and bool shortcuts.
        """

        key = str(kind or "").strip().lower()
        exclude = getattr(self, "_exclude_kinds", None) or set()
        if key in exclude:
            return False
        include = getattr(self, "_include_kinds", None) or set()
        if include:
            return key in include
        if key == "client":
            return bool(getattr(self, "_include_clients", True))
        if key == "device":
            return bool(getattr(self, "_include_devices", True))
        return True

    def _client_type_allowed(self, raw_type: object) -> bool:
        """Brief: Whether a client type passes include/exclude_types.

        Inputs:
          - raw_type: API type string (WIRED, WIRELESS, …).
        Outputs:
          - True when type is allowed.
        """

        key = str(raw_type or "").strip().lower()
        exclude = getattr(self, "_exclude_types", None) or []
        if exclude and key in exclude:
            return False
        allow = getattr(self, "_include_types", None) or []
        if not allow:
            return True
        return key in allow

    def _state_allowed(self, raw_state: object, *, kind: str) -> bool:
        """Brief: Whether a row state passes include/exclude_states.

        Inputs:
          - raw_state: API state string (may be empty for clients).
          - kind: client or device.
        Outputs:
          - True when state is allowed. Empty client state is allowed unless
            exclude_states matches empty (rare).
        """

        key = str(raw_state or "").strip().upper()
        exclude = getattr(self, "_exclude_states", None) or set()
        if key and key in exclude:
            return False
        allow = getattr(self, "_include_states", None) or []
        # Devices historically required ONLINE; clients often have no state.
        if kind == "client" and not key:
            return True
        if not allow:
            return True
        if not key:
            return False
        return key in allow

    def _name_allowed(self, raw_name: object) -> bool:
        """Brief: DHCP/display name include/exclude glob filters.

        Inputs:
          - raw_name: UniFi name field.
        Outputs:
          - True when name is allowed.
        """

        name = str(raw_name or "").strip()
        exclude = getattr(self, "_exclude_names", None) or []
        if exclude and glob_list_match(name, exclude):
            return False
        include = getattr(self, "_include_names", None) or []
        if not include:
            return True
        return glob_list_match(name, include)

    def _mac_allowed(self, mac: object) -> bool:
        """Brief: MAC allow/block filters (separator-insensitive).

        Inputs:
          - mac: Raw MAC string.
        Outputs:
          - True when MAC is allowed. Empty MAC fails only when include_macs set.
        """

        key = normalize_mac_key(mac)
        exclude = getattr(self, "_exclude_macs", None) or set()
        if key and key in exclude:
            return False
        include = getattr(self, "_include_macs", None) or set()
        if not include:
            return True
        return bool(key) and key in include

    def _network_meta_from_row(self, row: dict[str, Any]) -> dict[str, str]:
        """Brief: Best-effort network/vlan fields from a client/device row.

        Inputs:
          - row: Integration API object (may include undocumented extras).
        Outputs:
          - dict with optional keys: network_id, network_name, vlan.
        """

        out: dict[str, str] = {}
        for key in ("networkId", "network_id", "network"):
            val = row.get(key)
            if val is not None and str(val).strip():
                text = str(val).strip()
                # bare network id vs name: store both candidates under id/name.
                if key in ("networkId", "network_id"):
                    out["network_id"] = text
                else:
                    out.setdefault("network_name", text)
                    out.setdefault("network_id", text)
                break
        for key in ("networkName", "network_name", "lan_name"):
            val = row.get(key)
            if val is not None and str(val).strip():
                out["network_name"] = str(val).strip()
                break
        for key in ("vlanId", "vlan_id", "vlan"):
            val = row.get(key)
            if val is not None and str(val).strip() != "":
                out["vlan"] = str(val).strip()
                break
        return out

    def _networks_for_site(self, client: _UnifiClient, site_id: str) -> list[dict[str, str]]:
        """Brief: List site networks as {id,name,vlan} dicts.

        Inputs:
          - client: UniFi API client.
          - site_id: Site UUID.
        Outputs:
          - Normalized network rows (best-effort; empty on failure).
        """

        try:
            raw = client.list_paginated(f"sites/{site_id}/networks")
        except Exception as exc:
            logger.debug("networks list failed for site %s: %s", site_id, exc)
            return []
        out: list[dict[str, str]] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            nid = str(item.get("id") or "").strip()
            name = str(item.get("name") or "").strip()
            vlan = item.get("vlanId")
            if vlan is None:
                vlan = item.get("vlan")
            vlan_s = str(vlan).strip() if vlan is not None and str(vlan).strip() != "" else ""
            if not (nid or name or vlan_s):
                continue
            out.append({"id": nid, "name": name, "vlan": vlan_s})
        return out

    def _network_allowed(
        self,
        *,
        row_meta: dict[str, str],
        networks: list[dict[str, str]],
        ip_text: str,
    ) -> bool:
        """Brief: Apply include/exclude network name/id and VLAN filters.

        Inputs:
          - row_meta: network_id/name/vlan extracted from the row.
          - networks: Site network inventory (may be empty).
          - ip_text: Client/device IP (reserved for future CIDR match).
        Outputs:
          - True when network/vlan filters pass (or none configured).
        """

        _ = ip_text  # reserved; Integration overview has no stable subnet today
        inc_net = getattr(self, "_include_networks", None) or []
        exc_net = getattr(self, "_exclude_networks", None) or []
        inc_vlan = getattr(self, "_include_vlans", None) or set()
        exc_vlan = getattr(self, "_exclude_vlans", None) or set()
        if not (inc_net or exc_net or inc_vlan or exc_vlan):
            return True

        # Resolve row network against inventory by id/name when possible.
        rid = (row_meta.get("network_id") or "").strip()
        rname = (row_meta.get("network_name") or "").strip()
        rvlan = (row_meta.get("vlan") or "").strip()
        matched: list[dict[str, str]] = []
        for net in networks:
            nid = net.get("id") or ""
            nname = net.get("name") or ""
            if rid and rid == nid:
                matched.append(net)
            elif rname and rname.lower() == nname.lower():
                matched.append(net)
        if not matched and (rid or rname or rvlan):
            matched.append({"id": rid, "name": rname, "vlan": rvlan})
        # If filters require network identity but row has none, fail closed on
        # include lists; exclude-only still allows unknown rows.
        if not matched:
            if inc_net or inc_vlan:
                return False
            return True

        def _net_tokens(net: dict[str, str]) -> list[str]:
            return [
                t
                for t in (
                    net.get("id") or "",
                    net.get("name") or "",
                    (net.get("name") or "").lower(),
                )
                if t
            ]

        if exc_net:
            for net in matched:
                for tok in _net_tokens(net):
                    if any(
                        tok.lower() == str(p).strip().lower()
                        or fnmatch.fnmatchcase(tok.lower(), str(p).strip().lower())
                        for p in exc_net
                        if str(p).strip()
                    ):
                        return False
        if exc_vlan:
            for net in matched:
                vlan = (net.get("vlan") or "").strip()
                if vlan and vlan in exc_vlan:
                    return False

        if inc_net:
            ok = False
            for net in matched:
                for tok in _net_tokens(net):
                    if any(
                        tok.lower() == str(p).strip().lower()
                        or fnmatch.fnmatchcase(tok.lower(), str(p).strip().lower())
                        for p in inc_net
                        if str(p).strip()
                    ):
                        ok = True
                        break
                if ok:
                    break
            if not ok:
                return False
        if inc_vlan:
            ok = False
            for net in matched:
                vlan = (net.get("vlan") or "").strip()
                if vlan and vlan in inc_vlan:
                    ok = True
                    break
            if not ok:
                return False
        return True

    def _site_allowed(
        self,
        site: dict[str, Any],
        *,
        endpoint_site_ids: list[str] | None = None,
    ) -> bool:
        """Brief: Whether a site passes plugin and endpoint site filters.

        Inputs:
          - site: Site overview dict with id/name.
          - endpoint_site_ids: Optional per-endpoint UUID allowlist.
        Outputs:
          - True when the site should be inventoried.
        """

        sid = str(site.get("id") or "").strip()
        sname = str(site.get("name") or site.get("internalName") or "").strip().lower()
        ep_ids = {str(x).strip() for x in (endpoint_site_ids or []) if str(x).strip()}
        if ep_ids and sid not in ep_ids:
            return False
        if sid in (getattr(self, "_exclude_site_ids", None) or set()):
            return False
        if sname and sname in (getattr(self, "_exclude_site_names", None) or set()):
            return False
        plugin_ids = getattr(self, "_site_ids", None) or set()
        plugin_names = getattr(self, "_site_names", None) or set()
        if plugin_ids and sid not in plugin_ids:
            return False
        if plugin_names and sname not in plugin_names:
            return False
        return True

    def _format_txt_line(
        self,
        *,
        kind: str,
        canonical: str,
        v4: list[str],
        v6: list[str],
        mac: str,
        row_type: str,
        site_name: str,
        model: str = "",
        state: str = "",
        endpoint_label: str = "",
    ) -> str:
        """Brief: Build a compact TXT summary line for one host.

        Inputs:
          - kind/canonical/addresses/mac/type/site/model/state/endpoint.
        Outputs:
          - Sanitized single TXT character-string.
        """

        parts: list[str] = [f"kind={kind}"]
        display = canonical.split(".", 1)[0] if canonical else ""
        if display:
            parts.append(f"name={display}")
        if v4:
            parts.append(f"ans4={','.join(v4[:4])}")
        if v6:
            parts.append(f"ans6={','.join(v6[:4])}")
        if mac:
            parts.append(f"mac={mac}")
        if row_type:
            parts.append(f"type={row_type}")
        if state:
            parts.append(f"state={state}")
        if model:
            parts.append(f"model={model}")
        if site_name:
            parts.append(f"site={site_name}")
        if endpoint_label:
            parts.append(f"endpoint={endpoint_label}")
        return sanitize_txt_chunk(" ".join(parts))

    def _publish_row(
        self,
        *,
        kind: str,
        row: dict[str, Any],
        site: dict[str, Any],
        endpoint: dict[str, object],
        ep_ttl: int,
        ep_suffix: str,
        ep_label: str,
        new_v4: dict[str, list[str]],
        new_v6: dict[str, list[str]],
        new_reverse: dict[str, str],
        new_ttl_v4: dict[str, int],
        new_ttl_v6: dict[str, int],
        new_ttl_ptr: dict[str, int],
        new_txt: dict[str, list[str]],
        new_ttl_txt: dict[str, int],
        hosts_meta: list[dict[str, object]],
    ) -> bool:
        """Brief: Map one client/device row into DNS maps when usable.

        Inputs:
          - kind: \"client\" or \"device\".
          - row/site/endpoint and mutable map accumulators.
        Outputs:
          - True when at least one name was published.
        """

        raw_name = str(row.get("name") or "").strip()
        mac = str(row.get("macAddress") or row.get("mac") or "").strip()
        row_type = str(row.get("type") or kind).strip()
        state = str(row.get("state") or "").strip()
        model = str(row.get("model") or "").strip()
        site_name = str(site.get("name") or site.get("internalName") or "").strip()
        site_id = str(site.get("id") or "").strip()
        networks = list(endpoint.get("_networks") or [])  # type: ignore[call-overload]

        if not self._kind_allowed(kind):
            return False
        if kind == "client" and not self._client_type_allowed(row_type):
            return False
        if not self._state_allowed(state, kind=kind):
            return False
        if not self._name_allowed(raw_name):
            return False
        if not self._mac_allowed(mac):
            return False

        ip_raw = str(row.get("ipAddress") or row.get("ip") or "").strip()
        net_meta = self._network_meta_from_row(row)
        if not self._network_allowed(row_meta=net_meta, networks=networks, ip_text=ip_raw):
            return False
        v4, v6 = self._split_ip(ip_raw) if ip_raw else ([], [])
        host_v4 = endpoint.get("host_ipv4")
        host_v6 = endpoint.get("host_ipv6")
        if host_v4 is not None:
            v4 = [str(host_v4)]
        if host_v6 is not None:
            v6 = [str(host_v6)]
        v4, v6 = apply_address_limit(v4, v6, getattr(self, "_address_limit", 0))
        if not v4 and not v6:
            return False

        canonical, names = self._names_for_row(name=raw_name, mac=mac, suffix=ep_suffix)
        if not names:
            logger.debug(
                "skipping %s with no usable DNS name (raw=%r mac=%r)",
                kind,
                raw_name,
                mac,
            )
            return False

        for key in names:
            new_ttl_v4.setdefault(key, ep_ttl)
            new_ttl_v6.setdefault(key, ep_ttl)
            if v4:
                existing = new_v4.setdefault(key, [])
                for ip in v4:
                    if ip not in existing:
                        existing.append(ip)
                    try:
                        ptr = ipaddress.ip_address(ip).reverse_pointer
                        new_reverse.setdefault(ptr, canonical)
                        new_ttl_ptr[ptr] = ep_ttl
                    except ValueError:
                        continue
            if v6:
                existing = new_v6.setdefault(key, [])
                for ip in v6:
                    if ip not in existing:
                        existing.append(ip)
                    try:
                        ptr = ipaddress.ip_address(ip).reverse_pointer
                        new_reverse.setdefault(ptr, canonical)
                        new_ttl_ptr[ptr] = ep_ttl
                    except ValueError:
                        continue

        line = self._format_txt_line(
            kind=kind,
            canonical=canonical,
            v4=v4,
            v6=v6,
            mac=mac,
            row_type=row_type,
            site_name=site_name,
            model=model,
            state=state,
            endpoint_label=ep_label,
        )
        for owner in names:
            new_txt.setdefault(owner, []).append(line)
            new_ttl_txt[owner] = ep_ttl

        if self._discovery:
            disc = discovery_owner(
                "_clients" if kind == "client" else "_devices",
                ep_suffix,
            )
            new_txt.setdefault(disc, []).append(line)
            new_ttl_txt[disc] = int(self._ttl)

        hosts_meta.append(
            {
                "kind": kind,
                "name": canonical,
                "display_name": raw_name or canonical,
                "ipv4": list(v4),
                "ipv6": list(v6),
                "mac": mac or None,
                "type": row_type or None,
                "state": state or None,
                "model": model or None,
                "site": site_name or None,
                "site_id": site_id or None,
                "network": net_meta.get("network_name") or net_meta.get("network_id") or None,
                "vlan": net_meta.get("vlan") or None,
                "endpoint": ep_label,
                "ttl": ep_ttl,
            }
        )
        return True

    def _reload_from_unifi(self) -> None:
        """Brief: Rebuild host maps from the first healthy UniFi endpoint.

        Inputs:
          - None (uses self._endpoints).
        Outputs:
          - None; updates forward/reverse/TXT maps under lock on success.
        """

        new_v4: dict[str, list[str]] = {}
        new_v6: dict[str, list[str]] = {}
        new_reverse: dict[str, str] = {}
        new_ttl_v4: dict[str, int] = {}
        new_ttl_v6: dict[str, int] = {}
        new_ttl_ptr: dict[str, int] = {}
        new_txt: dict[str, list[str]] = {}
        new_ttl_txt: dict[str, int] = {}
        hosts_meta: list[dict[str, object]] = []

        loaded = False
        last_error: Exception | None = None

        for endpoint in self._endpoints:
            ep_url = str(endpoint.get("url") or "")
            ep_key = f"endpoint:{ep_url}"
            ep_label = self._endpoint_label(endpoint)
            client = self._get_client(endpoint)
            if client is None:
                continue

            try:
                # Health / version probe.
                try:
                    client.get_json("info")
                except Exception as exc:
                    # Some builds may 404 info; still try sites.
                    logger.debug("info probe failed for %s: %s", ep_label, exc)

                sites_raw = client.list_paginated("sites")
                sites = [
                    s
                    for s in sites_raw
                    if self._site_allowed(
                        s, endpoint_site_ids=list(endpoint.get("site_ids") or [])  # type: ignore[call-overload]
                    )
                ]
                if not sites and sites_raw:
                    logger.warning(
                        "endpoint %s: %d site(s) listed but none matched filters",
                        ep_label,
                        len(sites_raw),
                    )

                ep_ttl_override = endpoint.get("ttl")
                try:
                    ep_ttl = (
                        int(ep_ttl_override)  # type: ignore[call-overload]
                        if ep_ttl_override is not None
                        else int(self._ttl)
                    )
                except Exception:
                    ep_ttl = int(self._ttl)

                ep_suffix = str(endpoint.get("suffix") or getattr(self, "_suffix", "") or "")
                if ep_suffix:
                    ep_suffix = normalize_suffix(ep_suffix)

                extra: dict[str, Any] = {}
                if self._api_filter:
                    extra["filter"] = self._api_filter

                if self._discovery and sites:
                    sites_owner = discovery_owner("_sites", ep_suffix)
                    for site in sites:
                        sid = str(site.get("id") or "").strip()
                        sname = str(site.get("name") or site.get("internalName") or "").strip()
                        line = sanitize_txt_chunk(
                            f"site={sname or sid} id={sid} endpoint={ep_label}"
                        )
                        new_txt.setdefault(sites_owner, []).append(line)
                    new_ttl_txt[sites_owner] = int(self._ttl)

                for site in sites:
                    site_id = str(site.get("id") or "").strip()
                    if not site_id:
                        continue
                    if self._include_clients:
                        clients = client.list_paginated(
                            f"sites/{site_id}/clients",
                            extra_params=extra or None,
                        )
                        for row in clients:
                            self._publish_row(
                                kind="client",
                                row=row,
                                site=site,
                                endpoint=endpoint,
                                ep_ttl=ep_ttl,
                                ep_suffix=ep_suffix,
                                ep_label=ep_label,
                                new_v4=new_v4,
                                new_v6=new_v6,
                                new_reverse=new_reverse,
                                new_ttl_v4=new_ttl_v4,
                                new_ttl_v6=new_ttl_v6,
                                new_ttl_ptr=new_ttl_ptr,
                                new_txt=new_txt,
                                new_ttl_txt=new_ttl_txt,
                                hosts_meta=hosts_meta,
                            )
                    if self._include_devices:
                        devices = client.list_paginated(
                            f"sites/{site_id}/devices",
                            extra_params=extra or None,
                        )
                        for row in devices:
                            self._publish_row(
                                kind="device",
                                row=row,
                                site=site,
                                endpoint=endpoint,
                                ep_ttl=ep_ttl,
                                ep_suffix=ep_suffix,
                                ep_label=ep_label,
                                new_v4=new_v4,
                                new_v6=new_v6,
                                new_reverse=new_reverse,
                                new_ttl_v4=new_ttl_v4,
                                new_ttl_v6=new_ttl_v6,
                                new_ttl_ptr=new_ttl_ptr,
                                new_txt=new_txt,
                                new_ttl_txt=new_ttl_txt,
                                hosts_meta=hosts_meta,
                            )

                condition_log.note_condition_ok(
                    self,
                    ep_key,
                    "endpoint %s is reachable again",
                    ep_label,
                )
                loaded = True
                # Failover model: stop after first healthy endpoint.
                break
            except Exception as exc:
                last_error = exc
                condition_log.note_condition_failure(
                    self,
                    ep_key,
                    "failed to load inventory from %s: %s",
                    ep_label,
                    exc,
                )
                continue

        if not loaded:
            if last_error is not None:
                condition_log.note_condition_failure(
                    self,
                    "unifi-inventory",
                    "all UniFi endpoints failed; keeping previous mappings: %s",
                    last_error,
                )
            else:
                condition_log.note_condition_failure(
                    self,
                    "unifi-inventory",
                    "no UniFi endpoints available; keeping previous mappings",
                )
            return

        if not new_v4 and not new_v6:
            condition_log.note_condition_failure(
                self,
                "no-hostname-ip-mappings",
                "UniFi inventory loaded but no hostname/IP mappings were published",
            )
        else:
            condition_log.note_condition_ok(self, "unifi-inventory")
            condition_log.note_condition_ok(self, "no-hostname-ip-mappings")

        if new_txt:
            for owner, lines in new_txt.items():
                if owner.startswith("_sites"):
                    lines.insert(0, f"sites={len(lines)}")
                elif owner.startswith("_devices"):
                    lines.insert(0, f"devices={len(lines)}")
                elif owner.startswith("_clients"):
                    lines.insert(0, f"clients={len(lines)}")
                else:
                    lines.insert(0, f"hosts={len(lines)}")

        hosts_meta.sort(
            key=lambda r: (
                str(r.get("kind") or ""),
                str(r.get("site") or ""),
                str(r.get("name") or ""),
            )
        )

        with self._lock:
            self._forward_v4 = new_v4
            self._forward_v6 = new_v6
            self._reverse = new_reverse
            self._ttl_v4 = new_ttl_v4
            self._ttl_v6 = new_ttl_v6
            self._ttl_ptr = new_ttl_ptr
            self._aggregate_txt = new_txt
            self._ttl_txt = new_ttl_txt
            self._hosts_meta = hosts_meta

    def get_admin_pages(self) -> list[AdminPageSpec]:
        """Brief: Describe the UnifiHosts admin page for the web UI.

        Inputs:
          - None.
        Outputs:
          - list[AdminPageSpec] with a single UniFi hosts page.
        """

        return [
            AdminPageSpec(
                slug="unifi-hosts",
                title="UniFi",
                description=(
                    "Clients and devices discovered by the UnifiHosts plugin "
                    "(uses /api/v1/plugins/{name}/unifi_hosts for data)."
                ),
                layout="one_column",
                kind="unifi_hosts",
            )
        ]

    def get_admin_ui_descriptor(self) -> dict[str, object]:
        """Brief: Describe UnifiHosts admin UI using a generic snapshot layout.

        Inputs:
          - None (uses the plugin instance name and admin page spec for routing).

        Outputs:
          - dict with keys name, title, order, kind, endpoints, layout.
        """

        plugin_name = getattr(self, "name", "unifi")
        layout: dict[str, object] = {
            "sections": [
                {
                    "id": "summary",
                    "title": "Summary",
                    "type": "kv",
                    "path": "summary",
                    "rows": [
                        {"key": "total_hosts", "label": "Hosts"},
                        {"key": "total_clients", "label": "Clients"},
                        {"key": "total_devices", "label": "Devices"},
                        {"key": "suffix", "label": "Domain"},
                        {"key": "reload_interval", "label": "Reload interval (s)"},
                    ],
                },
                {
                    "id": "endpoints",
                    "title": "Endpoints",
                    "type": "table",
                    "path": "summary.endpoints",
                    "columns": [
                        {"key": "id", "label": "ID"},
                        {"key": "url", "label": "URL"},
                        {"key": "interval", "label": "Interval (s)"},
                        {"key": "host_ipv4", "label": "Host IPv4"},
                        {"key": "host_ipv6", "label": "Host IPv6"},
                        {"key": "suffix", "label": "Suffix"},
                    ],
                },
                {
                    "id": "hosts",
                    "title": "Hosts",
                    "type": "table",
                    "path": "hosts",
                    "columns": [
                        {"key": "name", "label": "Name"},
                        {"key": "kind", "label": "Kind"},
                        {"key": "ipv4", "label": "IPv4", "join": ", "},
                        {"key": "type", "label": "Type"},
                        {"key": "state", "label": "State"},
                        {"key": "mac", "label": "MAC"},
                        {"key": "site", "label": "Site"},
                    ],
                },
            ]
        }
        return build_hosts_admin_descriptor(
            plugin_name,
            base_title=hosts_admin_page_base_title(self, "UniFi"),
            snapshot_path="unifi_hosts",
            order=55,
            kind="unifi_hosts",
            layout=layout,
        )

    def get_http_snapshot(self) -> dict[str, object]:
        """Brief: Summarize current UnifiHosts mappings for the admin web UI.

        Inputs:
          - None (uses in-memory maps under a lock).
        Outputs:
          - dict with summary and hosts list (JSON-safe).
        """

        with self._lock:
            hosts = [dict(row) for row in getattr(self, "_hosts_meta", [])]
            endpoints_view: list[dict[str, object]] = []
            for ep in getattr(self, "_endpoints", []):
                if not isinstance(ep, dict):
                    continue
                endpoints_view.append(
                    {
                        "id": ep.get("id"),
                        "url": str(ep.get("url", "")),
                        "interval": float(ep.get("interval", 0.0) or 0.0),
                        "host_ipv4": ep.get("host_ipv4"),
                        "host_ipv6": ep.get("host_ipv6"),
                        "suffix": ep.get("suffix") or None,
                    }
                )
            n_clients = sum(1 for h in hosts if h.get("kind") == "client")
            n_devices = sum(1 for h in hosts if h.get("kind") == "device")
            plugin_suffix = str(getattr(self, "_suffix", "") or "")
            summary: dict[str, object] = {
                "total_hosts": len(hosts),
                "total_clients": n_clients,
                "total_devices": n_devices,
                "endpoints": endpoints_view,
                "reload_interval": float(getattr(self, "_reload_interval", 0.0) or 0.0),
                "suffix": plugin_suffix or None,
            }
        return {"summary": summary, "hosts": hosts}

    def shutdown(self) -> None:
        """Brief: Stop the poller and close HTTP clients.

        Inputs:
          - None.
        Outputs:
          - None.
        """

        try:
            super().shutdown()
        except Exception as exc:
            logger.debug("UnifiHosts super.shutdown failed: %s", exc)
        for client in list(getattr(self, "_clients", {}).values()):
            try:
                client.close()
            except Exception as exc:
                logger.debug("UnifiHosts client close failed: %s", exc)
                continue
        self._clients = {}
