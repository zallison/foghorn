"""DockerHosts plugin: resolve container hostnames and reverse IPs via Docker.

Brief:
  - Discovers containers from one or more Docker endpoints using the Docker SDK.
  - Extracts container hostnames plus IPv4/IPv6 addresses and serves them from
    an in-memory map.
  - Answers pre_resolve queries for matching hostnames (A/AAAA) and in-addr.arpa
    / ip6.arpa-style reverse names (PTR) derived from those addresses.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict, Field

from foghorn.plugins.resolve.base import (
    AdminPageSpec,
    plugin_aliases,
)
from foghorn.plugins.resolve.hosts_common import (
    DynamicHostsPlugin,
    build_hosts_admin_descriptor,
    discovery_owner,
    dns_names_from_labels,
    hosts_admin_page_base_title,
    is_valid_dns_hostname,
    is_valid_dns_label,
    normalize_suffix,
    parse_endpoint_host_ips,
    parse_endpoint_ttl,
    resolve_plugin_tls_path,
    sanitize_txt_chunk,
)
from foghorn.utils import condition_logging as condition_log

try:  # docker SDK is optional at import time; plugin degrades gracefully.
    from docker.errors import DockerException

    import docker
except Exception:
    docker = None  # type: ignore[assignment]

    class DockerException(Exception):  # type: ignore[no-redef]
        """Fallback DockerException used when docker SDK is unavailable."""

    raise DockerException("Unable to import docker")

logger = logging.getLogger(__name__)


class DockerEndpointConfig(BaseModel):
    """Brief: Per-endpoint configuration for DockerHosts.

    In addition to full container names and IDs, DockerHosts also exposes a
    short container ID alias (the first 12 hex characters) for convenience.

    Inputs:
      - id: Optional identifier for the endpoint.
      - url: Docker endpoint URL (e.g. "unix:///var/run/docker.sock",
        "tcp://127.0.0.1:2375").
      - reload_interval_second: Interval in seconds between background refreshes
        for this endpoint. When set to 0, the endpoint is only refreshed at
        startup (or when other endpoints cause a global refresh).
      - use_ipv4: Optional IPv4 address to use in answers instead of
        per-container IPv4 addresses discovered from this endpoint.
      - use_ipv6: Optional IPv6 address to use in answers instead of
        per-container IPv6 addresses discovered from this endpoint.
      - ttl: Optional TTL override for answers derived from this endpoint; when
        omitted, the plugin-level ttl is used.
      - suffix: Optional DNS suffix override for names sourced from this
        endpoint. When omitted, the plugin-level suffix is used.
      - tls_verify: When true, verify Docker daemon TLS certs for tcp://
        endpoints. Requires tls_ca (fail closed; never skip verification).
      - tls_cert: Optional client TLS certificate path.
      - tls_key: Optional client TLS private-key path.
      - tls_ca: CA bundle path used to verify the daemon cert when tls_verify
        is true (required in that case).

    Outputs:
      - DockerEndpointConfig instance with normalized field types.
    """

    id: str | None = None
    url: str
    reload_interval_second: float = Field(default=60.0, ge=0)
    use_ipv4: str | None = None
    use_ipv6: str | None = None
    ttl: int | None = Field(default=None, ge=0)
    suffix: str | None = None
    tls_verify: bool = False
    tls_cert: str | None = None
    tls_key: str | None = None
    tls_ca: str | None = None


class DockerHostsConfig(BaseModel):
    """Brief: Typed configuration model for DockerHosts plugin.

    Inputs:
      - endpoints: List of endpoint dictionaries.
        Each entry must contain:
          - url: Docker endpoint URL (e.g. "unix:///var/run/docker.sock",
            "tcp://127.0.0.1:2375").
        and may contain:
          - reload_interval_second: float seconds between refreshes for that
            endpoint.
          - use_ipv4: Optional IPv4 address to use instead of per-container
            IPv4 addresses for containers discovered via that endpoint.
          - use_ipv6: Optional IPv6 address to use instead of per-container
            IPv6 addresses for containers discovered via that endpoint.
          - ttl: Optional TTL override (seconds) for answers derived from that
            endpoint.
      - ttl: Plugin-level DNS answer TTL in seconds used when an endpoint does
        not specify its own ttl.
      - health: List of acceptable container health/status values. Supported:
        "starting", "healthy", "running", "unhealthy". Default:
        ["healthy", "running"].
      - discovery: When true, publish a TXT record at
        "_containers.<suffix>" (or "_containers" when no suffix is configured)
        containing container summary lines, plus a host-level summary under
        "_hosts.<suffix>" (or "_hosts").
      - expose_txt_in_additional: When true, include per-host TXT summaries in
        A/AAAA ADDITIONAL sections.
      - dns_name_label: Container label key used as an explicit DNS name override
        (default "dns_name"). Values may be comma/whitespace-separated aliases.
      - suffix: Optional plugin-level DNS suffix applied to container names when
        no per-endpoint suffix is provided (e.g. "docker.mycorp" publishes
        "web" as "web.docker.mycorp").
      - txt_fields: Optional list of mappings with "name" and "path" keys; path
        is a JSONPath-like expression evaluated against the container inspect
        dict, adding custom TXT fields per container.
      - txt_fields_replace: When true, emit only the custom txt_fields for a
        container when at least one resolves; otherwise append them to the
        default summary.
      - txt_fields_keep: Built-in TXT key names (e.g. "ans4", "endpoint") to
        preserve when txt_fields_replace is true.

    Outputs:
      - DockerHostsConfig instance with normalized field types.
    """

    endpoints: list[DockerEndpointConfig] = Field(default_factory=list)
    ttl: int = Field(default=300, ge=0)
    health: list[str] = Field(default_factory=lambda: ["healthy", "running"])
    discovery: bool = Field(default=False)
    expose_txt_in_additional: bool = Field(default=False)
    dns_name_label: str = Field(default="dns_name")
    suffix: str | None = None
    txt_fields: list[dict[str, str]] = Field(default_factory=list)
    txt_fields_replace: bool = Field(default=False)
    txt_fields_keep: list[str] = Field(default_factory=list)

    model_config = ConfigDict(extra="forbid")


@plugin_aliases("docker-hosts", "docker_hosts", "docker")
class DockerHosts(DynamicHostsPlugin):
    """Resolve container hostnames and reverse IPs via Docker inspect.

    Brief:
      - On setup(), shell out to the Docker CLI for each configured endpoint,
        inspect all containers, and build a mapping from hostname -> IPv4/IPv6
        plus reverse pointer names (in-addr.arpa/ip6.arpa) -> hostname.
      - During pre_resolve(), answer matching A/AAAA queries with container
        addresses and PTR queries for matching reverse names.

    Security:
      - TXT metadata can leak internal topology and increase UDP response size.
        TXT records are not included in A/AAAA additional sections unless
        expose_txt_in_additional=true.
      - tcp:// endpoints are plaintext unless TLS is configured.
    """

    setup_provides_dns = True
    setup_requires_dns = True
    # While a sticky condition remains true, re-emit a WARNING at most this often.
    _condition_rewarn_interval_seconds = 3600.0

    @classmethod
    def get_config_model(cls) -> type[DockerHostsConfig]:
        """Brief: Return the Pydantic model used to validate plugin configuration.

        Inputs:
          - None.

        Outputs:
          - DockerHostsConfig class for use by the core config loader.
        """

        return DockerHostsConfig

    def _reload_maps(self) -> None:
        """Brief: Reload maps from Docker (DynamicHostsPlugin hook).

        Inputs:
          - None.
        Outputs:
          - None.
        """

        self._reload_from_docker()

    def setup(self) -> None:
        """Brief: Initialize DockerHosts and build the initial container mapping.

        Inputs:
          - endpoints: Optional list of Docker endpoints in the plugin config.
          - ttl: Optional DNS TTL for answers.
          - health: Optional list of acceptable container health/status values.
          - discovery: Optional bool to publish a "_docker" TXT record.

        Outputs:
          - None; populates in-memory forward/reverse maps and (optionally)
            aggregate TXT entries based on current Docker containers.
        """

        # Runtime configuration + shared host maps / condition logging.
        self._init_dynamic_hosts_state(default_ttl=int(self.config.get("ttl", 300)))  # type: ignore[call-overload]
        self._apply_setup_options()
        self._endpoints = self._parse_endpoints(self.config.get("endpoints") or [])  # type: ignore[arg-type]

        # Per-host exported ports (hostports) for admin UI display.
        self._hostports: dict[str, list[str]] = {}

        # Docker clients per endpoint URL (when docker SDK is available).
        # One unreachable endpoint must not block connecting to the others;
        # failures are sticky-logged and retried on each reload cycle.
        self._clients: dict[str, object] = {}
        self._connect_endpoint_clients()
        self._configure_reload_interval()

        # Initial population from Docker (skips endpoints without a live client).
        self._reload_from_docker()

        # Optionally start a background refresher to keep mappings up to date
        # without relying on signals. When reload_interval is 0 or negative, the
        # periodic loop is disabled and only the initial snapshot is used.
        self._start_reload_loop(thread_name="DockerHostsPoller")

    def _apply_setup_options(self) -> None:
        """Brief: Copy plugin-level options onto instance attributes.

        Inputs:
          - None (reads self.config).
        Outputs:
          - None; sets health allowlist, discovery, suffix, txt_fields, etc.
        """

        # Health/status allowlist. Containers whose effective health/status is
        # not in this list are skipped.
        self._health_allowlist = self._parse_health_allowlist(self.config.get("health"))

        # When true, publish a TXT record at _containers.<suffix> (or
        # _containers when no suffix is set) plus a host-level summary at
        # _hosts.<suffix> (or _hosts).
        self._discovery = bool(self.config.get("discovery", False))
        self._expose_txt_in_additional = bool(
            self.config.get("expose_txt_in_additional", False)
        )

        # Optional default suffix applied to container names when no
        # per-endpoint suffix is provided, e.g. "docker.mycorp" so that a
        # container named "web" is published as "web.docker.mycorp".
        self._suffix = normalize_suffix(self.config.get("suffix"))

        # Label key for explicit DNS names (provider-neutral default: dns_name).
        raw_label_key = self.config.get("dns_name_label", "dns_name")
        label_key = str(raw_label_key or "").strip() or "dns_name"
        self._dns_name_label = label_key

        self._txt_fields = self._parse_txt_fields(self.config.get("txt_fields") or [])
        self._txt_fields_replace = bool(self.config.get("txt_fields_replace", False))
        self._txt_fields_keep = self._parse_txt_fields_keep(
            self.config.get("txt_fields_keep") or []
        )

    @staticmethod
    def _parse_health_allowlist(raw_health: object) -> list[str]:
        """Brief: Normalize container health/status allowlist from config.

        Inputs:
          - raw_health: None, str, list, or other value from config.
        Outputs:
          - Ordered unique allowed statuses (may be empty after filtering).
        """

        if raw_health is None:
            health_items: list[str] = ["healthy", "running"]
        elif isinstance(raw_health, str):
            health_items = [raw_health]
        elif isinstance(raw_health, list):
            health_items = [str(x) for x in raw_health]
        else:
            health_items = [str(raw_health)]

        allowed = {"starting", "healthy", "running", "unhealthy"}
        health_norm: list[str] = []
        for item in health_items:
            key = str(item).strip().lower()
            if not key:
                continue
            if key not in allowed:
                logger.warning(
                    "ignoring unsupported health status %r (supported: %s)",
                    item,
                    ",".join(sorted(allowed)),
                )
                continue
            if key not in health_norm:
                health_norm.append(key)
        return health_norm

    @staticmethod
    def _parse_txt_fields(raw_txt_fields: object) -> list[tuple[str, str]]:
        """Brief: Parse optional txt_fields name/path pairs from config.

        Inputs:
          - raw_txt_fields: Config value (list of mappings expected).
        Outputs:
          - List of (name, path) tuples for inspect-driven TXT fields.

        Notes:
          - When txt_fields_replace is true and at least one custom field
            resolves for a container, only those custom fields are emitted in
            the TXT line; otherwise they are appended to the default summary.
        """

        # Optional per-container TXT customisation driven by docker inspect
        # JSONPath-like expressions. When txt_fields is provided, each entry
        # must be a mapping with at least:
        #   - name: field name used in TXT output (e.g. "image").
        #   - path: JSONPath-like expression evaluated against the container
        #           inspect dict (e.g. "Config.Image").
        txt_fields: list[tuple[str, str]] = []
        if isinstance(raw_txt_fields, list):
            for item in raw_txt_fields:
                if not isinstance(item, dict):
                    logger.warning("ignoring non-mapping txt_fields entry %r", item)
                    continue
                name_val = str(item.get("name") or "").strip()
                path_val = str(item.get("path") or "").strip()
                if not name_val or not path_val:
                    logger.warning(
                        "ignoring txt_fields entry missing name/path: %r",
                        item,
                    )
                    continue
                txt_fields.append((name_val, path_val))
        elif raw_txt_fields:
            logger.warning(
                "txt_fields must be a list when set; got %r",
                type(raw_txt_fields),
            )
        return txt_fields

    @staticmethod
    def _parse_txt_fields_keep(raw_txt_keep: object) -> list[str]:
        """Brief: Parse txt_fields_keep built-in key names from config.

        Inputs:
          - raw_txt_keep: Config value (list of strings expected).
        Outputs:
          - List of non-empty key names to preserve under replace mode.
        """

        # Optional: when txt_fields_replace is true, preserve a subset of the
        # built-in TXT summary keys (for example "ans4", "endpoint"). Any
        # listed keys are only kept when they exist for the container; missing
        # ones are silently ignored.
        txt_fields_keep: list[str] = []
        if isinstance(raw_txt_keep, list):
            for item in raw_txt_keep:
                text = str(item or "").strip()
                if not text:
                    continue
                txt_fields_keep.append(text)
        elif raw_txt_keep:
            logger.warning(
                "txt_fields_keep must be a list when set; got %r",
                type(raw_txt_keep),
            )
        return txt_fields_keep

    @staticmethod
    def _endpoint_reload_interval(item: dict[str, object]) -> float:
        """Brief: Parse per-endpoint reload_interval_second.

        Inputs:
          - item: Endpoint mapping.
        Outputs:
          - Non-negative interval seconds (default 60.0).
        """

        interval_raw = item.get("reload_interval_second", 60.0)
        try:
            interval: float = float(interval_raw)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            interval = 60.0
        if interval < 0:
            interval = 0.0
        return interval

    @staticmethod
    def _normalize_endpoint(raw_item: object) -> dict[str, object] | None:
        """Brief: Validate and normalize one Docker endpoint config mapping.

        Inputs:
          - raw_item: Raw endpoints list entry.
        Outputs:
          - Normalized endpoint dict, or None when the entry is skipped.
        """

        if not isinstance(raw_item, dict):
            logger.warning("ignoring non-mapping endpoint definition %r", raw_item)
            return None
        item = raw_item
        url_raw = item.get("url")
        if not url_raw:
            logger.warning("endpoint missing 'url'; skipping entry %r", item)
            return None
        url = str(url_raw).strip()
        if not url:
            logger.warning("endpoint has empty 'url'; skipping entry %r", item)
            return None

        interval = DockerHosts._endpoint_reload_interval(item)
        host_ipv4, host_ipv6 = parse_endpoint_host_ips(item, log=logger)
        # Warning labels match prior setup(): raw id or url (not stripped ep_id).
        warn_label = item.get("id") or url
        ttl_override = parse_endpoint_ttl(item, label=warn_label, log=logger)

        tls_verify = bool(item.get("tls_verify", False))
        tls_cert = str(item.get("tls_cert") or "").strip() or None
        tls_key = str(item.get("tls_key") or "").strip() or None
        tls_ca = str(item.get("tls_ca") or "").strip() or None
        if url.startswith("tcp://") and not (
            tls_verify or tls_cert or tls_key or tls_ca
        ):
            logger.warning(
                "missing TLS: plaintext endpoint %s",
                warn_label,
            )

        ep_id = str(item.get("id") or "").strip() or None

        # Optional per-endpoint suffix; when absent, we fall back to the
        # plugin-level suffix stored in self._suffix.
        ep_suffix = normalize_suffix(item.get("suffix"))

        return {
            "id": ep_id,
            "url": url,
            "interval": interval,
            "host_ipv4": host_ipv4,
            "host_ipv6": host_ipv6,
            "ttl": ttl_override,
            "suffix": ep_suffix,
            "tls_verify": tls_verify,
            "tls_cert": tls_cert,
            "tls_key": tls_key,
            "tls_ca": tls_ca,
        }

    @staticmethod
    def _default_endpoint() -> dict[str, object]:
        """Brief: Built-in local docker.sock endpoint used when config is empty.

        Inputs:
          - None.
        Outputs:
          - Normalized default endpoint mapping (no id/suffix keys).
        """

        return {
            "url": "unix:///var/run/docker.sock",
            "interval": 60.0,
            "host_ipv4": None,
            "host_ipv6": None,
            "ttl": None,
            "tls_verify": False,
            "tls_cert": None,
            "tls_key": None,
            "tls_ca": None,
        }

    def _parse_endpoints(self, raw_endpoints: list | None) -> list[dict[str, object]]:
        """Brief: Normalize endpoints list, defaulting to local docker.sock.

        Inputs:
          - raw_endpoints: Config endpoints value (usually a list).
        Outputs:
          - Non-empty list of normalized endpoint dicts.
        """

        endpoints_cfg: list[dict[str, object]] = []
        for raw_item in raw_endpoints or []:
            normalized = self._normalize_endpoint(raw_item)
            if normalized is not None:
                endpoints_cfg.append(normalized)

        if not endpoints_cfg:
            logger.info(
                "no endpoints configured; using default unix:///var/run/docker.sock"
            )
            endpoints_cfg.append(self._default_endpoint())
        return endpoints_cfg

    def _connect_endpoint_clients(self) -> None:
        """Brief: Create Docker SDK clients for configured endpoints.

        Inputs:
          - None (uses self._endpoints / self._clients).
        Outputs:
          - None; populates self._clients and logs connect summary.
        """

        connected = 0
        failed = 0
        if docker is not None:
            for ep in self._endpoints:
                url = str(ep["url"])
                try:
                    client = self._build_docker_client(url=url, endpoint=ep)
                except Exception as exc:
                    failed += 1
                    self._note_condition_failure(
                        f"endpoint:{url}",
                        "failed to create client for %s: %s",
                        ep.get("id") or url,
                        exc,
                    )
                    continue
                self._clients[url] = client
                connected += 1
                logger.info("connected to endpoint=%s", ep.get("id") or url)
            if self._endpoints:
                logger.info(
                    "endpoints: connected=%d, unavailable=%s ",
                    connected or 0,
                    failed or 0,
                )
        else:
            logger.warning(
                "docker SDK is not installed; plugin will be inert until it is available"
            )

    def _configure_reload_interval(self) -> None:
        """Brief: Set self._reload_interval from positive endpoint intervals.

        Inputs:
          - None (uses self._endpoints).
        Outputs:
          - None; assigns self._reload_interval (0.0 when none positive).
        """

        # Compute global reload interval as the minimum positive endpoint interval.
        self._set_reload_interval_from_endpoints(fallback=0.0)

    def _iter_containers_for_endpoint(
        self, endpoint: dict[str, object]
    ) -> Iterable[dict]:
        """Brief: Yield docker inspect-style dicts for containers on an endpoint.

        Inputs:
          - endpoint: Normalized endpoint mapping with "url".

        Outputs:
          - Iterable of container inspection dicts (equivalent to docker
            inspect results).
        """

        url = str(endpoint["url"])
        client = self._clients.get(url)

        # Lazily create a client for this endpoint so that connection failures
        # during setup do not permanently disable refreshes. Each reload cycle
        # can retry endpoints that were previously unreachable.
        endpoint_key = f"endpoint:{url}"

        if client is None and docker is not None:
            try:
                client = self._build_docker_client(url=url, endpoint=endpoint)
            except (
                Exception
            ) as exc:  # pragma: nocover defensive: connection and auth errors depend on external Docker daemon state
                condition_log.note_condition_failure(
                    self,
                    endpoint_key,
                    "failed to create client for %s during reload: %s",
                    endpoint.get("id") or url,
                    exc,
                )
                return []
            else:
                self._clients[url] = client
                logger.info("connected to endpoint=%s", endpoint.get("id") or url)
        elif client is None:
            # docker SDK is unavailable; nothing to do for this endpoint.
            return []

        try:
            # Only consider running containers; stopped ones are ignored.
            # Accessing container.attrs also performs a Docker API query, so
            # treat any exception raised there as a connection/query failure for
            # this endpoint and drop all containers from this host until the
            # next interval so that stale mappings disappear when a host is
            # unreachable.
            containers = client.containers.list()  # type: ignore[attr-defined]
            result = [c.attrs for c in containers]
        except Exception as exc:
            condition_log.note_condition_failure(
                self,
                endpoint_key,
                "failed to list containers for %s: %s",
                endpoint.get("id") or url,
                exc,
            )
            return []

        condition_log.note_condition_ok(
            self,
            endpoint_key,
            "endpoint %s is reachable again",
            endpoint.get("id") or url,
        )
        return result

    @staticmethod
    def _build_tls_config(endpoint: dict[str, object]) -> object | None:
        """Brief: Build docker TLSConfig from endpoint settings.

        Inputs:
          - endpoint: Endpoint mapping with optional tls_* keys.

        Outputs:
          - Optional TLSConfig object for docker.DockerClient.

        Raises:
          - DockerException: When tls_verify is set without tls_ca; when
            tls_cert/tls_key/tls_ca paths are set but missing/empty on disk
            (the Docker SDK error is otherwise opaque); or when only one of
            tls_cert/tls_key is set.
        """

        if docker is None:
            return None
        import os

        tls_verify = bool(endpoint.get("tls_verify", False))
        tls_cert = str(endpoint.get("tls_cert") or "").strip() or None
        tls_key = str(endpoint.get("tls_key") or "").strip() or None
        tls_ca = str(endpoint.get("tls_ca") or "").strip() or None
        if not (tls_verify or tls_cert or tls_key or tls_ca):
            return None

        # Fail closed: verification without an explicit CA previously fell
        # through to CERT_NONE in the custom adapter (silent MITM).
        if tls_verify and not tls_ca:
            raise DockerException(
                "Docker TLS tls_verify=true requires tls_ca (CA bundle path); "
                "refusing to connect without certificate verification"
            )

        tls_mod = getattr(docker, "tls", None)
        tls_cls = getattr(tls_mod, "TLSConfig", None) if tls_mod is not None else None
        if tls_cls is None:
            return None

        # Resolve relative paths against the config directory (same as DoT/HTTP).
        if tls_cert:
            tls_cert = resolve_plugin_tls_path(tls_cert)
        if tls_key:
            tls_key = resolve_plugin_tls_path(tls_key)
        if tls_ca:
            tls_ca = resolve_plugin_tls_path(tls_ca)

        # Stash resolved paths so _build_docker_client mounts the same files.
        endpoint["tls_cert"] = tls_cert
        endpoint["tls_key"] = tls_key
        endpoint["tls_ca"] = tls_ca

        missing: list[str] = []
        empty: list[str] = []
        for label, path in (
            ("tls_cert", tls_cert),
            ("tls_key", tls_key),
            ("tls_ca", tls_ca),
        ):
            if not path:
                continue
            if not os.path.isfile(path):
                missing.append(f"{label}={path}")
                continue
            try:
                if os.path.getsize(path) <= 0:
                    empty.append(f"{label}={path}")
            except OSError:
                missing.append(f"{label}={path}")
        if missing or empty:
            parts: list[str] = []
            if missing:
                parts.append("not found on disk: " + ", ".join(missing))
            if empty:
                parts.append("empty (0 bytes): " + ", ".join(empty))
            raise DockerException(
                "Docker TLS files "
                + "; ".join(parts)
                + ". Provide readable paths via endpoint tls_cert/tls_key/tls_ca."
            )

        # Accept separate tls_cert/tls_key or one combined PEM (cert alone / key alone).
        try:
            from foghorn.utils.pem_tls import normalize_tls_path_pair

            tls_cert, tls_key = normalize_tls_path_pair(
                tls_cert,
                tls_key,
                require_material=bool(tls_cert or tls_key),
                location="Docker TLS",
            )
        except ValueError as exc:
            raise DockerException(str(exc)) from None

        # Stash completed paths (combined PEMs set both to the same path).
        endpoint["tls_cert"] = tls_cert
        endpoint["tls_key"] = tls_key

        client_cert = None
        if tls_cert and tls_key:
            client_cert = (str(tls_cert), str(tls_key))

        return tls_cls(
            client_cert=client_cert,
            verify=bool(tls_verify),
            ca_cert=str(tls_ca) if tls_ca else None,
        )

    @staticmethod
    def _mount_tls_adapter(
        client: object,
        *,
        ca_cert: str | None,
        client_cert: tuple[str, str] | None,
        verify: bool,
    ) -> None:
        """Brief: Mount a TLS HTTP adapter with OpenSSL-3-friendly CA flags.

        Inputs:
          - client: docker.DockerClient instance.
          - ca_cert: Optional CA bundle path used when verify is true.
          - client_cert: Optional (cert_path, key_path) for mTLS.
          - verify: Whether to verify the daemon certificate chain.

        Outputs:
          - None. Mutates client.api session mounts when requests is available.

        Notes:
          - OpenSSL 3 may reject private CAs missing keyUsage with
            CERTIFICATE_VERIFY_FAILED. Clearing VERIFY_X509_STRICT keeps CA
            path verification while tolerating that common homelab CA shape.
          - When verify is true, ca_cert is required and CERT_NONE is never
            used (callers must fail setup earlier if tls_ca is missing).
        """

        try:
            import ssl

            from requests.adapters import HTTPAdapter
        except Exception:
            return

        api = getattr(client, "api", None)
        if api is None or not hasattr(api, "mount"):
            return

        if verify and not ca_cert:
            # Defense in depth: never mount an adapter that would disable
            # verification when the operator asked for tls_verify.
            raise ValueError(
                "Docker TLS adapter refuses verify=True without ca_cert; "
                "set endpoint tls_ca or disable tls_verify"
            )

        class _DockerTLSAdapter(HTTPAdapter):
            def init_poolmanager(
                self,
                connections: int,
                maxsize: int,
                block: bool = False,
                **pool_kwargs: object,
            ) -> None:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                if verify:
                    # verify=True always requires ca_cert (checked above).
                    ctx.verify_mode = ssl.CERT_REQUIRED
                    ctx.check_hostname = True
                    ctx.load_verify_locations(ca_cert)
                    # Tolerate private CAs that omit keyUsage (OpenSSL 3).
                    # Clear only VERIFY_X509_STRICT; keep other defaults such as
                    # VERIFY_X509_TRUSTED_FIRST.
                    strict = getattr(ssl, "VERIFY_X509_STRICT", None)
                    if (
                        strict is not None
                        and hasattr(ctx, "verify_flags")
                        and hasattr(ssl, "VerifyFlags")
                    ):
                        try:
                            ctx.verify_flags = ssl.VerifyFlags(
                                int(ctx.verify_flags) & ~int(strict)
                            )
                        except Exception:
                            pass
                else:
                    # Explicit insecure mode only when tls_verify is false.
                    from foghorn.plugins.resolve.hosts_common import (
                        note_insecure_tls,
                    )

                    note_insecure_tls("docker-tls", log=logger)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                if client_cert is not None:
                    from foghorn.utils.pem_tls import load_cert_chain_paths

                    load_cert_chain_paths(ctx, client_cert[0], client_cert[1])
                pool_kwargs["ssl_context"] = ctx
                return super().init_poolmanager(
                    connections, maxsize, block=block, **pool_kwargs
                )

        adapter = _DockerTLSAdapter()
        try:
            api.mount("https://", adapter)
            # docker-py may use the raw host:port form for some URLs.
            api.mount("http://", adapter)
        except Exception:
            return
        return

    def _build_docker_client(self, url: str, endpoint: dict[str, object]) -> object:
        """Brief: Build Docker client for an endpoint, optionally using TLS.

        Inputs:
          - url: Docker daemon URL.
          - endpoint: Endpoint mapping with optional tls_* values.

        Outputs:
          - Docker SDK client object.
        """

        import os

        tls_cfg = self._build_tls_config(endpoint)
        if tls_cfg is not None:
            tls_verify = bool(endpoint.get("tls_verify", False))
            tls_cert = str(endpoint.get("tls_cert") or "").strip() or None
            tls_key = str(endpoint.get("tls_key") or "").strip() or None
            tls_ca = str(endpoint.get("tls_ca") or "").strip() or None
            client_cert = (tls_cert, tls_key) if tls_cert and tls_key else None
            # Pin an API version so DockerClient does not call /version during
            # __init__ (that handshake would run before we can mount the
            # OpenSSL-3-friendly adapter). Override with DOCKER_API_VERSION.
            api_version = (
                str(
                    os.environ.get("DOCKER_API_VERSION")
                    or endpoint.get("api_version")
                    or "1.41"
                ).strip()
                or "1.41"
            )
            client = docker.DockerClient(base_url=url, tls=tls_cfg, version=api_version)  # type: ignore[attr-defined]
            # Mount adapter before any API traffic so private CAs missing
            # keyUsage still verify under OpenSSL 3.
            if tls_verify or client_cert or tls_ca:
                self._mount_tls_adapter(
                    client,
                    ca_cert=tls_ca,
                    client_cert=client_cert,
                    verify=bool(tls_verify),
                )
            return client
        return docker.DockerClient(base_url=url)  # type: ignore[attr-defined]

    @staticmethod
    def _is_valid_container_id_alias(name: str) -> bool:
        """Brief: Validate a full Docker container ID alias.

        Inputs:
          - name: Candidate alias label.

        Outputs:
          - bool indicating whether name is exactly 64 hex characters.
        """

        token = str(name or "").strip().lower()
        if len(token) != 64:
            return False
        for ch in token:
            if ch not in "0123456789abcdef":
                return False
        return True

    def _reload_from_docker(self) -> None:
        """Brief: Rebuild in-memory host/IP maps by inspecting all containers.

        Inputs:
          - None (uses self._endpoints).

        Outputs:
          - None; updates self._forward_v4/self._forward_v6/self._reverse and
            (optionally) self._aggregate_txt.
        """

        new_v4: dict[str, list[str]] = {}
        new_v6: dict[str, list[str]] = {}
        new_reverse: dict[str, str] = {}
        new_ttl_v4: dict[str, int] = {}
        new_ttl_v6: dict[str, int] = {}
        new_ttl_ptr: dict[str, int] = {}
        new_txt: dict[str, list[str]] = {}
        new_ttl_txt: dict[str, int] = {}
        new_hostports: dict[str, list[str]] = {}

        total_containers = 0
        mapped_containers = 0

        # Accumulate aliases per canonical container name so that containers
        # sharing the same canonical name end up with a single unified alias
        # set in TXT/Info (front-end groups by TXT).
        canonical_aliases: dict[str, set[str]] = {}

        for endpoint in self._endpoints:
            containers = self._iter_containers_for_endpoint(endpoint)
            containers = list(containers)
            if not containers:
                # If we cannot reach the endpoint or there are no running
                # containers, avoid publishing any _hosts TXT for it this
                # cycle so that unreachable hosts disappear from discovery
                # results. Next reload will retry the connection.
                continue

            # When discovery is enabled and we have successfully listed
            # containers for this endpoint, emit a host-level TXT summary for
            # the endpoint under _hosts.<suffix> (or _hosts).
            if self._discovery:
                ep_suffix = endpoint.get("suffix") or getattr(self, "_suffix", "")
                record_owner = discovery_owner("_hosts", str(ep_suffix or "").strip())
                host_ipv4 = endpoint.get("host_ipv4") or ""
                host_ipv6 = endpoint.get("host_ipv6") or ""
                parts: list[str] = []
                # Prefer configured endpoint id over URL/host for compact TXT.
                ep_label = self._endpoint_display_label(endpoint)
                if ep_label:
                    parts.append(f"endpoint={ep_label}")
                if host_ipv4:
                    parts.append(f"ans4={host_ipv4}")
                if host_ipv6:
                    parts.append(f"ans6={host_ipv6}")
                line = " ".join(parts)
                if line:
                    new_txt.setdefault(record_owner, []).append(line)
                    new_ttl_txt[record_owner] = int(self._ttl)

            # Determine the effective TTL for records sourced from this endpoint.
            ep_ttl_override = endpoint.get("ttl")
            try:
                ep_ttl = (
                    int(ep_ttl_override)  # type: ignore[call-overload]
                    if ep_ttl_override is not None
                    else int(self._ttl)
                )
            except Exception:
                ep_ttl = int(self._ttl)

            total_containers += len(containers)
            for container in containers:
                # Filter by configured container health/status.
                effective_health = self._container_effective_health(container)
                if (
                    self._health_allowlist
                    and effective_health not in self._health_allowlist
                ):
                    continue

                hostname, internal_v4, internal_v6 = (
                    self._extract_container_network_data(container)
                )

                # When configured, prefer the host's IPs over per-container
                # addresses for that family so that all traffic for container
                # hostnames is directed at the host.
                v4_list = list(internal_v4)
                v6_list = list(internal_v6)
                host_ipv4 = endpoint.get("host_ipv4")
                host_ipv6 = endpoint.get("host_ipv6")
                if host_ipv4 is not None:
                    v4_list = [str(host_ipv4)]
                if host_ipv6 is not None:
                    v6_list = [str(host_ipv6)]

                # Determine all hostnames we should map for this container:
                # - Optional dns_name label (preferred explicit override)
                # - Docker Name (without leading '/')
                # - Config.Hostname (from _extract)
                # - Container ID as a last-resort alias
                raw_name = str(container.get("Name") or "").strip()
                raw_name = raw_name.removeprefix("/")
                container_id = str(container.get("Id") or "").strip()

                cfg = container.get("Config") or {}
                labels = cfg.get("Labels") if isinstance(cfg, dict) else None
                if not isinstance(labels, dict):
                    labels = {}

                label_key = getattr(self, "_dns_name_label", "dns_name")
                label_dns_names = dns_names_from_labels(labels, label_key)

                # Preserve legacy behaviour: warn and skip when no hostname and
                # no dns_name label are available, even if IPs exist.
                if not hostname and not label_dns_names and not raw_name:
                    cid = container.get("Id", "<unknown>")
                    logger.warning("container %s has no hostname; skipping", cid)
                    continue

                if not v4_list and not v6_list:
                    cid = container.get("Id", "<unknown>")
                    display = (
                        (label_dns_names[0] if label_dns_names else None)
                        or hostname
                        or raw_name
                        or cid
                    )
                    logger.warning(
                        "container %s (%s) has no IPv4/IPv6; skipping",
                        cid,
                        display,
                    )
                    continue

                project_name_raw = labels.get(
                    "com.docker.compose.project"
                ) or labels.get("io.kubernetes.pod.namespace")
                project_name = str(project_name_raw).strip() if project_name_raw else ""

                if isinstance(cfg, dict):
                    _ = str(cfg.get("Image") or "").strip()

                def _strip_env_domain(value: str) -> str:
                    # Best-effort: strip compose-style domain placeholder suffixes
                    # like "${DOMAIN}" or ".${DOMAIN}" from names before using
                    # them as DNS labels.
                    s = str(value or "").strip()
                    if not s:
                        return s
                    for suf in (".${DOMAIN}", "${DOMAIN}"):
                        if s.endswith(suf):
                            s = s[: -len(suf)]
                            break
                    return s

                def _norm_ident(
                    value: str,
                ) -> (
                    str
                ):  # pragma: nocover legacy: helper is kept for future use but not exercised in current mappings
                    # Normalize identifiers used as DNS labels so they never
                    # begin or end with a dot and are case-insensitive.
                    return _strip_env_domain(str(value)).strip().strip(".").lower()

                # Apply ${DOMAIN} stripping to primary docker names as well.
                raw_name = _strip_env_domain(raw_name)
                hostname = _strip_env_domain(hostname) if hostname else hostname

                # Candidates: (name, is_container_id_alias, allow_multi_label)
                candidate_names: list[tuple[str, bool, bool]] = []
                for dn in label_dns_names:
                    candidate_names.append((dn, False, True))
                if raw_name:
                    candidate_names.append((raw_name, False, False))
                if hostname and hostname != raw_name:
                    candidate_names.append((hostname, False, False))
                # Note: project-name is no longer used as a DNS label source; it is
                # retained only for metadata in TXT/Info summaries.
                if container_id:
                    # Include both short and full IDs so lookups by abbreviated
                    # container ID work when rendered into hosts-style records
                    # or when querying via PTR names generated from these labels.
                    candidate_names.append((container_id[:12], True, False))
                    candidate_names.append((container_id, True, False))

                normalized_candidates: list[tuple[str, bool, bool]] = []
                seen: set[str] = set()
                for n, is_container_id_alias, allow_multi in candidate_names:
                    # Ensure normalized names do not retain any leading or
                    # trailing dots so we never publish names that begin with
                    # ".". Docker/container names can include underscores;
                    # convert "_" to "-" before validation/publication so
                    # those names remain resolvable as host labels.
                    key = n.strip(".").lower().replace("_", "-")
                    if not key or key in seen:
                        continue
                    seen.add(key)
                    normalized_candidates.append(
                        (key, is_container_id_alias, allow_multi)
                    )
                valid_names: list[str] = []
                for key, is_container_id_alias, allow_multi in normalized_candidates:
                    if allow_multi and is_valid_dns_hostname(key):
                        valid_names.append(key)
                        continue
                    if is_valid_dns_label(key):
                        valid_names.append(key)
                        continue
                    if is_container_id_alias and self._is_valid_container_id_alias(key):
                        valid_names.append(key)
                        continue
                    logger.warning(
                        "skipping invalid container DNS name %r",
                        key,
                    )
                normalized_names = valid_names

                if (
                    not normalized_names
                ):  # pragma: nocover defensive: unreachable under normal docker inspect data (hostname or Id always yields at least one name)
                    # No usable names even though we have IPs; fall back to
                    # container ID if possible, otherwise skip.
                    if container_id:
                        key = container_id.lower()
                        normalized_names = [key]
                    else:
                        logger.warning(
                            "container %s has IPs but no usable name/ID; skipping",
                            container.get("Id", "<unknown>"),
                        )
                        continue

                # Apply any configured suffix at the endpoint or plugin level so
                # that published names become e.g. "name.suffix".
                ep_suffix = endpoint.get("suffix") or getattr(self, "_suffix", "")
                if ep_suffix:
                    # When a suffix is configured (either at the endpoint or
                    # plugin level), publish only suffixed names for this
                    # instance. Tests expect that unsuffixed hostnames are not
                    # exposed in forward mappings when a suffix is present.
                    raw_suffix = str(ep_suffix).strip().strip(".")
                    parts = [p for p in raw_suffix.split(".") if p]
                    ep_suffix = ".".join(parts).lower() if parts else ""
                    if ep_suffix:
                        names_for_mapping = [
                            f"{n}.{ep_suffix}" for n in normalized_names
                        ]
                    else:  # pragma: nocover defensive: ep_suffix is already normalized above; this fallback is retained for future configuration shapes
                        names_for_mapping = list(normalized_names)
                else:
                    # No suffix configured: publish raw normalized names.
                    names_for_mapping = list(normalized_names)

                # Choose the canonical name for reverse PTRs: prefer dns_name
                # label, then Docker Name, then Config.Hostname, then ID.
                if label_dns_names:
                    base_canonical = label_dns_names[0]
                elif raw_name:
                    base_canonical = raw_name
                elif hostname:
                    base_canonical = str(hostname)
                else:
                    base_canonical = container_id or normalized_names[0]
                base_canonical = (
                    str(base_canonical).strip(".").lower().replace("_", "-")
                )
                if not is_valid_dns_hostname(base_canonical):
                    base_canonical = normalized_names[0]

                if ep_suffix:
                    ptr_canonical = f"{base_canonical}.{ep_suffix}"
                else:
                    ptr_canonical = base_canonical

                # Merge aliases for this canonical name across all containers so
                # that TXT/Info can present a single record per name.
                alias_set = canonical_aliases.setdefault(ptr_canonical, set())
                for n in names_for_mapping:
                    alias_set.add(n)

                mapped_containers += 1

                # Record per-name TTLs for this endpoint; later endpoints win on
                # conflicts, mirroring how address lists are merged.
                for key in names_for_mapping:
                    new_ttl_v4.setdefault(key, ep_ttl)
                    new_ttl_v6.setdefault(key, ep_ttl)

                # Build forward maps and reverse PTRs.
                if v4_list:
                    for key in names_for_mapping:
                        existing_v4 = new_v4.setdefault(key, [])
                        for ip in v4_list:
                            if ip not in existing_v4:
                                existing_v4.append(ip)
                            try:
                                ptr_name = ipaddress.ip_address(ip).reverse_pointer
                                new_reverse.setdefault(ptr_name, ptr_canonical)
                                new_ttl_ptr[ptr_name] = ep_ttl
                            except ValueError:
                                logger.warning(
                                    "invalid IPv4 address %r for %s; skipping",
                                    ip,
                                    ptr_canonical,
                                )

                if v6_list:
                    for key in names_for_mapping:
                        existing_v6 = new_v6.setdefault(key, [])
                        for ip in v6_list:
                            if ip not in existing_v6:
                                existing_v6.append(ip)
                            try:
                                ptr_name = ipaddress.ip_address(ip).reverse_pointer
                                new_reverse.setdefault(ptr_name, ptr_canonical)
                                new_ttl_ptr[ptr_name] = ep_ttl
                            except ValueError:
                                logger.warning(
                                    "invalid IPv6 address %r for %s; skipping",
                                    ip,
                                    ptr_canonical,
                                )

                # Build a summary line for this container and capture hostports
                # for admin display. Aliases passed here are the union for the
                # canonical name, not just this specific instance.
                line, hostports = self._format_aggregate_line(
                    container=container,
                    canonical=ptr_canonical,
                    aliases=sorted(canonical_aliases.get(ptr_canonical, set())),
                    endpoint_url=str(endpoint.get("url") or ""),
                    endpoint_id=endpoint.get("id"),
                    effective_health=effective_health,
                    project_name=project_name,
                    internal_v4=internal_v4,
                    internal_v6=internal_v6,
                    answer_v4=v4_list,
                    answer_v6=v6_list,
                    extra_txt_fields=getattr(self, "_txt_fields", []),
                    replace_default_txt=bool(
                        getattr(self, "_txt_fields_replace", False)
                    ),
                    txt_fields_keep=getattr(self, "_txt_fields_keep", []),
                )

                # Per-container TXT records: publish a TXT record at each
                # published hostname containing the same information that would
                # appear in the aggregate _containers TXT, but scoped to this
                # container.
                for owner in names_for_mapping:
                    new_txt.setdefault(owner, []).append(line)
                    new_ttl_txt[owner] = ep_ttl
                    # Track hostports per exported owner for admin UI; a later
                    # container with the same owner will overwrite, which is fine
                    # since they share the same mapping.
                    new_hostports[owner] = list(hostports)

                # Optional aggregate TXT record (_containers.<suffix>) that
                # summarizes all containers.
                if self._discovery:
                    record_owner = discovery_owner(
                        "_containers", str(ep_suffix or "").strip()
                    )
                    new_txt.setdefault(record_owner, []).append(line)
                    new_ttl_txt[record_owner] = int(self._ttl)

                # Debug: show the effective mapping for this container after
                # per-endpoint overrides have been applied.
                if v4_list or v6_list:
                    logger.debug(
                        "%s -> v4=%s v6=%s (ttl=%s)",
                        ",".join(names_for_mapping),
                        v4_list or [],
                        v6_list or [],
                        ep_ttl,
                    )

        if total_containers and not mapped_containers:
            condition_log.note_condition_failure(
                self,
                "mapped-containers-empty",
                "inspected %d containers but none had usable hostname/IP",
                total_containers,
            )
        elif not new_v4 and not new_v6:
            condition_log.note_condition_failure(
                self,
                "no-hostname-ip-mappings",
                "no hostname/IP mappings were added from any endpoint (no running containers or all were skipped)",
            )
        else:
            # Mappings are healthy again; clear sticky empty-map conditions.
            condition_log.note_condition_ok(self, "mapped-containers-empty")
            condition_log.note_condition_ok(self, "no-hostname-ip-mappings")

        # Prepend a header line to each TXT record collection (if enabled).
        if new_txt:
            for owner, lines in new_txt.items():
                # For container- and aggregate-level owners, containers==len(lines).
                # For host-level owners (_hosts.*), use hosts==len(lines).
                if owner.startswith("_hosts"):
                    lines.insert(0, f"hosts={len(lines)}")
                else:
                    lines.insert(0, f"containers={len(lines)}")

        # Swap mappings under lock so readers always see a consistent view.
        with self._lock:
            self._forward_v4 = new_v4
            self._forward_v6 = new_v6
            self._reverse = new_reverse
            self._ttl_v4 = new_ttl_v4
            self._ttl_v6 = new_ttl_v6
            self._ttl_ptr = new_ttl_ptr
            self._aggregate_txt = new_txt
            self._ttl_txt = new_ttl_txt
            self._hostports = new_hostports

    def get_admin_pages(self) -> list[AdminPageSpec]:
        """Brief: Describe the DockerHosts admin page for the web UI.

        Inputs:
          - None; uses the plugin instance name for routing.

        Outputs:
          - list[AdminPageSpec]: A single page descriptor for Docker hosts.
        """

        return [
            AdminPageSpec(
                slug="docker-hosts",
                title="Docker",
                description=(
                    "Containers and hosts discovered by the DockerHosts plugin "
                    "(uses /api/v1/plugins/{name}/docker_hosts for data)."
                ),
                layout="one_column",
                kind="docker_hosts",
            )
        ]

    def get_admin_ui_descriptor(self) -> dict[str, object]:
        """Brief: Describe DockerHosts admin UI using a generic snapshot layout.

        Inputs:
          - None (uses the plugin instance name and admin page spec for routing).

        Outputs:
          - dict with keys name, title, order, kind, endpoints, layout.
        """

        plugin_name = getattr(self, "name", "docker")
        layout: dict[str, object] = {
            "sections": [
                {
                    "id": "summary",
                    "title": "Summary",
                    "type": "kv",
                    "path": "summary",
                    "rows": [
                        {"key": "total_containers", "label": "Containers"},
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
                    "id": "containers",
                    "title": "Containers",
                    "type": "table",
                    "path": "containers",
                    "columns": [
                        {"key": "name", "label": "Name"},
                        {"key": "ipv4", "label": "IPv4", "join": ", "},
                        {"key": "ports", "label": "Ports", "join": ", "},
                        {
                            "key": "txt",
                            "label": "TXT / Info",
                            "join": " | ",
                            "html": True,
                        },
                    ],
                    # Frontend hint: expose a checkbox to hide hash-like
                    # hostnames (full/short container IDs) in the table.
                    "filters": [
                        {"id": "hide_hash_like", "label": "Hide hash-like hostnames"}
                    ],
                    # Frontend style hint: group rows by identical TXT summaries
                    # and render canonical name plus aliases.
                    "style": "docker_group_by_txt",
                },
            ]
        }
        return build_hosts_admin_descriptor(
            plugin_name,
            base_title=hosts_admin_page_base_title(self, "Docker"),
            snapshot_path="docker_hosts",
            order=50,
            kind="docker_hosts",
            layout=layout,
        )

    def get_http_snapshot(self) -> dict[str, object]:
        """Brief: Summarize current DockerHosts mappings for the admin web UI.

        Inputs:
          - None (uses in-memory forward/reverse maps under a lock).

        Outputs:
          - dict with keys:
              * summary: high-level counts and endpoint metadata.
              * containers: list of per-name mappings including IPs and TXT lines.

        Notes:
          - This helper is intentionally read-only and JSON-safe so that it can
            be exposed directly via the admin HTTP API without additional
            transformation.
        """

        with self._lock:
            containers: list[dict[str, object]] = []
            # Use the union of v4/v6 keys so names with only one family are included.
            all_names = set(self._forward_v4.keys()) | set(self._forward_v6.keys())
            hostports_map = {k: list(v) for k, v in self._hostports.items()}

            def _is_sha1_like(label: str) -> bool:
                """Return True for hash-like labels (12–64 hex characters).

                Inputs:
                  - label: Hostname or owner name; only the left-most label is
                    inspected so "<hash>.example" still counts as hash-like.

                Outputs:
                  - bool: True when the first label looks like a short/long hash.

                Notes:
                  - This covers docker short IDs (12 hex), sha1-style names
                    (40 hex), and longer hex-ish labels that may have been
                    truncated when rendered in UIs.
                """

                token = str(label).split(".", 1)[0].lower().strip()
                if not token:
                    return False
                # Treat any 12–64 character all-hex label as hash-like so
                # truncated or extended hashes (e.g. HSTS pins) are pushed to
                # the bottom of admin snapshots.
                if len(token) < 12 or len(token) > 64:
                    return False
                for ch in token:
                    if ch not in "0123456789abcdef":
                        return False
                return True

            def _sort_key(name: str) -> tuple[int, str]:
                # Regular, human-readable names (non-hash) should come first;
                # sha1/short-hash style names are pushed to the bottom while still
                # being sorted alphabetically within their group.
                return (1 if _is_sha1_like(name) else 0, str(name))

            # For display, strip a shared plugin-level suffix from container
            # names so that "calibre.docker.zaa" becomes "calibre" in the
            # table, while the full owner names remain unchanged in the
            # underlying resolver maps.
            plugin_suffix = str(getattr(self, "_suffix", "") or "")
            dot_suffix = None
            if plugin_suffix:
                # Normalise suffix used for matching so that leading/trailing
                # dots in configuration do not affect detection.
                parts = [p for p in plugin_suffix.strip().strip(".").split(".") if p]
                if parts:
                    dot_suffix = "." + ".".join(parts).lower()

            for name in sorted(all_names, key=_sort_key):
                v4_list = list(self._forward_v4.get(name, []))
                txts = list(self._aggregate_txt.get(name, []))
                ttl_v4 = int(self._ttl_v4.get(name, self._ttl))
                ttl_v6 = int(self._ttl_v6.get(name, self._ttl))
                ports_list = hostports_map.get(name, [])

                display_name = str(name)
                if dot_suffix and display_name.lower().endswith(dot_suffix):
                    display_name = display_name[: -len(dot_suffix)] or display_name

                containers.append(
                    {
                        "name": display_name,
                        "ipv4": v4_list,
                        "ports": ports_list,
                        "ttl_v4": ttl_v4,
                        "ttl_v6": ttl_v6,
                        "txt": txts,
                    }
                )

            # Summarize endpoint configuration for quick inspection.
            endpoints_view: list[dict[str, object]] = []
            for ep in getattr(self, "_endpoints", []):
                if not isinstance(ep, dict):
                    continue
                ep_id = str(ep.get("id") or "").strip() or None
                endpoints_view.append(
                    {
                        "id": ep_id,
                        "url": str(ep.get("url", "")),
                        "interval": float(ep.get("interval", 0.0) or 0.0),
                        "host_ipv4": ep.get("host_ipv4"),
                        "host_ipv6": ep.get("host_ipv6"),
                        "suffix": ep.get("suffix"),
                    }
                )

            # Compute the number of effective backends as the number of unique
            # human-readable hostnames. Hash-like labels (short/full container
            # IDs) are treated as aliases and do not contribute additional
            # container slots to the summary count.
            readable_names: set[str] = set()
            for row in containers:
                try:
                    name_val = str(row.get("name", "")).strip()
                except (
                    Exception
                ):  # pragma: nocover defensive: snapshot rows are constructed internally and should not raise here
                    continue
                if not name_val:
                    continue
                if _is_sha1_like(name_val):
                    # Treat hash-like labels as aliases for display purposes.
                    continue
                readable_names.add(name_val)

            # Fallback: if every row looks hash-like (for example, when Docker
            # assigns only IDs and no human-friendly names), fall back to the raw
            # row count so that operators still see a non-zero container total.
            total_containers = (
                len(readable_names) if readable_names else len(containers)
            )

            # Plugin-level DNS suffix (domain) used when no per-endpoint suffix
            # is configured. This is exposed in the summary so that container
            # display names can omit the common domain while still making it
            # visible to operators.
            plugin_suffix = str(getattr(self, "_suffix", "") or "")

            summary: dict[str, object] = {
                "total_containers": total_containers,
                "endpoints": endpoints_view,
                "reload_interval": float(getattr(self, "_reload_interval", 0.0) or 0.0),
                "suffix": plugin_suffix or None,
            }

        return {"summary": summary, "containers": containers}

    @staticmethod
    def _container_effective_health(container: dict) -> str:
        """Brief: Determine the effective health/status string for a container.

        Inputs:
          - container: Docker inspect-style dict.

        Outputs:
          - One of: "starting", "healthy", "unhealthy", "running".

        Notes:
          - If Docker health checks are present, this prefers
            container["State"]["Health"]["Status"].
          - Otherwise it falls back to container["State"]["Status"], and then to
            "running" when status is missing.
        """

        state = container.get("State") or {}
        if isinstance(state, dict):
            health = state.get("Health") or {}
            if isinstance(health, dict):
                hs = health.get("Status")
                if hs:
                    return str(hs).strip().lower()
            s = state.get("Status")
            if s:
                return str(s).strip().lower()
        return "running"

    @staticmethod
    def _endpoint_display_label(
        endpoint: dict[str, object] | None = None,
        *,
        endpoint_id: object | None = None,
        url: str | None = None,
    ) -> str:
        """Brief: Choose a compact label for an endpoint (prefer configured id).

        Inputs:
          - endpoint: Optional normalized endpoint mapping with id/url.
          - endpoint_id: Optional explicit id override.
          - url: Optional explicit URL override.

        Outputs:
          - Display label: endpoint id when set, else shortened tcp host, else URL.

        Example:
          - id "web" + url "tcp://web.lan:2376" -> "web"
          - url "tcp://web.lan:2376" alone -> "web.lan"
        """

        ep = endpoint if isinstance(endpoint, dict) else {}
        eid = endpoint_id if endpoint_id is not None else ep.get("id")
        label = str(eid or "").strip()
        if label:
            return label

        raw_url = url if url is not None else ep.get("url")
        text = str(raw_url or "").strip()
        if not text:
            return ""
        # For display, shorten tcp://host:port endpoints to just the host
        # name so TXT/Info stays compact. Other schemes (e.g. unix://) stay as-is.
        if text.startswith("tcp://"):
            disp = text[len("tcp://") :]
            return disp.split(":", 1)[0]
        return text

    @staticmethod
    def _format_aggregate_line(
        *,
        container: dict,
        canonical: str,
        aliases: list[str],
        endpoint_url: str,
        effective_health: str,
        project_name: str,
        internal_v4: list[str],
        internal_v6: list[str],
        answer_v4: list[str],
        answer_v6: list[str],
        endpoint_id: object | None = None,
        extra_txt_fields: list[tuple[str, str]] | None = None,
        replace_default_txt: bool = False,
        txt_fields_keep: list[str] | None = None,
        max_len: int = 240,
    ) -> tuple[str, list[str]]:
        """Brief: Build a compact, single-string summary for the aggregate TXT record.

        Inputs:
          - container: Docker inspect-style dict.
          - canonical: Canonical published name for PTRs.
          - aliases: All published aliases for the container.
          - endpoint_url: Docker endpoint URL for this container.
          - endpoint_id: Optional configured endpoint id (preferred in endpoint=).
          - effective_health: Effective health/status string.
          - project_name: Project/stack name (best-effort label-derived string).
          - internal_v4/internal_v6: Container IPs discovered from inspect.
          - answer_v4/answer_v6: IPs that DockerHosts will actually answer with
            (after host overrides).
          - extra_txt_fields: Optional list of (name, path) pairs for custom TXT fields.
          - replace_default_txt: When true, emit only custom fields unless
            txt_fields_keep is set.
          - txt_fields_keep: Optional list of built-in TXT keys (for example
            "ans4", "endpoint") to preserve even when replace_default_txt is
            true, provided those keys are present for the container.
          - max_len: Maximum length for the returned TXT chunk.

        Outputs:
          - (txt_line, hostports):
              - txt_line: Compact string for one TXT character-string.
              - hostports: Host/exposed port strings collected for the container.
        """

        cfg = container.get("Config") or {}
        labels = cfg.get("Labels") if isinstance(cfg, dict) else None
        if not isinstance(labels, dict):
            labels = {}

        svc = labels.get("com.docker.compose.service") or labels.get(
            "io.kubernetes.container.name"
        )
        proj = str(project_name).strip() if project_name else ""

        def _join(items: list[str], limit: int = 4) -> str:
            """Brief: Join values with a cap; append +N when truncated.

            Inputs:
              - items: Values to join.
              - limit: Max items before appending a +remainder count.

            Outputs:
              - Comma-joined string (possibly truncated with +N).
            """

            vals = [str(x) for x in items if str(x).strip()]
            if len(vals) > limit:
                return ",".join(vals[:limit]) + f"+{len(vals) - limit}"
            return ",".join(vals)

        def _strip_domain_suffix(label: str) -> str:
            """Return the left-most DNS label, dropping any domain suffix.

            This keeps TXT/Info names compact (e.g. "calibre-web.docker.zaa" ->
            "calibre-web") while the full domain is shown separately in the
            summary table.
            """

            s = str(label or "").strip().strip(".")
            if not s:
                return s
            return s.split(".", 1)[0]

        # Collect HostPorts (bindings) for a compact summary. Prefer
        # NetworkSettings.Ports host bindings; when none are present, fall back
        # to Config.ExposedPorts so that exposed-but-unbound container ports are
        # still visible in TXT/Info.
        ports = (container.get("NetworkSettings") or {}).get("Ports") or {}
        base_pieces: list[str] = []
        hostports: list[str] = []
        if isinstance(ports, dict):
            for bindings in ports.values():
                if not bindings:
                    continue
                if isinstance(bindings, list):
                    for b in bindings:
                        if not isinstance(b, dict):
                            continue
                        hp = str(b.get("HostPort") or "").strip()
                        if hp and hp not in hostports:
                            hostports.append(hp)
            if hostports:
                base_pieces.append(f"ports={_join(hostports)}")

        if not hostports and isinstance(cfg, dict):
            # Fallback: use Config.ExposedPorts keys when present. Keys are
            # typically of the form "80/tcp"; we display the numeric port and
            # preserve protocol when available.
            exposed = cfg.get("ExposedPorts") or {}
            if isinstance(exposed, dict):
                for key in exposed:
                    text = str(key or "").strip()
                    if not text:
                        continue
                    # Extract "port" or "port/proto" into a compact string.
                    port_part = text.split("/", 1)[0]
                    if port_part and port_part not in hostports:
                        hostports.append(f"{port_part}")
            if hostports:
                base_pieces.append(f"ports=exposed:{_join(hostports)}")

        # Additional network summaries (best-effort; keep short).
        nets = (container.get("NetworkSettings") or {}).get("Networks") or {}
        net_parts: list[str] = []
        if isinstance(nets, dict):
            for net_name, net in nets.items():
                if not isinstance(net, dict):
                    continue
                ip4 = str(net.get("IPAddress") or "").strip()
                ip6 = str(net.get("GlobalIPv6Address") or "").strip()
                if not ip4 and not ip6:
                    continue
                seg = f"{net_name}:{ip4 or '-'}"
                if ip6:
                    seg += f"/{ip6}"
                net_parts.append(seg)

        def _walk_json_path(
            root: object, expr: str
        ) -> list[
            str
        ]:  # pragma: nocover defensive: complex JSONPath helper; critical cases are covered, remaining branches guard unusual container shapes
            """Resolve a minimal JSONPath-like expression against a mapping.

            Supported forms (best-effort, intentionally small subset):
              - "Config.Image" -> root["Config"]["Image"]
              - "State.Health.Status" -> nested dict lookups
              - "Networks.bridge.IPAddress" -> dict-of-dicts lookups
              - Leading "$." is ignored when present.
              - When indexing lists, integer path segments are treated as indices;
                non-integer segments are applied to each element when it is a
                mapping.

            If the resolved value for a path is a dict, the returned list
            contains its keys (as strings) rather than recursing into values so
            that callers can expose available subkeys in TXT output.

            Any exception while walking a path results in an empty list so that
            the caller can safely skip this field and move on to the next.
            """

            s = str(expr or "").strip()
            if not s:
                return []

            try:
                # Normalise away a leading JSONPath root ("$" or "$."), then
                # special-case Docker label keys that contain dots so that callers
                # can use paths like "Config.Labels.com.docker.compose.project".
                if s.startswith("$"):
                    s = s[1:]
                    s = s.removeprefix(".")

                # Config.Labels.<label-key-with-dots>
                label_prefix = "Config.Labels."
                if s.startswith(label_prefix):
                    label_key = s[len(label_prefix) :]
                    cfg_obj = container.get("Config") or {}
                    lbl_obj = (
                        cfg_obj.get("Labels") if isinstance(cfg_obj, dict) else None
                    )
                    if isinstance(lbl_obj, dict) and label_key in lbl_obj:
                        val = lbl_obj[label_key]
                        # Delegate to the normal flattener below.
                        flat: list[str] = []

                        def _flatten_label(obj: object) -> None:
                            """Brief: Flatten label path values into flat strings.

                            Inputs:
                              - obj: Nested label value (list/dict/scalar).

                            Outputs:
                              - None; appends to outer ``flat`` list.
                            """

                            if isinstance(obj, (list, tuple, set)):
                                for item in obj:
                                    _flatten_label(item)
                            elif isinstance(obj, dict):
                                for k in obj:
                                    text = str(k).strip()
                                    if text:
                                        flat.append(text)
                            elif isinstance(obj, (str, int, float, bool)):
                                text = str(obj).strip()
                                if text:
                                    flat.append(text)

                        _flatten_label(val)
                        seen_l: set[str] = set()
                        out_l: list[str] = []
                        for text in flat:
                            if text in seen_l:
                                continue
                            seen_l.add(text)
                            out_l.append(text)
                        return out_l
                    return []

                parts = [p for p in s.split(".") if p]
                if not parts:
                    return []

                values: list[object] = [root]
                for part in parts:
                    next_vals: list[object] = []
                    for val in values:
                        if isinstance(val, dict) and part in val:
                            next_vals.append(val[part])
                        elif isinstance(val, list):
                            # Integer index: use as list index when valid.
                            try:
                                idx = int(part)
                            except ValueError:
                                # Non-integer: treat as key lookup on each element
                                # when elements are mappings.
                                for elem in val:
                                    if isinstance(elem, dict) and part in elem:
                                        next_vals.append(elem[part])
                            else:
                                if 0 <= idx < len(val):
                                    next_vals.append(val[idx])
                    if not next_vals:
                        values = []
                        break
                    values = next_vals

                flat = []

                def _flatten(obj: object) -> None:
                    """Brief: Flatten JSONPath terminal values into flat strings.

                    Inputs:
                      - obj: Nested path result (list/dict/scalar).

                    Outputs:
                      - None; appends to outer ``flat`` list.
                    """

                    if isinstance(obj, (list, tuple, set)):
                        for item in obj:
                            _flatten(item)
                    elif isinstance(obj, dict):
                        # When the terminal value is a dict, surface its keys as
                        # the result so callers see a comma-separated list of
                        # available subkeys.
                        for k in obj:
                            text = str(k).strip()
                            if text:
                                flat.append(text)
                    elif isinstance(obj, (str, int, float, bool)):
                        text = str(obj).strip()
                        if text:
                            flat.append(text)

                for v in values:
                    _flatten(v)

                # Deduplicate while preserving order.
                seen: set[str] = set()
                out: list[str] = []
                for text in flat:
                    if text in seen:
                        continue
                    seen.add(text)
                    out.append(text)
                return out
            except Exception:
                # Any error while walking the path results in no values; the
                # caller will skip this field and continue.
                return []

        # For display, drop domain suffixes so TXT names stay short. The full
        # domain is already shown in the summary table.
        display_name = _strip_domain_suffix(canonical) if canonical else ""

        if display_name:
            base_pieces.append(f"name={display_name}")

        # Include a short ID (first 12 hex characters) when the container Id
        # looks hash-like so operators can correlate TXT/Info entries with
        # docker CLI output without exposing the full ID in the record.
        raw_id = str(container.get("Id") or "").strip()
        short_id = raw_id[:12]
        if short_id and all(c in "0123456789abcdefABCDEF" for c in short_id):
            base_pieces.append(f"id={short_id.lower()}")

        # Include both IPv4 and IPv6 answers so that TXT/Info reflects the
        # effective reply addresses, including any use_ipv4/use_ipv6 overrides
        # configured for the endpoint.
        if answer_v4:
            base_pieces.append(f"ans4={_join(answer_v4)}")
        if answer_v6:
            base_pieces.append(f"ans6={_join(answer_v6)}")

        # Include host listening ports derived from NetworkSettings.Ports.
        # if hostports:
        #  base_pieces.append(f"ports={_join(hostports)}")

        # Remaining fields (omit empties), keeping endpoint= last.
        if effective_health:
            base_pieces.append(f"health={effective_health}")
        if proj:
            base_pieces.append(f"project-name={proj}")
        if svc:
            base_pieces.append(f"service={svc}")
        if internal_v4:
            base_pieces.append(f"int4={_join(internal_v4)}")
        if internal_v6:
            base_pieces.append(f"int6={_join(internal_v6)}")
        if net_parts:
            base_pieces.append(f"nets={_join(net_parts, limit=3)}")
        disp_endpoint = DockerHosts._endpoint_display_label(
            endpoint_id=endpoint_id,
            url=endpoint_url,
        )
        if disp_endpoint:
            base_pieces.append(f"endpoint={disp_endpoint}")

        # Helper to clamp an individual "key=value" segment to a maximum
        # length; when truncated, the last three characters are "...".
        def _trim_kv_segment(
            segment: str, max_len_kv: int = 128
        ) -> (
            str
        ):  # pragma: nocover defensive: clamps extremely long TXT segments; hitting this in tests would require contrived inputs
            if len(segment) <= max_len_kv:
                return segment
            if max_len_kv <= 3:
                return "..."[:max_len_kv]
            return segment[: max_len_kv - 3] + "..."

        # Map of built-in TXT keys to their "key=value" segments so that
        # txt_fields in replace mode can fall back to these when a custom
        # JSONPath does not resolve for a container.
        base_by_key: dict[str, str] = {}
        for part in base_pieces:
            key = part.split("=", 1)[0]
            if key and key not in base_by_key:
                base_by_key[key] = part

        custom_pieces: list[str] = []
        # Track which keys have fallen back to built-in values so that
        # txt_fields_keep does not re-add them later and cause duplicates.
        fallback_keys: set[str] = set()
        if extra_txt_fields:
            for field_name, expr in extra_txt_fields:
                name_s = str(field_name or "").strip()
                if not name_s:
                    continue
                values = _walk_json_path(container, expr)
                # When no custom value resolves for this key and we are in
                # replace_default_txt mode, fall back to the built-in TXT
                # segment with the same key (when present) instead of omitting
                # the key entirely.
                if not values and replace_default_txt:
                    builtin_seg = base_by_key.get(name_s)
                    if builtin_seg:
                        custom_pieces.append(_trim_kv_segment(builtin_seg))
                        fallback_keys.add(name_s)
                    continue
                if not values:
                    continue
                # Normalise container-style names for custom fields keyed as
                # "name" so that values like "/foghorn" become "foghorn" in
                # TXT/Info output. This keeps UI display and DNS labels
                # consistent even when callers point txt_fields at
                # docker-specific paths such as "Name".
                if name_s.lower() == "name":
                    norm_vals: list[str] = []
                    for v in values:
                        text = str(v or "").strip()
                        text = text.removeprefix("/")
                        if text:
                            norm_vals.append(text)
                    values = norm_vals
                    if not values:
                        # In non-replace mode, base_pieces still carries the
                        # built-in name. In replace mode, fall back to the
                        # built-in name segment when available.
                        if replace_default_txt:
                            builtin_seg = base_by_key.get("name")
                            if builtin_seg:
                                custom_pieces.append(_trim_kv_segment(builtin_seg))
                                fallback_keys.add("name")
                        continue
                seg = f"{name_s}={_join(values)}"
                custom_pieces.append(_trim_kv_segment(seg))

        pieces: list[str]
        if replace_default_txt and custom_pieces:
            # In replace mode, only emit custom fields by default. When
            # txt_fields_keep is configured, preserve a subset of base_pieces
            # whose keys are explicitly listed and that are present for this
            # container (for example "ans4", "endpoint").
            keep_keys = {k.strip() for k in (txt_fields_keep or []) if k.strip()}
            if keep_keys:
                kept: list[str] = []
                for part in base_pieces:
                    key = part.split("=", 1)[0]
                    # Skip keys that have already fallen back to built-in
                    # values via txt_fields so we do not emit duplicates.
                    if key in keep_keys and key not in fallback_keys:
                        kept.append(part)
                # Place kept built-in keys at the end of the TXT record so
                # custom fields remain visually grouped together.
                pieces = custom_pieces + kept
            else:
                pieces = custom_pieces
        else:
            pieces = base_pieces + custom_pieces

        s = " ".join(pieces)
        if (
            len(s) > max_len
        ):  # pragma: nocover defensive: guards against excessively long TXT lines in pathological configurations
            s = s[: max_len - 3] + "..."
        s = sanitize_txt_chunk(s)
        return s, hostports

    @staticmethod
    def _extract_container_network_data(
        container: dict,
    ) -> tuple[str | None, list[str], list[str]]:
        """Brief: Extract hostname and IP addresses from a docker inspect record.

        Inputs:
          - container: Mapping parsed from docker inspect JSON.

        Outputs:
          - (hostname, ipv4_list, ipv6_list):
            - hostname is the preferred DNS name for the container, chosen as:
              1) container["Name"] with any leading '/' stripped, if present
              2) Config.Hostname when Name is not set or empty
            - IP lists contain unique IPv4/IPv6 address strings.
        """

        cfg = container.get("Config") or {}

        # Prefer the Docker container Name (e.g. "/web") over Config.Hostname,
        # which is often the container ID. This makes mappings line up with the
        # names operators expect to query.
        raw_name = str(container.get("Name") or "").strip()
        raw_name = raw_name.removeprefix("/")

        cfg_hostname = str(cfg.get("Hostname") or "").strip()

        hostname: str | None = raw_name or cfg_hostname or ""
        if hostname:
            hostname = hostname.strip()
        if not hostname:
            hostname = None

        nets = (container.get("NetworkSettings") or {}).get("Networks") or {}

        v4_set: list[str] = []
        v6_set: list[str] = []

        def _add_ip(target: list[str], value: str | None) -> None:
            if not value:
                return
            text = str(value).strip()
            if not text:
                return
            try:
                ipaddress.ip_address(text)
            except ValueError:
                return
            if text not in target:
                target.append(text)

        for net in nets.values():
            _add_ip(v4_set, net.get("IPAddress"))
            _add_ip(v6_set, net.get("GlobalIPv6Address"))

        # Fallback to legacy top-level fields if present.
        net_settings = container.get("NetworkSettings") or {}
        _add_ip(v4_set, net_settings.get("IPAddress"))
        _add_ip(v6_set, net_settings.get("GlobalIPv6Address"))

        return hostname, v4_set, v6_set
