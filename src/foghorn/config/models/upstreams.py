"""Upstream endpoint and pool models for Foghorn configuration.

Inputs:
  - Top-level upstreams block (endpoints, strategy, backup, health).

Outputs:
  - UpstreamsConfig and related endpoint models for schema generation.
"""

from __future__ import annotations

import urllib.parse
from typing import Literal

from pydantic import ConfigDict, Field, field_validator

from foghorn.config.models.common import PortInt, SecondsFloat, StrictModel
from foghorn.utils.ip_networks import is_loopback_host


class UpstreamTlsConfig(StrictModel):
    """Brief: TLS settings for an upstream endpoint.

    Inputs:
      - verify / ca_file / ca_secret / server_name.

    Outputs:
      - UpstreamTlsConfig model.
    """

    verify: bool | None = Field(
        default=None,
        description="When true, verify upstream TLS certificates.",
    )
    ca_file: str | None = Field(
        default=None,
        description="Optional CA bundle path used to verify the upstream cert.",
    )
    ca_secret: dict[str, object] | None = Field(
        default=None,
        description=(
            "Secrets ref for CA bundle when ca_file is unset: "
            "{id|backend: <backend-id>, key: <secret-key>}."
        ),
    )
    server_name: str | None = Field(
        default=None,
        description="Optional SNI / expected server name for TLS.",
    )


class UpstreamPoolConfig(StrictModel):
    """Brief: Connection pool knobs for an upstream endpoint.

    Inputs:
      - max_connections / idle_timeout_ms.

    Outputs:
      - UpstreamPoolConfig model.
    """

    max_connections: int | None = Field(default=None, ge=1)
    idle_timeout_ms: int | None = Field(default=None, ge=0)


class UpstreamNotifyConfig(StrictModel):
    """Brief: NOTIFY-related allow/block lists for an upstream endpoint.

    Inputs:
      - allow_hosts / allow_zones / block_hosts.

    Outputs:
      - UpstreamNotifyConfig model.
    """

    allow_hosts: list[str] | None = None
    allow_zones: list[str] | None = None
    block_hosts: list[str] | None = None


class UpstreamTsigConfig(StrictModel):
    """Brief: Optional TSIG key for Foghorn-as-client on an upstream endpoint.

    Inputs:
      - name/secret/algorithm for RFC 2845 outbound query signing.

    Outputs:
      - UpstreamTsigConfig model attached to upstream endpoints.
    """

    name: str = Field(description="TSIG key name (DNS name).")
    secret: str = Field(description="Base64-encoded TSIG shared secret.")
    algorithm: str = Field(
        default="hmac-sha256",
        description="TSIG algorithm (hmac-sha256, hmac-sha512, ...).",
    )


class UpstreamEndpointBase(StrictModel):
    """Brief: Shared optional fields on host/DoH/URL upstream endpoints.

    Inputs:
      - abort_on_fail aliases, tls/pool/notify, tsig, metadata.

    Outputs:
      - Base fields mixed into concrete endpoint models.
    """

    id: str | None = Field(
        default=None,
        description="Optional endpoint identifier for logs and health views.",
    )
    abort_on_fail: bool | None = None
    abort_on_failure: bool | None = None
    tls: UpstreamTlsConfig | None = None
    pool: UpstreamPoolConfig | None = None
    notify: UpstreamNotifyConfig | None = None
    tsig: UpstreamTsigConfig | None = Field(
        default=None,
        description=(
            "Optional TSIG key used to sign forward QUERY traffic to this "
            "upstream and verify its responses (Foghorn as TSIG client)."
        ),
    )

    model_config = ConfigDict(extra="forbid")


class UpstreamHost(UpstreamEndpointBase):
    """Brief: Host/port upstream endpoint (UDP/TCP/DoT-style).

    Inputs:
      - host: Upstream hostname or IP (required).
      - port / transport / shared endpoint fields.

    Outputs:
      - UpstreamHost model ($defs.upstream_host).
    """

    host: str = Field(description="Upstream hostname or IP address.")
    port: PortInt | None = Field(default=53, description="Upstream port.")
    transport: Literal["udp", "tcp", "dot"] | None = Field(
        default="udp",
        description="Transport: udp, tcp, or dot.",
    )


class UpstreamDoh(UpstreamEndpointBase):
    """Brief: DoH upstream endpoint.

    Inputs:
      - url: HTTPS DoH URL (required). Plaintext ``http://`` is refused for
        non-loopback hosts (fail closed); loopback ``http://`` is allowed for
        local testing.
      - method / headers / transport / shared fields.

    Outputs:
      - UpstreamDoh model ($defs.upstream_doh).
    """

    url: str = Field(description="DoH URL (https://...).")
    transport: Literal["doh"] = Field(default="doh")
    method: Literal["GET", "POST"] | None = Field(default=None)
    headers: dict[str, str] | None = None

    @field_validator("url")
    @classmethod
    def _validate_doh_url_scheme(cls, value: str) -> str:
        """Brief: Refuse plaintext http:// DoH upstreams to non-loopback hosts.

        Inputs:
          - value: Candidate DoH URL from configuration.

        Outputs:
          - str: The unchanged URL when the scheme posture is acceptable.

        Raises:
          - ValueError: ``http://`` scheme targeting a non-loopback host;
            DNS queries/responses would cross the network in cleartext.
        """
        parsed = urllib.parse.urlparse(str(value).strip())
        if parsed.scheme.lower() == "http" and not is_loopback_host(parsed.hostname):
            raise ValueError(
                "DoH upstream url uses plaintext http:// to a non-loopback "
                "host; DNS queries and responses would cross the network in "
                "cleartext. Use https:// (loopback http:// is allowed for "
                "local testing)"
            )
        return value


class UpstreamUrl(UpstreamEndpointBase):
    """Brief: URL-form upstream endpoint (udp/tcp/dot schemes).

    Inputs:
      - url: Endpoint URL with scheme (required).
      - transport / shared endpoint fields.

    Outputs:
      - UpstreamUrl model ($defs.upstream_url).
    """

    url: str = Field(
        description=(
            "Upstream URL (udp://, tcp://, or dot://). "
            "DoH uses upstream_doh or https DoH endpoints."
        ),
        pattern=r"^(udp|tcp|dot)://",
    )
    transport: Literal["udp", "tcp", "dot"] | None = None


UpstreamEndpoint = UpstreamHost | UpstreamDoh | UpstreamUrl


class UpstreamsBackup(StrictModel):
    """Brief: Backup upstream pool.

    Inputs:
      - endpoints: Backup endpoint list.
      - Optional strategy overrides.

    Outputs:
      - UpstreamsBackup model.
    """

    endpoints: list[UpstreamEndpoint] = Field(default_factory=list)
    strategy: Literal["failover", "round_robin", "random"] | None = None

    model_config = ConfigDict(extra="forbid")


class UpstreamsHealth(StrictModel):
    """Brief: Upstream health-check configuration.

    Inputs:
      - probe_* percentages, max_serv_fail, recheck timers, profile.

    Outputs:
      - UpstreamsHealth model.
    """

    profile: str | None = Field(
        default=None,
        description="Optional named health profile identifier.",
    )
    max_serv_fail: int = Field(default=3, ge=0)
    max_recheck: float = Field(default=300.0, ge=0)
    unknown_after_seconds: SecondsFloat = Field(default=300.0, ge=0)
    probe_percent: float = Field(default=1.0, ge=0, le=100)
    probe_min_percent: float = Field(default=0.5, ge=0.5, le=100)
    probe_max_percent: float = Field(default=50.0, ge=0, le=100)
    probe_increase: float = Field(default=1.0, ge=0, le=100)
    probe_decrease: float = Field(default=1.0, ge=0, le=100)


class UpstreamsConfig(StrictModel):
    """Brief: Top-level upstreams configuration.

    Inputs:
      - endpoints: Primary upstream list (required unless use_os_upstreams).
      - use_os_upstreams: Discover resolvers from the OS instead.
      - strategy / max_concurrent / backup / health.

    Outputs:
      - UpstreamsConfig model for FoghornConfig.upstreams.
    """

    endpoints: list[UpstreamEndpoint] = Field(
        default_factory=list,
        description=(
            "Primary upstream endpoints (host, DoH, or URL form). Required "
            "unless use_os_upstreams is true."
        ),
    )
    use_os_upstreams: bool = Field(
        default=False,
        description=(
            "When true, use the OS-configured DNS resolvers (e.g. "
            "/etc/resolv.conf, macOS `scutil --dns`, or Windows DNS) as "
            "UDP/53 upstreams. Cannot be combined with endpoints or backup."
        ),
    )
    strategy: Literal["failover", "round_robin", "random"] = Field(
        default="failover",
        description="Upstream selection strategy.",
    )
    max_concurrent: int = Field(
        default=1,
        ge=1,
        description="Maximum concurrent upstream queries for a client request.",
    )
    backup: UpstreamsBackup | None = None
    health: UpstreamsHealth | None = None
