"""Brief: Unit tests for foghorn.config.models without writing schema files.

Inputs:
  - None; constructs FoghornConfig and nested models in-memory.

Outputs:
  - Assertions on required fields, defaults, and JSON Schema emission basics.
"""

from __future__ import annotations

from foghorn.config.models import FoghornConfig, UpstreamHost
from foghorn.config.models.server import EcsFeatureConfig, ServerConfig
from foghorn.config.models.upstreams import (
    UpstreamDoh,
    UpstreamsConfig,
    UpstreamsHealth,
)


def test_foghorn_config_requires_server() -> None:
    """Brief: FoghornConfig requires a server block.

    Inputs:
      - None.

    Outputs:
      - None; asserts model_json_schema lists server as required.
    """

    schema = FoghornConfig.model_json_schema(mode="validation")
    assert "server" in schema.get("required", [])


def test_foghorn_config_accepts_minimal_server() -> None:
    """Brief: Empty server mapping is a valid FoghornConfig.

    Inputs:
      - None.

    Outputs:
      - None; constructs FoghornConfig(server={}) successfully.
    """

    cfg = FoghornConfig(server=ServerConfig())
    assert cfg.server is not None
    assert cfg.upstreams is None


def test_ecs_feature_defaults() -> None:
    """Brief: ECS feature model exposes expected defaults and bounds.

    Inputs:
      - None.

    Outputs:
      - None; asserts key defaults on EcsFeatureConfig.
    """

    ecs = EcsFeatureConfig()
    assert ecs.enabled is False
    assert ecs.source_prefix_v4 == 24
    assert ecs.source_prefix_v6 == 56
    assert ecs.trusted_listeners == []


def test_upstreams_health_and_host_defaults() -> None:
    """Brief: Upstream health and host models carry documented defaults.

    Inputs:
      - None.

    Outputs:
      - None; asserts health probe defaults and host transport default.
    """

    health = UpstreamsHealth()
    assert health.max_serv_fail == 3
    assert health.probe_percent == 1.0

    host = UpstreamHost(host="1.1.1.1")
    assert host.port == 53
    assert host.transport == "udp"

    ups = UpstreamsConfig(endpoints=[host])
    assert ups.strategy == "failover"
    assert ups.max_concurrent == 1


def test_upstream_doh_refuses_plaintext_http_to_remote_hosts() -> None:
    """Brief: DoH upstream http:// URLs fail validation for non-loopback hosts.

    Inputs:
      - Non-loopback http(s) DoH URLs and loopback/https equivalents.

    Outputs:
      - None; asserts ValidationError for http:// to remote hosts (hostname
        and IP forms, case-insensitive scheme) and acceptance for https://
        and loopback http:// (local testing).
    """
    import pytest
    from pydantic import ValidationError

    for url in (
        "http://dns.example/dns-query",
        "http://192.0.2.1:8086/dns-query",
        "HTTP://dns.example/dns-query",
        "http://[2001:db8::1]/dns-query",
    ):
        with pytest.raises(ValidationError, match="plaintext http"):
            UpstreamDoh(url=url)

    # https stays the default encrypted posture; loopback http is allowed
    # for local testing (e.g. a foghorn DoH server on 127.0.0.1).
    assert UpstreamDoh(url="https://dns.google/dns-query").url == ("https://dns.google/dns-query")
    assert UpstreamDoh(url="http://127.0.0.1:8086/dns-query").url == (
        "http://127.0.0.1:8086/dns-query"
    )
    assert UpstreamDoh(url="http://localhost/dns-query").url == ("http://localhost/dns-query")
    assert UpstreamDoh(url="http://[::1]:8086/dns-query").url == ("http://[::1]:8086/dns-query")

    # The refusal also propagates through the endpoints list union.
    with pytest.raises(ValidationError):
        UpstreamsConfig(endpoints=[{"transport": "doh", "url": "http://dns.example/dns-query"}])
