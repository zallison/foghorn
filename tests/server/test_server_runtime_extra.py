"""Gap-coverage tests for server_runtime validation and normalization branches.

Inputs:
  - None.

Outputs:
  - None; exercises invalid-input and fallback branches of the module-level
    validators plus DNSServer.__init__ ECS/recursion guard paths.
"""

from __future__ import annotations

from typing import Any

import pytest

from foghorn.plugins.resolve import base as plugin_base
from foghorn.servers.dns_runtime_state import DNSRuntimeState
from foghorn.servers.server_runtime import (
    DNSServer,
    _MAX_RECURSIVE_DEPTH,
    _normalize_dnssec_mode,
    _normalize_dnssec_validation,
    _validate_axfr_allow_clients,
    _validate_upstreams,
)

_STATE_ATTRS = (
    "upstream_addrs",
    "dnssec_mode",
    "dnssec_validation",
    "recursive_max_depth",
    "ecs_enabled",
    "ecs_forward_inbound",
    "ecs_synthesize_from_client_ip",
    "ecs_source_prefix_v4",
    "ecs_source_prefix_v6",
    "ecs_scope_prefix_v4",
    "ecs_scope_prefix_v6",
    "ecs_trusted_listeners",
    "ecs_trusted_client_cidrs",
    "ecs_use_for_plugin_targeting",
)


@pytest.fixture(autouse=True)
def _restore_runtime_state():
    """Brief: Restore DNSRuntimeState and DNS_CACHE mutated by DNSServer init.

    Inputs:
      - None

    Outputs:
      - None; resets class/module globals after each test.
    """

    prior = {name: getattr(DNSRuntimeState, name) for name in _STATE_ATTRS}
    old_cache = getattr(plugin_base, "DNS_CACHE", None)
    yield
    for name in _STATE_ATTRS:
        setattr(DNSRuntimeState, name, prior[name])
    plugin_base.DNS_CACHE = old_cache


class _BadBool:
    """Helper whose boolean conversion raises."""

    def __bool__(self) -> bool:
        raise ValueError("bad bool")


class _BadIterable:
    """Helper whose iteration raises."""

    def __iter__(self):
        raise ValueError("bad iter")


def _init_server(**kwargs: Any) -> DNSServer:
    """Brief: Construct DNSServer without binding a UDP socket.

    Inputs:
      - **kwargs: DNSServer keyword overrides.

    Outputs:
      - DNSServer: Unbound instance with cached backend and no socket.
    """

    kwargs.setdefault("cache", object())
    kwargs.setdefault("create_server", False)
    return DNSServer("127.0.0.1", 5300, [], [], **kwargs)


def test_normalize_dnssec_mode_invalid_and_blank_inputs() -> None:
    """Brief: Invalid dnssec_mode values warn and fall back to ignore.

    Inputs:
      - None

    Outputs:
      - None; asserts fallback and case/whitespace normalization.
    """

    assert _normalize_dnssec_mode("bogus") == "ignore"
    assert _normalize_dnssec_mode(None) == "ignore"
    assert _normalize_dnssec_mode("") == "ignore"
    assert _normalize_dnssec_mode(123) == "ignore"
    assert _normalize_dnssec_mode("  VALIDATE ") == "validate"
    assert _normalize_dnssec_mode("Passthrough") == "passthrough"


def test_normalize_dnssec_validation_invalid_and_blank_inputs() -> None:
    """Brief: Invalid dnssec_validation values warn and fall back to upstream_ad.

    Inputs:
      - None

    Outputs:
      - None; asserts fallback and case/whitespace normalization.
    """

    assert _normalize_dnssec_validation("bogus") == "upstream_ad"
    assert _normalize_dnssec_validation(None) == "upstream_ad"
    assert _normalize_dnssec_validation("") == "upstream_ad"
    assert _normalize_dnssec_validation(42) == "upstream_ad"
    assert _normalize_dnssec_validation(" LOCAL_EXTENDED ") == "local_extended"
    assert _normalize_dnssec_validation("Local") == "local"


def test_validate_axfr_allow_clients_skips_blank_and_invalid_entries() -> None:
    """Brief: Blank and unparseable CIDR entries are skipped, valid ones kept.

    Inputs:
      - None

    Outputs:
      - None; asserts canonical CIDR strings survive normalization.
    """

    result = _validate_axfr_allow_clients(
        ["", None, "   ", "10.0.0.0/8", "not-a-cidr", "192.168.1.1"]
    )
    assert result == ["10.0.0.0/8", "192.168.1.1/32"]


def test_validate_axfr_allow_clients_none_and_non_iterable() -> None:
    """Brief: None yields empty list; non-iterable input warns and yields empty.

    Inputs:
      - None

    Outputs:
      - None; asserts defensive handling of unusable input types.
    """

    assert _validate_axfr_allow_clients(None) == []
    assert _validate_axfr_allow_clients(5) == []
    assert _validate_axfr_allow_clients(object()) == []


def test_validate_upstreams_none_and_non_list() -> None:
    """Brief: None and non-list upstream containers yield empty lists.

    Inputs:
      - None

    Outputs:
      - None; asserts type-guard branches of _validate_upstreams.
    """

    assert _validate_upstreams(None) == []
    assert _validate_upstreams("not-a-list") == []
    assert _validate_upstreams({"host": "1.1.1.1"}) == []
    assert _validate_upstreams(42) == []


def test_validate_upstreams_skips_non_dict_entries() -> None:
    """Brief: Non-mapping upstream entries are ignored with a warning.

    Inputs:
      - None

    Outputs:
      - None; asserts only mapping entries survive validation.
    """

    result = _validate_upstreams(["nope", None, 5, {"host": "1.1.1.1", "port": 5353}])
    assert result == [{"host": "1.1.1.1", "port": 5353, "transport": "udp"}]


def test_validate_upstreams_invalid_transport_ignored() -> None:
    """Brief: Unsupported transports are rejected; case is normalized.

    Inputs:
      - None

    Outputs:
      - None; asserts transport allowlist enforcement.
    """

    result = _validate_upstreams(
        [
            {"host": "1.1.1.1", "transport": "quic"},
            {"host": "2.2.2.2", "transport": "TCP"},
            {"host": "3.3.3.3", "transport": None},
            {"host": "4.4.4.4", "transport": ""},
        ]
    )
    assert result == [
        {"host": "2.2.2.2", "port": 53, "transport": "tcp"},
        {"host": "3.3.3.3", "port": 53, "transport": "udp"},
        {"host": "4.4.4.4", "port": 53, "transport": "udp"},
    ]


def test_validate_upstreams_doh_missing_url_rejected() -> None:
    """Brief: DoH upstreams without url/endpoint are rejected.

    Inputs:
      - None

    Outputs:
      - None; asserts the missing-URL guard branch.
    """

    assert _validate_upstreams([{"transport": "doh"}]) == []
    assert _validate_upstreams([{"transport": "doh", "url": "   "}]) == []
    assert _validate_upstreams([{"transport": "doh", "url": None}]) == []


def test_validate_upstreams_doh_invalid_url_rejected() -> None:
    """Brief: DoH upstreams with non-http(s) or netloc-less URLs are rejected.

    Inputs:
      - None

    Outputs:
      - None; asserts URL scheme/netloc validation.
    """

    assert _validate_upstreams([{"transport": "doh", "url": "ftp://x/dns-query"}]) == []
    assert _validate_upstreams([{"transport": "doh", "endpoint": "not-a-url"}]) == []
    assert _validate_upstreams([{"transport": "doh", "url": "https://"}]) == []


def test_validate_upstreams_doh_valid_urls_kept() -> None:
    """Brief: Valid DoH upstreams keep url and gain one from endpoint fallback.

    Inputs:
      - None

    Outputs:
      - None; asserts endpoint->url promotion and url passthrough.
    """

    result = _validate_upstreams(
        [
            {"transport": "doh", "endpoint": "https://dns.example/dns-query"},
            {"transport": "doh", "url": "http://1.1.1.1/dns-query"},
        ]
    )
    assert result == [
        {
            "transport": "doh",
            "endpoint": "https://dns.example/dns-query",
            "url": "https://dns.example/dns-query",
        },
        {"transport": "doh", "url": "http://1.1.1.1/dns-query"},
    ]


def test_validate_upstreams_missing_host_rejected() -> None:
    """Brief: Non-DoH upstreams without a host are rejected.

    Inputs:
      - None

    Outputs:
      - None; asserts the missing-host guard for udp/tcp/dot.
    """

    assert _validate_upstreams([{"transport": "udp"}]) == []
    assert _validate_upstreams([{"transport": "dot", "host": "   "}]) == []
    assert _validate_upstreams([{"transport": "tcp", "host": None}]) == []


def test_validate_upstreams_invalid_port_rejected() -> None:
    """Brief: Non-integer ports are rejected with a warning.

    Inputs:
      - None

    Outputs:
      - None; asserts int() failure handling for the port field.
    """

    assert _validate_upstreams([{"host": "1.1.1.1", "port": "abc"}]) == []
    assert _validate_upstreams([{"host": "1.1.1.1", "port": None}]) == []
    assert _validate_upstreams([{"host": "1.1.1.1", "port": object()}]) == []


def test_validate_upstreams_port_out_of_range_rejected() -> None:
    """Brief: Ports outside 1..65535 are rejected.

    Inputs:
      - None

    Outputs:
      - None; asserts boundary enforcement on the port field.
    """

    assert _validate_upstreams([{"host": "1.1.1.1", "port": 0}]) == []
    assert _validate_upstreams([{"host": "1.1.1.1", "port": -1}]) == []
    assert _validate_upstreams([{"host": "1.1.1.1", "port": 65536}]) == []


def test_validate_upstreams_default_ports_per_transport() -> None:
    """Brief: Missing ports default to 853 for dot and 53 otherwise.

    Inputs:
      - None

    Outputs:
      - None; asserts transport-specific default ports.
    """

    result = _validate_upstreams(
        [
            {"host": "1.1.1.1", "transport": "dot"},
            {"host": "2.2.2.2", "transport": "tcp"},
            {"host": "3.3.3.3"},
        ]
    )
    assert [up["port"] for up in result] == [853, 53, 53]


def test_init_clamps_recursive_max_depth_with_warning() -> None:
    """Brief: Out-of-range recursive_max_depth is clamped into 1.._MAX_RECURSIVE_DEPTH.

    Inputs:
      - None

    Outputs:
      - None; asserts clamping to the ceiling and the floor.
    """

    _init_server(recursive_max_depth=99)
    assert DNSRuntimeState.recursive_max_depth == _MAX_RECURSIVE_DEPTH

    _init_server(recursive_max_depth=0)
    assert DNSRuntimeState.recursive_max_depth == 1

    _init_server(recursive_max_depth=-5)
    assert DNSRuntimeState.recursive_max_depth == 1


def test_init_invalid_recursive_max_depth_falls_back_to_default() -> None:
    """Brief: Non-integer recursive_max_depth falls back to 12.

    Inputs:
      - None

    Outputs:
      - None; asserts the int() failure branch of __init__.
    """

    _init_server(recursive_max_depth="abc")
    assert DNSRuntimeState.recursive_max_depth == 12


def test_init_ecs_bool_conversion_failures_fall_back_false() -> None:
    """Brief: ECS boolean knobs that raise on bool() default to False.

    Inputs:
      - None

    Outputs:
      - None; asserts except-branch defaults for ECS feature flags.
    """

    _init_server(
        ecs_enabled=_BadBool(),
        ecs_forward_inbound=_BadBool(),
        ecs_synthesize_from_client_ip=_BadBool(),
        ecs_use_for_plugin_targeting=_BadBool(),
    )
    assert DNSRuntimeState.ecs_enabled is False
    assert DNSRuntimeState.ecs_forward_inbound is False
    assert DNSRuntimeState.ecs_synthesize_from_client_ip is False
    assert DNSRuntimeState.ecs_use_for_plugin_targeting is False


def test_init_ecs_prefix_conversion_failures_fall_back_to_defaults() -> None:
    """Brief: ECS prefix knobs that raise on int() use documented defaults.

    Inputs:
      - None

    Outputs:
      - None; asserts 24/56/0/0 fallbacks for invalid prefix configs.
    """

    _init_server(
        ecs_source_prefix_v4="abc",
        ecs_source_prefix_v6="abc",
        ecs_scope_prefix_v4="abc",
        ecs_scope_prefix_v6="abc",
    )
    assert DNSRuntimeState.ecs_source_prefix_v4 == 24
    assert DNSRuntimeState.ecs_source_prefix_v6 == 56
    assert DNSRuntimeState.ecs_scope_prefix_v4 == 0
    assert DNSRuntimeState.ecs_scope_prefix_v6 == 0


def test_init_ecs_trusted_listeners_bad_iterable_yields_empty() -> None:
    """Brief: Non-iterable ecs_trusted_listeners degrades to an empty list.

    Inputs:
      - None

    Outputs:
      - None; asserts the except-branch of listener normalization.
    """

    _init_server(ecs_trusted_listeners=_BadIterable())
    assert DNSRuntimeState.ecs_trusted_listeners == []


def test_init_ecs_trusted_listeners_normalization() -> None:
    """Brief: Listener aliases expand to transport names; blanks and junk drop.

    Inputs:
      - None

    Outputs:
      - None; asserts secure/unsecure expansion, dedupe, and filtering.
    """

    _init_server(
        ecs_trusted_listeners=[
            "secure",
            "UNSECURE",
            "insecure",
            "  udp  ",
            "",
            None,
            "bogus",
            "dot",
            "doh",
        ]
    )
    assert DNSRuntimeState.ecs_trusted_listeners == ["dot", "doh", "udp", "tcp"]


def test_init_ecs_trusted_client_cidrs_bad_iterable_yields_empty() -> None:
    """Brief: Non-iterable ecs_trusted_client_cidrs degrades to an empty list.

    Inputs:
      - None

    Outputs:
      - None; asserts the except-branch of CIDR normalization.
    """

    _init_server(ecs_trusted_client_cidrs=_BadIterable())
    assert DNSRuntimeState.ecs_trusted_client_cidrs == []


def test_init_ecs_trusted_client_cidrs_normalization() -> None:
    """Brief: Valid CIDRs canonicalize; blanks and unparseable entries drop.

    Inputs:
      - None

    Outputs:
      - None; asserts normalized CIDR list content and ordering.
    """

    _init_server(
        ecs_trusted_client_cidrs=[
            "10.0.0.0/8",
            "",
            "   ",
            "bogus",
            " 192.168.1.0/24 ",
            "172.16.5.5",
        ]
    )
    assert DNSRuntimeState.ecs_trusted_client_cidrs == [
        "10.0.0.0/8",
        "192.168.1.0/24",
        "172.16.5.5/32",
    ]


def test_init_invalid_dnssec_inputs_fall_back_with_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Brief: DNSServer init normalizes invalid dnssec knobs via the helpers.

    Inputs:
      - caplog: pytest log capture fixture.

    Outputs:
      - None; asserts fallback values and warning emission through __init__.
    """

    with caplog.at_level("WARNING", logger="foghorn.server"):
        _init_server(dnssec_mode="bogus", dnssec_validation="bogus")
    assert DNSRuntimeState.dnssec_mode == "ignore"
    assert DNSRuntimeState.dnssec_validation == "upstream_ad"
    assert "Invalid dnssec_mode" in caplog.text
    assert "Invalid dnssec_validation" in caplog.text
