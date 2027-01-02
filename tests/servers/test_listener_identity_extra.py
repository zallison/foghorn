"""Brief: Tests for the listener bind-address identity registry.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import pytest

from foghorn.servers.listener_identity import (
    clear_listener_bind_addresses,
    clear_listener_bound_sockets,
    get_listener_bind_address,
    get_listener_bound_socket,
    set_listener_bind_address,
    set_listener_bound_socket,
)


@pytest.fixture(autouse=True)
def _clear_registry():
    """Brief: Keep the process-wide registries isolated between tests.

    Inputs:
      - None

    Outputs:
      - None; clears both registries before and after each test.
    """

    clear_listener_bind_addresses()
    clear_listener_bound_sockets()
    yield
    clear_listener_bind_addresses()
    clear_listener_bound_sockets()


def test_set_and_get_roundtrip() -> None:
    """Brief: A recorded bind address is returned as host:port.

    Inputs:
      - None

    Outputs:
      - None; asserts the stored value for each protocol.
    """

    set_listener_bind_address("udp", "127.0.0.1", 53)
    set_listener_bind_address("doh", "0.0.0.0", 8153)

    assert get_listener_bind_address("udp") == "127.0.0.1:53"
    assert get_listener_bind_address("doh") == "0.0.0.0:8153"


def test_unregistered_protocol_returns_none() -> None:
    """Brief: Unknown or empty protocols resolve to None.

    Inputs:
      - None

    Outputs:
      - None; asserts None for missing, empty, and whitespace protocols.
    """

    assert get_listener_bind_address("tcp") is None
    assert get_listener_bind_address("") is None
    assert get_listener_bind_address("   ") is None


def test_set_ignores_empty_protocol_host_or_port() -> None:
    """Brief: Incomplete registrations are dropped, not stored.

    Inputs:
      - None

    Outputs:
      - None; asserts empty protocol/host/port values are not recorded.
    """

    set_listener_bind_address("", "127.0.0.1", 53)
    set_listener_bind_address("udp", "  ", 53)
    set_listener_bind_address("tcp", "127.0.0.1", "")

    assert get_listener_bind_address("") is None
    assert get_listener_bind_address("udp") is None
    assert get_listener_bind_address("tcp") is None


def test_set_overwrites_prior_value() -> None:
    """Brief: Re-registering a protocol replaces the previous bind address.

    Inputs:
      - None

    Outputs:
      - None; asserts the latest value wins.
    """

    set_listener_bind_address("udp", "127.0.0.1", 53)
    set_listener_bind_address("udp", "192.0.2.1", 5353)

    assert get_listener_bind_address("udp") == "192.0.2.1:5353"


def test_clear_drops_all_entries() -> None:
    """Brief: Clearing the registry removes every recorded address.

    Inputs:
      - None

    Outputs:
      - None; asserts all protocols resolve to None after clearing.
    """

    set_listener_bind_address("udp", "127.0.0.1", 53)
    set_listener_bind_address("dot", "127.0.0.1", 853)

    clear_listener_bind_addresses()

    assert get_listener_bind_address("udp") is None
    assert get_listener_bind_address("dot") is None


def test_bound_socket_roundtrip() -> None:
    """Brief: A recorded bound socket address is returned as (host, port).

    Inputs:
      - None

    Outputs:
      - None; asserts the stored tuple for each protocol and None for
        unknown/empty protocols.
    """

    set_listener_bound_socket("udp", "0.0.0.0", 53)
    set_listener_bound_socket("tcp", "10.0.0.5", 5353)

    assert get_listener_bound_socket("udp") == ("0.0.0.0", 53)
    assert get_listener_bound_socket("tcp") == ("10.0.0.5", 5353)
    assert get_listener_bound_socket("dot") is None
    assert get_listener_bound_socket("") is None
    assert get_listener_bound_socket("   ") is None


def test_bound_socket_ignores_incomplete_or_invalid_registrations() -> None:
    """Brief: Empty protocol/host and non-integer ports are dropped.

    Inputs:
      - None

    Outputs:
      - None; asserts nothing is recorded for bad registrations.
    """

    set_listener_bound_socket("", "127.0.0.1", 53)
    set_listener_bound_socket("udp", "  ", 53)
    set_listener_bound_socket("udp", "127.0.0.1", "not-a-port")

    assert get_listener_bound_socket("udp") is None


def test_bound_socket_overwrites_prior_value() -> None:
    """Brief: Re-registering a protocol replaces the bound socket address.

    Inputs:
      - None

    Outputs:
      - None; asserts the latest (host, port) wins.
    """

    set_listener_bound_socket("udp", "127.0.0.1", 53)
    set_listener_bound_socket("udp", "0.0.0.0", 5353)

    assert get_listener_bound_socket("udp") == ("0.0.0.0", 5353)


def test_clear_bound_sockets_drops_all_entries() -> None:
    """Brief: Clearing the bound-socket registry removes every entry.

    Inputs:
      - None

    Outputs:
      - None; asserts all protocols resolve to None after clearing.
    """

    set_listener_bound_socket("udp", "0.0.0.0", 53)
    set_listener_bound_socket("doh", "127.0.0.1", 8153)

    clear_listener_bound_sockets()

    assert get_listener_bound_socket("udp") is None
    assert get_listener_bound_socket("doh") is None


def test_clear_bind_addresses_also_clears_bound_sockets() -> None:
    """Brief: The per-run clear wipes both registries together.

    Inputs:
      - None

    Outputs:
      - None; asserts a bound socket recorded before the clear is gone.
    """

    set_listener_bound_socket("udp", "0.0.0.0", 53)
    set_listener_bind_address("udp", "0.0.0.0", 53)

    clear_listener_bind_addresses()

    assert get_listener_bound_socket("udp") is None
    assert get_listener_bind_address("udp") is None
