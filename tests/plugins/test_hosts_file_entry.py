"""Brief: Tests for the HostsFileEntry model and hosts-file line parser.

Inputs/Outputs:
  - Exercises parse_hosts_file_line and HostsFileEntry validation used by
    EtcHosts to load operator hosts files.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from foghorn.plugins.resolve import hosts_common


def test_parse_hosts_file_line_valid_entry() -> None:
    """Brief: A valid line parses into a validated entry carrying all fields."""

    entry = hosts_common.parse_hosts_file_line(
        "127.0.0.1 home localhost # inline comment", source="/etc/hosts", line_no=7
    )

    assert entry is not None
    assert entry.ip == "127.0.0.1"
    assert entry.hostnames == ["home", "localhost"]
    assert entry.source == "/etc/hosts"
    assert entry.line_no == 7


def test_parse_hosts_file_line_blank_and_comment_only() -> None:
    """Brief: Blank and comment-only lines yield None (skipped, not errors)."""

    assert hosts_common.parse_hosts_file_line("\n", source="f", line_no=1) is None
    assert (
        hosts_common.parse_hosts_file_line("   # only a comment\n", source="f", line_no=2) is None
    )
    assert hosts_common.parse_hosts_file_line("", source="f", line_no=3) is None


def test_parse_hosts_file_line_malformed_raises_plain_value_error() -> None:
    """Brief: A line with an IP but no hostname raises a plain ValueError.

    The exception must NOT be a pydantic.ValidationError so callers can
    distinguish malformed lines (raise) from invalid IPs (skip).
    """

    with pytest.raises(ValueError) as exc_info:
        hosts_common.parse_hosts_file_line(
            "192.168.88.3       # <-- invalid", source="f", line_no=4
        )

    assert not isinstance(exc_info.value, ValidationError)


def test_parse_hosts_file_line_invalid_ip_raises_validation_error() -> None:
    """Brief: An unparseable IP token raises ValidationError for the caller to skip."""

    with pytest.raises(ValidationError):
        hosts_common.parse_hosts_file_line("1.①.2.3 bad.local", source="f", line_no=5)


def test_parse_hosts_file_line_ipv6() -> None:
    """Brief: IPv6 addresses parse and validate like IPv4."""

    entry = hosts_common.parse_hosts_file_line("::1 ip6-localhost", source="f", line_no=6)

    assert entry is not None
    assert entry.ip == "::1"
    assert entry.hostnames == ["ip6-localhost"]


def test_hosts_file_entry_is_frozen() -> None:
    """Brief: The entry model is immutable; mutation raises ValidationError."""

    entry = hosts_common.HostsFileEntry(ip="1.2.3.4", hostnames=["h"], source="f", line_no=1)

    with pytest.raises(ValidationError):
        entry.ip = "9.9.9.9"


def test_hosts_file_entry_validates_ip_on_construction() -> None:
    """Brief: Direct construction rejects a non-address IP via the field validator."""

    with pytest.raises(ValidationError):
        hosts_common.HostsFileEntry(ip="not-an-ip", hostnames=["h"], source="f", line_no=1)
