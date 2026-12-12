"""Brief: Additional coverage tests for zone-records config normalizers.

Inputs:
  - None (pure functions over in-memory values; no filesystem writes).

Outputs:
  - None (assertions on normalized outputs and guard branches).
"""

from __future__ import annotations

import pathlib

from foghorn.plugins.resolve.zone_records import helpers


class _BadStr:
    """Brief: Object whose __str__ always raises.

    Inputs:
      - None.

    Outputs:
      - str() raises ValueError (exercises defensive except branches).
    """

    def __str__(self) -> str:
        raise ValueError("no string for you")


class _HostWithBadStr:
    """Brief: Typed axfr target whose .host stringifies badly.

    Inputs:
      - host: _BadStr instance; port: 53.

    Outputs:
      - Attributes exist so hasattr() checks pass, but str() raises.
    """

    host = _BadStr()
    port = 53


class _EntryWithBadPath:
    """Brief: bind entry whose .path stringifies badly.

    Inputs:
      - path: _BadStr instance.

    Outputs:
      - str(entry.path) raises, hitting the defensive fallback.
    """

    path = _BadStr()


class _EntryWithBadOrigin:
    """Brief: bind entry whose .origin access raises.

    Inputs:
      - path: "/x"; origin property raises ValueError.

    Outputs:
      - getattr(entry, "origin") raises, hitting the defensive fallback.
    """

    path = "/x"

    @property
    def origin(self) -> str:
        raise ValueError("no origin")


def test_normalize_path_allowlist_str_shorthand() -> None:
    """Brief: A single string is treated as a one-item allowlist.

    Inputs:
      - raw: "/srv/data".

    Outputs:
      - None (assertions on the single resolved prefix).
    """

    result = helpers.normalize_path_allowlist("/srv/data")
    assert len(result) == 1
    assert result[0] == pathlib.Path("/srv/data")


def test_normalize_path_allowlist_rejects_non_list() -> None:
    """Brief: Non-list, non-str input is ignored with a warning.

    Inputs:
      - raw: 42.

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_path_allowlist(42) == []


def test_path_is_within_allowlist_falls_back_on_unresolvable() -> None:
    """Brief: A NUL-byte path falls back to absolute() instead of raising.

    Inputs:
      - path_text: "bad\\0path"; allowlist: empty.

    Outputs:
      - None (assertions on the False result).
    """

    assert helpers._path_is_within_allowlist("bad\0path", []) is False


def test_normalize_paths_legacy_outside_allowlist_is_skipped() -> None:
    """Brief: A legacy path outside the allowlist is dropped.

    Inputs:
      - file_paths: ["/srv/z"]; legacy: "/etc/passwd"; allowlist: /srv.

    Outputs:
      - None (assertions that only the allowed path survives).
    """

    result = helpers.normalize_paths(
        ["/srv/z"], "/etc/passwd", path_allowlist=[pathlib.Path("/srv")]
    )
    assert result == ["/srv/z"]


def test_normalize_zone_suffixes_str_shorthand() -> None:
    """Brief: A single string becomes a one-item suffix list.

    Inputs:
      - raw: "Example.TEST.".

    Outputs:
      - None (assertions on the normalized suffix).
    """

    assert helpers.normalize_zone_suffixes("Example.TEST.") == ["example.test"]


def test_normalize_zone_suffixes_rejects_non_list() -> None:
    """Brief: Non-list, non-str input is ignored with a warning.

    Inputs:
      - raw: 42.

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_zone_suffixes(42) == []


def test_normalize_zone_suffixes_skips_blank_entries() -> None:
    """Brief: Whitespace-only entries are skipped.

    Inputs:
      - raw: ["  ", "example.test"].

    Outputs:
      - None (assertions on the single normalized suffix).
    """

    assert helpers.normalize_zone_suffixes(["  ", "example.test"]) == ["example.test"]


def test_normalize_bind_paths_none_returns_empty() -> None:
    """Brief: None bind_paths normalize to an empty list.

    Inputs:
      - raw: None.

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_bind_paths(None) == []


def test_normalize_bind_paths_str_shorthand() -> None:
    """Brief: A single string is treated as a one-item list.

    Inputs:
      - raw: "/etc/named/z.example".

    Outputs:
      - None (assertions on the single entry).
    """

    result = helpers.normalize_bind_paths("/etc/named/z.example")
    assert result == [{"path": "/etc/named/z.example", "origin": None, "ttl": None}]


def test_normalize_bind_paths_rejects_non_list() -> None:
    """Brief: Non-list input is ignored with a warning.

    Inputs:
      - raw: 42.

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_bind_paths(42) == []


def test_normalize_bind_paths_bad_path_stringifies() -> None:
    """Brief: An entry whose .path raises is skipped.

    Inputs:
      - raw: [_EntryWithBadPath()].

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_bind_paths([_EntryWithBadPath()]) == []


def test_normalize_bind_paths_bad_origin_falls_back() -> None:
    """Brief: An entry whose .origin raises still yields a valid entry.

    Inputs:
      - raw: [_EntryWithBadOrigin()].

    Outputs:
      - None (assertions on the normalized entry with origin None).
    """

    result = helpers.normalize_bind_paths([_EntryWithBadOrigin()])
    assert result == [{"path": "/x", "origin": None, "ttl": None}]


def test_normalize_bind_paths_skips_unsupported_entries() -> None:
    """Brief: Entries that are not str/mapping/.path-object are skipped.

    Inputs:
      - raw: [42].

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_bind_paths([42]) == []


def test_normalize_bind_paths_rejects_invalid_ttl() -> None:
    """Brief: A non-numeric ttl causes the entry to be skipped.

    Inputs:
      - raw: [{"path": "/x", "ttl": "abc"}].

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_bind_paths([{"path": "/x", "ttl": "abc"}]) == []


def test_normalize_axfr_notify_targets_dict_shorthand() -> None:
    """Brief: A single mapping is treated as a one-item list.

    Inputs:
      - raw: {"host": "198.51.100.1"}.

    Outputs:
      - None (assertions on the normalized target).
    """

    result = helpers.normalize_axfr_notify_targets({"host": "198.51.100.1"})
    assert len(result) == 1
    assert result[0]["host"] == "198.51.100.1"
    assert result[0]["port"] == 53


def test_normalize_axfr_notify_targets_rejects_non_list() -> None:
    """Brief: Non-list input is ignored with a warning.

    Inputs:
      - raw: 42.

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_axfr_notify_targets(42) == []


def test_normalize_axfr_notify_targets_skips_unsupported_entries() -> None:
    """Brief: Entries that are not mappings or typed targets are skipped.

    Inputs:
      - raw: [42].

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_axfr_notify_targets([42]) == []


def test_normalize_axfr_notify_targets_bad_host_stringifies() -> None:
    """Brief: A typed target whose .host raises is skipped.

    Inputs:
      - raw: [_HostWithBadStr()].

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_axfr_notify_targets([_HostWithBadStr()]) == []


def test_normalize_axfr_notify_targets_missing_host_skipped() -> None:
    """Brief: A mapping without a host is skipped.

    Inputs:
      - raw: [{"port": 53}].

    Outputs:
      - None (assertions on the empty result).
    """

    assert helpers.normalize_axfr_notify_targets([{"port": 53}]) == []
