"""Brief: Additional coverage tests for the ZoneRecords watchdog helpers.

Inputs:
  - None (SimpleNamespace plugin doubles and tmp_path files; no real observer
    threads are started except where explicitly stopped in-test).

Outputs:
  - None (assertions on path validation, reload and snapshot guards).
"""

from __future__ import annotations

import pathlib
from types import SimpleNamespace

import foghorn.plugins.resolve.zone_records.watchdog as wd


class _BadStr:
    """Brief: Object whose __str__ always raises.

    Inputs:
      - None.

    Outputs:
      - str() raises ValueError (used to exercise defensive branches).
    """

    def __str__(self) -> str:
        raise ValueError("no string for you")


def test_iter_watched_record_files_handles_bad_entries() -> None:
    """Brief: Bad file/bind entries are skipped; valid ones are collected.

    Inputs:
      - plugin double with a __str__-raising file path, bind entries as an
        object with .path, a dict with 'path', a plain string, a dict without
        'path', and an entry whose .path stringifies badly.

    Outputs:
      - None (assertions on the de-duplicated path list).
    """

    plugin = SimpleNamespace(
        file_paths=[_BadStr()],
        bind_paths=[
            SimpleNamespace(path="/etc/named/attr.example"),
            {"path": "/etc/named/dict.example"},
            "/etc/named/plain.example",
            {"name": "no-path"},
            SimpleNamespace(path=_BadStr()),
        ],
    )
    paths = wd._iter_watched_record_files(plugin)
    assert paths == [
        "/etc/named/attr.example",
        "/etc/named/dict.example",
        "/etc/named/plain.example",
    ]


def test_path_has_parent_reference_treats_bad_input_as_traversal() -> None:
    """Brief: Non-path input is treated as containing parent traversal.

    Inputs:
      - path_text: 42 (int; PurePath construction raises TypeError).

    Outputs:
      - None (assertions on the conservative True result).
    """

    assert wd._path_has_parent_reference(42) is True


def test_path_is_within_prefixes_matching() -> None:
    """Brief: Prefix containment is True inside, False outside.

    Inputs:
      - candidate under tmp_path vs a sibling directory prefix.

    Outputs:
      - None (assertions on both outcomes).
    """

    base = pathlib.Path("/srv/data")
    assert wd._path_is_within_prefixes(pathlib.Path("/srv/data/z.example"), [base])
    assert not wd._path_is_within_prefixes(pathlib.Path("/etc/z.example"), [base])
    assert not wd._path_is_within_prefixes(pathlib.Path("/srv/data"), [])


def test_resolve_watched_record_paths_skips_blank_and_traversal(
    tmp_path,
) -> None:
    """Brief: Blank and '..' paths are dropped from the watch list.

    Inputs:
      - plugin double with a whitespace-only path and a '..' path.

    Outputs:
      - None (assertions on the validated list).
    """

    good = tmp_path / "z.example"
    good.write_text("ok")
    plugin = SimpleNamespace(
        file_paths=["   ", str(tmp_path / ".." / "z.example"), str(good)],
        bind_paths=[],
    )
    assert wd._resolve_watched_record_paths(plugin) == [good.resolve()]


def test_resolve_watched_record_paths_rejects_absolute_when_configured(
    tmp_path,
) -> None:
    """Brief: Absolute paths are rejected when configured.

    Inputs:
      - plugin double with _watchdog_reject_absolute_paths=True and an
        absolute path.

    Outputs:
      - None (assertions on the empty validated list).
    """

    plugin = SimpleNamespace(
        file_paths=["/etc/named/z.example"],
        bind_paths=[],
        _watchdog_reject_absolute_paths=True,
    )
    assert wd._resolve_watched_record_paths(plugin) == []


def test_resolve_watched_record_paths_skips_unresolvable(
    tmp_path,
) -> None:
    """Brief: A path that fails to resolve is skipped with a warning.

    Inputs:
      - plugin double with a NUL-byte path (resolve() raises ValueError).

    Outputs:
      - None (assertions on the empty validated list).
    """

    plugin = SimpleNamespace(
        file_paths=["bad\0path.example"],
        bind_paths=[],
    )
    assert wd._resolve_watched_record_paths(plugin) == []


def test_resolve_watched_record_paths_enforces_prefix_allowlist(
    tmp_path,
) -> None:
    """Brief: Files outside the allowlist prefixes are skipped.

    Inputs:
      - plugin double with allowlist=tmp_path and a file outside tmp_path.

    Outputs:
      - None (assertions on the empty validated list).
    """

    plugin = SimpleNamespace(
        file_paths=["/etc/named/z.example"],
        bind_paths=[],
        _watchdog_path_allowlist=[tmp_path],
    )
    assert wd._resolve_watched_record_paths(plugin) == []


def test_resolve_watched_record_paths_dedupes_and_truncates(
    tmp_path,
) -> None:
    """Brief: Duplicate resolved paths collapse; the max count truncates.

    Inputs:
      - plugin double with the same file listed twice (raw and '/.' variant)
        and _watchdog_max_files=1.

    Outputs:
      - None (assertions on the single validated entry).
    """

    good = tmp_path / "z.example"
    good.write_text("ok")
    plugin = SimpleNamespace(
        file_paths=[str(good), str(good) + "/."],
        bind_paths=[],
        _watchdog_max_files=1,
    )
    assert wd._resolve_watched_record_paths(plugin) == [good.resolve()]


def test_watchdog_handler_matches_dest_path() -> None:
    """Brief: Directory-move dest paths are matched against watched files.

    Inputs:
      - handler built over one watched file; _should_reload(None, watched).

    Outputs:
      - None (assertions on the True result).
    """

    watched = [pathlib.Path("/etc/named/z.example")]
    handler = wd.WatchdogHandler(SimpleNamespace(), watched)
    assert handler._should_reload(None, "/etc/named/z.example") is True
    assert handler._should_reload(None, "/etc/named/other.example") is False
    assert handler._should_reload(None, None) is False


def test_reload_records_from_watchdog_without_lock(monkeypatch) -> None:
    """Brief: Reload proceeds and snapshots state when no records lock exists.

    Inputs:
      - plugin double with _records_lock=None; compute_changed_zones and
        send_notify_for_zones patched to no-ops.

    Outputs:
      - None (assertions that _load_records ran and state was snapshotted).
    """

    from foghorn.plugins.resolve.zone_records import helpers, notify

    monkeypatch.setattr(helpers, "compute_changed_zones", lambda *a: [])
    monkeypatch.setattr(notify, "send_notify_for_zones", lambda plugin, zones: None)

    loaded = []
    plugin = SimpleNamespace(
        _name_index={"a.example": 1},
        _zone_soa={},
        _records_lock=None,
        _last_watchdog_reload_ts=0.0,
        _watchdog_min_interval=0.0,
        _load_records=lambda: loaded.append(True),
    )
    wd.reload_records_from_watchdog(plugin)
    assert loaded == [True]
    assert plugin._last_watchdog_reload_ts > 0.0
