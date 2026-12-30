"""Brief: Regression tests for the merged records list (temporary + permanent).

Inputs:
  - None (fake plugin snapshots and runtime-state stubs).

Outputs:
  - None (pytest assertions).

Covers ``execute_records_list`` merging the plugin snapshot (in-memory
permanent records from files/inline config, plus runtime-applied records)
with tracked temporary records: record_kind/source/file_path tagging,
expiry metadata enrichment, dedupe, append of tracked records missing from
the snapshot, include_expired filtering, deterministic ordering and the
404 path for unknown plugins.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, List

import pytest

from foghorn.servers.webserver import admin_logic
from foghorn.servers.webserver.admin_logic import AdminLogicHttpError


class _FakePlugin:
    """Plugin instance stub exposing a get_http_snapshot payload."""

    def __init__(self, name: str, snapshot: dict[str, Any]) -> None:
        self.name = name
        self._snapshot = snapshot

    def get_http_snapshot(self) -> dict[str, Any]:
        return self._snapshot


class _FakeState:
    """Runtime-state stub exposing tracked temporary records."""

    def __init__(self, items: List[dict[str, Any]]) -> None:
        self._items = items

    def list_temporary_records(self, **kwargs: Any) -> List[dict[str, Any]]:
        _ = kwargs
        return [dict(item) for item in self._items]


def _tracked(
    *,
    target: str,
    plugin: str,
    payload: dict[str, Any],
    expires_at_ts: float = 0.0,
    created_at_ts: float = 1000.0,
    expired: bool = False,
) -> dict[str, Any]:
    return {
        "target": target,
        "plugin": plugin,
        "payload": payload,
        "expires_at_ts": expires_at_ts,
        "created_at_ts": created_at_ts,
        "updated_at_ts": created_at_ts,
        "expired": expired,
    }


# ---------------------------------------------------------------------------
# etc_hosts merge
# ---------------------------------------------------------------------------


def test_etc_hosts_merges_permanent_and_temporary_rows() -> None:
    """Brief: etc_hosts snapshot entries and tracked temporaries merge.

    Inputs:
      - Snapshot with a file-backed entry and an "admin-temporary" entry;
        one tracked temporary record matching the admin-temporary entry.

    Outputs:
      - None; two rows — the file entry tagged permanent with file_path,
        the admin entry tagged temporary with expiry metadata.
    """

    plugin = _FakePlugin(
        "eh",
        {
            "entries": [
                {
                    "name": "a.example.com.",
                    "value": "10.0.0.1",
                    "is_reverse": False,
                    "family": "ipv4",
                    "source": "/etc/foghorn/admin_hosts",
                },
                {
                    "name": "b.example.com.",
                    "value": "10.0.0.2",
                    "is_reverse": False,
                    "family": "ipv4",
                    "source": "admin-temporary",
                },
            ]
        },
    )
    state = _FakeState(
        [
            _tracked(
                target="etc_hosts",
                plugin="eh",
                payload={"name": "b.example.com.", "value": "10.0.0.2"},
                expires_at_ts=2000.0,
            )
        ]
    )

    out = admin_logic.execute_records_list(
        plugins=[plugin],
        runtime_state=state,
        target="etc_hosts",
        plugin_name="eh",
    )

    assert out["status"] == "ok"
    assert out["count"] == 2

    temp_rows = [row for row in out["items"] if row["record_kind"] == "temporary"]
    perm_rows = [row for row in out["items"] if row["record_kind"] == "permanent"]
    assert len(temp_rows) == 1
    assert len(perm_rows) == 1

    temp_row = temp_rows[0]
    assert temp_row["name"] == "b.example.com."
    assert temp_row["source"] == "temporary"
    assert temp_row["file_path"] is None
    assert temp_row["expires_at"] is not None  # expiry metadata merged in

    perm_row = perm_rows[0]
    assert perm_row["name"] == "a.example.com."
    assert perm_row["source"] == "/etc/foghorn/admin_hosts"
    assert perm_row["file_path"] == "/etc/foghorn/admin_hosts"
    assert perm_row["expires_at"] is None


def test_etc_hosts_config_source_entry_is_permanent_without_file_path() -> None:
    """Brief: Entries without a source read as permanent "config".

    Inputs:
      - Snapshot entry whose source is absent.

    Outputs:
      - None; permanent row with source "config" and file_path None.
    """

    plugin = _FakePlugin(
        "eh",
        {"entries": [{"name": "c.example.com.", "value": "10.0.0.3"}]},
    )

    out = admin_logic.execute_records_list(
        plugins=[plugin],
        runtime_state=None,
        target="etc_hosts",
        plugin_name="eh",
    )

    assert out["count"] == 1
    row = out["items"][0]
    assert row["record_kind"] == "permanent"
    assert row["source"] == "config"
    assert row["file_path"] is None


# ---------------------------------------------------------------------------
# zone_records merge
# ---------------------------------------------------------------------------


def test_zone_records_tags_permanent_by_sources_and_temporary_by_empty() -> None:
    """Brief: zone_records sources decide permanent vs temporary.

    Inputs:
      - File-backed record, runtime-applied record (empty sources), and an
        inline-config record.

    Outputs:
      - None; file record permanent with file_path, empty-sources record
        temporary, inline record permanent without file_path.
    """

    plugin = _FakePlugin(
        "zr",
        {
            "records": [
                {
                    "zone": "example.com.",
                    "owner": "api.example.com.",
                    "qtype": "A",
                    "ttl": 300,
                    "value": "10.0.0.1",
                    "sources": ["/etc/foghorn/zones/example"],
                },
                {
                    "zone": "example.com.",
                    "owner": "tmp.example.com.",
                    "qtype": "A",
                    "ttl": 300,
                    "value": "10.0.0.9",
                    "sources": [],
                },
                {
                    "zone": "example.com.",
                    "owner": "inline.example.com.",
                    "qtype": "TXT",
                    "ttl": 300,
                    "value": "hello",
                    "sources": ["inline-config-records"],
                },
            ]
        },
    )

    out = admin_logic.execute_records_list(
        plugins=[plugin],
        runtime_state=None,
        target="zone_records",
        plugin_name="zr",
    )

    assert out["count"] == 3
    by_owner = {row["owner"]: row for row in out["items"]}

    api = by_owner["api.example.com."]
    assert api["record_kind"] == "permanent"
    assert api["file_path"] == "/etc/foghorn/zones/example"

    tmp = by_owner["tmp.example.com."]
    assert tmp["record_kind"] == "temporary"
    assert tmp["source"] == "temporary"
    assert tmp["file_path"] is None

    inline = by_owner["inline.example.com."]
    assert inline["record_kind"] == "permanent"
    assert inline["file_path"] is None


# ---------------------------------------------------------------------------
# Dedupe, append, ordering, include_expired
# ---------------------------------------------------------------------------


def test_tracked_temporary_not_duplicated_when_in_snapshot() -> None:
    """Brief: A tracked temporary already in the snapshot is not appended.

    Inputs:
      - Snapshot with one "admin-temporary" entry; tracking holds the same
        record under the normalized tracking key.

    Outputs:
      - None; exactly one row for that record, tagged temporary.
    """

    plugin = _FakePlugin(
        "eh",
        {
            "entries": [
                {
                    "name": "dup.example.com.",
                    "value": "10.0.0.4",
                    "source": "admin-temporary",
                }
            ]
        },
    )
    state = _FakeState(
        [
            _tracked(
                target="etc_hosts",
                plugin="eh",
                payload={"name": "dup.example.com.", "value": "10.0.0.4"},
            )
        ]
    )

    out = admin_logic.execute_records_list(
        plugins=[plugin],
        runtime_state=state,
        target="etc_hosts",
        plugin_name="eh",
    )

    assert out["count"] == 1
    assert out["items"][0]["record_kind"] == "temporary"


def test_tracked_temporary_missing_from_snapshot_is_appended() -> None:
    """Brief: Tracked records absent from the snapshot are appended.

    Inputs:
      - Empty snapshot (e.g. plugin reload dropped in-memory copies);
        tracking still holds one record until purge.

    Outputs:
      - None; the tracked row appears as temporary with flattened payload
        fields and expiry metadata.
    """

    plugin = _FakePlugin("eh", {"entries": []})
    state = _FakeState(
        [
            _tracked(
                target="etc_hosts",
                plugin="eh",
                payload={"name": "gone.example.com.", "value": "10.0.0.5"},
                expires_at_ts=2000.0,
            )
        ]
    )

    out = admin_logic.execute_records_list(
        plugins=[plugin],
        runtime_state=state,
        target="etc_hosts",
        plugin_name="eh",
    )

    assert out["count"] == 1
    row = out["items"][0]
    assert row["record_kind"] == "temporary"
    assert row["name"] == "gone.example.com."
    assert row["value"] == "10.0.0.5"
    assert row["expires_at"] is not None


def test_temporary_rows_sort_before_permanent() -> None:
    """Brief: Temporary rows sort ahead of permanent rows.

    Inputs:
      - Snapshot with permanent rows only; tracking adds one temporary row.

    Outputs:
      - None; first item is the temporary row.
    """

    plugin = _FakePlugin(
        "eh",
        {"entries": [{"name": "a.example.com.", "value": "10.0.0.1", "source": "/etc/hosts"}]},
    )
    state = _FakeState(
        [
            _tracked(
                target="etc_hosts",
                plugin="eh",
                payload={"name": "z.example.com.", "value": "10.0.0.9"},
            )
        ]
    )

    out = admin_logic.execute_records_list(
        plugins=[plugin],
        runtime_state=state,
        target="etc_hosts",
        plugin_name="eh",
    )

    assert out["items"][0]["record_kind"] == "temporary"
    assert out["items"][0]["name"] == "z.example.com."
    assert out["items"][1]["record_kind"] == "permanent"


def test_include_expired_false_drops_expired_temporary_only() -> None:
    """Brief: include_expired=False removes expired temporary rows only.

    Inputs:
      - One expired tracked temporary and one permanent snapshot entry.

    Outputs:
      - None; only the permanent row remains.
    """

    plugin = _FakePlugin(
        "eh",
        {"entries": [{"name": "a.example.com.", "value": "10.0.0.1", "source": "/etc/hosts"}]},
    )
    state = _FakeState(
        [
            _tracked(
                target="etc_hosts",
                plugin="eh",
                payload={"name": "old.example.com.", "value": "10.0.0.2"},
                expires_at_ts=500.0,
                expired=True,
            )
        ]
    )

    out = admin_logic.execute_records_list(
        plugins=[plugin],
        runtime_state=state,
        target="etc_hosts",
        plugin_name="eh",
        include_expired=False,
    )

    assert out["count"] == 1
    assert out["items"][0]["name"] == "a.example.com."
    assert out["items"][0]["record_kind"] == "permanent"


def test_unknown_plugin_raises_404() -> None:
    """Brief: Records-list helper rejects plugin names that are not loaded.

    Inputs:
      - Plugin list without the requested name.

    Outputs:
      - None; AdminLogicHttpError with status 404.
    """

    with pytest.raises(AdminLogicHttpError) as exc:
        admin_logic.execute_records_list(
            plugins=[SimpleNamespace(name="other")],
            runtime_state=None,
            target="etc_hosts",
            plugin_name="eh",
        )
    assert exc.value.status_code == 404
