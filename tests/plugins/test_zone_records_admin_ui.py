"""Brief: Tests for the ZoneRecords admin UI descriptor and snapshot layout.

Inputs:
  - Temporary records files and inline record config.

Outputs:
  - None; assertions validate descriptor shape, admin-logic collection and
    snapshot payload contents. No network activity is performed.
"""

from __future__ import annotations

import json
from pathlib import Path

from foghorn.plugins.resolve.base import AdminPageSpec
from foghorn.plugins.resolve.zone_records import ZoneRecords
from foghorn.servers.webserver.admin_logic import (
    build_plugin_snapshot_payload,
    collect_admin_pages_for_response,
    collect_plugin_ui_descriptors,
)


def _make_zone_records(tmp_path: Path, name: str = "zone_records") -> ZoneRecords:
    """Brief: Build a ZoneRecords instance with one file and inline records.

    Inputs:
      - tmp_path: pytest temporary directory.
      - name: Plugin instance name.

    Outputs:
      - ZoneRecords: Instance with watchdog/polling disabled so setup()
        does not spawn background threads.
    """

    records_path = tmp_path / "zone_records.txt"
    records_path.write_text(
        "example.com|A|300|1.1.1.1\n" "www.example.com|CNAME|300|example.com.\n",
        encoding="utf-8",
    )

    return ZoneRecords(
        name=name,
        file_paths=[str(records_path)],
        records=["example.com|A|300|2.2.2.2"],
        load_mode="replace",
        merge_policy="add",
        watchdog_enabled=False,
        watchdog_poll_interval_seconds=0.0,
        axfr_zones=[],
    )


def test_descriptor_shape(tmp_path: Path) -> None:
    """Brief: Descriptor declares name, title, kind, order and layout sections.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None; assertions validate the descriptor dict contract.
    """

    plugin = _make_zone_records(tmp_path)
    try:
        desc = plugin.get_admin_ui_descriptor()
        assert desc["name"] == "zone_records"
        assert desc["title"] == "Zone Records (zone_records)"
        assert desc["kind"] == "zone_records"
        assert desc["order"] == 75
        assert desc["endpoints"] == {"snapshot": "/api/v1/plugins/zone_records/snapshot"}

        sections = desc["layout"]["sections"]
        assert [sec["id"] for sec in sections] == ["summary", "records"]

        kv_sec, table_sec = sections
        assert kv_sec["type"] == "kv"
        assert kv_sec["path"] == "summary"
        assert [row["key"] for row in kv_sec["rows"]] == [
            "zones",
            "rrsets",
            "records",
            "owners",
        ]

        assert table_sec["type"] == "table"
        assert table_sec["path"] == "records"
        assert [col["key"] for col in table_sec["columns"]] == [
            "zone",
            "owner",
            "qtype",
            "ttl",
            "value",
            "sources",
        ]
    finally:
        plugin.close()


def test_descriptor_collected_by_admin_logic(tmp_path: Path) -> None:
    """Brief: collect_plugin_ui_descriptors includes ZoneRecords plugins.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None; assertions validate admin-logic normalization of the descriptor.
    """

    plugin = _make_zone_records(tmp_path)
    try:
        items = collect_plugin_ui_descriptors([plugin])
        assert len(items) == 1
        item = items[0]
        assert item["name"] == "zone_records"
        # Single instance: the "(name)" suffix is normalized away by the collector.
        assert item["title"] == "Zone Records"
        assert item["kind"] == "zone_records"
        assert item["order"] == 75
    finally:
        plugin.close()


def test_descriptor_titles_disambiguated_for_multiple_instances(
    tmp_path: Path,
) -> None:
    """Brief: Multiple instances keep their (name) suffix in collected titles.

    Inputs:
      - tmp_path: pytest temporary directory for both instances.

    Outputs:
      - None; assertions validate multi-instance title normalization.
    """

    plugin_a = _make_zone_records(tmp_path, name="homelab_zone")
    plugin_b = _make_zone_records(tmp_path, name="guest_zone")
    try:
        items = collect_plugin_ui_descriptors([plugin_a, plugin_b])
        # Collector sorts by (order, title); both share order 75.
        assert [it["title"] for it in items] == [
            "Zone Records (guest_zone)",
            "Zone Records (homelab_zone)",
        ]
    finally:
        plugin_a.close()
        plugin_b.close()


def test_snapshot_matches_descriptor_paths(tmp_path: Path) -> None:
    """Brief: Snapshot payload exposes the paths the descriptor layout reads.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None; assertions validate summary/records presence and JSON safety.
    """

    plugin = _make_zone_records(tmp_path)
    try:
        plugin.setup()
        snap = plugin.get_http_snapshot()
        json.dumps(snap)

        summary = snap["summary"]
        for key in ("zones", "rrsets", "records", "owners"):
            assert key in summary

        rows = snap["records"]
        assert isinstance(rows, list)
        assert rows
        row = rows[0]
        for key in ("zone", "owner", "qtype", "ttl", "value", "sources"):
            assert key in row

        # The generic snapshot endpoint wraps the same payload.
        wrapped = build_plugin_snapshot_payload([plugin], "zone_records")
        json.dumps(wrapped)
    finally:
        plugin.close()


def test_admin_pages_shape(tmp_path: Path) -> None:
    """Brief: ZoneRecords exposes a single documentation admin page.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - None; assertions validate the page spec and admin-logic collection.
    """

    plugin = _make_zone_records(tmp_path)
    try:
        pages = plugin.get_admin_pages()
        assert isinstance(pages, list) and len(pages) == 1
        spec = pages[0]
        assert isinstance(spec, AdminPageSpec)
        assert spec.slug == "zone-records"
        assert spec.title == "Zone Records"
        assert spec.kind == "zone_records"
        assert spec.layout == "one_column"
        assert spec.description

        collected = collect_admin_pages_for_response([plugin])
        assert any(p["plugin"] == "zone_records" and p["slug"] == "zone-records" for p in collected)
    finally:
        plugin.close()
