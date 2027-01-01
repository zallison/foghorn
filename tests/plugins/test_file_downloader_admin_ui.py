"""
Brief: Tests for the FileDownloader admin UI descriptor and snapshot helpers.

Inputs:
  - None directly; uses pytest fixtures such as tmp_path and monkeypatch.

Outputs:
  - None; assertions validate descriptor shape, admin-logic collection and
    snapshot payload contents. No network activity is performed.
"""

import json
import os
import time
from datetime import datetime, timezone

import pytest

import foghorn.plugins.resolve.file_downloader as file_downloader_mod
from foghorn.plugins.resolve.base import AdminPageSpec
from foghorn.plugins.resolve.file_downloader import FileDownloader
from foghorn.servers.webserver.admin_logic import (
    build_plugin_snapshot_payload,
    collect_admin_pages_for_response,
    collect_plugin_ui_descriptors,
)

LIST_URL = "https://example.com/lists/ads.txt"
# Fixed epoch (2023-11-14 UTC) used for deterministic mtimes: far enough in
# the past that an interval-based freshness check always reports "stale".
FIXED_EPOCH = 1_700_000_000


@pytest.fixture(autouse=True)
def _stub_file_downloader_dns(monkeypatch):
    """Brief: Stub getaddrinfo so URL private-host checks never hit live DNS.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture.

    Outputs:
      - None; socket.getaddrinfo raises gaierror (treated as non-private).
    """

    def _no_live_dns(host, port, *args, **kwargs):  # noqa: ANN001, ARG001
        raise file_downloader_mod.socket.gaierror(
            getattr(file_downloader_mod.socket, "EAI_NONAME", -2),
            f"mocked NXDOMAIN for {host!r}",
        )

    monkeypatch.setattr(file_downloader_mod.socket, "getaddrinfo", _no_live_dns)


@pytest.fixture
def downloader(tmp_path):
    """Brief: Construct FileDownloader with a temp download path and one URL.

    Inputs:
      - tmp_path (pathlib.Path): Pytest-provided temporary directory.

    Outputs:
      - FileDownloader: Instance configured with one URL and temp path.
    """

    return FileDownloader(
        name="lists_dl",
        download_path=str(tmp_path),
        urls=[LIST_URL],
        url_files=[],
    )


def test_descriptor_shape(downloader):
    """Brief: Descriptor declares name, title, kind, order and layout sections.

    Inputs:
      - downloader: FileDownloader fixture.

    Outputs:
      - None; assertions validate the descriptor dict contract.
    """

    desc = downloader.get_admin_ui_descriptor()
    assert desc["name"] == "lists_dl"
    assert desc["title"] == "File Downloader (lists_dl)"
    assert desc["kind"] == "file_downloader"
    assert desc["order"] == 90
    assert desc["endpoints"] == {"snapshot": "/api/v1/plugins/lists_dl/snapshot"}

    sections = desc["layout"]["sections"]
    assert [sec["id"] for sec in sections] == ["lists", "status"]

    table_sec, kv_sec = sections
    assert table_sec["type"] == "table"
    assert table_sec["path"] == "lists"
    assert [col["key"] for col in table_sec["columns"]] == [
        "url",
        "file",
        "size",
        "updated",
        "status",
    ]

    assert kv_sec["type"] == "kv"
    assert kv_sec["path"] == "downloader"
    assert [row["key"] for row in kv_sec["rows"]] == [
        "download_path",
        "url_count",
        "files_present",
        "interval_seconds",
        "last_run",
        "head_check",
        "allow_private_hosts",
    ]


def test_descriptor_collected_by_admin_logic(downloader):
    """Brief: collect_plugin_ui_descriptors includes FileDownloader plugins.

    Inputs:
      - downloader: FileDownloader fixture.

    Outputs:
      - None; assertions validate admin-logic normalization of the descriptor.
    """

    items = collect_plugin_ui_descriptors([downloader])
    assert len(items) == 1
    item = items[0]
    assert item["name"] == "lists_dl"
    # Single instance: the "(name)" suffix is normalized away by the collector.
    assert item["title"] == "File Downloader"
    assert item["kind"] == "file_downloader"
    assert item["order"] == 90


def test_descriptor_titles_disambiguated_for_multiple_instances(tmp_path):
    """Brief: Multiple instances keep their (name) suffix in collected titles.

    Inputs:
      - tmp_path: Temporary download directory for both instances.

    Outputs:
      - None; assertions validate multi-instance title normalization.
    """

    dl_a = FileDownloader(name="ads_dl", download_path=str(tmp_path), urls=[], url_files=[])
    dl_b = FileDownloader(name="tracking_dl", download_path=str(tmp_path), urls=[], url_files=[])
    items = collect_plugin_ui_descriptors([dl_a, dl_b])
    assert [it["title"] for it in items] == [
        "File Downloader (ads_dl)",
        "File Downloader (tracking_dl)",
    ]


def test_snapshot_base_keys_and_json_safe(downloader):
    """Brief: Snapshot keeps base summary/config_items and is JSON-safe.

    Inputs:
      - downloader: FileDownloader fixture.

    Outputs:
      - None; assertions validate the payload shape.
    """

    snap = downloader.get_http_snapshot()
    json.dumps(snap)
    assert snap["summary"]["name"] == "lists_dl"
    assert isinstance(snap["config_items"], list)


def test_snapshot_downloader_state_defaults(downloader, tmp_path):
    """Brief: Downloader state reflects config and an empty download dir.

    Inputs:
      - downloader: FileDownloader fixture.
      - tmp_path: Temporary download directory (no files created).

    Outputs:
      - None; assertions validate derived state values.
    """

    snap = downloader.get_http_snapshot()
    dl = snap["downloader"]
    assert dl["download_path"] == str(tmp_path)
    assert dl["url_count"] == 1
    assert dl["files_present"] == 0
    assert dl["interval_seconds"] is None
    assert dl["last_run"] is None
    assert dl["head_check"] == "stale"
    assert dl["allow_private_hosts"] is False


def test_snapshot_lists_row_missing_file(downloader):
    """Brief: URLs without a local file report status 'missing'.

    Inputs:
      - downloader: FileDownloader fixture.

    Outputs:
      - None; assertions validate the per-URL row fields.
    """

    snap = downloader.get_http_snapshot()
    rows = snap["lists"]
    assert len(rows) == 1
    row = rows[0]
    assert row["url"] == LIST_URL
    assert row["file"] == "ads.txt"
    assert row["size"] is None
    assert row["updated"] is None
    assert row["status"] == "missing"


def test_snapshot_lists_row_present_and_updated(downloader, tmp_path):
    """Brief: Existing local files report size, mtime and status 'ok'.

    Inputs:
      - downloader: FileDownloader fixture (no refresh interval configured).
      - tmp_path: Temporary download directory with a pre-created list file.

    Outputs:
      - None; assertions validate file stats and the 'ok' status.
    """

    fpath = tmp_path / "ads.txt"
    fpath.write_text("example.com\nother.example\n")
    os.utime(fpath, (FIXED_EPOCH, FIXED_EPOCH))

    snap = downloader.get_http_snapshot()
    row = snap["lists"][0]
    assert row["status"] == "ok"
    assert row["size"] == fpath.stat().st_size
    expected = datetime.fromtimestamp(FIXED_EPOCH, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    assert row["updated"] == expected
    assert snap["downloader"]["files_present"] == 1


def test_snapshot_lists_row_stale_when_interval_elapsed(tmp_path):
    """Brief: Files older than the refresh interval report status 'stale'.

    Inputs:
      - tmp_path: Temporary download directory with an aged list file.

    Outputs:
      - None; assertions validate interval-based freshness status.
    """

    dl = FileDownloader(
        name="stale_dl",
        download_path=str(tmp_path),
        urls=[LIST_URL],
        url_files=[],
        interval_days=1,
    )
    assert dl.interval_seconds == 86400

    fpath = tmp_path / "ads.txt"
    fpath.write_text("example.com\n")
    os.utime(fpath, (FIXED_EPOCH, FIXED_EPOCH))

    snap = dl.get_http_snapshot()
    assert snap["lists"][0]["status"] == "stale"
    assert snap["downloader"]["files_present"] == 1


def test_snapshot_lists_row_failing_overrides_present(downloader, tmp_path):
    """Brief: Recorded failures report status 'failing' even with a local file.

    Inputs:
      - downloader: FileDownloader fixture with a pre-created list file.
      - tmp_path: Temporary download directory.

    Outputs:
      - None; assertions validate failure status precedence.
    """

    fpath = tmp_path / "ads.txt"
    fpath.write_text("example.com\n")
    downloader._record_failure(LIST_URL, time.time())

    snap = downloader.get_http_snapshot()
    row = snap["lists"][0]
    assert row["status"] == "failing"
    assert row["size"] == fpath.stat().st_size


def test_snapshot_hashed_filename_option(tmp_path):
    """Brief: Per-URL hash_filenames selects the hashed local filename.

    Inputs:
      - tmp_path: Temporary download directory.

    Outputs:
      - None; assertions validate the filename derivation for hashed URLs.
    """

    dl = FileDownloader(
        name="hash_dl",
        download_path=str(tmp_path),
        urls=[{"url": LIST_URL, "hash_filenames": True}],
        url_files=[],
    )
    snap = dl.get_http_snapshot()
    row = snap["lists"][0]
    assert row["url"] == LIST_URL
    assert row["file"] == dl._make_hashed_filename(LIST_URL)


def test_snapshot_payload_via_admin_logic(downloader):
    """Brief: build_plugin_snapshot_payload serves the enriched snapshot.

    Inputs:
      - downloader: FileDownloader fixture.

    Outputs:
      - None; assertions validate the admin-logic payload wrapper.
    """

    payload = build_plugin_snapshot_payload([downloader], "lists_dl")
    assert payload["plugin"] == "lists_dl"
    data = payload["data"]
    assert isinstance(data["lists"], list)
    assert "downloader" in data
    json.dumps(payload)


def test_admin_pages_shape(downloader):
    """Brief: FileDownloader exposes a single documentation admin page.

    Inputs:
      - downloader: FileDownloader fixture.

    Outputs:
      - None; assertions validate the page spec and admin-logic collection.
    """

    pages = downloader.get_admin_pages()
    assert isinstance(pages, list) and len(pages) == 1
    spec = pages[0]
    assert isinstance(spec, AdminPageSpec)
    assert spec.slug == "file-downloader"
    assert spec.title == "File Downloader"
    assert spec.kind == "file_downloader"
    assert spec.layout == "one_column"
    assert spec.description

    collected = collect_admin_pages_for_response([downloader])
    assert any(p["plugin"] == "lists_dl" and p["slug"] == "file-downloader" for p in collected)
