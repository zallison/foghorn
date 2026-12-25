"""Brief: data_root containment tests for file-path plugin configuration.

Inputs:
  - tmp_path-based server.data_root overrides via foghorn.utils.safe_paths.

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

import logging
import os

import pytest

from foghorn.utils import safe_paths


@pytest.fixture
def data_root(tmp_path):
    """Brief: Set server.data_root to a temp dir and restore it afterwards.

    Inputs:
      - tmp_path: pytest temp directory fixture.

    Outputs:
      - str: The data_root directory path; prior value restored after the test.
    """
    previous = safe_paths.get_data_root()
    root = str(tmp_path / "var")
    os.makedirs(root, exist_ok=True)
    safe_paths.set_data_root(root)
    yield root
    safe_paths.set_data_root(previous)


def test_filter_db_path_escape_raises(data_root) -> None:
    """Brief: Filter rejects a db_path escaping data_root during setup.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the Filter db_path.
    """
    from foghorn.plugins.resolve.filter import Filter

    plugin = Filter(db_path="/etc/evil.db", default="deny")
    with pytest.raises(ValueError, match="Filter db_path"):
        plugin.setup()


def test_filter_db_path_inside_root_resolves(data_root) -> None:
    """Brief: Filter accepts a db_path under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts setup() stores the resolved db_path.
    """
    from foghorn.plugins.resolve.filter import Filter

    db = os.path.join(data_root, "filter.db")
    plugin = Filter(db_path=db, default="deny")
    plugin.setup()
    assert plugin.db_path == db


def test_filter_list_files_resolve_under_data_root(data_root) -> None:
    """Brief: Filter list-file globs resolve relative paths under data_root.

    Inputs:
      - data_root fixture; a real list file created under data_root.

    Outputs:
      - None: asserts the glob target expands to the contained path.
    """
    from foghorn.plugins.resolve.filter import Filter

    list_file = os.path.join(data_root, "a.txt")
    with open(list_file, "w", encoding="utf-8") as fh:
        fh.write("example.com.\n")

    resolved = Filter._expand_globs(["a.txt"])
    assert resolved == [list_file]


def test_filter_list_files_escape_raises(data_root) -> None:
    """Brief: Filter list-file paths escaping data_root fail closed.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError for traversal and absolute-outside paths.
    """
    from foghorn.plugins.resolve.filter import Filter

    with pytest.raises(ValueError, match="Filter list file"):
        Filter._expand_globs(["../evil.txt"])

    with pytest.raises(ValueError, match="Filter list file"):
        Filter._expand_globs(["/etc/evil.txt"])


def test_filter_list_files_legacy_without_data_root(tmp_path) -> None:
    """Brief: With data_root unset, list-file paths keep legacy behavior.

    Inputs:
      - tmp_path fixture; a real list file outside any data_root.

    Outputs:
      - None: asserts the path is used as given without containment.
    """
    from foghorn.plugins.resolve.filter import Filter

    previous = safe_paths.get_data_root()
    safe_paths.set_data_root(None)
    try:
        list_file = str(tmp_path / "a.txt")
        with open(list_file, "w", encoding="utf-8") as fh:
            fh.write("example.com.\n")
        assert Filter._expand_globs([list_file]) == [list_file]
    finally:
        safe_paths.set_data_root(previous)


def test_file_over_dns_escape_path_raises(data_root) -> None:
    """Brief: FileOverDns rejects a file_path escaping data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the FileOverDns file_path.
    """
    from foghorn.plugins.resolve.examples.file_over_dns import FileOverDns

    with pytest.raises(ValueError, match="FileOverDns file_path"):
        FileOverDns(files=[{"name": "x", "file_path": "/etc/passwd"}])


def test_file_over_dns_inside_root_resolves(data_root) -> None:
    """Brief: FileOverDns accepts a file_path under data_root.

    Inputs:
      - data_root fixture; a real file created under data_root.

    Outputs:
      - None: asserts the mapping stores the contained path.
    """
    from foghorn.plugins.resolve.examples.file_over_dns import FileOverDns

    secret = os.path.join(data_root, "secret.txt")
    with open(secret, "w", encoding="utf-8") as fh:
        fh.write("hello\n")

    plugin = FileOverDns(files=[{"name": "x", "file_path": secret}])
    assert plugin._files_by_name["x"].file_path == secret


def test_file_downloader_download_path_escape_raises(data_root) -> None:
    """Brief: FileDownloader rejects a download_path escaping data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the FileDownloader download_path.
    """
    from foghorn.plugins.resolve.file_downloader import FileDownloader

    with pytest.raises(ValueError, match="FileDownloader download_path"):
        FileDownloader(download_path="/etc/evil", urls=[])


def test_file_downloader_url_files_escape_raises(data_root) -> None:
    """Brief: FileDownloader rejects url_files entries escaping data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the FileDownloader url_files.
    """
    from foghorn.plugins.resolve.file_downloader import FileDownloader

    with pytest.raises(ValueError, match="FileDownloader url_files"):
        FileDownloader(
            download_path=data_root, urls=[], url_files=["/etc/evil.txt"]
        )


def test_file_downloader_inside_root_resolves(data_root) -> None:
    """Brief: FileDownloader accepts download_path and url_files under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts both attributes are stored contained.
    """
    from foghorn.plugins.resolve.file_downloader import FileDownloader

    dl = FileDownloader(
        download_path=os.path.join(data_root, "lists"),
        urls=[],
        url_files=[os.path.join(data_root, "urls.txt")],
    )
    assert dl.download_path == os.path.join(data_root, "lists")
    assert dl.url_files == [os.path.join(data_root, "urls.txt")]


def test_plugin_log_file_escape_raises(data_root) -> None:
    """Brief: Per-plugin logging rejects a file path escaping data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the plugin log file at construction.
    """
    from foghorn.plugins.resolve.rate_limit import RateLimit

    with pytest.raises(ValueError, match="plugin log file"):
        RateLimit(logging={"file": "/etc/evil.log", "stderr": False})


def test_plugin_log_file_inside_root_resolves(data_root) -> None:
    """Brief: Per-plugin logging accepts a file path under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts a FileHandler pointing under data_root is attached.
    """
    from foghorn.plugins.resolve.rate_limit import RateLimit

    log_file = os.path.join(data_root, "plugin.log")
    plugin = RateLimit(logging={"file": log_file, "stderr": False})
    try:
        handlers = [
            h
            for h in plugin.logger.handlers
            if isinstance(h, logging.FileHandler)
        ]
        assert handlers
        assert handlers[0].baseFilename == log_file
    finally:
        for handler in list(plugin.logger.handlers):
            plugin.logger.removeHandler(handler)


def test_etc_hosts_admin_editable_paths_escape_raises(data_root) -> None:
    """Brief: EtcHosts rejects admin_editable_file_paths escaping data_root.

    Inputs:
      - data_root fixture; a hosts file under data_root.

    Outputs:
      - None: asserts ValueError naming the EtcHosts admin_editable_file_paths.
    """
    from foghorn.plugins.resolve.etc_hosts import EtcHosts

    hosts = os.path.join(data_root, "hosts")
    with open(hosts, "w", encoding="utf-8") as fh:
        fh.write("127.0.0.1 localhost\n")

    plugin = EtcHosts(
        file_paths=[hosts], admin_editable_file_paths=["/etc/evil-hosts"]
    )
    with pytest.raises(ValueError, match="EtcHosts admin_editable_file_paths"):
        plugin._admin_editable_file_paths()


def test_etc_hosts_admin_editable_paths_inside_root_resolves(data_root) -> None:
    """Brief: EtcHosts accepts admin_editable_file_paths under data_root.

    Inputs:
      - data_root fixture; a hosts file under data_root.

    Outputs:
      - None: asserts the returned list is contained.
    """
    from foghorn.plugins.resolve.etc_hosts import EtcHosts

    hosts = os.path.join(data_root, "hosts")
    with open(hosts, "w", encoding="utf-8") as fh:
        fh.write("127.0.0.1 localhost\n")
    admin = os.path.join(data_root, "admin-hosts")

    plugin = EtcHosts(file_paths=[hosts], admin_editable_file_paths=[admin])
    assert plugin._admin_editable_file_paths() == [admin]


def test_etc_hosts_admin_paths_fallback_to_file_paths(data_root) -> None:
    """Brief: Without an explicit admin list, EtcHosts falls back to file_paths.

    Inputs:
      - data_root fixture; a hosts file under data_root.

    Outputs:
      - None: asserts the fallback returns the already-contained file_paths.
    """
    from foghorn.plugins.resolve.etc_hosts import EtcHosts

    hosts = os.path.join(data_root, "hosts")
    with open(hosts, "w", encoding="utf-8") as fh:
        fh.write("127.0.0.1 localhost\n")

    plugin = EtcHosts(file_paths=[hosts], watchdog_enabled=False)
    plugin.setup()
    assert plugin._admin_editable_file_paths() == plugin.file_paths


def test_zone_normalize_paths_escape_raises(data_root) -> None:
    """Brief: ZoneRecords normalize_paths rejects paths escaping data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError for file_paths and legacy entries.
    """
    from foghorn.plugins.resolve.zone_records import helpers

    with pytest.raises(ValueError, match="ZoneRecords zone file path"):
        helpers.normalize_paths(["/etc/passwd"], None)

    with pytest.raises(ValueError, match="ZoneRecords zone file path"):
        helpers.normalize_paths(None, "/etc/passwd")


def test_zone_normalize_paths_relative_resolve_under_root(data_root) -> None:
    """Brief: ZoneRecords relative zone paths resolve under data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the returned path is contained.
    """
    from foghorn.plugins.resolve.zone_records import helpers

    resolved = helpers.normalize_paths(["zones/a.txt"], None)
    assert resolved == [os.path.join(data_root, "zones", "a.txt")]


def test_zone_normalize_bind_paths_escape_raises(data_root) -> None:
    """Brief: ZoneRecords normalize_bind_paths rejects paths escaping data_root.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts ValueError naming the ZoneRecords zone file path.
    """
    from foghorn.plugins.resolve.zone_records import helpers

    with pytest.raises(ValueError, match="ZoneRecords zone file path"):
        helpers.normalize_bind_paths([{"path": "/etc/passwd", "ttl": 300}])


def test_zone_normalize_bind_paths_inside_root_resolves(data_root) -> None:
    """Brief: ZoneRecords bind entries under data_root are contained, not raised.

    Inputs:
      - data_root fixture.

    Outputs:
      - None: asserts the entry path is stored contained.
    """
    from foghorn.plugins.resolve.zone_records import helpers

    zone = os.path.join(data_root, "z.txt")
    entries = helpers.normalize_bind_paths(
        [{"path": zone, "origin": "example.com.", "ttl": 300}]
    )
    assert entries[0]["path"] == zone
    assert entries[0]["origin"] == "example.com."
    assert entries[0]["ttl"] == 300


def test_zone_normalize_paths_legacy_without_data_root(tmp_path) -> None:
    """Brief: With data_root unset, zone paths keep legacy behavior.

    Inputs:
      - tmp_path fixture.

    Outputs:
      - None: asserts no containment error for an out-of-root path.
    """
    from foghorn.plugins.resolve.zone_records import helpers

    previous = safe_paths.get_data_root()
    safe_paths.set_data_root(None)
    try:
        resolved = helpers.normalize_paths(["rel-zone.txt"], None)
        assert resolved == ["rel-zone.txt"]
    finally:
        safe_paths.set_data_root(previous)
