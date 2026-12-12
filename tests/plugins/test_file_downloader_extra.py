"""Brief: Additional coverage tests for FileDownloader startup-check gating.

Inputs:
  - None directly; uses tmp_path and monkeypatch fixtures only.

Outputs:
  - None; assertions on _should_delay_startup_check decision branches.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

import foghorn.plugins.resolve.file_downloader as file_downloader_mod
from foghorn.plugins.resolve.file_downloader import FileDownloader

_URL = "https://example.com/lists/list.txt"


def _new_downloader(tmp_path: Path) -> FileDownloader:
    """Brief: Build a FileDownloader with setup run and no URLs.

    Inputs:
      - tmp_path: Temporary download directory.

    Outputs:
      - FileDownloader: Instance with _maybe_run stubbed and no urls.
    """

    dl = FileDownloader(download_path=str(tmp_path), urls=[], url_files=[])
    dl._maybe_run = lambda force: None  # type: ignore[method-assign]
    dl.setup()
    return dl


def test_startup_check_invalid_interval_falls_back(tmp_path) -> None:
    """Brief: A non-integer interval_seconds falls back to one day.

    Inputs:
      - One url; interval_seconds attribute forced to "abc".

    Outputs:
      - None; assertion that the gate returns False (file missing).
    """

    dl = _new_downloader(tmp_path)
    dl.urls = [_URL]
    dl.interval_seconds = "abc"
    assert dl._should_delay_startup_check() is False


def test_startup_check_hashed_filename_missing_file(tmp_path) -> None:
    """Brief: Hashed filenames resolve and a missing file fails the gate.

    Inputs:
      - One url; hash_filenames default True; integer interval.

    Outputs:
      - None; assertion that the gate returns False.
    """

    dl = _new_downloader(tmp_path)
    dl.urls = [_URL]
    dl._default_hash_filenames = True
    dl.interval_seconds = 3600
    assert dl._should_delay_startup_check() is False


def test_startup_check_stale_file_returns_false(tmp_path) -> None:
    """Brief: A file older than the interval fails the freshness gate.

    Inputs:
      - One url; interval 0; plain filename file aged one hour.

    Outputs:
      - None; assertion that the gate returns False.
    """

    dl = _new_downloader(tmp_path)
    dl.urls = [_URL]
    dl.interval_seconds = 0
    fname = dl._make_plain_filename(_URL)
    fpath = dl._resolved_download_path(fname)
    Path(fpath).write_text("example.com\n")
    old = time.time() - 3600
    os.utime(fpath, (old, old))
    assert dl._should_delay_startup_check() is False


def test_startup_check_getmtime_error_returns_false(tmp_path, monkeypatch) -> None:
    """Brief: An OSError from getmtime is treated as not fresh.

    Inputs:
      - One url; existing plain file; os.path.getmtime patched to raise.

    Outputs:
      - None; assertion that the gate returns False.
    """

    dl = _new_downloader(tmp_path)
    dl.urls = [_URL]
    dl.interval_seconds = 3600
    fname = dl._make_plain_filename(_URL)
    fpath = dl._resolved_download_path(fname)
    Path(fpath).write_text("example.com\n")

    def _boom(_path):
        raise OSError("getmtime boom")

    monkeypatch.setattr(file_downloader_mod.os.path, "getmtime", _boom)
    assert dl._should_delay_startup_check() is False


@pytest.mark.parametrize("interval", [None, "abc", 3600])
def test_startup_check_empty_urls_returns_false(tmp_path, interval) -> None:
    """Brief: With no urls the gate is False regardless of interval.

    Inputs:
      - No urls; interval variations including None.

    Outputs:
      - None; assertion that the gate returns False.
    """

    dl = _new_downloader(tmp_path)
    dl.interval_seconds = interval
    assert dl._should_delay_startup_check() is False
