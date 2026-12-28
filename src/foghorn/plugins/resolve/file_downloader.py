from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import socket
import tempfile
import threading
import time
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

import requests
from pydantic import BaseModel, ConfigDict, Field

from foghorn.security_limits import maybe_parse_content_length
from foghorn.utils import condition_logging as condition_log
from foghorn.utils.type_coercion import as_float, as_int, as_list

from .base import AdminPageSpec, BasePlugin

logger = logging.getLogger(__name__)

ONE_DAY_SECONDS = 24 * 60 * 60
MAX_DOMAIN_LIST_LINE_LENGTH = 2048
FAILURE_BACKOFF_BASE_SECONDS = 30
FAILURE_BACKOFF_MAX_SECONDS = 15 * 60
MAX_DOWNLOAD_RESPONSE_BYTES = 25 * 1024 * 1024
DOWNLOAD_STREAM_CHUNK_BYTES = 64 * 1024
MAX_DOWNLOAD_REDIRECT_HOPS = 5


class FileDownloaderConfig(BaseModel):
    """Brief: Typed configuration model for FileDownloader.

    Inputs:
      - download_path: Directory where list files are written.
      - urls: Explicit list of HTTP(S) URLs to download. Each entry may be either
        a bare URL string or an object with keys:
          - url (str): The URL to download.
          - hash_filenames (bool | None): When True, use hashed filenames;
            when False, derive filenames directly from the URL; when None in a
            per-URL object, fall back to the plugin-level default.
          - add_comment (bool | None): When True, prepend a timestamped comment
            line to the downloaded file; when False or None, no comment is
            written for that URL.
      - url_files: Paths to files containing one URL per line.
      - interval_days: Optional number of days between refreshes (>= 0).
      - interval_seconds: Optional legacy seconds-based interval (>= 0).
      - add_comment: Plugin-level default for whether to add a comment header
        line to downloaded files (default: False).
      - hash_filenames: Plugin-level default for whether filenames should
        include a URL hash (default: False).
      - allow_private_hosts: When True, allow loopback/link-local/RFC1918 targets.
      - allowlist_hosts: Optional list of hostnames or domain suffixes to allow.
      - https_only: When True (default), reject plaintext http:// list URLs.
      - head_check: When to issue upstream HEAD requests ('always', 'half_age',
        'stale', or 'never').

    Outputs:
      - FileDownloaderConfig instance with normalized field types.
    """

    download_path: str = Field(default="./config/var/lists")
    urls: list[object] = Field(default_factory=list)
    url_files: list[str] = Field(default_factory=list)
    interval_days: float | None = Field(default=None, ge=0)
    interval_seconds: int | None = Field(default=None, ge=0)
    add_comment: bool | None = Field(default=False)
    hash_filenames: bool = Field(default=False)
    allow_private_hosts: bool = Field(default=False)
    allowlist_hosts: list[str] | None = Field(default=None)
    https_only: bool = Field(default=True)
    head_check: str = Field(default="stale")

    model_config = ConfigDict(extra="forbid")


class FileDownloader(BasePlugin):
    """
    Periodically download domain-only blocklists to local files so Filter can load them.

    Inputs (config):
      - urls (list[str]): HTTP(S) URLs to domain-per-line lists (comments with '#').
      - url_files (list[str], optional): File paths containing one URL per line ('#' comments allowed).
      - download_path (str): Directory to store downloaded files (default: './config/var/lists').
      - interval_days (float|int|None): If set, re-check and update no more often than
        this many days (legacy 'interval_seconds' is still accepted as a deprecated
        alias).
      - allow_private_hosts (bool): When True, allow loopback/link-local/RFC1918 targets.
      - allowlist_hosts (list[str]|None): Optional hostnames or suffixes to allow.
      - head_check (str): When to issue upstream HEAD requests ('always', 'half_age',
        'stale', or 'never').

    Outputs:
      - Writes one file per URL under download_path, named as '{base}-{sha256(url)[:12]}{ext}'.
        If the URL path has no extension, no extension is added (e.g., 'base-<hash>').
        The first line of each file is a timestamped header: '# YYYY-MM-DD HH:MM - url'.

    Example usage:
        plugins:
          - module: file_downloader
            pre_priority: 15
            config:
              download_path: ./config/var/lists
              cache_days: 7
              urls:
                - https://v.firebog.net/hosts/AdguardDNS.txt
                - https://v.firebog.net/hosts/Easylist.txt
              url_files:
                - ./config/url-sources/community.txt
    """

    aliases = ("file_downloader", "lists")
    setup_requires_dns = True

    @classmethod
    def get_config_model(cls) -> type[FileDownloaderConfig]:
        """Brief: Return the Pydantic model used to validate plugin configuration.

        Inputs:
          - None.

        Outputs:
          - FileDownloaderConfig class for use by the core config loader.
        """

        return FileDownloaderConfig

    def __init__(self, **config: Any) -> None:
        """Brief: Initialize FileDownloader configuration and merge URL sources.

        Inputs:
          - **config: Arbitrary keyword configuration, typically including
            'download_path', 'urls', 'url_files', and interval settings, plus
            optional 'add_comment' and 'hash_filenames' flags.

        Outputs:
          - None; populates instance attributes such as download_path, urls,
            url_files, and interval_seconds.
        """

        super().__init__(**config)
        self.download_path: str = str(
            self.config.get("download_path", "./config/var/lists")
        )
        try:
            from foghorn.utils.safe_paths import (
                enforce_data_root_path,
                get_data_root,
            )
        except ImportError:  # pragma: no cover - safe_paths ships with foghorn
            pass
        else:
            if get_data_root() is not None:
                self.download_path = enforce_data_root_path(
                    self.download_path, kind="FileDownloader download_path"
                )

        # Global defaults for per-URL options. add_comment may be None to
        # indicate "no header"; headers are only written when the effective
        # value is True.
        self._default_add_comment: bool | None = bool(
            self.config.get("add_comment", False)
        )
        self._default_hash_filenames: bool = bool(
            self.config.get("hash_filenames", False)
        )
        self._allow_private_hosts: bool = bool(
            self.config.get("allow_private_hosts", False)
        )
        # Default fail-closed: plaintext http list URLs are rejected unless the
        # operator explicitly sets https_only=false.
        self._https_only: bool = bool(self.config.get("https_only", True))
        raw_allowlist = self.config.get("allowlist_hosts")
        self._allowlist_hosts: list[str] = [
            str(host).strip().lower()
            for host in as_list(raw_allowlist, "allowlist_hosts")
            if str(host).strip()
        ]
        self._head_check: str = str(self.config.get("head_check", "stale")).lower()

        # Unique http URLs already warned about; refresh cycles re-validate the
        # same entries, so the warning is logged once per URL per instance.
        self._plaintext_warned_urls: set[str] = set()

        # Public, string-only URL list preserved for backwards compatibility and
        # tests. Per-URL options are tracked separately in _url_options.
        self.urls: list[str] = []
        self._url_options: dict[str, dict[str, object]] = {}

        self._init_urls_with_options(as_list(self.config.get("urls"), "urls"))

        self.url_files: list[str] = [
            str(path) for path in as_list(self.config.get("url_files"), "url_files")
        ]
        try:
            from foghorn.utils.safe_paths import (
                enforce_data_root_path,
                get_data_root,
            )
        except ImportError:  # pragma: no cover - safe_paths ships with foghorn
            pass
        else:
            if get_data_root() is not None:
                self.url_files = [
                    enforce_data_root_path(p, kind="FileDownloader url_files")
                    for p in self.url_files
                ]
        # interval_days is the primary public setting; interval_seconds remains an
        # internal, seconds-based representation. The legacy config key
        # 'interval_seconds' is still accepted as a deprecated alias.
        interval_days_cfg = self.config.get("interval_days")
        legacy_interval_seconds = self.config.get("interval_seconds")
        self.interval_seconds: int | None
        if interval_days_cfg is not None:
            days = as_float(interval_days_cfg)
            if days is None:
                logger.warning(
                    "FileDownloader interval_days %r is invalid; disabling periodic refresh",
                    interval_days_cfg,
                )
                self.interval_seconds = None
            else:
                self.interval_seconds = int(days * ONE_DAY_SECONDS)
        elif legacy_interval_seconds is not None:
            legacy_seconds = as_int(legacy_interval_seconds)
            if legacy_seconds is None:
                logger.warning(
                    "FileDownloader interval_seconds %r is invalid; disabling periodic refresh",
                    legacy_interval_seconds,
                )
                self.interval_seconds = None
            else:
                self.interval_seconds = legacy_seconds
        else:
            self.interval_seconds = None
        self._last_run: float = 0.0
        self._failure_state: dict[str, dict[str, float | int]] = {}
        self._validated_list_meta: dict[str, dict[str, float | int]] = {}
        self._stop_event: threading.Event | None = None
        self._background_thread: threading.Thread | None = None
        self._run_startup_check_on_post_setup: bool = False

        # Merge URLs from url_files early so callers see a unified, sorted list
        # immediately after construction.
        self._merge_urls_from_files()

    def _merge_urls_from_files(self) -> None:
        """Brief: Merge URLs from url_files into self.urls and log additions.

        Inputs:
          - None; uses self.url_files and self.urls.

        Outputs:
          - None; updates self.urls in-place to a sorted list of unique URLs and
            ensures per-URL options are populated (using defaults for
            url_files-derived entries).

        Example:
          >>> dl = FileDownloader(download_path="./config/var/lists", urls=["https://one"], url_files=[])
          >>> dl.urls  # doctest: +ELLIPSIS
          ['https://one']
        """

        if not self.url_files:
            return

        try:
            urls_from_files = self._read_url_files(self.url_files)
            if not urls_from_files:
                return

            merged: set[str] = set(self.urls)
            before_count = len(merged)
            merged.update(urls_from_files)
            added_count = len(merged) - before_count

            # Ensure all new URLs have option records using plugin defaults.
            for url in urls_from_files:
                if url not in self._url_options:
                    self._url_options[url] = {
                        "hash_filenames": self._default_hash_filenames,
                        "add_comment": self._default_add_comment,
                    }

            self.urls = sorted(merged)
            if added_count:
                logger.debug("FileDownloader added %d URLs from url_files", added_count)
        except Exception as exc:  # pragma: no cover - defensive logging only
            condition_log.note_condition_failure(
                self,
                "url-files-read",
                "Failed reading url_files: %s",
                exc,
            )

    # Run early in the setup phase so files exist before Filter runs
    setup_priority = 15

    def setup(self) -> None:
        """Perform initial downloads and start optional periodic refresh.

        Inputs:
          - None (uses plugin configuration stored on self).
        Outputs:
          - None

        Brief: Creates the download directory, performs an initial update of
        all configured lists, and, when interval_days is set, starts a
        background thread that periodically refreshes the lists.

        Example use:
          >>> from foghorn.plugins.file_downloader import FileDownloader
          >>> dl = FileDownloader(download_path="./config/var/lists", urls=[], url_files=[])
          >>> dl.setup()  # doctest: +SKIP
        """

        # Merge URLs from url_files (idempotent; __init__ already merged once).
        self._merge_urls_from_files()

        os.makedirs(self.download_path, exist_ok=True)
        # Initial fetch at startup; failures propagate to caller so that
        # abort_on_failure semantics can be enforced by the setup runner.
        if self._should_delay_startup_check():
            self._run_startup_check_on_post_setup = True
        else:
            self._maybe_run(force=True)

        # Optional periodic refresh while the process runs
        if self.interval_seconds is None:
            return
        try:
            interval = int(self.interval_seconds)
        except (
            TypeError,
            ValueError,
        ):  # pragma: no cover - defensive
            # low-value edge case or environment-specific behaviour that is hard to test reliably
            logger.warning(
                "FileDownloader interval configuration %r is invalid; disabling periodic refresh",
                self.interval_seconds,
            )
            return
        if interval <= 0:
            return

        if self._stop_event is not None:
            # Already started
            return

        self._start_periodic_refresh(interval)

    def _start_periodic_refresh(self, interval: int) -> None:
        """Brief: Start the background thread that refreshes lists periodically.

        Inputs:
          - interval: Refresh interval in seconds (must be positive).

        Outputs:
          - None; sets _stop_event and _background_thread on success.
        """
        self._stop_event = threading.Event()

        def _loop() -> None:
            """Background loop to refresh lists on a fixed interval.

            Inputs:
              - None (captures self and configuration).
            Outputs:
              - None

            The loop calls _maybe_run(force=False) and then waits for the
            configured interval; any exceptions during refresh are logged but
            do not stop the loop.
            """
            assert self._stop_event is not None
            while not self._stop_event.is_set():
                try:
                    self._maybe_run(force=False)
                    condition_log.note_condition_ok(
                        self,
                        "periodic-update",
                        "FileDownloader periodic update recovered",
                    )
                except (
                    Exception
                ) as exc:  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
                    condition_log.note_condition_failure(
                        self,
                        "periodic-update",
                        "FileDownloader periodic update failed: %s",
                        exc,
                    )
                # Wait for the interval or until stop is requested
                self._stop_event.wait(interval)

        t = threading.Thread(
            target=_loop,
            name="FileDownloader-refresh",
            daemon=True,
        )
        logger.info("Starting FileDownloader background refresh thread")
        t.start()
        self._background_thread = t

    def post_setup(self) -> None:
        """Brief: Run deferred startup check after the global setup phase completes.

        Inputs:
          - None.

        Outputs:
          - None.
        """
        if not self._run_startup_check_on_post_setup:
            return
        self._run_startup_check_on_post_setup = False
        self._start_delayed_startup_check()

    # Internal helpers
    def _maybe_run(self, force: bool) -> None:
        """Brief: Run downloads when forced or the refresh interval has elapsed.

        Inputs:
          - force: When True, skip the interval gate and download immediately.

        Outputs:
          - None; updates files under download_path and _last_run on success.
        """

        now = time.time()
        if (
            not force
            and self.interval_seconds is not None
            and (now - self._last_run) < int(self.interval_seconds)
        ):
            return
        try:
            self._download_all(self.urls)
            self._last_run = now
            condition_log.note_condition_ok(
                self,
                "update",
                "FileDownloader update recovered",
            )
        except (
            Exception
        ) as e:  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
            condition_log.note_condition_failure(
                self,
                "update",
                "FileDownloader update failed: %s",
                e,
            )

    def _should_delay_startup_check(self) -> bool:
        """Brief: Decide whether startup refresh should be delayed.

        Inputs:
          - None (uses current urls, download_path, and interval settings).

        Outputs:
          - True when all local files exist and are still within their fresh
            window; False otherwise.
        """
        if not self.urls:
            return False
        min_age = ONE_DAY_SECONDS
        if self.interval_seconds is not None:
            try:
                min_age = max(0, int(self.interval_seconds))
            except (TypeError, ValueError):
                min_age = ONE_DAY_SECONDS
        now = time.time()
        for url in self.urls:
            hash_filenames, _ = self._get_effective_url_options(url)
            if hash_filenames:
                fname = self._make_hashed_filename(url)
            else:
                fname = self._make_plain_filename(url)
            fpath = self._resolved_download_path(fname)
            if not os.path.exists(fpath):
                return False
            try:
                local_mtime = os.path.getmtime(fpath)
            except OSError:
                return False
            if (now - local_mtime) >= min_age:
                return False
        return True

    def _start_delayed_startup_check(self) -> None:
        """Brief: Run startup refresh in a background thread after setup is complete.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        def _delayed() -> None:
            try:
                self._maybe_run(force=False)
                condition_log.note_condition_ok(
                    self,
                    "delayed-startup-update",
                    "FileDownloader delayed startup update recovered",
                )
            except Exception as exc:  # pragma: no cover - defensive
                condition_log.note_condition_failure(
                    self,
                    "delayed-startup-update",
                    "FileDownloader delayed startup update failed: %s",
                    exc,
                )

        t = threading.Thread(
            target=_delayed,
            name="FileDownloader-startup-check",
            daemon=True,
        )
        logger.info("Starting FileDownloader post-setup startup-check thread")
        t.start()

    def _download_all(self, urls: Iterable[str]) -> None:
        """Brief: Download and validate all provided URLs using per-URL options.

        Inputs:
          - urls: Iterable of URL strings to process.

        Outputs:
          - None; files are written under download_path and validated.

        Behavior:
          - For each URL, derives a filename using either a hashed or
            non-hashed scheme depending on the effective hash_filenames
            setting for that URL.
          - The _fetch helper consults the effective add_comment setting to
            decide whether to prepend a header line.
        """

        path_to_url: dict[str, str] = {}
        planned: list[tuple[str, str, str]] = []
        for url in urls:
            hash_filenames, _ = self._get_effective_url_options(url)
            if hash_filenames:
                fname = self._make_hashed_filename(url)
            else:
                fname = self._make_plain_filename(url)

            fpath = self._resolved_download_path(fname)
            prior = path_to_url.get(fpath)
            if prior and prior != url:
                raise ValueError(
                    f"Filename collision for {fpath}: {prior} vs {url} (enable hash_filenames)"
                )
            path_to_url[fpath] = url
            planned.append((url, fpath, fname))

        if planned:
            logger.info("checking for updates to (%i) upstream files", len(planned))
        for url, fpath, fname in planned:
            # Try HEAD for last-modified; fall back to GET
            if self._needs_update(url, fpath):
                logger.info(
                    "Downloading list %s to %s", self._get_url_display_name(url), fpath
                )
                temp_path = self._fetch(url, fpath)
                try:
                    if not self._validate_domain_list(temp_path):
                        raise ValueError(
                            f"Invalid content in {fname} ({url}): expected domain-per-line list"
                        )
                    os.replace(temp_path, fpath)
                    self._validated_list_meta[fpath] = self._file_stat_snapshot(fpath)
                    self._clear_failure_state(url)
                finally:
                    if os.path.exists(temp_path):
                        try:
                            os.remove(temp_path)
                        except OSError:
                            logger.warning(
                                "FileDownloader failed cleaning temp file %s", temp_path
                            )
            if not self._is_validation_current(fpath):
                if not self._validate_domain_list(fpath):
                    raise ValueError(
                        f"Invalid content in {fname} ({url}): expected domain-per-line list"
                    )
                self._validated_list_meta[fpath] = self._file_stat_snapshot(fpath)

    def _needs_update(self, url: str, filepath: str) -> bool:
        """Brief: Decide whether the local list file should be refreshed.

        Inputs:
          - url (str): Source URL for the list.
          - filepath (str): Path to the local list file.

        Outputs:
          - (bool): True if the caller should download, False to reuse the file.

        Behavior:
          - If the file is missing, always returns True.
          - If the file is younger than the configured interval (``interval_days``
            converted to seconds) when set, returns False without a network call.
          - If no interval is configured, files younger than one day are treated
            as fresh and also return False.
          - Otherwise, consults the remote Last-Modified header when configured
            to do so and returns True only when the remote copy is newer, falling
            back to a backoff cooldown on parsing or network errors.
        """
        if not os.path.exists(filepath):
            return True
        now = time.time()
        if self._is_failure_cooldown_active(url, now):
            return False

        try:
            local_mtime = os.path.getmtime(filepath)
        except OSError:
            # If we cannot stat the file, fall back to remote checks.
            return self._remote_is_newer(url, filepath, now)

        # Do not update files that are younger than the configured interval_days
        # (when present) or younger than one day by default; during setup this
        # prevents recently-created list files from being rewritten unnecessarily.
        min_age = self._effective_min_age_seconds()
        age_seconds = now - local_mtime
        if self._head_check == "never":
            return age_seconds >= min_age
        self._normalize_head_check()
        if self._head_check == "stale" and age_seconds < min_age:
            return False
        if self._head_check == "half_age" and age_seconds < (min_age / 2):
            return False
        return self._remote_is_newer(url, filepath, now)

    def _effective_min_age_seconds(self) -> int:
        """Brief: Minimum local file age (seconds) before a refresh is considered.

        Inputs:
          - None; uses self.interval_seconds.

        Outputs:
          - ONE_DAY_SECONDS when no interval is configured or it is invalid;
            otherwise the configured interval, never negative.
        """
        if self.interval_seconds is None:
            return ONE_DAY_SECONDS
        try:
            return max(0, int(self.interval_seconds))
        except (
            TypeError,
            ValueError,
        ):  # pragma: no cover - defensive: error-handling or log-only path that is not worth dedicated tests
            return ONE_DAY_SECONDS

    def _normalize_head_check(self) -> None:
        """Brief: Reset an invalid head_check setting to 'half_age' with a warning.

        Inputs:
          - None; mutates self._head_check in place when invalid.

        Outputs:
          - None.
        """
        if self._head_check not in {"always", "half_age", "stale"}:
            logger.warning(
                "FileDownloader head_check %r is invalid; defaulting to 'half_age'",
                self._head_check,
            )
            self._head_check = "half_age"

    def _remote_is_newer(self, url: str, filepath: str, now: float) -> bool:
        """Brief: HEAD the upstream list and report whether it is newer than local.

        Inputs:
          - url: Source URL to inspect.
          - filepath: Local list file path whose mtime is the comparison point.
          - now: Current time, used for failure backoff bookkeeping.

        Outputs:
          - True when the remote Last-Modified header is newer than the local
            file; False when the header is missing, unparsable, or the request
            fails (failures are recorded for backoff).
        """
        res: requests.Response | None = None
        try:
            logger.info("checking upstream=%s", self._get_url_display_name(url))
            res = self._request_with_safe_redirects(
                method="HEAD",
                url=url,
                timeout=10,
                stream=False,
                source="head_check",
            )
            lm = res.headers.get("Last-Modified")
            if lm:
                try:
                    remote_mtime = time.mktime(
                        time.strptime(lm, "%a, %d %b %Y %H:%M:%S GMT")
                    )
                    local_mtime = os.path.getmtime(filepath)
                    return remote_mtime > local_mtime
                except Exception:
                    self._record_failure(url, now)
                    return False
        except (requests.RequestException, ValueError):
            self._record_failure(url, now)
            return False
        finally:
            if res is not None:
                res.close()
        return True

    @staticmethod
    def _file_stat_snapshot(path: str) -> dict[str, float | int]:
        """Brief: Capture file size and timestamps for validation caching.

        Inputs:
          - path: File path to stat.

        Outputs:
          - dict with 'size', 'mtime', and 'ctime' values.
        """
        st = os.stat(path)
        return {
            "size": int(st.st_size),
            "mtime": float(st.st_mtime),
            "ctime": float(st.st_ctime),
        }

    def _is_validation_current(self, path: str) -> bool:
        """Brief: Check whether a file's validation cache matches current stats.

        Inputs:
          - path: File path to check.

        Outputs:
          - True if validation is current, False otherwise.
        """
        cached = self._validated_list_meta.get(path)
        if not cached:
            return False
        try:
            snap = self._file_stat_snapshot(path)
        except OSError:
            return False
        return (
            int(cached.get("size", -1)) == int(snap["size"])
            and float(cached.get("mtime", -1)) == float(snap["mtime"])
            and float(cached.get("ctime", -1)) == float(snap["ctime"])
        )

    # --- Helpers for filenames, per-URL options, and url files ---
    def _init_urls_with_options(self, raw_urls: Iterable[object]) -> None:
        """Brief: Populate self.urls and per-URL options from raw config values.

        Inputs:
          - raw_urls: Iterable from the validated config['urls'] field. Each
            entry may be a string URL or a mapping with keys 'url',
            'hash_filenames', and 'add_comment'.

        Outputs:
          - None; updates self.urls and _url_options in-place.
        """

        sentinel = object()
        for entry in raw_urls:
            if isinstance(entry, str):
                url = self._validate_and_normalize_url(entry, source="urls")
                use_hashed = self._default_hash_filenames
                add_comment = self._default_add_comment
                url_id = None
            elif isinstance(entry, dict):
                url = str(entry.get("url", ""))
                if not url:
                    logger.warning(
                        "FileDownloader skipping urls entry without 'url': %r", entry
                    )
                    continue
                url = self._validate_and_normalize_url(url, source="urls")
                raw_use_hashed = entry.get("hash_filenames", sentinel)
                if raw_use_hashed is sentinel:
                    use_hashed = self._default_hash_filenames
                else:
                    use_hashed = bool(raw_use_hashed)
                if "add_comment" in entry:
                    add_comment = entry.get("add_comment")
                else:
                    add_comment = self._default_add_comment
                url_id = entry.get("id")
            else:
                logger.warning(
                    "FileDownloader skipping unsupported urls entry %r (expected str or mapping)",
                    entry,
                )
                continue

            self.urls.append(url)
            # Preserve the last configuration seen for a given URL so users can
            # override earlier entries.
            self._url_options[url] = {
                "hash_filenames": use_hashed,
                "add_comment": add_comment,
                "id": url_id,
            }

        # Keep urls list stable and sorted for callers/tests that inspect it.
        if self.urls:
            self.urls = sorted({u: None for u in self.urls}.keys())

    def _get_url_display_name(self, url: str) -> str:
        """Brief: Return the id of a URL if available, otherwise the URL."""
        url_id: object = self._url_options.get(url, {}).get("id")
        return str(url_id) if url_id else url

    def _get_effective_url_options(self, url: str) -> tuple[bool, bool | None]:
        """Brief: Resolve per-URL options for hash_filenames and add_comment.

        Inputs:
          - url: URL string to look up.

        Outputs:
          - (hash_filenames, add_comment):
              - hash_filenames (bool): Whether to use hashed filenames.
              - add_comment (bool | None): When True, _fetch will prepend a
                header line; when False or None, no header is written.
        """

        opts = self._url_options.get(url)
        if not opts:
            return self._default_hash_filenames, self._default_add_comment

        use_hashed = bool(opts.get("hash_filenames", self._default_hash_filenames))
        raw_add_comment: object = opts.get("add_comment", self._default_add_comment)
        add_comment: bool | None = (
            raw_add_comment if isinstance(raw_add_comment, bool) else None
        )
        return use_hashed, add_comment

    def _url_hash12(self, url: str) -> str:
        """
        Brief: Return first 12 hex chars of sha256 over the full URL.

        Inputs:
          - url (str): The full URL string used to download.
        Outputs:
          - (str): 12-character lowercase hex digest.
        """
        h = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return h[:12]

    def _derive_base_and_ext(self, url: str) -> tuple[str, str]:
        """
        Brief: Derive a safe base name and extension from a URL path.

        Inputs:
          - url (str): The full URL.
        Outputs:
          - (base, ext): base without extension, ext including leading '.' or empty string.

        Notes:
          - Falls back to netloc when basename is empty or '.'/'..' (e.g. no
            path, or a trailing-slash path whose basename is empty).
          - If the path basename has no extension, ext is ''.
          - Only the final path segment is considered (os.path.basename).

        Example usage:
            >>> FileDownloader()._derive_base_and_ext('https://x/y/AdguardDNS.txt?z=1')
            ('AdguardDNS', '.txt')
        """
        p = urlparse(url)
        basename = os.path.basename(p.path or "")
        # Drop trailing slashes / empty segments already handled by basename;
        # reject bare '.' / '..' path segments by falling back to netloc.
        if not basename or basename in {".", ".."}:
            base = p.netloc or "list"
            return base, ""
        base, ext = os.path.splitext(basename)
        base = base or (p.netloc or "list")
        return base, ext

    @staticmethod
    def _sanitize_filename_stem(base: str) -> str:
        """Brief: Sanitize a filename stem for local storage under download_path.

        Inputs:
          - base: Raw stem (no directory components expected).

        Outputs:
          - Safe stem using [A-Za-z0-9._-], never empty, never '.'/'..'.
        """
        safe: list[str] = []
        for ch in str(base or ""):
            if ch.isalnum() or ch in ("-", "_", "."):
                safe.append(ch)
            else:
                safe.append("_")
        base_safe = "".join(safe).strip(".") or "list"
        if base_safe in {".", ".."}:
            return "list"
        # Collapse accidental multi-dot path-ish stems to a single safe token.
        if os.sep in base_safe or (os.altsep and os.altsep in base_safe):
            return "list"
        return base_safe

    @staticmethod
    def _sanitize_filename_ext(ext: str) -> str:
        """Brief: Sanitize a filename extension (including leading dot).

        Inputs:
          - ext: Raw extension from splitext (may be empty).

        Outputs:
          - '' or '.<alnum>+' (no path separators or extra dots).
        """
        raw = str(ext or "")
        if not raw or raw == ".":
            return ""
        if not raw.startswith("."):
            raw = "." + raw
        body = raw[1:]
        if not body or not all(ch.isalnum() for ch in body):
            return ""
        return "." + body.lower()

    def _resolved_download_path(self, filename: str) -> str:
        """Brief: Join filename under download_path with traversal protection.

        Inputs:
          - filename: Final leaf name only (no directories).

        Outputs:
          - Absolute path strictly inside abspath(download_path).

        Raises:
          - ValueError when filename is unsafe or escapes download_path.
        """
        name = str(filename or "").strip()
        if not name or name in {".", ".."}:
            raise ValueError(f"Unsafe download filename: {filename!r}")
        if os.path.isabs(name):
            raise ValueError(f"Absolute download filename rejected: {filename!r}")
        # Reject any directory separator, including '\' on POSIX (not os.sep there
        # but still unsafe / surprising if ever interpreted by other tools).
        if (
            os.sep in name
            or (os.altsep and os.altsep in name)
            or "/" in name
            or chr(92) in name
        ):
            raise ValueError(
                f"Download filename must be a single path segment: {filename!r}"
            )
        if name != os.path.basename(name):
            raise ValueError(f"Download filename must be a bare basename: {filename!r}")

        root = os.path.abspath(str(self.download_path))
        candidate = os.path.abspath(os.path.join(root, name))
        # Require candidate under root (file path, not the root directory itself).
        if candidate == root or not candidate.startswith(root + os.sep):
            raise ValueError(
                f"Resolved download path escapes download_path ({root}): {filename!r}"
            )
        return candidate

    def _make_hashed_filename(self, url: str, base_name: str | None = None) -> str:
        """
        Brief: Build '{base}-{sha256[:12]}{ext}' using URL-derived or provided base.

        Inputs:
          - url (str): The full URL.
          - base_name (str|None): Optional preferred base name (without extension).
        Outputs:
          - (str): File name suitable for local storage.

        Behavior:
          - If URL provides an extension, preserve it; otherwise, omit extension entirely.
          - If no extension, result is 'base-<hash>' (no trailing dot).
          - Stem/ext are sanitized; result is always a single path segment.
        """
        url_hash = self._url_hash12(url)
        if base_name:
            base = base_name
            _, ext = self._derive_base_and_ext(url)
        else:
            base, ext = self._derive_base_and_ext(url)
        base_safe = self._sanitize_filename_stem(base)
        ext_safe = self._sanitize_filename_ext(ext)
        return f"{base_safe}-{url_hash}{ext_safe}"

    def _make_plain_filename(self, url: str, base_name: str | None = None) -> str:
        """Brief: Build '{base}{ext}' using URL-derived or provided base.

        Inputs:
          - url (str): The full URL.
          - base_name (str|None): Optional preferred base name (without extension).

        Outputs:
          - (str): File name suitable for local storage when hashing is
            disabled.

        Behavior:
          - When hashing is disabled via hash_filenames=False, filenames are
            derived directly from the URL path (or netloc when no path) without
            any hash or dash suffix.
          - Stem/ext are sanitized; result is always a single path segment.
        """
        if base_name:
            base = base_name
            _, ext = self._derive_base_and_ext(url)
        else:
            base, ext = self._derive_base_and_ext(url)
        base_safe = self._sanitize_filename_stem(base)
        ext_safe = self._sanitize_filename_ext(ext)
        return f"{base_safe}{ext_safe}"

    def _read_url_files(self, paths: list[str]) -> set[str]:
        """
        Brief: Read one-URL-per-line files and return a set of URLs.

        Inputs:
          - paths (list[str]): File paths to parse.
        Outputs:
          - (set[str]): Unique URLs collected from all files.

        Parsing rules:
          - Lines starting with '#' are comments and ignored.
          - Blank or whitespace-only lines are ignored.
        """
        urls: set[str] = set()
        for path in paths:
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    for raw in fh:
                        s = raw.strip()
                        if not s or s.startswith("#"):
                            continue
                        try:
                            url = self._validate_and_normalize_url(
                                s, source=f"url_files:{path}"
                            )
                            urls.add(url)
                        except ValueError as exc:
                            logger.warning("Skipping invalid URL in %s: %s", path, exc)
            except FileNotFoundError:
                logger.warning("url_files entry not found: %s", path)
        return urls

    def _make_header_line(self, url: str, now: datetime | None = None) -> str:
        """
        Brief: Produce header line '# YYYY-MM-DD HH:MM - url'.

        Inputs:
          - url (str): Source URL.
          - now (datetime|None): Optional timestamp for deterministic tests.
        Outputs:
          - (str): Header line (without trailing newline).
        """
        ts = now or datetime.now()
        return f"# {ts.strftime('%Y-%m-%d %H:%M')} - {url}"

    def _fetch(self, url: str, filepath: str) -> str:
        """Brief: Download a single URL to a temp file, honoring add_comment option.

        Inputs:
          - url: Source URL to fetch.
          - filepath: Final destination path for the downloaded content.

        Outputs:
          - (str): Path to the temp file containing the downloaded content.

        Behavior:
          - When the effective add_comment option for the URL is True, a
            timestamped header line is written as the first line in the file.
          - When add_comment is False or None, only the body is written.
          - Rejects responses larger than MAX_DOWNLOAD_RESPONSE_BYTES.
        """

        now = time.time()
        response: requests.Response | None = None
        temp_path: str | None = None
        try:
            response = self._request_with_safe_redirects(
                method="GET",
                url=url,
                timeout=20,
                stream=True,
                source="download",
            )
            response.raise_for_status()
            content_length = maybe_parse_content_length(
                response.headers.get("Content-Length")
            )
            if content_length > MAX_DOWNLOAD_RESPONSE_BYTES:
                raise ValueError(
                    "Upstream list exceeds max allowed size "
                    f"({content_length} > {MAX_DOWNLOAD_RESPONSE_BYTES} bytes): {self._get_url_display_name(url)}"
                )

            _, add_comment = self._get_effective_url_options(url)
            temp_dir = os.path.dirname(filepath) or "."
            fd, temp_path = tempfile.mkstemp(prefix=".file_downloader.", dir=temp_dir)
            with os.fdopen(fd, "wb") as f:
                if add_comment is True:
                    header = self._make_header_line(url)
                    f.write(header.encode("utf-8", errors="ignore"))
                    f.write(b"\n")
                downloaded_bytes = 0
                assert response is not None
                for chunk in response.iter_content(
                    chunk_size=DOWNLOAD_STREAM_CHUNK_BYTES
                ):
                    if not chunk:
                        continue
                    downloaded_bytes += len(chunk)
                    if downloaded_bytes > MAX_DOWNLOAD_RESPONSE_BYTES:
                        raise ValueError(
                            "Upstream list exceeded max allowed size "
                            f"({downloaded_bytes} > {MAX_DOWNLOAD_RESPONSE_BYTES} bytes): {url}"
                        )
                    f.write(chunk)
                f.flush()
                os.fsync(f.fileno())
        except Exception:
            try:
                if temp_path is not None:
                    os.remove(temp_path)
            except OSError:
                logger.warning("FileDownloader failed cleaning temp file %s", temp_path)
            self._record_failure(url, now)
            raise
        finally:
            if response is not None:
                response.close()

        assert temp_path is not None
        return temp_path

    def _validate_domain_list(self, filepath: str) -> bool:
        """Brief: Validate that a file contains domain-per-line entries.

        Inputs:
          - filepath (str): Path to the downloaded list file.
        Outputs:
          - (bool): True if all non-comment lines are valid domains.

        Behavior:
          - Validates the entire file.
          - Rejects oversized lines, control characters, or invalid labels.
        """
        try:
            seen = 0
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for raw in f:
                    if len(raw) > MAX_DOMAIN_LIST_LINE_LENGTH:
                        return False
                    line = raw.strip()
                    # Treat both '#' and '!' as comment prefixes to support
                    # AdGuard/Adblock-style lists where '!' starts a comment.
                    if (
                        not line
                        or line.startswith("#")
                        or line.startswith("!")
                        or line.startswith("[")
                    ):
                        continue
                    # Strip any trailing comment introduced by '#' or '!' on
                    # the same line, then re-trim.
                    line = line.split("#", 1)[0].split("!", 1)[0].strip()
                    if not line:
                        continue
                    adguard_token, adguard_matched = self._extract_adguard_domain_token(
                        line
                    )
                    if adguard_matched:
                        if not adguard_token:
                            # Recognized AdGuard syntax that does not encode a
                            # DNS domain token for Filter (e.g. cosmetic rule).
                            continue
                        line = adguard_token
                    if not self._is_valid_domain_token(line):
                        return False
                    seen += 1
            return seen > 0
        except Exception:
            return False

    @staticmethod
    def _extract_adguard_domain_token(line: str) -> tuple[str, bool]:
        """Brief: Extract a DNS domain token from an AdGuard/Adblock rule line.

        Inputs:
          - line (str): Candidate non-comment list line.
        Outputs:
          - (domain_token, matched):
              - domain_token: Parsed domain token (empty if none present).
              - matched: True when line is recognized as AdGuard-style syntax.
        """
        text = str(line).strip()
        if not text:
            return "", False

        if text.startswith("@@"):
            text = text[2:].lstrip()

        # Cosmetic rules are valid AdGuard syntax but do not provide DNS
        # domains for this plugin's domain list semantics.
        if any(marker in text for marker in ("##", "#@#", "#?#", "#$#")):
            return "", True

        if not text.startswith("||"):
            return "", False

        token = text[2:].strip()
        if "^" in token:
            token = token.split("^", 1)[0]
        if "$" in token:
            token = token.split("$", 1)[0]
        if "/" in token:
            token = token.split("/", 1)[0]

        return token.strip().strip("."), True

    def _validate_and_normalize_url(self, url: str, source: str) -> str:
        """Brief: Validate URL scheme/host and enforce allowlist/private rules.

        Inputs:
          - url (str): Raw URL string to validate.
          - source (str): Origin of the URL for error messages.
        Outputs:
          - (str): Normalized URL string.

        Behavior:
          - Allows only http/https schemes.
          - Rejects loopback/link-local/RFC1918 targets unless configured.
          - Resolves hostname targets and rejects those resolving to private
            addresses unless explicitly allowed.
          - Warns once per unique http:// entry (deduped across refresh
            cycles); https entries never warn.
        """
        candidate = str(url).strip()
        if not candidate:
            raise ValueError(f"{source} entry is empty")
        parsed = urlparse(candidate)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"{source} entry has invalid scheme: {candidate}")
        if self._https_only and parsed.scheme != "https":
            raise ValueError(
                f"{source} entry must use https:// when https_only=true: {candidate}"
            )
        hostname = parsed.hostname
        if not hostname:
            raise ValueError(f"{source} entry missing hostname: {candidate}")
        host_lc = hostname.lower().rstrip(".")
        if self._allowlist_hosts and self._is_allowlisted_host(host_lc):
            self._warn_plaintext_url(candidate, parsed.scheme, host_lc)
            return candidate
        if not self._allow_private_hosts and (
            self._is_private_host(host_lc)
            or self._host_resolves_to_private_address(host_lc)
        ):
            raise ValueError(f"{source} entry points to private host: {candidate}")
        self._warn_plaintext_url(candidate, parsed.scheme, host_lc)
        return candidate

    def _warn_plaintext_url(self, url: str, scheme: str, host: str) -> None:
        """Brief: Warn once per unique URL when an accepted entry uses http.

        Inputs:
          - url (str): Accepted candidate URL; used only as the dedup key.
          - scheme (str): Parsed URL scheme; only http warns.
          - host (str): Lowercased hostname for the message. Query strings are
            never logged because they may carry tokens.

        Outputs:
          - None; logs one WARNING per unique URL per plugin instance.
        """

        if scheme != "http" or url in self._plaintext_warned_urls:
            return
        self._plaintext_warned_urls.add(url)
        logger.warning(
            "FileDownloader URL http://%s uses plaintext http; configure an "
            "https:// URL to encrypt downloads",
            host,
        )

    def _is_allowlisted_host(self, host: str) -> bool:
        """Brief: Check if host matches configured allowlist entries.

        Inputs:
          - host (str): Lowercased hostname without trailing dot.
        Outputs:
          - (bool): True if host matches an allowlist entry.

        Behavior:
          - Exact matches are allowed.
          - Entries starting with '.' allow subdomain suffix matches.
        """
        for entry in self._allowlist_hosts:
            if entry.startswith("."):
                suffix = entry.lstrip(".")
                if host == suffix or host.endswith(f".{suffix}"):
                    return True
            elif host == entry:
                return True
        return False

    def _is_private_host(self, host: str) -> bool:
        """Brief: Determine if a hostname is loopback/link-local/RFC1918.

        Inputs:
          - host (str): Lowercased hostname without trailing dot.
        Outputs:
          - (bool): True if host is private/loopback/link-local/etc.
        """
        if host in ("localhost",):
            return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return bool(
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        )

    def _pin_url_to_validated_ip(
        self, url: str, *, source: str
    ) -> tuple[str, str | None]:
        """Brief: Rewrite URL host to a resolve-time safe IP for connect pinning.

        Inputs:
          - url: Already-validated absolute URL.
          - source: Label for error messages.

        Outputs:
          - (request_url, host_header): URL whose netloc uses a pinned IP and
            the original hostname for the Host header (None when URL host is
            already an IP literal).

        Notes:
          - Re-checks private-address policy at pin time to close DNS-rebinding
            windows between validate and connect.
        """

        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            raise ValueError(f"{source} entry missing hostname: {url}")
        host_lc = host.lower().rstrip(".")

        # Already an IP literal: nothing to pin.
        try:
            ipaddress.ip_address(host_lc)
            return url, None
        except ValueError:
            pass

        try:
            addrinfo = socket.getaddrinfo(host_lc, None, type=socket.SOCK_STREAM)
        except Exception as exc:
            # Fail closed when DNS is unavailable after validation: without a pin
            # we cannot prevent rebinding between check and connect.
            raise ValueError(
                f"{source} entry failed DNS resolve for pin (private host check): {host_lc}"
            ) from exc

        chosen_ip: str | None = None
        saw_private = False
        for _family, _socktype, _proto, _canonname, sockaddr in addrinfo:
            try:
                candidate = str(sockaddr[0]).split("%", 1)[0].strip().lower()
            except Exception:
                continue
            if not self._allow_private_hosts and self._is_private_host(candidate):
                saw_private = True
                continue
            chosen_ip = candidate
            break

        if chosen_ip is None:
            if saw_private and not self._allow_private_hosts:
                raise ValueError(f"{source} entry points to private host: {url}")
            raise ValueError(
                f"{source} entry has no usable non-private address to pin: {url}"
            )

        # Final private check after selection (defense in depth).
        if not self._allow_private_hosts and self._is_private_host(chosen_ip):
            raise ValueError(f"{source} pinned address is private: {chosen_ip}")

        try:
            ip_obj = ipaddress.ip_address(chosen_ip)
            netloc_host = f"[{chosen_ip}]" if isinstance(ip_obj, ipaddress.IPv6Address) else chosen_ip
        except ValueError:
            netloc_host = chosen_ip

        port = parsed.port
        if port is not None:
            netloc = f"{netloc_host}:{int(port)}"
        else:
            netloc = netloc_host

        pinned = urlunparse(
            (parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
        )
        # Host header must include port when non-default so virtual hosts match.
        if port is not None:
            host_header = f"{host_lc}:{int(port)}"
        else:
            host_header = host_lc
        return pinned, host_header

    def _host_resolves_to_private_address(self, host: str) -> bool:
        """Brief: Return True when DNS resolution yields any private IP address.

        Inputs:
          - host (str): Hostname to resolve (lowercase, no trailing dot).

        Outputs:
          - (bool): True when at least one resolved address is private/loopback/
            link-local/reserved/etc as defined by _is_private_host.
        """
        if self._is_private_host(host):
            return True
        try:
            addrinfo = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except Exception:
            return False
        for _family, _socktype, _proto, _canonname, sockaddr in addrinfo:
            try:
                resolved_ip = str(sockaddr[0]).split("%", 1)[0].strip().lower()
            except Exception:
                continue
            if self._is_private_host(resolved_ip):
                return True
        return False

    def _request_with_safe_redirects(
        self,
        *,
        method: str,
        url: str,
        timeout: int,
        stream: bool,
        source: str,
        max_redirect_hops: int = MAX_DOWNLOAD_REDIRECT_HOPS,
    ) -> requests.Response:
        """Brief: Send HTTP request while validating every redirect target.

        Inputs:
          - method: HTTP method ('GET' or 'HEAD').
          - url: Initial URL to request.
          - timeout: Request timeout in seconds.
          - stream: Whether GET responses should be streamed.
          - source: Validation source label for error messages.
          - max_redirect_hops: Maximum number of redirects to follow.

        Outputs:
          - requests.Response: Final non-redirect response.

        Behavior:
          - Disables automatic redirects.
          - Validates each redirect URL using _validate_and_normalize_url().
          - Raises ValueError when redirect chains exceed max_redirect_hops.
        """
        method_norm = str(method or "").strip().upper()
        if method_norm not in {"GET", "HEAD"}:
            raise ValueError(f"unsupported request method: {method}")

        current_url = self._validate_and_normalize_url(url, source=source)
        redirect_hops = 0
        while True:
            # Pin the validated resolve-time IP for the TCP connect so a
            # DNS-rebinding TOCTOU cannot switch the peer after validation.
            request_url, host_header = self._pin_url_to_validated_ip(
                current_url, source=source
            )
            headers = {"Host": host_header} if host_header else None
            if method_norm == "GET":
                response = requests.get(
                    request_url,
                    stream=bool(stream),
                    timeout=int(timeout),
                    allow_redirects=False,
                    headers=headers,
                )
            else:
                response = requests.head(
                    request_url,
                    timeout=int(timeout),
                    allow_redirects=False,
                    headers=headers,
                )

            location = response.headers.get("Location")
            if response.status_code not in {301, 302, 303, 307, 308} or not location:
                return response

            response.close()
            redirect_hops += 1
            if redirect_hops > int(max_redirect_hops):
                raise ValueError(f"{source} entry exceeded max redirect hops: {url}")

            next_url = urljoin(current_url, str(location))
            current_url = self._validate_and_normalize_url(next_url, source=source)

    def _is_valid_domain_token(self, token: str) -> bool:
        """Brief: Validate a single domain token from a list file.

        Inputs:
          - token (str): Raw token string after comment stripping.
        Outputs:
          - (bool): True if token is a valid DNS-style domain name.

        Behavior:
          - Rejects whitespace, control chars, or overly long names.
          - Enforces label length and character rules.
        """
        from foghorn.utils import dns_names

        return dns_names.is_list_domain_token(token)

    def _record_failure(self, url: str, now: float) -> None:
        """Brief: Record a URL failure and update backoff state.

        Inputs:
          - url (str): URL that failed.
          - now (float): Current timestamp.
        Outputs:
          - None; updates internal backoff state.
        """
        state = self._failure_state.get(url, {"count": 0, "last_failure": 0.0})
        count = int(state.get("count", 0)) + 1
        self._failure_state[url] = {"count": count, "last_failure": now}

    def _clear_failure_state(self, url: str) -> None:
        """Brief: Clear failure backoff state after a successful download.

        Inputs:
          - url (str): URL that succeeded.
        Outputs:
          - None.
        """
        self._failure_state.pop(url, None)

    def _is_failure_cooldown_active(self, url: str, now: float) -> bool:
        """Brief: Determine if a URL is in failure backoff cooldown.

        Inputs:
          - url (str): URL to check.
          - now (float): Current timestamp.
        Outputs:
          - (bool): True if still in cooldown window.
        """
        state = self._failure_state.get(url)
        if not state:
            return False
        count = int(state.get("count", 0))
        last_failure = float(state.get("last_failure", 0.0))
        backoff = min(
            FAILURE_BACKOFF_MAX_SECONDS,
            FAILURE_BACKOFF_BASE_SECONDS * (2 ** max(0, count - 1)),
        )
        return (now - last_failure) < backoff

    def get_admin_pages(self) -> list[AdminPageSpec]:
        """Brief: Describe the FileDownloader admin documentation page.

        Inputs:
          - None; uses the plugin instance name for routing.

        Outputs:
          - list[AdminPageSpec]: A single page descriptor for the downloader
            documentation.
        """

        return [
            AdminPageSpec(
                slug="file-downloader",
                title="File Downloader",
                description=(
                    "How the file downloader fetches and refreshes "
                    "domain-list files that other plugins consume."
                ),
                layout="one_column",
                kind="file_downloader",
            )
        ]

    def get_admin_ui_descriptor(self) -> dict[str, object]:
        """Brief: Describe FileDownloader admin UI using a generic snapshot layout.

        Inputs:
          - None (uses the plugin instance name for routing).

        Outputs:
          - dict with keys:
              * name: Effective plugin instance name.
              * title: Human-friendly tab title.
              * order: Integer ordering hint among plugin tabs.
              * kind: Descriptor kind used for UI grouping and iconography.
              * endpoints: Mapping with a "snapshot" URL.
              * layout: Generic section/column description for the frontend.
        """

        plugin_name = str(getattr(self, "name", "") or "").strip()
        base_title = "File Downloader"
        title = f"{base_title} ({plugin_name})" if plugin_name else base_title
        snapshot_url = f"/api/v1/plugins/{plugin_name}/snapshot"

        layout: dict[str, object] = {
            "sections": [
                {
                    "id": "lists",
                    "title": "List files",
                    "type": "table",
                    "path": "lists",
                    "columns": [
                        {"key": "url", "label": "URL"},
                        {"key": "file", "label": "Local file"},
                        {"key": "size", "label": "Size (bytes)", "align": "right"},
                        {"key": "updated", "label": "Updated (UTC)"},
                        {"key": "status", "label": "Status"},
                    ],
                },
                {
                    "id": "status",
                    "title": "Status",
                    "type": "kv",
                    "path": "downloader",
                    "rows": [
                        {"key": "download_path", "label": "Download path"},
                        {"key": "url_count", "label": "Configured URLs"},
                        {"key": "files_present", "label": "Files on disk"},
                        {"key": "interval_seconds", "label": "Refresh interval (s)"},
                        {"key": "last_run", "label": "Last run (UTC)"},
                        {"key": "head_check", "label": "HEAD check"},
                        {"key": "allow_private_hosts", "label": "Allow private hosts"},
                    ],
                },
            ]
        }

        return {
            "name": plugin_name,
            "title": title,
            "order": 90,
            "kind": "file_downloader",
            "endpoints": {"snapshot": snapshot_url},
            "layout": layout,
        }

    def get_http_snapshot(self) -> dict[str, object]:
        """Brief: Summarize FileDownloader configuration and local list files.

        Inputs:
          - None (reads the URL list, failure state and the files under
            download_path; performs no network activity).

        Outputs:
          - dict with keys:
              * summary/config_items (from BasePlugin.get_http_snapshot)
              * downloader: Derived plugin state (paths, counts, last run)
              * lists: One row per configured URL describing the expected local
                file, its size/mtime and refresh status
        """

        snapshot = super().get_http_snapshot()
        now = time.time()

        lists: list[dict[str, object]] = []
        files_present = 0
        for url in self.urls:
            hash_filenames, _ = self._get_effective_url_options(url)
            fname = (
                self._make_hashed_filename(url)
                if hash_filenames
                else self._make_plain_filename(url)
            )
            row: dict[str, object] = {
                "url": url,
                "file": fname,
                "size": None,
                "updated": None,
                "status": "missing",
            }
            try:
                fpath = self._resolved_download_path(fname)
            except ValueError:
                fpath = ""
            if fpath and os.path.exists(fpath):
                files_present += 1
                try:
                    st = os.stat(fpath)
                    row["size"] = int(st.st_size)
                    row["updated"] = datetime.fromtimestamp(
                        st.st_mtime, tz=timezone.utc
                    ).strftime("%Y-%m-%d %H:%M:%S")
                    if self.interval_seconds is None:
                        row["status"] = "ok"
                    else:
                        age = now - float(st.st_mtime)
                        row["status"] = (
                            "stale"
                            if age >= max(0, int(self.interval_seconds))
                            else "ok"
                        )
                except OSError:
                    pass
            if self._failure_state.get(url):
                row["status"] = "failing"
            lists.append(row)

        last_run = (
            datetime.fromtimestamp(self._last_run, tz=timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            if self._last_run
            else None
        )

        snapshot["downloader"] = {
            "download_path": str(self.download_path),
            "url_count": len(self.urls),
            "files_present": files_present,
            "interval_seconds": self.interval_seconds,
            "last_run": last_run,
            "head_check": str(self._head_check),
            "allow_private_hosts": bool(self._allow_private_hosts),
        }
        snapshot["lists"] = lists
        return snapshot
