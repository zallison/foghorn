from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
import logging
import os
import platform
import re
import socket
import sys
from hashlib import sha256
from typing import Any, Final

from foghorn.utils.exception_logging import warn_suppressed_exception
from foghorn.utils.register_caches import registered_ttl_cache

from .stats_helpers import _utc_now_iso

_log = logging.getLogger("foghorn.servers.webserver.meta_helpers")

_GITHUB_URL: Final[str] = "https://github.com/zallison/foghorn"

try:  # pragma: no cover - defensive fallback matches _core behaviour
    FOGHORN_VERSION = importlib_metadata.version("foghorn")
except importlib_metadata.PackageNotFoundError:  # pragma: no cover - best effort
    FOGHORN_VERSION = "unknown"


@registered_ttl_cache(maxsize=1, ttl=300)
def _get_package_build_info() -> dict[str, Any]:
    """Brief: Best-effort build metadata (commit, VCS url, etc.) from packaging.

    Inputs: none

    Outputs:
      - dict with keys:
          * git_sha: str|None
          * vcs_url: str|None
          * requested_revision: str|None
          * build_time: str|None
          * build_id: str|None

    Notes:
      - Prefers environment variables so container builds can inject stable build
        identifiers.
      - Falls back to PEP 610 direct_url.json metadata when available.
      - Cached briefly; build metadata is effectively constant for a process.
    """

    info: dict[str, Any] = {
        "git_sha": None,
        "vcs_url": None,
        "requested_revision": None,
        "build_time": None,
        "build_id": None,
    }

    # Environment variable overrides (common in CI/container builds).
    for key, out_key in (
        ("FOGHORN_GIT_SHA", "git_sha"),
        ("GIT_SHA", "git_sha"),
        ("FOGHORN_BUILD_TIME", "build_time"),
        ("BUILD_TIME", "build_time"),
        ("FOGHORN_BUILD_ID", "build_id"),
        ("BUILD_ID", "build_id"),
    ):
        val = os.environ.get(key)
        if val and not info.get(out_key):
            info[out_key] = str(val)

    # PEP 610 direct_url.json (useful for editable installs from VCS).
    try:
        dist = importlib_metadata.distribution("foghorn")
        direct = dist.read_text("direct_url.json")
        if direct:
            payload = json.loads(direct)
            vcs_info = payload.get("vcs_info") if isinstance(payload, dict) else None
            if isinstance(vcs_info, dict):
                if not info.get("git_sha") and vcs_info.get("commit_id"):
                    info["git_sha"] = str(vcs_info.get("commit_id"))
                if vcs_info.get("requested_revision") and not info.get("requested_revision"):
                    info["requested_revision"] = str(vcs_info.get("requested_revision"))
            if payload.get("url") and not info.get("vcs_url"):
                info["vcs_url"] = str(payload.get("url"))
    except Exception:  # pragma: no cover - best effort  # noqa: BLE001
        warn_suppressed_exception(
            "best-effort operation failed in servers/webserver/meta_helpers.py:_get_package_build_info",
            logger_name="foghorn.servers.webserver.meta_helpers",
        )

    return info


def _get_about_payload() -> dict[str, Any]:
    """Brief: Build the lightweight /about payload.

    Inputs: none

    Outputs:
      - dict containing version, build info, and the project GitHub URL.
    """

    build = _get_package_build_info()
    # Only include non-empty build fields to keep the payload compact.
    build_clean = {k: v for k, v in build.items() if v}
    return {
        "server_time": _utc_now_iso(),
        "version": FOGHORN_VERSION,
        "github_url": _GITHUB_URL,
        "build": build_clean,
    }


def detect_container_id() -> str | None:
    """Brief: Best-effort Docker container id detection.

    Inputs:
      - None.

    Outputs:
      - str | None: Container id (typically 12-64 hex chars), or None if not
        detected.

    Notes:
      - Shared by the startup log (main._detect_docker_container_id) and the
        /config.json meta block so both report the same value.
      - In Docker, HOSTNAME commonly equals the container id.
      - On modern Docker, cgroup entries may not include the container id;
        mountinfo parsing is used as a fallback.
    """

    candidate = os.environ.get("HOSTNAME")
    if candidate and re.fullmatch(r"[0-9a-f]{12,64}", candidate):
        return candidate

    if not os.path.exists("/.dockerenv"):
        return None
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8") as f:
            for line in f:
                m = re.search(r"/docker/containers/([0-9a-f]{12,64})/", line)
                if m:
                    return m.group(1)
    except OSError:  # pragma: nocover - best effort: mountinfo format/access varies by runtime
        _log.debug("Failed to parse /proc/self/mountinfo", exc_info=True)

    try:
        with open("/proc/self/cgroup", "r", encoding="utf-8") as f:
            for line in f:
                m = re.search(r"docker[/-]([0-9a-f]{12,64})", line)
                if m:
                    return m.group(1)
    except OSError:  # pragma: nocover - best effort: cgroup layout differs across versions
        _log.debug("Failed to parse /proc/self/cgroup", exc_info=True)

    return None


def _config_hash_and_size(config_path: Any) -> tuple[str | None, int | None]:
    """Brief: Compute the active config file's sha256 and size on demand.

    Inputs:
      - config_path: Path to the active YAML config, or None.

    Outputs:
      - Tuple of (sha256 hex or None, size in bytes or None).

    Notes:
      - Read per call so the values reflect the current file (fresh after a
        save, equal to the startup values at boot). Never fabricated: returns
        None when the file is missing or unreadable.
    """

    if not config_path:
        return None, None

    size: int | None = None
    try:
        size = int(os.stat(config_path).st_size)
    except OSError:  # pragma: nocover - best effort
        size = None

    sha: str | None = None
    try:
        digest = sha256()
        with open(config_path, "rb") as f:
            for block in iter(lambda: f.read(4096), b""):
                digest.update(block)
        sha = digest.hexdigest()
    except OSError:  # pragma: nocover - best effort
        sha = None

    return sha, size


def _resolve_pid_file(config_path: Any) -> str | None:
    """Brief: Resolve the PID file path, tolerating import/runtime failures.

    Inputs:
      - config_path: Optional config path used for a stable default.

    Outputs:
      - str | None: Absolute PID file path, or None if it cannot be resolved.

    Notes:
      - cli_actions is imported lazily to avoid a module-load import cycle
        (cli_actions -> config_dump -> servers.overload_response -> servers).
    """

    try:
        from foghorn.cli_actions import resolve_pid_file_path

        return resolve_pid_file_path(config_path)
    except Exception:  # pragma: nocover - best effort  # noqa: BLE001
        _log.debug("Failed to resolve pid_file", exc_info=True)
        return None


def build_server_meta(config_path: Any = None) -> dict[str, Any]:
    """Brief: Build the server/process metadata block for /config.json.

    Inputs:
      - config_path: Active configuration file path (for config hash/size and
        the PID file default).

    Outputs:
      - dict with hostname, arch, os, python, pid, pid_file, container_id,
        config_sha256 and config_size_bytes. Values that cannot be determined
        are None and are never fabricated.

    Notes:
      - Process constants are stable for a given process; config hash/size are
        read on demand from config_path. No timestamp is included so the
        payload stays deterministic across the FastAPI and threaded transports.
    """

    sha, size = _config_hash_and_size(config_path)
    return {
        "hostname": socket.gethostname() or None,
        "arch": platform.machine() or None,
        "os": (f"{platform.system()} {platform.release()}".strip() or None),
        "python": (sys.version.split()[0] if sys.version else None),
        "pid": os.getpid(),
        "pid_file": _resolve_pid_file(config_path),
        "container_id": detect_container_id(),
        "config_sha256": sha,
        "config_size_bytes": size,
    }
