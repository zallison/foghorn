"""Shared config persistence helpers for the admin webserver.

These helpers implement common file-system operations used by both the FastAPI
and threaded admin webserver implementations.

They intentionally do not:
- validate YAML syntax,
- schedule signals,
- raise framework-specific exceptions.
"""

from __future__ import annotations

import os
import shutil

from foghorn.utils.exception_logging import warn_suppressed_exception

# Number of newest timestamped config backups to retain. Kept small so a
# long-running server cannot accumulate unbounded config snapshots that may
# carry secrets (security audit #43).
DEFAULT_CONFIG_BACKUP_RETENTION_COUNT = 5


def backup_file_if_exists(src_path: str, backup_path: str) -> None:
    """Brief: Copy src_path to backup_path if src_path exists.

    Inputs:
      - src_path: Path to the existing file.
      - backup_path: Path to write the backup copy.

    Outputs:
      - None.

    Notes:
      - Uses shutil.copy() to preserve permissions where possible, then
        chmods the backup to 0600: config snapshots may carry secrets and
        must never be group/world-readable (security audit #43). A chmod
        failure propagates (fail closed), mirroring the fatal chmod handling
        for key material elsewhere in the codebase.
    """

    if os.path.exists(src_path):
        shutil.copy(src_path, backup_path)
        os.chmod(backup_path, 0o600)


def write_text_file(path: str, text: str, *, encoding: str = "utf-8", fsync: bool = False) -> None:
    """Brief: Write text to a file, overwriting any existing contents.

    Inputs:
      - path: Destination path.
      - text: Contents to write.
      - encoding: Text encoding.
      - fsync: When True, flush and fsync the file before closing so its
        contents are durable before any later rename over a destination
        (security audit #39).

    Outputs:
      - None.
    """

    with open(path, "w", encoding=encoding) as f:
        f.write(text)
        if fsync:
            f.flush()
            os.fsync(f.fileno())


def list_timestamped_backups_for_path(dst_path: str) -> list[str]:
    """Brief: List timestamped backup files associated with a config path.

    Inputs:
      - dst_path: Destination config file path (e.g. /cfg/config.yaml).

    Outputs:
      - Unordered list of existing backup file paths matching
        /cfg/config.yaml.bak.*.
      - Returns [] when the parent directory cannot be listed.
    """

    dst_abs = os.path.abspath(str(dst_path))
    base_dir = os.path.dirname(dst_abs) or "."
    prefix = os.path.basename(dst_abs) + ".bak."

    try:
        names = os.listdir(base_dir)
    except OSError:  # pragma: nocover - best-effort filesystem listing fallback
        return []

    out: list[str] = []
    for name in names:
        if not str(name).startswith(prefix):
            continue
        path = os.path.join(base_dir, str(name))
        if os.path.isfile(path):
            out.append(path)
    return out


def prune_timestamped_backups(*, dst_path: str, keep_count: int) -> None:
    """Brief: Remove old timestamped backups while retaining the newest N files.

    Inputs:
      - dst_path: Destination config file path used to discover *.bak.* files.
      - keep_count: Number of newest backups to retain. Values <= 0 disable prune.

    Outputs:
      - None.

    Notes:
      - Retained backups are chmodded to 0600 on a best-effort basis so
        older snapshots created before the 0600 default are tightened too
        (security audit #43); chmod failures only warn, never abort.
    """

    keep = int(keep_count)
    if keep <= 0:
        return

    backups = list_timestamped_backups_for_path(dst_path)
    if not backups:
        return

    def _sort_key(path: str) -> tuple[float, str]:
        try:
            ts = float(os.path.getmtime(path))
        except OSError:  # pragma: nocover - mtime may race with file deletion
            ts = 0.0
        return (ts, path)

    ordered = sorted(backups, key=_sort_key, reverse=True)
    for old_path in ordered[keep:]:
        try:
            os.remove(old_path)
        except OSError:  # pragma: nocover - prune must ignore delete failures
            warn_suppressed_exception(
                "best-effort operation failed in servers/webserver/config_persistence.py:prune_timestamped_backups",
                logger_name="foghorn.servers.webserver.config_persistence",
            )

    for kept_path in ordered[:keep]:
        try:
            os.chmod(kept_path, 0o600)
        except OSError:  # pragma: nocover - tightening perms is best-effort
            warn_suppressed_exception(
                "best-effort operation failed in servers/webserver/config_persistence.py:prune_timestamped_backups",
                logger_name="foghorn.servers.webserver.config_persistence",
            )


def write_raw_yaml_via_replace(
    *,
    dst_path: str,
    raw_yaml: str,
    tmp_path: str,
) -> None:
    """Brief: Write raw YAML atomically: fsync tmp, then os.replace().

    Inputs:
      - dst_path: Destination YAML file path.
      - raw_yaml: YAML document text.
      - tmp_path: Temporary file path to write before replace.

    Outputs:
      - None.

    Notes:
      - The temp file is written and fsynced before os.replace, so a crash
        cannot leave a torn or zero-length destination behind (security
        audit #39).
      - This is the single implementation for both the historical 'copy'
        and 'replace' strategies: the old shutil.copy path was non-atomic
        and has been removed (security audit #45/#71).
      - This helper does not remove tmp_path when replace consumes it;
        caller-managed cleanup is expected if replace fails mid-flight.
    """

    write_text_file(tmp_path, raw_yaml, fsync=True)
    os.replace(tmp_path, dst_path)


def safe_write_raw_yaml(
    *,
    dst_path: str,
    raw_yaml: str,
    backup_path: str | None,
    tmp_path: str,
    strategy: str,
    cleanup_tmp: bool = True,
    backup_retention_count: int = DEFAULT_CONFIG_BACKUP_RETENTION_COUNT,
) -> None:
    """Brief: Safely write raw YAML with optional backup and optional cleanup.

    Inputs:
      - dst_path: Destination YAML file path.
      - raw_yaml: YAML document text.
      - backup_path: Optional backup file path. The backup is chmodded 0600
        and old timestamped backups are pruned to backup_retention_count.
      - tmp_path: Temporary file used during write.
      - strategy: Either 'copy' or 'replace'; both route to the single atomic
        fsync+os.replace implementation ('copy' kept for compatibility).
      - cleanup_tmp: When True, remove tmp_path if it still exists at the end.
      - backup_retention_count: Number of newest timestamped backups to retain.

    Outputs:
      - None.

    Raises:
      - Propagates any underlying OSError/IOError exceptions.
      - Raises ValueError when strategy is not 'copy' or 'replace'.

    Example:
      >>> safe_write_raw_yaml(dst_path='config.yaml', raw_yaml='a: 1\n', backup_path=None, tmp_path='config.yaml.new', strategy='replace')
    """

    try:
        if backup_path:
            backup_file_if_exists(dst_path, backup_path)

        if strategy in ("copy", "replace"):
            # Both strategy names route to the single atomic implementation;
            # 'copy' is kept accepted for backwards compatibility (the old
            # non-atomic shutil.copy path is gone — audit #45/#71).
            write_raw_yaml_via_replace(
                dst_path=dst_path,
                raw_yaml=raw_yaml,
                tmp_path=tmp_path,
            )
        else:
            raise ValueError("strategy must be 'copy' or 'replace'")
    finally:
        if backup_path:
            try:
                prune_timestamped_backups(
                    dst_path=dst_path,
                    keep_count=int(backup_retention_count),
                )
            except Exception:  # pragma: nocover - retention pruning is best-effort  # noqa: BLE001
                warn_suppressed_exception(
                    "best-effort operation failed in servers/webserver/config_persistence.py:safe_write_raw_yaml",
                    logger_name="foghorn.servers.webserver.config_persistence",
                )
        if cleanup_tmp:
            # Best-effort cleanup: remove tmp_path if it still exists.
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except OSError:  # pragma: nocover - cleanup failures are non-fatal
                warn_suppressed_exception(
                    "best-effort operation failed in servers/webserver/config_persistence.py:safe_write_raw_yaml",
                    logger_name="foghorn.servers.webserver.config_persistence",
                )
