# Copyright (c) 2025 Zack Allison
# SPDX-License-Identifier: GPL-3.0-or-later
"""Owner-only handoff file for the auto-generated admin token.

The auto-generated ``server.http.auth.token`` lives only in the running
server's memory and must never reach logs or stdout. The server writes it
here (mode 0600) so ``foghorn token`` can print it on the operator's
terminal; the file is removed when the server shuts down.

Inputs:
  - Optional config path (mirrors the PID-file per-instance suffix).
  - Optional explicit token string for writes.

Outputs:
  - Resolved path, atomic private write, best-effort removal.

Notes:
  - ``FOGHORN_TOKEN_FILE`` overrides the derived path (same style as
    ``FOGHORN_PID_FILE``).
  - Only generated tokens are ever written here; tokens configured inline
    or via ``token_secret`` stay in the config file / secrets backend.
  - Owner gate: the ``foghorn token`` CLI refuses to print the token unless
    the file's owner uid equals the invoking user's effective uid
    (``caller_owns_token_file``), so a non-owner cannot read the admin
    token even when filesystem permissions would allow it.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

logger = logging.getLogger("foghorn.utils")


def _token_file_suffix(config_path: str | None) -> str:
    """Brief: Per-config suffix for the token file name.

    Inputs:
      - config_path: Optional path to the config file.

    Outputs:
      - Empty string when no config path or the default config name, else
        ``-<sanitized-stem>``.

    Notes:
      - Mirrors ``foghorn.cli_actions.resolve_pid_file_path`` so the token
        file sits beside the PID file for the same instance.
    """

    if not config_path:
        return ""
    base = Path(str(config_path)).resolve().name
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in base)
    if safe and safe != "config.yaml":
        return f"-{safe}"
    return ""


def resolve_token_file_path(config_path: str | None = None) -> str:
    """Brief: Resolve the auto-generated admin token handoff file path.

    Inputs:
      - config_path: Optional config file path used to derive the suffix.

    Outputs:
      - Absolute path string: ``FOGHORN_TOKEN_FILE`` when set, else
        ``/run/user/<uid>/foghorn<suffix>.token`` (falling back to ``/tmp``
        when the per-user runtime directory is unavailable).
    """

    env_path = os.environ.get("FOGHORN_TOKEN_FILE", "").strip()
    if env_path:
        return os.path.abspath(env_path)

    suffix = _token_file_suffix(config_path)
    uid = os.getuid()
    run_user = f"/run/user/{uid}"
    if os.path.isdir(run_user) and os.access(run_user, os.W_OK):
        return os.path.join(run_user, f"foghorn{suffix}.token")
    # Audit F-INFO-4: the per-user runtime dir is unavailable, so the handoff
    # file lands in the world-listed /tmp. Mitigations remain (0600 write,
    # O_EXCL|O_NOFOLLOW random-suffix tmp, owner-uid CLI gate), but make the
    # fallback visible so operators know where the token file went.
    logger.warning(
        "Per-user runtime directory %s is unavailable; falling back to /tmp for "
        "the admin token handoff file (world-listed directory; file is still "
        "written 0600 with an owner-only CLI gate)",
        run_user,
    )
    return os.path.join("/tmp", f"foghorn{suffix}.token")


def write_token_file(path: str, token: str) -> None:
    """Brief: Atomically write the token with owner-only permissions.

    Inputs:
      - path: Destination file path.
      - token: Token string to write.

    Outputs:
      - None. File contents replaced atomically; mode set to 0600 when the
        OS allows it. Raises OSError when the write itself fails so callers
        can warn and continue (the in-memory token still works).
    """

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    # Random suffix + O_EXCL|O_NOFOLLOW: avoid predictable PID tmp paths and
    # refuse to follow a planted symlink.
    import secrets as _secrets

    tmp_path = target.with_name(f"{target.name}.tmp.{_secrets.token_hex(8)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_TRUNC
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow:
        flags |= nofollow
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        try:
            os.write(fd, token.encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    try:
        os.chmod(target, 0o600)
    except OSError as exc:
        logger.warning(
            "Could not set mode 0600 on %s (%s); continuing without changing permissions",
            target,
            exc,
        )


def remove_token_file(path: str) -> None:
    """Brief: Best-effort removal of the token handoff file.

    Inputs:
      - path: File path to remove.

    Outputs:
      - None. Quiet when the file is absent; logs a warning only when
        removal of an existing file fails.
    """

    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        logger.warning("Could not remove token file %s: %s", path, exc)


def caller_owns_token_file(path: str) -> bool:
    """Brief: Whether the invoking user owns the token handoff file.

    Inputs:
      - path: Token handoff file path.

    Outputs:
      - bool: True only when the file exists and its owner uid equals
        ``os.geteuid()``. False for missing files or unreadable metadata.

    Notes:
      - Fail-closed owner gate for the ``foghorn token`` CLI: a non-owner
        is refused even when filesystem permissions would allow the read
        (e.g. a world-readable file at an overridden ``FOGHORN_TOKEN_FILE``
        location owned by another uid).
    """

    try:
        return os.stat(path).st_uid == os.geteuid()
    except OSError:
        return False
