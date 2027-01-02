"""Regression tests for audit F-INFO-4: /tmp fallback for the admin token
handoff file is surfaced with a warning.

When the per-user runtime dir is unavailable, the token file lands in the
world-listed /tmp; the fallback must be visible to the operator.
"""

from __future__ import annotations

import logging
import os

from foghorn.utils import token_handoff


def test_tmp_fallback_warns_when_run_user_unavailable(
    monkeypatch, caplog: logging.LogCaptureFixture
) -> None:
    """Brief: No per-user runtime dir -> /tmp path + fallback warning."""
    # The autouse conftest fixture redirects FOGHGORN_TOKEN_FILE into the
    # per-test tmp dir; clear it to exercise the runtime-dir fallback path.
    monkeypatch.delenv("FOGHORN_TOKEN_FILE", raising=False)
    monkeypatch.setattr(os.path, "isdir", lambda _p: False)
    with caplog.at_level(logging.WARNING):
        path = token_handoff.resolve_token_file_path()
    assert path.startswith(os.path.join("/tmp", "foghorn"))
    assert "falling back to /tmp" in caplog.text
    assert "world-listed" in caplog.text


def test_run_user_dir_used_without_warning(monkeypatch, caplog: logging.LogCaptureFixture) -> None:
    """Brief: Writable per-user runtime dir -> no warning, run/user path."""
    monkeypatch.delenv("FOGHORN_TOKEN_FILE", raising=False)
    monkeypatch.setattr(os.path, "isdir", lambda _p: True)
    monkeypatch.setattr(os, "access", lambda _p, _m: True)
    with caplog.at_level(logging.WARNING):
        path = token_handoff.resolve_token_file_path()
    expected_prefix = f"/run/user/{os.getuid()}"
    assert path.startswith(expected_prefix)
    assert "falling back" not in caplog.text
