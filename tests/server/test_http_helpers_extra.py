"""Brief: Coverage gap tests for foghorn.servers.webserver.http_helpers auth paths.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import base64
import signal
from typing import Any

import pytest

from foghorn.servers.webserver import http_helpers


def _basic_header(user: str, password: str) -> str:
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def test_basic_auth_credentials_configured_edge_cases() -> None:
    """Brief: basic_auth_credentials_configured covers blank and secret-only forms.

    Inputs:
      - None.

    Outputs:
      - None; asserts False for missing username/password material and True
        for plain, mapping and secret-reference passwords.
    """

    assert http_helpers.basic_auth_credentials_configured(None) is False
    assert http_helpers.basic_auth_credentials_configured({"username": "  "}) is False
    assert (
        http_helpers.basic_auth_credentials_configured(
            {"username": "u", "password": "   "}
        )
        is False
    )
    assert (
        http_helpers.basic_auth_credentials_configured(
            {"username": "u", "password": "p"}
        )
        is True
    )
    assert (
        http_helpers.basic_auth_credentials_configured(
            {"username": "u", "password": {"secret": "x"}}
        )
        is True
    )
    assert (
        http_helpers.basic_auth_credentials_configured(
            {"username": "u", "password_secret": "s"}
        )
        is True
    )


def test_ensure_web_auth_token_edge_shapes(capsys: pytest.CaptureFixture[str]) -> None:
    """Brief: ensure_web_auth_token handles None config, secret refs and bad lengths.

    Inputs:
      - capsys: captures stdout to assert the generated token is never printed.

    Outputs:
      - None; asserts None/None/generated behavior per input shape and that a
        configured-but-unresolvable token_secret fails closed.
    """

    assert http_helpers.ensure_web_auth_token(None) is None

    # Unparseable length falls back to 32 characters.
    web_cfg: dict[str, Any] = {"auth": {"mode": "token"}}
    generated = http_helpers.ensure_web_auth_token(web_cfg, length="abc")  # type: ignore[arg-type]
    assert generated is not None
    assert len(generated) == 32
    assert web_cfg["auth"]["token"] == generated
    # The generated token is never printed to stdout.
    assert generated not in capsys.readouterr().out

    # Secrets-backed token is adopted without generating a new one.
    web_cfg = {
        "auth": {
            "mode": "token",
            "token_secret": {"id": "local-files", "key": "admin-api"},
        }
    }
    with pytest.MonkeyPatch.context() as m:
        m.setattr(
            "foghorn.plugins.secrets.resolve.resolve_token_value",
            lambda auth_cfg, **kwargs: "resolved-token-xyz",
        )
        assert http_helpers.ensure_web_auth_token(web_cfg) is None
    assert web_cfg["auth"]["token"] == "resolved-token-xyz"

    # Secret resolution failure fails closed: no silent fall-through to a
    # generated token the operator never configured.
    web_cfg = {
        "auth": {
            "mode": "token",
            "token_secret": {"id": "local-files", "key": "admin-api"},
        }
    }

    def _boom(auth_cfg: dict[str, Any], **kwargs: Any) -> str:
        raise RuntimeError("resolve down")

    with pytest.MonkeyPatch.context() as m:
        m.setattr("foghorn.plugins.secrets.resolve.resolve_token_value", _boom)
        with pytest.raises(ValueError) as excinfo:
            http_helpers.ensure_web_auth_token(web_cfg)
    message = str(excinfo.value)
    # Names the ref identity only; never secret material.
    assert "local-files" in message
    assert "admin-api" in message
    assert web_cfg["auth"].get("token") is None

    # A ref that resolves to None/empty also fails closed.
    web_cfg = {
        "auth": {
            "mode": "token",
            "token_secret": {"id": "local-files", "key": "admin-api"},
        }
    }
    with pytest.MonkeyPatch.context() as m:
        m.setattr(
            "foghorn.plugins.secrets.resolve.resolve_token_value",
            lambda auth_cfg, **kwargs: None,
        )
        with pytest.raises(ValueError):
            http_helpers.ensure_web_auth_token(web_cfg)
    assert web_cfg["auth"].get("token") is None


def test_ensure_web_auth_token_backend_error_fails_closed(monkeypatch, caplog) -> None:
    """Brief: A secrets-backend resolution failure raises, never regenerates.

    Inputs:
      - auth.token_secret ref; the active router's resolve_ref raises a
        backend error (the real resolve_token_value/resolve_secret_string
        chain, not a mocked resolver).

    Outputs:
      - None; asserts ValueError fail-closed naming the ref identity, no
        token generated into the config, and no secret material logged.
    """

    import logging

    class _BrokenRouter:
        def resolve_ref(self, ref, *, require=False):
            raise RuntimeError("secrets backend unavailable")

    monkeypatch.setattr(
        "foghorn.plugins.secrets.resolve.get_active_secrets_router",
        lambda: _BrokenRouter(),
    )
    web_cfg: dict[str, Any] = {
        "auth": {
            "mode": "token",
            "token_secret": {"id": "local-files", "key": "admin-api"},
        }
    }
    caplog.set_level(logging.WARNING, logger="foghorn.plugins.secrets.resolve")
    with pytest.raises(ValueError) as excinfo:
        http_helpers.ensure_web_auth_token(web_cfg)
    message = str(excinfo.value)
    # Fail closed: the backend error surfaces as ValueError, not a fresh
    # generated token the operator never configured.
    assert "resolved to no token" in message
    assert "local-files" in message
    assert "admin-api" in message
    assert web_cfg["auth"].get("token") is None
    # The backend error is logged by identity only; no secret material.
    assert "secrets backend unavailable" in caplog.text


def test_ensure_web_auth_token_writes_handoff_file(tmp_path) -> None:
    """Brief: Generation with token_file writes the owner-only handoff file."""

    import os

    token_path = tmp_path / "foghorn.token"
    web_cfg: dict[str, Any] = {"auth": {"mode": "token"}}
    generated = http_helpers.ensure_web_auth_token(web_cfg, token_file=str(token_path))
    assert generated is not None
    assert token_path.is_file()
    assert token_path.read_text(encoding="utf-8") == generated
    assert os.stat(token_path).st_mode & 0o777 == 0o600


def test_ensure_web_auth_token_without_token_file_stays_pure(tmp_path) -> None:
    """Brief: token_file=None keeps the helper file-free (unit-test purity)."""

    web_cfg: dict[str, Any] = {"auth": {"mode": "token"}}
    generated = http_helpers.ensure_web_auth_token(web_cfg)
    assert generated is not None
    assert list(tmp_path.iterdir()) == []


def test_ensure_web_auth_token_secret_path_does_not_write_file(tmp_path) -> None:
    """Brief: Only generated tokens reach the handoff file."""

    token_path = tmp_path / "foghorn.token"
    web_cfg: dict[str, Any] = {
        "auth": {
            "mode": "token",
            "token_secret": {"id": "local-files", "key": "admin-api"},
        }
    }
    with pytest.MonkeyPatch.context() as m:
        m.setattr(
            "foghorn.plugins.secrets.resolve.resolve_token_value",
            lambda auth_cfg, **kwargs: "resolved-token-xyz",
        )
        assert (
            http_helpers.ensure_web_auth_token(web_cfg, token_file=str(token_path))
            is None
        )
    assert web_cfg["auth"]["token"] == "resolved-token-xyz"
    assert not token_path.exists()


def test_ensure_web_auth_token_warning_never_logs_token(caplog) -> None:
    """Brief: The generation warning names the retrieval command, not the token."""

    import logging

    caplog.set_level(logging.WARNING, logger="foghorn.webserver")
    web_cfg: dict[str, Any] = {"auth": {"mode": "token"}}
    generated = http_helpers.ensure_web_auth_token(web_cfg)
    assert generated is not None
    assert generated not in caplog.text
    assert "foghorn token" in caplog.text


def test_ensure_web_auth_token_unwritable_file_warns_but_keeps_token(
    tmp_path, caplog
) -> None:
    """Brief: A failed handoff write warns and does not abort token generation."""

    import logging

    caplog.set_level(logging.WARNING, logger="foghorn.webserver")
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    web_cfg: dict[str, Any] = {"auth": {"mode": "token"}}
    generated = http_helpers.ensure_web_auth_token(
        web_cfg, token_file=str(blocker / "foghorn.token")
    )
    assert generated is not None
    assert web_cfg["auth"]["token"] == generated
    assert generated not in caplog.text
    assert "foghorn token" not in caplog.text  # no misleading retrieval hint
    # The warning mentions the file location, not the token value.
    assert str(blocker) in caplog.text


def test_validate_web_auth_config_non_mapping() -> None:
    """Brief: validate_web_auth_config returns quietly for non-mapping input.

    Inputs:
      - None.

    Outputs:
      - None; asserts no raise for None and non-dict web configs.
    """

    assert http_helpers.validate_web_auth_config(None) is None
    assert http_helpers.validate_web_auth_config("nope") is None


def test_auth_allow_basic_token_defaults() -> None:
    """Brief: _auth_allow_basic_token defaults to True for missing/None config.

    Inputs:
      - None.

    Outputs:
      - None; asserts default-true and explicit-false behavior.
    """

    assert http_helpers._auth_allow_basic_token(None) is True
    assert http_helpers._auth_allow_basic_token({}) is True
    assert http_helpers._auth_allow_basic_token({"allow_basic_token": False}) is False
    assert http_helpers._auth_allow_basic_token({"allow_basic_token": True}) is True


def test_decode_basic_credentials_edge_cases() -> None:
    """Brief: _decode_basic_credentials covers blank, malformed and colon-free tokens.

    Inputs:
      - None.

    Outputs:
      - None; asserts None for every malformed shape and the decoded tuple
        otherwise.
    """

    assert http_helpers._decode_basic_credentials(None) is None
    assert http_helpers._decode_basic_credentials("Bearer abc") is None
    # Exactly 7 chars with a blank payload token.
    assert http_helpers._decode_basic_credentials("basic  ") is None
    # Invalid base64 payload.
    assert http_helpers._decode_basic_credentials("Basic @@@@") is None
    # Valid base64 but no ':' separator.
    assert (
        http_helpers._decode_basic_credentials(
            "Basic " + base64.b64encode(b"nocolon").decode()
        )
        is None
    )
    # Password may contain further colons.
    assert http_helpers._decode_basic_credentials(_basic_header("user", "pa:ss")) == (
        "user",
        "pa:ss",
    )


def test_resolve_basic_auth_credentials_secret_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: _resolve_basic_auth_credentials resolves mapping and secret-ref passwords.

    Inputs:
      - monkeypatch: stubs resolve_secret_string success and failure.

    Outputs:
      - None; asserts resolved tuples and fail-closed None on resolver errors.
    """

    assert http_helpers._resolve_basic_auth_credentials(None) is None
    assert http_helpers._resolve_basic_auth_credentials({"username": "u"}) is None

    cfg: dict[str, Any] = {
        "username": "u",
        "password": {"id": "local-files", "key": "admin-basic-password"},
    }
    monkeypatch.setattr(
        "foghorn.plugins.secrets.resolve.resolve_secret_string",
        lambda ref, prefer=None: "resolved-pw",
    )
    assert http_helpers._resolve_basic_auth_credentials(cfg) == ("u", "resolved-pw")

    def _boom(ref: Any, prefer: Any = None) -> str:
        raise RuntimeError("resolve down")

    monkeypatch.setattr("foghorn.plugins.secrets.resolve.resolve_secret_string", _boom)
    assert http_helpers._resolve_basic_auth_credentials(cfg) is None

    cfg = {
        "username": "u",
        "password_secret": {"id": "local-files", "key": "admin-basic-password"},
    }
    monkeypatch.setattr(
        "foghorn.plugins.secrets.resolve.resolve_secret_string",
        lambda ref, prefer=None: "secret-pw",
    )
    assert http_helpers._resolve_basic_auth_credentials(cfg) == ("u", "secret-pw")

    monkeypatch.setattr("foghorn.plugins.secrets.resolve.resolve_secret_string", _boom)
    assert http_helpers._resolve_basic_auth_credentials(cfg) is None


def test_evaluate_web_auth_basic_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: _evaluate_web_auth basic mode covers 401, success and secret paths.

    Inputs:
      - monkeypatch: stubs resolve_secret_string success and failure.

    Outputs:
      - None; asserts status/detail/header tuples for each basic-mode branch.
    """

    web_cfg: dict[str, Any] = {
        "auth": {"mode": "basic", "username": "u", "password": "p"}
    }

    authorized, status, detail, headers = http_helpers._evaluate_web_auth(
        web_cfg,
        authorization_header=_basic_header("u", "wrong"),
        api_key_header=None,
    )
    assert (authorized, status, detail) == (False, 401, "unauthorized")
    assert headers == {"WWW-Authenticate": 'Basic realm="foghorn"'}

    authorized, status, detail, headers = http_helpers._evaluate_web_auth(
        web_cfg,
        authorization_header=_basic_header("u", "p"),
        api_key_header=None,
    )
    assert (authorized, status, detail, headers) == (True, None, None, None)

    # password_secret resolution path.
    web_cfg = {
        "auth": {
            "mode": "basic",
            "username": "u",
            "password_secret": {"id": "local-files", "key": "admin-basic-password"},
        }
    }
    monkeypatch.setattr(
        "foghorn.plugins.secrets.resolve.resolve_secret_string",
        lambda ref, prefer=None: "secret-pw",
    )
    authorized, status, _, _ = http_helpers._evaluate_web_auth(
        web_cfg,
        authorization_header=_basic_header("u", "secret-pw"),
        api_key_header=None,
    )
    assert (authorized, status) == (True, None)

    def _boom(ref: Any, prefer: Any = None) -> str:
        raise RuntimeError("resolve down")

    monkeypatch.setattr("foghorn.plugins.secrets.resolve.resolve_secret_string", _boom)
    authorized, status, detail, _ = http_helpers._evaluate_web_auth(
        web_cfg,
        authorization_header=_basic_header("u", "secret-pw"),
        api_key_header=None,
    )
    assert authorized is False
    assert status == 500
    assert "must be set" in str(detail)

    # Mapping-form password resolution path.
    web_cfg = {
        "auth": {
            "mode": "basic",
            "username": "u",
            "password": {"id": "local-files", "key": "admin-basic-password"},
        }
    }
    monkeypatch.setattr(
        "foghorn.plugins.secrets.resolve.resolve_secret_string",
        lambda ref, prefer=None: "map-pw",
    )
    authorized, status, _, _ = http_helpers._evaluate_web_auth(
        web_cfg,
        authorization_header=_basic_header("u", "map-pw"),
        api_key_header=None,
    )
    assert (authorized, status) == (True, None)

    monkeypatch.setattr("foghorn.plugins.secrets.resolve.resolve_secret_string", _boom)
    authorized, status, _, _ = http_helpers._evaluate_web_auth(
        web_cfg,
        authorization_header=_basic_header("u", "map-pw"),
        api_key_header=None,
    )
    assert (authorized, status) == (False, 500)


def test_evaluate_web_auth_token_mode_extras(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: _evaluate_web_auth token mode covers extra Basic creds and token_secret.

    Inputs:
      - monkeypatch: stubs resolve_token_value success and failure.

    Outputs:
      - None; asserts authorization for configured Basic creds alongside a
        token, and secret-backed token resolution.
    """

    web_cfg: dict[str, Any] = {
        "auth": {"mode": "token", "username": "u", "password": "p", "token": "tok"}
    }
    authorized, status, _, _ = http_helpers._evaluate_web_auth(
        web_cfg,
        authorization_header=_basic_header("u", "p"),
        api_key_header=None,
    )
    assert (authorized, status) == (True, None)

    # Wrong Basic creds fall through to token enforcement.
    authorized, status, _, _ = http_helpers._evaluate_web_auth(
        web_cfg,
        authorization_header=_basic_header("u", "nope"),
        api_key_header=None,
    )
    assert (authorized, status) == (False, 401)

    # token_secret resolution path.
    web_cfg = {
        "auth": {
            "mode": "token",
            "token_secret": {"id": "local-files", "key": "admin-api"},
        }
    }
    monkeypatch.setattr(
        "foghorn.plugins.secrets.resolve.resolve_token_value",
        lambda auth_cfg, **kwargs: "secret-token",
    )
    authorized, status, _, _ = http_helpers._evaluate_web_auth(
        web_cfg,
        authorization_header="Bearer secret-token",
        api_key_header=None,
    )
    assert (authorized, status) == (True, None)

    def _boom(auth_cfg: dict[str, Any], **kwargs: Any) -> str:
        raise RuntimeError("resolve down")

    monkeypatch.setattr("foghorn.plugins.secrets.resolve.resolve_token_value", _boom)
    authorized, status, detail, _ = http_helpers._evaluate_web_auth(
        web_cfg,
        authorization_header="Bearer secret-token",
        api_key_header=None,
    )
    assert authorized is False
    assert status == 500
    assert "not configured" in str(detail)


def test_schedule_process_signal_delayed_uses_timer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: _schedule_process_signal deferred mode builds a daemon timer.

    Inputs:
      - monkeypatch: stubs threading.Timer and os.kill for determinism.

    Outputs:
      - None; asserts a daemon timer is started and its callback kills the
        target pid with the requested signal.
    """

    sent: list[tuple[int, int]] = []
    timers: list[Any] = []
    real_kill = http_helpers.os.kill

    class FakeTimer:
        def __init__(self, interval: float, func: Any) -> None:
            self.interval = interval
            self.func = func
            self.daemon = False
            self.started = False
            timers.append(self)

        def start(self) -> None:
            self.started = True

    monkeypatch.setattr(http_helpers.threading, "Timer", FakeTimer)
    monkeypatch.setattr(
        http_helpers.os, "kill", lambda pid, sig: sent.append((pid, sig))
    )

    http_helpers._schedule_process_signal(signal.SIGHUP, delay_seconds=2.5, pid=4321)

    assert len(timers) == 1
    assert timers[0].daemon is True
    assert timers[0].started is True
    assert timers[0].interval == 2.5
    assert sent == []

    timers[0].func()
    assert sent == [(4321, int(signal.SIGHUP))]
    monkeypatch.setattr(http_helpers.os, "kill", real_kill)


def test_resolve_www_file_rejects_symlink_escape(tmp_path) -> None:
    """Brief: Symlinks inside www_root cannot serve files outside it.

    Inputs:
      - tmp_path: Fixture dir with www_root, an outside secret file and a
        direct symlink pointing at it.

    Outputs:
      - None; the escaping symlink resolves to None while lexical traversal
        and directory candidates also resolve to None.
    """

    www_root = tmp_path / "html"
    www_root.mkdir()
    secret = tmp_path / "outside-secret.html"
    secret.write_text("<html>secret</html>", encoding="utf-8")
    (www_root / "link.html").symlink_to(secret)

    assert http_helpers.resolve_www_file(str(www_root), "link.html") is None
    assert (
        http_helpers.resolve_www_file(str(www_root), "../outside-secret.html") is None
    )
    assert http_helpers.resolve_www_file(str(www_root), "") is None


def test_resolve_www_file_serves_nested_and_internal_symlinks(tmp_path) -> None:
    """Brief: Real nested files and in-root symlinks still resolve.

    Inputs:
      - tmp_path: Fixture dir with a nested real file and a symlink to it
        inside www_root.

    Outputs:
      - None; both candidates resolve to their www_root-joined paths.
    """

    www_root = tmp_path / "html"
    (www_root / "sub").mkdir(parents=True)
    target = www_root / "sub" / "real.html"
    target.write_text("<html>ok</html>", encoding="utf-8")
    (www_root / "alias.html").symlink_to(target)

    import os as _os

    resolved = http_helpers.resolve_www_file(str(www_root), "sub/real.html")
    assert resolved == _os.path.join(str(www_root), "sub", "real.html")

    aliased = http_helpers.resolve_www_file(str(www_root), "alias.html")
    assert aliased == _os.path.join(str(www_root), "alias.html")


def test_resolve_www_file_rejects_symlinked_index(tmp_path) -> None:
    """Brief: A symlinked index.html escaping www_root is rejected.

    Inputs:
      - tmp_path: Fixture dir whose www_root/index.html is a symlink outside
        the root.

    Outputs:
      - None; the escaped index does not resolve (index handler 404s).
    """

    www_root = tmp_path / "html"
    www_root.mkdir()
    outside = tmp_path / "index-outside.html"
    outside.write_text("<html>outside</html>", encoding="utf-8")
    (www_root / "index.html").symlink_to(outside)

    assert http_helpers.resolve_www_file(str(www_root), "index.html") is None


def test_format_validation_error_covers_loc_msg_and_empty_errors() -> None:
    """Brief: _format_validation_error renders 'loc: msg' and falls back cleanly.

    Inputs:
      - A pydantic ValidationError for a bad int field and a stub with no errors.

    Outputs:
      - None; asserts the first error's loc/msg detail and the bare fallback.
    """

    from pydantic import BaseModel, ValidationError

    class _CountModel(BaseModel):
        count: int

    try:
        _CountModel.model_validate({"count": "abc"})
    except ValidationError as exc:
        detail = http_helpers._format_validation_error(exc)
    else:
        raise AssertionError("expected ValidationError")

    assert "count" in detail
    assert ":" in detail

    class _NoErrorsStub(Exception):
        def errors(self):
            return []

    assert http_helpers._format_validation_error(_NoErrorsStub()) == "invalid input"


def test_validate_or_400_maps_validation_failure_to_http_400() -> None:
    """Brief: _validate_or_400 raises HTTPException(400) with the shared detail.

    Inputs:
      - A pydantic model with a required int field.

    Outputs:
      - None; asserts 400 with loc-prefixed detail on failure and the
        validated instance on success.
    """

    from fastapi import HTTPException
    from pydantic import BaseModel

    class _CountModel(BaseModel):
        count: int

    with pytest.raises(HTTPException) as exc_info:
        http_helpers._validate_or_400(_CountModel, {"count": "abc"})

    assert exc_info.value.status_code == 400
    assert "count" in exc_info.value.detail

    ok = http_helpers._validate_or_400(_CountModel, {"count": 3})
    assert ok.count == 3
