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
      - capsys: captures the one-time generated-token stdout notice.

    Outputs:
      - None; asserts None/None/generated behavior per input shape.
    """

    assert http_helpers.ensure_web_auth_token(None) is None

    # Unparseable length falls back to 32 characters.
    web_cfg: dict[str, Any] = {"auth": {"mode": "token"}}
    generated = http_helpers.ensure_web_auth_token(web_cfg, length="abc")  # type: ignore[arg-type]
    assert generated is not None
    assert len(generated) == 32
    assert web_cfg["auth"]["token"] == generated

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

    # Secret resolution failure falls through to generation.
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
        generated = http_helpers.ensure_web_auth_token(web_cfg)
    assert generated is not None
    assert len(generated) == 32
    assert capsys.readouterr().out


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
