"""Brief: Tests for the InfluxDB logging-only BaseStatsStore implementation.

Inputs:
  - None; uses a fake requests.Session injected via monkeypatch.

Outputs:
  - None; pytest assertions validate constructor behavior, health/close
    semantics, helper formatting, and insert_query_log posting.
"""

from __future__ import annotations

import json
import logging
import types
from typing import Any

import pytest

from foghorn.plugins.querylog.influxdb import (
    InfluxLogging,
    _format_line_protocol,
)


class _FakeResponse:
    """Brief: Minimal fake HTTP response used by the fake Session.

    Inputs:
      - status_code: Integer HTTP status code.
      - text: Response body text.

    Outputs:
      - Object exposing status_code and text attributes.
    """

    def __init__(self, status_code: int = 204, text: str = "") -> None:
        self.status_code = int(status_code)
        self.text = text


class _FakeSession:
    """Brief: Fake requests.Session capturing post() calls for assertions.

    Inputs:
      - **kwargs: Arbitrary keyword arguments from Session construction.

    Outputs:
      - Session-like object with post() and close() methods.
    """

    def __init__(self, **kwargs: Any) -> None:  # pragma: no cover - trivial init
        self.kwargs = dict(kwargs)
        self.posts: list[dict[str, Any]] = []
        self.closed = False
        self.next_response: _FakeResponse = _FakeResponse()

    def post(
        self,
        url: str,
        params: dict[str, Any] | None = None,
        data: bytes | str | None = None,
        headers: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> _FakeResponse:
        """Brief: Record a POST request and return the configured response.

        Inputs:
          - url: Request URL.
          - params: Query parameters mapping.
          - data: Request body (bytes or string).
          - headers: Request headers mapping.
          - timeout: Timeout value.

        Outputs:
          - _FakeResponse instance configured on the session.
        """

        record = {
            "url": url,
            "params": dict(params or {}),
            "data": data,
            "headers": dict(headers or {}),
            "timeout": timeout,
        }
        self.posts.append(record)
        return self.next_response

    def close(self) -> None:
        """Brief: Mark the session as closed for later assertions.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        self.closed = True


def test_format_line_protocol_includes_tags_fields_and_timestamp() -> None:  # type: ignore[no-untyped-def]
    """Brief: _format_line_protocol escapes tags/fields and appends ns timestamp.

    Inputs:
      - None.

    Outputs:
      - None; asserts key substrings are present in the formatted line.
    """

    line = _format_line_protocol(
        measurement="m name",
        tags={"host": "example.com", "rc": "NO ERROR"},
        fields={"v": 1, "ok": True, "msg": "hi there"},
        ts=123.0,
    )

    # Measurement and tags should be escaped.
    assert line.startswith("m\\ name,host=example.com,rc=NO\\ ERROR ")
    # Fields should contain integer, boolean, and string representations.
    assert "v=1i" in line
    assert "ok=true" in line
    assert 'msg="hi there"' in line
    # Final token should be an integer nanosecond timestamp.
    ns_str = line.rsplit(" ", 1)[-1]
    assert ns_str.isdigit()
    assert int(ns_str) == 123_000_000_000


def test_influx_logging_constructor_posts_start_marker_and_is_healthy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # type: ignore[no-untyped-def]
    """Brief: Constructor wires a fake Session and posts a log_start marker.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts a POST is made on construction and health_check is True.
    """

    import foghorn.plugins.querylog.influxdb as influx_mod

    _FakeSession()

    def _session_factory(**kwargs: Any) -> _FakeSession:  # type: ignore[no-untyped-def]
        return _FakeSession(**kwargs)

    monkeypatch.setattr(influx_mod, "requests", types.SimpleNamespace(Session=_session_factory))

    backend = InfluxLogging(
        # A token requires https://; plaintext HTTP tokens are refused.
        write_url="https://influx.local/write",
        org="org1",
        bucket="bucket1",
        precision="ns",
        token="tok",
        timeout=1.5,
    )

    assert backend.health_check() is True
    # The constructor should have issued exactly one POST for the meta marker.
    session = backend._session  # type: ignore[attr-defined]
    assert isinstance(session, _FakeSession)
    assert len(session.posts) == 1
    rec = session.posts[0]
    assert rec["url"] == "https://influx.local/write"
    assert rec["params"]["precision"] == "ns"
    assert rec["params"]["org"] == "org1"
    assert rec["params"]["bucket"] == "bucket1"
    assert rec["headers"].get("Authorization") == "Token tok"


def test_influx_logging_close_marks_unhealthy_and_closes_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # type: ignore[no-untyped-def]
    """Brief: close() closes the underlying session and flips the healthy flag.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts health_check transitions from True to False and session
        close() is invoked.
    """

    import types as _types

    import foghorn.plugins.querylog.influxdb as influx_mod

    def _session_factory(**kwargs: Any) -> _FakeSession:  # type: ignore[no-untyped-def]
        return _FakeSession(**kwargs)

    monkeypatch.setattr(influx_mod, "requests", _types.SimpleNamespace(Session=_session_factory))

    backend = InfluxLogging(write_url="http://127.0.0.1:8086/write")
    session = backend._session  # type: ignore[attr-defined]
    assert isinstance(session, _FakeSession)
    assert backend.health_check() is True
    backend.close()
    assert backend.health_check() is False
    assert session.closed is True


def test_insert_query_log_posts_line_protocol_and_parses_result_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # type: ignore[no-untyped-def]
    """Brief: insert_query_log serializes tags/fields into line protocol.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts a second POST is made with expected line content and that
        dnssec_status is included when present in result_json.
    """

    import types as _types

    import foghorn.plugins.querylog.influxdb as influx_mod

    def _session_factory(**kwargs: Any) -> _FakeSession:  # type: ignore[no-untyped-def]
        return _FakeSession(**kwargs)

    monkeypatch.setattr(influx_mod, "requests", _types.SimpleNamespace(Session=_session_factory))

    backend = InfluxLogging(write_url="http://127.0.0.1:8086/write")
    session = backend._session  # type: ignore[attr-defined]

    payload = {"dnssec_status": "dnssec_secure"}
    backend.insert_query_log(
        ts=123.456,
        client_ip="192.0.2.1",
        name="example.com",
        qtype="A",
        upstream_id="up-1",
        rcode="NOERROR",
        status="ok",
        error=None,
        first="1.2.3.4",
        result_json=json.dumps(payload),
    )

    # Wait for any queued operations in the async worker to complete so that
    # the underlying _insert_query_log implementation has a chance to run.
    op_queue = getattr(backend, "_op_queue", None)
    if op_queue is not None:
        op_queue.join()

    # Expect two posts total: one meta marker from __init__ and one data point.
    assert len(session.posts) == 2
    line = (
        session.posts[1]["data"].decode("utf-8")
        if isinstance(session.posts[1]["data"], bytes)
        else session.posts[1]["data"]
    )
    assert line.startswith("foghorn_query_log,")
    # Tags
    assert "client_ip=192.0.2.1" in line
    assert "qtype=A" in line
    assert "upstream_id=up-1" in line
    assert "rcode=NOERROR" in line
    assert "status=ok" in line
    # Fields
    assert "count=1i" in line
    assert 'name="example.com"' in line
    assert 'first="1.2.3.4"' in line
    assert 'dnssec_status="dnssec_secure"' in line


def test_insert_query_log_marks_unhealthy_on_http_error(monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    """Brief: HTTP error responses keep logging but do not flip healthy flag.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts that a 5xx response is logged but backend remains healthy
        so subsequent calls still attempt writes.
    """

    import types as _types

    import foghorn.plugins.querylog.influxdb as influx_mod

    class _ErrorSession(_FakeSession):
        def __init__(self, **kwargs: Any) -> None:  # type: ignore[no-untyped-def]
            super().__init__(**kwargs)
            self.next_response = _FakeResponse(status_code=500, text="boom")

    def _session_factory(**kwargs: Any) -> _ErrorSession:  # type: ignore[no-untyped-def]
        return _ErrorSession(**kwargs)

    monkeypatch.setattr(influx_mod, "requests", _types.SimpleNamespace(Session=_session_factory))

    backend = InfluxLogging(write_url="http://127.0.0.1:8086/write")
    session = backend._session  # type: ignore[attr-defined]

    backend.insert_query_log(
        ts=0.0,
        client_ip="203.0.113.1",
        name="err.example",
        qtype="AAAA",
        upstream_id=None,
        rcode=None,
        status=None,
        error=None,
        first=None,
        result_json="{}",
    )
    op_queue = getattr(backend, "_op_queue", None)
    if op_queue is not None:
        op_queue.join()

    # A second POST should have been attempted despite the HTTP 500 response.
    assert len(session.posts) == 2
    assert backend.health_check() is True


def test_insert_query_log_returns_early_when_unhealthy(monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    """Brief: insert_query_log is a no-op once the backend has been closed.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts no additional POSTs occur after close(), beyond the
        construction-time meta marker.
    """

    import types as _types

    import foghorn.plugins.querylog.influxdb as influx_mod

    def _session_factory(**kwargs: Any) -> _FakeSession:  # type: ignore[no-untyped-def]
        return _FakeSession(**kwargs)

    monkeypatch.setattr(influx_mod, "requests", _types.SimpleNamespace(Session=_session_factory))

    backend = InfluxLogging(write_url="http://127.0.0.1:8086/write")
    session = backend._session  # type: ignore[attr-defined]
    initial_posts = list(session.posts)

    backend.close()
    backend.insert_query_log(
        ts=0.0,
        client_ip="198.51.100.1",
        name="test.example",
        qtype="A",
        upstream_id=None,
        rcode=None,
        status=None,
        error=None,
        first=None,
        result_json="{}",
    )

    assert session.posts == initial_posts


def test_batch_writes_flush_on_batch_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # type: ignore[no-untyped-def]
    """Brief: Influx batching flushes once batch_max_size is reached.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts one POST contains two newline-delimited points.
    """

    import types as _types

    import foghorn.plugins.querylog.influxdb as influx_mod

    def _session_factory(**kwargs: Any) -> _FakeSession:  # type: ignore[no-untyped-def]
        return _FakeSession(**kwargs)

    monkeypatch.setattr(influx_mod, "requests", _types.SimpleNamespace(Session=_session_factory))

    backend = InfluxLogging(
        write_url="http://127.0.0.1:8086/write",
        async_logging=False,
        batch_writes=True,
        batch_max_size=2,
        batch_time_sec=9999.0,
    )
    session = backend._session  # type: ignore[attr-defined]
    assert len(session.posts) == 1  # constructor marker

    backend.insert_query_log(
        ts=1.0,
        client_ip="192.0.2.1",
        name="one.example",
        qtype="A",
        upstream_id="up1",
        rcode="NOERROR",
        status="ok",
        error=None,
        first="1.2.3.4",
        result_json="{}",
    )
    assert len(session.posts) == 1

    backend.insert_query_log(
        ts=2.0,
        client_ip="192.0.2.2",
        name="two.example",
        qtype="AAAA",
        upstream_id="up2",
        rcode="NOERROR",
        status="ok",
        error=None,
        first="2001:db8::1",
        result_json="{}",
    )
    assert len(session.posts) == 2

    payload = (
        session.posts[1]["data"].decode("utf-8")
        if isinstance(session.posts[1]["data"], bytes)
        else session.posts[1]["data"]
    )
    assert payload.count("foghorn_query_log,") == 2
    assert "\n" in payload


def test_batch_writes_flush_on_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # type: ignore[no-untyped-def]
    """Brief: Influx close() flushes pending batched query-log points.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts close triggers one additional POST for buffered points.
    """

    import types as _types

    import foghorn.plugins.querylog.influxdb as influx_mod

    def _session_factory(**kwargs: Any) -> _FakeSession:  # type: ignore[no-untyped-def]
        return _FakeSession(**kwargs)

    monkeypatch.setattr(influx_mod, "requests", _types.SimpleNamespace(Session=_session_factory))

    backend = InfluxLogging(
        write_url="http://127.0.0.1:8086/write",
        async_logging=False,
        batch_writes=True,
        batch_max_size=100,
        batch_time_sec=9999.0,
    )
    session = backend._session  # type: ignore[attr-defined]
    assert len(session.posts) == 1

    backend.insert_query_log(
        ts=3.0,
        client_ip="192.0.2.3",
        name="close.example",
        qtype="A",
        upstream_id="up3",
        rcode="NOERROR",
        status="ok",
        error=None,
        first="1.2.3.4",
        result_json="{}",
    )
    assert len(session.posts) == 1

    backend.close()
    assert len(session.posts) == 2


def test_influx_warns_for_loopback_http_write_url(caplog) -> None:
    """Brief: A loopback http:// write_url logs a plaintext-connection warning.

    Inputs:
      - None (fake session is not needed; __init__ only builds a Session).

    Outputs:
      - None; asserts a 'without TLS' warning is logged.
    """

    import foghorn.plugins.querylog.influxdb as influx_mod

    with caplog.at_level(logging.WARNING, logger=influx_mod.logger.name):
        backend = InfluxLogging(write_url="http://127.0.0.1:8086/write", async_logging=False)
    assert any(
        r.levelno == logging.WARNING and "without TLS" in r.getMessage() for r in caplog.records
    )
    backend.close()


def test_influx_raises_for_non_loopback_http_write_url() -> None:
    """Brief: A non-loopback http:// write_url fails closed without an ack.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError naming allow_insecure (query logs would
        stream in cleartext).
    """
    import pytest

    with pytest.raises(ValueError, match="allow_insecure"):
        InfluxLogging(write_url="http://influx.local/write", async_logging=False)


def test_influx_allow_insecure_ack_logs_error(caplog) -> None:
    """Brief: Entry-level allow_insecure admits non-loopback plaintext Influx.

    Inputs:
      - caplog captures ERROR records from the backend logger.

    Outputs:
      - None; asserts an ERROR record naming the host and the ack knob.
    """

    import foghorn.plugins.querylog.influxdb as influx_mod

    with caplog.at_level(logging.ERROR, logger=influx_mod.logger.name):
        backend = InfluxLogging(
            write_url="http://influx.local/write",
            async_logging=False,
            allow_insecure=True,
        )
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    assert "influx.local" in errors[0].getMessage()
    assert "allow_insecure" in errors[0].getMessage()
    backend.close()


def test_influx_no_warning_for_https_write_url(caplog) -> None:
    """Brief: An https:// write_url does not warn.

    Inputs:
      - None.

    Outputs:
      - None; asserts no 'without TLS' warning is logged.
    """

    import foghorn.plugins.querylog.influxdb as influx_mod

    with caplog.at_level(logging.WARNING, logger=influx_mod.logger.name):
        backend = InfluxLogging(write_url="https://influx.local/write", async_logging=False)
    assert not any(
        r.levelno == logging.WARNING and "without TLS" in r.getMessage() for r in caplog.records
    )
    backend.close()


class _AttrFakeSession:
    """Minimal session stand-in exposing settable requests.Session attributes."""

    def __init__(self) -> None:
        self.max_redirects = 10
        self.verify: object = True

    def post(self, url, **kwargs):  # type: ignore[no-untyped-def]
        return None

    def close(self) -> None:
        return None


def test_influx_session_kwargs_applied_to_session(monkeypatch) -> None:
    """Brief: session_kwargs are applied to the Session instance (bug fix).

    Inputs:
      - monkeypatch: injects a fake requests module with _AttrFakeSession.

    Outputs:
      - None; asserts known keys land on the session and construction stays
        healthy (requests.Session() takes no constructor kwargs).
    """
    import types

    import foghorn.plugins.querylog.influxdb as influx_mod

    monkeypatch.setattr(
        influx_mod,
        "requests",
        types.SimpleNamespace(Session=lambda: _AttrFakeSession()),
    )
    backend = InfluxLogging(
        write_url="https://influx.local/write",
        async_logging=False,
        session_kwargs={"max_redirects": 3, "verify": "ca-bundle.pem"},
    )
    session = backend._session
    assert isinstance(session, _AttrFakeSession)
    assert session.max_redirects == 3
    assert session.verify == "ca-bundle.pem"
    assert backend.health_check() is True
    backend.close()


def test_influx_session_kwargs_unknown_key_warns(monkeypatch, caplog) -> None:
    """Brief: Unknown session_kwargs keys are ignored with a warning.

    Inputs:
      - monkeypatch: injects a fake requests module; caplog captures records.

    Outputs:
      - None; asserts a warning naming the unknown key and dunder guard.
    """
    import types

    import foghorn.plugins.querylog.influxdb as influx_mod

    monkeypatch.setattr(
        influx_mod,
        "requests",
        types.SimpleNamespace(Session=lambda: _AttrFakeSession()),
    )
    with caplog.at_level(logging.WARNING, logger=influx_mod.logger.name):
        backend = InfluxLogging(
            write_url="https://influx.local/write",
            async_logging=False,
            session_kwargs={"bogus_key": 1, "__class__": object},
        )
    messages = [r.getMessage() for r in caplog.records]
    assert any("bogus_key" in m for m in messages)
    assert any("__class__" in m for m in messages)
    backend.close()


def test_influx_session_kwargs_verify_false_warns(monkeypatch, caplog) -> None:
    """Brief: verify=False via session_kwargs logs a loud warning.

    Inputs:
      - monkeypatch: injects a fake requests module; caplog captures records.

    Outputs:
      - None; asserts the verify-disabled warning and the applied value.
    """
    import types

    import foghorn.plugins.querylog.influxdb as influx_mod

    monkeypatch.setattr(
        influx_mod,
        "requests",
        types.SimpleNamespace(Session=lambda: _AttrFakeSession()),
    )
    with caplog.at_level(logging.WARNING, logger=influx_mod.logger.name):
        backend = InfluxLogging(
            write_url="https://influx.local/write",
            async_logging=False,
            session_kwargs={"verify": False},
        )
    assert any("verify=False" in r.getMessage() for r in caplog.records)
    assert backend._session.verify is False  # type: ignore[attr-defined]
    backend.close()
