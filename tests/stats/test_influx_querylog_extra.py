"""Brief: Additional coverage tests for the InfluxDB query-log backend.

Inputs:
  - None; a fake requests.Session is injected via monkeypatch.

Outputs:
  - None; assertions on config fallbacks, health, flush and insert paths.
"""

from __future__ import annotations

import types
from typing import Any

from foghorn.plugins.querylog import influxdb as influx_mod


class _FakeResponse:
    """Brief: Minimal fake HTTP response for the fake Session.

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
    """Brief: Fake requests.Session capturing post() calls.

    Inputs:
      - **kwargs: Arbitrary keyword arguments from Session construction.

    Outputs:
      - Session-like object with post() and close() methods.
    """

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = dict(kwargs)
        self.posts: list[dict[str, Any]] = []
        self.closed = False

    def post(
        self,
        url: str,
        params: dict[str, Any] | None = None,
        data: bytes | str | None = None,
        headers: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> _FakeResponse:
        """Brief: Record a POST and return a successful response.

        Inputs:
          - url: Request URL.
          - params: Query parameters mapping.
          - data: Request body.
          - headers: Request headers mapping.
          - timeout: Timeout value.

        Outputs:
          - _FakeResponse instance.
        """

        self.posts.append({"url": url, "data": data})
        return _FakeResponse()

    def close(self) -> None:
        """Brief: Mark the session as closed.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        self.closed = True


def _make_store(monkeypatch, **kwargs: Any) -> influx_mod.InfluxLogging:
    """Brief: Build an InfluxLogging instance backed by a fake Session.

    Inputs:
      - monkeypatch: fixture used to inject the fake requests module.
      - **kwargs: Extra InfluxLogging constructor arguments.

    Outputs:
      - InfluxLogging: Healthy instance with a fake HTTP session.
    """

    session = _FakeSession()

    def _factory(**kw: Any) -> _FakeSession:
        return session

    monkeypatch.setattr(influx_mod, "requests", types.SimpleNamespace(Session=_factory))
    return influx_mod.InfluxLogging("http://example.invalid/write", **kwargs)


def test_format_line_protocol_without_fields_defaults_count() -> None:
    """Brief: An empty field map falls back to count=1i.

    Inputs:
      - None; direct call with empty tags and fields.

    Outputs:
      - None; assertion that the line carries the default count field.
    """

    line = influx_mod._format_line_protocol(measurement="m", tags={}, fields={}, ts=1.0)
    assert "count=1i" in line
    assert line.endswith(" 1000000000")


def test_non_positive_timeout_falls_back(monkeypatch) -> None:
    """Brief: A zero timeout is rejected and replaced by the 2.0 default.

    Inputs:
      - timeout=0 constructor argument.

    Outputs:
      - None; assertion that _timeout falls back to 2.0.
    """

    store = _make_store(monkeypatch, timeout=0)
    assert store._timeout == 2.0


def test_unparseable_timeout_falls_back(monkeypatch) -> None:
    """Brief: A non-numeric timeout is rejected and replaced by 2.0.

    Inputs:
      - timeout="abc" constructor argument.

    Outputs:
      - None; assertion that _timeout falls back to 2.0.
    """

    store = _make_store(monkeypatch, timeout="abc")
    assert store._timeout == 2.0


def test_bad_max_logging_queue_falls_back(monkeypatch) -> None:
    """Brief: An unparseable queue size falls back to 16384.

    Inputs:
      - max_logging_queue="abc" constructor argument.

    Outputs:
      - None; assertion that the fallback capacity is used.
    """

    store = _make_store(monkeypatch, max_logging_queue="abc")
    assert store._max_logging_queue == 16384


def test_retention_params_are_logged_and_ignored(monkeypatch) -> None:
    """Brief: Retention options are accepted but ignored by this backend.

    Inputs:
      - retention_max_records and retention_days constructor arguments.

    Outputs:
      - None; assertion that the store stays healthy.
    """

    store = _make_store(monkeypatch, retention_max_records=10, retention_days=1.0)
    assert store.health_check() is True


def test_session_init_failure_marks_unhealthy(monkeypatch) -> None:
    """Brief: A raising Session factory leaves the backend unhealthy.

    Inputs:
      - Monkeypatched requests module whose Session raises.

    Outputs:
      - None; assertions that no session exists and health is False.
    """

    def _boom(**kwargs: Any) -> _FakeSession:
        raise RuntimeError("boom")

    monkeypatch.setattr(influx_mod, "requests", types.SimpleNamespace(Session=_boom))
    store = influx_mod.InfluxLogging("http://example.invalid/write")
    assert store._session is None
    assert store.health_check() is False


def test_post_lines_empty_list_is_true(monkeypatch) -> None:
    """Brief: Posting no lines is a no-op success.

    Inputs:
      - Empty list passed to _post_lines.

    Outputs:
      - None; assertion that True is returned.
    """

    store = _make_store(monkeypatch)
    assert store._post_lines([]) is True


def test_post_lines_unhealthy_is_false(monkeypatch) -> None:
    """Brief: Unhealthy backends refuse to post lines.

    Inputs:
      - _healthy forced False; one line passed to _post_lines.

    Outputs:
      - None; assertion that False is returned.
    """

    store = _make_store(monkeypatch)
    store._healthy = False
    assert store._post_lines(["m count=1i"]) is False


def test_post_lines_missing_session_drops(monkeypatch) -> None:
    """Brief: A missing session drops buffered lines and marks unhealthy.

    Inputs:
      - _session forced None; one line passed to _post_lines.

    Outputs:
      - None; assertions that False is returned and health flips.
    """

    store = _make_store(monkeypatch)
    store._session = None
    assert store._post_lines(["m count=1i"]) is False
    assert store._healthy is False


def test_maybe_flush_locked_noop_paths(monkeypatch) -> None:
    """Brief: Flush checks no-op when disabled or nothing is pending.

    Inputs:
      - Batch writes disabled, then enabled with an empty buffer.

    Outputs:
      - None; assertion that the pending buffer stays empty.
    """

    store = _make_store(monkeypatch)
    store._maybe_flush_locked()
    store._batch_writes = True
    store._maybe_flush_locked()
    assert store._pending_lines == []


def test_flush_locked_noop_and_keeps_lines_on_failure(monkeypatch) -> None:
    """Brief: Flushing an empty buffer is a no-op; failed posts keep lines.

    Inputs:
      - Empty buffer, then a pending line with the backend unhealthy.

    Outputs:
      - None; assertion that the pending line survives the failed flush.
    """

    store = _make_store(monkeypatch)
    store._flush_locked()
    store._pending_lines = ["m count=1i"]
    store._healthy = False
    store._flush_locked()
    assert store._pending_lines == ["m count=1i"]


def test_validate_connection_delegates_to_health(monkeypatch) -> None:
    """Brief: validate_connection mirrors the current health flag.

    Inputs:
      - Healthy store, then _healthy forced False.

    Outputs:
      - None; assertions on both probe results.
    """

    store = _make_store(monkeypatch)
    assert store.validate_connection() is True
    store._healthy = False
    assert store.validate_connection() is False


def test_insert_query_log_drops_when_session_missing(monkeypatch) -> None:
    """Brief: Query-log inserts are dropped when the session is gone.

    Inputs:
      - _session forced None; one insert_query_log call.

    Outputs:
      - None; assertion that health flips to False.
    """

    store = _make_store(monkeypatch)
    store._session = None
    store._insert_query_log(
        1.0, "1.2.3.4", "example.com", "A", None, "NOERROR", "ok", None, None, "{}"
    )
    assert store._healthy is False


def test_insert_query_log_rejects_non_finite_timestamp(monkeypatch) -> None:
    """Brief: A non-finite timestamp drops the entry without posting.

    Inputs:
      - NaN timestamp passed to _insert_query_log.

    Outputs:
      - None; assertion that only the startup marker was posted.
    """

    store = _make_store(monkeypatch)
    store._insert_query_log(
        float("nan"),
        "1.2.3.4",
        "example.com",
        "A",
        None,
        None,
        None,
        None,
        None,
        "{}",
    )
    assert len(store._session.posts) == 1
    assert store.health_check() is True


def test_insert_query_log_bad_result_json_falls_back(monkeypatch) -> None:
    """Brief: Unparseable result JSON is treated as no derived fields.

    Inputs:
      - result_json="{not json" passed to _insert_query_log.

    Outputs:
      - None; assertion that the entry line was still posted.
    """

    store = _make_store(monkeypatch)
    store._insert_query_log(
        1.0,
        "1.2.3.4",
        "example.com",
        "A",
        None,
        "NOERROR",
        "ok",
        None,
        None,
        "{not json",
    )
    posts = store._session.posts
    assert len(posts) == 2
    assert b"count=1" in posts[1]["data"]


def test_insert_query_log_format_failure_returns(monkeypatch) -> None:
    """Brief: A line-protocol encoding failure drops the entry.

    Inputs:
      - Monkeypatched _format_line_protocol that raises.

    Outputs:
      - None; assertion that only the startup marker was posted.
    """

    store = _make_store(monkeypatch)

    def _boom(*args: Any, **kwargs: Any) -> str:
        raise RuntimeError("boom")

    monkeypatch.setattr(influx_mod, "_format_line_protocol", _boom)
    store._insert_query_log(
        1.0,
        "1.2.3.4",
        "example.com",
        "A",
        None,
        None,
        None,
        None,
        None,
        "{}",
    )
    assert len(store._session.posts) == 1
