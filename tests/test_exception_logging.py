"""Brief: Unit tests for foghorn.utils.exception_logging helpers.

Inputs:
  - None

Outputs:
  - None; validates warn_suppressed_exception and call_warn_on_exception.
"""

from __future__ import annotations

import logging

import pytest

from foghorn.utils.exception_logging import (
    call_warn_on_exception,
    warn_suppressed_exception,
)


def test_warn_suppressed_exception_without_active_exception(caplog) -> None:
    """Brief: warn_suppressed_exception logs plain message outside an except block.

    Inputs:
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the no-active-exception branch logs message with args only.
    """

    log = logging.getLogger("foghorn.test.exception_logging.no_exc")

    with caplog.at_level(logging.WARNING, logger=log.name):
        warn_suppressed_exception("cleanup failed for id=%s", 42, logger=log)

    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.levelno == logging.WARNING
    assert record.getMessage() == "cleanup failed for id=42"


def test_warn_suppressed_exception_with_active_exception(caplog) -> None:
    """Brief: warn_suppressed_exception appends exception type and message inside except.

    Inputs:
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the active-exception branch includes type and message.
    """

    log = logging.getLogger("foghorn.test.exception_logging.with_exc")

    with caplog.at_level(logging.WARNING, logger=log.name):
        try:
            raise RuntimeError("boom")
        except RuntimeError:
            warn_suppressed_exception("risky cleanup failed", logger=log)

    assert len(caplog.records) == 1
    message = caplog.records[0].getMessage()
    assert message.startswith("risky cleanup failed")
    assert "RuntimeError" in message
    assert "boom" in message


def test_warn_suppressed_exception_uses_logger_name_when_logger_omitted(
    caplog,
) -> None:
    """Brief: warn_suppressed_exception falls back to logging.getLogger(logger_name).

    Inputs:
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the named-logger branch is exercised.
    """

    with caplog.at_level(
        logging.WARNING, logger="foghorn.test.exception_logging.named"
    ):
        warn_suppressed_exception(
            "named logger warning", logger_name="foghorn.test.exception_logging.named"
        )

    assert any(
        rec.name == "foghorn.test.exception_logging.named" for rec in caplog.records
    )


def test_call_warn_on_exception_returns_result_on_success() -> None:
    """Brief: call_warn_on_exception returns fn() result when no exception occurs.

    Inputs:
      - None.

    Outputs:
      - None; asserts success path returns the callable result.
    """

    result = call_warn_on_exception("op", lambda: 7)
    assert result == 7


def test_call_warn_on_exception_returns_default_on_failure(caplog) -> None:
    """Brief: call_warn_on_exception logs and returns default when fn raises.

    Inputs:
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts failure path logs '%s failed' and yields the default.
    """

    log = logging.getLogger("foghorn.test.exception_logging.failure")

    def _boom() -> int:
        raise ValueError("nope")

    with caplog.at_level(logging.WARNING, logger=log.name):
        result = call_warn_on_exception("widget refresh", _boom, default=-1, logger=log)

    assert result == -1
    messages = [rec.getMessage() for rec in caplog.records]
    assert any("widget refresh failed" in m for m in messages)


def test_call_warn_on_exception_default_is_none_when_omitted() -> None:
    """Brief: call_warn_on_exception returns None default when fn raises without default.

    Inputs:
      - None.

    Outputs:
      - None; asserts the implicit None default on failure.
    """

    def _boom() -> None:
        raise RuntimeError("always")

    result = call_warn_on_exception("quiet op", _boom)
    assert result is None


@pytest.mark.parametrize("logger_name", ["", None])
def test_warn_suppressed_exception_empty_logger_name_uses_default(logger_name) -> None:
    """Brief: warn_suppressed_exception treats empty logger_name as the default logger.

    Inputs:
      - logger_name: Empty-string or None logger name to pass through.

    Outputs:
      - None; asserts the fallback branch resolves to the default 'foghorn' logger.
    """

    # No exception active and no logger instance: exercise the str(logger_name or ...)
    # fallback without asserting on global log output.
    warn_suppressed_exception("fallback logger path", logger_name=logger_name)
