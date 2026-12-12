"""Brief: Gap-coverage tests for foghorn.security_limits error and edge branches.

Inputs:
  - None

Outputs:
  - None; covers RequestBodyTooLargeError, async body limit, and aggregate
    bucket/grouped-result enforcement branches.
"""

from __future__ import annotations

import asyncio
import math

import pytest

from foghorn.security_limits import (
    RequestBodyTooLargeError,
    compute_query_log_aggregate_bucket_count,
    enforce_query_log_aggregate_bucket_limit,
    enforce_query_log_aggregate_grouped_result_limit,
    read_async_body_with_limit,
)


class _NanFloat:
    """Brief: Object whose float() conversion yields NaN.

    Inputs:
      - None.

    Outputs:
      - _NanFloat instance; float() returns NaN for aggregate-count tests.
    """

    def __float__(self) -> float:
        return float("nan")


def test_request_body_too_large_error_attributes_and_message() -> None:
    """Brief: RequestBodyTooLargeError stores byte counts and formats its message.

    Inputs:
      - None.

    Outputs:
      - None; asserts attribute capture and thousands-separated message text.
    """

    err = RequestBodyTooLargeError(max_bytes=1000, actual_bytes=2500)

    assert err.max_bytes == 1000
    assert err.actual_bytes == 2500
    assert "max 1,000 bytes" in str(err)
    assert "saw 2,500" in str(err)
    assert isinstance(err, ValueError)


def test_read_async_body_with_limit_under_limit() -> None:
    """Brief: read_async_body_with_limit joins chunks when total stays within limit.

    Inputs:
      - None.

    Outputs:
      - None; asserts concatenated body bytes under the ceiling.
    """

    async def _run() -> bytes:
        async def _chunks():
            yield b"abc"
            yield b""  # empty chunk must be skipped
            yield b"de"

        return await read_async_body_with_limit(_chunks(), max_bytes=10)

    assert asyncio.run(_run()) == b"abcde"


def test_read_async_body_with_limit_raises_when_exceeded() -> None:
    """Brief: read_async_body_with_limit raises RequestBodyTooLargeError past the ceiling.

    Inputs:
      - None.

    Outputs:
      - None; asserts the oversize branch raises with observed byte count.
    """

    async def _run() -> None:
        async def _chunks():
            yield b"x" * 6
            yield b"y" * 6

        await read_async_body_with_limit(_chunks(), max_bytes=8)

    with pytest.raises(RequestBodyTooLargeError) as excinfo:
        asyncio.run(_run())

    assert excinfo.value.max_bytes == 8
    assert excinfo.value.actual_bytes == 12


def test_read_async_body_with_limit_zero_max_rejects_any_data() -> None:
    """Brief: read_async_body_with_limit treats negative max as zero and rejects data.

    Inputs:
      - None.

    Outputs:
      - None; asserts clamping to 0 and rejection of a non-empty chunk.
    """

    async def _run() -> None:
        async def _chunks():
            yield b"a"

        await read_async_body_with_limit(_chunks(), max_bytes=-5)

    with pytest.raises(RequestBodyTooLargeError):
        asyncio.run(_run())


def test_read_async_body_with_limit_only_empty_chunks_returns_empty() -> None:
    """Brief: read_async_body_with_limit skips empty chunks and returns b"" when all are empty.

    Inputs:
      - None.

    Outputs:
      - None; asserts empty-chunk skipping and the empty-body result.
    """

    async def _run() -> bytes:
        async def _chunks():
            yield b""
            yield b""

        return await read_async_body_with_limit(_chunks(), max_bytes=4)

    assert asyncio.run(_run()) == b""


def test_compute_bucket_count_valid_window() -> None:
    """Brief: compute_query_log_aggregate_bucket_count counts whole and partial buckets.

    Inputs:
      - None.

    Outputs:
      - None; asserts ceil-based bucket count for a valid window.
    """

    assert compute_query_log_aggregate_bucket_count(0, 100, 10) == 10
    # Partial trailing bucket rounds up.
    assert compute_query_log_aggregate_bucket_count(0, 95, 10) == 10


@pytest.mark.parametrize(
    ("start", "end", "interval"),
    [
        ("bad", 100, 10),  # float(start) fails
        (0, "bad", 10),  # float(end) fails
    ],
)
def test_compute_bucket_count_invalid_timestamps_return_zero(
    start, end, interval
) -> None:
    """Brief: compute_query_log_aggregate_bucket_count returns 0 for unparsable timestamps.

    Inputs:
      - start: Window start candidate (one invalid).
      - end: Window end candidate (one invalid).
      - interval: Bucket interval in seconds.

    Outputs:
      - None; asserts the float-conversion failure branch yields 0.
    """

    assert compute_query_log_aggregate_bucket_count(start, end, interval) == 0


def test_compute_bucket_count_invalid_interval_returns_zero() -> None:
    """Brief: compute_query_log_aggregate_bucket_count returns 0 for unparsable interval.

    Inputs:
      - None.

    Outputs:
      - None; asserts the int(interval) failure branch yields 0.
    """

    assert compute_query_log_aggregate_bucket_count(0, 100, "bad") == 0


@pytest.mark.parametrize(
    ("start", "end", "interval"),
    [
        (0, 100, 0),  # interval <= 0
        (0, 100, -5),  # negative interval
        (100, 100, 10),  # empty window
        (200, 100, 10),  # inverted window
    ],
)
def test_compute_bucket_count_non_positive_window_returns_zero(
    start, end, interval
) -> None:
    """Brief: compute_query_log_aggregate_bucket_count returns 0 for empty or invalid windows.

    Inputs:
      - start: Window start.
      - end: Window end.
      - interval: Bucket interval.

    Outputs:
      - None; asserts non-positive window branch yields 0.
    """

    assert compute_query_log_aggregate_bucket_count(start, end, interval) == 0


def test_compute_bucket_count_nan_window_returns_zero() -> None:
    """Brief: compute_query_log_aggregate_bucket_count returns 0 when ceil receives NaN.

    Inputs:
      - None.

    Outputs:
      - None; asserts the math.ceil failure branch yields 0.
    """

    # float(start) succeeds (NaN), comparison passes, math.ceil(NaN) raises.
    assert compute_query_log_aggregate_bucket_count(_NanFloat(), 100, 10) == 0


def test_enforce_bucket_limit_valid_returns_count() -> None:
    """Brief: enforce_query_log_aggregate_bucket_limit returns count within the cap.

    Inputs:
      - None.

    Outputs:
      - None; asserts pass-through for a valid window under the cap.
    """

    assert enforce_query_log_aggregate_bucket_limit(0, 100, 10, max_buckets=50) == 10


def test_enforce_bucket_limit_invalid_max_falls_back_to_default() -> None:
    """Brief: enforce_query_log_aggregate_bucket_limit replaces unparsable max with default.

    Inputs:
      - None.

    Outputs:
      - None; asserts the int(max_buckets) failure branch uses the module default.
    """

    result = enforce_query_log_aggregate_bucket_limit(
        0, 100, 10, max_buckets="bad"  # type: ignore[arg-type]
    )
    assert result == 10


def test_enforce_bucket_limit_max_below_one_uses_default() -> None:
    """Brief: enforce_query_log_aggregate_bucket_limit resets max < 1 to the default.

    Inputs:
      - None.

    Outputs:
      - None; asserts a small window still passes when max is reset upward.
    """

    result = enforce_query_log_aggregate_bucket_limit(0, 100, 10, max_buckets=0)
    assert result == 10


def test_enforce_bucket_limit_raises_when_exceeding_cap() -> None:
    """Brief: enforce_query_log_aggregate_bucket_limit raises when count exceeds max.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError for an over-cap request.
    """

    with pytest.raises(ValueError, match="exceeds maximum allowed"):
        enforce_query_log_aggregate_bucket_limit(0, 1000, 1, max_buckets=10)


def test_enforce_grouped_limit_valid_returns_count() -> None:
    """Brief: enforce_query_log_aggregate_grouped_result_limit passes counts under the cap.

    Inputs:
      - None.

    Outputs:
      - None; asserts valid grouped count is returned unchanged.
    """

    assert (
        enforce_query_log_aggregate_grouped_result_limit(42, max_grouped_results=50)
        == 42
    )


def test_enforce_grouped_limit_invalid_count_becomes_zero() -> None:
    """Brief: enforce_query_log_aggregate_grouped_result_limit maps unparsable counts to 0.

    Inputs:
      - None.

    Outputs:
      - None; asserts the int(count) failure branch yields 0.
    """

    assert enforce_query_log_aggregate_grouped_result_limit("bad") == 0


def test_enforce_grouped_limit_negative_count_clamped_to_zero() -> None:
    """Brief: enforce_query_log_aggregate_grouped_result_limit clamps negative counts to 0.

    Inputs:
      - None.

    Outputs:
      - None; asserts max(count, 0) clamping.
    """

    assert enforce_query_log_aggregate_grouped_result_limit(-7) == 0


def test_enforce_grouped_limit_invalid_max_falls_back_to_default() -> None:
    """Brief: enforce_query_log_aggregate_grouped_result_limit replaces unparsable max.

    Inputs:
      - None.

    Outputs:
      - None; asserts the int(max_grouped_results) failure branch uses the default.
    """

    result = enforce_query_log_aggregate_grouped_result_limit(
        5, max_grouped_results="bad"  # type: ignore[arg-type]
    )
    assert result == 5


def test_enforce_grouped_limit_max_below_one_uses_default() -> None:
    """Brief: enforce_query_log_aggregate_grouped_result_limit resets max < 1 to default.

    Inputs:
      - None.

    Outputs:
      - None; asserts small counts pass when max is reset upward.
    """

    assert (
        enforce_query_log_aggregate_grouped_result_limit(5, max_grouped_results=0) == 5
    )


def test_enforce_grouped_limit_raises_when_exceeding_cap() -> None:
    """Brief: enforce_query_log_aggregate_grouped_result_limit raises over the cap.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError for excessive grouped rows.
    """

    with pytest.raises(ValueError, match="exceeds maximum allowed"):
        enforce_query_log_aggregate_grouped_result_limit(100, max_grouped_results=10)


def test_math_import_used_for_ceil_sanity() -> None:
    """Brief: Sanity check that math.ceil is the rounding function in play.

    Inputs:
      - None.

    Outputs:
      - None; guards the NaN-ceil branch assumption used above.
    """

    with pytest.raises(ValueError):
        math.ceil(float("nan"))
