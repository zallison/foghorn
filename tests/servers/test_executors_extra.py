"""Brief: Additional coverage tests for foghorn.servers.executors.

Inputs:
  - None (module-global state is saved/restored via monkeypatch; no real
    resolver work is submitted).

Outputs:
  - None (assertions on sizing defaults and fallback branches).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Self

import pytest

from foghorn.servers import executors


def test_default_max_workers_falls_back_when_cpu_count_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: cpu_count() failure degrades to a single-CPU default.

    Inputs:
      - os.cpu_count patched to raise RuntimeError.

    Outputs:
      - None (assertions on the conservative worker count).
    """

    def _boom() -> int:
        raise RuntimeError("cpu_count unavailable")

    monkeypatch.setattr(executors.os, "cpu_count", _boom)
    # cpu=1 -> max(4, min(32, 4)) == 4
    assert executors._default_max_workers() == 4


def test_default_max_workers_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Huge CPU counts are clamped to 32 workers.

    Inputs:
      - os.cpu_count patched to return 1024.

    Outputs:
      - None (assertions on the clamp).
    """

    monkeypatch.setattr(executors.os, "cpu_count", lambda: 1024)
    assert executors._default_max_workers() == 32


def test_configure_resolver_executor_rejects_uncoercible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A non-numeric max_workers falls back to None.

    Inputs:
      - max_workers: "abc"; executor global forced to None.

    Outputs:
      - None (assertions on the stored max workers).
    """

    monkeypatch.setattr(executors, "_RESOLVER_EXECUTOR", None)
    monkeypatch.setattr(executors, "_RESOLVER_EXECUTOR_MAX_WORKERS", 99)
    executors.configure_resolver_executor(max_workers="abc")
    assert executors._RESOLVER_EXECUTOR_MAX_WORKERS is None


def test_configure_resolver_executor_rejects_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: max_workers < 1 is rejected and recorded as None.

    Inputs:
      - max_workers: 0; executor global forced to None.

    Outputs:
      - None (assertions on the stored max workers).
    """

    monkeypatch.setattr(executors, "_RESOLVER_EXECUTOR", None)
    monkeypatch.setattr(executors, "_RESOLVER_EXECUTOR_MAX_WORKERS", 99)
    executors.configure_resolver_executor(max_workers=0)
    assert executors._RESOLVER_EXECUTOR_MAX_WORKERS is None


def test_configure_resolver_executor_records_valid_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A positive max_workers is stored while no executor exists.

    Inputs:
      - max_workers: 7; executor global forced to None.

    Outputs:
      - None (assertions on the stored max workers).
    """

    monkeypatch.setattr(executors, "_RESOLVER_EXECUTOR", None)
    monkeypatch.setattr(executors, "_RESOLVER_EXECUTOR_MAX_WORKERS", None)
    executors.configure_resolver_executor(max_workers=7)
    assert executors._RESOLVER_EXECUTOR_MAX_WORKERS == 7


def test_configure_resolver_executor_is_noop_once_created(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Configuration after executor creation leaves it untouched.

    Inputs:
      - Executor global replaced with a sentinel; max_workers: 8 requested.

    Outputs:
      - None (assertions that the sentinel survives and is returned).
    """

    sentinel = ThreadPoolExecutor(max_workers=1)
    monkeypatch.setattr(executors, "_RESOLVER_EXECUTOR", sentinel)
    monkeypatch.setattr(executors, "_RESOLVER_EXECUTOR_MAX_WORKERS", 3)
    executors.configure_resolver_executor(max_workers=8)
    assert executors._RESOLVER_EXECUTOR is sentinel
    assert executors._RESOLVER_EXECUTOR_MAX_WORKERS == 3
    assert executors.get_resolver_executor() is sentinel
    sentinel.shutdown(wait=False)


def test_get_resolver_executor_rechecks_under_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: The lock re-check finds an executor created by another caller.

    Inputs:
      - Executor global forced to None; lock replaced with one whose
        __enter__ installs an executor (simulating a racing caller).

    Outputs:
      - None (assertions that the racing executor is returned).
    """

    class _RacingLock:
        def __enter__(self) -> Self:
            executors._RESOLVER_EXECUTOR = ThreadPoolExecutor(max_workers=1)
            return self

        def __exit__(self, *exc: object) -> bool:
            return False

    monkeypatch.setattr(executors, "_RESOLVER_EXECUTOR", None)
    monkeypatch.setattr(executors, "_RESOLVER_EXECUTOR_LOCK", _RacingLock())
    executor = executors.get_resolver_executor()
    assert isinstance(executor, ThreadPoolExecutor)
    executor.shutdown(wait=False)
