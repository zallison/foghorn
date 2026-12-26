"""
Brief: Global pytest configuration enforcing per-test 10s timeout.

Inputs:
  - None

Outputs:
  - None
"""

import importlib
import os
import signal
import sys

import pytest

# Ensure 'src' is on sys.path so 'foghorn' package is importable in tests
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))
SRC_DIR = os.path.join(ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

# Compatibility shims for example plugins that were moved under
# src/foghorn/plugins/resolve/examples (legacy module paths and package exports).
try:
    # Alias old module paths to their new locations under the examples package.
    _examples_mod = importlib.import_module("foghorn.plugins.resolve.examples.examples")
    _dns_prefetch_mod = importlib.import_module("foghorn.plugins.resolve.examples.dns_prefetch")
    _greylist_mod = importlib.import_module("foghorn.plugins.resolve.examples.greylist")
    _ndf_mod = importlib.import_module("foghorn.plugins.resolve.examples.new_domain_filter")

    sys.modules.setdefault(
        "foghorn.plugins.resolve.examples",
        importlib.import_module("foghorn.plugins.resolve.examples"),
    )
    sys.modules.setdefault("foghorn.plugins.resolve.examples.examples", _examples_mod)
    sys.modules.setdefault("foghorn.plugins.resolve.dns_prefetch", _dns_prefetch_mod)
    sys.modules.setdefault("foghorn.plugins.resolve.greylist", _greylist_mod)
    sys.modules.setdefault("foghorn.plugins.resolve.new_domain_filter", _ndf_mod)

    # Expose Examples symbols on the examples package for legacy imports like
    # `from foghorn.plugins.resolve.examples import Examples`.
    _examples_pkg = sys.modules["foghorn.plugins.resolve.examples"]
    for _name in (
        "Examples",
        "ExamplesConfig",
        "_count_subdomains",
        "_length_without_dots",
    ):
        if hasattr(_examples_mod, _name):
            setattr(_examples_pkg, _name, getattr(_examples_mod, _name))
except Exception:  # pragma: no cover
    # Best-effort; if this fails, test failures will surface the issue.
    pass


def _alarm_handler(signum, frame):
    """
    Brief: Signal handler that raises TimeoutError when alarm triggers.

    Inputs:
      - signum: signal number (int)
      - frame: current frame (ignored)

    Outputs:
      - None: Raises TimeoutError to fail the test
    """
    raise TimeoutError("Test exceeded 10 seconds")


# Install handler if supported on this platform
if hasattr(signal, "SIGALRM"):
    signal.signal(signal.SIGALRM, _alarm_handler)


@pytest.fixture(autouse=True)
def clear_dns_cache_between_tests():
    """
    Brief: Clear the shared resolver DNS cache between tests to avoid interference.

    Inputs:
      - None

    Outputs:
      - None
    """
    try:
        from foghorn.plugins.cache.in_memory_ttl import InMemoryTTLCache
        from foghorn.plugins.resolve import base as plugin_base

        plugin_base.DNS_CACHE = InMemoryTTLCache()
    except Exception:  # pragma: no cover
        pass  # pragma: no cover
    yield


@pytest.fixture(autouse=True)
def clear_upstream_health_between_tests():
    """
    Brief: Reset shared upstream health/probe state between tests.

    Inputs:
      - None

    Outputs:
      - None

    Notes:
      - DNSRuntimeState keeps upstream health as class-level mutable state.
        Tests exercising failure paths mark upstreams down with backoff
        (down_until in the future); without a reset that state leaks into
        later tests, whose upstream selection then filters the marked
        upstreams out and sees an empty candidate list. Clearing before each
        test keeps selection deterministic and order-independent.
    """
    try:
        from foghorn.servers.dns_runtime_state import DNSRuntimeState

        DNSRuntimeState.upstream_health.clear()
        DNSRuntimeState.upstream_probe_percent = None
        DNSRuntimeState._upstream_rr_index = 0
    except Exception:  # pragma: no cover
        pass  # pragma: no cover


@pytest.fixture(autouse=True)
def clear_runtime_between_tests():
    """Brief: Clear the in-process runtime snapshot between tests.

    Inputs:
      - None

    Outputs:
      - None.

    Notes:
      - Many resolver components consult foghorn.runtime_config.get_runtime_snapshot().
        Clearing between tests avoids cross-test contamination.
    """

    try:
        from foghorn.runtime_config import clear_runtime

        clear_runtime()
    except Exception:  # pragma: no cover
        pass

    yield

    try:
        from foghorn.runtime_config import clear_runtime

        clear_runtime()
    except Exception:  # pragma: no cover
        pass


_TEST_SNAPSHOT_GENERATION = 0


@pytest.fixture
def set_runtime_snapshot():
    """Brief: Initialize the active RuntimeSnapshot for a test with overrides.

    Inputs:
      - **overrides: Fields to override on the default RuntimeSnapshot.

    Outputs:
      - callable: Function that applies overrides and returns the new snapshot.

    Example:
      >>> snap = set_runtime_snapshot(plugins=[MyPlugin()], upstream_addrs=[{'host': '1.1.1.1', 'port': 53}])
    """

    def _set(**overrides):
        from dataclasses import replace

        from foghorn.runtime_config import get_runtime_snapshot, initialize_runtime

        base = get_runtime_snapshot()

        # Ensure generation changes for each test snapshot. Some hot-path caches
        # (e.g., plugin ordering) key off generation when using RuntimeSnapshot.
        if "generation" not in overrides:
            global _TEST_SNAPSHOT_GENERATION
            _TEST_SNAPSHOT_GENERATION += 1
            overrides["generation"] = int(_TEST_SNAPSHOT_GENERATION)

        snap = replace(base, **overrides)
        initialize_runtime(snapshot=snap, config_path="test.yaml")
        return snap

    return _set


def _close_tracked_plugin(plugin: object) -> None:
    """Brief: Best-effort close() for a plugin that may own background watchers.

    Inputs:
      - plugin: Plugin instance previously registered by the watchdog fixture.

    Outputs:
      - None
    """
    close_fn = getattr(plugin, "close", None)
    if not callable(close_fn):
        return
    try:
        close_fn()
    except Exception:  # pragma: no cover - teardown must not fail the suite
        pass


@pytest.fixture(autouse=True)
def close_plugin_watchdogs_after_tests(monkeypatch):
    """Brief: Close ZoneRecords/EtcHosts background watchers after each test.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture used to wrap setup/start helpers.

    Outputs:
      - None

    Notes:
      - Many unit tests call ``setup()`` without ``close()``. Default
        ``watchdog_poll_interval_seconds`` / observer threads then keep running
        after tmp paths and logging streams are torn down, producing
        ``ValueError: I/O operation on closed file`` noise.
      - This fixture tracks plugins that start file watchers, pollers, or AXFR
        pollers and invokes ``close()`` during teardown.
      - Defined before ``enforce_test_timeout`` so the per-test alarm is cleared
        before thread joins run during teardown.
    """
    tracked: list[object] = []

    def _track(plugin: object) -> None:
        if plugin is None:
            return
        if plugin not in tracked:
            tracked.append(plugin)

    def _wrap_instance_setup(orig_setup):
        def setup(self, *args, **kwargs):
            result = orig_setup(self, *args, **kwargs)
            _track(self)
            return result

        return setup

    def _wrap_plugin_arg(orig_fn):
        def wrapped(plugin, *args, **kwargs):
            _track(plugin)
            return orig_fn(plugin, *args, **kwargs)

        return wrapped

    # ZoneRecords.setup starts watchdog + optional poll/AXFR threads.
    try:
        from foghorn.plugins.resolve.zone_records import ZoneRecords

        monkeypatch.setattr(
            ZoneRecords, "setup", _wrap_instance_setup(ZoneRecords.setup), raising=True
        )
    except Exception:  # pragma: no cover - import/environment edge
        pass

    # EtcHosts.setup starts watchdog + optional poll threads.
    try:
        from foghorn.plugins.resolve.etc_hosts import EtcHosts

        monkeypatch.setattr(EtcHosts, "setup", _wrap_instance_setup(EtcHosts.setup), raising=True)
    except Exception:  # pragma: no cover - import/environment edge
        pass

    # Direct start_* calls (unit tests that bypass setup defaults).
    try:
        from foghorn.plugins.resolve.zone_records import watchdog as zone_watchdog

        monkeypatch.setattr(
            zone_watchdog,
            "start_watchdog",
            _wrap_plugin_arg(zone_watchdog.start_watchdog),
            raising=True,
        )
        monkeypatch.setattr(
            zone_watchdog,
            "start_polling",
            _wrap_plugin_arg(zone_watchdog.start_polling),
            raising=True,
        )
    except Exception:  # pragma: no cover - import/environment edge
        pass

    try:
        from foghorn.plugins.resolve.zone_records import axfr_polling

        monkeypatch.setattr(
            axfr_polling,
            "start_axfr_polling",
            _wrap_plugin_arg(axfr_polling.start_axfr_polling),
            raising=True,
        )
    except Exception:  # pragma: no cover - import/environment edge
        pass

    yield

    for plugin in reversed(tracked):
        _close_tracked_plugin(plugin)


@pytest.fixture(autouse=True)
def enforce_test_timeout():
    """
    Brief: Enforce a hard 10-second timeout for each test.

    Inputs:
      - None

    Outputs:
      - None: Cancels alarm after test
    """
    if hasattr(signal, "SIGALRM"):
        signal.alarm(10)
        try:
            yield
        finally:
            signal.alarm(0)
    else:
        # Fallback: no-op on platforms without SIGALRM
        yield


@pytest.fixture(autouse=True)
def isolate_admin_token_file(tmp_path, monkeypatch):
    """
    Brief: Keep auto-generated admin token handoff files out of real runtime dirs.

    Inputs:
      - tmp_path, monkeypatch: pytest fixtures.

    Outputs:
      - None: Redirects FOGHORN_TOKEN_FILE into the per-test tmp dir so tests
        that generate a token never write to /run/user or /tmp.
    """
    monkeypatch.setenv("FOGHORN_TOKEN_FILE", str(tmp_path / "foghorn-admin-token"))
