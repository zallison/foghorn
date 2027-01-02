"""Brief: M2 regression tests — pre-auth auth-failure throttling (per-IP window).

Inputs:
  - None.

Outputs:
  - None.

Notes:
  - Before this fix, auth failures were unlimited: the rate-limit service was
    evaluated only after the auth dependency passed, so 401/403 attempts never
    counted toward any bucket (credential brute-force against mode=basic).
  - AuthFailureLimiter (http_helpers) counts failures per socket peer IP in a
    fixed window; _build_auth_dependency(failure_limiter=...) rejects blocked
    clients with 429 BEFORE credential evaluation, records 401/403 outcomes,
    and clears the bucket on success. create_app wires one shared limiter
    across both auth dependencies.
  - Bucket identity is the peer IP only (auth material is never keyed), so a
    behind-proxy deployment needs uvicorn --proxy-headers/--forwarded-allow-ips
    for real-client buckets (documented in _client_ip_for_auth_throttle).
"""

from __future__ import annotations

import logging

import pytest

try:  # FastAPI is an optional dependency
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient
except ModuleNotFoundError:  # pragma: no cover - environment dependent
    TestClient = None
    pytest.skip(
        "fastapi not installed; skipping admin auth-failure limit tests",
        allow_module_level=True,
    )

from foghorn.servers.webserver import http_helpers
from foghorn.servers.webserver.http_helpers import (
    AuthFailureLimiter,
    _build_auth_dependency,
)


def test_limiter_blocks_after_threshold_and_rolls_window() -> None:
    """Brief: Fixed-window counting blocks at the threshold and rolls over.

    Inputs:
      - Limiter with max_failures=3, window_seconds=60 and an injected clock.

    Outputs:
      - None; asserts allowance below threshold, block at/above it with a
        correct Retry-After, per-IP isolation, window rollover, and that a
        success clears the bucket.
    """

    now = [1000.0]
    limiter = AuthFailureLimiter(max_failures=3, window_seconds=60, now_fn=lambda: now[0])

    assert limiter.is_blocked("1.2.3.4") == (False, 0)
    assert limiter.record_failure("1.2.3.4") == 1
    assert limiter.record_failure("1.2.3.4") == 2
    assert limiter.is_blocked("1.2.3.4") == (False, 0)
    assert limiter.record_failure("1.2.3.4") == 3
    blocked, retry_after = limiter.is_blocked("1.2.3.4")
    assert blocked is True
    window_start = 1000 - (1000 % 60)
    assert retry_after == window_start + 60 - 1000

    # A different IP is unaffected.
    assert limiter.is_blocked("5.6.7.8") == (False, 0)

    # After the window rolls, the IP is allowed again and counting restarts.
    now[0] = float(window_start + 60)
    assert limiter.is_blocked("1.2.3.4") == (False, 0)
    assert limiter.record_failure("1.2.3.4") == 1

    # Success clears the bucket.
    limiter.record_success("1.2.3.4")
    assert limiter.is_blocked("1.2.3.4") == (False, 0)


def test_limiter_prunes_expired_and_oldest_buckets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Tracked-client memory stays bounded under flood.

    Inputs:
      - monkeypatch: shrink the tracked-client cap to 2; injected clock.

    Outputs:
      - None; asserts rolled-window buckets are pruned and, when everything
        is still current-window, oldest-inserted buckets are evicted to the cap.
    """

    monkeypatch.setattr(http_helpers, "_AUTH_FAILURE_MAX_TRACKED_CLIENTS", 2)
    now = [1000.0]
    limiter = AuthFailureLimiter(max_failures=5, window_seconds=60, now_fn=lambda: now[0])

    # Two distinct IPs in window A.
    limiter.record_failure("10.0.0.1")
    limiter.record_failure("10.0.0.2")
    assert len(limiter._failures) == 2

    # Window rolls; a third IP pushes the dict over the cap, so the two
    # rolled-window buckets are pruned.
    now[0] = 1000.0 + 120
    limiter.record_failure("10.0.0.3")
    assert len(limiter._failures) == 1
    assert "10.0.0.3" in limiter._failures

    # Same window, more IPs than the cap: oldest-inserted current buckets are
    # evicted down to the cap (memory bound holds).
    limiter.record_failure("10.0.0.4")
    limiter.record_failure("10.0.0.5")
    assert len(limiter._failures) <= 2
    assert "10.0.0.5" in limiter._failures  # newest insert survives


def test_limiter_invalid_config_values_log_and_default(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Brief: Exception-policy follow-up (obs-2): bad limiter knobs log a
    warning naming the bad value and fall back to the defaults.

    Inputs:
      - caplog: capture WARNING records from the foghorn.webserver logger.
      - AuthFailureLimiter built with max_failures=None and
        window_seconds="abc" (both un-coercible).

    Outputs:
      - None; asserts both warnings fire, the defaults apply, and blocking
        still engages at the default threshold (behavior identical to a
        default-config limiter).
    """

    now = [1000.0]
    with caplog.at_level(logging.WARNING, logger="foghorn.webserver"):
        limiter = AuthFailureLimiter(
            max_failures=None,
            window_seconds="abc",
            now_fn=lambda: now[0],
        )
    assert "max_failures" in caplog.text
    assert "window_seconds" in caplog.text
    assert limiter.window_seconds == http_helpers._AUTH_FAILURE_WINDOW_SECONDS
    assert limiter._max_failures == http_helpers._AUTH_FAILURE_MAX_PER_WINDOW

    # Behavior identical: the default threshold still blocks.
    for _ in range(http_helpers._AUTH_FAILURE_MAX_PER_WINDOW):
        limiter.record_failure("1.2.3.4")
    blocked, _retry_after = limiter.is_blocked("1.2.3.4")
    assert blocked is True


def _probe_app(failure_limiter: AuthFailureLimiter | None, *, username: str, password: str):
    """Brief: Build a minimal app whose single route uses the wired auth dep.

    Inputs:
      - failure_limiter: Limiter instance handed to _build_auth_dependency
        (None builds the dependency without throttling).
      - username/password: Basic credentials for the probe app's auth config.

    Outputs:
      - TestClient bound to an app exposing GET /probe behind the auth dep.
    """

    app = FastAPI()
    dep = _build_auth_dependency(
        {"auth": {"mode": "basic", "username": username, "password": password}},
        failure_limiter=failure_limiter,
    )

    @app.get("/probe", dependencies=[Depends(dep)])
    async def probe() -> dict[str, bool]:
        return {"ok": True}

    return TestClient(app, base_url="http://127.0.0.1")


def test_dependency_records_failures_then_throttles_then_recovers() -> None:
    """Brief: Bad credentials record 401s; the threshold yields 429; success after
    the window works.

    Inputs:
      - Basic-auth probe app with max_failures=2 and an injected clock.
      - Requests with wrong credentials, then correct credentials.

    Outputs:
      - None; asserts 401 for failures below threshold, 429 + Retry-After once
        blocked (no credential evaluation), and 200 for correct credentials
        after the window rolls.
    """

    now = [1000.0]
    limiter = AuthFailureLimiter(max_failures=2, window_seconds=60, now_fn=lambda: now[0])
    client = _probe_app(limiter, username="admin", password="s3cret")

    # Below threshold: real 401s, not 429s.
    resp1 = client.get("/probe", headers={"Authorization": "Basic dXNlcjogd3Jvbmc="})
    assert resp1.status_code == 401
    resp2 = client.get("/probe", headers={"Authorization": "Basic dXNlcjogd3Jvbmc="})
    assert resp2.status_code == 401

    # Threshold reached: blocked before credential evaluation.
    resp3 = client.get("/probe", headers={"Authorization": "Basic dXNlcjogd3Jvbmc="})
    assert resp3.status_code == 429
    assert "Retry-After" in resp3.headers
    assert "too many failed authentication attempts" in resp3.json()["detail"]

    # Correct credentials are also throttled while blocked.
    resp4 = client.get("/probe", headers={"Authorization": "Basic YWRtaW46czNjcmV0"})
    assert resp4.status_code == 429

    # After the window rolls, correct credentials succeed again.
    now[0] = 1000.0 + 120
    resp5 = client.get("/probe", headers={"Authorization": "Basic YWRtaW46czNjcmV0"})
    assert resp5.status_code == 200
    assert resp5.json() == {"ok": True}


def test_dependency_success_clears_failure_bucket() -> None:
    """Brief: A successful login resets the failure count for that IP.

    Inputs:
      - Basic-auth probe app with max_failures=3 and an injected clock.
      - Two failures, one success, then more failures.

    Outputs:
      - None; asserts the post-success failures still yield 401 (bucket was
        cleared) instead of being throttled on stale counts.
    """

    now = [1000.0]
    limiter = AuthFailureLimiter(max_failures=3, window_seconds=300, now_fn=lambda: now[0])
    client = _probe_app(limiter, username="admin", password="s3cret")

    bad = {"Authorization": "Basic dXNlcjogd3Jvbmc="}  # user:wrong
    good = {"Authorization": "Basic YWRtaW46czNjcmV0"}  # admin:s3cret

    assert client.get("/probe", headers=bad).status_code == 401
    assert client.get("/probe", headers=bad).status_code == 401
    assert client.get("/probe", headers=good).status_code == 200
    # Without the success-clear, the bucket would still stand at 2 failures;
    # the first post-success failure crosses the threshold (count 3) and the
    # NEXT request would be throttled (429). With the clear the count
    # restarts, so two more failures still yield real 401s.
    assert client.get("/probe", headers=bad).status_code == 401
    assert client.get("/probe", headers=bad).status_code == 401


def test_create_app_wires_shared_limiter_with_default_limits() -> None:
    """Brief: create_app installs the production limiter defaults end to end.

    Inputs:
      - Full create_app with server.http basic auth (username/password) and
        enable_api; repeated wrong-credential GETs to /api/v1/config.json.

    Outputs:
      - None; asserts the first _AUTH_FAILURE_MAX_PER_WINDOW attempts yield
        401 and the next yields 429 with Retry-After — pinning core.py's
        wiring and the default 10-per-window policy.
    """

    from foghorn.servers.webserver import RingBuffer, create_app

    cfg = {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "enable_api": True,
                "auth": {"mode": "basic", "username": "admin", "password": "s3cret"},
            }
        }
    }
    app = create_app(
        stats=None,
        config=cfg,
        log_buffer=RingBuffer(),
        config_path=None,
        runtime_state=None,
        plugins=[],
    )
    client = TestClient(app, base_url="http://127.0.0.1")

    bad = {"Authorization": "Basic dXNlcjogd3Jvbmc="}
    for _ in range(http_helpers._AUTH_FAILURE_MAX_PER_WINDOW):
        resp = client.get("/api/v1/config.json", headers=bad)
        assert resp.status_code == 401

    resp = client.get("/api/v1/config.json", headers=bad)
    assert resp.status_code == 429
    assert "Retry-After" in resp.headers


def test_dependency_without_limiter_behavior_unchanged() -> None:
    """Brief: The auth dep with no limiter keeps the legacy 401-only behavior.

    Inputs:
      - Basic-auth probe app built without a failure_limiter; repeated bad
        credentials (more than the production per-window budget).

    Outputs:
      - None; asserts every attempt yields 401 (no 429), so existing callers
        and tests of _build_auth_dependency are unaffected.
    """

    client = _probe_app(None, username="admin", password="s3cret")
    bad = {"Authorization": "Basic dXNlcjogd3Jvbmc="}  # user:wrong
    for _ in range(http_helpers._AUTH_FAILURE_MAX_PER_WINDOW + 2):
        assert client.get("/probe", headers=bad).status_code == 401
