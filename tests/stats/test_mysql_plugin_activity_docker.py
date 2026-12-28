"""Docker-based integration tests for MySqlStatsStore.plugin_query_activity.

The fake-driver unit tests cannot catch MySQL SQL syntax errors, so this
suite runs the activity SQL (FLOOR bucketing, LIKE attribution, LIMIT)
against a real MariaDB server. Mirrors the assertions of
tests/stats/test_sqlite_plugin_activity.py.

Marked ``docker``; excluded from the default pytest run. Skipped unless
Docker and a MySQL-family driver are available.

Inputs:
  - None (pytest fixtures: mariadb_container, tmp timeout).

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

import json
import signal
import socket
import subprocess
import time
from typing import Any, Generator

import pytest

# Aligned to a 3600 s bucket so series buckets line up with the window.
BASE = 1699999200.0


def _is_docker_available() -> bool:
    """Check if docker is available.

    Inputs:
      - None.

    Outputs:
      - True when the docker CLI answers, False otherwise.
    """
    try:
        result = subprocess.run(
            ["docker", "--version"], capture_output=True, text=True, timeout=10
        )
        return result.returncode == 0
    except Exception:
        return False


def _have_db_driver() -> bool:
    """Check for an installed MySQL/MariaDB driver.

    Inputs:
      - None.

    Outputs:
      - True when mariadb or mysql-connector-python imports, False otherwise.
    """
    for mod in ("mariadb", "mysql.connector"):
        try:
            __import__(mod)
            return True
        except ImportError:
            continue
    return False


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        not _is_docker_available(),
        reason="Docker not available - skipping Docker-based integration tests",
    ),
    pytest.mark.skipif(
        not _have_db_driver(),
        reason="No MySQL/MariaDB driver installed - skipping Docker tests",
    ),
]


# Extend per-test timeout to avoid the global 10s alarm in conftest; container
# pulls/startups on slow machines need generous headroom.
@pytest.fixture(autouse=True)
def _extend_test_timeout():
    try:
        signal.alarm(0)
        signal.alarm(300)
    except Exception:  # pragma: no cover - platforms without SIGALARM
        pass
    try:
        yield
    finally:
        try:
            signal.alarm(0)
        except Exception:  # pragma: no cover
            pass


def _free_port() -> int:
    """Brief: Return a random high TCP port on 127.0.0.1 that is currently free.

    Inputs:
      - None.

    Outputs:
      - Port number; raises RuntimeError if no free port is found quickly.
    """
    for _ in range(50):
        port = 20000 + (int(time.time() * 1000) % 40000)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError("no free high port found for the MariaDB container")


@pytest.fixture
def mariadb_container() -> Generator[dict, None, None]:
    """Brief: Spin up a MariaDB container and wait for TCP readiness.

    Inputs:
      - None.

    Outputs:
      - Dict with the container name and mapped host port; cleanup is handled
        in the fixture teardown.
    """
    container_name = "foghorn_test_mariadb_activity"
    image = "mariadb:11"
    port = _free_port()

    run_cmd = [
        "docker",
        "run",
        "-d",
        "--name",
        container_name,
        "--security-opt",
        "apparmor=unconfined",
        "-e",
        "MARIADB_ROOT_PASSWORD=test",
        "-e",
        "MARIADB_DATABASE=foghorn_stats",
        "-p",
        f"127.0.0.1:{port}:3306",
        image,
    ]
    result = subprocess.run(run_cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        pytest.skip(f"Failed to start MariaDB container: {result.stderr}")

    max_retries = 180
    for i in range(max_retries):
        try:
            subprocess.run(
                [
                    "docker",
                    "exec",
                    container_name,
                    "mariadb",
                    "-uroot",
                    "-ptest",
                    "--protocol=TCP",
                    "-h127.0.0.1",
                    "-e",
                    "SELECT 1",
                ],
                capture_output=True,
                timeout=5,
                check=True,
            )
            break
        except Exception:
            if i == max_retries - 1:
                subprocess.run(
                    ["docker", "rm", "-f", container_name],
                    capture_output=True,
                    timeout=10,
                )
                pytest.skip("MariaDB container failed to start in time")
            time.sleep(1)

    try:
        yield {"container": container_name, "port": port}
    finally:
        try:
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                capture_output=True,
                timeout=10,
            )
        except Exception:
            pass


def _make_backend(port: int):
    """Brief: Construct a MySqlStatsStore against the test container.

    Inputs:
      - port: Host port the container publishes on.

    Outputs:
      - MySqlStatsStore instance with synchronous logging (no async worker),
        so assertions observe writes immediately.
    """
    from foghorn.plugins.querylog.mysql_mariadb import MySqlStatsStore

    return MySqlStatsStore(
        host="*********",
        port=port,
        user="root",
        password="test",
        database="foghorn_stats",
        async_logging=False,
        tls={"allow_insecure": True},
    )


def _drain(backend: Any) -> None:
    """Wait until the async insert worker has consumed every queued row.

    BaseStatsStore.insert_query_log always enqueues; assertions that read
    immediately would race the worker thread. The activity call itself
    flushes batched backend writes, so draining the queue is sufficient.
    """
    q = getattr(backend, "_op_queue", None)
    if q is None:
        return
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if q.qsize() == 0:
            time.sleep(0.05)
            if q.qsize() == 0:
                return
        time.sleep(0.01)


def _insert(backend: Any, ts: float, name: str, plugin: str | None = None) -> None:
    """Brief: Insert one query-log row attributed to ``plugin`` (or upstream).

    Inputs:
      - backend: MySqlStatsStore instance.
      - ts: Row timestamp (Unix seconds).
      - name: Queried name.
      - plugin: Plugin label for result_json attribution, or None for upstream.

    Outputs:
      - None.
    """
    result = {"source": plugin or "upstream"}
    if plugin:
        result["plugin"] = plugin
    backend.insert_query_log(
        ts=ts,
        client_ip="192.168.88.218",
        name=name,
        qtype="A",
        upstream_id=None,
        rcode="NXDOMAIN" if plugin else "NOERROR",
        status="deny_pre" if plugin else "ok",
        error=None,
        first=None,
        result_json=json.dumps(result),
        latency_ms=1.0,
    )


def test_plugin_activity_buckets_totals_and_top(mariadb_container: dict) -> None:
    """Buckets, window/all-time totals and top domains from attributed rows."""
    backend = _make_backend(mariadb_container["port"])
    try:
        _insert(backend, BASE + 100, "evil.example.com", plugin="malware_and_ads")
        _insert(backend, BASE + 200, "other.bad", plugin="malware_and_ads")
        _insert(backend, BASE + 3700, "evil.example.com", plugin="malware_and_ads")
        _insert(backend, BASE + 7200, "evil.example.com", plugin="malware_and_ads")
        _insert(backend, BASE + 50, "good.example.com")
        _insert(backend, BASE + 3800, "good.example.com")
        _drain(backend)

        res = backend.plugin_query_activity(
            "malware_and_ads", BASE, BASE + 21600, 3600, 10
        )

        assert res["window"] == {
            "start_ts": BASE,
            "end_ts": BASE + 21600,
            "bucket_seconds": 3600,
        }
        assert res["blocks"] == {"window": 4, "all_time": 4}
        assert res["queries"]["window"] == 6
        assert len(res["series"]) == 6
        assert res["series"][0] == {"t": BASE, "blocks": 2, "queries": 3}
        assert res["series"][1] == {"t": BASE + 3600, "blocks": 1, "queries": 2}
        assert res["series"][2] == {"t": BASE + 7200, "blocks": 1, "queries": 1}
        assert res["series"][5] == {"t": BASE + 18000, "blocks": 0, "queries": 0}
        assert res["top_domains"] == [
            {"name": "evil.example.com", "count": 3},
            {"name": "other.bad", "count": 1},
        ]
    finally:
        backend.close()


def test_plugin_activity_attribution(mariadb_container: dict) -> None:
    """Case-insensitive, spaced JSON forms, and escaped LIKE metacharacters."""
    backend = _make_backend(mariadb_container["port"])
    try:
        backend.insert_query_log(
            ts=BASE + 10,
            client_ip="192.168.88.218",
            name="a.example.com",
            qtype="A",
            upstream_id=None,
            rcode="NXDOMAIN",
            status="deny_pre",
            error=None,
            first=None,
            result_json='{"source": "malware_and_ads"}',
            latency_ms=1.0,
        )
        backend.insert_query_log(
            ts=BASE + 20,
            client_ip="192.168.88.218",
            name="b.example.com",
            qtype="A",
            upstream_id=None,
            rcode="NXDOMAIN",
            status="deny_pre",
            error=None,
            first=None,
            result_json='{"plugin":"malware_and_ads"}',
            latency_ms=1.0,
        )
        backend.insert_query_log(
            ts=BASE + 30,
            client_ip="192.168.88.218",
            name="x.example.com",
            qtype="A",
            upstream_id=None,
            rcode="NXDOMAIN",
            status="deny_pre",
            error=None,
            first=None,
            result_json='{"source":"my_plug"}',
            latency_ms=1.0,
        )
        backend.insert_query_log(
            ts=BASE + 40,
            client_ip="192.168.88.218",
            name="y.example.com",
            qtype="A",
            upstream_id=None,
            rcode="NXDOMAIN",
            status="deny_pre",
            error=None,
            first=None,
            result_json='{"source":"myXplug"}',
            latency_ms=1.0,
        )
        _drain(backend)

        res = backend.plugin_query_activity(
            "Malware_And_Ads", BASE, BASE + 3600, 3600, 10
        )
        assert res["blocks"]["window"] == 2
        assert res["top_domains"][0]["name"] == "a.example.com"

        res2 = backend.plugin_query_activity("my_plug", BASE, BASE + 3600, 3600, 10)
        assert res2["blocks"]["window"] == 1
        assert res2["top_domains"][0]["name"] == "x.example.com"
    finally:
        backend.close()


def test_plugin_activity_bad_window_returns_empty(mariadb_container: dict) -> None:
    """Degenerate windows and bucket sizes yield the empty shape, no rows."""
    backend = _make_backend(mariadb_container["port"])
    try:
        _insert(backend, BASE + 10, "evil.example.com", plugin="malware_and_ads")

        for args in (
            (BASE, BASE - 100, 3600),
            (BASE, BASE + 3600, 0),
            (BASE, BASE + 3600, -5),
        ):
            res = backend.plugin_query_activity("malware_and_ads", *args, 10)
            assert res["blocks"] == {"window": 0, "all_time": 0}
            assert res["series"] == []
            assert res["top_domains"] == []

        res = backend.plugin_query_activity("", BASE, BASE + 3600, 3600, 10)
        assert res["blocks"]["all_time"] == 0
    finally:
        backend.close()


def test_plugin_activity_out_of_window_not_counted(mariadb_container: dict) -> None:
    """Rows outside the window contribute neither blocks nor the series."""
    backend = _make_backend(mariadb_container["port"])
    try:
        _insert(backend, BASE - 100, "old.example.com", plugin="malware_and_ads")
        _insert(
            backend, BASE + 21600 + 10, "future.example.com", plugin="malware_and_ads"
        )
        _insert(backend, BASE + 100, "in.example.com", plugin="malware_and_ads")
        _drain(backend)

        res = backend.plugin_query_activity(
            "malware_and_ads", BASE, BASE + 21600, 3600, 10
        )
        assert res["blocks"]["window"] == 1
        assert res["blocks"]["all_time"] == 3
        assert res["queries"]["window"] == 1
        assert [d["name"] for d in res["top_domains"]] == ["in.example.com"]
    finally:
        backend.close()
