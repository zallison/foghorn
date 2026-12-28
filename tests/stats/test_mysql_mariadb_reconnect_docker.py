"""Docker-based integration tests for MySqlStatsStore connection-loss recovery.

These tests spin up a real MariaDB container, establish a working connection,
then restart the container mid-session (simulating "Server has gone away") and
assert the backend reconnects and keeps serving writes instead of wedging.

Marked ``docker``; excluded from the default pytest run. Skipped unless
Docker and a MySQL-family driver are available.
"""

from __future__ import annotations

import importlib
import os
import signal
import socket
import subprocess
import time
from typing import Generator

import pytest


def _is_docker_available() -> bool:
    """Check if docker is available.

    Inputs:
      - None.

    Outputs:
      - True when the docker CLI answers, False otherwise.
    """
    try:
        subprocess.run(
            ["docker", "--version"],
            capture_output=True,
            timeout=5,
            check=True,
        )
        return True
    except Exception:
        return False


def _have_db_driver() -> bool:
    """Check if a MySQL-family driver is importable.

    Inputs:
      - None.

    Outputs:
      - True when mariadb or mysql.connector imports, False otherwise.
    """
    for mod_name in ("mariadb", "mysql.connector"):
        try:
            importlib.import_module(mod_name)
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


# Extend per-test timeout to avoid the global 10s alarm in conftest; a container
# restart plus readiness wait needs generous headroom on slow machines.
@pytest.fixture(autouse=True)
def _extend_test_timeout():
    try:
        signal.alarm(0)
        signal.alarm(300)
    except Exception:  # pragma: no cover - platforms without SIGALRM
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


def _docker_daemon_connect_host() -> tuple[bool, str]:
    """Brief: Whether the active Docker daemon is remote, and its connect host.

    Inputs:
      - None. Reads ``DOCKER_HOST``, else the active context's docker endpoint.

    Outputs:
      - (remote, host): ``remote`` is True for a tcp:// endpoint — the daemon's
        loopback is unreachable from the test host, so published ports must
        bind all interfaces and be reached via the daemon's host. False for a
        unix-socket (local) daemon, whose host is '127.0.0.1'.
    """
    endpoint = os.environ.get("DOCKER_HOST", "").strip()
    if not endpoint:
        try:
            completed = subprocess.run(
                [
                    "docker",
                    "context",
                    "inspect",
                    "--format",
                    "{{.Endpoints.docker.Host}}",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            endpoint = completed.stdout.strip()
        except Exception:
            endpoint = ""
    if endpoint.startswith("tcp://"):
        host = endpoint[len("tcp://") :]
        if ":" in host:
            host = host.rsplit(":", 1)[0]
        return (True, host or "127.0.0.1")
    return (False, "127.0.0.1")


@pytest.fixture
def mariadb_container() -> Generator[dict, None, None]:
    """Brief: Spin up a MariaDB container and wait for TCP readiness.

    Inputs:
      - None.

    Outputs:
      - Dict with the container name, mapped host port and the host to connect
        to; cleanup is handled by the fixture.
    """
    container_name = "foghorn_test_mariadb_reconnect"
    image = "mariadb:11"
    port = _free_port()
    remote, connect_host = _docker_daemon_connect_host()
    publish_spec = f"{port}:3306" if remote else f"127.0.0.1:{port}:3306"

    # Some hosts run AppArmor profiles that block AF_UNIX socket creation
    # inside containers entirely; running unconfined and speaking TCP only
    # keeps the test working there; the option is a no-op elsewhere.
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
        publish_spec,
        image,
    ]
    result = subprocess.run(run_cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        pytest.skip(f"Failed to start MariaDB container: {result.stderr}")

    _wait_container_ready(container_name, connect_host, port)

    try:
        yield {"container": container_name, "port": port, "host": connect_host}
    finally:
        try:
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                capture_output=True,
                timeout=10,
            )
        except Exception:
            pass


def _wait_container_ready(container_name: str, host: str, port: int) -> None:
    """Brief: Block until MariaDB accepts connections inside the container and on the host.

    Inputs:
      - container_name: Docker container name.
      - host: Host the published port is reachable on (daemon host or loopback).
      - port: Host port the container publishes.

    Outputs:
      - None; skips the test if MariaDB does not become ready in time.

    Notes:
      - Requires both an in-container ``SELECT 1`` and a host-side TCP probe, so
        the published port is reachable the way the backend driver will use it.
    """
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
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(2)
                probe.connect((host, port))
            return
        except Exception:
            if i == max_retries - 1:
                subprocess.run(
                    ["docker", "rm", "-f", container_name],
                    capture_output=True,
                    timeout=10,
                )
                pytest.skip("MariaDB container failed to become ready in time")
            time.sleep(1)


def _make_backend(host: str, port: int):
    """Brief: Construct a MySqlStatsStore against the test container.

    Inputs:
      - host: Host the container's published port is reachable on.
      - port: Host port the container publishes on.

    Outputs:
      - MySqlStatsStore instance with synchronous logging (no async worker),
        so assertions observe writes immediately.
    """
    from foghorn.plugins.querylog.mysql_mariadb import MySqlStatsStore

    return MySqlStatsStore(
        host=host,
        port=port,
        user="root",
        password="test",
        database="foghorn_stats",
        async_logging=False,
        tls={"allow_insecure": True},
    )


def test_backend_recovers_after_container_restart(mariadb_container: dict) -> None:
    """Brief: Writes resume after the MariaDB container is restarted mid-session.

    Inputs:
      - mariadb_container: Container/port fixture dict.

    Outputs:
      - None; asserts the backend reconnects and counts accumulate across the
        outage instead of wedging on a dead connection.
    """
    backend = _make_backend(mariadb_container["host"], mariadb_container["port"])
    try:
        # Establish a working connection and write through it.
        backend.increment_count("totals", "queries", 1)
        assert backend.has_counts() is True

        # Kill the server: restart the container so the open connection dies.
        subprocess.run(
            ["docker", "restart", mariadb_container["container"]],
            capture_output=True,
            timeout=60,
            check=True,
        )
        _wait_container_ready(
            mariadb_container["container"],
            mariadb_container["host"],
            mariadb_container["port"],
        )

        # The next write must reconnect and succeed, not wedge.
        backend.increment_count("totals", "queries", 4)
        assert backend.has_counts() is True
        exported = backend.export_counts()
        assert exported == {"totals": {"queries": 5}}
    finally:
        backend.close()


def test_health_check_recovers_after_container_restart(mariadb_container: dict) -> None:
    """Brief: health_check re-establishes the connection after a container restart.

    Inputs:
      - mariadb_container: Container/port fixture dict.

    Outputs:
      - None; asserts the probe reconnects and reports the store usable again.
    """
    backend = _make_backend(mariadb_container["host"], mariadb_container["port"])
    try:
        backend.increment_count("totals", "queries", 1)
        assert backend.health_check() is True

        subprocess.run(
            ["docker", "restart", mariadb_container["container"]],
            capture_output=True,
            timeout=60,
            check=True,
        )
        _wait_container_ready(
            mariadb_container["container"],
            mariadb_container["host"],
            mariadb_container["port"],
        )

        # health_check must reconnect and re-probe rather than stay wedged.
        assert backend.health_check() is True
        backend.increment_count("totals", "queries", 2)
        assert backend.export_counts() == {"totals": {"queries": 3}}
    finally:
        backend.close()
