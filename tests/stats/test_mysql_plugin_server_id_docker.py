"""Docker-based integration tests for MySqlStatsStore server_id stamping.

The fake-driver unit tests cannot catch MySQL SQL syntax errors, so this
suite runs the server_id column DDL/migration and stamped inserts against a
real MariaDB server.

Marked ``docker``; excluded from the default pytest run. Skipped unless
Docker and a MySQL-family driver are available.

Inputs:
  - None (pytest fixtures: mariadb_container, tmp timeout).

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

import signal
import socket
import subprocess
import time
from typing import Any, Generator

import pytest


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
    container_name = "foghorn_test_mariadb_serverid"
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


def _driver_mod():
    """Brief: Import whichever MySQL-family driver is installed.

    Inputs:
      - None.

    Outputs:
      - The mariadb or mysql.connector module.
    """
    try:
        import mariadb

        return mariadb
    except ImportError:
        import mysql.connector

        return mysql.connector


def _make_backend(port: int, server_id: str | None = None):
    """Brief: Construct a MySqlStatsStore against the test container.

    Inputs:
      - port: Host port the container publishes on.
      - server_id: Optional configured server identifier.

    Outputs:
      - MySqlStatsStore instance with synchronous logging (no async worker),
        so assertions observe writes immediately.
    """
    from foghorn.plugins.querylog.mysql_mariadb import MySqlStatsStore

    kwargs: dict[str, Any] = {
        "host": "*********",
        "port": port,
        "user": "root",
        "password": "test",
        "database": "foghorn_stats",
        "async_logging": False,
        "tls": {"allow_insecure": True},
    }
    if server_id is not None:
        kwargs["server_id"] = server_id
    return MySqlStatsStore(**kwargs)


def _create_legacy_table(port: int) -> None:
    """Brief: Create a query_log table predating the server_id column.

    Inputs:
      - port: Host port the container publishes on.

    Outputs:
      - None; the table lacks server_id, so store init fails closed until
        the offline migration script adds the column.
    """
    driver = _driver_mod()
    conn = driver.connect(
        host="127.0.0.1",
        port=port,
        user="root",
        password="test",
        database="foghorn_stats",
    )
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS query_log (
                id BIGINT NOT NULL AUTO_INCREMENT,
                ts DOUBLE NOT NULL,
                client_ip VARCHAR(64) NOT NULL,
                name VARCHAR(255) NOT NULL,
                qtype VARCHAR(16) NOT NULL,
                upstream_id VARCHAR(255) NULL,
                rcode VARCHAR(32) NULL,
                status VARCHAR(32) NULL,
                error TEXT NULL,
                first TEXT NULL,
                result_json MEDIUMTEXT NOT NULL,
                latency_ms DOUBLE NULL,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB
            """
        )
        conn.commit()
        cur.close()
    finally:
        conn.close()


def _insert(backend: Any, name: str = "lemur.zaa") -> None:
    """Brief: Insert one query-log row.

    Inputs:
      - backend: MySqlStatsStore instance.
      - name: Queried name.

    Outputs:
      - None.
    """
    backend.insert_query_log(
        ts=time.time(),
        client_ip="192.168.88.218",
        name=name,
        qtype="A",
        upstream_id=None,
        rcode="NOERROR",
        status="ok",
        error=None,
        first=None,
        result_json="{}",
        latency_ms=1.0,
    )


def _migrate_module():
    """Brief: Load scripts/migrate_query_log_mysql.py as a module.

    Inputs:
      - None.

    Outputs:
      - Loaded module object exposing migrate_connection().
    """
    import importlib.util
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]
    script = repo_root / "scripts" / "migrate_query_log_mysql.py"
    spec = importlib.util.spec_from_file_location("migrate_query_log_mysql", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_legacy_table_fails_closed_then_migrates_and_stamps(
    mariadb_container: dict,
) -> None:
    """Init fails closed on a pre-server_id table; the offline migration
    script adds the column and stamped rows round-trip select."""
    from foghorn.plugins.querylog.common import QueryLogSchemaError

    _create_legacy_table(mariadb_container["port"])

    # Fail closed: the backend refuses the stale schema and names the column.
    with pytest.raises(QueryLogSchemaError) as excinfo:
        _make_backend(mariadb_container["port"], server_id="front-a")
    assert "server_id" in str(excinfo.value)

    # The offline migration script upgrades the real table.
    conn = _driver_mod().connect(
        host="127.0.0.1",
        port=mariadb_container["port"],
        user="root",
        password="test",
        database="foghorn_stats",
    )
    try:
        assert _migrate_module().migrate_connection(conn) == 0
    finally:
        conn.close()

    backend = _make_backend(mariadb_container["port"], server_id="front-a")
    try:
        _insert(backend)
        result = backend.select_query_log(page=1, page_size=10)
    finally:
        backend.close()

    items = result.get("items", [])
    assert len(items) == 1
    assert items[0]["server_id"] == "front-a"


def test_default_server_id_is_hostname(mariadb_container: dict, monkeypatch) -> None:
    """Without configuration the host name stamps every row."""
    monkeypatch.setattr(socket, "gethostname", lambda: "foghorn-node-1")

    backend = _make_backend(mariadb_container["port"])
    try:
        _insert(backend)
        result = backend.select_query_log(page=1, page_size=10)
    finally:
        backend.close()

    items = result.get("items", [])
    assert len(items) == 1
    assert items[0]["server_id"] == "foghorn-node-1"
