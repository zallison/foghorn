"""Docker-marked end-to-end verification of the standard client tls block.

Brief:
  Spins up real MySQL, MariaDB and PostgreSQL containers that require client
  certificates and connects through foghorn's standard client TLS parser with
  a one-sided combined-PEM ``cert_file`` (exercising key completion), proving
  the parsed block authenticates against servers that demand a client cert.
  Negative controls without a client certificate are rejected by the servers.

Inputs:
  - None; pytest tmp_path holds fresh per-run certificate material; the docker
    CLI drives the containers. Remote-daemon safe: cert material is copied
    with ``docker cp`` into a created container instead of bind-mounted
    (bind mounts resolve on the daemon host), and published ports bind all
    interfaces when the daemon is remote (mirrors the stats docker suites).

Outputs:
  - None; assertions cover successful TLS-encrypted client-cert auth for
    every installed MySQL-family driver and PostgreSQL, plus rejected
    no-certificate connections.

Notes:
  - Fresh CA per run. The server certificate's SAN covers the published
    connect host because MariaDB Connector/C hostname-verifies through
    ``ssl_verify_cert`` and libpq verify-full checks the connect hostname.
  - ``--security-opt apparmor=unconfined``: some hosts block AF_UNIX socket
    creation inside containers entirely; the option is a no-op elsewhere
    (repo precedent in the stats docker suites).
"""

from __future__ import annotations

import importlib
import ipaddress
import os
import signal
import socket
import subprocess
import time
import uuid
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest

from tests.helpers.tls_fixtures import write_server_client_tls_material


def _is_docker_available() -> bool:
    """Brief: Check if the docker CLI is available.

    Inputs:
      - None.

    Outputs:
      - True when ``docker --version`` succeeds, False otherwise.
    """

    try:
        subprocess.run(["docker", "--version"], capture_output=True, timeout=5, check=True)
        return True
    except Exception:
        return False


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        not _is_docker_available(),
        reason="Docker not available - skipping Docker-based integration tests",
    ),
]

MYSQL_IMAGES = ("mysql:8.0", "mariadb:11")
PG_IMAGE = "postgres:15"

# Postgres setup executed inside the container as the postgres user: stage
# CA-signed server material with owner-only key permissions (libpq refuses
# group/world-readable keys), enable TLS, and switch pg_hba to client-certificate
# auth mapping the certificate CN to the database role.
_PG_TLS_SETUP_SCRIPT = """#!/bin/bash
set -euo pipefail
mkdir -p /tmp/tls
cp /certs/server.pem /tmp/tls/server.pem
cp /certs/server-key.pem /tmp/tls/server-key.pem
cp /certs/ca.pem /tmp/tls/root.crt
chmod 600 /tmp/tls/server-key.pem
chmod 644 /tmp/tls/server.pem /tmp/tls/root.crt
cat >> "$PGDATA/postgresql.conf" <<'CONF'
ssl = on
ssl_cert_file = '/tmp/tls/server.pem'
ssl_key_file = '/tmp/tls/server-key.pem'
ssl_ca_file = '/tmp/tls/root.crt'
CONF
cat > "$PGDATA/pg_hba.conf" <<'HBA'
local all all trust
hostssl all all all cert
HBA
psql -U postgres -c 'CREATE ROLE "foghorn-test-client" LOGIN;'
"""


@pytest.fixture(autouse=True)
def _extend_test_timeout() -> Generator[None, None, None]:
    """Brief: Extend the per-test alarm for container-heavy docker tests.

    Inputs:
      - None.

    Outputs:
      - None; cancels the global short alarm, sets 300s for the test, clears
        it afterwards.
    """

    try:
        signal.alarm(0)
        signal.alarm(300)
    except Exception:
        pass
    try:
        yield
    finally:
        try:
            signal.alarm(0)
        except Exception:
            pass


def _free_port() -> int:
    """Brief: Return a random high TCP port that is currently free.

    Inputs:
      - None.

    Outputs:
      - Port number; raises RuntimeError if no free port is found quickly.

    Notes:
      - Heuristic probe on the local host: with a remote daemon the port must
        be free there instead; a collision makes ``docker create`` fail and
        the test skips rather than failing.
    """

    for _ in range(50):
        port = 20000 + (int(time.time() * 1000) % 40000)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError("no free high port found for the TLS test container")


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


def _server_client_material(directory: Path, connect_host: str) -> dict[str, Any]:
    """Brief: Fresh CA + server cert (SAN covering the connect host) + client certs.

    Inputs:
      - directory: directory the PEM files are written into.
      - connect_host: host clients will dial (loopback or the daemon host);
        the server certificate's SAN covers it so hostname verification
        (Connector/C via ssl_verify_cert, libpq verify-full) succeeds.

    Outputs:
      - dict[str, Any]: write_server_client_tls_material paths. Server-side
        files are made other-readable so the container's DB user (a different
        uid than the test process) can read them; client-side key material
        stays 0600 because libpq requires owner-only key permissions.
    """

    try:
        ipaddress.IPv4Address(connect_host)
        san_dns = ("localhost",)
        san_ips = ("127.0.0.1", connect_host)
    except ValueError:
        san_dns = ("localhost", connect_host)
        san_ips = ("127.0.0.1",)
    material = write_server_client_tls_material(
        directory, server_san_dns=san_dns, server_san_ips=san_ips
    )
    for field in ("server_cert_file", "server_key_file", "ca_file"):
        Path(material[field]).chmod(0o644)
    return material


def _tcp_reachable(host: str, port: int) -> bool:
    """Brief: Whether a TCP connection to host:port succeeds.

    Inputs:
      - host/port: the published endpoint.

    Outputs:
      - True when connectable within 2 seconds, False otherwise.
    """

    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def _docker_run_create(args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    """Brief: Run ``docker`` with the given arguments, capturing output.

    Inputs:
      - args: docker CLI arguments after the subcommand.
      - timeout: subprocess timeout in seconds.

    Outputs:
      - CompletedProcess with captured stdout/stderr.
    """

    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


@pytest.fixture(params=MYSQL_IMAGES)
def mysql_tls_container(request: Any, tmp_path: Path) -> Generator[dict[str, Any], None, None]:
    """Brief: MySQL/MariaDB container with TLS and an X509-required user.

    Inputs:
      - request: pytest fixture request carrying the image parameter.
      - tmp_path: directory for the fresh CA/server/client material.

    Outputs:
      - dict with container name, published port, connect host, image and
        cert material paths; cleanup is handled by the fixture.

    Notes:
      - Material is copied into the created container with ``docker cp``
        (bind mounts resolve on the daemon host); mysqld/mariadbd start with
        --ssl-ca/--ssl-cert/--ssl-key, and a ``REQUIRE X509`` user is created
        so client certificates are mandatory.
    """

    image: str = request.param
    container_name = f"foghorn_test_client_tls_mysql_{uuid.uuid4().hex[:12]}"
    port = _free_port()
    remote, connect_host = _docker_daemon_connect_host()
    publish_spec = f"{port}:3306" if remote else f"127.0.0.1:{port}:3306"
    material = _server_client_material(tmp_path / "tls", connect_host)
    tls_dir = Path(material["ca_file"]).parent
    is_mariadb = image.startswith("mariadb")
    root_pw_var = "MARIADB_ROOT_PASSWORD" if is_mariadb else "MYSQL_ROOT_PASSWORD"
    # The images ship different client/admin binaries: mysql:8.0 has mysql/
    # mysqladmin, mariadb:11 has mariadb/mariadb-admin (no mysqladmin).
    client_bin = "mariadb" if is_mariadb else "mysql"

    created = _docker_run_create(
        [
            "create",
            "--name",
            container_name,
            "--security-opt",
            "apparmor=unconfined",
            "-e",
            f"{root_pw_var}=test",
            "-p",
            publish_spec,
            image,
            "--ssl-ca=/tls/ca.pem",
            "--ssl-cert=/tls/server.pem",
            "--ssl-key=/tls/server-key.pem",
        ],
        timeout=300,
    )
    if created.returncode != 0:
        pytest.skip(f"Failed to create MySQL-family container: {created.stderr}")

    _docker_run_create(["cp", f"{tls_dir}/.", f"{container_name}:/tls/"], timeout=60)
    started = _docker_run_create(["start", container_name], timeout=120)
    if started.returncode != 0:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
        pytest.skip(f"Failed to start MySQL-family container: {started.stderr}")

    max_retries = 180
    for i in range(max_retries):
        ready = _docker_run_create(
            [
                "exec",
                container_name,
                client_bin,
                "-uroot",
                "-ptest",
                "--protocol=TCP",
                "-h127.0.0.1",
                "-e",
                "SELECT 1",
            ],
            timeout=10,
        )
        if ready.returncode == 0 and _tcp_reachable(connect_host, port):
            break
        if i == max_retries - 1:
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
            pytest.skip("MySQL-family container failed to start in time")
        time.sleep(1)

    user_sql = "CREATE USER IF NOT EXISTS 'foghorn_tls'@'%' IDENTIFIED BY 'pw' REQUIRE X509;"
    made_user = _docker_run_create(
        ["exec", container_name, client_bin, "-uroot", "-ptest", "-e", user_sql],
        timeout=30,
    )
    if made_user.returncode != 0:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
        pytest.fail(f"Failed to create X509-required user: {made_user.stderr}")

    try:
        yield {
            "container": container_name,
            "port": port,
            "host": connect_host,
            "image": image,
            "material": material,
        }
    finally:
        try:
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
        except Exception:
            pass


@pytest.fixture
def postgres_tls_container(tmp_path: Path) -> Generator[dict[str, Any], None, None]:
    """Brief: PostgreSQL container with TLS and client-certificate auth.

    Inputs:
      - tmp_path: directory for the fresh CA/server/client material and the
        in-container setup script.

    Outputs:
      - dict with container name, published port, connect host and cert
        material paths; cleanup is handled by the fixture.

    Notes:
      - The container starts once, then a setup script run as the postgres
        user stages CA-signed server material, enables TLS and switches
        pg_hba to ``hostssl ... cert``; a restart activates ssl=on. The
        client certificate CN maps to the ``foghorn-test-client`` role.
    """

    container_name = f"foghorn_test_client_tls_pg_{uuid.uuid4().hex[:12]}"
    port = _free_port()
    remote, connect_host = _docker_daemon_connect_host()
    publish_spec = f"{port}:5432" if remote else f"127.0.0.1:{port}:5432"
    material = _server_client_material(tmp_path / "tls", connect_host)
    tls_dir = Path(material["ca_file"]).parent
    script_path = tmp_path / "pg_setup.sh"
    script_path.write_text(_PG_TLS_SETUP_SCRIPT)

    created = _docker_run_create(
        [
            "create",
            "--name",
            container_name,
            "--security-opt",
            "apparmor=unconfined",
            "-e",
            "POSTGRES_PASSWORD=test",
            "-p",
            publish_spec,
            PG_IMAGE,
            "-c",
            "listen_addresses=*",
        ],
        timeout=300,
    )
    if created.returncode != 0:
        pytest.skip(f"Failed to create PostgreSQL container: {created.stderr}")

    _docker_run_create(["cp", f"{tls_dir}/.", f"{container_name}:/certs/"], timeout=60)
    _docker_run_create(["cp", str(script_path), f"{container_name}:/tmp/pg_setup.sh"], timeout=60)
    started = _docker_run_create(["start", container_name], timeout=120)
    if started.returncode != 0:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
        pytest.skip(f"Failed to start PostgreSQL container: {started.stderr}")

    max_retries = 180
    for i in range(max_retries):
        ping = _docker_run_create(
            ["exec", container_name, "pg_isready", "-h", "localhost", "-U", "postgres"],
            timeout=10,
        )
        if ping.returncode == 0:
            break
        if i == max_retries - 1:
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
            pytest.skip("PostgreSQL container failed to start in time")
        time.sleep(1)

    setup = _docker_run_create(
        ["exec", "-u", "postgres", container_name, "bash", "/tmp/pg_setup.sh"],
        timeout=60,
    )
    if setup.returncode != 0:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
        pytest.fail(f"PostgreSQL TLS setup failed: {setup.stderr}")

    restarted = _docker_run_create(["restart", container_name], timeout=120)
    if restarted.returncode != 0:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
        pytest.skip(f"Failed to restart PostgreSQL container: {restarted.stderr}")

    for i in range(max_retries):
        ping = _docker_run_create(
            ["exec", container_name, "pg_isready", "-h", "localhost"], timeout=10
        )
        if ping.returncode == 0 and _tcp_reachable(connect_host, port):
            break
        if i == max_retries - 1:
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
            pytest.skip("PostgreSQL container failed to become ready after restart")
        time.sleep(1)

    try:
        yield {
            "container": container_name,
            "port": port,
            "host": connect_host,
            "material": material,
        }
    finally:
        try:
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=10)
        except Exception:
            pass


def _mysql_drivers() -> list[Any]:
    """Brief: Collect installed MySQL/MariaDB driver modules.

    Inputs:
      - None.

    Outputs:
      - list: imported driver modules (mariadb and/or mysql.connector);
        skips the test when none is installed.
    """

    drivers = []
    for name in ("mariadb", "mysql.connector"):
        try:
            drivers.append(importlib.import_module(name))
        except ImportError:
            continue
    if not drivers:
        pytest.skip("No MySQL/MariaDB driver installed")
    return drivers


def test_mysql_combined_pem_cert_required_user(mysql_tls_container: dict[str, Any]) -> None:
    """Brief: Combined-PEM client cert authenticates against REQUIRE X509 users.

    Inputs:
      - mysql_tls_container: running MySQL/MariaDB container with TLS and a
        REQUIRE X509 user, for each image parameter.

    Outputs:
      - None; asserts one-sided combined cert_file completes to a TLS-encrypted
        session (Ssl_cipher set) for every installed driver, and that a
        connection without the client certificate is rejected.
    """

    from foghorn.plugins.mysql_tls import build_tls_connect_kwargs, parse_tls_block

    material = mysql_tls_container["material"]
    host = mysql_tls_container["host"]
    port = mysql_tls_container["port"]

    # One-sided combined cert_file: the parser completes key_file itself.
    # verify_identity is off for the MySQL family: mysql-connector-python
    # skips the identity keyword path here (the unit suite covers the flag
    # translation), while Connector/C still hostname-verifies through
    # ssl_verify_cert — the server certificate's SAN covers connect_host.
    tls = parse_tls_block(
        {
            "ca_file": material["ca_file"],
            "cert_file": material["client_combined_file"],
            "verify_identity": False,
        },
        location="server.cache.config.tls",
    )
    assert tls["cert_file"] == tls["key_file"] == material["client_combined_file"]

    for driver_mod in _mysql_drivers():
        kwargs = build_tls_connect_kwargs(tls, driver_mod=driver_mod)
        cn = driver_mod.connect(
            host=host,
            port=port,
            user="foghorn_tls",
            password="pw",
            **kwargs,
        )
        try:
            cur = cn.cursor()
            cur.execute("SHOW SESSION STATUS WHERE Variable_name = 'Ssl_cipher'")
            status = dict(cur.fetchall())
            assert status.get(
                "Ssl_cipher"
            ), f"{driver_mod.__name__}: connected without TLS encryption"
        finally:
            cn.close()

    # Negative control: no client certificate -> the server rejects the user
    # (REQUIRE X509 makes the certificate mandatory).
    tls_nocert = parse_tls_block(
        {"ca_file": material["ca_file"], "verify_identity": False},
        location="server.cache.config.tls",
    )
    error_types = tuple(getattr(mod, "Error", Exception) for mod in _mysql_drivers())
    with pytest.raises(error_types):
        for driver_mod in _mysql_drivers():
            kwargs = build_tls_connect_kwargs(tls_nocert, driver_mod=driver_mod)
            cn = driver_mod.connect(
                host=host,
                port=port,
                user="foghorn_tls",
                password="pw",
                **kwargs,
            )
            cn.close()


def test_postgres_combined_pem_cert_required(postgres_tls_container: dict[str, Any]) -> None:
    """Brief: Combined-PEM client cert authenticates via pg_hba cert method.

    Inputs:
      - postgres_tls_container: running PostgreSQL container with TLS and
        ``hostssl ... cert`` authentication.

    Outputs:
      - None; asserts the one-sided combined cert_file completes, the session
        is TLS-encrypted and authenticated as the certificate's CN role, and
        a connection without the client certificate is rejected.
    """

    from foghorn.plugins.db_drivers import import_postgres_driver
    from foghorn.plugins.postgres_tls import build_tls_connect_kwargs, parse_tls_block

    try:
        driver_mod = import_postgres_driver(consumer_name="client_tls_docker")
    except RuntimeError as exc:
        pytest.skip(str(exc))

    material = postgres_tls_container["material"]
    host = postgres_tls_container["host"]
    port = postgres_tls_container["port"]

    tls = parse_tls_block(
        {"ca_file": material["ca_file"], "cert_file": material["client_combined_file"]},
        location="server.cache.config.tls",
    )
    assert tls["cert_file"] == tls["key_file"] == material["client_combined_file"]

    kwargs = build_tls_connect_kwargs(tls, connect_host=host)
    cn = driver_mod.connect(
        host=host,
        port=port,
        dbname="postgres",
        user="foghorn-test-client",
        **kwargs,
    )
    try:
        cur = cn.cursor()
        cur.execute("SELECT current_user, ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
        user, ssl_active = cur.fetchone()
        assert user == "foghorn-test-client"
        assert ssl_active is True
    finally:
        cn.close()

    # Negative control: no client certificate -> cert auth rejects.
    tls_nocert = parse_tls_block(
        {"ca_file": material["ca_file"]}, location="server.cache.config.tls"
    )
    kwargs_nocert = build_tls_connect_kwargs(tls_nocert, connect_host=host)
    with pytest.raises(getattr(driver_mod, "Error", Exception)):
        cn = driver_mod.connect(
            host=host,
            port=port,
            dbname="postgres",
            user="foghorn-test-client",
            **kwargs_nocert,
        )
        cn.close()
