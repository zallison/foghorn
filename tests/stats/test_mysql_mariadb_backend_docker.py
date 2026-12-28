"""Docker-based integration tests for the MySQL/MariaDB stats/query-log backend.

These tests spin up a real MariaDB container to exercise MySqlStatsStore
against a real server parser. The fake-driver unit tests cannot catch SQL
syntax errors (e.g. reserved-word column names such as ``key``, which MariaDB
rejects unquoted), so this suite is the regression guard for the backend's
schema DDL and counts/query-log SQL.

Marked ``docker``; excluded from the default pytest run. Skipped unless
Docker and a MySQL-family driver are available.
"""

from __future__ import annotations

import importlib
import json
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


# Extend per-test timeout to avoid the global 10s alarm in conftest; container
# pulls/startups on slow machines need generous headroom.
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

    Notes:
      - Heuristic probe on the local host: with a remote daemon the port must
        be free there instead; a collision makes ``docker run`` fail and the
        test skips rather than failing.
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

    Notes:
      - With a remote daemon (tcp:// endpoint) the container publishes on all
        interfaces of the daemon host and the store connects via that host;
        a loopback-only publish there would be unreachable from the test host.
    """
    container_name = "foghorn_test_mariadb_stats"
    image = "mariadb:11"
    port = _free_port()
    remote, connect_host = _docker_daemon_connect_host()
    publish_spec = f"{port}:3306" if remote else f"127.0.0.1:{port}:3306"

    # Some hosts run AppArmor profiles that block AF_UNIX socket creation
    # inside containers entirely; mariadbd then aborts with "UNIX Socket:
    # Permission denied". Running unconfined and speaking TCP only keeps the
    # test working there; the option is a no-op elsewhere.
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

    # Wait for MariaDB to accept TCP connections (up to ~3 minutes).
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


def _make_backend(host: str, port: int):
    """Brief: Construct a MySqlStatsStore against the test container.

    Inputs:
      - host: Host the container's published port is reachable on (127.0.0.1
        for a local daemon, the daemon host for a remote one).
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


def test_backend_schema_and_counts_roundtrip(mariadb_container: dict) -> None:
    """Brief: Schema creation plus counts increment/set/export against real MariaDB.

    Constructing the backend runs ``_ensure_schema``; unquoted reserved-word
    columns (``key``) made that fail at startup on real servers. This asserts
    the counts SQL (INSERT ... ON DUPLICATE KEY UPDATE, SELECT) round-trips.

    Inputs:
      - mariadb_container: Container/port fixture dict.

    Outputs:
      - None; asserts counter values and table presence.
    """
    backend = _make_backend(mariadb_container["host"], mariadb_container["port"])
    try:
        # Construction succeeded => _ensure_schema ran against the real parser.
        assert backend.has_counts() is False

        backend.increment_count("totals", "queries", 1)
        backend.increment_count("totals", "queries", 4)
        backend.set_count("upstreams", "up1", 42)

        assert backend.has_counts() is True
        exported = backend.export_counts()
        assert exported == {
            "totals": {"queries": 5},
            "upstreams": {"up1": 42},
        }
    finally:
        backend.close()


def test_backend_query_log_roundtrip(mariadb_container: dict) -> None:
    """Brief: Query-log insert/select/clear against real MariaDB.

    Exercises the query_log DDL (including indexes), the INSERT path, the
    paginated SELECT with latency filters, and the clear path.

    Inputs:
      - mariadb_container: Container/port fixture dict.

    Outputs:
      - None; asserts totals, item fields and clear counts.
    """
    backend = _make_backend(mariadb_container["host"], mariadb_container["port"])
    try:
        backend.insert_query_log(
            ts=time.time(),
            client_ip="192.0.2.10",
            name="example.com",
            qtype="A",
            upstream_id="up1",
            rcode="NOERROR",
            status="ok",
            error=None,
            first="192.0.2.1",
            result_json=json.dumps({"source": "up1", "answers": []}),
            latency_ms=12.5,
        )

        assert backend.has_query_log() is True

        # Stored names are normalized (no trailing dot); the qname filter
        # normalizes too, so the trailing-dot form matches the stored row.
        page = backend.select_query_log(qname="example.com.")
        assert page["total"] == 1
        item = page["items"][0]
        assert item["qname"] == "example.com"
        assert item["client_ip"] == "192.0.2.10"
        assert item["rcode"] == "NOERROR"
        assert item["latency_ms"] == 12.5
        assert item["result"]["source"] == "up1"

        # Latency bounds: the row matches an inclusive lower bound, not an
        # upper bound below its latency.
        assert backend.select_query_log(min_latency_ms=10.0)["total"] == 1
        assert backend.select_query_log(max_latency_ms=1.0)["total"] == 0

        cleared = backend.clear_query_log()
        assert cleared["deleted"] == 1
        assert backend.select_query_log()["total"] == 0
    finally:
        backend.close()


def test_backend_query_log_clear_qname_filter(mariadb_container: dict) -> None:
    """Brief: Filtered clear with a qname filter against real MariaDB.

    Regression guard: the clear path built its WHERE with the standard
    ESCAPE '\\' literal. MariaDB's default sql_mode reads that backslash as
    escaping the closing quote, leaving the string unterminated (1064 near
    the statement tail), so every clear with a domain filter failed with
    HTTP 500. The backend must omit the ESCAPE clause there, like the
    select path already does.

    Inputs:
      - mariadb_container: Container/port fixture dict.

    Outputs:
      - None; asserts dry-run match counts, deleted counts, subdomain
        matching, and that non-matching rows survive.
    """
    backend = _make_backend(mariadb_container["host"], mariadb_container["port"])
    try:
        for name in ("example.com", "sub.example.com", "notexample.com"):
            backend.insert_query_log(
                ts=time.time(),
                client_ip="192.0.2.10",
                name=name,
                qtype="A",
                upstream_id="up1",
                rcode="NOERROR",
                status="ok",
                error=None,
                first=None,
                result_json="{}",
                latency_ms=1.0,
            )

        # Dry run: the filter matches the exact name plus its subdomain,
        # and deletes nothing.
        dry = backend.clear_query_log(filters={"qname": "example.com"}, dry_run=True)
        assert dry["matched"] == 2
        assert dry["deleted"] == 0

        cleared = backend.clear_query_log(filters={"qname": "example.com"})
        assert cleared["deleted"] == 2

        remaining = backend.select_query_log()
        assert remaining["total"] == 1
        assert remaining["items"][0]["qname"] == "notexample.com"
    finally:
        backend.close()


def test_backend_query_log_qname_subdomain_match(mariadb_container: dict) -> None:
    """Brief: Filtered select/aggregate match name + subdomains on MariaDB.

    The qname filter switched from exact match to escaped-subdomain match
    (name = ? OR name LIKE ? with the ESCAPE clause omitted), so a domain
    filter shows the traffic the top-list counts describe (registrable base
    domain including subdomains). The ".suffix" spelling is an alias for
    the bare name, and %/_ in the filter stay literal. The aggregate path
    must omit the ESCAPE clause here too (MariaDB sql_mode 1064 otherwise).

    Inputs:
      - mariadb_container: Container/port fixture dict.

    Outputs:
      - None; asserts select and aggregate totals for bare, dotted and
        metacharacter filters.
    """
    backend = _make_backend(mariadb_container["host"], mariadb_container["port"])
    try:
        for name in (
            "example.com",
            "www.example.com",
            "deep.sub.example.com",
            "notexample.com",
            "exampleXcom",
        ):
            backend.insert_query_log(
                ts=time.time(),
                client_ip="192.0.2.10",
                name=name,
                qtype="A",
                upstream_id="up1",
                rcode="NOERROR",
                status="ok",
                error=None,
                first=None,
                result_json="{}",
                latency_ms=1.0,
            )

        # Bare name: apex + subdomains, not the lookalikes.
        page = backend.select_query_log(qname="example.com")
        assert page["total"] == 3
        assert {row["qname"] for row in page["items"]} == {
            "example.com",
            "www.example.com",
            "deep.sub.example.com",
        }

        # ".suffix" spelling: alias for the bare name (store-side strip).
        assert backend.select_query_log(qname=".example.com")["total"] == 3
        # Trailing dot: normalized away.
        assert backend.select_query_log(qname="example.com.")["total"] == 3

        # LIKE metacharacters in the filter stay literal: neither "example.co%"
        # nor "example.co_" matches any row ("_" is not a wildcard for any
        # single char, "%" is not "m" or "X").
        assert backend.select_query_log(qname="example.co%")["total"] == 0
        assert backend.select_query_log(qname="example.co_")["total"] == 0

        # Aggregate path: same subdomain semantics, both spellings.
        now = time.time()
        res = backend.aggregate_query_log_counts(
            start_ts=now - 300.0,
            end_ts=now + 300.0,
            interval_seconds=600,
            qname="example.com",
        )
        assert sum(item["count"] for item in res["items"]) == 3

        res_dot = backend.aggregate_query_log_counts(
            start_ts=now - 300.0,
            end_ts=now + 300.0,
            interval_seconds=600,
            qname=".example.com",
        )
        assert sum(item["count"] for item in res_dot["items"]) == 3
    finally:
        backend.close()


def test_backend_query_log_source_filter(mariadb_container: dict) -> None:
    """Brief: source= filter runs against real MariaDB.

    Regression guard: the source predicate is LIKE-based. MySQL/MariaDB
    treat backslash as the default LIKE escape character, and the backend
    omits the ESCAPE clause there — an explicit backslash literal (single or
    doubled) is unparseable by the mariadb connector's client-side
    placeholder counter, which reads a quote adjacent to a backslash as
    escaped and swallows every placeholder after it. Two rows differ only
    by a LIKE metacharacter ('_' vs 'X'); the filter must match exactly one
    row each way, proving the escape is applied ('_' is not a wildcard and
    '%' stays literal).

    Inputs:
      - mariadb_container: Container/port fixture dict.

    Outputs:
      - None; asserts per-source totals.
    """
    backend = _make_backend(mariadb_container["host"], mariadb_container["port"])
    try:
        for source in ("up_1", "upX1"):
            backend.insert_query_log(
                ts=time.time(),
                client_ip="192.0.2.10",
                name="example.com.",
                qtype="A",
                upstream_id=source,
                rcode="NOERROR",
                status="ok",
                error=None,
                first=None,
                result_json=json.dumps({"source": source}),
                latency_ms=5.0,
            )

        # '_' in the filter must stay literal: it matches only the up_1 row,
        # not the upX1 row a wildcard would also match.
        assert backend.select_query_log(source="up_1")["total"] == 1
        assert backend.select_query_log(source="upX1")["total"] == 1
        assert backend.select_query_log(source="up%1")["total"] == 0
        assert backend.select_query_log(source="missing")["total"] == 0
    finally:
        backend.close()


def test_backend_aggregate_dense_buckets(mariadb_container: dict) -> None:
    """Brief: Dense aggregate keeps every bucket against real MariaDB.

    Regression guard for the cursor-reuse bug that made the admin throughput
    chart read zero: the percentile sample fetch re-executed on the cursor
    while the dense bucket rows were still being iterated, which on real
    drivers truncates every bucket after the first. This inserts rows across
    three buckets and asserts all of them survive with counts and percentiles.

    Inputs:
      - mariadb_container: Container/port fixture dict.

    Outputs:
      - None; asserts per-bucket counts, avg/max and percentile fields.
    """
    backend = _make_backend(mariadb_container["host"], mariadb_container["port"])
    try:
        interval = 60
        base = time.time() - 3 * interval
        # Two rows per bucket with known latencies: bucket 0 -> (10, 30),
        # bucket 1 -> (20, 40), bucket 2 -> (15, 35).
        rows = (
            (0, 10.0),
            (5, 30.0),
            (interval + 1, 20.0),
            (interval + 5, 40.0),
            (2 * interval + 1, 15.0),
            (2 * interval + 5, 35.0),
        )
        for offset, latency in rows:
            backend.insert_query_log(
                ts=base + offset,
                client_ip="192.0.2.10",
                name="example.com.",
                qtype="A",
                upstream_id="up1",
                rcode="NOERROR",
                status="ok",
                error=None,
                first=None,
                result_json="{}",
                latency_ms=latency,
            )

        res = backend.aggregate_query_log_counts(
            start_ts=base,
            end_ts=base + 3 * interval,
            interval_seconds=interval,
        )
        items = res["items"]
        assert len(items) == 3

        by_bucket = {i["bucket"]: i for i in items}
        # Every bucket must survive: the bug zeroed all but the first.
        for b in (0, 1, 2):
            assert by_bucket[b]["count"] == 2, f"bucket {b} truncated"
            assert by_bucket[b]["p50_ms"] is not None
            assert by_bucket[b]["p90_ms"] is not None
            assert by_bucket[b]["p99_ms"] is not None

        # Nearest-rank over two sorted samples: p50 = 1st, p90 = p99 = 2nd.
        assert by_bucket[0]["p50_ms"] == 10.0
        assert by_bucket[0]["p90_ms"] == 30.0
        assert by_bucket[1]["p50_ms"] == 20.0
        assert by_bucket[1]["p90_ms"] == 40.0
        assert by_bucket[2]["p50_ms"] == 15.0
        assert by_bucket[2]["p90_ms"] == 35.0
        assert by_bucket[0]["avg_latency_ms"] == 20.0
        assert by_bucket[0]["max_latency_ms"] == 30.0
    finally:
        backend.close()
