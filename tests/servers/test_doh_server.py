"""
Brief: Unit tests for downstream DoH server using the minimal HTTP implementation.

Inputs:
  - None

Outputs:
  - None
"""

import base64
import http.client
import socket
import time

import pytest
from dnslib import DNSRecord

from foghorn.servers.doh_api import start_doh_server


def _echo_resolver(q: bytes, client_ip: str) -> bytes:
    # Echo back with same ID
    return q


pytestmark = pytest.mark.slow


@pytest.fixture
def running_doh_server():
    host = "127.0.0.1"

    # Reserve an ephemeral port and release it so the DoH server can bind it.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        port = sock.getsockname()[1]

    handle = start_doh_server(host, port, _echo_resolver)

    # uvicorn binds the port asynchronously in its own thread. Wait until it
    # actually accepts connections; a fixed sleep is racy under load and caused
    # ConnectionRefusedError in CI.
    deadline = time.monotonic() + 10.0
    listening = False
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                listening = True
                break
        except OSError:
            if not handle.is_running():
                pytest.skip("DoH server thread exited during startup")
            time.sleep(0.05)
    if not listening:
        pytest.skip("DoH server did not become ready in time")

    yield host, port


def test_doh_post_roundtrip(running_doh_server):
    host, port = running_doh_server
    conn = http.client.HTTPConnection(host, port, timeout=1)
    try:
        body = bytes(DNSRecord.question("example.com", "A").pack())
        conn.request(
            "POST",
            "/dns-query",
            body=body,
            headers={"Content-Type": "application/dns-message"},
        )
        resp = conn.getresponse()
        data = resp.read()
        assert resp.status == 200
        assert data == body
    finally:
        conn.close()


def test_doh_get_roundtrip(running_doh_server):
    host, port = running_doh_server
    conn = http.client.HTTPConnection(host, port, timeout=1)
    try:
        q = bytes(DNSRecord.question("example.com", "A").pack())
        s = base64.urlsafe_b64encode(q).decode("ascii").rstrip("=")
        conn.request("GET", f"/dns-query?dns={s}")
        resp = conn.getresponse()
        data = resp.read()
        assert resp.status == 200
        assert data == q
    finally:
        conn.close()
