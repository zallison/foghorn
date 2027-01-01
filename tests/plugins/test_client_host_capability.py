"""Brief: Tests for the client_host_for_ip capability across plugins.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib
import ipaddress
import threading

from foghorn.plugins.resolve.base import BasePlugin
from foghorn.plugins.resolve.hosts_common import (
    DynamicHostsPlugin,
    ip_to_reverse_owner,
)


def test_base_contract_default_returns_none() -> None:
    """Brief: BasePlugin.client_host_for_ip defaults to None.

    Inputs:
      - None

    Outputs:
      - Asserts the default capability returns None for any IP.
    """

    plugin = BasePlugin(name="base")
    assert plugin.client_host_for_ip("192.168.88.30") is None
    assert plugin.client_host_for_ip("fd00::1") is None


def test_ip_to_reverse_owner_v4() -> None:
    """Brief: ip_to_reverse_owner maps IPv4 to its in-addr.arpa owner.

    Inputs:
      - None

    Outputs:
      - Asserts the expected lowercase reverse owner without trailing dot.
    """

    assert ip_to_reverse_owner("192.168.88.30") == "30.88.168.192.in-addr.arpa"


def test_ip_to_reverse_owner_v6() -> None:
    """Brief: ip_to_reverse_owner maps IPv6 to its ip6.arpa owner.

    Inputs:
      - None

    Outputs:
      - Asserts the owner matches ipaddress.reverse_pointer (lowercased).
    """

    expected = ipaddress.ip_address("fd00::1").reverse_pointer.lower()
    assert ip_to_reverse_owner("fd00::1") == expected
    assert ip_to_reverse_owner("fd00::1").endswith("ip6.arpa")


def test_ip_to_reverse_owner_invalid_returns_none() -> None:
    """Brief: ip_to_reverse_owner returns None for non-IP input.

    Inputs:
      - None

    Outputs:
      - Asserts garbage and empty strings yield None.
    """

    assert ip_to_reverse_owner("not-an-ip") is None
    assert ip_to_reverse_owner("") is None


def test_etc_hosts_client_host(tmp_path) -> None:
    """Brief: EtcHosts.client_host_for_ip resolves hosts-file entries.

    Inputs:
      - tmp_path: temporary hosts file with IPv4 mappings.

    Outputs:
      - Asserts hits return hostnames and misses/invalid input return None.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.etc_hosts")
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("192.168.88.30 lemur.zaa\n192.168.88.31 nfs.zaa\n", encoding="utf-8")

    plugin = mod.EtcHosts(file_paths=[str(hosts_file)], watchdog_enabled=False)
    plugin.setup()

    assert plugin.client_host_for_ip("192.168.88.30") == "lemur.zaa"
    assert plugin.client_host_for_ip("192.168.88.31") == "nfs.zaa"
    assert plugin.client_host_for_ip("192.168.88.99") is None
    assert plugin.client_host_for_ip("not-an-ip") is None


def test_dynamic_hosts_client_host() -> None:
    """Brief: DynamicHostsPlugin.client_host_for_ip reads the reverse map.

    Inputs:
      - None

    Outputs:
      - Asserts reverse-map hits return the hostname; misses/invalid return
        None. Covers the shared base used by Docker/Proxmox/UniFi/K8s.
    """

    plugin = object.__new__(DynamicHostsPlugin)
    plugin._lock = threading.RLock()
    plugin._reverse = {"30.88.168.192.in-addr.arpa": "web.zaa"}

    assert plugin.client_host_for_ip("192.168.88.30") == "web.zaa"
    assert plugin.client_host_for_ip("192.168.88.31") is None
    assert plugin.client_host_for_ip("not-an-ip") is None


def _make_zone_records(tmp_path):
    """Brief: Build a ZoneRecords plugin from a small pipe-format zone file.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - ZoneRecords plugin with auto-PTR synthesis enabled (default).
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records")
    zone_file = tmp_path / "zone.txt"
    zone_file.write_text(
        "\n".join(
            [
                "lemur.zaa|A|300|192.168.88.30",
                "nfs.zaa|A|300|192.168.88.30",
                "host6.zaa|AAAA|300|fd00::1",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    plugin = mod.ZoneRecords(file_paths=[str(zone_file)])
    plugin.setup()
    return plugin


def test_zone_records_client_host_auto_ptr(tmp_path) -> None:
    """Brief: ZoneRecords.client_host_for_ip uses synthesized auto-PTRs.

    Inputs:
      - tmp_path: zone file with A/AAAA records.

    Outputs:
      - Asserts IPv4 and IPv6 hits, multi-PTR deterministic pick, and
        miss/invalid behaviour.
    """

    plugin = _make_zone_records(tmp_path)

    # Two A records pin the same IP; the lexicographically first PTR wins.
    assert plugin.client_host_for_ip("192.168.88.30") == "lemur.zaa"
    assert plugin.client_host_for_ip("fd00::1") == "host6.zaa"
    assert plugin.client_host_for_ip("192.168.88.99") is None
    assert plugin.client_host_for_ip("not-an-ip") is None


def test_zone_records_client_host_busy_lock_skips(tmp_path) -> None:
    """Brief: ZoneRecords.client_host_for_ip skips while the reload lock is held.

    Inputs:
      - tmp_path: zone file with one A record.

    Outputs:
      - Asserts the lookup returns None while another thread holds
        _records_lock, and resolves again after release.
    """

    plugin = _make_zone_records(tmp_path)

    held = threading.Event()
    release = threading.Event()

    def _holder() -> None:
        with plugin._records_lock:
            held.set()
            release.wait(5)

    thread = threading.Thread(target=_holder, daemon=True)
    thread.start()
    assert held.wait(5)

    assert plugin.client_host_for_ip("192.168.88.30") is None

    release.set()
    thread.join(5)
    assert plugin.client_host_for_ip("192.168.88.30") == "lemur.zaa"
