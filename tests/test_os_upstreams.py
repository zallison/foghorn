"""
Brief: Tests for OS resolver discovery, the upstreams self-loop guard, and
upstreams.use_os_upstreams normalization.

Inputs:
  - Synthetic resolv.conf files; monkeypatched platform/subprocess/discovery
    stubs and getaddrinfo.

Outputs:
  - None; assertions cover parsers, discovery bounds, loop prevention,
    listener-default consistency, and normalize_upstream_config integration.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import subprocess
from pathlib import Path

import pytest

import foghorn.config.config_parser as config_parser
import foghorn.config.os_upstreams as os_upstreams
import foghorn.main_config_helpers as main_config_helpers


@pytest.fixture(autouse=True)
def _clear_bound_socket_registry():
    """Brief: Keep the bound-socket registry isolated between tests.

    Inputs:
      - None.

    Outputs:
      - None; clears the process-wide bound-socket registry before and after
        each test so recorded bind state never leaks across tests.
    """

    from foghorn.servers.listener_identity import clear_listener_bound_sockets

    clear_listener_bound_sockets()
    yield
    clear_listener_bound_sockets()


class _FakeCompleted:
    """Minimal stand-in for subprocess.CompletedProcess."""

    def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


# ---------------------------------------------------------------------------
# resolv.conf parsing
# ---------------------------------------------------------------------------


def _write_resolv_conf(tmp_path: Path, lines: list[str], name: str = "resolv.conf") -> Path:
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_resolv_conf_parsing_order_dedupe_and_comments(tmp_path):
    """Brief: resolv.conf parser keeps order, dedupes and ignores non-nameserver lines.

    Inputs:
      - tmp_path fixture with a synthetic resolv.conf.

    Outputs:
      - None; asserts parsed hosts, dedupe and loopback filtering by default.
    """

    path = _write_resolv_conf(
        tmp_path,
        [
            "# managed by systemd-resolved",
            "; comment form too",
            "nameserver 1.1.1.1",
            "nameserver 9.9.9.9",
            "nameserver 1.1.1.1",
            "nameserver 127.0.0.53",
            "search example.test",
            "options edns0",
            "nameserver",
        ],
    )
    assert os_upstreams.nameservers_from_resolv_conf(path) == ["1.1.1.1", "9.9.9.9"]


def test_resolv_conf_include_loopback_keeps_stub_resolvers(tmp_path):
    """Brief: include_loopback keeps systemd-resolved style stub entries.

    Inputs:
      - tmp_path fixture with loopback nameservers.

    Outputs:
      - None; asserts loopback hosts present only when include_loopback=True.
    """

    path = _write_resolv_conf(
        tmp_path,
        ["nameserver 127.0.0.53", "nameserver ::1", "nameserver 8.8.8.8"],
    )
    assert os_upstreams.nameservers_from_resolv_conf(path, include_loopback=True) == [
        "127.0.0.53",
        "::1",
        "8.8.8.8",
    ]


def test_resolv_conf_unreadable_returns_empty(tmp_path):
    """Brief: Missing resolv.conf yields [] instead of raising.

    Inputs:
      - tmp_path fixture; path that does not exist.

    Outputs:
      - None; asserts [] for unreadable paths.
    """

    missing = tmp_path / "absent.conf"
    assert os_upstreams.nameservers_from_resolv_conf(missing) == []


def test_resolv_conf_read_is_bounded(tmp_path, caplog):
    """Brief: Oversized resolv.conf is truncated with a warning.

    Inputs:
      - tmp_path fixture larger than MAX_RESOLV_CONF_BYTES.

    Outputs:
      - None; asserts the first nameserver still parses and a warning fires.
    """

    padding = "x" * (os_upstreams.MAX_RESOLV_CONF_BYTES + 1000)
    path = tmp_path / "huge.conf"
    path.write_text(f"nameserver 1.1.1.1\n{padding}\n", encoding="utf-8")

    with caplog.at_level(logging.WARNING, logger="foghorn.config.os_upstreams"):
        hosts = os_upstreams.nameservers_from_resolv_conf(path)
    assert hosts == ["1.1.1.1"]
    assert "truncating DNS discovery" in caplog.text


# ---------------------------------------------------------------------------
# scutil parsing
# ---------------------------------------------------------------------------


def test_scutil_parses_and_filters(monkeypatch):
    """Brief: scutil output is parsed, deduped and loopback-filtered.

    Inputs:
      - monkeypatched platform.system=Darwin and subprocess.run fake.

    Outputs:
      - None; asserts host order and include_loopback behavior.
    """

    monkeypatch.setattr("platform.system", lambda: "Darwin")
    stdout = (
        "resolver #1\n"
        "  nameserver[0] : 8.8.8.8\n"
        "  nameserver[1] : 9.9.9.9\n"
        "  nameserver[2] : 127.0.0.1\n"
        "  nameserver[0] : 8.8.8.8\n"
    )
    monkeypatch.setattr("subprocess.run", lambda *a, **k: _FakeCompleted(0, stdout=stdout))

    assert os_upstreams.nameservers_from_macos_scutil() == ["8.8.8.8", "9.9.9.9"]
    assert os_upstreams.nameservers_from_macos_scutil(include_loopback=True) == [
        "8.8.8.8",
        "9.9.9.9",
        "127.0.0.1",
    ]


def test_scutil_failure_modes_return_empty(monkeypatch):
    """Brief: scutil timeouts/failures yield [] without raising.

    Inputs:
      - monkeypatched platform.system=Darwin and failing subprocess.run fakes.

    Outputs:
      - None; asserts [] for TimeoutExpired and nonzero exit codes.
    """

    monkeypatch.setattr("platform.system", lambda: "Darwin")

    def _raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("scutil", 3.0)

    monkeypatch.setattr("subprocess.run", _raise_timeout)
    assert os_upstreams.nameservers_from_macos_scutil() == []

    monkeypatch.setattr("subprocess.run", lambda *a, **k: _FakeCompleted(1, stderr="boom"))
    assert os_upstreams.nameservers_from_macos_scutil() == []


# ---------------------------------------------------------------------------
# discovery dispatch and bounds
# ---------------------------------------------------------------------------


def test_discover_prefers_first_productive_resolv_conf_path(monkeypatch, tmp_path):
    """Brief: Discovery stops at the first resolv.conf path yielding results.

    Inputs:
      - monkeypatched platform.system=Linux and patched _RESOLV_CONF_PATHS.

    Outputs:
      - None; asserts merged order and that later paths are not consulted.
    """

    first = _write_resolv_conf(tmp_path, ["nameserver 1.1.1.1"], name="resolv-first.conf")
    second = _write_resolv_conf(tmp_path, ["nameserver 2.2.2.2"], name="resolv-second.conf")
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr(
        os_upstreams,
        "_RESOLV_CONF_PATHS",
        (str(tmp_path / "missing.conf"), str(first), str(second)),
    )

    assert os_upstreams.discover_os_upstreams(include_loopback=False) == ["1.1.1.1"]
    assert os_upstreams.discover_os_upstreams(include_loopback=True) == ["1.1.1.1"]


def test_discover_caps_resolver_count(monkeypatch, tmp_path, caplog):
    """Brief: More than MAX_UPSTREAM_SERVERS resolvers are capped with a warning.

    Inputs:
      - tmp_path resolv.conf with 40 nameservers; patched search paths.

    Outputs:
      - None; asserts truncation to MAX_UPSTREAM_SERVERS and the warning.
    """

    lines = [f"nameserver 10.0.{i // 250}.{i % 250}" for i in range(40)]
    path = _write_resolv_conf(tmp_path, lines)
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr(os_upstreams, "_RESOLV_CONF_PATHS", (str(path),))

    with caplog.at_level(logging.WARNING, logger="foghorn.config.os_upstreams"):
        hosts = os_upstreams.discover_os_upstreams()
    expected = [f"10.0.{i // 250}.{i % 250}" for i in range(os_upstreams.MAX_UPSTREAM_SERVERS)]
    assert hosts == expected
    assert "using only the first" in caplog.text


# ---------------------------------------------------------------------------
# listener identity derivation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "server_cfg",
    [
        {},
        {"listen": {}},
        {"listen": {"dns": {"host": "10.0.0.5", "port": 5353}}},
        {"listen": {"udp": {"enabled": False}}},
        {"listen": {"udp": {"host": "0.0.0.0", "port": 53}}},
        {"listen": {"dns": {"port": 53}, "udp": {}}},
    ],
)
def test_udp_listener_identities_match_build_listener_configs(server_cfg):
    """Brief: Loop-check listener defaults mirror _build_listener_configs.

    Inputs:
      - Parametrized server.listen shapes.

    Outputs:
      - None; asserts host/port/enabled agree with the canonical listener
        normalization used at startup.
    """

    cfg = {"server": server_cfg}
    identities = os_upstreams._udp_listener_identities(cfg)
    built = main_config_helpers._build_listener_configs(server_cfg=server_cfg)
    udp_cfg = built[1]

    if not bool(udp_cfg.get("enabled", True)):
        assert identities == []
        return

    assert len(identities) == 1
    host, port, _addrs = identities[0]
    assert host == str(udp_cfg.get("host"))
    assert port == int(udp_cfg.get("port"))


# ---------------------------------------------------------------------------
# self-loop guard
# ---------------------------------------------------------------------------


def _cfg_with_udp_listen(host: str | None = None, port: int | None = None) -> dict:
    udp: dict = {}
    if host is not None:
        udp["host"] = host
    if port is not None:
        udp["port"] = port
    return {"server": {"listen": {"udp": udp}}}


def test_loop_guard_allows_default_listen_port():
    """Brief: Default listen (127.0.0.1:5335) does not collide with stub resolvers.

    Inputs:
      - None; default listener identities.

    Outputs:
      - None; asserts no raise for loopback upstreams on the default config.
    """

    os_upstreams.validate_no_self_loop(["127.0.0.53", "127.0.0.1"], {})


def test_loop_guard_rejects_exact_self_match_on_udp_53():
    """Brief: An upstream equal to the UDP/53 listen address is rejected.

    Inputs:
      - None; listen 127.0.0.1:53.

    Outputs:
      - None; asserts ValueError for 127.0.0.1 and tolerance for other
        loopback addresses (127.0.0.53 goes to the system stub, not Foghorn).
    """

    cfg = _cfg_with_udp_listen(host="127.0.0.1", port=53)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["127.0.0.1"], cfg)
    os_upstreams.validate_no_self_loop(["127.0.0.53"], cfg)


def test_loop_guard_rejects_wildcard_bind_over_upstream():
    """Brief: Wildcard UDP/53 binds cover loopback upstreams, not remote ones.

    Inputs:
      - None; listen 0.0.0.0:53 and listen :::53.

    Outputs:
      - None; asserts rejection of loopback upstreams under matching-family
        wildcard binds while public IPv4 stays allowed and cross-family
        upstreams stay allowed.
    """

    cfg_v4 = _cfg_with_udp_listen(host="0.0.0.0", port=53)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["127.0.0.53"], cfg_v4)
    # Remote upstreams never loop through a wildcard bind.
    os_upstreams.validate_no_self_loop(["8.8.8.8"], cfg_v4)

    cfg_v6 = _cfg_with_udp_listen(host="::", port=53)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["::1"], cfg_v6)
    os_upstreams.validate_no_self_loop(["127.0.0.1"], cfg_v6)


def test_loop_guard_wildcard_covers_local_interface_addresses(monkeypatch):
    """Brief: Wildcard UDP/53 binds also reject upstreams on local interfaces.

    Inputs:
      - monkeypatched _local_interface_addresses returning two host IPs.

    Outputs:
      - None; asserts rejection of a local-interface upstream and tolerance
        of remote upstreams.
    """

    monkeypatch.setattr(
        os_upstreams,
        "_local_interface_addresses",
        lambda: {"10.0.0.5", "192.168.1.10"},
    )
    cfg = _cfg_with_udp_listen(host="0.0.0.0", port=53)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["10.0.0.5"], cfg)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["192.168.1.10"], cfg)
    os_upstreams.validate_no_self_loop(["8.8.8.8", "1.1.1.1"], cfg)


def test_loop_guard_rejects_local_interface_match():
    """Brief: An upstream on Foghorn's own listen IP at UDP/53 is rejected.

    Inputs:
      - None; listen 10.0.0.5:53.

    Outputs:
      - None; asserts ValueError for 10.0.0.5 and tolerance for 127.0.0.53.
    """

    cfg = _cfg_with_udp_listen(host="10.0.0.5", port=53)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["10.0.0.5"], cfg)
    os_upstreams.validate_no_self_loop(["127.0.0.53"], cfg)


def test_loop_guard_expands_localhost():
    """Brief: listen host 'localhost' expands to loopback addresses.

    Inputs:
      - None; listen localhost:53.

    Outputs:
      - None; asserts rejection of ::1 and 127.0.0.1, tolerance for 8.8.8.8.
    """

    cfg = _cfg_with_udp_listen(host="localhost", port=53)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["::1"], cfg)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["127.0.0.1"], cfg)
    os_upstreams.validate_no_self_loop(["8.8.8.8"], cfg)


def test_loop_guard_hostname_listen_host_best_effort(monkeypatch):
    """Brief: Hostname listen hosts are resolved best-effort for the loop check.

    Inputs:
      - monkeypatched getaddrinfo returning 10.0.0.5, then raising OSError.

    Outputs:
      - None; asserts rejection when resolution matches an upstream and no
        raise when resolution fails (fail-open on unresolvable hostnames).
    """

    cfg = _cfg_with_udp_listen(host="foghorn.local", port=53)

    monkeypatch.setattr(
        os_upstreams.socket,
        "getaddrinfo",
        lambda host, port, *args, **kwargs: [(2, 1, 17, "", ("10.0.0.5", 0))],
    )
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["10.0.0.5"], cfg)

    def _fail(host, port, *args, **kwargs):
        raise OSError("resolution failed")

    monkeypatch.setattr(os_upstreams.socket, "getaddrinfo", _fail)
    os_upstreams.validate_no_self_loop(["10.0.0.5"], cfg)


def test_loop_guard_ignores_disabled_udp_listener():
    """Brief: A disabled UDP listener cannot receive looped UDP/53 queries.

    Inputs:
      - None; listen udp.enabled=false on port 53.

    Outputs:
      - None; asserts no raise even when the upstream matches the listen host.
    """

    cfg = {"server": {"listen": {"udp": {"enabled": False, "host": "127.0.0.1", "port": 53}}}}
    os_upstreams.validate_no_self_loop(["127.0.0.1"], cfg)


def test_loop_guard_ignores_non_udp_listeners():
    """Brief: TCP/DoT/DoH listeners on port 53 cannot receive UDP/53 queries.

    Inputs:
      - None; tcp enabled on 127.0.0.1:53, udp disabled.

    Outputs:
      - None; asserts no raise for a matching upstream.
    """

    cfg = {
        "server": {
            "listen": {
                "udp": {"enabled": False},
                "tcp": {"enabled": True, "host": "127.0.0.1", "port": 53},
            }
        }
    }
    os_upstreams.validate_no_self_loop(["127.0.0.1"], cfg)


# ---------------------------------------------------------------------------
# normalize_upstream_config integration
# ---------------------------------------------------------------------------


def _patch_discovery(monkeypatch, hosts: list[str]) -> list[dict]:
    calls: list[dict] = []

    def fake_discover(*, include_loopback: bool = True) -> list[str]:
        calls.append({"include_loopback": include_loopback})
        return list(hosts)

    monkeypatch.setattr(config_parser, "discover_os_upstreams", fake_discover)
    return calls


def test_normalize_use_os_builds_udp53_endpoints(monkeypatch):
    """Brief: use_os_upstreams normalizes discovered resolvers to UDP/53 endpoints.

    Inputs:
      - monkeypatched discovery returning two IPv4 resolvers and one IPv6
        resolver in expanded form.

    Outputs:
      - None; asserts endpoint dicts, canonical IPv6 form, timeout passthrough
        and include_loopback=True discovery.
    """

    calls = _patch_discovery(monkeypatch, ["8.8.8.8", "0:0:0:0:0:0:0:1", "::1", "9.9.9.9"])
    cfg = {
        "upstreams": {"use_os_upstreams": True},
        "server": {"resolver": {"timeout_ms": 1500}},
    }
    upstreams, timeout_ms = config_parser.normalize_upstream_config(cfg)

    assert upstreams == [
        {"host": "8.8.8.8", "port": 53, "transport": "udp"},
        {"host": "::1", "port": 53, "transport": "udp"},
        {"host": "9.9.9.9", "port": 53, "transport": "udp"},
    ]
    assert timeout_ms == 1500
    assert calls == [{"include_loopback": True}]


def test_normalize_use_os_rejects_endpoints_and_backup(monkeypatch):
    """Brief: use_os_upstreams is exclusive with endpoints and backup.

    Inputs:
      - monkeypatched discovery; various endpoints/backup combinations.

    Outputs:
      - None; asserts ValueError for non-empty endpoints and backup endpoints,
        and acceptance of absent/empty forms.
    """

    _patch_discovery(monkeypatch, ["8.8.8.8"])

    with pytest.raises(ValueError, match="cannot be combined with upstreams.endpoints"):
        config_parser.normalize_upstream_config(
            {
                "upstreams": {
                    "use_os_upstreams": True,
                    "endpoints": [{"host": "1.1.1.1"}],
                }
            }
        )

    with pytest.raises(ValueError, match="must be a list"):
        config_parser.normalize_upstream_config(
            {"upstreams": {"use_os_upstreams": True, "endpoints": "nope"}}
        )

    with pytest.raises(ValueError, match="cannot be combined with upstreams.backup"):
        config_parser.normalize_upstream_config(
            {
                "upstreams": {
                    "use_os_upstreams": True,
                    "backup": {"endpoints": [{"host": "1.1.1.1"}]},
                }
            }
        )

    with pytest.raises(ValueError, match="cannot be combined with upstreams.backup"):
        config_parser.normalize_upstream_config(
            {"upstreams": {"use_os_upstreams": True, "backup": []}}
        )

    # Empty/absent backup forms stay acceptable (config_dump injects a
    # backup: {endpoints: []} placeholder before normalizing).
    for backup in (None, {}, {"endpoints": []}, {"endpoints": None}):
        upstreams, _timeout = config_parser.normalize_upstream_config(
            {"upstreams": {"use_os_upstreams": True, "backup": backup}}
        )
        assert upstreams == [{"host": "8.8.8.8", "port": 53, "transport": "udp"}]

    # Empty endpoints list is allowed alongside use_os_upstreams.
    upstreams, _timeout = config_parser.normalize_upstream_config(
        {"upstreams": {"use_os_upstreams": True, "endpoints": []}}
    )
    assert upstreams == [{"host": "8.8.8.8", "port": 53, "transport": "udp"}]


def test_normalize_requires_endpoints_or_use_os(monkeypatch):
    """Brief: A missing endpoints list without use_os_upstreams is an error.

    Inputs:
      - monkeypatched discovery (unused); upstreams block without endpoints.

    Outputs:
      - None; asserts the error points at both options.
    """

    _patch_discovery(monkeypatch, ["8.8.8.8"])
    with pytest.raises(ValueError, match="use_os_upstreams"):
        config_parser.normalize_upstream_config({"upstreams": {}})


def test_normalize_use_os_fails_closed_when_no_resolvers(monkeypatch):
    """Brief: Empty or non-IP discovery fails closed with a clear error.

    Inputs:
      - monkeypatched discovery returning [] or only hostnames.

    Outputs:
      - None; asserts ValueError when no usable resolver remains, and that
        non-IP entries are skipped with a warning.
    """

    _patch_discovery(monkeypatch, [])
    with pytest.raises(ValueError, match="no usable OS DNS resolvers"):
        config_parser.normalize_upstream_config({"upstreams": {"use_os_upstreams": True}})

    _patch_discovery(monkeypatch, ["ns1.example.test"])
    with pytest.raises(ValueError, match="no usable OS DNS resolvers"):
        config_parser.normalize_upstream_config({"upstreams": {"use_os_upstreams": True}})


def test_normalize_use_os_skips_non_ip_with_warning(monkeypatch, caplog):
    """Brief: Hostname resolvers are skipped; IP resolvers still used.

    Inputs:
      - monkeypatched discovery returning one hostname and one IP.

    Outputs:
      - None; asserts the warning and the IP-only endpoint list.
    """

    _patch_discovery(monkeypatch, ["ns1.example.test", "8.8.8.8"])
    with caplog.at_level(logging.WARNING, logger="foghorn.config.config_parser"):
        upstreams, _timeout = config_parser.normalize_upstream_config(
            {"upstreams": {"use_os_upstreams": True}}
        )
    assert upstreams == [{"host": "8.8.8.8", "port": 53, "transport": "udp"}]
    assert "skipping non-IP OS nameserver" in caplog.text


def test_normalize_use_os_rejects_self_loop(monkeypatch):
    """Brief: Discovered upstreams that loop into Foghorn's UDP/53 listener error.

    Inputs:
      - monkeypatched discovery returning 127.0.0.1; listen 127.0.0.1:53.

    Outputs:
      - None; asserts ValueError mentioning the loop.
    """

    _patch_discovery(monkeypatch, ["127.0.0.1"])
    cfg = _cfg_with_udp_listen(host="127.0.0.1", port=53)
    cfg["upstreams"] = {"use_os_upstreams": True}
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        config_parser.normalize_upstream_config(cfg)


def test_normalize_use_os_accepts_lenient_bool_strings(monkeypatch):
    """Brief: use_os_upstreams accepts lenient boolean spellings.

    Inputs:
      - monkeypatched discovery; 'true'/'yes'/1 and 'false' flag values.

    Outputs:
      - None; asserts truthy forms use discovery and 'false' needs endpoints.
    """

    _patch_discovery(monkeypatch, ["8.8.8.8"])
    for value in ("true", "yes", "on", 1):
        upstreams, _timeout = config_parser.normalize_upstream_config(
            {"upstreams": {"use_os_upstreams": value}}
        )
        assert upstreams == [{"host": "8.8.8.8", "port": 53, "transport": "udp"}]

    with pytest.raises(ValueError, match="use_os_upstreams"):
        config_parser.normalize_upstream_config({"upstreams": {"use_os_upstreams": "false"}})


def test_normalize_backup_guard_under_use_os(monkeypatch):
    """Brief: Backup normalization independently rejects endpoints under use_os.

    Inputs:
      - None; backup endpoints with use_os_upstreams true and empty backup.

    Outputs:
      - None; asserts ValueError for non-empty backups and [] for empty ones.
    """

    cfg = {
        "upstreams": {
            "use_os_upstreams": True,
            "backup": {"endpoints": [{"host": "8.8.8.8"}]},
        }
    }
    with pytest.raises(ValueError, match="cannot be combined with upstreams.backup"):
        config_parser.normalize_upstream_backup_config(cfg)

    cfg["upstreams"]["backup"] = {"endpoints": []}
    assert config_parser.normalize_upstream_backup_config(cfg) == []


# ---------------------------------------------------------------------------
# schema acceptance
# ---------------------------------------------------------------------------


def test_schema_accepts_use_os_upstreams_without_endpoints():
    """Brief: The generated schema allows use_os_upstreams with no endpoints.

    Inputs:
      - assets/config-schema.json via get_default_schema_path.

    Outputs:
      - None; asserts jsonschema accepts the use_os form and still rejects
        unknown keys under upstreams.
    """

    jsonschema = pytest.importorskip("jsonschema")
    from foghorn.config.config_schema import get_default_schema_path

    schema = json.loads(get_default_schema_path().read_text(encoding="utf-8"))
    jsonschema.validate(
        {"server": {}, "upstreams": {"use_os_upstreams": True}},
        schema,
    )
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(
            {"server": {}, "upstreams": {"use_os_upstream": True}},
            schema,
        )


def test_loop_guard_address_helpers():
    """Brief: Wildcard/address coverage helpers behave per IP family.

    Inputs:
      - None; direct exercise of _address_covers and _resolve_listen_addresses.

    Outputs:
      - None; asserts wildcard coverage, localhost expansion and canonical
        IPv6 handling.
    """

    assert os_upstreams._address_covers("0.0.0.0", ipaddress.ip_address("127.0.0.53")) is True
    assert os_upstreams._address_covers("0.0.0.0", ipaddress.ip_address("::1")) is False
    assert os_upstreams._address_covers("::", ipaddress.ip_address("::1")) is True
    assert os_upstreams._address_covers("::", ipaddress.ip_address("127.0.0.1")) is False
    assert os_upstreams._address_covers("10.0.0.5", ipaddress.ip_address("10.0.0.5")) is True
    assert os_upstreams._address_covers("10.0.0.5", ipaddress.ip_address("10.0.0.6")) is False

    # Wildcards cover remote addresses only when enumerated as local.
    remote = ipaddress.ip_address("8.8.8.8")
    assert os_upstreams._address_covers("0.0.0.0", remote) is False
    assert os_upstreams._address_covers("0.0.0.0", remote, {"8.8.8.8"}) is True

    assert os_upstreams._resolve_listen_addresses("localhost") == {"127.0.0.1", "::1"}
    assert os_upstreams._resolve_listen_addresses("0:0:0:0:0:0:0:1") == {"::1"}
    assert os_upstreams._resolve_listen_addresses("") == set()

    local = os_upstreams._local_interface_addresses()
    assert isinstance(local, set)
    for addr in local:
        ipaddress.ip_address(addr)  # Canonical IP strings only.


# ---------------------------------------------------------------------------
# per-upstream local probe
# ---------------------------------------------------------------------------


def _patch_probe_socket(monkeypatch, *, source_for, fail_connect=False, record=None):
    """Brief: Replace socket.socket with a fake probe-socket factory.

    Inputs:
      - monkeypatch: patch target.
      - source_for: callable (dest_ip) -> source_ip reported by getsockname.
      - fail_connect: when True, connect() raises OSError.
      - record: optional list collecting the socket families constructed.

    Outputs:
      - None; patches os_upstreams.socket.socket for the test duration.
    """

    class FakeSocket:
        def __init__(self, family, sock_type):
            self.family = family
            self.sock_type = sock_type
            if record is not None:
                record.append(family)
            self._dest = None

        def connect(self, addr):
            if fail_connect:
                raise OSError("no route to host")
            self._dest = addr[0]

        def getsockname(self):
            if self._dest is None:
                raise OSError("not connected")
            return (source_for(self._dest), 0)

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    monkeypatch.setattr(os_upstreams.socket, "socket", FakeSocket)


def test_probe_marks_local_targets_and_remote_targets(monkeypatch):
    """Brief: The connect trick reports local targets and remote targets.

    Inputs:
      - monkeypatched fake probe sockets whose source equals the destination
        (kernel loops locally) or a fixed egress address.

    Outputs:
      - None; asserts True when the source equals the target (local) and
        False otherwise (remote), with AF_INET family selection.
    """

    families: list = []
    _patch_probe_socket(
        monkeypatch,
        source_for=lambda dest: dest,
        record=families,
    )
    assert os_upstreams._is_local_upstream(ipaddress.ip_address("10.0.0.5")) is True
    assert os_upstreams._is_local_upstream(ipaddress.ip_address("127.0.0.53")) is True
    assert families == [os_upstreams.socket.AF_INET, os_upstreams.socket.AF_INET]

    _patch_probe_socket(
        monkeypatch,
        source_for=lambda dest: "192.168.1.10",
        record=families,
    )
    assert os_upstreams._is_local_upstream(ipaddress.ip_address("8.8.8.8")) is False


def test_probe_failure_and_unspecified_targets(monkeypatch):
    """Brief: Unprobeable and unspecified targets are never local.

    Inputs:
      - monkeypatched fake probe sockets that raise on connect; unspecified
        targets short-circuit before any socket is created.

    Outputs:
      - None; asserts False for connect failures and for 0.0.0.0/:: without
        constructing a socket.
    """

    families: list = []
    _patch_probe_socket(
        monkeypatch, source_for=lambda dest: dest, fail_connect=True, record=families
    )
    assert os_upstreams._is_local_upstream(ipaddress.ip_address("10.0.0.5")) is False
    assert families == [os_upstreams.socket.AF_INET]

    families.clear()
    assert os_upstreams._is_local_upstream(ipaddress.ip_address("0.0.0.0")) is False
    assert os_upstreams._is_local_upstream(ipaddress.ip_address("::")) is False
    assert families == []  # Unspecified addresses never reach the probe.


def test_probe_uses_ipv6_family_for_v6_targets(monkeypatch):
    """Brief: IPv6 targets probe through an AF_INET6 socket.

    Inputs:
      - monkeypatched fake probe sockets recording constructed families.

    Outputs:
      - None; asserts AF_INET6 selection and a local source match.
    """

    families: list = []
    _patch_probe_socket(
        monkeypatch,
        source_for=lambda dest: dest,
        record=families,
    )
    assert os_upstreams._is_local_upstream(ipaddress.ip_address("2001:db8::1")) is True
    assert families == [os_upstreams.socket.AF_INET6]


# ---------------------------------------------------------------------------
# post-bind bound-address comparison
# ---------------------------------------------------------------------------


def test_validate_bound_rejects_wildcard_over_loopback_upstream():
    """Brief: Wildcard UDP/53 binds reject loopback upstreams deterministically.

    Inputs:
      - None; bound sockets 0.0.0.0:53 and :::53 with loopback upstreams.

    Outputs:
      - None; asserts ValueError for matching-family loopback upstreams while
        cross-family and remote upstreams stay allowed.
    """

    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_bound_no_self_loop(["127.0.0.1"], "0.0.0.0", 53)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_bound_no_self_loop(["127.0.0.53"], "0.0.0.0", 53)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_bound_no_self_loop(["::1"], "::", 53)

    # Cross-family upstreams never loop through a wildcard bind.
    os_upstreams.validate_bound_no_self_loop(["8.8.8.8"], "::", 53)
    os_upstreams.validate_bound_no_self_loop(["::1"], "0.0.0.0", 53)
    # Unspecified "upstreams" are not real resolvers and stay allowed.
    os_upstreams.validate_bound_no_self_loop(["0.0.0.0"], "0.0.0.0", 53)


def test_validate_bound_exact_match_and_port_semantics():
    """Brief: Exact binds match only their own address; non-53 ports never loop.

    Inputs:
      - None; bound 10.0.0.5:53 with various upstreams.

    Outputs:
      - None; asserts ValueError for the exact address and tolerance for
        other addresses (including loopback stubs), and no check at all on
        non-53 bound ports.
    """

    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_bound_no_self_loop(["10.0.0.5"], "10.0.0.5", 53)
    os_upstreams.validate_bound_no_self_loop(["127.0.0.53"], "10.0.0.5", 53)
    os_upstreams.validate_bound_no_self_loop(["8.8.8.8"], "10.0.0.5", 53)

    # A non-53 bound port cannot receive UDP/53 upstream queries.
    os_upstreams.validate_bound_no_self_loop(["127.0.0.1"], "0.0.0.0", 5353)


def test_validate_bound_probe_decides_wildcard_non_loopback(monkeypatch):
    """Brief: Wildcard non-loopback coverage uses the per-upstream probe.

    Inputs:
      - monkeypatched _is_local_upstream answering only for 10.0.0.5.

    Outputs:
      - None; asserts rejection of the local upstream, tolerance of remote
        ones, and that each upstream is probed exactly once.
    """

    calls: list[str] = []

    def fake_probe(target):
        calls.append(str(target))
        return str(target) == "10.0.0.5"

    monkeypatch.setattr(os_upstreams, "_is_local_upstream", fake_probe)

    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_bound_no_self_loop(["10.0.0.5"], "0.0.0.0", 53)
    os_upstreams.validate_bound_no_self_loop(["8.8.8.8"], "0.0.0.0", 53)
    assert calls == ["10.0.0.5", "8.8.8.8"]


def test_address_covers_probe_mode_caches_results(monkeypatch):
    """Brief: Probe-mode coverage caches per-target results.

    Inputs:
      - monkeypatched _is_local_upstream counting calls; a shared cache dict.

    Outputs:
      - None; asserts the probe runs once per unique target even when the
        same target is checked repeatedly.
    """

    calls: list[str] = []

    def fake_probe(target):
        calls.append(str(target))
        return True

    monkeypatch.setattr(os_upstreams, "_is_local_upstream", fake_probe)

    cache: dict[str, bool] = {}
    target = ipaddress.ip_address("10.0.0.5")
    covered = os_upstreams._address_covers("0.0.0.0", target, probe_local=True, probe_cache=cache)
    assert covered is True
    covered = os_upstreams._address_covers("0.0.0.0", target, probe_local=True, probe_cache=cache)
    assert covered is True
    assert calls == ["10.0.0.5"]

    # Without a cache each check probes again.
    assert os_upstreams._address_covers("0.0.0.0", target, probe_local=True) is True
    assert calls == ["10.0.0.5", "10.0.0.5"]


# ---------------------------------------------------------------------------
# recorded bind state (reload-time precedence)
# ---------------------------------------------------------------------------


def test_static_check_prefers_recorded_bound_socket():
    """Brief: A recorded UDP bind overrides config-derived listener identity.

    Inputs:
      - None; listener_identity registry set to various bound sockets while
        cfg declares different listen settings.

    Outputs:
      - None; asserts the recorded bind decides: an exact loopback match on
        the recorded 0.0.0.0:53 rejects even when cfg says 127.0.0.1:5354,
        and a recorded non-53 bind silences a cfg port-53 listener.
    """

    from foghorn.servers.listener_identity import set_listener_bound_socket

    # Recorded 0.0.0.0:53 covers loopback even though cfg says 127.0.0.1:5354.
    set_listener_bound_socket("udp", "0.0.0.0", 53)
    cfg = _cfg_with_udp_listen(host="127.0.0.1", port=5354)
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["127.0.0.1"], cfg)

    # Recorded non-53 bind: no UDP/53 listener exists, even though cfg
    # declares 0.0.0.0:53 (which config-derived identity would flag).
    set_listener_bound_socket("udp", "0.0.0.0", 5353)
    cfg53 = _cfg_with_udp_listen(host="0.0.0.0", port=53)
    os_upstreams.validate_no_self_loop(["127.0.0.1"], cfg53)


def test_static_check_recorded_wildcard_uses_probe(monkeypatch):
    """Brief: Recorded wildcard binds decide non-loopback upstreams via probe.

    Inputs:
      - monkeypatched _is_local_upstream; recorded 0.0.0.0:53 bind.

    Outputs:
      - None; asserts rejection of the probed-local upstream and tolerance
        of remote upstreams, independent of the cfg listen section.
    """

    from foghorn.servers.listener_identity import set_listener_bound_socket

    set_listener_bound_socket("udp", "0.0.0.0", 53)
    cfg = _cfg_with_udp_listen(host="127.0.0.1", port=5354)
    monkeypatch.setattr(os_upstreams, "_is_local_upstream", lambda t: str(t) == "10.0.0.5")

    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.validate_no_self_loop(["10.0.0.5"], cfg)
    os_upstreams.validate_no_self_loop(["8.8.8.8"], cfg)


# ---------------------------------------------------------------------------
# post-bind gate and upstream extraction
# ---------------------------------------------------------------------------


def test_udp_upstream_hosts_extraction():
    """Brief: Only UDP/53 normalized upstream entries yield hosts.

    Inputs:
      - None; a mixed upstream list (udp/53, missing transport, wrong port,
        wrong transport, empty host, junk entries).

    Outputs:
      - None; asserts the ordered host list and junk tolerance.
    """

    hosts = os_upstreams._udp_upstream_hosts(
        [
            {"host": "1.1.1.1", "port": 53, "transport": "udp"},
            {"host": "2.2.2.2", "port": 53},  # transport defaults to udp
            {"host": "3.3.3.3", "port": 443, "transport": "udp"},  # wrong port
            {"host": "4.4.4.4", "port": 53, "transport": "doh"},  # wrong transport
            {"host": "   "},  # empty host dropped
            "junk",
            None,
        ]
    )
    assert hosts == ["1.1.1.1", "2.2.2.2"]
    assert os_upstreams._udp_upstream_hosts(None) == []
    assert os_upstreams._udp_upstream_hosts("not-a-list") == []


def test_check_bound_upstreams_no_loop_gate_and_errors():
    """Brief: The post-bind check only runs under an active use_os_upstreams.

    Inputs:
      - None; looping upstream list with flag off/on/lenient spellings, a
        non-53 bound port, and a missing upstreams block.

    Outputs:
      - None; asserts no raise when gated off or non-53, and ValueError with
        the loop message when gated on.
    """

    upstreams = [
        {"host": "127.0.0.1", "port": 53, "transport": "udp"},
        {"host": "8.8.8.8", "port": 53, "transport": "udp"},
    ]

    # Gate off: a looping bind is not checked.
    os_upstreams.check_bound_upstreams_no_loop(
        cfg={"upstreams": {"use_os_upstreams": False}},
        upstreams=upstreams,
        bound_host="0.0.0.0",
        bound_port=53,
    )

    # Gate on: the loopback upstream under a wildcard/53 bind raises.
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.check_bound_upstreams_no_loop(
            cfg={"upstreams": {"use_os_upstreams": True}},
            upstreams=upstreams,
            bound_host="0.0.0.0",
            bound_port=53,
        )

    # Lenient boolean spellings activate the gate.
    with pytest.raises(ValueError, match="loop back into Foghorn"):
        os_upstreams.check_bound_upstreams_no_loop(
            cfg={"upstreams": {"use_os_upstreams": "yes"}},
            upstreams=upstreams,
            bound_host="0.0.0.0",
            bound_port=53,
        )

    # Non-53 bound port: skip.
    os_upstreams.check_bound_upstreams_no_loop(
        cfg={"upstreams": {"use_os_upstreams": True}},
        upstreams=upstreams,
        bound_host="0.0.0.0",
        bound_port=5353,
    )

    # Missing/invalid upstreams block: no-op.
    os_upstreams.check_bound_upstreams_no_loop(
        cfg={},
        upstreams=upstreams,
        bound_host="0.0.0.0",
        bound_port=53,
    )
    os_upstreams.check_bound_upstreams_no_loop(
        cfg={"upstreams": []},
        upstreams=upstreams,
        bound_host="0.0.0.0",
        bound_port=53,
    )


# ---------------------------------------------------------------------------
# main() startup wiring
# ---------------------------------------------------------------------------


def _run_main_with_use_os(
    monkeypatch,
    yaml_data,
    bound_address,
    discovery_hosts,
    local_interface_addrs,
    probe_local,
):
    """Brief: Run main() with a stubbed UDP listener and patched discovery.

    Inputs:
      - monkeypatch: patch fixtures.
      - yaml_data: serve configuration YAML text.
      - bound_address: the stub handle's bound_address value (or None).
      - discovery_hosts: patched OS resolver discovery result.
      - local_interface_addrs: patched _local_interface_addresses result.
      - probe_local: patched _is_local_upstream callable.

    Outputs:
      - tuple[int, object]: main()'s return code and the stub handle.
    """

    import time
    from unittest import mock

    import foghorn.main as main_mod
    from foghorn.servers import udp_asyncio_server as udp_asyncio_mod

    _patch_discovery(monkeypatch, discovery_hosts)
    monkeypatch.setattr(
        os_upstreams, "_local_interface_addresses", lambda: set(local_interface_addrs)
    )
    monkeypatch.setattr(os_upstreams, "_is_local_upstream", probe_local)

    class DummyThread:
        def is_alive(self) -> bool:
            return False

        def join(self, timeout=None):
            return None

    class StubHandle:
        def __init__(self) -> None:
            self.thread = DummyThread()
            self.bound_address = bound_address
            self.stopped: list[bool] = []

        def stop(self) -> None:
            self.stopped.append(True)

    handle = StubHandle()
    monkeypatch.setattr(
        udp_asyncio_mod,
        "start_udp_asyncio_threaded",
        lambda *args, **kwargs: handle,
    )
    monkeypatch.setattr(main_mod, "init_logging", lambda cfg: None)
    monkeypatch.setattr(
        time,
        "sleep",
        lambda _seconds: (_ for _ in ()).throw(KeyboardInterrupt),
    )

    with mock.patch("builtins.open", mock.mock_open(read_data=yaml_data)):
        rc = main_mod.main(["--config", "conf.yaml"])
    return rc, handle


def test_main_refuses_start_when_bound_socket_loops(monkeypatch):
    """Brief: main() aborts when the bound UDP/53 socket covers an upstream.

    Inputs:
      - listen 0.0.0.0:53 with use_os_upstreams; discovery returns 10.0.0.5;
        pre-bind enumeration misses it, but the post-bind probe reports it
        local; the stub listener bound 0.0.0.0:53.

    Outputs:
      - None; asserts rc 1 (loop caught post-bind, not pre-bind), the stub
        listener was stopped, and the bound socket was recorded.
    """

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 0.0.0.0\n"
        "      port: 53\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 777\n"
        "upstreams:\n"
        "  use_os_upstreams: true\n"
        "plugins: []\n"
    )

    rc, handle = _run_main_with_use_os(
        monkeypatch,
        yaml_data,
        bound_address=("0.0.0.0", 53),
        discovery_hosts=["10.0.0.5"],
        local_interface_addrs=set(),  # enumeration misses the interface
        probe_local=lambda t: str(t) == "10.0.0.5",  # probe catches it
    )

    assert rc == 1
    assert handle.stopped == [True]  # the just-bound listener was stopped
    assert handle.bound_address == ("0.0.0.0", 53)

    from foghorn.servers.listener_identity import get_listener_bound_socket

    assert get_listener_bound_socket("udp") == ("0.0.0.0", 53)


def test_main_starts_when_bound_socket_does_not_loop(monkeypatch):
    """Brief: main() proceeds when the bound socket does not cover upstreams.

    Inputs:
      - listen 127.0.0.1:5354 with use_os_upstreams; discovery returns a
        remote resolver; the stub listener bound 127.0.0.1:5354.

    Outputs:
      - None; asserts rc 0 via the keepalive KeyboardInterrupt and that the
        real bind state was recorded for reload-time checks.
    """

    yaml_data = (
        "server:\n"
        "  listen:\n"
        "    udp:\n"
        "      enabled: true\n"
        "      host: 127.0.0.1\n"
        "      port: 5354\n"
        "  resolver:\n"
        "    mode: forward\n"
        "    timeout_ms: 777\n"
        "upstreams:\n"
        "  use_os_upstreams: true\n"
        "plugins: []\n"
    )

    rc, _handle = _run_main_with_use_os(
        monkeypatch,
        yaml_data,
        bound_address=("127.0.0.1", 5354),
        discovery_hosts=["8.8.8.8"],
        local_interface_addrs=set(),
        probe_local=lambda t: False,
    )

    assert rc == 0

    from foghorn.servers.listener_identity import get_listener_bound_socket

    assert get_listener_bound_socket("udp") == ("127.0.0.1", 5354)
