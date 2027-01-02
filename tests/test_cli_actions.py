"""Brief: Tests for foghorn CLI actions (init/status/config/service/reload).

Inputs:
  - tmp_path, monkeypatch, capsys fixtures

Outputs:
  - Assertions covering command dispatch and PID helpers.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from argparse import Namespace
from pathlib import Path

import foghorn.cli_actions as cli
import foghorn.config.os_upstreams as os_upstreams
import foghorn.main as main_mod
from foghorn.stats.meta import FOGHORN_VERSION


def _ns(**kwargs) -> Namespace:
    """Brief: Build a Namespace with CLI defaults.

    Inputs:
      - kwargs: Field overrides.

    Outputs:
      - Namespace.
    """

    base = {
        "action": "serve",
        "config": "config.yaml",
        "subcommand": None,
        "var": [],
        "rebuild": False,
        "config_extras": "error",
        "skip_schema_validation": False,
    }
    base.update(kwargs)
    return Namespace(**base)


def test_expand_legacy_config_flag():
    """Brief: top-level --config PATH expands to serve PATH; argv is pure."""

    argv = ["--config", "a.yaml"]
    assert main_mod._expand_legacy_config_flag(argv) == ["serve", "a.yaml"]
    assert argv == ["--config", "a.yaml"]  # input never mutated
    assert main_mod._expand_legacy_config_flag(["-v", "X=1", "--config", "a.yaml"]) == [
        "serve",
        "a.yaml",
        "-v",
        "X=1",
    ]
    assert main_mod._expand_legacy_config_flag(["serve", "a.yaml"]) == [
        "serve",
        "a.yaml",
    ]
    # An explicit token action is never rewritten to serve.
    assert main_mod._expand_legacy_config_flag(["token", "--config", "a.yaml"]) == [
        "token",
        "--config",
        "a.yaml",
    ]


def test_cli_accepts_config_flag_and_positional():
    """Brief: status/init/config accept --config and bare config paths.

    Inputs:
      - None.

    Outputs:
      - None; asserts resolved args.config for common invocation forms.
    """

    from foghorn.main_config_helpers import (
        _build_main_arg_parser,
        resolve_cli_config_path,
    )

    parser = _build_main_arg_parser()

    def _parse(argv: list[str]) -> object:
        args = parser.parse_args(argv)
        resolve_cli_config_path(args)
        return args

    for argv in (
        ["status", "foo.yaml"],
        ["status", "--config", "foo.yaml"],
        ["status", "-c", "foo.yaml"],
        ["init", "foo.yaml"],
        ["init", "--config", "foo.yaml"],
        ["config", "validate", "foo.yaml"],
        ["config", "validate", "--config", "foo.yaml"],
        ["config", "--config", "foo.yaml", "validate"],
        ["config", "show", "foo.yaml"],
        ["token", "foo.yaml"],
        ["token", "--config", "foo.yaml"],
        ["token", "-c", "foo.yaml"],
    ):
        args = _parse(argv)
        assert args.config == "foo.yaml", argv

    bare = _parse(["status"])
    assert bare.config == "config.yaml"

    bare_token = _parse(["token"])
    assert bare_token.config == "config.yaml"


def test_pid_file_write_read_remove(tmp_path, monkeypatch):
    """Brief: PID helpers round-trip and only remove matching pid."""

    monkeypatch.delenv("FOGHORN_PID_FILE", raising=False)
    pid_path = str(tmp_path / "foghorn.pid")
    monkeypatch.setenv("FOGHORN_PID_FILE", pid_path)

    resolved = cli.resolve_pid_file_path("cfg.yaml")
    assert resolved == os.path.abspath(pid_path)

    cli.write_pid_file(pid_path, pid=12345)
    assert cli.read_pid_file(pid_path) == 12345

    # Wrong pid should not remove.
    cli.remove_pid_file(pid_path, pid=999)
    assert Path(pid_path).is_file()

    cli.remove_pid_file(pid_path, pid=12345)
    assert not Path(pid_path).exists()


def test_cmd_init_creates_config_and_dirs(tmp_path, monkeypatch):
    """Brief: init writes default config and data dirs."""

    monkeypatch.setattr(cli, "discover_system_nameservers", lambda: ["1.1.1.1", "9.9.9.9"])
    cfg = tmp_path / "my-config.yaml"
    rc = cli.cmd_init(_ns(action="init", config=str(cfg)))
    assert rc == 0
    assert cfg.is_file()
    text = cfg.read_text(encoding="utf-8")
    assert "host: 1.1.1.1" in text
    assert "host: 9.9.9.9" in text
    assert "dns.example" not in text
    assert (tmp_path / "data" / "cache").is_dir()
    assert (tmp_path / "data" / "logs").is_dir()

    # Second init is idempotent.
    rc2 = cli.cmd_init(_ns(action="init", config=str(cfg)))
    assert rc2 == 0


def test_nameservers_from_resolv_conf(tmp_path):
    """Brief: resolv.conf parser extracts unique non-loopback nameservers.

    Inputs:
      - tmp_path fixture with a synthetic resolv.conf.

    Outputs:
      - None; asserts order, dedupe, and loopback filtering.
    """

    path = tmp_path / "resolv.conf"
    path.write_text(
        "\n".join(
            [
                "# comment",
                "nameserver 1.1.1.1",
                "nameserver 9.9.9.9",
                "nameserver 127.0.0.1",
                "nameserver ::1",
                "nameserver 1.1.1.1",
                "nameserver fe80::1%eth0",
                "search example.test",
                "",
            ]
        ),
        encoding="utf-8",
    )
    hosts = os_upstreams.nameservers_from_resolv_conf(path)
    assert hosts == ["1.1.1.1", "9.9.9.9", "fe80::1"]


def test_build_default_config_yaml_fallback_and_seed():
    """Brief: default YAML uses discovered hosts or dns.example fallback."""

    seeded = cli.build_default_config_yaml(nameservers=["8.8.8.8", "127.0.0.1"])
    assert "host: 8.8.8.8" in seeded
    assert "127.0.0.1" not in seeded
    assert "seeded from system DNS" in seeded

    fallback = cli.build_default_config_yaml(nameservers=[])
    assert "host: dns.example" in fallback
    assert "placeholder upstream" in fallback


def test_cmd_init_uses_system_dns_placeholder_when_empty(tmp_path, monkeypatch, capsys):
    """Brief: init falls back to dns.example when discovery returns nothing."""

    monkeypatch.setattr(cli, "discover_system_nameservers", lambda: [])
    cfg = tmp_path / "empty-dns.yaml"
    rc = cli.cmd_init(_ns(action="init", config=str(cfg)))
    assert rc == 0
    body = cfg.read_text(encoding="utf-8")
    assert "host: dns.example" in body
    out = capsys.readouterr().out
    assert "No system DNS" in out


def test_cmd_config_validate_ok_and_schema_fail(tmp_path, capsys):
    """Brief: validate returns 1 for schema failure; 1 for missing file."""

    missing = tmp_path / "missing.yaml"
    rc = cli.cmd_config(_ns(action="config", subcommand="validate", config=str(missing)))
    assert rc == 1

    bad = tmp_path / "bad.yaml"
    bad.write_text("server:\n  listen: not-a-mapping\n", encoding="utf-8")
    rc = cli.cmd_config(_ns(action="config", subcommand="validate", config=str(bad)))
    # Schema/validation failure must exit 1.
    assert rc == 1
    err = capsys.readouterr().err
    assert "FAILED" in err

    good = tmp_path / "good.yaml"
    good.write_text(
        "upstreams:\n  endpoints:\n    - host: dns.example\n" "server:\n  listen: {}\n",
        encoding="utf-8",
    )
    rc = cli.cmd_config(_ns(action="config", subcommand="validate", config=str(good)))
    assert rc == 0
    assert "OK" in capsys.readouterr().out


def test_cmd_config_show(tmp_path, capsys):
    """Brief: show prints effective YAML."""

    cfg = tmp_path / "show.yaml"
    cfg.write_text(
        "upstreams:\n  endpoints:\n    - host: dns.example\n" "server:\n  listen: {}\n",
        encoding="utf-8",
    )
    rc = cli.cmd_config(_ns(action="config", subcommand="show", config=str(cfg)))
    assert rc == 0
    out = capsys.readouterr().out
    assert "upstreams:" in out
    assert "server:" in out


def test_cmd_status_not_running(tmp_path, monkeypatch, capsys):
    """Brief: status exits 1 when no PID file."""

    pid_path = tmp_path / "x.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    rc = cli.cmd_status(_ns(action="status", config=str(tmp_path / "c.yaml")))
    assert rc == 1
    assert "not running" in capsys.readouterr().out


def test_cmd_status_running(tmp_path, monkeypatch, capsys):
    """Brief: status exits 0 when PID is live."""

    pid_path = tmp_path / "x.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=os.getpid())
    # Config load will fail; still running.
    rc = cli.cmd_status(_ns(action="status", config=str(tmp_path / "missing.yaml")))
    assert rc == 0
    out = capsys.readouterr().out
    assert "status: running" in out


def test_cmd_status_health_defaults_to_port_5380(tmp_path, monkeypatch, capsys):
    """Brief: status health probe defaults to admin port 5380.

    Inputs:
      - tmp_path / monkeypatch / capsys fixtures.

    Outputs:
      - None; asserts /health URL uses :5380 when config omits port.
    """

    pid_path = tmp_path / "h.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=os.getpid())

    cfg = tmp_path / "health.yaml"
    cfg.write_text(
        "upstreams:\n  endpoints:\n    - host: dns.example\n"
        "server:\n  listen: {}\n  http:\n    enabled: true\n    host: localhost\n",
        encoding="utf-8",
    )

    opened: list[str] = []

    class _Resp:
        def read(self) -> bytes:
            return b'{"status": "ok"}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(url, timeout=2.0, context=None):  # noqa: ARG001
        opened.append(str(url))
        assert context is None
        return _Resp()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    rc = cli.cmd_status(_ns(action="status", config=str(cfg)))
    assert rc == 0
    out = capsys.readouterr().out
    assert "status: running" in out
    assert opened == ["http://localhost:5380/health"]
    assert "5380" in out
    assert "8053" not in out


def test_cmd_status_health_https_skips_tls_verify(tmp_path, monkeypatch, capsys):
    """Brief: HTTPS health probe uses an unverified SSL context.

    Inputs:
      - tmp_path / monkeypatch / capsys fixtures.

    Outputs:
      - None; asserts urlopen receives context with verify disabled.
    """

    pid_path = tmp_path / "tls.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=os.getpid())

    cfg = tmp_path / "tls-health.yaml"
    cfg.write_text(
        "upstreams:\n  endpoints:\n    - host: dns.example\n"
        "server:\n  listen: {}\n  http:\n    enabled: true\n"
        "    host: localhost\n    port: 5380\n    cert_file: /tmp/cert.pem\n",
        encoding="utf-8",
    )

    opened: list[tuple[str, object]] = []

    class _Resp:
        def read(self) -> bytes:
            return b'{"status": "ok"}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(url, timeout=2.0, context=None):  # noqa: ARG001
        opened.append((str(url), context))
        return _Resp()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    rc = cli.cmd_status(_ns(action="status", config=str(cfg)))
    assert rc == 0
    assert len(opened) == 1
    url, context = opened[0]
    assert url == "https://localhost:5380/health"
    assert context is not None
    assert getattr(context, "check_hostname", None) is False
    assert getattr(context, "verify_mode", None) == 0  # ssl.CERT_NONE
    assert "health: ok" in capsys.readouterr().out


def test_cmd_reload_sends_sigusr1(tmp_path, monkeypatch, capsys):
    """Brief: reload reads PID file and sends SIGUSR1."""

    pid_path = tmp_path / "r.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=424242)

    sent: list[tuple[int, int]] = []

    def fake_kill(pid, sig):
        sent.append((pid, sig))

    monkeypatch.setattr(os, "kill", fake_kill)
    rc = cli.cmd_reload(_ns(action="reload", config=str(tmp_path / "c.yaml")))
    assert rc == 0
    assert sent == [(424242, signal.SIGUSR1)]
    assert "SIGUSR1" in capsys.readouterr().out


def test_cmd_service_install_writes_unit(tmp_path, monkeypatch, capsys):
    """Brief: service install writes a systemd unit file."""

    cfg = tmp_path / "svc.yaml"
    cfg.write_text(
        "upstreams:\n  endpoints:\n    - host: dns.example\nserver:\n  listen: {}\n",
        encoding="utf-8",
    )
    unit = tmp_path / "foghorn.service"
    monkeypatch.setenv("FOGHORN_SYSTEMD_UNIT", str(unit))
    monkeypatch.setattr(cli, "_run_systemctl", lambda *a, **k: -1)
    monkeypatch.setattr(cli, "_systemctl_available", lambda: False)

    rc = cli.cmd_service(_ns(action="service", subcommand="install", config=str(cfg)))
    assert rc == 0
    text = unit.read_text(encoding="utf-8")
    assert "ExecStart=" in text
    assert "serve" in text
    assert str(cfg.resolve()) in text


def test_cmd_service_uninstall_removes_unit(tmp_path, monkeypatch, capsys):
    """Brief: service uninstall removes unit file."""

    unit = tmp_path / "foghorn.service"
    unit.write_text("[Unit]\nDescription=x\n", encoding="utf-8")
    monkeypatch.setenv("FOGHORN_SYSTEMD_UNIT", str(unit))
    monkeypatch.setattr(cli, "_run_systemctl", lambda *a, **k: -1)

    rc = cli.cmd_service(_ns(action="service", subcommand="uninstall"))
    assert rc == 0
    assert not unit.exists()


def test_dispatch_routes_actions(tmp_path, monkeypatch):
    """Brief: dispatch_non_serve_action routes and leaves serve as None."""

    assert cli.dispatch_non_serve_action(_ns(action="serve")) is None

    cfg = tmp_path / "d.yaml"
    monkeypatch.setattr(cli, "cmd_init", lambda args: 42)
    assert cli.dispatch_non_serve_action(_ns(action="init", config=str(cfg))) == 42


def test_main_dispatches_init(tmp_path):
    """Brief: main() routes init without starting the server."""

    cfg = tmp_path / "from-main.yaml"
    rc = main_mod.main(["init", str(cfg)])
    assert rc == 0
    assert cfg.is_file()


class _FakeCompleted:
    """Brief: Minimal stand-in for subprocess.CompletedProcess."""

    def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_is_loopback_nameserver_hostname_and_ip_variants():
    """Brief: Loopback detection covers IPs and localhost name forms.

    Inputs:
      - None; exercises _is_loopback_nameserver directly.

    Outputs:
      - None; asserts True for 127.0.0.1/::1/localhost forms and False for
        public IPs and hostnames (ValueError fallback branch).
    """

    assert os_upstreams.is_loopback_nameserver("127.0.0.1") is True
    assert os_upstreams.is_loopback_nameserver("::1") is True
    assert os_upstreams.is_loopback_nameserver(" localhost ") is True
    assert os_upstreams.is_loopback_nameserver("LOCALHOST.") is True
    assert os_upstreams.is_loopback_nameserver("8.8.8.8") is False
    assert os_upstreams.is_loopback_nameserver("ns1.example.test") is False


def test_normalize_nameserver_host_edge_cases():
    """Brief: Normalization drops empties, brackets, zone ids and loopback.

    Inputs:
      - None; exercises _normalize_nameserver_host directly.

    Outputs:
      - None; asserts None for empty/loopback inputs and cleaned hosts
        otherwise.
    """

    assert os_upstreams.normalize_nameserver_host("") is None
    assert os_upstreams.normalize_nameserver_host("   ") is None
    assert os_upstreams.normalize_nameserver_host(None) is None
    assert os_upstreams.normalize_nameserver_host("[2001:db8::1]") == "2001:db8::1"
    assert os_upstreams.normalize_nameserver_host("fe80::1%eth0") == "fe80::1"
    assert os_upstreams.normalize_nameserver_host("127.0.0.53") is None
    assert os_upstreams.normalize_nameserver_host("8.8.8.8") == "8.8.8.8"


def test_nameservers_from_resolv_conf_unreadable(tmp_path):
    """Brief: Unreadable resolv.conf path yields an empty list.

    Inputs:
      - tmp_path fixture; path that does not exist (OSError on read).

    Outputs:
      - None; asserts [] is returned instead of raising.
    """

    missing = tmp_path / "absent-resolv.conf"
    assert os_upstreams.nameservers_from_resolv_conf(missing) == []


def test_nameservers_from_macos_scutil_non_darwin(monkeypatch):
    """Brief: scutil discovery short-circuits off macOS.

    Inputs:
      - monkeypatched platform.system reporting Linux.

    Outputs:
      - None; asserts [] without invoking subprocess.
    """

    monkeypatch.setattr("platform.system", lambda: "Linux")
    assert os_upstreams.nameservers_from_macos_scutil() == []


def test_nameservers_from_macos_scutil_parses_output(monkeypatch):
    """Brief: scutil output is parsed, deduped and loopback-filtered.

    Inputs:
      - monkeypatched platform.system=Darwin and subprocess.run fake.

    Outputs:
      - None; asserts ordered unique non-loopback hosts and the scutil
        invocation shape.
    """

    monkeypatch.setattr("platform.system", lambda: "Darwin")
    calls: list[tuple[list[str], object]] = []

    def fake_run(cmd, **kwargs):
        calls.append(([str(c) for c in cmd], kwargs.get("timeout")))
        return _FakeCompleted(
            0,
            stdout=(
                "  nameserver[0] : 8.8.8.8\n"
                "  nameserver[1] : 9.9.9.9\n"
                "  nameserver[2] : 127.0.0.1\n"
                "  nameserver[0] : 8.8.8.8\n"
            ),
        )

    monkeypatch.setattr("subprocess.run", fake_run)
    hosts = os_upstreams.nameservers_from_macos_scutil()
    assert hosts == ["8.8.8.8", "9.9.9.9"]
    assert calls == [(["scutil", "--dns"], 3.0)]


def test_nameservers_from_macos_scutil_failure_modes(monkeypatch):
    """Brief: scutil failures (OSError/timeout/nonzero/empty) yield [].

    Inputs:
      - monkeypatched platform.system=Darwin and failing subprocess.run fakes.

    Outputs:
      - None; asserts [] for OSError, TimeoutExpired, rc!=0 and empty stdout.
    """

    monkeypatch.setattr("platform.system", lambda: "Darwin")

    def _raise_oserror(*args, **kwargs):
        raise OSError("scutil missing")

    monkeypatch.setattr("subprocess.run", _raise_oserror)
    assert os_upstreams.nameservers_from_macos_scutil() == []

    def _raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("scutil", 3.0)

    monkeypatch.setattr("subprocess.run", _raise_timeout)
    assert os_upstreams.nameservers_from_macos_scutil() == []

    monkeypatch.setattr("subprocess.run", lambda *a, **k: _FakeCompleted(1, stderr="boom"))
    assert os_upstreams.nameservers_from_macos_scutil() == []

    monkeypatch.setattr("subprocess.run", lambda *a, **k: _FakeCompleted(0, ""))
    assert os_upstreams.nameservers_from_macos_scutil() == []


def test_nameservers_from_windows_non_windows_and_import_failure(monkeypatch):
    """Brief: Windows DNS discovery no-ops off Windows; windll import fails.

    Inputs:
      - monkeypatched platform.system for Linux and Windows values.

    Outputs:
      - None; asserts [] both when not on Windows and when the ctypes
        windll import fails (as on Linux).
    """

    monkeypatch.setattr("platform.system", lambda: "Linux")
    assert os_upstreams.nameservers_from_windows() == []

    # platform claims Windows, but `from ctypes import ... windll` fails on
    # Linux, exercising the import-failure guard.
    monkeypatch.setattr("platform.system", lambda: "Windows")
    assert os_upstreams.nameservers_from_windows() == []


def test_discover_system_nameservers_dedupe_and_platform_branches(monkeypatch):
    """Brief: Discovery dedupes across sources and takes Darwin/Windows paths.

    Inputs:
      - monkeypatched platform.system plus scutil/windows/resolv conf stubs.

    Outputs:
      - None; asserts merged unique order, early break after the first
        productive resolv.conf path, and the Windows-only source.
    """

    # Darwin: scutil + resolv.conf overlap; the duplicate is skipped.
    monkeypatch.setattr("platform.system", lambda: "Darwin")
    monkeypatch.setattr(
        "foghorn.config.os_upstreams.nameservers_from_macos_scutil",
        lambda **kwargs: ["1.1.1.1"],
    )
    resolv_calls: list[str] = []

    def fake_resolv(path, **kwargs):
        resolv_calls.append(str(path))
        return ["1.1.1.1", "9.9.9.9"]

    monkeypatch.setattr(
        "foghorn.config.os_upstreams.nameservers_from_resolv_conf", fake_resolv
    )
    assert cli.discover_system_nameservers() == ["1.1.1.1", "9.9.9.9"]
    # Breaks after the first path that produced results.
    assert len(resolv_calls) == 1

    # Windows: only the Windows source contributes.
    monkeypatch.setattr("platform.system", lambda: "Windows")
    monkeypatch.setattr(
        "foghorn.config.os_upstreams.nameservers_from_windows",
        lambda **kwargs: ["10.0.0.1"],
    )
    monkeypatch.setattr(
        "foghorn.config.os_upstreams.nameservers_from_resolv_conf",
        lambda path, **kwargs: [],
    )
    assert cli.discover_system_nameservers() == ["10.0.0.1"]


def test_build_default_config_yaml_discover_when_none(monkeypatch):
    """Brief: build_default_config_yaml discovers nameservers when None.

    Inputs:
      - monkeypatched discover_system_nameservers returning one host.

    Outputs:
      - None; asserts the discovered host is seeded into the YAML.
    """

    monkeypatch.setattr(cli, "discover_system_nameservers", lambda: ["8.8.8.8"])
    text = cli.build_default_config_yaml()
    assert "host: 8.8.8.8" in text
    assert "seeded from system DNS" in text


def test_resolve_pid_file_path_tmp_fallback(tmp_path, monkeypatch):
    """Brief: PID path falls back to /tmp when /run/user is unavailable.

    Inputs:
      - monkeypatched uid with no /run/user directory; no env override.

    Outputs:
      - None; asserts the /tmp default and the config-basename suffix form.
    """

    monkeypatch.delenv("FOGHORN_PID_FILE", raising=False)
    monkeypatch.setattr(os, "getuid", lambda: 999999)

    assert cli.resolve_pid_file_path() == os.path.join("/tmp", "foghorn.pid")
    assert cli.resolve_pid_file_path("my config.yaml") == os.path.join(
        "/tmp", "foghorn-my_config.yaml.pid"
    )


def test_remove_pid_file_edge_cases(tmp_path, monkeypatch):
    """Brief: remove_pid_file tolerates missing/garbage files and unlink errors.

    Inputs:
      - tmp_path fixtures: absent file, garbage content, blank content, and
        a Path.unlink stub raising OSError.

    Outputs:
      - None; asserts no exception propagates and failure paths leave files
        untouched.
    """

    # Missing file: early return.
    cli.remove_pid_file(str(tmp_path / "absent.pid"), pid=1)

    # Garbage content: ValueError branch leaves the file alone.
    garbage = tmp_path / "garbage.pid"
    garbage.write_text("not-a-pid\n", encoding="utf-8")
    cli.remove_pid_file(str(garbage), pid=os.getpid())
    assert garbage.is_file()

    # Blank content: split()[0] IndexError branch.
    blank = tmp_path / "blank.pid"
    blank.write_text("   \n", encoding="utf-8")
    cli.remove_pid_file(str(blank), pid=os.getpid())
    assert blank.is_file()

    # Matching pid but unlink raises: logged, not propagated.
    good = tmp_path / "good.pid"
    good.write_text(f"{os.getpid()}\n", encoding="utf-8")

    def _boom_unlink(self, *args, **kwargs):
        raise OSError("read-only")

    monkeypatch.setattr(Path, "unlink", _boom_unlink)
    cli.remove_pid_file(str(good), pid=os.getpid())
    assert good.is_file()


def test_read_pid_file_empty_and_garbage(tmp_path):
    """Brief: read_pid_file returns None for empty and malformed files.

    Inputs:
      - tmp_path fixtures with an empty file and non-numeric content.

    Outputs:
      - None; asserts None for both (empty-text and ValueError branches).
    """

    empty = tmp_path / "empty.pid"
    empty.write_text("", encoding="utf-8")
    assert cli.read_pid_file(str(empty)) is None

    garbage = tmp_path / "garbage.pid"
    garbage.write_text("abc\n", encoding="utf-8")
    assert cli.read_pid_file(str(garbage)) is None


def test_cmd_init_oserror_returns_1(tmp_path, monkeypatch, capsys):
    """Brief: init reports failure and exits 1 when writing the config fails.

    Inputs:
      - tmp_path config target; Path.write_text stub raising OSError.

    Outputs:
      - None; asserts rc 1 and a failure message on stderr.
    """

    monkeypatch.setattr(cli, "discover_system_nameservers", lambda: [])
    cfg = tmp_path / "init-fail.yaml"

    def _boom_write(self, *args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(Path, "write_text", _boom_write)
    rc = cli.cmd_init(_ns(action="init", config=str(cfg)))
    assert rc == 1
    assert "foghorn init failed" in capsys.readouterr().err


def test_cmd_status_stale_pid_file(tmp_path, monkeypatch, capsys):
    """Brief: status flags a stale PID file when the pid is gone.

    Inputs:
      - PID file with a pid; os.kill stub raising ProcessLookupError.

    Outputs:
      - None; asserts rc 1 and "stale PID file" output.
    """

    pid_path = tmp_path / "stale.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=999999)

    def _gone(_pid, _sig):
        raise ProcessLookupError

    monkeypatch.setattr(os, "kill", _gone)
    rc = cli.cmd_status(_ns(action="status", config=str(tmp_path / "c.yaml")))
    assert rc == 1
    assert "stale PID file" in capsys.readouterr().out


def test_cmd_status_permission_error_counts_as_running(tmp_path, monkeypatch, capsys):
    """Brief: status treats PermissionError on kill as a live process.

    Inputs:
      - PID file with a pid; os.kill stub raising PermissionError.

    Outputs:
      - None; asserts rc 0 and "status: running" output.
    """

    pid_path = tmp_path / "perm.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=4242)

    def _denied(_pid, _sig):
        raise PermissionError

    monkeypatch.setattr(os, "kill", _denied)
    rc = cli.cmd_status(_ns(action="status", config=str(tmp_path / "c.yaml")))
    assert rc == 0
    assert "status: running" in capsys.readouterr().out


def test_cmd_status_probe_oserror_returns_1(tmp_path, monkeypatch, capsys):
    """Brief: status exits 1 when the liveness probe raises a generic OSError.

    Inputs:
      - PID file with a pid; os.kill stub raising OSError.

    Outputs:
      - None; asserts rc 1 and an error-probing message on stdout.
    """

    pid_path = tmp_path / "probe-err.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=4243)

    def _boom(_pid, _sig):
        raise OSError("boom")

    monkeypatch.setattr(os, "kill", _boom)
    rc = cli.cmd_status(_ns(action="status", config=str(tmp_path / "c.yaml")))
    assert rc == 1
    assert "error probing pid" in capsys.readouterr().out


def test_cmd_status_health_unreachable(tmp_path, monkeypatch, capsys):
    """Brief: status reports an unreachable health endpoint but still exits 0.

    Inputs:
      - Valid config with server.http enabled; urlopen stub raising OSError.

    Outputs:
      - None; asserts rc 0 and "health: unreachable" output.
    """

    pid_path = tmp_path / "unreach.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=os.getpid())

    cfg = tmp_path / "unreach.yaml"
    cfg.write_text(
        "upstreams:\n  endpoints:\n    - host: dns.example\n"
        "server:\n  listen: {}\n  http:\n    enabled: true\n"
        "    host: localhost\n",
        encoding="utf-8",
    )

    def _fail(_url, **kwargs):
        raise OSError("connection refused")

    monkeypatch.setattr("urllib.request.urlopen", _fail)
    rc = cli.cmd_status(_ns(action="status", config=str(cfg)))
    assert rc == 0
    assert "health: unreachable" in capsys.readouterr().out


def test_cmd_status_top_level_http_and_webserver_fallback(tmp_path, monkeypatch, capsys):
    """Brief: status finds http/webserver config at the config root.

    Inputs:
      - Two configs with root-level http/webserver sections (schema skipped);
        urlopen stub capturing probe URLs.

    Outputs:
      - None; asserts probes hit :5381 for root http and :5380 for root
        webserver, both exiting 0.
    """

    pid_path = tmp_path / "root-http.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=os.getpid())

    opened: list[str] = []

    class _Resp:
        def read(self) -> bytes:
            return b'{"status": "ok"}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(url, **kwargs):
        opened.append(str(url))
        return _Resp()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    root_http = tmp_path / "root-http.yaml"
    root_http.write_text(
        "upstreams:\n  endpoints:\n    - host: dns.example\n"
        "server:\n  listen: {}\n"
        "http:\n  enabled: true\n  host: localhost\n  port: 5381\n",
        encoding="utf-8",
    )
    rc = cli.cmd_status(_ns(action="status", config=str(root_http), skip_schema_validation=True))
    assert rc == 0
    assert opened == ["http://localhost:5381/health"]
    capsys.readouterr()

    root_web = tmp_path / "root-web.yaml"
    root_web.write_text(
        "upstreams:\n  endpoints:\n    - host: dns.example\n"
        "server:\n  listen: {}\n"
        "webserver:\n  enabled: true\n",
        encoding="utf-8",
    )
    rc = cli.cmd_status(_ns(action="status", config=str(root_web), skip_schema_validation=True))
    assert rc == 0
    assert opened == [
        "http://localhost:5381/health",
        "http://localhost:5380/health",
    ]
    assert "health: ok" in capsys.readouterr().out


def test_cmd_status_admin_http_disabled(tmp_path, monkeypatch, capsys):
    """Brief: status reports admin http disabled when no http section exists.

    Inputs:
      - Valid config without any http/webserver section.

    Outputs:
      - None; asserts rc 0 and "health: admin http disabled" output.
    """

    pid_path = tmp_path / "disabled.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=os.getpid())

    cfg = tmp_path / "disabled.yaml"
    cfg.write_text(
        "upstreams:\n  endpoints:\n    - host: dns.example\n" "server:\n  listen: {}\n",
        encoding="utf-8",
    )
    rc = cli.cmd_status(_ns(action="status", config=str(cfg)))
    assert rc == 0
    assert "health: admin http disabled" in capsys.readouterr().out


def test_cmd_config_requires_subcommand(capsys):
    """Brief: config exits 2 when the subcommand is missing or unknown.

    Inputs:
      - Namespaces with subcommand None, blank and "bogus".

    Outputs:
      - None; asserts rc 2 and a usage message on stderr for each.
    """

    for bad in (None, "   ", "bogus"):
        rc = cli.cmd_config(_ns(action="config", subcommand=bad))
        assert rc == 2
        assert "requires a subcommand" in capsys.readouterr().err


def test_cmd_service_requires_subcommand(capsys):
    """Brief: service exits 2 when the subcommand is missing or unknown.

    Inputs:
      - Namespaces with subcommand None, blank and "bogus".

    Outputs:
      - None; asserts rc 2 and a usage message on stderr for each.
    """

    for bad in (None, "   ", "bogus"):
        rc = cli.cmd_service(_ns(action="service", subcommand=bad))
        assert rc == 2
        assert "requires a subcommand" in capsys.readouterr().err


def test_cmd_config_validate_directory_path(tmp_path, capsys):
    """Brief: validate reports IO failure when the config path is a directory.

    Inputs:
      - tmp_path directory passed as the config file (IsADirectoryError).

    Outputs:
      - None; asserts rc 1 and "cannot read" on stderr.
    """

    rc = cli.cmd_config(_ns(action="config", subcommand="validate", config=str(tmp_path)))
    assert rc == 1
    assert "cannot read" in capsys.readouterr().err


def test_cmd_config_validate_yaml_error(tmp_path, capsys):
    """Brief: validate reports malformed YAML instead of crashing.

    Inputs:
      - tmp_path config with an unclosed flow sequence ("key: [unclosed").

    Outputs:
      - None; asserts rc 1 and "YAML error" on stderr.
    """

    cfg = tmp_path / "bad.yaml"
    cfg.write_text("key: [unclosed\n", encoding="utf-8")
    rc = cli.cmd_config(_ns(action="config", subcommand="validate", config=str(cfg)))
    assert rc == 1
    assert "YAML error" in capsys.readouterr().err


def test_cmd_config_validate_list_root(tmp_path, capsys):
    """Brief: validate rejects a non-mapping YAML root.

    Inputs:
      - tmp_path config whose root is a sequence.

    Outputs:
      - None; asserts rc 1 and "root must be a mapping" on stderr.
    """

    cfg = tmp_path / "list.yaml"
    cfg.write_text("- 1\n- 2\n", encoding="utf-8")
    rc = cli.cmd_config(_ns(action="config", subcommand="validate", config=str(cfg)))
    assert rc == 1
    assert "root must be a mapping" in capsys.readouterr().err


def test_cmd_config_validate_bad_var(tmp_path, capsys):
    """Brief: validate surfaces -v values that lack KEY=YAML form.

    Inputs:
      - Valid mapping config; var=["missing-equals"].

    Outputs:
      - None; asserts rc 1 and "variables" failure on stderr.
    """

    cfg = tmp_path / "ok.yaml"
    cfg.write_text("foo: bar\n", encoding="utf-8")
    rc = cli.cmd_config(
        _ns(
            action="config",
            subcommand="validate",
            config=str(cfg),
            var=["missing-equals"],
        )
    )
    assert rc == 1
    assert "variables" in capsys.readouterr().err


def test_cmd_config_validate_skip_schema(tmp_path, capsys):
    """Brief: validate short-circuits with OK when schema checks are skipped.

    Inputs:
      - Any mapping config with skip_schema_validation=True.

    Outputs:
      - None; asserts rc 0 and "schema skipped" on stdout.
    """

    cfg = tmp_path / "ok.yaml"
    cfg.write_text("foo: bar\n", encoding="utf-8")
    rc = cli.cmd_config(
        _ns(
            action="config",
            subcommand="validate",
            config=str(cfg),
            skip_schema_validation=True,
        )
    )
    assert rc == 0
    assert "schema skipped" in capsys.readouterr().out


def test_cmd_config_show_missing_file(tmp_path, capsys):
    """Brief: show reports failure when the config file cannot be loaded.

    Inputs:
      - Nonexistent config path (parse_config_file raises ValueError).

    Outputs:
      - None; asserts rc 1 and "config show: failed" on stderr.
    """

    rc = cli.cmd_config(
        _ns(
            action="config",
            subcommand="show",
            config=str(tmp_path / "absent.yaml"),
        )
    )
    assert rc == 1
    assert "config show: failed" in capsys.readouterr().err


def test_cmd_config_show_adds_trailing_newline(tmp_path, monkeypatch, capsys):
    """Brief: show terminates dump output with a newline when missing.

    Inputs:
      - Valid minimal config; cli.dump_config_text stub returning text
        without a trailing newline.

    Outputs:
      - None; asserts rc 0 and stdout is exactly "x: 1\\n".
    """

    cfg = tmp_path / "ok.yaml"
    cfg.write_text(
        "upstreams:\n  endpoints:\n    - host: dns.example\n" "server:\n  listen: {}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(cli, "dump_config_text", lambda cfg, **kwargs: "x: 1")
    rc = cli.cmd_config(_ns(action="config", subcommand="show", config=str(cfg)))
    assert rc == 0
    assert capsys.readouterr().out == "x: 1\n"


def test_systemd_unit_path_variants(tmp_path, monkeypatch):
    """Brief: unit path resolves env override, system and user locations.

    Inputs:
      - monkeypatched FOGHORN_SYSTEMD_UNIT and os.geteuid values.

    Outputs:
      - None; asserts the override, /etc/systemd/system and the
        ~/.config/systemd/user forms.
    """

    monkeypatch.delenv("FOGHORN_SYSTEMD_UNIT", raising=False)

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli._systemd_unit_path() == Path("/etc/systemd/system/foghorn.service")

    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cli._systemd_unit_path() == (
        Path.home() / ".config" / "systemd" / "user" / "foghorn.service"
    )

    override = tmp_path / "custom.service"
    monkeypatch.setenv("FOGHORN_SYSTEMD_UNIT", str(override))
    assert cli._systemd_unit_path() == override


def test_resolve_foghorn_executable_branches(tmp_path, monkeypatch):
    """Brief: executable resolution prefers argv0, then PATH, then -m form.

    Inputs:
      - monkeypatched sys.argv and shutil.which (found/None/OSError).

    Outputs:
      - None; asserts the abspath, PATH hit and "-m foghorn.main" fallback.
    """

    # argv0 points at a real non-.py file.
    fake = tmp_path / "fake-foghorn"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setattr(sys, "argv", [str(fake)])
    assert cli._resolve_foghorn_executable() == os.path.abspath(str(fake))

    # argv0 is not a file: fall back to shutil.which.
    monkeypatch.setattr(sys, "argv", ["pytest"])
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/foghorn")
    assert cli._resolve_foghorn_executable() == "/usr/bin/foghorn"

    # which finds nothing: fall back to the interpreter -m form.
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert cli._resolve_foghorn_executable() == f"{sys.executable} -m foghorn.main"

    # which raises OSError: same fallback.
    def _boom(name):
        raise OSError("no PATH")

    monkeypatch.setattr("shutil.which", _boom)
    assert cli._resolve_foghorn_executable() == f"{sys.executable} -m foghorn.main"


def test_cmd_service_install_config_not_found(tmp_path, capsys):
    """Brief: install fails fast when the config file is missing.

    Inputs:
      - Nonexistent config path.

    Outputs:
      - None; asserts rc 1 and "config not found" on stderr.
    """

    rc = cli.cmd_service(
        _ns(
            action="service",
            subcommand="install",
            config=str(tmp_path / "absent.yaml"),
        )
    )
    assert rc == 1
    assert "config not found" in capsys.readouterr().err


def test_cmd_service_install_unit_write_error(tmp_path, monkeypatch, capsys):
    """Brief: install reports failure when the unit file cannot be written.

    Inputs:
      - Existing config; tmp unit path; Path.write_text stub raising OSError.

    Outputs:
      - None; asserts rc 1 and "failed to write unit" on stderr.
    """

    cfg = tmp_path / "svc.yaml"
    cfg.write_text("foo: bar\n", encoding="utf-8")
    unit = tmp_path / "units" / "foghorn.service"
    monkeypatch.setattr(cli, "_systemd_unit_path", lambda: unit)

    def _boom_write(self, *args, **kwargs):
        raise OSError("read-only fs")

    monkeypatch.setattr(Path, "write_text", _boom_write)
    rc = cli.cmd_service(_ns(action="service", subcommand="install", config=str(cfg)))
    assert rc == 1
    assert "failed to write unit" in capsys.readouterr().err


def test_cmd_service_install_with_systemctl(tmp_path, monkeypatch, capsys):
    """Brief: install writes the unit and attempts enable when systemctl exists.

    Inputs:
      - Existing config; tmp unit path; monkeypatched _systemctl_available
        (True), _run_systemctl recorder and os.geteuid (1000).

    Outputs:
      - None; asserts rc 0, "enable attempted" output, unit contents and
        the recorded systemctl invocations with --user scope.
    """

    cfg = tmp_path / "svc.yaml"
    cfg.write_text("foo: bar\n", encoding="utf-8")
    unit = tmp_path / "units" / "foghorn.service"
    monkeypatch.setattr(cli, "_systemd_unit_path", lambda: unit)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli, "_systemctl_available", lambda: True)

    calls: list[tuple[list[str], str]] = []

    def fake_run_systemctl(argv, *, scope=""):
        calls.append((list(argv), scope))
        return 0

    monkeypatch.setattr(cli, "_run_systemctl", fake_run_systemctl)

    rc = cli.cmd_service(_ns(action="service", subcommand="install", config=str(cfg)))
    assert rc == 0
    out = capsys.readouterr().out
    assert "enable attempted" in out
    assert calls == [
        (["daemon-reload"], "--user"),
        (["enable", "--now", "foghorn.service"], "--user"),
    ]
    unit_text = unit.read_text(encoding="utf-8")
    assert "ExecStart=" in unit_text
    assert f"serve {cfg}" in unit_text or f"serve {os.path.abspath(cfg)}" in unit_text
    assert "WantedBy=default.target" in unit_text


def test_cmd_service_install_without_systemctl(tmp_path, monkeypatch, capsys):
    """Brief: install still succeeds (without enable) when systemctl is absent.

    Inputs:
      - Existing config; tmp unit path; monkeypatched _systemctl_available
        (False) and _run_systemctl recorder.

    Outputs:
      - None; asserts rc 0 and "systemctl not available" output.
    """

    cfg = tmp_path / "svc.yaml"
    cfg.write_text("foo: bar\n", encoding="utf-8")
    unit = tmp_path / "units" / "foghorn.service"
    monkeypatch.setattr(cli, "_systemd_unit_path", lambda: unit)
    monkeypatch.setattr(cli, "_systemctl_available", lambda: False)

    calls: list[list[str]] = []
    monkeypatch.setattr(
        cli,
        "_run_systemctl",
        lambda argv, **kwargs: calls.append(list(argv)) or 0,
    )

    rc = cli.cmd_service(_ns(action="service", subcommand="install", config=str(cfg)))
    assert rc == 0
    assert "systemctl not available" in capsys.readouterr().out
    assert calls == [["daemon-reload"], ["enable", "--now", "foghorn.service"]]


def test_cmd_service_uninstall_variants(tmp_path, monkeypatch, capsys):
    """Brief: uninstall handles missing, present and unremovable unit files.

    Inputs:
      - Monkeypatched _systemd_unit_path and _run_systemctl recorder; unit
        file absent, present, and present with Path.unlink raising OSError.

    Outputs:
      - None; asserts rc/messages for each variant.
    """

    calls: list[list[str]] = []
    monkeypatch.setattr(
        cli,
        "_run_systemctl",
        lambda argv, **kwargs: calls.append(list(argv)) or 0,
    )

    # Missing unit file: informational, rc 0.
    absent = tmp_path / "absent.service"
    monkeypatch.setattr(cli, "_systemd_unit_path", lambda: absent)
    rc = cli.cmd_service(_ns(action="service", subcommand="uninstall"))
    assert rc == 0
    out = capsys.readouterr().out
    assert f"No unit file at {absent}" in out
    assert calls[-2:] == [
        ["disable", "--now", "foghorn.service"],
        ["daemon-reload"],
    ]

    # Present unit file: removed, rc 0.
    unit = tmp_path / "foghorn.service"
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(cli, "_systemd_unit_path", lambda: unit)
    rc = cli.cmd_service(_ns(action="service", subcommand="uninstall"))
    assert rc == 0
    assert "Removed systemd unit" in capsys.readouterr().out
    assert not unit.exists()

    # Present unit file but unlink fails: rc 1.
    unit.write_text("[Unit]\n", encoding="utf-8")

    def _boom_unlink(self, *args, **kwargs):
        raise OSError("busy")

    monkeypatch.setattr(Path, "unlink", _boom_unlink)
    rc = cli.cmd_service(_ns(action="service", subcommand="uninstall"))
    assert rc == 1
    assert "failed to remove unit" in capsys.readouterr().err


def test_systemctl_available_branches(monkeypatch):
    """Brief: systemctl availability reflects shutil.which outcomes.

    Inputs:
      - monkeypatched shutil.which returning a path, None, or raising.

    Outputs:
      - None; asserts True/False/False respectively.
    """

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/systemctl")
    assert cli._systemctl_available() is True

    monkeypatch.setattr("shutil.which", lambda name: None)
    assert cli._systemctl_available() is False

    def _boom(name):
        raise OSError("no PATH")

    monkeypatch.setattr("shutil.which", _boom)
    assert cli._systemctl_available() is False


def test_run_systemctl_branches(monkeypatch):
    """Brief: _run_systemctl handles unavailable/success/failure/OS-error.

    Inputs:
      - monkeypatched _systemctl_available and subprocess.run fakes.

    Outputs:
      - None; asserts -1 when unavailable, the scoped command on success,
        the raw nonzero rc, and -1 on OSError.
    """

    monkeypatch.setattr(cli, "_systemctl_available", lambda: False)
    assert cli._run_systemctl(["daemon-reload"]) == -1

    monkeypatch.setattr(cli, "_systemctl_available", lambda: True)

    seen: list[list[str]] = []

    def fake_ok(cmd, **kwargs):
        seen.append([str(c) for c in cmd])
        return _FakeCompleted(0)

    monkeypatch.setattr("subprocess.run", fake_ok)
    assert cli._run_systemctl(["daemon-reload"], scope="--user") == 0
    assert seen == [["systemctl", "--user", "daemon-reload"]]

    monkeypatch.setattr("subprocess.run", lambda cmd, **kwargs: _FakeCompleted(5, stderr="nope"))
    assert cli._run_systemctl(["enable", "foghorn.service"]) == 5

    def _boom(cmd, **kwargs):
        raise OSError("spawn failed")

    monkeypatch.setattr("subprocess.run", _boom)
    assert cli._run_systemctl(["daemon-reload"]) == -1


def test_cmd_reload_no_pid_file(tmp_path, monkeypatch, capsys):
    """Brief: reload fails when no PID file exists.

    Inputs:
      - FOGHORN_PID_FILE pointing at a missing file.

    Outputs:
      - None; asserts rc 1 and "no PID file" on stderr.
    """

    monkeypatch.setenv("FOGHORN_PID_FILE", str(tmp_path / "absent.pid"))
    rc = cli.cmd_reload(_ns(action="reload", config=str(tmp_path / "c.yaml")))
    assert rc == 1
    assert "no PID file" in capsys.readouterr().err


def test_cmd_reload_process_gone(tmp_path, monkeypatch, capsys):
    """Brief: reload fails when the recorded pid no longer exists.

    Inputs:
      - PID file with a pid; os.kill stub raising ProcessLookupError.

    Outputs:
      - None; asserts rc 1 and "not found" on stderr.
    """

    pid_path = tmp_path / "gone.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=4242)

    def _gone(pid, sig):
        raise ProcessLookupError

    monkeypatch.setattr(os, "kill", _gone)
    rc = cli.cmd_reload(_ns(action="reload", config=str(tmp_path / "c.yaml")))
    assert rc == 1
    assert "not found" in capsys.readouterr().err


def test_cmd_reload_permission_denied(tmp_path, monkeypatch, capsys):
    """Brief: reload fails when signaling the pid is not permitted.

    Inputs:
      - PID file with a pid; os.kill stub raising PermissionError.

    Outputs:
      - None; asserts rc 1 and "permission denied" on stderr.
    """

    pid_path = tmp_path / "denied.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=4242)

    def _denied(pid, sig):
        raise PermissionError("operation not permitted")

    monkeypatch.setattr(os, "kill", _denied)
    rc = cli.cmd_reload(_ns(action="reload", config=str(tmp_path / "c.yaml")))
    assert rc == 1
    assert "permission denied" in capsys.readouterr().err


def test_cmd_reload_os_error(tmp_path, monkeypatch, capsys):
    """Brief: reload fails on a generic OSError from os.kill.

    Inputs:
      - PID file with a pid; os.kill stub raising OSError.

    Outputs:
      - None; asserts rc 1 and the error text on stderr.
    """

    pid_path = tmp_path / "oserr.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=4242)

    def _boom(pid, sig):
        raise OSError("bad state")

    monkeypatch.setattr(os, "kill", _boom)
    rc = cli.cmd_reload(_ns(action="reload", config=str(tmp_path / "c.yaml")))
    assert rc == 1
    assert "bad state" in capsys.readouterr().err


def test_cmd_token_prints_token_alone_on_stdout(tmp_path, monkeypatch, capsys):
    """Brief: token prints the handoff token and nothing else on stdout.

    Inputs:
      - FOGHORN_TOKEN_FILE with a token; PID file with a live pid.

    Outputs:
      - None; asserts rc 0, stdout is exactly the token line, stderr empty.
    """

    token_path = tmp_path / "tok"
    token_path.write_text("generated-token-abc", encoding="utf-8")
    monkeypatch.setenv("FOGHORN_TOKEN_FILE", str(token_path))

    pid_path = tmp_path / "live.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=os.getpid())

    rc = cli.cmd_token(_ns(action="token", config=str(tmp_path / "c.yaml")))
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.out == "generated-token-abc\n"
    assert captured.err == ""
    # Reading never deletes the handoff file.
    assert token_path.is_file()


def test_cmd_token_missing_file_exits_1(tmp_path, monkeypatch, capsys):
    """Brief: token exits 1 with guidance when no token file exists.

    Inputs:
      - FOGHORN_TOKEN_FILE pointing at a missing file.

    Outputs:
      - None; asserts rc 1, empty stdout and "unavailable" on stderr.
    """

    monkeypatch.setenv("FOGHORN_TOKEN_FILE", str(tmp_path / "absent.token"))
    monkeypatch.setenv("FOGHORN_PID_FILE", str(tmp_path / "absent.pid"))

    rc = cli.cmd_token(_ns(action="token", config=str(tmp_path / "c.yaml")))
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "unavailable" in captured.err


def test_cmd_token_empty_file_exits_1(tmp_path, monkeypatch, capsys):
    """Brief: token exits 1 when the handoff file is empty."""

    token_path = tmp_path / "empty.token"
    token_path.write_text("   ", encoding="utf-8")
    monkeypatch.setenv("FOGHORN_TOKEN_FILE", str(token_path))
    monkeypatch.setenv("FOGHORN_PID_FILE", str(tmp_path / "absent.pid"))

    rc = cli.cmd_token(_ns(action="token", config=str(tmp_path / "c.yaml")))
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "empty" in captured.err


def test_cmd_token_stale_pid_still_prints(tmp_path, monkeypatch, capsys):
    """Brief: the token file is the source of truth; a stale PID still prints.

    Inputs:
      - Token file present; PID file with a dead pid (os.kill stub raises).

    Outputs:
      - None; asserts rc 0, the token on stdout and "stale" on stderr.
    """

    token_path = tmp_path / "tok"
    token_path.write_text("stale-but-present", encoding="utf-8")
    monkeypatch.setenv("FOGHORN_TOKEN_FILE", str(token_path))

    pid_path = tmp_path / "gone.pid"
    monkeypatch.setenv("FOGHORN_PID_FILE", str(pid_path))
    cli.write_pid_file(str(pid_path), pid=4242)

    def _gone(pid, sig):
        raise ProcessLookupError

    monkeypatch.setattr(os, "kill", _gone)
    rc = cli.cmd_token(_ns(action="token", config=str(tmp_path / "c.yaml")))
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.out == "stale-but-present\n"
    assert "stale" in captured.err


def test_cmd_token_no_pid_file_warns_but_prints(tmp_path, monkeypatch, capsys):
    """Brief: a missing PID file is a stderr note only; the token still prints."""

    token_path = tmp_path / "tok"
    token_path.write_text("no-pid-token", encoding="utf-8")
    monkeypatch.setenv("FOGHORN_TOKEN_FILE", str(token_path))
    monkeypatch.setenv("FOGHORN_PID_FILE", str(tmp_path / "absent.pid"))

    rc = cli.cmd_token(_ns(action="token", config=str(tmp_path / "c.yaml")))
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.out == "no-pid-token\n"
    assert "no PID file" in captured.err


def test_cmd_token_refuses_file_owned_by_another_user(tmp_path, monkeypatch, capsys):
    """Brief: the owner gate refuses a token file owned by a foreign uid.

    Inputs:
      - FOGHORN_TOKEN_FILE with a token owned by the test user; geteuid
        reports a different uid (simulating a non-owner invocation).

    Outputs:
      - None; asserts rc 1, empty stdout (the token never leaks) and a
        refusal naming the ownership on stderr.
    """

    token_path = tmp_path / "tok"
    token_path.write_text("generated-token-abc", encoding="utf-8")
    monkeypatch.setenv("FOGHORN_TOKEN_FILE", str(token_path))
    monkeypatch.setenv("FOGHORN_PID_FILE", str(tmp_path / "absent.pid"))

    owner_uid = os.stat(token_path).st_uid
    monkeypatch.setattr(os, "geteuid", lambda: owner_uid + 1)

    rc = cli.cmd_token(_ns(action="token", config=str(tmp_path / "c.yaml")))
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""  # token must not reach stdout for a non-owner
    assert "refused" in captured.err
    assert "owned by another user" in captured.err
    # Reading never deletes the handoff file, even on refusal.
    assert token_path.is_file()


def test_dispatch_non_serve_action_routes_and_passthrough(monkeypatch):
    """Brief: dispatch routes known actions and returns None otherwise.

    Inputs:
      - Monkeypatched cmd_status/config/service/reload/token returning
        distinct codes; action values including uppercase, unknown, empty
        and None.

    Outputs:
      - None; asserts each action maps to its handler code and that
        serve/unknown/empty/None yield None.
    """

    monkeypatch.setattr(cli, "cmd_status", lambda args: 11)
    monkeypatch.setattr(cli, "cmd_config", lambda args: 12)
    monkeypatch.setattr(cli, "cmd_service", lambda args: 13)
    monkeypatch.setattr(cli, "cmd_reload", lambda args: 14)
    monkeypatch.setattr(cli, "cmd_token", lambda args: 15)

    assert cli.dispatch_non_serve_action(_ns(action="status")) == 11
    assert cli.dispatch_non_serve_action(_ns(action="STATUS")) == 11
    assert cli.dispatch_non_serve_action(_ns(action="config")) == 12
    assert cli.dispatch_non_serve_action(_ns(action="service")) == 13
    assert cli.dispatch_non_serve_action(_ns(action="reload")) == 14
    assert cli.dispatch_non_serve_action(_ns(action="token")) == 15

    assert cli.dispatch_non_serve_action(_ns(action="serve")) is None
    assert cli.dispatch_non_serve_action(_ns(action="bogus")) is None
    assert cli.dispatch_non_serve_action(_ns(action="")) is None
    assert cli.dispatch_non_serve_action(_ns(action=None)) is None


def test_format_version_line():
    """Brief: version banner combines the program name and package version.

    Inputs:
      - None; reads foghorn.stats.meta.FOGHORN_VERSION.

    Outputs:
      - None; asserts the exact "foghorn <version>" string.
    """

    assert cli.format_version_line() == f"foghorn {FOGHORN_VERSION}"
