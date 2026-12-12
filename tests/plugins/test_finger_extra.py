"""Brief: Additional coverage tests for the Finger resolve plugin helpers.

Inputs:
  - None (tmp_path files and monkeypatched helpers; no real passwd or network).

Outputs:
  - None (assertions on parse, path-resolution and pre_resolve guard branches).
"""

from __future__ import annotations

import importlib
import os
from types import SimpleNamespace

import pytest
from dnslib import QTYPE, DNSRecord

from foghorn.plugins.resolve.base import PluginContext

mod = importlib.import_module("foghorn.plugins.resolve.examples.finger")


def _make_txt_query(name: str) -> bytes:
    """Brief: Build a minimal TXT DNS query for name.

    Inputs:
      - name: Domain name to query.

    Outputs:
      - Raw DNS query bytes for Finger.pre_resolve.
    """

    return DNSRecord.question(name, qtype="TXT").pack()


def test_parse_finger_qname_empty_qname_returns_none() -> None:
    """Brief: Empty or None qnames never yield a username.

    Inputs:
      - qname: "", None; labels: ("example", "test").

    Outputs:
      - None (assertions on the returned value).
    """

    assert mod._parse_finger_qname("", ("example", "test")) is None
    assert mod._parse_finger_qname(None, ("example", "test")) is None


def test_parse_finger_qname_empty_labels_returns_none() -> None:
    """Brief: An empty configured domain label tuple matches nothing.

    Inputs:
      - qname: "alice.example"; domain_labels: ().

    Outputs:
      - None (assertions on the returned value).
    """

    assert mod._parse_finger_qname("alice.example", ()) is None


def test_resolve_user_finger_path_keyerror_uses_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A missing passwd entry falls back to /home/<user>/.finger.

    Inputs:
      - username: "ghost"; pwd.getpwnam patched to raise KeyError.

    Outputs:
      - None (assertions on the fallback path).
    """

    def _no_entry(name: str) -> SimpleNamespace:
        raise KeyError(name)

    monkeypatch.setattr(mod.pwd, "getpwnam", _no_entry)
    assert mod._resolve_user_finger_path("ghost") == "/home/ghost/.finger"


def test_resolve_user_finger_path_uses_pw_dir(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A passwd entry's pw_dir is used for the .finger path.

    Inputs:
      - username: "alice"; getpwnam returns pw_dir=/srv/alice.

    Outputs:
      - None (assertions on the resolved path).
    """

    monkeypatch.setattr(
        mod.pwd,
        "getpwnam",
        lambda name: SimpleNamespace(pw_dir="/srv/alice"),
    )
    assert mod._resolve_user_finger_path("alice") == "/srv/alice/.finger"


def test_resolve_user_finger_path_blank_pw_dir_uses_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: An empty pw_dir falls back to the conventional home path.

    Inputs:
      - username: "alice"; getpwnam returns pw_dir="".

    Outputs:
      - None (assertions on the fallback path).
    """

    monkeypatch.setattr(
        mod.pwd,
        "getpwnam",
        lambda name: SimpleNamespace(pw_dir="  "),
    )
    assert mod._resolve_user_finger_path("alice") == "/home/alice/.finger"


def test_normalize_finger_text_empty_returns_empty() -> None:
    """Brief: Empty content normalizes to an empty string.

    Inputs:
      - text: "".

    Outputs:
      - None (assertions on the normalized result).
    """

    assert mod._normalize_finger_text("") == ""


def test_finger_init_invalid_ttl_falls_back_to_default() -> None:
    """Brief: A non-numeric ttl config degrades to the 300s default.

    Inputs:
      - config: domain="example.test", ttl="abc".

    Outputs:
      - None (assertions on the plugin's effective TTL).
    """

    plugin = mod.Finger(domain="example.test", ttl="abc")
    assert plugin._ttl == 300


def test_finger_init_records_location_template() -> None:
    """Brief: A configured location template is stored for path expansion.

    Inputs:
      - config: domain="example.test", location="/data/finger/%u".

    Outputs:
      - None (assertions on the stored template).
    """

    plugin = mod.Finger(domain="example.test", location="/data/finger/%u")
    assert plugin._location_template == "/data/finger/%u"


def test_finger_pre_resolve_nonmatching_qname_returns_none() -> None:
    """Brief: Queries outside the configured domain suffix are ignored.

    Inputs:
      - qname: "alice.other.test"; plugin domain: "example.test".

    Outputs:
      - None (assertions that pre_resolve declines the query).
    """

    plugin = mod.Finger(domain="example.test")
    plugin.setup()
    ctx = PluginContext(client_ip="127.0.0.1")
    assert plugin.pre_resolve("alice.other.test", int(QTYPE.TXT), b"", ctx) is None


def test_finger_pre_resolve_missing_file_returns_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """Brief: A user without a .finger file is declined.

    Inputs:
      - _resolve_user_finger_path patched to a path that does not exist.

    Outputs:
      - None (assertions that pre_resolve declines the query).
    """

    monkeypatch.setattr(
        mod, "_resolve_user_finger_path", lambda u: str(tmp_path / "missing")
    )
    plugin = mod.Finger(domain="example.test")
    plugin.setup()
    ctx = PluginContext(client_ip="127.0.0.1")
    assert (
        plugin.pre_resolve(
            "alice.example.test",
            int(QTYPE.TXT),
            _make_txt_query("alice.example.test"),
            ctx,
        )
        is None
    )


def test_finger_pre_resolve_unreadable_file_returns_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """Brief: An unreadable .finger file is declined, not an error.

    Inputs:
      - tmp_path file with mode 0o000; path helper patched to it.

    Outputs:
      - None (assertions that pre_resolve declines the query).
    """

    finger_path = tmp_path / ".finger"
    finger_path.write_bytes(b"secret info")
    os.chmod(finger_path, 0o000)
    try:
        monkeypatch.setattr(
            mod, "_resolve_user_finger_path", lambda u: str(finger_path)
        )
        plugin = mod.Finger(domain="example.test")
        plugin.setup()
        ctx = PluginContext(client_ip="127.0.0.1")
        assert (
            plugin.pre_resolve(
                "alice.example.test",
                int(QTYPE.TXT),
                _make_txt_query("alice.example.test"),
                ctx,
            )
            is None
        )
    finally:
        os.chmod(finger_path, 0o644)


def test_finger_pre_resolve_empty_content_returns_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """Brief: Empty .finger content falls back to normal resolution.

    Inputs:
      - tmp_path file that is empty; path helper patched to it.

    Outputs:
      - None (assertions that pre_resolve declines the query).
    """

    finger_path = tmp_path / ".finger"
    finger_path.write_bytes(b"")
    monkeypatch.setattr(mod, "_resolve_user_finger_path", lambda u: str(finger_path))
    plugin = mod.Finger(domain="example.test")
    plugin.setup()
    ctx = PluginContext(client_ip="127.0.0.1")
    assert (
        plugin.pre_resolve(
            "alice.example.test",
            int(QTYPE.TXT),
            _make_txt_query("alice.example.test"),
            ctx,
        )
        is None
    )


def test_finger_pre_resolve_uses_location_template(
    tmp_path,
) -> None:
    """Brief: The configured location template replaces %u with the username.

    Inputs:
      - location="/data/%u.finger" with a real file under tmp_path.

    Outputs:
      - None (assertions on the TXT answer served from the template path).
    """

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    finger_path = data_dir / "alice.finger"
    finger_path.write_bytes(b"hello from template")

    plugin = mod.Finger(
        domain="example.test",
        location=str(data_dir / "%u.finger"),
    )
    plugin.setup()
    ctx = PluginContext(client_ip="127.0.0.1")
    qname = "alice.example.test"
    decision = plugin.pre_resolve(qname, int(QTYPE.TXT), _make_txt_query(qname), ctx)
    assert decision is not None
    assert decision.action == "override"
    resp = DNSRecord.parse(decision.response)
    txt_answers = [rr for rr in resp.rr if rr.rtype == QTYPE.TXT]
    assert len(txt_answers) == 1
    assert str(txt_answers[0].rdata).strip('"') == "hello from template"
