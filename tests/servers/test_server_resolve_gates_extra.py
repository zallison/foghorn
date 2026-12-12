"""Brief: Additional coverage tests for the shared resolve gatekeepers.

Inputs:
  - None (canned requests, wire bytes and handler namespaces; no sockets).

Outputs:
  - None (assertions on early-result rcode names, TSIG context and the
    defensive fallback branches of each gate).
"""

from __future__ import annotations

import base64
from types import SimpleNamespace

import dns.message
from dnslib import QTYPE, RCODE, DNSRecord

from foghorn.servers import tsig_utils
from foghorn.servers.server_resolve_gates import (
    _handle_dns_cookies,
    _handle_local_blocked,
    _handle_refuse_any,
    _handle_tsig,
    _qname_from_req,
)

_VALID_KEY_CONFIG = {
    "name": "test-key.",
    "secret": base64.b64encode(b"k" * 64).decode("ascii"),
    "algorithm": "hmac-sha256",
}


def _edns_query_wire(qname: str = "example.com") -> tuple[bytes, object]:
    """Brief: Build an EDNS(0)-only query wire and its dnslib record.

    Inputs:
      - qname: Question name.

    Outputs:
      - (wire, req): Wire bytes with ARCOUNT=1 and the parsed dnslib record.
    """

    msg = dns.message.make_query(qname, "A")
    msg.use_edns(0, 1232)
    wire = msg.to_wire()
    return wire, DNSRecord.parse(wire)


def _plain_query_wire(qname: str = "example.com") -> tuple[bytes, object]:
    """Brief: Build a plain (no EDNS) query wire and its dnslib record.

    Inputs:
      - qname: Question name.

    Outputs:
      - (wire, req): Wire bytes with ARCOUNT=0 and the parsed record.
    """

    req = DNSRecord.question(qname)
    return req.pack(), req


class _CookiesRaisingHandler:
    """Brief: Handler whose cookie settings all raise on access.

    Inputs:
      - None.

    Outputs:
      - None; property access raises ValueError for the three read settings.
    """

    @property
    def cookies_enabled(self):
        raise ValueError("cookies_enabled boom")

    @property
    def cookies_mode(self):
        raise ValueError("cookies_mode boom")

    @property
    def cookies_lifetime_seconds(self):
        raise ValueError("cookies_lifetime_seconds boom")


class _TsigRaisingHandler:
    """Brief: Handler whose TSIG settings all raise on access.

    Inputs:
      - None.

    Outputs:
      - None; property access raises ValueError for the three read settings.
    """

    @property
    def tsig_enabled(self):
        raise ValueError("tsig_enabled boom")

    @property
    def tsig_mode(self):
        raise ValueError("tsig_mode boom")

    @property
    def tsig_max_fudge_seconds(self):
        raise ValueError("tsig_max_fudge_seconds boom")


class _RefuseAnyRaisingHandler:
    """Brief: Handler whose refuse_any setting raises on access.

    Inputs:
      - None.

    Outputs:
      - None; property access raises ValueError.
    """

    @property
    def refuse_any(self):
        raise ValueError("refuse_any boom")


def test_qname_from_req_handles_missing_questions() -> None:
    """Brief: _qname_from_req returns "" when the request is unusable.

    Inputs:
      - An object without a questions attribute, plus a real parsed record.

    Outputs:
      - None (assertions on the empty-string fallback and the normal value).
    """

    assert _qname_from_req(SimpleNamespace()) == ""
    assert _qname_from_req(DNSRecord.question("Example.COM.")) == "Example.COM"


def test_handle_dns_cookies_setting_failures_use_defaults() -> None:
    """Brief: Raising cookie settings fall back to safe defaults.

    Inputs:
      - Handler whose cookies_enabled/mode/lifetime raise; UDP listener.

    Outputs:
      - None (assertions that the gate returns None for learn mode).
    """

    result = _handle_dns_cookies(
        req=DNSRecord.question("example.com"),
        handler=_CookiesRaisingHandler(),
        client_ip="203.0.113.9",
        listener="udp",
        stats=None,
        t0=None,
    )
    assert result is None


def test_handle_dns_cookies_require_udp_issues_badcookie() -> None:
    """Brief: require_udp on UDP with no client cookie yields BADCOOKIE.

    Inputs:
      - UDP listener; current secret bytes and an old bytearray secret.

    Outputs:
      - None (assertions on the BADCOOKIE reply wire).
    """

    handler = SimpleNamespace(
        cookies_enabled=True,
        cookies_mode="require_udp",
        cookies_secret=b"s" * 32,
        cookies_secret_old=bytearray(b"o" * 32),
        cookies_lifetime_seconds=86400,
    )
    result = _handle_dns_cookies(
        req=DNSRecord.question("example.com"),
        handler=handler,
        client_ip="203.0.113.9",
        listener="udp",
        stats=None,
        t0=None,
    )
    assert result is not None
    assert result.rcode_name == "BADCOOKIE"
    # dnspython folds the EDNS ext_rcode back into the full rcode value.
    resp = dns.message.from_wire(result.wire)
    assert resp.rcode() == 23  # BADCOOKIE


def test_handle_dns_cookies_tcp_listener_passes_through() -> None:
    """Brief: require_udp does not apply on non-UDP listeners.

    Inputs:
      - TCP listener with require_udp configured.

    Outputs:
      - None (assertions that the gate returns None).
    """

    handler = SimpleNamespace(
        cookies_enabled=True,
        cookies_mode="require_udp",
        cookies_secret=b"s" * 32,
    )
    result = _handle_dns_cookies(
        req=DNSRecord.question("example.com"),
        handler=handler,
        client_ip="203.0.113.9",
        listener="tcp",
        stats=None,
        t0=None,
    )
    assert result is None


def test_handle_tsig_setting_failures_disable_tsig() -> None:
    """Brief: Raising TSIG settings fall back to disabled/optional.

    Inputs:
      - Handler whose tsig_enabled/mode/max_fudge raise; UDP listener.

    Outputs:
      - None (assertions on the untouched context and None result).
    """

    meta: dict = {}
    ctx, result = _handle_tsig(
        data=_plain_query_wire()[0],
        req=DNSRecord.question("example.com"),
        handler=_TsigRaisingHandler(),
        client_ip="203.0.113.9",
        listener="udp",
        stats=None,
        t0=None,
        request_result_meta=meta,
    )
    assert result is None
    assert ctx["ok"] is False
    assert ctx["had_tsig"] is False
    assert meta == {}


def test_handle_tsig_unknown_mode_normalized_to_optional() -> None:
    """Brief: An unrecognized TSIG mode is normalized to optional.

    Inputs:
      - tsig_mode="bogus"; plain query wire without EDNS.

    Outputs:
      - None (assertions that no check runs and the result is None).
    """

    meta: dict = {}
    ctx, result = _handle_tsig(
        data=_plain_query_wire()[0],
        req=DNSRecord.question("example.com"),
        handler=SimpleNamespace(tsig_enabled=True, tsig_mode="bogus"),
        client_ip="203.0.113.9",
        listener="udp",
        stats=None,
        t0=None,
        request_result_meta=meta,
    )
    assert result is None
    assert ctx["ok"] is False


def test_handle_tsig_passthrough_detect_failure_marks_ctx(monkeypatch) -> None:
    """Brief: Passthrough mode tolerates a failing TSIG-presence probe.

    Inputs:
      - Passthrough mode; EDNS-only wire; probe patched to raise.

    Outputs:
      - None (assertions on the passthrough context and result metadata).
    """

    def _boom(_data):
        raise RuntimeError("detect boom")

    monkeypatch.setattr(tsig_utils, "_detect_tsig_without_keyring", _boom)
    wire, req = _edns_query_wire()
    meta: dict = {}
    ctx, result = _handle_tsig(
        data=wire,
        req=req,
        handler=SimpleNamespace(tsig_enabled=True, tsig_mode="passthrough"),
        client_ip="203.0.113.9",
        listener="udp",
        stats=None,
        t0=None,
        request_result_meta=meta,
    )
    assert result is None
    assert ctx["had_tsig"] is True
    assert ctx["passthrough"] is True
    assert meta["tsig_passthrough"] is True
    assert meta["tsig_had"] is True


def test_handle_tsig_no_tsig_optional_passes_through() -> None:
    """Brief: Optional mode accepts an EDNS-only query without TSIG.

    Inputs:
      - Valid key config; optional mode; EDNS-only wire.

    Outputs:
      - None (assertions on the untouched context and None result).
    """

    wire, req = _edns_query_wire()
    meta: dict = {}
    ctx, result = _handle_tsig(
        data=wire,
        req=req,
        handler=SimpleNamespace(
            tsig_enabled=True,
            tsig_mode="optional",
            tsig_keys=[_VALID_KEY_CONFIG],
        ),
        client_ip="203.0.113.9",
        listener="udp",
        stats=None,
        t0=None,
        request_result_meta=meta,
    )
    assert result is None
    assert ctx["ok"] is False
    assert ctx["had_tsig"] is False
    assert meta == {}


def test_handle_tsig_no_tsig_require_returns_notauth() -> None:
    """Brief: Require mode rejects an EDNS-only query without TSIG.

    Inputs:
      - Valid key config; require mode; EDNS-only wire.

    Outputs:
      - None (assertions on the NOTAUTH early result).
    """

    wire, req = _edns_query_wire()
    meta: dict = {}
    _ctx, result = _handle_tsig(
        data=wire,
        req=req,
        handler=SimpleNamespace(
            tsig_enabled=True,
            tsig_mode="require",
            tsig_keys=[_VALID_KEY_CONFIG],
        ),
        client_ip="203.0.113.9",
        listener="udp",
        stats=None,
        t0=None,
        request_result_meta=meta,
    )
    assert result is not None
    assert result.rcode_name == "NOTAUTH"
    assert DNSRecord.parse(result.wire).header.rcode == RCODE.NOTAUTH


def test_handle_tsig_no_keys_edns_only_falls_through() -> None:
    """Brief: With no keys and no real TSIG, optional mode falls through.

    Inputs:
      - No key configs; optional mode; EDNS-only wire (ARCOUNT>0).

    Outputs:
      - None (assertions that the gate returns None without error).
    """

    wire, req = _edns_query_wire()
    meta: dict = {}
    ctx, result = _handle_tsig(
        data=wire,
        req=req,
        handler=SimpleNamespace(tsig_enabled=True, tsig_mode="optional"),
        client_ip="203.0.113.9",
        listener="udp",
        stats=None,
        t0=None,
        request_result_meta=meta,
    )
    assert result is None
    assert ctx["ok"] is False
    assert ctx["had_tsig"] is False


def test_handle_tsig_invalid_keyname_is_rejected(monkeypatch) -> None:
    """Brief: An attacker-controlled invalid key name is rejected.

    Inputs:
      - verify patched to return a result carrying a control-character key
        name; EDNS-only wire.

    Outputs:
      - None (assertions on the NOTAUTH early result for the reject path).
    """

    fake = tsig_utils.TsigVerifyResult(
        ok=False,
        error_code="badkey",
        error_text="TSIG key not configured",
        key_config=None,
        keyname="bad\x01name",
        algorithm=None,
        had_tsig=True,
        request_msg=None,
    )
    monkeypatch.setattr(tsig_utils, "verify_request_tsig", lambda *a, **k: fake)
    wire, req = _edns_query_wire()
    meta: dict = {}
    ctx, result = _handle_tsig(
        data=wire,
        req=req,
        handler=SimpleNamespace(
            tsig_enabled=True,
            tsig_mode="optional",
            tsig_keys=[_VALID_KEY_CONFIG],
        ),
        client_ip="203.0.113.9",
        listener="udp",
        stats=None,
        t0=None,
        request_result_meta=meta,
    )
    assert result is not None
    assert result.rcode_name == "NOTAUTH"
    assert ctx["ok"] is False
    assert meta == {}


def test_handle_refuse_any_setting_failure_returns_none() -> None:
    """Brief: A raising refuse_any setting falls back to False.

    Inputs:
      - Handler whose refuse_any property raises.

    Outputs:
      - None (assertions that the gate returns None).
    """

    result = _handle_refuse_any(
        req=DNSRecord.question("example.com"),
        handler=_RefuseAnyRaisingHandler(),
        client_ip="203.0.113.9",
        qname="example.com",
        qtype=QTYPE.ANY,
        qtype_label_fn=lambda q: "ANY",
        stats=None,
        t0=None,
        request_result_meta={},
    )
    assert result is None


def test_handle_refuse_any_non_integer_qtype_returns_none() -> None:
    """Brief: A non-integer qtype that cannot convert is skipped.

    Inputs:
      - refuse_any True; qtype="" (empty string, falls back to 0).

    Outputs:
      - None (assertions that the gate returns None).
    """

    result = _handle_refuse_any(
        req=DNSRecord.question("example.com"),
        handler=SimpleNamespace(refuse_any=True),
        client_ip="203.0.113.9",
        qname="example.com",
        qtype="",
        qtype_label_fn=lambda q: "UNKNOWN",
        stats=None,
        t0=None,
        request_result_meta={},
    )
    assert result is None


def test_handle_refuse_any_refuses_any_query() -> None:
    """Brief: QTYPE ANY is refused when refuse_any is enabled.

    Inputs:
      - refuse_any True; qtype=QTYPE.ANY; plain query.

    Outputs:
      - None (assertions on the REFUSED early result).
    """

    req = DNSRecord.question("example.com")
    result = _handle_refuse_any(
        req=req,
        handler=SimpleNamespace(refuse_any=True),
        client_ip="203.0.113.9",
        qname="example.com",
        qtype=QTYPE.ANY,
        qtype_label_fn=lambda q: "ANY",
        stats=None,
        t0=None,
        request_result_meta={},
    )
    assert result is not None
    assert result.rcode_name == "REFUSED"
    assert DNSRecord.parse(result.wire).header.rcode == RCODE.REFUSED


def test_handle_local_blocked_rfc1918_ptr_is_nxdomain() -> None:
    """Brief: Blocked RFC1918 PTR queries answer NXDOMAIN.

    Inputs:
      - forward_local False; both predicates true; qtype PTR.

    Outputs:
      - None (assertions on the NXDOMAIN early result).
    """

    req = DNSRecord.question("4.3.2.1.in-addr.arpa")
    result = _handle_local_blocked(
        req=req,
        handler=SimpleNamespace(forward_local=False),
        client_ip="203.0.113.9",
        qname="4.3.2.1.in-addr.arpa",
        qtype=QTYPE.PTR,
        qtype_label_fn=lambda q: "PTR",
        is_forward_local_blocked_query=lambda q, t: True,
        is_rfc1918_ptr_query_name=lambda q: True,
        stats=None,
        t0=None,
        request_result_meta={},
    )
    assert result is not None
    assert result.rcode_name == "NXDOMAIN"
    assert DNSRecord.parse(result.wire).header.rcode == RCODE.NXDOMAIN
