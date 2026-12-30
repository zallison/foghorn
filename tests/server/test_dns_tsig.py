"""Brief: Unit and pipeline tests for downstream QUERY TSIG (RFC 2845).

Inputs:
  - None (pytest fixtures provide runtime/monkeypatch state).

Outputs:
  - None; assertions verify verify/sign/require/optional and cache hygiene.
"""

from __future__ import annotations

import base64
import logging

import dns.message
import dns.rcode
import dns.rdatatype
import dns.tsigkeyring
from dnslib import QTYPE, RCODE, RR, A, DNSRecord

import foghorn.servers.server as srv
import foghorn.servers.tsig_utils as tsig
from foghorn.plugins.resolve import base as plugin_base
from foghorn.runtime_config import resolve_server_feature_flags

_TSIG_SECRET_RAW = b"0123456789abcdef0123456789abcdef"
_TSIG_SECRET_B64 = base64.b64encode(_TSIG_SECRET_RAW).decode("ascii")
_TSIG_NAME = "test-key.example."
_TSIG_KEYS = [
    {
        "name": _TSIG_NAME,
        "secret": _TSIG_SECRET_B64,
        "algorithm": "hmac-sha256",
    }
]


def _sign_query(
    name: str,
    *,
    bad_secret: bool = False,
    fudge: int = 300,
    algorithm: str = "hmac-sha256",
) -> bytes:
    """Brief: Build a TSIG-signed A query wire.

    Inputs:
      - name: QNAME.
      - bad_secret: When True, sign with a wrong secret.
      - fudge: TSIG fudge seconds.
      - algorithm: TSIG algorithm used for signing.

    Outputs:
      - bytes: Signed DNS query wire.
    """

    secret = base64.b64encode(b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx").decode("ascii")
    if not bad_secret:
        secret = _TSIG_SECRET_B64
    keyring = dns.tsigkeyring.from_text({_TSIG_NAME: secret})
    q = dns.message.make_query(name, dns.rdatatype.A)
    q.use_tsig(
        keyring=keyring,
        keyname=_TSIG_NAME,
        algorithm=algorithm,
        fudge=fudge,
    )
    return q.to_wire()


def test_feature_flags_tsig_default_disabled():
    """Brief: TSIG feature defaults to disabled/optional with empty keys.

    Inputs/Outputs: None; asserts resolve_server_feature_flags defaults.
    """

    flags = resolve_server_feature_flags({})
    assert flags["tsig_enabled"] is False
    assert flags["tsig_mode"] == "optional"
    assert flags["tsig_keys"] == []
    assert flags["tsig_max_fudge_seconds"] == 300


def test_verify_request_tsig_roundtrip():
    """Brief: Valid signed query verifies; wrong secret fails.

    Inputs/Outputs: None; asserts verify_request_tsig outcomes.
    """

    wire = _sign_query("ok.example")
    ok = tsig.verify_request_tsig(wire, _TSIG_KEYS)
    assert ok.ok is True
    assert ok.keyname in {"test-key.example", "test-key.example."}
    bad = tsig.verify_request_tsig(
        _sign_query("bad.example", bad_secret=True), _TSIG_KEYS
    )
    assert bad.ok is False
    assert bad.error_code in {"badsig", "badkey", "dns"}


def test_strip_and_sign_response():
    """Brief: strip_tsig_from_wire removes TSIG; sign_response_tsig re-attaches.

    Inputs/Outputs: None; asserts TSIG present only after signing.
    """

    qwire = _sign_query("sign.example")
    vr = tsig.verify_request_tsig(qwire, _TSIG_KEYS)
    assert vr.ok
    # Build unsigned answer with dnslib
    # Use dnspython response from request id
    qmsg = dns.message.from_wire(qwire, continue_on_error=True)
    resp = dns.message.make_response(qmsg)
    resp.set_rcode(dns.rcode.NOERROR)
    unsigned = resp.to_wire()
    stripped = tsig.strip_tsig_from_wire(unsigned)
    signed = tsig.sign_response_tsig(
        stripped,
        key_configs=_TSIG_KEYS,
        keyname=vr.keyname,
        algorithm=vr.algorithm,
        request_msg=vr.request_msg,
    )
    # Signed payload should parse with keyring
    keyring, _ = tsig.build_tsig_keyring(_TSIG_KEYS)
    msg = dns.message.from_wire(signed, keyring=keyring)
    assert getattr(msg, "had_tsig", False) is True


def test_strip_tsig_from_signed_query_is_quiet(caplog):
    """Brief: strip_tsig_from_wire on QueryMessage does not warn on read-only mac.

    Inputs:
      - caplog: captures foghorn.servers.tsig_utils warnings.

    Outputs:
      - Stripped wire has no TSIG; no AttributeError warning for mac setter.
    """

    qwire = _sign_query("strip-quiet.example")
    with caplog.at_level("WARNING", logger="foghorn.servers.tsig_utils"):
        stripped = tsig.strip_tsig_from_wire(qwire)

    msg = dns.message.from_wire(stripped, continue_on_error=True)
    assert not getattr(msg, "tsig", None)
    assert not any(
        "strip_tsig_from_wire" in rec.getMessage() or "mac" in rec.getMessage()
        for rec in caplog.records
    )


def test_optional_mode_accepts_unsigned(monkeypatch, set_runtime_snapshot):
    """Brief: optional mode leaves unsigned queries working.

    Inputs/Outputs: None; asserts NOERROR answer without TSIG.
    """

    qname = "tsig-optional-unsigned.example"
    calls = {"n": 0}

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        calls["n"] += 1
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("9.9.9.9"), ttl=60))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="optional",
        tsig_keys=_TSIG_KEYS,
        cookies_enabled=False,
    )
    resp = DNSRecord.parse(
        srv.resolve_query_bytes(
            DNSRecord.question(qname, "A").pack(), "203.0.113.9", listener="udp"
        )
    )
    assert resp.header.rcode == RCODE.NOERROR
    assert calls["n"] == 1


def test_require_mode_rejects_unsigned(monkeypatch, set_runtime_snapshot):
    """Brief: require mode returns NOTAUTH for unsigned UDP queries.

    Inputs/Outputs: None; asserts NOTAUTH and no upstream call.
    """

    qname = "tsig-require-missing.example"
    calls = {"n": 0}

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        calls["n"] += 1
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("1.2.3.4"), ttl=60))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="require",
        tsig_keys=_TSIG_KEYS,
        cookies_enabled=False,
    )
    wire = srv.resolve_query_bytes(
        DNSRecord.question(qname, "A").pack(), "203.0.113.10", listener="udp"
    )
    msg = dns.message.from_wire(wire, continue_on_error=True)
    assert int(msg.rcode()) == int(dns.rcode.NOTAUTH)
    assert calls["n"] == 0


def test_require_mode_accepts_valid_and_signs(monkeypatch, set_runtime_snapshot):
    """Brief: require mode accepts valid TSIG and signs the answer.

    Inputs/Outputs: None; asserts NOERROR + response TSIG.
    """

    qname = "tsig-require-ok.example"
    calls = {"n": 0}

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        calls["n"] += 1
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("5.6.7.8"), ttl=60))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="require",
        tsig_keys=_TSIG_KEYS,
        cookies_enabled=False,
    )
    qwire = _sign_query(qname)
    wire = srv.resolve_query_bytes(qwire, "203.0.113.11", listener="udp")
    keyring, _ = tsig.build_tsig_keyring(_TSIG_KEYS)
    msg = dns.message.from_wire(wire, keyring=keyring)
    assert int(msg.rcode()) == int(dns.rcode.NOERROR)
    assert getattr(msg, "had_tsig", False) is True
    assert calls["n"] == 1


def test_optional_rejects_bad_tsig(monkeypatch, set_runtime_snapshot):
    """Brief: optional mode rejects present-but-invalid TSIG.

    Inputs/Outputs: None; asserts NOTAUTH and no upstream.
    """

    qname = "tsig-optional-bad.example"
    calls = {"n": 0}

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        calls["n"] += 1
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("1.1.1.1"), ttl=60))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="optional",
        tsig_keys=_TSIG_KEYS,
        cookies_enabled=False,
    )
    wire = srv.resolve_query_bytes(
        _sign_query(qname, bad_secret=True), "203.0.113.12", listener="udp"
    )
    msg = dns.message.from_wire(wire, continue_on_error=True)
    assert int(msg.rcode()) == int(dns.rcode.NOTAUTH)
    assert calls["n"] == 0


def test_cache_hit_strips_and_resigns(monkeypatch, set_runtime_snapshot):
    """Brief: Cache stores unsigned body; cache hit re-signs for TSIG client.

    Inputs/Outputs: None; asserts one upstream call and signed second response.
    """

    qname = "tsig-cache.example"
    calls = {"n": 0}

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        calls["n"] += 1
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("8.8.8.8"), ttl=300))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="optional",
        tsig_keys=_TSIG_KEYS,
        cookies_enabled=False,
        cache_plugin=plugin_base.DNS_CACHE,
    )
    qwire = _sign_query(qname)
    w1 = srv.resolve_query_bytes(qwire, "203.0.113.13", listener="udp")
    w2 = srv.resolve_query_bytes(qwire, "203.0.113.13", listener="udp")
    keyring, _ = tsig.build_tsig_keyring(_TSIG_KEYS)
    m1 = dns.message.from_wire(w1, keyring=keyring)
    m2 = dns.message.from_wire(w2, keyring=keyring)
    assert getattr(m1, "had_tsig", False) is True
    assert getattr(m2, "had_tsig", False) is True
    assert calls["n"] == 1
    # Cached payload should not retain TSIG
    cache = plugin_base.DNS_CACHE
    assert cache is not None


def test_badfudge_rejected():
    """Brief: Fudge above the configured cap fails verification.

    Inputs/Outputs: None; asserts badfudge outcome and fudge-at-cap acceptance.
    """

    over = tsig.verify_request_tsig(
        _sign_query("fudge-over.example", fudge=600), _TSIG_KEYS, max_fudge_seconds=300
    )
    assert over.ok is False
    assert over.error_code == "badfudge"
    at_limit = tsig.verify_request_tsig(
        _sign_query("fudge-ok.example", fudge=300), _TSIG_KEYS, max_fudge_seconds=300
    )
    assert at_limit.ok is True


def test_algorithm_mismatch_rejected():
    """Brief: Configured algorithm mismatch is rejected even with a valid MAC.

    Inputs/Outputs: None; asserts badalg/badsig-class failure for alg mismatch.
    """

    wire = _sign_query("alg.example")
    mismatch_keys = [
        {"name": _TSIG_NAME, "secret": _TSIG_SECRET_B64, "algorithm": "hmac-sha512"}
    ]
    vr = tsig.verify_request_tsig(wire, mismatch_keys)
    assert vr.ok is False
    assert vr.error_code in {"badalg", "badsig", "badkey", "dns"}


def test_empty_keyring_fails_closed(monkeypatch, set_runtime_snapshot):
    """Brief: Enabled with no keys rejects TSIG-present queries even in optional.

    Inputs/Outputs: None; asserts NOTAUTH for signed, NOERROR for unsigned.
    """

    qname = "tsig-empty-keys.example"
    calls = {"n": 0}

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        calls["n"] += 1
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("7.7.7.7"), ttl=60))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="optional",
        tsig_keys=[],
        cookies_enabled=False,
    )
    # Unsigned query still resolves in optional mode with empty keys.
    resp = DNSRecord.parse(
        srv.resolve_query_bytes(
            DNSRecord.question(qname, "A").pack(), "203.0.113.20", listener="udp"
        )
    )
    assert resp.header.rcode == RCODE.NOERROR
    assert calls["n"] == 1
    # TSIG-present query with an empty server keyring is rejected.
    wire = srv.resolve_query_bytes(
        _sign_query("tsig-empty-keys.example"), "203.0.113.20", listener="udp"
    )
    msg = dns.message.from_wire(wire, continue_on_error=True)
    assert int(msg.rcode()) == int(dns.rcode.NOTAUTH)
    assert calls["n"] == 1


def test_allow_clients_scopes_enforcement(monkeypatch, set_runtime_snapshot):
    """Brief: allow_clients scopes who the TSIG requirement applies to.

    Inputs/Outputs: None; asserts require-mode NOTAUTH outside the CIDR
    (fail closed, no upstream call) and optional-mode NOERROR unsigned
    outside the CIDR (non-breaking).
    """

    qname = "tsig-scope-allow.example"
    calls = {"n": 0}

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        calls["n"] += 1
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("6.6.6.6"), ttl=60))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="require",
        tsig_keys=_TSIG_KEYS,
        tsig_allow_clients=["10.0.0.0/8"],
        cookies_enabled=False,
    )
    # require mode: a client outside the allowlist is rejected fail-closed;
    # the allowlist decides who the requirement applies to, never exempts.
    resp = DNSRecord.parse(
        srv.resolve_query_bytes(
            DNSRecord.question(qname, "A").pack(), "203.0.113.30", listener="udp"
        )
    )
    assert resp.header.rcode == RCODE.NOTAUTH
    assert calls["n"] == 0
    outside = dns.message.from_wire(resp.pack(), continue_on_error=True)
    assert getattr(outside, "had_tsig", False) is False

    # optional mode: the same client proceeds unsigned without TSIG errors.
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="optional",
        tsig_keys=_TSIG_KEYS,
        tsig_allow_clients=["10.0.0.0/8"],
        cookies_enabled=False,
    )
    resp = DNSRecord.parse(
        srv.resolve_query_bytes(
            DNSRecord.question(qname, "A").pack(), "203.0.113.30", listener="udp"
        )
    )
    assert resp.header.rcode == RCODE.NOERROR
    assert calls["n"] == 1
    outside = dns.message.from_wire(resp.pack(), continue_on_error=True)
    assert getattr(outside, "had_tsig", False) is False


def test_listeners_scoping_enforcement(monkeypatch, set_runtime_snapshot):
    """Brief: listeners scoping limits TSIG enforcement to listed transports.

    Inputs/Outputs: None; asserts UDP bypass and TCP NOTAUTH under require.
    """

    qname = "tsig-listeners.example"
    calls = {"n": 0}

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        calls["n"] += 1
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("7.7.7.7"), ttl=60))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="require",
        tsig_keys=_TSIG_KEYS,
        tsig_listeners=["tcp"],
        cookies_enabled=False,
    )
    resp = DNSRecord.parse(
        srv.resolve_query_bytes(
            DNSRecord.question(qname, "A").pack(), "203.0.113.21", listener="udp"
        )
    )
    assert resp.header.rcode == RCODE.NOERROR
    assert calls["n"] == 1
    wire = srv.resolve_query_bytes(
        DNSRecord.question(qname, "A").pack(), "203.0.113.21", listener="tcp"
    )
    msg = dns.message.from_wire(wire, continue_on_error=True)
    assert int(msg.rcode()) == int(dns.rcode.NOTAUTH)
    assert calls["n"] == 1


def test_cache_body_has_no_tsig(monkeypatch, set_runtime_snapshot):
    """Brief: Cache stores a TSIG-free body even when upstream signed it.

    Inputs/Outputs: None; asserts cached wire parses without TSIG present.
    """

    qname = "tsig-cache-hygiene.example"
    keyring, _ = tsig.build_tsig_keyring(_TSIG_KEYS)

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        qmsg = dns.message.from_wire(req.pack(), continue_on_error=True)
        r = dns.message.make_response(qmsg)
        r.set_rcode(dns.rcode.NOERROR)
        owner = qname if str(qname).endswith(".") else f"{qname}."
        rrset = dns.rrset.from_text(str(owner), 60, "IN", "A", "7.7.7.7")
        r.answer.append(rrset)
        r.use_tsig(keyring=keyring, keyname=_TSIG_NAME, algorithm="hmac-sha256")
        return r.to_wire(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="optional",
        tsig_keys=_TSIG_KEYS,
        cookies_enabled=False,
        cache_plugin=plugin_base.DNS_CACHE,
    )
    qwire = _sign_query(qname)
    wire = srv.resolve_query_bytes(qwire, "203.0.113.22", listener="udp")
    # Response to the client is signed with the request key.
    client_msg = dns.message.from_wire(wire, keyring=keyring)
    assert getattr(client_msg, "had_tsig", False) is True
    # Cache payload is TSIG-free.
    cached_wire = plugin_base.DNS_CACHE.get((qname, QTYPE.A))
    assert cached_wire is not None
    cached = dns.message.from_wire(cached_wire, continue_on_error=True)
    assert getattr(cached, "had_tsig", False) is False


def test_pre_plugin_deny_response_is_tsig_signed(monkeypatch, set_runtime_snapshot):
    """Brief: Authenticated QUERY that short-circuits on pre-plugin deny is still TSIG-signed.

    Inputs/Outputs: None; asserts NXDOMAIN response carries client TSIG.
    """

    from foghorn.plugins.resolve.base import PluginDecision

    class _DenyPlugin:
        """Brief: Pre-plugin that always denies.

        Inputs: constructor none.
        Outputs: PluginDecision deny on pre_resolve.
        """

        pre_priority = 10
        post_priority = 50

        def pre_resolve(self, qname, qtype, data, ctx):  # noqa: ANN001
            return PluginDecision(action="deny", stat="policy")

        def post_resolve(self, *args, **kwargs):  # noqa: ANN002, ANN003
            return None

    qname = "tsig-deny-signed.example"
    keyring, _ = tsig.build_tsig_keyring(_TSIG_KEYS)

    # Isolate from upstream health / network leftovers in the full suite.
    def _forward(*_a, **_kw):
        raise AssertionError("deny short-circuit must not forward upstream")

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[_DenyPlugin()],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="optional",
        tsig_keys=_TSIG_KEYS,
        cookies_enabled=False,
    )
    wire = srv.resolve_query_bytes(_sign_query(qname), "203.0.113.11", listener="udp")
    msg = dns.message.from_wire(wire, keyring=keyring)
    assert getattr(msg, "had_tsig", False) is True
    assert int(msg.rcode()) == int(dns.rcode.NXDOMAIN)


def test_passthrough_mode_forwards_without_local_resign(
    monkeypatch, set_runtime_snapshot
):
    """Brief: passthrough mode skips local verify/re-sign and bypasses cache.

    Inputs/Outputs: None; asserts upstream sees original wire and client gets
    unsigned local answer when upstream returns unsigned.
    """

    qname = "tsig-passthrough.example"
    seen = {"passthrough": False, "wire": None}

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
        outbound_wire=None,
        client_tsig_passthrough=False,
    ):
        seen["passthrough"] = bool(client_tsig_passthrough)
        seen["wire"] = outbound_wire
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("9.9.9.9"), ttl=60))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="passthrough",
        tsig_keys=[],
        cookies_enabled=False,
        cache_plugin=plugin_base.DNS_CACHE,
    )
    qwire = _sign_query(qname)
    wire = srv.resolve_query_bytes(qwire, "203.0.113.11", listener="udp")
    assert seen["passthrough"] is True
    assert seen["wire"] == qwire
    # Local keys empty and passthrough: response is not re-signed with features keys.
    msg = dns.message.from_wire(wire, continue_on_error=True)
    assert getattr(msg, "had_tsig", False) is False
    # Cache bypassed for passthrough+TSIG.
    assert plugin_base.DNS_CACHE.get((qname, QTYPE.A)) is None


def test_feature_flags_passthrough_mode():
    """Brief: resolve_server_feature_flags accepts mode=passthrough.

    Inputs/Outputs: None; asserts tsig_mode normalization.
    """

    flags = resolve_server_feature_flags(
        {"features": {"tsig": {"enabled": True, "mode": "pass_through"}}}
    )
    assert flags["tsig_enabled"] is True
    assert flags["tsig_mode"] == "passthrough"


def test_upstream_endpoint_tsig_signs_and_verifies(monkeypatch):
    """Brief: Endpoint tsig signs outbound query and rejects bad response MAC.

    Inputs/Outputs: None; asserts sign_query_wire_tsig + verify path.
    """

    from foghorn.servers.server_failover import _send_query_with_failover_impl

    keyring, _ = tsig.build_tsig_keyring(_TSIG_KEYS)
    q = DNSRecord.question("up-tsig.example", "A")
    upstream = {
        "host": "9.9.9.9",
        "port": 53,
        "transport": "udp",
        "tsig": dict(_TSIG_KEYS[0]),
    }
    captured = {"wire": None}

    def _udp(host, port, wire, timeout_ms=2000):  # noqa: ANN001
        captured["wire"] = wire
        # Return an unsigned NOERROR so endpoint TSIG verify fails (missing TSIG).
        r = q.reply()
        r.add_answer(RR("up-tsig.example", rdata=A("9.9.9.9"), ttl=60))
        return r.pack()

    monkeypatch.setattr("foghorn.servers.transports.udp.udp_query", _udp)
    resp, used, reason = _send_query_with_failover_impl(
        q, [upstream], 500, "up-tsig.example", QTYPE.A, max_concurrent=1
    )
    assert reason == "all_failed"
    assert resp is None
    assert captured["wire"] is not None
    msg = dns.message.from_wire(captured["wire"], keyring=keyring)
    assert getattr(msg, "had_tsig", False) is True


def test_normalize_upstream_preserves_tsig():
    """Brief: Endpoint tsig survives normalize_upstream_config.

    Inputs/Outputs: None; asserts tsig fields on normalized endpoint.
    """

    from foghorn.config.config_parser import normalize_upstream_config

    cfg = {
        "upstreams": {
            "endpoints": [
                {
                    "host": "9.9.9.9",
                    "port": 53,
                    "tsig": {
                        "name": "k.example.",
                        "secret": "c2VjcmV0",
                        "algorithm": "hmac-sha256",
                    },
                }
            ]
        },
        "server": {"resolver": {"timeout_ms": 1000}},
    }
    ups, _ = normalize_upstream_config(cfg)
    assert ups[0]["tsig"]["name"] == "k.example."
    assert ups[0]["tsig"]["secret"] == "c2VjcmV0"


def test_client_tsig_unsigned_response_warns_when_sign_expected(
    monkeypatch, set_runtime_snapshot, caplog
):
    """Brief: A verified client whose reply stays unsigned fails closed (#61, f1bf4936).

    Inputs/Outputs: None; asserts the sign_expected-but-unsigned branch logs an
    error naming the key and the response finishes as NOTAUTH instead of an
    unsigned answer a verifying client would reject silently.
    """

    qname = "tsig-sign-expected.example"

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("6.6.6.6"), ttl=60))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="optional",
        tsig_keys=_TSIG_KEYS,
        cookies_enabled=False,
    )
    # Re-signing returns the wire unchanged -> signed == result.wire.
    monkeypatch.setattr(
        "foghorn.servers.tsig_utils.apply_client_tsig_to_response",
        lambda wire, **kwargs: wire,
    )

    with caplog.at_level(logging.WARNING, logger=srv.logger.name):
        wire = srv.resolve_query_bytes(
            _sign_query(qname), "203.0.113.40", listener="udp"
        )

    resp = DNSRecord.parse(wire)
    assert resp.header.rcode == dns.rcode.NOTAUTH
    warnings = [rec.getMessage() for rec in caplog.records]
    assert any(
        "not signed as expected" in m and "test-key.example" in m for m in warnings
    )


def test_client_tsig_signing_exception_warns_and_returns_notauth(
    monkeypatch, set_runtime_snapshot, caplog
):
    """Brief: A re-signing exception fails closed as NOTAUTH (#61, f1bf4936).

    Inputs/Outputs: None; asserts the exception branch logs an error naming the
    key and the response finishes as NOTAUTH instead of an unsigned answer.
    """

    qname = "tsig-sign-exc.example"

    def _forward(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        r = req.reply()
        r.add_answer(RR(qname, rdata=A("6.6.6.6"), ttl=60))
        return r.pack(), upstreams[0], "ok"

    monkeypatch.setattr(srv, "send_query_with_failover", _forward)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        tsig_enabled=True,
        tsig_mode="optional",
        tsig_keys=_TSIG_KEYS,
        cookies_enabled=False,
    )

    def _boom(wire, **kwargs):
        raise RuntimeError("sign down")

    monkeypatch.setattr(
        "foghorn.servers.tsig_utils.apply_client_tsig_to_response", _boom
    )

    with caplog.at_level(logging.WARNING, logger=srv.logger.name):
        wire = srv.resolve_query_bytes(
            _sign_query(qname), "203.0.113.41", listener="udp"
        )

    resp = DNSRecord.parse(wire)
    assert resp.header.rcode == dns.rcode.NOTAUTH
    warnings = [rec.getMessage() for rec in caplog.records]
    assert any("signing failed" in m and "RuntimeError" in m for m in warnings)
