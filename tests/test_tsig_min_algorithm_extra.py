"""Brief: Wiring tests for the server.features.tsig min_algorithm override.

Inputs:
  - None (pytest caplog/monkeypatch fixtures; no live sockets).

Outputs:
  - None; asserts model default, feature-flag flattening, use-time floor
    resolution, handler population, and end-to-end config→floor behavior
    through the resolve pipeline (audit #55).
"""

from __future__ import annotations

import base64
import logging
from dataclasses import replace

import dns.message
import dns.rcode
import dns.rdatatype
import dns.tsig
import dns.tsigkeyring
from dnslib import RCODE, RR, A, DNSRecord

import foghorn.servers.server as srv
import foghorn.servers.tsig_utils as tsig
from foghorn.config.models.server import TsigFeatureConfig
from foghorn.runtime_config import (
    _default_snapshot,
    initialize_runtime,
    resolve_server_feature_flags,
)
from foghorn.servers.server_resolve_context import _build_handler_from_snapshot

_SECRET_B64 = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
_MD5_KEY = "md5-peer.example."
_SHA256_KEY = "sha256-peer.example."
_SHA256_KEYS = [
    {"name": _SHA256_KEY, "secret": _SECRET_B64, "algorithm": "hmac-sha256"},
]
_MD5_KEYS = [
    {"name": _MD5_KEY, "secret": _SECRET_B64, "algorithm": "hmac-md5"},
]


def _tsig_server_cfg(*, min_algorithm: str | None = None, keys=None) -> dict:
    """Brief: Build a minimal server mapping with TSIG enabled in require mode.

    Inputs:
      - min_algorithm: Optional floor override placed in the tsig feature.
      - keys: Key configs; defaults to the sha256 test key.

    Outputs:
      - dict: server config mapping for resolve_server_feature_flags.
    """

    tsig_cfg: dict = {
        "enabled": True,
        "mode": "require",
        "keys": _SHA256_KEYS if keys is None else keys,
    }
    if min_algorithm is not None:
        tsig_cfg["min_algorithm"] = min_algorithm
    return {"features": {"tsig": tsig_cfg}}


def _sign_query(name: str, *, algorithm: str = "hmac-sha256") -> bytes:
    """Brief: Build a TSIG-signed A query wire with the sha256 test key.

    Inputs:
      - name: QNAME.
      - algorithm: TSIG algorithm used for signing. dnspython needs the
        canonical constant for hmac-md5; short names are not in mac_sizes.

    Outputs:
      - bytes: Signed DNS query wire.
    """

    alg: object = dns.tsig.HMAC_MD5 if algorithm == "hmac-md5" else algorithm
    keyring = dns.tsigkeyring.from_text({_SHA256_KEY: _SECRET_B64})
    q = dns.message.make_query(name, dns.rdatatype.A)
    q.use_tsig(keyring=keyring, keyname=_SHA256_KEY, algorithm=alg, fudge=300)
    return q.to_wire()


def _sign_query_md5(name: str) -> bytes:
    """Brief: Build an hmac-md5-signed A query wire with the md5 test key.

    Inputs:
      - name: QNAME.

    Outputs:
      - bytes: Signed DNS query wire.
    """

    keyring = dns.tsigkeyring.from_text({_MD5_KEY: _SECRET_B64})
    q = dns.message.make_query(name, dns.rdatatype.A)
    q.use_tsig(keyring=keyring, keyname=_MD5_KEY, algorithm=dns.tsig.HMAC_MD5, fudge=300)
    return q.to_wire()


def _forward_stub(calls: dict):
    """Brief: Build a monkeypatched upstream forwarder that counts calls.

    Inputs:
      - calls: Mutable counter dict.

    Outputs:
      - Callable matching send_query_with_failover's signature.
    """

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

    return _forward


def test_model_min_algorithm_defaults_to_none() -> None:
    """Brief: The model field is optional and defaults to None (default floor).

    Inputs:
      - None.

    Outputs:
      - None; asserts unset default and explicit value retention.
    """

    assert TsigFeatureConfig().min_algorithm is None
    assert TsigFeatureConfig(min_algorithm="hmac-md5").min_algorithm == "hmac-md5"


def test_flags_min_algorithm_default_none() -> None:
    """Brief: Unset min_algorithm flattens to None (keep the sha256 floor).

    Inputs:
      - None.

    Outputs:
      - None; asserts the flattened tsig_min_algorithm is None.
    """

    flags = resolve_server_feature_flags(_tsig_server_cfg())
    assert flags["tsig_min_algorithm"] is None


def test_flags_min_algorithm_empty_is_none() -> None:
    """Brief: Empty/whitespace min_algorithm flattens to None, not a bad name.

    Inputs:
      - None.

    Outputs:
      - None; asserts empty strings never reach the snapshot.
    """

    flags_empty = resolve_server_feature_flags(_tsig_server_cfg(min_algorithm=""))
    assert flags_empty["tsig_min_algorithm"] is None
    flags_ws = resolve_server_feature_flags(_tsig_server_cfg(min_algorithm="  "))
    assert flags_ws["tsig_min_algorithm"] is None


def test_flags_min_algorithm_normalizes_md5(caplog) -> None:
    """Brief: Legacy names normalize to canonical short form with a warning.

    Inputs:
      - caplog: pytest log capture.

    Outputs:
      - None; asserts 'HMAC-MD5.' flattens to 'hmac-md5' and warns.
    """

    with caplog.at_level(logging.WARNING):
        flags = resolve_server_feature_flags(_tsig_server_cfg(min_algorithm="HMAC-MD5."))
    assert flags["tsig_min_algorithm"] == "hmac-md5"
    assert any("Weak TSIG algorithm" in m for m in caplog.messages)


def test_flags_min_algorithm_strong_has_no_warning(caplog) -> None:
    """Brief: Strong algorithm names pass through without warnings.

    Inputs:
      - caplog: pytest log capture.

    Outputs:
      - None; asserts hmac-sha512 flattens cleanly.
    """

    with caplog.at_level(logging.WARNING):
        flags = resolve_server_feature_flags(_tsig_server_cfg(min_algorithm="hmac-sha512"))
    assert flags["tsig_min_algorithm"] == "hmac-sha512"
    assert not any("Weak TSIG algorithm" in m for m in caplog.messages)


def test_flags_min_algorithm_unknown_passes_through() -> None:
    """Brief: Unknown names are carried as-is; use-time resolution handles them.

    Inputs:
      - None.

    Outputs:
      - None; asserts a typo'd name is not silently dropped at flatten time.
    """

    flags = resolve_server_feature_flags(_tsig_server_cfg(min_algorithm="HMAC-SHA999"))
    assert flags["tsig_min_algorithm"] == "hmac-sha999"


def test_resolve_min_algorithm_none_keeps_default() -> None:
    """Brief: None resolves to the sha256 default floor without warnings.

    Inputs:
      - None.

    Outputs:
      - None; asserts the default floor and a quiet resolution.
    """

    assert tsig._resolve_tsig_min_algorithm(None) == tsig.DEFAULT_MIN_TSIG_ALGORITHM


def test_resolve_min_algorithm_unknown_warns_and_falls_back(caplog) -> None:
    """Brief: An unknown floor name warns and falls back to sha256.

    Inputs:
      - caplog: pytest log capture.

    Outputs:
      - None; asserts the floor is never silently disabled by a typo.
    """

    with caplog.at_level(logging.WARNING):
        resolved = tsig._resolve_tsig_min_algorithm("hmac-sha999")
    assert resolved == tsig.DEFAULT_MIN_TSIG_ALGORITHM
    assert any("Unknown TSIG min_algorithm" in m for m in caplog.messages)


def test_resolve_min_algorithm_known_lowering_kept() -> None:
    """Brief: A known legacy floor name is kept, not replaced by the default.

    Inputs:
      - None.

    Outputs:
      - None; asserts hmac-md5 lowers the floor instead of falling back.
    """

    assert tsig._resolve_tsig_min_algorithm("hmac-md5") == "hmac-md5"


def test_handler_populated_from_snapshot() -> None:
    """Brief: The snapshot's min_algorithm reaches the resolve handler.

    Inputs:
      - None.

    Outputs:
      - None; asserts handler.tsig_min_algorithm mirrors the snapshot (and
        stays None for the default snapshot).
    """

    snap = _default_snapshot()
    assert snap.tsig_min_algorithm is None
    handler = _build_handler_from_snapshot(snap)
    assert handler.tsig_min_algorithm is None

    lowered = replace(snap, tsig_min_algorithm="hmac-md5")
    handler2 = _build_handler_from_snapshot(lowered)
    assert handler2.tsig_min_algorithm == "hmac-md5"


def _activate_tsig_snapshot(*, min_algorithm: str | None, keys=None) -> None:
    """Brief: Initialize the runtime with TSIG require mode from feature flags.

    Inputs:
      - min_algorithm: Floor override to flow through flags→snapshot.
      - keys: Key configs; defaults to the sha256 test key.

    Outputs:
      - None; the active snapshot carries tsig_* values derived from flags.
    """

    flags = resolve_server_feature_flags(_tsig_server_cfg(min_algorithm=min_algorithm, keys=keys))
    snap = replace(
        _default_snapshot(),
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        resolver_mode="forward",
        cookies_enabled=False,
        tsig_enabled=True,
        tsig_mode="require",
        tsig_keys=list(flags["tsig_keys"]),
        tsig_min_algorithm=flags["tsig_min_algorithm"],
    )
    initialize_runtime(snapshot=snap, config_path="test.yaml")


def test_end_to_end_md5_override_lowers_floor(monkeypatch, caplog) -> None:
    """Brief: A configured hmac-md5 floor admits an md5-signed require query.

    Inputs:
      - monkeypatch: stubs the upstream forwarder.
      - caplog: log capture (weak-algorithm warnings expected).

    Outputs:
      - None; asserts NOERROR reaches upstream, proving the floor lowered.
    """

    calls = {"n": 0}
    monkeypatch.setattr(srv, "send_query_with_failover", _forward_stub(calls))
    _activate_tsig_snapshot(min_algorithm="hmac-md5", keys=_MD5_KEYS)

    qname = "tsig-min-algorithm-lowered.example"
    with caplog.at_level(logging.WARNING):
        wire = srv.resolve_query_bytes(
            _sign_query_md5(qname),
            "203.0.113.21",
            listener="udp",
        )
    resp = DNSRecord.parse(wire)
    assert resp.header.rcode == RCODE.NOERROR
    assert calls["n"] == 1


def test_end_to_end_default_floor_rejects_md5_query(monkeypatch, caplog) -> None:
    """Brief: Without an override the sha256 floor refuses an md5-signed query.

    Inputs:
      - monkeypatch: stubs the upstream forwarder.
      - caplog: log capture.

    Outputs:
      - None; asserts NOTAUTH and no upstream call (fail closed).
    """

    calls = {"n": 0}
    monkeypatch.setattr(srv, "send_query_with_failover", _forward_stub(calls))
    _activate_tsig_snapshot(min_algorithm=None, keys=_MD5_KEYS)
    # Drop warnings are deduped per (key name, reason); clear so this test's
    # assertion is not affected by earlier tests in the same run.
    tsig._WARNED_KEYRING_DROPS.clear()

    qname = "tsig-min-algorithm-default.example"
    with caplog.at_level(logging.WARNING):
        wire = srv.resolve_query_bytes(
            _sign_query_md5(qname),
            "203.0.113.22",
            listener="udp",
        )
    msg = dns.message.from_wire(wire, continue_on_error=True)
    assert int(msg.rcode()) == int(dns.rcode.NOTAUTH)
    assert calls["n"] == 0
    assert any("algorithm below" in m for m in caplog.messages)


def test_end_to_end_unknown_floor_rejects_like_default(monkeypatch, caplog) -> None:
    """Brief: A typo'd floor warns and behaves like the sha256 default floor.

    Inputs:
      - monkeypatch: stubs the upstream forwarder.
      - caplog: log capture.

    Outputs:
      - None; asserts NOTAUTH for an md5 query and an 'Unknown' warning.
    """

    calls = {"n": 0}
    monkeypatch.setattr(srv, "send_query_with_failover", _forward_stub(calls))
    _activate_tsig_snapshot(min_algorithm="hmac-sha999", keys=_MD5_KEYS)

    qname = "tsig-min-algorithm-typo.example"
    with caplog.at_level(logging.WARNING):
        wire = srv.resolve_query_bytes(
            _sign_query_md5(qname),
            "203.0.113.23",
            listener="udp",
        )
    msg = dns.message.from_wire(wire, continue_on_error=True)
    assert int(msg.rcode()) == int(dns.rcode.NOTAUTH)
    assert calls["n"] == 0
    assert any("Unknown TSIG min_algorithm" in m for m in caplog.messages)


def test_end_to_end_sha256_query_unaffected(monkeypatch) -> None:
    """Brief: A sha256-signed query still works with a lowered floor.

    Inputs:
      - monkeypatch: stubs the upstream forwarder.

    Outputs:
      - None; asserts NOERROR for the strong-algorithm path.
    """

    calls = {"n": 0}
    monkeypatch.setattr(srv, "send_query_with_failover", _forward_stub(calls))
    _activate_tsig_snapshot(min_algorithm="hmac-md5")

    qname = "tsig-min-algorithm-sha256-ok.example"
    wire = srv.resolve_query_bytes(
        _sign_query(qname, algorithm="hmac-sha256"),
        "203.0.113.24",
        listener="udp",
    )
    resp = DNSRecord.parse(wire)
    assert resp.header.rcode == RCODE.NOERROR
    assert calls["n"] == 1
