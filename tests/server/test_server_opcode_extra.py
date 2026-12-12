"""Brief: Gap-coverage tests for foghorn.servers.server_opcode defensive branches.

Inputs:
  - None (pytest monkeypatch/caplog fixtures supply doubles where needed).

Outputs:
  - None; asserts bucket pruning, size/rate/allowlist refusals with exotic
    inputs, malformed qname resets, TSIG key-scan branches, sign context
    assembly, and warn-suppressed fallback paths.
"""

from __future__ import annotations

import builtins
import logging
from types import SimpleNamespace

import dns.message
import dns.opcode
import dns.rcode
import pytest
from dnslib import DNSRecord, RCODE

from foghorn.plugins.resolve.base import PluginDecision
from foghorn.servers import server_opcode as opcode_mod
from foghorn.servers.server_opcode import (
    _handle_non_query_opcode,
    _prune_op_rate_buckets,
)


class _ExplodingBytes(bytes):
    """Brief: bytes subclass whose __getitem__ always raises.

    Inputs:
      - Constructed like bytes; indexes trigger failures.

    Outputs:
      - _ExplodingBytes instance exercising defensive int.from_bytes branches.
    """

    def __getitem__(self, index):  # noqa: ANN001, ANN204
        raise RuntimeError("index access failed")


@pytest.fixture(autouse=True)
def _clean_opcode_state():
    """Brief: Reset module-local rate/sort caches around each test.

    Inputs:
      - None.

    Outputs:
      - None; yields with empty _OP_RATE_BUCKETS/_OP_PLUGINS_SORT_CACHE.
    """

    opcode_mod._OP_RATE_BUCKETS.clear()
    opcode_mod._OP_PLUGINS_SORT_CACHE.clear()
    opcode_mod._OP_RATE_LAST_PRUNE_BUCKET = -1
    yield
    opcode_mod._OP_RATE_BUCKETS.clear()
    opcode_mod._OP_PLUGINS_SORT_CACHE.clear()
    opcode_mod._OP_RATE_LAST_PRUNE_BUCKET = -1


def _handler(plugins=None, **attrs):
    """Brief: Build a SimpleNamespace handler with plugins and extras.

    Inputs:
      - plugins: Plugin list exposed as handler.plugins.
      - attrs: Extra attributes (e.g. tsig_keys) for the handler.

    Outputs:
      - SimpleNamespace: Handler-like object for _handle_non_query_opcode.
    """

    return SimpleNamespace(plugins=plugins or [], **attrs)


def _stub_msg(*, had_tsig: bool = False, question=None):
    """Brief: Build a stub parsed message for monkeypatched from_wire.

    Inputs:
      - had_tsig: Value of the had_tsig attribute.
      - question: Optional list of question stubs.

    Outputs:
      - SimpleNamespace: Stub message with question/had_tsig/id.
    """

    return SimpleNamespace(
        had_tsig=had_tsig,
        question=question or [],
        id=0x1234,
        flags=0x0100,
    )


@pytest.fixture()
def _stub_from_wire(monkeypatch: pytest.MonkeyPatch):
    """Brief: Patch dns.message.from_wire/make_response to return stubs.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture.

    Outputs:
      - Callable accepting a stub message and installing parse stubs.
    """

    class _StubResp:
        def __init__(self) -> None:
            self.rcode = None

        def set_rcode(self, rc) -> None:  # noqa: ANN001
            self.rcode = rc

        def to_wire(self) -> bytes:
            return b"resp-wire"

    def _install(msg) -> None:  # noqa: ANN001
        monkeypatch.setattr(dns.message, "from_wire", lambda *a, **k: msg)
        monkeypatch.setattr(dns.message, "make_response", lambda _m: _StubResp())

    return _install


def _snap(**attrs):
    """Brief: Build a runtime snapshot stub.

    Inputs:
      - attrs: Snapshot attributes (tsig_keys, axfr_enabled, ...).

    Outputs:
      - SimpleNamespace: Snapshot double for get_runtime_snapshot.
    """

    return SimpleNamespace(**attrs)


# ---------------------------------------------------------------------------
# _prune_op_rate_buckets defensive config handling
# ---------------------------------------------------------------------------


def test_prune_buckets_bad_config_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Non-integer retention/max-entry configs fall back to defaults.

    Inputs:
      - monkeypatch: Pytest fixture setting bogus retention and max entries.

    Outputs:
      - None; asserts stale buckets are pruned with the fallback retention
        and the cap logic tolerates the fallback max (lines 71-72, 86-87).
    """

    opcode_mod._OP_RATE_BUCKETS.update({(1, "a"): (10, 1), (2, "b"): (999, 1)})
    monkeypatch.setattr(opcode_mod, "_OP_RATE_BUCKET_RETENTION_SECONDS", "abc")
    monkeypatch.setattr(opcode_mod, "_OP_RATE_BUCKET_MAX_ENTRIES", "xyz")

    _prune_op_rate_buckets(1000)

    # Fallback retention 3 -> stale_before 997: old key dropped, fresh kept.
    assert (1, "a") not in opcode_mod._OP_RATE_BUCKETS
    assert (2, "b") in opcode_mod._OP_RATE_BUCKETS


# ---------------------------------------------------------------------------
# Oversized / exotic input branches
# ---------------------------------------------------------------------------


def test_oversized_exotic_bytes_uses_zero_id() -> None:
    """Brief: Oversized payload with failing indexing falls back to ID 0.

    Inputs:
      - None.

    Outputs:
      - None; asserts the mid-except branch (lines 134-135) still refuses.
    """

    data = _ExplodingBytes(
        b"\x12\x34" + b"x" * (int(opcode_mod.MAX_NON_QUERY_BYTES) - 1)
    )

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.NOTIFY),
        data=data,
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(),
    )

    assert result is not None
    assert result.rcode_name == "REFUSED"
    resp = DNSRecord.parse(result.wire)
    assert resp.header.id == 0
    assert resp.header.rcode == RCODE.REFUSED


def test_bad_rate_limit_config_skips_limiter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A non-integer rate limit disables the limiter (limit 0).

    Inputs:
      - monkeypatch: Pytest fixture setting NON_QUERY_RATE_LIMIT_PER_SEC bogus.

    Outputs:
      - None; asserts the int() except branch (lines 149-150) proceeds to
        the normal unhandled-NOTIMP path.
    """

    monkeypatch.setattr(opcode_mod, "NON_QUERY_RATE_LIMIT_PER_SEC", "abc")

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(),
    )

    assert result is not None
    assert result.rcode_name == "NOTIMP"


def test_stale_rate_bucket_resets_count(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A bucket from an older second resets its counter.

    Inputs:
      - monkeypatch: Pytest fixture freezing time.time.

    Outputs:
      - None; asserts the prev_bucket != now_bucket branch (lines 161-162)
        resets the count so the request is not rate-limited.
    """

    now = 1700000000.0
    monkeypatch.setattr(opcode_mod.time, "time", lambda: now)
    # One second old: survives retention pruning (3s) but != current bucket.
    opcode_mod._OP_RATE_BUCKETS[(int(dns.opcode.UPDATE), "1.2.3.4")] = (
        int(now) - 1,
        999,
    )

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="1.2.3.4",
        listener="udp",
        secure=False,
        handler=_handler(),
    )

    assert result is not None
    assert result.rcode_name == "NOTIMP"
    bucket, count = opcode_mod._OP_RATE_BUCKETS[(int(dns.opcode.UPDATE), "1.2.3.4")]
    assert bucket == int(now)
    assert count == 1


def test_rate_limit_refusal_with_exotic_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Rate-limit refusal tolerates failing ID extraction.

    Inputs:
      - monkeypatch: Pytest fixture freezing time.time.

    Outputs:
      - None; asserts the mid-except branch (lines 172-173) in the refusal
        path still yields REFUSED.
    """

    monkeypatch.setattr(opcode_mod.time, "time", lambda: 1700000000.0)
    data = _ExplodingBytes(b"\x12\x34\x00\x00")
    limit = int(opcode_mod.NON_QUERY_RATE_LIMIT_PER_SEC)

    last = None
    for _ in range(limit + 1):
        last = _handle_non_query_opcode(
            opcode=int(dns.opcode.UPDATE),
            data=data,
            client_ip="127.0.0.1",
            listener="udp",
            secure=False,
            handler=_handler(),
        )

    assert last is not None
    assert last.rcode_name == "REFUSED"


# ---------------------------------------------------------------------------
# NOTIFY allowlist defensive branches
# ---------------------------------------------------------------------------


def test_notify_snapshot_failure_defaults_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A failing snapshot import lookup leaves AXFR policy disabled.

    Inputs:
      - monkeypatch: Pytest fixture making get_runtime_snapshot raise.

    Outputs:
      - None; asserts the except branch (lines 192-194) allows fall-through
        to the default NOTIMP response.
    """

    def _boom():
        raise RuntimeError("snapshot down")

    monkeypatch.setattr("foghorn.runtime_config.get_runtime_snapshot", _boom)

    wire = dns.message.make_query("opcode.example", "A").to_wire()
    wire_msg = dns.message.from_wire(wire)
    wire_msg.set_opcode(int(dns.opcode.NOTIFY))
    wire = wire_msg.to_wire()

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.NOTIFY),
        data=wire,
        client_ip="198.51.100.1",
        listener="udp",
        secure=False,
        handler=_handler(),
    )

    assert result is not None
    assert result.rcode_name == "NOTIMP"


def test_notify_allowlist_refusal_with_exotic_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Allowlist refusal tolerates failing ID extraction.

    Inputs:
      - monkeypatch: Pytest fixture installing an AXFR allowlist snapshot.

    Outputs:
      - None; asserts the mid-except branch (lines 204-205) still refuses.
    """

    monkeypatch.setattr(
        "foghorn.runtime_config.get_runtime_snapshot",
        lambda: _snap(axfr_enabled=True, axfr_allow_clients=["192.0.2.0/24"]),
    )

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.NOTIFY),
        data=_ExplodingBytes(b"\x12\x34\x00\x00"),
        client_ip="198.51.100.1",
        listener="udp",
        secure=False,
        handler=_handler(),
    )

    assert result is not None
    assert result.rcode_name == "REFUSED"


# ---------------------------------------------------------------------------
# dnspython-missing fallback with exotic input
# ---------------------------------------------------------------------------


def test_dnspython_missing_with_exotic_bytes_uses_zero_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: The no-dnspython fallback tolerates failing ID extraction.

    Inputs:
      - monkeypatch: Pytest fixture making dns.* imports raise ImportError.

    Outputs:
      - None; asserts the mid-except branch (lines 223-224) yields NOTIMP.
    """

    real_import = builtins.__import__

    def _fake_import(
        name, globals=None, locals=None, fromlist=(), level=0
    ):  # noqa: ANN001
        if name == "dns" or name.startswith("dns."):
            raise ImportError("dnspython missing")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _fake_import)

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.NOTIFY),
        data=_ExplodingBytes(b"\x12\x34\x00\x00"),
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(),
    )

    assert result is not None
    assert result.rcode_name == "NOTIMP"


# ---------------------------------------------------------------------------
# _looks_like_dns_name branches (via monkeypatched normalize_name)
# ---------------------------------------------------------------------------


class _StrRaises:
    """Brief: Object that is truthy but raises when converted with str()."""

    def __bool__(self) -> bool:
        return True

    def __str__(self) -> str:
        raise RuntimeError("str down")


class _StrEmpty:
    """Brief: Object that is truthy but stringifies to an empty string."""

    def __bool__(self) -> bool:
        return True

    def __str__(self) -> str:
        return ""


class _CapturePlugin:
    """Brief: Plugin recording the qname/qtype it was dispatched with."""

    def __init__(self) -> None:
        self.seen: dict[str, object] = {}

    def handle_opcode(self, opcode, qname, qtype, raw_data, ctx):  # noqa: ANN001
        self.seen["qname"] = qname
        self.seen["qtype"] = qtype
        return PluginDecision(action="drop")


@pytest.mark.parametrize(
    "qname_value",
    [
        pytest.param(_StrRaises(), id="str-raises"),
        pytest.param(_StrEmpty(), id="str-empty"),
        pytest.param("a" * 300, id="too-long"),
        pytest.param("bad name", id="disallowed-char"),
        pytest.param("a..b", id="empty-label"),
        pytest.param("a" * 64 + ".com", id="label-too-long"),
        pytest.param("-bad.example", id="hyphen-edge"),
    ],
)
def test_malformed_qname_resets_context(
    monkeypatch: pytest.MonkeyPatch, qname_value
) -> None:  # noqa: ANN001
    """Brief: Malformed qnames are reset to empty before plugin dispatch.

    Inputs:
      - monkeypatch: Pytest fixture installing stub parse + identity
        normalize_name.
      - qname_value: Candidate qname exercising a _looks_like_dns_name
        rejection branch.

    Outputs:
      - None; asserts the plugin sees an empty qname and qtype 0.
    """

    monkeypatch.setattr("foghorn.utils.dns_names.normalize_name", lambda name: name)
    stub = _stub_msg(question=[SimpleNamespace(name=qname_value, rdtype=1)])
    monkeypatch.setattr(dns.message, "from_wire", lambda *a, **k: stub)

    plugin = _CapturePlugin()
    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(plugins=[plugin]),
    )

    assert result is not None
    assert result.rcode_name == "DROP"
    assert plugin.seen["qname"] == ""
    assert plugin.seen["qtype"] == 0


# ---------------------------------------------------------------------------
# TSIG key-config assembly branches
# ---------------------------------------------------------------------------


def test_snapshot_tsig_keys_extend_key_configs(
    monkeypatch: pytest.MonkeyPatch, _stub_from_wire
) -> None:
    """Brief: Snapshot tsig_keys feed verification and refusal on failure.

    Inputs:
      - monkeypatch: Pytest fixture installing snapshot + verify doubles.
      - _stub_from_wire: Fixture installing a had_tsig stub message.

    Outputs:
      - None; asserts the snapshot-key extend branch (lines 322-324) and a
        REFUSED response when MAC verification fails.
    """

    monkeypatch.setattr(
        "foghorn.runtime_config.get_runtime_snapshot",
        lambda: _snap(tsig_keys=[{"name": "k", "secret": "s"}]),
    )
    monkeypatch.setattr(
        "foghorn.plugins.resolve.zone_records.update_processor.verify_tsig_auth",
        lambda data, key_configs: (False, "bad mac", None),
    )
    _stub_from_wire(_stub_msg(had_tsig=True))

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(tsig_keys=[]),
    )

    assert result is not None
    assert result.rcode_name == "REFUSED"


def test_snapshot_failure_in_tsig_block_warns(
    monkeypatch: pytest.MonkeyPatch, _stub_from_wire, caplog
) -> None:
    """Brief: A failing snapshot lookup in the TSIG block warns and continues.

    Inputs:
      - monkeypatch: Pytest fixture making get_runtime_snapshot raise.
      - _stub_from_wire: Fixture installing a had_tsig stub message.
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the warn branch (lines 325-326) and the no-keys
        REFUSED response.
    """

    def _boom():
        raise RuntimeError("snapshot down")

    monkeypatch.setattr("foghorn.runtime_config.get_runtime_snapshot", _boom)
    _stub_from_wire(_stub_msg(had_tsig=True))

    with caplog.at_level(logging.WARNING, logger=opcode_mod.logger.name):
        result = _handle_non_query_opcode(
            opcode=int(dns.opcode.UPDATE),
            data=b"\x12\x34\x00\x00",
            client_ip="127.0.0.1",
            listener="udp",
            secure=False,
            handler=_handler(tsig_keys=[]),
        )

    assert result is not None
    assert result.rcode_name == "REFUSED"
    assert any(
        "best-effort operation failed" in rec.getMessage() for rec in caplog.records
    )


def test_handler_tsig_keys_mixed_types(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Dict handler keys are collected; non-dict entries skipped.

    Inputs:
      - monkeypatch: Pytest fixture installing a failing verify double.

    Outputs:
      - None; asserts the isinstance branch (lines 333-334) collects only
        the dict key and verification failure yields REFUSED.
    """

    monkeypatch.setattr(
        "foghorn.runtime_config.get_runtime_snapshot",
        lambda: _snap(tsig_keys=[]),
    )
    monkeypatch.setattr(
        "foghorn.plugins.resolve.zone_records.update_processor.verify_tsig_auth",
        lambda data, key_configs: (False, "nope", None),
    )
    monkeypatch.setattr(
        dns.message, "from_wire", lambda *a, **k: _stub_msg(had_tsig=True)
    )
    monkeypatch.setattr(
        dns.message,
        "make_response",
        lambda _m: SimpleNamespace(set_rcode=lambda rc: None, to_wire=lambda: b"resp"),
    )

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(tsig_keys=[{"name": "a"}, "not-a-dict"]),
    )

    assert result is not None
    assert result.rcode_name == "REFUSED"


class _BadTsigKeysHandler:
    """Brief: Handler whose tsig_keys property raises on access."""

    plugins: list = []

    @property
    def tsig_keys(self):
        raise RuntimeError("tsig_keys down")


def test_handler_tsig_keys_failure_warns(
    monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    """Brief: A raising tsig_keys property warns and yields no keys.

    Inputs:
      - monkeypatch: Pytest fixture installing snapshot and parse stubs.

    Outputs:
      - None; asserts the warn branch (lines 335-336) and the no-keys
        REFUSED response.
    """

    monkeypatch.setattr(
        "foghorn.runtime_config.get_runtime_snapshot",
        lambda: _snap(tsig_keys=[]),
    )
    monkeypatch.setattr(
        dns.message, "from_wire", lambda *a, **k: _stub_msg(had_tsig=True)
    )
    monkeypatch.setattr(
        dns.message,
        "make_response",
        lambda _m: SimpleNamespace(set_rcode=lambda rc: None, to_wire=lambda: b"resp"),
    )

    with caplog.at_level(logging.WARNING, logger=opcode_mod.logger.name):
        result = _handle_non_query_opcode(
            opcode=int(dns.opcode.UPDATE),
            data=b"\x12\x34\x00\x00",
            client_ip="127.0.0.1",
            listener="udp",
            secure=False,
            handler=_BadTsigKeysHandler(),
        )

    assert result is not None
    assert result.rcode_name == "REFUSED"
    assert any(
        "best-effort operation failed" in rec.getMessage() for rec in caplog.records
    )


class _BadPluginsHandler:
    """Brief: Handler whose plugins property raises on access."""

    tsig_keys = [{"name": "k"}]

    @property
    def plugins(self):
        raise RuntimeError("plugins down")


def test_plugins_property_failure_falls_back_to_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Raising plugins property yields empty lists in both scans.

    Inputs:
      - monkeypatch: Pytest fixture installing snapshot, verify and
        tsig-verify doubles plus parse stubs.

    Outputs:
      - None; asserts the except branches (lines 342-343, 494-495) proceed
        to the default NOTIMP response after successful TSIG verification.
    """

    monkeypatch.setattr(
        "foghorn.runtime_config.get_runtime_snapshot",
        lambda: _snap(tsig_keys=[]),
    )
    monkeypatch.setattr(
        "foghorn.plugins.resolve.zone_records.update_processor.verify_tsig_auth",
        lambda data, key_configs: (True, None, {"name": "k"}),
    )
    monkeypatch.setattr(
        "foghorn.servers.tsig_utils.verify_request_tsig",
        lambda data, cfgs: SimpleNamespace(
            ok=True, keyname="k", algorithm="hmac-sha256", request_msg=None
        ),
    )
    monkeypatch.setattr(
        dns.message, "from_wire", lambda *a, **k: _stub_msg(had_tsig=True)
    )
    monkeypatch.setattr(
        dns.message,
        "make_response",
        lambda _m: SimpleNamespace(set_rcode=lambda rc: None, to_wire=lambda: b"resp"),
    )

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_BadPluginsHandler(),
    )

    assert result is not None
    assert result.rcode_name == "NOTIMP"


def test_plugin_zone_scan_skips_malformed_entries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Malformed plugin zone configs are skipped during the key scan.

    Inputs:
      - monkeypatch: Pytest fixture installing parse stubs and a raising
        resolve_tsig_key_configs double.

    Outputs:
      - None; asserts the continue branches (lines 347, 350, 356, 364-365)
        and the eventual no-keys REFUSED response.
    """

    monkeypatch.setattr(
        "foghorn.runtime_config.get_runtime_snapshot",
        lambda: _snap(tsig_keys=[]),
    )

    def _boom(zone_cfg, source_loaders=None):  # noqa: ANN001
        raise RuntimeError("resolver down")

    monkeypatch.setattr(
        "foghorn.plugins.resolve.zone_records.update_helpers.resolve_tsig_key_configs",
        _boom,
    )
    monkeypatch.setattr(
        dns.message, "from_wire", lambda *a, **k: _stub_msg(had_tsig=True)
    )
    monkeypatch.setattr(
        dns.message,
        "make_response",
        lambda _m: SimpleNamespace(set_rcode=lambda rc: None, to_wire=lambda: b"resp"),
    )

    class _NoCfg:
        pass

    class _BadZones:
        _dns_update_config = {"zones": "not-a-list"}

    class _MixedZones:
        _dns_update_config = {"zones": ["not-a-dict", {"zone": "example.com"}]}

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(plugins=[_NoCfg(), _BadZones(), _MixedZones()], tsig_keys=[]),
    )

    assert result is not None
    assert result.rcode_name == "REFUSED"


# ---------------------------------------------------------------------------
# TSIG sign-context assembly and re-signing
# ---------------------------------------------------------------------------


def _real_response_wire() -> bytes:
    """Brief: Build a real NOERROR response wire.

    Inputs:
      - None.

    Outputs:
      - bytes: Parsed-by-dnslib response wire with QR set.
    """

    return dns.message.make_response(
        dns.message.make_query("example.com", "A")
    ).to_wire()


class _OverridePlugin:
    """Brief: Plugin returning a fixed override decision."""

    def __init__(self, response) -> None:  # noqa: ANN001
        self._response = response

    def handle_opcode(self, opcode, qname, qtype, raw_data, ctx):  # noqa: ANN001
        return PluginDecision(action="override", response=self._response)


def _install_tsig_doubles(monkeypatch: pytest.MonkeyPatch, vr) -> None:  # noqa: ANN001
    """Brief: Install snapshot/verify/parse doubles for TSIG-context tests.

    Inputs:
      - monkeypatch: Pytest fixture.
      - vr: Value returned by the verify_request_tsig double.

    Outputs:
      - None; patches get_runtime_snapshot, verify_tsig_auth,
        verify_request_tsig, and dns.message parse stubs.
    """

    monkeypatch.setattr(
        "foghorn.runtime_config.get_runtime_snapshot",
        lambda: _snap(tsig_keys=[]),
    )
    monkeypatch.setattr(
        "foghorn.plugins.resolve.zone_records.update_processor.verify_tsig_auth",
        lambda data, key_configs: (
            True,
            None,
            {"name": "k", "algorithm": "hmac-sha256"},
        ),
    )
    monkeypatch.setattr(
        "foghorn.servers.tsig_utils.verify_request_tsig", lambda data, cfgs: vr
    )
    monkeypatch.setattr(
        dns.message, "from_wire", lambda *a, **k: _stub_msg(had_tsig=True)
    )


def test_tsig_verify_success_signs_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Successful TSIG verification re-signs override responses.

    Inputs:
      - monkeypatch: Pytest fixture installing TSIG doubles and a signing
        double returning a fresh response wire.

    Outputs:
      - None; asserts the vr.ok context branch (lines 428-440) and the
        apply_client_tsig_to_response call (lines 471-479).
    """

    _install_tsig_doubles(
        monkeypatch,
        SimpleNamespace(
            ok=True, keyname="k", algorithm="hmac-sha256", request_msg=None
        ),
    )
    signed = _real_response_wire()
    monkeypatch.setattr(
        "foghorn.servers.tsig_utils.apply_client_tsig_to_response",
        lambda wire, tsig_ctx=None, key_configs=None, mode=None: signed,  # noqa: ANN001
    )

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(
            plugins=[_OverridePlugin(_real_response_wire())], tsig_keys=[{"name": "k"}]
        ),
    )

    assert result is not None
    assert result.wire == signed
    assert result.rcode_name == "NOERROR"


def test_tsig_verify_request_failure_uses_cfg_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A failed verify_request_tsig falls back to the cfg key name.

    Inputs:
      - monkeypatch: Pytest fixture installing TSIG doubles with a failing
        vr and a passthrough signing double.

    Outputs:
      - None; asserts the cfg-name context branch (lines 441-448) still
        signs via apply_client_tsig_to_response.
    """

    _install_tsig_doubles(
        monkeypatch,
        SimpleNamespace(ok=False, keyname=None, algorithm=None, request_msg=None),
    )
    passthrough = _real_response_wire()
    monkeypatch.setattr(
        "foghorn.servers.tsig_utils.apply_client_tsig_to_response",
        lambda wire, tsig_ctx=None, key_configs=None, mode=None: passthrough,  # noqa: ANN001
    )

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(
            plugins=[_OverridePlugin(_real_response_wire())], tsig_keys=[{"name": "k"}]
        ),
    )

    assert result is not None
    assert result.wire == passthrough


def test_tsig_verify_exception_and_sign_failure_keep_wire(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Sign-context assembly and re-sign failures keep the wire.

    Inputs:
      - monkeypatch: Pytest fixture installing a raising verify_request_tsig
        and a raising apply_client_tsig_to_response double.

    Outputs:
      - None; asserts the exception context branch (lines 449-457) and the
        sign-failure fallback (lines 480-481).
    """

    _install_tsig_doubles(monkeypatch, None)

    def _vr_boom(data, cfgs):  # noqa: ANN001
        raise RuntimeError("tsig verify down")

    monkeypatch.setattr("foghorn.servers.tsig_utils.verify_request_tsig", _vr_boom)

    def _apply_boom(wire, **kwargs):  # noqa: ANN001
        raise RuntimeError("sign down")

    monkeypatch.setattr(
        "foghorn.servers.tsig_utils.apply_client_tsig_to_response", _apply_boom
    )

    override_wire = _real_response_wire()
    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(
            plugins=[_OverridePlugin(override_wire)], tsig_keys=[{"name": "k"}]
        ),
    )

    assert result is not None
    # Sign failure keeps the (ID-rewritten) override wire unchanged otherwise.
    assert result.wire[:2] == b"\x12\x34"
    assert result.wire[2:] == override_wire[2:]
    assert result.rcode_name == "NOERROR"


# ---------------------------------------------------------------------------
# Plugin sort cache bound
# ---------------------------------------------------------------------------


def test_sort_cache_overflow_clears() -> None:
    """Brief: The plugin sort cache is cleared when it grows past 256.

    Inputs:
      - None.

    Outputs:
      - None; asserts the cache-bound branch (lines 502-503) empties the
        module cache after a miss-triggered store.
    """

    for i in range(1, 258):
        opcode_mod._OP_PLUGINS_SORT_CACHE[(i,)] = []

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(),
    )

    assert result is not None
    assert len(opcode_mod._OP_PLUGINS_SORT_CACHE) == 0


# ---------------------------------------------------------------------------
# Override response fixup failures
# ---------------------------------------------------------------------------


def test_override_set_response_id_failure_warns(
    monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    """Brief: A failing ID rewrite warns and keeps the override wire.

    Inputs:
      - monkeypatch: Pytest fixture making _set_response_id raise.
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the warn branch (lines 537-538) and a parseable
        NOERROR response.
    """

    def _boom(wire, mid):  # noqa: ANN001
        raise RuntimeError("id rewrite down")

    monkeypatch.setattr(opcode_mod, "_set_response_id", _boom)

    with caplog.at_level(logging.WARNING, logger=opcode_mod.logger.name):
        result = _handle_non_query_opcode(
            opcode=int(dns.opcode.UPDATE),
            data=b"\x12\x34\x00\x00",
            client_ip="127.0.0.1",
            listener="udp",
            secure=False,
            handler=_handler(plugins=[_OverridePlugin(_real_response_wire())]),
        )

    assert result is not None
    assert result.rcode_name == "NOERROR"
    assert any(
        "best-effort operation failed" in rec.getMessage() for rec in caplog.records
    )


def test_override_qr_fix_failure_yields_override_label(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A non-bytes override response fails the QR fixup safely.

    Inputs:
      - monkeypatch: Pytest fixture making _set_response_id pass through.

    Outputs:
      - None; asserts the warn branch (lines 546-547) and the synthetic
        OVERRIDE rcode name for unparseable output.
    """

    monkeypatch.setattr(opcode_mod, "_set_response_id", lambda wire, mid: wire)

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(plugins=[_OverridePlugin(object())]),
    )

    assert result is not None
    assert result.rcode_name == "OVERRIDE"


# ---------------------------------------------------------------------------
# Deny / default fallbacks with unparseable input
# ---------------------------------------------------------------------------


def test_deny_with_exotic_bytes_warns_and_refuses(
    caplog,
) -> None:
    """Brief: Deny fallback tolerates exotic bytes and a failing ID rewrite.

    Inputs:
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the mid-except branch (lines 578-579) and the
        _set_response_id warn branch (lines 587-588).
    """

    class _DenyPlugin:
        def handle_opcode(self, opcode, qname, qtype, raw_data, ctx):  # noqa: ANN001
            return PluginDecision(action="deny")

    with caplog.at_level(logging.WARNING, logger=opcode_mod.logger.name):
        result = _handle_non_query_opcode(
            opcode=int(dns.opcode.UPDATE),
            data=_ExplodingBytes(b"\x12\x34\x00\x00"),
            client_ip="127.0.0.1",
            listener="udp",
            secure=False,
            handler=_handler(plugins=[_DenyPlugin()]),
        )

    assert result is not None
    assert result.rcode_name == "REFUSED"
    resp = DNSRecord.parse(result.wire)
    assert resp.header.id == 0
    assert resp.header.rcode == RCODE.REFUSED
    assert any(
        "best-effort operation failed" in rec.getMessage() for rec in caplog.records
    )


def test_notimp_with_exotic_bytes_uses_zero_id() -> None:
    """Brief: Default NOTIMP tolerates exotic bytes in both ID reads.

    Inputs:
      - None.

    Outputs:
      - None; asserts the mid-except branches (lines 608-609, 615-616)
        yield a bare NOTIMP response.
    """

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=_ExplodingBytes(b"\x12\x34\x00\x00"),
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(),
    )

    assert result is not None
    assert result.rcode_name == "NOTIMP"
    resp = DNSRecord.parse(result.wire)
    assert resp.header.id == 0
    assert resp.header.rcode == RCODE.NOTIMP
