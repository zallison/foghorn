"""Brief: Gap-coverage tests for foghorn.servers.server_opcode defensive branches.

Inputs:
  - None (pytest monkeypatch/caplog fixtures supply doubles where needed).

Outputs:
  - None; asserts bucket pruning, size/rate/allowlist refusals with exotic
    inputs, malformed qname resets, plugin sort cache bounds, override
    fixups, and warn-suppressed fallback paths. The dispatcher no longer
    verifies TSIG (the dead had_tsig key-scan block was removed);
    TSIG-signed non-QUERY opcodes are authenticated by their own plugins.
"""

from __future__ import annotations

import builtins
import logging
from types import SimpleNamespace

import dns.message
import dns.opcode
import dns.rcode
import pytest
from dnslib import RCODE, DNSRecord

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


def _stub_msg(*, question=None):
    """Brief: Build a stub parsed message for monkeypatched from_wire.

    Inputs:
      - question: Optional list of question stubs.

    Outputs:
      - SimpleNamespace: Stub message with question/id.

    Notes:
      - No had_tsig attribute: the dispatcher no longer reads it (the dead
        TSIG key-scan block was removed); TSIG-signed non-QUERY opcodes are
        authenticated by their own plugins.
    """

    return SimpleNamespace(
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

    data = _ExplodingBytes(b"\x12\x34" + b"x" * (int(opcode_mod.MAX_NON_QUERY_BYTES) - 1))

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

    def _fake_import(name, globals=None, locals=None, fromlist=(), level=0):  # noqa: ANN001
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


class _BadPluginsHandler:
    """Brief: Handler whose plugins property raises on access."""

    tsig_keys = [{"name": "k"}]

    @property
    def plugins(self):
        raise RuntimeError("plugins down")


def test_plugins_property_failure_falls_back_to_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A raising plugins property falls back to an empty plugin list.

    Inputs:
      - monkeypatch: Pytest fixture installing parse stubs.

    Outputs:
      - None; asserts the dispatch scan's except branch proceeds to the
        default NOTIMP response.
    """

    monkeypatch.setattr(dns.message, "from_wire", lambda *a, **k: _stub_msg())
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


# ---------------------------------------------------------------------------
# Override re-sign seam (no-op passthrough)
# ---------------------------------------------------------------------------


def _real_response_wire() -> bytes:
    """Brief: Build a real NOERROR response wire.

    Inputs:
      - None.

    Outputs:
      - bytes: Parsed-by-dnslib response wire with QR set.
    """

    return dns.message.make_response(dns.message.make_query("example.com", "A")).to_wire()


class _OverridePlugin:
    """Brief: Plugin returning a fixed override decision."""

    def __init__(self, response) -> None:  # noqa: ANN001
        self._response = response

    def handle_opcode(self, opcode, qname, qtype, raw_data, ctx):  # noqa: ANN001
        return PluginDecision(action="override", response=self._response)


def test_override_response_passes_through_resign_seam(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Override responses pass through the re-sign seam unchanged.

    Inputs:
      - monkeypatch: Pytest fixture recording apply_client_tsig_to_response
        calls.

    Outputs:
      - None; asserts the dispatcher no longer populates TSIG sign context,
        so the seam is a no-op: the override wire keeps its body and only
        receives the request ID / QR fixups.
    """

    calls: list = []

    def _apply_recorder(wire, **kwargs):  # noqa: ANN001, ANN202
        calls.append(wire)
        return wire

    monkeypatch.setattr("foghorn.servers.tsig_utils.apply_client_tsig_to_response", _apply_recorder)
    override_wire = _real_response_wire()

    result = _handle_non_query_opcode(
        opcode=int(dns.opcode.UPDATE),
        data=b"\x12\x34\x00\x00",
        client_ip="127.0.0.1",
        listener="udp",
        secure=False,
        handler=_handler(plugins=[_OverridePlugin(override_wire)]),
    )

    assert result is not None
    assert calls == []
    assert result.rcode_name == "NOERROR"
    # ID rewritten to the request ID; body otherwise untouched (no TSIG added).
    assert result.wire[:2] == b"\x12\x34"
    assert result.wire[2:] == override_wire[2:]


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


def test_override_set_response_id_failure_warns(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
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
    assert any("best-effort operation failed" in rec.getMessage() for rec in caplog.records)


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
    assert any("best-effort operation failed" in rec.getMessage() for rec in caplog.records)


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
