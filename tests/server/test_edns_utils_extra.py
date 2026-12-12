"""Brief: Gap-coverage tests for foghorn.servers.edns_utils defensive branches.

Inputs:
  - None (pytest monkeypatch/caplog fixtures supply doubles where needed).

Outputs:
  - None; asserts ECS parse/serialize/upsert/strip edge cases, EDNS envelope
    clamping, EDE attachment, COOKIE secret decoding, cookie generation and
    validation rollover, and BADCOOKIE response assembly.
"""

from __future__ import annotations

import ipaddress
from types import SimpleNamespace

import pytest
from dnslib import DNSHeader, DNSRecord, EDNS0, EDNSOption, QTYPE

import foghorn.servers.edns_utils as edns


@pytest.fixture(autouse=True)
def _clean_module_state():
    """Brief: Reset module-local clamp-warn set around each test.

    Inputs:
      - None.

    Outputs:
      - None; yields with an empty _EDNS_PAYLOAD_CLAMP_WARNED, restored after.
    """

    saved = set(edns._EDNS_PAYLOAD_CLAMP_WARNED)
    edns._EDNS_PAYLOAD_CLAMP_WARNED.clear()
    yield
    edns._EDNS_PAYLOAD_CLAMP_WARNED.clear()
    edns._EDNS_PAYLOAD_CLAMP_WARNED.update(saved)


class _RaisesInt:
    """Brief: Truthy object whose __int__ always raises."""

    def __bool__(self) -> bool:
        return True

    def __int__(self) -> int:
        raise RuntimeError("int down")


class _RaisesBytes:
    """Brief: Truthy object whose bytes() conversion always raises."""

    def __bool__(self) -> bool:
        return True

    def __bytes__(self) -> bytes:
        raise RuntimeError("bytes down")


class _StrRaises:
    """Brief: Truthy object whose __str__ always raises."""

    def __bool__(self) -> bool:
        return True

    def __str__(self) -> str:
        raise RuntimeError("str down")


class _RaisesAr:
    """Brief: Request-like stub whose ar property raises."""

    @property
    def ar(self):
        raise RuntimeError("ar down")


class _BadCodeOpt(EDNSOption):
    """Brief: EDNSOption subclass whose code property raises."""

    def __init__(self) -> None:
        pass

    @property
    def code(self):
        raise RuntimeError("code down")


class _BadDataOpt8(EDNSOption):
    """Brief: EDNSOption code 8 whose data property raises."""

    def __init__(self) -> None:
        pass

    @property
    def code(self):
        return 8

    @property
    def data(self):
        raise RuntimeError("data down")


def _ecs_payload_v4(
    source: int = 24, scope: int = 0, addr: bytes = b"\x0a\x00\x00"
) -> bytes:
    """Brief: Build a minimal valid IPv4 ECS option payload.

    Inputs:
      - source: Source prefix bits.
      - scope: Scope prefix bits.
      - addr: Prefix address bytes (ceil(source/8) long).

    Outputs:
      - bytes: RFC 7871 payload for family 1.
    """

    return b"\x00\x01" + bytes([source, scope]) + addr


def _valid_ecs() -> dict:
    """Brief: Return a normalized ECS mapping accepted by serialize_ecs_option.

    Inputs:
      - None.

    Outputs:
      - dict: family 1, /24 network 10.0.0.0.
    """

    return {
        "family": 1,
        "source_prefix": 24,
        "scope_prefix": 0,
        "address": "10.0.0.0",
    }


def test_mask_prefix_zero_length():
    """Brief: Zero prefix length yields empty bytes.

    Inputs:
      - prefix_len=0.

    Outputs:
      - b"" returned.
    """

    assert edns._mask_prefix_bytes(b"\xff\xff", 0, 32) == b""
    assert edns._mask_prefix_bytes(b"\xff\xff", -5, 32) == b""


def test_mask_prefix_partial_bits():
    """Brief: Non-byte-aligned prefix masks trailing bits.

    Inputs:
      - 12-bit and 20-bit prefixes over 0xff bytes.

    Outputs:
      - Host bits zeroed beyond prefix length.
    """

    assert edns._mask_prefix_bytes(b"\xff\xff", 12, 32) == b"\xff\xf0"
    # ceil(4/8)=1 byte kept; only the top 4 bits survive the mask.
    assert edns._mask_prefix_bytes(b"\xff\xff", 4, 32) == b"\xf0"
    # ceil(20/8)=3 bytes kept; the padded third byte gets the 4-bit mask.
    assert edns._mask_prefix_bytes(b"\xff\xff\xff", 20, 32) == b"\xff\xff\xf0"
    # Output length is ceil(prefix_len/8) bytes, not the raw input length.
    assert edns._mask_prefix_bytes(b"\xff\xff\x00", 9, 32) == b"\xff\x80"


def test_mask_prefix_full_width():
    """Brief: Prefix at or above family width returns raw bytes.

    Inputs:
      - prefix_len=32 for a 32-bit family.

    Outputs:
      - Copy of raw input.
    """

    assert edns._mask_prefix_bytes(b"\x0a\x00", 32, 32) == b"\x0a\x00"


def test_family_bits_v6_and_unknown():
    """Brief: Family 2 maps to 128-bit IPv6; unknown families map to None.

    Inputs:
      - family codes 2 and 3.

    Outputs:
      - (128, IPv6Address) and None.
    """

    bits, cls = edns._family_bits_and_class(2)
    assert bits == 128 and cls is ipaddress.IPv6Address
    assert edns._family_bits_and_class(3) is None
    assert edns._family_bits_and_class(0) is None


def test_parse_ecs_payload_bytes_raises(monkeypatch):
    """Brief: Payload whose bytes() conversion fails parses as None.

    Inputs:
      - _RaisesBytes() as payload.

    Outputs:
      - None without raising.
    """

    assert edns.parse_ecs_option_payload(_RaisesBytes()) is None


def test_parse_ecs_payload_too_short():
    """Brief: Payload shorter than 4 header bytes is rejected.

    Inputs:
      - Two raw bytes.

    Outputs:
      - None.
    """

    assert edns.parse_ecs_option_payload(b"\x00\x01") is None


def test_parse_ecs_payload_unknown_family():
    """Brief: Unsupported ECS family code is rejected.

    Inputs:
      - family=3 payload.

    Outputs:
      - None.
    """

    assert edns.parse_ecs_option_payload(b"\x00\x03\x00\x00") is None


def test_parse_ecs_payload_source_prefix_out_of_range():
    """Brief: IPv4 source prefix above 32 is rejected.

    Inputs:
      - family=1, source_prefix=33.

    Outputs:
      - None.
    """

    assert edns.parse_ecs_option_payload(b"\x00\x01\x21\x00") is None


def test_parse_ecs_payload_scope_prefix_out_of_range():
    """Brief: Scope prefix above family width is rejected.

    Inputs:
      - family=1, source_prefix=24, scope_prefix=33.

    Outputs:
      - None.
    """

    assert edns.parse_ecs_option_payload(b"\x00\x01\x18\x21\x0a\x00\x00") is None


def test_parse_ecs_payload_truncated_address():
    """Brief: Address bytes shorter than the prefix needs are rejected.

    Inputs:
      - family=1, source_prefix=24 but only 2 address bytes.

    Outputs:
      - None.
    """

    assert edns.parse_ecs_option_payload(b"\x00\x01\x18\x00\x0a\x0a") is None


def test_parse_ecs_payload_address_class_raises(monkeypatch):
    """Brief: Over-long masked address makes ipaddress construction fail.

    Inputs:
      - _mask_prefix_bytes patched to return 20 bytes for a family-2 ECS.

    Outputs:
      - None from the address-class except branch.
    """

    monkeypatch.setattr(
        edns, "_mask_prefix_bytes", lambda raw, plen, bits: b"\x11" * 20
    )
    payload = b"\x00\x02\x00\x00"
    assert edns.parse_ecs_option_payload(payload) is None


def test_parse_ecs_payload_network_raises(monkeypatch):
    """Brief: ip_network failure after a valid address parses as None.

    Inputs:
      - ipaddress.ip_network patched to raise.

    Outputs:
      - None from the network except branch.
    """

    def _boom(*args, **kwargs):
        raise ValueError("network down")

    monkeypatch.setattr(ipaddress, "ip_network", _boom)
    assert edns.parse_ecs_option_payload(_ecs_payload_v4()) is None


def test_parse_ecs_payload_happy():
    """Brief: Valid IPv4 ECS payload normalizes to network fields.

    Inputs:
      - family 1, /24, 10.0.0.0.

    Outputs:
      - Dict with subnet 10.0.0.0/24.
    """

    parsed = edns.parse_ecs_option_payload(_ecs_payload_v4())
    assert parsed is not None
    assert parsed["family"] == 1
    assert parsed["subnet"] == "10.0.0.0/24"
    assert parsed["address"] == "10.0.0.0"


def test_parse_ecs_option_wrong_type():
    """Brief: Non-EDNSOption input parses as None.

    Inputs:
      - String and None candidates.

    Outputs:
      - None for both.
    """

    assert edns.parse_ecs_option("nope") is None
    assert edns.parse_ecs_option(None) is None


def test_parse_ecs_option_wrong_code():
    """Brief: Option with code other than 8 is ignored.

    Inputs:
      - EDNSOption code 9.

    Outputs:
      - None.
    """

    assert edns.parse_ecs_option(EDNSOption(9, _ecs_payload_v4())) is None


def test_parse_ecs_option_code_raises():
    """Brief: Option whose code property raises is ignored.

    Inputs:
      - _BadCodeOpt instance.

    Outputs:
      - None without propagating.
    """

    assert edns.parse_ecs_option(_BadCodeOpt()) is None


def test_parse_ecs_option_data_raises():
    """Brief: Option whose data property raises falls back to empty payload.

    Inputs:
      - _BadDataOpt8 instance (code 8, data raises).

    Outputs:
      - None (empty payload too short) without propagating.
    """

    assert edns.parse_ecs_option(_BadDataOpt8()) is None


def test_parse_ecs_from_request_skips_non_opt():
    """Brief: Additional-section entries that are not OPT are skipped.

    Inputs:
      - Stub request whose ar holds a non-OPT record.

    Outputs:
      - None.
    """

    req = SimpleNamespace(ar=[SimpleNamespace(rtype=QTYPE.A)])
    assert edns.parse_ecs_from_request(req) is None


def test_parse_ecs_from_request_ar_raises():
    """Brief: Request whose ar property raises parses as None.

    Inputs:
      - _RaisesAr stub.

    Outputs:
      - None without propagating.
    """

    assert edns.parse_ecs_from_request(_RaisesAr()) is None


def test_parse_ecs_from_request_happy():
    """Brief: First valid ECS option in the additional section is returned.

    Inputs:
      - Request with OPT carrying an ECS option.

    Outputs:
      - Parsed ECS dict.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    req.ar[0].rdata.append(EDNSOption(8, _ecs_payload_v4()))
    parsed = edns.parse_ecs_from_request(req)
    assert parsed is not None
    assert parsed["subnet"] == "10.0.0.0/24"


def test_serialize_not_dict():
    """Brief: Non-dict ECS input serializes to None.

    Inputs:
      - List and None inputs.

    Outputs:
      - None for both.
    """

    assert edns.serialize_ecs_option([]) is None
    assert edns.serialize_ecs_option(None) is None


def test_serialize_bad_family_int():
    """Brief: Non-integer family fails int() and serializes to None.

    Inputs:
      - ECS mapping with family=None and family="x".

    Outputs:
      - None for both.
    """

    ecs = _valid_ecs()
    ecs["family"] = None
    assert edns.serialize_ecs_option(ecs) is None
    ecs["family"] = "x"
    assert edns.serialize_ecs_option(ecs) is None


def test_serialize_unknown_family():
    """Brief: Family outside 1/2 serializes to None.

    Inputs:
      - family=3.

    Outputs:
      - None.
    """

    ecs = _valid_ecs()
    ecs["family"] = 3
    assert edns.serialize_ecs_option(ecs) is None


def test_serialize_prefix_out_of_range():
    """Brief: Source and scope prefixes beyond family width are rejected.

    Inputs:
      - family=1 with source_prefix=33, then scope_prefix=33.

    Outputs:
      - None for both.
    """

    ecs = _valid_ecs()
    ecs["source_prefix"] = 33
    assert edns.serialize_ecs_option(ecs) is None
    ecs["source_prefix"] = 24
    ecs["scope_prefix"] = 33
    assert edns.serialize_ecs_option(ecs) is None


def test_serialize_missing_or_bad_address():
    """Brief: Empty or unparsable address text serializes to None.

    Inputs:
      - address="" then address="nope".

    Outputs:
      - None for both.
    """

    ecs = _valid_ecs()
    ecs["address"] = ""
    assert edns.serialize_ecs_option(ecs) is None
    ecs["address"] = "nope"
    assert edns.serialize_ecs_option(ecs) is None


def test_serialize_address_family_mismatch():
    """Brief: IPv4 address with family 2 and IPv6 address with family 1 fail.

    Inputs:
      - family=2 + "10.0.0.0", then family=1 + "2001:db8::1".

    Outputs:
      - None for both.
    """

    ecs = _valid_ecs()
    ecs["family"] = 2
    ecs["address"] = "10.0.0.0"
    assert edns.serialize_ecs_option(ecs) is None
    ecs["family"] = 1
    ecs["address"] = "2001:db8::1"
    assert edns.serialize_ecs_option(ecs) is None


def test_serialize_network_raises(monkeypatch):
    """Brief: ip_network failure during serialization yields None.

    Inputs:
      - ipaddress.ip_network patched to raise.

    Outputs:
      - None from the network except branch.
    """

    def _boom(*args, **kwargs):
        raise ValueError("network down")

    monkeypatch.setattr(ipaddress, "ip_network", _boom)
    assert edns.serialize_ecs_option(_valid_ecs()) is None


def test_serialize_happy_roundtrip():
    """Brief: Valid ECS mapping round-trips through parse.

    Inputs:
      - family 1, /24, 10.1.2.0.

    Outputs:
      - EDNSOption code 8 whose payload re-parses to the same subnet.
    """

    ecs = _valid_ecs()
    ecs["address"] = "10.1.2.0"
    opt = edns.serialize_ecs_option(ecs)
    assert isinstance(opt, EDNSOption)
    assert int(opt.code) == 8
    parsed = edns.parse_ecs_option_payload(opt.data)
    assert parsed is not None
    assert parsed["subnet"] == "10.1.2.0/24"


def test_synthesize_bad_client_ip():
    """Brief: Unparsable transport IP synthesizes no ECS.

    Inputs:
      - client_ip="garbage".

    Outputs:
      - None.
    """

    assert (
        edns.synthesize_ecs_from_client_ip("garbage", ipv4_prefix=24, ipv6_prefix=48)
        is None
    )


def test_synthesize_v6():
    """Brief: IPv6 source IP maps to family 2 with clamped prefixes.

    Inputs:
      - client_ip="2001:db8::1", ipv6_prefix=999 (clamped to 128).

    Outputs:
      - family 2 ECS with source_prefix 128.
    """

    ecs = edns.synthesize_ecs_from_client_ip(
        "2001:db8::1", ipv4_prefix=24, ipv6_prefix=999, scope_prefix=-5
    )
    assert ecs is not None
    assert ecs["family"] == 2
    assert ecs["source_prefix"] == 128
    assert ecs["scope_prefix"] == 0


def test_synthesize_network_raises(monkeypatch):
    """Brief: ip_network failure after IP parse yields None.

    Inputs:
      - ipaddress.ip_network patched to raise.

    Outputs:
      - None.
    """

    def _boom(*args, **kwargs):
        raise ValueError("network down")

    monkeypatch.setattr(ipaddress, "ip_network", _boom)
    assert (
        edns.synthesize_ecs_from_client_ip("10.0.0.1", ipv4_prefix=24, ipv6_prefix=48)
        is None
    )


def test_upsert_invalid_ecs_returns_false():
    """Brief: Unserializable ECS mapping aborts upsert before touching request.

    Inputs:
      - Empty ECS dict and a bare request.

    Outputs:
      - False.
    """

    req = DNSRecord.question("example.com", "A")
    assert edns.upsert_ecs_option(req, {}) is False


def test_upsert_ar_scan_raises_returns_false():
    """Brief: Request whose ar property raises aborts upsert.

    Inputs:
      - _RaisesAr stub plus valid ECS.

    Outputs:
      - False without propagating.
    """

    assert edns.upsert_ecs_option(_RaisesAr(), _valid_ecs()) is False


def test_upsert_no_opt_and_create_disabled():
    """Brief: Missing OPT with create disabled returns False.

    Inputs:
      - Request without EDNS, create_opt_if_missing=False.

    Outputs:
      - False and request still has no OPT.
    """

    req = DNSRecord.question("example.com", "A")
    assert (
        edns.upsert_ecs_option(req, _valid_ecs(), create_opt_if_missing=False) is False
    )
    assert req.ar == []


def test_upsert_creates_opt_and_preserves_do_bit():
    """Brief: Created OPT inherits the DO bit from a hidden prior OPT.

    Inputs:
      - Stub request whose first ar scan is empty but the DO-bit scan sees an
        OPT with ttl 0x8000.

    Outputs:
      - True; created OPT carries flags "do" and the ECS option.
    """

    class _DoBitReq:
        def __init__(self):
            self._ar = []
            self._scan = 0
            self._do_opt = SimpleNamespace(rtype=QTYPE.OPT, ttl=0x8000, rdata=[])

        @property
        def ar(self):
            self._scan += 1
            if self._scan == 1:
                return []
            if self._scan == 2 and not self._ar:
                return [self._do_opt]
            return self._ar

        def add_ar(self, rr):
            self._ar.append(rr)

    req = _DoBitReq()
    assert edns.upsert_ecs_option(req, _valid_ecs(), preserve_do_bit=True) is True
    created = req._ar[0]
    assert int(created.rclass) == 1232
    assert created.ttl & 0x8000
    codes = [int(o.code) for o in created.rdata]
    assert codes == [8]


def test_upsert_create_but_opt_missing_after_add():
    """Brief: add_ar that stores nothing leaves upsert returning False.

    Inputs:
      - Stub request with no-op add_ar and always-empty ar.

    Outputs:
      - False.
    """

    class _NoopAddArReq:
        @property
        def ar(self):
            return []

        def add_ar(self, rr):
            pass

    assert edns.upsert_ecs_option(_NoopAddArReq(), _valid_ecs()) is False


def test_upsert_replaces_non_list_rdata():
    """Brief: OPT with non-list rdata gets a fresh list on upsert.

    Inputs:
      - OPT stub whose rdata is a string.

    Outputs:
      - True; rdata becomes a list holding only the ECS option.
    """

    opt = SimpleNamespace(rtype=QTYPE.OPT, ttl=0, rdata="notalist")
    req = SimpleNamespace(ar=[opt], add_ar=lambda rr: None)
    assert edns.upsert_ecs_option(req, _valid_ecs()) is True
    assert isinstance(opt.rdata, list)
    assert [int(o.code) for o in opt.rdata] == [8]


def test_upsert_filters_existing_ecs_and_keeps_bad_code_opt():
    """Brief: Existing ECS is replaced; options whose code raises are kept.

    Inputs:
      - OPT rdata with ECS(8), _BadCodeOpt, and code-4 option.

    Outputs:
      - True; result holds BadCodeOpt, code-4 option, and the new ECS.
    """

    bad = _BadCodeOpt()
    other = EDNSOption(4, b"\x00")
    opt = SimpleNamespace(
        rtype=QTYPE.OPT,
        ttl=0,
        rdata=[EDNSOption(8, _ecs_payload_v4()), bad, other],
    )
    req = SimpleNamespace(ar=[opt], add_ar=lambda rr: None)
    assert edns.upsert_ecs_option(req, _valid_ecs()) is True
    assert opt.rdata == [bad, other, opt.rdata[-1]]
    assert int(opt.rdata[-1].code) == 8
    assert len(opt.rdata) == 3


def test_strip_removes_ecs_and_skips_non_opt():
    """Brief: ECS options are removed; non-OPT and non-list rdata skipped.

    Inputs:
      - Request with a non-OPT record, an OPT with string rdata, and an OPT
        holding ECS(8), code-4 option and a non-EDNSOption stub.

    Outputs:
      - True; only code-4 option and the stub remain.
    """

    stub = "not-an-option"
    four = EDNSOption(4, b"\x00")
    ecs_rr = SimpleNamespace(
        rtype=QTYPE.OPT, ttl=0, rdata=[EDNSOption(8, _ecs_payload_v4()), four, stub]
    )
    other_rr = SimpleNamespace(rtype=QTYPE.A, ttl=0, rdata=[])
    string_rr = SimpleNamespace(rtype=QTYPE.OPT, ttl=0, rdata="notalist")
    req = SimpleNamespace(ar=[other_rr, string_rr, ecs_rr])
    assert edns.strip_ecs_options_from_request(req) is True
    assert ecs_rr.rdata == [four, stub]


def test_strip_keeps_options_when_code_raises():
    """Brief: Options whose code property raises are preserved, not removed.

    Inputs:
      - OPT rdata holding only _BadCodeOpt.

    Outputs:
      - False; rdata unchanged.
    """

    bad = _BadCodeOpt()
    opt = SimpleNamespace(rtype=QTYPE.OPT, ttl=0, rdata=[bad])
    req = SimpleNamespace(ar=[opt])
    assert edns.strip_ecs_options_from_request(req) is False
    assert opt.rdata == [bad]


def test_strip_outer_exception_returns_changed():
    """Brief: Request whose ar raises yields the current changed flag.

    Inputs:
      - _RaisesAr stub.

    Outputs:
      - False without propagating.
    """

    assert edns.strip_ecs_options_from_request(_RaisesAr()) is False


def test_client_udp_rclass_raises():
    """Brief: OPT whose rclass fails int() falls back to 512.

    Inputs:
      - OPT stub with rclass=_RaisesInt().

    Outputs:
      - 512.
    """

    opt = SimpleNamespace(rtype=QTYPE.OPT, rclass=_RaisesInt())
    req = SimpleNamespace(ar=[opt])
    assert edns.client_udp_payload_limit(req) == 512


def test_client_udp_ar_raises():
    """Brief: Request whose ar raises falls back to 512.

    Inputs:
      - _RaisesAr stub.

    Outputs:
      - 512.
    """

    assert edns.client_udp_payload_limit(_RaisesAr()) == 512


def test_client_udp_values():
    """Brief: Advertised payload is clamped up to 512 and defaults without EDNS.

    Inputs:
      - OPT rclasses 1232, 0, -1 and a request with no OPT.

    Outputs:
      - 1232, 512, 512, 512.
    """

    def _req(rclass):
        return SimpleNamespace(ar=[SimpleNamespace(rtype=QTYPE.OPT, rclass=rclass)])

    assert edns.client_udp_payload_limit(_req(1232)) == 1232
    assert edns.client_udp_payload_limit(_req(0)) == 512
    assert edns.client_udp_payload_limit(_req(-1)) == 512
    assert edns.client_udp_payload_limit(SimpleNamespace(ar=[])) == 512


def test_ensure_no_opt_is_noop():
    """Brief: Request without OPT is left untouched.

    Inputs:
      - Bare DNSRecord request.

    Outputs:
      - ar remains empty.
    """

    req = DNSRecord.question("example.com", "A")
    edns.ensure_edns_request(req, dnssec_mode="off", edns_udp_payload=1232)
    assert req.ar == []


def test_ensure_ttl_raises_treated_as_zero():
    """Brief: OPT whose ttl fails int() is treated as ttl 0.

    Inputs:
      - OPT stub with ttl=_RaisesInt(), rclass=1232.

    Outputs:
      - rclass clamped to server ceiling, ttl reset without DO bit.
    """

    opt = SimpleNamespace(rtype=QTYPE.OPT, ttl=_RaisesInt(), rclass=1232)
    req = SimpleNamespace(ar=[opt])
    edns.ensure_edns_request(req, dnssec_mode="off", edns_udp_payload=4096)
    assert int(opt.rclass) == 1232
    assert int(opt.ttl) == 0


def test_ensure_server_max_raises_uses_default():
    """Brief: Non-integer server ceiling falls back to 1232.

    Inputs:
      - Real EDNS0 with rclass=512, edns_udp_payload=_RaisesInt().

    Outputs:
      - Payload stays 512 (min of client and default ceiling).
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=512))
    edns.ensure_edns_request(req, dnssec_mode="off", edns_udp_payload=_RaisesInt())
    assert int(req.ar[0].rclass) == 512


def test_ensure_clamps_low_ceiling():
    """Brief: Server ceiling below 512 is raised to the minimum.

    Inputs:
      - Client rclass 1232, server ceiling 64.

    Outputs:
      - Payload 512.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    edns.ensure_edns_request(req, dnssec_mode="off", edns_udp_payload=64)
    assert int(req.ar[0].rclass) == 512


def test_ensure_clamps_high_ceiling_warns_once(caplog):
    """Brief: Ceiling above 4096 clamps and warns only once per value.

    Inputs:
      - Server ceiling 5000 applied twice.

    Outputs:
      - Payload capped at 4096; single clamp warning.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    with caplog.at_level("WARNING", logger="foghorn.server"):
        edns.ensure_edns_request(req, dnssec_mode="off", edns_udp_payload=5000)
        edns.ensure_edns_request(req, dnssec_mode="off", edns_udp_payload=5000)
    assert int(req.ar[0].rclass) == 1232
    clamp_warnings = [
        r for r in caplog.records if "Clamping edns_udp_payload" in r.getMessage()
    ]
    assert len(clamp_warnings) == 1


def test_ensure_client_payload_raises_uses_server_max():
    """Brief: OPT whose rclass fails int() gets the server ceiling.

    Inputs:
      - OPT stub with rclass=_RaisesInt(), server ceiling 1232.

    Outputs:
      - rclass becomes 1232.
    """

    opt = SimpleNamespace(rtype=QTYPE.OPT, ttl=0, rclass=_RaisesInt())
    req = SimpleNamespace(ar=[opt])
    edns.ensure_edns_request(req, dnssec_mode="off", edns_udp_payload=1232)
    assert int(opt.rclass) == 1232


def test_ensure_client_payload_zero_uses_server_max():
    """Brief: Zero client payload advertises the server ceiling.

    Inputs:
      - OPT stub with rclass=0, server ceiling 1232.

    Outputs:
      - rclass becomes 1232.
    """

    opt = SimpleNamespace(rtype=QTYPE.OPT, ttl=0, rclass=0)
    req = SimpleNamespace(ar=[opt])
    edns.ensure_edns_request(req, dnssec_mode="off", edns_udp_payload=1232)
    assert int(opt.rclass) == 1232


def test_ensure_preserves_ext_rcode_version_and_do():
    """Brief: Extended RCODE, version and DO bits survive clamping.

    Inputs:
      - EDNS0 ttl encoding ext-rcode 1, version 2, DO set; ceiling 4096.

    Outputs:
      - ttl keeps 0x01, 0x02 and 0x8000 fields; payload unchanged.
    """

    req = DNSRecord.question("example.com", "A")
    opt = EDNS0(udp_len=1232)
    opt.ttl = (1 << 24) | (2 << 16) | 0x8000
    req.add_ar(opt)
    edns.ensure_edns_request(req, dnssec_mode="off", edns_udp_payload=4096)
    assert int(opt.rclass) == 1232
    assert int(opt.ttl) == (1 << 24) | (2 << 16) | 0x8000


def test_echo_resp_without_opt_receives_copy():
    """Brief: Response without OPT gets a deep copy of the client OPT.

    Inputs:
      - Request with EDNS0, empty response.

    Outputs:
      - Response ar holds one OPT.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    resp = DNSRecord(DNSHeader(id=req.header.id, qr=1))
    edns.echo_client_edns(req, resp)
    assert len(resp.ar) == 1
    assert resp.ar[0] is not req.ar[0]


def test_echo_resp_with_existing_opt_unchanged():
    """Brief: Response that already carries OPT is left alone.

    Inputs:
      - Request and response both with an OPT.

    Outputs:
      - Response ar still holds only its own OPT.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    resp = DNSRecord(DNSHeader(id=req.header.id, qr=1))
    own = EDNS0(udp_len=512)
    resp.add_ar(own)
    edns.echo_client_edns(req, resp)
    assert resp.ar == [own]


def test_echo_req_ar_raises_is_noop():
    """Brief: Request whose ar raises leaves the response untouched.

    Inputs:
      - _RaisesAr request, empty response.

    Outputs:
      - Response ar stays empty; no exception.
    """

    resp = DNSRecord(DNSHeader(id=1, qr=1))
    edns.echo_client_edns(_RaisesAr(), resp)
    assert resp.ar == []


def test_ede_runtime_snapshot_failure_disables():
    """Brief: Runtime snapshot failure forces EDE off without raising.

    Inputs:
      - get_runtime_snapshot patched to raise; enable_ede=None.

    Outputs:
      - Response keeps no OPT.
    """

    import foghorn.runtime_config as runtime_config

    def _boom():
        raise RuntimeError("snapshot down")

    monkey = pytest.MonkeyPatch()
    monkey.setattr(runtime_config, "get_runtime_snapshot", _boom)
    try:
        req = DNSRecord.question("example.com", "A")
        req.add_ar(EDNS0(udp_len=1232))
        resp = DNSRecord(DNSHeader(id=req.header.id, qr=1))
        edns.attach_ede_option(req, resp, 7, enable_ede=None)
        assert resp.ar == []
    finally:
        monkey.undo()


def test_ede_disabled_gate():
    """Brief: Explicit disable skips EDE attachment.

    Inputs:
      - enable_ede=False with client EDNS present.

    Outputs:
      - Response keeps no OPT.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    resp = DNSRecord(DNSHeader(id=req.header.id, qr=1))
    edns.attach_ede_option(req, resp, 7, enable_ede=False)
    assert resp.ar == []


def test_ede_no_client_opts():
    """Brief: Request without EDNS gets no EDE even when enabled.

    Inputs:
      - Bare request, enable_ede=True.

    Outputs:
      - Response keeps no OPT.
    """

    req = DNSRecord.question("example.com", "A")
    resp = DNSRecord(DNSHeader(id=req.header.id, qr=1))
    edns.attach_ede_option(req, resp, 7, enable_ede=True)
    assert resp.ar == []


def test_ede_opt_missing_after_add_returns():
    """Brief: Response that never materializes an OPT after add_ar bails out.

    Inputs:
      - Response stub with no-op add_ar and empty ar.

    Outputs:
      - No exception; stub ar stays empty.
    """

    class _NoopArResp:
        def __init__(self):
            self.ar = []

        def add_ar(self, rr):
            pass

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    resp = _NoopArResp()
    edns.attach_ede_option(req, resp, 7, enable_ede=True)
    assert resp.ar == []


def _ede_options(opt_rr):
    """Brief: Collect EDE (code 15) options from an OPT record.

    Inputs:
      - opt_rr: OPT RR whose rdata holds options.

    Outputs:
      - list[EDNSOption]: EDE options found.
    """

    return [o for o in opt_rr.rdata if int(o.code) == 15]


def test_ede_info_code_raises_uses_zero():
    """Brief: Non-integer info code serializes as 0.

    Inputs:
      - info_code=_RaisesInt(), no text.

    Outputs:
      - EDE option payload b"\\x00\\x00".
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    resp = DNSRecord(DNSHeader(id=req.header.id, qr=1))
    edns.attach_ede_option(req, resp, _RaisesInt(), enable_ede=True)
    edes = _ede_options(resp.ar[0])
    assert len(edes) == 1
    assert edes[0].data == b"\x00\x00"


def test_ede_long_text_truncated_to_255():
    """Brief: EDE text longer than 255 bytes is truncated.

    Inputs:
      - 300-char ASCII text.

    Outputs:
      - Payload is 2 code bytes + 255 text bytes.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    resp = DNSRecord(DNSHeader(id=req.header.id, qr=1))
    edns.attach_ede_option(req, resp, 5, "x" * 300, enable_ede=True)
    edes = _ede_options(resp.ar[0])
    assert len(edes) == 1
    assert len(edes[0].data) == 2 + 255
    assert edes[0].data[:2] == b"\x00\x05"


def test_ede_text_str_raises_keeps_code_only():
    """Brief: Text whose str() raises leaves only the info code in payload.

    Inputs:
      - _StrRaises() text, enable_ede=True.

    Outputs:
      - EDE payload is just the 2-byte code; no exception.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    resp = DNSRecord(DNSHeader(id=req.header.id, qr=1))
    edns.attach_ede_option(req, resp, 5, _StrRaises(), enable_ede=True)
    edes = _ede_options(resp.ar[0])
    assert len(edes) == 1
    assert edes[0].data == b"\x00\x05"


def test_ede_resp_ar_raises_is_noop():
    """Brief: Response whose ar raises is skipped via the outer handler.

    Inputs:
      - Response stub with raising ar property, enable_ede=True.

    Outputs:
      - No exception.
    """

    class _RaisesArResp:
        @property
        def ar(self):
            raise RuntimeError("ar down")

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    edns.attach_ede_option(req, _RaisesArResp(), 7, enable_ede=True)


def test_ede_happy_attaches_text():
    """Brief: Enabled EDE appends code 15 with text to a copied OPT.

    Inputs:
      - Client EDNS request, empty response, info code 4, text "SERVFAIL".

    Outputs:
      - Response OPT holds the EDE option with code and UTF-8 text.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    resp = DNSRecord(DNSHeader(id=req.header.id, qr=1))
    edns.attach_ede_option(req, resp, 4, "SERVFAIL", enable_ede=True)
    edes = _ede_options(resp.ar[0])
    assert len(edes) == 1
    assert edes[0].data == b"\x00\x04" + b"SERVFAIL"


def test_decode_cookie_secret_none():
    """Brief: None secret decodes to None.

    Inputs:
      - value=None.

    Outputs:
      - None.
    """

    assert edns.decode_cookie_secret(None) is None


def test_decode_cookie_secret_bytes_like():
    """Brief: bytes/bytearray/memoryview inputs pass through as bytes.

    Inputs:
      - b"key", b"", bytearray(b"abc"), memoryview(b"x").

    Outputs:
      - b"key", None, b"abc", b"x".
    """

    assert edns.decode_cookie_secret(b"key") == b"key"
    assert edns.decode_cookie_secret(b"") is None
    assert edns.decode_cookie_secret(bytearray(b"abc")) == b"abc"
    assert edns.decode_cookie_secret(memoryview(b"x")) == b"x"


def test_decode_cookie_secret_blank_string():
    """Brief: Whitespace-only text decodes to None.

    Inputs:
      - "   ".

    Outputs:
      - None.
    """

    assert edns.decode_cookie_secret("   ") is None


def test_decode_cookie_secret_base64():
    """Brief: Valid base64 text decodes to raw bytes.

    Inputs:
      - "aGVsbG8=".

    Outputs:
      - b"hello".
    """

    assert edns.decode_cookie_secret("aGVsbG8=") == b"hello"


def test_decode_cookie_secret_b64_raises_then_utf8():
    """Brief: Non-ASCII text fails base64 and falls back to UTF-8.

    Inputs:
      - "é" (b64decode raises ValueError).

    Outputs:
      - UTF-8 bytes b"\\xc3\\xa9".
    """

    assert edns.decode_cookie_secret("é") == "é".encode("utf-8")


def test_decode_cookie_secret_hex_path():
    """Brief: Even-length hex text (invalid base64) decodes via fromhex.

    Inputs:
      - "001122" (b64decode raises; hex branch runs).

    Outputs:
      - b"\\x00\\x11\\x22".
    """

    assert edns.decode_cookie_secret("001122") == b"\x00\x11\x22"


def test_decode_cookie_secret_hex_with_separators():
    """Brief: Colons and spaces are stripped before hex decoding.

    Inputs:
      - "00:11 22".

    Outputs:
      - b"\\x00\\x11\\x22".
    """

    assert edns.decode_cookie_secret("00:11 22") == b"\x00\x11\x22"


def test_decode_cookie_secret_odd_non_hex_falls_back():
    """Brief: Text that is neither base64 nor hex becomes UTF-8 bytes.

    Inputs:
      - "zz" and "abc".

    Outputs:
      - b"zz" and b"abc".
    """

    assert edns.decode_cookie_secret("zz") == b"zz"
    assert edns.decode_cookie_secret("abc") == b"abc"


def test_canonical_client_ip_bytes_empty():
    """Brief: Empty or None client IP canonicalizes to empty bytes.

    Inputs:
      - "" and None.

    Outputs:
      - b"" for both.
    """

    assert edns._canonical_client_ip_bytes("") == b""
    assert edns._canonical_client_ip_bytes(None) == b""


def test_canonical_client_ip_bytes_unparsable_lowercases():
    """Brief: Unparsable IP text falls back to lowercased UTF-8.

    Inputs:
      - "NOT_AN_IP".

    Outputs:
      - b"not_an_ip".
    """

    assert edns._canonical_client_ip_bytes("NOT_AN_IP") == b"not_an_ip"


def test_canonical_client_ip_bytes_packed():
    """Brief: Parsed IPv4/IPv6 canonicalize to packed bytes.

    Inputs:
      - " 10.0.0.1 " and "2001:db8::1".

    Outputs:
      - ipaddress packed representations.
    """

    assert edns._canonical_client_ip_bytes(" 10.0.0.1 ") == b"\x0a\x00\x00\x01"
    assert (
        edns._canonical_client_ip_bytes("2001:db8::1")
        == ipaddress.IPv6Address("2001:db8::1").packed
    )


def test_parse_cookie_payload_bytes_raises():
    """Brief: Payload whose bytes() fails parses to None.

    Inputs:
      - _RaisesBytes().

    Outputs:
      - None.
    """

    assert edns.parse_cookie_option_payload(_RaisesBytes()) is None


def test_parse_cookie_payload_lengths():
    """Brief: Length rules for client-only, full and malformed cookies.

    Inputs:
      - 5, 8, 9, 24 and 41 byte payloads.

    Outputs:
      - None, client-only dict, None, full dict, None.
    """

    assert edns.parse_cookie_option_payload(b"short") is None
    only = edns.parse_cookie_option_payload(b"\x01" * 8)
    assert only == {"client_cookie": b"\x01" * 8, "server_cookie": None}
    assert edns.parse_cookie_option_payload(b"\x01" * 9) is None
    full = edns.parse_cookie_option_payload(b"\x01" * 8 + b"\x02" * 16)
    assert full["client_cookie"] == b"\x01" * 8
    assert full["server_cookie"] == b"\x02" * 16
    assert edns.parse_cookie_option_payload(b"\x01" * 41) is None


def _req_with_cookie(
    client: bytes = b"\x01" * 8, server: bytes | None = None, udp_len: int = 1232
) -> DNSRecord:
    """Brief: Build a request carrying a COOKIE EDNS option.

    Inputs:
      - client: 8-byte client cookie.
      - server: Optional server cookie bytes.
      - udp_len: Advertised EDNS payload.

    Outputs:
      - DNSRecord with one OPT holding the cookie option.
    """

    req = DNSRecord.question("example.com", "A")
    opt = EDNS0(udp_len=udp_len)
    payload = client + (server if server is not None else b"")
    opt.rdata.append(EDNSOption(10, payload))
    req.add_ar(opt)
    return req


def test_parse_cookie_from_request_skips_junk_and_bad_options():
    """Brief: Non-option junk, bad code and bad data are skipped.

    Inputs:
      - OPT rdata holding "junk", _BadCodeOpt, a code-10 option whose data
        raises, then a valid cookie option.

    Outputs:
      - Parsed cookie dict from the valid option.
    """

    class _BadCookieData(EDNSOption):
        def __init__(self) -> None:
            pass

        @property
        def code(self):
            return 10

        @property
        def data(self):
            raise RuntimeError("data down")

    req = DNSRecord.question("example.com", "A")
    opt = EDNS0(udp_len=1232)
    opt.rdata.append("junk")
    opt.rdata.append(_BadCodeOpt())
    opt.rdata.append(_BadCookieData())
    opt.rdata.append(EDNSOption(10, b"\x01" * 8))
    req.add_ar(opt)
    parsed = edns.parse_cookie_from_request(req)
    assert parsed == {"client_cookie": b"\x01" * 8, "server_cookie": None}


def test_parse_cookie_from_request_ar_raises():
    """Brief: Request whose ar raises parses to None.

    Inputs:
      - _RaisesAr stub.

    Outputs:
      - None.
    """

    assert edns.parse_cookie_from_request(_RaisesAr()) is None


def test_parse_cookie_from_request_absent():
    """Brief: Request without COOKIE option parses to None.

    Inputs:
      - Request with plain EDNS0.

    Outputs:
      - None.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    assert edns.parse_cookie_from_request(req) is None


def test_parse_cookie_from_request_happy():
    """Brief: Full client+server cookie parses from a request.

    Inputs:
      - _req_with_cookie with 8+16 byte payload.

    Outputs:
      - Parsed dict with both parts.
    """

    parsed = edns.parse_cookie_from_request(_req_with_cookie(server=b"\x02" * 16))
    assert parsed is not None
    assert parsed["client_cookie"] == b"\x01" * 8
    assert parsed["server_cookie"] == b"\x02" * 16


def test_extract_client_cookie_non_bytes(monkeypatch):
    """Brief: Parsed cookie whose client part is not bytes yields None.

    Inputs:
      - parse_cookie_from_request patched to return a string client cookie.

    Outputs:
      - None.
    """

    monkeypatch.setattr(
        edns,
        "parse_cookie_from_request",
        lambda req: {"client_cookie": "str", "server_cookie": None},
    )
    assert (
        edns.extract_client_cookie_from_request(DNSRecord.question("e.com", "A"))
        is None
    )


def test_extract_client_cookie_wrong_length(monkeypatch):
    """Brief: Client cookie shorter than 8 bytes yields None.

    Inputs:
      - parse_cookie_from_request patched to return b"short".

    Outputs:
      - None.
    """

    monkeypatch.setattr(
        edns,
        "parse_cookie_from_request",
        lambda req: {"client_cookie": b"short", "server_cookie": None},
    )
    assert (
        edns.extract_client_cookie_from_request(DNSRecord.question("e.com", "A"))
        is None
    )


def test_extract_client_cookie_happy_and_absent():
    """Brief: Eight-byte client cookie is extracted; absent cookie yields None.

    Inputs:
      - Request with cookie option and a request without.

    Outputs:
      - b"\\x01"*8 and None.
    """

    assert edns.extract_client_cookie_from_request(_req_with_cookie()) == b"\x01" * 8
    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    assert edns.extract_client_cookie_from_request(req) is None


def test_generate_server_cookie_validation():
    """Brief: Bad client cookie length or empty secret raises ValueError.

    Inputs:
      - 7-byte client cookie; then valid cookie with b"" and None secrets.

    Outputs:
      - ValueError for each.
    """

    with pytest.raises(ValueError):
        edns.generate_server_cookie(
            client_cookie=b"\x01" * 7, client_ip="1.2.3.4", secret=b"k"
        )
    with pytest.raises(ValueError):
        edns.generate_server_cookie(
            client_cookie=b"\x01" * 8, client_ip="1.2.3.4", secret=b""
        )
    with pytest.raises(ValueError):
        edns.generate_server_cookie(
            client_cookie=b"\x01" * 8, client_ip="1.2.3.4", secret=None
        )


def test_generate_server_cookie_structure_and_determinism():
    """Brief: Generated cookie is 16 bytes, versioned, and deterministic.

    Inputs:
      - Fixed client cookie/IP/secret/now; key_id 0 and 1.

    Outputs:
      - Stable 16-byte cookies; differing key_id or IP changes the cookie.
    """

    cc = b"\x01" * 8
    kw = dict(client_cookie=cc, client_ip="192.0.2.7", secret=b"topsecret", now=1000)
    first = edns.generate_server_cookie(**kw)
    assert first == edns.generate_server_cookie(**kw)
    assert len(first) == 16
    assert first[0] == 1  # version
    assert first[1] == 0  # current key id
    other_kid = edns.generate_server_cookie(**{**kw, "key_id": 1})
    assert other_kid != first and other_kid[1] == 1
    other_ip = edns.generate_server_cookie(**{**kw, "client_ip": "192.0.2.8"})
    assert other_ip != first


_NOW = 1_700_000_000


def _mint(
    cc: bytes = b"\x01" * 8,
    client_ip: str = "192.0.2.7",
    secret: bytes = b"topsecret",
    key_id: int = 0,
    now: int = _NOW,
) -> bytes:
    """Brief: Mint a server cookie with fixed inputs.

    Inputs:
      - Cookie generation parameters.

    Outputs:
      - bytes: 16-byte server cookie.
    """

    return edns.generate_server_cookie(
        client_cookie=cc, client_ip=client_ip, secret=secret, key_id=key_id, now=now
    )


def test_validate_cookie_bytes_raise():
    """Brief: Cookies whose bytes() conversion fails validate as False.

    Inputs:
      - _RaisesBytes() as server_cookie; then as client_cookie.

    Outputs:
      - False for both.
    """

    sc = _mint()
    base = dict(client_ip="1.2.3.4", secret=b"k", now=_NOW)
    assert (
        edns.validate_server_cookie(
            client_cookie=b"\x01" * 8, server_cookie=_RaisesBytes(), **base
        )
        is False
    )
    assert (
        edns.validate_server_cookie(
            client_cookie=_RaisesBytes(), server_cookie=sc, **base
        )
        is False
    )


def test_validate_wrong_lengths():
    """Brief: Wrong client or server cookie length validates as False.

    Inputs:
      - 7-byte client cookie; 15-byte server cookie.

    Outputs:
      - False for both.
    """

    kw = dict(client_ip="1.2.3.4", secret=b"k", now=_NOW)
    assert (
        edns.validate_server_cookie(
            client_cookie=b"\x01" * 7, server_cookie=_mint(), **kw
        )
        is False
    )
    assert (
        edns.validate_server_cookie(
            client_cookie=b"\x01" * 8, server_cookie=b"\x01\x00" + b"\x00" * 13, **kw
        )
        is False
    )


def test_validate_bad_version_and_key_id():
    """Brief: Unknown cookie version or key id validates as False.

    Inputs:
      - Server cookie with version 2; then key id 5.

    Outputs:
      - False for both.
    """

    kw = dict(client_cookie=b"\x01" * 8, client_ip="1.2.3.4", secret=b"k", now=_NOW)
    assert (
        edns.validate_server_cookie(server_cookie=b"\x02\x00" + b"\x00" * 14, **kw)
        is False
    )
    assert (
        edns.validate_server_cookie(server_cookie=b"\x01\x05" + b"\x00" * 14, **kw)
        is False
    )


def test_validate_lifetime_raises_uses_default():
    """Brief: Non-integer lifetime falls back to the 86400 default.

    Inputs:
      - Fresh cookie, lifetime_seconds=_RaisesInt().

    Outputs:
      - True (cookie still within default lifetime).
    """

    sc = _mint()
    assert (
        edns.validate_server_cookie(
            client_cookie=b"\x01" * 8,
            server_cookie=sc,
            client_ip="192.0.2.7",
            secret=b"topsecret",
            lifetime_seconds=_RaisesInt(),
            now=_NOW,
        )
        is True
    )


def test_validate_future_cookie_rejected():
    """Brief: Cookie timestamp beyond the future skew window is rejected.

    Inputs:
      - Cookie minted 120s ahead of validation time.

    Outputs:
      - False.
    """

    sc = _mint(now=_NOW + 120)
    assert (
        edns.validate_server_cookie(
            client_cookie=b"\x01" * 8,
            server_cookie=sc,
            client_ip="192.0.2.7",
            secret=b"topsecret",
            now=_NOW,
        )
        is False
    )


def test_validate_expired_cookie_rejected():
    """Brief: Cookie older than its lifetime is rejected.

    Inputs:
      - Cookie minted 100000s ago, lifetime 10s.

    Outputs:
      - False.
    """

    sc = _mint(now=_NOW - 100000)
    assert (
        edns.validate_server_cookie(
            client_cookie=b"\x01" * 8,
            server_cookie=sc,
            client_ip="192.0.2.7",
            secret=b"topsecret",
            lifetime_seconds=10,
            now=_NOW,
        )
        is False
    )


def test_validate_happy_and_rollover():
    """Brief: Current-key and old-key rollover cookies both validate.

    Inputs:
      - Cookie minted with key_id 0 under current secret; cookie minted with
        key_id 1 under the old secret.

    Outputs:
      - True for both.
    """

    current = _mint(secret=b"current", key_id=0)
    old = _mint(secret=b"old", key_id=1)
    kw = dict(client_cookie=b"\x01" * 8, client_ip="192.0.2.7", now=_NOW)
    assert (
        edns.validate_server_cookie(server_cookie=current, secret=b"current", **kw)
        is True
    )
    assert (
        edns.validate_server_cookie(
            server_cookie=old, secret=b"current", secret_old=b"old", **kw
        )
        is True
    )


def test_validate_fallback_ignores_key_id_tag():
    """Brief: Cookie tagged old-key but minted with the current secret still
    validates via the key-id-agnostic fallback.

    Inputs:
      - Cookie minted with current secret under key_id 1; validated with only
        the current secret configured.

    Outputs:
      - True.
    """

    sc = _mint(secret=b"current", key_id=1)
    assert (
        edns.validate_server_cookie(
            client_cookie=b"\x01" * 8,
            server_cookie=sc,
            client_ip="192.0.2.7",
            secret=b"current",
            now=_NOW,
        )
        is True
    )


def test_validate_no_or_wrong_secrets():
    """Brief: Missing secrets or a wrong secret validate as False.

    Inputs:
      - secret=None; then secret=b"wrong".

    Outputs:
      - False for both.
    """

    sc = _mint(secret=b"topsecret")
    kw = dict(client_cookie=b"\x01" * 8, client_ip="192.0.2.7", now=_NOW)
    assert edns.validate_server_cookie(server_cookie=sc, secret=None, **kw) is False
    assert edns.validate_server_cookie(server_cookie=sc, secret=b"wrong", **kw) is False


def test_classify_none_without_cookie():
    """Brief: Request without COOKIE parses as none.

    Inputs:
      - Plain EDNS request.

    Outputs:
      - "none".
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    assert edns.classify_request_cookie(req, client_ip="1.2.3.4", secret=b"k") == "none"


def test_classify_client_not_bytes(monkeypatch):
    """Brief: Parsed cookie without a bytes client part classifies as none.

    Inputs:
      - parse_cookie_from_request patched to return client_cookie=None.

    Outputs:
      - "none".
    """

    monkeypatch.setattr(
        edns,
        "parse_cookie_from_request",
        lambda req: {"client_cookie": None, "server_cookie": None},
    )
    req = DNSRecord.question("example.com", "A")
    assert edns.classify_request_cookie(req, client_ip="1.2.3.4", secret=b"k") == "none"


def test_classify_client_only():
    """Brief: Eight-byte-only cookie classifies as client_only.

    Inputs:
      - _req_with_cookie without a server part.

    Outputs:
      - "client_only".
    """

    req = _req_with_cookie()
    assert (
        edns.classify_request_cookie(req, client_ip="1.2.3.4", secret=b"k")
        == "client_only"
    )


def test_classify_valid_and_invalid():
    """Brief: Well-formed and garbage server cookies classify valid/invalid.

    Inputs:
      - Request with minted server cookie; request with junk server cookie.

    Outputs:
      - "valid" then "invalid".
    """

    sc = _mint(secret=b"topsecret")
    good = _req_with_cookie(server=sc)
    assert (
        edns.classify_request_cookie(
            good, client_ip="192.0.2.7", secret=b"topsecret", now=_NOW
        )
        == "valid"
    )
    bad = _req_with_cookie(server=b"\x01\x00" + b"\x00" * 14)
    assert (
        edns.classify_request_cookie(
            bad, client_ip="192.0.2.7", secret=b"topsecret", now=_NOW
        )
        == "invalid"
    )


def _opt_of(msg: DNSRecord):
    """Brief: Return the first OPT record of a parsed message.

    Inputs:
      - msg: Parsed DNSRecord.

    Outputs:
      - RR: The OPT record, or None when absent.
    """

    for rr in msg.ar:
        if getattr(rr, "rtype", None) == QTYPE.OPT:
            return rr
    return None


def _cookie_options(opt_rr):
    """Brief: Collect COOKIE (code 10) options from an OPT record.

    Inputs:
      - opt_rr: OPT RR.

    Outputs:
      - list[EDNSOption]: COOKIE options found.
    """

    return [o for o in opt_rr.rdata if int(o.code) == 10]


def test_badcookie_header_id_raises_and_reply_fallback():
    """Brief: Bad request id plus missing reply() fall back to a fresh header.

    Inputs:
      - Stub request whose header.id raises and which has no reply method.

    Outputs:
      - Packed 12+ byte response with rcode 23 (low nibble 7, ext 1) and OPT.
    """

    class _NoReplyReq:
        def __init__(self):
            self.header = SimpleNamespace(id=_RaisesInt())

    wire = edns.build_badcookie_response(
        _NoReplyReq(), client_ip="1.2.3.4", secret=b"k", now=_NOW
    )
    msg = DNSRecord.parse(wire)
    assert int(msg.header.rcode) & 0x0F == 7
    opt = _opt_of(msg)
    assert opt is not None
    assert (int(opt.ttl) >> 24) & 0xFF == 1


def test_badcookie_q_add_question_raises(monkeypatch):
    """Brief: Fallback response copy of the question failing is warned.

    Inputs:
      - Stub request whose reply() raises and whose q is non-None;
        DNSRecord.add_question patched to raise.

    Outputs:
      - Packed fallback header with rcode 7; no exception.
    """

    class _ReqWithQ:
        def __init__(self):
            self.header = SimpleNamespace(id=7)
            self.q = object()

        def reply(self):
            raise RuntimeError("reply down")

    def _boom(self, *q):
        raise RuntimeError("add_question down")

    monkeypatch.setattr(DNSRecord, "add_question", _boom)
    wire = edns.build_badcookie_response(
        _ReqWithQ(), client_ip="1.2.3.4", secret=b"k", now=_NOW
    )
    assert len(wire) >= 12
    assert wire[0:2] == b"\x00\x07"
    assert wire[2] & 0x80
    # RCODE lives in the low nibble of byte 3 (RA bit sits above it).
    assert wire[3] & 0x0F == 7


def test_badcookie_rcode_set_raises():
    """Brief: Response header rejecting rcode assignment is warned and skipped.

    Inputs:
      - Stub response whose header raises on rcode set.

    Outputs:
      - Stub pack bytes returned; no exception.
    """

    class _NoRcodeHeader:
        def __setattr__(self, name, value):
            if name == "rcode":
                raise RuntimeError("rcode down")
            object.__setattr__(self, name, value)

    class _RespStub:
        def __init__(self):
            self.header = _NoRcodeHeader()
            self.ar = []

        def add_ar(self, rr):
            self.ar.append(rr)

        def pack(self):
            return b"\x01\x02"

    class _ReqStub:
        def __init__(self):
            self.header = SimpleNamespace(id=9)

        def reply(self):
            return _RespStub()

    wire = edns.build_badcookie_response(
        _ReqStub(), client_ip="1.2.3.4", secret=b"k", now=_NOW
    )
    assert wire == b"\x01\x02"


def test_badcookie_echo_raises(monkeypatch):
    """Brief: echo_client_edns failure is warned and the flow continues.

    Inputs:
      - echo_client_edns patched to raise; real EDNS request.

    Outputs:
      - Packed response with OPT copied by the ext-rcode branch instead.
    """

    def _boom(*args, **kwargs):
        raise RuntimeError("echo down")

    monkeypatch.setattr(edns, "echo_client_edns", _boom)
    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    wire = edns.build_badcookie_response(req, client_ip="1.2.3.4", secret=b"k")
    msg = DNSRecord.parse(wire)
    assert int(msg.header.rcode) & 0x0F == 7
    assert _opt_of(msg) is not None


def test_badcookie_client_opts_carry_ext_rcode():
    """Brief: Client EDNS without cookie yields BADCOOKIE with ext RCODE 23.

    Inputs:
      - Real request with plain EDNS0.

    Outputs:
      - Parsed response: rcode low 7, OPT ext-rcode high 1, no cookie option.
    """

    req = DNSRecord.question("example.com", "A")
    req.add_ar(EDNS0(udp_len=1232))
    wire = edns.build_badcookie_response(req, client_ip="1.2.3.4", secret=b"k")
    msg = DNSRecord.parse(wire)
    assert int(msg.header.rcode) & 0x0F == 7
    opt = _opt_of(msg)
    assert opt is not None
    assert (int(opt.ttl) >> 24) & 0xFF == 1
    assert _cookie_options(opt) == []


def test_badcookie_secret_empty_skips_cookie_block():
    """Brief: Empty secret skips server-cookie attachment.

    Inputs:
      - Request with a client cookie; secret=b"".

    Outputs:
      - Response carries no COOKIE option.
    """

    req = _req_with_cookie()
    wire = edns.build_badcookie_response(req, client_ip="1.2.3.4", secret=b"")
    msg = DNSRecord.parse(wire)
    opt = _opt_of(msg)
    assert opt is not None
    assert _cookie_options(opt) == []


def test_badcookie_attaches_server_cookie():
    """Brief: BADCOOKIE response carries a fresh valid server cookie.

    Inputs:
      - Request with 8-byte client cookie; fixed secret and now.

    Outputs:
      - Parsed response whose COOKIE option validates against the secret.
    """

    req = _req_with_cookie(client=b"\x01" * 8)
    wire = edns.build_badcookie_response(
        req, client_ip="192.0.2.7", secret=b"topsecret", now=_NOW
    )
    msg = DNSRecord.parse(wire)
    opt = _opt_of(msg)
    opts = _cookie_options(opt)
    assert len(opts) == 1
    payload = opts[0].data
    assert payload[:8] == b"\x01" * 8
    server = payload[8:]
    assert len(server) == 16
    assert (
        edns.validate_server_cookie(
            client_cookie=b"\x01" * 8,
            server_cookie=server,
            client_ip="192.0.2.7",
            secret=b"topsecret",
            now=_NOW,
        )
        is True
    )
    assert (int(opt.ttl) >> 24) & 0xFF == 1


def test_badcookie_generate_cookie_raises(monkeypatch):
    """Brief: Server-cookie generation failure leaves a cookie-free response.

    Inputs:
      - generate_server_cookie patched to raise; request with client cookie.

    Outputs:
      - Parsed response without COOKIE option; no exception.
    """

    def _boom(*args, **kwargs):
        raise RuntimeError("cookie down")

    monkeypatch.setattr(edns, "generate_server_cookie", _boom)
    req = _req_with_cookie()
    wire = edns.build_badcookie_response(req, client_ip="1.2.3.4", secret=b"k")
    msg = DNSRecord.parse(wire)
    opt = _opt_of(msg)
    assert opt is not None
    assert _cookie_options(opt) == []


def test_badcookie_opt_synthesized_when_response_hides_additions():
    """Brief: Response OPT invisible to scans gets a synthesized OPT for cookie.

    Inputs:
      - Stub response whose ar always reads empty while add_ar stores privately.

    Outputs:
      - Stub pack bytes returned; no exception.
    """

    class _HiddenArResp:
        def __init__(self):
            self._ar = []
            self.header = DNSHeader(id=9, qr=1, ra=1)

        @property
        def ar(self):
            return []

        def add_ar(self, rr):
            self._ar.append(rr)

        def pack(self):
            return b"\xab\xcd"

    class _ReqStub:
        def __init__(self, inner):
            self._inner = inner
            self.header = SimpleNamespace(id=9)

        @property
        def ar(self):
            return self._inner.ar

        def reply(self):
            return _HiddenArResp()

    inner = _req_with_cookie()
    wire = edns.build_badcookie_response(
        _ReqStub(inner), client_ip="1.2.3.4", secret=b"k", now=_NOW
    )
    assert wire == b"\xab\xcd"


def test_badcookie_rdata_not_list_replaced():
    """Brief: Pre-seeded OPT with non-list rdata is reset before cookie attach.

    Inputs:
      - Response carrying a stub OPT whose rdata is a string; request with a
        client cookie; stub pack fails so the header fallback proves assembly.

    Outputs:
      - 12-byte fallback header with id, QR and rcode 7 set.
    """

    opt = SimpleNamespace(rtype=QTYPE.OPT, ttl=0, rclass=0, rdata="notalist")
    resp = DNSRecord(DNSHeader(id=4, qr=1))
    resp.add_ar(opt)
    inner = _req_with_cookie()

    class _ReqStub:
        def __init__(self):
            self.header = SimpleNamespace(id=4)

        @property
        def ar(self):
            return inner.ar

        def reply(self):
            return resp

    wire = edns.build_badcookie_response(
        _ReqStub(), client_ip="1.2.3.4", secret=b"k", now=_NOW
    )
    # Stub OPT breaks resp.pack(); the minimal fallback header is returned.
    assert wire == bytes([0, 4, 0x80, 7, 0, 0, 0, 0, 0, 0, 0, 0])
    assert isinstance(opt.rdata, list)
    assert len(_cookie_options(opt)) == 1


def test_badcookie_ttl_raises_uses_zero():
    """Brief: OPT ttl failing int() is treated as 0 and ext RCODE still set.

    Inputs:
      - Response stub OPT whose ttl raises; pack fails (stub) so the fallback
        header is observed.

    Outputs:
      - 12-byte fallback header; stub ttl overwritten with ext-rcode 1.
    """

    opt = SimpleNamespace(rtype=QTYPE.OPT, ttl=_RaisesInt(), rclass=0, rdata=[])
    resp = DNSRecord(DNSHeader(id=3, qr=1))
    resp.add_ar(opt)

    class _ReqStub:
        def __init__(self):
            self.header = SimpleNamespace(id=3)

        def reply(self):
            return resp

    wire = edns.build_badcookie_response(_ReqStub(), client_ip="1.2.3.4", secret=b"k")
    assert wire == bytes([0, 3, 0x80, 7, 0, 0, 0, 0, 0, 0, 0, 0])
    assert int(opt.ttl) == (1 << 24)


def test_badcookie_pack_raises_returns_header_fallback():
    """Brief: Unpackable response falls back to a 12-byte BADCOOKIE header.

    Inputs:
      - Stub response whose pack() raises; request id 0xBEEF.

    Outputs:
      - Exact 12-byte header with id 0xBEEF, QR=1, rcode 7.
    """

    class _PackRaisesResp:
        def __init__(self):
            self.header = DNSHeader(id=0xBEEF, qr=1, ra=1)
            self.ar = []

        def add_ar(self, rr):
            self.ar.append(rr)

        def pack(self):
            raise RuntimeError("pack down")

    class _ReqStub:
        def __init__(self):
            self.header = SimpleNamespace(id=0xBEEF)

        def reply(self):
            return _PackRaisesResp()

    wire = edns.build_badcookie_response(_ReqStub(), client_ip="1.2.3.4", secret=b"k")
    assert wire == bytes([0xBE, 0xEF, 0x80, 7, 0, 0, 0, 0, 0, 0, 0, 0])
