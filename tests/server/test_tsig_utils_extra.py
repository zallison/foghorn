"""Brief: Gap-coverage tests for foghorn.servers.tsig_utils error branches.

Inputs:
  - None (pytest monkeypatch fixture supplies doubles where needed).

Outputs:
  - None; asserts wire hints, keyring building, verification edge cases,
    TSIG stripping, response/query signing, and error-response builders.
"""

from __future__ import annotations

import base64
import logging
import sys

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.tsig
import dns.tsigkeyring
import pytest

import foghorn.servers.tsig_utils as tsig
from foghorn.servers.tsig_utils import (
    apply_client_tsig_to_response,
    build_tsig_error_response,
    build_tsig_keyring,
    normalize_upstream_tsig_config,
    resolve_features_tsig_keys,
    sign_query_wire_tsig,
    sign_response_tsig,
    strip_tsig_from_wire,
    verify_request_tsig,
    verify_response_tsig_wire,
    wire_may_contain_tsig,
)

_RAW_SECRET = b"0123456789abcdef0123456789abcdef"
_SECRET_B64 = base64.b64encode(_RAW_SECRET).decode("ascii")
_WRONG_SECRET_B64 = base64.b64encode(b"x" * 32).decode("ascii")
_KEY_NAME = "test-key.example."
_KEY_NAME_PLAIN = "test-key.example"


def _signed_query_wire(
    *, key_name: str = _KEY_NAME, secret: str = _SECRET_B64
) -> bytes:
    """Brief: Build a real TSIG-signed A query wire.

    Inputs:
      - key_name: TSIG key name to sign with.
      - secret: Base64 secret for the signing keyring.

    Outputs:
      - bytes: Signed query wire payload.
    """

    keyring = dns.tsigkeyring.from_text({key_name: secret})
    q = dns.message.make_query("example.com", dns.rdatatype.A)
    q.use_tsig(keyring=keyring, keyname=key_name, algorithm="hmac-sha256")
    return q.to_wire()


def _key_configs(*, secret: str = _SECRET_B64, name: str = _KEY_NAME) -> list[dict]:
    """Brief: Build a one-key TSIG key config list.

    Inputs:
      - secret: Base64 secret value.
      - name: Key name value.

    Outputs:
      - list[dict]: Config dict with name/secret/algorithm.
    """

    return [{"name": name, "secret": secret, "algorithm": "hmac-sha256"}]


# ---------------------------------------------------------------------------
# wire_may_contain_tsig
# ---------------------------------------------------------------------------


def test_wire_may_contain_tsig_rejects_non_wire_input() -> None:
    """Brief: Non-bytes input to wire_may_contain_tsig is False.

    Inputs:
      - None.

    Outputs:
      - None; asserts None and str inputs yield False (line 93 branch).
    """

    assert wire_may_contain_tsig(None) is False
    assert wire_may_contain_tsig("not-bytes") is False


def test_wire_may_contain_tsig_short_wire_is_false() -> None:
    """Brief: Wires shorter than a DNS header are False.

    Inputs:
      - None.

    Outputs:
      - None; asserts the len < 12 guard (line 96 branch).
    """

    assert wire_may_contain_tsig(b"\x00\x01\x00\x00") is False


def test_wire_may_contain_tsig_true_for_additional_records() -> None:
    """Brief: A header with ARCOUNT > 0 hints at TSIG presence.

    Inputs:
      - None.

    Outputs:
      - None; asserts True for a signed wire and False for an unsigned one.
    """

    assert wire_may_contain_tsig(_signed_query_wire()) is True
    unsigned = dns.message.make_query("example.com", dns.rdatatype.A).to_wire()
    assert wire_may_contain_tsig(unsigned) is False


# ---------------------------------------------------------------------------
# _detect_tsig_without_keyring (via verify_request_tsig with no keys)
# ---------------------------------------------------------------------------


def test_detect_tsig_without_keyring_malformed_wire_is_false() -> None:
    """Brief: Garbage wire detection logs and reports no TSIG.

    Inputs:
      - None.

    Outputs:
      - None; asserts the DNSException/ValueError branch (lines 116-119).
    """

    result = verify_request_tsig(b"\x00garbage", [])

    assert result.ok is False
    assert result.error_code == "no_keys"
    assert result.had_tsig is False


def test_detect_tsig_without_keyring_unsigned_wire_is_false() -> None:
    """Brief: A parseable unsigned wire reports had_tsig False.

    Inputs:
      - None.

    Outputs:
      - None; asserts the getattr(msg, 'had_tsig') branch (line 120).
    """

    unsigned = dns.message.make_query("example.com", dns.rdatatype.A).to_wire()
    result = verify_request_tsig(unsigned, [])

    assert result.error_code == "no_keys"
    assert result.had_tsig is False


def test_detect_tsig_without_keyring_signed_wire_is_true() -> None:
    """Brief: A signed wire with no keyring proves TSIG presence.

    Inputs:
      - None.

    Outputs:
      - None; asserts the UnknownTSIGKey branch returns had_tsig True.
    """

    result = verify_request_tsig(_signed_query_wire(), None)

    assert result.error_code == "no_keys"
    assert result.had_tsig is True


# ---------------------------------------------------------------------------
# build_tsig_keyring
# ---------------------------------------------------------------------------


def test_build_tsig_keyring_skips_non_dict_entries() -> None:
    """Brief: Non-dict entries in key configs are skipped.

    Inputs:
      - None.

    Outputs:
      - None; asserts the continue branch (line 139) keeps valid keys.
    """

    keyring, by_name = build_tsig_keyring(["not-a-dict", None, 42, *_key_configs()])

    assert keyring is not None
    assert list(by_name.keys()) == [_KEY_NAME]


def test_build_tsig_keyring_bad_secret_returns_none() -> None:
    """Brief: An undecodable secret collapses the keyring to None.

    Inputs:
      - None.

    Outputs:
      - None; asserts the from_text failure branch yields (None, {}).
    """

    keyring, by_name = build_tsig_keyring(_key_configs(secret="not!base64@@"))

    assert keyring is None
    assert by_name == {}


# ---------------------------------------------------------------------------
# build_tsig_keyring minimum-algorithm floor (#55) and dedupe warnings (#16)
# ---------------------------------------------------------------------------


def test_build_tsig_keyring_refuses_below_floor_algorithm() -> None:
    """Brief: Legacy hmac-md5/hmac-sha1 keys are refused at the default floor.

    Inputs:
      - None.

    Outputs:
      - None; asserts a below-floor key is skipped from the keyring (None when
        it is the only key) while still reported in by_name, and a warning names
        the key without the secret.
    """

    tsig._WARNED_KEYRING_DROPS.clear()

    md5_cfg = [{"name": _KEY_NAME, "secret": _SECRET_B64, "algorithm": "hmac-md5"}]
    sha1_cfg = [
        {"name": "sha1-key.example.", "secret": _SECRET_B64, "algorithm": "hmac-sha1"}
    ]

    records: list[str] = []

    class _Collector(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    handler = _Collector(level=logging.WARNING)
    tsig.logger.addHandler(handler)
    try:
        keyring, by_name = build_tsig_keyring(md5_cfg + sha1_cfg)
    finally:
        tsig.logger.removeHandler(handler)

    # Both keys are below the hmac-sha256 floor: no usable keyring.
    assert keyring is None
    # by_name still reports both configured keys so callers can surface them.
    assert set(by_name.keys()) == {_KEY_NAME, "sha1-key.example."}
    # Drop warnings name each skipped key and the floor; secret values never
    # appear. (The separate normalize weak-algorithm warning is not deduped and
    # is intentionally left as-is.)
    assert any(_KEY_NAME_PLAIN in m and "algorithm below" in m for m in records)
    assert any("sha1-key.example" in m and "algorithm below" in m for m in records)
    assert not any(_SECRET_B64 in m for m in records)


def test_build_tsig_keyring_lowered_floor_accepts_legacy_algorithm() -> None:
    """Brief: Lowering min_algorithm admits legacy keys for ancient peers.

    Inputs:
      - None.

    Outputs:
      - None; asserts an hmac-md5 key builds a usable keyring when the floor is
        explicitly lowered to hmac-md5.
    """

    tsig._WARNED_KEYRING_DROPS.clear()

    md5_cfg = [{"name": _KEY_NAME, "secret": _SECRET_B64, "algorithm": "hmac-md5"}]

    keyring, by_name = build_tsig_keyring(md5_cfg, min_algorithm="hmac-md5")

    assert keyring is not None
    assert list(by_name.keys()) == [_KEY_NAME]


def test_build_tsig_keyring_dedupe_warns_once_per_key() -> None:
    """Brief: Repeated identical keyring drops warn only once.

    Inputs:
      - None.

    Outputs:
      - None; asserts the first below-floor build warns and an identical second
        build is deduped (no second warning), bounding per-query log floods.
    """

    tsig._WARNED_KEYRING_DROPS.clear()

    md5_cfg = [{"name": _KEY_NAME, "secret": _SECRET_B64, "algorithm": "hmac-md5"}]
    records: list[str] = []

    class _Collector(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    handler = _Collector(level=logging.WARNING)
    tsig.logger.addHandler(handler)
    try:
        build_tsig_keyring(md5_cfg)
        first_drops = [m for m in records if "skipped TSIG key" in m]
        build_tsig_keyring(md5_cfg)
        second_drops = [m for m in records if "skipped TSIG key" in m]
    finally:
        tsig.logger.removeHandler(handler)

    assert len(first_drops) >= 1
    # The identical (name, reason) drop warning is deduped: no additional one.
    # (The normalize weak-algorithm warning is separate and not deduped.)
    assert len(second_drops) == len(first_drops)


def test_build_tsig_keyring_unknown_min_algorithm_falls_back() -> None:
    """Brief: An unknown min_algorithm warns and falls back to the default.

    Inputs:
      - None.

    Outputs:
      - None; asserts a typo'd floor cannot silently disable enforcement: the
        default sha256 floor still refuses an hmac-md5 key, with a warning.
    """

    tsig._WARNED_KEYRING_DROPS.clear()

    md5_cfg = [{"name": _KEY_NAME, "secret": _SECRET_B64, "algorithm": "hmac-md5"}]
    records: list[str] = []

    class _Collector(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    handler = _Collector(level=logging.WARNING)
    tsig.logger.addHandler(handler)
    try:
        keyring, _by = build_tsig_keyring(md5_cfg, min_algorithm="hmac-sha999")
    finally:
        tsig.logger.removeHandler(handler)

    # Unknown floor falls back to sha256, so the md5 key is still refused.
    assert keyring is None
    assert any("Unknown TSIG min_algorithm" in m for m in records)


# ---------------------------------------------------------------------------
# verify_request_tsig edge branches
# ---------------------------------------------------------------------------


def test_verify_request_tsig_generic_exception_maps_to_dns_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A non-DNS parse failure maps to error_code 'dns'.

    Inputs:
      - monkeypatch: Pytest fixture replacing dns.message.from_wire.

    Outputs:
      - None; asserts the catch-all Exception branch (lines 292-293).
    """

    def _boom(*args, **kwargs):
        raise RuntimeError("internal parse failure")

    monkeypatch.setattr(dns.message, "from_wire", _boom)

    result = verify_request_tsig(_signed_query_wire(), _key_configs())

    assert result.ok is False
    assert result.error_code == "dns"
    assert "internal parse failure" in (result.error_text or "")


def test_verify_request_tsig_negative_max_fudge_uses_default() -> None:
    """Brief: A negative max fudge resets to the 300s default.

    Inputs:
      - None.

    Outputs:
      - None; asserts verification still succeeds with max_fudge_seconds=-1
        (line 324 branch).
    """

    result = verify_request_tsig(
        _signed_query_wire(), _key_configs(), max_fudge_seconds=-1
    )

    assert result.ok is True
    assert result.keyname == _KEY_NAME_PLAIN


def test_verify_request_tsig_linear_scan_fallback_finds_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: The by_name miss triggers the linear config scan.

    Inputs:
      - monkeypatch: Pytest fixture returning an empty by_name map.

    Outputs:
      - None; asserts the scan loop (lines 342-345) still locates the key
        and verification succeeds.
    """

    keyring = dns.tsigkeyring.from_text({_KEY_NAME: _SECRET_B64})
    monkeypatch.setattr(
        tsig, "build_tsig_keyring", lambda cfgs, **kwargs: (keyring, {})
    )

    result = verify_request_tsig(_signed_query_wire(), _key_configs())

    assert result.ok is True
    assert result.key_config == _key_configs()[0]


def test_verify_request_tsig_scan_miss_reports_badkey(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A scan miss after a parseable signature yields badkey.

    Inputs:
      - monkeypatch: Pytest fixture returning an empty by_name map plus a
        mismatching config name.

    Outputs:
      - None; asserts the 'TSIG key not configured' branch (lines 346-356).
    """

    keyring = dns.tsigkeyring.from_text({_KEY_NAME: _SECRET_B64})
    monkeypatch.setattr(
        tsig, "build_tsig_keyring", lambda cfgs, **kwargs: (keyring, {})
    )

    result = verify_request_tsig(
        _signed_query_wire(),
        [{"name": "other-key.example.", "secret": _SECRET_B64}],
    )

    assert result.ok is False
    assert result.error_code == "badkey"
    assert result.error_text == "TSIG key not configured"
    assert result.keyname == _KEY_NAME_PLAIN


# ---------------------------------------------------------------------------
# strip_tsig_from_wire
# ---------------------------------------------------------------------------


def test_strip_tsig_from_wire_non_bytes_returns_empty() -> None:
    """Brief: Non-wire input strips to b"".

    Inputs:
      - None.

    Outputs:
      - None; asserts the type guard (line 396) and empty-wire branch (399).
    """

    assert strip_tsig_from_wire(None) == b""
    assert strip_tsig_from_wire("str") == b""
    assert strip_tsig_from_wire(b"") == b""


def test_strip_tsig_from_wire_unparseable_returns_raw(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Both parse attempts failing returns the original bytes.

    Inputs:
      - monkeypatch: Pytest fixture making every from_wire call raise.

    Outputs:
      - None; asserts the double-failure branch (lines 405-406).
    """

    def _boom(*args, **kwargs):
        raise dns.exception.FormError("nope")

    monkeypatch.setattr(dns.message, "from_wire", _boom)

    wire = b"\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00"
    assert strip_tsig_from_wire(wire) == wire


class _TsigStub:
    """Brief: Stub message with a truthy tsig list and settable attrs.

    Inputs:
      - to_wire_result: Bytes returned by to_wire().

    Outputs:
      - _TsigStub instance for strip/sign branch tests.
    """

    def __init__(self, to_wire_result: bytes = b"stripped") -> None:
        self.tsig = [object()]
        self.keyname = "k"
        self.keyalgorithm = "hmac-sha256"
        self._to_wire_result = to_wire_result

    def to_wire(self) -> bytes:
        return self._to_wire_result


class _NoAttrTsigStub:
    """Brief: Stub with tsig but none of the mac/keyname attributes.

    Inputs:
      - None.

    Outputs:
      - _NoAttrTsigStub instance exercising the hasattr-continue branch.
    """

    def __init__(self) -> None:
        self.tsig = [object()]

    def to_wire(self) -> bytes:
        return b"no-attrs"


class _ReadOnlyKeynameDescriptor:
    """Brief: Descriptor that reads but refuses writes to 'keyname'.

    Inputs:
      - None.

    Outputs:
      - _ReadOnlyKeynameDescriptor instance raising AttributeError on set.
    """

    def __get__(self, obj, objtype=None) -> str:
        return "k"

    def __set__(self, obj, value) -> None:
        raise AttributeError("read-only keyname")


class _AttrErrorTsigStub:
    """Brief: Stub whose keyname setattr raises AttributeError.

    Inputs:
      - None.

    Outputs:
      - _AttrErrorTsigStub instance for the AttributeError continue branch.
    """

    keyname = _ReadOnlyKeynameDescriptor()

    def __init__(self) -> None:
        self.tsig = [object()]

    def to_wire(self) -> bytes:
        return b"attr-error"


class _ValueErrorTsigStub:
    """Brief: Stub whose keyname setattr raises a non-Attribute error.

    Inputs:
      - None.

    Outputs:
      - _ValueErrorTsigStub instance for the warn-suppressed branch.
    """

    keyname = "k"

    def __init__(self) -> None:
        self.tsig = [object()]

    def __setattr__(self, name: str, value: object) -> None:
        if name == "keyname":
            raise ValueError("cannot clear keyname")
        object.__setattr__(self, name, value)

    def to_wire(self) -> bytes:
        return b"value-error"


class _ToWireBoomTsigStub:
    """Brief: Stub whose to_wire raises to exercise the outer except.

    Inputs:
      - None.

    Outputs:
      - _ToWireBoomTsigStub instance for lines 428-429.
    """

    def __init__(self) -> None:
        self.tsig = [object()]

    def to_wire(self) -> bytes:
        raise RuntimeError("to_wire boom")


@pytest.fixture()
def _stub_from_wire(monkeypatch: pytest.MonkeyPatch):
    """Brief: Patch dns.message.from_wire to return a queued stub.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture.

    Outputs:
      - Callable accepting a stub instance and installing it as the parse
        result for subsequent calls.
    """

    def _install(stub: object) -> None:
        monkeypatch.setattr(dns.message, "from_wire", lambda *a, **k: stub)

    return _install


def test_strip_tsig_from_wire_real_signed_query(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Stripping a real signed query clears tsig and re-serializes.

    Inputs:
      - None.

    Outputs:
      - None; asserts the result parses without TSIG (line 409 + property
        skip path).
    """

    stripped = strip_tsig_from_wire(_signed_query_wire())

    parsed = dns.message.from_wire(stripped)
    assert not getattr(parsed, "tsig", [])


def test_strip_tsig_from_wire_missing_attrs_continue(
    _stub_from_wire,
) -> None:
    """Brief: Attributes absent on the message are skipped.

    Inputs:
      - _stub_from_wire: Fixture installing the attribute-less stub.

    Outputs:
      - None; asserts the hasattr-continue branch (line 414) and the stub
        wire result.
    """

    _stub_from_wire(_NoAttrTsigStub())

    assert strip_tsig_from_wire(b"\x00" * 12) == b"no-attrs"


def test_strip_tsig_from_wire_setattr_success(
    _stub_from_wire,
) -> None:
    """Brief: Settable attributes are cleared best-effort.

    Inputs:
      - _stub_from_wire: Fixture installing the settable-attrs stub.

    Outputs:
      - None; asserts the setattr success branch (lines 418-419).
    """

    _stub_from_wire(_TsigStub(to_wire_result=b"cleared"))

    assert strip_tsig_from_wire(b"\x00" * 12) == b"cleared"


def test_strip_tsig_from_wire_setattr_attribute_error(
    _stub_from_wire,
) -> None:
    """Brief: An AttributeError during clearing is tolerated.

    Inputs:
      - _stub_from_wire: Fixture installing the AttributeError stub.

    Outputs:
      - None; asserts the AttributeError-continue branch (lines 420-421).
    """

    _stub_from_wire(_AttrErrorTsigStub())

    assert strip_tsig_from_wire(b"\x00" * 12) == b"attr-error"


def test_strip_tsig_from_wire_setattr_other_error_warns(
    _stub_from_wire, caplog
) -> None:
    """Brief: A non-AttributeError while clearing logs a warning.

    Inputs:
      - _stub_from_wire: Fixture installing the ValueError stub.
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the warn-suppressed branch (lines 422-423).
    """

    import logging

    _stub_from_wire(_ValueErrorTsigStub())

    with caplog.at_level(logging.WARNING, logger=tsig.logger.name):
        result = strip_tsig_from_wire(b"\x00" * 12)

    assert result == b"value-error"
    assert any(
        "best-effort operation failed" in rec.getMessage() for rec in caplog.records
    )


def test_strip_tsig_from_wire_to_wire_failure_returns_raw(
    _stub_from_wire,
) -> None:
    """Brief: A failing re-serialization returns the original bytes.

    Inputs:
      - _stub_from_wire: Fixture installing the to_wire-raising stub.

    Outputs:
      - None; asserts the outer except branch (lines 428-429).
    """

    _stub_from_wire(_ToWireBoomTsigStub())

    raw = b"\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00"
    assert strip_tsig_from_wire(raw) == raw


# ---------------------------------------------------------------------------
# sign_response_tsig
# ---------------------------------------------------------------------------


def test_sign_response_tsig_empty_wire_or_keyname_returns_raw() -> None:
    """Brief: Missing wire or keyname short-circuits to the raw input.

    Inputs:
      - None.

    Outputs:
      - None; asserts the early-return branch (line 455).
    """

    assert sign_response_tsig(b"", key_configs=_key_configs(), keyname=_KEY_NAME) == b""
    assert (
        sign_response_tsig(b"\x00" * 12, key_configs=_key_configs(), keyname=None)
        == b"\x00" * 12
    )


def test_sign_response_tsig_no_keyring_fail_closed() -> None:
    """Brief: An unbuildable keyring raises TsigSignError by default.

    Inputs:
      - None.

    Outputs:
      - None; asserts fail-closed raise and fail_closed=False returns raw.
    """
    import pytest
    from foghorn.servers.tsig_utils import TsigSignError

    raw = _signed_query_wire()
    with pytest.raises(TsigSignError):
        sign_response_tsig(
            raw, key_configs=_key_configs(secret="bad!secret"), keyname=_KEY_NAME
        )
    assert (
        sign_response_tsig(
            raw,
            key_configs=_key_configs(secret="bad!secret"),
            keyname=_KEY_NAME,
            fail_closed=False,
        )
        == raw
    )


def test_sign_response_tsig_unparseable_response_fail_closed() -> None:
    """Brief: Unparseable response raises TsigSignError by default.

    Inputs:
      - None.

    Outputs:
      - None; asserts fail-closed raise and fail_closed=False returns raw.
    """
    import pytest
    from foghorn.servers.tsig_utils import TsigSignError

    raw = b"\x00garbage-response"
    with pytest.raises(TsigSignError):
        sign_response_tsig(raw, key_configs=_key_configs(), keyname=_KEY_NAME)
    assert (
        sign_response_tsig(
            raw, key_configs=_key_configs(), keyname=_KEY_NAME, fail_closed=False
        )
        == raw
    )


class _TsigSetterBoomStub:
    """Brief: Stub whose tsig setter raises to exercise the warn branch.

    Inputs:
      - None.

    Outputs:
      - _TsigSetterBoomStub instance for lines 466-467.
    """

    def __init__(self) -> None:
        self._tsig = [object()]
        self.signed = False

    @property
    def tsig(self):
        return self._tsig

    @tsig.setter
    def tsig(self, value):
        raise RuntimeError("tsig locked")

    def use_tsig(self, **kwargs) -> None:
        self.signed = True

    def to_wire(self) -> bytes:
        return b"signed-anyway"


class _UseTsigBoomStub:
    """Brief: Stub whose use_tsig raises to exercise the sign-failure path.

    Inputs:
      - None.

    Outputs:
      - _UseTsigBoomStub instance for lines 485-487.
    """

    def __init__(self) -> None:
        self.tsig = []

    def use_tsig(self, **kwargs) -> None:
        raise RuntimeError("signing unavailable")

    def to_wire(self) -> bytes:
        return b"unused"


def test_sign_response_tsig_tsig_clear_failure_warns_but_signs(
    _stub_from_wire, caplog
) -> None:
    """Brief: A failing tsig clear logs and signing still proceeds.

    Inputs:
      - _stub_from_wire: Fixture installing the tsig-setter-raises stub.
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the warn branch (466-467) and the signed result.
    """

    import logging

    stub = _TsigSetterBoomStub()
    _stub_from_wire(stub)

    with caplog.at_level(logging.WARNING, logger=tsig.logger.name):
        result = sign_response_tsig(
            b"\x00" * 12, key_configs=_key_configs(), keyname=_KEY_NAME
        )

    assert result == b"signed-anyway"
    assert stub.signed is True
    assert any(
        "best-effort operation failed" in rec.getMessage() for rec in caplog.records
    )


def test_sign_response_tsig_use_tsig_failure_fail_closed(
    _stub_from_wire,
) -> None:
    """Brief: A signing failure raises TsigSignError by default.

    Inputs:
      - _stub_from_wire: Fixture installing the use_tsig-raising stub.

    Outputs:
      - None; asserts fail-closed raise and fail_closed=False returns raw.
    """
    import pytest
    from foghorn.servers.tsig_utils import TsigSignError

    _stub_from_wire(_UseTsigBoomStub())

    raw = b"\x00" * 12
    with pytest.raises(TsigSignError):
        sign_response_tsig(raw, key_configs=_key_configs(), keyname=_KEY_NAME)
    assert (
        sign_response_tsig(
            raw, key_configs=_key_configs(), keyname=_KEY_NAME, fail_closed=False
        )
        == raw
    )


def test_sign_response_tsig_real_response_roundtrip() -> None:
    """Brief: A real response is signed and verifies against the key.

    Inputs:
      - None.

    Outputs:
      - None; asserts the signed wire parses with had_tsig True.
    """

    unsigned = dns.message.make_response(
        dns.message.make_query("example.com", dns.rdatatype.A)
    ).to_wire()

    signed = sign_response_tsig(
        unsigned, key_configs=_key_configs(), keyname=_KEY_NAME_PLAIN
    )

    parsed = dns.message.from_wire(
        signed, keyring=dns.tsigkeyring.from_text({_KEY_NAME: _SECRET_B64})
    )
    assert parsed.had_tsig is True


# ---------------------------------------------------------------------------
# build_tsig_error_response
# ---------------------------------------------------------------------------


def _header_wire(mid: int = 0x1234, opcode: int = 4) -> bytes:
    """Brief: Build a truncated (11-byte) DNS header wire.

    Inputs:
      - mid: Message id.
      - opcode: DNS opcode nibble.

    Outputs:
      - bytes: Short wire that fails from_wire with ShortHeader, forcing
        the manual error-response path.
    """

    flags = opcode << 11
    return mid.to_bytes(2, "big") + flags.to_bytes(2, "big") + b"\x00" * 7


def test_build_tsig_error_response_manual_path_from_header() -> None:
    """Brief: An unparseable request falls back to the manual header path.

    Inputs:
      - None.

    Outputs:
      - None; asserts id/opcode/rcode are preserved (lines 515-516,
        538-559).
    """

    wire = _header_wire(mid=0x1234, opcode=4)

    result = build_tsig_error_response(wire, rcode=dns.rcode.NOTAUTH)

    parsed = dns.message.from_wire(result)
    assert parsed.id == 0x1234
    assert (parsed.flags >> 11) & 0xF == 4  # opcode preserved
    assert parsed.rcode() == dns.rcode.NOTAUTH
    assert parsed.flags & dns.flags.QR


def test_build_tsig_error_response_signed_path() -> None:
    """Brief: A parseable request error response is TSIG-signed.

    Inputs:
      - None.

    Outputs:
      - None; asserts the sign branch (line 524) produces a signed wire.
    """

    request = dns.message.make_query("example.com", dns.rdatatype.A).to_wire()

    result = build_tsig_error_response(
        request,
        rcode=dns.rcode.NOTAUTH,
        key_configs=_key_configs(),
        keyname=_KEY_NAME,
    )

    parsed = dns.message.from_wire(
        result, keyring=dns.tsigkeyring.from_text({_KEY_NAME: _SECRET_B64})
    )
    assert parsed.had_tsig is True
    assert parsed.rcode() == dns.rcode.NOTAUTH


def test_build_tsig_error_response_unsigned_when_no_keys() -> None:
    """Brief: Without key material the error response stays unsigned.

    Inputs:
      - None.

    Outputs:
      - None; asserts the plain-wire return after the recovered branch.
    """

    request = dns.message.make_query("example.com", dns.rdatatype.A).to_wire()

    result = build_tsig_error_response(request, rcode=dns.rcode.REFUSED)

    parsed = dns.message.from_wire(result)
    assert not getattr(parsed, "tsig", [])
    assert parsed.rcode() == dns.rcode.REFUSED


def test_build_tsig_error_response_recovered_branch_failure_falls_back(
    monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    """Brief: A failure inside the recovered branch warns and falls through.

    Inputs:
      - monkeypatch: Pytest fixture making make_response raise.
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the warn branch (lines 532-536) and a usable manual
        response.
    """

    import logging

    def _boom(*args, **kwargs):
        raise RuntimeError("make_response down")

    monkeypatch.setattr(dns.message, "make_response", _boom)

    request = dns.message.make_query("example.com", dns.rdatatype.A)

    with caplog.at_level(logging.WARNING, logger=tsig.logger.name):
        result = build_tsig_error_response(request.to_wire(), rcode=dns.rcode.SERVFAIL)

    assert any(
        "best-effort operation failed" in rec.getMessage() for rec in caplog.records
    )
    parsed = dns.message.from_wire(result)
    assert parsed.id == request.id


def test_build_tsig_error_response_set_opcode_failure_warns(
    monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    """Brief: A set_opcode failure is warned and skipped.

    Inputs:
      - monkeypatch: Pytest fixture making Message.set_opcode raise.
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the warn branch (lines 551-555) still yields a wire.
    """

    import logging

    def _boom(self, *args, **kwargs):
        raise RuntimeError("opcode locked")

    monkeypatch.setattr(dns.message.Message, "set_opcode", _boom)

    with caplog.at_level(logging.WARNING, logger=tsig.logger.name):
        result = build_tsig_error_response(_header_wire(mid=9, opcode=2))

    assert any(
        "best-effort operation failed" in rec.getMessage() for rec in caplog.records
    )
    assert result  # some wire produced


def test_build_tsig_error_response_to_wire_failure_minimal_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A to_wire failure degrades to a 12-byte minimal header.

    Inputs:
      - monkeypatch: Pytest fixture making Message.to_wire raise.

    Outputs:
      - None; asserts the last-resort header branch (lines 560-567).
    """

    def _boom(self, *args, **kwargs):
        raise RuntimeError("wire serializer down")

    monkeypatch.setattr(dns.message.Message, "to_wire", _boom)

    result = build_tsig_error_response(_header_wire(mid=0xBEEF, opcode=3))

    assert len(result) == 12
    assert int.from_bytes(result[0:2], "big") == 0xBEEF
    flags = int.from_bytes(result[2:4], "big")
    assert flags & 0x8000  # QR set
    assert (flags >> 11) & 0xF == 3  # opcode preserved


# ---------------------------------------------------------------------------
# resolve_features_tsig_keys
# ---------------------------------------------------------------------------


def test_resolve_features_tsig_keys_non_dict_returns_empty() -> None:
    """Brief: A non-dict tsig config yields no keys.

    Inputs:
      - None.

    Outputs:
      - None; asserts the type guard (line 583).
    """

    assert resolve_features_tsig_keys(None) == []
    assert resolve_features_tsig_keys("str") == []
    assert resolve_features_tsig_keys(42) == []


def test_resolve_features_tsig_keys_import_failure_inline_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A failing helper import falls back to inline keys only.

    Inputs:
      - monkeypatch: Pytest fixture breaking the zone_records import.

    Outputs:
      - None; asserts the inline-keys branch (lines 586-589).
    """

    monkeypatch.setitem(sys.modules, "foghorn.plugins.resolve.zone_records", None)

    keys = resolve_features_tsig_keys(
        {"keys": [{"name": "k1", "secret": "s1"}, "not-a-dict", {"name": "k2"}]}
    )

    assert keys == [{"name": "k1", "secret": "s1"}, {"name": "k2"}]


def test_resolve_features_tsig_keys_resolver_failure_raises(
    monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    """Brief: A raising key-config resolver fails closed when keys are configured.

    Inputs:
      - monkeypatch: Pytest fixture making resolve_tsig_key_configs raise.
      - caplog: Pytest log-capture fixture.

    Outputs:
      - None; asserts the except branch raises RuntimeError (refusing to
        silently degrade to an empty keyring when keys/key_sources exist) and
        logs an error naming the configured key names (never secret values)
        and the exception type (#52, fail-closed).
    """

    from foghorn.plugins.resolve.zone_records import update_helpers

    def _boom(*args, **kwargs):
        raise RuntimeError("resolver down")

    monkeypatch.setattr(update_helpers, "resolve_tsig_key_configs", _boom)

    with (
        caplog.at_level(logging.WARNING, logger=tsig.logger.name),
        pytest.raises(RuntimeError, match="server.features.tsig key resolution failed"),
    ):
        resolve_features_tsig_keys({"keys": [{"name": "k", "secret": "s"}]})

    warning_texts = [rec.getMessage() for rec in caplog.records]
    assert any(
        "key resolution failed" in m and "configured_keys" in m for m in warning_texts
    )
    # The configured key NAME is reported in configured_keys; the secret value
    # is never included (only names are extracted).
    assert any("configured_keys=['k']" in m for m in warning_texts)


# ---------------------------------------------------------------------------
# apply_client_tsig_to_response
# ---------------------------------------------------------------------------


def test_apply_client_tsig_to_response_non_bytes_returns_empty() -> None:
    """Brief: A non-wire response yields b"".

    Inputs:
      - None.

    Outputs:
      - None; asserts the type guard (line 625).
    """

    assert apply_client_tsig_to_response(None, tsig_ctx={"ok": True}) == b""
    assert apply_client_tsig_to_response(42, tsig_ctx={}) == b""


def test_apply_client_tsig_to_response_empty_wire_noop() -> None:
    """Brief: An empty (DROP) wire passes through unchanged.

    Inputs:
      - None.

    Outputs:
      - None; asserts the empty-wire branch (line 628).
    """

    assert (
        apply_client_tsig_to_response(b"", tsig_ctx={"ok": True, "keyname": "k"}) == b""
    )


def test_apply_client_tsig_to_response_ctx_passthrough() -> None:
    """Brief: A passthrough context leaves the wire untouched.

    Inputs:
      - None.

    Outputs:
      - None; asserts the ctx-passthrough branch (line 635).
    """

    raw = _signed_query_wire()

    result = apply_client_tsig_to_response(raw, tsig_ctx={"passthrough": True})

    assert result == raw


# ---------------------------------------------------------------------------
# normalize_upstream_tsig_config
# ---------------------------------------------------------------------------


def test_normalize_upstream_tsig_config_non_dict_returns_none() -> None:
    """Brief: Non-mapping upstream TSIG config normalizes to None.

    Inputs:
      - None.

    Outputs:
      - None; asserts the type guard (line 660).
    """

    assert normalize_upstream_tsig_config(None) is None
    assert normalize_upstream_tsig_config("str") is None
    assert normalize_upstream_tsig_config(7) is None


# ---------------------------------------------------------------------------
# sign_query_wire_tsig
# ---------------------------------------------------------------------------


def test_sign_query_wire_tsig_empty_wire_returns_raw() -> None:
    """Brief: An empty query wire short-circuits.

    Inputs:
      - None.

    Outputs:
      - None; asserts the early-return branch (line 687).
    """

    assert sign_query_wire_tsig(b"", tsig={"name": "k", "secret": _SECRET_B64}) == b""


def test_sign_query_wire_tsig_missing_key_returns_raw() -> None:
    """Brief: Without usable key material the wire is returned as-is.

    Inputs:
      - None.

    Outputs:
      - None; asserts the cfg-None early return (line 687) and keyring-None
        branch (line 690).
    """

    raw = dns.message.make_query("example.com", dns.rdatatype.A).to_wire()

    assert sign_query_wire_tsig(raw, tsig=None) == raw
    assert sign_query_wire_tsig(raw, tsig={"name": "k", "secret": "bad!secret"}) == raw


def test_sign_query_wire_tsig_unparseable_query_returns_raw() -> None:
    """Brief: A query that fails both parse attempts is returned as-is.

    Inputs:
      - None.

    Outputs:
      - None; asserts the double-failure branch (lines 693-697).
    """

    raw = b"\x00\x01\x02"  # under 12 bytes: guaranteed ShortHeader

    assert sign_query_wire_tsig(raw, tsig={"name": "k", "secret": _SECRET_B64}) == raw


class _QuerySignStub:
    """Brief: Stub message whose tsig setter raises but signing works.

    Inputs:
      - None.

    Outputs:
      - _QuerySignStub instance for lines 700-701 and 707.
    """

    def __init__(self) -> None:
        self._tsig = [object()]
        self.used_keyname = None

    @property
    def tsig(self):
        return self._tsig

    @tsig.setter
    def tsig(self, value):
        raise RuntimeError("tsig locked")

    def use_tsig(self, keyring=None, keyname=None, algorithm=None) -> None:
        self.used_keyname = keyname

    def to_wire(self) -> bytes:
        return b"upstream-signed"


class _QueryUseTsigBoomStub:
    """Brief: Stub message whose use_tsig raises.

    Inputs:
      - None.

    Outputs:
      - _QueryUseTsigBoomStub instance for lines 715-717.
    """

    def __init__(self) -> None:
        self.tsig = []

    def use_tsig(self, **kwargs) -> None:
        raise RuntimeError("cannot sign")

    def to_wire(self) -> bytes:
        return b"unused"


def test_sign_query_wire_tsig_tsig_clear_failure_still_signs(
    _stub_from_wire, caplog
) -> None:
    """Brief: A failing tsig clear warns and signing proceeds with a dotted key.

    Inputs:
      - _stub_from_wire: Fixture installing the query-sign stub.
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the warn branch (700-701), dotted keyname (705-707),
        and the signed result.
    """

    import logging

    stub = _QuerySignStub()
    _stub_from_wire(stub)

    with caplog.at_level(logging.WARNING, logger=tsig.logger.name):
        result = sign_query_wire_tsig(
            b"\x00" * 12, tsig={"name": "up-key", "secret": _SECRET_B64}
        )

    assert result == b"upstream-signed"
    assert stub.used_keyname == "up-key."
    assert any(
        "best-effort operation failed" in rec.getMessage() for rec in caplog.records
    )


def test_sign_query_wire_tsig_use_tsig_failure_returns_raw(
    _stub_from_wire,
) -> None:
    """Brief: A signing failure returns the original query bytes.

    Inputs:
      - _stub_from_wire: Fixture installing the use_tsig-raising stub.

    Outputs:
      - None; asserts the except branch (lines 715-717).
    """

    _stub_from_wire(_QueryUseTsigBoomStub())

    raw = b"\x00" * 12
    assert sign_query_wire_tsig(raw, tsig={"name": "k", "secret": _SECRET_B64}) == raw


def test_sign_query_wire_tsig_real_roundtrip() -> None:
    """Brief: A real query is stripped, signed, and verifies upstream.

    Inputs:
      - None.

    Outputs:
      - None; asserts the happy path produces a verifiable signed query.
    """

    raw = dns.message.make_query("example.com", dns.rdatatype.A).to_wire()

    signed = sign_query_wire_tsig(
        raw, tsig={"name": _KEY_NAME_PLAIN, "secret": _SECRET_B64}
    )

    parsed = dns.message.from_wire(
        signed, keyring=dns.tsigkeyring.from_text({_KEY_NAME: _SECRET_B64})
    )
    assert parsed.had_tsig is True


# ---------------------------------------------------------------------------
# verify_response_tsig_wire
# ---------------------------------------------------------------------------


def _signed_response_wire(
    *, secret: str = _SECRET_B64, key_name: str = _KEY_NAME
) -> bytes:
    """Brief: Build a real TSIG-signed response wire.

    Inputs:
      - secret: Base64 secret for the signing keyring.
      - key_name: TSIG key name to sign with.

    Outputs:
      - bytes: Signed response wire payload.
    """

    keyring = dns.tsigkeyring.from_text({key_name: secret})
    q = dns.message.make_query("example.com", dns.rdatatype.A)
    r = dns.message.make_response(q)
    r.use_tsig(keyring=keyring, keyname=key_name, algorithm="hmac-sha256")
    return r.to_wire()


def test_verify_response_tsig_wire_no_key_is_ok() -> None:
    """Brief: Without endpoint key material verification trivially passes.

    Inputs:
      - None.

    Outputs:
      - None; asserts the cfg-None branch (line 740).
    """

    assert verify_response_tsig_wire(b"\x00" * 12, tsig=None) == (True, None)


def test_verify_response_tsig_wire_empty_response_fails() -> None:
    """Brief: An empty upstream response is a failure.

    Inputs:
      - None.

    Outputs:
      - None; asserts the empty-raw branch (line 742).
    """

    ok, err = verify_response_tsig_wire(b"", tsig={"name": "k", "secret": _SECRET_B64})

    assert ok is False
    assert err == "empty upstream response"


def test_verify_response_tsig_wire_keyring_failure() -> None:
    """Brief: An unbuildable upstream keyring fails verification.

    Inputs:
      - None.

    Outputs:
      - None; asserts the keyring-None branch (line 745).
    """

    ok, err = verify_response_tsig_wire(
        _signed_response_wire(), tsig={"name": "k", "secret": "bad!secret"}
    )

    assert ok is False
    assert err == "failed to build upstream TSIG keyring"


def test_verify_response_tsig_wire_peer_bad_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A PeerBadKey parse error maps to an unknown-key failure.

    Inputs:
      - monkeypatch: Pytest fixture raising PeerBadKey from from_wire.

    Outputs:
      - None; asserts the PeerBadKey branch (lines 748-749).
    """

    def _boom(*args, **kwargs):
        raise dns.tsig.PeerBadKey("peer rejected key")

    monkeypatch.setattr(dns.message, "from_wire", _boom)

    ok, err = verify_response_tsig_wire(
        _signed_response_wire(), tsig={"name": "k", "secret": _SECRET_B64}
    )

    assert ok is False
    assert err.startswith("unknown upstream TSIG key")


def test_verify_response_tsig_wire_bad_signature() -> None:
    """Brief: A response signed with the wrong secret fails.

    Inputs:
      - None.

    Outputs:
      - None; asserts the BadSignature branch (lines 750-751).
    """

    wire = _signed_response_wire(secret=_SECRET_B64)

    ok, err = verify_response_tsig_wire(
        wire, tsig={"name": _KEY_NAME, "secret": _WRONG_SECRET_B64}
    )

    assert ok is False
    assert err == "upstream TSIG signature verification failed"


def test_verify_response_tsig_wire_peer_bad_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A PeerBadTime parse error maps to a time failure.

    Inputs:
      - monkeypatch: Pytest fixture raising PeerBadTime from from_wire.

    Outputs:
      - None; asserts the PeerBadTime branch (lines 752-753).
    """

    def _boom(*args, **kwargs):
        raise dns.tsig.PeerBadTime("clock skew")

    monkeypatch.setattr(dns.message, "from_wire", _boom)

    ok, err = verify_response_tsig_wire(
        _signed_response_wire(), tsig={"name": "k", "secret": _SECRET_B64}
    )

    assert ok is False
    assert err == "upstream TSIG time verification failed"


def test_verify_response_tsig_wire_unknown_key() -> None:
    """Brief: A response signed under a different key fails.

    Inputs:
      - None.

    Outputs:
      - None; asserts the UnknownTSIGKey branch (lines 754-755).
    """

    wire = _signed_response_wire(key_name="other-key.example.")

    ok, err = verify_response_tsig_wire(wire, tsig={"name": "k", "secret": _SECRET_B64})

    assert ok is False
    assert err.startswith("unknown upstream TSIG key")


def test_verify_response_tsig_wire_dns_exception() -> None:
    """Brief: A malformed upstream response raises a DNS error.

    Inputs:
      - None.

    Outputs:
      - None; asserts the DNSException branch (lines 756-757).
    """

    ok, err = verify_response_tsig_wire(
        b"\x00garbage", tsig={"name": "k", "secret": _SECRET_B64}
    )

    assert ok is False
    assert err.startswith("upstream TSIG verification error")


def test_verify_response_tsig_wire_generic_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A non-DNS parse failure maps to a generic verification error.

    Inputs:
      - monkeypatch: Pytest fixture raising RuntimeError from from_wire.

    Outputs:
      - None; asserts the catch-all branch (lines 758-759).
    """

    def _boom(*args, **kwargs):
        raise RuntimeError("parser exploded")

    monkeypatch.setattr(dns.message, "from_wire", _boom)

    ok, err = verify_response_tsig_wire(
        b"\x00" * 12, tsig={"name": "k", "secret": _SECRET_B64}
    )

    assert ok is False
    assert err == "upstream TSIG verification error: parser exploded"


def test_verify_response_tsig_wire_signed_success() -> None:
    """Brief: A correctly signed response verifies.

    Inputs:
      - None.

    Outputs:
      - None; asserts the success return (line 764).
    """

    wire = _signed_response_wire()

    assert verify_response_tsig_wire(
        wire, tsig={"name": _KEY_NAME, "secret": _SECRET_B64}
    ) == (
        True,
        None,
    )


def test_verify_response_tsig_wire_unsigned_allowed() -> None:
    """Brief: An unsigned response passes when TSIG is not required.

    Inputs:
      - None.

    Outputs:
      - None; asserts the require_tsig=False branch (line 763).
    """

    unsigned = dns.message.make_response(
        dns.message.make_query("example.com", dns.rdatatype.A)
    ).to_wire()

    assert verify_response_tsig_wire(
        unsigned, tsig={"name": "k", "secret": _SECRET_B64}, require_tsig=False
    ) == (True, None)
