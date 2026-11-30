"""Unit tests for foghorn.servers.query_validation."""

from __future__ import annotations

import pytest
from dnslib import DNSRecord, QTYPE
from pydantic import ValidationError

from foghorn.servers.query_validation import (
    REASON_EMPTY_QNAME,
    REASON_INVALID_MESSAGE,
    REASON_INVALID_QTYPE,
    REASON_LABEL_TOO_LONG,
    REASON_QNAME_TOO_LONG,
    REASON_UNSAFE_NAME_CHARS,
    QueryValidationError,
    ValidatedQuestion,
    validate_dns_message,
    validate_parsed_question,
    validate_tsig_key_name,
)


def _make_query_wire(name_bytes: bytes) -> bytes:
    """Brief: Build a minimal DNS query message around the given encoded qname.

    Inputs:
      - name_bytes: Encoded wire-format qname (label sequence + root terminator).

    Outputs:
      - bytes: Query message with TXID=0, RD unset, QDCOUNT=1, qtype A, qclass IN.
    """

    header = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    return header + name_bytes + b"\x00\x01\x00\x01"


def test_validate_parsed_question_happy_path() -> None:
    """Brief: A well-formed question validates and returns a ValidatedQuestion.

    Inputs:
      - None.

    Outputs:
      - None; asserts the normalized qname/qtype round-trip.
    """

    q = validate_parsed_question("example.com", 1)
    assert isinstance(q, ValidatedQuestion)
    assert q.qname == "example.com"
    assert q.qtype == 1


def test_validate_parsed_question_normalizes_name() -> None:
    """Brief: Surrounding whitespace, trailing dot and case are normalized away.

    Inputs:
      - None.

    Outputs:
      - None; asserts the normalized shape.
    """

    q = validate_parsed_question("  EXAMPLE.COM. ", 28)
    assert q.qname == "example.com"
    assert q.qtype == 28


def test_validated_question_is_immutable() -> None:
    """Brief: The validated question is frozen and cannot be mutated in place.

    Inputs:
      - None.

    Outputs:
      - None; asserts mutation raises ValidationError.
    """

    q = validate_parsed_question("example.com", 1)
    with pytest.raises(ValidationError):
        q.qname = "other.example"


@pytest.mark.parametrize("qtype", [1, 65535])
def test_qtype_boundaries_accepted(qtype: int) -> None:
    """Brief: Qtype values at both ends of the valid range are accepted.

    Inputs:
      - qtype: Boundary value (1 or 65535).

    Outputs:
      - None; asserts validation succeeds with that qtype.
    """

    q = validate_parsed_question("example.com", qtype)
    assert q.qtype == qtype


@pytest.mark.parametrize("qtype", [0, 65536, -1, "1", b"1", True, None])
def test_invalid_qtype_rejected(qtype: object) -> None:
    """Brief: Out-of-range or non-int qtypes are rejected with invalid_qtype.

    Inputs:
      - qtype: Invalid value (out of range, numeric string/bytes, bool, None).

    Outputs:
      - None; asserts QueryValidationError(reason=invalid_qtype).
    """

    with pytest.raises(QueryValidationError) as excinfo:
        validate_parsed_question("example.com", qtype)  # type: ignore[arg-type]
    assert excinfo.value.reason == REASON_INVALID_QTYPE


def test_label_length_boundary() -> None:
    """Brief: 63-char labels pass; 64-char labels are rejected.

    Inputs:
      - None.

    Outputs:
      - None; asserts the boundary at RFC 1035's per-label limit.
    """

    ok = validate_parsed_question(("a" * 63) + ".com", 1)
    assert ok.qname.split(".")[0] == ("a" * 63)

    with pytest.raises(QueryValidationError) as excinfo:
        validate_parsed_question(("a" * 64) + ".com", 1)
    assert excinfo.value.reason == REASON_LABEL_TOO_LONG


def test_total_name_length_boundary() -> None:
    """Brief: 253-char names pass; longer names are rejected.

    Inputs:
      - None.

    Outputs:
      - None; asserts the boundary at RFC 1035's total-name limit.
    """

    labels = (
        "a" * 63,
        "b" * 63,
        "c" * 63,
        "d" * 61,
    )
    ok = validate_parsed_question(".".join(labels), 1)
    assert len(ok.qname) == 253

    with pytest.raises(QueryValidationError) as excinfo:
        validate_parsed_question(".".join(["a" * 63] * 4), 1)
    assert excinfo.value.reason == REASON_QNAME_TOO_LONG


@pytest.mark.parametrize(
    "ch",
    ["\x00", "\x01", "\x0b", "\t", "\n", "\r", "\x1f", "\x7f"],
)
def test_control_chars_rejected(ch: str) -> None:
    """Brief: Raw control characters in the qname are rejected.

    Inputs:
      - ch: Control character (U+0000-U+001F or U+007F).

    Outputs:
      - None; asserts QueryValidationError(reason=unsafe_name_chars).
    """

    with pytest.raises(QueryValidationError) as excinfo:
        validate_parsed_question(f"exa{ch}mple.com", 1)
    assert excinfo.value.reason == REASON_UNSAFE_NAME_CHARS


@pytest.mark.parametrize(
    "name",
    [r"exa\001mple.com", r"exa\mple.com", r"\\example.com"],
)
def test_backslashes_rejected(name: str) -> None:
    """Brief: Any backslash in the qname text form is rejected.

    Inputs:
      - name: Qname containing a backslash (octal escape or literal).

    Outputs:
      - None; asserts QueryValidationError(reason=unsafe_name_chars).
    """

    with pytest.raises(QueryValidationError) as excinfo:
        validate_parsed_question(name, 1)
    assert excinfo.value.reason == REASON_UNSAFE_NAME_CHARS


def test_interior_whitespace_rejected() -> None:
    """Brief: Whitespace inside the qname (not just around it) is rejected.

    Inputs:
      - None.

    Outputs:
      - None; asserts QueryValidationError(reason=unsafe_name_chars).
    """

    with pytest.raises(QueryValidationError) as excinfo:
        validate_parsed_question("exam ple.com", 1)
    assert excinfo.value.reason == REASON_UNSAFE_NAME_CHARS


def test_empty_mid_label_rejected() -> None:
    """Brief: Empty interior labels (a..com) are rejected.

    Inputs:
      - None.

    Outputs:
      - None; asserts QueryValidationError(reason=empty_qname).
    """

    with pytest.raises(QueryValidationError) as excinfo:
        validate_parsed_question("a..com", 1)
    assert excinfo.value.reason == REASON_EMPTY_QNAME


@pytest.mark.parametrize("name", ["", ".", "   "])
def test_empty_qname_rejected(name: str) -> None:
    """Brief: Empty/dot/whitespace-only qnames are rejected.

    Inputs:
      - name: Empty-after-normalization input.

    Outputs:
      - None; asserts QueryValidationError(reason=empty_qname).
    """

    with pytest.raises(QueryValidationError) as excinfo:
        validate_parsed_question(name, 1)
    assert excinfo.value.reason == REASON_EMPTY_QNAME


def test_validate_dns_message_happy_path() -> None:
    """Brief: A packed DNSRecord validates and returns the normalized question.

    Inputs:
      - None.

    Outputs:
      - None; asserts qname/qtype from the wire message.
    """

    wire = DNSRecord.question("EXAMPLE.COM", "A").pack()
    q = validate_dns_message(wire)
    assert q is not None
    assert q.qname == "example.com"
    assert q.qtype == int(QTYPE.A)


def test_validate_dns_message_no_question_returns_none() -> None:
    """Brief: QDCOUNT=0 messages return None (handled by the resolve core).

    Inputs:
      - None.

    Outputs:
      - None; asserts validate_dns_message returns None.
    """

    # 12-byte header, QDCOUNT=0
    assert validate_dns_message(b"\x00" * 12) is None


@pytest.mark.parametrize(
    "data",
    [b"", b"\x00\x00\x00", b"not-a-dns-message"],
)
def test_validate_dns_message_unparseable(data: bytes) -> None:
    """Brief: Unparseable wire bytes raise invalid_message.

    Inputs:
      - data: Malformed message bytes.

    Outputs:
      - None; asserts QueryValidationError(reason=invalid_message).
    """

    with pytest.raises(QueryValidationError) as excinfo:
        validate_dns_message(data)
    assert excinfo.value.reason == REASON_INVALID_MESSAGE


def test_wire_label_too_long_rejected() -> None:
    """Brief: A wire qname with a 64-octet label is rejected.

    Inputs:
      - None.

    Outputs:
      - None; asserts QueryValidationError(reason=label_too_long).
    """

    name = bytes([64]) + (b"a" * 64) + b"\x03com\x00"
    with pytest.raises(QueryValidationError) as excinfo:
        validate_dns_message(_make_query_wire(name))
    assert excinfo.value.reason == REASON_LABEL_TOO_LONG


def test_wire_unprintable_label_byte_rejected() -> None:
    """Brief: Wire labels with non-printable bytes surface as unsafe_name_chars.

    Inputs:
      - None.

    Outputs:
      - None; asserts QueryValidationError(reason=unsafe_name_chars).
    """

    # dnslib renders non-printable label bytes as \\NNN escapes.
    name = b"\x07ex\x01mple\x03com\x00"
    with pytest.raises(QueryValidationError) as excinfo:
        validate_dns_message(_make_query_wire(name))
    assert excinfo.value.reason == REASON_UNSAFE_NAME_CHARS


def test_validate_tsig_key_name_happy_path() -> None:
    """Brief: A well-formed TSIG key name is accepted.

    Inputs:
      - None.

    Outputs:
      - None; asserts validation succeeds.
    """

    validate_tsig_key_name("test-key.example")


def test_validate_tsig_key_name_rejects_empty() -> None:
    """Brief: Empty TSIG key names are rejected.

    Inputs:
      - None.

    Outputs:
      - None; asserts QueryValidationError(reason=empty_qname).
    """

    with pytest.raises(QueryValidationError) as excinfo:
        validate_tsig_key_name("")
    assert excinfo.value.reason == REASON_EMPTY_QNAME


def test_validate_tsig_key_name_rejects_octal_escape() -> None:
    """Brief: TSIG key names with backslash/octal escapes are rejected.

    Inputs:
      - None.

    Outputs:
      - None; asserts QueryValidationError(reason=unsafe_name_chars).
    """

    with pytest.raises(QueryValidationError) as excinfo:
        validate_tsig_key_name(r"bad.\001.example.")
    assert excinfo.value.reason == REASON_UNSAFE_NAME_CHARS


def test_validate_tsig_key_name_rejects_overlong_label() -> None:
    """Brief: TSIG key names with a 64-char label are rejected.

    Inputs:
      - None.

    Outputs:
      - None; asserts QueryValidationError(reason=label_too_long).
    """

    with pytest.raises(QueryValidationError) as excinfo:
        validate_tsig_key_name(("a" * 64) + ".com")
    assert excinfo.value.reason == REASON_LABEL_TOO_LONG
