"""Input validation for DNS query parameters before upstream resolution.

This module is the core validation layer for DNS question data (qname +
qtype). It sits between wire parsing and the resolve pipeline so that no
malformed or unsafe name can reach an upstream resolver. DoH adds a
transport-level check before dispatch as defense-in-depth; both paths use
the entry points here.

Inputs:
  - Called from the resolve pipeline after _stage_parse, and from the DoH
    transport layer before dispatch.

Outputs:
  - ValidatedQuestion value objects, or QueryValidationError failures with
    machine-readable reason codes.
"""

from __future__ import annotations

from typing import Final

from dnslib import DNSRecord
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
)

from foghorn.utils.dns_names import (
    _DNS_MAX_LABEL_LEN,
    _DNS_MAX_NAME_LEN,
    _normalize_name_text,
)

# Machine-readable failure codes for QueryValidationError.
REASON_QNAME_TOO_LONG: Final[str] = "qname_too_long"
REASON_LABEL_TOO_LONG: Final[str] = "label_too_long"
REASON_INVALID_QTYPE: Final[str] = "invalid_qtype"
REASON_UNSAFE_NAME_CHARS: Final[str] = "unsafe_name_chars"
REASON_EMPTY_QNAME: Final[str] = "empty_qname"
REASON_INVALID_MESSAGE: Final[str] = "invalid_message"


class QueryValidationError(Exception):
    """Brief: Raised when a DNS query fails input validation before resolution.

    Inputs:
      - reason: Machine-readable failure code (one of the REASON_* constants).
      - detail: Optional human-readable detail for logs and error responses.

    Outputs:
      - Exception instance carrying .reason and the detail as its message.

    Example:
      >>> raise QueryValidationError(REASON_QNAME_TOO_LONG, "qname exceeds 253")
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        super().__init__(detail or reason)


class ValidatedQuestion(BaseModel):
    """Brief: A DNS question (qname + qtype) that passed input validation.

    The qname is stored in normalized form (surrounding whitespace stripped,
    trailing dot removed, lower-cased) - the canonical name shape used across
    Foghorn. qtype must be a real int in 1..65535; bools and numeric strings
    are rejected (strict mode).

    Inputs:
      - qname: Question name text form. Validated for control characters,
        backslashes (including \\NNN octal escapes), empty-after-normalization
        content, per-label and total length limits, and interior whitespace.
      - qtype: Question type number (1..65535).

    Outputs:
      - Immutable (frozen) validated question value object.
    """

    model_config = ConfigDict(frozen=True, strict=True)

    qname: str
    qtype: int = Field(ge=1, le=65535)

    @field_validator("qname")
    @classmethod
    def _check_qname(cls, value: str) -> str:
        """Validate the qname text form and return its normalized shape."""
        return _validate_qname_text(value)


def _validate_qname_text(value: str, *, field: str = "qname") -> str:
    """Brief: Validate one qname text form and return its normalized shape.

    Inputs:
      - value: Name text form (dnslib wire rendering or raw user text).
      - field: Label for detail messages ("qname", "TSIG key name").

    Outputs:
      - str: Normalized name (whitespace-stripped, trailing dot removed,
        lower-cased).

    Raises:
      - QueryValidationError with a machine-readable reason code.
    """
    # 1. Reject raw control characters (U+0000-U+001F and U+007F), which covers
    # newlines/tabs from untrusted text sources such as DoH GET parameters.
    for ch in value:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            raise QueryValidationError(
                REASON_UNSAFE_NAME_CHARS,
                f"control character U+{cp:04X} in {field}",
            )

    # 2. Reject any backslash: dnslib renders non-printable wire label bytes as
    # \NNN octal escapes and raw 0x5c bytes as literal backslashes (see
    # dnslib.label.Label). Any of these would be re-encoded into outgoing
    # queries, so none belong in a question name.
    if "\\" in value:
        raise QueryValidationError(
            REASON_UNSAFE_NAME_CHARS, f"backslash or octal escape in {field}"
        )

    normalized = _normalize_name_text(value)

    # 3. Reject names that are empty after normalization (e.g. ".", whitespace).
    if not normalized:
        raise QueryValidationError(
            REASON_EMPTY_QNAME, f"{field} is empty after normalization"
        )

    # 4. Per-label checks before the total-length check so the more specific
    # failure code wins for an overlong single label.
    for label in normalized.split("."):
        if not label:
            raise QueryValidationError(
                REASON_EMPTY_QNAME, "qname contains an empty label"
            )
        if len(label) > _DNS_MAX_LABEL_LEN:
            raise QueryValidationError(
                REASON_LABEL_TOO_LONG,
                f"label exceeds {_DNS_MAX_LABEL_LEN} characters",
            )

    # 5. Total name length (text form), per RFC 1035.
    if len(normalized) > _DNS_MAX_NAME_LEN:
        raise QueryValidationError(
            REASON_QNAME_TOO_LONG,
            f"qname exceeds {_DNS_MAX_NAME_LEN} characters",
        )

    # 6. Reject interior whitespace that normalization does not strip.
    if any(ch.isspace() for ch in normalized):
        raise QueryValidationError(
            REASON_UNSAFE_NAME_CHARS, f"whitespace inside {field}"
        )

    return normalized


def validate_parsed_question(qname: str, qtype: int) -> ValidatedQuestion:
    """Brief: Validate an already-parsed question (wire path).

    Inputs:
      - qname: Question name text form as produced by wire parsing.
      - qtype: Question type number.

    Outputs:
      - ValidatedQuestion with the normalized qname and qtype.

    Raises:
      - QueryValidationError when the question is invalid.
    """
    try:
        return ValidatedQuestion(qname=qname, qtype=qtype)
    except ValidationError as exc:
        raise _to_query_validation_error(exc) from exc


def validate_dns_message(data: bytes) -> ValidatedQuestion | None:
    """Brief: Validate a wire-format DNS message before dispatch (DoH path).

    Inputs:
      - data: Raw wire-format DNS message bytes.

    Outputs:
      - ValidatedQuestion for the first question, or None when the message
        carries no question (QDCOUNT=0; handled by the resolve core).

    Raises:
      - QueryValidationError when the message is unparseable or its question
        fails validation.
    """
    try:
        req = DNSRecord.parse(data)
    except Exception as exc:
        raise QueryValidationError(
            REASON_INVALID_MESSAGE, "unparseable DNS message"
        ) from exc

    questions = getattr(req, "questions", None)
    if not questions:
        return None

    q = questions[0]
    # Mirror _stage_parse: strip the wire/root trailing dot before validating.
    qname = str(q.qname).rstrip(".")
    return validate_parsed_question(qname, int(q.qtype))


def validate_tsig_key_name(name: str) -> None:
    """Brief: Validate a TSIG key name extracted from an untrusted wire message.

    The key name is attacker-controlled owner-name data that may be recorded in
    stats/meta, reflected in error responses, or re-encoded for signing, so it
    is held to the same text rules as question names.

    Inputs:
      - name: TSIG key owner name text form (dnslib wire rendering).

    Outputs:
      - None when the name is safe to use.

    Raises:
      - QueryValidationError with a machine-readable reason code.
    """
    _validate_qname_text(name, field="TSIG key name")


def _to_query_validation_error(
    exc: ValidationError,
) -> QueryValidationError:
    """Brief: Map a Pydantic ValidationError to a QueryValidationError.

    Inputs:
      - exc: Validation error from ValidatedQuestion construction.

    Outputs:
      - QueryValidationError with the most specific applicable reason code.
    """
    for error in exc.errors():
        loc = tuple(error.get("loc", ()))
        if loc and loc[0] == "qname":
            return QueryValidationError(REASON_UNSAFE_NAME_CHARS, _first_error_msg(exc))
    return QueryValidationError(REASON_INVALID_QTYPE, _first_error_msg(exc))


def _first_error_msg(exc: ValidationError) -> str:
    """Brief: Extract a human-readable message from the first validation error.

    Inputs:
      - exc: Pydantic ValidationError to summarize.

    Outputs:
      - str: Best-effort single-line error message.
    """
    errors = exc.errors()
    if errors:
        msg = errors[0].get("msg")
        if msg:
            return str(msg)
    return str(exc)
