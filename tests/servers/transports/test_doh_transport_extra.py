"""Brief: Additional coverage tests for the DoH transport body-size guards.

Inputs:
  - None (fake HTTPResponse doubles; no real network I/O).

Outputs:
  - None (assertions on _read_response_body_with_limit branches).
"""

from __future__ import annotations

import pytest

import foghorn.servers.transports.doh as doh_mod


class _FakeResp:
    """Brief: Minimal HTTPResponse double exposing getheader/read.

    Inputs:
      - content_length: Value returned for the Content-Length header (or None).
      - body: Bytes returned by read().

    Outputs:
      - getheader()/read() behave like http.client.HTTPResponse for these tests.
    """

    def __init__(self, content_length: str | None = None, body: bytes = b"") -> None:
        self._content_length = content_length
        self._body = body

    def getheader(self, name: str) -> str | None:
        if name == "Content-Length":
            return self._content_length
        return None

    def read(self, n: int) -> bytes:
        return self._body[:n]


def test_read_body_rejects_non_numeric_limit() -> None:
    """Brief: A non-numeric max_response_bytes raises DoHError.

    Inputs:
      - max_response_bytes: "abc"; resp: empty fake response.

    Outputs:
      - None (pytest.raises on DoHError).
    """

    with pytest.raises(doh_mod.DoHError, match="Invalid max_response_bytes"):
        doh_mod._read_response_body_with_limit(_FakeResp(), max_response_bytes="abc")


def test_read_body_rejects_non_positive_limit() -> None:
    """Brief: A limit below 1 raises DoHError before reading.

    Inputs:
      - max_response_bytes: 0; resp: empty fake response.

    Outputs:
      - None (pytest.raises on DoHError).
    """

    with pytest.raises(doh_mod.DoHError, match="Invalid max_response_bytes"):
        doh_mod._read_response_body_with_limit(_FakeResp(), max_response_bytes=0)


def test_read_body_rejects_malformed_content_length() -> None:
    """Brief: A non-numeric Content-Length header raises DoHError.

    Inputs:
      - Content-Length: "not-a-number".

    Outputs:
      - None (pytest.raises on DoHError).
    """

    with pytest.raises(doh_mod.DoHError, match="Invalid HTTP Content-Length"):
        doh_mod._read_response_body_with_limit(
            _FakeResp(content_length="not-a-number"), max_response_bytes=100
        )


def test_read_body_rejects_negative_content_length() -> None:
    """Brief: A negative Content-Length header raises DoHError.

    Inputs:
      - Content-Length: "-5".

    Outputs:
      - None (pytest.raises on DoHError).
    """

    with pytest.raises(doh_mod.DoHError, match="Invalid HTTP Content-Length"):
        doh_mod._read_response_body_with_limit(
            _FakeResp(content_length="-5"), max_response_bytes=100
        )


def test_read_body_rejects_oversized_content_length() -> None:
    """Brief: Declared body larger than the limit raises DoHError early.

    Inputs:
      - Content-Length: "100"; limit: 10.

    Outputs:
      - None (pytest.raises mentioning the declared size).
    """

    with pytest.raises(doh_mod.DoHError, match="too large"):
        doh_mod._read_response_body_with_limit(
            _FakeResp(content_length="100"), max_response_bytes=10
        )


def test_read_body_rejects_actual_oversize() -> None:
    """Brief: Body without Content-Length exceeding the limit raises DoHError.

    Inputs:
      - body: 11 bytes; limit: 10 (read asks for 11).

    Outputs:
      - None (pytest.raises mentioning max_response_bytes).
    """

    with pytest.raises(doh_mod.DoHError, match="exceeds max_response_bytes=10"):
        doh_mod._read_response_body_with_limit(
            _FakeResp(body=b"x" * 11), max_response_bytes=10
        )


def test_read_body_accepts_within_limit() -> None:
    """Brief: A body within the limit is returned unchanged.

    Inputs:
      - body: 5 bytes; limit: 10; Content-Length absent.

    Outputs:
      - None (assertions on the returned bytes).
    """

    data = doh_mod._read_response_body_with_limit(
        _FakeResp(body=b"hello"), max_response_bytes=10
    )
    assert data == b"hello"


def test_b64url_no_pad_strips_padding() -> None:
    """Brief: Base64url encoding drops '=' padding per RFC 8484.

    Inputs:
      - data: b"\\x01\\x02".

    Outputs:
      - None (assertions on the encoded string).
    """

    assert doh_mod._b64url_no_pad(b"\x01\x02") == "AQI"
