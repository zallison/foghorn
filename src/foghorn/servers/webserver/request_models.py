"""Pydantic request models for external HTTP input.

These models validate data that enters the webserver/admin API before it is
used to build payloads or passed toward upstream resolvers. They are
framework-neutral (no FastAPI imports) so both the FastAPI routes and the
threaded stdlib fallback can share them. Full DNS owner names use
``foghorn.servers.query_validation``.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from foghorn.servers.query_validation import (
    QueryValidationError,
    validate_parsed_question,
)

_TABLE_ID_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_PLUGIN_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def _validate_qname(value: str | None) -> str | None:
    """Normalize and validate a DNS owner name via shared query_validation.

    Inputs:
      - value: Raw qname string (may be None).

    Outputs:
      - Normalized qname string, or None when input is empty.

    Raises:
      - ValueError when the qname is malformed or a wildcard.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    # Admin/API paths still reject wildcard forms even though shared DNS
    # question validation allows them only as literal labels.
    if text.startswith("*.") or text == "*":
        raise ValueError("wildcard qname not allowed")
    try:
        validated = validate_parsed_question(qname=text, qtype=1)
    except QueryValidationError as exc:
        raise ValueError(str(exc)) from exc
    return validated.qname


def _validate_qname_filter(value: str | None) -> str | None:
    """Normalize and validate a query-log qname filter (suffix spelling ok).

    Inputs:
      - value: Raw qname filter string (may be None). A single leading dot
        (the advertised ".suffix" spelling) is stripped before shared
        validation; the filter matches the domain and its subdomains on
        every backend, so ".example.com" and "example.com" are the same
        filter.

    Outputs:
      - Normalized qname string, or None when input is empty.

    Raises:
      - ValueError when the qname is malformed or a wildcard.
    """
    if value is None:
        return None
    text = str(value).strip().removeprefix(".")
    return _validate_qname(text)


def _validate_ip(value: str | None) -> str | None:
    """Validate an IP address string.

    Inputs:
      - value: Raw IP string (may be None).

    Outputs:
      - Normalized IP string, or None when input is empty.

    Raises:
      - ValueError when the value is not a valid IP.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {text!r}") from exc


def _validate_datetime(value: str | None) -> datetime | None:
    """Parse a datetime string into an aware UTC datetime.

    Inputs:
      - value: Raw datetime string (may be None).

    Outputs:
      - timezone-aware datetime in UTC, or None when input is empty.

    Raises:
      - ValueError when parsing fails.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    from .config_helpers import _parse_utc_datetime

    return _parse_utc_datetime(text)


class QueryLogListParams(BaseModel):
    """Validated query-log list parameters."""

    model_config = ConfigDict(extra="ignore")

    client_ip: str | None = None
    qtype: str | None = Field(default=None, max_length=16)
    qname: str | None = None
    rcode: str | None = Field(default=None, max_length=16)
    status: str | None = Field(default=None, max_length=32)
    source: str | None = Field(default=None, max_length=32)
    ede_code: str | None = Field(default=None, max_length=16)
    listener_id: str | None = Field(default=None, max_length=128)
    protocol: str | None = Field(default=None, max_length=16)
    upstream: str | None = Field(default=None, max_length=128)
    min_latency_ms: float | None = Field(default=None, ge=0)
    max_latency_ms: float | None = Field(default=None, ge=0)
    start: datetime | None = None
    end: datetime | None = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=100, ge=1, le=1000)

    @field_validator("client_ip", mode="before")
    @classmethod
    def _v_client_ip(cls, v: Any) -> str | None:
        return _validate_ip(v)

    @field_validator("qname", mode="before")
    @classmethod
    def _v_qname(cls, v: Any) -> str | None:
        return _validate_qname_filter(v)

    @field_validator("qtype", "rcode", mode="before")
    @classmethod
    def _v_upper(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = str(v).strip().upper()
        return text or None

    @field_validator("status", "source", "protocol", mode="before")
    @classmethod
    def _v_lower(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = str(v).strip().lower()
        return text or None

    @field_validator("listener_id", mode="before")
    @classmethod
    def _v_listener_id(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = str(v).strip()
        return text or None

    @field_validator("upstream", mode="before")
    @classmethod
    def _v_upstream(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = str(v).strip()
        return text or None

    @field_validator("min_latency_ms", "max_latency_ms", mode="before")
    @classmethod
    def _v_latency_bound(cls, v: Any) -> float | None:
        """Brief: Coerce latency bounds and reject non-finite values.

        Inputs:
          - v: Raw bound (None, number, or numeric string).

        Outputs:
          - Non-negative finite float, or None when empty.

        Raises:
          - ValueError when the value is negative, non-numeric, or non-finite.
        """
        if v is None:
            return None
        if isinstance(v, str) and not str(v).strip():
            return None
        try:
            f = float(v)
        except (TypeError, ValueError) as exc:
            raise ValueError("latency bound must be a number") from exc
        if f != f or f in (float("inf"), float("-inf")):  # NaN / ±inf
            raise ValueError("latency bound must be finite")
        if f < 0:
            raise ValueError("latency bound must be >= 0")
        return f

    @field_validator("start", "end", mode="before")
    @classmethod
    def _v_dt(cls, v: Any) -> datetime | None:
        return _validate_datetime(v)

    @model_validator(mode="after")
    def _v_order(self) -> "QueryLogListParams":
        if self.start and self.end and self.start > self.end:
            raise ValueError("start must be <= end")
        if (
            self.min_latency_ms is not None
            and self.max_latency_ms is not None
            and self.min_latency_ms > self.max_latency_ms
        ):
            raise ValueError("min_latency_ms must be <= max_latency_ms")
        return self


class QueryLogAggregateParams(BaseModel):
    """Validated query-log aggregate parameters."""

    model_config = ConfigDict(extra="ignore")

    interval: int = Field(ge=1)
    interval_units: Literal[
        "seconds", "second", "minutes", "minute", "hours", "hour", "days", "day"
    ]
    start: datetime
    end: datetime
    client_ip: str | None = None
    qtype: str | None = Field(default=None, max_length=16)
    qname: str | None = None
    rcode: str | None = Field(default=None, max_length=16)
    listener_id: str | None = Field(default=None, max_length=128)
    protocol: str | None = Field(default=None, max_length=16)
    group_by: str | None = Field(default=None, max_length=32)

    @field_validator("client_ip", mode="before")
    @classmethod
    def _v_client_ip(cls, v: Any) -> str | None:
        return _validate_ip(v)

    @field_validator("qname", mode="before")
    @classmethod
    def _v_qname(cls, v: Any) -> str | None:
        return _validate_qname_filter(v)

    @field_validator("qtype", "rcode", mode="before")
    @classmethod
    def _v_upper(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = str(v).strip().upper()
        return text or None

    @field_validator("protocol", mode="before")
    @classmethod
    def _v_protocol_lower(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = str(v).strip().lower()
        return text or None

    @field_validator("listener_id", mode="before")
    @classmethod
    def _v_listener_id(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = str(v).strip()
        return text or None

    @field_validator("start", "end", mode="before")
    @classmethod
    def _v_dt(cls, v: Any) -> datetime:
        dt = _validate_datetime(v)
        if dt is None:
            raise ValueError("datetime is required")
        return dt

    @model_validator(mode="after")
    def _v_order(self) -> "QueryLogAggregateParams":
        if self.start > self.end:
            raise ValueError("start must be <= end")
        return self


class QueryLogTopParams(BaseModel):
    """Validated query-log top-list parameters."""

    model_config = ConfigDict(extra="ignore")

    kind: Literal["blocked", "slowest"]
    limit: int = Field(default=25, ge=1, le=100)
    start: datetime | None = None
    end: datetime | None = None

    @field_validator("start", "end", mode="before")
    @classmethod
    def _v_dt(cls, v: Any) -> datetime | None:
        return _validate_datetime(v)

    @model_validator(mode="after")
    def _v_order(self) -> "QueryLogTopParams":
        if self.start is not None and self.end is not None and self.start > self.end:
            raise ValueError("start must be <= end")
        return self


class StatsTableParams(BaseModel):
    """Validated stats/cache/plugin table query parameters."""

    model_config = ConfigDict(extra="ignore")

    table_id: str = Field(max_length=64)
    group_key: str | None = Field(default=None, max_length=128)
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=500)
    sort_key: str | None = Field(default=None, max_length=64)
    sort_dir: Literal["asc", "desc"] | None = None
    search: str | None = Field(default=None, max_length=256)

    @field_validator("table_id", mode="before")
    @classmethod
    def _v_table_id(cls, v: Any) -> str:
        text = str(v or "").strip().lower()
        if not _TABLE_ID_RE.match(text):
            raise ValueError("invalid table_id")
        return text

    @field_validator("sort_dir", mode="before")
    @classmethod
    def _v_sort_dir(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = str(v).strip().lower()
        if text in {"asc", "desc"}:
            return text
        raise ValueError("sort_dir must be 'asc' or 'desc'")


class CacheTableParams(StatsTableParams):
    """Cache table params (adds hide_zero_* flags)."""

    hide_zero_calls: bool | None = None
    hide_zero_hits: bool | None = None


class PluginTableParams(StatsTableParams):
    """Plugin table params (adds hide_hash_like flag)."""

    hide_hash_like: bool | None = None


class UpstreamRouterEvaluateParams(BaseModel):
    """Validated upstream-router evaluate parameters."""

    model_config = ConfigDict(extra="ignore")

    plugin_name: str = Field(max_length=128)
    qname: str

    @field_validator("plugin_name", mode="before")
    @classmethod
    def _v_plugin_name(cls, v: Any) -> str:
        text = str(v or "").strip()
        if not _PLUGIN_NAME_RE.match(text):
            raise ValueError("invalid plugin_name")
        return text

    @field_validator("qname", mode="before")
    @classmethod
    def _v_qname(cls, v: Any) -> str:
        text = _validate_qname(v)
        if not text:
            raise ValueError("qname is required")
        return text


class LogsParams(BaseModel):
    """Validated logs endpoint parameters."""

    model_config = ConfigDict(extra="ignore")

    limit: int = Field(default=100, ge=1, le=1000)


class AdminTasksParams(BaseModel):
    """Validated admin tasks endpoint parameters."""

    model_config = ConfigDict(extra="ignore")

    limit: int = Field(default=50, ge=1, le=500)


class ConfigSaveBody(BaseModel):
    """Validated config-save request body."""

    model_config = ConfigDict(extra="ignore")

    raw_yaml: str = Field(min_length=1, max_length=5_000_000)


class AdminBody(BaseModel):
    """Validated generic admin JSON body (best-effort, extra keys ignored)."""

    model_config = ConfigDict(extra="ignore")

    plugin_name: str | None = Field(default=None, max_length=128)
    raw_yaml: str | None = Field(default=None, max_length=5_000_000)
    target: str | None = Field(default=None, max_length=64)
    action: str | None = Field(default=None, max_length=64)
    limit: int | None = Field(default=None, ge=1, le=500)
    qname: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    interval: int | None = Field(default=None, ge=1)
    interval_units: str | None = Field(default=None, max_length=16)
    group_by: str | None = Field(default=None, max_length=32)
    page: int | None = Field(default=None, ge=1)
    page_size: int | None = Field(default=None, ge=1, le=1000)
    sort_key: str | None = Field(default=None, max_length=64)
    sort_dir: str | None = Field(default=None, max_length=8)
    search: str | None = Field(default=None, max_length=256)
    hide_zero_calls: bool | None = None
    hide_zero_hits: bool | None = None
    hide_hash_like: bool | None = None
    reset: bool | None = None
    top: int | None = Field(default=None, ge=1, le=100)

    @field_validator("qname", mode="before")
    @classmethod
    def _v_qname(cls, v: Any) -> str | None:
        return _validate_qname_filter(v)

    @field_validator("start", "end", mode="before")
    @classmethod
    def _v_dt(cls, v: Any) -> datetime | None:
        return _validate_datetime(v)

    @field_validator("plugin_name", mode="before")
    @classmethod
    def _v_plugin_name(cls, v: Any) -> str | None:
        if v is None:
            return None
        text = str(v).strip()
        if not text:
            return None
        if not _PLUGIN_NAME_RE.match(text):
            raise ValueError("invalid plugin_name")
        return text
