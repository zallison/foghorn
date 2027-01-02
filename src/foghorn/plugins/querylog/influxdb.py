from __future__ import annotations

"""InfluxDB logging-only implementation of the BaseStatsStore interface.

Inputs:
  - Constructed via a configuration mapping passed through StatsStoreBackendConfig
    with backend-specific fields such as write_url, org, bucket, precision,
    and token.

Outputs:
  - Concrete backend instance that can be used to stream query-log entries to
    an InfluxDB-compatible line-protocol HTTP endpoint. This backend is
    intentionally *write-only* for query logs and does not implement statistics
    aggregation or read APIs.

Notes:
  - This backend is meant for side-channel logging/streaming of DNS query-log
    events (for example, into an external metrics pipeline). It is *not*
    suitable as the primary statistics backend for StatsCollector. Methods
    other than insert_query_log, health_check, and close are left
    unimplemented so that NotImplementedError continues to be raised if they
    are called.
"""

import json
import logging
import math
import threading
import time
import urllib.parse
from typing import Any

import requests
from requests.exceptions import RequestException

from foghorn.plugins.connection_warnings import note_plaintext_target
from foghorn.utils.type_coercion import as_bool

from .base import BaseStatsStore

logger = logging.getLogger(__name__)


def _escape_tag(value: str) -> str:
    """Escape a tag value for InfluxDB line protocol.

    Inputs:
        value: Raw tag value string.

    Outputs:
        Escaped tag value with commas, spaces, and equals signs backslash-escaped.
    """

    return value.replace("\\", "\\\\").replace(",", "\\,").replace(" ", "\\ ").replace("=", "\\=")


def _escape_field_string(value: str) -> str:
    """Escape a string field value for InfluxDB line protocol.

    Inputs:
        value: Raw field value string.

    Outputs:
        Value wrapped in double quotes with internal quotes and backslashes escaped.
    """

    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _format_line_protocol(
    measurement: str,
    tags: dict[str, str | None],
    fields: dict[str, Any],
    ts: float,
) -> str:
    """Format a single InfluxDB line-protocol entry.

    Inputs:
        measurement: Measurement name.
        tags: Mapping of tag keys to optional values; None values are skipped.
        fields: Mapping of field keys to values (ints, floats, bools, or strings).
        ts: Unix timestamp in seconds.

    Outputs:
        Single line-protocol string including timestamp in nanoseconds.
    """

    tag_parts = []
    for k, v in tags.items():
        if v is None:
            continue
        tag_parts.append(f"{_escape_tag(str(k))}={_escape_tag(str(v))}")
    tag_section = "" if not tag_parts else "," + ",".join(tag_parts)

    field_parts = []
    for k, v in fields.items():
        key = _escape_tag(str(k))
        if isinstance(v, bool):
            field_parts.append(f"{key}={'true' if v else 'false'}")
        elif isinstance(v, int):
            field_parts.append(f"{key}={v}i")
        elif isinstance(v, float):
            field_parts.append(f"{key}={v}")
        elif v is None:
            continue
        else:
            field_parts.append(f"{key}={_escape_field_string(str(v))}")

    if not field_parts:
        field_parts.append("count=1i")

    ns_ts = int(ts * 1_000_000_000)
    line = f"{_escape_tag(measurement)}{tag_section} " f"{','.join(field_parts)} {ns_ts}"
    return line


class InfluxLogging(BaseStatsStore):
    """InfluxDB-backed logging-only backend for DNS query logs.

      Inputs (constructor):
        write_url: HTTP endpoint for InfluxDB line-protocol writes
            (for example, "http://127.0.0.1:8086/api/v2/write").
        org: Optional organization identifier (v2); appended as a query
            parameter when provided.
        bucket: Optional bucket/database name; appended as a query parameter
            when provided.
        precision: Timestamp precision for writes (default "ns").
        token: Optional authentication token; when provided, an Authorization
            header "Token <token>" is added.
        allow_insecure: Acknowledge plaintext HTTP writes to a non-loopback
            write_url (default False). A non-loopback http:// write_url raises
            unless this is true (then an ERROR is logged); loopback http://
            logs a WARNING. A configured token always requires https://.
        timeout: Request timeout in seconds (default 2.0).
        session_kwargs: Optional mapping of attributes applied to the
            requests.Session instance after construction (e.g. verify,
            headers, max_redirects). requests.Session() accepts no
            constructor kwargs; unknown keys are ignored with a warning.

    Outputs:
        Initialized InfluxLogging instance ready to accept query-log entries.
    """

    # Aliases used by the stats backend registry.
    aliases = ("influx", "influxdb")

    def __init__(
        self,
        write_url: str,
        org: str | None = None,
        bucket: str | None = None,
        precision: str = "ns",
        token: str | None = None,
        allow_insecure: bool = False,
        timeout: float = 2.0,
        session_kwargs: dict[str, Any] | None = None,
        async_logging: bool = True,
        max_logging_queue: int = 16384,
        batch_writes: bool = False,
        batch_time_sec: float = 15.0,
        batch_max_size: int = 1000,
        retention_max_records: int | None = None,
        retention_days: float | None = None,
        **_: Any,
    ) -> None:
        self._write_url = str(write_url)
        token_configured = token is not None and str(token).strip() != ""
        if not self._write_url.strip().lower().startswith("https://"):
            if token_configured:
                raise ValueError(
                    "InfluxLogging: token requires an https:// write_url; "
                    "refusing to send API token over plaintext HTTP"
                )
            parsed_url = urllib.parse.urlparse(self._write_url.strip())
            note_plaintext_target(
                logger,
                "InfluxDB query-log backend",
                parsed_url.hostname or self._write_url.strip(),
                "write_url is not an https:// URL",
                allow_insecure=as_bool(allow_insecure),
            )
        self._org = str(org) if org is not None else None
        self._bucket = str(bucket) if bucket is not None else None
        self._precision = str(precision or "ns")
        try:
            timeout_value = float(timeout)
            if timeout_value <= 0:
                raise ValueError("timeout must be > 0")
            self._timeout = timeout_value
        except Exception:  # noqa: BLE001 - handler logs the invalid value
            logger.warning(
                "Invalid InfluxLogging timeout %r; falling back to 2.0 seconds",
                timeout,
            )
            self._timeout = 2.0

        # Logging behaviour: default to async for remote HTTP logging, but
        # allow callers to disable it via config.
        self._async_logging = bool(async_logging)
        # BaseStatsStore worker queue capacity
        try:
            self._max_logging_queue = int(max_logging_queue)
        except Exception:
            logger.warning(
                "Invalid InfluxLogging max_logging_queue; falling back to 16384",
                exc_info=True,
            )
            self._max_logging_queue = 16384
        self._batch_writes = bool(batch_writes)
        self._batch_time_sec = float(batch_time_sec)
        self._batch_max_size = int(batch_max_size)
        self._batch_lock = threading.RLock()
        self._pending_lines: list[str] = []
        self._last_flush = time.time()
        if retention_max_records is not None or retention_days is not None:
            logger.debug(
                "InfluxLogging does not support retention pruning; ignoring retention_max_records=%r retention_days=%r",
                retention_max_records,
                retention_days,
            )

        self._params: dict[str, str] = {"precision": self._precision}
        if self._org is not None:
            self._params["org"] = self._org
        if self._bucket is not None:
            self._params["bucket"] = self._bucket

        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Token {token}"
        self._headers = headers

        try:
            # requests.Session() accepts no constructor kwargs; apply the
            # documented session_kwargs to the instance instead.
            session = requests.Session()
            for key, value in (session_kwargs or {}).items():
                key_text = str(key)
                if key_text.startswith("_") or not hasattr(session, key_text):
                    logger.warning(
                        "InfluxLogging: ignoring session_kwargs key %r "
                        "(not a settable requests.Session attribute)",
                        key_text,
                    )
                    continue
                setattr(session, key_text, value)
                if key_text.lower() == "verify" and value is False:
                    logger.warning(
                        "InfluxLogging: session_kwargs sets verify=False; "
                        "TLS certificate verification is disabled for "
                        "InfluxDB writes"
                    )
            self._session: requests.Session | None = session
        except Exception:
            logger.exception("Failed to initialize InfluxLogging HTTP session")
            self._session = None
            self._healthy = False
            return

        # Mark backend as healthy; health_check can be refined after writes.
        self._healthy = True

        # Best-effort startup marker using a lightweight point so that external
        # systems can detect when logging begins.
        try:
            line = _format_line_protocol(
                measurement="foghorn_query_log_meta",
                tags={},
                fields={
                    "event": "log_start",
                    "version": 1,
                    "ts": float(time.time()),
                },
                ts=time.time(),
            )
            resp = self._session.post(
                self._write_url,
                params=self._params,
                data=line.encode("utf-8"),
                headers=self._headers,
                timeout=self._timeout,
            )
            if resp.status_code >= 400:
                logger.warning(
                    "InfluxLogging start marker write failed with status %s: %s",
                    resp.status_code,
                    resp.text,
                )
        except RequestException as exc:  # pragma: no cover - environment specific
            logger.warning(
                "Failed to publish InfluxDB query_log start marker: %s",
                exc,
            )
        except Exception:  # pragma: no cover - environment specific
            logger.exception("Unexpected error publishing InfluxDB query_log start marker")

    # ------------------------------------------------------------------
    # Health and lifecycle
    # ------------------------------------------------------------------
    def _post_lines(self, lines: list[str]) -> bool:
        """Post one or more line-protocol entries to the configured endpoint.

        Inputs:
            lines: One or more line-protocol entries.

        Outputs:
            bool: True when the request was attempted without transport-level
                failures. False on transport errors.
        """

        if not lines:
            return True
        session = getattr(self, "_session", None)
        if session is None:
            logger.warning("InfluxLogging session unavailable; dropping buffered lines")
            self._healthy = False
            return False

        # Periodic re-probe after a prior failure so a transient outage does not
        # permanently silence query logging.
        if not self._healthy:
            last_probe = float(getattr(self, "_last_health_probe_ts", 0.0) or 0.0)
            now = time.time()
            if now - last_probe < 30.0:
                return False
            self._last_health_probe_ts = now
            try:
                # Cheap GET/HEAD-less write of empty payload is not valid; use
                # health_check when available, else attempt the write path.
                if not bool(self.health_check()):
                    return False
                self._healthy = True
            except Exception as exc:
                logger.debug("InfluxLogging health probe failed: %s", exc, exc_info=True)
                return False

        payload = "\n".join(lines).encode("utf-8")
        try:
            resp = session.post(
                self._write_url,
                params=self._params,
                data=payload,
                headers=self._headers,
                timeout=self._timeout,
            )
            if resp.status_code >= 400:
                logger.warning(
                    "InfluxLogging write failed with status %s: %s",
                    resp.status_code,
                    resp.text,
                )
            else:
                self._healthy = True
            return True
        except Exception as exc:  # pragma: no cover - defensive
            logger.error(  # noqa: G201
                "Failed to write query_log to InfluxDB: %s",
                exc,
                exc_info=True,
            )
            self._healthy = False
            self._last_health_probe_ts = time.time()
            return False

    def _maybe_flush_locked(self) -> None:
        """Flush buffered lines when configured batch thresholds are reached.

        Inputs:
            None. Caller must hold ``self._batch_lock``.

        Outputs:
            None.
        """

        if not self._batch_writes:
            return
        lines_len = len(self._pending_lines)
        if lines_len == 0:
            return

        now = time.time()
        age = now - self._last_flush
        if lines_len >= self._batch_max_size or age >= self._batch_time_sec:
            self._flush_locked()

    def _flush_locked(self) -> None:
        """Flush all currently buffered lines in a single HTTP request.

        Inputs:
            None. Caller must hold ``self._batch_lock``.

        Outputs:
            None.
        """

        if not self._pending_lines:
            return

        lines = list(self._pending_lines)
        if not self._post_lines(lines):
            return
        self._pending_lines.clear()
        self._last_flush = time.time()

    def health_check(self) -> bool:  # type: ignore[override]
        """Return True when the InfluxDB logging backend is considered usable.

        Inputs:
            None.

        Outputs:
            bool: Current health flag; may be set False after repeated failures.
        """

        return bool(self._healthy)

    def validate_connection(self) -> bool:
        """Brief: Return True when the configured backend is reachable.

        Inputs:
          - None.

        Outputs:
          - bool: Result of the driver-level connectivity probe.
        """

        return self.health_check()

    def close(self) -> None:  # type: ignore[override]
        """Close the underlying HTTP session.

        Inputs:
            None.

        Outputs:
            None; subsequent writes will fail or be dropped.
        """

        try:
            if self._batch_writes:
                with self._batch_lock:
                    self._flush_locked()
            session = getattr(self, "_session", None)
            if session is not None:
                session.close()
        except Exception:  # pragma: no cover - defensive
            logger.exception("Error while closing InfluxLogging session")
        finally:
            self._healthy = False

    # ------------------------------------------------------------------
    # Query-log API (write-only)
    # ------------------------------------------------------------------
    def insert_query_log(
        self,
        ts: float,
        client_ip: str,
        name: str,
        qtype: str,
        upstream_id: str | None,
        rcode: str | None,
        status: str | None,
        error: str | None,
        first: str | None,
        result_json: str,
        latency_ms: float | None = None,
        client_host: str | None = None,
        listener_id: str | None = None,
        protocol: str | None = None,
    ) -> None:  # type: ignore[override]
        """Enqueue or synchronously write a DNS query-log entry.

        Inputs:
            ts: Unix timestamp (float seconds).
            client_ip: Client IP address string.
            name: Normalized query name.
            qtype: Query type string.
            upstream_id: Optional upstream identifier.
            rcode: Optional DNS response code.
            status: Optional high-level status string.
            error: Optional error summary.
            first: Optional first answer value.
            result_json: JSON-encoded result payload from the resolver.
            latency_ms: Optional end-to-end latency in milliseconds.
            client_host: Optional hostname hint for client_ip (accepted for
            signature parity; not persisted by this backend).
            listener_id: Optional listener bind address ("host:port"); stored
            as an InfluxDB tag when present.
            protocol: Optional listener/transport name ("udp"/"tcp"/"dot"/"doh");
            stored as an InfluxDB tag when present.


        Outputs:
            None; writes immediately when async_logging is False, otherwise
            enqueues the operation on the BaseStatsStore worker queue.
        """

        if getattr(self, "_async_logging", True):
            super().insert_query_log(
                ts,
                client_ip,
                name,
                qtype,
                upstream_id,
                rcode,
                status,
                error,
                first,
                result_json,
                latency_ms,
                client_host,
                listener_id,
                protocol,
            )
        else:
            self._insert_query_log(
                ts,
                client_ip,
                name,
                qtype,
                upstream_id,
                rcode,
                status,
                error,
                first,
                result_json,
                latency_ms,
                client_host,
                listener_id,
                protocol,
            )

    def _insert_query_log(
        self,
        ts: float,
        client_ip: str,
        name: str,
        qtype: str,
        upstream_id: str | None,
        rcode: str | None,
        status: str | None,
        error: str | None,
        first: str | None,
        result_json: str,
        latency_ms: float | None = None,
        client_host: str | None = None,
        listener_id: str | None = None,
        protocol: str | None = None,
    ) -> None:  # type: ignore[override]
        """Write a DNS query-log entry to InfluxDB using line protocol.

        Inputs:
            ts: Unix timestamp (float seconds).
            client_ip: Client IP address string.
            name: Normalized query name.
            qtype: Query type string.
            upstream_id: Optional upstream identifier.
            rcode: Optional DNS response code.
            status: Optional high-level status string.
            error: Optional error summary.
            first: Optional first answer value.
            result_json: JSON-encoded result payload from the resolver.
            latency_ms: Optional end-to-end latency in milliseconds; omitted
                from the measurement when None.
            client_host: Optional hostname hint for client_ip (accepted for
            signature parity; not persisted by this backend).
            listener_id: Optional listener bind address ("host:port"); written
                as a tag when present.
            protocol: Optional listener/transport name ("udp"/"tcp"/"dot"/"doh");
                written as a tag when present.


        Outputs:
            None; best-effort HTTP write to the configured InfluxDB endpoint.
        """

        if not self._healthy:
            return
        session = getattr(self, "_session", None)
        if session is None:
            logger.warning("InfluxLogging session unavailable; dropping query_log entry")
            self._healthy = False
            return

        try:
            ts_value = float(ts)
            if not math.isfinite(ts_value):
                raise ValueError("timestamp must be finite")
        except Exception:  # noqa: BLE001 - handler logs the invalid timestamp
            logger.warning("Invalid query_log timestamp for InfluxLogging: %r", ts)
            return

        # Parse result_json to derive lightweight fields when possible.
        result_obj: dict[str, Any] | None
        try:
            parsed = json.loads(result_json) if result_json else None
            result_obj = parsed if isinstance(parsed, dict) else None
        except Exception as exc:
            logger.debug("InfluxLogging result_json parse failed: %s", exc, exc_info=True)
            result_obj = None

        fields: dict[str, Any] = {
            "count": 1,
            "ts": ts_value,
            "name": name,
            "error": error,
            "first": first,
        }

        if latency_ms is not None:
            try:
                fields["latency_ms"] = float(latency_ms)
            except (TypeError, ValueError):
                pass

        if result_obj is not None:
            dnssec_status = result_obj.get("dnssec_status")
            if dnssec_status:
                fields["dnssec_status"] = str(dnssec_status)

        tags = {
            "client_ip": client_ip,
            "qtype": qtype,
            "upstream_id": upstream_id,
            "rcode": rcode,
            "status": status,
            "listener_id": listener_id if listener_id else None,
            "protocol": protocol if protocol else None,
        }

        try:
            line = _format_line_protocol(
                measurement="foghorn_query_log",
                tags=tags,
                fields=fields,
                ts=ts_value,
            )
        except Exception:
            logger.exception("Failed to encode InfluxLogging query_log line protocol")
            return

        if not self._batch_writes:
            self._post_lines([line])
            return

        with self._batch_lock:
            self._pending_lines.append(line)
            self._maybe_flush_locked()
