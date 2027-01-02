"""MQTT logging-only implementation of the BaseStatsStore interface.

Inputs:
  - Constructed via a configuration mapping passed through StatsStoreBackendConfig
    with backend-specific fields such as host, port, username, and topic.

Outputs:
  - Concrete backend instance that can be used to publish query-log entries over
    MQTT. This backend is intentionally *write-only* for query logs and does not
    implement statistics aggregation or read APIs.

Notes:
  - This backend is meant for side-channel logging/streaming of DNS query-log
    events (for example, into an external metrics pipeline). It is *not*
    suitable as the primary statistics backend for StatsCollector. Methods other
    than insert_query_log, health_check, and close are left unimplemented so
    that NotImplementedError continues to be raised if they are called.
"""

from __future__ import annotations

import json
import logging
import socket
import time
from typing import Any

from foghorn.plugins.connection_warnings import note_plaintext_target
from foghorn.plugins.db_drivers import import_mqtt_driver
from foghorn.utils.type_coercion import as_bool

from .base import BaseStatsStore

logger = logging.getLogger(__name__)


class MqttLogging(BaseStatsStore):
    """MQTT-backed logging-only backend.

    # Aliases used by the stats backend registry.
    aliases = ("mqtt", "broker")

    Inputs (constructor):
        host: MQTT broker host (default "127.0.0.1").
        port: MQTT broker port (default 1883).
        topic: Base MQTT topic to publish query-log messages to
            (default "foghorn/query_log").
        client_id: Optional client identifier; when None, the MQTT library
            chooses one.
        username: Optional username for broker authentication.
        password: Optional password for broker authentication.
        keepalive: Keepalive interval in seconds (default 60).
        qos: QoS level for publishes (0, 1, or 2; default 1). For statistics
            logging we default to QoS 1 so that each query_log entry is
            delivered "at least once" to the broker. QoS 0 is fire-and-forget
            and can silently drop log messages under transient network or
            broker issues.
        retain: Whether to set the retain flag on published messages
            (default False).
        connect_kwargs: Optional mapping of additional keyword arguments passed
            through to the MQTT client's connect() method (for example,
            socket options).
        async_logging: When True (default), enqueue query-log publishes on the
            BaseStatsStore worker queue. Set to False to publish inline.
        tls / tls_enabled / ca_certs / certfile / keyfile / tls_insecure:
            TLS controls. Credentials require TLS (fail closed). Port 8883 or
            any cert path also enables TLS. Uses paho ``tls_set()``.
            ``tls_insecure`` disables certificate verification (loud warning).
        allow_insecure: Acknowledge plaintext publishing to a non-loopback
            broker (default False). Without TLS, a non-loopback host raises
            unless this is true (then an ERROR is logged); loopback plaintext
            logs a WARNING. Credentials always require TLS.

    Outputs:
        Initialized MqttLogging instance connected to the broker and
        ready to publish query-log entries.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 1883,
        topic: str = "foghorn/query_log",
        client_id: str | None = None,
        username: str | None = None,
        password: str | None = None,
        keepalive: int = 60,
        qos: int = 1,
        retain: bool = False,
        connect_kwargs: dict[str, Any] | None = None,
        async_logging: bool = True,
        max_logging_queue: int = 16384,
        retention_max_records: int | None = None,
        retention_days: float | None = None,
        tls: dict[str, Any] | bool | None = None,
        tls_enabled: bool | None = None,
        ca_certs: str | None = None,
        certfile: str | None = None,
        keyfile: str | None = None,
        tls_insecure: bool = False,
        allow_insecure: bool = False,
        **_: Any,
    ) -> None:
        mqtt = import_mqtt_driver()
        logger.warning("Log start published")
        self._host = host
        self._port = int(port)
        self._topic = topic
        self._keepalive = int(keepalive)
        self._qos = int(qos)
        self._retain = bool(retain)

        # Logging behaviour: default to async for remote broker logging to keep
        # resolver hot-path latency decoupled from broker/network slowness.
        # Callers can still force synchronous publishes by setting
        # ``async_logging`` to False explicitly.
        self._async_logging = bool(async_logging)
        # BaseStatsStore worker queue capacity
        try:
            self._max_logging_queue = int(max_logging_queue)
        except Exception:
            logger.warning(
                "MqttLogging: invalid max_logging_queue; falling back to 16384",
                exc_info=True,
            )
            self._max_logging_queue = 16384
        if retention_max_records is not None or retention_days is not None:
            logger.debug(
                "MqttLogging does not support retention pruning; ignoring retention_max_records=%r retention_days=%r",
                retention_max_records,
                retention_days,
            )

        # Normalize TLS options. Credentials must never ride cleartext MQTT.
        tls_cfg: dict[str, Any] = {}
        if isinstance(tls, dict):
            tls_cfg = dict(tls)
        elif tls is True:
            tls_cfg = {"enabled": True}
        elif tls is False:
            tls_cfg = {"enabled": False}
        if tls_enabled is not None:
            tls_cfg["enabled"] = bool(tls_enabled)
        if ca_certs is not None:
            tls_cfg.setdefault("ca_certs", ca_certs)
        if certfile is not None:
            tls_cfg.setdefault("certfile", certfile)
        if keyfile is not None:
            tls_cfg.setdefault("keyfile", keyfile)
        if tls_insecure:
            tls_cfg.setdefault("insecure", True)

        use_tls = bool(tls_cfg.get("enabled"))
        if not use_tls and self._port == 8883:
            use_tls = True
        if not use_tls and any(
            tls_cfg.get(k) for k in ("ca_certs", "certfile", "keyfile", "cafile")
        ):
            use_tls = True

        has_credentials = username is not None or password is not None
        if has_credentials and not use_tls:
            raise ValueError(
                "MqttLogging: credentials require TLS "
                "(set tls.enabled=true / port 8883 / ca_certs); refusing cleartext auth"
            )

        # Fail closed on plaintext to a non-loopback broker unless the entry
        # acknowledges it, before any connection is opened.
        if not use_tls:
            note_plaintext_target(
                logger,
                "MQTT query-log backend",
                str(self._host),
                "tls.enabled not set (query log may travel in cleartext)",
                allow_insecure=as_bool(allow_insecure),
            )

        self._client = mqtt.Client(client_id=client_id or "foghorn_mqtt_logger")
        if use_tls:
            tls_kwargs: dict[str, Any] = {}
            ca = tls_cfg.get("ca_certs") or tls_cfg.get("cafile")
            if ca:
                tls_kwargs["ca_certs"] = str(ca)
            if tls_cfg.get("certfile"):
                tls_kwargs["certfile"] = str(tls_cfg["certfile"])
            if tls_cfg.get("keyfile"):
                tls_kwargs["keyfile"] = str(tls_cfg["keyfile"])
            # paho-mqtt tls_set() must run before connect.
            try:
                self._client.tls_set(**tls_kwargs)
            except TypeError:
                # Older paho may not accept empty kwargs; call with no args.
                self._client.tls_set()
            if bool(tls_cfg.get("insecure") or tls_cfg.get("tls_insecure")):
                try:
                    self._client.tls_insecure_set(True)
                    logger.warning(
                        "MqttLogging: TLS certificate verification disabled "
                        "(tls_insecure); the broker connection is encrypted "
                        "but not authenticated and is MITM-able"
                    )
                except Exception:  # noqa: BLE001 - handler logs
                    logger.warning("MqttLogging: tls_insecure_set unavailable")

        if username is not None:
            self._client.username_pw_set(username=username, password=password)

        meta_topic = f"{self._topic}/meta"
        hostname = socket.gethostname()
        now_ts = float(time.time())

        # Last Will must be configured before connect so the broker can publish
        # log_disconnect if this client drops unexpectedly.
        try:
            will_payload = {
                "event": "log_disconnect",
                "ts": now_ts,
                "version": 1,
                "hostname": hostname,
            }
            will_data = json.dumps(will_payload, separators=(",", ":"))
            self._client.will_set(
                meta_topic,
                will_data,
                qos=self._qos,
                retain=False,
            )
        except Exception:  # pragma: no cover - defensive
            logger.exception("Failed to configure MQTT query_log Last Will")

        kw = dict(connect_kwargs or {})

        # Establish connection and start the background network loop so that
        # publish() calls succeed without explicit per-call loop management.
        self._client.connect(self._host, self._port, self._keepalive, **kw)
        self._client.loop_start()

        # Publish a best-effort "log_start" marker to a metadata topic so
        # downstream consumers can detect when a new logging session begins.
        try:
            start_payload = {
                "event": "log_start",
                "ts": now_ts,
                "version": 1,
                "hostname": hostname,
            }
            start_data = json.dumps(start_payload, separators=(",", ":"))
            self._client.publish(
                meta_topic,
                start_data,
                qos=self._qos,
                retain=self._retain,
            )
        except Exception:  # pragma: no cover - defensive
            logger.exception("Failed to publish MQTT query_log start marker")

        self._healthy = True

    # ------------------------------------------------------------------
    # Health and lifecycle
    # ------------------------------------------------------------------
    def health_check(self) -> bool:  # type: ignore[override]
        """Return True when the underlying MQTT client is considered usable.

        Inputs:
            None.

        Outputs:
            bool: True when the client was initialized successfully.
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
        """Close the underlying MQTT client and stop its network loop.

        Inputs:
            None.

        Outputs:
            None; subsequent publishes will fail.
        """

        try:
            client = getattr(self, "_client", None)
            if client is not None:
                try:
                    client.loop_stop()
                except Exception:  # pragma: no cover - defensive
                    logger.exception("Error while stopping MQTT client loop")
                try:
                    client.disconnect()
                except Exception:  # pragma: no cover - defensive
                    logger.exception("Error while disconnecting MQTT client")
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
        """Dispatch a DNS query-log entry synchronously or via async worker.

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
            listener_id: Optional listener bind address ("host:port").
            protocol: Optional listener/transport name ("udp"/"tcp"/"dot"/"doh").


        Outputs:
            None; publishes immediately when async_logging is False, otherwise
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
        """Publish a DNS query-log entry as a JSON message to MQTT.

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
                from the message when None.
            client_host: Optional hostname hint for client_ip (accepted for
            signature parity; not persisted by this backend).
            listener_id: Optional listener bind address ("host:port"); included
                in the message when present.
            protocol: Optional listener/transport name ("udp"/"tcp"/"dot"/"doh");
                included in the message when present.


        Outputs:
            None; best-effort publish to the configured MQTT topic.
        """

        if not self._healthy:
            return

        payload = {
            "ts": float(ts),
            "client_ip": client_ip,
            "name": name,
            "qtype": qtype,
            "upstream_id": upstream_id,
            "rcode": rcode,
            "status": status,
            "error": error,
            "first": first,
        }

        if latency_ms is not None:
            try:
                payload["latency_ms"] = float(latency_ms)
            except (TypeError, ValueError):
                pass

        if listener_id:
            payload["listener_id"] = listener_id
        if protocol:
            payload["protocol"] = protocol

        # Include the original result_json as a nested object when possible so
        # that downstream consumers can access full resolver responses.
        try:
            parsed_result = json.loads(result_json) if result_json else None
        except Exception as exc:
            logger.debug("MqttLogging: result_json parse failed: %s", exc, exc_info=True)
            parsed_result = None
        if parsed_result is not None:
            payload["result"] = parsed_result

        try:
            data = json.dumps(payload, separators=(",", ":"))
        except Exception:  # pragma: no cover - defensive
            logger.exception("Failed to encode MQTT query_log payload as JSON")
            return

        try:
            self._client.publish(self._topic, data, qos=self._qos, retain=self._retain)
        except Exception:  # pragma: no cover - defensive
            logger.exception("Failed to publish query_log message to MQTT")

    # All other BaseStatsStore methods (counters, export, rebuild,
    # select_query_log, aggregate_query_log_counts, has_query_log) are
    # intentionally left unimplemented so that the base class raises
    # NotImplementedError when they are called. This enforces that the MQTT
    # backend is used strictly as a logging sink and not as a statistics store.
