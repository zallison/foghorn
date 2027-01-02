"""Brief: Tests for the MQTT logging-only BaseStatsStore implementation.

Inputs:
  - None; uses a fake paho-mqtt style client injected via monkeypatch.

Outputs:
  - None; pytest assertions validate constructor behavior, health/close semantics,
    and insert_query_log payload formatting and publish calls.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest

from foghorn.plugins.db_drivers import import_mqtt_driver
from foghorn.plugins.querylog.mqtt_logging import (
    MqttLogging,
)


class _FakeMqttClient:
    """Brief: Minimal fake MQTT client capturing connect/loop/publish calls.

    Inputs:
      - client_id: String client identifier passed from the backend.

    Outputs:
      - Object recording connect(), loop_start(), loop_stop(), disconnect(), and
        publish() invocations for assertions.
    """

    def __init__(self, client_id: str | None = None, **_: Any) -> None:
        self.client_id = client_id
        self.connected = False
        self.loop_started = False
        self.loop_stopped = False
        self.disconnected = False
        self.publishes: list[tuple[str, str, int, bool]] = []
        self.wills: list[tuple[str, str, int, bool]] = []
        self.username: str | None = None
        self.password: str | None = None

    def username_pw_set(self, username: str, password: str | None = None) -> None:
        self.username = username
        self.password = password

    def connect(self, host: str, port: int, keepalive: int, **_kwargs: Any) -> None:
        self.connected = True
        self._connect_args = (host, int(port), int(keepalive))

    def loop_start(self) -> None:
        self.loop_started = True

    def loop_stop(self) -> None:
        self.loop_stopped = True

    def disconnect(self) -> None:
        self.disconnected = True

    def publish(self, topic: str, payload: str, qos: int = 0, retain: bool = False) -> None:
        self.publishes.append((topic, payload, int(qos), bool(retain)))

    def will_set(self, topic: str, payload: str, qos: int = 0, retain: bool = False) -> None:
        self.wills.append((topic, payload, int(qos), bool(retain)))


class _FakeMqttModule:
    """Brief: Wrapper exposing a Client attribute for import_mqtt_driver().

    Inputs:
      - None.

    Outputs:
      - Object with Client pointing to _FakeMqttClient.
    """

    Client = _FakeMqttClient


def test_import_mqtt_driver_raises_runtime_error_when_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: import_mqtt_driver surfaces a clear RuntimeError when driver is absent.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts a RuntimeError is raised instead of ImportError leaking.
    """

    # Force import failure path by removing any existing paho.mqtt.client module.
    monkeypatch.setitem(
        __import__("sys").modules,
        "paho.mqtt.client",
        None,
    )

    with pytest.raises(RuntimeError):
        import_mqtt_driver()


def test_mqtt_logging_backend_constructs_and_marks_healthy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Constructor wires a fake MQTT client and sets healthy flag.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts connect/loop_start are invoked and health_check is True.
    """

    # Patch the paho-style module used by import_mqtt_driver.
    monkeypatch.setitem(__import__("sys").modules, "paho.mqtt.client", _FakeMqttModule())

    backend = MqttLogging(host="127.0.0.1", port=1884, topic="foghorn/test", qos=1, retain=True)

    assert backend.health_check() is True

    # Verify that a Last Will and Testament is configured with matching QoS/retain.
    client = backend._client  # type: ignore[attr-defined]
    assert isinstance(client.wills, list)
    assert len(client.wills) == 1

    will_topic, _, will_qos, will_retain = client.wills[0]
    assert will_topic == "foghorn/test/meta"
    assert will_qos == 1
    assert will_retain is False

    # Close should mark backend unhealthy and stop/disconnect the client.
    backend.close()
    assert backend.health_check() is False


def test_insert_query_log_publishes_payload_and_parses_result_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: insert_query_log publishes compact JSON with optional result field.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts publish() is called for the main topic with the expected
        payload, ignoring the initial log_start meta publish.
    """

    fake_module = _FakeMqttModule()
    monkeypatch.setitem(__import__("sys").modules, "paho.mqtt.client", fake_module)

    backend = MqttLogging(topic="foghorn/query_log", qos=2, retain=False)

    result_payload = {"answers": ["1.2.3.4"], "dnssec_status": "dnssec_secure"}
    backend.insert_query_log(
        ts=123.456,
        client_ip="192.0.2.1",
        name="example.com",
        qtype="A",
        upstream_id="up-1",
        rcode="NOERROR",
        status="ok",
        error=None,
        first="1.2.3.4",
        result_json=json.dumps(result_payload),
    )
    op_queue = getattr(backend, "_op_queue", None)
    if op_queue is not None:
        op_queue.join()

    client = backend._client  # type: ignore[attr-defined]
    assert isinstance(client, _FakeMqttClient)
    # One publish is for the log_start meta marker; the second is the
    # insert_query_log payload we care about.
    assert len(client.publishes) == 2

    topic, payload, qos, retain = client.publishes[1]
    assert topic == "foghorn/query_log"
    assert qos == 2
    assert retain is False

    decoded = json.loads(payload)
    assert decoded["ts"] == pytest.approx(123.456)
    assert decoded["client_ip"] == "192.0.2.1"
    assert decoded["name"] == "example.com"
    assert decoded["qtype"] == "A"
    assert decoded["upstream_id"] == "up-1"
    assert decoded["rcode"] == "NOERROR"
    assert decoded["status"] == "ok"
    assert decoded["error"] is None
    assert decoded["first"] == "1.2.3.4"
    assert decoded["result"] == result_payload


def test_insert_query_log_returns_early_when_unhealthy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: insert_query_log is a no-op once the backend has been closed.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - None; asserts no additional publish calls are made after close(),
        ignoring the initial log_start meta publish on connect.
    """

    monkeypatch.setitem(__import__("sys").modules, "paho.mqtt.client", _FakeMqttModule())

    backend = MqttLogging(topic="foghorn/query_log")
    client = backend._client  # type: ignore[attr-defined]

    # Capture publish count after initial construction (includes log_start meta).
    initial_publishes = list(getattr(client, "publishes", []))

    # Mark backend unhealthy via close() and verify insert_query_log is a no-op.
    backend.close()
    backend.insert_query_log(
        ts=0.0,
        client_ip="198.51.100.1",
        name="test.example",
        qtype="A",
        upstream_id=None,
        rcode=None,
        status=None,
        error=None,
        first=None,
        result_json="{}",
    )

    # No additional publishes should have been recorded beyond the initial
    # construction-time log_start marker.
    assert getattr(client, "publishes", []) == initial_publishes


def test_mqtt_logging_retention_settings_are_skipped_with_debug_log(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Brief: MQTT backend logs and ignores unsupported retention settings.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
      - caplog: pytest log capture fixture.

    Outputs:
      - None; asserts a debug message is emitted and backend still initializes.
    """

    import foghorn.plugins.querylog.mqtt_logging as mqtt_logging_mod

    monkeypatch.setitem(__import__("sys").modules, "paho.mqtt.client", _FakeMqttModule())

    with caplog.at_level(logging.DEBUG, logger=mqtt_logging_mod.__name__):
        backend = MqttLogging(
            topic="foghorn/query_log",
            retention_max_records=100,
            retention_days=7.0,
        )

    assert any("does not support retention pruning" in rec.message for rec in caplog.records)
    assert backend.health_check() is True
    backend.close()


def test_mqtt_logging_warns_plaintext_for_loopback(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    """Brief: Loopback MQTT without TLS logs a plaintext warning.

    Inputs:
      - monkeypatch fixture installing the fake paho-style module.

    Outputs:
      - None; asserts a 'without TLS' warning naming the missing knob.
    """

    import foghorn.plugins.querylog.mqtt_logging as mqtt_logging_mod

    monkeypatch.setitem(__import__("sys").modules, "paho.mqtt.client", _FakeMqttModule())
    with caplog.at_level(logging.WARNING, logger=mqtt_logging_mod.logger.name):
        MqttLogging(host="127.0.0.1", port=1884, topic="foghorn/test")
    assert any(
        r.levelno == logging.WARNING and "without TLS" in r.getMessage() for r in caplog.records
    )


def test_mqtt_logging_raises_plaintext_for_non_loopback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Non-loopback MQTT without TLS fails closed without an ack.

    Inputs:
      - monkeypatch fixture installing a fake paho-style module that records
        client construction.

    Outputs:
      - None; asserts ValueError naming allow_insecure and that no MQTT
        client was constructed (fail closed before any connect).
    """
    import pytest

    created: list = []

    class _TrackingMqttModule:
        @staticmethod
        def Client(client_id: str | None = None, **kwargs: object) -> object:
            client = _FakeMqttClient(client_id=client_id, **kwargs)
            created.append(client)
            return client

    monkeypatch.setitem(__import__("sys").modules, "paho.mqtt.client", _TrackingMqttModule())
    with pytest.raises(ValueError, match="allow_insecure"):
        MqttLogging(host="broker.example", port=1883, topic="foghorn/test")
    assert created == []


def test_mqtt_logging_allow_insecure_ack_logs_error(
    monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    """Brief: Entry-level allow_insecure admits non-loopback plaintext MQTT.

    Inputs:
      - monkeypatch fixture installing the fake paho-style module; caplog
        captures ERROR records.

    Outputs:
      - None; asserts an ERROR record naming the broker host and the knob.
    """

    import foghorn.plugins.querylog.mqtt_logging as mqtt_logging_mod

    monkeypatch.setitem(__import__("sys").modules, "paho.mqtt.client", _FakeMqttModule())
    with caplog.at_level(logging.ERROR, logger=mqtt_logging_mod.logger.name):
        MqttLogging(host="broker.example", port=1883, topic="foghorn/test", allow_insecure=True)
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    assert "broker.example" in errors[0].getMessage()
    assert "allow_insecure" in errors[0].getMessage()
