"""
Brief: Tests for foghorn.plugins.querylog.mqtt_logging.MqttLogging.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import json
import time
import types


def _install_fake_paho_client(monkeypatch):
    """Brief: Install a fake paho.mqtt.client module for testing.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - fake_client_cls: The fake Client class used in the test.
    """

    publishes = []

    class FakeClient:  # type: ignore[too-many-instance-attributes]
        def __init__(self, *_, **__):  # type: ignore[no-untyped-def]
            self.publishes = publishes
            self.wills = []
            self.tls_calls: list[dict] = []
            self.tls_insecure: bool | None = None

        def username_pw_set(self, *_, **__):  # type: ignore[no-untyped-def]
            return None

        def tls_set(self, **kwargs):  # type: ignore[no-untyped-def]
            self.tls_calls.append(dict(kwargs))

        def tls_insecure_set(self, value):  # type: ignore[no-untyped-def]
            self.tls_insecure = bool(value)

        def connect(self, *_, **__):  # type: ignore[no-untyped-def]
            return 0

        def loop_start(self):  # type: ignore[no-untyped-def]
            return None

        def publish(self, topic, payload, qos=0, retain=False):  # type: ignore[no-untyped-def]
            self.publishes.append((topic, payload, qos, retain))

        def will_set(self, topic, payload, qos=0, retain=False):  # type: ignore[no-untyped-def]
            self.wills.append((topic, payload, qos, retain))

        def loop_stop(self):  # type: ignore[no-untyped-def]
            return None

        def disconnect(self):  # type: ignore[no-untyped-def]
            return None

    fake_module = types.SimpleNamespace(Client=FakeClient)

    import sys

    monkeypatch.setitem(sys.modules, "paho.mqtt.client", fake_module)
    return FakeClient, publishes


def test_mqtt_logging_publishes_log_start_on_connect(monkeypatch):
    """Brief: MqttLogging publishes a log_start marker to the meta topic.

    Inputs:
      - monkeypatch: pytest fixture to install fake MQTT client and hostname.

    Outputs:
      - None; asserts one publish to f"{topic}/meta" with expected payload fields
        and qos/retain values.
    """

    FakeClient, publishes = _install_fake_paho_client(monkeypatch)

    # Make hostname and time deterministic for the payload assertion.
    import socket

    monkeypatch.setattr(socket, "gethostname", lambda: "test-host")
    monkeypatch.setattr(time, "time", lambda: 123.0)

    from foghorn.plugins.querylog.mqtt_logging import MqttLogging

    logger = MqttLogging(topic="foghorn/query_log", qos=1, retain=True)

    assert isinstance(logger._client, FakeClient)  # type: ignore[attr-defined]
    assert len(publishes) == 1

    topic, payload, qos, retain = publishes[0]
    assert topic == "foghorn/query_log/meta"
    assert qos == 1
    assert retain is True

    decoded = json.loads(payload)
    assert decoded["event"] == "log_start"
    assert decoded["version"] == 1
    assert decoded["hostname"] == "test-host"
    assert isinstance(decoded["ts"], (int, float))

    client = logger._client  # type: ignore[attr-defined]
    assert isinstance(client.wills, list)
    assert len(client.wills) == 1

    will_topic, will_payload, will_qos, will_retain = client.wills[0]
    assert will_topic == "foghorn/query_log/meta"
    assert will_qos == 1
    assert will_retain is False

    will_decoded = json.loads(will_payload)
    assert will_decoded["event"] == "log_disconnect"
    assert will_decoded["version"] == 1
    assert will_decoded["hostname"] == "test-host"
    assert will_decoded["ts"] == 123.0


def test_mqtt_logging_credentials_require_tls(monkeypatch) -> None:
    """Brief: Username/password without TLS refuses to start.

    Inputs:
      - monkeypatch: Fake paho client installed.

    Outputs:
      - None; asserts ValueError and no connect attempt needed.
    """
    import pytest

    _install_fake_paho_client(monkeypatch)
    from foghorn.plugins.querylog.mqtt_logging import MqttLogging

    with pytest.raises(ValueError, match="credentials require TLS"):
        MqttLogging(username="u", password="p")


def test_mqtt_logging_tls_set_called_when_enabled(monkeypatch) -> None:
    """Brief: tls.enabled=true calls paho tls_set before connect.

    Inputs:
      - monkeypatch: Fake paho client installed.

    Outputs:
      - None; asserts tls_set was invoked once.
    """
    FakeClient, _publishes = _install_fake_paho_client(monkeypatch)
    from foghorn.plugins.querylog.mqtt_logging import MqttLogging

    logger = MqttLogging(tls={"enabled": True, "ca_certs": "/tmp/ca.pem"})
    client = logger._client  # type: ignore[attr-defined]
    assert isinstance(client, FakeClient)
    assert client.tls_calls == [{"ca_certs": "/tmp/ca.pem"}]


def test_mqtt_logging_credentials_ok_with_tls(monkeypatch) -> None:
    """Brief: Credentials are accepted when TLS is enabled.

    Inputs:
      - monkeypatch: Fake paho client installed.

    Outputs:
      - None; constructs successfully with username + tls.
    """
    FakeClient, _publishes = _install_fake_paho_client(monkeypatch)
    from foghorn.plugins.querylog.mqtt_logging import MqttLogging

    logger = MqttLogging(username="u", password="p", tls=True)
    assert isinstance(logger._client, FakeClient)  # type: ignore[attr-defined]
    assert logger._client.tls_calls  # type: ignore[attr-defined]


def test_mqtt_logging_tls_insecure_warns_loudly(monkeypatch, caplog) -> None:
    """Brief: tls_insecure logs a loud warning about disabled verification.

    Inputs:
      - monkeypatch: Fake paho client installed; caplog captures records.

    Outputs:
      - None; asserts tls_insecure_set was called and the warning names the
        MITM risk.
    """
    import logging

    FakeClient, _publishes = _install_fake_paho_client(monkeypatch)
    import foghorn.plugins.querylog.mqtt_logging as mqtt_mod
    from foghorn.plugins.querylog.mqtt_logging import MqttLogging

    with caplog.at_level(logging.WARNING, logger=mqtt_mod.logger.name):
        logger = MqttLogging(tls={"enabled": True, "insecure": True})
    client = logger._client  # type: ignore[attr-defined]
    assert isinstance(client, FakeClient)
    assert client.tls_insecure is True
    assert any("certificate verification disabled" in r.getMessage() for r in caplog.records)
