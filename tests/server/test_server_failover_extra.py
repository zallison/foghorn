"""Brief: Extra coverage tests for foghorn.servers.server_failover.

Inputs:
  - None (pytest fixtures provide runtime/monkeypatch state).

Outputs:
  - None; assertions verify helper functions and failover paths.
"""

from __future__ import annotations

import errno
import logging
import time
from types import SimpleNamespace

import pytest
from dnslib import EDNS0, QTYPE, RCODE, DNSRecord

import foghorn.servers.server_failover as sf
from foghorn.servers.dns_runtime_state import DNSRuntimeState
from foghorn.servers.server_failover import (
    _all_upstreams_failed_key,
    _get_failover_executor,
    _is_connection_refused_error,
    _send_query_with_failover_impl,
    _should_show_in_log,
    _upstream_fail_count,
    _upstream_health_context,
    _upstream_health_state,
    _upstream_identity_label,
    _upstream_key_for_skip_warning,
    _upstream_summary_label,
    _warn_all_upstreams_failed_once,
    _warn_upstream_skip_once,
    shutdown_failover_executor,
)


@pytest.fixture(autouse=True)
def _reset_state():
    """Brief: Reset module-level de-dupe state and runtime health for isolation."""
    with sf._UPSTREAM_SKIP_LOCK:
        sf._UPSTREAM_SKIP_WARNED.clear()
        sf._ALL_UPSTREAMS_FAILED_WARNED.clear()
    DNSRuntimeState.upstream_health.clear()
    yield
    with sf._UPSTREAM_SKIP_LOCK:
        sf._UPSTREAM_SKIP_WARNED.clear()
        sf._ALL_UPSTREAMS_FAILED_WARNED.clear()
    DNSRuntimeState.upstream_health.clear()
    shutdown_failover_executor()


class _RaisingGetDict(dict):
    def get(self, *a, **k):
        raise RuntimeError("boom")


class _TlsRaisingDict(dict):
    def get(self, key, default=None):
        if key == "tls":
            raise RuntimeError("boom")
        return super().get(key, default)


class _UrlRaisingDict(dict):
    def get(self, key, default=None):
        if key in ("url", "endpoint"):
            raise RuntimeError("boom")
        return super().get(key, default)


class _BadErrno:
    @property
    def errno(self):
        raise RuntimeError("boom")

    def __str__(self):
        return "something else"


class _BadStr:
    def __str__(self):
        raise RuntimeError("boom")


# ---------------------------------------------------------------------------
# shutdown_failover_executor / _get_failover_executor
# ---------------------------------------------------------------------------


def test_shutdown_failover_executor_noop_when_none():
    shutdown_failover_executor()
    assert sf._FAILOVER_EXECUTOR is None


def test_get_failover_executor_returns_shared_instance():
    ex1 = _get_failover_executor()
    ex2 = _get_failover_executor()
    assert ex1 is ex2
    shutdown_failover_executor()
    assert sf._FAILOVER_EXECUTOR is None


def test_get_failover_executor_defaults_max_workers_when_none(monkeypatch):
    monkeypatch.setattr(sf, "_FAILOVER_EXECUTOR_MAX_WORKERS", None)
    monkeypatch.setattr(sf, "_FAILOVER_EXECUTOR", None)
    ex = _get_failover_executor()
    assert ex is not None
    shutdown_failover_executor()


# ---------------------------------------------------------------------------
# _upstream_key_for_skip_warning
# ---------------------------------------------------------------------------


def test_upstream_key_explicit_id():
    key = _upstream_key_for_skip_warning({"id": "u1"}, "h", 53, "udp")
    assert key == "udp:id:u1"


def test_upstream_key_url():
    key = _upstream_key_for_skip_warning(
        {"url": "https://doh.example/dns"}, "", 0, "doh"
    )
    assert key == "doh:https://doh.example/dns"


def test_upstream_key_tls_server_name():
    key = _upstream_key_for_skip_warning(
        {"tls": {"server_name": "sni.example"}}, "h", 853, "dot"
    )
    assert key == "dot:h:853:sni.example"


def test_upstream_key_host_port_fallback():
    key = _upstream_key_for_skip_warning({}, "h", 53, "udp")
    assert key == "udp:h:53"


def test_upstream_key_except_branches():
    key = _upstream_key_for_skip_warning(_RaisingGetDict(), "h", 53, "udp")
    assert key == "udp:h:53"


def test_upstream_key_tls_except_branch():
    key = _upstream_key_for_skip_warning(_TlsRaisingDict(), "h", 53, "udp")
    assert key == "udp:h:53"


# ---------------------------------------------------------------------------
# _upstream_identity_label
# ---------------------------------------------------------------------------


def test_identity_label_id_and_url():
    label = _upstream_identity_label(
        {"id": "u1", "url": "https://doh.example/dns"}, "h", 53, "doh"
    )
    assert label == "id=u1, url=https://doh.example/dns"


def test_identity_label_id_and_host_port():
    label = _upstream_identity_label({"id": "u1"}, "h", 53, "udp")
    assert label == "id=u1, host=h:53"


def test_identity_label_id_only():
    label = _upstream_identity_label({"id": "u1"}, "", 0, "udp")
    assert label == "id=u1"


def test_identity_label_url_only():
    label = _upstream_identity_label({"url": "https://doh.example/dns"}, "", 0, "doh")
    assert label == "url=https://doh.example/dns"


def test_identity_label_host_port_only():
    label = _upstream_identity_label({}, "h", 53, "udp")
    assert label == "host=h:53"


def test_identity_label_transport_only():
    label = _upstream_identity_label({}, "", 0, "udp")
    assert label == "transport=udp"


def test_identity_label_except_branches():
    label = _upstream_identity_label(_RaisingGetDict(), "h", 53, "udp")
    assert label == "host=h:53"


# ---------------------------------------------------------------------------
# _upstream_summary_label
# ---------------------------------------------------------------------------


def test_summary_label_explicit_id():
    assert _upstream_summary_label({"id": "u1"}, "h", 53) == "u1"


def test_summary_label_host_port():
    assert _upstream_summary_label({}, "h", 53) == "h:53"


def test_summary_label_host_only():
    assert _upstream_summary_label({}, "h", 0) == "h"


def test_summary_label_url():
    assert (
        _upstream_summary_label({"url": "https://doh.example/dns"}, "", 0)
        == "https://doh.example/dns"
    )


def test_summary_label_port_only():
    assert _upstream_summary_label({}, "", 53) == "53"


def test_summary_label_unknown():
    assert _upstream_summary_label({}, "", 0) == "unknown"


def test_summary_label_except_branches():
    assert _upstream_summary_label(_RaisingGetDict(), "h", 53) == "h:53"
    assert _upstream_summary_label(_UrlRaisingDict(), "", 0) == "unknown"
    assert _upstream_summary_label({}, "h", "bad") == "h"


# ---------------------------------------------------------------------------
# _is_connection_refused_error
# ---------------------------------------------------------------------------


def test_is_connection_refused_error_connection_refused_class():
    assert _is_connection_refused_error(ConnectionRefusedError("x")) is True


def test_is_connection_refused_error_errno_branches():
    for err in (
        errno.ECONNREFUSED,
        errno.ECONNRESET,
        errno.ETIMEDOUT,
        errno.EHOSTUNREACH,
        errno.ENETUNREACH,
    ):
        exc = OSError(err, "x")
        assert _is_connection_refused_error(exc) is True


def test_is_connection_refused_error_message_match():
    assert _is_connection_refused_error(Exception("connection refused")) is True


def test_is_connection_refused_error_other():
    assert _is_connection_refused_error(Exception("something else")) is False


def test_is_connection_refused_error_errno_property_raises():
    assert _is_connection_refused_error(_BadErrno()) is False


# ---------------------------------------------------------------------------
# _upstream_fail_count
# ---------------------------------------------------------------------------


def test_upstream_fail_count_id_raises(monkeypatch):
    def _raise(up):
        raise RuntimeError("boom")

    monkeypatch.setattr(DNSRuntimeState, "_upstream_id", staticmethod(_raise))
    assert _upstream_fail_count({"host": "h", "port": 53}) == 0.0


def test_upstream_fail_count_empty_id():
    assert _upstream_fail_count({}) == 0.0


def test_upstream_fail_count_health_get_raises(monkeypatch):
    class _RaisingHealth(dict):
        def get(self, *a, **k):
            raise RuntimeError("boom")

    monkeypatch.setattr(DNSRuntimeState, "upstream_health", _RaisingHealth())
    assert _upstream_fail_count({"host": "h", "port": 53}) == 0.0


def test_upstream_fail_count_entry_not_dict():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = "not-a-dict"
    assert _upstream_fail_count(up) == 0.0


def test_upstream_fail_count_float_raises():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {"fail_count": "bad"}
    assert _upstream_fail_count(up) == 0.0


def test_upstream_fail_count_ok():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {"fail_count": 7.5}
    assert _upstream_fail_count(up) == 7.5


# ---------------------------------------------------------------------------
# _upstream_health_state
# ---------------------------------------------------------------------------


def test_health_state_id_raises(monkeypatch):
    def _raise(up):
        raise RuntimeError("boom")

    monkeypatch.setattr(DNSRuntimeState, "_upstream_id", staticmethod(_raise))
    assert _upstream_health_state({"host": "h", "port": 53}) == "up"


def test_health_state_empty_id():
    assert _upstream_health_state({}) == "up"


def test_health_state_health_get_raises(monkeypatch):
    class _RaisingHealth(dict):
        def get(self, *a, **k):
            raise RuntimeError("boom")

    monkeypatch.setattr(DNSRuntimeState, "upstream_health", _RaisingHealth())
    assert _upstream_health_state({"host": "h", "port": 53}) == "up"


def test_health_state_entry_not_dict():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = "not-a-dict"
    assert _upstream_health_state(up) == "up"


def test_health_state_explicit_non_up():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {"state": "down"}
    assert _upstream_health_state(up) == "down"


def test_health_state_explicit_state_raises():
    class _StateRaisingDict(dict):
        def get(self, key, default=None):
            if key == "state":
                raise RuntimeError("boom")
            return super().get(key, default)

    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = _StateRaisingDict({"down_until": 0.0})
    assert _upstream_health_state(up) == "up"


def test_health_state_down_until_float_raises():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {"down_until": "bad"}
    assert _upstream_health_state(up) == "up"


def test_health_state_down_until_future():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {"down_until": time.time() + 100}
    assert _upstream_health_state(up) == "down"


def test_health_state_up_when_down_until_past():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {"down_until": 0.0}
    assert _upstream_health_state(up) == "up"


# ---------------------------------------------------------------------------
# _should_show_in_log
# ---------------------------------------------------------------------------


def test_should_show_in_log_int_raises():
    assert _should_show_in_log("bad") is True


def test_should_show_in_log_boundaries():
    assert _should_show_in_log(3) is True
    assert _should_show_in_log(25) is True
    assert _should_show_in_log(26) is False
    assert _should_show_in_log(50) is True
    assert _should_show_in_log(0) is False
    assert _should_show_in_log(1) is False
    assert _should_show_in_log(2) is False


# ---------------------------------------------------------------------------
# _upstream_health_context
# ---------------------------------------------------------------------------


def test_health_context_id_raises(monkeypatch):
    def _raise(up):
        raise RuntimeError("boom")

    monkeypatch.setattr(DNSRuntimeState, "_upstream_id", staticmethod(_raise))
    ctx = _upstream_health_context({"host": "h", "port": 53})
    assert "state=up" in ctx
    assert "down_until=none" in ctx


def test_health_context_health_get_raises(monkeypatch):
    class _RaisingHealth(dict):
        def get(self, *a, **k):
            raise RuntimeError("boom")

    monkeypatch.setattr(DNSRuntimeState, "upstream_health", _RaisingHealth())
    ctx = _upstream_health_context({"host": "h", "port": 53})
    assert "state=up" in ctx


def test_health_context_fail_count_float_raises():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {"fail_count": "bad", "down_until": 0.0}
    ctx = _upstream_health_context(up)
    assert "fail_count=0" in ctx


def test_health_context_down_until_float_raises():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {"fail_count": 1.0, "down_until": "bad"}
    ctx = _upstream_health_context(up)
    assert "down_until=none" in ctx


def test_health_context_down_until_future():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {
        "fail_count": 5.0,
        "down_until": time.time() + 100,
    }
    ctx = _upstream_health_context(up)
    assert "state=down" in ctx
    assert "retry_in_s=" in ctx


def test_health_context_last_down_until():
    up = {"host": "h", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {
        "fail_count": 5.0,
        "down_until": time.time() - 10,
    }
    ctx = _upstream_health_context(up)
    assert "last_down_until=" in ctx


def test_health_context_none():
    ctx = _upstream_health_context({})
    assert "down_until=none" in ctx


# ---------------------------------------------------------------------------
# _warn_upstream_skip_once
# ---------------------------------------------------------------------------


def test_warn_upstream_skip_once_already_warned(caplog):
    with caplog.at_level(logging.WARNING, logger="foghorn.server"):
        _warn_upstream_skip_once("key1", "fmt %s", "arg")
        _warn_upstream_skip_once("key1", "fmt %s", "arg")
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1


def test_warn_upstream_skip_once_popitem_when_full(caplog):
    with sf._UPSTREAM_SKIP_LOCK:
        for i in range(sf._MAX_SKIP_WARNED_ENTRIES):
            sf._UPSTREAM_SKIP_WARNED[f"key{i}"] = True
    with caplog.at_level(logging.WARNING, logger="foghorn.server"):
        _warn_upstream_skip_once("new-key", "fmt %s", "arg")
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1
    assert "new-key" in sf._UPSTREAM_SKIP_WARNED


# ---------------------------------------------------------------------------
# _all_upstreams_failed_key
# ---------------------------------------------------------------------------


def test_all_failed_key_empty():
    assert _all_upstreams_failed_key([]) == "none"


def test_all_failed_key_host_raises():
    key = _all_upstreams_failed_key([_RaisingGetDict()])
    assert key == "udp::0"


def test_all_failed_key_port_raises():
    key = _all_upstreams_failed_key([{"host": "h", "port": "bad"}])
    assert key == "udp:h:0"


def test_all_failed_key_transport_raises():
    key = _all_upstreams_failed_key([{"host": "h", "port": 53, "transport": _BadStr()}])
    assert key == "udp:h:53"


def test_all_failed_key_key_fn_raises(monkeypatch):
    def _raise(upstream, host, port, transport):
        raise RuntimeError("boom")

    monkeypatch.setattr(sf, "_upstream_key_for_skip_warning", _raise)
    key = _all_upstreams_failed_key([{"host": "h", "port": 53, "transport": "udp"}])
    assert key == "udp:h:53"


# ---------------------------------------------------------------------------
# _warn_all_upstreams_failed_once
# ---------------------------------------------------------------------------


def test_warn_all_failed_once_already_warned(caplog):
    with caplog.at_level(logging.WARNING, logger="foghorn.server"):
        assert _warn_all_upstreams_failed_once("key1", "fmt %s", "arg") is True
        assert _warn_all_upstreams_failed_once("key1", "fmt %s", "arg") is False


def test_warn_all_failed_once_popitem_when_full(caplog):
    with sf._UPSTREAM_SKIP_LOCK:
        for i in range(sf._MAX_ALL_FAILED_WARNED_ENTRIES):
            sf._ALL_UPSTREAMS_FAILED_WARNED[f"key{i}"] = True
    with caplog.at_level(logging.WARNING, logger="foghorn.server"):
        assert _warn_all_upstreams_failed_once("new-key", "fmt %s", "arg") is True
    assert "new-key" in sf._ALL_UPSTREAMS_FAILED_WARNED


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: empty upstreams
# ---------------------------------------------------------------------------


def test_empty_upstreams_returns_no_upstreams():
    q = DNSRecord.question("example.com", "A")
    resp, used, reason = _send_query_with_failover_impl(
        q, [], 200, "example.com", QTYPE.A
    )
    assert resp is None
    assert used is None
    assert reason == "no_upstreams"


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: mismatched response paths
# ---------------------------------------------------------------------------


def test_mismatched_response_warns_when_fail_count_high(caplog):
    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {
        "fail_count": 5.0,
        "down_until": 0.0,
        "state": "down",
    }

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            r = q.reply()
            r.header.id = 12345
            return r.pack()

    def _pool(host, port):
        return _Pool()

    with caplog.at_level(logging.WARNING, logger="foghorn.server"):
        resp, used, reason = _send_query_with_failover_impl(
            q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
        )
    assert resp is None
    assert reason == "all_failed"
    warnings = [
        r
        for r in caplog.records
        if r.levelno >= logging.WARNING
        and "Skipping upstream" in r.getMessage()
        and "mismatched" in r.getMessage()
    ]
    assert len(warnings) == 1


def test_mismatched_response_debug_when_fail_count_low(caplog):
    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            r = q.reply()
            r.header.id = 12345
            return r.pack()

    def _pool(host, port):
        return _Pool()

    with caplog.at_level(logging.DEBUG, logger="foghorn.server"):
        resp, used, reason = _send_query_with_failover_impl(
            q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
        )
    assert resp is None
    assert reason == "all_failed"
    debugs = [
        r
        for r in caplog.records
        if r.levelno == logging.DEBUG
        and "Skipping upstream" in r.getMessage()
        and "mismatched" in r.getMessage()
    ]
    assert len(debugs) == 1


def test_mismatched_response_no_questions():
    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            r = DNSRecord.question("example.com", "A")
            r.questions = []
            return r.pack()

    def _pool(host, port):
        return _Pool()

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
    )
    assert resp is None
    assert reason == "all_failed"


def test_mismatched_response_different_qname():
    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            r = DNSRecord.question("other.com", "A")
            return r.pack()

    def _pool(host, port):
        return _Pool()

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
    )
    assert resp is None
    assert reason == "all_failed"


def test_mismatched_response_normalize_name_raises(monkeypatch):
    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}

    def _raise(name):
        raise RuntimeError("boom")

    monkeypatch.setattr(sf.dns_names, "normalize_name", _raise)

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            return q.reply().pack()

    def _pool(host, port):
        return _Pool()

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
    )
    assert resp is None
    assert reason == "all_failed"


def test_mismatched_response_query_header_id_invalid():
    class _FakeQuery:
        def __init__(self):
            self.header = SimpleNamespace(id="bad")
            self.questions = []
            self.ar = []

        def pack(self):
            return b""

    q = _FakeQuery()
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            r = DNSRecord.question("example.com", "A")
            return r.pack()

    def _pool(host, port):
        return _Pool()

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
    )
    assert resp is None
    assert reason == "all_failed"


def test_mismatched_response_questions_property_raises():
    class _FakeQuery:
        def __init__(self):
            self.header = SimpleNamespace(id=1)
            self.ar = []

        @property
        def questions(self):
            raise RuntimeError("boom")

        def pack(self):
            return b""

    q = _FakeQuery()
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            r = DNSRecord.question("example.com", "A")
            r.header.id = 1
            return r.pack()

    def _pool(host, port):
        return _Pool()

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
    )
    assert resp is not None
    assert reason == "ok"


def test_mismatched_response_no_questions_in_query():
    q = DNSRecord.question("example.com", "A")
    q.questions = []
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            r = DNSRecord.question("example.com", "A")
            r.header.id = q.header.id
            return r.pack()

    def _pool(host, port):
        return _Pool()

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
    )
    assert resp is not None
    assert reason == "ok"


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: _build_outbound_wire paths
# ---------------------------------------------------------------------------


def test_client_tsig_passthrough_with_outbound_wire(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        assert query_bytes == b"wire"
        return q.reply().pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q,
        [up],
        200,
        "example.com",
        QTYPE.A,
        outbound_wire=b"wire",
        client_tsig_passthrough=True,
    )
    assert resp is not None
    assert reason == "ok"


def test_client_tsig_passthrough_without_outbound_wire(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        return q.reply().pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q,
        [up],
        200,
        "example.com",
        QTYPE.A,
        client_tsig_passthrough=True,
    )
    assert resp is not None
    assert reason == "ok"


def test_outbound_wire_not_passthrough(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        assert query_bytes == b"wire"
        return q.reply().pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q,
        [up],
        200,
        "example.com",
        QTYPE.A,
        outbound_wire=b"wire",
    )
    assert resp is not None
    assert reason == "ok"


def test_query_pack_raises_returns_empty_wire():
    class _FakeQuery:
        def __init__(self):
            self.header = SimpleNamespace(id=1)
            self.questions = []
            self.ar = []

        def pack(self):
            raise RuntimeError("boom")

    q = _FakeQuery()
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            return b""

    def _pool(host, port):
        return _Pool()

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
    )
    assert resp is None
    assert reason == "all_failed"


def test_tsig_cfg_none_returns_wire(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    up = {
        "host": "127.0.0.1",
        "port": 53,
        "transport": "udp",
        "id": "u1",
        "tsig": {"name": "", "secret": ""},
    }

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        return q.reply().pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is not None
    assert reason == "ok"


def test_tsig_signing_exception_returns_wire(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")

    class _TsigRaisingDict(dict):
        def get(self, key, default=None):
            if key == "name":
                raise RuntimeError("boom")
            return super().get(key, default)

    up = {
        "host": "127.0.0.1",
        "port": 53,
        "transport": "udp",
        "id": "u1",
        "tsig": _TsigRaisingDict({"secret": "x"}),
    }

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        return q.reply().pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is None
    assert reason == "all_failed"


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: _verify_upstream_tsig_response paths
# ---------------------------------------------------------------------------


def test_verify_tsig_passthrough_returns_early(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    up = {
        "host": "127.0.0.1",
        "port": 53,
        "transport": "udp",
        "id": "u1",
        "tsig": {"name": "x", "secret": "y"},
    }

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        return q.reply().pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q,
        [up],
        200,
        "example.com",
        QTYPE.A,
        outbound_wire=b"wire",
        client_tsig_passthrough=True,
    )
    assert resp is not None
    assert reason == "ok"


def test_verify_tsig_cfg_none_returns_early(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    up = {
        "host": "127.0.0.1",
        "port": 53,
        "transport": "udp",
        "id": "u1",
        "tsig": {"name": "", "secret": ""},
    }

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        return q.reply().pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is not None
    assert reason == "ok"


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: DoT path
# ---------------------------------------------------------------------------


def test_dot_path_success():
    q = DNSRecord.question("example.com", "A")
    up = {
        "host": "127.0.0.1",
        "port": 853,
        "transport": "dot",
        "id": "u1",
        "tls": {"server_name": "sni.example", "verify": False},
        "pool": {"max_connections": 5, "idle_timeout_ms": 1000},
    }

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            return q.reply().pack()

    def _pool(host, port, server_name, verify, ca_file):
        return _Pool()

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, get_dot_pool_fn=_pool
    )
    assert resp is not None
    assert reason == "ok"


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: DoH path
# ---------------------------------------------------------------------------


def test_doh_path_success(monkeypatch):
    import foghorn.servers.transports.doh as doh_mod

    q = DNSRecord.question("example.com", "A")
    up = {
        "host": "",
        "port": 0,
        "transport": "doh",
        "id": "u1",
        "url": "https://doh.example/dns",
        "method": "POST",
        "headers": {"X-Test": "1"},
        "tls": {"verify": False},
    }

    def _fake_doh_query(
        url,
        payload,
        method="POST",
        headers=None,
        timeout_ms=0,
        verify=True,
        ca_file=None,
        max_response_bytes=0,
    ):
        return q.reply().pack(), {}

    monkeypatch.setattr(doh_mod, "doh_query", _fake_doh_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is not None
    assert reason == "ok"


def test_doh_path_missing_url():
    q = DNSRecord.question("example.com", "A")
    up = {"host": "", "port": 0, "transport": "doh", "id": "u1"}

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is None
    assert reason == "all_failed"


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: UDP path
# ---------------------------------------------------------------------------


def test_udp_path_payload_falsy_pack_callable(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    class _FakeQuery:
        def __init__(self):
            self.header = SimpleNamespace(id=1)
            self.questions = []
            self.ar = []

        def pack(self):
            return b""

    q = _FakeQuery()
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        r = DNSRecord.question("example.com", "A")
        r.header.id = 1
        return r.pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is not None
    assert reason == "ok"


def test_udp_path_payload_falsy_pack_not_callable():
    class _FakeQuery:
        def __init__(self):
            self.header = SimpleNamespace(id=1)
            self.questions = []
            self.ar = []
            self.pack = None

        def send(self, host, port, timeout=0):
            r = DNSRecord.question("example.com", "A")
            r.header.id = 1
            return r.pack()

    q = _FakeQuery()
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is not None
    assert reason == "ok"


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: TSIG verify failed
# ---------------------------------------------------------------------------


def test_tsig_verify_failed_warns_when_fail_count_high(monkeypatch, caplog):
    import base64

    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    secret = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
    up = {
        "host": "127.0.0.1",
        "port": 53,
        "transport": "udp",
        "id": "u1",
        "tsig": {"name": "test-key.example.", "secret": secret},
    }
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {
        "fail_count": 5.0,
        "down_until": 0.0,
        "state": "down",
    }

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        return q.reply().pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    with caplog.at_level(logging.WARNING, logger="foghorn.server"):
        resp, used, reason = _send_query_with_failover_impl(
            q, [up], 200, "example.com", QTYPE.A
        )
    assert resp is None
    assert reason == "all_failed"
    warnings = [
        r
        for r in caplog.records
        if r.levelno >= logging.WARNING
        and "Skipping upstream" in r.getMessage()
        and "TSIG verify failed" in r.getMessage()
    ]
    assert len(warnings) == 1


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: SERVFAIL paths
# ---------------------------------------------------------------------------


def test_servfail_warns_when_fail_count_high(caplog):
    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}
    up_id = DNSRuntimeState._upstream_id(up)
    DNSRuntimeState.upstream_health[up_id] = {
        "fail_count": 5.0,
        "down_until": 0.0,
        "state": "down",
    }

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            r = q.reply()
            r.header.rcode = RCODE.SERVFAIL
            return r.pack()

    def _pool(host, port):
        return _Pool()

    with caplog.at_level(logging.WARNING, logger="foghorn.server"):
        resp, used, reason = _send_query_with_failover_impl(
            q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
        )
    assert resp is None
    assert reason == "all_failed"
    warnings = [
        r
        for r in caplog.records
        if r.levelno >= logging.WARNING
        and "Skipping upstream" in r.getMessage()
        and "SERVFAIL" in r.getMessage()
    ]
    assert len(warnings) == 1


def test_servfail_debug_when_fail_count_low(caplog):
    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "tcp", "id": "u1"}

    class _Pool:
        def set_limits(self, *a, **k):
            return None

        def send(self, *a, **k):
            r = q.reply()
            r.header.rcode = RCODE.SERVFAIL
            return r.pack()

    def _pool(host, port):
        return _Pool()

    with caplog.at_level(logging.DEBUG, logger="foghorn.server"):
        resp, used, reason = _send_query_with_failover_impl(
            q, [up], 200, "example.com", QTYPE.A, get_tcp_pool_fn=_pool
        )
    assert resp is None
    assert reason == "all_failed"
    debugs = [
        r
        for r in caplog.records
        if r.levelno == logging.DEBUG
        and "Skipping upstream" in r.getMessage()
        and "SERVFAIL" in r.getMessage()
    ]
    assert len(debugs) == 1


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: EDNS fallback paths
# ---------------------------------------------------------------------------


def test_edns_fallback_success(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    q.add_ar(EDNS0(udp_len=1232))
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    calls = []

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        calls.append(query_bytes)
        if len(calls) == 1:
            r = q.reply()
            r.header.rcode = RCODE.FORMERR
            return r.pack()
        return q.reply().pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is not None
    assert reason == "ok"
    assert len(calls) == 2


def test_edns_fallback_mismatched_after_fallback(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    q.add_ar(EDNS0(udp_len=1232))
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    calls = []

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        calls.append(query_bytes)
        if len(calls) == 1:
            r = q.reply()
            r.header.rcode = RCODE.FORMERR
            return r.pack()
        r = DNSRecord.question("other.com", "A")
        return r.pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is None
    assert reason == "all_failed"


def test_edns_fallback_servfail_after_fallback(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    q.add_ar(EDNS0(udp_len=1232))
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    calls = []

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        calls.append(query_bytes)
        if len(calls) == 1:
            r = q.reply()
            r.header.rcode = RCODE.FORMERR
            return r.pack()
        r = q.reply()
        r.header.rcode = RCODE.SERVFAIL
        return r.pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is None
    assert reason == "all_failed"


def test_edns_fallback_exception_after_fallback(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    q.add_ar(EDNS0(udp_len=1232))
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    calls = []

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        calls.append(query_bytes)
        if len(calls) == 1:
            r = q.reply()
            r.header.rcode = RCODE.FORMERR
            return r.pack()
        raise RuntimeError("boom")

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A
    )
    assert resp is None
    assert reason == "all_failed"


# ---------------------------------------------------------------------------
# _send_query_with_failover_impl: TC fallback paths
# ---------------------------------------------------------------------------


def test_tc_fallback_success(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    r_trunc = q.reply()
    r_trunc.header.tc = 1

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        return r_trunc.pack()

    r_full = q.reply()
    r_full.header.tc = 0

    def _fake_tcp_query(
        host, port, query_bytes, connect_timeout_ms=0, read_timeout_ms=0
    ):
        return r_full.pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, tcp_query_fn=_fake_tcp_query
    )
    assert resp is not None
    assert reason == "ok"
    assert used["transport"] == "tcp"


def test_tc_fallback_mismatched_tcp_response(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    r_trunc = q.reply()
    r_trunc.header.tc = 1

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        return r_trunc.pack()

    def _fake_tcp_query(
        host, port, query_bytes, connect_timeout_ms=0, read_timeout_ms=0
    ):
        r = DNSRecord.question("other.com", "A")
        return r.pack()

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, tcp_query_fn=_fake_tcp_query
    )
    assert resp is None
    assert reason == "all_failed"


def test_tc_fallback_tcp_exception(monkeypatch):
    import foghorn.servers.transports.udp as udp_mod

    q = DNSRecord.question("example.com", "A")
    up = {"host": "127.0.0.1", "port": 53, "transport": "udp", "id": "u1"}

    r_trunc = q.reply()
    r_trunc.header.tc = 1

    def _fake_udp_query(host, port, query_bytes, timeout_ms=0):
        return r_trunc.pack()

    def _fake_tcp_query(
        host, port, query_bytes, connect_timeout_ms=0, read_timeout_ms=0
    ):
        raise RuntimeError("boom")

    monkeypatch.setattr(udp_mod, "udp_query", _fake_udp_query)

    resp, used, reason = _send_query_with_failover_impl(
        q, [up], 200, "example.com", QTYPE.A, tcp_query_fn=_fake_tcp_query
    )
    assert resp is None
    assert reason == "all_failed"
