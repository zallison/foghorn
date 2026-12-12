"""Brief: Additional coverage tests for the shared upstream resolve path.

Inputs:
  - None (fake handlers, resolver callables and health state; no sockets).

Outputs:
  - None (assertions on resolve outcomes, upstream selection, probe
    behaviour and health bookkeeping branches).
"""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from dnslib import DNSRecord, RCODE

import foghorn.servers.server as server_mod
import foghorn.servers.server_resolve_upstream as sru_mod
from foghorn.servers.dns_runtime_state import DNSRuntimeState


@pytest.fixture(autouse=True)
def _normalize_runtime_state() -> None:
    """Brief: Normalize and restore shared DNSRuntimeState around each test.

    Inputs:
      - None.

    Outputs:
      - None; health map, probe percent, recheck and rr index are restored.
    """

    saved_health = dict(DNSRuntimeState.upstream_health)
    saved_probe = DNSRuntimeState.upstream_probe_percent
    saved_recheck = DNSRuntimeState.upstream_max_recheck
    saved_rr = DNSRuntimeState._upstream_rr_index
    DNSRuntimeState.upstream_health.clear()
    DNSRuntimeState.upstream_probe_percent = None
    yield
    DNSRuntimeState.upstream_health.clear()
    DNSRuntimeState.upstream_health.update(saved_health)
    DNSRuntimeState.upstream_probe_percent = saved_probe
    DNSRuntimeState.upstream_max_recheck = saved_recheck
    DNSRuntimeState._upstream_rr_index = saved_rr


def _handler(cls=SimpleNamespace, **overrides) -> object:
    """Brief: Build a handler namespace with safe resolver defaults.

    Inputs:
      - cls: Namespace class (may add raising properties).
      - overrides: Attribute overrides.

    Outputs:
      - Handler object covering every getattr() the resolver reads.
    """

    base = {
        "resolver_mode": "forward",
        "upstream_addrs": [],
        "upstream_backup_addrs": [],
        "upstream_health": None,
        "upstream_strategy": "failover",
        "dnssec_mode": "ignore",
        "edns_udp_payload": 1232,
        "timeout_ms": 2000,
        "upstream_max_concurrent": 1,
        "recursive_max_depth": 12,
        "recursive_timeout_ms": 2000,
        "recursive_per_try_timeout_ms": 2000,
        "_ensure_edns": None,
    }
    base.update(overrides)
    return cls(**base)


def _call(handler, send, *, stats=None, snap=None, meta=None) -> tuple:
    """Brief: Invoke _resolve_upstream with canned helpers.

    Inputs:
      - handler/send/stats/snap/meta: Resolver inputs.

    Outputs:
      - The 8-tuple returned by _resolve_upstream.
    """

    req = DNSRecord.question("example.com")
    return sru_mod._resolve_upstream(
        req=req,
        data=b"query-bytes",
        client_ip="203.0.113.9",
        qname="example.com",
        qtype=1,
        handler=handler,
        snap=snap,
        stats=stats,
        t0=None,
        request_result_meta=meta or {},
        ede_code_for_logs=None,
        ede_text_for_logs=None,
        send_query_with_failover=send,
        ensure_edns_request=lambda *a, **k: None,
        sanitize_upstream_url=lambda u: str(u),
        qtype_label_fn=lambda q: "A",
    )


def _boom_send(*args, **kwargs):
    """Brief: Send stub that fails if it is ever called.

    Inputs:
      - args/kwargs: Failover call arguments.

    Outputs:
      - Never returns; raises AssertionError.
    """

    raise AssertionError("send_query_with_failover must not be called")


def test_master_mode_returns_refused_without_forwarding() -> None:
    """Brief: Master mode answers REFUSED and never forwards.

    Inputs:
      - resolver_mode="master".

    Outputs:
      - None (assertions on the REFUSED reply and no-forwarding reason).
    """

    handler = _handler(resolver_mode="master")
    reply, used, reason, url, uid, ede_c, ede_t, early = _call(handler, _boom_send)
    assert reason == "no_forwarding"
    assert reply is not None
    assert DNSRecord.parse(reply).header.rcode == RCODE.REFUSED
    assert used is None
    assert url == ""
    assert uid is None
    assert ede_c == 15
    assert ede_t == "forwarding disabled (resolver.mode=master)"
    assert early is None

    # The legacy "none" mode is an alias for master.
    reply2, _, reason2, _, _, _, _, _ = _call(
        _handler(resolver_mode="none"), _boom_send
    )
    assert reason2 == "no_forwarding"
    assert DNSRecord.parse(reply2).header.rcode == RCODE.REFUSED


def test_recursive_mode_uses_recursive_resolver(monkeypatch) -> None:
    """Brief: Recursive mode delegates to RecursiveResolver.resolve().

    Inputs:
      - resolver_mode="recursive"; fake RecursiveResolver.

    Outputs:
      - None (assertions on the recursive reply and upstream id).
    """

    class _FakeRecursiveResolver:
        def __init__(self, **kwargs) -> None:
            self.init_kwargs = kwargs

        def resolve(self, req):
            return b"recursive-wire", "root-a"

    monkeypatch.setattr(server_mod, "RecursiveResolver", _FakeRecursiveResolver)
    handler = _handler(resolver_mode="recursive")
    reply, used, reason, url, uid, _, _, early = _call(handler, _boom_send)
    assert reply == b"recursive-wire"
    assert reason == "ok"
    assert uid == "root-a"
    assert used is None
    assert early is None


def test_recursive_mode_snap_cfg_failure_falls_back(monkeypatch) -> None:
    """Brief: A raising snap.cfg falls back to default recursion policy.

    Inputs:
      - resolver_mode="recursive"; snap whose .cfg raises ValueError.

    Outputs:
      - None (assertions on fallback allowlist values passed to resolver).
    """

    class _BadSnap:
        @property
        def cfg(self):
            raise ValueError("cfg boom")

    captured: dict = {}

    class _FakeRecursiveResolver:
        def __init__(self, **kwargs) -> None:
            captured.update(kwargs)

        def resolve(self, req):
            return b"wire", None

    monkeypatch.setattr(server_mod, "RecursiveResolver", _FakeRecursiveResolver)
    handler = _handler(resolver_mode="recursive")
    reply, _, reason, _, _, _, _, _ = _call(handler, _boom_send, snap=_BadSnap())
    assert reply == b"wire"
    assert reason == "ok"
    assert captured["allow_private_destinations"] is True
    assert captured["destination_allowlist"] == []


def test_forward_mode_health_config_failure_falls_back() -> None:
    """Brief: A raising upstream_health property falls back to defaults.

    Inputs:
      - Handler whose .upstream_health raises ValueError; one upstream.

    Outputs:
      - None (assertions that forwarding still succeeds with defaults).
    """

    class _BadHealthHandler(SimpleNamespace):
        @property
        def upstream_health(self):
            raise ValueError("health boom")

    good = {"host": "1.2.3.4", "port": 53}
    handler = _handler(cls=_BadHealthHandler, upstream_addrs=[good])

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        return b"resp", good, "ok"

    reply, _, reason, _, _, _, _, early = _call(handler, _send)
    assert reply == b"resp"
    assert reason == "ok"
    assert early is None
    assert DNSRuntimeState.upstream_probe_percent == 1.0


def test_forward_mode_swaps_inverted_probe_bounds() -> None:
    """Brief: Inverted probe bounds are swapped and clamped.

    Inputs:
      - Health config with probe_min_percent > probe_max_percent.

    Outputs:
      - None (assertions on the clamped probe percentage after success).
    """

    health = SimpleNamespace(
        probe_percent=10.0,
        probe_min_percent=60.0,
        probe_max_percent=10.0,
        probe_increase=1.0,
        probe_decrease=2.0,
        max_recheck=300.0,
    )
    good = {"host": "1.2.3.4", "port": 53}
    handler = _handler(upstream_addrs=[good], upstream_health=health)

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        return b"resp", good, "ok"

    reply, _, reason, _, _, _, _, _ = _call(handler, _send)
    assert reply == b"resp"
    assert reason == "ok"
    assert DNSRuntimeState.upstream_max_recheck == 300.0
    assert DNSRuntimeState.upstream_probe_percent == 10.0


def test_forward_mode_skips_non_dict_and_idless_upstreams() -> None:
    """Brief: Non-dict and id-less upstreams are handled, SERVFAIL on failure.

    Inputs:
      - upstream_addrs: ["not-a-dict", id-less mapping, valid mapping];
        send returns (None, None, "all_failed").

    Outputs:
      - None (assertions on selected upstreams and the early SERVFAIL).
    """

    idless = {"id": "", "url": "", "host": None, "port": None}
    good = {"host": "1.2.3.4", "port": 53}
    handler = _handler(upstream_addrs=["not-a-dict", idless, good])
    captured: dict = {}

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        captured["upstreams"] = upstreams
        return None, None, "all_failed"

    reply, used, reason, url, uid, _, _, early = _call(handler, _send)
    assert reply is None
    assert reason == "all_failed"
    assert used is None
    assert captured["upstreams"] == [idless, good]
    assert early is not None
    assert early.rcode_name == "SERVFAIL"
    assert DNSRecord.parse(early.wire).header.rcode == RCODE.SERVFAIL
    entry = DNSRuntimeState.upstream_health["1.2.3.4:53"]
    assert entry["down_until"] > time.time()
    assert DNSRuntimeState.upstream_probe_percent == 2.0


def test_forward_mode_degraded_check_tolerates_non_dict_entry() -> None:
    """Brief: Degraded-primary check tolerates a non-dict health entry.

    Inputs:
      - Health entry for the upstream set to "not-a-dict"; send succeeds.

    Outputs:
      - None (assertions that the non-primary path still forwards).
    """

    good = {"host": "1.2.3.4", "port": 53}
    handler = _handler(upstream_addrs=[good])
    DNSRuntimeState.upstream_health["1.2.3.4:53"] = "not-a-dict"

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        return b"resp", good, "ok"

    reply, _, reason, _, _, _, _, _ = _call(handler, _send)
    assert reply == b"resp"
    assert reason == "ok"


def test_forward_mode_probes_down_upstream_when_percent_high() -> None:
    """Brief: A down upstream is probed when the probe percentage is high.

    Inputs:
      - Health entry down_until far future; probe_percent=100, max=100.

    Outputs:
      - None (assertions that the down upstream is selected and probed).
    """

    good = {"host": "1.2.3.4", "port": 53}
    DNSRuntimeState.upstream_health["1.2.3.4:53"] = {"down_until": time.time() + 3600}
    health = SimpleNamespace(
        probe_percent=100.0,
        probe_min_percent=1.0,
        probe_max_percent=100.0,
        probe_increase=1.0,
        probe_decrease=2.0,
        max_recheck=300.0,
    )
    handler = _handler(upstream_addrs=[good], upstream_health=health)
    captured: dict = {}

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        captured["upstreams"] = upstreams
        return b"resp", good, "ok"

    reply, _, reason, _, _, _, _, _ = _call(handler, _send)
    assert reply == b"resp"
    assert reason == "ok"
    assert captured["upstreams"] == [good]
    assert DNSRuntimeState.upstream_probe_percent == 98.0


def test_forward_mode_probe_random_failure_skips_upstream(monkeypatch) -> None:
    """Brief: A raising random.random() skips the probed upstream.

    Inputs:
      - Down health entry; random.random patched to raise.

    Outputs:
      - None (assertions that no upstream is selected on the probe path).
    """

    good = {"host": "1.2.3.4", "port": 53}
    DNSRuntimeState.upstream_health["1.2.3.4:53"] = {"down_until": time.time() + 3600}
    health = SimpleNamespace(
        probe_percent=100.0,
        probe_min_percent=1.0,
        probe_max_percent=100.0,
        probe_increase=1.0,
        probe_decrease=2.0,
        max_recheck=300.0,
    )
    handler = _handler(upstream_addrs=[good], upstream_health=health)
    captured: dict = {}

    def _boom_random():
        raise RuntimeError("random boom")

    monkeypatch.setattr(sru_mod.random, "random", _boom_random)

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        captured["upstreams"] = upstreams
        return None, None, "all_failed"

    reply, _, reason, _, _, _, _, early = _call(handler, _send)
    assert reply is None
    assert reason == "all_failed"
    assert captured["upstreams"] == []
    assert early is not None


def test_forward_mode_round_robin_rotates_upstream_order() -> None:
    """Brief: Round-robin strategy rotates the upstream order.

    Inputs:
      - Two upstreams; _upstream_rr_index preset to 1.

    Outputs:
      - None (assertions on the rotated list and the advanced index).
    """

    a = {"host": "1.2.3.4", "port": 53}
    b = {"host": "1.2.3.5", "port": 53}
    handler = _handler(upstream_addrs=[a, b], upstream_strategy="round_robin")
    DNSRuntimeState._upstream_rr_index = 1
    captured: dict = {}

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        captured["upstreams"] = upstreams
        return b"resp", a, "ok"

    reply, _, reason, _, _, _, _, _ = _call(handler, _send)
    assert reply == b"resp"
    assert reason == "ok"
    assert captured["upstreams"] == [b, a]
    assert DNSRuntimeState._upstream_rr_index == 0


def test_forward_mode_random_strategy_shuffle_failure_is_logged(
    monkeypatch,
) -> None:
    """Brief: A raising random.shuffle() is logged, order kept.

    Inputs:
      - Two upstreams; strategy "random"; shuffle patched to raise.

    Outputs:
      - None (assertions that both upstreams still reach the send call).
    """

    a = {"host": "1.2.3.4", "port": 53}
    b = {"host": "1.2.3.5", "port": 53}
    handler = _handler(upstream_addrs=[a, b], upstream_strategy="random")
    captured: dict = {}

    def _boom_shuffle(seq):
        raise RuntimeError("shuffle boom")

    monkeypatch.setattr(sru_mod.random, "shuffle", _boom_shuffle)

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        captured["upstreams"] = list(upstreams)
        return b"resp", a, "ok"

    reply, _, reason, _, _, _, _, _ = _call(handler, _send)
    assert reply == b"resp"
    assert reason == "ok"
    assert sorted(u["host"] for u in captured["upstreams"]) == ["1.2.3.4", "1.2.3.5"]


def test_forward_mode_strategy_property_failure_falls_back() -> None:
    """Brief: A raising upstream_strategy property falls back to failover.

    Inputs:
      - Handler whose .upstream_strategy raises ValueError.

    Outputs:
      - None (assertions that forwarding proceeds with the default strategy).
    """

    class _BadStrategyHandler(SimpleNamespace):
        @property
        def upstream_strategy(self):
            raise ValueError("strategy boom")

    good = {"host": "1.2.3.4", "port": 53}
    handler = _handler(cls=_BadStrategyHandler, upstream_addrs=[good])

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        return b"resp", good, "ok"

    reply, _, reason, _, _, _, _, _ = _call(handler, _send)
    assert reply == b"resp"
    assert reason == "ok"


def test_forward_mode_success_sanitizes_upstream_url() -> None:
    """Brief: Success path records the sanitized upstream URL and kwargs.

    Inputs:
      - One upstream; used_upstream carries a DoH url.

    Outputs:
      - None (assertions on the URL, timeout and failover kwargs).
    """

    good = {"host": "1.2.3.4", "port": 53}
    ensure_calls: list = []

    def _record_ensure(helper, req):
        ensure_calls.append((helper.dnssec_mode, helper.edns_udp_payload))

    handler = _handler(upstream_addrs=[good], _ensure_edns=_record_ensure)
    captured: dict = {}

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        captured["args"] = (req, upstreams, timeout_ms, qname, qtype)
        captured["kwargs"] = kwargs
        return (
            b"resp",
            {"host": "1.2.3.4", "port": 53, "url": "https://up.example/dns-query"},
            "ok",
        )

    reply, used, reason, url, uid, _, _, early = _call(handler, _send)
    assert reply == b"resp"
    assert reason == "ok"
    assert url == "https://up.example/dns-query"
    assert uid is None
    assert early is None
    assert captured["args"][2] == 2000
    assert captured["kwargs"]["max_concurrent"] == 1
    assert ensure_calls == [("ignore", 1232)]


class _FlakyUpstream(dict):
    """Brief: dict whose .get raises for selected call numbers, then works.

    Inputs:
      - host/port/url: Stored as dict items; raise_calls: get() call
        numbers (1-based) that raise ValueError.

    Outputs:
      - get() raises on the listed calls, delegates afterwards.
    """

    def __init__(
        self,
        host: str = "1.2.3.4",
        port: int = 53,
        url: str = "https://up.example/dns-query",
        raise_calls: tuple[int, ...] = (2,),
    ) -> None:
        super().__init__(host=host, port=port, url=url)
        self._get_calls = 0
        self._raise_calls = set(raise_calls)

    def get(self, key, default=None):
        self._get_calls += 1
        if self._get_calls in self._raise_calls:
            raise ValueError("flaky get")
        return super().get(key, default)


def test_forward_mode_flaky_upstream_dict_is_tolerated() -> None:
    """Brief: A used_upstream whose .get raises is tolerated end to end.

    Inputs:
      - One upstream; failover returns (None, flaky dict, "all_failed");
        get() raises on the url and host lookups; stats is a plain object.

    Outputs:
      - None (assertions on the early SERVFAIL and recovered host:port id).
    """

    good = {"host": "1.2.3.4", "port": 53}
    handler = _handler(upstream_addrs=[good])
    flaky = _FlakyUpstream(raise_calls=(1, 2))

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        return None, flaky, "all_failed"

    reply, used, reason, url, uid, _, _, early = _call(handler, _send, stats=object())
    assert reply is None
    assert used is flaky
    assert reason == "all_failed"
    assert url == ""
    assert uid == "1.2.3.4:53"
    assert early is not None
    assert early.rcode_name == "SERVFAIL"
    assert DNSRecord.parse(early.wire).header.rcode == RCODE.SERVFAIL


def test_forward_mode_flaky_upstream_recovers_url_id() -> None:
    """Brief: The SERVFAIL path recovers the upstream id from the URL.

    Inputs:
      - One upstream; get() raises only on the host lookup; stats is plain.

    Outputs:
      - None (assertions that the recovered id is the sanitized URL).
    """

    good = {"host": "1.2.3.4", "port": 53}
    handler = _handler(upstream_addrs=[good])
    flaky = _FlakyUpstream(raise_calls=(2,))

    def _send(req, upstreams, timeout_ms, qname, qtype, **kwargs):
        return None, flaky, "all_failed"

    reply, used, reason, url, uid, _, _, early = _call(handler, _send, stats=object())
    assert reply is None
    assert url == "https://up.example/dns-query"
    assert uid == "https://up.example/dns-query"
    assert early is not None
    assert early.rcode_name == "SERVFAIL"
