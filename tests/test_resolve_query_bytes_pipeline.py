"""
Brief: Tests resolve_query_bytes pipeline for deny/override and cache hit.

Inputs:
  - None

Outputs:
  - None
"""

import random

import pytest
from dnslib import EDNS0, QTYPE, RCODE, RR, A, DNSRecord

import foghorn.servers.server as server_mod
import foghorn.servers.server_resolve_upstream as sru_mod
from foghorn.plugins.cache.in_memory_ttl import InMemoryTTLCache
from foghorn.plugins.resolve import base as plugin_base
from foghorn.plugins.resolve.base import BasePlugin, PluginContext, PluginDecision
from foghorn.plugins.resolve.dns_rebinding import DnsRebinding
from foghorn.runtime_config import parse_upstream_health_config
from foghorn.servers.dns_runtime_state import DNSRuntimeState
from foghorn.servers.edns_utils import parse_ecs_from_request, upsert_ecs_option
from foghorn.servers.server import resolve_query_bytes


class _DenyPlugin(BasePlugin):
    def pre_resolve(self, qname, qtype, data, ctx: PluginContext):
        return PluginDecision(action="deny")


class _OverridePlugin(BasePlugin):
    def pre_resolve(self, qname, qtype, data, ctx: PluginContext):
        r = DNSRecord.question(qname, "A").reply()
        return PluginDecision(action="override", response=r.pack())


class _CaptureContextPlugin(BasePlugin):
    def __init__(self) -> None:
        super().__init__()
        self.seen_contexts: list[dict[str, object]] = []

    def pre_resolve(self, qname, qtype, data, ctx: PluginContext):
        self.seen_contexts.append(
            {
                "source_ip": getattr(ctx, "source_ip", None),
                "effective_target_ip": getattr(ctx, "effective_target_ip", None),
                "ecs": getattr(ctx, "ecs", None),
            }
        )
        return PluginDecision(action="allow")


class _Stats:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[tuple, dict]]] = []

    def __getattr__(self, name: str):
        def _rec(*a, **k):
            self.calls.append((name, (a, k)))

        return _rec


def test_resolve_query_bytes_deny_and_override(set_runtime_snapshot):
    set_runtime_snapshot(plugins=[_DenyPlugin()])
    q = DNSRecord.question("deny.example", "A")
    resp = resolve_query_bytes(q.pack(), "127.0.0.1")
    assert DNSRecord.parse(resp).header.rcode == RCODE.NXDOMAIN

    set_runtime_snapshot(plugins=[_OverridePlugin()])
    q2 = DNSRecord.question("override.example", "A")
    resp2 = resolve_query_bytes(q2.pack(), "127.0.0.1")
    assert DNSRecord.parse(resp2).header.rcode == RCODE.NOERROR


def test_resolve_query_bytes_cache_hit(set_runtime_snapshot):
    set_runtime_snapshot(plugins=[])
    q = DNSRecord.question("cache.example", "A")
    r = q.reply()
    plugin_base.DNS_CACHE.set(("cache.example", QTYPE.A), 10, r.pack())
    resp = resolve_query_bytes(q.pack(), "127.0.0.1")
    out = DNSRecord.parse(resp)
    assert out.header.rcode == RCODE.NOERROR


def test_resolve_query_bytes_post_deny_plugin_maps_to_nxdomain(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Post-resolve deny decision is synthesized to NXDOMAIN by the core pipeline.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
      - set_runtime_snapshot: fixture configuring runtime plugins and upstreams.

    Outputs:
      - None: Asserts a dns_rebinding post-resolve deny yields NXDOMAIN.
    """

    plugin = DnsRebinding()
    plugin.setup()

    def _forward_private_answer(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        response = DNSRecord.question(qname, "A").reply()
        response.add_answer(RR(qname, QTYPE.A, rdata=A("192.168.1.25"), ttl=60))
        return response.pack(), {"host": "8.8.8.8", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_private_answer)
    set_runtime_snapshot(
        plugins=[plugin],
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
    )

    query = DNSRecord.question("www.example.com", "A")
    wire = resolve_query_bytes(query.pack(), "127.0.0.1")
    response = DNSRecord.parse(wire)

    assert response.header.rcode == RCODE.NXDOMAIN


def test_resolve_query_bytes_qdcount_zero_returns_formerr(set_runtime_snapshot) -> None:
    """Brief: QDCOUNT=0 packets should not crash and should return FORMERR.

    Inputs:
      - Minimal DNS wire header with QDCOUNT=0.

    Outputs:
      - None; asserts QR=1 and RCODE=FORMERR.
    """

    set_runtime_snapshot(plugins=[])

    # 12-byte DNS header only (QDCOUNT=0).
    # ID=0xBEEF, RD=1.
    query = (
        b"\xbe\xef"  # ID
        + b"\x01\x00"  # flags (RD=1)
        + b"\x00\x00"  # QDCOUNT
        + b"\x00\x00"  # ANCOUNT
        + b"\x00\x00"  # NSCOUNT
        + b"\x00\x00"  # ARCOUNT
    )

    resp = resolve_query_bytes(query, "127.0.0.1")

    assert isinstance(resp, (bytes, bytearray))
    assert len(resp) == 12
    assert resp[:2] == b"\xbe\xef"

    flags = int.from_bytes(resp[2:4], "big")
    assert (flags & 0x8000) == 0x8000  # QR=1
    assert (flags & 0x0100) == 0x0100  # RD mirrored
    assert (flags & 0x000F) == int(RCODE.FORMERR)


def test_resolve_query_bytes_worst_case_fallback_never_reflects_query(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Worst-case fallback must never return the original query bytes.

    Inputs:
      - monkeypatch: Forces DNSRecord.parse to fail in both main and exception paths.

    Outputs:
      - None; asserts header-only SERVFAIL with preserved ID.
    """

    set_runtime_snapshot(plugins=[])

    # Minimal header-only query; actual content doesn't matter because parse is patched.
    query = (
        b"\x12\x34"  # ID
        + b"\x01\x00"  # flags (RD=1)
        + b"\x00\x01"  # QDCOUNT=1 (nominal)
        + b"\x00\x00"  # ANCOUNT
        + b"\x00\x00"  # NSCOUNT
        + b"\x00\x00"  # ARCOUNT
    )

    def _boom(_wire):
        raise Exception("parse failed")

    monkeypatch.setattr(server_mod.DNSRecord, "parse", _boom)

    resp = resolve_query_bytes(query, "127.0.0.1")

    assert isinstance(resp, (bytes, bytearray))
    assert len(resp) == 12
    assert resp[:2] == b"\x12\x34"
    assert bytes(resp) != bytes(query)

    flags = int.from_bytes(resp[2:4], "big")
    assert (flags & 0x8000) == 0x8000  # QR=1
    assert (flags & 0x0100) == 0x0100  # RD mirrored
    assert (flags & 0x000F) == int(RCODE.SERVFAIL)


def test_resolve_query_bytes_stats_pre_deny_and_override(set_runtime_snapshot):
    """Brief: resolve_query_bytes records stats for pre deny and override paths.

    Inputs:
      - None

    Outputs:
      - None; asserts key stats hooks are called for deny/override.
    """

    plugin_base.DNS_CACHE = InMemoryTTLCache()

    stats = _Stats()

    set_runtime_snapshot(stats_collector=stats, plugins=[_DenyPlugin()])
    q1 = DNSRecord.question("deny-stats.example", "A")
    resolve_query_bytes(q1.pack(), "127.0.0.1")

    set_runtime_snapshot(stats_collector=stats, plugins=[_OverridePlugin()])
    q2 = DNSRecord.question("override-stats.example", "A")
    resolve_query_bytes(q2.pack(), "127.0.0.1")

    kinds = [k for k, _ in stats.calls]
    assert "record_query" in kinds
    assert "record_cache_null" in kinds
    assert "record_response_rcode" in kinds
    assert "record_query_result" in kinds
    assert "record_latency" in kinds


def test_resolve_query_bytes_marks_upstream_health_on_failure(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: resolve_query_bytes increments upstream fail_count on forward failure.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts DNSRuntimeState.upstream_health fail_count increments.
    """

    q = DNSRecord.question("health-fail.example", "A")
    up = {"host": "2.2.2.2", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)

    def _forward_fail(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        return None, None, "all_failed"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_fail)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[up],
    )

    DNSRuntimeState.upstream_health.clear()
    try:
        wire = resolve_query_bytes(q.pack(), "127.0.0.1")
        resp = DNSRecord.parse(wire)
        assert resp.header.rcode == RCODE.SERVFAIL

        entry = DNSRuntimeState.upstream_health.get(up_id)
        assert isinstance(entry, dict)
        assert float(entry.get("fail_count", 0.0) or 0.0) >= 1.0
        assert float(entry.get("down_until", 0.0) or 0.0) > 0.0
    finally:
        DNSRuntimeState.upstream_health.clear()


def test_resolve_query_bytes_failure_backoff_honors_max_recheck_and_avoids_overflow(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Failure backoff caps at max_recheck even when fail_count is extremely large.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts down_until uses max_recheck and does not overflow.
    """

    import foghorn.servers.dns_runtime_state as runtime_state_mod

    q = DNSRecord.question("health-recheck.example", "A")
    up = {"host": "2.2.2.2", "port": 53}
    up_id = DNSRuntimeState._upstream_id(up)

    monkeypatch.setattr(
        server_mod,
        "send_query_with_failover",
        lambda *a, **k: (None, None, "all_failed"),
    )
    monkeypatch.setattr(runtime_state_mod.time, "time", lambda: 1000.0)

    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[up],
        upstream_health=parse_upstream_health_config({"health": {"max_recheck": 42.0}}),
    )

    DNSRuntimeState.upstream_health.clear()
    try:
        DNSRuntimeState.upstream_health[up_id] = {
            "fail_count": 10**1000,
            "down_until": 0.0,
        }

        wire = resolve_query_bytes(q.pack(), "127.0.0.1")
        resp = DNSRecord.parse(wire)
        assert resp.header.rcode == RCODE.SERVFAIL

        entry = DNSRuntimeState.upstream_health.get(up_id)
        assert isinstance(entry, dict)
        assert float(entry.get("down_until", 0.0) or 0.0) == pytest.approx(1042.0)
        assert float(entry.get("fail_count", 0.0) or 0.0) == pytest.approx(1000000.0)
    finally:
        DNSRuntimeState.upstream_health.clear()


def test_resolve_query_bytes_uses_backup_when_all_primaries_degraded(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: resolve_query_bytes forwards to backups only when all primaries are degraded.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts backup upstream is selected when primary is in backoff.
    """

    q = DNSRecord.question("backup-failover.example", "A")
    primary = {"host": "1.1.1.1", "port": 53}
    backup = {"host": "9.9.9.9", "port": 53}
    chosen = {"host": None}

    r_ok = q.reply()

    def _forward_capture(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        assert upstreams, "expected at least one upstream candidate"
        chosen["host"] = upstreams[0].get("host")
        return r_ok.pack(), upstreams[0], "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_capture)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[primary],
        upstream_backup_addrs=[backup],
    )

    primary_id = DNSRuntimeState._upstream_id(primary)
    DNSRuntimeState.upstream_health.clear()
    try:
        import time as _time

        DNSRuntimeState.upstream_health[primary_id] = {
            "fail_count": 2.0,
            "down_until": _time.time() + 60.0,
        }

        wire = resolve_query_bytes(q.pack(), "127.0.0.1")
        resp = DNSRecord.parse(wire)
        assert resp.header.rcode == RCODE.NOERROR
        assert chosen["host"] == "9.9.9.9"
    finally:
        DNSRuntimeState.upstream_health.clear()


def test_resolve_query_bytes_skips_backup_when_any_primary_healthy(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Backup upstreams are skipped when at least one primary is healthy.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts primary upstream is selected when any primary is healthy.
    """

    q = DNSRecord.question("primary-still-healthy.example", "A")
    primary_healthy = {"host": "1.1.1.1", "port": 53}
    primary_degraded = {"host": "1.0.0.1", "port": 53}
    backup = {"host": "9.9.9.9", "port": 53}
    chosen = {"host": None}
    r_ok = q.reply()

    monkeypatch.setattr(random, "random", lambda: 1.0)

    def _forward_capture(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        assert upstreams, "expected at least one upstream candidate"
        chosen["host"] = upstreams[0].get("host")
        return r_ok.pack(), upstreams[0], "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_capture)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[primary_healthy, primary_degraded],
        upstream_backup_addrs=[backup],
    )

    primary_id = DNSRuntimeState._upstream_id(primary_degraded)
    DNSRuntimeState.upstream_health.clear()
    try:
        import time as _time

        DNSRuntimeState.upstream_health[primary_id] = {
            "fail_count": 2.0,
            "down_until": _time.time() + 60.0,
        }

        wire = resolve_query_bytes(q.pack(), "127.0.0.1")
        resp = DNSRecord.parse(wire)
        assert resp.header.rcode == RCODE.NOERROR
        assert chosen["host"] == "1.1.1.1"
    finally:
        DNSRuntimeState.upstream_health.clear()


def test_resolve_query_bytes_uses_primary_after_backoff_expires_with_backup_present(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Expired backoff returns primaries to service even when backups exist.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts primary upstream is selected after down_until has expired.
    """

    q = DNSRecord.question("primary-recovers.example", "A")
    primary = {"host": "1.1.1.1", "port": 53}
    backup = {"host": "9.9.9.9", "port": 53}
    chosen = {"host": None}
    r_ok = q.reply()

    monkeypatch.setattr(random, "random", lambda: 1.0)

    def _forward_capture(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        assert upstreams, "expected at least one upstream candidate"
        chosen["host"] = upstreams[0].get("host")
        return r_ok.pack(), upstreams[0], "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_capture)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[primary],
        upstream_backup_addrs=[backup],
    )

    primary_id = DNSRuntimeState._upstream_id(primary)
    DNSRuntimeState.upstream_health.clear()
    try:
        import time as _time

        DNSRuntimeState.upstream_health[primary_id] = {
            "fail_count": 7.0,
            "down_until": _time.time() - 1.0,
        }

        wire = resolve_query_bytes(q.pack(), "127.0.0.1")
        resp = DNSRecord.parse(wire)
        assert resp.header.rcode == RCODE.NOERROR
        assert chosen["host"] == "1.1.1.1"
    finally:
        DNSRuntimeState.upstream_health.clear()


def test_resolve_query_bytes_probes_unhealthy_primary_by_probe_percent(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Probe traffic can target unhealthy primaries when probe_percent allows it.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts unhealthy primary can be included for probing in primary list order.
    """

    q = DNSRecord.question("probe-primary.example", "A")
    primary_unhealthy = {"host": "1.1.1.1", "port": 53}
    primary_healthy = {"host": "1.0.0.1", "port": 53}
    chosen = {"host": None}
    r_ok = q.reply()

    monkeypatch.setattr(random, "random", lambda: 0.0)

    def _forward_capture(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        assert upstreams, "expected at least one upstream candidate"
        chosen["host"] = upstreams[0].get("host")
        return r_ok.pack(), upstreams[0], "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_capture)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[primary_unhealthy, primary_healthy],
        upstream_health=parse_upstream_health_config(
            {"health": {"probe_percent": 100.0, "probe_max_percent": 100.0}}
        ),
    )
    primary_id = DNSRuntimeState._upstream_id(primary_unhealthy)
    DNSRuntimeState.upstream_health.clear()
    try:
        import time as _time

        DNSRuntimeState.upstream_health[primary_id] = {
            "fail_count": 3.0,
            "down_until": _time.time() + 60.0,
        }

        wire = resolve_query_bytes(q.pack(), "127.0.0.1")
        resp = DNSRecord.parse(wire)
        assert resp.header.rcode == RCODE.NOERROR
        assert chosen["host"] == "1.1.1.1"
    finally:
        DNSRuntimeState.upstream_health.clear()


def test_resolve_query_bytes_adapts_probe_percent_on_failure_and_success(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Probe percent adapts using probe_increase/probe_decrease knobs.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts adaptive probe percentage is increased on failure and decreased on success.
    """

    q = DNSRecord.question("probe-adapt.example", "A")
    upstream = {"host": "2.2.2.2", "port": 53}
    r_ok = q.reply()
    DNSRuntimeState.upstream_probe_percent = None

    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[upstream],
        upstream_health=parse_upstream_health_config(
            {
                "health": {
                    "probe_percent": 10.0,
                    "probe_min_percent": 1.0,
                    "probe_max_percent": 50.0,
                    "probe_increase": 1.0,
                    "probe_decrease": 2.0,
                }
            }
        ),
    )

    try:
        monkeypatch.setattr(
            server_mod,
            "send_query_with_failover",
            lambda *a, **k: (None, None, "all_failed"),
        )
        resolve_query_bytes(q.pack(), "127.0.0.1")
        assert DNSRuntimeState.upstream_probe_percent == 11.0

        monkeypatch.setattr(
            server_mod,
            "send_query_with_failover",
            lambda *a, **k: (r_ok.pack(), upstream, "ok"),
        )
        resolve_query_bytes(q.pack(), "127.0.0.1")
        assert DNSRuntimeState.upstream_probe_percent == 9.0
    finally:
        DNSRuntimeState.upstream_probe_percent = None


def test_resolve_query_bytes_round_robin_rotates_upstream_order(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: round_robin strategy rotates upstream ordering between queries.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts first candidate rotates according to _upstream_rr_index.
    """

    q = DNSRecord.question("rr-order.example", "A")
    upstreams = [
        {"host": "1.1.1.1", "port": 53},
        {"host": "2.2.2.2", "port": 53},
        {"host": "3.3.3.3", "port": 53},
    ]
    seen: list[str] = []

    def _forward_capture(
        req,
        candidates,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        seen.append(str(candidates[0].get("host")))
        r = q.reply()
        return r.pack(), candidates[0], "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_capture)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=upstreams,
        upstream_strategy="round_robin",
    )

    DNSRuntimeState._upstream_rr_index = 0
    resolve_query_bytes(q.pack(), "127.0.0.1")
    resolve_query_bytes(q.pack(), "127.0.0.1")
    assert seen[:2] == ["1.1.1.1", "2.2.2.2"]


def test_resolve_query_bytes_random_strategy_shuffles_candidates(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: random strategy shuffles upstream list before forwarding.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts shuffled ordering is used for forwarding attempts.
    """

    q = DNSRecord.question("rnd-order.example", "A")
    upstreams = [
        {"host": "1.1.1.1", "port": 53},
        {"host": "2.2.2.2", "port": 53},
    ]
    chosen = {"host": None}

    def _shuffle_reverse(seq):  # noqa: ANN001
        seq[:] = list(reversed(seq))

    def _forward_capture(
        req,
        candidates,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        chosen["host"] = candidates[0].get("host")
        r = q.reply()
        return r.pack(), candidates[0], "ok"

    monkeypatch.setattr(random, "shuffle", _shuffle_reverse)
    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_capture)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=upstreams,
        upstream_strategy="random",
    )

    resolve_query_bytes(q.pack(), "127.0.0.1")
    assert chosen["host"] == "2.2.2.2"


def test_resolve_query_bytes_stats_cache_and_no_upstreams(set_runtime_snapshot):
    """Brief: resolve_query_bytes records stats for cache hit and no upstreams paths.

    Inputs:
      - None

    Outputs:
      - None; asserts cache and no_upstreams stats hooks are invoked.
    """

    stats = _Stats()

    # Cache hit
    set_runtime_snapshot(stats_collector=stats, plugins=[])
    q = DNSRecord.question("cache-stats.example", "A")
    r = q.reply()
    plugin_base.DNS_CACHE.set(("cache-stats.example", QTYPE.A), 10, r.pack())
    resolve_query_bytes(q.pack(), "127.0.0.1")

    # No upstreams: clear cache and ensure no upstreams configured
    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(stats_collector=stats, upstream_addrs=[], plugins=[])
    q2 = DNSRecord.question("no-upstreams-stats.example", "A")
    resolve_query_bytes(q2.pack(), "127.0.0.1")

    kinds = [k for k, _ in stats.calls]
    assert "record_cache_hit" in kinds
    assert "record_cache_miss" in kinds
    assert "record_response_rcode" in kinds
    assert "record_query_result" in kinds
    assert "record_latency" in kinds


def test_resolve_query_bytes_stats_upstream_success_and_failure(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: resolve_query_bytes records upstream stats for success and all_failed cases.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts upstream_result and upstream_rcode stats are recorded.
    """

    stats = _Stats()

    q = DNSRecord.question("upstream-stats.example", "A")
    r_ok = q.reply()

    def _forward_ok(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        return r_ok.pack(), {"host": "1.1.1.1", "port": 53}, "ok"

    def _forward_fail(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        return None, {"host": "2.2.2.2", "port": 53}, "all_failed"

    # Success case
    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_ok)
    set_runtime_snapshot(
        stats_collector=stats,
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
    )
    resolve_query_bytes(q.pack(), "127.0.0.1")

    # Failure case
    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_fail)
    set_runtime_snapshot(
        stats_collector=stats,
        plugins=[],
        upstream_addrs=[{"host": "2.2.2.2", "port": 53}],
    )
    resolve_query_bytes(q.pack(), "127.0.0.1")

    kinds = [k for k, _ in stats.calls]
    assert "record_upstream_result" in kinds
    assert "record_upstream_rcode" in kinds
    assert "record_response_rcode" in kinds
    assert "record_query_result" in kinds
    assert "record_latency" in kinds


def test_resolve_query_bytes_stats_outer_exception(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: resolve_query_bytes outer exception path records SERVFAIL and latency stats.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts response_rcode, query_result, and latency are recorded.
    """

    stats = _Stats()
    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(
        stats_collector=stats,
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
    )

    def _boom_send(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        raise RuntimeError("boom")

    monkeypatch.setattr(server_mod, "send_query_with_failover", _boom_send)

    q = DNSRecord.question("outer-stats.example", "A")
    wire = resolve_query_bytes(q.pack(), "127.0.0.1")

    # Response should be SERVFAIL synthesized by the outer exception handler
    resp = DNSRecord.parse(wire)
    assert resp.header.rcode == RCODE.SERVFAIL

    kinds = [k for k, _ in stats.calls]
    assert "record_response_rcode" in kinds
    assert "record_query_result" in kinds
    assert "record_latency" in kinds


def test_resolve_query_bytes_query_context_includes_listener_secure(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: resolve_query_bytes records listener and secure flags in query context.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts that record_query_result receives listener='udp' and
        secure=False in its result payload for UDP queries.
    """

    stats = _Stats()

    # Configure a fake upstream so the shared resolver takes the normal
    # forwarder path and exercises the upstream statistics branch.
    q = DNSRecord.question("ctx-listener.example", "A")
    r_ok = q.reply()

    def _forward_ok(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        return r_ok.pack(), {"host": "1.1.1.1", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_ok)
    set_runtime_snapshot(
        stats_collector=stats,
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
    )

    resolve_query_bytes(q.pack(), "127.0.0.1", listener="udp", secure=False)

    # Extract the result payloads from record_query_result calls.
    results = [
        kwargs.get("result")
        for name, (_args, kwargs) in stats.calls
        if name == "record_query_result"
    ]
    assert results, "expected at least one record_query_result call"
    for ctx in results:
        assert isinstance(ctx, dict)
        assert ctx.get("listener") == "udp"
        # secure is expected to be the boolean False for UDP/TCP listeners.
        assert ctx.get("secure") is False


def test_resolve_query_bytes_query_context_includes_listener_id_and_protocol(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: resolve_query_bytes stamps the registered listener bind address
    and the transport name onto the recorded query-log result.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts record_query_result receives listener_id (host:port from
        the identity registry) and protocol (the listener name) in its result.
    """

    from foghorn.servers.listener_identity import (
        clear_listener_bind_addresses,
        set_listener_bind_address,
    )

    clear_listener_bind_addresses()
    try:
        set_listener_bind_address("udp", "192.0.2.15", 5353)

        stats = _Stats()
        q = DNSRecord.question("ctx-listener-id.example", "A")
        r_ok = q.reply()

        def _forward_ok(
            req,
            upstreams,
            timeout_ms,
            qname,
            qtype,
            max_concurrent=None,
            on_attempt_result=None,
        ):
            return r_ok.pack(), {"host": "1.1.1.1", "port": 53}, "ok"

        monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_ok)
        set_runtime_snapshot(
            stats_collector=stats,
            plugins=[],
            upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
        )

        resolve_query_bytes(q.pack(), "127.0.0.1", listener="udp", secure=False)

        results = [
            kwargs.get("result")
            for name, (_args, kwargs) in stats.calls
            if name == "record_query_result"
        ]
        assert results, "expected at least one record_query_result call"
        for ctx in results:
            assert isinstance(ctx, dict)
            assert ctx.get("listener_id") == "192.0.2.15:5353"
            assert ctx.get("protocol") == "udp"
    finally:
        clear_listener_bind_addresses()


def test_resolve_query_bytes_query_context_omits_listener_id_when_unregistered(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: an unregistered listener yields no listener_id stamp.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts listener_id is absent (identity unavailable) while the
        protocol mirror of the listener name is still recorded.
    """

    from foghorn.servers.listener_identity import clear_listener_bind_addresses

    clear_listener_bind_addresses()

    stats = _Stats()
    q = DNSRecord.question("ctx-listener-none.example", "A")
    r_ok = q.reply()

    def _forward_ok(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        return r_ok.pack(), {"host": "1.1.1.1", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_ok)
    set_runtime_snapshot(
        stats_collector=stats,
        plugins=[],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
    )

    resolve_query_bytes(q.pack(), "127.0.0.1", listener="udp", secure=False)

    results = [
        kwargs.get("result")
        for name, (_args, kwargs) in stats.calls
        if name == "record_query_result"
    ]
    assert results, "expected at least one record_query_result call"
    for ctx in results:
        assert isinstance(ctx, dict)
        assert ctx.get("listener_id") is None
        assert ctx.get("protocol") == "udp"


def test_resolve_query_bytes_recursive_mode_uses_recursive_resolver(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: recursive resolver mode uses RecursiveResolver and still caches.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - Ensures RecursiveResolver.resolve() is called once and results are
        cached so the second query does not invoke it again.
    """

    calls = {"n": 0}

    class _FakeRecursiveResolver:
        def __init__(
            self,
            *,
            cache,
            stats,
            max_depth: int = 16,
            timeout_ms: int = 2000,
            per_try_timeout_ms: int = 2000,
            allow_private_destinations: bool = True,
            **kwargs,
        ) -> None:
            # Accept newer RecursiveResolver kwargs for forward compatibility.
            _ = kwargs
            self.cache = cache
            self.stats = stats
            self.max_depth = max_depth
            self.timeout_ms = timeout_ms
            self.per_try_timeout_ms = per_try_timeout_ms
            self.allow_private_destinations = bool(allow_private_destinations)

        def resolve(self, req: DNSRecord):  # noqa: D401
            """Resolve via fake recursive path, returning a fixed A answer."""

            calls["n"] += 1
            r = req.reply()
            r.add_answer(RR("rec.example.", QTYPE.A, rdata=A("192.0.2.1"), ttl=60))
            return r.pack(), "fake-auth:53"

    # Patch RecursiveResolver used inside server_resolve_upstream._resolve_upstream
    monkeypatch.setattr(sru_mod, "RecursiveResolver", _FakeRecursiveResolver)

    # Blow up if the forwarder path is accidentally used in recursive mode.
    def _boom_send_recursive(*_a, **_k):  # noqa: ANN001
        raise AssertionError("send_query_with_failover should not be called in recursive mode")

    monkeypatch.setattr(server_mod, "send_query_with_failover", _boom_send_recursive)

    # Configure runtime snapshot for recursive mode.
    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(
        plugins=[],
        resolver_mode="recursive",
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
    )

    q = DNSRecord.question("rec.example.", "A")

    # First query should go through the fake resolver.
    resp1 = resolve_query_bytes(q.pack(), "127.0.0.1")
    out1 = DNSRecord.parse(resp1)
    assert out1.header.rcode == RCODE.NOERROR
    assert any(rr.rdata == A("192.0.2.1") for rr in out1.rr)

    # Second query should be served from cache with no extra resolver calls.
    resp2 = resolve_query_bytes(q.pack(), "127.0.0.1")
    out2 = DNSRecord.parse(resp2)
    assert out2.header.rcode == RCODE.NOERROR
    assert any(rr.rdata == A("192.0.2.1") for rr in out2.rr)

    assert calls["n"] == 1


def test_resolve_query_bytes_master_mode_refuses_without_forwarding(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: master resolver mode returns REFUSED without contacting upstreams.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts REFUSED and that forwarding helpers are not invoked.
    """

    def _boom_send(*_a, **_k):  # noqa: ANN001
        raise AssertionError("send_query_with_failover should not be called")

    monkeypatch.setattr(server_mod, "send_query_with_failover", _boom_send)

    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(
        plugins=[],
        resolver_mode="master",
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
    )

    q = DNSRecord.question("no-forward.example.", "A")
    resp = resolve_query_bytes(q.pack(), "127.0.0.1")
    out = DNSRecord.parse(resp)
    assert out.header.rcode == RCODE.REFUSED


def test_forward_local_false_blocks_local_queries(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: .local queries return NXDOMAIN when forward_local is false.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts that .local queries return NXDOMAIN without contacting
        upstreams when forward_local is false (the default).
    """

    # Track whether upstreams are contacted.
    upstream_calls = {"n": 0}

    def _fail_send(*_a, **_k):  # noqa: ANN001
        upstream_calls["n"] += 1
        raise AssertionError("send_query_with_failover should not be called")

    monkeypatch.setattr(server_mod, "send_query_with_failover", _fail_send)

    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
        forward_local=False,
    )

    # Query for a .local name should be blocked.
    q = DNSRecord.question("myhost.local.", "A")
    resp = resolve_query_bytes(q.pack(), "127.0.0.1")
    out = DNSRecord.parse(resp)
    assert out.header.rcode == RCODE.NXDOMAIN
    assert upstream_calls["n"] == 0

    # Also test bare "local" TLD.
    q2 = DNSRecord.question("local", "A")
    resp2 = resolve_query_bytes(q2.pack(), "127.0.0.1")
    out2 = DNSRecord.parse(resp2)
    assert out2.header.rcode == RCODE.NXDOMAIN
    assert upstream_calls["n"] == 0


def test_forward_local_true_allows_local_queries(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: .local queries are forwarded when forward_local is true.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts that .local queries are forwarded to upstreams when
        forward_local is true.
    """

    # Fake upstream response.
    q = DNSRecord.question("myhost.local.", "A")
    r_ok = q.reply()
    r_ok.add_answer(RR("myhost.local.", QTYPE.A, rdata=A("192.168.1.1"), ttl=60))

    upstream_calls = {"n": 0}

    def _forward_ok(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        upstream_calls["n"] += 1
        return r_ok.pack(), {"host": "8.8.8.8", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_ok)

    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
        forward_local=True,
    )

    resp = resolve_query_bytes(q.pack(), "127.0.0.1")
    out = DNSRecord.parse(resp)
    assert out.header.rcode == RCODE.NOERROR
    assert upstream_calls["n"] == 1


def test_resolve_query_bytes_ecs_trusted_inbound_forwarded_and_targeted(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Trusted inbound ECS is forwarded upstream and used for plugin targeting.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts trusted ECS is forwarded and exposed via PluginContext.
    """

    q = DNSRecord.question("ecs-trusted.example.", "A")
    assert upsert_ecs_option(
        q,
        {
            "family": 1,
            "source_prefix": 32,
            "scope_prefix": 0,
            "address": "203.0.113.9",
        },
        create_opt_if_missing=True,
        edns_udp_payload=1232,
    )

    forwarded: dict[str, object] = {"ecs": None}

    def _forward_capture(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        forwarded["ecs"] = parse_ecs_from_request(req)
        r = req.reply()
        r.add_answer(RR("ecs-trusted.example.", QTYPE.A, rdata=A("192.0.2.10"), ttl=60))
        return r.pack(), {"host": "8.8.8.8", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_capture)

    capture_plugin = _CaptureContextPlugin()
    if hasattr(capture_plugin, "setup"):
        capture_plugin.setup()

    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(
        plugins=[capture_plugin],
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
        ecs_enabled=True,
        ecs_forward_inbound=True,
        ecs_use_for_plugin_targeting=True,
        ecs_trusted_listeners=["udp"],
        ecs_trusted_client_cidrs=[],
    )

    resp = resolve_query_bytes(
        q.pack(),
        "198.51.100.10",
        listener="udp",
        secure=False,
    )
    out = DNSRecord.parse(resp)
    assert out.header.rcode == RCODE.NOERROR

    seen = capture_plugin.seen_contexts[-1]
    assert seen["source_ip"] == "198.51.100.10"
    assert seen["effective_target_ip"] == "203.0.113.9"
    assert isinstance(seen["ecs"], dict)

    forwarded_ecs = forwarded["ecs"]
    assert isinstance(forwarded_ecs, dict)
    assert forwarded_ecs["address"] == "203.0.113.9"
    assert forwarded_ecs["subnet"] == "203.0.113.9/32"


def test_resolve_query_bytes_ecs_untrusted_inbound_is_ignored(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Untrusted inbound ECS is ignored for forwarding and targeting.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts spoofed/untrusted ECS does not affect resolver behavior.
    """

    q = DNSRecord.question("ecs-untrusted.example.", "A")
    assert upsert_ecs_option(
        q,
        {
            "family": 1,
            "source_prefix": 32,
            "scope_prefix": 0,
            "address": "203.0.113.77",
        },
        create_opt_if_missing=True,
        edns_udp_payload=1232,
    )

    forwarded: dict[str, object] = {"ecs": None}

    def _forward_capture(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        forwarded["ecs"] = parse_ecs_from_request(req)
        r = req.reply()
        r.add_answer(RR("ecs-untrusted.example.", QTYPE.A, rdata=A("192.0.2.20"), ttl=60))
        return r.pack(), {"host": "8.8.8.8", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_capture)

    capture_plugin = _CaptureContextPlugin()
    if hasattr(capture_plugin, "setup"):
        capture_plugin.setup()

    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(
        plugins=[capture_plugin],
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
        ecs_enabled=True,
        ecs_forward_inbound=True,
        ecs_use_for_plugin_targeting=True,
        ecs_trusted_listeners=["dot"],
        ecs_trusted_client_cidrs=["10.0.0.0/8"],
    )

    resp = resolve_query_bytes(
        q.pack(),
        "198.51.100.11",
        listener="udp",
        secure=False,
    )
    out = DNSRecord.parse(resp)
    assert out.header.rcode == RCODE.NOERROR

    seen = capture_plugin.seen_contexts[-1]
    assert seen["source_ip"] == "198.51.100.11"
    assert seen["effective_target_ip"] == "198.51.100.11"
    assert seen["ecs"] is None
    assert forwarded["ecs"] is None


def test_resolve_query_bytes_ecs_synth_bypasses_cache(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Synthesized ECS bypasses cache lookup/store sharing across subnets.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts upstream path is used despite cache hit and outbound ECS exists.
    """

    q = DNSRecord.question("ecs-synth-cache.example.", "A")
    q.add_ar(EDNS0(udp_len=1232))
    cache_reply = q.reply()
    cache_reply.add_answer(RR("ecs-synth-cache.example.", QTYPE.A, rdata=A("192.0.2.30"), ttl=60))
    plugin_base.DNS_CACHE = InMemoryTTLCache()
    plugin_base.DNS_CACHE.set(("ecs-synth-cache.example", QTYPE.A), 60, cache_reply.pack())

    upstream_calls = {"n": 0, "ecs": None}

    def _forward_capture(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        upstream_calls["n"] += 1
        upstream_calls["ecs"] = parse_ecs_from_request(req)
        r = req.reply()
        r.add_answer(RR("ecs-synth-cache.example.", QTYPE.A, rdata=A("192.0.2.31"), ttl=60))
        return r.pack(), {"host": "8.8.8.8", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_capture)
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
        ecs_enabled=True,
        ecs_synthesize_from_client_ip=True,
        ecs_source_prefix_v4=24,
    )

    resp = resolve_query_bytes(
        q.pack(),
        "198.51.100.23",
        listener="udp",
        secure=False,
    )
    out = DNSRecord.parse(resp)
    assert out.header.rcode == RCODE.NOERROR
    assert upstream_calls["n"] == 1
    assert isinstance(upstream_calls["ecs"], dict)
    assert upstream_calls["ecs"]["subnet"] == "198.51.100.0/24"


def test_resolve_query_bytes_ecs_result_metadata_in_query_log(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Query-log result context includes source/effective target/ECS metadata.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts ECS metadata is attached to record_query_result payloads.
    """

    q = DNSRecord.question("ecs-result-meta.example.", "A")
    q.add_ar(EDNS0(udp_len=1232))
    stats = _Stats()

    def _forward_ok(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        r = req.reply()
        r.add_answer(RR("ecs-result-meta.example.", QTYPE.A, rdata=A("192.0.2.40"), ttl=60))
        return r.pack(), {"host": "8.8.8.8", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_ok)
    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(
        stats_collector=stats,
        plugins=[],
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
        ecs_enabled=True,
        ecs_synthesize_from_client_ip=True,
        ecs_source_prefix_v4=24,
    )

    resp = resolve_query_bytes(
        q.pack(),
        "198.51.100.24",
        listener="udp",
        secure=False,
    )
    out = DNSRecord.parse(resp)
    assert out.header.rcode == RCODE.NOERROR

    result_entries = [payload for name, payload in stats.calls if name == "record_query_result"]
    assert result_entries
    _args, kwargs = result_entries[-1]
    result = kwargs.get("result", {})
    assert result.get("source_ip") == "198.51.100.24"
    assert result.get("effective_target_ip") == "198.51.100.24"
    assert isinstance(result.get("ecs"), dict)
    assert result["ecs"].get("cache_bypass") is True
    assert result["ecs"].get("outbound", {}).get("subnet") == "198.51.100.0/24"
    assert any(str(rr.rdata) == "192.0.2.40" for rr in out.rr)


def test_forward_local_blocking_does_not_affect_non_local_queries(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Non-.local queries are forwarded regardless of forward_local.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts that .com queries are still forwarded when
        forward_local is false.
    """

    q = DNSRecord.question("example.com.", "A")
    r_ok = q.reply()
    r_ok.add_answer(RR("example.com.", QTYPE.A, rdata=A("93.184.216.34"), ttl=60))

    upstream_calls = {"n": 0}

    def _forward_ok(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        upstream_calls["n"] += 1
        return r_ok.pack(), {"host": "8.8.8.8", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_ok)

    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "8.8.8.8", "port": 53}],
        forward_local=False,
    )

    resp = resolve_query_bytes(q.pack(), "127.0.0.1")
    out = DNSRecord.parse(resp)
    assert out.header.rcode == RCODE.NOERROR
    assert upstream_calls["n"] == 1


def _make_ctx(
    data: bytes,
    client_ip: str = "127.0.0.1",
    *,
    listener: str | None = "udp",
    secure: bool | None = False,
    handler=None,
    snap=None,
    stats=None,
):
    """Brief: Build a ResolutionContext for direct stage unit tests.

    Inputs:
      - data: Query wire bytes.
      - client_ip/listener/secure: Request identity.
      - handler/snap/stats: Optional runtime handles.

    Outputs:
      - ResolutionContext ready for stage functions.
    """

    from foghorn.servers.server_resolve_context import ResolutionContext

    if handler is None:
        handler = server_mod._build_handler_from_snapshot(snap)
    return ResolutionContext(
        data=data,
        client_ip=client_ip,
        listener=listener,
        secure=secure,
        handler=handler,
        snap=snap,
        stats=stats,
        t0=None,
        request_result_meta=server_mod._build_request_result_meta(
            source_ip=client_ip,
            effective_target_ip=client_ip,
            listener=listener,
            secure=secure,
            inbound_ecs=None,
            inbound_ecs_trusted=False,
            outbound_ecs=None,
            ecs_cache_bypass=False,
        ),
    )


def test_pipeline_stage_parse_sets_context(set_runtime_snapshot) -> None:
    """Brief: Parse stage populates req/qname/qtype/cache_key without short-circuit.

    Inputs:
      - set_runtime_snapshot: runtime fixture.

    Outputs:
      - None; asserts Parse returns None and fills context fields.
    """

    set_runtime_snapshot(plugins=[])
    q = DNSRecord.question("Stage.Example.", "A")
    ctx = _make_ctx(q.pack())
    early = server_mod._stage_parse(ctx)
    assert early is None
    assert ctx.req is not None
    assert ctx.qname == "Stage.Example"
    assert int(ctx.qtype) == int(QTYPE.A)
    assert ctx.cache_key == ("stage.example", QTYPE.A)


def test_pipeline_stage_parse_formerr_on_empty_question(set_runtime_snapshot) -> None:
    """Brief: Parse stage returns FORMERR for QDCOUNT=0 without setting req.

    Inputs:
      - Header-only query with QDCOUNT=0.

    Outputs:
      - None; asserts early FORMERR result.
    """

    set_runtime_snapshot(plugins=[])
    query = b"\xbe\xef" + b"\x01\x00" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00"
    ctx = _make_ctx(query)
    early = server_mod._stage_parse(ctx)
    assert early is not None
    assert early.rcode_name == "FORMERR"
    assert ctx.req is None


def test_pipeline_stage_gate_short_circuits_on_deny(
    set_runtime_snapshot,
) -> None:
    """Brief: Gate stage returns early when a pre plugin denies.

    Inputs:
      - Runtime with a deny pre plugin.

    Outputs:
      - None; asserts Gate short-circuits and CacheLookup is not required.
    """

    snap = set_runtime_snapshot(plugins=[_DenyPlugin()])
    q = DNSRecord.question("deny-stage.example", "A")
    ctx = _make_ctx(q.pack(), snap=snap)
    assert server_mod._stage_parse(ctx) is None
    early = server_mod._stage_gate(ctx)
    assert early is not None
    assert early.rcode_name == "NXDOMAIN"


def test_pipeline_stage_cache_lookup_hit_skips_resolve(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: CacheLookup hit returns a result so Resolve is never needed.

    Inputs:
      - Pre-seeded DNS_CACHE entry.

    Outputs:
      - None; asserts CacheLookup returns hit and Resolve is not invoked.
    """

    set_runtime_snapshot(plugins=[])
    q = DNSRecord.question("cache-stage.example", "A")
    r = q.reply()
    r.add_answer(RR("cache-stage.example", QTYPE.A, rdata=A("203.0.113.10"), ttl=30))
    plugin_base.DNS_CACHE = InMemoryTTLCache()
    plugin_base.DNS_CACHE.set(("cache-stage.example", QTYPE.A), 30, r.pack())

    resolve_calls = {"n": 0}
    real_resolve = server_mod._stage_resolve

    def _resolve_guard(ctx):
        resolve_calls["n"] += 1
        return real_resolve(ctx)

    monkeypatch.setattr(server_mod, "_stage_resolve", _resolve_guard)

    resp = resolve_query_bytes(q.pack(), "192.0.2.50")
    out = DNSRecord.parse(resp)
    assert out.header.rcode == RCODE.NOERROR
    assert resolve_calls["n"] == 0


def test_pipeline_stage_order_parse_gate_cache_resolve_pack(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Full path runs Parse -> Gate -> CacheLookup -> Resolve -> Pack in order.

    Inputs:
      - monkeypatch wrappers around each stage.
      - Upstream stub returning NOERROR.

    Outputs:
      - None; asserts ordered stage invocation and successful response.
    """

    order: list[str] = []
    q = DNSRecord.question("order.example", "A")
    r_ok = q.reply()
    r_ok.add_answer(RR("order.example", QTYPE.A, rdata=A("203.0.113.10"), ttl=60))

    def _forward_ok(
        req,
        upstreams,
        timeout_ms,
        qname,
        qtype,
        max_concurrent=None,
        on_attempt_result=None,
    ):
        return r_ok.pack(), {"host": "192.0.2.1", "port": 53}, "ok"

    monkeypatch.setattr(server_mod, "send_query_with_failover", _forward_ok)
    plugin_base.DNS_CACHE = InMemoryTTLCache()
    set_runtime_snapshot(
        plugins=[],
        upstream_addrs=[{"host": "192.0.2.1", "port": 53}],
    )

    for name in (
        "_stage_parse",
        "_stage_gate",
        "_stage_cache_lookup",
        "_stage_resolve",
        "_stage_pack",
    ):
        real = getattr(server_mod, name)

        def _wrap(ctx, _real=real, _name=name):
            order.append(_name)
            return _real(ctx)

        monkeypatch.setattr(server_mod, name, _wrap)

    resp = resolve_query_bytes(q.pack(), "192.0.2.50")
    assert DNSRecord.parse(resp).header.rcode == RCODE.NOERROR
    assert order == [
        "_stage_parse",
        "_stage_gate",
        "_stage_cache_lookup",
        "_stage_resolve",
        "_stage_pack",
    ]


def test_pipeline_exception_fallback_servfail(
    monkeypatch: pytest.MonkeyPatch,
    set_runtime_snapshot,
) -> None:
    """Brief: Unhandled stage exception yields SERVFAIL without reflecting query.

    Inputs:
      - monkeypatch forces Parse to raise after setup.

    Outputs:
      - None; asserts SERVFAIL rcode and distinct response bytes.
    """

    set_runtime_snapshot(plugins=[])
    q = DNSRecord.question("boom.example", "A")
    query = q.pack()

    def _boom(_ctx):
        raise RuntimeError("stage boom")

    monkeypatch.setattr(server_mod, "_stage_parse", _boom)
    resp = resolve_query_bytes(query, "192.0.2.50")
    assert bytes(resp) != bytes(query)
    assert DNSRecord.parse(resp).header.rcode == RCODE.SERVFAIL
