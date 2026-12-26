"""
Brief: Integration-ish tests exercising the shared resolver pipeline
(formerly reached through DNSUDPHandler.handle) for coverage.

Inputs:
  - None

Outputs:
  - None
"""

from dnslib import QTYPE, RCODE, RR, A, DNSRecord

import foghorn.servers.server as srv_mod
from foghorn.plugins.resolve import base as plugin_base
from foghorn.plugins.resolve.base import BasePlugin, PluginDecision
from foghorn.servers.server import resolve_query_bytes


def _mk_query(name="example.com", qtype="A"):
    rec = DNSRecord.question(name, qtype)
    return rec, rec.pack()


def test_pre_plugins_deny_returns_nxdomain(set_runtime_snapshot):
    """
    Brief: Pre-resolve deny decision yields NXDOMAIN from the pipeline.

    Inputs:
      - plugin: returns deny

    Outputs:
      - None: Asserts NXDOMAIN rcode on the resolved response
    """
    q, data = _mk_query("deny.com")

    class DenyPlugin(BasePlugin):
        def pre_resolve(self, *a, **kw):
            return PluginDecision(action="deny")

    set_runtime_snapshot(plugins=[DenyPlugin()], upstream_addrs=[])
    resp = DNSRecord.parse(resolve_query_bytes(data, "1.2.3.4"))
    assert resp.header.rcode == RCODE.NXDOMAIN


def test_pre_plugins_override_returns_response_with_request_id(set_runtime_snapshot):
    """
    Brief: Pre-resolve override returns a custom response with matching ID.

    Inputs:
      - plugin: returns override with response bytes

    Outputs:
      - None: Asserts the override response carries the request ID
    """
    q, data = _mk_query("override.com")
    # Build an arbitrary successful response to override with
    reply = q.reply()
    reply.add_answer(RR("override.com", QTYPE.A, rdata=A("1.2.3.4"), ttl=60))

    class OverridePlugin(BasePlugin):
        def pre_resolve(self, *a, **kw):
            return PluginDecision(action="override", response=reply.pack())

    set_runtime_snapshot(plugins=[OverridePlugin()], upstream_addrs=[])
    sent = resolve_query_bytes(data, "1.2.3.4")
    # Ensure the first two bytes match the request id
    assert sent[:2] == data[:2]


def test_cache_hit_short_circuits_response(monkeypatch, set_runtime_snapshot):
    """
    Brief: Cached response is returned without contacting upstreams.

    Inputs:
      - pre-populated cache with matching key

    Outputs:
      - None: Asserts the cached answer is returned and no upstream is used
    """
    q, data = _mk_query("cached.com")

    set_runtime_snapshot(plugins=[], upstream_addrs=[])

    # Pre-populate cache with a valid, distinctive reply
    cached_reply = q.reply()
    cached_reply.add_answer(RR("cached.com", QTYPE.A, rdata=A("203.0.113.99"), ttl=60))
    cache_key = ("cached.com", QTYPE.A)
    plugin_base.DNS_CACHE.set(cache_key, 60, cached_reply.pack())

    # Guard: the upstream path must not run on a cache hit.
    def _boom(*a, **k):  # pragma: no cover - must not be reached
        raise AssertionError("upstream path should not run on cache hit")

    monkeypatch.setattr(srv_mod, "send_query_with_failover", _boom)

    sent = resolve_query_bytes(data, "1.2.3.4")
    assert sent[:2] == data[:2]
    assert DNSRecord.parse(sent).rr[0].rdata.toZone() == "203.0.113.99"


def test_no_upstreams_returns_servfail(set_runtime_snapshot):
    """
    Brief: No upstreams configured yields SERVFAIL from the pipeline.

    Inputs:
      - no upstreams configured

    Outputs:
      - None: Asserts SERVFAIL rcode on the resolved response
    """
    q, data = _mk_query("noup.com")

    set_runtime_snapshot(plugins=[], upstream_addrs=[])
    resp = DNSRecord.parse(resolve_query_bytes(data, "1.2.3.4"))
    assert resp.header.rcode == RCODE.SERVFAIL


def test_upstream_all_failed_returns_servfail(monkeypatch, set_runtime_snapshot):
    """
    Brief: When forwarding fails, the pipeline returns a SERVFAIL response.

    Inputs:
      - send_query_with_failover returns (None, None, 'all_failed').

    Outputs:
      - None: Asserts SERVFAIL rcode on the resolved response.
    """
    q, data = _mk_query("fail.com")

    set_runtime_snapshot(plugins=[], upstream_addrs=[{"host": "1.1.1.1", "port": 53}])

    # Force the shared resolver path to behave as if all upstreams failed.
    monkeypatch.setattr(
        srv_mod,
        "send_query_with_failover",
        lambda *a, **kw: (None, None, "all_failed"),
    )

    resp = DNSRecord.parse(resolve_query_bytes(data, "1.2.3.4"))
    assert resp.header.rcode == RCODE.SERVFAIL


def test_success_with_post_override(monkeypatch, set_runtime_snapshot):
    """
    Brief: Success path applies post-resolve override and returns it.

    Inputs:
      - send_query_with_failover returns OK bytes; plugin post_resolve overrides.

    Outputs:
      - None: Asserts the override bytes are returned.
    """
    q, data = _mk_query("ok.com")

    # Original reply from upstream
    upstream_reply = q.reply()
    upstream_reply.add_answer(RR("ok.com", QTYPE.A, rdata=A("9.9.9.9"), ttl=120))

    # Override reply
    override = q.reply()
    override.add_answer(RR("ok.com", QTYPE.A, rdata=A("7.7.7.7"), ttl=60))

    class OverridePostPlugin(BasePlugin):
        def post_resolve(self, *a, **kw):
            return PluginDecision(action="override", response=override.pack())

    set_runtime_snapshot(
        plugins=[OverridePostPlugin()],
        upstream_addrs=[{"host": "1.1.1.1", "port": 53}],
    )

    # Force the shared resolver to return the upstream_reply bytes so the
    # post-resolve override plugin can replace them.
    monkeypatch.setattr(
        srv_mod,
        "send_query_with_failover",
        lambda *a, **kw: (
            upstream_reply.pack(),
            {"host": "1.1.1.1", "port": 53},
            "ok",
        ),
    )

    sent = resolve_query_bytes(data, "1.2.3.4")
    # Response should contain the override bytes (with request ID patched)
    assert DNSRecord.parse(sent).rr[0].rdata.toZone() == "7.7.7.7"


def test_allow_plugin_path_continues_to_upstreams(monkeypatch, set_runtime_snapshot):
    """
    Brief: Allow decision continues processing through the pipeline.

    Inputs:
      - plugin returns PluginDecision('allow')

    Outputs:
      - None: Asserts the allow plugin does not short-circuit; with no
        upstreams the response is SERVFAIL.
    """
    q, data = _mk_query("allow.com")

    class AllowPlugin(BasePlugin):
        def pre_resolve(self, *a, **kw):
            return PluginDecision(action="allow")

    set_runtime_snapshot(plugins=[AllowPlugin()], upstream_addrs=[])
    resp = DNSRecord.parse(resolve_query_bytes(data, "1.2.3.4"))
    assert resp.header.rcode == RCODE.SERVFAIL
