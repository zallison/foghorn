"""Brief: Dispatch-level plugin targeting tests for the resolve plugin loops.

Inputs:
  - None (fake plugins recording targeting decisions and hook calls; no
    sockets, no real resolver).

Outputs:
  - None (asserts non-targeted plugins are skipped before invocation, PTR
    queries skip the domain filter, and targeting errors fail open).
"""

from __future__ import annotations

from types import SimpleNamespace

from dnslib import QTYPE, DNSRecord

from foghorn.servers.server_resolve_plugins import (
    _run_post_plugins,
    _run_pre_plugins,
)


class _TargetSpy:
    """Fake resolve plugin recording targeting decisions and hook calls."""

    def __init__(
        self,
        *,
        targets_result: bool = True,
        raise_targets: bool = False,
        domain_scoped: bool = False,
    ) -> None:
        self._targets_result = targets_result
        self._raise_targets = raise_targets
        self._domain_scoped = domain_scoped
        self.pre_calls: list[tuple[str, object]] = []
        self.post_calls: list[tuple[str, object]] = []
        self.domain_filter_flags: list[bool] = []

    def targets(self, ctx, apply_domain_filter: bool = True) -> bool:
        self.domain_filter_flags.append(bool(apply_domain_filter))
        if self._raise_targets:
            raise RuntimeError("targeting boom")
        if self._domain_scoped:
            # Domain filtering only applies to forward queries; PTR queries
            # skip the domain filter, so they always match.
            if apply_domain_filter:
                return str(getattr(ctx, "qname", "")).endswith(".corp")
            return True
        return self._targets_result

    def pre_resolve(self, qname, qtype, data, ctx):
        self.pre_calls.append((qname, qtype))

    def post_resolve(self, qname, qtype, wire, ctx):
        self.post_calls.append((qname, qtype))


def _call_pre(
    *,
    plugins: list,
    qname: str = "example.com",
    qtype: object = QTYPE.A,
    client_ip: str = "192.0.2.55",
):
    """Brief: Run _run_pre_plugins with injected helpers.

    Inputs:
      - plugins: Fake plugin list handed to the ordering helper.
      - qname/qtype/client_ip: Query identity under test.

    Outputs:
      - tuple: (pre_plugins, post_plugins, early result or None).
    """
    req = DNSRecord.question(qname, "A")
    return _run_pre_plugins(
        data=req.pack(),
        req=req,
        client_ip=client_ip,
        listener=None,
        secure=None,
        qname=qname,
        qtype=qtype,
        trusted_inbound_ecs=None,
        effective_target_ip=client_ip,
        handler=SimpleNamespace(plugins=list(plugins)),
        snap=None,
        stats=None,
        t0=None,
        request_result_meta={},
        get_ordered_plugins=lambda **_kwargs: (list(plugins), []),
        resolve_plugin_label=lambda *_args: "spy",
        qtype_label_fn=lambda _qtype: "A",
        record_suppressed_query_log_drop_candidate=lambda *_args: None,
        classify_dnssec_status_for_response=lambda *_args: None,
        apply_dnssec_ad_bit=lambda wire: wire,
        is_signed_authoritative_response=lambda _wire: False,
    )


def _call_post(
    *,
    plugins: list,
    qname: str = "example.com",
    qtype: object = QTYPE.A,
    client_ip: str = "192.0.2.55",
    reply: bytes = b"",
):
    """Brief: Run _run_post_plugins with injected helpers.

    Inputs:
      - plugins: Fake post-plugin list under test.
      - qname/qtype/client_ip/reply: Query identity and upstream wire.

    Outputs:
      - tuple: (out wire, early result or None).
    """
    req = DNSRecord.question(qname, "A")
    return _run_post_plugins(
        reply=reply,
        req=req,
        client_ip=client_ip,
        listener=None,
        secure=None,
        qname=qname,
        qtype=qtype,
        trusted_inbound_ecs=None,
        effective_target_ip=client_ip,
        post_plugins=list(plugins),
        upstream_id=None,
        stats=None,
        record_suppressed_query_log_drop_candidate=lambda *_args: None,
    )


def test_pre_plugins_skip_non_targeted_plugin():
    """Brief: A pre-plugin whose targets() is False is never invoked.

    Inputs:
      - plugin: Fake plugin reporting False for the client.

    Outputs:
      - None: Asserts pre_resolve is not called, the domain filter flag is
        set for forward queries, and no early result is returned.
    """
    plugin = _TargetSpy(targets_result=False)
    _pre, _post, early = _call_pre(plugins=[plugin])
    assert plugin.pre_calls == []
    assert early is None
    assert plugin.domain_filter_flags == [True]


def test_pre_plugins_run_targeted_plugin():
    """Brief: A pre-plugin whose targets() is True is invoked normally.

    Inputs:
      - plugin: Fake plugin reporting True for the client.

    Outputs:
      - None: Asserts pre_resolve ran once with no early result.
    """
    plugin = _TargetSpy(targets_result=True)
    _pre, _post, early = _call_pre(plugins=[plugin])
    assert len(plugin.pre_calls) == 1
    assert early is None


def test_post_plugins_skip_non_targeted_plugin():
    """Brief: A post-plugin whose targets() is False is never invoked.

    Inputs:
      - plugin: Fake plugin reporting False for the client.
      - reply: Upstream wire that must pass through unchanged.

    Outputs:
      - None: Asserts post_resolve is not called and the wire is unchanged.
    """
    plugin = _TargetSpy(targets_result=False)
    out, early = _call_post(plugins=[plugin], reply=b"upstream-wire")
    assert plugin.post_calls == []
    assert out == b"upstream-wire"
    assert early is None
    assert plugin.domain_filter_flags == [True]


def test_ptr_query_skips_domain_filter_for_domain_scoped_plugin():
    """Brief: PTR queries invoke domain-scoped plugins with filtering off.

    Inputs:
      - plugin: Domain-scoped fake matching only forward .corp names.

    Outputs:
      - None: Asserts the PTR query reaches the plugin with the domain
        filter disabled, while a non-matching forward query is skipped.
    """
    plugin = _TargetSpy(domain_scoped=True)
    _pre, _post, early = _call_pre(
        plugins=[plugin],
        qname="5.2.0.192.in-addr.arpa",
        qtype=QTYPE.PTR,
    )
    assert plugin.pre_calls == [("5.2.0.192.in-addr.arpa", QTYPE.PTR)]
    assert plugin.domain_filter_flags == [False]
    assert early is None

    forward = _TargetSpy(domain_scoped=True)
    _call_pre(plugins=[forward], qname="example.com", qtype=QTYPE.A)
    assert forward.pre_calls == []
    assert forward.domain_filter_flags == [True]


def test_pre_targets_error_fails_open_and_runs_plugin():
    """Brief: A targeting error falls back to invoking the plugin.

    Inputs:
      - plugin: Fake plugin whose targets() raises.

    Outputs:
      - None: Asserts pre_resolve still runs (fail-open) instead of skip.
    """
    plugin = _TargetSpy(raise_targets=True)
    _call_pre(plugins=[plugin])
    assert len(plugin.pre_calls) == 1


def test_post_targets_error_fails_open_and_runs_plugin():
    """Brief: A targeting error in the post loop falls back to invoking.

    Inputs:
      - plugin: Fake plugin whose targets() raises.

    Outputs:
      - None: Asserts post_resolve still runs (fail-open) instead of skip.
    """
    plugin = _TargetSpy(raise_targets=True)
    _call_post(plugins=[plugin], reply=b"upstream-wire")
    assert len(plugin.post_calls) == 1
