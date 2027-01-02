"""Brief: Coverage gap tests for foghorn.plugins.resolve.unifi_hosts.

Inputs:
  - None (uses fakes and monkeypatch).

Outputs:
  - None; pytest assertions.
"""

from __future__ import annotations

import ipaddress
import logging
from types import SimpleNamespace
from typing import Any

import pytest

from foghorn.plugins.resolve import unifi_hosts as mod
from tests.helpers.tls_fixtures import write_ca_pem, write_tls_material

V4 = str(ipaddress.IPv4Address(0xC000020A))
V6 = "fd00::42"
MAC = "aa:bb:cc:dd:ee:ff"
SITE_ID = "11111111-2222-3333-4444-555555555555"
SITE_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
SITE = {"id": SITE_ID, "name": "Default", "internalName": "default"}


def _make_plugin(**config: Any) -> mod.UnifiHosts:
    """Brief: Construct UnifiHosts without running setup.

    Inputs:
      - config: Plugin config kwargs.
    Outputs:
      - UnifiHosts instance.
    """

    config.setdefault("reload_interval_second", 0)
    return mod.UnifiHosts(**config)


def _bare(**config: Any) -> mod.UnifiHosts:
    """Brief: Plugin with dynamic-hosts state but no setup() run.

    Inputs:
      - config: Plugin config kwargs.
    Outputs:
      - UnifiHosts instance with maps/lock/condition state initialized.
    """

    plugin = _make_plugin(**config)
    plugin._init_dynamic_hosts_state(default_ttl=60)
    plugin._clients = {}
    plugin._endpoints = []
    plugin._suffix = ""
    plugin._ttl = 60
    plugin._publish_mac = False
    plugin._strip_mac_suffix = True
    return plugin


def _disable_reload(monkeypatch: pytest.MonkeyPatch, plugin: mod.UnifiHosts) -> None:
    """Brief: Neutralize the reload hook and poller for setup() tests.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
      - plugin: UnifiHosts instance.
    Outputs:
      - None; patches _reload_from_unifi and _start_reload_loop.
    """

    monkeypatch.setattr(plugin, "_reload_from_unifi", lambda: None)
    monkeypatch.setattr(plugin, "_start_reload_loop", lambda **kw: None)


class _FakeResp:
    """Brief: Canned HTTP response for _UnifiClient tests.

    Inputs:
      - body: Parsed JSON body.
      - content: Raw response content bytes.
      - status: HTTP status code.
    Outputs:
      - Response with raise_for_status() and json().
    """

    def __init__(self, body: Any = None, content: bytes = b"x", status: int = 200) -> None:
        self._body = body
        self.content = content
        self.status = status

    def raise_for_status(self) -> None:
        """Brief: Raise for 4xx/5xx statuses.

        Inputs:
          - None.
        Outputs:
          - None or RuntimeError.
        """

        if self.status >= 400:
            raise RuntimeError(f"http {self.status}")

    def json(self) -> Any:
        """Brief: Return the canned body.

        Inputs:
          - None.
        Outputs:
          - Canned JSON body.
        """

        return self._body


class _FakeSession:
    """Brief: In-memory requests.Session stand-in.

    Inputs:
      - responses: Queued _FakeResp objects returned by get().
    Outputs:
      - Session recording calls and supporting close().
    """

    def __init__(self, responses: list[_FakeResp] | None = None) -> None:
        self.responses = list(responses or [])
        self.calls: list[dict[str, Any]] = []
        self.verify: Any = None
        self.closed = 0
        self.close_raises = False

    def get(
        self,
        url: str,
        params: Any = None,
        headers: Any = None,
        verify: Any = None,
        cert: Any = None,
        timeout: Any = None,
    ) -> _FakeResp:
        """Brief: Record the call and pop the next canned response.

        Inputs:
          - url/params/headers/verify/cert/timeout: request arguments.
        Outputs:
          - Next queued _FakeResp (or an empty one).
        """

        self.calls.append(
            {
                "url": url,
                "params": params,
                "headers": headers,
                "verify": verify,
                "cert": cert,
            }
        )
        if self.responses:
            return self.responses.pop(0)
        return _FakeResp(body=None, content=b"")

    def close(self) -> None:
        """Brief: Count closes; optionally raise when scripted.

        Inputs:
          - None.
        Outputs:
          - None or RuntimeError.
        """

        if self.close_raises:
            raise RuntimeError("close boom")
        self.closed += 1


def _make_client(
    monkeypatch: pytest.MonkeyPatch,
    responses: list[_FakeResp] | None = None,
    **kw: Any,
) -> tuple[mod._UnifiClient, _FakeSession]:
    """Brief: Build a _UnifiClient over a fake session.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
      - responses: Queued canned responses.
      - kw: Extra _UnifiClient kwargs.
    Outputs:
      - (client, session) pair.
    """

    sess = _FakeSession(responses)
    monkeypatch.setattr(mod, "get_sni_session", lambda sni: sess)
    base: dict[str, Any] = {
        "base_url": "https://udm.lan/proxy/network/integration",
        "api_key": "k",
        "verify": True,
    }
    base.update(kw)
    client = mod._UnifiClient(**base)
    return client, sess


class _FakeUnifi:
    """Brief: In-memory UniFi API client stand-in for reload tests.

    Inputs:
      - sites/clients/devices: Row lists returned per path.
      - info_raises: When True, get_json("info") raises.
    Outputs:
      - Fake client recording calls in self.calls.
    """

    def __init__(
        self,
        sites: list[dict[str, Any]] | None = None,
        clients: list[dict[str, Any]] | None = None,
        devices: list[dict[str, Any]] | None = None,
        networks: list[dict[str, Any]] | None = None,
        info_raises: bool = False,
    ) -> None:
        self.sites = list(sites or [])
        self.clients = list(clients or [])
        self.devices = list(devices or [])
        self.networks = list(networks or [])
        self.info_raises = info_raises
        self.calls: list[tuple[str, str, Any]] = []

    def get_json(self, path: str, params: Any = None) -> Any:
        """Brief: Answer the info probe.

        Inputs:
          - path: API path.
          - params: Optional query params.
        Outputs:
          - Canned dict or raises when info_raises.
        """

        self.calls.append(("get_json", path, params))
        if self.info_raises:
            raise RuntimeError("info boom")
        return {"version": "test"}

    def list_paginated(self, path: str, extra_params: Any = None) -> list[Any]:
        """Brief: Answer list paths from scripted row sets.

        Inputs:
          - path: API path.
          - extra_params: Optional extra params.
        Outputs:
          - Scripted rows for sites/clients/devices/networks paths.
        """

        self.calls.append(("list", path, extra_params))
        if path == "sites":
            return list(self.sites)
        if path.endswith("/clients"):
            return list(self.clients)
        if path.endswith("/devices"):
            return list(self.devices)
        if path.endswith("/networks"):
            return list(self.networks)
        return []

    def close(self) -> None:
        """Brief: No-op close.

        Inputs:
          - None.
        Outputs:
          - None.
        """

        return


def _ep(**kw: Any) -> dict[str, Any]:
    """Brief: Normalized endpoint dict for direct method tests.

    Inputs:
      - kw: Field overrides.
    Outputs:
      - Endpoint dict with all normalized fields.
    """

    ep: dict[str, Any] = {
        "id": "udm",
        "url": "https://udm.lan/proxy/network/integration",
        "api_key": "k",
        "verify": True,
        "tls_server_name": None,
        "interval": 0.0,
        "host_ipv4": None,
        "host_ipv6": None,
        "ttl": None,
        "suffix": "",
        "site_ids": [],
        "_networks": [],
    }
    ep.update(kw)
    return ep


def _row(**kw: Any) -> dict[str, Any]:
    """Brief: Client/device row for direct method tests.

    Inputs:
      - kw: Field overrides.
    Outputs:
      - Row dict with sane defaults.
    """

    row: dict[str, Any] = {
        "name": "host1",
        "macAddress": MAC,
        "ipAddress": V4,
        "type": "WIRED",
        "state": "ONLINE",
    }
    row.update(kw)
    return row


def _acc() -> dict[str, Any]:
    """Brief: Fresh _publish_row map accumulators.

    Inputs:
      - None.
    Outputs:
      - Dict of empty accumulator containers.
    """

    return {
        "new_v4": {},
        "new_v6": {},
        "new_reverse": {},
        "new_ttl_v4": {},
        "new_ttl_v6": {},
        "new_ttl_ptr": {},
        "new_txt": {},
        "new_ttl_txt": {},
        "hosts_meta": [],
    }


def _publish_ready(**config: Any) -> mod.UnifiHosts:
    """Brief: Plugin with all filter attrs set for direct _publish_row tests.

    Inputs:
      - config: Extra config kwargs.
    Outputs:
      - UnifiHosts instance ready for _publish_row calls.
    """

    plugin = _bare(**config)
    plugin._include_clients = True
    plugin._include_devices = True
    plugin._include_kinds = set()
    plugin._exclude_kinds = set()
    plugin._include_types = []
    plugin._exclude_types = []
    plugin._include_states = ["ONLINE"]
    plugin._exclude_states = set()
    plugin._include_names = []
    plugin._exclude_names = []
    plugin._include_macs = set()
    plugin._exclude_macs = set()
    plugin._include_networks = []
    plugin._exclude_networks = []
    plugin._include_vlans = set()
    plugin._exclude_vlans = set()
    plugin._publish_mac = False
    plugin._strip_mac_suffix = True
    plugin._address_limit = 0
    plugin._discovery = False
    plugin._api_filter = None
    plugin._include_cidrs = None
    plugin._exclude_cidrs = None
    return plugin


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------


def test_endpoint_config_no_legacy_tls_fields() -> None:
    """Brief: the endpoint model declares no legacy flat TLS knobs.

    Inputs:
      - None.
    Outputs:
      - None; asserts the tls block is declared and flat fields are gone.
    """

    fields = mod.UnifiEndpointConfig.model_fields
    assert "tls" in fields
    for legacy in (
        "verify_tls",
        "tls_verify",
        "tls_ca",
        "ca_cert",
        "tls_server_name",
        "tls_name",
        "server_name",
    ):
        assert legacy not in fields


def test_normalize_base_url_edge_cases() -> None:
    """Brief: Empty, scheme-less and double-slash URLs normalize.

    Inputs:
      - None.
    Outputs:
      - None; asserts edge-case base URLs.
    """

    assert mod.normalize_integration_base_url("") == ""
    assert mod.normalize_integration_base_url("   ") == ""
    assert (
        mod.normalize_integration_base_url("udm.lan") == "https://udm.lan/proxy/network/integration"
    )
    assert (
        mod.normalize_integration_base_url("https://udm.lan//weird")
        == "https://udm.lan/weird/proxy/network/integration"
    )


def test_strip_mac_suffix_collapses_to_pure() -> None:
    """Brief: A name that collapses to a pure MAC strips to empty.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty result.
    """

    assert mod.strip_trailing_mac_suffix("aa:bb:cc:dd:ee:ff (aa:bb:cc)") == ""


def test_sanitize_unifi_name_last_resort() -> None:
    """Brief: Sanitize falls back to the cleaned first label.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty and first-label results.
    """

    assert mod.sanitize_unifi_name("!!!") == ""
    assert mod.sanitize_unifi_name("ok!.bad") == "ok"


def test_glob_list_match() -> None:
    """Brief: Glob matching skips blank patterns and is case-insensitive.

    Inputs:
      - None.
    Outputs:
      - None; asserts match/no-match results.
    """

    assert mod.glob_list_match("Camera-1", []) is False
    assert mod.glob_list_match("Camera-1", ["camera-*"]) is True
    assert mod.glob_list_match("Camera-1", ["", "  ", "phone"]) is False
    assert mod.glob_list_match(None, ["x"]) is False


# ---------------------------------------------------------------------------
# _UnifiClient
# ---------------------------------------------------------------------------


def test_client_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: get_json raises when the endpoint has no api_key.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts RuntimeError and no HTTP call.
    """

    client, sess = _make_client(monkeypatch, api_key="")
    with pytest.raises(RuntimeError, match="api_key"):
        client.get_json("sites")
    assert sess.calls == []


def test_client_empty_body_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: An empty response body yields None.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts get_json returns None.
    """

    client, _ = _make_client(monkeypatch, responses=[_FakeResp(body={"x": 1}, content=b"")])
    assert client.get_json("sites") is None


def test_client_close_swallows_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: close() closes the session and swallows close errors.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts close counted then errors swallowed.
    """

    client, sess = _make_client(monkeypatch)
    client.close()
    assert sess.closed == 1
    sess.close_raises = True
    client.close()


def test_client_insecure_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: verify=False is stored on the client and session.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts verify False on both.
    """

    client, sess = _make_client(monkeypatch, verify=False)
    assert sess.verify is False
    assert client.verify is False


def test_list_paginated_bare_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A bare-list body contributes its dict items only.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts dict items kept, others skipped.
    """

    client, _ = _make_client(monkeypatch, responses=[_FakeResp(body=[{"a": 1}, "junk", 5])])
    out = client.list_paginated("sites")
    assert out == [{"a": 1}]


def test_list_paginated_missing_data(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A body without a data list stops after one empty page.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts empty output.
    """

    client, _ = _make_client(monkeypatch, responses=[_FakeResp(body={"count": 0, "totalCount": 0})])
    out = client.list_paginated("sites")
    assert out == []


def test_list_paginated_bad_total_and_count(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Unparsable totalCount/count fall back to len(data).

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts one page returned.
    """

    client, _ = _make_client(
        monkeypatch,
        responses=[_FakeResp(body={"data": [{"a": 1}], "totalCount": "oops", "count": "bad"})],
    )
    out = client.list_paginated("sites")
    assert out == [{"a": 1}]


def test_list_paginated_extra_params(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: extra_params are merged into the query params.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts the filter param reached the request.
    """

    client, sess = _make_client(
        monkeypatch,
        responses=[_FakeResp(body={"data": [{"a": 1}], "count": 1, "totalCount": 1})],
    )
    client.list_paginated("sites/x/clients", extra_params={"filter": "f"})
    assert sess.calls[0]["params"]["filter"] == "f"
    assert sess.calls[0]["params"]["offset"] == 0


def test_list_paginated_safety_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Pagination stops at the 100k offset safety bound.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts the collected item count before the stop.
    """

    client, _ = _make_client(monkeypatch)

    def _fake_get(path: str, params: Any = None) -> Any:
        return {"data": [{"i": 1}], "count": 200, "totalCount": None}

    monkeypatch.setattr(client, "get_json", _fake_get)
    out = client.list_paginated("sites")
    assert len(out) == 501


# ---------------------------------------------------------------------------
# setup() branches
# ---------------------------------------------------------------------------


def test_setup_invalid_address_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A non-numeric address_limit falls back to 0 (unlimited).

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts _address_limit == 0 after setup.
    """

    plugin = _make_plugin(address_limit="abc")
    _disable_reload(monkeypatch, plugin)
    plugin.setup()
    assert plugin._address_limit == 0


def test_setup_states_device_states_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: device_states str/list/other/missing normalize to state lists.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts _include_states per variant.
    """

    plugin = _make_plugin(device_states="offline")
    _disable_reload(monkeypatch, plugin)
    plugin.setup()
    assert plugin._include_states == ["OFFLINE"]

    plugin2 = _make_plugin(device_states=["online", " offline "])
    _disable_reload(monkeypatch, plugin2)
    plugin2.setup()
    assert plugin2._include_states == ["ONLINE", "OFFLINE"]

    plugin3 = _make_plugin(device_states=123)
    _disable_reload(monkeypatch, plugin3)
    plugin3.setup()
    assert plugin3._include_states == ["123"]

    plugin4 = _make_plugin()
    _disable_reload(monkeypatch, plugin4)
    plugin4.setup()
    assert plugin4._include_states == ["ONLINE"]


def test_setup_include_states_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: include_states overrides legacy device_states.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts include_states wins.
    """

    plugin = _make_plugin(include_states=["wired"], device_states="offline")
    _disable_reload(monkeypatch, plugin)
    plugin.setup()
    assert plugin._include_states == ["WIRED"]


def test_setup_interval_from_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: The smallest positive endpoint interval drives the poller.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts _reload_interval == 10.0.
    """

    plugin = _make_plugin(
        endpoints=[
            {"url": "https://a", "api_key": "k", "reload_interval_second": 30},
            {"url": "https://b", "api_key": "k", "reload_interval_second": 10},
        ]
    )
    _disable_reload(monkeypatch, plugin)
    plugin.setup()
    assert plugin._reload_interval == 10.0


def test_setup_interval_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Unparsable/None/negative reload_interval_second fallbacks.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts 120.0 / 0.0 / 0.0 fallbacks.
    """

    plugin = _make_plugin(reload_interval_second="abc")
    _disable_reload(monkeypatch, plugin)
    plugin.setup()
    assert plugin._reload_interval == 120.0

    plugin2 = _make_plugin(reload_interval_second=-5)
    _disable_reload(monkeypatch, plugin2)
    plugin2.setup()
    assert plugin2._reload_interval == 0.0

    plugin3 = _make_plugin(reload_interval_second=None)
    _disable_reload(monkeypatch, plugin3)
    plugin3.setup()
    assert plugin3._reload_interval == 0.0


# ---------------------------------------------------------------------------
# _parse_endpoints
# ---------------------------------------------------------------------------


def test_parse_endpoints_skips_bad_items() -> None:
    """Brief: Non-mapping, url-less and blank-url endpoints are skipped.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty normalized output.
    """

    plugin = _bare()
    raw = ["junk", 5, {}, {"url": ""}, {"url": "   "}]
    assert plugin._parse_endpoints(raw) == []


def test_parse_endpoints_empty_after_normalize(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: An endpoint whose URL normalizes to empty is skipped.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts empty output when normalizer returns "".
    """

    monkeypatch.setattr(mod, "normalize_integration_base_url", lambda url, console_id=None: "")
    plugin = _bare()
    out = plugin._parse_endpoints([{"url": "https://x", "api_key": "k"}])
    assert out == []


def test_parse_endpoints_api_key_aliases() -> None:
    """Brief: token/token_secret aliases and missing keys behave.

    Inputs:
      - None.
    Outputs:
      - None; asserts resolved api_keys and skipping of key-less endpoints.
    """

    plugin = _bare()
    out = plugin._parse_endpoints(
        [
            {"url": "https://a", "token": "t1"},
            {"url": "https://b", "token_secret": "t2"},
            {"url": "https://c"},
        ]
    )
    assert [ep["api_key"] for ep in out] == ["t1", "t2"]


def test_parse_endpoints_dict_api_key_resolves(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A dict api_key is resolved through the secrets layer.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts the resolved key lands on the endpoint.
    """

    import foghorn.plugins.secrets.resolve as sec

    monkeypatch.setattr(sec, "resolve_secret_string", lambda ref, prefer=(): "resolved-key")
    plugin = _bare()
    out = plugin._parse_endpoints([{"url": "https://a", "api_key": {"ref": "x"}}])
    assert out[0]["api_key"] == "resolved-key"


def test_parse_endpoints_dict_api_key_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A failing secrets resolve yields no key; endpoint is skipped.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts empty output.
    """

    import foghorn.plugins.secrets.resolve as sec

    def _boom(ref: Any, prefer: Any = ()) -> Any:
        raise RuntimeError("secrets down")

    monkeypatch.setattr(sec, "resolve_secret_string", _boom)
    plugin = _bare()
    out = plugin._parse_endpoints([{"url": "https://a", "api_key": {"ref": "x"}}])
    assert out == []


def test_parse_endpoints_intervals() -> None:
    """Brief: Per-endpoint interval raw/invalid/negative/missing handling.

    Inputs:
      - None.
    Outputs:
      - None; asserts interval values [45.0, 120.0, 0.0, 0.0].
    """

    plugin = _bare()
    out = plugin._parse_endpoints(
        [
            {"url": "https://a", "api_key": "k", "reload_interval_second": "45"},
            {"url": "https://b", "api_key": "k", "reload_interval_second": "abc"},
            {"url": "https://c", "api_key": "k", "reload_interval_second": -5},
            {"url": "https://d", "api_key": "k"},
        ]
    )
    assert [ep["interval"] for ep in out] == [45.0, 120.0, 0.0, 0.0]


def test_parse_endpoints_ip_overrides() -> None:
    """Brief: use_ipv4/use_ipv6 accept valid, invalid and wrong-version IPs.

    Inputs:
      - None.
    Outputs:
      - None; asserts host_ipv4/host_ipv6 per case.
    """

    plugin = _bare()
    out = plugin._parse_endpoints(
        [
            {
                "url": "https://a",
                "api_key": "k",
                "use_ipv4": "1.2.3.4",
                "use_ipv6": "fd00::1",
            },
            {
                "url": "https://b",
                "api_key": "k",
                "use_ipv4": "nope",
                "use_ipv6": "fd00::1",
            },
            {
                "url": "https://c",
                "api_key": "k",
                "use_ipv4": "fd00::1",
                "use_ipv6": "1.2.3.4",
            },
        ]
    )
    assert [(ep["host_ipv4"], ep["host_ipv6"]) for ep in out] == [
        ("1.2.3.4", "fd00::1"),
        (None, "fd00::1"),
        (None, None),
    ]


def test_parse_endpoints_ttl() -> None:
    """Brief: ttl valid/invalid/negative/missing normalize as documented.

    Inputs:
      - None.
    Outputs:
      - None; asserts ttl values [300, None, None, None].
    """

    plugin = _bare()
    out = plugin._parse_endpoints(
        [
            {"url": "https://a", "api_key": "k", "ttl": 300},
            {"url": "https://b", "api_key": "k", "ttl": "abc"},
            {"url": "https://c", "api_key": "k", "ttl": -1},
            {"url": "https://d", "api_key": "k"},
        ]
    )
    assert [ep["ttl"] for ep in out] == [300, None, None, None]


def test_parse_endpoints_rejects_legacy_tls_knobs() -> None:
    """Brief: every legacy flat TLS knob fails closed with a clear error.

    Inputs:
      - None.
    Outputs:
      - None; asserts ValueError for each removed knob and default verify.
    """

    plugin = _bare()
    samples = {
        "verify_tls": False,
        "tls_verify": False,
        "tls_ca": "/ca.pem",
        "ca_cert": "/ca2.pem",
        "tls_server_name": "sni.example",
        "tls_name": "sni.example",
        "server_name": "sni.example",
    }
    for knob, value in samples.items():
        with pytest.raises(ValueError, match="legacy TLS knobs are removed"):
            plugin._parse_endpoints([{"url": "https://a", "api_key": "k", knob: value}])
    # Without a tls block the certificate is verified against the host.
    out = plugin._parse_endpoints([{"url": "https://e", "api_key": "k"}])
    assert out[0]["verify"] is True


def test_load_time_rejects_legacy_tls_knobs() -> None:
    """Brief: the loader's typed validation rejects removed flat TLS knobs.

    Inputs:
      - None.
    Outputs:
      - None; asserts ValueError from _validate_plugin_config for each knob.
    """

    from foghorn.config.config_parser import _validate_plugin_config

    samples = {
        "verify_tls": False,
        "tls_verify": False,
        "tls_ca": "/ca.pem",
        "ca_cert": "/ca2.pem",
        "tls_server_name": "sni.example",
        "tls_name": "sni.example",
        "server_name": "sni.example",
    }
    for knob, value in samples.items():
        with pytest.raises(ValueError, match="legacy TLS knobs are removed"):
            _validate_plugin_config(
                mod.UnifiHosts,
                {"endpoints": [{"url": "https://a", "api_key": "k", knob: value}]},
            )


def test_load_time_rejects_unknown_keys() -> None:
    """Brief: strict models reject unknown endpoint and tls keys at load.

    Inputs:
      - None.
    Outputs:
      - None; asserts extra_forbidden errors for both levels.
    """

    from foghorn.config.config_parser import _validate_plugin_config

    with pytest.raises(ValueError, match="apik_key"):
        _validate_plugin_config(
            mod.UnifiHosts,
            {"endpoints": [{"url": "https://a", "api_key": "k", "apik_key": "typo"}]},
        )
    with pytest.raises(ValueError, match="bogus"):
        _validate_plugin_config(
            mod.UnifiHosts,
            {"endpoints": [{"url": "https://a", "api_key": "k", "tls": {"bogus": 1}}]},
        )


def test_load_time_tls_block_types() -> None:
    """Brief: the tls block enforces its schema types at load time.

    Inputs:
      - None.
    Outputs:
      - None; asserts non-mapping tls and non-bool verify are rejected while
        an empty tls block is accepted.
    """

    from foghorn.config.config_parser import _validate_plugin_config

    with pytest.raises(ValueError):
        _validate_plugin_config(
            mod.UnifiHosts,
            {"endpoints": [{"url": "https://a", "api_key": "k", "tls": "yes"}]},
        )
    with pytest.raises(ValueError):
        _validate_plugin_config(
            mod.UnifiHosts,
            {"endpoints": [{"url": "https://a", "api_key": "k", "tls": {"verify": "maybe"}}]},
        )
    validated = _validate_plugin_config(
        mod.UnifiHosts,
        {"endpoints": [{"url": "https://a", "api_key": "k", "tls": {}}]},
    )
    assert validated["endpoints"][0]["tls"] == {
        "verify": True,
        "ca_file": None,
        "cert_file": None,
        "key_file": None,
        "ca_secret": None,
        "cert_secret": None,
        "key_secret": None,
        "verify_identity": None,
        "tls_name": None,
    }


def test_load_time_token_alias_and_dump_round_trip() -> None:
    """Brief: token aliases survive validation and the dumped config parses.

    Inputs:
      - None.
    Outputs:
      - None; asserts the dumped endpoint feeds _parse_endpoints cleanly.
    """

    from foghorn.config.config_parser import _validate_plugin_config

    validated = _validate_plugin_config(
        mod.UnifiHosts,
        {
            "endpoints": [
                {
                    "url": "https://udm.lan",
                    "token": "t1",
                    "tls": {"verify": True, "tls_name": "sni-a"},
                }
            ]
        },
    )
    endpoint = validated["endpoints"][0]
    assert endpoint["token"] == "t1"
    assert endpoint["api_key"] is None

    plugin = _make_plugin(**validated)
    parsed = plugin._parse_endpoints(validated["endpoints"])
    assert parsed[0]["verify"] is True
    assert parsed[0]["tls_server_name"] == "sni-a"


def test_parse_endpoints_misc_fields() -> None:
    """Brief: id/suffix/site_ids/console_id and the tls block fold in.

    Inputs:
      - None.
    Outputs:
      - None; asserts folded fields.
    """

    plugin = _bare()
    out = plugin._parse_endpoints(
        [
            {
                "url": "https://udm.lan",
                "api_key": "k",
                "id": " lab ",
                "suffix": "Home.Lan",
                "site_ids": [" s1 ", "", "s2"],
                "tls": {"tls_name": "sni-a"},
                "console_id": "c1",
            }
        ]
    )
    ep = out[0]
    assert ep["id"] == "lab"
    assert ep["suffix"] == "home.lan"
    assert ep["site_ids"] == ["s1", "s2"]
    assert ep["tls_server_name"] == "sni-a"
    assert ep["url"].endswith("/proxy/network/integration")


# ---------------------------------------------------------------------------
# Nested standard tls block (endpoints)
# ---------------------------------------------------------------------------


def test_endpoint_tls_block_happy_path(tmp_path: Any) -> None:
    """Brief: ca_file/tls_name drive verify and SNI; cert stays unset.

    Inputs:
      - tmp_path: pytest tmp dir holding real CA PEM material.
    Outputs:
      - None; asserts endpoint verify is the CA path and SNI is set.
    """

    ca = write_ca_pem(tmp_path)
    plugin = _bare()
    out = plugin._parse_endpoints(
        [
            {
                "url": "https://udm.lan",
                "api_key": "k",
                "tls": {"ca_file": ca, "tls_name": "udm.example"},
            }
        ]
    )
    ep = out[0]
    assert ep["verify"] == ca
    assert ep["tls_server_name"] == "udm.example"
    assert ep["cert"] is None


def test_endpoint_tls_block_mtls(tmp_path: Any) -> None:
    """Brief: cert_file/key_file become the requests client cert pair.

    Inputs:
      - tmp_path: pytest tmp dir holding real CA/client PEM material.
    Outputs:
      - None; asserts the cert pair and verify CA path.
    """

    material = write_tls_material(tmp_path)
    plugin = _bare()
    out = plugin._parse_endpoints(
        [
            {
                "url": "https://udm.lan",
                "api_key": "k",
                "tls": {
                    "ca_file": material["ca_file"],
                    "cert_file": material["cert_file"],
                    "key_file": material["key_file"],
                },
            }
        ]
    )
    ep = out[0]
    assert ep["verify"] == material["ca_file"]
    assert ep["cert"] == (material["cert_file"], material["key_file"])


def test_endpoint_tls_block_empty_defaults() -> None:
    """Brief: an empty tls block means defaults (verify on, no SNI/cert).

    Inputs:
      - None.
    Outputs:
      - None; asserts verify True and unset cert/SNI.
    """

    plugin = _bare()
    out = plugin._parse_endpoints([{"url": "https://udm.lan", "api_key": "k", "tls": {}}])
    ep = out[0]
    assert ep["verify"] is True
    assert ep["tls_server_name"] is None
    assert ep["cert"] is None


def test_endpoint_tls_block_rejects_unknown_keys() -> None:
    """Brief: unknown tls keys fail closed with a clear error.

    Inputs:
      - None.
    Outputs:
      - None; asserts ValueError naming the unknown key.
    """

    plugin = _bare()
    with pytest.raises(ValueError, match=r"unknown tls option\(s\): allow_insecure"):
        plugin._parse_endpoints(
            [
                {
                    "url": "https://udm.lan",
                    "api_key": "k",
                    "tls": {"allow_insecure": True},
                }
            ]
        )


def test_endpoint_tls_block_requires_mapping() -> None:
    """Brief: a non-mapping tls value fails closed.

    Inputs:
      - None.
    Outputs:
      - None; asserts ValueError for a scalar tls value.
    """

    plugin = _bare()
    with pytest.raises(ValueError, match="tls must be a mapping"):
        plugin._parse_endpoints([{"url": "https://udm.lan", "api_key": "k", "tls": "yes"}])


def test_endpoint_tls_block_rejects_non_bool_flags() -> None:
    """Brief: verify/verify_identity must be booleans.

    Inputs:
      - None.
    Outputs:
      - None; asserts ValueError for a string verify and int verify_identity.
    """

    plugin = _bare()
    with pytest.raises(ValueError, match="tls.verify must be true or false"):
        plugin._parse_endpoints(
            [{"url": "https://udm.lan", "api_key": "k", "tls": {"verify": "yes"}}]
        )
    with pytest.raises(ValueError, match="tls.verify_identity must be true or false"):
        plugin._parse_endpoints(
            [{"url": "https://udm.lan", "api_key": "k", "tls": {"verify_identity": 1}}]
        )


def test_endpoint_tls_block_cert_key_pairing(tmp_path: Any) -> None:
    """Brief: cert_file without key_file (and vice versa) fails closed.

    Inputs:
      - tmp_path: pytest tmp dir holding real PEM material.
    Outputs:
      - None; asserts ValueError for a one-sided pair.
    """

    material = write_tls_material(tmp_path)
    plugin = _bare()
    with pytest.raises(ValueError, match="must be set together"):
        plugin._parse_endpoints(
            [
                {
                    "url": "https://udm.lan",
                    "api_key": "k",
                    "tls": {"cert_file": material["cert_file"]},
                }
            ]
        )


def test_endpoint_tls_block_missing_file() -> None:
    """Brief: a tls path that does not exist fails closed.

    Inputs:
      - None.
    Outputs:
      - None; asserts ValueError naming the missing file.
    """

    plugin = _bare()
    with pytest.raises(ValueError, match="does not exist"):
        plugin._parse_endpoints(
            [
                {
                    "url": "https://udm.lan",
                    "api_key": "k",
                    "tls": {"ca_file": "/nonexistent/unifi-ca.pem"},
                }
            ]
        )


def test_endpoint_tls_block_invalid_pem(tmp_path: Any) -> None:
    """Brief: garbage CA material fails closed at parse time.

    Inputs:
      - tmp_path: pytest tmp dir receiving a non-PEM file.
    Outputs:
      - None; asserts ValueError for invalid PEM content.
    """

    bogus = tmp_path / "bogus.pem"
    bogus.write_text("not a certificate at all\n")
    plugin = _bare()
    with pytest.raises(ValueError, match="not a valid PEM"):
        plugin._parse_endpoints(
            [
                {
                    "url": "https://udm.lan",
                    "api_key": "k",
                    "tls": {"ca_file": str(bogus)},
                }
            ]
        )


def test_endpoint_tls_block_verify_identity_conflicts(caplog: Any) -> None:
    """Brief: contradictory verify_identity is ignored with a warning.

    Inputs:
      - caplog: pytest caplog fixture.
    Outputs:
      - None; asserts warnings for both contradiction directions.
    """

    plugin = _bare()
    # identity on, verify off → ignored (no cert checking happens at all).
    with caplog.at_level(logging.WARNING, logger=mod.logger.name):
        out = plugin._parse_endpoints(
            [
                {
                    "url": "https://udm.lan",
                    "api_key": "k",
                    "tls": {"verify": False, "verify_identity": True},
                }
            ]
        )
    assert out[0]["verify"] is False
    assert "tls.verify_identity is ignored because tls.verify is false" in caplog.text

    caplog.clear()
    # identity off, verify on → hostname verification stays enabled.
    with caplog.at_level(logging.WARNING, logger=mod.logger.name):
        out = plugin._parse_endpoints(
            [
                {
                    "url": "https://udm.lan",
                    "api_key": "k",
                    "tls": {"verify": True, "verify_identity": False},
                }
            ]
        )
    assert out[0]["verify"] is True
    assert "hostname verification stays enabled" in caplog.text


def test_endpoint_tls_block_tls_name_without_identity(caplog: Any) -> None:
    """Brief: tls_name with verify_identity off warns it has no effect.

    Inputs:
      - caplog: pytest caplog fixture.
    Outputs:
      - None; asserts the no-effect warning.
    """

    plugin = _bare()
    with caplog.at_level(logging.WARNING, logger=mod.logger.name):
        plugin._parse_endpoints(
            [
                {
                    "url": "https://udm.lan",
                    "api_key": "k",
                    "tls": {"verify_identity": False, "tls_name": "udm.example"},
                }
            ]
        )
    assert "tls_name has no effect" in caplog.text


def test_endpoint_tls_block_ca_file_verify_false(tmp_path: Any, caplog: Any) -> None:
    """Brief: ca_file with verify off warns the CA bundle is unused.

    Inputs:
      - tmp_path: pytest tmp dir holding real CA PEM material.
      - caplog: pytest caplog fixture.
    Outputs:
      - None; asserts the unused-CA warning and verify False.
    """

    ca = write_ca_pem(tmp_path)
    plugin = _bare()
    with caplog.at_level(logging.WARNING, logger=mod.logger.name):
        out = plugin._parse_endpoints(
            [
                {
                    "url": "https://udm.lan",
                    "api_key": "k",
                    "tls": {"verify": False, "ca_file": ca},
                }
            ]
        )
    assert out[0]["verify"] is False
    assert "CA bundle is" in caplog.text


def test_client_passes_cert_to_session(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: the client forwards its cert pair on every request.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts the recorded cert pair.
    """

    client, sess = _make_client(monkeypatch, cert=("c.pem", "k.pem"))
    client.get_json("info")
    assert sess.calls[-1]["cert"] == ("c.pem", "k.pem")


def test_endpoint_config_accepts_tls_block() -> None:
    """Brief: the typed endpoint model carries the tls block through.

    Inputs:
      - None.
    Outputs:
      - None; asserts the tls block is parsed into the strict model.
    """

    cfg = mod.UnifiEndpointConfig(url="https://udm.lan", tls={"verify": True, "tls_name": "sni-a"})
    assert cfg.tls is not None
    assert cfg.tls.verify is True
    assert cfg.tls.tls_name == "sni-a"


# ---------------------------------------------------------------------------
# _get_client / _endpoint_label / _split_ip / _names_for_row
# ---------------------------------------------------------------------------


def test_get_client_cache_hit() -> None:
    """Brief: A cached client for the endpoint label is returned as-is.

    Inputs:
      - None.
    Outputs:
      - None; asserts identity of the cached client.
    """

    plugin = _bare()
    sentinel = object()
    plugin._clients["lab"] = sentinel
    assert plugin._get_client({"id": "lab", "url": "https://x"}) is sentinel


def test_get_client_construction_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A client construction exception yields None.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts None return and no cache entry.
    """

    def _boom(**kw: Any) -> Any:
        raise RuntimeError("nope")

    monkeypatch.setattr(mod, "_UnifiClient", _boom)
    plugin = _bare()
    ep = {"id": "e1", "url": "https://x", "api_key": "k", "verify": True}
    assert plugin._get_client(ep) is None
    assert plugin._clients == {}


def test_get_client_success_caches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Successful construction is cached under the label.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts same instance on second call.
    """

    made: list[dict[str, Any]] = []

    class _FakeClient:
        def __init__(self, **kw: Any) -> None:
            made.append(kw)

    monkeypatch.setattr(mod, "_UnifiClient", _FakeClient)
    plugin = _bare()
    ep = {"url": "https://x", "api_key": "k", "verify": True, "tls_server_name": None}
    first = plugin._get_client(ep)
    second = plugin._get_client(ep)
    assert first is second
    assert made[0]["base_url"] == "https://x"


def test_endpoint_label() -> None:
    """Brief: Label prefers id, else the URL.

    Inputs:
      - None.
    Outputs:
      - None; asserts both label forms.
    """

    plugin = _bare()
    assert plugin._endpoint_label({"id": " lab ", "url": "u"}) == "lab"
    assert plugin._endpoint_label({"url": "https://x/y"}) == "https://x/y"


def test_split_ip_cases() -> None:
    """Brief: Empty/invalid/v4/v6 addresses split into family lists.

    Inputs:
      - None.
    Outputs:
      - None; asserts split results.
    """

    plugin = _bare()
    assert plugin._split_ip("") == ([], [])
    assert plugin._split_ip("abc") == ([], [])
    assert plugin._split_ip(V4) == ([V4], [])
    assert plugin._split_ip(V6) == ([], [V6])


def test_split_ip_cidr_filters() -> None:
    """Brief: include/exclude CIDR lists gate accepted addresses.

    Inputs:
      - None.
    Outputs:
      - None; asserts filtered splits.
    """

    plugin = _bare()
    plugin._include_cidrs = [ipaddress.ip_network("192.168.0.0/16")]
    assert plugin._split_ip("192.168.1.5") == (["192.168.1.5"], [])
    assert plugin._split_ip("10.0.0.1") == ([], [])
    plugin._include_cidrs = None
    plugin._exclude_cidrs = [ipaddress.ip_network("192.168.0.0/16")]
    assert plugin._split_ip("192.168.1.5") == ([], [])


def test_names_for_row_no_bases() -> None:
    """Brief: Unusable name with publish_mac off yields no names.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty canonical/names.
    """

    plugin = _bare()
    assert plugin._names_for_row(name="", mac=MAC, suffix="") == ("", [])
    assert plugin._names_for_row(name="!!!", mac=MAC, suffix="") == ("", [])


def test_names_for_row_basic_and_suffix() -> None:
    """Brief: Free-text name sanitizes and joins the suffix.

    Inputs:
      - None.
    Outputs:
      - None; asserts canonical and names list.
    """

    plugin = _bare()
    canonical, names = plugin._names_for_row(name="Host One", mac=MAC, suffix="lab.example")
    assert canonical == "host-one.lab.example"
    assert names == ["host-one.lab.example"]


def test_names_for_row_mac_alias() -> None:
    """Brief: publish_mac adds a host-<hex> alias even without a name.

    Inputs:
      - None.
    Outputs:
      - None; asserts mac-alias canonical name.
    """

    plugin = _bare()
    plugin._publish_mac = True
    canonical, names = plugin._names_for_row(name="", mac=MAC, suffix="")
    assert canonical == "host-aabbccddeeff"
    assert names == ["host-aabbccddeeff"]


def test_names_for_row_invalid_after_suffix() -> None:
    """Brief: A suffix that breaks LDH rules rejects all names.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty result.
    """

    plugin = _bare()
    assert plugin._names_for_row(name="host", mac=MAC, suffix="-bad") == ("", [])


def test_mac_to_host_alias_guards() -> None:
    """Brief: Short and non-hex MACs yield no alias.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty aliases.
    """

    assert mod.mac_to_host_alias("aa:bb") == ""
    assert mod.mac_to_host_alias("zz:zz:zz:zz:zz:zz") == ""
    assert mod.mac_to_host_alias(MAC) == "host-aabbccddeeff"


# ---------------------------------------------------------------------------
# Simple row filters
# ---------------------------------------------------------------------------


def test_kind_allowed() -> None:
    """Brief: kind include/exclude sets and bool shortcuts.

    Inputs:
      - None.
    Outputs:
      - None; asserts allow decisions per configuration.
    """

    plugin = _bare()
    plugin._include_clients = True
    plugin._include_devices = False
    assert plugin._kind_allowed("client") is True
    assert plugin._kind_allowed("device") is False
    plugin._exclude_kinds = {"client"}
    assert plugin._kind_allowed("client") is False
    plugin._exclude_kinds = set()
    plugin._include_kinds = {"device"}
    assert plugin._kind_allowed("device") is True
    assert plugin._kind_allowed("client") is False
    assert plugin._kind_allowed("router") is False
    plugin._include_kinds = set()
    assert plugin._kind_allowed("router") is True


def test_client_type_allowed() -> None:
    """Brief: type include/exclude lists gate client rows.

    Inputs:
      - None.
    Outputs:
      - None; asserts allow decisions.
    """

    plugin = _bare()
    plugin._exclude_types = []
    plugin._include_types = []
    assert plugin._client_type_allowed("WIRED") is True
    plugin._exclude_types = ["wired"]
    assert plugin._client_type_allowed("WIRED") is False
    plugin._exclude_types = []
    plugin._include_types = ["wired"]
    assert plugin._client_type_allowed("WIRED") is True
    assert plugin._client_type_allowed("WIRELESS") is False


def test_state_allowed() -> None:
    """Brief: state include/exclude with client-empty-state exception.

    Inputs:
      - None.
    Outputs:
      - None; asserts allow decisions.
    """

    plugin = _bare()
    plugin._exclude_states = set()
    plugin._include_states = ["ONLINE"]
    assert plugin._state_allowed("online", kind="client") is True
    assert plugin._state_allowed("offline", kind="client") is False
    assert plugin._state_allowed("", kind="client") is True
    assert plugin._state_allowed("", kind="device") is False
    plugin._exclude_states = {"OFFLINE"}
    assert plugin._state_allowed("OFFLINE", kind="device") is False
    plugin._include_states = []
    assert plugin._state_allowed("anything", kind="device") is True


def test_name_allowed() -> None:
    """Brief: name glob include/exclude filters.

    Inputs:
      - None.
    Outputs:
      - None; asserts allow decisions.
    """

    plugin = _bare()
    plugin._exclude_names = []
    plugin._include_names = []
    assert plugin._name_allowed("anything") is True
    plugin._exclude_names = ["guest-*"]
    assert plugin._name_allowed("guest-1") is False
    assert plugin._name_allowed("host-1") is True
    plugin._exclude_names = []
    plugin._include_names = ["host-*"]
    assert plugin._name_allowed("host-1") is True
    assert plugin._name_allowed("guest-1") is False


def test_mac_allowed() -> None:
    """Brief: MAC include/exclude filters are separator-insensitive.

    Inputs:
      - None.
    Outputs:
      - None; asserts allow decisions.
    """

    plugin = _bare()
    plugin._exclude_macs = set()
    plugin._include_macs = set()
    assert plugin._mac_allowed(MAC) is True
    assert plugin._mac_allowed("") is True
    plugin._exclude_macs = {"aabbccddeeff"}
    assert plugin._mac_allowed(MAC) is False
    plugin._exclude_macs = set()
    plugin._include_macs = {"aabbccddeeff"}
    assert plugin._mac_allowed(MAC) is True
    assert plugin._mac_allowed("") is False


# ---------------------------------------------------------------------------
# Network / site filters
# ---------------------------------------------------------------------------


def test_network_meta_from_row_variants() -> None:
    """Brief: network/vlan keys fold into id/name/vlan meta.

    Inputs:
      - None.
    Outputs:
      - None; asserts extracted meta per key variant.
    """

    plugin = _bare()
    meta = plugin._network_meta_from_row
    assert meta({"networkId": "net-1"}) == {"network_id": "net-1"}
    assert meta({"network_id": "net-2"}) == {"network_id": "net-2"}
    assert meta({"network": "Corp"}) == {"network_name": "Corp", "network_id": "Corp"}
    assert meta({"networkName": "Main"}) == {"network_name": "Main"}
    assert meta({"network_name": "LAN"}) == {"network_name": "LAN"}
    assert meta({"lan_name": "Guest"}) == {"network_name": "Guest"}
    assert meta({"vlanId": 10}) == {"vlan": "10"}
    assert meta({"vlan_id": "20"}) == {"vlan": "20"}
    assert meta({"vlan": ""}) == {}
    assert meta({"networkId": ""}) == {}
    assert meta({}) == {}
    assert meta({"networkId": "n1", "networkName": "Main", "vlan": 5}) == {
        "network_id": "n1",
        "network_name": "Main",
        "vlan": "5",
    }


class _RaisingListClient:
    """Brief: Fake client whose list_paginated always raises.

    Inputs:
      - None.
    Outputs:
      - None; raises from list_paginated().
    """

    def list_paginated(self, path: str, extra_params: Any = None) -> list[Any]:
        """Brief: Raise for any path.

        Inputs:
          - path: API path.
          - extra_params: Optional params.
        Outputs:
          - Never returns; raises RuntimeError.
        """

        raise RuntimeError("networks boom")


def test_networks_for_site_normalizes_rows() -> None:
    """Brief: Network rows normalize to id/name/vlan dicts; junk skipped.

    Inputs:
      - None.
    Outputs:
      - None; asserts normalized list.
    """

    plugin = _bare()
    fake = _FakeUnifi(
        networks=[
            "junk",
            {"id": "n1"},
            {"name": "Main", "vlanId": 5},
            {"vlan": ""},
            {"vlan": 7},
        ]
    )
    out = plugin._networks_for_site(fake, SITE_ID)  # type: ignore[arg-type]
    assert out == [
        {"id": "n1", "name": "", "vlan": ""},
        {"id": "", "name": "Main", "vlan": "5"},
        {"id": "", "name": "", "vlan": "7"},
    ]


def test_networks_for_site_failure_returns_empty() -> None:
    """Brief: A listing exception yields an empty network list.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty list.
    """

    plugin = _bare()
    client = _RaisingListClient()
    assert plugin._networks_for_site(client, SITE_ID) == []  # type: ignore[arg-type]


def _net_plugin(**cfg: Any) -> mod.UnifiHosts:
    """Brief: Bare plugin with network filter attrs set.

    Inputs:
      - cfg: Filter list/set overrides.
    Outputs:
      - UnifiHosts instance ready for _network_allowed.
    """

    plugin = _bare()
    plugin._include_networks = cfg.get("include_networks", [])
    plugin._exclude_networks = cfg.get("exclude_networks", [])
    plugin._include_vlans = cfg.get("include_vlans", set())
    plugin._exclude_vlans = cfg.get("exclude_vlans", set())
    return plugin


def test_network_allowed_no_filters() -> None:
    """Brief: Without filters every row passes.

    Inputs:
      - None.
    Outputs:
      - None; asserts True.
    """

    plugin = _net_plugin()
    assert plugin._network_allowed(row_meta={"network_id": "x"}, networks=[], ip_text=V4) is True


def test_network_allowed_identity_resolution() -> None:
    """Brief: Rows resolve against inventory by id then name.

    Inputs:
      - None.
    Outputs:
      - None; asserts match/no-match outcomes.
    """

    plugin = _net_plugin(exclude_networks=["guest-net"])
    networks = [
        {"id": "n1", "name": "Guest-Net", "vlan": "10"},
        {"id": "n2", "name": "Main", "vlan": ""},
    ]
    # Matched by id, name token matches exclude glob → rejected.
    assert (
        plugin._network_allowed(row_meta={"network_id": "n1"}, networks=networks, ip_text=V4)
        is False
    )
    # Matched by name case-insensitively → rejected.
    assert (
        plugin._network_allowed(
            row_meta={"network_name": "guest-net"}, networks=networks, ip_text=V4
        )
        is False
    )
    # Unrelated network passes.
    assert (
        plugin._network_allowed(row_meta={"network_id": "n2"}, networks=networks, ip_text=V4)
        is True
    )


def test_network_allowed_vlan_filters() -> None:
    """Brief: include/exclude VLAN sets gate matched networks.

    Inputs:
      - None.
    Outputs:
      - None; asserts vlan filter outcomes.
    """

    networks = [{"id": "n1", "name": "Main", "vlan": "10"}]
    exc = _net_plugin(exclude_vlans={"10"})
    assert (
        exc._network_allowed(row_meta={"network_id": "n1"}, networks=networks, ip_text=V4) is False
    )
    inc = _net_plugin(include_vlans={"10"})
    assert (
        inc._network_allowed(row_meta={"network_id": "n1"}, networks=networks, ip_text=V4) is True
    )
    # Inventory vlan wins over the row's own vlan when matched by id.
    assert (
        inc._network_allowed(
            row_meta={"network_id": "n1", "vlan": "99"}, networks=networks, ip_text=V4
        )
        is True
    )
    # A matched network without the included vlan fails.
    no_vlan = [{"id": "n2", "name": "Main", "vlan": ""}]
    assert (
        inc._network_allowed(row_meta={"network_id": "n2"}, networks=no_vlan, ip_text=V4) is False
    )


def test_network_allowed_include_requires_identity() -> None:
    """Brief: Include filters fail closed when the row has no network.

    Inputs:
      - None.
    Outputs:
      - None; asserts fail-closed include, fail-open exclude.
    """

    inc = _net_plugin(include_networks=["main"])
    assert inc._network_allowed(row_meta={}, networks=[], ip_text=V4) is False
    exc = _net_plugin(exclude_networks=["main"])
    assert exc._network_allowed(row_meta={}, networks=[], ip_text=V4) is True
    inc_vlan = _net_plugin(include_vlans={"10"})
    assert inc_vlan._network_allowed(row_meta={}, networks=[], ip_text=V4) is False


def test_network_allowed_include_net_match() -> None:
    """Brief: include_networks accepts exact and glob tokens.

    Inputs:
      - None.
    Outputs:
      - None; asserts include outcomes.
    """

    networks = [{"id": "n1", "name": "Guest-Net", "vlan": ""}]
    inc = _net_plugin(include_networks=["guest-*"])
    assert (
        inc._network_allowed(row_meta={"network_id": "n1"}, networks=networks, ip_text=V4) is True
    )
    inc2 = _net_plugin(include_networks=["other"])
    assert (
        inc2._network_allowed(row_meta={"network_id": "n1"}, networks=networks, ip_text=V4) is False
    )


def test_site_allowed_filters() -> None:
    """Brief: Site id/name filters and endpoint allowlists.

    Inputs:
      - None.
    Outputs:
      - None; asserts site allow decisions.
    """

    plugin = _bare()
    plugin._site_ids = set()
    plugin._site_names = set()
    plugin._exclude_site_ids = set()
    plugin._exclude_site_names = set()
    site = {"id": SITE_ID, "name": "Default"}
    assert plugin._site_allowed(site) is True
    assert plugin._site_allowed(site, endpoint_site_ids=[SITE_ID]) is True
    assert plugin._site_allowed(site, endpoint_site_ids=["other"]) is False
    plugin._exclude_site_ids = {SITE_ID}
    assert plugin._site_allowed(site) is False
    plugin._exclude_site_ids = set()
    plugin._exclude_site_names = {"default"}
    assert plugin._site_allowed(site) is False
    plugin._exclude_site_names = set()
    plugin._site_ids = {"nope"}
    assert plugin._site_allowed(site) is False
    plugin._site_ids = set()
    plugin._site_names = {"default"}
    assert plugin._site_allowed(site) is True
    # internalName fallback for the site name.
    plugin._site_names = {"branch"}
    assert plugin._site_allowed({"id": "x", "internalName": "Branch"}) is True
    assert plugin._site_allowed({"id": "y", "internalName": "Other"}) is False


def test_format_txt_line_v6_and_fields() -> None:
    """Brief: TXT line carries ans6 and optional fields.

    Inputs:
      - None.
    Outputs:
      - None; asserts line content.
    """

    plugin = _bare()
    line = plugin._format_txt_line(
        kind="client",
        canonical="host1.lab",
        v4=[],
        v6=[V6],
        mac=MAC,
        row_type="WIRED",
        site_name="Default",
        model="U6-Lite",
        state="ONLINE",
        endpoint_label="udm",
    )
    assert f"ans6={V6}" in line
    assert "ans4" not in line
    assert "name=host1" in line
    assert "mac=" + MAC in line
    assert "type=WIRED" in line
    assert "state=ONLINE" in line
    assert "model=U6-Lite" in line
    assert "site=Default" in line
    assert "endpoint=udm" in line


# ---------------------------------------------------------------------------
# _publish_row
# ---------------------------------------------------------------------------


def _publish_one(plugin: mod.UnifiHosts, **row_kw: Any) -> tuple[bool, dict[str, Any]]:
    """Brief: Run one _publish_row call with fresh accumulators.

    Inputs:
      - plugin: UnifiHosts instance with filter attrs set.
      - row_kw: Row field overrides.
    Outputs:
      - (published, acc) pair where acc holds the accumulators.
    """

    acc = _acc()
    published = plugin._publish_row(
        kind="client",
        row=_row(**row_kw),
        site={"id": SITE_ID, "name": "Default"},
        endpoint=_ep(),
        ep_ttl=60,
        ep_suffix="",
        ep_label="udm",
        new_v4=acc["new_v4"],
        new_v6=acc["new_v6"],
        new_reverse=acc["new_reverse"],
        new_ttl_v4=acc["new_ttl_v4"],
        new_ttl_v6=acc["new_ttl_v6"],
        new_ttl_ptr=acc["new_ttl_ptr"],
        new_txt=acc["new_txt"],
        new_ttl_txt=acc["new_ttl_txt"],
        hosts_meta=acc["hosts_meta"],
    )
    return published, acc


def test_publish_row_happy_path() -> None:
    """Brief: A usable client row populates all accumulators.

    Inputs:
      - None.
    Outputs:
      - None; asserts maps, TXT and metadata.
    """

    plugin = _publish_ready()
    published, acc = _publish_one(plugin)
    assert published is True
    assert acc["new_v4"] == {"host1": [V4]}
    assert acc["new_ttl_v4"] == {"host1": 60}
    ptr = ipaddress.ip_address(V4).reverse_pointer
    assert acc["new_reverse"][ptr] == "host1"
    assert acc["new_ttl_ptr"][ptr] == 60
    assert "host1" in acc["new_txt"]
    line = acc["new_txt"]["host1"][0]
    assert "kind=client" in line and f"ans4={V4}" in line
    assert acc["hosts_meta"][0]["kind"] == "client"
    assert acc["hosts_meta"][0]["name"] == "host1"


def test_publish_row_ipv6() -> None:
    """Brief: A v6-only row lands in new_v6 with a PTR.

    Inputs:
      - None.
    Outputs:
      - None; asserts v6 maps.
    """

    plugin = _publish_ready()
    published, acc = _publish_one(plugin, ipAddress=V6)
    assert published is True
    assert acc["new_v6"] == {"host1": [V6]}
    ptr = ipaddress.ip_address(V6).reverse_pointer
    assert acc["new_reverse"][ptr] == "host1"


def test_publish_row_filter_rejections() -> None:
    """Brief: Kind/state/name/MAC/IP/nameless rows are rejected.

    Inputs:
      - None.
    Outputs:
      - None; asserts False for each rejection reason.
    """

    plugin = _publish_ready()
    plugin._include_devices = False
    acc = _acc()
    assert (
        plugin._publish_row(
            kind="device",
            row=_row(),
            site={"id": SITE_ID},
            endpoint=_ep(),
            ep_ttl=60,
            ep_suffix="",
            ep_label="udm",
            new_v4=acc["new_v4"],
            new_v6=acc["new_v6"],
            new_reverse=acc["new_reverse"],
            new_ttl_v4=acc["new_ttl_v4"],
            new_ttl_v6=acc["new_ttl_v6"],
            new_ttl_ptr=acc["new_ttl_ptr"],
            new_txt=acc["new_txt"],
            new_ttl_txt=acc["new_ttl_txt"],
            hosts_meta=acc["hosts_meta"],
        )
        is False
    )

    plugin = _publish_ready()
    assert _publish_one(plugin, state="OFFLINE")[0] is False

    plugin = _publish_ready()
    plugin._exclude_names = ["host*"]
    assert _publish_one(plugin)[0] is False

    plugin = _publish_ready()
    plugin._exclude_macs = {"aabbccddeeff"}
    assert _publish_one(plugin)[0] is False

    plugin = _publish_ready()
    assert _publish_one(plugin, ipAddress="")[0] is False

    plugin = _publish_ready()
    assert _publish_one(plugin, name="!!!")[0] is False


def test_publish_row_host_ip_overrides() -> None:
    """Brief: host_ipv4/host_ipv6 replace the row addresses.

    Inputs:
      - None.
    Outputs:
      - None; asserts overridden addresses published.
    """

    plugin = _publish_ready()
    acc = _acc()
    endpoint = _ep(host_ipv4="10.9.8.7", host_ipv6="fd00::99")
    assert (
        plugin._publish_row(
            kind="client",
            row=_row(),
            site={"id": SITE_ID},
            endpoint=endpoint,
            ep_ttl=60,
            ep_suffix="",
            ep_label="udm",
            new_v4=acc["new_v4"],
            new_v6=acc["new_v6"],
            new_reverse=acc["new_reverse"],
            new_ttl_v4=acc["new_ttl_v4"],
            new_ttl_v6=acc["new_ttl_v6"],
            new_ttl_ptr=acc["new_ttl_ptr"],
            new_txt=acc["new_txt"],
            new_ttl_txt=acc["new_ttl_txt"],
            hosts_meta=acc["hosts_meta"],
        )
        is True
    )
    assert acc["new_v4"] == {"host1": ["10.9.8.7"]}
    assert acc["new_v6"] == {"host1": ["fd00::99"]}


def test_publish_row_invalid_override_ip_continues() -> None:
    """Brief: Unparsable override IPs are skipped without breaking publish.

    Inputs:
      - None.
    Outputs:
      - None; asserts published with empty reverse maps.
    """

    plugin = _publish_ready()
    acc = _acc()
    endpoint = _ep(host_ipv4="bad-ip", host_ipv6="bad-ip6")
    assert (
        plugin._publish_row(
            kind="client",
            row=_row(),
            site={"id": SITE_ID},
            endpoint=endpoint,
            ep_ttl=60,
            ep_suffix="",
            ep_label="udm",
            new_v4=acc["new_v4"],
            new_v6=acc["new_v6"],
            new_reverse=acc["new_reverse"],
            new_ttl_v4=acc["new_ttl_v4"],
            new_ttl_v6=acc["new_ttl_v6"],
            new_ttl_ptr=acc["new_ttl_ptr"],
            new_txt=acc["new_txt"],
            new_ttl_txt=acc["new_ttl_txt"],
            hosts_meta=acc["hosts_meta"],
        )
        is True
    )
    assert acc["new_v4"] == {"host1": ["bad-ip"]}
    assert acc["new_v6"] == {"host1": ["bad-ip6"]}
    assert acc["new_reverse"] == {}


def test_publish_row_dedupes_addresses() -> None:
    """Brief: Repeated publishes do not duplicate addresses or PTRs.

    Inputs:
      - None.
    Outputs:
      - None; asserts single entry after two publishes.
    """

    plugin = _publish_ready()
    acc = _acc()
    endpoint = _ep()
    site = {"id": SITE_ID, "name": "Default"}
    kwargs: dict[str, Any] = {
        "kind": "client",
        "row": _row(),
        "site": site,
        "endpoint": endpoint,
        "ep_ttl": 60,
        "ep_suffix": "",
        "ep_label": "udm",
        "new_v4": acc["new_v4"],
        "new_v6": acc["new_v6"],
        "new_reverse": acc["new_reverse"],
        "new_ttl_v4": acc["new_ttl_v4"],
        "new_ttl_v6": acc["new_ttl_v6"],
        "new_ttl_ptr": acc["new_ttl_ptr"],
        "new_txt": acc["new_txt"],
        "new_ttl_txt": acc["new_ttl_txt"],
        "hosts_meta": acc["hosts_meta"],
    }
    assert plugin._publish_row(**kwargs) is True
    assert plugin._publish_row(**kwargs) is True
    assert acc["new_v4"] == {"host1": [V4]}
    ptr = ipaddress.ip_address(V4).reverse_pointer
    assert sum(1 for k in acc["new_reverse"] if k == ptr) == 1
    assert len(acc["hosts_meta"]) == 2


def test_publish_row_discovery_owner() -> None:
    """Brief: Discovery mode also files the TXT line under _clients.

    Inputs:
      - None.
    Outputs:
      - None; asserts discovery owner populated.
    """

    plugin = _publish_ready()
    plugin._discovery = True
    published, acc = _publish_one(plugin)
    assert published is True
    disc = mod.discovery_owner("_clients", "")
    assert disc in acc["new_txt"]
    assert acc["new_ttl_txt"][disc] == 60


# ---------------------------------------------------------------------------
# list_paginated remaining break branches
# ---------------------------------------------------------------------------


def test_list_paginated_scalar_body(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A scalar body is neither dict nor list; stops immediately.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts empty output and one call.
    """

    client, sess = _make_client(monkeypatch, responses=[_FakeResp(body="oops")])
    assert client.list_paginated("sites") == []
    assert len(sess.calls) == 1


def test_list_paginated_data_not_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A non-list data field is treated as empty and stops.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts empty output.
    """

    client, sess = _make_client(
        monkeypatch,
        responses=[_FakeResp(body={"data": {"x": 1}, "count": 0, "totalCount": 0})],
    )
    assert client.list_paginated("sites") == []
    assert len(sess.calls) == 1


def test_list_paginated_offset_reaches_total(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: offset >= totalCount stops after one page.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts one call and the item.
    """

    client, sess = _make_client(
        monkeypatch,
        responses=[_FakeResp(body={"data": [{"a": 1}], "count": 1, "totalCount": 1})],
    )
    out = client.list_paginated("sites")
    assert out == [{"a": 1}]
    assert len(sess.calls) == 1


def test_list_paginated_short_page(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: count < page_limit stops pagination without totalCount.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts one call and both items.
    """

    client, sess = _make_client(
        monkeypatch,
        responses=[_FakeResp(body={"data": [{"a": 1}, {"b": 2}], "count": 2})],
    )
    out = client.list_paginated("sites")
    assert out == [{"a": 1}, {"b": 2}]
    assert len(sess.calls) == 1


def test_list_paginated_multipage(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Full pages continue until offset reaches totalCount.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts two calls and four items.
    """

    client, sess = _make_client(
        monkeypatch,
        responses=[
            _FakeResp(body={"data": [{"a": 1}, {"b": 2}], "count": 2, "totalCount": 4}),
            _FakeResp(body={"data": [{"c": 3}, {"d": 4}], "count": 2, "totalCount": 4}),
        ],
        page_limit=2,
    )
    out = client.list_paginated("sites")
    assert out == [{"a": 1}, {"b": 2}, {"c": 3}, {"d": 4}]
    assert len(sess.calls) == 2
    assert sess.calls[1]["params"]["offset"] == 2


# ---------------------------------------------------------------------------
# _reload_from_unifi
# ---------------------------------------------------------------------------


def _reload_ready(fake: Any, **cfg: Any) -> mod.UnifiHosts:
    """Brief: Publish-ready plugin wired to one fake client.

    Inputs:
      - fake: Fake API client returned by _get_client.
      - cfg: suffix/ttl/api_filter/discovery/ep overrides.
    Outputs:
      - UnifiHosts instance ready for _reload_from_unifi().
    """

    plugin = _publish_ready()
    plugin._site_ids = set()
    plugin._site_names = set()
    plugin._exclude_site_ids = set()
    plugin._exclude_site_names = set()
    plugin._suffix = str(cfg.get("suffix", ""))
    plugin._ttl = int(cfg.get("ttl", 60))
    plugin._api_filter = cfg.get("api_filter")
    plugin._discovery = bool(cfg.get("discovery", False))
    plugin._endpoints = [_ep(**(cfg.get("ep") or {}))]
    plugin._get_client = lambda ep: fake
    return plugin


def test_reload_no_endpoints() -> None:
    """Brief: No endpoints records the inventory failure condition.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty maps and failed condition.
    """

    plugin = _publish_ready()
    plugin._endpoints = []
    plugin._reload_from_unifi()
    assert plugin._forward_v4 == {}
    assert plugin._condition_failed_by_key["unifi-inventory"] is True


def test_reload_client_none() -> None:
    """Brief: A None client skips the endpoint without raising.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty maps and failed condition.
    """

    plugin = _publish_ready()
    plugin._endpoints = [_ep()]
    plugin._get_client = lambda ep: None
    plugin._reload_from_unifi()
    assert plugin._forward_v4 == {}
    assert plugin._condition_failed_by_key["unifi-inventory"] is True


def test_reload_sites_filtered_out() -> None:
    """Brief: Sites excluded by filters publish nothing but still load.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty maps, no client listing, failure condition.
    """

    fake = _FakeUnifi(sites=[SITE], clients=[_row()])
    plugin = _reload_ready(fake)
    plugin._site_ids = {"other-site"}
    plugin._reload_from_unifi()
    assert plugin._forward_v4 == {}
    assert plugin._condition_failed_by_key["no-hostname-ip-mappings"] is True
    assert not any(p.endswith("/clients") for _, p, _ in fake.calls)


def test_reload_site_without_id_skipped() -> None:
    """Brief: A site row missing its id is skipped entirely.

    Inputs:
      - None.
    Outputs:
      - None; asserts no client listing.
    """

    fake = _FakeUnifi(sites=[{"name": "NoID"}], clients=[_row()])
    plugin = _reload_ready(fake)
    plugin._reload_from_unifi()
    assert plugin._forward_v4 == {}
    assert not any(p.endswith("/clients") for _, p, _ in fake.calls)


def test_reload_happy_path() -> None:
    """Brief: Clients and devices publish into forward/TXT/meta maps.

    Inputs:
      - None.
    Outputs:
      - None; asserts maps, TXT count headers and condition recovery.
    """

    fake = _FakeUnifi(
        sites=[SITE],
        clients=[_row()],
        devices=[_row(name="sw-1", type="USW", state="ONLINE")],
    )
    plugin = _reload_ready(fake)
    plugin._reload_from_unifi()
    assert plugin._forward_v4 == {"host1": [V4], "sw-1": [V4]}
    assert plugin._ttl_v4["host1"] == 60
    assert plugin._aggregate_txt["host1"][0] == "hosts=1"
    kinds = [(m["kind"], m["name"]) for m in plugin._hosts_meta]
    assert kinds == [("client", "host1"), ("device", "sw-1")]
    assert plugin._condition_failed_by_key["unifi-inventory"] is False


def test_reload_ep_ttl_parse_failure() -> None:
    """Brief: An unparsable endpoint TTL falls back to the plugin TTL.

    Inputs:
      - None.
    Outputs:
      - None; asserts per-host TTL equals plugin _ttl.
    """

    fake = _FakeUnifi(sites=[SITE], clients=[_row()])
    plugin = _reload_ready(fake, ep={"ttl": "abc"})
    plugin._reload_from_unifi()
    assert plugin._ttl_v4["host1"] == 60


def test_reload_api_filter_extra() -> None:
    """Brief: A configured filter rides along on client/device listings.

    Inputs:
      - None.
    Outputs:
      - None; asserts extra_params recorded on both paths.
    """

    fake = _FakeUnifi(sites=[SITE], clients=[_row()])
    plugin = _reload_ready(fake, api_filter="f1")
    plugin._reload_from_unifi()
    assert ("list", f"sites/{SITE_ID}/clients", {"filter": "f1"}) in fake.calls
    assert ("list", f"sites/{SITE_ID}/devices", {"filter": "f1"}) in fake.calls


def test_reload_discovery_owners() -> None:
    """Brief: Discovery mode files site/client/host TXT owners with counts.

    Inputs:
      - None.
    Outputs:
      - None; asserts owner prefixes and TTLs.
    """

    fake = _FakeUnifi(sites=[SITE], clients=[_row()])
    plugin = _reload_ready(fake, discovery=True)
    plugin._reload_from_unifi()
    sites_owner = mod.discovery_owner("_sites", "")
    clients_owner = mod.discovery_owner("_clients", "")
    assert plugin._aggregate_txt[sites_owner][0] == "sites=1"
    assert "site=Default" in plugin._aggregate_txt[sites_owner][1]
    assert plugin._aggregate_txt[clients_owner][0] == "clients=1"
    assert plugin._aggregate_txt["host1"][0] == "hosts=1"
    assert plugin._ttl_txt[sites_owner] == 60
    assert plugin._ttl_txt[clients_owner] == 60


def test_reload_info_probe_failure_tolerated() -> None:
    """Brief: A failing info probe does not block inventory loading.

    Inputs:
      - None.
    Outputs:
      - None; asserts hosts still published.
    """

    fake = _FakeUnifi(sites=[SITE], clients=[_row()], info_raises=True)
    plugin = _reload_ready(fake)
    plugin._reload_from_unifi()
    assert plugin._forward_v4 == {"host1": [V4]}


def test_reload_list_raises_records_failure() -> None:
    """Brief: A listing exception records the all-endpoints-failed condition.

    Inputs:
      - None.
    Outputs:
      - None; asserts empty maps and failed condition.
    """

    class _BoomList(_FakeUnifi):
        def list_paginated(self, path: str, extra_params: Any = None) -> list[Any]:
            raise RuntimeError("boom")

    fake = _BoomList(sites=[SITE])
    plugin = _reload_ready(fake)
    plugin._reload_from_unifi()
    assert plugin._forward_v4 == {}
    assert plugin._condition_failed_by_key["unifi-inventory"] is True


# ---------------------------------------------------------------------------
# Admin UI / snapshot / shutdown
# ---------------------------------------------------------------------------


def test_admin_ui_descriptor_normal() -> None:
    """Brief: Descriptor exposes name, title, order, endpoint and layout.

    Inputs:
      - None.
    Outputs:
      - None; asserts descriptor fields.
    """

    plugin = _publish_ready()
    d = plugin.get_admin_ui_descriptor()
    assert d["name"] == plugin.name
    assert d["title"] == f"UniFi ({plugin.name})"
    assert d["order"] == 55
    assert d["kind"] == "unifi_hosts"
    assert d["endpoints"]["snapshot"] == f"/api/v1/plugins/{plugin.name}/unifi_hosts"
    assert [s["id"] for s in d["layout"]["sections"]] == [
        "summary",
        "endpoints",
        "hosts",
    ]


def test_admin_ui_descriptor_pages_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A raising get_admin_pages falls back to the default title.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts title still built.
    """

    plugin = _publish_ready()

    def _boom() -> Any:
        raise RuntimeError("pages boom")

    monkeypatch.setattr(plugin, "get_admin_pages", _boom)
    d = plugin.get_admin_ui_descriptor()
    assert d["title"] == f"UniFi ({plugin.name})"


def test_admin_ui_descriptor_empty_title_and_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Empty page title and plugin name yield the bare default.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts title "UniFi" and empty name.
    """

    plugin = _publish_ready()
    monkeypatch.setattr(plugin, "get_admin_pages", lambda: [SimpleNamespace(title="")])
    plugin.name = ""
    d = plugin.get_admin_ui_descriptor()
    assert d["title"] == "UniFi"
    assert d["name"] == ""


def test_http_snapshot_skips_non_dict_endpoints() -> None:
    """Brief: Snapshot skips junk endpoints and coerces interval/suffix.

    Inputs:
      - None.
    Outputs:
      - None; asserts endpoints view and summary counts.
    """

    plugin = _publish_ready()
    plugin._endpoints = [
        {"id": "e1", "url": "https://u", "interval": "30", "suffix": ".lab"},
        "junk",
        {"url": "https://v"},
    ]
    plugin._hosts_meta = [{"kind": "client", "name": "host1"}]
    plugin._suffix = ".lab"
    plugin._reload_interval = 30.0
    snap = plugin.get_http_snapshot()
    eps = snap["summary"]["endpoints"]
    assert len(eps) == 2
    assert eps[0]["interval"] == 30.0
    assert eps[0]["suffix"] == ".lab"
    assert eps[1]["interval"] == 0.0
    assert eps[1]["suffix"] is None
    assert snap["summary"]["total_hosts"] == 1
    assert snap["summary"]["total_clients"] == 1
    assert snap["summary"]["total_devices"] == 0
    assert snap["summary"]["suffix"] == ".lab"
    assert snap["hosts"] == [{"kind": "client", "name": "host1"}]


def test_shutdown_closes_clients() -> None:
    """Brief: shutdown closes every client and clears the cache.

    Inputs:
      - None.
    Outputs:
      - None; asserts closes and empty _clients.
    """

    plugin = _publish_ready()
    closed: list[str] = []

    class _C:
        def __init__(self, tag: str) -> None:
            self.tag = tag

        def close(self) -> None:
            closed.append(self.tag)

    plugin._clients = {"a": _C("a"), "b": _C("b")}
    plugin.shutdown()
    assert sorted(closed) == ["a", "b"]
    assert plugin._clients == {}


def test_shutdown_swallows_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: super.shutdown and client close failures are swallowed.

    Inputs:
      - monkeypatch: pytest monkeypatch fixture.
    Outputs:
      - None; asserts no raise and healthy client still closed.
    """

    plugin = _publish_ready()

    def _super_boom(self: Any) -> None:
        raise RuntimeError("super boom")

    monkeypatch.setattr(mod.DynamicHostsPlugin, "shutdown", _super_boom)
    good_closed: list[bool] = []

    class _Bad:
        def close(self) -> None:
            raise RuntimeError("close boom")

    class _Good:
        def close(self) -> None:
            good_closed.append(True)

    plugin._clients = {"a": _Bad(), "b": _Good()}
    plugin.shutdown()
    assert good_closed == [True]
    assert plugin._clients == {}
