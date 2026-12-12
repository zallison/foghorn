"""Brief: Gap-coverage tests for foghorn.plugins.resolve.proxmox_hosts.

Inputs:
  - None (uses fakes / monkeypatch; no network).

Outputs:
  - None; pytest assertions lifting module coverage past the 80% floor.
"""

from __future__ import annotations

import importlib
from typing import Any

import pytest

# RFC 5737 / 3849 documentation addresses (safe in tests).
V4 = "192.0.2.10"
V6 = "2001:db8::10"
V4B = "192.0.2.20"
V6B = "2001:db8::20"


def _mod() -> Any:
    """Brief: Import the proxmox_hosts module under test.

    Inputs:
      - None.
    Outputs:
      - The imported module.
    """

    return importlib.import_module("foghorn.plugins.resolve.proxmox_hosts")


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class _FakeResp:
    """Brief: Canned HTTP response for _PveClient session calls.

    Inputs:
      - body: JSON body returned by json().
      - error: When truthy, raise_for_status() raises.
    Outputs:
      - None; pytest doubles.
    """

    def __init__(self, body: Any = None, error: bool = False) -> None:
        self._body = body
        self._error = error

    def raise_for_status(self) -> None:
        """Brief: Raise when configured to simulate an HTTP error.

        Inputs:
          - None.
        Outputs:
          - None; raises RuntimeError when error is set.
        """

        if self._error:
            raise RuntimeError("http error")

    def json(self) -> Any:
        """Brief: Return the canned JSON body.

        Inputs:
          - None.
        Outputs:
          - The body value.
        """

        return self._body


class _FakeCookies:
    """Brief: Cookie jar double recording set() calls.

    Inputs:
      - None.
    Outputs:
      - None; test double.
    """

    def __init__(self) -> None:
        self.items: dict[str, str] = {}

    def set(self, name: str, value: str) -> None:
        """Brief: Record a cookie.

        Inputs:
          - name: Cookie name.
          - value: Cookie value.
        Outputs:
          - None.
        """

        self.items[name] = value


class _FakeSession:
    """Brief: requests.Session double for _PveClient.

    Inputs:
      - get_responses / post_responses: Queued _FakeResp objects.
    Outputs:
      - None; records calls for assertions.
    """

    def __init__(
        self,
        get_responses: list[_FakeResp] | None = None,
        post_responses: list[_FakeResp] | None = None,
    ) -> None:
        self.get_responses = list(get_responses or [])
        self.post_responses = list(post_responses or [])
        self.gets: list[tuple[str, dict[str, Any]]] = []
        self.posts: list[tuple[str, dict[str, Any]]] = []
        self.closed = False
        self.verify: Any = True
        self.cookies = _FakeCookies()

    def get(self, url: str, **kwargs: Any) -> _FakeResp:
        """Brief: Record a GET and pop a canned response.

        Inputs:
          - url: Request URL.
          - kwargs: Request kwargs.
        Outputs:
          - The next canned response (or an empty data envelope).
        """

        self.gets.append((url, kwargs))
        if self.get_responses:
            return self.get_responses.pop(0)
        return _FakeResp(body={"data": []})

    def post(self, url: str, **kwargs: Any) -> _FakeResp:
        """Brief: Record a POST and pop a canned response.

        Inputs:
          - url: Request URL.
          - kwargs: Request kwargs.
        Outputs:
          - The next canned response (or a ticket envelope).
        """

        self.posts.append((url, kwargs))
        if self.post_responses:
            return self.post_responses.pop(0)
        return _FakeResp(body={"data": {"ticket": "T", "CSRFPreventionToken": "C"}})

    def close(self) -> None:
        """Brief: Mark the session closed.

        Inputs:
          - None.
        Outputs:
          - None.
        """

        self.closed = True


class _RouteClient:
    """Brief: Route-based fake PVE client for reload tests.

    Inputs:
      - routes: path (or "path?type=x") -> payload.
      - raises: set of paths that raise on access.
    Outputs:
      - None; test double for _PveClient.
    """

    def __init__(
        self,
        routes: dict[str, Any] | None = None,
        raises: set[str] | None = None,
    ) -> None:
        self.routes = routes or {}
        self.raises = raises or set()
        self.calls: list[tuple[str, Any]] = []
        self.closed = False

    def get_json(self, path: str, params: Any = None) -> Any:
        """Brief: Return a canned payload or raise for configured paths.

        Inputs:
          - path: API path.
          - params: Optional query params.
        Outputs:
          - Canned payload (None when unrouted).
        """

        self.calls.append((path, params))
        if path in self.raises:
            raise RuntimeError(f"boom {path}")
        key = path
        if params:
            t = params.get("type")
            if t:
                key = f"{path}?type={t}"
        if key in self.routes:
            return self.routes[key]
        return self.routes.get(path)

    def close(self) -> None:
        """Brief: Mark closed.

        Inputs:
          - None.
        Outputs:
          - None.
        """

        self.closed = True


def _setup_plugin(monkeypatch: pytest.MonkeyPatch, **config: Any) -> Any:
    """Brief: Build a plugin and run setup without spawning a poller.

    Inputs:
      - monkeypatch: pytest fixture.
      - config: Plugin config kwargs.
    Outputs:
      - ProxmoxHosts with all setup attributes populated (no reload, no thread).
    """

    mod = _mod()
    config.setdefault("reload_interval_second", 0)
    plugin = mod.ProxmoxHosts(**config)
    monkeypatch.setattr(plugin, "_start_reload_loop", lambda **kw: None)
    monkeypatch.setattr(plugin, "_reload_from_proxmox", lambda: None)
    plugin.setup()
    return plugin


def _ep(**kw: Any) -> dict[str, Any]:
    """Brief: Normalized-ish endpoint dict for direct _reload_from_proxmox use.

    Inputs:
      - kw: Endpoint field overrides.
    Outputs:
      - Endpoint mapping with sane defaults.
    """

    base: dict[str, Any] = {
        "url": "https://pve.example:8006",
        "ttl": None,
        "suffix": "",
        "host_ipv4": None,
        "host_ipv6": None,
    }
    base.update(kw)
    return base


def _guest(**kw: Any) -> dict[str, Any]:
    """Brief: cluster/resources guest row with defaults.

    Inputs:
      - kw: Field overrides.
    Outputs:
      - Guest resource dict.
    """

    base: dict[str, Any] = {
        "node": "pve1",
        "vmid": 100,
        "name": "web",
        "type": "qemu",
        "status": "running",
        "template": 0,
    }
    base.update(kw)
    return base


# ---------------------------------------------------------------------------
# _PveClient: close / ticket auth / get_json
# ---------------------------------------------------------------------------


def test_pve_client_close_swallows_session_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: close() swallows a raising session.close().

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts no raise.
    """

    mod = _mod()

    class _BadSess:
        verify = True

        def close(self) -> None:
            raise RuntimeError("close boom")

    monkeypatch.setattr(mod, "get_sni_session", lambda sni: _BadSess())
    client = mod._PveClient(
        base_url="https://pve.example:8006",
        token_id="u@pve!t",
        token_secret="s",
        user=None,
        password=None,
        verify=True,
    )
    client.close()  # must not raise


def test_pve_client_ensure_ticket_token_shortcut() -> None:
    """Brief: Token auth skips ticket acquisition entirely.

    Inputs:
      - None.
    Outputs:
      - None; asserts no POST and no ticket.
    """

    mod = _mod()
    sess = _FakeSession()
    client = mod._PveClient(
        base_url="https://pve.example:8006",
        token_id="u@pve!t",
        token_secret="s",
        user=None,
        password=None,
        verify=True,
    )
    client._session = sess
    client._ensure_ticket()
    assert sess.posts == []
    assert client._ticket is None


def test_pve_client_ensure_ticket_requires_credentials() -> None:
    """Brief: Missing token and user/password raises RuntimeError.

    Inputs:
      - None.
    Outputs:
      - None; asserts RuntimeError.
    """

    mod = _mod()
    client = mod._PveClient(
        base_url="https://pve.example:8006",
        token_id=None,
        token_secret=None,
        user=None,
        password=None,
        verify=True,
    )
    with pytest.raises(RuntimeError):
        client._ensure_ticket()


def test_pve_client_ensure_ticket_post_and_cache() -> None:
    """Brief: Password auth POSTs a ticket, caches it, and sets cookies.

    Inputs:
      - None.
    Outputs:
      - None; asserts ticket/csrf/cookie and a single POST across calls.
    """

    mod = _mod()
    sess = _FakeSession(
        post_responses=[
            _FakeResp(body={"data": {"ticket": "T1", "CSRFPreventionToken": "C1"}})
        ]
    )
    client = mod._PveClient(
        base_url="https://pve.example:8006",
        token_id=None,
        token_secret=None,
        user="root@pam",
        password="pw",
        verify=True,
    )
    client._session = sess
    client._ensure_ticket()
    assert client._ticket == "T1"
    assert client._csrf == "C1"
    assert sess.cookies.items["PVEAuthCookie"] == "T1"
    assert len(sess.posts) == 1
    # Second call within expiry reuses the cached ticket.
    client._ensure_ticket()
    assert len(sess.posts) == 1


def test_pve_client_ensure_ticket_missing_ticket_raises() -> None:
    """Brief: A ticket response without a ticket field raises.

    Inputs:
      - None.
    Outputs:
      - None; asserts RuntimeError.
    """

    mod = _mod()
    sess = _FakeSession(post_responses=[_FakeResp(body={"data": {}})])
    client = mod._PveClient(
        base_url="https://pve.example:8006",
        token_id=None,
        token_secret=None,
        user="root@pam",
        password="pw",
        verify=True,
    )
    client._session = sess
    with pytest.raises(RuntimeError):
        client._ensure_ticket()


def test_pve_client_get_json_token_header(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Token auth sets the Authorization header and normalizes the path.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts URL and header, and api2/ passthrough.
    """

    mod = _mod()
    sess = _FakeSession(get_responses=[_FakeResp(body={"data": [{"a": 1}]})])
    client = mod._PveClient(
        base_url="https://pve.example:8006",
        token_id="u@pve!t",
        token_secret="s",
        user=None,
        password=None,
        verify=True,
    )
    client._session = sess
    out = client.get_json("cluster/resources")
    assert out == [{"a": 1}]
    url, kwargs = sess.gets[0]
    assert url.endswith("api2/json/cluster/resources")
    assert kwargs["headers"]["Authorization"] == "PVEAPIToken=u@pve!t=s"

    # A path already under api2/ is not double-prefixed.
    sess.gets.clear()
    client.get_json("api2/json/cluster/resources")
    url2, _ = sess.gets[0]
    assert url2.count("api2/") == 1


def test_pve_client_get_json_ticket_csrf_header() -> None:
    """Brief: Password auth obtains a ticket then sends the CSRF header.

    Inputs:
      - None.
    Outputs:
      - None; asserts the CSRF header is present on the GET.
    """

    mod = _mod()
    sess = _FakeSession(
        post_responses=[
            _FakeResp(body={"data": {"ticket": "T", "CSRFPreventionToken": "C"}})
        ],
        get_responses=[_FakeResp(body={"data": "ok"})],
    )
    client = mod._PveClient(
        base_url="https://pve.example:8006",
        token_id=None,
        token_secret=None,
        user="root@pam",
        password="pw",
        verify=True,
    )
    client._session = sess
    out = client.get_json("cluster/resources")
    assert out == "ok"
    _, kwargs = sess.gets[0]
    assert kwargs["headers"]["CSRFPreventionToken"] == "C"


def test_pve_client_get_json_raises_http_error() -> None:
    """Brief: A non-2xx response propagates from get_json.

    Inputs:
      - None.
    Outputs:
      - None; asserts RuntimeError.
    """

    mod = _mod()
    sess = _FakeSession(get_responses=[_FakeResp(error=True)])
    client = mod._PveClient(
        base_url="https://pve.example:8006",
        token_id="u@pve!t",
        token_secret="s",
        user=None,
        password=None,
        verify=True,
    )
    client._session = sess
    with pytest.raises(RuntimeError):
        client.get_json("cluster/resources")


# ---------------------------------------------------------------------------
# setup(): scalar coercion and type/status normalization
# ---------------------------------------------------------------------------


def test_setup_address_limit_and_workers_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Unparsable address_limit/max_workers fall back to 0 and 4.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts fallback values.
    """

    plugin = _setup_plugin(monkeypatch, address_limit="abc", max_workers="x")
    assert plugin._address_limit == 0
    assert plugin._max_workers == 4


def test_setup_status_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: status None/str/list/other normalize to an allowlist.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts each status allowlist.
    """

    assert _setup_plugin(monkeypatch)._status_allowlist == ["running"]
    assert _setup_plugin(monkeypatch, status="stopped")._status_allowlist == ["stopped"]
    assert _setup_plugin(monkeypatch, status=["a", "b"])._status_allowlist == ["a", "b"]
    # Non-str/list scalar is stringified.
    assert _setup_plugin(monkeypatch, status=5)._status_allowlist == ["5"]
    # Empty list falls back to running.
    assert _setup_plugin(monkeypatch, status=[])._status_allowlist == ["running"]


def test_setup_include_types_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: include_types aliases map to qemu/lxc; junk is dropped.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts normalized include_types.
    """

    assert _setup_plugin(monkeypatch, include_types="qemu")._include_types == ["qemu"]
    assert _setup_plugin(
        monkeypatch, include_types=["vm", "ct", "bogus"]
    )._include_types == [
        "qemu",
        "lxc",
    ]
    assert _setup_plugin(
        monkeypatch, include_types=["kvm", "container"]
    )._include_types == [
        "qemu",
        "lxc",
    ]
    # Unsupported scalar type drops to the default pair.
    assert _setup_plugin(monkeypatch, include_types=5)._include_types == ["qemu", "lxc"]


# ---------------------------------------------------------------------------
# setup(): endpoint normalization
# ---------------------------------------------------------------------------


def test_setup_endpoint_skips_and_scheme_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Non-mapping and url-less endpoints are skipped; scheme is added.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts a single normalized endpoint.
    """

    plugin = _setup_plugin(
        monkeypatch,
        endpoints=[
            "junk",
            {"token_id": "u", "token_secret": "s"},
            {"url": "pve.example:8006", "token_id": "u", "token_secret": "s"},
        ],
    )
    assert len(plugin._endpoints) == 1
    assert plugin._endpoints[0]["url"] == "https://pve.example:8006"


def test_setup_endpoint_secret_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: dict token_secret/password resolve via the secrets backend.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts resolved, failed and plain-string credentials.
    """

    import foghorn.plugins.secrets.resolve as secrets_resolve

    def fake_resolve(spec: Any, prefer: Any = None) -> str:
        if isinstance(spec, dict) and spec.get("boom"):
            raise RuntimeError("secret boom")
        return "resolved"

    monkeypatch.setattr(secrets_resolve, "resolve_secret_string", fake_resolve)

    plugin = _setup_plugin(
        monkeypatch,
        endpoints=[
            # token_secret dict resolves; password dict resolves.
            {
                "url": "https://a:8006",
                "token_id": "u",
                "token_secret": {"vault": "kv#t"},
                "password": {"vault": "kv#p"},
            },
            # password dict fails to resolve -> None; token auth keeps it.
            {
                "url": "https://b:8006",
                "token_id": "u",
                "token_secret": "s",
                "password": {"boom": True},
            },
            # plain-string password.
            {
                "url": "https://c:8006",
                "token_id": "u",
                "token_secret": "s",
                "password": "plain",
            },
            # No usable auth -> skipped.
            {"url": "https://d:8006"},
        ],
    )
    urls = [e["url"] for e in plugin._endpoints]
    assert urls == ["https://a:8006", "https://b:8006", "https://c:8006"]
    assert plugin._endpoints[0]["token_secret"] == "resolved"
    assert plugin._endpoints[0]["password"] == "resolved"
    assert plugin._endpoints[1]["password"] is None
    assert plugin._endpoints[2]["password"] == "plain"


def test_setup_endpoint_interval_and_host_ips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Interval parse fallback, clamp, and use_ipv4/ipv6 validation.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts per-endpoint interval and host IP overrides.
    """

    plugin = _setup_plugin(
        monkeypatch,
        reload_interval_second=300,
        endpoints=[
            # Unparsable interval -> inherit plugin-level 300.
            {
                "url": "https://a:8006",
                "token_id": "u",
                "token_secret": "s",
                "reload_interval_second": "abc",
            },
            # Negative interval clamps to 0.
            {
                "url": "https://b:8006",
                "token_id": "u",
                "token_secret": "s",
                "reload_interval_second": -5,
            },
            # Valid v4/v6 overrides plus wrong-version and invalid rejects.
            {
                "url": "https://c:8006",
                "token_id": "u",
                "token_secret": "s",
                "use_ipv4": V4,
                "use_ipv6": V6,
            },
            {
                "url": "https://d:8006",
                "token_id": "u",
                "token_secret": "s",
                "use_ipv4": V6,
                "use_ipv6": V4,
            },
            {
                "url": "https://e:8006",
                "token_id": "u",
                "token_secret": "s",
                "use_ipv4": "bad",
                "use_ipv6": "bad",
            },
        ],
    )
    eps = {e["url"]: e for e in plugin._endpoints}
    assert eps["https://a:8006"]["interval"] == 300.0
    assert eps["https://b:8006"]["interval"] == 0.0
    assert eps["https://c:8006"]["host_ipv4"] == V4
    assert eps["https://c:8006"]["host_ipv6"] == V6
    assert eps["https://d:8006"]["host_ipv4"] is None
    assert eps["https://d:8006"]["host_ipv6"] is None
    assert eps["https://e:8006"]["host_ipv4"] is None
    assert eps["https://e:8006"]["host_ipv6"] is None


def test_setup_endpoint_ttl_and_tls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: TTL validation and verify/tls_ca selection.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts ttl_override and verify values.
    """

    mod = _mod()
    monkeypatch.setattr(mod, "resolve_plugin_tls_path", lambda p: f"/resolved/{p}")
    plugin = _setup_plugin(
        monkeypatch,
        endpoints=[
            {"url": "https://a:8006", "token_id": "u", "token_secret": "s", "ttl": 120},
            {"url": "https://b:8006", "token_id": "u", "token_secret": "s", "ttl": -5},
            {
                "url": "https://c:8006",
                "token_id": "u",
                "token_secret": "s",
                "ttl": "abc",
            },
            {
                "url": "https://d:8006",
                "token_id": "u",
                "token_secret": "s",
                "tls_ca": "ca.pem",
            },
            {
                "url": "https://e:8006",
                "token_id": "u",
                "token_secret": "s",
                "verify_tls": False,
            },
        ],
    )
    eps = {e["url"]: e for e in plugin._endpoints}
    assert eps["https://a:8006"]["ttl"] == 120
    assert eps["https://b:8006"]["ttl"] is None
    assert eps["https://c:8006"]["ttl"] is None
    assert eps["https://d:8006"]["verify"] == "/resolved/ca.pem"
    assert eps["https://e:8006"]["verify"] is False


def test_setup_no_usable_endpoints_and_interval_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: All-endpoints-skipped warns; reload interval parse/negative fallbacks.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts empty endpoints and fallback reload intervals.
    """

    # No usable endpoints -> empty list, interval falls back to plugin level.
    plugin = _setup_plugin(monkeypatch, endpoints=["junk"], reload_interval_second=300)
    assert plugin._endpoints == []
    assert plugin._reload_interval == 300.0

    # Unparsable plugin-level interval -> 300.
    plugin2 = _setup_plugin(monkeypatch, endpoints=[], reload_interval_second="abc")
    assert plugin2._reload_interval == 300.0

    # Negative plugin-level interval clamps to 0.
    plugin3 = _setup_plugin(monkeypatch, endpoints=[], reload_interval_second=-5)
    assert plugin3._reload_interval == 0.0


# ---------------------------------------------------------------------------
# _extract_agent_ips / _extract_lxc_interface_ips / _extract_ipconfig_ips
# ---------------------------------------------------------------------------


def test_extract_agent_ips_skips_non_dicts_and_loops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Junk entries, loopback, disallowed interfaces and alias keys.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts filtered extraction.
    """

    mod = _mod()
    plugin = mod.ProxmoxHosts.__new__(mod.ProxmoxHosts)
    plugin._include_interfaces = []
    plugin._exclude_interfaces = []
    plugin._include_cidrs = []
    plugin._exclude_cidrs = []

    payload = {
        "result": [
            "junk",
            {"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1"}]},
            {"name": "lo.1", "ip-addresses": [{"ip-address": "127.0.0.2"}]},
            {"name": "eth0", "ip-addresses": "not-a-list"},
            {"name": "eth1", "ip-addresses": ["not-a-dict"]},
            {
                "name": "eth0",
                "ip_addresses": [
                    {"ip_address": V4, "ip-address-type": "ipv4"},
                    {"ip-address": "169.254.1.1", "ip-address-type": "ipv4"},
                ],
            },
        ]
    }
    v4, v6 = plugin._extract_agent_ips(payload)
    assert v4 == [V4]
    assert v6 == []

    # Non-list result -> empty.
    assert plugin._extract_agent_ips({"result": "x"}) == ([], [])


def test_extract_lxc_interface_ips_all_shapes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: LXC interfaces parse inet/inet6/nested payloads.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts extracted v4/v6.
    """

    mod = _mod()
    plugin = mod.ProxmoxHosts.__new__(mod.ProxmoxHosts)
    plugin._include_interfaces = []
    plugin._exclude_interfaces = []
    plugin._include_cidrs = []
    plugin._exclude_cidrs = []

    payload = {
        "data": [
            "junk",
            {"ifname": "lo", "inet": "127.0.0.1/8"},
            {"ifname": "eth0", "inet": f"{V4}/24"},
            {"name": "eth0", "inet": f"{V6}/64", "inet6": f"{V6}/64"},
            {
                "name": "eth1",
                "ip-addresses": [
                    {"ip-address": V4B, "ip-address-type": "ipv4"},
                ],
            },
            {"name": "eth2", "inet": "garbage", "inet6": "alsonot"},
        ]
    }
    v4, v6 = plugin._extract_lxc_interface_ips(payload)
    assert v4 == [V4, V4B]
    assert v6 == [V6]

    # Dict with "result" key.
    v4b, _ = plugin._extract_lxc_interface_ips(
        {"result": [{"name": "eth0", "inet": V4}]}
    )
    assert v4b == [V4]

    # Non-list, non-dict -> empty.
    assert plugin._extract_lxc_interface_ips("junk") == ([], [])


def test_extract_ipconfig_ips_skips_dhcp(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: ipconfigN parsing skips dhcp/manual and non-ipconfig keys.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts extracted static addresses.
    """

    mod = _mod()
    plugin = mod.ProxmoxHosts.__new__(mod.ProxmoxHosts)
    plugin._include_cidrs = []
    plugin._exclude_cidrs = []

    config = {
        "not-ipconfig": f"ipconfig0=ip={V4}",
        "ipconfig0": f"ip={V4}/24,gw=192.0.2.1",
        "ipconfig1": "ip=dhcp",
        "ipconfig2": "ip=manual",
        "ipconfig3": f"ip6={V6}/64,gw=fe80::1",
        "ipconfig4": "",
        "ipconfig5": "ip6=dhcpv6,ip6=auto",
    }
    v4, v6 = plugin._extract_ipconfig_ips(config)
    assert v4 == [V4]
    assert v6 == [V6]


# ---------------------------------------------------------------------------
# _resolve_guest_addresses
# ---------------------------------------------------------------------------


def test_resolve_guest_requires_node_and_vmid(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Missing node or vmid yields empty results.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts empty tuple.
    """

    mod = _mod()
    plugin = mod.ProxmoxHosts.__new__(mod.ProxmoxHosts)
    plugin._merge_addresses = False
    assert plugin._resolve_guest_addresses(_RouteClient(), {"vmid": 1}) == (
        [],
        [],
        None,
    )
    assert plugin._resolve_guest_addresses(_RouteClient(), {"node": "pve1"}) == (
        [],
        [],
        None,
    )


def test_resolve_guest_merge_agent_and_status(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: merge_addresses unions agent and status addresses.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts merged v4/v6 and agent hostname.
    """

    plugin = _bare_with_attrs(
        merge_addresses=True,
        use_guest_agent=True,
        include_interfaces=[],
        exclude_interfaces=[],
        include_cidrs=[],
        exclude_cidrs=[],
    )
    routes = {
        "nodes/pve1/qemu/100/agent/network-get-interfaces": _agent_payload(V4),
        "nodes/pve1/qemu/100/agent/get-host-name": {"result": {"host-name": "  web  "}},
        "nodes/pve1/qemu/100/status/current": {"ip": V4B, "agent-ip": V6},
    }
    client = _RouteClient(routes)
    v4, v6, hostname = plugin._resolve_guest_addresses(client, _guest())
    assert v4 == [V4, V4B]
    assert v6 == [V6]
    assert hostname == "web"


def test_resolve_guest_replace_mode_prefers_first_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Non-merge mode keeps the first complete source only.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts v4/v6 come from the agent alone.
    """

    plugin = _bare_with_attrs(
        merge_addresses=False,
        use_guest_agent=True,
        include_interfaces=[],
        exclude_interfaces=[],
        include_cidrs=[],
        exclude_cidrs=[],
    )
    routes = {
        "nodes/pve1/qemu/100/agent/network-get-interfaces": _agent_payload(V4),
        "nodes/pve1/qemu/100/agent/get-host-name": {"result": "rawhost"},
        "nodes/pve1/qemu/100/status/current": {"ip": V4B, "agent-ip": V6},
    }
    client = _RouteClient(routes)
    v4, v6, hostname = plugin._resolve_guest_addresses(client, _guest())
    assert v4 == [V4]
    assert v6 == [V6]
    assert hostname == "rawhost"


def test_resolve_guest_agent_fail_falls_to_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A raising agent endpoint falls through to status/current.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts status addresses win.
    """

    plugin = _bare_with_attrs(
        merge_addresses=False,
        use_guest_agent=True,
        include_interfaces=[],
        exclude_interfaces=[],
        include_cidrs=[],
        exclude_cidrs=[],
    )
    routes = {
        "nodes/pve1/qemu/100/status/current": {"ip": V4B},
        "nodes/pve1/qemu/100/config": {"ipconfig0": f"ip={V4B}/24"},
    }
    client = _RouteClient(
        routes, raises={"nodes/pve1/qemu/100/agent/network-get-interfaces"}
    )
    v4, v6, hostname = plugin._resolve_guest_addresses(client, _guest())
    assert v4 == [V4B]
    assert v6 == []
    assert hostname is None


def test_resolve_guest_lxc_interfaces_and_config_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: LXC guest uses interfaces then config ipconfig fallback.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts lxc interface address extraction.
    """

    plugin = _bare_with_attrs(
        merge_addresses=True,
        use_guest_agent=True,
        include_interfaces=[],
        exclude_interfaces=[],
        include_cidrs=[],
        exclude_cidrs=[],
    )
    routes = {
        "nodes/pve1/lxc/200/interfaces": [
            {"name": "eth0", "inet": f"{V4}/24"},
        ],
    }
    client = _RouteClient(routes)
    v4, _, _ = plugin._resolve_guest_addresses(
        client, _guest(vmid=200, type="lxc", name="ct")
    )
    assert v4 == [V4]

    # No interfaces anywhere -> config fallback supplies the address.
    routes2 = {
        "nodes/pve1/lxc/200/config": {"ipconfig0": f"ip={V4B}/24,gw=192.0.2.1"},
    }
    client2 = _RouteClient(routes2)
    v4b, _, _ = plugin._resolve_guest_addresses(
        client2, _guest(vmid=200, type="lxc", name="ct")
    )
    assert v4b == [V4B]


def test_resolve_guest_lxc_interfaces_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A raising lxc interfaces call is swallowed.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts no raise and empty output.
    """

    plugin = _bare_with_attrs(
        merge_addresses=True,
        use_guest_agent=False,
        include_interfaces=[],
        exclude_interfaces=[],
        include_cidrs=[],
        exclude_cidrs=[],
    )
    client = _RouteClient(raises={"nodes/pve1/lxc/200/interfaces"})
    v4, v6, hostname = plugin._resolve_guest_addresses(
        client, _guest(vmid=200, type="lxc", name="ct")
    )
    assert (v4, v6, hostname) == ([], [], None)


def _agent_payload(ipv4: str, ipv6: str | None = None) -> dict[str, Any]:
    """Brief: Build a guest-agent network-get-interfaces payload.

    Inputs:
      - ipv4: IPv4 address string on eth0.
      - ipv6: Optional IPv6 address string on eth0.
    Outputs:
      - dict matching the PVE agent response shape.
    """

    addrs = [
        {"ip-address": "127.0.0.1", "ip-address-type": "ipv4", "prefix": 8},
        {"ip-address": ipv4, "ip-address-type": "ipv4", "prefix": 24},
    ]
    if ipv6:
        addrs.append({"ip-address": ipv6, "ip-address-type": "ipv6", "prefix": 64})
    return {
        "result": [
            {"name": "lo", "ip-addresses": addrs[:1]},
            {"name": "eth0", "ip-addresses": addrs[1:]},
        ]
    }


def _bare_with_attrs(**attrs: Any) -> Any:
    """Brief: Build a bare ProxmoxHosts with only the given attributes.

    Inputs:
      - attrs: Attribute overrides (defaults set for safety).
    Outputs:
      - ProxmoxHosts instance (no setup run).
    """

    mod = _mod()
    plugin = mod.ProxmoxHosts.__new__(mod.ProxmoxHosts)
    defaults: dict[str, Any] = {
        "merge_addresses": True,
        "use_guest_agent": True,
        "include_interfaces": [],
        "exclude_interfaces": [],
        "include_cidrs": [],
        "exclude_cidrs": [],
        "publish_vmid": False,
        "publish_tags": False,
        "suffix": "pve.example",
        "publish_suffix": True,
    }
    defaults.update(attrs)
    for key, value in defaults.items():
        setattr(plugin, f"_{key}", value)
    return plugin


def test_names_for_guest_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Name assembly covers vmid, prefixes, agent labels and tags.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts the ordered candidate lists.
    """

    plugin = _bare_with_attrs(publish_vmid=False, publish_tags=False)
    guest = _guest(name="web", vmid=100, tags=["prod;web"])
    canonical, published = plugin._names_for_guest(guest, "", "pve.example")
    assert canonical == "web.pve.example"
    assert published == ["web.pve.example"]

    # publish_vmid adds vm<N> / ct<N> candidates.
    plugin_vmid = _bare_with_attrs(publish_vmid=True)
    _, published2 = plugin_vmid._names_for_guest(
        _guest(name="web", vmid=101), None, "pve.example"
    )
    assert "vm101.pve.example" in published2
    _, published2b = plugin_vmid._names_for_guest(
        _guest(name="ct", vmid=105, type="lxc"), None, "pve.example"
    )
    assert "ct105.pve.example" in published2b

    # Guest name empty -> vmid-only names (vm for qemu, ct for lxc).
    _, published3 = plugin._names_for_guest(
        _guest(name="", vmid=102), None, "pve.example"
    )
    assert published3 == ["vm102.pve.example"]
    _, published3b = plugin._names_for_guest(
        _guest(name="", vmid=103, type="lxc"), None, "pve.example"
    )
    assert published3b == ["ct103.pve.example"]

    # Agent hostname contributes an alternate label when valid.
    _, published4 = plugin._names_for_guest(
        _guest(name="web", vmid=104), "web-agent", "pve.example"
    )
    assert "web-agent.pve.example" in published4

    # Empty guest name falls back to the agent hostname.
    _, published4b = plugin._names_for_guest(
        _guest(name="", vmid=106), "agenthost", "pve.example"
    )
    assert published4b[0] == "agenthost.pve.example"

    # publish_tags appends tag-derived names (str and list forms).
    plugin_tags = _bare_with_attrs(publish_tags=True)
    _, published5 = plugin_tags._names_for_guest(
        _guest(name="web", vmid=107, tags="prod;web;"), None, "pve.example"
    )
    assert "prod.pve.example" in published5
    _, published6 = plugin_tags._names_for_guest(
        _guest(name="web", vmid=108, tags=["lab"]), None, "pve.example"
    )
    assert "lab.pve.example" in published6

    # No suffix -> bare labels.
    _, published7 = plugin._names_for_guest(_guest(name="web", vmid=109), None, "")
    assert published7 == ["web"]


# ---------------------------------------------------------------------------
# _get_client / _fetch_cluster_* / _reload_from_proxmox
# ---------------------------------------------------------------------------


def _cond_failed(plugin: Any, key: str) -> bool:
    """Brief: Read sticky condition state without requiring init.

    Inputs:
      - plugin: Plugin owner object.
      - key: Condition key.
    Outputs:
      - True when the condition is currently marked failed.
    """

    state = getattr(plugin, "_condition_failed_by_key", None) or {}
    return bool(state.get(key))


def _reload_plugin(monkeypatch: pytest.MonkeyPatch, **attrs: Any) -> Any:
    """Brief: Bare ProxmoxHosts with every attribute _reload_from_proxmox needs.

    Inputs:
      - monkeypatch: pytest fixture.
      - attrs: Attribute overrides.
    Outputs:
      - ProxmoxHosts instance ready for _reload_from_proxmox.
    """

    import threading

    mod = _mod()
    plugin = mod.ProxmoxHosts.__new__(mod.ProxmoxHosts)
    defaults: dict[str, Any] = {
        "_endpoints": [],
        "_clients": {},
        "_include_types": ["qemu", "lxc"],
        "_include_templates": False,
        "_status_allowlist": ["running"],
        "_max_workers": 2,
        "_merge_addresses": True,
        "_use_guest_agent": True,
        "_include_interfaces": [],
        "_exclude_interfaces": [],
        "_include_cidrs": [],
        "_exclude_cidrs": [],
        "_publish_vmid": False,
        "_publish_tags": False,
        "_discovery": False,
        "_ttl": 300,
        "_suffix": "pve.example",
        "_lock": threading.Lock(),
        "_forward_v4": {},
        "_forward_v6": {},
        "_reverse": {},
        "_ttl_v4": {},
        "_ttl_v6": {},
        "_ttl_ptr": {},
        "_aggregate_txt": {},
        "_ttl_txt": {},
        "_guests_meta": [],
    }
    defaults.update(attrs)
    for key, value in defaults.items():
        setattr(plugin, key, value)
    return plugin


def test_get_client_cache_and_construction_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: _get_client caches by url and returns None when construction fails.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts caching and failure paths.
    """

    mod = _mod()
    plugin = _reload_plugin(monkeypatch)
    endpoint = _ep(verify=True, token_id="u", token_secret="s")

    created: list[Any] = []

    def fake_client(**kwargs: Any) -> Any:
        created.append(kwargs)
        return object()

    monkeypatch.setattr(mod, "_PveClient", fake_client)
    first = plugin._get_client(endpoint)
    assert first is not None
    # Second call hits the cache; no second construction.
    second = plugin._get_client(endpoint)
    assert second is first
    assert len(created) == 1

    def boom(**kwargs: Any) -> Any:
        raise RuntimeError("client boom")

    monkeypatch.setattr(mod, "_PveClient", boom)
    other = _ep(url="https://other:8006")
    assert plugin._get_client(other) is None
    assert _cond_failed(plugin, "endpoint:https://other:8006")


def test_fetch_cluster_vms_non_list_and_junk(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: _fetch_cluster_vms drops non-list payloads and junk entries.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts filtered resource lists.
    """

    plugin = _reload_plugin(monkeypatch)

    class _C:
        def __init__(self, payload: Any) -> None:
            self.payload = payload

        def get_json(self, path: str, params: Any = None) -> Any:
            return self.payload

    assert plugin._fetch_cluster_vms(_C("junk")) == []
    assert plugin._fetch_cluster_vms(_C([{"a": 1}, "junk", 2])) == [{"a": 1}]


def test_fetch_cluster_nodes_exception_and_shapes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: _fetch_cluster_nodes swallows errors and filters junk.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts node lists per payload shape.
    """

    plugin = _reload_plugin(monkeypatch)

    class _C:
        def __init__(self, payload: Any, raises: bool = False) -> None:
            self.payload = payload
            self.raises = raises

        def get_json(self, path: str, params: Any = None) -> Any:
            if self.raises:
                raise RuntimeError("boom")
            return self.payload

    assert plugin._fetch_cluster_nodes(_C(None, raises=True)) == []
    assert plugin._fetch_cluster_nodes(_C({"data": []})) == []
    assert plugin._fetch_cluster_nodes(_C([{"node": "pve1"}, "junk"])) == [
        {"node": "pve1"}
    ]


def test_reload_no_endpoints_and_client_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Empty endpoints and client-None both leave maps untouched.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts empty maps and no cluster-reload condition failure.
    """

    plugin = _reload_plugin(monkeypatch)
    plugin._reload_from_proxmox()
    assert plugin._forward_v4 == {}
    assert not _cond_failed(plugin, "cluster-reload")

    # One endpoint whose client cannot be built: skipped without last_error.
    plugin2 = _reload_plugin(monkeypatch, _endpoints=[_ep()])
    monkeypatch.setattr(plugin2, "_get_client", lambda ep: None)
    plugin2._reload_from_proxmox()
    assert plugin2._forward_v4 == {}
    assert not _cond_failed(plugin2, "cluster-reload")


def test_reload_all_endpoints_fail_sets_condition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A listing failure records the cluster-reload condition.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts sticky failure and empty maps.
    """

    plugin = _reload_plugin(monkeypatch, _endpoints=[_ep()])
    client = _RouteClient(raises={"cluster/resources"})
    monkeypatch.setattr(plugin, "_get_client", lambda ep: client)
    plugin._reload_from_proxmox()
    assert plugin._forward_v4 == {}
    assert _cond_failed(plugin, "cluster-reload")


def test_reload_happy_path_maps_and_txt(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Reload builds A/AAAA/PTR/TXT maps from one endpoint.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts forward/reverse/txt maps and guest metadata.
    """

    guest = _guest()
    routes = {
        "cluster/resources?type=vm": [guest],
        "nodes/pve1/qemu/100/agent/network-get-interfaces": _agent_payload(V4, V6),
    }
    plugin = _reload_plugin(monkeypatch, _endpoints=[_ep()])
    client = _RouteClient(routes)
    monkeypatch.setattr(plugin, "_get_client", lambda ep: client)
    plugin._reload_from_proxmox()

    assert plugin._forward_v4 == {"web.pve.example": [V4]}
    assert plugin._forward_v6 == {"web.pve.example": [V6]}
    assert plugin._ttl_v4 == {"web.pve.example": 300}
    assert len(plugin._reverse) == 2
    assert set(plugin._reverse.values()) == {"web.pve.example"}
    txt = plugin._aggregate_txt["web.pve.example"]
    assert txt[0] == "records=1"
    assert "name=web type=qemu vmid=100 node=pve1 status=running" in txt[1]
    assert plugin._guests_meta[0]["name"] == "web"
    assert plugin._guests_meta[0]["ipv4"] == [V4]


def test_reload_filters_and_ttl_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Type/template/status filters plus endpoint TTL override.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts only the eligible guest is published.
    """

    routes = {
        "cluster/resources?type=vm": [
            _guest(vmid=1, type="lxc", name="ct-skip"),
            _guest(vmid=2, template=1, name="tpl-skip"),
            _guest(vmid=3, status="stopped", name="stopped-skip"),
            _guest(vmid=4, name="keep"),
        ],
        "nodes/pve1/qemu/4/agent/network-get-interfaces": _agent_payload(V4),
    }
    plugin = _reload_plugin(
        monkeypatch, _endpoints=[_ep(ttl=999)], _include_types=["qemu"]
    )
    client = _RouteClient(routes)
    monkeypatch.setattr(plugin, "_get_client", lambda ep: client)
    plugin._reload_from_proxmox()

    assert list(plugin._forward_v4) == ["keep.pve.example"]
    assert plugin._ttl_v4 == {"keep.pve.example": 999}
    assert [g["vmid"] for g in plugin._guests_meta] == [4]

    # Unparsable endpoint TTL falls back to the plugin-level TTL.
    plugin2 = _reload_plugin(
        monkeypatch, _endpoints=[_ep(ttl="abc")], _include_types=["qemu"]
    )
    monkeypatch.setattr(plugin2, "_get_client", lambda ep: client)
    plugin2._reload_from_proxmox()
    assert plugin2._ttl_v4 == {"keep.pve.example": 300}


def test_reload_host_ip_overrides_and_bad_ptr(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: host_ipv4/host_ipv6 replace resolved addresses; junk PTR skipped.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts override maps and reverse-map skip on invalid IP.
    """

    routes = {
        "cluster/resources?type=vm": [_guest()],
        "nodes/pve1/qemu/100/agent/network-get-interfaces": _agent_payload(V4, V6),
    }
    plugin = _reload_plugin(monkeypatch, _endpoints=[_ep(host_ipv4=V4B, host_ipv6=V6B)])
    client = _RouteClient(routes)
    monkeypatch.setattr(plugin, "_get_client", lambda ep: client)
    plugin._reload_from_proxmox()
    assert plugin._forward_v4 == {"web.pve.example": [V4B]}
    assert plugin._forward_v6 == {"web.pve.example": [V6B]}

    # Invalid host_ipv4 still forwards but cannot build a PTR record; the
    # agent-resolved IPv6 still does.
    plugin2 = _reload_plugin(monkeypatch, _endpoints=[_ep(host_ipv4="not-an-ip")])
    monkeypatch.setattr(plugin2, "_get_client", lambda ep: client)
    plugin2._reload_from_proxmox()
    assert plugin2._forward_v4 == {"web.pve.example": ["not-an-ip"]}
    assert len(plugin2._reverse) == 1
    assert set(plugin2._reverse.values()) == {"web.pve.example"}


def test_reload_skips_guests_without_ips_and_no_mappings_condition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Guests without any address are skipped; empty reload flags condition.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts empty maps and the no-guest-ip-mappings failure.
    """

    routes = {"cluster/resources?type=vm": [_guest()]}
    plugin = _reload_plugin(monkeypatch, _endpoints=[_ep()])
    client = _RouteClient(routes)
    monkeypatch.setattr(plugin, "_get_client", lambda ep: client)
    plugin._reload_from_proxmox()
    assert plugin._forward_v4 == {}
    assert plugin._guests_meta == []
    assert _cond_failed(plugin, "no-guest-ip-mappings")


def test_reload_worker_exception_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: A raising guest worker does not sink the whole reload.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts the surviving guest is published.
    """

    routes = {
        "cluster/resources?type=vm": [
            _guest(vmid=1, name="bad"),
            _guest(vmid=2, name="good"),
        ],
        "nodes/pve1/qemu/2/agent/network-get-interfaces": _agent_payload(V4),
    }
    plugin = _reload_plugin(monkeypatch, _endpoints=[_ep()])
    client = _RouteClient(routes)
    monkeypatch.setattr(plugin, "_get_client", lambda ep: client)

    real = plugin._resolve_guest_addresses

    def raiser(c: Any, g: dict[str, Any]) -> Any:
        if int(g["vmid"]) == 1:
            raise RuntimeError("worker boom")
        return real(c, g)

    monkeypatch.setattr(plugin, "_resolve_guest_addresses", raiser)
    plugin._reload_from_proxmox()
    assert list(plugin._forward_v4) == ["good.pve.example"]


def test_reload_discovery_owners_and_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: discovery adds _guests/_nodes TXT owners with count headers.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts discovery owners, count headers and node lines.
    """

    routes = {
        "cluster/resources?type=vm": [_guest()],
        "cluster/resources?type=node": [
            {"node": "pve1", "status": "online", "id": "pve1"},
            "junk",
        ],
        "nodes/pve1/qemu/100/agent/network-get-interfaces": _agent_payload(V4),
    }
    plugin = _reload_plugin(monkeypatch, _endpoints=[_ep()], _discovery=True)
    client = _RouteClient(routes)
    monkeypatch.setattr(plugin, "_get_client", lambda ep: client)
    plugin._reload_from_proxmox()

    guests_owner = "_guests.pve.example"
    nodes_owner = "_nodes.pve.example"
    assert guests_owner in plugin._aggregate_txt
    assert plugin._aggregate_txt[guests_owner][0] == "guests=1"
    assert nodes_owner in plugin._aggregate_txt
    assert plugin._aggregate_txt[nodes_owner][0] == "nodes=1"
    assert "node=pve1 status=online id=pve1" in plugin._aggregate_txt[nodes_owner][1]
    assert plugin._ttl_txt[guests_owner] == 300


def test_get_admin_pages_and_descriptor(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Admin page spec and UI descriptor shape.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts slug, title and snapshot URL.
    """

    plugin = _reload_plugin(monkeypatch)
    pages = plugin.get_admin_pages()
    assert len(pages) == 1
    assert pages[0].slug == "proxmox-hosts"
    assert pages[0].kind == "proxmox_hosts"

    descriptor = plugin.get_admin_ui_descriptor()
    assert descriptor["name"] == "proxmox"
    assert descriptor["title"] == "Proxmox (proxmox)"
    assert (
        descriptor["endpoints"]["snapshot"] == "/api/v1/plugins/proxmox/proxmox_hosts"
    )

    # Explicit plugin name flows into title and snapshot URL.
    plugin.name = "my-pve"
    descriptor2 = plugin.get_admin_ui_descriptor()
    assert descriptor2["title"] == "Proxmox (my-pve)"
    assert (
        descriptor2["endpoints"]["snapshot"] == "/api/v1/plugins/my-pve/proxmox_hosts"
    )

    # Empty name falls back to the plain title.
    plugin3 = _reload_plugin(monkeypatch)
    plugin3.name = ""
    assert plugin3.get_admin_ui_descriptor()["title"] == "Proxmox"


def test_get_http_snapshot_skips_junk_endpoints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Snapshot renders guests and endpoint views; junk endpoints skipped.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts summary and guest payloads.
    """

    plugin = _reload_plugin(
        monkeypatch,
        _guests_meta=[{"name": "web", "canonical": "web.pve.example"}],
        _endpoints=[
            "junk",
            None,
            {
                "url": "https://a:8006",
                "interval": 60.0,
                "suffix": "",
                "host_ipv4": None,
                "host_ipv6": None,
            },
        ],
        _reload_interval=300.0,
    )
    snap = plugin.get_http_snapshot()
    assert snap["summary"]["total_guests"] == 1
    assert len(snap["summary"]["endpoints"]) == 1
    ep_view = snap["summary"]["endpoints"][0]
    assert ep_view["url"] == "https://a:8006"
    assert ep_view["interval"] == 60.0
    # Empty endpoint suffix falls back to the plugin suffix.
    assert ep_view["suffix"] == "pve.example"
    assert snap["summary"]["reload_interval"] == 300.0
    assert snap["guests"][0]["name"] == "web"


# ---------------------------------------------------------------------------
# Final stragglers: config model, secret failure, extractor edges
# ---------------------------------------------------------------------------


def test_get_config_model() -> None:
    """Brief: get_config_model returns the Pydantic config class.

    Inputs:
      - None.
    Outputs:
      - None; asserts the class identity.
    """

    mod = _mod()
    assert mod.ProxmoxHosts.get_config_model() is mod.ProxmoxHostsConfig


def test_setup_token_secret_resolution_failure_skips_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A failing token_secret dict resolves to None and skips the endpoint.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts the endpoint is dropped for missing auth.
    """

    import foghorn.plugins.secrets.resolve as secrets_resolve

    def fake_resolve(spec: Any, prefer: Any = None) -> str:
        raise RuntimeError("secret boom")

    monkeypatch.setattr(secrets_resolve, "resolve_secret_string", fake_resolve)
    plugin = _setup_plugin(
        monkeypatch,
        endpoints=[
            {"url": "https://a:8006", "token_id": "u", "token_secret": {"boom": True}}
        ],
    )
    assert plugin._endpoints == []


def test_extract_lxc_interface_filter_and_nested_v6(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: include_interfaces filter and nested ipv6 entries in LXC payloads.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts filtered v4 and nested v6 extraction.
    """

    mod = _mod()
    plugin = mod.ProxmoxHosts.__new__(mod.ProxmoxHosts)
    plugin._include_interfaces = ["eth0"]
    plugin._exclude_interfaces = []
    plugin._include_cidrs = []
    plugin._exclude_cidrs = []

    payload = [
        # eth1 is not allowed by include_interfaces.
        {"name": "eth1", "inet": f"{V4B}/24"},
        # eth0 passes; nested ip-addresses contribute an ipv6.
        {
            "name": "eth0",
            "inet": f"{V4}/24",
            "ip-addresses": [
                {"ip-address": V6B, "ip-address-type": "ipv6", "prefix": 64},
            ],
        },
    ]
    v4, v6 = plugin._extract_lxc_interface_ips(payload)
    assert v4 == [V4]
    assert v6 == [V6B]


def test_resolve_guest_config_fallback_merge_and_replace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Config ipconfig fallback fills empty slots in both merge modes.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts merged c4/c6 and replaced empty lists.
    """

    routes = {
        "nodes/pve1/lxc/200/config": {
            "ipconfig0": f"ip={V4}/24,gw=192.0.2.1",
            "ipconfig1": f"ip6={V6}/64",
        },
    }

    # Merge mode: c4 and c6 both append.
    plugin_merge = _bare_with_attrs(merge_addresses=True, use_guest_agent=False)
    v4, v6, _ = plugin_merge._resolve_guest_addresses(
        _RouteClient(routes), _guest(vmid=200, type="lxc", name="ct")
    )
    assert v4 == [V4]
    assert v6 == [V6]

    # Replace mode: empty v4/v6 are filled from config.
    plugin_replace = _bare_with_attrs(merge_addresses=False, use_guest_agent=False)
    v4r, v6r, _ = plugin_replace._resolve_guest_addresses(
        _RouteClient(routes), _guest(vmid=200, type="lxc", name="ct")
    )
    assert v4r == [V4]
    assert v6r == [V6]


def test_resolve_guest_config_fallback_exception_swallowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A raising config endpoint is swallowed by the fallback guard.

    Inputs:
      - monkeypatch: pytest fixture.
    Outputs:
      - None; asserts empty results without raising.
    """

    plugin = _bare_with_attrs(merge_addresses=True, use_guest_agent=False)
    client = _RouteClient(raises={"nodes/pve1/lxc/200/config"})
    v4, v6, hostname = plugin._resolve_guest_addresses(
        client, _guest(vmid=200, type="lxc", name="ct")
    )
    assert (v4, v6, hostname) == ([], [], None)
