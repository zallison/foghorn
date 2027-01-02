"""Brief: Tests for foghorn.servers.webserver admin UI helpers and endpoints.

Inputs:
  - None

Outputs:
  - None (pytest assertions)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

try:  # FastAPI is an optional dependency
    from fastapi.testclient import TestClient
except ModuleNotFoundError:  # pragma: no cover - environment dependent
    TestClient = None
    pytest.skip(
        "fastapi not installed; skipping webserver admin UI tests",
        allow_module_level=True,
    )

from foghorn.servers.webserver import AdminPageSpec, create_app, start_webserver
from tests.helpers.webserver_test_cfg import (
    normalize_web_cfg_layout as _normalize_web_cfg_layout,
)


def _admin_ui_source_text(*relative_paths: str) -> str:
    """Brief: Load and join packaged multi-page admin UI source files.

    Inputs:
      - relative_paths: Paths under the resolved www_root (e.g. "js/api.js").
        When empty, loads the common multi-page shell and page scripts.

    Outputs:
      - str: Concatenated file contents separated by newlines. Missing paths
        are skipped so callers can assert only on files that exist.
    """

    from foghorn.servers import webserver as ws

    html_root = Path(ws.resolve_www_root({}))
    rels = relative_paths or (
        "index.html",
        "config.html",
        "plugins.html",
        "plugin.html",
        "query-log.html",
        "records.html",
        "top-lists.html",
        "js/api.js",
        "js/app.js",
        "js/dashboard.js",
        "js/query-log.js",
        "js/plugins.js",
        "js/config.js",
        "js/records.js",
        "js/top-lists.js",
        "js/charts.js",
        "styles.css",
        "tokens.css",
    )
    chunks: list[str] = []
    for rel in rels:
        candidate = html_root / rel
        if candidate.is_file():
            chunks.append(candidate.read_text(encoding="utf-8"))
    return "\n".join(chunks)


_create_app = create_app


def create_app(*args, **kwargs):  # type: ignore[no-redef]
    """Brief: Test wrapper that opts into historical HTTP feature gates."""

    if "config" in kwargs:
        kwargs["config"] = _normalize_web_cfg_layout(kwargs.get("config"))
    elif args:
        # create_app(stats, config, ...)
        args = list(args)
        if len(args) >= 2:
            args[1] = _normalize_web_cfg_layout(args[1])
        args = tuple(args)
    return _create_app(*args, **kwargs)


_start_webserver = start_webserver


def start_webserver(*args, **kwargs):  # type: ignore[no-redef]
    """Brief: Test wrapper that opts into historical HTTP feature gates."""

    if "config" in kwargs:
        kwargs["config"] = _normalize_web_cfg_layout(kwargs.get("config"))
    return _start_webserver(*args, **kwargs)


class _PluginWithPages:
    """Brief: Dummy plugin exposing get_admin_pages and get_admin_ui_descriptor.

    Inputs:
      - name: plugin instance name.

    Outputs:
      - Instances used for admin page/descriptor collection tests.
    """

    def __init__(self, name: str) -> None:
        self.name = name

    def get_admin_pages(self) -> list[AdminPageSpec]:
        return [
            AdminPageSpec(slug="summary", title="Summary", description="d1"),
            # Invalid (no slug/title) should be ignored.
            AdminPageSpec(slug="", title=""),
        ]

    def get_admin_ui_descriptor(self) -> dict[str, Any]:
        # Include instance name in title so normalisation strips it.
        return {
            "name": self.name,
            "title": f"Docker ({self.name})",
            "order": 10,
            "kind": "docker_hosts",
        }


class _EtcHostsPlugin:
    def __init__(self, name: str) -> None:
        self.name = name

    def get_http_snapshot(self) -> dict[str, Any]:  # pragma: no cover - via handler
        return {"plugin": self.name, "data": "ok"}


@pytest.fixture
def web_config(tmp_path: Path) -> dict[str, Any]:
    www_root = tmp_path / "html"
    www_root.mkdir()
    (www_root / "index.html").write_text("<html>ok</html>", encoding="utf-8")

    return {
        "server": {
            "http": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 0,
                "index": True,
            }
        },
        "www_root": str(www_root),
    }


@pytest.fixture
def web_app(web_config: dict[str, Any]) -> TestClient:
    plugins: list[object] = [
        _PluginWithPages("docker"),
        _EtcHostsPlugin("docker_hosts"),
        _EtcHostsPlugin("etc_hosts"),
        _EtcHostsPlugin("mdns"),
        _EtcHostsPlugin("zone_records"),
    ]
    app = create_app(
        stats=None,
        config=web_config,
        log_buffer=None,
        config_path=None,
        runtime_state=None,
        plugins=plugins,
    )
    # Attach www_root to app.state so static/index handlers can find it.
    app.state.www_root = web_config["www_root"]
    return TestClient(app, base_url="http://127.0.0.1")


def test_list_plugin_pages_and_detail(web_app: TestClient) -> None:
    resp = web_app.get("/api/v1/plugin_pages")
    assert resp.status_code == 200
    data = resp.json()
    pages = data["pages"]
    # Only valid pages should be present.
    assert any(p["slug"] == "summary" and p["title"] == "Summary" for p in pages)

    # Detail endpoint for existing page.
    resp2 = web_app.get("/api/v1/plugin_pages/docker/summary")
    assert resp2.status_code == 200
    page = resp2.json()["page"]
    assert page["slug"] == "summary"
    assert page["title"] == "Summary"

    # Unknown plugin/page -> 404.
    resp3 = web_app.get("/api/v1/plugin_pages/unknown/summary")
    assert resp3.status_code == 404


def test_plugin_doc_endpoint(web_app: TestClient) -> None:
    # The endpoint serves repo docs/plugins/resolve/<name>.md by bare name.
    resp = web_app.get("/api/v1/plugin_docs/proxmox_hosts")
    assert resp.status_code == 200
    data = resp.json()
    assert data["name"] == "proxmox_hosts"
    assert data["markdown"].startswith("# ")

    # Unknown name -> 404.
    resp2 = web_app.get("/api/v1/plugin_docs/no_such_doc_xyz")
    assert resp2.status_code == 404

    # Unsafe names (extra segment, traversal-ish) -> 404, never a read.
    resp3 = web_app.get("/api/v1/plugin_docs/no/such/doc")
    assert resp3.status_code == 404
    resp4 = web_app.get("/api/v1/plugin_docs/a.b")
    assert resp4.status_code == 404


def test_list_plugin_ui_descriptors_and_title_normalisation(
    web_app: TestClient,
) -> None:
    resp = web_app.get("/api/v1/plugins/ui")
    assert resp.status_code == 200
    items = resp.json()["items"]
    # Descriptor from _PluginWithPages should be present with normalised title.
    names = {it["name"] for it in items}
    assert "docker" in names
    titles = {it["title"] for it in items}
    # Base title "Docker" without suffix should appear at least once.
    assert any(t.startswith("Docker") for t in titles)


def test_cache_admin_pages_and_detail(
    monkeypatch: pytest.MonkeyPatch, web_config: dict[str, Any]
) -> None:
    """Brief: The global DNS cache surfaces its docs page via plugin_pages routes.

    Inputs:
      - monkeypatch/web_config fixtures; DNS_CACHE replaced with a real
        in-memory cache backend, then a descriptor-less backend.

    Outputs:
      - /api/v1/plugin_pages lists the cache page; the detail route serves it;
        /api/v1/plugin_docs/cache serves the Markdown doc; a backend without
        admin pages contributes nothing.
    """

    from foghorn.plugins.cache.in_memory_ttl import InMemoryTTLCache
    from foghorn.plugins.cache.none import NullCache
    from foghorn.plugins.resolve import base as plugin_base

    monkeypatch.setattr(plugin_base, "DNS_CACHE", InMemoryTTLCache(), raising=False)
    app = create_app(None, web_config, None, None, None, plugins=[])
    client = TestClient(app, base_url="http://127.0.0.1")

    resp = client.get("/api/v1/plugin_pages")
    assert resp.status_code == 200
    pages = resp.json()["pages"]
    assert any(
        p["plugin"] == "cache" and p["slug"] == "cache" and p["kind"] == "cache" for p in pages
    )

    detail = client.get("/api/v1/plugin_pages/cache/cache")
    assert detail.status_code == 200
    page = detail.json()["page"]
    assert page["plugin"] == "cache"
    assert page["title"] == "DNS Cache"
    assert page["kind"] == "cache"

    doc = client.get("/api/v1/plugin_docs/cache")
    assert doc.status_code == 200
    assert doc.json()["markdown"].startswith("# DNS cache")

    # A backend without admin pages contributes no pages.
    monkeypatch.setattr(plugin_base, "DNS_CACHE", NullCache(), raising=False)
    resp2 = client.get("/api/v1/plugin_pages")
    assert resp2.status_code == 200
    assert not any(p["plugin"] == "cache" for p in resp2.json()["pages"])


def test_cache_snapshot_404_and_success(
    monkeypatch: pytest.MonkeyPatch, web_config: dict[str, Any]
) -> None:
    from foghorn.plugins.resolve import base as plugin_base

    # First, ensure 404 when DNS_CACHE is missing or lacks helper.
    monkeypatch.setattr(plugin_base, "DNS_CACHE", None, raising=False)
    app_404 = create_app(None, web_config, None, None, None, plugins=[])
    client_404 = TestClient(app_404, base_url="http://127.0.0.1")
    r404 = client_404.get("/api/v1/cache")
    assert r404.status_code == 404

    # Then provide a cache with get_http_snapshot.
    class DummyCache:
        def __init__(self) -> None:
            self.name = "dummy_cache"

        def get_http_snapshot(self) -> dict[str, Any]:  # pragma: no cover - via handler
            return {"ok": True}

    monkeypatch.setattr(plugin_base, "DNS_CACHE", DummyCache(), raising=False)
    app_ok = create_app(None, web_config, None, None, None, plugins=[])
    client_ok = TestClient(app_ok, base_url="http://127.0.0.1")
    r_ok = client_ok.get("/api/v1/cache")
    assert r_ok.status_code == 200
    payload = r_ok.json()
    assert payload["cache"] == "dummy_cache"
    assert payload["data"]["ok"] is True


def test_plugin_specific_snapshot_endpoints(web_app: TestClient) -> None:
    # Generic snapshot endpoint
    r_snapshot = web_app.get("/api/v1/plugins/docker_hosts/snapshot")
    assert r_snapshot.status_code == 200
    assert r_snapshot.json()["plugin"] == "docker_hosts"
    # DockerHosts snapshot
    r_docker = web_app.get("/api/v1/plugins/docker_hosts/docker_hosts")
    assert r_docker.status_code == 200
    assert r_docker.json()["plugin"] == "docker_hosts"

    # EtcHosts snapshot
    r_etc = web_app.get("/api/v1/plugins/etc_hosts/etc_hosts")
    assert r_etc.status_code == 200
    assert r_etc.json()["plugin"] == "etc_hosts"

    # Mdns snapshot
    r_mdns = web_app.get("/api/v1/plugins/mdns/mdns")
    assert r_mdns.status_code == 200
    assert r_mdns.json()["plugin"] == "mdns"
    # ZoneRecords compatibility alias snapshot
    r_zone_records = web_app.get("/api/v1/plugins/zone_records/zone_records")
    assert r_zone_records.status_code == 200
    assert r_zone_records.json()["plugin"] == "zone_records"

    # Unknown plugin -> 404
    r_unknown = web_app.get("/api/v1/plugins/unknown/snapshot")
    assert r_unknown.status_code == 404


def test_index_and_static_www_serving(tmp_path: Path, web_config: dict[str, Any]) -> None:
    # Ensure index.html exists in www_root from fixture.
    app = create_app(None, web_config, None, None, None, plugins=[])
    app.state.www_root = web_config["www_root"]
    client = TestClient(app, base_url="http://127.0.0.1")

    r_index = client.get("/")
    assert r_index.status_code == 200
    assert "ok" in r_index.text

    # Static file path under html/.
    www_root = Path(web_config["www_root"])
    sub = www_root / "css"
    sub.mkdir()
    (sub / "file.txt").write_text("hello", encoding="utf-8")

    r_static = client.get("/css/file.txt")
    assert r_static.status_code == 200
    assert r_static.text == "hello"

    # Path traversal outside root must return 404.
    r_traverse = client.get("/../secret.txt")
    assert r_traverse.status_code == 404


def test_admin_index_html_includes_ede_tooltips_and_section_title() -> None:
    """Brief: Multi-page admin UI exposes EDE tooltips, section title, and drilldown.

    Inputs:
      - None; reads packaged html/js assets resolved via resolve_www_root.

    Outputs:
      - Asserts dashboard.js defines STATS_TOOLTIPS ede_* entries and an
        "Extended DNS Errors (EDE)" section, that EDE rows open the query log
        with an ede_code filter, and that query-log.js renders plain source
        labels (upstream stays "upstream") and exposes the ede_code filter
        control.
    """

    text = _admin_ui_source_text(
        "index.html",
        "js/dashboard.js",
        "js/query-log.js",
        "js/app.js",
        "js/api.js",
    )

    # Section header used by the dashboard when rendering per-EDE totals.
    assert "Extended DNS Errors (EDE)" in text

    # STATS_TOOLTIPS entries for common EDE codes must be present so the UI can
    # surface helpful hover text for per-code counters.
    for key in ["ede_0", "ede_6", "ede_14", "ede_15", "ede_23"]:
        assert f"{key}:" in text

    # Query-log filter control for EDE codes and the EDE drilldown wiring.
    assert "query-log-filter-ede-code" in text
    assert "openQueryLogWithFilters({ ede_code: edeCodeValue });" in text

    # Query-log source labels render plain normalized text; upstream rows stay
    # "upstream" because the upstream identity is already recorded on the row
    # (upstream_id column, upstream/upstream_url in result).
    assert "normalizeQueryLogSourceDisplayWithUpstream" not in text
    assert "upstreamBits" not in text


def test_admin_index_html_persists_paged_table_search_and_sort_state() -> None:
    """Brief: Multi-page admin UI paged plugin tables support search and sort.

    Inputs:
      - None; reads packaged js/plugins.js (and related shell scripts).

    Outputs:
      - Asserts the plugins page builds paged table queries with page_size,
        search, sort_key, and sort_dir; wires search input and sortable headers;
        and keeps per-table interaction state across reloads.
    """

    text = _admin_ui_source_text("js/plugins.js", "js/app.js", "plugins.html")

    # Paged table query construction for plugin descriptor tables.
    assert "function tableQuery(" in text or "tableQuery(" in text
    assert "page_size" in text
    assert "sort_key" in text
    assert "sort_dir" in text
    assert (
        'params.set("search"' in text
        or "params.set('search'" in text
        or 'p.set("search"' in text
        or "search=" in text
    )

    # Search input and sort header wiring for paged plugin tables.
    assert "wirePagedTable" in text or "data-sortkey" in text
    assert "search" in text
    assert "sort_key" in text and "sort_dir" in text

    # Interaction state retained on the table object (search + sort).
    assert "state.search" in text or "search:" in text
    assert "sort_key:" in text or "sortKey" in text or "sort_key" in text
    assert "sort_dir:" in text or "sortDir" in text or "sort_dir" in text


def test_admin_index_html_sends_stored_api_token_on_fetches() -> None:
    """Brief: Multi-page admin UI authenticates API calls with stored credentials.

    Inputs:
      - None; reads packaged js/api.js, js/app.js, and js/config.js.

    Outputs:
      - Asserts sessionStorage token helpers (with localStorage migrate),
        401 prompt/retry via apiFetch, Authorization bearer wiring, the
        topbar credentials control, and config-save posts go through FH.api.
    """

    text = _admin_ui_source_text(
        "js/api.js",
        "js/app.js",
        "js/config.js",
        "index.html",
    )

    assert (
        'API_TOKEN_STORAGE_KEY = "foghorn-api-token"' in text
        or "API_TOKEN_STORAGE_KEY = 'foghorn-api-token'" in text
    )
    assert "function getStoredToken()" in text
    assert "function setStoredToken(token)" in text
    assert "function promptForToken(reason)" in text
    assert "function buildInit(init)" in text
    assert "function apiFetch(path, init, allowPrompt)" in text
    assert "sessionStorage.getItem(API_TOKEN_STORAGE_KEY)" in text
    assert "sessionStorage.setItem(API_TOKEN_STORAGE_KEY" in text
    assert "localStorage.removeItem(API_TOKEN_STORAGE_KEY)" in text
    assert (
        'headers.set("Authorization", "Bearer " + token)' in text
        or "headers.set('Authorization', 'Bearer ' + token)" in text
    )
    assert "resp.status !== 401 || !allowPrompt" in text
    assert "return fetch(path, buildInit(init));" in text
    assert 'id="fh-token"' in text
    assert "/api/v1/config/save" in text
    assert "FH.api.post" in text


def test_admin_multipage_shell_and_assets_are_packaged() -> None:
    """Brief: Packaged admin UI ships the multi-page shell and shared assets.

    Inputs:
      - None; reads www_root via resolve_www_root.

    Outputs:
      - Asserts each multi-page HTML entrypoint exists, loads the shared
        tokens/styles/api/app scripts, and that core page scripts and CSS
        assets are present under www_root.
    """

    from foghorn.servers import webserver as ws

    html_root = Path(ws.resolve_www_root({}))
    pages = [
        "index.html",
        "config.html",
        "plugins.html",
        "plugin.html",
        "query-log.html",
        "records.html",
        "top-lists.html",
    ]
    for name in pages:
        path = html_root / name
        assert path.is_file(), name
        body = path.read_text(encoding="utf-8")
        assert 'href="./tokens.css"' in body or "href='./tokens.css'" in body
        assert 'href="./styles.css"' in body or "href='./styles.css'" in body
        assert 'src="./js/api.js"' in body
        assert 'src="./js/app.js"' in body
        assert 'data-page="' in body

    for rel in (
        "js/dashboard.js",
        "js/query-log.js",
        "js/plugins.js",
        "js/config.js",
        "js/records.js",
        "js/top-lists.js",
        "js/charts.js",
        "styles.css",
        "tokens.css",
        "assets/favicon.ico",
        "assets/foghorn-mark.png",
    ):
        assert (html_root / rel).is_file(), rel

    # Shared shell nav covers the multi-page surface.
    app_js = (html_root / "js/app.js").read_text(encoding="utf-8")
    for href in (
        "index.html",
        "top-lists.html",
        "query-log.html",
        "config.html",
        "records.html",
        "plugins.html",
        "plugin.html",
    ):
        assert href in app_js


def test_admin_multipage_feature_surface_is_wired() -> None:
    """Brief: Core multi-page feature entry points remain wired in shipped JS.

    Inputs:
      - None; reads packaged page scripts under www_root.

    Outputs:
      - Asserts dashboard, query-log, plugins, config, records, and top-lists
        scripts still call the admin API endpoints and shell hooks they need.
    """

    text = _admin_ui_source_text()

    # Dashboard live data + EDE panel.
    assert "/api/v1/stats" in text
    assert "/api/v1/upstream_status" in text
    assert "Extended DNS Errors (EDE)" in text

    # Query log filters + maintenance.
    assert "/api/v1/query_log" in text
    assert "ede_code" in text
    assert "/api/v1/admin/query_log/clear" in text

    # Plugins registry + paged tables.
    assert "/api/v1/plugins/ui" in text
    assert "page_size" in text
    assert "sort_key" in text

    # Config editor mutations.
    assert "/api/v1/config" in text
    assert "/api/v1/config/save" in text

    # Records admin actions + top lists.
    assert "/api/v1/admin/records/" in text or "/api/v1/admin/records" in text
    assert "/api/v1/stats" in text  # top lists also use stats
    assert "top-lists.html" in text

    # Auth shell control.
    assert 'id="fh-token"' in text
    assert "function apiFetch(path, init, allowPrompt)" in text
