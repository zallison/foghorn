"""Brief: Coverage gap tests for foghorn.plugins.resolve.kubernetes_hosts.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import base64
import os

import pytest

from foghorn.plugins.resolve import kubernetes_hosts as kh


def test_read_text_file_variants(tmp_path) -> None:
    """Brief: _read_text_file handles None, missing and readable paths.

    Inputs:
      - tmp_path: Fixture dir with one text file.

    Outputs:
      - None; asserts stripped content and None fallbacks.
    """

    assert kh._read_text_file(None) is None
    assert kh._read_text_file("") is None
    assert kh._read_text_file(str(tmp_path / "missing.txt")) is None

    good = tmp_path / "good.txt"
    good.write_text("  hello\n", encoding="utf-8")
    assert kh._read_text_file(str(good)) == "hello"


def test_write_temp_pem_roundtrip_and_failure(tmp_path, monkeypatch) -> None:
    """Brief: _write_temp_pem decodes PEM data and swallows bad input.

    Inputs:
      - None; uses base64-encoded fixture content.

    Outputs:
      - None; asserts written file contents and None on decode failure.
    """

    pem = "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n"
    path = kh._write_temp_pem(
        base64.b64encode(pem.encode("utf-8")).decode("ascii"),
        prefix="foghorn-test-",
        suffix=".crt",
    )
    assert path is not None
    try:
        with open(path, encoding="utf-8") as fh:
            assert fh.read() == pem
    finally:
        os.remove(path)

    assert kh._write_temp_pem("A", prefix="x", suffix=".crt") is None


def test_parse_kubeconfig_paths_and_fallbacks(tmp_path) -> None:
    """Brief: _parse_kubeconfig covers paths, data temps and odd shapes.

    Inputs:
      - tmp_path: Fixture dir for kubeconfig YAML files.

    Outputs:
      - None; asserts parsed hint dicts and empty results for bad docs.
    """

    # Full path-style kubeconfig with tokenFile and client paths.
    kc_a = tmp_path / "kc-a.yaml"
    kc_a.write_text(
        """current-context: prod
contexts:
- name: prod
  context:
    cluster: c1
    user: u1
clusters:
- name: c1
  cluster:
    server: https://k8s.example.com:6443/
    certificate-authority: /etc/ca.crt
users:
- name: u1
  user:
    tokenFile: /var/run/token
    client-certificate: /etc/client.crt
    client-key: /etc/client.key
""",
        encoding="utf-8",
    )
    hints = kh._parse_kubeconfig(str(kc_a))
    assert hints["api_server"] == "https://k8s.example.com:6443"
    assert hints["ca_cert"] == "/etc/ca.crt"
    assert hints["token_file"] == "/var/run/token"
    assert "token" not in hints
    assert hints["client_cert"] == "/etc/client.crt"
    assert hints["client_key"] == "/etc/client.key"

    # No current-context: fall back to the first context; inline CA data.
    ca_b64 = base64.b64encode(b"fake-ca-pem").decode("ascii")
    kc_b = tmp_path / "kc-b.yaml"
    kc_b.write_text(
        "\n".join(
            [
                "contexts:",
                "- name: only",
                "  context:",
                "    cluster: c1",
                "    user: u1",
                "clusters:",
                "- name: c1",
                "  cluster:",
                "    server: https://b.example",
                "    certificate-authority-data: " + ca_b64,
                "users:",
                "- name: u1",
                "  user: {}",
            ]
        ),
        encoding="utf-8",
    )
    hints_b = kh._parse_kubeconfig(str(kc_b))
    assert hints_b["api_server"] == "https://b.example"
    assert hints_b["ca_cert"].endswith(".crt")
    try:
        assert "_temp_files" in hints_b
        os.remove(hints_b["ca_cert"])
    finally:
        for tmp in hints_b.get("_temp_files", []):
            if os.path.exists(tmp):
                os.remove(tmp)

    # Non-dict YAML document.
    kc_c = tmp_path / "kc-c.yaml"
    kc_c.write_text("- a\n- b\n", encoding="utf-8")
    assert kh._parse_kubeconfig(str(kc_c)) == {}

    # No contexts at all.
    kc_d = tmp_path / "kc-d.yaml"
    kc_d.write_text("current-context: x\ncontexts: []\n", encoding="utf-8")
    assert kh._parse_kubeconfig(str(kc_d)) == {}

    # Non-dict cluster/user payloads coerce to empty mappings.
    kc_e = tmp_path / "kc-e.yaml"
    kc_e.write_text(
        """current-context: c
contexts:
- name: c
  context:
    cluster: badcluster
    user: baduser
clusters:
- name: badcluster
  cluster: stringvalue
users:
- name: baduser
  user: 42
""",
        encoding="utf-8",
    )
    assert kh._parse_kubeconfig(str(kc_e)) == {}


def test_coerce_config_typed_and_invalid() -> None:
    """Brief: _coerce_config passes typed config through and recovers.

    Inputs:
      - None; sets plugin.config to typed, invalid and plain values.

    Outputs:
      - None; asserts identity return and defaults on validation failure.
    """

    plugin = kh.KubernetesHosts(name="k8s")

    typed = kh.KubernetesHostsConfig()
    plugin.config = typed
    assert plugin._coerce_config() is typed

    plugin.config = {"ttl": "not-an-int"}
    result = plugin._coerce_config()
    assert isinstance(result, kh.KubernetesHostsConfig)
    assert result.ttl == kh.KubernetesHostsConfig.model_fields["ttl"].default

    plugin.config = {"suffix": "cluster.local"}
    assert plugin._coerce_config().suffix == "cluster.local"


def test_effective_endpoints_explicit_list() -> None:
    """Brief: _effective_endpoints returns configured endpoints verbatim.

    Inputs:
      - None; sets _typed with an explicit endpoint list.

    Outputs:
      - None; asserts the configured endpoint is returned unchanged.
    """

    plugin = kh.KubernetesHosts(name="k8s")
    ep = kh.KubernetesEndpointConfig(api_server="https://explicit.example")
    plugin._typed = kh.KubernetesHostsConfig(endpoints=[ep])
    assert plugin._effective_endpoints() == [ep]


def test_shutdown_resources_removes_temp_files(tmp_path) -> None:
    """Brief: _shutdown_resources deletes existing temp PEM files only.

    Inputs:
      - tmp_path: Fixture dir with one real temp file.

    Outputs:
      - None; asserts the file is gone and bad entries are ignored.
    """

    plugin = kh.KubernetesHosts(name="k8s")
    real = tmp_path / "ca.crt"
    real.write_text("cert", encoding="utf-8")
    plugin._temp_ca_files = [
        str(real),
        str(tmp_path / "missing.crt"),
        None,
        "",
    ]
    plugin._shutdown_resources()
    assert not real.exists()


def test_resolve_connection_in_cluster(tmp_path, monkeypatch) -> None:
    """Brief: In-cluster endpoints read service-account token and CA files.

    Inputs:
      - tmp_path: Fixture dir with token and CA files.
      - monkeypatch: Points the in-cluster constants at the fixtures.

    Outputs:
      - None; asserts api_server, token, verify path and auth header.
    """

    plugin = kh.KubernetesHosts(name="k8s")
    token_file = tmp_path / "token"
    token_file.write_text("abc123", encoding="utf-8")
    ca_file = tmp_path / "ca.crt"
    ca_file.write_text("fake-ca", encoding="utf-8")
    monkeypatch.setattr(kh, "_IN_CLUSTER_API", "https://kubernetes.default.svc")
    monkeypatch.setattr(kh, "_IN_CLUSTER_TOKEN", str(token_file))
    monkeypatch.setattr(kh, "_IN_CLUSTER_CA", str(ca_file))
    monkeypatch.setattr(kh, "resolve_plugin_tls_path", lambda path: path)

    conn = plugin._resolve_connection(kh.KubernetesEndpointConfig(in_cluster=True))

    assert conn["api_server"] == "https://kubernetes.default.svc"
    assert conn["token"] == "abc123"
    assert conn["verify"] == str(ca_file)
    assert conn["headers"]["Authorization"] == "Bearer abc123"


def test_resolve_connection_kubeconfig_default_scan(tmp_path, monkeypatch) -> None:
    """Brief: An empty kubeconfig falls back to the default path scan.

    Inputs:
      - tmp_path: Fixture dir with kubeconfig and token files.
      - monkeypatch: Narrows _DEFAULT_KUBECONFIG_PATHS to the fixture.

    Outputs:
      - None; asserts hints drive api_server, token and tls_verify.
    """

    plugin = kh.KubernetesHosts(name="k8s")
    plugin._temp_ca_files = []
    token_file = tmp_path / "token"
    token_file.write_text("tok123", encoding="utf-8")
    kc = tmp_path / "kc.yaml"
    kc.write_text(
        "\n".join(
            [
                "current-context: ctx",
                "contexts:",
                "- name: ctx",
                "  context:",
                "    cluster: c1",
                "    user: u1",
                "clusters:",
                "- name: c1",
                "  cluster:",
                "    server: https://kc.example",
                "    insecure-skip-tls-verify: true",
                "users:",
                "- name: u1",
                "  user:",
                f"    tokenFile: {token_file}",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(kh, "_DEFAULT_KUBECONFIG_PATHS", (str(kc),))
    monkeypatch.setattr(kh, "_IN_CLUSTER_TOKEN", str(tmp_path / "missing-token"))

    conn = plugin._resolve_connection(kh.KubernetesEndpointConfig())

    assert conn["api_server"] == "https://kc.example"
    assert conn["token"] == "tok123"
    assert conn["verify"] is False
    assert conn["headers"]["Authorization"] == "Bearer tok123"


def test_resolve_connection_kubeconfig_parse_failure(tmp_path, monkeypatch) -> None:
    """Brief: A kubeconfig parse failure is logged and api_server stays unset.

    Inputs:
      - tmp_path: Fixture dir with a kubeconfig file.
      - monkeypatch: Makes _parse_kubeconfig raise.

    Outputs:
      - None; asserts RuntimeError for the missing api_server.
    """

    plugin = kh.KubernetesHosts(name="k8s")
    kc = tmp_path / "kc.yaml"
    kc.write_text("current-context: x\n", encoding="utf-8")

    def _boom(path: str) -> dict[str, object]:
        raise RuntimeError("boom")

    monkeypatch.setattr(kh, "_parse_kubeconfig", _boom)
    ep = kh.KubernetesEndpointConfig(kubeconfig=str(kc))
    with pytest.raises(RuntimeError):
        plugin._resolve_connection(ep)


def test_resolve_connection_auth_errors() -> None:
    """Brief: Missing cert/key pairs and absent auth abort connection setup.

    Inputs:
      - None; three endpoint configs without valid auth material.

    Outputs:
      - None; asserts RuntimeError for each invalid auth shape.
    """

    plugin = kh.KubernetesHosts(name="k8s")
    base = {"api_server": "https://k8s.example"}
    with pytest.raises(RuntimeError):
        plugin._resolve_connection(
            kh.KubernetesEndpointConfig(**base, token="t", client_cert="/c.crt")
        )
    with pytest.raises(RuntimeError):
        plugin._resolve_connection(
            kh.KubernetesEndpointConfig(**base, token="t", client_key="/c.key")
        )
    with pytest.raises(RuntimeError):
        plugin._resolve_connection(kh.KubernetesEndpointConfig(**base))


def test_k8s_get_success_cert_and_bad_payload(monkeypatch) -> None:
    """Brief: _k8s_get builds the request, passes mTLS certs, checks JSON type.

    Inputs:
      - monkeypatch: Injects a fake SNI session.

    Outputs:
      - None; asserts parsed dict, cert passthrough and type errors.
    """

    plugin = kh.KubernetesHosts(name="k8s")

    class _FakeResponse:
        """Brief: Fake HTTP response returning a canned JSON payload.

        Inputs:
          - payload: Object returned by json().

        Outputs:
          - Object exposing raise_for_status() and json().
        """

        def __init__(self, payload: object) -> None:
            self._payload = payload

        def raise_for_status(self) -> None:
            """Brief: No-op status check.

            Inputs:
              - None.

            Outputs:
              - None.
            """

        def json(self) -> object:
            """Brief: Return the canned payload.

            Inputs:
              - None.

            Outputs:
              - The payload object.
            """

            return self._payload

    class _FakeSession:
        """Brief: Fake requests session recording GET calls.

        Inputs:
          - None.

        Outputs:
          - Session-like object with get() and close().
        """

        def __init__(self) -> None:
            self.calls: list[tuple[str, dict[str, object]]] = []
            self.closed = False
            self.payload: object = {"items": []}

        def get(self, url: str, **kwargs: object) -> _FakeResponse:
            """Brief: Record the call and return a fake response.

            Inputs:
              - url: Request URL.
              - **kwargs: Request keyword arguments.

            Outputs:
              - _FakeResponse instance.
            """

            self.calls.append((url, kwargs))
            return _FakeResponse(self.payload)

        def close(self) -> None:
            """Brief: Mark the session closed.

            Inputs:
              - None.

            Outputs:
              - None.
            """

            self.closed = True

    session = _FakeSession()
    monkeypatch.setattr(kh, "get_sni_session", lambda name: session)

    conn = {
        "api_server": "https://k8s.example",
        "headers": {"Accept": "application/json"},
        "verify": True,
        "cert": None,
        "tls_server_name": None,
    }
    data = plugin._k8s_get(conn, "/api/v1/namespaces/default/services")
    assert data == {"items": []}
    assert session.closed is True
    url, kwargs = session.calls[0]
    assert url == "https://k8s.example/api/v1/namespaces/default/services"
    assert "cert" not in kwargs
    assert kwargs["params"] == {}

    cert_conn = {**conn, "cert": ("/client.crt", "/client.key")}
    plugin._k8s_get(cert_conn, "api/v1/pods")
    _, cert_kwargs = session.calls[1]
    assert cert_kwargs["cert"] == ("/client.crt", "/client.key")

    session.payload = ["not", "a", "dict"]
    with pytest.raises(RuntimeError):
        plugin._k8s_get(conn, "/api/v1/services")


def test_resolve_connection_token_file(tmp_path) -> None:
    """Brief: An explicit token_file supplies the bearer token.

    Inputs:
      - tmp_path: Fixture dir with a token file.

    Outputs:
      - None; asserts the file content becomes the connection token.
    """

    plugin = kh.KubernetesHosts(name="k8s")
    token_file = tmp_path / "token"
    token_file.write_text("filetok", encoding="utf-8")
    ep = kh.KubernetesEndpointConfig(
        api_server="https://k8s.example", token_file=str(token_file)
    )
    conn = plugin._resolve_connection(ep)
    assert conn["token"] == "filetok"


def test_resolve_connection_kubeconfig_inline_ca(tmp_path, monkeypatch) -> None:
    """Brief: Inline kubeconfig CA data becomes a tracked temp file.

    Inputs:
      - tmp_path: Fixture dir with a kubeconfig holding inline CA data.
      - monkeypatch: Makes TLS path resolution an identity.

    Outputs:
      - None; asserts verify points at the temp CA and temps are tracked.
    """

    plugin = kh.KubernetesHosts(name="k8s")
    plugin._temp_ca_files = []
    ca_b64 = base64.b64encode(b"fake-ca-pem").decode("ascii")
    kc = tmp_path / "kc.yaml"
    kc.write_text(
        "\n".join(
            [
                "current-context: ctx",
                "contexts:",
                "- name: ctx",
                "  context:",
                "    cluster: c1",
                "    user: u1",
                "clusters:",
                "- name: c1",
                "  cluster:",
                "    server: https://kc.example",
                "    certificate-authority-data: " + ca_b64,
                "users:",
                "- name: u1",
                "  user:",
                "    token: inline-tok",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(kh, "resolve_plugin_tls_path", lambda path: path)

    ep = kh.KubernetesEndpointConfig(kubeconfig=str(kc))
    conn = plugin._resolve_connection(ep)

    assert conn["api_server"] == "https://kc.example"
    assert conn["token"] == "inline-tok"
    assert isinstance(conn["verify"], str)
    assert plugin._temp_ca_files
    plugin._shutdown_resources()
