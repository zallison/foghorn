"""Brief: Unit tests for the KeycloakSecrets backend (mocked HTTP only).

Inputs:
  - None (pytest fixtures replace the requests session with a MagicMock).

Outputs:
  - None; assertions cover config validation, token caching/refresh, attribute
    mapping for every secret type, lifecycle probes, and the registry alias.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from unittest.mock import MagicMock

import pytest

from foghorn.plugins.secrets.base import SecretRecord
from foghorn.plugins.secrets.keycloak import KeycloakSecretsStore
from foghorn.plugins.secrets.registry import get_secrets_backend_class
from foghorn.utils import safe_paths


class _FakeResponse:
    """Brief: Minimal stand-in for a requests.Response.

    Inputs:
      - status_code: HTTP status.
      - json_data: Parsed JSON body (or None).
      - json_raises: When True, json() raises ValueError.

    Outputs:
      - Object with status_code and json() used by the backend.
    """

    def __init__(
        self,
        status_code: int = 200,
        json_data: Any = None,
        *,
        json_raises: bool = False,
    ) -> None:
        self.status_code = status_code
        self._json_data = json_data
        self._json_raises = json_raises

    def json(self) -> Any:
        if self._json_raises:
            raise ValueError("no JSON body")
        return self._json_data


def _token_response(**overrides: Any) -> _FakeResponse:
    """Brief: Successful token-endpoint response.

    Inputs:
      - overrides: Fields merged into the token payload.

    Outputs:
      - _FakeResponse with access_token/expires_in.
    """

    payload: dict[str, Any] = {
        "access_token": "bearer-token-1",
        "expires_in": 3600,
        "token_type": "Bearer",
    }
    payload.update(overrides)
    return _FakeResponse(200, payload)


def _entity(attributes: dict[str, list[str]], **overrides: Any) -> dict[str, Any]:
    """Brief: Keycloak entity object carrying the given attributes.

    Inputs:
      - attributes: Attribute name -> list of string values.
      - overrides: Extra entity fields (id, username, clientId, ...).

    Outputs:
      - Entity mapping in Keycloak Admin API shape.
    """

    entity: dict[str, Any] = {"id": "entity-uuid-1", "attributes": attributes}
    entity.update(overrides)
    return entity


def _make_store(**overrides: Any) -> KeycloakSecretsStore:
    """Brief: Build KeycloakSecretsStore over a mocked session.

    Inputs:
      - overrides: Config overrides applied to the client-credentials default.

    Outputs:
      - Store with ``_session`` replaced by a MagicMock (no network).
    """

    config: dict[str, Any] = {
        "url": "https://kc.example.org",
        "realm": "foghorn",
        "entity": "foghorn-svc",
        "client_id": "foghorn-cli",
        "client_secret": "client-secret",
    }
    config.update(overrides)
    store = KeycloakSecretsStore(**config)
    store._session = MagicMock()
    store._session.post.return_value = _token_response()
    store._session.get.return_value = _FakeResponse(200, _entity({}))
    return store


def _stub_entity(store: KeycloakSecretsStore, attributes: dict[str, list[str]]) -> None:
    """Brief: Point every admin GET at one entity with the given attributes.

    Inputs:
      - store: Store whose session is mocked.
      - attributes: Attribute name -> list of string values.

    Outputs:
      - None.

    Notes:
      - The user-search endpoint answers with a list of matching users, so the
        stub returns ``[entity]``; the primary lookup path succeeds on the
        first GET.
    """

    store._session.get.return_value = _FakeResponse(200, [_entity(attributes)])


# -- config validation -----------------------------------------------------


def test_missing_url_raises():
    """Brief: Empty url fails with a clear ValueError.

    Inputs:
      - None.
    Outputs:
      - None; asserts the missing-url error.
    """

    with pytest.raises(ValueError, match="requires config.url"):
        KeycloakSecretsStore(realm="foghorn", entity="u", client_id="c", client_secret="s")


def test_missing_realm_raises():
    """Brief: Empty realm fails with a clear ValueError.

    Inputs:
      - None.
    Outputs:
      - None; asserts the missing-realm error.
    """

    with pytest.raises(ValueError, match="requires config.realm"):
        KeycloakSecretsStore(
            url="https://kc.example.org", entity="u", client_id="c", client_secret="s"
        )


def test_missing_entity_raises():
    """Brief: Empty entity fails naming the selector convention.

    Inputs:
      - None.
    Outputs:
      - None; asserts the missing-entity error.
    """

    with pytest.raises(ValueError, match="requires config.entity"):
        KeycloakSecretsStore(
            url="https://kc.example.org",
            realm="foghorn",
            client_id="c",
            client_secret="s",
        )


def test_missing_auth_raises():
    """Brief: No auth pair fails naming both grant options.

    Inputs:
      - None.
    Outputs:
      - None; asserts the missing-auth error.
    """

    with pytest.raises(ValueError, match="client_id\\+client_secret"):
        KeycloakSecretsStore(url="https://kc.example.org", realm="foghorn", entity="u")


def test_both_auth_modes_raise():
    """Brief: Client and resource-owner pairs together are refused.

    Inputs:
      - None.
    Outputs:
      - None; asserts the conflicting-auth error.
    """

    with pytest.raises(ValueError, match="not both"):
        KeycloakSecretsStore(
            url="https://kc.example.org",
            realm="foghorn",
            entity="u",
            client_id="c",
            client_secret="s",
            username="user",
            password="pass",
        )


@pytest.mark.parametrize(
    "config, match",
    [
        ({"client_secret": "s"}, "client_secret requires client_id"),
        ({"client_id": "c"}, "requires either"),
        ({"username": "u"}, "username requires password"),
        ({"password": "p"}, "password requires username"),
    ],
)
def test_partial_auth_raises(config: dict[str, str], match: str):
    """Brief: Half-configured auth pairs fail closed.

    Inputs:
      - config: Partial auth config (merged over the url/realm/entity defaults).
      - match: Expected error fragment.

    Outputs:
      - None; asserts the ValueError branch.
    """

    base: dict[str, Any] = {
        "url": "https://kc.example.org",
        "realm": "foghorn",
        "entity": "u",
    }
    base.update(config)
    with pytest.raises(ValueError, match=match):
        KeycloakSecretsStore(**base)


def test_bad_url_scheme_raises():
    """Brief: Non-http(s) url is refused.

    Inputs:
      - None.
    Outputs:
      - None; asserts the scheme error.
    """

    with pytest.raises(ValueError, match="http\\(s\\) URL"):
        KeycloakSecretsStore(
            url="ftp://kc.example.org",
            realm="foghorn",
            entity="u",
            client_id="c",
            client_secret="s",
        )


def test_bad_source_raises():
    """Brief: Unknown source value is refused listing valid options.

    Inputs:
      - None.
    Outputs:
      - None; asserts the source error.
    """

    with pytest.raises(ValueError, match="config.source"):
        KeycloakSecretsStore(
            url="https://kc.example.org",
            realm="foghorn",
            entity="u",
            source="group",
            client_id="c",
            client_secret="s",
        )


def test_bad_timeout_raises():
    """Brief: Non-positive or unparsable timeout is refused.

    Inputs:
      - None.
    Outputs:
      - None; asserts both timeout error shapes.
    """

    for bad in (0, -1, "abc"):
        with pytest.raises(ValueError, match="config.timeout"):
            KeycloakSecretsStore(
                url="https://kc.example.org",
                realm="foghorn",
                entity="u",
                timeout=bad,
                client_id="c",
                client_secret="s",
            )


def test_mtls_requires_both_files(tmp_path):
    """Brief: One mTLS option without the other fails; missing files fail.

    Inputs:
      - tmp_path: Pytest temp directory.

    Outputs:
      - None; asserts the pairing error and the missing-file error.
    """

    cert = tmp_path / "client.crt"
    cert.write_text("CERT", encoding="utf-8")

    with pytest.raises(ValueError, match="client_cert is required"):
        KeycloakSecretsStore(
            url="https://kc.example.org",
            realm="foghorn",
            entity="u",
            client_key=str(tmp_path / "client.key"),
            client_id="c",
            client_secret="s",
        )

    with pytest.raises(ValueError, match="does not exist"):
        KeycloakSecretsStore(
            url="https://kc.example.org",
            realm="foghorn",
            entity="u",
            client_cert=str(cert),
            client_key=str(tmp_path / "missing.key"),
            client_id="c",
            client_secret="s",
        )


def test_verify_accepts_bools_and_ca_bundle(tmp_path):
    """Brief: verify parses booleans, string aliases, and CA bundle paths.

    Inputs:
      - tmp_path: Pytest temp directory with a CA bundle file.

    Outputs:
      - None; asserts the parsed verify values.
    """

    store = _make_store(verify=False)
    assert store._verify is False

    store = _make_store(verify="yes")
    assert store._verify is True

    store = _make_store(verify="off")
    assert store._verify is False

    ca = tmp_path / "ca.pem"
    ca.write_text("CA", encoding="utf-8")
    store = _make_store(verify=str(ca))
    assert store._verify == str(ca.resolve(strict=False))


def test_verify_missing_ca_bundle_raises(tmp_path):
    """Brief: A CA bundle path that does not exist fails at config time.

    Inputs:
      - tmp_path: Pytest temp directory.

    Outputs:
      - None; asserts the missing-bundle error.
    """

    with pytest.raises(ValueError, match="CA bundle"):
        KeycloakSecretsStore(
            url="https://kc.example.org",
            realm="foghorn",
            entity="u",
            verify=str(tmp_path / "missing.pem"),
            client_id="c",
            client_secret="s",
        )


def test_verify_ca_bundle_contained_under_data_root(tmp_path):
    """Brief: CA bundle paths obey server.data_root containment.

    Inputs:
      - tmp_path: Split into an allowed root and an outside file.

    Outputs:
      - None; asserts containment accepts the inside path and rejects the
        outside one.
    """

    root = tmp_path / "data"
    root.mkdir()
    inside = root / "ca.pem"
    inside.write_text("CA", encoding="utf-8")
    outside = tmp_path / "outside.pem"
    outside.write_text("CA", encoding="utf-8")

    previous = safe_paths.get_data_root()
    safe_paths.set_data_root(str(root))
    try:
        store = _make_store(verify=str(inside))
        assert store._verify == str(inside)
        with pytest.raises(ValueError, match="data_root"):
            _make_store(verify=str(outside))
    finally:
        safe_paths.set_data_root(previous)


# -- auth grant modes ------------------------------------------------------


def test_client_credentials_grant_fields():
    """Brief: Client-credentials mode posts grant_type/client_id/client_secret.

    Inputs:
      - None.
    Outputs:
      - None; asserts the token request body.
    """

    store = _make_store()
    store.get("anything")

    call = store._session.post.call_args
    assert call.args[0] == "https://kc.example.org/realms/foghorn/protocol/openid-connect/token"
    assert call.kwargs["data"] == {
        "grant_type": "client_credentials",
        "client_id": "foghorn-cli",
        "client_secret": "client-secret",
    }


def test_resource_owner_grant_fields():
    """Brief: Resource-owner mode posts username/password (client_id optional).

    Inputs:
      - None.
    Outputs:
      - None; asserts the token request body.
    """

    store = _make_store(
        client_id=None,
        client_secret=None,
        username="svc-user",
        password="svc-pass",
    )
    store.get("anything")

    call = store._session.post.call_args
    assert call.kwargs["data"]["grant_type"] == "password"
    assert call.kwargs["data"]["username"] == "svc-user"
    assert call.kwargs["data"]["password"] == "svc-pass"
    assert "client_id" not in call.kwargs["data"]

    # client_id alongside the user pair rides along for direct grants.
    store2 = _make_store(client_secret=None, username="svc-user", password="svc-pass")
    store2.get("anything")
    assert store2._session.post.call_args.kwargs["data"]["client_id"] == "foghorn-cli"


# -- token caching and refresh --------------------------------------------


def test_token_cached_across_lookups():
    """Brief: One token POST serves repeated lookups until expiry.

    Inputs:
      - None.
    Outputs:
      - None; asserts the POST count and the Bearer header.
    """

    store = _make_store()
    _stub_entity(store, {"foghorn.a": ["tok-a"]})

    store.get("a")
    store.get("a")
    store.list()

    assert store._session.post.call_count == 1
    headers = store._session.get.call_args.kwargs["headers"]
    assert headers["Authorization"] == "Bearer bearer-token-1"


def test_token_refreshed_after_expiry():
    """Brief: An expired cached token is re-fetched on the next lookup.

    Inputs:
      - None.
    Outputs:
      - None; asserts the second token POST after expiry is forced.
    """

    store = _make_store()
    _stub_entity(store, {"foghorn.a": ["tok-a"]})

    store.get("a")
    assert store._session.post.call_count == 1

    store._token_expiry = 0.0  # simulate expiry
    store.get("a")
    assert store._session.post.call_count == 2


def test_single_401_refresh_then_retry():
    """Brief: A 401 admin response refreshes the token once and retries.

    Inputs:
      - None.
    Outputs:
      - None; asserts one extra token POST and two GETs, success.
    """

    store = _make_store()
    store._session.get.side_effect = [
        _FakeResponse(401, {"error": "expired"}),
        _FakeResponse(200, [_entity({"foghorn.a": ["tok-a"]})]),
    ]

    rec = store.get("a")

    assert rec is not None and rec.token == "tok-a"
    assert store._session.post.call_count == 2
    assert store._session.get.call_count == 2
    retry_headers = store._session.get.call_args_list[1].kwargs["headers"]
    assert retry_headers["Authorization"] == "Bearer bearer-token-1"


def test_persistent_401_raises_after_one_refresh():
    """Brief: Repeated 401s stop after a single refresh (no loop).

    Inputs:
      - None.
    Outputs:
      - None; asserts RuntimeError and exactly one extra token POST.
    """

    store = _make_store()
    store._session.get.side_effect = [
        _FakeResponse(401, {"error": "expired"}),
        _FakeResponse(401, {"error": "expired"}),
    ]

    with pytest.raises(RuntimeError, match="status 401"):
        store.get("a")

    assert store._session.post.call_count == 2
    assert store._session.get.call_count == 2


def test_token_endpoint_failure_surfaces():
    """Brief: Token-endpoint errors name the endpoint and status only.

    Inputs:
      - None.
    Outputs:
      - None; asserts the RuntimeError text carries no secret values.
    """

    store = _make_store()
    store._session.post.return_value = _FakeResponse(
        401, {"error": "invalid_client", "error_description": "Invalid client credentials"}
    )

    with pytest.raises(RuntimeError, match="keycloak token endpoint") as excinfo:
        store.get("a")

    assert "Invalid client credentials" in str(excinfo.value)
    # The client secret must never appear in error text or logs.
    assert "client-secret" not in str(excinfo.value)


def test_token_response_without_access_token_raises():
    """Brief: A token response missing access_token is a clear error.

    Inputs:
      - None.
    Outputs:
      - None; asserts the missing-token error.
    """

    store = _make_store()
    store._session.post.return_value = _FakeResponse(200, {"token_type": "Bearer"})

    with pytest.raises(RuntimeError, match="no access_token"):
        store.get("a")


# -- entity lookup ---------------------------------------------------------


def test_entity_lookup_by_username_then_id():
    """Brief: User source searches by username first, then by id.

    Inputs:
      - None.
    Outputs:
      - None; asserts both admin requests and the chosen entity.
    """

    store = _make_store(entity="foghorn-svc")
    store._session.get.side_effect = [
        _FakeResponse(200, []),  # username search finds nothing
        _FakeResponse(200, _entity({"foghorn.a": ["tok-a"]}, id="uuid-9")),
    ]

    rec = store.get("a")

    assert rec is not None
    first = store._session.get.call_args_list[0]
    assert first.args[0] == "https://kc.example.org/admin/realms/foghorn/users"
    assert first.kwargs["params"]["username"] == "foghorn-svc"
    assert first.kwargs["params"]["exact"] == "true"
    second = store._session.get.call_args_list[1]
    assert second.args[0] == "https://kc.example.org/admin/realms/foghorn/users/foghorn-svc"


def test_entity_lookup_by_client_id_exact_match():
    """Brief: Client source picks the exact clientId from search results.

    Inputs:
      - None.
    Outputs:
      - None; asserts the exact-match entity is used.
    """

    store = _make_store(source="client", entity="foghorn-app")
    store._session.get.return_value = _FakeResponse(
        200,
        [
            {"clientId": "foghorn-app-backend", "attributes": {}},
            {"clientId": "foghorn-app", "attributes": {"foghorn.a": ["tok-a"]}},
        ],
    )

    rec = store.get("a")

    assert rec is not None and rec.token == "tok-a"
    call = store._session.get.call_args
    assert call.args[0] == "https://kc.example.org/admin/realms/foghorn/clients"
    assert call.kwargs["params"]["clientId"] == "foghorn-app"


def test_missing_entity_validate_connection_false():
    """Brief: validate_connection is False when the entity cannot be found.

    Inputs:
      - None.
    Outputs:
      - None; asserts the False probe result.
    """

    store = _make_store()
    store._session.get.side_effect = [
        _FakeResponse(200, []),
        _FakeResponse(404, {"error": "User not found"}),
    ]

    assert store.validate_connection() is False


def test_missing_entity_get_raises_clear_error():
    """Brief: get() on a missing entity raises naming entity and realm.

    Inputs:
      - None.
    Outputs:
      - None; asserts the not-found error text.
    """

    store = _make_store()
    store._session.get.side_effect = [
        _FakeResponse(200, []),
        _FakeResponse(404, {"error": "User not found"}),
    ]

    with pytest.raises(RuntimeError, match="foghorn-svc") as excinfo:
        store.get("a")
    assert "foghorn" in str(excinfo.value)


def test_missing_client_entity_raises():
    """Brief: Client source with no exact match raises a not-found error.

    Inputs:
      - None.
    Outputs:
      - None; asserts the client not-found error.
    """

    store = _make_store(source="client", entity="foghorn-app")
    store._session.get.return_value = _FakeResponse(200, [{"clientId": "other"}])

    with pytest.raises(RuntimeError, match="client 'foghorn-app' not found"):
        store.get("a")


def test_validate_connection_success():
    """Brief: validate_connection is True when token and entity fetch OK.

    Inputs:
      - None.
    Outputs:
      - None; asserts the True probe result.
    """

    store = _make_store()
    _stub_entity(store, {"foghorn.a": ["tok-a"]})

    assert store.validate_connection() is True
    assert store._session.post.call_count == 1


# -- attribute mapping -----------------------------------------------------


def test_missing_attribute_get_none():
    """Brief: A missing attribute yields None without raising.

    Inputs:
      - None.
    Outputs:
      - None; asserts the None result and empty-id short circuit.
    """

    store = _make_store()
    _stub_entity(store, {"foghorn.other": ["tok"]})

    assert store.get("admin-api") is None
    assert store.get("") is None
    assert store.get("   ") is None


def test_plain_string_attribute_is_token():
    """Brief: A plain string attribute becomes a type=token record.

    Inputs:
      - None.
    Outputs:
      - None; asserts the token fallback record.
    """

    store = _make_store()
    _stub_entity(store, {"foghorn.admin-api": ["super-secret-token"]})

    rec = store.get("admin-api")
    assert rec is not None
    assert rec.id == "admin-api"
    assert rec.type == "token"
    assert rec.token == "super-secret-token"


def test_tls_attribute_mapping():
    """Brief: A tls JSON attribute fills cert/key/ca PEM bytes.

    Inputs:
      - None.
    Outputs:
      - None; asserts the materialized TLS record.
    """

    entry = json.dumps({"type": "tls", "cert_pem": "CERT", "key_pem": "KEY", "ca_pem": "CA"})
    store = _make_store()
    _stub_entity(store, {"foghorn.admin-tls": [entry]})

    rec = store.get("admin-tls")
    assert rec is not None
    assert rec.type == "tls"
    assert rec.cert_pem == b"CERT"
    assert rec.key_pem == b"KEY"
    assert rec.ca_pem == b"CA"


def test_tls_nested_values_mapping():
    """Brief: The catalog nested values {cert, key, ca} mapping also fills PEMs.

    Inputs:
      - None.
    Outputs:
      - None; asserts the TLS record from the values mapping.
    """

    entry = json.dumps({"type": "tls", "values": {"cert": "CERT", "key": "KEY"}})
    store = _make_store()
    _stub_entity(store, {"foghorn.admin-tls": [entry]})

    rec = store.get("admin-tls")
    assert rec is not None
    assert rec.cert_pem == b"CERT"
    assert rec.key_pem == b"KEY"
    assert rec.ca_pem is None


def test_tsig_attribute_mapping():
    """Brief: A tsig JSON attribute fills name/secret/algorithm and extras.

    Inputs:
      - None.
    Outputs:
      - None; asserts the TSIG record and its key dict projection.
    """

    entry = json.dumps(
        {
            "type": "tsig",
            "name": "dyn.key.",
            "algorithm": "hmac-sha512",
            "secret": "c2VjcmV0",
            "allow_names": ["example.com."],
        }
    )
    store = _make_store()
    _stub_entity(store, {"foghorn.dyn-key": [entry]})

    rec = store.get("dyn-key")
    assert rec is not None
    assert rec.type == "tsig"
    assert rec.name == "dyn.key."
    assert rec.secret == "c2VjcmV0"
    assert rec.algorithm == "hmac-sha512"
    key = rec.as_tsig_key_dict()
    assert key["name"] == "dyn.key."
    assert key["allow_names"] == ["example.com."]


def test_token_json_attribute_mapping():
    """Brief: A token JSON attribute reads the token/value/secret fields.

    Inputs:
      - None.
    Outputs:
      - None; asserts the token record.
    """

    store = _make_store()
    _stub_entity(
        store,
        {
            "foghorn.t1": [json.dumps({"type": "token", "token": "abc"})],
            "foghorn.t2": [json.dumps({"type": "token", "value": "def"})],
            "foghorn.t3": [json.dumps({"type": "credentials", "username": "u", "password": "p"})],
            "foghorn.t4": [
                json.dumps(
                    {
                        "type": "dnssec",
                        "zone": "example.com.",
                        "key_type": "zsk",
                        "private_key_pem": "PRIV",
                    }
                )
            ],
            "foghorn.t5": [json.dumps({"type": "gnupg", "comment": "meta only"})],
        },
    )

    t1 = store.get("t1")
    assert t1 is not None and t1.type == "token" and t1.token == "abc"

    t2 = store.get("t2")
    assert t2 is not None and t2.token == "def"

    t3 = store.get("t3")
    assert t3 is not None and t3.type == "credentials"
    assert t3.username == "u" and t3.password == "p"

    t4 = store.get("t4")
    assert t4 is not None and t4.type == "dnssec"
    # Zone is normalized like the catalog backends (trailing dot stripped).
    assert t4.zone == "example.com"
    assert t4.key_type == "zsk"
    assert t4.private_key_pem == b"PRIV"
    assert t4.algorithm == "ECDSAP256SHA256"

    t5 = store.get("t5")
    assert t5 is not None and t5.type == "gnupg"
    assert t5.token is None and t5.cert_pem is None


def test_attribute_list_uses_first_value():
    """Brief: Multi-valued attributes use the first value only.

    Inputs:
      - None.
    Outputs:
      - None; asserts the first-value selection.
    """

    store = _make_store()
    _stub_entity(store, {"foghorn.a": ["first-token", "second-token"]})

    rec = store.get("a")
    assert rec is not None and rec.token == "first-token"


def test_custom_attribute_prefix():
    """Brief: attribute_prefix overrides the default namespace.

    Inputs:
      - None.
    Outputs:
      - None; asserts lookups use the custom prefix.
    """

    store = _make_store(attribute_prefix="foghorn-")
    _stub_entity(store, {"foghorn-admin": ["tok"], "foghorn.admin": ["other"]})

    rec = store.get("admin")
    assert rec is not None and rec.token == "tok"


def test_list_filters_by_type_and_sorts():
    """Brief: list() covers prefixed attributes, filters by type, sorts by id.

    Inputs:
      - None.
    Outputs:
      - None; asserts filtered/unfiltered listings and unrelated attributes
        are ignored.
    """

    store = _make_store()
    _stub_entity(
        store,
        {
            "foghorn.b-tls": [json.dumps({"type": "tls", "cert_pem": "CERT"})],
            "foghorn.a-token": ["tok-a"],
            "unrelated.key": ["ignore-me"],
            "foghorn": [""],  # prefix-only key with blank value: skipped
        },
    )

    everything = store.list()
    assert [r.id for r in everything] == ["a-token", "b-tls"]

    tls_only = store.list(type=" TLS ")
    assert [r.id for r in tls_only] == ["b-tls"]
    assert tls_only[0].cert_pem == b"CERT"

    tokens_only = store.list(type="token")
    assert [r.id for r in tokens_only] == ["a-token"]


def test_malformed_json_attribute_warns_and_skips(caplog):
    """Brief: Broken JSON attributes warn (names only) and materialize as None.

    Inputs:
      - caplog: Captured log records.

    Outputs:
      - None; asserts get() None plus warning text naming the attribute.
    """

    store = _make_store()
    _stub_entity(
        store,
        {
            "foghorn.broken": ['{"type": "tls", "cert_pem": "CERT'],  # truncated JSON
            "foghorn.good": ["tok-ok"],
        },
    )

    with caplog.at_level(logging.WARNING):
        assert store.get("broken") is None
        assert store.get("good") is not None

    assert "foghorn.broken" in caplog.text
    # Secret values never appear in warning text.
    assert "CERT" not in caplog.text


def test_json_object_without_type_skips(caplog):
    """Brief: A JSON object missing 'type' warns and materializes as None.

    Inputs:
      - caplog: Captured log records.

    Outputs:
      - None; asserts the no-type skip.
    """

    store = _make_store()
    _stub_entity(store, {"foghorn.no-type": [json.dumps({"cert_pem": "CERT"})]})

    with caplog.at_level(logging.WARNING):
        assert store.get("no-type") is None


def test_unknown_type_keeps_meta_only():
    """Brief: Unknown attribute types keep non-secret meta (catalog parity).

    Inputs:
      - None.
    Outputs:
      - None; asserts the meta-only record shape.
    """

    store = _make_store()
    _stub_entity(store, {"foghorn.weird": [json.dumps({"type": "mystery", "note": "x"})]})

    rec = store.get("weird")
    assert rec is not None
    assert rec.type == "mystery"
    assert rec.meta == {"note": "x"}
    assert rec.token is None


def test_incomplete_tls_attribute_skips(caplog):
    """Brief: A tls attribute without PEM material warns and skips.

    Inputs:
      - caplog: Captured log records.

    Outputs:
      - None; asserts the material-missing skip.
    """

    store = _make_store()
    _stub_entity(store, {"foghorn.empty-tls": [json.dumps({"type": "tls"})]})

    with caplog.at_level(logging.WARNING):
        assert store.get("empty-tls") is None


# -- lifecycle -------------------------------------------------------------


def test_put_raises_read_only():
    """Brief: put() refuses with a Keycloak-specific message.

    Inputs:
      - None.
    Outputs:
      - None; asserts the NotImplementedError text.
    """

    store = _make_store()
    with pytest.raises(NotImplementedError, match="read-only"):
        store.put(SecretRecord(id="x", type="token", token="t"))


def test_reload_refetches_entity_and_token():
    """Brief: reload() invalidates the token cache and refetches the entity.

    Inputs:
      - None.
    Outputs:
      - None; asserts a fresh token POST and entity GET after reload.
    """

    store = _make_store()
    _stub_entity(store, {"foghorn.a": ["tok-a"]})
    store.get("a")
    posts_before = store._session.post.call_count
    gets_before = store._session.get.call_count

    store.reload()

    assert store._session.post.call_count == posts_before + 1
    assert store._session.get.call_count > gets_before


def test_close_closes_session():
    """Brief: close() closes the HTTP session and swallows close errors.

    Inputs:
      - None.
    Outputs:
      - None; asserts session.close() and the no-raise failure path.
    """

    store = _make_store()
    store.close()
    assert store._session.close.called

    store._session.close.side_effect = RuntimeError("already gone")
    store.close()  # must not raise


def test_registry_resolves_keycloak_alias():
    """Brief: The registry resolves the 'keycloak' alias to the new backend.

    Inputs:
      - None.
    Outputs:
      - None; asserts the alias mapping.
    """

    assert get_secrets_backend_class("keycloak") is KeycloakSecretsStore


def test_keycloak_connection_security_by_url_scheme():
    """Brief: connection_security depends on the url scheme.

    Inputs:
      - https://, http:// and missing urls.

    Outputs:
      - None; asserts "encrypted" for https and "plaintext" otherwise.
    """

    assert (
        KeycloakSecretsStore.connection_security({"url": "https://kc.example.org"}) == "encrypted"
    )
    assert KeycloakSecretsStore.connection_security({"url": "http://kc.example.org"}) == "plaintext"
    assert KeycloakSecretsStore.connection_security({}) == "plaintext"
