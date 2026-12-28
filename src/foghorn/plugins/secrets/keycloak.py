"""Keycloak secrets backend (Admin REST API).

Brief:
  Reads secrets from a Keycloak server over its Admin REST API. Each Foghorn
  secret id maps to one Keycloak attribute ``<attribute_prefix><id>`` on a
  configured entity (a user or a client). Attribute values are Keycloak string
  lists; the first value is used and must be either a JSON object mirroring the
  catalog entry shape (``{"type": "tls", "cert_pem": ..., "key_pem": ...}``) or
  a plain string treated as a ``token`` secret.

Inputs:
  - url/realm/entity plus auth (client_id+client_secret or username+password)
  - source, attribute_prefix, verify, client_cert, client_key, timeout

Outputs:
  - KeycloakSecretsStore instance implementing SecretsStore (read-only).

Notes:
  - Registry alias: ``keycloak`` (default alias derived from the class name).
  - Read-only: put() raises NotImplementedError; manage secrets through the
    Keycloak Admin UI or Admin REST API.
  - Records are fetched live per lookup (like the mysql backend); only the
    OAuth Bearer token is cached and refreshed once on 401/expiry.
  - Malformed attribute values warn and are skipped (one bad attribute never
    breaks the backend or an unrelated lookup).
  - The auth principal needs realm roles to read the target entity (for
    example view-users/query-users for users, view-clients for clients).
"""

from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Any

import requests

from foghorn.utils.type_coercion import as_float

from .base import (
    SecretRecord,
    SecretsStore,
    nonsecret_entry_meta,
    resolve_secret_type,
)

logger = logging.getLogger(__name__)

# TSIG allow/block extras mirrored from the catalog/file backends.
_TSIG_EXTRA_KEYS = (
    "allow_names",
    "allow_names_files",
    "block_names",
    "block_names_files",
    "allow_update_ips",
    "allow_update_ips_files",
    "block_update_ips",
    "block_update_ips_files",
    "allow_clients",
    "allow_clients_files",
)

_DEFAULT_TIMEOUT_SECONDS = 10.0

# Keycloak's default access-token lifespan when the token response omits
# ``expires_in``.
_DEFAULT_TOKEN_LIFETIME_SECONDS = 60

_SOURCES = ("user", "client")

_TRUE_STRINGS = frozenset({"true", "yes", "on", "1"})
_FALSE_STRINGS = frozenset({"false", "no", "off", "0"})


def _resolve_path(raw: object, *, kind: str) -> str:
    """Brief: Resolve a configured file path with data_root containment.

    Mirrors the file-backend convention (security audit containment): expand
    ``~``, resolve to an absolute path, and require the path under
    ``server.data_root`` when that is configured. When data_root is unset the
    path resolves anywhere (legacy unconstrained mode).

    Inputs:
      - raw: Path string from config (required, non-empty).
      - kind: Label for containment error messages.

    Outputs:
      - Resolved absolute path string.

    Raises:
      - ValueError when raw is empty or escapes server.data_root.
    """

    text = str(raw or "").strip()
    if not text:
        raise ValueError(f"{kind} must be a non-empty string")
    candidate = Path(text).expanduser()
    resolved = candidate.resolve(strict=False)
    try:
        from foghorn.utils.safe_paths import enforce_data_root_path, get_data_root
    except ImportError:  # pragma: no cover - import edge
        return str(resolved)
    if get_data_root() is not None:
        enforce_data_root_path(str(resolved), kind=kind)
    return str(resolved)


def _parse_verify(raw: object, *, kind: str) -> bool | str:
    """Brief: Parse the ``verify`` knob into True/False or a CA bundle path.

    Inputs:
      - raw: bool, a true/false string (common boolean aliases), or a CA
        bundle path string.
      - kind: Config key label for error text.

    Outputs:
      - True/False, or a resolved CA bundle path string.

    Raises:
      - ValueError for unsupported types or a missing CA bundle file.
    """

    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        text = raw.strip().lower()
        if text in _TRUE_STRINGS:
            return True
        if text in _FALSE_STRINGS:
            return False
        path = _resolve_path(raw, kind=f"{kind} CA bundle")
        if not Path(path).is_file():
            raise ValueError(f"{kind} CA bundle {path!r} does not exist or is not a file")
        return path
    raise ValueError(f"{kind} must be true/false or a CA bundle path")


def _parse_auth(config: dict[str, Any]) -> tuple[str, dict[str, str]]:
    """Brief: Resolve the OAuth grant mode and token-endpoint form fields.

    Inputs:
      - config: Backend config mapping (client_id/client_secret/username/password).

    Outputs:
      - (grant_type, form_fields): grant_type is ``client_credentials`` or
        ``password``; form_fields carries the token-request body fields.

    Raises:
      - ValueError when neither/both auth pairs are configured, when a pair is
        partial, or when client_secret appears without client_id.
    """

    client_id = str(config.get("client_id") or "").strip()
    client_secret = str(config.get("client_secret") or "").strip()
    username = str(config.get("username") or "").strip()
    password = str(config.get("password") or "").strip()

    has_client_pair = bool(client_id) and bool(client_secret)
    has_user_pair = bool(username) and bool(password)

    # Partial pairs first: the most specific error wins over the generic
    # "neither mode" message (e.g. client_secret alone names client_id).
    if client_secret and not client_id:
        raise ValueError("keycloak secrets backend: client_secret requires client_id")
    if username and not password:
        raise ValueError("keycloak secrets backend: username requires password")
    if password and not username:
        raise ValueError("keycloak secrets backend: password requires username")
    if has_client_pair and has_user_pair:
        raise ValueError(
            "keycloak secrets backend: set either client_id+client_secret "
            "(client-credentials grant) or username+password (resource-owner "
            "grant), not both"
        )
    if not has_client_pair and not has_user_pair:
        raise ValueError(
            "keycloak secrets backend requires either client_id+client_secret "
            "(client-credentials grant) or username+password (resource-owner "
            "grant)"
        )

    if has_client_pair:
        return (
            "client_credentials",
            {
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
    fields = {"grant_type": "password", "username": username, "password": password}
    if client_id:
        # Keycloak's token endpoint requires client_id for direct grants; it
        # is optional in config only so client-credentials mode stays exclusive.
        fields["client_id"] = client_id
    return "password", fields


class KeycloakSecretsStore(SecretsStore):
    """Brief: Keycloak Admin API secrets backend (read-only).

    Inputs (**config):
      - url: Keycloak base URL (required), e.g. ``https://keycloak.example.org``.
      - realm: Realm name (required).
      - entity: Entity selector (required) — a username or user id when
        ``source: user`` (default), a clientId when ``source: client``.
      - source: ``user`` (default) | ``client``.
      - attribute_prefix: Prefix for the attribute holding each secret id
        (default ``foghorn.``; empty string disables the namespace).
      - client_id / client_secret: client-credentials grant auth.
      - username / password: resource-owner grant auth (client_id optional but
        required by Keycloak's token endpoint for direct grants).
      - verify: ``true``/``false`` or a CA bundle path (default ``true``).
      - client_cert / client_key: mTLS client certificate/key pair (both or none).
      - timeout: Request timeout in seconds (default 10.0).

    Outputs:
      - KeycloakSecretsStore instance.

    Notes:
      - Secret ids map to Keycloak attributes ``<attribute_prefix><id>`` on the
        configured entity; each attribute's first value is a JSON object
        mirroring the catalog entry shape or a plain string treated as type
        ``token``.
      - Read-only: put() raises NotImplementedError.
      - No network call happens in __init__; the router probes via
        validate_connection() (token fetch + entity fetch).
    """

    @classmethod
    def connection_security(cls, config: dict[str, Any]) -> str:
        """Brief: An https:// url is encrypted; anything else is plaintext.

        Inputs:
          - config: Backend config mapping with the url.

        Outputs:
          - "encrypted" for an https:// url, "plaintext" otherwise (including
            a missing url, which __init__ rejects with a clearer error).
        """

        url = str(config.get("url") or "").strip().lower()
        if url.startswith("https://"):
            return "encrypted"
        return "plaintext"

    def __init__(self, **config: object) -> None:
        """Brief: Validate config and prepare the HTTP session (no network).

        Inputs:
          - **config: See class docstring.

        Outputs:
          - None.

        Raises:
          - ValueError on missing/invalid url, realm, entity, source, auth,
            verify, mTLS paths, or timeout.
        """

        super().__init__(**config)

        url = str(config.get("url") or "").strip().rstrip("/")
        if not url:
            raise ValueError("keycloak secrets backend requires config.url")
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"keycloak secrets config.url must be an http(s) URL (got {url!r})")

        realm = str(config.get("realm") or "").strip().strip("/")
        if not realm:
            raise ValueError("keycloak secrets backend requires config.realm")

        source = str(config.get("source") or "user").strip().lower()
        if source not in _SOURCES:
            raise ValueError(
                f"keycloak secrets config.source must be one of: {', '.join(_SOURCES)}"
            )

        entity = str(config.get("entity") or "").strip()
        if not entity:
            raise ValueError(
                "keycloak secrets backend requires config.entity (a username or "
                "user id when source=user, a clientId when source=client)"
            )

        self._realm = realm
        self._source = source
        self._entity_name = entity
        self._prefix = str(config.get("attribute_prefix", "foghorn.") or "").strip()

        self._grant_type, self._token_fields = _parse_auth(config)

        timeout_raw = config.get("timeout")
        if timeout_raw is None:
            self._timeout = _DEFAULT_TIMEOUT_SECONDS
        else:
            timeout = as_float(timeout_raw)
            if timeout is None or timeout <= 0:
                raise ValueError(
                    "keycloak secrets config.timeout must be a positive number " "of seconds"
                )
            self._timeout = timeout

        self._verify = _parse_verify(
            config.get("verify", True), kind="keycloak secrets config.verify"
        )

        cert_raw = config.get("client_cert")
        key_raw = config.get("client_key")
        cert_present = cert_raw is not None and bool(str(cert_raw).strip())
        key_present = key_raw is not None and bool(str(key_raw).strip())
        if cert_present != key_present:
            missing = "client_cert" if key_present else "client_key"
            raise ValueError(
                f"keycloak secrets config.{missing} is required when the other "
                "mTLS option is set"
            )
        if cert_present and key_present:
            cert_path = _resolve_path(cert_raw, kind="keycloak secrets config.client_cert")
            key_path = _resolve_path(key_raw, kind="keycloak secrets config.client_key")
            for path in (cert_path, key_path):
                if not Path(path).is_file():
                    raise ValueError(
                        f"keycloak secrets mTLS file {path!r} does not exist or " "is not a file"
                    )

        self._session = requests.Session()
        self._session.headers.setdefault("Accept", "application/json")
        self._session.verify = self._verify
        if cert_present and key_present:
            self._session.cert = (cert_path, key_path)

        self._token_url = f"{url}/realms/{realm}/protocol/openid-connect/token"
        self._admin_base = f"{url}/admin/realms/{realm}"

        self._lock = threading.RLock()
        self._access_token: str | None = None
        self._token_expiry: float = 0.0

    # -- token management -------------------------------------------------

    @staticmethod
    def _describe_error(resp: requests.Response, what: str) -> str:
        """Brief: Build a safe error message from a failed HTTP response.

        Inputs:
          - resp: Failed response.
          - what: Label for the failing endpoint.

        Outputs:
          - Error text naming the status and Keycloak ``error``/``error_description``
            fields only (never request bodies, credentials, or secret values).
        """

        detail = ""
        try:
            payload = resp.json()
        except Exception:
            payload = None
        if isinstance(payload, dict):
            parts: list[str] = []
            error = payload.get("error")
            if error:
                parts.append(f"error={error}")
            description = payload.get("error_description")
            if description:
                parts.append(f"error_description={description}")
            if parts:
                detail = " (" + ", ".join(parts) + ")"
        return f"{what} failed with status {resp.status_code}{detail}"

    def _fetch_token(self) -> None:
        """Brief: POST the token endpoint and cache the Bearer token.

        Inputs:
          - None.

        Outputs:
          - None; stores ``self._access_token`` and ``self._token_expiry``.

        Raises:
          - RuntimeError when the endpoint fails or omits ``access_token``.
          - requests.RequestException on transport failures.

        Notes:
          - The request body (which carries credentials) is never logged.
        """

        try:
            resp = self._session.post(
                self._token_url, data=self._token_fields, timeout=self._timeout
            )
        except requests.RequestException:
            logger.debug("Keycloak token request failed for realm %r", self._realm, exc_info=True)
            raise
        if resp.status_code != 200:
            raise RuntimeError(self._describe_error(resp, "keycloak token endpoint"))
        try:
            payload = resp.json()
        except ValueError as exc:
            raise RuntimeError(
                f"keycloak token endpoint returned a non-JSON response "
                f"(status {resp.status_code})"
            ) from exc
        if not isinstance(payload, dict):
            raise RuntimeError("keycloak token endpoint returned a non-object response")
        token = payload.get("access_token")
        if not token or not str(token).strip():
            raise RuntimeError(
                f"keycloak token endpoint response for realm {self._realm!r} " "has no access_token"
            )
        expires_in = payload.get("expires_in")
        try:
            lifetime = int(expires_in) if expires_in is not None else 0
        except (TypeError, ValueError):
            lifetime = 0
        if lifetime <= 0:
            lifetime = _DEFAULT_TOKEN_LIFETIME_SECONDS
        self._access_token = str(token).strip()
        self._token_expiry = time.monotonic() + lifetime

    def _bearer_token(self, *, force_refresh: bool = False) -> str:
        """Brief: Return a cached Bearer token, refreshing when needed.

        Inputs:
          - force_refresh: Skip the expiry check and re-authenticate.

        Outputs:
          - Bearer token string.

        Raises:
          - RuntimeError / requests.RequestException from the token endpoint.
        """

        with self._lock:
            if not force_refresh and self._access_token and time.monotonic() < self._token_expiry:
                return self._access_token
            self._fetch_token()
            if self._access_token is None:  # pragma: no cover - defensive
                raise RuntimeError("keycloak token fetch produced no access_token")
            return self._access_token

    # -- Admin API --------------------------------------------------------

    def _admin_get(self, path: str, *, params: dict[str, str] | None = None) -> Any:
        """Brief: GET an Admin API path with Bearer auth and one 401 refresh.

        Inputs:
          - path: Admin API path suffix under the realm admin base.
          - params: Optional query parameters.

        Outputs:
          - Parsed JSON response (object or list).

        Raises:
          - RuntimeError on non-2xx responses (after the single 401 retry).
          - requests.RequestException on transport failures.
        """

        url = f"{self._admin_base}{path}"
        headers = {"Authorization": f"Bearer {self._bearer_token()}"}
        resp = self._session.get(url, params=params, headers=headers, timeout=self._timeout)
        if resp.status_code == 401:
            # Refresh the token once and retry the request (never loop).
            headers["Authorization"] = f"Bearer {self._bearer_token(force_refresh=True)}"
            resp = self._session.get(url, params=params, headers=headers, timeout=self._timeout)
        if resp.status_code >= 400:
            raise RuntimeError(self._describe_error(resp, f"keycloak admin request {path}"))
        try:
            return resp.json()
        except ValueError as exc:
            raise RuntimeError(
                f"keycloak admin request {path} returned a non-JSON response"
            ) from exc

    def _entity(self) -> dict[str, Any]:
        """Brief: Fetch the configured entity from the Admin API.

        Inputs:
          - None.

        Outputs:
          - Entity mapping (user or client object).

        Raises:
          - RuntimeError when the entity is not found or the response shape is
            unexpected.
          - requests.RequestException on transport failures.
        """

        if self._source == "client":
            payload = self._admin_get("/clients", params={"clientId": self._entity_name})
            if isinstance(payload, list):
                for item in payload:
                    if (
                        isinstance(item, dict)
                        and str(item.get("clientId") or "") == self._entity_name
                    ):
                        return item
            raise RuntimeError(
                f"keycloak client {self._entity_name!r} not found in realm {self._realm!r}"
            )

        # source=user: exact username search first, then a direct id lookup.
        payload = self._admin_get(
            "/users",
            params={
                "username": self._entity_name,
                "exact": "true",
                "first": "0",
                "max": "1",
            },
        )
        if isinstance(payload, list) and payload and isinstance(payload[0], dict):
            return payload[0]
        by_id = self._admin_get(f"/users/{self._entity_name}")
        if isinstance(by_id, dict):
            return by_id
        raise RuntimeError(
            f"keycloak user {self._entity_name!r} not found in realm {self._realm!r}"
        )

    def _entity_attributes(self) -> dict[str, list[str]]:
        """Brief: Fetch the configured entity's attribute mapping.

        Inputs:
          - None.

        Outputs:
          - Attribute name -> list of string values (empty when the entity has
            no attributes).

        Raises:
          - RuntimeError when the entity is missing or attributes are malformed.
          - requests.RequestException on transport failures.
        """

        entity = self._entity()
        attrs = entity.get("attributes")
        if attrs is None:
            return {}
        if not isinstance(attrs, dict):
            raise RuntimeError(
                f"keycloak entity attributes for {self._entity_name!r} are not a mapping"
            )
        out: dict[str, list[str]] = {}
        for key, values in attrs.items():
            if isinstance(values, list):
                out[str(key)] = [str(v) for v in values if v is not None]
            else:
                out[str(key)] = [str(values)]
        return out

    @staticmethod
    def _attribute_value(attrs: dict[str, list[str]], key: str) -> str | None:
        """Brief: First value of one attribute, or None when missing/blank.

        Inputs:
          - attrs: Entity attribute mapping.
          - key: Attribute name.

        Outputs:
          - First stripped string value, or None when absent/blank. Warns when
            the attribute carries multiple values (only the first is used).
        """

        values = attrs.get(key)
        if not values:
            return None
        if len(values) > 1:
            logger.debug("keycloak attribute %r has %d values; using the first", key, len(values))
        text = str(values[0]).strip()
        return text or None

    # -- record materialization -------------------------------------------

    def _fill_tls(self, entry: dict[str, Any], rec: SecretRecord, *, attr_name: str) -> bool:
        """Brief: Fill TLS PEM slots from cert_pem/key_pem/ca_pem and values.

        Inputs:
          - entry: JSON object with optional cert_pem/key_pem/ca_pem strings and
            a nested ``values`` {cert, key, ca} mapping (catalog convention).
          - rec: Record to fill.
          - attr_name: Attribute name for log text.

        Outputs:
          - bool: True when at least one PEM slot was filled.

        Notes:
          - Bare ``cert``/``key``/``ca`` fields are rejected (the catalog keeps
            those names for paths; inline PEM material uses ``*_pem`` fields).
        """

        bare = sorted(k for k in ("cert", "key", "ca") if k in entry and entry.get(k) is not None)
        if bare:
            logger.warning(
                "keycloak attribute %r type=tls has bare %s fields; use cert_pem/"
                "key_pem/ca_pem (or values); skipping",
                attr_name,
                bare,
            )
            return False

        values = entry.get("values")
        if values is not None:
            if not isinstance(values, dict):
                logger.warning(
                    "keycloak attribute %r type=tls 'values' must be a JSON object; " "skipping",
                    attr_name,
                )
                return False
            for field, attr in (("cert", "cert_pem"), ("key", "key_pem"), ("ca", "ca_pem")):
                raw = values.get(field)
                if raw is None:
                    continue
                if not isinstance(raw, str):
                    logger.warning(
                        "keycloak attribute %r type=tls values.%s must be a string; " "skipping",
                        attr_name,
                        field,
                    )
                    return False
                if raw.strip():
                    setattr(rec, attr, raw.encode("utf-8"))

        # Top-level *_pem fields win over the nested values mapping.
        for field in ("cert_pem", "key_pem", "ca_pem"):
            raw = entry.get(field)
            if raw is None:
                continue
            if not isinstance(raw, str):
                logger.warning(
                    "keycloak attribute %r type=tls %s must be a string; skipping",
                    attr_name,
                    field,
                )
                return False
            if raw.strip():
                setattr(rec, field, raw.encode("utf-8"))

        if rec.cert_pem is None and rec.key_pem is None and rec.ca_pem is None:
            logger.warning(
                "keycloak attribute %r type=tls requires cert_pem/key_pem/ca_pem "
                "(or values); skipping",
                attr_name,
            )
            return False
        return True

    def _fill_tsig(
        self, entry: dict[str, Any], rec: SecretRecord, *, attr_name: str, sid: str
    ) -> bool:
        """Brief: Fill TSIG name/secret/algorithm and allow/block extras.

        Inputs:
          - entry: JSON object with optional name/algorithm/secret and extras.
          - rec: Record to fill.
          - attr_name: Attribute name for log text.
          - sid: Secret id (TSIG name defaults to it).

        Outputs:
          - bool: True when a non-empty secret was filled.
        """

        rec.name = str(entry.get("name") or sid).strip() or None
        rec.algorithm = str(entry.get("algorithm") or "hmac-sha256").strip()
        raw_secret = entry.get("secret")
        if not isinstance(raw_secret, str) or not raw_secret.strip():
            logger.warning(
                "keycloak attribute %r type=tsig requires a non-empty secret; skipping",
                attr_name,
            )
            return False
        rec.secret = raw_secret.strip()
        rec.extra = {k: entry[k] for k in _TSIG_EXTRA_KEYS if k in entry}
        return True

    def _fill_token(self, entry: dict[str, Any], rec: SecretRecord, *, attr_name: str) -> bool:
        """Brief: Fill the token from token/value/secret fields.

        Inputs:
          - entry: JSON object with one of token/value/secret set.
          - rec: Record to fill.
          - attr_name: Attribute name for log text.

        Outputs:
          - bool: True when a non-empty token was filled.
        """

        for field in ("token", "value", "secret"):
            raw = entry.get(field)
            if raw is None:
                continue
            if not isinstance(raw, str):
                logger.warning(
                    "keycloak attribute %r type=token %s must be a string; skipping",
                    attr_name,
                    field,
                )
                return False
            token = raw.strip()
            if not token:
                logger.warning(
                    "keycloak attribute %r type=token %s must be non-empty; skipping",
                    attr_name,
                    field,
                )
                return False
            rec.token = token
            return True
        logger.warning(
            "keycloak attribute %r type=token requires token/value/secret; skipping",
            attr_name,
        )
        return False

    def _fill_credentials(
        self, entry: dict[str, Any], rec: SecretRecord, *, attr_name: str
    ) -> bool:
        """Brief: Fill username/password from credentials fields.

        Inputs:
          - entry: JSON object with username (or user) and password (or secret).
          - rec: Record to fill.
          - attr_name: Attribute name for log text.

        Outputs:
          - bool: True when both sides are non-empty strings.
        """

        user = entry.get("username")
        if user is None:
            user = entry.get("user")
        password = entry.get("password")
        if password is None:
            password = entry.get("secret")
        if (
            not isinstance(user, str)
            or not user.strip()
            or not isinstance(password, str)
            or not password.strip()
        ):
            logger.warning(
                "keycloak attribute %r type=credentials requires username and "
                "password; skipping",
                attr_name,
            )
            return False
        rec.username = user.strip()
        rec.password = password.strip()
        return True

    def _fill_dnssec(self, entry: dict[str, Any], rec: SecretRecord, *, attr_name: str) -> bool:
        """Brief: Fill DNSSEC zone/key metadata and the private key PEM.

        Inputs:
          - entry: JSON object with zone/key_type/algorithm/private_key_pem.
          - rec: Record to fill.
          - attr_name: Attribute name for log text.

        Outputs:
          - bool: True when a non-empty private_key_pem was filled.
        """

        from foghorn.utils import dns_names

        rec.zone = dns_names.normalize_name(entry.get("zone") or "")
        rec.key_type = str(entry.get("key_type") or "").strip().lower() or None
        rec.algorithm = str(entry.get("algorithm") or "ECDSAP256SHA256").strip()
        raw = entry.get("private_key_pem")
        if not isinstance(raw, str) or not raw.strip():
            logger.warning(
                "keycloak attribute %r type=dnssec requires private_key_pem; skipping",
                attr_name,
            )
            return False
        rec.private_key_pem = raw.encode("utf-8")
        return True

    def _record_from_entry(self, entry: dict[str, Any], *, sid: str) -> SecretRecord | None:
        """Brief: Build a SecretRecord from a JSON catalog-shape attribute object.

        Inputs:
          - entry: JSON object mirroring the catalog entry shape (``type`` plus
            type-specific material fields).
          - sid: Foghorn secret id for record identity and log text.

        Outputs:
          - SecretRecord, or None when the entry is unusable (warned; attribute
            names only, never values). Unknown types keep non-secret meta only,
            matching the catalog/inline/file backends.
        """

        attr_name = self._prefix + sid
        try:
            secret_type = resolve_secret_type(entry, entry_id=sid)
        except ValueError:
            logger.warning(
                "keycloak attribute %r uses legacy 'kind'; rename it to 'type'; " "skipping",
                attr_name,
            )
            return None
        if not secret_type:
            logger.warning(
                "keycloak attribute %r has no 'type'; skipping (keys=%s)",
                attr_name,
                sorted(str(k) for k in entry),
            )
            return None

        rec = SecretRecord(id=sid, type=secret_type, backend_id=self.backend_id)

        if secret_type == "tls":
            ok = self._fill_tls(entry, rec, attr_name=attr_name)
        elif secret_type == "tsig":
            ok = self._fill_tsig(entry, rec, attr_name=attr_name, sid=sid)
        elif secret_type == "token":
            ok = self._fill_token(entry, rec, attr_name=attr_name)
        elif secret_type == "credentials":
            ok = self._fill_credentials(entry, rec, attr_name=attr_name)
        elif secret_type == "dnssec":
            ok = self._fill_dnssec(entry, rec, attr_name=attr_name)
        elif secret_type == "gnupg":
            # Reserved: accept and store opaque meta only (no secret blobs).
            rec.meta = nonsecret_entry_meta(entry)
            ok = True
        else:
            logger.warning(
                "keycloak attribute %r has unknown type %r; storing non-secret " "meta only",
                attr_name,
                secret_type,
            )
            rec.meta = nonsecret_entry_meta(entry)
            ok = True

        return rec if ok else None

    def _record_from_attribute(self, sid: str, raw: str) -> SecretRecord | None:
        """Brief: Materialize one attribute value into a SecretRecord.

        Inputs:
          - sid: Foghorn secret id (attribute name with the prefix removed).
          - raw: Attribute value text — a JSON object or a plain string.

        Outputs:
          - SecretRecord, or None when the value is malformed/unusable (warned).
            Plain strings become type ``token`` records; JSON values starting
            with ``{`` that fail to parse are treated as malformed (skipped)
            rather than misread as tokens.
        """

        attr_name = self._prefix + sid
        if raw.startswith("{"):
            try:
                entry = json.loads(raw)
            except ValueError:
                logger.warning("keycloak attribute %r is not valid JSON; skipping", attr_name)
                return None
            if not isinstance(entry, dict):
                logger.warning("keycloak attribute %r is not a JSON object; skipping", attr_name)
                return None
            return self._record_from_entry(entry, sid=sid)

        return SecretRecord(id=sid, type="token", token=raw, backend_id=self.backend_id)

    # -- SecretsStore interface -------------------------------------------

    def validate_connection(self) -> bool:
        """Brief: Return True when the token and entity fetch both succeed.

        Inputs:
          - None.

        Outputs:
          - bool: True when Keycloak is reachable and the configured entity
            exists.
        """

        try:
            self._bearer_token()
            self._entity_attributes()
            return True
        except Exception:
            logger.debug("KeycloakSecrets validate_connection failed", exc_info=True)
            return False

    def get(self, secret_id: str) -> SecretRecord | None:
        """Brief: Fetch one secret by id.

        Inputs:
          - secret_id: Foghorn secret id (the attribute ``<prefix><id>`` on the
            configured entity).

        Outputs:
          - SecretRecord or None when the attribute is missing/malformed.

        Raises:
          - RuntimeError when the configured entity is not found.
          - requests.RequestException on transport failures.
        """

        sid = str(secret_id or "").strip()
        if not sid:
            return None
        attrs = self._entity_attributes()
        raw = self._attribute_value(attrs, self._prefix + sid)
        if raw is None:
            logger.debug(
                "keycloak attribute %r not found on entity %r",
                self._prefix + sid,
                self._entity_name,
            )
            return None
        return self._record_from_attribute(sid, raw)

    def list(self, type: str | None = None) -> list[SecretRecord]:
        """Brief: List secrets, optionally filtered by type.

        Inputs:
          - type: Optional type filter (tls/tsig/token/credentials/dnssec/gnupg).

        Outputs:
          - list[SecretRecord] sorted by secret id; malformed attributes are
            warned and skipped.

        Raises:
          - RuntimeError when the configured entity is not found.
          - requests.RequestException on transport failures.
        """

        type_n = str(type).strip().lower() if type else None
        attrs = self._entity_attributes()
        out: list[SecretRecord] = []
        for key in sorted(attrs.keys()):
            if not key.startswith(self._prefix):
                continue
            sid = key[len(self._prefix) :]
            if not sid:
                continue
            raw = self._attribute_value(attrs, key)
            if raw is None:
                continue
            rec = self._record_from_attribute(sid, raw)
            if rec is None:
                continue
            if type_n and str(rec.type).lower() != type_n:
                continue
            out.append(rec)
        return out

    def put(self, record: SecretRecord) -> None:
        """Brief: Refuse writes (Keycloak is the source of truth).

        Inputs:
          - record: SecretRecord (ignored).

        Outputs:
          - None.

        Raises:
          - NotImplementedError always.
        """

        raise NotImplementedError(
            "KeycloakSecrets backend is read-only; manage secrets via the "
            "Keycloak Admin UI or Admin REST API"
        )

    def reload(self) -> None:
        """Brief: Invalidate the cached token and refetch the entity.

        Inputs:
          - None.

        Outputs:
          - None.

        Raises:
          - RuntimeError / requests.RequestException when the refetch fails
            (the router logs reload failures and continues).
        """

        with self._lock:
            self._access_token = None
            self._token_expiry = 0.0
        self._entity_attributes()

    def close(self) -> None:
        """Brief: Close the HTTP session.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        try:
            self._session.close()
        except Exception:
            logger.debug("KeycloakSecrets close failed", exc_info=True)
