"""Abstract base for secrets backends.

Brief:
  Defines SecretRecord types and the SecretsStore interface used by file,
  inline, catalog (JSON/YAML), MySQL, and related secret backends. Concrete
  stores are discovered via registry aliases (same pattern as cache/querylog
  plugins).

Inputs:
  - Backend constructors take free-form config mappings from secrets.backends[].

Outputs:
  - SecretRecord / SecretsStore types and secret_aliases decorator.
"""

from __future__ import annotations

import builtins
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

SECRET_TYPES = frozenset({"tls", "tsig", "token", "credentials", "dnssec", "gnupg"})

# Catalog identity fields stripped from gnupg/unknown-type meta.
SECRET_IDENTITY_KEYS = frozenset({"id", "name", "kind", "type", "comment"})

# Secret-bearing keys never logged or stored in opaque meta.
SECRET_FIELD_KEYS = frozenset(
    {
        "token",
        "value",
        "secret",
        "username",
        "user",
        "password",
        "cert_pem",
        "key_pem",
        "ca_pem",
        "private_key_pem",
        "values",
        "value_file",
        "token_file",
        "secret_file",
        "username_file",
        "user_file",
        "password_file",
        "cert_file",
        "key_file",
        "ca_file",
        "private_key_file",
        "cert",
        "key",
        "ca",
        # Audit A6: secret-bearing names seen in real backend/plugin configs
        # (keycloak client_secret, unifi api_key, passphrase / auth_token /
        # cookie_secret). Keep SECRET_FIELD_KEYS the single source of truth for
        # opaque-meta stripping and display redaction.
        "client_secret",
        "api_key",
        "passphrase",
        "auth_token",
        "cookie_secret",
    }
)

# Accepted type aliases normalized to the canonical SECRET_TYPES value.
SECRET_TYPE_ALIASES: dict[str, str] = {
    "credential": "credentials",
    "creds": "credentials",
    "userpass": "credentials",
    "basic_auth": "credentials",
    "login": "credentials",
}


def normalize_secret_type(raw: object) -> str:
    """Brief: Normalize a catalog type string to a canonical type.

    Inputs:
      - raw: Entry type value.

    Outputs:
      - Lowercased canonical type (aliases mapped); empty when unset.
    """

    text = str(raw or "").strip().lower()
    if not text:
        return ""
    return SECRET_TYPE_ALIASES.get(text, text)


def resolve_secret_type(entry: dict[str, Any], *, entry_id: str = "") -> str:
    """Brief: Canonical secret type from an entry's ``type`` key.

    Inputs:
      - entry: Catalog entry mapping.
      - entry_id: Entry id used to name the entry in errors (may be empty).

    Outputs:
      - Lowercased canonical type (aliases mapped); empty when unset.

    Raises:
      - ValueError: When ``kind`` appears without ``type``; the legacy
        ``kind`` alias is removed and must be renamed.

    Notes:
      - When both keys appear ``type`` wins; a stale ``kind`` is ignored.
    """

    secret_type = normalize_secret_type(entry.get("type"))
    if not secret_type and "kind" in entry:
        raise ValueError(
            f"secrets entry {entry_id or '<unknown>'!r} uses legacy 'kind'; " "rename it to 'type'"
        )
    return secret_type


def entry_keys_for_log(entry: dict[str, Any]) -> list[str]:
    """Brief: Sorted entry key names safe to log (no values).

    Inputs:
      - entry: Catalog entry mapping.

    Outputs:
      - Sorted list of key names present on the entry.
    """

    return sorted(str(k) for k in entry)


def nonsecret_entry_meta(entry: dict[str, Any]) -> dict[str, Any]:
    """Brief: Copy entry fields safe for opaque meta storage.

    Inputs:
      - entry: Catalog entry mapping.

    Outputs:
      - dict excluding identity and secret-bearing keys.
    """

    return {
        k: v
        for k, v in entry.items()
        if k not in SECRET_IDENTITY_KEYS and k not in SECRET_FIELD_KEYS
    }


def list_catalog_records(
    records: dict[str, SecretRecord],
    get: Callable[[str], SecretRecord | None],
    type: str | None = None,
) -> list[SecretRecord]:
    """Brief: List catalog records sorted by id, optionally filtered by type.

    Inputs:
      - records: Backend record catalog keyed by secret id.
      - get: Callable returning the materialized record for an id (or None).
      - type: Optional type filter (tls/tsig/token/credentials/dnssec/gnupg).

    Outputs:
      - list[SecretRecord]: Matching records sorted by secret id.
    """

    type_n = str(type).strip().lower() if type else None
    out: list[SecretRecord] = []
    for sid in sorted(records.keys()):
        rec = get(sid)
        if rec is None:
            continue
        if type_n and str(rec.type).lower() != type_n:
            continue
        out.append(rec)
    return out


def secret_aliases(*aliases: str) -> Callable[[type], type]:
    """Brief: Decorator to set discovery aliases on a SecretsStore subclass.

    Inputs:
      - *aliases: Variable number of alias strings.

    Outputs:
      - Callable that applies aliases to a SecretsStore subclass and returns it.
    """

    def _wrap(cls: type) -> type:
        # setattr: dynamic attribute write on an arbitrary subclass; direct
        # assignment is rejected by mypy for a bare `type` annotation.
        setattr(cls, "aliases", tuple(aliases))  # noqa: B010
        return cls

    return _wrap


@dataclass
class SecretRecord:
    """Brief: One named secret retrieved from a backend.

    Inputs (fields):
      - id: Secret id within the backend.
      - type: tls | tsig | token | credentials | dnssec | gnupg.
      - backend_id: Owning backend instance id (set by router when known).
      - Type-specific optional fields (tls PEMs, tsig name/secret, credentials
        username/password, etc.).
      - meta: Optional free-form metadata (never logged as secrets).

    Outputs:
      - Immutable-ish record; callers must not log secret-bearing fields.
    """

    id: str
    type: str
    backend_id: str | None = None
    # tls
    cert_pem: bytes | None = None
    key_pem: bytes | None = None
    ca_pem: bytes | None = None
    # Optional original filesystem paths (file backend); preferred over temp PEMs.
    cert_path: str | None = None
    key_path: str | None = None
    ca_path: str | None = None
    # tsig
    name: str | None = None
    algorithm: str | None = None
    secret: str | None = None
    # token
    token: str | None = None
    # credentials (username + password login pairs)
    username: str | None = None
    password: str | None = None
    # dnssec
    zone: str | None = None
    key_type: str | None = None  # ksk | zsk
    private_key_pem: bytes | None = None
    # opaque extras (scopes, allow lists, etc. for tsig keys)
    extra: dict[str, Any] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)

    def as_tsig_key_dict(self) -> dict[str, Any]:
        """Brief: Project this record into a TSIG key config dict.

        Inputs:
          - None (uses self).

        Outputs:
          - dict with name/secret/algorithm plus any extra allow/block fields.
        """

        out: dict[str, Any] = dict(self.extra or {})
        if self.name:
            out["name"] = self.name
        if self.secret is not None:
            out["secret"] = self.secret
        out["algorithm"] = self.algorithm or "hmac-sha256"
        return out


class SecretsStore:
    """Brief: Base class for a single secrets backend instance.

    Inputs:
      - Subclasses accept backend-specific **config in __init__.

    Outputs:
      - SecretsStore interface for get/list/put/validate/reload/close.

    Notes:
      - Process-wide multi-backend resolution is handled by SecretsRouter.
    """

    aliases: tuple[str, ...] = ()

    @classmethod
    def connection_security(cls, config: dict[str, Any]) -> str:
        """Brief: Classify this backend's transport security for a config.

        Inputs:
          - config: Backend config mapping (secrets.backends[].config).

        Outputs:
          - str: "local" (no network transport), "encrypted" (TLS or other
            encryption), or "plaintext" (unencrypted network transport).

        Notes:
          - The default is "plaintext" so custom/dotted-path backends fail
            closed: the router rejects plaintext backends unless
            secrets.allow_insecure is true. Local backends override to
            "local"; remote backends override with their own check.
          - Classification must not connect or raise for ordinary configs;
            malformed config is reported by __init__.
        """

        return "plaintext"

    def __init__(self, **config: object) -> None:
        """Brief: Initialize with backend-specific configuration.

        Inputs:
          - **config: Free-form backend options from secrets.backends[].config.

        Outputs:
          - None in base; subclasses perform setup.
        """

        self.backend_id: str | None = None
        self._config = dict(config)

    def validate_connection(self) -> bool:
        """Brief: Return True when the backend is usable.

        Inputs:
          - None.

        Outputs:
          - bool: True when probe succeeds (file paths ok / DB reachable).
        """

        raise NotImplementedError("SecretsStore.validate_connection() must be implemented")

    def get(self, secret_id: str) -> SecretRecord | None:
        """Brief: Fetch one secret by id within this backend.

        Inputs:
          - secret_id: Secret identifier.

        Outputs:
          - SecretRecord or None when missing.
        """

        raise NotImplementedError("SecretsStore.get() must be implemented")

    def list(self, type: str | None = None) -> list[SecretRecord]:
        """Brief: List secrets, optionally filtered by type.

        Inputs:
          - type: Optional type filter (tls/tsig/token/credentials/dnssec/gnupg).

        Outputs:
          - list[SecretRecord] (may omit secret material for some backends).
        """

        raise NotImplementedError("SecretsStore.list() must be implemented")

    def put(self, record: SecretRecord) -> None:
        """Brief: Persist or replace a secret (writable backends).

        Inputs:
          - record: SecretRecord to store.

        Outputs:
          - None.

        Raises:
          - NotImplementedError when the backend is read-only.
        """

        raise NotImplementedError(f"{type(self).__name__} does not support put()")

    def reload(self) -> None:
        """Brief: Refresh cached material from the underlying store.

        Inputs:
          - None.

        Outputs:
          - NotImplementedError when reload is called.
        """
        raise NotImplementedError("SecretsStore.reload() must be implemented")

    def close(self) -> None:
        """Brief: Release backend resources.

        Inputs:
          - None.

        Outputs:
          - None; default is a no-op.
        """

        return

    def get_tsig_keys(
        self,
        *,
        secret_ids: Sequence[str] | None = None,
        type: str | None = "tsig",
    ) -> builtins.list[dict[str, Any]]:
        """Brief: Return TSIG key dicts from this backend.

        Inputs:
          - secret_ids: Optional explicit ids; when None, list by type.
          - type: Type filter when listing (default tsig).

        Outputs:
          - list of TSIG key config dicts (name/secret/algorithm/...).
        """

        records: list[SecretRecord] = []
        if secret_ids:
            for sid in secret_ids:
                rec = self.get(str(sid))
                if rec is not None:
                    records.append(rec)
        else:
            records = self.list(type=type)
        out: list[dict[str, Any]] = []
        for rec in records:
            if str(rec.type).lower() != "tsig":
                continue
            key = rec.as_tsig_key_dict()
            if key.get("name") and key.get("secret"):
                out.append(key)
        return out

    def get_dnssec_keys_for_zone(
        self,
        zone: str,
        *,
        ksk_id: str | None = None,
        zsk_id: str | None = None,
    ) -> tuple[SecretRecord | None, SecretRecord | None]:
        """Brief: Resolve KSK/ZSK records for a zone.

        Inputs:
          - zone: Zone apex (with or without trailing dot).
          - ksk_id / zsk_id: Optional explicit secret ids.

        Outputs:
          - (ksk_record_or_None, zsk_record_or_None).
        """

        from foghorn.utils import dns_names

        zone_n = dns_names.normalize_name(zone)

        def _match(rec: SecretRecord, key_type: str) -> bool:
            if str(rec.type).lower() != "dnssec":
                return False
            if str(rec.key_type or "").lower() != key_type:
                return False
            rec_zone = dns_names.normalize_name(rec.zone or "")
            return rec_zone == zone_n

        ksk: SecretRecord | None = None
        zsk: SecretRecord | None = None
        if ksk_id:
            ksk = self.get(str(ksk_id))
        if zsk_id:
            zsk = self.get(str(zsk_id))
        if ksk is None or zsk is None:
            for rec in self.list(type="dnssec"):
                if ksk is None and _match(rec, "ksk"):
                    ksk = rec
                if zsk is None and _match(rec, "zsk"):
                    zsk = rec
                if ksk is not None and zsk is not None:
                    break
        return ksk, zsk
