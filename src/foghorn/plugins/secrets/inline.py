"""In-config (inline) secrets store.

Brief:
  Loads named secrets from YAML catalog entries whose material is embedded
  in the config mapping (token/secret/PEM strings). File path fields are
  rejected; use the ``file`` backend for filesystem material.

Inputs:
  - config.entries: list of secret entry mappings with inline values

Outputs:
  - InlineSecrets instance implementing SecretsStore.
"""

from __future__ import annotations

import logging
from typing import Any

from .base import (
    SecretRecord,
    SecretsStore,
    entry_keys_for_log,
    list_catalog_records,
    nonsecret_entry_meta,
    resolve_secret_type,
    secret_aliases,
)

logger = logging.getLogger(__name__)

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

_FILE_FIELD_KEYS = frozenset(
    {
        "path",
        "cert_file",
        "cert",
        "key_file",
        "key",
        "ca_file",
        "ca",
        "secret_file",
        "value_file",
        "token_file",
        "username_file",
        "user_file",
        "password_file",
        "private_key_file",
        "keys_dir",
        "root",
        "base_dir",
    }
)


def _reject_file_fields(entry: dict[str, Any], *, sid: str) -> None:
    """Brief: Raise when a file-path field appears on an inline entry.

    Inputs:
      - entry: Catalog entry mapping.
      - sid: Secret id for error text.

    Outputs:
      - None.

    Raises:
      - ValueError when any filesystem field is present.
    """

    bad = sorted(k for k in _FILE_FIELD_KEYS if k in entry and entry.get(k) is not None)
    if bad:
        raise ValueError(
            f"inline secrets entry {sid!r} has file fields {bad}; "
            "use module 'file' for path-backed secrets"
        )


@secret_aliases("inline", "config", "embedded", "literal")
class InlineSecrets(SecretsStore):
    """Brief: In-config secrets backend (no filesystem paths).

    Inputs (**config):
      - entries: Optional list of secret entry dicts with inline values.
      - writable: When true (default), put() updates the in-memory catalog.

    Outputs:
      - InlineSecrets instance.
    """

    @classmethod
    def connection_security(cls, config: dict[str, Any]) -> str:
        """Brief: The inline backend holds config material only (no network).

        Inputs:
          - config: Backend config mapping (unused).

        Outputs:
          - "local".
        """

        return "local"

    def __init__(self, **config: object) -> None:
        """Brief: Build in-memory catalog from inline entries.

        Inputs:
          - **config: See class docstring.

        Outputs:
          - None.
        """

        super().__init__(**config)
        if config.get("keys_dir") is not None and str(config.get("keys_dir") or "").strip():
            raise ValueError("inline secrets backend does not support keys_dir; use module 'file'")
        self._records: dict[str, SecretRecord] = {}
        self._writable = bool(config.get("writable", True))

        entries = config.get("entries")
        if isinstance(entries, list):
            for item in entries:
                if isinstance(item, dict):
                    self._ingest_entry(item)

    def _ingest_entry(self, entry: dict[str, Any]) -> None:
        """Brief: Parse one inline catalog entry into a SecretRecord.

        Inputs:
          - entry: Mapping with id/type and type-specific inline fields.

        Outputs:
          - None; stores into self._records.

        Raises:
          - ValueError when the legacy ``kind`` key appears without
            ``type``, when file path fields are present, or when required
            inline material is missing.

        Notes:
          - The legacy ``kind`` alias is removed; when both keys appear
            ``type`` wins and a stale ``kind`` is ignored.
        """

        sid = str(entry.get("id") or entry.get("name") or "").strip()
        secret_type = resolve_secret_type(entry, entry_id=sid)
        if not sid or not secret_type:
            logger.warning(
                "Ignoring secrets entry missing id/type (keys=%s)",
                entry_keys_for_log(entry),
            )
            return

        _reject_file_fields(entry, sid=sid)
        rec = SecretRecord(id=sid, type=secret_type, backend_id=self.backend_id)

        if secret_type == "tls":
            if entry.get("cert_pem"):
                rec.cert_pem = str(entry.get("cert_pem")).encode("utf-8")
            if entry.get("key_pem"):
                rec.key_pem = str(entry.get("key_pem")).encode("utf-8")
            if entry.get("ca_pem"):
                rec.ca_pem = str(entry.get("ca_pem")).encode("utf-8")
            if rec.cert_pem is None and rec.key_pem is None and rec.ca_pem is None:
                raise ValueError(
                    f"inline secrets entry {sid!r} type=tls requires "
                    "cert_pem and/or key_pem and/or ca_pem"
                )

        elif secret_type == "tsig":
            rec.name = str(entry.get("name") or sid).strip() or None
            rec.algorithm = str(entry.get("algorithm") or "hmac-sha256").strip()
            if entry.get("secret") is None:
                raise ValueError(f"inline secrets entry {sid!r} type=tsig requires secret")
            secret_s = str(entry.get("secret")).strip()
            if not secret_s:
                raise ValueError(f"inline secrets entry {sid!r} type=tsig secret must be non-empty")
            rec.secret = secret_s
            extra: dict[str, Any] = {}
            for k in _TSIG_EXTRA_KEYS:
                if k in entry:
                    extra[k] = entry[k]
            rec.extra = extra

        elif secret_type == "token":
            token_field = next(
                (k for k in ("token", "value", "secret") if entry.get(k) is not None),
                None,
            )
            if token_field is None:
                raise ValueError(
                    f"inline secrets entry {sid!r} type=token requires " "token, value, or secret"
                )
            token_s = str(entry.get(token_field)).strip()
            if not token_s:
                raise ValueError(
                    f"inline secrets entry {sid!r} type=token {token_field} must be non-empty"
                )
            rec.token = token_s

        elif secret_type == "credentials":
            user = entry.get("username")
            if user is None:
                user = entry.get("user")
            password = entry.get("password")
            if password is None:
                password = entry.get("secret")
            if user is None or password is None:
                raise ValueError(
                    f"inline secrets entry {sid!r} type=credentials requires "
                    "username (or user) and password (or secret)"
                )
            user_s = str(user).strip()
            pass_s = str(password).strip()
            if not user_s or not pass_s:
                raise ValueError(
                    f"inline secrets entry {sid!r} type=credentials username/"
                    "password must be non-empty"
                )
            rec.username = user_s
            rec.password = pass_s

        elif secret_type == "dnssec":
            from foghorn.utils import dns_names

            rec.zone = dns_names.normalize_name(entry.get("zone") or "")
            rec.key_type = str(entry.get("key_type") or "").strip().lower() or None
            rec.algorithm = str(entry.get("algorithm") or "ECDSAP256SHA256").strip()
            raw = entry.get("private_key_pem")
            if raw is None:
                raise ValueError(
                    f"inline secrets entry {sid!r} type=dnssec requires private_key_pem"
                )
            rec.private_key_pem = (
                bytes(raw) if isinstance(raw, (bytes, bytearray)) else str(raw).encode("utf-8")
            )

        elif secret_type == "gnupg":
            # Reserved: accept and store opaque meta only.
            rec.meta = nonsecret_entry_meta(entry)
        else:
            logger.warning(
                "Unknown secrets type %r for id %r; storing non-secret meta only",
                secret_type,
                sid,
            )
            rec.meta = nonsecret_entry_meta(entry)

        self._records[sid] = rec

    def validate_connection(self) -> bool:
        """Brief: Always True for an in-memory inline catalog.

        Inputs:
          - None.

        Outputs:
          - bool: True.
        """

        return True

    def get(self, secret_id: str) -> SecretRecord | None:
        """Brief: Fetch one secret by id.

        Inputs:
          - secret_id: Catalog id.

        Outputs:
          - SecretRecord or None.
        """

        rec = self._records.get(str(secret_id).strip())
        if rec is None:
            return None
        return SecretRecord(
            id=rec.id,
            type=rec.type,
            backend_id=self.backend_id or rec.backend_id,
            cert_pem=rec.cert_pem,
            key_pem=rec.key_pem,
            ca_pem=rec.ca_pem,
            cert_path=rec.cert_path,
            key_path=rec.key_path,
            ca_path=rec.ca_path,
            name=rec.name,
            algorithm=rec.algorithm,
            secret=rec.secret,
            token=rec.token,
            username=rec.username,
            password=rec.password,
            zone=rec.zone,
            key_type=rec.key_type,
            private_key_pem=rec.private_key_pem,
            extra=dict(rec.extra or {}),
            meta=dict(rec.meta or {}),
        )

    def list(self, type: str | None = None) -> list[SecretRecord]:
        """Brief: List secrets optionally filtered by type.

        Inputs:
          - type: Optional type filter.

        Outputs:
          - list[SecretRecord].
        """

        return list_catalog_records(self._records, self.get, type)

    def put(self, record: SecretRecord) -> None:
        """Brief: Persist a secret into the in-memory catalog.

        Inputs:
          - record: SecretRecord to store.

        Outputs:
          - None.
        """

        if not self._writable:
            raise RuntimeError("InlineSecrets backend is read-only")

        sid = str(record.id).strip()
        if not sid:
            raise ValueError("SecretRecord.id is required for put()")

        self._records[sid] = SecretRecord(
            id=sid,
            type=str(record.type).strip().lower(),
            backend_id=self.backend_id,
            cert_pem=record.cert_pem,
            key_pem=record.key_pem,
            ca_pem=record.ca_pem,
            name=record.name,
            algorithm=record.algorithm,
            secret=record.secret,
            token=record.token,
            username=record.username,
            password=record.password,
            zone=record.zone,
            key_type=record.key_type,
            private_key_pem=record.private_key_pem,
            extra=dict(record.extra or {}),
            meta=dict(record.meta or {}),
        )

    def reload(self) -> None:
        """Brief: Rebuild catalog from original config.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        cfg = dict(self._config)
        self._records.clear()
        entries = cfg.get("entries")
        if isinstance(entries, list):
            for item in entries:
                if isinstance(item, dict):
                    self._ingest_entry(item)
