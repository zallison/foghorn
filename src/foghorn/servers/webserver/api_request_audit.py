"""Append-only API request auditing with sensitive-data redaction.

Brief:
  Provides a best-effort request audit sink for the admin HTTP API that writes
  one row per request into a SQLite database. The table is append-only via
  SQL triggers that abort UPDATE/DELETE operations.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timezone
from pathlib import Path
from typing import Any

from foghorn.plugins.secrets.base import SECRET_FIELD_KEYS
from foghorn.utils.exception_logging import warn_suppressed_exception

logger = logging.getLogger("foghorn.webserver")

_API_ALIAS_PREFIXES = (
    "/api/",
    "/config",
    "/stats",
    "/traffic",
    "/health",
    "/about",
    "/ready",
    "/logs",
    "/query_log",
    "/reload",
    "/restart",
)
# Legacy fallback regex, used only when foghorn.servers.webserver.config_helpers
# cannot be imported. The shared is_sensitive_key predicate is the source of
# truth for key-name sensitivity so audit captures never diverge from the
# /config endpoint redaction (audit findings #22/#35).
_SENSITIVE_KEY_RE = re.compile(
    r"(pass|password|passwd|secret|token|api[-_]?key|authorization|cookie|session|credential|private[-_]?key)",
    re.IGNORECASE,
)
# URL/DSN-bearing keys whose scalar value may embed userinfo credentials
# ("scheme://user:pass@host"); redacted only when the value carries userinfo.
# Mirrors the credential-URL rule in servers/webserver/config_helpers.py.
_CREDENTIAL_URL_KEY_FRAGMENTS = ("dsn", "url")
_URL_USERINFO_RE = re.compile(r"://[^/@\s]+@", re.IGNORECASE)
_SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "cookie",
    "set-cookie",
}
_DEFAULT_AUDIT_RETENTION_MAX_RECORDS = 100_000
_DEFAULT_AUDIT_RETENTION_MAX_DB_BYTES = 128 * 1024 * 1024
_DEFAULT_AUDIT_RETENTION_PRUNE_EVERY_N_INSERTS = 100
_WAL_CHECKPOINT_MAX_ATTEMPTS = 3
_WAL_CHECKPOINT_RETRY_DELAY_SECONDS = 0.05


def is_api_request_path(path: str) -> bool:
    """Brief: Return whether a request path is considered an admin API call.

    Inputs:
      - path: HTTP request path.

    Outputs:
      - bool.
    """

    path_text = str(path or "")
    return path_text.startswith(_API_ALIAS_PREFIXES)


def _iso_utc_now() -> str:
    """Brief: Return current UTC timestamp in ISO-8601 format.

    Inputs:
      - None.

    Outputs:
      - str UTC timestamp.
    """

    return datetime.now(UTC).isoformat()


def _is_credential_url_key(key_text: str) -> bool:
    """Brief: Return True when a key name denotes a URL/DSN-bearing field.

    Inputs:
      - key_text: Lowercased candidate key.

    Outputs:
      - bool: True when the key contains a credential-URL fragment
        (``dsn``/``url``).
    """

    lowered = str(key_text or "").strip().lower()
    return any(fragment in lowered for fragment in _CREDENTIAL_URL_KEY_FRAGMENTS)


def _looks_sensitive_key(key: str) -> bool:
    """Brief: Return True when the key name implies a secret value.

    Inputs:
      - key: Candidate dictionary/header/query key.

    Outputs:
      - bool.

    Notes:
      - Aligned with the /config endpoint redaction (audit finding #22): every
        SECRET_FIELD_KEYS entry is sensitive for audit purposes (the secrets
        area's "never log" contract — e.g. ``value``/``username``/``user``/
        ``cert_pem``), and any key matching the shared config-redaction
        predicate (``is_sensitive_key``) is sensitive too. The module regex is
        kept only as a fallback when the webserver package cannot be imported.
    """

    key_text = str(key or "").strip().lower()
    if key_text in _SENSITIVE_HEADER_NAMES:
        return True
    if key_text in SECRET_FIELD_KEYS:
        return True
    try:
        from foghorn.servers.webserver.config_helpers import is_sensitive_key
    except ImportError:  # pragma: no cover - defensive fallback
        logger.debug(
            "config_helpers import failed; using local audit key regex fallback",
            exc_info=True,
        )
        return bool(_SENSITIVE_KEY_RE.search(key_text))
    return is_sensitive_key(key_text)


def _digest_text(value: str) -> str:
    """Brief: Return short sha256 digest marker for redacted values.

    Inputs:
      - value: Raw sensitive value.

    Outputs:
      - str marker in format [REDACTED:sha256:...].
    """

    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    return f"[REDACTED:sha256:{digest}]"


_YAML_LINE_RE = re.compile(r"^(\s*(?:-\s*)?)([A-Za-z0-9_.\-]+)\s*:\s*(.*)$")
_YAML_BLOCK_INDICATORS = frozenset({"|", "|-", "|+", ">", ">-", ">+"})


def _redact_yaml_text(raw_yaml: str) -> str:
    """Brief: Redact sensitive values inside a raw YAML config document.

    Inputs:
      - raw_yaml: Raw YAML text captured from an audited request body.

    Outputs:
      - YAML text where sensitive key values are replaced with digest markers;
        non-sensitive lines keep their original shape.

    Notes:
      - Handles inline values and list items (``key: value``, ``- key: value``).
      - Sensitive keys with empty values or block-scalar indicators redact
        every subsequent more-indented line.
    """

    out: list[str] = []
    redacted_parent_indent: int | None = None
    for line in raw_yaml.splitlines():
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())

        if redacted_parent_indent is not None:
            if not stripped:
                out.append(line)
                continue
            if indent > redacted_parent_indent:
                out.append(" " * indent + _digest_text(stripped))
                continue
            redacted_parent_indent = None

        match = _YAML_LINE_RE.match(line)
        if match is None:
            out.append(line)
            continue
        lead, key, value = match.groups()
        if not _looks_sensitive_key(key):
            value_text = value.strip()
            if _is_credential_url_key(key) and value_text and _URL_USERINFO_RE.search(value_text):
                # URL/DSN-bearing key carrying embedded userinfo credentials.
                out.append(f"{lead}{key}: {_digest_text(value_text)}")
            else:
                out.append(line)
            continue

        value_text = value.strip()
        if value_text in _YAML_BLOCK_INDICATORS:
            # Block-scalar indicators carry no secret; the body lines below
            # are redacted line-by-line.
            redacted_parent_indent = indent
            out.append(line)
        elif value_text:
            out.append(f"{lead}{key}: {_digest_text(value_text)}")
        else:
            # Nested mapping or block scalar under a sensitive key: redact the
            # whole indented body.
            redacted_parent_indent = indent
            out.append(line)
    return "\n".join(out)


def redact_sensitive(value: Any, *, key: str | None = None) -> Any:
    """Brief: Recursively redact sensitive fields from a value.

    Inputs:
      - value: Arbitrary object (mapping/list/scalar).
      - key: Optional parent key associated with value.

    Outputs:
      - Redacted value with original shape preserved where possible.

    Notes:
      - Keys are redacted per ``_looks_sensitive_key`` (shared predicate +
        SECRET_FIELD_KEYS); URL/DSN-bearing keys are additionally redacted
        when their string value embeds userinfo credentials.
    """

    if key is not None and _looks_sensitive_key(key):
        return _digest_text(str(value or ""))

    if (
        key is not None
        and _is_credential_url_key(key)
        and isinstance(value, str)
        and _URL_USERINFO_RE.search(value)
    ):
        return _digest_text(value)

    if key == "raw_yaml" and isinstance(value, str):
        return _redact_yaml_text(value)

    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_text = str(k)
            out[key_text] = redact_sensitive(v, key=key_text)
        return out

    if isinstance(value, list):
        return [redact_sensitive(item, key=key) for item in value]

    if isinstance(value, tuple):
        return [redact_sensitive(item, key=key) for item in value]

    return value


def redact_headers(headers: dict[str, Any]) -> dict[str, Any]:
    """Brief: Redact sensitive HTTP header values.

    Inputs:
      - headers: Header mapping.

    Outputs:
      - dict with secret-like header values redacted.
    """

    out: dict[str, Any] = {}
    for k, v in dict(headers or {}).items():
        key_text = str(k)
        if _looks_sensitive_key(key_text):
            out[key_text] = _digest_text(str(v or ""))
        else:
            out[key_text] = v
    return out


def _resolve_default_db_path(config_path: str | None) -> Path | None:
    """Brief: Resolve default SQLite path for API audit logs.

    Inputs:
      - config_path: Optional active config file path.

    Outputs:
      - Path to the default sqlite file next to the config file, or None when
        config_path is unknown (no safe default location exists).

    Notes:
      - The historical ``Path.cwd()`` fallback is intentionally removed: audit
        rows carry request metadata and must not be scattered into whatever
        working directory the process happens to start in.
    """

    if isinstance(config_path, str) and config_path.strip():
        base_dir = Path(config_path).expanduser().resolve().parent
        return base_dir / "api-request-audit.sqlite3"
    return None


def _enforce_audit_db_path(path: Path) -> Path:
    """Brief: Contain the API audit DB path under server.data_root when set.

    Inputs:
      - path: Resolved audit database path.

    Outputs:
      - Path: Contained (absolute) path; unchanged when data_root is unset.

    Raises:
      - ValueError: When the path escapes server.data_root.
    """

    try:
        from foghorn.utils.safe_paths import enforce_data_root_path, get_data_root
    except ImportError:  # pragma: no cover - safe_paths ships with foghorn
        return path
    if get_data_root() is None:
        return path
    return Path(enforce_data_root_path(str(path), kind="API audit db_path"))


def _resolve_db_path(web_cfg: dict[str, Any], config_path: str | None) -> Path | None:
    """Brief: Resolve configured SQLite path for API audit logs.

    Inputs:
      - web_cfg: server.http/webserver config mapping.
      - config_path: Optional active config file path.

    Outputs:
      - Path to SQLite database file, or None when no explicit db_path is
        configured and config_path is unknown. An explicit relative db_path
        still resolves against the config dir (or CWD as last resort) because
        it is explicit operator intent.
    """

    audit_cfg = web_cfg.get("api_request_audit")
    db_path_obj: object | None = None
    if isinstance(audit_cfg, dict):
        db_path_obj = audit_cfg.get("db_path")

    if isinstance(db_path_obj, str) and db_path_obj.strip():
        p = Path(db_path_obj).expanduser()
        if not p.is_absolute():
            if isinstance(config_path, str) and config_path.strip():
                p = Path(config_path).expanduser().resolve().parent / p
            else:
                p = Path.cwd() / p
        return _enforce_audit_db_path(p.resolve())
    default_path = _resolve_default_db_path(config_path)
    if default_path is None:
        return None
    return _enforce_audit_db_path(default_path)


@dataclass
class ApiRequestAuditLogger:
    """Brief: Append-only SQLite logger for API request audit events.

    Inputs:
      - enabled: Whether logging is active.
      - db_path: Path to SQLite file.

    Outputs:
      - Logger instance with log_event() method for request records.
    """

    enabled: bool
    db_path: Path | None = None
    retention_max_records: int | None = None
    retention_max_age_seconds: float | None = None
    retention_max_db_bytes: int | None = None
    retention_prune_every_n_inserts: int = 100

    def __post_init__(self) -> None:
        """Brief: Initialize lock and schema state.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        self._lock = threading.RLock()
        self._schema_ready = False

    @classmethod
    def from_web_cfg(
        cls, web_cfg: dict[str, Any], *, config_path: str | None = None
    ) -> ApiRequestAuditLogger:
        """Brief: Build logger from webserver configuration.

        Inputs:
          - web_cfg: server.http/webserver config mapping.
          - config_path: Optional active config path.

        Outputs:
          - ApiRequestAuditLogger configured from api_request_audit options.
        """

        audit_cfg = web_cfg.get("api_request_audit")
        enabled = True
        if isinstance(audit_cfg, dict) and "enabled" in audit_cfg:
            enabled = bool(audit_cfg.get("enabled"))

        if not enabled:
            return cls(enabled=False, db_path=None)

        explicit_db_path = isinstance(audit_cfg, dict) and bool(
            str(audit_cfg.get("db_path") or "").strip()
        )
        db_path = _resolve_db_path(web_cfg, config_path)
        if db_path is None:
            # Fail closed: without an explicit db_path and without a config
            # file there is no safe default location for the audit database.
            logger.warning(
                "API request audit is enabled but server.http.api_request_audit.db_path is unset and no config file path is known; disabling audit logging (set server.http.api_request_audit.db_path explicitly)",
            )
            return cls(enabled=False, db_path=None)
        retention_max_records: int | None = int(_DEFAULT_AUDIT_RETENTION_MAX_RECORDS)
        retention_max_age_seconds: float | None = None
        retention_max_db_bytes: int | None = int(_DEFAULT_AUDIT_RETENTION_MAX_DB_BYTES)
        retention_prune_every_n_inserts = int(_DEFAULT_AUDIT_RETENTION_PRUNE_EVERY_N_INSERTS)

        if isinstance(audit_cfg, dict):
            raw_max_records = audit_cfg.get("retention_max_records")
            if raw_max_records is not None:
                try:
                    parsed = int(raw_max_records)
                    if parsed > 0:
                        retention_max_records = parsed
                    else:
                        retention_max_records = None
                except (TypeError, ValueError):
                    warn_suppressed_exception(
                        "best-effort operation failed in servers/webserver/api_request_audit.py:from_web_cfg",
                        logger=logger,
                    )

            raw_max_age_seconds = audit_cfg.get("retention_max_age_seconds")
            if raw_max_age_seconds is not None:
                try:
                    parsed_age = float(raw_max_age_seconds)
                    if parsed_age > 0:
                        retention_max_age_seconds = parsed_age
                except (TypeError, ValueError):
                    retention_max_age_seconds = None

            raw_max_db_bytes = audit_cfg.get("retention_max_db_bytes")
            if raw_max_db_bytes is not None:
                try:
                    parsed_bytes = int(raw_max_db_bytes)
                    if parsed_bytes > 0:
                        retention_max_db_bytes = parsed_bytes
                    else:
                        retention_max_db_bytes = None
                except (TypeError, ValueError):
                    warn_suppressed_exception(
                        "best-effort operation failed in servers/webserver/api_request_audit.py:from_web_cfg",
                        logger=logger,
                    )

            raw_prune_every = audit_cfg.get("retention_prune_every_n_inserts")
            if raw_prune_every is not None:
                try:
                    retention_prune_every_n_inserts = max(1, int(raw_prune_every))
                except (TypeError, ValueError):
                    retention_prune_every_n_inserts = int(
                        _DEFAULT_AUDIT_RETENTION_PRUNE_EVERY_N_INSERTS
                    )
        explicit_retention_cfg = bool(
            isinstance(audit_cfg, dict)
            and (
                audit_cfg.get("retention_max_records") is not None
                or audit_cfg.get("retention_max_age_seconds") is not None
                or audit_cfg.get("retention_max_db_bytes") is not None
                or audit_cfg.get("retention_prune_every_n_inserts") is not None
            )
        )
        if not explicit_db_path or not explicit_retention_cfg:
            logger.warning(
                "API request audit is enabled with implicit defaults (db_path=%s resolved=%s retention_configured=%s); explicitly set server.http.api_request_audit.db_path and server.http.api_request_audit.retention_max_records/retention_max_age_seconds/retention_max_db_bytes",
                "set" if explicit_db_path else "default",
                str(db_path),
                explicit_retention_cfg,
            )
        return cls(
            enabled=True,
            db_path=db_path,
            retention_max_records=retention_max_records,
            retention_max_age_seconds=retention_max_age_seconds,
            retention_max_db_bytes=retention_max_db_bytes,
            retention_prune_every_n_inserts=int(retention_prune_every_n_inserts),
        )

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        """Brief: Create/upgrade audit schema and append-only controls.

        Inputs:
          - conn: Open SQLite connection.

        Outputs:
          - None.
        """

        if self._schema_ready:
            return
        conn.execute("""
            CREATE TABLE IF NOT EXISTS api_request_audit (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              created_at TEXT NOT NULL,
              created_at_ts REAL NOT NULL,
              method TEXT NOT NULL,
              path TEXT NOT NULL,
              query_json TEXT NOT NULL,
              headers_json TEXT NOT NULL,
              body_json TEXT,
              status_code INTEGER,
              duration_ms REAL,
              client_ip TEXT,
              error_text TEXT
            )
            """)
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS api_request_audit_no_update
            BEFORE UPDATE ON api_request_audit
            BEGIN
              SELECT RAISE(ABORT, 'api_request_audit is append-only');
            END
            """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS api_request_audit_control (
              key TEXT PRIMARY KEY,
              value INTEGER NOT NULL,
              created_at TEXT
            )
            """)
        control_cols = {
            str(row[1])
            for row in conn.execute("PRAGMA table_info(api_request_audit_control)").fetchall()
            if isinstance(row, tuple) and len(row) > 1
        }
        if "created_at" not in control_cols:
            conn.execute("ALTER TABLE api_request_audit_control ADD COLUMN created_at TEXT")
        control_created_at = _iso_utc_now()
        conn.execute(
            """
            INSERT OR IGNORE INTO api_request_audit_control(
              key,
              value,
              created_at
            )
            VALUES('allow_delete', 0, ?)
            """,
            (control_created_at,),
        )
        conn.execute(
            """
            UPDATE api_request_audit_control
            SET
              created_at = COALESCE(created_at, ?)
            WHERE key = 'allow_delete'
            """,
            (control_created_at,),
        )
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS api_request_audit_no_delete
            BEFORE DELETE ON api_request_audit
            WHEN COALESCE(
              (SELECT value FROM api_request_audit_control WHERE key = 'allow_delete' LIMIT 1),
              0
            ) != 1
            BEGIN
              SELECT RAISE(ABORT, 'api_request_audit is append-only');
            END
            """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_api_request_audit_created_at_ts
            ON api_request_audit(created_at_ts)
            """)
        self._schema_ready = True

    def _retention_enabled(self) -> bool:
        """Brief: Return whether any retention policy is active.

        Inputs:
          - None.

        Outputs:
          - bool.
        """

        return bool(
            (self.retention_max_records is not None)
            or (self.retention_max_age_seconds is not None)
            or (self.retention_max_db_bytes is not None)
        )

    def _audit_db_size_bytes(self) -> int:
        """Brief: Return total bytes of SQLite db + wal/shm sidecar files.

        Inputs:
          - None.

        Outputs:
          - int size in bytes.
        """

        if self.db_path is None:
            return 0
        total = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            try:
                total += int(p.stat().st_size)
            except OSError:
                continue
        return int(total)

    def _chmod_owner_only_db_files(self) -> None:
        """Brief: Restrict freshly created audit DB files to owner-only access.

        Inputs:
          - None (operates on self.db_path plus its -wal/-shm sidecars).

        Outputs:
          - None. Best effort: missing sidecars are skipped and chmod failures
            are logged so request auditing continues.
        """

        if self.db_path is None:
            return
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            try:
                p.chmod(0o600)
            except FileNotFoundError:
                continue
            except OSError as exc:
                logger.warning(
                    "Failed to restrict API audit DB permissions for %s: %s",
                    p,
                    exc,
                )

    def _set_allow_delete_for_prune(self, conn: sqlite3.Connection, *, enabled: bool) -> None:
        """Brief: Toggle internal retention prune delete gate for current connection.

        Inputs:
          - conn: Open sqlite connection.
          - enabled: Whether internal prune deletes should be allowed.

        Outputs:
          - None.
        """

        conn.execute(
            "UPDATE api_request_audit_control SET value = ? WHERE key = 'allow_delete'",
            (1 if bool(enabled) else 0,),
        )

    def _wal_checkpoint_best_effort(self, conn: sqlite3.Connection) -> None:
        """Brief: WAL checkpoint with bounded retry/backoff for transient locks.

        Inputs:
          - conn: Open sqlite connection.

        Outputs:
          - None. Failed attempts log at debug while retries remain; exhausting
            the attempts logs one warning and gives up (best effort).
        """
        for attempt in range(1, _WAL_CHECKPOINT_MAX_ATTEMPTS + 1):
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                return
            except sqlite3.Error as exc:
                if attempt >= _WAL_CHECKPOINT_MAX_ATTEMPTS:
                    warn_suppressed_exception(
                        "best-effort operation failed in servers/webserver/api_request_audit.py:_wal_checkpoint_best_effort",
                        logger=logger,
                    )
                    return
                logger.debug(
                    "WAL checkpoint attempt %d/%d failed (%s: %s); retrying",
                    attempt,
                    _WAL_CHECKPOINT_MAX_ATTEMPTS,
                    type(exc).__name__,
                    exc,
                )
                time.sleep(_WAL_CHECKPOINT_RETRY_DELAY_SECONDS * attempt)

    def _apply_retention_prune(self, conn: sqlite3.Connection, *, now_ts: float) -> None:
        """Brief: Apply retention pruning for age/row-count and best-effort db size.

        Inputs:
          - conn: Open sqlite connection.
          - now_ts: Current epoch timestamp.

        Outputs:
          - None.
        """

        if not self._retention_enabled():
            return

        self._set_allow_delete_for_prune(conn, enabled=True)
        try:
            if self.retention_max_age_seconds is not None:
                cutoff = float(now_ts) - float(self.retention_max_age_seconds)
                conn.execute(
                    "DELETE FROM api_request_audit WHERE created_at_ts < ?",
                    (float(cutoff),),
                )

            if self.retention_max_records is not None:
                max_rows = max(1, int(self.retention_max_records))
                row_count = int(
                    conn.execute("SELECT COUNT(*) FROM api_request_audit").fetchone()[0]
                )
                excess = row_count - max_rows
                if excess > 0:
                    conn.execute(
                        """
                        DELETE FROM api_request_audit
                        WHERE id IN (
                          SELECT id
                          FROM api_request_audit
                          ORDER BY id ASC
                          LIMIT ?
                        )
                        """,
                        (int(excess),),
                    )

            if self.retention_max_db_bytes is not None:
                # Best effort: first flush WAL pages, then trim oldest rows if
                # size remains above bound. This may not reclaim bytes
                # immediately on all sqlite modes/filesystems.
                # A TRUNCATE checkpoint over an open write transaction fails
                # with "database table is locked", so close the delete gate
                # and commit the prune work atomically before checkpointing.
                self._set_allow_delete_for_prune(conn, enabled=False)
                conn.commit()
                self._wal_checkpoint_best_effort(conn)
                max_bytes = int(self.retention_max_db_bytes)
                if max_bytes > 0:
                    while self._audit_db_size_bytes() > max_bytes:
                        oldest = conn.execute("""
                            SELECT id
                            FROM api_request_audit
                            ORDER BY id ASC
                            LIMIT 512
                            """).fetchall()
                        if not oldest:
                            break
                        # Re-open the gate for the batch, then close and commit
                        # atomically so no committed state has allow_delete=1.
                        self._set_allow_delete_for_prune(conn, enabled=True)
                        conn.execute("""
                            DELETE FROM api_request_audit
                            WHERE id IN (
                              SELECT id
                              FROM api_request_audit
                              ORDER BY id ASC
                              LIMIT 512
                            )
                            """)
                        self._set_allow_delete_for_prune(conn, enabled=False)
                        conn.commit()
                        self._wal_checkpoint_best_effort(conn)
        finally:
            self._set_allow_delete_for_prune(conn, enabled=False)

    def log_event(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, Any] | None,
        headers: dict[str, Any] | None,
        body: Any | None,
        status_code: int | None,
        duration_ms: float | None,
        client_ip: str | None,
        error_text: str | None = None,
    ) -> None:
        """Brief: Persist one API request audit row (best effort).

        Inputs:
          - method/path: Request method and path.
          - query: Query params mapping.
          - headers: Header mapping.
          - body: Optional parsed body content.
          - status_code: Response status code.
          - duration_ms: Request duration in milliseconds.
          - client_ip: Best-effort client IP.
          - error_text: Optional error message.

        Outputs:
          - None. Failures are logged and swallowed.
        """

        if not self.enabled or self.db_path is None:
            return
        if not is_api_request_path(path):
            return

        # Detect a freshly created database so the files can be restricted to
        # owner-only access before any request data is written.
        fresh_db = not Path(self.db_path).exists()

        created_at = _iso_utc_now()
        created_at_ts = datetime.now(UTC).timestamp()
        safe_query = redact_sensitive(dict(query or {}))
        safe_headers = redact_headers(dict(headers or {}))
        safe_body = redact_sensitive(body) if body is not None else None

        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logger.warning(
                "Unable to create API audit DB directory %s: %s",
                self.db_path.parent,
                exc,
            )
            return

        try:
            with self._lock:
                conn = sqlite3.connect(str(self.db_path), timeout=5.0)
                try:
                    conn.execute("PRAGMA journal_mode=WAL")
                    self._ensure_schema(conn)
                    if fresh_db:
                        self._chmod_owner_only_db_files()
                    now_ts = float(created_at_ts)
                    if (
                        self._retention_enabled()
                        and self.retention_max_db_bytes is not None
                        and int(self.retention_max_db_bytes) > 0
                        and self._audit_db_size_bytes() >= int(self.retention_max_db_bytes)
                    ):
                        self._apply_retention_prune(conn, now_ts=now_ts)
                        if self._audit_db_size_bytes() >= int(self.retention_max_db_bytes):
                            logger.warning(
                                "Skipping API audit event because DB size is at cap (%d bytes)",
                                int(self.retention_max_db_bytes),
                            )
                            conn.commit()
                            return
                    conn.execute(
                        """
                        INSERT INTO api_request_audit (
                          created_at,
                          created_at_ts,
                          method,
                          path,
                          query_json,
                          headers_json,
                          body_json,
                          status_code,
                          duration_ms,
                          client_ip,
                          error_text
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            created_at,
                            float(created_at_ts),
                            str(method or ""),
                            str(path or ""),
                            json.dumps(safe_query, ensure_ascii=False),
                            json.dumps(safe_headers, ensure_ascii=False),
                            (
                                json.dumps(safe_body, ensure_ascii=False)
                                if safe_body is not None
                                else None
                            ),
                            (int(status_code) if status_code is not None else None),
                            (float(duration_ms) if duration_ms is not None else None),
                            str(client_ip or ""),
                            (str(error_text) if error_text else None),
                        ),
                    )
                    if self._retention_enabled() and int(self.retention_prune_every_n_inserts) > 0:
                        insert_count = int(getattr(self, "_insert_counter", 0) or 0) + 1
                        self._insert_counter = insert_count
                        if (insert_count % int(self.retention_prune_every_n_inserts)) == 0:
                            self._apply_retention_prune(conn, now_ts=now_ts)
                    conn.commit()
                finally:
                    conn.close()
        except (sqlite3.Error, TypeError, ValueError) as exc:
            logger.warning("Failed to persist API audit event: %s", exc)
