"""Helpers for resolving secret refs in consumer config surfaces.

Inputs:
  - Structured refs {id|backend, key} selecting a backend and secret key.
  - Optional active SecretsRouter (defaults to process-wide router).

Outputs:
  - Token strings, TLS PEM material, or path writes for legacy consumers.
"""

from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path
from typing import Any

from .base import SecretRecord
from .router import SecretsRouter, get_active_secrets_router

logger = logging.getLogger(__name__)


def _router(router: SecretsRouter | None = None) -> SecretsRouter | None:
    """Brief: Return provided router or the process-wide active router.

    Inputs:
      - router: Optional explicit SecretsRouter.

    Outputs:
      - SecretsRouter or None.
    """

    return router if router is not None else get_active_secrets_router()


def resolve_secret_string(
    value: object,
    *,
    router: SecretsRouter | None = None,
    prefer: tuple[str, ...] = ("token", "secret", "password", "username"),
) -> str | None:
    """Brief: Resolve a plain string or secrets ref mapping to a secret string.

    Inputs:
      - value: Plain string, or {id|backend, key} secrets ref.
      - router: Optional secrets router override.
      - prefer: Ordered SecretRecord fields to try for the string value.

    Outputs:
      - Resolved non-empty string, or None when missing/unresolvable.

    Example:
      >>> resolve_secret_string({"id": "local", "key": "admin-password"})
    """

    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        return text or None
    if not isinstance(value, dict):
        return None

    # Optional field/attr on the ref overrides prefer (vars / consumers).
    field_raw = value.get("field")
    if field_raw is None:
        field_raw = value.get("attr")
    effective_prefer = prefer
    if field_raw is not None and str(field_raw).strip():
        field_name = str(field_raw).strip().lower()
        if field_name in {"user"}:
            field_name = "username"
        effective_prefer = (field_name,)

    # Router only needs backend selector + key; strip presentation-only keys.
    lookup_ref = {
        k: v for k, v in value.items() if k not in {"field", "attr", "comment"}
    }

    r = _router(router)
    if r is None:
        logger.warning("secrets ref provided but no secrets backends are configured")
        return None
    try:
        rec = r.resolve_ref(lookup_ref, require=False)
    except Exception as exc:
        logger.warning("Failed resolving secrets ref: %s", exc)
        return None
    if rec is None:
        return None
    for field_name in effective_prefer:
        raw = getattr(rec, field_name, None)
        if raw is None:
            continue
        text = str(raw).strip()
        if text:
            return text
    # TLS PEMs are bytes; allow decoding for rare string consumers.
    for pem_attr in ("cert_pem", "key_pem", "ca_pem", "private_key_pem"):
        pem = getattr(rec, pem_attr, None)
        if isinstance(pem, (bytes, bytearray)) and pem:
            try:
                return bytes(pem).decode("utf-8").strip() or None
            except Exception:
                continue
    return None


def resolve_credentials_pair(
    value: object,
    *,
    router: SecretsRouter | None = None,
) -> tuple[str | None, str | None]:
    """Brief: Resolve a secrets ref to a (username, password) pair.

    Inputs:
      - value: Plain mapping with username/password, or {id|backend, key} ref
        to a credentials (or token/password) secret.
      - router: Optional secrets router override.

    Outputs:
      - (username, password) strings when available; either side may be None.

    Notes:
      - Prefer type=credentials records (username + password fields).
      - Falls back to token/secret as password-only material.
    """

    if value is None:
        return None, None
    if isinstance(value, dict) and not (
        ("id" in value or "backend" in value) and "key" in value
    ):
        # Inline mapping form: {username|user, password}.
        user = value.get("username")
        if user is None:
            user = value.get("user")
        password = value.get("password")
        user_s = str(user).strip() if user is not None else None
        pass_s = str(password).strip() if password is not None else None
        return (user_s or None, pass_s or None)

    r = _router(router)
    if r is None:
        logger.warning(
            "credentials ref provided but no secrets backends are configured"
        )
        return None, None
    try:
        rec = r.resolve_ref(value, require=False)
    except Exception as exc:
        logger.warning("Failed resolving credentials ref: %s", exc)
        return None, None
    if rec is None:
        return None, None
    user = str(rec.username).strip() if rec.username is not None else None
    password = str(rec.password).strip() if rec.password is not None else None
    if not password and rec.secret is not None:
        password = str(rec.secret).strip() or None
    if not password and rec.token is not None:
        password = str(rec.token).strip() or None
    if (
        not user
        and rec.name
        and str(rec.type).lower() in {"credentials", "credential", "creds"}
    ):
        user = str(rec.name).strip() or None
    return (user or None, password or None)


def resolve_token_value(
    auth_cfg: dict[str, Any] | None,
    *,
    router: SecretsRouter | None = None,
) -> str | None:
    """Brief: Resolve server.http.auth token from inline value or secret ref.

    Inputs:
      - auth_cfg: server.http.auth mapping.
      - router: Optional secrets router override.

    Outputs:
      - Token string when available; None when unset.

    Notes:
      - Prefers inline auth.token when non-empty.
      - Falls back to auth.token_secret ref:
        {id|backend: <backend>, key: <secret-key>}.
    """

    if not isinstance(auth_cfg, dict):
        return None
    inline = str(auth_cfg.get("token") or "").strip()
    if inline:
        return inline

    ref = auth_cfg.get("token_secret")
    if ref is None:
        return None
    return resolve_secret_string(ref, router=router, prefer=("token", "secret"))


def resolve_tls_material(
    ref: object,
    *,
    router: SecretsRouter | None = None,
    field: str = "cert",
) -> bytes | None:
    """Brief: Resolve TLS PEM bytes from a secret ref.

    Inputs:
      - ref: Secret ref {id|backend, key}.
      - router: Optional secrets router.
      - field: cert | key | ca selecting which PEM to return.

    Outputs:
      - PEM bytes or None.
    """

    r = _router(router)
    if r is None or ref is None:
        return None
    try:
        rec = r.resolve_ref(ref, require=False)
    except Exception as exc:
        logger.warning("Failed resolving TLS secret ref: %s", exc)
        return None
    if rec is None or str(rec.type).lower() not in {"tls", "certificate", "cert"}:
        # Still allow type-agnostic PEM fields.
        if rec is None:
            return None
    field_l = str(field or "cert").strip().lower()
    if field_l in {"cert", "certificate", "cert_pem"}:
        requested = "cert"
    elif field_l in {"key", "key_pem", "private_key"}:
        requested = "key"
    elif field_l in {"ca", "ca_pem", "chain"}:
        requested = "ca"
    else:
        return None
    slots = {"cert": rec.cert_pem, "key": rec.key_pem, "ca": rec.ca_pem}
    candidates: list[bytes] = []
    requested_pem = slots[requested]
    if requested_pem:
        candidates.append(requested_pem)
    # Single-path TLS entries store the PEM in the cert slot; fall back across
    # populated slots so cert_secret/key_secret/ca_secret refs resolve by the
    # entry id they reference (one path per entry).
    for name in ("cert", "key", "ca"):
        alt = slots[name]
        if name != requested and alt:
            candidates.append(alt)
    if not candidates:
        return None

    if requested == "ca":
        return candidates[0]

    try:
        from foghorn.utils.pem_tls import classify_pem_blocks, split_tls_pem
    except ImportError:  # pragma: no cover
        return candidates[0]

    for pem in candidates:
        blocks = classify_pem_blocks(pem)
        if requested == "key":
            if blocks.has_private_key:
                _cert, key = split_tls_pem(pem)
                return key or pem
            continue
        # cert: prefer a combined blob so one cert_secret can fill both paths;
        # otherwise return certificate blocks only.
        if blocks.is_combined:
            return pem
        if blocks.has_certificate:
            cert, _key = split_tls_pem(pem)
            return cert or pem
    return candidates[0]


def _write_staged_pem(staging_dir: Path, path: Path, pem: bytes) -> None:
    """Brief: Write staged TLS PEM material atomically at 0600 permissions.

    Inputs:
      - staging_dir: Directory for the temp file (same filesystem as the final
        path so the rename is atomic).
      - path: Final PEM path to atomically replace.
      - pem: PEM bytes to write.

    Outputs:
      - None.

    Raises:
      - OSError when the temp file cannot be created/written/renamed.

    Notes:
      - The temp file is created 0600 (mkstemp) and atomically renamed into
        place, so the final path never exists with umask-default permissions.
        A failed final chmod is logged (the file is already 0600 from creation).
    """

    fd, tmp_s = tempfile.mkstemp(
        dir=str(staging_dir), prefix=f"{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
        os.chmod(tmp_s, 0o600)
        os.replace(tmp_s, path)
    except BaseException:
        try:
            os.unlink(tmp_s)
        except OSError:
            pass
        raise
    try:
        path.chmod(0o600)
    except OSError as exc:
        logger.warning("Failed to chmod %s to 0o600: %s", path, exc)


def materialize_tls_paths(
    cfg: dict[str, Any],
    *,
    router: SecretsRouter | None = None,
    prefix: str = "foghorn-tls",
    config_path: str | None = None,
) -> dict[str, Any]:
    """Brief: Expand cert_secret/key_secret/ca_secret refs into filesystem paths.

    Inputs:
      - cfg: Mapping that may contain cert_file/key_file/ca_file and *_secret refs.
      - router: Optional secrets router.
      - prefix: Temp file name prefix when PEMs must be written.
      - config_path: Optional config file path; when set and server.data_root
        is unset, temp PEMs are written under ``<config_dir>/keys/
        .foghorn-secrets-tls`` so admin TLS path allowlisting accepts them.

    Outputs:
      - Shallow-copied mapping with cert_file/key_file/ca_file filled when
        corresponding *_secret refs resolve. Existing explicit paths win.

    Notes:
      - Prefers original source paths from file-backed secrets (no copy).
      - When server.data_root is set, inline/DB PEMs are staged under
        ``<data_root>/keys/.foghorn-secrets-tls`` so writes stay contained
        (the admin TLS allowlist accepts data_root as well as the config dir).
      - Otherwise inline/DB PEMs are written under the config keys dir when
        possible, otherwise a process temp dir.
    """

    if not isinstance(cfg, dict):
        return {}
    out = dict(cfg)
    r = _router(router)
    if r is None:
        return out

    field_to_path_attr = {
        "cert": "cert_path",
        "key": "key_path",
        "ca": "ca_path",
    }

    staging_dir: Path | None = None
    data_root: str | None = None
    try:
        from foghorn.utils.safe_paths import get_data_root
    except ImportError:  # pragma: no cover - safe_paths ships with foghorn
        pass
    else:
        data_root = get_data_root()
    if data_root and str(data_root).strip():
        staging_dir = (
            Path(str(data_root)).expanduser() / "keys" / ".foghorn-secrets-tls"
        ).resolve(strict=False)
    elif config_path and str(config_path).strip():
        try:
            base = Path(str(config_path)).expanduser().resolve(strict=False).parent
            staging_dir = (base / "keys" / ".foghorn-secrets-tls").resolve(strict=False)
        except Exception:
            staging_dir = None

    mapping = (
        ("cert_secret", "cert_file", "cert"),
        ("key_secret", "key_file", "key"),
        ("ca_secret", "ca_file", "ca"),
    )
    for secret_key, path_key, field in mapping:
        if out.get(path_key):
            continue
        ref = out.get(secret_key)
        if ref is None:
            continue
        try:
            rec = r.resolve_ref(ref, require=False)
        except Exception as exc:
            logger.warning("TLS secret ref %s resolve failed: %s", secret_key, exc)
            continue
        if rec is None:
            logger.warning("TLS secret ref %s did not resolve", secret_key)
            continue

        # Prefer original file path from file-backed secrets.
        src_attr = field_to_path_attr.get(field)
        src_path = getattr(rec, src_attr, None) if src_attr else None
        if isinstance(src_path, str) and src_path.strip() and Path(src_path).is_file():
            out[path_key] = src_path
            continue

        pem = resolve_tls_material(ref, router=r, field=field)
        if not pem:
            logger.warning("TLS secret ref %s did not resolve PEM material", secret_key)
            continue
        try:
            if staging_dir is not None:
                staging_dir.mkdir(parents=True, exist_ok=True)
                try:
                    staging_dir.chmod(0o700)
                except OSError as exc:
                    logger.warning(
                        "Failed to chmod TLS staging dir %s to 0o700: %s",
                        staging_dir,
                        exc,
                    )
                path = staging_dir / f"{prefix}-{field}.pem"
                _write_staged_pem(staging_dir, path, pem)
                out[path_key] = str(path)
            else:
                fd, path_s = tempfile.mkstemp(
                    prefix=f"{prefix}-{field}-", suffix=".pem"
                )
                with open(fd, "wb") as fh:
                    fh.write(pem)
                Path(path_s).chmod(0o600)
                out[path_key] = path_s
        except Exception as exc:
            logger.warning("Failed materializing TLS %s path: %s", field, exc)

    # Complete separate/combined pairs: a single combined PEM path can fill both
    # cert_file and key_file when the other side is still unset.
    try:
        from foghorn.utils.pem_tls import normalize_tls_path_pair

        raw_cert = out.get("cert_file")
        raw_key = out.get("key_file")
        completed = normalize_tls_path_pair(
            raw_cert if isinstance(raw_cert, str) else None,
            raw_key if isinstance(raw_key, str) else None,
            require_material=False,
        )
        cert_c, key_c = completed
        if cert_c is not None:
            out["cert_file"] = cert_c
        if key_c is not None:
            out["key_file"] = key_c
    except ValueError:
        # Incomplete non-combined material: leave for the TLS consumer to report.
        pass
    except Exception as exc:
        logger.debug("TLS path pair completion skipped: %s", exc)
    return out


def resolve_secret_record(
    ref: object,
    *,
    router: SecretsRouter | None = None,
    require: bool = False,
) -> SecretRecord | None:
    """Brief: Resolve an arbitrary secret ref to a SecretRecord.

    Inputs:
      - ref: Secret reference.
      - router: Optional router override.
      - require: Raise on miss/ambiguity when True.

    Outputs:
      - SecretRecord or None.
    """

    r = _router(router)
    if r is None:
        if require:
            raise RuntimeError("no secrets backends configured")
        return None
    return r.resolve_ref(ref, require=require)
