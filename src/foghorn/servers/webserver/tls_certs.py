"""Admin TLS certificate helpers (optional self-signed generation via openssl)."""

from __future__ import annotations

import ipaddress
import logging
import os
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger("foghorn.webserver")


def normalize_generate_policy(value: object) -> str:
    """Brief: Normalize server.http.generate into yes/no/maybe.

    Inputs:
      - value: Raw generate policy from configuration.

    Outputs:
      - str: One of "yes", "no", or "maybe".

    Example:
      >>> normalize_generate_policy(True)
      'yes'
      >>> normalize_generate_policy("MAYBE")
      'maybe'
    """

    if value is None:
        return "no"
    if isinstance(value, bool):
        return "yes" if value else "no"

    normalized = str(value).strip().lower()
    if not normalized:
        return "no"

    alias_map = {
        "true": "yes",
        "false": "no",
        "on": "yes",
        "off": "no",
        "1": "yes",
        "0": "no",
    }
    normalized = alias_map.get(normalized, normalized)
    if normalized not in {"yes", "no", "maybe"}:
        raise ValueError(
            "server.http.generate must be one of: yes, no, maybe "
            "(aliases: true/false, on/off, 1/0)"
        )
    return normalized


def normalize_tls_enable_flag(value: object) -> bool | None:
    """Brief: Normalize an explicit TLS enable flag.

    Inputs:
      - value: Raw enable_tls field (bool/str/None).

    Outputs:
      - True when explicitly enabled, False when explicitly disabled,
        None when unset (auto: certs enable TLS).

    Example:
      >>> normalize_tls_enable_flag("enabled")
      True
      >>> normalize_tls_enable_flag(False)
      False
    """

    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)

    text = str(value).strip().lower()
    if not text:
        return None

    if text in {"1", "true", "yes", "on", "enabled", "enable"}:
        return True
    if text in {"0", "false", "no", "off", "disabled", "disable"}:
        return False
    raise ValueError(
        "enable_tls must be one of: enabled/disabled, true/false, yes/no, on/off, 1/0 "
        f"(got {value!r})"
    )


def tls_material_configured(cfg: dict[str, Any] | None) -> bool:
    """Brief: Return True when TLS cert/key material or generation is configured.

    Inputs:
      - cfg: server.http / listen.dot / listen.doh mapping.

    Outputs:
      - bool: True when any cert/key path, secret ref, or generate=yes|maybe is set.
    """

    if not isinstance(cfg, dict):
        return False
    for key in ("cert_file", "key_file", "cert_secret", "key_secret"):
        raw = cfg.get(key)
        if raw is None:
            continue
        if isinstance(raw, str) and not raw.strip():
            continue
        if isinstance(raw, dict) and not raw:
            continue
        return True
    try:
        policy = normalize_generate_policy(cfg.get("generate", "no"))
    except ValueError:
        policy = "no"
    return policy in {"yes", "maybe"}


def enforce_tls_enable_consistency(
    cfg: dict[str, Any] | None,
    *,
    location: str = "server.http",
) -> None:
    """Brief: Fail when enable_tls is explicitly disabled but cert material is set.

    Inputs:
      - cfg: TLS-capable config mapping (http/dot/doh).
      - location: Config path label for error text.

    Outputs:
      - None.

    Raises:
      - ValueError: when enable_tls is explicitly falsy and certs/secrets/generate
        indicate TLS material is configured.
    """

    if not isinstance(cfg, dict):
        return
    if "enable_tls" not in cfg:
        return
    enabled = normalize_tls_enable_flag(cfg.get("enable_tls"))
    if enabled is not False:
        return
    if not tls_material_configured(cfg):
        return
    raise ValueError(
        f"{location}.enable_tls is disabled/false but TLS material is configured "
        f"(cert_file/key_file/cert_secret/key_secret or generate=yes|maybe); "
        f"remove the cert settings or set enable_tls: enabled"
    )


def _normalize_optional_path(value: Any) -> str | None:
    """Brief: Normalize an optional filesystem path config value.

    Inputs:
      - value: Raw config value (path string or empty/None).

    Outputs:
      - str | None: Non-empty path string, else None.
    """

    if value is None:
        return None
    text = str(value).strip()
    return text or None


def resolve_tls_path(path: str, *, config_path: str | None = None) -> str:
    """Brief: Resolve a TLS material path against config dir and CWD.

    Inputs:
      - path: Absolute or relative cert/key/keys_dir path from config.
      - config_path: Optional active config file path.

    Outputs:
      - str: Resolved filesystem path.

    Notes:
      - Absolute paths are returned resolved.
      - Relative paths prefer an existing file among:
        1) <config_dir>/<path>
        2) <config_dir>/<path without leading config/> (common when the
           config file already lives under a directory named config/)
        3) <cwd>/<path>
      - When no candidate exists yet (generation), prefer placement under
        the config directory, stripping a leading ``config/`` segment when
        present so ``./config/keys/x.pem`` lands in ``<config_dir>/keys/``.
    """

    raw = str(path).strip()
    candidate = Path(raw).expanduser()
    if candidate.is_absolute():
        return str(candidate.resolve(strict=False))

    ordered: list[Path] = []
    config_base: Path | None = None
    if config_path and str(config_path).strip():
        config_base = Path(config_path).expanduser().resolve(strict=False).parent
        ordered.append((config_base / candidate).resolve(strict=False))
        parts = candidate.parts
        if parts and parts[0] == "config" and len(parts) > 1:
            ordered.append((config_base.joinpath(*parts[1:])).resolve(strict=False))
    ordered.append((Path.cwd() / candidate).resolve(strict=False))

    # De-duplicate while preserving order.
    unique: list[Path] = []
    seen: set[str] = set()
    for item in ordered:
        key = str(item)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)

    for item in unique:
        if item.is_file():
            return str(item)

    if config_base is not None:
        parts = candidate.parts
        if parts and parts[0] == "config" and len(parts) > 1:
            return str((config_base.joinpath(*parts[1:])).resolve(strict=False))
        return str((config_base / candidate).resolve(strict=False))
    return str(unique[-1]) if unique else str(candidate)


def _config_base_dir(config_path: str | None) -> Path:
    """Brief: Resolve the base directory allowed for admin TLS material.

    Inputs:
      - config_path: Optional active config file path.

    Outputs:
      - Path: Parent of config_path when set, else current working directory.
    """

    if config_path and str(config_path).strip():
        return Path(config_path).expanduser().resolve().parent
    return Path.cwd().resolve()


def _is_path_within(path: Path, base: Path) -> bool:
    """Brief: Return True when path is base or a descendant of base.

    Inputs:
      - path: Candidate filesystem path.
      - base: Allowed root directory.

    Outputs:
      - bool
    """

    try:
        path_r = path.expanduser().resolve(strict=False)
        base_r = base.expanduser().resolve(strict=False)
        path_r.relative_to(base_r)
        return True
    except (OSError, ValueError):
        return False


def enforce_admin_tls_path_allowlist(
    *paths: str | None,
    config_path: str | None = None,
) -> None:
    """Brief: Require admin TLS paths stay under the config directory or data_root.

    Inputs:
      - paths: cert_file/key_file/keys_dir path strings (None ignored).
      - config_path: Optional active config file path. When unset/blank, the
        allowlist is not enforced (no trusted config root is known).

    Outputs:
      - None. Raises ValueError when a path escapes the allowed base directories.

    Notes:
      - When server.data_root is set, paths under data_root are also allowed:
        secrets-backend TLS material is staged under data_root for containment
        (see foghorn.plugins.secrets.resolve.materialize_tls_paths).
    """

    if not (config_path and str(config_path).strip()):
        return

    bases = [_config_base_dir(config_path)]
    try:
        from foghorn.utils.safe_paths import get_data_root
    except ImportError:  # pragma: no cover - safe_paths ships with foghorn
        pass
    else:
        data_root = get_data_root()
        if data_root and str(data_root).strip():
            bases.append(Path(str(data_root)).expanduser().resolve(strict=False))
    for raw in paths:
        if not raw:
            continue
        candidate = Path(str(raw)).expanduser()
        # For non-existing files, resolve parent + name without requiring existence.
        try:
            resolved = candidate.resolve(strict=False)
        except Exception as exc:
            raise ValueError(f"invalid admin TLS path {raw!r}: {exc}") from exc
        if not any(_is_path_within(resolved, base) for base in bases):
            raise ValueError(
                f"admin TLS path {str(resolved)!r} must be under config directory "
                f"{str(bases[0])!r} or server.data_root "
                f"(server.http.cert_file/key_file/keys_dir)"
            )


def default_admin_tls_paths(
    *,
    config_path: str | None = None,
    keys_dir: str | None = None,
) -> tuple[str, str]:
    """Brief: Choose default admin cert/key paths for auto-generation.

    Inputs:
      - config_path: Optional active config file path (used to place keys nearby).
      - keys_dir: Optional explicit keys directory override.

    Outputs:
      - tuple[str, str]: (cert_file, key_file) absolute or relative paths.
    """

    if keys_dir and str(keys_dir).strip():
        base = Path(str(keys_dir).strip())
    elif config_path:
        base = Path(config_path).expanduser().resolve().parent / "keys"
    else:
        base = Path("keys")
    return str(base / "foghorn_admin.pem"), str(base / "foghorn_admin.key")


def format_missing_tls_files_message(
    *,
    location: str,
    cert_file: str | None,
    key_file: str | None,
    detail: str | None = None,
) -> str:
    """Brief: Build a one-line operator message for missing TLS material.

    Inputs:
      - location: Config path label (e.g. server.http, server.listen.dot).
      - cert_file: Configured certificate path (may be missing).
      - key_file: Configured private key path (may be missing).
      - detail: Optional extra detail (exception text, errno, etc.).

    Outputs:
      - str: Single-line error message without a traceback.

    Example:
      >>> format_missing_tls_files_message(
      ...     location="server.http",
      ...     cert_file="keys/a.pem",
      ...     key_file="keys/a.key",
      ... )
      "server.http TLS certificate/key not found ..."
    """

    cert_path = str(cert_file).strip() if cert_file else ""
    key_path = str(key_file).strip() if key_file else ""
    cert_exists = bool(cert_path and os.path.isfile(cert_path))
    key_exists = bool(key_path and os.path.isfile(key_path))
    combined = bool(cert_path and (not key_path or key_path == cert_path) and cert_exists)
    parts = [
        f"{location} TLS certificate/key not found",
        f"cert_file={cert_path or '<unset>'} (exists={cert_exists})",
        f"key_file={key_path or '<unset>'} (exists={key_exists})",
    ]
    if combined:
        parts.append(
            "combined PEM mode: cert_file must contain both CERTIFICATE and "
            "PRIVATE KEY blocks (or set key_file separately)"
        )
    if detail:
        text = str(detail).strip()
        if text:
            parts.append(f"detail={text}")
    parts.append(
        f"Fix the paths, create the files, or set {location}.generate=maybe|yes "
        "(requires openssl). Separate cert_file+key_file or one combined PEM "
        "are both accepted."
    )
    return "; ".join(parts)


def is_missing_tls_file_error(exc: BaseException) -> bool:
    """Brief: Return True when an exception indicates missing TLS files.

    Inputs:
      - exc: Caught exception from TLS load/start paths.

    Outputs:
      - bool: True for FileNotFoundError / ENOENT-style OSError / path text.
    """

    import errno as _errno

    if isinstance(exc, FileNotFoundError):
        return True
    if isinstance(exc, OSError) and getattr(exc, "errno", None) == _errno.ENOENT:
        return True
    lowered = str(exc).lower()
    return "no such file" in lowered or "file not found" in lowered or "errno 2" in lowered


def resolve_admin_tls_files(
    web_cfg: dict[str, Any],
    *,
    location: str = "server.http",
) -> tuple[str | None, str | None]:
    """Brief: Resolve optional TLS cert/key paths from a config mapping.

    Inputs:
      - web_cfg: Mapping with optional cert_file/key_file (server.http or
        listen.dot/doh).
      - location: Config path label used in error messages.

    Outputs:
      - tuple[str | None, str | None]: (cert_file, key_file).
        * both None when unset
        * both set for separate PEMs
        * cert_file set and key_file None when only cert_file is configured
          (combined PEM; ensure_admin_tls_files completes the pair on disk)

    Raises:
      - ValueError: when key_file is set without cert_file and the path is not
        a readable combined PEM (delegated to normalize when the file exists).

    Notes:
      - Path existence and combined-PEM detection happen in
        ensure_admin_tls_files after path resolution. This step only normalizes
        configured string values.
    """

    cert_file = _normalize_optional_path(web_cfg.get("cert_file"))
    key_file = _normalize_optional_path(web_cfg.get("key_file"))
    if key_file and not cert_file:
        # key_file alone is only valid once the path is resolved and inspected
        # as a combined PEM; keep both for ensure_admin_tls_files.
        return None, key_file
    return cert_file, key_file


def _openssl_available() -> str | None:
    """Brief: Return openssl executable path when available.

    Inputs:
      - None.

    Outputs:
      - str | None: Absolute path to openssl, else None.
    """

    return shutil.which("openssl")


def _subject_cn_for_host(host: str) -> str:
    """Brief: Choose a certificate CN for the admin bind host.

    Inputs:
      - host: Listener host string.

    Outputs:
      - str: CN value for the self-signed certificate.
    """

    normalized = str(host or "").strip() or "localhost"
    if normalized in {"0.0.0.0", "::", "[::]"}:
        try:
            return socket.gethostname() or "foghorn-admin"
        except OSError:
            return "foghorn-admin"
    return normalized


def _san_extension(host: str, cn: str) -> str:
    """Brief: Build an openssl -addext subjectAltName value.

    Inputs:
      - host: Bind host.
      - cn: Certificate CN.

    Outputs:
      - str: subjectAltName extension string.
    """

    names: list[str] = []
    for candidate in (cn, host, "localhost"):
        value = str(candidate or "").strip()
        if not value or value in {"0.0.0.0", "::", "[::]"}:
            continue
        try:
            ipaddress.ip_address(value)
            entry = f"IP:{value}"
        except ValueError:
            entry = f"DNS:{value}"
        if entry not in names:
            names.append(entry)
    if "DNS:localhost" not in names:
        names.append("DNS:localhost")
    if "IP:127.0.0.1" not in names:
        names.append("IP:127.0.0.1")
    return "subjectAltName = " + ", ".join(names)


def generate_self_signed_admin_tls(
    *,
    cert_file: str,
    key_file: str,
    host: str = "localhost",
    days: int = 3650,
    openssl_bin: str | None = None,
) -> None:
    """Brief: Generate a self-signed admin TLS cert/key pair with openssl.

    Inputs:
      - cert_file: Destination certificate path.
      - key_file: Destination private key path.
      - host: Bind host used for CN/SAN selection.
      - days: Certificate validity window in days.
      - openssl_bin: Optional openssl executable path.

    Outputs:
      - None. Writes cert_file and key_file. Raises RuntimeError on failure.

    Notes:
      - Intended for internal/LAN encryption where trust is not the goal.
      - Requires the openssl CLI on PATH (or openssl_bin).
    """

    openssl = openssl_bin or _openssl_available()
    if not openssl:
        raise RuntimeError(
            "openssl is not available; cannot auto-generate server.http TLS material"
        )

    cert_path = Path(cert_file).expanduser()
    key_path = Path(key_file).expanduser()
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    cn = _subject_cn_for_host(host)
    san = _san_extension(host, cn)
    # Write key and cert as separate PEM files (matches cert_file/key_file shape).
    cmd = [
        openssl,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-sha256",
        "-days",
        str(max(1, int(days))),
        "-nodes",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-subj",
        f"/O=Foghorn/CN={cn}",
        "-addext",
        san,
    ]
    try:
        completed = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("openssl timed out generating admin TLS material") from exc
    except OSError as exc:
        raise RuntimeError(f"failed to execute openssl: {exc}") from exc

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise RuntimeError(
            f"openssl failed generating admin TLS material (rc={completed.returncode}): {detail}"
        )

    try:
        os.chmod(key_path, 0o600)
    except OSError as exc:
        logger.warning("Failed to chmod %s to 0o600: %s", key_path, exc)
    logger.warning(
        "Generated self-signed admin TLS material for internal use "
        "(not a trust anchor): cert_file=%s key_file=%s cn=%s. "
        "Prefer a CA-signed pair via the Makefile, e.g. "
        "`make ssl-cert CNAME=%s` (writes keys/foghorn_%s.crt + .key) or "
        "`make ssl-cert-pem CNAME=%s` (combined .pem plus separate "
        ".cert.pem/.key.pem for cert_file/key_file); then set "
        "server.http.cert_file / key_file (and generate: no). See docs/open-ssl-make-easy.md.",
        cert_path,
        key_path,
        cn,
        cn,
        cn,
        cn,
    )


def warn_if_default_admin_tls_unused(
    *,
    config_path: str | None = None,
    keys_dir: str | None = None,
) -> None:
    """Brief: Warn when default admin TLS files exist but HTTPS is not enabled.

    Inputs:
      - config_path: Optional config path used to locate default keys/.
      - keys_dir: Optional keys directory override (same as server.http.keys_dir).

    Outputs:
      - None. Logs a warning when default foghorn_admin cert/key files exist
        on disk but server.http has no cert_file/key_file (TLS not enabled).
    """

    default_cert, default_key = default_admin_tls_paths(config_path=config_path, keys_dir=keys_dir)
    cert_exists = os.path.isfile(default_cert)
    key_exists = os.path.isfile(default_key)
    if not (cert_exists or key_exists):
        return

    logger.warning(
        "Default admin TLS files are present but server.http TLS is not enabled "
        "(cert_exists=%s key_exists=%s; cert_file=%s key_file=%s). "
        "Set server.http.cert_file and server.http.key_file to those paths to enable HTTPS, "
        "or remove unused files. To build CA-signed keys: "
        "`make ssl-cert CNAME=<name>` or `make ssl-cert-pem CNAME=<name>` "
        "(see docs/open-ssl-make-easy.md).",
        cert_exists,
        key_exists,
        default_cert,
        default_key,
    )


def ensure_admin_tls_files(
    web_cfg: dict[str, Any],
    *,
    host: str = "127.0.0.1",
    config_path: str | None = None,
    location: str = "server.http",
    allow_missing_without_tls: bool = True,
) -> tuple[str | None, str | None]:
    """Brief: Resolve TLS paths and optionally auto-generate missing files.

    Inputs:
      - web_cfg: Mapping with optional cert_file/key_file/generate/keys_dir
        (server.http or listen.dot/doh); may be mutated with resolved paths.
      - host: Bind host used for CN/SAN when generating.
      - config_path: Optional config path for default key placement and
        relative-path resolution.
      - location: Config path label used in error/warning messages.
      - allow_missing_without_tls: When generate=maybe and openssl is missing,
        return (None, None) instead of raising. Set False for listeners that
        require TLS (e.g. DoT).

    Outputs:
      - tuple[str | None, str | None]: Effective (cert_file, key_file).

    Behaviour:
      - generate=no (default): never create files. Accepts separate
        cert_file+key_file or a single combined PEM via cert_file (or a
        combined key_file alone).
      - generate=maybe|yes: if openssl is available and cert/key files are
        missing, create a self-signed pair. If paths are unset, defaults under
        <config_dir>/keys or ./keys are used.
      - yes differs from maybe only in that missing openssl is an error when
        generation is required; maybe logs and continues without TLS when
        allow_missing_without_tls is true.
    """

    if not isinstance(web_cfg, dict):
        return None, None

    # Explicit enable_tls: false/disabled with cert material configured is fatal.
    enforce_tls_enable_consistency(web_cfg, location=location)

    # Expand cert_secret/key_secret refs from secrets backends into paths
    # when explicit cert_file/key_file are unset.
    try:
        from foghorn.plugins.secrets.resolve import materialize_tls_paths

        expanded = materialize_tls_paths(web_cfg, config_path=config_path)
        if isinstance(expanded, dict):
            for key in ("cert_file", "key_file", "ca_file"):
                if expanded.get(key) and not web_cfg.get(key):
                    web_cfg[key] = expanded[key]
    except Exception:
        logger.debug("TLS secrets materialization skipped", exc_info=True)

    policy = normalize_generate_policy(web_cfg.get("generate", "no"))
    cert_file, key_file = resolve_admin_tls_files(web_cfg, location=location)
    keys_dir = _normalize_optional_path(web_cfg.get("keys_dir"))

    if cert_file is not None:
        cert_file = resolve_tls_path(cert_file, config_path=config_path)
        web_cfg["cert_file"] = cert_file
    if key_file is not None:
        key_file = resolve_tls_path(key_file, config_path=config_path)
        web_cfg["key_file"] = key_file
    if keys_dir is not None:
        keys_dir = resolve_tls_path(keys_dir, config_path=config_path)
        web_cfg["keys_dir"] = keys_dir

    # Always constrain configured TLS paths to the config directory tree.
    enforce_admin_tls_path_allowlist(
        cert_file,
        key_file,
        keys_dir,
        config_path=config_path,
    )

    from foghorn.utils.pem_tls import normalize_tls_path_pair

    def _complete_pair(
        cert: str | None, key: str | None, *, require: bool
    ) -> tuple[str | None, str | None]:
        """Brief: Complete combined PEM pairs and optionally require on-disk material."""

        try:
            completed = normalize_tls_path_pair(
                cert, key, require_material=require, location=location
            )
        except ValueError as exc:
            raise ValueError(
                format_missing_tls_files_message(
                    location=location,
                    cert_file=cert,
                    key_file=key,
                    detail=str(exc),
                )
            ) from None
        c, k = completed
        if c is not None:
            web_cfg["cert_file"] = c
        if k is not None:
            web_cfg["key_file"] = k
        return c, k

    if policy == "no":
        if cert_file is None and key_file is None:
            warn_if_default_admin_tls_unused(
                config_path=config_path,
                keys_dir=keys_dir,
            )
            return cert_file, key_file

        return _complete_pair(cert_file, key_file, require=True)

    # Fill default paths when auto-generation is requested and none configured.
    if cert_file is None and key_file is None:
        cert_file, key_file = default_admin_tls_paths(config_path=config_path, keys_dir=keys_dir)
        enforce_admin_tls_path_allowlist(cert_file, key_file, config_path=config_path)
        web_cfg["cert_file"] = cert_file
        web_cfg["key_file"] = key_file

    # Combined PEM already on disk (cert-only or key-only config) — use it.
    try:
        completed = normalize_tls_path_pair(
            cert_file, key_file, require_material=False, location=location
        )
    except ValueError as exc:
        raise ValueError(
            format_missing_tls_files_message(
                location=location,
                cert_file=cert_file,
                key_file=key_file,
                detail=str(exc),
            )
        ) from None
    cert_file, key_file = completed
    if cert_file is not None:
        web_cfg["cert_file"] = cert_file
    if key_file is not None:
        web_cfg["key_file"] = key_file

    if cert_file and key_file and os.path.isfile(cert_file) and os.path.isfile(key_file):
        return cert_file, key_file

    # Generation always writes separate cert+key files. If only one path was
    # configured (combined mode) but the file is missing, expand to defaults.
    if cert_file is not None and key_file is None:
        # Missing combined file: derive a sibling key path for generation.
        cert_path = Path(cert_file)
        key_file = str(cert_path.with_suffix(".key"))
        web_cfg["key_file"] = key_file
        enforce_admin_tls_path_allowlist(cert_file, key_file, config_path=config_path)
    elif key_file is not None and cert_file is None:
        key_path = Path(key_file)
        cert_file = str(key_path.with_suffix(".pem"))
        if cert_file == key_file:
            cert_file = str(key_path.with_name(key_path.stem + ".cert.pem"))
        web_cfg["cert_file"] = cert_file
        enforce_admin_tls_path_allowlist(cert_file, key_file, config_path=config_path)

    assert cert_file is not None and key_file is not None
    cert_exists = os.path.isfile(cert_file)
    key_exists = os.path.isfile(key_file)
    if cert_exists and key_exists:
        return cert_file, key_file

    # One present, one missing: do not half-overwrite; require operator fix
    # unless both missing. Combined same-path is already handled above.
    if cert_exists ^ key_exists:
        raise ValueError(
            format_missing_tls_files_message(
                location=location,
                cert_file=cert_file,
                key_file=key_file,
                detail=(
                    "TLS pair is incomplete (one file exists, the other is missing); "
                    "provide both files, one combined PEM, or remove both and set "
                    "generate=maybe"
                ),
            )
        )

    openssl = _openssl_available()
    if not openssl:
        msg = format_missing_tls_files_message(
            location=location,
            cert_file=cert_file,
            key_file=key_file,
            detail=(
                f"{location}.generate={policy} but openssl is unavailable and "
                "TLS files are missing"
            ),
        )
        if policy == "yes" or not allow_missing_without_tls:
            raise RuntimeError(msg)
        logger.warning("%s; starting without TLS", msg)
        # Clear paths so callers do not attempt to load missing files.
        return None, None

    days_raw = web_cfg.get("tls_days", web_cfg.get("generate_days", 3650))
    try:
        days = int(days_raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        days = 3650

    generate_self_signed_admin_tls(
        cert_file=cert_file,
        key_file=key_file,
        host=host,
        days=days,
        openssl_bin=openssl,
    )
    return cert_file, key_file
