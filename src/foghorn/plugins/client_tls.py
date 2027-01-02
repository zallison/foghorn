"""Standard client-side TLS block handling for Foghorn backend plugins.

Brief:
  Remote backends that connect outward (MySQL/MariaDB cache/stats/secrets,
  PostgreSQL cache/stats, UniFi Network API endpoints) configure encryption
  through the same nested ``tls`` block. This module is the single parser and
  validator for that block: option allowlists, secrets-ref expansion, combined
  PEM cert/key completion, path resolution, PEM content validation, and flag
  normalization. Per-family driver kwarg translation stays in the family
  modules (``foghorn.plugins.mysql_tls`` / ``foghorn.plugins.postgres_tls``),
  which delegate parsing here with a ``ClientTlsPolicy``.

Inputs:
  - The nested ``tls`` configuration block. Supported keys:
      ca_file / cert_file / key_file: PEM file paths. ``cert_file`` may be a
        single combined PEM (certificate + private key), in which case
        key_file is completed to the same path — the same handling the
        DoT/DoH/admin listeners use via ``foghorn.utils.pem_tls``.
      ca_secret / cert_secret / key_secret: secrets refs {id|backend, key}
        expanded through the active secrets router
        (``foghorn.plugins.secrets.resolve.materialize_tls_paths``); inline
        PEMs are staged 0600 under data_root (or the config keys dir /
        process temp). Explicit paths win over refs. Refs fail closed when
        no router is active or a ref does not resolve.
      verify (bool): verify the server certificate (default true).
      verify_identity (bool): verify the certificate hostname (default
        follows verify). Contradiction handling is per-family
        (``ClientTlsPolicy.identity_mode``).
      tls_name (str): hostname to verify the certificate against, for
        families whose driver can express it.
      allow_insecure (bool): permit plaintext, for families that accept it.

Outputs:
  - ``parse_client_tls_block`` returns a normalized mapping (absolute,
    existence-checked paths; typed flags; combined pair completed) or raises
    ValueError naming the config location. PEM contents are validated at
    parse time (``ssl.load_verify_locations`` for ca_file,
    ``ssl.load_cert_chain`` via ``pem_tls.load_cert_chain_paths`` for the
    client pair, which accepts a combined file).
  - ``describe_tls_state`` / ``log_connection_tls_status`` summarize state
    for startup logging without secret values.

Notes:
  - Family differences (allow_insecure, tls_name, identity-conflict
    direction, path resolver, ca_file advisory) are expressed through
    ``ClientTlsPolicy``; error and warning text stays stable per family.
  - The MySQL secrets backend builds its own tls block while the secrets
    router is still loading, so secret refs there fail closed; use direct
    ca_file/cert_file/key_file paths for that block.
  - Staged secret PEMs are written by ``materialize_tls_paths`` (atomic,
    0600); this module never logs or echoes secret values or ref contents.
"""

from __future__ import annotations

import logging
import os
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from foghorn.utils.pem_tls import load_cert_chain_paths, pem_file_is_combined

TLS_PATH_FIELDS: tuple[str, ...] = ("ca_file", "cert_file", "key_file")

# Secrets ref option -> path option it fills (standard TLS secret refs).
TLS_SECRET_REF_FIELDS: dict[str, str] = {
    "ca_secret": "ca_file",
    "cert_secret": "cert_file",
    "key_secret": "key_file",
}

# verify_identity contradiction handling modes:
#   one_way: identity=true + verify=false is ignored with a warning (the
#     driver cannot express hostname checking without certificate
#     verification). identity=false + verify=true is a valid state.
#   two_way: both contradiction directions warn (HTTP clients verify the CA
#     and the certificate hostname in one step, so neither split is
#     expressible; hostname verification stays enabled when verify is on).
IDENTITY_ONE_WAY = "one_way"
IDENTITY_TWO_WAY = "two_way"

# ca_file advisories when certificate verification is disabled:
#   hostname: ca_file set but hostname verification off -> hostname unchecked.
#   unused:   ca_file set but verification off -> the CA bundle is unused.
CA_WARN_HOSTNAME = "hostname"
CA_WARN_UNUSED = "unused"


def absolutize_tls_path(raw: str) -> str:
    """Brief: Expand ``~`` and absolutize a TLS file path (no existence check).

    Inputs:
      - raw: Stripped path string from the config block.

    Outputs:
      - str: Absolute path (SQL drivers require absolute TLS file paths).
    """

    return os.path.abspath(os.path.expanduser(raw))


@dataclass(frozen=True)
class ClientTlsPolicy:
    """Brief: Per-family knobs for the shared client TLS block parser.

    Inputs (fields):
      - allow_insecure: accept the ``allow_insecure`` option (SQL families).
      - allow_tls_name: accept the ``tls_name`` option (PostgreSQL, UniFi).
      - require_block: a missing (None) tls block fails closed (SQL families).
      - allow_empty_block: an empty mapping ``{}`` is accepted (UniFi
        defaults to verified-against-system-trust).
      - identity_mode: ``IDENTITY_ONE_WAY`` or ``IDENTITY_TWO_WAY``.
      - ca_warning: ``CA_WARN_HOSTNAME`` or ``CA_WARN_UNUSED`` advisory.
      - path_resolver: stripped raw path string -> resolved absolute path.
      - logger: logger parse warnings are attributed to (the family module).
    """

    allow_insecure: bool = True
    allow_tls_name: bool = True
    require_block: bool = True
    allow_empty_block: bool = False
    identity_mode: str = IDENTITY_ONE_WAY
    ca_warning: str = CA_WARN_HOSTNAME
    path_resolver: Callable[[str], str] = absolutize_tls_path
    logger: logging.Logger = field(default_factory=lambda: logging.getLogger(__name__))


def _allowed_option_keys(policy: ClientTlsPolicy) -> list[str]:
    """Brief: Build the allowlisted tls option keys for a family policy.

    Inputs:
      - policy: Family policy deciding tls_name / allow_insecure acceptance.

    Outputs:
      - list[str]: Allowed keys in canonical order, including the secrets
        ref options (which every family accepts).
    """

    keys: list[str] = ["ca_file", "cert_file", "key_file"]
    keys.extend(TLS_SECRET_REF_FIELDS.keys())
    keys.append("verify")
    keys.append("verify_identity")
    if policy.allow_tls_name:
        keys.append("tls_name")
    if policy.allow_insecure:
        keys.append("allow_insecure")
    return keys


def _identity_ignore_suffix(policy: ClientTlsPolicy) -> str:
    """Brief: Extra clause on the identity-ignored warning for two-way families.

    Inputs:
      - policy: Family policy.

    Outputs:
      - str: Empty for one-way families; the no-cert-checking clause for
        two-way (HTTP client) families.
    """

    if policy.identity_mode == IDENTITY_TWO_WAY:
        return " (no certificate checking happens when verification is off)"
    return ""


def _resolve_tls_path(
    raw: object,
    *,
    field_name: str,
    location: str,
    resolver: Callable[[str], str],
) -> str:
    """Brief: Validate and resolve one TLS file path from the config block.

    Inputs:
      - raw: Candidate value for ca_file/cert_file/key_file.
      - field_name: Config field name used in error messages.
      - location: Config location prefix used in error messages.
      - resolver: Family path resolver (absolutize or config-dir aware).

    Outputs:
      - str: Resolved path with existence and readability checked.

    Raises:
      - ValueError: When the value is not a non-empty string, or the file is
        missing, not a regular file, or not readable.
    """

    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(
            f"{location}: tls.{field_name} must be a non-empty file path string, "
            f"got {type(raw).__name__}"
        )
    path = resolver(raw.strip())
    if not os.path.exists(path):
        raise ValueError(f"{location}: tls.{field_name} file {path!r} does not exist")
    if not os.path.isfile(path):
        raise ValueError(f"{location}: tls.{field_name} file {path!r} is not a regular file")
    try:
        with open(path, "rb"):
            pass
    except OSError as exc:
        raise ValueError(
            f"{location}: tls.{field_name} file {path!r} is not readable: {exc}"
        ) from exc
    return path


def _expand_secret_refs(raw: dict[str, Any], *, location: str) -> dict[str, Any]:
    """Brief: Expand ca_secret/cert_secret/key_secret refs into file paths.

    Inputs:
      - raw: tls block that may carry secrets refs (explicit paths win).
      - location: Config location prefix used in error messages.

    Outputs:
      - Shallow-copied block with cert_file/key_file/ca_file filled from the
        active secrets router (file-backed secrets keep their source paths;
        inline/DB PEMs are staged 0600 by ``materialize_tls_paths``).

    Raises:
      - ValueError: When secret refs are present but no secrets router is
        active, or a ref did not resolve to PEM material. Fail closed; the
        ref value is never included in the message.
    """

    from foghorn.plugins.secrets.resolve import materialize_tls_paths
    from foghorn.plugins.secrets.router import get_active_secrets_router

    router = get_active_secrets_router()
    if router is None:
        refs = sorted(
            str(key) for key in raw if key in TLS_SECRET_REF_FIELDS and raw.get(key) is not None
        )
        raise ValueError(
            f"{location}: tls.{', '.join(refs)} secret refs require active "
            "secrets backends (top-level secrets block); use direct "
            "ca_file/cert_file/key_file paths instead"
        )
    expanded = materialize_tls_paths(raw, router=router)
    for secret_key, path_key in TLS_SECRET_REF_FIELDS.items():
        if raw.get(secret_key) is None:
            continue
        if not expanded.get(path_key):
            raise ValueError(
                f"{location}: tls.{secret_key} did not resolve to TLS PEM "
                "material; verify the secrets backend entry id/key"
            )
    return expanded


def _complete_cert_key_pair(tls: dict[str, Any], *, location: str) -> None:
    """Brief: Complete a one-sided cert/key pair from combined PEM material.

    Inputs:
      - tls: Parsed mapping; cert_file/key_file entries are rewritten in
        place when a combined PEM fills the missing side.
      - location: Config location prefix used in error messages.

    Outputs:
      - None. A combined PEM given as cert_file alone (or key_file alone)
        completes the pair to the same path twice, matching the listener
        handling; ``validate_tls_material`` then loads the pair with the key
        read from the certificate file.

    Raises:
      - ValueError: When one side is set and the file is not a combined PEM
        (both cert_file and key_file are required, or a combined cert_file).

    Notes:
      - Completion uses ``pem_tls.pem_file_is_combined`` rather than
        ``normalize_tls_path_pair`` so the family error contract
        ("must be set together") is preserved for genuinely one-sided
        material.
    """

    cert_file = tls.get("cert_file")
    key_file = tls.get("key_file")
    if cert_file and not key_file and pem_file_is_combined(cert_file):
        tls["key_file"] = cert_file
    elif key_file and not cert_file and pem_file_is_combined(key_file):
        tls["cert_file"] = key_file

    if bool(tls.get("cert_file")) != bool(tls.get("key_file")):
        raise ValueError(
            f"{location}: tls.cert_file and tls.key_file must be set together "
            "(client certificate authentication requires both certificate and "
            "key); alternatively give cert_file a single combined PEM containing "
            "both CERTIFICATE and PRIVATE KEY blocks"
        )


def validate_tls_material(tls: dict[str, Any], *, location: str) -> None:
    """Brief: Verify PEM content of the configured TLS files.

    Inputs:
      - tls: Parsed TLS mapping with resolved absolute paths.
      - location: Config location prefix used in error messages.

    Outputs:
      - None.

    Raises:
      - ValueError: When ca_file is not a parseable PEM certificate bundle, or
        when cert_file/key_file do not form a loadable client certificate
        pair. Mismatched keys and passphrase-encrypted keys fail the same way
        (drivers and HTTP clients cannot prompt for a passphrase). A combined
        cert/key pair (same path twice) validates by reading the key from the
        certificate file.

    Notes:
      - Error messages name the field and path; key material is never included.
    """

    ca_file = tls.get("ca_file")
    if ca_file:
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=str(ca_file))
        except (ssl.SSLError, ValueError, OSError) as exc:
            raise ValueError(
                f"{location}: tls.ca_file file {ca_file!r} is not a valid PEM "
                f"certificate bundle: {exc}"
            ) from exc

    cert_file = tls.get("cert_file")
    key_file = tls.get("key_file")
    if cert_file and key_file:
        try:
            load_cert_chain_paths(
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), str(cert_file), str(key_file)
            )
        except (ssl.SSLError, ValueError, OSError) as exc:
            raise ValueError(
                f"{location}: tls.cert_file/tls.key_file do not form a valid "
                f"PEM client certificate pair: {exc}"
            ) from exc


def parse_client_tls_block(
    raw: object,
    *,
    location: str,
    policy: ClientTlsPolicy,
) -> dict[str, Any]:
    """Brief: Validate and normalize the standard client ``tls`` block.

    Inputs:
      - raw: Raw ``tls`` value from config.
      - location: Config location string used in error messages (for example
        "server.cache.config.tls").
      - policy: Family policy (option allowlist, identity conflict mode,
        path resolver, warning advisories).

    Outputs:
      - dict: Mapping with verify, verify_identity, and (per policy)
        allow_insecure / tls_name, plus ca_file/cert_file/key_file as
        absolute, existence-checked paths. A combined PEM cert completes the
        pair to the same path twice.

    Raises:
      - ValueError: When tls is missing (fail-closed families), not a mapping,
        contains unknown keys, is empty (families that reject empty blocks),
        has non-bool flags, has one-sided cert/key material that is not a
        combined PEM, names a missing/unreadable file, has secret refs that
        do not resolve, or names file content that is not valid PEM.

    Notes:
      - ``verify_identity`` defaults to the value of ``verify``; contradiction
        handling follows ``policy.identity_mode``.
      - ca_secret/cert_secret/key_secret expand through the active secrets
        router; explicit paths win over refs.
      - File contents are validated as PEM so bad material fails at startup,
        not at connect time.
    """

    allowed = _allowed_option_keys(policy)

    if raw is None:
        if policy.require_block:
            raise ValueError(
                f"{location}: tls is required; set tls.allow_insecure: true to allow "
                "plaintext connections, or configure ca_file/cert_file/key_file/verify"
            )
        raise ValueError(
            f"{location}: tls must be a mapping with optional keys {', '.join(allowed)}"
        )

    if not isinstance(raw, dict):
        # Config-validation contract: callers and tests expect ValueError for
        # bad tls blocks, not TypeError (see the family suites).
        raise ValueError(  # noqa: TRY004
            f"{location}: tls must be a mapping with optional keys {', '.join(allowed)}"
        )

    unknown = sorted(str(key) for key in raw if key not in allowed)
    if unknown:
        raise ValueError(
            f"{location}: unknown tls option(s): {', '.join(unknown)}; "
            f"allowed keys are {', '.join(allowed)}"
        )

    allow_insecure_raw = raw.get("allow_insecure", False)
    if policy.allow_insecure and not isinstance(allow_insecure_raw, bool):
        raise ValueError(
            f"{location}: tls.allow_insecure must be true or false, "
            f"got {type(allow_insecure_raw).__name__}"
        )

    if not raw and not policy.allow_empty_block:
        raise ValueError(
            f"{location}: tls block is empty; set allow_insecure: true or at "
            "least one of ca_file, cert_file, key_file, verify, verify_identity"
        )

    verify_raw = raw.get("verify", True)
    if not isinstance(verify_raw, bool):
        # Config-validation contract: ValueError, not TypeError (family suites).
        raise ValueError(  # noqa: TRY004
            f"{location}: tls.verify must be true or false, got {type(verify_raw).__name__}"
        )
    verify_identity_raw = raw.get("verify_identity", None)
    if verify_identity_raw is not None and not isinstance(verify_identity_raw, bool):
        raise ValueError(
            f"{location}: tls.verify_identity must be true or false, "
            f"got {type(verify_identity_raw).__name__}"
        )

    if verify_identity_raw is None:
        # Default: hostname verification follows certificate verification.
        verify_identity = bool(verify_raw)
    else:
        verify_identity = bool(verify_identity_raw)
        if verify_identity and not verify_raw:
            # Hostname checking without certificate verification is not a
            # state the drivers accept, so the request is ignored with a
            # warning.
            policy.logger.warning(
                "%s: tls.verify_identity is ignored because tls.verify is false%s",
                location,
                _identity_ignore_suffix(policy),
            )
            verify_identity = False
        elif policy.identity_mode == IDENTITY_TWO_WAY and not verify_identity and verify_raw:
            # HTTP clients verify the CA and the certificate hostname in a
            # single step; there is no CA-only mode, so hostname checking
            # stays enabled.
            policy.logger.warning(
                "%s: tls.verify_identity is false but tls.verify is true; the "
                "HTTP client always verifies the certificate hostname, so "
                "hostname verification stays enabled",
                location,
            )

    tls_name: str | None = None
    if policy.allow_tls_name:
        tls_name_raw = raw.get("tls_name")
        if tls_name_raw is not None:
            if not isinstance(tls_name_raw, str):
                raise ValueError(
                    f"{location}: tls.tls_name must be a hostname string, got "
                    f"{type(tls_name_raw).__name__}"
                )
            tls_name = tls_name_raw.strip()
            if not tls_name:
                raise ValueError(f"{location}: tls.tls_name must be a non-empty hostname")

    block: dict[str, Any] = raw
    if any(raw.get(key) is not None for key in TLS_SECRET_REF_FIELDS):
        block = _expand_secret_refs(raw, location=location)

    tls: dict[str, Any] = {"verify": verify_raw, "verify_identity": verify_identity}
    if policy.allow_insecure:
        tls["allow_insecure"] = bool(allow_insecure_raw)
    if tls_name is not None:
        tls["tls_name"] = tls_name
    for field_name in TLS_PATH_FIELDS:
        value = block.get(field_name)
        if value is None:
            continue
        tls[field_name] = _resolve_tls_path(
            value,
            field_name=field_name,
            location=location,
            resolver=policy.path_resolver,
        )

    _complete_cert_key_pair(tls, location=location)
    validate_tls_material(tls, location=location)

    if (
        policy.ca_warning == CA_WARN_HOSTNAME
        and tls.get("ca_file")
        and bool(tls.get("verify", True))
        and not verify_identity
    ):
        policy.logger.warning(
            "%s: tls.ca_file is set but tls.verify_identity is false; "
            "hostname is not verified against the certificate",
            location,
        )
    elif policy.ca_warning == CA_WARN_UNUSED and tls.get("ca_file") and not verify_raw:
        policy.logger.warning(
            "%s: tls.ca_file is set but tls.verify is false; the CA bundle is "
            "unused because certificate verification is disabled",
            location,
        )

    if policy.allow_tls_name and tls_name is not None and not verify_identity:
        policy.logger.warning(
            "%s: tls.tls_name is set but hostname verification is disabled "
            "(tls.verify_identity is false); tls_name has no effect",
            location,
        )

    return tls


def describe_tls_state(tls: dict[str, Any] | None) -> str:
    """Brief: Summarize a parsed TLS block for startup logging.

    Inputs:
      - tls: Parsed TLS mapping from parse_client_tls_block, or None.

    Outputs:
      - str: Human-readable summary naming CA, client cert, and verify state.
        Never includes secret values. tls_name is named only when the parsed
        mapping carries it.
    """

    if not tls:
        return "TLS disabled"
    if bool(tls.get("allow_insecure")) and not any(tls.get(field) for field in TLS_PATH_FIELDS):
        return "TLS disabled (allow_insecure=true)"

    parts: list[str] = []
    if tls.get("ca_file"):
        parts.append("ca_file")
    if tls.get("cert_file"):
        parts.append("cert_file")
    parts.append(f"verify={str(bool(tls.get('verify', True))).lower()}")
    if bool(tls.get("verify_identity")):
        parts.append("verify_identity=true")
    if tls.get("tls_name"):
        parts.append(f"tls_name={tls['tls_name']}")
    if bool(tls.get("allow_insecure")):
        parts.append("allow_insecure=true")
    return ", ".join(parts)


def log_connection_tls_status(logger_obj: logging.Logger, tls: dict[str, Any] | None) -> None:
    """Brief: Log TLS status once a backend connection is established.

    Inputs:
      - logger_obj: Module logger of the calling backend. The logger name
        already identifies the backend, so messages omit a label.
      - tls: Parsed TLS mapping from parse_client_tls_block, or None.

    Outputs:
      - None; logs INFO when TLS is enabled and WARN when plaintext is used.
        Secret values are never logged.

    Notes:
      - Mirrors the family builders' plaintext opt-out: INFO when the block
        carries TLS material or does not explicitly allow insecure plaintext
        — the same condition under which the family ``build_tls_connect_kwargs``
        returns non-empty kwargs — and WARN otherwise.
    """

    if tls:
        has_material = any(tls.get(field) for field in TLS_PATH_FIELDS)
        if has_material or not bool(tls.get("allow_insecure")):
            logger_obj.info(
                "connected with TLS enabled (%s)",
                describe_tls_state(tls),
            )
            return

    if tls and bool(tls.get("allow_insecure")):
        logger_obj.warning("connected without TLS; allowed because tls.allow_insecure is true")
        return

    logger_obj.warning(
        "connected without TLS; add a tls block for encryption "
        "(ca_file, cert_file, key_file, verify) or set tls.allow_insecure: true"
    )
