"""Shared DNS TSIG (RFC 2845) helpers for QUERY and zone-management paths.

Brief:
  Centralize algorithm normalization, keyring construction, request verification,
  response signing, TSIG stripping for cache hygiene, and error responses.

Inputs:
  - Raw DNS wire bytes and key config dicts (name/secret/algorithm).

Outputs:
  - Verification results, signed/stripped wire bytes, and error responses.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.tsig
import dns.tsigkeyring

from foghorn.utils import dns_names
from foghorn.utils.exception_logging import warn_suppressed_exception

logger = logging.getLogger(__name__)


class TsigSignError(RuntimeError):
    """Brief: Raised when a TSIG response must be signed but signing fails.

    Inputs:
      - message: Human-readable failure reason (no secrets).

    Outputs:
      - Exception instance for fail-closed callers.
    """


# Timestamp skew fudge (seconds). BIND and dnspython default to 300.
DEFAULT_TSIG_MAX_FUDGE_SECONDS = 300

# Minimum HMAC algorithm accepted when building a TSIG keyring or verifying
# requests. Legacy HMAC-MD5/HMAC-SHA1 keys are refused at this default floor;
# operators with ancient peers may lower it via the `min_algorithm` keyword
# seam (build_tsig_keyring / verify_request_tsig). Config plumbing for this
# override lives with the server/features config models (see audit follow-up).
DEFAULT_MIN_TSIG_ALGORITHM = "hmac-sha256"

# Ordinal strength of each accepted TSIG algorithm; higher is stronger.
# Names absent from this table rank 0 (below every floor) and are refused.
_TSIG_ALGORITHM_RANK: Dict[str, int] = {
    "hmac-md5": 1,
    "hmac-sha1": 2,
    "hmac-sha224": 3,
    "hmac-sha256": 4,
    "hmac-sha384": 5,
    "hmac-sha512": 6,
}

# Dedupe state for keyring warnings: build_tsig_keyring runs per EDNS query
# (may_tsig is ARCOUNT > 0), so identical drops must not flood the log.
_WARNED_KEYRING_DROPS: set = set()
_WARNED_KEYRING_BUILD_FAILURE = False


def _tsig_algorithm_rank(algorithm: object) -> int:
    """Brief: Ordinal strength of a TSIG algorithm name (0 when unknown).

    Inputs:
      - algorithm: Algorithm text (any casing/suffix form normalize accepts).

    Outputs:
      - int: Strength rank; 0 for unknown names (below every floor).
    """

    return _TSIG_ALGORITHM_RANK.get(normalize_tsig_algorithm(algorithm), 0)


def _resolve_tsig_min_algorithm(min_algorithm: object) -> str:
    """Brief: Resolve a caller-supplied minimum TSIG algorithm.

    Inputs:
      - min_algorithm: Operator-configured minimum algorithm name, or None.

    Outputs:
      - str: Normalized minimum algorithm name. None falls back to
        DEFAULT_MIN_TSIG_ALGORITHM; an unknown name warns and falls back too,
        so a typo cannot silently disable the floor.
    """

    if min_algorithm is None:
        return DEFAULT_MIN_TSIG_ALGORITHM
    normalized = normalize_tsig_algorithm(min_algorithm)
    if normalized not in _TSIG_ALGORITHM_RANK:
        logger.warning(
            "Unknown TSIG min_algorithm %r; using default %s",
            min_algorithm,
            DEFAULT_MIN_TSIG_ALGORITHM,
        )
        return DEFAULT_MIN_TSIG_ALGORITHM
    return normalized


def _warn_keyring_drop(reason: str, cfg: object) -> None:
    """Brief: Warn once per skipped TSIG key config (name only, never secret).

    Inputs:
      - reason: Human-readable reason the entry was skipped.
      - cfg: The skipped key config (may be a non-dict).

    Outputs:
      - None; logs a warning naming the key once per unique (name, reason)
        pair so per-query keyring builds do not flood the log. Secret values
        are never logged.
    """

    raw_name = cfg.get("name") if isinstance(cfg, dict) else None
    name = str(raw_name) if raw_name else "<unnamed-key>"
    dedupe_key = name + "\x00" + reason
    if dedupe_key in _WARNED_KEYRING_DROPS:
        return
    if len(_WARNED_KEYRING_DROPS) >= 4096:
        # Bound memory: drop old entries rather than grow without limit.
        _WARNED_KEYRING_DROPS.clear()
    _WARNED_KEYRING_DROPS.add(dedupe_key)
    logger.warning(
        "build_tsig_keyring: skipped TSIG key %r (%s); TSIG is disabled for this key",
        name,
        reason,
    )


def _warn_keyring_build_failure(exc: object) -> None:
    """Brief: Warn once when keyring construction fails partway.

    Inputs:
      - exc: The exception that aborted keyring construction.

    Outputs:
      - None; logs a single warning (exception type only) so repeated
        per-query builds do not flood the log.
    """

    global _WARNED_KEYRING_BUILD_FAILURE
    if _WARNED_KEYRING_BUILD_FAILURE:
        return
    _WARNED_KEYRING_BUILD_FAILURE = True
    logger.warning(
        "build_tsig_keyring: keyring construction failed (%s); "
        "TSIG is disabled for the affected keyring",
        type(exc).__name__,
    )


def normalize_tsig_algorithm(alg: object) -> str:
    """Brief: Normalize a TSIG algorithm name to a short canonical form.

    Inputs:
      - alg: Algorithm text (e.g. 'hmac-sha256.', 'HMAC-SHA512').

    Outputs:
      - str: Canonical short name (e.g. 'hmac-sha256').
    """

    a = str(alg or "").strip().rstrip(".").lower()
    if "hmac-sha512" in a:
        return "hmac-sha512"
    if "hmac-sha384" in a:
        return "hmac-sha384"
    if "hmac-sha256" in a:
        return "hmac-sha256"
    if "hmac-sha1" in a:
        logger.warning(
            "Weak TSIG algorithm 'hmac-sha1' detected (input: %r); consider hmac-sha256 or hmac-sha512",
            alg,
        )
        return "hmac-sha1"
    if "hmac-md5" in a:
        logger.warning(
            "Weak TSIG algorithm 'hmac-md5' detected (input: %r); consider hmac-sha256 or hmac-sha512",
            alg,
        )
        return "hmac-md5"
    return a or "hmac-sha256"


def normalize_key_name(name: object) -> str:
    """Brief: Normalize a TSIG key DNS name for comparison.

    Inputs:
      - name: Key name with or without trailing dot.

    Outputs:
      - str: Lowercased name without trailing dot.
    """

    return dns_names.normalize_name(name)


def wire_may_contain_tsig(data: bytes | bytearray | memoryview | None) -> bool:
    """Brief: Cheap ARCOUNT-based hint that additional RRs (possibly TSIG) exist.

    Inputs:
      - data: Raw DNS message bytes.

    Outputs:
      - bool: True when header ARCOUNT > 0 (or wire too short to tell safely False).
    """

    if not isinstance(data, (bytes, bytearray, memoryview)):
        return False
    raw = bytes(data)
    if len(raw) < 12:
        return False
    arcount = int.from_bytes(raw[10:12], "big")
    return arcount > 0


def _detect_tsig_without_keyring(request_data: bytes) -> bool:
    """Brief: Best-effort TSIG-presence detection when no keys are usable.

    Inputs:
      - request_data: Raw DNS message bytes.

    Outputs:
      - bool: True when dnspython reports a signed message (it raises
        UnknownTSIGKey when a keyring is absent); False otherwise.
    """

    try:
        msg = dns.message.from_wire(bytes(request_data))
    except dns.message.UnknownTSIGKey:
        return True
    except (dns.exception.DNSException, ValueError) as exc:
        # Malformed/truncated packets: cannot prove TSIG presence.
        logger.debug("TSIG presence detection failed to parse wire: %s", exc)
        return False
    return bool(getattr(msg, "had_tsig", False))


def build_tsig_keyring(
    key_configs: Sequence[dict] | None,
    *,
    min_algorithm: str | None = None,
) -> Tuple[Optional[object], Dict[str, dict]]:
    """Brief: Build a dnspython keyring and name->config map from key configs.

    Inputs:
      - key_configs: Iterable of dicts with name/secret[/algorithm].
      - min_algorithm: Minimum accepted algorithm (normalized name). Keys
        below the floor are skipped with a warning. None uses
        DEFAULT_MIN_TSIG_ALGORITHM (hmac-sha256), so legacy hmac-md5 and
        hmac-sha1 keys are refused unless the floor is explicitly lowered.

    Outputs:
      - (keyring, by_name): keyring or None; map of configured key name (as
        given, not DNS-normalized) -> config dict for every entry with a name
        and secret, including entries the keyring skipped for algorithm
        (callers can still report them).

    Notes:
      - by_name is keyed by the configured name as given: verify_request_tsig
        normalizes names at match time (fast lookup plus a linear scan
        fallback), so keyring construction stays independent of DNS-name
        normalization.
      - Skips are warned once per (key name, reason) so per-query keyring
        builds do not flood the log; secret values are never logged.
    """

    textring: Dict[str, str] = {}
    by_name: Dict[str, dict] = {}
    effective_min = _resolve_tsig_min_algorithm(min_algorithm)
    min_rank = _TSIG_ALGORITHM_RANK.get(effective_min, 0)
    try:
        for cfg in key_configs or []:
            if not isinstance(cfg, dict):
                _warn_keyring_drop("not a dict entry", cfg)
                continue
            name = cfg.get("name")
            secret = cfg.get("secret")
            if not name or not secret:
                _warn_keyring_drop("missing name or secret", cfg)
                continue
            by_name[str(name)] = dict(cfg)
            if _tsig_algorithm_rank(cfg.get("algorithm", "hmac-sha256")) < min_rank:
                _warn_keyring_drop(f"algorithm below {effective_min}", cfg)
                continue
            textring[str(name)] = str(secret)
    except Exception as exc:
        _warn_keyring_build_failure(exc)
    if not textring:
        # No usable key (none configured, or all below the algorithm floor).
        # Report by_name too so callers can still surface which keys were
        # configured (e.g. the UPDATE NOTAUTH diagnostic), per the contract.
        return None, by_name
    try:
        keyring = dns.tsigkeyring.from_text(textring)
    except Exception as exc:
        _warn_keyring_build_failure(exc)
        return None, {}
    return keyring, by_name


@dataclass(frozen=True)
class TsigVerifyResult:
    """Brief: Result of verifying a TSIG-signed DNS request.

    Inputs:
      - Constructed by verify_request_tsig.

    Outputs:
      - Immutable verification outcome fields for hot-path / UPDATE callers.
    """

    ok: bool
    error_code: Optional[str]
    error_text: Optional[str]
    key_config: Optional[dict]
    keyname: Optional[str]
    algorithm: Optional[str]
    had_tsig: bool
    request_msg: Any = None


def verify_request_tsig(
    request_data: bytes,
    key_configs: Sequence[dict] | None,
    *,
    max_fudge_seconds: int = DEFAULT_TSIG_MAX_FUDGE_SECONDS,
    min_algorithm: str | None = None,
) -> TsigVerifyResult:
    """Brief: Verify TSIG authentication (RFC 2845) using dnspython.

    Inputs:
      - request_data: Raw DNS message bytes.
      - key_configs: Configured TSIG keys (name/secret/algorithm).
      - max_fudge_seconds: Maximum accepted TSIG fudge (default 300).
      - min_algorithm: Minimum accepted algorithm; keys below the floor are
        skipped when building the keyring (None uses
        DEFAULT_MIN_TSIG_ALGORITHM, refusing hmac-md5/hmac-sha1).

    Outputs:
      - TsigVerifyResult with ok/error_code/key metadata and optional request_msg.
    """

    configs = [c for c in (key_configs or []) if isinstance(c, dict)]
    raw = bytes(request_data) if request_data else b""
    if not configs:
        return TsigVerifyResult(
            ok=False,
            error_code="no_keys",
            error_text="No TSIG keys configured",
            key_config=None,
            keyname=None,
            algorithm=None,
            had_tsig=_detect_tsig_without_keyring(raw),
            request_msg=None,
        )

    keyring, by_name = build_tsig_keyring(configs, min_algorithm=min_algorithm)
    if keyring is None:
        has_valid = any(isinstance(c, dict) and c.get("name") and c.get("secret") for c in configs)
        if not has_valid:
            return TsigVerifyResult(
                ok=False,
                error_code="no_keys",
                error_text="No usable TSIG keys configured",
                key_config=None,
                keyname=None,
                algorithm=None,
                had_tsig=_detect_tsig_without_keyring(raw),
                request_msg=None,
            )
        return TsigVerifyResult(
            ok=False,
            error_code="keyring_error",
            error_text="Failed to build TSIG keyring",
            key_config=None,
            keyname=None,
            algorithm=None,
            had_tsig=True,
            request_msg=None,
        )

    try:
        msg = dns.message.from_wire(request_data, keyring=keyring)
    except dns.tsig.PeerBadKey as exc:
        return TsigVerifyResult(
            ok=False,
            error_code="badkey",
            error_text=f"Unknown TSIG key: {exc}",
            key_config=None,
            keyname=None,
            algorithm=None,
            had_tsig=True,
            request_msg=None,
        )
    except dns.tsig.BadSignature:
        return TsigVerifyResult(
            ok=False,
            error_code="badsig",
            error_text="TSIG signature verification failed",
            key_config=None,
            keyname=None,
            algorithm=None,
            had_tsig=True,
            request_msg=None,
        )
    except dns.tsig.PeerBadTime:
        return TsigVerifyResult(
            ok=False,
            error_code="badtime",
            error_text="TSIG time verification failed",
            key_config=None,
            keyname=None,
            algorithm=None,
            had_tsig=True,
            request_msg=None,
        )
    except dns.message.UnknownTSIGKey as exc:
        return TsigVerifyResult(
            ok=False,
            error_code="badkey",
            error_text=f"Unknown TSIG key: {exc}",
            key_config=None,
            keyname=None,
            algorithm=None,
            had_tsig=True,
            request_msg=None,
        )
    except dns.exception.DNSException as exc:
        return TsigVerifyResult(
            ok=False,
            error_code="dns",
            error_text=f"TSIG verification error: {exc}",
            key_config=None,
            keyname=None,
            algorithm=None,
            had_tsig=True,
            request_msg=None,
        )
    except Exception as exc:
        logger.debug("Unexpected TSIG verification error: %s", exc)
        return TsigVerifyResult(
            ok=False,
            error_code="dns",
            error_text=f"TSIG verification error: {exc}",
            key_config=None,
            keyname=None,
            algorithm=None,
            had_tsig=True,
            request_msg=None,
        )

    if not getattr(msg, "had_tsig", False):
        return TsigVerifyResult(
            ok=False,
            error_code="no_tsig",
            error_text="No TSIG present",
            key_config=None,
            keyname=None,
            algorithm=None,
            had_tsig=False,
            request_msg=msg,
        )

    try:
        tsig_rr = msg.tsig[0]  # type: ignore[index]
        fudge = int(getattr(tsig_rr, "fudge", 0) or 0)
    except Exception as exc:
        logger.debug("Failed to read TSIG fudge; using 0: %s", exc)
        fudge = 0

    max_fudge = int(max_fudge_seconds or DEFAULT_TSIG_MAX_FUDGE_SECONDS)
    if max_fudge < 0:
        max_fudge = DEFAULT_TSIG_MAX_FUDGE_SECONDS
    if fudge and fudge > max_fudge:
        return TsigVerifyResult(
            ok=False,
            error_code="badfudge",
            error_text=f"TSIG fudge too large ({fudge}s)",
            key_config=None,
            keyname=normalize_key_name(getattr(msg, "keyname", "")),
            algorithm=normalize_tsig_algorithm(getattr(msg, "keyalgorithm", "")),
            had_tsig=True,
            request_msg=msg,
        )

    keyname = normalize_key_name(getattr(msg, "keyname", ""))
    keyalgorithm = normalize_tsig_algorithm(getattr(msg, "keyalgorithm", ""))
    cfg = by_name.get(keyname)
    if cfg is None:
        # Fall back to linear scan for non-normalized name variants.
        for candidate in configs:
            if normalize_key_name(candidate.get("name", "")) == keyname:
                cfg = candidate
                break
    if cfg is None:
        return TsigVerifyResult(
            ok=False,
            error_code="badkey",
            error_text="TSIG key not configured",
            key_config=None,
            keyname=keyname,
            algorithm=keyalgorithm,
            had_tsig=True,
            request_msg=msg,
        )

    expected_alg = normalize_tsig_algorithm(cfg.get("algorithm", "hmac-sha256"))
    if expected_alg and expected_alg != keyalgorithm:
        return TsigVerifyResult(
            ok=False,
            error_code="badalg",
            error_text=(f"TSIG algorithm mismatch (expected {expected_alg}, got {keyalgorithm})"),
            key_config=None,
            keyname=keyname,
            algorithm=keyalgorithm,
            had_tsig=True,
            request_msg=msg,
        )

    return TsigVerifyResult(
        ok=True,
        error_code=None,
        error_text=None,
        key_config=dict(cfg),
        keyname=keyname,
        algorithm=keyalgorithm,
        had_tsig=True,
        request_msg=msg,
    )


def strip_tsig_from_wire(wire: bytes | bytearray | memoryview | None) -> bytes:
    """Brief: Remove TSIG RRs from a DNS message wire payload.

    Inputs:
      - wire: Response or request wire bytes.

    Outputs:
      - bytes: Wire without TSIG when parseable; original bytes on failure.
    """

    if not isinstance(wire, (bytes, bytearray, memoryview)):
        return b""
    raw = bytes(wire)
    if not raw:
        return raw
    try:
        msg = dns.message.from_wire(raw, ignore_trailing=True)
    except Exception as exc:
        logger.debug("Malformed query wire; retrying lenient parse: %s", exc)
        try:
            msg = dns.message.from_wire(raw, continue_on_error=True)
        except Exception as exc:
            logger.debug("Unparseable query wire; returning raw: %s", exc)
            return raw
    try:
        if getattr(msg, "tsig", None):
            msg.tsig = []  # type: ignore[assignment]
        # Some dnspython versions keep mac context; clear best-effort.
        # Skip read-only properties (e.g. QueryMessage.mac has no setter).
        for attr in ("mac", "keyname", "keyalgorithm", "tsig_error"):
            if not hasattr(msg, attr):
                continue
            prop = getattr(type(msg), attr, None)
            if isinstance(prop, property) and prop.fset is None:
                continue
            try:
                setattr(msg, attr, None)
            except AttributeError:
                continue
            except Exception:
                warn_suppressed_exception(
                    "best-effort operation failed in servers/tsig_utils.py:strip_tsig_from_wire",
                    logger=logger,
                )
        return msg.to_wire()
    except Exception:
        warn_suppressed_exception(
            "failed to strip TSIG records; returning raw wire",
            logger=logger,
        )
        return raw


def sign_response_tsig(
    response_wire: bytes,
    *,
    key_configs: Sequence[dict] | None,
    keyname: object,
    algorithm: object | None = None,
    request_msg: Any = None,
    min_algorithm: str | None = None,
    fail_closed: bool = True,
) -> bytes:
    """Brief: Attach a TSIG signature to a response wire using the request key.

    Inputs:
      - response_wire: Unsigned response bytes.
      - key_configs: Key configs used to build the keyring.
      - keyname: TSIG key name from the verified request.
      - algorithm: Optional algorithm override.
      - request_msg: Optional verified request message for context.
      - min_algorithm: Operator-configured algorithm floor for the signing
        keyring (None uses DEFAULT_MIN_TSIG_ALGORITHM). Must match the floor
        used to verify the request, or an explicitly lowered floor (e.g.
        hmac-md5) cannot sign the reply to a query it accepted.
      - fail_closed: When True (default), raise TsigSignError instead of
        returning unsigned wire after a signing/keyring failure.

    Outputs:
      - bytes: Signed response wire.

    Raises:
      - TsigSignError: When fail_closed and signing cannot complete.
    """

    raw = bytes(response_wire or b"")
    if not raw or not keyname:
        return raw
    keyring, _by = build_tsig_keyring(key_configs, min_algorithm=min_algorithm)
    if keyring is None:
        msg = "TSIG keyring unavailable for response signing"
        if fail_closed:
            raise TsigSignError(msg)
        logger.debug("%s; returning unsigned wire", msg)
        return raw
    try:
        resp = dns.message.from_wire(raw, ignore_trailing=True)
    except Exception as exc:
        warn_suppressed_exception(
            "failed to re-parse response wire for TSIG signing",
            logger=logger,
        )
        if fail_closed:
            raise TsigSignError("TSIG response wire unparseable") from exc
        return raw
    # Drop any existing TSIG before re-signing.
    try:
        resp.tsig = []  # type: ignore[assignment]
    except Exception:
        warn_suppressed_exception(
            "best-effort operation failed in servers/tsig_utils.py:sign_response_tsig",
            logger=logger,
        )
    alg: str | dns.name.Name = normalize_tsig_algorithm(
        algorithm or getattr(request_msg, "keyalgorithm", None) or "hmac-sha256"
    )
    if alg == "hmac-md5":
        # dnspython's dns.tsig.mac_sizes is keyed by canonical DNS names;
        # hmac-md5 is keyed by HMAC-MD5.SIG-ALG.REG.INT., so the short form
        # would raise KeyError inside use_tsig.
        alg = dns.tsig.HMAC_MD5
    try:
        kn = str(keyname)
        if not kn.endswith("."):
            kn = kn + "."
        resp.use_tsig(
            keyring=keyring,
            keyname=kn,
            algorithm=alg,
            original_id=getattr(request_msg, "id", None),
        )
        return resp.to_wire()
    except TsigSignError:
        raise
    except Exception as exc:
        logger.debug("TSIG response signing failed: %s", exc)
        if fail_closed:
            raise TsigSignError(f"TSIG response signing failed: {type(exc).__name__}") from exc
        return raw


def build_tsig_error_response(
    request_data: bytes,
    *,
    rcode: int = dns.rcode.NOTAUTH,
    key_configs: Sequence[dict] | None = None,
    keyname: object | None = None,
    algorithm: object | None = None,
    sign: bool = True,
) -> bytes:
    """Brief: Build a QR=1 error response, optionally TSIG-signed.

    Inputs:
      - request_data: Original request wire.
      - rcode: DNS RCODE (default NOTAUTH).
      - key_configs: Keys for optional signing.
      - keyname/algorithm: Key identity when signing.
      - sign: When True and key material present, attempt TSIG on the error.

    Outputs:
      - bytes: Response wire.
    """

    recovered: Any = None
    try:
        recovered = dns.message.from_wire(request_data, continue_on_error=True)
    except Exception as exc:
        logger.debug("Unparseable request wire for error response: %s", exc)
        recovered = None

    if recovered is not None:
        try:
            resp = dns.message.make_response(recovered)
            resp.set_rcode(int(rcode))  # type: ignore[arg-type]
            wire = resp.to_wire()
            if sign and keyname and key_configs:
                # Error responses: best-effort sign; never raise out of this path.
                try:
                    return sign_response_tsig(
                        wire,
                        key_configs=key_configs,
                        keyname=keyname,
                        algorithm=algorithm,
                        request_msg=recovered,
                        fail_closed=False,
                    )
                except TsigSignError:
                    return wire
            return wire
        except Exception:
            warn_suppressed_exception(
                "best-effort operation failed in servers/tsig_utils.py:build_tsig_error_response",
                logger=logger,
            )

    try:
        mid = int.from_bytes(request_data[0:2], "big") if len(request_data) >= 2 else 0
        flags = int.from_bytes(request_data[2:4], "big") if len(request_data) >= 4 else 0
        opcode = int((flags >> 11) & 0xF)
    except Exception:
        warn_suppressed_exception(
            "failed to read request header for error response",
            logger=logger,
        )
        mid = 0
        opcode = 0
    resp = dns.message.Message(id=int(mid))
    resp.flags |= dns.flags.QR
    try:
        resp.set_opcode(opcode)  # type: ignore[arg-type]
    except Exception:
        warn_suppressed_exception(
            "best-effort operation failed in servers/tsig_utils.py:build_tsig_error_response",
            logger=logger,
        )
    resp.set_rcode(int(rcode))  # type: ignore[arg-type]
    try:
        return resp.to_wire()
    except Exception:
        warn_suppressed_exception(
            "failed to serialize TSIG error response; using minimal header",
            logger=logger,
        )
        # Last-resort minimal header.
        try:
            hdr = bytearray(12)
            hdr[0:2] = int(mid).to_bytes(2, "big")
            # QR=1, copy opcode, RCODE low nibble
            fl = 0x8000 | ((opcode & 0xF) << 11) | (int(rcode) & 0xF)
            hdr[2:4] = int(fl).to_bytes(2, "big")
            return bytes(hdr)
        except Exception:
            logger.debug("Minimal error header construction failed; dropping response")
            return b""


def resolve_features_tsig_keys(tsig_cfg: dict | None) -> List[dict]:
    """Brief: Resolve server.features.tsig keys using shared UPDATE key loaders.

    Inputs:
      - tsig_cfg: Mapping that may contain keys / key_sources.

    Outputs:
      - list[dict]: Normalized key config dicts.
    """

    if not isinstance(tsig_cfg, dict):
        return []
    try:
        from foghorn.plugins.resolve.zone_records import update_helpers
    except Exception:
        warn_suppressed_exception(
            "zone_records update_helpers unavailable; using inline TSIG keys only",
            logger=logger,
        )
        # Fallback: inline keys only.
        keys = tsig_cfg.get("keys") or []
        return [dict(k) for k in keys if isinstance(k, dict)]
    zone_like = {"tsig": tsig_cfg}
    try:
        return list(update_helpers.resolve_tsig_key_configs(zone_like, source_loaders=None) or [])
    except Exception as exc:
        # Fail closed: when TSIG keys/key_sources were configured, do not
        # silently degrade to an empty keyring (unsigned optional path).
        try:
            key_names = [
                str(k.get("name", ""))
                for k in (tsig_cfg.get("keys") or [])
                if isinstance(k, dict) and k.get("name")
            ]
        except Exception:  # pragma: no cover - defensive against malformed shapes
            logger.debug("Malformed TSIG key shapes; key_names left empty")
            key_names = []
        has_sources = bool(tsig_cfg.get("key_sources") or tsig_cfg.get("keys"))
        logger.error(
            "server.features.tsig key resolution failed (%s); "
            "configured_keys=%s; refusing empty keyring",
            type(exc).__name__,
            key_names,
        )
        if has_sources:
            raise RuntimeError(
                f"server.features.tsig key resolution failed: {type(exc).__name__}"
            ) from exc
        return []


def apply_client_tsig_to_response(
    wire: bytes | bytearray | memoryview | None,
    *,
    tsig_ctx: dict | None,
    key_configs: Sequence[dict] | None = None,
    mode: object | None = None,
    min_algorithm: str | None = None,
) -> bytes:
    """Brief: Optionally strip/re-sign a client response based on TSIG context.

    Inputs:
      - wire: Response wire bytes (may be empty for DROP).
      - tsig_ctx: Per-query TSIG context from the gate (ok/keyname/passthrough).
      - key_configs: Local TSIG keys used when re-signing.
      - mode: optional | require | passthrough (passthrough never re-signs).
      - min_algorithm: Operator-configured algorithm floor for the signing
        keyring; pass the same floor used to verify the request so a lowered
        floor (e.g. hmac-md5) can still sign replies it accepted.

    Outputs:
      - bytes: Original wire, or TSIG-signed wire when verification succeeded.

    Notes:
      - drop (empty wire) is a no-op.
      - passthrough leaves upstream/client TSIG alone.
      - verify/sign modes strip residual TSIG then re-sign when tsig_ctx.ok.
    """

    if not isinstance(wire, (bytes, bytearray, memoryview)):
        return b""
    raw = bytes(wire)
    if not raw:
        return raw

    ctx = tsig_ctx if isinstance(tsig_ctx, dict) else {}
    mode_l = str(mode or "optional").strip().lower()
    if mode_l in {"passthrough", "pass-through", "pass_through"}:
        return raw
    if ctx.get("passthrough"):
        return raw
    if not (ctx.get("ok") and ctx.get("keyname")):
        return raw

    stripped = strip_tsig_from_wire(raw)
    return sign_response_tsig(
        stripped,
        key_configs=key_configs,
        keyname=ctx.get("keyname"),
        algorithm=ctx.get("algorithm"),
        request_msg=ctx.get("request_msg"),
        min_algorithm=min_algorithm,
        fail_closed=True,
    )


def normalize_upstream_tsig_config(tsig_raw: object) -> Optional[dict]:
    """Brief: Normalize an upstream endpoint TSIG mapping.

    Inputs:
      - tsig_raw: Mapping with name/secret[/algorithm], or None.

    Outputs:
      - dict with name/secret/algorithm, or None when incomplete.
    """

    if not isinstance(tsig_raw, dict):
        return None
    name = str(tsig_raw.get("name") or "").strip()
    secret = str(tsig_raw.get("secret") or "").strip()
    if not name or not secret:
        return None
    algorithm = normalize_tsig_algorithm(tsig_raw.get("algorithm", "hmac-sha256"))
    return {"name": name, "secret": secret, "algorithm": algorithm}


def sign_query_wire_tsig(
    query_wire: bytes | bytearray | memoryview | None,
    *,
    tsig: dict | None,
) -> bytes:
    """Brief: Strip any existing TSIG and sign a DNS query wire for upstream.

    Inputs:
      - query_wire: Unsigned or previously signed query bytes.
      - tsig: Normalized key mapping (name/secret/algorithm).

    Outputs:
      - bytes: TSIG-signed query wire, or original bytes on failure/missing key.
    """

    raw = bytes(query_wire or b"")
    cfg = normalize_upstream_tsig_config(tsig)
    if not raw or cfg is None:
        return raw
    keyring, _by = build_tsig_keyring([cfg])
    if keyring is None:
        return raw
    try:
        msg = dns.message.from_wire(strip_tsig_from_wire(raw), ignore_trailing=True)
    except Exception as exc:
        logger.debug("Malformed upstream wire for re-signing: %s", exc)
        try:
            msg = dns.message.from_wire(raw, ignore_trailing=True)
        except Exception as exc:
            logger.debug("Unparseable upstream wire; returning raw: %s", exc)
            return raw
    try:
        msg.tsig = []  # type: ignore[assignment]
    except Exception:
        warn_suppressed_exception(
            "best-effort operation failed in servers/tsig_utils.py:sign_query_wire_tsig",
            logger=logger,
        )
    kn = str(cfg["name"])
    if not kn.endswith("."):
        kn = kn + "."
    try:
        msg.use_tsig(
            keyring=keyring,
            keyname=kn,
            algorithm=cfg["algorithm"],
        )
        return msg.to_wire()
    except Exception as exc:
        logger.debug("TSIG query signing failed: %s", exc)
        return raw


def verify_response_tsig_wire(
    response_wire: bytes | bytearray | memoryview | None,
    *,
    tsig: dict | None,
    require_tsig: bool = True,
) -> Tuple[bool, Optional[str]]:
    """Brief: Verify an upstream response TSIG against an endpoint key.

    Inputs:
      - response_wire: Response bytes from upstream.
      - tsig: Normalized key mapping used to sign the outbound query.
      - require_tsig: When True, missing TSIG is a failure.

    Outputs:
      - (ok, error_text): True/None on success; False and reason on failure.
    """

    raw = bytes(response_wire or b"")
    cfg = normalize_upstream_tsig_config(tsig)
    if cfg is None:
        return True, None
    if not raw:
        return False, "empty upstream response"
    keyring, _by = build_tsig_keyring([cfg])
    if keyring is None:
        return False, "failed to build upstream TSIG keyring"
    try:
        msg = dns.message.from_wire(raw, keyring=keyring)
    except dns.tsig.PeerBadKey as exc:
        return False, f"unknown upstream TSIG key: {exc}"
    except dns.tsig.BadSignature:
        return False, "upstream TSIG signature verification failed"
    except dns.tsig.PeerBadTime:
        return False, "upstream TSIG time verification failed"
    except dns.message.UnknownTSIGKey as exc:
        return False, f"unknown upstream TSIG key: {exc}"
    except dns.exception.DNSException as exc:
        return False, f"upstream TSIG verification error: {exc}"
    except Exception as exc:
        logger.debug("Unexpected upstream TSIG verification error: %s", exc)
        return False, f"upstream TSIG verification error: {exc}"
    if not getattr(msg, "had_tsig", False):
        if require_tsig:
            return False, "upstream TSIG required but missing on response"
        return True, None
    return True, None
