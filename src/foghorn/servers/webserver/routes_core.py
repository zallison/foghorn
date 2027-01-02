from __future__ import annotations

import json
import logging
import math
import os
import re
import signal
import sys as _sys
import tempfile
from datetime import UTC, datetime, timezone
from typing import Annotated, Any, Optional

from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    status,
)
from fastapi.responses import JSONResponse, PlainTextResponse

from foghorn.utils.exception_logging import warn_suppressed_exception

from ...security_limits import (
    MAX_ADMIN_JSON_BODY_BYTES,
    RequestBodyTooLargeError,
    maybe_parse_content_length,
    read_async_body_with_limit,
)
from ...stats import StatsCollector
from . import admin_logic as _admin_logic
from . import admin_rate_limit as _admin_rate_limit
from . import config_persistence as _config_persistence
from . import endpoint_services as _endpoint_services
from . import request_models as _req
from .http_helpers import (
    _AUDIT_BODY_CAPTURE_MAX_BYTES,
    _AUDIT_BODY_OMITTED_ATTR,
    _config_flag_enabled,
    _is_admin_body_content_type,
    _is_hex_hash_like,
    _schedule_process_signal,
    _table_path_from_descriptor,
    _validate_or_400,
)
from .stats_helpers import _utc_now_iso

logger = logging.getLogger("foghorn.webserver")


def _json_safe(value: Any) -> Any:
    """Return a JSON-serializable representation of value.

    This delegates to the canonical implementation in core while avoiding a
    top-level import that would recreate the circular dependency between
    routes_core and core.
    """

    import importlib

    web_core = importlib.import_module("foghorn.servers.webserver.core")
    return web_core._json_safe(value)


# Config-redaction placeholder emitted for secret values (config_helpers
# emits a quoted '***'; the JSON sanitizer emits "***"). Saving a config that
# still carries the placeholder would persist the literal placeholder as the
# secret value, destroying the secret on round-trip, so request bodies that
# contain it are rejected instead of written to disk.
_REDACTED_PLACEHOLDER_RE = re.compile(r"""(?<!['"\w])(['"])\*{3}\1(?!['"\w])""")


def _reject_redaction_placeholders(raw_yaml: str) -> None:
    """Brief: Reject raw YAML that still carries config-redaction placeholders.

    Inputs:
      - raw_yaml: Candidate config YAML text from a request body.

    Outputs:
      - None when no redaction placeholder is present.

    Raises:
      - HTTPException(400) when the YAML contains a quoted '***' or "***"
        placeholder scalar (the marker config redaction emits for secret
        values). Saving such a config would persist the literal placeholder
        as the secret value.

    Notes:
      - Fail closed: the operator must re-enter the real secret values rather
        than round-trip a redacted config. A config whose secret value is
        literally '***' cannot be saved through this path; change that value
        or edit the config file directly.
      - The placeholder must be a complete quoted scalar; '***' embedded in a
        longer string (e.g. a note value) does not trigger rejection.
    """

    if _REDACTED_PLACEHOLDER_RE.search(raw_yaml or ""):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "raw_yaml contains redaction placeholders ('***'); the config "
                "was read back with secret values hidden — re-enter the real "
                "secret values before saving"
            ),
        )


async def _read_admin_json_body(request: Request) -> dict[str, Any]:
    """Brief: Read and parse an admin JSON request body with the shared cap.

    Inputs:
      - request: FastAPI Request object.

    Outputs:
      - Parsed JSON object as Dict[str, Any]; an empty body yields {}.

    Raises:
      - HTTPException 415 when the Content-Type is missing or is not one of
        the accepted admin body media types (application/json). This rejects
        simple-request CSRF paths (text/plain, form-urlencoded) that browsers
        can send without a CORS preflight.
      - HTTPException 413 when the body exceeds MAX_ADMIN_JSON_BODY_BYTES
        (Content-Length or stream read paths), or when the audit middleware
        already consumed an oversized body and omitted it (sentinel flag —
        that path enforced the smaller audit capture cap, so its detail cites
        _AUDIT_BODY_CAPTURE_MAX_BYTES instead of the endpoint cap).
      - HTTPException 400 for invalid JSON, non-object bodies, or stream
        read failures.

    Notes:
      - Uses Content-Length for early rejection when available.
      - Checks the audit-middleware omission sentinel first so an already-
        consumed oversized body yields 413 instead of a stream error; the
        413 details cite the limit actually enforced on each path so the
        error message matches the rejection threshold (M1).
    """

    content_type = request.headers.get("content-type")
    if not _is_admin_body_content_type(content_type):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=(
                "unsupported Content-Type "
                f"{str(content_type)[:128]!r}; expected application/json"
            ),
        )
    max_bytes = int(MAX_ADMIN_JSON_BODY_BYTES)
    # The audit middleware consumes oversized bodies and stashes the omission
    # sentinel on the shared ASGI scope (Request instances are rebuilt per hop,
    # so instance attributes alone would not reach the endpoint). Check both.
    omitted = bool(getattr(request, _AUDIT_BODY_OMITTED_ATTR, False))
    if not omitted:
        scope = getattr(request, "scope", None)
        if isinstance(scope, dict):
            omitted = bool(scope.get(_AUDIT_BODY_OMITTED_ATTR, False))
    if omitted:
        # The audit middleware rejected the body at its capture cap, so cite
        # that cap — not the larger endpoint cap — in the detail (M1).
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=(
                f"request body too large (max {_AUDIT_BODY_CAPTURE_MAX_BYTES:,} bytes"
                " when request auditing is enabled)"
            ),
        )
    length = maybe_parse_content_length(request.headers.get("content-length"))
    if length > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"request body too large (max {max_bytes:,} bytes)",
        )
    try:
        raw = await read_async_body_with_limit(request.stream(), max_bytes=max_bytes)
    except RequestBodyTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"request body too large (max {max_bytes:,} bytes)",
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"failed to read request body: {exc}",
        ) from exc
    if not raw:
        return {}
    try:
        body = json.loads(raw.decode("utf-8") or "{}")
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="invalid JSON body",
        ) from exc
    if not isinstance(body, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="request body must be a JSON object",
        )
    return body


def _register_core_routes(app: FastAPI) -> None:
    """Register core health/about/ready endpoints on the FastAPI app."""

    @app.get("/api/v1/health")
    @app.get("/health", include_in_schema=False)
    async def health() -> dict[str, Any]:
        """Health check.

        Aliases:
          - /health
        """

        return _endpoint_services.build_health_payload()

    @app.get("/api/v1/about")
    @app.get("/about", include_in_schema=False)
    async def about() -> dict[str, Any]:
        """About/build metadata.

        Aliases:
          - /about
        """

        return _endpoint_services.build_about_payload()

    @app.get("/api/v1/ready")
    @app.get("/ready", include_in_schema=False)
    async def ready() -> JSONResponse:
        status_code, payload = _endpoint_services.build_ready_result(
            stats=getattr(app.state, "stats_collector", None),
            config=getattr(app.state, "config", None),
            runtime_state=getattr(app.state, "runtime_state", None),
        )
        return JSONResponse(content=_json_safe(payload), status_code=int(status_code))


def _register_config_routes(
    app: FastAPI,
    auth_dep: Any,
    *,
    admin_auth_dep: Any | None = None,
    enable_admin: bool = False,
) -> None:
    """Register configuration management endpoints."""

    @app.get("/api/v1/config", dependencies=[Depends(auth_dep)])
    @app.get("/config", dependencies=[Depends(auth_dep)], include_in_schema=False)
    async def get_config() -> PlainTextResponse:
        _status_code, body = _endpoint_services.build_config_yaml_result(
            config=getattr(app.state, "config", None),
            config_path=getattr(app.state, "config_path", None),
        )
        return PlainTextResponse(body, media_type="application/x-yaml")

    @app.get("/api/v1/config.json", dependencies=[Depends(auth_dep)])
    @app.get("/config.json", dependencies=[Depends(auth_dep)], include_in_schema=False)
    async def get_config_json() -> dict[str, Any]:
        _status_code, payload = _endpoint_services.build_config_json_result(
            config=getattr(app.state, "config", None),
            config_path=getattr(app.state, "config_path", None),
        )
        return payload

    @app.get("/api/v1/config/schema", dependencies=[Depends(auth_dep)])
    @app.get("/config/schema", dependencies=[Depends(auth_dep)], include_in_schema=False)
    async def get_config_schema() -> dict[str, Any]:
        """Brief: Return the current JSON schema used for config validation.

        Inputs:
          - None.

        Outputs:
          - Dict containing:
              - server_time: Current UTC timestamp.
              - schema_path: Absolute path to the active schema file.
              - schema: Parsed JSON Schema document.
        """

        status_code, payload, error_detail = _endpoint_services.build_config_schema_result(
            include_path_in_error=False
        )
        if error_detail is not None or payload is None:
            raise HTTPException(
                status_code=int(status_code),
                detail=str(error_detail or "failed to read config schema"),
            )
        return payload

    # Unredacted on-disk config (secrets included) is admin-only. When
    # enable_admin is false these endpoints are not registered at all so a
    # base API token cannot exfiltrate secrets via /config/raw(.json).
    _raw_auth = admin_auth_dep if admin_auth_dep is not None else auth_dep
    if enable_admin:

        @app.get("/api/v1/config/raw", dependencies=[Depends(_raw_auth)])
        @app.get(
            "/config/raw",
            dependencies=[Depends(_raw_auth)],
            include_in_schema=False,
        )
        async def get_config_raw() -> PlainTextResponse:
            status_code, raw_text, error_detail = _endpoint_services.build_config_raw_yaml_result(
                config_path=getattr(app.state, "config_path", None),
            )
            if error_detail is not None:
                raise HTTPException(
                    status_code=int(status_code),
                    detail=str(error_detail),
                )
            return PlainTextResponse(raw_text, media_type="application/x-yaml")

        @app.get("/api/v1/config/raw.json", dependencies=[Depends(_raw_auth)])
        @app.get(
            "/config/raw.json",
            dependencies=[Depends(_raw_auth)],
            include_in_schema=False,
        )
        async def get_config_raw_json() -> dict[str, Any]:
            status_code, payload, error_detail = _endpoint_services.build_config_raw_json_result(
                config_path=getattr(app.state, "config_path", None),
            )
            if error_detail is not None or payload is None:
                raise HTTPException(
                    status_code=int(status_code),
                    detail=str(error_detail or "failed to read config"),
                )
            return payload

    def _schedule_restart(*, delay_seconds: float = 1.0, reason: str | None = None) -> None:
        """Brief: Schedule a process restart by delivering SIGHUP.

        Inputs:
          - delay_seconds: Delay before sending SIGHUP so HTTP responses can flush.
          - reason: Optional reason text for admin runtime tracking.

        Outputs:
          - None.
        """

        runtime_state = _admin_logic.get_admin_runtime_state(app.state)
        set_restart = getattr(runtime_state, "set_restart_pending", None)
        if callable(set_restart):
            try:
                set_restart(
                    delay_seconds=float(delay_seconds),
                    reason=reason,
                    signal_name="SIGHUP",
                )
            except Exception:  # noqa: BLE001
                warn_suppressed_exception(
                    "best-effort operation failed in servers/webserver/routes_core.py:_schedule_restart",
                    logger_name="foghorn.servers.webserver.routes_core",
                )
        _admin_logic.add_admin_audit_event(
            runtime_state,
            action="restart.schedule",
            target="process",
            ok=True,
            details={
                "delay_seconds": float(delay_seconds),
                "signal": "SIGHUP",
                "reason": (str(reason) if reason is not None else None),
            },
        )
        _schedule_process_signal(signal.SIGHUP, delay_seconds=float(delay_seconds))

    def _save_config_to_disk(*, body: dict[str, Any]) -> dict[str, Any]:
        """Brief: Persist raw YAML to disk and validate it.

        Inputs:
          - body: JSON object containing required 'raw_yaml' string.

        Outputs:
          - Dict containing:
              - cfg_path_abs
              - backup_path
              - desired_cfg (parsed/validated)
              - analysis (restart/reload recommendation)

        Notes:
          - On validation failure, restores the backup and raises HTTPException.
        """

        if not isinstance(body, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="request body must be a JSON object",
            )

        params = _validate_or_400(_req.ConfigSaveBody, body)

        cfg_path = getattr(app.state, "config_path", None)
        if not cfg_path:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="config_path not configured",
            )

        cfg_path_abs = os.path.abspath(cfg_path)
        ts = datetime.now(UTC).isoformat().replace(":", "-")
        backup_path = f"{cfg_path_abs}.bak.{ts}"

        raw_yaml = params.raw_yaml

        # Round-trip guard: refuse configs that still carry the redaction
        # placeholder, so a redacted config read back from the admin API is
        # never written to disk with '***' as the secret value.
        _reject_redaction_placeholders(raw_yaml)

        # Unique tmp file in the config dir: a fixed path races two concurrent
        # saves. mkstemp also yields owner-only (0600) permissions.
        cfg_dir = os.path.dirname(cfg_path_abs) or "."
        fd, tmp_path = tempfile.mkstemp(prefix=".new-", suffix=".tmp", dir=cfg_dir)
        os.close(fd)
        try:
            _config_persistence.safe_write_raw_yaml(
                dst_path=cfg_path_abs,
                raw_yaml=raw_yaml,
                backup_path=backup_path,
                tmp_path=tmp_path,
                strategy="replace",
                cleanup_tmp=False,
            )
        except Exception as exc:  # pragma: no cover - file system specific
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"failed to write config to {cfg_path_abs}: {exc}",
            ) from exc
        finally:
            # safe_write_raw_yaml consumes the tmp via os.replace on success;
            # remove leftovers best-effort so failed saves don't accumulate.
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except OSError:
                pass

        from foghorn import runtime_config as _runtime_config

        restored = False
        restore_error: str | None = None
        try:
            desired_cfg = _runtime_config.load_config_from_disk(config_path=cfg_path_abs)
        except Exception as exc:
            try:
                if os.path.exists(backup_path):
                    # Atomic restore: same-dir replace avoids torn YAML on concurrent reload.
                    restore_tmp = cfg_path_abs + ".restore.tmp"
                    with open(backup_path, "rb") as src, open(restore_tmp, "wb") as dst:
                        dst.write(src.read())
                        dst.flush()
                        os.fsync(dst.fileno())
                    os.replace(restore_tmp, cfg_path_abs)
                    restored = True
            except OSError as restore_exc:
                restored = False
                restore_error = str(restore_exc)
                logger.error(
                    "Failed to restore config backup %s after invalid save to %s: %s",
                    backup_path,
                    cfg_path_abs,
                    restore_exc,
                )

            restore_note = f", restore_error={restore_error}" if restore_error else ""
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"failed to parse/validate saved config (restored_backup={restored}{restore_note}): {exc}",
            ) from exc

        analysis = _runtime_config.analyze_config_change(
            desired_cfg,
            current_cfg=getattr(app.state, "config", None) or {},
        )

        return {
            "cfg_path_abs": cfg_path_abs,
            "backup_path": backup_path,
            "desired_cfg": desired_cfg,
            "analysis": analysis,
        }

    # Control-plane mutations (save/reload/restart) require enable_admin.
    _mutation_auth = admin_auth_dep if admin_auth_dep is not None else auth_dep

    def _enforce_mutation_rate_limit(request: Request, *, action: str) -> None:
        """Brief: Rate-limit control-plane mutation endpoints.

        Inputs:
          - request: FastAPI request object.
          - action: Stable action id (e.g. config.save, config.reload).

        Outputs:
          - None when allowed; raises HTTPException(429) when blocked.
        """

        service = _admin_rate_limit.get_admin_rate_limit_service(
            state_obj=app.state,
            config=getattr(app.state, "config", {}) or {},
            plugins=list(getattr(app.state, "plugins", []) or []),
        )
        client_ip = "unknown"
        try:
            if request.client is not None and request.client.host:
                client_ip = str(request.client.host)
        except (AttributeError, TypeError):  # pragma: no cover - defensive
            client_ip = "unknown"
        decision = service.evaluate(
            action=str(action),
            client_ip=str(client_ip),
            authorization_header=request.headers.get("authorization"),
            api_key_header=request.headers.get("x-api-key"),
        )
        if bool(decision.allowed):
            return
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="admin API rate limit exceeded",
            headers=decision.to_headers(),
        )

    if enable_admin:

        @app.post("/api/v1/config/save", dependencies=[Depends(_mutation_auth)])
        @app.post(
            "/config/save",
            dependencies=[Depends(_mutation_auth)],
            include_in_schema=False,
        )
        async def save_config(
            request: Request,
            body: Annotated[dict[str, Any], Depends(_read_admin_json_body)],
        ) -> JSONResponse:
            """Brief: Persist config YAML without applying reload or restart.
            Inputs:
              - body: JSON object containing required 'raw_yaml' string.
            Outputs:
              - JSONResponse describing whether a reload or restart is recommended.
            Notes:
              - This endpoint is intentionally side-effect free (no reload, no restart)
                so operators can save now and choose when to reload/restart.
            """
            _enforce_mutation_rate_limit(request, action="config.save")
            saved = _save_config_to_disk(body=body)
            analysis = saved["analysis"]
            msg = "saved"
            if analysis.get("restart_required"):
                msg = "saved (restart required to apply some changes)"
            elif analysis.get("reload_required"):
                msg = "saved (reload recommended to apply changes without downtime)"
            payload = {
                "status": "ok",
                "server_time": _utc_now_iso(),
                "path": saved["cfg_path_abs"],
                "backed_up_to": saved["backup_path"],
                "message": msg,
                "analysis": analysis,
            }
            return JSONResponse(content=_json_safe(payload), status_code=200)

        @app.post("/api/v1/config/save_and_reload", dependencies=[Depends(_mutation_auth)])
        @app.post(
            "/config/save_and_reload",
            dependencies=[Depends(_mutation_auth)],
            include_in_schema=False,
        )
        async def save_and_reload_config(
            request: Request,
            body: Annotated[dict[str, Any], Depends(_read_admin_json_body)],
        ) -> JSONResponse:
            """Brief: Persist config YAML and apply an in-process reload when possible.
            Inputs:
              - body: JSON object containing required 'raw_yaml' string.
            Outputs:
              - JSONResponse with save metadata and reload outcome.
            Notes:
              - If the saved config implies restart_required, reload is refused with
                HTTP 409 and no restart is scheduled by this endpoint.
            """
            _enforce_mutation_rate_limit(request, action="config.save_and_reload")
            saved = _save_config_to_disk(body=body)
            analysis = saved["analysis"]
            from foghorn import runtime_config as _runtime_config

            if analysis.get("restart_required"):
                payload = {
                    "status": "error",
                    "server_time": _utc_now_iso(),
                    "path": saved["cfg_path_abs"],
                    "backed_up_to": saved["backup_path"],
                    "message": "saved but reload refused (restart required; call /restart or /config/save_and_restart)",
                    "analysis": analysis,
                }
                return JSONResponse(content=_json_safe(payload), status_code=409)
            reload_res = _runtime_config.reload_from_disk(
                config_path=saved["cfg_path_abs"],
                mode="reload_only",
            )
            if reload_res.ok:
                try:
                    snap = _runtime_config.get_runtime_snapshot()
                    app.state.config = snap.cfg
                    app.state.plugins = list(snap.plugins or [])
                except Exception:  # noqa: BLE001
                    warn_suppressed_exception(
                        "best-effort operation failed in servers/webserver/routes_core.py:save_and_reload_config",
                        logger_name="foghorn.servers.webserver.routes_core",
                    )
            # reload_from_disk(mode='reload_only') can report restart_required when
            # listener/http changes are present. Under /save_and_reload semantics we
            # refuse to apply reload in that case.
            if reload_res.ok and reload_res.restart_required:
                payload = {
                    "status": "error",
                    "server_time": _utc_now_iso(),
                    "path": saved["cfg_path_abs"],
                    "backed_up_to": saved["backup_path"],
                    "message": "saved but reload refused (restart required; call /restart or /config/save_and_restart)",
                    "analysis": analysis,
                    "reload": {
                        "ok": bool(reload_res.ok),
                        "generation": int(reload_res.generation),
                        "restart_required": bool(reload_res.restart_required),
                        "restart_reasons": list(reload_res.restart_reasons or []),
                        "error": reload_res.error,
                        "mode": "reload_only",
                    },
                }
                return JSONResponse(content=_json_safe(payload), status_code=409)
            msg = "saved and reloaded" if reload_res.ok else "saved but reload failed"
            payload = {
                "status": "ok" if reload_res.ok else "error",
                "server_time": _utc_now_iso(),
                "path": saved["cfg_path_abs"],
                "backed_up_to": saved["backup_path"],
                "message": msg,
                "analysis": analysis,
                "reload": {
                    "ok": bool(reload_res.ok),
                    "generation": int(reload_res.generation),
                    "restart_required": bool(reload_res.restart_required),
                    "restart_reasons": list(reload_res.restart_reasons or []),
                    "error": reload_res.error,
                    "mode": "reload_only",
                },
                "restart": {
                    "scheduled": bool(reload_res.ok and reload_res.restart_required),
                    "signal": ("SIGHUP" if reload_res.ok and reload_res.restart_required else None),
                },
            }
            return JSONResponse(
                content=_json_safe(payload),
                status_code=(200 if reload_res.ok else status.HTTP_500_INTERNAL_SERVER_ERROR),
            )

        @app.post("/api/v1/config/save_and_restart", dependencies=[Depends(_mutation_auth)])
        @app.post(
            "/config/save_and_restart",
            dependencies=[Depends(_mutation_auth)],
            include_in_schema=False,
        )
        async def save_and_restart_config(
            request: Request,
            body: Annotated[dict[str, Any], Depends(_read_admin_json_body)],
        ) -> JSONResponse:
            """Brief: Persist config YAML and schedule a restart (SIGHUP).
            Inputs:
              - body: JSON object containing required 'raw_yaml' string.
            Outputs:
              - JSONResponse with save metadata.
            """
            _enforce_mutation_rate_limit(request, action="config.save_and_restart")
            saved = _save_config_to_disk(body=body)
            _schedule_restart(delay_seconds=1.0, reason="config.save_and_restart")
            payload = {
                "status": "ok",
                "server_time": _utc_now_iso(),
                "path": saved["cfg_path_abs"],
                "backed_up_to": saved["backup_path"],
                "message": "saved; restart scheduled (SIGHUP)",
                "analysis": saved["analysis"],
                "restart": {"scheduled": True, "signal": "SIGHUP"},
            }
            return JSONResponse(content=_json_safe(payload), status_code=200)

        @app.post(
            "/api/v1/config/reload",
            dependencies=[Depends(_mutation_auth)],
            include_in_schema=False,
        )
        @app.post(
            "/config/reload",
            dependencies=[Depends(_mutation_auth)],
            include_in_schema=False,
        )
        @app.post("/api/v1/reload", dependencies=[Depends(_mutation_auth)])
        @app.post(
            "/reload",
            dependencies=[Depends(_mutation_auth)],
            include_in_schema=False,
        )
        async def reload_config(request: Request) -> JSONResponse:
            """Brief: Reload runtime config from the on-disk YAML.
            Inputs:
              - None (uses app.state.config_path).
            Outputs:
              - JSONResponse with reload metadata.
            Notes:
              - If restart_required is detected, reload is refused (HTTP 409) so the
                operator can restart explicitly via /restart.
            """
            _enforce_mutation_rate_limit(request, action="config.reload")
            cfg_path = getattr(app.state, "config_path", None)
            if not cfg_path:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="config_path not configured",
                )
            cfg_path_abs = os.path.abspath(cfg_path)
            from foghorn import runtime_config as _runtime_config

            try:
                desired_cfg = _runtime_config.load_config_from_disk(config_path=cfg_path_abs)
            except Exception as exc:  # noqa: BLE001
                payload = {
                    "status": "error",
                    "server_time": _utc_now_iso(),
                    "path": cfg_path_abs,
                    "message": f"failed to parse/validate config: {exc}",
                }
                return JSONResponse(content=_json_safe(payload), status_code=400)
            analysis = _runtime_config.analyze_config_change(
                desired_cfg,
                current_cfg=getattr(app.state, "config", None) or {},
            )
            if analysis.get("restart_required"):
                payload = {
                    "status": "error",
                    "server_time": _utc_now_iso(),
                    "path": cfg_path_abs,
                    "message": "reload refused (restart required; call /restart)",
                    "analysis": analysis,
                }
                return JSONResponse(content=_json_safe(payload), status_code=409)
            reload_res = _runtime_config.reload_from_config(desired_cfg, mode="reload_only")
            if reload_res.ok:
                try:
                    snap = _runtime_config.get_runtime_snapshot()
                    app.state.config = snap.cfg
                    app.state.plugins = list(snap.plugins or [])
                except Exception:  # noqa: BLE001
                    warn_suppressed_exception(
                        "best-effort operation failed in servers/webserver/routes_core.py:reload_config",
                        logger_name="foghorn.servers.webserver.routes_core",
                    )
            msg = "reloaded" if reload_res.ok else "reload failed"
            payload = {
                "status": "ok" if reload_res.ok else "error",
                "server_time": _utc_now_iso(),
                "path": cfg_path_abs,
                "message": msg,
                "analysis": analysis,
                "reload": {
                    "ok": bool(reload_res.ok),
                    "generation": int(reload_res.generation),
                    "restart_required": bool(reload_res.restart_required),
                    "restart_reasons": list(reload_res.restart_reasons or []),
                    "error": reload_res.error,
                    "mode": "reload_only",
                },
            }
            return JSONResponse(
                content=_json_safe(payload),
                status_code=(200 if reload_res.ok else status.HTTP_500_INTERNAL_SERVER_ERROR),
            )

        @app.post("/api/v1/reload_reloadable", dependencies=[Depends(_mutation_auth)])
        @app.post(
            "/reload_reloadable",
            dependencies=[Depends(_mutation_auth)],
            include_in_schema=False,
        )
        @app.post(
            "/api/v1/config/reload_reloadable",
            dependencies=[Depends(_mutation_auth)],
            include_in_schema=False,
        )
        @app.post(
            "/config/reload_reloadable",
            dependencies=[Depends(_mutation_auth)],
            include_in_schema=False,
        )
        async def reload_reloadable(request: Request) -> JSONResponse:
            """Brief: Reload only zero-downtime-safe settings, even if restart is required.
            Inputs:
              - None (uses app.state.config_path).
            Outputs:
              - JSONResponse with reload metadata.
            Notes:
              - When restart-required changes are present (listener/http), this still
                applies reloadable settings and returns restart_required=true.
              - This endpoint never schedules a restart; callers may invoke /restart
                later when convenient.
            """
            _enforce_mutation_rate_limit(request, action="config.reload_reloadable")
            cfg_path = getattr(app.state, "config_path", None)
            if not cfg_path:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="config_path not configured",
                )
            cfg_path_abs = os.path.abspath(cfg_path)
            from foghorn import runtime_config as _runtime_config

            try:
                desired_cfg = _runtime_config.load_config_from_disk(config_path=cfg_path_abs)
            except Exception as exc:  # noqa: BLE001
                payload = {
                    "status": "error",
                    "server_time": _utc_now_iso(),
                    "path": cfg_path_abs,
                    "message": f"failed to parse/validate config: {exc}",
                }
                return JSONResponse(content=_json_safe(payload), status_code=400)
            analysis = _runtime_config.analyze_config_change(
                desired_cfg,
                current_cfg=getattr(app.state, "config", None) or {},
            )
            reload_res = _runtime_config.reload_from_config(desired_cfg, mode="reload_only")
            if reload_res.ok:
                try:
                    snap = _runtime_config.get_runtime_snapshot()
                    app.state.config = snap.cfg
                    app.state.plugins = list(snap.plugins or [])
                except Exception:  # noqa: BLE001
                    warn_suppressed_exception(
                        "best-effort operation failed in servers/webserver/routes_core.py:reload_reloadable",
                        logger_name="foghorn.servers.webserver.routes_core",
                    )
            msg = "reloaded" if reload_res.ok else "reload failed"
            if reload_res.ok and analysis.get("restart_required"):
                msg = "reloaded reloadable settings (restart required for some changes)"
            payload = {
                "status": "ok" if reload_res.ok else "error",
                "server_time": _utc_now_iso(),
                "path": cfg_path_abs,
                "message": msg,
                "analysis": analysis,
                "reload": {
                    "ok": bool(reload_res.ok),
                    "generation": int(reload_res.generation),
                    "restart_required": bool(reload_res.restart_required),
                    "restart_reasons": list(reload_res.restart_reasons or []),
                    "error": reload_res.error,
                    "mode": "reload_only",
                },
            }
            return JSONResponse(
                content=_json_safe(payload),
                status_code=(200 if reload_res.ok else status.HTTP_500_INTERNAL_SERVER_ERROR),
            )

        @app.post("/api/v1/restart", dependencies=[Depends(_mutation_auth)])
        @app.post(
            "/restart",
            dependencies=[Depends(_mutation_auth)],
            include_in_schema=False,
        )
        async def restart_process(
            request: Request,
            body: Annotated[dict[str, Any], Depends(_read_admin_json_body)],
        ) -> JSONResponse:
            """Brief: Schedule a process restart (SIGHUP) without saving or reloading.
            Inputs:
              - body: Optional JSON object that may include delay_seconds.
            Outputs:
              - JSONResponse indicating restart has been scheduled.
            """
            _enforce_mutation_rate_limit(request, action="config.restart")
            delay_seconds = 1.0
            try:
                delay_seconds = float(body.get("delay_seconds", delay_seconds))
            except (TypeError, ValueError):
                delay_seconds = 1.0
            # Clamp to a sane range so a bogus or absurd value cannot park the
            # restart arbitrarily far in the future; NaN/inf fall back to the
            # default.
            if not math.isfinite(delay_seconds):
                delay_seconds = 1.0
            delay_seconds = min(max(delay_seconds, 0.0), 300.0)
            _schedule_restart(delay_seconds=delay_seconds, reason="restart.endpoint")
            payload = {
                "status": "ok",
                "server_time": _utc_now_iso(),
                "message": f"restart scheduled via SIGHUP (delay_seconds={delay_seconds})",
                "restart": {
                    "scheduled": True,
                    "signal": "SIGHUP",
                    "delay_seconds": float(delay_seconds),
                },
            }
            return JSONResponse(content=_json_safe(payload), status_code=200)


def _register_query_log_routes(app: FastAPI, auth_dep: Any) -> None:
    """Register query_log and query_log/aggregate endpoints."""

    @app.get("/api/v1/query_log", dependencies=[Depends(auth_dep)])
    @app.get(
        "/query_log",
        dependencies=[Depends(auth_dep)],
        include_in_schema=False,
    )
    async def get_query_log(
        client_ip: str | None = None,
        qtype: str | None = None,
        qname: str | None = None,
        rcode: str | None = None,
        query_status: Annotated[str | None, Query(alias="status")] = None,
        source: str | None = None,
        ede_code: str | None = None,
        listener_id: str | None = None,
        protocol: str | None = None,
        upstream: str | None = None,
        min_latency_ms: float | None = None,
        max_latency_ms: float | None = None,
        start: str | None = None,
        end: str | None = None,
        page: int = 1,
        page_size: int = 100,
    ) -> dict[str, Any]:
        params = _validate_or_400(
            _req.QueryLogListParams,
            {
                "client_ip": client_ip,
                "qtype": qtype,
                "qname": qname,
                "rcode": rcode,
                "status": query_status,
                "source": source,
                "ede_code": ede_code,
                "listener_id": listener_id,
                "protocol": protocol,
                "upstream": upstream,
                "min_latency_ms": min_latency_ms,
                "max_latency_ms": max_latency_ms,
                "start": start,
                "end": end,
                "page": page,
                "page_size": page_size,
            },
        )

        collector: StatsCollector | None = app.state.stats_collector
        store = getattr(collector, "_store", None) if collector is not None else None
        if store is None:
            return {
                "status": "disabled",
                "server_time": _utc_now_iso(),
                "items": [],
                "total": 0,
                "page": params.page,
                "page_size": params.page_size,
                "total_pages": 0,
            }

        start_ts = params.start.timestamp() if params.start else None
        end_ts = params.end.timestamp() if params.end else None

        payload = _admin_logic.build_query_log_payload(
            store,
            client_ip=params.client_ip,
            qtype=params.qtype,
            qname=params.qname,
            rcode=params.rcode,
            status=params.status,
            source=params.source,
            ede_code=params.ede_code,
            listener_id=params.listener_id,
            protocol=params.protocol,
            upstream=params.upstream,
            min_latency_ms=params.min_latency_ms,
            max_latency_ms=params.max_latency_ms,
            start_ts=start_ts,
            end_ts=end_ts,
            page=params.page,
            page_size=params.page_size,
        )
        return payload

    @app.get("/api/v1/query_log/aggregate", dependencies=[Depends(auth_dep)])
    @app.get(
        "/query_log/aggregate",
        dependencies=[Depends(auth_dep)],
        include_in_schema=False,
    )
    async def get_query_log_aggregate(
        interval: int,
        interval_units: str,
        start: str,
        end: str,
        client_ip: str | None = None,
        qtype: str | None = None,
        qname: str | None = None,
        rcode: str | None = None,
        listener_id: str | None = None,
        protocol: str | None = None,
        group_by: str | None = None,
    ) -> dict[str, Any]:
        params = _validate_or_400(
            _req.QueryLogAggregateParams,
            {
                "interval": interval,
                "interval_units": interval_units,
                "start": start,
                "end": end,
                "client_ip": client_ip,
                "qtype": qtype,
                "qname": qname,
                "rcode": rcode,
                "listener_id": listener_id,
                "protocol": protocol,
                "group_by": group_by,
            },
        )

        collector: StatsCollector | None = app.state.stats_collector
        store = getattr(collector, "_store", None) if collector is not None else None
        if store is None:
            return {"status": "disabled", "server_time": _utc_now_iso(), "items": []}

        start_dt = params.start
        end_dt = params.end

        interval_i = params.interval
        units = str(params.interval_units or "").strip().lower()
        unit_seconds = {
            "seconds": 1,
            "second": 1,
            "minutes": 60,
            "minute": 60,
            "hours": 3600,
            "hour": 3600,
            "days": 86400,
            "day": 86400,
        }.get(units)
        if not unit_seconds:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="interval_units must be one of seconds, minutes, hours, days",
            )

        interval_seconds = interval_i * int(unit_seconds)
        if interval_seconds <= 0:  # pragma: no cover - defensive
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="interval_seconds must be > 0",
            )

        try:
            payload = _admin_logic.build_query_log_aggregate_payload(
                store,
                start_dt=start_dt,
                end_dt=end_dt,
                interval_seconds=int(interval_seconds),
                client_ip=params.client_ip,
                qtype=params.qtype,
                qname=params.qname,
                rcode=params.rcode,
                listener_id=params.listener_id,
                protocol=params.protocol,
                group_by=params.group_by,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        payload["server_time"] = _utc_now_iso()
        return payload

    @app.get(
        "/api/v1/query_log/top",
        dependencies=[Depends(auth_dep)],
        include_in_schema=False,
    )
    async def get_query_log_top(
        kind: str,
        limit: int = 25,
        start: str | None = None,
        end: str | None = None,
    ) -> dict[str, Any]:
        params = _validate_or_400(
            _req.QueryLogTopParams,
            {"kind": kind, "limit": limit, "start": start, "end": end},
        )

        collector: StatsCollector | None = app.state.stats_collector
        store = getattr(collector, "_store", None) if collector is not None else None
        # Mirror the plugin activity route: degrade to a disabled payload when
        # the attached backend lacks the top-list method for this kind (for
        # example MultiStatsStore, mongodb, influxdb or legacy stores), so the
        # endpoint answers 200 disabled instead of AttributeError -> 500.
        top_fn_name = "top_blocked_query_log" if params.kind == "blocked" else "top_slow_query_log"
        if store is None or not hasattr(store, top_fn_name):
            return {
                "status": "disabled",
                "server_time": _utc_now_iso(),
                "kind": params.kind,
                "limit": params.limit,
                "items": [],
            }

        try:
            payload = _admin_logic.build_query_log_top_payload(
                store,
                kind=params.kind,
                limit=params.limit,
                start_ts=params.start.timestamp() if params.start is not None else None,
                end_ts=params.end.timestamp() if params.end is not None else None,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        payload["server_time"] = _utc_now_iso()
        return payload


def _register_admin_routes(app: FastAPI, auth_dep: Any) -> None:
    """Register admin action endpoints under /api/v1/admin."""

    def _get_plugins() -> list[object]:
        return list(getattr(app.state, "plugins", []) or [])

    def _get_store() -> object | None:
        collector: StatsCollector | None = getattr(app.state, "stats_collector", None)
        return getattr(collector, "_store", None) if collector is not None else None

    def _runtime_state() -> object | None:
        return _admin_logic.get_admin_runtime_state(app.state)

    def _enforce_admin_rate_limit(request: Request, *, action: str) -> None:
        """Brief: Enforce admin API request rate limiting for one action.

        Inputs:
          - request: FastAPI request object.
          - action: Stable action identifier for this endpoint.

        Outputs:
          - None when allowed; raises HTTPException(429) when blocked.
        """

        service = _admin_rate_limit.get_admin_rate_limit_service(
            state_obj=app.state,
            config=getattr(app.state, "config", {}) or {},
            plugins=_get_plugins(),
        )
        client_ip = "unknown"
        try:
            if request.client is not None and request.client.host:
                client_ip = str(request.client.host)
        except (
            AttributeError,
            TypeError,
        ):  # pragma: nocover - defensive against non-standard request client objects
            client_ip = "unknown"
        decision = service.evaluate(
            action=str(action),
            client_ip=str(client_ip),
            authorization_header=request.headers.get("authorization"),
            api_key_header=request.headers.get("x-api-key"),
        )
        if bool(decision.allowed):
            return
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="admin API rate limit exceeded",
            headers=decision.to_headers(),
        )

    def _audit(
        *,
        action: str,
        target: str,
        ok: bool,
        details: dict[str, Any] | None = None,
    ) -> None:
        _admin_logic.add_admin_audit_event(
            _runtime_state(),
            action=action,
            target=target,
            ok=bool(ok),
            details=details or {},
        )

    def _raise_from_admin_error(
        exc: _admin_logic.AdminLogicHttpError,
        *,
        action: str,
        target: str,
    ) -> None:
        _audit(action=action, target=target, ok=False, details={"detail": str(exc.detail)})
        raise HTTPException(status_code=int(exc.status_code), detail=str(exc.detail)) from exc

    def _with_server_time(payload: dict[str, Any]) -> dict[str, Any]:
        """Brief: Attach server_time to a response payload.

        Inputs:
          - payload: Mutable response payload mapping.

        Outputs:
          - The same payload mapping, with server_time updated.
        """

        payload["server_time"] = _utc_now_iso()
        return payload

    def _optional_raw_yaml(body: dict[str, Any]) -> str | None:
        """Brief: Validate and normalize optional raw_yaml request field.

        Inputs:
          - body: Parsed request JSON object.

        Outputs:
          - raw_yaml string value when provided; otherwise None.
        """

        raw_yaml = body.get("raw_yaml")
        if raw_yaml is not None and not isinstance(raw_yaml, str):
            raise HTTPException(status_code=400, detail="raw_yaml must be a string")
        if isinstance(raw_yaml, str):
            # Same round-trip guard as config/save: verify/diff/lint operate on
            # the text that would be persisted, so placeholder-bearing input is
            # rejected consistently rather than validated as literal '***'.
            _reject_redaction_placeholders(raw_yaml)
        return str(raw_yaml) if isinstance(raw_yaml, str) else None

    def _required_plugin_name(body: dict[str, Any]) -> str:
        """Brief: Read required plugin name from request body.

        Inputs:
          - body: Parsed request JSON object.

        Outputs:
          - Trimmed plugin name.
        """

        plugin_name = body.get("plugin")
        if not isinstance(plugin_name, str) or not plugin_name.strip():
            raise HTTPException(status_code=400, detail="plugin is required")
        return plugin_name.strip()

    @app.get("/api/v1/admin/status", dependencies=[Depends(auth_dep)])
    async def admin_status(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.status")
        _status_code, payload = _endpoint_services.build_admin_status_result(
            config=getattr(app.state, "config", None),
            config_path=getattr(app.state, "config_path", None),
            stats_collector=getattr(app.state, "stats_collector", None),
            plugins=_get_plugins(),
            admin_runtime_state=_runtime_state(),
            build_payload=_admin_logic.build_admin_status_payload,
        )
        return payload

    @app.get("/api/v1/admin/capabilities", dependencies=[Depends(auth_dep)])
    async def admin_capabilities(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.capabilities")
        _status_code, payload = _endpoint_services.build_admin_capabilities_result(
            stats_collector=getattr(app.state, "stats_collector", None),
            plugins=_get_plugins(),
            build_payload=_admin_logic.build_admin_capabilities_payload,
        )
        return payload

    @app.get("/api/v1/admin/audit", dependencies=[Depends(auth_dep)])
    async def admin_audit(
        request: Request,
        limit: int = 100,
        action: str | None = None,
    ) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.audit")
        runtime_state = _runtime_state()
        list_fn = getattr(runtime_state, "list_audit_events", None)
        items: list[dict[str, Any]] = []
        if callable(list_fn):
            try:
                raw = list_fn(limit=int(limit), action=action)
                if isinstance(raw, list):
                    items = [dict(it) for it in raw if isinstance(it, dict)]
            except Exception:  # noqa: BLE001
                items = []
        return {
            "status": "ok",
            "server_time": _utc_now_iso(),
            "items": items,
            "count": len(items),
        }

    @app.post("/api/v1/admin/audit/clear", dependencies=[Depends(auth_dep)])
    async def admin_audit_clear(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.audit.clear")
        runtime_state = _runtime_state()
        clear_fn = getattr(runtime_state, "clear_audit_events", None)
        removed = 0
        if callable(clear_fn):
            try:
                removed = int(clear_fn() or 0)
            except Exception:  # noqa: BLE001
                removed = 0
        _audit(
            action="audit.clear",
            target="admin",
            ok=True,
            details={"removed": int(removed)},
        )
        return {"status": "ok", "server_time": _utc_now_iso(), "removed": int(removed)}

    @app.post("/api/v1/admin/config/verify", dependencies=[Depends(auth_dep)])
    async def admin_config_verify(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.config.verify")
        body = await _read_admin_json_body(request)
        raw_yaml = _optional_raw_yaml(body)
        try:
            payload = _admin_logic.build_config_verify_payload(
                raw_yaml=raw_yaml,
                config_path=getattr(app.state, "config_path", None),
                current_cfg=getattr(app.state, "config", {}) or {},
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(exc, action="config.verify", target="config")
            raise
        runtime_state = _runtime_state()
        set_last = getattr(runtime_state, "set_last_config_verify", None)
        if callable(set_last):
            try:
                set_last(dict(payload))
            except Exception:  # noqa: BLE001
                warn_suppressed_exception(
                    "best-effort operation failed in servers/webserver/routes_core.py:admin_config_verify",
                    logger_name="foghorn.servers.webserver.routes_core",
                )
        _audit(
            action="config.verify",
            target="config",
            ok=True,
            details={"path": payload.get("path")},
        )
        return _with_server_time(payload)

    @app.post("/api/v1/admin/query_log/clear", dependencies=[Depends(auth_dep)])
    async def admin_query_log_clear(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.query_log.clear")
        body = await _read_admin_json_body(request)
        filters = body.get("filters")
        if filters is None:
            filters = {}
        if not isinstance(filters, dict):
            raise HTTPException(status_code=400, detail="filters must be an object")
        dry_run = bool(body.get("dry_run", False))
        try:
            payload = _admin_logic.execute_query_log_clear(
                store=_get_store(),
                filters=filters,
                dry_run=dry_run,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(exc, action="query_log.clear", target="query_log")
            raise
        _audit(
            action="query_log.clear",
            target="query_log",
            ok=True,
            details={
                "dry_run": bool(payload.get("dry_run", dry_run)),
                "matched": int(payload.get("matched", 0) or 0),
                "deleted": int(payload.get("deleted", 0) or 0),
            },
        )
        payload["server_time"] = _utc_now_iso()
        return payload

    @app.get("/api/v1/admin/rate_limit/keys", dependencies=[Depends(auth_dep)])
    async def admin_rate_limit_keys(
        request: Request,
        plugin: str | None = None,
        page: int = 1,
        page_size: int = 100,
        search: str | None = None,
    ) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.rate_limit.keys")
        try:
            payload = _admin_logic.execute_rate_limit_keys_list(
                plugins=_get_plugins(),
                plugin_name=plugin,
                page=max(1, int(page)),
                page_size=max(1, min(int(page_size), 1000)),
                search=search,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(
                exc,
                action="rate_limit.keys",
                target=(str(plugin) if plugin else "all"),
            )
            raise
        return _with_server_time(payload)

    @app.post("/api/v1/admin/rate_limit/clear", dependencies=[Depends(auth_dep)])
    async def admin_rate_limit_clear(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.rate_limit.clear")
        body = await _read_admin_json_body(request)
        plugin_name = body.get("plugin")
        if plugin_name is not None and not isinstance(plugin_name, str):
            raise HTTPException(status_code=400, detail="plugin must be a string")
        key = body.get("key")
        if key is not None and not isinstance(key, str):
            raise HTTPException(status_code=400, detail="key must be a string")
        include_global = bool(body.get("include_global", False))
        try:
            payload = _admin_logic.execute_rate_limit_clear(
                plugins=_get_plugins(),
                plugin_name=(str(plugin_name) if isinstance(plugin_name, str) else None),
                key=(str(key) if isinstance(key, str) else None),
                include_global=include_global,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(
                exc,
                action="rate_limit.clear",
                target=(str(plugin_name) if isinstance(plugin_name, str) else "all"),
            )
            raise
        _audit(
            action="rate_limit.clear",
            target=str(plugin_name) if isinstance(plugin_name, str) else "all",
            ok=True,
            details={
                "key": (str(key) if isinstance(key, str) else None),
                "include_global": include_global,
            },
        )
        payload["server_time"] = _utc_now_iso()
        return payload

    @app.post("/api/v1/admin/records/{target}/validate", dependencies=[Depends(auth_dep)])
    async def admin_records_validate(target: str, request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.records.validate")
        body = await _read_admin_json_body(request)
        plugin_name = _required_plugin_name(body)
        target_norm = str(target or "").strip().lower()
        try:
            payload = _admin_logic.execute_records_validate(
                plugins=_get_plugins(),
                target=target_norm,
                plugin_name=plugin_name,
                payload=body,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(
                exc,
                action=f"records.{target_norm}.validate",
                target=plugin_name,
            )
            raise
        _audit(
            action=f"records.{target_norm}.validate",
            target=plugin_name,
            ok=True,
        )
        return _with_server_time(payload)

    @app.post("/api/v1/admin/records/{target}/apply", dependencies=[Depends(auth_dep)])
    async def admin_records_apply(target: str, request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.records.apply")
        body = await _read_admin_json_body(request)
        plugin_name = _required_plugin_name(body)
        target_norm = str(target or "").strip().lower()
        try:
            payload = _admin_logic.execute_records_apply(
                plugins=_get_plugins(),
                target=target_norm,
                plugin_name=plugin_name,
                payload=body,
                runtime_state=_runtime_state(),
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(
                exc,
                action=f"records.{target_norm}.apply",
                target=plugin_name,
            )
            raise
        _audit(
            action=f"records.{target_norm}.apply",
            target=plugin_name,
            ok=True,
            details={"persist": bool(body.get("persist", False))},
        )
        return _with_server_time(payload)

    @app.post("/api/v1/admin/records/{target}/delete", dependencies=[Depends(auth_dep)])
    async def admin_records_delete(target: str, request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.records.delete")
        body = await _read_admin_json_body(request)
        plugin_name = _required_plugin_name(body)
        target_norm = str(target or "").strip().lower()
        try:
            payload = _admin_logic.execute_records_delete(
                plugins=_get_plugins(),
                target=target_norm,
                plugin_name=plugin_name,
                payload=body,
                runtime_state=_runtime_state(),
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(
                exc,
                action=f"records.{target_norm}.delete",
                target=plugin_name,
            )
            raise
        _audit(
            action=f"records.{target_norm}.delete",
            target=plugin_name,
            ok=True,
            details={"persist": bool(body.get("persist", False))},
        )
        payload["server_time"] = _utc_now_iso()
        return payload

    @app.get("/api/v1/admin/restart/status", dependencies=[Depends(auth_dep)])
    async def admin_restart_status(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.restart.status")
        _status_code, payload = _endpoint_services.build_admin_restart_status_result(
            runtime_state=_runtime_state(),
            build_payload=_admin_logic.build_admin_restart_status_payload,
        )
        return payload

    @app.get("/api/v1/admin/tasks", dependencies=[Depends(auth_dep)])
    async def admin_tasks(request: Request, limit: int = 50) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.tasks")
        params = _validate_or_400(_req.AdminTasksParams, {"limit": limit})
        _status_code, payload = _endpoint_services.build_admin_tasks_result(
            runtime_state=_runtime_state(),
            limit=params.limit,
            task_type=None,
            status=None,
            build_payload=_admin_logic.build_admin_tasks_payload,
        )
        return payload

    @app.post("/api/v1/admin/config/diff", dependencies=[Depends(auth_dep)])
    async def admin_config_diff(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.config.diff")
        body = await _read_admin_json_body(request)
        raw_yaml = _optional_raw_yaml(body)
        try:
            payload = _admin_logic.build_config_diff_payload(
                raw_yaml=raw_yaml,
                config_path=getattr(app.state, "config_path", None),
                current_cfg=getattr(app.state, "config", {}) or {},
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(exc, action="config.diff", target="config")
            raise
        return _with_server_time(payload)

    @app.post("/api/v1/admin/config/lint", dependencies=[Depends(auth_dep)])
    async def admin_config_lint(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.config.lint")
        body = await _read_admin_json_body(request)
        raw_yaml = _optional_raw_yaml(body)
        try:
            payload = _admin_logic.build_config_lint_payload(
                raw_yaml=raw_yaml,
                config_path=getattr(app.state, "config_path", None),
                current_cfg=getattr(app.state, "config", {}) or {},
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(exc, action="config.lint", target="config")
            raise
        return _with_server_time(payload)

    @app.post("/api/v1/admin/query_log/export", dependencies=[Depends(auth_dep)])
    async def admin_query_log_export(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.query_log.export")
        body = await _read_admin_json_body(request)
        filters = body.get("filters")
        if filters is None:
            filters = {}
        if not isinstance(filters, dict):
            raise HTTPException(status_code=400, detail="filters must be an object")
        raw_limit = body.get("limit", 5000) or 5000
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="limit must be an integer") from exc
        if limit <= 0:
            raise HTTPException(status_code=400, detail="limit must be > 0")
        export_format = str(body.get("format", "jsonl") or "jsonl")
        try:
            payload = _admin_logic.execute_query_log_export(
                store=_get_store(),
                filters=filters,
                export_format=export_format,
                limit=limit,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(exc, action="query_log.export", target="query_log")
            raise
        payload["server_time"] = _utc_now_iso()
        return payload

    @app.post("/api/v1/admin/query_log/compact", dependencies=[Depends(auth_dep)])
    async def admin_query_log_compact(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.query_log.compact")
        body = await _read_admin_json_body(request)
        mode = str(body.get("mode", "vacuum") or "vacuum")
        dry_run = bool(body.get("dry_run", True))
        try:
            payload = _admin_logic.execute_query_log_compact(
                store=_get_store(),
                mode=mode,
                dry_run=dry_run,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(exc, action="query_log.compact", target="query_log")
            raise
        payload["server_time"] = _utc_now_iso()
        return payload

    @app.get("/api/v1/admin/rate_limit/hot_keys", dependencies=[Depends(auth_dep)])
    async def admin_rate_limit_hot_keys(
        request: Request,
        plugin: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.rate_limit.hot_keys")
        try:
            payload = _admin_logic.execute_rate_limit_hot_keys(
                plugins=_get_plugins(),
                plugin_name=plugin,
                limit=max(1, min(int(limit), 200)),
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(
                exc,
                action="rate_limit.hot_keys",
                target=(str(plugin) if plugin else "all"),
            )
            raise
        payload["server_time"] = _utc_now_iso()
        return payload

    @app.post("/api/v1/admin/rate_limit/reset_counters", dependencies=[Depends(auth_dep)])
    async def admin_rate_limit_reset_counters(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.rate_limit.reset_counters")
        body = await _read_admin_json_body(request)
        plugin = body.get("plugin")
        if plugin is not None and not isinstance(plugin, str):
            raise HTTPException(status_code=400, detail="plugin must be a string")
        include_global = bool(body.get("include_global", False))
        try:
            payload = _admin_logic.execute_rate_limit_reset_counters(
                plugins=_get_plugins(),
                plugin_name=(plugin.strip() if isinstance(plugin, str) else None),
                include_global=include_global,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(
                exc,
                action="rate_limit.reset_counters",
                target=(str(plugin) if isinstance(plugin, str) else "all"),
            )
            raise
        payload["server_time"] = _utc_now_iso()
        return payload

    @app.post("/api/v1/admin/records/{target}/list", dependencies=[Depends(auth_dep)])
    async def admin_records_list(target: str, request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.records.list")
        body = await _read_admin_json_body(request)
        plugin_name = _required_plugin_name(body)
        target_norm = str(target or "").strip().lower()
        include_expired = (
            bool(body.get("include_expired", True)) if isinstance(body, dict) else True
        )
        limit_raw = body.get("limit") if isinstance(body, dict) else None
        try:
            limit_i = int(limit_raw) if limit_raw is not None else 500
        except (TypeError, ValueError):
            limit_i = 500
        try:
            payload = _admin_logic.execute_records_list(
                plugins=_get_plugins(),
                runtime_state=_runtime_state(),
                target=target_norm,
                plugin_name=plugin_name,
                include_expired=include_expired,
                limit=limit_i,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(
                exc,
                action=f"records.{target_norm}.list",
                target=plugin_name,
            )
            raise
        payload["server_time"] = _utc_now_iso()
        return payload

    @app.post("/api/v1/admin/records/{target}/purge_expired", dependencies=[Depends(auth_dep)])
    async def admin_records_purge_expired(target: str, request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.records.purge_expired")
        body = await _read_admin_json_body(request)
        plugin_name = _required_plugin_name(body)
        target_norm = str(target or "").strip().lower()
        try:
            payload = _admin_logic.execute_records_purge_expired(
                plugins=_get_plugins(),
                runtime_state=_runtime_state(),
                target=target_norm,
                plugin_name=plugin_name,
            )
        except _admin_logic.AdminLogicHttpError as exc:
            _raise_from_admin_error(
                exc,
                action=f"records.{target_norm}.purge_expired",
                target=plugin_name,
            )
            raise
        payload["server_time"] = _utc_now_iso()
        return payload

    @app.get("/api/v1/admin/version/compat", dependencies=[Depends(auth_dep)])
    async def admin_version_compat(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.version.compat")
        _status_code, payload = _endpoint_services.build_admin_version_compat_result(
            plugins=_get_plugins(),
            stats_collector=getattr(app.state, "stats_collector", None),
            build_payload=_admin_logic.build_admin_version_compat_payload,
        )
        return payload

    @app.get("/api/v1/admin/diag/runtime-snapshot", dependencies=[Depends(auth_dep)])
    async def admin_diag_runtime_snapshot(request: Request) -> dict[str, Any]:
        _enforce_admin_rate_limit(request, action="admin.diag.runtime_snapshot")
        _status_code, payload = _endpoint_services.build_admin_diag_runtime_snapshot_result(
            config=getattr(app.state, "config", None),
            config_path=getattr(app.state, "config_path", None),
            runtime_state=_runtime_state(),
            plugins=_get_plugins(),
            stats_collector=getattr(app.state, "stats_collector", None),
            build_payload=_admin_logic.build_admin_diag_runtime_snapshot,
        )
        return payload


def _register_plugin_routes(app: FastAPI, auth_dep: Any) -> None:
    """Register plugin-related admin, cache, logs, and snapshot endpoints."""

    def _plugin_api_disabled_names() -> set[str]:
        """Brief: Return plugin instance names where disable_api is true.

        Inputs:
          - None (reads app.state.config and app.state.plugins).

        Outputs:
          - set[str]: Plugin names whose API endpoints should be hidden.
        """

        cfg = getattr(app.state, "config", None) or {}
        entries = cfg.get("plugins")
        if not isinstance(entries, list):
            return set()

        loaded_plugins = list(getattr(app.state, "plugins", []) or [])
        disabled: set[str] = set()
        loaded_idx = 0
        for entry in entries:
            if not isinstance(entry, dict):
                continue

            entry_cfg = entry.get("config")
            cfg_enabled_obj: object | None = None
            disable_api_obj: object | None = None
            if isinstance(entry_cfg, dict):
                cfg_enabled_obj = entry_cfg.get("enabled")
                disable_api_obj = entry_cfg.get("disable_api")

            enabled_obj = cfg_enabled_obj if cfg_enabled_obj is not None else entry.get("enabled")
            if enabled_obj is not None and not _config_flag_enabled(enabled_obj):
                continue

            if disable_api_obj is None:
                disable_api_obj = entry.get("disable_api")

            resolved_name = ""
            if loaded_idx < len(loaded_plugins):
                try:
                    resolved_name = str(
                        getattr(loaded_plugins[loaded_idx], "name", "") or ""
                    ).strip()
                except Exception:  # noqa: BLE001
                    resolved_name = ""
                loaded_idx += 1

            explicit_name = str(entry.get("name") or entry.get("id") or "").strip()
            plugin_name = resolved_name or explicit_name
            if plugin_name and _config_flag_enabled(disable_api_obj):
                disabled.add(plugin_name)

        return disabled

    async def _read_optional_json_body(request: Request) -> dict[str, Any]:
        """Brief: Parse a size-capped JSON object body for plugin endpoints.

        Inputs:
          - request: FastAPI Request object.

        Outputs:
          - Parsed JSON object; an empty body yields {}.

        Raises:
          - HTTPException 413 when the body exceeds MAX_ADMIN_JSON_BODY_BYTES
            (rejected via Content-Length before reading, and again while
            streaming).
          - HTTPException 400 for invalid JSON or non-object bodies.

        Notes:
          - Delegates to the shared module-level _read_admin_json_body so a
            single implementation owns the size/shape contract.
        """

        return await _read_admin_json_body(request)

    def _assert_plugin_api_enabled(plugin_name: str) -> None:
        """Brief: Raise HTTP 404 when a plugin API is disabled by config.

        Inputs:
          - plugin_name: Target plugin instance name.

        Outputs:
          - None. Raises HTTPException for disabled plugins.
        """

        if str(plugin_name or "").strip() in _plugin_api_disabled_names():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"plugin API disabled for '{plugin_name}'",
            )

    def _filter_plugins_for_api(plugins_list: list[object]) -> list[object]:
        """Brief: Exclude plugins whose per-instance API is disabled.

        Inputs:
          - plugins_list: Loaded plugin instances.

        Outputs:
          - list[object]: Filtered plugin instances.
        """

        disabled = _plugin_api_disabled_names()
        if not disabled:
            return list(plugins_list or [])

        filtered: list[object] = []
        for plugin in plugins_list or []:
            try:
                name = str(getattr(plugin, "name", "") or "").strip()
            except Exception:  # noqa: BLE001
                name = ""
            if name and name in disabled:
                continue
            filtered.append(plugin)
        return filtered

    def _append_dns_cache_for_admin(plugins_list: list[object]) -> list[object]:
        """Brief: Append the global DNS cache when it exposes admin UI.

        Inputs:
          - plugins_list: Mutable list of plugin instances (modified in place).

        Outputs:
          - The same list with the DNS cache appended when the global cache
            exposes an admin UI descriptor and its name is not API-disabled.

        Notes:
          - Mirrors the cache append in _collect_plugin_ui_descriptors so page
            endpoints and descriptor endpoints agree on cache inclusion.
        """

        try:
            from ...plugins.resolve import base as plugin_base  # local to avoid cycles

            cache = getattr(plugin_base, "DNS_CACHE", None)
        except ImportError:  # pragma: no cover - import/env failure is runtime-dependent
            cache = None

        if cache is not None:
            try:
                get_desc = getattr(cache, "get_admin_ui_descriptor", None)
            except Exception:  # noqa: BLE001
                get_desc = None
            if callable(get_desc):
                cache_name = str(getattr(cache, "name", "") or "").strip()
                if not cache_name or cache_name not in _plugin_api_disabled_names():
                    plugins_list.append(cache)

        return plugins_list

    def _collect_admin_pages_for_response() -> list[dict[str, Any]]:
        plugins_list = _filter_plugins_for_api(getattr(app.state, "plugins", []) or [])
        _append_dns_cache_for_admin(plugins_list)
        return _admin_logic.collect_admin_pages_for_response(plugins_list)

    def _flag_int(value: int | None) -> bool:
        """Brief: Convert an int-ish query parameter into a boolean flag.

        Inputs:
          - value: Optional int-like value.

        Outputs:
          - bool: True when value is a non-zero integer.
        """

        try:
            return bool(int(value or 0))
        except (TypeError, ValueError):
            return False

    def _get_dns_cache() -> object | None:
        """Brief: Return the global DNS cache instance if present.

        Inputs:
          - None.

        Outputs:
          - Cache instance (typically CachePlugin) or None.
        """

        cache_mod = _sys.modules.get("foghorn.plugins.resolve.base")
        cache = getattr(cache_mod, "DNS_CACHE", None) if cache_mod is not None else None
        return cache

    def _find_admin_page_detail(plugin_name: str, page_slug: str) -> dict[str, Any] | None:
        """Look up a specific admin page spec for a plugin.

        Inputs:
          - plugin_name: target plugin instance name
          - page_slug: admin page slug

        Outputs:
          - dict if found, else None.
        """

        _assert_plugin_api_enabled(plugin_name)
        plugins_list = _filter_plugins_for_api(getattr(app.state, "plugins", []) or [])
        _append_dns_cache_for_admin(plugins_list)
        return _admin_logic.find_admin_page_detail(plugins_list, plugin_name, page_slug)

    def _collect_plugin_ui_descriptors() -> list[dict[str, Any]]:
        plugins_list = _filter_plugins_for_api(getattr(app.state, "plugins", []) or [])
        disabled = _plugin_api_disabled_names()

        # Optionally include the global DNS cache plugin when it exposes admin UI.
        try:
            from ...plugins.resolve import base as plugin_base  # local to avoid cycles

            cache = getattr(plugin_base, "DNS_CACHE", None)
        except ImportError:  # pragma: no cover - import/env failure is runtime-dependent
            cache = None

        if cache is not None:
            try:
                get_desc = getattr(cache, "get_admin_ui_descriptor", None)
            except Exception:  # noqa: BLE001
                get_desc = None
            if callable(get_desc):
                cache_name = str(getattr(cache, "name", "") or "").strip()
                if not cache_name or cache_name not in disabled:
                    plugins_list.append(cache)

        return _admin_logic.collect_plugin_ui_descriptors(plugins_list)

    @app.get("/api/v1/plugin_pages", dependencies=[Depends(auth_dep)])
    async def list_plugin_pages() -> dict[str, Any]:
        pages = _collect_admin_pages_for_response()
        return {"server_time": _utc_now_iso(), "pages": _json_safe(pages)}

    @app.get("/api/v1/plugin_docs/{doc_name}", dependencies=[Depends(auth_dep)])
    async def get_plugin_doc(doc_name: str) -> dict[str, Any]:
        """Brief: Return Markdown documentation for one plugin doc name.

        Inputs:
          - doc_name: Bare doc name (no extension), e.g. "proxmox_hosts".

        Outputs:
          - JSON object with keys name and markdown.

        Raises:
          - HTTPException 404 when the name is unsafe or no doc file exists.
        """
        payload = _admin_logic.build_plugin_doc_payload(doc_name)
        if payload is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="plugin doc not found",
            )
        return payload

    @app.get("/api/v1/plugins/ui", dependencies=[Depends(auth_dep)])
    async def list_plugin_ui_descriptors() -> dict[str, Any]:
        items = _collect_plugin_ui_descriptors()
        return {"server_time": _utc_now_iso(), "items": _json_safe(items)}

    @app.get("/api/v1/plugins/available", dependencies=[Depends(auth_dep)])
    async def list_addable_plugin_types() -> dict[str, Any]:
        """Brief: List plugin types that can be added to the configuration.

        Inputs:
          - None.

        Outputs:
          - {"server_time": str, "plugins": list[dict]} sorted by type; each
            entry has type, name, module, description, aliases and
            has_config_model. Backed by the discovery registry, never a
            hardcoded menu.

        Raises:
          - HTTPException 500 when plugin discovery fails.
        """
        try:
            items = _admin_logic.collect_plugin_types()
        except _admin_logic.AdminLogicHttpError as exc:
            raise HTTPException(status_code=int(exc.status_code), detail=str(exc.detail)) from exc
        return {"server_time": _utc_now_iso(), "plugins": _json_safe(items)}

    @app.get("/api/v1/cache", dependencies=[Depends(auth_dep)])
    async def get_cache_snapshot() -> dict[str, Any]:
        cache = _get_dns_cache()
        if cache is None or not hasattr(cache, "get_http_snapshot"):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="cache plugin not found or does not expose get_http_snapshot",
            )

        try:
            snapshot = cache.get_http_snapshot()  # type: ignore[call-arg]
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"failed to build cache snapshot: {exc}",
            ) from exc

        cache_name = getattr(cache, "name", None) or cache.__class__.__name__

        return {
            "server_time": _utc_now_iso(),
            "cache": str(cache_name),
            "data": _json_safe(snapshot),
        }

    @app.get("/api/v1/cache/table/{table_id}", dependencies=[Depends(auth_dep)])
    async def get_cache_table(
        table_id: str,
        page: int = 1,
        page_size: int = 50,
        sort_key: str | None = None,
        sort_dir: str | None = None,
        search: str | None = None,
        hide_zero_calls: int | None = None,
        hide_zero_hits: int | None = None,
    ) -> dict[str, Any]:
        """Brief: Return a server-side paginated cache table for the admin UI.

        Inputs:
          - table_id: Section id from the cache admin descriptor (e.g. 'caches').
          - page/page_size/sort_key/sort_dir/search: Standard table controls.
          - hide_zero_calls/hide_zero_hits: Optional boolean-ish filters (0/1).

        Outputs:
          - A table payload compatible with admin_logic.build_table_page_payload.
        """

        params = _validate_or_400(
            _req.CacheTableParams,
            {
                "table_id": table_id,
                "page": page,
                "page_size": page_size,
                "sort_key": sort_key,
                "sort_dir": sort_dir,
                "search": search,
                "hide_zero_calls": hide_zero_calls,
                "hide_zero_hits": hide_zero_hits,
            },
        )

        cache = _get_dns_cache()
        if cache is None or not hasattr(cache, "get_http_snapshot"):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="cache plugin not found or does not expose get_http_snapshot",
            )

        try:
            snapshot = cache.get_http_snapshot()  # type: ignore[call-arg]
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"failed to build cache snapshot: {exc}",
            ) from exc

        desc = None
        get_desc = getattr(cache, "get_admin_ui_descriptor", None)
        if callable(get_desc):
            try:
                desc = get_desc()
            except Exception:  # noqa: BLE001
                desc = None

        path, default_sort_key, default_sort_dir = _table_path_from_descriptor(
            desc, str(params.table_id)
        )
        if not path:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="cache table not found",
            )

        raw_rows = _admin_logic._resolve_path(snapshot, path)
        rows: list[dict[str, Any]] = (
            [r for r in (raw_rows or []) if isinstance(r, dict)]
            if isinstance(raw_rows, list)
            else []
        )

        if params.hide_zero_calls:
            rows = [
                r
                for r in rows
                if not (
                    isinstance(r.get("calls_total"), int) and int(r.get("calls_total") or 0) == 0
                )
            ]
        if params.hide_zero_hits:
            rows = [
                r
                for r in rows
                if not (isinstance(r.get("cache_hits"), int) and int(r.get("cache_hits") or 0) == 0)
            ]

        payload = _admin_logic.build_table_page_payload(
            rows,
            page=params.page,
            page_size=params.page_size,
            sort_key=params.sort_key,
            sort_dir=params.sort_dir,
            search=params.search,
            hide_zero_calls=bool(params.hide_zero_calls),
            hide_zero_hits=bool(params.hide_zero_hits),
            show_down_services=True,
            hide_hash_like=False,
            default_sort_key=default_sort_key,
            default_sort_dir=default_sort_dir,
        )
        payload["server_time"] = _utc_now_iso()
        payload["table_id"] = str(params.table_id)
        return payload

    @app.get(
        "/api/v1/plugins/{plugin_name}/table/{table_id}",
        dependencies=[Depends(auth_dep)],
    )
    async def get_plugin_table(
        plugin_name: str,
        table_id: str,
        page: int = 1,
        page_size: int = 50,
        sort_key: str | None = None,
        sort_dir: str | None = None,
        search: str | None = None,
        hide_hash_like: int | None = None,
    ) -> dict[str, Any]:
        """Brief: Return a server-side paginated table for a plugin snapshot page.

        Inputs:
          - plugin_name: Target plugin instance name.
          - table_id: Section id from the plugin admin descriptor.
          - page/page_size/sort_key/sort_dir/search: Standard table controls.
          - hide_hash_like: Optional boolean-ish filter (0/1) used by some plugins.

        Outputs:
          - A table payload compatible with admin_logic.build_table_page_payload.
        """

        params = _validate_or_400(
            _req.PluginTableParams,
            {
                "table_id": table_id,
                "page": page,
                "page_size": page_size,
                "sort_key": sort_key,
                "sort_dir": sort_dir,
                "search": search,
                "hide_hash_like": hide_hash_like,
            },
        )

        _assert_plugin_api_enabled(plugin_name)
        plugins_list = _filter_plugins_for_api(getattr(app.state, "plugins", []) or [])
        target = _admin_logic.find_plugin_instance_by_name(plugins_list, plugin_name)
        if target is None or not hasattr(target, "get_http_snapshot"):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="plugin not found or does not expose get_http_snapshot",
            )

        get_desc = getattr(target, "get_admin_ui_descriptor", None)
        desc = None
        if callable(get_desc):
            try:
                desc = get_desc()
            except Exception:  # noqa: BLE001
                desc = None

        path, default_sort_key, default_sort_dir = _table_path_from_descriptor(desc, str(table_id))
        if not path:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="plugin table not found",
            )

        try:
            snapshot = target.get_http_snapshot()  # type: ignore[call-arg]
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"failed to build plugin snapshot: {exc}",
            ) from exc

        raw_rows = _admin_logic._resolve_path(snapshot, path)
        rows: list[dict[str, Any]] = (
            [r for r in (raw_rows or []) if isinstance(r, dict)]
            if isinstance(raw_rows, list)
            else []
        )

        if params.hide_hash_like:
            rows = [r for r in rows if not _is_hex_hash_like(r.get("name"))]

        payload = _admin_logic.build_table_page_payload(
            rows,
            page=params.page,
            page_size=params.page_size,
            sort_key=params.sort_key,
            sort_dir=params.sort_dir,
            search=params.search,
            hide_zero_calls=False,
            hide_zero_hits=False,
            show_down_services=True,
            hide_hash_like=bool(params.hide_hash_like),
            default_sort_key=default_sort_key,
            default_sort_dir=default_sort_dir,
        )
        payload["server_time"] = _utc_now_iso()
        payload["plugin"] = str(plugin_name)
        payload["table_id"] = str(table_id)
        return payload

    @app.get(
        "/api/v1/plugin_pages/{plugin_name}/{page_slug}",
        dependencies=[Depends(auth_dep)],
    )
    async def get_plugin_page_detail(plugin_name: str, page_slug: str) -> dict[str, Any]:
        _assert_plugin_api_enabled(plugin_name)
        detail = _find_admin_page_detail(plugin_name, page_slug)
        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="plugin page not found",
            )
        out: dict[str, Any] = {
            "server_time": _utc_now_iso(),
            "page": _json_safe(detail),
        }
        return out

    @app.get("/api/v1/logs", dependencies=[Depends(auth_dep)])
    @app.get("/logs", dependencies=[Depends(auth_dep)], include_in_schema=False)
    async def get_logs(limit: int = 100) -> dict[str, Any]:
        params = _validate_or_400(_req.LogsParams, {"limit": limit})
        _status_code, payload = _endpoint_services.build_logs_result(
            log_buffer=getattr(app.state, "log_buffer", None),
            limit=params.limit,
        )
        return payload

    def _plugin_snapshot_response(plugin_name: str) -> dict[str, Any]:
        """Brief: Build the common JSON response shape for plugin snapshots.

        Inputs:
          - plugin_name: Target plugin instance name.

        Outputs:
          - Dict containing server_time, plugin, and data keys.
        """

        _assert_plugin_api_enabled(plugin_name)
        plugins_list = _filter_plugins_for_api(getattr(app.state, "plugins", []) or [])
        try:
            snap = _admin_logic.build_plugin_snapshot_payload(plugins_list, plugin_name)
        except _admin_logic.AdminLogicHttpError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return {
            "server_time": _utc_now_iso(),
            "plugin": snap["plugin"],
            "data": _json_safe(snap["data"]),
        }

    def _plugin_payload_response(plugin_name: str, builder: Any) -> dict[str, Any]:
        """Brief: Build standard plugin endpoint responses around admin_logic calls.

        Inputs:
          - plugin_name: Plugin instance name from the route.
          - builder: Callable accepting filtered plugin list and plugin name.

        Outputs:
          - JSON-safe payload with ``server_time`` attached.
        """

        _assert_plugin_api_enabled(plugin_name)
        plugins_list = _filter_plugins_for_api(getattr(app.state, "plugins", []) or [])
        try:
            payload = builder(plugins_list, plugin_name)
        except _admin_logic.AdminLogicHttpError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        payload["server_time"] = _utc_now_iso()
        return _json_safe(payload)

    @app.get("/api/v1/plugins/{plugin_name}/snapshot", dependencies=[Depends(auth_dep)])
    async def get_plugin_snapshot(plugin_name: str) -> dict[str, Any]:
        return _plugin_snapshot_response(plugin_name)

    @app.get("/api/v1/plugins/{plugin_name}/activity", dependencies=[Depends(auth_dep)])
    async def get_plugin_activity(
        plugin_name: str,
        hours: int = 168,
        bucket_seconds: int = 21600,
        top: int = 10,
    ) -> dict[str, Any]:
        """Brief: Per-plugin activity from the query log (blocks, deny rate, top names).

        Inputs:
          - plugin_name: Plugin name rows are attributed to in result_json.
          - hours: Window size in hours (1-720, default 168 = 7 days).
          - bucket_seconds: Time-series bucket width (1-86400, default 6 h).
          - top: Number of top blocked domains (1-50, default 10).

        Outputs:
          - Payload from admin_logic.build_plugin_activity_payload, or
            {"status": "disabled"} when no stats store with activity support
            is attached (query logging off, or a backend without the method).
        """
        if not 1 <= hours <= 720:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="hours must be between 1 and 720",
            )
        if not 1 <= bucket_seconds <= 86400:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="bucket_seconds must be between 1 and 86400",
            )
        if not 1 <= top <= 50:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="top must be between 1 and 50",
            )
        collector: StatsCollector | None = app.state.stats_collector
        store = _admin_logic._get_store_from_collector(collector)
        if store is None or not hasattr(store, "plugin_query_activity"):
            return {"status": "disabled", "server_time": _utc_now_iso()}
        end_ts = datetime.now(UTC).timestamp()
        start_ts = end_ts - hours * 3600
        try:
            payload = _admin_logic.build_plugin_activity_payload(
                store,
                plugin_name=plugin_name,
                start_ts=start_ts,
                end_ts=end_ts,
                bucket_seconds=int(bucket_seconds),
                top_n=int(top),
            )
        except _admin_logic.AdminLogicHttpError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        payload["server_time"] = _utc_now_iso()
        return _json_safe(payload)

    @app.get("/api/v1/plugins/{plugin_name}/access_control", dependencies=[Depends(auth_dep)])
    @app.get("/api/v1/plugins/{plugin_name}/rate_limit", dependencies=[Depends(auth_dep)])
    @app.get("/api/v1/plugins/{plugin_name}/docker_hosts", dependencies=[Depends(auth_dep)])
    @app.get("/api/v1/plugins/{plugin_name}/k8s_hosts", dependencies=[Depends(auth_dep)])
    @app.get(
        "/api/v1/plugins/{plugin_name}/kubernetes_hosts",
        dependencies=[Depends(auth_dep)],
    )
    @app.get(
        "/api/v1/plugins/{plugin_name}/proxmox_hosts",
        dependencies=[Depends(auth_dep)],
    )
    @app.get(
        "/api/v1/plugins/{plugin_name}/unifi_hosts",
        dependencies=[Depends(auth_dep)],
    )
    @app.get("/api/v1/plugins/{plugin_name}/etc_hosts", dependencies=[Depends(auth_dep)])
    @app.get("/api/v1/plugins/{plugin_name}/mdns", dependencies=[Depends(auth_dep)])
    @app.get("/api/v1/plugins/{plugin_name}/zone_records", dependencies=[Depends(auth_dep)])
    async def get_plugin_snapshot_compat_alias(plugin_name: str) -> dict[str, Any]:
        """Brief: Compatibility aliases for existing plugin-specific snapshots.

        Inputs:
          - plugin_name: Target plugin instance name.

        Outputs:
          - Dict containing server_time, plugin, and data keys.
        """

        return _plugin_snapshot_response(plugin_name)

    @app.get(
        "/api/v1/plugins/{plugin_name}/access_control/rules",
        dependencies=[Depends(auth_dep)],
    )
    async def get_access_control_rules(plugin_name: str) -> dict[str, Any]:
        return _plugin_payload_response(
            plugin_name,
            lambda plugins_list, name: _admin_logic.build_plugin_access_control_rules_payload(
                plugins_list, name
            ),
        )

    @app.get(
        "/api/v1/plugins/{plugin_name}/zone_records/dns_update/zones/{zone}",
        dependencies=[Depends(auth_dep)],
    )
    async def get_zone_records_dns_update_zone_status(
        plugin_name: str, zone: str
    ) -> dict[str, Any]:
        return _plugin_payload_response(
            plugin_name,
            lambda plugins_list, name: _admin_logic.build_plugin_zone_records_dns_update_zone_payload(
                plugins_list,
                name,
                zone=zone,
            ),
        )

    @app.get(
        "/api/v1/plugins/{plugin_name}/etc_hosts/lookup",
        dependencies=[Depends(auth_dep)],
    )
    async def get_etc_hosts_lookup(plugin_name: str, name: str | None = None) -> dict[str, Any]:
        return _plugin_payload_response(
            plugin_name,
            lambda plugins_list, plugin: _admin_logic.build_plugin_etc_hosts_lookup_payload(
                plugins_list, plugin, name=str(name or "")
            ),
        )

    @app.get(
        "/api/v1/plugins/{plugin_name}/docker_hosts/containers/{name}",
        dependencies=[Depends(auth_dep)],
    )
    async def get_docker_container_by_name(plugin_name: str, name: str) -> dict[str, Any]:
        return _plugin_payload_response(
            plugin_name,
            lambda plugins_list, plugin: _admin_logic.build_plugin_docker_container_payload(
                plugins_list, plugin, name=name
            ),
        )

    @app.get("/api/v1/plugins/{plugin_name}/mdns/services", dependencies=[Depends(auth_dep)])
    async def get_mdns_services(
        plugin_name: str,
        status_text: str | None = Query(None, alias="status"),
        service_type: str | None = Query(None, alias="type"),
    ) -> dict[str, Any]:
        return _plugin_payload_response(
            plugin_name,
            lambda plugins_list, plugin: _admin_logic.build_plugin_mdns_services_payload(
                plugins_list,
                plugin,
                status=status_text,
                service_type=service_type,
            ),
        )

    @app.get(
        "/api/v1/plugins/{plugin_name}/rate_limit/profiles",
        dependencies=[Depends(auth_dep)],
    )
    async def get_rate_limit_profiles(
        plugin_name: str, limit: int | None = None, sort: str | None = None
    ) -> dict[str, Any]:
        return _plugin_payload_response(
            plugin_name,
            lambda plugins_list, plugin: _admin_logic.build_plugin_rate_limit_profiles_payload(
                plugins_list, plugin, limit=limit, sort=sort
            ),
        )

    @app.get(
        "/api/v1/plugins/{plugin_name}/zone_records/lookup",
        dependencies=[Depends(auth_dep)],
    )
    async def get_zone_records_lookup(
        plugin_name: str, owner: str | None = None, qtype: str | None = None
    ) -> dict[str, Any]:
        return _plugin_payload_response(
            plugin_name,
            lambda plugins_list, plugin: _admin_logic.build_plugin_zone_records_lookup_payload(
                plugins_list,
                plugin,
                owner=str(owner or ""),
                qtype=qtype,
            ),
        )

    @app.post(
        "/api/v1/plugins/{plugin_name}/etc_hosts/reload",
        dependencies=[Depends(auth_dep)],
    )
    async def post_etc_hosts_reload(plugin_name: str) -> dict[str, Any]:
        return _plugin_payload_response(
            plugin_name,
            lambda plugins_list, plugin: _admin_logic.build_plugin_reload_payload(
                plugins_list, plugin, plugin_kind="etc_hosts"
            ),
        )

    @app.post(
        "/api/v1/plugins/{plugin_name}/docker_hosts/reload",
        dependencies=[Depends(auth_dep)],
    )
    async def post_docker_hosts_reload(plugin_name: str) -> dict[str, Any]:
        return _plugin_payload_response(
            plugin_name,
            lambda plugins_list, plugin: _admin_logic.build_plugin_reload_payload(
                plugins_list, plugin, plugin_kind="docker_hosts"
            ),
        )

    @app.post(
        "/api/v1/plugins/{plugin_name}/zone_records/reload",
        dependencies=[Depends(auth_dep)],
    )
    async def post_zone_records_reload(plugin_name: str) -> dict[str, Any]:
        return _plugin_payload_response(
            plugin_name,
            lambda plugins_list, plugin: _admin_logic.build_plugin_reload_payload(
                plugins_list, plugin, plugin_kind="zone_records"
            ),
        )

    @app.post(
        "/api/v1/plugins/{plugin_name}/zone_records/compact",
        dependencies=[Depends(auth_dep)],
    )
    async def post_zone_records_compact(
        plugin_name: str,
        request: Request,
    ) -> dict[str, Any]:
        _assert_plugin_api_enabled(plugin_name)
        body = await _read_optional_json_body(request)
        zone_raw = body.get("zone")
        if zone_raw is not None and not isinstance(zone_raw, str):
            raise HTTPException(status_code=400, detail="zone must be a string")

        plugins_list = _filter_plugins_for_api(getattr(app.state, "plugins", []) or [])
        try:
            payload = _admin_logic.build_plugin_zone_records_compact_payload(
                plugins_list,
                plugin_name,
                zone=(str(zone_raw) if isinstance(zone_raw, str) else None),
            )
        except _admin_logic.AdminLogicHttpError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        payload["server_time"] = _utc_now_iso()
        return _json_safe(payload)

    @app.get(
        "/api/v1/plugins/{plugin_name}/upstream_router/evaluate",
        dependencies=[Depends(auth_dep)],
    )
    async def get_upstream_router_evaluate(
        plugin_name: str, qname: str | None = None
    ) -> dict[str, Any]:
        params = _validate_or_400(
            _req.UpstreamRouterEvaluateParams,
            {"plugin_name": plugin_name, "qname": qname},
        )
        return _plugin_payload_response(
            params.plugin_name,
            lambda plugins_list, plugin: _admin_logic.build_plugin_upstream_evaluate_payload(
                plugins_list, plugin, qname=params.qname
            ),
        )
