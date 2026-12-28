"""File-backed secrets catalog (JSON / JSONL / JSONC / YAML).

Brief:
  Loads named secrets from local catalog files in JSON, JSON Lines (one JSON
  object per line), JSONC (JSON with ``//`` and ``/* */`` comments and trailing
  commas), or YAML (``.yaml``/``.yml`` via PyYAML ``safe_load``). The format is
  chosen per file by extension (``.json``/``.jsonl``/``.ndjson``/``.jsonc``/
  ``.yaml``/``.yml``) or, when unknown or set to ``auto``, by content
  detection; an explicit ``format`` overrides both. Entry fields follow the
  inline/file catalog conventions (``id``/``type`` plus type-specific material
  fields); TLS PEM material may also arrive via a nested ``values`` mapping.
  Lookups use the standard backend ``key`` (the entry id), optionally scoped as
  ``<file>:<id>`` (configured label, file basename, or stem) to disambiguate
  ids that appear in more than one file.

Inputs:
  - config.files: path strings, ``{path|file, id|name, format}`` mappings, or
    a ``{label: path-or-list-of-paths}`` mapping
  - config.dir: optional directory scanned for catalog suffixes above
  - config.root / base_dir: optional base path for relative file paths
  - config.format: auto (default) | json | jsonl | jsonc | yaml
  - config.writable: in-memory put() support (default true)

Outputs:
  - CatalogSecrets instance implementing SecretsStore.

Notes:
  - Module aliases: ``catalog``, ``catalog_files``, ``json``, ``json_files``,
    ``yaml``, ``yaml_files`` (``json*`` kept for backward compatibility).
  - put() updates the in-memory catalog only; source files are never rewritten
    (a JSONC/YAML round-trip would destroy comments).
  - Explicitly listed files fail startup when missing, malformed, or
    unreadable; files discovered under ``dir`` that fail to load are warned
    and skipped.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .base import (
    SecretRecord,
    SecretsStore,
    entry_keys_for_log,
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

_FORMATS = ("auto", "json", "jsonl", "jsonc", "yaml")

_FORMAT_BY_SUFFIX = {
    ".json": "json",
    ".jsonl": "jsonl",
    ".ndjson": "jsonl",
    ".jsonc": "jsonc",
    ".yaml": "yaml",
    ".yml": "yaml",
}
_SCAN_SUFFIXES = tuple(_FORMAT_BY_SUFFIX)

# Top-level object keys that wrap a list of entries (mirrors the YAML
# ``entries:`` catalog convention used by the file/inline backends).
_WRAPPER_KEYS = ("entries", "secrets")

_TLS_VALUE_KEYS = ("cert", "key", "ca")


@dataclass(frozen=True)
class _FileSpec:
    """Brief: One resolved catalog file plus optional label/format override.

    Inputs (fields):
      - path: Resolved filesystem path.
      - label: Optional operator-chosen name usable in scoped lookups.
      - format: Optional explicit format override (None = detect).
      - explicit: True when the file came from config.files (load failures
        abort startup); False when discovered under config.dir (failures
        warn and skip).

    Outputs:
      - Immutable spec consumed by CatalogSecrets loading.
    """

    path: Path
    label: str | None = None
    format: str | None = None
    explicit: bool = True


def _strip_jsonc_comments(text: str) -> str:
    """Brief: Remove ``//`` and ``/* */`` comments outside JSON strings.

    Inputs:
      - text: Raw file text (may be valid JSON or JSONC).

    Outputs:
      - Text with comments removed; string contents are preserved verbatim.

    Notes:
      - Unterminated comments are left as-is; the subsequent JSON parse
        reports the failure.
    """

    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and text[i] not in "\r\n":
                    i += 1
                continue
            if nxt == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i = min(i + 2, n)
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_jsonc_trailing_commas(text: str) -> str:
    """Brief: Remove commas that directly precede ``}`` or ``]``.

    Inputs:
      - text: Comment-free JSON(C) text.

    Outputs:
      - Text without trailing commas outside strings; other content preserved.
    """

    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in ("}", "]"):
                i += 1  # drop the trailing comma
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_jsonc(text: str) -> str:
    """Brief: Strip JSONC comments and trailing commas.

    Inputs:
      - text: Raw file text.

    Outputs:
      - Strict-JSON-compatible text (when the input was valid JSONC).
    """

    return _strip_jsonc_trailing_commas(_strip_jsonc_comments(text))


def _read_text(path: Path) -> str:
    """Brief: Read file text (BOM-tolerant, UTF-8).

    Inputs:
      - path: Filesystem path.

    Outputs:
      - str content with a leading UTF-8 BOM removed, if present.
    """

    text = path.read_text(encoding="utf-8")
    return text.removeprefix("\ufeff")


def _read_bytes(path: Path) -> bytes:
    """Brief: Read file bytes.

    Inputs:
      - path: Filesystem path.

    Outputs:
      - bytes content.
    """

    return path.read_bytes()


def _resolve_path(raw: object, *, base: Path | None, kind: str = "catalog secrets path") -> Path:
    """Brief: Resolve a required path relative to base, with data_root checks.

    Inputs:
      - raw: Path string (required, non-empty).
      - base: Optional base directory for relative paths.
      - kind: Label for containment error messages.

    Outputs:
      - Resolved Path.

    Raises:
      - ValueError when raw is empty/whitespace or escapes server.data_root
        when data_root is configured.
    """

    text = str(raw or "").strip()
    if not text:
        raise ValueError(f"{kind} must be a non-empty string")
    candidate = Path(text).expanduser()
    if not candidate.is_absolute() and base is not None:
        candidate = (base / candidate).expanduser()
    resolved = candidate.resolve(strict=False)
    try:
        from foghorn.utils.safe_paths import enforce_data_root_path, get_data_root
    except ImportError:  # pragma: no cover - import edge
        return resolved
    if get_data_root() is not None:
        # Contain the already-resolved absolute path under data_root.
        enforce_data_root_path(str(resolved), kind=kind)
    return resolved


def _normalize_format(raw: object, *, source: str) -> str:
    """Brief: Validate a format config value against the known set.

    Inputs:
      - raw: Candidate format string (None/empty -> auto).
      - source: Config location named in error text.

    Outputs:
      - Normalized lowercase format (auto|json|jsonl|jsonc|yaml).

    Raises:
      - ValueError for unsupported formats.
    """

    fmt = str(raw or "").strip().lower() or "auto"
    if fmt in {"yml"}:
        fmt = "yaml"
    if fmt not in _FORMATS:
        raise ValueError(
            f"{source}: unsupported format {raw!r} " f"(expected one of: {', '.join(_FORMATS)})"
        )
    return fmt


def _parse_jsonl_lines(text: str, *, source: str) -> list[dict[str, Any]]:
    """Brief: Parse JSON Lines content (one JSON object per line).

    Inputs:
      - text: Raw file text.
      - source: File label used in error text.

    Outputs:
      - List of entry mappings (blank lines skipped).

    Raises:
      - ValueError on malformed lines or non-object lines.
    """

    entries: list[dict[str, Any]] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{source}:{lineno}: invalid JSONL line: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"{source}:{lineno}: JSONL line must be a JSON object")
        entries.append(obj)
    return entries


def _parse_yaml_document(text: str, *, source: str) -> Any:
    """Brief: Parse a single YAML document via PyYAML safe_load.

    Inputs:
      - text: Raw file text.
      - source: File label used in error text.

    Outputs:
      - Parsed Python object (mapping, list, or other YAML value).

    Raises:
      - ValueError when PyYAML is missing or the document is invalid YAML.
    """

    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - pyyaml is a hard dependency
        raise ValueError(f"{source}: YAML support requires the 'pyyaml' package") from exc
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"{source}: invalid YAML: {exc}") from exc


def _parse_document(text: str, fmt: str, *, source: str) -> tuple[str, Any]:
    """Brief: Parse one catalog file under the resolved format.

    Inputs:
      - text: Raw file text (non-empty).
      - fmt: Resolved format (auto|json|jsonl|jsonc|yaml).
      - source: File label used in log/error text.

    Outputs:
      - (resolved_format, parsed document). jsonl resolves to a list of entry
        mappings; json/jsonc/yaml resolve to the raw parsed value.

    Raises:
      - ValueError when the content does not parse under the resolved format
        (auto: under every candidate format).
    """

    if fmt == "jsonl":
        return "jsonl", _parse_jsonl_lines(text, source=source)

    if fmt == "json":
        try:
            return "json", json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{source}: invalid JSON: {exc}") from exc

    if fmt == "jsonc":
        try:
            return "jsonc", json.loads(_strip_jsonc(text))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{source}: invalid JSONC: {exc}") from exc

    if fmt == "yaml":
        return "yaml", _parse_yaml_document(text, source=source)

    # auto: strict JSON, then JSONC, then JSON Lines, then YAML.
    # YAML is last and only accepted when it yields a mapping/list/None — plain
    # strings would otherwise "succeed" for arbitrary non-catalog text.
    first_exc: Exception | None = None
    try:
        return "json", json.loads(text)
    except json.JSONDecodeError as exc:
        first_exc = exc
    try:
        return "jsonc", json.loads(_strip_jsonc(text))
    except json.JSONDecodeError:
        pass
    last_exc: ValueError | None = None
    try:
        return "jsonl", _parse_jsonl_lines(text, source=source)
    except ValueError as exc:
        last_exc = exc
    try:
        doc = _parse_yaml_document(text, source=source)
    except ValueError as exc:
        if last_exc is None:
            last_exc = exc
    else:
        if isinstance(doc, (dict, list)) or doc is None:
            return "yaml", doc
        if last_exc is None:
            last_exc = ValueError(f"{source}: YAML parsed to a scalar; expected mapping or array")
    raise ValueError(
        f"{source}: unable to parse as JSON, JSONL, JSONC, or YAML "
        f"(first error: {first_exc}; later error: {last_exc})"
    )


def _entries_from_document(doc: Any, *, source: str) -> list[tuple[str | None, dict[str, Any]]]:
    """Brief: Normalize a parsed catalog document to (id_override, entry) pairs.

    Inputs:
      - doc: Parsed JSON value (array, wrapper object, single entry, or
        label->entry mapping).
      - source: File label used in error text.

    Outputs:
      - List of (id_override_or_None, entry_mapping) pairs.

    Raises:
      - ValueError when the document shape is not a catalog (scalars, non-dict
        items, or non-object mapping values).
    """

    if isinstance(doc, list):
        out: list[tuple[str | None, dict[str, Any]]] = []
        for idx, item in enumerate(doc, start=1):
            if not isinstance(item, dict):
                raise ValueError(f"{source}: entry #{idx} is not a mapping/object")
            out.append((None, item))
        return out

    if isinstance(doc, dict):
        for key in _WRAPPER_KEYS:
            raw = doc.get(key)
            if isinstance(raw, list):
                return _entries_from_document(raw, source=source)
        if any(k in doc for k in ("id", "type", "kind")):
            return [(None, doc)]
        # Label->entry mapping; the label becomes the entry id.
        out = []
        for label, value in doc.items():
            if not isinstance(value, dict):
                raise ValueError(f"{source}: mapping value for {label!r} is not a mapping/object")
            out.append((str(label), value))
        return out

    raise ValueError(f"{source}: catalog document must be a mapping/object or array")


def _specs_from_files_config(raw: object, *, base: Path | None) -> list[_FileSpec]:
    """Brief: Build file specs from the config.files value.

    Inputs:
      - raw: List of path strings and/or {path|file, id|name, format}
        mappings, or a {label: path-or-list-of-paths} mapping.
      - base: Base directory for relative paths.

    Outputs:
      - List of _FileSpec (possibly empty for an empty list).

    Raises:
      - ValueError on unsupported shapes, empty paths/labels, or bad formats.
    """

    specs: list[_FileSpec] = []

    if isinstance(raw, dict):
        for label, value in raw.items():
            label_s: str | None = str(label).strip()
            if not label_s:
                raise ValueError("catalog secrets config.files mapping has an empty label")
            paths = value if isinstance(value, list) else [value]
            for item in paths:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError(
                        f"catalog secrets config.files[{label_s!r}] must map to " "path string(s)"
                    )
                specs.append(_FileSpec(path=_resolve_path(item, base=base), label=label_s))
        return specs

    if isinstance(raw, list):
        for idx, item in enumerate(raw):
            if isinstance(item, str):
                specs.append(_FileSpec(path=_resolve_path(item, base=base)))
                continue
            if not isinstance(item, dict):
                raise ValueError(
                    f"catalog secrets config.files[{idx}] must be a path string "
                    "or a {path|file, id|name, format} mapping"
                )
            path_raw = item.get("path")
            if path_raw is None:
                path_raw = item.get("file")
            if path_raw is None or not str(path_raw).strip():
                raise ValueError(f"catalog secrets config.files[{idx}] requires path (or file)")
            label = item.get("id")
            if label is None:
                label = item.get("name")
            label_s = str(label).strip() if label is not None else None
            fmt = _normalize_format(item.get("format"), source=f"config.files[{idx}]")
            specs.append(
                _FileSpec(
                    path=_resolve_path(path_raw, base=base),
                    label=label_s or None,
                    format=fmt if fmt != "auto" else None,
                )
            )
        return specs

    raise ValueError("catalog secrets config.files must be a list or mapping")


def _build_file_specs(config: dict[str, Any], *, base: Path | None) -> list[_FileSpec]:
    """Brief: Resolve config.files/config.dir into a deduplicated spec list.

    Inputs:
      - config: Backend config mapping (files/dir/root/base_dir consumed).
      - base: Base directory for relative paths.

    Outputs:
      - Non-empty list of _FileSpec ordered files-then-dir, deduplicated by
        resolved path (labels unioned).

    Raises:
      - ValueError when no files/dir are configured, a dir is missing, or a
        listed file path is empty.
    """

    specs: list[_FileSpec] = []

    raw_files = config.get("files")
    if raw_files is not None:
        specs.extend(_specs_from_files_config(raw_files, base=base))

    raw_dir = config.get("dir")
    if raw_dir is not None and str(raw_dir).strip():
        dir_path = _resolve_path(raw_dir, base=base)
        if not dir_path.is_dir():
            raise ValueError(f"catalog secrets dir {dir_path} is not a directory")
        for path in sorted(dir_path.iterdir()):
            if not path.is_file():
                continue
            if path.suffix.lower() not in _SCAN_SUFFIXES:
                continue
            specs.append(_FileSpec(path=path, explicit=False))

    if not specs:
        hint = ""
        if "entries" in config:
            hint = (
                " (note: in-config 'entries' catalogs belong to module "
                "'file'/'inline'; this backend reads files from disk)"
            )
        raise ValueError(f"catalog secrets backend requires config.files or config.dir{hint}")

    # Deduplicate by resolved path, unioning labels.
    by_path: dict[Path, _FileSpec] = {}
    ordered: list[Path] = []
    for spec in specs:
        existing = by_path.get(spec.path)
        if existing is None:
            by_path[spec.path] = spec
            ordered.append(spec.path)
            continue
        labels = {label for label in (existing.label, spec.label) if label}
        by_path[spec.path] = _FileSpec(
            path=spec.path,
            label=min(labels) if labels else None,
            format=spec.format or existing.format,
            explicit=existing.explicit or spec.explicit,
        )
    return [by_path[p] for p in ordered]


def _resolved_format(spec: _FileSpec, *, backend_format: str) -> str:
    """Brief: Resolve the effective format for one file spec.

    Inputs:
      - spec: File spec (per-file override wins when set).
      - backend_format: Backend-wide format (auto|json|jsonl|jsonc|yaml).

    Outputs:
      - Effective format string; suffix detection when nothing is explicit.
    """

    for candidate in (spec.format, backend_format):
        if candidate and candidate != "auto":
            return candidate
    return _FORMAT_BY_SUFFIX.get(spec.path.suffix.lower()) or "auto"


@secret_aliases(
    "catalog",
    "catalog_files",
    "json",
    "json_files",
    "yaml",
    "yaml_files",
)
class CatalogSecrets(SecretsStore):
    """Brief: Local file catalog secrets backend (JSON/JSONL/JSONC/YAML).

    Inputs (**config):
      - files: Path strings, {path|file, id|name, format} mappings, or a
        {label: path-or-list} mapping.
      - dir: Directory scanned for *.json/*.jsonl/*.ndjson/*.jsonc/*.yaml/*.yml.
      - root / base_dir: Base path for relative file paths.
      - format: auto (default) | json | jsonl | jsonc | yaml (backend-wide).
      - writable: When true (default), put() updates the in-memory catalog.

    Outputs:
      - CatalogSecrets instance.

    Notes:
      - Aliases: catalog, catalog_files, json, json_files, yaml, yaml_files.
      - Lookups accept the bare entry id or a scoped ``<file>:<id>`` key where
        ``<file>`` matches a configured label, file basename, or stem.
      - Entry material fields mirror the inline backend (token/value/secret,
        cert_pem/key_pem/ca_pem, private_key_pem, values{cert,key,ca}) plus
        the file backend's *_file path fields.
    """

    @classmethod
    def connection_security(cls, config: dict[str, Any]) -> str:
        """Brief: The catalog backend reads local files only (no network).

        Inputs:
          - config: Backend config mapping (unused).

        Outputs:
          - "local".
        """

        return "local"

    def __init__(self, **config: object) -> None:
        """Brief: Resolve file specs and load the catalog.

        Inputs:
          - **config: See class docstring.

        Outputs:
          - None.

        Raises:
          - ValueError on unsupported config (keys_dir, bad format, missing
            files/dir, missing/malformed explicit files, duplicate ids within
            one file).
        """

        super().__init__(**config)

        if config.get("keys_dir") is not None and str(config.get("keys_dir") or "").strip():
            raise ValueError("catalog secrets backend does not support keys_dir; use module 'file'")

        root_raw = config.get("root", config.get("base_dir"))
        self._base = (
            _resolve_path(root_raw, base=None, kind="catalog secrets root")
            if root_raw is not None and str(root_raw).strip()
            else None
        )
        self._writable = bool(config.get("writable", True))
        self._backend_format = _normalize_format(
            config.get("format"), source="catalog secrets config"
        )
        self._specs = _build_file_specs(config, base=self._base)

        self._records: dict[str, SecretRecord] = {}
        self._scoped: dict[str, SecretRecord] = {}
        self._file_variants: set[str] = set()
        self._variant_owners: dict[str, Path] = {}
        self._load_catalog()

    # -- loading ---------------------------------------------------------

    def _variants_for(self, spec: _FileSpec) -> list[str]:
        """Brief: Return lookup name variants for one file spec.

        Inputs:
          - spec: File spec.

        Outputs:
          - Non-empty list of scoped-key prefixes (label, basename, stem).
        """

        variants: list[str] = []
        for candidate in (spec.label, spec.path.name, spec.path.stem):
            text = str(candidate or "").strip()
            if text and text not in variants:
                variants.append(text)
        return variants

    def _load_catalog(self) -> None:
        """Brief: (Re)load every configured file into the in-memory indexes.

        Inputs:
          - None.

        Outputs:
          - None; populates self._records (bare ids) and self._scoped
            (``<variant>:<id>`` keys).

        Notes:
          - Explicit files raise on any load failure (missing, malformed,
            unreadable, or undecodable content); dir-discovered files warn
            and skip.
        """

        self._records.clear()
        self._scoped.clear()
        self._file_variants.clear()
        self._variant_owners.clear()

        for spec in self._specs:
            fmt = _resolved_format(spec, backend_format=self._backend_format)
            try:
                pairs = self._load_file(spec, fmt=fmt)
            except (ValueError, OSError, UnicodeDecodeError):
                # UnicodeDecodeError is a ValueError subclass; it is listed
                # explicitly so discovered-file skipping covers decode and I/O
                # failures too (security audit #50). Explicit files always
                # re-raise: configured secrets paths fail closed.
                if not spec.explicit:
                    logger.warning(
                        "Failed loading catalog secrets file %s; skipping",
                        spec.path,
                    )
                    continue
                raise
            for variant in self._variants_for(spec):
                owner = self._variant_owners.get(variant)
                if owner is not None and owner != spec.path:
                    logger.warning(
                        "catalog secrets lookup prefix %r is shared by %s and %s; "
                        "scoped keys use the last file loaded",
                        variant,
                        owner,
                        spec.path,
                    )
                self._variant_owners[variant] = spec.path
                self._file_variants.add(variant)
                for sid, rec in pairs:
                    scoped_key = f"{variant}:{sid}"
                    prior = self._scoped.get(scoped_key)
                    if prior is not None and prior is not rec:
                        logger.warning(
                            "catalog secrets scoped key %r redefined by %s "
                            "(was from an earlier file); using the last definition",
                            scoped_key,
                            spec.path,
                        )
                    self._scoped[scoped_key] = rec
            for sid, rec in pairs:
                if sid in self._records:
                    logger.warning(
                        "catalog secrets id %r is defined by more than one file; "
                        "bare lookups use the last definition (%s)",
                        sid,
                        spec.path,
                    )
                self._records[sid] = rec
            logger.debug(
                "Loaded %d catalog secrets entries from %s (format=%s)",
                len(pairs),
                spec.path,
                fmt,
            )

    def _load_file(self, spec: _FileSpec, *, fmt: str) -> list[tuple[str, SecretRecord]]:
        """Brief: Load one catalog file into ordered (id, record) pairs.

        Inputs:
          - spec: File spec to read.
          - fmt: Resolved format for this file.

        Outputs:
          - List of (id, SecretRecord) in file order.

        Raises:
          - ValueError when the file is missing, malformed, or defines
            duplicate ids.
        """

        source = str(spec.path)
        if not spec.path.exists():
            raise ValueError(f"catalog secrets file {source} does not exist")
        if not spec.path.is_file():
            raise ValueError(f"catalog secrets file {source} is not a regular file")

        text = _read_text(spec.path)
        if not text.strip():
            logger.warning("catalog secrets file %s is empty; no entries loaded", source)
            return []

        resolved_fmt, doc = _parse_document(text, fmt, source=source)
        if doc is None:
            logger.warning(
                "catalog secrets file %s parsed empty; no entries loaded",
                source,
            )
            return []
        suffix_fmt = _FORMAT_BY_SUFFIX.get(spec.path.suffix.lower())
        if suffix_fmt and resolved_fmt != suffix_fmt:
            logger.warning(
                "catalog secrets file %s looks like %s but was parsed as %s; "
                "rename it or set format accordingly",
                source,
                suffix_fmt,
                resolved_fmt,
            )

        pairs: list[tuple[str, SecretRecord]] = []
        seen: set[str] = set()
        for id_override, entry in _entries_from_document(doc, source=source):
            rec = self._ingest_entry(entry, id_override=id_override, source=source)
            if rec is None:
                continue
            if rec.id in seen:
                raise ValueError(f"{source}: duplicate secret id {rec.id!r}")
            seen.add(rec.id)
            pairs.append((rec.id, rec))
        return pairs

    def _ingest_entry(
        self,
        entry: dict[str, Any],
        *,
        id_override: str | None,
        source: str,
    ) -> SecretRecord | None:
        """Brief: Parse one catalog entry into a SecretRecord.

        Inputs:
          - entry: Mapping with id/type and type-specific material fields.
          - id_override: Label key when the document used the mapping shape.
          - source: File label for log text.

        Outputs:
          - SecretRecord, or None when the entry lacks id/type (warned).

        Raises:
          - ValueError when the legacy ``kind`` key appears without
            ``type``, when required material is missing/unreadable, or when
            the entry carries fields this backend rejects.

        Notes:
          - The legacy ``kind`` alias is removed; when both keys appear
            ``type`` wins and a stale ``kind`` is ignored.
        """

        entry_id = str(entry.get("id") or "").strip()
        if id_override is not None:
            key_s = str(id_override).strip()
            if key_s:
                if entry_id and entry_id != key_s:
                    logger.warning(
                        "%s: entry id %r conflicts with mapping key %r; " "using the mapping key",
                        source,
                        entry_id,
                        key_s,
                    )
                sid = key_s
            else:
                sid = entry_id or str(entry.get("name") or "").strip()
        else:
            sid = entry_id or str(entry.get("name") or "").strip()

        secret_type = resolve_secret_type(entry, entry_id=sid)
        if not sid or not secret_type:
            logger.warning(
                "Ignoring catalog secrets entry missing id/type (keys=%s)",
                entry_keys_for_log(entry),
            )
            return None

        rec = SecretRecord(id=sid, type=secret_type, backend_id=self.backend_id)

        if secret_type == "tls":
            self._ingest_tls(entry, rec, sid=sid)
        elif secret_type == "tsig":
            self._ingest_tsig(entry, rec, sid=sid)
        elif secret_type == "token":
            self._ingest_token(entry, rec, sid=sid)
        elif secret_type == "credentials":
            self._ingest_credentials(entry, rec, sid=sid)
        elif secret_type == "dnssec":
            self._ingest_dnssec(entry, rec, sid=sid)
        elif secret_type == "gnupg":
            # Reserved: accept and store opaque meta only (no secret blobs).
            rec.meta = nonsecret_entry_meta(entry)
        else:
            logger.warning(
                "Unknown secrets type %r for id %r; storing non-secret meta only",
                secret_type,
                sid,
            )
            rec.meta = nonsecret_entry_meta(entry)

        return rec

    def _ingest_token(self, entry: dict[str, Any], rec: SecretRecord, *, sid: str) -> None:
        """Brief: Fill token material from inline fields or path fields.

        Inputs:
          - entry: Token catalog entry.
          - rec: Record to fill.
          - sid: Secret id for error text.

        Outputs:
          - None.

        Raises:
          - ValueError when no token material or readable path field exists.
        """

        for field in ("token", "value", "secret"):
            if entry.get(field) is not None:
                token = str(entry.get(field)).strip()
                if not token:
                    raise ValueError(
                        f"catalog secrets entry {sid!r} type=token {field} must "
                        "be a non-empty string"
                    )
                rec.token = token
                return
        for field in ("value_file", "token_file", "secret_file"):
            raw = entry.get(field)
            if raw is None or not str(raw).strip():
                continue
            path = _resolve_path(
                raw, base=self._base, kind=f"catalog secrets entry {sid!r} {field}"
            )
            if not path.is_file():
                raise ValueError(
                    f"catalog secrets entry {sid!r} type=token requires readable " f"{field}"
                )
            token = _read_text(path).strip()
            if not token:
                raise ValueError(f"catalog secrets entry {sid!r} type=token {field} is empty")
            rec.token = token
            return
        raise ValueError(
            f"catalog secrets entry {sid!r} type=token requires token, value, "
            "secret, or a readable value_file/token_file/secret_file"
        )

    def _ingest_credentials(self, entry: dict[str, Any], rec: SecretRecord, *, sid: str) -> None:
        """Brief: Fill username/password from inline fields or path fields.

        Inputs:
          - entry: Credentials catalog entry.
          - rec: Record to fill.
          - sid: Secret id for error text.

        Outputs:
          - None.

        Raises:
          - ValueError when username or password material is missing/empty.
        """

        user = entry.get("username")
        if user is None:
            user = entry.get("user")
        password = entry.get("password")
        if password is None:
            password = entry.get("secret")

        if user is None:
            for field in ("username_file", "user_file"):
                raw = entry.get(field)
                if raw is None or not str(raw).strip():
                    continue
                path = _resolve_path(
                    raw, base=self._base, kind=f"catalog secrets entry {sid!r} {field}"
                )
                if not path.is_file():
                    raise ValueError(
                        f"catalog secrets entry {sid!r} type=credentials "
                        f"requires readable {field}"
                    )
                user = _read_text(path)
                break
        if password is None:
            raw = entry.get("password_file")
            if raw is not None and str(raw).strip():
                path = _resolve_path(
                    raw,
                    base=self._base,
                    kind=f"catalog secrets entry {sid!r} password_file",
                )
                if not path.is_file():
                    raise ValueError(
                        f"catalog secrets entry {sid!r} type=credentials "
                        "requires readable password_file"
                    )
                password = _read_text(path)

        if user is None or password is None:
            raise ValueError(
                f"catalog secrets entry {sid!r} type=credentials requires "
                "username (or user/username_file) and password "
                "(or secret/password_file)"
            )
        user_s = str(user).strip()
        pass_s = str(password).strip()
        if not user_s or not pass_s:
            raise ValueError(
                f"catalog secrets entry {sid!r} type=credentials username/"
                "password must be non-empty"
            )
        rec.username = user_s
        rec.password = pass_s

    def _ingest_tsig(self, entry: dict[str, Any], rec: SecretRecord, *, sid: str) -> None:
        """Brief: Fill TSIG material, defaults, and allow/block extras.

        Inputs:
          - entry: TSIG catalog entry.
          - rec: Record to fill.
          - sid: Secret id for error text.

        Outputs:
          - None.

        Raises:
          - ValueError when neither secret nor a readable secret_file exists.
        """

        rec.name = str(entry.get("name") or sid).strip() or None
        rec.algorithm = str(entry.get("algorithm") or "hmac-sha256").strip()
        if entry.get("secret") is not None:
            secret = str(entry.get("secret")).strip()
            if not secret:
                raise ValueError(
                    f"catalog secrets entry {sid!r} type=tsig secret must be a " "non-empty string"
                )
            rec.secret = secret
        else:
            raw = entry.get("secret_file")
            if raw is None or not str(raw).strip():
                raise ValueError(
                    f"catalog secrets entry {sid!r} type=tsig requires secret " "(or secret_file)"
                )
            path = _resolve_path(
                raw, base=self._base, kind=f"catalog secrets entry {sid!r} secret_file"
            )
            if not path.is_file():
                raise ValueError(
                    f"catalog secrets entry {sid!r} type=tsig requires readable " "secret_file"
                )
            secret = _read_text(path).strip()
            if not secret:
                raise ValueError(f"catalog secrets entry {sid!r} type=tsig secret_file is empty")
            rec.secret = secret
        rec.extra = {k: entry[k] for k in _TSIG_EXTRA_KEYS if k in entry}

    def _ingest_tls(self, entry: dict[str, Any], rec: SecretRecord, *, sid: str) -> None:
        """Brief: Fill TLS PEMs from values/top-level fields or path fields.

        Inputs:
          - entry: TLS catalog entry.
          - rec: Record to fill.
          - sid: Secret id for error text.

        Outputs:
          - None.

        Raises:
          - ValueError on a non-object ``values``, non-string values entries,
            bare cert/key/ca fields, or when no PEM material resolves.
        """

        bare = sorted(k for k in ("cert", "key", "ca") if k in entry and entry.get(k) is not None)
        if bare:
            raise ValueError(
                f"catalog secrets entry {sid!r} type=tls has bare {bare} fields; "
                "use cert_pem or values for PEM content and cert_file/key_file/"
                "ca_file for paths"
            )

        values = entry.get("values")
        if values is not None:
            if not isinstance(values, dict):
                raise ValueError(
                    f"catalog secrets entry {sid!r} type=tls 'values' must be a " "JSON object"
                )
            unknown = sorted(k for k in values if k not in _TLS_VALUE_KEYS)
            if unknown:
                logger.warning(
                    "catalog secrets entry %r type=tls: ignoring unknown values " "keys %s",
                    sid,
                    unknown,
                )
            for field, attr in zip(_TLS_VALUE_KEYS, ("cert_pem", "key_pem", "ca_pem")):
                raw = values.get(field)
                if raw is None:
                    continue
                if not isinstance(raw, str):
                    raise ValueError(
                        f"catalog secrets entry {sid!r} type=tls values.{field} " "must be a string"
                    )
                if raw.strip():
                    setattr(rec, attr, raw.encode("utf-8"))

        # Top-level *_pem fields win over the nested values mapping.
        for field in ("cert_pem", "key_pem", "ca_pem"):
            raw = entry.get(field)
            if raw is None:
                continue
            if not isinstance(raw, (str, bytes, bytearray)):
                raise ValueError(f"catalog secrets entry {sid!r} type=tls {field} must be a string")
            text = raw if isinstance(raw, str) else bytes(raw).decode("utf-8")
            if text.strip():
                setattr(rec, field, text.encode("utf-8"))

        for path_field, pem_attr, path_attr in (
            ("cert_file", "cert_pem", "cert_path"),
            ("key_file", "key_pem", "key_path"),
            ("ca_file", "ca_pem", "ca_path"),
        ):
            raw = entry.get(path_field)
            if raw is None or not str(raw).strip():
                continue
            path = _resolve_path(
                raw,
                base=self._base,
                kind=f"catalog secrets entry {sid!r} {path_field}",
            )
            if not path.is_file():
                raise ValueError(
                    f"catalog secrets entry {sid!r} type=tls requires readable " f"{path_field}"
                )
            setattr(rec, pem_attr, _read_bytes(path))
            setattr(rec, path_attr, str(path))

        if rec.cert_pem is None and rec.key_pem is None and rec.ca_pem is None:
            raise ValueError(
                f"catalog secrets entry {sid!r} type=tls requires cert_pem/values/"
                "cert_file (and key/ca equivalents)"
            )

    def _ingest_dnssec(self, entry: dict[str, Any], rec: SecretRecord, *, sid: str) -> None:
        """Brief: Fill DNSSEC zone/key metadata and private key PEM.

        Inputs:
          - entry: DNSSEC catalog entry.
          - rec: Record to fill.
          - sid: Secret id for error text.

        Outputs:
          - None.

        Raises:
          - ValueError when no private_key_pem or readable key path exists.
        """

        from foghorn.utils import dns_names

        rec.zone = dns_names.normalize_name(entry.get("zone") or "")
        rec.key_type = str(entry.get("key_type") or "").strip().lower() or None
        rec.algorithm = str(entry.get("algorithm") or "ECDSAP256SHA256").strip()

        raw = entry.get("private_key_pem")
        if raw is not None and str(raw).strip():
            rec.private_key_pem = (
                bytes(raw) if isinstance(raw, (bytes, bytearray)) else str(raw).encode("utf-8")
            )
            return
        path_raw = entry.get("key_file")
        if path_raw is None:
            path_raw = entry.get("private_key_file")
        if path_raw is None or not str(path_raw).strip():
            raise ValueError(
                f"catalog secrets entry {sid!r} type=dnssec requires "
                "private_key_pem (or key_file/private_key_file)"
            )
        path = _resolve_path(
            path_raw,
            base=self._base,
            kind=f"catalog secrets entry {sid!r} dnssec key path",
        )
        if not path.is_file():
            raise ValueError(
                f"catalog secrets entry {sid!r} type=dnssec requires readable "
                "key_file (or private_key_file)"
            )
        rec.private_key_pem = _read_bytes(path)

    # -- SecretsStore interface ------------------------------------------

    def validate_connection(self) -> bool:
        """Brief: Return True when every configured file still exists.

        Inputs:
          - None.

        Outputs:
          - bool: True when all catalog files are present and readable paths.
        """

        ok = True
        for spec in self._specs:
            if not spec.path.is_file():
                logger.warning("catalog secrets file %s is missing", spec.path)
                ok = False
        return ok

    def get(self, secret_id: str) -> SecretRecord | None:
        """Brief: Fetch one secret by bare id or scoped ``<file>:<id>`` key.

        Inputs:
          - secret_id: Entry id, or ``<variant>:<id>`` where variant is a
            configured label, file basename, or stem.

        Outputs:
          - SecretRecord copy or None when missing.
        """

        key_s = str(secret_id or "").strip()
        if not key_s:
            return None
        file_part, sep, entry_part = key_s.partition(":")
        if sep and entry_part and file_part in self._file_variants:
            rec = self._scoped.get(f"{file_part}:{entry_part}")
        else:
            rec = self._records.get(key_s)
        if rec is None:
            return None
        return self._copy_record(rec)

    def list(self, type: str | None = None) -> list[SecretRecord]:
        """Brief: List secrets optionally filtered by type.

        Inputs:
          - type: Optional type filter.

        Outputs:
          - list[SecretRecord] sorted by id (bare-index deduplicated).
        """

        type_n = str(type).strip().lower() if type else None
        out: list[SecretRecord] = []
        for sid in sorted(self._records.keys()):
            rec = self._records.get(sid)
            if rec is None:
                continue
            if type_n and str(rec.type).lower() != type_n:
                continue
            out.append(self._copy_record(rec))
        return out

    def put(self, record: SecretRecord) -> None:
        """Brief: Persist a secret into the in-memory catalog.

        Inputs:
          - record: SecretRecord to store.

        Outputs:
          - None.

        Notes:
          - Source JSON files are never rewritten; changes are lost on reload.

        Raises:
          - RuntimeError when the backend is configured read-only.
          - ValueError when record.id is empty.
        """

        if not self._writable:
            raise RuntimeError("CatalogSecrets backend is read-only")

        sid = str(record.id).strip()
        if not sid:
            raise ValueError("SecretRecord.id is required for put()")

        stored = SecretRecord(
            id=sid,
            type=str(record.type).strip().lower(),
            backend_id=self.backend_id,
            cert_pem=record.cert_pem,
            key_pem=record.key_pem,
            ca_pem=record.ca_pem,
            cert_path=record.cert_path,
            key_path=record.key_path,
            ca_path=record.ca_path,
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
        self._records[sid] = stored
        # Refresh existing scoped keys for this id and ensure every known
        # file-prefix variant can resolve the put() record.
        for key, rec in list(self._scoped.items()):
            if rec.id == sid:
                self._scoped[key] = stored
        for variant in sorted(self._file_variants):
            self._scoped[f"{variant}:{sid}"] = stored

    def reload(self) -> None:
        """Brief: Rebuild the catalog from the original file paths.

        Inputs:
          - None.

        Outputs:
          - None.

        Raises:
          - ValueError when a file became missing/malformed since the last
            load (the router logs and continues on reload failures).
        """

        self._load_catalog()

    def _copy_record(self, rec: SecretRecord) -> SecretRecord:
        """Brief: Shallow-copy a record, stamping the live backend_id.

        Inputs:
          - rec: Stored record.

        Outputs:
          - SecretRecord copy with backend_id from the store when set.
        """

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
