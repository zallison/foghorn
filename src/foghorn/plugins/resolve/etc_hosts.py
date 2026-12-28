from __future__ import annotations

import ipaddress
import logging
import os
import pathlib
import threading
import time
from typing import Any, Dict, Iterable, List, Optional

from dnslib import QTYPE
from pydantic import BaseModel, ConfigDict, Field, ValidationError

try:  # watchdog is used for cross-platform file watching
    from watchdog.events import FileSystemEvent, FileSystemEventHandler
    from watchdog.observers import Observer
except Exception:  # pragma: no cover - defensive fallback when watchdog is unavailable
    FileSystemEventHandler = object  # type: ignore[assignment, misc]
    Observer = None  # type: ignore[assignment]

from foghorn.plugins.resolve.base import (
    AdminPageSpec,
    BasePlugin,
    PluginContext,
    PluginDecision,
    plugin_aliases,
)
from foghorn.plugins.resolve.hosts_common import (
    build_hosts_admin_descriptor,
    ip_matches_qtype,
    ip_to_reverse_owner,
    is_reverse_ptr_name,
    make_a_aaaa_response,
    make_ptr_response,
    parse_hosts_file_line,
)
from foghorn.plugins.resolve.zone_records import update_helpers
from foghorn.utils import condition_logging as condition_log
from foghorn.utils import dns_names
from foghorn.utils.type_coercion import as_float, as_int, as_list

logger = logging.getLogger(__name__)

# Stat snapshot entry for polling change detection: (path, stat tuple, or None
# when the file could not be stat'ed).
_StatSnapshotEntry = tuple[str, tuple[int, int, float] | None]


class EtcHostsConfig(BaseModel):
    """Brief: Typed configuration model for EtcHosts.

    Inputs:
      - file_paths: Preferred list of hosts file paths.
      - watchdog_enabled: Enable watchdog-based reloads.
      - watchdog_min_interval_seconds: Minimum seconds between reloads.
      - watchdog_poll_interval_seconds: Optional polling interval.
      - ttl: Response TTL in seconds.

    Outputs:
      - EtcHostsConfig instance with normalized field types.
    """

    file_paths: Optional[List[str]] = None
    file_path: Optional[str] = Field(
        default=None,
        description="Legacy single hosts-file path; prefer file_paths.",
    )
    watchdog_enabled: Optional[bool] = None
    watchdog_min_interval_seconds: float = Field(default=1.0, ge=0)
    watchdog_poll_interval_seconds: float = Field(default=60.0, ge=0)
    ttl: int = Field(default=300, ge=0)
    admin_editable_file_paths: Optional[List[str]] = None
    admin_allow_names: Optional[List[str]] = None
    admin_block_names: Optional[List[str]] = None
    admin_allow_update_ips: Optional[List[str]] = None
    admin_block_update_ips: Optional[List[str]] = None

    model_config = ConfigDict(extra="forbid")


@plugin_aliases("hosts", "hostfile", "etc-hosts", "etc_hosts", "etchosts", "/etc/hosts")
class EtcHosts(BasePlugin):
    """
    Brief: Resolve A/AAAA/PTR queries from one or more hosts files.

    Load IPs and hostnames from /etc/hosts or other host files. Supports reading
    multiple files; when the same hostname appears in more than one file, entries
    from later files override earlier ones. IPv4 entries also seed in-addr.arpa
    reverse mappings so PTR lookups for those addresses can be answered locally.
    """

    setup_provides_dns = True

    @classmethod
    def get_config_model(cls) -> type[EtcHostsConfig]:
        """Brief: Return the Pydantic model used to validate plugin configuration.

        Inputs:
          - None.

        Outputs:
          - EtcHostsConfig class for use by the core config loader.
        """

        return EtcHostsConfig

    def setup(self) -> None:
        """
        Brief: Initialize the plugin, load host mappings, and configure watchers.

        Inputs:
          - file_paths (list[str], optional): List of hosts file paths
            to load and merge in order (later overrides earlier). When omitted,
            defaults to ["/etc/hosts"].
          - watchdog_enabled (bool, optional): When True (default), start a
            watchdog-based observer to reload files automatically on change.
          - watchdog_poll_interval_seconds (float, optional): When greater than
            zero, enable a stat-based polling loop to detect changes even when
            filesystem events are not delivered (for example in some container
            or read-only bind-mount setups).

        Outputs:
          - None

        Example:
          Multiple files:
            EtcHosts(file_paths=["/etc/hosts", "/etc/hosts.d/extra"], watchdog_enabled=True)
        """

        # Normalize configuration into a list of paths. Default to /etc/hosts.
        raw_paths = self.config.get("file_paths")
        legacy_path = self.config.get("file_path")
        provided: list[str] | None = None
        if raw_paths is not None:
            provided = [str(p) for p in as_list(raw_paths, "file_paths")]
        if legacy_path:
            logger.info("EtcHosts: using legacy config key 'file_path'; prefer 'file_paths'")
            provided = (provided or []) + [str(legacy_path)]

        self.file_paths: List[str] = self._normalize_paths(provided)

        # Internal synchronization and state
        self._hosts_lock = threading.RLock()
        self.hosts: Dict[str, str] = {}
        # Optional per-entry source tracking for admin snapshots: name -> file path.
        self._entry_sources: Dict[str, str] = {}
        self._observer: Any = None

        # Watchdog reload debouncing: avoid tight reload loops when a single
        # change event causes additional filesystem notifications (e.g. from
        # our own reload reads).
        watchdog_interval = as_float(self.config.get("watchdog_min_interval_seconds", 1.0))
        self._watchdog_min_interval = 1.0 if watchdog_interval is None else watchdog_interval
        self._last_watchdog_reload_ts = 0.0
        # Timer used to coalesce multiple rapid watchdog events into a single
        # deferred reload while still guaranteeing that no change is lost.
        self._reload_debounce_timer: Optional[threading.Timer] = None
        self._reload_timer_lock = threading.Lock()

        # Polling-based fallback reload behaviour (useful when filesystem
        # events are not delivered, such as in certain container or bind-mount
        # environments).
        poll_interval = as_float(self.config.get("watchdog_poll_interval_seconds", 60.0))
        self._poll_interval = 60.0 if poll_interval is None else poll_interval
        self._poll_interval_configured = "watchdog_poll_interval_seconds" in self.config
        self._last_stat_snapshot: Optional[list[_StatSnapshotEntry]] = None
        self._poll_stop = None
        self._poll_thread: Optional[threading.Thread] = None

        # Initial load
        self._load_hosts()

        ttl = as_int(self.config.get("ttl", 300))
        self._ttl = 300 if ttl is None else ttl

        # Optionally start watchdog-based reloads
        watchdog_cfg = self.config.get("watchdog_enabled")
        if watchdog_cfg is not None:
            watchdog_enabled = bool(watchdog_cfg)
        else:
            watchdog_enabled = True

        if watchdog_enabled:
            self._start_watchdog()

        # Optional polling-based fallback for environments where filesystem
        # events are not reliably delivered (for example some Docker or
        # network filesystems). When enabled, this runs alongside watchdog and
        # is further rate-limited by the reload debouncing in
        # _reload_hosts_from_watchdog.
        if (watchdog_enabled or self._poll_interval_configured) and self._poll_interval > 0.0:
            logger.info(
                "EtcHosts polling enabled (interval_seconds=%s)",
                self._poll_interval,
            )
            self._poll_stop = threading.Event()
            self._start_polling()
        elif not watchdog_enabled and not self._poll_interval_configured:
            self._poll_interval = 0.0

    def _normalize_paths(
        self,
        file_paths: Optional[Iterable[str]],
        legacy_path: Optional[str] = None,
    ) -> List[str]:
        """
        Brief: Coerce provided file path inputs into an ordered, de-duplicated list.

        Inputs:
          - file_paths: iterable of file path strings (may be None)
          - legacy_path: optional legacy single file path string

        Outputs:
          - list[str]: Non-empty list of unique paths (order preserved). Defaults
            to ["/etc/hosts"].

        Example:
          _normalize_paths(["/a", "/b"], "/a") -> ["/a", "/b"]
          _normalize_paths(["/a", "/b"], None) -> ["/a", "/b"]
          _normalize_paths(None, None) -> ["/etc/hosts"]
        """
        paths: List[str] = []
        if file_paths:
            for p in file_paths:
                paths.append(str(p))
        if legacy_path:
            paths.append(str(legacy_path))
        if not paths:
            paths = [
                "/etc/hosts"
            ]  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
        # De-duplicate while preserving order, then enforce data_root when set.
        paths = list(dict.fromkeys(paths))
        from foghorn.utils.safe_paths import enforce_data_root_path, get_data_root

        if get_data_root() is not None:
            # When data_root is configured, every hosts file path must stay under
            # it (including the historical /etc/hosts default).
            return [enforce_data_root_path(p, kind="EtcHosts file_paths") for p in paths]
        return [os.path.expanduser(p) for p in paths]

    def _load_hosts(self) -> None:
        """
        Brief: Read hosts files and build a mapping of domain -> IP (and sources).

        - Supports comments beginning with '#', including inline comments.
        - Requires at least one hostname after the IP on each non-comment line.
        - Multiple hostnames per line are supported and mapped to the same IP.
        - When multiple files are provided, later files override earlier ones on
          conflicts for the same hostname.

        Inputs:
          - None (uses self.file_paths)
        Outputs:
          - None (populates self.hosts: Dict[str, str])
        """
        mapping: Dict[str, str] = {}
        entry_sources: Dict[str, str] = {}

        for fp in self.file_paths:
            logging.debug(f"reading hostfile: {fp}")
            hosts_path = pathlib.Path(fp)
            with hosts_path.open("r", encoding="utf-8") as f:
                for line_no, raw_line in enumerate(f, start=1):
                    try:
                        entry = parse_hosts_file_line(raw_line, source=fp, line_no=line_no)
                    except ValidationError:
                        ip_text = raw_line.split("#", 1)[0].strip().split()[0]
                        logger.warning(
                            "EtcHosts: invalid IP in %s:%s: %s",
                            hosts_path,
                            line_no,
                            ip_text,
                        )
                        continue
                    except ValueError:
                        msg = (
                            "EtcHosts: malformed line in "
                            f"{hosts_path}:{line_no}: {raw_line.rstrip()}"
                        )
                        logger.warning(msg)
                        raise ValueError(msg)
                    if entry is None:
                        continue

                    ip = entry.ip
                    # Seed reverse mappings (in-addr.arpa / ip6.arpa) so PTR lookups for
                    # these addresses can be answered from the same hosts data.
                    addr = ipaddress.ip_address(ip)
                    reverse_name = str(addr.reverse_pointer).lower()

                    for domain in entry.hostnames:
                        domain_norm = dns_names.normalize_name(domain)
                        if not domain_norm:
                            continue
                        # Later entries override earlier ones by assignment
                        mapping[domain_norm] = ip
                        entry_sources[domain_norm] = fp
                        if reverse_name:
                            mapping[reverse_name] = domain_norm
                            entry_sources[reverse_name] = fp

        lock = getattr(self, "_hosts_lock", None)
        if lock is None:
            self.hosts = mapping
            self._entry_sources = entry_sources
        else:
            with lock:
                self.hosts = mapping
                self._entry_sources = entry_sources

    def get_http_snapshot(self) -> Dict[str, object]:
        """Brief: Summarize current EtcHosts mappings for the admin web UI.

        Inputs:
          - None (uses in-memory hosts mapping under a lock).

        Outputs:
          - dict with keys:
              * summary: high-level counts.
              * entries: list of per-host mappings including IPv4/IPv6 classification
                and, when available, the source file path for each entry.
        """

        lock = getattr(self, "_hosts_lock", None)
        if lock is None:
            mapping = dict(self.hosts or {})
            src_map = dict(getattr(self, "_entry_sources", {}) or {})
        else:
            with lock:
                mapping = dict(self.hosts or {})
                src_map = dict(getattr(self, "_entry_sources", {}) or {})

        entries: List[Dict[str, object]] = []
        v4_count = 0
        v6_count = 0
        ptr_count = 0

        # Sort entries so that forward records appear first and reverse
        # (PTR-style) names are pushed to the bottom of the admin view.
        def _sort_key(item: tuple[str, str]) -> tuple[int, str]:
            n, _v = item
            return (1 if is_reverse_ptr_name(n) else 0, n)

        for name, value in sorted(mapping.items(), key=_sort_key):
            ip = str(value)
            source_path = src_map.get(name)
            is_ptr = is_reverse_ptr_name(name)
            is_v6 = ":" in ip
            is_v4 = "." in ip and not is_v6
            if is_ptr:
                ptr_count += 1
            elif is_v6:
                v6_count += 1
            elif is_v4:
                v4_count += 1

            entries.append(
                {
                    "name": name,
                    "value": ip,
                    "is_reverse": bool(is_ptr),
                    "family": "ipv6" if is_v6 else "ipv4" if is_v4 else "other",
                    "source": str(source_path) if source_path is not None else None,
                }
            )

        summary: Dict[str, object] = {
            "total_entries": len(entries),
            "ipv4_entries": v4_count,
            "ipv6_entries": v6_count,
            "reverse_entries": ptr_count,
        }

        return {"summary": summary, "entries": entries}

    def get_admin_pages(self) -> List[AdminPageSpec]:
        """Brief: Describe the EtcHosts admin page for the web UI.

        Inputs:
          - None; uses the plugin instance name for routing and data lookups.

        Outputs:
          - list[AdminPageSpec]: A single page descriptor for hosts mappings.
        """

        return [
            AdminPageSpec(
                slug="etc-hosts",
                title=f"Hosts {self.name}",
                description=(
                    "Static host mappings loaded by the EtcHosts plugin "
                    "(mirrors /etc/hosts-style files)."
                ),
                layout="one_column",
                kind="etc_hosts",
            )
        ]

    def get_admin_ui_descriptor(self) -> dict[str, object]:
        """Brief: Describe EtcHosts admin UI using a generic snapshot layout.

        Inputs:
          - None (uses the plugin instance name for routing).

        Outputs:
          - dict with keys name, title, order, kind, endpoints, layout.
        """

        plugin_name = getattr(self, "name", "etc_hosts")
        layout: Dict[str, object] = {
            "sections": [
                {
                    "id": "summary",
                    "title": "Summary",
                    "type": "kv",
                    "path": "summary",
                    "rows": [
                        {"key": "total_entries", "label": "Total entries"},
                        {"key": "ipv4_entries", "label": "IPv4 entries"},
                        {"key": "ipv6_entries", "label": "IPv6 entries"},
                        {"key": "reverse_entries", "label": "Reverse entries"},
                    ],
                },
                {
                    "id": "entries",
                    "title": "Entries",
                    "type": "table",
                    "path": "entries",
                    "columns": [
                        {"key": "name", "label": "Name"},
                        {"key": "value", "label": "Value"},
                        {"key": "family", "label": "Family"},
                        {"key": "is_reverse", "label": "Reverse"},
                        {"key": "source", "label": "Source"},
                    ],
                },
            ]
        }
        return build_hosts_admin_descriptor(
            plugin_name,
            base_title="Hosts",
            snapshot_path="etc_hosts",
            order=70,
            kind="etc_hosts",
            layout=layout,
        )

    def _admin_editable_file_paths(self) -> List[str]:
        """Brief: Return normalized list of file paths allowed for admin persistence.

        Inputs:
          - None.

        Outputs:
          - Ordered list of editable file paths.
        """

        raw = self.config.get("admin_editable_file_paths")
        if isinstance(raw, list) and raw:
            paths = [os.path.expanduser(str(p)) for p in raw if str(p).strip()]
            paths = list(dict.fromkeys(paths))
            try:
                from foghorn.utils.safe_paths import (
                    enforce_data_root_path,
                    get_data_root,
                )
            except ImportError:  # pragma: no cover - safe_paths ships with foghorn
                return paths
            if get_data_root() is not None:
                return [
                    enforce_data_root_path(p, kind="EtcHosts admin_editable_file_paths")
                    for p in paths
                ]
            return paths
        return list(dict.fromkeys(self.file_paths or []))

    def _admin_validate_name_and_ip(self, *, name: str, value: str) -> tuple[str, str]:
        """Brief: Validate and normalize admin record name/value inputs.

        Inputs:
          - name: DNS name text.
          - value: IP address text.

        Outputs:
          - Tuple of (normalized_name, normalized_ip_text).
        """

        name_norm = dns_names.normalize_name(name)
        if not name_norm:
            raise ValueError("name is required")
        try:
            ip_obj = ipaddress.ip_address(str(value).strip())
        except Exception as exc:
            raise ValueError(f"invalid IP value: {exc}") from exc
        return name_norm, str(ip_obj)

    def _admin_policy_allows(self, *, name: str, value: str) -> tuple[bool, str | None]:
        """Brief: Evaluate optional admin allow/block policies for record mutation.

        Inputs:
          - name: Normalized DNS name.
          - value: Normalized IP text.

        Outputs:
          - Tuple (allowed, reason).
        """

        block_names = [
            str(v) for v in as_list(self.config.get("admin_block_names"), "admin_block_names")
        ]
        if block_names and update_helpers.matches_name_pattern(name, block_names):
            return False, "name blocked by admin_block_names"

        allow_names = [
            str(v) for v in as_list(self.config.get("admin_allow_names"), "admin_allow_names")
        ]
        if allow_names and not update_helpers.matches_name_pattern(name, allow_names):
            return False, "name not allowed by admin_allow_names"

        allow_ips = [
            str(v)
            for v in as_list(self.config.get("admin_allow_update_ips"), "admin_allow_update_ips")
        ]
        if allow_ips:
            from foghorn.utils import ip_networks

            if not ip_networks.ip_string_in_cidrs(value, allow_ips):
                return False, "value not allowed by admin_allow_update_ips"

        block_ips = [
            str(v)
            for v in as_list(self.config.get("admin_block_update_ips"), "admin_block_update_ips")
        ]
        if block_ips:
            from foghorn.utils import ip_networks

            if ip_networks.ip_string_in_cidrs(value, block_ips):
                return False, "value blocked by admin_block_update_ips"

        return True, None

    @staticmethod
    def _admin_upsert_hosts_line(
        existing_lines: List[str], *, name_norm: str, value_norm: str
    ) -> List[str]:
        """Brief: Upsert one hosts mapping while preserving sibling hostnames.

        Inputs:
          - existing_lines: Current file lines (no trailing newlines required).
          - name_norm: Normalized hostname to upsert.
          - value_norm: IP text to assign.

        Outputs:
          - New list of file lines.
        """

        out_lines: List[str] = []
        replaced = False
        for raw_line in existing_lines:
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                out_lines.append(raw_line)
                continue
            parts = line.split()
            if len(parts) >= 2 and any(
                dns_names.normalize_name(host) == name_norm for host in parts[1:]
            ):
                # Keep sibling hostnames on the same line; only rewrite the IP
                # and ensure name_norm is present once.
                siblings = [
                    host
                    for host in parts[1:]
                    if dns_names.normalize_name(host) != name_norm
                ]
                host_tokens = [name_norm, *siblings]
                comment = ""
                if "#" in raw_line:
                    comment = " #" + raw_line.split("#", 1)[1]
                elif not siblings:
                    comment = " # foghorn-admin"
                out_lines.append(f"{value_norm} {' '.join(host_tokens)}{comment}".rstrip())
                replaced = True
            else:
                out_lines.append(raw_line)
        if not replaced:
            out_lines.append(f"{value_norm} {name_norm} # foghorn-admin")
        return out_lines

    @staticmethod
    def _admin_delete_hosts_line(existing_lines: List[str], *, name_norm: str) -> List[str]:
        """Brief: Remove name_norm from hosts lines; drop empty host rows.

        Inputs:
          - existing_lines: Current file lines.
          - name_norm: Normalized hostname to remove.

        Outputs:
          - New list of file lines with name_norm removed; sibling hostnames kept.
        """

        out_lines: List[str] = []
        for raw_line in existing_lines:
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                out_lines.append(raw_line)
                continue
            parts = line.split()
            if len(parts) >= 2 and any(
                dns_names.normalize_name(host) == name_norm for host in parts[1:]
            ):
                remaining = [
                    host
                    for host in parts[1:]
                    if dns_names.normalize_name(host) != name_norm
                ]
                if not remaining:
                    continue
                comment = ""
                if "#" in raw_line:
                    comment = " #" + raw_line.split("#", 1)[1]
                out_lines.append(f"{parts[0]} {' '.join(remaining)}{comment}".rstrip())
            else:
                out_lines.append(raw_line)
        return out_lines

    def _admin_rewrite_hosts_file(
        self,
        target_path: str,
        *,
        mutate: Any,
    ) -> None:
        """Brief: Atomically rewrite a hosts file under an exclusive flock.

        Inputs:
          - target_path: Absolute/expanded path to rewrite.
          - mutate: Callable taking list[str] lines and returning new lines.

        Outputs:
          - None; writes via temp file + os.replace under flock.
        """

        import fcntl

        lock_path = target_path + ".lock"
        os.makedirs(os.path.dirname(target_path) or ".", exist_ok=True)
        with open(lock_path, "a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            existing_lines: List[str] = []
            if os.path.exists(target_path):
                with open(target_path, "r", encoding="utf-8") as f:
                    existing_lines = [ln.rstrip("\n") for ln in f.readlines()]
            out_lines = list(mutate(existing_lines))
            tmp_path = f"{target_path}.tmp.{os.getpid()}"
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    body = "\n".join(out_lines).rstrip("\n")
                    if body:
                        f.write(body + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, target_path)
            finally:
                try:
                    if os.path.exists(tmp_path):
                        os.unlink(tmp_path)
                except OSError as exc:
                    logger.debug(
                        "EtcHosts: failed removing temp hosts file %s: %s",
                        tmp_path,
                        exc,
                    )

    def admin_validate_record_mutation(self, *, name: str, value: str) -> Dict[str, object]:
        """Brief: Validate an admin etc_hosts record mutation request.

        Inputs:
          - name: DNS record owner.
          - value: A or AAAA IP value.

        Outputs:
          - Dict with normalized fields and policy result.
        """

        name_norm, value_norm = self._admin_validate_name_and_ip(name=name, value=value)
        allowed, reason = self._admin_policy_allows(name=name_norm, value=value_norm)
        return {
            "name": name_norm,
            "value": value_norm,
            "allowed": bool(allowed),
            "reason": (str(reason) if reason is not None else None),
        }

    def admin_apply_record_mutation(
        self,
        *,
        name: str,
        value: str,
        persist: bool = False,
        file_path: str | None = None,
    ) -> Dict[str, object]:
        """Brief: Apply an admin etc_hosts record insert/update.

        Inputs:
          - name: DNS record owner.
          - value: A or AAAA IP value.
          - persist: When True, append/update an editable hosts file.
          - file_path: Optional target file path when persist=True.

        Outputs:
          - Dict describing applied mutation and persistence target.
        """

        check = self.admin_validate_record_mutation(name=name, value=value)
        if not bool(check.get("allowed")):
            raise ValueError(str(check.get("reason") or "mutation rejected by policy"))
        name_norm = str(check["name"])
        value_norm = str(check["value"])

        target_path: str | None = None
        if persist:
            # Fail closed: persistence requires at least one admin policy so any
            # admin token cannot rewrite arbitrary hosts entries by default.
            has_policy = any(
                self.config.get(k)
                for k in (
                    "admin_allow_names",
                    "admin_block_names",
                    "admin_allow_update_ips",
                    "admin_block_update_ips",
                )
            )
            if not has_policy:
                raise ValueError(
                    "persist=true requires at least one admin_* policy "
                    "(admin_allow_names, admin_block_names, admin_allow_update_ips, "
                    "or admin_block_update_ips)"
                )
            allowed_paths = self._admin_editable_file_paths()
            if not allowed_paths:
                raise ValueError(
                    "no editable file paths are configured: set "
                    "admin_editable_file_paths or file_paths in the plugin config"
                )
            if file_path is not None and str(file_path).strip():
                chosen = os.path.expanduser(str(file_path).strip())
                if chosen not in allowed_paths:
                    raise ValueError("file_path is not allowed by admin_editable_file_paths")
                target_path = chosen
            else:
                target_path = str(allowed_paths[0])

            os.makedirs(os.path.dirname(target_path) or ".", exist_ok=True)
            self._admin_rewrite_hosts_file(
                target_path,
                mutate=lambda lines: self._admin_upsert_hosts_line(
                    lines, name_norm=name_norm, value_norm=value_norm
                ),
            )

        lock = getattr(self, "_hosts_lock", None)
        if lock is None:
            self.hosts[name_norm] = value_norm
            self._entry_sources[name_norm] = (
                str(target_path) if target_path is not None else "admin-temporary"
            )
        else:
            with lock:
                self.hosts[name_norm] = value_norm
                self._entry_sources[name_norm] = (
                    str(target_path) if target_path is not None else "admin-temporary"
                )

        return {
            "name": name_norm,
            "value": value_norm,
            "persisted": bool(persist),
            "file_path": target_path,
        }

    def admin_delete_record_mutation(
        self,
        *,
        name: str,
        persist: bool = False,
        file_path: str | None = None,
    ) -> Dict[str, object]:
        """Brief: Delete an admin etc_hosts record from memory and optional file.

        Inputs:
          - name: DNS record owner.
          - persist: When True, remove matching rows from an editable hosts file.
          - file_path: Optional target file path when persist=True.

        Outputs:
          - Dict describing delete outcome.
        """

        name_norm = dns_names.normalize_name(name)
        if not name_norm:
            raise ValueError("name is required")

        target_path: str | None = None
        if persist:
            allowed_paths = self._admin_editable_file_paths()
            if not allowed_paths:
                raise ValueError(
                    "no editable file paths are configured: set "
                    "admin_editable_file_paths or file_paths in the plugin config"
                )
            if file_path is not None and str(file_path).strip():
                chosen = os.path.expanduser(str(file_path).strip())
                if chosen not in allowed_paths:
                    raise ValueError("file_path is not allowed by admin_editable_file_paths")
                target_path = chosen
            else:
                target_path = str(allowed_paths[0])

        # Remove the in-memory record BEFORE rewriting the file. The write can
        # trigger a watchdog reload that atomically swaps self.hosts to the
        # on-disk mapping; popping first keeps `deleted` deterministic instead
        # of racing that swap, which would otherwise drop the key and report
        # deleted=False even though the record was removed.
        removed = False
        lock = getattr(self, "_hosts_lock", None)
        if lock is None:
            removed = self.hosts.pop(name_norm, None) is not None
            self._entry_sources.pop(name_norm, None)
        else:
            with lock:
                removed = self.hosts.pop(name_norm, None) is not None
                self._entry_sources.pop(name_norm, None)

        if target_path is not None and os.path.exists(target_path):
            self._admin_rewrite_hosts_file(
                target_path,
                mutate=lambda lines: self._admin_delete_hosts_line(
                    lines, name_norm=name_norm
                ),
            )

        return {
            "name": name_norm,
            "deleted": bool(removed),
            "persisted": bool(persist),
            "file_path": target_path,
        }

    def _targets_ptr_hostname(self, ctx: PluginContext, hostname: str) -> bool:
        """Brief: Re-evaluate domain targets for PTR answers using PTR target name.

        Inputs:
          - ctx: PluginContext for the current query.
          - hostname: PTR target hostname from hosts mapping.

        Outputs:
          - bool: True when client/listener/domain targeting passes for the
            PTR target hostname; False otherwise.
        """
        domains_cfg = list(getattr(self, "_targets_domains", []) or [])
        domains_mode = str(getattr(self, "_targets_domains_mode", "any") or "any")
        if not domains_cfg or domains_mode == "any":
            return False

        target_name = dns_names.normalize_name(hostname)
        if not target_name:
            return False

        original_qname = getattr(ctx, "qname", None)
        try:
            setattr(ctx, "qname", target_name)
            return bool(self.targets(ctx))
        finally:
            try:
                setattr(ctx, "qname", original_qname)
            except Exception:  # pragma: no cover - defensive
                pass

    def client_host_for_ip(self, client_ip: str) -> str | None:
        """Brief: Return the hosts-file hostname for a client IP.

        Inputs:
            client_ip: Client IP address string (IPv4 or IPv6).

        Outputs:
            Hostname when the hosts file maps the address, otherwise None.

        Notes:
            The hosts map is swapped atomically on reload, so the lock-free
            read is safe and never blocks the query path.
        """

        owner = ip_to_reverse_owner(client_ip)
        if owner is None:
            return None
        hosts = getattr(self, "hosts", None) or {}
        return hosts.get(owner)

    def pre_resolve(
        self, qname: str, qtype: int, req: bytes, ctx: PluginContext
    ) -> Optional[PluginDecision]:
        """
        Brief: Return an override decision for A/AAAA/PTR when qname exists in hosts.

        Inputs:
            qname: Queried domain name (may include a trailing dot).
            qtype: DNS record type.
            req: Raw DNS request bytes.
            ctx: Plugin context.
        Outputs:
            PluginDecision("override") when domain is mapped and type is A/AAAA
            (using the stored IP) or PTR (using the stored hostname), otherwise
            None.

        """

        qname = dns_names.normalize_name(qname)
        reverse_qname = is_reverse_ptr_name(qname)

        # Safe concurrent read from the hosts mapping when a watcher may be
        # reloading it in the background.
        lock = getattr(self, "_hosts_lock", None)
        if lock is None:
            value = self.hosts.get(qname)
        else:
            with lock:
                value = self.hosts.get(qname)

        if not value:
            return None
        if not self.targets(ctx):
            if not (
                qtype == QTYPE.PTR and reverse_qname and self._targets_ptr_hostname(ctx, str(value))
            ):
                return None

        # Handle reverse lookups using the precomputed reverse entries.
        if qtype == QTYPE.PTR:
            if not reverse_qname:
                return None
            wire = make_ptr_response(
                req,
                str(value),
                int(self._ttl),
                qname=qname,
                log=logger,
            )
            if wire is None:
                return None
            return PluginDecision(action="override", response=wire)

        # Only A/AAAA lookups use the stored IP value.
        if qtype not in (QTYPE.A, QTYPE.AAAA):
            return None

        ip = value

        # If the requested type doesn't match the IP version we have, let normal
        # resolution continue (avoid constructing invalid AAAA from IPv4, etc.).
        if not ip_matches_qtype(str(ip), qtype):
            return None

        wire = make_a_aaaa_response(
            req,
            qtype,
            [str(ip)],
            int(self._ttl),
            qname=qname,
            log=logger,
        )
        if not wire:
            return None
        return PluginDecision(action="override", response=wire)

    class _WatchdogHandler(FileSystemEventHandler):
        """Brief: Internal watchdog handler that reloads hosts on file changes.

        Inputs:
          - plugin: EtcHosts instance to notify on changes.
          - watched_files: Iterable of concrete hosts file paths to track.

        Outputs:
          - None (invokes plugin._reload_hosts_from_watchdog when a watched path changes).
        """

        def __init__(
            self,
            plugin: "EtcHosts",
            watched_files: Iterable[pathlib.Path],
        ) -> None:
            super().__init__()
            self._plugin = plugin
            self._watched = {p.resolve() for p in watched_files}

        def _should_reload(self, src_path: Optional[str], dest_path: Optional[str] = None) -> bool:
            if not src_path and not dest_path:
                return False

            candidates = []
            if src_path:
                candidates.append(src_path)
            if dest_path:
                candidates.append(dest_path)

            for raw in candidates:
                try:
                    p = pathlib.Path(raw).resolve()
                except Exception:  # pragma: no cover - extremely defensive
                    continue
                if p in self._watched:
                    return True
            return False

        def on_any_event(self, event: FileSystemEvent) -> None:  # type: ignore[override]
            # Ignore directory-level events; we only care about concrete file writes.
            if getattr(event, "is_directory", False):
                return

            # Treat these event types as "writes". Many editors perform atomic
            # saves via create+move rather than in-place modification, so we
            # include "created" and "moved" in addition to "modified".
            event_type = getattr(event, "event_type", None)
            if event_type not in {"modified", "created", "moved"}:
                return

            src = getattr(event, "src_path", None)
            dest = getattr(event, "dest_path", None)
            if self._should_reload(src, dest):
                self._plugin._reload_hosts_from_watchdog()

    def _start_watchdog(self) -> None:
        """Brief: Start a watchdog observer to reload hosts files on change.

        Inputs:
          - None (uses self.file_paths)
        Outputs:
          - None
        """

        if Observer is None:
            logger.warning(
                "watchdog is not available; automatic /etc/hosts reload disabled",
            )
            self._observer = None
            return

        host_paths = [pathlib.Path(p).expanduser() for p in self.file_paths]
        watched_files = [p.resolve() for p in host_paths]
        directories = {p.parent.resolve() for p in host_paths}

        if not directories:
            self._observer = None
            return

        handler = self._WatchdogHandler(self, watched_files)
        observer = Observer()
        for directory in directories:
            try:
                observer.schedule(handler, str(directory), recursive=False)
                logger.debug("Watching %s", directory)
            except Exception as exc:  # pragma: no cover - log and continue
                logger.warning("Failed to watch directory %s: %s", directory, exc)

        observer.daemon = True
        observer.start()
        self._observer = observer

    def _start_polling(self) -> None:
        """Brief: Start a stat-based polling loop to detect hosts file changes.

        Inputs:
          - None (uses self.file_paths and self._poll_interval)
        Outputs:
          - None

        Example:
          Called from setup() when ``watchdog_poll_interval_seconds`` is > 0.
        """
        if self._poll_interval <= 0.0:
            return

        stop_event = getattr(self, "_poll_stop", None)
        if stop_event is None:
            # If no stop event is configured, do not start polling to avoid
            # leaking an unmanaged thread.
            return

        # Establish a baseline snapshot before the polling thread starts so the
        # first tick does not immediately trigger a redundant reload.
        try:
            _ = self._have_files_changed()
        except Exception:  # pragma: no cover - defensive logging only
            logger.debug("EtcHosts: failed to establish polling baseline", exc_info=True)

        thread = threading.Thread(target=self._poll_loop, name="EtcHostsPoller")
        thread.daemon = True
        thread.start()
        self._poll_thread = thread

    def _poll_loop(self) -> None:
        """Brief: Background loop that periodically checks for file changes.

        Inputs:
          - None
        Outputs:
          - None
        """
        stop_event = getattr(self, "_poll_stop", None)
        interval = getattr(self, "_poll_interval", 0.0)
        if stop_event is None or interval <= 0.0:
            return

        while not stop_event.is_set():
            try:
                if self._have_files_changed():
                    self._reload_hosts_from_watchdog()
                condition_log.note_condition_ok(
                    self,
                    "poll-loop",
                    "EtcHosts polling loop recovered",
                )
            except Exception as exc:  # pragma: no cover - defensive logging
                condition_log.note_condition_failure(
                    self,
                    "poll-loop",
                    "Error during hosts polling loop: %s",
                    exc,
                )

            # Wait with wakeup on stop event or timeout.
            stop_event.wait(interval)

    def _have_files_changed(self) -> bool:
        """Brief: Detect whether any configured hosts files have changed on disk.

        Inputs:
          - None (uses self.file_paths)
        Outputs:
          - bool: True if the current stat snapshot differs from the last one.

        Example:
          First invocation after setup() returns True and records baseline
          snapshot; subsequent calls only return True when a file's inode,
          size, or mtime changes.
        """
        snapshot: list[_StatSnapshotEntry] = []
        for fp in self.file_paths:
            try:
                st = os.stat(fp)
            except FileNotFoundError:
                snapshot.append((fp, None))
            except OSError as exc:
                # Other OS-level errors are logged but do not crash the poller.
                condition_log.note_condition_failure(
                    self,
                    f"stat:{fp}",
                    "Failed to stat hosts file %s: %s",
                    fp,
                    exc,
                )
                snapshot.append((fp, None))
            else:
                condition_log.note_condition_ok(self, f"stat:{fp}")
                snapshot.append((fp, (st.st_ino, st.st_size, st.st_mtime)))

        last = getattr(self, "_last_stat_snapshot", None)
        if last is None or snapshot != last:
            self._last_stat_snapshot = snapshot
            return True
        return False

    def _schedule_debounced_reload(self, delay: float) -> None:
        """Brief: Schedule a one-shot deferred reload after a minimum interval.

        Inputs:
          - delay: Seconds to wait before attempting the reload.

        Outputs:
          - None

        Example:
          Called internally when multiple watchdog events arrive within
          ``watchdog_min_interval_seconds``; coalesces them into a single
          reload instead of dropping later changes.
        """
        if delay <= 0.0:
            # If there is effectively no delay, fall back to an immediate
            # reload attempt.
            self._reload_hosts_from_watchdog()
            return

        lock = getattr(self, "_reload_timer_lock", None)
        if lock is None:
            # During teardown ``close()`` may have removed timer state;
            # in that case we simply avoid scheduling new work.
            return

        with lock:
            timer = getattr(self, "_reload_debounce_timer", None)
            if timer is not None and getattr(timer, "is_alive", lambda: False)():
                # A timer is already scheduled; let it perform the reload.
                return

            def _timer_cb() -> None:
                # Re-enter the normal reload path; by the time this fires the
                # minimum interval will have elapsed, so the reload will be
                # performed.
                try:
                    self._reload_hosts_from_watchdog()
                    condition_log.note_condition_ok(
                        self,
                        "deferred-reload",
                        "EtcHosts deferred reload recovered",
                    )
                except Exception as exc:  # pragma: no cover - defensive logging
                    condition_log.note_condition_failure(
                        self,
                        "deferred-reload",
                        "Error during deferred hosts reload from watchdog: %s",
                        exc,
                    )

            timer = threading.Timer(delay, _timer_cb)
            timer.daemon = True
            self._reload_debounce_timer = timer
            timer.start()

    def _reload_hosts_from_watchdog(self) -> None:
        """Brief: Safely reload hosts mapping in response to watchdog events.

        Inputs:
          - None
        Outputs:
          - None

        Notes:
          - Applies a minimum interval between reloads (configurable via
            ``watchdog_min_interval_seconds``) to avoid continuous reload
            loops when the act of reading the hosts file itself generates
            further filesystem events.
          - When multiple events arrive within the minimum interval, schedules
            a single deferred reload instead of dropping the later events.
        """
        now = time.time()
        last_ts = getattr(self, "_last_watchdog_reload_ts", 0.0)
        min_interval = getattr(self, "_watchdog_min_interval", 1.0)
        elapsed = now - last_ts

        # Fast path: if we reloaded very recently, schedule a deferred reload
        # instead of skipping outright. This coalesces rapid events while still
        # ensuring that at least one reload happens after the interval.
        if elapsed < min_interval:
            remaining = max(min_interval - elapsed, 0.0)
            logger.debug(
                "Deferring hosts reload for %.3fs; last reload was %.3fs ago",
                remaining,
                elapsed,
            )
            self._schedule_debounced_reload(remaining)
            return

        self._last_watchdog_reload_ts = now
        logger.info("Reloading hosts mapping due to filesystem change")
        try:
            self._load_hosts()
            condition_log.note_condition_ok(
                self,
                "watchdog-reload",
                "EtcHosts watchdog reload recovered",
            )
        except Exception as exc:  # pragma: no cover - defensive logging
            condition_log.note_condition_failure(
                self,
                "watchdog-reload",
                "Failed to reload hosts from watchdog event: %s",
                exc,
            )

    def close(self) -> None:
        """
        Brief: Stop any background watchers and release resources.

        Inputs:
          - None
        Outputs:
          - None
        """
        observer = getattr(self, "_observer", None)
        if observer is not None:
            try:
                observer.stop()
                observer.join(timeout=2.0)
            except (
                Exception
            ):  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
                pass
            self._observer = None

        # Stop polling loop, if configured.
        stop_event = getattr(self, "_poll_stop", None)
        if stop_event is not None:
            try:
                stop_event.set()
            except (
                Exception
            ):  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
                pass

        poll_thread = getattr(self, "_poll_thread", None)
        if poll_thread is not None:
            try:
                poll_thread.join(timeout=2.0)
            except (
                Exception
            ):  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
                pass
            self._poll_thread = None

        # Cancel any outstanding deferred reload timer so it does not fire
        # after resources have been torn down.
        timer = getattr(self, "_reload_debounce_timer", None)
        if timer is not None:
            try:
                timer.cancel()
            except (
                Exception
            ):  # pragma: no cover - defensive: low-value edge case or environment-specific behaviour that is hard to test reliably
                pass
            self._reload_debounce_timer = None
