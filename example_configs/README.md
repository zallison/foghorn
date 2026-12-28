# Example Configurations

Ready-to-run example Foghorn configurations. Each `*.yaml` file here is validated
against the JSON Schema by `tests/test_config_schema.py`, so these are known-good
starting points. Copy one, edit the paths / IPs / hostnames / secrets to match your
environment, and run it:

```bash
foghorn --config example_configs/simple.yaml
```

Notes:

- Files reference `${VAR}` / `$VAR` interpolation; some editors flag these as schema
  errors even though Foghorn loads them correctly (see the
  [configuration reference](../docs/configuration.md#variables)).
- Several examples reference optional services (Redis, MySQL/MariaDB, PostgreSQL,
  MQTT, InfluxDB, Keycloak, the Docker socket, Kubernetes, Proxmox, UniFi). Foghorn's
  startup backend preflight is fail-closed: if a configured backend is unreachable,
  startup aborts. Run the service or trim that backend/plugin before starting.
- `keys/` holds development-only TLS and zone-signing key material used by the
  examples and the Makefile helpers — never use these in production.
- Regenerate the schema with `make schema` after changing config models; keep any new
  example schema-valid.

## Getting started

- `smallest_example.yaml` — the smallest viable config: one upstream, empty listener.
- `simple.yaml` — a practical small server: UDP listener on `5353`, DoT + UDP
  upstreams, `docker-hosts` and `etc-hosts` plugins, debug logging.
- `variables.yaml` — variable interpolation across `filter` and greylist plugins.

## Full reference

- `server_all_options.yaml` — annotated configuration covering nearly every
  `server` / `upstreams` / `logging` / `stats` option; the canonical field reference.
- `kitchen_sink.yaml` — a broad example combining many plugins and sections.

## Network: listeners and upstreams

- `net_listen_udp_tcp.yaml` — classic UDP/TCP listeners.
- `net_listen_dot.yaml` — DNS-over-TLS listener with TLS material.
- `net_listen_multi_interfaces.yaml` — bind listeners on multiple interfaces.
- `net_upstream_dot.yaml` — DoT upstream.
- `net_upstream_mixed.yaml` — mix plain and DoT/DoH upstreams.
- `net_dnssec_modes.yaml` — DNSSEC `mode` / `validation` examples.

## Cache backends

- `cache_in_memory_ttl.yaml` — the default in-memory TTL cache.
- `cache_sqlite3.yaml` — SQLite cache.
- `cache_redis.yaml` — Redis cache.
- `cache_mysql_mariadb.yaml` — MySQL/MariaDB cache.
- `cache_postgres.yaml` — PostgreSQL cache.
- `cache_customize_caches.yaml` — tune decorated helper caches via `server.cache.func_caches`.
- `cache_none.yaml` — disable caching.

## Logging and stats

- `logging/query_log_hardening.yaml` — query-log flood-hardening profile
  (retention, sampling, dedupe); see [query-log hardening](../docs/query-log-hardening.md).
- `stats_mysql_only.yaml` — statistics persisted to MySQL.
- `stats_dual_sqlite_mysql.yaml` — two stats backends (SQLite + MySQL).

## Secrets

- `secrets_inline.yaml` — inline (in-config) secrets for fixtures / tightly controlled
  environments.
- `secrets_file.yaml` — file-backed secrets with TSIG + admin token + TLS references.
- `secrets_catalog.yaml` — file-backed secrets catalog (JSON / JSONL / JSONC / YAML).
- `secrets_enable_tls.yaml` — secrets backends + `enable_tls` + admin API auth.
- `secrets_keycloak.yaml` — secrets fetched from a Keycloak server via its Admin REST API.
- `secrets_mysql_mariadb.yaml` — secrets split across file + MySQL backends.

See [secrets backends](../docs/plugins/secrets.md) for the full model.

## Plugins

- `plugin_access_control.yaml` — IP allow/deny (`acl`).
- `plugin_etc_hosts.yaml` — hosts-file records (`etc_hosts` / `hosts`).
- `plugin_filedownloader_and_filter.yaml` — download blocklists then filter (`lists` + `filter`).
- `plugin_filter.yaml` — domain/IP/pattern filter (`filter`).
- `plugin_custom_records.yaml` — custom inline records (`zone_records`).
- `plugin_zone.yaml` — ZoneRecords full-ish config (`zone`).
- `plugin_zone_records_axfr.yaml` — ZoneRecords serving AXFR.
- `plugin_zone_update.yaml` — DNS UPDATE (RFC 2136) on ZoneRecords.
- `plugin_zone_update_all_options.yaml` — DNS UPDATE with all options.
- `zone_update_tsig_keys.yaml` — external TSIG key list for `dns_update` (schema fragment, not a full config).
- `zone_update_tsig_key_source_file.yaml` — example TSIG key-source file (schema fragment).
- `plugin_upstream_router.yaml` — per-domain upstream routing (`router`).
- `plugin_dns_rebinding.yaml` — DNS rebinding protection (`dns_rebinding`).
- `plugin_rate_limit.yaml` — rate limiting (`rate`).
- `plugin_mdns.yaml` — mDNS / Bonjour bridge (`mdns`).
- `plugin_kubernetes_hosts.yaml` — Kubernetes pod/service names (`kubernetes_hosts`).
- `plugin_proxmox_hosts.yaml` — Proxmox VM/LXC names (`proxmox_hosts`).
- `plugin_unifi_hosts.yaml` — UniFi client/device names (`unifi_hosts`).
- `plugin_flaky_server.yaml` — flaky-upstream simulator (`flaky`).
- `plugin_examples.yaml` — example resolver plugins.
- `plugin_greylist.yaml` — greylist example plugin.
- `plugin_new_domain_filter.yaml` — new-domain WHOIS filter (`new_domain`).
- `plugin_profiles_example.yaml` — plugin configuration profiles (`config.profile`).
- `plugins/echo.yaml` — echo plugin (`echo`).

Per-plugin configuration is explained in the [plugin cookbook](../docs/plugin-cookbook.md)
and the individual docs under `docs/plugins/resolve/`.

## AXFR / zone transfers

- `axfr_server.yaml` and `axfr_client.yaml` — a primary/secondary pair.
- `axfr/server.yaml` and `axfr/client.yaml` — the same primary/secondary pair kept
  side by side (`primary.yaml` / `secondary.yaml` naming in their headers).
- `bind/` — BIND-style zone fixtures (`axfr_upstream`, `axfr_downstream`) used by the
  AXFR examples.

See [RFC notes](../docs/RFCs.md) for AXFR/IXFR behavior.

## Support files

- `keys/` — development TLS CA, server certificates, and zone-signing (ZAA) key
  material referenced by the examples and Makefile TLS helpers. Development only.
- `lists/` — sample `blocklist.txt` / `allowlist.txt` for the `lists` / `filter` plugins.
- `zone_record_example.txt` — sample pipe-delimited records file for ZoneRecords
  `file_paths` (`<domain>|<qtype>|<ttl>|<value>`).
- `api-request-audit.sqlite3` — sample SQLite database written by the admin
  request-audit feature (default path under the data root).

## See also

- [README](../README.md) — project overview and quick start.
- [Configuration reference](../docs/configuration.md) — every key explained.
- [Plugin cookbook](../docs/plugin-cookbook.md) — every plugin with minimal configs.
- [Sample configurations](../docs/sample-configs.md) — scenario profiles.
