# Changelog

All notable changes to this project will be documented in this file.


## [Unreleased]

### Added
- `upstreams.use_os_upstreams`: use the OS-configured DNS resolvers
  (`/etc/resolv.conf` on Linux/BSD, `scutil --dns` on macOS, Windows DNS client
  list) as UDP/53 upstreams. Exclusive with `upstreams.endpoints`/`backup`;
  startup fails when a discovered upstream would loop back into Foghorn's own
  UDP/53 listener. The loop check runs pre-bind against the configured listen
  address and post-bind against the socket address the kernel actually assigned
  (`getsockname()`), with per-upstream kernel probes deciding wildcard
  coverage; reloads re-check discovered resolvers against the actually-bound
  socket. Discovery helpers now live in `foghorn.config.os_upstreams` and are
  shared with `foghorn init` seeding.
- TLS listeners and Docker client TLS accept either separate `cert_file`/`key_file`
  (or `tls_cert`/`tls_key`) **or** one combined PEM containing both a
  `CERTIFICATE` and `PRIVATE KEY` block. Shared helpers live in
  `foghorn.utils.pem_tls` (split/combine/normalize/`load_cert_chain_paths`).
  Secrets `materialize_tls_paths` completes pairs from a single combined path;
  `resolve_tls_material` can extract cert vs key blocks from a combined blob.
- Admin `GET /api/v1/plugins/available`: discovery-backed list of addable plugin types with `type`, `name`, `module`, `description`, `aliases`, and `has_config_model` (no hardcoded menu).
- `scripts/migrate_dnssec_key_files.py`: idempotent in-place rename of legacy `K<apex>.{ksk,zsk}.key` (and companion meta) files to `domainkey_<apex>.…` (`--dry-run` supported).
- Shared `foghorn.plugins.sql_reconnect` helpers for MySQL/MariaDB and PostgreSQL connection-loss detection and bounded reconnect/retry (rate-limited outage warnings); SQLite backends gain bounded lock-contention retries (no reconnect). Wired through cache TTL, query-log, and stats SQL stores so transient DB outages no longer drop writes permanently.
- Owner-only admin token handoff file (`foghorn.utils.token_handoff`): auto-generated `server.http.auth.token` written mode 0600 under `/run/user/<uid>/` (or `FOGHORN_TOKEN_FILE` / `/tmp` fallback), removed on shutdown; `foghorn token` CLI prints the token only when the invoking uid owns the file.
- TSIG `server.features.tsig.min_algorithm` (default floor remains HMAC-SHA256 when unset): reject weaker algorithms below the configured floor; require-mode TSIG aborts startup when zero keys resolve.
- Shared `foghorn.utils.type_coercion` helpers (`as_list` / `as_int` / `as_float`) for best-effort parsing of raw untyped configuration values across caches, limits, and plugins.
- Makefile TLS helpers: `SAN_EXTRA` subjectAltName entries and `KEY_PREFIX` for generated server key/cert basenames; CSR signing copies X.509 extensions.
- Makefile TLS helpers: `ssl-cert-pem` and `ssl-client-cert-pem` additionally write separate cert/key PEM files (`${SERVER}.cert.pem` / `${SERVER}.key.pem`, plus client equivalents) via `openssl x509` / `openssl pkey`, so consumers that configure `cert_file` / `key_file` separately (e.g. Foghorn `server.http`) can use them directly; `ssl-clean-keys` now also removes `*.pem` files.
- Query-log server stamping: the sqlite, mysql/mariadb and postgres backends each gain a `server_id` column stamped on every inserted row — configured per backend via `logging.backends[].config.server_id`, defaulting to `socket.gethostname()` — existing databases are migrated offline via the per-backend scripts (`scripts/migrate_query_log_client_host.py` for sqlite, `scripts/migrate_query_log_postgresql.py` for postgres, `scripts/migrate_query_log_mysql.py` for mysql/mariadb; all idempotent, `--dry-run` supported) and fail closed at startup with a clear error naming the missing columns until migrated, query-log CSV/JSONL exports gain the `server_id` field/column, and `server_id` joins the group-by allowlist of `/api/v1/query_log/aggregate`, so admins can see which front-end instance answered each query and chart the server share.
- Per-plugin activity endpoint covers the MySQL/MariaDB and ported SQLite query-log backends: both stores gain `plugin_query_activity()` (blocks in window/all-time, window queries, dense deny-rate series, top blocked domains attributed via result_json source/plugin labels with LIKE-metacharacter escaping), so instances on `backend: mysql` or the default SQLite backend chart filter activity instead of answering `{"status": "disabled"}`.
- Plugin admin UI consistency: ZoneRecords gains `get_admin_pages()` (page kind `zone_records`) so its admin card links a Documentation page; every resolve-plugin descriptor now carries `kind` (RateLimit, AccessControl, DockerHosts, EtcHosts, KubernetesHosts, ProxmoxHosts, UniFi, mDNS) so plugin cards and the sidebar show a kind badge and icon for all plugins; the Kubernetes admin page kind `k8s_hosts` becomes `kubernetes_hosts` so its documentation resolves to `kubernetes_hosts.md`.
- Cache and FileDownloader admin documentation: the in-memory-TTL/sqlite cache backends and FileDownloader expose `get_admin_pages()` (page kinds `cache` / `file_downloader`), so admin plugin cards link a Documentation page; the CachePlugin base now carries a canonical `name` of `cache`; adds `docs/plugins/cache.md` covering cache backends/aliases, `server.cache` configuration, eviction policies, and hit/miss statistics.
- Per-query latency lands in the query log: every backend accepts `latency_ms` on insert (sqlite/mysql/mariadb/postgres gain the column via the per-backend offline migration scripts; the legacy `StatsSQLiteStore` too), aggregate buckets carry `avg_latency_ms`/`max_latency_ms` (SQL AVG/MAX skip NULL rows), and `status` joins the group-by allowlist — the admin UI charts hit rate and latency trend per time bucket from these.
- `/api/v1/stats` and `/stats` expose `latency_buckets`: per-bin counts from the cumulative latency histogram (25 log-ms bins plus a ≥ 10 s overflow entry with `upper_ms` null), powering the admin UI latency-distribution chart; summary `latency` keys unchanged.
- Query-log client-host stamping: resolve plugins expose `BasePlugin.client_host_for_ip()` (EtcHosts hosts map, DynamicHostsPlugin/UniFi/Kubernetes/Proxmox reverse maps, ZoneRecords PTR via non-blocking read); `foghorn.main` builds a provider that stamps only private-range IPs (first plugin hit wins, per-plugin exceptions isolated). Every `insert_query_log` backend accepts `client_host` (sqlite persists it via the offline migration script; others accept it for signature parity); query-log exports gain `client_host` and `latency_ms` columns. Offline migration: `scripts/migrate_query_log_client_host.py` (sqlite), `scripts/migrate_query_log_postgresql.py`, `scripts/migrate_query_log_mysql.py` — all idempotent with `--dry-run`; backends fail closed at startup with a clear error naming the missing columns until migrated.
- Query-log latency filtering and percentiles: admin query-log list/export accept `min_latency_ms`/`max_latency_ms` inclusive bounds (NULL-latency rows never match; sqlite/mysql/postgres); dense aggregate buckets gain nearest-rank `p50_ms`/`p90_ms`/`p99_ms` (sqlite window functions, postgres `percentile_disc`, MySQL/MariaDB capped raw-sample fetch bounded by `MAX_QUERY_LOG_LATENCY_SAMPLES`).
- Per-plugin activity endpoint `GET /api/v1/plugins/{plugin_name}/activity`: blocks in window/all-time, window queries, deny-rate percent, dense time-series buckets, and top blocked domains attributed via `result_json` source/plugin labels (sqlite implementation); returns `{"status": "disabled"}` when no stats store with activity support is attached.
- Filter admin UI: `get_admin_pages()` (page kind `filter`) plus `get_admin_ui_descriptor()` (order 78) and an enriched `get_http_snapshot()` summary (default policy, deny response, TTL, timezone, blocked/allowed domain counts, pattern/keyword/IP/network/time-rule counts) so the plugin appears in the admin plugin list with a Documentation page.
- UnifiHosts `strip_mac_suffix` (default `true`): drop trailing full/partial MAC tails from UniFi client/device names before DNS labels are published (e.g. `Ryan's Laptop 00:FF` → `ryan-s-laptop`); set `false` to keep the previous MAC-in-label behavior.
- DANE/TLSA operator guide `docs/dane-tlsa-records.md`; RFCs 6698/7671 documented as publish/serve via ZoneRecords + DNSSEC signing (Foghorn is not a DANE TLS client). ZoneRecords and DESCRIPTION note TLSA/SSHFP/OPENPGPKEY and related security RRtypes under auto/offline signing.
- DNS query input validation (`foghorn.servers.query_validation`): Pydantic `ValidatedQuestion` rejects unsafe/overlong qnames, invalid qtypes, control characters, backslash/octal escapes, and malformed wire messages before gate/cache/upstream work.
- Resolve-core `Validate` stage after parse returns FORMERR for invalid questions; DoH maps the same failures to HTTP 400 before resolver dispatch.
- TSIG unknown-key / gate paths validate attacker-controlled key names and omit unsafe names from reflected errors and stats meta.
- Admin request models reuse shared qname validation for owner-name query params (wildcards still rejected on admin paths).
- `server.require_rate_limit` (default `false`): when true, abort startup if exposed (non-loopback) listeners lack an enabled rate-limiting plugin; when false, keep warn-only behavior.
- Webserver `is_sensitive_key` regex redaction for secret-like config keys (e.g. `cert_pem`, `api_key`, `cookie_secret`) beyond the explicit redact list; config dump display uses the same helper.
- Human-readable config units via `foghorn.utils.human_units` (`parse_bytes` / `parse_duration_seconds`) and Pydantic `BytesInt` / `SecondsInt` / `SecondsFloat` fields, with tree-wide coercion during config load (e.g. `10MB`, `30s`).
- Secrets backend family (`secrets.backends[]`): pluggable multi-backend store for TLS PEMs, TSIG keys, API tokens, and DNSSEC KSK/ZSK material (`inline`, `file`, and `mysql`/`mariadb` modules) with a process-wide router, startup/reload/shutdown lifecycle, and consumer refs (`token_secret`, `cert_secret`/`key_secret`/`ca_secret`, TSIG `key_sources type: secrets`, zone `dnssec_signing.secrets`).
- Inline secrets backend (`module: inline`): embed token/TSIG/TLS/DNSSEC material directly in config; rejects filesystem path fields and directs operators to `file` for path-backed secrets.
- JSON secrets backend (`module: json`; aliases `json`, `json_files`): load secrets catalogs from local `.json`/`.jsonl`/`.ndjson`/`.jsonc` files (JSONC = `//` and `/* */` comments plus trailing commas, no new dependency); document shapes include entry arrays, `entries`/`secrets` wrappers, single entries, and `{label: entry}` mappings; entry fields follow the inline/file conventions (token/tsig/tls/dnssec/gnupg, nested TLS `values: {cert, key, ca}`, and `*_file` path fields); scoped `<file>:<id>` lookups disambiguate ids across files; `put()` is in-memory only (source files are never rewritten); explicit files fail fast when missing/malformed/duplicated, dir-discovered files warn and skip. Docs: `docs/plugins/secrets.md`; example: `example_configs/secrets_json.yaml`.
- `server.http` / `server.listen.dot` / `server.listen.doh` `enable_tls`: explicit TLS on/off with common boolean aliases; unset keeps auto behavior from certificate material, while `false` with certs/secrets/generate configured fails validation.
- Admin Basic auth `server.http.auth.password_secret` (and mapping-form `auth.password` secret refs): resolve the Basic password from secrets backends when no inline password is set.
- Shared cachetools mutators `set_cachetools_ttl` / `set_cachetools_maxsize` in `foghorn.utils.register_caches`; admin/web cache override paths use them so TTL/maxsize updates apply through public setters or private backing fields.
- Shared dynamic-hosts endpoint helpers in `hosts_common` (`parse_endpoint_host_ips`, `parse_endpoint_ttl`, `endpoint_label`, `min_positive_interval`) and reload-interval derivation from per-endpoint intervals.
- KubernetesHosts and ProxmoxHosts optional `endpoints[].id` for operator-facing logs/labels (API URL remains available for stable condition keys).
- UnifiHosts resolve plugin (`foghorn.plugins.resolve.unifi_hosts`): indexes UniFi Network clients/devices via the Integration API (`X-API-KEY`), builds forward/reverse maps, and answers matching A/AAAA/PTR/TXT queries in `pre_resolve`.
- Admin snapshot route for UnifiHosts: `GET /api/v1/plugins/{plugin_name}/unifi_hosts`, plus generic `/snapshot` via `get_http_snapshot()`.
- Example configs `example_configs/plugin_unifi_hosts.yaml` and `example_configs/secrets_enable_tls.yaml` (secrets backends with TLS listeners and admin auth).
- Downstream QUERY TSIG `server.features.tsig.mode: passthrough`: skip local verify/re-sign; when client TSIG is present, bypass cache and forward the original signed wire upstream, returning upstream TSIG as-is.
- Forward-mode upstream client TSIG via per-endpoint `upstreams.endpoints[].tsig` / backup endpoints (`name`/`secret`/`algorithm`): Foghorn signs outbound QUERY and verifies responses (skipped during client passthrough).
- Shared TSIG helpers: `apply_client_tsig_to_response`, `normalize_upstream_tsig_config`, `sign_query_wire_tsig`, `verify_response_tsig_wire`.
- Stats config model fields previously runtime-only: `stats.log_level` (default `info`), `stats.track_uniques` (default `true`), `stats.sigusr1_resets_stats` / `stats.sigusr2_resets_stats` (default `false`); schema regenerated.
- Full operator DNSSEC trust-anchor wiring: `server.dnssec.trust_anchor_mode` (`static`|`rfc5011`), `trust_anchor_store_path`, hold-down days, and `trust_anchors[]` (DNSKEY/DS) applied at startup and runtime reload (examples under `server.dnssec`).
- RFC 5011 **live update path**: after an authenticated root DNSKEY RRset validates, Foghorn updates the on-disk trust-anchor store (add/promote/remove hold-downs) and refreshes TA caches.
- Custom trust anchors: root DNSKEY supplements plus non-root DNSKEY/DS islands of trust for local validation.
- Shared `apply_dnssec_validation_runtime` / `configure_trust_anchors_from_dnssec_cfg` helpers used by `main` and reload snapshot apply.
- Admin `auth.mode=token` optionally accepts browser-friendly HTTP Basic `foghorn:<token>` via `server.http.auth.allow_basic_token` (default `true`) in addition to Bearer and `X-API-Key`; when enabled, 401 responses advertise `WWW-Authenticate: Bearer, Basic realm="foghorn"`.
- Admin `auth.mode=token` also accepts configured Basic username/password credentials (inline `password`, mapping-form password refs, or `password_secret`) alongside Bearer/`X-API-Key`/`foghorn:<token>`; secret refs resolve at request time and fail closed if resolution fails.
- MQTT query-log backend configures a Last Will `log_disconnect` event on the meta topic before connect so brokers can signal unexpected client drops.
- Config models expose structured fields previously only runtime-known: `server.resolver.search`, DNSSEC trust-anchor knobs, `server.http` logs/CORS/audit/admin_rate_limit/www_root/TTLs, `stats` reporter/ignore blocks, upstream endpoint `id`, and `server.cache.func_caches` (preferred over deprecated `modify`/`decorated_overrides`).
- KubernetesHosts resolve plugin (`foghorn.plugins.resolve.kubernetes_hosts`): indexes Kubernetes Services and Pods via the API (in-cluster service account, kubeconfig, or explicit api_server + token and/or mTLS), builds forward/reverse maps, and answers matching A/AAAA/PTR/TXT queries in `pre_resolve`. Uses `requests` only (no official Kubernetes client). Supports multi-endpoint config, namespace/label selectors, optional DNS suffix, poll interval, and TXT metadata on answers.
- Admin plugin docs endpoint: `GET /api/v1/plugin_docs/{doc_name}` serves Markdown documentation from the repo `docs/plugins/` tree (resolve entries preferred, `FOGHORN_DOCS_DIR` overrides the lookup) so admin UIs can render plugin docs without shipping bundled copies; unknown or unsafe names 404.
- Admin snapshot routes for KubernetesHosts: `GET /api/v1/plugins/{plugin_name}/k8s_hosts` and `/kubernetes_hosts`, plus generic `/snapshot` via `get_http_snapshot()`.
- Example config `example_configs/plugin_kubernetes_hosts.yaml` for in-cluster Service/Pod DNS publishing.
- KubernetesHosts inventory caps `max_list_pages` (default 50) and `max_list_items` (default 20000); oversized list reloads abort and keep the previous host maps.
- SSHKeys `initial_scan_background` (default true) and `initial_scan_deadline_seconds` (default 120) for non-blocking startup scans with a bounded wait.
- Shared hosts DNS helpers in `hosts_common` (A/AAAA/PTR/TXT builders, reverse-name utilities) used by etc_hosts and mdns.
- DockerHosts and KubernetesHosts honor a provider-neutral `dns_name` label (configurable via `dns_name_label`) so stable DNS names work even when container/pod names are random.
- DockerHosts optional endpoint `id` for logs, snapshots, and TXT output.
- ProxmoxHosts endpoint `tls_server_name` (aliases `tls_name`, `server_name`) for SNI / expected certificate hostname via the shared HTTPS session helper.
- Shared `hosts_common` helpers for DNS hostname validation, multi-value label extraction, SNI-aware `requests` sessions, and one-shot insecure-TLS notices.
- Shared `foghorn.utils.rate_limit` helpers (token bucket, fixed 1s window counter, concurrent slots) used by ZoneRecords AXFR and DNS UPDATE.
- FileDownloader per-URL `id` / `url_id` so operator logs and errors can identify sources without raw URLs.
- CLI actions beyond serve: `init`, `status`, `config`, `service`, and `reload` in `foghorn.cli_actions`, with PID file helpers for serve/status/reload.
- Admin snapshot routes for ProxmoxHosts: `GET /api/v1/plugins/{plugin_name}/proxmox_hosts`.
- DNSSEC validator TTL-bounded DNSKEY/DS caches (entry and size caps), DNSKEY material matching, and DS/RRSIG fetch helpers for root trust-anchor checks.
- Config parser wraps file/YAML failures in actionable `ValueError` messages (undefined aliases include name, path, and anchor hints).
- Plugin hook priorities accept bare `int` or `{priority: int}` mapping nodes.
- Background auto-refresh for the admin UI live-data pages (dashboard, top lists, query log): a topbar interval select (Off/10s/30s/1m/5m, default 30s, persisted per page in localStorage) drives a shared scheduler polling the existing `/api/v1/*` endpoints; changed `[data-body]` regions swap in place via `FH.softSwap` (no flicker, focus and scroll preserved, a region holding the focused element is deferred), while unanchored toolbars (search, chips, filters, pagination controls) are never swapped between polls. Failed polls keep the last good data on screen with a topbar freshness badge (amber "retrying", escalating to "stale" once data ages past two intervals) and 2^n retry backoff capped at 5 minutes; polling pauses while the tab is hidden and every poller comes due on return, and the manual topbar refresh resets poller timers and the stale posture.
- Keycloak secrets backend (`module: keycloak`): fetch TLS PEMs, TSIG keys, tokens, credentials, and DNSSEC material from a Keycloak server via its Admin REST API; each Foghorn secret id maps to a Keycloak attribute `<attribute_prefix><id>` (default `foghorn.`) on a configured entity (`entity` selector; `source: user` locates by username then id, `source: client` by exact clientId), whose first value is a JSON catalog-shape object or a plain string treated as type `token`; client-credentials (`client_id`/`client_secret`) or resource-owner (`username`/`password`) auth with a cached Bearer token refreshed once on 401/expiry, optional CA bundle (`verify`) and mTLS (`client_cert`/`client_key`) connection TLS contained under `server.data_root`, malformed attributes warn-and-skip, and read-only `put()` (Keycloak stays the source of truth). Docs: `docs/plugins/secrets.md`; example: `example_configs/secrets_keycloak.yaml`.
- Query-log listener stamping: every query-log row records the receiving listener's effective bind address (`listener_id`, `host:port`) and transport name (`protocol`: `udp`/`tcp`/`dot`/`doh`). The resolve pipeline stamps both into the result meta, a startup-populated listener registry (`foghorn.servers.listener_identity`) maps each listener to its bind address for all transports, and every `insert_query_log` backend persists them (sqlite/mysql/postgres gain the columns via the per-backend offline migration scripts; mongodb stores fields; influxdb tags them; json/mqtt include them in the payload). Readable backends return `listener_id`/`protocol` (and `source`) as top-level item keys, and `/api/v1/query_log` plus `/api/v1/query_log/aggregate` accept `listener_id`/`protocol` filters with both joining the group-by allowlist, so admins can attribute queries to a listener/transport and chart shares.
- Added a nested `tls` block (`ca_file`, `cert_file`, `key_file`, `verify`, `verify_identity`, `allow_insecure`) for the MySQL/MariaDB cache plugin, stats/query-log backend, and secrets backend. Paths accept `~`, are resolved to absolute paths, and are validated for existence/readability at load time; they map to driver `ssl_*` connect kwargs (`ssl_verify_cert` is set explicitly because both drivers default it to `false`; `ssl_verify_identity` is opt-in via `verify_identity`). **Breaking for MySQL configs:** `tls` is required; set `tls.allow_insecure: true` for explicit plaintext, otherwise configure CA/cert material. Backends log INFO when TLS is enabled and WARN when plaintext is used via `allow_insecure`.
- Plaintext-connection detection for remote storage. Secrets backends are classified `local`/`encrypted`/`plaintext` by a `connection_security()` hook (custom dotted-path backends default to `plaintext`, fail closed); a plaintext secrets backend aborts startup with a clear error unless top-level `secrets.allow_insecure: true` is set, then it loads with a warning (the check ignores `abort_on_failure` and runs before the backend connects). `MySqlSecrets` gains the same nested `tls` block as the cache/stats MySQL backends so "add TLS" is an actionable fix; keycloak classifies by url scheme (`https://` encrypted). Cache/stats backends log a one-line warning at connect when unencrypted: postgres (no ssl* kwargs or `sslmode=disable`), mongodb (no tls/ssl option in uri or kwargs), redis (`redis://` url or the host/port form; `rediss://` and `unix://` exempt), influxdb (non-`https://` write_url), and memcached/mqtt (no TLS knob yet — the warning says so). FileDownloader warns once per unique `http://` URL entry, deduped across refresh cycles. Shared wording/heuristics live in `foghorn.plugins.connection_warnings`; docs: `docs/plugins/secrets.md`; example updated: `example_configs/secrets_mysql_mariadb.yaml`.
- Nested `tls` block for the PostgreSQL backends (cache `server.cache` and stats/query-log `logging.backends[]`): `ca_file`, `cert_file`, `key_file`, `verify`, `verify_identity`, `allow_insecure`, parsed by the shared `foghorn.plugins.postgres_tls` helper — option keys and fail-closed validation mirror `foghorn.plugins.mysql_tls` — and mapped to libpq-style connect kwargs (`ca_file`→`sslrootcert`, `cert_file`→`sslcert`, `key_file`→`sslkey`; `verify`/`verify_identity` select `sslmode` verify-ca/require/verify-full). Explicit `tls` fields take precedence over `connect_kwargs`; backends log INFO when TLS is enabled and WARN when plaintext is allowed via `allow_insecure`. **Breaking for PostgreSQL configs:** TLS is required by default — configure CA material or set `tls.allow_insecure: true`; the postgres heuristic in `foghorn.plugins.connection_warnings` is replaced by this explicit block. Example updated: `example_configs/cache_postgres.yaml`.
- MdnsBridge `domains` (optional list of additional DNS suffixes served with the same mDNS data; each normalized like `domain`, a bare string is accepted): the typed model now declares the key `setup()` already reads, activating multi-domain serving (e.g. `.local` plus `.example`).
- TLS verification-hostname override `tls_name` for the PostgreSQL backends (cache `server.cache` and stats/query-log `logging.backends[]`): verify the server certificate against a hostname different from the connect host (sent as SNI) — e.g. several servers (`server1.mysql.mycorp`, `server2.mysql.mycorp`) sharing one certificate whose SAN carries a common name. Honored only when `verify_identity` is true: libpq receives `host`=`tls_name` and `hostaddr`=the connect host resolved to an IP literal (libpq rejects hostnames in `hostaddr`), so the configured server is dialed while the certificate is verified against `tls_name`. Setting `tls_name` with `verify_identity: false` warns it has no effect; a connect host that does not resolve fails startup with a clear error. **MySQL/MariaDB backends (cache, stats/query-log, secrets) reject `tls_name`** — both drivers verify the connect host and cannot override the verification hostname — with a clear startup error pointing at the PostgreSQL backend. Docs: `docs/README-DEV.md`; example updated: `example_configs/cache_postgres.yaml`.
- UniFi resolve plugin (`unifi_hosts`) endpoints now configure TLS exclusively through a nested standard `tls` block (`verify`, `ca_file`, `cert_file`, `key_file`, `verify_identity`, `tls_name`) — the same shape as the MySQL/PostgreSQL backend blocks. **Breaking:** the legacy flat knobs (`verify_tls`, `tls_verify`, `tls_ca`, `ca_cert`, `tls_server_name`, `tls_name`, `server_name`) are removed — an endpoint still carrying any of them fails startup with a clear error pointing at the block (a silent ignore would flip verification back on or silently unpin the CA). Paths are resolved and PEM-validated at parse time so bad TLS material fails closed at startup (respecting the plugin's `abort_on_failure`); `cert_file`/`key_file` are passed as mTLS client certificates; `tls_name` is the hostname the certificate is verified against (sent as SNI) instead of the connect host — e.g. several consoles sharing one certificate whose SAN carries a common name. `verify_identity` defaults to the value of `verify`; because the HTTP client verifies the certificate and its hostname in a single step, contradictory combinations (`verify: false` with `verify_identity: true`, or `verify: true` with `verify_identity: false`) are ignored with a warning. `allow_insecure` is not part of this block — `verify: false` is the explicit insecure opt-in. The endpoint config is now enforced by a strict typed schema (`extra="forbid"` on the endpoint and TLS-block models): unknown endpoint keys and unknown keys inside the `tls` block fail at config load with a clear error instead of being silently dropped, and the `token`/`token_secret` api-key aliases are declared fields so they survive loader validation. Docs: `docs/plugins/resolve/unifi_hosts.md`; example updated: `example_configs/plugin_unifi_hosts.yaml`.

### Changed
- Admin webserver hardening batch: the API request audit redacts credential-bearing values (URL-embedded credentials and secret-named fields — `SECRET_FIELD_KEYS` now also covers `client_secret`, `api_key`, `passphrase`, `auth_token`, `cookie_secret`) and fails closed when `server.http.api_request_audit.db_path` is unset; admin JSON request bodies are capped with explicit `413` (oversized) and `415` (missing/unsupported `Content-Type`) responses; a shared pre-auth failure limiter throttles repeated Basic-auth/token failures per client IP; mutating admin requests are checked same-origin and the `Host` header is validated against a bind-host-derived allowlist plus loopback defaults — the new `server.http.allowed_hosts` adds exact extra hostnames (wildcards and ported entries are rejected at startup) — closing DNS-rebinding-style host confusion; admin TLS diagnostics separate transient handshake EOFs from certificate errors and the missing-cert message is tidied; and the token-handoff `/tmp` fallback logs a warning when the per-user runtime directory is unavailable.
- Removed all threaded fallback server implementations (threaded UDP, threaded TCP, threaded DoH, and the threaded admin webserver); asyncio/uvicorn/FastAPI are now required and startup fails hard with a clear operator message when they are unavailable. The `server.listen.udp.{use_asyncio,allow_threaded_fallback,exit_on_asyncio_failure}`, `server.listen.doh.allow_threaded_fallback`, `server.http.allow_threaded_fallback`, `server.limits.allow_unsafe_threaded_listeners`, and `server.resolver.use_asyncio` config knobs are removed; configs still using them fail schema validation with a clear error.
- Dashboard top-list names deep-link into the query log pre-filtered to that value (qname for domains/subdomains, client_ip for clients, all-time range), matching the Top lists page; name-cell links on both pages read as text until hover.
- Pre-commit mypy hook is blocking: runs `./venv/bin/mypy --check-untyped-defs src/foghorn` and fails the commit on type errors (was advisory with `|| true`); `.mypy_cache/` is gitignored.
- `SqlStatsStoreBase` declares TYPE_CHECKING-only subclass members/hooks, and `collect_plugin_types` narrows discovery entries with `issubclass(..., BasePlugin)`, so the blocking mypy gate type-checks cleanly.
- Admin config meta strip emphasizes config sha256 / container-id prefixes with a `.hash-mark` accent band instead of bold mono on the dark strip.
- **Breaking:** secrets catalog entries require `type`; legacy `kind` without `type` raises (via `resolve_secret_type()`). When both keys appear `type` wins and a stale `kind` is ignored.
- **Breaking:** DNSSEC private keys load only `domainkey_<apex>.{ksk,zsk}.key`. Legacy `K<apex>.…` files raise from `load_key` / explicit file-secrets zones and are skipped with a warning during keys_dir scans; migrate with `scripts/migrate_dnssec_key_files.py`.
- **Breaking:** remove soft aliases that previously auto-mapped: `server.resolver.mode: none` (use `master`), `server.axfr.tsig_keys` (use `tsig.keys`), `upstreams.health.probe_pct` / `max_recheck_seconds` (use `probe_percent` / `max_recheck`). Root-level `cache` and `http`/`webserver` fallbacks are gone — configure `server.cache` and `server.http`.
- **Breaking:** plugin signal hooks are `handle_sigusr(sig_label)` only; `handle_sigusr2()` is removed and main no longer falls back to it (DnsPrefetch stops only on `"SIGUSR2"`).
- Admin webserver package exports an explicit `__all__` instead of dynamically copying `webserver.core` globals.
- TCP/DoT/UDP, rate_limit, and zone_records import AXFR/EDNS helpers from their owning modules rather than `foghorn.servers.server` re-exports; `RecursiveResolver` is imported directly on the upstream path.
- Invalid runtime/AXFR/executor knobs that fall back to defaults now log warnings; TSIG and DNSSEC zone-helper suppressed paths log at debug/warning instead of silent `pass`.
- Legacy `foghorn --config PATH` expansion is a pure argv transform (`_expand_legacy_config_flag`) and no longer rewrites `sys.argv`.
- `foghorn.utils.ssh_keyscan` no longer mutates Paramiko loggers on import; host-scan callers opt in via `configure_paramiko_logging()`.
- Package DSA deprecation filter matches the dnspython message process-wide (Foghorn never uses DSA).
- Query-log SQL safety caps filter string length (255) and status `IN` list size (64); drops unsafe unescaped subdomain matching patterns.
- Secrets backends fail closed on explicitly configured secret file paths that are missing, unreadable, or escape `server.data_root`; private-key permission failures are fatal where required.
- DoH and threaded DNS listeners bound in-flight concurrency and shed with HTTP 503 / drop under saturation; TCP/DoT framed reads use exact-length recv; UDP/EDNS path hardening for oversized or malformed payloads.
- Recursive resolver documents and tightens private-destination / referral-glue handling for safer public-recursive deployments (`allow_private_destinations`, destination allowlists).
- Makefile gains `ssl-client-cert` / `ssl-client-cert-pem` clientAuth certificate targets; formatter line length set to 100 (`ruff`/`black`/`isort`/`pycodestyle` via `pyproject.toml` and `setup.cfg`).
- Secrets catalog type `credentials` (aliases `credential`/`creds`/`userpass`/`basic_auth`/`login`) holds username+password pairs. String secrets are resolved only via top-level `vars` secret refs (optional `field:`/`attr:` for username vs password) then expanded with `${VAR}` into logging/server/plugins — no embedded secret-ref mappings under those sections.
- Secrets `module: json` renamed to `module: catalog` (`CatalogSecrets`); still accepts JSON/JSONL/JSONC and now YAML (`.yaml`/`.yml`, `format: yaml|yml`). Aliases: `catalog`, `catalog_files`, `json`, `json_files`, `yaml`, `yaml_files`. Example: `example_configs/secrets_catalog.yaml`.
- RateLimit admin page: the raw Config table is dropped as a near-duplicate of Settings; the config-only knobs (`active_window_max_keys`, `deny_delay`, deny-log settings, deny-response IP overrides, `ttl`, `profile`, `targets`, `psl_strict`, `use_effective_target_ip`, `pre_priority`) now render as labeled Settings rows.
- Rate-limit admin key listing (`GET /api/v1/admin/rate_limit/keys`) carries per-key `current_rps`, `avg_rps`, `max_rps` and `samples` so the admin keys table shows live and learned rates, not just last update.
- Bare `except`/`pass` paths in `foghorn.main` startup helpers (data_root apply, PID cleanup, container id detection, config hash, legacy argv rewrite) and MySqlSecrets (index create fallbacks, extra/meta JSON parse, connection close) now log at DEBUG with `exc_info`.
- `pyproject.toml` packaging metadata uses SPDX `license = "GPL-3.0-or-later"` and `license-files = ["LICENSE.txt"]` instead of `license = { file = "LICENSE.txt" }`.
- Admin query-log and cache/table invalid paging and flag params return HTTP 400 via shared Pydantic request models (no silent coerce/clamp of malformed values).
- Generated admin token auth secrets are printed once to stdout instead of logged at WARNING (avoids token leakage into log files).
- Plugin profile file load failures (unreadable/unparseable/non-mapping) raise `ValueError` instead of warning and skipping.
- Rate-limit stats helper logs profile resolution failures at WARNING (was DEBUG).
- Weak TSIG algorithms `hmac-sha1` / `hmac-md5` log a WARNING during normalize (AXFR path uses shared normalize helper).
- Admin query-log/table refresh builds rows in-place again (no off-DOM `DocumentFragment` swap or stale-response request token).
- Invalid DoH TLS material at startup refuses to start (logs and returns exit code 1) instead of disabling DoH and continuing.
- Admin Basic `password_secret` (and mapping-form `auth.password` secret refs) are resolved at request time during auth checks rather than materialized into `auth.password` at startup; public-bind fail-closed checks still treat `password_secret` / mapping password refs as configured credentials.
- Admin API routes validate query/body params via shared Pydantic models in `servers/webserver/request_models.py`.
- Webserver create_app cache TTL overrides assign `TTLCache.ttl` directly (register_caches mutators remain available elsewhere).
- ProxmoxHosts HTTPS clients are keyed by endpoint URL (not `token_id`) so token rotation does not leak duplicate clients.
- Secrets catalog entries and `SecretRecord` use `type` (tls/tsig/token/dnssec/gnupg). TSIG `key_sources` filters use `secret_type` because `type` is the source discriminator. MySQL/MariaDB secrets tables use a `type` column (legacy `kind`-only schemas are refused at startup; both columns warn and use `type`).
- SSHFP algorithm mapping no longer emits DSA: `ssh-dss` maps to no SSHFP record (cryptography has deprecated DSA and Foghorn never uses it); `docs/openssh-key-records.md` drops the DSA example and notes 2 = DSA obsolete. The `foghorn` package installs a process-wide warnings filter for dnspython's DSA-registration message on import, and pytest `filterwarnings` ignores the same message.
- UnifiHosts insecure-TLS notices prefer an endpoint label (`endpoints[].id` / constructed client label) when available, falling back to the base URL.
- `warn_suppressed_exception` logs exception type/message only (no traceback) so best-effort/cleanup paths stay quiet in operator logs.
- Secrets file/json path fields and catalogs enforce `server.data_root` containment when configured (same helper as logs/etc_hosts); relative paths still resolve via backend `root`/`base_dir` first.
- Secrets catalog bad-entry logs list key names only (no values); unknown entry types store non-secret meta only across file/inline/json backends.
- JsonSecrets rejects empty/whitespace token and TSIG secret values; `put()` registers scoped `<file>:<id>` keys; duplicate file labels warn.
- File secrets backend is path-backed only: inline `value`/`secret`/PEM/body fields are rejected with guidance to use `module: inline`; readable `*_file` paths are required for configured token/TSIG/TLS/DNSSEC entries.
- DockerHosts multi-endpoint setup normalizes host IP overrides and TTLs through shared `hosts_common` helpers and derives the plugin reload interval from the minimum positive endpoint interval.
- QUERY client TSIG re-sign is applied once at the `_resolve_core` exit choke point (cache hit, pack, pre-plugin deny/override, refuse/local_blocked, SERVFAIL) so optional/require signed clients get MACs on all successful exits; cache/finalize only strip residual TSIG.
- Non-QUERY opcode replies are best-effort TSIG re-signed when features/snapshot keys verified the request.
- Config dumps redact AXFR nested `tsig.keys` and upstream endpoint `tsig.secret` values as `***` (legacy `tsig_keys` dump surface removed).
- Main keepalive loop checks listener thread liveness via `Thread.is_alive()` only (removed `_listener_thread_is_dead` AttributeError/broad-exception fallbacks); UDP teardown no longer walks a nested `.server` stub path.
- Expected DoT/TCP idle timeouts log at DEBUG (no traceback); transport-disconnect and DNS_CACHE snapshot-assign failures use `warn_suppressed_exception` instead of silent `pass`.
- Structured config sections prefer `extra="forbid"` (listeners, plugin hooks/setup/logging, logging/stats/upstreams, server resolver/limits/cache/dnssec/http/axfr/features) so unknown keys fail validation; opaque maps remain open (`plugins[].config`, cache backend `config`, `vars`).
- Schema generation omits resolve plugins under `foghorn.plugins.resolve.examples` from `$defs.PluginConfigs` (promote out of `examples/` and re-run `make schema` to publish).
- DockerHosts sticky condition paths call `foghorn.utils.condition_logging` directly (no plugin-local wrappers).
- DESCRIPTION notes DNSSEC local validation is optional with partial RFC coverage.
- `start_webserver` warns when `enable_admin=true` while `enable_api=false` (admin routes are not registered without the API surface).
- Sticky condition logging lives in `foghorn.utils.condition_logging` (`note_condition_failure` / `note_condition_ok`); resolve plugins call it directly (no BasePlugin wrappers).
- FileDownloader, EtcHosts, hosts plugins, and ZoneRecords (watchdog poll/reload, AXFR poll, NOTIFY send) use `foghorn.utils.condition_logging` for repeated failure paths instead of unbounded WARNING spam.
- SIGUSR1 reloads configuration from disk (refreshing live config/plugin refs when the snapshot advances) before stats reset and plugin notifications; failures and restart-required reasons are logged.
- Empty/default config webserver port is `5380` (was `8053`).
- ZoneRecords AXFR token-bucket/concurrency and DNS UPDATE window counters delegate to `foghorn.utils.rate_limit` instead of plugin-local limiter state.
- Legacy `foghorn --config …` invocation still works; preferred form is `foghorn serve [config]`.
- RateLimit periodic stats INFO log drops the redundant "RateLimit stats" prefix (logger name already identifies the source).
- etc_hosts and mdns resolve plugins call shared `hosts_common` DNS response builders instead of local duplicates.
- DNSSEC validation tests reshaped around cached DNSKEY/DS and trust-anchor matching paths.
- FileDownloader admin UI: `get_admin_ui_descriptor()` (kind `file_downloader`, order 90) makes the plugin appear in `GET /api/v1/plugins/ui` and admin plugin pages; enriched `get_http_snapshot()` adds a `lists` table (per-URL local file, size, mtime, status ok/stale/missing/failing) and `downloader` state (download path, URL/file counts, refresh interval, last run, HEAD-check policy).
- Removed deprecated config aliases: `server.cache.modify` / `server.cache.decorated_overrides` (use `server.cache.func_caches`), server-level `enable_ede` / `forward_local` (use `server.features.*`), RateLimit `min_boot_rps` / `min_boost_rps` (use `min_burst_threshold`), and zone_records `axfr_zones[].masters` (use `upstreams`); old keys now fail validation loudly instead of mapping silently. The ignored `axfr_notify_all` key no longer logs a deprecation warning.
- DoT connection cleanup: peer-reset close failures (`ConnectionResetError` from `writer.close()`/`wait_closed()` after overload reject or connection end) log at debug instead of warn in `servers/dot_server.py:_handle_conn`; limiter-release failures stay at warn.
- Query-log async queue pressure log: emission floor rises from over 5% to over 10% full, and the below-25% tier logs at debug instead of info; 25% and above stay warning.
- Plugin setup failures: `run_setup_plugins` logs the error message without a traceback and moves the stack trace to debug level, so startup logs stay readable (a missing ZoneRecords records file now reports as one clean line); abort/continue behavior is unchanged.
- Query-log MySQL/MariaDB and PostgreSQL backends: the rate-limited connection-loss reconnect notice ("connection lost; reconnecting (queued writes retained until recovery)") logs at debug instead of warn — the notice is transient (queued writes are retained and retried on recovery); genuine write failures still log at warn.
- **Breaking:** secrets `file` backend entries take a single `path` field (one path per entry): token/tsig/tls/dnssec entries drop `value_file`/`token_file`/`secret_file`/`cert_file`/`cert`/`key_file`/`key`/`ca_file`/`ca`/`private_key_file` (they raise, naming `path`); the backend-level `keys_dir` is removed — a DNSSEC keys directory is now an entry whose `path` is a directory (type may be omitted, auto-detected); a `type: dnssec` entry whose path does not exist yet becomes the on-demand keys directory `put()` creates. `type: tls` entries store the PEM in the cert slot and `resolve_tls_material` falls back across populated PEM slots, so `cert_secret`/`key_secret`/`ca_secret` refs resolve by the entry id they reference. `type: credentials` keeps `username_file`/`user_file` + `password_file` as the sole two-file exception. Example configs and `docs/plugins/secrets.md` updated.
- **Breaking:** ZoneRecords drops the `path_allowlist` and `watchdog_data_directories` config knobs; zone-file containment is enforced solely by `server.data_root` (fail-closed `ValueError` when a configured path escapes, relative paths join under it, explicit `..` segments still rejected). Configs still setting either knob fail at startup with a clear error pointing to `server.data_root` (plugin-config schema is generic, so the plugin raises rather than validating). The loader's "loading absolute path without path_allowlist" warning is removed — it fired on every load/reload of contained absolute paths when `data_root` was set. With `data_root` unset, behavior remains the legacy unconstrained one.
- Admin query-log Source column shows plain source labels: upstream rows read `upstream` instead of `upstream (id | url)` — the upstream identity is already recorded on the row itself (`upstream_id` column, `upstream`/`upstream_url` in `result`) and shown in the table's Upstream column.
- Plugin targeting is enforced at dispatch: the pre/post-resolve loops check `BasePlugin.targets(ctx, apply_domain_filter=(qtype != QTYPE.PTR))` before invoking each plugin, so non-targeted plugins are never invoked and never see the query; PTR queries skip the domain filter (reverse owners never match forward suffixes) while IP/listener filters still apply, and a targeting error fails open (plugin runs, warning logged). The per-plugin `self.targets(ctx)` gates are removed from AccessControl, DnsRebinding, Filter, FlakyServer, DynamicHostsPlugin, MdnsBridge, RateLimit, SSHKeys, UpstreamRouter, EtcHosts (the `_targets_ptr_hostname` re-check is deleted), the example plugins, and ZoneRecords.
- **Breaking:** legacy top-level plugin targeting keys are removed — `targets_ignore`, `targets_listener`, `targets_domains`, `targets_domains_mode`, `target_qtypes`, `target_opcodes`, `target_rcodes`; configure targeting under the nested `targets` block (`ips`, `ignore_ips`, `listeners`, `domains`, `domains_mode`, `qtypes`, `opcodes`, `rcodes`) or the plugin-level `apply_to_qtypes`. `BasePlugin.BASE_CONFIG_KEYS` (`targets`, `targets_cache_ttl_seconds`, `apply_to_qtypes`, `abort_on_failure`) passes through `_validate_plugin_config` untouched when a plugin's typed model doesn't declare them, so strict models no longer reject BasePlugin-level config (a model that declares a key still validates it — e.g. MdnsBridge's `targets: object`).
- Admin UI responsiveness and pipeline-graph interactivity: below 899px the sidebar becomes an off-canvas drawer (fixed sheet + scrim) opened by a topbar hamburger, closing on link tap, Escape, or scrim tap, moving focus into the sheet on open and back to the trigger on close, and auto-closing when the breakpoint is crossed; the config page's server metadata strip becomes a collapsible "Server details" panel (collapsed by default, values one notch larger for machine tokens); pipeline-graph plugin boxes gain hover/focus tooltips (type, hook, priority) and click-through to the plugin detail page via `data-plugin-link` (keyboard-focusable, `role=link`). Phone-viewport screenshots for dashboard/plugins/query-log/config are added to the README.
- Makefile: a `venv` bootstrap target creates the virtualenv on demand (replacing `env`'s implicit creation); targets run `$(VENV)/bin/...` directly instead of sourcing `activate`; `schema` runs through the venv Python and depends on the bootstrap (the generator emits its own trailing newline — the `echo >>` append is gone); `test` warns when the README coverage badge pattern is missing; every target carries a `# Vars:` comment; `IGNORE_EXTS` is dropped. `docs/MAKEFILE.md` is rewritten to match the new target flow.
- Stats/query-log backend TLS failures are fatal at startup: a configured backend whose TLS material is missing, unreadable, or not valid PEM aborts startup instead of logging an error and continuing degraded. `load_stats_store_backend` treats the effective primary backend (the `primary_backend` hint match, else the first entry) strictly — its construction failure raises `RuntimeError` — while secondary backends still warn and are skipped (matching `MultiStatsStore.validate_connection` semantics). `tls.ca_file`/`cert_file`/`key_file` contents are validated at parse time via stdlib `ssl` (`load_verify_locations` / `load_cert_chain`), so garbage or mismatched PEM raises `ValueError` naming the field; passphrase-encrypted client keys fail at parse too (drivers cannot prompt).
- **Breaking:** `tls.verify_identity` on the MySQL/MariaDB, PostgreSQL and secrets backends now defaults to the value of `tls.verify` (i.e. `true` by default) instead of `false`, so connections verify the server hostname against its certificate by default (PostgreSQL maps to `sslmode=verify-full`). An explicit `verify_identity: true` with `verify: false` is contradictory and is ignored with a warning. The mariadb connector has no `ssl_verify_identity` keyword (passing it raises `TypeError` at connect time), so Foghorn omits it for that driver with a warning while mysql-connector-python receives it; self-signed setups that don't need hostname verification should set `verify_identity: false`.

### Fixed
- Admin query-log Source column no longer blank: readable query-log backends (sqlite/mysql/postgres/mongodb) now return `source` as a top-level item key alongside `result`, which the admin UI (`query-log.js`) reads as `r.source`; previously the API only nested it under `result` so the column was always empty. `listener_id`/`protocol` are exposed the same way.
- Admin query-log Domain filter chip `aria-label` describes suffix matching as "domain and its subdomains" (other filter chips default to "exact match" instead of the old name/suffix wording).
- MySqlStatsStore (MySQL/MariaDB): filtered `clear_query_log` with a `qname` (domain) filter no longer fails with MariaDB SQL syntax error 1064 (HTTP 500): the clear WHERE now omits the LIKE `ESCAPE '\'` clause like the select path — under the default sql_mode that backslash-adjacent quote literal is an unterminated string, and the mariadb connector's placeholder counting breaks on it. `build_query_log_clear_where` gains the `like_escape_sql` dialect switch (SQLite/PostgreSQL defaults unchanged); docker regression `test_backend_query_log_clear_qname_filter` guards the filtered clear (dry-run + subdomain match + non-matching rows) against real MariaDB.
- Query-log `qname` filter unified to suffix semantics on every backend: MySQL/MariaDB and PostgreSQL select+aggregate switched from exact match (audit #32) and MongoDB select+aggregate switched from exact match to the clear path's suffix regex, so a domain filter matches the domain and all its subdomains everywhere (LIKE metacharacters in the filter stay literal). Top-list deep links (`qname=<registrable base domain>`) now show exactly the traffic their counts describe on every backend instead of coming up empty on MySQL/PostgreSQL when no bare-apex rows exist. `build_query_log_aggregate_where` gains the same `like_escape_sql` dialect switch (MySQL/MariaDB pass None — the 1064 guard above); docker regression `test_backend_query_log_qname_subdomain_match` guards select+aggregate subdomain matching, dotted spelling and literal `%`/`_` against real MariaDB.
- The query-log domain filter's advertised `.suffix` spelling is now accepted everywhere the filter is accepted: a single leading dot is stripped in `QueryLogListParams`/`QueryLogAggregateParams`/`AdminBody` and in the store-side select/clear/aggregate filter normalizers, so `.brave.com` behaves identically to `brave.com` (previously HTTP 400 — the leading dot was rejected as an empty label). Upstream-router evaluate keeps strict qname validation (real query names, not filters).
- TSIG response re-sign failures that are expected to succeed now warn instead of failing silently.
- Config-supplied path containment notes clarify that `server.data_root` must be set for safe_paths enforcement (legacy unconstrained mode when unset).
- MySqlStatsStore (MySQL/MariaDB): write batches and single writes retry on concurrent-update / deadlock / lock-wait errors (errno 1020/1205/1213 plus driver-message matching) with a rollback before each attempt; the reserved-word `key` column is backtick-quoted in counts DDL and queries; the dense-aggregate percentile sample fetch runs on its own cursor so re-executing mid-iteration no longer silently truncates buckets to zero. Docker-marked regression suite `tests/stats/test_mysql_mariadb_backend_docker.py` guards real-server SQL syntax.
- UnifiHosts/DynamicHostsPlugin: PTR answers no longer blocked by forward targets.domains filters (in-addr.arpa / ip6.arpa owners never match suffixes like dhcp.example); reverse maps were already built.
- Outbound HTTP/DNS from plugins keeps plugin-first resolution after setup (ZoneRecords/EtcHosts/etc. before system resolv) so reload loops can resolve endpoint hostnames like lemur.zaa without relying on container /etc/hosts; recursion-safe and uninstalled on shutdown.
- Logging file handlers enforce containment under `server.data_root` via `enforce_data_root_path` (applied before logging init in main).
- `foghorn config validate` / CLI validate action exits 1 on parse/IO/schema failure (prints FAILED detail on stderr).
- TLS private key and file-secrets chmod to 0o600 failures are logged with the exception instead of bare/unhelpful paths.
- Admin UI builds query-log chips/rows and sortable/paged tables off-DOM (`DocumentFragment` + `replaceContainerChildren`) before swapping, reducing flicker during refresh.
- Admin query-log fetches use a request token so stale responses are ignored; failed refreshes keep the previous rows visible and surface the error in the pager instead of clearing the table.
- Admin stats refresh gathers core stats (and optional upstream status) before rendering so partial updates do not flash empty panels.
- `server.http.auth.mode=basic` combined with a non-empty `auth.token` is rejected as ambiguous (Pydantic model, config parse, and webserver startup/`create_app`).
- Zone DNSSEC private keys are written atomically (temp file + `os.replace`) with owner-only mode 0o600; fsync/chmod remain best-effort.
- KubernetesHosts example config uses `server.listen.udp.host` (not invalid `address`).
- Suppressed query-log drop accounting failures log at DEBUG with traceback instead of being silently ignored.
- ZoneRecords loader messages distinguish missing records files (`FileNotFoundError`) from other read/OS errors.
- DockerHosts setup continues when one endpoint client create fails: catch broad client-build errors per endpoint, connect remaining endpoints, log a connected/unavailable summary, and skip endpoints without a live client on the initial reload (retried on later cycles).
- ProxmoxHosts `_reload_maps()` now calls `_reload_from_proxmox()` so scheduled/forced reloads refresh inventory.
- SSHKeys prefers a writable allowlisted `db_path` directory and raises `RuntimeError` when none is available instead of silently failing path setup.
- ZoneRecords commit rejects multi-value CNAME RRsets and CNAME coexisting with other non-DNSSEC types.
- Admin pre-auth rate limiting keys buckets by client IP (and optional action), not credential material, so rotating API keys cannot bypass limits.
- YAML config persistence "copy" strategy uses `os.replace` so the temp file is consumed atomically.
- Basic auth credential decoding accepts URL-safe Base64 characters.
- `security_limits` limit coercion catches only `TypeError`/`ValueError`.
- Startup prints `Foghorn config error:` lines to stderr on configuration failure.
- etc_hosts reverse maps include IPv6 as well as IPv4 via shared hosts helpers.
- API request audit (`webserver/api_request_audit.py`): the retention size-cap WAL checkpoint now commits the prune deletes before running (atomically closing the append-only `allow_delete` gate); previously the checkpoint ran inside the prune's still-open write transaction and failed every time with "database table is locked", so the WAL was never truncated during prune. Transient locks are retried with bounded backoff (3 attempts); failed attempts before the last log at debug and only exhaustion logs one warning.
- Secrets containment gaps closed: the `file` and `catalog` backends now resolve backend-level `root`/`base_dir` through `enforce_data_root_path` (previously only entry paths were contained); `materialize_tls_paths` stages inline/DB PEMs under `<data_root>/keys/.foghorn-secrets-tls` when `server.data_root` is set (takes precedence over config-dir staging), and `enforce_admin_tls_path_allowlist` accepts paths under data_root as well as the config directory so staged admin TLS material passes. File-backend entry paths, keys-directory entries, and catalog root get the same fail-closed `ValueError` containment tests as the catalog `*_file` paths.
- YAML anchor/alias safety pre-scan counts only real marker tokens (`&name` / `*name` at word boundaries): wildcard domains (`*.example.com`) and URL query separators (`?a=1&b=2`) no longer trip the billion-laughs limit; the regex-based count replaces the substring counting, and `safe_load` still validates structure.
- TSIG response signing honors the operator-configured algorithm floor: `sign_response_tsig` / `apply_client_tsig_to_response` take `min_algorithm` and the resolve core passes the handler's floor used to verify the request, so an explicitly lowered floor (e.g. hmac-md5) can sign the reply to a query it accepted; `hmac-md5` is normalized to dnspython's canonical `HMAC-MD5.SIG-ALG.REG.INT.` name before keyring lookup (the short form raised `KeyError` inside `use_tsig`).
- DockerHosts and MdnsBridge typed config models declare keys their runtime already consumes — DockerHosts `suffix`, `txt_fields`, `txt_fields_replace`, `txt_fields_keep` (setup read them, but the `extra="forbid"` model rejected them at config load) and MdnsBridge `targets` (the BasePlugin targeting block) — so validated config no longer rejects them.

### Documentation
- README slimmed to a quick-start overview; long-form material moves to `docs/configuration.md` (keys and hardening), `docs/plugin-cookbook.md` (per-plugin recipes), `docs/sample-configs.md` (local/LAN/SMB/enterprise profiles), and `example_configs/README.md` (example tree index).
- Admin UI light theme: `?theme=light|dark` deep-links set `data-theme` on the document root (`tokens.css` light ramp under `[data-theme="light"]`); dark remains the default. README screenshots refreshed to theme-split captures.
- Example configs: `echo.yaml` uses `type: echo` / `id: echo`; `variables.yaml` uses `type: greylist_example` so examples stay schema-valid.
- Clarified `server.resolver.search` qualification wording in README, `ResolverSearchConfig` field docs/schema, and `example_configs/server_all_options.yaml`: what "qualify" means, proper vs non-proper TLDs, and `suffix`/`exact` list matching.
- Catch-up docs and examples for existing resolve-plugin options: AccessControl/RateLimit `use_effective_target_ip`; FileDownloader `allow_private_hosts`/`allowlist_hosts`; Filter `deny_response_ip_fallback`, `strict_file_loading`, `max_domain_labels`, `max_pattern_match_domain_length`; KubernetesHosts `max_list_pages`/`max_list_items`; MdnsBridge cache/response bounds plus `enable_rrtype_fallback`/`enable_additional_glue`; RateLimit `min_burst_threshold`/`active_window_max_keys`; SSHKeys `initial_scan_background`/`initial_scan_deadline_seconds`; UnifiHosts include/exclude filters (kinds, types, states, sites, names, MACs, networks, VLANs).
- Documented multi-backend secrets stores in `docs/plugins/secrets.md`, including the `inline` vs `file` split, `type` catalog field (not `kind`), DNSSEC `domainkey_*` key layout / migrate script, consumer ref shape (`id`/`backend` + `key`), backend aliases, and MySQL legacy-column behavior, with examples `example_configs/secrets_file.yaml`, `example_configs/secrets_inline.yaml`, `example_configs/secrets_mysql_mariadb.yaml`, and `example_configs/secrets_enable_tls.yaml`.
- RFCs and ZoneRecords docs drop the legacy `server.axfr.tsig_keys` alias; AXFR hardening is nested `tsig.keys` / `tsig.key_sources` only.
- Added example architecture diagram assets under `example_configs/` (`diagram.dot` / `diagram.png` and dark variants) generated from `secrets_enable_tls.yaml`.
- Added `docs/plugins/resolve/unifi_hosts.md` and documented optional KubernetesHosts/ProxmoxHosts `endpoints[].id` labels in resolve plugin docs and examples.
- UnifiHosts docs emphasize CIDR allow/block and `address_limit` behavior; trimmed verbose filter/logging sections.
- Documented TSIG passthrough mode, shared-cache re-sign vs passthrough cache bypass, and per-endpoint upstream client TSIG in `docs/RFCs.md` §5.4, README features notes, and `example_configs/server_all_options.yaml`.
- Documented operator DNSSEC trust-anchor knobs (mode/store/hold-downs/custom anchors), RFC 5011 live updates, and reload behavior in `docs/RFCs.md` §4.3 and example configs.
- Documented token-mode Basic `foghorn:<token>` gated by `allow_basic_token`, dual `WWW-Authenticate`, and basic+token rejection in `docs/API.md`.
- README-DEV prefers `extra="forbid"` for structured sections and notes that example resolve plugins are excluded from the published schema catalog.
- Documented DockerHosts/KubernetesHosts `dns_name_label` behavior and ProxmoxHosts `tls_server_name` in resolve plugin docs and the Proxmox example config.
- Added `docs/plugins/resolve/kubernetes_hosts.md` covering auth modes, TLS aliases, name publishing rules, config highlights, and admin snapshot URLs.
- Documented KubernetesHosts snapshot endpoints in `docs/API.md`.
- Documented DockerHosts multi-endpoint client-failure continue behavior in `docs/plugins/resolve/docker_hosts.md`.

### Tests
- Admin `/api/v1/plugins/available` coverage (`tests/servers/test_webserver_plugin_types_available.py`).
- Secrets `kind`-without-`type` rejection and inline extras; DNSSEC legacy key load/migrate script tests (`tests/scripts/test_migrate_dnssec_key_files.py`).
- Config alias rejection (resolver `none`, AXFR `tsig_keys`, health `probe_pct`), `handle_sigusr` signal path, and import-path updates for AXFR/EDNS helpers.
- SQL reconnect/lock-retry coverage for MySQL/MariaDB, PostgreSQL, and SQLite cache/query-log/stats backends (including docker-marked MySQL reconnect).
- Token handoff owner-gate and path resolution tests; conftest isolates `FOGHORN_TOKEN_FILE` per test.
- TSIG `min_algorithm` and require-mode zero-keys startup tests.
- Transport saturation/framing/EDNS extras for DoH, TCP, DoT, and UDP; recursive private-glue tests.
- Secrets file fail-closed extras; query-log SQL WHERE filter limit tests.
- JsonSecrets coverage (`tests/plugins/secrets/test_json_secrets*.py`): JSON/JSONL/JSONC loading, scoped lookups, data_root containment, safe logging, empty-value rejection, and put/scoped registration.
- Secrets core coverage (`tests/secrets/test_secrets_core.py`): registry aliases, file vs inline backends (path-only vs embedded), cross-mode field rejection, multi-backend router ambiguity, TSIG `key_sources type: secrets`, token/TLS helpers, DNSSEC keys_dir index and put.
- Secrets backend unit extras: file/inline `type` normalization, MySQL legacy `kind` schema guards, router list-all TSIG sources, registry discovery edge cases (`tests/plugins/secrets/`), and web auth secret-ref helpers (`tests/server/test_http_helpers_extra.py`).
- Broad coverage-gap packs (`*_extra.py`) across zone_records, hosts/resolve plugins, registries/SQL safety, DNS server/runtime/transports, admin/webserver handlers, stats/query-log backends, caches, config parser/profiles, DNSSEC signer, and core utils (safe_paths, security limits, vars).
- Runtime/config and server additional coverage expansions for feature-flag coercion, ECS shapes, QTYPE labels, RFC1918 PTR detection, and trusted-network parsing.
- SSHFP scan tests pass `--no-reverse-ptr` so target-expansion cases stay offline/deterministic.
- Added `tests/test_tls_enable_flag.py` for `enable_tls` normalization and reject-when-disabled-with-certs validation.
- Cache registry coverage for `set_cachetools_ttl` / `set_cachetools_maxsize` mutation and clearing after TTL changes; webserver cache override asserts underlying `TTLCache.ttl`.
- Hosts common coverage for endpoint host-IP/TTL parsing, labels, and minimum positive reload intervals; contract/plugin init fixtures supply required Pydantic config placeholders.
- Added `tests/plugins/test_unifi_hosts.py` for UniFi map build, auth header handling, and snapshot wiring.
- TSIG coverage for pre-plugin deny re-sign, passthrough forward/cache bypass, feature-flag `passthrough` normalization, endpoint tsig sign/verify failure, and upstream config preserving `tsig`.
- Main listener/thread stubs implement `is_alive()` so keepalive exit matches production threads; main startup fixture uses `cache.module` instead of `backend`.
- Added `tests/test_trust_anchor_config_wiring.py` for RFC 5011 live store updates, custom anchors, configure-from-config helpers, and reload snapshot TA re-apply.
- MQTT logging tests assert Last Will topic/payload/QoS/retain for `log_disconnect`.
- Webserver tests cover token-mode Basic `foghorn:<token>` (default on and `allow_basic_token=false`), wrong Basic username/password, basic+token rejection, and `enable_admin` without `enable_api` warning.
- Schema generator tests assert example plugin modules/aliases are omitted from the catalog.
- DockerHosts setup-continue coverage with endpoint `id` in connected log lines.
- Added `tests/test_condition_logging.py` for `foghorn.utils.condition_logging` helpers; owner-object coverage also in `tests/plugins/test_base_additional.py`.
- Added `tests/test_cli_actions.py` for init/status/config/service/reload and PID helpers; updated main/config-parser coverage for action CLI and SIGUSR1 reload stubs.
- Expanded hosts plugin tests for dns_name labels, endpoint ids, Proxmox SNI, shared hosts_common helpers, zone loader errors, and shared rate-limit wiring.
- Added `tests/plugins/test_kubernetes_hosts.py` covering module import, Service/Pod map build and A/PTR answers, missing-auth error recording, kubeconfig token and client-cert parsing, and `tls_*` alias folding.
- Added DockerHosts regression coverage that one failing endpoint does not prevent connecting a second endpoint.
- Added `tests/plugins/test_hosts_common_dns_helpers.py` for shared A/AAAA/PTR/TXT and reverse-name helpers.
- KubernetesHosts page-cap coverage; ProxmoxHosts `_reload_maps` regression; SSHKeys allowlisted DB path and fallback failure; ZoneRecords invalid CNAME commit rejection.
- Config parser undefined-alias message coverage; admin pre-auth IP rate-limit shared-bucket coverage; YAML copy `os.replace` persistence coverage; DNSSEC trust-anchor/cache path updates.
- Client-host stamping coverage: `tests/plugins/test_client_host_capability.py` (plugin `client_host_for_ip` hooks), `tests/test_main_client_host_provider.py` (private-range-only provider), `tests/stats/test_collector_client_host.py`, `tests/stats/test_sqlite_querylog_client_host.py`, and `tests/scripts/test_migrate_query_log_client_host.py`.
- Query-log latency coverage: `tests/stats/test_query_log_latency_history.py` (filters/percentiles), MySQL fake-cursor generation semantics reproducing real-driver cursor invalidation, and postgres dense-bucket percentile rows.
- Admin coverage: `tests/servers/test_plugin_activity_payload.py` (activity payload math/defaults), `tests/stats/test_sqlite_plugin_activity.py` (attribution/top-domains), and Filter descriptor/snapshot assertions in `tests/plugins/test_filter_plugin.py`.
- Secrets coverage: `tests/test_vars_secret_refs.py` (vars secret-ref resolve-before-expand, env/CLI override precedence, field/attr selection) and catalog-backend credentials tests in the renamed `tests/plugins/secrets/test_catalog_secrets*.py`.
- New `tests/plugins/test_postgres_tls.py` and `tests/plugins/test_mysql_tls.py` (605 lines each) covering `parse_tls_block`, `build_tls_connect_kwargs`, `describe_tls_state`, and `log_connection_tls_status` for both helper families; new `tests/servers/test_server_resolve_plugins.py` covering dispatch-level targeting (plugins skipped before invocation, PTR domain-filter exemption, fail-open on targeting errors).
- MySQL/MariaDB TLS coverage across cache, stats, and secrets backends: `verify_identity` opt-in maps to `ssl_verify_identity` (mariadb and connector drivers), `allow_insecure` alongside TLS material still passes the ssl kwargs, and non-boolean `allow_insecure` / `verify_identity` raise instead of coercing.
- PostgreSQL TLS wiring tests for the TTL backend, cache plugin, stats store, reconnect paths, and offline `validate_connection`; DockerHosts config-model tests for the four discovery knobs; base-plugin tests for legacy-key removal and nested targeting; config-parser tests for BASE_CONFIG_KEYS passthrough into strict models.
- Stale fixtures aligned with committed behavior: TSIG fail-closed responses asserted as NOTAUTH instead of unsigned NOERROR and key-resolution failure raising RuntimeError; NSEC3 hash fakes return dnspython's base32hex label string directly (no `b32encode` patch); the redis fake client accepts `socket_connect_timeout`; the influx backend test uses an `https://` write_url for its token; the asyncio listener stub closes unawaited coroutines and implements `call_soon_threadsafe`/`join`.

## 0.8.0

### Added
- Shared inbound UDP helper `foghorn.servers.udp_send.sendto_safe` for best-effort datagram replies that never raise into callers.
- Shared DNS-over-TCP framed write helpers in `foghorn.servers.tcp_framed_write` (`frame_dns_message`, `sendall_framed`, `write_framed`) for RFC 7766/7858 length-prefixed replies on TCP and DoT.

### Changed
- Asyncio and threaded inbound UDP listeners route client replies through `sendto_safe`, isolating send failures from resolver-error handling (no overload/SERVFAIL fallback after a failed send).
- Threaded TCP, asyncio TCP, and DoT listeners write framed replies via the shared helpers; write failures end the connection/stream loop cleanly.
- Core `_resolve_core` path is staged as parse → gate → cache lookup → resolve → pack, with a shared SERVFAIL recovery helper for unhandled exceptions.

### Fixed
- TSIG strip path tolerates read-only dnslib attributes instead of failing or warning noisily when clearing request TSIG fields.
- DockerHosts sticky condition logging keys endpoints by URL through plugin helper methods for stable multi-endpoint tracking.
- Admin uvicorn startup skips `limit_concurrency` when the override is `None` (avoids applying a null concurrency limit).

### Tests
- UDP asyncio coverage for send isolation vs resolver fallback, plus direct `sendto_safe` success/failure cases.
- Added `tests/servers/test_tcp_framed_write.py` for framing and blocking/async write helpers.
- Resolve pipeline stage tests updated for the staged `_resolve_core` flow.
- TSIG strip quiet-path coverage; DockerHosts condition-key coverage; webserver `limit_concurrency=None` coverage.

## 0.7.2 — 2026-11-10

### Added
- server.data_root optional base directory for local file path containment; when set, configurable paths must resolve under it (DNSSEC trust-anchor store, EtcHosts hosts files, JSON query-log file_path). Relative paths resolve against data_root.
- Shared helpers in foghorn.utils.safe_paths (enforce_data_root_path, apply_data_root_from_config) applied at startup and reload.
- ProxmoxHosts address selection filters: `include_cidrs` / `exclude_cidrs`, `include_interfaces`, and per-family `address_limit` for guest/agent/LXC IPs.
- Startup pre-flight `validate_connection()` checks for configured cache and stats/query-log backends; unreachable or failing backends abort startup with a CRITICAL log and non-zero exit (`BackendUnavailableError` when a configured backend cannot be constructed). Configured cache load/validate during runtime reload is also fail-closed.
- Cache and query-log backend interface method `validate_connection() -> bool` (driver ping/SELECT/health probe; in-memory/null always true). Multi-backend stats stores treat primary failure as fatal and secondary failures as warnings.
- Per-plugin resolve execution telemetry (`servers/plugin_telemetry.py`): times pre/post hooks, DEBUG millisecond breakdowns per query, and WARNING when a plugin exceeds `FOGHORN_SLOW_PLUGIN_MS` (default 50ms).
- Admin UI browser API auth: stores `server.http.auth.token` in `sessionStorage` (`foghorn-api-token`, with one-time migrate from legacy `localStorage`), sends `Authorization: Bearer ...` via shared `apiFetch`, prompts once on HTTP 401, and exposes an **API Token** header control; diagram PNGs load through authenticated blob URLs.
- `server.http.auth.mode=basic` with `username`/`password` (Basic Authorization); missing configured credentials fail closed.
- `server.listen.dot` TLS auto-generation knobs (`generate`, `keys_dir`, `tls_days`), matching `server.http` semantics so DoT can create a self-signed cert/key pair when material is missing.
- TLS path resolver that places relative `cert_file`/`key_file` under the config directory (and treats a leading `config/` segment as already-inside-config-dir).
- `runtime_config.get_config_path` / `set_config_path` so plugins can resolve relative paths during setup before full runtime init.
- Resolve telemetry bus (`servers/resolve_telemetry.py`: `ResolveEvent` / `ResolveTelemetry`) and `stats/observer.py` (`StatsCollectorObserver`) mapping pipeline events onto existing `record_*` / query-log APIs.
- ZoneRecords shared commit pipeline (`zone_records/commit.py`) for normalized record actions used by DNS UPDATE and admin apply/delete (journal, SOA bump, NOTIFY, conflict checks).
- ZoneRecords admin apply/delete mutations now return `zone_apex` / `serial_before` / `serial_after` metadata and optionally journal when `dns_update.persistence` is enabled.
- DockerHosts sticky condition-state logging helpers (`_note_condition_failure` / `_note_condition_ok`) with first-failure WARNING, quiet repeats, hourly reminder, and recovery INFO.
- DockerHosts INFO log when an endpoint Docker client connects successfully.
- `filter` plugin time-of-day / day-of-week rules: `time_rules` (+ optional IANA `timezone`) deny or drop configured domains while the current time matches an `"HH:MM"` window and optional `days` filter (`mon`..`sun`, ISO 1-7, or `weekdays`/`weekend`/`daily`; empty = every day). Window start is inclusive and end exclusive; midnight wraparound is owned by the start day; equal start/end or omitted windows = full day. Rule decisions are evaluated before the decision cache and take precedence over allow/deny lists.

### Changed
- Shared DNS resolve pipeline (`_resolve_core`) is split into staged modules under `src/foghorn/servers/server_resolve_*.py` (context/gates/enrich/plugins/cache/upstream/finalize) while `server.py` remains the orchestrator and compatibility re-export surface; stages emit resolve telemetry events for observers.
- `main.py` startup config parsing and listener lifecycle helpers live in `main_config_helpers.py` and `main_lifecycle_helpers.py`.
- Query-log backend interface now types `select_query_log` / `aggregate_query_log_counts` results with `QueryLogSelectResult` and `QueryLogAggregateResult` TypedDicts.
- ZoneRecords default `load_mode` is now `replace` (was `merge`), so file/zone reloads rebuild the in-memory mapping from configured sources instead of accumulating old RRset values. Set `load_mode: merge` to keep the previous overlay behaviour.
- Filter now loads allow domain lists after block lists (files then inline), so allow entries act as exceptions when the same domain appears in both; either file group change force-reloads both groups in that order (ignoring per-file unchanged short-circuits) so allow exceptions survive block-only updates on a persistent `db_path`.
- Filter list file reloads delete all prior rows for that source filename (including per-line JSON/AdGuard mode overrides) before re-inserting; inline `blocked_domains`/`allowed_domains` replace prior `filename=config` rows on each `setup()`.
- RateLimit `deny_delay` hard cap lowered from 300 seconds to 5 seconds (request-path sleep holds a worker thread).
- Missing TLS cert/key failures now use one shared operator-facing line (`format_missing_tls_files_message`) across HTTP ensure, uvicorn/threaded admin start, and DoT/asyncio listeners—no traceback dump for simple missing files.
- Upstream failover logs at most one WARNING per upstream set while all endpoints remain failed; the warning re-arms after a successful query (recovery).
- Makefile `docker-run` / `docker-run-not-host` derive UDP/TCP publish ports from `LISTEN_PORT` and tolerate a missing container on recreate.
- DockerHosts endpoint/list/empty-map failures use sticky condition logging instead of simple interval rate-limits; recovery is logged once when the endpoint or mapping becomes healthy again.
- DockerHosts `tls_cert`/`tls_key`/`tls_ca` paths resolve relative to the config directory (same helper as DoT/HTTP), reject missing or empty PEMs, require cert+key together, and use an OpenSSL-3-friendly TLS adapter with a pinned Docker API version.
- `axfr_zones[].allow_no_dnssec: false` now **rejects** transfers classified as `dnssec_state=none|partial` (apex DNSKEY/RRSIG material check) instead of only warning and loading anyway.
- DNS UPDATE auth is explicitly **TSIG-only**: `dns_update.zones[].psk` is unsupported and fails closed at Pydantic validation, plugin setup, and `process_update_message`.
- SOA serial bumps in the shared commit path also refresh `_name_index` and `_zone_soa` so resolver/transfer views stay consistent.
- Demoted noisy plugin-setup, admin uvicorn-limit, and config-diagram startup lines from INFO to DEBUG; RateLimit periodic stats log line tightened.
- Package metadata in `pyproject.toml` set to version `0.7.2`.
- ProxmoxHosts default plugin poll interval is 300s (was 30s); endpoint `reload_interval_second` inherits the plugin value when unset. TLS verify is applied on the session with a one-time insecure-request notice per URL.
- Resolver `max_depth` default is `12` (was effectively 16 in dump/runtime paths) and is clamped to `1..32` across the Pydantic model, config dump defaults, and runtime reload parsing.
- Config dump defaults now match runtime secure defaults more closely: `server.resolver.use_asyncio: true` and `server.http.auth.mode: token`.
- Config dump secret redaction walks nested mappings/lists recursively for keys named `token` / `password` / `secret` (and any extra `server.http.redact_keys`), not only top-level fields.
- DoH listener (FastAPI and threaded) no longer exposes `/docs`, `/redoc`, or `/openapi.json` by default.
- `scripts/generate_dns_update_keys.py` / `make gen-psk-token` and `--psk` hard-error: DNS UPDATE auth is TSIG-only; use `--tsig` / TSIG key generation instead.
- AXFR/IXFR serving now auto-inherits `server.features.tsig` keys (inline and `key_sources`) when `server.axfr.tsig` / legacy `tsig_keys` define none; AXFR-level keys always win when present.
- QUERY TSIG now fails closed when enabled with an empty/unusable keyring: TSIG-present queries are rejected with NOTAUTH even in `optional` mode, and keyring build failures report `Failed to build TSIG keyring`.
- TSIG response signing now passes the verified request message so RFC 2845 `original_id` is correct on cache-hit responses.
- Config schema (Pydantic), config dump (secret redaction), runtime feature flags, `RuntimeSnapshot`, `main` startup, and handler mapping now carry `server.features.tsig` settings.
- Core configuration JSON Schema is generated from Pydantic models under `src/foghorn/config/models/` (`FoghornConfig` and section models) instead of circularly rewriting `assets/config-schema.json`.
- `scripts/generate_foghorn_schema.py` is a thin emitter (model dump, plugin `$defs` catalog, light post-processing) and restores heuristic `description` enrichment for editor tooling.
- UpstreamRouter route matching now uses precomputed exact/suffix name indexes built at init (O(label depth) per query) instead of a linear scan over all routes; first-match-wins config ordering is preserved.

### Added
- Added downstream QUERY TSIG (RFC 2845) under `server.features.tsig` (`enabled` default false, `mode` optional|require, `keys`/`key_sources`, `max_fudge_seconds`, optional `allow_clients`/`listeners`).
- Startup security warnings for QUERY TSIG misconfigurations: `server.features.tsig` enabled with no resolved keys, and `mode: require` on a non-loopback UDP listener without `allow_clients`.
- Shared TSIG helpers in `src/foghorn/servers/tsig_utils.py` (verify/sign/strip/error responses); ZoneRecords `verify_tsig_auth` delegates to the shared implementation.
- QUERY path verifies TSIG near the cookies gate, signs successful responses, strips TSIG from cache payloads, and re-signs on cache hits; non-QUERY opcode verify prefers server snapshot keys.
- `src/foghorn/config/models/` package as the source of truth for core config schema fields.
- `tests/config/test_foghorn_config_models.py` for FoghornConfig and nested model defaults.

### Documentation
- Documented resolve telemetry observers and staged pipeline modules in `docs/README-DEV.md`.
- Documented UpstreamRouter precomputed exact/suffix route indexes in `docs/plugins/resolve/upstream_router.md`.
- Documented ZoneRecords default `load_mode: replace` in README, `docs/plugins/resolve/zone_records.md`, and zone example configs.
- Documented Filter time-of-day / day-of-week options (`timezone`, `time_rules` with `days`/`windows`) including overnight start-day ownership and precedence in `docs/plugins/resolve/filter.md`.
- Documented browser admin UI token sessionStorage/`apiFetch` behavior under Authentication in `docs/API.md`.
- Documented Filter force dual-group list reload, filename-scoped DELETE, and inline config purge semantics in `docs/plugins/resolve/filter.md`.
- Documented RateLimit `deny_delay` worker-stall risk and 5-second maximum in `docs/plugins/resolve/rate_limit.md`.
- Added QUERY TSIG operational notes (optional vs require, shared key_sources files, NTP, cookies/DoT interaction, empty-keyring policy) to `docs/RFCs.md` §5.4.
- Documented DockerHosts sticky condition logging in `docs/plugins/resolve/docker_hosts.md`.
- Documented TSIG-only UPDATE auth and rejected `psk` in `docs/plugins/resolve/zone_update.md`, RFCs notes, and zone-update example configs.
- Documented hard `allow_no_dnssec=false` AXFR rejection semantics in `docs/plugins/resolve/zone_records.md` and `docs/RFCs.md`.
- Expanded `docs/API.md` with secure HTTP enablement gates and corrected local admin base URL example port.
- Documented `server.features.tsig` in example configs and updated `docs/RFCs.md` RFC 2845 status (downstream QUERY partial; upstream client TSIG still open).
- `docs/README-DEV.md` and `CONTRIBUTING.md` describe the Pydantic-driven schema workflow and `make schema` regenerate step.

### Tests
- Added `tests/test_safe_paths.py` for `server.data_root` path containment across JsonLogging, EtcHosts, and helpers.
- Added `tests/plugins/test_validate_connection.py` for cache/query-log connectivity probes.
- Added `tests/test_main_preflight_validation.py` for startup backend validation orchestration and fatal load paths.
- Added `tests/servers/test_plugin_telemetry.py` for per-plugin timing helpers and resolve-path DEBUG/WARNING output.
- Added `tests/stats/test_resolve_telemetry_observer.py` for StatsCollectorObserver event mapping (deny/fanout, cache, upstream, DNSSEC, error isolation).
- Expanded UpstreamRouter tests for indexed first-match-wins exact/suffix routing.
- Added `tests/plugins/contract_tests.py` helpers for resolve-plugin and stats-store interface contracts (hooks, priorities, return types).
- Updated main DoT startup tests to mock `ensure_admin_tls_files` where needed and to assert the shared missing cert/key operator message.
- Added ZoneRecords coverage that default `load_mode=replace` drops removed owners and replaces changed RRset values on reload.
- Added `tests/plugins/test_filter_time_rules.py` covering config validation, window semantics (boundaries, midnight wraparound, full day), day-of-week filters (aliases/groups, overnight start-day ownership), suffix/case/trailing-dot matching, drop action, timezone conversion, targets interplay, decision-cache bypass, and allowlist precedence.
- Added TLS generate/path-resolve/missing-cert message coverage in `tests/test_webserver_tls_generate.py` and partial-TLS start coverage in `tests/test_webserver.py`.
- Added upstream all-failed warning throttle coverage in `tests/server/test_send_query_with_failover_all_failed_throttle.py`.
- Added admin UI regression coverage for API token sessionStorage/`apiFetch`/401-retry wiring in shipped `index.html` (`tests/servers/test_webserver_admin_ui.py`).
- Expanded Filter list-reload coverage for allow-after-block persistence, inline config purge, JSON mode-override cleanup, empty keywords, ReDoS rejects, and IP replace family mismatch remove semantics.
- Added RateLimit config validation coverage that `deny_delay` is bounded to `[0, 5]`.
- Added AXFR TSIG key-inheritance coverage (axfr-empty inherits `server.features.tsig`, axfr-level keys win, snapshot wiring) in `tests/test_runtime_config_comprehensive.py`; updated the AXFR require-TSIG error message text in transfer tests.
- Fixed `test_run_setup_plugins_priority_and_fallback` to capture the per-plugin setup log at DEBUG after startup setup lines were demoted from INFO to DEBUG.
- Expanded `tests/server/test_dns_tsig.py` with allow_clients/listeners scoping, fudge/algorithm-mismatch rejection, empty-keyring fail-closed behavior, and an explicit cached-body-has-no-TSIG assertion; added TSIG startup-warning coverage in `tests/test_main_security_warnings.py`.
- Added `tests/plugins/test_zone_records_commit.py` for shared commit helpers, admin apply/delete wiring, journal lock fallbacks, and SOA index sync.
- Expanded DockerHosts tests for sticky condition transitions, hourly re-warn, recovery, and pre-setup lazy init.
- Added AXFR `allow_no_dnssec=false` reject coverage and PSK fail-closed coverage for UpdateZoneApexConfig / process_update_message.

### Added
- Added downstream DNS COOKIE (RFC 7873) support under `server.features.cookies` with `enabled` (default `true`), `mode` (`learn` | `require_udp`), optional `secret` / `secret_old`, and `lifetime_seconds` (default 86400).
- Cookie helpers in `edns_utils` generate and validate IP-bound server cookies (HMAC, lifetime, current/old key rollover), classify request cookies, build BADCOOKIE (RCODE 23) responses, strip COOKIE options from cache payloads, and re-bind server cookies on outbound responses.
- In `require_udp` mode, UDP queries without a valid server cookie receive BADCOOKIE with a fresh server cookie and skip cache, plugins, and upstream work; TCP/DoT/DoH are not required to present cookies.
- When `secret` is unset, an ephemeral per-process cookie secret is used; multi-instance `require_udp` deployments should configure a shared secret.
- Added secure-by-default admin HTTP surface gates `server.http.enable_api`, `enable_admin`, `enable_schema`, and `enable_docs` (all default `false`), so API, control-plane mutations, OpenAPI schema, and Swagger docs stay off unless explicitly enabled.
- Added optional admin TLS configuration under `server.http`: `cert_file`, `key_file`, `generate` (`yes`/`no`/`maybe`), `keys_dir`, and `tls_days`, with helpers in `src/foghorn/servers/webserver/tls_certs.py` for path allowlisting and optional openssl self-signed certificate generation at startup.
- Added `server.features.refuse_any` to refuse QTYPE ANY queries with `REFUSED` as an optional amplification mitigation.
- Added recursive next-hop destination controls `server.resolver.allow_private_destinations` (default `true` for split-horizon) and `server.resolver.destination_allowlist` for optional private-glue filtering.
- Added stats persistence cardinality caps (`stats.max_store_clients`, `max_store_domains`, `max_store_subdomains`, `max_store_qtype_qnames`) to bound distinct identity keys written to stats backends.
- Threaded TCP listeners now enforce the same connection/query/idle hardening knobs as asyncio TCP (`max_connections`, `max_connections_per_ip`, `max_queries_per_connection`, `idle_timeout_seconds`).
- Added shared database driver helpers in `src/foghorn/plugins/db_drivers.py` for MQTT, MongoDB, PostgreSQL, and MySQL import/fallback selection used by cache and query-log backends.
- Added shared query-log domain helpers in `src/foghorn/plugins/querylog/common.py` (`normalize_domain`, `is_subdomain`).
- Added shared web endpoint service builders in `src/foghorn/servers/webserver/endpoint_services.py` for health/about/ready, stats/traffic/logs, admin actions, rate-limit, and config/diagram payloads.
- Added stats table row resolution helpers in `src/foghorn/servers/webserver/stats_helpers.py` (`resolve_stats_table_rows`) for simple and grouped snapshot tables.
- Added an append-only API request audit logger (`src/foghorn/servers/webserver/api_request_audit.py`) that writes redacted request metadata to SQLite, including schema guards that reject UPDATE/DELETE mutations.
- Added `server.http.api_request_audit` / `webserver.api_request_audit` configuration support to control API audit logging enablement and database path selection.
- Config schema/parsing now supports URL-form upstream endpoint entries via a new `upstream_url` schema definition, including DoH URL handling and endpoint-list normalization for primary and backup upstreams.
- RateLimit config now includes `deny_delay` (seconds) to optionally pause before deny responses are emitted.
- Admin web API now includes generic plugin snapshots at `/api/v1/plugins/{plugin_name}/snapshot` plus expanded plugin endpoints for access-control rules, etc-hosts lookup/reload, docker container lookup/reload, mDNS service filtering, rate-limit profile listing, zone-record lookup, and upstream-router evaluation.
- Added a dedicated `/api/v1/admin/*` action surface (with threaded parity) for status/capabilities, config verify, query-log clear, rate-limit key list/clear, records validate/apply/delete, restart scheduling status, and admin audit retrieval/clear.
- Added a shared in-memory `AdminRuntimeState` container to track last config verify results, restart metadata, and bounded admin audit events across both FastAPI and threaded handlers.
- Added backend capability hooks for query-log clear operations (`supports_query_log_clear` / `clear_query_log`) and implemented filter-aware clear/dry-run behavior for SQLite, MySQL/MariaDB, PostgreSQL, and MongoDB query-log stores.
- Added shared async request-body limit helpers in `src/foghorn/security_limits.py` (`RequestBodyTooLargeError`, `read_async_body_with_limit`) for consistent bounded-body handling across DoH and admin web handlers.
- Added retention controls and pruning machinery to API request audit storage (`src/foghorn/servers/webserver/api_request_audit.py`), including configurable max-record/max-bytes/prune-cadence behavior and control-row state tracking.

### Changed
- Config schema generation, config dump (with cookie secret redaction), runtime feature resolution, and `DNSRuntimeState` now carry `server.features.cookies` settings through the server path.
- Admin FastAPI construction and threaded admin handlers now honor `enable_api` / `enable_admin` / `enable_schema` / `enable_docs`; docs require both `enable_docs` and `enable_schema`, and save/reload/restart mutation routes register only when `enable_admin` is true.
- Admin server startup now resolves or generates TLS material via `ensure_admin_tls_files`, passes cert/key into uvicorn when present, and logs `http` vs `https` based on the resolved pair.
- Config dump defaults and generated schema now include the HTTP surface gates and admin TLS fields with secure defaults.
- MySQL and PostgreSQL TTL cache backends now use shared `db_drivers` helpers instead of backend-local driver import utilities.
- Query-log count rebuild orchestration now lives in `BaseStatsStore`, with backends implementing flush/clear/iterate hooks and dropping duplicated rebuild loops.
- SQLite, MySQL/MariaDB, PostgreSQL, MongoDB, and MQTT query-log backends now consume shared driver and domain helpers rather than private copies.
- FastAPI core/stats routes and threaded admin handlers now delegate payload assembly to `endpoint_services`, improving parity and shrinking route/handler modules.
- FastAPI and threaded admin web paths now persist API request audit events (method/path/query/headers/body/status/duration/client IP) with sensitive values redacted.
- Plugin route exposure now honors per-plugin `config.disable_api` metadata so disabled plugin APIs return 404 and are hidden from plugin UI/page listings.
- Plugin config parsing now preserves `disable_api` in plugin constructor config while still enforcing route/UI exposure controls at the web layer.
- FastAPI and threaded fallback plugin routing now share expanded admin payload helpers, improving route-surface parity while preserving compatibility aliases for existing plugin snapshot paths.
- DockerHosts warning emission is now key-based and time-throttled to suppress repeated noisy warning bursts while still reporting suppressed counts.
- AXFR TSIG config handling now prefers nested `server.axfr.tsig.keys` and `server.axfr.tsig.key_sources` while preserving legacy `server.axfr.tsig_keys` compatibility in runtime parsing and effective-config output.
- AXFR TSIG validation/error messaging now references nested `server.axfr.tsig.keys` semantics while explicitly noting the legacy `server.axfr.tsig_keys` compatibility path.
- DoH server startup now builds uvicorn settings through shared limit-derivation helpers, improving consistency of concurrency/backlog/body-safety defaults in `src/foghorn/servers/doh_api.py`.
- FastAPI and threaded admin/web handlers now use shared bounded-body parsing with explicit 413 handling, reducing oversized-request risk and improving parity across implementations.
- Query-log backend retention cadence defaults are now normalized consistently across JSON, SQLite, MySQL/MariaDB, PostgreSQL, and MongoDB stores when retention caps are enabled without explicit prune cadence.
- Startup now emits focused security warnings for risky listener/upstream/plugin settings, including non-loopback DoH without TLS, unrestricted AXFR/IXFR allowlists, DoT upstreams with `tls.verify=false`, and ACL plugins configured with `default=allow`.
- Statistics subsystem startup now warns when persistence is enabled without explicit query-log retention limits.
- DNSSEC local validation now emits a clearer startup warning when required dependencies are missing before returning the existing fatal validation error.
- Admin webserver startup now warns for non-loopback plaintext binds, public OpenAPI/Swagger exposure, permissive public CORS settings, and non-loopback threaded fallback usage.
- API request audit startup now warns when enabled with implicit defaults for `db_path` or retention configuration.
### Fixed
- Plugin pre_resolve/post_resolve exceptions fail closed with SERVFAIL (and optional EDE) instead of continuing resolution as an implicit allow.
- DNSSEC zone-signing private keys are written with owner-only permissions (0o600); chmod is best-effort so Docker bind mounts still succeed.
- NSEC NODATA type-bitmap parsing no longer drops the first covered type (parts[1:] for NSEC presentation form).
- Admin control-plane mutations (config save/reload/restart) are rate-limited in both FastAPI and threaded admin servers.
- RateLimit per-key window counters use a dedicated bounded LRU cache (maxsize=active_window_max_keys) instead of an unbounded shared cache.
- Outbound AXFR transfers default to caps of 100,000 RRs and 32 MiB per zone (operator-overridable) to bound hostile upstream transfers.
- Configurable local file paths can no longer escape server.data_root to read/write sensitive system paths when data_root is configured.
- Filter allow-after-block exceptions no longer disappear after a block-only list reload on a persistent SQLite `db_path` (force dual-group reload).
- Filter blank `blocked_keywords` entries no longer match every domain (`"" in name`).
- Filter post-resolve `replace` with IP family mismatch now removes the blocked answer RR instead of returning it unchanged.
- Filter regex safety heuristics reject additional catastrophic-backtracking shapes (quantified alternation groups).
- Admin web UI can authenticate to token-protected `/api/v1/*` endpoints (previously fetches sent no credentials, so `enable_api` + default token auth made the UI unable to load stats/config).
- Runtime snapshot initialization in `main` now passes `cookies_enabled` / `cookies_mode` / `cookies_secret` / `cookies_secret_old` / `cookies_lifetime_seconds` into `RuntimeSnapshot`, fixing startup after DNS COOKIE support was added.
- RateLimit webserver stats now resolve runtime reader callbacks by `db_path` using exact, absolute, and normalized suffix matching, preventing missed current-window/profile metrics when configured paths and plugin runtime paths differ.
- Admin plugin/cache paged tables now retain active search text, sort selection, page size, and enabled filters across auto-refresh cycles, preventing view resets while monitoring mDNS and other plugin pages.
- DNS UPDATE processing honors RFC 2136 class semantics more correctly: prerequisite and update sections use the effective `deleting` class when present, enforce zone-boundary checks, delete specific RDATA for CLASS NONE, delete RRsets/names for CLASS ANY, and merge zone-class additions instead of wholesale RRset replace.
- Built-in DNSSEC `ROOT_DNSKEY` trust material is the real IANA root KSK-2017 (key id `20326`, RSASHA256) with a regression test. (Operator trust-anchor wiring completed later; see Unreleased.)
- Runtime reload fails closed when a *configured* cache backend cannot be loaded or fails `validate_connection()` (raises rather than continuing with an empty/broken cache).

### Tests
- Added `tests/server/test_dns_tsig.py` coverage for feature defaults, verify/sign helpers, optional/require modes, bad TSIG rejection, and cache re-sign hygiene.
- Added `tests/server/test_dns_cookies.py` coverage for server-cookie roundtrip/rollover/expiry, default-enabled feature flags, learn-mode attach and cache strip hygiene, `require_udp` BADCOOKIE skip-upstream behavior, valid-cookie acceptance, TCP non-blocking, and disabled-mode hygiene; updated existing cookie-handling tests for the new defaults.
- Added `tests/helpers/webserver_test_cfg.py` (`normalize_web_cfg_layout`) and adapted webserver suites so fixtures explicitly enable the HTTP surfaces they exercise under the new secure defaults.
- Added `tests/test_webserver_tls_generate.py` coverage for generate policy aliases, openssl availability, default key paths, incomplete pairs, and path-allowlist rejection.
- Expanded FastAPI/threaded/admin UI coverage for feature-gate behavior, hidden reload/restart when admin is off, and TLS startup integration (`tests/test_webserver.py`, `tests/test_threaded_handlers_coverage.py`, `tests/servers/test_webserver_admin_ui.py`).
- Added security-hardening regression coverage for threaded TCP connection/query caps, `refuse_any`, recursive destination allowlisting, and stats store cardinality caps (`tests/servers/test_tcp_threaded_limits.py`, `tests/test_security_hardening_batch.py`).
- Updated MySQL/PostgreSQL cache TTL backend tests and MQTT/MySQL/SQLite query-log backend tests to import shared `db_drivers` and `querylog.common` helpers.
- Added `tests/servers/test_api_request_audit.py` coverage for redaction behavior and append-only trigger enforcement.
- Added FastAPI and threaded integration tests to verify API request audit row insertion and sensitive field redaction.
- Added regression coverage for per-plugin `disable_api` handling in config parsing, FastAPI plugin routes, and threaded handlers.
- Added/expanded coverage for URL-form upstream schema generation and config normalization/validation paths.
- Added DockerHosts regression coverage for warning-throttling behavior and updated RateLimit tests for the new `deny_delay` option.
- Added FastAPI and threaded webserver coverage for expanded plugin API routes, snapshot alias compatibility, and shared admin-logic delegation.
- Added admin UI regression coverage asserting paged table view-state persistence wiring for search/sort restoration in shipped `index.html`.
- Added regression coverage for admin action routes/handlers and AXFR TSIG runtime/schema/config resolution compatibility paths.
- Added and expanded regression tests for bounded async request-body reads and DoH/webserver oversized-body handling paths (`tests/servers/test_doh_api_unit.py`, `tests/test_webserver.py`, `tests/test_webserver_routes_core_branch_coverage.py`).
- Added branch and behavior coverage for API request audit retention defaults/pruning and control-row persistence (`tests/servers/test_api_request_audit.py`).
- Added retention-cadence normalization coverage across query-log backends (`tests/stats/test_json_logging_backend.py`, `tests/stats/test_mongodb_backend.py`, `tests/stats/test_mysql_mariadb_backend.py`, `tests/stats/test_postgresql_backend.py`, `tests/stats/test_stats_sqlite_store.py`).
- Added startup warning regression coverage for `foghorn.main` security-warning helper paths, DNSSEC missing-dependency warning logging, and statistics retention warning logging (`tests/test_main_security_warnings.py`).
- Added webserver startup warning regression coverage for public plaintext admin binds, public OpenAPI/docs exposure, permissive public CORS, and public threaded fallback warnings (`tests/test_webserver.py`).
- Added API audit startup warning coverage for implicit `api_request_audit` defaults (`tests/servers/test_api_request_audit.py`).

### Documentation
- Documented `server.features.cookies` options in `example_configs/kitchen_sink.yaml` and `example_configs/server_all_options.yaml`.
- Updated `docs/RFCs.md` for RFC 7873 downstream server cookies, learn/`require_udp` modes, cache hygiene, and remaining upstream-cookie gap.
- Documented HTTP surface gates and admin TLS generate options in `example_configs/kitchen_sink.yaml` and `example_configs/server_all_options.yaml`.
- Expanded `docs/RFCs.md` notes for transport, TLS/DoT, DNS Cookies, ECS, extended errors, zone transfers/TSIG, and related feature coverage.
- Documented `server.features.refuse_any`, recursive destination policy knobs, threaded TCP hardening parity, and `stats.max_store_*` cardinality caps in README, example configs, and query-log hardening docs.
- README briefly documents `server.http` enablement gates (`enable_api` / `enable_admin` / `enable_schema` / `enable_docs`) and points at DNS COOKIE / QUERY TSIG feature blocks.
- `docs/API.md` documents HTTP Basic auth (`server.http.auth.mode: basic`) and notes the built-in admin UI is token-oriented.
- Filter and RateLimit example configs include `time_rules` and `deny_delay` respectively.
- Operator note: startup backend preflight is fail-closed for configured cache and stats/query-log backends (`docs/README-DEV.md` and README).
- `CONTRIBUTING.md` terminology prefers `allowlist` / `blocklist`; project structure paths corrected under `src/foghorn/`.

## 0.7.1
### Added
- Added a new resolve plugin `DnsRebinding` (`type: dns_rebinding`) that inspects post-resolve A/AAAA answers and denies rebinding-style responses when non-allowlisted names resolve to configured private CIDRs.
- Added `DnsRebinding` plugin aliases (`dns_rebinding`, `no_rebinding`, `rebinding`) and typed config fields for `allowlist_domains`, `allowlist_mode`, and `private_cidrs`, with schema generation updates in `assets/config-schema.json`.
- Added `upstreams.health.max_recheck` (with compatibility alias `max_recheck_seconds`) so operators can cap unhealthy-upstream retry backoff, and exposed the field in runtime parsing/default config expansion and generated schema metadata.
### Fixed
- InMemoryTTL cache initialization now treats invalid `min_cache_ttl` values as `0` instead of raising during plugin construction.
- InMemoryTTL admin snapshot counting now handles malformed cache store payloads defensively and treats malformed rows as expired entries instead of failing snapshot generation.
- Restored MySQL/MariaDB stats backend alias registration by defining `MySqlStatsStore.aliases = ("mysql", "mariadb")` as a real class attribute, so alias-based backend selection works reliably.
- Resolver forward-mode ECS handling now strips untrusted inbound ECS from outbound upstream requests before optional trusted/synthesized ECS injection, preventing spoofed ECS leakage.
- Upstream-health backoff handling now clamps extreme `fail_count` values safely and enforces `max_recheck` caps without overflow, even for malformed or extremely large prior counters.
- Failover aggregate errors now emit a compact `All upstreams failed` message including concise last-error details plus per-upstream fail counts/state markers, and upstream recovery now logs when degraded/down entries are marked healthy again.

### Changed
- `foghorn.utils.ip_networks` helper signatures and docs now explicitly support optional iterable inputs for membership helpers and document defensive parsing behavior.
- Statistics subsystem startup logs now use explicit `Starting ...` phrasing and emit before the statistics reporter thread starts, aligning log timing with startup behavior.
- Clarified `MultiStatsStore` query-log backend semantics and method docs (including sync `increment_count` vs queued `insert_query_log`) and documented effective primary-backend selection behavior in loader docs.
- Added defensive `# pragma: no cover` annotations to non-fatal fallback branches in query-log backend retention/pagination helpers and zone journal lock/fsync/temp-cleanup paths.
- Resolver/runtime/config paths now use canonical `server.features` ECS toggles (`ecs.enabled`, trust controls, forwarding/synthesis, plugin-targeting opt-in) with compatibility aliases preserved for legacy `server.enable_ede` and `server.forward_local` keys.
- Query result payloads now include source/effective-target/ECS metadata for ECS-aware requests, and ECS-influenced lookups bypass shared cache read/write paths to prevent cross-subnet contamination.
- Consolidated EDNS request/response helpers (payload clamping, EDE attachment, COOKIE handling, ECS parse/serialize/upsert/strip) into `src/foghorn/servers/edns_utils.py` and updated server/runtime/UDP call sites to use the shared module.
- AccessControl and RateLimit now support `use_effective_target_ip`, allowing policy and identity evaluation against resolver-derived targeting IP when enabled.

### Tests
- Added branch-complete defensive regression coverage for `InMemoryTTLCache` in `tests/cache_plugins/test_in_memory_ttl_branches.py`, including malformed cache internals and import-fallback paths.
- Added focused helper coverage for `foghorn.utils.ip_networks` in `tests/utils/test_ip_networks.py` for `None`/blank/bad-input parsing and CIDR membership edge cases.
- Expanded query-log backend loader tests with branch-focused coverage for `MultiStatsStore`/`load_stats_store_backend` edge paths (empty backend list, queue-capacity derivation, invalid backend entries, primary selection, and fan-out error tolerance).
- Expanded ZoneRecords journal tests with edge/corner coverage for normalization, action validation, tail scanning, writer/reader limits, manifest/snapshot handling, and compaction failure paths.
- Added focused `DnsRebinding` plugin tests for private IPv4/IPv6 deny behavior, allowlist exact/suffix handling, non-private skip behavior, and BasePlugin target gating; added resolver pipeline coverage to assert post-resolve deny is enforced as NXDOMAIN.
- Added resolver ECS regression coverage in `tests/test_resolve_query_bytes_pipeline.py` for trusted inbound forwarding, untrusted ECS suppression, synthesized ECS cache bypass behavior, and ECS metadata emission in query-log result contexts.

### Documentation
- Added `docs/plugins/resolve/dns_rebinding.md` and `example_configs/plugin_dns_rebinding.yaml`, and updated README/API resolve plugin documentation to include `DnsRebinding` behavior and configuration examples.

## [0.7.0]
### Release themes (summary)
#### Security and hardening
- Moved multiple critical paths to fail-closed behavior (DNS UPDATE authorization, admin auth mode handling, schema-loading failures, and request body-size enforcement).
- Replaced unsafe cache deserialization with a safe tagged JSON codec across Redis, Memcached, MongoDB, SQLite, MySQL/MariaDB, and PostgreSQL paths.
- Tightened external fetch safety in `FileDownloader` with redirect hop validation, destination IP policy checks, and bounded response handling.

#### ZoneRecords, DNS UPDATE, and transfer controls
- Expanded DNS UPDATE into a full journaled workflow with replay/compaction, scope enforcement, replication-role controls, and stronger TSIG/key-source validation.
- Hardened AXFR/IXFR/NOTIFY behavior with stricter policy gates, transfer/rate limits, and safer refresh scheduling.
- Clarified authoritative source precedence and aligned runtime behavior with documented load semantics.

#### Rate limiting and overload management
- Retuned built-in RateLimit profiles and tightened global/per-key invariants so profile and snapshot behavior is more consistent.
- Expanded enforcement controls around bootstrap/warmup/burst behavior, deny visibility logging, and CIDR-based bucket handling.
- Improved overload behavior across listeners, async queues, and fallback paths to keep service behavior predictable under pressure.

#### Query-log and observability
- Added query-log flood controls (sampling, dedupe, grouped/bucket caps, retention guards, and backend maintenance/pruning controls).
- Improved query-log diagnostics with EDE-aware filtering and better upstream/error context in admin payloads.
- Expanded runtime visibility with rolling RPS windows and richer RateLimit/query-log/admin snapshots.

#### Admin API and UI evolution
- Improved FastAPI/threaded parity for auth, validation, and schema/config endpoints.
- Added practical UI usability updates (auto-refresh intervals, persistent sorting/state, and better plugin/rate-limit rendering).
- Migrated diagram rendering workflow to Graphviz with theme-aware output and safer fallback behavior.

#### Runtime resilience and performance
- Reduced lock contention and hot-path overhead with bounded caches, async batching improvements, and targeted helper/cache refactors.
- Strengthened upstream failover/transport validation to reject malformed or mismatched responses consistently.
- Improved lifecycle orchestration for plugin setup/post-setup/shutdown paths and runtime-state consistency during reload.

#### Testing and documentation
- Added broad regression coverage for DNS UPDATE, AXFR/IXFR, RateLimit invariants, query-log retention/batching, admin parity, and config validation.
- Expanded operational documentation and examples, including dedicated query-log hardening guidance.

### Detailed implementation notes
- Query-log filtering now accepts `ede_code` across API routes, threaded handlers, admin payload helpers, and SQLite/MySQL/PostgreSQL/MongoDB backends, with UI filter controls and EDE drilldowns wired into the admin page.
- Query-log payload shaping now derives an `error` value using fallback precedence (`item.error` → `result.error` → synthesized EDE text), and upstream-sourced rows now surface upstream identifier/URL context for clearer operator diagnostics.
- Upstream identity resolution now prefers explicit upstream `id` values, and upstream health/admin payload paths migrate legacy health/run-count keys (`host:port`/URL) to current ids to preserve continuity across config transitions.
- RateLimit now always records per-key window samples for `rate_profile_windows`, computes zero-filled lookback averages from sampled windows, and exposes per-key rolling `avg_rps_1m` / `avg_rps_5m` / `avg_rps_10m` in admin rate-limit snapshots.
- Built-in RateLimit profile presets were retuned again (`localhost`, `home`/`lan`, `smb`, `enterprise`, `public`) and profile-resolution tests were updated for the active defaults (including `home.min_enforce_rps=4`).
- Added dedicated query-log hardening documentation (`docs/query-log-hardening.md`) plus a full example config (`example_configs/logging/query_log_hardening.yaml`), and linked both from the README query-log section.
- RateLimit sqlite profile writes now enforce a global floor row/window invariant so non-global buckets cannot persist stronger `max_rps`/sample history than the global key, including pre-seeding when non-global rollover updates arrive before a global row exists.
- Upstream health state classification now treats entries as unhealthy only while `down_until` is in the future; the intermediate `degraded` state based only on `fail_count` was removed from failover/runtime health payloads.
- Admin uvicorn startup now derives conservative `limit_concurrency`/`backlog` settings from process `RLIMIT_NOFILE` (or explicit override when configured), and logs the applied limits for easier runtime diagnostics.
- Config persistence helper coverage was expanded with a dedicated test module for backup listing/pruning, copy-vs-replace writes, and safe-write cleanup/fallback semantics; helper docstrings now clarify best-effort behavior on pruning/listing/cleanup failures.
- Expanded cache/query-log backend regression coverage for Memcached and MySQL-family helpers (driver normalization/order/fallback and malformed payload handling paths), and refreshed README test coverage badges to 89%.
- RateLimit now supports `min_burst_threshold` (with compatibility aliases `min_boot_rps` / `min_boost_rps`) as the floor for burst-threshold derivation, defaults that floor to `min_enforce_rps` when unset, and caps non-global profile sample counts to global samples to keep per-key/global profile progression aligned.
- RateLimit runtime/admin snapshots now include recent global RPS lookbacks (`rps_1m`, `rps_5m`, `rps_10m`), and webserver rate-limit helper aggregation now applies global-versus-per-key invariant normalization with TTL-throttled warning emission when sampled/profile maxima drift out of expected bounds.
- RateLimit active-window tracking now guards against late-window thread updates regressing `_active_window_id`, and additional regression tests cover late-thread races plus the invariant that global `max_rps` must not fall below per-key maxima.
- Admin UI/plugin snapshot rendering now surfaces 1m/5m/10m global RPS in RateLimit views, improves table/fragment replacement behavior (including scroll restoration), and DockerHosts TXT/Info table cells are explicitly marked as HTML-renderable for richer display formatting.
- Example rate-limit profile config comments were simplified to avoid embedding stale numeric defaults while retaining profile-selection guidance.
- FileDownloader now validates resolved destination IPs for configured URLs and redirect targets (rejecting private/loopback/link-local/reserved destinations unless explicitly allowed), follows redirects with manual per-hop URL validation, and enforces a bounded redirect hop limit during HEAD/GET checks.
- ZoneRecords DNS UPDATE authorization now fails closed when configured allowlist sources resolve empty, and DNS UPDATE security-validation exceptions now return `REFUSED` (with best-effort TSIG signing) instead of silently continuing.
- Admin web auth evaluation is now centralized and shared across FastAPI and threaded handlers, token checks use constant-time comparison, unsupported auth modes now fail closed with explicit 500 errors, and threaded `/api/v1/plugin_pages` plus `/api/v1/ratelimit` now enforce auth consistently.
- Added fallback/admin auth parity coverage comparing FastAPI and threaded responses for token-mode success/failure and missing-token error paths, plus targeted coverage for the newly protected threaded endpoints.
- DockerHosts admin snapshot table metadata now renders TXT/Info values as a joined text list (`' | '`) rather than HTML-marked content.
- RateLimit burst-threshold recalculation now applies `min_enforce_rps` as a floor before max-clamping, aligning derived burst limits with enforcement threshold computations.
- Added shared SQL safety helpers for validated identifier/placeholder composition and adopted them across SQL-backed cache/query-log paths to reduce unsafe dynamic SQL interpolation risk.
- Query-log aggregate/grouping paths now enforce a grouped-result cap (`MAX_QUERY_LOG_AGG_GROUPED_RESULTS=50000`) across admin logic and backend implementations, and grouped SQL/Mongo queries now short-circuit oversized high-cardinality result sets.
- Query-log retention pruning for `max_records` now uses deterministic `(ts,id)` cutoff deletion in MySQL/MariaDB, PostgreSQL, SQLite, and MongoDB backends, improving bounded-retention behavior under ties and large datasets.
- SQL/MQTT/Influx query-log backends now default to async logging, and JSON logging now applies a default prune cadence (`retention_prune_every_n_inserts=256`) when record/byte retention is enabled without an explicit prune schedule.
- StatsCollector counter persistence now batches `increment_count` operations outside the collector lock, reducing lock hold time and contention on hot paths while preserving counter semantics.
- DoH handling now returns HTTP 504 (instead of silent connection close) for resolver drop/timeout in threaded handlers, and DoH upstream transport now enforces bounded response-body reads with `Content-Length` prechecks and hard size caps.
- Admin config/restart JSON endpoints now enforce a shared body-size limit (`MAX_ADMIN_JSON_BODY_BYTES=5_000_000`) in both FastAPI and threaded handlers, and aggregate API validation now applies bucket limits regardless of grouping plus grouped-result limits for grouped requests.
- ZoneRecords DNS UPDATE journal replay now replaces only records within the target zone (preserving other zones in global maps), and compaction threshold checks now use journal sequence deltas from manifest state instead of full entry-count scans.
- Resolver plugin behavior updates include: `EtcHosts` legacy `file_path` compatibility wiring, `GreylistExample` `setup()` lifecycle alignment with `start()` compatibility aliasing, `Filter` `:memory:` warning gating to list-backed usage, `MdnsBridge` per-type browser shutdown on service-type removal, `FlakyServer` percent-only failure-mode configuration, and `RateLimit` default deny mode moving to `nxdomain` with global-window accounting applied before per-key updates.
- Filter plugin now only warns about `db_path=':memory:'` startup resets when allow/block data or list files are configured, avoiding noisy warnings for target-only configurations with no persisted list state.
- Admin UI footer text was simplified to show the project GitHub link and a generic open-source label.
- Admin UI now includes a configurable auto-refresh interval selector (off/5s/15s/1m/5m) persisted in local storage, refreshes the active tab view (stats/query-log/config/plugins), and preserves table sort state across local/searchable/paged tables.
- Admin stats/plugin panel rendering now rebuilds content in detached fragments before swapping into the live DOM, reducing in-place mutation churn during refreshes and making disabled-state/plugin snapshot updates more stable.
- RateLimit bootstrap enforcement now uses `bootstrap_rps` directly (without burst-factor amplification), rollover sample flushing now avoids duplicate stale-key profile writes during concurrent window transitions, and global profile sample backfill is aligned with per-key idle-gap behavior.
- Added regression coverage for AXFR runtime normalization/clamping (including malformed TSIG entry filtering), UDP asyncio response-size-enforcement fallback behavior, and updated RateLimit tests for bootstrap/no-burst and rollover/global sample accounting paths.
- Config validation now defaults unknown schema keys to `error` (instead of `warn`) across CLI/runtime/parser paths, and plugin hook validation now rejects unsupported keys (including nested hook mapping typos) with explicit config-path errors.
- Query-log backends now support configurable write batching (`batch_writes`, `batch_time_sec`, `batch_max_size`) for InfluxDB, JSON logging, MongoDB, MySQL/MariaDB, and PostgreSQL stores, with pending-write flushes on close and read/report paths to preserve visibility semantics.
- SQLite stats/query-log helpers now flush pending batched operations before read helpers (`has_counts`, `export_counts`, `has_query_log`) for read-after-write consistency in batch mode.
- Filter plugin pre-resolve domain decision caching is now namespaced per plugin instance name, preventing allow/deny cache leakage across multiple Filter instances sharing a cache backend.
- Rate-limit profile collection now canonicalizes competing global alias rows into one deterministic profile row so API output no longer depends on sqlite row ordering.
- Example configs were updated to use nested Python logging shape (`logging.python.level` / `logging.python.stderr`) rather than legacy top-level logging keys.
- Runtime reload teardown now keeps the old-plugin reaper alive until queued generations age past the shutdown grace window, so `shutdown()` runs without requiring an additional reload cycle.
- Query-log backends now default `max_logging_queue` to `16384`, and `BaseStatsStore` queue-pressure metrics now track drop reasons (`full`, `low_priority`) with low-priority query-log shedding under sustained queue pressure.
- Server hot-path helpers now normalize unknown qtypes to `UNKNOWN` for stats labels, bound plugin-order and non-QUERY opcode rate-bucket caches, and clear coalescing in-flight markers when background submissions are rejected.
- Namespaced cache views now preserve cache capacity/eviction settings, and current-cache namespace wrappers now bound in-memory maxsize using backend cache budget hints.
- FileDownloader now enforces bounded streamed downloads (including `Content-Length` pre-checks and mid-stream overflow aborts), and ZoneRecords DNS UPDATE rate buckets now prune stale entries during request processing.
- Example config behavior now documents dropping responses on overload via `overload_response: drop`.
- RateLimit now emits startup warnings when configured limits are likely to be shadowed by stricter thresholds (for example warmup/bootstrap/global caps versus per-key hard caps), and its docstrings now explicitly note that listener concurrency controls (e.g. `max_in_flight`) are enforced outside the plugin and may apply before RPS-based limits.
- Hardened external cache backends against untrusted-data deserialization by replacing pickle-based payload decoding with a safe JSON/tagged codec in Redis, Memcached, MongoDB, SQLite, MySQL, and PostgreSQL cache paths; legacy pickle-encoded cache entries now fail closed as cache misses (with best-effort cleanup), and persisted key encoding updates in SQLite/MySQL/PostgreSQL may invalidate previously stored entries until repopulated.
- Added query-log flood hardening controls across runtime/config/backends: global `logging.max_logging_queue`, retention byte caps (`max_bytes`), prune cadence controls (`prune_interval_seconds`, `prune_every_n_inserts`), pre-persistence sampling (`query_log_sampling`) and dedupe (`query_log_dedupe`) options, plus backend maintenance knobs (SQLite/PostgreSQL vacuum, MySQL optimize, MongoDB native TTL index support, SQLite auto-vacuum mode).
- Runtime stats initialization now propagates global logging retention defaults into backend configs (with per-backend override precedence) and passes query-log sampling/dedupe settings into `StatsCollector` so persistent query-log writes can be throttled before backend insert.
- Hardened ZoneRecords file/transfer behavior by keeping BIND path reads pinned to the validated resolved path (even if CWD changes mid-load) and pruning stale AXFR per-client rate-limit buckets after idle TTL expiry.
- Retuned built-in RateLimit profile presets in `rate_limit_profiles.yaml` (`slow`, `medium`, `fast`, `localhost`, `home`/`lan`, `smb`, `enterprise`) and updated profile resolution tests to match the new defaults.
- Refined internal naming in stats composition helpers from `*Mixin` to `*Utils` (collector and sqlite_store helper classes) while preserving runtime behavior.
- Expanded README hardening guidance with a new query-log flood hardening section, including recommended logging controls and backend-specific maintenance options.
- Server response handling now strips upstream DNS COOKIE options before caching and rebinds COOKIE on each response to the active client request (removing stale COOKIE data when the request has no cookie).
- Resolver DNSSEC handling now classifies pre-plugin override and forwarded responses consistently, applies AD-bit updates in validate mode, and treats signed authoritative local responses as zone-secure when classification would otherwise be unsigned/bogus.
- Search-domain qualification now excludes DNSSEC RR types, and ZoneRecords now synthesizes search-alias CNAME responses (plus target RRsets when present) for qualified positive and NODATA authoritative answers.
- SSHFP scan tooling now supports reverse PTR hostname expansion for IP targets (enabled by default, configurable via `--reverse-ptr` / `--no-reverse-ptr`) and emits PTR-derived SSHFP owners in both standard and zone-record output modes.
- ZoneRecords NOTIFY sender resolution/rate-limit helper state now uses bounded TTL caches to prevent unbounded in-memory growth under long-running traffic.
- Added shared DNS/IP helper modules (`dns_names`, `ip_networks`) and adopted them across resolver, server, querylog, stats, and ZoneRecords paths to standardize normalization and network parsing.
- Added resolver search-domain qualification controls (`server.resolver.search`) and applied qualification before cache keys, plugin dispatch, stats recording, and upstream forwarding.
- Expanded DNS-name helper coverage with qualification heuristics (`is_single_label`, `has_proper_tld`, `qualify_name`, `should_qualify`) and focused tests for suffix/exact non-proper-TLD modes.
- Extended RateLimit deny visibility controls with `deny_log_first_n` per blocked episode and updated `deny_log_interval_seconds` default to `60` seconds.
- Updated RateLimit schema/docs examples to describe deny-episode query-log visibility behavior and the new deny logging defaults.
- Migrated several hot-path/helper constants to `typing.Final` and refreshed selected helper caches (including MdnsBridge helper methods) to explicit `registered_lru_cache` sizing.
- Hardened resolver plugins with stricter list/file parsing, safer validation, cache/pruning controls, and improved policy enforcement in Filter, FileDownloader, mDNS, SSH Keys, and related host-source/access-control paths.
- Expanded RateLimit behavior and configuration with bootstrap/warmup controls and PSL strictness options, and improved built-in profile loading fallback behavior.
- Updated plugin test coverage and plugin documentation/schema content to reflect the new parsing, normalization, and policy semantics.
- Added a post-setup plugin lifecycle hook (`post_setup`) so deferred background tasks can start after setup ordering completes; FileDownloader now uses this hook for startup freshness checks.
- Hardened ZoneRecords load/notify safety with path traversal rejection, source file/record/value budget limits, optional SOA/PTR synthesis controls, and outbound NOTIFY target allowlist/throttling/private-address policy controls.
- Added a local Docker Compose observability stack (`docker/`) provisioning InfluxDB + Grafana with a prebuilt Foghorn query-log dashboard and datasource wiring.
- Improved config-diagram rendering efficiency by skipping PNG re-renders when generated DOT content is unchanged.
- Expanded AXFR/IXFR hardening with configurable `server.axfr` policy controls (TSIG requirements/keys, per-client rate limiting, concurrent transfer caps, transfer pacing, and per-message sizing limits), plus runtime snapshot/config-dump exposure for these settings.
- Added TSIG support for ZoneRecords AXFR upstream pulls (`axfr_zones[*].upstreams[*].tsig`) and TSIG-validated/signed downstream AXFR/IXFR serving, including transport plumbing updates for TCP/DoT request-wire verification.
- Hardened ZoneRecords watchdog/polling file handling with optional watcher path-prefix constraints, parent-traversal rejection, optional absolute-path rejection, capped watched-file/directory counts, and capped polling snapshot sizes.
- Improved RateLimit enforcement and observability: bootstrap profiles now enforce immediately when configured, per-key hard caps apply even below `min_enforce_rps`, burst reset timing is configurable via `burst_reset_windows`, and admin snapshots include effective per-bucket limits plus interval/overall RPS views.
- Updated built-in RateLimit profiles (`slow`/`medium`/`fast`/`localhost`/`home`/`lan`/`smb`/`enterprise`) and profile resolution paths so profile-backed settings are consistently available in plugin loading and admin/stat helpers.
- Improved admin usability with richer query-log drilldowns/filter controls, enhanced rate-limit profile rendering, and plugin/cache section ordering updates; upstream status payloads now redact sensitive config keys and truncate oversized error strings.
- Reworked RateLimit bucket enforcement and profile tuning with `limit_recalc_windows`, per-window active-key tracking, and explicit UDP network prefix bucketing (`bucket_network_prefix_v4` / `bucket_network_prefix_v6`) replacing legacy UDP keying behavior.
- Expanded admin/API RateLimit observability to include current per-bucket RPS snapshots, burst thresholds, and enforcement-active state in both runtime stats payloads and the web UI tables.
- Extended PTR-domain targeting for resolve plugins so `EtcHosts` and `ZoneRecords` can evaluate reverse PTR owners against configured domain targets before applying plugin decisions.
- Added `PluginDecision.suppress_query_log` support in server decision handling and removed the legacy minimal DoH server module/tests that are no longer used by the current server stack.
- Added shared query-log aggregate bucket enforcement (`MAX_QUERY_LOG_AGG_BUCKETS=20000`) and wired it through admin logic, API routes, and all query-log store backends to reject oversized dense aggregate requests safely.
- Added capped unique-client/unique-domain tracking in StatsCollector (`max_unique_clients`, `max_unique_domains`), including warm-load truncation handling and dropped-count visibility in snapshot totals.
- Hardened threaded admin request body handling with strict Content-Length parsing/caps for config save and diagram upload paths, and aligned aggregate/query snapshot handlers to surface AdminLogic HTTP errors consistently.
- Added config backup retention helpers and pruning in webserver config persistence so timestamped config backups are automatically bounded (`DEFAULT_CONFIG_BACKUP_RETENTION_COUNT=20`).
- Improved DNS UPDATE safety by cloning record maps for isolated mutation, adding stale-snapshot conflict detection on commit, and expanding branch coverage for concurrent conflict handling.
- Improved transport resilience/observability across DoT/TCP/UDP paths with explicit expected-disconnect handling and richer exception logging context in resolver/server code.
- Expanded use of registered cache decorators and cache sizes in hot paths (AccessControl, RateLimit, ZoneRecords DNSSEC/name normalization helpers) to improve throughput under load.
- Updated admin UI dark-theme button visibility so button controls render with clearer accent outlines, and refreshed README coverage badges from 87% to 85%.
- Standardized decorated helper cache naming from `registered_lru_cached` to `registered_lru_cache` across runtime modules, docs, examples, and generated schema text.
- Added `registered_ttl_cache(maxsize, ttl)` as a registry-aware TTL decorator and migrated helper TTL call sites from `registered_cached(cache=TTLCache(...))` to the new helper in DNSSEC, ZoneRecords, runtime-state snapshots, and web/stats helper paths.
- RateLimit now fails over to an internal stateful in-memory counter cache when the configured cache backend is `NullCache`, so per-window enforcement continues to work when response caching is disabled.
- ZoneRecords DNS UPDATE authorization now uses file-signature-aware list caching plus per-zone/per-principal cache key prefixes for allow/block name/IP scope checks, and UPDATE writes now fail closed when persistence is enabled but a journal writer cannot be acquired.
- Increased the `BaseStatsStore` default bounded async queue fallback size from `4096` to `65536` operations to reduce avoidable drops during short bursts when no explicit queue limit is configured.

### Breaking Changes

- ZoneRecords plugin source precedence order has been **revised** to match documentation: inline records (highest) → AXFR zones → file_paths → bind_paths (lowest). Previously the order was the reverse of this.
  - This changes which source wins when the same `(domain, qtype)` is defined by multiple sources.
  - `load_mode=first` order has been updated to reflect the new precedence: inline → axfr → file_paths → bind_paths.
- AXFR zones now enforce `minimum_reload_time` timing on reload, preventing excessive upstream load. Previously, AXFR was only loaded once at startup.
- The `minimum_reload_time` field in `axfr_zones` entries now triggers reloads only after the configured seconds have elapsed since initial load or last NOTIFY receipt (default 0 = reload on every load).
- Threaded UDP/TCP listeners now refuse to start on non-loopback bind hosts unless `server.limits.allow_unsafe_threaded_listeners=true` is set. Prefer asyncio listeners for exposed interfaces.
- UDP listener now defaults to asyncio everywhere (including localhost). Threaded fallback only allowed on localhost or when explicitly permitted via `allow_unsafe_threaded_listeners`.
- Extended DNS Errors (RFC 8914) now enabled by default for improved error diagnostics across DNS resolvers, rate limiting, and access control.
- Rate limit plugin now adds EDE messages (code 17 "Rate-Limited") when rate limiting, providing better visibility into why queries were rejected.
- ZoneRecords no longer learns NOTIFY destinations from AXFR clients via `axfr_notify_all`; outbound NOTIFY now uses configured `axfr_notify` targets only (`axfr_notify_all` is deprecated and ignored).

### Added
- Admin API: added `/api/v1/config/schema` and `/config/schema` endpoints (FastAPI and threaded admin server) to return the active JSON config schema document.
- UDP listener: added `server.listen.udp.max_query_bytes` (default 4096) to cap accepted UDP query payload size; packets smaller than a DNS header (12 bytes) or larger than the cap are dropped silently.
- ZoneRecords DNS UPDATE TSIG config now supports pluggable external key loading via `tsig.key_sources` (default `type: file` loader).
- ZoneRecords DNS UPDATE now supports optional persistence, replication, and security config blocks under `dns_update`:
  - `dns_update.persistence` (journal fsync/size/compaction controls),
  - `dns_update.replication` (role/node/NOTIFY routing controls),
  - `dns_update.security` (message/rrset/owner/rdata/ttl limits and update rate limits).
- ZoneRecords DNS UPDATE persistence now includes durable per-zone journal files, startup replay, and journal compaction primitives.
- Upstreams: support backup upstream endpoints via `upstreams.backup.endpoints` (normalized alongside primary endpoints).
- Upstreams: added `upstreams.health` tuning config (health thresholds/probes) and surfaced it in admin upstream status payloads.
- Upstreams: added `upstreams.health.profile` to apply built-in upstream health preset bundles from `upstreams_health_profiles.yaml`.
- Admin UI: added AccessControl and RateLimit plugin snapshot endpoints and UI descriptors.
- Plugins: added `targets.rcodes` support for post-resolve plugin targeting.

- Rate limit configuration warning: Foghorn now warns at startup when listeners bind to non-loopback addresses without a rate_limit plugin configured. This provides operators guidance for DoS protection on exposed deployments.
- Tooling: added `scripts/dump_effective_config.py` and `foghorn.config.config_dump` helpers to render an "effective" config (variables expanded + core runtime defaults made explicit) as YAML or JSON for debugging.
- Runtime: added a dedicated bounded background executor controlled by `server.limits.bg_executor_workers` for non-resolver background tasks.
- Plugins/config: added plugin profile preset loading helpers plus built-in RateLimit profile presets (default/single/lan/smb/enterprise) and an example configuration demonstrating profile selection and per-field overrides.
- Plugins/config: include built-in `*_profiles.yaml` in installed distributions so presets can be loaded via package resources.
- ZoneRecords: added `path_allowlist` support for `file_paths`/`bind_paths`, plus zone suffix and NSEC3 owner indexes to speed authoritative lookups and DNSSEC negative-proof matching.
- ZoneRecords AXFR: added polling controls (`poll_interval_seconds`, `axfr_poll_min_interval_seconds`) plus transfer safety limits (`max_rrs_per_zone`, `max_bytes_per_zone`, retry/backoff controls, and public/private upstream gating).
- AXFR transport: added hard per-transfer caps (`max_rrs`, `max_total_bytes`) with explicit transfer errors when exceeded.
- RateLimit: added `stats_window_seconds` to support window-scoped periodic summary logging and aggregation.
- Tests: added focused coverage for AXFR size caps, ZoneRecords helpers/journal edge paths, DNS name helpers, and background executor behavior.

- ZoneRecords plugin: Implemented DNS UPDATE (RFC 2136) with full RFC 2136 support:
  - Prerequisite evaluation checks for RRset existence/nonexistence and name in use.
  - Update operations: ADD/DELETE/REPLACE semantics for RRs and RRsets with atomic commits.
  - Per-key (TSIG) and per-token (PSK) scopes: allow/block updated names and allow/block A/AAAA values.
  - TSIG authentication enforcement with algorithm and fudge validation.
  - Name/value authorization checks against configured allow/block lists.
  - Client IP authorization via `allow_clients` and `allow_clients_files`.
  - Zone-boundary checks: all operations confined to configured zone apex.
  - Tooling: `make gen-tsig-key` and `make gen-psk-token` to generate secrets and config snippets.
  - Documentation: added DNS UPDATE docs and an example plugin config.
- Config validation: strip top-level `templates` after variable expansion so YAML authoring helpers don’t trip schema validation.
- ZoneRecords plugin: Added `minimum_reload_time` field to `axfr_zones` entries to control when AXFR zones can be reloaded, allowing load balancing between staying current and avoiding excessive upstream transfer load while still honoring NOTIFY events.
- DoS hardening:
  - Added a shared, bounded resolver executor for asyncio servers (`server.limits.resolver_executor_workers`).
  - Added asyncio TCP/DoT connection limits (`max_connections`, `max_connections_per_ip`), per-connection query caps (`max_queries_per_connection`), and idle timeouts (`idle_timeout_seconds`).
  - Added asyncio UDP listener support with in-flight caps (`server.listen.udp.use_asyncio`, `max_inflight`, `max_inflight_per_ip`, and `max_inflight_by_cidr`) and optional response ceiling (`max_response_bytes`).
  - Added DoH request size caps (GET param decode and POST body) returning HTTP 413 for oversized requests.
  - Added TCP DNS and AXFR frame size caps (length-prefixed max 65535 bytes).
  - Added recursive resolver referral-processing caps (NS names, glue records scanned, and next-hop server list).
  - Added `allow_threaded_fallback` knobs for DoH (`server.listen.doh.allow_threaded_fallback`) and the admin web UI (`server.http.allow_threaded_fallback`).
  - Added DoH parameter size validation before base64 decoding to prevent processing oversized payloads.
  - Added automated upstream health cleanup to prevent unbounded memory growth in `upstream_health` dict.
  - Reduced default recursive `max_depth` from 16 to 12 for better DoS resistance (fully configurable via `server.resolver.max_depth`).
- Config schema generation now allows optional `comment` and `id` metadata fields on object mappings, with runtime validation enforcing string type and max length (254).
- RateLimit plugin now supports `burst_windows` to cap consecutive burst windows and `stats_log_interval_seconds` for periodic summary logs.
- Resolver runtime: added `servers/dns_runtime_state.py` as a shared runtime/config state holder used across UDP handler and shared resolver/helper paths.
- Resolver pipeline: non-QUERY opcodes can now be handled by resolve plugins via `handle_opcode()` so plugins can explicitly drop, deny, or override those requests.
- Caching:
  - InMemoryTTLCache and SQLite3Cache can reserve capacity for NXDOMAIN responses (`max_size`, `pct_nxdomain`) to avoid NXDOMAIN floods evicting positive entries.
- Stats/query log:
  - Stats backends now support bounded async queues with backpressure metrics and optional `max_logging_queue` configuration.
- AXFR:
  - Added `axfr_enabled` and `axfr_allow_clients` policy gates for zone transfers.

### Changed
- ZoneRecords resolver now prioritizes UPDATE-managed RRsets over static source RRsets for the same owner, so dynamic DNS UPDATE answers win during query resolution.
- ZoneRecords resolver now refuses QTYPE=ANY by default, applies RRset/record caps with TC on oversized responses, fails closed on targets() errors, avoids per-query map copies by holding the records lock, and no longer sets AD by default on authoritative replies.
- ZoneRecords NOTIFY handling now validates per-zone upstream authorization, rate-limits senders, and coalesces AXFR refresh scheduling to reduce duplicate reloads.
- Non-QUERY opcode handling now enforces size/rate limits, validates TSIG for signed UPDATE/NOTIFY requests, and applies NOTIFY allowlist checks before plugin dispatch.
- Recursive resolver now uses the full IPv4 root hint set, validates response TXID/question matches, filters out-of-bailiwick glue, and refines per-try timeouts.
- Server response helpers now clamp cache TTLs to a max value, clamp EDNS payload sizes, and avoid mutating client OPT records while attaching EDE options.
- DockerHosts now supports TLS configuration for TCP endpoints, validates container DNS names (normalizing underscores), and optionally exposes TXT metadata in ADDITIONAL when enabled.
- Filter plugin now supports strict file loading, safe regex compilation, domain length/label caps, and deny-response fallbacks for non-A/AAAA queries.
- Admin UI config rendering now redacts URL userinfo, expands redact key matching, and uses a safe fallback sanitizer when webserver helpers are unavailable.
- Config diagram generation now expands variables prior to schema validation to match runtime parsing behavior.
- DNS UPDATE internals now track source metadata in committed RRsets and rebuild the name index after atomic update commits to keep resolver lookups in sync.
- DNS UPDATE processing now supports persisted journal replay during ZoneRecords load/reload cycles, with per-zone sequence tracking and replay metrics in plugin snapshots.
- DNS UPDATE post-commit behavior now bumps zone SOA serials and can emit NOTIFY according to replication settings.
- DNS UPDATE request handling now enforces replication role policy gates (including optional direct-update rejection on replicas) and bounded security/rate-limit controls.
- ZoneRecords NOTIFY fanout now skips local listener endpoints to prevent self-loop NOTIFY storms.
- ZoneRecords DNSSEC auto-signing now defaults to enabled when a `dnssec_signing` block is present (unless `dnssec_signing.enabled: false` is set).
- Runtime lifecycle: `main()` now runs best-effort shutdown hooks for loaded resolver plugins, cache backends, and query-log/statistics backends via `run_shutdown_plugins`.
- Plugin lifecycle: setup() now supports DNS-aware provider-first orchestration via `setup_provides_dns` / `setup_requires_dns`, allowing setup consumers to resolve hostnames using earlier resolver plugins (optionally falling back to system DNS).
- Resolver forwarding: when `forward_local` is disabled, RFC1918 IPv4 reverse PTR (`in-addr.arpa`) queries are now treated like `.local` and are not forwarded upstream.
- Upstream failover concurrency now uses a rolling bounded in-flight window (`max_concurrent`) and stops scheduling additional upstream attempts after the first successful response.
- UDP asyncio CIDR in-flight bucketing now selects the most-specific matching CIDR (largest prefixlen) rather than the strictest/smallest `max_inflight` among matches.
- RateLimit profile presets were retuned and expanded (`home`, `lan`, `smb`, `enterprise`, `localhost`), with `default` now pointing at the `lan` preset.
- RateLimit built-in profile defaults were further retuned in `rate_limit_profiles.yaml` (including `home`, `smb`, and `enterprise` thresholds), and profile resolution tests were updated to match the active defaults.
- Admin UI dark-theme form controls now use higher-contrast input/select/textarea backgrounds for search and query-log panes.
- Plugin priorities: `hooks.priority` and per-hook priorities now accept either an integer or `{priority: <int>}` shorthand; legacy `*_priority` fields remain supported.
- Plugin targeting: configuration now prefers a nested `targets` object with `ips`, `ignore_ips`, `listeners`, `domains`, `domains_mode`, `qtypes`, `opcodes`, and `rcodes` (legacy flat keys still accepted).
- Admin upstream status now reads from runtime snapshots, including backup upstreams when present.
- Upstreams health config:
  - Added `upstreams.health.profile` (preset bundles).
  - `probe_min_percent` now has a non-zero floor (0.5) to ensure unhealthy upstreams are eventually retried.
  - Removed deprecated `success_recovery` / `failure_cap` keys from the schema.

- AXFR-backed zones now respect `minimum_reload_time` and reload only when enough time has elapsed since initial load or last NOTIFY reception, or when `load_mode=replace` forces a full reload.
- ZoneRecords now owns inbound DNS NOTIFY handling through plugin opcode dispatch; server-level NOTIFY branching was removed in favor of generic non-QUERY opcode routing.
- Server NOTIFY helper names (`_resolve_notify_sender_upstream`, `_schedule_notify_axfr_refresh`) remain as compatibility wrappers and now delegate to ZoneRecords-owned implementations.
- Resolver server internals are now split into focused modules: failover transport logic moved to `servers/server_failover.py` and response/EDNS/EDE helper logic moved to `servers/server_response_utils.py`, while `servers/server.py` keeps compatibility wrapper exports.
- Resolver server internals now also extract opcode handling, upstream health payload shaping, and UDP runtime wiring into `servers/server_opcode.py`, `servers/server_upstream_health.py`, and `servers/server_runtime.py`, while preserving `servers/server.py` compatibility imports/exports.
- Config validation cleanup: removed an unreachable trailing `return None` in `config.validate_config` with no functional behavior change.
- AXFR/IXFR policy checks and transfer message construction now live in `resolve.zone_records.transfer`; server-level AXFR entry points remain as compatibility delegations to ZoneRecords-owned implementations.
- Upstreams: failover now validates upstream responses (TXID + question) and skips mismatched replies.
- Transports: UDP upstream queries now ignore unexpected response peers (best-effort defense against off-path injection).
- Cache: in-memory and SQLite caches can reserve separate capacity for NXDOMAIN responses to prevent cache pollution under NXDOMAIN floods.
- RateLimit: base-domain extraction is now Public Suffix List aware (eTLD+1) when `publicsuffix2` is available.
- RateLimit: sqlite `rate_profiles` storage is now bounded and pruned (TTL + max rows) via `max_profiles`, `profile_ttl_seconds`, and `prune_interval_seconds`.
- RateLimit: UDP keying can be made spoofing-robust via `udp_keying` (default `cidr`) and `bucket_network_prefix_v4`/`bucket_network_prefix_v6` bucketing.
- UpstreamRouter: `_forward_with_failover` now delegates to the hardened core `send_query_with_failover` implementation (TXID/question validation, transport support), avoiding inconsistent forwarding behavior.
- Stats/query log: async queue is now bounded; under sustained overload some stats operations may be dropped with DEBUG/INFO visibility via queue metrics.
- Query log stats pressure messages are now suppressed until the queue exceeds 5% utilization.
- Config dump tooling now normalizes key resolver/dnssec/http/upstream values to match runtime interpretation in effective-config output.
- Admin config reload APIs now return HTTP 409 for restart-required changes on reload-only paths rather than scheduling restart behavior.
- Performance: added LRU caches to hot-path helpers used during resolution and admin polling (ZoneRecords wildcard parsing, RateLimit base-domain extraction, AccessControl IP parsing, DoH/DoT SSL context creation, stats ignore-filter IP parsing, and webserver UTC datetime parsing).
- Admin UI: diagram rendering now prefers a light/dark PNG that matches the selected UI theme.
- Admin UI: when the config diagram PNG is unavailable, the UI now preserves the normal two-pane layout and shows Graphviz dot source in the diagram pane.
- Admin UI: light theme success messages (e.g. config save) now use higher-contrast colors.
- Admin UI: plugin snapshot groups can now include optional `className` styling, and RateLimit snapshots render dedicated configuration and profile tables (including scroll handling for larger profile sets).
- Logging: upstream skip de-duplication messages are now logged at WARNING (de-duplicated; emitted once per upstream key until a success clears the warned state).
- Logging: added ANSI-highlighted console rendering (timestamps, levels, key/value tokens, IP/port, plugin markers, quoted/path-like values) with a top-level `color` toggle while file/syslog output remains non-colored.
- Logging: BracketLevelFormatter now highlights bracketed SHA1-style values (short+long forms) alongside existing bracketed container-id rendering.
- Diagrams: config diagram source and PNG rendering now use Graphviz (`dot`) (replacing Mermaid/mmdc).
- Diagrams: added a dark-theme diagram PNG endpoint.
- Diagrams: dot output styling now defaults to a sans font, uses a Graphviz colorscheme, and applies light/dark-aware shading for resolver/upstream/plugin clusters.
- Docker image: install `graphviz` (`dot`) to support diagram rendering.
- Docker image: install `publicsuffix2` to support PSL-aware RateLimit base-domain extraction in container builds.
- Config: variable names now allow mixed-case identifier keys (`[A-Za-z_][A-Za-z0-9_]*`) instead of only all-caps keys.
- Config: upstream TLS `ca_file` paths are now validated at startup (existence/readability/CA bundle validity), with `abort_on_fail` / `abort_on_failure` controlling fatal vs warning behavior.
- Config: `server.listen.host` / `server.listen.port` and `server.listen.dns.udp` / `server.listen.dns.tcp` are now rejected as obsolete; use `server.listen.dns.host` / `server.listen.dns.port` plus per-listener sections.
- Runtime internals: refactored `foghorn.main` startup/shutdown flow into focused helper functions (argument parsing, listener normalization, resolver/upstream parsing, cache/stats initialization, runtime snapshot setup, DNSSEC resolver wiring, and signal-handler install) while preserving `main()` behavior and public wrappers.
- Runtime/config parity: listener default host/port handling is now aligned across startup, effective-config dump output, rate-limit exposure checks, and config-diagram extraction.
- Config CLI/runtime: added `--skip-schema-validation` (unsafe) to allow explicit startup without JSON Schema checks while preserving config normalization.
- Config validation: startup now fails closed when the JSON schema file cannot be found/parsed or `jsonschema` is unavailable (unless schema validation is explicitly skipped).
- Logging/transport diagnostics: DoT and admin TLS failure warnings now include richer certificate/key/CA context with likely-cause hints.
- Failover diagnostics: upstream skip/failure logging now includes stable upstream identity labels and health context summaries.
- Upstream failover connection-refused warnings are now throttled under sustained failures to reduce repetitive log noise.
- Admin UI: plugin table rendering now supports client-side searchable sections, and rate-limit snapshots include config item details.
- Resolver forward-local gating now uses a cached helper for `.local` and RFC1918 PTR block checks in the hot path.
- Config interpolation now ignores non-ALL_CAPS keys defined in top-level `variables`/`vars` (allowing mixed-case entries to be used as YAML anchors without interpolation effects).
- Startup banner logging now includes a stable config-file fingerprint (`config_sha256`) derived from config file contents, with a safe fallback to `unknown` when file hashing fails.
- Plugin signals: startup/runtime signal dispatch now prefers a unified `handle_sigusr(sig_label)` hook while retaining legacy compatibility paths.
- Makefile `docker-run` now exports `LISTEN` and `LISTEN_PORT` environment variables into the runtime container.
- RateLimit defaults now use `./config/var/dbs/rate_limit.db` for profile storage across runtime helpers, examples, and API output.
- Server EDNS behavior now preserves client EDNS/DO-bit intent and avoids synthesizing OPT records when the request did not include EDNS.
- Upstream selection now uses backup upstreams only when all primaries are degraded, with updated failover logging thresholds to reduce noisy warnings.
- FileDownloader now supports configurable upstream HEAD-check policies (`always`, `half_age`, `stale`, `never`) and delayed startup refresh when list files are still fresh.
- Filter list loading now uses persistent file metadata/fingerprint tracking so unchanged allow/block files are skipped across reloads.
- ZoneRecords AXFR polling now clamps configured intervals to a minimum floor and coordinates reload contention via a reload lock.
- Logging formatter now shortens `foghorn.*` logger names in console output, and Influx query-log writes now validate session/timeout/timestamp inputs more defensively.

### Fixed
- Upstream failover: fixed a crash in the connection-refused warning path when upstream-health data was missing/malformed.
- Upstream failover: hardened response validation to reject upstream replies with an empty question section.
- UDP listener overload shedding: worst-case SERVFAIL fallback now constructs a minimal 12-byte DNS header response without parsing the query (preserving TXID when possible).

- DNS UPDATE TSIG parse/verification failures now return protocol-correct UPDATE responses with `NOTAUTH` (instead of malformed opcode handling), including improved TSIG failure diagnostics.
- DNS UPDATE authorization now enforces per-key/per-token `allow_names` and `allow_update_ips` scope (combined with zone-level policy), preventing out-of-scope updates from being accepted.
- ZoneRecords DNS UPDATE now rebuilds wildcard-owner indexes after update commits, so wildcard UPDATE owners (for example `*.foo.dyn.zaa`) are immediately used during resolution.

- ZoneRecords DNSSEC: improved NSEC3 denial-of-existence handling so NODATA responses only include relevant NSEC3 proofs.
- Diagrams: upstream routes now handle template variable hosts (e.g., `${host}`) by showing placeholder when host is a template variable and transport/port are present.
- Diagrams: endpoint protocol tracking now correctly classifies dot/doh/tcp/udp for security styling, defaulting to insecure when protocols cannot be determined.
- Diagrams: config diagram endpoints now expose `.dot` source consistently.
- Diagrams: routed upstreams now render as color-coded nodes inside the upstreams cluster based on security level (secure vs insecure), with dashed connections from plugins to their routed upstreams.
- Diagrams: deny and override edge labels now use multi-line format (e.g., `deny\nIP`, `override\nwire reply`) with proper DOT escaping.
- Diagrams: listener extraction now treats an explicitly present listener block (`udp`/`tcp`/`dot`/`doh`) as implicitly enabled unless `enabled: false` is set.
- ZoneRecords DNSSEC negative-response helpers now handle source-aware RRset entries `(ttl, values, sources)` to avoid tuple-unpacking errors.
- Server internals: migrated remaining shared runtime attribute access away from `DNSUDPHandler` class state to `DNSRuntimeState`, reducing transport coupling and improving helper/test isolation.
- DNSSEC: `ensure_zone_keys` now searches fallback relative key directories (including `config/.config` cwd patterns) before concluding keys are missing when generation is disabled.
- Main signal handling: fixed SIGUSR reset-flag comparisons so `sigusr1_resets_stats` / `sigusr2_resets_stats` gating is evaluated correctly.
- Makefile `run` and `docker-run` now pass `LISTEN_PORT` correctly (fixing `docker-run` mistakenly reusing `LISTEN`).
- Logging formatter bracket-highlighting now more reliably identifies SHA1-style IDs and bracketed container IDs.
- ZoneRecords journal persistence now hardens zone-name normalization, actor/action validation, entry-size limits, and manifest sequence tracking to reduce replay/compaction corruption risk.

### Tests
- Added ZoneRecords TSIG update tests covering pluggable `key_sources` resolution paths.
- Added ZoneRecords DNS UPDATE persistence tests for journal append/replay/compaction and restart replay behavior.
- Added Docker-marked cluster-oriented tests for single-writer shared journal convergence and replica direct-write refusal.
- Added web/admin route coverage asserting `/api/v1/config/schema` and `/config/schema` return matching schema payloads in both FastAPI and threaded modes.
- Added DNS UPDATE regression tests for TSIG bad-key handling, TSIG algorithm mismatch responses, and key-scoped `allow_names` enforcement (including wildcard scope matches).
- Added DNS UPDATE regression coverage for wildcard-owner index rebuilds after update commits.
- Added lifecycle tests for `run_shutdown_plugins()` and main-loop shutdown hook invocation.
- Added failover concurrency regression coverage to verify bounded in-flight scheduling and no unnecessary later-upstream attempts after early success.

- Updated upstream failover coverage to assert DEBUG-level (de-duplicated) skip logs for malformed upstream responses.
- Added NOTIFY regression coverage to ensure local self-loop targets are skipped.
- Added DNSSEC regression coverage to assert NXDOMAIN authority output when auto-signing is explicitly disabled.
- Added branch-coverage tests for ZoneRecords UPDATE/TSIG branches, asyncio UDP CIDR inflight limits, web admin config/diagram edge paths, and config/security helper normalization behavior.
- Updated ZoneRecords resolver and server EDE-path tests to assert plugin-owned NOTIFY behavior and explicit ZoneRecords plugin loading for NOTIFY opcode coverage.
- Added targeted branch tests for server opcode handling fallback paths, DNSServer runtime wiring/defensive defaults, upstream-health payload shaping, and expanded DoT server branch coverage.
- Added regression coverage for obsolete listener-key validation, listener default normalization consistency, and relative DNSSEC key-dir fallback lookup behavior.
- Updated `tests/test_main_additional_coverage.py` fixtures to use `server.listen.dns.host` / `server.listen.dns.port` so startup-path tests no longer rely on obsolete `server.listen.host` / `server.listen.port` keys.
- Added config schema validation tests covering accepted/rejected `comment` and `id` metadata values (type and length constraints).

### Documentation
- Updated README and plugin docs/examples to reflect the nested `targets` config and hook priority shorthands.

- Updated ZoneRecords docs to clarify source precedence order and AXFR reload timing behavior.
- Added Graphviz `dot` rendering instructions for config diagrams.
- Documented DEBUG-level upstream skip/failover logs and de-duplication behavior in the README.
- Updated rate-limit README/docs/examples/API references for `burst_windows`, `stats_log_interval_seconds`, and the new default DB path.

----

Note: v0.6.5 was pulled due to a breaking bug.

> Release notes for changes between **v0.6.4** and **v0.6.5**.

### Added

- Added `foghorn.stats` package providing a thread-safe `StatsCollector`, a SQLite-backed `StatsSQLiteStore`, and a background `StatsReporter`.
- Added generic resolve-plugin admin UI snapshots via `BasePlugin.get_http_snapshot()`.
- Added ZoneRecords admin snapshot payload (`ZoneRecords.get_http_snapshot()`) including per-record source labels.
- Added `scripts/generate_config_diagram.py` to generate a Graphviz dot diagram of plugin ordering and short-circuit behavior from a config file.
- `scripts/generate_config_diagram.py`: added diagram rendering knobs (`--direction`, `--font-size`, `--node-spacing`, `--rank-spacing`, `--no-init`) and config-derived listener/upstream summaries.
- Admin web UI: added a config diagram PNG generated on startup (when possible) and served at `/api/v1/config/diagram.png`.
- Admin web UI: added a Graphviz dot source endpoint for the config diagram at `/api/v1/config/diagram.dot`.
- Admin web UI: added a config diagram upload endpoint at `POST /api/v1/config/diagram.png`.
- Admin web UI: updated the "JSON & Config" tab to show the config diagram (left) and config YAML (right).
- Admin web UI: added server-side paginated table data for stats via `/api/v1/stats/table/{table_id}` (supports paging, sorting, and search).
- Admin web UI: added server-side paginated table data for cache via `/api/v1/cache/table/{table_id}`.
- Admin web UI: added server-side paginated table data for plugin admin tables via `/api/v1/plugins/{plugin_name}/table/{table_id}`.
- Config diagram generation now splits listeners and upstream endpoints into individual nodes, and highlights secure transports (DoT/DoH) vs insecure (UDP/TCP).
- Filter plugin: added `deny_response: drop` to allow silently dropping denied queries (no reply).
- ZoneRecords (`zone`) now supports configurable reload semantics via `load_mode` and conflict handling via `merge_policy`.
- ZoneRecords now supports wildcard owner patterns (`*` labels) in record sources, selecting a single best match based on leading-wildcard depth.
- ZoneRecords can now be configured with `load_mode=first` to select the first configured source group (files, BIND zonefiles, AXFR, or inline) and ignore the others.
- BIND zonefile entries under `bind_paths` can now override `$ORIGIN` and `$TTL` via per-entry `origin`/`ttl` settings; in-file `$ORIGIN`/`$TTL` directives are ignored with a warning when overridden.
- Added `nxdomain_zones` to force NXDOMAIN/NODATA under selected suffixes when a name is not present in ZoneRecords, instead of falling through to upstream.
- Added `example_configs/plugin_zone.yaml` and expanded `example_configs/kitchen_sink.yaml` to demonstrate ZoneRecords options.

### Changed

- `server.resolver.mode: none` is now treated as an alias for authoritative-only operation (master mode): queries do not recurse/forward.
- Filter plugin now normalizes domain keys (case/trailing-dot) for consistent allow/deny and record handling.
- Resolve Echo plugin class renamed from `EchoPlugin` to `Echo`.
- Refactored `scripts/generate_config_diagram.py` to use shared library code under `foghorn.utils.config_diagram`.
- MySQL/MariaDB cache and stats backends now support explicit driver selection and fallback policy (`driver`, `driver_fallback`).
- `EtcHosts.watchdog_poll_interval_seconds` now defaults to `60.0` to enable a stat-based reload fallback when filesystem events are unreliable.
- Regenerated `assets/config-schema.json` (via `scripts/generate_foghorn_schema.py`) to reflect updated resolver options and plugin config models.
- Refactored ZoneRecords implementation into `foghorn.plugins.resolve.zone_records` package modules for clearer separation of loader/resolver/watchdog/AXFR helpers.
- Refactored `cache.postgres_cache` to delegate to the `PostgresTTLCache` backend, with a more explicit key/TTL/value API and stable key hashing for non-bytes keys.
- Packaging now includes the built-in admin web UI assets in installed distributions.
- Foghorn can now start in minimal/headless environments without importing FastAPI or dnspython at module import time. DNSSEC local validation, DoH, and the admin web UI are imported only when enabled in configuration.
- Resolve plugin discovery skips plugins with missing optional dependencies by default (with improved error messages). Set `abort_on_failure: true` in a plugin's config to make missing dependencies fatal, or set `FOGHORN_STRICT_PLUGIN_DISCOVERY=1` for strict discovery.

### Fixed

- Filter allow/deny behavior is now consistent across mixed-case names and trailing-dot variants.
- Authoritative-only resolver behavior now returns REFUSED with an EDE explanation instead of attempting upstream resolution.
- Reduced log spam in upstream failover by emitting upstream skip warnings once per upstream target.
- The admin config diagram endpoint now attempts on-demand generation/refresh (when `dot` is available) if the PNG is missing or stale.
- Config diagram PNG generation now uses an atomic replace to avoid leaving partially-written files on render failure.
- The admin `/config` endpoint now supports `server.http.redact_keys` as a compatibility fallback when `webserver.redact_keys` is not set.
- Redacted YAML output now quotes the placeholder (`'***'`) to ensure redacted config output remains parseable.
- Fixed config diagram generation when resolver mode is `master` (authoritative-only / no forwarding).

### Tests

- Updated echo/filter tests to match the rename and domain normalization.
- Added tests asserting plugin/ZoneRecords admin snapshots are JSON-safe.
- Added pipeline tests for master/none authoritative-only behavior.
- Extended ZoneRecords test coverage for merge/overwrite behavior, first-mode semantics, BIND override warnings, and `nxdomain_zones`.
- Added ZoneRecords wildcard matching tests, including ensuring blank names do not match `*`.
- Added focused unit tests for ZoneRecords AXFR polling, NOTIFY helpers, and transfer snapshot helpers.
- Added cache backend tests covering stable key hashing, bytes vs pickle storage, and the updated `PostgresCache` API.
- Hardened MySQL/MariaDB backend tests against environments where the `mariadb` driver is installed.
- Updated webserver tests for config diagram generation/refresh and redact-key compatibility (`server.http.redact_keys`).
- Added additional branch-coverage tests for DNSSEC validation helpers and resolve plugin targeting/echo behavior.

### Documentation

- Updated Filter plugin docs to include `deny_response: drop`.
- Updated ZoneRecords plugin docs and README examples to document the new options.
- Updated the README test/coverage badges.
- Added developer documentation note about regenerating `assets/config-schema.json` when plugin config models change.

## [0.6.4] - 2026-02-05

> Release notes for changes between **v0.6.3** and **v0.6.4**.

### Added

- Added `forward_local` server configuration option to control whether `.local` queries are forwarded to upstream resolvers. When disabled (default), `.local` queries return NXDOMAIN with an RFC 6762 EDE note unless answered by a plugin like MdnsBridge.
- Extended MdnsBridge plugin to synthesize service-type PTR records from the SRV cache when explicit PTRs are missing, enabling DNS-SD enumeration for discovered services.
- Added browse-name aliasing in MdnsBridge to map `_dns_sd._tcp.<suffix>` and `_tcp.<suffix>` queries to their RFC 6763 equivalents.
- Added AXFR NOTIFY configuration options for the `resolve.zone_records` plugin, plus example configuration for AXFR client/server usage.
- Added `dnssec.zone_helpers` module and an AXFR/DNSSEC overlay for the `resolve.zone_records` plugin so signed zones from AXFR-aware upstreams and tooling can be consumed and served with DNSSEC data.
- Added shared DNS-over-HTTPS parsing and validation logic for the DoH API.
- Added a debugging plugin `echo` (config + tests).  It returns a `TXT` record of the qname and qtype.
- HTTP webserver implementations split into core (asyncio) server, threaded server, runtime, routing, and helper modules.

### Tests

- Added tests for `forward_local` behavior in the query resolution pipeline, covering blocked and allowed `.local` forwarding scenarios.
- Added comprehensive tests for MdnsBridge DNS-SD aliasing and PTR fallback enumeration from SRV cache.
- Added unit tests for the `ssh_keyscan` utility module covering key fetch, error handling, and SSHFP record generation.
- Added tests covering AXFR NOTIFY behavior in ZoneRecords, including ensuring NOTIFY sends the expected AXFR.
- Extended `tests/plugins/test_zone_records.py` to cover reload-triggered NOTIFY behavior and ensure both static and learned NOTIFY targets are exercised.

### Changed

- Refactored the `resolve.zone_records` plugin to snapshot zone state across reloads, compute changed zones, and send DNS NOTIFY only for zones that changed, including DNSSEC-aware helpers for serving signed RRsets.
- Migrated the webserver runtime and routes to the new core implementation and removed the legacy `_core` module.
- Threaded `client_ip` through AXFR iterators.

### Fixed

- DNSSEC is now only applied when requested and enabled.
- Routed DoH API parsing through shared parsing/validation logic to keep behavior consistent.

### Documentation

- Updated README configuration examples and the test coverage badge.

## [0.6.3] - 2026-01-19

> Release notes for changes between **v0.6.2** and **v0.6.3**.

### Added

- Added configurable DNSSEC signing for zones via a new `ZoneDnssecSigningConfig` block, including algorithm selection, keys directory, enable/disable flag, and validity controls.
- Introduced enhanced DNSSEC-aware behavior in the `resolve.zone_records` plugin, including precomputed mappings for RRsets and RRSIGs and DO-bit-aware responses.
- Added automatic PTR record generation from A/AAAA records in `resolve.zone_records` when configured.
- Added an `sshfp_scan` helper script and `ssh_keyscan` utility module for generating SSHFP records from remote hosts.
- Marked authoritative responses from `resolve.zone_records` as authenticated (AD=1) when they come from signed zones, so DNSSEC-aware stub resolvers and tools like OpenSSH (when combined with `trust-ad`) can rely on them.

### Changed

- Updated the DNSSEC zone signer helper to normalize zone origins, ensure apex nodes exist, and consistently construct DNSKEY and RRSIG RRsets for signed zones.
- Refined `resolve.zone_records` DNSSEC handling so RRSIG and DNSKEY data is surfaced only when appropriate and existing behavior is preserved when DNSSEC helpers are unavailable.
- Improved `resolve.zone_records` DNSSEC answer construction so that, where possible, RRSIGs are attached directly alongside their covered RRsets in the ANSWER section with sensible TTLs.

### Fixed

- Allowed BasePlugin-level options such as `targets`, `targets_domains`, and per-plugin `logging` to flow through the typed `ZoneRecordsConfig` by relaxing its `extra` handling, fixing validation failures for common configs.
- Fixed SOA synthesis and apex inference for SSHFP-only or partial zones so that `resolve.zone_records` can infer a reasonable zone apex and behave authoritatively (including DNSSEC auto-signing) even when no explicit SOA is present.
- Normalized DNSSEC owner names for apex DNSKEY/RRSIG RRsets so that signed material is stored under the real zone apex instead of BIND-style `@` owners, ensuring later lookups can find and serve DNSSEC data correctly.
- Corrected `resolve.zone_records` DNSSEC answer paths so RRSIG records for A/SSHFP and other RRsets are returned in the ANSWER section alongside their covered records and inherit the RRset TTL by default.
- Updated `resolve.zone_records.pre_resolve` to honor BasePlugin client, listener, and domain targeting helpers (`targets`, `targets_listener`, and `targets_domains`), so zone data is only applied to matching queries.

### Tests

- Extended `tests/plugins/test_zone_records.py` to cover DNSSEC mappings, DO-bit behavior, SOA synthesis, automatic PTR generation, and the new targeting/normalization behaviors.
- Added tests for the new `sshfp_scan` script and `ssh_keyscan` utility under `tests/scripts`, validating SSHFP output and error handling.

### Documentation

- Updated Makefile documentation to match current targets and DNSSEC/tooling helpers.
- Refreshed `zone_records` plugin documentation to describe DNSSEC, PTR auto-generation, targeting, and SSHFP interactions.
- Updated Pihole and RFC-style documentation to reflect the new DNSSEC tooling and behavior.
- Documented glibc `trust-ad` behavior in `README.md`, including how to configure `/etc/resolv.conf` so glibc-based applications such as OpenSSH can accept the AD bit from a validating Foghorn instance.

## [0.6.2] - 2026-01-17

> Release notes for changes between **v0.6.1** and **v0.6.2**.

### Added

- Introduced a shared `dnssec.zone_signer` helper module that centralizes DNSKEY/key management, zone signing, and DS record generation for tools and plugins.
- Added optional DNSSEC auto-signing support to the `resolve.zone_records` plugin via a `dnssec_signing` configuration block.
- Extended top-level Makefile targets to drive DNSSEC key and zone signing workflows.
- Added RFC8914 Extended DNS Errors (EDE) support throughout the resolver, controlled by a new `server.enable_ede` flag, and wired into stats snapshots and the admin UI.
- Added AXFR and IXFR support, including a TCP/DoT AXFR transport client, ZoneRecords AXFR integration, and example configs/tests for full-zone transfers.
- Added SSH host key utilities and resolver plugin, SSHFP/OPENPGPKEY record support in zones.
- Added DNSSEC-aware AXFR upstream helpers and signing automation for BIND-style zones consumed by `resolve.zone_records`.

### Changed

- Refactored the `scripts/generate_zone_dnssec.py` into `dnssec.zone_signer`, now it's just a wrapper.
- Tightened DNS server failover, EDNS handling, and DNSSEC validation logging to make error behavior and diagnostics more robust.
- Treated TCP connection resets as short reads in the network stack to reduce spurious errors when clients close connections abruptly.
- Updated packaging metadata, Makefile helpers, and coverage settings to support the new DNSSEC, EDE, and AXFR tooling while keeping CI artifacts out of the tree.

### Documentation

- Updated DNSSEC and zone plugin documentation to describe the new signing helpers and configuration options.
- Documented RFC8914 EDE behavior, how to enable it in configuration, and how it appears in stats and the admin UI.
- Expanded AXFR/IXFR documentation, including examples for ZoneRecords participation in full-zone transfers and DNSSEC-aware AXFR upstreams.
  - IXFR requests are answered with AXFR.
  - No client support for IXFR yet.
- Documented new OpenSSL/SSHFP helpers and resolver plugins, refreshed DNS RFC compliance notes, and updated screenshots and BMC imagery.
- Tweaked README status badges and coverage badge styling.

## [0.6.1] - 2026-01-09

> Release notes for changes between **v0.6.0** and **v0.6.1**.

### Added

- Listener and security context (`listener`, `secure`) are now threaded through the resolve pipeline and exposed in recorded query results and stats.
- Resolve plugins can now target specific listeners (for example, `udp`, `tcp`, `dot`, `doh`) using `targets_listener`, including convenient aliases such as `secure` and `unsecure`.
- Resolve plugins can optionally target specific domains using `targets_domains` with exact and suffix matching modes, and new example configuration has been added to demonstrate these options.
- The MDNS resolver now exposes richer snapshot information, including instance HTML/URLs and refined columns in the admin web UI.
- New example resolve plugins ("file over DNS" and "finger") were added under `foghorn.plugins.resolve.examples`, along with tests.
- The `zone` records plugin can now load RFC‑1035 style BIND zonefiles via `bind_paths` and merge them with inline and file-based records into a single authoritative view.

### Changed

- EDNS and DO-bit handling for UDP responses was tightened to respect DNSSEC mode, clamp payload sizes to server limits, and synthesize OPT records when appropriate.
- Large non-EDNS UDP responses now set the TC flag instead of silently truncating without signaling the client.
- SERVFAIL responses created when no upstreams are available now preserve client EDNS OPT records where possible.
- MDNS plugin behavior around default service types and domain suffix handling was refined for more predictable snapshots.
- Latency histogram buckets were expanded to give more resolution across slower queries.
- Example plugin filter configuration was updated to use the new targeting options and defaults.
- TTL cache behavior was refined across the in-memory, SQLite, and Foghorn TTL backends to keep expiry and registry semantics consistent.

### Fixed

- Fixed several edge cases where EDNS OPT records or DO bits could be lost or misapplied in error and SERVFAIL paths.
- Corrected UDP handling for large answers without EDNS so that clients reliably see TC=1 and can retry over TCP.
- Hardened cache, resolver, server, and transport test coverage, especially where EDNS and cache behavior interact, to catch more edge cases.

### Documentation

- Updated the top-level README and developer documentation to describe listener/security context, plugin targeting options, EDNS behavior, and the new zone/BIND zonefile support.
- Refreshed RFC-style notes to match the current resolver and transport behavior.
- Regenerated and expanded the JSON configuration schema with per-field type and default annotations to match the new options.

## [0.6.0] - 2026-01-07

> Release notes for changes between **v0.5.4** and **v0.6.0**.

### Breaking

- **Configuration files from v0.5.x (including v0.5.4) will not work as-is.** The configuration schema and layout were completely reorganized so that related settings (logging, stats, cache, plugins, etc.) live together more logically. Existing configs must be updated to the new structure before Foghorn will start.
- Internal modules, classes, and helper functions were moved and renamed for consistency. Any code that imports Foghorn internals or provides out-of-tree plugins must be updated to use the new module paths and class/function names.
- Example resolver filters (such as DNS prefetch, example rewrites, greylist, and new-domain WHOIS filters) were moved under `foghorn.plugins.resolve.examples` and are no longer wired into a running server by default. Configurations that referenced these example plugins must be updated and explicitly wired in.
- The legacy plain-text `CHANGELOG` file was removed in favor of this Markdown changelog.

For high-level migration guidance, see the **"Upgrading from 0.5.x to 0.6.0"** section in `README.md`.

### Added

- **Backend-based stats and query-log persistence**
  - Introduced a unified backend model for statistics and query logging, driven by the `logging.backends` and `stats` configuration blocks.
  - Added database-backed statistics and query-log backends, including support for relational stores and other persistent targets.
  - Added a JSON query-log backend for file-based query logging.
  - Added an MQTT-backed query-log/statistics backend for shipping DNS metrics and events over MQTT.

- **Background async logging and stats workers**
  - Introduced an async worker and `MultiStatsStore` fan-out for stats backends.
  - Controlled by the new `logging.async` toggle; when enabled, writes to stats/query-log backends happen in the background so request handling stays fast.
  - Tests and configuration validation were updated to cover the async worker model and its error handling.

- **New cache backends and controls**
  - Added MongoDB and Memcached TTL cache backends, alongside existing memory/SQLite/Redis options.
  - Introduced decorated cache overrides and standardized cache registry names.
  - Exposed new cache controls (including decorated overrides and helper cache knobs) in the admin web UI.

- **Tooling and assets**
  - Added Makefile helpers for generating TLS keys and certificates used by DNS-over-TLS / DoH listeners and upstreams.
  - Added query-flow assets and scripts to help visualize how requests move through listeners, caches, plugins, and upstreams.
  - Expanded and refreshed example configurations for caches, logging/stats, and listeners.

### Changed

- **Logging and stats configuration**
  - Reworked logging and statistics configuration around the new backend model, so both the process-wide Python logger and persistent stats/query-log backends are configured under `logging` and `stats`.
  - Updated the configuration schema and documentation so that logging, stats, and persistence options are grouped together and share consistent naming.
  - Refreshed developer documentation and README sections to match the new model.

- **Configuration schema and validation**
  - Regenerated and hardened the combined JSON config schema, adding stricter validation and internal invariants for stats, logging, and cache configuration.
  - Improved error messages and robustness when loading the schema, including better handling of cache override rules and invalid configurations.

- **Core server layout and transports**
  - Refactored recursive resolver and transport abstractions, moving them into a more consistent layout (e.g., under `foghorn.servers.transports`).
  - Tightened wiring between UDP/TCP/DoT/DoH listeners, caches, and the resolver.
  - Updated DNSSEC validation and related tests to work with the new resolver/transport structure.

- **Plugins and examples**
  - Normalized plugin names and improved resolve plugin defaults and aliases (no functional change in most cases, but configuration and imports are now more consistent).
  - Moved resolver example plugins into a dedicated `resolve.examples` namespace and documented their usage as opt-in examples.
  - Tuned several plugins (such as DockerHosts and Filter) to work cleanly with the updated stats and cache semantics.
  - Modernized plugin example configurations throughout the docs and examples.

### Fixed

- Corrected LRU cache registry size accounting and tightened cache registry handling.
- Hardened server response ID handling for non-bytes input.
- Fixed UDP/TCP listener derivation from the `server.listen.dns` configuration.
- Hardened error handling paths in resolver plugins and transports.
- Stabilized stats backend tests around async workers and updated signal-handling tests for the new stats lifecycle.
- Added additional test coverage for config schema invariants, etc-hosts configuration, snapshots, and admin helpers.

### Documentation

- Documented the new logging/stats backend model, including examples for SQLite, MQTT, and other backends.
- Updated README and developer documentation to describe decorated cache overrides, cache registry naming, and new cache backends.
- Documented TLS key and certificate Makefile helpers and refreshed listener/upstream examples.
- Added an "Upgrading from 0.5.x to 0.6.0" section to `README.md` with concrete guidance on migrating existing deployments.

---

Older versions prior to v0.6.0 did not use this Markdown changelog; see git history for details if needed.
