# Foghorn Configuration Reference

This page is the deep configuration reference for Foghorn. For a quick start and
the project overview, see the [README](../README.md). The machine-readable schema
lives at `assets/config-schema.json` (regenerate with `make schema`);
`src/foghorn/html/config-schema.json` is a symlink to it. Every file under
`example_configs/` is validated against this schema by `tests/test_config_schema.py`.

The root schema is strict (`additionalProperties: false`): unknown top-level keys
are rejected, so the key list below is exhaustive.

## Top-level keys

| Key | Purpose |
| --- | --- |
| `$schema` | Optional URI/identifier for the JSON Schema this config validates against. |
| `comment` | Optional free-text comment about the whole config. |
| `id` | Optional stable identifier for this config/deployment. |
| `vars` | Key/value variables interpolated into the rest of the file. Legacy alias: `variables`. |
| `server` | Listeners, DNSSEC, resolver, cache, admin HTTP, AXFR, limits. |
| `upstreams` | How outbound DNS queries are sent. |
| `logging` | Process-wide Python logger and persistent stats/query-log backends. |
| `stats` | Runtime statistics behavior and query-log persistence selection. |
| `secrets` | Named secrets backends referenced by `*_secret` fields. See [secrets](plugins/secrets.md). |
| `plugins` | Ordered list of plugin instances that wrap each query. |

## Request flow

```text
client --> UDP/TCP/DoT/DoH listener
      --> DNS cache (memory, sqlite, redis, ...)   (optional)
      --> plugins (pre_resolve chain)
      --> [upstream DNS calls or recursive resolving]
      --> plugins (post_resolve chain)
      --> response or deny
```

Plugins execute in priority order. When a pre_resolve plugin returns an `override`
decision, the generated response is sent immediately and the post_resolve chain is
skipped entirely; a post_resolve `override` short-circuits any later post_resolve
plugins for that query. If no pre_resolve plugin responds, the configured resolver
(forwarder or recursive) runs.

## `server` block

### `server.listen`

Listeners are configured directly under `server.listen`:

| Listener | Shape |
| --- | --- |
| `udp` | `enabled`, `host`, `port`, plus load-shedding knobs below |
| `tcp` | `enabled`, `host`, `port`, plus connection limits |
| `dot` | `enabled`, `host`, `port`, `cert_file`, `key_file`, plus connection limits |
| `doh` | `enabled`, `host`, `port`, `cert_file`, `key_file` |

`overload_response` at the `listen` level sets the global overload policy
(`servfail` | `refused` | `drop`) applied unless a listener overrides it.

UDP hardening (under `udp`):

- `max_inflight` / `max_inflight_per_ip`: global and per-client-IP concurrent-query caps.
- `max_inflight_by_cidr`: per-CIDR caps, a list of `{cidr, max_inflight}`.
- `max_query_bytes` / `max_response_bytes`: cap accepted query and emitted response sizes.

TCP/DoT connection limits (under `tcp` / `dot`): `max_connections`,
`max_connections_per_ip`, `max_queries_per_connection`, `idle_timeout_seconds`.

> **Legacy note:** a `listen.dns` block with `host`/`port` is still accepted for
> compatibility, but prefer `listen.{udp,tcp}`. The old `listen.dns.udp` nesting is
> not the current shape.

```yaml
server:
  listen:
    udp:
      enabled: true
      host: 0.0.0.0
      port: 53
      max_inflight: 1024
      max_inflight_per_ip: 64
      max_query_bytes: 512
    tcp:
      enabled: true
      host: 0.0.0.0
      port: 53
      max_connections: 1024
      max_connections_per_ip: 64
```

See `example_configs/server_all_options.yaml` and
`example_configs/net_listen_udp_tcp.yaml` for fuller examples.

### `server.cache`

- `module`: which cache backend to use. Accepted aliases include `memory`,
  `in_memory_ttl`, `sqlite`, `redis`, `valkey`, `memcached`, `mysql`, `mariadb`,
  `postgres`, `mongodb`, and `none`. The full alias list and per-backend options are
  in [cache backends](plugins/cache.md).
- `config`: opaque backend-specific mapping (for example `min_cache_ttl`, `url`,
  `namespace`, `db_path`).
- `func_caches`: runtime overrides for decorated helper caches. Each entry takes
  `module`, `name`, and optional `backend`, `ttl`, `maxsize`,
  `reset_on_ttl_change`. `backend` must be one of `ttlcache`, `lru_cache`,
  `foghorn_ttl`, `sqlite_ttl`, `lfu_cache`, `rr_cache`.

```yaml
server:
  cache:
    module: memory
    config:
      min_cache_ttl: 60
    func_caches:
      - module: foghorn.dnssec.dnssec_validate
        name: _find_zone_apex_cached
        backend: ttlcache
        ttl: 300
        maxsize: 2048
        reset_on_ttl_change: true
```

The in-memory cache (`module: memory` / `in_memory_ttl`) is built on
`FoghornTTLCache`, which supports optional capacity and eviction controls
(`maxsize`, `eviction_policy` of `none`, `lru`, `lfu`, `fifo`, `random`, or
`almost_expired`) when instantiated from Python code.

### `server.dnssec`

- `mode`: `ignore` | `passthrough` | `validate`.
- `validation`: `upstream_ad` | `local` | `local_extended`. The `local*` modes
  require **dnspython** and **cryptography**; if enabled but missing, Foghorn exits
  with an error.
- `udp_payload_size`: EDNS payload size used for validation.
- `trust_anchor_mode`: `static` | `rfc5011`.
- `trust_anchors`: operator trust anchors (DNSKEY/DS entries).
- `hold_down_add_days` / `hold_down_remove_days`: RFC 5011 hold-down windows.

#### glibc, `trust-ad`, and the DNSSEC AD bit

On Linux systems that use glibc, applications (including `ssh` when using SSHFP
records) only see the DNSSEC AD bit when the resolver is explicitly configured to
trust it. Point `/etc/resolv.conf` at Foghorn and add `trust-ad` to the options line:

```text
nameserver 127.0.0.1
options edns0 trust-ad
```

Without `trust-ad`, glibc clears the AD flag before handing answers to
applications, so tools like OpenSSH ignore SSHFP records even when Foghorn has
validated them. See [SSH host keys](openssh-key-records.md) and
[RFC notes](RFCs.md).

### `server.features`

Canonical feature-flag map for resolver behavior:

- `enable_ede`: RFC 8914 Extended DNS Errors (attach EDE options on selected
  synthetic responses when EDNS is present).
- `forward_local`: allow forwarding `.local` and RFC1918 PTR lookups.
- `refuse_any`: when true, refuse QTYPE ANY (`255`) with `REFUSED` to reduce
  amplification risk (default `false`).
- `ecs.*`: EDNS Client Subnet handling — `enabled`, `forward_inbound`,
  `synthesize_from_client_ip`, `trusted_listeners`, `trusted_client_cidrs`,
  `use_for_plugin_targeting`, and the `source_prefix_v4/v6` and
  `scope_prefix_v4/v6` lengths. When ECS influences upstream selection or plugin
  targeting, cache reads/writes are bypassed to avoid cross-subnet contamination.
- `cookies.*`: DNS COOKIE (RFC 7873) — `enabled` (default `true`),
  `mode: learn | require_udp`, optional shared `secret` / `secret_old`.
- `tsig.*`: downstream QUERY TSIG (RFC 2845) — `enabled` (default `false`),
  `mode: optional | require | passthrough`, `keys` / `key_sources`, plus
  `max_fudge_seconds`, `allow_clients` / `listeners`, and `min_algorithm` (the
  minimum accepted TSIG algorithm name; unset keeps the default SHA-256 floor).
  Forward upstream client TSIG is per-endpoint (`upstreams.endpoints[].tsig`),
  separate from AXFR TSIG under `server.axfr.tsig`.

**TSIG and the DNS cache:** cache keys stay `(qname, qtype)` only. In
`optional`/`require`, stored answers are TSIG-free and re-signed per verified
client key on the way out. In `passthrough`, a request carrying client TSIG
**bypasses the cache** (no read/write) so per-client MACs never enter the shared
store. Endpoint `tsig` does not change cache keys. Details in [RFCs](RFCs.md).

Legacy `server.enable_ede` and `server.forward_local` keys are still accepted as
compatibility aliases.

### `server.resolver`

- `mode`: `forward` (default, forward to `upstreams`) | `recursive` (walk from root
  servers) | `master` (authoritative-only; cache miss yields `REFUSED`).
- `timeout_ms` / `per_try_timeout_ms`: resolver timeouts.
- `max_depth`: default `12`, clamped to `1..32`.
- `allow_private_destinations` (default `true`): when `false`, skip non-global
  next-hop glue (private/loopback/link-local).
- `destination_allowlist`: optional IP/CIDR exceptions accepted when private
  destinations are blocked.
- `search.*`: short-name qualification applied before resolving —
  `domain` (suffix, no trailing dot), `qualify_single_label` (default `true`),
  `qualify_non_proper_tld` (default `false`; `true` qualifies any non-proper TLD,
  a list qualifies only matching names), `non_proper_tld_mode` (`suffix` | `exact`).
  Names that are already absolute (trailing dot) or end in a real public TLD are
  never qualified.

### `server.http`

Admin web UI / control-plane HTTP listener. Surface gates (all default `false`;
enable only what you need):

- `enable_api`: machine-readable `/api/v1/*` data endpoints.
- `enable_admin`: control-plane mutations (config save/reload/restart).
- `enable_schema` / `enable_docs`: OpenAPI (`/openapi.json`) and Swagger UI
  (`/docs`); docs also require schema.

Auth (`server.http.auth`): `mode: none | token | basic` (default `token`). Fields:
`username`, `password` / `password_secret`, `token` / `token_secret` (prefer the
`*_secret` references), and `allow_basic_token`. The built-in admin UI is
token-oriented; see [API](API.md).

- Admin TLS: `cert_file` / `key_file`, or `generate` / `keys_dir` / `tls_days` for
  self-signed material; `cert_secret` / `key_secret` hold secrets references.
- Static UI: `www_root` overrides the admin UI root; `index` overrides the index document.
- Response caching/diagnostics: `config_cache_ttl_seconds`,
  `stats_snapshot_ttl_seconds`, `system_info_ttl_seconds`, `system_metrics_detail`
  (`basic` | `full`), `debug_timings`, `redact_keys`.
- `limit_concurrency` overrides the uvicorn concurrency cap; `logs.buffer_size`
  sizes the admin log-tail ring buffer.
- CORS (`server.http.cors`): `enabled` (default `false`), `allowlist`,
  `allow_credentials` (default `false`).
- Admin rate limiting (`server.http.admin_rate_limit`): `enabled` (default `true`),
  `backend` (`plugin` | `memory`), `key_mode` (`client` | `client_action`),
  `requests_per_window` (60), `window_seconds` (60), `burst`, `excluded_actions`.
- Request audit (`server.http.api_request_audit`): `enabled` (default `true`),
  `db_path`, and retention knobs `retention_max_records`, `retention_max_db_bytes`,
  `retention_max_age_seconds`, `retention_prune_every_n_inserts`.

### `server.axfr`, `server.limits`, `server.require_rate_limit`, `server.data_root`

- `server.axfr`: AXFR/IXFR zone-transfer settings and TSIG (see [RFCs](RFCs.md)).
- `server.limits`: `resolver_executor_workers`, `bg_executor_workers` (default `4`),
  `bg_executor_max_pending` — bounded background work for cache-refresh / NOTIFY-style tasks.
- `server.require_rate_limit`: set `true` to abort startup when exposed
  (non-loopback) listeners lack a rate-limit plugin (default `false`, warn-only).
- `server.data_root`: containment root for configuration-supplied file paths
  (secrets `*_file` fields, `keys_dir`, plugin file lists). See
  [secrets](plugins/secrets.md).

## `upstreams` block

`upstreams` describes how Foghorn talks to other DNS servers:

- `strategy`: `failover` (try in order), `round_robin`, or `random`.
- `max_concurrent`: maximum simultaneous outstanding upstream queries.
- `endpoints`: list of upstream definitions (required unless `use_os_upstreams`).
- `use_os_upstreams`: use the DNS resolvers configured on this host as upstreams.
- `health`: adaptive upstream health probing — `probe_percent`, `probe_increase`,
  `probe_decrease`, `probe_min_percent`, `probe_max_percent`, `max_serv_fail`,
  `unknown_after_seconds`, `max_recheck`, `profile`.

Host-style endpoint:

```yaml
upstreams:
  strategy: round_robin
  max_concurrent: 2
  endpoints:
    - host: 1.1.1.1
      port: 853
      transport: dot          # udp | tcp | dot
      tls:
        server_name: cloudflare-dns.com
        verify: true
    - transport: doh
      url: https://dns.example.com/dns-query
      method: POST            # POST | GET
      tls:
        verify: true
        ca_file: /etc/ssl/certs/ca-certificates.crt
```

A URL-form endpoint (`udp://`, `tcp://`, `dot://`) is also accepted for plain
transports. DoH endpoints use the `doh` transport with a URL.

OS upstreams:

```yaml
upstreams:
  use_os_upstreams: true
```

`use_os_upstreams: true` discovers the DNS resolvers configured on this machine
and uses them as UDP/53 upstreams:

- Linux/BSD: `/etc/resolv.conf` (plus `/var/run/resolv.conf` and
  `/run/systemd/resolve/resolv.conf` fallbacks).
- macOS: `scutil --dns`, falling back to resolv.conf-style files.
- Windows: the DNS client server list (IP Helper).

It is exclusive with `endpoints` and `backup`: combining it with either is a
configuration error. Loopback resolvers are kept (for example systemd-resolved
at `127.0.0.53`), but Foghorn refuses to start when a discovered upstream would
send queries back into its own UDP/53 listener: when an upstream address is
covered by a listener on port 53 — an exact match, a wildcard bind
(`0.0.0.0:53`, `:::53`), or `localhost`. A loopback resolver that does not
match your bind address (e.g. `127.0.0.53` while listening on `127.0.0.1:53`)
is allowed, since those queries go to the stub resolver, not Foghorn. Listening
on a non-53 port (the default `5335`) never collides with an OS resolver.

The loop check runs twice. Before binding, discovered upstreams are compared
against the configured listen address using best-effort hostname resolution and
local-interface enumeration. After the UDP listener binds, Foghorn compares the
address the kernel actually assigned (from `getsockname()`) against the
discovered upstream IPs and refuses to start on a match. This tightens wildcard
binds: loopback coverage is exact, and each non-loopback upstream gets a direct
kernel probe answer instead of relying on an interface enumeration that can
miss addresses. On configuration reload, discovery re-runs and the new
upstreams are checked against the actually-bound socket, since listeners are
not re-bound on reload; if no usable resolver is found, the reload fails.
Indirect loops (a local stub forwarding back into Foghorn) are not statically
detectable and surface as upstream timeouts.

Notes:

- If an upstream returns `SERVFAIL`, malformed DNS bytes, or a mismatched response
  (TXID/question), Foghorn treats that upstream as failed for that query and
  continues failover.
- Skip/failover events are logged at **DEBUG**, de-duplicated per upstream until
  that upstream succeeds again. Set `logging.python.level: debug` to surface them.

## `logging` block

`logging` controls both the process-wide Python logger and the stats/query-log
backends.

Python logging (global defaults):

```yaml
logging:
  python:
    level: info               # debug | info | warn | error | critical
    stderr: true
    file: ./var/foghorn.log
    syslog: false             # false | true | {address, facility, tag}
```

Plugins can override logging per-instance via their own `logging` block using the
same shape as `logging.python`.

Persistent backends (`logging.backends`) describe where stats/query-log data is
written. Each entry maps to a stats backend:

```yaml
logging:
  async: true                 # background worker for stats writes
  query_log_only: false       # true: keep only raw query-log rows
  max_logging_queue: 4096
  backends:
    - id: local-log
      backend: sqlite
      config:
        db_path: ./config/var/stats.db
        batch_writes: true
    - id: backup-mqtt
      backend: mqtt
      config:
        host: mqtt.internal
        port: 1883
        topic: foghorn/query_log
```

Backend aliases include `sqlite`, `mysql`, `mariadb`, `postgres`, `mqtt`,
`influx`/`influxdb`, `json`, `file`, and `mongodb`. (Note: the MQTT backend alias
is `mqtt`, not `mqtt_logging`.)

### Query-log flood hardening

If query logging is enabled on an exposed resolver, set explicit limits so flood
traffic cannot grow persistence usage without bounds. The full guide is
[query-log hardening](query-log-hardening.md); a ready profile is at
`example_configs/logging/query_log_hardening.yaml`.

- `logging.query_log_retention`: `max_records`, `days`, `max_bytes`,
  `prune_interval_seconds`, `prune_every_n_inserts`.
- `logging.query_log_sampling`: `sample_rate` (compatibility alias `rate`);
  `logging.query_log_sample_rate` is a legacy flat alias.
- `logging.query_log_dedupe`: `window_seconds`, `max_entries`.
- `logging.max_logging_queue`: keep the async queue bounded.
- `logging.query_log_only`: skip mirroring aggregate counters, keep raw rows.
- Rate-limit integration: the `rate` plugin's `deny_log_first_n` logs only the
  first N denies per blocked episode; remaining deny events set
  `PluginDecision.suppress_query_log` and are skipped until the episode cools down.
- Backend-specific maintenance: SQLite `retention_vacuum_on_prune` /
  `sqlite_auto_vacuum`; MongoDB `retention_native_ttl`; MySQL/MariaDB
  `retention_optimize_on_prune`; PostgreSQL `retention_vacuum_on_prune`.

## `stats` block

- `enabled`: master on/off switch for statistics.
- `source_backend`: which `logging.backends[*].id` is the primary read backend.
- `interval_seconds` / `log_level`: periodic stats reporter cadence and level.
- `max_unique_clients` / `max_unique_domains`: caps for in-memory unique tracking
  (default `50000` each).
- `max_store_clients` / `max_store_domains` / `max_store_subdomains` /
  `max_store_qtype_qnames`: caps for distinct identity keys mirrored into the
  persistent store (default `50000`; `0` disables a cap). Totals and qtype counters
  are unaffected; only high-cardinality identity keys are bounded.
- `track_uniques` / `track_latency`: track unique clients/domains and the
  query-latency distribution (both default `true`).
- `sigusr1_resets_stats` / `sigusr2_resets_stats`: reset the in-memory collector on
  `SIGUSR1` / `SIGUSR2` (default `false`; `SIGUSR1` also reloads config from disk).
- `ignore`: `include_in_stats`, `ignore_single_host`, `top_domains_mode`
  (`exact` | `suffix`), `top_domains`; plus `top_n`, `include_top_clients`,
  `include_top_domains`, `include_qtype_breakdown`.

```yaml
stats:
  enabled: true
  source_backend: local-log
  interval_seconds: 300
  max_store_clients: 50000
  ignore:
    top_domains_mode: suffix
    top_domains:
      - example.com
```

## `plugins` block

Each entry is a plugin instance:

```yaml
plugins:
  - type: filter
    id: main-filter          # stable instance id (or use name; derived when omitted)
    enabled: true
    comment: optional text
    hooks:
      priority: 50           # sets pre/post/setup priorities at once
      # or per-hook: pre_resolve: 50 | {priority: 50}
      # post_resolve and setup accept the same forms
    setup:
      abort_on_failure: true
    logging:
      level: info
    config:
      # plugin-specific configuration
```

You normally care about:

- `type`: short alias for the plugin (see the [plugin cookbook](plugin-cookbook.md)).
- `id` / `name`: stable identifier surfaced in stats, logs, and the admin UI. When
  omitted, a name derived from the plugin's primary alias is used, with a numeric
  suffix to avoid collisions.
- `enabled`: whether it runs. Disabled plugins are dropped from the normalized
  config and are invisible to the admin API.
- `hooks`: the preferred priority mechanism. `hooks.priority` sets all three;
  `hooks.pre_resolve` / `post_resolve` / `setup` accept an int or `{priority: int}`.
  The legacy top-level `priority`, `pre_priority`, `post_priority`, and
  `setup_priority` keys (and the same keys inside `config`) are **rejected** with an
  error.
- `setup.abort_on_failure`: whether a failing `setup()` aborts startup.
  Security-critical plugins (access control, DNS-rebinding protection, rate
  limiting) default to `true` and fail closed; other plugins default to `false`
  and are skipped on import failure.
- `logging`: per-plugin logging overrides (level, file, stderr, syslog).
- `config`: the actual plugin configuration. A `profile` key merges a preset
  bundle before typed validation; explicit keys still override profile values.

Set `FOGHORN_STRICT_PLUGIN_DISCOVERY=1` to make plugin discovery strict (raise on
ImportError while scanning plugin modules) instead of skipping missing optional deps.

### Targeting (common plugin config)

The preferred shape is a nested `targets` block:

- `ips`: list/string of CIDR/IPs to target.
- `ignore_ips`: list/string of CIDR/IPs to exclude.
- `listeners`: `udp`, `tcp`, `dot`, `doh`, or aliases `secure` (dot+doh),
  `insecure`/`unsecure` (udp+tcp), `any`/`*` (no restriction).
- `domains`: list/string of domain names to match.
- `domains_mode`: `exact` or `suffix` (defaults to `suffix` when `domains` is set).
- `qtypes`: list/string of qtype names or `'*'`.
- `opcodes`: list/string of DNS opcodes (e.g. `['QUERY']`).
- `rcodes`: list/string of response codes for post-resolve plugins.

Legacy form: if `targets` is a list/string, it is treated as `targets.ips`.

```yaml
plugins:
  - type: filter
    id: example
    enabled: true
    logging:
      level: debug
    hooks:
      pre_resolve:
        priority: 40
    config:
      targets:
        ips:
          - 192.168.0.0/16
          - 10.10.10.0/24
        ignore_ips: ["192.168.0.10"]
        listeners: [dot, doh]
        domains: [corp.example]
        domains_mode: suffix
        qtypes: ['A', 'AAAA']
        opcodes: ['QUERY']
        rcodes: ['NOERROR', 'NXDOMAIN']
```

## Variables

Foghorn supports a simple variable system so you can avoid repetition, keep
secrets out of committed configs, and adapt one config to multiple environments.

Variables are resolved in this order (later sources override earlier ones for the
same name):

1. The `vars:` section at the top of the config file (legacy alias: `variables`).
2. Environment variables.
3. Command-line `--var` / `-v` flags.

This includes secret-backed vars: if `vars.MYSQL_PASSWORD` is a secrets consumer
ref, an environment variable or `--var MYSQL_PASSWORD=...` of the same name still
wins and the catalog secret is not used for that key. Variable keys must be
ALL_CAPS. Prefer env/`--var` for ephemeral overrides; keep defaults in `vars:` +
`secrets:` for committed config. See [secrets](plugins/secrets.md).

```yaml
vars:
  PROFILE: lan
  MAIN_SUBNET: 192.168.0.0/16
  KIDS: 192.168.2.0/24

server:
  listen:
    udp: { enabled: true, host: 0.0.0.0, port: 53 }

plugins:
  - type: filter
    id: adblock
    config:
      targets: ${MAIN_SUBNET}
  - type: filter
    id: kids-filter
    config:
      targets: ${KIDS}
      default: deny
```

Reference a variable with `${NAME}` (or `$NAME`).

> **IDE caveat:** some editors run JSON/YAML schema validation on the raw file and
> do not interpolate `${VAR}` placeholders first, so the config may show spurious
> validation errors even though Foghorn loads it correctly at runtime.

## Listeners and upstreams by example

### UDP/TCP listener

```yaml
server:
  listen:
    udp:
      enabled: true
      host: 0.0.0.0
      port: 53
    tcp:
      enabled: true
      host: 0.0.0.0
      port: 53
```

Turn TCP off if you never want to accept TCP DNS:

```yaml
server:
  listen:
    tcp:
      enabled: false
```

### DNS-over-TLS (DoT) upstream

```yaml
upstreams:
  strategy: round_robin
  endpoints:
    - host: 1.1.1.1
      port: 853
      transport: dot
      tls:
        server_name: cloudflare-dns.com
        verify: true
```

You can mix DoT and plain UDP endpoints in the same list; `strategy` decides how
they are chosen.

### DNS-over-HTTPS (DoH) listener with TLS

```yaml
server:
  listen:
    doh:
      enabled: true
      host: 0.0.0.0
      port: 8053
      cert_file: /etc/foghorn/tls/server.crt
      key_file: /etc/foghorn/tls/server.key
```

### DoH listener behind an HTTP reverse proxy

Terminate TLS at the proxy (nginx, Envoy) and run the DoH listener as plain HTTP on
localhost; the proxy forwards `/dns-query` to Foghorn:

```yaml
server:
  listen:
    doh:
      enabled: true
      host: 127.0.0.1
      port: 8443
      # No cert_file/key_file; TLS is terminated at the reverse proxy.
```

Point the proxy at `http://127.0.0.1:8443/dns-query` for
`https://dns.example.com/dns-query`.

## TLS helper Make targets

For quick local testing, the `Makefile` generates a small CA and server key material
under `./keys` (full details in [OpenSSL make targets](open-ssl-make-easy.md)):

- `make ssl-ca` — create `foghorn_ca.key` and a self-signed `foghorn_ca.crt`.
- `make ssl-ca-pem` — export the CA certificate as `foghorn_ca.pem` (trust anchor
  for `upstreams.*.tls.ca_file`).
- `make ssl-cert CNAME=myserver` — server key/cert signed by the local CA. Add names
  via `SAN_EXTRA="name1 name2 IP:1.2.3.4"` (bare names become DNS entries, `IP:`
  prefixes an address); they land in the certificate's subjectAltName.
- `make ssl-cert-pem CNAME=myserver` — combined `foghorn_${CNAME}.pem` (cert + key), plus separate `*.cert.pem` / `*.key.pem` files.

Use `ca.pem` when Foghorn is a TLS **client** that must trust an internal CA; use
`server.pem` when Foghorn acts as a TLS **server** and needs cert + key in one file.
These are for development and lab environments only; for production use your normal PKI.

## Security hardening

Foghorn includes built-in protections against DoS/DDoS and DNS amplification:

- **DoH parameter size validation**: oversized base64 DNS parameters are rejected
  (HTTP 413) before decoding.
- **Recursive resolver depth limits**: default `max_depth` 12 limits abuse through
  deep delegation chains.
- **Recursive next-hop destination policy**: `allow_private_destinations: false`
  skips non-global glue, with `destination_allowlist` CIDRs/IPs for exceptions.
- **Optional QTYPE ANY refusal**: `server.features.refuse_any: true` answers ANY
  with `REFUSED`.
- **Upstream health cleanup**: stale healthy entries are removed periodically to
  prevent unbounded memory growth.
- **Rate limiting and concurrency controls**: the `rate` plugin plus listener
  connection limits (`max_connections`, `max_connections_per_ip`) and per-connection
  query caps defend at multiple layers.
- **UDP response size ceiling**: UDP answers truncate (`TC=1`) under the effective
  EDNS/server ceiling (default ~1232 bytes).
- **Bounded background work**: `server.limits.bg_executor_workers` /
  `bg_executor_max_pending`.
- **Stats store cardinality caps**: `stats.max_store_*` (default 50000).
- **Startup security warnings**: Foghorn warns on risky defaults such as exposed
  listeners without a rate-limit plugin, unrestricted AXFR allowlists, non-loopback
  DoH without TLS, ACL `default=allow`, and persistence without query-log retention.
- **Enforced rate limiting**: `server.require_rate_limit: true` aborts startup when
  exposed listeners lack a rate-limit plugin.

```yaml
server:
  features:
    refuse_any: true
  resolver:
    mode: recursive
    max_depth: 12
    allow_private_destinations: true
    destination_allowlist: []
  listen:
    tcp:
      max_connections: 1024
      max_connections_per_ip: 64
      max_queries_per_connection: 100
      idle_timeout_seconds: 15.0
  limits:
    bg_executor_workers: 4
    bg_executor_max_pending: 128
  require_rate_limit: true

stats:
  enabled: true
  max_store_clients: 50000
  max_store_domains: 50000

logging:
  query_log_retention:
    max_records: 500000
    days: 7
```

When deploying on exposed interfaces, enable rate limiting, consider
`server.features.refuse_any: true`, configure query-log retention, and monitor
metrics in the admin UI.

## Startup backend preflight (fail-closed)

When a **configured** DNS cache (`server.cache`) or stats/query-log backend
(`logging.backends`) cannot be constructed or fails its `validate_connection()`
probe, Foghorn aborts startup with a CRITICAL log and a non-zero exit. In-memory and
null backends always pass. Multi-backend stats stores treat a primary failure as
fatal and secondary failures as warnings. Runtime config reload is likewise
fail-closed for a configured cache that cannot load or validate. Ensure databases,
Redis, MQTT brokers, and similar services are reachable before starting or reloading
Foghorn.

## See also

- [Plugin cookbook](plugin-cookbook.md) — every plugin with minimal configs.
- [Sample configurations](sample-configs.md) — workstation, home LAN, small
  business, and enterprise profiles.
- [example_configs/](../example_configs/README.md) — ready-to-run example files.
- [API](API.md), [RFCs](RFCs.md), [query-log hardening](query-log-hardening.md),
  [secrets](plugins/secrets.md), [cache backends](plugins/cache.md).
