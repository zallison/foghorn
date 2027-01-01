# Foghorn Developer Guide

This document is aimed at contributors and integrators who want to understand how Foghorn is wired internally: where key pieces of code live, how plugins and caches are registered, how statistics backends work, and how to regenerate the configuration schema.

## Table of Contents

- [1. High-level architecture](#1-high-level-architecture)
- [2. Code layout](#2-code-layout)
- [3. Configuration, schema and validation](#3-configuration-schema-and-validation)
  - [3.1 Base schema and generator](#31-base-schema-and-generator)
  - [3.2 How plugins contribute config schemas](#32-how-plugins-contribute-config-schemas)
- [4. Plugin systems](#4-plugin-systems)
  - [4.1 Resolve plugins](#41-resolve-plugins)
  - [4.2 Cache plugins](#42-cache-plugins)
  - [4.3 Statistics/query-log backends](#43-statisticsquery-log-backends)
- [5. DNS cache vs function caches](#5-dns-cache-vs-function-caches)
- [6. Implementing new plugins](#6-implementing-new-plugins)
  - [6.1 New resolve plugin](#61-new-resolve-plugin)
  - [6.2 New cache plugin](#62-new-cache-plugin)
  - [6.3 New stats/query-log backend](#63-new-statsquery-log-backend)
- [7. Updating the schema generator](#7-updating-the-schema-generator)
- [8. Makefile and common workflows](#8-makefile-and-common-workflows)

---

## 1. High-level architecture

The main entry point is `src/foghorn/main.py`. It is responsible for:

- Parsing CLI arguments and loading the YAML configuration via `foghorn.config.config_parser`.
- Initializing logging (`foghorn.config.logging_config.init_logging`).
- Normalizing upstreams (`normalize_upstream_config`) and loading plugins (`load_plugins`).
- Applying cache overrides for helper functions (`apply_decorated_cache_overrides`).
- Creating statistics collectors/reporters and wiring a `BaseStatsStore` backend.
- Starting listeners (UDP, TCP, DoT, DoH) and the admin webserver.

DNS resolution itself is handled by `foghorn.servers.server.DNSServer` and helpers under `src/foghorn/servers`. Resolve plugins sit around that core and can short‑circuit, modify, or observe queries.

---

## 2. Code layout

Important directories and modules:

- `src/foghorn/main.py`
  - Process entry point; orchestrates config, plugins, cache, stats, and listeners.
- `src/foghorn/config/`
  - `config_parser.py`: reads YAML, applies `vars`, validates against JSON Schema, normalizes shapes into the `server`, `upstreams`, `logging`, `stats`, and `plugins` blocks consumed by the rest of the code.
  - `config_schema.py`: loads `assets/config-schema.json` and runs jsonschema validation plus normalizations.
  - `models/`: Pydantic source of truth for the core config JSON Schema (`FoghornConfig` and section models).
  - `logging_config.py`: logging setup and per-plugin logger helpers.
- `src/foghorn/plugins/resolve/`
  - `base.py`: `BasePlugin`, `PluginContext`, and shared helpers; owns the global `DNS_CACHE` reference by default.
  - `registry.py`: discovers resolve plugins and resolves aliases.
  - `*.py`: concrete plugins such as access control, filters, mDNS bridge, etc.
- `src/foghorn/plugins/cache/`
  - `base.py`: `CachePlugin` and `cache_aliases` decorator.
  - `registry.py`: discovers cache plugins and resolves aliases; provides `load_cache_plugin`.
  - `in_memory_ttl.py`, `sqlite_cache.py`, `redis_cache.py`, `memcached_cache.py`, `mongodb_cache.py`, `none.py`: built‑in DNS cache backends.
  - `backends/foghorn_ttl.py`, `backends/sqlite_ttl.py`: reusable TTL cache primitives.
- `src/foghorn/plugins/querylog/`
  - `base.py`: `BaseStatsStore` and `StatsStoreBackendConfig`.
  - `registry.py`: discovers stats backends and resolves aliases; provides `discover_stats_backends` and `get_stats_backend_class`.
  - `sqlite.py`, `mysql_mariadb.py`, `postgresql.py`, `mongodb.py`, `influxdb.py`, `mqtt_logging.py`: built‑in stats/query-log backends.
- `src/foghorn/utils/register_caches.py`
  - Registers decorated helper functions (`registered_cached`, `registered_lru_cache`, `registered_foghorn_ttl`, `registered_sqlite_ttl`) and applies config‑driven overrides (`apply_decorated_cache_overrides`).
- `src/foghorn/stats/`
  - Higher-level statistics collector and reporter built on top of `BaseStatsStore`.
  - `observer.py`: `StatsCollectorObserver` maps resolve lifecycle events to `record_*` calls.
- `src/foghorn/servers/`
  - `server.py`: core resolver loop, UDP handler glue and adapter for plugins.
  - `resolve_telemetry.py`: resolve-pipeline event bus (`ResolveEvent` / `ResolveTelemetry`).
  - `server_resolve_*.py`: staged resolve pipeline (gates, plugins, cache, upstream, finalize).
  - `udp_server.py`, `doh_api.py`, and related transport implementations.
  - `webserver.py`: admin HTTP API and UI, plus `RuntimeState` and log buffer.

---

## 3. Configuration, schema and validation

### 3.1 Base schema and generator

Foghorn validates configuration using a JSON Schema document in `assets/config-schema.json`. This file must not be edited directly in code or by hand.

**Source of truth** for the core config shape is the Pydantic models under `src/foghorn/config/models/` (root model: `FoghornConfig`). The generator only emits JSON Schema from those models plus discovered plugins:

- `src/foghorn/config/models/`
  - `root.py`: `FoghornConfig` top-level document
  - `server.py`, `upstreams.py`, `logging_section.py`, `stats.py`, `plugins.py`, `vars_section.py`, `common.py`
- `scripts/generate_foghorn_schema.py`
  - Calls `FoghornConfig.model_json_schema()`
  - Discovers resolve plugins via `foghorn.plugins.resolve.registry.discover_plugins()`
  - Attaches per-plugin config schemas under `$defs.PluginConfigs` / `$defs.plugin_configs`
  - Applies light post-processing (stable `$defs` names, vars `patternProperties`, conditional `upstreams` requirement)
  - Does **not** load `assets/config-schema.json` as input

When you make changes that affect configuration shape, edit the Pydantic models (or plugin `get_config_model()`), then regenerate:

```bash
# From the project root
./scripts/generate_foghorn_schema.py -o assets/config-schema.json
# or
make schema
```

### 3.2 How plugins contribute config schemas

Plugins can participate in schema generation in two ways:

Note: when plugin configuration fields change (for example, `zone` / ZoneRecords
adding `load_mode` and `merge_policy`), you should regenerate
`assets/config-schema.json` and ensure example configs remain schema-valid.

1. **Typed config model**
   - Implement a `get_config_model()` `@classmethod` that returns a Pydantic `BaseModel` subclass.
   - The generator calls `model_json_schema()` (Pydantic v2) or `schema()` (v1) and embeds the result.

2. **Raw JSON Schema**
   - Implement a `get_config_schema()` `@classmethod` that returns a `dict` JSON Schema.

The generator prefers `get_config_model()` when present, then falls back to `get_config_schema()`.

---

## 4. Plugin systems

### 4.1 Resolve plugins

Resolve plugins live under `src/foghorn/plugins/resolve` and subclass `BasePlugin`.

Key pieces:

- `BasePlugin` in `resolve/base.py`:
  - Handles per-instance name, logging, and priorities (`pre_priority`, `post_priority`, `setup_priority`).
  - Implements client targeting via `targets()` using the nested `targets.ips` /
    `targets.ignore_ips` config plus a per-client TTL cache (`targets_cache_ttl_seconds`).
  - Implements listener/transport targeting via `targets.listeners`, normalized into
    `udp`, `tcp`, `dot`, `doh` with aliases such as `secure` (dot+doh) and
    `unsecure`/`insecure` (udp+tcp).
  - Implements domain targeting via `targets.domains` and `targets.domains_mode`
    (exact/suffix/any) against a normalized qname attached to the `PluginContext`
    when available.
  - Implements qtype targeting via `targets.qtypes` (and optional per-plugin
    `apply_to_qtypes`).
  - Implements opcode and response-code targeting via `targets.opcodes` and
    `targets.rcodes` (the latter for post-resolve plugins).
  - Provides hook methods:
    - `pre_resolve(qname, qtype, req, ctx)`
    - `post_resolve(qname, qtype, response_wire, ctx)`
    - `setup()`, `handle_sigusr2()`, and optional admin UI descriptor.
- `plugin_aliases()` decorator in `resolve/base.py` assigns short aliases used in configuration.
- `resolve/registry.py`:
  - Walks the `foghorn.plugins` package using `pkgutil.walk_packages`.
  - Registers each `BasePlugin` subclass under a default alias derived from its class name plus any explicit `aliases` attribute.
  - By default, **skips** plugin modules that raise `ImportError` during discovery
    (missing optional dependencies) and records the errors for better diagnostics.
  - Set `FOGHORN_STRICT_PLUGIN_DISCOVERY=1` to make discovery strict (re-raise ImportError).
  - `get_plugin_class()` resolves identifiers either as aliases or dotted import paths.

- `config/config_parser.py:load_plugins()`:
  - When a plugin referenced in config cannot be imported (due to missing optional deps
    or skipped discovery), the plugin is **skipped by default**.
  - To make an import failure fatal for a specific plugin, set `abort_on_failure: true`
    in that plugin's `config` block.

Built‑in resolve plugins include (by alias only):

- `acl`, `prefetch`, `docker`, `hosts`, `examples`, `lists`, `filter`, `flaky`, `greylist_example`, `mdns`, `new_domain`, `rate`, `router`, `zone`.

### 4.2 Cache plugins

Cache plugins live under `src/foghorn/plugins/cache` and subclass `CachePlugin`.

- `CachePlugin` in `cache/base.py` defines the DNS cache interface:
  - `get(key)`, `get_with_meta(key)`, `set(key, ttl, value)`, `purge()`.
  - `validate_connection() -> bool`: connectivity probe used at startup (and on reload for a configured cache). In-memory/null backends always return true.
- `cache_aliases()` decorator assigns short aliases used in configuration.
- `cache/registry.py`:
  - Walks `foghorn.plugins.cache` and registers each `CachePlugin` subclass under a default alias plus explicit aliases.
  - `load_cache_plugin()` accepts `None`, a string alias/path, or a small mapping and returns a configured cache instance.

**Operator note (fail-closed preflight):** when a configured cache or stats/query-log backend cannot be constructed or fails `validate_connection()`, `main` aborts startup with a CRITICAL log and non-zero exit (`BackendUnavailableError` on construction failure). Multi-backend stats stores treat primary failure as fatal and secondary failures as warnings. Runtime reload likewise raises if a configured cache cannot load or validate—Foghorn will not continue with a silently broken cache. Ensure external backends are reachable before start/reload.

Built‑in DNS cache plugins include aliases such as:

- `memory` (in-memory TTL cache)
- `sqlite` / `sqlite3`
- `redis` / `valkey`
- `memcached` / `memcache`
- `mongodb` / `mongo`
- `mysql` / `mariadb` (MySQL/MariaDB TTL cache; see TLS options below)
- `none` / `null` / `off` / `disabled` / `no_cache`

#### MySQL/MariaDB TLS options

The `mysql`/`mariadb` cache plugin and the `mysql`/`mariadb` statistics backend
share the same optional nested `tls` block. It is validated at load time and
translated into the selected driver's `connect` kwargs by
`src/foghorn/plugins/mysql_tls.py`:

```yaml
server:
  cache:
    module: mysql
    config:
      tls:
        ca_file: ~/.foghorn/keys/foghorn_ca.pem     # verify server certificate
        cert_file: ~/.foghorn/keys/docker_client.pem    # optional client cert
        key_file: ~/.foghorn/keys/docker_client-key.pem # optional client key
        verify: true                                  # default: true
```

- `ca_file`, `cert_file`, `key_file`: PEM file paths. `~` is expanded and each
  path is resolved to an absolute path and checked for existence/readability at
  load time (mariadb requires absolute paths for all TLS files). Their contents
  are also validated as parseable PEM at load time (`ssl.load_verify_locations`
  for `ca_file`, `ssl.load_cert_chain` for the cert/key pair), so invalid or
  mismatched PEM — or a passphrase-encrypted client key — aborts startup with a
  clear error naming the field.
- `cert_file` and `key_file` must be provided together (client certificate
  authentication); a missing pair raises a clear error naming the field.
- `verify` (default `true`, matching the upstream `tls` convention) controls
  server certificate verification. Both drivers default to *not* verifying, so
  the flag is passed explicitly as `ssl_verify_cert`.
- `verify_identity` (default: follows `verify`, so `true` by default) additionally
  checks that the server certificate's hostname matches the host being connected
  to. An explicit `verify_identity: true` with `verify: false` is contradictory
  and is ignored with a warning.
- Driver mapping (identical keyword names for both supported drivers):
  `ca_file`→`ssl_ca`, `cert_file`→`ssl_cert`, `key_file`→`ssl_key`,
  `verify`→`ssl_verify_cert`, `verify_identity`→`ssl_verify_identity`.
- Per-driver differences: mysql-connector-python enforces `ssl_cert`/`ssl_key`
  both-or-neither and defaults `ssl_verify_cert`/`ssl_verify_identity` to
  `false`, so Foghorn passes both explicitly. mariadb (Connector/Python) has no
  `ssl_verify_identity` keyword (passing it raises `TypeError` at connect time),
  so Foghorn omits it for that driver and logs one warning that hostname
  verification is unavailable.
- Because `verify_identity` defaults to `true`, connections now verify the
  server hostname against its certificate. Self-signed/local setups whose
  certificate does not carry the connect hostname should set
  `verify_identity: false` (keeping `verify: true` still validates the CA).
- `tls_name` is **not supported** here: both MySQL drivers verify the connect
  host and cannot override the verification hostname, so setting it fails at
  startup with a clear error naming the field. The PostgreSQL backend does
  support `tls_name` (see below).
- Explicit `tls` fields take precedence over `connect_kwargs` (which remains a
  pass-through escape hatch). Omitting the `tls` block passes no TLS kwargs and
  preserves driver-default behavior exactly.
- Backends log `INFO` at startup when TLS is enabled (naming CA, client cert,
  and verify state) and `WARN` when they connect without TLS. Secret values are
  never logged.

The same `tls` block is accepted under `logging.backends[].config` for the
`mysql`/`mariadb` statistics backend (see §4.3).

#### PostgreSQL TLS and `tls_name`

The PostgreSQL cache and stats/query-log backends accept the same `tls` block
keys (`ca_file`, `cert_file`, `key_file`, `verify`, `verify_identity`,
`allow_insecure`), validated by `src/foghorn/plugins/postgres_tls.py` and mapped
to libpq kwargs (`ca_file`→`sslrootcert`, `cert_file`→`sslcert`,
`key_file`→`sslkey`; `verify`/`verify_identity` select `sslmode`). They add one
option MySQL does not have: `tls_name` — the hostname to verify the server
certificate against (and send as SNI) instead of the connect host. It takes
effect only when `verify_identity` is true: libpq then receives `host` =
`tls_name` and `hostaddr` = the connect host resolved to an IP literal (libpq
rejects hostnames in `hostaddr`), so Foghorn dials the configured server but
verifies the certificate against `tls_name`. Useful when several servers (e.g.
`server1.mysql.mycorp`, `server2.mysql.mycorp`) share one certificate whose
SAN carries a common name. Setting `tls_name` with `verify_identity: false`
warns that it has no effect; a connect host that does not resolve fails
startup with a clear error.

### 4.3 Statistics/query-log backends

Statistics and query-log backends live under `src/foghorn/plugins/querylog` and subclass `BaseStatsStore`.

- `BaseStatsStore` in `querylog/base.py` defines the contract used by `StatsCollector` and the web UI, including `validate_connection()` for startup preflight.
- `querylog/registry.py`:
  - Walks `foghorn.plugins.querylog` and registers each `BaseStatsStore` subclass under a default alias plus explicit aliases.
  - `get_stats_backend_class()` resolves aliases or dotted import paths.
  - `load_stats_store_backend()` builds one or more backends from the `logging.backends` config (plus `stats.source_backend`) and wraps multiple backends in a `MultiStatsStore` when needed. Construction failure of the effective primary backend (the `primary_backend` hint match, else the first entry) is fatal — startup aborts rather than silently degrading — while secondary backend failures log a warning and are skipped.

Built‑in backends include aliases such as:

- `sqlite`, `sqlite3`
- `mysql`, `mariadb` (supports the same `tls` block as the cache plugin; see
  §4.2 "MySQL/MariaDB TLS options")
- `postgres`, `postgresql`, `pg`
- `mongo`, `mongodb`
- `influx`, `influxdb` (logging‑only)
- `mqtt`, `broker` (logging‑only)

#### Resolve telemetry observers

The shared resolve pipeline (`servers/server_resolve_*.py`) does **not** embed multi-step stats policy inline. Stages emit structured `ResolveEvent` values via `ResolveTelemetry` (`servers/resolve_telemetry.py`). When a `StatsCollector` is present, `telemetry_from_stats()` attaches a single default `StatsCollectorObserver` (`stats/observer.py`) that owns the mapping onto existing `record_*` APIs (counters, query_log rows, latency).

This is intentionally separate from resolve plugins (`pre_resolve` / `post_resolve`): plugins return `PluginDecision` facts; observers interpret them for metrics. Query-log/stats **backends** under `plugins/querylog` remain the persistence layer and are orthogonal to the observer bus.

---

## 5. DNS cache vs function caches

There are two distinct caching layers in Foghorn:

1. **DNS response cache** (configured via `server.cache`)
   - Implemented by `CachePlugin` subclasses.
   - Used by the resolver to cache full DNS responses keyed by `(qname, qtype)`.
   - Backends such as the in-memory TTL cache, SQLite, Redis, Memcached, and MongoDB share the same interface.

2. **Function/helper caches** (configured via `server.cache.func_caches`)
   - Implemented in `foghorn.utils.register_caches`.
   - Helpers such as `registered_cached`, `registered_lru_cache`, `registered_foghorn_ttl`, and `registered_sqlite_ttl` wrap individual functions or methods.
   - Each decorated function creates a registry entry containing module, name, backend type (`ttlcache`, `lru_cache`, `foghorn_ttl`, `sqlite_ttl`, `lfu_cache`, `rr_cache`), TTL and maxsize hints, and hit/miss counters.
   - `apply_decorated_cache_overrides()` reads an array of overrides from configuration and can adjust TTL or maxsize at runtime without code changes.

The JSON Schema exposes a `DecoratedCacheOverride` definition and adds a `func_caches` array property under `server.cache`.

Example override snippet:

```yaml
server:
  cache:
    func_caches:
      - module: foghorn.dnssec.dnssec_validate
        name: dnssec_validate
        backend: ttlcache          # ttlcache | lru_cache | foghorn_ttl | sqlite_ttl | lfu_cache | rr_cache
        ttl: 300
        maxsize: 1024
        reset_on_ttl_change: true
```

---

## 6. Implementing new plugins

### 6.1 New resolve plugin

Minimal steps to add a new resolve plugin:

1. Create a module under `src/foghorn/plugins/resolve`, for example `my_feature.py`.
2. Subclass `BasePlugin` and assign aliases using `plugin_aliases`.
3. Implement one or more hooks: `pre_resolve`, `post_resolve`, and optionally `setup`.
4. Optionally provide a typed config model or JSON Schema for better validation.

Sketch:

```python
from foghorn.plugins.resolve.base import BasePlugin, PluginContext, PluginDecision, plugin_aliases

@plugin_aliases('my_feature')
class MyFeature(BasePlugin):
    def pre_resolve(self, qname: str, qtype: int, req: bytes, ctx: PluginContext) -> PluginDecision | None:
        # Insert logic here
        return None
```

The registry will pick the plugin up automatically as long as it lives under `foghorn.plugins.resolve`. Users can then configure:

```yaml
plugins:
  - type: my_feature
    config:
      # your fields here
```

To integrate with the schema generator, add:

- `@classmethod get_config_model(cls) -> BaseModel` returning a Pydantic model, or
- `@classmethod get_config_schema(cls) -> dict` returning a JSON Schema mapping.

### 6.2 New cache plugin

Steps:

1. Create a module under `src/foghorn/plugins/cache`, for example `my_cache.py`.
2. Subclass `CachePlugin`.
3. Decorate the class with `cache_aliases` to declare configuration aliases.
4. Implement `get`, `get_with_meta`, `set`, and `purge`.

Example:

```python
from foghorn.plugins.cache.base import CachePlugin, cache_aliases

@cache_aliases('my_cache')
class MyCache(CachePlugin):
    def __init__(self, **config: object) -> None:
        # store config, open connections, etc.
        ...

    def get(self, key):
        ...

    def get_with_meta(self, key):
        ...

    def set(self, key, ttl, value):
        ...

    def purge(self) -> int:
        ...
```

The cache registry will discover this automatically. Operators can then select it via:

```yaml
server:
  cache:
    module: my_cache
    config:
      # backend-specific config
```

### 6.3 New stats/query-log backend

Steps:

1. Create a module under `src/foghorn/plugins/querylog`, for example `my_backend.py`.
2. Subclass `BaseStatsStore` and implement all required methods.
3. Provide a short alias tuple, for example `aliases = ('my_backend',)`.
4. Optionally define a `default_config` mapping used by the loader.

The registry will pick the backend up automatically. A configuration entry might look like:

```yaml
logging:
  backends:
    - id: my-backend
      backend: my_backend
      config:
        # backend-specific settings

stats:
  source_backend: my-backend
```

`load_stats_store_backend()` converts the `logging.backends` catalog into either a single backend or a `MultiStatsStore` depending on how many backends are configured (and which one `stats.source_backend` selects as primary).

---

## 7. Updating the configuration schema

When you introduce new top-level configuration fields or change important structures (for example, adding properties under `server.cache` or `logging`), update the Pydantic models in `src/foghorn/config/models/`. Only touch `scripts/generate_foghorn_schema.py` for emission/post-process behavior (plugin catalog, conditionals, stable `$defs` names).

Typical changes include:

- Adding fields to section models such as `ServerConfig`, `LoggingConfig`, `UpstreamsConfig`, or `StatsConfig`.
- Prefer `extra="forbid"` (emits `additionalProperties: false`) for structured sections so typos fail validation. Reserve `extra="allow"` for opaque free-form maps (`plugins[].config`, cache/backend `config`, `vars`).
- Ensuring plugin config models expose `get_config_model()` so they appear under `$defs.PluginConfigs`.
- Example / sample resolve plugins under `src/foghorn/plugins/resolve/examples/` are **not** included in `$defs.PluginConfigs`. To publish one, copy it into the real resolve plugin path (not under `examples/`) and run `make schema`.

Workflow:

1. Modify the Pydantic models (and/or plugin config models).
2. Run the generator:

   ```bash
   make schema
   # or: ./scripts/generate_foghorn_schema.py -o assets/config-schema.json
   ```

3. Review the diff to ensure only the intended parts of the schema changed.
4. Run schema-related tests (at least `tests/test_generate_foghorn_schema.py` and `tests/test_config_schema.py`).

Remember: `assets/config-schema.json` is generated output; never hand-edit it.

---

## 8. Makefile and common workflows

The `Makefile` in the project root provides shortcuts for common tasks. Important targets:

- `make env`
  - Create a virtual environment in `./venv` and install the package.
- `make env-dev`
  - As above, but install in editable mode with development extras (`.[dev]`).
- `make run`
  - Activate the venv, create `var/` if needed, and run `foghorn --config config/config.yaml`.
- `make schema`
  - Run `scripts/generate_foghorn_schema.py` and refresh `assets/config-schema.json`.
- `make ui-bundle`
  - Build `dist/foghorn-admin-ui.cdn.js` as a single JavaScript artifact with embedded admin HTML/CSS/JS for CDN delivery.
- `make ui-bundle-runtime`
  - Build `dist/foghorn-admin-ui.cdn.js` with runtime JavaScript only (no embedded HTML/CSS).
- `make test`
  - Run pytest with coverage over `src`, reusing the dev environment if present.
- `make clean`
  - Remove `venv`, `var`, build artifacts, and common Python cache files.
- `make docker-build`, `make docker-run`, `make docker-clean`, `make docker-logs`
  - Build and run the Docker image and follow container logs.
- `make package-build`, `make package-publish`, `make package-publish-dev`
  - Build and publish Python packages to PyPI or TestPyPI.

A typical developer loop:

```bash
# One-time setup
make env-dev

# Edit code and tests

# Run tests
make test

# Regenerate schema when config-related code changes
make schema
```

With this overview you should be able to navigate the codebase, introduce new plugins and backends, and keep the schema and tooling in sync with runtime behaviour.
