# Secrets backends

Foghorn can load sensitive material from one or more named secrets backends
instead of (or in addition to) inline config values and ad-hoc file paths.

## What belongs here

| Type | Contents |
|---|---|
| `tls` | Certificate / key / CA PEMs |
| `tsig` | TSIG key name + base64 secret + algorithm |
| `token` | Opaque API tokens (admin HTTP, plugins) |
| `credentials` | Username + password login pairs (DB, basic auth, etc.) |
| `dnssec` | Zone KSK/ZSK private key PEMs |
| `gnupg` | Accepted for catalog/meta only (no secret blobs yet) |
| `https` | Reserved (not implemented) |

`credentials` aliases: `credential`, `creds`, `userpass`, `basic_auth`, `login`.
Fields: `username`/`user` + `password`/`secret` (catalog/inline) or
`username_file`/`user_file` + `password_file` (file backend).

Public DNSSEC trust anchors stay under `server.dnssec.trust_anchors` (not secrets).

Catalog entries use the field name **`type`** (not `kind`).

## Config shape

Multi-backend (preferred):

```yaml
secrets:
  backends:
    - id: local-files
      module: file
      config:
        entries:
          - id: admin-api
            type: token
            path: ./keys/admin.token
          - id: admin-tls-cert
            type: tls
            path: ./keys/admin.crt
          - id: admin-tls-key
            type: tls
            path: ./keys/admin.key
    - id: tsig-db
      module: mysql
      config:
        host: db.example
        user: foghorn
        password: ${DB_PASSWORD}
        database: foghorn_secrets
        table: secrets
    - id: dnssec-keys
      module: file
      config:
        entries:
          - id: dnssec
            path: ./keys/dnssec
```

Single-backend shorthand (`module` + `config`; optional `id`/`name`, else the
module name is used as the backend id):

```yaml
secrets:
  module: file
  config:
    entries:
      - id: admin-api
        type: token
        path: ./keys/admin.token
```

Inline material uses a separate backend (`module: inline`); the `file` backend
rejects in-config PEMs/tokens/secrets and only accepts path material.

### Transport security

Every backend is classified by its transport:

- `local` — `file`, `inline`, `catalog`: no network transport; never checked.
- `encrypted` — TLS requested (mysql `tls` block, keycloak `https://` url).
- `plaintext` — unencrypted network transport. Custom dotted-path backends
  default to this classification (fail closed); a broken classifier also
  counts as plaintext.

A `plaintext` backend aborts startup with a clear error naming the backend,
its module, and the fix, unless top-level `secrets.allow_insecure: true` is
set — then it loads with a warning. The check ignores `abort_on_failure` (it
is a config-policy rejection, not a connectivity failure) and runs before the
backend connects, so no plaintext connection is ever made.

```yaml
secrets:
  allow_insecure: true   # allow plaintext secrets backends (logs a warning)
  backends:
    - id: tsig-db
      module: mysql
      config:
        host: db.example
        user: foghorn
        password: ${DB_PASSWORD}
        # MySQL always requires a tls block; allow_insecure opts into plaintext.
        tls: { allow_insecure: true }
```

To make a backend encrypted instead: give the mysql backend a real `tls` block
(`ca_file`, `cert_file`, `key_file`, `verify`) without `allow_insecure`, or
point keycloak at an `https://` url.

## References

Consumers **must** name both:

- a backend selector: `id` and/or `backend` (secrets backend **instance** id)
- a lookup key: `key` (secret identifier **within** that backend)

When `key` is present, `id` names the backend (same role as `backend`).

```yaml
# File backend: one path per entry; the referenced id picks the cert/key role
cert_secret: { id: local-files, key: admin-tls-cert }
key_secret:  { id: local-files, key: admin-tls-key }

# Backends with multi-field entries (catalog/inline/mysql) may also hold
# cert + key in one entry and reference it from both fields
# cert_secret: { id: catalog, key: admin-tls }
# key_secret:  { id: catalog, key: admin-tls }

# Equivalent with explicit backend field
# cert_secret: { backend: local-files, key: admin-tls-cert }

server:
  http:
    auth:
      mode: token
      token_secret: { id: local-files, key: admin-api }
```

Bare strings are not accepted for consumer refs.

### `vars` section

Top-level `vars` / `variables` values may also be secrets consumer refs. They
are resolved **before** `${VAR}` expansion so the rest of the config can use
plain interpolation:

```yaml
vars:
  # field= selects which attribute to pull from a multi-field secret
  # (type=credentials holds username + password together).
  MYSQL_USER: { id: catalog, key: mysql-stats, field: username }
  MYSQL_PASSWORD: { id: catalog, key: mysql-stats, field: password }
  ADMIN_PASSWORD: { id: catalog, key: admin-password }

logging:
  backends:
    - id: stats-mysql
      backend: mysql
      config:
        user: ${MYSQL_USER}
        password: ${MYSQL_PASSWORD}

server:
  http:
    auth:
      password: ${ADMIN_PASSWORD}
```

Keep secret *refs* under ``vars`` (and the material under ``secrets:``). Downstream
sections should use plain ``${VAR}`` strings so logging/server/plugins stay free
of embedded secret-ref mappings.

Notes:

- Only ALL_CAPS vars participate in interpolation (same rule as plain vars).
- **Environment / CLI override secrets the same way they override plain vars.**
  Variable sources are merged before secret refs are resolved, with precedence
  (highest last):

  1. `vars:` / `variables:` in the config file (may be secret refs)
  2. Environment variables of the same name
  3. CLI `-v` / `--var KEY=...`

  If `MYSQL_PASSWORD` is set in the environment (or via `--var`), that string
  replaces the config secret ref and the catalog value is never loaded for that
  key. Example: with
  `MYSQL_PASSWORD: { id: catalog, key: mysql-stats, field: password }` in
  `vars:`, running `MYSQL_PASSWORD=from-env foghorn serve …` makes
  `${MYSQL_PASSWORD}` expand to `from-env`.
- `secrets.backends` is bootstrapped first so refs can resolve; backends may
  still use plain `${ENV}` vars for their own config (for example a DB password
  used only to open a MySQL secrets backend), but they must not depend on vars
  whose values are themselves secret refs.
- Wrapper forms `{secret|from_secret|secret_ref: {id|backend, key}}` are accepted.
  Optional `field:` / `attr:` on a ref selects which attribute to read from a
  multi-field secret (e.g. `username` vs `password` on `type: credentials`).

### TSIG `key_sources`

```yaml
tsig:
  key_sources:
    - type: secrets
      id: tsig-db          # backend instance id
      key: dyn-key-1       # secret lookup key
      # or keys: [k1, k2]
    # still supported:
    - type: file
      path: ./keys/tsig-keys.yaml
```

`type: store` is an alias for `type: secrets`. Shared by DNS UPDATE,
`server.features.tsig`, and `server.axfr.tsig`.

### DNSSEC signing

```yaml
plugins:
  - type: zone_records
    config:
      dnssec_signing:
        secrets:
          backend: dnssec-keys
          # optional explicit ids; default matches type=dnssec + zone
          # ksk_id: example.com-ksk
          # zsk_id: example.com-zsk
        keys_dir: ./keys/dnssec   # fallback / generate target
        generate: maybe
```

File backends understand the `domainkey_<apex>.{ksk,zsk}.key` layout. Legacy
`K<apex>.{ksk,zsk}.key` files written by older releases are no longer indexed;
run `scripts/migrate_dnssec_key_files.py` to rename them in place. Indexed ids
default to `<zone>-ksk` / `<zone>-zsk`.

`generate: yes|maybe` can persist new keys into writable backends.

## Backends

### `file`

Aliases: `file`, `files`, `filesystem`, `local`.

- `entries[]`: catalog of secrets, each with a **single `path`** (one path per
  entry):
  - token: `path` to the token file
  - tsig: `path` to the secret file (plus `name` / `algorithm` / allow-list
    extras)
  - tls: `path` to a PEM file; one entry per cert/key/ca (the referenced entry
    id picks the role — `cert_secret`/`key_secret`/`ca_secret` fall back
    across the populated PEM slots)
  - dnssec: `path` to a key file (plus `zone` / `key_type`), or a `path` that
    is a **directory**: the DNSSEC keys index (`domainkey_<apex>.{ksk,zsk}.key`)
  - credentials: the sole exception — keeps `username_file`/`user_file` +
    `password_file` (two-file type)
- `type` is required on file entries, except directory `path` entries whose
  type may be omitted (auto-detected as a DNSSEC keys directory)
- Legacy per-entry field names (`value_file`, `token_file`, `secret_file`,
  `cert_file`, `cert`, `key_file`, `key`, `ca_file`, `ca`,
  `private_key_file`) are rejected with an error naming `path`; backend-level
  `keys_dir` is rejected too — use an entry whose `path` is a directory
- Inline `token` / `secret` / `*_pem` values are rejected; use `module: inline`
- `root` / `base_dir`: base for relative paths
- Writable `put()` for DNSSEC generate (writes under the keys directory entry,
  creating it on demand when its path does not exist yet)
- When `server.data_root` is set, `root`/`base_dir` and every entry `path`
  must resolve under that root (same containment as logs/etc_hosts); the
  backend fails closed on explicit paths that escape

### `inline`

Aliases: `inline`, `config`, `embedded`, `literal`.

- `entries[]`: in-config material only (`token` / `value` / `secret` /
  `cert_pem` / `key_pem` / `ca_pem` / `private_key_pem` / …)
- File path fields (`path`, `value_file`, `cert_file`, `keys_dir`, `root`, …)
  are rejected
- Intended for fixtures and tightly controlled environments; prefer `file` or
  `mysql` in production

### `catalog`

Aliases: `catalog`, `catalog_files`, `json`, `json_files`, `yaml`, `yaml_files`
(`json*` kept for backward compatibility).

Reads catalog files from disk in JSON, JSON Lines (`.jsonl` / `.ndjson`),
JSONC (`.jsonc`: `//` and `/* */` comments plus trailing commas; built-in
stripper), or YAML (`.yaml` / `.yml` via PyYAML `safe_load`).

- `files`: path strings, `{path|file, id|name, format}` mappings, or a
  `{label: path-or-list-of-paths}` mapping
- `dir`: scan a directory for `*.json` / `*.jsonl` / `*.ndjson` / `*.jsonc` /
  `*.yaml` / `*.yml`
- `root` / `base_dir`: base for relative paths
- `format`: `auto` (default: extension, then content sniffing) | `json` |
  `jsonl` | `jsonc` | `yaml` (`yml` accepted as an alias); settable per file
  or backend-wide
- Document shapes: an array of entries, an object with `entries` /
  `secrets` wrapping the array, a single entry object, or a `{label: entry}`
  mapping (the label becomes the entry id)
- Entry fields (the catalog keeps per-field `*_file` names; the `file` backend
  uses a single `path` instead):
  - token: `token` / `value` / `secret` (or `value_file` / `token_file` /
    `secret_file`)
  - credentials: `username`/`user` + `password`/`secret` (or
    `username_file`/`user_file` + `password_file`)
  - tsig: `secret` / `secret_file` plus `name` / `algorithm` / allow-list
    extras
  - tls: `cert_pem` / `key_pem` / `ca_pem`, a nested `values: {cert, key, ca}`
    mapping, and `cert_file` / `key_file` / `ca_file` path fields
  - dnssec: `private_key_pem` / `key_file` / `private_key_file` plus `zone` /
    `key_type` / `algorithm`
  - gnupg: accepted for catalog/meta only (no secret blobs)
- Lookups use the bare entry id, or a scoped `<file>:<id>` key where `<file>`
  is the configured label, file basename, or stem; when the same id appears in
  more than one file, bare lookups use the last definition (a warning is
  logged) and scoped keys keep both
- `put()` updates the in-memory catalog only; source files are never rewritten
  (a JSONC/YAML round-trip would destroy comments)
- Explicit `files` entries must exist and parse (startup fails otherwise, and
  duplicate ids within one file are an error); files discovered under `dir`
  that fail to load are warned about and skipped
- When `server.data_root` is set, catalog paths and every entry `*_file` path
  must resolve under that root (same containment as logs/etc_hosts)
- Empty/whitespace token and TSIG secret values are rejected; unknown entry
  types keep only non-secret meta; bad entries log key names, not values

### `mysql` / `mariadb`

Aliases: `mysql`, `mariadb`, `mysql_secrets`, `mariadb_secrets`.

- Standard DB connection knobs (`host`, `port`, `user`, `password`, `database`)
  - default database name: `foghorn_secrets`
- `table` (default `secrets`; `namespace` is accepted as an alias for `table`)
- `driver` / `driver_fallback` (same as cache MySQL backend)
- `tls` (required): nested TLS block (`ca_file`, `cert_file`, `key_file`,
  `verify`, `verify_identity`, `allow_insecure`) mapped to driver `ssl_*`
  connect kwargs; explicit tls fields take precedence over `connect_kwargs`.
  Missing `tls` fails closed. `tls_name` is not supported here (both MySQL
  drivers verify the connect host); setting it fails startup with a clear
  error — the PostgreSQL backends are the ones that support `tls_name`. `tls.allow_insecure: true` with no CA/cert
  material is plaintext (also needs top-level `secrets.allow_insecure`); a
  block with CA/cert material classifies as encrypted (see Transport security)
- Stores TLS/TSIG/token/DNSSEC rows; supports `put()`
- The row-type column is `type`. Tables that still have a legacy `kind`
  column (without `type`) are refused at startup; rename the column to
  `type` (and any `*_kind_idx` index to `*_type_idx`) before starting.
  If both `kind` and `type` exist, startup warns and uses `type`.

### `keycloak`

Aliases: `keycloak`.

Reads secrets from a Keycloak server via its Admin REST API — TLS PEMs, TSIG
keys, tokens, credentials, and DNSSEC material all live as attributes on a
Keycloak entity (a user or a client).

Config knobs:

- `url` (required): Keycloak base URL, e.g. `https://keycloak.example.org`.
  An `https://` url classifies the backend as encrypted; `http://` (or a
  missing url) is plaintext and refused at startup unless
  `secrets.allow_insecure` is set (see Transport security above)
- `realm` (required): realm name
- `entity` (required): the entity holding the secret attributes — a username
  or user id when `source: user`, a clientId when `source: client`
- `source`: `user` (default — locate by exact username, then by user id) |
  `client` (locate by exact clientId)
- `attribute_prefix` (default `foghorn.`): namespace for secret attributes;
  set to `""` to use bare secret ids as attribute names
- Auth — exactly one mode; configuring both is refused:
  - `client_id` + `client_secret`: client-credentials grant
  - `username` + `password`: resource-owner grant (`client_id` optional, but
    Keycloak's token endpoint requires it for direct grants)
- `verify`: `true`/`false` (default `true`) or a CA bundle path
- `client_cert` / `client_key`: mTLS client certificate/key pair (both or
  neither; both files must exist)
- `timeout`: request timeout in seconds (default `10`)
- When `server.data_root` is set, the CA bundle and mTLS paths must resolve
  under that root (same containment as the `file` backend)

Attribute mapping:

- Each Foghorn secret id ↔ attribute `<attribute_prefix><id>` on the entity.
- Keycloak attribute values are string lists; the first value is used. It is
  either:
  - a JSON object mirroring the catalog entry shape:
    - `tls`: `{"type": "tls", "cert_pem": "...", "key_pem": "...", "ca_pem": "..."}`
      (or the nested `values: {cert, key, ca}` mapping; one attribute can hold
      the cert+key pair and serve both `cert_secret`/`key_secret` refs)
    - `tsig`: `{"type": "tsig", "name": "...", "secret": "...", "algorithm": "..."}`
      (plus allow/block extras)
    - `token`: `{"type": "token", "token": "..."}` (or `value`/`secret`)
    - `credentials`: `{"type": "credentials", "username": "...", "password": "..."}`
    - `dnssec`: `{"type": "dnssec", "zone": "...", "key_type": "ksk|zsk",
      "private_key_pem": "..."}`
    - `gnupg`: meta only (no secret blobs)
  - a plain string, treated as type `token`
- `list()` enumerates every attribute under the prefix, optionally filtered by
  type; malformed attribute values (broken JSON, missing `type`, missing
  material) warn with the attribute name only and are skipped — one bad
  attribute never breaks the backend or an unrelated lookup. Errors and logs
  name keys/entities only, never secret values.

Read-only: `put()` raises `NotImplementedError` — manage secrets in the
Keycloak Admin UI or Admin REST API. The auth principal needs realm roles to
read the target entity (`view-users`/`query-users` for users, `view-clients`
for clients). The Bearer token is cached until expiry and refreshed once on
401; secret records are fetched live per lookup (like the `mysql` backend).

Worked example — store a TLS cert/key pair and an admin token as attributes on
the service user `foghorn-svc` (Admin UI: Users → foghorn-svc → Attributes, or
PUT the user via the Admin API; each attribute value is a list of strings):

| Attribute | First value |
|---|---|
| `foghorn.admin-tls` | `{"type": "tls", "cert_pem": "<cert PEM>", "key_pem": "<key PEM>"}` |
| `foghorn.admin-api` | `change-me-admin-token` (plain string → type `token`) |

Consumer refs (one TLS attribute serves both cert and key refs):

```yaml
server:
  http:
    auth:
      mode: token
      token_secret: { id: keycloak-secrets, key: admin-api }
    cert_secret: { id: keycloak-secrets, key: admin-tls }
    key_secret: { id: keycloak-secrets, key: admin-tls }
```

## Lifecycle

Secrets backends load early at startup (before plugins/listeners), rebuild on
config reload, and close on process teardown. Per-backend `abort_on_failure`
(default true) controls whether init/probe failures abort startup.
