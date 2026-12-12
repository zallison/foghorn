# Secrets backends

Foghorn can load sensitive material from one or more named secrets backends
instead of (or in addition to) inline config values and ad-hoc file paths.

## What belongs here

| Type | Contents |
|---|---|
| `tls` | Certificate / key / CA PEMs |
| `tsig` | TSIG key name + base64 secret + algorithm |
| `token` | Opaque API tokens (admin HTTP, plugins) |
| `dnssec` | Zone KSK/ZSK private key PEMs |
| `gnupg` | Accepted for catalog/meta only (no secret blobs yet) |
| `https` | Reserved (not implemented) |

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
            value_file: ./keys/admin.token
          - id: admin-tls
            type: tls
            cert_file: ./keys/admin.crt
            key_file: ./keys/admin.key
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
        keys_dir: ./keys/dnssec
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
        value_file: ./keys/admin.token
```

Inline material uses a separate backend (`module: inline`); the `file` backend
rejects in-config PEMs/tokens/secrets and only accepts path fields.

## References

Consumers **must** name both:

- a backend selector: `id` and/or `backend` (secrets backend **instance** id)
- a lookup key: `key` (secret identifier **within** that backend)

When `key` is present, `id` names the backend (same role as `backend`).

```yaml
# Combined TLS secret (one entry holding cert + key) under backend local-files
cert_secret: { id: local-files, key: admin-tls }
key_secret:  { id: local-files, key: admin-tls }

# Separate cert/key secrets in the same backend (also valid)
# cert_secret: { id: local-files, key: server1-tls-cert-secret }
# key_secret:  { id: local-files, key: server1-tls-secret }

# Equivalent with explicit backend field
cert_secret: { backend: local-files, key: admin-tls }

server:
  http:
    auth:
      mode: token
      token_secret: { id: local-files, key: admin-api }
```

Bare strings are not accepted for consumer refs.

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

File backends understand the existing `domainkey_<apex>.{ksk,zsk}.key` layout
(and legacy `K<apex>.{ksk,zsk}.key`). Indexed ids default to `<zone>-ksk` /
`<zone>-zsk`.

`generate: yes|maybe` can persist new keys into writable backends.

## Backends

### `file`

Aliases: `file`, `files`, `filesystem`, `local`.

- `entries[]`: catalog of secrets (**path fields only**):
  - token: `value_file` / `token_file` / `secret_file`
  - tsig: `secret_file` (plus `name` / `algorithm` / allow-list extras)
  - tls: `cert_file`/`cert`, `key_file`/`key`, `ca_file`/`ca`
  - dnssec: `key_file` / `private_key_file` (plus `zone` / `key_type`)
- Inline `token` / `secret` / `*_pem` values are rejected; use `module: inline`
- `keys_dir`: index DNSSEC PEMs from disk (`domainkey_<apex>.{ksk,zsk}.key`)
- `root` / `base_dir`: base for relative paths
- Writable `put()` for DNSSEC generate (writes under `keys_dir` when set)

### `inline`

Aliases: `inline`, `config`, `embedded`, `literal`.

- `entries[]`: in-config material only (`token` / `value` / `secret` /
  `cert_pem` / `key_pem` / `ca_pem` / `private_key_pem` / …)
- File path fields (`value_file`, `cert_file`, `keys_dir`, `root`, …) are rejected
- Intended for fixtures and tightly controlled environments; prefer `file` or
  `mysql` in production

### `mysql` / `mariadb`

Aliases: `mysql`, `mariadb`, `mysql_secrets`, `mariadb_secrets`.

- Standard DB connection knobs (`host`, `port`, `user`, `password`, `database`)
  - default database name: `foghorn_secrets`
- `table` (default `secrets`; `namespace` is accepted as an alias for `table`)
- `driver` / `driver_fallback` (same as cache MySQL backend)
- Stores TLS/TSIG/token/DNSSEC rows; supports `put()`
- The row-type column is `type`. Tables that still have a legacy `kind`
  column (without `type`) are refused at startup; rename the column to
  `type` (and any `*_kind_idx` index to `*_type_idx`) before starting.
  If both `kind` and `type` exist, startup warns and uses `type`.

## Lifecycle

Secrets backends load early at startup (before plugins/listeners), rebuild on
config reload, and close on process teardown. Per-backend `abort_on_failure`
(default true) controls whether init/probe failures abort startup.
