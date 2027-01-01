# UnifiHosts resolve plugin

## Overview

The `unifi_hosts` resolve plugin polls the **official UniFi Network Integration
API** and publishes connected clients and adopted devices as DNS names. It uses
`X-API-KEY` authentication only (no legacy cookie/CSRF controller API).

It can:

- answer A/AAAA for client and device names (optional suffix),
- answer PTR for reverse mappings built from published IPs,
- optionally publish TXT inventory under `_clients.<suffix>`,
  `_devices.<suffix>`, and `_sites.<suffix>` when `discovery` is enabled.

Inventory sources (both on by default):

1. `GET /v1/sites/{siteId}/clients` — **connected** clients only
2. `GET /v1/sites/{siteId}/devices` — adopted UniFi devices

Base URLs:

- Local console: `https://{host}/proxy/network/integration/v1/...`
- Site Manager connector:
  `https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/network/integration/v1/...`

Foghorn accepts a bare console origin (`https://udm.lan`) and appends the
integration path automatically.

Loopback and link-local addresses are dropped. Optional filters further
restrict which addresses are published:

- `include_cidrs` — when non-empty, only addresses in these networks
- `exclude_cidrs` — drop addresses in these networks
- `address_limit` — max addresses per family after filtering (`0` = unlimited)

## Basic configuration

```yaml
plugins:
  - id: unifi-lan
    type: unifi_hosts
    hooks:
      pre_resolve: 40
    config:
      targets:
        ips: [0.0.0.0/0]
      suffix: unifi.${DOMAIN}
      ttl: 60
      reload_interval_second: 120
      include_clients: true
      include_devices: true
      publish_mac: false
      strip_mac_suffix: true
      endpoints:
        # One healthy console is enough; extras are failover only.
        - id: udm
          url: https://192.168.1.1
          api_key: "${UNIFI_API_KEY}"
          # Default: certificates verify against the connect host. Local
          # consoles often use a self-signed cert — either disable checking
          # or pin the console CA (standard nested TLS block, same keys as
          # the MySQL/PostgreSQL backends):
          # tls:
          #   verify: false
          # tls:
          #   verify: true
          #   ca_file: keys/unifi-ca.pem
          #   # tls_name: unifi.lan  # verify cert against this name (SNI)
```

Multiple endpoints are **failover** only. Foghorn talks to the first healthy
console each reload. For independent consoles you want merged in DNS, configure
**separate plugin instances** (separate keys/sites).

## Options

### Plugin-specific

- `endpoints: list` (strictly typed: unknown endpoint keys fail at config
  load, not silently ignored)
  - `id` (optional): Short label preferred in logs and admin UI
  - `url` (required): Console origin or full integration base URL
  - `api_key` (required): Integration / Site Manager API key (string or secret
    ref); `token` / `token_secret` are accepted aliases
  - `console_id` (optional): When `url` is `https://api.ui.com`, builds the
    connector path for that console
  - `tls` (optional): nested standard TLS block — `verify`, `ca_file`,
    `cert_file`, `key_file`, `verify_identity`, `tls_name` (same shape as the
    MySQL/PostgreSQL backend blocks); the only TLS mechanism, enforced by a
    strict typed model — unknown keys inside the block fail at config load.
    When unset, certificates verify against the connect host. Paths are
    resolved and PEM-checked at startup, so bad TLS material fails closed.
    `verify_identity` defaults to the value of `verify`; the HTTP client
    verifies the certificate and its hostname in one step, so contradictory
    combinations are ignored with a warning. `tls_name` is the hostname the
    certificate is verified against (sent as SNI) instead of the connect host
    — honored only when `verify_identity` is true. `cert_file`/`key_file` are
    passed as mTLS client certificates. `allow_insecure` is not part of this
    block; `verify: false` is the explicit insecure opt-in. The legacy flat
    knobs (`verify_tls`, `tls_verify`, `tls_ca`, `ca_cert`, `tls_server_name`,
    `tls_name`, `server_name`) are removed: an endpoint carrying any of them
    fails startup with a clear error.
  - `use_ipv4` / `use_ipv6`: Answer with these host IPs for all names from the endpoint
  - `ttl`, `suffix`, `reload_interval_second`: Per-endpoint overrides
  - `site_ids`: Optional per-endpoint site UUID allowlist
- `ttl` (default 60)
- `reload_interval_second` (default 120; `0` disables the poller after initial load)
- `include_clients` / `include_devices` (default true)
- `include_kinds` / `exclude_kinds` (default `[]`): kind filters for `client`/
  `device` rows. `exclude_kinds` wins; when `include_kinds` is non-empty only
  those kinds pass, otherwise the `include_clients`/`include_devices` shortcuts
  decide.
- `include_types` (default `[]` = all): client type allowlist
  (`wired`, `wireless`, `vpn`, …; case-insensitive)
- `exclude_types` (default `[]`): client type denylist, checked before
  `include_types`.
- `device_states` (default `["ONLINE"]`)
- `include_states` / `exclude_states`: state filters (upper-cased).
  `include_states` wins over the legacy `device_states` when set;
  `exclude_states` wins; when the include list is non-empty only matching states
  pass and rows without a state are dropped. Clients without a state are always
  allowed.
- `site_ids` / `site_names`: Plugin-level site filters after `GET /v1/sites`
- `exclude_site_ids` / `exclude_site_names`: sites dropped regardless of the
  `site_ids`/`site_names` allowlists (site UUID / lower-cased site name).
- `include_names` / `exclude_names`: glob patterns (case-insensitive `fnmatch`)
  matched against the DHCP/display name; `exclude_names` wins.
- `include_macs` / `exclude_macs`: MAC filters, separator-insensitive
  (normalized); `exclude_macs` wins. Rows with no MAC pass unless `include_macs`
  is set.
- `include_networks` / `exclude_networks`: network id or name filters
  (case-insensitive exact match or `fnmatch` glob). Rows without network
  identity fail closed against `include_networks`; exclude-only filters still
  allow unknown rows.
- `include_vlans` / `exclude_vlans`: VLAN id filters (string or int,
  normalized); same fail-closed include behavior as `include_networks`.
- `filter`: Optional server-side Integration filter DSL string
- `publish_mac` (default false): also publish `host-<12 hex mac>` aliases
- `strip_mac_suffix` (default true): drop trailing full/partial MAC tails from
  UniFi names before publish (e.g. `Ryan's Laptop 00:FF` → `ryan-s-laptop`).
  Set false to keep the MAC tail in the DNS label.
- `include_cidrs` / `exclude_cidrs` / `address_limit`
- `discovery` / `expose_txt_in_additional` (default false)
- `suffix`: DNS suffix, e.g. `unifi.example` → `laptop.unifi.example`

### Behaviour notes

- Names come from the UniFi `name` field after optional MAC-tail strip
  (`strip_mac_suffix`, default on) and aggressive sanitize (spaces and
  punctuation → hyphens; underscores → hyphens). Invalid names are skipped
  unless `publish_mac` provides a usable alias.
- When `suffix` is set, only suffixed names are published (same as DockerHosts /
  ProxmoxHosts).
- `targets.domains` scopes **forward** names (A/AAAA/TXT). Reverse PTR owners
  (`in-addr.arpa` / `ip6.arpa`) never match a forward suffix such as
  `dhcp.example`; Foghorn still answers PTR from the reverse map when the IP
  was published (listener/client IP filters still apply).
- Official client list is **connected only**; offline fixed-IP hosts do not
  appear.
- Integration overview objects expose a single `ipAddress` field; A vs AAAA is
  chosen by parsing that value.
- Endpoint / empty-map failures use sticky logging (warn once, hourly reminder,
  info on recovery). Failed reloads keep the previous maps.

## Creating API keys (scoped / least privilege)

### Important limitation

Ubiquiti’s **local Network Integration** key is still coarse:

- Created under the console Integrations UI
- Inherits the **creating account’s** effective rights
- There is **no first-class “read-only clients only” scope** on many Network
  builds; a community “View Only after mint” workaround is version-sensitive
- **Site Manager (cloud) keys** can select application **Network** and
  optionally **specific sites** — that is the closest official scoped key

Prefer **local** console keys when Foghorn is on-LAN (clients are exposed
there). Cloud connector is optional for multi-site estates.

**Do not mix key types:** a local Integrations key will not work on
`api.ui.com`, and a Site Manager key will not work as a local console key.

### Local console key (recommended for clients + devices)

Prereq: UniFi OS console with Network Application supporting Integrations /
Integration API (API-key auth from Network **9.0.114+**; inventory endpoints
need a recent Network 9/10/11).

1. Open the **local** console UI (`https://<console-ip>`), not only
   unifi.ui.com, if you need a local-only key.
2. Sign in as a **dedicated** local admin used only for automation (do not mint
   from your super-admin daily driver if you can avoid it).
3. Go to **Settings → Control Plane → Integrations** (wording may be
   **Settings → Integrations** on some builds).
4. **Create API Key** → name e.g. `foghorn-dns` → optional description →
   expiration as policy allows → **Create**.
5. **Copy the key once**; store in env/secret backend (`UNIFI_API_KEY`). It will
   not be shown again.
6. Least privilege (best-effort today):
   - Create admin `foghorn` with the minimum role that can open Integrations and
     read Network inventory.
   - Mint the key **while signed in as that account**.
   - If your Network build supports it, drop the account to **View Only**
     afterward and **verify writes return 403** while GETs still work
     (community workaround; re-test after upgrades).
   - If View Only cannot mint keys on your version, keep a dedicated full admin
     that is local-only, unused for humans, and rotate keys aggressively.
7. Verify:

```bash
# info
curl -sS ${CURL_K:--k} -H "X-API-KEY: $UNIFI_API_KEY" \
  "https://$UNIFI_HOST/proxy/network/integration/v1/info"

# sites
curl -sS ${CURL_K:--k} -H "X-API-KEY: $UNIFI_API_KEY" \
  "https://$UNIFI_HOST/proxy/network/integration/v1/sites" | jq .

# clients (replace SITE_UUID)
curl -sS ${CURL_K:--k} -H "X-API-KEY: $UNIFI_API_KEY" \
  "https://$UNIFI_HOST/proxy/network/integration/v1/sites/$SITE_ID/clients?limit=200" \
  | jq '.totalCount,.data[0]'
```

TLS: local consoles often use a self-signed cert → either `tls.verify: false`
(sticky insecure notice) or export/trust the console CA via `tls.ca_file` +
`tls.tls_name`. The nested standard `tls:` block (`verify`, `ca_file`,
`cert_file`, `key_file`, `verify_identity`, `tls_name`) uses the
MySQL/PostgreSQL-backend key shape and is the only TLS mechanism; see Options
above. When a console is reached under a different name than its certificate
presents (or several consoles share one SAN), set `tls_name` to the verified
hostname.

### Site Manager / cloud connector key (application + site scope)

Use when Foghorn cannot reach the console on LAN, or you manage many consoles
via a UI account.

1. Sign in at https://unifi.ui.com (Site Manager).
2. **Settings → API Keys** (or account API keys UI for your fabric/org).
3. **Create New API Key**:
   - Name: `foghorn-dns`
   - Enable **UniFi Applications** / Network access as presented
   - Under **Applications**, select **Network** only (do not grant
     Protect/Access/etc. unless needed)
   - Under **Sites**, select **specific sites** Foghorn should see (avoid “All”
     when possible)
   - Set expiration
4. Copy secret once → `UNIFI_SM_API_KEY`.
5. Note each console’s **console id** from Site Manager.
6. Endpoint shape in Foghorn:

```yaml
endpoints:
  - id: cloud-udm
    url: https://api.ui.com
    console_id: YOUR_CONSOLE_ID
    api_key: "${UNIFI_SM_API_KEY}"
    # tls:
    #   verify: true
```

Or set the full connector URL:

```yaml
url: https://api.ui.com/v1/connector/consoles/YOUR_CONSOLE_ID/proxy/network/integration
api_key: "${UNIFI_SM_API_KEY}"
```

7. Verify with the same `/v1/info` and `/v1/sites` paths under that connector
   base.

### What Foghorn requires from the key

Read-only GETs only:

- `GET /v1/info` (health; optional if sites work)
- `GET /v1/sites`
- `GET /v1/sites/{id}/clients` (if `include_clients`)
- `GET /v1/sites/{id}/devices` (if `include_devices`)

No client actions, adopt/unadopt, or network mutations.

### Operator security checklist

- Dedicated automation identity; rotate on compromise or admin departure
- Env/secret plugin refs — never commit raw keys
- Prefer `tls.ca_file` over `tls.verify: false` on local consoles
- Keep `discovery` / `expose_txt_in_additional` off on untrusted resolvers
  (hostname/MAC leakage)
- Separate Foghorn plugin instances per security domain if one key must not see
  another site’s clients

## Admin UI

UnifiHosts exposes a snapshot at `/api/v1/plugins/{name}/unifi_hosts` with host
name, kind (client/device), addresses, MAC, type/state, and site.
