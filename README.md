# Foghorn

Foghorn is a pluggable DNS server built for flexibility and performance. On a robust
caching forwarder or recursive resolver foundation, it takes YAML configuration and
modular plugins and turns into an ad-blocker, local hosts service, or kid-safe
filter. Tune it precisely — cache backends, function-cache sizes, rate limiting,
DNSSEC — and observe it through a built-in admin Web UI and API.

[![Python Tests](https://github.com/zallison/foghorn/actions/workflows/pytest.yml/badge.svg)](https://github.com/zallison/foghorn/actions/workflows/pytest.yml) ![Test Coverage](https://img.shields.io/badge/test_coverage-93%25-blue) [![Docker Pulls](https://img.shields.io/docker/pulls/zallison/foghorn)](https://hub.docker.com/r/zallison/foghorn/)  [![PyPI Downloads](https://static.pepy.tech/personalized-badge/foghorn?period=total&units=INTERNATIONAL_SYSTEM&left_color=GRAY&right_color=BLUE&left_text=downloads)](https://pepy.tech/projects/foghorn)  [![BuyMeACoffee](https://raw.githubusercontent.com/pachadotdev/buymeacoffee-badges/main/bmc-blue.svg)](https://www.buymeacoffee.com/foghorndns)

<img src="assets/screenshot-dashboard.png" alt="Foghorn dashboard — dark and light themes, split diagonally" height="360" /> <img src="assets/screenshot-plugins.png" alt="Foghorn plugin overview — dark and light themes, split diagonally" height="360" />
<img src="assets/screenshot-query-log.png" alt="Foghorn query log — dark and light themes, split diagonally" height="360" /> <img src="assets/screenshot-config.png" alt="Foghorn configuration and query pipeline — dark and light themes, split diagonally" height="360" />
<img src="assets/screenshot-dashboard-phone.png" alt="Foghorn dashboard on a phone viewport — dark and light themes, split diagonally" height="360" /> <img src="assets/screenshot-plugins-phone.png" alt="Foghorn plugin overview on a phone viewport — dark and light themes, split diagonally" height="360" />
<img src="assets/screenshot-query-log-phone.png" alt="Foghorn query log on a phone viewport — dark and light themes, split diagonally" height="360" /> <img src="assets/screenshot-config-phone.png" alt="Foghorn configuration and query pipeline on a phone viewport — dark and light themes, split diagonally" height="360" />

## Features

- **UDP / TCP, DoT, and DoH** listeners and upstreams, with DNSSEC validation and
  signing helpers.
- **Plugin pipeline** — nearly everything is a plugin: access control, hosts files,
  blocklists, adblocking, per-domain routing, rate limiting, Docker/Kubernetes/
  Proxmox/UniFi host discovery, mDNS bridging, SSHFP keys, and more.
- **Flexible backends** — cache to memory, SQLite, Redis/Valkey, Memcached,
  MySQL/MariaDB, PostgreSQL, or MongoDB; log stats and query logs to files, SQL,
  InfluxDB, MQTT, or JSON.
- **Admin Web UI and API** — monitor and manage live operations; plugins add their
  own status pages to the dashboard.
- **Hardened by default** — load shedding, connection limits, query-log retention,
  amplification protections, and startup warnings on risky settings.
- **Highly configurable** — variables for multi-environment configs, secrets
  backends, and tunable internal caches down to individual decorated functions.

## Quick start

### Install

From PyPI (recommended for most users):

```bash
pip install foghorn
```

From source (to track development or hack on plugins):

```bash
git clone https://github.com/zallison/foghorn.git
cd foghorn
pip install -e .
```

Prebuilt Docker images (amd64 and armhf) are on Docker Hub at
<https://hub.docker.com/r/zallison/foghorn>:

```bash
docker run --name foghorn -v ./config/:/foghorn/config/ \
  -p 53:53/udp -p 53:53/tcp -p 5380:5380 --privileged zallison/foghorn:latest
```

### Minimal config

Listen on all interfaces for UDP/TCP, cache in memory, and forward to a public DoT
resolver:

```yaml
# config/config.yaml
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
  cache:
	module: memory

upstreams:
  strategy: failover
  endpoints:
	- host: 1.1.1.1
	  port: 853
	  transport: dot
	  tls:
		server_name: cloudflare-dns.com
		verify: true

plugins: []
```

Start it:

```bash
foghorn --config config/config.yaml
```

From here you layer in plugins for adblocking, hosts files, per-user allowlists, and
more — see the [plugin cookbook](docs/plugin-cookbook.md).

### Admin UI and tokens

The admin Web UI and `/api/v1/*` API are gated behind `server.http` flags
(`enable_api`, `enable_admin`, `enable_schema`, `enable_docs`) and token or basic
auth. The built-in UI is token-oriented: Foghorn writes the admin token to an
owner-only file, and `foghorn token` prints it when invoked by the owning uid. See
the [API docs](docs/API.md).

### Minimal / headless installs

Foghorn runs as a small UDP/TCP DNS server with lightweight plugins (for example
`hosts`) without DNSSEC validation, DoH, or the admin UI. Some features need
optional packages, and Foghorn exits with a clear error if one is enabled but
missing:

- **DNSSEC local validation** (`server.dnssec.mode: validate` with
  `validation: local|local_extended`) requires **dnspython** and **cryptography**.
- **Admin HTTP UI** (`server.http`) and the **DoH listener** require **fastapi**
  (DoH also uses **uvicorn**).
- **Plugins** with missing dependencies are skipped by default at startup. To make a
  plugin's import failure fatal, set `abort_on_failure: true` in its `config` block.
  Security-critical plugins (access control, DNS-rebinding protection, rate
  limiting) fail closed by default. Set `FOGHORN_STRICT_PLUGIN_DISCOVERY=1` to make
  plugin *discovery* strict as well.

## How it works

Queries flow through a pipeline of plugins. A plugin can appear multiple times with
different configurations; plugins run in priority order and the first to produce a
final answer short-circuits the pipeline.

```text
client --> UDP/TCP/DoT/DoH listener
	  --> DNS cache (optional)
	  --> plugins (pre_resolve chain)
	  --> [upstream DNS or recursive resolving]
	  --> plugins (post_resolve chain)
	  --> response or deny
```

If no pre_resolve plugin responds, the configured resolver (forwarder or recursive)
runs. A pre_resolve `override` sends the generated response immediately and skips
post_resolve; a post_resolve `override` short-circuits later post_resolve plugins.

## Configuration in 60 seconds

Top-level keys (the schema is strict — unknown keys are rejected):

| Key         | Purpose                                                                       |
|-------------|-------------------------------------------------------------------------------|
| `vars`      | Variables interpolated into the rest of the file (legacy alias: `variables`). |
| `server`    | Listeners, DNSSEC, resolver, cache, admin HTTP, AXFR, limits.                 |
| `upstreams` | How outbound DNS queries are sent.                                            |
| `logging`   | Python logger and persistent stats/query-log backends.                        |
| `stats`     | Statistics behavior and query-log persistence selection.                      |
| `secrets`   | Named secrets backends referenced by `*_secret` fields.                       |
| `plugins`   | Ordered plugin instances that wrap each query.                                |

The full reference — every `server`, `upstreams`, `logging`, `stats`, and `plugins`
key, plus listeners, variables, TLS helpers, and hardening — is in
[docs/configuration.md](docs/configuration.md). The machine-readable schema is
`assets/config-schema.json` (`make schema` regenerates it), and
[`example_configs/`](example_configs/README.md) holds schema-validated, ready-to-run
examples.

## Plugins

Each plugin entry sets a `type` (alias), optional `id`, `hooks` priorities, and a
`config` block. The catalog below is a starting point; the
[plugin cookbook](docs/plugin-cookbook.md) has minimal configs for every plugin.

| Plugin           | `type` (aliases)              | What it does                                    | Docs                                             |
|------------------|-------------------------------|-------------------------------------------------|--------------------------------------------------|
| Access control   | `acl`, `access_control`       | IP allow/deny at the edge                       | [docs](docs/plugins/resolve/access_control.md)   |
| Hosts files      | `hosts`, `etc_hosts`          | hosts-file A/AAAA records                       | [docs](docs/plugins/resolve/etc_hosts.md)        |
| List downloader  | `lists`, `file_downloader`    | fetch blocklists/allowlists on a schedule       | [docs](docs/plugins/resolve/file_downloader.md)  |
| Domain filter    | `filter`                      | adblock / kid-safe domain+IP filtering          | [docs](docs/plugins/resolve/filter.md)           |
| Zone records     | `zone`, `zone_records`        | inline/file/BIND records, AXFR/IXFR, DNS UPDATE | [docs](docs/plugins/resolve/zone_records.md)     |
| Upstream router  | `router`, `upstream_router`   | per-domain upstream routing                     | [docs](docs/plugins/resolve/upstream_router.md)  |
| DNS rebinding    | `dns_rebinding`               | block private answers to non-allowlisted names  | [docs](docs/plugins/resolve/dns_rebinding.md)    |
| Rate limiting    | `rate`, `rate_limit`          | adaptive per-client/domain limiting             | [docs](docs/plugins/resolve/rate_limit.md)       |
| Docker hosts     | `docker`, `docker_hosts`      | container names as DNS answers                  | [docs](docs/plugins/resolve/docker_hosts.md)     |
| Kubernetes hosts | `k8s`, `kubernetes_hosts`     | pod/service names                               | [docs](docs/plugins/resolve/kubernetes_hosts.md) |
| Proxmox hosts    | `proxmox`, `proxmox_hosts`    | VM/LXC names                                    | [docs](docs/plugins/resolve/proxmox_hosts.md)    |
| UniFi hosts      | `unifi`, `unifi_hosts`        | client/device names                             | [docs](docs/plugins/resolve/unifi_hosts.md)      |
| mDNS bridge      | `mdns`, `bonjour`, `zeroconf` | mDNS / DNS-SD into DNS                          | [docs](docs/plugins/resolve/mdns_bridge.md)      |
| SSH keys         | `ssh_keys`                    | SSHFP records from host keys                    | [docs](docs/plugins/resolve/ssh_keys.md)         |
| Flaky simulator  | `flaky`, `flaky_server`       | inject errors/timeouts for testing              | [docs](docs/plugins/resolve/flaky_server.md)     |
| Echo             | `echo`                        | query-debug helper                              | [docs](docs/plugins/resolve/echo.md)             |

Reference *example* plugins (`prefetch`, `greylist_example`, `new_domain`,
`file_over_dns`, `finger`, `examples`) live under `foghorn.plugins.resolve.examples`
and must be moved into `foghorn.plugins.resolve` before use — see the
[plugin cookbook](docs/plugin-cookbook.md#example-plugins).

## Sample configurations

A home LAN with adblocking for everyone and a strict allowlist for the kids subnet,
routing `corp` names elsewhere:

```yaml
vars:
  KIDS: 192.168.2.0/24

server:
  listen:
	udp:
	  enabled: true
	  host: 0.0.0.0
	  port: 53
  cache:
	module: sqlite
	config:
	  db_path: ./config/var/dns_cache.db

upstreams:
  strategy: round_robin
  endpoints:
	- host: 9.9.9.9
	  port: 53
	  transport: udp

plugins:
  - type: lists
	id: blocklists
	hooks:
	  setup:
		priority: 20
	config:
	  download_path: ./config/var/lists
	  interval_days: 1
	  urls:
		- https://example.com/ads.txt

  - type: filter
	id: adblock
	hooks:
	  pre_resolve:
		priority: 40
	config:
	  default: allow
	  blocked_domains_files:
		- ./config/var/lists/ads.txt

  - type: filter
	id: kids
	hooks:
	  pre_resolve:
		priority: 50
	config:
	  targets: ${KIDS}
	  default: deny
	  allowed_domains:
		- homework.example.org
	  deny_response: ip
	  deny_response_ip4: 0.0.0.0
```

More scenario profiles (workstation, home LAN, small business, enterprise) are in
[docs/sample-configs.md](docs/sample-configs.md), and ready-to-run files for every
feature are in [`example_configs/`](example_configs/README.md).

## Security hardening

When deploying on exposed interfaces: enable a rate-limit plugin (or set
`server.require_rate_limit: true` to abort startup without one), consider
`server.features.refuse_any: true`, configure query-log retention
(`logging.query_log_retention`), and rely on the built-in load shedding, connection
limits, and UDP response ceiling. Foghorn warns at startup on risky defaults such as
exposed listeners without rate limiting, non-loopback DoH without TLS, and
persistence without retention. Details and a tuned example are in
[docs/configuration.md](docs/configuration.md#security-hardening).

## Development

```bash
make env-dev                 # create ./venv and install dev dependencies
source ./venv/bin/activate
make test                    # pytest with coverage
make schema                  # regenerate assets/config-schema.json
make ui-bundle               # build the admin UI JS bundle
```

See [CONTRIBUTING.md](CONTRIBUTING.md), the [developer notes](docs/README-DEV.md),
and [Makefile targets](docs/MAKEFILE.md).

## Documentation

- [Configuration reference](docs/configuration.md) — every key, listeners, variables,
  TLS helpers, hardening.
- [Plugin cookbook](docs/plugin-cookbook.md) — every plugin with minimal configs.
- [Sample configurations](docs/sample-configs.md) — workstation / LAN / SMB /
  enterprise profiles.
- [Example configurations](example_configs/README.md) — schema-validated, ready to run.
- [API](docs/API.md) · [RFCs](docs/RFCs.md) · [Query-log hardening](docs/query-log-hardening.md)
- [Secrets backends](docs/plugins/secrets.md) · [Cache backends](docs/plugins/cache.md)
- [SSH host keys](docs/openssh-key-records.md) · [DANE/TLSA](docs/dane-tlsa-records.md)
- [OpenSSL make targets](docs/open-ssl-make-easy.md) · [Pi-hole replacement](docs/PiholeConfig.md)

## Thanks

Thanks to **Fiona** Weatherwax, the **dnslib** and **dnspython** teams, and the wider
**Python** community — and the teams behind **FastAPI**, **Pydantic**, **Black**,
**Ruff**, and **pytest** — whose shoulders this stands on. Foghorn's docs, tests, and
commit hygiene are also kept current by AI "junior developers" (local and remote
models, some via warp.dev), along with the HTML/JS work.

## Stargazers over time

[![Stargazers over time](https://starchart.cc/zallison/foghorn.svg?variant=adaptive)](https://starchart.cc/zallison/foghorn)

---

SPDX-License-Identifier: GPL-3.0-or-later
