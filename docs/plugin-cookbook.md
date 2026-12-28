# Foghorn Plugin Cookbook

Plugins wrap each DNS query. A plugin can appear multiple times in the `plugins`
list with different configurations, and plugins execute in priority order (set via
`hooks`, see [configuration](configuration.md)). The first plugin to produce a final
answer short-circuits the pipeline.

`type` must be a known alias. Aliases are normalized (lowercased, `-` becomes `_`),
so `docker-hosts` and `docker_hosts` are equivalent. Plugin-specific `config` is
validated by each plugin's own model at load time, so check the per-plugin docs for
exact keys. Ready-to-run examples live under
[`example_configs/`](../example_configs/README.md).

## Plugin catalog

| Type | Also known as | What it does | Docs |
| --- | --- | --- | --- |
| `access_control` | `acl` | IP-based allow/deny control at the edge | [access_control](plugins/resolve/access_control.md) |
| `etc_hosts` | `hosts`, `etchosts`, `hostfile`, `/etc/hosts` | Serve hosts-file-style A/AAAA records | [etc_hosts](plugins/resolve/etc_hosts.md) |
| `file_downloader` | `lists` | Download blocklists/allowlists on a schedule | [file_downloader](plugins/resolve/file_downloader.md) |
| `filter` | `allow`, `block` | Domain/IP/pattern filter for adblocking and kid-safe DNS | [filter](plugins/resolve/filter.md) |
| `zone_records` | `zone`, `records`, `custom` | Inline/file/BIND zone records; AXFR/IXFR; DNS UPDATE | [zone_records](plugins/resolve/zone_records.md), [zone_update](plugins/resolve/zone_update.md) |
| `upstream_router` | `router`, `upstream` | Route queries to different upstreams by name | [upstream_router](plugins/resolve/upstream_router.md) |
| `dns_rebinding` | `no_rebinding`, `rebinding` | Block private answers for non-allowlisted names | [dns_rebinding](plugins/resolve/dns_rebinding.md) |
| `rate_limit` | `rate`, `ratelimit` | Adaptive per-client / per-domain rate limiting | [rate_limit](plugins/resolve/rate_limit.md) |
| `docker_hosts` | `docker` | Expose Docker container names as DNS answers | [docker_hosts](plugins/resolve/docker_hosts.md) |
| `kubernetes_hosts` | `k8s`, `k8s_hosts` | Expose Kubernetes pod/service names | [kubernetes_hosts](plugins/resolve/kubernetes_hosts.md) |
| `proxmox_hosts` | `proxmox`, `pve` | Expose Proxmox VM/LXC names | [proxmox_hosts](plugins/resolve/proxmox_hosts.md) |
| `unifi_hosts` | `unifi`, `ubiquiti` | Expose UniFi client/device names | [unifi_hosts](plugins/resolve/unifi_hosts.md) |
| `mdns` | `mdns_bridge`, `bonjour`, `dns_sd`, `dnssd`, `zeroconf` | Bridge mDNS / DNS-SD services into DNS | [mdns_bridge](plugins/resolve/mdns_bridge.md) |
| `ssh_keys` | — | Serve SSHFP records from local SSH host keys | [ssh_keys](plugins/resolve/ssh_keys.md) |
| `flaky_server` | `flaky`, `buggy` | Inject DNS errors/timeouts for testing | [flaky_server](plugins/resolve/flaky_server.md) |
| `echo` | — | Echo/query-debug helper plugin | [echo](plugins/resolve/echo.md) |

Example plugins (reference implementations, see below): `dns_prefetch` (`prefetch`),
`examples`, `greylist_example`, `new_domain_filter` (`new_domain`, `ndf`),
`file_over_dns`, `finger`.

Some plugins ship with configuration *profiles* (preset bundles) stored as YAML in
`src/foghorn/plugins/resolve/*_profiles.yaml` (for example `rate_limit_profiles.yaml`).
Set `config.profile: <name>` to merge a preset; explicit config keys still override it.

## Core plugins

### Access control (`acl`)

IP-based allow/deny control at the edge.

```yaml
plugins:
  - type: acl
    config:
      default: allow          # allow | deny
      allow:
        - 192.168.1.1
        - 10.0.0.0/8
      deny:
        - 192.168.0.0/16
        - 172.16.0.0/12
```

### Hosts files (`etc_hosts` / `hosts`)

Serve additional records from one or more hosts-style files. Ideal for small,
simple setups.

```yaml
plugins:
  - type: hosts
    config:
      file_paths:
        - /etc/hosts
        - ./config/hosts.local
      ttl: 300
      watchdog_enabled: true  # null | true | false
```

### List downloader (`file_downloader` / `lists`)

Fetches remote blocklists/allowlists on a schedule and stores them as files for
other plugins. Set up early so downstream plugins find their files.

```yaml
plugins:
  - type: lists
    hooks:
      setup:
        priority: 10
    config:
      download_path: ./config/var/lists
      interval_days: 1
      hash_filenames: true    # hash the URL to disambiguate same-named files
      urls:
        - https://example.com/ads.txt
        - https://example.com/hosts.txt
```

### Domain filter / adblock (`filter`)

Flexible domain/IP/pattern filter used to build adblockers and kid-safe DNS. Can
return an IP, `REFUSED`, `SERVFAIL`, `NXDOMAIN`, an empty NOERROR, or silently drop.

```yaml
plugins:
  - type: filter
    hooks:
      priority: 25            # applies to pre_resolve + post_resolve + setup
    config:
      default: allow          # deny | allow
      targets:
        - 10.0.1.0/24         # kids subnet
      ttl: 300
      deny_response: ip       # nxdomain | refused | servfail | ip | noerror_empty
      deny_response_ip4: 0.0.0.0
      # Post-resolve IP filtering (answer inspection)
      blocked_ips:
        - ip: 203.0.113.10
          action: replace
          replace_with: 0.0.0.0
        - ip: 203.0.113.0/24
          action: remove
        - ip: 198.51.100.42
          action: deny
      blocked_domains_files:
        - ./config/var/lists/*.txt
      allowed_domains:
        - homework.example.org
      blocked_domains:
        - how-to-cheat.org
```

### Zone records (`zone_records` / `zone`)

Custom DNS answers without maintaining a full RFC-1035 zone. Records come from
inline `records` (pipe-delimited `<domain>|<qtype>|<ttl>|<value>`), `file_paths`
(same format), or `bind_paths` (BIND zonefiles parsed via dnslib, supporting
`$ORIGIN`, `$TTL`, and normal RR syntax). All sources merge per `(name, qtype)`.

An SOA record at a name marks an authoritative zone apex: inside such a zone the
plugin behaves like an authoritative server (correct NXDOMAIN/NODATA and ANY
semantics with SOA in authority), and Foghorn answers AXFR/IXFR for that zone
(using the same ZoneRecords data). DNS UPDATE (RFC 2136) is configured under
`dns_update` — see [zone_update](plugins/resolve/zone_update.md) and
`example_configs/plugin_zone_update.yaml`.

```yaml
plugins:
  - type: zone
    config:
      file_paths:
        - ./config/zones.d/internal.records
      bind_paths:
        - ./config/zones.d/internal.zone
      records:
        - 'printer.lan|A|300|192.168.1.50'
        - 'files.lan|AAAA|300|2001:db8::50'
      load_mode: replace      # replace | merge | first
      merge_policy: add       # add | overwrite
      ttl: 300
```

Notes:

- Set `server.data_root` to contain `file_paths`/`bind_paths` under it (fail
  closed on escapes); paths with explicit `..` segments are rejected. With
  `data_root` unset, any readable path can be used.
- `nxdomain_zones`: zone suffixes where unknown names return NXDOMAIN/NODATA
  instead of falling through to upstream.
- Bounds: `max_file_size_bytes`, `max_records`, `max_record_value_length`,
  `auto_ptr_enabled` / `max_auto_ptr_records`, `soa_synthesis_enabled`.
- Wildcard note: a leading `*` label matches **one or more** labels (differs from
  RFC 4592) — `*.example.org` matches both `a.example.org` and `a.b.example.org`.
- Keep authoritative zone apex counts under ~1,000 per instance unless benchmarked.

### Upstream router (`upstream_router` / `router`)

Send different domains to different upstreams (for example forward `.corp` to a VPN
resolver).

```yaml
plugins:
  - type: router
    config:
      routes:
        - domain: internal.example
          upstreams:
            - host: 10.0.0.53
              port: 53
        - suffix: corp.
          upstreams:
            - host: 192.168.1.1
              port: 53
```

### DNS rebinding protection (`dns_rebinding`)

Blocks post-resolve answers when a non-allowlisted queried name resolves to private
address space.

```yaml
plugins:
  - type: dns_rebinding
    hooks:
      post_resolve:
        priority: 40
    config:
      allowlist_mode: suffix  # suffix | exact
      allowlist_domains:
        - printer.example.com
        - lan.example.com
      private_cidrs:
        - 10.0.0.0/8
        - 172.16.0.0/12
        - 192.168.0.0/16
        - 127.0.0.0/8
        - 169.254.0.0/16
        - ::1/128
        - fc00::/7
        - fe80::/10
```

### Rate limiting (`rate_limit` / `rate`)

Adaptive rate limiting per client or per `(client, domain)`. Listener/transport
protections (UDP inflight shedding, TCP/DoT connection limits) can trigger before
plugin hooks run, so under heavy load some traffic may be dropped before `rate`
evaluates it.

```yaml
plugins:
  - type: rate
    config:
      mode: per_client        # per_client | per_client_domain | per_domain
      window_seconds: 10
      warmup_windows: 6
      burst_factor: 3.0
      burst_windows: 6
      stats_log_interval_seconds: 900
      min_enforce_rps: 50.0
      deny_response: nxdomain # nxdomain | refused | servfail | noerror_empty | ip
      deny_response_ip4: 0.0.0.0
      db_path: ./config/var/dbs/rate_limit.db
```

### Docker hosts (`docker_hosts` / `docker`)

Expose Docker container names as DNS answers.

```yaml
plugins:
  - type: docker
    config:
      endpoints:
        - url: unix:///var/run/docker.sock
        - url: tcp://my.server.lan:2375
      ttl: 60
      health: ['healthy', 'running']
      discovery: true         # false | true
```

### mDNS / Bonjour bridge (`mdns`)

Expose mDNS / DNS-SD services as normal DNS records, with admin UI observability.

> For mDNS / DNS-SD / Bonjour / Zeroconf / Avahi you must be on the same L2 network
> to receive (in Docker you may need `--net=host` or `--net=macvlan`).

```yaml
plugins:
  - type: mdns
    config:
      domain: '.'
      ttl: 120
      include_ipv4: true
      include_ipv6: true
      network_enabled: true
```

### Flaky upstream simulator (`flaky_server` / `flaky`)

Inject DNS errors and timeouts for testing client behaviour. Seedable for testing;
supports on-the-wire fuzzing.

```yaml
plugins:
  - type: flaky
    id: dev-servfail-5-A-AAAA
    config:
      servfail_percent: 5
      nxdomain_percent: 0
      timeout_percent: 0
      truncate_percent: 0
      noerror_empty_percent: 0
      apply_to_qtypes: ['A', 'AAAA']
```

### SSH keys (`ssh_keys`)

Serve SSHFP records from local SSH host keys, with DNSSEC integration. See
[ssh_keys](plugins/resolve/ssh_keys.md) and
[SSH host keys](openssh-key-records.md).

### Echo (`echo`)

A query-debug helper plugin. See [echo](plugins/resolve/echo.md) and
`example_configs/plugins/echo.yaml`.

## Dynamic infrastructure hosts

These plugins publish names from live infrastructure. Each has a dedicated doc and
a schema-validated example under `example_configs/`:

- **Kubernetes hosts** (`kubernetes_hosts`, `k8s`, `k8s_hosts`) — expose pod/service
  names. Docs: [kubernetes_hosts](plugins/resolve/kubernetes_hosts.md), example:
  `example_configs/plugin_kubernetes_hosts.yaml`.
- **Proxmox hosts** (`proxmox_hosts`, `proxmox`, `pve`) — expose VM/LXC names. Docs:
  [proxmox_hosts](plugins/resolve/proxmox_hosts.md), example:
  `example_configs/plugin_proxmox_hosts.yaml`.
- **UniFi hosts** (`unifi_hosts`, `unifi`, `ubiquiti`) — expose UniFi client/device
  names (with `strip_mac_suffix` to clean device labels). Docs:
  [unifi_hosts](plugins/resolve/unifi_hosts.md), example:
  `example_configs/plugin_unifi_hosts.yaml`.

## Example plugins

Some resolver plugins ship as **examples only** under
`foghorn.plugins.resolve.examples`. They are discovered and usable exactly like any
other plugin: you can reference their `type` aliases directly in a config. They are,
however, intended as reference implementations. Read the code end-to-end and prefer
writing your own plugin for production use.

### DNS prefetch (`dns_prefetch` / `prefetch`)

Prefetches the most popular names from statistics to keep the cache warm.

```yaml
plugins:
  - type: prefetch
    config:
      interval_seconds: 60
      prefetch_top_n: 100
      max_consecutive_misses: 5
      qtypes: ['A', 'AAAA']
```

### Example rewrites (`examples`)

A playground plugin that can rewrite responses or demonstrate behaviours.

```yaml
plugins:
  - type: examples
    config:
      base_labels: 2
      max_subdomains: 5
      apply_to_qtypes: ['A']
```

### Greylist new names (`greylist_example`)

Introduces a delay window before new names are allowed. The origin of the project —
started as a greylist for security researchers working on phishing protection.

```yaml
plugins:
  - type: greylist_example
    config:
      db_path: ./config/var/greylist.db
      cache_ttl_seconds: 300
      duration_hours: 24
```

### New-domain WHOIS filter (`new_domain_filter` / `new_domain` / `ndf`)

Blocks domains that appear too new according to WHOIS data.

```yaml
plugins:
  - type: new_domain
    config:
      threshold_days: 7
      whois_db_path: ./config/var/whois_cache.db
      whois_cache_ttl_seconds: 3600
```

### File over DNS (`file_over_dns`)

Serves byte ranges from configured files over TXT DNS queries using a pattern like
`<name>.<start>.<end>.<rest-of-domain>`.

```yaml
plugins:
  - type: file_over_dns
    config:
      files:
        - name: readme
          file_path: ./README.md
      ttl: 300
      max_chunk_bytes: 1024
      format: base64          # base64 | raw
```

### Finger over DNS (`finger`)

Exposes a finger-style view of user information over TXT records for
`<user>.<domain>` when enabled, reading from per-user files such as `$HOME/.finger`
or a configured path template.

## Creating new plugins

Creating new plugins is simple: you can implement custom DNS logic without writing
an entire DNS server. The "finger over DNS" example plugin can be built in under an
hour. See the [developer notes](README-DEV.md) for the plugin hooks and lifecycle.

## See also

- [Configuration reference](configuration.md) — instance shape, `hooks`, targeting.
- [Sample configurations](sample-configs.md) — profiles that combine these plugins.
- [example_configs/](../example_configs/README.md) — ready-to-run plugin examples.
