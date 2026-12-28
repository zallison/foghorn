# Sample Configurations

These scenario profiles show how the pieces fit together. They are sketches —
adjust paths, IPs, hostnames, and credentials to match your environment. Ready-to-run
variants and per-feature examples live under
[`example_configs/`](../example_configs/README.md), and every key is explained in the
[configuration reference](configuration.md).

## `local`: workstation config

Goals:

- Cache locally for speed.
- Forward to a public DoT resolver.
- No plugins, no persistent logging — just a fast local forwarder.

```yaml
vars:
  PROFILE: local

server:
  listen:
    udp:
      enabled: true
      host: 127.0.0.1
      port: 5353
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

logging:
  python:
    level: info

plugins: []
```

## `lan`: home LAN with adblock and kid filter

Goals:

- Listen on all interfaces.
- Use `lists` + `filter` to block ads for everyone.
- Use a second `filter` instance as a stricter allowlist for the kids subnet.
- Route internal `corp` domains to a separate upstream.

```yaml
vars:
  PROFILE: lan
  LAN: 192.168.0.0/16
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
    - host: 1.1.1.1
      port: 53
      transport: udp

logging:
  python:
    level: info
  async: true
  query_log_only: false
  backends:
    - id: lan-log
      backend: sqlite
      config:
        db_path: ./config/var/stats_lan.db

stats:
  enabled: true
  source_backend: lan-log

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
        - library.example.org
      deny_response: ip
      deny_response_ip4: 0.0.0.0

  - type: router
    id: corp-router
    hooks:
      pre_resolve:
        priority: 80
    config:
      routes:
        - suffix: corp
          upstreams:
            - host: 192.168.100.53
              port: 53
```

## `smb`: small business

Goals:

- Persistent DNS cache.
- Local LAN overrides via `hosts`, the `mdns` bridge, and `zone` records.
- Simple access control and rate limiting.
- Query-log persistence in MariaDB/MySQL (configured via `logging.backends`).

```yaml
vars:
  PROFILE: smb
  LISTEN: "0.0.0.0"
  LAN: 192.168.0.0/16
  FLOOR1: 192.168.10.50
  FLOOR2: 192.168.20.50
  FLOOR1_NET: 192.168.10.0/24
  FLOOR2_NET: 192.168.20.0/24

server:
  listen:
    udp:
      enabled: true
      host: ${LISTEN}
      port: 53
    tcp:
      enabled: true
      host: ${LISTEN}
      port: 53
  cache:
    module: sqlite
    config:
      db_path: ./config/var/dns_cache.db

upstreams:
  strategy: failover
  endpoints:
    - host: dot1.myisp.example
      port: 853
      transport: dot
      tls:
        server_name: dot1.myisp.example
        verify: true
    - host: dot2.myisp.example
      port: 853
      transport: dot
      tls:
        server_name: dot2.myisp.example
        verify: true

logging:
  python:
    level: info
  async: true
  query_log_only: false
  backends:
    - id: mariadb
      backend: mariadb
      config:
        host: db.internal
        port: 3306
        user: foghorn
        database: foghorn_stats
        # Optional: control which Python DB driver is used.
        driver: auto                 # auto | mariadb | mysql-connector-python | mysql
        driver_fallback: auto        # auto | none | <driver> | [<driver>, ...]

stats:
  enabled: true
  source_backend: mariadb

plugins:
  - type: rate
    id: smb-rate
    hooks:
      pre_resolve:
        priority: 5                  # run first
    config:
      mode: per_client
      window_seconds: 10
      min_enforce_rps: 20.0
      deny_response: refused

  - type: acl
    id: lan-only
    hooks:
      pre_resolve:
        priority: 10
    config:
      default: deny
      allow:
        - ${LAN}

  - type: hosts
    id: office-hosts
    hooks:
      pre_resolve:
        priority: 20
    config:
      file_paths:
        - /etc/hosts
        - ./config/hosts.office

  - type: mdns
    id: office-mdns
    hooks:
      pre_resolve:
        priority: 30
    config:
      domain: 'devices.mycorp'
      ttl: 120

  - type: zone
    id: printers-floor1
    hooks:
      pre_resolve:
        priority: 40
    config:
      targets: ${FLOOR1_NET}
      records:
        - 'printer.corp|A|300|${FLOOR1}'

  - type: zone
    id: printers-floor2
    hooks:
      pre_resolve:
        priority: 41
    config:
      targets: ${FLOOR2_NET}
      records:
        - 'printer.corp|A|300|${FLOOR2}'

  - type: docker
    id: lan-docker
    hooks:
      pre_resolve:
        priority: 50
    config:
      targets: ${LAN}
      endpoints:
        - url: unix:///var/run/docker.sock
      ttl: 60
```

## `enterprise`: layered caches and rich stats

Goals:

- Redis or Memcached cache for large edge deployments.
- Multiple PostgreSQL statistics backends plus Influx logging.
- Heavy use of plugins (router, filter, docker, mdns, zone).
- Fine-grained client targeting and per-plugin priorities.

```yaml
vars:
  PROFILE: enterprise
  LISTEN: 0.0.0.0
  LAN: 10.0.0.0/16
  OFFICE: 10.10.0.0/16
  OFFICE_REMOTE: 10.20.0.0/16

server:
  listen:
    udp:
      enabled: true
      host: ${LISTEN}
      port: 53
    tcp:
      enabled: true
      host: ${LISTEN}
      port: 53
    dot:
      enabled: true
      host: ${LISTEN}
      port: 853
      cert_file: /etc/foghorn/tls/server.crt
      key_file: /etc/foghorn/tls/server.key
  cache:
    module: redis
    config:
      url: redis://redis-cache.internal:6379/0
      namespace: 'foghorn:dns_cache:'

upstreams:
  strategy: round_robin
  max_concurrent: 2
  endpoints:
    - host: 10.0.0.53
      port: 53
      transport: udp
      pool:
        max_connections: 64
        idle_timeout_ms: 30000
    - host: 10.0.1.53
      port: 53
      transport: udp
      pool:
        max_connections: 64
    - host: 10.0.2.53
      port: 853
      transport: dot
      tls:
        server_name: dns.corp.example
        verify: true
      pool:
        max_connections: 32

logging:
  python:
    level: info
  async: true
  backends:
    - id: pg_primary
      backend: postgres
    - id: pg_reporting
      backend: postgres
      config:
        host: pg-reporting.internal
        port: 5432
        user: foghorn_ro
        database: foghorn_stats
    - id: influx-logging
      backend: influx
      config:
        write_url: http://metrics.internal:8086/api/v2/write
        bucket: dns
        org: infra

stats:
  enabled: true
  source_backend: pg_primary

plugins:
  - type: acl
    id: lan-only
    hooks:
      pre_resolve:
        priority: 10
    config:
      default: deny
      allow:
        - ${LAN}

  - type: docker
    id: lan-docker
    hooks:
      pre_resolve:
        priority: 20
    config:
      targets: ${LAN}
      endpoints:
        - url: unix:///var/run/docker.sock
      ttl: 60

  - type: mdns
    id: enterprise-mdns
    hooks:
      pre_resolve:
        priority: 30
    config:
      domain: 'devices.lan'
      ttl: 120

  - type: zone
    id: zone-1-office
    hooks:
      pre_resolve:
        priority: 40
    config:
      targets: ${OFFICE}
      file_paths:
        - ./config/zones.d/zone-1.zone

  - type: zone
    id: zone-2-remote
    hooks:
      pre_resolve:
        priority: 41
    config:
      targets: ${OFFICE_REMOTE}
      file_paths:
        - ./config/zones.d/zone-2.zone

  - type: router
    id: corp-router
    hooks:
      pre_resolve:
        priority: 60
    config:
      routes:
        - suffix: corp.example
          upstreams:
            - host: 10.1.0.53
              port: 53

  - type: filter
    id: global-filter
    hooks:
      pre_resolve:
        priority: 80
    config:
      default: allow
      blocked_domains_files:
        - ./config/var/lists/global_block.txt
```

From here you can mix and match plugins, caches, and stats backends to shape Foghorn
into exactly the DNS service you need. See the [plugin cookbook](plugin-cookbook.md)
for every plugin and the [configuration reference](configuration.md) for every key.
