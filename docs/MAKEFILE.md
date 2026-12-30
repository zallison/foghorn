# Using the Foghorn Makefile

The `Makefile` at the repo root wraps Foghorn's common workflows: the local
environment, running and testing, Docker images, TLS certificates, DNSSEC zone
signing, DNS UPDATE keys, and Python packaging. This guide explains how to use
each target, with example blocks; every example matches the targets in the
current `Makefile`.

Two ground rules:

- Running `make` with no arguments prints the built-in `help` summary
  (`.DEFAULT_GOAL := help`).
- Almost every target accepts variables you can override per invocation:
  `make TARGET VAR=value ...` (e.g. `make TAG=dev docker-build`). Use
  `make var-print-FOO` to inspect a variable's current value.

## Target index

- **Local development:** `venv`, `env`, `env-dev`, `run`, `test`, `tests`, `clean`
- **Schema and admin UI:** `schema`, `ui-bundle`, `ui-bundle-runtime`
- **Type checking:** `type`, `mypy`
- **Docker:** `docker`, `docker-build`, `docker-run`, `docker-run-not-host`,
  `docker-logs`, `docker-clean`, `docker-ship`
- **TLS / OpenSSL:** `ssl-key-dir`, `ssl-ca`, `ssl-ca-pem`, `ssl-cert`,
  `ssl-cert-pem`, `ssl-client-cert`, `ssl-client-cert-pem`, `ssl-clean-keys`
- **DNSSEC / DNS UPDATE:** `dnssec-sign-zone`, `gen-tsig-key`, `gen-psk-token`
- **Packaging:** `package-build`, `package-publish`, `package-publish-dev`
- **Inspection:** `help`, `vars-print-all`, `vars-print-all-all`, `var-print-%`

## Quickstart

```sh
make env-dev    # create ./venv, install foghorn with dev deps (editable)
make run        # start foghorn with config/config.yaml
make test       # pytest with coverage (docker-marked tests excluded)
```

`make run` bootstraps itself: if `venv/bin/foghorn` is missing it runs
`env-dev` first. Binding port 53 usually needs root or extra privileges;
use a high port for local runs:

```sh
make run LISTEN=127.0.0.1 LISTEN_PORT=5353
```

## Local development

### `env` and `env-dev`

`venv` creates the virtualenv at `$(VENV)` (default `./venv`) if it does not
exist. `env` installs the package on top of that; `env-dev` installs the
project in editable mode with the dev extras — use it for development so
`pytest`, `ruff`, `black`, and `mypy` are available in the venv.

```sh
make env-dev
make VENV=.venv env-dev    # the venv location is configurable
```

### `run`

Runs `foghorn --config config/config.yaml` from the venv, creating `var/` if
needed. `LISTEN` and `LISTEN_PORT` (defaults `0.0.0.0` and `53`) are passed
through as environment variables:

```sh
make run LISTEN=127.0.0.1 LISTEN_PORT=5353
```

### `test` and `tests`

`tests` is an alias for `test`. The target runs
`pytest --cov=src --cov-report=json --ff tests` (the `pyproject.toml` addopts
exclude `-m docker` tests and stop at the first failure), then reads
`coverage.json` with `jq` and rewrites the coverage badge in `README.md` — note
that this modifies a tracked file — and prints the total coverage.

```sh
make test
./venv/bin/pytest -m docker -v                          # docker-marked tests run separately
./venv/bin/pytest --cov=src --cov-report=term-missing   # full coverage detail
```

### `clean`

Removes `venv/`, `var/`, `build/`, `docker-build/`, `coverage.json`,
`schema.json`, and `dist/`, plus `__pycache__` directories and `*.pyc`,
`*.tmp`, `*~`, `#*`, `*.swp` files. Config and key material (`*.yaml`, `*.pem`,
`*.key`, `*.cert`, `*.srl`) is never deleted.

## Schema and admin UI bundles

```sh
make schema               # regenerate assets/config-schema.json
make ui-bundle            # single-file admin UI bundle -> dist/foghorn-admin-ui.cdn.js
make ui-bundle-runtime    # runtime-only bundle (no embedded HTML/CSS)
```

- `schema` regenerates the file through the venv Python
  (`$(VENV)/bin/python scripts/generate_foghorn_schema.py`).
- The bundle targets use the venv Python as well and create the virtualenv
  first if it is missing.

## Type checking

`make type` (alias: `make mypy`) runs mypy over the project. It is advisory
only — the baseline is still noisy, so results never block anything.

## Docker

Overridable variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `PREFIX` | `$USER` | image namespace |
| `IMAGE_NAME` | `foghorn` | image name; the full reference is `${PREFIX}/${IMAGE_NAME}:${TAG}` |
| `TAG` | `latest` | image tag |
| `CONTAINER_NAME` | `foghorn` | container name |
| `CONTAINER_DATA` | `./.docker` | host directory mounted at `/foghorn/config/` |
| `LISTEN`, `LISTEN_PORT` | `0.0.0.0`, `53` | bind address passed into the container |
| `ADMINPORT` | `5380` | host admin port (port-mapped runs) |
| `UDPPORT`, `TCPPORT` | `$LISTEN_PORT` | host DNS ports (port-mapped runs) |
| `FH_PRIORITY` | `100` | `com.foghorn.priority` label used by `docker_hosts.py` |

```sh
make docker-build     # sync a repo subset into docker-build/, build the image
make docker           # docker-build + docker-run + docker-logs (host networking)
make docker-run       # build, then run the container with --net=host
make docker-logs      # follow the foghorn container's logs
make docker-clean     # remove the image and docker-build/
make docker-ship      # clean, build, push — note: clean removes your local venv
```

`docker-run` mounts `${CONTAINER_DATA}` at `/foghorn/config/`, mounts
`/etc/hosts` read-only, sets the priority label, and restarts with
`unless-stopped`.

On hosts where `--net=host` is not available, map the ports explicitly. The
image listens on 5335 for DNS and 5380 for the admin API:

```sh
make docker-run-not-host UDPPORT=5353 TCPPORT=5353 ADMINPORT=5380
# host 5353/udp -> container 5335/udp, host 5353/tcp -> container 5335/tcp,
# host 5380/tcp -> container 5380/tcp
```

> Note: this target maps the DNS and admin ports only. DoT (1853) and DoH
> (8153) are exposed by the image but not mapped here — add `-p` mappings
> manually if you need them.

Build under a different namespace or tag:

```sh
make docker-build PREFIX=myorg TAG=dev    # builds myorg/foghorn:dev
```

## TLS certificates (OpenSSL)

Everything is generated under `KEYDIR` (default `./keys`). Relevant variables:

- `CNAME` — common name for the certificate (default: output of `hostname`).
- `SAN_EXTRA` — extra subjectAltName entries, space-separated. Bare names
  become `DNS:` entries; prefix IPs with `IP:`.
- `KEY_PREFIX` — prefix for generated server/client key names (default
  `foghorn`); server keys are `$(KEY_PREFIX)_<cname>`.

```sh
make ssl-ca               # CA key (4096-bit RSA) + self-signed CA cert (10 years)
make ssl-ca-pem           # + PEM trust anchor (keys/foghorn_ca.pem)
make ssl-cert             # server key (2048-bit RSA) + CSR signed by the CA (365 days)
make ssl-cert-pem         # combined cert+key PEM, plus separate cert/key PEMs
make ssl-client-cert      # client cert with EKU=clientAuth, KU=digitalSignature
make ssl-client-cert-pem  # client PEMs (combined + separate)
make ssl-clean-keys       # remove generated keys/certs from KEYDIR
```

With the defaults, `make ssl-cert` produces `keys/foghorn_<cname>.key`, `.csr`,
and `.crt`; `make ssl-cert-pem` additionally produces `foghorn_<cname>.pem`
(cert + key), `foghorn_<cname>.cert.pem`, and `foghorn_<cname>.key.pem`. The
client targets mirror this with a `_client` suffix. Existing files are skipped
rather than regenerated — run `make ssl-clean-keys` first if you want a fresh
set.

Custom names and SANs:

```sh
make ssl-cert CNAME=dns.example.com
make ssl-cert-pem CNAME=dns.example.com SAN_EXTRA="dns2.example.com IP:10.0.0.5"
```

The separate `.cert.pem` / `.key.pem` pairs are for consumers that configure
`cert_file` and `key_file` separately (e.g. Foghorn's
`server.http.cert_file` / `server.http.key_file`); the combined `.pem` is for
single-file consumers.

## DNSSEC zone signing

`dnssec-sign-zone` generates DNSSEC keys (KSK + ZSK) and writes a signed zone
containing DNSKEY and RRSIG records. `ZONE`, `INPUT`, and `OUTPUT` are
required — the target prints usage and exits if any is missing:

```sh
make dnssec-sign-zone ZONE=example.com. INPUT=unsigned.zone OUTPUT=signed.zone

# with options:
make dnssec-sign-zone ZONE=example.com. INPUT=unsigned.zone OUTPUT=signed.zone \
  KEYS_DIR=./keys ALGO=ECDSAP256SHA256 VALIDITY_DAYS=30
```

`ALGO` defaults to `ECDSAP256SHA256` and `VALIDITY_DAYS` to `30`. `KEYS_DIR`
points at the directory holding the signing keys.

## DNS UPDATE keys

`gen-tsig-key` generates a TSIG key for DNS UPDATE authentication and prints
the key plus a config snippet:

```sh
make gen-tsig-key                                  # dynamic-key.example.com, hmac-sha256
make gen-tsig-key NAME=upd.example.com ALGO=hmac-sha512
```

`ALGO` must be one of `hmac-sha256`, `hmac-sha384`, or `hmac-sha512` (default
`hmac-sha256`).

`gen-psk-token` is a deliberate hard error: PSK auth was removed and DNS UPDATE
is TSIG-only. The target exits with guidance pointing at `gen-tsig-key`.

## Packaging

```sh
make package-build        # python -m build -> dist/ (sdist + wheel)
make package-publish      # twine upload dist/* to PyPI
make package-publish-dev  # twine upload --repository testpypi dist/*
```

The publish targets need `twine` and working credentials (e.g. `~/.pypirc` or
environment variables).

## Variable inspection

```sh
make                     # same as `make help` — categorized summary of targets
make vars-print-all      # grouped Make / Docker / SSL / Python variables
make var-print-VENV      # print one variable: "VENV           = ./venv"
make var-print-IMAGE_NAME
make vars-print-all-all  # every make variable (debug/introspection only)
```

`make help` is the authoritative short reference; this guide adds examples and
workflow notes for every target.
