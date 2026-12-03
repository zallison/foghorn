# DANE / TLSA records with Foghorn

Foghorn can publish **DANE** (DNS-Based Authentication of Named Entities) **TLSA**
records and sign them with DNSSEC so TLS clients that implement RFC 6698 / RFC 7671
can authenticate server certificates via DNS.

This is the same pattern as SSHFP for SSH host keys: put the association in DNS,
sign the zone, and let validating clients consume it.

## What Foghorn supports

- **Serve TLSA** from the ZoneRecords plugin (`type: zone` / `zone_records`) via:
  - BIND-style zone files (`bind_paths`)
  - pipe-delimited records files (`file_paths`)
  - inline `records`
  - AXFR-backed zones (`axfr_zones`) that already contain TLSA
  - DNS UPDATE (when enabled) that adds/changes TLSA RRsets
- **DNSSEC-sign TLSA** with ZoneRecords:
  - offline signing via `scripts/generate_zone_dnssec.py` / `make dnssec-sign-zone`
  - online auto-signing via `config.dnssec_signing` (signs **all** authoritative
    RRsets in the zone, including TLSA, SSHFP, OPENPGPKEY, and ordinary A/AAAA/… data)
- **Forward / validate** TLSA from upstreams like any other RR type when Foghorn
  is acting as a caching forwarder or recursive resolver (`server.dnssec` modes
  `passthrough` / `validate`).

Foghorn does **not** implement a DANE *TLS client* stack of its own (for example it
does not pin outbound DoT/DoH certificates via TLSA). Publishing and signing TLSA
for your services is the supported path.

## TLSA record shape

Owner names use the DANE service prefix:

```text
_<port>._<proto>.<hostname>
```

Example for HTTPS on `www.example.com` port 443:

```text
_443._tcp.www.example.com.
```

RDATA fields (RFC 6698):

```text
usage selector matching-type certificate-association-data
```

Common DANE-EE (end-entity) pin using SHA-256 of the SPKI:

```text
3 1 1 <hex sha256 of subjectPublicKeyInfo>
```

| Field | Typical DANE-EE value | Meaning |
|-------|------------------------|---------|
| usage | `3` | DANE-EE: match the end-entity cert (no CA trust required) |
| selector | `1` | SubjectPublicKeyInfo |
| matching-type | `1` | SHA-256 |
| association data | hex digest | Hash of the selected certificate material |

Other usages (PKIX-TA `0`, PKIX-EE `1`, DANE-TA `2`) are also valid TLSA RDATA and
can be published the same way; choose what your TLS clients expect.

## ZoneRecords examples

### BIND zone file (`bind_paths`)

```text
$ORIGIN example.com.
$TTL 300
@       IN SOA  ns1 hostmaster 2026010101 3600 600 604800 300
@       IN NS   ns1
ns1     IN A    192.0.2.53
www     IN A    192.0.2.10
_443._tcp.www IN TLSA 3 1 1 aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899
```

```yaml
plugins:
  - type: zone
    hooks:
      pre_resolve: 60
    config:
      bind_paths:
        - ./config/zones.d/example.com.zone
      dnssec_signing:
        enabled: true
        keys_dir: ./config/var/dnssec-keys
        algorithm: ECDSAP256SHA256
        generate: maybe
        validity_days: 30
        nsec3:
          salt: '-'
          iterations: 0
```

With `dnssec_signing` enabled, ZoneRecords generates DNSKEY/RRSIG (and optional
NSEC3 material) for the zone. Clients that set EDNS(0) DO=1 receive TLSA **and**
the covering RRSIG.

### Pipe-delimited / inline records

```text
_443._tcp.www.example.com|TLSA|300|3 1 1 aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899
www.example.com|A|300|192.0.2.10
```

```yaml
plugins:
  - type: zone
    config:
      records:
        - '_443._tcp.www.example.com|TLSA|300|3 1 1 aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899'
        - 'www.example.com|A|300|192.0.2.10'
      dnssec_signing:
        enabled: true
        keys_dir: ./config/var/dnssec-keys
        generate: maybe
```

### Offline signed zones

```bash
python scripts/generate_zone_dnssec.py \
  --zone example.com. \
  --input zones/example.com.zone \
  --output zones/example.com.signed.zone \
  --keys-dir keys/
```

Point `bind_paths` at the signed zone (which already contains DNSKEY/RRSIG for
TLSA and every other RRset). Auto-signing is optional when the file is already
fully signed.

## Generating association data

Derive the SHA-256 SPKI hash from a PEM certificate (usage 3, selector 1,
matching-type 1):

```bash
openssl x509 -in www.example.com.pem -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 -binary \
  | xxd -p -c 256
```

Paste the hex digest into the TLSA RDATA. After rotating certificates, update the
TLSA RRset and re-sign (or reload ZoneRecords so auto-signing re-runs).

## Verifying from a client

```bash
dig TLSA _443._tcp.www.example.com +dnssec
```

Expect TLSA in the answer section and, when DNSSEC is published and validated,
RRSIG coverage plus the AD bit from a validating resolver.

Point stub resolvers that should trust AD at Foghorn (or another validator) and,
on glibc systems, include `trust-ad` in `resolv.conf` options if applications need
the AD flag. See the README DNSSEC / `trust-ad` notes.

## Related plugins and records

| Goal | Plugin / path |
|------|----------------|
| Publish TLSA (+ sign) | ZoneRecords (`zone`) with `dnssec_signing` or pre-signed zones |
| Publish SSHFP (+ scan) | `ssh_keys` plugin and/or ZoneRecords SSHFP RRs |
| OPENPGPKEY / other RR types | ZoneRecords (same load + sign path as TLSA) |
| Validate upstream DNSSEC | `server.dnssec.mode: validate` |

SSHFP workflow details: `docs/openssh-key-records.md`.
ZoneRecords DNSSEC knobs: `docs/plugins/resolve/zone_records.md`.
RFC mapping: `docs/RFCs.md` (DNSSEC + DANE/TLSA).

## Security notes

- TLSA without DNSSEC validation is forgeable; treat unsigned TLSA as advisory only.
- Keep DS at the parent in sync with your KSK when the zone is delegated.
- Pin carefully (usage/selector/matching-type): a wrong hash fails TLS for DANE clients.
- Rotate TLSA **before** or **with** certificate rollout so clients still match during overlap.
