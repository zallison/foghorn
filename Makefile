## Makefile
###########
# Default goal
.DEFAULT_GOAL := help

## :Docker:
#########
# prefix (default: username) and tag (default: latest).
PREFIX ?= ${USER}
TAG ?= latest
# Name to use for the container
CONTAINER_NAME=foghorn
# prefix/image_name
IMAGE_NAME ?= foghorn
# Location of container config/data.
CONTAINER_DATA ?= ./.docker
# Only used if your config.yaml uses LISTEN as a variable
LISTEN ?= 0.0.0.0
LISTEN_PORT ?= 53
# Label for docker_hosts.py
FH_PRIORITY ?= 100
# Default ports
ADMINPORT ?= 5380
UDPPORT ?= ${LISTEN_PORT}
TCPPORT ?= ${LISTEN_PORT}

## :SSL:
######
# Common Name, aka server name
CNAME ?= $(shell hostname)
# Extra subjectAltName names, space-separated. Bare names become DNS: entries;
# prefix IPs with "IP:" (e.g. SAN_EXTRA="alt.example.com dns2.example.com IP:127.0.0.1")
SAN_EXTRA ?=
# Where to store keys
KEYDIR ?=  ./keys
# Prefix for generated server key/cert names: $(KEY_PREFIX)_<cname>
# (CA file locations below are separate variables, not prefixed by this)
KEY_PREFIX ?= foghorn
# CA Locations
CA_KEY ?=  ${KEYDIR}/foghorn_ca.key
CA_CERT ?= ${KEYDIR}/foghorn_ca.crt
CA_PEM ?=  ${KEYDIR}/foghorn_ca.pem
# Server keys for CNAME
SERVER :=  ${KEYDIR}/$(KEY_PREFIX)_${CNAME}
SERVER_PEM ?= ${SERVER}.pem
# Separate PEM cert/key files for consumers that configure cert_file and
# key_file separately (e.g. foghorn server.http.cert_file / key_file)
SERVER_CERT_PEM ?= ${SERVER}.cert.pem
SERVER_KEY_PEM ?= ${SERVER}.key.pem
# Client keys for CNAME (clientAuth usage); same CA, prefix and SAN inputs
CLIENT := ${KEYDIR}/$(KEY_PREFIX)_${CNAME}_client
CLIENT_PEM ?= ${CLIENT}.pem
CLIENT_CERT_PEM ?= ${CLIENT}.cert.pem
CLIENT_KEY_PEM ?= ${CLIENT}.key.pem
# subjectAltName value: CNAME first, then SAN_EXTRA; bare names become DNS: entries
empty :=
space := $(empty) $(empty)
comma := ,
SAN := $(subst $(space),$(comma),$(foreach e,$(CNAME) $(SAN_EXTRA),$(if $(findstring :,$(e)),$(e),DNS:$(e))))

## :Python:
#########
# Build the project: create a venv, install the package in editable mode
# Name of the virtual-env directory
VENV ?= ./venv

## :Variables:Helpers:
##################
# Print ALL make variables (debug / introspection only)
# Vars: none - iterates every entry in $(.VARIABLES)
.PHONY: vars-print-all-all type mypy
vars-print-all-all:
	@$(foreach v,$(sort $(.VARIABLES)),$(info $(v) = $($(v))))

# Print Foghorn-related variables by group (Make / Docker / SSL / Python)
# Vars: none - aggregates vars-make, vars-docker, vars-ssl, vars-python
.PHONY: vars-print-all
vars-print-all: vars-make vars-docker vars-ssl vars-python

# Print a single variable by name: make var-print-FOO
# Vars: $* - the variable name taken from the target suffix (FOO)
.PHONY: var-print-%
var-print-%:
	@printf "%-15s= %s\n" "$*" "$($*)"

# Print a group header for the variable-print helpers
# Vars: $* - the group name taken from the target suffix (e.g. Docker)
.PHONY: vars-header-%
vars-header-%:
	$(info == Variables for $*)

# Print the "Make" variable group header
# Vars: none - header only, no make-specific variables are printed
.PHONY: vars-make
vars-make: vars-header-Make
	@echo

# Print the Docker variable group
# Vars: PREFIX, TAG, CONTAINER_DATA, IMAGE_NAME, LISTEN, LISTEN_PORT,
#       FH_PRIORITY, ADMINPORT, TCPPORT, UDPPORT
.PHONY: vars-docker
vars-docker: vars-header-Docker var-print-PREFIX var-print-TAG var-print-CONTAINER_DATA var-print-IMAGE_NAME var-print-LISTEN var-print-LISTEN_PORT var-print-FH_PRIORITY var-print-ADMINPORT var-print-TCPPORT var-print-UDPPORT
	@echo

# Print the SSL/OpenSSL variable group
# Vars: CNAME, SAN_EXTRA, SAN, KEYDIR, KEY_PREFIX, CA_KEY, CA_CERT, CA_PEM,
#       SERVER, SERVER_PEM, SERVER_CERT_PEM, SERVER_KEY_PEM, CLIENT,
#       CLIENT_PEM, CLIENT_CERT_PEM, CLIENT_KEY_PEM
.PHONY: vars-ssl
vars-ssl: vars-header-SSL var-print-CNAME var-print-SAN_EXTRA var-print-SAN var-print-KEYDIR var-print-KEY_PREFIX var-print-CA_KEY var-print-CA_CERT var-print-CA_PEM var-print-SERVER var-print-SERVER_PEM var-print-SERVER_CERT_PEM var-print-SERVER_KEY_PEM var-print-CLIENT var-print-CLIENT_PEM var-print-CLIENT_CERT_PEM var-print-CLIENT_KEY_PEM
	@echo

# Print the Python variable group
# Vars: VENV
.PHONY: vars-python
vars-python: vars-header-Python var-print-VENV
	@echo


## :python: running locally
################
# Run foghorn locally from the venv using config/config.yaml. Creates var/
# if missing; bootstraps the venv via env-dev when needed.
# Vars: LISTEN (0.0.0.0), LISTEN_PORT (53) - passed as env to foghorn; VENV
.PHONY: run
run: $(VENV)/bin/foghorn
	mkdir var 2>/dev/null || true
	LISTEN=${LISTEN} LISTEN_PORT=${LISTEN_PORT} ${VENV}/bin/foghorn --config config/config.yaml

# Create the virtual environment at $(VENV) if it does not exist yet.
# Vars: VENV (./venv)
.PHONY: venv
venv:
	@echo "=== Creating virtual environment ==="
	[ -d ${VENV} ] || python3 -m venv $(VENV)

# Install the package (non-editable) into the venv; creates the venv first.
# Vars: VENV (./venv)
.PHONY: env
env: venv
	$(VENV)/bin/pip install "."

# Bootstrap rule: (re)install the project (editable + dev deps) whenever the
# venv lacks foghorn or pyproject.toml is newer. This is what run, test,
# schema and the dnssec/tsig targets depend on.
# Vars: VENV (./venv)
$(VENV)/bin/foghorn: pyproject.toml
	$(MAKE) env-dev

# :Schema: Regenerate assets/config-schema.json from the config models.
# Runs through the venv Python (bootstraps the venv if needed); the generator
# already emits a trailing newline, so none is appended.
# Vars: VENV (./venv)
.PHONY: schema
schema: $(VENV)/bin/foghorn
	$(VENV)/bin/python scripts/generate_foghorn_schema.py -o assets/config-schema.json > /dev/null

# Build the single-file admin UI bundle (dist/foghorn-admin-ui.cdn.js) with
# embedded HTML/CSS for CDN use. Creates the venv first if missing.
# Vars: VENV (./venv)
.PHONY: ui-bundle
ui-bundle: venv
	$(VENV)/bin/python ./scripts/build_admin_ui_bundle.py

# Build the runtime-only admin UI bundle (no embedded HTML/CSS).
# Creates the venv first if missing.
# Vars: VENV (./venv)
.PHONY: ui-bundle-runtime
ui-bundle-runtime: venv
	$(VENV)/bin/python ./scripts/build_admin_ui_bundle.py --runtime-only


# Install the project in editable mode with the dev extras (pytest, ruff,
# black, mypy, build, twine, ...). Creates the venv first if missing.
# Vars: VENV (./venv)
.PHONY: env-dev
env-dev: venv
	@echo "=== Installing project in editable mode ==="
	$(VENV)/bin/pip install -e ".[dev]"


## :DNSSEC:
#############

# Sign a zone file and write out a fully DNSSEC-signed zone (DNSKEY, RRSIG).
# Generates KSK + ZSK keys if absent. Exits with usage if a required var is
# missing.
# Vars (required): ZONE, INPUT, OUTPUT
# Vars (optional): KEYS_DIR, ALGO (ECDSAP256SHA256), VALIDITY_DAYS (30); VENV
.PHONY: dnssec-sign-zone
dnssec-sign-zone: $(VENV)/bin/foghorn
	@if [ -z "$$ZONE" ] || [ -z "$$INPUT" ] || [ -z "$$OUTPUT" ]; then \
	  echo "Usage: make dnssec-sign-zone ZONE=example.com. INPUT=unsigned.zone OUTPUT=signed.zone [KEYS_DIR=./keys ALGO=ECDSAP256SHA256 VALIDITY_DAYS=30]"; \
	  exit 1; \
	fi
	ALGO=$${ALGO:-ECDSAP256SHA256}; \
	VALIDITY_DAYS=$${VALIDITY_DAYS:-30}; \
	if [ -n "$$KEYS_DIR" ]; then \
	  ${VENV}/bin/python scripts/generate_zone_dnssec.py \
	    --zone "$$ZONE" \
	    --input "$$INPUT" \
	    --output "$$OUTPUT" \
	    --keys-dir "$$KEYS_DIR" \
	    --algorithm "$$ALGO" \
	    --validity-days "$$VALIDITY_DAYS"; \
	else \
	  ${VENV}/bin/python scripts/generate_zone_dnssec.py \
	    --zone "$$ZONE" \
	    --input "$$INPUT" \
	    --output "$$OUTPUT" \
	    --algorithm "$$ALGO" \
	    --validity-days "$$VALIDITY_DAYS"; \
	fi

## :DNS:Update:
##################

# Generate a TSIG key for DNS UPDATE authentication and print the key plus a
# config snippet.
# Vars (optional): NAME (dynamic-key.example.com), ALGO (hmac-sha256; also
#   hmac-sha384 / hmac-sha512); VENV
.PHONY: gen-tsig-key
gen-tsig-key: $(VENV)/bin/foghorn
	@NAME=$${NAME:-dynamic-key.example.com} ; \
	ALGO=$${ALGO:-hmac-sha256} ; \
	echo "Generating TSIG key: $$NAME ($$ALGO)" ; \
	${VENV}/bin/python scripts/generate_dns_update_keys.py \
	  --tsig \
	  --name "$$NAME" \
	  --algorithm "$$ALGO" \
	  --config-snippet

# PSK auth for DNS UPDATE was removed; kept as a hard error so old workflows
# get a clear TSIG-only message instead of a silent missing rule.
# Vars: none - always exits 2 with guidance pointing at gen-tsig-key
.PHONY: gen-psk-token
gen-psk-token:
	@echo "PSK tokens are not supported: DNS UPDATE auth is TSIG-only." >&2
	@echo "Use: make gen-tsig-key  (or scripts/generate_dns_update_keys.py --tsig)" >&2
	@exit 2

# ------------------------------------------------------------
# Run tests
# ------------------------------------------------------------
# Run pytest with coverage (docker-marked tests excluded via pyproject addopts),
# then rewrite the README coverage badge from coverage.json and print the
# total. Modifies the tracked README.md. Requires jq on PATH.
# Vars: VENV (./venv)
.PHONY: test tests
tests: test
test: $(VENV)/bin/foghorn env-dev
	@echo "=== Running tests (short) ==="
	${VENV}/bin/pytest --cov=src --cov-report=json --ff tests && \
	    export COVERAGE=$$(jq .totals.percent_covered_display < coverage.json | tr -d '\"') && sed -i -e "s|https://img.shields.io/badge/test_coverage-[0-9]*%25-blue|https://img.shields.io/badge/test_coverage-$${COVERAGE}%25-blue|g" README.md && (grep -q "test_coverage-$${COVERAGE}%25-blue" README.md || echo "warning: README coverage badge not updated (badge pattern not found)") && echo "Total Test Coverage: $${COVERAGE}%. For full coverage info run: ${VENV}/bin/pytest --cov=src --cov-report=term-missing"


# ------------------------------------------------------------
# Type checking (mypy) - advisory, non-blocking
# ------------------------------------------------------------
# Run mypy over the project. Advisory only - the baseline is noisy, so results
# never block anything. `mypy` is an alias for `type`.
# Vars: VENV (./venv)
.PHONY: type mypy
type: env-dev
	@echo "=== Running mypy (advisory) ==="
	${VENV}/bin/mypy
mypy: type


# ------------------------------------------------------------
# Clean temporary artifacts
# ------------------------------------------------------------
# Remove venv/, var/, build/, docker-build/, dist/, coverage.json and
# schema.json, plus __pycache__ dirs and *.pyc/*.tmp/*~/#*/*.swp files.
# Config and key material are never deleted.
# Vars: VENV (./venv)
.PHONY: clean
clean:
	@echo "=== Removing virtual environment and var directory ==="
	rm -rf $(VENV) var build docker-build coverage.json schema.json dist
	@echo "=== Removing temporary files and byte‑code ==="
	find . -type d -name "__pycache__" -exec rm -rf {} +;
	find . -type f \
	\( -name '*.pyc' -o -name '*.tmp' -o -name '*~' -o -name '#*' -o -name '*.swp' \) -delete


# ###############
# ---------------
# :OpenSSL:Keys:
#  - Generates CA
#  - make ssl-cert
# ---------------
# ###############

# OpenSSL CA + server/client certificate helpers. All output lands under
# KEYDIR; existing files are skipped rather than regenerated (run
# ssl-clean-keys first for a fresh set). See docs/MAKEFILE.md for the full
# flow and variable list.
.PHONY: ssl-key-dir ssl-ca ssl-ca-pem ssl-cert ssl-cert-pem ssl-client-cert ssl-client-cert-pem ssl-clean-keys

# Ensure KEYDIR exists.
# Vars: KEYDIR (./keys)
ssl-key-dir:
	mkdir -p ${KEYDIR}

# Build only the CA key and self-signed certificate (4096-bit RSA, 10 years).
# Vars: KEYDIR, CA_KEY, CA_CERT (all derived from KEYDIR)
ssl-ca: ssl-key-dir $(CA_CERT)

# Build a PEM-encoded CA certificate (for use as a trust anchor).
# Vars: CA_CERT, CA_PEM (derived from KEYDIR)
ssl-ca-pem: ssl-ca $(CA_PEM)

# Build the CA and a server certificate/key pair for CN=${CNAME} with
# SAN=${SAN} (CNAME plus SAN_EXTRA). Server files are ${KEY_PREFIX}_<cname>.*
# Vars: CNAME, SAN_EXTRA, SAN (computed), KEY_PREFIX, KEYDIR, CA_KEY, CA_CERT
ssl-cert: ssl-key-dir ${SERVER}.crt

# Build a combined server .pem (certificate + private key), plus separate
# cert/key PEM files for consumers that configure cert_file and key_file
# separately (e.g. foghorn server.http.cert_file / key_file).
# Vars: SERVER, SERVER_PEM, SERVER_CERT_PEM, SERVER_KEY_PEM (derived from
#   KEYDIR, KEY_PREFIX, CNAME)
ssl-cert-pem: ssl-cert $(SERVER_PEM) $(SERVER_CERT_PEM) $(SERVER_KEY_PEM)

# Generate the self-signed CA certificate if absent (skips if it exists).
# Vars: CA_CERT, CA_KEY
$(CA_CERT): ssl-key-dir $(CA_KEY)
	@mkdir -p "$(dir $(CA_CERT))" || true
	@if [ ! -f "$(CA_CERT)" ]; then \
			echo "== Generating CA $(CA_CERT)"; \
			openssl req -x509 -new -nodes -key "$(CA_KEY)" -days 3650 -out "$(CA_CERT)" -subj "/O=Foghorn/CN=Foghorn CA" -addext "keyUsage = keyCertSign, cRLSign"; \
	else \
		echo "Skipping $(CA_CERT) - already exists"; \
	fi

# Generate the 4096-bit CA private key if absent (skips if it exists).
# Vars: CA_KEY
$(CA_KEY): ssl-key-dir
	@if [ ! -f "$(CA_KEY)" ]; then \
		openssl genrsa -out "$(CA_KEY)" 4096; \
	else \
		echo "Skipping $(CA_KEY) - already exists"; \
	fi

# :ssl:Server: Sign the server CSR with the CA to produce ${SERVER}.crt.
# Vars: SERVER, CA_CERT, CA_KEY
${SERVER}.crt: ${SERVER}.csr | $(CA_CERT)
	@echo "== Generating ${SERVER}.crt"
	openssl x509 -req -in ${SERVER}.csr -CA $(CA_CERT) -CAkey $(CA_KEY) -CAcreateserial -out ${SERVER}.crt -days 365 -sha256 -copy_extensions copy

# Create the server CSR (CN=${CNAME}, SAN=${SAN}) from the server key.
# Vars: CNAME, SAN (computed), SERVER
${SERVER}.csr: ${SERVER}.key
	@echo "== Generating ${SERVER}.csr (CN=${CNAME}, SAN=${SAN})"
	openssl req -new -key ${SERVER}.key -out ${SERVER}.csr -subj "/O=Foghorn/CN=${CNAME}" -addext "subjectAltName = ${SAN}"

# Generate the 2048-bit server private key.
# Vars: SERVER
${SERVER}.key: ${CA_CERT}
	@echo "== Generating ${SERVER}.key"
	openssl genrsa -out ${SERVER}.key 2048

# Concatenate the server cert + key into a single PEM.
# Vars: SERVER_PEM, SERVER
$(SERVER_PEM): ${SERVER}.crt ${SERVER}.key
	@echo "== Generating ${SERVER}.pem (cert + key)"
	cat ${SERVER}.crt ${SERVER}.key > ${SERVER}.pem

# Write the server certificate as its own PEM file.
# Vars: SERVER_CERT_PEM
$(SERVER_CERT_PEM): ${SERVER}.crt
	@echo "== Generating ${SERVER_CERT_PEM} (cert PEM)"
	openssl x509 -in ${SERVER}.crt -out ${SERVER_CERT_PEM} -outform PEM

# Write the server private key as its own PEM file.
# Vars: SERVER_KEY_PEM
$(SERVER_KEY_PEM): ${SERVER}.key
	@echo "== Generating ${SERVER_KEY_PEM} (key PEM)"
	openssl pkey -in ${SERVER}.key -out ${SERVER_KEY_PEM}

# Build the CA and a client certificate/key pair (EKU=clientAuth,
# KU=digitalSignature); same CA, CNAME and SAN as the server cert.
# Vars: CNAME, SAN_EXTRA, SAN (computed), KEY_PREFIX, KEYDIR, CA_KEY, CA_CERT
ssl-client-cert: ssl-key-dir ${CLIENT}.crt

# Build a combined client .pem (certificate + private key), plus separate
# cert/key PEM files.
# Vars: CLIENT_PEM, CLIENT_CERT_PEM, CLIENT_KEY_PEM (derived from KEYDIR,
#   KEY_PREFIX, CNAME)
ssl-client-cert-pem: ssl-client-cert $(CLIENT_PEM) $(CLIENT_CERT_PEM) $(CLIENT_KEY_PEM)

# :ssl:Client: Generate ${CLIENT} key, CSR, and sign with CA — same CA, key
# size, validity and signing step as the server rules above. The client
# extensions (EKU=clientAuth, KU=digitalSignature) ride in the CSR and are
# copied onto the cert by the same -copy_extensions copy step. Each extension
# needs its own -addext flag: a comma-separated list is one extension's value.
# Vars: CLIENT, CA_CERT, CA_KEY
${CLIENT}.crt: ${CLIENT}.csr | $(CA_CERT)
	@echo "== Generating ${CLIENT}.crt"
	openssl x509 -req -in ${CLIENT}.csr -CA $(CA_CERT) -CAkey $(CA_KEY) -CAcreateserial -out ${CLIENT}.crt -days 365 -sha256 -copy_extensions copy

# Create the client CSR (CN=${CNAME}, SAN=${SAN}, EKU=clientAuth,
# KU=digitalSignature) from the client key.
# Vars: CNAME, SAN (computed), CLIENT
${CLIENT}.csr: ${CLIENT}.key
	@echo "== Generating ${CLIENT}.csr (CN=${CNAME}, SAN=${SAN}, EKU=clientAuth, KU=digitalSignature)"
	openssl req -new -key ${CLIENT}.key -out ${CLIENT}.csr -subj "/O=Foghorn/CN=${CNAME}" -addext "subjectAltName = ${SAN}" -addext "extendedKeyUsage = clientAuth" -addext "keyUsage = digitalSignature"

# Generate the 2048-bit client private key.
# Vars: CLIENT
${CLIENT}.key: ${CA_CERT}
	@echo "== Generating ${CLIENT}.key"
	openssl genrsa -out ${CLIENT}.key 2048

# Concatenate the client cert + key into a single PEM.
# Vars: CLIENT_PEM, CLIENT
$(CLIENT_PEM): ${CLIENT}.crt ${CLIENT}.key
	@echo "== Generating $(CLIENT_PEM) (cert + key)"
	cat ${CLIENT}.crt ${CLIENT}.key > $(CLIENT_PEM)

# Write the client certificate as its own PEM file.
# Vars: CLIENT_CERT_PEM
$(CLIENT_CERT_PEM): ${CLIENT}.crt
	@echo "== Generating $(CLIENT_CERT_PEM) (cert PEM)"
	openssl x509 -in ${CLIENT}.crt -out $(CLIENT_CERT_PEM) -outform PEM

# Write the client private key as its own PEM file.
# Vars: CLIENT_KEY_PEM
$(CLIENT_KEY_PEM): ${CLIENT}.key
	@echo "== Generating $(CLIENT_KEY_PEM) (key PEM)"
	openssl pkey -in ${CLIENT}.key -out $(CLIENT_KEY_PEM)

# :ssl:CA: Write the CA certificate as a PEM trust anchor.
# Vars: CA_CERT, CA_PEM
$(CA_PEM): $(CA_CERT)
	@echo "== Generating $(CA_PEM) from $(CA_CERT)"
	openssl x509 -in "$(CA_CERT)" -out "$(CA_PEM)" -outform PEM

# Remove generated CA/server/client keys, CSRs, certs, serials and PEMs.
# Vars: KEYDIR (./keys)
ssl-clean-keys:
	rm -f ${KEYDIR}/*.key ${KEYDIR}/*.csr ${KEYDIR}/*.crt ${KEYDIR}/*.srl ${KEYDIR}/*.pem


# ----------------
# :End:openssl keys:
# ----------------



# ---------------
# :Docker:Helpers:
# ---------------
# Build, run (host networking), then follow logs - docker start to finish.
# Vars: all docker-run vars (PREFIX, IMAGE_NAME, TAG, CONTAINER_NAME,
#   CONTAINER_DATA, LISTEN, LISTEN_PORT, FH_PRIORITY)
.PHONY: docker
docker: docker-build docker-run docker-logs

# Sync a repo subset into docker-build/ (rsync, no __pycache__) and build the
# image ${PREFIX}/${IMAGE_NAME}:${TAG} from there.
# Vars: PREFIX, IMAGE_NAME, TAG
.PHONY: docker-build
docker-build:
	rsync -qr --exclude='*/__pycache__/*' --delete-during LICENSE.txt ./entrypoint.sh ./src ./pyproject.toml ./Dockerfile ./docker-compose.yaml ./assets ./docs ./scripts docker-build/
	docker build ./docker-build -t ${PREFIX}/${IMAGE_NAME}:${TAG}

# Remove the built image and the docker-build/ directory.
# Vars: PREFIX, IMAGE_NAME, TAG
.PHONY: docker-clean
docker-clean:
	docker rmi -f ${PREFIX}/${IMAGE_NAME}:${TAG} || true
	rm -rf docker-build || true

# Build, then run the container with --net=host. Mounts CONTAINER_DATA at
# /foghorn/config/, /etc/hosts read-only, sets the priority label, and
# restarts unless-stopped.
# Vars: PREFIX, IMAGE_NAME, TAG, CONTAINER_NAME, CONTAINER_DATA, LISTEN,
#   LISTEN_PORT, FH_PRIORITY
.PHONY: docker-run
docker-run: docker-build
	docker rm -f ${CONTAINER_NAME} || true
	docker run -d --net=host -v ${CONTAINER_DATA}:/foghorn/config/ \
        --privileged \
		--name "${CONTAINER_NAME}" \
		--label "com.foghorn.priority=${FH_PRIORITY}" \
		-v /etc/hosts:/etc/hosts:ro \
		-e LISTEN=${LISTEN} \
		-e LISTEN_PORT=${LISTEN_PORT} \
        --restart unless-stopped \
        ${PREFIX}/${IMAGE_NAME}:${TAG}

# Port forwarding - run without --net=host, mapping host ports to the
# container's DNS (5335) and admin (5380) ports. DoT (1853) / DoH (8153) are
# exposed by the image but not mapped here.
# Vars: PREFIX, IMAGE_NAME, TAG, CONTAINER_NAME, CONTAINER_DATA, LISTEN,
#   LISTEN_PORT, UDPPORT, TCPPORT, ADMINPORT
.PHONY: docker-run-not-host
docker-run-not-host: docker-build
	docker rm -f ${CONTAINER_NAME} || true
	echo "using ${UDPPORT} and ${TCPPORT} from ${LISTEN_PORT}"
	docker run -d \
        --privileged \
		--name "${CONTAINER_NAME}" \
		-e LISTEN=${LISTEN} \
		-e LISTEN_PORT=${LISTEN_PORT} \
	    -v ${CONTAINER_DATA}:/foghorn/config/ \
		-p ${UDPPORT}:5335/udp \
		-p ${TCPPORT}:5335/tcp \
		-p ${ADMINPORT}:5380/tcp \
	 	-v /etc/hosts:/etc/hosts:ro \
		--restart unless-stopped \
		${PREFIX}/${IMAGE_NAME}:${TAG}

# Follow the running container's logs.
# Vars: CONTAINER_NAME (foghorn)
.PHONY: docker-logs
docker-logs:
	docker logs -f ${CONTAINER_NAME}

# Clean (removes the local venv!), build, then push the image.
# Vars: PREFIX, IMAGE_NAME, TAG, VENV
.PHONY: docker-ship
docker-ship: clean docker-build
	docker push ${PREFIX}/${IMAGE_NAME}:${TAG}

# ---------------
# :pypi:Packaging:
# ---------------

# Build the Python package (sdist + wheel) into dist/ using the venv build.
# Vars: VENV (./venv)
.PHONY: package-build
package-build: env-dev
	$(VENV)/bin/python -m build

# Upload the built distributions to PyPI (needs twine credentials, e.g.
# ~/.pypirc or env vars).
# Vars: VENV (./venv)
.PHONY: package-publish
package-publish: package-build
	$(VENV)/bin/twine upload dist/* --verbose

# Upload the built distributions to TestPyPI.
# Vars: VENV (./venv)
.PHONY: package-publish-dev
package-publish-dev: package-build
	$(VENV)/bin/twine upload --repository testpypi dist/* --verbose


# -------
# :Help:
# -------
# Print the built-in target summary (the default goal). Displays current
# values of VENV, KEYDIR, CNAME, SAN, PREFIX, IMAGE_NAME, TAG and SSL paths.
# Vars: none consumed for building - display only
.PHONY: help
help:
	@echo "Building, testing, and running:"
	@echo "  clean            - Remove venv/, var/, build/, docker-build/, dist/, coverage/schema artifacts, and temp files"
	@echo "  env              - Install the package into $(VENV) (creates the venv if missing)"
	@echo "  env-dev          - Install project in editable mode with dev dependencies into $(VENV)"
	@echo "  run              - Execute foghorn --config config/config.yaml using $(VENV)"
	@echo "  test             - Run pytest with coverage and update README coverage badge"
	@echo "  schema           - Regenerate assets/config-schema.json"

	@echo "DNSSEC helper:"
	@echo "  dnssec-sign-zone - Sign a DNS zone file with DNSSEC records (see target for ZONE/INPUT/OUTPUT args)"
	@echo "DNS UPDATE helpers:"
	@echo "  gen-tsig-key     - Generate a TSIG key for DNS UPDATE (optional: NAME=dynamic-key.example.com ALGO=hmac-sha256)"
	@echo "  gen-psk-token    - Removed: exits with TSIG-only guidance (PSK auth no longer supported)"

	@echo "Build and run containers:"
	@echo "  docker-build     - Build docker image ${PREFIX}/${IMAGE_NAME}:${TAG}"
	@echo "  docker-clean     - Remove docker image ${PREFIX}/${IMAGE_NAME}:${TAG}"
	@echo "  docker-logs      - Follow docker container logs"
	@echo "  docker-run       - Run docker container (ports 53/udp, 53/tcp, 5380/tcp)"
	@echo "  docker-run-not-host - Run docker container with explicit port mappings instead of --net=host"
	@echo "  docker           - Docker start to finish: build → run → logs"

	@echo "OpenSSL CA and signed certs:"
	@echo "  ssl-ca           - Generate only the CA key and certificate under ${KEYDIR} (.crt)"
	@echo "  ssl-ca-pem       - Generate a PEM-encoded CA certificate ${CA_PEM} for use as a trust anchor"
	@echo "  ssl-cert         - Generate a CA and server certificate/key pair under ${KEYDIR} for CN=${CNAME} with SAN=${SAN} (.crt/.key; add names via SAN_EXTRA=\"name1 name2 IP:1.2.3.4\"; server keys are ${KEY_PREFIX}_<cname>, set KEY_PREFIX= to rename)"
	@echo "  ssl-cert-pem     - Generate a combined server PEM (${SERVER_PEM}) containing cert + key, plus separate ${SERVER_CERT_PEM} / ${SERVER_KEY_PEM} for cert_file/key_file use"
	@echo "  ssl-client-cert - Generate a CA and client certificate/key pair (.crt/.key) with EKU=clientAuth + KU=digitalSignature (same CNAME/SAN/CA as ssl-cert)"
	@echo "  ssl-client-cert-pem - Generate a combined client PEM (${CLIENT_PEM}) containing cert + key, plus separate $(CLIENT_CERT_PEM) / $(CLIENT_KEY_PEM)"
	@echo "  ssl-clean-keys   - Remove generated CA and server key/cert files from ${KEYDIR}"

	@echo "Package targets:"
	@echo "  docker-ship      - Clean, build, and push docker image ${PREFIX}/${IMAGE_NAME}:${TAG}"
	@echo "  package-build    - Build the Python package into dist/"
	@echo "  package-publish  - Publish the package to pypi"
	@echo "  package-publish-dev - Publish the package to testpypi"
	@echo "  ui-bundle        - Build embedded single-file admin UI JS bundle for CDN use"
	@echo "  ui-bundle-runtime - Build runtime-only admin UI JS bundle (no embedded HTML/CSS)"

	@echo "Variable inspection:"
	@echo "  vars-print-all-all - Print all make variables (debug/introspection)"
	@echo "  vars-print-all     - Print grouped Foghorn-related variables (make/docker/SSL/Python)"
	@echo "  var-print-FOO      - Print a single variable named FOO"


# EOF
