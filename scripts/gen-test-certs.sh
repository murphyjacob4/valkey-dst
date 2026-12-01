#!/bin/sh
# Copyright (c) Valkey Contributors
# All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# Generate ephemeral P-256 test TLS certificates for valkey-dst into suites/certs/.
# Validity spans 1999-01-01..2099-01-01 so certificates verify cleanly under both
# Shadow's Year-2000 simulated clock and host wall-clock unit tests.
#
# Usage:
#   ./scripts/gen-test-certs.sh           # generate only if any cert/key is missing
#   ./scripts/gen-test-certs.sh --force   # regenerate unconditionally

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$REPO_ROOT/suites/certs"

FORCE=0
if [ "${1:-}" = "--force" ]; then
    FORCE=1
elif [ "$#" -gt 0 ]; then
    echo "usage: $0 [--force]" >&2
    exit 2
fi

if [ "$FORCE" -eq 0 ] &&
   [ -f "$OUT_DIR/ca.crt" ] && [ -f "$OUT_DIR/ca.key" ] &&
   [ -f "$OUT_DIR/server.crt" ] && [ -f "$OUT_DIR/server.key" ] &&
   [ -f "$OUT_DIR/server2.crt" ] && [ -f "$OUT_DIR/server2.key" ] &&
   [ -f "$OUT_DIR/client.crt" ] && [ -f "$OUT_DIR/client.key" ]; then
    exit 0
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "gen-test-certs.sh: openssl not found in PATH" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/valkey-dst-certs.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "$TMP_DIR/newcerts" "$OUT_DIR"
: > "$TMP_DIR/index.txt"
echo "1000" > "$TMP_DIR/serial"

SERVER_SANS="IP:127.0.0.1, DNS:localhost, DNS:valkey-dst"
i=1
while [ "$i" -le 20 ]; do
    SERVER_SANS="$SERVER_SANS, IP:11.0.0.$i"
    i=$((i + 1))
done

cat > "$TMP_DIR/openssl.cnf" <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = $TMP_DIR
database          = \$dir/index.txt
new_certs_dir     = \$dir/newcerts
serial            = \$dir/serial
private_key       = \$dir/ca.key
certificate       = \$dir/ca.crt
default_md        = sha256
policy            = policy_loose
unique_subject    = no
preserve          = no
copy_extensions   = none

[ policy_loose ]
organizationName  = optional
commonName        = supplied

[ req ]
distinguished_name = req_dn
prompt             = no

[ req_dn ]
O  = Valkey DST Test
CN = Valkey DST Test

[ v3_ca ]
subjectKeyIdentifier   = hash
basicConstraints       = critical, CA:TRUE, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign

[ v3_server ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid
basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature
extendedKeyUsage       = serverAuth, clientAuth
subjectAltName         = $SERVER_SANS

[ v3_client ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid
basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature
extendedKeyUsage       = clientAuth
subjectAltName         = DNS:valkey-dst-client, IP:11.0.0.10, IP:127.0.0.1
EOF

STARTDATE="19990101000000Z"
ENDDATE="20990101000000Z"

gen_key() {
    openssl ecparam -name prime256v1 -genkey -noout -out "$1"
    chmod 600 "$1"
}

# 1. Self-signed Test CA (1999..2099)
gen_key "$TMP_DIR/ca.key"
openssl req -new -sha256 -config "$TMP_DIR/openssl.cnf" \
    -key "$TMP_DIR/ca.key" \
    -subj "/O=Valkey DST Test/CN=Valkey DST Test CA" \
    -out "$TMP_DIR/ca.csr"
openssl ca -batch -notext -selfsign -config "$TMP_DIR/openssl.cnf" \
    -keyfile "$TMP_DIR/ca.key" \
    -in "$TMP_DIR/ca.csr" \
    -extensions v3_ca \
    -startdate "$STARTDATE" -enddate "$ENDDATE" \
    -out "$TMP_DIR/ca.crt" 2>/dev/null

# 2. Signed leaf certificates (server, server2 for hot rotation, client for mTLS)
issue_leaf() {
    name="$1"
    cn="$2"
    ext="$3"
    gen_key "$TMP_DIR/${name}.key"
    openssl req -new -sha256 -config "$TMP_DIR/openssl.cnf" \
        -key "$TMP_DIR/${name}.key" \
        -subj "/O=Valkey DST Test/CN=${cn}" \
        -out "$TMP_DIR/${name}.csr"
    openssl ca -batch -notext -config "$TMP_DIR/openssl.cnf" \
        -in "$TMP_DIR/${name}.csr" \
        -extensions "$ext" \
        -startdate "$STARTDATE" -enddate "$ENDDATE" \
        -out "$TMP_DIR/${name}.crt" 2>/dev/null
}

issue_leaf server  "valkey-dst"         v3_server
issue_leaf server2 "valkey-dst-rotated" v3_server
issue_leaf client  "valkey-dst-client"  v3_client

# Install atomically into suites/certs/
for f in ca.crt ca.key server.crt server.key server2.crt server2.key client.crt client.key; do
    cp "$TMP_DIR/$f" "$OUT_DIR/$f.tmp.$$"
    mv "$OUT_DIR/$f.tmp.$$" "$OUT_DIR/$f"
done
