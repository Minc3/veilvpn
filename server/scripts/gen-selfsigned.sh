#!/usr/bin/env bash
set -euo pipefail

# Ensure private key is never created world/group readable (no chmod race)
umask 077

DOMAIN="${1:-vpn.example.com}"
OUT_DIR="${2:-./certs}"

if [[ ! "$DOMAIN" =~ ^[a-zA-Z0-9.-]+$ ]]; then
  echo "error: invalid domain name '$DOMAIN'" >&2
  exit 2
fi

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

if [[ "$DOMAIN" == "localhost" ]]; then
  SAN="DNS:localhost,IP:127.0.0.1"
elif [[ "$DOMAIN" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  SAN="IP:${DOMAIN}"
else
  SAN="DNS:${DOMAIN}"
fi

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$OUT_DIR/privkey.pem" \
  -out "$OUT_DIR/fullchain.pem" \
  -days 365 -nodes \
  -subj "/CN=${DOMAIN}" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=${SAN}"

chmod 600 "$OUT_DIR/privkey.pem"
chmod 644 "$OUT_DIR/fullchain.pem"

SPKI_PIN=$(openssl x509 -in "$OUT_DIR/fullchain.pem" -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | base64)

echo "Generated self-signed TLS cert in ${OUT_DIR} for ${DOMAIN}"
echo "SPKI Pin (paste into VeilVPN Android app): sha256/${SPKI_PIN}"
