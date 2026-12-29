#!/usr/bin/env bash
# Watcher analysis engine — extracts IPs from captured payloads, looks up
# ASN/geo data via ipinfo.io, and flags known cloud providers as automated.

set -euo pipefail

LOG_FILE="${WATCHER_ANALYTICS_LOG:-/var/log/watcher_analytics.log}"

# Read full multi-line payload from stdin (not just first line)
INCOMING_PAYLOAD=$(cat)

# Pull the first IP-shaped string out of the payload
DETECTED_IP=$(echo "${INCOMING_PAYLOAD}" | grep -oE '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | head -n 1) || true

if [[ -z "${DETECTED_IP}" ]]; then
    exit 0
fi

# Append stdin as one block. Analyzers run in parallel, so hold a lock on the
# log itself for the whole write.
append_report() {
    lockf -k "${LOG_FILE}" tee -a "${LOG_FILE}" > /dev/null
}

lookup_failed() {
    echo "[-] Lookup failed for ${DETECTED_IP}: $1" >&2
    append_report <<EOF
--- WATCHER REPORT ---
TARGET IP: ${DETECTED_IP}
LOOKUP FAILED: $1
TIMESTAMP: $(date +"%Y-%m-%d %H:%M:%S")
----------------------
EOF
    exit 1
}

# Query routing data to find the owner. -f turns HTTP errors into failures.
NETWORK_INFO=$(curl -sSf --max-time 10 "https://ipinfo.io/${DETECTED_IP}/json" 2>&1) ||
    lookup_failed "${NETWORK_INFO##*$'\n'}"

# Every real answer has an "ip" field; a redirect or error page does not
if [[ "${NETWORK_INFO}" != *'"ip"'* ]]; then
    lookup_failed "unexpected response from ipinfo.io"
fi

# BSD grep (macOS) lacks -P; use sed for JSON field extraction
ASN=$(echo "${NETWORK_INFO}" | sed -n 's/.*"org"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
GEO=$(echo "${NETWORK_INFO}" | sed -n 's/.*"city"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
COUNTRY=$(echo "${NETWORK_INFO}" | sed -n 's/.*"country"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')

ASN="${ASN:-UNKNOWN}"
GEO="${GEO:-UNKNOWN}"
COUNTRY="${COUNTRY:-UNKNOWN}"

# Flag known cloud ASNs vs. residential origin
IS_BOT=false
if echo "${ASN}" | grep -Eiq "amazon|google|digitalocean|linode|hetzner|ovh|azure|cloudflare"; then
    IS_BOT=true
fi

append_report <<EOF
--- WATCHER REPORT ---
TARGET IP: ${DETECTED_IP}
ORIGIN ASN: ${ASN}
LOCATION: ${GEO}, ${COUNTRY}
AUTOMATED CLOUD INSTANCE: ${IS_BOT}
TIMESTAMP: $(date +"%Y-%m-%d %H:%M:%S")
----------------------
EOF
