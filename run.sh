#!/usr/bin/env bash
# Launcher — starts the tripwire (and optionally the sentinel) with logs kept
# in ./logs, since /var/log is root-only on macOS. Ctrl-C stops everything.
#
# Usage: ./run.sh [--sentinel]
#   --sentinel  also run sentinel.sh. It chmod 000s matching files under
#               SENTINEL_MONITOR_DIR (default $HOME), which can break apps.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="${LOG_DIR:-${SCRIPT_DIR}/logs}"
mkdir -p "${LOG_DIR}"
chmod 700 "${LOG_DIR}"

export TRIPWIRE_LOG="${TRIPWIRE_LOG:-${LOG_DIR}/watcher_tripwire.log}"
export WATCHER_ANALYTICS_LOG="${WATCHER_ANALYTICS_LOG:-${LOG_DIR}/watcher_analytics.log}"
export SENTINEL_LOG="${SENTINEL_LOG:-${LOG_DIR}/sentinel_filesystem.log}"

chmod +x "${SCRIPT_DIR}"/*.sh

# Each job gets its own process group so stopping it also stops its
# children (perl listener, fswatch, analyzers).
set -m
PIDS=()
trap 'trap - EXIT INT TERM; for p in "${PIDS[@]}"; do kill -- "-${p}" 2>/dev/null || true; done' EXIT INT TERM

"${SCRIPT_DIR}/tripwire.sh" &
PIDS+=($!)

if [[ "${1:-}" == "--sentinel" ]]; then
    "${SCRIPT_DIR}/sentinel.sh" &
    PIDS+=($!)
fi

echo "[+] Logs: ${LOG_DIR}  (Ctrl-C to stop)"
wait
