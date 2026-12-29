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
NAMES=()

start() {
    "${SCRIPT_DIR}/$1" &
    PIDS+=($!)
    NAMES+=("$1")
}

stop_all() {
    trap - EXIT INT TERM
    for p in ${PIDS[@]+"${PIDS[@]}"}; do kill -- "-${p}" 2>/dev/null || true; done
    wait 2>/dev/null || true
}
trap stop_all EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start tripwire.sh
if [[ "${1:-}" == "--sentinel" ]]; then
    start sentinel.sh
fi

echo "[+] Logs: ${LOG_DIR}  (Ctrl-C to stop)"

# Workers run until stopped, so any exit is a failure, even with status 0.
# Polls because macOS's bash 3.2 has no `wait -n`.
while true; do
    for i in "${!PIDS[@]}"; do
        kill -0 "${PIDS[$i]}" 2>/dev/null && continue
        STATUS=0
        wait "${PIDS[$i]}" || STATUS=$?
        echo "[-] ${NAMES[$i]} exited unexpectedly (status ${STATUS}). Stopping." >&2
        [[ "${STATUS}" -ne 0 ]] || STATUS=1
        exit "${STATUS}"
    done
    # Background sleep: a foreground one would take Ctrl-C away from this script
    sleep 1 &
    wait $! || true
done
