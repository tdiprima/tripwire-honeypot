#!/usr/bin/env bash
# Honeypot listener — captures raw payloads from anything connecting to a decoy port.
# Logs connection data and passes payload to analyze_watcher.sh for OSINT lookup.
#
# Uses macOS's built-in /usr/bin/perl instead of nc: BSD nc on macOS cannot
# report the connecting peer's IP, which the analysis step needs.

set -euo pipefail

LISTEN_PORT="${TRIPWIRE_PORT:-8888}"
LOG_FILE="${TRIPWIRE_LOG:-/var/log/watcher_tripwire.log}"
CAPTURE_SECONDS="${TRIPWIRE_TIMEOUT:-3}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v perl &> /dev/null; then
    echo "[-] perl is required but not installed." >&2
    exit 1
fi

touch "${LOG_FILE}"
chmod 600 "${LOG_FILE}"

# Accept one connection, print the peer IP on line 1, then up to 64 KiB of
# payload, giving up after CAPTURE_SECONDS. Never sends anything back.
# shortcut: IPv4 only, one connection at a time; use a forking listener if scans pile up.
CAPTURE_ONE='
use IO::Socket::INET; use IO::Select;
my ($port, $secs) = @ARGV;
my $srv = IO::Socket::INET->new(LocalPort => $port, Listen => 5, ReuseAddr => 1, Proto => "tcp")
    or die "[-] cannot listen on port $port: $!\n";
my $c = $srv->accept or exit 1;
close $srv;
print $c->peerhost, "\n";
my $sel = IO::Select->new($c);
my $end = time + $secs;
my $buf = "";
while (length($buf) < 65536) {
    my $left = $end - time;
    last if $left <= 0 or !$sel->can_read($left);
    my $room = 65536 - length($buf);
    my $n = sysread($c, my $chunk, $room < 4096 ? $room : 4096);
    last unless $n;
    $buf .= $chunk;
}
close $c;
print $buf;
'

echo "[+] Tripwire activated on port ${LISTEN_PORT}..."

while true; do
    CAPTURE=$(perl -e "${CAPTURE_ONE}" "${LISTEN_PORT}" "${CAPTURE_SECONDS}") || {
        sleep 1  # bind failed (port busy?) — don't spin
        continue
    }
    # Timestamp taken AFTER connection arrives, not before
    TIMESTAMP=$(date +"%Y-%m-%d %H:%M:%S")
    PEER=$(head -n 1 <<< "${CAPTURE}")
    RAW_DATA=$(tail -n +2 <<< "${CAPTURE}")

    {
        echo "========================================="
        echo "TIMESTAMP: ${TIMESTAMP}"
        echo "PEER: ${PEER}"
        echo "RAW PAYLOAD:"
        echo "${RAW_DATA}"
        echo "========================================="
    } >> "${LOG_FILE}"

    # Kick off async analysis without blocking the listener.
    # Peer IP goes first so the analyzer picks it over any IP inside the payload.
    printf '%s\n%s\n' "${PEER}" "${RAW_DATA}" | "${SCRIPT_DIR}/analyze_watcher.sh" &
done
