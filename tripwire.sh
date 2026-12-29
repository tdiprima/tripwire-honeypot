#!/usr/bin/env bash
# Honeypot listener — captures raw payloads from anything connecting to a decoy port.
# Logs connection data and passes the caller IP to analyze_watcher.sh for OSINT lookup.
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

# Accept one connection, read up to 64 KiB of payload, giving up after
# CAPTURE_SECONDS, append the entry to the log, then print the peer IP. Never
# sends anything back. Perl writes the log because bash would alter the payload
# (NUL bytes, trailing newlines). Exits 3 if the log cannot be written.
# shortcut: IPv4 only, one connection at a time; use a forking listener if scans pile up.
CAPTURE_ONE='
use Socket; use IO::Socket::INET; use IO::Select; use POSIX "strftime";
my ($port, $secs, $log) = @ARGV;
my $srv = IO::Socket::INET->new(LocalPort => $port, Listen => 5, ReuseAddr => 1, Proto => "tcp")
    or die "[-] cannot listen on port $port: $!\n";
my ($c, $addr) = $srv->accept or exit 1;
close $srv;
# From accept(), not peerhost(): that is blank if the client already reset
my $peer = inet_ntoa((sockaddr_in($addr))[1]);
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
# Timestamp taken AFTER connection arrives, not before
my $time = strftime("%Y-%m-%d %H:%M:%S", localtime);
my $line = "=" x 41;
# The byte count marks where the payload ends, whatever it contains
my $entry = "$line\nTIMESTAMP: $time\nPEER: $peer\n"
    . "RAW PAYLOAD (" . length($buf) . " bytes):\n$buf\n$line\n";
my $lh;
unless (open($lh, ">>:raw", $log) and print {$lh} $entry and close $lh) {
    warn "[-] cannot write $log: $!\n";
    exit 3;
}
print "$peer\n";
'

echo "[+] Tripwire activated on port ${LISTEN_PORT}..."

while true; do
    PEER=$(perl -e "${CAPTURE_ONE}" "${LISTEN_PORT}" "${CAPTURE_SECONDS}" "${LOG_FILE}") || {
        [[ $? -ne 3 ]] || exit 1  # log not writable: stop, do not lose captures
        sleep 1  # bind failed (port busy?) — don't spin
        continue
    }

    # Kick off async analysis without blocking the listener
    "${SCRIPT_DIR}/analyze_watcher.sh" "${PEER}" &
done
