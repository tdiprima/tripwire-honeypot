#!/usr/bin/env bash
# Local filesystem sentinel — monitors home directory for suspicious file writes
# that look like telemetry, analytics, or tracking activity.
# Uses fswatch (macOS) for real-time filesystem event detection.

set -euo pipefail

MONITOR_DIR="${SENTINEL_MONITOR_DIR:-$HOME}"
SENTINEL_LOG="${SENTINEL_LOG:-/var/log/sentinel_filesystem.log}"
# Same defaults as the scripts that write these logs
TRIPWIRE_LOG="${TRIPWIRE_LOG:-/var/log/watcher_tripwire.log}"
WATCHER_ANALYTICS_LOG="${WATCHER_ANALYTICS_LOG:-/var/log/watcher_analytics.log}"

if ! command -v fswatch &> /dev/null; then
    echo "[-] fswatch required. Install with:" >&2
    echo "    brew install fswatch" >&2
    exit 1
fi

if ! command -v perl &> /dev/null; then
    echo "[-] perl is required but not installed." >&2
    exit 1
fi

# chmod 000 through an open descriptor, so the file that was checked is the
# file that gets locked. Logs the original mode and inode first, because they are
# needed for recovery. Dies with the reason if the file cannot be locked.
QUARANTINE='
use strict; use warnings; use Fcntl;
my ($file, $dir, $log, $shown) = @ARGV;
sub real_path {
    my $buf = "\0" x 1024;
    fcntl($_[0], 50, $buf) or die "cannot resolve path: $!\n";  # 50 = F_GETPATH (macOS)
    return unpack("Z*", $buf);
}
my $flags = O_NOFOLLOW | O_NONBLOCK;  # NONBLOCK: do not hang on a FIFO
my $fh;
sysopen($fh, $file, O_RDONLY | $flags)
    or sysopen($fh, $file, O_WRONLY | $flags)
    or die "cannot open without following links: $!\n";
sysopen(my $dh, $dir, O_RDONLY) or die "cannot open monitored directory: $!\n";
-f $fh or die "not a regular file\n";
# A hard link can share its permissions with a file outside the directory
my ($inode, $mode, $links) = (stat $fh)[1, 2, 3];
$links == 1 or die "file has multiple hard links\n";
$mode &= 07777 or die "already locked\n";
(my $root = real_path($dh)) =~ s{/*\z}{/};
index(real_path($fh), $root) == 0 or die "outside monitored directory\n";
open(my $lh, ">>", $log) or die "cannot record original mode: $!\n";
(printf {$lh} "RECOVERY: mode=%04o inode=%s file=%s\n", $mode, $inode, $shown)
    && close($lh) or die "cannot record original mode: $!\n";
chmod(0, $fh) or die "chmod failed: $!\n";
'

touch "${SENTINEL_LOG}"
chmod 600 "${SENTINEL_LOG}"

echo "[+] Local sentinel active. Monitoring ${MONITOR_DIR}..."

fswatch --print0 --recursive --event Created --event Updated "${MONITOR_DIR}" | while IFS= read -r -d '' FILE; do
    # Never lock our own logs. -ef compares the actual file, so relative paths,
    # symlinks and letter case do not matter.
    if [[ "${FILE}" -ef "${SENTINEL_LOG}" || "${FILE}" -ef "${TRIPWIRE_LOG}" ||
          "${FILE}" -ef "${WATCHER_ANALYTICS_LOG}" ]]; then
        continue
    fi

    # Skip known-safe development noise
    if echo "${FILE}" | grep -qE '\.cache|/Library/Caches/|\.git/|node_modules|__pycache__'; then
        continue
    fi

    # Flag files that look like telemetry or tracking — match specific telemetry patterns,
    # not overly broad terms like "config" which catch legitimate files
    if echo "${FILE}" | grep -qiE 'telemetry|analytics|metrics|tracking|\.beacon|phoneHome|usage[-_]?data|crash[-_]?report'; then
        # Our own chmod 000 fires another Updated event; skip files already quarantined
        if [[ -f "${FILE}" && "$(stat -f %Lp "${FILE}")" == "0" ]]; then
            continue
        fi

        # Shell-quoted, so a newline in a name cannot fake a log line
        printf -v SHOWN '%q' "${FILE}"
        CURRENT_TIME=$(date +"%H:%M:%S")
        echo "[${CURRENT_TIME}] WARNING: suspicious file activity: ${SHOWN}" >> "${SENTINEL_LOG}"

        if [[ -f "${FILE}" ]]; then
            if REASON=$(perl -e "${QUARANTINE}" -- "${FILE}" "${MONITOR_DIR}" "${SENTINEL_LOG}" "${SHOWN}" 2>&1); then
                echo "[${CURRENT_TIME}] CRITICAL: quarantined ${SHOWN}, permissions zeroed." >> "${SENTINEL_LOG}"
            else
                echo "[${CURRENT_TIME}] WARNING: not quarantined ${SHOWN}: ${REASON}" >> "${SENTINEL_LOG}"
            fi
        fi
    fi
done
