# Technical Reference

Back to [README.md](README.md).

## Components

| Script | Role |
|---|---|
| `run.sh` | Launcher. Creates `./logs` (mode 700), sets log paths, starts the other scripts, and stops them all on Ctrl-C, on `SIGTERM`, or when one of them exits. |
| `tripwire.sh` | Honeypot listener. It accepts one TCP connection at a time and logs the caller's IP and payload. It then hands the IP to `analyze_watcher.sh` in the background. |
| `analyze_watcher.sh` | Takes an IPv4 address as its argument. It queries `https://ipinfo.io/<ip>/json` and appends a report. |
| `sentinel.sh` | Watches a folder with `fswatch` for created or updated files. It logs files whose names look like telemetry and runs `chmod 000` on them. |

## Data flow

1. `tripwire.sh` runs a short Perl script that listens on the port and accepts one connection.
2. Perl gets the caller IP from `accept()` and reads the payload.
3. Payload reading stops at 64 KiB, when the client closes, or after `TRIPWIRE_TIMEOUT` seconds. Nothing is sent back to the client.
4. Perl appends the entry to `TRIPWIRE_LOG`. The payload is stored byte-for-byte after a `RAW PAYLOAD (N bytes):` line. Use `N` to find where it ends, because a payload can contain text that looks like a log entry.
5. `tripwire.sh` passes only the caller IP to `analyze_watcher.sh`.
6. The analyzer appends a report to `WATCHER_ANALYTICS_LOG`. If the lookup failed, the report has a `LOOKUP FAILED` line with the reason instead of owner, location and cloud flag. Analyzers can overlap, so each one locks the log with `lockf` while it writes.

The listener uses Perl because macOS's BSD `nc` cannot report the caller's IP in listen mode. An `lsof` workaround missed fast connect-and-close clients. `/usr/bin/perl` ships with macOS.

## Configuration (environment variables)

| Variable | Default via `run.sh` | Default when a script runs directly | Used by |
|---|---|---|---|
| `LOG_DIR` | `./logs` (next to the scripts) | — | `run.sh` |
| `TRIPWIRE_PORT` | `8888` | `8888` | `tripwire.sh` |
| `TRIPWIRE_TIMEOUT` | `3` (whole seconds) | `3` | `tripwire.sh` |
| `TRIPWIRE_LOG` | `$LOG_DIR/watcher_tripwire.log` | `/var/log/watcher_tripwire.log` | `tripwire.sh`, `sentinel.sh` |
| `WATCHER_ANALYTICS_LOG` | `$LOG_DIR/watcher_analytics.log` | `/var/log/watcher_analytics.log` | `analyze_watcher.sh`, `sentinel.sh` |
| `SENTINEL_LOG` | `$LOG_DIR/sentinel_filesystem.log` | `/var/log/sentinel_filesystem.log` | `sentinel.sh` |
| `SENTINEL_MONITOR_DIR` | `$HOME` | `$HOME` | `sentinel.sh` |

On macOS, `/var/log` is root-only. Running a script directly without these variables needs `sudo`. Use `run.sh` or set the log variables to avoid that.

The log files are created with mode `600`. A log file that already exists is changed to `600`.

## Cloud-provider detection

`AUTOMATED CLOUD INSTANCE` is `true` when the `org` field from ipinfo.io matches one of these words, ignoring case: `amazon`, `google`, `digitalocean`, `linode`, `hetzner`, `ovh`, `azure`, `cloudflare`. The match is by keyword only. Other hosting providers report `false`.

## Sentinel rules

- **Never touched:** the three log files, wherever `TRIPWIRE_LOG`, `WATCHER_ANALYTICS_LOG` and `SENTINEL_LOG` point.
- **Skipped:** paths that contain `.cache`, `/Library/Caches/`, `.git/`, `node_modules` or `__pycache__`.
- **Flagged:** a path that matches any of the following, ignoring case:
  - `telemetry`
  - `analytics`
  - `metrics`
  - `tracking`
  - `.beacon`
  - `phoneHome`
  - `usage-data`, `usage_data` or `usagedata`
  - `crash-report`, `crash_report` or `crashreport`
- **Already locked:** a file with mode `000` is skipped. The sentinel's own `chmod` triggers an "Updated" event, so without this it would log the same file twice.
- **Action:** the file is logged as `WARNING`. If it is a regular file inside the monitored folder, it is also set to `chmod 000` and logged as `CRITICAL`.
- **Recovery record:** the original mode and inode are logged as `RECOVERY: mode=... inode=... file=...` before the `chmod`. Paths in the log are shell-quoted. If the record cannot be written, the file is not locked. See [Unlock a file](README.md#unlock-a-file).
- **Failures:** if a file cannot be locked, for example because it disappeared, the reason is logged and the watcher continues.
- **Not locked:** symlinks, files with more than one hard link, and files that resolve outside the monitored folder. These are logged as `WARNING: not quarantined` with the reason.

## Exit codes

| Script | Code 1 when |
|---|---|
| `tripwire.sh` | `perl` is not found, or `TRIPWIRE_LOG` cannot be written |
| `sentinel.sh` | `fswatch` or `perl` is not found |
| `analyze_watcher.sh` | The argument is not an IPv4 address, `WATCHER_ANALYTICS_LOG` cannot be set to mode `600`, or the ipinfo.io lookup fails: network error, HTTP error, timeout after 10 s, or a response that is not an IP record |

`run.sh` checks its scripts every second. If one exits, `run.sh` stops the rest and exits with that script's status, or `1` if the status was `0`. It exits with `130` on Ctrl-C and `143` on `SIGTERM`.

If the port cannot be bound, for example because it is in use, `tripwire.sh` does not exit. It retries every second, which shows up as silence after the startup message. Perl's error goes to stderr.

## Limitations

- **IPv4 only, one connection at a time.** The listening socket closes as soon as a client is accepted. Other clients are refused until that client is done, which can take up to `TRIPWIRE_TIMEOUT`, and the listener restarts.
- **Each IP lookup is a separate ipinfo.io request.** There is no cache, so repeat callers count against the rate limits again.
- **Private and loopback IPs** come back as `UNKNOWN` for owner and location.
- **The sentinel ignores files that already have mode `000`.** If something writes to a locked file again, nothing is logged.

## Testing

There is no automated test suite. Manual smoke test:

```bash
LOG_DIR=/tmp/tw-test TRIPWIRE_PORT=18888 ./run.sh &
sleep 1
printf 'GET / HTTP/1.0\r\n\r\n' | nc -w 1 127.0.0.1 18888
sleep 2
cat /tmp/tw-test/watcher_tripwire.log /tmp/tw-test/watcher_analytics.log
kill %1
```

Expected result: the tripwire log has an entry with `PEER: 127.0.0.1`, and the analytics log has a report for `127.0.0.1` with `UNKNOWN` owner and location. `kill %1` stops the launcher and its child processes.

Sentinel test, on a throwaway folder only:

```bash
mkdir -p /tmp/sentinel-test
LOG_DIR=/tmp/tw-test SENTINEL_MONITOR_DIR=/tmp/sentinel-test TRIPWIRE_PORT=18888 ./run.sh --sentinel &
sleep 2
echo x > /tmp/sentinel-test/app_telemetry.json
sleep 3
ls -l /tmp/sentinel-test
kill %1
```

Expected result: `app_telemetry.json` shows permissions `----------`.
