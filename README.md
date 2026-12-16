# Tripwire Honeypot 🪤 

A small set of macOS shell scripts that pose as an open network service and record who connects. Each connecting IP is looked up so you can see its owner and location. An optional file watcher locks down files that look like app telemetry.

## Quick start

**Prerequisites:** macOS, plus the built-in `bash`, `perl` and `curl`. The file watcher also needs `fswatch` (`brew install fswatch`).

```bash
cd tripwire-honeypot
./run.sh
```

If `./run.sh` says "permission denied", run `chmod +x *.sh` once, then try again.

**Success looks like this:**

```
[+] Logs: /path/to/tripwire-honeypot/logs  (Ctrl-C to stop)
[+] Tripwire activated on port 8888...
```

To test it, open a second terminal and run this command. It is safe:

```bash
printf 'hello\n' | nc -w 1 127.0.0.1 8888
```

Press **Ctrl-C** to stop everything.

## Options

| Command | What it does |
|---|---|
| `./run.sh` | Honeypot only, on port 8888 |
| `TRIPWIRE_PORT=2222 ./run.sh` | Honeypot on a different port |
| `./run.sh --sentinel` | Also runs the file watcher. **Read the warnings first.** |

## Results

All logs go to `./logs/`. Only your user account can read them.

| File | Contents |
|---|---|
| `watcher_tripwire.log` | One entry per connection: time, caller IP (`PEER`), and what the caller sent |
| `watcher_analytics.log` | Owner of each caller IP (network/ASN), city, country, and whether it is a known cloud provider |
| `sentinel_filesystem.log` | Files the watcher flagged and locked (only with `--sentinel`) |

**How to read the results:**
- `AUTOMATED CLOUD INSTANCE: true` means the IP belongs to a cloud host, such as AWS, Google or DigitalOcean. That usually means a mass scanner.
- `false` with a home ISP means it may be a person probing you.
- `UNKNOWN` is normal for local or private IPs, such as `127.0.0.1` or `192.168.x.x`.

## Warnings

- **The file watcher changes your files.** `--sentinel` watches all of `$HOME` by default. It sets permissions to `000` on any file with "telemetry", "metrics", "analytics", "tracking" or similar in its name. This can break apps. Limit it to one folder with `SENTINEL_MONITOR_DIR=/some/folder ./run.sh --sentinel`. To undo a lock, run `chmod 644 <file>`.
- **The honeypot listens on all network interfaces.** Other machines on your network can connect to it. macOS may ask you to allow incoming connections.
- **Every caller IP is sent to ipinfo.io** for the lookup. That is a third-party service, used without an API key, so its rate limits apply.
- **Logs hold raw data from strangers.** Treat that data as untrusted.
- Ports below 1024, such as 22 or 80, need `sudo`.

## More detail

- Configuration, how it works, limits and testing: [TECHNICAL.md](TECHNICAL.md)

## Project history

This repository replaces an earlier version of the project. The scripts were rebuilt and updated for macOS. That update added a listener that records each caller's IP address, a single launcher script (`run.sh`), and local log storage that needs no `sudo`.
