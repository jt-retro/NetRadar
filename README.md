# NetRadar

A live 3D globe that shows which apps on your Windows PC are connecting to where in the world, in real time.

## Features

- Live globe of every outbound connection, grouped by app
- Per-app bandwidth, connection counts, and remote hosts (reverse DNS)
- Watch specific IPs, reveal an app's `.exe` in Explorer, or close an app
- Export a JSON snapshot report

## Quick Start (Windows)

1. Install [Python 3.10+](https://www.python.org/downloads/) (check **Add to PATH**).
2. Open a terminal in this folder and run:
   ```powershell
   pip install -r requirements.txt
   ```
3. Double-click **`Launch_NetRadar.bat`**.

NetRadar runs only on `127.0.0.1:8766` and is not reachable from other devices.

## Privacy

Locations are looked up via [ip-api.com](https://ip-api.com) (free, no key). Results are cached locally in `geoip_cache.json`, which never leaves your PC and is excluded from Git.

## License

MIT
