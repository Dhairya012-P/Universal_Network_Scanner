# Changelog

All drafts of **Universal Network Scanner** are tracked here and tagged in Git.

## [v0.3-draft3] — Draft 3: Trusted Baseline & Rogue-Device Alerts
- Added **Trusted Baseline Persistence** (`save_baseline()`, `load_baseline()`) and CLI flags `--save-baseline [FILE]` / `--baseline [FILE]` (defaulting to `baseline.json`).
- Added **Baseline Diff Engine** (`compare_baseline()`) classifying devices as `TRUSTED`, `NEW` (unknown device), `MAC_CHANGED` (spoof alert with `expected_mac`), and `MISSING` (offline trusted host) across table, JSON, and CSV outputs.
- Added **Web API Baseline Endpoints** (`GET/POST/DELETE /api/baseline`) and automatic `baseline_report` diffing on `/api/scan` and `/api/scan?sync=1`.
- Added **`TRUST CURRENT LAN`** / **`CLEAR`** controls, `ALERTS` & `MISSING` filter tabs, radar alert highlights, and inline baseline diff badges in both the **Web Dashboard** and **Tkinter Desktop GUI**.
- Added **Local Interface Discovery** (`get_local_mac()`, `parse_ipconfig_mac()`, `parse_ip_link_mac()`, `parse_ifconfig_mac()`) so the scanning host (`YOU`) appears in scan results even though OS ARP tables omit the local IP.
- Expanded automated unit tests (`tests/test_wifi_scanner.py` + `tests/test_ui.py` — 28 tests) covering baseline save/load/diff, CLI flags, local MAC parsing, Web API endpoints, and GUI helpers.

## [v0.2-draft2] — Draft 2: Layer-2 Security & MAC Intelligence
- Added **ARP Spoofing / Duplicate-MAC Integrity Check** (`analyze_arp_integrity()`) flagging shared MACs across distinct IPs in CLI, Web UI (`ARP: CLEAN` / `ARP: SPOOF WARNING`), and Desktop GUI.
- Added **Randomized / Locally-Administered MAC Detection** (`is_randomized_mac()`) checking IEEE 802 bit `0x02` and tagging private Wi-Fi MACs (`RANDOMIZED`).
- Added **Built-in Offline OUI Vendor Lookup** (`OUI_VENDORS`, `lookup_mac_vendor()`) for common router, laptop, mobile, IoT, and VM manufacturers with zero external dependencies.
- Added cross-platform GitHub Actions CI (`.github/workflows/ci.yml`) running unit tests on Ubuntu, Windows, and macOS.

## [v0.1-draft1] — Draft 1: Baseline Scanner + Web & Desktop UI
- Real OS subnet mask auto-detection (`ipconfig`, `ip addr`, `ifconfig`) and default gateway inference.
- Concurrent ICMP ping sweep + TCP fallback probing (`80, 443, 445, 22`).
- Consistent uppercase `AA:BB:CC:DD:EE:FF` MAC normalization and invalid/broadcast ARP filtering.
- Full `argparse` CLI (`--json`, `--csv`, `-o`, `-w`, `-t`, `--ping-only`, `--force`, `--pause`, `--web`, `--gui`).
- Pure-stdlib Web Dashboard (`web_ui.py` + `static/index.html`) and Tkinter Desktop GUI (`desktop_ui.py`) with interactive radar scope and Host Inspector.
- 19 unit tests (`tests/test_wifi_scanner.py` + `tests/test_ui.py`).

## Upcoming Drafts
- `v0.4-draft4` (**Draft 4**): On-Demand Host Port Scan, RTT Latency & Service Exposure Rating
- `v1.0-draft5` (**Draft 5**): mDNS/SSDP Discovery & Standalone HTML/Markdown Audit Report Export
