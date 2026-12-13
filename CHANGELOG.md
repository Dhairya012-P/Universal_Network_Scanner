# Changelog

All notable drafts and phases for **Universal Network Scanner** are tracked here and tagged in Git.

## [v0.2-phase1] — Phase 1: Layer-2 Security & MAC Intelligence (`draft2`)
- Added **ARP Spoofing / Duplicate-MAC Integrity Check** (`analyze_arp_integrity()`) flagging shared MACs across distinct IPs in CLI, Web UI (`ARP: CLEAN` / `ARP: SPOOF WARNING`), and Desktop GUI.
- Added **Randomized / Locally-Administered MAC Detection** (`is_randomized_mac()`) checking IEEE 802 bit `0x02` and tagging private Wi-Fi MACs (`RANDOMIZED`).
- Added **Built-in Offline OUI Vendor Lookup** (`OUI_VENDORS`, `lookup_mac_vendor()`) for common router, laptop, mobile, IoT, and VM manufacturers with zero external dependencies.
- Added cross-platform GitHub Actions CI (`.github/workflows/ci.yml`) running unit tests on Ubuntu, Windows, and macOS.

## [v0.1-draft1] — Baseline Scanner + Web & Desktop UI (`draft1`)
- Real OS subnet mask auto-detection (`ipconfig`, `ip addr`, `ifconfig`) and default gateway inference.
- Concurrent ICMP ping sweep + TCP fallback probing (`80, 443, 445, 22`).
- Consistent uppercase `AA:BB:CC:DD:EE:FF` MAC normalization and invalid/broadcast ARP filtering.
- Full `argparse` CLI (`--json`, `--csv`, `-o`, `-w`, `-t`, `--ping-only`, `--force`, `--pause`, `--web`, `--gui`).
- Pure-stdlib Web Dashboard (`web_ui.py` + `static/index.html`) and Tkinter Desktop GUI (`desktop_ui.py`) with interactive radar scope and Host Inspector.
- 19 unit tests (`tests/test_wifi_scanner.py` + `tests/test_ui.py`).

## Upcoming Phases
- `v0.3-phase2`: Trusted Baseline (`baseline.json`) & Rogue/Missing Device Diff Alerts
- `v0.4-phase3`: On-Demand Host Port Scan, RTT Latency & Service Exposure Rating
- `v1.0-phase4`: mDNS/SSDP Discovery & Standalone HTML/Markdown Audit Report Export
