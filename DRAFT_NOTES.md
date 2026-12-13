# Draft 1 — Baseline Universal Network Scanner (Core + Tri-Color Web & Desktop UI)

## What `draft1` Contains

`draft1` is the complete baseline release of **Universal Network Scanner** built purely with the Python 3.8+ standard library (zero external dependencies, no admin/root privileges required).

### Files Included
- `wifi_scanner.py` — Core cross-platform (Windows / Linux / macOS) LAN/Wi-Fi scanner & CLI:
  - Auto-detects active subnet prefix length (`ipconfig`, `ip addr`, `ifconfig`) and default gateway (`infer_gateway_ip()`).
  - Concurrent ICMP ping sweep + TCP fallback probing (`80, 443, 445, 22`) to discover ICMP-blocked devices.
  - OS ARP cache reader (`/proc/net/arp` + `arp -a`) with uppercase `AA:BB:CC:DD:EE:FF` MAC normalization and invalid/broadcast MAC filtering.
  - Thread-safe concurrent reverse DNS hostname resolution.
  - Real-time `progress_callback` milestones (`probing`, `arp`, `dns`, `done`).
  - Full `argparse` CLI (`--json`, `--csv`, `-o/--output`, `-w/--workers`, `-t/--timeout`, `--ping-only`, `--force`, `--pause`, `--web`, `--gui`).
- `web_ui.py` & `static/index.html` — Local Web Dashboard (`ThreadingHTTPServer`):
  - Asymmetric Split-Instrument UI using the `#4E6851` (Sage) / `#DCC9A9` (Sand) / `#B83A2D` (Terracotta) palette.
  - Interactive SVG Constellation / Radar Scope with bidirectional hover/click sync to the host ledger.
  - Async scan jobs (`POST /api/scan` → `202` + `GET /api/scan/<job_id>` polling) and `?sync=1` support.
  - Collapsible `Parameters & Export` tray and click-to-reveal Host Inspector (`Esc`/`×` to dismiss).
- `desktop_ui.py` — Native Tkinter Desktop GUI mirroring the same `#4E6851` / `#DCC9A9` / `#B83A2D` split-instrument layout, `tk.Canvas` radar scope, `ttk.Treeview` ledger, right-click copy menu, and background worker thread.
- `tests/test_wifi_scanner.py` & `tests/test_ui.py` — 19 `unittest` unit tests covering scanner logic, parsers, CLI flags, Web API endpoints, and Desktop UI helpers.
- `pyproject.toml`, `requirements.txt`, `README.md` — Packaging metadata and documentation.

### Status
- All **19 baseline unit tests** pass (`python -m unittest discover -s tests -v`).
- **Not yet included in `draft1`:** Phase 1+ security intelligence (ARP spoofing duplicate-MAC check, randomized MAC detection, OUI vendor lookup, baseline diff, port audit, or report export).
