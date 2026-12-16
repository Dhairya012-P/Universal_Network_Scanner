# Draft 3 — Universal Network Scanner (Trusted Baseline & Rogue-Device Alerts)

## What `draft3` Contains

`draft3` builds on `draft2` and adds **Trusted Baseline & Rogue-Device Alerts** (*"Who is a stranger on my Wi-Fi?"*) using **100% pure Python standard library**:

### New Features Added in Draft 3
1. **Baseline Save & Load (`save_baseline()`, `load_baseline()`):**
   - Snapshots trusted LAN devices into JSON (`baseline.json` by default) with schema version, target subnet, UTC timestamp, and normalized MAC addresses.
   - CLI flags: `--save-baseline [FILE]` (defaults to `baseline.json`) and `--baseline [FILE]` (defaults to `baseline.json`).
2. **Baseline Diff Engine (`compare_baseline()`):**
   - Compares any new scan against the saved trusted baseline and labels every device:
     - `TRUSTED`: Known IP and matching MAC address.
     - `NEW`: Unknown IP address not present in the baseline (stranger / rogue device alert).
     - `MAC_CHANGED`: Known IP answering with a different MAC address (spoof alert, records `expected_mac`).
     - `MISSING`: Previously trusted device absent from the current scan (offline trusted host).
3. **Web UI & Desktop GUI Integration (`web_ui.py`, `static/index.html`, `desktop_ui.py`):**
   - Added **`TRUST CURRENT LAN`** and **`CLEAR`** baseline controls in both the Web Dashboard and Tkinter Desktop GUI.
   - Added `GET /api/baseline`, `POST /api/baseline`, and `DELETE /api/baseline` endpoints plus automatic `baseline_report` diffing on `/api/scan`.
   - Added inline baseline badges (`TRUSTED`, `NEW`, `MAC_CHANGED`, `MISSING`), `ALERTS` / `MISSING` filter tabs, and Host Inspector `BASELINE` / `EXPECTED MAC` details.
4. **Local Interface Discovery (`get_local_mac()`):**
   - Automatically resolves your own machine's active interface MAC (`ipconfig /all`, `ip link`, `ifconfig`, or `uuid.getnode()` fallback) when inside the scanned subnet so the **`YOU`** host always appears alongside discovered peers (since OS ARP tables omit the local host).

### Planned Next Drafts
- **Draft 4:** On-demand host port scan, RTT latency, & service banner hygiene rating
- **Draft 5:** mDNS/SSDP discovery & standalone HTML/Markdown audit report export
