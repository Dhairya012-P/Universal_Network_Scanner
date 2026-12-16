<h1 align="center">Universal Network Scanner</h1>

<p align="center">
  <strong>Zero-dependency Wi-Fi/LAN discovery &amp; Layer-2 security auditor — built purely with Python's standard library.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-4E6851?style=for-the-badge&logo=python&logoColor=DCC9A9">
  <img src="https://img.shields.io/badge/Dependencies-Zero-B83A2D?style=for-the-badge">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-4E6851?style=for-the-badge">
  <img src="https://img.shields.io/badge/License-MIT-DCC9A9?style=for-the-badge">
  <a href="https://github.com/Dhairya012-P/Universal_Network_Scanner/actions/workflows/ci.yml">
    <img src="https://github.com/Dhairya012-P/Universal_Network_Scanner/actions/workflows/ci.yml/badge.svg" alt="CI">
  </a>
</p>

> No `scapy`. No `flask`. No `npm`. No `sudo`.  
> One pure-Python tool with a **Web Dashboard**, a **Tkinter Desktop GUI**, and a **CLI** that finds quiet devices, flags randomized MACs, checks for duplicate-MAC spoofing, and alerts you when unknown or spoofed devices appear on your trusted Wi-Fi baseline.

---

## What Does This Tool Do? (In Simple Words)

Think of your Wi-Fi like a **hotel hallway** where every device has a room number (IP address) and an ID badge (MAC address).  
When you click **Scan**, this tool:
1. Finds your Wi-Fi range automatically (for example `192.168.1.0/24`).
2. "Knocks" on every room at the same time to see who answers.
3. Checks your computer's recent visitor list (the OS ARP cache) so even quiet/sleeping phones can be spotted.
4. Identifies **device brands** (or detects if a phone is wearing a **randomized privacy disguise**) and verifies that **no two devices share the same duplicate ID badge** (`ARP: CLEAN`).

---

## Preview

> *IP addresses, MAC addresses, and hostnames in these screenshots are intentionally blurred for privacy.*

### Web Dashboard (`python wifi_scanner.py --web`)
![Universal Network Scanner Web Dashboard](assets/web-dashboard.png)

### Host Inspector (Click any row or radar dot)
![Host Inspector View](assets/web-inspector.png)

### Desktop App (`python wifi_scanner.py --gui`)
![Universal Network Scanner Desktop GUI](assets/desktop-gui.png)

---

## Quick Start (3 Easy Steps)

### Step 1: Check Python
Make sure Python **3.8 or newer** is installed:
```bash
python --version
```

### Step 2: Download the Project
```bash
git clone https://github.com/Dhairya012-P/Universal_Network_Scanner.git
cd Universal_Network_Scanner
```

### Step 3: Run Any Mode You Like

#### Option A — Web Dashboard *(Recommended)*
```bash
python wifi_scanner.py --web
```
Starts a local server and opens **`http://127.0.0.1:8765/`** in your browser. Click **`SCAN`** to view the interactive radar map, search devices, inspect any row, or export JSON/CSV.

#### Option B — Desktop App Window (Tkinter)
```bash
python wifi_scanner.py --gui
```
Opens a standalone desktop window with the same radar map, device list, and export buttons.

#### Option C — Terminal / Command Line
```bash
# Auto-detect your Wi-Fi and scan it
python wifi_scanner.py

# Scan a specific subnet
python wifi_scanner.py 192.168.1.0/24

# Save results as JSON or CSV
python wifi_scanner.py --json -o devices.json
python wifi_scanner.py --csv -o devices.csv

# Save trusted baseline and compare later scans against it
python wifi_scanner.py --save-baseline baseline.json
python wifi_scanner.py --baseline baseline.json
```

---

## Understanding the Results (No Jargon!)

| Column / Badge | What It Means in Plain English |
|---|---|
| **`IP Address`** | The device's temporary "room number" on your Wi-Fi (e.g., `192.168.1.5`). |
| **`GW` Badge** | Stands for **Gateway**—this is your main **Wi-Fi Router**. |
| **`YOU` Badge** | Marks **your own computer** running the scan. |
| **`MAC Address`** | The device's hardware ID badge (formatted uniformly like `08:63:32:61:FB:C3`). |
| **`ACTIVE`** | The device **answered right away** when scanned—definitely online now. |
| **`CACHED`** | The device **didn't answer directly** (often a locked phone or laptop firewall), but your computer recently saw it on the network. |
| **`VENDOR`** | Brand name (e.g., `TP-Link`, `Apple`, `Intel`, `Raspberry Pi`) from our offline OUI list, or `Unknown` if unlisted. |
| **`RANDOMIZED`** | Modern phones/laptops wear a temporary **privacy disguise ID** on Wi-Fi so strangers can't track them. The scanner spots this automatically instead of guessing wrong. |
| **`ARP: CLEAN`** | Security check confirming no two IPs share the same MAC address (`ARP: SPOOF WARNING` flags possible **ARP spoofing / MITM**). |
| **`TRUSTED`** | Device matches a known IP + MAC saved in your trusted `baseline.json`. |
| **`NEW`** | Unknown device IP not present in your trusted baseline ("stranger on Wi-Fi" alert). |
| **`MAC_CHANGED`** | A known baseline IP answered with a **different MAC address** (possible spoof/replacement alert). |
| **`MISSING`** | A previously trusted device from `baseline.json` is currently offline. |
| **`Hostname`** | The device's readable name, or `Unknown` if the device doesn't share one. |

---

## Useful Command-Line Options

| Flag | What It Does | Example |
|---|---|---|
| `--web` | Launch the browser Web Dashboard | `python wifi_scanner.py --web` |
| `--gui` | Launch the Tkinter Desktop App | `python wifi_scanner.py --gui` |
| `--json` | Print results in JSON format | `python wifi_scanner.py --json` |
| `--csv` | Print results in CSV format | `python wifi_scanner.py --csv` |
| `-o FILE` | Save output directly to a file | `python wifi_scanner.py --json -o out.json` |
| `-w N` | Number of parallel workers (default: `64`) | `python wifi_scanner.py -w 100` |
| `-t SEC` | Wait time per host in seconds (default: `0.5`) | `python wifi_scanner.py -t 0.3` |
| `--ping-only` | Use only ICMP ping (skip TCP fallback checks) | `python wifi_scanner.py --ping-only` |
| `--force` | Allow scanning very large ranges (`> 4096` hosts) | `python wifi_scanner.py 10.0.0.0/16 --force` |
| `--save-baseline [FILE]` | Save discovered devices as trusted baseline JSON (default: `baseline.json`) | `python wifi_scanner.py --save-baseline` |
| `--baseline [FILE]` | Compare scan against a trusted baseline JSON file (default: `baseline.json`) | `python wifi_scanner.py --baseline baseline.json` |
| `--pause` | Wait for `Enter` before closing (handy on Windows double-click) | `python wifi_scanner.py --pause` |

---

## How It Works (Step-by-Step for Interviews / Viva)

1. **Subnet Detection:** Finds your local IP and reads your real subnet mask (`ipconfig` on Windows, `ip addr` on Linux, `ifconfig` on macOS) instead of blindly guessing `/24`.
2. **Parallel Probing:** Uses a `ThreadPoolExecutor` (64 workers by default) to send 1 ping—and if needed, quick TCP connection checks on ports `80, 443, 445, 22`—so firewalled devices still trigger ARP.
3. **ARP Table Inspection & Integrity Check:** Reads `/proc/net/arp` (Linux) or `arp -a` (Windows/macOS), includes your own active interface (`get_local_mac()` via `ipconfig /all` / `ip` / `ifconfig`) since OS ARP caches omit the local host, normalizes MACs to `AA:BB:CC:DD:EE:FF`, and checks for duplicate MACs across different IPs.
4. **MAC Intelligence & Reverse DNS:** Checks bit `0x02` for randomized MACs, looks up manufacturer OUI prefixes offline, and resolves hostnames concurrently.
5. **Trusted Baseline Diff:** Saves known LAN devices to `baseline.json` (`--save-baseline` or **Trust Current LAN** in the UI) and labels future scans as `TRUSTED`, `NEW`, `MAC_CHANGED`, or `MISSING`.

---

## Roadmap & Version Tags

| Version Tag | Draft | What It Adds | Status |
|---|---|---|---|
| `v0.1-draft1` | **Draft 1** | Baseline Scanner + Web Dashboard & Desktop GUI | Completed |
| `v0.2-draft2` | **Draft 2** | ARP Spoofing Check, Randomized MAC Detection & OUI Vendor Lookup | Completed |
| `v0.3-draft3` | **Draft 3** | Trusted Baseline (`baseline.json`) & Rogue/Missing Device Alerts | **Current** |
| `v0.4-draft4` | **Draft 4** | On-Demand Host Port Scan, RTT Latency & Exposure Rating | Planned |
| `v1.0-draft5` | **Draft 5** | mDNS/SSDP Discovery & Standalone HTML/Markdown Audit Report | Planned |

See [CHANGELOG.md](CHANGELOG.md) for full release notes.

---

## Project Structure

```text
Universal_Network_Scanner/
├── .github/workflows/
│   └── ci.yml               # Cross-platform GitHub Actions test workflow
├── wifi_scanner.py          # Core scanner engine, Draft 2/3 checks & CLI
├── web_ui.py                # Built-in Python web server + async & baseline API
├── desktop_ui.py            # Native Tkinter desktop GUI app
├── static/
│   └── index.html           # Web Dashboard frontend (HTML/CSS/JS, zero CDN)
├── assets/
│   ├── web-dashboard.png    # Web Dashboard output preview
│   ├── web-inspector.png    # Host Inspector output preview
│   └── desktop-gui.png      # Desktop Tkinter GUI output preview
├── tests/
│   ├── test_wifi_scanner.py # Unit tests for scanner, parsers, Draft 2 & Draft 3 checks
│   └── test_ui.py           # Unit tests for Web API, baseline endpoints & Desktop GUI helpers
├── pyproject.toml           # Optional package install config (pip install -e .)
├── requirements.txt         # Notes zero external dependencies
├── CHANGELOG.md             # Version history across drafts/phases
├── DRAFT_NOTES.md           # Notes for this draft
├── LICENSE                  # MIT License
└── README.md                # This guide
```

---

## Running the Automated Tests

```bash
python -m unittest discover -s tests -v
```

*(Optional)* Install as a global terminal command:
```bash
pip install -e .
wifi-scanner --web
```

---

## FAQ & Troubleshooting

- **Why does a scan take ~10–12 seconds?**  
  Checking 254 addresses with timeouts takes a few seconds even in parallel. You can speed it up with `-w 128 -t 0.3`.
- **Why do some devices show `Unknown` for Hostname or Vendor?**  
  Many phones don't register local DNS names. Under `VENDOR`, `RANDOMIZED` means the device uses a privacy-disguised MAC; `Unknown` means a real factory MAC whose prefix isn't in our compact offline table yet.
- **Why shouldn't I open `static/index.html` directly by double-clicking it?**  
  An HTML file alone cannot scan your network. Always run `python wifi_scanner.py --web` (or `python web_ui.py`).
- **Can this scan someone else's network over the internet?**  
  No—ARP only works on your **local Wi-Fi / LAN** (same router/switch).

---

## Intended Use & Ethics

Intended for **learning cybersecurity, troubleshooting home/lab Wi-Fi, and local network inventory**.  
Only scan networks that you own or have explicit permission to assess.

---

## License

MIT License — see [LICENSE](LICENSE).

---

## Built By

**Dhairya Poojara** (`@Dhairya012-P`)  
*B.Tech Computer Science (Cyber Security)*

Focused on building practical, lightweight cybersecurity tools and full-stack software from first principles—understanding how protocols behave underneath before reaching for heavy frameworks.

- **GitHub:** [github.com/Dhairya012-P](https://github.com/Dhairya012-P)
- **Other Projects:** [Breathwise-AI](https://github.com/Dhairya012-P/Breathwise-AI) · [HackBaroda](https://github.com/Dhairya012-P/HackBaroda) · [event-registration-system](https://github.com/Dhairya012-P/event-registration-system)
