# Universal Network Scanner

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-blue.svg">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-success.svg">
  <img src="https://img.shields.io/badge/Dependencies-None-brightgreen.svg">
  <img src="https://img.shields.io/badge/License-MIT-yellow.svg">
</p>

A beginner-friendly, cross-platform **Wi-Fi / LAN device scanner** written using **only Python's built-in standard library**. It shows every phone, laptop, and router connected to your local Wi-Fi—through a **Web Dashboard**, a **Desktop Window**, or the **Terminal**—without installing extra packages or needing administrator/root access.

---

## What Does This Tool Do? (In Simple Words)

Think of your Wi-Fi like a **hotel hallway** where every device has a room number (its IP address).  
When you click **Scan**, this tool:
1. Finds your Wi-Fi range automatically (for example `192.168.1.0/24`).
2. "Knocks" on every room at the same time to see who answers.
3. Checks your computer's recent visitor list (the OS ARP cache) so even quiet/sleeping phones can be spotted.
4. Looks up device names and displays everything on a **live radar map and table**.

---

## Preview

### Web Dashboard (`python wifi_scanner.py --web`)
![Universal Network Scanner Web Dashboard](assets/web-dashboard.png)

### Host Inspector (Click any row or radar dot)
![Host Inspector View](assets/web-inspector.png)

### Desktop App (`python wifi_scanner.py --gui`)
![Universal Network Scanner Desktop GUI](assets/desktop-gui.png)

---

## Why Use This Project?

- **Zero Setup / No `pip install`:** Uses only built-in Python modules (`socket`, `subprocess`, `ipaddress`, `http.server`, `tkinter`).
- **Works Everywhere:** Runs on Windows, Linux, and macOS.
- **No Admin / `sudo` Required:** Uses safe OS-level tools (`ping`, `arp -a`, standard sockets).
- **3 Ways to Run:** Browser Web Dashboard, Native Desktop App, or Command Line.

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
This starts a local server, opens **`http://127.0.0.1:8765/`** in your browser, and lets you click **`SCAN`** to view the interactive radar map, search devices, click any row to inspect details, or export JSON/CSV.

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
```

---

## Understanding the Results (No Jargon!)

| Column / Tag | What It Means in Plain English |
|---|---|
| **`IP Address`** | The device's temporary "room number" on your Wi-Fi (e.g., `192.168.1.5`). |
| **`GW` Badge** | Stands for **Gateway**—this is your main **Wi-Fi Router**. |
| **`YOU` Badge** | Marks **your own computer** running the scan. |
| **`MAC Address`** | The device's hardware ID tag (formatted uniformly like `08:63:32:61:FB:C3`). |
| **`ACTIVE`** | The device **answered right away** when scanned—definitely online now. |
| **`CACHED`** | The device **didn't answer directly** (often a locked phone or laptop firewall), but your computer recently saw it on the network. |
| **`Hostname`** | The device's readable name (e.g., `Harry-s-S23-FE.bbrouter`), or `Unknown` if the device doesn't share a name. |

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
| `--pause` | Wait for `Enter` before closing (handy on Windows double-click) | `python wifi_scanner.py --pause` |

---

## How It Works (Step-by-Step for Interviews / Viva)

1. **Subnet Detection:** Finds your local IP and reads your real subnet mask (`ipconfig` on Windows, `ip addr` on Linux, `ifconfig` on macOS) instead of blindly guessing `/24`.
2. **Parallel Probing:** Uses a `ThreadPoolExecutor` (64 workers by default) to send 1 ping—and if needed, quick TCP connection checks on ports `80, 443, 445, 22`—so firewalled devices still trigger ARP.
3. **ARP Table Inspection:** Reads `/proc/net/arp` (Linux) or `arp -a` (Windows/macOS), filters out broadcast/multicast/invalid entries, and normalizes all MACs to uppercase `AA:BB:CC:DD:EE:FF`.
4. **Reverse DNS Lookup:** Resolves hostnames concurrently using a thread-safe socket timeout.

---

## Project Structure (What Each File Does)

```text
Universal_Network_Scanner/
├── wifi_scanner.py          # Core scanner engine & CLI entry point
├── web_ui.py                # Built-in Python web server + async scan API
├── desktop_ui.py            # Native Tkinter desktop GUI app
├── static/
│   └── index.html           # Web Dashboard frontend (HTML/CSS/JS, zero CDN)
├── assets/
│   ├── web-dashboard.png    # Web Dashboard output preview
│   ├── web-inspector.png    # Host Inspector output preview
│   └── desktop-gui.png      # Desktop Tkinter GUI output preview
├── tests/
│   ├── test_wifi_scanner.py # Unit tests for core scanning & OS parsers
│   └── test_ui.py           # Unit tests for Web API & Desktop GUI helpers
├── pyproject.toml           # Optional package install config (pip install -e .)
├── requirements.txt         # Notes zero external dependencies
├── DRAFT_NOTES.md           # Version notes for this release
├── LICENSE                  # MIT License
└── README.md                # This guide
```

---

## Running the Automated Tests

You don't need `pytest`—run Python's built-in test runner:

```bash
python -m unittest discover -s tests -v
```

*(Optional)* Install as a global terminal command:
```bash
pip install -e .
# Then run from anywhere:
wifi-scanner --web
```

---

## FAQ & Troubleshooting

- **Why does a scan take ~10–12 seconds?**  
  Checking 254 addresses with timeouts takes a few seconds even in parallel. You can speed it up with `-w 128 -t 0.3`.
- **Why do some devices show `Unknown` for Hostname?**  
  Many mobile phones and smart TVs don't register names with your router's local DNS.
- **Why shouldn't I open `static/index.html` directly by double-clicking it?**  
  An HTML file alone cannot scan your network. Always run `python wifi_scanner.py --web` (or `python web_ui.py`) so Python performs the real scan.
- **Can this scan someone else's network over the internet?**  
  No—ARP only works on your **local Wi-Fi / LAN** (same router/switch), which makes it safe and focused for local administration.

---

## Intended Use & Ethics

Intended for **learning cybersecurity, troubleshooting home/lab Wi-Fi, and local network inventory**.  
Only scan networks that you own or have explicit permission to assess.

---

## License

MIT License — see [LICENSE](LICENSE).

---

## Author

**Dhairya Poojara** — B.Tech Computer Science (Cyber Security) · [GitHub](https://github.com/Dhairya012-P)
