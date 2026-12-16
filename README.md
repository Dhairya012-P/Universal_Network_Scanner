<p align="center">
  <img src="assets/banner.png" alt="Universal Network Scanner — Zero-Dependency LAN & Layer-2 Auditor" width="100%" />
</p>

---

<p align="center">
  <img src="https://img.shields.io/badge/PYTHON-3.8%2B-000000?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.8+" />
  <img src="https://img.shields.io/badge/DEPENDENCIES-ZERO-000000?style=for-the-badge" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/PLATFORM-WINDOWS%20%7C%20LINUX%20%7C%20MACOS-000000?style=for-the-badge" alt="Windows | Linux | macOS" />
  <img src="https://img.shields.io/badge/RELEASE-V0.3--DRAFT3-000000?style=for-the-badge" alt="v0.3-draft3" />
  <img src="https://img.shields.io/badge/LICENSE-MIT-000000?style=for-the-badge" alt="MIT License" />
  <a href="https://github.com/Dhairya012-P/Universal_Network_Scanner/actions/workflows/ci.yml">
    <img src="https://img.shields.io/badge/CI-GITHUB%20ACTIONS-000000?style=for-the-badge&logo=githubactions&logoColor=white" alt="CI" />
  </a>
</p>

> **No `scapy`. No `flask`. No `npm`. No `sudo`.**  
> *Most scanners wrap everything in 40 dependencies and call it a day. This strips the layers off until it's just Python's standard library, your OS, and raw network logic — shipping a **Web Dashboard**, **Desktop GUI**, and **CLI** that spot quiet hosts, flag randomized MACs, catch duplicate-MAC spoofing, and alert you when strangers appear on your trusted Wi-Fi.*

---

<h2 align="center">
  <em><strong>Visual Showcase</strong></em>
</h2>

<p align="center">
  <em>All IP addresses, MAC addresses, and hostnames in preview screenshots are blurred for privacy.</em>
</p>

### 1. Web Dashboard (`python wifi_scanner.py --web`)
*Interactive topology radar, `TRUST CURRENT LAN` baseline snapshot, live `TRUSTED` / `NEW` / `MAC_CHANGED` / `MISSING` badges, and `ARP: CLEAN` integrity check.*

<p align="center">
  <img src="assets/web-dashboard.png" alt="Universal Network Scanner Web Dashboard (Draft 3)" width="96%" />
</p>

### 2. Host Inspector & Spoof Alert Detail
*Click any row or radar dot to inspect full host telemetry, `BASELINE` status, and `EXPECTED MAC` mismatch details.*

<p align="center">
  <img src="assets/web-inspector.png" alt="Host Inspector View (Draft 3)" width="96%" />
</p>

### 3. Native Desktop App (`python wifi_scanner.py --gui`)
*Matching Tkinter instrument with radar scope, baseline diff column, and one-click JSON/CSV export.*

<p align="center">
  <img src="assets/desktop-gui.png" alt="Universal Network Scanner Desktop GUI (Draft 3)" width="96%" />
</p>

### 4. Terminal CLI (`python wifi_scanner.py --baseline baseline.json`)
*Scriptable terminal mode with clean table, `--json`, and `--csv` output.*

<p align="center">
  <img src="assets/cli-terminal.png" alt="CLI Baseline Diff Output" width="90%" />
</p>

---

<h2 align="center">
  <em><strong>What Does This Tool Do?</strong></em>
</h2>

Think of your Wi-Fi like a **hotel hallway** where every device has a room number (IP address) and an ID badge (MAC address). When you click **SCAN**, this tool:

1. **Detects your real Wi-Fi range automatically** (reading your actual subnet mask instead of guessing `/24`), plus identifies your **router (`GW`)** and **your own PC (`YOU`)**.
2. **"Knocks" on every host concurrently** using ICMP pings and TCP fallback probes (`80, 443, 445, 22`) and checks your OS ARP cache so quiet/firewalled phones still show up (`ACTIVE` vs `CACHED`).
3. **Audits Layer-2 identity** — identifies offline device brands (Apple, Samsung, TP-Link, Intel, Raspberry Pi, etc.), flags **`RANDOMIZED`** privacy MACs, and verifies no two IPs share a duplicate MAC (`ARP: CLEAN` vs `ARP: SPOOF WARNING`).
4. **Compares against your Trusted Baseline (`baseline.json`)** — snapshot your safe LAN with **`TRUST CURRENT LAN`** (`--save-baseline`) and catch strangers (`NEW`), MAC swaps (`MAC_CHANGED`), or offline trusted hosts (`MISSING`).

---

<h2 align="center">
  <em><strong>Quick Start</strong></em>
</h2>

```bash
# 1. Verify Python 3.8+
python --version

# 2. Clone the repository
git clone https://github.com/Dhairya012-P/Universal_Network_Scanner.git
cd Universal_Network_Scanner
```

### Launch Any Mode
```bash
# Option A — Web Dashboard (Recommended, opens http://127.0.0.1:8765/)
python wifi_scanner.py --web

# Option B — Native Desktop App (Tkinter)
python wifi_scanner.py --gui

# Option C — Terminal CLI
python wifi_scanner.py
python wifi_scanner.py 192.168.1.0/24
python wifi_scanner.py --save-baseline baseline.json
python wifi_scanner.py --baseline baseline.json
python wifi_scanner.py --json -o devices.json
python wifi_scanner.py --csv -o devices.csv
```

---

<h2 align="center">
  <em><strong>Understanding the Badges &amp; Results</strong></em>
</h2>

| Column / Badge | What It Means |
|---|---|
| **`GW`** | Your **Gateway / Wi-Fi Router**. |
| **`YOU`** | **Your own machine** running the scan (resolved directly from your active OS interface). |
| **`ACTIVE`** | Answered ICMP ping or TCP fallback probe directly — online right now. |
| **`CACHED`** | Didn't answer directly (firewall / sleeping phone / AP isolation), spotted in your OS ARP cache. |
| **`VENDOR`** | Brand from the built-in offline OUI table, or `Unknown` if unlisted. |
| **`RANDOMIZED`** | Device is using a locally-administered privacy MAC address (`0x02` bit set). |
| **`ARP: CLEAN`** | Confirms no two IPs share the same MAC (`ARP: SPOOF WARNING` flags possible **ARP spoofing / MITM**). |
| **`TRUSTED`** | Matches a known IP + MAC saved in `baseline.json`. |
| **`NEW`** | Unknown IP not present in `baseline.json` (*stranger on Wi-Fi* alert). |
| **`MAC_CHANGED`** | A saved baseline IP answered with a **different MAC address** (*spoof / swap* alert). |
| **`MISSING`** | A trusted device from `baseline.json` is currently offline. |

---

<h2 align="center">
  <em><strong>CLI Reference</strong></em>
</h2>

| Flag | What It Does | Example |
|---|---|---|
| `--web` | Launch the browser Web Dashboard | `python wifi_scanner.py --web` |
| `--gui` | Launch the Tkinter Desktop App | `python wifi_scanner.py --gui` |
| `--json` | Print results in JSON format | `python wifi_scanner.py --json` |
| `--csv` | Print results in CSV format | `python wifi_scanner.py --csv` |
| `-o FILE` | Save output directly to a file | `python wifi_scanner.py --json -o out.json` |
| `-w N` | Number of parallel workers (default: `64`) | `python wifi_scanner.py -w 64` |
| `-t SEC` | Wait time per host in seconds (default: `0.5`) | `python wifi_scanner.py -t 0.5` |
| `--ping-only` | Use only ICMP ping (skip TCP fallback checks) | `python wifi_scanner.py --ping-only` |
| `--force` | Allow scanning large ranges (`> 4096` hosts) | `python wifi_scanner.py 192.168.32.0/19 --force` |
| `--save-baseline [FILE]` | Save discovered devices as trusted baseline JSON (default: `baseline.json`) | `python wifi_scanner.py --save-baseline` |
| `--baseline [FILE]` | Compare scan against a trusted baseline JSON file (default: `baseline.json`) | `python wifi_scanner.py --baseline baseline.json` |
| `--pause` | Wait for `Enter` before closing (Windows double-click) | `python wifi_scanner.py --pause` |

---

<h2 align="center">
  <em><strong>How It Works</strong></em>
</h2>

1. **Subnet & Local Interface Detection:** Reads your real OS subnet mask (`ipconfig` on Windows, `ip addr` on Linux, `ifconfig` on macOS) and resolves your active local MAC (`get_local_mac()`) so your own machine (`YOU`) is never missing from results.
2. **Parallel Probing:** Uses `ThreadPoolExecutor` (64 workers default) to send 1 ICMP ping — and quick TCP connection probes on ports `80, 443, 445, 22` — so firewalled devices still populate ARP.
3. **ARP Table Inspection & Integrity Check:** Reads `/proc/net/arp` (Linux) or `arp -a` (Windows/macOS), normalizes MACs to `AA:BB:CC:DD:EE:FF`, and checks for duplicate MACs across different IPs.
4. **MAC Intelligence & Reverse DNS:** Checks bit `0x02` for randomized MACs, looks up OUI vendor prefixes offline, and resolves hostnames concurrently.
5. **Trusted Baseline Diff:** Saves known LAN devices to `baseline.json` (`--save-baseline` or **TRUST CURRENT LAN**) and labels future scans as `TRUSTED`, `NEW`, `MAC_CHANGED`, or `MISSING`.

---

<h2 align="center">
  <em><strong>Roadmap &amp; Version Tags</strong></em>
</h2>

| Version Tag | Draft | What It Adds | Status |
|---|---|---|---|
| `v0.1-draft1` | **Draft 1** | Baseline Scanner + Web Dashboard & Desktop GUI | Completed |
| `v0.2-draft2` | **Draft 2** | ARP Spoofing Check, Randomized MAC Detection & OUI Vendor Lookup | Completed |
| `v0.3-draft3` | **Draft 3** | Trusted Baseline (`baseline.json`), Local Host Discovery & Rogue Alerts | **Current** |
| `v0.4-draft4` | **Draft 4** | On-Demand Host Port Scan, RTT Latency & Exposure Rating | Planned |
| `v1.0-draft5` | **Draft 5** | mDNS/SSDP Discovery & Standalone HTML/Markdown Audit Report | Planned |

See [CHANGELOG.md](CHANGELOG.md) for full release notes.

---

<h2 align="center">
  <em><strong>Project Structure &amp; Tests</strong></em>
</h2>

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
│   ├── banner.png           # Project hero banner
│   ├── web-dashboard.png    # Web Dashboard output preview (blurred)
│   ├── web-inspector.png    # Host Inspector output preview (blurred)
│   ├── desktop-gui.png      # Desktop Tkinter GUI output preview (blurred)
│   └── cli-terminal.png     # CLI baseline diff terminal preview (blurred)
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

```bash
# Run all 28 unit tests (Windows, Linux, macOS)
python -m unittest discover -s tests -v
```

---

## Intended Use & Ethics

Intended for **learning cybersecurity, troubleshooting home/lab Wi-Fi, and local network inventory**.  
Only scan networks that you own or have explicit permission to assess.  
*(Note: Public/university Wi-Fi networks often enable AP/client isolation, which blocks peer-to-peer probes at the access point.)*

---

<p align="center">
  <strong>Built by <a href="https://github.com/Dhairya012-P">Dhairya Poojara (KAI)</a></strong> · <em>B.Tech CS (Cyber Security) @ Karnavati University</em><br/>
  <sub>Zero-dependency cybersecurity tools &amp; full-stack systems — <a href="https://github.com/Dhairya012-P/Breathwise-AI">Breathwise-AI</a> · <a href="https://github.com/Dhairya012-P/HackBaroda">HackBaroda</a> · <a href="https://github.com/Dhairya012-P/event-registration-system">event-registration-system</a></sub>
</p>
