# Universal Network Scanner

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-blue.svg">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-success.svg">
  <img src="https://img.shields.io/badge/Dependencies-None-brightgreen.svg">
  <img src="https://img.shields.io/badge/License-MIT-yellow.svg">
</p>

A lightweight, cross-platform Wi-Fi/LAN scanner built entirely with Python's standard library. It discovers active devices on your local network using concurrent ICMP ping sweeps, lightweight TCP fallback probes, OS ARP cache inspection, and reverse DNS lookups—without external dependencies or administrator privileges.

---

## Features

- **Cross-platform support:** Windows, Linux, and macOS
- **Zero external dependencies:** Pure Python standard library
- **Real subnet detection:** Reads the active interface's netmask (`ipconfig`, `ip addr`, or `ifconfig`) with `/24` fallback
- **ICMP + TCP fallback probing:** Triggers ARP resolution even for devices that drop ICMP requests
- **Normalized ARP output:** Consistent uppercase `AA:BB:CC:DD:EE:FF` MAC formatting with stale/invalid MAC filtering
- **Flexible output:** Clean table (default), `--json`, `--csv`, and `-o/--output` file export
- **Safe CLI:** `argparse` validation, large-subnet guard (`--force` to override), and non-blocking exit by default (`--pause` optional)

---

## How It Works

1. Detects the local IP and subnet mask automatically, or accepts an explicit CIDR subnet.
2. Runs concurrent ICMP echo probes (plus optional quick TCP probes on ports `80, 443, 445, 22`) to populate the OS ARP cache and mark active responders.
3. Reads and normalizes the OS ARP table (`/proc/net/arp` on Linux or `arp -a`), filtering out multicast, broadcast, and invalid MAC entries.
4. Resolves hostnames concurrently via reverse DNS lookups.
5. Prints a formatted table, JSON, or CSV report.

---

## Requirements

- Python 3.x (no additional packages required)

---

## Installation

```bash
git clone https://github.com/Dhairya012-P/Universal_Network_Scanner.git
cd Universal_Network_Scanner
```

Optional editable install as a CLI command:

```bash
pip install -e .
```

---

## Usage

### Command Line (CLI)

Auto-detect the local subnet:

```bash
python wifi_scanner.py
```

### Web Dashboard UI

Launch the local browser dashboard (pure Python `http.server`):

```bash
python wifi_scanner.py --web
# or directly:
python web_ui.py
```

### Desktop GUI

Launch the native Tkinter desktop window:

```bash
python wifi_scanner.py --gui
# or directly:
python desktop_ui.py
```

Scan a specific subnet:

```bash
python wifi_scanner.py 192.168.1.0/24
```

Export results to JSON or CSV:

```bash
python wifi_scanner.py 192.168.1.0/24 --json -o devices.json
python wifi_scanner.py 192.168.1.0/24 --csv
```

Additional options:

```text
--ping-only         Skip TCP fallback probes and use ICMP only
-w, --workers N     Number of concurrent probe workers (default: 64)
-t, --timeout SEC   Per-host probe timeout in seconds (default: 0.5)
--force             Allow scanning subnets larger than 4096 hosts
--pause             Wait for Enter before exiting (useful on double-click)
```

---

## Example Output

```text
[*] Scanning 192.168.1.0/24 (254 hosts)...

IP Address        MAC Address         Status       Hostname
---------------------------------------------------------------------------
192.168.1.1       08:63:32:61:FB:C3   active       RTK_GW.bbrouter
192.168.1.6       60:57:C8:A3:78:1E   active       Namaste.bbrouter
192.168.1.10      2A:B3:FE:62:28:82   arp-cached   Avadh-s-A55.bbrouter
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Repository Structure

```text
Universal_Network_Scanner/
├── wifi_scanner.py
├── web_ui.py
├── desktop_ui.py
├── static/
│   └── index.html
├── tests/
│   ├── test_wifi_scanner.py
│   └── test_ui.py
├── pyproject.toml
├── requirements.txt
├── README.md
├── LICENSE
└── .gitignore
```

---

## Limitations

- Operates on the local Layer-2 broadcast domain (ARP tables do not cross routers).
- Reverse DNS depends on local DNS/PTR availability.
- Devices that drop both ICMP and TCP probes and are absent from the ARP cache will not appear.

---

## Intended Use

Intended for network administration, local inventory, troubleshooting, and authorized cybersecurity learning. Only scan networks you own or have explicit permission to assess.

---

## License

MIT License.

---

## Author

**Dhairya Poojara** — [GitHub](https://github.com/Dhairya012-P)
