# Universal Wi-Fi / LAN Scanner

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-blue.svg">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-success.svg">
  <img src="https://img.shields.io/badge/Dependencies-None-brightgreen.svg">
  <img src="https://img.shields.io/badge/License-MIT-yellow.svg">
</p>

A lightweight, cross-platform Wi-Fi/LAN scanner built entirely with Python's standard library. The scanner discovers active devices on the local network by performing concurrent ICMP ping sweeps, reading the operating system's ARP cache, and resolving hostnames without requiring external libraries, administrator privileges, or packet crafting.

---

## Features

- Cross-platform support
  - Windows
  - Linux
  - macOS

- Pure Python Standard Library

- No external dependencies

- Automatic local subnet detection

- Manual subnet scanning

- Concurrent ICMP ping sweep

- ARP cache inspection

- Reverse DNS hostname resolution

- Clean tabular output

- Graceful interruption handling

---

## How It Works

The scanner performs the following operations:

1. Detects the local subnet automatically or accepts a subnet as a command-line argument.
2. Performs a concurrent ICMP ping sweep across all hosts.
3. Reads the operating system's ARP cache to identify responsive devices.
4. Resolves hostnames using reverse DNS lookups.
5. Displays discovered devices in a formatted table.

---

## Requirements

- Python 3.x

No additional packages are required.

---

## Installation

Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/wifi-network-scanner.git
```

Move into the project

```bash
cd wifi-network-scanner
```

---

## Usage

Automatically detect the local subnet

```bash
python wifi_scanner.py
```

Scan a specific subnet

```bash
python wifi_scanner.py 192.168.1.0/24
```

---

## Example Output

```text
[*] Scanning 192.168.1.0/24 (254 hosts)...

IP Address        MAC Address          Hostname
----------------------------------------------------------------------
192.168.1.1       AA:BB:CC:DD:EE:FF    Router
192.168.1.5       11:22:33:44:55:66    Desktop
192.168.1.10      77:88:99:AA:BB:CC    Unknown
```

---

## Repository Structure

```
wifi-network-scanner/
│
├── wifi_scanner.py
├── README.md
├── requirements.txt
├── LICENSE
└── .gitignore
```

---

## Technical Details

| Property | Value |
|----------|-------|
| Language | Python |
| Dependencies | None |
| Platforms | Windows, Linux, macOS |
| Concurrency | ThreadPoolExecutor |
| Network Discovery | ICMP Ping + ARP Cache |
| Hostname Resolution | Reverse DNS |

---

## Limitations

- Discovers devices present in the operating system's ARP cache.
- Reverse DNS depends on hostname availability.
- Devices blocking ICMP requests may not appear.
- Results depend on operating system networking behavior.

---

## Intended Use

This project is intended for:

- Network administration
- Educational purposes
- Local network inventory
- Network troubleshooting
- Cybersecurity learning

Only scan networks that you own or are explicitly authorized to assess.

---

## License

This project is licensed under the MIT License.

---

## Author

**Dhairya Poojara**

B.Tech Computer Science (Cyber Security)

GitHub: https://github.com/Dhairya012-P