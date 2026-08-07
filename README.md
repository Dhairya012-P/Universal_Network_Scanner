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
git clone https://github.com/Dhairya012-P/Universal_Network_Scanner.git
```

Move into the project

```bash
cd Universal_Network_Scanner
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

IP Address        MAC Address         Hostname
----------------------------------------------------------------------
192.168.1.1       08-63-32-61-FB-C3   RTK_GW.bbrouter
192.168.1.6       60-57-C8-A3-78-1E   Namaste.bbrouter
192.168.1.10      2A-B3-FE-62-28-82   Avadh-s-A55.bbrouter
192.168.1.15      FE-01-48-37-63-AE   Vishesh-s-F16.bbrouter
192.168.1.26      FE-05-94-BA-74-FD   Harry-s-S23-FE.bbrouter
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
