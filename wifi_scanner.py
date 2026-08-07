#!/usr/bin/env python3
"""
Universal Wi-Fi/LAN scanner - Windows / Linux / macOS.
Pure standard library: no scapy, no pip installs, no sudo.

Usage:
    python wifi_scanner.py                  # auto-detect local /24
    python wifi_scanner.py 192.168.1.0/24   # explicit range
"""

import concurrent.futures
import ipaddress
import os
import platform
import re
import socket
import subprocess
import sys

IS_WINDOWS = platform.system().lower() == "windows"
IS_LINUX   = platform.system().lower() == "linux"
IS_MAC     = platform.system().lower() == "darwin"


def get_default_network():
    """Auto-detect the local subnet (UDP connect or fallback to local IP)."""
    # Attempt 1: UDP connect to public IP (picks default route without sending data)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
    except Exception:
        pass

    # Attempt 2: Local hostname fallback for offline network
    try:
        local_ip = socket.gethostbyname(socket.gethostname())
        if local_ip and not local_ip.startswith("127."):
            return str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
    except Exception:
        pass

    return "192.168.1.0/24"


def ping(ip):
    """One ping per host to populate the OS ARP cache (flags differ per OS)."""
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", "500", str(ip)]
    elif IS_MAC:
        cmd = ["ping", "-c", "1", "-W", "500", str(ip)]    # ms on macOS
    else:
        cmd = ["ping", "-c", "1", "-W", "1", str(ip)]      # sec on Linux
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=1.5)
    except (subprocess.TimeoutExpired, OSError):
        pass


def get_arp_table():
    """Return {ip: mac} from the OS ARP table."""
    entries = {}

    # Linux: read /proc directly - no subprocess, no privileges needed
    if IS_LINUX and os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp") as f:
                next(f)  # skip header
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                        entries[parts[0]] = parts[3]
        except OSError:
            pass
        if entries:
            return entries

    # Generic fallback: `arp -a` works on Windows, macOS, and Linux
    ip_re  = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
    mac_re = r"((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})"
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True,
                             text=True, timeout=5).stdout
        for line in out.splitlines():
            ip_m = re.search(ip_re, line)
            mac_m = re.search(mac_re, line)
            if ip_m and mac_m:
                entries[ip_m.group(1)] = mac_m.group(1).upper()
    except (OSError, subprocess.TimeoutExpired):
        pass

    return entries


def get_hostname(ip):
    # Set short timeout so reverse DNS lookups don't hang if DNS server is slow
    socket.setdefaulttimeout(1.0)
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError, TimeoutError):
        return "Unknown"


def scan(network):
    net = ipaddress.ip_network(network, strict=False)
    hosts = list(net.hosts())
    print(f"[*] Scanning {net} ({len(hosts)} hosts)...\n")

    # 1) Parallel ping sweep to fill the ARP cache
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        list(pool.map(ping, hosts))

    # 2) Read ARP table
    raw_arp = get_arp_table()

    # 3) Filter ARP table: keep only valid unicast hosts within the target subnet
    arp = {}
    for ip_str, mac in raw_arp.items():
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj in net
                and ip_obj != net.network_address
                and ip_obj != net.broadcast_address
                and not ip_obj.is_multicast
            ):
                arp[ip_str] = mac
        except ValueError:
            continue

    # 4) Parallel hostname resolution
    names = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
        futs = {pool.submit(get_hostname, ip): ip for ip in arp}
        for fut in concurrent.futures.as_completed(futs):
            names[futs[fut]] = fut.result()

    # 5) Print results
    print(f"{'IP Address':<18}{'MAC Address':<20}{'Hostname'}")
    print("-" * 70)
    if not arp:
        print("[!] No active devices found on this network range.")
    else:
        for ip, mac in sorted(arp.items(), key=lambda x: ipaddress.ip_address(x[0])):
            print(f"{ip:<18}{mac:<20}{names.get(ip, 'Unknown')}")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else get_default_network()
    try:
        scan(target)
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")
        sys.exit(1)

    # Pause so window stays open when double-clicked from Windows File Explorer
    try:
        input("\nPress Enter to exit...")
    except (EOFError, KeyboardInterrupt):
        pass
