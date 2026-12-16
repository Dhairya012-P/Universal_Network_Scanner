#!/usr/bin/env python3
"""
Universal Network Scanner - Windows / Linux / macOS.
Pure Python standard library: no external packages or root privileges required.

Usage:
    python wifi_scanner.py                      # auto-detect local subnet
    python wifi_scanner.py 192.168.1.0/24       # explicit CIDR range
    python wifi_scanner.py --json               # JSON output
"""

import argparse
import concurrent.futures
import csv
from datetime import datetime, timezone
import errno
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys
import uuid

IS_WINDOWS = platform.system().lower() == "windows"
IS_LINUX = platform.system().lower() == "linux"
IS_MAC = platform.system().lower() == "darwin"

MAX_HOSTS_DEFAULT = 4096
IGNORED_MACS = {"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"}
DEFAULT_TCP_PORTS = (80, 443, 445, 22)
DEFAULT_BASELINE_FILE = "baseline.json"

# Compact IEEE globally-administered OUI vendor table (pure stdlib, offline)
OUI_VENDORS = {
    "00:0C:29": "VMware",
    "00:14:22": "Dell",
    "00:15:5D": "Microsoft Hyper-V",
    "00:17:9A": "D-Link",
    "00:1A:8A": "Samsung",
    "00:1B:21": "Intel",
    "00:1B:D5": "Cisco",
    "00:1C:B3": "Apple",
    "00:1E:0B": "HP",
    "00:1E:2A": "Netgear",
    "00:21:CC": "Lenovo",
    "00:26:99": "Cisco",
    "00:50:56": "VMware",
    "00:E0:4C": "Realtek",
    "04:18:D6": "Ubiquiti",
    "04:92:26": "ASUS",
    "08:00:27": "VirtualBox",
    "18:D6:C7": "TP-Link",
    "20:4E:7F": "Netgear",
    "24:0A:C4": "Espressif",
    "24:A4:3C": "Ubiquiti",
    "28:6C:07": "Xiaomi",
    "28:CD:C1": "Raspberry Pi",
    "2C:56:DC": "ASUS",
    "30:AE:A4": "Espressif",
    "3C:22:FB": "Apple",
    "3C:5A:B4": "Google",
    "3C:97:0E": "Intel",
    "3C:D9:2B": "HP",
    "48:5B:39": "ASUS",
    "50:C7:BF": "TP-Link",
    "50:CC:F8": "Samsung",
    "54:60:09": "Google",
    "54:EE:75": "Lenovo",
    "64:09:80": "Xiaomi",
    "78:8A:20": "Ubiquiti",
    "7C:9E:BD": "Espressif",
    "8C:8D:28": "Intel",
    "94:35:0A": "Samsung",
    "98:DA:C4": "TP-Link",
    "A4:2B:8C": "Netgear",
    "A4:4C:C8": "Intel",
    "A4:83:E7": "Apple",
    "A4:CF:12": "Espressif",
    "AC:22:0B": "ASUS",
    "B8:27:EB": "Raspberry Pi",
    "BC:52:B7": "Apple",
    "C0:25:E9": "TP-Link",
    "C8:BE:19": "D-Link",
    "CC:07:AB": "Samsung",
    "D4:3D:7E": "Intel",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "EC:08:6B": "TP-Link",
    "EC:FA:BC": "Espressif",
    "F0:9F:C2": "Ubiquiti",
    "F4:5C:89": "Apple",
    "F4:CF:E2": "Cisco",
    "F4:F5:D8": "Google",
    "F8:B1:56": "Dell",
}


def normalize_mac(mac):
    """Normalize MAC addresses to uppercase colon-separated AA:BB:CC:DD:EE:FF."""
    parts = re.split(r"[:-]", mac.strip())
    if len(parts) != 6:
        return None
    try:
        octets = [f"{int(part, 16):02X}" for part in parts]
    except ValueError:
        return None
    return ":".join(octets)


def is_randomized_mac(mac):
    """Return True if the MAC has the IEEE 802 locally-administered bit (0x02) set."""
    norm = normalize_mac(mac)
    if not norm:
        return False
    first_octet = int(norm[:2], 16)
    return (first_octet & 0x02) != 0


def lookup_mac_vendor(mac):
    """Return vendor name from OUI prefix, or 'Private / Randomized' / 'Unknown'."""
    norm = normalize_mac(mac)
    if not norm:
        return "Unknown"
    if is_randomized_mac(norm):
        return "Private / Randomized"
    return OUI_VENDORS.get(norm[:8], "Unknown")


def analyze_arp_integrity(devices):
    """Detect duplicate MAC addresses across different IPs (potential ARP spoofing)."""
    mac_to_ips = {}
    for d in devices:
        mac = normalize_mac(d.get("mac", ""))
        ip = d.get("ip")
        if not mac or not ip or mac in IGNORED_MACS:
            continue
        mac_to_ips.setdefault(mac, [])
        if ip not in mac_to_ips[mac]:
            mac_to_ips[mac].append(ip)

    duplicates = [
        {"mac": mac, "ips": sorted(ips, key=ipaddress.ip_address)}
        for mac, ips in sorted(mac_to_ips.items())
        if len(ips) > 1
    ]
    if duplicates:
        summary = f"WARNING: {len(duplicates)} duplicate MAC(s) detected (possible ARP spoofing)"
        status = "warning"
    else:
        summary = "ARP INTEGRITY: CLEAN"
        status = "clean"

    return {
        "status": status,
        "duplicate_macs": duplicates,
        "summary": summary,
    }


def _normalize_baseline_device(entry):
    """Validate and normalize a device record for trusted baseline storage."""
    if not isinstance(entry, dict):
        return None
    ip_str = str(entry.get("ip") or "").strip()
    if not ip_str:
        return None
    try:
        ipaddress.ip_address(ip_str)
    except ValueError:
        return None

    mac = normalize_mac(str(entry.get("mac") or ""))
    if not mac or mac in IGNORED_MACS:
        return None

    return {
        "ip": ip_str,
        "mac": mac,
        "hostname": str(entry.get("hostname") or "Unknown"),
        "vendor": str(entry.get("vendor") or lookup_mac_vendor(mac)),
        "randomized_mac": bool(entry.get("randomized_mac", is_randomized_mac(mac))),
    }


def save_baseline(path, devices, network=None):
    """Save discovered LAN devices as a trusted JSON baseline."""
    normalized = []
    seen_ips = set()
    for entry in devices:
        norm = _normalize_baseline_device(entry)
        if not norm or norm["ip"] in seen_ips:
            continue
        seen_ips.add(norm["ip"])
        normalized.append(norm)

    normalized.sort(key=lambda d: ipaddress.ip_address(d["ip"]))
    payload = {
        "version": 1,
        "network": network,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "devices": normalized,
    }
    target = Path(path)
    if target.parent and str(target.parent) not in ("", "."):
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def load_baseline(path):
    """Load and validate a trusted baseline JSON file."""
    target = Path(path)
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Could not read baseline file '{path}': {exc}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in baseline file '{path}': {exc}") from exc

    if isinstance(data, list):
        raw_devices = data
        version = 1
        network = None
        updated_at = None
    elif isinstance(data, dict):
        raw_devices = data.get("devices")
        if not isinstance(raw_devices, list):
            raise ValueError(f"Baseline file '{path}' must contain a 'devices' list.")
        version = data.get("version", 1)
        network = data.get("network")
        updated_at = data.get("updated_at")
    else:
        raise ValueError(f"Baseline file '{path}' has unexpected top-level JSON type.")

    normalized = []
    seen_ips = set()
    for entry in raw_devices:
        norm = _normalize_baseline_device(entry)
        if not norm or norm["ip"] in seen_ips:
            continue
        seen_ips.add(norm["ip"])
        normalized.append(norm)

    normalized.sort(key=lambda d: ipaddress.ip_address(d["ip"]))
    return {
        "version": version,
        "network": network,
        "updated_at": updated_at,
        "devices": normalized,
    }


def compare_baseline(devices, baseline):
    """Compare scanned devices against a trusted baseline and label TRUSTED/NEW/MAC_CHANGED/MISSING."""
    if isinstance(baseline, dict):
        base_devices = baseline.get("devices", [])
        network = baseline.get("network")
        updated_at = baseline.get("updated_at")
    elif isinstance(baseline, list):
        base_devices = baseline
        network = None
        updated_at = None
    else:
        raise ValueError("baseline must be a dict or list of device records.")

    trusted_by_ip = {}
    for entry in base_devices:
        norm = _normalize_baseline_device(entry)
        if norm:
            trusted_by_ip[norm["ip"]] = norm

    seen_ips = set()
    annotated = []
    counts = {"TRUSTED": 0, "NEW": 0, "MAC_CHANGED": 0, "MISSING": 0}

    for dev in devices:
        entry = dict(dev)
        ip_str = str(entry.get("ip") or "").strip()
        mac = normalize_mac(str(entry.get("mac") or "")) or str(entry.get("mac") or "")
        if ip_str in trusted_by_ip:
            seen_ips.add(ip_str)
            expected_mac = trusted_by_ip[ip_str]["mac"]
            if mac == expected_mac:
                entry["baseline_status"] = "TRUSTED"
                counts["TRUSTED"] += 1
            else:
                entry["baseline_status"] = "MAC_CHANGED"
                entry["expected_mac"] = expected_mac
                counts["MAC_CHANGED"] += 1
        else:
            entry["baseline_status"] = "NEW"
            counts["NEW"] += 1
        annotated.append(entry)

    missing_devices = []
    for ip_str in sorted(trusted_by_ip, key=ipaddress.ip_address):
        if ip_str not in seen_ips:
            base_dev = trusted_by_ip[ip_str]
            missing_devices.append(
                {
                    "ip": base_dev["ip"],
                    "mac": base_dev["mac"],
                    "hostname": base_dev.get("hostname", "Unknown"),
                    "status": "missing",
                    "vendor": base_dev.get("vendor", lookup_mac_vendor(base_dev["mac"])),
                    "randomized_mac": bool(base_dev.get("randomized_mac", is_randomized_mac(base_dev["mac"]))),
                    "baseline_status": "MISSING",
                }
            )
            counts["MISSING"] += 1

    if counts["MAC_CHANGED"] > 0 or counts["NEW"] > 0:
        status = "alert"
    elif counts["MISSING"] > 0:
        status = "degraded"
    else:
        status = "clean"

    summary = (
        f"BASELINE: {counts['TRUSTED']} TRUSTED | {counts['NEW']} NEW | "
        f"{counts['MAC_CHANGED']} MAC_CHANGED | {counts['MISSING']} MISSING"
    )

    return {
        "status": status,
        "baseline_count": len(trusted_by_ip),
        "network": network,
        "updated_at": updated_at,
        "counts": counts,
        "devices": annotated,
        "missing_devices": missing_devices,
        "summary": summary,
    }


def _netmask_to_prefix(mask_str):
    """Convert dotted IPv4 netmask or hex mask (0xffffff00) to prefix length."""
    mask_str = mask_str.strip()
    if mask_str.startswith(("0x", "0X")):
        mask_int = int(mask_str, 16)
        return ipaddress.IPv4Network(f"0.0.0.0/{ipaddress.IPv4Address(mask_int)}").prefixlen
    return ipaddress.IPv4Network(f"0.0.0.0/{mask_str}").prefixlen


def parse_ipconfig_prefix(output, local_ip):
    """Extract CIDR prefix length for local_ip from Windows `ipconfig` output."""
    matched_ip = False
    for line in output.splitlines():
        if re.search(r"IPv4 Address|IP Address", line, re.IGNORECASE):
            ip_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            matched_ip = bool(ip_match and ip_match.group(1) == local_ip)
        elif matched_ip and re.search(r"Subnet Mask", line, re.IGNORECASE):
            mask_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            if mask_match:
                try:
                    return _netmask_to_prefix(mask_match.group(1))
                except ValueError:
                    return None
        elif line.strip() == "":
            matched_ip = False
    return None


def parse_ip_addr_prefix(output, local_ip):
    """Extract CIDR prefix length for local_ip from Linux `ip -o -f inet addr` output."""
    pattern = re.compile(rf"\binet\s+{re.escape(local_ip)}/(\d{{1,2}})\b")
    match = pattern.search(output)
    if match:
        prefix = int(match.group(1))
        if 0 <= prefix <= 32:
            return prefix
    return None


def parse_ifconfig_prefix(output, local_ip):
    """Extract CIDR prefix length for local_ip from macOS/BSD `ifconfig` output."""
    pattern = re.compile(
        rf"\binet\s+{re.escape(local_ip)}\s+netmask\s+(0x[0-9a-fA-F]+|\d{1,3}(?:\.\d{1,3}){3})"
    )
    match = pattern.search(output)
    if match:
        try:
            return _netmask_to_prefix(match.group(1))
        except ValueError:
            return None
    return None


def parse_ipconfig_mac(output, local_ip):
    """Extract normalized MAC address for local_ip from Windows `ipconfig /all` output."""
    current_mac = None
    mac_re = re.compile(r"((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})")
    for line in output.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            current_mac = None
            continue
        if re.search(r"Physical Address", line, re.IGNORECASE):
            m = mac_re.search(line)
            if m:
                current_mac = normalize_mac(m.group(1))
        elif re.search(r"IPv4 Address|IP Address", line, re.IGNORECASE):
            ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            if ip_m and ip_m.group(1) == local_ip and current_mac:
                return current_mac
    return None


def parse_ifconfig_mac(output, local_ip):
    """Extract normalized MAC address for local_ip from macOS/BSD `ifconfig` output."""
    current_mac = None
    matched_ip = False
    mac_re = re.compile(r"\b(?:ether|lladdr)\s+((?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2})\b")
    for line in output.splitlines():
        if line and not line[0].isspace():
            if matched_ip and current_mac:
                return current_mac
            current_mac = None
            matched_ip = False
        mac_m = mac_re.search(line)
        if mac_m:
            current_mac = normalize_mac(mac_m.group(1))
        if re.search(rf"\binet\s+{re.escape(local_ip)}\b", line):
            matched_ip = True
            if current_mac:
                return current_mac
    if matched_ip and current_mac:
        return current_mac
    return None


def parse_ip_link_mac(addr_output, link_output, local_ip):
    """Extract normalized MAC address for local_ip from Linux `ip -o addr` and `ip -o link`."""
    iface_m = re.search(rf"^\d+:\s+([^\s:]+)\s+inet\s+{re.escape(local_ip)}/\d+", addr_output, re.MULTILINE)
    if not iface_m:
        return None
    iface = iface_m.group(1).split("@")[0]
    link_m = re.search(
        rf"^\d+:\s+{re.escape(iface)}(?:@[^\s:]+)?:\s+.*?\blink/ether\s+((?:[0-9a-fA-F]{{2}}:){{5}}[0-9a-fA-F]{{2}})\b",
        link_output,
        re.MULTILINE,
    )
    return normalize_mac(link_m.group(1)) if link_m else None


def get_local_mac(local_ip=None):
    """Detect the MAC address of the active local interface for local_ip."""
    if not local_ip:
        local_ip = get_local_ip()
    if not local_ip:
        return None
    try:
        if IS_WINDOWS:
            out = subprocess.run(
                ["ipconfig", "/all"], capture_output=True, text=True, timeout=5
            ).stdout
            mac = parse_ipconfig_mac(out, local_ip)
            if mac and mac not in IGNORED_MACS:
                return mac
        elif IS_LINUX:
            addr_out = subprocess.run(
                ["ip", "-o", "-f", "inet", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout
            link_out = subprocess.run(
                ["ip", "-o", "link", "show"],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout
            mac = parse_ip_link_mac(addr_out, link_out, local_ip)
            if mac and mac not in IGNORED_MACS:
                return mac
        elif IS_MAC:
            out = subprocess.run(
                ["ifconfig"], capture_output=True, text=True, timeout=5
            ).stdout
            mac = parse_ifconfig_mac(out, local_ip)
            if mac and mac not in IGNORED_MACS:
                return mac
    except (OSError, subprocess.TimeoutExpired):
        pass

    node = uuid.getnode()
    # Skip random RFC 4122 multicast node IDs
    if (node >> 40) & 0x01 == 0:
        mac = ":".join(f"{(node >> shift) & 0xFF:02X}" for shift in range(40, -1, -8))
        if mac not in IGNORED_MACS:
            return mac
    return None


def _detect_prefix_length(local_ip):
    """Attempt to detect the real subnet prefix length for local_ip."""
    try:
        if IS_WINDOWS:
            out = subprocess.run(
                ["ipconfig"], capture_output=True, text=True, timeout=5
            ).stdout
            prefix = parse_ipconfig_prefix(out, local_ip)
            if prefix is not None:
                return prefix
        elif IS_LINUX:
            out = subprocess.run(
                ["ip", "-o", "-f", "inet", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout
            prefix = parse_ip_addr_prefix(out, local_ip)
            if prefix is not None:
                return prefix
        elif IS_MAC:
            out = subprocess.run(
                ["ifconfig"], capture_output=True, text=True, timeout=5
            ).stdout
            prefix = parse_ifconfig_prefix(out, local_ip)
            if prefix is not None:
                return prefix
    except (OSError, subprocess.TimeoutExpired):
        pass
    return 24


def get_local_ip():
    """Detect the primary non-loopback IPv4 address for this host, or None."""
    # Attempt 1: UDP connect to public IP (picks default route without sending packets)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            if local_ip and not local_ip.startswith("127."):
                return local_ip
    except OSError:
        pass

    # Attempt 2: Local hostname fallback for offline networks
    try:
        candidate = socket.gethostbyname(socket.gethostname())
        if candidate and not candidate.startswith("127."):
            return candidate
    except OSError:
        pass

    return None


def get_default_network():
    """Auto-detect the local subnet using the primary interface IP and mask."""
    local_ip = get_local_ip()
    if local_ip:
        prefix = _detect_prefix_length(local_ip)
        return str(ipaddress.ip_network(f"{local_ip}/{prefix}", strict=False))

    return "192.168.1.0/24"


def infer_gateway_ip(network):
    """Best-effort default gateway IP within the given CIDR network."""
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return None

    try:
        if IS_WINDOWS:
            out = subprocess.run(
                ["ipconfig"], capture_output=True, text=True, timeout=5
            ).stdout
            for m in re.finditer(r"Default Gateway[^\d]*(\d{1,3}(?:\.\d{1,3}){3})", out, re.IGNORECASE):
                gw = ipaddress.ip_address(m.group(1))
                if gw in net:
                    return str(gw)
        elif IS_LINUX:
            out = subprocess.run(
                ["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5
            ).stdout
            m = re.search(r"\bvia\s+(\d{1,3}(?:\.\d{1,3}){3})\b", out)
            if m and ipaddress.ip_address(m.group(1)) in net:
                return m.group(1)
        elif IS_MAC:
            out = subprocess.run(
                ["route", "-n", "get", "default"], capture_output=True, text=True, timeout=5
            ).stdout
            m = re.search(r"\bgateway:\s*(\d{1,3}(?:\.\d{1,3}){3})\b", out)
            if m and ipaddress.ip_address(m.group(1)) in net:
                return m.group(1)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        pass

    first_host = next(net.hosts(), None)
    return str(first_host) if first_host else None


def ping(ip, timeout=0.5):
    """Send a single ICMP echo request to trigger ARP resolution and check reachability."""
    timeout_ms = max(100, int(timeout * 1000))
    timeout_sec = max(1, int(round(timeout)))
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), str(ip)]
    elif IS_MAC:
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), str(ip)]
    else:
        cmd = ["ping", "-c", "1", "-W", str(timeout_sec), str(ip)]
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=max(1.5, timeout + 1.0),
        )
        return res.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def tcp_probe(ip, ports=DEFAULT_TCP_PORTS, timeout=0.25):
    """Attempt quick TCP connects to trigger ARP for hosts that drop ICMP."""
    ip_str = str(ip)
    refused_codes = {0, errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", errno.ECONNREFUSED)}
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                err = s.connect_ex((ip_str, port))
                # 0 (open) or ECONNREFUSED (RST) proves the host is reachable
                if err in refused_codes:
                    return True
        except OSError:
            continue
    return False


def probe_host(ip, timeout=0.5, use_tcp=True):
    """Probe a host via ICMP and optional TCP fallback; return True if it answered."""
    if ping(ip, timeout=timeout):
        return True
    if use_tcp:
        return tcp_probe(ip, timeout=min(0.3, timeout))
    return False


def parse_proc_net_arp(content):
    """Parse Linux /proc/net/arp content into {ip: normalized_mac}."""
    entries = {}
    lines = content.splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        mac = normalize_mac(parts[3])
        if mac and mac not in IGNORED_MACS:
            entries[parts[0]] = mac
    return entries


def parse_arp_output(output):
    """Parse `arp -a` output from Windows, macOS, or Linux into {ip: normalized_mac}."""
    entries = {}
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    mac_re = re.compile(r"((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})")

    for line in output.splitlines():
        if "incomplete" in line.lower():
            continue
        ip_m = ip_re.search(line)
        mac_m = mac_re.search(line)
        if not (ip_m and mac_m):
            continue
        mac = normalize_mac(mac_m.group(1))
        if mac and mac not in IGNORED_MACS:
            entries[ip_m.group(1)] = mac

    return entries


def get_arp_table():
    """Return {ip: mac} from the OS ARP table."""
    if IS_LINUX and os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp", encoding="utf-8", errors="replace") as f:
                entries = parse_proc_net_arp(f.read())
            if entries:
                return entries
        except OSError:
            pass

    try:
        out = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True, timeout=5
        ).stdout
        return parse_arp_output(out)
    except (OSError, subprocess.TimeoutExpired):
        return {}


def get_hostname(ip):
    """Resolve IP to hostname via reverse DNS."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError, TimeoutError):
        return "Unknown"


def _emit_progress(progress_callback, phase, completed, total):
    """Safely invoke progress_callback if provided."""
    if progress_callback is None:
        return
    try:
        progress_callback({"phase": phase, "completed": completed, "total": total})
    except Exception:
        pass


def scan(
    network,
    workers=64,
    timeout=0.5,
    use_tcp=True,
    force=False,
    quiet=False,
    progress_callback=None,
):
    """Scan the target CIDR network and return a sorted list of discovered device dicts."""
    net = ipaddress.ip_network(network, strict=False)
    total_hosts = max(0, net.num_addresses - 2) if net.prefixlen < 31 else net.num_addresses
    if total_hosts > MAX_HOSTS_DEFAULT and not force:
        raise ValueError(
            f"Subnet {net} has {total_hosts} hosts (limit {MAX_HOSTS_DEFAULT}). "
            "Use --force to scan larger ranges."
        )

    if not quiet:
        print(f"[*] Scanning {net} ({total_hosts} hosts)...", file=sys.stderr)

    # 1) Concurrent host probes to populate the OS ARP cache
    _emit_progress(progress_callback, "probing", 0, total_hosts)
    responsive = set()
    probed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(probe_host, ip, timeout, use_tcp): str(ip)
            for ip in net.hosts()
        }
        for fut in concurrent.futures.as_completed(futs):
            if fut.result():
                responsive.add(futs[fut])
            probed += 1
            if probed == total_hosts or probed % 8 == 0:
                _emit_progress(progress_callback, "probing", probed, total_hosts)

    # 2) Read and filter OS ARP table to valid unicast hosts in target subnet
    _emit_progress(progress_callback, "arp", total_hosts, total_hosts)
    raw_arp = get_arp_table()
    arp = {}
    for ip_str, mac in raw_arp.items():
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (
            ip_obj in net
            and (net.prefixlen >= 31 or (ip_obj != net.network_address and ip_obj != net.broadcast_address))
            and not ip_obj.is_multicast
        ):
            arp[ip_str] = mac

    # Ensure the scanning machine itself appears (OS ARP caches omit local interfaces)
    local_ip = get_local_ip()
    if local_ip and local_ip not in arp:
        try:
            local_obj = ipaddress.ip_address(local_ip)
            in_net = (
                local_obj in net
                and (net.prefixlen >= 31 or (local_obj != net.network_address and local_obj != net.broadcast_address))
                and not local_obj.is_multicast
            )
        except ValueError:
            in_net = False
        if in_net:
            local_mac = get_local_mac(local_ip)
            if local_mac:
                arp[local_ip] = local_mac
                responsive.add(local_ip)

    # 3) Resolve hostnames safely (set default timeout once, restore afterward)
    names = {}
    total_arp = len(arp)
    _emit_progress(progress_callback, "dns", 0, total_arp)
    prev_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(max(0.5, timeout))
    try:
        resolved = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, total_arp))) as pool:
            futs = {pool.submit(get_hostname, ip): ip for ip in arp}
            for fut in concurrent.futures.as_completed(futs):
                names[futs[fut]] = fut.result()
                resolved += 1
                _emit_progress(progress_callback, "dns", resolved, total_arp)
    finally:
        socket.setdefaulttimeout(prev_timeout)

    devices = []
    for ip in sorted(arp, key=ipaddress.ip_address):
        mac = arp[ip]
        devices.append(
            {
                "ip": ip,
                "mac": mac,
                "hostname": names.get(ip, "Unknown"),
                "status": "active" if ip in responsive else "arp-cached",
                "vendor": lookup_mac_vendor(mac),
                "randomized_mac": is_randomized_mac(mac),
            }
        )
    _emit_progress(progress_callback, "done", total_arp, total_arp)
    return devices


def format_table(devices, baseline_report=None):
    """Format discovered devices as a human-readable table with ARP integrity and optional baseline diff."""
    has_baseline = baseline_report is not None
    if has_baseline:
        lines = [
            f"{'IP Address':<18}{'MAC Address':<20}{'Status':<13}{'Trust':<14}{'Vendor':<23}{'Hostname'}",
            "-" * 110,
        ]
        rows = list(devices) + list(baseline_report.get("missing_devices", []))
    else:
        lines = [
            f"{'IP Address':<18}{'MAC Address':<20}{'Status':<13}{'Vendor':<23}{'Hostname'}",
            "-" * 96,
        ]
        rows = list(devices)

    if not rows:
        lines.append("[!] No active devices found on this network range.")
    else:
        for d in rows:
            vendor = d.get("vendor", lookup_mac_vendor(d["mac"]))
            if has_baseline:
                trust = d.get("baseline_status", "—")
                lines.append(
                    f"{d['ip']:<18}{d['mac']:<20}{d['status']:<13}{trust:<14}{vendor:<23}{d['hostname']}"
                )
            else:
                lines.append(
                    f"{d['ip']:<18}{d['mac']:<20}{d['status']:<13}{vendor:<23}{d['hostname']}"
                )
    integrity = analyze_arp_integrity(devices)
    lines.append("")
    lines.append(f"[*] {integrity['summary']}")
    for dup in integrity["duplicate_macs"]:
        lines.append(f"    ! {dup['mac']} -> {', '.join(dup['ips'])}")

    if has_baseline:
        lines.append(f"[*] {baseline_report['summary']}")
        for d in baseline_report.get("devices", []):
            if d.get("baseline_status") == "MAC_CHANGED":
                lines.append(
                    f"    ! {d['ip']} MAC_CHANGED: expected {d.get('expected_mac')}, got {d['mac']}"
                )
    return "\n".join(lines)


def format_csv(devices):
    """Format discovered devices as CSV."""
    buf = io.StringIO()
    has_baseline = any("baseline_status" in d for d in devices)
    if has_baseline:
        fieldnames = [
            "ip",
            "mac",
            "status",
            "baseline_status",
            "expected_mac",
            "vendor",
            "randomized_mac",
            "hostname",
        ]
    else:
        fieldnames = ["ip", "mac", "status", "vendor", "randomized_mac", "hostname"]
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(devices)
    return buf.getvalue().rstrip("\r\n")


def build_parser():
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Cross-platform Wi-Fi/LAN scanner using Python's standard library."
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Target CIDR subnet (e.g. 192.168.1.0/24). Auto-detected if omitted.",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=64,
        help="Number of concurrent probe workers (default: 64).",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=0.5,
        help="Per-host probe timeout in seconds (default: 0.5).",
    )
    parser.add_argument(
        "--ping-only",
        action="store_true",
        help="Skip fallback TCP probes and use ICMP ping only.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output results as JSON.",
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        dest="as_csv",
        help="Output results as CSV.",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Write formatted output to a file instead of stdout.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help=f"Allow scanning subnets larger than {MAX_HOSTS_DEFAULT} hosts.",
    )
    parser.add_argument(
        "--pause",
        action="store_true",
        help="Wait for Enter before exiting (useful when double-clicking on Windows).",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Launch the local Web Dashboard UI.",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Launch the Tkinter Desktop GUI.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Port for --web server (default: 8765).",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not auto-open browser when using --web.",
    )
    parser.add_argument(
        "--save-baseline",
        nargs="?",
        const=DEFAULT_BASELINE_FILE,
        default=None,
        metavar="FILE",
        help=f"Save discovered devices as trusted baseline JSON (default: {DEFAULT_BASELINE_FILE}).",
    )
    parser.add_argument(
        "--baseline",
        nargs="?",
        const=DEFAULT_BASELINE_FILE,
        default=None,
        metavar="FILE",
        help=f"Compare scan against a trusted baseline JSON file (default: {DEFAULT_BASELINE_FILE}).",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.web and args.gui:
        parser.error("Choose only one of --web or --gui.")
    if args.web:
        import web_ui

        return web_ui.run_web_ui(port=args.port, open_browser=not args.no_browser)
    if args.gui:
        import desktop_ui

        return desktop_ui.run_desktop_ui()

    if args.as_json and args.as_csv:
        parser.error("Choose only one of --json or --csv.")
    if args.workers < 1:
        parser.error("--workers must be at least 1.")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0.")

    baseline_data = None
    if args.baseline:
        try:
            baseline_data = load_baseline(args.baseline)
        except ValueError as exc:
            print(f"[!] Baseline error: {exc}", file=sys.stderr)
            return 2

    target = args.target or get_default_network()
    quiet = args.as_json or args.as_csv

    try:
        devices = scan(
            target,
            workers=args.workers,
            timeout=args.timeout,
            use_tcp=not args.ping_only,
            force=args.force,
            quiet=quiet,
        )
    except ValueError as exc:
        print(f"[!] Invalid target: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        return 1

    baseline_report = None
    output_devices = devices
    if baseline_data is not None:
        baseline_report = compare_baseline(devices, baseline_data)
        output_devices = baseline_report["devices"] + baseline_report["missing_devices"]

    if args.save_baseline:
        try:
            saved = save_baseline(args.save_baseline, devices, network=target)
            if not quiet:
                print(
                    f"[+] Saved {len(saved['devices'])} trusted device(s) to {args.save_baseline}",
                    file=sys.stderr,
                )
        except OSError as exc:
            print(f"[!] Could not save baseline '{args.save_baseline}': {exc}", file=sys.stderr)
            return 2

    if args.as_json:
        rendered = json.dumps(output_devices, indent=2)
    elif args.as_csv:
        rendered = format_csv(output_devices)
    else:
        rendered = format_table(
            baseline_report["devices"] if baseline_report is not None else devices,
            baseline_report=baseline_report,
        )

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(rendered + "\n")
    else:
        print(rendered)

    if args.pause:
        try:
            input("\nPress Enter to exit...")
        except (EOFError, KeyboardInterrupt):
            pass

    return 0


if __name__ == "__main__":
    sys.exit(main())
