# Draft 2 — Universal Network Scanner (Layer-2 Security & MAC Intelligence)

## What `draft2` Contains

`draft2` starts from a full copy of `draft1` and adds **Layer-2 Security & MAC Intelligence** (zero extra scan time, pure Python standard library):

### New Features Added in Draft 2
1. **ARP Spoofing / Duplicate-MAC Integrity Check (`analyze_arp_integrity()`):**
   - Inspects discovered devices for multiple distinct IPs claiming the same normalized MAC address (classic ARP cache poisoning / MITM indicator).
   - Outputs `ARP INTEGRITY: CLEAN` or `WARNING: N duplicate MAC(s) detected (possible ARP spoofing)` in CLI table output, `/api/scan` JSON (`arp_integrity`), the Web UI telemetry strip (`ARP: CLEAN` / `ARP: SPOOF WARNING`), and the Desktop GUI telemetry bar.
2. **Randomized / Locally-Administered MAC Detection (`is_randomized_mac()`):**
   - Checks the IEEE 802 locally-administered bit (`0x02`) on the first MAC byte.
   - Tags devices using private/randomized Wi-Fi MACs (modern iOS, Android, Windows) with `"randomized_mac": true` and a `RANDOMIZED` badge in the Web UI and Host Inspector.
3. **Built-in Offline OUI Vendor Lookup (`OUI_VENDORS`, `lookup_mac_vendor()`):**
   - Resolves common router, laptop, mobile, IoT, and VM manufacturers (Apple, Samsung, Intel, TP-Link, Netgear, ASUS, D-Link, Cisco, Ubiquiti, Espressif, Raspberry Pi, Google, Dell, HP, Lenovo, Xiaomi, Realtek, VMware, VirtualBox, Hyper-V) without external files or API calls.
   - Returns `"Private / Randomized"` when the locally-administered bit is set, or `"Unknown"` if the OUI prefix is unlisted.
   - Added `Vendor` column to CLI table, CSV export, Web UI ledger, and Desktop GUI `Treeview`.

### Planned Next Drafts
- **Draft 3:** Trusted baseline (`baseline.json`) & rogue/missing device diff
- **Draft 4:** On-demand host port scan, RTT latency, & service banner hygiene rating
- **Draft 5:** mDNS/SSDP discovery & standalone HTML/Markdown audit report export
