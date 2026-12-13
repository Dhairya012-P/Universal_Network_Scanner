import json
import os
import sys
import tempfile
import unittest
from unittest import mock

# Allow importing wifi_scanner from parent directory
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wifi_scanner


class TestMacNormalization(unittest.TestCase):
    def test_valid_formats(self):
        self.assertEqual(wifi_scanner.normalize_mac("08-63-32-61-fb-c3"), "08:63:32:61:FB:C3")
        self.assertEqual(wifi_scanner.normalize_mac("8:0:27:1:a:f"), "08:00:27:01:0A:0F")
        self.assertEqual(wifi_scanner.normalize_mac("aa:bb:cc:dd:ee:ff"), "AA:BB:CC:DD:EE:FF")

    def test_invalid_formats(self):
        self.assertIsNone(wifi_scanner.normalize_mac("invalid"))
        self.assertIsNone(wifi_scanner.normalize_mac("00:11:22:33:44"))
        self.assertIsNone(wifi_scanner.normalize_mac("zz:11:22:33:44:55"))


class TestSubnetDetectionParsers(unittest.TestCase):
    def test_parse_ipconfig_prefix(self):
        sample = """
Ethernet adapter Wi-Fi:

   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 10.20.5.12
   Subnet Mask . . . . . . . . . . . : 255.255.252.0
   Default Gateway . . . . . . . . . : 10.20.4.1
"""
        self.assertEqual(wifi_scanner.parse_ipconfig_prefix(sample, "10.20.5.12"), 22)
        self.assertIsNone(wifi_scanner.parse_ipconfig_prefix(sample, "192.168.1.5"))

    def test_parse_ip_addr_prefix(self):
        sample = "2: wlan0    inet 192.168.50.14/23 brd 192.168.51.255 scope global wlan0"
        self.assertEqual(wifi_scanner.parse_ip_addr_prefix(sample, "192.168.50.14"), 23)
        self.assertIsNone(wifi_scanner.parse_ip_addr_prefix(sample, "192.168.1.1"))

    def test_parse_ifconfig_prefix(self):
        sample = "en0: flags=8863<UP>\n\tinet 172.16.4.20 netmask 0xfffffe00 broadcast 172.16.5.255"
        self.assertEqual(wifi_scanner.parse_ifconfig_prefix(sample, "172.16.4.20"), 23)


class TestArpParsing(unittest.TestCase):
    def test_parse_proc_net_arp_filters_zero_mac(self):
        content = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.1      0x1         0x2         08:63:32:61:fb:c3     *        wlan0\n"
            "192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlan0\n"
        )
        parsed = wifi_scanner.parse_proc_net_arp(content)
        self.assertEqual(parsed, {"192.168.1.1": "08:63:32:61:FB:C3"})

    def test_parse_proc_net_arp_empty(self):
        self.assertEqual(wifi_scanner.parse_proc_net_arp(""), {})

    def test_parse_arp_output_cross_platform(self):
        sample = """
Interface: 192.168.1.10 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           08-63-32-61-fb-c3     dynamic
  192.168.1.2           00-00-00-00-00-00     static
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
? (192.168.1.5) at 8:0:27:1:a:f on en0 ifscope [ethernet]
? (192.168.1.6) at (incomplete) on en0 ifscope [ethernet]
"""
        parsed = wifi_scanner.parse_arp_output(sample)
        self.assertEqual(
            parsed,
            {
                "192.168.1.1": "08:63:32:61:FB:C3",
                "192.168.1.5": "08:00:27:01:0A:0F",
            },
        )


class TestScanAndCli(unittest.TestCase):
    def test_scan_filters_and_formats(self):
        arp_data = {
            "192.168.1.0": "AA:AA:AA:AA:AA:00",     # network addr -> excluded
            "192.168.1.1": "08:63:32:61:FB:C3",     # active
            "192.168.1.20": "11:22:33:44:55:66",    # arp-cached
            "192.168.1.255": "AA:AA:AA:AA:AA:FF",   # broadcast -> excluded
            "224.0.0.22": "01:00:5E:00:00:16",      # multicast -> excluded
            "10.0.0.5": "AA:BB:CC:DD:EE:FF",        # outside subnet -> excluded
        }

        def fake_probe(ip, timeout=0.5, use_tcp=True):
            return str(ip) == "192.168.1.1"

        with (
            mock.patch.object(wifi_scanner, "probe_host", side_effect=fake_probe),
            mock.patch.object(wifi_scanner, "get_arp_table", return_value=arp_data),
            mock.patch.object(wifi_scanner, "get_hostname", side_effect=lambda ip: f"host-{ip}"),
        ):
            devices = wifi_scanner.scan("192.168.1.0/29", workers=4, quiet=True)

        # /29 covers 192.168.1.0 - 192.168.1.7, so .20 is outside /29
        self.assertEqual(
            devices,
            [
                {
                    "ip": "192.168.1.1",
                    "mac": "08:63:32:61:FB:C3",
                    "hostname": "host-192.168.1.1",
                    "status": "active",
                    "vendor": "Unknown",
                    "randomized_mac": False,
                }
            ],
        )

    def test_scan_large_subnet_guard(self):
        with self.assertRaises(ValueError):
            wifi_scanner.scan("10.0.0.0/16", force=False, quiet=True)

    def test_cli_json_and_output_file(self):
        mock_devices = [
            {
                "ip": "192.168.1.1",
                "mac": "08:63:32:61:FB:C3",
                "hostname": "router.local",
                "status": "active",
            }
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "scan.json")
            with mock.patch.object(wifi_scanner, "scan", return_value=mock_devices):
                rc = wifi_scanner.main(["192.168.1.0/24", "--json", "-o", out_path])
            self.assertEqual(rc, 0)
            with open(out_path, encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertEqual(loaded, mock_devices)

    def test_cli_invalid_cidr_returns_2(self):
        rc = wifi_scanner.main(["not-a-cidr"])
        self.assertEqual(rc, 2)


class TestDraft2SecurityIntelligence(unittest.TestCase):
    def test_randomized_mac_detection(self):
        self.assertFalse(wifi_scanner.is_randomized_mac("08:63:32:61:FB:C3"))
        self.assertFalse(wifi_scanner.is_randomized_mac("B8:27:EB:11:22:33"))
        self.assertTrue(wifi_scanner.is_randomized_mac("E2:B8:C9:4B:E3:4F"))
        self.assertTrue(wifi_scanner.is_randomized_mac("0A:AE:F4:92:48:75"))
        self.assertTrue(wifi_scanner.is_randomized_mac("CA:36:D6:54:FA:D9"))
        self.assertFalse(wifi_scanner.is_randomized_mac("invalid"))

    def test_lookup_mac_vendor(self):
        self.assertEqual(wifi_scanner.lookup_mac_vendor("B8:27:EB:01:02:03"), "Raspberry Pi")
        self.assertEqual(wifi_scanner.lookup_mac_vendor("50-C7-BF-AA-BB-CC"), "TP-Link")
        self.assertEqual(wifi_scanner.lookup_mac_vendor("E2:B8:C9:4B:E3:4F"), "Private / Randomized")
        self.assertEqual(wifi_scanner.lookup_mac_vendor("08:63:32:61:FB:C3"), "Unknown")

    def test_analyze_arp_integrity(self):
        clean_devices = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3"},
            {"ip": "192.168.1.5", "mac": "E2:B8:C9:4B:E3:4F"},
        ]
        res_clean = wifi_scanner.analyze_arp_integrity(clean_devices)
        self.assertEqual(res_clean["status"], "clean")
        self.assertEqual(res_clean["duplicate_macs"], [])

        spoof_devices = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3"},
            {"ip": "192.168.1.50", "mac": "08:63:32:61:FB:C3"},
        ]
        res_warn = wifi_scanner.analyze_arp_integrity(spoof_devices)
        self.assertEqual(res_warn["status"], "warning")
        self.assertEqual(
            res_warn["duplicate_macs"],
            [{"mac": "08:63:32:61:FB:C3", "ips": ["192.168.1.1", "192.168.1.50"]}],
        )


if __name__ == "__main__":
    unittest.main()
