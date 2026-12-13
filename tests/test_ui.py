import json
import os
import sys
import threading
import time
import tkinter as tk
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import desktop_ui
import web_ui


class TestWebUI(unittest.TestCase):
    def setUp(self):
        self.server = web_ui.create_server("127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _request(self, path, method="GET", body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode("utf-8")

    def test_index_and_health_and_defaults(self):
        status, html = self._request("/")
        self.assertEqual(status, 200)
        self.assertIn("Universal Network Scanner", html)

        status, health = self._request("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(health), {"status": "ok"})

        with (
            mock.patch.object(web_ui.wifi_scanner, "get_default_network", return_value="192.168.10.0/24"),
            mock.patch.object(web_ui.wifi_scanner, "get_local_ip", return_value="192.168.10.5"),
            mock.patch.object(web_ui.wifi_scanner, "infer_gateway_ip", return_value="192.168.10.1"),
        ):
            status, body = self._request("/api/defaults")
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body),
            {
                "default_network": "192.168.10.0/24",
                "local_ip": "192.168.10.5",
                "gateway_ip": "192.168.10.1",
                "max_hosts_default": web_ui.wifi_scanner.MAX_HOSTS_DEFAULT,
            },
        )

    def test_async_scan_and_polling(self):
        fake_devices = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3", "hostname": "gw.local", "status": "active"},
        ]

        def fake_scan(*args, **kwargs):
            cb = kwargs.get("progress_callback")
            if cb:
                cb({"phase": "probing", "completed": 1, "total": 1})
            return fake_devices

        with mock.patch.object(web_ui.wifi_scanner, "scan", side_effect=fake_scan):
            status, body = self._request("/api/scan", method="POST", body={"target": "192.168.1.0/30"})
            self.assertEqual(status, 202)
            job_id = json.loads(body)["job_id"]

            final = None
            for _ in range(30):
                st, poll_body = self._request(f"/api/scan/{job_id}")
                self.assertEqual(st, 200)
                parsed = json.loads(poll_body)
                if parsed["phase"] == "done":
                    final = parsed
                    break
                time.sleep(0.02)

        self.assertIsNotNone(final)
        self.assertEqual(final["devices"], fake_devices)
        self.assertEqual(final["arp_integrity"]["status"], "clean")

    def test_sync_scan_mode(self):
        fake_devices = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3", "hostname": "gw.local", "status": "active"},
        ]
        with mock.patch.object(web_ui.wifi_scanner, "scan", return_value=fake_devices):
            status, body = self._request("/api/scan?sync=1", method="POST", body={"target": "192.168.1.0/30"})
        self.assertEqual(status, 200)
        parsed = json.loads(body)
        self.assertEqual(parsed["count"], 1)
        self.assertEqual(parsed["devices"], fake_devices)
        self.assertEqual(parsed["arp_integrity"]["status"], "clean")

    def test_validation_and_404_and_conflict(self):
        status, _ = self._request("/api/scan", method="POST", body={"target": "bad-cidr"})
        self.assertEqual(status, 400)

        status, _ = self._request("/api/scan", method="POST", body={"target": "10.0.0.0/16"})
        self.assertEqual(status, 400)

        status, _ = self._request("/api/scan/nonexistent")
        self.assertEqual(status, 404)

        status, _ = self._request("/unknown")
        self.assertEqual(status, 404)

        gate = threading.Event()

        def slow_scan(*args, **kwargs):
            gate.wait(timeout=2)
            return []

        with mock.patch.object(web_ui.wifi_scanner, "scan", side_effect=slow_scan):
            s1, b1 = self._request("/api/scan", method="POST", body={"target": "192.168.1.0/30"})
            self.assertEqual(s1, 202)
            s2, _ = self._request("/api/scan", method="POST", body={"target": "192.168.1.0/30"})
            self.assertEqual(s2, 409)
            gate.set()
            job_id = json.loads(b1)["job_id"]
            for _ in range(30):
                _, pb = self._request(f"/api/scan/{job_id}")
                if json.loads(pb)["phase"] in ("done", "error"):
                    break
                time.sleep(0.02)


class TestDesktopUIHelpers(unittest.TestCase):
    def test_ip_sort_and_filter_and_roles(self):
        devices = [
            {"ip": "192.168.1.10", "mac": "AA:AA:AA:AA:AA:10", "hostname": "phone", "status": "arp-cached"},
            {"ip": "192.168.1.2", "mac": "AA:AA:AA:AA:AA:02", "hostname": "laptop", "status": "active"},
        ]
        sorted_ips = [d["ip"] for d in sorted(devices, key=lambda d: desktop_ui.ip_sort_key(d["ip"]))]
        self.assertEqual(sorted_ips, ["192.168.1.2", "192.168.1.10"])

        self.assertEqual(len(desktop_ui.filter_devices(devices, "active", "")), 1)
        self.assertEqual(len(desktop_ui.filter_devices(devices, "all", "lap")), 1)
        self.assertEqual(desktop_ui.resolve_role("192.168.1.1", "192.168.1.1", "192.168.1.2"), "GW")
        self.assertEqual(desktop_ui.resolve_role("192.168.1.2", "192.168.1.1", "192.168.1.2"), "YOU")

    def test_radial_positions_excludes_gateway(self):
        devices = [
            {"ip": "192.168.1.1", "status": "active"},
            {"ip": "192.168.1.2", "status": "active"},
            {"ip": "192.168.1.3", "status": "arp-cached"},
        ]
        pts = desktop_ui.compute_radial_positions(devices, "192.168.1.1")
        self.assertEqual([d["ip"] for d, _, _ in pts], ["192.168.1.2", "192.168.1.3"])

    def test_tk_smoke(self):
        try:
            root = tk.Tk()
            root.withdraw()
        except tk.TclError:
            self.skipTest("No display available for Tkinter")
            return
        try:
            app = desktop_ui.NetworkScannerApp(root)
            self.assertEqual(app.state_badge.cget("text"), "READY")
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
