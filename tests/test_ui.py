import json
import os
import sys
import tempfile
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
        self.tmpdir = tempfile.TemporaryDirectory()
        self.baseline_path = os.path.join(self.tmpdir.name, "baseline.json")
        self.server = web_ui.create_server("127.0.0.1", 0, baseline_path=self.baseline_path)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmpdir.cleanup()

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
                "baseline_exists": False,
                "baseline_count": 0,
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

    def test_baseline_endpoints_and_scan_diff(self):
        status, body = self._request("/api/baseline")
        self.assertEqual(status, 200)
        parsed = json.loads(body)
        self.assertFalse(parsed["exists"])
        self.assertEqual(parsed["count"], 0)

        # POST /api/baseline without devices or completed scan -> 400
        s_empty, _ = self._request("/api/baseline", method="POST", body={})
        self.assertEqual(s_empty, 400)

        s_bad, _ = self._request("/api/baseline", method="POST", body={"devices": []})
        self.assertEqual(s_bad, 400)

        trusted = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3", "hostname": "gw.local", "status": "active"},
            {"ip": "192.168.1.2", "mac": "B8:27:EB:11:22:33", "hostname": "pi.local", "status": "active"},
            {"ip": "192.168.1.3", "mac": "50:C7:BF:AA:BB:CC", "hostname": "ap.local", "status": "active"},
        ]
        s_save, b_save = self._request(
            "/api/baseline",
            method="POST",
            body={"network": "192.168.1.0/24", "devices": trusted},
        )
        self.assertEqual(s_save, 200)
        saved_json = json.loads(b_save)
        self.assertTrue(saved_json["saved"])
        self.assertEqual(saved_json["count"], 3)
        self.assertEqual(saved_json["baseline_report"]["status"], "clean")

        s_get, b_get = self._request("/api/baseline")
        self.assertEqual(s_get, 200)
        self.assertTrue(json.loads(b_get)["exists"])
        self.assertEqual(json.loads(b_get)["count"], 3)

        # Scan with 1 TRUSTED (.1), 1 MAC_CHANGED (.2), 1 NEW (.4), 1 MISSING (.3)
        changed_scan = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3", "hostname": "gw.local", "status": "active"},
            {"ip": "192.168.1.2", "mac": "DE:AD:BE:EF:00:02", "hostname": "pi.local", "status": "active"},
            {"ip": "192.168.1.4", "mac": "E2:B8:C9:4B:E3:4F", "hostname": "Unknown", "status": "active"},
        ]
        with mock.patch.object(web_ui.wifi_scanner, "scan", return_value=changed_scan):
            s_sync, b_sync = self._request("/api/scan?sync=1", method="POST", body={"target": "192.168.1.0/29"})
        self.assertEqual(s_sync, 200)
        sync_data = json.loads(b_sync)
        self.assertEqual(sync_data["baseline_report"]["status"], "alert")
        self.assertEqual(
            sync_data["baseline_report"]["counts"],
            {"TRUSTED": 1, "NEW": 1, "MAC_CHANGED": 1, "MISSING": 1},
        )
        labels = {d["ip"]: d["baseline_status"] for d in sync_data["devices"]}
        self.assertEqual(
            labels,
            {"192.168.1.1": "TRUSTED", "192.168.1.2": "MAC_CHANGED", "192.168.1.4": "NEW"},
        )

        # Async scan + POST /api/baseline using latest completed scan
        with mock.patch.object(web_ui.wifi_scanner, "scan", return_value=changed_scan):
            s_async, b_async = self._request("/api/scan", method="POST", body={"target": "192.168.1.0/29"})
            self.assertEqual(s_async, 202)
            job_id = json.loads(b_async)["job_id"]
            for _ in range(30):
                _, pb = self._request(f"/api/scan/{job_id}")
                parsed_job = json.loads(pb)
                if parsed_job["phase"] == "done":
                    self.assertEqual(parsed_job["baseline_report"]["status"], "alert")
                    break
                time.sleep(0.02)

        s_retrust, b_retrust = self._request("/api/baseline", method="POST", body={})
        self.assertEqual(s_retrust, 200)
        self.assertEqual(json.loads(b_retrust)["count"], 3)

        s_del, b_del = self._request("/api/baseline", method="DELETE")
        self.assertEqual(s_del, 200)
        self.assertTrue(json.loads(b_del)["cleared"])
        _, b_after_del = self._request("/api/baseline")
        self.assertFalse(json.loads(b_after_del)["exists"])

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

    def test_baseline_endpoints_and_scan_diff(self):
        status, body = self._request("/api/baseline")
        self.assertEqual(status, 200)
        parsed = json.loads(body)
        self.assertFalse(parsed["exists"])
        self.assertEqual(parsed["count"], 0)

        # POST /api/baseline without devices or completed scan -> 400
        s_empty, _ = self._request("/api/baseline", method="POST", body={})
        self.assertEqual(s_empty, 400)

        s_bad, _ = self._request("/api/baseline", method="POST", body={"devices": []})
        self.assertEqual(s_bad, 400)

        trusted = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3", "hostname": "gw.local", "status": "active"},
            {"ip": "192.168.1.2", "mac": "B8:27:EB:11:22:33", "hostname": "pi.local", "status": "active"},
            {"ip": "192.168.1.3", "mac": "50:C7:BF:AA:BB:CC", "hostname": "ap.local", "status": "active"},
        ]
        s_save, b_save = self._request(
            "/api/baseline",
            method="POST",
            body={"network": "192.168.1.0/24", "devices": trusted},
        )
        self.assertEqual(s_save, 200)
        saved_json = json.loads(b_save)
        self.assertTrue(saved_json["saved"])
        self.assertEqual(saved_json["count"], 3)
        self.assertEqual(saved_json["baseline_report"]["status"], "clean")

        s_get, b_get = self._request("/api/baseline")
        self.assertEqual(s_get, 200)
        self.assertTrue(json.loads(b_get)["exists"])
        self.assertEqual(json.loads(b_get)["count"], 3)

        # Scan with 1 TRUSTED (.1), 1 MAC_CHANGED (.2), 1 NEW (.4), 1 MISSING (.3)
        changed_scan = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3", "hostname": "gw.local", "status": "active"},
            {"ip": "192.168.1.2", "mac": "DE:AD:BE:EF:00:02", "hostname": "pi.local", "status": "active"},
            {"ip": "192.168.1.4", "mac": "E2:B8:C9:4B:E3:4F", "hostname": "Unknown", "status": "active"},
        ]
        with mock.patch.object(web_ui.wifi_scanner, "scan", return_value=changed_scan):
            s_sync, b_sync = self._request("/api/scan?sync=1", method="POST", body={"target": "192.168.1.0/29"})
        self.assertEqual(s_sync, 200)
        sync_data = json.loads(b_sync)
        self.assertEqual(sync_data["baseline_report"]["status"], "alert")
        self.assertEqual(
            sync_data["baseline_report"]["counts"],
            {"TRUSTED": 1, "NEW": 1, "MAC_CHANGED": 1, "MISSING": 1},
        )
        labels = {d["ip"]: d["baseline_status"] for d in sync_data["devices"]}
        self.assertEqual(
            labels,
            {"192.168.1.1": "TRUSTED", "192.168.1.2": "MAC_CHANGED", "192.168.1.4": "NEW"},
        )

        # Async scan + POST /api/baseline using latest completed scan
        with mock.patch.object(web_ui.wifi_scanner, "scan", return_value=changed_scan):
            s_async, b_async = self._request("/api/scan", method="POST", body={"target": "192.168.1.0/29"})
            self.assertEqual(s_async, 202)
            job_id = json.loads(b_async)["job_id"]
            for _ in range(30):
                _, pb = self._request(f"/api/scan/{job_id}")
                parsed_job = json.loads(pb)
                if parsed_job["phase"] == "done":
                    self.assertEqual(parsed_job["baseline_report"]["status"], "alert")
                    break
                time.sleep(0.02)

        s_retrust, b_retrust = self._request("/api/baseline", method="POST", body={})
        self.assertEqual(s_retrust, 200)
        self.assertEqual(json.loads(b_retrust)["count"], 3)

        s_del, b_del = self._request("/api/baseline", method="DELETE")
        self.assertEqual(s_del, 200)
        self.assertTrue(json.loads(b_del)["cleared"])
        _, b_after_del = self._request("/api/baseline")
        self.assertFalse(json.loads(b_after_del)["exists"])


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

        tagged = [
            {"ip": "192.168.1.1", "mac": "AA:AA:AA:AA:AA:01", "hostname": "gw", "status": "active", "baseline_status": "TRUSTED"},
            {"ip": "192.168.1.5", "mac": "AA:AA:AA:AA:AA:05", "hostname": "rogue", "status": "active", "baseline_status": "NEW"},
        ]
        missing = [
            {"ip": "192.168.1.9", "mac": "AA:AA:AA:AA:AA:09", "hostname": "nas", "status": "missing", "baseline_status": "MISSING"},
        ]
        self.assertEqual(len(desktop_ui.filter_devices(tagged, "alerts", "", missing_devices=missing)), 1)
        self.assertEqual(len(desktop_ui.filter_devices(tagged, "missing", "", missing_devices=missing)), 1)
        self.assertEqual(len(desktop_ui.filter_devices(tagged, "all", "", missing_devices=missing)), 3)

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
            with tempfile.TemporaryDirectory() as tmpdir:
                base_path = os.path.join(tmpdir, "baseline.json")
                app = desktop_ui.NetworkScannerApp(root, baseline_path=base_path)
                self.assertEqual(app.state_badge.cget("text"), "READY")
                app.devices = [
                    {
                        "ip": "192.168.1.1",
                        "mac": "08:63:32:61:FB:C3",
                        "hostname": "gw.local",
                        "status": "active",
                        "vendor": "Unknown",
                        "randomized_mac": False,
                    }
                ]
                app.trust_current_lan()
                self.assertTrue(os.path.exists(base_path))
                self.assertEqual(app.devices[0]["baseline_status"], "TRUSTED")
                app.clear_baseline()
                self.assertFalse(os.path.exists(base_path))
                self.assertNotIn("baseline_status", app.devices[0])
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
