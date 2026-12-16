#!/usr/bin/env python3
"""
Web Dashboard UI for Universal Network Scanner (pure Python stdlib).

Usage:
    python web_ui.py
    python web_ui.py --port 8765 --no-browser
"""

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser

import wifi_scanner

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"
DEFAULT_BASELINE_PATH = Path(__file__).resolve().parent / wifi_scanner.DEFAULT_BASELINE_FILE


def _apply_baseline(devices, baseline_path):
    """Compare devices against baseline_path if it exists; return (devices, report_or_none)."""
    path = Path(baseline_path)
    if not path.exists():
        cleaned = []
        for d in devices:
            entry = dict(d)
            entry.pop("baseline_status", None)
            entry.pop("expected_mac", None)
            cleaned.append(entry)
        return cleaned, None
    try:
        baseline = wifi_scanner.load_baseline(path)
    except ValueError as exc:
        return devices, {
            "status": "error",
            "baseline_count": 0,
            "counts": {"TRUSTED": 0, "NEW": 0, "MAC_CHANGED": 0, "MISSING": 0},
            "missing_devices": [],
            "summary": f"BASELINE ERROR: {exc}",
        }
    report = wifi_scanner.compare_baseline(devices, baseline)
    return report["devices"], {
        "status": report["status"],
        "baseline_count": report["baseline_count"],
        "network": report["network"],
        "updated_at": report["updated_at"],
        "counts": report["counts"],
        "missing_devices": report["missing_devices"],
        "summary": report["summary"],
    }


def _send_json(handler, status, payload):
    body = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _validate_scan_payload(payload):
    """Validate and normalize scan request JSON; raise ValueError on invalid input."""
    target = str(payload.get("target") or "").strip() or wifi_scanner.get_default_network()
    net = ipaddress.ip_network(target, strict=False)

    try:
        workers = int(payload.get("workers", 64))
        timeout = float(payload.get("timeout", 0.5))
    except (TypeError, ValueError) as exc:
        raise ValueError("workers and timeout must be numeric.") from exc

    if workers < 1 or workers > 512:
        raise ValueError("workers must be between 1 and 512.")
    if timeout <= 0 or timeout > 10:
        raise ValueError("timeout must be between 0 and 10 seconds.")

    ping_only = bool(payload.get("ping_only", False))
    force = bool(payload.get("force", False))

    total_hosts = max(0, net.num_addresses - 2) if net.prefixlen < 31 else net.num_addresses
    if total_hosts > wifi_scanner.MAX_HOSTS_DEFAULT and not force:
        raise ValueError(
            f"Subnet {net} has {total_hosts} hosts (limit {wifi_scanner.MAX_HOSTS_DEFAULT}). "
            "Enable Force >4096 hosts to scan larger ranges."
        )

    return {
        "target": str(net),
        "workers": workers,
        "timeout": timeout,
        "ping_only": ping_only,
        "force": force,
        "total_hosts": total_hosts,
    }


class ScanJobStore:
    """Thread-safe in-memory store for scan jobs."""

    def __init__(self, baseline_path=None):
        self.lock = threading.Lock()
        self.jobs = {}
        self.active_job_id = None
        self.last_completed_job_id = None
        self.baseline_path = Path(baseline_path) if baseline_path else DEFAULT_BASELINE_PATH

    def try_start(self, params):
        """Register a new scan job or return None if one is already running."""
        with self.lock:
            if self.active_job_id is not None:
                active = self.jobs.get(self.active_job_id)
                if active and active["phase"] not in ("done", "error"):
                    return None

            job_id = uuid.uuid4().hex[:12]
            self.jobs[job_id] = {
                "job_id": job_id,
                "target": params["target"],
                "gateway_ip": wifi_scanner.infer_gateway_ip(params["target"]),
                "local_ip": wifi_scanner.get_local_ip(),
                "phase": "probing",
                "completed": 0,
                "total": params["total_hosts"],
                "started_at": time.perf_counter(),
                "elapsed_seconds": 0.0,
                "devices": [],
                "arp_integrity": None,
                "baseline_report": None,
                "error": None,
            }
            self.active_job_id = job_id
            return job_id

    def update_progress(self, job_id, info):
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return
            job["phase"] = info.get("phase", job["phase"])
            job["completed"] = info.get("completed", job["completed"])
            job["total"] = info.get("total", job["total"])
            job["elapsed_seconds"] = round(time.perf_counter() - job["started_at"], 2)

    def finish(self, job_id, devices):
        annotated_devices, baseline_report = _apply_baseline(devices, self.baseline_path)
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return
            job["phase"] = "done"
            job["devices"] = annotated_devices
            job["arp_integrity"] = wifi_scanner.analyze_arp_integrity(annotated_devices)
            job["baseline_report"] = baseline_report
            job["completed"] = len(annotated_devices)
            job["total"] = len(annotated_devices)
            job["elapsed_seconds"] = round(time.perf_counter() - job["started_at"], 2)
            self.last_completed_job_id = job_id
            if self.active_job_id == job_id:
                self.active_job_id = None

    def latest_scan(self):
        with self.lock:
            if not self.last_completed_job_id:
                return None, None
            job = self.jobs.get(self.last_completed_job_id)
            if not job or job["phase"] != "done":
                return None, None
            return list(job["devices"]), job["target"]

    def reapply_baseline(self):
        with self.lock:
            if not self.last_completed_job_id:
                return
            job = self.jobs.get(self.last_completed_job_id)
            if not job or job["phase"] != "done":
                return
            devices_copy = list(job["devices"])
        annotated_devices, baseline_report = _apply_baseline(devices_copy, self.baseline_path)
        with self.lock:
            job = self.jobs.get(self.last_completed_job_id)
            if job and job["phase"] == "done":
                job["devices"] = annotated_devices
                job["baseline_report"] = baseline_report

    def fail(self, job_id, error_msg):
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return
            job["phase"] = "error"
            job["error"] = error_msg
            job["elapsed_seconds"] = round(time.perf_counter() - job["started_at"], 2)
            if self.active_job_id == job_id:
                self.active_job_id = None

    def snapshot(self, job_id):
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return None
            snap = dict(job)
            if snap["phase"] not in ("done", "error"):
                snap["elapsed_seconds"] = round(time.perf_counter() - snap["started_at"], 2)
            snap.pop("started_at", None)
            return snap


def make_handler(job_store):
    """Create a request handler bound to the given ScanJobStore."""

    class ScannerRequestHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                if not STATIC_INDEX.exists():
                    _send_json(self, HTTPStatus.NOT_FOUND, {"error": "Dashboard HTML not found."})
                    return
                html_bytes = STATIC_INDEX.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
                return

            if path == "/api/defaults":
                default_net = wifi_scanner.get_default_network()
                baseline_exists = job_store.baseline_path.exists()
                baseline_count = 0
                if baseline_exists:
                    try:
                        baseline_count = len(wifi_scanner.load_baseline(job_store.baseline_path)["devices"])
                    except ValueError:
                        baseline_count = 0
                _send_json(
                    self,
                    HTTPStatus.OK,
                    {
                        "default_network": default_net,
                        "local_ip": wifi_scanner.get_local_ip(),
                        "gateway_ip": wifi_scanner.infer_gateway_ip(default_net),
                        "max_hosts_default": wifi_scanner.MAX_HOSTS_DEFAULT,
                        "baseline_exists": baseline_exists,
                        "baseline_count": baseline_count,
                    },
                )
                return

            if path == "/api/baseline":
                if not job_store.baseline_path.exists():
                    _send_json(
                        self,
                        HTTPStatus.OK,
                        {
                            "exists": False,
                            "path": job_store.baseline_path.name,
                            "network": None,
                            "updated_at": None,
                            "count": 0,
                            "devices": [],
                        },
                    )
                    return
                try:
                    data = wifi_scanner.load_baseline(job_store.baseline_path)
                except ValueError as exc:
                    _send_json(self, HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
                _send_json(
                    self,
                    HTTPStatus.OK,
                    {
                        "exists": True,
                        "path": job_store.baseline_path.name,
                        "network": data["network"],
                        "updated_at": data["updated_at"],
                        "count": len(data["devices"]),
                        "devices": data["devices"],
                    },
                )
                return

            if path == "/api/health":
                _send_json(self, HTTPStatus.OK, {"status": "ok"})
                return

            if path.startswith("/api/scan/"):
                job_id = path[len("/api/scan/"):].strip("/")
                snap = job_store.snapshot(job_id)
                if snap is None:
                    _send_json(self, HTTPStatus.NOT_FOUND, {"error": "Scan job not found."})
                    return
                _send_json(self, HTTPStatus.OK, snap)
                return

            _send_json(self, HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def _read_json_body(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ValueError("Invalid Content-Length") from exc
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError("Malformed JSON body") from exc
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
            return payload

        def do_DELETE(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/api/baseline":
                _send_json(self, HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            if job_store.baseline_path.exists():
                job_store.baseline_path.unlink()
            job_store.reapply_baseline()
            _send_json(self, HTTPStatus.OK, {"cleared": True})

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/baseline":
                try:
                    payload = self._read_json_body()
                except ValueError as exc:
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                devices = payload.get("devices")
                network = payload.get("network")
                if devices is None:
                    latest_devices, latest_target = job_store.latest_scan()
                    if latest_devices is None:
                        _send_json(
                            self,
                            HTTPStatus.BAD_REQUEST,
                            {"error": "No devices provided and no completed scan available."},
                        )
                        return
                    devices = latest_devices
                    network = network or latest_target

                if not isinstance(devices, list) or not devices:
                    _send_json(
                        self,
                        HTTPStatus.BAD_REQUEST,
                        {"error": "devices must be a non-empty list."},
                    )
                    return

                saved = wifi_scanner.save_baseline(job_store.baseline_path, devices, network=network)
                if not saved["devices"]:
                    if job_store.baseline_path.exists():
                        job_store.baseline_path.unlink()
                    _send_json(
                        self,
                        HTTPStatus.BAD_REQUEST,
                        {"error": "No valid device records (IP + MAC) to trust."},
                    )
                    return

                job_store.reapply_baseline()
                annotated_devices, baseline_report = _apply_baseline(devices, job_store.baseline_path)
                _send_json(
                    self,
                    HTTPStatus.OK,
                    {
                        "saved": True,
                        "path": job_store.baseline_path.name,
                        "count": len(saved["devices"]),
                        "updated_at": saved["updated_at"],
                        "baseline": saved,
                        "devices": annotated_devices,
                        "baseline_report": baseline_report,
                    },
                )
                return

            if parsed.path != "/api/scan":
                _send_json(self, HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return

            try:
                payload = self._read_json_body()
                params = _validate_scan_payload(payload)
            except ValueError as exc:
                _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            query = urllib.parse.parse_qs(parsed.query)
            sync_mode = query.get("sync", ["0"])[0] == "1"

            if sync_mode:
                started = time.perf_counter()
                try:
                    devices = wifi_scanner.scan(
                        params["target"],
                        workers=params["workers"],
                        timeout=params["timeout"],
                        use_tcp=not params["ping_only"],
                        force=params["force"],
                        quiet=True,
                    )
                except ValueError as exc:
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                annotated_devices, baseline_report = _apply_baseline(devices, job_store.baseline_path)
                _send_json(
                    self,
                    HTTPStatus.OK,
                    {
                        "target": params["target"],
                        "gateway_ip": wifi_scanner.infer_gateway_ip(params["target"]),
                        "local_ip": wifi_scanner.get_local_ip(),
                        "duration_seconds": round(time.perf_counter() - started, 3),
                        "count": len(annotated_devices),
                        "arp_integrity": wifi_scanner.analyze_arp_integrity(annotated_devices),
                        "baseline_report": baseline_report,
                        "devices": annotated_devices,
                    },
                )
                return

            job_id = job_store.try_start(params)
            if job_id is None:
                _send_json(
                    self,
                    HTTPStatus.CONFLICT,
                    {"error": "A scan is already in progress."},
                )
                return

            def runner():
                try:
                    devices = wifi_scanner.scan(
                        params["target"],
                        workers=params["workers"],
                        timeout=params["timeout"],
                        use_tcp=not params["ping_only"],
                        force=params["force"],
                        quiet=True,
                        progress_callback=lambda info: job_store.update_progress(job_id, info),
                    )
                    job_store.finish(job_id, devices)
                except Exception as exc:
                    job_store.fail(job_id, str(exc))

            threading.Thread(target=runner, daemon=True).start()
            _send_json(
                self,
                HTTPStatus.ACCEPTED,
                {"job_id": job_id, "target": params["target"]},
            )

    return ScannerRequestHandler


def create_server(host="127.0.0.1", port=8765, baseline_path=None):
    """Create a ThreadingHTTPServer bound to host:port."""
    store = ScanJobStore(baseline_path=baseline_path)
    return ThreadingHTTPServer((host, port), make_handler(store))


def run_web_ui(host="127.0.0.1", port=8765, open_browser=True):
    """Start the local web dashboard and block until Ctrl+C."""
    try:
        server = create_server(host=host, port=port)
    except OSError:
        server = create_server(host=host, port=0)

    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print(f"[*] Universal Network Scanner Web UI running at {url}")
    print("[*] Press Ctrl+C to stop.")

    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping web server.")
    finally:
        server.server_close()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Launch the Web Dashboard UI.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765).")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser.")
    args = parser.parse_args(argv)
    return run_web_ui(host=args.host, port=args.port, open_browser=not args.no_browser)


if __name__ == "__main__":
    sys.exit(main())
