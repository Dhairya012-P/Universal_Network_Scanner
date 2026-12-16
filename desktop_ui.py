#!/usr/bin/env python3
"""
Tkinter Desktop GUI for Universal Network Scanner (pure Python stdlib).

Usage:
    python desktop_ui.py
    python wifi_scanner.py --gui
"""

import ipaddress
import json
import math
from pathlib import Path
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import wifi_scanner

COLORS = {
    "sage": "#4E6851",
    "sage_deep": "#374B3A",
    "sage_line": "#648067",
    "sage_muted": "#B7C4B3",
    "sand": "#DCC9A9",
    "sand_sheet": "#E6D7BC",
    "sand_line": "#B09D7C",
    "ink": "#1B221C",
    "ink_muted": "#4D574E",
    "crimson": "#B83A2D",
    "crimson_hover": "#9B2D22",
    "on_crimson": "#F7EFE1",
}


def ip_sort_key(ip_str):
    """Return numeric IPv4 sort key for sorting device rows."""
    try:
        return int(ipaddress.ip_address(ip_str))
    except ValueError:
        return 0


def filter_devices(devices, status_filter="all", query="", missing_devices=None):
    """Filter device dicts by status/baseline filter and search query."""
    q = (query or "").strip().lower()
    missing = list(missing_devices or [])
    if status_filter == "missing":
        pool = missing
    elif status_filter == "alerts":
        pool = [d for d in devices if d.get("baseline_status") in ("NEW", "MAC_CHANGED")]
    elif status_filter == "all":
        pool = list(devices) + missing
    else:
        pool = [d for d in devices if d.get("status") == status_filter]

    out = []
    for d in pool:
        if q:
            haystack = (
                f"{d.get('ip', '')} {d.get('mac', '')} "
                f"{d.get('vendor', '')} {d.get('baseline_status', '')} {d.get('hostname', '')}"
            ).lower()
            if q not in haystack:
                continue
        out.append(d)
    return out


def compute_radial_positions(devices, gateway_ip, cx=135, cy=135, max_nodes=28):
    """Compute (device, x, y) tuples for radial constellation rendering."""
    visible = [d for d in devices[:max_nodes] if d.get("ip") != gateway_ip]
    total = max(1, len(visible))
    positions = []
    for idx, dev in enumerate(visible):
        angle = (idx / total) * math.pi * 2 - math.pi / 2
        radius = (68 + (idx % 2) * 28) if dev.get("status") == "active" else 102
        x = cx + math.cos(angle) * radius
        y = cy + math.sin(angle) * radius
        positions.append((dev, x, y))
    return positions


def resolve_role(ip, gateway_ip, local_ip):
    """Return display role tag ('GW', 'YOU', or '')."""
    if gateway_ip and ip == gateway_ip:
        return "GW"
    if local_ip and ip == local_ip:
        return "YOU"
    return ""


class NetworkScannerApp:
    """Asymmetric split-instrument Tkinter desktop application."""

    def __init__(self, root, baseline_path=None):
        self.root = root
        self.root.title("Universal Network Scanner")
        self.root.geometry("1120x680")
        self.root.minsize(960, 580)
        self.root.configure(bg=COLORS["sand"])

        self.default_network = wifi_scanner.get_default_network()
        self.local_ip = wifi_scanner.get_local_ip()
        self.gateway_ip = wifi_scanner.infer_gateway_ip(self.default_network)
        self.current_target = self.default_network
        self.baseline_path = (
            Path(baseline_path)
            if baseline_path
            else Path(__file__).resolve().parent / wifi_scanner.DEFAULT_BASELINE_FILE
        )

        self.devices = []
        self.baseline_report = None
        self.last_elapsed = None
        self.selected_ip = None
        self.sort_col = "ip"
        self.sort_asc = True
        self.scanning = False
        self.scan_started_at = 0.0
        self.params_open = False
        self.inspector_open = False
        self.node_ip_map = {}

        self.msg_queue = queue.Queue()

        self.target_var = tk.StringVar(value=self.default_network)
        self.workers_var = tk.StringVar(value="64")
        self.timeout_var = tk.StringVar(value="0.5")
        self.ping_only_var = tk.BooleanVar(value=False)
        self.force_var = tk.BooleanVar(value=False)
        self.search_var = tk.StringVar(value="")
        self.filter_var = tk.StringVar(value="all")
        self.telemetry_var = tk.StringVar(value="0 HOSTS  ·  0 ACTIVE  ·  0 CACHED  ·  —")
        self.scope_info_var = tk.StringVar(value=self.default_network)

        self._configure_styles()
        self._build_layout()
        self._bind_events()
        self._draw_radar()
        self.root.after(100, self._poll_queue)

    def _configure_styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(
            "Ledger.Treeview",
            background=COLORS["sand"],
            fieldbackground=COLORS["sand"],
            foreground=COLORS["ink"],
            rowheight=28,
            borderwidth=0,
            font=("Cascadia Code", 9),
        )
        style.configure(
            "Ledger.Treeview.Heading",
            background=COLORS["sand_sheet"],
            foreground=COLORS["ink_muted"],
            relief="flat",
            font=("Cascadia Code", 8, "bold"),
        )
        style.map(
            "Ledger.Treeview",
            background=[("selected", COLORS["sand_sheet"])],
            foreground=[("selected", COLORS["crimson"])],
        )
        style.configure(
            "Scan.Horizontal.TProgressbar",
            troughcolor=COLORS["sand_sheet"],
            background=COLORS["crimson"],
            thickness=4,
            borderwidth=0,
        )

    def _build_layout(self):
        self.root.grid_columnconfigure(0, weight=0, minsize=330)
        self.root.grid_columnconfigure(1, weight=1)
        self.root.grid_rowconfigure(0, weight=1)

        # ================= LEFT INSTRUMENT SPINE (#4E6851) =================
        self.spine = tk.Frame(self.root, bg=COLORS["sage"], padx=18, pady=18, width=330)
        self.spine.grid(row=0, column=0, sticky="nsew")
        self.spine.grid_propagate(False)

        # Header
        hdr = tk.Frame(self.spine, bg=COLORS["sage"])
        hdr.pack(fill="x", pady=(0, 12))
        hdr_left = tk.Frame(hdr, bg=COLORS["sage"])
        hdr_left.pack(side="left", fill="x", expand=True)
        tk.Label(
            hdr_left,
            text="NET // INSTRUMENT",
            bg=COLORS["sage"],
            fg=COLORS["sage_muted"],
            font=("Cascadia Code", 8),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            hdr_left,
            text="Universal Network Scanner",
            bg=COLORS["sage"],
            fg=COLORS["sand"],
            font=("Segoe UI", 13, "bold"),
            anchor="w",
        ).pack(fill="x")

        self.state_badge = tk.Label(
            hdr,
            text="READY",
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            font=("Cascadia Code", 8, "bold"),
            padx=8,
            pady=3,
        )
        self.state_badge.pack(side="right", anchor="n")

        tk.Frame(self.spine, bg=COLORS["sage_line"], height=1).pack(fill="x", pady=(0, 12))

        # Radar Scope Well
        scope_box = tk.Frame(
            self.spine,
            bg=COLORS["sage_deep"],
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
            padx=8,
            pady=8,
        )
        scope_box.pack(fill="x")

        scope_top = tk.Frame(scope_box, bg=COLORS["sage_deep"])
        scope_top.pack(fill="x", pady=(0, 4))
        tk.Label(
            scope_top,
            text="TOPOLOGY SCOPE",
            bg=COLORS["sage_deep"],
            fg=COLORS["sage_muted"],
            font=("Cascadia Code", 8),
        ).pack(side="left")
        tk.Label(
            scope_top,
            textvariable=self.scope_info_var,
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            font=("Cascadia Code", 8),
        ).pack(side="right")

        self.radar_canvas = tk.Canvas(
            scope_box,
            width=270,
            height=270,
            bg=COLORS["sage_deep"],
            highlightthickness=0,
        )
        self.radar_canvas.pack(anchor="center")

        # Command Deck (bottom of spine)
        deck = tk.Frame(self.spine, bg=COLORS["sage"])
        deck.pack(side="bottom", fill="x", pady=(12, 0))
        tk.Frame(deck, bg=COLORS["sage_line"], height=1).pack(fill="x", pady=(0, 10))

        cidr_row = tk.Frame(deck, bg=COLORS["sage"])
        cidr_row.pack(fill="x")
        self.cidr_entry = tk.Entry(
            cidr_row,
            textvariable=self.target_var,
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            insertbackground=COLORS["sand"],
            relief="flat",
            font=("Cascadia Code", 10),
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
        )
        self.cidr_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 6))

        self.scan_btn = tk.Button(
            cidr_row,
            text="SCAN",
            command=self.start_scan,
            bg=COLORS["crimson"],
            fg=COLORS["on_crimson"],
            activebackground=COLORS["crimson_hover"],
            activeforeground=COLORS["on_crimson"],
            relief="flat",
            font=("Cascadia Code", 9, "bold"),
            padx=14,
            pady=6,
            cursor="hand2",
        )
        self.scan_btn.pack(side="right")

        base_row = tk.Frame(deck, bg=COLORS["sage"])
        base_row.pack(fill="x", pady=(8, 0))
        self.trust_btn = tk.Button(
            base_row,
            text="TRUST CURRENT LAN",
            command=self.trust_current_lan,
            state="disabled",
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            activebackground=COLORS["sage_line"],
            activeforeground=COLORS["sand"],
            relief="flat",
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
            font=("Cascadia Code", 8, "bold"),
            pady=5,
            cursor="hand2",
        )
        self.trust_btn.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self.clear_baseline_btn = tk.Button(
            base_row,
            text="CLEAR",
            command=self.clear_baseline,
            state="normal" if self.baseline_path.exists() else "disabled",
            bg=COLORS["sage"],
            fg=COLORS["sage_muted"],
            activebackground=COLORS["sage_deep"],
            activeforeground=COLORS["sand"],
            relief="flat",
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
            font=("Cascadia Code", 8),
            padx=8,
            pady=5,
            cursor="hand2",
        )
        self.clear_baseline_btn.pack(side="right")

        self.params_btn = tk.Button(
            deck,
            text="Parameters & Export  ▾",
            command=self._toggle_params,
            bg=COLORS["sage"],
            fg=COLORS["sand"],
            activebackground=COLORS["sage_deep"],
            activeforeground=COLORS["sand"],
            relief="flat",
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
            font=("Cascadia Code", 8),
            anchor="w",
            padx=8,
            pady=5,
            cursor="hand2",
        )
        self.params_btn.pack(fill="x", pady=(8, 0))

        self.params_tray = tk.Frame(
            deck,
            bg=COLORS["sage_deep"],
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
            padx=10,
            pady=8,
        )

        pgrid = tk.Frame(self.params_tray, bg=COLORS["sage_deep"])
        pgrid.pack(fill="x")
        tk.Label(pgrid, text="WORKERS", bg=COLORS["sage_deep"], fg=COLORS["sage_muted"], font=("Cascadia Code", 7)).grid(row=0, column=0, sticky="w")
        tk.Label(pgrid, text="TIMEOUT (S)", bg=COLORS["sage_deep"], fg=COLORS["sage_muted"], font=("Cascadia Code", 7)).grid(row=0, column=1, sticky="w", padx=(8, 0))
        tk.Entry(pgrid, textvariable=self.workers_var, width=10, bg=COLORS["sage"], fg=COLORS["sand"], relief="flat", font=("Cascadia Code", 9)).grid(row=1, column=0, sticky="ew", pady=(2, 6))
        tk.Entry(pgrid, textvariable=self.timeout_var, width=10, bg=COLORS["sage"], fg=COLORS["sand"], relief="flat", font=("Cascadia Code", 9)).grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=(2, 6))
        pgrid.grid_columnconfigure(0, weight=1)
        pgrid.grid_columnconfigure(1, weight=1)

        tk.Checkbutton(
            self.params_tray,
            text="ICMP ping only",
            variable=self.ping_only_var,
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            selectcolor=COLORS["sage"],
            activebackground=COLORS["sage_deep"],
            activeforeground=COLORS["sand"],
            font=("Segoe UI", 8),
        ).pack(anchor="w")

        tk.Checkbutton(
            self.params_tray,
            text="Allow >4096 hosts",
            variable=self.force_var,
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            selectcolor=COLORS["sage"],
            activebackground=COLORS["sage_deep"],
            activeforeground=COLORS["sand"],
            font=("Segoe UI", 8),
        ).pack(anchor="w")

        exp_row = tk.Frame(self.params_tray, bg=COLORS["sage_deep"])
        exp_row.pack(fill="x", pady=(6, 0))
        self.export_json_btn = tk.Button(
            exp_row,
            text="EXPORT JSON",
            command=lambda: self._export("json"),
            state="disabled",
            bg=COLORS["sage"],
            fg=COLORS["sand"],
            relief="flat",
            font=("Cascadia Code", 8),
            pady=4,
        )
        self.export_json_btn.pack(side="left", fill="x", expand=True, padx=(0, 4))
        self.export_csv_btn = tk.Button(
            exp_row,
            text="EXPORT CSV",
            command=lambda: self._export("csv"),
            state="disabled",
            bg=COLORS["sage"],
            fg=COLORS["sand"],
            relief="flat",
            font=("Cascadia Code", 8),
            pady=4,
        )
        self.export_csv_btn.pack(side="right", fill="x", expand=True, padx=(4, 0))

        # ================= RIGHT EDITORIAL CANVAS (#DCC9A9) =================
        self.canvas = tk.Frame(self.root, bg=COLORS["sand"])
        self.canvas.grid(row=0, column=1, sticky="nsew")
        self.canvas.grid_rowconfigure(2, weight=1)
        self.canvas.grid_columnconfigure(0, weight=1)

        # Telemetry & Filter Strip
        strip = tk.Frame(self.canvas, bg=COLORS["sand"], padx=20, pady=14)
        strip.grid(row=0, column=0, sticky="ew")

        tk.Label(
            strip,
            textvariable=self.telemetry_var,
            bg=COLORS["sand"],
            fg=COLORS["ink"],
            font=("Cascadia Code", 9, "bold"),
        ).pack(side="left")

        filt_box = tk.Frame(strip, bg=COLORS["sand"])
        filt_box.pack(side="right")

        self.search_entry = tk.Entry(
            filt_box,
            textvariable=self.search_var,
            bg=COLORS["sand_sheet"],
            fg=COLORS["ink"],
            insertbackground=COLORS["ink"],
            relief="flat",
            font=("Cascadia Code", 9),
            width=16,
            highlightbackground=COLORS["sand_line"],
            highlightthickness=1,
        )
        self.search_entry.pack(side="left", ipady=3, padx=(0, 8))

        for label, val in (
            ("ALL", "all"),
            ("ACTIVE", "active"),
            ("CACHED", "arp-cached"),
            ("ALERTS", "alerts"),
            ("MISSING", "missing"),
        ):
            tk.Radiobutton(
                filt_box,
                text=label,
                variable=self.filter_var,
                value=val,
                command=self._refresh_table,
                bg=COLORS["sand"],
                fg=COLORS["ink"],
                selectcolor=COLORS["sand_sheet"],
                activebackground=COLORS["sand"],
                indicatoron=False,
                relief="flat",
                font=("Cascadia Code", 8, "bold"),
                padx=8,
                pady=3,
                cursor="hand2",
            ).pack(side="left", padx=2)

        self.progress = ttk.Progressbar(
            self.canvas,
            style="Scan.Horizontal.TProgressbar",
            mode="determinate",
            maximum=100,
            value=0,
        )
        self.progress.grid(row=1, column=0, sticky="ew")

        # Ledger Table
        table_frame = tk.Frame(self.canvas, bg=COLORS["sand"], padx=20, pady=8)
        table_frame.grid(row=2, column=0, sticky="nsew")
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        cols = ("role", "ip", "mac", "status", "trust", "vendor", "hostname")
        self.tree = ttk.Treeview(
            table_frame,
            columns=cols,
            show="headings",
            style="Ledger.Treeview",
            selectmode="browse",
        )
        headings = {
            "role": "ROLE",
            "ip": "IP ADDRESS",
            "mac": "MAC ADDRESS",
            "status": "STATUS",
            "trust": "BASELINE",
            "vendor": "VENDOR",
            "hostname": "HOSTNAME",
        }
        widths = {
            "role": 50,
            "ip": 122,
            "mac": 144,
            "status": 80,
            "trust": 100,
            "vendor": 125,
            "hostname": 190,
        }
        for col in cols:
            self.tree.heading(col, text=headings[col], command=lambda c=col: self._sort_by(c))
            self.tree.column(col, width=widths[col], anchor="w")

        self.tree.tag_configure("active", foreground=COLORS["sage_deep"])
        self.tree.tag_configure("arp-cached", foreground=COLORS["crimson"])
        self.tree.tag_configure("trust_trusted", foreground=COLORS["sage_deep"])
        self.tree.tag_configure("trust_alert", foreground=COLORS["crimson"])
        self.tree.tag_configure("trust_missing", foreground=COLORS["ink_muted"])

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")

        # Right-click context menu
        self.ctx_menu = tk.Menu(self.root, tearoff=0)
        self.ctx_menu.add_command(label="Copy IP", command=lambda: self._copy_selected("ip"))
        self.ctx_menu.add_command(label="Copy MAC", command=lambda: self._copy_selected("mac"))
        self.ctx_menu.add_command(label="Copy JSON", command=lambda: self._copy_selected("json"))
        self.ctx_menu.add_command(label="Inspect Host", command=self._inspect_selected)

        # Click-to-reveal Host Inspector Sheet (hidden until selection)
        self.inspector_frame = tk.Frame(
            self.canvas,
            bg=COLORS["sand_sheet"],
            highlightbackground=COLORS["crimson"],
            highlightthickness=2,
            padx=20,
            pady=12,
        )
        insp_top = tk.Frame(self.inspector_frame, bg=COLORS["sand_sheet"])
        insp_top.pack(fill="x", pady=(0, 6))
        self.insp_title_lbl = tk.Label(
            insp_top,
            text="Host Inspector",
            bg=COLORS["sand_sheet"],
            fg=COLORS["ink"],
            font=("Cascadia Code", 9, "bold"),
        )
        self.insp_title_lbl.pack(side="left")

        tk.Button(
            insp_top,
            text="×",
            command=self._close_inspector,
            bg=COLORS["sand"],
            fg=COLORS["ink"],
            relief="flat",
            font=("Cascadia Code", 9, "bold"),
            padx=6,
        ).pack(side="right")
        tk.Button(
            insp_top,
            text="Copy JSON",
            command=lambda: self._copy_selected("json"),
            bg=COLORS["sand"],
            fg=COLORS["ink"],
            relief="flat",
            font=("Cascadia Code", 8),
            padx=8,
        ).pack(side="right", padx=(0, 6))

        self.insp_text = tk.Text(
            self.inspector_frame,
            height=6,
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            relief="flat",
            font=("Cascadia Code", 9),
            padx=10,
            pady=8,
        )
        self.insp_text.pack(fill="x")
        self.insp_text.configure(state="disabled")

    def _bind_events(self):
        self.search_var.trace_add("write", lambda *_: self._refresh_table())
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self.tree.bind("<Button-3>", self._on_right_click)
        self.root.bind("<Escape>", lambda *_: self._close_inspector())
        self.root.bind("<Return>", lambda e: self.start_scan() if e.widget == self.cidr_entry else None)

    def _toggle_params(self):
        self.params_open = not self.params_open
        if self.params_open:
            self.params_tray.pack(fill="x", pady=(6, 0))
            self.params_btn.configure(text="Parameters & Export  ▴")
        else:
            self.params_tray.pack_forget()
            self.params_btn.configure(text="Parameters & Export  ▾")

    def start_scan(self):
        if self.scanning:
            return
        target = self.target_var.get().strip() or self.default_network
        try:
            workers = int(self.workers_var.get())
            timeout = float(self.timeout_var.get())
            if workers < 1 or timeout <= 0:
                raise ValueError("Workers must be >= 1 and timeout > 0.")
            ipaddress.ip_network(target, strict=False)
        except ValueError as exc:
            messagebox.showerror("Invalid Input", str(exc))
            return

        self.scanning = True
        self.current_target = target
        self.scan_started_at = time.perf_counter()
        self.gateway_ip = wifi_scanner.infer_gateway_ip(target)
        self.scan_btn.configure(state="disabled", text="...")
        self.state_badge.configure(text="SWEEPING", bg=COLORS["crimson"], fg=COLORS["on_crimson"])
        self.progress.configure(value=5)
        self._close_inspector()

        force = self.force_var.get()
        use_tcp = not self.ping_only_var.get()

        def worker():
            try:
                devices = wifi_scanner.scan(
                    target,
                    workers=workers,
                    timeout=timeout,
                    use_tcp=use_tcp,
                    force=force,
                    quiet=True,
                    progress_callback=lambda info: self.msg_queue.put(("progress", info)),
                )
                self.msg_queue.put(("done", devices))
            except Exception as exc:
                self.msg_queue.put(("error", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.msg_queue.get_nowait()
                if kind == "progress":
                    phase = payload.get("phase", "probing")
                    comp = payload.get("completed", 0)
                    tot = max(1, payload.get("total", 1))
                    elapsed = time.perf_counter() - self.scan_started_at
                    pct = min(100, int((comp / tot) * 100))
                    self.progress.configure(value=pct)
                    self.telemetry_var.set(
                        f"{phase.upper()} ({comp}/{tot})  ·  {elapsed:.1f}s"
                    )
                elif kind == "done":
                    elapsed = time.perf_counter() - self.scan_started_at
                    self.last_elapsed = elapsed
                    self.devices = payload
                    self.scanning = False
                    self.scan_btn.configure(state="normal", text="SCAN")
                    self.state_badge.configure(text="READY", bg=COLORS["sage_deep"], fg=COLORS["sand"])
                    self.progress.configure(value=0)
                    self.scope_info_var.set(self.current_target)
                    self._apply_baseline()
                    self._update_telemetry()
                    state_str = "normal" if self.devices else "disabled"
                    self.export_json_btn.configure(state=state_str)
                    self.export_csv_btn.configure(state=state_str)
                    self.trust_btn.configure(state=state_str)
                    self.clear_baseline_btn.configure(
                        state="normal" if self.baseline_path.exists() else "disabled"
                    )
                    self._refresh_table()
                    self._draw_radar()
                elif kind == "error":
                    self.scanning = False
                    self.scan_btn.configure(state="normal", text="SCAN")
                    self.state_badge.configure(text="READY", bg=COLORS["sage_deep"], fg=COLORS["sand"])
                    self.progress.configure(value=0)
                    self.telemetry_var.set("Scan error")
                    messagebox.showerror("Scan Error", payload)
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    def _all_display_devices(self):
        missing = self.baseline_report.get("missing_devices", []) if self.baseline_report else []
        return list(self.devices) + list(missing)

    def _apply_baseline(self):
        if not self.baseline_path.exists():
            self.baseline_report = None
            for d in self.devices:
                d.pop("baseline_status", None)
                d.pop("expected_mac", None)
            return
        try:
            baseline = wifi_scanner.load_baseline(self.baseline_path)
            report = wifi_scanner.compare_baseline(self.devices, baseline)
            self.devices = report["devices"]
            self.baseline_report = report
        except ValueError as exc:
            self.baseline_report = None
            messagebox.showwarning("Baseline Error", str(exc))

    def _update_telemetry(self):
        active = sum(1 for d in self.devices if d["status"] == "active")
        cached = len(self.devices) - active
        integrity = wifi_scanner.analyze_arp_integrity(self.devices)
        arp_tag = "ARP: CLEAN" if integrity["status"] == "clean" else "ARP: SPOOF WARNING"
        elapsed_str = f"{self.last_elapsed:.2f}s" if self.last_elapsed is not None else "—"
        base_tag = "NO BASELINE"
        if self.baseline_report:
            c = self.baseline_report["counts"]
            if self.baseline_report["status"] == "clean":
                base_tag = "BASELINE: CLEAN"
            else:
                base_tag = f"BASELINE: {c['NEW']} NEW · {c['MAC_CHANGED']} CHG · {c['MISSING']} MISS"
        self.telemetry_var.set(
            f"{len(self.devices)} HOSTS  ·  {active} ACTIVE  ·  {cached} CACHED  ·  {elapsed_str}  ·  {arp_tag}  ·  {base_tag}"
        )

    def trust_current_lan(self):
        if not self.devices:
            return
        try:
            wifi_scanner.save_baseline(self.baseline_path, self.devices, network=self.current_target)
        except OSError as exc:
            messagebox.showerror("Baseline Error", f"Could not save baseline: {exc}")
            return
        self._apply_baseline()
        self.clear_baseline_btn.configure(state="normal")
        self._update_telemetry()
        self._refresh_table()
        self._draw_radar()
        if self.selected_ip:
            self._open_inspector(self.selected_ip)

    def clear_baseline(self):
        if self.baseline_path.exists():
            try:
                self.baseline_path.unlink()
            except OSError as exc:
                messagebox.showerror("Baseline Error", f"Could not remove baseline: {exc}")
                return
        self._apply_baseline()
        self.clear_baseline_btn.configure(state="disabled")
        self._update_telemetry()
        self._refresh_table()
        self._draw_radar()
        if self.selected_ip:
            self._open_inspector(self.selected_ip)

    def _refresh_table(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)

        missing = self.baseline_report.get("missing_devices", []) if self.baseline_report else []
        rows = filter_devices(
            self.devices,
            self.filter_var.get(),
            self.search_var.get(),
            missing_devices=missing,
        )
        sort_key_map = {"trust": "baseline_status"}
        actual_key = sort_key_map.get(self.sort_col, self.sort_col)
        rows.sort(
            key=lambda d: ip_sort_key(d["ip"]) if actual_key == "ip" else str(d.get(actual_key, "")),
            reverse=not self.sort_asc,
        )

        for d in rows:
            role = resolve_role(d["ip"], self.gateway_ip, self.local_ip)
            status_label = "OFFLINE" if d["status"] == "missing" else ("ACTIVE" if d["status"] == "active" else "CACHED")
            trust = d.get("baseline_status", "—")
            vendor = d.get("vendor", wifi_scanner.lookup_mac_vendor(d["mac"]))
            if trust in ("NEW", "MAC_CHANGED"):
                row_tag = "trust_alert"
            elif trust == "MISSING":
                row_tag = "trust_missing"
            elif trust == "TRUSTED":
                row_tag = "trust_trusted"
            else:
                row_tag = d["status"]
            self.tree.insert(
                "",
                "end",
                iid=d["ip"],
                values=(role, d["ip"], d["mac"], status_label, trust, vendor, d["hostname"]),
                tags=(row_tag,),
            )

    def _sort_by(self, col):
        if self.sort_col == col:
            self.sort_asc = not self.sort_asc
        else:
            self.sort_col = col
            self.sort_asc = True
        self._refresh_table()

    def _draw_radar(self):
        c = self.radar_canvas
        c.delete("all")
        self.node_ip_map.clear()
        cx, cy = 135, 135

        c.create_oval(cx - 106, cy - 106, cx + 106, cy + 106, outline=COLORS["sage_line"], dash=(3, 3))
        c.create_oval(cx - 66, cy - 66, cx + 66, cy + 66, outline=COLORS["sage_line"])
        c.create_line(cx, 15, cx, 255, fill=COLORS["sage_line"])
        c.create_line(15, cy, 255, cy, fill=COLORS["sage_line"])

        for dev, x, y in compute_radial_positions(self.devices, self.gateway_ip, cx, cy):
            ip = dev["ip"]
            is_sel = ip == self.selected_ip
            is_active = dev.get("status") == "active"
            is_alert = dev.get("baseline_status") in ("NEW", "MAC_CHANGED")
            line_color = COLORS["crimson"] if (is_sel or is_alert) else (COLORS["sand"] if is_active else "#C48A5A")
            dash = () if is_active else (4, 3)
            c.create_line(cx, cy, x, y, fill=line_color, width=2 if (is_sel or is_alert) else 1, dash=dash)
            fill = COLORS["crimson"] if (is_sel or is_alert) else (COLORS["sand"] if is_active else COLORS["sage_deep"])
            r = 6 if (is_sel or is_alert) else 4
            item = c.create_oval(
                x - r, y - r, x + r, y + r,
                fill=fill,
                outline=COLORS["on_crimson"] if (is_sel or is_alert) else COLORS["sand"],
                width=1.5,
            )
            self.node_ip_map[item] = ip
            c.tag_bind(item, "<Button-1>", lambda e, target_ip=ip: self._select_ip(target_ip))

        gw_item = c.create_oval(cx - 8, cy - 8, cx + 8, cy + 8, fill=COLORS["crimson"], outline=COLORS["on_crimson"], width=2)
        if self.gateway_ip:
            c.tag_bind(gw_item, "<Button-1>", lambda e: self._select_ip(self.gateway_ip))
        c.create_text(cx, cy + 18, text=self.gateway_ip or "LAN", fill=COLORS["sand"], font=("Cascadia Code", 7))

    def _select_ip(self, ip):
        if not any(d["ip"] == ip for d in self._all_display_devices()):
            return
        self.selected_ip = ip
        if self.tree.exists(ip):
            self.tree.selection_set(ip)
            self.tree.see(ip)
        self._open_inspector(ip)
        self._draw_radar()

    def _on_tree_select(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        ip = sel[0]
        self.selected_ip = ip
        self._open_inspector(ip)
        self._draw_radar()

    def _on_right_click(self, event):
        row_id = self.tree.identify_row(event.y)
        if row_id:
            self.tree.selection_set(row_id)
            self.selected_ip = row_id
            self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _inspect_selected(self):
        if self.selected_ip:
            self._open_inspector(self.selected_ip)

    def _open_inspector(self, ip):
        dev = next((d for d in self._all_display_devices() if d["ip"] == ip), None)
        if not dev:
            return
        role = resolve_role(ip, self.gateway_ip, self.local_ip) or "LAN Host"
        trust = dev.get("baseline_status")
        title_suffix = f"{role} · {trust}" if trust else role
        self.insp_title_lbl.configure(text=f"Host Inspector — {ip}  ({title_suffix})")
        self.insp_text.configure(state="normal")
        self.insp_text.delete("1.0", "end")
        self.insp_text.insert("1.0", json.dumps(dev, indent=2))
        self.insp_text.configure(state="disabled")
        if not self.inspector_open:
            self.inspector_frame.grid(row=3, column=0, sticky="ew")
            self.inspector_open = True

    def _close_inspector(self):
        self.selected_ip = None
        if self.inspector_open:
            self.inspector_frame.grid_forget()
            self.inspector_open = False
        self._draw_radar()

    def _copy_selected(self, mode):
        if not self.selected_ip:
            return
        dev = next((d for d in self._all_display_devices() if d["ip"] == self.selected_ip), None)
        if not dev:
            return
        text = dev["ip"] if mode == "ip" else (dev["mac"] if mode == "mac" else json.dumps(dev, indent=2))
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

    def _export(self, fmt):
        all_devices = self._all_display_devices()
        if not all_devices:
            return
        ext = ".json" if fmt == "json" else ".csv"
        path = filedialog.asksaveasfilename(
            defaultextension=ext,
            filetypes=[(fmt.upper(), f"*{ext}")],
            initialfile=f"network_scan{ext}",
        )
        if not path:
            return
        content = json.dumps(all_devices, indent=2) if fmt == "json" else wifi_scanner.format_csv(all_devices)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content + "\n")


def run_desktop_ui():
    """Launch the Tkinter desktop GUI."""
    root = tk.Tk()
    NetworkScannerApp(root)
    root.mainloop()
    return 0


def main(argv=None):
    return run_desktop_ui()


if __name__ == "__main__":
    sys.exit(main())
