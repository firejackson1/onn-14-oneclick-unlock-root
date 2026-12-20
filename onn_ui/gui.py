"""Desktop Tkinter GUI wizard for multi-device onn. Android 14 Unlock & Root [UNTESTED]."""
from __future__ import annotations

import datetime
import json
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

from onn_core.transport import (
    StopError,
    adb_connect,
    list_adb_devices,
)
from onn_core.workflow import STAGES, OnnMultiWorkflow, WorkflowCallbacks

BG = "#0f172a"
CARD = "#1e293b"
BORDER = "#334155"
FG = "#f8fafc"
MUTED = "#94a3b8"
ACCENT = "#38bdf8"
GREEN = "#22c55e"
AMBER = "#f59e0b"
RED = "#ef4444"

STAGE_ICONS = {
    "pending": ("○", MUTED),
    "running": ("⟳", ACCENT),
    "waiting": ("⏸", AMBER),
    "done": ("✓", GREEN),
    "skipped": ("–", MUTED),
    "error": ("✗", RED),
}


class OnnMultiGUI:
    def __init__(
        self,
        adb: str | None = None,
        fastboot: str | None = None,
        initial_target: str | None = None,
    ) -> None:
        self.root = tk.Tk()
        self.root.title("onn. Android 14 Multi-Device Unlock & Root [UNTESTED]")
        self.root.geometry("1020x740")
        self.root.minsize(900, 620)
        self.root.configure(bg=BG)

        self._cancel_flag = False
        self._busy = False
        self._stage_labels: dict[str, tuple[tk.Label, tk.Label]] = {}

        self.callbacks = WorkflowCallbacks(
            log=self._log_threadsafe,
            set_stage=self._set_stage_threadsafe,
            confirm=self._confirm_threadsafe,
            pause=self._pause_threadsafe,
            is_cancelled=lambda: self._cancel_flag,
        )
        self.workflow = OnnMultiWorkflow(
            self.callbacks,
            adb_override=adb,
            fastboot_override=fastboot,
            prefer_gui_auth=True,
        )

        self._build_ui()
        if initial_target:
            self.target_var.set(initial_target)
        self._refresh_devices()
        self._log_ui("NOTE [UNTESTED]: Unified multi-device wrapper has NOT yet been run end-to-end on live hardware.")
        self._log_ui("Supported auto-detected profiles: YOC (15051976, 16202347), jarvis2 US (15640252), jarvis2 CA/ROW (15016191).")

    def _build_ui(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TCombobox", fieldbackground=CARD, background=CARD, foreground=FG)

        # Header
        header = tk.Frame(self.root, bg=BG, padx=20, pady=12)
        header.pack(fill="x")
        tk.Label(
            header,
            text="onn. Android 14 — Multi-Device Unlock & Root",
            font=("Sans", 16, "bold"),
            fg=FG,
            bg=BG,
        ).pack(side="left")
        tk.Label(
            header,
            text="UNTESTED",
            font=("Sans", 10, "bold"),
            fg="#111827",
            bg=AMBER,
            padx=8,
            pady=3,
        ).pack(side="left", padx=(10, 0))
        self.model_pill = tk.Label(
            header,
            text="Auto-Detects: YOC · jarvis2 US · jarvis2 ROW",
            font=("Sans", 10),
            fg=ACCENT,
            bg=CARD,
            padx=10,
            pady=4,
        )
        self.model_pill.pack(side="right")

        # Warning strip
        warn = tk.Frame(self.root, bg="#451a03", highlightbackground=AMBER, highlightthickness=1, padx=14, pady=8)
        warn.pack(fill="x", padx=20, pady=(0, 10))
        tk.Label(
            warn,
            text=(
                "⚠ UNTESTED UNIFIED WRAPPER: Bundles the SHA-256-verified native binaries for YOC and jarvis2, "
                "plus a 100% read-only /dev/tee0 compatibility scanner for other onn. models — not yet tested end-to-end on hardware."
            ),
            fg="#fde68a",
            bg="#451a03",
            font=("Sans", 9, "bold"),
            justify="left",
            anchor="w",
            wraplength=950,
        ).pack(fill="x")

        # Connection & Actions Card
        conn = tk.Frame(self.root, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
        conn.pack(fill="x", padx=20, pady=(0, 12))

        row1 = tk.Frame(conn, bg=CARD)
        row1.pack(fill="x")
        tk.Label(row1, text="ADB Device:", fg=FG, bg=CARD, font=("Sans", 10, "bold")).pack(side="left", padx=(0, 8))
        self.target_var = tk.StringVar()
        self.device_combo = ttk.Combobox(row1, textvariable=self.target_var, width=28, state="normal")
        self.device_combo.pack(side="left", padx=(0, 8))

        self.refresh_btn = tk.Button(
            row1, text="Refresh", command=self._refresh_devices,
            bg="#334155", fg=FG, activebackground="#475569", activeforeground=FG,
            relief="flat", padx=10, pady=4, cursor="hand2",
        )
        self.refresh_btn.pack(side="left", padx=(0, 14))

        tk.Label(row1, text="Wi-Fi IP:", fg=MUTED, bg=CARD, font=("Sans", 10)).pack(side="left", padx=(0, 6))
        self.wifi_var = tk.StringVar()
        tk.Entry(
            row1, textvariable=self.wifi_var, width=18,
            bg=BG, fg=FG, insertbackground=FG, relief="flat",
        ).pack(side="left", padx=(0, 6), ipady=3)
        tk.Button(
            row1, text="Connect Wi-Fi", command=self._connect_wifi,
            bg="#334155", fg=FG, activebackground="#475569", activeforeground=FG,
            relief="flat", padx=10, pady=4, cursor="hand2",
        ).pack(side="left")

        row2 = tk.Frame(conn, bg=CARD)
        row2.pack(fill="x", pady=(10, 0))
        self.start_btn = tk.Button(
            row2,
            text="▶  Start One-Click Unlock & Root",
            command=self._start_workflow,
            bg="#0284c7",
            fg=FG,
            activebackground="#0369a1",
            activeforeground=FG,
            font=("Sans", 11, "bold"),
            relief="flat",
            padx=16,
            pady=7,
            cursor="hand2",
        )
        self.start_btn.pack(side="left", padx=(0, 10))

        self.probe_btn = tk.Button(
            row2,
            text="Check Supported Device",
            command=self._run_probe,
            bg="#334155",
            fg=FG,
            activebackground="#475569",
            activeforeground=FG,
            font=("Sans", 10),
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
        )
        self.probe_btn.pack(side="left", padx=(0, 10))

        self.scan_btn = tk.Button(
            row2,
            text="Scan Any onn. Compatibility (Read-Only)",
            command=self._run_compat_scan,
            bg="#334155",
            fg=ACCENT,
            activebackground="#475569",
            activeforeground=ACCENT,
            font=("Sans", 10),
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
        )
        self.scan_btn.pack(side="left", padx=(0, 10))

        self.ghostlock_btn = tk.Button(
            row2,
            text="GhostLock Temp Root (coffey)",
            command=self._run_ghostlock_coffey,
            bg="#334155",
            fg=AMBER,
            activebackground="#475569",
            activeforeground=AMBER,
            font=("Sans", 10),
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
        )
        self.ghostlock_btn.pack(side="left", padx=(0, 10))

        self.cancel_btn = tk.Button(
            row2,
            text="Stop",
            command=self._request_cancel,
            bg="#7f1d1d",
            fg=FG,
            activebackground="#991b1b",
            activeforeground=FG,
            font=("Sans", 10),
            relief="flat",
            padx=12,
            pady=7,
            state="disabled",
            cursor="hand2",
        )
        self.cancel_btn.pack(side="left")

        self.status_pill = tk.Label(row2, text="Idle", fg=MUTED, bg=CARD, font=("Sans", 10, "italic"))
        self.status_pill.pack(side="right")

        row3 = tk.Frame(conn, bg=CARD)
        row3.pack(fill="x", pady=(8, 0))
        self.magisk31_var = tk.BooleanVar(value=False)
        self.app_unlock_var = tk.BooleanVar(value=False)
        self.prebuilt_boot_var = tk.BooleanVar(value=False)
        for text, var in (
            ("Use Magisk v31.1 (bundled)", self.magisk31_var),
            ("jarvis2 15016191 App Unlock", self.app_unlock_var),
            ("Prebuilt 31.1 init_boot (15016191)", self.prebuilt_boot_var),
        ):
            tk.Checkbutton(
                row3,
                text=text,
                variable=var,
                bg=CARD,
                fg=MUTED,
                selectcolor=BG,
                activebackground=CARD,
                activeforeground=FG,
                font=("Sans", 9),
            ).pack(side="left", padx=(0, 12))

        self.launcher_btn = tk.Button(
            row3,
            text="Install Sva Launcher",
            command=self._run_sva_launcher,
            bg="#334155",
            fg=FG,
            activebackground="#475569",
            activeforeground=FG,
            font=("Sans", 9),
            relief="flat",
            padx=10,
            pady=3,
            cursor="hand2",
        )
        self.launcher_btn.pack(side="right")

        # Split layout
        main = tk.Frame(self.root, bg=BG)
        main.pack(fill="both", expand=True, padx=20, pady=(0, 18))

        left = tk.Frame(main, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12, width=330)
        left.pack(side="left", fill="y", padx=(0, 12))
        left.pack_propagate(False)

        tk.Label(left, text="Stages", fg=FG, bg=CARD, font=("Sans", 11, "bold")).pack(anchor="w", pady=(0, 10))
        for stage_id, title in STAGES:
            row = tk.Frame(left, bg=CARD, pady=6)
            row.pack(fill="x")
            icon_lbl = tk.Label(row, text="○", fg=MUTED, bg=CARD, font=("Sans", 12, "bold"), width=2)
            icon_lbl.pack(side="left")
            txt_lbl = tk.Label(row, text=title, fg=MUTED, bg=CARD, font=("Sans", 9), anchor="w", justify="left", wraplength=265)
            txt_lbl.pack(side="left", fill="x", expand=True)
            self._stage_labels[stage_id] = (icon_lbl, txt_lbl)

        tk.Label(
            left,
            text="Supported Models:\n• YOC (onn. 4K Box, 15051976 / 16202347)\n• jarvis2 US (2026 4K Pro, 15640252)\n• jarvis2 ROW (2026 4K Pro, 15016191)\n• coffey (2025 4K Plus, GhostLock temp root)\n• Scan button tests /dev/tee0 on any box.",
            fg=MUTED,
            bg=CARD,
            font=("Sans", 8),
            justify="left",
        ).pack(side="bottom", anchor="w", pady=(12, 0))

        right = tk.Frame(main, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=12)
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right, text="Live Log & Receipts", fg=FG, bg=CARD, font=("Sans", 11, "bold")).pack(anchor="w", pady=(0, 8))

        self.log_box = scrolledtext.ScrolledText(
            right,
            bg="#020617",
            fg="#e2e8f0",
            insertbackground=FG,
            font=("Monospace", 9),
            relief="flat",
            wrap="word",
            state="disabled",
        )
        self.log_box.pack(fill="both", expand=True)

    def _log_ui(self, message: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"[{ts}] {message}\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _log_threadsafe(self, message: str) -> None:
        self.root.after(0, lambda m=message: self._log_ui(m))

    def _set_stage_threadsafe(self, stage_id: str, status: str) -> None:
        def _apply() -> None:
            pair = self._stage_labels.get(stage_id)
            if not pair:
                return
            icon, color = STAGE_ICONS.get(status, ("•", FG))
            icon_lbl, txt_lbl = pair
            icon_lbl.configure(text=icon, fg=color)
            txt_lbl.configure(fg=FG if status in ("running", "waiting", "done", "error") else MUTED)
            if status == "waiting":
                self.status_pill.configure(text="Waiting for TV action…", fg=AMBER)
            elif status == "running":
                self.status_pill.configure(text="Running…", fg=ACCENT)
        self.root.after(0, _apply)

    def _confirm_threadsafe(self, title: str, body: str) -> bool:
        ev = threading.Event()
        holder = [False]

        def _ask() -> None:
            holder[0] = bool(messagebox.askyesno(title, body, parent=self.root))
            ev.set()

        self.root.after(0, _ask)
        ev.wait()
        return holder[0]

    def _pause_threadsafe(self, title: str, body: str) -> bool:
        ev = threading.Event()
        holder = [False]

        def _ask() -> None:
            holder[0] = bool(messagebox.askokcancel(title, body, parent=self.root))
            ev.set()

        self.root.after(0, _ask)
        ev.wait()
        return holder[0]

    def _set_busy(self, busy: bool, status_text: str = "Idle", color: str = MUTED) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self.start_btn.configure(state=state)
        self.probe_btn.configure(state=state)
        self.scan_btn.configure(state=state)
        self.ghostlock_btn.configure(state=state)
        self.launcher_btn.configure(state=state)
        self.refresh_btn.configure(state=state)
        self.cancel_btn.configure(state="normal" if busy else "disabled")
        self.status_pill.configure(text=status_text, fg=color)

    def _refresh_devices(self) -> None:
        if not self.workflow.adb_path:
            self._log_ui("WARNING: `adb` not found in PATH. Run ./install-linux.sh first.")
            return
        found = list_adb_devices(self.workflow.adb_path)
        ready = [s for s, st in found if st == "device"]
        unauth = [s for s, st in found if st == "unauthorized"]
        self.device_combo["values"] = ready
        if ready and not self.target_var.get().strip():
            self.target_var.set(ready[0])
        if unauth:
            self._log_ui(f"Unauthorized ADB device(s): {', '.join(unauth)} — click 'Allow' on your TV!")
        elif ready:
            self._log_ui(f"Found ADB device(s): {', '.join(ready)}")
        else:
            self._log_ui("No ADB devices detected. Enable USB Debugging on the TV or connect via Wi-Fi.")

    def _connect_wifi(self) -> None:
        addr = self.wifi_var.get().strip()
        if not addr or not self.workflow.adb_path:
            return
        ok, out = adb_connect(self.workflow.adb_path, addr)
        self._log_ui(f"Wi-Fi ADB connect ({addr}): {out}")
        if ok:
            target = addr if ":" in addr else f"{addr}:5555"
            self.target_var.set(target)
            self._refresh_devices()

    def _request_cancel(self) -> None:
        self._cancel_flag = True
        self._log_ui("Stop requested — will halt at the next safe checkpoint.")

    def _run_probe(self) -> None:
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning("No device selected", "Select or connect an ADB device first.", parent=self.root)
            return
        self._set_busy(True, "Probing device…", ACCENT)

        def _worker() -> None:
            try:
                probe = self.workflow.probe_device(target)
                self._log_threadsafe(
                    f"MATCHED [{probe.profile_id}]: {probe.profile_name} | slot={probe.slot} | "
                    f"partition={probe.target_partition} | boot={probe.verified_boot_state} | TEE={probe.tee_lock_state}"
                )
                self._log_threadsafe(f"Next step: {probe.summary}")
                self.root.after(
                    0,
                    lambda p=probe: (
                        self.model_pill.configure(text=f"{p.profile_name} · Slot {p.slot}", fg=GREEN),
                        self._set_busy(False, "Supported ✓", GREEN),
                    ),
                )
            except Exception as exc:
                self._log_threadsafe(f"PROBE NOTICE: {exc}")
                self.root.after(0, lambda: self._set_busy(False, "Unsupported / Mismatch", AMBER))

        threading.Thread(target=_worker, daemon=True).start()

    def _run_compat_scan(self) -> None:
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning("No device selected", "Select or connect an ADB device first.", parent=self.root)
            return
        self._set_busy(True, "Scanning /dev/tee0 compatibility…", ACCENT)

        def _worker() -> None:
            try:
                rep = self.workflow.scan_compatibility(target)
                self._log_threadsafe("READ-ONLY COMPATIBILITY SCAN (Serial Redacted):\n" + json.dumps(rep, indent=2))
                reachable = rep["optee_avb_probe"].get("avb_ta_reachable_from_shell")
                self.root.after(
                    0,
                    lambda r=reachable: self._set_busy(
                        False,
                        "AVB TA Reachable!" if r else "Scan Complete",
                        GREEN if r else AMBER,
                    ),
                )
            except Exception as exc:
                self._log_threadsafe(f"SCAN ERROR: {exc}")
                self.root.after(0, lambda: self._set_busy(False, "Scan failed", RED))

        threading.Thread(target=_worker, daemon=True).start()

    def _run_ghostlock_coffey(self) -> None:
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning("No device selected", "Select or connect an ADB device first.", parent=self.root)
            return
        if not messagebox.askyesno(
            "GhostLock Temp Root (coffey)",
            "Run GhostLock (CVE-2026-43499) on 2025 onn. 4K Plus (coffey)?\n\n"
            "• Grants temporary root + permissive SELinux (does NOT unlock the bootloader).\n"
            "• Probabilistic UAF: may take multiple rounds or reboot the device mid-run.\n\n"
            "Continue?",
            parent=self.root,
        ):
            return
        self._set_busy(True, "Running GhostLock (coffey)…", AMBER)

        def _worker() -> None:
            try:
                res = self.workflow.run_ghostlock_coffey(target, mode="cred", attempts=6, spawn_shell=False)
                self._log_threadsafe("GHOSTLOCK (coffey) RESULT:\n" + json.dumps(res, indent=2))
                self.root.after(
                    0,
                    lambda r=res: (
                        self._set_busy(False, "GhostLock Temp Root ✓", GREEN),
                        messagebox.showinfo(
                            "GhostLock Succeeded",
                            f"Profile: {r['profile_id']}\n"
                            f"Round: {r['round']}\n"
                            f"SELinux permissive (enforce=0): {r['selinux_permissive']}\n\n"
                            "For an interactive root shell, run:\n"
                            "  ./run.sh --ghostlock-coffey",
                            parent=self.root,
                        ),
                    ),
                )
            except Exception as exc:
                self._log_threadsafe(f"GHOSTLOCK ERROR: {exc}")
                self.root.after(
                    0,
                    lambda e=exc: (
                        self._set_busy(False, "GhostLock failed", RED),
                        messagebox.showerror("GhostLock Error", str(e), parent=self.root),
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _run_sva_launcher(self) -> None:
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning("No device selected", "Select or connect an ADB device first.", parent=self.root)
            return
        disable_stock = messagebox.askyesno(
            "Sva Launcher",
            "Install latest Sva Launcher (clay-36/Sva-launcher) and set it as Home?\n\n"
            "Click Yes to ALSO disable the stock Google TV launcher.\n"
            "Click No to keep the stock Google TV launcher enabled (install Sva only).",
            parent=self.root,
        )
        self._set_busy(True, "Installing Sva Launcher…", ACCENT)

        def _worker() -> None:
            try:
                res = self.workflow.install_launcher(target, disable_stock=disable_stock)
                self._log_threadsafe("SVA LAUNCHER RESULT:\n" + json.dumps(res, indent=2))
                self.root.after(
                    0,
                    lambda r=res: (
                        self._set_busy(False, "Sva Launcher Installed ✓", GREEN),
                        messagebox.showinfo(
                            "Sva Launcher Installed",
                            f"Tag: {r['sva_tag']}\nHome: {r['home_package']}\n"
                            f"Disabled stock: {r['disabled_stock'] or 'no'}",
                            parent=self.root,
                        ),
                    ),
                )
            except Exception as exc:
                self._log_threadsafe(f"SVA LAUNCHER ERROR: {exc}")
                self.root.after(
                    0,
                    lambda e=exc: (
                        self._set_busy(False, "Launcher install failed", RED),
                        messagebox.showerror("Sva Launcher Error", str(e), parent=self.root),
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _start_workflow(self) -> None:
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning("No device selected", "Connect your onn. device via USB or Wi-Fi ADB first.", parent=self.root)
            return
        self._cancel_flag = False
        for sid, _ in STAGES:
            self._set_stage_threadsafe(sid, "pending")
        self._set_busy(True, "Running…", ACCENT)

        def _worker() -> None:
            try:
                res = self.workflow.run_full_workflow(
                    target,
                    app_unlock=self.app_unlock_var.get(),
                    magisk_version="31.1" if self.magisk31_var.get() else "30.7",
                    use_prebuilt_boot=self.prebuilt_boot_var.get(),
                )
                self.root.after(
                    0,
                    lambda r=res: (
                        self._set_busy(
                            False,
                            "GhostLock Temp Root ✓" if "selinux_permissive" in r else "Unlocked & Rooted ✓",
                            GREEN,
                        ),
                        messagebox.showinfo(
                            "Success!",
                            (
                                f"Profile: {r['profile_id']}\n"
                                f"Round: {r['round']}\n"
                                f"SELinux permissive (enforce=0): {r['selinux_permissive']}\n\n"
                                "For an interactive root shell, run:\n"
                                "  ./run.sh --ghostlock-coffey"
                            )
                            if "selinux_permissive" in r
                            else (
                                f"Profile: {r['profile_id']}\n"
                                f"Partition: {r['target_partition']}\n"
                                f"su -c id: {r['su_id']}\n"
                                f"Readback SHA-256: {r['partition_readback_sha256']}\n"
                                "Verified Boot State: orange (unlocked)"
                            ),
                            parent=self.root,
                        ),
                    ),
                )
            except StopError as err:
                self._log_threadsafe(f"STOPPED: {err}")
                self.root.after(
                    0,
                    lambda e=err: (
                        self._set_busy(False, "Stopped", RED),
                        messagebox.showerror("Workflow Stopped", str(e), parent=self.root),
                    ),
                )
            except Exception as err:
                self._log_threadsafe(f"UNEXPECTED ERROR: {err}")
                self.root.after(
                    0,
                    lambda e=err: (
                        self._set_busy(False, "Error", RED),
                        messagebox.showerror("Unexpected Error", str(e), parent=self.root),
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def run(self) -> int:
        self.root.mainloop()
        return 0


def run_gui(
    target: str | None = None,
    adb: str | None = None,
    fastboot: str | None = None,
) -> int:
    app = OnnMultiGUI(adb=adb, fastboot=fastboot, initial_target=target)
    return app.run()
