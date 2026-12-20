#!/usr/bin/env python3
"""Walmart onn. Android 14 Multi-Device One-Click Unlock & Root Wizard [UNTESTED].

Supports:
  - onn. 4K Streaming Box (YOC, US — Android 14 / 15051976 slot _a, 16202347 slots _a & _b)
  - 2026 onn. 4K Pro (jarvis2, US — Android 14 / 15640252, slots _a & _b)
  - 2026 onn. 4K Pro (jarvis2, Canada/ROW — Android 14 / 15016191, slots _a & _b)
  - Read-only /dev/tee0 OP-TEE AVB compatibility scanner for any other onn. model
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from onn_core.config import load_registry
from onn_core.unlock_engine import verify_packaged_files


def _can_launch_gui() -> bool:
    if sys.platform == "linux" and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    try:
        import tkinter  # noqa: F401
        return True
    except Exception:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="[UNTESTED] Multi-device OP-TEE AVB unlock & Magisk v30.7 root wizard for Walmart onn. Android 14 devices."
    )
    parser.add_argument("--cli", action="store_true", help="Force interactive terminal mode instead of GUI")
    parser.add_argument("--target", help="Explicit ADB device serial or IP:5555")
    parser.add_argument("--adb", help="Explicit path to adb binary")
    parser.add_argument("--fastboot", help="Explicit path to fastboot binary")
    parser.add_argument("--check-only", action="store_true", help="Read-only status probe of a supported device")
    parser.add_argument(
        "--scan-compat",
        action="store_true",
        help="Read-only /dev/tee0 OP-TEE AVB compatibility scan on ANY connected Android TV device",
    )
    parser.add_argument(
        "--ghostlock-coffey",
        action="store_true",
        help="Run GhostLock (CVE-2026-43499) temporary root on 2025 onn. 4K Plus (coffey)",
    )
    parser.add_argument(
        "--ghostlock-mode",
        choices=("cred", "cred-only", "selftest"),
        default="cred",
        help="GhostLock mode when using --ghostlock-coffey (default: cred)",
    )
    parser.add_argument(
        "--ghostlock-attempts",
        type=int,
        default=6,
        help="GhostLock reclaim attempts per round (1-6, default: 6)",
    )
    parser.add_argument(
        "--jarvis2-app-unlock",
        action="store_true",
        help="Use tlsnine/ONN-4K-Pro-Simple app-only unlock on jarvis2 build 15016191",
    )
    parser.add_argument(
        "--magisk-31",
        action="store_true",
        help="Use bundled Magisk v31.1 instead of Magisk v30.7",
    )
    parser.add_argument(
        "--use-prebuilt-boot",
        action="store_true",
        help="Use bundled pre-patched Magisk v31.1 init_boot on jarvis2 build 15016191",
    )
    parser.add_argument(
        "--launcher",
        action="store_true",
        help="Install latest Sva Launcher (clay-36/Sva-launcher) and set as Home",
    )
    parser.add_argument(
        "--disable-stock-launcher",
        action="store_true",
        help="With --launcher: also disable the stock Google TV launcher",
    )
    parser.add_argument(
        "--launcher-restore",
        action="store_true",
        help="Re-enable the stock Google TV launcher and set it as Home",
    )
    parser.add_argument("--list-profiles", action="store_true", help="List supported pinned device profiles and exit")
    parser.add_argument("--verify-files", action="store_true", help="Verify packaged binary hashes offline and exit")
    args = parser.parse_args(argv)

    if hasattr(os, "umask"):
        os.umask(0o077)

    if args.verify_files:
        verified = verify_packaged_files()
        print(json.dumps({"packaged_inputs_verified": True, "files": verified}, indent=2))
        return 0

    if args.list_profiles:
        reg = load_registry()
        print(
            json.dumps(
                {
                    "supported_profiles": reg["supported_profiles"],
                    "temp_root_profiles": reg.get("temp_root_profiles", []),
                },
                indent=2,
            )
        )
        return 0

    if (
        args.cli
        or args.check_only
        or args.scan_compat
        or args.ghostlock_coffey
        or args.launcher
        or args.launcher_restore
        or not _can_launch_gui()
    ):
        from onn_ui.cli import run_cli
        return run_cli(
            target=args.target,
            adb=args.adb,
            fastboot=args.fastboot,
            check_only=args.check_only,
            scan_compat=args.scan_compat,
            ghostlock_coffey=args.ghostlock_coffey,
            ghostlock_mode=args.ghostlock_mode,
            ghostlock_attempts=args.ghostlock_attempts,
            app_unlock=args.jarvis2_app_unlock,
            magisk_version="31.1" if args.magisk_31 else "30.7",
            use_prebuilt_boot=args.use_prebuilt_boot,
            launcher=args.launcher,
            disable_stock_launcher=args.disable_stock_launcher,
            launcher_restore=args.launcher_restore,
        )

    from onn_ui.gui import run_gui
    return run_gui(target=args.target, adb=args.adb, fastboot=args.fastboot)


if __name__ == "__main__":
    sys.exit(main())
