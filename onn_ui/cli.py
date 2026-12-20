"""Interactive Linux terminal wizard for YOC, jarvis2, and universal compatibility scanning [UNTESTED]."""
from __future__ import annotations

import datetime
import json
import sys

from onn_core.transport import (
    StopError,
    adb_connect,
    find_tool,
    list_adb_devices,
)
from onn_core.workflow import STAGES, OnnMultiWorkflow, WorkflowCallbacks

USE_COLOR = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


STAGE_TITLES = dict(STAGES)


def _timestamp() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S")


def _log(msg: str) -> None:
    print(f"[{_timestamp()}] {msg}", flush=True)


def _set_stage(stage_id: str, status: str) -> None:
    title = STAGE_TITLES.get(stage_id, stage_id)
    badge = {
        "running": _c("36;1", "[RUNNING]"),
        "done": _c("32;1", "[DONE]   "),
        "waiting": _c("33;1", "[ACTION] "),
        "skipped": _c("90", "[SKIPPED]"),
        "error": _c("31;1", "[ERROR]  "),
    }.get(status, f"[{status.upper()}]")
    print(f"\n{badge} {title}", flush=True)


def _confirm(title: str, body: str) -> bool:
    print("\n" + _c("33;1", "=" * 70))
    print(_c("33;1", f"  {title}"))
    print(_c("33;1", "=" * 70))
    print(body)
    print("-" * 70)
    while True:
        ans = input("Type 'yes' to proceed or 'no' to stop [yes/NO]: ").strip().lower()
        if ans in ("y", "yes"):
            return True
        if ans in ("", "n", "no"):
            return False


def _pause(title: str, body: str) -> bool:
    print("\n" + _c("36;1", "=" * 70))
    print(_c("36;1", f"  {title}"))
    print(_c("36;1", "=" * 70))
    print(body)
    print("-" * 70)
    ans = input("Press ENTER to continue (or type 'q' to stop and resume later): ").strip().lower()
    return ans not in ("q", "quit", "exit")


def _select_target(adb_path: str, explicit_target: str | None) -> str:
    if explicit_target:
        if ":" in explicit_target:
            ok, out = adb_connect(adb_path, explicit_target)
            _log(f"adb connect {explicit_target}: {out}")
            if not ok:
                raise StopError(f"Could not connect to {explicit_target}: {out}")
        return explicit_target

    devices = [(s, st) for s, st in list_adb_devices(adb_path) if st == "device"]
    if len(devices) == 1:
        _log(f"Auto-selected ADB device: {devices[0][0]}")
        return devices[0][0]
    if len(devices) > 1:
        print("\nConnected ADB devices:")
        for idx, (serial, state) in enumerate(devices, 1):
            print(f"  {idx}. {serial} ({state})")
        while True:
            choice = input("Select device number: ").strip()
            if choice.isdigit() and 1 <= int(choice) <= len(devices):
                return devices[int(choice) - 1][0]

    print("\nNo authorized ADB devices detected yet.")
    print("Plug in your onn. device via USB (and accept 'Allow USB debugging?' on TV),")
    print("or enter the box's Wi-Fi IP address (e.g. 10.0.0.44:5555).")
    addr = input("Enter IP:5555 (or press ENTER after plugging in USB): ").strip()
    if addr:
        target = addr if ":" in addr else f"{addr}:5555"
        ok, out = adb_connect(adb_path, target)
        _log(out)
        if not ok:
            raise StopError(f"ADB connect failed: {out}")
        return target

    devices = [(s, st) for s, st in list_adb_devices(adb_path) if st == "device"]
    if not devices:
        raise StopError("Still no authorized ADB device found. Check USB cable and TV prompt.")
    return devices[0][0]


def run_cli(
    target: str | None = None,
    adb: str | None = None,
    fastboot: str | None = None,
    check_only: bool = False,
    scan_compat: bool = False,
    ghostlock_coffey: bool = False,
    ghostlock_mode: str = "cred",
    ghostlock_attempts: int = 6,
    app_unlock: bool = False,
    magisk_version: str = "30.7",
    use_prebuilt_boot: bool = False,
    launcher: bool = False,
    disable_stock_launcher: bool = False,
    launcher_restore: bool = False,
) -> int:
    print(_c("33;1", "\n[UNTESTED] Walmart onn. Android 14 Multi-Device Unlock & Root Wizard"))
    print("Supported profiles: YOC (15051976, 16202347) · jarvis2 US (15640252) · jarvis2 CA/ROW (15016191)")
    print(
        _c(
            "33",
            "NOTE: While the bundled binaries come from verified upstream packages, this unified\n"
            "multi-device wrapper has NOT yet been tested end-to-end on live hardware.\n",
        )
    )

    cb = WorkflowCallbacks(
        log=_log,
        set_stage=_set_stage,
        confirm=_confirm,
        pause=_pause,
    )
    wf = OnnMultiWorkflow(cb, adb_override=adb, fastboot_override=fastboot, prefer_gui_auth=False)

    try:
        host = wf.check_host_tools()
        _log(
            f"Host check: adb={host['adb']}, fastboot={host['fastboot']}, "
            f"udev_ok={host['udev_ok']}, verified_files={host['packaged_files_verified']}"
        )
        adb_path = host["adb"] or find_tool("adb")
        if not adb_path:
            raise StopError("adb not found. Run ./install-linux.sh or install android-tools-adb.")

        resolved = _select_target(adb_path, target)
        if scan_compat:
            report = wf.scan_compatibility(resolved)
            print("\n" + _c("36;1", "Read-Only Compatibility Scan Report (Serial Redacted)"))
            print(json.dumps(report, indent=2))
            return 0

        if ghostlock_coffey:
            spawn = ghostlock_mode != "selftest" and sys.stdin.isatty() and sys.stdout.isatty()
            res = wf.run_ghostlock_coffey(
                resolved,
                mode=ghostlock_mode,
                attempts=ghostlock_attempts,
                spawn_shell=spawn,
            )
            print("\n" + _c("32;1", "GhostLock (coffey) Completed"))
            print(json.dumps(res, indent=2))
            return 0

        if check_only:
            probe = wf.probe_device(resolved)
            print("\n" + _c("32;1", "Supported Device Status (Read-Only Probe)"))
            print(f"  Matched Profile:     {probe.profile_name} [{probe.profile_id}]")
            print(f"  Device / Serial:     {probe.device} / {probe.serial}")
            print(f"  Fingerprint:         {probe.fingerprint}")
            print(f"  Bootloader / Slot:   {probe.bootloader} / {probe.slot}")
            print(f"  Target Partition:    {probe.target_partition}")
            print(f"  Verified Boot State: {probe.verified_boot_state} (flash.locked={probe.flash_locked})")
            print(f"  OP-TEE Lock State:   {probe.tee_lock_state} ({'UNLOCKED' if probe.tee_lock_state == 0 else 'LOCKED'})")
            print(f"  Magisk APK / su:     installed={probe.magisk_installed}, su_present={probe.su_binary_present}")
            print(f"  Next step:           {probe.summary}\n")
            return 0

        if launcher:
            res = wf.install_launcher(resolved, disable_stock=disable_stock_launcher)
            print("\n" + _c("32;1", "Sva Launcher Installed"))
            print(json.dumps(res, indent=2))
            return 0

        if launcher_restore:
            res = wf.restore_launcher(resolved)
            print("\n" + _c("32;1", "Stock Launcher Restored"))
            print(json.dumps(res, indent=2))
            return 0

        wf.run_full_workflow(
            resolved,
            app_unlock=app_unlock,
            magisk_version=magisk_version,
            use_prebuilt_boot=use_prebuilt_boot,
        )
        print("\n" + _c("32;1", "SUCCESS: Device is unlocked and Magisk root is verified!"))
        return 0
    except StopError as err:
        print("\n" + _c("31;1", f"STOPPED: {err}"), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n" + _c("33;1", "Interrupted by user. Re-run anytime to resume safely."), file=sys.stderr)
        return 130
